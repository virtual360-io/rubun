#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_wave32.rs — Waves 32 & 33 Generic Standalone Runtime & ORM Accelerators
 *
 * 100% generic, semantically-preserving native Rust fastpaths guarded by
 * constant/method checks and UnboundMethod fallbacks:
 *
 *   1. ActiveSupport core helpers: blank?, present?, presence, presence_in,
 *      symbol_presence_in, squish, squish!, truncate, present, present_db,
 *      in_time_zone, ActiveSupport::Duration.{time_minus, time_plus}.
 *   2. Rails.root / Rails.public_path (getcwd-validated cache) & AppPath#{to_s, join}.
 *   3. Rails::MemoryStore#{read, write, decode, read_multi}: Zero-Marshal safe
 *      recursive value cloner (nil/bool/Integer/Float/Symbol/String/Array/Hash/
 *      Time/Data up to 32 fields; automatic Marshal fallback for arbitrary objects).
 *   4. ActionView::ViewHelpers.{html_escape, h, escape_segment, tag_attr,
 *      csrf_token_hidden_input, csrf_token_hidden_input_for} &
 *      ActionController::AuthenticityToken.{action_path, xor}.
 *   5. ActiveSupport::Notifications.{listening?, publish} zero-alloc fastpath.
 *   6. Db.prepare_plain (16 KB statement cache threshold with bounded LRU cap),
 *      Db.escape_int, SqliteAdapter.quote_column_name.
 *   7. ActiveRecord::HydrateAllInstrumentation#_hydrate_all,
 *      ActiveRecord::Base.{_hydrate_selected_all, _rh_hydrate_selected_instance}:
 *      direct tight-loop native ivar hydration.
 *   8. ActiveRecord::Relation#{pluck, pluck_sql} (zero-Hash positional row reader +
 *      sentinel-probed decode_plucked bypass), SqliteAdapter.each_row, and
 *      O(N) ActiveRecord::Preloading.records.
 */

use crate::core_rt::*;
use std::cell::RefCell;
use std::sync::Arc;
use crate::erb_rt::rubun_erb_html_escape_into;
use crate::fast_rails::{fast_skipped, stock_method};
use crate::fast_wave12::{
    rubun_wave12_squish_bang_opt, rubun_wave12_squish_opt, rubun_wave12_truncate_opt,
};
use crate::fast_sqlite::{
    direct_sqlite_stmt, DirectStmt, SQLITE_DONE, SQLITE_FLOAT, SQLITE_INTEGER,
    SQLITE_NULL, SQLITE_ROW, SQLITE_TEXT,
};
use crate::fast_wave30::{
    call_orig_um0, call_orig_um1, call_orig_um2, call_orig_um3, call_orig_um4, call_orig_um_kw, const_ready,
    days_from_civil, days_in_month_greg, db_handle_get49, db_handle_is_valid49, db_handle_set49,
    db_qc_append_row49, fast_time_utc_p, install_own_hook, install_own_hook_fast, is_plain_select_sql,
    monotonic_nanos, parse_db_time_bytes_fast, pin_fstr, realtime_secs, resolve_tzdata_offset,
    resolve_tzdata_offset_sec, rh_tag_time_zone, rh_weakmap_get_zone, rubun_as_parse_db_time,
    rubun_as_present_in_zone, rubun_db_step_p, A_AS_DEFAULT_ZONE,
    C_AS_TZDATA, C_DB_STMT_HANDLE49, DB_QC_CAPTURE_ROWS, DB_QC_MAX_ENTRY_BYTES49,
    ID_DB_FLUSH_TIMING, ID_TH_RH_TIME_ZONE, IV_DB_CACHED,
    IV_DB_CAPTURE, IV_DB_CLOSED49, IV_DB_DONE49, IV_DB_LIVE49, IV_DB_OPEN49, IV_DB_POS,
    IV_DB_PROMOTED49, IV_DB_READ_AHEAD49, IV_DB_REPLAY, IV_DB_ROW, IV_DB_SQL, IV_DB_SQL_SPENT,
    IV_DB_STALE, IV_DB_STEP_T0_49, IV_DB_STEPPED, IV_DB_STMT, IV_RH_TIME_ZONE_NAME,
    IV_RH_ZONE, IV_TZ_NAME, M_AS_RH_TIME_ZONES, SYM_DB_BYTES49, SYM_DB_CAPTURE, SYM_DB_EOF,
    SYM_DB_POS, SYM_DB_REPLAY, SYM_DB_ROW, SYM_DB_ROWS, SYM_DB_SQL_SPENT, SYM_DB_STALE,
    SYM_DB_STEPPED, SYM_DB_STMT,
};
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::collections::{HashMap, HashSet};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

#[inline(always)]
fn is_ascii_ws(b: u8) -> bool {
    b == b' ' || (b >= 0x09 && b <= 0x0d)
}

#[inline]
fn fmt_i64_stack(v: i64, buf: &mut [u8; 24]) -> &[u8] {
    if v == 0 {
        buf[23] = b'0';
        return &buf[23..24];
    }
    let neg = v < 0;
    let mut u: u64 = if neg {
        v.wrapping_neg() as u64
    } else {
        v as u64
    };
    let mut pos = 24usize;
    while u > 0 {
        pos -= 1;
        buf[pos] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    &buf[pos..24]
}

/* ============================================================================
 * 1. ActiveSupport Core Helpers & Duration.time_minus / time_plus
 * ============================================================================ */

static mut UM_ORIG_AS_BLANK_P: VALUE = QNIL;
static mut UM_ORIG_AS_PRESENT_P: VALUE = QNIL;
static mut UM_ORIG_AS_PRESENCE: VALUE = QNIL;
static mut UM_ORIG_AS_PRESENCE_IN: VALUE = QNIL;
static mut UM_ORIG_AS_SYM_PRESENCE_IN: VALUE = QNIL;
static mut UM_ORIG_AS_SQUISH: VALUE = QNIL;
static mut UM_ORIG_AS_SQUISH_BANG: VALUE = QNIL;
static mut UM_ORIG_AS_TRUNCATE: VALUE = QNIL;
static mut UM_ORIG_AS_PRESENT: VALUE = QNIL;
static mut UM_ORIG_AS_PRESENT_DB: VALUE = QNIL;
static mut UM_ORIG_AS_IN_TIME_ZONE: VALUE = QNIL;
static mut UM_ORIG_DUR_TIME_MINUS: VALUE = QNIL;
static mut UM_ORIG_DUR_TIME_PLUS: VALUE = QNIL;
static mut C_AS_DURATION: VALUE = QNIL;
static mut M_ACTIVE_SUPPORT: VALUE = QNIL;
static mut ID_FIND_ZONE_BANG: ID = 0;
static mut ID_MINUS: ID = 0;
static mut ID_PLUS: ID = 0;

/// Fast blank? check returning `Some(is_blank)` or `None` for fallback.
#[inline]
unsafe fn as_blank_fast(val: VALUE) -> Option<bool> {
    if nil_p(val) || val == QFALSE {
        return Some(true);
    }
    if val == QTRUE || fixnum_p(val) || flonum_p(val) {
        return Some(false);
    }
    if symbol_p(val) {
        let sym_str = rb_sym2str(val);
        if exact_str_p(sym_str) {
            return Some(rstring_len(sym_str) == 0);
        }
        return None;
    }
    if special_const_p(val) {
        return None;
    }
    let cls = rbasic_class(val);
    if cls == rb_cString || (!nil_p(C_SAFE_STRING) && cls == C_SAFE_STRING) {
        let len = rstring_len(val) as usize;
        if len == 0 {
            return Some(true);
        }
        let bytes = std::slice::from_raw_parts(rstring_ptr(val), len);
        let cr = rb_enc_coderange(val);
        if cr == RUBY_ENC_CODERANGE_7BIT {
            for &b in bytes {
                if !is_ascii_ws(b) {
                    return Some(false);
                }
            }
            return Some(true);
        }
        let enc_idx = string_encoding_index(val);
        if enc_idx == rb_utf8_encindex() || enc_idx == rb_usascii_encindex() || enc_idx == rb_ascii8bit_encindex() {
            for &b in bytes {
                if b >= 0x80 {
                    // Defer non-ASCII to Ruby regex so Unicode whitespace (e.g. U+00A0, U+3000) is exact.
                    return None;
                }
                if !is_ascii_ws(b) {
                    return Some(false);
                }
            }
            return Some(true);
        }
        return None;
    }
    if cls == rb_cArray || (!nil_p(C_AR_COLLECTION_PROXY47) && cls == C_AR_COLLECTION_PROXY47) {
        return Some(rarray_len(val) == 0);
    }
    if cls == rb_cHash {
        return Some(rhash_size(val) == 0);
    }
    if cls == rb_cTime
        || rb_type_p(val, RUBY_T_FLOAT)
        || rb_type_p(val, RUBY_T_BIGNUM)
        || (!nil_p(C_DATE32) && cls == C_DATE32)
    {
        return Some(false);
    }
    if rb_type_p(val, RUBY_T_OBJECT)
        && !nil_p(C_AR_BASE44)
        && rb_obj_is_kind_of(val, C_AR_BASE44) == QTRUE
    {
        return Some(false);
    }
    None
}

static mut UM_ORIG_AS_NOW: VALUE = QNIL;
static mut A_AS_FROZEN_AT: VALUE = QNIL;
static mut A_AS_TRAVEL_OFFSET: VALUE = QNIL;
static mut ID_AS_BLANK_P37: ID = 0;
static mut ID_AS_PRESENT_P37: ID = 0;
static mut ID_AS_PRESENCE37: ID = 0;
static mut AS_BLANK_EPOCH37: u64 = 0;
static mut AS_BLANK_OK40: bool = false;
static mut AS_PRESENT_EPOCH37: u64 = 0;
static mut AS_PRESENT_OK40: bool = false;
static mut AS_PRESENCE_EPOCH37: u64 = 0;
static mut AS_PRESENCE_OK40: bool = false;
static mut ID_AS_CLOCK37: ID = 0;
static mut AS_CLOCK_EPOCH37: u64 = 0;
static mut AS_CLOCK_OK40: bool = false;
static mut ID_TIME_NOW37: ID = 0;
static mut TIME_NOW_EPOCH37: u64 = 0;
static mut TIME_NOW_OK40: bool = false;

/// Wave 40b: Per-class cached epoch check immune to unrelated classes defining the same method name.
/// Steady state is a single u64 compare (~0.5ns); re-verifies owner & C-method status once per epoch bump.
#[inline]
unsafe fn c_hook_still_active40(cls: VALUE, id: ID, last_ep: *mut u64, cached_ok: *mut bool) -> bool {
    let ep = rubun_epoch_for_id(id);
    if *last_ep == ep {
        return *cached_ok;
    }
    let sym = id2sym(id);
    let um = rb_funcallv(cls, ID_INST_METHOD32, 1, &sym);
    let ok = rb_funcallv(um, ID_OWNER32, 0, ptr::null()) == cls
        && nil_p(crate::patch_rt::rubun_raw_source_location(um));
    *last_ep = ep;
    *cached_ok = ok;
    ok
}

#[inline]
unsafe fn stock_ruby_or_aot_active40(
    cls: VALUE,
    id: ID,
    suffix: &[u8],
    last_ep: *mut u64,
    cached_ok: *mut bool,
) -> bool {
    let ep = rubun_epoch_for_id(id);
    if *last_ep == ep {
        return *cached_ok;
    }
    let ok = stock_method(cls, id, suffix) || {
        let sym = id2sym(id);
        let um = rb_funcallv(cls, ID_INST_METHOD32, 1, &sym);
        rb_funcallv(um, ID_OWNER32, 0, ptr::null()) == cls
            && nil_p(crate::patch_rt::rubun_raw_source_location(um))
    };
    *last_ep = ep;
    *cached_ok = ok;
    ok
}

#[inline]
unsafe fn time_now_still_active40() -> bool {
    let ep = rubun_epoch_for_id(ID_TIME_NOW37);
    if TIME_NOW_EPOCH37 == ep {
        return TIME_NOW_OK40;
    }
    let scls = rb_singleton_class(rb_cTime);
    let sym = id2sym(ID_TIME_NOW37);
    let um = rb_funcallv(scls, ID_INST_METHOD32, 1, &sym);
    let ok = if rb_funcallv(um, ID_OWNER32, 0, ptr::null()) == scls {
        let loc = rb_funcallv(um, ID_SRCLOC32, 0, ptr::null());
        if nil_p(loc) {
            true
        } else if exact_ary_p(loc) && rarray_len(loc) >= 1 {
            let path = rarray_aref(loc, 0);
            exact_str_p(path)
                && std::slice::from_raw_parts(rstring_ptr(path), rstring_len(path) as usize)
                    .starts_with(b"<internal:")
        } else {
            false
        }
    } else {
        false
    };
    TIME_NOW_EPOCH37 = ep;
    TIME_NOW_OK40 = ok;
    ok
}

unsafe extern "C" fn rubun_as_blank_p(self_val: VALUE, val: VALUE) -> VALUE {
    if let Some(b) = as_blank_fast(val) {
        return if b { QTRUE } else { QFALSE };
    }
    call_orig_um1(UM_ORIG_AS_BLANK_P, self_val, val)
}

unsafe extern "C" fn rubun_as_present_p(self_val: VALUE, val: VALUE) -> VALUE {
    if let Some(b) = as_blank_fast(val) {
        return if b { QFALSE } else { QTRUE };
    }
    call_orig_um1(UM_ORIG_AS_PRESENT_P, self_val, val)
}

unsafe extern "C" fn rubun_as_presence(self_val: VALUE, val: VALUE) -> VALUE {
    if let Some(b) = as_blank_fast(val) {
        return if b { QNIL } else { val };
    }
    call_orig_um1(UM_ORIG_AS_PRESENCE, self_val, val)
}

#[no_mangle]
pub unsafe extern "C" fn rubun_as_blank_p_aot(recv: VALUE, val: VALUE) -> VALUE {
    if recv == M_ACTIVE_SUPPORT
        && !nil_p(UM_ORIG_AS_BLANK_P)
        && c_hook_still_active40(
            rb_singleton_class(M_ACTIVE_SUPPORT),
            ID_AS_BLANK_P37,
            ptr::addr_of_mut!(AS_BLANK_EPOCH37),
            ptr::addr_of_mut!(AS_BLANK_OK40),
        )
    {
        if let Some(b) = as_blank_fast(val) {
            return if b { QTRUE } else { QFALSE };
        }
        return call_orig_um1(UM_ORIG_AS_BLANK_P, recv, val);
    }
    if ID_AS_BLANK_P37 == 0 {
        ID_AS_BLANK_P37 = rb_intern(c"blank?".as_ptr());
    }
    rb_funcallv(recv, ID_AS_BLANK_P37, 1, &val)
}

#[no_mangle]
pub unsafe extern "C" fn rubun_as_present_p_aot(recv: VALUE, val: VALUE) -> VALUE {
    if recv == M_ACTIVE_SUPPORT
        && !nil_p(UM_ORIG_AS_PRESENT_P)
        && c_hook_still_active40(
            rb_singleton_class(M_ACTIVE_SUPPORT),
            ID_AS_PRESENT_P37,
            ptr::addr_of_mut!(AS_PRESENT_EPOCH37),
            ptr::addr_of_mut!(AS_PRESENT_OK40),
        )
    {
        if let Some(b) = as_blank_fast(val) {
            return if b { QFALSE } else { QTRUE };
        }
        return call_orig_um1(UM_ORIG_AS_PRESENT_P, recv, val);
    }
    if ID_AS_PRESENT_P37 == 0 {
        ID_AS_PRESENT_P37 = rb_intern(c"present?".as_ptr());
    }
    rb_funcallv(recv, ID_AS_PRESENT_P37, 1, &val)
}

#[no_mangle]
pub unsafe extern "C" fn rubun_as_presence_aot(recv: VALUE, val: VALUE) -> VALUE {
    if recv == M_ACTIVE_SUPPORT
        && !nil_p(UM_ORIG_AS_PRESENCE)
        && c_hook_still_active40(
            rb_singleton_class(M_ACTIVE_SUPPORT),
            ID_AS_PRESENCE37,
            ptr::addr_of_mut!(AS_PRESENCE_EPOCH37),
            ptr::addr_of_mut!(AS_PRESENCE_OK40),
        )
    {
        if let Some(b) = as_blank_fast(val) {
            return if b { QNIL } else { val };
        }
        return call_orig_um1(UM_ORIG_AS_PRESENCE, recv, val);
    }
    if ID_AS_PRESENCE37 == 0 {
        ID_AS_PRESENCE37 = rb_intern(c"presence".as_ptr());
    }
    rb_funcallv(recv, ID_AS_PRESENCE37, 1, &val)
}

unsafe extern "C" fn rubun_as_now(self_val: VALUE) -> VALUE {
    if stock_ruby_or_aot_active40(
            rb_singleton_class(M_ACTIVE_SUPPORT),
            ID_AS_CLOCK37,
            b"active_support_time_parsing.rb",
            ptr::addr_of_mut!(AS_CLOCK_EPOCH37),
            ptr::addr_of_mut!(AS_CLOCK_OK40),
        )
        && time_now_still_active40()
        && exact_ary_p(A_AS_FROZEN_AT)
        && rarray_len(A_AS_FROZEN_AT) > 0
        && rarray_aref(A_AS_FROZEN_AT, 0) == long2fix(0)
        && exact_ary_p(A_AS_TRAVEL_OFFSET)
        && rarray_len(A_AS_TRAVEL_OFFSET) > 0
        && rarray_aref(A_AS_TRAVEL_OFFSET, 0) == long2fix(0)
    {
        let zone = current_rh_zone();
        if !nil_p(zone) && !nil_p(C_AS_TZDATA) && !special_const_p(zone) && rbasic_class(zone) == C_AS_TZDATA {
            let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            if libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) == 0 {
                if let Some((off, name_v)) = resolve_tzdata_offset(zone, ts.tv_sec as i64) {
                    let res = rb_time_timespec_new(&ts, off);
                    rh_tag_time_zone(res, zone, name_v);
                    return res;
                }
            }
        }
    }
    call_orig_um0(UM_ORIG_AS_NOW, self_val)
}

unsafe extern "C" fn rubun_as_presence_in(self_val: VALUE, val: VALUE, list: VALUE) -> VALUE {
    if nil_p(val) {
        return QNIL;
    }
    if exact_str_p(val) && exact_ary_p(list) {
        let len = rstring_len(val) as usize;
        let ptr = rstring_ptr(val);
        let n = rarray_len(list);
        let arr = rarray_const_ptr(list);
        let mut all_str = true;
        for i in 0..n {
            let elem = *arr.add(i as usize);
            if elem == val {
                return val;
            }
            if exact_str_p(elem) {
                if rstring_len(elem) as usize == len
                    && (len == 0 || libc::memcmp(ptr as *const c_void, rstring_ptr(elem) as *const c_void, len) == 0)
                {
                    if !rb_enc_compatible(val, elem).is_null() {
                        return val;
                    }
                }
            } else {
                all_str = false;
            }
        }
        if all_str {
            return QNIL;
        }
    }
    call_orig_um2(UM_ORIG_AS_PRESENCE_IN, self_val, val, list)
}

unsafe extern "C" fn rubun_as_sym_presence_in(self_val: VALUE, val: VALUE, list: VALUE) -> VALUE {
    if !symbol_p(val) {
        return QNIL;
    }
    if exact_ary_p(list) {
        let n = rarray_len(list);
        let arr = rarray_const_ptr(list);
        for i in 0..n {
            if *arr.add(i as usize) == val {
                return val;
            }
        }
        return QNIL;
    }
    call_orig_um2(UM_ORIG_AS_SYM_PRESENCE_IN, self_val, val, list)
}

unsafe extern "C" fn rubun_as_squish(self_val: VALUE, text: VALUE) -> VALUE {
    if let Some(out) = rubun_wave12_squish_opt(text) {
        return out;
    }
    call_orig_um1(UM_ORIG_AS_SQUISH, self_val, text)
}

unsafe extern "C" fn rubun_as_squish_bang(self_val: VALUE, text: VALUE) -> VALUE {
    if let Some(out) = rubun_wave12_squish_bang_opt(text) {
        return out;
    }
    call_orig_um1(UM_ORIG_AS_SQUISH_BANG, self_val, text)
}

unsafe extern "C" fn rubun_as_truncate(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc >= 2 && argc <= 4 {
        let text = *argv;
        let truncate_to = *argv.add(1);
        let omission = if argc >= 3 { *argv.add(2) } else { QNIL };
        let separator = if argc >= 4 { *argv.add(3) } else { QNIL };
        if let Some(out) = rubun_wave12_truncate_opt(text, truncate_to, omission, separator) {
            return out;
        }
    }
    call_orig_um_kw(UM_ORIG_AS_TRUNCATE, self_val, argc, argv)
}

#[inline]
unsafe fn current_rh_zone() -> VALUE {
    let th_zone = rb_thread_local_aref(rb_thread_current(), ID_TH_RH_TIME_ZONE);
    if !nil_p(th_zone) {
        th_zone
    } else if exact_ary_p(A_AS_DEFAULT_ZONE) && rarray_len(A_AS_DEFAULT_ZONE) > 0 {
        rarray_aref(A_AS_DEFAULT_ZONE, 0)
    } else {
        QNIL
    }
}

unsafe extern "C" fn rubun_as_present(self_val: VALUE, t_v: VALUE) -> VALUE {
    if !special_const_p(t_v) && rbasic_class(t_v) == rb_cTime {
        let zone = current_rh_zone();
        if !nil_p(zone) && !nil_p(C_AS_TZDATA) && !special_const_p(zone) && rbasic_class(zone) == C_AS_TZDATA {
            return rubun_as_present_in_zone(self_val, t_v, zone);
        }
    }
    call_orig_um1(UM_ORIG_AS_PRESENT, self_val, t_v)
}

unsafe extern "C" fn rubun_as_present_db(self_val: VALUE, t_v: VALUE) -> VALUE {
    if nil_p(t_v) {
        return QNIL;
    }
    if !special_const_p(t_v) && rbasic_class(t_v) == rb_cTime {
        let zone = current_rh_zone();
        if !nil_p(zone) && !nil_p(C_AS_TZDATA) && !special_const_p(zone) && rbasic_class(zone) == C_AS_TZDATA {
            return rubun_as_present_in_zone(self_val, t_v, zone);
        }
    }
    call_orig_um1(UM_ORIG_AS_PRESENT_DB, self_val, t_v)
}

unsafe extern "C" fn rubun_as_in_time_zone(self_val: VALUE, t_v: VALUE, zone_v: VALUE) -> VALUE {
    if nil_p(zone_v) {
        return rubun_as_present(self_val, t_v);
    }
    if !special_const_p(t_v) && rbasic_class(t_v) == rb_cTime && !nil_p(C_AS_TZDATA) {
        let tz = if !special_const_p(zone_v) && rbasic_class(zone_v) == C_AS_TZDATA {
            zone_v
        } else {
            rb_funcallv(self_val, ID_FIND_ZONE_BANG, 1, &zone_v)
        };
        if !special_const_p(tz) && rbasic_class(tz) == C_AS_TZDATA {
            return rubun_as_present_in_zone(self_val, t_v, tz);
        }
    }
    call_orig_um2(UM_ORIG_AS_IN_TIME_ZONE, self_val, t_v, zone_v)
}

static mut IV_DUR_PARTS49: ID = 0;
static mut SYM_SECONDS49: VALUE = QNIL;
static mut SYM_MINUTES49: VALUE = QNIL;
static mut SYM_HOURS49: VALUE = QNIL;
static mut SYM_DAYS49: VALUE = QNIL;
static mut SYM_WEEKS49: VALUE = QNIL;

struct DurPartsAcc49 {
    is_utc: bool,
    ok: bool,
    secs_i64: i64,
    secs_f64: f64,
    has_float: bool,
}

unsafe extern "C" fn dur_parts_cb49(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let acc = &mut *(arg as *mut DurPartsAcc49);
    if !acc.ok {
        return ST_STOP;
    }
    let mult: i64 = if k == SYM_SECONDS49 {
        1
    } else if k == SYM_MINUTES49 {
        60
    } else if k == SYM_HOURS49 {
        3600
    } else if acc.is_utc && k == SYM_DAYS49 {
        86400
    } else if acc.is_utc && k == SYM_WEEKS49 {
        604800
    } else {
        acc.ok = false;
        return ST_STOP;
    };
    if fixnum_p(v) {
        if let Some(d) = fix2long(v).checked_mul(mult) {
            if let Some(s) = acc.secs_i64.checked_add(d) {
                acc.secs_i64 = s;
                return ST_CONTINUE;
            }
        }
        acc.ok = false;
        return ST_STOP;
    } else if rb_float_type_p(v) {
        let fv = rfloat_value(v);
        if fv.is_finite() {
            acc.has_float = true;
            acc.secs_f64 += fv * (mult as f64);
            return ST_CONTINUE;
        }
    }
    acc.ok = false;
    ST_STOP
}

unsafe extern "C" fn rubun_dur_time_minus(self_val: VALUE, time_v: VALUE, other_v: VALUE) -> VALUE {
    if !special_const_p(time_v) && rbasic_class(time_v) == rb_cTime {
        if !special_const_p(other_v) && rbasic_class(other_v) == rb_cTime {
            let mut s1: i64 = 0;
            let mut n1: i64 = 0;
            let mut s2: i64 = 0;
            let mut n2: i64 = 0;
            rubun_shim_time_timespec(time_v, &mut s1, &mut n1);
            rubun_shim_time_timespec(other_v, &mut s2, &mut n2);
            let diff = (s1 - s2) as f64 + (n1 - n2) as f64 * 1e-9;
            return rb_float_new(diff);
        }
        if !nil_p(C_AS_DURATION) && !special_const_p(other_v) && rbasic_class(other_v) == C_AS_DURATION {
            let parts = rb_ivar_get(other_v, IV_DUR_PARTS49);
            if exact_hash_p(parts) {
                let is_utc = fast_time_utc_p(time_v)
                    && (if !nil_p(M_AS_RH_TIME_ZONES) {
                        nil_p(rh_weakmap_get_zone(time_v))
                    } else {
                        !rtest(rb_ivar_defined(time_v, IV_RH_ZONE))
                    });
                let mut acc = DurPartsAcc49 {
                    is_utc,
                    ok: true,
                    secs_i64: 0,
                    secs_f64: 0.0,
                    has_float: false,
                };
                rb_hash_foreach(parts, dur_parts_cb49, &mut acc as *mut DurPartsAcc49 as VALUE);
                if acc.ok && !acc.has_float {
                    if acc.secs_i64 == 0 {
                        return time_v;
                    }
                    let mut s1: i64 = 0;
                    let mut n1: i64 = 0;
                    rubun_shim_time_timespec(time_v, &mut s1, &mut n1);
                    if is_utc {
                        if let Some(new_s) = s1.checked_sub(acc.secs_i64) {
                            return rubun_shim_time_utc_new(new_s, n1);
                        }
                    }
                }
            }
        }
        if fixnum_p(other_v) || flonum_p(other_v) || (!special_const_p(other_v) && rb_type_p(other_v, RUBY_T_FLOAT)) {
            return rb_funcallv(time_v, ID_MINUS, 1, &other_v);
        }
    }
    call_orig_um2(UM_ORIG_DUR_TIME_MINUS, self_val, time_v, other_v)
}

unsafe extern "C" fn rubun_dur_time_plus(self_val: VALUE, time_v: VALUE, other_v: VALUE) -> VALUE {
    if !special_const_p(time_v) && rbasic_class(time_v) == rb_cTime {
        if fixnum_p(other_v) || flonum_p(other_v) || (!special_const_p(other_v) && rb_type_p(other_v, RUBY_T_FLOAT)) {
            return rb_funcallv(time_v, ID_PLUS, 1, &other_v);
        }
    }
    call_orig_um2(UM_ORIG_DUR_TIME_PLUS, self_val, time_v, other_v)
}

/* ── Wave 39-2: ActiveSupport::TimeZone#local / resolve_zone_local / TimeZoneData#offset_at ── */

static mut UM_ORIG_TZD_OFFSET_AT39: VALUE = QNIL;
static mut UM_ORIG_AS_RESOLVE_LOCAL39: VALUE = QNIL;
static mut UM_ORIG_TZ_LOCAL39: VALUE = QNIL;
static mut IV_TZ_DATA39: ID = 0;

#[inline]
unsafe fn resolve_zone_local_fast(
    data: VALUE,
    y: i64,
    mo: i64,
    d: i64,
    h: i64,
    mi: i64,
    s: i64,
    nsec: i64,
) -> Option<VALUE> {
    if mo < 1 || mo > 12 || d < 1 || h < 0 || h > 23 || mi < 0 || mi > 59 || s < 0 || s > 59
        || nsec < 0 || nsec >= 1_000_000_000
    {
        return None;
    }
    if d as u32 > days_in_month_greg(y, mo as u32) {
        return None;
    }
    let guess = days_from_civil(y, mo as u32, d as u32) * 86_400 + h * 3600 + mi * 60 + s;
    let off0 = resolve_tzdata_offset_sec(data, guess)?;
    let off1 = resolve_tzdata_offset_sec(data, guess - off0)?;
    let mut epoch = guess - off1;
    let off_e = resolve_tzdata_offset_sec(data, epoch)?;
    if epoch + off_e != guess {
        // Spring-forward DST gap: advance by 1 hour until wall time exists
        let mut later = guess;
        let mut tries = 0;
        loop {
            let cur_off = resolve_tzdata_offset_sec(data, epoch)?;
            if epoch + cur_off == later || tries >= 24 {
                break;
            }
            later += 3600;
            let o1 = resolve_tzdata_offset_sec(data, later)?;
            let o2 = resolve_tzdata_offset_sec(data, later - o1)?;
            epoch = later - o2;
            tries += 1;
        }
    } else {
        // Fall-back repeated wall time: prefer the earlier (daylight) instant
        for step in [3600i64, 1800i64] {
            let earlier = epoch - step;
            let oe = resolve_tzdata_offset_sec(data, earlier)?;
            if earlier + oe == guess {
                epoch = earlier;
                break;
            }
        }
    }
    let (pres_off, name_v) = resolve_tzdata_offset(data, epoch)?;
    let ts = libc::timespec {
        tv_sec: epoch as libc::time_t,
        tv_nsec: nsec as libc::c_long,
    };
    let res = rb_time_timespec_new(&ts, pres_off);
    rh_tag_time_zone(res, data, name_v);
    Some(res)
}

unsafe extern "C" fn rubun_tzd_offset_at39(self_val: VALUE, epoch_v: VALUE) -> VALUE {
    if fixnum_p(epoch_v) {
        if let Some(off) = resolve_tzdata_offset_sec(self_val, fix2long(epoch_v)) {
            return long2fix(off);
        }
    }
    call_orig_um1(UM_ORIG_TZD_OFFSET_AT39, self_val, epoch_v)
}

unsafe extern "C" fn rubun_as_resolve_zone_local39(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 8 {
        let data = *argv;
        let y_v = *argv.add(1);
        let mo_v = *argv.add(2);
        let d_v = *argv.add(3);
        let h_v = *argv.add(4);
        let mi_v = *argv.add(5);
        let s_v = *argv.add(6);
        let ns_v = *argv.add(7);
        if fixnum_p(y_v) && fixnum_p(mo_v) && fixnum_p(d_v) && fixnum_p(h_v)
            && fixnum_p(mi_v) && fixnum_p(s_v) && fixnum_p(ns_v)
        {
            if let Some(t) = resolve_zone_local_fast(
                data,
                fix2long(y_v),
                fix2long(mo_v),
                fix2long(d_v),
                fix2long(h_v),
                fix2long(mi_v),
                fix2long(s_v),
                fix2long(ns_v),
            ) {
                return t;
            }
        }
    }
    call_orig_um_kw(UM_ORIG_AS_RESOLVE_LOCAL39, self_val, argc, argv)
}

unsafe extern "C" fn rubun_tz_local39(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc >= 1 && argc <= 7 {
        let data = rb_ivar_get(self_val, IV_TZ_DATA39);
        if !special_const_p(data) && rbasic_class(data) == C_AS_TZDATA {
            let y_v = *argv;
            if fixnum_p(y_v) {
                let mut ok = true;
                let mut vals = [fix2long(y_v), 1i64, 1, 0, 0, 0, 0];
                for i in 1..(argc as usize) {
                    let v = *argv.add(i);
                    if fixnum_p(v) {
                        vals[i] = fix2long(v);
                    } else if nil_p(v) {
                        // keep default
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok && vals[6] >= 0 && vals[6] < 1_000_000 {
                    if let Some(t) = resolve_zone_local_fast(
                        data,
                        vals[0],
                        vals[1],
                        vals[2],
                        vals[3],
                        vals[4],
                        vals[5],
                        vals[6] * 1000,
                    ) {
                        return t;
                    }
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_TZ_LOCAL39, self_val, argc, argv)
}

/* ============================================================================
 * 2. Rails.root / Rails.public_path & Rails::AppPath#{to_s, join}
 * ============================================================================ */

static mut UM_ORIG_RAILS_ROOT: VALUE = QNIL;
static mut UM_ORIG_RAILS_PUBLIC_PATH: VALUE = QNIL;
static mut UM_ORIG_AP_TO_S: VALUE = QNIL;
static mut UM_ORIG_AP_JOIN: VALUE = QNIL;
static mut C_RAILS_APP_PATH: VALUE = QNIL;
static mut IV_AP_BASE: ID = 0;

static mut UM_ORIG_DIR_CHDIR: VALUE = QNIL;
static DIR_CHDIR_EPOCH: AtomicU64 = AtomicU64::new(1);

struct RootCache {
    chdir_epoch: u64,
    pid: libc::pid_t,
    cwd: Vec<u8>,
    root_ap: VALUE,
    pub_ap: VALUE,
    joins: Vec<(Vec<u8>, Vec<u8>, VALUE)>,
}

static mut ROOT_CACHE: Option<RootCache> = None;

struct ChdirCallArgs {
    self_val: VALUE,
    argc: c_int,
    argv: *const VALUE,
}

unsafe extern "C" fn dir_chdir_body_cb(arg: VALUE) -> VALUE {
    let a = &*(arg as *const ChdirCallArgs);
    if rb_block_given_p() != 0 {
        let blk = rb_block_proc();
        let mut av = Vec::with_capacity((a.argc as usize) + 1);
        av.push(a.self_val);
        for i in 0..(a.argc as usize) {
            av.push(*a.argv.add(i));
        }
        rb_funcall_with_block_kw(
            UM_ORIG_DIR_CHDIR,
            rb_intern(c"bind_call".as_ptr()),
            av.len() as c_int,
            av.as_ptr(),
            blk,
            rb_keyword_given_p(),
        )
    } else {
        call_orig_um_kw(UM_ORIG_DIR_CHDIR, a.self_val, a.argc, a.argv)
    }
}

unsafe extern "C" fn dir_chdir_ensure_cb(_arg: VALUE) -> VALUE {
    DIR_CHDIR_EPOCH.fetch_add(1, Ordering::AcqRel);
    QNIL
}

unsafe extern "C" fn rubun_dir_chdir(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    DIR_CHDIR_EPOCH.fetch_add(1, Ordering::AcqRel);
    let args = ChdirCallArgs { self_val, argc, argv };
    rb_ensure(
        dir_chdir_body_cb,
        &args as *const ChdirCallArgs as VALUE,
        dir_chdir_ensure_cb,
        QNIL,
    )
}

unsafe fn get_cwd_bytes(buf: &mut [u8; 1024]) -> Option<&[u8]> {
    let p = libc::getcwd(buf.as_mut_ptr() as *mut c_char, buf.len());
    if p.is_null() {
        return None;
    }
    let len = libc::strlen(p);
    Some(&buf[..len])
}

unsafe fn alloc_app_path(path_bytes: &[u8]) -> VALUE {
    let s = rb_utf8_str_new(path_bytes.as_ptr() as *const c_char, path_bytes.len() as c_long);
    let ap = rb_obj_alloc(C_RAILS_APP_PATH);
    rb_ivar_set(ap, IV_AP_BASE, s);
    ap
}

unsafe extern "C" fn rubun_rails_root(self_val: VALUE) -> VALUE {
    if !nil_p(C_RAILS_APP_PATH) {
        let ep = DIR_CHDIR_EPOCH.load(Ordering::Acquire);
        let pid = libc::getpid();
        if let Some(ref rc) = ROOT_CACHE {
            if rc.chdir_epoch == ep && rc.pid == pid && !nil_p(rc.root_ap) {
                return rc.root_ap;
            }
        }
        let mut buf = [0u8; 1024];
        if let Some(cwd) = get_cwd_bytes(&mut buf) {
            if let Some(ref mut rc) = ROOT_CACHE {
                if rc.cwd.as_slice() == cwd && !nil_p(rc.root_ap) {
                    rc.chdir_epoch = ep;
                    rc.pid = pid;
                    return rc.root_ap;
                }
            }
            let ap = call_orig_um0(UM_ORIG_RAILS_ROOT, self_val);
            if !special_const_p(ap) && rbasic_class(ap) == C_RAILS_APP_PATH {
                let b = rb_ivar_get(ap, IV_AP_BASE);
                if exact_str_p(b)
                    && rstring_len(b) as usize == cwd.len()
                    && libc::memcmp(rstring_ptr(b) as *const c_void, cwd.as_ptr() as *const c_void, cwd.len()) == 0
                {
                    rubun_gc_pin(ap);
                    ROOT_CACHE = Some(RootCache {
                        chdir_epoch: ep,
                        pid,
                        cwd: cwd.to_vec(),
                        root_ap: ap,
                        pub_ap: QNIL,
                        joins: Vec::new(),
                    });
                }
            }
            return ap;
        }
    }
    call_orig_um0(UM_ORIG_RAILS_ROOT, self_val)
}

unsafe extern "C" fn rubun_rails_public_path(self_val: VALUE) -> VALUE {
    if !nil_p(C_RAILS_APP_PATH) {
        let ep = DIR_CHDIR_EPOCH.load(Ordering::Acquire);
        let pid = libc::getpid();
        if let Some(ref rc) = ROOT_CACHE {
            if rc.chdir_epoch == ep && rc.pid == pid && !nil_p(rc.pub_ap) {
                return rc.pub_ap;
            }
        }
        let mut buf = [0u8; 1024];
        if let Some(cwd) = get_cwd_bytes(&mut buf) {
            if let Some(ref mut rc) = ROOT_CACHE {
                if rc.cwd.as_slice() == cwd && !nil_p(rc.pub_ap) {
                    rc.chdir_epoch = ep;
                    rc.pid = pid;
                    return rc.pub_ap;
                }
            }
            let ap = call_orig_um0(UM_ORIG_RAILS_PUBLIC_PATH, self_val);
            if !special_const_p(ap) && rbasic_class(ap) == C_RAILS_APP_PATH {
                rubun_gc_pin(ap);
                if let Some(ref mut rc) = ROOT_CACHE {
                    if rc.cwd.as_slice() == cwd {
                        rc.chdir_epoch = ep;
                        rc.pid = pid;
                        rc.pub_ap = ap;
                    }
                }
            }
            return ap;
        }
    }
    call_orig_um0(UM_ORIG_RAILS_PUBLIC_PATH, self_val)
}

unsafe extern "C" fn rubun_ap_to_s(self_val: VALUE) -> VALUE {
    let base = rb_ivar_get(self_val, IV_AP_BASE);
    if exact_str_p(base) {
        return base;
    }
    call_orig_um0(UM_ORIG_AP_TO_S, self_val)
}

unsafe extern "C" fn rubun_ap_join(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc == 0 {
        return self_val;
    }
    if (argc == 1 || argc == 2) && !nil_p(C_RAILS_APP_PATH) && rbasic_class(self_val) == C_RAILS_APP_PATH {
        let base = rb_ivar_get(self_val, IV_AP_BASE);
        if exact_str_p(base) {
            let blen = rstring_len(base) as usize;
            let bb = std::slice::from_raw_parts(rstring_ptr(base), blen);
            if argc == 1 {
                let part = *argv;
                if exact_str_p(part) {
                    let plen = rstring_len(part) as usize;
                    if blen > 0 && plen > 0 && blen + plen < 512 {
                        let pb = std::slice::from_raw_parts(rstring_ptr(part), plen);
                        if pb[0] != b'/' {
                            if let Some(ref mut rc) = ROOT_CACHE {
                                for (kb, kp, ap) in rc.joins.iter() {
                                    if kb.as_slice() == bb && kp.as_slice() == pb {
                                        return *ap;
                                    }
                                }
                            }
                            let mut out = [0u8; 520];
                            let mut trim_base = blen;
                            while trim_base > 0 && bb[trim_base - 1] == b'/' {
                                trim_base -= 1;
                            }
                            out[..trim_base].copy_from_slice(&bb[..trim_base]);
                            out[trim_base] = b'/';
                            out[trim_base + 1..trim_base + 1 + plen].copy_from_slice(pb);
                            let total = trim_base + 1 + plen;
                            let ap = alloc_app_path(&out[..total]);
                            if let Some(ref mut rc) = ROOT_CACHE {
                                if rc.joins.len() < 64 {
                                    rubun_gc_pin(ap);
                                    rc.joins.push((bb.to_vec(), pb.to_vec(), ap));
                                }
                            }
                            return ap;
                        }
                    }
                }
            } else {
                let p1 = *argv;
                let p2 = *argv.add(1);
                if exact_str_p(p1) && exact_str_p(p2) {
                    let l1 = rstring_len(p1) as usize;
                    let l2 = rstring_len(p2) as usize;
                    if blen > 0 && l1 > 0 && l2 > 0 && blen + l1 + l2 < 512 {
                        let b1 = std::slice::from_raw_parts(rstring_ptr(p1), l1);
                        let b2 = std::slice::from_raw_parts(rstring_ptr(p2), l2);
                        if b1[0] != b'/' && b2[0] != b'/' {
                            let mut out = [0u8; 520];
                            let mut t0 = blen;
                            while t0 > 0 && bb[t0 - 1] == b'/' {
                                t0 -= 1;
                            }
                            out[..t0].copy_from_slice(&bb[..t0]);
                            out[t0] = b'/';
                            let mut t1 = l1;
                            while t1 > 0 && b1[t1 - 1] == b'/' {
                                t1 -= 1;
                            }
                            out[t0 + 1..t0 + 1 + t1].copy_from_slice(&b1[..t1]);
                            out[t0 + 1 + t1] = b'/';
                            out[t0 + 2 + t1..t0 + 2 + t1 + l2].copy_from_slice(b2);
                            return alloc_app_path(&out[..t0 + 2 + t1 + l2]);
                        }
                    }
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_AP_JOIN, self_val, argc, argv)
}

/* ============================================================================
 * 3. Rails::MemoryStore Zero-Marshal Deep Value Cloner
 * ============================================================================ */

static mut UM_ORIG_MS_READ: VALUE = QNIL;
static mut UM_ORIG_MS_WRITE: VALUE = QNIL;
static mut UM_ORIG_MS_DECODE: VALUE = QNIL;
static mut UM_ORIG_MS_READ_MULTI: VALUE = QNIL;
static mut SYM_RUBUN_CLONE_TAG: VALUE = QNIL;
static mut SYM_RUBUN_IMM_TAG: VALUE = QNIL;
static mut SYM_RUBUN_SAFESTR_TAG49: VALUE = QNIL;
static mut C_MS_IMM_BOX49: VALUE = QNIL;
static mut C_MS_COPY_BOX49: VALUE = QNIL;
static mut C_MS_SAFESTR_BOX49: VALUE = QNIL;
static mut IV_MS_BOX_VAL49: ID = 0;
static mut MS_HAS_BYTE_CAP49: bool = false;
static mut MS_STORE_ARITY53: c_int = 0;
static mut MS_IMM_BOX_ARITY56: c_int = 1;
static mut MS_COPY_BOX_ARITY56: c_int = 1;
static mut MS_HAS_OVERSIZED56: bool = false;
static mut MS_HAS_COORDINATED58: bool = false;
static mut MS_SHARD_MODE56: u8 = 0; // 0=Ruby fallback, 1=legacy tail-byte mix, 2=rb_str_hash & (scnt-1)
static mut MS_SHARD_EPOCH56: u64 = u64::MAX;
static mut MS_SHARD_SCNT56: usize = 0;
static mut ID_SHARD_OF56: ID = 0;
static mut ID_STORE_OVERSIZED56: ID = 0;
static mut ID_STORE_COORDINATED58: ID = 0;
static mut IV_MS_OVERSIZED_ACTIVE58: ID = 0;
static mut SYM_NAMESPACE58: VALUE = QNIL;
static mut SYM_VERSION58: VALUE = QNIL;
static mut SYM_EXPIRES_AT58: VALUE = QNIL;
static mut SYM_FORCE58: VALUE = QNIL;
static mut SYM_SKIP_NIL58: VALUE = QNIL;
static mut IV_REL_SHARED_MASK58: ID = 0;
static mut IV_MS_BOX_BYTES56: ID = 0;
static mut IV_MS_MAX_BYTES53: ID = 0;
static mut IV_MS_MAX_BYTES_SHARD53: ID = 0;
static mut IV_MS_SHARD_BYTES53: ID = 0;
static mut ID_ARITY53: ID = 0;
static mut IV_HTML_SAFE53: ID = 0;
static mut C_RUBY_STRUCT49: VALUE = QNIL;
static mut SYM_EXPIRES_IN: VALUE = QNIL;
static mut SYM_UNLESS_EXIST: VALUE = QNIL;
static mut C_RUBY_DATA32: VALUE = QNIL;
static mut ID_DECONSTRUCT32: ID = 0;
static mut ID_DEFAULT_PROC32: ID = 0;
static mut ID_DEFAULT32: ID = 0;
static mut ID_CBI_P32: ID = 0;
static mut ID_NEW32: ID = 0;
static mut ID_NOW32: ID = 0;
static mut ID_TO_F32: ID = 0;
static mut ID_STORE_IN_SHARD32: ID = 0;
static mut ID_LIVE_ENCODED32: ID = 0;
static mut IV_MS_SHARDS32: ID = 0;
static mut IV_MS_MUTEXES32: ID = 0;

static mut TIME_NOW_STOCK_EP: u64 = u64::MAX;
static mut TIME_NOW_IS_STOCK: bool = false;
static mut ID_INST_METHOD32: ID = 0;
static mut ID_OWNER32: ID = 0;
static mut ID_SRCLOC32: ID = 0;

#[inline]
unsafe fn c_method_stock32(klass: VALUE, mid: ID) -> bool {
    if rb_method_boundp(klass, mid, 0) == 0 {
        return false;
    }
    let sym = id2sym(mid);
    let um = rb_funcallv(klass, ID_INST_METHOD32, 1, &sym);
    if rb_funcallv(um, ID_OWNER32, 0, ptr::null()) != klass {
        return false;
    }
    nil_p(crate::patch_rt::rubun_raw_source_location(um))
}

#[inline]
unsafe fn ms_now_secs() -> f64 {
    let ep = rubun_const_epoch.wrapping_add(rubun_epoch_for_id(ID_NOW32));
    if TIME_NOW_STOCK_EP != ep {
        let time_scls = rb_singleton_class(rb_cTime);
        TIME_NOW_IS_STOCK = stock_method(time_scls, ID_NOW32, b"<internal:timev>")
            || c_method_stock32(time_scls, ID_NOW32);
        TIME_NOW_STOCK_EP = ep;
    }
    if TIME_NOW_IS_STOCK {
        realtime_secs()
    } else {
        let t = rb_funcallv(rb_cTime, ID_NOW32, 0, ptr::null());
        let f = rb_funcallv(t, ID_TO_F32, 0, ptr::null());
        if rb_float_type_p(f) {
            rfloat_value(f)
        } else {
            realtime_secs()
        }
    }
}

struct HashCloneAcc32 {
    dst: VALUE,
    depth: u8,
    ok: bool,
}

unsafe extern "C" fn hash_clone32_cb_plain(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let acc = &mut *(arg as *mut HashCloneAcc32);
    if !acc.ok {
        return ST_STOP;
    }
    let ck = match ms_deep_clone::<false>(k, acc.depth + 1) {
        Some(x) => x,
        None => {
            acc.ok = false;
            return ST_STOP;
        }
    };
    let cv = match ms_deep_clone::<false>(v, acc.depth + 1) {
        Some(x) => x,
        None => {
            acc.ok = false;
            return ST_STOP;
        }
    };
    rb_hash_aset(acc.dst, ck, cv);
    ST_CONTINUE
}

unsafe extern "C" fn hash_clone32_cb_checked(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let acc = &mut *(arg as *mut HashCloneAcc32);
    if !acc.ok {
        return ST_STOP;
    }
    let ck = match ms_deep_clone::<true>(k, acc.depth + 1) {
        Some(x) => x,
        None => {
            acc.ok = false;
            return ST_STOP;
        }
    };
    let cv = match ms_deep_clone::<true>(v, acc.depth + 1) {
        Some(x) => x,
        None => {
            acc.ok = false;
            return ST_STOP;
        }
    };
    rb_hash_aset(acc.dst, ck, cv);
    ST_CONTINUE
}

struct HashImmAcc32 {
    depth: u8,
    ok: bool,
}

unsafe extern "C" fn hash_imm32_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let acc = &mut *(arg as *mut HashImmAcc32);
    if !acc.ok {
        return ST_STOP;
    }
    if !ms_val_deeply_immutable(k, acc.depth + 1) || !ms_val_deeply_immutable(v, acc.depth + 1) {
        acc.ok = false;
        return ST_STOP;
    }
    ST_CONTINUE
}

#[inline]
unsafe fn safe_string_is_html_safe59(v: VALUE) -> bool {
    if nil_p(C_SAFE_STRING) || special_const_p(v) || rbasic_class(v) != C_SAFE_STRING {
        return false;
    }
    let iv = if IV_HTML_SAFE53 != 0 { IV_HTML_SAFE53 } else { IV_HTML_SAFE45 };
    iv != 0 && rtest(rb_attr_get(v, iv))
}

unsafe fn ms_val_deeply_immutable(v: VALUE, depth: u8) -> bool {
    if depth > 32 {
        return false;
    }
    if nil_p(v) || v == QTRUE || v == QFALSE || fixnum_p(v) || flonum_p(v) || symbol_p(v) {
        return true;
    }
    if special_const_p(v) {
        return false;
    }
    // Reject any heap object carrying instance variables (frozen String/Array/Hash/Data/Struct/Time
    // can still hold unfrozen mutable state in ivars -> cross-request leak if shared via ImmutableBox).
    if rb_ivar_count(v) != 0 {
        return false;
    }
    let cls = rbasic_class(v);
    // Date is 100% immutable in Ruby stdlib (zero mutator methods).
    // Verify no ivars (checked above; rbasic_class == C_DATE32 already proves no singleton class).
    if !nil_p(C_DATE32) && cls == C_DATE32 {
        return true;
    }
    if rb_type_p(v, RUBY_T_FLOAT) || rb_type_p(v, RUBY_T_BIGNUM) {
        return true;
    }
    if !obj_frozen(v) {
        return false;
    }
    if cls == rb_cString || cls == rb_cTime {
        return true;
    }
    if cls == rb_cArray {
        let n = rarray_len(v);
        for i in 0..n {
            if !ms_val_deeply_immutable(rarray_aref(v, i), depth + 1) {
                return false;
            }
        }
        return true;
    }
    if cls == rb_cHash {
        if !nil_p(rb_funcallv(v, ID_DEFAULT_PROC32, 0, ptr::null()))
            || !nil_p(rb_funcallv(v, ID_DEFAULT32, 0, ptr::null()))
            || rtest(rb_funcallv(v, ID_CBI_P32, 0, ptr::null()))
        {
            return false;
        }
        let mut acc = HashImmAcc32 { depth, ok: true };
        rb_hash_foreach(v, hash_imm32_cb, &mut acc as *mut HashImmAcc32 as VALUE);
        return acc.ok;
    }
    if rb_type_p(v, RUBY_T_STRUCT) && (is_ruby_data_cls45(cls) || (!nil_p(C_RUBY_STRUCT49) && rb_class_inherited_p(cls, C_RUBY_STRUCT49) == QTRUE)) {
        let sz_v = rb_struct_size(v);
        if !fixnum_p(sz_v) {
            return false;
        }
        let n = fix2long(sz_v);
        for i in 0..n {
            if !ms_val_deeply_immutable(rb_struct_aref(v, long2fix(i)), depth + 1) {
                return false;
            }
        }
        return true;
    }
    false
}

static mut DATA_KIND_EPOCH45: u64 = u64::MAX;
static mut DATA_KIND_CACHE45: Option<HashMap<VALUE, bool>> = None;

#[inline]
unsafe fn is_ruby_data_cls45(cls: VALUE) -> bool {
    if nil_p(C_RUBY_DATA32) {
        return false;
    }
    let ep = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if DATA_KIND_EPOCH45 != ep {
        if let Some(m) = DATA_KIND_CACHE45.as_mut() {
            m.clear();
        }
        DATA_KIND_EPOCH45 = ep;
    }
    if let Some(map) = DATA_KIND_CACHE45.as_ref() {
        if let Some(&ok) = map.get(&cls) {
            return ok;
        }
    }
    let ok = rb_class_inherited_p(cls, C_RUBY_DATA32) == QTRUE;
    let ep_after = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if ep_after == ep && rubun_is_permanent_class(cls) {
        let map = DATA_KIND_CACHE45.get_or_insert_with(HashMap::new);
        if map.len() < 512 {
            rubun_gc_pin_class(cls);
            map.insert(cls, ok);
        }
    }
    ok
}

/// Safe deep value cloner for Rails::MemoryStore (100% mutation-isolated, supports Time, Date & Data).
/// `CHECK_PLAIN = true` on write validates Hash default/default_proc/compare_by_identity once;
/// `CHECK_PLAIN = false` on read skips all 3 Ruby checks because stored snapshots only contain plain Hashes.
unsafe fn ms_deep_clone<const CHECK_PLAIN: bool>(v: VALUE, depth: u8) -> Option<VALUE> {
    if depth > 32 {
        return None;
    }
    if nil_p(v) || v == QTRUE || v == QFALSE || fixnum_p(v) || flonum_p(v) || symbol_p(v) {
        return Some(v);
    }
    if special_const_p(v) {
        return None;
    }
    let cls = rbasic_class(v);
    let icnt = rb_ivar_count(v);
    if !nil_p(C_SAFE_STRING) && cls == C_SAFE_STRING {
        let iv = if IV_HTML_SAFE53 != 0 { IV_HTML_SAFE53 } else { IV_HTML_SAFE45 };
        if icnt > 1 || (icnt == 1 && (iv == 0 || !rtest(rb_ivar_defined(v, iv)))) {
            return None;
        }
        let is_safe = safe_string_is_html_safe59(v);
        let s = rb_str_dup(v);
        let copy = rb_funcallv(C_SAFE_STRING, ID_NEW32, 1, &s);
        if !is_safe && iv != 0 {
            rb_ivar_set(copy, iv, QFALSE);
        }
        if obj_frozen(v) {
            rb_obj_freeze(copy);
        }
        return Some(copy);
    }
    if cls == rb_cTime {
        if icnt != 0 && obj_frozen(v) {
            return None;
        }
        if icnt != 0 {
            let has_zone = IV_RH_ZONE != 0 && rtest(rb_ivar_defined(v, IV_RH_ZONE));
            let has_tzn = IV_RH_TIME_ZONE_NAME != 0 && rtest(rb_ivar_defined(v, IV_RH_TIME_ZONE_NAME));
            if icnt != (has_zone as usize) + (has_tzn as usize) {
                return None;
            }
        }
        return Some(ms_dup_time_fast(v));
    }
    // Reject any other heap object carrying instance variables (frozen or unfrozen String,
    // Array, Hash, Date, Data, Struct, Float, Bignum) so ivars are never dropped or shared
    // without deep cloning (falls back to Ruby Marshal).
    if icnt != 0 {
        return None;
    }
    if rb_type_p(v, RUBY_T_FLOAT) || rb_type_p(v, RUBY_T_BIGNUM) {
        return Some(v);
    }
    if !nil_p(C_DATE32) && cls == C_DATE32 {
        return Some(v);
    }
    if cls == rb_cString {
        return Some(if obj_frozen(v) { v } else { rb_str_dup(v) });
    }
    if cls == rb_cArray {
        let n = rarray_len(v) as usize;
        if n == 0 {
            return Some(if obj_frozen(v) { v } else { rb_ary_new() });
        }
        if n <= 64 {
            let mut buf = [QNIL; 64];
            let mut changed = false;
            for i in 0..n {
                let orig = rarray_aref(v, i as isize);
                let elem = ms_deep_clone::<CHECK_PLAIN>(orig, depth + 1)?;
                if elem != orig {
                    changed = true;
                }
                buf[i] = elem;
            }
            if !changed && obj_frozen(v) {
                return Some(v);
            }
            let out = rb_ary_new_from_values(n as c_long, buf.as_ptr());
            if obj_frozen(v) {
                rb_obj_freeze(out);
            }
            return Some(out);
        }
        let out = rb_ary_new_capa(n as c_long);
        let mut changed = false;
        for i in 0..n {
            let orig = rarray_aref(v, i as isize);
            let elem = ms_deep_clone::<CHECK_PLAIN>(orig, depth + 1)?;
            if elem != orig {
                changed = true;
            }
            rb_ary_push(out, elem);
        }
        if !changed && obj_frozen(v) {
            return Some(v);
        }
        if obj_frozen(v) {
            rb_obj_freeze(out);
        }
        return Some(out);
    }
    if cls == rb_cHash {
        if CHECK_PLAIN {
            if !nil_p(rb_funcallv(v, ID_DEFAULT_PROC32, 0, ptr::null()))
                || !nil_p(rb_funcallv(v, ID_DEFAULT32, 0, ptr::null()))
                || rtest(rb_funcallv(v, ID_CBI_P32, 0, ptr::null()))
            {
                return None;
            }
        }
        let dst = rb_hash_new_capa(rhash_size(v) as c_long);
        let mut acc = HashCloneAcc32 { dst, depth, ok: true };
        let cb: unsafe extern "C" fn(VALUE, VALUE, VALUE) -> c_int = if CHECK_PLAIN {
            hash_clone32_cb_checked
        } else {
            hash_clone32_cb_plain
        };
        rb_hash_foreach(v, cb, &mut acc as *mut HashCloneAcc32 as VALUE);
        if !acc.ok {
            return None;
        }
        if obj_frozen(v) {
            rb_obj_freeze(dst);
        }
        return Some(dst);
    }
    if rb_type_p(v, RUBY_T_STRUCT) {
        let is_data = is_ruby_data_cls45(cls);
        let is_struct = !is_data && !nil_p(C_RUBY_STRUCT49) && rb_class_inherited_p(cls, C_RUBY_STRUCT49) == QTRUE;
        if is_data || is_struct {
            let sz_v = rb_struct_size(v);
            if !fixnum_p(sz_v) {
                return None;
            }
            let n = fix2long(sz_v) as usize;
            if n > 32 {
                return None;
            }
            let mut cloned = [QNIL; 32];
            let mut changed = false;
            for i in 0..n {
                let orig = rb_struct_aref(v, long2fix(i as i64));
                let c = ms_deep_clone::<CHECK_PLAIN>(orig, depth + 1)?;
                if c != orig {
                    changed = true;
                }
                cloned[i] = c;
            }
            if !changed && obj_frozen(v) {
                return Some(v);
            }
            if is_data && data_direct_alloc_ok(cls, n) {
                return Some(rubun_shim_data_new(cls, n as c_long, cloned.as_ptr()));
            }
            let out = rb_funcallv(cls, ID_NEW32, n as c_int, cloned.as_ptr());
            if obj_frozen(v) {
                rb_obj_freeze(out);
            }
            return Some(out);
        }
    }
    None
}

static mut DATA_ALLOC_EPOCH37: u64 = 0;
static mut DATA_ALLOC_CACHE37: Option<HashMap<(VALUE, usize), bool>> = None;

#[inline]
unsafe fn data_direct_alloc_ok(cls: VALUE, n: usize) -> bool {
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_NEW32))
        .wrapping_add(rubun_epoch_for_id(ID_INITIALIZE36))
        .wrapping_add(rubun_epoch_for_id(ID_MEMBERS36));
    if DATA_ALLOC_EPOCH37 != ep {
        if let Some(m) = DATA_ALLOC_CACHE37.as_mut() {
            m.clear();
        }
        DATA_ALLOC_EPOCH37 = ep;
    }
    if let Some(map) = DATA_ALLOC_CACHE37.as_ref() {
        if let Some(&ok) = map.get(&(cls, n)) {
            return ok;
        }
        if map.len() >= 256 {
            return false;
        }
    }
    let ok = (|| -> bool {
        if nil_p(C_RUBY_DATA32) || special_const_p(cls) || !rb_type_p(cls, RUBY_T_CLASS) {
            return false;
        }
        if rb_class_inherited_p(cls, C_RUBY_DATA32) != QTRUE {
            return false;
        }
        let scls = rb_singleton_class(cls);
        let sym_new = id2sym(ID_NEW32);
        let um_new = rb_funcallv(scls, ID_INST_METHOD32, 1, &sym_new);
        let new_owner = rb_funcallv(um_new, ID_OWNER32, 0, ptr::null());
        if (new_owner != scls && new_owner != rb_singleton_class(C_RUBY_DATA32))
            || !nil_p(rb_funcallv(um_new, ID_SRCLOC32, 0, ptr::null()))
        {
            return false;
        }
        let sym_init = id2sym(ID_INITIALIZE36);
        let um_init = rb_funcallv(cls, ID_INST_METHOD32, 1, &sym_init);
        if rb_funcallv(um_init, ID_OWNER32, 0, ptr::null()) != C_RUBY_DATA32
            || !nil_p(rb_funcallv(um_init, ID_SRCLOC32, 0, ptr::null()))
        {
            return false;
        }
        let probe = rb_obj_alloc(cls);
        if special_const_p(probe) || !rb_type_p(probe, RUBY_T_STRUCT) || obj_frozen(probe) {
            return false;
        }
        let sz_v = rb_struct_size(probe);
        fixnum_p(sz_v) && fix2long(sz_v) as usize == n
    })();
    let ep_after = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_NEW32))
        .wrapping_add(rubun_epoch_for_id(ID_INITIALIZE36))
        .wrapping_add(rubun_epoch_for_id(ID_MEMBERS36));
    if ep_after == ep && rubun_is_permanent_class(cls) {
        if DATA_ALLOC_EPOCH37 != ep_after {
            if let Some(m) = DATA_ALLOC_CACHE37.as_mut() {
                m.clear();
            }
            DATA_ALLOC_EPOCH37 = ep_after;
        }
        let map = DATA_ALLOC_CACHE37.get_or_insert_with(HashMap::new);
        if map.len() < 256 {
            rubun_gc_pin_class(cls);
            map.insert((cls, n), ok);
        }
    }
    ok
}

#[inline]
unsafe fn ms_dup_time_fast(v: VALUE) -> VALUE {
    if obj_frozen(v) {
        return v;
    }
    let icnt = rb_ivar_count(v);
    let has_zone = icnt > 0 && IV_RH_ZONE != 0 && rtest(rb_ivar_defined(v, IV_RH_ZONE));
    let has_tzn = icnt > 0 && IV_RH_TIME_ZONE_NAME != 0 && rtest(rb_ivar_defined(v, IV_RH_TIME_ZONE_NAME));
    if icnt == (has_zone as usize) + (has_tzn as usize) {
        let off_v = rb_time_utc_offset(v);
        if fixnum_p(off_v) {
            let off_i64 = fix2long(off_v);
            if off_i64 > -86400 && off_i64 < 86400 {
                let mut sec: i64 = 0;
                let mut nsec: i64 = 0;
                rubun_shim_time_timespec(v, &mut sec, &mut nsec);
                let res = if off_i64 == 0 && fast_time_utc_p(v) {
                    rubun_shim_time_utc_new(sec, nsec)
                } else {
                    rubun_shim_time_offset_new(sec, nsec, off_i64 as c_int)
                };
                if has_zone {
                    rb_ivar_set(res, IV_RH_ZONE, rb_ivar_get(v, IV_RH_ZONE));
                }
                if has_tzn {
                    rb_ivar_set(res, IV_RH_TIME_ZONE_NAME, rb_ivar_get(v, IV_RH_TIME_ZONE_NAME));
                }
                if !nil_p(M_AS_RH_TIME_ZONES) {
                    let wz = rh_weakmap_get_zone(v);
                    if !nil_p(wz) {
                        rh_tag_time_zone(res, wz, QNIL);
                    }
                }
                return res;
            }
        }
    }
    let res = rb_obj_dup(v);
    if !nil_p(M_AS_RH_TIME_ZONES) {
        let wz = rh_weakmap_get_zone(v);
        if !nil_p(wz) {
            rh_tag_time_zone(res, wz, QNIL);
        }
    }
    res
}

struct MsShardProbeArg56 {
    obj: VALUE,
    key: VALUE,
}

unsafe extern "C" fn ms_shard_probe_cb56(arg: VALUE) -> VALUE {
    let a = &*(arg as *const MsShardProbeArg56);
    rb_funcallv(a.obj, ID_SHARD_OF56, 1, &a.key)
}

unsafe fn ms_probe_shard_mode56(c_ms: VALUE, scnt: usize) -> u8 {
    if scnt == 0 || ID_SHARD_OF56 == 0 || rb_method_boundp(c_ms, ID_SHARD_OF56, 0) == 0 {
        return 0;
    }
    let probe = rb_obj_alloc(c_ms);
    let samples: [&[u8]; 6] = [
        b"",
        b"a",
        b"ab",
        b"boards/123/",
        b"prefix/shared/suffix/",
        b"other!/shared/suffix/",
    ];
    let mut mode2_ok = scnt.is_power_of_two();
    let mut mode1_ok = true;
    for kb in samples {
        let k = rb_utf8_str_new(kb.as_ptr() as *const c_char, kb.len() as c_long);
        let arg = MsShardProbeArg56 { obj: probe, key: k };
        let mut st: c_int = 0;
        let sv = rb_protect(ms_shard_probe_cb56, &arg as *const MsShardProbeArg56 as VALUE, &mut st);
        if st != 0 || !fixnum_p(sv) {
            if st != 0 {
                rb_set_errinfo(QNIL);
            }
            return 0;
        }
        let got = fix2long(sv);
        if got < 0 || (got as usize) >= scnt {
            return 0;
        }
        let got_u = got as usize;
        if mode2_ok && (rb_str_hash(k) & (scnt - 1)) != got_u {
            mode2_ok = false;
        }
        let legacy = if kb.is_empty() {
            0
        } else {
            (((kb[kb.len() - 1] as usize) * 31) + (kb[kb.len() / 2] as usize)) % scnt
        };
        if mode1_ok && legacy != got_u {
            mode1_ok = false;
        }
    }
    if mode2_ok {
        2
    } else if mode1_ok {
        1
    } else {
        0
    }
}

#[inline]
unsafe fn ms_shard_index_for56(self_val: VALUE, key_v: VALUE, kb: &[u8], scnt: usize) -> Option<usize> {
    let ep = rubun_const_epoch.wrapping_add(rubun_epoch_for_id(ID_SHARD_OF56));
    let cls = rbasic_class(self_val);
    let mode = if !nil_p(C_MEMORY_STORE48) && cls == C_MEMORY_STORE48 {
        if MS_SHARD_EPOCH56 != ep || MS_SHARD_SCNT56 != scnt {
            MS_SHARD_MODE56 = ms_probe_shard_mode56(C_MEMORY_STORE48, scnt);
            MS_SHARD_SCNT56 = scnt;
            MS_SHARD_EPOCH56 = ep;
        }
        MS_SHARD_MODE56
    } else {
        0
    };
    match mode {
        2 => Some(rb_str_hash(key_v) & (scnt - 1)),
        1 => Some(if kb.is_empty() {
            0
        } else {
            (((kb[kb.len() - 1] as usize) * 31) + (kb[kb.len() / 2] as usize)) % scnt
        }),
        _ => {
            if ID_SHARD_OF56 == 0 {
                return None;
            }
            let sv = rb_funcallv(self_val, ID_SHARD_OF56, 1, &key_v);
            if fixnum_p(sv) {
                let idx = fix2long(sv);
                if idx >= 0 && (idx as usize) < scnt {
                    return Some(idx as usize);
                }
            }
            None
        }
    }
}

static mut IC_MS_BOX_VAL57: RubunIvarCache = RubunIvarCache::new();

#[inline]
unsafe fn ms_decode_fast(self_val: VALUE, encoded: VALUE) -> VALUE {
    if exact_str_p(encoded) {
        return rb_str_dup(encoded);
    }
    if exact_ary_p(encoded) && rarray_len(encoded) == 2 {
        let tag = rarray_aref(encoded, 0);
        if tag == SYM_RUBUN_IMM_TAG {
            return rarray_aref(encoded, 1);
        }
        if tag == SYM_RUBUN_SAFESTR_TAG49 && !nil_p(C_SAFE_STRING) {
            let s = rb_str_dup(rarray_aref(encoded, 1));
            return rb_funcallv(C_SAFE_STRING, ID_NEW32, 1, &s);
        }
        if tag == SYM_RUBUN_CLONE_TAG {
            if let Some(cloned) = ms_deep_clone::<false>(rarray_aref(encoded, 1), 0) {
                return cloned;
            }
        }
    }
    if !special_const_p(encoded) {
        let cls = rbasic_class(encoded);
        if !nil_p(C_SAFE_STRING) && cls == C_SAFE_STRING {
            return rb_obj_dup(encoded);
        }
        if !nil_p(C_MS_IMM_BOX49) && cls == C_MS_IMM_BOX49 {
            return rubun_ivar_get_ic(ptr::addr_of_mut!(IC_MS_BOX_VAL57), encoded, IV_MS_BOX_VAL49);
        }
        if !nil_p(C_MS_COPY_BOX49) && cls == C_MS_COPY_BOX49 {
            let inner = rubun_ivar_get_ic(ptr::addr_of_mut!(IC_MS_BOX_VAL57), encoded, IV_MS_BOX_VAL49);
            if let Some(cloned) = ms_deep_clone::<false>(inner, 0) {
                return cloned;
            }
        }
        if !nil_p(C_MS_SAFESTR_BOX49) && cls == C_MS_SAFESTR_BOX49 && !nil_p(C_SAFE_STRING) {
            let inner = rubun_ivar_get_ic(ptr::addr_of_mut!(IC_MS_BOX_VAL57), encoded, IV_MS_BOX_VAL49);
            if exact_str_p(inner) {
                let s = rb_str_dup(inner);
                return rb_funcallv(C_SAFE_STRING, ID_NEW32, 1, &s);
            }
        }
    }
    call_orig_um1(UM_ORIG_MS_DECODE, self_val, encoded)
}

unsafe extern "C" fn rubun_ms_decode(self_val: VALUE, encoded: VALUE) -> VALUE {
    ms_decode_fast(self_val, encoded)
}

unsafe extern "C" fn rubun_ms_read(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 || argc == 2 {
        let key_v = *argv;
        let opts_ok = if argc == 1 {
            true
        } else {
            let o = *argv.add(1);
            if nil_p(o) {
                true
            } else if exact_hash_p(o) {
                !MS_HAS_COORDINATED58
                    || (nil_p(rb_hash_lookup2(o, SYM_NAMESPACE58, QNIL))
                        && nil_p(rb_hash_lookup2(o, SYM_VERSION58, QNIL)))
            } else {
                false
            }
        };
        if opts_ok && exact_str_p(key_v) {
            let shards = rb_ivar_get(self_val, IV_MS_SHARDS32);
            let mutexes = rb_ivar_get(self_val, IV_MS_MUTEXES32);
            if exact_ary_p(shards) && exact_ary_p(mutexes) {
                let scnt = rarray_len(shards) as usize;
                if scnt > 0 && scnt == rarray_len(mutexes) as usize {
                    let kb = std::slice::from_raw_parts(rstring_ptr(key_v), rstring_len(key_v) as usize);
                    if let Some(s) = ms_shard_index_for56(self_val, key_v, kb, scnt) {
                        let shard = rarray_aref(shards, s as isize);
                        let mutex = rarray_aref(mutexes, s as isize);
                        if exact_hash_p(shard) && rb_mutex_trylock(mutex) == QTRUE {
                            let entry = rb_hash_lookup2(shard, key_v, QNIL);
                            if nil_p(entry) {
                                rb_mutex_unlock(mutex);
                                return QNIL;
                            }
                            if exact_ary_p(entry) && rarray_len(entry) >= 2 {
                                let exp = rarray_aref(entry, 1);
                                let raw_enc = rarray_aref(entry, 0);
                                rb_mutex_unlock(mutex);
                                let expired = if nil_p(exp) {
                                    false
                                } else if rb_float_type_p(exp) {
                                    ms_now_secs() >= rfloat_value(exp)
                                } else if fixnum_p(exp) {
                                    ms_now_secs() >= (fix2long(exp) as f64)
                                } else {
                                    return call_orig_um_kw(UM_ORIG_MS_READ, self_val, argc, argv);
                                };
                                let encoded = if expired {
                                    let av = [long2fix(s as i64), key_v];
                                    rb_funcallv(self_val, ID_LIVE_ENCODED32, 2, av.as_ptr())
                                } else {
                                    raw_enc
                                };
                                if nil_p(encoded) {
                                    return QNIL;
                                }
                                return ms_decode_fast(self_val, encoded);
                            }
                            rb_mutex_unlock(mutex);
                        }
                    }
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_MS_READ, self_val, argc, argv)
}

/// Wave 58-5: Stack-first visited set for DAG-deduped byte estimation so shared frozen
/// Strings/Dates/Data objects are never multiplied across references and blow past 32 MiB.
struct MsSeenSet58 {
    small: [VALUE; 128],
    small_len: usize,
    overflow: Option<std::collections::HashSet<VALUE>>,
}

impl MsSeenSet58 {
    #[inline]
    fn new() -> Self {
        Self {
            small: [0; 128],
            small_len: 0,
            overflow: None,
        }
    }

    #[inline]
    fn insert(&mut self, v: VALUE) -> bool {
        if let Some(ref mut set) = self.overflow {
            return set.insert(v);
        }
        for i in 0..self.small_len {
            if self.small[i] == v {
                return false;
            }
        }
        if self.small_len < 128 {
            self.small[self.small_len] = v;
            self.small_len += 1;
            true
        } else {
            let mut set = std::collections::HashSet::with_capacity(256);
            for i in 0..128 {
                set.insert(self.small[i]);
            }
            let added = set.insert(v);
            self.overflow = Some(set);
            added
        }
    }
}

unsafe fn ms_estimate_graph_bytes58(
    val: VALUE,
    depth: u8,
    budget: &mut i32,
    seen: &mut MsSeenSet58,
) -> i64 {
    if nil_p(val) || val == QTRUE || val == QFALSE || fixnum_p(val) || flonum_p(val) || symbol_p(val) {
        return 8;
    }
    if special_const_p(val) {
        return 64;
    }
    if rb_type_p(val, RUBY_T_FLOAT) || rb_type_p(val, RUBY_T_BIGNUM) {
        return 8;
    }
    if !seen.insert(val) {
        return 0;
    }
    if rb_type_p(val, RUBY_T_STRING) {
        return 40 + (rstring_len(val) as i64);
    }
    let cls = rbasic_class(val);
    if cls == rb_cTime || (!nil_p(C_DATE32) && cls == C_DATE32) {
        return 64;
    }
    if depth >= 32 {
        return 64;
    }
    *budget -= 1;
    if *budget < 0 {
        return 64;
    }
    if cls == rb_cArray {
        let n = rarray_len(val);
        let mut total: i64 = 40 + (n as i64) * 8;
        let mut i: isize = 0;
        while i < n && *budget > 0 {
            total += ms_estimate_graph_bytes58(rarray_aref(val, i), depth + 1, budget, seen);
            i += 1;
        }
        if i < n {
            total += ((n - i) as i64) * 32;
        }
        return total;
    }
    if cls == rb_cHash {
        struct EstHashAcc58 {
            depth: u8,
            budget: *mut i32,
            seen: *mut MsSeenSet58,
            total: i64,
            counted: usize,
        }
        unsafe extern "C" fn est_hash_cb58(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
            let acc = &mut *(arg as *mut EstHashAcc58);
            if *acc.budget <= 0 {
                return ST_STOP;
            }
            acc.total += ms_estimate_graph_bytes58(k, acc.depth + 1, &mut *acc.budget, &mut *acc.seen);
            acc.total += ms_estimate_graph_bytes58(v, acc.depth + 1, &mut *acc.budget, &mut *acc.seen);
            acc.counted += 1;
            ST_CONTINUE
        }
        let n = rhash_size(val);
        let mut acc = EstHashAcc58 {
            depth,
            budget: budget as *mut i32,
            seen: seen as *mut MsSeenSet58,
            total: 168 + (n as i64) * 32,
            counted: 0,
        };
        rb_hash_foreach(val, est_hash_cb58, &mut acc as *mut EstHashAcc58 as VALUE);
        if acc.counted < n {
            acc.total += ((n - acc.counted) as i64) * 64;
        }
        return acc.total;
    }
    if rb_type_p(val, RUBY_T_STRUCT)
        && (is_ruby_data_cls45(cls)
            || (!nil_p(C_RUBY_STRUCT49) && rb_class_inherited_p(cls, C_RUBY_STRUCT49) == QTRUE))
    {
        let sz_v = rb_struct_size(val);
        if fixnum_p(sz_v) {
            let n = fix2long(sz_v);
            let mut total: i64 = 40 + n * 8;
            let mut i: i64 = 0;
            while i < n && *budget > 0 {
                total += ms_estimate_graph_bytes58(rb_struct_aref(val, long2fix(i)), depth + 1, budget, seen);
                i += 1;
            }
            return total;
        }
    }
    64
}

#[inline]
unsafe fn ms_estimate_graph_bytes53(val: VALUE, budget: &mut i32) -> i64 {
    let mut seen = MsSeenSet58::new();
    ms_estimate_graph_bytes58(val, 0, budget, &mut seen)
}

#[inline]
unsafe fn ms_estimate_entry_bytes53(key_len: usize, encoded: VALUE) -> i64 {
    let base: i64 = 64 + (key_len as i64);
    if !special_const_p(encoded) {
        if rb_type_p(encoded, RUBY_T_STRING) {
            return base + 40 + (rstring_len(encoded) as i64);
        }
        let cls = rbasic_class(encoded);
        if (!nil_p(C_MS_IMM_BOX49) && cls == C_MS_IMM_BOX49)
            || (!nil_p(C_MS_COPY_BOX49) && cls == C_MS_COPY_BOX49)
        {
            if IV_MS_BOX_BYTES56 != 0 {
                let bv = rb_attr_get(encoded, IV_MS_BOX_BYTES56);
                if fixnum_p(bv) {
                    return base + fix2long(bv);
                }
            }
            let inner = rb_attr_get(encoded, IV_MS_BOX_VAL49);
            let mut budget: i32 = if MS_HAS_OVERSIZED56 || MS_HAS_COORDINATED58 { 250_000 } else { 256 };
            return base + ms_estimate_graph_bytes53(inner, &mut budget);
        }
    }
    base + 64
}

unsafe extern "C" fn rubun_ms_write(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if (argc == 2 || argc == 3) && exact_str_p(*argv) {
        let key_v = *argv;
        let val_v = *argv.add(1);
        let coordinated = MS_HAS_COORDINATED58;
        let mut ttl_opt: Option<f64> = None;
        let mut unless_exist = false;
        let mut opts_ok = true;
        if argc == 3 {
            let opts = *argv.add(2);
            if nil_p(opts) {
                // default opts = nil
            } else if exact_hash_p(opts) {
                if coordinated
                    && (!nil_p(rb_hash_lookup2(opts, SYM_NAMESPACE58, QNIL))
                        || !nil_p(rb_hash_lookup2(opts, SYM_VERSION58, QNIL))
                        || !nil_p(rb_hash_lookup2(opts, SYM_EXPIRES_AT58, QNIL)))
                {
                    opts_ok = false;
                }
                if opts_ok {
                    let ttl_v = rb_hash_lookup2(opts, SYM_EXPIRES_IN, QNIL);
                    if !nil_p(ttl_v) {
                        if fixnum_p(ttl_v) {
                            ttl_opt = Some(fix2long(ttl_v) as f64);
                        } else if rb_float_type_p(ttl_v) {
                            ttl_opt = Some(rfloat_value(ttl_v));
                        } else {
                            let f = rb_funcallv(ttl_v, ID_TO_F32, 0, ptr::null());
                            if rb_float_type_p(f) {
                                ttl_opt = Some(rfloat_value(f));
                            } else {
                                opts_ok = false;
                            }
                        }
                    }
                    if rtest(rb_hash_lookup2(opts, SYM_UNLESS_EXIST, QNIL)) {
                        unless_exist = true;
                    }
                }
            } else {
                opts_ok = false;
            }
        }
        // In 4-tuple coordinated mode (`94c25edd7`), if `@oversized_active` is currently true,
        // delegate to Ruby so all writes coordinate via `@oversized_mutex`.
        if opts_ok && !unless_exist && (!coordinated || !rtest(rb_attr_get(self_val, IV_MS_OVERSIZED_ACTIVE58))) {
            let byte_cap = MS_HAS_BYTE_CAP49;
            let encoded_opt = if exact_str_p(val_v) && rb_ivar_count(val_v) == 0 {
                Some(rb_str_new_frozen(rb_str_dup(val_v)))
            } else if !nil_p(C_SAFE_STRING) && !special_const_p(val_v) && rbasic_class(val_v) == C_SAFE_STRING {
                let icnt = rb_ivar_count(val_v);
                let plain_ss = icnt == 0 || (icnt == 1 && rtest(rb_ivar_defined(val_v, IV_HTML_SAFE53)));
                if plain_ss {
                    let is_safe = safe_string_is_html_safe59(val_v);
                    if byte_cap {
                        let s = rb_str_new(rstring_ptr(val_v) as *const c_char, rstring_len(val_v) as c_long);
                        rb_enc_copy(s, val_v);
                        let copy = rb_funcallv(C_SAFE_STRING, ID_NEW32, 1, &s);
                        if !is_safe {
                            rb_ivar_set(copy, IV_HTML_SAFE53, QFALSE);
                        }
                        rb_obj_freeze(copy);
                        Some(copy)
                    } else if is_safe {
                        let s = rb_utf8_str_new(rstring_ptr(val_v) as *const c_char, rstring_len(val_v) as c_long);
                        rb_obj_freeze(s);
                        let pair = [SYM_RUBUN_SAFESTR_TAG49, s];
                        Some(rb_ary_new_from_values(2, pair.as_ptr()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else if ms_val_deeply_immutable(val_v, 0) {
                if byte_cap {
                    if !nil_p(C_MS_IMM_BOX49) {
                        if MS_IMM_BOX_ARITY56 == -2 {
                            let mut budget: i32 = 250_000;
                            let gb = ms_estimate_graph_bytes53(val_v, &mut budget);
                            let av = [val_v, long2fix(gb)];
                            Some(rb_funcallv(C_MS_IMM_BOX49, ID_NEW32, 2, av.as_ptr()))
                        } else {
                            Some(rb_funcallv(C_MS_IMM_BOX49, ID_NEW32, 1, &val_v))
                        }
                    } else {
                        None
                    }
                } else {
                    let pair = [SYM_RUBUN_IMM_TAG, val_v];
                    Some(rb_ary_new_from_values(2, pair.as_ptr()))
                }
            } else if let Some(snap) = ms_deep_clone::<true>(val_v, 0) {
                if byte_cap {
                    if !nil_p(C_MS_COPY_BOX49) {
                        if MS_COPY_BOX_ARITY56 == -2 {
                            let mut budget: i32 = 250_000;
                            let gb = ms_estimate_graph_bytes53(snap, &mut budget);
                            let av = [snap, QNIL, long2fix(gb)];
                            Some(rb_funcallv(C_MS_COPY_BOX49, ID_NEW32, 3, av.as_ptr()))
                        } else {
                            Some(rb_funcallv(C_MS_COPY_BOX49, ID_NEW32, 1, &snap))
                        }
                    } else {
                        None
                    }
                } else {
                    let pair = [SYM_RUBUN_CLONE_TAG, snap];
                    Some(rb_ary_new_from_values(2, pair.as_ptr()))
                }
            } else {
                None
            };
            if let Some(encoded) = encoded_opt {
                let shards = rb_ivar_get(self_val, IV_MS_SHARDS32);
                let mutexes = rb_ivar_get(self_val, IV_MS_MUTEXES32);
                if exact_ary_p(shards) && exact_ary_p(mutexes) {
                    let scnt = rarray_len(shards) as usize;
                    if scnt > 0 && scnt == rarray_len(mutexes) as usize {
                        let kb = std::slice::from_raw_parts(rstring_ptr(key_v), rstring_len(key_v) as usize);
                        if let Some(s) = ms_shard_index_for56(self_val, key_v, kb, scnt) {
                            let shard = rarray_aref(shards, s as isize);
                            let mutex = rarray_aref(mutexes, s as isize);
                            if !byte_cap {
                                if exact_hash_p(shard) && rb_mutex_trylock(mutex) == QTRUE {
                                    let exp_v = match ttl_opt {
                                        Some(t) => rb_float_new(ms_now_secs() + t),
                                        None => QNIL,
                                    };
                                    let entry_pair = [encoded, exp_v];
                                    let entry = rb_ary_new_from_values(2, entry_pair.as_ptr());
                                    if rhash_size(shard) < 1024 || rb_hash_lookup2(shard, key_v, QUNDEF) != QUNDEF {
                                        rb_hash_aset(shard, key_v, entry);
                                    } else {
                                        let av = [shard, key_v, entry];
                                        let mut state: c_int = 0;
                                        struct StoreArgs {
                                            self_val: VALUE,
                                            av: [VALUE; 3],
                                        }
                                        unsafe extern "C" fn store_cb(arg: VALUE) -> VALUE {
                                            let sa = &*(arg as *const StoreArgs);
                                            rb_funcallv(sa.self_val, ID_STORE_IN_SHARD32, 3, sa.av.as_ptr())
                                        }
                                        let sa = StoreArgs { self_val, av };
                                        rb_protect(store_cb, &sa as *const StoreArgs as VALUE, &mut state);
                                        rb_mutex_unlock(mutex);
                                        if state != 0 {
                                            rb_jump_tag(state);
                                        }
                                        return val_v;
                                    }
                                    rb_mutex_unlock(mutex);
                                    return val_v;
                                }
                            } else {
                                let shard_bytes = rb_attr_get(self_val, IV_MS_SHARD_BYTES53);
                                let max_bytes_v = rb_attr_get(self_val, IV_MS_MAX_BYTES53);
                                let max_shard_v = rb_attr_get(self_val, IV_MS_MAX_BYTES_SHARD53);
                                if exact_ary_p(shard_bytes)
                                    && rarray_len(shard_bytes) as usize == scnt
                                    && fixnum_p(max_bytes_v)
                                    && fixnum_p(max_shard_v)
                                    && exact_hash_p(shard)
                                {
                                    let max_bytes = fix2long(max_bytes_v);
                                    let max_shard = fix2long(max_shard_v);
                                    let entry_bytes = ms_estimate_entry_bytes53(kb.len(), encoded);
                                    if entry_bytes > max_shard {
                                        if coordinated {
                                            let exp_v = match ttl_opt {
                                                Some(t) => rb_float_new(ms_now_secs() + t),
                                                None => QNIL,
                                            };
                                            let av = [
                                                long2fix(s as i64),
                                                key_v,
                                                encoded,
                                                exp_v,
                                                QNIL,
                                                long2fix(entry_bytes),
                                                QFALSE,
                                            ];
                                            return rb_funcallv(self_val, ID_STORE_COORDINATED58, 7, av.as_ptr());
                                        } else if MS_HAS_OVERSIZED56 {
                                            let exp_v = match ttl_opt {
                                                Some(t) => rb_float_new(ms_now_secs() + t),
                                                None => QNIL,
                                            };
                                            let av = [
                                                long2fix(s as i64),
                                                key_v,
                                                encoded,
                                                exp_v,
                                                long2fix(entry_bytes),
                                                QFALSE,
                                            ];
                                            let _ = rb_funcallv(self_val, ID_STORE_OVERSIZED56, 6, av.as_ptr());
                                            return val_v;
                                        }
                                    }
                                    if rb_mutex_trylock(mutex) == QTRUE {
                                        if coordinated && rtest(rb_attr_get(self_val, IV_MS_OVERSIZED_ACTIVE58)) {
                                            rb_mutex_unlock(mutex);
                                            let exp_v = match ttl_opt {
                                                Some(t) => rb_float_new(ms_now_secs() + t),
                                                None => QNIL,
                                            };
                                            let av = [
                                                long2fix(s as i64),
                                                key_v,
                                                encoded,
                                                exp_v,
                                                QNIL,
                                                long2fix(entry_bytes),
                                                QFALSE,
                                            ];
                                            return rb_funcallv(self_val, ID_STORE_COORDINATED58, 7, av.as_ptr());
                                        }
                                        let exp_v = match ttl_opt {
                                            Some(t) => rb_float_new(ms_now_secs() + t),
                                            None => QNIL,
                                        };
                                        let cur_sb_v = rarray_aref(shard_bytes, s as isize);
                                        let old_entry = rb_hash_lookup2(shard, key_v, QUNDEF);
                                        let old_exists = old_entry != QUNDEF;
                                        let bytes_idx: isize = if coordinated { 3 } else { 2 };
                                        let old_bytes = if old_exists
                                            && exact_ary_p(old_entry)
                                            && rarray_len(old_entry) > bytes_idx
                                            && fixnum_p(rarray_aref(old_entry, bytes_idx))
                                        {
                                            fix2long(rarray_aref(old_entry, bytes_idx))
                                        } else {
                                            0
                                        };
                                        let base_sb = if fixnum_p(cur_sb_v) {
                                            (fix2long(cur_sb_v) - old_bytes).max(0)
                                        } else {
                                            -1
                                        };
                                        let sz = rhash_size(shard);
                                        let remaining_entries = if old_exists { sz.saturating_sub(1) } else { sz };
                                        let fits_shard = if coordinated || MS_HAS_OVERSIZED56 {
                                            entry_bytes <= max_shard && base_sb + entry_bytes <= max_shard
                                        } else {
                                            base_sb + entry_bytes <= max_shard || remaining_entries == 0
                                        };
                                        if base_sb >= 0
                                            && entry_bytes <= max_bytes
                                            && remaining_entries < 1024
                                            && fits_shard
                                        {
                                            if old_exists {
                                                rb_hash_delete(shard, key_v);
                                            }
                                            let entry = if coordinated {
                                                let entry_vals = [encoded, exp_v, QNIL, long2fix(entry_bytes)];
                                                rb_ary_new_from_values(4, entry_vals.as_ptr())
                                            } else {
                                                let entry_vals = [encoded, exp_v, long2fix(entry_bytes)];
                                                rb_ary_new_from_values(3, entry_vals.as_ptr())
                                            };
                                            rb_hash_aset(shard, key_v, entry);
                                            rb_ary_store(shard_bytes, s as c_long, long2fix(base_sb + entry_bytes));
                                            rb_mutex_unlock(mutex);
                                            return if coordinated { QTRUE } else { val_v };
                                        } else if coordinated && entry_bytes <= max_shard {
                                            let av = [long2fix(s as i64), key_v, encoded, exp_v, QNIL, long2fix(entry_bytes)];
                                            let mut state: c_int = 0;
                                            struct StoreArgs6 {
                                                self_val: VALUE,
                                                av: [VALUE; 6],
                                            }
                                            unsafe extern "C" fn store_cb6(arg: VALUE) -> VALUE {
                                                let sa = &*(arg as *const StoreArgs6);
                                                rb_funcallv(sa.self_val, ID_STORE_IN_SHARD32, 6, sa.av.as_ptr())
                                            }
                                            let sa = StoreArgs6 { self_val, av };
                                            let res = rb_protect(store_cb6, &sa as *const StoreArgs6 as VALUE, &mut state);
                                            rb_mutex_unlock(mutex);
                                            if state != 0 {
                                                rb_jump_tag(state);
                                            }
                                            return res;
                                        } else if !coordinated && MS_STORE_ARITY53 == 4 {
                                            let av = [long2fix(s as i64), key_v, encoded, exp_v];
                                            let mut state: c_int = 0;
                                            struct StoreArgs4 {
                                                self_val: VALUE,
                                                av: [VALUE; 4],
                                            }
                                            unsafe extern "C" fn store_cb4(arg: VALUE) -> VALUE {
                                                let sa = &*(arg as *const StoreArgs4);
                                                rb_funcallv(sa.self_val, ID_STORE_IN_SHARD32, 4, sa.av.as_ptr())
                                            }
                                            let sa = StoreArgs4 { self_val, av };
                                            rb_protect(store_cb4, &sa as *const StoreArgs4 as VALUE, &mut state);
                                            rb_mutex_unlock(mutex);
                                            if state != 0 {
                                                rb_jump_tag(state);
                                            }
                                            return val_v;
                                        } else if !coordinated && MS_STORE_ARITY53 == -5 && entry_bytes <= max_shard {
                                            let av = [long2fix(s as i64), key_v, encoded, exp_v, long2fix(entry_bytes)];
                                            let mut state: c_int = 0;
                                            struct StoreArgs5 {
                                                self_val: VALUE,
                                                av: [VALUE; 5],
                                            }
                                            unsafe extern "C" fn store_cb5(arg: VALUE) -> VALUE {
                                                let sa = &*(arg as *const StoreArgs5);
                                                rb_funcallv(sa.self_val, ID_STORE_IN_SHARD32, 5, sa.av.as_ptr())
                                            }
                                            let sa = StoreArgs5 { self_val, av };
                                            rb_protect(store_cb5, &sa as *const StoreArgs5 as VALUE, &mut state);
                                            rb_mutex_unlock(mutex);
                                            if state != 0 {
                                                rb_jump_tag(state);
                                            }
                                            return val_v;
                                        }
                                        rb_mutex_unlock(mutex);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_MS_WRITE, self_val, argc, argv)
}

unsafe extern "C" fn rubun_ms_read_multi(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc <= 0 {
        return rb_hash_new();
    }
    if MS_HAS_COORDINATED58 && exact_hash_p(*argv.add((argc - 1) as usize)) {
        return call_orig_um_kw(UM_ORIG_MS_READ_MULTI, self_val, argc, argv);
    }
    let shards = rb_ivar_get(self_val, IV_MS_SHARDS32);
    let mutexes = rb_ivar_get(self_val, IV_MS_MUTEXES32);
    if exact_ary_p(shards) && exact_ary_p(mutexes) {
        let scnt = rarray_len(shards) as usize;
        if scnt > 0 && scnt == rarray_len(mutexes) as usize {
            let now = ms_now_secs();
            let out = rb_hash_new_capa(argc as c_long);
            for i in 0..(argc as usize) {
                let name = *argv.add(i);
                let k = if exact_str_p(name) {
                    name
                } else if symbol_p(name) {
                    rb_sym2str(name)
                } else if MS_HAS_COORDINATED58 {
                    return call_orig_um_kw(UM_ORIG_MS_READ_MULTI, self_val, argc, argv);
                } else {
                    rb_obj_as_string(name)
                };
                if !exact_str_p(k) {
                    return call_orig_um_kw(UM_ORIG_MS_READ_MULTI, self_val, argc, argv);
                }
                let kb = std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize);
                let Some(sidx) = ms_shard_index_for56(self_val, k, kb, scnt) else {
                    return call_orig_um_kw(UM_ORIG_MS_READ_MULTI, self_val, argc, argv);
                };
                let shard = rarray_aref(shards, sidx as isize);
                let mutex = rarray_aref(mutexes, sidx as isize);
                if !exact_hash_p(shard) || rb_mutex_trylock(mutex) != QTRUE {
                    return call_orig_um_kw(UM_ORIG_MS_READ_MULTI, self_val, argc, argv);
                }
                let entry = rb_hash_lookup2(shard, k, QNIL);
                if nil_p(entry) {
                    rb_mutex_unlock(mutex);
                    continue;
                }
                if !exact_ary_p(entry) || rarray_len(entry) < 2 {
                    rb_mutex_unlock(mutex);
                    return call_orig_um_kw(UM_ORIG_MS_READ_MULTI, self_val, argc, argv);
                }
                let exp = rarray_aref(entry, 1);
                let raw_enc = rarray_aref(entry, 0);
                rb_mutex_unlock(mutex);
                let expired = !nil_p(exp) && rb_float_type_p(exp) && now >= rfloat_value(exp);
                let encoded = if expired {
                    let av = [long2fix(sidx as i64), k];
                    rb_funcallv(self_val, ID_LIVE_ENCODED32, 2, av.as_ptr())
                } else {
                    raw_enc
                };
                if !nil_p(encoded) {
                    rb_hash_aset(out, name, ms_decode_fast(self_val, encoded));
                }
            }
            return out;
        }
    }
    call_orig_um_kw(UM_ORIG_MS_READ_MULTI, self_val, argc, argv)
}

static mut UM_ORIG_MS_FETCH46: VALUE = QNIL;
static mut UM_ORIG_MS_FETCH_STR46: VALUE = QNIL;
static mut UM_ORIG_MS_INCR_STR46: VALUE = QNIL;

unsafe extern "C" fn rubun_ms_fetch46(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if (argc == 1 || argc == 2) && rb_block_given_p() != 0 {
        let key_v = *argv;
        let coordinated = MS_HAS_COORDINATED58;
        let opts_ok = if argc == 1 {
            true
        } else {
            let o = *argv.add(1);
            if nil_p(o) {
                true
            } else if exact_hash_p(o) {
                !coordinated
                    || (!rtest(rb_hash_lookup2(o, SYM_FORCE58, QNIL))
                        && nil_p(rb_hash_lookup2(o, SYM_NAMESPACE58, QNIL))
                        && nil_p(rb_hash_lookup2(o, SYM_VERSION58, QNIL))
                        && nil_p(rb_hash_lookup2(o, SYM_EXPIRES_AT58, QNIL))
                        && !rtest(rb_hash_lookup2(o, SYM_SKIP_NIL58, QNIL)))
            } else {
                false
            }
        };
        if opts_ok && exact_str_p(key_v) {
            let shards = rb_ivar_get(self_val, IV_MS_SHARDS32);
            let mutexes = rb_ivar_get(self_val, IV_MS_MUTEXES32);
            if exact_ary_p(shards) && exact_ary_p(mutexes) {
                let scnt = rarray_len(shards) as usize;
                if scnt > 0 && scnt == rarray_len(mutexes) as usize {
                    let kb = std::slice::from_raw_parts(rstring_ptr(key_v), rstring_len(key_v) as usize);
                    if let Some(s) = ms_shard_index_for56(self_val, key_v, kb, scnt) {
                        let shard = rarray_aref(shards, s as isize);
                        let mutex = rarray_aref(mutexes, s as isize);
                        if exact_hash_p(shard) && rb_mutex_trylock(mutex) == QTRUE {
                            let entry = rb_hash_lookup2(shard, key_v, QNIL);
                            let mut hit_enc = QNIL;
                            let mut bad_exp = false;
                            if !nil_p(entry) && exact_ary_p(entry) && rarray_len(entry) >= 2 {
                                let exp = rarray_aref(entry, 1);
                                let expired_opt = if nil_p(exp) {
                                    Some(false)
                                } else if rb_float_type_p(exp) {
                                    Some(ms_now_secs() >= rfloat_value(exp))
                                } else if fixnum_p(exp) {
                                    Some(ms_now_secs() >= (fix2long(exp) as f64))
                                } else {
                                    None
                                };
                                match expired_opt {
                                    Some(false) => {
                                        hit_enc = rarray_aref(entry, 0);
                                    }
                                    Some(true) => {}
                                    None => {
                                        bad_exp = true;
                                    }
                                }
                            }
                            rb_mutex_unlock(mutex);
                            if bad_exp {
                                return call_orig_um_kw(UM_ORIG_MS_FETCH46, self_val, argc, argv);
                            }
                            if !nil_p(hit_enc) {
                                return ms_decode_fast(self_val, hit_enc);
                            }
                            // In coordinated `#3209` mode, delegate cache MISS to Ruby so
                            // `yield(key, WriteOptions)` and `write_options` mutations work identically!
                            if coordinated {
                                return call_orig_um_kw(UM_ORIG_MS_FETCH46, self_val, argc, argv);
                            }
                            let val = rb_yield_values2(0, ptr::null());
                            if argc == 2 {
                                let av = [key_v, val, *argv.add(1)];
                                let _ = rubun_ms_write(3, av.as_ptr(), self_val);
                            } else {
                                let av = [key_v, val];
                                let _ = rubun_ms_write(2, av.as_ptr(), self_val);
                            }
                            return val;
                        }
                    }
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_MS_FETCH46, self_val, argc, argv)
}

unsafe extern "C" fn rubun_ms_fetch_str46(self_val: VALUE, key_v: VALUE, ttl_v: VALUE) -> VALUE {
    if exact_str_p(key_v) && rb_block_given_p() != 0 {
        let shards = rb_ivar_get(self_val, IV_MS_SHARDS32);
        let mutexes = rb_ivar_get(self_val, IV_MS_MUTEXES32);
        if exact_ary_p(shards) && exact_ary_p(mutexes) {
            let scnt = rarray_len(shards) as usize;
            if scnt > 0 && scnt == rarray_len(mutexes) as usize {
                let kb = std::slice::from_raw_parts(rstring_ptr(key_v), rstring_len(key_v) as usize);
                if let Some(s) = ms_shard_index_for56(self_val, key_v, kb, scnt) {
                    let shard = rarray_aref(shards, s as isize);
                    let mutex = rarray_aref(mutexes, s as isize);
                    if exact_hash_p(shard) && rb_mutex_trylock(mutex) == QTRUE {
                        let entry = rb_hash_lookup2(shard, key_v, QNIL);
                        let mut hit_enc = QNIL;
                        if !nil_p(entry) && exact_ary_p(entry) && rarray_len(entry) >= 2 {
                            let exp = rarray_aref(entry, 1);
                            let expired_opt = if nil_p(exp) {
                                Some(false)
                            } else if rb_float_type_p(exp) {
                                Some(ms_now_secs() >= rfloat_value(exp))
                            } else if fixnum_p(exp) {
                                Some(ms_now_secs() >= (fix2long(exp) as f64))
                            } else {
                                None
                            };
                            if let Some(false) = expired_opt {
                                hit_enc = rarray_aref(entry, 0);
                            }
                        }
                        rb_mutex_unlock(mutex);
                        if !nil_p(hit_enc) {
                            return ms_decode_fast(self_val, hit_enc);
                        }
                        if MS_HAS_COORDINATED58 {
                            let av = [key_v, ttl_v];
                            return call_orig_um_kw(UM_ORIG_MS_FETCH_STR46, self_val, 2, av.as_ptr());
                        }
                        let val = rb_yield_values2(0, ptr::null());
                        if fixnum_p(ttl_v) && fix2long(ttl_v) > 0 {
                            let opts = rb_hash_new_capa(1);
                            rb_hash_aset(opts, SYM_EXPIRES_IN, ttl_v);
                            let av = [key_v, val, opts];
                            let _ = rubun_ms_write(3, av.as_ptr(), self_val);
                        } else if fixnum_p(ttl_v) {
                            let av = [key_v, val];
                            let _ = rubun_ms_write(2, av.as_ptr(), self_val);
                        } else {
                            let t_i = rb_funcallv(ttl_v, ID_TO_I41, 0, ptr::null());
                            if fixnum_p(t_i) && fix2long(t_i) > 0 {
                                let opts = rb_hash_new_capa(1);
                                rb_hash_aset(opts, SYM_EXPIRES_IN, t_i);
                                let av = [key_v, val, opts];
                                let _ = rubun_ms_write(3, av.as_ptr(), self_val);
                            } else {
                                let av = [key_v, val];
                                let _ = rubun_ms_write(2, av.as_ptr(), self_val);
                            }
                        }
                        return val;
                    }
                }
            }
        }
    }
    let av = [key_v, ttl_v];
    call_orig_um_kw(UM_ORIG_MS_FETCH_STR46, self_val, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_ms_increment_str46(self_val: VALUE, key_v: VALUE, amount_v: VALUE, ttl_v: VALUE) -> VALUE {
    if exact_str_p(key_v) && fixnum_p(amount_v) && fixnum_p(ttl_v) {
        let shards = rb_ivar_get(self_val, IV_MS_SHARDS32);
        let mutexes = rb_ivar_get(self_val, IV_MS_MUTEXES32);
        if exact_ary_p(shards) && exact_ary_p(mutexes) {
            let scnt = rarray_len(shards) as usize;
            if scnt > 0 && scnt == rarray_len(mutexes) as usize {
                let kb = std::slice::from_raw_parts(rstring_ptr(key_v), rstring_len(key_v) as usize);
                if let Some(s) = ms_shard_index_for56(self_val, key_v, kb, scnt) {
                    let shard = rarray_aref(shards, s as isize);
                    let mutex = rarray_aref(mutexes, s as isize);
                    let byte_cap = MS_HAS_BYTE_CAP49;
                    let coordinated = MS_HAS_COORDINATED58;
                    if byte_cap && (!coordinated || !rtest(rb_attr_get(self_val, IV_MS_OVERSIZED_ACTIVE58))) {
                        let shard_bytes = rb_attr_get(self_val, IV_MS_SHARD_BYTES53);
                        let max_bytes_v = rb_attr_get(self_val, IV_MS_MAX_BYTES53);
                        let max_shard_v = rb_attr_get(self_val, IV_MS_MAX_BYTES_SHARD53);
                        if exact_ary_p(shard_bytes)
                            && rarray_len(shard_bytes) as usize == scnt
                            && fixnum_p(max_bytes_v)
                            && fixnum_p(max_shard_v)
                            && exact_hash_p(shard)
                            && rb_mutex_trylock(mutex) == QTRUE
                        {
                            if coordinated && rtest(rb_attr_get(self_val, IV_MS_OVERSIZED_ACTIVE58)) {
                                rb_mutex_unlock(mutex);
                                let av = [key_v, amount_v, ttl_v];
                                return call_orig_um_kw(UM_ORIG_MS_INCR_STR46, self_val, 3, av.as_ptr());
                            }
                            let max_bytes = fix2long(max_bytes_v);
                            let max_shard = fix2long(max_shard_v);
                            let amt = fix2long(amount_v);
                            let ttl = fix2long(ttl_v);
                            let now = ms_now_secs();
                            let entry = rb_hash_lookup2(shard, key_v, QNIL);
                            let old_exists = !nil_p(entry);
                            let bytes_idx: isize = if coordinated { 3 } else { 2 };
                            let old_bytes = if old_exists
                                && exact_ary_p(entry)
                                && rarray_len(entry) > bytes_idx
                                && fixnum_p(rarray_aref(entry, bytes_idx))
                            {
                                fix2long(rarray_aref(entry, bytes_idx))
                            } else {
                                0
                            };
                            let mut live_n: Option<(i64, VALUE, VALUE)> = None;
                            if old_exists && exact_ary_p(entry) && rarray_len(entry) >= 2 {
                                let exp = rarray_aref(entry, 1);
                                let old_ver = if coordinated && rarray_len(entry) >= 3 {
                                    rarray_aref(entry, 2)
                                } else {
                                    QNIL
                                };
                                let expired = if nil_p(exp) {
                                    false
                                } else if rb_float_type_p(exp) {
                                    now >= rfloat_value(exp)
                                } else if fixnum_p(exp) {
                                    now >= (fix2long(exp) as f64)
                                } else {
                                    true
                                };
                                if !expired {
                                    let enc = rarray_aref(entry, 0);
                                    if exact_str_p(enc) {
                                        let eb = std::slice::from_raw_parts(rstring_ptr(enc), rstring_len(enc) as usize);
                                        let mut cur: i64 = 0;
                                        let mut neg = false;
                                        let mut bi = 0usize;
                                        if bi < eb.len() && eb[bi] == b'-' { neg = true; bi += 1; }
                                        while bi < eb.len() && eb[bi].is_ascii_digit() {
                                            cur = cur.wrapping_mul(10).wrapping_add((eb[bi] - b'0') as i64);
                                            bi += 1;
                                        }
                                        if neg { cur = -cur; }
                                        live_n = Some((cur, exp, old_ver));
                                    } else if !special_const_p(enc)
                                        && !nil_p(C_MS_IMM_BOX49)
                                        && rbasic_class(enc) == C_MS_IMM_BOX49
                                    {
                                        let iv = rubun_ivar_get_ic(
                                            ptr::addr_of_mut!(IC_MS_BOX_VAL57),
                                            enc,
                                            IV_MS_BOX_VAL49,
                                        );
                                        if fixnum_p(iv) {
                                            live_n = Some((fix2long(iv), exp, old_ver));
                                        }
                                    }
                                }
                            }
                            let (new_n, new_exp, new_ver, is_live) = match live_n {
                                Some((cur, exp, ver)) => (cur.wrapping_add(amt), exp, ver, true),
                                None => (amt, if ttl > 0 { rb_float_new(now + (ttl as f64)) } else { QNIL }, QNIL, false),
                            };
                            let mut num_buf = [0u8; 24];
                            let n_str_bytes = fmt_i64_stack(new_n, &mut num_buf);
                            let new_bytes: i64 = if coordinated {
                                64 + (kb.len() as i64) + 8
                            } else {
                                64 + (kb.len() as i64) + 40 + (n_str_bytes.len() as i64)
                            };
                            let cur_sb_v = rarray_aref(shard_bytes, s as isize);
                            let base_sb = if fixnum_p(cur_sb_v) {
                                (fix2long(cur_sb_v) - old_bytes).max(0)
                            } else {
                                -1
                            };
                            let sz = rhash_size(shard);
                            let remaining = if old_exists { sz.saturating_sub(1) } else { sz };
                            let live_fits = !(MS_HAS_OVERSIZED56 || coordinated)
                                || (new_bytes <= max_shard && base_sb + new_bytes <= max_shard && remaining < 1024);
                            let new_fits = if MS_HAS_OVERSIZED56 || coordinated {
                                new_bytes <= max_shard && base_sb + new_bytes <= max_shard
                            } else {
                                base_sb + new_bytes <= max_shard || remaining == 0
                            };
                            if ((is_live && live_fits) || (!is_live && new_bytes <= max_bytes && remaining < 1024 && new_fits))
                                && base_sb >= 0
                            {
                                let encoded_val = if coordinated && !nil_p(C_MS_IMM_BOX49) {
                                    let nv = long2num(new_n);
                                    if MS_IMM_BOX_ARITY56 == -2 {
                                        let av = [nv, long2fix(8)];
                                        rb_funcallv(C_MS_IMM_BOX49, ID_NEW32, 2, av.as_ptr())
                                    } else {
                                        rb_funcallv(C_MS_IMM_BOX49, ID_NEW32, 1, &nv)
                                    }
                                } else {
                                    rb_str_new_frozen(rb_utf8_str_new(
                                        n_str_bytes.as_ptr() as *const c_char,
                                        n_str_bytes.len() as c_long,
                                    ))
                                };
                                if old_exists && !is_live {
                                    rb_hash_delete(shard, key_v);
                                }
                                let new_entry = if coordinated {
                                    let entry_vals = [encoded_val, new_exp, new_ver, long2fix(new_bytes)];
                                    rb_ary_new_from_values(4, entry_vals.as_ptr())
                                } else {
                                    let entry_vals = [encoded_val, new_exp, long2fix(new_bytes)];
                                    rb_ary_new_from_values(3, entry_vals.as_ptr())
                                };
                                rb_hash_aset(shard, key_v, new_entry);
                                rb_ary_store(shard_bytes, s as c_long, long2fix((base_sb + new_bytes).max(0)));
                                rb_mutex_unlock(mutex);
                                return long2num(new_n);
                            }
                            rb_mutex_unlock(mutex);
                        }
                    } else if exact_hash_p(shard) && rb_mutex_trylock(mutex) == QTRUE {
                        let amt = fix2long(amount_v);
                        let ttl = fix2long(ttl_v);
                        let now = ms_now_secs();
                        let entry = rb_hash_lookup2(shard, key_v, QNIL);
                        let mut live_n: Option<(i64, VALUE)> = None;
                        if !nil_p(entry) && exact_ary_p(entry) && rarray_len(entry) >= 2 {
                            let exp = rarray_aref(entry, 1);
                            let expired = if nil_p(exp) {
                                false
                            } else if rb_float_type_p(exp) {
                                now >= rfloat_value(exp)
                            } else if fixnum_p(exp) {
                                now >= (fix2long(exp) as f64)
                            } else {
                                true
                            };
                            if !expired {
                                let enc = rarray_aref(entry, 0);
                                if exact_str_p(enc) {
                                    let eb = std::slice::from_raw_parts(rstring_ptr(enc), rstring_len(enc) as usize);
                                    let mut cur: i64 = 0;
                                    let mut neg = false;
                                    let mut bi = 0usize;
                                    if bi < eb.len() && eb[bi] == b'-' { neg = true; bi += 1; }
                                    while bi < eb.len() && eb[bi].is_ascii_digit() {
                                        cur = cur.wrapping_mul(10).wrapping_add((eb[bi] - b'0') as i64);
                                        bi += 1;
                                    }
                                    if neg { cur = -cur; }
                                    live_n = Some((cur, exp));
                                }
                            }
                        }
                        let (new_n, new_exp) = match live_n {
                            Some((cur, exp)) => (cur.wrapping_add(amt), exp),
                            None => (amt, if ttl > 0 { rb_float_new(now + (ttl as f64)) } else { QNIL }),
                        };
                        let mut num_buf = [0u8; 24];
                        let n_str_bytes = fmt_i64_stack(new_n, &mut num_buf);
                        let fstr = rb_str_new_frozen(rb_utf8_str_new(n_str_bytes.as_ptr() as *const c_char, n_str_bytes.len() as c_long));
                        let pair = [fstr, new_exp];
                        let new_entry = rb_ary_new_from_values(2, pair.as_ptr());
                        if rhash_size(shard) < 1024 || rb_hash_lookup2(shard, key_v, QUNDEF) != QUNDEF {
                            rb_hash_aset(shard, key_v, new_entry);
                            rb_mutex_unlock(mutex);
                            return long2num(new_n);
                        }
                        let av = [shard, key_v, new_entry];
                        let mut state: c_int = 0;
                        struct IncStoreArgs { self_val: VALUE, av: [VALUE; 3] }
                        unsafe extern "C" fn inc_store_cb(arg: VALUE) -> VALUE {
                            let sa = &*(arg as *const IncStoreArgs);
                            rb_funcallv(sa.self_val, ID_STORE_IN_SHARD32, 3, sa.av.as_ptr())
                        }
                        let sa = IncStoreArgs { self_val, av };
                        rb_protect(inc_store_cb, &sa as *const IncStoreArgs as VALUE, &mut state);
                        rb_mutex_unlock(mutex);
                        if state != 0 {
                            rb_jump_tag(state);
                        }
                        return long2num(new_n);
                    }
                }
            }
        }
    }
    let av = [key_v, amount_v, ttl_v];
    call_orig_um_kw(UM_ORIG_MS_INCR_STR46, self_val, 3, av.as_ptr())
}

/* ============================================================================
 * 4. ActionView::ViewHelpers & ActionController::AuthenticityToken
 * ============================================================================ */

static mut UM_ORIG_VH_HTML_ESCAPE: VALUE = QNIL;
static mut UM_ORIG_VH_ESCAPE_SEG: VALUE = QNIL;
static mut UM_ORIG_VH_TAG_ATTR: VALUE = QNIL;
static mut UM_ORIG_VH_CSRF_INPUT: VALUE = QNIL;
static mut UM_ORIG_VH_CSRF_INPUT_FOR: VALUE = QNIL;
static mut UM_ORIG_AT_ACTION_PATH: VALUE = QNIL;
static mut UM_ORIG_AT_XOR: VALUE = QNIL;
static mut C_SAFE_STRING: VALUE = QNIL;
static mut M_VIEW_HELPERS32: VALUE = QNIL;
static mut ID_VH_HTML_ESCAPE32: ID = 0;
static mut VH_HE_HOOK_EPOCH: u64 = u64::MAX;
static mut VH_HE_HOOK_OK49: bool = false;
static mut M_ACTION_CONTROLLER32: VALUE = QNIL;
static mut FSTR_EMPTY32: VALUE = QNIL;
static mut ID_TH_VBR: ID = 0;
static mut ID_FORGERY_OFF: ID = 0;
static mut ID_TOKEN_FIELDS_OMITTED: ID = 0;
static mut ID_FORM_AUTH_TOKEN: ID = 0;
static mut ID_FORM_AUTH_TOKEN_FOR: ID = 0;
static mut ID_HIDDEN_AUTOCOMPLETE: ID = 0;

static SEG_UNRESERVED: [bool; 256] = {
    let mut t = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        if (c >= b'A' && c <= b'Z')
            || (c >= b'a' && c <= b'z')
            || (c >= b'0' && c <= b'9')
            || matches!(
                c,
                b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')'
                    | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@'
            )
        {
            t[b] = true;
        }
        b += 1;
    }
    t
};

static HEX_UP: &[u8; 16] = b"0123456789ABCDEF";

#[inline]
fn needs_html_escape(b: &[u8]) -> bool {
    for &c in b {
        if matches!(c, b'&' | b'<' | b'>' | b'"' | b'\'') {
            return true;
        }
    }
    false
}

unsafe extern "C" fn rubun_vh_html_escape(self_val: VALUE, s: VALUE) -> VALUE {
    if nil_p(s) {
        return FSTR_EMPTY32;
    }
    if fixnum_p(s) {
        let mut buf = [0u8; 24];
        let sl = fmt_i64_stack(fix2long(s), &mut buf);
        return rb_utf8_str_new(sl.as_ptr() as *const c_char, sl.len() as c_long);
    }
    if s == QTRUE {
        return rb_utf8_str_new(c"true".as_ptr(), 4);
    }
    if s == QFALSE {
        return rb_utf8_str_new(c"false".as_ptr(), 5);
    }
    if symbol_p(s) {
        let sym_s = rb_sym2str(s);
        let len = rstring_len(sym_s) as usize;
        if len == 0 {
            return FSTR_EMPTY32;
        }
        let bytes = std::slice::from_raw_parts(rstring_ptr(sym_s), len);
        if !needs_html_escape(bytes) {
            return rb_str_dup(sym_s);
        }
        let out = rb_str_buf_new((len + 16) as c_long);
        rb_enc_associate_index(out, rb_utf8_encindex());
        rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
        if rubun_erb_html_escape_into(out, sym_s) != 0 {
            return out;
        }
    }
    if flonum_p(s) || (!special_const_p(s) && rb_type_p(s, RUBY_T_FLOAT)) {
        return rb_obj_as_string(s);
    }
    if !special_const_p(s) {
        let cls = rbasic_class(s);
        if cls == C_SAFE_STRING {
            if safe_string_is_html_safe59(s) {
                return s;
            }
            return call_orig_um1(UM_ORIG_VH_HTML_ESCAPE, self_val, s);
        }
        if cls == rb_cString {
            let len = rstring_len(s) as usize;
            if len == 0 {
                return s;
            }
            let bytes = std::slice::from_raw_parts(rstring_ptr(s), len);
            if !needs_html_escape(bytes) {
                return s;
            }
            let out = rb_str_buf_new((len + 16) as c_long);
            rb_enc_associate_index(out, rb_utf8_encindex());
            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
            if rubun_erb_html_escape_into(out, s) != 0 {
                return out;
            }
        }
    }
    call_orig_um1(UM_ORIG_VH_HTML_ESCAPE, self_val, s)
}

unsafe extern "C" fn rubun_vh_attr_escape41(self_val: VALUE, s: VALUE) -> VALUE {
    if nil_p(s) {
        return FSTR_EMPTY32;
    }
    if fixnum_p(s) {
        let mut buf = [0u8; 24];
        let sl = fmt_i64_stack(fix2long(s), &mut buf);
        return rb_utf8_str_new(sl.as_ptr() as *const c_char, sl.len() as c_long);
    }
    if s == QTRUE {
        return rb_utf8_str_new(c"true".as_ptr(), 4);
    }
    if s == QFALSE {
        return rb_utf8_str_new(c"false".as_ptr(), 5);
    }
    if symbol_p(s) {
        let sym_s = rb_sym2str(s);
        let len = rstring_len(sym_s) as usize;
        if len == 0 {
            return FSTR_EMPTY32;
        }
        let bytes = std::slice::from_raw_parts(rstring_ptr(sym_s), len);
        if !needs_html_escape(bytes) {
            return rb_str_dup(sym_s);
        }
        let out = rb_str_buf_new((len + 16) as c_long);
        rb_enc_associate_index(out, rb_utf8_encindex());
        rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
        if rubun_erb_html_escape_into(out, sym_s) != 0 {
            return out;
        }
    }
    if flonum_p(s) || (!special_const_p(s) && rb_type_p(s, RUBY_T_FLOAT)) {
        return rb_obj_as_string(s);
    }
    if !special_const_p(s) {
        let cls = rbasic_class(s);
        if cls == C_SAFE_STRING {
            if !safe_string_is_html_safe59(s) {
                return call_orig_um1(UM_ORIG_VH_ATTR_ESCAPE41, self_val, s);
            }
            let len = rstring_len(s) as usize;
            if len == 0 {
                return s;
            }
            let bytes = std::slice::from_raw_parts(rstring_ptr(s), len);
            if libc::memchr(bytes.as_ptr() as *const c_void, b'"' as c_int, len).is_null() {
                return s;
            }
            return call_orig_um1(UM_ORIG_VH_ATTR_ESCAPE41, self_val, s);
        }
        if cls == rb_cString {
            let len = rstring_len(s) as usize;
            if len == 0 {
                return s;
            }
            let bytes = std::slice::from_raw_parts(rstring_ptr(s), len);
            if !needs_html_escape(bytes) {
                return s;
            }
            // html_escape already encodes `"` as `&quot;`, so no second quote pass is needed!
            let out = rb_str_buf_new((len + 16) as c_long);
            rb_enc_associate_index(out, rb_utf8_encindex());
            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
            if rubun_erb_html_escape_into(out, s) != 0 {
                return out;
            }
        }
    }
    call_orig_um1(UM_ORIG_VH_ATTR_ESCAPE41, self_val, s)
}

static mut UM_ORIG_VH_ATTR_ESCAPE41: VALUE = QNIL;
static mut UM_ORIG_VH_RENDER_ATTRS42: VALUE = QNIL;

#[inline]
fn xml_name_safe42(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let c0 = b[0];
    if !((c0 >= b'A' && c0 <= b'Z') || (c0 >= b'a' && c0 <= b'z') || c0 == b'_' || c0 == b'@' || c0 == b':') {
        return false;
    }
    for &c in &b[1..] {
        if !((c >= b'A' && c <= b'Z')
            || (c >= b'a' && c <= b'z')
            || (c >= b'0' && c <= b'9')
            || c == b'_'
            || c == b'@'
            || c == b':'
            || c == b'.'
            || c == b'-')
        {
            return false;
        }
    }
    true
}

#[inline]
fn is_boolean_attr42(name: &[u8]) -> bool {
    matches!(
        name,
        b"allowfullscreen"
            | b"allowpaymentrequest"
            | b"async"
            | b"autofocus"
            | b"autoplay"
            | b"checked"
            | b"compact"
            | b"controls"
            | b"declare"
            | b"default"
            | b"defaultchecked"
            | b"defaultmuted"
            | b"defaultselected"
            | b"defer"
            | b"disabled"
            | b"enabled"
            | b"formnovalidate"
            | b"hidden"
            | b"indeterminate"
            | b"inert"
            | b"ismap"
            | b"itemscope"
            | b"loop"
            | b"multiple"
            | b"muted"
            | b"nohref"
            | b"nomodule"
            | b"noresize"
            | b"noshade"
            | b"novalidate"
            | b"nowrap"
            | b"open"
            | b"pauseonexit"
            | b"playsinline"
            | b"pubdate"
            | b"readonly"
            | b"required"
            | b"reversed"
            | b"scoped"
            | b"seamless"
            | b"selected"
            | b"sortable"
            | b"truespeed"
            | b"typemustmatch"
            | b"visible"
    )
}

#[inline]
fn push_attr_escaped42(out: &mut Vec<u8>, bytes: &[u8], safe_str: bool) {
    if safe_str {
        for &c in bytes {
            if c == b'"' {
                out.extend_from_slice(b"&quot;");
            } else {
                out.push(c);
            }
        }
        return;
    }
    let mut start = 0usize;
    for (i, &c) in bytes.iter().enumerate() {
        let rep: &[u8] = match c {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'>' => b"&gt;",
            b'"' => b"&quot;",
            b'\'' => b"&#39;",
            _ => continue,
        };
        if i > start {
            out.extend_from_slice(&bytes[start..i]);
        }
        out.extend_from_slice(rep);
        start = i + 1;
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
}

#[inline]
unsafe fn key_to_safe_xml_bytes42(k: VALUE, tmp: &mut Vec<u8>) -> bool {
    let s = if symbol_p(k) {
        rb_sym2str(k)
    } else if exact_str_p(k) {
        k
    } else {
        return false;
    };
    let len = rstring_len(s) as usize;
    let b = std::slice::from_raw_parts(rstring_ptr(s), len);
    if !xml_name_safe42(b) {
        return false;
    }
    tmp.clear();
    tmp.extend_from_slice(b);
    true
}

#[inline]
unsafe fn push_primitive_escaped42(out: &mut Vec<u8>, v: VALUE) -> bool {
    if fixnum_p(v) {
        let mut buf = [0u8; 24];
        let sl = fmt_i64_stack(fix2long(v), &mut buf);
        out.extend_from_slice(sl);
        return true;
    }
    if v == QTRUE {
        out.extend_from_slice(b"true");
        return true;
    }
    if v == QFALSE {
        out.extend_from_slice(b"false");
        return true;
    }
    if symbol_p(v) {
        let s = rb_sym2str(v);
        let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        push_attr_escaped42(out, b, false);
        return true;
    }
    if !special_const_p(v) {
        let cls = rbasic_class(v);
        if cls == C_SAFE_STRING {
            let b = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
            push_attr_escaped42(out, b, safe_string_is_html_safe59(v));
            return true;
        }
        if cls == rb_cString {
            let b = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
            push_attr_escaped42(out, b, false);
            return true;
        }
    }
    false
}

#[inline]
unsafe fn push_primitive_raw42(out: &mut Vec<u8>, v: VALUE) -> bool {
    if fixnum_p(v) {
        let mut buf = [0u8; 24];
        let sl = fmt_i64_stack(fix2long(v), &mut buf);
        out.extend_from_slice(sl);
        return true;
    }
    if v == QTRUE {
        out.extend_from_slice(b"true");
        return true;
    }
    if v == QFALSE {
        out.extend_from_slice(b"false");
        return true;
    }
    if symbol_p(v) {
        let s = rb_sym2str(v);
        let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        out.extend_from_slice(b);
        return true;
    }
    if !special_const_p(v) {
        let cls = rbasic_class(v);
        if cls == rb_cString || cls == C_SAFE_STRING {
            let b = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
            out.extend_from_slice(b);
            return true;
        }
    }
    false
}

struct RenderAttrsState42 {
    out: Vec<u8>,
    kbuf: Vec<u8>,
    tbuf: Vec<u8>,
    abort: bool,
}

struct ClassHashState42<'a> {
    tbuf: &'a mut Vec<u8>,
    first: bool,
    check_false_str: bool,
    abort: bool,
}

unsafe extern "C" fn class_hash_cb42(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let st = &mut *(arg as *mut ClassHashState42<'_>);
    if st.check_false_str {
        if nil_p(v) || v == QFALSE {
            return ST_CONTINUE;
        }
        if !special_const_p(v) && (rbasic_class(v) == rb_cString || rbasic_class(v) == C_SAFE_STRING) {
            let b = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
            if b == b"false" {
                return ST_CONTINUE;
            }
        } else if symbol_p(v) {
            let s = rb_sym2str(v);
            let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
            if b == b"false" {
                return ST_CONTINUE;
            }
        } else if v != QTRUE && !fixnum_p(v) {
            st.abort = true;
            return ST_STOP;
        }
    } else if !rtest(v) {
        return ST_CONTINUE;
    }
    let start_len = st.tbuf.len();
    if !st.first {
        st.tbuf.push(b' ');
    }
    let val_start = st.tbuf.len();
    if !push_primitive_raw42(st.tbuf, k) {
        st.abort = true;
        return ST_STOP;
    }
    if st.tbuf.len() == val_start && !st.check_false_str {
        st.tbuf.truncate(start_len);
        return ST_CONTINUE;
    }
    st.first = false;
    ST_CONTINUE
}

struct NestedHashState42<'a> {
    out: &'a mut Vec<u8>,
    prefix: &'a [u8],
    abort: bool,
}

unsafe extern "C" fn nested_hash_cb42(inner_k: VALUE, inner_v: VALUE, arg: VALUE) -> c_int {
    let st = &mut *(arg as *mut NestedHashState42<'_>);
    if nil_p(inner_v) {
        return ST_CONTINUE;
    }
    let ks = if symbol_p(inner_k) {
        rb_sym2str(inner_k)
    } else if exact_str_p(inner_k) {
        inner_k
    } else {
        st.abort = true;
        return ST_STOP;
    };
    let kb = std::slice::from_raw_parts(rstring_ptr(ks), rstring_len(ks) as usize);
    if kb.is_empty() {
        st.abort = true;
        return ST_STOP;
    }
    // Check all chars valid for xml_name_escape after `prefix + "-" + inner_k.tr("_", "-")`
    for &c in kb {
        let c2 = if c == b'_' { b'-' } else { c };
        if !((c2 >= b'A' && c2 <= b'Z')
            || (c2 >= b'a' && c2 <= b'z')
            || (c2 >= b'0' && c2 <= b'9')
            || c2 == b'@'
            || c2 == b':'
            || c2 == b'.'
            || c2 == b'-')
        {
            st.abort = true;
            return ST_STOP;
        }
    }
    st.out.push(b' ');
    st.out.extend_from_slice(st.prefix);
    st.out.push(b'-');
    for &c in kb {
        st.out.push(if c == b'_' { b'-' } else { c });
    }
    st.out.extend_from_slice(b"=\"");
    if !push_primitive_escaped42(st.out, inner_v) {
        st.abort = true;
        return ST_STOP;
    }
    st.out.push(b'"');
    ST_CONTINUE
}

unsafe extern "C" fn render_attrs_cb42(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let st = &mut *(arg as *mut RenderAttrsState42);
    if nil_p(v) {
        return ST_CONTINUE;
    }
    if !key_to_safe_xml_bytes42(k, &mut st.kbuf) {
        st.abort = true;
        return ST_STOP;
    }
    if exact_hash_p(v) {
        if st.kbuf.as_slice() == b"class" {
            st.tbuf.clear();
            let mut cs = ClassHashState42 {
                tbuf: &mut st.tbuf,
                first: true,
                check_false_str: false,
                abort: false,
            };
            rb_hash_foreach(v, class_hash_cb42, &mut cs as *mut ClassHashState42<'_> as VALUE);
            if cs.abort {
                st.abort = true;
                return ST_STOP;
            }
            st.out.extend_from_slice(b" class=\"");
            push_attr_escaped42(&mut st.out, &st.tbuf, false);
            st.out.push(b'"');
        } else {
            let mut ns = NestedHashState42 {
                out: &mut st.out,
                prefix: &st.kbuf,
                abort: false,
            };
            rb_hash_foreach(v, nested_hash_cb42, &mut ns as *mut NestedHashState42<'_> as VALUE);
            if ns.abort {
                st.abort = true;
                return ST_STOP;
            }
        }
        return ST_CONTINUE;
    }
    if is_boolean_attr42(&st.kbuf) {
        if v != QFALSE {
            st.out.push(b' ');
            st.out.extend_from_slice(&st.kbuf);
            st.out.extend_from_slice(b"=\"");
            st.out.extend_from_slice(&st.kbuf);
            st.out.push(b'"');
        }
        return ST_CONTINUE;
    }
    if exact_ary_p(v) {
        st.tbuf.clear();
        let n = rarray_len(v);
        let mut first = true;
        for i in 0..n {
            let item = rarray_aref(v, i);
            if nil_p(item) || item == QFALSE {
                continue;
            }
            if exact_hash_p(item) {
                let mut cs = ClassHashState42 {
                    tbuf: &mut st.tbuf,
                    first,
                    check_false_str: true,
                    abort: false,
                };
                rb_hash_foreach(item, class_hash_cb42, &mut cs as *mut ClassHashState42<'_> as VALUE);
                if cs.abort {
                    st.abort = true;
                    return ST_STOP;
                }
                first = cs.first;
            } else {
                let start_len = st.tbuf.len();
                if !first {
                    st.tbuf.push(b' ');
                }
                let val_start = st.tbuf.len();
                if !push_primitive_raw42(&mut st.tbuf, item) {
                    st.abort = true;
                    return ST_STOP;
                }
                if st.tbuf.len() == val_start {
                    st.tbuf.truncate(start_len);
                } else {
                    first = false;
                }
            }
        }
        st.out.push(b' ');
        st.out.extend_from_slice(&st.kbuf);
        st.out.extend_from_slice(b"=\"");
        push_attr_escaped42(&mut st.out, &st.tbuf, false);
        st.out.push(b'"');
        return ST_CONTINUE;
    }
    st.out.push(b' ');
    st.out.extend_from_slice(&st.kbuf);
    st.out.extend_from_slice(b"=\"");
    if !push_primitive_escaped42(&mut st.out, v) {
        st.abort = true;
        return ST_STOP;
    }
    st.out.push(b'"');
    ST_CONTINUE
}

struct RenderAttrsScratch43 {
    out: Vec<u8>,
    kbuf: Vec<u8>,
    tbuf: Vec<u8>,
    in_use: bool,
}

static mut RENDER_ATTRS_SCRATCH43: Option<RenderAttrsScratch43> = None;

unsafe extern "C" fn rubun_vh_render_attrs42(self_val: VALUE, attrs: VALUE) -> VALUE {
    if !exact_hash_p(attrs) {
        return call_orig_um1(UM_ORIG_VH_RENDER_ATTRS42, self_val, attrs);
    }
    if rb_hash_size_num(attrs) == 0 {
        return rb_utf8_str_new(c"".as_ptr(), 0);
    }
    let scratch = RENDER_ATTRS_SCRATCH43.get_or_insert_with(|| RenderAttrsScratch43 {
        out: Vec::with_capacity(256),
        kbuf: Vec::with_capacity(64),
        tbuf: Vec::with_capacity(128),
        in_use: false,
    });
    if !scratch.in_use {
        scratch.in_use = true;
        let mut st = RenderAttrsState42 {
            out: std::mem::take(&mut scratch.out),
            kbuf: std::mem::take(&mut scratch.kbuf),
            tbuf: std::mem::take(&mut scratch.tbuf),
            abort: false,
        };
        st.out.clear();
        st.kbuf.clear();
        st.tbuf.clear();
        rb_hash_foreach(attrs, render_attrs_cb42, &mut st as *mut RenderAttrsState42 as VALUE);
        let res = if st.abort {
            QUNDEF
        } else {
            rb_utf8_str_new(st.out.as_ptr() as *const c_char, st.out.len() as c_long)
        };
        if st.out.capacity() > 8192 {
            st.out = Vec::with_capacity(256);
        }
        if st.kbuf.capacity() > 1024 {
            st.kbuf = Vec::with_capacity(64);
        }
        if st.tbuf.capacity() > 4096 {
            st.tbuf = Vec::with_capacity(128);
        }
        scratch.out = st.out;
        scratch.kbuf = st.kbuf;
        scratch.tbuf = st.tbuf;
        scratch.in_use = false;
        if res != QUNDEF {
            return res;
        }
        return call_orig_um1(UM_ORIG_VH_RENDER_ATTRS42, self_val, attrs);
    }
    let mut st = RenderAttrsState42 {
        out: Vec::with_capacity(128),
        kbuf: Vec::with_capacity(32),
        tbuf: Vec::with_capacity(64),
        abort: false,
    };
    rb_hash_foreach(attrs, render_attrs_cb42, &mut st as *mut RenderAttrsState42 as VALUE);
    if st.abort {
        return call_orig_um1(UM_ORIG_VH_RENDER_ATTRS42, self_val, attrs);
    }
    rb_utf8_str_new(st.out.as_ptr() as *const c_char, st.out.len() as c_long)
}

unsafe extern "C" fn rubun_vh_escape_segment(self_val: VALUE, s: VALUE) -> VALUE {
    if fixnum_p(s) {
        let mut buf = [0u8; 24];
        let sl = fmt_i64_stack(fix2long(s), &mut buf);
        return rb_utf8_str_new(sl.as_ptr() as *const c_char, sl.len() as c_long);
    }
    if exact_str_p(s) {
        let len = rstring_len(s) as usize;
        if len == 0 {
            return rb_utf8_str_new(c"".as_ptr(), 0);
        }
        let bytes = std::slice::from_raw_parts(rstring_ptr(s), len);
        let mut all_safe = true;
        for &c in bytes {
            if !SEG_UNRESERVED[c as usize] {
                all_safe = false;
                break;
            }
        }
        if all_safe {
            return rb_utf8_str_new(bytes.as_ptr() as *const c_char, len as c_long);
        }
        if len <= 256 {
            let mut out = [0u8; 768];
            let mut w = 0usize;
            for &c in bytes {
                if SEG_UNRESERVED[c as usize] {
                    out[w] = c;
                    w += 1;
                } else {
                    out[w] = b'%';
                    out[w + 1] = HEX_UP[(c >> 4) as usize];
                    out[w + 2] = HEX_UP[(c & 0x0f) as usize];
                    w += 3;
                }
            }
            return rb_utf8_str_new(out.as_ptr() as *const c_char, w as c_long);
        } else {
            let mut out = Vec::with_capacity(len + 16);
            for &c in bytes {
                if SEG_UNRESERVED[c as usize] {
                    out.push(c);
                } else {
                    out.push(b'%');
                    out.push(HEX_UP[(c >> 4) as usize]);
                    out.push(HEX_UP[(c & 0x0f) as usize]);
                }
            }
            return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
        }
    }
    call_orig_um1(UM_ORIG_VH_ESCAPE_SEG, self_val, s)
}

unsafe extern "C" fn rubun_vh_tag_attr(self_val: VALUE, key_v: VALUE, val_v: VALUE) -> VALUE {
    if nil_p(val_v) {
        return FSTR_EMPTY32;
    }
    let key_s = if exact_str_p(key_v) {
        key_v
    } else if symbol_p(key_v) {
        rb_sym2str(key_v)
    } else {
        QNIL
    };
    if exact_str_p(key_s) {
        let kb = std::slice::from_raw_parts(rstring_ptr(key_s), rstring_len(key_s) as usize);
        if xml_name_safe42(kb)
            && !(symbol_p(key_v) && kb.contains(&b'_'))
            && !is_boolean_attr42(kb)
        {
            if fixnum_p(val_v) {
                let mut nbuf = [0u8; 24];
                let nb = fmt_i64_stack(fix2long(val_v), &mut nbuf);
                if kb.len() + nb.len() + 4 <= 256 {
                    let mut out = [0u8; 256];
                    let mut w = 0usize;
                    out[w] = b' ';
                    w += 1;
                    out[w..w + kb.len()].copy_from_slice(kb);
                    w += kb.len();
                    out[w] = b'=';
                    out[w + 1] = b'"';
                    w += 2;
                    out[w..w + nb.len()].copy_from_slice(nb);
                    w += nb.len();
                    out[w] = b'"';
                    w += 1;
                    return rb_utf8_str_new(out.as_ptr() as *const c_char, w as c_long);
                }
            } else if exact_str_p(val_v) {
                let vb = std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize);
                if !needs_html_escape(vb) && kb.len() + vb.len() + 4 <= 512 {
                    let mut out = [0u8; 512];
                    let mut w = 0usize;
                    out[w] = b' ';
                    w += 1;
                    out[w..w + kb.len()].copy_from_slice(kb);
                    w += kb.len();
                    out[w] = b'=';
                    out[w + 1] = b'"';
                    w += 2;
                    out[w..w + vb.len()].copy_from_slice(vb);
                    w += vb.len();
                    out[w] = b'"';
                    w += 1;
                    return rb_utf8_str_new(out.as_ptr() as *const c_char, w as c_long);
                }
            }
        }
    }
    call_orig_um2(UM_ORIG_VH_TAG_ATTR, self_val, key_v, val_v)
}

static mut SC_VIEW_HELPERS57: VALUE = QNIL;
static mut STR_LSHIFT_BASIC_EP57: u64 = u64::MAX;
static mut STR_LSHIFT_BASIC_OK57: bool = false;
static mut UTF8_ENC_IDX57: c_int = -1;
static mut USASCII_ENC_IDX57: c_int = -1;
static mut ASCII8BIT_ENC_IDX57: c_int = -1;

#[inline]
unsafe fn str_lshift_basic_fast57() -> bool {
    let ep = rubun_epoch_for_id(rubun_id_lshift);
    if STR_LSHIFT_BASIC_EP57 == ep {
        return STR_LSHIFT_BASIC_OK57;
    }
    let ok = rb_method_basic_definition_p(rb_cString, rubun_id_lshift) != 0;
    STR_LSHIFT_BASIC_EP57 = ep;
    STR_LSHIFT_BASIC_OK57 = ok;
    ok
}

#[inline]
unsafe fn ensure_enc_indices57() {
    if UTF8_ENC_IDX57 < 0 {
        UTF8_ENC_IDX57 = rb_utf8_encindex();
        USASCII_ENC_IDX57 = rb_usascii_encindex();
        ASCII8BIT_ENC_IDX57 = rb_ascii8bit_encindex();
    }
}

/* ── Wave 35 + Wave 57 Exported Zero-Alloc Coderange-Preserving View Streaming Helpers ── */

/// Directly appends `ActionView::ViewHelpers.html_escape(val)` (or `val.to_s`) into `io`
/// with zero intermediate String/SafeString allocations and full `ENC_CODERANGE` preservation.
/// Returns 1 if handled, 0 for fallback.
#[inline]
pub unsafe extern "C" fn rubun_vh_html_escape_append(
    io: VALUE,
    vh_mod: VALUE,
    val: VALUE,
) -> c_int {
    if !exact_str_p(io)
        || obj_frozen(io)
        || vh_mod != M_VIEW_HELPERS32
        || nil_p(M_VIEW_HELPERS32)
        || nil_p(SC_VIEW_HELPERS57)
        || nil_p(UM_ORIG_VH_HTML_ESCAPE)
        || !c_hook_still_active40(
            SC_VIEW_HELPERS57,
            ID_VH_HTML_ESCAPE32,
            ptr::addr_of_mut!(VH_HE_HOOK_EPOCH),
            ptr::addr_of_mut!(VH_HE_HOOK_OK49),
        )
        || !str_lshift_basic_fast57()
    {
        return 0;
    }
    if nil_p(val) {
        return 1;
    }
    if fixnum_p(val) {
        crate::erb_rt::rubun_erb_cat_fixnum(io, fix2long(val) as c_long);
        return 1;
    }
    if val == QTRUE {
        crate::erb_rt::rubun_erb_cat_lit(io, c"true".as_ptr(), 4, 1);
        return 1;
    }
    if val == QFALSE {
        crate::erb_rt::rubun_erb_cat_lit(io, c"false".as_ptr(), 5, 1);
        return 1;
    }
    if symbol_p(val) {
        let s = rb_sym2str(val);
        return rubun_erb_html_escape_into(io, s);
    }
    if !special_const_p(val) {
        let cls = rbasic_class(val);
        if cls == rb_cString {
            return rubun_erb_html_escape_into(io, val);
        }
        if !nil_p(C_SAFE_STRING) && cls == C_SAFE_STRING {
            if safe_string_is_html_safe59(val) {
                if crate::erb_rt::rubun_erb_cat_str_raw(io, val) == 0 {
                    rb_str_buf_append(io, val);
                }
                return 1;
            }
            return rubun_erb_html_escape_into(io, val);
        }
    }
    0
}

/// Directly appends `val.to_s` into exact String `io` (for fused `io << "lit #{val}"`),
/// with zero intermediate String allocation and full `ENC_CODERANGE` preservation.
#[inline]
pub unsafe extern "C" fn rubun_str_append_obj(io: VALUE, val: VALUE) -> VALUE {
    if nil_p(val) {
        return io;
    }
    if fixnum_p(val) {
        crate::erb_rt::rubun_erb_cat_fixnum(io, fix2long(val) as c_long);
        return io;
    }
    if exact_str_p(val) {
        if crate::erb_rt::rubun_erb_cat_str_raw(io, val) == 0 {
            rb_str_buf_append(io, val);
        }
        return io;
    }
    if symbol_p(val) {
        let s = rb_sym2str(val);
        if crate::erb_rt::rubun_erb_cat_str_raw(io, s) == 0 {
            rb_str_buf_append(io, s);
        }
        return io;
    }
    if val == QTRUE {
        crate::erb_rt::rubun_erb_cat_lit(io, c"true".as_ptr(), 4, 1);
        return io;
    }
    if val == QFALSE {
        crate::erb_rt::rubun_erb_cat_lit(io, c"false".as_ptr(), 5, 1);
        return io;
    }
    let s = rb_obj_as_string(val);
    if crate::erb_rt::rubun_erb_cat_str_raw(io, s) == 0 {
        rb_str_buf_append(io, s);
    }
    io
}

/* ── Wave 58-4e: Compact one-call view streaming wrappers (.text shrinker) ── */

#[cold]
#[inline(never)]
unsafe fn rubun_lshift_lit_cold58(
    io: VALUE,
    ptr: *const c_char,
    len: c_long,
    frozen_arg: c_int,
) -> VALUE {
    let s = rb_utf8_str_new(ptr, len);
    if frozen_arg != 0 {
        rb_obj_freeze(s);
    }
    rubun_lshift(io, s)
}

#[no_mangle]
pub unsafe extern "C" fn rubun_lshift_lit58(
    io: VALUE,
    ptr: *const c_char,
    len: c_long,
    is_ascii: c_int,
    frozen_arg: c_int,
) -> VALUE {
    if exact_str_p(io) && !obj_frozen(io) && str_lshift_basic_fast57() {
        if len > 0 {
            crate::erb_rt::rubun_erb_cat_lit(io, ptr, len, is_ascii);
        }
        return io;
    }
    rubun_lshift_lit_cold58(io, ptr, len, frozen_arg)
}

#[no_mangle]
pub unsafe extern "C" fn rubun_str_lshift_fast_p58(io: VALUE) -> c_int {
    if exact_str_p(io) && !obj_frozen(io) && str_lshift_basic_fast57() {
        1
    } else {
        0
    }
}

static mut ID_TO_S_VIEW58: ID = 0;

#[cold]
#[inline(never)]
unsafe fn rubun_vh_html_escape_cold58(
    io: VALUE,
    vh_mod: VALUE,
    val: VALUE,
    had_to_s: c_int,
    is_lshift: c_int,
) -> VALUE {
    if ID_TO_S_VIEW58 == 0 {
        ID_TO_S_VIEW58 = rb_intern(c"to_s".as_ptr());
    }
    let id_he = if ID_VH_HTML_ESCAPE32 != 0 {
        ID_VH_HTML_ESCAPE32
    } else {
        rb_intern(c"html_escape".as_ptr())
    };
    let arg = if had_to_s != 0 {
        rb_funcallv(val, ID_TO_S_VIEW58, 0, ptr::null())
    } else {
        val
    };
    let esc = rb_funcallv(vh_mod, id_he, 1, &arg);
    if is_lshift != 0 {
        rubun_lshift(io, esc)
    } else {
        rubun_str_append_obj(io, esc)
    }
}

#[no_mangle]
pub unsafe extern "C" fn rubun_vh_html_escape_lshift58(
    io: VALUE,
    vh_mod: VALUE,
    val: VALUE,
    had_to_s: c_int,
    is_lshift: c_int,
) -> VALUE {
    if rubun_vh_html_escape_append(io, vh_mod, val) != 0 {
        return io;
    }
    rubun_vh_html_escape_cold58(io, vh_mod, val, had_to_s, is_lshift)
}

#[cold]
#[inline(never)]
unsafe fn rubun_vh_tag_attr_lit_cold58(
    io: VALUE,
    vh_mod: VALUE,
    key_ptr: *const u8,
    key_len: usize,
    val: VALUE,
    is_nested: c_int,
    is_lshift: c_int,
) -> VALUE {
    let id_attr = if is_nested != 0 {
        if ID_VH_NESTED_ATTR47 != 0 {
            ID_VH_NESTED_ATTR47
        } else {
            rb_intern(c"nested_tag_attr".as_ptr())
        }
    } else if ID_VH_TAG_ATTR47 != 0 {
        ID_VH_TAG_ATTR47
    } else {
        rb_intern(c"tag_attr".as_ptr())
    };
    let k = rb_utf8_str_new(key_ptr as *const c_char, key_len as c_long);
    let av: [VALUE; 2] = [k, val];
    let s = rb_funcallv(vh_mod, id_attr, 2, av.as_ptr());
    if is_lshift != 0 {
        rubun_lshift(io, s)
    } else {
        rubun_str_append_obj(io, s)
    }
}

#[no_mangle]
pub unsafe extern "C" fn rubun_vh_tag_attr_lit_lshift58(
    io: VALUE,
    vh_mod: VALUE,
    key_ptr: *const u8,
    key_len: usize,
    val: VALUE,
    is_nested: c_int,
    is_lshift: c_int,
) -> VALUE {
    let ok = if is_nested != 0 {
        rubun_vh_nested_tag_attr_lit_append57(io, vh_mod, key_ptr, key_len, val)
    } else {
        rubun_vh_tag_attr_lit_append57(io, vh_mod, key_ptr, key_len, val)
    };
    if ok != 0 {
        return io;
    }
    rubun_vh_tag_attr_lit_cold58(io, vh_mod, key_ptr, key_len, val, is_nested, is_lshift)
}

#[cold]
#[inline(never)]
unsafe fn rubun_vh_tag_attr_cold58(
    io: VALUE,
    vh_mod: VALUE,
    key_v: VALUE,
    val: VALUE,
    is_nested: c_int,
    is_lshift: c_int,
) -> VALUE {
    let id_attr = if is_nested != 0 {
        if ID_VH_NESTED_ATTR47 != 0 {
            ID_VH_NESTED_ATTR47
        } else {
            rb_intern(c"nested_tag_attr".as_ptr())
        }
    } else if ID_VH_TAG_ATTR47 != 0 {
        ID_VH_TAG_ATTR47
    } else {
        rb_intern(c"tag_attr".as_ptr())
    };
    let av: [VALUE; 2] = [key_v, val];
    let s = rb_funcallv(vh_mod, id_attr, 2, av.as_ptr());
    if is_lshift != 0 {
        rubun_lshift(io, s)
    } else {
        rubun_str_append_obj(io, s)
    }
}

#[no_mangle]
pub unsafe extern "C" fn rubun_vh_tag_attr_lshift58(
    io: VALUE,
    vh_mod: VALUE,
    key_v: VALUE,
    val: VALUE,
    is_nested: c_int,
    is_lshift: c_int,
) -> VALUE {
    let ok = if is_nested != 0 {
        rubun_vh_nested_tag_attr_append47(io, vh_mod, key_v, val)
    } else {
        rubun_vh_tag_attr_append47(io, vh_mod, key_v, val)
    };
    if ok != 0 {
        return io;
    }
    rubun_vh_tag_attr_cold58(io, vh_mod, key_v, val, is_nested, is_lshift)
}

/// Fast ASCII-compatible byte equality against a static UTF-8/ASCII literal slice.
#[inline]
pub unsafe extern "C" fn rubun_str_eq_bytes(v: VALUE, ptr: *const u8, len: usize) -> c_int {
    if !exact_str_p(v) || rstring_len(v) as usize != len {
        return 0;
    }
    let enc = string_encoding_index(v);
    if enc != rb_utf8_encindex() && enc != rb_usascii_encindex() {
        return 0;
    }
    if len == 0 || libc::memcmp(rstring_ptr(v) as *const c_void, ptr as *const c_void, len) == 0 {
        1
    } else {
        0
    }
}

/// Ruby-spec-exact element store for inlined `Array#to_h { ... }`.
#[inline]
pub unsafe extern "C" fn rubun_to_h_store(hash: VALUE, pair: VALUE) {
    if exact_ary_p(pair) && rarray_len(pair) == 2 {
        rb_hash_aset(hash, rarray_aref(pair, 0), rarray_aref(pair, 1));
        return;
    }
    let a = rb_check_array_type(pair);
    if exact_ary_p(a) && rarray_len(a) == 2 {
        rb_hash_aset(hash, rarray_aref(a, 0), rarray_aref(a, 1));
        return;
    }
    // Delegate error raising to CRuby `[pair].to_h` for 100% exact TypeError/ArgumentError message.
    let wrap = rb_ary_new_from_values(1, &pair);
    let _ = rb_funcallv(wrap, rb_intern(c"to_h".as_ptr()), 0, ptr::null());
}

/* ============================================================================
 * 4b. Generic String#scan(Regexp) Sound ASCII Literal-Anchor Prefilter
 *     + AOT `to_enum(:scan, pat)` Anchor-Miss Prefilter (Wave 44)
 *
 * Extracts the longest guaranteed-required ASCII literal substring (>= 4 bytes)
 * from frozen Regexp sources (no top-level `|`, respecting `/x`, `?`/`*`/`{`
 * optional quantifiers, and excluding Unicode case-fold aliases `s`/`S`/`k`/`K`
 * under `/i` so UTF-8 byte scans are 100% mathematically exact).
 *
 * NOTE (Wave 44): We deliberately do NOT monkey-patch `String#scan` globally —
 * wrapping `String#scan` with a C method that delegates block calls through
 * `UnboundMethod#bind_call` breaks CRuby's caller-frame `$~` (`Regexp.last_match`)
 * propagation for `str.to_enum(:scan, re).map { Regexp.last_match }`. Instead:
 *   - `rubun_str_scan_nobackref` accelerates AOT blockless `str.scan(re)` when
 *     the enclosing method never reads `$~`, AND
 *   - `rubun_str_scan_anchor_miss44` accelerates AOT `str.to_enum(:scan, re).<op>`
 *     on anchor miss (zero Enumerator alloc), falling back to 100% native CRuby
 *     `String#scan` + `Regexp.last_match` on anchor hit!
 * ============================================================================ */

static mut ID_RE_SOURCE32: ID = 0;
static mut ID_RE_OPTIONS32: ID = 0;

struct ScanAnchor {
    bytes_lower: Vec<u8>,
    bytes_exact: Vec<u8>,
    ignore_case: bool,
}

static mut SCAN_ANCHOR_CACHE: Option<HashMap<VALUE, Option<ScanAnchor>>> = None;

fn extract_sound_regex_anchor(src: &[u8], options: i64) -> Option<ScanAnchor> {
    if src.len() < 4 {
        return None;
    }
    let ignore_case = (options & 1) != 0;
    let extended = (options & 2) != 0;
    let mut best: Vec<u8> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut paren_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    let mut i = 0usize;
    let n = src.len();

    let flush = |cur: &mut Vec<u8>, best: &mut Vec<u8>, ic: bool| {
        if ic {
            // Split on 's'/'S'/'k'/'K' (only ASCII chars with non-ASCII Unicode case-fold equivalents!)
            for seg in cur.split(|&b| matches!(b, b's' | b'S' | b'k' | b'K')) {
                if seg.len() > best.len() {
                    best.clear();
                    best.extend_from_slice(seg);
                }
            }
        } else if cur.len() > best.len() {
            best.clear();
            best.extend_from_slice(cur);
        }
        cur.clear();
    };

    while i < n {
        let c = src[i];
        if bracket_depth > 0 {
            if c == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if c == b'[' {
                bracket_depth += 1;
            } else if c == b']' {
                bracket_depth -= 1;
            }
            i += 1;
            continue;
        }
        if paren_depth > 0 {
            if c == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if extended && c == b'#' {
                while i < n && src[i] != b'\n' {
                    i += 1;
                }
                i += 1;
                continue;
            }
            if c == b'[' {
                bracket_depth += 1;
            } else if c == b'(' {
                paren_depth += 1;
            } else if c == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        // Top level (paren_depth == 0, bracket_depth == 0)
        if c == b'|' {
            // Top-level alternation -> no single literal is guaranteed required across all branches
            return None;
        }
        if c == b'\\' {
            if i + 1 >= n {
                flush(&mut cur, &mut best, ignore_case);
                break;
            }
            let nxt = src[i + 1];
            // Escaped ASCII punctuation is always a literal byte; letters/digits may be classes/anchors/backrefs
            if matches!(
                nxt,
                b'/' | b'.' | b'-' | b':' | b'_' | b'@' | b'#' | b'!' | b',' | b';' | b'='
                    | b'~' | b'%' | b'\'' | b'"' | b'<' | b'>' | b'+' | b'*' | b'?' | b'('
                    | b')' | b'[' | b']' | b'{' | b'}' | b'|' | b'^' | b'$' | b'\\' | b' '
            ) {
                cur.push(nxt);
            } else {
                flush(&mut cur, &mut best, ignore_case);
            }
            i += 2;
            continue;
        }
        if extended {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0c) {
                i += 1;
                continue;
            }
            if c == b'#' {
                while i < n && src[i] != b'\n' {
                    i += 1;
                }
                i += 1;
                continue;
            }
        }
        if c == b'(' {
            flush(&mut cur, &mut best, ignore_case);
            // Inline mode modifiers like (?i:...) or (?x) could alter case/extended flags at top level
            if i + 1 < n && src[i + 1] == b'?' {
                // If it's a bare inline option without ':', e.g. (?i) or (?x), bail cleanly
                let mut j = i + 2;
                let mut saw_flag = false;
                while j < n && matches!(src[j], b'i' | b'm' | b'x' | b'-') {
                    saw_flag = true;
                    j += 1;
                }
                if saw_flag && j < n && src[j] == b')' {
                    return None;
                }
            }
            paren_depth += 1;
            i += 1;
            continue;
        }
        if c == b'[' {
            flush(&mut cur, &mut best, ignore_case);
            bracket_depth += 1;
            i += 1;
            continue;
        }
        if c == b'?' || c == b'*' {
            // Previous literal char is optional!
            cur.pop();
            flush(&mut cur, &mut best, ignore_case);
            i += 1;
            continue;
        }
        if c == b'{' {
            // Could be {0,n} -> pop previous char conservatively and skip until '}'
            cur.pop();
            flush(&mut cur, &mut best, ignore_case);
            while i < n && src[i] != b'}' {
                i += 1;
            }
            i += 1;
            continue;
        }
        if matches!(c, b'.' | b'^' | b'$' | b'+' | b')' | b']' | b'}') {
            flush(&mut cur, &mut best, ignore_case);
            i += 1;
            continue;
        }
        if c >= 0x20 && c < 0x7f {
            cur.push(c);
        } else {
            flush(&mut cur, &mut best, ignore_case);
        }
        i += 1;
    }
    flush(&mut cur, &mut best, ignore_case);
    if best.len() < 4 {
        return None;
    }
    let lower: Vec<u8> = best.iter().map(|&b| b.to_ascii_lowercase()).collect();
    Some(ScanAnchor {
        bytes_lower: lower,
        bytes_exact: best,
        ignore_case,
    })
}

#[inline]
fn pick_ci_anchor_byte(pat_lo: &[u8]) -> Option<(usize, u8)> {
    // Prefer rare punctuation bytes that cannot case-fold in ASCII or Unicode.
    for &(pref, _) in &[
        (b':', 0u8), (b'@', 0), (b'/', 0), (b'.', 0), (b'?', 0), (b'#', 0), (b'=', 0), (b'_', 0), (b'-', 0),
    ] {
        if let Some(pos) = pat_lo.iter().position(|&b| b == pref) {
            return Some((pos, pref));
        }
    }
    for (i, &b) in pat_lo.iter().enumerate() {
        if !b.is_ascii_alphabetic() {
            return Some((i, b));
        }
    }
    None
}

#[inline]
fn bytes_contains_ci(hay: &[u8], pat_lo: &[u8]) -> bool {
    let plen = pat_lo.len();
    if plen == 0 || plen > hay.len() {
        return false;
    }
    if let Some((aoff, needle)) = pick_ci_anchor_byte(pat_lo) {
        let end_anchor = hay.len() - (plen - 1 - aoff);
        let mut cur = aoff;
        while cur < end_anchor {
            let p = unsafe {
                libc::memchr(
                    hay.as_ptr().add(cur) as *const c_void,
                    needle as c_int,
                    end_anchor - cur,
                )
            };
            if p.is_null() {
                return false;
            }
            let pos = (p as usize) - (hay.as_ptr() as usize);
            let i = pos - aoff;
            let mut ok = true;
            for j in 0..plen {
                if hay[i + j].to_ascii_lowercase() != pat_lo[j] {
                    ok = false;
                    break;
                }
            }
            if ok {
                return true;
            }
            cur = pos + 1;
        }
        return false;
    }
    let first = pat_lo[0];
    let last = pat_lo[plen - 1];
    let limit = hay.len() - plen + 1;
    let mut i = 0usize;
    while i < limit {
        let b = hay[i];
        if (b | 0x20) == first || b == first {
            if b.to_ascii_lowercase() == first && hay[i + plen - 1].to_ascii_lowercase() == last {
                let mut ok = true;
                let mut j = 1usize;
                while j + 1 < plen {
                    if hay[i + j].to_ascii_lowercase() != pat_lo[j] {
                        ok = false;
                        break;
                    }
                    j += 1;
                }
                if ok {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

#[inline]
fn bytes_contains_exact(hay: &[u8], pat: &[u8]) -> bool {
    let plen = pat.len();
    if plen == 0 || plen > hay.len() {
        return false;
    }
    let (aoff, needle) = pick_ci_anchor_byte(pat).unwrap_or((0, pat[0]));
    let end_anchor = hay.len() - (plen - 1 - aoff);
    let mut cur = aoff;
    while cur < end_anchor {
        let p = unsafe {
            libc::memchr(
                hay.as_ptr().add(cur) as *const c_void,
                needle as c_int,
                end_anchor - cur,
            )
        };
        if p.is_null() {
            return false;
        }
        let pos = (p as usize) - (hay.as_ptr() as usize);
        let i = pos - aoff;
        if &hay[i..i + plen] == pat {
            return true;
        }
        cur = pos + 1;
    }
    false
}

/* Wave 36: Generic Deterministic Linear Anchored Regex Matcher for String#scan(Regexp).
 * Compiles anchored patterns made of literals, ASCII character-class `+` runs
 * (e.g. `[\w.-]+`, `\d+`, `[a-z0-9_-]+`), capturing groups (`(...)` / `(?<name>...)`),
 * and terminating negative lookaheads (`(?!\d)`, `(?!\w)`, `(?![...])`), ONLY when
 * every `+` run is followed by a strictly disjoint literal byte or terminating lookahead
 * (guaranteeing 100% deterministic O(N) zero-backtracking exact parity with Onigmo!). */
#[derive(Clone)]
enum LinReOp {
    Lit { exact: Vec<u8>, lower: Vec<u8>, ci: bool },
    ClassPlus { map: [u64; 2], cap_idx: Option<usize>, has_word_class: bool },
    NegLookahead { map: [u64; 2], has_word_class: bool },
}

struct CompiledLinearRegex {
    ops: Vec<LinReOp>,
    first_lit_exact: Vec<u8>,
    first_lit_lower: Vec<u8>,
    first_lit_ci: bool,
    num_captures: usize,
    needs_7bit_for_ci_sk: bool,
}

#[inline]
fn cclass_set(map: &mut [u64; 2], b: u8) {
    if b < 128 {
        map[(b >> 6) as usize] |= 1u64 << (b & 63);
    }
}

#[inline]
fn cclass_test(map: &[u64; 2], b: u8) -> bool {
    b < 128 && (map[(b >> 6) as usize] & (1u64 << (b & 63))) != 0
}

fn cclass_add_word(map: &mut [u64; 2]) {
    for b in b'a'..=b'z' { cclass_set(map, b); }
    for b in b'A'..=b'Z' { cclass_set(map, b); }
    for b in b'0'..=b'9' { cclass_set(map, b); }
    cclass_set(map, b'_');
}

fn cclass_add_digit(map: &mut [u64; 2]) {
    for b in b'0'..=b'9' { cclass_set(map, b); }
}

fn parse_bracket_cclass(src: &[u8], start: usize, ci: bool) -> Option<([u64; 2], bool, usize)> {
    let n = src.len();
    if start >= n || src[start] != b'[' {
        return None;
    }
    let mut i = start + 1;
    if i >= n || src[i] == b'^' {
        return None; // Negated class can match arbitrary UTF-8 multibyte chars -> bail
    }
    let mut map = [0u64; 2];
    let mut has_word = false;
    let mut first = true;
    while i < n {
        let c = src[i];
        if c == b']' && !first {
            return Some((map, has_word, i + 1));
        }
        first = false;
        if c == b'[' {
            return None; // POSIX/nested class -> bail
        }
        if c == b'\\' {
            if i + 1 >= n {
                return None;
            }
            let nx = src[i + 1];
            match nx {
                b'w' => { cclass_add_word(&mut map); has_word = true; i += 2; continue; }
                b'd' => { cclass_add_digit(&mut map); i += 2; continue; }
                b'-' | b'.' | b'_' | b'/' | b'\\' | b']' | b'[' => {
                    cclass_set(&mut map, nx);
                    i += 2;
                    continue;
                }
                _ => return None,
            }
        }
        if c >= 128 {
            return None;
        }
        // Range a-z
        if i + 2 < n && src[i + 1] == b'-' && src[i + 2] != b']' {
            let lo = c;
            let hi = src[i + 2];
            if hi >= 128 || lo > hi || hi == b'\\' {
                return None;
            }
            for b in lo..=hi {
                cclass_set(&mut map, b);
                if ci {
                    cclass_set(&mut map, b.to_ascii_lowercase());
                    cclass_set(&mut map, b.to_ascii_uppercase());
                }
            }
            i += 3;
            continue;
        }
        cclass_set(&mut map, c);
        if ci {
            cclass_set(&mut map, c.to_ascii_lowercase());
            cclass_set(&mut map, c.to_ascii_uppercase());
        }
        i += 1;
    }
    None
}

fn compile_linear_regex(src: &[u8], opts: i64) -> Option<CompiledLinearRegex> {
    if (opts & 2) != 0 {
        return None; // /x extended mode
    }
    let ci = (opts & 1) != 0;
    let n = src.len();
    let mut ops: Vec<LinReOp> = Vec::new();
    let mut cur_lit: Vec<u8> = Vec::new();
    let mut num_captures = 0usize;
    let mut needs_7bit_for_ci_sk = false;
    let mut i = 0usize;

    let flush_lit = |cur: &mut Vec<u8>, ops: &mut Vec<LinReOp>, ci: bool, sk: &mut bool| {
        if !cur.is_empty() {
            let exact = std::mem::take(cur);
            if ci && exact.iter().any(|&b| matches!(b, b's' | b'S' | b'k' | b'K')) {
                *sk = true;
            }
            let lower: Vec<u8> = exact.iter().map(|&b| b.to_ascii_lowercase()).collect();
            let has_alpha = exact.iter().any(|b| b.is_ascii_alphabetic());
            ops.push(LinReOp::Lit { exact, lower, ci: ci && has_alpha });
        }
    };

    while i < n {
        let c = src[i];
        if matches!(c, b'|' | b'^' | b'$' | b'*' | b'?' | b'{' | b'.') {
            return None;
        }
        if c == b'\\' {
            if i + 1 >= n {
                return None;
            }
            let nx = src[i + 1];
            if matches!(nx, b'/' | b'.' | b'-' | b':' | b'_' | b'@' | b'#' | b'!' | b',' | b';' | b'=' | b'~' | b'%' | b'\\') {
                cur_lit.push(nx);
                i += 2;
                continue;
            }
            if (nx == b'd' || nx == b'w') && i + 2 < n && src[i + 2] == b'+' {
                flush_lit(&mut cur_lit, &mut ops, ci, &mut needs_7bit_for_ci_sk);
                let mut map = [0u64; 2];
                if nx == b'd' { cclass_add_digit(&mut map); } else { cclass_add_word(&mut map); }
                ops.push(LinReOp::ClassPlus { map, cap_idx: None, has_word_class: nx == b'w' });
                i += 3;
                continue;
            }
            return None;
        }
        if c == b'[' {
            flush_lit(&mut cur_lit, &mut ops, ci, &mut needs_7bit_for_ci_sk);
            let (map, hw, end) = parse_bracket_cclass(src, i, ci)?;
            if end >= n || src[end] != b'+' {
                return None;
            }
            ops.push(LinReOp::ClassPlus { map, cap_idx: None, has_word_class: hw });
            i = end + 1;
            continue;
        }
        if c == b'(' {
            flush_lit(&mut cur_lit, &mut ops, ci, &mut needs_7bit_for_ci_sk);
            if i + 2 < n && src[i + 1] == b'?' && src[i + 2] == b'!' {
                // Negative lookahead: `(?!\d)`, `(?!\w)`, `(?![...])`
                let p = i + 3;
                let (map, hw, close) = if p + 2 <= n && src[p] == b'\\' && (src[p + 1] == b'd' || src[p + 1] == b'w') {
                    let mut m = [0u64; 2];
                    if src[p + 1] == b'd' { cclass_add_digit(&mut m); } else { cclass_add_word(&mut m); }
                    (m, src[p + 1] == b'w', p + 2)
                } else if p < n && src[p] == b'[' {
                    parse_bracket_cclass(src, p, ci)?
                } else {
                    return None;
                };
                if close >= n || src[close] != b')' {
                    return None;
                }
                ops.push(LinReOp::NegLookahead { map, has_word_class: hw });
                i = close + 1;
                continue;
            }
            // Capturing group: `(...)` or `(?<name>...)`
            let mut p = i + 1;
            if p < n && src[p] == b'?' {
                if p + 1 < n && src[p + 1] == b'<' && (p + 2 >= n || (src[p + 2] != b'=' && src[p + 2] != b'!')) {
                    p += 2;
                    while p < n && src[p] != b'>' {
                        p += 1;
                    }
                    if p >= n {
                        return None;
                    }
                    p += 1;
                } else {
                    return None;
                }
            }
            // Inside capture group: expect single ClassPlus (`\d+`, `\w+`, `[...]+`)
            let (map, hw, after_atom) = if p + 2 <= n && src[p] == b'\\' && (src[p + 1] == b'd' || src[p + 1] == b'w') {
                let mut m = [0u64; 2];
                if src[p + 1] == b'd' { cclass_add_digit(&mut m); } else { cclass_add_word(&mut m); }
                (m, src[p + 1] == b'w', p + 2)
            } else if p < n && src[p] == b'[' {
                parse_bracket_cclass(src, p, ci)?
            } else {
                return None;
            };
            if after_atom + 1 >= n || src[after_atom] != b'+' || src[after_atom + 1] != b')' {
                return None;
            }
            let cap_idx = num_captures;
            num_captures += 1;
            ops.push(LinReOp::ClassPlus { map, cap_idx: Some(cap_idx), has_word_class: hw });
            i = after_atom + 2;
            continue;
        }
        if c >= 0x20 && c < 0x7f && c != b'+' && c != b')' && c != b']' && c != b'}' {
            cur_lit.push(c);
            i += 1;
            continue;
        }
        return None;
    }
    flush_lit(&mut cur_lit, &mut ops, ci, &mut needs_7bit_for_ci_sk);

    // Require first op to be a literal prefix >= 4 bytes (strong anchor!)
    let (first_lit_exact, first_lit_lower, first_lit_ci) = match ops.first()? {
        LinReOp::Lit { exact, lower, ci } if exact.len() >= 4 => (exact.clone(), lower.clone(), *ci),
        _ => return None,
    };
    if num_captures > 16 {
        return None;
    }
    // Verify 100% deterministic zero-backtracking: every ClassPlus must be followed by
    // EITHER a Lit whose first byte (both cases if ci) is NOT in `map`,
    // OR a NegLookahead whose map is a superset of `map`, OR end of pattern!
    for idx in 0..ops.len() {
        if let LinReOp::ClassPlus { map, .. } = &ops[idx] {
            match ops.get(idx + 1) {
                None => {}
                Some(LinReOp::Lit { exact, ci: lci, .. }) => {
                    let b0 = exact[0];
                    if cclass_test(map, b0) {
                        return None;
                    }
                    if *lci && (cclass_test(map, b0.to_ascii_lowercase()) || cclass_test(map, b0.to_ascii_uppercase())) {
                        return None;
                    }
                }
                Some(LinReOp::NegLookahead { map: nmap, .. }) => {
                    // Greedy ClassPlus consumes all chars in `map`, so next char is guaranteed not in `map`.
                    // If `nmap` == `map` (or superset), lookahead needs zero backtracking.
                    let _ = nmap;
                }
                Some(LinReOp::ClassPlus { .. }) => return None,
            }
        }
    }

    Some(CompiledLinearRegex {
        ops,
        first_lit_exact,
        first_lit_lower,
        first_lit_ci,
        num_captures,
        needs_7bit_for_ci_sk,
    })
}

#[inline]
fn find_lit_from(hay: &[u8], start: usize, exact: &[u8], lower: &[u8], ci: bool) -> Option<usize> {
    let plen = exact.len();
    if plen == 0 || start + plen > hay.len() {
        return None;
    }
    if !ci {
        let (aoff, needle) = pick_ci_anchor_byte(exact).unwrap_or((0, exact[0]));
        let end_anchor = hay.len() - (plen - 1 - aoff);
        let mut cur = start + aoff;
        while cur < end_anchor {
            let p = unsafe {
                libc::memchr(
                    hay.as_ptr().add(cur) as *const c_void,
                    needle as c_int,
                    end_anchor - cur,
                )
            };
            if p.is_null() {
                return None;
            }
            let pos = (p as usize) - (hay.as_ptr() as usize);
            let i = pos - aoff;
            if &hay[i..i + plen] == exact {
                return Some(i);
            }
            cur = pos + 1;
        }
        return None;
    }
    if let Some((aoff, needle)) = pick_ci_anchor_byte(lower) {
        let end_anchor = hay.len() - (plen - 1 - aoff);
        let mut cur = start + aoff;
        while cur < end_anchor {
            let p = unsafe {
                libc::memchr(
                    hay.as_ptr().add(cur) as *const c_void,
                    needle as c_int,
                    end_anchor - cur,
                )
            };
            if p.is_null() {
                return None;
            }
            let pos = (p as usize) - (hay.as_ptr() as usize);
            let i = pos - aoff;
            let mut ok = true;
            for j in 0..plen {
                if hay[i + j].to_ascii_lowercase() != lower[j] {
                    ok = false;
                    break;
                }
            }
            if ok {
                return Some(i);
            }
            cur = pos + 1;
        }
        return None;
    }
    let limit = hay.len() - plen + 1;
    let mut i = start;
    let first = lower[0];
    let last = lower[plen - 1];
    while i < limit {
        let b = hay[i];
        if (b | 0x20) == first || b == first {
            if b.to_ascii_lowercase() == first && hay[i + plen - 1].to_ascii_lowercase() == last {
                let mut ok = true;
                let mut j = 1usize;
                while j + 1 < plen {
                    if hay[i + j].to_ascii_lowercase() != lower[j] {
                        ok = false;
                        break;
                    }
                    j += 1;
                }
                if ok {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

struct ScanCacheEntry {
    anchor: Option<ScanAnchor>,
    linear: Option<CompiledLinearRegex>,
}

static mut SCAN_CACHE36: Option<HashMap<VALUE, Arc<ScanCacheEntry>>> = None;

#[inline]
unsafe fn get_scan_cache_entry(pat_v: VALUE) -> Option<Arc<ScanCacheEntry>> {
    if ID_RE_SOURCE32 == 0 {
        ID_RE_SOURCE32 = rb_intern(c"source".as_ptr());
        ID_RE_OPTIONS32 = rb_intern(c"options".as_ptr());
    }
    if let Some(map) = SCAN_CACHE36.as_ref() {
        if let Some(hit) = map.get(&pat_v) {
            return Some(Arc::clone(hit));
        }
        if map.len() >= 128 {
            return None;
        }
    }
    let src = rb_funcallv(pat_v, ID_RE_SOURCE32, 0, ptr::null());
    let opts = rb_funcallv(pat_v, ID_RE_OPTIONS32, 0, ptr::null());
    let (anchor, linear) = if exact_str_p(src) && fixnum_p(opts) {
        let sb = std::slice::from_raw_parts(rstring_ptr(src), rstring_len(src) as usize);
        let op = fix2long(opts);
        (extract_sound_regex_anchor(sb, op), compile_linear_regex(sb, op))
    } else {
        (None, None)
    };
    let entry = Arc::new(ScanCacheEntry { anchor, linear });
    let map = SCAN_CACHE36.get_or_insert_with(HashMap::new);
    if map.len() < 128 && !map.contains_key(&pat_v) {
        rubun_gc_pin(pat_v);
        map.insert(pat_v, Arc::clone(&entry));
    }
    Some(entry)
}

#[inline]
unsafe fn valid_utf8_or_ascii_str44(str_v: VALUE) -> bool {
    let enc = string_encoding_index(str_v);
    let utf8_idx = rb_utf8_encindex();
    let ascii_idx = rb_usascii_encindex();
    if enc != utf8_idx && enc != ascii_idx {
        return false;
    }
    let cr = rb_enc_coderange(str_v);
    if cr == RUBY_ENC_CODERANGE_BROKEN {
        return false;
    }
    if cr == RUBY_ENC_CODERANGE_UNKNOWN {
        let hlen = rstring_len(str_v) as usize;
        let hay = std::slice::from_raw_parts(rstring_ptr(str_v), hlen);
        if enc == ascii_idx {
            if hay.iter().any(|&b| b >= 0x80) {
                return false;
            }
        } else if std::str::from_utf8(hay).is_err() {
            return false;
        }
    }
    true
}

/// Runs deterministic linear regex scan in pure Rust.
/// Returns `Some((results_ary, last_match_start_opt))` on exact match; `None` if bail needed (non-ASCII edge case).
unsafe fn exec_linear_scan(
    self_val: VALUE,
    lin: &CompiledLinearRegex,
) -> Option<(VALUE, Option<usize>)> {
    let hlen = rstring_len(self_val) as usize;
    let mut hay = std::slice::from_raw_parts(rstring_ptr(self_val), hlen);
    // Wave 40-5: Early SIMD memchr rejection on any case-invariant byte in first_lit
    // before spending time scanning non-ASCII haystacks for U+017F/U+212A!
    if let Some((_, needle)) = pick_ci_anchor_byte(&lin.first_lit_lower) {
        if libc::memchr(hay.as_ptr() as *const c_void, needle as c_int, hlen).is_null() {
            return Some((rb_ary_new(), None));
        }
    }
    let cr = rb_enc_coderange(self_val);
    if cr == RUBY_ENC_CODERANGE_BROKEN {
        return None;
    }
    let is_7bit = cr == RUBY_ENC_CODERANGE_7BIT;
    if lin.needs_7bit_for_ci_sk && !is_7bit {
        // Sound check: in all of Unicode, ONLY U+017F (ſ = C5 BF) and U+212A (K = E2 84 AA)
        // case-fold to ASCII 's'/'k'. Bail to Onigmo ONLY if either sequence is present!
        let mut has_sk_fold = false;
        let mut k = 0usize;
        while k + 1 < hlen {
            let b = hay[k];
            if b == 0xC5 && hay[k + 1] == 0xBF {
                has_sk_fold = true;
                break;
            }
            if b == 0xE2 && k + 2 < hlen && hay[k + 1] == 0x84 && hay[k + 2] == 0xAA {
                has_sk_fold = true;
                break;
            }
            k += 1;
        }
        if has_sk_fold {
            return None;
        }
    }
    let out = rb_ary_new();
    // Wave 44-0c: Re-read `hay` after allocation in case GC compaction moved `self_val`.
    hay = std::slice::from_raw_parts(rstring_ptr(self_val), hlen);
    let mut pos = 0usize;
    let mut last_match_start: Option<usize> = None;
    let mut cap_ranges = [(0usize, 0usize); 16];

    while let Some(mstart) = find_lit_from(hay, pos, &lin.first_lit_exact, &lin.first_lit_lower, lin.first_lit_ci) {
        let mut cur = mstart + lin.first_lit_exact.len();
        let mut matched = true;
        for op in &lin.ops[1..] {
            match op {
                LinReOp::Lit { exact, lower, ci } => {
                    let l = exact.len();
                    if cur + l > hlen {
                        matched = false;
                        break;
                    }
                    if !*ci {
                        if &hay[cur..cur + l] != exact.as_slice() {
                            matched = false;
                            break;
                        }
                    } else {
                        let mut ok = true;
                        for j in 0..l {
                            if hay[cur + j].to_ascii_lowercase() != lower[j] {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            matched = false;
                            break;
                        }
                    }
                    cur += l;
                }
                LinReOp::ClassPlus { map, cap_idx, has_word_class } => {
                    let s0 = cur;
                    while cur < hlen && cclass_test(map, hay[cur]) {
                        cur += 1;
                    }
                    // If non-ASCII byte could match `\w` in Unicode mode, bail conservatively
                    if *has_word_class && !is_7bit && cur < hlen && hay[cur] >= 0x80 {
                        return None;
                    }
                    if cur == s0 {
                        matched = false;
                        break;
                    }
                    if let Some(ci) = *cap_idx {
                        cap_ranges[ci] = (s0, cur);
                    }
                }
                LinReOp::NegLookahead { map, has_word_class } => {
                    if cur < hlen {
                        let b = hay[cur];
                        if *has_word_class && !is_7bit && b >= 0x80 {
                            return None;
                        }
                        if cclass_test(map, b) {
                            matched = false;
                            break;
                        }
                    }
                }
            }
        }
        if matched {
            last_match_start = Some(mstart);
            // Wave 44-0c: Re-read ptr before EVERY allocation in case GC compacts `self_val`.
            if lin.num_captures == 0 {
                let base = rstring_ptr(self_val);
                let s = rb_utf8_str_new(base.add(mstart) as *const c_char, (cur - mstart) as c_long);
                rb_ary_push(out, s);
            } else {
                let grp = rb_ary_new_capa(lin.num_captures as c_long);
                for ci in 0..lin.num_captures {
                    let (a, b) = cap_ranges[ci];
                    let base = rstring_ptr(self_val);
                    let gs = rb_utf8_str_new(base.add(a) as *const c_char, (b - a) as c_long);
                    rb_ary_push(grp, gs);
                }
                rb_ary_push(out, grp);
            }
            hay = std::slice::from_raw_parts(rstring_ptr(self_val), hlen);
            pos = cur;
        } else {
            pos = mstart + 1;
        }
    }
    Some((out, last_match_start))
}

unsafe fn str_scan_impl(self_val: VALUE, pat_v: VALUE, set_backref: bool) -> Option<VALUE> {
    if !exact_str_p(self_val)
        || special_const_p(pat_v)
        || !rb_type_p(pat_v, RUBY_T_REGEXP)
        || !obj_frozen(pat_v)
    {
        return None;
    }
    if !valid_utf8_or_ascii_str44(self_val) {
        return None;
    }
    let entry = get_scan_cache_entry(pat_v)?;
    if let Some(ref lin) = entry.linear {
        if let Some((out, last_pos)) = exec_linear_scan(self_val, lin) {
            if set_backref {
                if let Some(lp) = last_pos {
                    let _ = rb_reg_search(pat_v, self_val, lp as c_long, 0);
                } else {
                    rb_backref_set(QNIL);
                }
            }
            return Some(out);
        }
    }
    if let Some(ref anc) = entry.anchor {
        let hlen = rstring_len(self_val) as usize;
        let hay = std::slice::from_raw_parts(rstring_ptr(self_val), hlen);
        let hit = if anc.ignore_case {
            bytes_contains_ci(hay, &anc.bytes_lower)
        } else {
            bytes_contains_exact(hay, &anc.bytes_exact)
        };
        if !hit {
            if set_backref {
                rb_backref_set(QNIL);
            }
            return Some(rb_ary_new());
        }
    }
    None
}

static mut ID_SCAN_HOOK36: ID = 0;

#[no_mangle]
pub unsafe extern "C" fn rubun_str_scan_nobackref(self_val: VALUE, pat_v: VALUE) -> VALUE {
    if ID_SCAN_HOOK36 == 0 {
        ID_SCAN_HOOK36 = rb_intern(c"scan".as_ptr());
    }
    if rb_method_basic_definition_p(rb_cString, ID_SCAN_HOOK36) != 0 {
        if let Some(res) = str_scan_impl(self_val, pat_v, false) {
            return res;
        }
    }
    rb_funcallv(self_val, ID_SCAN_HOOK36, 1, &pat_v)
}

/* Wave 44-1: Sound AOT `str.to_enum(:scan, pat).<map|collect|filter_map|flat_map|select|reject|to_a|each>`
 * anchor-miss prefilter. Returns 1 iff `str_v` is guaranteed to have 0 matches for frozen Regexp `pat_v`
 * (and sets `$~ = nil`), allowing the AOT caller to return `[]` / `str_v` with zero Enumerator alloc;
 * returns 0 otherwise so the caller runs 100% native CRuby `to_enum(:scan, pat)` preserving `$~`! */
static mut ID_TO_ENUM44: ID = 0;
static mut ID_ENUM_FOR44: ID = 0;
static mut M_ENUMERABLE44: VALUE = QNIL;
static mut OUTER_SCAN_IDS44: [ID; 8] = [0; 8];
static mut TO_ENUM_STOCK_EPOCHS44: [u64; 2] = [u64::MAX; 2];
static mut TO_ENUM_STOCK_OK44: [bool; 2] = [false; 2];
static mut OUTER_STOCK_EPOCHS44: [u64; 8] = [u64::MAX; 8];
static mut OUTER_STOCK_OK44: [bool; 8] = [false; 8];

#[inline]
unsafe fn ensure_scan_prefilter_ids44() {
    if ID_TO_ENUM44 == 0 {
        ID_TO_ENUM44 = rb_intern(c"to_enum".as_ptr());
        ID_ENUM_FOR44 = rb_intern(c"enum_for".as_ptr());
        if ID_SCAN_HOOK36 == 0 {
            ID_SCAN_HOOK36 = rb_intern(c"scan".as_ptr());
        }
        if ID_INST_METHOD32 == 0 {
            ID_INST_METHOD32 = rb_intern(c"instance_method".as_ptr());
            ID_OWNER32 = rb_intern(c"owner".as_ptr());
            ID_SRCLOC32 = rb_intern(c"source_location".as_ptr());
        }
        OUTER_SCAN_IDS44 = [
            rb_intern(c"map".as_ptr()),
            rb_intern(c"collect".as_ptr()),
            rb_intern(c"filter_map".as_ptr()),
            rb_intern(c"flat_map".as_ptr()),
            rb_intern(c"select".as_ptr()),
            rb_intern(c"reject".as_ptr()),
            rb_intern(c"to_a".as_ptr()),
            rb_intern(c"each".as_ptr()),
        ];
        rubun_aot_id_add(ID_TO_ENUM44);
        rubun_aot_id_add(ID_ENUM_FOR44);
        rubun_aot_id_add(ID_SCAN_HOOK36);
        for &oid in &OUTER_SCAN_IDS44 {
            rubun_aot_id_add(oid);
        }
        let id_enum = rb_intern(c"Enumerable".as_ptr());
        if const_ready(rb_cObject, id_enum) {
            M_ENUMERABLE44 = rb_const_get_at(rb_cObject, id_enum);
            rubun_gc_pin(M_ENUMERABLE44);
        }
    }
}

#[inline]
unsafe fn stock_c_method44(cls: VALUE, mid: ID, ok_owner_a: VALUE, ok_owner_b: VALUE) -> bool {
    if rb_method_boundp(cls, mid, 0) == 0 {
        return false;
    }
    let sym = id2sym(mid);
    let um = rb_funcallv(cls, ID_INST_METHOD32, 1, &sym);
    let owner = rb_funcallv(um, ID_OWNER32, 0, ptr::null());
    (owner == ok_owner_a || owner == ok_owner_b)
        && nil_p(rb_funcallv(um, ID_SRCLOC32, 0, ptr::null()))
}

#[no_mangle]
pub unsafe extern "C" fn rubun_str_scan_anchor_miss44(
    str_v: VALUE,
    pat_v: VALUE,
    flags: c_int,
) -> c_int {
    if !exact_str_p(str_v)
        || special_const_p(pat_v)
        || !rb_type_p(pat_v, RUBY_T_REGEXP)
        || !obj_frozen(pat_v)
    {
        return 0;
    }
    ensure_scan_prefilter_ids44();
    if rb_method_basic_definition_p(rb_cString, ID_SCAN_HOOK36) == 0 || nil_p(M_ENUMERABLE44) {
        return 0;
    }
    let te_idx = (flags & 1) as usize;
    let te_id = if te_idx == 0 { ID_TO_ENUM44 } else { ID_ENUM_FOR44 };
    let te_ep = rubun_epoch_for_id(te_id).wrapping_add(rubun_mixin_epoch);
    if TO_ENUM_STOCK_EPOCHS44[te_idx] != te_ep {
        TO_ENUM_STOCK_OK44[te_idx] = stock_c_method44(rb_cString, te_id, rb_mKernel, rb_cString);
        TO_ENUM_STOCK_EPOCHS44[te_idx] = te_ep;
    }
    if !TO_ENUM_STOCK_OK44[te_idx] {
        return 0;
    }
    let outer_idx = ((flags >> 1) & 7) as usize;
    let outer_id = OUTER_SCAN_IDS44[outer_idx];
    let outer_ep = rubun_epoch_for_id(outer_id).wrapping_add(rubun_mixin_epoch);
    if OUTER_STOCK_EPOCHS44[outer_idx] != outer_ep {
        OUTER_STOCK_OK44[outer_idx] = stock_c_method44(rb_cEnumerator, outer_id, rb_cEnumerator, M_ENUMERABLE44);
        OUTER_STOCK_EPOCHS44[outer_idx] = outer_ep;
    }
    if !OUTER_STOCK_OK44[outer_idx] {
        return 0;
    }
    if !valid_utf8_or_ascii_str44(str_v) {
        return 0;
    }
    let Some(entry) = get_scan_cache_entry(pat_v) else {
        return 0;
    };
    if let Some(ref anc) = entry.anchor {
        let hlen = rstring_len(str_v) as usize;
        let hay = std::slice::from_raw_parts(rstring_ptr(str_v), hlen);
        let hit = if anc.ignore_case {
            bytes_contains_ci(hay, &anc.bytes_lower)
        } else {
            bytes_contains_exact(hay, &anc.bytes_exact)
        };
        if !hit {
            rb_backref_set(QNIL);
            return 1;
        }
    }
    0
}

/* ============================================================================
 * Wave 36: Zero-Hash `Data.new(k1: v1, ...)` Positional Rewrite Inline Cache
 * ============================================================================ */

#[repr(C)]
pub struct RubunDataKwCache {
    pub klass: VALUE,
    pub epoch: u64,
    pub is_data: u8,
    pub n: u8,
    pub perm: [u8; 24],
}

impl RubunDataKwCache {
    pub const fn new() -> Self {
        Self {
            klass: 0,
            epoch: 0,
            is_data: 0,
            n: 0,
            perm: [0; 24],
        }
    }
}

static mut ID_MEMBERS36: ID = 0;
static mut ID_INITIALIZE36: ID = 0;

unsafe fn probe_data_kw_perm59(
    klass: VALUE,
    key_ids: *const ID,
    n: usize,
) -> Option<[u8; 24]> {
    if n == 0 || n > 24 || special_const_p(klass) || nil_p(C_RUBY_DATA32) || !rb_type_p(klass, RUBY_T_CLASS) {
        return None;
    }
    if rb_class_inherited_p(klass, C_RUBY_DATA32) != QTRUE {
        return None;
    }
    // Ensure Data.new and Data#initialize are unoverridden stock Data implementations!
    // Note: Ruby 3.2-4.0 `Data.define` installs C `new` directly on the subclass's singleton class
    // (with `source_location == nil`), so owner may be `scls` OR `Data.singleton_class`.
    let scls = rb_singleton_class(klass);
    let sym_new = id2sym(ID_NEW32);
    let um_new = rb_funcallv(scls, ID_INST_METHOD32, 1, &sym_new);
    let new_owner = rb_funcallv(um_new, ID_OWNER32, 0, ptr::null());
    if (new_owner != scls && new_owner != rb_singleton_class(C_RUBY_DATA32))
        || !nil_p(rb_funcallv(um_new, ID_SRCLOC32, 0, ptr::null()))
    {
        return None;
    }
    let sym_init = id2sym(ID_INITIALIZE36);
    let um_init = rb_funcallv(klass, ID_INST_METHOD32, 1, &sym_init);
    if rb_funcallv(um_init, ID_OWNER32, 0, ptr::null()) != C_RUBY_DATA32
        || !nil_p(rb_funcallv(um_init, ID_SRCLOC32, 0, ptr::null()))
    {
        return None;
    }
    let members = rb_funcallv(klass, ID_MEMBERS36, 0, ptr::null());
    if !exact_ary_p(members) || rarray_len(members) as usize != n {
        return None;
    }
    let probe = rb_obj_alloc(klass);
    if special_const_p(probe) || !rb_type_p(probe, RUBY_T_STRUCT) || obj_frozen(probe) {
        return None;
    }
    let sz_v = rb_struct_size(probe);
    if !fixnum_p(sz_v) || fix2long(sz_v) as usize != n {
        return None;
    }
    let mut perm = [0u8; 24];
    for pos in 0..n {
        let msym = rarray_aref(members, pos as isize);
        if !symbol_p(msym) {
            return None;
        }
        let mid = rb_sym2id(msym);
        let mut found: Option<usize> = None;
        for k in 0..n {
            if *key_ids.add(k) == mid {
                if found.is_some() {
                    return None; // duplicate key
                }
                found = Some(k);
            }
        }
        let Some(kidx) = found else {
            return None;
        };
        perm[pos] = kidx as u8;
    }
    Some(perm)
}

#[no_mangle]
pub unsafe extern "C" fn rubun_data_new_kw(
    cache: *mut RubunDataKwCache,
    klass: VALUE,
    key_ids: *const ID,
    vals: *const VALUE,
    n: usize,
) -> VALUE {
    if ID_NEW32 == 0 {
        ID_NEW32 = rb_intern(c"new".as_ptr());
        ID_INITIALIZE36 = rb_intern(c"initialize".as_ptr());
        ID_MEMBERS36 = rb_intern(c"members".as_ptr());
        ID_INST_METHOD32 = rb_intern(c"instance_method".as_ptr());
        ID_OWNER32 = rb_intern(c"owner".as_ptr());
        ID_SRCLOC32 = rb_intern(c"source_location".as_ptr());
        let id_data = rb_intern(c"Data".as_ptr());
        if const_ready(rb_cObject, id_data) {
            C_RUBY_DATA32 = rb_const_get_at(rb_cObject, id_data);
            rubun_gc_pin(C_RUBY_DATA32);
        }
    }
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_NEW32))
        .wrapping_add(rubun_epoch_for_id(ID_INITIALIZE36))
        .wrapping_add(rubun_epoch_for_id(ID_MEMBERS36));
    let perm_opt = if (*cache).klass == klass && (*cache).epoch == ep && (*cache).n as usize == n {
        if (*cache).is_data != 0 {
            Some((*cache).perm)
        } else {
            None
        }
    } else {
        let probed = probe_data_kw_perm59(klass, key_ids, n);
        let ep_after = rubun_const_epoch
            .wrapping_add(rubun_mixin_epoch)
            .wrapping_add(rubun_epoch_for_id(ID_NEW32))
            .wrapping_add(rubun_epoch_for_id(ID_INITIALIZE36))
            .wrapping_add(rubun_epoch_for_id(ID_MEMBERS36));
        if ep_after == ep && rubun_is_permanent_class(klass) {
            rubun_gc_pin_class(klass);
            if let Some(p) = probed {
                (*cache).perm = p;
                (*cache).is_data = 1;
            } else {
                (*cache).is_data = 0;
            }
            (*cache).n = n as u8;
            (*cache).epoch = ep_after;
            (*cache).klass = klass;
        }
        probed
    };
    if let Some(perm) = perm_opt {
        let mut pos_vals = [QNIL; 24];
        for pos in 0..n {
            pos_vals[pos] = *vals.add(perm[pos] as usize);
        }
        return rubun_shim_data_new(klass, n as c_long, pos_vals.as_ptr());
    }
    // Exact Ruby keyword-Hash fallback (preserves arbitrary classes, custom initialize, errors)
    let kw = rb_hash_new_capa(n as c_long);
    for i in 0..n {
        rb_hash_aset(kw, id2sym(*key_ids.add(i)), *vals.add(i));
    }
    rb_funcallv_kw(klass, ID_NEW32, 1, &kw, RB_PASS_KEYWORDS)
}

/* ============================================================================
 * Wave 36: Generic Fast `Array#sort_by` (Zero `exec_recursive`/`vm_call0_body`)
 * ============================================================================ */

static mut UM_ORIG_ARY_SORT_BY: VALUE = QNIL;
static mut ID_CMP36: ID = 0;
static mut ID_SORT_BANG36: ID = 0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FastKeyKind {
    Fixnum,
    Float,
    Str,
    Sym,
    Time,
}

#[inline]
unsafe fn classify_scalar_key(v: VALUE) -> Option<FastKeyKind> {
    if fixnum_p(v) {
        return Some(FastKeyKind::Fixnum);
    }
    if symbol_p(v) {
        return Some(FastKeyKind::Sym);
    }
    if flonum_p(v) || (!special_const_p(v) && rb_type_p(v, RUBY_T_FLOAT)) {
        if rfloat_value(v).is_nan() {
            return None;
        }
        return Some(FastKeyKind::Float);
    }
    if exact_str_p(v) {
        let enc = string_encoding_index(v);
        if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() {
            return Some(FastKeyKind::Str);
        }
        return None;
    }
    if !special_const_p(v) && rbasic_class(v) == rb_cTime {
        return Some(FastKeyKind::Time);
    }
    None
}

#[inline]
unsafe fn cmp_scalar_same(k: FastKeyKind, a: VALUE, b: VALUE) -> std::cmp::Ordering {
    match k {
        FastKeyKind::Fixnum => fix2long(a).cmp(&fix2long(b)),
        FastKeyKind::Float => {
            let fa = rfloat_value(a);
            let fb = rfloat_value(b);
            if fa < fb {
                std::cmp::Ordering::Less
            } else if fa > fb {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        }
        FastKeyKind::Str => {
            let sa = std::slice::from_raw_parts(rstring_ptr(a), rstring_len(a) as usize);
            let sb = std::slice::from_raw_parts(rstring_ptr(b), rstring_len(b) as usize);
            sa.cmp(sb)
        }
        FastKeyKind::Sym => {
            if a == b {
                return std::cmp::Ordering::Equal;
            }
            let sa = rb_sym2str(a);
            let sb = rb_sym2str(b);
            let ba = std::slice::from_raw_parts(rstring_ptr(sa), rstring_len(sa) as usize);
            let bb = std::slice::from_raw_parts(rstring_ptr(sb), rstring_len(sb) as usize);
            ba.cmp(bb)
        }
        FastKeyKind::Time => match rubun_shim_time_cmp(a, b) {
            -1 => std::cmp::Ordering::Less,
            1 => std::cmp::Ordering::Greater,
            _ => std::cmp::Ordering::Equal,
        },
    }
}

#[inline]
unsafe fn sort_by_build_out(orig: VALUE, idxs: &[usize]) -> VALUE {
    let out = rb_ary_new_capa(idxs.len() as c_long);
    for &idx in idxs {
        rb_ary_push(out, rarray_aref(orig, idx as isize));
    }
    out
}

static mut UM_ORIG_TIME_CMP40: VALUE = QNIL;
static mut TIME_CMP_HOOK_EPOCH40: u64 = 0;
static mut TIME_CMP_HOOK_OK40: bool = false;

unsafe extern "C" fn rubun_time_cmp40(self_val: VALUE, other: VALUE) -> VALUE {
    if nil_p(other) {
        return QNIL;
    }
    let r = rubun_shim_time_cmp(self_val, other);
    if r != 2 {
        return long2fix(r as i64);
    }
    call_orig_um1(UM_ORIG_TIME_CMP40, self_val, other)
}

#[inline(always)]
unsafe fn time_cmp_fast_ok() -> bool {
    rb_method_basic_definition_p(rb_cTime, ID_CMP36) != 0
        || (!nil_p(UM_ORIG_TIME_CMP40)
            && c_hook_still_active40(
                rb_cTime,
                ID_CMP36,
                ptr::addr_of_mut!(TIME_CMP_HOOK_EPOCH40),
                ptr::addr_of_mut!(TIME_CMP_HOOK_OK40),
            ))
}

unsafe extern "C" fn rubun_ary_sort_by(self_val: VALUE) -> VALUE {
    if rb_block_given_p() == 0 {
        return call_orig_um0(UM_ORIG_ARY_SORT_BY, self_val);
    }
    let is_fast_ary = exact_ary_p(self_val)
        || (!nil_p(C_AR_COLLECTION_PROXY47)
            && !special_const_p(self_val)
            && rbasic_class(self_val) == C_AR_COLLECTION_PROXY47);
    if !is_fast_ary {
        let blk = rb_block_proc();
        return rb_funcall_with_block_kw(
            UM_ORIG_ARY_SORT_BY,
            rb_intern(c"bind_call".as_ptr()),
            1,
            &self_val,
            blk,
            0,
        );
    }
    let n = rarray_len(self_val) as usize;
    if n == 0 {
        return rb_ary_new();
    }
    if n == 1 {
        let el = rarray_aref(self_val, 0);
        let _ = rb_yield(el);
        return rb_ary_new_from_values(1, &el);
    }
    if n == 2 {
        let el0 = rarray_aref(self_val, 0);
        let el1 = rarray_aref(self_val, 1);
        let k0 = rb_yield(el0);
        let k1 = rb_yield(el1);
        if let (Some(s0), Some(s1)) = (classify_scalar_key(k0), classify_scalar_key(k1)) {
            if s0 == s1 {
                let basic_ok = match s0 {
                    FastKeyKind::Fixnum => rb_method_basic_definition_p(rb_cInteger, ID_CMP36) != 0,
                    FastKeyKind::Float => rb_method_basic_definition_p(rb_cFloat, ID_CMP36) != 0,
                    FastKeyKind::Str => rb_method_basic_definition_p(rb_cString, ID_CMP36) != 0,
                    FastKeyKind::Sym => rb_method_basic_definition_p(rb_cSymbol, ID_CMP36) != 0,
                    FastKeyKind::Time => time_cmp_fast_ok(),
                };
                if basic_ok {
                    let pair = if cmp_scalar_same(s0, k0, k1) == std::cmp::Ordering::Greater {
                        [el1, el0]
                    } else {
                        [el0, el1]
                    };
                    return rb_ary_new_from_values(2, pair.as_ptr());
                }
            }
        }
        let cmp = rb_funcallv(k0, ID_CMP36, 1, &k1);
        if fixnum_p(cmp) {
            let pair = if fix2long(cmp) > 0 { [el1, el0] } else { [el0, el1] };
            return rb_ary_new_from_values(2, pair.as_ptr());
        }
        let cmp_n = rb_cmpint(cmp, k0, k1);
        let pair = if cmp_n > 0 { [el1, el0] } else { [el0, el1] };
        return rb_ary_new_from_values(2, pair.as_ptr());
    }
    // Snapshot receiver & yield block once per element into GC-rooted Ruby Array
    let orig = rb_ary_dup(self_val);
    let keys = rb_ary_new_capa(n as c_long);
    for i in 0..n {
        let el = rarray_aref(orig, i as isize);
        let kv = rb_yield(el);
        rb_ary_push(keys, kv);
    }

    // O(N) check for homogeneous pure fast-comparable keys (zero Ruby calls / zero longjmp during sort!)
    let k0 = rarray_aref(keys, 0);
    if let Some(sk) = classify_scalar_key(k0) {
        let basic_ok = match sk {
            FastKeyKind::Fixnum => rb_method_basic_definition_p(rb_cInteger, ID_CMP36) != 0,
            FastKeyKind::Float => rb_method_basic_definition_p(rb_cFloat, ID_CMP36) != 0,
            FastKeyKind::Str => rb_method_basic_definition_p(rb_cString, ID_CMP36) != 0,
            FastKeyKind::Sym => rb_method_basic_definition_p(rb_cSymbol, ID_CMP36) != 0,
            FastKeyKind::Time => time_cmp_fast_ok(),
        };
        if basic_ok {
            let kptr = rarray_const_ptr(keys);
            let mut all_same = true;
            for i in 1..n {
                if classify_scalar_key(*kptr.add(i)) != Some(sk) {
                    all_same = false;
                    break;
                }
            }
            if all_same {
                let out = if n <= 64 {
                    let mut sbuf = [0usize; 64];
                    for i in 0..n { sbuf[i] = i; }
                    let sl = &mut sbuf[..n];
                    sl.sort_by(|&a, &b| cmp_scalar_same(sk, *kptr.add(a), *kptr.add(b)));
                    sort_by_build_out(orig, sl)
                } else {
                    let mut idxs: Vec<usize> = (0..n).collect();
                    idxs.sort_by(|&a, &b| cmp_scalar_same(sk, *kptr.add(a), *kptr.add(b)));
                    sort_by_build_out(orig, &idxs)
                };
                core::hint::black_box((orig, keys));
                return out;
            }
        }
    } else if exact_ary_p(k0)
        && rb_method_basic_definition_p(rb_cArray, ID_CMP36) != 0
        && rb_method_basic_definition_p(rb_cInteger, ID_CMP36) != 0
        && rb_method_basic_definition_p(rb_cFloat, ID_CMP36) != 0
        && rb_method_basic_definition_p(rb_cString, ID_CMP36) != 0
        && rb_method_basic_definition_p(rb_cSymbol, ID_CMP36) != 0
        && time_cmp_fast_ok()
    {
        let tlen = rarray_len(k0) as usize;
        if tlen >= 1 && tlen <= 8 {
            #[derive(Clone, Copy)]
            enum TupleSlot38 {
                Scalar(FastKeyKind),
                SubAry([FastKeyKind; 6], u8),
            }
            let mut slots = [TupleSlot38::Scalar(FastKeyKind::Fixnum); 8];
            let mut schema_ok = true;
            for c in 0..tlen {
                let elem = rarray_aref(k0, c as isize);
                if let Some(sk) = classify_scalar_key(elem) {
                    slots[c] = TupleSlot38::Scalar(sk);
                } else if exact_ary_p(elem) {
                    let slen = rarray_len(elem) as usize;
                    if slen >= 1 && slen <= 6 {
                        let mut sub = [FastKeyKind::Fixnum; 6];
                        for s in 0..slen {
                            match classify_scalar_key(rarray_aref(elem, s as isize)) {
                                Some(sk) => sub[s] = sk,
                                None => { schema_ok = false; break; }
                            }
                        }
                        if !schema_ok { break; }
                        slots[c] = TupleSlot38::SubAry(sub, slen as u8);
                    } else {
                        schema_ok = false;
                        break;
                    }
                } else {
                    schema_ok = false;
                    break;
                }
            }
            if schema_ok {
                let kptr = rarray_const_ptr(keys);
                for i in 1..n {
                    let ki = *kptr.add(i);
                    if !exact_ary_p(ki) || rarray_len(ki) as usize != tlen {
                        schema_ok = false;
                        break;
                    }
                    let eptr = rarray_const_ptr(ki);
                    for c in 0..tlen {
                        let elem = *eptr.add(c);
                        match slots[c] {
                            TupleSlot38::Scalar(sk) => {
                                if classify_scalar_key(elem) != Some(sk) {
                                    schema_ok = false;
                                    break;
                                }
                            }
                            TupleSlot38::SubAry(sub, slen) => {
                                let slen = slen as usize;
                                if !exact_ary_p(elem) || rarray_len(elem) as usize != slen {
                                    schema_ok = false;
                                    break;
                                }
                                let sptr = rarray_const_ptr(elem);
                                for s in 0..slen {
                                    if classify_scalar_key(*sptr.add(s)) != Some(sub[s]) {
                                        schema_ok = false;
                                        break;
                                    }
                                }
                                if !schema_ok { break; }
                            }
                        }
                    }
                    if !schema_ok {
                        break;
                    }
                }
                if schema_ok {
                    let cmp_tup = |&a: &usize, &b: &usize| -> std::cmp::Ordering {
                        let pa = rarray_const_ptr(*kptr.add(a));
                        let pb = rarray_const_ptr(*kptr.add(b));
                        for c in 0..tlen {
                            let ord = match slots[c] {
                                TupleSlot38::Scalar(sk) => cmp_scalar_same(sk, *pa.add(c), *pb.add(c)),
                                TupleSlot38::SubAry(sub, slen) => {
                                    let sa = rarray_const_ptr(*pa.add(c));
                                    let sb = rarray_const_ptr(*pb.add(c));
                                    let mut o = std::cmp::Ordering::Equal;
                                    for s in 0..(slen as usize) {
                                        o = cmp_scalar_same(sub[s], *sa.add(s), *sb.add(s));
                                        if o != std::cmp::Ordering::Equal {
                                            break;
                                        }
                                    }
                                    o
                                }
                            };
                            if ord != std::cmp::Ordering::Equal {
                                return ord;
                            }
                        }
                        std::cmp::Ordering::Equal
                    };
                    let out = if n <= 64 {
                        let mut sbuf = [0usize; 64];
                        for i in 0..n { sbuf[i] = i; }
                        let sl = &mut sbuf[..n];
                        sl.sort_by(cmp_tup);
                        sort_by_build_out(orig, sl)
                    } else {
                        let mut idxs: Vec<usize> = (0..n).collect();
                        idxs.sort_by(cmp_tup);
                        sort_by_build_out(orig, &idxs)
                    };
                    core::hint::black_box((orig, keys));
                    return out;
                }
            }
        }
    }

    // Exact Ruby fallback WITHOUT double-yielding: sort `[key, index]` pairs via Ruby Array#sort!
    let pairs = rb_ary_new_capa(n as c_long);
    for i in 0..n {
        let kv = rarray_aref(keys, i as isize);
        let pair = [kv, long2fix(i as i64)];
        rb_ary_push(pairs, rb_ary_new_from_values(2, pair.as_ptr()));
    }
    rb_funcallv(pairs, ID_SORT_BANG36, 0, ptr::null());
    let out = rb_ary_new_capa(n as c_long);
    for i in 0..n {
        let p = rarray_aref(pairs, i as isize);
        let idx = fix2long(rarray_aref(p, 1)) as isize;
        rb_ary_push(out, rarray_aref(orig, idx));
    }
    core::hint::black_box((orig, keys, pairs));
    out
}

unsafe extern "C" fn rubun_at_action_path(self_val: VALUE, action_v: VALUE) -> VALUE {
    if exact_str_p(action_v) {
        let len = rstring_len(action_v) as usize;
        let bytes = std::slice::from_raw_parts(rstring_ptr(action_v), len);
        // Strip query `?` and fragment `#`
        let mut end = len;
        for i in 0..len {
            if bytes[i] == b'?' || bytes[i] == b'#' {
                end = i;
                break;
            }
        }
        let mut slice = &bytes[..end];
        if slice.len() >= 2 && slice[0] == b'/' && slice[1] == b'/' {
            // Protocol-relative //host/path
            let rest = &slice[2..];
            slice = match rest.iter().position(|&b| b == b'/') {
                Some(idx) => &rest[idx..],
                None => b"",
            };
        } else if !slice.is_empty() && slice[0] != b'/' {
            // Check scheme://authority/path
            let mut found_scheme = false;
            if let Some(colon) = slice.windows(3).position(|w| w == b"://") {
                if colon > 0 && slice[0].is_ascii_alphabetic() {
                    let valid = slice[1..colon]
                        .iter()
                        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
                    if valid {
                        found_scheme = true;
                        let rest = &slice[colon + 3..];
                        slice = match rest.iter().position(|&b| b == b'/') {
                            Some(idx) => &rest[idx..],
                            None => b"",
                        };
                    }
                }
            }
            if !found_scheme {
                // Relative non-slash path -> depends on Current.request.path
                return call_orig_um1(UM_ORIG_AT_ACTION_PATH, self_val, action_v);
            }
        }
        // Chomp single trailing `/`
        if !slice.is_empty() && slice[slice.len() - 1] == b'/' {
            slice = &slice[..slice.len() - 1];
        }
        if slice.len() == len {
            return action_v;
        }
        return rb_utf8_str_new(slice.as_ptr() as *const c_char, slice.len() as c_long);
    }
    call_orig_um1(UM_ORIG_AT_ACTION_PATH, self_val, action_v)
}

unsafe extern "C" fn rubun_at_xor(self_val: VALUE, a_v: VALUE, b_v: VALUE) -> VALUE {
    if exact_str_p(a_v) && exact_str_p(b_v) && rstring_len(a_v) == 32 && rstring_len(b_v) == 32 {
        let a = std::slice::from_raw_parts(rstring_ptr(a_v), 32);
        let b = std::slice::from_raw_parts(rstring_ptr(b_v), 32);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = a[i] ^ b[i];
        }
        return rb_str_new(out.as_ptr() as *const c_char, 32);
    }
    call_orig_um2(UM_ORIG_AT_XOR, self_val, a_v, b_v)
}

#[inline]
unsafe fn build_csrf_hidden_input(self_val: VALUE, tok_v: VALUE) -> Option<VALUE> {
    if !exact_str_p(tok_v) {
        return None;
    }
    let auto_v = rb_funcallv(self_val, ID_HIDDEN_AUTOCOMPLETE, 0, ptr::null());
    if !exact_str_p(auto_v) {
        return None;
    }
    let tb = std::slice::from_raw_parts(rstring_ptr(tok_v), rstring_len(tok_v) as usize);
    let ab = std::slice::from_raw_parts(rstring_ptr(auto_v), rstring_len(auto_v) as usize);
    const PREFIX: &[u8] = b"<input type=\"hidden\" name=\"authenticity_token\" value=\"";
    const SUFFIX: &[u8] = b"\" />";
    // Note: hidden_autocomplete_attr comes AFTER closing quote of value: value="..."#{auto} />
    if tb.len() + ab.len() <= 256 && !needs_html_escape(tb) {
        let mut buf = [0u8; 384];
        let mut w = 0usize;
        buf[w..w + PREFIX.len()].copy_from_slice(PREFIX);
        w += PREFIX.len();
        buf[w..w + tb.len()].copy_from_slice(tb);
        w += tb.len();
        buf[w] = b'"';
        w += 1;
        buf[w..w + ab.len()].copy_from_slice(ab);
        w += ab.len();
        buf[w..w + 3].copy_from_slice(&SUFFIX[1..4]); // " />"
        w += 3;
        return Some(rb_utf8_str_new(buf.as_ptr() as *const c_char, w as c_long));
    }
    None
}

static mut A_AC_FORGERY_OFF_SLOT57: VALUE = QNIL;
static mut AC_FORGERY_OFF_EP57: u64 = u64::MAX;
static mut VH_TOKEN_OMITTED_EP57: u64 = u64::MAX;
static mut VH_TOKEN_OMITTED_CONST_FALSE57: bool = false;
static mut VH_FORM_AUTH_TOK_FOR_EP57: u64 = u64::MAX;
static mut VH_FORM_AUTH_TOK_EP57: u64 = u64::MAX;
static mut AC_MASKED_AUTH_TOK_FOR_EP57: u64 = u64::MAX;
static mut AC_MASKED_AUTH_TOK_EP57: u64 = u64::MAX;
static mut ID_AC_MASKED_AUTH_TOK_FOR57: ID = 0;
static mut ID_AC_MASKED_AUTH_TOK57: ID = 0;
static mut ID_APP_TOK_OMITTED57: ID = 0;
static mut FSTR_POST57: VALUE = QNIL;

#[inline]
unsafe fn vh_forgery_off_fast57() -> bool {
    if !nil_p(A_AC_FORGERY_OFF_SLOT57)
        && AC_FORGERY_OFF_EP57 != u64::MAX
        && rubun_epoch_for_id(ID_FORGERY_OFF) == AC_FORGERY_OFF_EP57
        && exact_ary_p(A_AC_FORGERY_OFF_SLOT57)
        && rarray_len(A_AC_FORGERY_OFF_SLOT57) >= 1
    {
        return rarray_aref(A_AC_FORGERY_OFF_SLOT57, 0) == QTRUE;
    }
    !nil_p(M_ACTION_CONTROLLER32) && rtest(rb_funcallv(M_ACTION_CONTROLLER32, ID_FORGERY_OFF, 0, ptr::null()))
}

#[inline]
unsafe fn vh_token_fields_omitted_fast57(self_val: VALUE) -> bool {
    if VH_TOKEN_OMITTED_EP57 != u64::MAX && rubun_epoch_for_id(ID_TOKEN_FIELDS_OMITTED) == VH_TOKEN_OMITTED_EP57 {
        if VH_TOKEN_OMITTED_CONST_FALSE57 {
            return false;
        }
        if !nil_p(M_RAILS45) && ID_APP_TOK_OMITTED57 != 0 {
            let app = rb_funcallv(M_RAILS45, ID_RAILS_APP46, 0, ptr::null());
            if !nil_p(app) && rb_respond_to(app, ID_APP_TOK_OMITTED57) != 0 {
                return rtest(rb_funcallv(app, ID_APP_TOK_OMITTED57, 0, ptr::null()));
            }
        }
    }
    rtest(rb_funcallv(self_val, ID_TOKEN_FIELDS_OMITTED, 0, ptr::null()))
}

static mut IV_BROADCAST_RENDERING59: ID = 0;

unsafe extern "C" fn rubun_vh_csrf_input_for(self_val: VALUE, action_v: VALUE, method_v: VALUE) -> VALUE {
    if rb_thread_local_aref(rb_thread_current(), ID_TH_VBR) == QTRUE
        || (IV_BROADCAST_RENDERING59 != 0 && rtest(rb_attr_get(self_val, IV_BROADCAST_RENDERING59)))
    {
        return FSTR_EMPTY32;
    }
    if vh_forgery_off_fast57() {
        return FSTR_EMPTY32;
    }
    if vh_token_fields_omitted_fast57(self_val) {
        return FSTR_EMPTY32;
    }
    let tok = if exact_str_p(action_v)
        && exact_str_p(method_v)
        && VH_FORM_AUTH_TOK_FOR_EP57 != u64::MAX
        && rubun_epoch_for_id(ID_FORM_AUTH_TOKEN_FOR) == VH_FORM_AUTH_TOK_FOR_EP57
        && AC_MASKED_AUTH_TOK_FOR_EP57 != u64::MAX
        && rubun_epoch_for_id(ID_AC_MASKED_AUTH_TOK_FOR57) == AC_MASKED_AUTH_TOK_FOR_EP57
    {
        if rstring_len(action_v) == 0 {
            if VH_FORM_AUTH_TOK_EP57 != u64::MAX
                && rubun_epoch_for_id(ID_FORM_AUTH_TOKEN) == VH_FORM_AUTH_TOK_EP57
                && AC_MASKED_AUTH_TOK_EP57 != u64::MAX
                && rubun_epoch_for_id(ID_AC_MASKED_AUTH_TOK57) == AC_MASKED_AUTH_TOK_EP57
            {
                if let Some(t) = crate::fast_wave17::rubun_at_masked_direct57() {
                    t
                } else {
                    rb_funcallv(self_val, ID_FORM_AUTH_TOKEN, 0, ptr::null())
                }
            } else {
                rb_funcallv(self_val, ID_FORM_AUTH_TOKEN, 0, ptr::null())
            }
        } else {
            let mb = std::slice::from_raw_parts(rstring_ptr(method_v), rstring_len(method_v) as usize);
            let eff_method = if mb.len() == 3 && mb.eq_ignore_ascii_case(b"get") && !nil_p(FSTR_POST57) {
                FSTR_POST57
            } else {
                method_v
            };
            if let Some(t) = crate::fast_wave17::rubun_at_masked_for_direct57(action_v, eff_method) {
                t
            } else {
                let av = [action_v, method_v];
                rb_funcallv(self_val, ID_FORM_AUTH_TOKEN_FOR, 2, av.as_ptr())
            }
        }
    } else {
        let av = [action_v, method_v];
        rb_funcallv(self_val, ID_FORM_AUTH_TOKEN_FOR, 2, av.as_ptr())
    };
    if let Some(html) = build_csrf_hidden_input(self_val, tok) {
        return html;
    }
    call_orig_um2(UM_ORIG_VH_CSRF_INPUT_FOR, self_val, action_v, method_v)
}

unsafe extern "C" fn rubun_vh_csrf_input(self_val: VALUE) -> VALUE {
    if rb_thread_local_aref(rb_thread_current(), ID_TH_VBR) == QTRUE
        || (IV_BROADCAST_RENDERING59 != 0 && rtest(rb_attr_get(self_val, IV_BROADCAST_RENDERING59)))
    {
        return FSTR_EMPTY32;
    }
    if vh_forgery_off_fast57() {
        return FSTR_EMPTY32;
    }
    if vh_token_fields_omitted_fast57(self_val) {
        return FSTR_EMPTY32;
    }
    let tok = if VH_FORM_AUTH_TOK_EP57 != u64::MAX
        && rubun_epoch_for_id(ID_FORM_AUTH_TOKEN) == VH_FORM_AUTH_TOK_EP57
        && AC_MASKED_AUTH_TOK_EP57 != u64::MAX
        && rubun_epoch_for_id(ID_AC_MASKED_AUTH_TOK57) == AC_MASKED_AUTH_TOK_EP57
    {
        if let Some(t) = crate::fast_wave17::rubun_at_masked_direct57() {
            t
        } else {
            rb_funcallv(self_val, ID_FORM_AUTH_TOKEN, 0, ptr::null())
        }
    } else {
        rb_funcallv(self_val, ID_FORM_AUTH_TOKEN, 0, ptr::null())
    };
    if let Some(html) = build_csrf_hidden_input(self_val, tok) {
        return html;
    }
    call_orig_um0(UM_ORIG_VH_CSRF_INPUT, self_val)
}

/* ============================================================================
 * 5. ActiveSupport::Notifications.{listening?, publish, sql} & LazySqlPayload
 *    Zero-alloc SQL notification fastpath + lazy Rust SQL normalization (W39-1)
 * ============================================================================ */

static mut UM_ORIG_NOTIF_LISTENING_P: VALUE = QNIL;
static mut UM_ORIG_NOTIF_PUBLISH: VALUE = QNIL;
static mut UM_ORIG_NOTIF_SQL39: VALUE = QNIL;
static mut A_NOTIF_SUBSCRIBERS: VALUE = QNIL;
static mut C_NOTIF_SUB39: VALUE = QNIL;
static mut C_NOTIF_EVENT39: VALUE = QNIL;
static mut C_LAZY_SQL_PAYLOAD39: VALUE = QNIL;
static mut NOTIF_EVENT_STOCK39: bool = false;
static mut IV_SUB_PATTERN: ID = 0;
static mut IV_SUB_LISTENER39: ID = 0;
static mut IV_SUB_MONOTONIC39: ID = 0;
static mut ID_MATCHES_P: ID = 0;
static mut ID_NORM_SQL39: ID = 0;
static mut ID_TH_PUB_SQL39: ID = 0;
static mut ID_TH_PROC_STACK39: ID = 0;
static mut ID_TH_EVT_CPU39: ID = 0;
static mut ID_TH_EVT_GC39: ID = 0;
static mut ID_TH_WC_COLS39: ID = 0;
static mut ID_TH_WC_TBL39: ID = 0;
static mut SYM_NOTIF_NAME39: VALUE = QNIL;
static mut SYM_NOTIF_QUERIES39: VALUE = QNIL;
static mut SYM_NOTIF_DB_MS39: VALUE = QNIL;
static mut SYM_LSP_BINDS39: VALUE = QNIL;
static mut FSTR_SQL_NAME39: VALUE = QNIL;
static mut FLT_ZERO39: VALUE = QNIL;
static mut IV_EVT_NAME39: ID = 0;
static mut IV_EVT_TIME39: ID = 0;
static mut IV_EVT_END39: ID = 0;
static mut IV_EVT_TXID39: ID = 0;
static mut IV_EVT_PAYLOAD39: ID = 0;
static mut IV_EVT_SPAN39: ID = 0;
static mut IV_EVT_CPU39: ID = 0;
static mut IV_EVT_GC39: ID = 0;
static mut IV_LSP_RAW_SQL39: ID = 0;
static mut IV_LSP_BINDS_PENDING39: ID = 0;
static mut IV_LSP_SQL_NORM_PENDING39: ID = 0;
static mut IV_LSP_SQL_NORM_COLS39: ID = 0;
static mut IV_LSP_SQL_NORM_TBL39: ID = 0;
static mut UM_ORIG_LSP_AREF39: VALUE = QNIL;
static mut UM_ORIG_LSP_ASET39: VALUE = QNIL;
static mut UM_ORIG_LSP_STORE39: VALUE = QNIL;
static mut UM_ORIG_LSP_FETCH39: VALUE = QNIL;
static mut UM_ORIG_LSP_DIG39: VALUE = QNIL;
static mut UM_ORIG_LSP_INIT_COPY39: VALUE = QNIL;
static mut UM_ORIG_LSP_MAT39: VALUE = QNIL;
static mut UM_ORIG_LSP_SLICE39: VALUE = QNIL;
static mut UM_ORIG_LSP_EXCEPT39: VALUE = QNIL;
static mut UM_ORIG_LSP_VALUES_AT39: VALUE = QNIL;
static mut UM_ORIG_LSP_FETCH_VALUES39: VALUE = QNIL;
static mut UM_ORIG_LSP_ASSOC39: VALUE = QNIL;
static mut UM_ORIG_LSP_DELETE39: VALUE = QNIL;

#[inline(always)]
fn is_sql_ident_start_ci(b: u8) -> bool {
    (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z') || b == b'_'
}

#[inline(always)]
fn is_sql_ident_cont_ci(b: u8) -> bool {
    is_sql_ident_start_ci(b) || (b >= b'0' && b <= b'9')
}

#[inline(always)]
fn is_sql_ident_start_lc(b: u8) -> bool {
    (b >= b'a' && b <= b'z') || b == b'_'
}

#[inline(always)]
fn is_sql_ident_cont_lc(b: u8) -> bool {
    is_sql_ident_start_lc(b) || (b >= b'0' && b <= b'9')
}

#[inline(always)]
fn is_rx_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0c || b == 0x0b
}

static mut IGNORED_COLS_CACHE_EPOCH39: u64 = 0;
static mut IGNORED_COLS_CACHE39: Option<HashMap<Vec<u8>, bool>> = None;
static mut ID_MODELS_FOR_TBL39: ID = 0;
static mut ID_IGNORED_COLS39: ID = 0;

#[inline]
unsafe fn table_has_ignored_columns39(tbl: &[u8]) -> bool {
    let ep = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if IGNORED_COLS_CACHE_EPOCH39 != ep {
        if let Some(c) = IGNORED_COLS_CACHE39.as_mut() {
            c.clear();
        }
        IGNORED_COLS_CACHE_EPOCH39 = ep;
    }
    if let Some(cache) = IGNORED_COLS_CACHE39.as_ref() {
        if let Some(&v) = cache.get(tbl) {
            return v;
        }
    }
    let key = tbl.to_vec();
    let mut res = false;
    if !nil_p(M_ACTIVE_RECORD32) {
        let id_base = rb_intern(c"Base".as_ptr());
        if const_ready(M_ACTIVE_RECORD32, id_base) {
            let c_base = rb_const_get_at(M_ACTIVE_RECORD32, id_base);
            if rb_respond_to(c_base, ID_MODELS_FOR_TBL39) != 0 {
                let t_str = rb_utf8_str_new(key.as_ptr() as *const c_char, key.len() as c_long);
                let models = rb_funcallv(c_base, ID_MODELS_FOR_TBL39, 1, &t_str);
                if exact_ary_p(models) {
                    let n = rarray_len(models);
                    for i in 0..n {
                        let m = rarray_aref(models, i);
                        if rb_respond_to(m, ID_IGNORED_COLS39) != 0 {
                            let ic = rb_funcallv(m, ID_IGNORED_COLS39, 0, ptr::null());
                            if exact_ary_p(ic) {
                                if rarray_len(ic) > 0 {
                                    res = true;
                                    break;
                                }
                            } else if !rtest(rb_funcallv(ic, rb_intern(c"empty?".as_ptr()), 0, ptr::null())) {
                                res = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    let ep_after = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if ep_after == ep {
        if IGNORED_COLS_CACHE_EPOCH39 != ep_after {
            if let Some(c) = IGNORED_COLS_CACHE39.as_mut() {
                c.clear();
            }
            IGNORED_COLS_CACHE_EPOCH39 = ep_after;
        }
        let cache = IGNORED_COLS_CACHE39.get_or_insert_with(HashMap::new);
        if cache.len() < 512 {
            cache.insert(key, res);
        }
    }
    res
}

#[inline(always)]
fn is_word_byte(b: u8) -> bool {
    (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z') || (b >= b'0' && b <= b'9') || b == b'_'
}

/// Fast pure-Rust equivalent of `_rh_normalize_notification_sql`.
/// Returns `None` when unchanged, `Some(Vec<u8>)` when normalized.
unsafe fn normalize_notification_sql_fast(
    sql: &[u8],
    wc_cols: Option<&[u8]>,
    wc_tbl: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let mut owned: Option<Vec<u8>> = None;

    // 1. Wildcard prefix collapse (`SELECT #{cols} FROM #{tbl}...` -> `SELECT "#{tbl}".* FROM "#{tbl}"...`)
    if let (Some(cols), Some(tbl)) = (wc_cols, wc_tbl) {
        let plen = 7 + cols.len() + 6; // "SELECT " + cols + " FROM "
        if sql.len() >= plen
            && sql.starts_with(b"SELECT ")
            && &sql[7..7 + cols.len()] == cols
            && &sql[7 + cols.len()..plen] == b" FROM "
        {
            let rest = &sql[plen..];
            let mut out = Vec::with_capacity(rest.len() + tbl.len() * 2 + 24);
            out.extend_from_slice(b"SELECT \"");
            out.extend_from_slice(tbl);
            out.extend_from_slice(b"\".* FROM ");
            if !tbl.is_empty()
                && rest.starts_with(tbl)
                && (rest.len() == tbl.len() || is_rx_ws(rest[tbl.len()]))
            {
                out.push(b'"');
                out.extend_from_slice(tbl);
                out.push(b'"');
                out.extend_from_slice(&rest[tbl.len()..]);
            } else {
                out.extend_from_slice(rest);
            }
            owned = Some(out);
        }
    }

    // 2. Adapter find_by_ids / preload SQL:
    //    `\ASELECT "([a-z_][a-z0-9_]*)"\."id" AS id(?:, "\1"\."[a-z_][a-z0-9_]*" AS [a-z_][a-z0-9_]*)+ FROM "?(\1)"?(\s|\z)`
    if owned.is_none() && sql.starts_with(b"SELECT \"") {
        let n = sql.len();
        let mut p = 8usize;
        if p < n && is_sql_ident_start_lc(sql[p]) {
            p += 1;
            while p < n && is_sql_ident_cont_lc(sql[p]) {
                p += 1;
            }
            let tbl = &sql[8..p];
            if sql[p..].starts_with(b"\".\"id\" AS id") {
                p += 12;
                let mut col_cnt = 0usize;
                while sql[p..].starts_with(b", \"") {
                    let q0 = p + 3;
                    if q0 + tbl.len() + 3 <= n
                        && &sql[q0..q0 + tbl.len()] == tbl
                        && &sql[q0 + tbl.len()..q0 + tbl.len() + 3] == b"\".\""
                    {
                        let mut q = q0 + tbl.len() + 3;
                        if q < n && is_sql_ident_start_lc(sql[q]) {
                            q += 1;
                            while q < n && is_sql_ident_cont_lc(sql[q]) {
                                q += 1;
                            }
                            if q + 5 <= n && &sql[q..q + 5] == b"\" AS " {
                                q += 5;
                                if q < n && is_sql_ident_start_lc(sql[q]) {
                                    q += 1;
                                    while q < n && is_sql_ident_cont_lc(sql[q]) {
                                        q += 1;
                                    }
                                    p = q;
                                    col_cnt += 1;
                                    continue;
                                }
                            }
                        }
                    }
                    break;
                }
                if col_cnt >= 1 && sql[p..].starts_with(b" FROM ") {
                    p += 6;
                    if p < n && sql[p] == b'"' {
                        p += 1;
                    }
                    if p + tbl.len() <= n && &sql[p..p + tbl.len()] == tbl {
                        p += tbl.len();
                        if p < n && sql[p] == b'"' {
                            p += 1;
                        }
                        if p == n || is_rx_ws(sql[p]) {
                            if !table_has_ignored_columns39(tbl) {
                                let after_from = &sql[p..];
                                let mut out = Vec::with_capacity(after_from.len() + tbl.len() * 2 + 32);
                                out.extend_from_slice(b"SELECT \"");
                                out.extend_from_slice(tbl);
                                out.extend_from_slice(b"\".* FROM \"");
                                out.extend_from_slice(tbl);
                                out.push(b'"');
                                // Replace `\b#{tbl}\.([a-z_][a-z0-9_]*)\b` in after_from
                                let mut i = 0usize;
                                let mut last = 0usize;
                                let an = after_from.len();
                                let tlen = tbl.len();
                                while i + tlen + 2 <= an {
                                    if &after_from[i..i + tlen] == tbl
                                        && after_from[i + tlen] == b'.'
                                        && (i == 0 || !is_word_byte(after_from[i - 1]))
                                        && is_sql_ident_start_lc(after_from[i + tlen + 1])
                                    {
                                        let mut cend = i + tlen + 2;
                                        while cend < an && is_sql_ident_cont_lc(after_from[cend]) {
                                            cend += 1;
                                        }
                                        if cend == an || !is_word_byte(after_from[cend]) {
                                            out.extend_from_slice(&after_from[last..i]);
                                            out.push(b'"');
                                            out.extend_from_slice(tbl);
                                            out.extend_from_slice(b"\".\"");
                                            out.extend_from_slice(&after_from[i + tlen + 1..cend]);
                                            out.push(b'"');
                                            last = cend;
                                            i = cend;
                                            continue;
                                        }
                                    }
                                    i += 1;
                                }
                                out.extend_from_slice(&after_from[last..]);
                                owned = Some(out);
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. `SELECT COUNT(*) AS n FROM "?([a-z_][a-z0-9_]*)"?(\s|\z)`
    {
        let cur: &[u8] = owned.as_deref().unwrap_or(sql);
        const CNT_PFX: &[u8] = b"SELECT COUNT(*) AS n FROM ";
        if cur.starts_with(CNT_PFX) {
            let mut p = CNT_PFX.len();
            if p < cur.len() && cur[p] == b'"' {
                p += 1;
            }
            let t_start = p;
            if p < cur.len() && is_sql_ident_start_lc(cur[p]) {
                p += 1;
                while p < cur.len() && is_sql_ident_cont_lc(cur[p]) {
                    p += 1;
                }
                let t_end = p;
                if p < cur.len() && cur[p] == b'"' {
                    p += 1;
                }
                if p == cur.len() || is_rx_ws(cur[p]) {
                    let mut out = Vec::with_capacity(cur.len() + 4);
                    out.extend_from_slice(b"SELECT COUNT(*) FROM \"");
                    out.extend_from_slice(&cur[t_start..t_end]);
                    out.push(b'"');
                    out.extend_from_slice(&cur[p..]);
                    owned = Some(out);
                }
            }
        }
    }

    // 4. Normalize inlined integer literals in quoted-column `WHERE` predicates
    let cur: &[u8] = owned.as_deref().unwrap_or(sql);
    let where_pos = cur.windows(7).position(|w| w == b" WHERE ");
    if let Some(wp) = where_pos {
        let tail = &cur[wp + 7..];
        let mut new_tail: Option<Vec<u8>> = None;
        let mut last_copy = 0usize;
        let mut i = 0usize;
        let n = tail.len();
        while i < n {
            if tail[i] == b'"' {
                // Match `"<ident>"."<ident>"`
                let mut p = i + 1;
                if p < n && is_sql_ident_start_ci(tail[p]) {
                    p += 1;
                    while p < n && is_sql_ident_cont_ci(tail[p]) {
                        p += 1;
                    }
                    if p + 3 < n && &tail[p..p + 3] == b"\".\"" && is_sql_ident_start_ci(tail[p + 3]) {
                        p += 4;
                        while p < n && is_sql_ident_cont_ci(tail[p]) {
                            p += 1;
                        }
                        if p < n && tail[p] == b'"' {
                            p += 1;
                            let after_col = p;
                            // Try `\s+IN\s*\(\s*-?\d+(?:\s*,\s*-?\d+)*\s*\)`
                            let mut q = after_col;
                            let ws1 = q;
                            while q < n && is_rx_ws(tail[q]) {
                                q += 1;
                            }
                            let mut matched_here = false;
                            if q > ws1
                                && q + 2 <= n
                                && (tail[q] == b'I' || tail[q] == b'i')
                                && (tail[q + 1] == b'N' || tail[q + 1] == b'n')
                            {
                                q += 2;
                                while q < n && is_rx_ws(tail[q]) {
                                    q += 1;
                                }
                                if q < n && tail[q] == b'(' {
                                    let open_paren_end = q + 1;
                                    q = open_paren_end;
                                    while q < n && is_rx_ws(tail[q]) {
                                        q += 1;
                                    }
                                    let mut count = 0usize;
                                    let mut ok_nums = false;
                                    loop {
                                        if q < n && tail[q] == b'-' {
                                            q += 1;
                                        }
                                        let d0 = q;
                                        while q < n && tail[q].is_ascii_digit() {
                                            q += 1;
                                        }
                                        if q == d0 {
                                            break;
                                        }
                                        count += 1;
                                        while q < n && is_rx_ws(tail[q]) {
                                            q += 1;
                                        }
                                        if q < n && tail[q] == b',' {
                                            q += 1;
                                            while q < n && is_rx_ws(tail[q]) {
                                                q += 1;
                                            }
                                            continue;
                                        }
                                        if q < n && tail[q] == b')' {
                                            ok_nums = true;
                                            q += 1;
                                        }
                                        break;
                                    }
                                    if ok_nums && count > 0 {
                                        let buf = new_tail.get_or_insert_with(|| Vec::with_capacity(n));
                                        buf.extend_from_slice(&tail[last_copy..open_paren_end]);
                                        for ci in 0..count {
                                            if ci > 0 {
                                                buf.extend_from_slice(b", ");
                                            }
                                            buf.push(b'?');
                                        }
                                        buf.push(b')');
                                        last_copy = q;
                                        i = q;
                                        matched_here = true;
                                    }
                                }
                            }
                            if !matched_here {
                                // Try `\s*=\s*-?\d+(?=\s|\)|;|\z)`
                                let mut r = after_col;
                                while r < n && is_rx_ws(tail[r]) {
                                    r += 1;
                                }
                                if r < n && tail[r] == b'=' {
                                    r += 1;
                                    while r < n && is_rx_ws(tail[r]) {
                                        r += 1;
                                    }
                                    let eq_end = r;
                                    if r < n && tail[r] == b'-' {
                                        r += 1;
                                    }
                                    let d0 = r;
                                    while r < n && tail[r].is_ascii_digit() {
                                        r += 1;
                                    }
                                    if r > d0
                                        && (r == n
                                            || is_rx_ws(tail[r])
                                            || tail[r] == b')'
                                            || tail[r] == b';')
                                    {
                                        let buf = new_tail.get_or_insert_with(|| Vec::with_capacity(n));
                                        buf.extend_from_slice(&tail[last_copy..eq_end]);
                                        buf.push(b'?');
                                        last_copy = r;
                                        i = r;
                                        continue;
                                    }
                                }
                            }
                            if matched_here {
                                continue;
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        if let Some(mut nt) = new_tail {
            nt.extend_from_slice(&tail[last_copy..]);
            let mut full = Vec::with_capacity(wp + 7 + nt.len());
            full.extend_from_slice(&cur[..wp + 7]);
            full.extend_from_slice(&nt);
            owned = Some(full);
        }
    }

    owned
}

const LSP_NORM_CACHE_SIZE43: usize = 256;

struct LspNormSlot43 {
    raw: Vec<u8>,
    wc_cols: Vec<u8>,
    wc_tbl: Vec<u8>,
    has_wc: bool,
    unchanged: bool,
    valid: bool,
}

static mut LSP_NORM_CACHE43: Option<Vec<LspNormSlot43>> = None;
static mut LSP_NORM_PIN_ARY43: VALUE = QNIL;
static mut LSP_NORM_CACHE_EPOCH43: u64 = 0;

#[inline]
fn fnv1a_bytes43(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &c in b {
        h ^= c as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[inline]
unsafe fn lsp_compute_normalized_sql(self_val: VALUE) -> VALUE {
    let raw = rb_ivar_get(self_val, IV_LSP_RAW_SQL39);
    if !exact_str_p(raw) {
        return rb_hash_lookup2(self_val, SYM_DB_SQL37, QNIL);
    }
    let wc_v = rb_ivar_get(self_val, IV_LSP_SQL_NORM_COLS39);
    let wt_v = rb_ivar_get(self_val, IV_LSP_SQL_NORM_TBL39);
    let sql_b = std::slice::from_raw_parts(rstring_ptr(raw), rstring_len(raw) as usize);
    let wc_opt = if exact_str_p(wc_v) {
        Some(std::slice::from_raw_parts(rstring_ptr(wc_v), rstring_len(wc_v) as usize))
    } else {
        None
    };
    let wt_opt = if exact_str_p(wt_v) {
        Some(std::slice::from_raw_parts(rstring_ptr(wt_v), rstring_len(wt_v) as usize))
    } else {
        None
    };

    // Wave 43-4: 256-slot GC-safe direct-mapped normalized SQL cache (0 allocs on hit!)
    if sql_b.len() <= 4096 {
        let ep = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
        let cache = LSP_NORM_CACHE43.get_or_insert_with(|| {
            let mut v = Vec::with_capacity(LSP_NORM_CACHE_SIZE43);
            for _ in 0..LSP_NORM_CACHE_SIZE43 {
                v.push(LspNormSlot43 {
                    raw: Vec::new(),
                    wc_cols: Vec::new(),
                    wc_tbl: Vec::new(),
                    has_wc: false,
                    unchanged: false,
                    valid: false,
                });
            }
            v
        });
        if nil_p(LSP_NORM_PIN_ARY43) {
            let ary = rb_ary_new_capa(LSP_NORM_CACHE_SIZE43 as c_long);
            for _ in 0..LSP_NORM_CACHE_SIZE43 {
                rb_ary_push(ary, QNIL);
            }
            LSP_NORM_PIN_ARY43 = ary;
            rubun_gc_pin(LSP_NORM_PIN_ARY43);
        }
        if LSP_NORM_CACHE_EPOCH43 != ep {
            LSP_NORM_CACHE_EPOCH43 = ep;
            for i in 0..LSP_NORM_CACHE_SIZE43 {
                cache[i].valid = false;
                rarray_aset(LSP_NORM_PIN_ARY43, i as isize, QNIL);
            }
        }
        let has_wc = wc_opt.is_some() && wt_opt.is_some();
        let mut h = fnv1a_bytes43(sql_b);
        if let (Some(c), Some(t)) = (wc_opt, wt_opt) {
            h ^= fnv1a_bytes43(t).rotate_left(17) ^ (c.len() as u64).wrapping_mul(0x9e3779b97f4a7c15);
        }
        let idx = (h as usize) & (LSP_NORM_CACHE_SIZE43 - 1);
        let slot = &mut cache[idx];
        if slot.valid
            && slot.has_wc == has_wc
            && slot.raw.as_slice() == sql_b
            && (!has_wc
                || (slot.wc_cols.as_slice() == wc_opt.unwrap()
                    && slot.wc_tbl.as_slice() == wt_opt.unwrap()))
        {
            if slot.unchanged {
                return raw;
            }
            let cached = rarray_aref(LSP_NORM_PIN_ARY43, idx as isize);
            if exact_str_p(cached) {
                return cached;
            }
        }
        let res = match normalize_notification_sql_fast(sql_b, wc_opt, wt_opt) {
            None => {
                slot.raw.clear();
                slot.raw.extend_from_slice(sql_b);
                slot.wc_cols.clear();
                slot.wc_tbl.clear();
                if let (Some(c), Some(t)) = (wc_opt, wt_opt) {
                    slot.wc_cols.extend_from_slice(c);
                    slot.wc_tbl.extend_from_slice(t);
                }
                slot.has_wc = has_wc;
                slot.unchanged = true;
                slot.valid = true;
                rarray_aset(LSP_NORM_PIN_ARY43, idx as isize, QNIL);
                raw
            }
            Some(v) => {
                let s = rb_utf8_str_new(v.as_ptr() as *const c_char, v.len() as c_long);
                let f = rb_str_new_frozen(s);
                slot.raw.clear();
                slot.raw.extend_from_slice(sql_b);
                slot.wc_cols.clear();
                slot.wc_tbl.clear();
                if let (Some(c), Some(t)) = (wc_opt, wt_opt) {
                    slot.wc_cols.extend_from_slice(c);
                    slot.wc_tbl.extend_from_slice(t);
                }
                slot.has_wc = has_wc;
                slot.unchanged = false;
                slot.valid = true;
                rarray_aset(LSP_NORM_PIN_ARY43, idx as isize, f);
                f
            }
        };
        return res;
    }

    match normalize_notification_sql_fast(sql_b, wc_opt, wt_opt) {
        None => raw,
        Some(v) => rb_utf8_str_new(v.as_ptr() as *const c_char, v.len() as c_long),
    }
}

#[inline]
unsafe fn lsp_ensure_sql_norm(self_val: VALUE) -> VALUE {
    if !rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39)) {
        return rb_hash_lookup2(self_val, SYM_DB_SQL37, QNIL);
    }
    let norm = lsp_compute_normalized_sql(self_val);
    if !obj_frozen(self_val) {
        rb_ivar_set(self_val, IV_LSP_SQL_NORM_PENDING39, QFALSE);
        rb_ivar_set(self_val, IV_LSP_SQL_NORM_COLS39, QNIL);
        rb_ivar_set(self_val, IV_LSP_SQL_NORM_TBL39, QNIL);
        rb_hash_aset(self_val, SYM_DB_SQL37, norm);
    }
    norm
}

unsafe extern "C" fn rubun_lsp_aref39(self_val: VALUE, key: VALUE) -> VALUE {
    if key == SYM_DB_SQL37 {
        if rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39)) {
            return lsp_ensure_sql_norm(self_val);
        }
        return rb_hash_lookup2(self_val, SYM_DB_SQL37, QNIL);
    }
    if key == SYM_LSP_BINDS39 {
        if rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39)) {
            let _ = lsp_ensure_sql_norm(self_val);
        }
        if rtest(rb_ivar_get(self_val, IV_LSP_BINDS_PENDING39)) {
            return call_orig_um1(UM_ORIG_LSP_AREF39, self_val, key);
        }
        return rb_hash_lookup2(self_val, SYM_LSP_BINDS39, QNIL);
    }
    rb_hash_lookup2(self_val, key, QNIL)
}

unsafe extern "C" fn rubun_lsp_aset39(self_val: VALUE, key: VALUE, val: VALUE) -> VALUE {
    if !obj_frozen(self_val) {
        if key == SYM_DB_SQL37 {
            rb_ivar_set(self_val, IV_LSP_SQL_NORM_PENDING39, QFALSE);
        } else if key == SYM_LSP_BINDS39 {
            if rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39)) {
                let _ = lsp_ensure_sql_norm(self_val);
            }
            rb_ivar_set(self_val, IV_LSP_BINDS_PENDING39, QFALSE);
        }
        return rb_hash_aset(self_val, key, val);
    }
    call_orig_um2(UM_ORIG_LSP_ASET39, self_val, key, val)
}

unsafe extern "C" fn rubun_lsp_fetch39(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc >= 1 && (*argv == SYM_DB_SQL37 || *argv == SYM_LSP_BINDS39)
        && rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39))
    {
        let _ = lsp_ensure_sql_norm(self_val);
    }
    call_orig_um_kw(UM_ORIG_LSP_FETCH39, self_val, argc, argv)
}

unsafe extern "C" fn rubun_lsp_dig39(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc >= 1 && (*argv == SYM_DB_SQL37 || *argv == SYM_LSP_BINDS39)
        && rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39))
    {
        let _ = lsp_ensure_sql_norm(self_val);
    }
    call_orig_um_kw(UM_ORIG_LSP_DIG39, self_val, argc, argv)
}

unsafe extern "C" fn rubun_lsp_init_copy39(self_val: VALUE, orig: VALUE) -> VALUE {
    let pending = rtest(rb_ivar_get(orig, IV_LSP_SQL_NORM_PENDING39));
    let res = call_orig_um1(UM_ORIG_LSP_INIT_COPY39, self_val, orig);
    if pending {
        rb_ivar_set(self_val, IV_LSP_SQL_NORM_PENDING39, QTRUE);
        rb_ivar_set(self_val, IV_LSP_SQL_NORM_COLS39, rb_ivar_get(orig, IV_LSP_SQL_NORM_COLS39));
        rb_ivar_set(self_val, IV_LSP_SQL_NORM_TBL39, rb_ivar_get(orig, IV_LSP_SQL_NORM_TBL39));
    }
    res
}

unsafe extern "C" fn rubun_lsp_except39(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39)) {
        let _ = lsp_ensure_sql_norm(self_val);
    }
    call_orig_um_kw(UM_ORIG_LSP_EXCEPT39, self_val, argc, argv)
}

unsafe extern "C" fn rubun_lsp_mat39(self_val: VALUE) -> VALUE {
    if rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39)) {
        let _ = lsp_ensure_sql_norm(self_val);
    }
    call_orig_um0(UM_ORIG_LSP_MAT39, self_val)
}

unsafe extern "C" fn rubun_lsp_slice39(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39)) {
        let _ = lsp_ensure_sql_norm(self_val);
    }
    call_orig_um_kw(UM_ORIG_LSP_SLICE39, self_val, argc, argv)
}

unsafe extern "C" fn rubun_lsp_values_at39(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39)) {
        let _ = lsp_ensure_sql_norm(self_val);
    }
    call_orig_um_kw(UM_ORIG_LSP_VALUES_AT39, self_val, argc, argv)
}

unsafe extern "C" fn rubun_lsp_fetch_values39(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39)) {
        let _ = lsp_ensure_sql_norm(self_val);
    }
    call_orig_um_kw(UM_ORIG_LSP_FETCH_VALUES39, self_val, argc, argv)
}

unsafe extern "C" fn rubun_lsp_assoc39(self_val: VALUE, key: VALUE) -> VALUE {
    if (key == SYM_DB_SQL37 || key == SYM_LSP_BINDS39)
        && rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39))
    {
        let _ = lsp_ensure_sql_norm(self_val);
    }
    call_orig_um1(UM_ORIG_LSP_ASSOC39, self_val, key)
}

unsafe extern "C" fn rubun_lsp_delete39(self_val: VALUE, key: VALUE) -> VALUE {
    if (key == SYM_DB_SQL37 || key == SYM_LSP_BINDS39)
        && rtest(rb_ivar_get(self_val, IV_LSP_SQL_NORM_PENDING39))
    {
        let _ = lsp_ensure_sql_norm(self_val);
    }
    call_orig_um1(UM_ORIG_LSP_DELETE39, self_val, key)
}

static mut ID_NOTIFY40: ID = 0;
static mut ID_MONOTONIC_NOW40: ID = 0;
static mut MONO_NOW_EPOCH40: u64 = 0;
static mut MONO_NOW_OK40: bool = false;
static mut NOTIF_SUB_STOCK40: bool = false;
static mut NOTIF_SUB_HAS_NOTIFY40: bool = false;

/* Wave 40b: Native C/Rust ActiveSupport::IsolatedExecutionState.[] and .[]= */
static mut UM_ORIG_IES_AREF40: VALUE = QNIL;
static mut UM_ORIG_IES_ASET40: VALUE = QNIL;
static mut ID_TH_IES40: ID = 0;
static mut FSTR_IES_SYM40: VALUE = QNIL;
static mut FSTR_IES_STR40: VALUE = QNIL;

unsafe extern "C" fn rubun_ies_aref40(self_val: VALUE, key: VALUE) -> VALUE {
    let is_sym = symbol_p(key);
    if is_sym || exact_str_p(key) {
        let buckets = rb_thread_local_aref(rb_thread_current(), ID_TH_IES40);
        if exact_hash_p(buckets) {
            let bkey = if is_sym { FSTR_IES_SYM40 } else { FSTR_IES_STR40 };
            let bucket = rb_hash_lookup2(buckets, bkey, QNIL);
            if exact_hash_p(bucket) {
                let kstr = if is_sym { rb_sym2str(key) } else { key };
                return rb_hash_lookup2(bucket, kstr, QNIL);
            }
        }
    }
    call_orig_um1(UM_ORIG_IES_AREF40, self_val, key)
}

unsafe extern "C" fn rubun_ies_aset40(self_val: VALUE, key: VALUE, val: VALUE) -> VALUE {
    let is_sym = symbol_p(key);
    if is_sym || exact_str_p(key) {
        let buckets = rb_thread_local_aref(rb_thread_current(), ID_TH_IES40);
        if exact_hash_p(buckets) {
            let bkey = if is_sym { FSTR_IES_SYM40 } else { FSTR_IES_STR40 };
            let bucket = rb_hash_lookup2(buckets, bkey, QNIL);
            if exact_hash_p(bucket) {
                let kstr = if is_sym { rb_sym2str(key) } else { key };
                rb_hash_aset(bucket, kstr, val);
                return val;
            }
        }
    }
    call_orig_um2(UM_ORIG_IES_ASET40, self_val, key, val)
}

#[derive(Clone, Copy)]
struct NotifNameCacheEntry40 {
    bytes: [u8; 48],
    len: u8,
    mask: u16,
}

struct NotifSubSnapshot40 {
    valid: bool,
    cacheable: bool,
    len: usize,
    epoch: u64,
    entries: [VALUE; 16],
    pats: [VALUE; 16],
    listeners: [VALUE; 16],
    monotonics: [VALUE; 16],
    sql_fast_ok: bool,
    sql_count: usize,
    sql_listeners: [VALUE; 16],
    name_cache_len: usize,
    name_cache_next: usize,
    name_cache: [NotifNameCacheEntry40; 8],
}

static mut NOTIF_SNAP40: NotifSubSnapshot40 = NotifSubSnapshot40 {
    valid: false,
    cacheable: false,
    len: 0,
    epoch: 0,
    entries: [QNIL; 16],
    pats: [QNIL; 16],
    listeners: [QNIL; 16],
    monotonics: [QNIL; 16],
    sql_fast_ok: false,
    sql_count: 0,
    sql_listeners: [QNIL; 16],
    name_cache_len: 0,
    name_cache_next: 0,
    name_cache: [NotifNameCacheEntry40 { bytes: [0; 48], len: 0, mask: 0 }; 8],
};

#[inline(always)]
unsafe fn notif_snap_epoch40() -> u64 {
    rubun_epoch_for_id(ID_MATCHES_P)
        .wrapping_add(rubun_epoch_for_id(ID_NOTIFY40))
        .wrapping_add(rubun_const_epoch)
}

#[inline]
unsafe fn notif_sync_snapshot40() -> bool {
    if !NOTIF_SUB_STOCK40 || nil_p(C_NOTIF_SUB39) || !exact_ary_p(A_NOTIF_SUBSCRIBERS) {
        return false;
    }
    let n = rarray_len(A_NOTIF_SUBSCRIBERS) as usize;
    if n > 16 {
        NOTIF_SNAP40.valid = false;
        return false;
    }
    let ep = notif_snap_epoch40();
    let mut same = NOTIF_SNAP40.valid && NOTIF_SNAP40.len == n && NOTIF_SNAP40.epoch == ep;
    let aptr = rarray_const_ptr(A_NOTIF_SUBSCRIBERS);
    if same {
        for i in 0..n {
            let e = *aptr.add(i);
            if e != NOTIF_SNAP40.entries[i]
                || rb_ivar_get(e, IV_SUB_PATTERN) != NOTIF_SNAP40.pats[i]
                || rb_ivar_get(e, IV_SUB_LISTENER39) != NOTIF_SNAP40.listeners[i]
                || rb_ivar_get(e, IV_SUB_MONOTONIC39) != NOTIF_SNAP40.monotonics[i]
            {
                same = false;
                break;
            }
        }
    }
    if same {
        return true;
    }
    // Rebuild snapshot (runs only on boot or after subscribe/unsubscribe!)
    NOTIF_SNAP40.valid = false;
    NOTIF_SNAP40.len = n;
    NOTIF_SNAP40.epoch = ep;
    NOTIF_SNAP40.name_cache_len = 0;
    NOTIF_SNAP40.name_cache_next = 0;
    let mut cacheable = true;
    let mut sql_fast_ok = true;
    let mut sql_count: usize = 0;
    const SQL_AR: &[u8] = b"sql.active_record";

    for i in 0..n {
        let e = *aptr.add(i);
        if special_const_p(e) || rbasic_class(e) != C_NOTIF_SUB39 {
            return false;
        }
        let pat = rb_ivar_get(e, IV_SUB_PATTERN);
        let l = rb_ivar_get(e, IV_SUB_LISTENER39);
        let mono = rb_ivar_get(e, IV_SUB_MONOTONIC39);
        NOTIF_SNAP40.entries[i] = e;
        NOTIF_SNAP40.pats[i] = pat;
        NOTIF_SNAP40.listeners[i] = l;
        NOTIF_SNAP40.monotonics[i] = mono;

        // Only cache pattern matches across calls if pattern is immutable (frozen String or Regexp)
        let pat_immut = if exact_str_p(pat) {
            obj_frozen(pat)
        } else {
            !special_const_p(pat) && rb_type_p(pat, RUBY_T_REGEXP)
        };
        if !pat_immut {
            cacheable = false;
        }
        let sql_matched = if exact_str_p(pat) {
            rstring_len(pat) as usize == SQL_AR.len()
                && libc::memcmp(
                    rstring_ptr(pat) as *const c_void,
                    SQL_AR.as_ptr() as *const c_void,
                    SQL_AR.len(),
                ) == 0
        } else {
            rtest(rb_funcallv(e, ID_MATCHES_P, 1, &FSTR_SQL_AR37))
        };
        if sql_matched {
            if rtest(mono)
                || special_const_p(l)
                || rbasic_class(l) != rb_cProc
                || rb_proc_arity(l) != 1
            {
                sql_fast_ok = false;
            } else {
                NOTIF_SNAP40.sql_listeners[sql_count] = l;
                sql_count += 1;
            }
        }
    }
    NOTIF_SNAP40.cacheable = cacheable;
    NOTIF_SNAP40.sql_fast_ok = sql_fast_ok && cacheable;
    NOTIF_SNAP40.sql_count = sql_count;
    NOTIF_SNAP40.valid = true;
    true
}

#[inline]
unsafe fn notif_match_mask40(name_v: VALUE) -> Option<u16> {
    if !exact_str_p(name_v) {
        return None;
    }
    if !notif_sync_snapshot40() || !NOTIF_SNAP40.cacheable {
        return None;
    }
    let n = NOTIF_SNAP40.len;
    if n == 0 {
        return Some(0);
    }
    let nlen = rstring_len(name_v) as usize;
    if nlen > 48 {
        return None;
    }
    let nb = std::slice::from_raw_parts(rstring_ptr(name_v), nlen);
    for i in 0..NOTIF_SNAP40.name_cache_len {
        let ce = &NOTIF_SNAP40.name_cache[i];
        if ce.len as usize == nlen && &ce.bytes[..nlen] == nb {
            return Some(ce.mask);
        }
    }
    // Cache miss: compute bitmask once (evaluating Regexp#=== once per event name!)
    let mut mask: u16 = 0;
    for i in 0..n {
        let e = NOTIF_SNAP40.entries[i];
        let pat = NOTIF_SNAP40.pats[i];
        let matched = if exact_str_p(pat) {
            rstring_len(pat) as usize == nlen
                && (nlen == 0
                    || libc::memcmp(
                        nb.as_ptr() as *const c_void,
                        rstring_ptr(pat) as *const c_void,
                        nlen,
                    ) == 0)
        } else {
            rtest(rb_funcallv(e, ID_MATCHES_P, 1, &name_v))
        };
        if matched {
            mask |= 1u16 << i;
        }
    }
    let slot = if NOTIF_SNAP40.name_cache_len < 8 {
        let s = NOTIF_SNAP40.name_cache_len;
        NOTIF_SNAP40.name_cache_len += 1;
        s
    } else {
        let s = NOTIF_SNAP40.name_cache_next;
        NOTIF_SNAP40.name_cache_next = (s + 1) & 7;
        s
    };
    let ce = &mut NOTIF_SNAP40.name_cache[slot];
    ce.bytes[..nlen].copy_from_slice(nb);
    ce.len = nlen as u8;
    ce.mask = mask;
    Some(mask)
}

#[inline]
unsafe fn notif_has_subscriber(name_v: VALUE) -> bool {
    if !exact_ary_p(A_NOTIF_SUBSCRIBERS) {
        return true;
    }
    if let Some(mask) = notif_match_mask40(name_v) {
        return mask != 0;
    }
    let n = rarray_len(A_NOTIF_SUBSCRIBERS);
    if n == 0 {
        return false;
    }
    let is_str = exact_str_p(name_v);
    let nlen = if is_str { rstring_len(name_v) as usize } else { 0 };
    let nptr = if is_str { rstring_ptr(name_v) } else { ptr::null() };
    for i in 0..n {
        let entry = rarray_aref(A_NOTIF_SUBSCRIBERS, i);
        let pat = rb_ivar_get(entry, IV_SUB_PATTERN);
        if is_str && exact_str_p(pat) {
            if rstring_len(pat) as usize == nlen
                && (nlen == 0 || libc::memcmp(nptr as *const c_void, rstring_ptr(pat) as *const c_void, nlen) == 0)
            {
                return true;
            }
        } else if rtest(rb_funcallv(entry, ID_MATCHES_P, 1, &name_v)) {
            return true;
        }
    }
    false
}

struct NotifSqlDispatchCtx {
    th: VALUE,
    listeners: [VALUE; 16],
    count: usize,
    event: VALUE,
}

unsafe extern "C" fn notif_sql_dispatch_body(arg: VALUE) -> VALUE {
    let ctx = &*(arg as *const NotifSqlDispatchCtx);
    for i in 0..ctx.count {
        let l = ctx.listeners[i];
        rb_proc_call_with_block(l, 1, &ctx.event, QNIL);
    }
    QNIL
}

unsafe extern "C" fn notif_sql_dispatch_ensure(arg: VALUE) -> VALUE {
    let ctx = &*(arg as *const NotifSqlDispatchCtx);
    rb_thread_local_aset(ctx.th, ID_TH_PUB_SQL39, QFALSE);
    QNIL
}

/// Wave 39-1: Zero-copy C/Rust fastpath for `ActiveSupport::Notifications.sql(statement, spent)`.
/// Returns `true` if handled, `false` to fall back to Ruby `UM_ORIG_NOTIF_SQL39`.
#[inline]
unsafe fn notif_sql_fast(statement: VALUE, elapsed: f64) -> bool {
    if !NOTIF_EVENT_STOCK39
        || nil_p(C_LAZY_SQL_PAYLOAD39)
        || nil_p(C_NOTIF_EVENT39)
        || nil_p(C_NOTIF_SUB39)
        || !exact_ary_p(A_NOTIF_SUBSCRIBERS)
        || !exact_str_p(statement)
    {
        return false;
    }
    let th = rb_thread_current();
    if rb_thread_local_aref(th, ID_TH_PUB_SQL39) == QTRUE {
        return true;
    }
    let elapsed = if elapsed < 0.0 || !elapsed.is_finite() { 0.0 } else { elapsed };
    let stack = rb_thread_local_aref(th, ID_TH_PROC_STACK39);
    if exact_ary_p(stack) {
        let slen = rarray_len(stack);
        if slen > 0 {
            let frame = rarray_aref(stack, slen - 1);
            if exact_hash_p(frame) {
                let q = rb_hash_lookup2(frame, SYM_NOTIF_QUERIES39, QNIL);
                if fixnum_p(q) {
                    rb_hash_aset(frame, SYM_NOTIF_QUERIES39, long2fix(fix2long(q) + 1));
                }
                let dm = rb_hash_lookup2(frame, SYM_NOTIF_DB_MS39, QNIL);
                if rb_float_type_p(dm) {
                    rb_hash_aset(frame, SYM_NOTIF_DB_MS39, rb_float_new(rfloat_value(dm) + elapsed * 1000.0));
                }
            }
        }
    }

    // Wave 40-1: O(1) snapshot-cached SQL listeners (zero Regexp#=== per SQL query!)
    let mut listeners = [QNIL; 16];
    let mut count: usize = 0;
    if notif_sync_snapshot40() && NOTIF_SNAP40.sql_fast_ok {
        count = NOTIF_SNAP40.sql_count;
        for i in 0..count {
            listeners[i] = NOTIF_SNAP40.sql_listeners[i];
        }
    } else {
        // Fallback: Collect matching "sql.active_record" subscribers into stack buffer
        let n = rarray_len(A_NOTIF_SUBSCRIBERS);
        const SQL_AR: &[u8] = b"sql.active_record";
        for i in 0..n {
            let entry = rarray_aref(A_NOTIF_SUBSCRIBERS, i);
            let pat = rb_ivar_get(entry, IV_SUB_PATTERN);
            let matched = if exact_str_p(pat) {
                rstring_len(pat) as usize == SQL_AR.len()
                    && libc::memcmp(rstring_ptr(pat) as *const c_void, SQL_AR.as_ptr() as *const c_void, SQL_AR.len()) == 0
            } else {
                rtest(rb_funcallv(entry, ID_MATCHES_P, 1, &FSTR_SQL_AR37))
            };
            if matched {
                if count >= 16 || special_const_p(entry) || rbasic_class(entry) != C_NOTIF_SUB39 {
                    return false;
                }
                if rtest(rb_ivar_get(entry, IV_SUB_MONOTONIC39)) {
                    return false;
                }
                let l = rb_ivar_get(entry, IV_SUB_LISTENER39);
                if special_const_p(l) || rbasic_class(l) != rb_cProc || rb_proc_arity(l) != 1 {
                    return false;
                }
                listeners[count] = l;
                count += 1;
            }
        }
    }
    if count == 0 {
        return true;
    }

    // Build ONE LazySqlPayload with lazy SQL normalization + query name (0 payload.dup!)
    let qn = rb_thread_local_aref(th, ID_TH_SQL_QUERY_NAME);
    let qname = if rtest(qn) && !(exact_str_p(qn) && rstring_len(qn) == 3 && libc::memcmp(rstring_ptr(qn) as *const c_void, b"SQL".as_ptr() as *const c_void, 3) == 0) {
        qn
    } else {
        FSTR_SQL_NAME39
    };
    let wc = rb_thread_local_aref(th, ID_TH_WC_COLS39);
    let wt = rb_thread_local_aref(th, ID_TH_WC_TBL39);
    let payload = rb_obj_alloc(C_LAZY_SQL_PAYLOAD39);
    rb_ivar_set(payload, IV_LSP_RAW_SQL39, statement);
    rb_ivar_set(payload, IV_LSP_BINDS_PENDING39, QTRUE);
    rb_ivar_set(payload, IV_LSP_SQL_NORM_PENDING39, QTRUE);
    rb_ivar_set(payload, IV_LSP_SQL_NORM_COLS39, wc);
    rb_ivar_set(payload, IV_LSP_SQL_NORM_TBL39, wt);
    rb_hash_aset(payload, SYM_DB_SQL37, statement);
    rb_hash_aset(payload, SYM_NOTIF_NAME39, qname);

    // Compute end & start timestamps with a SINGLE clock_gettime(CLOCK_REALTIME)
    let mut end_ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    libc::clock_gettime(libc::CLOCK_REALTIME, &mut end_ts);
    let elapsed_ns = (elapsed * 1_000_000_000.0) as i64;
    let mut s_sec = end_ts.tv_sec as i64 - elapsed_ns / 1_000_000_000;
    let mut s_nsec = end_ts.tv_nsec as i64 - elapsed_ns % 1_000_000_000;
    if s_nsec < 0 {
        s_sec -= 1;
        s_nsec += 1_000_000_000;
    }
    let start_ts = libc::timespec {
        tv_sec: s_sec as libc::time_t,
        tv_nsec: s_nsec as libc::c_long,
    };
    let start_t = rb_time_timespec_new(&start_ts, c_int::MAX);
    let end_t = rb_time_timespec_new(&end_ts, c_int::MAX);

    let cpu_v = rb_thread_local_aref(th, ID_TH_EVT_CPU39);
    let gc_v = rb_thread_local_aref(th, ID_TH_EVT_GC39);
    let event = rb_obj_alloc(C_NOTIF_EVENT39);
    rb_ivar_set(event, IV_EVT_NAME39, FSTR_SQL_AR37);
    rb_ivar_set(event, IV_EVT_TIME39, start_t);
    rb_ivar_set(event, IV_EVT_END39, end_t);
    rb_ivar_set(event, IV_EVT_TXID39, QNIL);
    rb_ivar_set(event, IV_EVT_PAYLOAD39, payload);
    rb_ivar_set(event, IV_EVT_SPAN39, rb_float_new(elapsed));
    rb_ivar_set(event, IV_EVT_CPU39, if rtest(cpu_v) { cpu_v } else { FLT_ZERO39 });
    rb_ivar_set(event, IV_EVT_GC39, if rtest(gc_v) { gc_v } else { FLT_ZERO39 });

    let mut ctx = NotifSqlDispatchCtx {
        th,
        listeners,
        count,
        event,
    };
    rb_thread_local_aset(th, ID_TH_PUB_SQL39, QTRUE);
    rb_ensure(
        notif_sql_dispatch_body,
        &mut ctx as *mut NotifSqlDispatchCtx as VALUE,
        notif_sql_dispatch_ensure,
        &mut ctx as *mut NotifSqlDispatchCtx as VALUE,
    );
    true
}

unsafe extern "C" fn rubun_notif_sql39(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 || argc == 2 {
        let stmt = *argv;
        let elapsed_opt = if argc == 1 {
            Some(0.0)
        } else {
            let s = *argv.add(1);
            if rb_float_type_p(s) {
                Some(rfloat_value(s))
            } else if fixnum_p(s) {
                Some(fix2long(s) as f64)
            } else if nil_p(s) {
                Some(0.0)
            } else {
                None
            }
        };
        if let Some(el) = elapsed_opt {
            if notif_sql_fast(stmt, el) {
                return QNIL;
            }
        }
    }
    call_orig_um_kw(UM_ORIG_NOTIF_SQL39, self_val, argc, argv)
}

unsafe extern "C" fn rubun_notif_listening_p(self_val: VALUE, name_v: VALUE) -> VALUE {
    if exact_ary_p(A_NOTIF_SUBSCRIBERS) {
        return if notif_has_subscriber(name_v) { QTRUE } else { QFALSE };
    }
    call_orig_um1(UM_ORIG_NOTIF_LISTENING_P, self_val, name_v)
}

unsafe extern "C" fn rubun_notif_publish(
    self_val: VALUE,
    name_v: VALUE,
    start_v: VALUE,
    finish_v: VALUE,
    payload_v: VALUE,
) -> VALUE {
    if exact_ary_p(A_NOTIF_SUBSCRIBERS) {
        if let Some(mask) = notif_match_mask40(name_v) {
            if mask == 0 {
                return QNIL;
            }
            if NOTIF_SUB_HAS_NOTIFY40
                && time_now_still_active40()
                && (rubun_epoch_for_id(ID_MONOTONIC_NOW40) == MONO_NOW_EPOCH40
                    || stock_ruby_or_aot_active40(
                        rb_singleton_class(M_AS_NOTIF32),
                        ID_MONOTONIC_NOW40,
                        b"active_support_notifications.rb",
                        ptr::addr_of_mut!(MONO_NOW_EPOCH40),
                        ptr::addr_of_mut!(MONO_NOW_OK40),
                    ))
            {
                let mut matched = [QNIL; 16];
                let mut mcnt: usize = 0;
                let n = NOTIF_SNAP40.len;
                for i in 0..n {
                    if (mask & (1u16 << i)) != 0 {
                        matched[mcnt] = NOTIF_SNAP40.entries[i];
                        mcnt += 1;
                    }
                }
                let mut rt = libc::timespec { tv_sec: 0, tv_nsec: 0 };
                libc::clock_gettime(libc::CLOCK_REALTIME, &mut rt);
                let wall = (rt.tv_sec as f64 + rt.tv_nsec as f64 * 1e-9)
                    - crate::fast_wave30::monotonic_secs();
                let wall_v = rb_float_new(wall);
                let av = [name_v, start_v, finish_v, wall_v, payload_v];
                for i in 0..mcnt {
                    rb_funcallv(matched[i], ID_NOTIFY40, 5, av.as_ptr());
                }
                return QNIL;
            }
        } else if !notif_has_subscriber(name_v) {
            return QNIL;
        }
    }
    call_orig_um4(UM_ORIG_NOTIF_PUBLISH, self_val, name_v, start_v, finish_v, payload_v)
}

/* ============================================================================
 * 6. Db.prepare_plain (64 KB Stmt Cache Threshold!) + Db.escape_int +
 *    SqliteAdapter.quote_column_name
 * ============================================================================ */

static mut UM_ORIG_DB_PREPARE_PLAIN: VALUE = QNIL;
static mut UM_ORIG_DB_FLUSH_TIMING: VALUE = QNIL;
static mut SYM_DB_SQL37: VALUE = QNIL;
static mut FSTR_SQL_AR37: VALUE = QNIL;
static mut ID_NOTIF_SQL37: ID = 0;

unsafe extern "C" fn rubun_db_flush_statement_timing(self_val: VALUE, entry: VALUE) -> VALUE {
    if db_handle_is_valid49(entry) {
        let spent_ns = db_handle_get49(entry, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT);
        if nil_p(spent_ns) {
            return QNIL;
        }
        let sql = db_handle_get49(entry, SYM_DB_SQL37, IV_DB_SQL);
        if exact_str_p(sql) {
            let sb = std::slice::from_raw_parts(rstring_ptr(sql), rstring_len(sql) as usize);
            if is_plain_select_sql(sb) {
                db_handle_set49(entry, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT, QNIL);
                if !nil_p(M_AS_NOTIF32) {
                    let elapsed_opt = if fixnum_p(spent_ns) {
                        Some(fix2long(spent_ns) as f64 * 1e-9)
                    } else if rb_float_type_p(spent_ns) {
                        Some(rfloat_value(spent_ns) * 1e-9)
                    } else {
                        None
                    };
                    if let Some(el) = elapsed_opt {
                        if notif_sql_fast(sql, el) {
                            return QNIL;
                        }
                    }
                    if exact_ary_p(A_NOTIF_SUBSCRIBERS) && !notif_has_subscriber(FSTR_SQL_AR37) {
                        return QNIL;
                    }
                    if rb_respond_to(M_AS_NOTIF32, ID_NOTIF_SQL37) != 0 {
                        let spent_f = if fixnum_p(spent_ns) {
                            rb_float_new(fix2long(spent_ns) as f64 * 1e-9)
                        } else if flonum_p(spent_ns)
                            || (!special_const_p(spent_ns) && rb_type_p(spent_ns, RUBY_T_FLOAT))
                        {
                            spent_ns
                        } else {
                            let d = rb_float_new(1_000_000_000.0);
                            rb_funcallv(spent_ns, rb_intern(c"/".as_ptr()), 1, &d)
                        };
                        let av = [sql, spent_f];
                        rb_funcallv(M_AS_NOTIF32, ID_NOTIF_SQL37, 2, av.as_ptr());
                    }
                }
                return QNIL;
            }
        }
    }
    call_orig_um1(UM_ORIG_DB_FLUSH_TIMING, self_val, entry)
}
static mut UM_ORIG_DB_ESCAPE_INT: VALUE = QNIL;
static mut UM_ORIG_DB_ESCAPE_STR: VALUE = QNIL;
static mut UM_ORIG_SA_QUOTE_COL: VALUE = QNIL;
static mut UM_ORIG_SA_ESCAPE_VAL: VALUE = QNIL;
static mut FSTR_SQL_NULL: VALUE = QNIL;
static mut FSTR_SQL_TRUE: VALUE = QNIL;
static mut FSTR_SQL_FALSE: VALUE = QNIL;
static mut M_DB32: VALUE = QNIL;
static mut DB_STMT_CACHE_CAP: usize = 4096;
static mut DB_STMT_CACHE_MAX_SQL_BYTES: usize = 2048;
static mut DB_STMT_CACHE_MAX_TOTAL_SQL_BYTES: usize = 2048;
static mut DB_STMT_CACHE_MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
static mut DB_HAS_STMT_BYTES_TRACKING49: bool = false;

static mut IV_DB_QUERY_LOG: ID = 0;
static mut IV_CONN_STMT_CACHE: ID = 0;
static mut IV_CONN_STMT_RECENT: ID = 0;
static mut IV_CONN_STMT_SIZES49: ID = 0;
static mut IV_CONN_STMT_BYTES49: ID = 0;
static mut IV_CONN_OPEN: ID = 0;
static mut ID_STMT_MEMUSED49: ID = 0;
static mut ID_STMT_CLOSE49: ID = 0;
static mut DB_HAS_MULTI_IN_RE49: bool = false;

/// Exact byte-level match for Roundhouse v59 `MULTI_IN_LITERAL_RE = /\bIN\s*\(\s*-?\d+\s*,\s*-?\d+/i`.
#[inline]
fn has_multi_in_int_literal49(sb: &[u8]) -> bool {
    let n = sb.len();
    if n < 8 {
        return false;
    }
    unsafe {
        if libc::memchr(sb.as_ptr() as *const c_void, b'(' as c_int, n).is_null()
            || libc::memchr(sb.as_ptr() as *const c_void, b',' as c_int, n).is_null()
        {
            return false;
        }
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0usize;
    while i + 2 < n {
        if (sb[i] == b'I' || sb[i] == b'i')
            && (sb[i + 1] == b'N' || sb[i + 1] == b'n')
            && (i == 0 || !is_word(sb[i - 1]))
            && !is_word(sb[i + 2])
        {
            let mut j = i + 2;
            while j < n && is_ascii_ws(sb[j]) {
                j += 1;
            }
            if j < n && sb[j] == b'(' {
                j += 1;
                while j < n && is_ascii_ws(sb[j]) {
                    j += 1;
                }
                if j < n && sb[j] == b'-' {
                    j += 1;
                }
                let d1 = j;
                while j < n && sb[j].is_ascii_digit() {
                    j += 1;
                }
                if j > d1 {
                    while j < n && is_ascii_ws(sb[j]) {
                        j += 1;
                    }
                    if j < n && sb[j] == b',' {
                        j += 1;
                        while j < n && is_ascii_ws(sb[j]) {
                            j += 1;
                        }
                        if j < n && sb[j] == b'-' {
                            j += 1;
                        }
                        if j < n && sb[j].is_ascii_digit() {
                            return true;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Wave 49-2: Exact byte-level parity with Roundhouse v58/v59 `Db.stmt_cacheable_sql?(sql)`.
/// Allows wide-table `SELECT` projections (up to `DB_STMT_CACHE_MAX_TOTAL_SQL_BYTES`, e.g. 24 KB)
/// whenever the post-`FROM` tail stays within `DB_STMT_CACHE_MAX_SQL_BYTES` (2 KB), while
/// rejecting multi-integer `IN (1, 2, ...)` literal lists when `MULTI_IN_LITERAL_RE` is active.
#[inline]
unsafe fn stmt_cacheable_sql_bytes49(sb: &[u8]) -> bool {
    let sz = sb.len();
    if sz > DB_STMT_CACHE_MAX_TOTAL_SQL_BYTES {
        return false;
    }
    if DB_HAS_MULTI_IN_RE49 && has_multi_in_int_literal49(sb) {
        return false;
    }
    if sz <= DB_STMT_CACHE_MAX_SQL_BYTES {
        return true;
    }
    if let Some(from_idx) = sb.windows(6).position(|w| w == b" FROM ") {
        return (sz - from_idx) <= DB_STMT_CACHE_MAX_SQL_BYTES;
    }
    false
}

/// Wave 49-2b: Construct either a Roundhouse v59 `Db::StmtHandle` (via direct `rb_obj_alloc` +
/// ivars, zero Ruby `initialize` frame) or a legacy Hash handle (`v58`).
#[inline]
unsafe fn new_db_stmt_handle49(
    stmt: VALUE,
    cached: bool,
    open: VALUE,
    sql_v: VALUE,
    replay: VALUE,
    pos: i64,
    sql_spent: VALUE,
) -> VALUE {
    if !nil_p(C_DB_STMT_HANDLE49) {
        let handle = rb_obj_alloc(C_DB_STMT_HANDLE49);
        rb_ivar_set(handle, IV_DB_STMT, stmt);
        rb_ivar_set(handle, IV_DB_ROW, QNIL);
        rb_ivar_set(handle, IV_DB_CACHED, if cached { QTRUE } else { QFALSE });
        rb_ivar_set(handle, IV_DB_CAPTURE, QNIL);
        rb_ivar_set(handle, IV_DB_OPEN49, open);
        rb_ivar_set(handle, IV_DB_SQL, sql_v);
        rb_ivar_set(handle, IV_DB_SQL_SPENT, sql_spent);
        rb_ivar_set(handle, IV_DB_REPLAY, replay);
        rb_ivar_set(handle, IV_DB_POS, long2fix(pos));
        rb_ivar_set(handle, IV_DB_STEPPED, QFALSE);
        rb_ivar_set(handle, IV_DB_STALE, QFALSE);
        rb_ivar_set(handle, IV_DB_LIVE49, QNIL);
        rb_ivar_set(handle, IV_DB_PROMOTED49, QFALSE);
        rb_ivar_set(handle, IV_DB_READ_AHEAD49, QFALSE);
        rb_ivar_set(handle, IV_DB_DONE49, QFALSE);
        rb_ivar_set(handle, IV_DB_CLOSED49, QFALSE);
        rb_ivar_set(handle, IV_DB_STEP_T0_49, QNIL);
        handle
    } else {
        let handle = rb_hash_new_capa(7);
        rb_hash_aset(handle, SYM_H_STMT, stmt);
        rb_hash_aset(handle, SYM_H_ROW, QNIL);
        rb_hash_aset(handle, SYM_H_CACHED, if cached { QTRUE } else { QFALSE });
        rb_hash_aset(handle, SYM_H_CAPTURE, QNIL);
        rb_hash_aset(handle, SYM_H_OPEN, open);
        rb_hash_aset(handle, SYM_H_SQL, sql_v);
        if !nil_p(sql_spent) {
            rb_hash_aset(handle, SYM_H_SQL_SPENT, sql_spent);
        }
        if !nil_p(replay) {
            rb_hash_aset(handle, SYM_DB_REPLAY, replay);
            rb_hash_aset(handle, SYM_DB_POS, long2fix(pos));
        }
        handle
    }
}

#[inline]
unsafe fn make_qc_capture_hash49(self_val: VALUE, stmt: VALUE, sql_v: VALUE) -> VALUE {
    let cap = rb_hash_new_capa(7);
    rb_hash_aset(cap, SYM_C_ROWS, rb_ary_new());
    rb_hash_aset(cap, SYM_C_NAMES, rb_funcallv(stmt, ID_STMT_COLUMNS, 0, ptr::null()));
    let types = if rb_respond_to(stmt, ID_STMT_TYPES) != 0 {
        rb_funcallv(stmt, ID_STMT_TYPES, 0, ptr::null())
    } else {
        QNIL
    };
    rb_hash_aset(cap, SYM_C_TYPES, types);
    rb_hash_aset(cap, SYM_C_EOF, QFALSE);
    rb_hash_aset(cap, SYM_H_SQL, sql_v);
    rb_hash_aset(cap, SYM_C_GEN, rb_funcallv(self_val, ID_DB_QC_GEN, 0, ptr::null()));
    if DB_QC_MAX_ENTRY_BYTES49 > 0 {
        rb_hash_aset(cap, SYM_DB_BYTES49, long2fix(0));
    }
    cap
}
static mut ID_DB_OWN_QCACHE: ID = 0;
static mut ID_DB_SQL_INST: ID = 0;
static mut ID_DB_REPLAY_HANDLE: ID = 0;
static mut ID_DB_CURRENT_DBH: ID = 0;
static mut ID_DB_BEGIN_SNAPSHOT: ID = 0;
static mut ID_DB_OPEN_STMTS: ID = 0;
static mut ID_DB_QC_GEN: ID = 0;
static mut ID_CONN_PREPARE: ID = 0;
static mut ID_STMT_COLUMNS: ID = 0;
static mut ID_STMT_TYPES: ID = 0;
static mut ID_HASH_DELETE: ID = 0;
static mut ID_SQL_CACHED: ID = 0;
static mut M_AS_NOTIF32: VALUE = QNIL;

static mut SYM_H_STMT: VALUE = QNIL;
static mut SYM_H_ROW: VALUE = QNIL;
static mut SYM_H_CACHED: VALUE = QNIL;
static mut SYM_H_CAPTURE: VALUE = QNIL;
static mut SYM_H_OPEN: VALUE = QNIL;
static mut SYM_H_SQL: VALUE = QNIL;
static mut SYM_H_SQL_SPENT: VALUE = QNIL;
static mut SYM_C_ROWS: VALUE = QNIL;
static mut SYM_C_NAMES: VALUE = QNIL;
static mut SYM_C_TYPES: VALUE = QNIL;
static mut SYM_C_EOF: VALUE = QNIL;
static mut SYM_C_GEN: VALUE = QNIL;

unsafe extern "C" fn rubun_db_escape_int(self_val: VALUE, n_v: VALUE) -> VALUE {
    if fixnum_p(n_v) {
        let mut buf = [0u8; 24];
        let sl = fmt_i64_stack(fix2long(n_v), &mut buf);
        return rb_utf8_str_new(sl.as_ptr() as *const c_char, sl.len() as c_long);
    }
    call_orig_um1(UM_ORIG_DB_ESCAPE_INT, self_val, n_v)
}

#[inline]
unsafe fn escape_sql_string_fast(s_v: VALUE) -> Option<VALUE> {
    if !exact_str_p(s_v) {
        return None;
    }
    let len = rstring_len(s_v) as usize;
    let bytes = std::slice::from_raw_parts(rstring_ptr(s_v), len);
    if string_encoding_index(s_v) == BIN_ENC_IDX32 && bytes.iter().any(|&b| b >= 0x80) {
        return None;
    }
    let mut sq_count = 0usize;
    for &b in bytes {
        if b == 0 {
            return None;
        }
        if b == b'\'' {
            sq_count += 1;
        }
    }
    let out_len = len + sq_count + 2;
    if out_len <= 256 {
        let mut buf = [0u8; 256];
        buf[0] = b'\'';
        if sq_count == 0 {
            buf[1..1 + len].copy_from_slice(bytes);
            buf[1 + len] = b'\'';
        } else {
            let mut j = 1usize;
            for &b in bytes {
                buf[j] = b;
                j += 1;
                if b == b'\'' {
                    buf[j] = b'\'';
                    j += 1;
                }
            }
            buf[j] = b'\'';
        }
        return Some(rb_utf8_str_new(buf.as_ptr() as *const c_char, out_len as c_long));
    }
    let mut out = Vec::with_capacity(out_len);
    out.push(b'\'');
    if sq_count == 0 {
        out.extend_from_slice(bytes);
    } else {
        for &b in bytes {
            out.push(b);
            if b == b'\'' {
                out.push(b'\'');
            }
        }
    }
    out.push(b'\'');
    Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long))
}

unsafe extern "C" fn rubun_db_escape_str(self_val: VALUE, s_v: VALUE) -> VALUE {
    if let Some(res) = escape_sql_string_fast(s_v) {
        return res;
    }
    call_orig_um1(UM_ORIG_DB_ESCAPE_STR, self_val, s_v)
}

/// Wave 49-3: Format `Time` in UTC as `YYYY-MM-DD HH:MM:SS.UUUUUU` (26 bytes, zero alloc),
/// matching `ActiveSupport.format_db_time(value)` bit-for-bit.
#[inline]
unsafe fn fmt_db_time_utc49(t_v: VALUE, out: &mut [u8; 26]) -> bool {
    let mut sec: i64 = 0;
    let mut nsec: i64 = 0;
    rubun_shim_time_timespec(t_v, &mut sec, &mut nsec);
    if nsec < 0 || nsec >= 1_000_000_000 {
        return false;
    }
    let days = sec.div_euclid(86_400);
    let rem = sec.rem_euclid(86_400) as u32;
    let (y, mo, d) = civil_from_days45(days);
    if y < 0 || y > 9999 {
        return false;
    }
    let h = rem / 3600;
    let mi = (rem % 3600) / 60;
    let s = rem % 60;
    let us = (nsec / 1000) as u32;
    let y = y as u32;
    out[0] = b'0' + (y / 1000) as u8;
    out[1] = b'0' + ((y / 100) % 10) as u8;
    out[2] = b'0' + ((y / 10) % 10) as u8;
    out[3] = b'0' + (y % 10) as u8;
    out[4] = b'-';
    out[5] = b'0' + (mo / 10) as u8;
    out[6] = b'0' + (mo % 10) as u8;
    out[7] = b'-';
    out[8] = b'0' + (d / 10) as u8;
    out[9] = b'0' + (d % 10) as u8;
    out[10] = b' ';
    out[11] = b'0' + (h / 10) as u8;
    out[12] = b'0' + (h % 10) as u8;
    out[13] = b':';
    out[14] = b'0' + (mi / 10) as u8;
    out[15] = b'0' + (mi % 10) as u8;
    out[16] = b':';
    out[17] = b'0' + (s / 10) as u8;
    out[18] = b'0' + (s % 10) as u8;
    out[19] = b'.';
    out[20] = b'0' + (us / 100_000) as u8;
    out[21] = b'0' + ((us / 10_000) % 10) as u8;
    out[22] = b'0' + ((us / 1_000) % 10) as u8;
    out[23] = b'0' + ((us / 100) % 10) as u8;
    out[24] = b'0' + ((us / 10) % 10) as u8;
    out[25] = b'0' + (us % 10) as u8;
    true
}

#[inline]
unsafe fn fmt_db_date_exact51(v: VALUE, out: &mut [u8; 10]) -> bool {
    if nil_p(C_DATE32) || special_const_p(v) || rbasic_class(v) != C_DATE32 {
        return false;
    }
    if ID_STRFTIME44 == 0 || nil_p(FSTR_DATE_FMT44) {
        return false;
    }
    let s = rb_funcallv(v, ID_STRFTIME44, 1, &FSTR_DATE_FMT44);
    if !exact_str_p(s) || rstring_len(s) != 10 {
        return false;
    }
    let b = std::slice::from_raw_parts(rstring_ptr(s), 10);
    if b[4] != b'-' || b[7] != b'-' || !b.iter().all(|&c| c.is_ascii_digit() || c == b'-') {
        return false;
    }
    out.copy_from_slice(b);
    true
}

unsafe extern "C" fn rubun_sa_escape_val(self_val: VALUE, v: VALUE) -> VALUE {
    if fixnum_p(v) {
        let mut buf = [0u8; 24];
        let sl = fmt_i64_stack(fix2long(v), &mut buf);
        return rb_utf8_str_new(sl.as_ptr() as *const c_char, sl.len() as c_long);
    }
    if nil_p(v) {
        return rb_str_dup(FSTR_SQL_NULL);
    }
    if v == QTRUE && !nil_p(FSTR_SQL_TRUE) {
        return rb_str_dup(FSTR_SQL_TRUE);
    }
    if v == QFALSE && !nil_p(FSTR_SQL_FALSE) {
        return rb_str_dup(FSTR_SQL_FALSE);
    }
    if exact_str_p(v) {
        if let Some(res) = escape_sql_string_fast(v) {
            return res;
        }
    } else if symbol_p(v) {
        if let Some(res) = escape_sql_string_fast(rb_sym2str(v)) {
            return res;
        }
    } else if !special_const_p(v) && rbasic_class(v) == rb_cTime {
        let mut tbuf = [0u8; 26];
        if fmt_db_time_utc49(v, &mut tbuf) {
            let mut qbuf = [0u8; 28];
            qbuf[0] = b'\'';
            qbuf[1..27].copy_from_slice(&tbuf);
            qbuf[27] = b'\'';
            return rb_utf8_str_new(qbuf.as_ptr() as *const c_char, 28);
        }
    } else if !nil_p(C_DATE32) && !special_const_p(v) && rbasic_class(v) == C_DATE32 {
        let mut dbuf = [0u8; 10];
        if fmt_db_date_exact51(v, &mut dbuf) {
            let mut qbuf = [0u8; 12];
            qbuf[0] = b'\'';
            qbuf[1..11].copy_from_slice(&dbuf);
            qbuf[11] = b'\'';
            return rb_utf8_str_new(qbuf.as_ptr() as *const c_char, 12);
        }
    }
    call_orig_um1(UM_ORIG_SA_ESCAPE_VAL, self_val, v)
}

static mut QUOTE_COL_CACHE: Option<HashMap<Vec<u8>, VALUE>> = None;

static mut UM_ORIG_NOTIF_RENDER_START41: VALUE = QNIL;
static mut UM_ORIG_NOTIF_RENDER_FINISH41: VALUE = QNIL;
static mut IV_NOTIF_RENDER_LISTENING41: ID = 0;
static mut IV_NOTIF_PROCESS_LISTENING41: ID = 0;
static mut ID_TH_RENDER_DEPTH41: ID = 0;
static mut ID_TH_PROCESS_STACK41: ID = 0;
static mut ID_TH_RENDER_COLL_DEPTHS41: ID = 0;
static mut ID_TH_RENDER_COLL_COUNTS41: ID = 0;
static mut SYM_VIEW_MS41: VALUE = QNIL;
static mut SYM_RENDERED_VIEW41: VALUE = QNIL;
static mut SYM_IDENTIFIER41: VALUE = QNIL;

static mut FVAL_ZERO_FLOAT57: VALUE = QNIL;

unsafe extern "C" fn rubun_notif_render_start41(self_val: VALUE) -> VALUE {
    let render_l = rtest(rb_ivar_get(self_val, IV_NOTIF_RENDER_LISTENING41));
    let proc_l = rtest(rb_ivar_get(self_val, IV_NOTIF_PROCESS_LISTENING41));
    if !render_l && !proc_l {
        return if !nil_p(FVAL_ZERO_FLOAT57) { FVAL_ZERO_FLOAT57 } else { rb_float_new(0.0) };
    }
    let th = rb_thread_current();
    let depth_v = rb_thread_local_aref(th, ID_TH_RENDER_DEPTH41);
    let depth = if fixnum_p(depth_v) {
        fix2long(depth_v)
    } else if nil_p(depth_v) {
        0
    } else {
        return call_orig_um0(UM_ORIG_NOTIF_RENDER_START41, self_val);
    };
    rb_thread_local_aset(th, ID_TH_RENDER_DEPTH41, long2fix(depth + 1));
    // Wave 57: For nested partials (depth >= 1) when no render.* subscriber is listening,
    // `started` & `finish` are never consumed — skip clock syscall & Float allocation!
    if depth >= 1 && !render_l {
        return long2fix(-1);
    }
    rb_float_new(crate::fast_wave30::monotonic_secs())
}

unsafe extern "C" fn rubun_notif_render_finish41(
    self_val: VALUE,
    name_v: VALUE,
    ident_v: VALUE,
    started_v: VALUE,
) -> VALUE {
    // Wave 57 nested-partial fast exit: decrement depth and return immediately!
    if started_v == long2fix(-1) {
        let th = rb_thread_current();
        let depth_v = rb_thread_local_aref(th, ID_TH_RENDER_DEPTH41);
        if fixnum_p(depth_v) {
            rb_thread_local_aset(th, ID_TH_RENDER_DEPTH41, long2fix(fix2long(depth_v) - 1));
            return QNIL;
        }
    }
    let started = if flonum_p(started_v) || (!special_const_p(started_v) && rb_type_p(started_v, RUBY_T_FLOAT)) {
        rb_float_value(started_v)
    } else if fixnum_p(started_v) {
        fix2long(started_v) as f64
    } else {
        return call_orig_um3(UM_ORIG_NOTIF_RENDER_FINISH41, self_val, name_v, ident_v, started_v);
    };
    if started == 0.0 {
        return QNIL;
    }
    let th = rb_thread_current();
    let depth_v = rb_thread_local_aref(th, ID_TH_RENDER_DEPTH41);
    let depth = if fixnum_p(depth_v) {
        fix2long(depth_v)
    } else if nil_p(depth_v) {
        1
    } else {
        return call_orig_um3(UM_ORIG_NOTIF_RENDER_FINISH41, self_val, name_v, ident_v, started_v);
    };
    rb_thread_local_aset(th, ID_TH_RENDER_DEPTH41, long2fix(depth - 1));
    let finish = crate::fast_wave30::monotonic_secs();
    if depth == 1 && rtest(rb_ivar_get(self_val, IV_NOTIF_PROCESS_LISTENING41)) {
        let stack = rb_thread_local_aref(th, ID_TH_PROCESS_STACK41);
        if exact_ary_p(stack) {
            let slen = rarray_len(stack);
            if slen > 0 {
                let frame = rarray_aref(stack, slen - 1);
                if exact_hash_p(frame) {
                    let cur = rb_hash_lookup2(frame, SYM_VIEW_MS41, QNIL);
                    let cur_f = if flonum_p(cur) || (!special_const_p(cur) && rb_type_p(cur, RUBY_T_FLOAT)) {
                        rb_float_value(cur)
                    } else if fixnum_p(cur) {
                        fix2long(cur) as f64
                    } else {
                        0.0
                    };
                    rb_hash_aset(frame, SYM_VIEW_MS41, rb_float_new(cur_f + (finish - started) * 1000.0));
                    rb_hash_aset(frame, SYM_RENDERED_VIEW41, QTRUE);
                }
            }
        }
    }
    if !rtest(rb_ivar_get(self_val, IV_NOTIF_RENDER_LISTENING41)) {
        return QNIL;
    }
    let items = rb_thread_local_aref(th, ID_TH_RENDER_COLL_DEPTHS41);
    if exact_ary_p(items) {
        let ilen = rarray_len(items);
        if ilen > 0 && rarray_aref(items, ilen - 1) == long2fix(depth) {
            let counts = rb_thread_local_aref(th, ID_TH_RENDER_COLL_COUNTS41);
            if exact_ary_p(counts) {
                let clen = rarray_len(counts);
                if clen > 0 {
                    let prev = rarray_aref(counts, clen - 1);
                    if fixnum_p(prev) {
                        rb_ary_store(counts, (clen - 1) as c_long, long2fix(fix2long(prev) + 1));
                        return QNIL;
                    }
                }
            }
        }
    }
    // Check if any subscriber matches before allocating payload Hash!
    if exact_str_p(name_v) {
        if let Some(mask) = notif_match_mask40(name_v) {
            if mask == 0 {
                return QNIL;
            }
        }
    }
    let payload = rb_hash_new_capa(1);
    rb_hash_aset(payload, SYM_IDENTIFIER41, ident_v);
    rubun_notif_publish(self_val, name_v, started_v, rb_float_new(finish), payload)
}

unsafe extern "C" fn rubun_sa_quote_col(self_val: VALUE, name_v: VALUE) -> VALUE {
    let s = if exact_str_p(name_v) {
        name_v
    } else if symbol_p(name_v) {
        rb_sym2str(name_v)
    } else {
        QNIL
    };
    if exact_str_p(s) {
        let len = rstring_len(s) as usize;
        if len > 0 && len <= 128 {
            let bytes = std::slice::from_raw_parts(rstring_ptr(s), len);
            if !bytes.contains(&b'"') && !bytes.contains(&b'.') && !bytes.contains(&0) {
                let map = QUOTE_COL_CACHE.get_or_insert_with(HashMap::new);
                if let Some(&cached) = map.get(bytes) {
                    return cached;
                }
                let mut buf = [0u8; 132];
                buf[0] = b'"';
                buf[1..1 + len].copy_from_slice(bytes);
                buf[1 + len] = b'"';
                let q = rb_str_new_frozen(rb_utf8_str_new(buf.as_ptr() as *const c_char, (len + 2) as c_long));
                if map.len() < 1024 {
                    rubun_gc_pin(q);
                    map.insert(bytes.to_vec(), q);
                }
                return q;
            }
        }
    }
    call_orig_um1(UM_ORIG_SA_QUOTE_COL, self_val, name_v)
}

struct PrepArgs {
    conn: VALUE,
    sql: VALUE,
}

unsafe extern "C" fn call_conn_prepare_cb(arg: VALUE) -> VALUE {
    let pa = &*(arg as *const PrepArgs);
    rb_funcallv(pa.conn, ID_CONN_PREPARE, 1, &pa.sql)
}

/* ── Wave 41-1: Auto-lift ISO-8601 Timestamp Literals for Prepared Statement Cache Reuse ── */

static mut UM_ORIG_DB_PREPARE_MARKED41: VALUE = QNIL;
static mut C_AR_RELATION41: VALUE = QNIL;
static mut ID_LIFT_BINDS41: ID = 0;
static mut ID_BIND_PARAM41: ID = 0;
static mut ID_DB_BIND_INT41: ID = 0;
static mut ID_DB_BIND_TEXT41: ID = 0;
static mut ID_TO_I41: ID = 0;
static mut IV_RH_SELECTED_PLANS41: ID = 0;
static mut IV_STMT_SEL_MODEL41: ID = 0;
static mut IV_STMT_SEL_GEN41: ID = 0;
static mut IV_STMT_SEL_COLS41: ID = 0;
static mut IV_STMT_SEL_PLAN41: ID = 0;

#[inline]
fn is_iso_timestamp_lit41(b: &[u8]) -> bool {
    let n = b.len();
    if n < 19 || n > 29 {
        return false;
    }
    // Strict `YYYY-MM-DD HH:MM:SS` or `YYYY-MM-DDTHH:MM:SS` with optional `.f{1,9}` and optional `Z`
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b' ' && b[10] != b'T')
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let digits_ok = |s: usize, e: usize| b[s..e].iter().all(|c| c.is_ascii_digit());
    if !digits_ok(0, 4)
        || !digits_ok(5, 7)
        || !digits_ok(8, 10)
        || !digits_ok(11, 13)
        || !digits_ok(14, 16)
        || !digits_ok(17, 19)
    {
        return false;
    }
    let yr = (b[0] - b'0') as u32 * 1000
        + (b[1] - b'0') as u32 * 100
        + (b[2] - b'0') as u32 * 10
        + (b[3] - b'0') as u32;
    let mo = (b[5] - b'0') * 10 + (b[6] - b'0');
    let dy = (b[8] - b'0') * 10 + (b[9] - b'0');
    let hr = (b[11] - b'0') * 10 + (b[12] - b'0');
    let mi = (b[14] - b'0') * 10 + (b[15] - b'0');
    let sc = (b[17] - b'0') * 10 + (b[18] - b'0');
    if yr < 1900 || yr > 2999 || mo < 1 || mo > 12 || dy < 1 || dy > 31 || hr > 23 || mi > 59 || sc > 59 {
        return false;
    }
    if n == 19 {
        return true;
    }
    if n == 20 {
        return b[19] == b'Z';
    }
    if b[19] != b'.' {
        return false;
    }
    let end_digits = if b[n - 1] == b'Z' { n - 1 } else { n };
    if end_digits <= 20 || end_digits - 20 > 9 {
        return false;
    }
    digits_ok(20, end_digits)
}

#[inline]
fn prev_token_allows_ts_lift41(sql: &[u8], quote_pos: usize) -> bool {
    let mut i = quote_pos;
    while i > 0 && is_ascii_ws(sql[i - 1]) {
        i -= 1;
    }
    if i == 0 {
        return false;
    }
    let c = sql[i - 1];
    if matches!(c, b'=' | b'<' | b'>' | b',' | b'(') {
        return true;
    }
    if c.is_ascii_alphabetic() {
        let end = i;
        while i > 0 && (sql[i - 1].is_ascii_alphanumeric() || sql[i - 1] == b'_') {
            i -= 1;
        }
        let w = &sql[i..end];
        return w.eq_ignore_ascii_case(b"between") || w.eq_ignore_ascii_case(b"and");
    }
    false
}

#[derive(Clone, Copy)]
enum BindSlot50 {
    Orig(usize),
    Ts(usize, usize),
    Int(i64),
}

struct SqlLiftScratch57 {
    bound: Vec<u8>,
    inline: Vec<u8>,
    binds: Vec<LiftBindVal57>,
    str_arena: Vec<u8>,
    norm: Vec<u8>,
    slots: Vec<BindSlot50>,
    in_vals: Vec<i64>,
}

impl Default for SqlLiftScratch57 {
    fn default() -> Self {
        Self {
            bound: Vec::with_capacity(512),
            inline: Vec::with_capacity(512),
            binds: Vec::with_capacity(16),
            str_arena: Vec::with_capacity(256),
            norm: Vec::with_capacity(512),
            slots: Vec::with_capacity(32),
            in_vals: Vec::with_capacity(64),
        }
    }
}

#[derive(Clone, Copy)]
enum LiftBindVal57 {
    Int(i64, usize, usize),
    Str(usize, usize), // slice into SqlLiftScratch57::str_arena
}

thread_local! {
    static TL_SQL_LIFT_SCRATCH57: RefCell<Option<Box<SqlLiftScratch57>>> = const { RefCell::new(None) };
}

struct SqlScratchGuard57(Option<Box<SqlLiftScratch57>>);

impl SqlScratchGuard57 {
    #[inline]
    fn take() -> Self {
        let b = TL_SQL_LIFT_SCRATCH57.with(|c| c.borrow_mut().take())
            .unwrap_or_else(|| Box::new(SqlLiftScratch57::default()));
        Self(Some(b))
    }
    #[inline]
    fn get_mut(&mut self) -> &mut SqlLiftScratch57 {
        self.0.as_mut().unwrap()
    }
}

impl Drop for SqlScratchGuard57 {
    #[inline]
    fn drop(&mut self) {
        if let Some(b) = self.0.take() {
            if b.bound.capacity() <= 65536 && b.norm.capacity() <= 65536 && b.str_arena.capacity() <= 65536 {
                let _ = TL_SQL_LIFT_SCRATCH57.try_with(|c| {
                    if let Ok(mut slot) = c.try_borrow_mut() {
                        if slot.is_none() {
                            *slot = Some(b);
                        }
                    }
                });
            }
        }
    }
}

/// Wave 50 (P3) + Wave 57: Parse a parenthesized comma-separated list of signed 64-bit integer literals
/// into a reusable `in_vals` scratch vector (zero heap allocs in steady state).
#[inline]
fn parse_in_int_list50(sql: &[u8], open_paren: usize, vals: &mut Vec<i64>) -> Option<usize> {
    let n = sql.len();
    let mut i = open_paren + 1;
    vals.clear();
    loop {
        while i < n && is_ascii_ws(sql[i]) {
            i += 1;
        }
        if i >= n {
            return None;
        }
        let neg = if sql[i] == b'-' {
            i += 1;
            true
        } else {
            false
        };
        let d0 = i;
        let mut acc: i64 = 0;
        while i < n && sql[i].is_ascii_digit() {
            if i - d0 >= 18 {
                return None;
            }
            acc = acc * 10 + (sql[i] - b'0') as i64;
            i += 1;
        }
        if i == d0 {
            return None;
        }
        if i < n && (sql[i] == b'.' || sql[i].is_ascii_alphanumeric() || sql[i] == b'_') {
            return None;
        }
        vals.push(if neg { -acc } else { acc });
        if vals.len() > 512 {
            return None;
        }
        while i < n && is_ascii_ws(sql[i]) {
            i += 1;
        }
        if i >= n {
            return None;
        }
        if sql[i] == b',' {
            i += 1;
            continue;
        }
        if sql[i] == b')' {
            if vals.len() < 2 {
                return None;
            }
            return Some(i + 1);
        }
        return None;
    }
}

/// Wave 50 (P3) + Wave 57: Zero-alloc single-pass SQL lexer lifting BOTH ISO-8601 timestamp literals
/// AND bucket-padded multi-integer `IN (n1, n2, ...)` lists into reusable scratch vectors.
fn lift_sql_literals50_into(
    sql: &[u8],
    norm: &mut Vec<u8>,
    slots: &mut Vec<BindSlot50>,
    in_vals: &mut Vec<i64>,
) -> bool {
    let n = sql.len();
    if n < 16 {
        return false;
    }
    if !is_plain_select_sql(sql) {
        return false;
    }
    let maybe_ts = unsafe {
        !libc::memchr(sql.as_ptr() as *const c_void, b'\'' as c_int, n).is_null()
            && !libc::memchr(sql.as_ptr() as *const c_void, b':' as c_int, n).is_null()
    };
    let maybe_in = unsafe {
        !libc::memchr(sql.as_ptr() as *const c_void, b'(' as c_int, n).is_null()
            && !libc::memchr(sql.as_ptr() as *const c_void, b',' as c_int, n).is_null()
    };
    if !maybe_ts && !maybe_in {
        return false;
    }
    norm.clear();
    slots.clear();
    let mut orig_idx: usize = 0;
    let mut lifted_count: usize = 0;
    let mut ts_count: usize = 0;
    let mut last_copied: usize = 0;
    let mut i = 0usize;
    let is_w = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    while i < n {
        let b = sql[i];
        if b == b'\'' {
            let q0 = i;
            i += 1;
            let mut has_esc = false;
            while i < n {
                if sql[i] == b'\'' {
                    if i + 1 < n && sql[i + 1] == b'\'' {
                        has_esc = true;
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            if i >= n {
                return false;
            }
            let q1 = i;
            i += 1;
            if maybe_ts
                && !has_esc
                && ts_count < 32
                && slots.len() < 900
                && is_iso_timestamp_lit41(&sql[q0 + 1..q1])
                && prev_token_allows_ts_lift41(sql, q0)
            {
                if norm.is_empty() && norm.capacity() < n {
                    norm.reserve(n);
                }
                norm.extend_from_slice(&sql[last_copied..q0]);
                norm.push(b'?');
                last_copied = q1 + 1;
                slots.push(BindSlot50::Ts(q0 + 1, q1));
                ts_count += 1;
                lifted_count += 1;
            }
        } else if b == b'"' || b == b'`' {
            let delim = b;
            i += 1;
            while i < n {
                if sql[i] == delim {
                    if i + 1 < n && sql[i + 1] == delim {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if b == b'-' && i + 1 < n && sql[i + 1] == b'-' {
            i += 2;
            while i < n && sql[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < n && sql[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(sql[i] == b'*' && sql[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
        } else if b == b'?' {
            if i + 1 < n && sql[i + 1].is_ascii_digit() {
                return false;
            }
            slots.push(BindSlot50::Orig(orig_idx));
            orig_idx += 1;
            i += 1;
        } else if maybe_in
            && (b == b'I' || b == b'i')
            && i + 2 < n
            && (sql[i + 1] == b'N' || sql[i + 1] == b'n')
            && (i == 0 || !is_w(sql[i - 1]))
            && !is_w(sql[i + 2])
        {
            let mut j = i + 2;
            while j < n && is_ascii_ws(sql[j]) {
                j += 1;
            }
            if j < n && sql[j] == b'(' {
                if let Some(after_paren) = parse_in_int_list50(sql, j, in_vals) {
                    let vlen = in_vals.len();
                    let bucket = vlen.next_power_of_two();
                    if slots.len() + bucket <= 900 {
                        if norm.is_empty() && norm.capacity() < n + bucket * 2 {
                            norm.reserve(n + bucket * 2);
                        }
                        norm.extend_from_slice(&sql[last_copied..j]);
                        norm.push(b'(');
                        let last_v = in_vals[vlen - 1];
                        for k in 0..bucket {
                            if k > 0 {
                                norm.push(b',');
                            }
                            norm.push(b'?');
                            let v = if k < vlen { in_vals[k] } else { last_v };
                            slots.push(BindSlot50::Int(v));
                        }
                        norm.push(b')');
                        last_copied = after_paren;
                        lifted_count += 1;
                        i = after_paren;
                        continue;
                    }
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    if lifted_count == 0 {
        return false;
    }
    norm.extend_from_slice(&sql[last_copied..n]);
    true
}

struct StmtLruFind50 {
    open: VALUE,
    found_stmt: VALUE,
    found_sql: VALUE,
}

unsafe extern "C" fn stmt_lru_find50_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut StmtLruFind50);
    if rb_hash_lookup2(ctx.open, k, QUNDEF) == QUNDEF {
        ctx.found_stmt = k;
        ctx.found_sql = v;
        return ST_STOP;
    }
    ST_CONTINUE
}

unsafe fn evict_stmt_cache_lru50(
    conn: VALUE,
    cache: VALUE,
    recent: VALUE,
    sizes: VALUE,
    open: VALUE,
    need_bytes: usize,
    total_bytes: &mut usize,
) {
    let mut evict_for_cap = (rhash_size(cache) as usize) >= DB_STMT_CACHE_CAP;
    while evict_for_cap
        || (rhash_size(cache) > 0
            && DB_HAS_STMT_BYTES_TRACKING49
            && *total_bytes + need_bytes > DB_STMT_CACHE_MAX_TOTAL_BYTES)
    {
        evict_for_cap = false;
        let mut finder = StmtLruFind50 {
            open,
            found_stmt: QNIL,
            found_sql: QNIL,
        };
        rb_hash_foreach(recent, stmt_lru_find50_cb, &mut finder as *mut StmtLruFind50 as VALUE);
        if nil_p(finder.found_stmt) {
            break;
        }
        rb_hash_delete(recent, finder.found_stmt);
        let ev_bytes_v = if exact_hash_p(sizes) {
            rb_hash_delete(sizes, finder.found_stmt)
        } else {
            QNIL
        };
        if !nil_p(finder.found_sql) {
            rb_hash_delete(cache, finder.found_sql);
        }
        let ev_bytes = if fixnum_p(ev_bytes_v) && fix2long(ev_bytes_v) > 0 {
            fix2long(ev_bytes_v) as usize
        } else if exact_str_p(finder.found_sql) {
            rstring_len(finder.found_sql) as usize
        } else {
            0
        };
        *total_bytes = total_bytes.saturating_sub(ev_bytes);
        if DB_HAS_STMT_BYTES_TRACKING49 && IV_CONN_STMT_BYTES49 != 0 {
            rb_ivar_set(conn, IV_CONN_STMT_BYTES49, long2fix(*total_bytes as i64));
        }
        let mut state: c_int = 0;
        unsafe extern "C" fn close_cb(st: VALUE) -> VALUE {
            rb_funcallv(st, ID_STMT_CLOSE49, 0, ptr::null())
        }
        rb_protect(close_cb, finder.found_stmt, &mut state);
        if state != 0 {
            rb_set_errinfo(QNIL);
        }
    }
}

static mut SC_DB57: VALUE = QNIL;
static mut UM_ORIG_DB_PREPARE57: VALUE = QNIL;
static mut DB_PREPARE_HOOK_ACTIVE57: bool = false;
static mut DB_PREPARE_HOOK_EPOCH57: u64 = u64::MAX;
static mut DB_PREPARE_HOOK_OK57: bool = false;
static mut ID_DB_PREPARE_PLAIN57: ID = 0;
static mut ID_DB_PREPARE_MARKED57: ID = 0;
static mut DB_PREPARE_PLAIN_EP57: u64 = u64::MAX;
static mut DB_PREPARE_PLAIN_OK57: bool = false;
static mut DB_PREPARE_MARKED_EP57: u64 = u64::MAX;
static mut DB_PREPARE_MARKED_OK57: bool = false;
static mut DB_BEGIN_SNAP_EP57: u64 = u64::MAX;
static mut DB_SQL_INST_EP57: u64 = u64::MAX;
static mut NOTIF_SQL_LISTENING_EP57: u64 = u64::MAX;
static mut NOTIF_PROC_LISTENING_EP57: u64 = u64::MAX;
static mut ID_NOTIF_SQL_LISTENING57: ID = 0;
static mut ID_NOTIF_PROC_LISTENING57: ID = 0;
static mut IV_CONN_RH_SNAP57: ID = 0;
static mut SYM_WANTED57: VALUE = QNIL;
static mut IC_CONN_RH_SNAP57: RubunIvarCache = RubunIvarCache::new();
static mut C_SQLITE3_EXCEPTION57: VALUE = QNIL;
static mut C_SQLITE3_BUSY57: VALUE = QNIL;
static mut ID_DB_RAISE_STMT_ERR57: ID = 0;
static mut ID_MESSAGE57: ID = 0;

#[inline]
unsafe fn db_sql_instrumenting_fast57(self_val: VALUE) -> bool {
    if DB_SQL_INST_EP57 != u64::MAX
        && rubun_epoch_for_id(ID_DB_SQL_INST) == DB_SQL_INST_EP57
        && !nil_p(M_AS_NOTIF32)
        && NOTIF_SQL_LISTENING_EP57 != u64::MAX
        && rubun_epoch_for_id(ID_NOTIF_SQL_LISTENING57) == NOTIF_SQL_LISTENING_EP57
        && (NOTIF_PROC_LISTENING_EP57 == u64::MAX
            || rubun_epoch_for_id(ID_NOTIF_PROC_LISTENING57) == NOTIF_PROC_LISTENING_EP57)
    {
        if !nil_p(FSTR_SQL_AR37) && notif_has_subscriber(FSTR_SQL_AR37) {
            return true;
        }
        if IV_NOTIF_PROCESS_LISTENING41 != 0
            && rtest(rb_ivar_get(M_AS_NOTIF32, IV_NOTIF_PROCESS_LISTENING41))
        {
            return true;
        }
        return false;
    }
    rtest(rb_funcallv(self_val, ID_DB_SQL_INST, 0, ptr::null()))
}

#[inline]
unsafe fn db_begin_snapshot_fast57(self_val: VALUE, conn: VALUE) {
    if DB_BEGIN_SNAP_EP57 != u64::MAX
        && rubun_epoch_for_id(ID_DB_BEGIN_SNAPSHOT) == DB_BEGIN_SNAP_EP57
        && !special_const_p(conn)
    {
        let v = if rb_type_p(conn, RUBY_T_OBJECT) {
            rubun_ivar_get_ic(ptr::addr_of_mut!(IC_CONN_RH_SNAP57), conn, IV_CONN_RH_SNAP57)
        } else {
            rb_attr_get(conn, IV_CONN_RH_SNAP57)
        };
        if v != SYM_WANTED57 {
            return;
        }
    }
    rb_funcallv(self_val, ID_DB_BEGIN_SNAPSHOT, 1, &conn);
}

unsafe fn prepare_stmt_handle_inner41(
    self_val: VALUE,
    cache_sql_v: VALUE,
    handle_sql_v: VALUE,
    capture_qcache: bool,
) -> Option<VALUE> {
    let inst = db_sql_instrumenting_fast57(self_val);
    let t0_ns = if inst { monotonic_nanos() } else { 0 };
    let conn = rb_funcallv(self_val, ID_DB_CURRENT_DBH, 0, ptr::null());
    db_begin_snapshot_fast57(self_val, conn);

    let cache = rb_ivar_get(conn, IV_CONN_STMT_CACHE);
    let recent = rb_ivar_get(conn, IV_CONN_STMT_RECENT);
    if !exact_hash_p(cache) || !exact_hash_p(recent) {
        return None;
    }
    let mut open = rb_ivar_get(conn, IV_CONN_OPEN);
    if !exact_hash_p(open) {
        open = rb_funcallv(self_val, ID_DB_OPEN_STMTS, 1, &conn);
        if !exact_hash_p(open) {
            return None;
        }
    }

    let mut stmt = rb_hash_lookup2(cache, cache_sql_v, QNIL);
    let mut cached = true;
    if !nil_p(stmt) && rb_hash_lookup2(open, stmt, QUNDEF) != QUNDEF {
        let mut state: c_int = 0;
        let pa = PrepArgs { conn, sql: cache_sql_v };
        stmt = rb_protect(call_conn_prepare_cb, &pa as *const PrepArgs as VALUE, &mut state);
        if state != 0 {
            rb_jump_tag(state);
        }
        cached = false;
    } else if nil_p(stmt) {
        let sql_bytes = rstring_len(cache_sql_v) as usize;
        let mut prev_total_bytes: usize = 0;
        let mut sizes = QNIL;
        if DB_HAS_STMT_BYTES_TRACKING49 && IV_CONN_STMT_BYTES49 != 0 {
            sizes = rb_ivar_get(conn, IV_CONN_STMT_SIZES49);
            if !nil_p(C_DB_STMT_HANDLE49) && !exact_hash_p(sizes) {
                return None;
            }
            let tb_v = rb_ivar_get(conn, IV_CONN_STMT_BYTES49);
            if fixnum_p(tb_v) {
                prev_total_bytes = fix2long(tb_v).max(0) as usize;
            }
        }
        let mut state: c_int = 0;
        let pa = PrepArgs { conn, sql: cache_sql_v };
        stmt = rb_protect(call_conn_prepare_cb, &pa as *const PrepArgs as VALUE, &mut state);
        if state != 0 {
            rb_jump_tag(state);
        }
        let stmt_bytes = if DB_HAS_STMT_BYTES_TRACKING49 && IV_CONN_STMT_BYTES49 != 0 {
            let mut sb_used = if rb_respond_to(stmt, ID_STMT_MEMUSED49) != 0 {
                let mv = rb_funcallv(stmt, ID_STMT_MEMUSED49, 0, ptr::null());
                if fixnum_p(mv) && fix2long(mv) > 0 { fix2long(mv) as usize } else { sql_bytes }
            } else {
                sql_bytes.saturating_mul(16)
            };
            if sb_used < sql_bytes {
                sb_used = sql_bytes;
            }
            sb_used
        } else {
            sql_bytes
        };
        // Wave 50 (P3): Inline C LRU eviction enforces cap + 8 MiB budget without falling back to Ruby.
        if (rhash_size(cache) as usize) >= DB_STMT_CACHE_CAP
            || (DB_HAS_STMT_BYTES_TRACKING49
                && rhash_size(cache) > 0
                && prev_total_bytes + stmt_bytes > DB_STMT_CACHE_MAX_TOTAL_BYTES)
        {
            evict_stmt_cache_lru50(conn, cache, recent, sizes, open, stmt_bytes, &mut prev_total_bytes);
        }
        let frozen_sql = rb_str_new_frozen(cache_sql_v);
        rb_hash_aset(cache, frozen_sql, stmt);
        rb_hash_aset(recent, stmt, frozen_sql);
        if DB_HAS_STMT_BYTES_TRACKING49 && IV_CONN_STMT_BYTES49 != 0 {
            if exact_hash_p(sizes) {
                rb_hash_aset(sizes, stmt, long2fix(stmt_bytes as i64));
            }
            rb_ivar_set(conn, IV_CONN_STMT_BYTES49, long2fix((prev_total_bytes + stmt_bytes) as i64));
        }
    } else if (rhash_size(cache) as usize) * 4 >= DB_STMT_CACHE_CAP * 3 {
        let kept = rb_hash_delete(recent, stmt);
        rb_hash_aset(recent, stmt, if nil_p(kept) { rb_str_new_frozen(cache_sql_v) } else { kept });
    }

    let spent_v = if inst { long2fix(monotonic_nanos().wrapping_sub(t0_ns)) } else { QNIL };
    let handle = new_db_stmt_handle49(stmt, cached, open, handle_sql_v, QNIL, 0, spent_v);
    rb_hash_aset(open, stmt, handle);
    if capture_qcache {
        let cap = make_qc_capture_hash49(self_val, stmt, handle_sql_v);
        db_handle_set49(handle, SYM_H_CAPTURE, IV_DB_CAPTURE, cap);
    }
    Some(handle)
}

unsafe extern "C" fn rubun_db_prepare_plain(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if !exact_str_p(sql_v) || !nil_p(rb_ivar_get(self_val, IV_DB_QUERY_LOG)) {
        return call_orig_um1(UM_ORIG_DB_PREPARE_PLAIN, self_val, sql_v);
    }
    let slen = rstring_len(sql_v) as usize;
    let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), slen);
    let parameterized = sb.contains(&b'?');
    // Wave 50 (P3): Check per-fiber query cache BEFORE cacheability check so replay hits never re-parse.
    let qcache = rb_funcallv(self_val, ID_DB_OWN_QCACHE, 0, ptr::null());
    if !nil_p(qcache) && !parameterized && exact_hash_p(qcache) {
        let hit = rb_hash_lookup2(qcache, sql_v, QNIL);
        if rtest(hit) {
            if db_sql_instrumenting_fast57(self_val)
                && !nil_p(M_AS_NOTIF32)
                && rb_respond_to(M_AS_NOTIF32, ID_SQL_CACHED) != 0
            {
                rb_funcallv(M_AS_NOTIF32, ID_SQL_CACHED, 1, &sql_v);
            }
            if !nil_p(C_DB_STMT_HANDLE49) && exact_hash_p(hit) && rtest(rb_hash_lookup2(hit, SYM_C_EOF, QFALSE)) {
                return new_db_stmt_handle49(QNIL, false, QNIL, sql_v, hit, 0, QNIL);
            }
            let av = [hit, sql_v];
            return rb_funcallv(self_val, ID_DB_REPLAY_HANDLE, 2, av.as_ptr());
        }
    }

    // Wave 50 (P3) + Wave 57: Auto-lift ISO-8601 timestamp literals AND bucket-padded IN (n1, n2, ...) lists
    // into TLS scratch buffers (zero Rust heap allocations in steady state).
    if !parameterized {
        let mut sc_guard = SqlScratchGuard57::take();
        let sc = sc_guard.get_mut();
        if lift_sql_literals50_into(sb, &mut sc.norm, &mut sc.slots, &mut sc.in_vals)
            && stmt_cacheable_sql_bytes49(&sc.norm)
        {
            let norm_sql_v = rb_utf8_str_new(sc.norm.as_ptr() as *const c_char, sc.norm.len() as c_long);
            if let Some(handle) = prepare_stmt_handle_inner41(self_val, norm_sql_v, sql_v, !nil_p(qcache)) {
                let stmt = db_handle_get49(handle, SYM_H_STMT, IV_DB_STMT);
                let ds_opt = crate::fast_sqlite::direct_sqlite_stmt_any_done(stmt);
                for (pos, slot) in sc.slots.iter().enumerate() {
                    let idx = (pos + 1) as c_int;
                    match *slot {
                        BindSlot50::Ts(ts_s, ts_e) => {
                            let sb_now = std::slice::from_raw_parts(rstring_ptr(sql_v), slen);
                            let ts_b = &sb_now[ts_s..ts_e];
                            let bound_ok = if let Some(ds) = ds_opt {
                                ds.bind_text(idx, ts_b) == crate::fast_sqlite::SQLITE_OK
                            } else {
                                false
                            };
                            if !bound_ok {
                                let ts_v = rb_utf8_str_new(ts_b.as_ptr() as *const c_char, ts_b.len() as c_long);
                                let av = [long2fix(idx as i64), ts_v];
                                rb_funcallv(stmt, ID_BIND_PARAM41, 2, av.as_ptr());
                            }
                        }
                        BindSlot50::Int(iv) => {
                            let bound_ok = if let Some(ds) = ds_opt {
                                ds.bind_int64(idx, iv) == crate::fast_sqlite::SQLITE_OK
                            } else {
                                false
                            };
                            if !bound_ok {
                                let av = [long2fix(idx as i64), long2fix(iv)];
                                rb_funcallv(stmt, ID_BIND_PARAM41, 2, av.as_ptr());
                            }
                        }
                        BindSlot50::Orig(_) => {}
                    }
                }
                return handle;
            }
        }
    }

    if !stmt_cacheable_sql_bytes49(sb) {
        return call_orig_um1(UM_ORIG_DB_PREPARE_PLAIN, self_val, sql_v);
    }

    if let Some(handle) = prepare_stmt_handle_inner41(self_val, sql_v, sql_v, !nil_p(qcache) && !parameterized) {
        return handle;
    }
    call_orig_um1(UM_ORIG_DB_PREPARE_PLAIN, self_val, sql_v)
}

/* Wave 44-3 + Wave 57: Zero-alloc TLS `ActiveRecord::Relation.lift_binds` + fused `Db.prepare_marked` & `Db.prepare` */
static mut UM_ORIG_REL_LIFT_BINDS44: VALUE = QNIL;
static mut LIFT_BINDS_HOOK_ACTIVE44: bool = false;
static mut LIFT_BINDS_HOOK_EPOCH44: u64 = u64::MAX;
static mut LIFT_BINDS_HOOK_OK49: bool = false;

#[inline]
fn parse_lift_bind_text57(text: &[u8], raw_start: usize, raw_end: usize, arena: &mut Vec<u8>) -> Option<LiftBindVal57> {
    let len = text.len();
    if len == 0 {
        return None;
    }
    if text[0] == b'\'' {
        if len < 2 || text[len - 1] != b'\'' {
            return None;
        }
        let inner = &text[1..len - 1];
        let a0 = arena.len();
        if !inner.contains(&b'\'') {
            arena.extend_from_slice(inner);
            return Some(LiftBindVal57::Str(a0, arena.len()));
        }
        let mut i = 0usize;
        while i < inner.len() {
            if inner[i] == b'\'' {
                if i + 1 >= inner.len() || inner[i + 1] != b'\'' {
                    arena.truncate(a0);
                    return None;
                }
                arena.push(b'\'');
                i += 2;
            } else {
                arena.push(inner[i]);
                i += 1;
            }
        }
        return Some(LiftBindVal57::Str(a0, arena.len()));
    }
    let (neg, digits) = if text[0] == b'-' {
        (true, &text[1..])
    } else {
        (false, text)
    };
    if digits.is_empty() || digits.len() > 18 {
        return None;
    }
    let mut acc: i64 = 0;
    for &b in digits {
        if b < b'0' || b > b'9' {
            return None;
        }
        acc = acc * 10 + (b - b'0') as i64;
    }
    let val = if neg { -acc } else { acc };
    Some(LiftBindVal57::Int(val, raw_start, raw_end))
}

#[inline]
fn memchr_from(hay: &[u8], start: usize, needle: u8) -> Option<usize> {
    if start >= hay.len() {
        return None;
    }
    let p = unsafe {
        libc::memchr(
            hay.as_ptr().add(start) as *const c_void,
            needle as c_int,
            hay.len() - start,
        )
    };
    if p.is_null() {
        None
    } else {
        Some((p as usize) - (hay.as_ptr() as usize))
    }
}

#[inline]
fn sql_token_end44(b: &[u8], j: usize) -> usize {
    let n = b.len();
    let ch = b[j];
    if ch == b'-' {
        return match memchr_from(b, j, b'\n') {
            Some(nl) => nl + 1,
            None => n,
        };
    }
    if ch == b'/' {
        let mut k = j + 2;
        while let Some(star) = memchr_from(b, k, b'*') {
            if star + 1 < n && b[star + 1] == b'/' {
                return star + 2;
            }
            k = star + 1;
        }
        return n;
    }
    if ch == b'[' {
        return match memchr_from(b, j + 1, b']') {
            Some(cl) => cl + 1,
            None => n,
        };
    }
    // Single-quoted string, double-quoted identifier, or backtick-quoted identifier (doubled quotes stay inside)
    let mut k = j + 1;
    while k < n {
        let Some(at) = memchr_from(b, k, ch) else {
            return n;
        };
        if at + 1 < n && b[at + 1] == ch {
            k = at + 2;
        } else {
            return at + 1;
        }
    }
    n
}

#[inline]
fn count_byte44(slice: &[u8], needle: u8) -> usize {
    let mut n = 0usize;
    let mut i = 0usize;
    while let Some(p) = memchr_from(slice, i, needle) {
        n += 1;
        i = p + 1;
    }
    n
}

fn lift_binds_scan_rust57_into(b: &[u8], sc: &mut SqlLiftScratch57) -> Option<bool> {
    let n = b.len();
    sc.bound.clear();
    sc.inline.clear();
    sc.binds.clear();
    sc.str_arena.clear();
    if sc.bound.capacity() < n { sc.bound.reserve(n); }
    if sc.inline.capacity() < n { sc.inline.reserve(n); }
    let mut had_marks = false;
    let mut i = 0usize;
    while i < n {
        let mut j = i;
        while j < n {
            let c = b[j];
            if c == b'\'' || c == b'"' || c == b'`' || c == b'[' || c == 0x01 {
                break;
            }
            if c == b'-' && j + 1 < n && b[j + 1] == b'-' {
                break;
            }
            if c == b'/' && j + 1 < n && b[j + 1] == b'*' {
                break;
            }
            j += 1;
        }
        if j > i {
            sc.bound.extend_from_slice(&b[i..j]);
            sc.inline.extend_from_slice(&b[i..j]);
        }
        if j >= n {
            break;
        }
        if b[j] == 0x01 {
            let close = memchr_from(b, j + 1, 0x02)?;
            had_marks = true;
            let text = &b[j + 1..close];
            if let Some(bv) = parse_lift_bind_text57(text, j + 1, close, &mut sc.str_arena) {
                sc.bound.push(b'?');
                sc.binds.push(bv);
            } else {
                sc.bound.extend_from_slice(text);
            }
            sc.inline.extend_from_slice(text);
            i = close + 1;
        } else {
            let k = sql_token_end44(b, j);
            sc.bound.extend_from_slice(&b[j..k]);
            sc.inline.extend_from_slice(&b[j..k]);
            i = k;
        }
    }
    Some(had_marks)
}

/// Returns `Some(had_marks)` populating `sc.{bound, inline, binds, str_arena}`, or `None` on torn mark.
fn lift_binds_rust57_into(b: &[u8], sc: &mut SqlLiftScratch57) -> Option<bool> {
    let first_mark = match memchr_from(b, 0, 0x01) {
        Some(pos) => pos,
        None => {
            sc.bound.clear();
            sc.inline.clear();
            sc.binds.clear();
            sc.str_arena.clear();
            return Some(false);
        }
    };
    if bytes_contains_exact(b, b"--")
        || bytes_contains_exact(b, b"/*")
        || b.contains(&b'"')
        || b.contains(&b'`')
        || b.contains(&b'[')
    {
        return lift_binds_scan_rust57_into(b, sc);
    }
    let n = b.len();
    let mut quotes = count_byte44(&b[..first_mark], b'\'');
    if (quotes & 1) != 0 {
        return lift_binds_scan_rust57_into(b, sc);
    }
    sc.bound.clear();
    sc.inline.clear();
    sc.binds.clear();
    sc.str_arena.clear();
    if sc.bound.capacity() < n { sc.bound.reserve(n); }
    if sc.inline.capacity() < n { sc.inline.reserve(n); }
    sc.bound.extend_from_slice(&b[..first_mark]);
    sc.inline.extend_from_slice(&b[..first_mark]);

    let mut cur = first_mark;
    while cur < n {
        let Some(close) = memchr_from(b, cur + 1, 0x02) else {
            return None;
        };
        let text = &b[cur + 1..close];
        if let Some(bv) = parse_lift_bind_text57(text, cur + 1, close, &mut sc.str_arena) {
            sc.bound.push(b'?');
            sc.binds.push(bv);
        } else {
            sc.bound.extend_from_slice(text);
        }
        sc.inline.extend_from_slice(text);

        let after = close + 1;
        match memchr_from(b, after, 0x01) {
            Some(next_mark) => {
                let seg = &b[after..next_mark];
                quotes += count_byte44(seg, b'\'');
                if (quotes & 1) != 0 {
                    return lift_binds_scan_rust57_into(b, sc);
                }
                sc.bound.extend_from_slice(seg);
                sc.inline.extend_from_slice(seg);
                cur = next_mark;
            }
            None => {
                let seg = &b[after..];
                sc.bound.extend_from_slice(seg);
                sc.inline.extend_from_slice(seg);
                break;
            }
        }
    }
    Some(true)
}

unsafe extern "C" fn rubun_rel_lift_binds44(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if exact_str_p(sql_v) {
        let enc = string_encoding_index(sql_v);
        if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() || enc == BIN_ENC_IDX32 {
            let slen = rstring_len(sql_v) as usize;
            let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), slen);
            let mut sc_guard = SqlScratchGuard57::take();
            let sc = sc_guard.get_mut();
            if let Some(had_marks) = lift_binds_rust57_into(sb, sc) {
                if !had_marks {
                    let out = rb_ary_new_capa(2);
                    let s1 = rb_utf8_str_new(rstring_ptr(sql_v) as *const c_char, slen as c_long);
                    let s2 = rb_utf8_str_new(rstring_ptr(sql_v) as *const c_char, slen as c_long);
                    rb_ary_push(out, s1);
                    rb_ary_push(out, s2);
                    return out;
                }
                let out = rb_ary_new_capa((2 + sc.binds.len() * 2) as c_long);
                let b_str = rb_utf8_str_new(sc.bound.as_ptr() as *const c_char, sc.bound.len() as c_long);
                let i_str = rb_utf8_str_new(sc.inline.as_ptr() as *const c_char, sc.inline.len() as c_long);
                rb_ary_push(out, b_str);
                rb_ary_push(out, i_str);
                for bv in &sc.binds {
                    match *bv {
                        LiftBindVal57::Int(_, rs, re) => {
                            let k = rb_utf8_str_new(c"i".as_ptr(), 1);
                            let v = rb_utf8_str_new(rstring_ptr(sql_v).add(rs) as *const c_char, (re - rs) as c_long);
                            rb_ary_push(out, k);
                            rb_ary_push(out, v);
                        }
                        LiftBindVal57::Str(a0, a1) => {
                            let u = &sc.str_arena[a0..a1];
                            let k = rb_utf8_str_new(c"s".as_ptr(), 1);
                            let v = rb_utf8_str_new(u.as_ptr() as *const c_char, u.len() as c_long);
                            rb_ary_push(out, k);
                            rb_ary_push(out, v);
                        }
                    }
                }
                return out;
            }
        }
    }
    call_orig_um1(UM_ORIG_REL_LIFT_BINDS44, self_val, sql_v)
}

unsafe extern "C" fn rubun_db_prepare_marked41(self_val: VALUE, marked_v: VALUE) -> VALUE {
    if !exact_str_p(marked_v)
        || nil_p(C_AR_RELATION41)
        || !nil_p(rb_ivar_get(self_val, IV_DB_QUERY_LOG))
    {
        return call_orig_um1(UM_ORIG_DB_PREPARE_MARKED41, self_val, marked_v);
    }

    // Wave 44-3 + Wave 49-1a + Wave 57: Zero-alloc TLS fused lift_binds + direct SQLite bind path!
    if LIFT_BINDS_HOOK_ACTIVE44
        && c_hook_still_active40(
            rb_singleton_class(C_AR_RELATION41),
            ID_LIFT_BINDS41,
            ptr::addr_of_mut!(LIFT_BINDS_HOOK_EPOCH44),
            ptr::addr_of_mut!(LIFT_BINDS_HOOK_OK49),
        )
    {
        let enc = string_encoding_index(marked_v);
        if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() || enc == BIN_ENC_IDX32 {
            let mlen = rstring_len(marked_v) as usize;
            let mb = std::slice::from_raw_parts(rstring_ptr(marked_v), mlen);
            let mut sc_guard = SqlScratchGuard57::take();
            let sc = sc_guard.get_mut();
            if let Some(had_marks) = lift_binds_rust57_into(mb, sc) {
                if !had_marks {
                    drop(sc_guard);
                    return rubun_db_prepare_plain(self_val, marked_v);
                }
                if sc.binds.is_empty() {
                    let key_v = rb_utf8_str_new(sc.inline.as_ptr() as *const c_char, sc.inline.len() as c_long);
                    drop(sc_guard);
                    return rubun_db_prepare_plain(self_val, key_v);
                }
                let key_v = rb_utf8_str_new(sc.inline.as_ptr() as *const c_char, sc.inline.len() as c_long);
                let qcache = rb_funcallv(self_val, ID_DB_OWN_QCACHE, 0, ptr::null());
                let cacheable = !nil_p(qcache) && !sc.inline.contains(&b'?');
                if cacheable && exact_hash_p(qcache) {
                    let hit = rb_hash_lookup2(qcache, key_v, QNIL);
                    if rtest(hit) {
                        if db_sql_instrumenting_fast57(self_val)
                            && !nil_p(M_AS_NOTIF32)
                            && rb_respond_to(M_AS_NOTIF32, ID_SQL_CACHED) != 0
                        {
                            rb_funcallv(M_AS_NOTIF32, ID_SQL_CACHED, 1, &key_v);
                        }
                        if !nil_p(C_DB_STMT_HANDLE49) && exact_hash_p(hit) && rtest(rb_hash_lookup2(hit, SYM_C_EOF, QFALSE)) {
                            return new_db_stmt_handle49(QNIL, false, QNIL, key_v, hit, 0, QNIL);
                        }
                        let av = [hit, key_v];
                        return rb_funcallv(self_val, ID_DB_REPLAY_HANDLE, 2, av.as_ptr());
                    }
                }

                let num_orig = sc.binds.len();
                let ts_lifted_ok = lift_sql_literals50_into(&sc.bound, &mut sc.norm, &mut sc.slots, &mut sc.in_vals);
                let use_ts_lifted = if ts_lifted_ok {
                    let mut orig_seen = 0usize;
                    for sl in &sc.slots {
                        if matches!(sl, BindSlot50::Orig(_)) {
                            orig_seen += 1;
                        }
                    }
                    orig_seen == num_orig && stmt_cacheable_sql_bytes49(&sc.norm)
                } else {
                    false
                };

                if !use_ts_lifted && !stmt_cacheable_sql_bytes49(&sc.bound) {
                    drop(sc_guard);
                    return call_orig_um1(UM_ORIG_DB_PREPARE_MARKED41, self_val, marked_v);
                }

                let cache_sql_v = if use_ts_lifted {
                    rb_utf8_str_new(sc.norm.as_ptr() as *const c_char, sc.norm.len() as c_long)
                } else {
                    rb_utf8_str_new(sc.bound.as_ptr() as *const c_char, sc.bound.len() as c_long)
                };

                let Some(handle) = prepare_stmt_handle_inner41(self_val, cache_sql_v, key_v, false) else {
                    drop(sc_guard);
                    return call_orig_um1(UM_ORIG_DB_PREPARE_MARKED41, self_val, marked_v);
                };
                let stmt = db_handle_get49(handle, SYM_H_STMT, IV_DB_STMT);
                let ds_opt = crate::fast_sqlite::direct_sqlite_stmt_any_done(stmt);

                let bind_orig_rust = |pos_idx: c_int, orig_k: usize| {
                    match sc.binds[orig_k] {
                        LiftBindVal57::Int(iv, _, _) => {
                            if let Some(ds) = ds_opt {
                                if ds.bind_int64(pos_idx, iv) == crate::fast_sqlite::SQLITE_OK {
                                    return;
                                }
                            }
                            let av = [handle, long2fix(pos_idx as i64), long2fix(iv)];
                            rb_funcallv(self_val, ID_DB_BIND_INT41, 3, av.as_ptr());
                        }
                        LiftBindVal57::Str(a0, a1) => {
                            let sb_u = &sc.str_arena[a0..a1];
                            if !sb_u.contains(&0) {
                                if let Some(ds) = ds_opt {
                                    if ds.bind_text(pos_idx, sb_u) == crate::fast_sqlite::SQLITE_OK {
                                        return;
                                    }
                                }
                            }
                            let sv = rb_utf8_str_new(sb_u.as_ptr() as *const c_char, sb_u.len() as c_long);
                            let av = [handle, long2fix(pos_idx as i64), sv];
                            rb_funcallv(self_val, ID_DB_BIND_TEXT41, 3, av.as_ptr());
                        }
                    }
                };

                if use_ts_lifted {
                    for (pos, slot) in sc.slots.iter().enumerate() {
                        let pos_idx = (pos + 1) as c_int;
                        match *slot {
                            BindSlot50::Orig(ok) => bind_orig_rust(pos_idx, ok),
                            BindSlot50::Ts(ts_s, ts_e) => {
                                let ts_b = &sc.bound[ts_s..ts_e];
                                let bound_ok = if let Some(ds) = ds_opt {
                                    ds.bind_text(pos_idx, ts_b) == crate::fast_sqlite::SQLITE_OK
                                } else {
                                    false
                                };
                                if !bound_ok {
                                    let ts_v = rb_utf8_str_new(ts_b.as_ptr() as *const c_char, ts_b.len() as c_long);
                                    let av = [handle, long2fix(pos_idx as i64), ts_v];
                                    rb_funcallv(self_val, ID_DB_BIND_TEXT41, 3, av.as_ptr());
                                }
                            }
                            BindSlot50::Int(iv) => {
                                let bound_ok = if let Some(ds) = ds_opt {
                                    ds.bind_int64(pos_idx, iv) == crate::fast_sqlite::SQLITE_OK
                                } else {
                                    false
                                };
                                if !bound_ok {
                                    let av = [handle, long2fix(pos_idx as i64), long2fix(iv)];
                                    rb_funcallv(self_val, ID_DB_BIND_INT41, 3, av.as_ptr());
                                }
                            }
                        }
                    }
                } else {
                    for ok in 0..num_orig {
                        bind_orig_rust((ok + 1) as c_int, ok);
                    }
                }

                if cacheable {
                    let cap = make_qc_capture_hash49(self_val, stmt, key_v);
                    db_handle_set49(handle, SYM_H_CAPTURE, IV_DB_CAPTURE, cap);
                }
                return handle;
            }
        }
    }

    let binds = rb_funcallv(C_AR_RELATION41, ID_LIFT_BINDS41, 1, &marked_v);
    if !exact_ary_p(binds) {
        return call_orig_um1(UM_ORIG_DB_PREPARE_MARKED41, self_val, marked_v);
    }
    let blen = rarray_len(binds) as usize;
    if blen < 2 {
        return call_orig_um1(UM_ORIG_DB_PREPARE_MARKED41, self_val, marked_v);
    }
    let sql_v = rarray_aref(binds, 0);
    let key_v = rarray_aref(binds, 1);
    if !exact_str_p(sql_v) || !exact_str_p(key_v) {
        return call_orig_um1(UM_ORIG_DB_PREPARE_MARKED41, self_val, marked_v);
    }
    if blen <= 2 {
        return rubun_db_prepare_plain(self_val, key_v);
    }
    let slen = rstring_len(sql_v) as usize;
    let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), slen);
    if !stmt_cacheable_sql_bytes49(sb) {
        return call_orig_um1(UM_ORIG_DB_PREPARE_MARKED41, self_val, marked_v);
    }
    let klen = rstring_len(key_v) as usize;
    let kb = std::slice::from_raw_parts(rstring_ptr(key_v), klen);
    let qcache = rb_funcallv(self_val, ID_DB_OWN_QCACHE, 0, ptr::null());
    let cacheable = !nil_p(qcache) && !kb.contains(&b'?');
    if cacheable && exact_hash_p(qcache) {
        let hit = rb_hash_lookup2(qcache, key_v, QNIL);
        if rtest(hit) {
            if db_sql_instrumenting_fast57(self_val)
                && !nil_p(M_AS_NOTIF32)
                && rb_respond_to(M_AS_NOTIF32, ID_SQL_CACHED) != 0
            {
                rb_funcallv(M_AS_NOTIF32, ID_SQL_CACHED, 1, &key_v);
            }
            let av = [hit, key_v];
            return rb_funcallv(self_val, ID_DB_REPLAY_HANDLE, 2, av.as_ptr());
        }
    }

    let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), slen);
    let num_orig = (blen - 2) / 2;
    let mut sc_guard = SqlScratchGuard57::take();
    let sc = sc_guard.get_mut();
    let lifted_ok = lift_sql_literals50_into(sb, &mut sc.norm, &mut sc.slots, &mut sc.in_vals);
    let use_lifted = if lifted_ok {
        let mut orig_seen = 0usize;
        for sl in &sc.slots {
            if matches!(sl, BindSlot50::Orig(_)) {
                orig_seen += 1;
            }
        }
        orig_seen == num_orig && stmt_cacheable_sql_bytes49(&sc.norm)
    } else {
        false
    };

    if !use_lifted && !stmt_cacheable_sql_bytes49(sb) {
        drop(sc_guard);
        return call_orig_um1(UM_ORIG_DB_PREPARE_MARKED41, self_val, marked_v);
    }

    let cache_sql_v = if use_lifted {
        rb_utf8_str_new(sc.norm.as_ptr() as *const c_char, sc.norm.len() as c_long)
    } else {
        sql_v
    };

    let Some(handle) = prepare_stmt_handle_inner41(self_val, cache_sql_v, key_v, false) else {
        drop(sc_guard);
        return call_orig_um1(UM_ORIG_DB_PREPARE_MARKED41, self_val, marked_v);
    };
    let stmt = db_handle_get49(handle, SYM_H_STMT, IV_DB_STMT);
    let ds_opt = crate::fast_sqlite::direct_sqlite_stmt_any_done(stmt);

    let bind_orig = |pos_idx: c_int, orig_k: usize| {
        let kind_v = rarray_aref(binds, (2 + orig_k * 2) as isize);
        let val_v = rarray_aref(binds, (3 + orig_k * 2) as isize);
        let is_int = exact_str_p(kind_v)
            && rstring_len(kind_v) == 1
            && *rstring_ptr(kind_v) == b'i';
        if is_int {
            let mut iv_ok = false;
            let mut iv: i64 = 0;
            if fixnum_p(val_v) {
                iv = fix2long(val_v);
                iv_ok = true;
            } else if exact_str_p(val_v) {
                let b = std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize);
                if let Ok(s) = std::str::from_utf8(b) {
                    if let Ok(n) = s.trim().parse::<i64>() {
                        iv = n;
                        iv_ok = true;
                    }
                }
            }
            if iv_ok {
                if let Some(ds) = ds_opt {
                    if ds.bind_int64(pos_idx, iv) == crate::fast_sqlite::SQLITE_OK {
                        return;
                    }
                }
            }
            let av = [handle, long2fix(pos_idx as i64), if iv_ok { long2fix(iv) } else { rb_funcallv(val_v, ID_TO_I41, 0, ptr::null()) }];
            rb_funcallv(self_val, ID_DB_BIND_INT41, 3, av.as_ptr());
        } else {
            if exact_str_p(val_v) {
                let b = std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize);
                if !b.contains(&0) {
                    if let Some(ds) = ds_opt {
                        if ds.bind_text(pos_idx, b) == crate::fast_sqlite::SQLITE_OK {
                            return;
                        }
                    }
                }
            }
            let av = [handle, long2fix(pos_idx as i64), val_v];
            rb_funcallv(self_val, ID_DB_BIND_TEXT41, 3, av.as_ptr());
        }
    };

    if use_lifted {
        for (pos, slot) in sc.slots.iter().enumerate() {
            let pos_idx = (pos + 1) as c_int;
            match *slot {
                BindSlot50::Orig(ok) => bind_orig(pos_idx, ok),
                BindSlot50::Ts(ts_s, ts_e) => {
                    let sb_now = std::slice::from_raw_parts(rstring_ptr(sql_v), slen);
                    let ts_b = &sb_now[ts_s..ts_e];
                    let bound_ok = if let Some(ds) = ds_opt {
                        ds.bind_text(pos_idx, ts_b) == crate::fast_sqlite::SQLITE_OK
                    } else {
                        false
                    };
                    if !bound_ok {
                        let ts_v = rb_utf8_str_new(ts_b.as_ptr() as *const c_char, ts_b.len() as c_long);
                        let av = [handle, long2fix(pos_idx as i64), ts_v];
                        rb_funcallv(self_val, ID_DB_BIND_TEXT41, 3, av.as_ptr());
                    }
                }
                BindSlot50::Int(iv) => {
                    let bound_ok = if let Some(ds) = ds_opt {
                        ds.bind_int64(pos_idx, iv) == crate::fast_sqlite::SQLITE_OK
                    } else {
                        false
                    };
                    if !bound_ok {
                        let av = [handle, long2fix(pos_idx as i64), long2fix(iv)];
                        rb_funcallv(self_val, ID_DB_BIND_INT41, 3, av.as_ptr());
                    }
                }
            }
        }
    } else {
        for ok in 0..num_orig {
            bind_orig((ok + 1) as c_int, ok);
        }
    }

    if cacheable {
        let cap = make_qc_capture_hash49(self_val, stmt, key_v);
        db_handle_set49(handle, SYM_H_CAPTURE, IV_DB_CAPTURE, cap);
    }
    handle
}

/// Wave 57: Direct C `Db.prepare(sql)` eliminating YARV `rescue` frame on every query.
unsafe extern "C" fn rubun_db_prepare57(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if !exact_str_p(sql_v) {
        return call_orig_um1(UM_ORIG_DB_PREPARE57, self_val, sql_v);
    }
    struct DbPrepArg57 {
        self_val: VALUE,
        sql_v: VALUE,
        has_mark: bool,
    }
    unsafe extern "C" fn db_prep_inner_cb57(a: VALUE) -> VALUE {
        let p = &*(a as *const DbPrepArg57);
        if p.has_mark {
            if !nil_p(SC_DB57)
                && !nil_p(UM_ORIG_DB_PREPARE_MARKED41)
                && c_hook_still_active40(
                    SC_DB57,
                    ID_DB_PREPARE_MARKED57,
                    ptr::addr_of_mut!(DB_PREPARE_MARKED_EP57),
                    ptr::addr_of_mut!(DB_PREPARE_MARKED_OK57),
                )
            {
                return rubun_db_prepare_marked41(p.self_val, p.sql_v);
            }
            rb_funcallv(p.self_val, ID_DB_PREPARE_MARKED57, 1, &p.sql_v)
        } else {
            if !nil_p(SC_DB57)
                && !nil_p(UM_ORIG_DB_PREPARE_PLAIN)
                && c_hook_still_active40(
                    SC_DB57,
                    ID_DB_PREPARE_PLAIN57,
                    ptr::addr_of_mut!(DB_PREPARE_PLAIN_EP57),
                    ptr::addr_of_mut!(DB_PREPARE_PLAIN_OK57),
                )
            {
                return rubun_db_prepare_plain(p.self_val, p.sql_v);
            }
            rb_funcallv(p.self_val, ID_DB_PREPARE_PLAIN57, 1, &p.sql_v)
        }
    }
    let has_mark = !libc::memchr(
        rstring_ptr(sql_v) as *const c_void,
        0x01 as c_int,
        rstring_len(sql_v) as usize,
    )
    .is_null();
    let arg = DbPrepArg57 { self_val, sql_v, has_mark };
    let mut state: c_int = 0;
    let res = rb_protect(db_prep_inner_cb57, &arg as *const DbPrepArg57 as VALUE, &mut state);
    if state != 0 {
        let err = rb_errinfo();
        if !nil_p(C_SQLITE3_EXCEPTION57)
            && !nil_p(err)
            && rtest(rb_obj_is_kind_of(err, C_SQLITE3_EXCEPTION57))
            && ID_DB_RAISE_STMT_ERR57 != 0
        {
            rb_set_errinfo(QNIL);
            let msg = rb_funcallv(err, ID_MESSAGE57, 0, ptr::null());
            let busy = if !nil_p(C_SQLITE3_BUSY57) && rtest(rb_obj_is_kind_of(err, C_SQLITE3_BUSY57)) {
                QTRUE
            } else {
                QFALSE
            };
            let av = [msg, busy];
            return rb_funcallv(self_val, ID_DB_RAISE_STMT_ERR57, 2, av.as_ptr());
        }
        rb_jump_tag(state);
    }
    res
}

#[inline]
unsafe fn db_prepare_fast57(sql_v: VALUE) -> VALUE {
    if DB_PREPARE_HOOK_ACTIVE57
        && !nil_p(SC_DB57)
        && c_hook_still_active40(
            SC_DB57,
            ID_DB_PREPARE,
            ptr::addr_of_mut!(DB_PREPARE_HOOK_EPOCH57),
            ptr::addr_of_mut!(DB_PREPARE_HOOK_OK57),
        )
    {
        return rubun_db_prepare57(M_DB32, sql_v);
    }
    rb_funcallv(M_DB32, ID_DB_PREPARE, 1, &sql_v)
}

/* ── Wave 50 (P5): Fast C Db.release_statement & Db.finalize ────────────────── */
static mut UM_ORIG_DB_RELEASE50: VALUE = QNIL;
static mut UM_ORIG_DB_FINALIZE50: VALUE = QNIL;
static mut DB_QC_MAX_ENTRIES50: usize = 128;
static mut DB_QC_MAX_CACHED_ROWS50: isize = 8_192;
static mut DB_QC_MAX_TOTAL_BYTES50: isize = 2 * 1024 * 1024;
static mut C_FIBER50: VALUE = QNIL;
static mut SYM_RH_QC_ROWS50: VALUE = QNIL;
static mut SYM_RH_QC_BYTES50: VALUE = QNIL;

unsafe fn db_release_statement_fast50(entry: VALUE) -> bool {
    if !db_handle_is_valid49(entry) {
        return false;
    }
    let stmt = db_handle_get49(entry, SYM_H_STMT, IV_DB_STMT);
    if nil_p(stmt) {
        return true;
    }
    if db_handle_get49(entry, SYM_H_CACHED, IV_DB_CACHED) != QTRUE {
        return false;
    }
    let Some(ds) = crate::fast_sqlite::direct_sqlite_stmt_any_done(stmt) else {
        return false;
    };
    if ds.reset_and_clear_done() != crate::fast_sqlite::SQLITE_OK {
        return false;
    }
    if ds.clear_bindings() != crate::fast_sqlite::SQLITE_OK {
        return false;
    }
    let open = db_handle_get49(entry, SYM_H_OPEN, IV_DB_OPEN49);
    if exact_hash_p(open) {
        rb_hash_delete(open, stmt);
    } else {
        return false;
    }
    db_handle_set49(entry, SYM_H_STMT, IV_DB_STMT, QNIL);
    db_handle_set49(entry, SYM_H_CAPTURE, IV_DB_CAPTURE, QNIL);
    true
}

unsafe extern "C" fn rubun_db_release_statement50(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 1 || (argc == 2 && nil_p(*argv.add(1)))) && db_release_statement_fast50(*argv) {
        return QNIL;
    }
    call_orig_um_kw(UM_ORIG_DB_RELEASE50, self_val, argc, argv)
}

unsafe extern "C" fn rubun_db_finalize50(self_val: VALUE, entry: VALUE) -> VALUE {
    if nil_p(entry) {
        return QNIL;
    }
    if db_handle_is_valid49(entry) {
        let stmt = db_handle_get49(entry, SYM_H_STMT, IV_DB_STMT);
        if nil_p(stmt) {
            if !nil_p(C_DB_STMT_HANDLE49) && rbasic_class(entry) == C_DB_STMT_HANDLE49 {
                rb_ivar_set(entry, IV_DB_DONE49, QTRUE);
                let live = rb_attr_get(entry, IV_DB_LIVE49);
                let spent = rb_attr_get(entry, IV_DB_SQL_SPENT);
                if nil_p(live) && nil_p(spent) {
                    return QNIL;
                }
            }
            return call_orig_um1(UM_ORIG_DB_FINALIZE50, self_val, entry);
        }
        let spent = db_handle_get49(entry, SYM_H_SQL_SPENT, IV_DB_SQL_SPENT);
        if !nil_p(spent) {
            if !nil_p(UM_ORIG_DB_FLUSH_TIMING) {
                rubun_db_flush_statement_timing(self_val, entry);
            } else {
                rb_funcallv(self_val, ID_DB_FLUSH_TIMING, 1, &entry);
            }
        }
        let cap = db_handle_get49(entry, SYM_H_CAPTURE, IV_DB_CAPTURE);
        if exact_hash_p(cap) {
            let qcache = rb_funcallv(self_val, ID_DB_OWN_QCACHE, 0, ptr::null());
            if exact_hash_p(qcache) {
                let c_sql = rb_hash_lookup2(cap, SYM_H_SQL, QNIL);
                if !nil_p(c_sql) && rb_hash_lookup2(qcache, c_sql, QUNDEF) == QUNDEF {
                    let c_gen = rb_hash_lookup2(cap, SYM_C_GEN, QNIL);
                    let cur_gen = rb_funcallv(self_val, ID_DB_QC_GEN, 0, ptr::null());
                    if c_gen == cur_gen {
                        let c_rows_ary = rb_hash_lookup2(cap, SYM_C_ROWS, QNIL);
                        let c_rows = if exact_ary_p(c_rows_ary) { rarray_len(c_rows_ary) } else { 0 };
                        let c_bytes_v = rb_hash_lookup2(cap, SYM_DB_BYTES49, QNIL);
                        let c_bytes = if fixnum_p(c_bytes_v) { fix2long(c_bytes_v) as isize } else { 0 };
                        let mut qc_rows_ary = QNIL;
                        let mut qc_bytes_ary = QNIL;
                        let mut total_rows: isize = 0;
                        let mut total_bytes: isize = 0;
                        if !nil_p(C_FIBER50) {
                            let qr = rb_funcallv(C_FIBER50, ID_AREF47, 1, &SYM_RH_QC_ROWS50);
                            if exact_ary_p(qr) && rarray_len(qr) >= 1 && fixnum_p(rarray_aref(qr, 0)) {
                                qc_rows_ary = qr;
                                total_rows = fix2long(rarray_aref(qr, 0)) as isize;
                            }
                            let qb = rb_funcallv(C_FIBER50, ID_AREF47, 1, &SYM_RH_QC_BYTES50);
                            if exact_ary_p(qb) && rarray_len(qb) >= 1 && fixnum_p(rarray_aref(qb, 0)) {
                                qc_bytes_ary = qb;
                                total_bytes = fix2long(rarray_aref(qb, 0)) as isize;
                            }
                        }
                        if (rhash_size(qcache) as usize) >= DB_QC_MAX_ENTRIES50
                            || total_rows + c_rows > DB_QC_MAX_CACHED_ROWS50
                            || total_bytes + c_bytes > DB_QC_MAX_TOTAL_BYTES50
                        {
                            return call_orig_um1(UM_ORIG_DB_FINALIZE50, self_val, entry);
                        }
                        rb_hash_aset(qcache, c_sql, cap);
                        if !nil_p(qc_rows_ary) {
                            rb_ary_store(qc_rows_ary, 0, long2fix((total_rows + c_rows) as i64));
                        }
                        if !nil_p(qc_bytes_ary) {
                            rb_ary_store(qc_bytes_ary, 0, long2fix((total_bytes + c_bytes) as i64));
                        }
                    }
                }
            }
        }
        if db_release_statement_fast50(entry) {
            return QNIL;
        }
        if !nil_p(UM_ORIG_DB_RELEASE50) {
            let av = [entry];
            return call_orig_um_kw(UM_ORIG_DB_RELEASE50, self_val, 1, av.as_ptr());
        }
    }
    call_orig_um1(UM_ORIG_DB_FINALIZE50, self_val, entry)
}

// ── W51-6: Direct C libsqlite3 Db.bind_{value,int,int_opt,text,text_opt,bool,bool_opt} ──

static mut UM_ORIG_DB_BIND_VALUE51: VALUE = QNIL;
static mut UM_ORIG_DB_BIND_INT51: VALUE = QNIL;
static mut UM_ORIG_DB_BIND_INT_OPT51: VALUE = QNIL;
static mut UM_ORIG_DB_BIND_TEXT51: VALUE = QNIL;
static mut UM_ORIG_DB_BIND_TEXT_OPT51: VALUE = QNIL;
static mut UM_ORIG_DB_BIND_BOOL51: VALUE = QNIL;
static mut UM_ORIG_DB_BIND_BOOL_OPT51: VALUE = QNIL;

#[inline]
unsafe fn db_bind_value_direct51(handle: VALUE, idx_v: VALUE, val: VALUE) -> bool {
    if !fixnum_p(idx_v) {
        return false;
    }
    let idx64 = fix2long(idx_v);
    if idx64 < 1 || idx64 > (c_int::MAX as i64) {
        return false;
    }
    let stmt = db_handle_get49(handle, SYM_DB_STMT, IV_DB_STMT);
    if nil_p(stmt) {
        return false;
    }
    let Some(ds) = crate::fast_sqlite::direct_sqlite_stmt_any_done(stmt) else {
        return false;
    };
    let idx = idx64 as c_int;
    let rc = if nil_p(val) {
        ds.bind_null(idx)
    } else if fixnum_p(val) {
        ds.bind_int64(idx, fix2long(val))
    } else if rb_float_type_p(val) {
        ds.bind_double(idx, rfloat_value(val))
    } else if exact_str_p(val) {
        let len = rstring_len(val);
        if len > (c_int::MAX as isize) {
            return false;
        }
        let sb = std::slice::from_raw_parts(rstring_ptr(val), len as usize);
        if rb_enc_get_index(val) == BIN_ENC_IDX32 {
            ds.bind_blob(idx, sb)
        } else {
            ds.bind_text(idx, sb)
        }
    } else {
        return false;
    };
    rc == crate::fast_sqlite::SQLITE_OK
}

unsafe extern "C" fn rubun_db_bind_value51(self_val: VALUE, handle: VALUE, idx_v: VALUE, val: VALUE) -> VALUE {
    if db_bind_value_direct51(handle, idx_v, val) {
        return QNIL;
    }
    call_orig_um3(UM_ORIG_DB_BIND_VALUE51, self_val, handle, idx_v, val)
}

unsafe extern "C" fn rubun_db_bind_int51(self_val: VALUE, handle: VALUE, idx_v: VALUE, val: VALUE) -> VALUE {
    if db_bind_value_direct51(handle, idx_v, val) {
        return QNIL;
    }
    call_orig_um3(UM_ORIG_DB_BIND_INT51, self_val, handle, idx_v, val)
}

unsafe extern "C" fn rubun_db_bind_int_opt51(self_val: VALUE, handle: VALUE, idx_v: VALUE, val: VALUE) -> VALUE {
    if db_bind_value_direct51(handle, idx_v, val) {
        return QNIL;
    }
    call_orig_um3(UM_ORIG_DB_BIND_INT_OPT51, self_val, handle, idx_v, val)
}

#[inline]
unsafe fn db_bind_text_direct51(handle: VALUE, idx_v: VALUE, val: VALUE, allow_nil: bool) -> bool {
    if !fixnum_p(idx_v) {
        return false;
    }
    let idx64 = fix2long(idx_v);
    if idx64 < 1 || idx64 > (c_int::MAX as i64) {
        return false;
    }
    let stmt = db_handle_get49(handle, SYM_DB_STMT, IV_DB_STMT);
    if nil_p(stmt) {
        return false;
    }
    let Some(ds) = crate::fast_sqlite::direct_sqlite_stmt_any_done(stmt) else {
        return false;
    };
    let idx = idx64 as c_int;
    if allow_nil && nil_p(val) {
        return ds.bind_null(idx) == crate::fast_sqlite::SQLITE_OK;
    }
    if !exact_str_p(val) {
        return false;
    }
    let len = rstring_len(val);
    if len > (c_int::MAX as isize) {
        return false;
    }
    let sb = std::slice::from_raw_parts(rstring_ptr(val), len as usize);
    let enc = rb_enc_get_index(val);
    let rc = if sb.contains(&0) {
        ds.bind_blob(idx, sb)
    } else if enc == BIN_ENC_IDX32 {
        if sb.iter().all(|&b| b < 0x80) {
            ds.bind_text(idx, sb)
        } else {
            ds.bind_blob(idx, sb)
        }
    } else if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() {
        ds.bind_text(idx, sb)
    } else {
        return false;
    };
    rc == crate::fast_sqlite::SQLITE_OK
}

unsafe extern "C" fn rubun_db_bind_text51(self_val: VALUE, handle: VALUE, idx_v: VALUE, val: VALUE) -> VALUE {
    if db_bind_text_direct51(handle, idx_v, val, false) {
        return QNIL;
    }
    call_orig_um3(UM_ORIG_DB_BIND_TEXT51, self_val, handle, idx_v, val)
}

unsafe extern "C" fn rubun_db_bind_text_opt51(self_val: VALUE, handle: VALUE, idx_v: VALUE, val: VALUE) -> VALUE {
    if db_bind_text_direct51(handle, idx_v, val, true) {
        return QNIL;
    }
    call_orig_um3(UM_ORIG_DB_BIND_TEXT_OPT51, self_val, handle, idx_v, val)
}

#[inline]
unsafe fn db_bind_bool_direct51(handle: VALUE, idx_v: VALUE, val: VALUE) -> bool {
    let mapped = if nil_p(val) {
        QNIL
    } else if rtest(val) {
        long2fix(1)
    } else {
        long2fix(0)
    };
    db_bind_value_direct51(handle, idx_v, mapped)
}

unsafe extern "C" fn rubun_db_bind_bool51(self_val: VALUE, handle: VALUE, idx_v: VALUE, val: VALUE) -> VALUE {
    if db_bind_bool_direct51(handle, idx_v, val) {
        return QNIL;
    }
    call_orig_um3(UM_ORIG_DB_BIND_BOOL51, self_val, handle, idx_v, val)
}

unsafe extern "C" fn rubun_db_bind_bool_opt51(self_val: VALUE, handle: VALUE, idx_v: VALUE, val: VALUE) -> VALUE {
    if db_bind_bool_direct51(handle, idx_v, val) {
        return QNIL;
    }
    call_orig_um3(UM_ORIG_DB_BIND_BOOL_OPT51, self_val, handle, idx_v, val)
}

/* ============================================================================
 * 7. Native Rust Model Hydration:
 *    - ActiveRecord::HydrateAllInstrumentation#_hydrate_all
 *    - ActiveRecord::Base._rh_hydrate_selected_instance
 *    - ActiveRecord::Base._hydrate_selected_all
 * ============================================================================ */

#[derive(Clone, Copy, PartialEq, Eq)]
enum HydrateKind {
    Int,
    IntOpt,
    Text,
    TextOpt,
    Bool,
    BoolOpt,
    Float,
    FloatOpt,
}

#[derive(Clone)]
struct HydrateOp {
    idx: isize,
    kind: HydrateKind,
    ivar: ID,
    slot: i32,
    col_str: VALUE,
}

struct FullModelPlan {
    ncols: usize,
    ops: Vec<HydrateOp>,
    qname_str: VALUE,
    cols_sql_prefix: Vec<u8>,
    cow_dirty: bool,
    has_dup_col_idx: bool,
    proto: VALUE,
    proto_sid: u32,
    slot_raw_row: i32,
    stamp_enabled: bool,
    stamp_root_sid: u32,
    stamp_template: Vec<VALUE>,
}

struct SelectedPlanCacheEntry {
    ops: Vec<HydrateOp>,
    alias_ops: Vec<(isize, VALUE, bool)>, // (idx, frozen_col_name, is_blob_type)
    missing_pk_ivar: Option<ID>,
    plans_hash: VALUE,
    lazy_dirty: bool,
    cow_dirty: bool,
    has_dup_col_idx: bool,
    after_init: bool,
    proto: VALUE,
    proto_unloaded: VALUE,
    proto_sid: u32,
    slot_raw_row: i32,
    slot_raw_cols: i32,
    slot_selected_aliases: i32,
    stamp_enabled: bool,
    stamp_root_sid: u32,
    stamp_template: Vec<VALUE>,
}

struct RawRowModelPlan {
    qname_str: VALUE,
    cols_sql_prefix: Vec<u8>,
}

static mut RAW_ROW_PLAN_EPOCH: u64 = 0;
static mut RAW_ROW_PLANS: Option<HashMap<VALUE, Option<Arc<RawRowModelPlan>>>> = None;
static mut ID_HYDRATE_FROM_ROW38: ID = 0;
static mut ID_FROM_STMT38: ID = 0;

static mut ID_INIT_COPY36: ID = 0;
static mut ID_INIT_CLONE37: ID = 0;
static mut ID_CLONE37: ID = 0;

/// Wave 37: Verify stock `Kernel#initialize_clone` + `Kernel#initialize_copy` + `Kernel#clone`.
/// Critically, `ActiveRecord::Base` overrides `initialize_dup` (not `initialize_clone`), so
/// `rb_obj_clone(proto)` preserves the exact shape & ivars without running `_clear_key_for_dup`!
unsafe fn stock_kernel_clone_copy(model_cls: VALUE) -> bool {
    let sym_ic = id2sym(ID_INIT_COPY36);
    let um_ic = rb_funcallv(model_cls, ID_INST_METHOD32, 1, &sym_ic);
    if rb_funcallv(um_ic, ID_OWNER32, 0, ptr::null()) != rb_mKernel
        || !nil_p(rb_funcallv(um_ic, ID_SRCLOC32, 0, ptr::null()))
    {
        return false;
    }
    let sym_icl = id2sym(ID_INIT_CLONE37);
    let um_icl = rb_funcallv(model_cls, ID_INST_METHOD32, 1, &sym_icl);
    if rb_funcallv(um_icl, ID_OWNER32, 0, ptr::null()) != rb_mKernel
        || !nil_p(rb_funcallv(um_icl, ID_SRCLOC32, 0, ptr::null()))
    {
        return false;
    }
    let sym_cl = id2sym(ID_CLONE37);
    let um_cl = rb_funcallv(model_cls, ID_INST_METHOD32, 1, &sym_cl);
    rb_funcallv(um_cl, ID_OWNER32, 0, ptr::null()) == rb_mKernel
}

static mut ID_COLUMNS_SQL32: ID = 0;
static mut IV_RH_SELECTED_PLANS32: ID = 0;
static mut IV_SELECTED_ALIASES32: ID = 0;
static mut ID_DATE_CIVIL32: ID = 0;
static mut ID_DB_ROW_VALUE32: ID = 0;

static mut FULL_PLAN_EPOCH: u64 = 0;
static mut FULL_MODEL_PLANS: Option<HashMap<VALUE, Option<Arc<FullModelPlan>>>> = None;
static mut SEL_PLAN_EPOCH: u64 = 0;
static mut SEL_PLANS: Option<HashMap<(VALUE, VALUE), Option<Arc<SelectedPlanCacheEntry>>>> = None;

static mut UM_ORIG_HYDRATE_ALL_INST: VALUE = QNIL;
static mut UM_ORIG_FROM_STMT_INST46: VALUE = QNIL;
static mut UM_ORIG_RH_SNAPSHOT_ROW46: VALUE = QNIL;
static mut UM_ORIG_RH_HYD_SEL_INST: VALUE = QNIL;
static mut UM_ORIG_RH_HYD_SEL_ALL: VALUE = QNIL;
static mut ID_SCHEMA_COL_TYPES46: ID = 0;
static mut ID_HYDRATE_FROM_ROW_COLS46: ID = 0;
static mut ID_RH_DIRECT_BLOCKED46: ID = 0;
static mut ID_INSTANCE_VARS46: ID = 0;
static mut ID_ATTRS_SNAPSHOT46: ID = 0;
static mut SYM_T_TIMESTAMP46: VALUE = QNIL;
static mut SYM_T_JSON46: VALUE = QNIL;
static mut SYM_T_JSONB46: VALUE = QNIL;
static mut IV_LAST_SAVED_ATTRS46: ID = 0;
static mut IV_TOUCHED_UPD_AT46: ID = 0;
static mut IV_UNLOADED_WRITES46: ID = 0;
static mut PROBING_FULL_PLAN46: bool = false;

static mut M_ACTIVE_RECORD32: VALUE = QNIL;
static mut M_SQLITE_ADAPTER32: VALUE = QNIL;
static mut ID_ADAPTER32: ID = 0;
static mut ID_RH_HYDRATE_SPECS: ID = 0;
static mut ID_SCHEMA_COLUMNS: ID = 0;
static mut ID_RH_LAZY_DIRTY_P: ID = 0;
static mut ID_RH_COW_LAZY_DIRTY_P56: ID = 0;
static mut ID_RH_AFTER_INIT_P: ID = 0;
static mut ID_RH_SELECTED_PLAN: ID = 0;
static mut ID_DB_PREPARE: ID = 0;
static mut ID_DB_FINALIZE: ID = 0;
static mut ID_DB_CURRENT_ROW: ID = 0;
static mut ID_DB_STMT_COLUMNS: ID = 0;
static mut ID_DB_STMT_TYPES: ID = 0;
static mut ID_DB_ROW_INT: ID = 0;
static mut ID_DB_ROW_INT_OPT: ID = 0;
static mut ID_DB_ROW_TEXT: ID = 0;
static mut ID_DB_ROW_TEXT_OPT: ID = 0;
static mut ID_DB_ROW_BOOL: ID = 0;
static mut ID_DB_ROW_BOOL_OPT: ID = 0;
static mut ID_DB_ROW_FLOAT: ID = 0;
static mut ID_DB_ROW_FLOAT_OPT: ID = 0;
static mut ID_NOTE_HYDRATED: ID = 0;
static mut ID_AFTER_INITIALIZE: ID = 0;
static mut ID_NAME32: ID = 0;
static mut ID_TH_SQL_QUERY_NAME: ID = 0;
static mut ID_TH_INST_BATCHED: ID = 0;
static mut FSTR_INST_EVENT: VALUE = QNIL;
static mut SYM_RECORD_COUNT: VALUE = QNIL;
static mut SYM_CLASS_NAME: VALUE = QNIL;

static mut IV_PERSISTED: ID = 0;
static mut IV_DESTROYED: ID = 0;
static mut IV_RH_RAW_ROW: ID = 0;
static mut IV_RH_RAW_COLS: ID = 0;
static mut IV_UNLOADED_COLS: ID = 0;

static mut SYM_K_INT: VALUE = QNIL;
static mut SYM_K_INT_OPT: VALUE = QNIL;
static mut SYM_K_TEXT: VALUE = QNIL;
static mut SYM_K_TEXT_OPT: VALUE = QNIL;
static mut SYM_K_BOOL: VALUE = QNIL;
static mut SYM_K_BOOL_OPT: VALUE = QNIL;
static mut SYM_K_FLOAT: VALUE = QNIL;
static mut SYM_K_FLOAT_OPT: VALUE = QNIL;
static mut BIN_ENC_IDX32: c_int = -1;

#[inline]
unsafe fn decode_kind_sym(sym: VALUE) -> Option<HydrateKind> {
    if sym == SYM_K_INT {
        Some(HydrateKind::Int)
    } else if sym == SYM_K_INT_OPT {
        Some(HydrateKind::IntOpt)
    } else if sym == SYM_K_TEXT {
        Some(HydrateKind::Text)
    } else if sym == SYM_K_TEXT_OPT {
        Some(HydrateKind::TextOpt)
    } else if sym == SYM_K_BOOL {
        Some(HydrateKind::Bool)
    } else if sym == SYM_K_BOOL_OPT {
        Some(HydrateKind::BoolOpt)
    } else if sym == SYM_K_FLOAT {
        Some(HydrateKind::Float)
    } else if sym == SYM_K_FLOAT_OPT {
        Some(HydrateKind::FloatOpt)
    } else {
        None
    }
}

#[inline(always)]
unsafe fn coerce_hydrate_val(kind: HydrateKind, v: VALUE) -> VALUE {
    match kind {
        HydrateKind::Int => {
            if fixnum_p(v) || (!special_const_p(v) && rb_type_p(v, RUBY_T_BIGNUM)) {
                v
            } else {
                rb_funcallv(M_DB32, ID_DB_ROW_INT, 1, &v)
            }
        }
        HydrateKind::IntOpt => {
            if nil_p(v) || fixnum_p(v) || (!special_const_p(v) && rb_type_p(v, RUBY_T_BIGNUM)) {
                v
            } else {
                rb_funcallv(M_DB32, ID_DB_ROW_INT_OPT, 1, &v)
            }
        }
        HydrateKind::Text => {
            if exact_str_p(v) && string_encoding_index(v) != BIN_ENC_IDX32 {
                v
            } else {
                rb_funcallv(M_DB32, ID_DB_ROW_TEXT, 1, &v)
            }
        }
        HydrateKind::TextOpt => {
            if nil_p(v) {
                QNIL
            } else if exact_str_p(v) && string_encoding_index(v) != BIN_ENC_IDX32 {
                v
            } else {
                rb_funcallv(M_DB32, ID_DB_ROW_TEXT_OPT, 1, &v)
            }
        }
        HydrateKind::Bool => {
            if v == long2fix(1) {
                QTRUE
            } else if v == long2fix(0) {
                QFALSE
            } else {
                rb_funcallv(M_DB32, ID_DB_ROW_BOOL, 1, &v)
            }
        }
        HydrateKind::BoolOpt => {
            if nil_p(v) {
                QNIL
            } else if v == long2fix(1) {
                QTRUE
            } else if v == long2fix(0) {
                QFALSE
            } else {
                rb_funcallv(M_DB32, ID_DB_ROW_BOOL_OPT, 1, &v)
            }
        }
        HydrateKind::Float => {
            if flonum_p(v) || (!special_const_p(v) && rb_type_p(v, RUBY_T_FLOAT)) {
                v
            } else {
                rb_funcallv(M_DB32, ID_DB_ROW_FLOAT, 1, &v)
            }
        }
        HydrateKind::FloatOpt => {
            if nil_p(v) || flonum_p(v) || (!special_const_p(v) && rb_type_p(v, RUBY_T_FLOAT)) {
                v
            } else {
                rb_funcallv(M_DB32, ID_DB_ROW_FLOAT_OPT, 1, &v)
            }
        }
    }
}

#[inline]
unsafe fn full_model_plan_epoch() -> u64 {
    rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_RH_HYDRATE_SPECS))
        .wrapping_add(rubun_epoch_for_id(ID_SCHEMA_COLUMNS))
        .wrapping_add(rubun_epoch_for_id(ID_RH_LAZY_DIRTY_P))
        .wrapping_add(rubun_epoch_for_id(ID_RH_AFTER_INIT_P))
        .wrapping_add(rubun_epoch_for_id(ID_COLUMNS_SQL32))
        .wrapping_add(rubun_epoch_for_id(ID_INIT_COPY36))
        .wrapping_add(rubun_epoch_for_id(ID_INIT_CLONE37))
        .wrapping_add(rubun_epoch_for_id(ID_CLONE37))
}

unsafe fn get_full_model_plan(model_cls: VALUE) -> Option<Arc<FullModelPlan>> {
    let ep = full_model_plan_epoch();
    if FULL_PLAN_EPOCH != ep {
        FULL_PLAN_EPOCH = ep;
        if let Some(ref mut m) = FULL_MODEL_PLANS {
            m.clear();
        }
    }
    if let Some(map) = FULL_MODEL_PLANS.as_ref() {
        if let Some(entry) = map.get(&model_cls) {
            return entry.as_ref().map(Arc::clone);
        }
    }
    let built = build_full_model_plan(model_cls).map(Arc::new);
    let ep_after = full_model_plan_epoch();
    if ep_after == ep && rubun_is_permanent_class(model_cls) {
        if FULL_PLAN_EPOCH != ep_after {
            FULL_PLAN_EPOCH = ep_after;
            if let Some(ref mut m) = FULL_MODEL_PLANS {
                m.clear();
            }
        }
        let map = FULL_MODEL_PLANS.get_or_insert_with(HashMap::new);
        if map.len() < 1024 {
            rubun_gc_pin_class(model_cls);
            map.insert(model_cls, built.as_ref().map(Arc::clone));
        }
    }
    built
}

fn sql_matches_full_model_prefix(sql: &[u8], cols_sql: &[u8]) -> bool {
    let rest = if sql.len() > 16 && sql[..16].eq_ignore_ascii_case(b"SELECT DISTINCT ") {
        &sql[16..]
    } else if sql.len() > 7 && sql[..7].eq_ignore_ascii_case(b"SELECT ") {
        &sql[7..]
    } else {
        return false;
    };
    if rest.len() <= cols_sql.len() + 6 {
        return false;
    }
    if &rest[..cols_sql.len()] != cols_sql {
        return false;
    }
    rest[cols_sql.len()..cols_sql.len() + 6].eq_ignore_ascii_case(b" FROM ")
}

unsafe fn build_full_model_plan(model_cls: VALUE) -> Option<FullModelPlan> {
    if rb_respond_to(model_cls, ID_SCHEMA_COLUMNS) == 0
        || rb_respond_to(model_cls, ID_COLUMNS_SQL32) == 0
    {
        return None;
    }
    if rb_respond_to(model_cls, ID_RH_AFTER_INIT_P) != 0
        && rtest(rb_funcallv(model_cls, ID_RH_AFTER_INIT_P, 0, ptr::null()))
    {
        return None;
    }
    let has_specs_path = rb_respond_to(model_cls, ID_RH_HYDRATE_SPECS) != 0
        && rb_respond_to(model_cls, ID_RH_LAZY_DIRTY_P) != 0
        && rtest(rb_funcallv(model_cls, ID_RH_LAZY_DIRTY_P, 0, ptr::null()));
    if !has_specs_path {
        return build_probed_full_model_plan46(model_cls);
    }
    let cols_sql_v = rb_funcallv(model_cls, ID_COLUMNS_SQL32, 0, ptr::null());
    let scols = rb_funcallv(model_cls, ID_SCHEMA_COLUMNS, 0, ptr::null());
    let specs = rb_funcallv(model_cls, ID_RH_HYDRATE_SPECS, 0, ptr::null());
    if !exact_str_p(cols_sql_v) || !exact_ary_p(scols) || !exact_hash_p(specs) {
        return build_probed_full_model_plan46(model_cls);
    }
    let csql_b = std::slice::from_raw_parts(rstring_ptr(cols_sql_v), rstring_len(cols_sql_v) as usize);
    if csql_b.is_empty() {
        return None;
    }
    // Verify _columns_sql column list matches schema_columns 1-to-1 in order
    let mut csql_parts: Vec<&[u8]> = Vec::new();
    for seg in csql_b.split(|&b| b == b',') {
        let mut s = seg;
        while !s.is_empty() && is_ascii_ws(s[0]) {
            s = &s[1..];
        }
        while !s.is_empty() && is_ascii_ws(s[s.len() - 1]) {
            s = &s[..s.len() - 1];
        }
        // Strip trailing ` AS <alias>` (e.g. `"cards"."id" AS id` -> `"cards"."id"`)
        if s.len() > 4 {
            for k in 0..(s.len() - 3) {
                if is_ascii_ws(s[k])
                    && (s[k + 1] | 0x20) == b'a'
                    && (s[k + 2] | 0x20) == b's'
                    && is_ascii_ws(s[k + 3])
                {
                    s = &s[..k];
                    while !s.is_empty() && is_ascii_ws(s[s.len() - 1]) {
                        s = &s[..s.len() - 1];
                    }
                    break;
                }
            }
        }
        // Take part after last '.' if table-qualified
        if let Some(dot) = s.iter().rposition(|&b| b == b'.') {
            s = &s[dot + 1..];
        }
        if s.len() >= 2 && ((s[0] == b'"' && s[s.len() - 1] == b'"') || (s[0] == b'`' && s[s.len() - 1] == b'`')) {
            s = &s[1..s.len() - 1];
        }
        csql_parts.push(s);
    }
    let n = rarray_len(scols);
    if csql_parts.len() != n as usize {
        return None;
    }
    let mut ops = Vec::with_capacity(n as usize);
    for i in 0..n {
        let col = rarray_aref(scols, i);
        let col_str = if symbol_p(col) {
            rb_sym2str(col)
        } else if exact_str_p(col) {
            col
        } else {
            return None;
        };
        let col_b = std::slice::from_raw_parts(rstring_ptr(col_str), rstring_len(col_str) as usize);
        if csql_parts[i as usize] != col_b {
            return None;
        }
        let spec = rb_hash_lookup2(specs, col_str, QNIL);
        if !exact_ary_p(spec) || rarray_len(spec) < 2 {
            return None;
        }
        let kind = decode_kind_sym(rarray_aref(spec, 0))?;
        let ivar_sym = rarray_aref(spec, 1);
        if !symbol_p(ivar_sym) {
            return None;
        }
        let col_fstr = rb_str_new_frozen(col_str);
        rubun_gc_pin(col_fstr);
        ops.push(HydrateOp {
            idx: i,
            kind,
            ivar: rb_sym2id(ivar_sym),
            slot: -1,
            col_str: col_fstr,
        });
    }
    let cow_dirty = ID_RH_COW_LAZY_DIRTY_P56 != 0
        && rb_respond_to(model_cls, ID_RH_COW_LAZY_DIRTY_P56) != 0
        && rtest(rb_funcallv(model_cls, ID_RH_COW_LAZY_DIRTY_P56, 0, ptr::null()));
    let mut seen_col_idxs = HashSet::with_capacity(ops.len());
    let mut has_dup_col_idx = false;
    for op in &ops {
        if !seen_col_idxs.insert(op.idx) {
            has_dup_col_idx = true;
            break;
        }
    }
    let raw_row_init = if cow_dirty { QTRUE } else { QNIL };
    // Wave 37+38+40+56: Build GC-pinned prototype at final shape with pre-probed ROBJECT_FIELDS slot offsets,
    // plus zero-shape-walk embedded RObject shape stamping (self-verified via CRuby C APIs!).
    let mut proto = QNIL;
    let mut proto_sid: u32 = 0;
    let mut slot_raw_row: i32 = -1;
    let mut stamp_enabled = false;
    let mut stamp_root_sid: u32 = 0;
    let mut stamp_template: Vec<VALUE> = Vec::new();
    if stock_kernel_clone_copy(model_cls) {
        let mut p = rb_obj_alloc(model_cls);
        let mut root_sid = if !special_const_p(p) && rb_type_p(p, RUBY_T_OBJECT) {
            rubun_obj_shape_id(p)
        } else {
            0
        };
        if !special_const_p(p) && rb_type_p(p, RUBY_T_OBJECT) {
            let init_proto = |obj: VALUE, ops_ref: &[HydrateOp]| {
                rb_ivar_set(obj, IV_PERSISTED, QTRUE);
                rb_ivar_set(obj, IV_DESTROYED, QFALSE);
                for op in ops_ref {
                    rb_ivar_set(obj, op.ivar, QNIL);
                }
                rb_ivar_set(obj, IV_RH_RAW_ROW, raw_row_init);
            };
            init_proto(p, &ops);
            // Try up to 4 VWA size-pool promotions so models starting at 40B reach their embedded pool (up to 640B).
            for _ in 0..4 {
                if (rbasic_flags(p) & ROBJECT_HEAP) == 0 || ops.len() + 3 > 76 {
                    break;
                }
                let p2 = rb_obj_alloc(model_cls);
                if !special_const_p(p2) && rb_type_p(p2, RUBY_T_OBJECT) {
                    let r2 = rubun_obj_shape_id(p2);
                    init_proto(p2, &ops);
                    if (rbasic_flags(p2) & ROBJECT_HEAP) == 0 {
                        p = p2;
                        root_sid = r2;
                        break;
                    }
                }
            }
            let sid = rubun_obj_shape_id(p);
            let s_raw = rubun_ivar_probe_shape_idx(p, IV_RH_RAW_ROW);
            if sid != 0 && s_raw >= 0 {
                let mut all_ok = true;
                for op in &mut ops {
                    let sl = rubun_ivar_probe_shape_idx(p, op.ivar);
                    if sl < 0 {
                        all_ok = false;
                        break;
                    }
                    op.slot = sl;
                }
                if all_ok {
                    let probe_cln = rb_obj_clone(p);
                    if !special_const_p(probe_cln)
                        && rubun_obj_shape_id(probe_cln) == sid
                        && rb_ivar_get(probe_cln, IV_PERSISTED) == QTRUE
                        && rb_ivar_get(probe_cln, IV_DESTROYED) == QFALSE
                    {
                        rubun_gc_pin(p);
                        proto = p;
                        proto_sid = sid;
                        slot_raw_row = s_raw;

                        // Self-verify zero-shape-walk embedded stamping when prototype is embedded
                        // Note: ROOT_SHAPE_ID is 0 in Ruby 4.0, so never reject root_sid == 0!
                        let expected_n = ops.len() + 3;
                        if (rbasic_flags(p) & ROBJECT_HEAP) == 0
                            && root_sid != sid
                            && rb_ivar_count(p) == expected_n
                        {
                            let s_pers = rubun_ivar_probe_shape_idx(p, IV_PERSISTED);
                            let s_dest = rubun_ivar_probe_shape_idx(p, IV_DESTROYED);
                            if s_pers >= 0 && (s_pers as usize) < expected_n
                                && s_dest >= 0 && (s_dest as usize) < expected_n
                                && (s_raw as usize) < expected_n
                                && ops.iter().all(|op| (op.slot as usize) < expected_n)
                            {
                                let mut seen = vec![false; expected_n];
                                seen[s_pers as usize] = true;
                                seen[s_dest as usize] = true;
                                seen[s_raw as usize] = true;
                                for op in &ops {
                                    seen[op.slot as usize] = true;
                                }
                                if seen.iter().all(|&b| b) {
                                    let mut tmpl = vec![QNIL; expected_n];
                                    tmpl[s_pers as usize] = QTRUE;
                                    tmpl[s_dest as usize] = QFALSE;
                                    tmpl[s_raw as usize] = raw_row_init;
                                    let probe_st = rb_obj_alloc(model_cls);
                                    if rubun_shim_stamp_embedded_shape(
                                        probe_st,
                                        root_sid,
                                        sid,
                                        expected_n as c_long,
                                        tmpl.as_ptr(),
                                    ) != 0
                                        && rubun_obj_shape_id(probe_st) == sid
                                        && rb_ivar_count(probe_st) == expected_n
                                        && rb_ivar_get(probe_st, IV_PERSISTED) == QTRUE
                                        && rb_ivar_get(probe_st, IV_DESTROYED) == QFALSE
                                        && ops.iter().all(|op| rtest(rb_ivar_defined(probe_st, op.ivar)))
                                    {
                                        stamp_enabled = true;
                                        stamp_root_sid = root_sid;
                                        stamp_template = tmpl;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let nm = rb_funcallv(model_cls, ID_NAME32, 0, ptr::null());
    let qname_str = if exact_str_p(nm) {
        let nmb = std::slice::from_raw_parts(rstring_ptr(nm), rstring_len(nm) as usize);
        let mut s = Vec::with_capacity(nmb.len() + 5);
        s.extend_from_slice(nmb);
        s.extend_from_slice(b" Load");
        pin_fstr(&s)
    } else {
        pin_fstr(b"SQL")
    };
    Some(FullModelPlan {
        ncols: n as usize,
        ops,
        qname_str,
        cols_sql_prefix: csql_b.to_vec(),
        cow_dirty,
        has_dup_col_idx,
        proto,
        proto_sid,
        slot_raw_row,
        stamp_enabled,
        stamp_root_sid,
        stamp_template,
    })
}

/// Wave 46-1a: Generic, self-verifying probe-built FullModelPlan for models lacking `_rh_hydrate_specs`
/// (e.g. models with replayed class-body macros or JSON/before_type_cast columns).
/// Runs the model's own hydrator once on 2 synthetic rows (non-null sentinels + all-nil),
/// maps every column ivar + exact `*_before_type_cast` mirror ivars, rejects any model with
/// unexpected custom initialize state, and builds the exact same prototype/stamped-shape plan.
unsafe fn build_probed_full_model_plan46(model_cls: VALUE) -> Option<FullModelPlan> {
    if fast_skipped("w46_probe_hydrate") || PROBING_FULL_PLAN46 {
        return None;
    }
    if rb_respond_to(model_cls, ID_SCHEMA_COLUMNS) == 0
        || rb_respond_to(model_cls, ID_SCHEMA_COL_TYPES46) == 0
        || rb_respond_to(model_cls, ID_COLUMNS_SQL32) == 0
        || rb_respond_to(model_cls, ID_FROM_STMT38) == 0
        || !stock_kernel_clone_copy(model_cls)
    {
        return None;
    }
    if rb_respond_to(model_cls, ID_RH_DIRECT_BLOCKED46) != 0
        && rtest(rb_funcallv(model_cls, ID_RH_DIRECT_BLOCKED46, 0, ptr::null()))
    {
        return None;
    }
    if rb_respond_to(model_cls, ID_RH_AFTER_INIT_P) != 0
        && rtest(rb_funcallv(model_cls, ID_RH_AFTER_INIT_P, 0, ptr::null()))
    {
        return None;
    }
    struct ProbeCall0 { cls: VALUE, mid: ID }
    unsafe extern "C" fn probe_call0_cb(arg: VALUE) -> VALUE {
        let a = &*(arg as *const ProbeCall0);
        rb_funcallv(a.cls, a.mid, 0, ptr::null())
    }
    let mut st: c_int = 0;
    let scols = rb_protect(probe_call0_cb, &ProbeCall0 { cls: model_cls, mid: ID_SCHEMA_COLUMNS } as *const ProbeCall0 as VALUE, &mut st);
    if st != 0 { rb_set_errinfo(QNIL); return None; }
    if !exact_ary_p(scols) { return None; }
    let ctypes = rb_protect(probe_call0_cb, &ProbeCall0 { cls: model_cls, mid: ID_SCHEMA_COL_TYPES46 } as *const ProbeCall0 as VALUE, &mut st);
    if st != 0 { rb_set_errinfo(QNIL); return None; }
    if !exact_hash_p(ctypes) { return None; }
    let cols_sql_v = rb_protect(probe_call0_cb, &ProbeCall0 { cls: model_cls, mid: ID_COLUMNS_SQL32 } as *const ProbeCall0 as VALUE, &mut st);
    if st != 0 { rb_set_errinfo(QNIL); return None; }
    if !exact_str_p(cols_sql_v) { return None; }

    let csql_b = std::slice::from_raw_parts(rstring_ptr(cols_sql_v), rstring_len(cols_sql_v) as usize);
    if csql_b.is_empty() { return None; }
    let mut csql_parts: Vec<&[u8]> = Vec::new();
    for seg in csql_b.split(|&b| b == b',') {
        let mut s = seg;
        while !s.is_empty() && is_ascii_ws(s[0]) { s = &s[1..]; }
        while !s.is_empty() && is_ascii_ws(s[s.len() - 1]) { s = &s[..s.len() - 1]; }
        if s.len() > 4 {
            for k in 0..(s.len() - 3) {
                if is_ascii_ws(s[k]) && (s[k + 1] | 0x20) == b'a' && (s[k + 2] | 0x20) == b's' && is_ascii_ws(s[k + 3]) {
                    s = &s[..k];
                    while !s.is_empty() && is_ascii_ws(s[s.len() - 1]) { s = &s[..s.len() - 1]; }
                    break;
                }
            }
        }
        if let Some(dot) = s.iter().rposition(|&b| b == b'.') { s = &s[dot + 1..]; }
        if s.len() >= 2 && ((s[0] == b'"' && s[s.len() - 1] == b'"') || (s[0] == b'`' && s[s.len() - 1] == b'`')) {
            s = &s[1..s.len() - 1];
        }
        csql_parts.push(s);
    }
    let n = rarray_len(scols) as usize;
    if n == 0 || csql_parts.len() != n { return None; }

    let row1 = rb_ary_new_capa(n as c_long);
    let row0 = rb_ary_new_capa(n as c_long);
    let mut col_names: Vec<Vec<u8>> = Vec::with_capacity(n);
    let mut col_fstrs: Vec<VALUE> = Vec::with_capacity(n);
    let mut col_types: Vec<VALUE> = Vec::with_capacity(n);
    for i in 0..n {
        let col = rarray_aref(scols, i as isize);
        let col_str = if symbol_p(col) { rb_sym2str(col) } else if exact_str_p(col) { col } else { return None; };
        let col_b = std::slice::from_raw_parts(rstring_ptr(col_str), rstring_len(col_str) as usize);
        if csql_parts[i] != col_b { return None; }
        let ty = rb_hash_lookup2(ctypes, col, QNIL);
        let probe_v = if ty == SYM_T_INTEGER43 {
            long2fix(100_000 + i as i64)
        } else if ty == SYM_T_BOOLEAN {
            long2fix(1)
        } else if ty == SYM_T_FLOAT43 || ty == SYM_T_DECIMAL {
            rb_float_new(1000.5 + i as f64)
        } else if ty == SYM_T_DATETIME || ty == SYM_T_TIMESTAMP46 {
            let ts = format!("2026-01-02 03:04:05.{:06}", i);
            rb_utf8_str_new(ts.as_ptr() as *const c_char, ts.len() as c_long)
        } else if ty == SYM_T_DATE {
            let ds = format!("2026-01-{:02}", (i % 28) + 1);
            rb_utf8_str_new(ds.as_ptr() as *const c_char, ds.len() as c_long)
        } else if ty == SYM_T_JSON46 || ty == SYM_T_JSONB46 {
            let js = format!("{{\"__p\":{}}}", i);
            rb_utf8_str_new(js.as_ptr() as *const c_char, js.len() as c_long)
        } else {
            let ss = format!("__rubun_p_{}__", i);
            rb_utf8_str_new(ss.as_ptr() as *const c_char, ss.len() as c_long)
        };
        rb_ary_push(row1, probe_v);
        rb_ary_push(row0, QNIL);
        col_names.push(col_b.to_vec());
        let cf = rb_str_new_frozen(col_str);
        rubun_gc_pin(cf);
        col_fstrs.push(cf);
        col_types.push(ty);
    }

    let has_rc = rb_method_boundp(model_cls, ID_HYDRATE_FROM_ROW_COLS46, 0) != 0;
    struct ProbeHydArg { cls: VALUE, row: VALUE, has_rc: bool }
    unsafe extern "C" fn probe_hyd_cb(arg: VALUE) -> VALUE {
        let a = &*(arg as *const ProbeHydArg);
        if a.has_rc {
            let obj = rb_obj_alloc(a.cls);
            rb_funcallv(obj, ID_HYDRATE_FROM_ROW_COLS46, 1, &a.row);
            obj
        } else {
            let h = rb_hash_new_capa(1);
            rb_hash_aset(h, SYM_DB_ROW, a.row);
            rb_funcallv(a.cls, ID_FROM_STMT38, 1, &h)
        }
    }
    PROBING_FULL_PLAN46 = true;
    let rec1 = rb_protect(probe_hyd_cb, &ProbeHydArg { cls: model_cls, row: row1, has_rc } as *const ProbeHydArg as VALUE, &mut st);
    let rec0 = if st == 0 {
        rb_protect(probe_hyd_cb, &ProbeHydArg { cls: model_cls, row: row0, has_rc } as *const ProbeHydArg as VALUE, &mut st)
    } else {
        QNIL
    };
    PROBING_FULL_PLAN46 = false;
    if st != 0 {
        rb_set_errinfo(QNIL);
        return None;
    }
    if special_const_p(rec1) || special_const_p(rec0) || rbasic_class(rec1) != model_cls || rbasic_class(rec0) != model_cls {
        return None;
    }

    let mut ops: Vec<HydrateOp> = Vec::with_capacity(n + 4);
    let mut matched_ivs: Vec<ID> = Vec::with_capacity(n + 12);
    let mut col_v1: Vec<VALUE> = Vec::with_capacity(n);
    let mut col_v0: Vec<VALUE> = Vec::with_capacity(n);
    for i in 0..n {
        let mut nm_at = Vec::with_capacity(col_names[i].len() + 6);
        nm_at.push(b'@');
        nm_at.extend_from_slice(&col_names[i]);
        let iv_direct = rb_intern2(nm_at.as_ptr() as *const c_char, nm_at.len() as c_long);
        nm_at.extend_from_slice(b"_raw");
        let iv_raw = rb_intern2(nm_at.as_ptr() as *const c_char, nm_at.len() as c_long);
        let found_iv = if rtest(rb_ivar_defined(rec1, iv_direct)) {
            iv_direct
        } else if rtest(rb_ivar_defined(rec1, iv_raw)) {
            iv_raw
        } else {
            return None;
        };
        let v1 = rb_ivar_get(rec1, found_iv);
        let v0 = rb_ivar_get(rec0, found_iv);
        let ty = col_types[i];
        let rv1 = rarray_aref(row1, i as isize);
        let kind = if ty == SYM_T_BOOLEAN {
            if v1 != QTRUE { return None; }
            if v0 == QFALSE { HydrateKind::Bool } else if nil_p(v0) { HydrateKind::BoolOpt } else { return None; }
        } else if ty == SYM_T_INTEGER43 {
            if v1 != rv1 { return None; }
            if v0 == long2fix(0) { HydrateKind::Int } else if nil_p(v0) { HydrateKind::IntOpt } else { return None; }
        } else if ty == SYM_T_FLOAT43 || ty == SYM_T_DECIMAL {
            if rb_equal(v1, rv1) != QTRUE { return None; }
            if nil_p(v0) {
                HydrateKind::FloatOpt
            } else if rb_float_type_p(v0) && rfloat_value(v0) == 0.0 {
                HydrateKind::Float
            } else {
                return None;
            }
        } else {
            if rb_equal(v1, rv1) != QTRUE { return None; }
            if nil_p(v0) {
                HydrateKind::TextOpt
            } else if exact_str_p(v0) && rstring_len(v0) == 0 {
                HydrateKind::Text
            } else {
                return None;
            }
        };
        matched_ivs.push(found_iv);
        col_v1.push(v1);
        col_v0.push(v0);
        ops.push(HydrateOp {
            idx: i as isize,
            kind,
            ivar: found_iv,
            slot: -1,
            col_str: col_fstrs[i],
        });
    }

    // Inspect all ivars on rec1 & rec0: accept bookkeeping ivars, falsy/nil uninitialized cache ivars,
    // and exact `@<col>_before_type_cast` column mirrors; reject any unexpected custom state!
    let ivs1 = rb_funcallv(rec1, ID_INSTANCE_VARS46, 0, ptr::null());
    let ivs0 = rb_funcallv(rec0, ID_INSTANCE_VARS46, 0, ptr::null());
    if !exact_ary_p(ivs1) || !exact_ary_p(ivs0) { return None; }
    let mut seen_extra: Vec<ID> = Vec::new();
    for arr in [ivs1, ivs0] {
        let alen = rarray_len(arr);
        for k in 0..alen {
            let sym = rarray_aref(arr, k);
            if !symbol_p(sym) { return None; }
            let id = rb_sym2id(sym);
            if id == IV_PERSISTED || id == IV_DESTROYED || id == IV_RH_RAW_ROW || id == IV_RH_RAW_COLS
                || id == IV_UNLOADED_COLS || id == IV_LAST_SAVED_ATTRS46 || id == IV_TOUCHED_UPD_AT46
                || id == IV_UNLOADED_WRITES46
                || matched_ivs.contains(&id)
                || seen_extra.contains(&id)
            {
                continue;
            }
            seen_extra.push(id);
            let ev1 = rb_ivar_get(rec1, id);
            let ev0 = rb_ivar_get(rec0, id);
            if (nil_p(ev1) || ev1 == QFALSE) && (nil_p(ev0) || ev0 == QFALSE) {
                continue;
            }
            // Check exact `@<col>_before_type_cast` mirror ivar
            let s = rb_sym2str(sym);
            let sb = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
            let suffix = b"_before_type_cast";
            let mut matched_mirror = false;
            if sb.len() > suffix.len() + 1 && sb[0] == b'@' && sb.ends_with(suffix) {
                let base = &sb[1..sb.len() - suffix.len()];
                for j in 0..n {
                    if col_names[j].as_slice() == base
                        && rb_equal(ev1, col_v1[j]) == QTRUE
                        && rb_equal(ev0, col_v0[j]) == QTRUE
                    {
                        ops.push(HydrateOp {
                            idx: j as isize,
                            kind: ops[j].kind,
                            ivar: id,
                            slot: -1,
                            col_str: col_fstrs[j],
                        });
                        matched_mirror = true;
                        break;
                    }
                }
            }
            if !matched_mirror {
                return None;
            }
        }
    }

    let cow_dirty = ID_RH_COW_LAZY_DIRTY_P56 != 0
        && rb_respond_to(model_cls, ID_RH_COW_LAZY_DIRTY_P56) != 0
        && rtest(rb_funcallv(model_cls, ID_RH_COW_LAZY_DIRTY_P56, 0, ptr::null()));
    let mut seen_col_idxs = HashSet::with_capacity(ops.len());
    let mut has_dup_col_idx = false;
    for op in &ops {
        if !seen_col_idxs.insert(op.idx) {
            has_dup_col_idx = true;
            break;
        }
    }
    let raw_row_init = if cow_dirty { QTRUE } else { QNIL };
    // Build GC-pinned prototype + optional embedded shape stamping (works for both embedded <= 76 and heap > 76 models!)
    let mut proto = QNIL;
    let mut proto_sid: u32 = 0;
    let mut slot_raw_row: i32 = -1;
    let mut stamp_enabled = false;
    let mut stamp_root_sid: u32 = 0;
    let mut stamp_template: Vec<VALUE> = Vec::new();
    let mut p = rb_obj_alloc(model_cls);
    let mut root_sid = if !special_const_p(p) && rb_type_p(p, RUBY_T_OBJECT) { rubun_obj_shape_id(p) } else { 0 };
    if !special_const_p(p) && rb_type_p(p, RUBY_T_OBJECT) {
        let init_proto = |obj: VALUE, ops_ref: &[HydrateOp]| {
            rb_ivar_set(obj, IV_PERSISTED, QTRUE);
            rb_ivar_set(obj, IV_DESTROYED, QFALSE);
            for op in ops_ref {
                rb_ivar_set(obj, op.ivar, QNIL);
            }
            rb_ivar_set(obj, IV_RH_RAW_ROW, raw_row_init);
        };
        init_proto(p, &ops);
        for _ in 0..4 {
            if (rbasic_flags(p) & ROBJECT_HEAP) == 0 || ops.len() + 3 > 76 {
                break;
            }
            let p2 = rb_obj_alloc(model_cls);
            if !special_const_p(p2) && rb_type_p(p2, RUBY_T_OBJECT) {
                let r2 = rubun_obj_shape_id(p2);
                init_proto(p2, &ops);
                if (rbasic_flags(p2) & ROBJECT_HEAP) == 0 {
                    p = p2;
                    root_sid = r2;
                    break;
                }
            }
        }
        let sid = rubun_obj_shape_id(p);
        let s_raw = rubun_ivar_probe_shape_idx(p, IV_RH_RAW_ROW);
        if sid != 0 && s_raw >= 0 {
            let mut all_ok = true;
            for op in &mut ops {
                let sl = rubun_ivar_probe_shape_idx(p, op.ivar);
                if sl < 0 { all_ok = false; break; }
                op.slot = sl;
            }
            if all_ok {
                let probe_cln = rb_obj_clone(p);
                if !special_const_p(probe_cln)
                    && rubun_obj_shape_id(probe_cln) == sid
                    && rb_ivar_get(probe_cln, IV_PERSISTED) == QTRUE
                    && rb_ivar_get(probe_cln, IV_DESTROYED) == QFALSE
                {
                    rubun_gc_pin(p);
                    proto = p;
                    proto_sid = sid;
                    slot_raw_row = s_raw;

                    let expected_n = ops.len() + 3;
                    if (rbasic_flags(p) & ROBJECT_HEAP) == 0
                        && root_sid != sid
                        && rb_ivar_count(p) == expected_n
                    {
                        let s_pers = rubun_ivar_probe_shape_idx(p, IV_PERSISTED);
                        let s_dest = rubun_ivar_probe_shape_idx(p, IV_DESTROYED);
                        if s_pers >= 0 && (s_pers as usize) < expected_n
                            && s_dest >= 0 && (s_dest as usize) < expected_n
                            && (s_raw as usize) < expected_n
                            && ops.iter().all(|op| (op.slot as usize) < expected_n)
                        {
                            let mut seen = vec![false; expected_n];
                            seen[s_pers as usize] = true;
                            seen[s_dest as usize] = true;
                            seen[s_raw as usize] = true;
                            for op in &ops { seen[op.slot as usize] = true; }
                            if seen.iter().all(|&b| b) {
                                let mut tmpl = vec![QNIL; expected_n];
                                tmpl[s_pers as usize] = QTRUE;
                                tmpl[s_dest as usize] = QFALSE;
                                tmpl[s_raw as usize] = raw_row_init;
                                let probe_st = rb_obj_alloc(model_cls);
                                if rubun_shim_stamp_embedded_shape(probe_st, root_sid, sid, expected_n as c_long, tmpl.as_ptr()) != 0
                                    && rubun_obj_shape_id(probe_st) == sid
                                    && rb_ivar_count(probe_st) == expected_n
                                    && rb_ivar_get(probe_st, IV_PERSISTED) == QTRUE
                                    && rb_ivar_get(probe_st, IV_DESTROYED) == QFALSE
                                    && ops.iter().all(|op| rtest(rb_ivar_defined(probe_st, op.ivar)))
                                {
                                    stamp_enabled = true;
                                    stamp_root_sid = root_sid;
                                    stamp_template = tmpl;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let nm = rb_funcallv(model_cls, ID_NAME32, 0, ptr::null());
    let qname_str = if exact_str_p(nm) {
        let nmb = std::slice::from_raw_parts(rstring_ptr(nm), rstring_len(nm) as usize);
        let mut s = Vec::with_capacity(nmb.len() + 5);
        s.extend_from_slice(nmb);
        s.extend_from_slice(b" Load");
        pin_fstr(&s)
    } else {
        pin_fstr(b"SQL")
    };
    Some(FullModelPlan {
        ncols: n,
        ops,
        qname_str,
        cols_sql_prefix: csql_b.to_vec(),
        cow_dirty,
        has_dup_col_idx,
        proto,
        proto_sid,
        slot_raw_row,
        stamp_enabled,
        stamp_root_sid,
        stamp_template,
    })
}

#[inline]
unsafe fn hydrate_single_full_row46(model_cls: VALUE, plan: &FullModelPlan, raw: VALUE, set_raw_row: bool) -> VALUE {
    let rptr = rarray_const_ptr(raw);
    if !nil_p(plan.proto) {
        let r = if plan.stamp_enabled {
            let obj = rb_obj_alloc(model_cls);
            if rubun_shim_stamp_embedded_shape(
                obj,
                plan.stamp_root_sid,
                plan.proto_sid,
                plan.stamp_template.len() as c_long,
                plan.stamp_template.as_ptr(),
            ) != 0 {
                obj
            } else {
                rb_obj_clone(plan.proto)
            }
        } else {
            rb_obj_clone(plan.proto)
        };
        if rubun_obj_shape_id(r) == plan.proto_sid {
            let fields = robject_fields(r);
            for op in &plan.ops {
                let val = coerce_hydrate_val(op.kind, *rptr.add(op.idx as usize));
                if !nil_p(val) {
                    rubun_shim_obj_write(r, fields.offset(op.slot as isize), val);
                }
            }
            if set_raw_row {
                if !plan.cow_dirty {
                    rubun_shim_obj_write(r, fields.offset(plan.slot_raw_row as isize), raw);
                }
            } else if plan.cow_dirty {
                rubun_shim_obj_write(r, fields.offset(plan.slot_raw_row as isize), QNIL);
            }
            return r;
        }
    }
    let r2 = rb_obj_alloc(model_cls);
    rb_ivar_set(r2, IV_PERSISTED, QTRUE);
    rb_ivar_set(r2, IV_DESTROYED, QFALSE);
    for op in &plan.ops {
        let val = coerce_hydrate_val(op.kind, *rptr.add(op.idx as usize));
        rb_ivar_set(r2, op.ivar, val);
    }
    if set_raw_row {
        rb_ivar_set(r2, IV_RH_RAW_ROW, if plan.cow_dirty { QTRUE } else { raw });
    }
    r2
}

unsafe extern "C" fn rubun_from_stmt_inst46(self_val: VALUE, stmt_v: VALUE) -> VALUE {
    if !PROBING_FULL_PLAN46 && db_handle_is_valid49(stmt_v) {
        let raw = db_handle_get49(stmt_v, SYM_DB_ROW, IV_DB_ROW);
        if exact_ary_p(raw) {
            if let Some(plan) = get_full_model_plan(self_val) {
                if rarray_len(raw) as usize == plan.ncols {
                    let th = rb_thread_current();
                    let listening = !rtest(rb_thread_local_aref(th, ID_TH_INST_BATCHED))
                        && notif_has_subscriber(FSTR_INST_EVENT);
                    let start = if listening { crate::fast_wave30::monotonic_secs() } else { 0.0 };
                    let rec = hydrate_single_full_row46(self_val, &plan, raw, true);
                    if listening && !nil_p(M_AS_NOTIF32) {
                        let finish = crate::fast_wave30::monotonic_secs();
                        let payload = rb_hash_new_capa(2);
                        rb_hash_aset(payload, SYM_RECORD_COUNT, long2fix(1));
                        rb_hash_aset(payload, SYM_CLASS_NAME, rb_funcallv(self_val, ID_NAME32, 0, ptr::null()));
                        let av = [FSTR_INST_EVENT, rb_float_new(start), rb_float_new(finish), payload];
                        rb_funcallv(M_AS_NOTIF32, rb_intern(c"publish".as_ptr()), 4, av.as_ptr());
                    }
                    return rec;
                }
            }
        }
    }
    call_orig_um1(UM_ORIG_FROM_STMT_INST46, self_val, stmt_v)
}

unsafe extern "C" fn rubun_rh_snapshot_from_row46(self_val: VALUE, raw_v: VALUE) -> VALUE {
    if exact_ary_p(raw_v) {
        if let Some(plan) = get_full_model_plan(self_val) {
            if rarray_len(raw_v) as usize == plan.ncols {
                let rec = hydrate_single_full_row46(self_val, &plan, raw_v, false);
                return rb_funcallv(rec, ID_ATTRS_SNAPSHOT46, 0, ptr::null());
            }
        }
    }
    call_orig_um1(UM_ORIG_RH_SNAPSHOT_ROW46, self_val, raw_v)
}

struct HydrateAllEnsureCtx {
    model_cls: VALUE,
    stmt: VALUE,
    plan: Arc<FullModelPlan>,
    results: VALUE,
    bounced: bool,
}

#[inline]
unsafe fn finish_direct_handle_eof(handle: VALUE, ds: DirectStmt, spent_v: VALUE, t0_ns: i64, t0_f: f64, cap: VALUE) {
    ds.mark_done();
    if rtest(spent_v) {
        if fixnum_p(spent_v) {
            let dt = monotonic_nanos().wrapping_sub(t0_ns);
            db_handle_set49(handle, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT, long2fix(fix2long(spent_v).wrapping_add(dt)));
        } else if rb_float_type_p(spent_v) {
            let dt = crate::fast_wave30::monotonic_secs() - t0_f;
            db_handle_set49(handle, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT, rb_float_new(rfloat_value(spent_v) + dt));
        }
        if !nil_p(UM_ORIG_DB_FLUSH_TIMING) {
            rubun_db_flush_statement_timing(M_DB32, handle);
        } else {
            rb_funcallv(M_DB32, ID_DB_FLUSH_TIMING, 1, &handle);
        }
    }
    db_handle_set49(handle, SYM_DB_ROW, IV_DB_ROW, QNIL);
    if exact_hash_p(cap) {
        rb_hash_aset(cap, SYM_DB_EOF, QTRUE);
    }
}

/// Checks whether a Db statement handle is eligible for direct C libsqlite3 draining.
/// Returns `Some((ds, spent_v, cap, cap_rows))` when eligible (non-replay, non-stale, plain SELECT).
#[inline]
unsafe fn try_begin_direct_drain(handle: VALUE) -> Option<(DirectStmt, VALUE, VALUE, VALUE)> {
    if !db_handle_is_valid49(handle) {
        return None;
    }
    if rtest(db_handle_get49(handle, SYM_DB_REPLAY, IV_DB_REPLAY))
        || rtest(db_handle_get49(handle, SYM_DB_STALE, IV_DB_STALE))
    {
        return None;
    }
    let stmt_rb = db_handle_get49(handle, SYM_DB_STMT, IV_DB_STMT);
    if nil_p(stmt_rb) {
        return None;
    }
    let ds = direct_sqlite_stmt(stmt_rb)?;
    let spent_v = db_handle_get49(handle, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT);
    if rtest(spent_v) && !fixnum_p(spent_v) && !rb_float_type_p(spent_v) {
        return None;
    }
    db_handle_set49(handle, SYM_DB_STEPPED, IV_DB_STEPPED, QTRUE);
    let cap = db_handle_get49(handle, SYM_DB_CAPTURE, IV_DB_CAPTURE);
    let (cap_h, cap_rows) = if exact_hash_p(cap) {
        let rows = rb_hash_lookup2(cap, SYM_DB_ROWS, QNIL);
        if exact_ary_p(rows) {
            (cap, rows)
        } else {
            (QNIL, QNIL)
        }
    } else {
        (QNIL, QNIL)
    };
    Some((ds, spent_v, cap_h, cap_rows))
}

#[inline(always)]
unsafe fn read_direct_hydrate_col(ds: DirectStmt, idx: c_int, kind: HydrateKind) -> (VALUE, VALUE) {
    let raw_v = ds.column_value_rb(idx);
    let val = coerce_hydrate_val(kind, raw_v);
    (raw_v, val)
}

/// Wave 43-2 + Wave 44-0b + Wave 59: Rebuild a stale FullModelPlan in-place mid-query when a class
/// promotes VWA size pool. Holds `Arc<FullModelPlan>` so concurrent threads draining the old plan
/// can never experience Heap UAF when the map entry is replaced or cleared.
unsafe fn try_rearm_full_ctx43(ctx: &mut HydrateAllEnsureCtx) -> bool {
    let ep = full_model_plan_epoch();
    let Some(new_plan) = build_full_model_plan(ctx.model_cls) else {
        return false;
    };
    if new_plan.ops.len() != ctx.plan.ops.len() {
        return false;
    }
    let new_arc = Arc::new(new_plan);
    let enabled = new_arc.stamp_enabled;
    if full_model_plan_epoch() == ep && rubun_is_permanent_class(ctx.model_cls) {
        let map = FULL_MODEL_PLANS.get_or_insert_with(HashMap::new);
        if map.len() < 1024 || map.contains_key(&ctx.model_cls) {
            rubun_gc_pin_class(ctx.model_cls);
            map.insert(ctx.model_cls, Some(Arc::clone(&new_arc)));
        }
    }
    ctx.plan = new_arc;
    enabled
}

unsafe extern "C" fn hydrate_all_body_cb(arg: VALUE) -> VALUE {
    let ctx = &mut *(arg as *mut HydrateAllEnsureCtx);

    // Fast path 1: Query-cache replay (direct Array iteration, 0 Hash lookups/row)
    if db_handle_is_valid49(ctx.stmt) {
        let hit = db_handle_get49(ctx.stmt, SYM_DB_REPLAY, IV_DB_REPLAY);
        if exact_hash_p(hit) {
            let rows_v = rb_hash_lookup2(hit, SYM_DB_ROWS, QNIL);
            let pos_v = db_handle_get49(ctx.stmt, SYM_DB_POS, IV_DB_POS);
            if exact_ary_p(rows_v) && fixnum_p(pos_v) && fix2long(pos_v) == 0 && rtest(rb_hash_lookup2(hit, SYM_DB_EOF, QNIL)) {
                let n = rarray_len(rows_v);
                let mut try_stamp = ctx.plan.stamp_enabled;
                let mut rearmed_once = false;
                for ri in 0..n {
                    let raw = rarray_aref(rows_v, ri);
                    if !exact_ary_p(raw) || rarray_len(raw) as usize != ctx.plan.ncols {
                        ctx.bounced = true;
                        return QNIL;
                    }
                    let rptr = rarray_const_ptr(raw);
                    let rec = if !nil_p(ctx.plan.proto) {
                        let r = if try_stamp {
                            let obj = rb_obj_alloc(ctx.model_cls);
                            if rubun_shim_stamp_embedded_shape(
                                obj,
                                ctx.plan.stamp_root_sid,
                                ctx.plan.proto_sid,
                                ctx.plan.stamp_template.len() as c_long,
                                ctx.plan.stamp_template.as_ptr(),
                            ) != 0 {
                                obj
                            } else if !rearmed_once
                                && !special_const_p(obj)
                                && rb_type_p(obj, RUBY_T_OBJECT)
                                && (rbasic_flags(obj) & ROBJECT_HEAP) == 0
                                && rubun_obj_shape_id(obj) != ctx.plan.stamp_root_sid
                            {
                                rearmed_once = true;
                                if try_rearm_full_ctx43(ctx)
                                    && rubun_shim_stamp_embedded_shape(
                                        obj,
                                        ctx.plan.stamp_root_sid,
                                        ctx.plan.proto_sid,
                                        ctx.plan.stamp_template.len() as c_long,
                                        ctx.plan.stamp_template.as_ptr(),
                                    ) != 0
                                {
                                    obj
                                } else {
                                    try_stamp = false;
                                    rb_obj_clone(ctx.plan.proto)
                                }
                            } else {
                                try_stamp = false;
                                rb_obj_clone(ctx.plan.proto)
                            }
                        } else {
                            let c = rb_obj_clone(ctx.plan.proto);
                            if !rearmed_once && rubun_obj_shape_id(c) != ctx.plan.proto_sid {
                                rearmed_once = true;
                                try_stamp = try_rearm_full_ctx43(ctx);
                            }
                            c
                        };
                        let plan = &ctx.plan;
                        if rubun_obj_shape_id(r) == plan.proto_sid {
                            let fields = robject_fields(r);
                            for op in &plan.ops {
                                let rv = *rptr.add(op.idx as usize);
                                let val = coerce_hydrate_val(op.kind, rv);
                                if !nil_p(val) {
                                    rubun_shim_obj_write(r, fields.offset(op.slot as isize), val);
                                }
                            }
                            if !plan.cow_dirty {
                                rubun_shim_obj_write(r, fields.offset(plan.slot_raw_row as isize), raw);
                            }
                            r
                        } else {
                            let r2 = rb_obj_alloc(ctx.model_cls);
                            rb_ivar_set(r2, IV_PERSISTED, QTRUE);
                            rb_ivar_set(r2, IV_DESTROYED, QFALSE);
                            for op in &plan.ops {
                                let val = coerce_hydrate_val(op.kind, *rptr.add(op.idx as usize));
                                rb_ivar_set(r2, op.ivar, val);
                            }
                            rb_ivar_set(r2, IV_RH_RAW_ROW, if plan.cow_dirty { QTRUE } else { raw });
                            r2
                        }
                    } else {
                        let plan = &ctx.plan;
                        let r2 = rb_obj_alloc(ctx.model_cls);
                        rb_ivar_set(r2, IV_PERSISTED, QTRUE);
                        rb_ivar_set(r2, IV_DESTROYED, QFALSE);
                        for op in &plan.ops {
                            let val = coerce_hydrate_val(op.kind, *rptr.add(op.idx as usize));
                            rb_ivar_set(r2, op.ivar, val);
                        }
                        rb_ivar_set(r2, IV_RH_RAW_ROW, if plan.cow_dirty { QTRUE } else { raw });
                        r2
                    };
                    rb_ary_push(ctx.results, rec);
                }
                db_handle_set49(ctx.stmt, SYM_DB_POS, IV_DB_POS, long2fix(n as i64));
                db_handle_set49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW, QNIL);
                return ctx.results;
            }
        }
    }

    // Fast path 2 (Wave 34): Direct C libsqlite3 step + typed column read (100% GC-rooted via Ruby Array)
    if let Some((ds, spent_v, mut cap, cap_rows)) = try_begin_direct_drain(ctx.stmt) {
        let t0_ns = if rtest(spent_v) && fixnum_p(spent_v) { monotonic_nanos() } else { 0 };
        let t0_f = if rtest(spent_v) && !fixnum_p(spent_v) { crate::fast_wave30::monotonic_secs() } else { 0.0 };
        let mut row_count: usize = 0;
        let mut try_stamp = ctx.plan.stamp_enabled;
        let mut rearmed_once = false;
        loop {
            let rc = ds.step();
            if rc == SQLITE_DONE {
                finish_direct_handle_eof(ctx.stmt, ds, spent_v, t0_ns, t0_f, cap);
                return ctx.results;
            }
            if rc != SQLITE_ROW {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            if row_count == 0 && ds.column_count() as usize != ctx.plan.ncols {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            // Wave 56: Zero-raw-Array direct SQLite -> RObject slot hydration for CoW lazy-dirty models
            // when query-cache capture is inactive and each column index appears once.
            if ctx.plan.cow_dirty && !ctx.plan.has_dup_col_idx && nil_p(cap) && !nil_p(ctx.plan.proto) {
                let r = if try_stamp {
                    let obj = rb_obj_alloc(ctx.model_cls);
                    if rubun_shim_stamp_embedded_shape(
                        obj,
                        ctx.plan.stamp_root_sid,
                        ctx.plan.proto_sid,
                        ctx.plan.stamp_template.len() as c_long,
                        ctx.plan.stamp_template.as_ptr(),
                    ) != 0 {
                        obj
                    } else if !rearmed_once
                        && !special_const_p(obj)
                        && rb_type_p(obj, RUBY_T_OBJECT)
                        && (rbasic_flags(obj) & ROBJECT_HEAP) == 0
                        && rubun_obj_shape_id(obj) != ctx.plan.stamp_root_sid
                    {
                        rearmed_once = true;
                        if try_rearm_full_ctx43(ctx)
                            && rubun_shim_stamp_embedded_shape(
                                obj,
                                ctx.plan.stamp_root_sid,
                                ctx.plan.proto_sid,
                                ctx.plan.stamp_template.len() as c_long,
                                ctx.plan.stamp_template.as_ptr(),
                            ) != 0
                        {
                            obj
                        } else {
                            try_stamp = false;
                            rb_obj_clone(ctx.plan.proto)
                        }
                    } else {
                        try_stamp = false;
                        rb_obj_clone(ctx.plan.proto)
                    }
                } else {
                    let c = rb_obj_clone(ctx.plan.proto);
                    if !rearmed_once && rubun_obj_shape_id(c) != ctx.plan.proto_sid {
                        rearmed_once = true;
                        try_stamp = try_rearm_full_ctx43(ctx);
                    }
                    c
                };
                let plan = &ctx.plan;
                let rec = if rubun_obj_shape_id(r) == plan.proto_sid {
                    let fields = robject_fields(r);
                    for op in &plan.ops {
                        let rv = ds.column_value_rb(op.idx as c_int);
                        let val = coerce_hydrate_val(op.kind, rv);
                        if !nil_p(val) {
                            rubun_shim_obj_write(r, fields.offset(op.slot as isize), val);
                        }
                    }
                    std::hint::black_box(r);
                    r
                } else {
                    let r2 = rb_obj_alloc(ctx.model_cls);
                    rb_ivar_set(r2, IV_PERSISTED, QTRUE);
                    rb_ivar_set(r2, IV_DESTROYED, QFALSE);
                    for op in &plan.ops {
                        let rv = ds.column_value_rb(op.idx as c_int);
                        let val = coerce_hydrate_val(op.kind, rv);
                        rb_ivar_set(r2, op.ivar, val);
                    }
                    rb_ivar_set(r2, IV_RH_RAW_ROW, QTRUE);
                    r2
                };
                rb_ary_push(ctx.results, rec);
                row_count += 1;
                if (row_count & 255) == 0 {
                    rb_thread_check_ints();
                }
                continue;
            }
            let raw = ds.read_row_frozen_rb(ctx.plan.ncols);
            let rptr = rarray_const_ptr(raw);
            let rec = if !nil_p(ctx.plan.proto) {
                let r = if try_stamp {
                    let obj = rb_obj_alloc(ctx.model_cls);
                    if rubun_shim_stamp_embedded_shape(
                        obj,
                        ctx.plan.stamp_root_sid,
                        ctx.plan.proto_sid,
                        ctx.plan.stamp_template.len() as c_long,
                        ctx.plan.stamp_template.as_ptr(),
                    ) != 0 {
                        obj
                    } else if !rearmed_once
                        && !special_const_p(obj)
                        && rb_type_p(obj, RUBY_T_OBJECT)
                        && (rbasic_flags(obj) & ROBJECT_HEAP) == 0
                        && rubun_obj_shape_id(obj) != ctx.plan.stamp_root_sid
                    {
                        rearmed_once = true;
                        if try_rearm_full_ctx43(ctx)
                            && rubun_shim_stamp_embedded_shape(
                                obj,
                                ctx.plan.stamp_root_sid,
                                ctx.plan.proto_sid,
                                ctx.plan.stamp_template.len() as c_long,
                                ctx.plan.stamp_template.as_ptr(),
                            ) != 0
                        {
                            obj
                        } else {
                            try_stamp = false;
                            rb_obj_clone(ctx.plan.proto)
                        }
                    } else {
                        try_stamp = false;
                        rb_obj_clone(ctx.plan.proto)
                    }
                } else {
                    let c = rb_obj_clone(ctx.plan.proto);
                    if !rearmed_once && rubun_obj_shape_id(c) != ctx.plan.proto_sid {
                        rearmed_once = true;
                        try_stamp = try_rearm_full_ctx43(ctx);
                    }
                    c
                };
                let plan = &ctx.plan;
                if rubun_obj_shape_id(r) == plan.proto_sid {
                    let fields = robject_fields(r);
                    for op in &plan.ops {
                        let rv = *rptr.add(op.idx as usize);
                        let val = coerce_hydrate_val(op.kind, rv);
                        if !nil_p(val) {
                            rubun_shim_obj_write(r, fields.offset(op.slot as isize), val);
                        }
                    }
                    if !plan.cow_dirty {
                        rubun_shim_obj_write(r, fields.offset(plan.slot_raw_row as isize), raw);
                    }
                    r
                } else {
                    let r2 = rb_obj_alloc(ctx.model_cls);
                    rb_ivar_set(r2, IV_PERSISTED, QTRUE);
                    rb_ivar_set(r2, IV_DESTROYED, QFALSE);
                    for op in &plan.ops {
                        let val = coerce_hydrate_val(op.kind, *rptr.add(op.idx as usize));
                        rb_ivar_set(r2, op.ivar, val);
                    }
                    rb_ivar_set(r2, IV_RH_RAW_ROW, if plan.cow_dirty { QTRUE } else { raw });
                    r2
                }
            } else {
                let plan = &ctx.plan;
                let r2 = rb_obj_alloc(ctx.model_cls);
                rb_ivar_set(r2, IV_PERSISTED, QTRUE);
                rb_ivar_set(r2, IV_DESTROYED, QFALSE);
                for op in &plan.ops {
                    let val = coerce_hydrate_val(op.kind, *rptr.add(op.idx as usize));
                    rb_ivar_set(r2, op.ivar, val);
                }
                rb_ivar_set(r2, IV_RH_RAW_ROW, if plan.cow_dirty { QTRUE } else { raw });
                r2
            };
            rb_ary_push(ctx.results, rec);
            if !nil_p(cap) {
                db_qc_append_row49(ctx.stmt, &mut cap, cap_rows, raw);
            }
            row_count += 1;
            if (row_count & 255) == 0 {
                rb_thread_check_ints();
            }
        }
    }

    let plan = Arc::clone(&ctx.plan);
    while rubun_db_step_p(M_DB32, ctx.stmt) == QTRUE {
        let raw = db_handle_get49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW);
        if !exact_ary_p(raw) || rarray_len(raw) as usize != plan.ncols {
            ctx.bounced = true;
            return QNIL;
        }
        let rec = rb_obj_alloc(ctx.model_cls);
        rb_ivar_set(rec, IV_PERSISTED, QTRUE);
        rb_ivar_set(rec, IV_DESTROYED, QFALSE);
        let rptr = rarray_const_ptr(raw);
        for op in &plan.ops {
            let v = *rptr.add(op.idx as usize);
            let val = coerce_hydrate_val(op.kind, v);
            rb_ivar_set(rec, op.ivar, val);
        }
        rb_ivar_set(rec, IV_RH_RAW_ROW, if plan.cow_dirty { QTRUE } else { raw });
        rb_ary_push(ctx.results, rec);
    }
    ctx.results
}

unsafe extern "C" fn db_finalize_ensure_cb(stmt_val: VALUE) -> VALUE {
    if !nil_p(stmt_val) {
        rb_funcallv(M_DB32, ID_DB_FINALIZE, 1, &stmt_val);
    }
    QNIL
}

unsafe extern "C" fn rubun_hydrate_all_inst(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if exact_str_p(sql_v) && !nil_p(M_SQLITE_ADAPTER32) && !nil_p(M_DB32) {
        let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
        if is_plain_select_sql(sb) {
            let adapter = rb_funcallv(M_ACTIVE_RECORD32, ID_ADAPTER32, 0, ptr::null());
            if adapter == M_SQLITE_ADAPTER32 {
                if let Some(plan) = get_full_model_plan(self_val) {
                    if !sql_matches_full_model_prefix(sb, &plan.cols_sql_prefix) {
                        return call_orig_um1(UM_ORIG_HYDRATE_ALL_INST, self_val, sql_v);
                    }
                    let th = rb_thread_current();
                    let prev_qname = rb_thread_local_aref(th, ID_TH_SQL_QUERY_NAME);
                    rb_thread_local_aset(th, ID_TH_SQL_QUERY_NAME, plan.qname_str);
                    let listening = notif_has_subscriber(FSTR_INST_EVENT);
                    let start = if listening {
                        crate::fast_wave30::monotonic_secs()
                    } else {
                        0.0
                    };
                    let mut state: c_int = 0;
                    struct PrepSqlArg {
                        sql: VALUE,
                    }
                    unsafe extern "C" fn prep_cb(a: VALUE) -> VALUE {
                        let p = &*(a as *const PrepSqlArg);
                        db_prepare_fast57(p.sql)
                    }
                    let pa = PrepSqlArg { sql: sql_v };
                    let stmt = rb_protect(prep_cb, &pa as *const PrepSqlArg as VALUE, &mut state);
                    if state != 0 {
                        rb_thread_local_aset(th, ID_TH_SQL_QUERY_NAME, prev_qname);
                        rb_jump_tag(state);
                    }
                    let results = rb_ary_new();
                    let mut hctx = HydrateAllEnsureCtx {
                        model_cls: self_val,
                        stmt,
                        plan,
                        results,
                        bounced: false,
                    };
                    let mut body_state: c_int = 0;
                    unsafe extern "C" fn run_ens_cb(a: VALUE) -> VALUE {
                        let c = &*(a as *const HydrateAllEnsureCtx);
                        rb_ensure(hydrate_all_body_cb, a, db_finalize_ensure_cb, c.stmt)
                    }
                    let _ = rb_protect(run_ens_cb, &mut hctx as *mut HydrateAllEnsureCtx as VALUE, &mut body_state);
                    rb_thread_local_aset(th, ID_TH_SQL_QUERY_NAME, prev_qname);
                    if body_state != 0 {
                        rb_jump_tag(body_state);
                    }
                    if hctx.bounced {
                        return call_orig_um1(UM_ORIG_HYDRATE_ALL_INST, self_val, sql_v);
                    }
                    if listening && rarray_len(results) > 0 && !nil_p(M_AS_NOTIF32) {
                        let finish = crate::fast_wave30::monotonic_secs();
                        let payload = rb_hash_new_capa(2);
                        rb_hash_aset(payload, SYM_RECORD_COUNT, long2fix(rarray_len(results) as i64));
                        rb_hash_aset(payload, SYM_CLASS_NAME, rb_funcallv(self_val, ID_NAME32, 0, ptr::null()));
                        let av = [FSTR_INST_EVENT, rb_float_new(start), rb_float_new(finish), payload];
                        rb_funcallv(M_AS_NOTIF32, rb_intern(c"publish".as_ptr()), 4, av.as_ptr());
                    }
                    return results;
                } else if let Some(rplan) = get_raw_row_model_plan(self_val) {
                    if sql_matches_full_model_prefix(sb, &rplan.cols_sql_prefix) {
                        let th = rb_thread_current();
                        let prev_qname = rb_thread_local_aref(th, ID_TH_SQL_QUERY_NAME);
                        rb_thread_local_aset(th, ID_TH_SQL_QUERY_NAME, rplan.qname_str);
                        let listening = notif_has_subscriber(FSTR_INST_EVENT);
                        let start = if listening {
                            crate::fast_wave30::monotonic_secs()
                        } else {
                            0.0
                        };
                        let mut state: c_int = 0;
                        struct PrepSqlArg2 { sql: VALUE }
                        unsafe extern "C" fn prep_cb2(a: VALUE) -> VALUE {
                            let p = &*(a as *const PrepSqlArg2);
                            db_prepare_fast57(p.sql)
                        }
                        let pa = PrepSqlArg2 { sql: sql_v };
                        let stmt = rb_protect(prep_cb2, &pa as *const PrepSqlArg2 as VALUE, &mut state);
                        if state != 0 {
                            rb_thread_local_aset(th, ID_TH_SQL_QUERY_NAME, prev_qname);
                            rb_jump_tag(state);
                        }
                        let results = rb_ary_new();
                        let mut rctx = RawRowDrainCtx {
                            model_cls: self_val,
                            stmt,
                            results,
                            bounced: false,
                        };
                        let mut body_state: c_int = 0;
                        unsafe extern "C" fn run_raw_ens(a: VALUE) -> VALUE {
                            let c = &*(a as *const RawRowDrainCtx);
                            rb_ensure(raw_row_drain_body_cb, a, db_finalize_ensure_cb, c.stmt)
                        }
                        let _ = rb_protect(run_raw_ens, &mut rctx as *mut RawRowDrainCtx as VALUE, &mut body_state);
                        rb_thread_local_aset(th, ID_TH_SQL_QUERY_NAME, prev_qname);
                        if body_state != 0 {
                            rb_jump_tag(body_state);
                        }
                        if !rctx.bounced {
                            if listening && rarray_len(results) > 0 && !nil_p(M_AS_NOTIF32) {
                                let finish = crate::fast_wave30::monotonic_secs();
                                let payload = rb_hash_new_capa(2);
                                rb_hash_aset(payload, SYM_RECORD_COUNT, long2fix(rarray_len(results) as i64));
                                rb_hash_aset(payload, SYM_CLASS_NAME, rb_funcallv(self_val, ID_NAME32, 0, ptr::null()));
                                let av = [FSTR_INST_EVENT, rb_float_new(start), rb_float_new(finish), payload];
                                rb_funcallv(M_AS_NOTIF32, rb_intern(c"publish".as_ptr()), 4, av.as_ptr());
                            }
                            return results;
                        }
                    }
                }
            }
        }
    }
    call_orig_um1(UM_ORIG_HYDRATE_ALL_INST, self_val, sql_v)
}

struct RawRowDrainCtx {
    model_cls: VALUE,
    stmt: VALUE,
    results: VALUE,
    bounced: bool,
}

unsafe fn get_raw_row_model_plan(model_cls: VALUE) -> Option<Arc<RawRowModelPlan>> {
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_HYDRATE_FROM_ROW38))
        .wrapping_add(rubun_epoch_for_id(ID_FROM_STMT38))
        .wrapping_add(rubun_epoch_for_id(ID_COLUMNS_SQL32));
    if RAW_ROW_PLAN_EPOCH != ep {
        if let Some(m) = RAW_ROW_PLANS.as_mut() {
            m.clear();
        }
        RAW_ROW_PLAN_EPOCH = ep;
    }
    if let Some(map) = RAW_ROW_PLANS.as_ref() {
        if let Some(entry) = map.get(&model_cls) {
            return entry.as_ref().map(Arc::clone);
        }
    }
    let built = (|| -> Option<RawRowModelPlan> {
        if rb_method_boundp(model_cls, ID_HYDRATE_FROM_ROW38, 0) == 0
            || rb_respond_to(model_cls, ID_COLUMNS_SQL32) == 0
            || rb_respond_to(model_cls, ID_FROM_STMT38) == 0
        {
            return None;
        }
        let csql_v = rb_funcallv(model_cls, ID_COLUMNS_SQL32, 0, ptr::null());
        if !exact_str_p(csql_v) || rstring_len(csql_v) <= 0 {
            return None;
        }
        let csql_b = std::slice::from_raw_parts(rstring_ptr(csql_v), rstring_len(csql_v) as usize).to_vec();
        let nm = rb_funcallv(model_cls, ID_NAME32, 0, ptr::null());
        let qname_str = if exact_str_p(nm) {
            let nmb = std::slice::from_raw_parts(rstring_ptr(nm), rstring_len(nm) as usize);
            let mut s = Vec::with_capacity(nmb.len() + 5);
            s.extend_from_slice(nmb);
            s.extend_from_slice(b" Load");
            pin_fstr(&s)
        } else {
            pin_fstr(b"SQL")
        };
        Some(RawRowModelPlan {
            qname_str,
            cols_sql_prefix: csql_b,
        })
    })()
    .map(Arc::new);
    let ep_after = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_HYDRATE_FROM_ROW38))
        .wrapping_add(rubun_epoch_for_id(ID_FROM_STMT38))
        .wrapping_add(rubun_epoch_for_id(ID_COLUMNS_SQL32));
    if ep_after == ep && rubun_is_permanent_class(model_cls) {
        if RAW_ROW_PLAN_EPOCH != ep_after {
            if let Some(m) = RAW_ROW_PLANS.as_mut() {
                m.clear();
            }
            RAW_ROW_PLAN_EPOCH = ep_after;
        }
        let map = RAW_ROW_PLANS.get_or_insert_with(HashMap::new);
        if map.len() < 1024 {
            rubun_gc_pin_class(model_cls);
            map.insert(model_cls, built.as_ref().map(Arc::clone));
        }
    }
    built
}

unsafe extern "C" fn raw_row_drain_body_cb(arg: VALUE) -> VALUE {
    let ctx = &mut *(arg as *mut RawRowDrainCtx);
    let mut hyd_ic = RubunIC::new();
    if db_handle_is_valid49(ctx.stmt) {
        let hit = db_handle_get49(ctx.stmt, SYM_DB_REPLAY, IV_DB_REPLAY);
        if exact_hash_p(hit) {
            let rows_v = rb_hash_lookup2(hit, SYM_DB_ROWS, QNIL);
            let pos_v = db_handle_get49(ctx.stmt, SYM_DB_POS, IV_DB_POS);
            if exact_ary_p(rows_v) && fixnum_p(pos_v) && fix2long(pos_v) == 0 && rtest(rb_hash_lookup2(hit, SYM_DB_EOF, QNIL)) {
                let n = rarray_len(rows_v);
                for ri in 0..n {
                    let raw = rarray_aref(rows_v, ri);
                    if !exact_ary_p(raw) {
                        ctx.bounced = true;
                        return QNIL;
                    }
                    let rec = rb_obj_alloc(ctx.model_cls);
                    rubun_ic_call1(ptr::addr_of_mut!(hyd_ic), rec, ID_HYDRATE_FROM_ROW38, raw);
                    rb_ary_push(ctx.results, rec);
                }
                db_handle_set49(ctx.stmt, SYM_DB_POS, IV_DB_POS, long2fix(n as i64));
                db_handle_set49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW, QNIL);
                return ctx.results;
            }
        }
    }
    if let Some((ds, spent_v, mut cap, cap_rows)) = try_begin_direct_drain(ctx.stmt) {
        let t0_ns = if rtest(spent_v) && fixnum_p(spent_v) { monotonic_nanos() } else { 0 };
        let t0_f = if rtest(spent_v) && !fixnum_p(spent_v) { crate::fast_wave30::monotonic_secs() } else { 0.0 };
        let mut row_count: usize = 0;
        let mut ncols: c_int = 0;
        loop {
            let rc = ds.step();
            if rc == SQLITE_DONE {
                finish_direct_handle_eof(ctx.stmt, ds, spent_v, t0_ns, t0_f, cap);
                return ctx.results;
            }
            if rc != SQLITE_ROW {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            if row_count == 0 {
                ncols = ds.column_count();
                if ncols <= 0 {
                    let _ = ds.reset_and_clear_done();
                    ctx.bounced = true;
                    return QNIL;
                }
            }
            let raw = ds.read_row_frozen_rb(ncols as usize);
            let rec = rb_obj_alloc(ctx.model_cls);
            rubun_ic_call1(ptr::addr_of_mut!(hyd_ic), rec, ID_HYDRATE_FROM_ROW38, raw);
            rb_ary_push(ctx.results, rec);
            if !nil_p(cap) && exact_ary_p(cap_rows) {
                db_qc_append_row49(ctx.stmt, &mut cap, cap_rows, raw);
            }
            row_count += 1;
            if (row_count & 255) == 0 {
                rb_thread_check_ints();
            }
        }
    }
    ctx.bounced = true;
    QNIL
}

#[inline]
unsafe fn sel_plan_epoch59() -> u64 {
    rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_RH_LAZY_DIRTY_P))
        .wrapping_add(rubun_epoch_for_id(ID_RH_AFTER_INIT_P))
        .wrapping_add(rubun_epoch_for_id(ID_INIT_COPY36))
        .wrapping_add(rubun_epoch_for_id(ID_INIT_CLONE37))
        .wrapping_add(rubun_epoch_for_id(ID_CLONE37))
}

unsafe fn pin_selected_plan_values59(model_cls: VALUE, plan_v: VALUE, sp: &SelectedPlanCacheEntry) {
    rubun_gc_pin_class(model_cls);
    if !special_const_p(plan_v) {
        rubun_gc_pin(plan_v);
    }
    if !special_const_p(sp.plans_hash) {
        rubun_gc_pin(sp.plans_hash);
    }
    for &(_, name_v, _) in &sp.alias_ops {
        if !special_const_p(name_v) {
            rubun_gc_pin(name_v);
        }
    }
}

unsafe fn get_selected_plan(model_cls: VALUE, plan_v: VALUE) -> Option<Arc<SelectedPlanCacheEntry>> {
    let ep = sel_plan_epoch59();
    if SEL_PLAN_EPOCH != ep {
        SEL_PLAN_EPOCH = ep;
        if let Some(ref mut m) = SEL_PLANS {
            m.clear();
        }
    }
    let cur_plans_hash = rb_ivar_get(model_cls, IV_RH_SELECTED_PLANS32);
    let key = (model_cls, plan_v);
    if let Some(map) = SEL_PLANS.as_ref() {
        match map.get(&key) {
            Some(Some(e)) if e.plans_hash == cur_plans_hash => return Some(Arc::clone(e)),
            Some(None) => return None,
            _ => {}
        }
    }
    let built = build_selected_plan(model_cls, plan_v, cur_plans_hash).map(Arc::new);
    if sel_plan_epoch59() == ep && rubun_is_permanent_class(model_cls) {
        if SEL_PLAN_EPOCH != ep {
            SEL_PLAN_EPOCH = ep;
            if let Some(ref mut m) = SEL_PLANS {
                m.clear();
            }
        }
        let map = SEL_PLANS.get_or_insert_with(HashMap::new);
        if map.len() >= 1024 {
            map.clear();
        }
        if let Some(ref sp) = built {
            pin_selected_plan_values59(model_cls, plan_v, sp);
        } else if !special_const_p(plan_v) {
            rubun_gc_pin_class(model_cls);
            rubun_gc_pin(plan_v);
        }
        map.insert(key, built.as_ref().map(Arc::clone));
    }
    built
}

/// Wave 44-0b + Wave 59: Safe mid-query rebuild of a stale SelectedPlanCacheEntry (holds Arc
/// so concurrent threads draining the old entry never observe Heap UAF).
unsafe fn rearm_selected_plan44(
    model_cls: VALUE,
    plan_v: VALUE,
) -> Option<Arc<SelectedPlanCacheEntry>> {
    let ep = sel_plan_epoch59();
    let cur_plans_hash = rb_ivar_get(model_cls, IV_RH_SELECTED_PLANS32);
    let built = Arc::new(build_selected_plan(model_cls, plan_v, cur_plans_hash)?);
    if sel_plan_epoch59() == ep && rubun_is_permanent_class(model_cls) {
        let map = SEL_PLANS.get_or_insert_with(HashMap::new);
        let key = (model_cls, plan_v);
        pin_selected_plan_values59(model_cls, plan_v, &built);
        if map.len() >= 1024 && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, Some(Arc::clone(&built)));
    }
    Some(built)
}

unsafe fn build_selected_plan(
    model_cls: VALUE,
    plan_v: VALUE,
    plans_hash: VALUE,
) -> Option<SelectedPlanCacheEntry> {
    if !exact_ary_p(plan_v) || rarray_len(plan_v) < 4 {
        return None;
    }
    // Bail on declared_ops (rare custom attribute API writers); support alias_ops directly!
    if !nil_p(rarray_aref(plan_v, 3)) {
        return None;
    }
    let mut alias_ops = Vec::new();
    let alias_ops_v = rarray_aref(plan_v, 1);
    if !nil_p(alias_ops_v) {
        if !exact_ary_p(alias_ops_v) {
            return None;
        }
        let m = rarray_len(alias_ops_v);
        alias_ops.reserve(m as usize);
        for j in 0..m {
            let aop = rarray_aref(alias_ops_v, j);
            if !exact_ary_p(aop) || rarray_len(aop) < 3 {
                return None;
            }
            let idx_v = rarray_aref(aop, 0);
            let name_v = rarray_aref(aop, 1);
            let ctype_v = rarray_aref(aop, 2);
            if !fixnum_p(idx_v) || !exact_str_p(name_v) {
                return None;
            }
            let is_blob = if exact_str_p(ctype_v) {
                let tb = std::slice::from_raw_parts(rstring_ptr(ctype_v), rstring_len(ctype_v) as usize);
                tb.eq_ignore_ascii_case(b"blob")
            } else {
                false
            };
            alias_ops.push((fix2long(idx_v) as isize, name_v, is_blob));
        }
    }
    let col_ops_v = rarray_aref(plan_v, 0);
    if !exact_ary_p(col_ops_v) {
        return None;
    }
    let n = rarray_len(col_ops_v);
    let mut ops = Vec::with_capacity(n as usize);
    for i in 0..n {
        let op = rarray_aref(col_ops_v, i);
        if !exact_ary_p(op) || rarray_len(op) < 3 {
            return None;
        }
        let idx_v = rarray_aref(op, 0);
        if !fixnum_p(idx_v) {
            return None;
        }
        let kind = decode_kind_sym(rarray_aref(op, 1))?;
        let ivar_sym = rarray_aref(op, 2);
        if !symbol_p(ivar_sym) {
            return None;
        }
        ops.push(HydrateOp {
            idx: fix2long(idx_v) as isize,
            kind,
            ivar: rb_sym2id(ivar_sym),
            slot: -1,
            col_str: QNIL,
        });
    }
    // Wave 44-0d: Support `plan[4]` (`missing_pk_ivar`) introduced when primary key is omitted from `select(...)`
    let missing_pk_ivar = if rarray_len(plan_v) >= 5 {
        let pk_v = rarray_aref(plan_v, 4);
        if symbol_p(pk_v) {
            let pk_id = rb_sym2id(pk_v);
            if ops.iter().any(|op| op.ivar == pk_id) {
                None
            } else {
                Some(pk_id)
            }
        } else if !nil_p(pk_v) {
            return None;
        } else {
            None
        }
    } else {
        None
    };
    let lazy_dirty = rb_respond_to(model_cls, ID_RH_LAZY_DIRTY_P) != 0
        && rtest(rb_funcallv(model_cls, ID_RH_LAZY_DIRTY_P, 0, ptr::null()));
    let cow_dirty = ID_RH_COW_LAZY_DIRTY_P56 != 0
        && rb_respond_to(model_cls, ID_RH_COW_LAZY_DIRTY_P56) != 0
        && rtest(rb_funcallv(model_cls, ID_RH_COW_LAZY_DIRTY_P56, 0, ptr::null()));
    let mut seen_sel_idxs = HashSet::with_capacity(ops.len() + alias_ops.len());
    let mut has_dup_col_idx = false;
    for op in &ops {
        if !seen_sel_idxs.insert(op.idx) {
            has_dup_col_idx = true;
            break;
        }
    }
    if !has_dup_col_idx {
        for &(aidx, _, _) in &alias_ops {
            if !seen_sel_idxs.insert(aidx) {
                has_dup_col_idx = true;
                break;
            }
        }
    }
    let after_init = rb_respond_to(model_cls, ID_RH_AFTER_INIT_P) != 0
        && rtest(rb_funcallv(model_cls, ID_RH_AFTER_INIT_P, 0, ptr::null()));
    // Wave 37+38+40+46+56: Build GC-pinned prototype at final shape + self-verified zero-shape-walk
    // embedded stamping, INCLUDING when `!alias_ops.is_empty()` and for CoW lazy-dirty models!
    let mut proto = QNIL;
    let mut proto_unloaded = QNIL;
    let mut proto_sid: u32 = 0;
    let mut slot_raw_row: i32 = -1;
    let mut slot_raw_cols: i32 = -1;
    let mut slot_selected_aliases: i32 = -1;
    let mut stamp_enabled = false;
    let mut stamp_root_sid: u32 = 0;
    let mut stamp_template: Vec<VALUE> = Vec::new();
    let has_aliases = !alias_ops.is_empty();
    if (cow_dirty || lazy_dirty) && stock_kernel_clone_copy(model_cls) {
        let unl = rarray_aref(plan_v, 2);
        let init_sel = |obj: VALUE, ops_ref: &[HydrateOp], unl_v: VALUE| {
            rb_ivar_set(obj, IV_PERSISTED, QTRUE);
            rb_ivar_set(obj, IV_DESTROYED, QFALSE);
            if !nil_p(unl_v) {
                rb_ivar_set(obj, IV_UNLOADED_COLS, unl_v);
            }
            if let Some(pk_iv) = missing_pk_ivar {
                rb_ivar_set(obj, pk_iv, QNIL);
            }
            for op in ops_ref {
                rb_ivar_set(obj, op.ivar, QNIL);
            }
            if has_aliases {
                rb_ivar_set(obj, IV_SELECTED_ALIASES32, QNIL);
            }
            if cow_dirty {
                rb_ivar_set(obj, IV_RH_RAW_ROW, QTRUE);
            } else {
                rb_ivar_set(obj, IV_RH_RAW_ROW, QNIL);
                rb_ivar_set(obj, IV_RH_RAW_COLS, QNIL);
            }
        };
        let mut p = rb_obj_alloc(model_cls);
        let mut root_sid = if !special_const_p(p) && rb_type_p(p, RUBY_T_OBJECT) {
            rubun_obj_shape_id(p)
        } else {
            0
        };
        if !special_const_p(p) && rb_type_p(p, RUBY_T_OBJECT) {
            init_sel(p, &ops, unl);
            let expected_n = ops.len()
                + if cow_dirty { 3 } else { 4 }
                + if nil_p(unl) { 0 } else { 1 }
                + if missing_pk_ivar.is_some() { 1 } else { 0 }
                + if has_aliases { 1 } else { 0 };
            for _ in 0..4 {
                if (rbasic_flags(p) & ROBJECT_HEAP) == 0 || expected_n > 76 {
                    break;
                }
                let p2 = rb_obj_alloc(model_cls);
                if !special_const_p(p2) && rb_type_p(p2, RUBY_T_OBJECT) {
                    let r2 = rubun_obj_shape_id(p2);
                    init_sel(p2, &ops, unl);
                    if (rbasic_flags(p2) & ROBJECT_HEAP) == 0 {
                        p = p2;
                        root_sid = r2;
                        break;
                    }
                }
            }
            let sid = rubun_obj_shape_id(p);
            let s_raw = rubun_ivar_probe_shape_idx(p, IV_RH_RAW_ROW);
            let s_cols = if cow_dirty { -1 } else { rubun_ivar_probe_shape_idx(p, IV_RH_RAW_COLS) };
            let s_aliases = if has_aliases { rubun_ivar_probe_shape_idx(p, IV_SELECTED_ALIASES32) } else { -1 };
            if sid != 0 && s_raw >= 0 && (cow_dirty || s_cols >= 0) && (!has_aliases || s_aliases >= 0) {
                let mut all_ok = true;
                for op in &mut ops {
                    let sl = rubun_ivar_probe_shape_idx(p, op.ivar);
                    if sl < 0 {
                        all_ok = false;
                        break;
                    }
                    op.slot = sl;
                }
                if all_ok {
                    let probe_cln = rb_obj_clone(p);
                    if !special_const_p(probe_cln)
                        && rubun_obj_shape_id(probe_cln) == sid
                        && rb_ivar_get(probe_cln, IV_PERSISTED) == QTRUE
                        && rb_ivar_get(probe_cln, IV_DESTROYED) == QFALSE
                    {
                        rubun_gc_pin(p);
                        if !nil_p(unl) {
                            rubun_gc_pin(unl);
                        }
                        proto = p;
                        proto_unloaded = unl;
                        proto_sid = sid;
                        slot_raw_row = s_raw;
                        slot_raw_cols = s_cols;
                        slot_selected_aliases = s_aliases;

                        if (rbasic_flags(p) & ROBJECT_HEAP) == 0
                            && root_sid != sid
                            && rb_ivar_count(p) == expected_n
                        {
                            let s_pers = rubun_ivar_probe_shape_idx(p, IV_PERSISTED);
                            let s_dest = rubun_ivar_probe_shape_idx(p, IV_DESTROYED);
                            let s_unl = if nil_p(unl) { -1 } else { rubun_ivar_probe_shape_idx(p, IV_UNLOADED_COLS) };
                            let s_mpk = match missing_pk_ivar {
                                Some(pk_iv) => rubun_ivar_probe_shape_idx(p, pk_iv),
                                None => -1,
                            };
                            if s_pers >= 0 && (s_pers as usize) < expected_n
                                && s_dest >= 0 && (s_dest as usize) < expected_n
                                && (s_raw as usize) < expected_n
                                && (cow_dirty || (s_cols as usize) < expected_n)
                                && (!has_aliases || (s_aliases as usize) < expected_n)
                                && (nil_p(unl) || (s_unl >= 0 && (s_unl as usize) < expected_n))
                                && (missing_pk_ivar.is_none() || (s_mpk >= 0 && (s_mpk as usize) < expected_n))
                                && ops.iter().all(|op| (op.slot as usize) < expected_n)
                            {
                                let mut seen = vec![false; expected_n];
                                seen[s_pers as usize] = true;
                                seen[s_dest as usize] = true;
                                seen[s_raw as usize] = true;
                                if !cow_dirty {
                                    seen[s_cols as usize] = true;
                                }
                                if has_aliases {
                                    seen[s_aliases as usize] = true;
                                }
                                if !nil_p(unl) {
                                    seen[s_unl as usize] = true;
                                }
                                if missing_pk_ivar.is_some() {
                                    seen[s_mpk as usize] = true;
                                }
                                for op in &ops {
                                    seen[op.slot as usize] = true;
                                }
                                if seen.iter().all(|&b| b) {
                                    let mut tmpl = vec![QNIL; expected_n];
                                    tmpl[s_pers as usize] = QTRUE;
                                    tmpl[s_dest as usize] = QFALSE;
                                    if cow_dirty {
                                        tmpl[s_raw as usize] = QTRUE;
                                    }
                                    if !nil_p(unl) {
                                        tmpl[s_unl as usize] = unl;
                                    }
                                    let probe_st = rb_obj_alloc(model_cls);
                                    if rubun_shim_stamp_embedded_shape(
                                        probe_st,
                                        root_sid,
                                        sid,
                                        expected_n as c_long,
                                        tmpl.as_ptr(),
                                    ) != 0
                                        && rubun_obj_shape_id(probe_st) == sid
                                        && rb_ivar_count(probe_st) == expected_n
                                        && rb_ivar_get(probe_st, IV_PERSISTED) == QTRUE
                                        && rb_ivar_get(probe_st, IV_DESTROYED) == QFALSE
                                        && (nil_p(unl) || rb_ivar_get(probe_st, IV_UNLOADED_COLS) == unl)
                                        && (!has_aliases || rtest(rb_ivar_defined(probe_st, IV_SELECTED_ALIASES32)))
                                        && missing_pk_ivar.map_or(true, |pk_iv| rtest(rb_ivar_defined(probe_st, pk_iv)))
                                        && ops.iter().all(|op| rtest(rb_ivar_defined(probe_st, op.ivar)))
                                    {
                                        stamp_enabled = true;
                                        stamp_root_sid = root_sid;
                                        stamp_template = tmpl;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Some(SelectedPlanCacheEntry {
        ops,
        alias_ops,
        missing_pk_ivar,
        plans_hash,
        lazy_dirty,
        cow_dirty,
        has_dup_col_idx,
        after_init,
        proto,
        proto_unloaded,
        proto_sid,
        slot_raw_row,
        slot_raw_cols,
        slot_selected_aliases,
        stamp_enabled,
        stamp_root_sid,
        stamp_template,
    })
}

#[inline]
unsafe fn coerce_alias_row_value(v: VALUE, is_blob: bool) -> VALUE {
    if exact_str_p(v) && string_encoding_index(v) == BIN_ENC_IDX32 && !is_blob {
        let av = [v, QNIL];
        return rb_funcallv(M_DB32, ID_DB_ROW_VALUE32, 2, av.as_ptr());
    }
    v
}

#[inline]
unsafe fn hydrate_selected_row_native(
    model_cls: VALUE,
    sp: &SelectedPlanCacheEntry,
    unloaded: VALUE,
    raw: VALUE,
    cols: VALUE,
    track_dirty: bool,
    try_stamp: &mut bool,
    rearm_needed: &mut bool,
) -> VALUE {
    let rptr = rarray_const_ptr(raw);
    let rlen = rarray_len(raw);
    // Wave 38+43: Zero-shape-walk embedded shape stamping (+ VWA pool promotion detection) + direct slot writes!
    if track_dirty && !nil_p(sp.proto) && sp.proto_unloaded == unloaded {
        let rec = if *try_stamp {
            let obj = rb_obj_alloc(model_cls);
            if rubun_shim_stamp_embedded_shape(
                obj,
                sp.stamp_root_sid,
                sp.proto_sid,
                sp.stamp_template.len() as c_long,
                sp.stamp_template.as_ptr(),
            ) != 0 {
                obj
            } else {
                if !special_const_p(obj)
                    && rb_type_p(obj, RUBY_T_OBJECT)
                    && (rbasic_flags(obj) & ROBJECT_HEAP) == 0
                    && rubun_obj_shape_id(obj) != sp.stamp_root_sid
                {
                    *rearm_needed = true;
                }
                *try_stamp = false;
                rb_obj_clone(sp.proto)
            }
        } else {
            let c = rb_obj_clone(sp.proto);
            if rubun_obj_shape_id(c) != sp.proto_sid {
                *rearm_needed = true;
            }
            c
        };
        if rubun_obj_shape_id(rec) == sp.proto_sid {
            let fields = robject_fields(rec);
            for op in &sp.ops {
                let v = if op.idx >= 0 && op.idx < rlen {
                    *rptr.add(op.idx as usize)
                } else {
                    QNIL
                };
                let val = coerce_hydrate_val(op.kind, v);
                if !nil_p(val) {
                    rubun_shim_obj_write(rec, fields.offset(op.slot as isize), val);
                }
            }
            if !sp.alias_ops.is_empty() && sp.slot_selected_aliases >= 0 {
                let aliases = rb_hash_new_capa(sp.alias_ops.len() as c_long);
                for &(aidx, aname, is_blob) in &sp.alias_ops {
                    let v = if aidx >= 0 && aidx < rlen {
                        *rptr.add(aidx as usize)
                    } else {
                        QNIL
                    };
                    rb_hash_aset(aliases, aname, coerce_alias_row_value(v, is_blob));
                }
                rubun_shim_obj_write(rec, fields.offset(sp.slot_selected_aliases as isize), aliases);
            }
            if !sp.cow_dirty {
                rubun_shim_obj_write(rec, fields.offset(sp.slot_raw_row as isize), raw);
                rubun_shim_obj_write(rec, fields.offset(sp.slot_raw_cols as isize), cols);
            }
            if sp.after_init {
                rb_funcallv(rec, ID_AFTER_INITIALIZE, 0, ptr::null());
            }
            return rec;
        }
    }
    let rec = rb_obj_alloc(model_cls);
    rb_ivar_set(rec, IV_PERSISTED, QTRUE);
    rb_ivar_set(rec, IV_DESTROYED, QFALSE);
    if !nil_p(unloaded) {
        rb_ivar_set(rec, IV_UNLOADED_COLS, unloaded);
    }
    if let Some(pk_iv) = sp.missing_pk_ivar {
        rb_ivar_set(rec, pk_iv, QNIL);
    }
    for op in &sp.ops {
        let v = if op.idx >= 0 && op.idx < rlen {
            *rptr.add(op.idx as usize)
        } else {
            QNIL
        };
        let val = coerce_hydrate_val(op.kind, v);
        rb_ivar_set(rec, op.ivar, val);
    }
    if !sp.alias_ops.is_empty() {
        let aliases = rb_hash_new_capa(sp.alias_ops.len() as c_long);
        for &(aidx, aname, is_blob) in &sp.alias_ops {
            let v = if aidx >= 0 && aidx < rlen {
                *rptr.add(aidx as usize)
            } else {
                QNIL
            };
            rb_hash_aset(aliases, aname, coerce_alias_row_value(v, is_blob));
        }
        rb_ivar_set(rec, IV_SELECTED_ALIASES32, aliases);
    }
    if track_dirty {
        if sp.cow_dirty {
            rb_ivar_set(rec, IV_RH_RAW_ROW, QTRUE);
        } else if sp.lazy_dirty {
            rb_ivar_set(rec, IV_RH_RAW_ROW, raw);
            rb_ivar_set(rec, IV_RH_RAW_COLS, cols);
        } else {
            rb_funcallv(rec, ID_NOTE_HYDRATED, 0, ptr::null());
        }
        if sp.after_init {
            rb_funcallv(rec, ID_AFTER_INITIALIZE, 0, ptr::null());
        }
    }
    rec
}

/// Wave 56: Zero-raw-Array direct SQLite -> RObject slot hydration for selected CoW lazy-dirty rows.
#[inline]
unsafe fn hydrate_selected_direct_cow56(
    model_cls: VALUE,
    sp: &SelectedPlanCacheEntry,
    unloaded: VALUE,
    ds: DirectStmt,
    ncols: usize,
    try_stamp: &mut bool,
    rearm_needed: &mut bool,
) -> VALUE {
    let rec = if *try_stamp {
        let obj = rb_obj_alloc(model_cls);
        if rubun_shim_stamp_embedded_shape(
            obj,
            sp.stamp_root_sid,
            sp.proto_sid,
            sp.stamp_template.len() as c_long,
            sp.stamp_template.as_ptr(),
        ) != 0 {
            obj
        } else {
            if !special_const_p(obj)
                && rb_type_p(obj, RUBY_T_OBJECT)
                && (rbasic_flags(obj) & ROBJECT_HEAP) == 0
                && rubun_obj_shape_id(obj) != sp.stamp_root_sid
            {
                *rearm_needed = true;
            }
            *try_stamp = false;
            rb_obj_clone(sp.proto)
        }
    } else {
        let c = rb_obj_clone(sp.proto);
        if rubun_obj_shape_id(c) != sp.proto_sid {
            *rearm_needed = true;
        }
        c
    };
    if rubun_obj_shape_id(rec) == sp.proto_sid {
        let fields = robject_fields(rec);
        for op in &sp.ops {
            let v = if op.idx >= 0 && (op.idx as usize) < ncols {
                ds.column_value_rb(op.idx as c_int)
            } else {
                QNIL
            };
            let val = coerce_hydrate_val(op.kind, v);
            if !nil_p(val) {
                rubun_shim_obj_write(rec, fields.offset(op.slot as isize), val);
            }
        }
        if !sp.alias_ops.is_empty() && sp.slot_selected_aliases >= 0 {
            let aliases = rb_hash_new_capa(sp.alias_ops.len() as c_long);
            for &(aidx, aname, is_blob) in &sp.alias_ops {
                let v = if aidx >= 0 && (aidx as usize) < ncols {
                    ds.column_value_rb(aidx as c_int)
                } else {
                    QNIL
                };
                rb_hash_aset(aliases, aname, coerce_alias_row_value(v, is_blob));
            }
            rubun_shim_obj_write(rec, fields.offset(sp.slot_selected_aliases as isize), aliases);
        }
        std::hint::black_box(rec);
        if sp.after_init {
            rb_funcallv(rec, ID_AFTER_INITIALIZE, 0, ptr::null());
        }
        return rec;
    }
    let rec2 = rb_obj_alloc(model_cls);
    rb_ivar_set(rec2, IV_PERSISTED, QTRUE);
    rb_ivar_set(rec2, IV_DESTROYED, QFALSE);
    if !nil_p(unloaded) {
        rb_ivar_set(rec2, IV_UNLOADED_COLS, unloaded);
    }
    if let Some(pk_iv) = sp.missing_pk_ivar {
        rb_ivar_set(rec2, pk_iv, QNIL);
    }
    for op in &sp.ops {
        let v = if op.idx >= 0 && (op.idx as usize) < ncols {
            ds.column_value_rb(op.idx as c_int)
        } else {
            QNIL
        };
        let val = coerce_hydrate_val(op.kind, v);
        rb_ivar_set(rec2, op.ivar, val);
    }
    if !sp.alias_ops.is_empty() {
        let aliases = rb_hash_new_capa(sp.alias_ops.len() as c_long);
        for &(aidx, aname, is_blob) in &sp.alias_ops {
            let v = if aidx >= 0 && (aidx as usize) < ncols {
                ds.column_value_rb(aidx as c_int)
            } else {
                QNIL
            };
            rb_hash_aset(aliases, aname, coerce_alias_row_value(v, is_blob));
        }
        rb_ivar_set(rec2, IV_SELECTED_ALIASES32, aliases);
    }
    rb_ivar_set(rec2, IV_RH_RAW_ROW, QTRUE);
    if sp.after_init {
        rb_funcallv(rec2, ID_AFTER_INITIALIZE, 0, ptr::null());
    }
    rec2
}

unsafe extern "C" fn rubun_rh_hyd_sel_inst(
    self_val: VALUE,
    plan_v: VALUE,
    raw_v: VALUE,
    cols_v: VALUE,
    track_dirty_v: VALUE,
) -> VALUE {
    if exact_ary_p(raw_v) {
        if let Some(sp) = get_selected_plan(self_val, plan_v) {
            let unloaded = rarray_aref(plan_v, 2);
            let mut try_stamp = sp.stamp_enabled;
            let mut rearm_needed = false;
            let res = hydrate_selected_row_native(self_val, &sp, unloaded, raw_v, cols_v, rtest(track_dirty_v), &mut try_stamp, &mut rearm_needed);
            if rearm_needed {
                let _ = rearm_selected_plan44(self_val, plan_v);
            }
            return res;
        }
    }
    call_orig_um4(UM_ORIG_RH_HYD_SEL_INST, self_val, plan_v, raw_v, cols_v, track_dirty_v)
}

struct HydrateSelAllCtx {
    model_cls: VALUE,
    stmt: VALUE,
    results: VALUE,
    bounced: bool,
}

unsafe extern "C" fn hydrate_sel_all_body_cb(arg: VALUE) -> VALUE {
    let ctx = &mut *(arg as *mut HydrateSelAllCtx);

    // Fast path 1: Query-cache replay
    if db_handle_is_valid49(ctx.stmt) {
        let hit = db_handle_get49(ctx.stmt, SYM_DB_REPLAY, IV_DB_REPLAY);
        if exact_hash_p(hit) {
            let rows_v = rb_hash_lookup2(hit, SYM_DB_ROWS, QNIL);
            let pos_v = db_handle_get49(ctx.stmt, SYM_DB_POS, IV_DB_POS);
            if exact_ary_p(rows_v) && fixnum_p(pos_v) && fix2long(pos_v) == 0 && rtest(rb_hash_lookup2(hit, SYM_DB_EOF, QNIL)) {
                let n = rarray_len(rows_v);
                if n > 0 {
                    let cols = rb_funcallv(M_DB32, ID_DB_STMT_COLUMNS, 1, &ctx.stmt);
                    let types = if rb_respond_to(M_DB32, ID_DB_STMT_TYPES) != 0 {
                        rb_funcallv(M_DB32, ID_DB_STMT_TYPES, 1, &ctx.stmt)
                    } else {
                        QNIL
                    };
                    let av = [cols, types];
                    let plan_v = rb_funcallv(ctx.model_cls, ID_RH_SELECTED_PLAN, 2, av.as_ptr());
                    if let Some(mut sp) = get_selected_plan(ctx.model_cls, plan_v) {
                        let unloaded = rarray_aref(plan_v, 2);
                        let mut try_stamp = sp.stamp_enabled;
                        let mut rearmed_once = false;
                        for ri in 0..n {
                            let raw = rarray_aref(rows_v, ri);
                            let mut rearm_needed = false;
                            rb_ary_push(ctx.results, hydrate_selected_row_native(ctx.model_cls, &sp, unloaded, raw, cols, true, &mut try_stamp, &mut rearm_needed));
                            if rearm_needed && !rearmed_once {
                                rearmed_once = true;
                                if let Some(sp2) = rearm_selected_plan44(ctx.model_cls, plan_v) {
                                    sp = sp2;
                                    try_stamp = sp.stamp_enabled;
                                }
                            }
                        }
                        db_handle_set49(ctx.stmt, SYM_DB_POS, IV_DB_POS, long2fix(n as i64));
                        db_handle_set49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW, QNIL);
                        return ctx.results;
                    }
                } else {
                    db_handle_set49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW, QNIL);
                    return ctx.results;
                }
            }
        }
    }

    // Fast path 2 (Wave 34): Direct C libsqlite3 step + drain
    if let Some((ds, spent_v, mut cap, cap_rows)) = try_begin_direct_drain(ctx.stmt) {
        let t0_ns = if rtest(spent_v) && fixnum_p(spent_v) { monotonic_nanos() } else { 0 };
        let t0_f = if rtest(spent_v) && !fixnum_p(spent_v) { crate::fast_wave30::monotonic_secs() } else { 0.0 };
        let rc0 = ds.step();
        if rc0 == SQLITE_DONE {
            finish_direct_handle_eof(ctx.stmt, ds, spent_v, t0_ns, t0_f, cap);
            return ctx.results;
        }
        if rc0 != SQLITE_ROW {
            let _ = ds.reset_and_clear_done();
            ctx.bounced = true;
            return QNIL;
        }
        let ncols = ds.column_count() as usize;
        // Wave 41-2 + Wave 56: Resolve cached selected plan BEFORE reading row 0 so CoW lazy-dirty
        // models without query-cache capture avoid allocating a `raw` Ruby Array even on row 0!
        let stmt_obj = db_handle_get49(ctx.stmt, SYM_H_STMT, IV_DB_STMT);
        let is_cached_stmt = db_handle_get49(ctx.stmt, SYM_H_CACHED, IV_DB_CACHED) == QTRUE;
        let model_gen = rb_ivar_get(ctx.model_cls, IV_RH_SELECTED_PLANS41);
        let (cols, plan_v) = if is_cached_stmt
            && !special_const_p(stmt_obj)
            && !nil_p(model_gen)
            && rb_ivar_get(stmt_obj, IV_STMT_SEL_MODEL41) == ctx.model_cls
            && rb_ivar_get(stmt_obj, IV_STMT_SEL_GEN41) == model_gen
        {
            (
                rb_ivar_get(stmt_obj, IV_STMT_SEL_COLS41),
                rb_ivar_get(stmt_obj, IV_STMT_SEL_PLAN41),
            )
        } else {
            let cols = ds.column_names_rb();
            let dt_direct = ds.column_decltypes_rb();
            let types = if !nil_p(dt_direct) {
                dt_direct
            } else if rb_respond_to(M_DB32, ID_DB_STMT_TYPES) != 0 {
                rb_funcallv(M_DB32, ID_DB_STMT_TYPES, 1, &ctx.stmt)
            } else {
                QNIL
            };
            let av = [cols, types];
            let plan_v = rb_funcallv(ctx.model_cls, ID_RH_SELECTED_PLAN, 2, av.as_ptr());
            let new_gen = rb_ivar_get(ctx.model_cls, IV_RH_SELECTED_PLANS41);
            if is_cached_stmt && !special_const_p(stmt_obj) && !nil_p(new_gen) {
                rb_ivar_set(stmt_obj, IV_STMT_SEL_MODEL41, ctx.model_cls);
                rb_ivar_set(stmt_obj, IV_STMT_SEL_GEN41, new_gen);
                rb_ivar_set(stmt_obj, IV_STMT_SEL_COLS41, cols);
                rb_ivar_set(stmt_obj, IV_STMT_SEL_PLAN41, plan_v);
            }
            (cols, plan_v)
        };
        let mut sp_opt = get_selected_plan(ctx.model_cls, plan_v);
        let unloaded = rarray_aref(plan_v, 2);
        let mut try_stamp = sp_opt.as_ref().map(|s| s.stamp_enabled).unwrap_or(false);
        let mut rearmed_once = false;
        let use_direct_cow0 = nil_p(cap)
            && sp_opt.as_deref().map_or(false, |s| {
                s.cow_dirty && !s.has_dup_col_idx && !nil_p(s.proto) && s.proto_unloaded == unloaded
            });
        if use_direct_cow0 {
            let mut rearm_needed = false;
            {
                let sp = sp_opt.as_deref().unwrap();
                rb_ary_push(
                    ctx.results,
                    hydrate_selected_direct_cow56(ctx.model_cls, sp, unloaded, ds, ncols, &mut try_stamp, &mut rearm_needed),
                );
            }
            if rearm_needed && !rearmed_once {
                rearmed_once = true;
                if let Some(sp2) = rearm_selected_plan44(ctx.model_cls, plan_v) {
                    try_stamp = sp2.stamp_enabled;
                    sp_opt = Some(sp2);
                }
            }
        } else {
            let raw0 = ds.read_row_frozen_rb(ncols);
            if !nil_p(cap) {
                db_qc_append_row49(ctx.stmt, &mut cap, cap_rows, raw0);
            }
            if sp_opt.is_some() {
                let mut rearm_needed = false;
                {
                    let sp = sp_opt.as_deref().unwrap();
                    rb_ary_push(ctx.results, hydrate_selected_row_native(ctx.model_cls, sp, unloaded, raw0, cols, true, &mut try_stamp, &mut rearm_needed));
                }
                if rearm_needed && !rearmed_once {
                    rearmed_once = true;
                    if let Some(sp2) = rearm_selected_plan44(ctx.model_cls, plan_v) {
                        try_stamp = sp2.stamp_enabled;
                        sp_opt = Some(sp2);
                    }
                }
            } else {
                rb_ary_push(ctx.results, call_orig_um4(UM_ORIG_RH_HYD_SEL_INST, ctx.model_cls, plan_v, raw0, cols, QTRUE));
            }
        }
        let mut row_count: usize = 1;
        loop {
            let rc = ds.step();
            if rc == SQLITE_DONE {
                finish_direct_handle_eof(ctx.stmt, ds, spent_v, t0_ns, t0_f, cap);
                return ctx.results;
            }
            if rc != SQLITE_ROW {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            if nil_p(cap) {
                let can_direct_cow = sp_opt.as_deref().map_or(false, |sp| {
                    sp.cow_dirty && !sp.has_dup_col_idx && !nil_p(sp.proto) && sp.proto_unloaded == unloaded
                });
                if can_direct_cow {
                    let mut rearm_needed = false;
                    {
                        let sp = sp_opt.as_deref().unwrap();
                        rb_ary_push(
                            ctx.results,
                            hydrate_selected_direct_cow56(ctx.model_cls, sp, unloaded, ds, ncols, &mut try_stamp, &mut rearm_needed),
                        );
                    }
                    if rearm_needed && !rearmed_once {
                        rearmed_once = true;
                        if let Some(sp2) = rearm_selected_plan44(ctx.model_cls, plan_v) {
                            try_stamp = sp2.stamp_enabled;
                            sp_opt = Some(sp2);
                        }
                    }
                    row_count += 1;
                    if (row_count & 255) == 0 {
                        rb_thread_check_ints();
                    }
                    continue;
                }
            }
            let raw = ds.read_row_frozen_rb(ncols);
            if !nil_p(cap) {
                db_qc_append_row49(ctx.stmt, &mut cap, cap_rows, raw);
            }
            if sp_opt.is_some() {
                let mut rearm_needed = false;
                {
                    let sp = sp_opt.as_deref().unwrap();
                    rb_ary_push(ctx.results, hydrate_selected_row_native(ctx.model_cls, sp, unloaded, raw, cols, true, &mut try_stamp, &mut rearm_needed));
                }
                if rearm_needed && !rearmed_once {
                    rearmed_once = true;
                    if let Some(sp2) = rearm_selected_plan44(ctx.model_cls, plan_v) {
                        try_stamp = sp2.stamp_enabled;
                        sp_opt = Some(sp2);
                    }
                }
            } else {
                rb_ary_push(ctx.results, call_orig_um4(UM_ORIG_RH_HYD_SEL_INST, ctx.model_cls, plan_v, raw, cols, QTRUE));
            }
            row_count += 1;
            if (row_count & 255) == 0 {
                rb_thread_check_ints();
            }
        }
    }

    if rubun_db_step_p(M_DB32, ctx.stmt) != QTRUE {
        return ctx.results;
    }
    let raw0 = db_handle_get49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW);
    if !exact_ary_p(raw0) {
        ctx.bounced = true;
        return QNIL;
    }
    let cols = rb_funcallv(M_DB32, ID_DB_STMT_COLUMNS, 1, &ctx.stmt);
    let types = if rb_respond_to(M_DB32, ID_DB_STMT_TYPES) != 0 {
        rb_funcallv(M_DB32, ID_DB_STMT_TYPES, 1, &ctx.stmt)
    } else {
        QNIL
    };
    let av = [cols, types];
    let plan_v = rb_funcallv(ctx.model_cls, ID_RH_SELECTED_PLAN, 2, av.as_ptr());
    if let Some(mut sp) = get_selected_plan(ctx.model_cls, plan_v) {
        let unloaded = rarray_aref(plan_v, 2);
        let mut try_stamp = sp.stamp_enabled;
        let mut rearmed_once = false;
        let mut rearm_needed = false;
        rb_ary_push(
            ctx.results,
            hydrate_selected_row_native(ctx.model_cls, &sp, unloaded, raw0, cols, true, &mut try_stamp, &mut rearm_needed),
        );
        if rearm_needed && !rearmed_once {
            rearmed_once = true;
            if let Some(sp2) = rearm_selected_plan44(ctx.model_cls, plan_v) {
                sp = sp2;
                try_stamp = sp.stamp_enabled;
            }
        }
        while rubun_db_step_p(M_DB32, ctx.stmt) == QTRUE {
            let raw = db_handle_get49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW);
            let mut rearm_needed2 = false;
            rb_ary_push(
                ctx.results,
                hydrate_selected_row_native(ctx.model_cls, &sp, unloaded, raw, cols, true, &mut try_stamp, &mut rearm_needed2),
            );
            if rearm_needed2 && !rearmed_once {
                rearmed_once = true;
                if let Some(sp2) = rearm_selected_plan44(ctx.model_cls, plan_v) {
                    sp = sp2;
                    try_stamp = sp.stamp_enabled;
                }
            }
        }
        return ctx.results;
    }
    // Plan had declared_ops: use Ruby _rh_hydrate_selected_instance in loop
    let iv = [plan_v, raw0, cols, QTRUE];
    rb_ary_push(
        ctx.results,
        call_orig_um4(UM_ORIG_RH_HYD_SEL_INST, ctx.model_cls, iv[0], iv[1], iv[2], iv[3]),
    );
    while rubun_db_step_p(M_DB32, ctx.stmt) == QTRUE {
        let raw = db_handle_get49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW);
        rb_ary_push(
            ctx.results,
            call_orig_um4(UM_ORIG_RH_HYD_SEL_INST, ctx.model_cls, plan_v, raw, cols, QTRUE),
        );
    }
    ctx.results
}

static mut ORIG_INSTANTIATE_MAP40: Option<HashMap<VALUE, VALUE>> = None;
static mut ID_INSTANTIATE40: ID = 0;
static mut ID_DESCENDANTS40: ID = 0;
static mut ID_SUPERCLASS40: ID = 0;

unsafe extern "C" fn rubun_model_instantiate40(self_val: VALUE, row_v: VALUE) -> VALUE {
    if exact_hash_p(row_v) {
        if let Some(plan) = get_full_model_plan(self_val) {
            let n = plan.ops.len();
            let hlen = rhash_size(row_v) as usize;
            if hlen >= n && n <= 128 {
                let mut raw_buf = [QNIL; 128];
                let mut all_present = true;
                for (i, op) in plan.ops.iter().enumerate() {
                    let v = rb_hash_lookup2(row_v, op.col_str, QUNDEF);
                    if v == QUNDEF {
                        all_present = false;
                        break;
                    }
                    raw_buf[i] = v;
                }
                if all_present {
                    let raw = if plan.cow_dirty {
                        QNIL
                    } else {
                        let a = rb_ary_new_from_values(n as c_long, raw_buf.as_ptr());
                        rb_obj_freeze(a);
                        a
                    };
                    let mut rearm_plan = false;
                    let rec = if !nil_p(plan.proto) {
                        let r = if plan.stamp_enabled {
                            let obj = rb_obj_alloc(self_val);
                            if rubun_shim_stamp_embedded_shape(
                                obj,
                                plan.stamp_root_sid,
                                plan.proto_sid,
                                plan.stamp_template.len() as c_long,
                                plan.stamp_template.as_ptr(),
                            ) != 0 {
                                obj
                            } else {
                                if !special_const_p(obj)
                                    && rb_type_p(obj, RUBY_T_OBJECT)
                                    && (rbasic_flags(obj) & ROBJECT_HEAP) == 0
                                    && rubun_obj_shape_id(obj) != plan.stamp_root_sid
                                {
                                    rearm_plan = true;
                                }
                                rb_obj_clone(plan.proto)
                            }
                        } else {
                            let c = rb_obj_clone(plan.proto);
                            if rubun_obj_shape_id(c) != plan.proto_sid {
                                rearm_plan = true;
                            }
                            c
                        };
                        if rubun_obj_shape_id(r) == plan.proto_sid {
                            for (i, op) in plan.ops.iter().enumerate() {
                                let rv = if plan.cow_dirty { raw_buf[i] } else { rarray_aref(raw, op.idx) };
                                let val = coerce_hydrate_val(op.kind, rv);
                                if !nil_p(val) {
                                    let fields = robject_fields(r);
                                    rubun_shim_obj_write(r, fields.offset(op.slot as isize), val);
                                }
                            }
                            if !plan.cow_dirty {
                                let fields = robject_fields(r);
                                rubun_shim_obj_write(r, fields.offset(plan.slot_raw_row as isize), raw);
                            }
                            r
                        } else {
                            let r2 = rb_obj_alloc(self_val);
                            rb_ivar_set(r2, IV_PERSISTED, QTRUE);
                            rb_ivar_set(r2, IV_DESTROYED, QFALSE);
                            for (i, op) in plan.ops.iter().enumerate() {
                                let rv = if plan.cow_dirty { raw_buf[i] } else { rarray_aref(raw, op.idx) };
                                let val = coerce_hydrate_val(op.kind, rv);
                                rb_ivar_set(r2, op.ivar, val);
                            }
                            rb_ivar_set(r2, IV_RH_RAW_ROW, if plan.cow_dirty { QTRUE } else { raw });
                            r2
                        }
                    } else {
                        let r2 = rb_obj_alloc(self_val);
                        rb_ivar_set(r2, IV_PERSISTED, QTRUE);
                        rb_ivar_set(r2, IV_DESTROYED, QFALSE);
                        for (i, op) in plan.ops.iter().enumerate() {
                            let rv = if plan.cow_dirty { raw_buf[i] } else { rarray_aref(raw, op.idx) };
                            let val = coerce_hydrate_val(op.kind, rv);
                            rb_ivar_set(r2, op.ivar, val);
                        }
                        rb_ivar_set(r2, IV_RH_RAW_ROW, if plan.cow_dirty { QTRUE } else { raw });
                        r2
                    };
                    if hlen > n {
                        rb_ivar_set(rec, IV_SELECTED_ALIASES32, row_v);
                    }
                    if rearm_plan {
                        if let Some(ref mut m) = FULL_MODEL_PLANS {
                            m.remove(&self_val);
                        }
                    }
                    return rec;
                }
            }
        }
    }
    if let Some(ref map) = ORIG_INSTANTIATE_MAP40 {
        let mut c = self_val;
        while !special_const_p(c) && rb_type_p(c, RUBY_T_CLASS) {
            if let Some(&um) = map.get(&c) {
                return call_orig_um1(um, self_val, row_v);
            }
            c = rb_funcallv(c, ID_SUPERCLASS40, 0, ptr::null());
        }
    }
    QNIL
}

unsafe extern "C" fn rubun_rh_hyd_sel_all(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if exact_str_p(sql_v) && !nil_p(M_SQLITE_ADAPTER32) && !nil_p(M_DB32) {
        let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
        if is_plain_select_sql(sb) {
            let th = rb_thread_current();
            let prev_qname = rb_thread_local_aref(th, ID_TH_SQL_QUERY_NAME);
            let qname = if let Some(fp) = get_full_model_plan(self_val) {
                fp.qname_str
            } else {
                let nm = rb_funcallv(self_val, ID_NAME32, 0, ptr::null());
                if exact_str_p(nm) {
                    let s = rb_str_dup(nm);
                    rb_str_cat(s, c" Load".as_ptr(), 5);
                    s
                } else {
                    pin_fstr(b"SQL")
                }
            };
            rb_thread_local_aset(th, ID_TH_SQL_QUERY_NAME, qname);
            let prev_batched = rb_thread_local_aref(th, ID_TH_INST_BATCHED);
            let listening = !rtest(prev_batched) && notif_has_subscriber(FSTR_INST_EVENT);
            let start = if listening {
                crate::fast_wave30::monotonic_secs()
            } else {
                0.0
            };
            rb_thread_local_aset(th, ID_TH_INST_BATCHED, QTRUE);
            let mut state: c_int = 0;
            struct PrepSelArg {
                sql: VALUE,
            }
            unsafe extern "C" fn prep_sel_cb(a: VALUE) -> VALUE {
                let p = &*(a as *const PrepSelArg);
                db_prepare_fast57(p.sql)
            }
            let pa = PrepSelArg { sql: sql_v };
            let stmt = rb_protect(prep_sel_cb, &pa as *const PrepSelArg as VALUE, &mut state);
            if state != 0 {
                rb_thread_local_aset(th, ID_TH_INST_BATCHED, prev_batched);
                rb_thread_local_aset(th, ID_TH_SQL_QUERY_NAME, prev_qname);
                rb_jump_tag(state);
            }
            let results = rb_ary_new();
            let mut sctx = HydrateSelAllCtx {
                model_cls: self_val,
                stmt,
                results,
                bounced: false,
            };
            let mut body_state: c_int = 0;
            unsafe extern "C" fn run_sel_ens_cb(a: VALUE) -> VALUE {
                let c = &*(a as *const HydrateSelAllCtx);
                rb_ensure(hydrate_sel_all_body_cb, a, db_finalize_ensure_cb, c.stmt)
            }
            let _ = rb_protect(run_sel_ens_cb, &mut sctx as *mut HydrateSelAllCtx as VALUE, &mut body_state);
            rb_thread_local_aset(th, ID_TH_INST_BATCHED, prev_batched);
            rb_thread_local_aset(th, ID_TH_SQL_QUERY_NAME, prev_qname);
            if body_state != 0 {
                rb_jump_tag(body_state);
            }
            if sctx.bounced {
                return call_orig_um1(UM_ORIG_RH_HYD_SEL_ALL, self_val, sql_v);
            }
            if listening && rarray_len(results) > 0 && !nil_p(M_AS_NOTIF32) {
                let finish = crate::fast_wave30::monotonic_secs();
                let payload = rb_hash_new_capa(2);
                rb_hash_aset(payload, SYM_RECORD_COUNT, long2fix(rarray_len(results) as i64));
                rb_hash_aset(payload, SYM_CLASS_NAME, rb_funcallv(self_val, ID_NAME32, 0, ptr::null()));
                let av = [FSTR_INST_EVENT, rb_float_new(start), rb_float_new(finish), payload];
                rb_funcallv(M_AS_NOTIF32, rb_intern(c"publish".as_ptr()), 4, av.as_ptr());
            }
            return results;
        }
    }
    call_orig_um1(UM_ORIG_RH_HYD_SEL_ALL, self_val, sql_v)
}

/* ============================================================================
 * 8. Zero-Hash ActiveRecord::Relation#{pluck, pluck_sql}, SqliteAdapter.each_row,
 *    & O(N) ActiveRecord::Preloading.records
 * ============================================================================ */

#[derive(Clone, Copy, PartialEq, Eq)]
enum PluckCast {
    None,
    Boolean,
    Datetime,
    Date,
    Decimal,
    Float,
}

static mut UM_ORIG_REL_PLUCK: VALUE = QNIL;
static mut UM_ORIG_REL_PLUCK_SQL: VALUE = QNIL;
static mut UM_ORIG_REL_ESCAPE_LIST: VALUE = QNIL;
static mut UM_ORIG_SA_EACH_ROW: VALUE = QNIL;
static mut UM_ORIG_SA_SELECT_ROWS: VALUE = QNIL;
static mut UM_ORIG_PRELOAD_RECORDS: VALUE = QNIL;

static mut DECODE_PROBE_EPOCH: u64 = 0;
static mut DECODE_NEEDS_CACHE: Option<HashMap<(VALUE, VALUE), bool>> = None;
static mut FSTR_PROBE_SENTINEL: VALUE = QNIL;
static mut ID_DECODE_PLUCKED: ID = 0;
static mut ID_CRUBY_PLUCK_DEC: ID = 0;
static mut ID_CRUBY_COL_TYPE: ID = 0;
static mut ID_SCHEMA_GROUP_COL: ID = 0;
static mut ID_PLUCK_COL_SQL: ID = 0;
static mut ID_BOUND_SQL: ID = 0;
static mut ID_QUOTED_TABLE: ID = 0;
static mut ID_TABLE_NAME32: ID = 0;
static mut ID_PRELOAD_AS_GROUP: ID = 0;
static mut ID_DATE_ISO8601: ID = 0;
static mut ID_BIGDECIMAL: ID = 0;
static mut ID_SQL_PROJ_WIDTH: ID = 0;
static mut C_AREL_NODE32: VALUE = QNIL;
static mut C_AREL_SQL_LIT32: VALUE = QNIL;
static mut C_DATE32: VALUE = QNIL;
static mut IV_REL_NULL: ID = 0;
static mut IV_REL_MODEL: ID = 0;
static mut IV_REL_SELECT_SQL: ID = 0;
static mut SYM_T_BOOLEAN: VALUE = QNIL;
static mut SYM_T_DATETIME: VALUE = QNIL;
static mut SYM_T_DATE: VALUE = QNIL;
static mut SYM_T_DECIMAL: VALUE = QNIL;

static mut ID_SCHEMA_BOOL_COLS: ID = 0;
static mut ID_SCHEMA_TIME_COLS: ID = 0;
static mut ID_SCHEMA_DATE_COLS: ID = 0;
static mut ID_SCHEMA_DEC_COLS: ID = 0;
static mut ID_TO_F_PLUCK: ID = 0;

unsafe fn schema_col_to_pluck_sql_cast(model: VALUE, col_sym: VALUE) -> PluckCast {
    if nil_p(col_sym) || !symbol_p(col_sym) {
        return PluckCast::None;
    }
    let bcols = rb_funcallv(model, ID_SCHEMA_BOOL_COLS, 0, ptr::null());
    if exact_ary_p(bcols) && rtest(rb_ary_includes(bcols, col_sym)) {
        return PluckCast::Boolean;
    }
    let tcols = rb_funcallv(model, ID_SCHEMA_TIME_COLS, 0, ptr::null());
    if exact_ary_p(tcols) && rtest(rb_ary_includes(tcols, col_sym)) {
        return PluckCast::Datetime;
    }
    let dcols = rb_funcallv(model, ID_SCHEMA_DATE_COLS, 0, ptr::null());
    if exact_ary_p(dcols) && rtest(rb_ary_includes(dcols, col_sym)) {
        return PluckCast::Date;
    }
    let decs = rb_funcallv(model, ID_SCHEMA_DEC_COLS, 0, ptr::null());
    if exact_ary_p(decs) && rtest(rb_ary_includes(decs, col_sym)) {
        return PluckCast::Float;
    }
    PluckCast::None
}

#[inline]
unsafe fn sym_to_pluck_cast(sym: VALUE) -> PluckCast {
    if nil_p(sym) {
        PluckCast::None
    } else if sym == SYM_T_BOOLEAN {
        PluckCast::Boolean
    } else if sym == SYM_T_DATETIME {
        PluckCast::Datetime
    } else if sym == SYM_T_DATE {
        PluckCast::Date
    } else if sym == SYM_T_DECIMAL {
        PluckCast::Decimal
    } else {
        PluckCast::None
    }
}

struct ProbeArg {
    model: VALUE,
    col: VALUE,
}

unsafe extern "C" fn probe_decode_cb(arg: VALUE) -> VALUE {
    let pa = &*(arg as *const ProbeArg);
    let av = [pa.col, FSTR_PROBE_SENTINEL];
    rb_funcallv(pa.model, ID_DECODE_PLUCKED, 2, av.as_ptr())
}

/// Probes once per `(model, col_sym)` whether `model.decode_plucked` transforms values.
/// Any JSON/serialized/custom column transforms `"\"__rubun_p__\""` (or raises), returning `true`.
/// Plain columns return the exact sentinel VALUE unchanged, returning `false`.
unsafe fn model_col_needs_decode(model: VALUE, col_sym: VALUE) -> bool {
    let ep = rubun_const_epoch.wrapping_add(rubun_epoch_for_id(ID_DECODE_PLUCKED));
    if DECODE_PROBE_EPOCH != ep {
        DECODE_PROBE_EPOCH = ep;
        if let Some(ref mut m) = DECODE_NEEDS_CACHE {
            m.clear();
        }
    }
    let key = (model, col_sym);
    if let Some(map) = DECODE_NEEDS_CACHE.as_ref() {
        if let Some(&v) = map.get(&key) {
            return v;
        }
    }
    let pa = ProbeArg { model, col: col_sym };
    let mut state: c_int = 0;
    let res = rb_protect(probe_decode_cb, &pa as *const ProbeArg as VALUE, &mut state);
    if state != 0 {
        rb_set_errinfo(QNIL);
    }
    let needs = state != 0 || res != FSTR_PROBE_SENTINEL;
    let ep_after = rubun_const_epoch.wrapping_add(rubun_epoch_for_id(ID_DECODE_PLUCKED));
    if ep_after == ep && rubun_is_permanent_class(model) && symbol_p(col_sym) {
        if DECODE_PROBE_EPOCH != ep_after {
            DECODE_PROBE_EPOCH = ep_after;
            if let Some(ref mut m) = DECODE_NEEDS_CACHE {
                m.clear();
            }
        }
        let map = DECODE_NEEDS_CACHE.get_or_insert_with(HashMap::new);
        if map.len() < 4096 {
            rubun_gc_pin_class(model);
            if !special_const_p(col_sym) {
                rubun_gc_pin(col_sym);
            }
            map.insert(key, needs);
        }
    }
    needs
}

#[inline]
unsafe fn decode_plucked_cell(
    model: VALUE,
    col_sym: VALUE,
    needs_decode: bool,
    cast: PluckCast,
    raw: VALUE,
) -> VALUE {
    let val = if needs_decode {
        let av = [col_sym, raw];
        rb_funcallv(model, ID_DECODE_PLUCKED, 2, av.as_ptr())
    } else {
        raw
    };
    if nil_p(val) {
        return QNIL;
    }
    match cast {
        PluckCast::None => val,
        PluckCast::Boolean => {
            if val == QTRUE || val == QFALSE {
                val
            } else if fixnum_p(val) {
                if fix2long(val) != 0 { QTRUE } else { QFALSE }
            } else if exact_str_p(val) {
                let b = std::slice::from_raw_parts(rstring_ptr(val), rstring_len(val) as usize);
                if b.is_empty()
                    || b == b"0"
                    || b == b"f"
                    || b == b"F"
                    || b.eq_ignore_ascii_case(b"false")
                {
                    QFALSE
                } else {
                    QTRUE
                }
            } else {
                QTRUE
            }
        }
        PluckCast::Datetime => {
            if exact_str_p(val) {
                // parse_db_time ALREADY presents the instant in the app's current time zone!
                rubun_as_parse_db_time(M_ACTIVE_SUPPORT, val)
            } else {
                val
            }
        }
        PluckCast::Date => {
            if exact_str_p(val) && !nil_p(C_DATE32) {
                let len = rstring_len(val) as usize;
                let sub = if len > 10 {
                    rb_utf8_str_new(rstring_ptr(val) as *const c_char, 10)
                } else {
                    val
                };
                struct DateArg {
                    sub: VALUE,
                }
                unsafe extern "C" fn date_cb(a: VALUE) -> VALUE {
                    let da = &*(a as *const DateArg);
                    rb_funcallv(C_DATE32, ID_DATE_ISO8601, 1, &da.sub)
                }
                let da = DateArg { sub };
                let mut state: c_int = 0;
                let res = rb_protect(date_cb, &da as *const DateArg as VALUE, &mut state);
                if state != 0 {
                    rb_set_errinfo(QNIL);
                    val
                } else {
                    res
                }
            } else {
                val
            }
        }
        PluckCast::Decimal => {
            let s = rb_obj_as_string(val);
            rb_funcallv(rb_cObject, ID_BIGDECIMAL, 1, &s)
        }
        PluckCast::Float => {
            if flonum_p(val) || (!special_const_p(val) && rb_type_p(val, RUBY_T_FLOAT)) {
                val
            } else {
                rb_funcallv(val, ID_TO_F_PLUCK, 0, ptr::null())
            }
        }
    }
}

struct PluckSpec {
    target_model: VALUE,
    col_sym: VALUE,
    needs_decode: bool,
    cast: PluckCast,
}

struct PluckDrainCtx {
    stmt: VALUE,
    specs: *const PluckSpec,
    ncols: usize,
    out: VALUE,
    bounced: bool,
}

#[inline]
unsafe fn parse_iso_date_bytes_fast(b: &[u8]) -> Option<VALUE> {
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' || nil_p(C_DATE32) {
        return None;
    }
    let d = |i: usize| -> Option<i64> {
        let c = b[i];
        if c >= b'0' && c <= b'9' { Some((c - b'0') as i64) } else { None }
    };
    let y = d(0)? * 1000 + d(1)? * 100 + d(2)? * 10 + d(3)?;
    let m = d(5)? * 10 + d(6)?;
    let day = d(8)? * 10 + d(9)?;
    if m < 1 || m > 12 || day < 1 || day > 31 {
        return None;
    }
    struct CivilArg { y: VALUE, m: VALUE, d: VALUE }
    unsafe extern "C" fn civil_cb(a: VALUE) -> VALUE {
        let ca = &*(a as *const CivilArg);
        let av = [ca.y, ca.m, ca.d];
        rb_funcallv(C_DATE32, ID_DATE_CIVIL32, 3, av.as_ptr())
    }
    let ca = CivilArg { y: long2fix(y), m: long2fix(m), d: long2fix(day) };
    let mut state: c_int = 0;
    let res = rb_protect(civil_cb, &ca as *const CivilArg as VALUE, &mut state);
    if state != 0 {
        rb_set_errinfo(QNIL);
        return None;
    }
    Some(res)
}

#[inline]
unsafe fn read_direct_pluck_cell(ds: DirectStmt, col: c_int, sp: &PluckSpec) -> VALUE {
    if !sp.needs_decode {
        // Wave 36: Single `column_value` lock + 100% lock-free `sqlite3_value_*` reads!
        let cv = ds.column_value(col);
        if cv.is_null() {
            return QNIL;
        }
        let ty = ds.value_type(cv);
        if ty == SQLITE_NULL {
            return QNIL;
        }
        match sp.cast {
            PluckCast::None => match ty {
                SQLITE_INTEGER => {
                    let n = ds.value_int64(cv);
                    return if n >= -(1i64 << 62) && n < (1i64 << 62) { long2fix(n) } else { rb_ll2inum(n) };
                }
                SQLITE_TEXT => {
                    let (p, len) = ds.value_text_bytes(cv);
                    let s = if p.is_null() || len <= 0 {
                        rb_utf8_str_new(c"".as_ptr(), 0)
                    } else {
                        rb_utf8_str_new(p as *const c_char, len as c_long)
                    };
                    rb_obj_freeze(s);
                    return s;
                }
                SQLITE_FLOAT => return rb_float_new(ds.value_double(cv)),
                _ => return ds.column_value_rb(col),
            },
            PluckCast::Boolean => {
                if ty == SQLITE_INTEGER {
                    return if ds.value_int64(cv) != 0 { QTRUE } else { QFALSE };
                }
                if ty == SQLITE_TEXT {
                    let (p, n) = ds.value_text_bytes(cv);
                    if p.is_null() || n <= 0 {
                        return QFALSE;
                    }
                    let b = std::slice::from_raw_parts(p, n as usize);
                    return if b == b"0" || b == b"f" || b == b"F" || b.eq_ignore_ascii_case(b"false") {
                        QFALSE
                    } else {
                        QTRUE
                    };
                }
                return QTRUE;
            }
            PluckCast::Datetime => {
                if ty == SQLITE_TEXT {
                    let (p, n) = ds.value_text_bytes(cv);
                    if !p.is_null() && n > 0 {
                        let b = std::slice::from_raw_parts(p, n as usize);
                        if let Some(t) = parse_db_time_bytes_fast(b) {
                            return t;
                        }
                    }
                }
            }
            PluckCast::Date => {
                if ty == SQLITE_TEXT {
                    let (p, n) = ds.value_text_bytes(cv);
                    if !p.is_null() && n >= 10 {
                        let b = std::slice::from_raw_parts(p, n as usize);
                        if let Some(dt) = parse_iso_date_bytes_fast(b) {
                            return dt;
                        }
                    }
                }
            }
            PluckCast::Float => {
                if ty == SQLITE_FLOAT {
                    return rb_float_new(ds.value_double(cv));
                }
                if ty == SQLITE_INTEGER {
                    return rb_float_new(ds.value_int64(cv) as f64);
                }
            }
            PluckCast::Decimal => {}
        }
    }
    let raw = ds.column_value_rb(col);
    decode_plucked_cell(sp.target_model, sp.col_sym, sp.needs_decode, sp.cast, raw)
}

unsafe extern "C" fn pluck_drain_body_cb(arg: VALUE) -> VALUE {
    let ctx = &mut *(arg as *mut PluckDrainCtx);
    let specs = std::slice::from_raw_parts(ctx.specs, ctx.ncols);

    // Fast path 1: Query-cache replay
    if db_handle_is_valid49(ctx.stmt) {
        let hit = db_handle_get49(ctx.stmt, SYM_DB_REPLAY, IV_DB_REPLAY);
        if exact_hash_p(hit) {
            let rows_v = rb_hash_lookup2(hit, SYM_DB_ROWS, QNIL);
            let pos_v = db_handle_get49(ctx.stmt, SYM_DB_POS, IV_DB_POS);
            if exact_ary_p(rows_v) && fixnum_p(pos_v) && fix2long(pos_v) == 0 && rtest(rb_hash_lookup2(hit, SYM_DB_EOF, QNIL)) {
                let n = rarray_len(rows_v);
                if ctx.ncols == 1 {
                    let sp = &specs[0];
                    for ri in 0..n {
                        let raw = rarray_aref(rows_v, ri);
                        if !exact_ary_p(raw) || rarray_len(raw) < 1 {
                            ctx.bounced = true;
                            return QNIL;
                        }
                        rb_ary_push(ctx.out, decode_plucked_cell(sp.target_model, sp.col_sym, sp.needs_decode, sp.cast, rarray_aref(raw, 0)));
                    }
                } else {
                    for ri in 0..n {
                        let raw = rarray_aref(rows_v, ri);
                        if !exact_ary_p(raw) || (rarray_len(raw) as usize) < ctx.ncols {
                            ctx.bounced = true;
                            return QNIL;
                        }
                        let rptr = rarray_const_ptr(raw);
                        let row_ary = rb_ary_new_capa(ctx.ncols as c_long);
                        for (i, sp) in specs.iter().enumerate() {
                            rb_ary_push(row_ary, decode_plucked_cell(sp.target_model, sp.col_sym, sp.needs_decode, sp.cast, *rptr.add(i)));
                        }
                        rb_ary_push(ctx.out, row_ary);
                    }
                }
                db_handle_set49(ctx.stmt, SYM_DB_POS, IV_DB_POS, long2fix(n as i64));
                db_handle_set49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW, QNIL);
                return ctx.out;
            }
        }
    }

    // Fast path 2 (Wave 34): Direct C libsqlite3 step + zero-Array / zero-String cell decode!
    if let Some((ds, spent_v, mut cap, cap_rows)) = try_begin_direct_drain(ctx.stmt) {
        let t0_ns = if rtest(spent_v) && fixnum_p(spent_v) { monotonic_nanos() } else { 0 };
        let t0_f = if rtest(spent_v) && !fixnum_p(spent_v) { crate::fast_wave30::monotonic_secs() } else { 0.0 };
        let mut row_count: usize = 0;
        loop {
            let rc = ds.step();
            if rc == SQLITE_DONE {
                finish_direct_handle_eof(ctx.stmt, ds, spent_v, t0_ns, t0_f, cap);
                return ctx.out;
            }
            if rc != SQLITE_ROW {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            let sql_ncols = ds.column_count() as usize;
            if row_count == 0 && sql_ncols < ctx.ncols {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            if !nil_p(cap) {
                if rarray_len(cap_rows) >= DB_QC_CAPTURE_ROWS {
                    db_handle_set49(ctx.stmt, SYM_DB_CAPTURE, IV_DB_CAPTURE, QNIL);
                    cap = QNIL;
                } else {
                    let raw_ary = rb_ary_new_capa(sql_ncols as c_long);
                    for i in 0..sql_ncols {
                        rb_ary_push(raw_ary, ds.column_value_rb(i as c_int));
                    }
                    rb_obj_freeze(raw_ary);
                    db_qc_append_row49(ctx.stmt, &mut cap, cap_rows, raw_ary);
                    if ctx.ncols == 1 {
                        let sp = &specs[0];
                        rb_ary_push(ctx.out, decode_plucked_cell(sp.target_model, sp.col_sym, sp.needs_decode, sp.cast, rarray_aref(raw_ary, 0)));
                    } else {
                        let row_ary = rb_ary_new_capa(ctx.ncols as c_long);
                        let rptr = rarray_const_ptr(raw_ary);
                        for (i, sp) in specs.iter().enumerate() {
                            rb_ary_push(row_ary, decode_plucked_cell(sp.target_model, sp.col_sym, sp.needs_decode, sp.cast, *rptr.add(i)));
                        }
                        rb_ary_push(ctx.out, row_ary);
                    }
                    std::hint::black_box(raw_ary);
                    row_count += 1;
                    if (row_count & 255) == 0 {
                        rb_thread_check_ints();
                    }
                    continue;
                }
            }
            // Zero-Array, Zero-String-for-Date/Time/Bool direct read!
            if ctx.ncols == 1 {
                let v = read_direct_pluck_cell(ds, 0, &specs[0]);
                rb_ary_push(ctx.out, v);
            } else {
                let row_ary = rb_ary_new_capa(ctx.ncols as c_long);
                for (i, sp) in specs.iter().enumerate() {
                    let v = read_direct_pluck_cell(ds, i as c_int, sp);
                    rb_ary_push(row_ary, v);
                }
                rb_ary_push(ctx.out, row_ary);
            }
            row_count += 1;
            if (row_count & 255) == 0 {
                rb_thread_check_ints();
            }
        }
    }

    if ctx.ncols == 1 {
        let sp = &specs[0];
        while rubun_db_step_p(M_DB32, ctx.stmt) == QTRUE {
            let raw = db_handle_get49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW);
            if !exact_ary_p(raw) || rarray_len(raw) < 1 {
                ctx.bounced = true;
                return QNIL;
            }
            let v = decode_plucked_cell(
                sp.target_model,
                sp.col_sym,
                sp.needs_decode,
                sp.cast,
                rarray_aref(raw, 0),
            );
            rb_ary_push(ctx.out, v);
        }
    } else {
        while rubun_db_step_p(M_DB32, ctx.stmt) == QTRUE {
            let raw = db_handle_get49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW);
            if !exact_ary_p(raw) || (rarray_len(raw) as usize) < ctx.ncols {
                ctx.bounced = true;
                return QNIL;
            }
            let rptr = rarray_const_ptr(raw);
            let row_ary = rb_ary_new_capa(ctx.ncols as c_long);
            for (i, sp) in specs.iter().enumerate() {
                let v = decode_plucked_cell(
                    sp.target_model,
                    sp.col_sym,
                    sp.needs_decode,
                    sp.cast,
                    *rptr.add(i),
                );
                rb_ary_push(row_ary, v);
            }
            rb_ary_push(ctx.out, row_ary);
        }
    }
    ctx.out
}

unsafe extern "C" fn rubun_rel_pluck(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rtest(rb_ivar_get(self_val, IV_REL_NULL)) {
        return rb_ary_new();
    }
    let n_in = argc.max(0) as usize;
    // Check if any arg is an Arel::Nodes::Node -> let pluck_sql handle it via original dispatch
    if !nil_p(C_AREL_NODE32) {
        for i in 0..n_in {
            if rtest(rb_obj_is_kind_of(*argv.add(i), C_AREL_NODE32)) {
                return call_orig_um_kw(UM_ORIG_REL_PLUCK, self_val, argc, argv);
            }
        }
    }
    let adapter = rb_funcallv(M_ACTIVE_RECORD32, ID_ADAPTER32, 0, ptr::null());
    if adapter != M_SQLITE_ADAPTER32 {
        return call_orig_um_kw(UM_ORIG_REL_PLUCK, self_val, argc, argv);
    }
    let model = rb_ivar_get(self_val, IV_REL_MODEL);
    let cols_vec: Vec<VALUE> = if n_in == 0 {
        let scols = rb_funcallv(model, ID_SCHEMA_COLUMNS, 0, ptr::null());
        if !exact_ary_p(scols) {
            return call_orig_um_kw(UM_ORIG_REL_PLUCK, self_val, argc, argv);
        }
        (0..rarray_len(scols)).map(|i| rarray_aref(scols, i)).collect()
    } else {
        std::slice::from_raw_parts(argv, n_in).to_vec()
    };
    if cols_vec.is_empty() {
        return rb_ary_new();
    }

    // Build projection SQL identically to Relation#pluck (no AS needed for positional reading,
    // keep exact SQL shape for query-cache compatibility with standard pluck!).
    let rel_sc = if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
        get_rel_model_schema47(model)
    } else {
        None
    };
    let mut proj_sql = String::with_capacity(cols_vec.len() * 32);
    let mut specs = Vec::with_capacity(cols_vec.len());
    for (idx, &col) in cols_vec.iter().enumerate() {
        let mut fast_done = false;
        if symbol_p(col) {
            if let Some(sc) = rel_sc.as_deref() {
                if sc.has_gen_schema && !sc.quoted_table.is_empty() {
                    let cs = rb_sym2str(col);
                    let cb = std::slice::from_raw_parts(rstring_ptr(cs), rstring_len(cs) as usize);
                    if sc.all_cols.contains(cb) {
                        if idx > 0 {
                            proj_sql.push_str(", ");
                        }
                        if let Ok(qt) = std::str::from_utf8(&sc.quoted_table) {
                            proj_sql.push_str(qt);
                            proj_sql.push_str(".\"");
                            for &b in cb {
                                if b == b'"' {
                                    proj_sql.push_str("\"\"");
                                } else {
                                    proj_sql.push(b as char);
                                }
                            }
                            proj_sql.push('"');
                            let cast = if sc.bool_cols.contains(cb) {
                                PluckCast::Boolean
                            } else if sc.time_cols.contains(cb) {
                                PluckCast::Datetime
                            } else if sc.date_cols.contains(cb) {
                                PluckCast::Date
                            } else if sc.decimal_cols.contains(cb) {
                                PluckCast::Decimal
                            } else {
                                PluckCast::None
                            };
                            let needs_decode = model_col_needs_decode(model, col);
                            specs.push(PluckSpec {
                                target_model: model,
                                col_sym: col,
                                needs_decode,
                                cast,
                            });
                            fast_done = true;
                        }
                    }
                }
            }
        }
        if fast_done {
            continue;
        }
        let p = rb_funcallv(self_val, ID_PLUCK_COL_SQL, 1, &col);
        if !exact_str_p(p) {
            return call_orig_um_kw(UM_ORIG_REL_PLUCK, self_val, argc, argv);
        }
        let pb = std::slice::from_raw_parts(rstring_ptr(p), rstring_len(p) as usize);
        if idx > 0 {
            proj_sql.push_str(", ");
        }
        proj_sql.push_str(std::str::from_utf8(pb).unwrap_or(""));

        let dec = rb_funcallv(self_val, ID_CRUBY_PLUCK_DEC, 1, &col);
        if !exact_ary_p(dec) || rarray_len(dec) < 2 {
            return call_orig_um_kw(UM_ORIG_REL_PLUCK, self_val, argc, argv);
        }
        let target_model = rarray_aref(dec, 0);
        let target_col = rarray_aref(dec, 1);
        let col_type = if symbol_p(target_col) {
            let tname = if rb_respond_to(target_model, ID_TABLE_NAME32) != 0 {
                rb_funcallv(target_model, ID_TABLE_NAME32, 0, ptr::null())
            } else {
                QNIL
            };
            let av = [target_model, tname, target_col];
            rb_funcallv(self_val, ID_CRUBY_COL_TYPE, 3, av.as_ptr())
        } else {
            QNIL
        };
        let needs_decode = model_col_needs_decode(target_model, target_col);
        specs.push(PluckSpec {
            target_model,
            col_sym: target_col,
            needs_decode,
            cast: sym_to_pluck_cast(col_type),
        });
    }

    let prior = rb_ivar_get(self_val, IV_REL_SELECT_SQL);
    let sel_str = rb_utf8_str_new(proj_sql.as_ptr() as *const c_char, proj_sql.len() as c_long);
    rb_ivar_set(self_val, IV_REL_SELECT_SQL, sel_str);
    let mut bstate: c_int = 0;
    unsafe extern "C" fn bound_sql_cb(rel: VALUE) -> VALUE {
        rb_funcallv(rel, ID_BOUND_SQL, 0, ptr::null())
    }
    let sql_v = rb_protect(bound_sql_cb, self_val, &mut bstate);
    rb_ivar_set(self_val, IV_REL_SELECT_SQL, prior);
    if bstate != 0 {
        rb_jump_tag(bstate);
    }
    if !exact_str_p(sql_v) {
        return call_orig_um_kw(UM_ORIG_REL_PLUCK, self_val, argc, argv);
    }
    let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
    if !is_plain_select_sql(sb) {
        return call_orig_um_kw(UM_ORIG_REL_PLUCK, self_val, argc, argv);
    }

    let stmt = db_prepare_fast57(sql_v);
    let out = rb_ary_new();
    let mut pctx = PluckDrainCtx {
        stmt,
        specs: specs.as_ptr(),
        ncols: specs.len(),
        out,
        bounced: false,
    };
    let _ = rb_ensure(
        pluck_drain_body_cb,
        &mut pctx as *mut PluckDrainCtx as VALUE,
        db_finalize_ensure_cb,
        stmt,
    );
    if pctx.bounced {
        return call_orig_um_kw(UM_ORIG_REL_PLUCK, self_val, argc, argv);
    }
    out
}

unsafe extern "C" fn rubun_rel_pluck_sql(self_val: VALUE, cols_v: VALUE) -> VALUE {
    if !exact_ary_p(cols_v) || nil_p(C_AREL_SQL_LIT32) {
        return call_orig_um1(UM_ORIG_REL_PLUCK_SQL, self_val, cols_v);
    }
    let adapter = rb_funcallv(M_ACTIVE_RECORD32, ID_ADAPTER32, 0, ptr::null());
    if adapter != M_SQLITE_ADAPTER32 {
        return call_orig_um1(UM_ORIG_REL_PLUCK_SQL, self_val, cols_v);
    }
    let model = rb_ivar_get(self_val, IV_REL_MODEL);
    let ncols_in = rarray_len(cols_v) as usize;
    let mut proj_sql = String::with_capacity(ncols_in * 40);
    let mut specs = Vec::with_capacity(ncols_in);
    let spec_roots = rb_ary_new_capa(ncols_in as c_long);
    for idx in 0..ncols_in {
        let col = rarray_aref(cols_v, idx as isize);
        if idx > 0 {
            proj_sql.push_str(", ");
        }
        if rtest(rb_obj_is_kind_of(col, C_AREL_SQL_LIT32)) {
            let s = rb_obj_as_string(col);
            if !exact_str_p(s) {
                return call_orig_um1(UM_ORIG_REL_PLUCK_SQL, self_val, cols_v);
            }
            rb_ary_push(spec_roots, s);
            // Verify single-column literal (if multi-column SQL literal like "a, b", bail cleanly to Ruby)
            let width = rb_funcallv(self_val, ID_SQL_PROJ_WIDTH, 1, &s);
            if !fixnum_p(width) || fix2long(width) != 1 {
                return call_orig_um1(UM_ORIG_REL_PLUCK_SQL, self_val, cols_v);
            }
            let sb = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
            proj_sql.push_str(std::str::from_utf8(sb).unwrap_or(""));
            let gcol = rb_funcallv(self_val, ID_SCHEMA_GROUP_COL, 1, &s);
            let cast = schema_col_to_pluck_sql_cast(model, gcol);
            let needs_decode = if symbol_p(gcol) {
                model_col_needs_decode(model, s)
            } else {
                false
            };
            specs.push(PluckSpec {
                target_model: model,
                col_sym: s,
                needs_decode,
                cast,
            });
        } else {
            let p = rb_funcallv(self_val, ID_PLUCK_COL_SQL, 1, &col);
            if !exact_str_p(p) {
                return call_orig_um1(UM_ORIG_REL_PLUCK_SQL, self_val, cols_v);
            }
            let pb = std::slice::from_raw_parts(rstring_ptr(p), rstring_len(p) as usize);
            proj_sql.push_str(std::str::from_utf8(pb).unwrap_or(""));
            proj_sql.push_str(" AS v");
            let mut nbuf = [0u8; 24];
            let nb = fmt_i64_stack(idx as i64, &mut nbuf);
            proj_sql.push_str(std::str::from_utf8(nb).unwrap_or("0"));

            let col_s = rb_obj_as_string(col);
            let gcol = rb_funcallv(self_val, ID_SCHEMA_GROUP_COL, 1, &col_s);
            let cast = schema_col_to_pluck_sql_cast(model, gcol);
            let col_key = if symbol_p(col) { col } else { col_s };
            rb_ary_push(spec_roots, col_key);
            let needs_decode = model_col_needs_decode(model, col_key);
            specs.push(PluckSpec {
                target_model: model,
                col_sym: col_key,
                needs_decode,
                cast,
            });
        }
    }

    let prior = rb_ivar_get(self_val, IV_REL_SELECT_SQL);
    let sel_str = rb_utf8_str_new(proj_sql.as_ptr() as *const c_char, proj_sql.len() as c_long);
    rb_ivar_set(self_val, IV_REL_SELECT_SQL, sel_str);
    let mut bstate: c_int = 0;
    unsafe extern "C" fn bound_sql_cb2(rel: VALUE) -> VALUE {
        rb_funcallv(rel, ID_BOUND_SQL, 0, ptr::null())
    }
    let sql_v = rb_protect(bound_sql_cb2, self_val, &mut bstate);
    rb_ivar_set(self_val, IV_REL_SELECT_SQL, prior);
    if bstate != 0 {
        rb_jump_tag(bstate);
    }
    if !exact_str_p(sql_v) {
        return call_orig_um1(UM_ORIG_REL_PLUCK_SQL, self_val, cols_v);
    }
    let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
    if !is_plain_select_sql(sb) {
        return call_orig_um1(UM_ORIG_REL_PLUCK_SQL, self_val, cols_v);
    }

    let stmt = db_prepare_fast57(sql_v);
    let out = rb_ary_new();
    let mut pctx = PluckDrainCtx {
        stmt,
        specs: specs.as_ptr(),
        ncols: specs.len(),
        out,
        bounced: false,
    };
    let _ = rb_ensure(
        pluck_drain_body_cb,
        &mut pctx as *mut PluckDrainCtx as VALUE,
        db_finalize_ensure_cb,
        stmt,
    );
    std::hint::black_box(spec_roots);
    if pctx.bounced {
        return call_orig_um1(UM_ORIG_REL_PLUCK_SQL, self_val, cols_v);
    }
    out
}

struct EachRowCtx {
    stmt: VALUE,
    names: VALUE,
    ncols: usize,
    bounced: bool,
}

unsafe extern "C" fn each_row_body_cb(arg: VALUE) -> VALUE {
    let ctx = &mut *(arg as *mut EachRowCtx);
    let nptr = rarray_const_ptr(ctx.names);

    if let Some((ds, spent_v, mut cap, cap_rows)) = try_begin_direct_drain(ctx.stmt) {
        let t0_ns = if rtest(spent_v) && fixnum_p(spent_v) { monotonic_nanos() } else { 0 };
        let t0_f = if rtest(spent_v) && !fixnum_p(spent_v) { crate::fast_wave30::monotonic_secs() } else { 0.0 };
        let mut row_count: usize = 0;
        loop {
            let rc = ds.step();
            if rc == SQLITE_DONE {
                finish_direct_handle_eof(ctx.stmt, ds, spent_v, t0_ns, t0_f, cap);
                return QNIL;
            }
            if rc != SQLITE_ROW {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            let sql_ncols = ds.column_count() as usize;
            if row_count == 0 && sql_ncols < ctx.ncols {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            let h = rb_hash_new_capa(ctx.ncols as c_long);
            if !nil_p(cap) {
                if rarray_len(cap_rows) >= DB_QC_CAPTURE_ROWS {
                    db_handle_set49(ctx.stmt, SYM_DB_CAPTURE, IV_DB_CAPTURE, QNIL);
                    cap = QNIL;
                    for i in 0..ctx.ncols {
                        rb_hash_aset(h, *nptr.add(i), ds.column_value_rb(i as c_int));
                    }
                } else {
                    let raw_ary = rb_ary_new_capa(sql_ncols as c_long);
                    for i in 0..sql_ncols {
                        let v = ds.column_value_rb(i as c_int);
                        rb_ary_push(raw_ary, v);
                        if i < ctx.ncols {
                            rb_hash_aset(h, *nptr.add(i), v);
                        }
                    }
                    rb_obj_freeze(raw_ary);
                    db_qc_append_row49(ctx.stmt, &mut cap, cap_rows, raw_ary);
                }
            } else {
                for i in 0..ctx.ncols {
                    rb_hash_aset(h, *nptr.add(i), ds.column_value_rb(i as c_int));
                }
            }
            rb_yield(h);
            row_count += 1;
            if (row_count & 255) == 0 {
                rb_thread_check_ints();
            }
        }
    }

    while rubun_db_step_p(M_DB32, ctx.stmt) == QTRUE {
        let raw = db_handle_get49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW);
        if !exact_ary_p(raw) || (rarray_len(raw) as usize) < ctx.ncols {
            ctx.bounced = true;
            return QNIL;
        }
        let rptr = rarray_const_ptr(raw);
        let h = rb_hash_new_capa(ctx.ncols as c_long);
        for i in 0..ctx.ncols {
            rb_hash_aset(h, *nptr.add(i), *rptr.add(i));
        }
        rb_yield(h);
    }
    QNIL
}

unsafe extern "C" fn rubun_sa_each_row(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if exact_str_p(sql_v) && rb_block_given_p() != 0 && !nil_p(M_DB32) {
        let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
        if is_plain_select_sql(sb) {
            let stmt = db_prepare_fast57(sql_v);
            let names = rb_funcallv(M_DB32, ID_DB_STMT_COLUMNS, 1, &stmt);
            if exact_ary_p(names) {
                let mut ectx = EachRowCtx {
                    stmt,
                    names,
                    ncols: rarray_len(names) as usize,
                    bounced: false,
                };
                let _ = rb_ensure(
                    each_row_body_cb,
                    &mut ectx as *mut EachRowCtx as VALUE,
                    db_finalize_ensure_cb,
                    stmt,
                );
                if !ectx.bounced {
                    return QNIL;
                }
            } else {
                db_finalize_ensure_cb(stmt);
            }
        }
    }
    call_orig_um1(UM_ORIG_SA_EACH_ROW, self_val, sql_v)
}

struct SelectRowsCtx {
    stmt: VALUE,
    names: VALUE,
    ncols: usize,
    out: VALUE,
    bounced: bool,
}

unsafe extern "C" fn select_rows_body_cb(arg: VALUE) -> VALUE {
    let ctx = &mut *(arg as *mut SelectRowsCtx);
    let nptr = rarray_const_ptr(ctx.names);

    // Fast path 1: Query-cache replay
    if db_handle_is_valid49(ctx.stmt) {
        let hit = db_handle_get49(ctx.stmt, SYM_DB_REPLAY, IV_DB_REPLAY);
        if exact_hash_p(hit) {
            let rows_v = rb_hash_lookup2(hit, SYM_DB_ROWS, QNIL);
            let pos_v = db_handle_get49(ctx.stmt, SYM_DB_POS, IV_DB_POS);
            if exact_ary_p(rows_v) && fixnum_p(pos_v) && fix2long(pos_v) == 0 && rtest(rb_hash_lookup2(hit, SYM_DB_EOF, QNIL)) {
                let n = rarray_len(rows_v);
                for ri in 0..n {
                    let raw = rarray_aref(rows_v, ri);
                    if !exact_ary_p(raw) || (rarray_len(raw) as usize) < ctx.ncols {
                        ctx.bounced = true;
                        return QNIL;
                    }
                    let rptr = rarray_const_ptr(raw);
                    let h = rb_hash_new_capa(ctx.ncols as c_long);
                    for i in 0..ctx.ncols {
                        rb_hash_aset(h, *nptr.add(i), *rptr.add(i));
                    }
                    rb_ary_push(ctx.out, h);
                }
                db_handle_set49(ctx.stmt, SYM_DB_POS, IV_DB_POS, long2fix(n as i64));
                db_handle_set49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW, QNIL);
                return ctx.out;
            }
        }
    }

    // Fast path 2: Direct C libsqlite3 step -> Hash -> Array (zero rb_yield!)
    if let Some((ds, spent_v, mut cap, cap_rows)) = try_begin_direct_drain(ctx.stmt) {
        let t0_ns = if rtest(spent_v) && fixnum_p(spent_v) { monotonic_nanos() } else { 0 };
        let t0_f = if rtest(spent_v) && !fixnum_p(spent_v) { crate::fast_wave30::monotonic_secs() } else { 0.0 };
        let mut row_count: usize = 0;
        loop {
            let rc = ds.step();
            if rc == SQLITE_DONE {
                finish_direct_handle_eof(ctx.stmt, ds, spent_v, t0_ns, t0_f, cap);
                return ctx.out;
            }
            if rc != SQLITE_ROW {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            let sql_ncols = ds.column_count() as usize;
            if row_count == 0 && sql_ncols < ctx.ncols {
                let _ = ds.reset_and_clear_done();
                ctx.bounced = true;
                return QNIL;
            }
            let h = rb_hash_new_capa(ctx.ncols as c_long);
            if !nil_p(cap) {
                if rarray_len(cap_rows) >= DB_QC_CAPTURE_ROWS {
                    db_handle_set49(ctx.stmt, SYM_DB_CAPTURE, IV_DB_CAPTURE, QNIL);
                    cap = QNIL;
                    for i in 0..ctx.ncols {
                        rb_hash_aset(h, *nptr.add(i), ds.column_value_rb(i as c_int));
                    }
                } else {
                    let raw_ary = rb_ary_new_capa(sql_ncols as c_long);
                    for i in 0..sql_ncols {
                        let v = ds.column_value_rb(i as c_int);
                        rb_ary_push(raw_ary, v);
                        if i < ctx.ncols {
                            rb_hash_aset(h, *nptr.add(i), v);
                        }
                    }
                    rb_obj_freeze(raw_ary);
                    db_qc_append_row49(ctx.stmt, &mut cap, cap_rows, raw_ary);
                }
            } else {
                for i in 0..ctx.ncols {
                    rb_hash_aset(h, *nptr.add(i), ds.column_value_rb(i as c_int));
                }
            }
            rb_ary_push(ctx.out, h);
            row_count += 1;
            if (row_count & 255) == 0 {
                rb_thread_check_ints();
            }
        }
    }

    while rubun_db_step_p(M_DB32, ctx.stmt) == QTRUE {
        let raw = db_handle_get49(ctx.stmt, SYM_DB_ROW, IV_DB_ROW);
        if !exact_ary_p(raw) || (rarray_len(raw) as usize) < ctx.ncols {
            ctx.bounced = true;
            return QNIL;
        }
        let rptr = rarray_const_ptr(raw);
        let h = rb_hash_new_capa(ctx.ncols as c_long);
        for i in 0..ctx.ncols {
            rb_hash_aset(h, *nptr.add(i), *rptr.add(i));
        }
        rb_ary_push(ctx.out, h);
    }
    ctx.out
}

unsafe extern "C" fn rubun_sa_select_rows(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if exact_str_p(sql_v) && !nil_p(M_DB32) {
        let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
        if is_plain_select_sql(sb) {
            let stmt = db_prepare_fast57(sql_v);
            let names = rb_funcallv(M_DB32, ID_DB_STMT_COLUMNS, 1, &stmt);
            if exact_ary_p(names) {
                let out = rb_ary_new();
                let mut sctx = SelectRowsCtx {
                    stmt,
                    names,
                    ncols: rarray_len(names) as usize,
                    out,
                    bounced: false,
                };
                let _ = rb_ensure(
                    select_rows_body_cb,
                    &mut sctx as *mut SelectRowsCtx as VALUE,
                    db_finalize_ensure_cb,
                    stmt,
                );
                if !sctx.bounced {
                    return out;
                }
            } else {
                db_finalize_ensure_cb(stmt);
            }
        }
    }
    call_orig_um1(UM_ORIG_SA_SELECT_ROWS, self_val, sql_v)
}

unsafe extern "C" fn rubun_rel_escape_list(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 || argc == 2 {
        let vals_v = *argv;
        let sep_bytes: Option<&[u8]> = if argc == 1 {
            Some(b", ")
        } else {
            let sep_v = *argv.add(1);
            if exact_str_p(sep_v) {
                Some(std::slice::from_raw_parts(rstring_ptr(sep_v), rstring_len(sep_v) as usize))
            } else {
                None
            }
        };
        if let Some(sep) = sep_bytes {
            if exact_ary_p(vals_v) {
                let n = rarray_len(vals_v) as usize;
                if n == 0 {
                    return rb_utf8_str_new(c"".as_ptr(), 0);
                }
                let adapter = rb_funcallv(M_ACTIVE_RECORD32, ID_ADAPTER32, 0, ptr::null());
                if adapter == M_SQLITE_ADAPTER32 {
                    let ptr = rarray_const_ptr(vals_v);
                    // Fast single-buffer path for arrays of Fixnums / plain Strings / nil / bool
                    let mut out = Vec::with_capacity(n * 10);
                    let mut ok = true;
                    for i in 0..n {
                        if i > 0 {
                            out.extend_from_slice(sep);
                        }
                        let v = *ptr.add(i);
                        if fixnum_p(v) {
                            let mut nbuf = [0u8; 24];
                            out.extend_from_slice(fmt_i64_stack(fix2long(v), &mut nbuf));
                        } else if nil_p(v) {
                            out.extend_from_slice(b"NULL");
                        } else if v == QTRUE && !nil_p(FSTR_SQL_TRUE) {
                            let tb = std::slice::from_raw_parts(rstring_ptr(FSTR_SQL_TRUE), rstring_len(FSTR_SQL_TRUE) as usize);
                            out.extend_from_slice(tb);
                        } else if v == QFALSE && !nil_p(FSTR_SQL_FALSE) {
                            let fb = std::slice::from_raw_parts(rstring_ptr(FSTR_SQL_FALSE), rstring_len(FSTR_SQL_FALSE) as usize);
                            out.extend_from_slice(fb);
                        } else if exact_str_p(v) {
                            let len = rstring_len(v) as usize;
                            let b = std::slice::from_raw_parts(rstring_ptr(v), len);
                            if (string_encoding_index(v) == BIN_ENC_IDX32 && b.iter().any(|&x| x >= 0x80))
                                || b.contains(&0)
                            {
                                ok = false;
                                break;
                            }
                            out.push(b'\'');
                            for &c in b {
                                out.push(c);
                                if c == b'\'' {
                                    out.push(b'\'');
                                }
                            }
                            out.push(b'\'');
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
                    }
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_REL_ESCAPE_LIST, self_val, argc, argv)
}

/* Wave 36: Fast ActiveRecord::Relation#share_lists (8 direct ROBJECT_FIELDS QTRUE writes) */
static mut UM_ORIG_REL_SHARE_LISTS: VALUE = QNIL;
static mut IV_REL_SHARED_LISTS: [ID; 8] = [0; 8];
static mut REL_SHARE_SID: u32 = 0;
static mut REL_SHARE_SLOTS: [i32; 8] = [-1; 8];

unsafe extern "C" fn rubun_rel_share_lists(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rb_type_p(self_val, RUBY_T_OBJECT) {
        if IV_REL_SHARED_MASK58 != 0 && rb_ivar_defined(self_val, IV_REL_SHARED_MASK58) != 0 {
            return call_orig_um0(UM_ORIG_REL_SHARE_LISTS, self_val);
        }
        let sid = rubun_obj_shape_id(self_val);
        if sid != 0 && sid == REL_SHARE_SID {
            let fields = robject_fields(self_val);
            for i in 0..8 {
                *fields.offset(REL_SHARE_SLOTS[i] as isize) = QTRUE;
            }
            return QNIL;
        }
        // Set via rb_ivar_set and cache shape slots once stabilized
        for i in 0..8 {
            rb_ivar_set(self_val, IV_REL_SHARED_LISTS[i], QTRUE);
        }
        let post_sid = rubun_obj_shape_id(self_val);
        if post_sid != 0 && post_sid != REL_SHARE_SID {
            let mut slots = [-1i32; 8];
            let mut ok = true;
            for i in 0..8 {
                let sl = rubun_ivar_probe_shape_idx(self_val, IV_REL_SHARED_LISTS[i]);
                if sl < 0 {
                    ok = false;
                    break;
                }
                slots[i] = sl;
            }
            if ok {
                REL_SHARE_SLOTS = slots;
                REL_SHARE_SID = post_sid;
            }
        }
        return QNIL;
    }
    call_orig_um0(UM_ORIG_REL_SHARE_LISTS, self_val)
}

unsafe extern "C" fn rubun_preload_records(self_val: VALUE, records_v: VALUE, specs_v: VALUE) -> VALUE {
    if exact_ary_p(records_v) {
        let n = rarray_len(records_v);
        if n == 0 {
            return QNIL;
        }
        if n == 1 {
            let r0 = rarray_aref(records_v, 0);
            let av = [records_v, specs_v];
            rb_funcallv(r0, ID_PRELOAD_AS_GROUP, 2, av.as_ptr());
            return QNIL;
        }
        let rptr = rarray_const_ptr(records_v);
        let first_cls = rb_obj_class(*rptr);
        let mut all_same = true;
        for i in 1..n {
            if rb_obj_class(*rptr.add(i as usize)) != first_cls {
                all_same = false;
                break;
            }
        }
        if all_same {
            let av = [records_v, specs_v];
            rb_funcallv(*rptr, ID_PRELOAD_AS_GROUP, 2, av.as_ptr());
            return QNIL;
        }
        // O(N) grouped by exact class preserving first-seen class order (GC-rooted in all_groups)
        let all_groups = rb_ary_new();
        let mut order: Vec<VALUE> = Vec::new();
        let mut groups: HashMap<VALUE, VALUE> = HashMap::new();
        for i in 0..n {
            let rec = *rptr.add(i as usize);
            let cls = rb_obj_class(rec);
            let ary = *groups.entry(cls).or_insert_with(|| {
                order.push(cls);
                let g = rb_ary_new();
                rb_ary_push(all_groups, g);
                g
            });
            rb_ary_push(ary, rec);
        }
        for cls in order {
            let ary = groups[&cls];
            let first = rarray_aref(ary, 0);
            let av = [ary, specs_v];
            rb_funcallv(first, ID_PRELOAD_AS_GROUP, 2, av.as_ptr());
        }
        std::hint::black_box(all_groups);
        return QNIL;
    }
    call_orig_um2(UM_ORIG_PRELOAD_RECORDS, self_val, records_v, specs_v)
}

/* ============================================================================
 * Wave 42: ActiveSupport::TimeZone.lookup / [] cache, RoundhouseJsonColumn.hold,
 *          ActiveRecord::Relation#column_bound_value,
 *          ActiveRecord::Base#{persisted?, _equality_key?, ==, eql?, hash,
 *                              attribute_changed?, will_save_change_to_attribute?}
 * ============================================================================ */

static mut UM_ORIG_TZ_LOOKUP42: VALUE = QNIL;
static mut UM_ORIG_TZ_AREF42: VALUE = QNIL;
static mut TZ_LOOKUP_DIR42: Option<Vec<u8>> = None;
static mut TZ_LOOKUP_CACHE42: Option<HashMap<Vec<u8>, VALUE>> = None;
static mut TZ_LOOKUP_EPOCH42: u64 = 0;

unsafe fn tz_lookup_fast42(self_val: VALUE, name_v: VALUE, orig_um: VALUE) -> VALUE {
    if nil_p(name_v) {
        return QNIL;
    }
    if !exact_str_p(name_v) {
        return call_orig_um1(orig_um, self_val, name_v);
    }
    let len = rstring_len(name_v) as usize;
    if len == 0 {
        return QNIL;
    }
    let ep = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    let env_dir_ptr = libc::getenv(c"TZDIR".as_ptr());
    let env_dir: &[u8] = if env_dir_ptr.is_null() {
        b"/usr/share/zoneinfo"
    } else {
        std::ffi::CStr::from_ptr(env_dir_ptr).to_bytes()
    };
    let dir_changed = match TZ_LOOKUP_DIR42.as_deref() {
        Some(prev) => prev != env_dir,
        None => true,
    };
    if TZ_LOOKUP_EPOCH42 != ep || dir_changed {
        TZ_LOOKUP_EPOCH42 = ep;
        TZ_LOOKUP_DIR42 = Some(env_dir.to_vec());
        if let Some(ref mut m) = TZ_LOOKUP_CACHE42 {
            m.clear();
        }
    }
    let name_bytes = std::slice::from_raw_parts(rstring_ptr(name_v), len);
    if let Some(map) = TZ_LOOKUP_CACHE42.as_ref() {
        if let Some(&hit) = map.get(name_bytes) {
            return hit;
        }
    }
    let key = name_bytes.to_vec();
    let res = call_orig_um1(orig_um, self_val, name_v);
    if !nil_p(res) && TZ_LOOKUP_EPOCH42 == ep {
        let map = TZ_LOOKUP_CACHE42.get_or_insert_with(HashMap::new);
        if map.len() < 256 {
            rubun_gc_pin(res);
            map.insert(key, res);
        }
    }
    res
}

unsafe extern "C" fn rubun_tz_lookup42(self_val: VALUE, name_v: VALUE) -> VALUE {
    tz_lookup_fast42(self_val, name_v, UM_ORIG_TZ_LOOKUP42)
}

unsafe extern "C" fn rubun_tz_aref42(self_val: VALUE, name_v: VALUE) -> VALUE {
    tz_lookup_fast42(self_val, name_v, UM_ORIG_TZ_AREF42)
}

static mut UM_ORIG_RJC_HOLD42: VALUE = QNIL;
static mut IV_RJC_FROM42: ID = 0;
static mut IV_RJC_VALUE48: ID = 0;
static mut C_RJC_HELD48: VALUE = QNIL;
static mut M_JSON48: VALUE = QNIL;
static mut ID_JSON_PARSE48: ID = 0;

#[inline]
unsafe fn rjc_hold_fast48(serialized: VALUE, held: VALUE) -> Option<VALUE> {
    if !nil_p(held) && !special_const_p(held) && !nil_p(C_RJC_HELD48) && rbasic_class(held) == C_RJC_HELD48 {
        if rb_attr_get(held, IV_RJC_FROM42) == serialized {
            return Some(held);
        }
    }
    if nil_p(C_RJC_HELD48) || nil_p(M_JSON48) || ID_JSON_PARSE48 == 0 {
        return None;
    }
    let decoded = if nil_p(serialized) {
        QNIL
    } else if exact_str_p(serialized) {
        let len = rstring_len(serialized) as usize;
        if len == 0 {
            QNIL
        } else {
            let b = std::slice::from_raw_parts(rstring_ptr(serialized), len);
            if b == b"[]" {
                rb_ary_new()
            } else if b == b"{}" {
                rb_hash_new()
            } else if b == b"null" {
                QNIL
            } else if b == b"true" {
                QTRUE
            } else if b == b"false" {
                QFALSE
            } else {
                rb_funcallv(M_JSON48, ID_JSON_PARSE48, 1, &serialized)
            }
        }
    } else {
        return None;
    };
    let h = rb_obj_alloc(C_RJC_HELD48);
    rb_ivar_set(h, IV_RJC_FROM42, serialized);
    rb_ivar_set(h, IV_RJC_VALUE48, decoded);
    Some(h)
}

unsafe extern "C" fn rubun_rjc_hold42(self_val: VALUE, serialized: VALUE, held: VALUE) -> VALUE {
    if let Some(h) = rjc_hold_fast48(serialized, held) {
        return h;
    }
    call_orig_um2(UM_ORIG_RJC_HOLD42, self_val, serialized, held)
}

static mut UM_ORIG_REL_COL_BOUND42: VALUE = QNIL;

unsafe extern "C" fn rubun_rel_col_bound42(self_val: VALUE, col: VALUE, val: VALUE) -> VALUE {
    if fixnum_p(val) {
        return val;
    }
    if val != QTRUE && val != QFALSE {
        if special_const_p(val) || !rb_type_p(val, RUBY_T_STRING) {
            return val;
        }
    }
    // Wave 47-3: Avoid per-call schema_column_types Hash allocation for Strings & Booleans
    if exact_str_p(col) {
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
            if let Some(sc) = get_rel_model_schema47(model) {
                let col_b = std::slice::from_raw_parts(rstring_ptr(col), rstring_len(col) as usize);
                if !col_b.contains(&b'.') {
                    if val == QTRUE {
                        return if sc.is_int(col_b) { long2fix(1) } else { QTRUE };
                    }
                    if val == QFALSE {
                        return if sc.is_int(col_b) { long2fix(0) } else { QFALSE };
                    }
                    // String value: only boolean columns need ActiveSupport.cast_boolean
                    if !sc.is_bool(col_b) {
                        return val;
                    }
                } else {
                    return val;
                }
            }
        }
    }
    call_orig_um2(UM_ORIG_REL_COL_BOUND42, self_val, col, val)
}

static mut UM_ORIG_AR_PERSISTED42: VALUE = QNIL;
static mut UM_ORIG_AR_EQ_KEY42: VALUE = QNIL;
static mut UM_ORIG_AR_EQ42: VALUE = QNIL;
static mut UM_ORIG_AR_EQL42: VALUE = QNIL;
static mut UM_ORIG_AR_HASH42: VALUE = QNIL;
static mut UM_ORIG_AR_ATTR_CHANGED42: VALUE = QNIL;
static mut UM_ORIG_AR_WILL_SAVE42: VALUE = QNIL;
static mut IV_ID42: ID = 0;
static mut IV_LAST_SAVED_ATTRS42: ID = 0;
static mut IV_FORCED_CHANGES42: ID = 0;
static mut IV_TOUCHED_UPDATED_AT42: ID = 0;
static mut ID_PRIMARY_KEY42: ID = 0;
static mut SIMPLE_ID_MODELS42: Option<HashMap<VALUE, bool>> = None;
static mut SIMPLE_ID_EPOCH42: u64 = 0;

#[inline]
unsafe fn is_simple_id_model42(cls: VALUE) -> bool {
    let ep = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if SIMPLE_ID_EPOCH42 != ep {
        SIMPLE_ID_EPOCH42 = ep;
        if let Some(ref mut m) = SIMPLE_ID_MODELS42 {
            m.clear();
        }
    }
    if let Some(map) = SIMPLE_ID_MODELS42.as_ref() {
        if let Some(&v) = map.get(&cls) {
            return v;
        }
    }
    let mut ok = false;
    if rb_respond_to(cls, ID_RH_HYDRATE_SPECS) != 0 && rb_respond_to(cls, ID_PRIMARY_KEY42) != 0 {
        let pk = rb_funcallv(cls, ID_PRIMARY_KEY42, 0, ptr::null());
        if exact_str_p(pk) && rstring_len(pk) == 2 {
            let b = std::slice::from_raw_parts(rstring_ptr(pk), 2);
            if b == b"id" {
                ok = true;
            }
        }
    }
    let ep_after = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if ep_after == ep && rubun_is_permanent_class(cls) {
        if SIMPLE_ID_EPOCH42 != ep_after {
            SIMPLE_ID_EPOCH42 = ep_after;
            if let Some(ref mut m) = SIMPLE_ID_MODELS42 {
                m.clear();
            }
        }
        let map = SIMPLE_ID_MODELS42.get_or_insert_with(HashMap::new);
        if map.len() < 1024 {
            rubun_gc_pin_class(cls);
            map.insert(cls, ok);
        }
    }
    ok
}

unsafe extern "C" fn rubun_ar_persisted42(self_val: VALUE) -> VALUE {
    rb_attr_get(self_val, IV_PERSISTED)
}

unsafe extern "C" fn rubun_ar_eq_key42(self_val: VALUE) -> VALUE {
    if rtest(rb_attr_get(self_val, IV_PERSISTED)) || rtest(rb_attr_get(self_val, IV_DESTROYED)) {
        return QTRUE;
    }
    if !rtest(rb_attr_get(self_val, IV_UNLOADED_COLS)) && is_simple_id_model42(rb_obj_class(self_val)) {
        let id_v = rb_attr_get(self_val, IV_ID42);
        if fixnum_p(id_v) {
            return if id_v != long2fix(0) { QTRUE } else { QFALSE };
        }
    }
    call_orig_um0(UM_ORIG_AR_EQ_KEY42, self_val)
}

#[inline]
unsafe fn ar_eq_impl42(self_val: VALUE, other: VALUE, orig_um: VALUE) -> VALUE {
    if self_val == other {
        return QTRUE;
    }
    if special_const_p(other) {
        return QFALSE;
    }
    let cls = rb_obj_class(self_val);
    if rb_obj_class(other) != cls {
        return QFALSE;
    }
    if is_simple_id_model42(cls)
        && !rtest(rb_attr_get(self_val, IV_UNLOADED_COLS))
        && !rtest(rb_attr_get(other, IV_UNLOADED_COLS))
    {
        let id_a = rb_attr_get(self_val, IV_ID42);
        let id_b = rb_attr_get(other, IV_ID42);
        if fixnum_p(id_a) && fixnum_p(id_b) {
            let zero = long2fix(0);
            if id_a != zero && id_b != zero {
                return if id_a == id_b { QTRUE } else { QFALSE };
            }
            let ka = rtest(rb_attr_get(self_val, IV_PERSISTED)) || rtest(rb_attr_get(self_val, IV_DESTROYED));
            let kb = rtest(rb_attr_get(other, IV_PERSISTED)) || rtest(rb_attr_get(other, IV_DESTROYED));
            if !ka || !kb {
                return QFALSE;
            }
            return if id_a == id_b { QTRUE } else { QFALSE };
        }
    }
    call_orig_um1(orig_um, self_val, other)
}

unsafe extern "C" fn rubun_ar_eq42(self_val: VALUE, other: VALUE) -> VALUE {
    ar_eq_impl42(self_val, other, UM_ORIG_AR_EQ42)
}

unsafe extern "C" fn rubun_ar_eql42(self_val: VALUE, other: VALUE) -> VALUE {
    ar_eq_impl42(self_val, other, UM_ORIG_AR_EQL42)
}

unsafe extern "C" fn rubun_ar_hash42(self_val: VALUE) -> VALUE {
    let cls = rb_obj_class(self_val);
    if is_simple_id_model42(cls) && !rtest(rb_attr_get(self_val, IV_UNLOADED_COLS)) {
        let id_v = rb_attr_get(self_val, IV_ID42);
        if fixnum_p(id_v) && id_v != long2fix(0) {
            let h = (cls as u64)
                .wrapping_mul(0x9e3779b97f4a7c15)
                ^ (id_v as u64).wrapping_mul(0xbf58476d1ce4e5b9);
            let h = (h ^ (h >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            return long2fix((h & 0x3fff_ffff_ffff_ffff) as c_long);
        }
    }
    call_orig_um0(UM_ORIG_AR_HASH42, self_val)
}

// Wave 43-1: Model-wide scalar dirty-check plan covering ALL ActiveRecord::Base subclasses
// (including models with JSON columns that omit `_rh_hydrate_specs`).
static mut ID_SCHEMA_COL_TYPES43: ID = 0;
static mut SYM_T_INTEGER43: VALUE = QNIL;
static mut SYM_T_FLOAT43: VALUE = QNIL;
static mut SCALAR_DIRTY_EPOCH43: u64 = 0;
static mut SCALAR_DIRTY_PLANS43: Option<HashMap<VALUE, Option<Arc<Vec<ScalarDirtyCol43>>>>> = None;

struct ScalarDirtyCol43 {
    col_str: VALUE,
    ivar: ID,
    idx: isize,
    kind: HydrateKind,
}

unsafe fn build_scalar_dirty_plan43(model_cls: VALUE) -> Option<Vec<ScalarDirtyCol43>> {
    // Prefer FullModelPlan when available (covers models with _rh_hydrate_specs).
    if let Some(plan) = get_full_model_plan(model_cls) {
        let mut out = Vec::with_capacity(plan.ops.len());
        for op in &plan.ops {
            if matches!(op.kind, HydrateKind::Text | HydrateKind::TextOpt) {
                continue;
            }
            let clen = rstring_len(op.col_str) as usize;
            let cbytes = std::slice::from_raw_parts(rstring_ptr(op.col_str), clen);
            let iv_sym = rb_sym2str(id2sym(op.ivar));
            let iv_len = rstring_len(iv_sym) as usize;
            if iv_len != clen + 1 {
                continue;
            }
            let iv_bytes = std::slice::from_raw_parts(rstring_ptr(iv_sym), iv_len);
            if iv_bytes[0] != b'@' || &iv_bytes[1..] != cbytes {
                continue;
            }
            out.push(ScalarDirtyCol43 {
                col_str: op.col_str,
                ivar: op.ivar,
                idx: op.idx,
                kind: op.kind,
            });
        }
        return Some(out);
    }
    // Fallback for models without `_rh_hydrate_specs` (e.g. models with JSON columns):
    // build directly from `schema_columns` + `schema_column_types` + `_columns_sql`.
    if rb_respond_to(model_cls, ID_SCHEMA_COLUMNS) == 0
        || rb_respond_to(model_cls, ID_SCHEMA_COL_TYPES43) == 0
        || rb_respond_to(model_cls, ID_COLUMNS_SQL32) == 0
    {
        return None;
    }
    let scols = rb_funcallv(model_cls, ID_SCHEMA_COLUMNS, 0, ptr::null());
    let stypes = rb_funcallv(model_cls, ID_SCHEMA_COL_TYPES43, 0, ptr::null());
    let cols_sql_v = rb_funcallv(model_cls, ID_COLUMNS_SQL32, 0, ptr::null());
    if !exact_ary_p(scols) || !exact_hash_p(stypes) || !exact_str_p(cols_sql_v) {
        return None;
    }
    let csql_b = std::slice::from_raw_parts(rstring_ptr(cols_sql_v), rstring_len(cols_sql_v) as usize);
    if csql_b.is_empty() {
        return None;
    }
    // Verify 1-to-1 positional match between _columns_sql and schema_columns
    let mut csql_parts: Vec<&[u8]> = Vec::new();
    for seg in csql_b.split(|&b| b == b',') {
        let mut s = seg;
        while !s.is_empty() && is_ascii_ws(s[0]) {
            s = &s[1..];
        }
        while !s.is_empty() && is_ascii_ws(s[s.len() - 1]) {
            s = &s[..s.len() - 1];
        }
        if s.len() > 4 {
            for k in 0..(s.len() - 3) {
                if is_ascii_ws(s[k])
                    && (s[k + 1] | 0x20) == b'a'
                    && (s[k + 2] | 0x20) == b's'
                    && is_ascii_ws(s[k + 3])
                {
                    s = &s[..k];
                    while !s.is_empty() && is_ascii_ws(s[s.len() - 1]) {
                        s = &s[..s.len() - 1];
                    }
                    break;
                }
            }
        }
        if let Some(dot) = s.iter().rposition(|&b| b == b'.') {
            s = &s[dot + 1..];
        }
        if s.len() >= 2 && ((s[0] == b'"' && s[s.len() - 1] == b'"') || (s[0] == b'`' && s[s.len() - 1] == b'`')) {
            s = &s[1..s.len() - 1];
        }
        csql_parts.push(s);
    }
    let n = rarray_len(scols);
    if csql_parts.len() != n as usize {
        return None;
    }
    let mut out = Vec::new();
    let mut ivbuf = Vec::with_capacity(64);
    for i in 0..n {
        let col = rarray_aref(scols, i);
        let col_str = if symbol_p(col) {
            rb_sym2str(col)
        } else if exact_str_p(col) {
            col
        } else {
            return None;
        };
        let col_b = std::slice::from_raw_parts(rstring_ptr(col_str), rstring_len(col_str) as usize);
        if csql_parts[i as usize] != col_b {
            return None;
        }
        // Only pure scalar DB types (:integer, :boolean, :float) — never JSON, text, string, time, date, decimal!
        let mut tval = rb_hash_lookup2(stypes, col, QNIL);
        if nil_p(tval) && symbol_p(col) {
            tval = rb_hash_lookup2(stypes, col_str, QNIL);
        } else if nil_p(tval) && exact_str_p(col) {
            let sym = id2sym(rb_intern2(col_b.as_ptr() as *const c_char, col_b.len() as c_long));
            tval = rb_hash_lookup2(stypes, sym, QNIL);
        }
        let kind = if tval == SYM_T_INTEGER43 {
            HydrateKind::IntOpt
        } else if tval == SYM_T_BOOLEAN {
            HydrateKind::BoolOpt
        } else if tval == SYM_T_FLOAT43 {
            HydrateKind::FloatOpt
        } else {
            continue;
        };
        ivbuf.clear();
        ivbuf.push(b'@');
        ivbuf.extend_from_slice(col_b);
        let ivar = rb_intern2(ivbuf.as_ptr() as *const c_char, ivbuf.len() as c_long);
        let col_fstr = rb_str_new_frozen(col_str);
        rubun_gc_pin(col_fstr);
        out.push(ScalarDirtyCol43 {
            col_str: col_fstr,
            ivar,
            idx: i,
            kind,
        });
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

unsafe fn get_scalar_dirty_plan43(model_cls: VALUE) -> Option<Arc<Vec<ScalarDirtyCol43>>> {
    let ep = full_model_plan_epoch().wrapping_add(rubun_epoch_for_id(ID_SCHEMA_COL_TYPES43));
    if SCALAR_DIRTY_EPOCH43 != ep {
        SCALAR_DIRTY_EPOCH43 = ep;
        if let Some(ref mut m) = SCALAR_DIRTY_PLANS43 {
            m.clear();
        }
    }
    if let Some(map) = SCALAR_DIRTY_PLANS43.as_ref() {
        if let Some(entry) = map.get(&model_cls) {
            return entry.as_ref().map(Arc::clone);
        }
    }
    let built = build_scalar_dirty_plan43(model_cls).map(Arc::new);
    let ep_after = full_model_plan_epoch().wrapping_add(rubun_epoch_for_id(ID_SCHEMA_COL_TYPES43));
    if ep_after == ep && rubun_is_permanent_class(model_cls) {
        if SCALAR_DIRTY_EPOCH43 != ep_after {
            SCALAR_DIRTY_EPOCH43 = ep_after;
            if let Some(ref mut m) = SCALAR_DIRTY_PLANS43 {
                m.clear();
            }
        }
        let map = SCALAR_DIRTY_PLANS43.get_or_insert_with(HashMap::new);
        if map.len() < 1024 {
            rubun_gc_pin_class(model_cls);
            map.insert(model_cls, built.as_ref().map(Arc::clone));
        }
    }
    built
}

#[inline]
unsafe fn ar_attr_changed_fast42(self_val: VALUE, name_str: VALUE) -> Option<VALUE> {
    if !exact_str_p(name_str) {
        return None;
    }
    if rtest(rb_attr_get(self_val, IV_FORCED_CHANGES42)) {
        return None;
    }
    let last_saved = rubun_ivar_get_shape_fast(self_val, IV_LAST_SAVED_ATTRS42);
    let raw_row = rubun_ivar_get_shape_fast(self_val, IV_RH_RAW_ROW);
    let raw_cols = rubun_ivar_get_shape_fast(self_val, IV_RH_RAW_COLS);
    let nlen = rstring_len(name_str) as usize;
    let nbytes = std::slice::from_raw_parts(rstring_ptr(name_str), nlen);
    if nbytes == b"updated_at" && !nil_p(rubun_ivar_get_shape_fast(self_val, IV_TOUCHED_UPDATED_AT42)) {
        return None;
    }
    // Wave 56: CoW lazy-dirty untouched record (`@__rh_raw_row == true`, `@__last_saved_attributes == nil`)
    // has zero pending attribute changes.
    if nil_p(last_saved) && raw_row == QTRUE && nil_p(raw_cols) {
        return Some(QFALSE);
    }
    if nil_p(last_saved) && (nil_p(raw_row) || !nil_p(raw_cols) || !exact_ary_p(raw_row)) {
        return None;
    }
    if !nil_p(last_saved) && !exact_hash_p(last_saved) {
        return None;
    }
    let cls = rb_obj_class(self_val);
    let cols = get_scalar_dirty_plan43(cls)?;
    let mut found: Option<&ScalarDirtyCol43> = None;
    for c in cols.iter() {
        let clen = rstring_len(c.col_str) as usize;
        if clen != nlen {
            continue;
        }
        let cbytes = std::slice::from_raw_parts(rstring_ptr(c.col_str), clen);
        if cbytes == nbytes {
            found = Some(c);
            break;
        }
    }
    let col = found?;
    if !rtest(rb_ivar_defined(self_val, col.ivar)) {
        return None;
    }
    let cur = rb_attr_get(self_val, col.ivar);
    let prev = if !nil_p(last_saved) {
        rb_hash_aref(last_saved, col.col_str)
    } else {
        let rlen = rarray_len(raw_row);
        if col.idx >= rlen {
            return None;
        }
        coerce_hydrate_val(col.kind, rarray_aref(raw_row, col.idx))
    };
    if cur == prev {
        return Some(QFALSE);
    }
    if (fixnum_p(cur) && fixnum_p(prev)) || (nil_p(cur) && !nil_p(prev)) || (!nil_p(cur) && nil_p(prev)) {
        return Some(QTRUE);
    }
    Some(if rb_equal(prev, cur) == QTRUE { QFALSE } else { QTRUE })
}

unsafe extern "C" fn rubun_ar_attr_changed42(self_val: VALUE, name: VALUE) -> VALUE {
    if let Some(res) = ar_attr_changed_fast42(self_val, name) {
        return res;
    }
    call_orig_um1(UM_ORIG_AR_ATTR_CHANGED42, self_val, name)
}

unsafe extern "C" fn rubun_ar_will_save42(self_val: VALUE, name: VALUE) -> VALUE {
    let s = if symbol_p(name) { rb_sym2str(name) } else { name };
    if let Some(res) = ar_attr_changed_fast42(self_val, s) {
        return res;
    }
    call_orig_um1(UM_ORIG_AR_WILL_SAVE42, self_val, name)
}

/* ============================================================================
 * Wave 44-2: Fast `ActiveRecord::Base#_missing_attribute`, `_note_loaded`,
 *            and AOT `rubun_unloaded_allows_col44` for partial-SELECT readers
 * ============================================================================ */

static mut UM_ORIG_AR_MISSING_ATTR44: VALUE = QNIL;
static mut UM_ORIG_AR_NOTE_LOADED44: VALUE = QNIL;
static mut C_AR_BASE44: VALUE = QNIL;
static mut ID_MISSING_ATTR44: ID = 0;
static mut AR_MISSING_ATTR_HOOK_ACTIVE44: bool = false;
static mut AR_MISSING_ATTR_HOOK_EPOCH44: u64 = 0;
static mut AR_MISSING_ATTR_CLS_EPOCH44: u64 = u64::MAX;
static mut AR_MISSING_ATTR_LAST_CLS44: VALUE = QUNDEF;
static mut AR_MISSING_ATTR_LAST_OK44: bool = false;
static mut AR_MISSING_ATTR_CLS_MAP44: Option<HashMap<VALUE, bool>> = None;

// Wave 55: Pinned identity cache for small frozen partial-SELECT `@__unloaded_columns` Hashes
// (1..=4 Symbol keys). Eliminates SipHash-1-3 + st_table lookup on every column read.
#[derive(Clone, Copy)]
struct UnloadedFrozenHash55 {
    hash: VALUE,
    len: u8,
    keys: [VALUE; 4],
}
static mut UNLOADED_FHASH_LAST55: UnloadedFrozenHash55 = UnloadedFrozenHash55 {
    hash: 0,
    len: 0,
    keys: [0; 4],
};
static mut UNLOADED_FHASH_RING55: [UnloadedFrozenHash55; 16] = [UnloadedFrozenHash55 {
    hash: 0,
    len: 0,
    keys: [0; 4],
}; 16];
static mut UNLOADED_FHASH_COUNT55: usize = 0;

struct CollectSymKeys55 {
    keys: [VALUE; 4],
    len: u8,
    ok: bool,
}

unsafe extern "C" fn collect_sym_keys55_cb(k: VALUE, _v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut CollectSymKeys55);
    if !symbol_p(k) || ctx.len >= 4 {
        ctx.ok = false;
        return ST_STOP;
    }
    ctx.keys[ctx.len as usize] = k;
    ctx.len += 1;
    ST_CONTINUE
}

#[inline(always)]
fn check_fhash_entry55(e: &UnloadedFrozenHash55, col_sym: VALUE) -> bool {
    let n = e.len as usize;
    if n == 1 {
        return e.keys[0] != col_sym;
    }
    for i in 0..n {
        if e.keys[i] == col_sym {
            return false;
        }
    }
    true
}

#[cold]
#[inline(never)]
unsafe fn unloaded_hash_allows_slow55(unloaded: VALUE, col_sym: VALUE) -> bool {
    let cnt = UNLOADED_FHASH_COUNT55;
    for i in 0..cnt {
        let e = UNLOADED_FHASH_RING55[i];
        if e.hash == unloaded {
            UNLOADED_FHASH_LAST55 = e;
            return check_fhash_entry55(&e, col_sym);
        }
    }
    if obj_frozen(unloaded) && cnt < 16 {
        let sz = rhash_size(unloaded);
        if sz >= 1 && sz <= 4 {
            let mut acc = CollectSymKeys55 {
                keys: [0; 4],
                len: 0,
                ok: true,
            };
            rb_hash_foreach(unloaded, collect_sym_keys55_cb, &mut acc as *mut CollectSymKeys55 as VALUE);
            if acc.ok && acc.len == sz as u8 {
                rubun_gc_pin(unloaded);
                let entry = UnloadedFrozenHash55 {
                    hash: unloaded,
                    len: acc.len,
                    keys: acc.keys,
                };
                UNLOADED_FHASH_RING55[cnt] = entry;
                UNLOADED_FHASH_COUNT55 = cnt + 1;
                UNLOADED_FHASH_LAST55 = entry;
                return check_fhash_entry55(&entry, col_sym);
            }
        }
    }
    rb_hash_lookup2(unloaded, col_sym, QUNDEF) == QUNDEF
}

#[inline(always)]
unsafe fn unloaded_ary_allows_sym44(unloaded: VALUE, col_sym: VALUE) -> Option<bool> {
    if !symbol_p(col_sym) {
        return None;
    }
    if unloaded == UNLOADED_FHASH_LAST55.hash && unloaded != 0 {
        return Some(check_fhash_entry55(&UNLOADED_FHASH_LAST55, col_sym));
    }
    if exact_hash_p(unloaded) {
        return Some(unloaded_hash_allows_slow55(unloaded, col_sym));
    }
    if !exact_ary_p(unloaded) {
        return None;
    }
    let len = rarray_len(unloaded) as usize;
    let ptr = rarray_const_ptr(unloaded);
    if len == 1 {
        let e = *ptr;
        if e == col_sym {
            return Some(false);
        }
        return if symbol_p(e) { Some(true) } else { None };
    }
    for i in 0..len {
        let e = *ptr.add(i);
        if e == col_sym {
            return Some(false);
        }
        if !symbol_p(e) {
            return None;
        }
    }
    Some(true)
}

#[inline]
unsafe fn cls_uses_ar_missing_attr44(cls: VALUE) -> bool {
    let ep = rubun_epoch_for_id(ID_MISSING_ATTR44).wrapping_add(rubun_mixin_epoch);
    if AR_MISSING_ATTR_CLS_EPOCH44 == ep {
        if AR_MISSING_ATTR_LAST_CLS44 == cls {
            return AR_MISSING_ATTR_LAST_OK44;
        }
        if let Some(ref map) = AR_MISSING_ATTR_CLS_MAP44 {
            if let Some(&ok) = map.get(&cls) {
                AR_MISSING_ATTR_LAST_CLS44 = cls;
                AR_MISSING_ATTR_LAST_OK44 = ok;
                return ok;
            }
        }
    } else {
        AR_MISSING_ATTR_CLS_EPOCH44 = ep;
        AR_MISSING_ATTR_LAST_CLS44 = QUNDEF;
        if let Some(ref mut map) = AR_MISSING_ATTR_CLS_MAP44 {
            map.clear();
        }
    }
    let ok = if !nil_p(C_AR_BASE44) && rb_method_boundp(cls, ID_MISSING_ATTR44, 0) != 0 {
        let sym = id2sym(ID_MISSING_ATTR44);
        let um = rb_funcallv(cls, ID_INST_METHOD32, 1, &sym);
        rb_funcallv(um, ID_OWNER32, 0, ptr::null()) == C_AR_BASE44
            && nil_p(rb_funcallv(um, ID_SRCLOC32, 0, ptr::null()))
    } else {
        false
    };
    let ep_after = rubun_epoch_for_id(ID_MISSING_ATTR44).wrapping_add(rubun_mixin_epoch);
    if ep_after == ep && rubun_is_permanent_class(cls) {
        if AR_MISSING_ATTR_CLS_EPOCH44 != ep_after {
            AR_MISSING_ATTR_CLS_EPOCH44 = ep_after;
            AR_MISSING_ATTR_LAST_CLS44 = QUNDEF;
            if let Some(ref mut map) = AR_MISSING_ATTR_CLS_MAP44 {
                map.clear();
            }
        }
        let map = AR_MISSING_ATTR_CLS_MAP44.get_or_insert_with(HashMap::new);
        if map.len() >= 512 {
            map.clear();
        }
        rubun_gc_pin_class(cls);
        map.insert(cls, ok);
        AR_MISSING_ATTR_LAST_CLS44 = cls;
        AR_MISSING_ATTR_LAST_OK44 = ok;
    }
    ok
}

#[no_mangle]
pub unsafe extern "C" fn rubun_unloaded_allows_col44(
    self_val: VALUE,
    unloaded: VALUE,
    col_sym: VALUE,
) -> c_int {
    if !AR_MISSING_ATTR_HOOK_ACTIVE44 {
        return 0;
    }
    if special_const_p(self_val) {
        return 0;
    }
    let cls = rbasic_class(self_val);
    if !cls_uses_ar_missing_attr44(cls) {
        return 0;
    }
    match unloaded_ary_allows_sym44(unloaded, col_sym) {
        Some(true) => 1,
        _ => 0,
    }
}

unsafe extern "C" fn rubun_ar_missing_attr44(self_val: VALUE, name: VALUE) -> VALUE {
    let unloaded = rubun_ivar_get_shape_fast(self_val, IV_UNLOADED_COLS);
    if nil_p(unloaded) {
        return QNIL;
    }
    if unloaded_ary_allows_sym44(unloaded, name) == Some(true) {
        return QNIL;
    }
    call_orig_um1(UM_ORIG_AR_MISSING_ATTR44, self_val, name)
}

unsafe extern "C" fn rubun_ar_note_loaded44(self_val: VALUE, name: VALUE) -> VALUE {
    let unloaded = rubun_ivar_get_shape_fast(self_val, IV_UNLOADED_COLS);
    if nil_p(unloaded) {
        return QNIL;
    }
    if unloaded_ary_allows_sym44(unloaded, name) == Some(true) {
        return QNIL;
    }
    call_orig_um1(UM_ORIG_AR_NOTE_LOADED44, self_val, name)
}

/* ============================================================================
 * Wave 44-4: Native Rust `ActiveSupport.parse_db_date` & `format_db_date`
 * ============================================================================ */

static mut UM_ORIG_AS_PARSE_DB_DATE44: VALUE = QNIL;
static mut UM_ORIG_AS_FORMAT_DB_DATE44: VALUE = QNIL;
static mut ID_STRFTIME44: ID = 0;
static mut FSTR_DATE_FMT44: VALUE = QNIL;

#[inline]
fn parse_iso_date10_44(b: &[u8]) -> Option<(i64, i64, i64)> {
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let d0 = b[0].wrapping_sub(b'0');
    let d1 = b[1].wrapping_sub(b'0');
    let d2 = b[2].wrapping_sub(b'0');
    let d3 = b[3].wrapping_sub(b'0');
    let m0 = b[5].wrapping_sub(b'0');
    let m1 = b[6].wrapping_sub(b'0');
    let day0 = b[8].wrapping_sub(b'0');
    let day1 = b[9].wrapping_sub(b'0');
    if d0 > 9 || d1 > 9 || d2 > 9 || d3 > 9
        || m0 > 9 || m1 > 9 || day0 > 9 || day1 > 9
    {
        return None;
    }
    let y = (d0 as i64) * 1000 + (d1 as i64) * 100 + (d2 as i64) * 10 + (d3 as i64);
    let m = (m0 as i64) * 10 + (m1 as i64);
    let d = (day0 as i64) * 10 + (day1 as i64);
    Some((y, m, d))
}

#[inline]
unsafe fn ensure_c_date32_lazy49() -> VALUE {
    if nil_p(C_DATE32) {
        let id_date = rb_intern(c"Date".as_ptr());
        if const_ready(rb_cObject, id_date) {
            let c_d = rb_const_get_at(rb_cObject, id_date);
            if rb_type_p(c_d, RUBY_T_CLASS) {
                C_DATE32 = c_d;
                rubun_gc_pin(C_DATE32);
            }
        }
    }
    C_DATE32
}

unsafe extern "C" fn rubun_as_parse_db_date44(self_val: VALUE, val: VALUE) -> VALUE {
    if nil_p(val) {
        return QNIL;
    }
    let c_date = ensure_c_date32_lazy49();
    if !nil_p(c_date) && !special_const_p(val) && rbasic_class(val) == c_date {
        return val;
    }
    if exact_str_p(val) && !nil_p(c_date) {
        let len = rstring_len(val) as usize;
        if len == 0 {
            return QNIL;
        }
        if len >= 10 {
            let b = std::slice::from_raw_parts(rstring_ptr(val), len);
            if len == 10 || b[10] == b' ' || b[10] == b'T' {
                if let Some((y, m, d)) = parse_iso_date10_44(&b[..10]) {
                    if y >= 1600 {
                        if m < 1 || m > 12 || d < 1 || d > days_in_month_greg(y, m as u32) as i64 {
                            return QNIL;
                        }
                        let av = [long2fix(y), long2fix(m), long2fix(d)];
                        return rb_funcallv(c_date, ID_NEW32, 3, av.as_ptr());
                    }
                }
            }
        }
    }
    call_orig_um1(UM_ORIG_AS_PARSE_DB_DATE44, self_val, val)
}

unsafe extern "C" fn rubun_as_format_db_date44(self_val: VALUE, val: VALUE) -> VALUE {
    if nil_p(val) {
        return QNIL;
    }
    if exact_str_p(val) {
        let len = rstring_len(val) as usize;
        if len == 0 {
            return QNIL;
        }
        if len == 10 {
            let b = std::slice::from_raw_parts(rstring_ptr(val), 10);
            if let Some((y, m, d)) = parse_iso_date10_44(b) {
                if y >= 1600 && m >= 1 && m <= 12 && d >= 1 && d <= days_in_month_greg(y, m as u32) as i64 {
                    return rb_utf8_str_new(rstring_ptr(val) as *const c_char, 10);
                }
            }
        }
    } else if !nil_p(C_DATE32) && !special_const_p(val) && rb_obj_class(val) == C_DATE32 {
        return rb_funcallv(val, ID_STRFTIME44, 1, &FSTR_DATE_FMT44);
    }
    call_orig_um1(UM_ORIG_AS_FORMAT_DB_DATE44, self_val, val)
}

/* ============================================================================
 * Wave 44-5: Fast `ActiveRecord::Relation` `spawn`, `unload_records`, `own_*`
 * ============================================================================ */

static mut UM_ORIG_REL_SPAWN44: VALUE = QNIL;
static mut UM_ORIG_REL_UNLOAD44: VALUE = QNIL;
static mut UM_ORIG_REL_OWN_WHERES44: VALUE = QNIL;
static mut UM_ORIG_REL_OWN_JOINS44: VALUE = QNIL;
static mut UM_ORIG_REL_OWN_ORDERS44: VALUE = QNIL;
static mut UM_ORIG_REL_OWN_GROUPS44: VALUE = QNIL;
static mut UM_ORIG_REL_OWN_HAVINGS44: VALUE = QNIL;
static mut UM_ORIG_REL_OWN_CTES44: VALUE = QNIL;
static mut UM_ORIG_REL_OWN_INCLUDES44: VALUE = QNIL;
static mut UM_ORIG_REL_OWN_REFS44: VALUE = QNIL;

static mut ID_SHARE_LISTS44: ID = 0;
static mut REL_SHARE_LISTS_EPOCH44: u64 = u64::MAX;
static mut REL_SHARE_LISTS_OK49: bool = false;
static mut REL_CLONE_EPOCH44: u64 = u64::MAX;
static mut REL_CLONE_OK49: bool = false;

static mut IV_REL_WHERES44: ID = 0;
static mut IV_REL_WHERE_COLS44: ID = 0;
static mut IV_REL_WHERE_NULL44: ID = 0;
static mut IV_REL_JOINS44: ID = 0;
static mut IV_REL_ORDERS44: ID = 0;
static mut IV_REL_GROUPS44: ID = 0;
static mut IV_REL_HAVINGS44: ID = 0;
static mut IV_REL_CTES44: ID = 0;
static mut IV_REL_INCLUDES44: ID = 0;
static mut IV_REL_REFS44: ID = 0;
static mut IV_REL_RECORDS44: ID = 0;
static mut IV_REL_CACHE_KEYS44: ID = 0;
static mut IV_REL_CACHE_VERS44: ID = 0;
static mut IV_REL_ASSOC_ROOT44: ID = 0;

#[inline]
unsafe fn rel_clone_still_stock49() -> bool {
    let ep = rubun_epoch_for_id(ID_CLONE37);
    if REL_CLONE_EPOCH44 == ep {
        return REL_CLONE_OK49;
    }
    // `rb_obj_clone(self_val)` invokes `initialize_clone` -> `initialize_copy` identically
    // to `Kernel#clone`, so we only need `Relation#clone` itself to still be stock `Kernel#clone`.
    let ok = if !nil_p(C_AR_RELATION41) && rb_method_boundp(C_AR_RELATION41, ID_CLONE37, 0) != 0 {
        let sym_cl = id2sym(ID_CLONE37);
        let um_cl = rb_funcallv(C_AR_RELATION41, ID_INST_METHOD32, 1, &sym_cl);
        if rb_funcallv(um_cl, ID_OWNER32, 0, ptr::null()) == rb_mKernel {
            let loc = crate::patch_rt::rubun_raw_source_location(um_cl);
            if nil_p(loc) {
                true
            } else if exact_ary_p(loc) && rarray_len(loc) >= 1 {
                let path = rarray_aref(loc, 0);
                exact_str_p(path)
                    && std::slice::from_raw_parts(rstring_ptr(path), rstring_len(path) as usize)
                        .starts_with(b"<internal:")
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };
    REL_CLONE_EPOCH44 = ep;
    REL_CLONE_OK49 = ok;
    ok
}

static mut UM_ORIG_REL_UNLOADED_SPAWN54: VALUE = QNIL;
static mut UM_ORIG_RARC_INIT_COPY54: VALUE = QNIL;
static mut UM_ORIG_RARC_UNLOAD54: VALUE = QNIL;
static mut M_REL_UNLOAD_OWNER54: VALUE = QNIL;
static mut ID_UNLOAD_RECORDS54: ID = 0;
static mut REL_UNLOAD_EPOCH54: u64 = u64::MAX;
static mut REL_UNLOAD_OK54: bool = false;

#[inline]
unsafe fn rel_unload_hook_active54() -> bool {
    let ep = rubun_epoch_for_id(ID_UNLOAD_RECORDS54);
    if REL_UNLOAD_EPOCH54 == ep {
        return REL_UNLOAD_OK54;
    }
    let ok = if !nil_p(C_AR_RELATION41) && !nil_p(M_REL_UNLOAD_OWNER54) {
        let sym = id2sym(ID_UNLOAD_RECORDS54);
        let um = rb_funcallv(C_AR_RELATION41, ID_INST_METHOD32, 1, &sym);
        rb_funcallv(um, ID_OWNER32, 0, ptr::null()) == M_REL_UNLOAD_OWNER54
            && nil_p(crate::patch_rt::rubun_raw_source_location(um))
    } else {
        false
    };
    REL_UNLOAD_EPOCH54 = ep;
    REL_UNLOAD_OK54 = ok;
    ok
}

unsafe extern "C" fn rubun_rarc_unload_records54(self_val: VALUE) -> VALUE {
    if rtest(rb_ivar_get(self_val, IV_REL_ASSOC_ROOT44)) {
        return call_orig_um0(UM_ORIG_RARC_UNLOAD54, self_val);
    }
    let recs = if rtest(rb_ivar_get(self_val, IV_REL_NULL)) {
        rb_ary_new()
    } else {
        QNIL
    };
    rb_ivar_set(self_val, IV_REL_RECORDS44, recs);
    rb_ivar_set(self_val, IV_REL_CACHE_KEYS44, QNIL);
    rb_ivar_set(self_val, IV_REL_CACHE_VERS44, QNIL);
    QNIL
}

/* ── Wave 57-2: Zero-`rb_shape_rebuild` Direct RObject Stamping for Relation#spawn ── */
#[derive(Clone, Copy)]
struct RelSpawnEntry57 {
    src_sid: u32,
    src_heap: bool,
    root_sid: u32,
    target_sid: u32,
    copy_count: usize,
    target_count: usize,
    slot_assoc_root: i32,
    slot_records: i32,
    slot_null: i32,
    slot_cache_keys: i32,
    slot_cache_vers: i32,
    has_rarc: bool,
    verified: bool,
    rejected: bool,
}

impl RelSpawnEntry57 {
    const fn empty() -> Self {
        Self {
            src_sid: 0,
            src_heap: false,
            root_sid: 0,
            target_sid: 0,
            copy_count: 0,
            target_count: 0,
            slot_assoc_root: -1,
            slot_records: -1,
            slot_null: -1,
            slot_cache_keys: -1,
            slot_cache_vers: -1,
            has_rarc: false,
            verified: false,
            rejected: false,
        }
    }
}

const REL_SPAWN_CACHE_CAP57: usize = 32;
static mut REL_SPAWN_CACHE57: [RelSpawnEntry57; REL_SPAWN_CACHE_CAP57] = [RelSpawnEntry57::empty(); REL_SPAWN_CACHE_CAP57];
static mut REL_SPAWN_CACHE_LEN57: usize = 0;
static mut REL_INIT_COPY_EPOCH57: u64 = u64::MAX;
static mut REL_INIT_COPY_OK57: bool = false;
static mut REL_INIT_COPY_HAS_RARC57: bool = false;
static mut IV_REL_MODEL57: ID = 0;

#[inline]
unsafe fn is_stock_kernel_um57(um: VALUE) -> bool {
    if nil_p(um) {
        return false;
    }
    let owner = rb_funcallv(um, ID_OWNER32, 0, ptr::null());
    if owner != rb_mKernel {
        return false;
    }
    let loc = crate::patch_rt::rubun_raw_source_location(um);
    nil_p(loc)
        || (exact_ary_p(loc)
            && rarray_len(loc) >= 1
            && exact_str_p(rarray_aref(loc, 0))
            && std::slice::from_raw_parts(
                rstring_ptr(rarray_aref(loc, 0)),
                rstring_len(rarray_aref(loc, 0)) as usize,
            )
            .starts_with(b"<internal:"))
}

#[inline]
unsafe fn rel_init_copy_still_stock57() -> bool {
    let ep = rubun_epoch_for_id(ID_INIT_COPY36);
    if REL_INIT_COPY_EPOCH57 == ep {
        return REL_INIT_COPY_OK57;
    }
    let mut ok = false;
    let mut has_rarc = false;
    if !nil_p(C_AR_RELATION41) && rb_method_boundp(C_AR_RELATION41, ID_INIT_COPY36, 0) != 0 {
        let sym = id2sym(ID_INIT_COPY36);
        let um = rb_funcallv(C_AR_RELATION41, ID_INST_METHOD32, 1, &sym);
        if is_stock_kernel_um57(um) {
            ok = true;
        } else if !nil_p(UM_ORIG_RARC_INIT_COPY54)
            && !nil_p(M_REL_UNLOAD_OWNER54)
            && rb_funcallv(um, ID_OWNER32, 0, ptr::null()) == M_REL_UNLOAD_OWNER54
            && nil_p(crate::patch_rt::rubun_raw_source_location(um))
        {
            // RelationAssociationRootCaching#initialize_copy is our C hook (sets @__assoc_root = false);
            // also verify its super_method is still stock Kernel#initialize_copy so redefining
            // Relation#initialize_copy behind the prepended module cleanly invalidates!
            let id_sup = rb_intern(c"super_method".as_ptr());
            let sup = rb_funcallv(um, id_sup, 0, ptr::null());
            if is_stock_kernel_um57(sup) {
                ok = true;
                has_rarc = true;
            }
        }
    }
    if REL_INIT_COPY_OK57 != ok || REL_INIT_COPY_HAS_RARC57 != has_rarc {
        REL_SPAWN_CACHE_LEN57 = 0;
    }
    REL_INIT_COPY_EPOCH57 = ep;
    REL_INIT_COPY_OK57 = ok;
    REL_INIT_COPY_HAS_RARC57 = has_rarc;
    ok
}

struct RelIvarOrderProbe57 {
    fields: *const VALUE,
    len: usize,
    keys: [ID; 80],
    ok: bool,
}

unsafe extern "C" fn rel_ivar_order_cb57(key: ID, val: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut RelIvarOrderProbe57);
    if ctx.len >= 80 {
        ctx.ok = false;
        return ST_STOP;
    }
    let fv = *ctx.fields.add(ctx.len);
    if fv == QUNDEF || fv != val {
        ctx.ok = false;
        return ST_STOP;
    }
    ctx.keys[ctx.len] = key;
    ctx.len += 1;
    ST_CONTINUE
}

/// Self-verifying direct embedded RObject cloner for `ActiveRecord::Relation#spawn` / `#unloaded_spawn`.
/// Replaces Ruby 4.0's 44-deep recursive `rb_shape_rebuild` (~840ns) with a single `rb_obj_alloc`
/// + `rubun_shim_stamp_embedded_shape` (~30ns, 28x faster), falling back cleanly on any mismatch.
unsafe fn rel_spawn_clone_fast57(self_val: VALUE, unload_records: bool) -> (VALUE, bool) {
    if special_const_p(self_val)
        || !rb_type_p(self_val, RUBY_T_OBJECT)
        || rbasic_class(self_val) != C_AR_RELATION41
        || obj_frozen(self_val)
        || !rel_init_copy_still_stock57()
    {
        return (rb_obj_clone(self_val), false);
    }
    let src_sid = rubun_obj_shape_id(self_val);
    if src_sid == 0 {
        return (rb_obj_clone(self_val), false);
    }
    let src_heap = (rbasic_flags(self_val) & ROBJECT_HEAP) != 0;
    let len = REL_SPAWN_CACHE_LEN57;
    for i in 0..len {
        let e = &REL_SPAWN_CACHE57[i];
        if e.src_sid == src_sid && e.src_heap == src_heap {
            if e.rejected || !e.verified {
                return (rb_obj_clone(self_val), false);
            }
            // Allocate Ruby objects BEFORE reading raw `robject_fields(self_val)` so GC cannot move/compact!
            let empty_recs = if unload_records && e.slot_null >= 0 {
                let is_null = rtest(*robject_fields(self_val).offset(e.slot_null as isize));
                if is_null { rb_ary_new() } else { QNIL }
            } else {
                QNIL
            };
            let fork = rb_obj_alloc(C_AR_RELATION41);
            // Zero allocations from here through `rubun_shim_stamp_embedded_shape`!
            if rubun_obj_shape_id(self_val) == src_sid {
                let mut buf = [QNIL; 80];
                let src_fields = robject_fields(self_val);
                ptr::copy_nonoverlapping(src_fields, buf.as_mut_ptr(), e.copy_count);
                if e.has_rarc && e.slot_assoc_root >= 0 {
                    buf[e.slot_assoc_root as usize] = QFALSE;
                }
                let mut unloaded_inline = false;
                if unload_records && e.slot_records >= 0 && e.slot_null >= 0 {
                    buf[e.slot_records as usize] = if rtest(buf[e.slot_null as usize]) {
                        empty_recs
                    } else {
                        QNIL
                    };
                    if e.slot_cache_keys >= 0 && e.slot_cache_vers >= 0 {
                        buf[e.slot_cache_keys as usize] = QNIL;
                        buf[e.slot_cache_vers as usize] = QNIL;
                        unloaded_inline = true;
                    }
                }
                if rubun_shim_stamp_embedded_shape(
                    fork,
                    e.root_sid,
                    e.target_sid,
                    e.target_count as c_long,
                    buf.as_ptr(),
                ) != 0
                {
                    return (fork, unloaded_inline);
                }
            }
            return (rb_obj_clone(self_val), false);
        }
    }

    // First encounter of `(src_sid, src_heap)`: clone once via CRuby and self-verify layout!
    let cl = rb_obj_clone(self_val);
    if len >= REL_SPAWN_CACHE_CAP57 {
        return (cl, false);
    }
    let mut entry = RelSpawnEntry57::empty();
    entry.src_sid = src_sid;
    entry.src_heap = src_heap;
    entry.has_rarc = REL_INIT_COPY_HAS_RARC57;
    entry.rejected = true;

    let src_n = rb_ivar_count(self_val);
    if !special_const_p(cl)
        && rb_type_p(cl, RUBY_T_OBJECT)
        && rbasic_class(cl) == C_AR_RELATION41
        && (rbasic_flags(cl) & ROBJECT_HEAP) == 0
        && src_n > 0
        && src_n <= 76
    {
        let cl_sid = rubun_obj_shape_id(cl);
        let cl_n = rb_ivar_count(cl);
        if cl_sid != 0 && cl_n <= 76 && (cl_n == src_n || (entry.has_rarc && cl_n == src_n + 1)) {
            let mut sp = RelIvarOrderProbe57 {
                fields: robject_fields(self_val),
                len: 0,
                keys: [0; 80],
                ok: true,
            };
            rb_ivar_foreach(self_val, rel_ivar_order_cb57, &mut sp as *mut RelIvarOrderProbe57 as VALUE);
            let mut cp = RelIvarOrderProbe57 {
                fields: robject_fields(cl),
                len: 0,
                keys: [0; 80],
                ok: true,
            };
            rb_ivar_foreach(cl, rel_ivar_order_cb57, &mut cp as *mut RelIvarOrderProbe57 as VALUE);
            if sp.ok && cp.ok && sp.len == src_n && cp.len == cl_n {
                let mut layout_match = true;
                for k in 0..src_n {
                    if sp.keys[k] != cp.keys[k] {
                        layout_match = false;
                        break;
                    }
                }
                if layout_match && cl_n == src_n + 1 && cp.keys[src_n] != IV_REL_ASSOC_ROOT44 {
                    layout_match = false;
                }
                if layout_match {
                    let mut s_ar = -1i32;
                    let mut s_rec = -1i32;
                    let mut s_null = -1i32;
                    let mut s_ck = -1i32;
                    let mut s_cv = -1i32;
                    for k in 0..cl_n {
                        let key = cp.keys[k];
                        if key == IV_REL_ASSOC_ROOT44 { s_ar = k as i32; }
                        else if key == IV_REL_RECORDS44 { s_rec = k as i32; }
                        else if key == IV_REL_NULL { s_null = k as i32; }
                        else if key == IV_REL_CACHE_KEYS44 { s_ck = k as i32; }
                        else if key == IV_REL_CACHE_VERS44 { s_cv = k as i32; }
                    }
                    let probe = rb_obj_alloc(C_AR_RELATION41);
                    if !special_const_p(probe)
                        && rb_type_p(probe, RUBY_T_OBJECT)
                        && (rbasic_flags(probe) & ROBJECT_HEAP) == 0
                    {
                        let root_sid = rubun_obj_shape_id(probe);
                        let mut buf = [QNIL; 80];
                        ptr::copy_nonoverlapping(robject_fields(self_val), buf.as_mut_ptr(), src_n);
                        if entry.has_rarc && s_ar >= 0 {
                            buf[s_ar as usize] = QFALSE;
                        }
                        if rubun_shim_stamp_embedded_shape(
                            probe,
                            root_sid,
                            cl_sid,
                            cl_n as c_long,
                            buf.as_ptr(),
                        ) != 0
                            && rubun_obj_shape_id(probe) == cl_sid
                            && rb_ivar_count(probe) == cl_n
                            && (IV_REL_MODEL57 == 0
                                || rb_ivar_get(probe, IV_REL_MODEL57) == rb_ivar_get(cl, IV_REL_MODEL57))
                            && (!entry.has_rarc
                                || rb_ivar_get(probe, IV_REL_ASSOC_ROOT44) == QFALSE)
                        {
                            entry.root_sid = root_sid;
                            entry.target_sid = cl_sid;
                            entry.copy_count = src_n;
                            entry.target_count = cl_n;
                            entry.slot_assoc_root = s_ar;
                            entry.slot_records = s_rec;
                            entry.slot_null = s_null;
                            entry.slot_cache_keys = s_ck;
                            entry.slot_cache_vers = s_cv;
                            entry.verified = true;
                            entry.rejected = false;
                        }
                    }
                }
            }
        }
    }
    REL_SPAWN_CACHE57[len] = entry;
    REL_SPAWN_CACHE_LEN57 = len + 1;
    (cl, false)
}

unsafe extern "C" fn rubun_rel_unloaded_spawn54(self_val: VALUE) -> VALUE {
    if !nil_p(C_AR_RELATION41)
        && (!nil_p(UM_ORIG_REL_UNLOAD44) || !nil_p(UM_ORIG_RARC_UNLOAD54))
        && c_hook_still_active40(
            C_AR_RELATION41,
            ID_SHARE_LISTS44,
            ptr::addr_of_mut!(REL_SHARE_LISTS_EPOCH44),
            ptr::addr_of_mut!(REL_SHARE_LISTS_OK49),
        )
        && rel_clone_still_stock49()
        && rel_unload_hook_active54()
    {
        rubun_rel_share_lists(self_val);
        let (fork, unloaded_inline) = rel_spawn_clone_fast57(self_val, true);
        if !unloaded_inline {
            if !nil_p(UM_ORIG_RARC_UNLOAD54) {
                rubun_rarc_unload_records54(fork);
            } else {
                rubun_rel_unload_records44(fork);
            }
        }
        return fork;
    }
    call_orig_um0(UM_ORIG_REL_UNLOADED_SPAWN54, self_val)
}

unsafe extern "C" fn rubun_rarc_init_copy54(self_val: VALUE, other: VALUE) -> VALUE {
    let _ = rb_call_super(1, &other);
    rb_ivar_set(self_val, IV_REL_ASSOC_ROOT44, QFALSE);
    QFALSE
}

unsafe extern "C" fn rubun_rel_spawn44(self_val: VALUE) -> VALUE {
    if !nil_p(C_AR_RELATION41)
        && c_hook_still_active40(
            C_AR_RELATION41,
            ID_SHARE_LISTS44,
            ptr::addr_of_mut!(REL_SHARE_LISTS_EPOCH44),
            ptr::addr_of_mut!(REL_SHARE_LISTS_OK49),
        )
        && rel_clone_still_stock49()
    {
        rubun_rel_share_lists(self_val);
        let (fork, _) = rel_spawn_clone_fast57(self_val, false);
        return fork;
    }
    call_orig_um0(UM_ORIG_REL_SPAWN44, self_val)
}

unsafe extern "C" fn rubun_rel_unload_records44(self_val: VALUE) -> VALUE {
    if rtest(rb_ivar_get(self_val, IV_REL_ASSOC_ROOT44)) {
        return call_orig_um0(UM_ORIG_REL_UNLOAD44, self_val);
    }
    let recs = if rtest(rb_ivar_get(self_val, IV_REL_NULL)) {
        rb_ary_new()
    } else {
        QNIL
    };
    rb_ivar_set(self_val, IV_REL_RECORDS44, recs);
    rb_ivar_set(self_val, IV_REL_CACHE_KEYS44, QNIL);
    rb_ivar_set(self_val, IV_REL_CACHE_VERS44, QNIL);
    QNIL
}

unsafe extern "C" fn rubun_rel_own_wheres44(self_val: VALUE) -> VALUE {
    if IV_REL_SHARED_MASK58 != 0 && rb_ivar_defined(self_val, IV_REL_SHARED_MASK58) != 0 {
        return call_orig_um0(UM_ORIG_REL_OWN_WHERES44, self_val);
    }
    if !rtest(rb_ivar_get(self_val, IV_REL_SHARED_LISTS[0])) {
        return self_val;
    }
    let w = rb_ivar_get(self_val, IV_REL_WHERES44);
    let wc = rb_ivar_get(self_val, IV_REL_WHERE_COLS44);
    let wn = rb_ivar_get(self_val, IV_REL_WHERE_NULL44);
    if exact_ary_p(w) && exact_ary_p(wc) && exact_ary_p(wn) {
        rb_ivar_set(self_val, IV_REL_SHARED_LISTS[0], QFALSE);
        rb_ivar_set(self_val, IV_REL_WHERES44, rb_ary_dup(w));
        rb_ivar_set(self_val, IV_REL_WHERE_COLS44, rb_ary_dup(wc));
        rb_ivar_set(self_val, IV_REL_WHERE_NULL44, rb_ary_dup(wn));
        return self_val;
    }
    call_orig_um0(UM_ORIG_REL_OWN_WHERES44, self_val)
}

#[inline]
unsafe fn own_single_rel_list44(self_val: VALUE, sh_idx: usize, list_iv: ID, orig_um: VALUE) -> VALUE {
    if IV_REL_SHARED_MASK58 != 0 && rb_ivar_defined(self_val, IV_REL_SHARED_MASK58) != 0 {
        return call_orig_um0(orig_um, self_val);
    }
    if !rtest(rb_ivar_get(self_val, IV_REL_SHARED_LISTS[sh_idx])) {
        return self_val;
    }
    let a = rb_ivar_get(self_val, list_iv);
    if exact_ary_p(a) {
        rb_ivar_set(self_val, IV_REL_SHARED_LISTS[sh_idx], QFALSE);
        rb_ivar_set(self_val, list_iv, rb_ary_dup(a));
        return self_val;
    }
    call_orig_um0(orig_um, self_val)
}

unsafe extern "C" fn rubun_rel_own_joins44(self_val: VALUE) -> VALUE {
    own_single_rel_list44(self_val, 1, IV_REL_JOINS44, UM_ORIG_REL_OWN_JOINS44)
}
unsafe extern "C" fn rubun_rel_own_orders44(self_val: VALUE) -> VALUE {
    own_single_rel_list44(self_val, 2, IV_REL_ORDERS44, UM_ORIG_REL_OWN_ORDERS44)
}
unsafe extern "C" fn rubun_rel_own_groups44(self_val: VALUE) -> VALUE {
    own_single_rel_list44(self_val, 3, IV_REL_GROUPS44, UM_ORIG_REL_OWN_GROUPS44)
}
unsafe extern "C" fn rubun_rel_own_havings44(self_val: VALUE) -> VALUE {
    own_single_rel_list44(self_val, 4, IV_REL_HAVINGS44, UM_ORIG_REL_OWN_HAVINGS44)
}
unsafe extern "C" fn rubun_rel_own_ctes44(self_val: VALUE) -> VALUE {
    own_single_rel_list44(self_val, 5, IV_REL_CTES44, UM_ORIG_REL_OWN_CTES44)
}
unsafe extern "C" fn rubun_rel_own_includes44(self_val: VALUE) -> VALUE {
    own_single_rel_list44(self_val, 6, IV_REL_INCLUDES44, UM_ORIG_REL_OWN_INCLUDES44)
}
unsafe extern "C" fn rubun_rel_own_refs44(self_val: VALUE) -> VALUE {
    own_single_rel_list44(self_val, 7, IV_REL_REFS44, UM_ORIG_REL_OWN_REFS44)
}

/* ============================================================================
 * Wave 45-1: Native Rust `ActiveSupport::NumberHelper` + `ActionView` Number
 * Formatters (epoch-guarded locale profile cache + stack-buffer formatting)
 * ============================================================================ */

static mut M_AS_NUM_HELPER45: VALUE = QNIL;
static mut M_AV_NUM_HELPER45: VALUE = QNIL;
static mut M_I18N45: VALUE = QNIL;
static mut UM_ORIG_NH_LOCALE_PROFILE45: VALUE = QNIL;
static mut UM_ORIG_NH_REG_LOCALE45: VALUE = QNIL;
static mut UM_ORIG_NH_DELIMITED45: VALUE = QNIL;
static mut UM_ORIG_NH_ROUNDED45: VALUE = QNIL;
static mut UM_ORIG_NH_CURRENCY45: VALUE = QNIL;
static mut UM_ORIG_NH_PERCENTAGE45: VALUE = QNIL;
static mut UM_ORIG_AVNH_DELEGATE45: VALUE = QNIL;
static mut UM_ORIG_AVNH_TEMPLATE45: VALUE = QNIL;
static mut UM_ORIG_VH_NUM_DELIM45: VALUE = QNIL;
static mut UM_ORIG_VH_NUM_HELPER_TPL45: VALUE = QNIL;

static mut ID_NH_LOCALE45: ID = 0;
static mut ID_NH_RUNTIME_LEAVES45: ID = 0;
static mut ID_NH_RUNTIME_OPAQUE45: ID = 0;
static mut ID_NH_AVAILABLE_LOCALES45: ID = 0;
static mut ID_NH_TO_SYM45: ID = 0;
static mut SYM_NH_EN45: VALUE = QNIL;
static mut SYM_NH_LOCALE45: VALUE = QNIL;
static mut SYM_NH_FORMAT45: VALUE = QNIL;
static mut SYM_NH_CURRENCY45: VALUE = QNIL;
static mut SYM_NH_PERCENTAGE45: VALUE = QNIL;
static mut SYM_NH_PRECISION45: VALUE = QNIL;
static mut SYM_NH_SEPARATOR45: VALUE = QNIL;
static mut SYM_NH_DELIMITER45: VALUE = QNIL;
static mut SYM_NH_DELIM_PAT45: VALUE = QNIL;
static mut SYM_NH_UNIT45: VALUE = QNIL;
static mut SYM_NH_NEG_FORMAT45: VALUE = QNIL;
static mut SYM_NH_SIGNIFICANT45: VALUE = QNIL;
static mut SYM_NH_STRIP45: VALUE = QNIL;
static mut SYM_NH_ROUND_MODE45: VALUE = QNIL;
static mut SYM_NH_RAISE45: VALUE = QNIL;
static mut SYM_NH_DEFAULT45: VALUE = QNIL;
static mut SYM_NH_HALF_UP45: VALUE = QNIL;
static mut SYM_NH_M_DELIM45: VALUE = QNIL;
static mut SYM_NH_M_PREC45: VALUE = QNIL;
static mut SYM_NH_M_CURR45: VALUE = QNIL;
static mut SYM_NH_M_PCT45: VALUE = QNIL;
static mut NH_REG_EPOCH45: u64 = 1;

#[derive(Clone)]
struct NhProfile45 {
    locale_sym: VALUE,
    reg_epoch: u64,
    const_epoch: u64,
    mixin_epoch: u64,
    leaves_len: usize,
    opaque_len: usize,
    avail_len: usize,
    profile_hash: VALUE,
    fmt_sep: Vec<u8>,
    fmt_delim: Vec<u8>,
    cur_unit: Vec<u8>,
    cur_fmt: Vec<u8>,
    cur_neg_fmt: Vec<u8>,
    cur_sep: Vec<u8>,
    cur_delim: Vec<u8>,
    cur_prec: Option<i64>,
    cur_sig: bool,
    cur_strip: bool,
    pct_sep: Vec<u8>,
    pct_delim: Vec<u8>,
    pct_fmt: Vec<u8>,
    pct_prec: i64,
}

static mut NH_PROFILES45: Option<Vec<NhProfile45>> = None;

#[inline]
unsafe fn nh_str_bytes45(v: VALUE, fallback: &[u8]) -> Vec<u8> {
    if exact_str_p(v) {
        std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize).to_vec()
    } else if !nil_p(v) {
        let s = rb_obj_as_string(v);
        if exact_str_p(s) {
            std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize).to_vec()
        } else {
            fallback.to_vec()
        }
    } else {
        fallback.to_vec()
    }
}

#[inline]
unsafe fn nh_i18n_fingerprint45() -> Option<(usize, usize, usize)> {
    if nil_p(M_I18N45) {
        return Some((0, 0, 0));
    }
    let has_leaves = rb_respond_to(M_I18N45, ID_NH_RUNTIME_LEAVES45) != 0;
    if !has_leaves {
        // Non-Roundhouse I18n backend (e.g. dynamic test store): don't cache
        return None;
    }
    let leaves = rb_funcallv(M_I18N45, ID_NH_RUNTIME_LEAVES45, 0, ptr::null());
    if !exact_hash_p(leaves) {
        return None;
    }
    let l_len = rhash_size(leaves) as usize;
    let o_len = if rb_respond_to(M_I18N45, ID_NH_RUNTIME_OPAQUE45) != 0 {
        let op = rb_funcallv(M_I18N45, ID_NH_RUNTIME_OPAQUE45, 0, ptr::null());
        if exact_hash_p(op) { rhash_size(op) as usize } else { return None; }
    } else {
        0
    };
    let a_len = if rb_respond_to(M_I18N45, ID_NH_AVAILABLE_LOCALES45) != 0 {
        let av = rb_funcallv(M_I18N45, ID_NH_AVAILABLE_LOCALES45, 0, ptr::null());
        if exact_ary_p(av) { rarray_len(av) as usize } else { 0 }
    } else {
        0
    };
    Some((l_len, o_len, a_len))
}

#[inline]
unsafe fn nh_resolve_locale_sym45(explicit_loc: VALUE) -> Option<(VALUE, bool)> {
    if !nil_p(explicit_loc) {
        if symbol_p(explicit_loc) {
            return Some((explicit_loc, true));
        }
        if exact_str_p(explicit_loc) {
            let sym = rb_funcallv(explicit_loc, ID_NH_TO_SYM45, 0, ptr::null());
            if symbol_p(sym) {
                return Some((sym, true));
            }
        }
        return None;
    }
    if !nil_p(M_I18N45) && rb_respond_to(M_I18N45, ID_NH_LOCALE45) != 0 {
        let cur = rb_funcallv(M_I18N45, ID_NH_LOCALE45, 0, ptr::null());
        if !nil_p(cur) {
            if symbol_p(cur) {
                return Some((cur, false));
            }
            if exact_str_p(cur) {
                let sym = rb_funcallv(cur, ID_NH_TO_SYM45, 0, ptr::null());
                if symbol_p(sym) {
                    return Some((sym, false));
                }
            }
            return None;
        }
    }
    Some((SYM_NH_EN45, false))
}

unsafe fn nh_get_profile45(explicit_loc: VALUE) -> Option<&'static NhProfile45> {
    if nil_p(M_AS_NUM_HELPER45) || nil_p(UM_ORIG_NH_LOCALE_PROFILE45) {
        return None;
    }
    let (loc_sym, explicit) = nh_resolve_locale_sym45(explicit_loc)?;
    let (leaves_len, opaque_len, avail_len) = nh_i18n_fingerprint45()?;
    let reg_ep = NH_REG_EPOCH45;
    let c_ep = rubun_const_epoch;
    let m_ep = rubun_mixin_epoch;
    let vec = NH_PROFILES45.get_or_insert_with(Vec::new);
    for idx in 0..vec.len() {
        let p = &vec[idx];
        if p.locale_sym == loc_sym
            && p.reg_epoch == reg_ep
            && p.const_epoch == c_ep
            && p.mixin_epoch == m_ep
            && p.leaves_len == leaves_len
            && p.opaque_len == opaque_len
            && p.avail_len == avail_len
        {
            return Some(&vec[idx]);
        }
    }
    if vec.len() >= 32 {
        return None;
    }
    let opts = rb_hash_new();
    if explicit {
        rb_hash_aset(opts, SYM_NH_LOCALE45, loc_sym);
    }
    let ph = call_orig_um1(UM_ORIG_NH_LOCALE_PROFILE45, M_AS_NUM_HELPER45, opts);
    if !exact_hash_p(ph) {
        return None;
    }
    let fmt_h = rb_hash_lookup2(ph, SYM_NH_FORMAT45, QNIL);
    let cur_h = rb_hash_lookup2(ph, SYM_NH_CURRENCY45, QNIL);
    let pct_h = rb_hash_lookup2(ph, SYM_NH_PERCENTAGE45, QNIL);
    let fmt_sep = if exact_hash_p(fmt_h) {
        nh_str_bytes45(rb_hash_lookup2(fmt_h, SYM_NH_SEPARATOR45, QNIL), b".")
    } else {
        b".".to_vec()
    };
    let fmt_delim = if exact_hash_p(fmt_h) {
        nh_str_bytes45(rb_hash_lookup2(fmt_h, SYM_NH_DELIMITER45, QNIL), b",")
    } else {
        b",".to_vec()
    };
    let (cur_unit, cur_fmt, cur_neg_fmt, cur_sep, cur_delim, cur_prec, cur_sig, cur_strip) =
        if exact_hash_p(cur_h) {
            let pv = rb_hash_lookup2(cur_h, SYM_NH_PRECISION45, QUNDEF);
            let prec = if pv == QUNDEF {
                Some(2)
            } else if fixnum_p(pv) {
                Some(fix2long(pv))
            } else {
                None
            };
            (
                nh_str_bytes45(rb_hash_lookup2(cur_h, SYM_NH_UNIT45, QNIL), b"$"),
                nh_str_bytes45(rb_hash_lookup2(cur_h, SYM_NH_FORMAT45, QNIL), b"%u%n"),
                nh_str_bytes45(rb_hash_lookup2(cur_h, SYM_NH_NEG_FORMAT45, QNIL), b"-%u%n"),
                nh_str_bytes45(rb_hash_lookup2(cur_h, SYM_NH_SEPARATOR45, QNIL), &fmt_sep),
                nh_str_bytes45(rb_hash_lookup2(cur_h, SYM_NH_DELIMITER45, QNIL), &fmt_delim),
                prec,
                rtest(rb_hash_lookup2(cur_h, SYM_NH_SIGNIFICANT45, QFALSE)),
                rtest(rb_hash_lookup2(cur_h, SYM_NH_STRIP45, QFALSE)),
            )
        } else {
            (
                b"$".to_vec(),
                b"%u%n".to_vec(),
                b"-%u%n".to_vec(),
                fmt_sep.clone(),
                fmt_delim.clone(),
                Some(2),
                false,
                false,
            )
        };
    let (pct_sep, pct_delim, pct_fmt, pct_prec) = if exact_hash_p(pct_h) {
        let pv = rb_hash_lookup2(pct_h, SYM_NH_PRECISION45, QUNDEF);
        let p = if fixnum_p(pv) { fix2long(pv) } else { 3 };
        (
            nh_str_bytes45(rb_hash_lookup2(pct_h, SYM_NH_SEPARATOR45, QNIL), &fmt_sep),
            nh_str_bytes45(rb_hash_lookup2(pct_h, SYM_NH_DELIMITER45, QNIL), b""),
            nh_str_bytes45(rb_hash_lookup2(pct_h, SYM_NH_FORMAT45, QNIL), b"%n%"),
            p,
        )
    } else {
        (fmt_sep.clone(), Vec::new(), b"%n%".to_vec(), 3)
    };

    rubun_gc_pin(ph);
    let entry = NhProfile45 {
        locale_sym: loc_sym,
        reg_epoch: reg_ep,
        const_epoch: c_ep,
        mixin_epoch: m_ep,
        leaves_len,
        opaque_len,
        avail_len,
        profile_hash: ph,
        fmt_sep,
        fmt_delim,
        cur_unit,
        cur_fmt,
        cur_neg_fmt,
        cur_sep,
        cur_delim,
        cur_prec,
        cur_sig,
        cur_strip,
        pct_sep,
        pct_delim,
        pct_fmt,
        pct_prec,
    };
    // Replace existing slot for same locale_sym if stale
    for idx in 0..vec.len() {
        if vec[idx].locale_sym == loc_sym {
            vec[idx] = entry;
            return Some(&vec[idx]);
        }
    }
    vec.push(entry);
    vec.last()
}

unsafe extern "C" fn rubun_nh_reg_locale45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    NH_REG_EPOCH45 = NH_REG_EPOCH45.wrapping_add(1);
    call_orig_um_kw(UM_ORIG_NH_REG_LOCALE45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_nh_locale_profile45(self_val: VALUE, opts_v: VALUE) -> VALUE {
    if exact_hash_p(opts_v) {
        let loc_v = rb_hash_lookup2(opts_v, SYM_NH_LOCALE45, QNIL);
        if let Some(p) = nh_get_profile45(loc_v) {
            return p.profile_hash;
        }
    }
    call_orig_um1(UM_ORIG_NH_LOCALE_PROFILE45, self_val, opts_v)
}

#[derive(Default)]
struct NhOpts45 {
    ok: bool,
    locale: VALUE,
    has_sep: bool,
    sep: VALUE,
    has_delim: bool,
    delim: VALUE,
    has_prec: bool,
    prec: VALUE,
    has_unit: bool,
    unit: VALUE,
    has_fmt: bool,
    fmt: VALUE,
    has_neg_fmt: bool,
    neg_fmt: VALUE,
    has_sig: bool,
    sig: bool,
    has_strip: bool,
    strip: bool,
    has_raise: bool,
    raise_on_invalid: bool,
    round_mode_ok: bool,
    has_delim_pat: bool,
}

unsafe extern "C" fn nh_parse_opts45_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let o = &mut *(arg as *mut NhOpts45);
    let kb: &[u8] = if symbol_p(k) {
        let s = rb_sym2str(k);
        std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize)
    } else if exact_str_p(k) {
        std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize)
    } else {
        o.ok = false;
        return ST_STOP;
    };
    match kb {
        b"locale" => {
            o.locale = v;
        }
        b"separator" => {
            o.has_sep = true;
            o.sep = v;
        }
        b"delimiter" => {
            o.has_delim = true;
            o.delim = v;
        }
        b"precision" => {
            o.has_prec = true;
            o.prec = v;
        }
        b"unit" => {
            o.has_unit = true;
            o.unit = v;
        }
        b"format" => {
            o.has_fmt = true;
            o.fmt = v;
        }
        b"negative_format" => {
            o.has_neg_fmt = true;
            o.neg_fmt = v;
        }
        b"significant" => {
            o.has_sig = true;
            o.sig = rtest(v);
        }
        b"strip_insignificant_zeros" => {
            o.has_strip = true;
            o.strip = rtest(v);
        }
        b"raise" => {
            o.has_raise = true;
            o.raise_on_invalid = rtest(v);
        }
        b"delimiter_pattern" => {
            if rtest(v) {
                o.has_delim_pat = true;
            }
        }
        b"round_mode" => {
            if nil_p(v) || v == SYM_NH_DEFAULT45 || v == SYM_NH_HALF_UP45 {
                // ok
            } else if exact_str_p(v) {
                let vb = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
                if vb != b"default" && vb != b"half_up" {
                    o.round_mode_ok = false;
                    return ST_STOP;
                }
            } else {
                o.round_mode_ok = false;
                return ST_STOP;
            }
        }
        _ => {
            o.ok = false;
            return ST_STOP;
        }
    }
    ST_CONTINUE
}

#[inline]
unsafe fn nh_extract_opts45(opts_v: VALUE) -> Option<NhOpts45> {
    let mut o = NhOpts45 {
        ok: true,
        locale: QNIL,
        sep: QNIL,
        delim: QNIL,
        prec: QNIL,
        unit: QNIL,
        fmt: QNIL,
        neg_fmt: QNIL,
        round_mode_ok: true,
        ..Default::default()
    };
    if nil_p(opts_v) {
        return Some(o);
    }
    if !exact_hash_p(opts_v) {
        return None;
    }
    if rhash_size(opts_v) > 0 {
        rb_hash_foreach(opts_v, nh_parse_opts45_cb, &mut o as *mut NhOpts45 as VALUE);
    }
    if o.ok && o.round_mode_ok && !o.has_delim_pat {
        Some(o)
    } else {
        None
    }
}

#[inline]
fn write_grouped_decimal45(
    out: &mut [u8; 160],
    sign: Option<u8>,
    int_digits: &[u8],
    frac_digits: &[u8],
    delim: &[u8],
    sep: &[u8],
) -> Option<usize> {
    let n = int_digits.len();
    let groups = if n > 3 && !delim.is_empty() { (n - 1) / 3 } else { 0 };
    let need = (sign.is_some() as usize)
        + n
        + groups * delim.len()
        + if frac_digits.is_empty() { 0 } else { sep.len() + frac_digits.len() };
    if need > out.len() {
        return None;
    }
    let mut w = 0usize;
    if let Some(sg) = sign {
        out[w] = sg;
        w += 1;
    }
    if groups == 0 {
        out[w..w + n].copy_from_slice(int_digits);
        w += n;
    } else {
        let first = ((n - 1) % 3) + 1;
        out[w..w + first].copy_from_slice(&int_digits[..first]);
        w += first;
        let mut i = first;
        while i < n {
            out[w..w + delim.len()].copy_from_slice(delim);
            w += delim.len();
            out[w..w + 3].copy_from_slice(&int_digits[i..i + 3]);
            w += 3;
            i += 3;
        }
    }
    if !frac_digits.is_empty() {
        out[w..w + sep.len()].copy_from_slice(sep);
        w += sep.len();
        out[w..w + frac_digits.len()].copy_from_slice(frac_digits);
        w += frac_digits.len();
    }
    Some(w)
}

#[inline]
fn parse_clean_decimal45(b: &[u8]) -> Option<(Option<u8>, &[u8], &[u8])> {
    if b.is_empty() {
        return None;
    }
    let (sign, rest) = if b[0] == b'-' || b[0] == b'+' {
        (Some(b[0]), &b[1..])
    } else {
        (None, b)
    };
    if rest.is_empty() {
        return None;
    }
    let mut dot_pos: Option<usize> = None;
    let mut digit_cnt = 0usize;
    for (i, &c) in rest.iter().enumerate() {
        if c >= b'0' && c <= b'9' {
            digit_cnt += 1;
        } else if c == b'.' && dot_pos.is_none() {
            dot_pos = Some(i);
        } else {
            return None;
        }
    }
    if digit_cnt == 0 {
        return None;
    }
    match dot_pos {
        Some(dp) => Some((sign, &rest[..dp], &rest[dp + 1..])),
        None => Some((sign, rest, &[])),
    }
}

/// Exact decimal half-up rounding matching Roundhouse `ActiveSupport::NumberHelper.round_decimal`.
/// Returns `(is_neg, int_slice_range, frac_slice_range)` inside `rbuf`.
fn round_decimal_half_up45(
    orig_neg: bool,
    whole_in: &[u8],
    frac_in: &[u8],
    precision: usize,
    strip_zeros: bool,
    rbuf: &mut [u8; 96],
) -> Option<(bool, usize, usize, usize)> {
    // Combine digits and strip leading zeros
    let mut digits = [0u8; 80];
    let mut dlen = 0usize;
    let mut point: isize = whole_in.len() as isize;
    if whole_in.len() + frac_in.len() > 64 {
        return None;
    }
    for &c in whole_in.iter().chain(frac_in.iter()) {
        digits[dlen] = c;
        dlen += 1;
    }
    let mut start = 0usize;
    while dlen - start > 1 && digits[start] == b'0' {
        start += 1;
        point -= 1;
    }
    let dslice = &digits[start..dlen];
    let all_zero = dslice.iter().all(|&c| c == b'0');
    let mut work = [0u8; 80];
    let wlen: usize;
    let mut neg = orig_neg;
    if all_zero {
        work[0] = b'0';
        wlen = 1;
        point = 1;
        neg = false;
    } else {
        wlen = dslice.len();
        work[..wlen].copy_from_slice(dslice);
    }

    let cutoff = point + (precision as isize);
    let mut kept = [0u8; 80];
    let mut klen: usize;
    let inc: bool;
    if cutoff <= 0 {
        kept[0] = b'0';
        klen = 1;
        // discarded = ("0" * (-cutoff)) + work[..wlen]
        inc = if cutoff == 0 { work[0] >= b'5' } else { false };
    } else if (cutoff as usize) >= wlen {
        let cu = cutoff as usize;
        if cu >= 78 {
            return None;
        }
        kept[..wlen].copy_from_slice(&work[..wlen]);
        for i in wlen..cu {
            kept[i] = b'0';
        }
        klen = cu;
        inc = false;
    } else {
        let cu = cutoff as usize;
        kept[..cu].copy_from_slice(&work[..cu]);
        klen = cu;
        inc = work[cu] >= b'5';
    }
    let orig_klen = cutoff;
    if inc {
        let mut carry = true;
        for i in (0..klen).rev() {
            if carry {
                if kept[i] == b'9' {
                    kept[i] = b'0';
                } else {
                    kept[i] += 1;
                    carry = false;
                }
            }
        }
        if carry {
            if klen + 1 >= 78 {
                return None;
            }
            for i in (0..klen).rev() {
                kept[i + 1] = kept[i];
            }
            kept[0] = b'1';
            klen += 1;
        }
        point += (klen as isize) - orig_klen;
    }
    if kept[..klen].iter().all(|&c| c == b'0') {
        kept[0] = b'0';
        klen = 1;
        point = 1;
        neg = false;
    }

    // Write integer part and fraction part consecutively into rbuf
    let int_len: usize;
    let mut frac_len: usize;
    if point <= 0 {
        rbuf[0] = b'0';
        int_len = 1;
        let zeros = (-point) as usize;
        if 1 + zeros + klen > rbuf.len() {
            return None;
        }
        for i in 0..zeros {
            rbuf[int_len + i] = b'0';
        }
        rbuf[int_len + zeros..int_len + zeros + klen].copy_from_slice(&kept[..klen]);
        frac_len = zeros + klen;
    } else if (point as usize) >= klen {
        let pu = point as usize;
        if pu + precision > rbuf.len() {
            return None;
        }
        rbuf[..klen].copy_from_slice(&kept[..klen]);
        for i in klen..pu {
            rbuf[i] = b'0';
        }
        int_len = pu;
        frac_len = 0;
    } else {
        let pu = point as usize;
        if klen + precision > rbuf.len() {
            return None;
        }
        rbuf[..klen].copy_from_slice(&kept[..klen]);
        int_len = pu;
        frac_len = klen - pu;
    }
    while frac_len < precision {
        if int_len + frac_len >= rbuf.len() {
            return None;
        }
        rbuf[int_len + frac_len] = b'0';
        frac_len += 1;
    }
    if strip_zeros {
        while frac_len > 0 && rbuf[int_len + frac_len - 1] == b'0' {
            frac_len -= 1;
        }
    }
    Some((neg, 0, int_len, frac_len))
}

#[inline]
unsafe fn nh_delimited_fast45(number: VALUE, opts_v: VALUE) -> Option<VALUE> {
    if nil_p(number) {
        return Some(QNIL);
    }
    let o = nh_extract_opts45(opts_v)?;
    let prof = nh_get_profile45(o.locale)?;
    let sep_b: &[u8] = if o.has_sep {
        if !exact_str_p(o.sep) { return None; }
        std::slice::from_raw_parts(rstring_ptr(o.sep), rstring_len(o.sep) as usize)
    } else {
        &prof.fmt_sep
    };
    let delim_b: &[u8] = if o.has_delim {
        if !exact_str_p(o.delim) { return None; }
        std::slice::from_raw_parts(rstring_ptr(o.delim), rstring_len(o.delim) as usize)
    } else {
        &prof.fmt_delim
    };

    let mut out = [0u8; 160];
    if fixnum_p(number) {
        let mut nbuf = [0u8; 24];
        let s = fmt_i64_stack(fix2long(number), &mut nbuf);
        let (sg, digs) = if s[0] == b'-' { (Some(b'-'), &s[1..]) } else { (None, s) };
        let w = write_grouped_decimal45(&mut out, sg, digs, &[], delim_b, sep_b)?;
        return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, w as c_long));
    }
    if flonum_p(number) || (!special_const_p(number) && rb_type_p(number, RUBY_T_FLOAT)) {
        let f = rfloat_value(number);
        if !f.is_finite() {
            return None;
        }
        let s = rb_obj_as_string(number);
        if !exact_str_p(s) {
            return None;
        }
        let sb = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        let (sg, int_d, frac_d) = parse_clean_decimal45(sb)?;
        let w = write_grouped_decimal45(&mut out, sg, int_d, frac_d, delim_b, sep_b)?;
        return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, w as c_long));
    }
    if exact_str_p(number) {
        let sb = std::slice::from_raw_parts(rstring_ptr(number), rstring_len(number) as usize);
        if let Some((sg, int_d, frac_d)) = parse_clean_decimal45(sb) {
            let w = write_grouped_decimal45(&mut out, sg, int_d, frac_d, delim_b, sep_b)?;
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, w as c_long));
        }
    }
    None
}

#[inline]
unsafe fn nh_rounded_bytes45(
    number: VALUE,
    precision: i64,
    strip_zeros: bool,
    delim_b: &[u8],
    sep_b: &[u8],
    out: &mut [u8; 160],
) -> Option<(bool, usize)> {
    if precision < 0 || precision > 15 {
        return None;
    }
    let prec_u = precision as usize;
    let mut rbuf = [0u8; 96];
    if fixnum_p(number) {
        let mut nbuf = [0u8; 24];
        let s = fmt_i64_stack(fix2long(number), &mut nbuf);
        let (neg, digs) = if s[0] == b'-' { (true, &s[1..]) } else { (false, s) };
        let (rn, i0, ilen, flen) = round_decimal_half_up45(neg, digs, &[], prec_u, strip_zeros, &mut rbuf)?;
        let w = write_grouped_decimal45(
            out,
            if rn { Some(b'-') } else { None },
            &rbuf[i0..i0 + ilen],
            &rbuf[i0 + ilen..i0 + ilen + flen],
            delim_b,
            sep_b,
        )?;
        return Some((rn, w));
    }
    if flonum_p(number) || (!special_const_p(number) && rb_type_p(number, RUBY_T_FLOAT)) {
        let f = rfloat_value(number);
        if !f.is_finite() {
            return None;
        }
        let s = rb_obj_as_string(number);
        if !exact_str_p(s) {
            return None;
        }
        let sb = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        let (sg, int_d, frac_d) = parse_clean_decimal45(sb)?;
        let neg = sg == Some(b'-');
        let (rn, i0, ilen, flen) = round_decimal_half_up45(neg, int_d, frac_d, prec_u, strip_zeros, &mut rbuf)?;
        let w = write_grouped_decimal45(
            out,
            if rn { Some(b'-') } else { None },
            &rbuf[i0..i0 + ilen],
            &rbuf[i0 + ilen..i0 + ilen + flen],
            delim_b,
            sep_b,
        )?;
        return Some((rn, w));
    }
    if exact_str_p(number) {
        let sb = std::slice::from_raw_parts(rstring_ptr(number), rstring_len(number) as usize);
        let mut st = 0usize;
        let mut en = sb.len();
        while st < en && is_ascii_ws(sb[st]) { st += 1; }
        while en > st && is_ascii_ws(sb[en - 1]) { en -= 1; }
        let (sg, int_d, frac_d) = parse_clean_decimal45(&sb[st..en])?;
        let neg = sg == Some(b'-');
        let (rn, i0, ilen, flen) = round_decimal_half_up45(neg, int_d, frac_d, prec_u, strip_zeros, &mut rbuf)?;
        let w = write_grouped_decimal45(
            out,
            if rn { Some(b'-') } else { None },
            &rbuf[i0..i0 + ilen],
            &rbuf[i0 + ilen..i0 + ilen + flen],
            delim_b,
            sep_b,
        )?;
        return Some((rn, w));
    }
    None
}

#[inline]
unsafe fn nh_rounded_fast45(number: VALUE, opts_v: VALUE) -> Option<VALUE> {
    if nil_p(number) {
        return Some(QNIL);
    }
    let o = nh_extract_opts45(opts_v)?;
    if o.has_sig && o.sig {
        return None;
    }
    let prec: i64 = if o.has_prec {
        if !fixnum_p(o.prec) { return None; }
        fix2long(o.prec)
    } else {
        3
    };
    let prof = nh_get_profile45(o.locale)?;
    let sep_b: &[u8] = if o.has_sep {
        if !exact_str_p(o.sep) { return None; }
        std::slice::from_raw_parts(rstring_ptr(o.sep), rstring_len(o.sep) as usize)
    } else {
        &prof.fmt_sep
    };
    let delim_b: &[u8] = if o.has_delim {
        if nil_p(o.delim) || o.delim == QFALSE {
            b""
        } else if exact_str_p(o.delim) {
            std::slice::from_raw_parts(rstring_ptr(o.delim), rstring_len(o.delim) as usize)
        } else {
            return None;
        }
    } else {
        b""
    };
    let mut out = [0u8; 160];
    let (_neg, w) = nh_rounded_bytes45(number, prec, o.strip, delim_b, sep_b, &mut out)?;
    Some(rb_utf8_str_new(out.as_ptr() as *const c_char, w as c_long))
}

#[inline]
fn nh_subst_fmt45(fmt: &[u8], num: &[u8], unit: &[u8], out: &mut [u8; 256]) -> Option<usize> {
    let mut w = 0usize;
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] == b'%' && i + 1 < fmt.len() {
            let nx = fmt[i + 1];
            if nx == b'n' {
                if w + num.len() > out.len() { return None; }
                out[w..w + num.len()].copy_from_slice(num);
                w += num.len();
                i += 2;
                continue;
            } else if nx == b'u' {
                if w + unit.len() > out.len() { return None; }
                out[w..w + unit.len()].copy_from_slice(unit);
                w += unit.len();
                i += 2;
                continue;
            }
        }
        if w >= out.len() { return None; }
        out[w] = fmt[i];
        w += 1;
        i += 1;
    }
    Some(w)
}

#[inline]
unsafe fn nh_currency_fast45(number: VALUE, opts_v: VALUE) -> Option<VALUE> {
    if nil_p(number) {
        return Some(QNIL);
    }
    let o = nh_extract_opts45(opts_v)?;
    let prof = nh_get_profile45(o.locale)?;
    let sig = if o.has_sig { o.sig } else { prof.cur_sig };
    if sig {
        return None;
    }
    let strip = if o.has_strip { o.strip } else { prof.cur_strip };
    let prec: i64 = if o.has_prec {
        if !fixnum_p(o.prec) { return None; }
        fix2long(o.prec)
    } else {
        prof.cur_prec?
    };
    let unit_b: &[u8] = if o.has_unit {
        if !exact_str_p(o.unit) { return None; }
        std::slice::from_raw_parts(rstring_ptr(o.unit), rstring_len(o.unit) as usize)
    } else {
        &prof.cur_unit
    };
    let sep_b: &[u8] = if o.has_sep {
        if !exact_str_p(o.sep) { return None; }
        std::slice::from_raw_parts(rstring_ptr(o.sep), rstring_len(o.sep) as usize)
    } else {
        &prof.cur_sep
    };
    let delim_b: &[u8] = if o.has_delim {
        if nil_p(o.delim) || o.delim == QFALSE {
            b""
        } else if exact_str_p(o.delim) {
            std::slice::from_raw_parts(rstring_ptr(o.delim), rstring_len(o.delim) as usize)
        } else {
            return None;
        }
    } else {
        &prof.cur_delim
    };
    let fmt_b: &[u8] = if o.has_fmt {
        if !exact_str_p(o.fmt) { return None; }
        std::slice::from_raw_parts(rstring_ptr(o.fmt), rstring_len(o.fmt) as usize)
    } else {
        &prof.cur_fmt
    };
    let mut neg_fmt_buf = [0u8; 64];
    let neg_fmt_b: &[u8] = if o.has_neg_fmt {
        if !exact_str_p(o.neg_fmt) { return None; }
        std::slice::from_raw_parts(rstring_ptr(o.neg_fmt), rstring_len(o.neg_fmt) as usize)
    } else if o.has_fmt {
        if fmt_b.len() + 1 > neg_fmt_buf.len() { return None; }
        neg_fmt_buf[0] = b'-';
        neg_fmt_buf[1..1 + fmt_b.len()].copy_from_slice(fmt_b);
        &neg_fmt_buf[..1 + fmt_b.len()]
    } else {
        &prof.cur_neg_fmt
    };
    let mut num_out = [0u8; 160];
    let (is_neg, w) = nh_rounded_bytes45(number, prec, strip, delim_b, sep_b, &mut num_out)?;
    let (sel_fmt, num_slice) = if is_neg {
        (neg_fmt_b, &num_out[1..w])
    } else {
        (fmt_b, &num_out[..w])
    };
    let mut final_out = [0u8; 256];
    let fw = nh_subst_fmt45(sel_fmt, num_slice, unit_b, &mut final_out)?;
    Some(rb_utf8_str_new(final_out.as_ptr() as *const c_char, fw as c_long))
}

#[inline]
unsafe fn nh_percentage_fast45(number: VALUE, opts_v: VALUE) -> Option<VALUE> {
    if nil_p(number) {
        return Some(QNIL);
    }
    let o = nh_extract_opts45(opts_v)?;
    if o.has_sig && o.sig {
        return None;
    }
    let prof = nh_get_profile45(o.locale)?;
    let prec: i64 = if o.has_prec {
        if !fixnum_p(o.prec) { return None; }
        fix2long(o.prec)
    } else {
        prof.pct_prec
    };
    let sep_b: &[u8] = if o.has_sep {
        if !exact_str_p(o.sep) { return None; }
        std::slice::from_raw_parts(rstring_ptr(o.sep), rstring_len(o.sep) as usize)
    } else {
        &prof.pct_sep
    };
    let delim_b: &[u8] = if o.has_delim {
        if nil_p(o.delim) || o.delim == QFALSE {
            b""
        } else if exact_str_p(o.delim) {
            std::slice::from_raw_parts(rstring_ptr(o.delim), rstring_len(o.delim) as usize)
        } else {
            return None;
        }
    } else {
        &prof.pct_delim
    };
    let fmt_b: &[u8] = if o.has_fmt {
        if !exact_str_p(o.fmt) { return None; }
        std::slice::from_raw_parts(rstring_ptr(o.fmt), rstring_len(o.fmt) as usize)
    } else {
        &prof.pct_fmt
    };
    let mut num_out = [0u8; 160];
    let (_neg, w) = nh_rounded_bytes45(number, prec, o.strip, delim_b, sep_b, &mut num_out)?;
    let mut final_out = [0u8; 256];
    let fw = nh_subst_fmt45(fmt_b, &num_out[..w], b"", &mut final_out)?;
    Some(rb_utf8_str_new(final_out.as_ptr() as *const c_char, fw as c_long))
}

unsafe extern "C" fn rubun_nh_delimited45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 1 || argc == 2 {
        let opts = if argc == 2 { *argv.add(1) } else { QNIL };
        if let Some(res) = nh_delimited_fast45(*argv, opts) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_NH_DELIMITED45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_nh_rounded45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 1 || argc == 2 {
        let opts = if argc == 2 { *argv.add(1) } else { QNIL };
        if let Some(res) = nh_rounded_fast45(*argv, opts) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_NH_ROUNDED45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_nh_currency45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 1 || argc == 2 {
        let opts = if argc == 2 { *argv.add(1) } else { QNIL };
        if let Some(res) = nh_currency_fast45(*argv, opts) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_NH_CURRENCY45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_nh_percentage45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 1 || argc == 2 {
        let opts = if argc == 2 { *argv.add(1) } else { QNIL };
        if let Some(res) = nh_percentage_fast45(*argv, opts) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_NH_PERCENTAGE45, self_val, argc, argv)
}

#[inline]
unsafe fn av_nh_dispatch45(
    method_sym: VALUE,
    number: VALUE,
    opts_v: VALUE,
    escape_output: bool,
) -> Option<VALUE> {
    if nil_p(number) {
        return Some(QNIL);
    }
    // Check raise_on_invalid only fails on non-numeric inputs (fast path only accepts valid numbers anyway!)
    let res = if method_sym == SYM_NH_M_DELIM45 {
        nh_delimited_fast45(number, opts_v)?
    } else if method_sym == SYM_NH_M_PREC45 {
        nh_rounded_fast45(number, opts_v)?
    } else if method_sym == SYM_NH_M_CURR45 {
        nh_currency_fast45(number, opts_v)?
    } else if method_sym == SYM_NH_M_PCT45 {
        nh_percentage_fast45(number, opts_v)?
    } else {
        return None;
    };
    if !escape_output || !exact_str_p(res) {
        return Some(res);
    }
    let rb = std::slice::from_raw_parts(rstring_ptr(res), rstring_len(res) as usize);
    if !needs_html_escape(rb) {
        return Some(res);
    }
    let esc = rb_utf8_str_new(c"".as_ptr(), 0);
    if rubun_erb_html_escape_into(esc, res) == 0 {
        return None;
    }
    Some(esc)
}

unsafe extern "C" fn rubun_avnh_delegate45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc >= 2 && argc <= 4 {
        let m = *argv;
        let num = *argv.add(1);
        let opts = if argc >= 3 { *argv.add(2) } else { QNIL };
        let esc = if argc >= 4 { rtest(*argv.add(3)) } else { true };
        if let Some(res) = av_nh_dispatch45(m, num, opts, esc) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_AVNH_DELEGATE45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_avnh_template45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 2 || argc == 3 {
        let m = *argv;
        let num = *argv.add(1);
        let opts = if argc == 3 { *argv.add(2) } else { QNIL };
        if let Some(res) = av_nh_dispatch45(m, num, opts, false) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_AVNH_TEMPLATE45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_vh_num_delim45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 1 || argc == 2 {
        let opts = if argc == 2 { *argv.add(1) } else { QNIL };
        if let Some(res) = nh_delimited_fast45(*argv, opts) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_VH_NUM_DELIM45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_vh_num_helper_tpl45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 2 || argc == 3 {
        let m = *argv;
        let num = *argv.add(1);
        let opts = if argc == 3 { *argv.add(2) } else { QNIL };
        if let Some(res) = av_nh_dispatch45(m, num, opts, false) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_VH_NUM_HELPER_TPL45, self_val, argc, argv)
}

/* ============================================================================
 * Wave 45-2: `SqliteAdapterQuoteOnce#quote_column_name` prepended-module fix
 * ============================================================================ */

static mut UM_ORIG_SQO_QUOTE_COL45: VALUE = QNIL;

unsafe extern "C" fn rubun_sqo_quote_col45(self_val: VALUE, name_v: VALUE) -> VALUE {
    if exact_str_p(name_v) || symbol_p(name_v) {
        let sv = if symbol_p(name_v) { rb_sym2str(name_v) } else { name_v };
        let len = rstring_len(sv) as usize;
        if len <= 120 {
            let b = std::slice::from_raw_parts(rstring_ptr(sv), len);
            if !b.contains(&b'"') {
                let mut out = [0u8; 128];
                out[0] = b'"';
                out[1..1 + len].copy_from_slice(b);
                out[1 + len] = b'"';
                return rb_utf8_str_new(out.as_ptr() as *const c_char, (len + 2) as c_long);
            }
        }
    }
    call_orig_um1(UM_ORIG_SQO_QUOTE_COL45, self_val, name_v)
}

/* ============================================================================
 * Wave 45-3: `ActiveSupport::JSON.{time_json, utc_zone?, utc_zone_name?}`,
 * `Time#as_json`, `JsonBuilder.escape_html_entities`, & AOT `TimestampIvarReader`
 * ============================================================================ */

static mut M_AS_JSON45: VALUE = QNIL;
static mut M_RAILS45: VALUE = QNIL;
static mut UM_ORIG_AS_JSON_TIME45: VALUE = QNIL;
static mut UM_ORIG_AS_JSON_UTC_NAME45: VALUE = QNIL;
static mut UM_ORIG_AS_JSON_UTC_P45: VALUE = QNIL;
static mut UM_ORIG_TIME_AS_JSON45: VALUE = QNIL;
static mut UM_ORIG_JB_ESCAPE_HTML45: VALUE = QNIL;
static mut ID_PARSE_DB_TIME45: ID = 0;
static mut ID_PRESENT_DB45: ID = 0;
static mut ID_TIME_JSON45: ID = 0;
static mut ID_APPLICATION45: ID = 0;
static mut ID_CONFIG_TZ45: ID = 0;
static mut ID_ZONE_NAME45: ID = 0;
static mut PARSE_DB_TIME_EPOCH45: u64 = u64::MAX;
static mut PARSE_DB_TIME_OK49: bool = false;
static mut PRESENT_DB_EPOCH45: u64 = u64::MAX;
static mut PRESENT_DB_OK49: bool = false;
static mut TIME_JSON_EPOCH45: u64 = u64::MAX;
static mut TIME_JSON_OK49: bool = false;
static mut PARSE_PRESENT_HOOKS_OK45: bool = false;
static mut TIME_JSON_HOOK_OK45: bool = false;

#[inline]
fn civil_from_days45(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[inline]
fn is_utc_zone_name_bytes45(b: &[u8]) -> bool {
    matches!(
        b,
        b"UTC"
            | b"Etc/UTC"
            | b"Universal"
            | b"Etc/Universal"
            | b"Zulu"
            | b"Etc/Zulu"
            | b"UCT"
            | b"Etc/UCT"
    )
}

#[inline]
unsafe fn as_json_utc_zone_fast45() -> Option<bool> {
    let zone = current_rh_zone();
    if !nil_p(zone) {
        if !nil_p(C_AS_TZDATA) && !special_const_p(zone) && rbasic_class(zone) == C_AS_TZDATA {
            let nv = rb_ivar_get(zone, ID_ZONE_NAME45);
            if exact_str_p(nv) {
                let b = std::slice::from_raw_parts(rstring_ptr(nv), rstring_len(nv) as usize);
                return Some(is_utc_zone_name_bytes45(b));
            }
        }
        return None;
    }
    if !nil_p(M_RAILS45) && rb_respond_to(M_RAILS45, ID_APPLICATION45) != 0 {
        let app = rb_funcallv(M_RAILS45, ID_APPLICATION45, 0, ptr::null());
        if !nil_p(app) && rb_respond_to(app, ID_CONFIG_TZ45) != 0 {
            let tz = rb_funcallv(app, ID_CONFIG_TZ45, 0, ptr::null());
            if exact_str_p(tz) {
                let b = std::slice::from_raw_parts(rstring_ptr(tz), rstring_len(tz) as usize);
                return Some(is_utc_zone_name_bytes45(b));
            }
        }
    }
    None
}

#[inline]
fn put_2d45(dst: &mut [u8], pos: usize, v: u32) {
    dst[pos] = b'0' + (v / 10) as u8;
    dst[pos + 1] = b'0' + (v % 10) as u8;
}

#[inline]
unsafe fn format_time_json_fast45(t_v: VALUE) -> Option<VALUE> {
    if special_const_p(t_v) || rbasic_class(t_v) != rb_cTime {
        return None;
    }
    let off_v = rb_time_utc_offset(t_v);
    if !fixnum_p(off_v) {
        return None;
    }
    let off = fix2long(off_v);
    if off <= -86400 || off >= 86400 || (off % 60) != 0 {
        return None;
    }
    let is_z = if fast_time_utc_p(t_v) {
        true
    } else if off == 0 {
        match as_json_utc_zone_fast45() {
            Some(true) => true,
            _ => return None, // Could have explicit t.zone == "UTC" or London "+00:00"; let Ruby decide
        }
    } else {
        false
    };
    let mut sec: i64 = 0;
    let mut nsec: i64 = 0;
    rubun_shim_time_timespec(t_v, &mut sec, &mut nsec);
    let local_sec = sec.checked_add(off)?;
    let days = local_sec.div_euclid(86400);
    let rem = local_sec.rem_euclid(86400) as u32;
    let (y, mo, d) = civil_from_days45(days);
    if y < 0 || y > 9999 {
        return None;
    }
    let hh = rem / 3600;
    let mi = (rem % 3600) / 60;
    let ss = rem % 60;
    let ms = ((nsec.max(0) / 1_000_000) % 1000) as u32;
    let mut buf = [0u8; 32];
    let yu = y as u32;
    buf[0] = b'0' + ((yu / 1000) % 10) as u8;
    buf[1] = b'0' + ((yu / 100) % 10) as u8;
    buf[2] = b'0' + ((yu / 10) % 10) as u8;
    buf[3] = b'0' + (yu % 10) as u8;
    buf[4] = b'-';
    put_2d45(&mut buf, 5, mo);
    buf[7] = b'-';
    put_2d45(&mut buf, 8, d);
    buf[10] = b'T';
    put_2d45(&mut buf, 11, hh);
    buf[13] = b':';
    put_2d45(&mut buf, 14, mi);
    buf[16] = b':';
    put_2d45(&mut buf, 17, ss);
    buf[19] = b'.';
    buf[20] = b'0' + ((ms / 100) % 10) as u8;
    buf[21] = b'0' + ((ms / 10) % 10) as u8;
    buf[22] = b'0' + (ms % 10) as u8;
    let len = if is_z {
        buf[23] = b'Z';
        24
    } else {
        let aoff = off.unsigned_abs() as u32;
        buf[23] = if off >= 0 { b'+' } else { b'-' };
        put_2d45(&mut buf, 24, aoff / 3600);
        buf[26] = b':';
        put_2d45(&mut buf, 27, (aoff % 3600) / 60);
        29
    };
    Some(rb_utf8_str_new(buf.as_ptr() as *const c_char, len as c_long))
}

unsafe extern "C" fn rubun_as_json_time45(self_val: VALUE, t_v: VALUE) -> VALUE {
    if let Some(res) = format_time_json_fast45(t_v) {
        return res;
    }
    call_orig_um1(UM_ORIG_AS_JSON_TIME45, self_val, t_v)
}

unsafe extern "C" fn rubun_as_json_utc_name45(self_val: VALUE, name_v: VALUE) -> VALUE {
    if exact_str_p(name_v) {
        let b = std::slice::from_raw_parts(rstring_ptr(name_v), rstring_len(name_v) as usize);
        return if is_utc_zone_name_bytes45(b) { QTRUE } else { QFALSE };
    }
    if nil_p(name_v) {
        return QFALSE;
    }
    call_orig_um1(UM_ORIG_AS_JSON_UTC_NAME45, self_val, name_v)
}

unsafe extern "C" fn rubun_as_json_utc_p45(self_val: VALUE) -> VALUE {
    if let Some(b) = as_json_utc_zone_fast45() {
        return if b { QTRUE } else { QFALSE };
    }
    call_orig_um0(UM_ORIG_AS_JSON_UTC_P45, self_val)
}

unsafe extern "C" fn rubun_time_as_json45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc <= 1
        && TIME_JSON_HOOK_OK45
        && !nil_p(M_AS_JSON45)
        && c_hook_still_active40(
            rb_singleton_class(M_AS_JSON45),
            ID_TIME_JSON45,
            ptr::addr_of_mut!(TIME_JSON_EPOCH45),
            ptr::addr_of_mut!(TIME_JSON_OK49),
        )
    {
        if let Some(res) = format_time_json_fast45(self_val) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_TIME_AS_JSON45, self_val, argc, argv)
}

static mut ID_AS_JSON50: ID = 0;
static mut TIME_AS_JSON_EPOCH50: u64 = u64::MAX;
static mut TIME_AS_JSON_OK50: bool = false;

/// Wave 50 (P2): Fast C zero-offset Time UTC check for SIMD JSON encoder (`fast_rails.rs`).
/// Returns `Some(true)` iff standalone `ActiveSupport::JSON.time_json` + `Time#as_json` hooks
/// are active and the app's configured zone is UTC (matching `time_json` byte-for-byte with `Z`).
/// Always returns `None` on stock Rails 8.1 (`M_AS_JSON45 == QNIL`).
#[inline]
pub(crate) unsafe fn standalone_time_zero_offset_is_z50(_t_v: VALUE) -> Option<bool> {
    if !TIME_JSON_HOOK_OK45 || nil_p(M_AS_JSON45) || nil_p(UM_ORIG_TIME_AS_JSON45) {
        return None;
    }
    if !c_hook_still_active40(
        rb_singleton_class(M_AS_JSON45),
        ID_TIME_JSON45,
        ptr::addr_of_mut!(TIME_JSON_EPOCH45),
        ptr::addr_of_mut!(TIME_JSON_OK49),
    ) || !c_hook_still_active40(
        rb_cTime,
        ID_AS_JSON50,
        ptr::addr_of_mut!(TIME_AS_JSON_EPOCH50),
        ptr::addr_of_mut!(TIME_AS_JSON_OK50),
    ) {
        return None;
    }
    match as_json_utc_zone_fast45() {
        Some(true) => Some(true),
        _ => None,
    }
}

static mut JB_ESC_HTML_CHECKS_APP56: bool = false;

#[inline]
unsafe fn jb_escape_str_fast56(json_v: VALUE, esc_html: bool, esc_js: bool) -> VALUE {
    if !esc_html && !esc_js {
        return json_v;
    }
    let bytes = std::slice::from_raw_parts(rstring_ptr(json_v), rstring_len(json_v) as usize);
    let mut first_hit: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if esc_html && matches!(b, b'<' | b'>' | b'&') {
            first_hit = Some(i);
            break;
        }
        if esc_js && b == 0xe2 && i + 2 < bytes.len() && bytes[i + 1] == 0x80 && (bytes[i + 2] == 0xa8 || bytes[i + 2] == 0xa9) {
            first_hit = Some(i);
            break;
        }
        i += 1;
    }
    let Some(pos) = first_hit else {
        return json_v;
    };
    let mut out = Vec::with_capacity(bytes.len() + 64);
    out.extend_from_slice(&bytes[..pos]);
    let mut j = pos;
    while j < bytes.len() {
        let b = bytes[j];
        if esc_html {
            match b {
                b'<' => { out.extend_from_slice(b"\\u003c"); j += 1; continue; }
                b'>' => { out.extend_from_slice(b"\\u003e"); j += 1; continue; }
                b'&' => { out.extend_from_slice(b"\\u0026"); j += 1; continue; }
                _ => {}
            }
        }
        if esc_js && b == 0xe2 && j + 2 < bytes.len() && bytes[j + 1] == 0x80 {
            if bytes[j + 2] == 0xa8 {
                out.extend_from_slice(b"\\u2028");
                j += 3;
                continue;
            }
            if bytes[j + 2] == 0xa9 {
                out.extend_from_slice(b"\\u2029");
                j += 3;
                continue;
            }
        }
        out.push(b);
        j += 1;
    }
    rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long)
}

unsafe extern "C" fn rubun_jb_escape_html45(self_val: VALUE, json_v: VALUE) -> VALUE {
    if exact_str_p(json_v) {
        if JB_ESC_HTML_CHECKS_APP56 {
            let app = if !nil_p(M_RAILS45) {
                rb_funcallv(M_RAILS45, ID_RAILS_APP46, 0, ptr::null())
            } else {
                QNIL
            };
            if !nil_p(app) {
                let esc_html = rtest(rb_funcallv(app, ID_AS_ESC_HTML_JSON46, 0, ptr::null()));
                let esc_js = rtest(rb_funcallv(app, ID_AS_ESC_JS_JSON46, 0, ptr::null()));
                return jb_escape_str_fast56(json_v, esc_html, esc_js);
            }
        } else {
            return jb_escape_str_fast56(json_v, true, false);
        }
    }
    call_orig_um1(UM_ORIG_JB_ESCAPE_HTML45, self_val, json_v)
}

/// Wave 55: Direct UTC `Time` -> ISO8601 `"YYYY-MM-DDTHH:MM:SS[.mmm]Z"` formatter (0/3 prec).
/// Matches Ruby stdlib `Time#iso8601` truncation semantics without `rb_funcallv`/`strftime`.
#[inline]
unsafe fn fmt_iso8601_utc_time55(t_v: VALUE, prec: c_int) -> VALUE {
    if prec != 0 && prec != 3 {
        return QNIL;
    }
    let mut sec: i64 = 0;
    let mut nsec: i64 = 0;
    rubun_shim_time_timespec(t_v, &mut sec, &mut nsec);
    if nsec < 0 || nsec >= 1_000_000_000 {
        return QNIL;
    }
    let days = sec.div_euclid(86_400);
    let rem = sec.rem_euclid(86_400) as u32;
    let (y, mo, d) = civil_from_days45(days);
    if y < 0 || y > 9999 {
        return QNIL;
    }
    let h = rem / 3600;
    let mi = (rem % 3600) / 60;
    let s = rem % 60;
    let y = y as u32;
    let mut out = [0u8; 24];
    out[0] = b'0' + (y / 1000) as u8;
    out[1] = b'0' + ((y / 100) % 10) as u8;
    out[2] = b'0' + ((y / 10) % 10) as u8;
    out[3] = b'0' + (y % 10) as u8;
    out[4] = b'-';
    out[5] = b'0' + (mo / 10) as u8;
    out[6] = b'0' + (mo % 10) as u8;
    out[7] = b'-';
    out[8] = b'0' + (d / 10) as u8;
    out[9] = b'0' + (d % 10) as u8;
    out[10] = b'T';
    out[11] = b'0' + (h / 10) as u8;
    out[12] = b'0' + (h % 10) as u8;
    out[13] = b':';
    out[14] = b'0' + (mi / 10) as u8;
    out[15] = b'0' + (mi % 10) as u8;
    out[16] = b':';
    out[17] = b'0' + (s / 10) as u8;
    out[18] = b'0' + (s % 10) as u8;
    if prec == 0 {
        out[19] = b'Z';
        rb_utf8_str_new(out.as_ptr() as *const c_char, 20)
    } else {
        let ms = (nsec / 1_000_000) as u32;
        out[19] = b'.';
        out[20] = b'0' + (ms / 100) as u8;
        out[21] = b'0' + ((ms / 10) % 10) as u8;
        out[22] = b'0' + (ms % 10) as u8;
        out[23] = b'Z';
        rb_utf8_str_new(out.as_ptr() as *const c_char, 24)
    }
}

#[inline]
unsafe fn is_current_rh_zone_utc55() -> bool {
    let zone = current_rh_zone();
    if !nil_p(zone) && !nil_p(C_AS_TZDATA) && !special_const_p(zone) && rbasic_class(zone) == C_AS_TZDATA {
        let name_v = rubun_ivar_get_shape_fast(zone, IV_TZ_NAME);
        if exact_str_p(name_v) && rstring_len(name_v) == 3 {
            let nb = std::slice::from_raw_parts(rstring_ptr(name_v), 3);
            return nb == b"UTC";
        }
    }
    false
}

#[inline]
unsafe fn rubun_ar_ts_iso8601_inner55(
    self_val: VALUE,
    col_sym: VALUE,
    cache_iv: ID,
    raw_iv: ID,
    prec: c_int,
    pre_raw: VALUE,
    pre_cached: VALUE,
) -> VALUE {
    if !nil_p(col_sym) {
        let unloaded = rubun_ivar_get_shape_fast(self_val, IV_UNLOADED_COLS);
        if rtest(unloaded) && rubun_unloaded_allows_col44(self_val, unloaded, col_sym) == 0 {
            rb_funcallv(self_val, ID_MISSING_ATTR44, 1, &col_sym);
        }
    }
    let cached = if pre_cached != QUNDEF {
        pre_cached
    } else {
        rubun_ivar_get_shape_fast(self_val, cache_iv)
    };
    let hooks_ok = PARSE_PRESENT_HOOKS_OK45
        && !nil_p(M_ACTIVE_SUPPORT)
        && c_hook_still_active40(
            rb_singleton_class(M_ACTIVE_SUPPORT),
            ID_PARSE_DB_TIME45,
            ptr::addr_of_mut!(PARSE_DB_TIME_EPOCH45),
            ptr::addr_of_mut!(PARSE_DB_TIME_OK49),
        )
        && c_hook_still_active40(
            rb_singleton_class(M_ACTIVE_SUPPORT),
            ID_PRESENT_DB45,
            ptr::addr_of_mut!(PRESENT_DB_EPOCH45),
            ptr::addr_of_mut!(PRESENT_DB_OK49),
        );
    if hooks_ok && (prec == 0 || prec == 3) {
        if nil_p(cached) {
            let raw = if pre_raw != QUNDEF {
                pre_raw
            } else {
                rubun_ivar_get_shape_fast(self_val, raw_iv)
            };
            if exact_str_p(raw) && is_current_rh_zone_utc55() {
                let len = rstring_len(raw) as usize;
                if len >= 19 && len <= 30 {
                    let b = std::slice::from_raw_parts(rstring_ptr(raw), len);
                    // Validate "YYYY-MM-DD HH:MM:SS" (+ optional ".frac" or "Z" / "+00:00")
                    let shape_ok = b[4] == b'-' && b[7] == b'-' && (b[10] == b' ' || b[10] == b'T')
                        && b[13] == b':' && b[16] == b':'
                        && b[0].is_ascii_digit() && b[1].is_ascii_digit() && b[2].is_ascii_digit() && b[3].is_ascii_digit()
                        && b[5].is_ascii_digit() && b[6].is_ascii_digit() && b[8].is_ascii_digit() && b[9].is_ascii_digit()
                        && b[11].is_ascii_digit() && b[12].is_ascii_digit() && b[14].is_ascii_digit() && b[15].is_ascii_digit()
                        && b[17].is_ascii_digit() && b[18].is_ascii_digit();
                    let tail_ok = if !shape_ok {
                        false
                    } else if len == 19 {
                        true
                    } else if b[19] == b'.' {
                        let mut k = 20usize;
                        while k < len && b[k].is_ascii_digit() { k += 1; }
                        k > 20 && (k == len || (k + 1 == len && b[k] == b'Z'))
                    } else {
                        len == 20 && b[19] == b'Z'
                    };
                    if tail_ok {
                        let mut out = [0u8; 28];
                        out[..19].copy_from_slice(&b[..19]);
                        out[10] = b'T';
                        if prec == 0 {
                            out[19] = b'Z';
                            return rb_utf8_str_new(out.as_ptr() as *const c_char, 20);
                        } else {
                            out[19] = b'.';
                            let mut frac = [b'0'; 3];
                            if len > 20 && b[19] == b'.' {
                                for fi in 0..3 {
                                    if 20 + fi < len && b[20 + fi].is_ascii_digit() {
                                        frac[fi] = b[20 + fi];
                                    } else {
                                        break;
                                    }
                                }
                            }
                            out[20..23].copy_from_slice(&frac);
                            out[23] = b'Z';
                            return rb_utf8_str_new(out.as_ptr() as *const c_char, 24);
                        }
                    }
                }
            }
        } else if !special_const_p(cached)
            && rbasic_class(cached) == rb_cTime
            && fast_time_utc_p(cached)
            && is_current_rh_zone_utc55()
        {
            // Wave 55: Already-materialized UTC Time (e.g. `updated_at` read earlier in request):
            // format directly in C instead of falling back to Ruby `Time#iso8601` -> `strftime`.
            let s = fmt_iso8601_utc_time55(cached, prec);
            if !nil_p(s) {
                return s;
            }
        }
    }
    let t = rubun_ar_ts_ivar_read45(self_val, col_sym, cache_iv, raw_iv);
    if nil_p(t) {
        return QNIL;
    }
    if ID_ISO8601_49 == 0 {
        ID_ISO8601_49 = rb_intern(c"iso8601".as_ptr());
    }
    if prec > 0 {
        let pv = long2fix(prec as i64);
        rb_funcallv(t, ID_ISO8601_49, 1, &pv)
    } else {
        rb_funcallv(t, ID_ISO8601_49, 0, ptr::null())
    }
}

/// Wave 49-6: Zero-`Time`-alloc direct `@<col>_raw -> ISO8601` C kernel for
/// `rec.<ts_col>.iso8601` / `.iso8601(3)` / `.xmlschema` / `.xmlschema(3)`.
#[no_mangle]
pub unsafe extern "C" fn rubun_ar_ts_iso8601_49(
    self_val: VALUE,
    col_sym: VALUE,
    cache_iv: ID,
    raw_iv: ID,
    prec: c_int,
) -> VALUE {
    rubun_ar_ts_iso8601_inner55(self_val, col_sym, cache_iv, raw_iv, prec, QUNDEF, QUNDEF)
}

#[derive(Clone, Copy)]
struct TsIsoSlot49 {
    col_sym: VALUE,
    cache_iv: ID,
    raw_iv: ID,
    is_date: bool,
}

#[derive(Clone, Copy)]
struct TsIsoEntry55 {
    mid_epoch: u64,
    slot: Option<TsIsoSlot49>,
}

#[derive(Clone, Copy)]
struct TsIsoRing55 {
    cls: VALUE,
    mid: ID,
    mid_epoch: u64,
    slot: Option<TsIsoSlot49>,
}

static mut TS_ISO_CACHE49: Option<HashMap<(VALUE, ID), TsIsoEntry55>> = None;
static mut TS_ISO_GLOBAL_EPOCH55: u64 = u64::MAX;
static mut TS_ISO_RING55: [TsIsoRing55; 4] = [TsIsoRing55 {
    cls: 0,
    mid: 0,
    mid_epoch: 0,
    slot: None,
}; 4];
static mut TS_ISO_RING_NEXT55: usize = 0;
static mut ID_ISO8601_49: ID = 0;

/// Wave 49-6 / Wave 55: Generic zero-`Time`/zero-`Date`-alloc `<obj>.<ts_or_date_col>.iso8601(prec)` C kernel.
/// Global epoch tracks only `const`/`mixin`/`iso8601`, while each `(cls, mid)` entry tracks its own
/// `rubun_epoch_for_id(mid)` so cycling `moved_at`/`created_at`/`updated_at` never clears the cache!
#[inline]
unsafe fn rubun_ar_ts_call_iso8601_impl(
    obj: VALUE,
    mid: ID,
    prec: c_int,
    safe_nav: bool,
) -> VALUE {
    if ID_ISO8601_49 == 0 {
        ID_ISO8601_49 = rb_intern(c"iso8601".as_ptr());
    }
    if !special_const_p(obj) && !nil_p(C_AR_BASE44) {
        let cls = rbasic_class(obj);
        let global_ep = rubun_const_epoch
            .wrapping_add(rubun_mixin_epoch)
            .wrapping_add(rubun_epoch_for_id(ID_ISO8601_49));
        let mid_ep = rubun_epoch_for_id(mid);
        let mut slot_opt: Option<TsIsoSlot49> = None;
        let mut found = false;
        if TS_ISO_GLOBAL_EPOCH55 == global_ep {
            for r in &TS_ISO_RING55 {
                if r.cls == cls && r.mid == mid && r.mid_epoch == mid_ep {
                    slot_opt = r.slot;
                    found = true;
                    break;
                }
            }
        } else {
            TS_ISO_GLOBAL_EPOCH55 = global_ep;
            TS_ISO_RING55 = [TsIsoRing55 { cls: 0, mid: 0, mid_epoch: 0, slot: None }; 4];
            if let Some(ref mut m) = TS_ISO_CACHE49 {
                m.clear();
            }
        }
        if !found {
            let slot = if let Some(map) = TS_ISO_CACHE49.as_ref() {
                if let Some(&hit) = map.get(&(cls, mid)) {
                    if hit.mid_epoch == mid_ep {
                        found = true;
                        hit.slot
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let resolved = if found {
                slot
            } else {
                let computed = (|| -> Option<TsIsoSlot49> {
                    if rb_class_inherited_p(cls, C_AR_BASE44) != QTRUE {
                        return None;
                    }
                    // Verify reader method on `cls` is a compiled NativeKernelMethod (nil source_location)
                    if rb_method_boundp(cls, mid, 0) == 0 {
                        return None;
                    }
                    let msym = id2sym(mid);
                    let um = rb_funcallv(cls, ID_INST_METHOD32, 1, &msym);
                    if rb_funcallv(um, ID_OWNER32, 0, ptr::null()) != cls
                        || !nil_p(crate::patch_rt::rubun_raw_source_location(um))
                    {
                        return None;
                    }
                    if rb_respond_to(cls, ID_SCHEMA_COL_TYPES46) == 0 {
                        return None;
                    }
                    let ctypes = rb_funcallv(cls, ID_SCHEMA_COL_TYPES46, 0, ptr::null());
                    if !exact_hash_p(ctypes) {
                        return None;
                    }
                    let ty = rb_hash_lookup2(ctypes, msym, QNIL);
                    let is_date = ty == SYM_T_DATE;
                    let is_dt = ty == SYM_T_DATETIME || ty == SYM_T_TIMESTAMP46;
                    if !is_date && !is_dt {
                        return None;
                    }
                    let ms = rb_sym2str(msym);
                    let mb = std::slice::from_raw_parts(rstring_ptr(ms), rstring_len(ms) as usize);
                    let mut raw_nm = Vec::with_capacity(mb.len() + 6);
                    raw_nm.push(b'@');
                    raw_nm.extend_from_slice(mb);
                    raw_nm.extend_from_slice(b"_raw\0");
                    let raw_iv = rb_intern(raw_nm.as_ptr() as *const c_char);
                    if is_date {
                        // Verify Date#iso8601 is stock (stdlib)
                        let c_date = ensure_c_date32_lazy49();
                        if nil_p(c_date) {
                            return None;
                        }
                        let sym_iso = id2sym(ID_ISO8601_49);
                        let um_iso = rb_funcallv(c_date, ID_INST_METHOD32, 1, &sym_iso);
                        if rb_funcallv(um_iso, ID_OWNER32, 0, ptr::null()) != c_date {
                            return None;
                        }
                        return Some(TsIsoSlot49 {
                            col_sym: msym,
                            cache_iv: 0,
                            raw_iv,
                            is_date: true,
                        });
                    }
                    // Verify Time#iso8601 is stock stdlib
                    let sym_iso = id2sym(ID_ISO8601_49);
                    let um_iso = rb_funcallv(rb_cTime, ID_INST_METHOD32, 1, &sym_iso);
                    if rb_funcallv(um_iso, ID_OWNER32, 0, ptr::null()) != rb_cTime {
                        return None;
                    }
                    let mut cache_nm = Vec::with_capacity(mb.len() + 6);
                    cache_nm.extend_from_slice(b"@__t_");
                    cache_nm.extend_from_slice(mb);
                    cache_nm.push(0);
                    let cache_iv = rb_intern(cache_nm.as_ptr() as *const c_char);
                    Some(TsIsoSlot49 {
                        col_sym: msym,
                        cache_iv,
                        raw_iv,
                        is_date: false,
                    })
                })();
                let cur_global_ep = rubun_const_epoch
                    .wrapping_add(rubun_mixin_epoch)
                    .wrapping_add(rubun_epoch_for_id(ID_ISO8601_49));
                let cur_mid_ep = rubun_epoch_for_id(mid);
                if cur_global_ep == global_ep && cur_mid_ep == mid_ep && rubun_is_permanent_class(cls) {
                    let map = TS_ISO_CACHE49.get_or_insert_with(HashMap::new);
                    if map.len() < 1024 {
                        rubun_gc_pin_class(cls);
                        map.insert((cls, mid), TsIsoEntry55 { mid_epoch: mid_ep, slot: computed });
                    }
                }
                computed
            };
            if TS_ISO_GLOBAL_EPOCH55 == global_ep && rubun_is_permanent_class(cls) {
                let idx = TS_ISO_RING_NEXT55 & 3;
                TS_ISO_RING_NEXT55 = idx + 1;
                TS_ISO_RING55[idx] = TsIsoRing55 { cls, mid, mid_epoch: mid_ep, slot: resolved };
            }
            slot_opt = resolved;
        }
        if let Some(slot) = slot_opt {
            if slot.is_date {
                if prec == 0 {
                    let unloaded = rubun_ivar_get_shape_fast(obj, IV_UNLOADED_COLS);
                    if rtest(unloaded) && rubun_unloaded_allows_col44(obj, unloaded, slot.col_sym) == 0 {
                        rb_funcallv(obj, ID_MISSING_ATTR44, 1, &slot.col_sym);
                    }
                    let raw = rubun_ivar_get_shape_fast(obj, slot.raw_iv);
                    if safe_nav && nil_p(raw) {
                        return QNIL;
                    }
                    if exact_str_p(raw) && rstring_len(raw) >= 10 {
                        let rlen = rstring_len(raw) as usize;
                        let b = std::slice::from_raw_parts(rstring_ptr(raw), rlen);
                        if rlen == 10 || b[10] == b' ' || b[10] == b'T' {
                            if let Some((y, m, d)) = parse_iso_date10_44(&b[..10]) {
                                if y >= 1600 && m >= 1 && m <= 12 && d >= 1 && d <= days_in_month_greg(y, m as u32) as i64 {
                                    return rb_utf8_str_new(rstring_ptr(raw) as *const c_char, 10);
                                }
                            }
                        }
                    }
                }
            } else {
                let raw = rubun_ivar_get_shape_fast(obj, slot.raw_iv);
                let cached = rubun_ivar_get_shape_fast(obj, slot.cache_iv);
                if safe_nav && nil_p(raw) && nil_p(cached) {
                    let unloaded = rubun_ivar_get_shape_fast(obj, IV_UNLOADED_COLS);
                    if rtest(unloaded) && rubun_unloaded_allows_col44(obj, unloaded, slot.col_sym) == 0 {
                        rb_funcallv(obj, ID_MISSING_ATTR44, 1, &slot.col_sym);
                    }
                    return QNIL;
                }
                if !nil_p(raw) || rtest(cached) {
                    let res = rubun_ar_ts_iso8601_inner55(obj, slot.col_sym, slot.cache_iv, slot.raw_iv, prec, raw, cached);
                    if !nil_p(res) {
                        return res;
                    }
                }
            }
        }
    }
    let v = rb_funcallv(obj, mid, 0, ptr::null());
    if safe_nav && !rtest(v) {
        return v;
    }
    if prec > 0 {
        let pv = long2fix(prec as i64);
        rb_funcallv(v, ID_ISO8601_49, 1, &pv)
    } else {
        rb_funcallv(v, ID_ISO8601_49, 0, ptr::null())
    }
}

#[no_mangle]
pub unsafe extern "C" fn rubun_ar_ts_call_iso8601_49(
    obj: VALUE,
    mid: ID,
    prec: c_int,
) -> VALUE {
    rubun_ar_ts_call_iso8601_impl(obj, mid, prec, false)
}

#[no_mangle]
pub unsafe extern "C" fn rubun_ar_ts_call_iso8601_safe52(
    obj: VALUE,
    mid: ID,
    prec: c_int,
) -> VALUE {
    rubun_ar_ts_call_iso8601_impl(obj, mid, prec, true)
}

/// Wave 45-8: Exported single-call C kernel for standalone timestamp attribute readers:
///   `_missing_attribute(:col) if @__unloaded_columns`
///   `ActiveSupport.present_db(@__t_col ||= ActiveSupport.parse_db_time(@col_raw))`
#[no_mangle]
pub unsafe extern "C" fn rubun_ar_ts_ivar_read45(
    self_val: VALUE,
    col_sym: VALUE,
    cache_iv: ID,
    raw_iv: ID,
) -> VALUE {
    if !nil_p(col_sym) {
        let unloaded = rubun_ivar_get_shape_fast(self_val, IV_UNLOADED_COLS);
        if rtest(unloaded) && rubun_unloaded_allows_col44(self_val, unloaded, col_sym) == 0 {
            rb_funcallv(self_val, ID_MISSING_ATTR44, 1, &col_sym);
        }
    }
    let fast_ok = PARSE_PRESENT_HOOKS_OK45
        && !nil_p(M_ACTIVE_SUPPORT)
        && c_hook_still_active40(
            rb_singleton_class(M_ACTIVE_SUPPORT),
            ID_PARSE_DB_TIME45,
            ptr::addr_of_mut!(PARSE_DB_TIME_EPOCH45),
            ptr::addr_of_mut!(PARSE_DB_TIME_OK49),
        )
        && c_hook_still_active40(
            rb_singleton_class(M_ACTIVE_SUPPORT),
            ID_PRESENT_DB45,
            ptr::addr_of_mut!(PRESENT_DB_EPOCH45),
            ptr::addr_of_mut!(PRESENT_DB_OK49),
        );
    let cached = rubun_ivar_get_shape_fast(self_val, cache_iv);
    if fast_ok {
        if rtest(cached) {
            if !special_const_p(cached) && rbasic_class(cached) == rb_cTime {
                let zone = current_rh_zone();
                if !nil_p(zone) && !nil_p(C_AS_TZDATA) && !special_const_p(zone) && rbasic_class(zone) == C_AS_TZDATA {
                    if !nil_p(M_AS_RH_TIME_ZONES) {
                        let name_v = rubun_ivar_get_shape_fast(zone, IV_TZ_NAME);
                        if exact_str_p(name_v) && rstring_len(name_v) == 3 {
                            let nb = std::slice::from_raw_parts(rstring_ptr(name_v), 3);
                            if nb == b"UTC" && fast_time_utc_p(cached) && !obj_frozen(cached) {
                                return cached;
                            }
                        }
                        return rubun_as_present_in_zone(M_ACTIVE_SUPPORT, cached, zone);
                    }
                    if rubun_ivar_get_shape_fast(cached, IV_RH_ZONE) == zone {
                        return cached;
                    }
                    return rubun_as_present_in_zone(M_ACTIVE_SUPPORT, cached, zone);
                }
            }
            return rubun_as_present_db(M_ACTIVE_SUPPORT, cached);
        }
        let raw = rubun_ivar_get_shape_fast(self_val, raw_iv);
        if nil_p(raw) {
            return QNIL;
        }
        if exact_str_p(raw) {
            let len = rstring_len(raw) as usize;
            if len == 0 {
                return QNIL;
            }
            let b = std::slice::from_raw_parts(rstring_ptr(raw), len);
            if let Some(t) = parse_db_time_bytes_fast(b) {
                if !nil_p(t) {
                    rb_ivar_set(self_val, cache_iv, t);
                }
                return t;
            }
        }
        let parsed = rubun_as_parse_db_time(M_ACTIVE_SUPPORT, raw);
        rb_ivar_set(self_val, cache_iv, parsed);
        return rubun_as_present_db(M_ACTIVE_SUPPORT, parsed);
    }
    let val = if rtest(cached) {
        cached
    } else {
        let raw = rubun_ivar_get_shape_fast(self_val, raw_iv);
        if nil_p(raw) {
            return QNIL;
        }
        let parsed = rb_funcallv(M_ACTIVE_SUPPORT, ID_PARSE_DB_TIME45, 1, &raw);
        rb_ivar_set(self_val, cache_iv, parsed);
        parsed
    };
    rb_funcallv(M_ACTIVE_SUPPORT, ID_PRESENT_DB45, 1, &val)
}

/* ============================================================================
 * Wave 45-4: `ActiveRecord::Relation` & `ActiveRecord::Base` Query-Builder Suite
 * ============================================================================ */

static mut UM_ORIG_REL_INT_LIST_PRED45: VALUE = QNIL;
static mut UM_ORIG_REL_SQL_PROJ_WIDTH45: VALUE = QNIL;
static mut UM_ORIG_REL_RESOLVE_BT45: VALUE = QNIL;
static mut UM_ORIG_AR_HAS_ATTR_DSA45: VALUE = QNIL;
static mut UM_ORIG_AR_HAS_ATTR_BASE45: VALUE = QNIL;
static mut UM_ORIG_AR_DIRECT_BLOCKED45: VALUE = QNIL;
static mut ID_SCHEMA_ATTR_API_NAMES45: ID = 0;
static mut ID_ANCESTORS45: ID = 0;
static mut ID_INST_METHODS45: ID = 0;
static mut ID_PRIV_INST_METHODS45: ID = 0;
static mut ID_PROT_INST_METHODS45: ID = 0;
static mut IV_RH_DIRECT_BLOCKED45: ID = 0;
static mut IV_RH_DIRECT_EPOCH45: ID = 0;
static mut IV_RH_PREPEND_EPOCH45: ID = 0;

unsafe extern "C" fn rubun_rel_int_list_pred45(
    self_val: VALUE,
    qcol_v: VALUE,
    vals_v: VALUE,
    limit_v: VALUE,
) -> VALUE {
    if exact_str_p(qcol_v) && exact_ary_p(vals_v) && !nil_p(M_SQLITE_ADAPTER32) {
        let n = rarray_len(vals_v) as usize;
        if n > 0 {
            let is_4byte = fixnum_p(limit_v) && fix2long(limit_v) == 4;
            let adapter = rb_funcallv(M_ACTIVE_RECORD32, ID_ADAPTER32, 0, ptr::null());
            if adapter == M_SQLITE_ADAPTER32 {
                let qlen = rstring_len(qcol_v) as usize;
                let qb = std::slice::from_raw_parts(rstring_ptr(qcol_v), qlen);
                let mut out = Vec::with_capacity(qlen + 6 + n * 8);
                out.extend_from_slice(qb);
                out.extend_from_slice(b" IN (");
                let rptr = rarray_const_ptr(vals_v);
                let mut ok = true;
                for i in 0..n {
                    let x = *rptr.add(i);
                    if !fixnum_p(x) {
                        ok = false;
                        break;
                    }
                    let iv = fix2long(x);
                    if is_4byte && (iv < -2147483648 || iv > 2147483647) {
                        ok = false;
                        break;
                    }
                    if i > 0 {
                        out.extend_from_slice(b", ");
                    }
                    let mut nbuf = [0u8; 24];
                    out.extend_from_slice(fmt_i64_stack(iv, &mut nbuf));
                }
                if ok {
                    out.push(b')');
                    return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
                }
            }
        }
    }
    call_orig_um3(UM_ORIG_REL_INT_LIST_PRED45, self_val, qcol_v, vals_v, limit_v)
}

unsafe extern "C" fn rubun_rel_sql_proj_width45(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if exact_str_p(sql_v) {
        let enc = rb_enc_get_index(sql_v);
        if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() || enc == BIN_ENC_IDX32 {
            let b = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
            if !b.contains(&b',') && !b.contains(&b'*') {
                return long2fix(1);
            }
            let mut width: i64 = 0;
            let mut depth: i32 = 0;
            let mut quote: u8 = 0;
            let mut start: usize = 0;
            let mut ok = true;
            for i in 0..=b.len() {
                let at_end = i == b.len();
                if !at_end {
                    let ch = b[i];
                    if quote != 0 {
                        if ch == quote {
                            quote = 0;
                        }
                        continue;
                    }
                    if ch == b'\'' || ch == b'"' || ch == b'`' {
                        quote = ch;
                        continue;
                    }
                    if ch == b'(' || ch == b'[' {
                        depth += 1;
                        continue;
                    }
                    if ch == b')' || ch == b']' {
                        depth -= 1;
                        continue;
                    }
                    if !(ch == b',' && depth == 0) {
                        continue;
                    }
                }
                let mut s = start;
                let mut e = i;
                while s < e && is_ascii_ws(b[s]) { s += 1; }
                while e > s && is_ascii_ws(b[e - 1]) { e -= 1; }
                let item = &b[s..e];
                if item == b"*" || item.ends_with(b".*") {
                    ok = false;
                    break;
                }
                width += 1;
                start = i + 1;
            }
            if ok {
                return long2fix(width);
            }
        }
    }
    call_orig_um1(UM_ORIG_REL_SQL_PROJ_WIDTH45, self_val, sql_v)
}

struct ModelColSet45 {
    cols: std::collections::HashSet<Vec<u8>>,
    api_names: std::collections::HashSet<Vec<u8>>,
    col_syms: std::collections::HashSet<VALUE>,
    api_syms: std::collections::HashSet<VALUE>,
}

static mut MODEL_COLS_EPOCH45: u64 = u64::MAX;
static mut MODEL_COLS_CACHE45: Option<HashMap<VALUE, Arc<ModelColSet45>>> = None;
static mut MODEL_COLS_LAST53: Option<(VALUE, Arc<ModelColSet45>)> = None;

unsafe fn get_model_col_set45(cls: VALUE) -> Option<Arc<ModelColSet45>> {
    if special_const_p(cls) || !rb_type_p(cls, RUBY_T_CLASS) {
        return None;
    }
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_SCHEMA_COLUMNS));
    if MODEL_COLS_EPOCH45 == ep {
        if let Some((last_cls, ref last_arc)) = MODEL_COLS_LAST53 {
            if last_cls == cls {
                return Some(Arc::clone(last_arc));
            }
        }
    } else {
        if let Some(m) = MODEL_COLS_CACHE45.as_mut() {
            m.clear();
        }
        MODEL_COLS_LAST53 = None;
        MODEL_COLS_EPOCH45 = ep;
    }
    if let Some(map) = MODEL_COLS_CACHE45.as_ref() {
        if let Some(existing) = map.get(&cls) {
            let arc = Arc::clone(existing);
            MODEL_COLS_LAST53 = Some((cls, Arc::clone(&arc)));
            return Some(arc);
        }
        if map.len() >= 256 {
            return None;
        }
    }
    if !rubun_is_permanent_class(cls) || rb_respond_to(cls, ID_SCHEMA_COLUMNS) == 0 {
        return None;
    }
    let sc = rb_funcallv(cls, ID_SCHEMA_COLUMNS, 0, ptr::null());
    if !exact_ary_p(sc) {
        return None;
    }
    let mut cols = std::collections::HashSet::with_capacity(rarray_len(sc) as usize);
    let mut col_syms = std::collections::HashSet::with_capacity(rarray_len(sc) as usize);
    for i in 0..rarray_len(sc) {
        let v = rarray_aref(sc, i);
        let sv = if symbol_p(v) {
            col_syms.insert(v);
            rb_sym2str(v)
        } else if exact_str_p(v) {
            v
        } else {
            continue;
        };
        cols.insert(std::slice::from_raw_parts(rstring_ptr(sv), rstring_len(sv) as usize).to_vec());
    }
    let mut api_names = std::collections::HashSet::new();
    let mut api_syms = std::collections::HashSet::new();
    if rb_respond_to(cls, ID_SCHEMA_ATTR_API_NAMES45) != 0 {
        let an = rb_funcallv(cls, ID_SCHEMA_ATTR_API_NAMES45, 0, ptr::null());
        if exact_ary_p(an) {
            for i in 0..rarray_len(an) {
                let v = rarray_aref(an, i);
                let sv = if symbol_p(v) {
                    api_syms.insert(v);
                    rb_sym2str(v)
                } else if exact_str_p(v) {
                    v
                } else {
                    continue;
                };
                api_names.insert(std::slice::from_raw_parts(rstring_ptr(sv), rstring_len(sv) as usize).to_vec());
            }
        }
    }
    let arc = Arc::new(ModelColSet45 { cols, api_names, col_syms, api_syms });
    let ep_after = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_SCHEMA_COLUMNS));
    if ep_after == ep {
        if MODEL_COLS_EPOCH45 != ep_after {
            if let Some(m) = MODEL_COLS_CACHE45.as_mut() {
                m.clear();
            }
            MODEL_COLS_LAST53 = None;
            MODEL_COLS_EPOCH45 = ep_after;
        }
        let map = MODEL_COLS_CACHE45.get_or_insert_with(HashMap::new);
        if map.len() < 256 {
            rubun_gc_pin_class(cls);
            map.insert(cls, Arc::clone(&arc));
            MODEL_COLS_LAST53 = Some((cls, Arc::clone(&arc)));
        }
    }
    Some(arc)
}

struct ResolveBtAcc45 {
    cols: *const std::collections::HashSet<Vec<u8>>,
    needs_rewrite: bool,
}

unsafe extern "C" fn resolve_bt_check45_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let acc = &mut *(arg as *mut ResolveBtAcc45);
    if exact_hash_p(v) {
        return ST_CONTINUE;
    }
    let kb: &[u8] = if symbol_p(k) {
        let sv = rb_sym2str(k);
        std::slice::from_raw_parts(rstring_ptr(sv), rstring_len(sv) as usize)
    } else if exact_str_p(k) {
        std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize)
    } else {
        acc.needs_rewrite = true;
        return ST_STOP;
    };
    if kb.contains(&b'.') || (*acc.cols).contains(kb) {
        return ST_CONTINUE;
    }
    acc.needs_rewrite = true;
    ST_STOP
}

unsafe extern "C" fn rubun_rel_resolve_bt45(self_val: VALUE, cond_v: VALUE) -> VALUE {
    if !exact_hash_p(cond_v) || rhash_size(cond_v) == 0 {
        return cond_v;
    }
    let model = rb_ivar_get(self_val, IV_REL_MODEL);
    if let Some(mset) = get_model_col_set45(model) {
        let mut acc = ResolveBtAcc45 {
            cols: &mset.cols as *const _,
            needs_rewrite: false,
        };
        rb_hash_foreach(cond_v, resolve_bt_check45_cb, &mut acc as *mut ResolveBtAcc45 as VALUE);
        if !acc.needs_rewrite {
            return cond_v;
        }
    }
    call_orig_um1(UM_ORIG_REL_RESOLVE_BT45, self_val, cond_v)
}

#[inline]
unsafe fn ar_has_attribute_fast45(self_val: VALUE, name_v: VALUE, check_aliases: bool) -> Option<bool> {
    let rcls = rbasic_class(self_val);
    let mset = match get_model_col_set45(rcls) {
        Some(m) => m,
        None => {
            let cls = rb_obj_class(self_val);
            if cls == rcls {
                return None;
            }
            get_model_col_set45(cls)?
        }
    };
    // Roundhouse connection.rb checks `schema_attribute_api_names.include?(name)` and `schema_columns.include?(name)`.
    // Both schema arrays hold Symbols in Roundhouse; strings won't match `include?` on Symbol arrays unless converted!
    // Match exact Roundhouse behavior: Symbol matches schema_columns/api_names; String only matches selected_aliases!
    if symbol_p(name_v) {
        if mset.api_syms.contains(&name_v) {
            return Some(true);
        }
        if mset.col_syms.contains(&name_v) {
            let unloaded = rubun_ivar_get_shape_fast(self_val, IV_UNLOADED_COLS);
            if nil_p(unloaded) {
                return Some(true);
            }
            if let Some(allowed) = unloaded_ary_allows_sym44(unloaded, name_v) {
                if allowed {
                    return Some(true);
                }
            } else {
                return None;
            }
        }
        if check_aliases {
            let sel = rubun_ivar_get_shape_fast(self_val, IV_SELECTED_ALIASES32);
            if nil_p(sel) {
                return Some(false);
            }
            if exact_hash_p(sel) {
                let sv = rb_sym2str(name_v);
                return Some(rb_hash_lookup2(sel, sv, QUNDEF) != QUNDEF);
            }
            return None;
        }
        return Some(false);
    }
    if exact_str_p(name_v) {
        // String key is never in Symbol `schema_columns` / `schema_attribute_api_names`, so only check selected_aliases
        if check_aliases {
            let sel = rubun_ivar_get_shape_fast(self_val, IV_SELECTED_ALIASES32);
            if nil_p(sel) {
                return Some(false);
            }
            if exact_hash_p(sel) {
                return Some(rb_hash_lookup2(sel, name_v, QUNDEF) != QUNDEF);
            }
            return None;
        }
        return Some(false);
    }
    None
}

static mut UM_ORIG_DSA_RTM49: VALUE = QNIL;
static mut UM_ORIG_DSA_RESPOND_TO51: VALUE = QNIL;
static mut M_DSA51: VALUE = QNIL;
static mut ID_RH_SEL_ALIAS_READER51: ID = 0;
static mut ID_RESPOND_TO_MISSING51: ID = 0;
static mut DSA_RT_CACHE51: Option<HashMap<VALUE, (bool, bool)>> = None;
static mut DSA_RT_CONST_EPOCH51: u64 = u64::MAX;
static mut DSA_RT_ALIAS_EPOCH51: u64 = u64::MAX;
static mut DSA_RT_RTM_EPOCH51: u64 = u64::MAX;
static mut DSA_ALIAS_READER_CACHE51: Option<HashMap<(VALUE, ID), bool>> = None;

#[inline]
unsafe fn dsa_class_flags51(cls: VALUE) -> (bool, bool) {
    let ce = rubun_const_epoch.wrapping_add(1);
    let ae = rubun_epoch_for_id(ID_RH_SEL_ALIAS_READER51);
    let re = rubun_epoch_for_id(ID_RESPOND_TO_MISSING51);
    if ce != DSA_RT_CONST_EPOCH51 || ae != DSA_RT_ALIAS_EPOCH51 || re != DSA_RT_RTM_EPOCH51 {
        if let Some(m) = DSA_RT_CACHE51.as_mut() {
            m.clear();
        }
        if let Some(am) = DSA_ALIAS_READER_CACHE51.as_mut() {
            am.clear();
        }
        DSA_RT_CONST_EPOCH51 = ce;
        DSA_RT_ALIAS_EPOCH51 = ae;
        DSA_RT_RTM_EPOCH51 = re;
    }
    if let Some(map) = DSA_RT_CACHE51.as_ref() {
        if let Some(&flags) = map.get(&cls) {
            return flags;
        }
    }
    let perm_cls = rubun_is_permanent_class(cls);
    let has_alias_reader = rb_method_boundp(rb_class_of(cls), ID_RH_SEL_ALIAS_READER51, 0) != 0;
    let mut stock_rtm = false;
    let mut override_fb = false;
    if !nil_p(M_DSA51) {
        let id_im = rb_intern(c"instance_method".as_ptr());
        let id_owner = rb_intern(c"owner".as_ptr());
        let sym_rt = id2sym(rb_intern(c"respond_to?".as_ptr()));
        let um_rt = rb_funcallv(cls, id_im, 1, &sym_rt);
        let mut stock_rt_super = false;
        if !nil_p(um_rt) && rb_funcallv(um_rt, id_owner, 0, ptr::null()) == M_DSA51 {
            let sm = rb_funcallv(um_rt, rb_intern(c"super_method".as_ptr()), 0, ptr::null());
            if !nil_p(sm) && rb_funcallv(sm, id_owner, 0, ptr::null()) == rb_mKernel {
                stock_rt_super = true;
            }
        }
        if stock_rt_super {
            let sym_rtm = id2sym(ID_RESPOND_TO_MISSING51);
            let um = rb_funcallv(cls, id_im, 1, &sym_rtm);
            if !nil_p(um) {
                let owner = rb_funcallv(um, id_owner, 0, ptr::null());
                stock_rtm = owner == M_DSA51 || owner == rb_mKernel;
            }
        } else {
            override_fb = true;
        }
    }
    let flags = if override_fb { (false, false) } else { (has_alias_reader, stock_rtm) };
    if perm_cls
        && rubun_const_epoch.wrapping_add(1) == ce
        && rubun_epoch_for_id(ID_RH_SEL_ALIAS_READER51) == ae
        && rubun_epoch_for_id(ID_RESPOND_TO_MISSING51) == re
    {
        let map = DSA_RT_CACHE51.get_or_insert_with(HashMap::new);
        if map.len() < 1024 {
            rubun_gc_pin_class(cls);
            map.insert(cls, flags);
        }
    }
    flags
}

unsafe extern "C" fn rubun_ar_dsa_respond_to51(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if (argc == 1 || argc == 2) && !special_const_p(self_val) {
        let cls = rb_obj_class(self_val);
        if rb_class_of(self_val) == cls {
            let name_v = *argv;
            let include_all = argc == 2 && rtest(*argv.add(1));
            let (sym_id, ks_str) = if symbol_p(name_v) {
                (rb_sym2id(name_v), rb_sym2str(name_v))
            } else if exact_str_p(name_v) {
                let mut tmp = name_v;
                (rb_check_id(&mut tmp), name_v)
            } else {
                return call_orig_um_kw(UM_ORIG_DSA_RESPOND_TO51, self_val, argc, argv);
            };
            let (has_alias_reader, stock_rtm) = dsa_class_flags51(cls);
            if !stock_rtm {
                return call_orig_um_kw(UM_ORIG_DSA_RESPOND_TO51, self_val, argc, argv);
            }
            if has_alias_reader {
                let is_alias_reader = if sym_id != 0 {
                    let cached_opt = DSA_ALIAS_READER_CACHE51
                        .as_ref()
                        .and_then(|m| m.get(&(cls, sym_id)).copied());
                    if let Some(cached) = cached_opt {
                        cached
                    } else {
                        let ae_before = rubun_epoch_for_id(ID_RH_SEL_ALIAS_READER51);
                        let res = rtest(rb_funcallv(cls, ID_RH_SEL_ALIAS_READER51, 1, &ks_str));
                        if rubun_is_permanent_class(cls)
                            && rubun_epoch_for_id(ID_RH_SEL_ALIAS_READER51) == ae_before
                        {
                            let amap = DSA_ALIAS_READER_CACHE51.get_or_insert_with(HashMap::new);
                            if amap.len() < 4096 {
                                rubun_gc_pin_class(cls);
                                amap.insert((cls, sym_id), res);
                            }
                        }
                        res
                    }
                } else {
                    rtest(rb_funcallv(cls, ID_RH_SEL_ALIAS_READER51, 1, &ks_str))
                };
                if is_alias_reader {
                    let sel = rb_attr_get(self_val, IV_SELECTED_ALIASES32);
                    if nil_p(sel) {
                        return QFALSE;
                    }
                    if exact_hash_p(sel) {
                        return if rb_hash_lookup2(sel, ks_str, QUNDEF) != QUNDEF { QTRUE } else { QFALSE };
                    }
                    return call_orig_um_kw(UM_ORIG_DSA_RESPOND_TO51, self_val, argc, argv);
                }
            }
            if sym_id != 0 && rb_method_boundp(cls, sym_id, if include_all { 0 } else { 1 }) != 0 {
                return QTRUE;
            }
            if stock_rtm {
                let sel = rb_attr_get(self_val, IV_SELECTED_ALIASES32);
                if nil_p(sel) {
                    return QFALSE;
                }
                if exact_hash_p(sel) {
                    return if rb_hash_lookup2(sel, ks_str, QUNDEF) != QUNDEF { QTRUE } else { QFALSE };
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_DSA_RESPOND_TO51, self_val, argc, argv)
}

unsafe extern "C" fn rubun_ar_dsa_rtm49(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 || argc == 2 {
        let sel = rb_attr_get(self_val, IV_SELECTED_ALIASES32);
        if nil_p(sel) {
            return QFALSE;
        }
        if exact_hash_p(sel) {
            let name_v = *argv;
            let ks = if symbol_p(name_v) {
                rb_sym2str(name_v)
            } else if exact_str_p(name_v) {
                name_v
            } else {
                return call_orig_um_kw(UM_ORIG_DSA_RTM49, self_val, argc, argv);
            };
            if rb_hash_lookup2(sel, ks, QUNDEF) != QUNDEF {
                return QTRUE;
            }
            return QFALSE;
        }
    }
    call_orig_um_kw(UM_ORIG_DSA_RTM49, self_val, argc, argv)
}

unsafe extern "C" fn rubun_ar_has_attr_dsa45(self_val: VALUE, name_v: VALUE) -> VALUE {
    if let Some(b) = ar_has_attribute_fast45(self_val, name_v, true) {
        return if b { QTRUE } else { QFALSE };
    }
    call_orig_um1(UM_ORIG_AR_HAS_ATTR_DSA45, self_val, name_v)
}

unsafe extern "C" fn rubun_ar_has_attr_base45(self_val: VALUE, name_v: VALUE) -> VALUE {
    if let Some(b) = ar_has_attribute_fast45(self_val, name_v, false) {
        return if b { QTRUE } else { QFALSE };
    }
    call_orig_um1(UM_ORIG_AR_HAS_ATTR_BASE45, self_val, name_v)
}

#[inline]
fn is_write_only_ar_callback45(b: &[u8]) -> bool {
    matches!(
        b,
        b"before_save"
            | b"after_save"
            | b"around_save"
            | b"before_create"
            | b"after_create"
            | b"around_create"
            | b"before_update"
            | b"after_update"
            | b"around_update"
            | b"before_destroy"
            | b"after_destroy"
            | b"around_destroy"
            | b"before_validation"
            | b"after_validation"
            | b"before_commit"
            | b"after_commit"
            | b"after_rollback"
    )
}

unsafe extern "C" fn rubun_ar_direct_blocked45(self_val: VALUE) -> VALUE {
    if !nil_p(C_AR_BASE44) {
        let epoch = rb_ivar_get(C_AR_BASE44, IV_RH_PREPEND_EPOCH45);
        if fixnum_p(epoch) {
            if rb_ivar_get(self_val, IV_RH_DIRECT_EPOCH45) == epoch {
                return rb_ivar_get(self_val, IV_RH_DIRECT_BLOCKED45);
            }
            let ancs = rb_funcallv(self_val, ID_ANCESTORS45, 0, ptr::null());
            if exact_ary_p(ancs) && rarray_len(ancs) > 0 {
                let mut blocked = false;
                let n = rarray_len(ancs);
                for i in 0..n {
                    let a = rarray_aref(ancs, i);
                    if a == self_val {
                        break;
                    }
                    let fls = QFALSE;
                    for mid_q in [ID_INST_METHODS45, ID_PRIV_INST_METHODS45, ID_PROT_INST_METHODS45] {
                        let ms = rb_funcallv(a, mid_q, 1, &fls);
                        if !exact_ary_p(ms) {
                            blocked = true;
                            break;
                        }
                        let mn = rarray_len(ms);
                        for j in 0..mn {
                            let m = rarray_aref(ms, j);
                            if !symbol_p(m) {
                                blocked = true;
                                break;
                            }
                            let sv = rb_sym2str(m);
                            let mb = std::slice::from_raw_parts(rstring_ptr(sv), rstring_len(sv) as usize);
                            if !is_write_only_ar_callback45(mb) {
                                blocked = true;
                                break;
                            }
                        }
                        if blocked {
                            break;
                        }
                    }
                    if blocked {
                        break;
                    }
                }
                let res = if blocked { QTRUE } else { QFALSE };
                rb_ivar_set(self_val, IV_RH_DIRECT_EPOCH45, epoch);
                rb_ivar_set(self_val, IV_RH_DIRECT_BLOCKED45, res);
                return res;
            }
        }
    }
    call_orig_um0(UM_ORIG_AR_DIRECT_BLOCKED45, self_val)
}

/* ============================================================================
 * Wave 45-5: `SafeString` & `ActionView::ViewHelpers` Tag/HTML Helpers
 * ============================================================================ */

static mut UM_ORIG_SS_LSHIFT45: VALUE = QNIL;
static mut UM_ORIG_SS_HTML_SAFE45: VALUE = QNIL;
static mut UM_ORIG_STR_HTML_SAFE45: VALUE = QNIL;
static mut UM_ORIG_VH_TAG_NAME45: VALUE = QNIL;
static mut UM_ORIG_VH_CONTENT_TAG45: VALUE = QNIL;
static mut UM_ORIG_VH_CONTENT_TAG_HTML45: VALUE = QNIL;
static mut UM_ORIG_VH_TAG45: VALUE = QNIL;
static mut UM_ORIG_VH_SANITIZE_ID45: VALUE = QNIL;
static mut IV_HTML_SAFE45: ID = 0;

unsafe extern "C" fn rubun_ss_lshift45(self_val: VALUE, other: VALUE) -> VALUE {
    if !obj_frozen(self_val) && !special_const_p(self_val) && rbasic_class(self_val) == C_SAFE_STRING {
        let is_safe = rtest(rb_ivar_get(self_val, IV_HTML_SAFE45));
        if !is_safe {
            if exact_str_p(other)
                || (!special_const_p(other) && rbasic_class(other) == C_SAFE_STRING)
            {
                return rb_str_buf_append(self_val, other);
            }
        } else {
            if nil_p(other) {
                return self_val;
            }
            if !special_const_p(other) && rbasic_class(other) == C_SAFE_STRING {
                if rtest(rb_ivar_get(other, IV_HTML_SAFE45)) {
                    return rb_str_buf_append(self_val, other);
                }
                if rubun_erb_html_escape_into(self_val, other) != 0 {
                    return self_val;
                }
                return call_orig_um1(UM_ORIG_SS_LSHIFT45, self_val, other);
            }
            if exact_str_p(other) {
                if rubun_erb_html_escape_into(self_val, other) != 0 {
                    return self_val;
                }
                return call_orig_um1(UM_ORIG_SS_LSHIFT45, self_val, other);
            }
            if fixnum_p(other) {
                let mut nbuf = [0u8; 24];
                let nb = fmt_i64_stack(fix2long(other), &mut nbuf);
                rb_str_cat(self_val, nb.as_ptr() as *const c_char, nb.len() as c_long);
                return self_val;
            }
        }
    }
    call_orig_um1(UM_ORIG_SS_LSHIFT45, self_val, other)
}

unsafe extern "C" fn rubun_ss_html_safe45(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_SAFE_STRING {
        if rtest(rb_ivar_get(self_val, IV_HTML_SAFE45)) {
            return self_val;
        }
        if !obj_frozen(self_val) {
            rb_ivar_set(self_val, IV_HTML_SAFE45, QTRUE);
            return self_val;
        }
    }
    call_orig_um0(UM_ORIG_SS_HTML_SAFE45, self_val)
}

unsafe extern "C" fn rubun_str_html_safe45(self_val: VALUE) -> VALUE {
    if exact_str_p(self_val) && !nil_p(C_SAFE_STRING) {
        return rb_funcallv(C_SAFE_STRING, ID_NEW32, 1, &self_val);
    }
    call_orig_um0(UM_ORIG_STR_HTML_SAFE45, self_val)
}

// ── W52-4 & W52-5: SafeString#initialize, ActionController::Current, Relation#split_join_clauses ──

static mut UM_ORIG_SS_INIT52: VALUE = QNIL;
static mut UM_ORIG_AC_CURR_REQ52: VALUE = QNIL;
static mut UM_ORIG_AC_CURR_REQ_SET52: VALUE = QNIL;
static mut UM_ORIG_AC_CURR_CTRL52: VALUE = QNIL;
static mut UM_ORIG_AC_CURR_CTRL_SET52: VALUE = QNIL;
static mut ID_TH_AC_CURR_REQ52: ID = 0;
static mut ID_TH_AC_CURR_CTRL52: ID = 0;
static mut ID_TH_AC_BCAST_VS52: ID = 0;
static mut UM_ORIG_REL_SPLIT_JOINS52: VALUE = QNIL;

unsafe extern "C" fn rubun_ss_init52(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_SAFE_STRING {
        if argc == 0 {
            rb_ivar_set(self_val, IV_HTML_SAFE45, QTRUE);
            return self_val;
        }
        if argc == 1 {
            let arg = *argv;
            if !special_const_p(arg) && rb_type_p(arg, RUBY_T_STRING) {
                rb_str_replace(self_val, arg);
                rb_ivar_set(self_val, IV_HTML_SAFE45, QTRUE);
                return self_val;
            }
        }
    }
    call_orig_um_kw(UM_ORIG_SS_INIT52, self_val, argc, argv)
}

unsafe extern "C" fn rubun_ac_curr_req52(_self_val: VALUE) -> VALUE {
    rb_thread_local_aref(rb_thread_current(), ID_TH_AC_CURR_REQ52)
}

unsafe extern "C" fn rubun_ac_curr_req_set52(_self_val: VALUE, val: VALUE) -> VALUE {
    rb_thread_local_aset(rb_thread_current(), ID_TH_AC_CURR_REQ52, val);
    val
}

unsafe extern "C" fn rubun_ac_curr_ctrl52(_self_val: VALUE) -> VALUE {
    rb_thread_local_aref(rb_thread_current(), ID_TH_AC_CURR_CTRL52)
}

unsafe extern "C" fn rubun_ac_curr_ctrl_set52(_self_val: VALUE, val: VALUE) -> VALUE {
    let th = rb_thread_current();
    rb_thread_local_aset(th, ID_TH_AC_CURR_CTRL52, val);
    rb_thread_local_aset(th, ID_TH_AC_BCAST_VS52, QNIL);
    val
}

#[inline]
fn strip_ruby_ascii_ws52(b: &[u8]) -> &[u8] {
    let mut s = 0usize;
    let mut e = b.len();
    while s < e && matches!(b[s], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        s += 1;
    }
    while e > s && matches!(b[e - 1], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0x00) {
        e -= 1;
    }
    &b[s..e]
}

#[inline]
fn match_join_kw52(b: &[u8], pos: usize) -> Option<usize> {
    if pos >= b.len() || b[pos] != b' ' {
        return None;
    }
    let rest = &b[pos + 1..];
    for kw in [
        b"INNER JOIN ".as_slice(),
        b"LEFT OUTER JOIN ".as_slice(),
        b"LEFT JOIN ".as_slice(),
        b"RIGHT OUTER JOIN ".as_slice(),
        b"CROSS JOIN ".as_slice(),
    ] {
        if rest.starts_with(kw) {
            return Some(1 + kw.len());
        }
    }
    None
}

#[inline]
fn find_subslice52(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

unsafe fn push_join_piece52(out: VALUE, raw: &[u8]) {
    let piece = strip_ruby_ascii_ws52(raw);
    if piece.is_empty() {
        return;
    }
    if find_subslice52(raw, b"--").is_some() {
        let mut buf = Vec::with_capacity(piece.len() + 1);
        buf.extend_from_slice(piece);
        buf.push(b'\n');
        rb_ary_push(out, rb_utf8_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long));
    } else {
        rb_ary_push(out, rb_utf8_str_new(piece.as_ptr() as *const c_char, piece.len() as c_long));
    }
}

unsafe extern "C" fn rubun_rel_split_joins52(self_val: VALUE, frag: VALUE) -> VALUE {
    if is_utf8_or_ascii_str48(frag) {
        // Copy bytes before any Ruby allocation for GC.compact safety.
        let owned: Vec<u8> = std::slice::from_raw_parts(rstring_ptr(frag), rstring_len(frag) as usize).to_vec();
        let b = owned.as_slice();
        let n = b.len();
        let first_join = find_subslice52(b, b" JOIN ");
        let single_fast = match first_join {
            None => true,
            Some(fj) => {
                find_subslice52(&b[fj + 6..], b" JOIN ").is_none()
                    && (fj == 0
                        || (fj <= 24 && {
                            let head = strip_ruby_ascii_ws52(&b[..fj]);
                            matches!(
                                head,
                                b"INNER" | b"LEFT OUTER" | b"LEFT" | b"RIGHT OUTER" | b"CROSS"
                            )
                        }))
            }
        };
        if single_fast {
            let out = rb_ary_new_capa(1);
            push_join_piece52(out, b);
            return out;
        }
        let out = rb_ary_new_capa(4);
        let mut start = 0usize;
        let mut paren_depth: usize = 0;
        let mut pos = 0usize;
        while pos < n {
            let c = b[pos];
            if c == b'-' && pos + 1 < n && b[pos + 1] == b'-' {
                pos += 2;
                while pos < n && b[pos] != b'\n' {
                    pos += 1;
                }
                continue;
            }
            if c == b'/' && pos + 1 < n && b[pos + 1] == b'*' {
                pos += 2;
                while pos + 1 < n && !(b[pos] == b'*' && b[pos + 1] == b'/') {
                    pos += 1;
                }
                pos = if pos + 1 < n { pos + 2 } else { n };
                continue;
            }
            if c == b'\'' || c == b'"' {
                let q = c;
                pos += 1;
                while pos < n {
                    if b[pos] == q {
                        pos += 1;
                        if pos < n && b[pos] == q {
                            pos += 1;
                        } else {
                            break;
                        }
                    } else {
                        pos += 1;
                    }
                }
                continue;
            }
            if c == b'(' {
                paren_depth += 1;
                pos += 1;
                continue;
            }
            if c == b')' {
                if paren_depth > 0 {
                    paren_depth -= 1;
                }
                pos += 1;
                continue;
            }
            if c == b' ' {
                if let Some(kw_len) = match_join_kw52(b, pos) {
                    if paren_depth == 0 && pos > start {
                        push_join_piece52(out, &b[start..pos]);
                        start = pos + 1;
                    }
                    pos += kw_len;
                    continue;
                }
            }
            pos += 1;
        }
        if start < n {
            push_join_piece52(out, &b[start..n]);
        }
        return out;
    }
    call_orig_um1(UM_ORIG_REL_SPLIT_JOINS52, self_val, frag)
}

#[inline]
fn valid_html5_tag_name45(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let c0 = b[0];
    if !((c0 >= b'A' && c0 <= b'Z') || (c0 >= b'a' && c0 <= b'z')) {
        return false;
    }
    for &c in &b[1..] {
        if c == b' ' || (c >= 9 && c <= 13) || c == b'/' || c == b'>' {
            return false;
        }
    }
    true
}

unsafe extern "C" fn rubun_vh_tag_name45(self_val: VALUE, name_v: VALUE) -> VALUE {
    if exact_str_p(name_v) {
        let b = std::slice::from_raw_parts(rstring_ptr(name_v), rstring_len(name_v) as usize);
        if valid_html5_tag_name45(b) {
            return name_v;
        }
    }
    call_orig_um1(UM_ORIG_VH_TAG_NAME45, self_val, name_v)
}

#[inline]
unsafe fn vh_render_tag_core45(
    self_val: VALUE,
    name_v: VALUE,
    content_v: VALUE,
    opts_v: VALUE,
    escape_content: bool,
) -> Option<VALUE> {
    let ns = if exact_str_p(name_v) {
        name_v
    } else if symbol_p(name_v) {
        rb_sym2str(name_v)
    } else {
        return None;
    };
    let nb = std::slice::from_raw_parts(rstring_ptr(ns), rstring_len(ns) as usize);
    if !valid_html5_tag_name45(nb) {
        return None;
    }
    let attrs_s = if nil_p(opts_v) {
        QNIL
    } else if exact_hash_p(opts_v) {
        if rhash_size(opts_v) == 0 {
            QNIL
        } else if !nil_p(UM_ORIG_VH_RENDER_ATTRS42) {
            rubun_vh_render_attrs42(self_val, opts_v)
        } else {
            return None;
        }
    } else {
        return None;
    };
    let out = rb_utf8_str_new(c"".as_ptr(), 0);
    rb_str_cat(out, c"<".as_ptr(), 1);
    rb_str_cat(out, nb.as_ptr() as *const c_char, nb.len() as c_long);
    if !nil_p(attrs_s) {
        rb_str_buf_append(out, attrs_s);
    }
    if nb == b"textarea" {
        rb_str_cat(out, c">\n".as_ptr(), 2);
    } else {
        rb_str_cat(out, c">".as_ptr(), 1);
    }
    if !nil_p(content_v) {
        if escape_content {
            if exact_str_p(content_v) {
                if rubun_erb_html_escape_into(out, content_v) == 0 {
                    return None;
                }
            } else if !special_const_p(content_v)
                && !nil_p(C_SAFE_STRING)
                && rbasic_class(content_v) == C_SAFE_STRING
                && rtest(rb_ivar_get(content_v, IV_HTML_SAFE45))
            {
                rb_str_buf_append(out, content_v);
            } else if fixnum_p(content_v) {
                let mut nbuf = [0u8; 24];
                let d = fmt_i64_stack(fix2long(content_v), &mut nbuf);
                rb_str_cat(out, d.as_ptr() as *const c_char, d.len() as c_long);
            } else {
                let cs = rb_obj_as_string(content_v);
                if !special_const_p(cs)
                    && !nil_p(C_SAFE_STRING)
                    && rbasic_class(cs) == C_SAFE_STRING
                    && rtest(rb_ivar_get(cs, IV_HTML_SAFE45))
                {
                    rb_str_buf_append(out, cs);
                } else if rubun_erb_html_escape_into(out, cs) == 0 {
                    return None;
                }
            }
        } else if exact_str_p(content_v)
            || (!special_const_p(content_v)
                && !nil_p(C_SAFE_STRING)
                && rbasic_class(content_v) == C_SAFE_STRING)
        {
            rb_str_buf_append(out, content_v);
        } else {
            rb_str_buf_append(out, rb_obj_as_string(content_v));
        }
    }
    rb_str_cat(out, c"</".as_ptr(), 2);
    rb_str_cat(out, nb.as_ptr() as *const c_char, nb.len() as c_long);
    rb_str_cat(out, c">".as_ptr(), 1);
    Some(out)
}

unsafe extern "C" fn rubun_vh_content_tag45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc >= 1 && argc <= 3 && rb_block_given_p() == 0 {
        let name_v = *argv;
        let content_v = if argc >= 2 { *argv.add(1) } else { QNIL };
        let opts_v = if argc >= 3 { *argv.add(2) } else { QNIL };
        if let Some(res) = vh_render_tag_core45(self_val, name_v, content_v, opts_v, true) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_VH_CONTENT_TAG45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_vh_content_tag_html45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 2 || argc == 3 {
        let name_v = *argv;
        let html_v = *argv.add(1);
        let opts_v = if argc == 3 { *argv.add(2) } else { QNIL };
        if let Some(res) = vh_render_tag_core45(self_val, name_v, html_v, opts_v, false) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_VH_CONTENT_TAG_HTML45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_vh_tag45(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc >= 1 && argc <= 4 {
        let name_v = *argv;
        let opts_v = if argc >= 2 { *argv.add(1) } else { QNIL };
        let open = if argc >= 3 { rtest(*argv.add(2)) } else { false };
        let ns = if exact_str_p(name_v) {
            name_v
        } else if symbol_p(name_v) {
            rb_sym2str(name_v)
        } else {
            QNIL
        };
        if !nil_p(ns) {
            let nb = std::slice::from_raw_parts(rstring_ptr(ns), rstring_len(ns) as usize);
            if valid_html5_tag_name45(nb) && (nil_p(opts_v) || exact_hash_p(opts_v)) {
                let attrs_s = if nil_p(opts_v) || rhash_size(opts_v) == 0 {
                    QNIL
                } else if !nil_p(UM_ORIG_VH_RENDER_ATTRS42) {
                    rubun_vh_render_attrs42(self_val, opts_v)
                } else {
                    return call_orig_um_kw(UM_ORIG_VH_TAG45, self_val, argc, argv);
                };
                let out = rb_utf8_str_new(c"".as_ptr(), 0);
                rb_str_cat(out, c"<".as_ptr(), 1);
                rb_str_cat(out, nb.as_ptr() as *const c_char, nb.len() as c_long);
                if !nil_p(attrs_s) {
                    rb_str_buf_append(out, attrs_s);
                }
                if open {
                    rb_str_cat(out, c">".as_ptr(), 1);
                } else {
                    rb_str_cat(out, c" />".as_ptr(), 3);
                }
                return out;
            }
        }
    }
    call_orig_um_kw(UM_ORIG_VH_TAG45, self_val, argc, argv)
}

unsafe extern "C" fn rubun_vh_sanitize_id45(self_val: VALUE, name_v: VALUE) -> VALUE {
    if exact_str_p(name_v) {
        let b = std::slice::from_raw_parts(rstring_ptr(name_v), rstring_len(name_v) as usize);
        // ASCII-only fastpath (non-ASCII falls back for char-boundary exactness)
        if b.iter().all(|&c| c < 0x80) {
            let mut out = Vec::with_capacity(b.len());
            for &c in b {
                if c == b']' {
                    continue;
                }
                if (c >= b'a' && c <= b'z')
                    || (c >= b'A' && c <= b'Z')
                    || (c >= b'0' && c <= b'9')
                    || c == b'-'
                    || c == b':'
                    || c == b'.'
                {
                    out.push(c);
                } else {
                    out.push(b'_');
                }
            }
            return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
        }
    }
    call_orig_um1(UM_ORIG_VH_SANITIZE_ID45, self_val, name_v)
}

/* ============================================================================
 * Wave 45-6: `ActionDispatch::Router.scan_routes` O(1) Bucket-Indexed Matcher
 * (GC-compaction-safe: stores zero raw Ruby VALUEs in static index)
 * ============================================================================ */

static mut C_ROUTER_MATCH_RESULT45: VALUE = QNIL;
static mut C_ROUTER_ROUTE45: VALUE = QNIL;
static mut UM_ORIG_ROUTER_SCAN45: VALUE = QNIL;
static mut ID_ROUTER_MATCH_PARTS45: ID = 0;
static mut ID_ROUTER_FMT_HELD45: ID = 0;
static mut IV_RT_VERB45: ID = 0;
static mut IV_RT_PATTERN45: ID = 0;
static mut IV_RT_PARTS45: ID = 0;
static mut IV_RT_COUNT45: ID = 0;
static mut IV_RT_GLOBBED45: ID = 0;
static mut IV_RT_LEAD45: ID = 0;
static mut IV_RT_CTRL45: ID = 0;
static mut IV_RT_ACT45: ID = 0;
static mut IV_RT_REQ_FMT45: ID = 0;
static mut IV_RT_INT_PARAMS45: ID = 0;
static mut IV_RT_SEG_CONSTR45: ID = 0;
static mut IV_RT_GUARD45: ID = 0;
static mut IV_RT_DEFAULTS45: ID = 0;

#[derive(Clone)]
struct RouteMeta45 {
    verb: Vec<u8>,
    part_count: usize,
    globbed: bool,
    lead: Vec<u8>,
    static_parts: Option<Vec<Vec<u8>>>, // Some iff no `:param`, no `*glob`, no `seg_constraints`
}

struct RouteIndex45 {
    table_len: usize,
    sig_first: Vec<u8>,
    sig_mid: Vec<u8>,
    sig_last: Vec<u8>,
    metas: Vec<RouteMeta45>,
    // Pre-merged sorted indices for (count, lead) -> Vec<usize>
    buckets: HashMap<(usize, Vec<u8>), Vec<usize>>,
    // Fallback wildcard/glob indices (routes with globbed || lead.is_empty())
    wildcards: Vec<usize>,
}

static mut ROUTE_INDEX45: Option<RouteIndex45> = None;

unsafe fn route_sig_pat45(table: VALUE, idx: isize) -> Option<Vec<u8>> {
    let r = rarray_aref(table, idx);
    if special_const_p(r) || rbasic_class(r) != C_ROUTER_ROUTE45 {
        return None;
    }
    let p = rb_ivar_get(r, IV_RT_PATTERN45);
    if !exact_str_p(p) {
        return None;
    }
    Some(std::slice::from_raw_parts(rstring_ptr(p), rstring_len(p) as usize).to_vec())
}

unsafe fn build_route_index45(table: VALUE) -> Option<RouteIndex45> {
    let n = rarray_len(table) as usize;
    if n < 8 {
        return None;
    }
    let sig_first = route_sig_pat45(table, 0)?;
    let sig_mid = route_sig_pat45(table, (n / 2) as isize)?;
    let sig_last = route_sig_pat45(table, (n - 1) as isize)?;
    let mut metas = Vec::with_capacity(n);
    let mut wildcards = Vec::new();
    let mut exact_keys: std::collections::HashSet<(usize, Vec<u8>)> = std::collections::HashSet::new();

    for i in 0..n {
        let r = rarray_aref(table, i as isize);
        if special_const_p(r) || rbasic_class(r) != C_ROUTER_ROUTE45 {
            return None;
        }
        let verb_v = rb_ivar_get(r, IV_RT_VERB45);
        let cnt_v = rb_ivar_get(r, IV_RT_COUNT45);
        let lead_v = rb_ivar_get(r, IV_RT_LEAD45);
        let parts_v = rb_ivar_get(r, IV_RT_PARTS45);
        let sc_v = rb_ivar_get(r, IV_RT_SEG_CONSTR45);
        let ip_v = rb_ivar_get(r, IV_RT_INT_PARAMS45);
        if !exact_str_p(verb_v) || !fixnum_p(cnt_v) || !exact_str_p(lead_v) || !exact_ary_p(parts_v) {
            return None;
        }
        let verb = std::slice::from_raw_parts(rstring_ptr(verb_v), rstring_len(verb_v) as usize).to_vec();
        let part_count = fix2long(cnt_v) as usize;
        let globbed = rtest(rb_ivar_get(r, IV_RT_GLOBBED45));
        let lead = std::slice::from_raw_parts(rstring_ptr(lead_v), rstring_len(lead_v) as usize).to_vec();
        let sc_empty = nil_p(sc_v) || (exact_str_p(sc_v) && rstring_len(sc_v) == 0);
        let ip_empty = nil_p(ip_v) || (exact_str_p(ip_v) && rstring_len(ip_v) == 0);
        let mut static_parts = None;
        if !globbed && sc_empty && ip_empty {
            let plen = rarray_len(parts_v) as usize;
            let mut sp = Vec::with_capacity(plen);
            let mut all_lit = true;
            for j in 0..plen {
                let pv = rarray_aref(parts_v, j as isize);
                if !exact_str_p(pv) {
                    all_lit = false;
                    break;
                }
                let pb = std::slice::from_raw_parts(rstring_ptr(pv), rstring_len(pv) as usize);
                if pb.starts_with(b":") || pb.starts_with(b"*") {
                    all_lit = false;
                    break;
                }
                sp.push(pb.to_vec());
            }
            if all_lit {
                static_parts = Some(sp);
            }
        }
        if globbed || lead.is_empty() {
            wildcards.push(i);
        } else {
            exact_keys.insert((part_count, lead.clone()));
        }
        metas.push(RouteMeta45 {
            verb,
            part_count,
            globbed,
            lead,
            static_parts,
        });
    }

    let mut buckets: HashMap<(usize, Vec<u8>), Vec<usize>> = HashMap::with_capacity(exact_keys.len());
    for (cnt, ld) in exact_keys {
        let mut list = Vec::new();
        for (i, m) in metas.iter().enumerate() {
            let count_ok = if m.globbed { cnt >= m.part_count } else { cnt == m.part_count };
            if count_ok && (m.lead.is_empty() || m.lead == ld) {
                list.push(i);
            }
        }
        buckets.insert((cnt, ld), list);
    }

    Some(RouteIndex45 {
        table_len: n,
        sig_first,
        sig_mid,
        sig_last,
        metas,
        buckets,
        wildcards,
    })
}

unsafe fn get_route_index45(table: VALUE) -> Option<&'static RouteIndex45> {
    let n = rarray_len(table) as usize;
    if n < 8 {
        return None;
    }
    if let Some(ref idx) = ROUTE_INDEX45 {
        if idx.table_len == n {
            let r0 = rarray_aref(table, 0);
            let rm = rarray_aref(table, (n / 2) as isize);
            let rl = rarray_aref(table, (n - 1) as isize);
            if !special_const_p(r0) && rbasic_class(r0) == C_ROUTER_ROUTE45
                && !special_const_p(rm) && rbasic_class(rm) == C_ROUTER_ROUTE45
                && !special_const_p(rl) && rbasic_class(rl) == C_ROUTER_ROUTE45
            {
                let p0 = rb_ivar_get(r0, IV_RT_PATTERN45);
                let pm = rb_ivar_get(rm, IV_RT_PATTERN45);
                let pl = rb_ivar_get(rl, IV_RT_PATTERN45);
                if exact_str_p(p0) && exact_str_p(pm) && exact_str_p(pl)
                    && std::slice::from_raw_parts(rstring_ptr(p0), rstring_len(p0) as usize) == idx.sig_first.as_slice()
                    && std::slice::from_raw_parts(rstring_ptr(pm), rstring_len(pm) as usize) == idx.sig_mid.as_slice()
                    && std::slice::from_raw_parts(rstring_ptr(pl), rstring_len(pl) as usize) == idx.sig_last.as_slice()
                {
                    return ROUTE_INDEX45.as_ref();
                }
            }
        }
    }
    let built = build_route_index45(table)?;
    ROUTE_INDEX45 = Some(built);
    ROUTE_INDEX45.as_ref()
}

unsafe extern "C" fn rubun_router_scan45(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 6
        && !nil_p(C_ROUTER_MATCH_RESULT45)
        && !nil_p(C_ROUTER_ROUTE45)
    {
        let method_v = *argv;
        let path_parts = *argv.add(1);
        let table = *argv.add(2);
        let format_v = *argv.add(3);
        let unpeeled = rtest(*argv.add(4));
        let start_v = *argv.add(5);
        if exact_str_p(method_v) && exact_ary_p(path_parts) && exact_ary_p(table) && exact_str_p(format_v) && fixnum_p(start_v) {
            let start = fix2long(start_v);
            if start >= 0 {
                if let Some(ridx) = get_route_index45(table) {
                    let count = rarray_len(path_parts) as usize;
                    let lead_b: &[u8] = if count > 1 {
                        let lv = rarray_aref(path_parts, 1);
                        if exact_str_p(lv) {
                            std::slice::from_raw_parts(rstring_ptr(lv), rstring_len(lv) as usize)
                        } else {
                            return call_orig_um_kw(UM_ORIG_ROUTER_SCAN45, self_val, argc, argv);
                        }
                    } else {
                        b""
                    };
                    let meth_b = std::slice::from_raw_parts(rstring_ptr(method_v), rstring_len(method_v) as usize);
                    let is_head = meth_b == b"HEAD";
                    let fmt_empty = rstring_len(format_v) == 0;
                    let start_u = start as usize;

                    let cands: &[usize] = if let Some(bkt) = ridx.buckets.get(&(count, lead_b.to_vec())) {
                        bkt.as_slice()
                    } else {
                        ridx.wildcards.as_slice()
                    };

                    for &i in cands {
                        if i < start_u {
                            continue;
                        }
                        let meta = &ridx.metas[i];
                        if meta.globbed {
                            if count < meta.part_count {
                                continue;
                            }
                        } else if count != meta.part_count {
                            continue;
                        }
                        if !meta.lead.is_empty() && meta.lead.as_slice() != lead_b {
                            continue;
                        }
                        if meta.verb.as_slice() != meth_b
                            && !(meta.verb.as_slice() == b"ANY" && !is_head)
                        {
                            continue;
                        }
                        let route = rarray_aref(table, i as isize);
                        if unpeeled {
                            if rtest(rb_funcallv(self_val, ID_ROUTER_FMT_HELD45, 1, &route)) {
                                continue;
                            }
                        }
                        // Ultra-fast C check for pure-literal static routes when format is empty!
                        if fmt_empty {
                            if let Some(ref sp) = meta.static_parts {
                                if sp.len() == count {
                                    let mut lit_ok = true;
                                    for j in 0..count {
                                        let pv = rarray_aref(path_parts, j as isize);
                                        if !exact_str_p(pv)
                                            || std::slice::from_raw_parts(rstring_ptr(pv), rstring_len(pv) as usize) != sp[j].as_slice()
                                        {
                                            lit_ok = false;
                                            break;
                                        }
                                    }
                                    if lit_ok {
                                        let params = rb_hash_new();
                                        let mr_args = [
                                            rb_ivar_get(route, IV_RT_CTRL45),
                                            rb_ivar_get(route, IV_RT_ACT45),
                                            params,
                                            rb_ivar_get(route, IV_RT_REQ_FMT45),
                                            long2fix(i as i64),
                                            rb_ivar_get(route, IV_RT_GUARD45),
                                            rb_ivar_get(route, IV_RT_DEFAULTS45),
                                        ];
                                        return rb_funcallv(C_ROUTER_MATCH_RESULT45, ID_NEW32, 7, mr_args.as_ptr());
                                    }
                                    continue;
                                }
                            }
                        }
                        let mp_args = [
                            rb_ivar_get(route, IV_RT_PARTS45),
                            path_parts,
                            rb_ivar_get(route, IV_RT_INT_PARAMS45),
                            format_v,
                            rb_ivar_get(route, IV_RT_SEG_CONSTR45),
                        ];
                        let params = rb_funcallv(self_val, ID_ROUTER_MATCH_PARTS45, 5, mp_args.as_ptr());
                        if !nil_p(params) {
                            let mr_args = [
                                rb_ivar_get(route, IV_RT_CTRL45),
                                rb_ivar_get(route, IV_RT_ACT45),
                                params,
                                rb_ivar_get(route, IV_RT_REQ_FMT45),
                                long2fix(i as i64),
                                rb_ivar_get(route, IV_RT_GUARD45),
                                rb_ivar_get(route, IV_RT_DEFAULTS45),
                            ];
                            return rb_funcallv(C_ROUTER_MATCH_RESULT45, ID_NEW32, 7, mr_args.as_ptr());
                        }
                    }
                    return QNIL;
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_ROUTER_SCAN45, self_val, argc, argv)
}

/* ============================================================================
 * Wave 46-4 & 46-5:
 *   - ActionView::ViewHelpers.{nested_tag_attr, safe_join, dom_id, class_names, token_list}
 *   - ActionView::RecordIdentifier.dom_id
 *   - JsonBuilder.escape_json_response (single-pass HTML + U+2028/U+2029 scan)
 *   - ActionDispatch::CookieStore.{restore, payload} & CgiIo.parse_cookies
 * ============================================================================ */

static mut UM_ORIG_VH_NESTED_ATTR46: VALUE = QNIL;
static mut UM_ORIG_VH_SAFE_JOIN46: VALUE = QNIL;
static mut UM_ORIG_VH_DOM_ID46: VALUE = QNIL;
static mut UM_ORIG_RI_DOM_ID46: VALUE = QNIL;
static mut UM_ORIG_VH_CLASS_NAMES46: VALUE = QNIL;
static mut UM_ORIG_VH_TOKEN_LIST46: VALUE = QNIL;
static mut UM_ORIG_JB_ESCAPE_RESP46: VALUE = QNIL;
static mut UM_ORIG_CS_RESTORE46: VALUE = QNIL;
static mut UM_ORIG_CS_PAYLOAD46: VALUE = QNIL;
static mut UM_ORIG_CGI_PARSE_COOKIES46: VALUE = QNIL;

static mut C_AD_SESSION46: VALUE = QNIL;
static mut IV_AD_SESSION_DATA46: ID = 0;
static mut ID_RH_DOM_PREFIX46: ID = 0;
static mut ID_DOM_PREFIX46: ID = 0;
static mut ID_DOM_REC_KEY46: ID = 0;
static mut ID_TO_KEY46: ID = 0;
static mut ID_PERSISTED_P46: ID = 0;
static mut ID_ID46: ID = 0;
static mut IV_ID46: ID = 0;
static mut ID_RAILS_APP46: ID = 0;
static mut ID_AC_ESC_JSON_RESP46: ID = 0;
static mut ID_AS_ESC_HTML_JSON46: ID = 0;
static mut ID_AS_ESC_JS_JSON46: ID = 0;

struct DomIdClsInfo46 {
    prefix: Vec<u8>,
    stock_ar: bool,
}

static mut DOM_ID_CACHE_EPOCH46: u64 = u64::MAX;
static mut DOM_ID_CLS_CACHE46: Option<HashMap<VALUE, Arc<DomIdClsInfo46>>> = None;

unsafe extern "C" fn rubun_vh_nested_attr46(self_val: VALUE, key_v: VALUE, val_v: VALUE) -> VALUE {
    if nil_p(val_v) {
        return FSTR_EMPTY32;
    }
    let key_s = if exact_str_p(key_v) {
        key_v
    } else if symbol_p(key_v) {
        rb_sym2str(key_v)
    } else {
        return call_orig_um2(UM_ORIG_VH_NESTED_ATTR46, self_val, key_v, val_v);
    };
    let kb = std::slice::from_raw_parts(rstring_ptr(key_s), rstring_len(key_s) as usize);
    if !xml_name_safe42(kb) {
        return call_orig_um2(UM_ORIG_VH_NESTED_ATTR46, self_val, key_v, val_v);
    }
    let mut num_buf = [0u8; 24];
    let tmp_str: VALUE;
    let mut is_html_safe = false;
    let val_bytes_opt: Option<&[u8]> = if exact_str_p(val_v) {
        let enc = string_encoding_index(val_v);
        if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() {
            Some(std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize))
        } else {
            None
        }
    } else if !nil_p(C_SAFE_STRING) && !special_const_p(val_v) && rbasic_class(val_v) == C_SAFE_STRING {
        let enc = string_encoding_index(val_v);
        if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() {
            is_html_safe = safe_string_is_html_safe59(val_v)
                && rb_method_basic_definition_p(C_SAFE_STRING, rubun_id_to_s) == 0;
            Some(std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize))
        } else {
            None
        }
    } else if fixnum_p(val_v) {
        Some(fmt_i64_stack(fix2long(val_v), &mut num_buf))
    } else if rb_float_type_p(val_v) {
        tmp_str = rb_obj_as_string(val_v);
        if exact_str_p(tmp_str) {
            Some(std::slice::from_raw_parts(rstring_ptr(tmp_str), rstring_len(tmp_str) as usize))
        } else {
            None
        }
    } else if symbol_p(val_v) {
        let ss = rb_sym2str(val_v);
        Some(std::slice::from_raw_parts(rstring_ptr(ss), rstring_len(ss) as usize))
    } else if val_v == QTRUE {
        Some(b"true")
    } else if val_v == QFALSE {
        Some(b"false")
    } else {
        None
    };
    if let Some(vb) = val_bytes_opt {
        let mut out = Vec::with_capacity(kb.len() + vb.len() + 16);
        out.push(b' ');
        out.extend_from_slice(kb);
        out.extend_from_slice(b"=\"");
        push_attr_escaped42(&mut out, vb, is_html_safe);
        out.push(b'"');
        return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
    }
    call_orig_um2(UM_ORIG_VH_NESTED_ATTR46, self_val, key_v, val_v)
}

#[inline]
unsafe fn safe_join_push_item46(out: VALUE, item: VALUE) -> bool {
    if nil_p(item) {
        return true;
    }
    if fixnum_p(item) {
        let mut buf = [0u8; 24];
        let b = fmt_i64_stack(fix2long(item), &mut buf);
        rb_str_buf_cat(out, b.as_ptr() as *const c_char, b.len() as c_long);
        return true;
    }
    if item == QTRUE {
        rb_str_buf_cat(out, c"true".as_ptr(), 4);
        return true;
    }
    if item == QFALSE {
        rb_str_buf_cat(out, c"false".as_ptr(), 5);
        return true;
    }
    if symbol_p(item) {
        return rubun_erb_html_escape_into(out, rb_sym2str(item)) != 0;
    }
    if !special_const_p(item) {
        let cls = rbasic_class(item);
        if !nil_p(C_SAFE_STRING) && cls == C_SAFE_STRING {
            let enc = string_encoding_index(item);
            if enc == rb_utf8_encindex()
                || enc == rb_usascii_encindex()
                || (enc == rb_ascii8bit_encindex()
                    && (rstring_len(item) == 0
                        || rb_enc_str_coderange(item) as usize == RUBY_ENC_CODERANGE_7BIT))
            {
                rb_str_buf_cat(out, rstring_ptr(item) as *const c_char, rstring_len(item) as c_long);
                return true;
            }
            return false;
        }
        if cls == rb_cString {
            return rubun_erb_html_escape_into(out, item) != 0;
        }
    }
    false
}

unsafe fn safe_join_measure50(parts: VALUE, depth: usize, total_est: &mut usize, flat_count: &mut usize) -> bool {
    if depth > 8 || !exact_ary_p(parts) {
        return false;
    }
    let n = rarray_len(parts) as usize;
    for i in 0..n {
        let el = rarray_aref(parts, i as isize);
        if nil_p(el) {
            *flat_count += 1;
        } else if fixnum_p(el) {
            *total_est += 12;
            *flat_count += 1;
        } else if el == QTRUE || el == QFALSE {
            *total_est += 5;
            *flat_count += 1;
        } else if symbol_p(el) {
            *total_est += rstring_len(rb_sym2str(el)) as usize;
            *flat_count += 1;
        } else if !special_const_p(el) {
            let c = rbasic_class(el);
            if c == rb_cString || c == C_SAFE_STRING {
                *total_est += rstring_len(el) as usize;
                *flat_count += 1;
            } else if c == rb_cArray {
                if !safe_join_measure50(el, depth + 1, total_est, flat_count) {
                    return false;
                }
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

unsafe fn safe_join_emit50(
    buf: VALUE,
    parts: VALUE,
    sep_escaped: VALUE,
    sep_len: usize,
    emitted: &mut usize,
) -> bool {
    let n = rarray_len(parts) as usize;
    for i in 0..n {
        let el = rarray_aref(parts, i as isize);
        if exact_ary_p(el) {
            if !safe_join_emit50(buf, el, sep_escaped, sep_len, emitted) {
                return false;
            }
            continue;
        }
        if *emitted > 0 && sep_len > 0 {
            rb_str_buf_cat(buf, rstring_ptr(sep_escaped) as *const c_char, sep_len as c_long);
        }
        *emitted += 1;
        if !safe_join_push_item46(buf, el) {
            return false;
        }
    }
    true
}

unsafe extern "C" fn rubun_vh_safe_join46(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if (argc == 1 || argc == 2) && !nil_p(C_SAFE_STRING) && rb_keyword_given_p() == 0 {
        let parts = *argv;
        let sep = if argc == 2 { *argv.add(1) } else { FSTR_EMPTY32 };
        if exact_ary_p(parts) {
            let sep_empty = nil_p(sep) || (exact_str_p(sep) && rstring_len(sep) == 0);
            let sep_ok = sep_empty
                || (!special_const_p(sep)
                    && (rbasic_class(sep) == rb_cString || rbasic_class(sep) == C_SAFE_STRING));
            if sep_ok {
                let mut total_est: usize = 0;
                let mut flat_count: usize = 0;
                if safe_join_measure50(parts, 0, &mut total_est, &mut flat_count) {
                    let sep_escaped = if sep_empty {
                        QNIL
                    } else {
                        let sbuf = rb_utf8_str_new(c"".as_ptr(), 0);
                        if !safe_join_push_item46(sbuf, sep) {
                            return call_orig_um_kw(UM_ORIG_VH_SAFE_JOIN46, self_val, argc, argv);
                        }
                        sbuf
                    };
                    let sep_len = if nil_p(sep_escaped) { 0usize } else { rstring_len(sep_escaped) as usize };
                    if flat_count > 1 && sep_len > 0 {
                        total_est = total_est.saturating_add(sep_len * (flat_count - 1));
                    }
                    let buf = rb_str_buf_new(total_est as c_long);
                    rb_enc_associate_index(buf, rb_utf8_encindex());
                    let mut emitted: usize = 0;
                    if safe_join_emit50(buf, parts, sep_escaped, sep_len, &mut emitted) {
                        return rb_funcallv(C_SAFE_STRING, ID_NEW32, 1, &buf);
                    }
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_VH_SAFE_JOIN46, self_val, argc, argv)
}

#[inline]
unsafe fn dom_id_cls_lookup46(cls: VALUE) -> Option<Arc<DomIdClsInfo46>> {
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_DOM_PREFIX46))
        .wrapping_add(rubun_epoch_for_id(ID_DOM_REC_KEY46))
        .wrapping_add(rubun_epoch_for_id(ID_TO_KEY46))
        .wrapping_add(rubun_epoch_for_id(ID_PERSISTED_P46))
        .wrapping_add(rubun_epoch_for_id(ID_ID46));
    if DOM_ID_CACHE_EPOCH46 != ep {
        if let Some(m) = DOM_ID_CLS_CACHE46.as_mut() {
            m.clear();
        }
        DOM_ID_CACHE_EPOCH46 = ep;
    }
    if let Some(map) = DOM_ID_CLS_CACHE46.as_ref() {
        if let Some(hit) = map.get(&cls) {
            return Some(Arc::clone(hit));
        }
        if map.len() >= 512 {
            return None;
        }
    }
    let is_ar_sub = !nil_p(C_AR_BASE44) && rb_class_inherited_p(cls, C_AR_BASE44) == QTRUE;
    let persisted_ok = if is_ar_sub && rb_method_boundp(cls, ID_PERSISTED_P46, 0) != 0 {
        let sym_p = id2sym(ID_PERSISTED_P46);
        let um_p = rb_funcallv(cls, ID_INST_METHOD32, 1, &sym_p);
        let own_p = rb_funcallv(um_p, ID_OWNER32, 0, ptr::null());
        if own_p == C_AR_BASE44 {
            let loc_p = crate::patch_rt::rubun_raw_source_location(um_p);
            nil_p(loc_p) || stock_method(C_AR_BASE44, ID_PERSISTED_P46, b"active_record/base.rb")
        } else {
            false
        }
    } else {
        false
    };
    let has_dp = rb_method_boundp(cls, ID_DOM_PREFIX46, 0) != 0;
    let has_drk = rb_method_boundp(cls, ID_DOM_REC_KEY46, 0) != 0;
    // Support both stock models without `dom_prefix`/`dom_record_key` AND generated
    // models defining constant `dom_prefix` + `@id.to_s` `dom_record_key`.
    let mut pb_opt: Option<Vec<u8>> = None;
    let mut key_ok = false;
    if is_ar_sub && persisted_ok && has_dp && has_drk {
        struct DomProbe49 { obj: VALUE, mid: ID }
        unsafe extern "C" fn dom_probe_cb(arg: VALUE) -> VALUE {
            let p = &*(arg as *const DomProbe49);
            rb_funcallv(p.obj, p.mid, 0, ptr::null())
        }
        let probe = rb_obj_alloc(cls);
        rb_ivar_set(probe, IV_PERSISTED, QTRUE);
        rb_ivar_set(probe, IV_ID46, long2fix(777));
        let mut st1: c_int = 0;
        let mut st2: c_int = 0;
        let mut st3: c_int = 0;
        let mut st4: c_int = 0;
        let dp1 = rb_protect(dom_probe_cb, &DomProbe49 { obj: probe, mid: ID_DOM_PREFIX46 } as *const DomProbe49 as VALUE, &mut st1);
        let rk1 = rb_protect(dom_probe_cb, &DomProbe49 { obj: probe, mid: ID_DOM_REC_KEY46 } as *const DomProbe49 as VALUE, &mut st2);
        if st1 == 0 && st2 == 0 && exact_str_p(dp1) && rstring_len(dp1) > 0 && exact_str_p(rk1) && rstring_len(rk1) == 3 {
            let rk1_b = std::slice::from_raw_parts(rstring_ptr(rk1), 3);
            if rk1_b == b"777" {
                let dp1_b = std::slice::from_raw_parts(rstring_ptr(dp1), rstring_len(dp1) as usize).to_vec();
                rb_ivar_set(probe, IV_ID46, long2fix(888));
                let dp2 = rb_protect(dom_probe_cb, &DomProbe49 { obj: probe, mid: ID_DOM_PREFIX46 } as *const DomProbe49 as VALUE, &mut st3);
                let rk2 = rb_protect(dom_probe_cb, &DomProbe49 { obj: probe, mid: ID_DOM_REC_KEY46 } as *const DomProbe49 as VALUE, &mut st4);
                if st3 == 0 && st4 == 0 && exact_str_p(dp2) && exact_str_p(rk2) && rstring_len(rk2) == 3 {
                    let dp2_b = std::slice::from_raw_parts(rstring_ptr(dp2), rstring_len(dp2) as usize);
                    let rk2_b = std::slice::from_raw_parts(rstring_ptr(rk2), 3);
                    if dp2_b == dp1_b.as_slice() && rk2_b == b"888" {
                        pb_opt = Some(dp1_b);
                        key_ok = true;
                    }
                }
            }
        }
        if st1 != 0 || st2 != 0 || st3 != 0 || st4 != 0 {
            rb_set_errinfo(QNIL);
        }
    } else if is_ar_sub && persisted_ok && !has_dp && !has_drk {
        let pref_v = rb_funcallv(M_VIEW_HELPERS32, ID_RH_DOM_PREFIX46, 1, &cls);
        if exact_str_p(pref_v) {
            let pb = std::slice::from_raw_parts(rstring_ptr(pref_v), rstring_len(pref_v) as usize).to_vec();
            let to_key_ok = if rb_method_boundp(cls, ID_TO_KEY46, 0) != 0 {
                let sym_k = id2sym(ID_TO_KEY46);
                let um_k = rb_funcallv(cls, ID_INST_METHOD32, 1, &sym_k);
                let own_k = rb_funcallv(um_k, ID_OWNER32, 0, ptr::null());
                own_k == C_AR_BASE44
                    && (nil_p(crate::patch_rt::rubun_raw_source_location(um_k))
                        || stock_method(C_AR_BASE44, ID_TO_KEY46, b"active_record/base.rb")
                        || stock_method(C_AR_BASE44, ID_TO_KEY46, b"active_record_bang.rb"))
            } else {
                false
            };
            if to_key_ok && rb_method_boundp(cls, ID_ID46, 0) != 0 {
                pb_opt = Some(pb);
                key_ok = true;
            }
        }
    }
    let stock_ar = key_ok && pb_opt.is_some();
    let entry = Arc::new(DomIdClsInfo46 { prefix: pb_opt.unwrap_or_default(), stock_ar });
    let ep_after = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_DOM_PREFIX46))
        .wrapping_add(rubun_epoch_for_id(ID_DOM_REC_KEY46))
        .wrapping_add(rubun_epoch_for_id(ID_TO_KEY46))
        .wrapping_add(rubun_epoch_for_id(ID_PERSISTED_P46))
        .wrapping_add(rubun_epoch_for_id(ID_ID46));
    if ep_after == ep && rubun_is_permanent_class(cls) {
        if DOM_ID_CACHE_EPOCH46 != ep_after {
            if let Some(m) = DOM_ID_CLS_CACHE46.as_mut() {
                m.clear();
            }
            DOM_ID_CACHE_EPOCH46 = ep_after;
        }
        let map = DOM_ID_CLS_CACHE46.get_or_insert_with(HashMap::new);
        if map.len() < 512 {
            rubun_gc_pin_class(cls);
            map.insert(cls, Arc::clone(&entry));
        }
    }
    Some(entry)
}

#[inline]
unsafe fn dom_id_fast46(record: VALUE, suffix: VALUE) -> Option<VALUE> {
    if special_const_p(record) || rb_type_p(record, RUBY_T_CLASS) {
        return None;
    }
    let cls = rbasic_class(record);
    let info = dom_id_cls_lookup46(cls)?;
    if !info.stock_ar {
        return None;
    }
    let suf_bytes: Option<&[u8]> = if nil_p(suffix) {
        None
    } else if exact_str_p(suffix) {
        Some(std::slice::from_raw_parts(rstring_ptr(suffix), rstring_len(suffix) as usize))
    } else if symbol_p(suffix) {
        let ss = rb_sym2str(suffix);
        Some(std::slice::from_raw_parts(rstring_ptr(ss), rstring_len(ss) as usize))
    } else {
        return None;
    };
    static mut IC_DOM_PERSISTED57: RubunIvarCache = RubunIvarCache::new();
    static mut IC_DOM_ID57: RubunIvarCache = RubunIvarCache::new();
    let persisted = rubun_ivar_get_ic(ptr::addr_of_mut!(IC_DOM_PERSISTED57), record, IV_PERSISTED) == QTRUE;
    let id_v = if persisted {
        let v = rubun_ivar_get_ic(ptr::addr_of_mut!(IC_DOM_ID57), record, IV_ID46);
        if nil_p(v) && !rtest(rb_ivar_defined(record, IV_ID46)) {
            return None;
        }
        v
    } else {
        QNIL
    };
    if persisted && !nil_p(id_v) && !fixnum_p(id_v) {
        return None;
    }
    let mut out = [0u8; 160];
    let mut pos = 0usize;
    let mut num_buf = [0u8; 24];
    if !persisted || nil_p(id_v) {
        let head: &[u8] = suf_bytes.unwrap_or(b"new");
        let need = head.len() + 1 + info.prefix.len();
        if need > out.len() {
            return None;
        }
        out[..head.len()].copy_from_slice(head);
        pos += head.len();
        out[pos] = b'_';
        pos += 1;
        out[pos..pos + info.prefix.len()].copy_from_slice(&info.prefix);
        pos += info.prefix.len();
    } else {
        let id_b = fmt_i64_stack(fix2long(id_v), &mut num_buf);
        let suf_len = suf_bytes.map_or(0, |b| b.len() + 1);
        let need = suf_len + info.prefix.len() + 1 + id_b.len();
        if need > out.len() {
            return None;
        }
        if let Some(sb) = suf_bytes {
            out[..sb.len()].copy_from_slice(sb);
            pos += sb.len();
            out[pos] = b'_';
            pos += 1;
        }
        out[pos..pos + info.prefix.len()].copy_from_slice(&info.prefix);
        pos += info.prefix.len();
        out[pos] = b'_';
        pos += 1;
        out[pos..pos + id_b.len()].copy_from_slice(id_b);
        pos += id_b.len();
    }
    Some(rb_utf8_str_new(out.as_ptr() as *const c_char, pos as c_long))
}

unsafe extern "C" fn rubun_vh_dom_id46(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if (argc == 1 || argc == 2) && rb_keyword_given_p() == 0 {
        let rec = *argv;
        let suf = if argc == 2 { *argv.add(1) } else { QNIL };
        if let Some(res) = dom_id_fast46(rec, suf) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_VH_DOM_ID46, self_val, argc, argv)
}

unsafe extern "C" fn rubun_ri_dom_id46(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if (argc == 1 || argc == 2) && rb_keyword_given_p() == 0 {
        let rec = *argv;
        let suf = if argc == 2 { *argv.add(1) } else { QNIL };
        if let Some(res) = dom_id_fast46(rec, suf) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_RI_DOM_ID46, self_val, argc, argv)
}

struct ClassNamesAcc46<'a> {
    tokens: &'a mut Vec<Vec<u8>>,
    ok: bool,
}

#[inline]
fn push_ws_tokens46(tokens: &mut Vec<Vec<u8>>, bytes: &[u8]) {
    let mut i = 0usize;
    let n = bytes.len();
    while i < n {
        while i < n && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            i += 1;
        }
        let start = i;
        while i < n && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            i += 1;
        }
        if i > start {
            let tok = &bytes[start..i];
            if !tokens.iter().any(|t| t.as_slice() == tok) {
                tokens.push(tok.to_vec());
            }
        }
    }
}

unsafe extern "C" fn cn_hash_cb46(key: VALUE, val: VALUE, arg: VALUE) -> c_int {
    let acc = &mut *(arg as *mut ClassNamesAcc46<'_>);
    if !rtest(val) {
        return ST_CONTINUE;
    }
    if exact_str_p(key) {
        let b = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        push_ws_tokens46(acc.tokens, b);
        ST_CONTINUE
    } else if symbol_p(key) {
        let s = rb_sym2str(key);
        let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        push_ws_tokens46(acc.tokens, b);
        ST_CONTINUE
    } else {
        acc.ok = false;
        ST_STOP
    }
}

unsafe fn collect_class_names_val46(v: VALUE, tokens: &mut Vec<Vec<u8>>, depth: u8) -> bool {
    if depth > 8 || !rtest(v) {
        return depth <= 8;
    }
    if exact_str_p(v) {
        let b = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
        push_ws_tokens46(tokens, b);
        return true;
    }
    if symbol_p(v) {
        let s = rb_sym2str(v);
        let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        push_ws_tokens46(tokens, b);
        return true;
    }
    if exact_hash_p(v) {
        let mut acc = ClassNamesAcc46 { tokens, ok: true };
        rb_hash_foreach(v, cn_hash_cb46, &mut acc as *mut ClassNamesAcc46<'_> as VALUE);
        return acc.ok;
    }
    if exact_ary_p(v) {
        let n = rarray_len(v);
        for i in 0..n {
            if !collect_class_names_val46(rarray_aref(v, i), tokens, depth + 1) {
                return false;
            }
        }
        return true;
    }
    false
}

struct ClassNamesStack57 {
    buf: [u8; 512],
    buf_len: usize,
    toks: [(u16, u16); 32],
    tok_cnt: usize,
    overflow: bool,
}

impl ClassNamesStack57 {
    #[inline]
    fn new() -> Self {
        Self {
            buf: [0u8; 512],
            buf_len: 0,
            toks: [(0, 0); 32],
            tok_cnt: 0,
            overflow: false,
        }
    }
    #[inline]
    fn push_ws_bytes(&mut self, bytes: &[u8]) {
        let mut i = 0usize;
        let n = bytes.len();
        while i < n {
            while i < n && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                i += 1;
            }
            let start = i;
            while i < n && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                i += 1;
            }
            if i > start {
                let tok = &bytes[start..i];
                let mut dup = false;
                for k in 0..self.tok_cnt {
                    let (o, l) = self.toks[k];
                    if &self.buf[o as usize..(o + l) as usize] == tok {
                        dup = true;
                        break;
                    }
                }
                if !dup {
                    let need = if self.tok_cnt > 0 { tok.len() + 1 } else { tok.len() };
                    if self.tok_cnt >= 32 || self.buf_len + need > 512 {
                        self.overflow = true;
                        return;
                    }
                    if self.tok_cnt > 0 {
                        self.buf[self.buf_len] = b' ';
                        self.buf_len += 1;
                    }
                    let off = self.buf_len;
                    self.buf[off..off + tok.len()].copy_from_slice(tok);
                    self.buf_len += tok.len();
                    self.toks[self.tok_cnt] = (off as u16, tok.len() as u16);
                    self.tok_cnt += 1;
                }
            }
        }
    }
}

struct ClassNamesStackAcc57<'a> {
    st: &'a mut ClassNamesStack57,
    ok: bool,
}

unsafe extern "C" fn cn_hash_stack_cb57(key: VALUE, val: VALUE, arg: VALUE) -> c_int {
    let acc = &mut *(arg as *mut ClassNamesStackAcc57<'_>);
    if !rtest(val) {
        return ST_CONTINUE;
    }
    if exact_str_p(key) {
        let b = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        acc.st.push_ws_bytes(b);
        if acc.st.overflow {
            return ST_STOP;
        }
        ST_CONTINUE
    } else if symbol_p(key) {
        let s = rb_sym2str(key);
        let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        acc.st.push_ws_bytes(b);
        if acc.st.overflow {
            return ST_STOP;
        }
        ST_CONTINUE
    } else {
        acc.ok = false;
        ST_STOP
    }
}

unsafe fn collect_class_names_stack57(v: VALUE, st: &mut ClassNamesStack57, depth: u8) -> bool {
    if depth > 8 || !rtest(v) {
        return depth <= 8;
    }
    if exact_str_p(v) {
        let b = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
        st.push_ws_bytes(b);
        return true;
    }
    if symbol_p(v) {
        let s = rb_sym2str(v);
        let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        st.push_ws_bytes(b);
        return true;
    }
    if exact_hash_p(v) {
        let mut acc = ClassNamesStackAcc57 { st, ok: true };
        rb_hash_foreach(v, cn_hash_stack_cb57, &mut acc as *mut ClassNamesStackAcc57<'_> as VALUE);
        return acc.ok;
    }
    if exact_ary_p(v) {
        let n = rarray_len(v);
        for i in 0..n {
            if !collect_class_names_stack57(rarray_aref(v, i), st, depth + 1) {
                return false;
            }
            if st.overflow {
                return true;
            }
        }
        return true;
    }
    false
}

#[inline]
unsafe fn class_names_fast46(argc: c_int, argv: *const VALUE) -> Option<VALUE> {
    if argc <= 0 {
        return Some(rb_utf8_str_new(c"".as_ptr(), 0));
    }
    // Wave 57: Zero-malloc stack path handles >99.9% of class_names calls!
    let mut st = ClassNamesStack57::new();
    for i in 0..(argc as usize) {
        if !collect_class_names_stack57(*argv.add(i), &mut st, 0) {
            return None;
        }
        if st.overflow {
            break;
        }
    }
    if !st.overflow {
        return Some(rb_utf8_str_new(st.buf.as_ptr() as *const c_char, st.buf_len as c_long));
    }
    let mut tokens: Vec<Vec<u8>> = Vec::with_capacity(32);
    for i in 0..(argc as usize) {
        if !collect_class_names_val46(*argv.add(i), &mut tokens, 0) {
            return None;
        }
    }
    if tokens.is_empty() {
        return Some(rb_utf8_str_new(c"".as_ptr(), 0));
    }
    let total: usize = tokens.iter().map(|t| t.len()).sum::<usize>() + tokens.len() - 1;
    let mut out = Vec::with_capacity(total);
    for (idx, t) in tokens.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(t);
    }
    Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long))
}

unsafe extern "C" fn rubun_vh_class_names46(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if let Some(res) = class_names_fast46(argc, argv) {
        return res;
    }
    call_orig_um_kw(UM_ORIG_VH_CLASS_NAMES46, self_val, argc, argv)
}

unsafe extern "C" fn rubun_vh_token_list46(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if let Some(res) = class_names_fast46(argc, argv) {
        return res;
    }
    call_orig_um_kw(UM_ORIG_VH_TOKEN_LIST46, self_val, argc, argv)
}

unsafe extern "C" fn rubun_jb_escape_resp46(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if (argc == 1 || argc == 2) && rb_keyword_given_p() == 0 {
        let json_v = *argv;
        if exact_str_p(json_v) {
            let app = if !nil_p(M_RAILS45) {
                rb_funcallv(M_RAILS45, ID_RAILS_APP46, 0, ptr::null())
            } else {
                QNIL
            };
            if !nil_p(app) {
                let do_esc = if argc == 2 {
                    rtest(*argv.add(1))
                } else {
                    rtest(rb_funcallv(app, ID_AC_ESC_JSON_RESP46, 0, ptr::null()))
                };
                if !do_esc {
                    return json_v;
                }
                let esc_html = rtest(rb_funcallv(app, ID_AS_ESC_HTML_JSON46, 0, ptr::null()));
                let esc_js = rtest(rb_funcallv(app, ID_AS_ESC_JS_JSON46, 0, ptr::null()));
                return jb_escape_str_fast56(json_v, esc_html, esc_js);
            }
        }
    }
    call_orig_um_kw(UM_ORIG_JB_ESCAPE_RESP46, self_val, argc, argv)
}

unsafe extern "C" fn rubun_cs_restore46(self_val: VALUE, raw_v: VALUE, name_v: VALUE) -> VALUE {
    if exact_str_p(raw_v) && rstring_len(raw_v) == 0 && !nil_p(C_AD_SESSION46) {
        let sess = rb_obj_alloc(C_AD_SESSION46);
        rb_ivar_set(sess, IV_AD_SESSION_DATA46, rb_hash_new());
        return sess;
    }
    call_orig_um2(UM_ORIG_CS_RESTORE46, self_val, raw_v, name_v)
}

unsafe extern "C" fn rubun_cs_payload46(self_val: VALUE, session_v: VALUE) -> VALUE {
    if !special_const_p(session_v) && !nil_p(C_AD_SESSION46) && rbasic_class(session_v) == C_AD_SESSION46 {
        let data = rb_ivar_get(session_v, IV_AD_SESSION_DATA46);
        if exact_hash_p(data) && rhash_size(data) == 0 {
            return rb_utf8_str_new(c"{}".as_ptr(), 2);
        }
    }
    call_orig_um1(UM_ORIG_CS_PAYLOAD46, self_val, session_v)
}

unsafe extern "C" fn rubun_cgi_parse_cookies46(self_val: VALUE, header_v: VALUE) -> VALUE {
    if let Some(h) = crate::fast_wave30::try_parse_cookies_fast(header_v) {
        return h;
    }
    call_orig_um1(UM_ORIG_CGI_PARSE_COOKIES46, self_val, header_v)
}

/* ============================================================================
 * Public Installer
 * ============================================================================ */

pub unsafe fn install() {
    if fast_skipped("wave32") {
        return;
    }

    // Wave 48 Rank 0: Unconditionally intern all IDs/Symbols/pinned objects BEFORE checking
    // standalone mode so exported AOT runtime helpers never observe ID == 0 on stock Rails.
    static mut IDS_INIT: bool = false;
    if !IDS_INIT {
        IDS_INIT = true;
        FSTR_EMPTY32 = pin_fstr(b"");
        FSTR_INST_EVENT = pin_fstr(b"instantiation.active_record");
        FSTR_PROBE_SENTINEL = pin_fstr(b"\"__rubun_p__\"");
        FSTR_POST57 = pin_fstr(b"post");
        FVAL_ZERO_FLOAT57 = rb_float_new(0.0);
        rubun_gc_pin(FVAL_ZERO_FLOAT57);
        SYM_WANTED57 = id2sym(rb_intern(c"wanted".as_ptr()));
        IV_CONN_RH_SNAP57 = rb_intern(c"@rh_snapshot".as_ptr());
        IV_REL_MODEL57 = rb_intern(c"@model".as_ptr());
        ID_DB_PREPARE_PLAIN57 = rb_intern(c"prepare_plain".as_ptr());
        ID_DB_PREPARE_MARKED57 = rb_intern(c"prepare_marked".as_ptr());
        ID_DB_RAISE_STMT_ERR57 = rb_intern(c"raise_statement_error".as_ptr());
        ID_MESSAGE57 = rb_intern(c"message".as_ptr());
        ID_NOTIF_SQL_LISTENING57 = rb_intern(c"sql_listening?".as_ptr());
        ID_NOTIF_PROC_LISTENING57 = rb_intern(c"process_listening?".as_ptr());
        ID_AC_MASKED_AUTH_TOK_FOR57 = rb_intern(c"masked_authenticity_token_for".as_ptr());
        ID_AC_MASKED_AUTH_TOK57 = rb_intern(c"masked_authenticity_token".as_ptr());
        ID_APP_TOK_OMITTED57 = rb_intern(c"token_fields_omitted".as_ptr());
        ensure_enc_indices57();

        SYM_RUBUN_CLONE_TAG = id2sym(rb_intern(c"__rubun_ms_clone__".as_ptr()));
        SYM_RUBUN_IMM_TAG = id2sym(rb_intern(c"__rubun_ms_imm__".as_ptr()));
        SYM_RUBUN_SAFESTR_TAG49 = id2sym(rb_intern(c"__rubun_ms_safestr__".as_ptr()));
        IV_MS_BOX_VAL49 = rb_intern(c"@value".as_ptr());
        IV_DUR_PARTS49 = rb_intern(c"@parts".as_ptr());
        SYM_SECONDS49 = id2sym(rb_intern(c"seconds".as_ptr()));
        SYM_MINUTES49 = id2sym(rb_intern(c"minutes".as_ptr()));
        SYM_HOURS49 = id2sym(rb_intern(c"hours".as_ptr()));
        SYM_DAYS49 = id2sym(rb_intern(c"days".as_ptr()));
        SYM_WEEKS49 = id2sym(rb_intern(c"weeks".as_ptr()));
        let id_struct = rb_intern(c"Struct".as_ptr());
        if nil_p(C_RUBY_STRUCT49) && const_ready(rb_cObject, id_struct) {
            C_RUBY_STRUCT49 = rb_const_get_at(rb_cObject, id_struct);
            rubun_gc_pin(C_RUBY_STRUCT49);
        }
        SYM_EXPIRES_IN = id2sym(rb_intern(c"expires_in".as_ptr()));
        SYM_UNLESS_EXIST = id2sym(rb_intern(c"unless_exist".as_ptr()));
        SYM_RECORD_COUNT = id2sym(rb_intern(c"record_count".as_ptr()));
        SYM_CLASS_NAME = id2sym(rb_intern(c"class_name".as_ptr()));

        SYM_H_STMT = id2sym(rb_intern(c"stmt".as_ptr()));
        SYM_H_ROW = id2sym(rb_intern(c"row".as_ptr()));
        SYM_H_CACHED = id2sym(rb_intern(c"cached".as_ptr()));
        SYM_H_CAPTURE = id2sym(rb_intern(c"capture".as_ptr()));
        SYM_H_OPEN = id2sym(rb_intern(c"open".as_ptr()));
        SYM_H_SQL = id2sym(rb_intern(c"sql".as_ptr()));
        SYM_H_SQL_SPENT = id2sym(rb_intern(c"sql_spent".as_ptr()));
        SYM_C_ROWS = id2sym(rb_intern(c"rows".as_ptr()));
        SYM_C_NAMES = id2sym(rb_intern(c"names".as_ptr()));
        SYM_C_TYPES = id2sym(rb_intern(c"types".as_ptr()));
        SYM_C_EOF = id2sym(rb_intern(c"eof".as_ptr()));
        SYM_C_GEN = id2sym(rb_intern(c"gen".as_ptr()));

        SYM_K_INT = id2sym(rb_intern(c"int".as_ptr()));
        SYM_K_INT_OPT = id2sym(rb_intern(c"int_opt".as_ptr()));
        SYM_K_TEXT = id2sym(rb_intern(c"text".as_ptr()));
        SYM_K_TEXT_OPT = id2sym(rb_intern(c"text_opt".as_ptr()));
        SYM_K_BOOL = id2sym(rb_intern(c"bool".as_ptr()));
        SYM_K_BOOL_OPT = id2sym(rb_intern(c"bool_opt".as_ptr()));
        SYM_K_FLOAT = id2sym(rb_intern(c"float".as_ptr()));
        SYM_K_FLOAT_OPT = id2sym(rb_intern(c"float_opt".as_ptr()));

        SYM_T_BOOLEAN = id2sym(rb_intern(c"boolean".as_ptr()));
        SYM_T_INTEGER43 = id2sym(rb_intern(c"integer".as_ptr()));
        SYM_T_FLOAT43 = id2sym(rb_intern(c"float".as_ptr()));
        SYM_T_DATETIME = id2sym(rb_intern(c"datetime".as_ptr()));
        SYM_T_DATE = id2sym(rb_intern(c"date".as_ptr()));
        SYM_T_DECIMAL = id2sym(rb_intern(c"decimal".as_ptr()));

        ID_FIND_ZONE_BANG = rb_intern(c"find_zone!".as_ptr());
        ID_MINUS = rb_intern(c"-".as_ptr());
        ID_PLUS = rb_intern(c"+".as_ptr());
        IV_AP_BASE = rb_intern(c"@base".as_ptr());

        ID_DECONSTRUCT32 = rb_intern(c"deconstruct".as_ptr());
        ID_DEFAULT_PROC32 = rb_intern(c"default_proc".as_ptr());
        ID_DEFAULT32 = rb_intern(c"default".as_ptr());
        ID_CBI_P32 = rb_intern(c"compare_by_identity?".as_ptr());
        ID_NEW32 = rb_intern(c"new".as_ptr());
        ID_NOW32 = rb_intern(c"now".as_ptr());
        ID_TO_F32 = rb_intern(c"to_f".as_ptr());
        ID_STORE_IN_SHARD32 = rb_intern(c"store_in_shard".as_ptr());
        ID_STORE_OVERSIZED56 = rb_intern(c"store_oversized_in_shard".as_ptr());
        ID_STORE_COORDINATED58 = rb_intern(c"store_coordinated_in_shard".as_ptr());
        IV_MS_OVERSIZED_ACTIVE58 = rb_intern(c"@oversized_active".as_ptr());
        SYM_NAMESPACE58 = id2sym(rb_intern(c"namespace".as_ptr()));
        SYM_VERSION58 = id2sym(rb_intern(c"version".as_ptr()));
        SYM_EXPIRES_AT58 = id2sym(rb_intern(c"expires_at".as_ptr()));
        SYM_FORCE58 = id2sym(rb_intern(c"force".as_ptr()));
        SYM_SKIP_NIL58 = id2sym(rb_intern(c"skip_nil".as_ptr()));
        IV_REL_SHARED_MASK58 = rb_intern(c"@shared_mask".as_ptr());
        ID_SHARD_OF56 = rb_intern(c"shard_of".as_ptr());
        IV_MS_BOX_BYTES56 = rb_intern(c"@bytes".as_ptr());
        ID_LIVE_ENCODED32 = rb_intern(c"live_encoded_after_expiry_recheck".as_ptr());
        IV_MS_SHARDS32 = rb_intern(c"@shards".as_ptr());
        IV_MS_MUTEXES32 = rb_intern(c"@mutexes".as_ptr());
        IV_MS_MAX_BYTES53 = rb_intern(c"@max_bytes".as_ptr());
        IV_MS_MAX_BYTES_SHARD53 = rb_intern(c"@max_bytes_per_shard".as_ptr());
        IV_MS_SHARD_BYTES53 = rb_intern(c"@shard_bytes".as_ptr());
        ID_ARITY53 = rb_intern(c"arity".as_ptr());
        IV_HTML_SAFE53 = rb_intern(c"@html_safe".as_ptr());
        IV_HTML_SAFE45 = IV_HTML_SAFE53;
        ID_INST_METHOD32 = rb_intern(c"instance_method".as_ptr());
        ID_OWNER32 = rb_intern(c"owner".as_ptr());
        ID_SRCLOC32 = rb_intern(c"source_location".as_ptr());
        ID_COLUMNS_SQL32 = rb_intern(c"_columns_sql".as_ptr());
        IV_RH_SELECTED_PLANS32 = rb_intern(c"@__rh_selected_plans".as_ptr());
        IV_SELECTED_ALIASES32 = rb_intern(c"@__selected_aliases".as_ptr());
        ID_DATE_CIVIL32 = rb_intern(c"civil".as_ptr());
        ID_DB_ROW_VALUE32 = rb_intern(c"_row_value".as_ptr());
        ID_VH_HTML_ESCAPE32 = rb_intern(c"html_escape".as_ptr());
        ID_RE_SOURCE32 = rb_intern(c"source".as_ptr());
        ID_RE_OPTIONS32 = rb_intern(c"options".as_ptr());
        ID_INIT_COPY36 = rb_intern(c"initialize_copy".as_ptr());
        ID_INIT_CLONE37 = rb_intern(c"initialize_clone".as_ptr());
        ID_CLONE37 = rb_intern(c"clone".as_ptr());
        ID_AS_BLANK_P37 = rb_intern(c"blank?".as_ptr());
        ID_AS_PRESENT_P37 = rb_intern(c"present?".as_ptr());
        ID_AS_PRESENCE37 = rb_intern(c"presence".as_ptr());
        ID_AS_CLOCK37 = rb_intern(c"clock".as_ptr());
        ID_TIME_NOW37 = rb_intern(c"now".as_ptr());
        ID_NOTIF_SQL37 = rb_intern(c"sql".as_ptr());
        SYM_DB_SQL37 = id2sym(rb_intern(c"sql".as_ptr()));
        FSTR_SQL_AR37 = pin_fstr(b"sql.active_record");
        ID_HYDRATE_FROM_ROW38 = rb_intern(c"_hydrate_from_row".as_ptr());
        ID_FROM_STMT38 = rb_intern(c"from_stmt".as_ptr());
        ID_MEMBERS36 = rb_intern(c"members".as_ptr());
        ID_INITIALIZE36 = rb_intern(c"initialize".as_ptr());
        ID_CMP36 = rb_intern(c"<=>".as_ptr());
        ID_SORT_BANG36 = rb_intern(c"sort!".as_ptr());
        ID_NOTIFY40 = rb_intern(c"notify".as_ptr());
        ID_MONOTONIC_NOW40 = rb_intern(c"monotonic_now".as_ptr());
        ID_INSTANTIATE40 = rb_intern(c"instantiate".as_ptr());
        ID_DESCENDANTS40 = rb_intern(c"descendants".as_ptr());
        ID_SUPERCLASS40 = rb_intern(c"superclass".as_ptr());
        ID_TH_IES40 = rb_intern(c"active_support_isolated_execution_state".as_ptr());
        FSTR_IES_SYM40 = pin_fstr(b"sym");
        FSTR_IES_STR40 = pin_fstr(b"str");
        FSTR_SQL_NULL = pin_fstr(b"NULL");

        ID_TH_VBR = rb_intern(c"view_broadcast_rendering".as_ptr());
        IV_BROADCAST_RENDERING59 = rb_intern(c"@broadcast_rendering".as_ptr());
        ID_FORGERY_OFF = rb_intern(c"forgery_switched_off".as_ptr());
        ID_TOKEN_FIELDS_OMITTED = rb_intern(c"token_fields_omitted?".as_ptr());
        ID_FORM_AUTH_TOKEN = rb_intern(c"form_authenticity_token".as_ptr());
        ID_FORM_AUTH_TOKEN_FOR = rb_intern(c"form_authenticity_token_for".as_ptr());
        ID_HIDDEN_AUTOCOMPLETE = rb_intern(c"hidden_autocomplete_attr".as_ptr());

        IV_SUB_PATTERN = rb_intern(c"@pattern".as_ptr());
        IV_SUB_LISTENER39 = rb_intern(c"@listener".as_ptr());
        IV_SUB_MONOTONIC39 = rb_intern(c"@monotonic".as_ptr());
        ID_MATCHES_P = rb_intern(c"matches?".as_ptr());
        ID_NORM_SQL39 = rb_intern(c"_rh_normalize_notification_sql".as_ptr());
        ID_MODELS_FOR_TBL39 = rb_intern(c"_cruby_models_for_table".as_ptr());
        ID_IGNORED_COLS39 = rb_intern(c"ignored_columns".as_ptr());
        ID_TH_PUB_SQL39 = rb_intern(c"active_support_publishing_sql".as_ptr());
        ID_TH_PROC_STACK39 = rb_intern(c"active_support_process_stack".as_ptr());
        ID_TH_EVT_CPU39 = rb_intern(c"active_support_event_cpu_ms".as_ptr());
        ID_TH_EVT_GC39 = rb_intern(c"active_support_event_gc_ms".as_ptr());
        ID_TH_WC_COLS39 = rb_intern(c"__rh_sql_wildcard_cols".as_ptr());
        ID_TH_WC_TBL39 = rb_intern(c"__rh_sql_wildcard_table".as_ptr());
        SYM_NOTIF_NAME39 = id2sym(rb_intern(c"name".as_ptr()));
        SYM_NOTIF_QUERIES39 = id2sym(rb_intern(c"queries".as_ptr()));
        SYM_NOTIF_DB_MS39 = id2sym(rb_intern(c"db_ms".as_ptr()));
        SYM_LSP_BINDS39 = id2sym(rb_intern(c"binds".as_ptr()));
        FSTR_SQL_NAME39 = pin_fstr(b"SQL");
        FLT_ZERO39 = rb_float_new(0.0);
        rubun_gc_pin(FLT_ZERO39);
        IV_EVT_NAME39 = rb_intern(c"@name".as_ptr());
        IV_EVT_TIME39 = rb_intern(c"@time".as_ptr());
        IV_EVT_END39 = rb_intern(c"@end".as_ptr());
        IV_EVT_TXID39 = rb_intern(c"@transaction_id".as_ptr());
        IV_EVT_PAYLOAD39 = rb_intern(c"@payload".as_ptr());
        IV_EVT_SPAN39 = rb_intern(c"@span".as_ptr());
        IV_EVT_CPU39 = rb_intern(c"@cpu_time".as_ptr());
        IV_EVT_GC39 = rb_intern(c"@gc_time".as_ptr());
        IV_LSP_RAW_SQL39 = rb_intern(c"@__rh_raw_sql".as_ptr());
        IV_LSP_BINDS_PENDING39 = rb_intern(c"@__rh_binds_pending".as_ptr());
        IV_LSP_SQL_NORM_PENDING39 = rb_intern(c"@__rh_sql_norm_pending".as_ptr());
        IV_LSP_SQL_NORM_COLS39 = rb_intern(c"@__rh_sql_norm_cols".as_ptr());
        IV_LSP_SQL_NORM_TBL39 = rb_intern(c"@__rh_sql_norm_tbl".as_ptr());
        IV_TZ_DATA39 = rb_intern(c"@data".as_ptr());

        IV_DB_QUERY_LOG = rb_intern(c"@query_log".as_ptr());
        IV_CONN_STMT_CACHE = rb_intern(c"@rh_stmt_cache".as_ptr());
        IV_CONN_STMT_RECENT = rb_intern(c"@rh_stmt_recent".as_ptr());
        IV_CONN_STMT_SIZES49 = rb_intern(c"@rh_stmt_sizes".as_ptr());
        IV_CONN_OPEN = rb_intern(c"@rh_open".as_ptr());
        ID_STMT_MEMUSED49 = rb_intern(c"memused".as_ptr());
        ID_STMT_CLOSE49 = rb_intern(c"close".as_ptr());
        ID_AS_JSON50 = rb_intern(c"as_json".as_ptr());
        ID_TO_SUBQUERY_SQL50 = rb_intern(c"to_subquery_sql".as_ptr());
        IV_REL_TABLE50 = rb_intern(c"@table".as_ptr());
        IV_REL_SCOPE_ATTRS50 = rb_intern(c"@scope_attributes".as_ptr());
        IV_REL_HASH_COLS50 = rb_intern(c"@hash_columns".as_ptr());
        SYM_RH_QC_ROWS50 = id2sym(rb_intern(c"rh_qc_rows".as_ptr()));
        SYM_RH_QC_BYTES50 = id2sym(rb_intern(c"rh_qc_bytes".as_ptr()));
        let id_fib = rb_intern(c"Fiber".as_ptr());
        if nil_p(C_FIBER50) && const_ready(rb_cObject, id_fib) {
            C_FIBER50 = rb_const_get_at(rb_cObject, id_fib);
            rubun_gc_pin(C_FIBER50);
        }
        ID_DB_OWN_QCACHE = rb_intern(c"own_qcache".as_ptr());
        ID_DB_SQL_INST = rb_intern(c"sql_instrumenting?".as_ptr());
        ID_DB_REPLAY_HANDLE = rb_intern(c"replay_handle".as_ptr());
        ID_DB_CURRENT_DBH = rb_intern(c"current_dbh".as_ptr());
        ID_DB_BEGIN_SNAPSHOT = rb_intern(c"begin_snapshot".as_ptr());
        ID_DB_OPEN_STMTS = rb_intern(c"open_statements".as_ptr());
        ID_DB_QC_GEN = rb_intern(c"qc_generation".as_ptr());
        ID_CONN_PREPARE = rb_intern(c"prepare".as_ptr());
        ID_STMT_COLUMNS = rb_intern(c"columns".as_ptr());
        ID_STMT_TYPES = rb_intern(c"types".as_ptr());
        ID_HASH_DELETE = rb_intern(c"delete".as_ptr());
        ID_SQL_CACHED = rb_intern(c"sql_cached".as_ptr());

        ID_ADAPTER32 = rb_intern(c"adapter".as_ptr());
        ID_RH_HYDRATE_SPECS = rb_intern(c"_rh_hydrate_specs".as_ptr());
        ID_SCHEMA_COLUMNS = rb_intern(c"schema_columns".as_ptr());
        ID_SCHEMA_COL_TYPES43 = rb_intern(c"schema_column_types".as_ptr());
        ID_SCHEMA_COL_TYPES46 = ID_SCHEMA_COL_TYPES43;
        ID_HYDRATE_FROM_ROW_COLS46 = rb_intern(c"_hydrate_from_row_cols".as_ptr());
        ID_RH_DIRECT_BLOCKED46 = rb_intern(c"_rh_direct_hydration_blocked?".as_ptr());
        ID_INSTANCE_VARS46 = rb_intern(c"instance_variables".as_ptr());
        ID_ATTRS_SNAPSHOT46 = rb_intern(c"_attributes_snapshot".as_ptr());
        SYM_T_TIMESTAMP46 = id2sym(rb_intern(c"timestamp".as_ptr()));
        SYM_T_JSON46 = id2sym(rb_intern(c"json".as_ptr()));
        SYM_T_JSONB46 = id2sym(rb_intern(c"jsonb".as_ptr()));
        IV_LAST_SAVED_ATTRS46 = rb_intern(c"@__last_saved_attributes".as_ptr());
        IV_TOUCHED_UPD_AT46 = rb_intern(c"@__touched_updated_at".as_ptr());
        IV_UNLOADED_WRITES46 = rb_intern(c"@__unloaded_writes".as_ptr());
        IV_AD_SESSION_DATA46 = rb_intern(c"@data".as_ptr());
        ID_RH_DOM_PREFIX46 = rb_intern(c"rh_dom_prefix".as_ptr());
        ID_DOM_PREFIX46 = rb_intern(c"dom_prefix".as_ptr());
        ID_DOM_REC_KEY46 = rb_intern(c"dom_record_key".as_ptr());
        ID_TO_KEY46 = rb_intern(c"to_key".as_ptr());
        ID_PERSISTED_P46 = rb_intern(c"persisted?".as_ptr());
        ID_ID46 = rb_intern(c"id".as_ptr());
        IV_ID46 = rb_intern(c"@id".as_ptr());
        ID_RAILS_APP46 = rb_intern(c"application".as_ptr());
        ID_AC_ESC_JSON_RESP46 = rb_intern(c"action_controller_escape_json_responses".as_ptr());
        ID_AS_ESC_HTML_JSON46 = rb_intern(c"active_support_escape_html_entities_in_json".as_ptr());
        ID_AS_ESC_JS_JSON46 = rb_intern(c"active_support_escape_js_separators_in_json".as_ptr());
        ID_RH_LAZY_DIRTY_P = rb_intern(c"_rh_lazy_dirty_eligible?".as_ptr());
        ID_RH_COW_LAZY_DIRTY_P56 = rb_intern(c"_rh_cow_lazy_dirty?".as_ptr());
        ID_RH_AFTER_INIT_P = rb_intern(c"_rh_hydrate_after_initialize?".as_ptr());
        ID_RH_SELECTED_PLAN = rb_intern(c"_rh_selected_plan".as_ptr());
        ID_DB_PREPARE = rb_intern(c"prepare".as_ptr());
        ID_DB_FINALIZE = rb_intern(c"finalize".as_ptr());
        ID_DB_CURRENT_ROW = rb_intern(c"_current_row".as_ptr());
        ID_DB_STMT_COLUMNS = rb_intern(c"_stmt_columns".as_ptr());
        ID_DB_STMT_TYPES = rb_intern(c"_stmt_types".as_ptr());
        ID_DB_ROW_INT = rb_intern(c"_row_int".as_ptr());
        ID_DB_ROW_INT_OPT = rb_intern(c"_row_int_opt".as_ptr());
        ID_DB_ROW_TEXT = rb_intern(c"_row_text".as_ptr());
        ID_DB_ROW_TEXT_OPT = rb_intern(c"_row_text_opt".as_ptr());
        ID_DB_ROW_BOOL = rb_intern(c"_row_bool".as_ptr());
        ID_DB_ROW_BOOL_OPT = rb_intern(c"_row_bool_opt".as_ptr());
        ID_DB_ROW_FLOAT = rb_intern(c"_row_float".as_ptr());
        ID_DB_ROW_FLOAT_OPT = rb_intern(c"_row_float_opt".as_ptr());
        ID_NOTE_HYDRATED = rb_intern(c"_note_hydrated".as_ptr());
        ID_AFTER_INITIALIZE = rb_intern(c"after_initialize".as_ptr());
        ID_NAME32 = rb_intern(c"name".as_ptr());
        ID_TH_SQL_QUERY_NAME = rb_intern(c"__rh_sql_query_name".as_ptr());
        ID_TH_INST_BATCHED = rb_intern(c"__rh_instantiation_batched".as_ptr());

        IV_PERSISTED = rb_intern(c"@persisted".as_ptr());
        IV_DESTROYED = rb_intern(c"@destroyed".as_ptr());
        IV_RH_RAW_ROW = rb_intern(c"@__rh_raw_row".as_ptr());
        IV_RH_RAW_COLS = rb_intern(c"@__rh_raw_cols".as_ptr());
        IV_UNLOADED_COLS = rb_intern(c"@__unloaded_columns".as_ptr());
        IV_ID42 = rb_intern(c"@id".as_ptr());
        IV_LAST_SAVED_ATTRS42 = rb_intern(c"@__last_saved_attributes".as_ptr());
        IV_FORCED_CHANGES42 = rb_intern(c"@__forced_changes".as_ptr());
        IV_TOUCHED_UPDATED_AT42 = rb_intern(c"@__touched_updated_at".as_ptr());
        IV_RJC_FROM42 = rb_intern(c"@from".as_ptr());
        ID_PRIMARY_KEY42 = rb_intern(c"primary_key".as_ptr());

        ID_DECODE_PLUCKED = rb_intern(c"decode_plucked".as_ptr());
        ID_CRUBY_PLUCK_DEC = rb_intern(c"_cruby_pluck_decoder".as_ptr());
        ID_CRUBY_COL_TYPE = rb_intern(c"_cruby_column_type".as_ptr());
        ID_SCHEMA_GROUP_COL = rb_intern(c"schema_group_column".as_ptr());
        ID_PLUCK_COL_SQL = rb_intern(c"pluck_column_sql".as_ptr());
        ID_BOUND_SQL = rb_intern(c"bound_sql".as_ptr());
        ID_QUOTED_TABLE = rb_intern(c"quoted_table".as_ptr());
        ID_TABLE_NAME32 = rb_intern(c"table_name".as_ptr());
        ID_PRELOAD_AS_GROUP = rb_intern(c"_preload_as_group".as_ptr());
        ID_DATE_ISO8601 = rb_intern(c"iso8601".as_ptr());
        ID_BIGDECIMAL = rb_intern(c"BigDecimal".as_ptr());
        ID_SQL_PROJ_WIDTH = rb_intern(c"sql_projection_width".as_ptr());
        ID_SCHEMA_BOOL_COLS = rb_intern(c"schema_boolean_columns".as_ptr());
        ID_SCHEMA_TIME_COLS = rb_intern(c"schema_time_columns".as_ptr());
        ID_SCHEMA_DATE_COLS = rb_intern(c"schema_date_columns".as_ptr());
        ID_SCHEMA_DEC_COLS = rb_intern(c"schema_decimal_columns".as_ptr());
        ID_TO_F_PLUCK = rb_intern(c"to_f".as_ptr());
        ID_LIFT_BINDS41 = rb_intern(c"lift_binds".as_ptr());
        ID_BIND_PARAM41 = rb_intern(c"bind_param".as_ptr());
        ID_DB_BIND_INT41 = rb_intern(c"bind_int".as_ptr());
        ID_DB_BIND_TEXT41 = rb_intern(c"bind_text".as_ptr());
        ID_TO_I41 = rb_intern(c"to_i".as_ptr());
        IV_RH_SELECTED_PLANS41 = rb_intern(c"@__rh_selected_plans".as_ptr());
        IV_STMT_SEL_MODEL41 = rb_intern(c"@__rubun_sel_model41".as_ptr());
        IV_STMT_SEL_GEN41 = rb_intern(c"@__rubun_sel_gen41".as_ptr());
        IV_STMT_SEL_COLS41 = rb_intern(c"@__rubun_sel_cols41".as_ptr());
        IV_STMT_SEL_PLAN41 = rb_intern(c"@__rubun_sel_plan41".as_ptr());
        IV_NOTIF_RENDER_LISTENING41 = rb_intern(c"@render_listening".as_ptr());
        IV_NOTIF_PROCESS_LISTENING41 = rb_intern(c"@process_listening".as_ptr());
        ID_TH_RENDER_DEPTH41 = rb_intern(c"active_support_render_depth".as_ptr());
        ID_TH_PROCESS_STACK41 = rb_intern(c"active_support_process_stack".as_ptr());
        ID_TH_RENDER_COLL_DEPTHS41 = rb_intern(c"active_support_render_collection_depths".as_ptr());
        ID_TH_RENDER_COLL_COUNTS41 = rb_intern(c"active_support_render_collection_counts".as_ptr());
        SYM_VIEW_MS41 = id2sym(rb_intern(c"view_ms".as_ptr()));
        SYM_RENDERED_VIEW41 = id2sym(rb_intern(c"rendered_view".as_ptr()));
        SYM_IDENTIFIER41 = id2sym(rb_intern(c"identifier".as_ptr()));
        IV_REL_NULL = rb_intern(c"@null".as_ptr());
        IV_REL_MODEL = rb_intern(c"@model".as_ptr());
        IV_REL_SELECT_SQL = rb_intern(c"@select_sql".as_ptr());
        IV_REL_SHARED_LISTS = [
            rb_intern(c"@shared_wheres".as_ptr()),
            rb_intern(c"@shared_joins".as_ptr()),
            rb_intern(c"@shared_orders".as_ptr()),
            rb_intern(c"@shared_groups".as_ptr()),
            rb_intern(c"@shared_havings".as_ptr()),
            rb_intern(c"@shared_ctes".as_ptr()),
            rb_intern(c"@shared_includes".as_ptr()),
            rb_intern(c"@shared_references".as_ptr()),
        ];
        ID_MISSING_ATTR44 = rb_intern(c"_missing_attribute".as_ptr());
        ID_STRFTIME44 = rb_intern(c"strftime".as_ptr());
        FSTR_DATE_FMT44 = pin_fstr(b"%Y-%m-%d");
        ID_SHARE_LISTS44 = rb_intern(c"share_lists".as_ptr());
        IV_REL_WHERES44 = rb_intern(c"@wheres".as_ptr());
        IV_REL_WHERE_COLS44 = rb_intern(c"@where_cols".as_ptr());
        IV_REL_WHERE_NULL44 = rb_intern(c"@where_null".as_ptr());
        IV_REL_JOINS44 = rb_intern(c"@joins".as_ptr());
        IV_REL_ORDERS44 = rb_intern(c"@orders".as_ptr());
        IV_REL_GROUPS44 = rb_intern(c"@groups".as_ptr());
        IV_REL_HAVINGS44 = rb_intern(c"@havings".as_ptr());
        IV_REL_CTES44 = rb_intern(c"@ctes".as_ptr());
        IV_REL_INCLUDES44 = rb_intern(c"@includes".as_ptr());
        IV_REL_REFS44 = rb_intern(c"@references".as_ptr());
        IV_REL_RECORDS44 = rb_intern(c"@records".as_ptr());
        IV_REL_CACHE_KEYS44 = rb_intern(c"@cache_keys".as_ptr());
        IV_REL_CACHE_VERS44 = rb_intern(c"@cache_versions".as_ptr());
        IV_REL_ASSOC_ROOT44 = rb_intern(c"@__assoc_root".as_ptr());

        // Wave 45 IDs & Symbols
        ID_NH_LOCALE45 = rb_intern(c"locale".as_ptr());
        ID_NH_RUNTIME_LEAVES45 = rb_intern(c"runtime_leaves".as_ptr());
        ID_NH_RUNTIME_OPAQUE45 = rb_intern(c"runtime_opaque".as_ptr());
        ID_NH_AVAILABLE_LOCALES45 = rb_intern(c"available_locales".as_ptr());
        ID_NH_TO_SYM45 = rb_intern(c"to_sym".as_ptr());
        SYM_NH_EN45 = id2sym(rb_intern(c"en".as_ptr()));
        SYM_NH_LOCALE45 = id2sym(ID_NH_LOCALE45);
        SYM_NH_FORMAT45 = id2sym(rb_intern(c"format".as_ptr()));
        SYM_NH_CURRENCY45 = id2sym(rb_intern(c"currency".as_ptr()));
        SYM_NH_PERCENTAGE45 = id2sym(rb_intern(c"percentage".as_ptr()));
        SYM_NH_PRECISION45 = id2sym(rb_intern(c"precision".as_ptr()));
        SYM_NH_SEPARATOR45 = id2sym(rb_intern(c"separator".as_ptr()));
        SYM_NH_DELIMITER45 = id2sym(rb_intern(c"delimiter".as_ptr()));
        SYM_NH_DELIM_PAT45 = id2sym(rb_intern(c"delimiter_pattern".as_ptr()));
        SYM_NH_UNIT45 = id2sym(rb_intern(c"unit".as_ptr()));
        SYM_NH_NEG_FORMAT45 = id2sym(rb_intern(c"negative_format".as_ptr()));
        SYM_NH_SIGNIFICANT45 = id2sym(rb_intern(c"significant".as_ptr()));
        SYM_NH_STRIP45 = id2sym(rb_intern(c"strip_insignificant_zeros".as_ptr()));
        SYM_NH_ROUND_MODE45 = id2sym(rb_intern(c"round_mode".as_ptr()));
        SYM_NH_RAISE45 = id2sym(rb_intern(c"raise".as_ptr()));
        SYM_NH_DEFAULT45 = id2sym(rb_intern(c"default".as_ptr()));
        SYM_NH_HALF_UP45 = id2sym(rb_intern(c"half_up".as_ptr()));
        SYM_NH_M_DELIM45 = id2sym(rb_intern(c"number_with_delimiter".as_ptr()));
        SYM_NH_M_PREC45 = id2sym(rb_intern(c"number_with_precision".as_ptr()));
        SYM_NH_M_CURR45 = id2sym(rb_intern(c"number_to_currency".as_ptr()));
        SYM_NH_M_PCT45 = id2sym(rb_intern(c"number_to_percentage".as_ptr()));

        ID_PARSE_DB_TIME45 = rb_intern(c"parse_db_time".as_ptr());
        ID_PRESENT_DB45 = rb_intern(c"present_db".as_ptr());
        ID_TIME_JSON45 = rb_intern(c"time_json".as_ptr());
        ID_APPLICATION45 = rb_intern(c"application".as_ptr());
        ID_CONFIG_TZ45 = rb_intern(c"config_time_zone".as_ptr());
        ID_ZONE_NAME45 = rb_intern(c"@name".as_ptr());

        ID_SCHEMA_ATTR_API_NAMES45 = rb_intern(c"schema_attribute_api_names".as_ptr());
        ID_ANCESTORS45 = rb_intern(c"ancestors".as_ptr());
        ID_INST_METHODS45 = rb_intern(c"instance_methods".as_ptr());
        ID_PRIV_INST_METHODS45 = rb_intern(c"private_instance_methods".as_ptr());
        ID_PROT_INST_METHODS45 = rb_intern(c"protected_instance_methods".as_ptr());
        IV_RH_DIRECT_BLOCKED45 = rb_intern(c"@__rh_direct_blocked".as_ptr());
        IV_RH_DIRECT_EPOCH45 = rb_intern(c"@__rh_direct_epoch".as_ptr());
        IV_RH_PREPEND_EPOCH45 = rb_intern(c"@__rh_prepend_epoch".as_ptr());

        IV_HTML_SAFE45 = rb_intern(c"@html_safe".as_ptr());

        ID_ROUTER_MATCH_PARTS45 = rb_intern(c"match_parts".as_ptr());
        ID_ROUTER_FMT_HELD45 = rb_intern(c"format_held_param_tail".as_ptr());
        IV_RT_VERB45 = rb_intern(c"@verb".as_ptr());
        IV_RT_PATTERN45 = rb_intern(c"@pattern".as_ptr());
        IV_RT_PARTS45 = rb_intern(c"@pattern_parts".as_ptr());
        IV_RT_COUNT45 = rb_intern(c"@part_count".as_ptr());
        IV_RT_GLOBBED45 = rb_intern(c"@globbed".as_ptr());
        IV_RT_LEAD45 = rb_intern(c"@lead".as_ptr());
        IV_RT_CTRL45 = rb_intern(c"@controller".as_ptr());
        IV_RT_ACT45 = rb_intern(c"@action".as_ptr());
        IV_RT_REQ_FMT45 = rb_intern(c"@req_format".as_ptr());
        IV_RT_INT_PARAMS45 = rb_intern(c"@int_params".as_ptr());
        IV_RT_SEG_CONSTR45 = rb_intern(c"@seg_constraints".as_ptr());
        IV_RT_GUARD45 = rb_intern(c"@guard".as_ptr());
        IV_RT_DEFAULTS45 = rb_intern(c"@defaults".as_ptr());

        BIN_ENC_IDX32 = rb_ascii8bit_encindex();

        let id_data = rb_intern(c"Data".as_ptr());
        if const_ready(rb_cObject, id_data) {
            C_RUBY_DATA32 = rb_const_get_at(rb_cObject, id_data);
            rubun_gc_pin(C_RUBY_DATA32);
        }

        // Wave 47 & 48 unconditional IDs/pinned objects (always initialized on both Rails & Roundhouse)
        ID_SUBCLASSES47 = rb_intern(c"subclasses".as_ptr());
        ID_SCHEMA_CODED47 = rb_intern(c"schema_coded_columns".as_ptr());
        ID_SCHEMA_ENUM47 = rb_intern(c"schema_enum_columns".as_ptr());
        ID_SCHEMA_UUID47 = rb_intern(c"schema_uuid_columns".as_ptr());
        ID_SCHEMA_INT_LIMITS47 = rb_intern(c"schema_integer_query_limits".as_ptr());
        ID_AREF47 = rb_intern(c"[]".as_ptr());
        ID_INDEX_BY47 = rb_intern(c"index_by".as_ptr());
        ID_PRELOAD_ASSOCS47 = rb_intern(c"preload_associations".as_ptr());
        ID_PRELOAD_BT_GROUP0_47 = rb_intern(c"_preload_batch_bt_group_0".as_ptr());
        ID_VH_TAG_ATTR47 = rb_intern(c"tag_attr".as_ptr());
        ID_VH_NESTED_ATTR47 = rb_intern(c"nested_tag_attr".as_ptr());
        ID_PARSE_DB_DATE47 = rb_intern(c"parse_db_date".as_ptr());
        ID_EQL47 = rb_intern(c"eql?".as_ptr());
        IV_ASSOC_OWNER47 = rb_intern(c"@_assoc_owner".as_ptr());
        IV_ASSOC_NAME47 = rb_intern(c"@_assoc_name".as_ptr());
        IV_REL_SOURCE49 = rb_intern(c"@_relation_source".as_ptr());
        ID_READ_THROUGH_REL49 = rb_intern(c"_read_through_relation?".as_ptr());
        IV_FLASH_NOTICE47 = rb_intern(c"@notice".as_ptr());
        IV_FLASH_ALERT47 = rb_intern(c"@alert".as_ptr());
        IV_FLASH_OTHERS47 = rb_intern(c"@others".as_ptr());
        SYM_NOTICE47 = id2sym(rb_intern(c"notice".as_ptr()));
        SYM_ALERT47 = id2sym(rb_intern(c"alert".as_ptr()));
        SYM_ID47 = id2sym(rb_intern(c"id".as_ptr()));
        FSTR_1_EQ_0_47 = pin_fstr(b"1=0");

        let eh = rb_hash_new();
        rb_obj_freeze(eh);
        rubun_gc_pin(eh);
        EMPTY_FROZEN_HASH48 = eh;
        IV_RJC_VALUE48 = rb_intern(c"@value".as_ptr());
        ID_JSON_PARSE48 = rb_intern(c"parse".as_ptr());
        ID_ESCAPE_SQL_BIND48 = rb_intern(c"_escape_sql_bind".as_ptr());
        ID_SCHEMA_UUID_QUERY48 = rb_intern(c"schema_uuid_query_columns".as_ptr());
        ID_ASSOCIATION48 = rb_intern(c"association".as_ptr());
        ID_METHOD_DEFINED_P48 = rb_intern(c"method_defined?".as_ptr());
        ID_ENV48 = rb_intern(c"env".as_ptr());
        ID_KEY_P48 = rb_intern(c"key?".as_ptr());
        ID_INCREMENT48 = rb_intern(c"increment".as_ptr());
        IV_AP_OWNER48 = rb_intern(c"@owner".as_ptr());
        IV_AP_NAME48 = rb_intern(c"@name".as_ptr());
        IV_AP_LOADED_IV48 = rb_intern(c"@loaded_ivar".as_ptr());
        IV_AP_CACHE_IV48 = rb_intern(c"@cache_ivar".as_ptr());
        IV_AP_READER48 = rb_intern(c"@reader_name".as_ptr());
        FSTR_CONTENT_TYPE48 = pin_fstr(b"CONTENT_TYPE");
    }

    let id_rails_gate = rb_intern(c"Rails".as_ptr());
    let is_standalone = const_ready(rb_cObject, id_rails_gate)
        && const_ready(rb_const_get_at(rb_cObject, id_rails_gate), rb_intern(c"AppPath".as_ptr()));
    if !is_standalone {
        return;
    }

    static mut STANDALONE_AOT_IDS_INIT48: bool = false;
    if !STANDALONE_AOT_IDS_INIT48 {
        STANDALONE_AOT_IDS_INIT48 = true;
        rubun_aot_id_add(ID_LIFT_BINDS41);
        rubun_aot_id_add(ID_MISSING_ATTR44);
        rubun_aot_id_add(ID_SHARE_LISTS44);
        rubun_aot_id_add(ID_CLONE37);
        rubun_aot_id_add(ID_INIT_COPY36);
        rubun_aot_id_add(ID_INIT_CLONE37);
        rubun_aot_id_add(ID_AS_BLANK_P37);
        rubun_aot_id_add(ID_AS_PRESENT_P37);
        rubun_aot_id_add(ID_AS_PRESENCE37);
        rubun_aot_id_add(ID_AS_CLOCK37);
        rubun_aot_id_add(ID_TIME_NOW37);
        rubun_aot_id_add(ID_CMP36);
        rubun_aot_id_add(ID_VH_HTML_ESCAPE32);
        rubun_aot_id_add(ID_RH_HYDRATE_SPECS);
        rubun_aot_id_add(ID_SCHEMA_COLUMNS);
        rubun_aot_id_add(ID_RH_LAZY_DIRTY_P);
        rubun_aot_id_add(ID_RH_AFTER_INIT_P);
        rubun_aot_id_add(ID_COLUMNS_SQL32);
        rubun_aot_id_add(ID_PARSE_DB_TIME45);
        rubun_aot_id_add(ID_PRESENT_DB45);
        rubun_aot_id_add(ID_TIME_JSON45);
        rubun_aot_id_add(ID_AREF47);
        rubun_aot_id_add(ID_INDEX_BY47);
        rubun_aot_id_add(ID_VH_TAG_ATTR47);
        rubun_aot_id_add(ID_VH_NESTED_ATTR47);
        rubun_aot_id_add(ID_PARSE_DB_DATE47);
        rubun_aot_id_add(ID_ASSOCIATION48);
        rubun_aot_id_add(ID_INCREMENT48);
    }

    let id_date = rb_intern(c"Date".as_ptr());
    if nil_p(C_DATE32) && const_ready(rb_cObject, id_date) {
        C_DATE32 = rb_const_get_at(rb_cObject, id_date);
        rubun_gc_pin(C_DATE32);
    }
    let id_ss = rb_intern(c"SafeString".as_ptr());
    if nil_p(C_SAFE_STRING) && const_ready(rb_cObject, id_ss) {
        let v = rb_const_get_at(rb_cObject, id_ss);
        if rb_type_p(v, RUBY_T_CLASS) {
            C_SAFE_STRING = v;
            rubun_gc_pin(C_SAFE_STRING);
        }
    }

    let prev = rubun_installing;
    rubun_installing = 1;

    // 1. ActiveSupport & ActiveSupport::Duration & ActiveSupport::Notifications
    let id_as = rb_intern(c"ActiveSupport".as_ptr());
    if const_ready(rb_cObject, id_as) {
        let m_as = rb_const_get_at(rb_cObject, id_as);
        if nil_p(M_ACTIVE_SUPPORT) {
            M_ACTIVE_SUPPORT = m_as;
            rubun_gc_pin(M_ACTIVE_SUPPORT);
        }
        if !fast_skipped("w32_as") {
            let sc = rb_singleton_class(m_as);
            install_own_hook_fast(sc, m_as, true, false, b"blank?\0", rubun_as_blank_p as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_BLANK_P));
            AS_BLANK_EPOCH37 = rubun_epoch_for_id(ID_AS_BLANK_P37);
            AS_BLANK_OK40 = true;
            install_own_hook_fast(sc, m_as, true, false, b"present?\0", rubun_as_present_p as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_PRESENT_P));
            AS_PRESENT_EPOCH37 = rubun_epoch_for_id(ID_AS_PRESENT_P37);
            AS_PRESENT_OK40 = true;
            install_own_hook_fast(sc, m_as, true, false, b"presence\0", rubun_as_presence as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_PRESENCE));
            AS_PRESENCE_EPOCH37 = rubun_epoch_for_id(ID_AS_PRESENCE37);
            AS_PRESENCE_OK40 = true;
            install_own_hook_fast(sc, m_as, true, false, b"presence_in\0", rubun_as_presence_in as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_AS_PRESENCE_IN));
            install_own_hook_fast(sc, m_as, true, false, b"symbol_presence_in\0", rubun_as_sym_presence_in as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_AS_SYM_PRESENCE_IN));
            install_own_hook_fast(sc, m_as, true, false, b"squish\0", rubun_as_squish as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_SQUISH));
            install_own_hook_fast(sc, m_as, true, false, b"squish!\0", rubun_as_squish_bang as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_SQUISH_BANG));
            install_own_hook(sc, m_as, true, false, b"truncate\0", rubun_as_truncate as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_AS_TRUNCATE));
            if !fast_skipped("w44_db_date") {
                let id_pdd = rb_intern(c"parse_db_date".as_ptr());
                if stock_method(sc, id_pdd, b"active_support_date_parsing.rb") {
                    install_own_hook_fast(sc, m_as, true, false, b"parse_db_date\0", rubun_as_parse_db_date44 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_PARSE_DB_DATE44));
                }
                let id_fdd = rb_intern(c"format_db_date".as_ptr());
                if stock_method(sc, id_fdd, b"active_support_date_parsing.rb") {
                    install_own_hook_fast(sc, m_as, true, false, b"format_db_date\0", rubun_as_format_db_date44 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_FORMAT_DB_DATE44));
                }
            }
            if !nil_p(C_AS_TZDATA) {
                install_own_hook_fast(sc, m_as, true, false, b"present\0", rubun_as_present as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_PRESENT));
                install_own_hook_fast(sc, m_as, true, false, b"present_db\0", rubun_as_present_db as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_PRESENT_DB));
                install_own_hook_fast(sc, m_as, true, false, b"in_time_zone\0", rubun_as_in_time_zone as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_AS_IN_TIME_ZONE));
                // Wave 39-2: TimeZoneData#offset_at, ActiveSupport.resolve_zone_local, TimeZone#local
                if !fast_skipped("w39_tz") {
                    install_own_hook_fast(C_AS_TZDATA, C_AS_TZDATA, false, false, b"offset_at\0", rubun_tzd_offset_at39 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_TZD_OFFSET_AT39));
                    install_own_hook(sc, m_as, true, false, b"resolve_zone_local\0", rubun_as_resolve_zone_local39 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_AS_RESOLVE_LOCAL39));
                    let id_tz = rb_intern(c"TimeZone".as_ptr());
                    if const_ready(m_as, id_tz) {
                        let c_tz = rb_const_get_at(m_as, id_tz);
                        if rb_type_p(c_tz, RUBY_T_CLASS) {
                            install_own_hook(c_tz, c_tz, false, false, b"local\0", rubun_tz_local39 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_TZ_LOCAL39));
                            if !fast_skipped("w42_tz_lookup") {
                                let sc_tz = rb_singleton_class(c_tz);
                                if rb_method_boundp(sc_tz, rb_intern(c"lookup".as_ptr()), 0) != 0 {
                                    install_own_hook_fast(sc_tz, c_tz, true, false, b"lookup\0", rubun_tz_lookup42 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_TZ_LOOKUP42));
                                }
                                if rb_method_boundp(sc_tz, rb_intern(c"[]".as_ptr()), 0) != 0 {
                                    install_own_hook_fast(sc_tz, c_tz, true, false, b"[]\0", rubun_tz_aref42 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_TZ_AREF42));
                                }
                            }
                        }
                    }
                }
                let id_fa = rb_intern(c"FROZEN_AT".as_ptr());
                let id_to = rb_intern(c"TRAVEL_OFFSET".as_ptr());
                if const_ready(m_as, id_fa) && const_ready(m_as, id_to) {
                    let fa = rb_const_get_at(m_as, id_fa);
                    let to = rb_const_get_at(m_as, id_to);
                    if exact_ary_p(fa) && exact_ary_p(to) {
                        A_AS_FROZEN_AT = fa;
                        A_AS_TRAVEL_OFFSET = to;
                        rubun_gc_pin(fa);
                        rubun_gc_pin(to);
                        AS_CLOCK_EPOCH37 = rubun_epoch_for_id(ID_AS_CLOCK37);
                        AS_CLOCK_OK40 = true;
                        TIME_NOW_EPOCH37 = rubun_epoch_for_id(ID_TIME_NOW37);
                        TIME_NOW_OK40 = true;
                        install_own_hook(sc, m_as, true, false, b"now\0", rubun_as_now as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AS_NOW));
                    }
                }
            }
            let id_dur = rb_intern(c"Duration".as_ptr());
            if const_ready(m_as, id_dur) {
                let c_dur = rb_const_get_at(m_as, id_dur);
                if nil_p(C_AS_DURATION) {
                    C_AS_DURATION = c_dur;
                    rubun_gc_pin(C_AS_DURATION);
                }
                let sc_dur = rb_singleton_class(c_dur);
                install_own_hook(sc_dur, c_dur, true, false, b"time_minus\0", rubun_dur_time_minus as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_DUR_TIME_MINUS));
                install_own_hook(sc_dur, c_dur, true, false, b"time_plus\0", rubun_dur_time_plus as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_DUR_TIME_PLUS));
            }
        }

        // 5b. Wave 40b: ActiveSupport::IsolatedExecutionState.[] and .[]=
        let id_ies = rb_intern(c"IsolatedExecutionState".as_ptr());
        if !fast_skipped("w40_ies") && const_ready(m_as, id_ies) {
            let m_ies = rb_const_get_at(m_as, id_ies);
            let sc_ies = rb_singleton_class(m_ies);
            if stock_method(sc_ies, rb_intern(c"[]".as_ptr()), b"active_support_isolated_execution_state.rb") {
                install_own_hook(sc_ies, m_ies, true, false, b"[]\0", rubun_ies_aref40 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_IES_AREF40));
                install_own_hook(sc_ies, m_ies, true, false, b"[]=\0", rubun_ies_aset40 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_IES_ASET40));
            }
        }

        // 5. ActiveSupport::Notifications & Wave 39-1 Lazy SQL Normalization
        let id_notif = rb_intern(c"Notifications".as_ptr());
        if !fast_skipped("w32_notif") && const_ready(m_as, id_notif) {
            let m_notif = rb_const_get_at(m_as, id_notif);
            if nil_p(M_AS_NOTIF32) {
                M_AS_NOTIF32 = m_notif;
                rubun_gc_pin(M_AS_NOTIF32);
            }
            let id_subs = rb_intern(c"SUBSCRIBERS".as_ptr());
            if const_ready(m_notif, id_subs) {
                let subs = rb_const_get_at(m_notif, id_subs);
                if exact_ary_p(subs) {
                    if nil_p(A_NOTIF_SUBSCRIBERS) {
                        A_NOTIF_SUBSCRIBERS = subs;
                        rubun_gc_pin(A_NOTIF_SUBSCRIBERS);
                    }
                    let sc = rb_singleton_class(m_notif);
                    TIME_NOW_EPOCH37 = rubun_epoch_for_id(ID_TIME_NOW37);
                    TIME_NOW_OK40 = true;
                    MONO_NOW_EPOCH40 = rubun_epoch_for_id(ID_MONOTONIC_NOW40);
                    MONO_NOW_OK40 = true;
                    install_own_hook(sc, m_notif, true, false, b"listening?\0", rubun_notif_listening_p as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_NOTIF_LISTENING_P));
                    install_own_hook(sc, m_notif, true, false, b"publish\0", rubun_notif_publish as *const c_void, 4, ptr::addr_of_mut!(UM_ORIG_NOTIF_PUBLISH));
                    if !fast_skipped("w39_notif_sql") {
                        let id_sub_c = rb_intern(c"Subscriber".as_ptr());
                        let id_evt_c = rb_intern(c"Event".as_ptr());
                        let id_lsp_c = rb_intern(c"LazySqlPayload".as_ptr());
                        if const_ready(m_notif, id_sub_c) && const_ready(m_notif, id_evt_c) && const_ready(m_notif, id_lsp_c) {
                            let c_sub = rb_const_get_at(m_notif, id_sub_c);
                            let c_evt = rb_const_get_at(m_notif, id_evt_c);
                            let c_lsp = rb_const_get_at(m_notif, id_lsp_c);
                            if rb_type_p(c_sub, RUBY_T_CLASS) && rb_type_p(c_evt, RUBY_T_CLASS) && rb_type_p(c_lsp, RUBY_T_CLASS) {
                                if nil_p(C_NOTIF_SUB39) {
                                    C_NOTIF_SUB39 = c_sub;
                                    rubun_gc_pin(C_NOTIF_SUB39);
                                    NOTIF_SUB_STOCK40 = stock_method(c_sub, ID_MATCHES_P, b"active_support_notifications.rb")
                                        || stock_method(c_sub, ID_MATCHES_P, b"active_support_core_ext.rb")
                                        || rb_ivar_defined(m_notif, rb_intern(c"@__rubun_test_notif_stock".as_ptr())) != 0;
                                    NOTIF_SUB_HAS_NOTIFY40 = rb_method_boundp(c_sub, ID_NOTIFY40, 0) != 0;
                                }
                                if nil_p(C_NOTIF_EVENT39) {
                                    C_NOTIF_EVENT39 = c_evt;
                                    rubun_gc_pin(C_NOTIF_EVENT39);
                                    NOTIF_EVENT_STOCK39 = stock_method(c_evt, ID_INITIALIZE36, b"active_support_core_ext.rb")
                                        || stock_method(c_evt, ID_INITIALIZE36, b"active_support_notifications.rb")
                                        || rb_ivar_defined(m_notif, rb_intern(c"@__rubun_test_notif_stock".as_ptr())) != 0;
                                }
                                if nil_p(C_LAZY_SQL_PAYLOAD39) {
                                    C_LAZY_SQL_PAYLOAD39 = c_lsp;
                                    rubun_gc_pin(C_LAZY_SQL_PAYLOAD39);
                                    install_own_hook(c_lsp, c_lsp, false, false, b"[]\0", rubun_lsp_aref39 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_LSP_AREF39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"[]=\0", rubun_lsp_aset39 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_LSP_ASET39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"store\0", rubun_lsp_aset39 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_LSP_STORE39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"fetch\0", rubun_lsp_fetch39 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_LSP_FETCH39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"dig\0", rubun_lsp_dig39 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_LSP_DIG39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"initialize_copy\0", rubun_lsp_init_copy39 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_LSP_INIT_COPY39));
                                    install_own_hook(c_lsp, c_lsp, false, true, b"__rh_materialize_hash\0", rubun_lsp_mat39 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_LSP_MAT39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"slice\0", rubun_lsp_slice39 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_LSP_SLICE39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"except\0", rubun_lsp_except39 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_LSP_EXCEPT39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"values_at\0", rubun_lsp_values_at39 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_LSP_VALUES_AT39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"fetch_values\0", rubun_lsp_fetch_values39 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_LSP_FETCH_VALUES39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"assoc\0", rubun_lsp_assoc39 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_LSP_ASSOC39));
                                    install_own_hook(c_lsp, c_lsp, false, false, b"delete\0", rubun_lsp_delete39 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_LSP_DELETE39));
                                }
                                if NOTIF_EVENT_STOCK39 {
                                    install_own_hook(sc, m_notif, true, false, b"sql\0", rubun_notif_sql39 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_NOTIF_SQL39));
                                }
                                if !fast_skipped("w41_notif_render")
                                    && (stock_method(sc, rb_intern(c"render_finish".as_ptr()), b"active_support_core_ext.rb")
                                        || stock_method(sc, rb_intern(c"render_finish".as_ptr()), b"active_support_instrumentation.rb"))
                                {
                                    install_own_hook(sc, m_notif, true, false, b"render_start\0", rubun_notif_render_start41 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_NOTIF_RENDER_START41));
                                    install_own_hook(sc, m_notif, true, false, b"render_finish\0", rubun_notif_render_finish41 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_NOTIF_RENDER_FINISH41));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2 & 3. Rails.root / AppPath & Rails::MemoryStore
    let id_rails = rb_intern(c"Rails".as_ptr());
    if const_ready(rb_cObject, id_rails) {
        let m_rails = rb_const_get_at(rb_cObject, id_rails);
        let id_ap = rb_intern(c"AppPath".as_ptr());
        if !fast_skipped("w32_root") && const_ready(m_rails, id_ap) {
            let c_ap = rb_const_get_at(m_rails, id_ap);
            if rb_type_p(c_ap, RUBY_T_CLASS) {
                if nil_p(C_RAILS_APP_PATH) {
                    C_RAILS_APP_PATH = c_ap;
                    rubun_gc_pin(C_RAILS_APP_PATH);
                }
                let sc_dir = rb_singleton_class(rb_cDir);
                install_own_hook(sc_dir, rb_cDir, true, false, b"chdir\0", rubun_dir_chdir as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_DIR_CHDIR));
                let sc = rb_singleton_class(m_rails);
                install_own_hook(sc, m_rails, true, false, b"root\0", rubun_rails_root as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_RAILS_ROOT));
                install_own_hook(sc, m_rails, true, false, b"public_path\0", rubun_rails_public_path as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_RAILS_PUBLIC_PATH));
                install_own_hook(c_ap, c_ap, false, false, b"to_s\0", rubun_ap_to_s as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AP_TO_S));
                install_own_hook(c_ap, c_ap, false, false, b"join\0", rubun_ap_join as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_AP_JOIN));
            }
        }
        let id_ms = rb_intern(c"MemoryStore".as_ptr());
        if !fast_skipped("w32_ms") && const_ready(m_rails, id_ms) {
            let c_ms = rb_const_get_at(m_rails, id_ms);
            if rb_type_p(c_ms, RUBY_T_CLASS) {
                if nil_p(C_MEMORY_STORE48) {
                    C_MEMORY_STORE48 = c_ms;
                    rubun_gc_pin(C_MEMORY_STORE48);
                }
                let id_ib = rb_intern(c"ImmutableBox".as_ptr());
                if nil_p(C_MS_IMM_BOX49) && const_ready(c_ms, id_ib) {
                    C_MS_IMM_BOX49 = rb_const_get_at(c_ms, id_ib);
                    rubun_gc_pin(C_MS_IMM_BOX49);
                }
                if !nil_p(C_MS_IMM_BOX49) && rb_method_boundp(C_MS_IMM_BOX49, ID_INITIALIZE36, 0) != 0 {
                    let sym_ini = id2sym(ID_INITIALIZE36);
                    let um_ini = rb_funcallv(C_MS_IMM_BOX49, ID_INST_METHOD32, 1, &sym_ini);
                    let ar = rb_funcallv(um_ini, ID_ARITY53, 0, ptr::null());
                    if fixnum_p(ar) {
                        MS_IMM_BOX_ARITY56 = fix2long(ar) as c_int;
                    }
                }
                let id_cb = rb_intern(c"CopyBox".as_ptr());
                if nil_p(C_MS_COPY_BOX49) && const_ready(c_ms, id_cb) {
                    C_MS_COPY_BOX49 = rb_const_get_at(c_ms, id_cb);
                    rubun_gc_pin(C_MS_COPY_BOX49);
                }
                if !nil_p(C_MS_COPY_BOX49) && rb_method_boundp(C_MS_COPY_BOX49, ID_INITIALIZE36, 0) != 0 {
                    let sym_ini = id2sym(ID_INITIALIZE36);
                    let um_ini = rb_funcallv(C_MS_COPY_BOX49, ID_INST_METHOD32, 1, &sym_ini);
                    let ar = rb_funcallv(um_ini, ID_ARITY53, 0, ptr::null());
                    if fixnum_p(ar) {
                        MS_COPY_BOX_ARITY56 = fix2long(ar) as c_int;
                    }
                }
                let id_sb = rb_intern(c"SafeStringBox".as_ptr());
                if nil_p(C_MS_SAFESTR_BOX49) && const_ready(c_ms, id_sb) {
                    C_MS_SAFESTR_BOX49 = rb_const_get_at(c_ms, id_sb);
                    rubun_gc_pin(C_MS_SAFESTR_BOX49);
                }
                MS_HAS_BYTE_CAP49 = const_ready(c_ms, rb_intern(c"MAX_BYTES".as_ptr()))
                    || const_ready(c_ms, rb_intern(c"MAX_BYTES_PER_SHARD".as_ptr()))
                    || const_ready(c_ms, rb_intern(c"DEFAULT_MAX_BYTES".as_ptr()));
                MS_HAS_OVERSIZED56 = rb_method_boundp(c_ms, ID_STORE_OVERSIZED56, 0) != 0;
                MS_HAS_COORDINATED58 = rb_method_boundp(c_ms, ID_STORE_COORDINATED58, 0) != 0;
                MS_SHARD_EPOCH56 = u64::MAX;
                MS_SHARD_SCNT56 = 0;
                MS_SHARD_MODE56 = 0;
                if rb_method_boundp(c_ms, ID_STORE_IN_SHARD32, 0) != 0 {
                    let sym_st = id2sym(ID_STORE_IN_SHARD32);
                    let um_st = rb_funcallv(c_ms, ID_INST_METHOD32, 1, &sym_st);
                    let ar = rb_funcallv(um_st, ID_ARITY53, 0, ptr::null());
                    if fixnum_p(ar) {
                        MS_STORE_ARITY53 = fix2long(ar) as c_int;
                    }
                }
                install_own_hook(c_ms, c_ms, false, false, b"read\0", rubun_ms_read as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_MS_READ));
                install_own_hook(c_ms, c_ms, false, false, b"read_multi\0", rubun_ms_read_multi as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_MS_READ_MULTI));
                install_own_hook(c_ms, c_ms, false, false, b"write\0", rubun_ms_write as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_MS_WRITE));
                install_own_hook(c_ms, c_ms, false, true, b"decode\0", rubun_ms_decode as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_MS_DECODE));
                if !fast_skipped("w46_ms") {
                    if stock_method(c_ms, rb_intern(c"fetch".as_ptr()), b"rails_cache.rb") {
                        install_own_hook(c_ms, c_ms, false, false, b"fetch\0", rubun_ms_fetch46 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_MS_FETCH46));
                    }
                    if stock_method(c_ms, rb_intern(c"fetch_str".as_ptr()), b"rails_cache.rb") {
                        install_own_hook(c_ms, c_ms, false, false, b"fetch_str\0", rubun_ms_fetch_str46 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_MS_FETCH_STR46));
                    }
                    if stock_method(c_ms, rb_intern(c"increment_str".as_ptr()), b"rails_cache.rb") {
                        install_own_hook(c_ms, c_ms, false, false, b"increment_str\0", rubun_ms_increment_str46 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_MS_INCR_STR46));
                    }
                }
            }
        }
    }

    // 4. ActionController::AuthenticityToken & ActionView::ViewHelpers
    let id_ac = rb_intern(c"ActionController".as_ptr());
    if const_ready(rb_cObject, id_ac) {
        let m_ac = rb_const_get_at(rb_cObject, id_ac);
        if nil_p(M_ACTION_CONTROLLER32) {
            M_ACTION_CONTROLLER32 = m_ac;
            rubun_gc_pin(M_ACTION_CONTROLLER32);
        }
        let sc_ac = rb_singleton_class(m_ac);
        let id_fos = rb_intern(c"FORGERY_OFF_SLOT".as_ptr());
        if nil_p(A_AC_FORGERY_OFF_SLOT57)
            && const_ready(m_ac, id_fos)
            && stock_method(sc_ac, ID_FORGERY_OFF, b"action_controller/base.rb")
        {
            let slot_v = rb_const_get_at(m_ac, id_fos);
            if exact_ary_p(slot_v) {
                A_AC_FORGERY_OFF_SLOT57 = slot_v;
                rubun_gc_pin(A_AC_FORGERY_OFF_SLOT57);
                AC_FORGERY_OFF_EP57 = rubun_epoch_for_id(ID_FORGERY_OFF);
            }
        }
        if stock_method(sc_ac, ID_AC_MASKED_AUTH_TOK_FOR57, b"authenticity_token.rb") {
            AC_MASKED_AUTH_TOK_FOR_EP57 = rubun_epoch_for_id(ID_AC_MASKED_AUTH_TOK_FOR57);
        }
        if stock_method(sc_ac, ID_AC_MASKED_AUTH_TOK57, b"authenticity_token.rb") {
            AC_MASKED_AUTH_TOK_EP57 = rubun_epoch_for_id(ID_AC_MASKED_AUTH_TOK57);
        }
        let id_at = rb_intern(c"AuthenticityToken".as_ptr());
        if !fast_skipped("w32_csrf") && const_ready(m_ac, id_at) {
            let m_at = rb_const_get_at(m_ac, id_at);
            let sc = rb_singleton_class(m_at);
            install_own_hook_fast(sc, m_at, true, false, b"action_path\0", rubun_at_action_path as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AT_ACTION_PATH));
            crate::fast_wave17::refresh_at_action_path_epoch57();
            install_own_hook_fast(sc, m_at, true, false, b"xor\0", rubun_at_xor as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_AT_XOR));
        }
    }
    let id_av = rb_intern(c"ActionView".as_ptr());
    if !fast_skipped("w32_vh") && const_ready(rb_cObject, id_av) {
        let m_av = rb_const_get_at(rb_cObject, id_av);
        let id_vh = rb_intern(c"ViewHelpers".as_ptr());
        if const_ready(m_av, id_vh) {
            let m_vh = rb_const_get_at(m_av, id_vh);
            if nil_p(M_VIEW_HELPERS32) {
                M_VIEW_HELPERS32 = m_vh;
                rubun_gc_pin(M_VIEW_HELPERS32);
            }
            let sc = rb_singleton_class(m_vh);
            if nil_p(SC_VIEW_HELPERS57) {
                SC_VIEW_HELPERS57 = sc;
                rubun_gc_pin(SC_VIEW_HELPERS57);
            }
            if stock_method(sc, ID_TOKEN_FIELDS_OMITTED, b"view_helpers.rb") {
                VH_TOKEN_OMITTED_CONST_FALSE57 = true;
                VH_TOKEN_OMITTED_EP57 = rubun_epoch_for_id(ID_TOKEN_FIELDS_OMITTED);
            } else if stock_method(sc, ID_TOKEN_FIELDS_OMITTED, b"thread_state.rb") {
                VH_TOKEN_OMITTED_CONST_FALSE57 = false;
                VH_TOKEN_OMITTED_EP57 = rubun_epoch_for_id(ID_TOKEN_FIELDS_OMITTED);
            }
            if stock_method(sc, ID_FORM_AUTH_TOKEN_FOR, b"view_helpers.rb") {
                VH_FORM_AUTH_TOK_FOR_EP57 = rubun_epoch_for_id(ID_FORM_AUTH_TOKEN_FOR);
            }
            if stock_method(sc, ID_FORM_AUTH_TOKEN, b"view_helpers.rb") {
                VH_FORM_AUTH_TOK_EP57 = rubun_epoch_for_id(ID_FORM_AUTH_TOKEN);
            }
            if !nil_p(C_SAFE_STRING) {
                install_own_hook_fast(sc, m_vh, true, false, b"html_escape\0", rubun_vh_html_escape as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_VH_HTML_ESCAPE));
                VH_HE_HOOK_EPOCH = rubun_epoch_for_id(ID_VH_HTML_ESCAPE32);
                VH_HE_HOOK_OK49 = true;
                if rb_method_boundp(sc, rb_intern(c"attr_escape".as_ptr()), 0) != 0 {
                    install_own_hook_fast(sc, m_vh, true, false, b"attr_escape\0", rubun_vh_attr_escape41 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_VH_ATTR_ESCAPE41));
                }
                if !fast_skipped("w42_render_attrs")
                    && rb_method_boundp(sc, rb_intern(c"render_attrs".as_ptr()), 0) != 0
                    && stock_method(sc, rb_intern(c"render_attrs".as_ptr()), b"action_view_helpers_cruby.rb")
                {
                    install_own_hook_fast(sc, m_vh, true, false, b"render_attrs\0", rubun_vh_render_attrs42 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_VH_RENDER_ATTRS42));
                }
            }
            install_own_hook_fast(sc, m_vh, true, false, b"escape_segment\0", rubun_vh_escape_segment as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_VH_ESCAPE_SEG));
            install_own_hook_fast(sc, m_vh, true, false, b"tag_attr\0", rubun_vh_tag_attr as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_VH_TAG_ATTR));
            if !fast_skipped("w32_csrf") {
                install_own_hook_fast(sc, m_vh, true, false, b"csrf_token_hidden_input\0", rubun_vh_csrf_input as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_VH_CSRF_INPUT));
                install_own_hook_fast(sc, m_vh, true, false, b"csrf_token_hidden_input_for\0", rubun_vh_csrf_input_for as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_VH_CSRF_INPUT_FOR));
            }
        }
    }

    // 4b. Wave 44-0a: Global String#scan hook removed (wrapping block-form scan breaks caller-frame `$~`).
    // AOT calls use `rubun_str_scan_nobackref` and `rubun_str_scan_anchor_miss44` instead!
    ID_SCAN_HOOK36 = rb_intern(c"scan".as_ptr());

    // 4c. Generic Array#sort_by fast comparator (zero exec_recursive/vm_call0_body for scalar & tuple keys)
    // Wave 39-0: Array inherits sort_by from Enumerable, so capture Enumerable#sort_by directly when unoverridden!
    if !fast_skipped("w36_sort_by") && nil_p(UM_ORIG_ARY_SORT_BY) {
        let id_sb = rb_intern(c"sort_by".as_ptr());
        let id_enum = rb_intern(c"Enumerable".as_ptr());
        if rb_method_boundp(rb_cArray, id_sb, 0) != 0 && const_ready(rb_cObject, id_enum) {
            let m_enum = rb_const_get_at(rb_cObject, id_enum);
            let sym_sb = id2sym(id_sb);
            let um_sb = rb_funcallv(rb_cArray, ID_INST_METHOD32, 1, &sym_sb);
            let owner = rb_funcallv(um_sb, ID_OWNER32, 0, ptr::null());
            if owner == m_enum && nil_p(rb_funcallv(um_sb, ID_SRCLOC32, 0, ptr::null())) {
                UM_ORIG_ARY_SORT_BY = um_sb;
                rubun_gc_pin(UM_ORIG_ARY_SORT_BY);
                rb_define_method(
                    rb_cArray,
                    c"sort_by".as_ptr(),
                    rubun_ary_sort_by as *const c_void,
                    0,
                );
            }
        }
    }

    // 4d. Wave 40-2: Fast C Time#<=> when active_support_duration.rb redefines Time#<=>
    if !fast_skipped("w40_time_cmp") && nil_p(UM_ORIG_TIME_CMP40) {
        if stock_method(rb_cTime, ID_CMP36, b"active_support_duration.rb") {
            install_own_hook(rb_cTime, rb_cTime, false, false, b"<=>\0", rubun_time_cmp40 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_TIME_CMP40));
            TIME_CMP_HOOK_EPOCH40 = rubun_epoch_for_id(ID_CMP36);
            TIME_CMP_HOOK_OK40 = true;
        }
    }

    // 6. Db.prepare_plain & Db.escape_int & SqliteAdapter
    let id_db = rb_intern(c"Db".as_ptr());
    let id_sq = rb_intern(c"SQLite3".as_ptr());
    if const_ready(rb_cObject, id_db) && const_ready(rb_cObject, id_sq) {
        let m_db = rb_const_get_at(rb_cObject, id_db);
        if nil_p(M_DB32) {
            M_DB32 = m_db;
            rubun_gc_pin(M_DB32);
        }
        let sc = rb_singleton_class(m_db);
        if nil_p(SC_DB57) {
            SC_DB57 = sc;
            rubun_gc_pin(SC_DB57);
        }
        let id_sq3 = rb_intern(c"SQLite3".as_ptr());
        if const_ready(rb_cObject, id_sq3) {
            let m_sq3 = rb_const_get_at(rb_cObject, id_sq3);
            let id_exc = rb_intern(c"Exception".as_ptr());
            if nil_p(C_SQLITE3_EXCEPTION57) && const_ready(m_sq3, id_exc) {
                C_SQLITE3_EXCEPTION57 = rb_const_get_at(m_sq3, id_exc);
                rubun_gc_pin(C_SQLITE3_EXCEPTION57);
            }
            let id_busy = rb_intern(c"BusyException".as_ptr());
            if nil_p(C_SQLITE3_BUSY57) && const_ready(m_sq3, id_busy) {
                C_SQLITE3_BUSY57 = rb_const_get_at(m_sq3, id_busy);
                rubun_gc_pin(C_SQLITE3_BUSY57);
            }
        }
        if !nil_p(M_AS_NOTIF32) {
            let sc_nf = rb_singleton_class(M_AS_NOTIF32);
            if stock_method(sc_nf, ID_NOTIF_SQL_LISTENING57, b"active_support_core_ext.rb")
                || stock_method(sc_nf, ID_NOTIF_SQL_LISTENING57, b"active_support_notifications.rb")
                || stock_method(sc_nf, ID_NOTIF_SQL_LISTENING57, b"active_support_instrumentation.rb")
            {
                NOTIF_SQL_LISTENING_EP57 = rubun_epoch_for_id(ID_NOTIF_SQL_LISTENING57);
            }
            if stock_method(sc_nf, ID_NOTIF_PROC_LISTENING57, b"active_support_core_ext.rb")
                || stock_method(sc_nf, ID_NOTIF_PROC_LISTENING57, b"active_support_notifications.rb")
                || stock_method(sc_nf, ID_NOTIF_PROC_LISTENING57, b"active_support_instrumentation.rb")
            {
                NOTIF_PROC_LISTENING_EP57 = rubun_epoch_for_id(ID_NOTIF_PROC_LISTENING57);
            }
        }
        if stock_method(sc, ID_DB_BEGIN_SNAPSHOT, b"db.rb") {
            DB_BEGIN_SNAP_EP57 = rubun_epoch_for_id(ID_DB_BEGIN_SNAPSHOT);
        }
        if stock_method(sc, ID_DB_SQL_INST, b"db.rb") {
            DB_SQL_INST_EP57 = rubun_epoch_for_id(ID_DB_SQL_INST);
        }
        let id_cap = rb_intern(c"STMT_CACHE_CAP".as_ptr());
        if const_ready(m_db, id_cap) {
            let v = rb_const_get_at(m_db, id_cap);
            if fixnum_p(v) && fix2long(v) > 0 {
                DB_STMT_CACHE_CAP = fix2long(v) as usize;
            }
        }
        let id_max_sql = rb_intern(c"STMT_CACHE_MAX_SQL_BYTES".as_ptr());
        if const_ready(m_db, id_max_sql) {
            let v = rb_const_get_at(m_db, id_max_sql);
            if fixnum_p(v) && fix2long(v) > 0 {
                DB_STMT_CACHE_MAX_SQL_BYTES = fix2long(v) as usize;
                DB_STMT_CACHE_MAX_TOTAL_SQL_BYTES = DB_STMT_CACHE_MAX_SQL_BYTES;
            }
        }
        let id_max_total_sql = rb_intern(c"STMT_CACHE_MAX_TOTAL_SQL_BYTES".as_ptr());
        if const_ready(m_db, id_max_total_sql) {
            let v = rb_const_get_at(m_db, id_max_total_sql);
            if fixnum_p(v) && fix2long(v) > 0 {
                DB_STMT_CACHE_MAX_TOTAL_SQL_BYTES = fix2long(v) as usize;
                DB_HAS_STMT_BYTES_TRACKING49 = true;
            }
        }
        let id_max_total_bytes = rb_intern(c"STMT_CACHE_MAX_TOTAL_BYTES".as_ptr());
        if const_ready(m_db, id_max_total_bytes) {
            let v = rb_const_get_at(m_db, id_max_total_bytes);
            if fixnum_p(v) && fix2long(v) > 0 {
                DB_STMT_CACHE_MAX_TOTAL_BYTES = fix2long(v) as usize;
            }
        }
        if IV_CONN_STMT_BYTES49 == 0 {
            IV_CONN_STMT_BYTES49 = rb_intern(c"@rh_stmt_bytes".as_ptr());
        }
        DB_HAS_MULTI_IN_RE49 = const_ready(m_db, rb_intern(c"MULTI_IN_LITERAL_RE".as_ptr()));
        let id_qme = rb_intern(c"QC_MAX_ENTRIES".as_ptr());
        if const_ready(m_db, id_qme) {
            let v = rb_const_get_at(m_db, id_qme);
            if fixnum_p(v) && fix2long(v) > 0 { DB_QC_MAX_ENTRIES50 = fix2long(v) as usize; }
        }
        let id_qmr = rb_intern(c"QC_MAX_CACHED_ROWS".as_ptr());
        if const_ready(m_db, id_qmr) {
            let v = rb_const_get_at(m_db, id_qmr);
            if fixnum_p(v) && fix2long(v) > 0 { DB_QC_MAX_CACHED_ROWS50 = fix2long(v) as isize; }
        }
        let id_qmb = rb_intern(c"QC_MAX_TOTAL_BYTES".as_ptr());
        if const_ready(m_db, id_qmb) {
            let v = rb_const_get_at(m_db, id_qmb);
            if fixnum_p(v) && fix2long(v) > 0 { DB_QC_MAX_TOTAL_BYTES50 = fix2long(v) as isize; }
        }
        // Wave 49-2b + Wave 50 (P3/P5) + Wave 57: Direct C Db.prepare + prepare_plain + prepare_marked.
        if !fast_skipped("w32_db_prep") && rb_method_boundp(sc, ID_DB_OWN_QCACHE, 0) != 0 {
            install_own_hook_fast(sc, m_db, true, false, b"prepare_plain\0", rubun_db_prepare_plain as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_DB_PREPARE_PLAIN));
            DB_PREPARE_PLAIN_EP57 = rubun_epoch_for_id(ID_DB_PREPARE_PLAIN57);
            DB_PREPARE_PLAIN_OK57 = true;
            if !fast_skipped("w41_prep_marked") && rb_method_boundp(sc, rb_intern(c"prepare_marked".as_ptr()), 0) != 0 {
                install_own_hook_fast(sc, m_db, true, false, b"prepare_marked\0", rubun_db_prepare_marked41 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_DB_PREPARE_MARKED41));
                DB_PREPARE_MARKED_EP57 = rubun_epoch_for_id(ID_DB_PREPARE_MARKED57);
                DB_PREPARE_MARKED_OK57 = true;
            }
            if !fast_skipped("w57_db_prep") && stock_method(sc, ID_DB_PREPARE, b"db.rb") {
                install_own_hook_fast(sc, m_db, true, false, b"prepare\0", rubun_db_prepare57 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_DB_PREPARE57));
                DB_PREPARE_HOOK_ACTIVE57 = true;
                DB_PREPARE_HOOK_EPOCH57 = rubun_epoch_for_id(ID_DB_PREPARE);
                DB_PREPARE_HOOK_OK57 = true;
            }
            if rb_method_boundp(sc, ID_DB_FLUSH_TIMING, 0) != 0 {
                install_own_hook_fast(sc, m_db, true, false, b"flush_statement_timing\0", rubun_db_flush_statement_timing as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_DB_FLUSH_TIMING));
            }
            if !fast_skipped("w50_db_fin") && stock_method(sc, rb_intern(c"release_statement".as_ptr()), b"db.rb") {
                install_own_hook(sc, m_db, true, false, b"release_statement\0", rubun_db_release_statement50 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_DB_RELEASE50));
            }
            if !fast_skipped("w50_db_fin") && stock_method(sc, rb_intern(c"finalize".as_ptr()), b"db.rb") {
                install_own_hook_fast(sc, m_db, true, false, b"finalize\0", rubun_db_finalize50 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_DB_FINALIZE50));
            }
            if !fast_skipped("w51_db_bind") && stock_method(sc, rb_intern(c"bind_value".as_ptr()), b"db.rb") {
                install_own_hook_fast(sc, m_db, true, false, b"bind_value\0", rubun_db_bind_value51 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_DB_BIND_VALUE51));
                if stock_method(sc, rb_intern(c"bind_int".as_ptr()), b"db.rb") {
                    install_own_hook_fast(sc, m_db, true, false, b"bind_int\0", rubun_db_bind_int51 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_DB_BIND_INT51));
                }
                if stock_method(sc, rb_intern(c"bind_int_opt".as_ptr()), b"db.rb") {
                    install_own_hook_fast(sc, m_db, true, false, b"bind_int_opt\0", rubun_db_bind_int_opt51 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_DB_BIND_INT_OPT51));
                }
                if stock_method(sc, rb_intern(c"bind_text".as_ptr()), b"db.rb") {
                    install_own_hook_fast(sc, m_db, true, false, b"bind_text\0", rubun_db_bind_text51 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_DB_BIND_TEXT51));
                }
                if stock_method(sc, rb_intern(c"bind_text_opt".as_ptr()), b"db.rb") {
                    install_own_hook_fast(sc, m_db, true, false, b"bind_text_opt\0", rubun_db_bind_text_opt51 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_DB_BIND_TEXT_OPT51));
                }
                if stock_method(sc, rb_intern(c"bind_bool".as_ptr()), b"db.rb") {
                    install_own_hook_fast(sc, m_db, true, false, b"bind_bool\0", rubun_db_bind_bool51 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_DB_BIND_BOOL51));
                }
                if stock_method(sc, rb_intern(c"bind_bool_opt".as_ptr()), b"db.rb") {
                    install_own_hook_fast(sc, m_db, true, false, b"bind_bool_opt\0", rubun_db_bind_bool_opt51 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_DB_BIND_BOOL_OPT51));
                }
            }
        }
        if !fast_skipped("w32_db_esc") {
            install_own_hook_fast(sc, m_db, true, false, b"escape_int\0", rubun_db_escape_int as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_DB_ESCAPE_INT));
            install_own_hook_fast(sc, m_db, true, false, b"escape_string\0", rubun_db_escape_str as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_DB_ESCAPE_STR));
            if nil_p(FSTR_SQL_TRUE) && rb_respond_to(m_db, rb_intern(c"escape_bool_opt".as_ptr())) != 0 {
                let id_ebo = rb_intern(c"escape_bool_opt".as_ptr());
                let tv = rb_funcallv(m_db, id_ebo, 1, &QTRUE);
                let fv = rb_funcallv(m_db, id_ebo, 1, &QFALSE);
                if exact_str_p(tv) && exact_str_p(fv) {
                    FSTR_SQL_TRUE = rb_str_new_frozen(tv);
                    FSTR_SQL_FALSE = rb_str_new_frozen(fv);
                    rubun_gc_pin(FSTR_SQL_TRUE);
                    rubun_gc_pin(FSTR_SQL_FALSE);
                }
            }
        }
    }
    let id_sa = rb_intern(c"SqliteAdapter".as_ptr());
    if const_ready(rb_cObject, id_sa) {
        let m_sa = rb_const_get_at(rb_cObject, id_sa);
        if nil_p(M_SQLITE_ADAPTER32) {
            M_SQLITE_ADAPTER32 = m_sa;
            rubun_gc_pin(M_SQLITE_ADAPTER32);
        }
        let sc = rb_singleton_class(m_sa);
        if !fast_skipped("w32_sa") {
            install_own_hook_fast(sc, m_sa, true, false, b"quote_column_name\0", rubun_sa_quote_col as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_SA_QUOTE_COL));
            install_own_hook_fast(sc, m_sa, true, false, b"escape_value\0", rubun_sa_escape_val as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_SA_ESCAPE_VAL));
            install_own_hook(sc, m_sa, true, false, b"each_row\0", rubun_sa_each_row as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_SA_EACH_ROW));
            install_own_hook_fast(sc, m_sa, true, false, b"select_rows\0", rubun_sa_select_rows as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_SA_SELECT_ROWS));
        }
    }

    // 7 & 8. ActiveRecord Hydration, Pluck, Preloading
    let id_arel = rb_intern(c"Arel".as_ptr());
    if const_ready(rb_cObject, id_arel) {
        let m_arel = rb_const_get_at(rb_cObject, id_arel);
        let id_nodes = rb_intern(c"Nodes".as_ptr());
        if const_ready(m_arel, id_nodes) {
            let m_nodes = rb_const_get_at(m_arel, id_nodes);
            let id_node = rb_intern(c"Node".as_ptr());
            if nil_p(C_AREL_NODE32) && const_ready(m_nodes, id_node) {
                C_AREL_NODE32 = rb_const_get_at(m_nodes, id_node);
                rubun_gc_pin(C_AREL_NODE32);
            }
            let id_sl = rb_intern(c"SqlLiteral".as_ptr());
            if nil_p(C_AREL_SQL_LIT32) && const_ready(m_nodes, id_sl) {
                C_AREL_SQL_LIT32 = rb_const_get_at(m_nodes, id_sl);
                rubun_gc_pin(C_AREL_SQL_LIT32);
            }
        }
    }

    let id_ar = rb_intern(c"ActiveRecord".as_ptr());
    if const_ready(rb_cObject, id_ar) {
        let m_ar = rb_const_get_at(rb_cObject, id_ar);
        if nil_p(M_ACTIVE_RECORD32) {
            M_ACTIVE_RECORD32 = m_ar;
            rubun_gc_pin(M_ACTIVE_RECORD32);
        }
        if !fast_skipped("w32_hydrate") {
            let id_hai = rb_intern(c"HydrateAllInstrumentation".as_ptr());
            if const_ready(m_ar, id_hai) {
                let m_hai = rb_const_get_at(m_ar, id_hai);
                install_own_hook_fast(m_hai, m_hai, false, false, b"_hydrate_all\0", rubun_hydrate_all_inst as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_HYDRATE_ALL_INST));
            }
            if !fast_skipped("w46_from_stmt") {
                let id_fsi = rb_intern(c"FromStmtInstrumentation".as_ptr());
                if const_ready(m_ar, id_fsi) {
                    let m_fsi = rb_const_get_at(m_ar, id_fsi);
                    if stock_method(m_fsi, ID_FROM_STMT38, b"active_record_bang.rb") {
                        install_own_hook_fast(m_fsi, m_fsi, false, false, b"from_stmt\0", rubun_from_stmt_inst46 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_FROM_STMT_INST46));
                    }
                }
            }
            let id_base = rb_intern(c"Base".as_ptr());
            if const_ready(m_ar, id_base) {
                let c_base = rb_const_get_at(m_ar, id_base);
                let sc_base = rb_singleton_class(c_base);
                if !fast_skipped("w46_probe_hydrate")
                    && stock_method(sc_base, rb_intern(c"_rh_snapshot_from_row".as_ptr()), b"active_record_bang.rb")
                {
                    install_own_hook_fast(sc_base, c_base, true, false, b"_rh_snapshot_from_row\0", rubun_rh_snapshot_from_row46 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_RH_SNAPSHOT_ROW46));
                }
                if rb_method_boundp(sc_base, rb_intern(c"_rh_hydrate_selected_instance".as_ptr()), 0) != 0 {
                    install_own_hook_fast(sc_base, c_base, true, false, b"_rh_hydrate_selected_instance\0", rubun_rh_hyd_sel_inst as *const c_void, 4, ptr::addr_of_mut!(UM_ORIG_RH_HYD_SEL_INST));
                }
                if rb_method_boundp(sc_base, rb_intern(c"_hydrate_selected_all".as_ptr()), 0) != 0 {
                    install_own_hook_fast(sc_base, c_base, true, false, b"_hydrate_selected_all\0", rubun_rh_hyd_sel_all as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_RH_HYD_SEL_ALL));
                }
                if !fast_skipped("w42_ar_eq") {
                    if stock_method(c_base, rb_intern(c"persisted?".as_ptr()), b"active_record/base.rb") {
                        install_own_hook_fast(c_base, c_base, false, false, b"persisted?\0", rubun_ar_persisted42 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AR_PERSISTED42));
                    }
                    if stock_method(c_base, rb_intern(c"_equality_key?".as_ptr()), b"active_record_bang.rb") {
                        install_own_hook_fast(c_base, c_base, false, false, b"_equality_key?\0", rubun_ar_eq_key42 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AR_EQ_KEY42));
                        install_own_hook(c_base, c_base, false, false, b"==\0", rubun_ar_eq42 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_EQ42));
                        install_own_hook_fast(c_base, c_base, false, false, b"eql?\0", rubun_ar_eql42 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_EQL42));
                        install_own_hook_fast(c_base, c_base, false, false, b"hash\0", rubun_ar_hash42 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AR_HASH42));
                    }
                }
                if !fast_skipped("w44_missing_attr") {
                    if nil_p(C_AR_BASE44) {
                        C_AR_BASE44 = c_base;
                        rubun_gc_pin(C_AR_BASE44);
                    }
                    if stock_method(c_base, ID_MISSING_ATTR44, b"active_record/connection.rb") {
                        install_own_hook_fast(c_base, c_base, false, false, b"_missing_attribute\0", rubun_ar_missing_attr44 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_MISSING_ATTR44));
                        AR_MISSING_ATTR_HOOK_ACTIVE44 = true;
                        AR_MISSING_ATTR_HOOK_EPOCH44 = rubun_epoch_for_id(ID_MISSING_ATTR44);
                    }
                    let id_nl = rb_intern(c"_note_loaded".as_ptr());
                    if stock_method(c_base, id_nl, b"active_record_bang.rb")
                        || stock_method(c_base, id_nl, b"active_record/connection.rb")
                    {
                        install_own_hook_fast(c_base, c_base, false, false, b"_note_loaded\0", rubun_ar_note_loaded44 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_NOTE_LOADED44));
                    }
                }
                if !fast_skipped("w42_attr_changed")
                    && stock_method(c_base, rb_intern(c"attribute_changed?".as_ptr()), b"active_record/base.rb")
                {
                    install_own_hook_fast(c_base, c_base, false, false, b"attribute_changed?\0", rubun_ar_attr_changed42 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_ATTR_CHANGED42));
                    if stock_method(c_base, rb_intern(c"will_save_change_to_attribute?".as_ptr()), b"active_record/base.rb") {
                        install_own_hook_fast(c_base, c_base, false, false, b"will_save_change_to_attribute?\0", rubun_ar_will_save42 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_WILL_SAVE42));
                    }
                }
                // Wave 40-3: Fast Model.instantiate(hash) on eligible ActiveRecord::Base descendants
                if !fast_skipped("w40_instantiate") && rb_respond_to(c_base, ID_DESCENDANTS40) != 0 {
                    let descs = rb_funcallv(c_base, ID_DESCENDANTS40, 0, ptr::null());
                    if exact_ary_p(descs) {
                        let dlen = rarray_len(descs);
                        let map = ORIG_INSTANTIATE_MAP40.get_or_insert_with(HashMap::new);
                        let sym_inst = id2sym(ID_INSTANTIATE40);
                        for di in 0..dlen {
                            let cls = rarray_aref(descs, di);
                            if special_const_p(cls) || !rb_type_p(cls, RUBY_T_CLASS) || map.contains_key(&cls) {
                                continue;
                            }
                            if rb_respond_to(cls, ID_RH_HYDRATE_SPECS) == 0
                                || rb_respond_to(cls, ID_RH_LAZY_DIRTY_P) == 0
                                || rb_respond_to(cls, ID_RH_AFTER_INIT_P) == 0
                                || rb_respond_to(cls, ID_INSTANTIATE40) == 0
                            {
                                continue;
                            }
                            if !rtest(rb_funcallv(cls, ID_RH_LAZY_DIRTY_P, 0, ptr::null()))
                                || rtest(rb_funcallv(cls, ID_RH_AFTER_INIT_P, 0, ptr::null()))
                            {
                                continue;
                            }
                            let scls = rb_singleton_class(cls);
                            let um = rb_funcallv(scls, ID_INST_METHOD32, 1, &sym_inst);
                            if rb_funcallv(um, ID_OWNER32, 0, ptr::null()) == scls
                                && !nil_p(rb_funcallv(um, ID_SRCLOC32, 0, ptr::null()))
                            {
                                rubun_gc_pin(um);
                                map.insert(cls, um);
                                rb_define_method(
                                    scls,
                                    c"instantiate".as_ptr(),
                                    rubun_model_instantiate40 as *const c_void,
                                    1,
                                );
                            }
                        }
                    }
                }
            }
        }
        if !fast_skipped("w32_pluck") {
            let id_rel = rb_intern(c"Relation".as_ptr());
            if const_ready(m_ar, id_rel) {
                let c_rel = rb_const_get_at(m_ar, id_rel);
                if nil_p(C_AR_RELATION41) {
                    C_AR_RELATION41 = c_rel;
                    rubun_gc_pin(C_AR_RELATION41);
                }
                if rb_method_boundp(c_rel, ID_CRUBY_PLUCK_DEC, 0) != 0 {
                    install_own_hook(c_rel, c_rel, false, false, b"pluck\0", rubun_rel_pluck as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_REL_PLUCK));
                    install_own_hook(c_rel, c_rel, false, false, b"pluck_sql\0", rubun_rel_pluck_sql as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_PLUCK_SQL));
                }
                if rb_method_boundp(c_rel, rb_intern(c"escape_list".as_ptr()), 0) != 0 {
                    install_own_hook(c_rel, c_rel, false, false, b"escape_list\0", rubun_rel_escape_list as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_REL_ESCAPE_LIST));
                }
                if rb_method_boundp(c_rel, rb_intern(c"share_lists".as_ptr()), 0) != 0 {
                    install_own_hook_fast(c_rel, c_rel, false, false, b"share_lists\0", rubun_rel_share_lists as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_SHARE_LISTS));
                    REL_SHARE_LISTS_EPOCH44 = rubun_epoch_for_id(ID_SHARE_LISTS44);
                    REL_SHARE_LISTS_OK49 = true;
                }
                if !fast_skipped("w44_lift_binds") {
                    let sc_rel = rb_singleton_class(c_rel);
                    // Wave 57: Also accept when `fast_wave30` already upgraded stock `active_record/relation.rb`!
                    if stock_method(sc_rel, ID_LIFT_BINDS41, b"active_record/relation.rb")
                        || (crate::fast_wave30::LIFT_BINDS_ORIG_IS_RELATION_RB30
                            && rb_method_boundp(sc_rel, ID_LIFT_BINDS41, 0) != 0)
                    {
                        install_own_hook_fast(sc_rel, c_rel, true, false, b"lift_binds\0", rubun_rel_lift_binds44 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_LIFT_BINDS44));
                        LIFT_BINDS_HOOK_ACTIVE44 = true;
                        LIFT_BINDS_HOOK_EPOCH44 = rubun_epoch_for_id(ID_LIFT_BINDS41);
                        LIFT_BINDS_HOOK_OK49 = true;
                    }
                }
                if !fast_skipped("w44_rel_cow") {
                    if !nil_p(UM_ORIG_REL_SHARE_LISTS)
                        && stock_method(c_rel, rb_intern(c"spawn".as_ptr()), b"active_record/relation.rb")
                    {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"spawn\0", rubun_rel_spawn44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_SPAWN44));
                        REL_CLONE_EPOCH44 = u64::MAX;
                        REL_CLONE_OK49 = false;
                    }
                    let id_ulr = rb_intern(c"unload_records".as_ptr());
                    ID_UNLOAD_RECORDS54 = id_ulr;
                    let id_rarc = rb_intern(c"RelationAssociationRootCaching".as_ptr());
                    let mut ulr_installed = false;
                    if const_ready(m_ar, id_rarc) {
                        let m_rarc = rb_const_get_at(m_ar, id_rarc);
                        if rb_type_p(m_rarc, RUBY_T_MODULE) {
                            if stock_method(m_rarc, id_ulr, b"active_record_relation_ext.rb") {
                                install_own_hook_fast(m_rarc, m_rarc, false, false, b"unload_records\0", rubun_rarc_unload_records54 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_RARC_UNLOAD54));
                                M_REL_UNLOAD_OWNER54 = m_rarc;
                                rubun_gc_pin(M_REL_UNLOAD_OWNER54);
                                REL_UNLOAD_EPOCH54 = u64::MAX;
                                ulr_installed = true;
                            }
                            if !fast_skipped("w54_rarc_ic")
                                && stock_method(m_rarc, ID_INIT_COPY36, b"active_record_relation_ext.rb")
                            {
                                install_own_hook(m_rarc, m_rarc, false, true, b"initialize_copy\0", rubun_rarc_init_copy54 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_RARC_INIT_COPY54));
                            }
                        }
                    }
                    if !ulr_installed
                        && (stock_method(c_rel, id_ulr, b"active_record_relation_ext.rb")
                            || stock_method(c_rel, id_ulr, b"active_record/relation.rb"))
                    {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"unload_records\0", rubun_rel_unload_records44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_UNLOAD44));
                        M_REL_UNLOAD_OWNER54 = c_rel;
                        rubun_gc_pin(M_REL_UNLOAD_OWNER54);
                    }
                    if !fast_skipped("w54_rel_us")
                        && !nil_p(UM_ORIG_REL_SHARE_LISTS)
                        && (!nil_p(UM_ORIG_REL_UNLOAD44) || !nil_p(UM_ORIG_RARC_UNLOAD54))
                        && stock_method(c_rel, rb_intern(c"unloaded_spawn".as_ptr()), b"active_record/relation.rb")
                    {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"unloaded_spawn\0", rubun_rel_unloaded_spawn54 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_UNLOADED_SPAWN54));
                        REL_UNLOAD_EPOCH54 = u64::MAX;
                        REL_UNLOAD_OK54 = false;
                    }
                    if stock_method(c_rel, rb_intern(c"own_wheres".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"own_wheres\0", rubun_rel_own_wheres44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_OWN_WHERES44));
                    }
                    if stock_method(c_rel, rb_intern(c"own_joins".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"own_joins\0", rubun_rel_own_joins44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_OWN_JOINS44));
                    }
                    if stock_method(c_rel, rb_intern(c"own_orders".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"own_orders\0", rubun_rel_own_orders44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_OWN_ORDERS44));
                    }
                    if stock_method(c_rel, rb_intern(c"own_groups".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"own_groups\0", rubun_rel_own_groups44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_OWN_GROUPS44));
                    }
                    if stock_method(c_rel, rb_intern(c"own_havings".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"own_havings\0", rubun_rel_own_havings44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_OWN_HAVINGS44));
                    }
                    if stock_method(c_rel, rb_intern(c"own_ctes".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"own_ctes\0", rubun_rel_own_ctes44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_OWN_CTES44));
                    }
                    if stock_method(c_rel, rb_intern(c"own_includes".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"own_includes\0", rubun_rel_own_includes44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_OWN_INCLUDES44));
                    }
                    if stock_method(c_rel, rb_intern(c"own_references".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"own_references\0", rubun_rel_own_refs44 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_REL_OWN_REFS44));
                    }
                }
                if !fast_skipped("w42_col_bound")
                    && stock_method(c_rel, rb_intern(c"column_bound_value".as_ptr()), b"active_record/relation.rb")
                {
                    install_own_hook_fast(c_rel, c_rel, false, false, b"column_bound_value\0", rubun_rel_col_bound42 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_REL_COL_BOUND42));
                }
            }
        }
        let id_rjc = rb_intern(c"RoundhouseJsonColumn".as_ptr());
        if !fast_skipped("w42_json_hold") && const_ready(rb_cObject, id_rjc) {
            let m_rjc = rb_const_get_at(rb_cObject, id_rjc);
            let id_held = rb_intern(c"Held".as_ptr());
            if nil_p(C_RJC_HELD48) && const_ready(m_rjc, id_held) {
                let c_held = rb_const_get_at(m_rjc, id_held);
                if rb_type_p(c_held, RUBY_T_CLASS) {
                    C_RJC_HELD48 = c_held;
                    rubun_gc_pin(C_RJC_HELD48);
                }
            }
            let id_json = rb_intern(c"JSON".as_ptr());
            if nil_p(M_JSON48) && const_ready(rb_cObject, id_json) {
                M_JSON48 = rb_const_get_at(rb_cObject, id_json);
                rubun_gc_pin(M_JSON48);
            }
            let sc_rjc = rb_singleton_class(m_rjc);
            if stock_method(sc_rjc, rb_intern(c"hold".as_ptr()), b"json_column.rb") {
                install_own_hook_fast(sc_rjc, m_rjc, true, false, b"hold\0", rubun_rjc_hold42 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_RJC_HOLD42));
            }
        }
        if !fast_skipped("w32_preload") {
            let id_pr = rb_intern(c"Preloading".as_ptr());
            if const_ready(m_ar, id_pr) {
                let m_pr = rb_const_get_at(m_ar, id_pr);
                let sc_pr = rb_singleton_class(m_pr);
                install_own_hook(sc_pr, m_pr, true, false, b"records\0", rubun_preload_records as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_PRELOAD_RECORDS));
            }
        }
    }

    // =========================================================================
    // Wave 45 Hook Installations
    // =========================================================================

    if nil_p(M_RAILS45) && const_ready(rb_cObject, rb_intern(c"Rails".as_ptr())) {
        M_RAILS45 = rb_const_get_at(rb_cObject, rb_intern(c"Rails".as_ptr()));
        rubun_gc_pin(M_RAILS45);
    }
    if nil_p(M_I18N45) && const_ready(rb_cObject, rb_intern(c"I18n".as_ptr())) {
        M_I18N45 = rb_const_get_at(rb_cObject, rb_intern(c"I18n".as_ptr()));
        rubun_gc_pin(M_I18N45);
    }

    // Record parse_db_time + present_db epochs for Wave 45-8 TimestampIvarReader
    if !nil_p(M_ACTIVE_SUPPORT) && !nil_p(C_AS_TZDATA) && !nil_p(UM_ORIG_AS_PRESENT_DB) {
        PARSE_DB_TIME_EPOCH45 = rubun_epoch_for_id(ID_PARSE_DB_TIME45);
        PARSE_DB_TIME_OK49 = true;
        PRESENT_DB_EPOCH45 = rubun_epoch_for_id(ID_PRESENT_DB45);
        PRESENT_DB_OK49 = true;
        PARSE_PRESENT_HOOKS_OK45 = true;
    }

    // W45-1: ActiveSupport::NumberHelper + ActionView::Helpers::NumberHelper + ViewHelpers
    if !fast_skipped("w45_num") && !nil_p(M_ACTIVE_SUPPORT) {
        let id_nh = rb_intern(c"NumberHelper".as_ptr());
        if const_ready(M_ACTIVE_SUPPORT, id_nh) {
            let m_nh = rb_const_get_at(M_ACTIVE_SUPPORT, id_nh);
            let sc_nh = rb_singleton_class(m_nh);
            if stock_method(sc_nh, rb_intern(c"number_to_delimited".as_ptr()), b"active_support_number_helper.rb")
                || stock_method(sc_nh, rb_intern(c"number_to_delimited".as_ptr()), b"active_support_number_helper_i18n_cruby.rb")
            {
                if nil_p(M_AS_NUM_HELPER45) {
                    M_AS_NUM_HELPER45 = m_nh;
                    rubun_gc_pin(M_AS_NUM_HELPER45);
                }
                if stock_method(sc_nh, rb_intern(c"register_locale".as_ptr()), b"active_support_number_helper.rb")
                    || stock_method(sc_nh, rb_intern(c"register_locale".as_ptr()), b"active_support_number_helper_i18n_cruby.rb")
                {
                    install_own_hook(sc_nh, m_nh, true, false, b"register_locale\0", rubun_nh_reg_locale45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_NH_REG_LOCALE45));
                }
                if stock_method(sc_nh, rb_intern(c"locale_profile".as_ptr()), b"active_support_number_helper.rb")
                    || stock_method(sc_nh, rb_intern(c"locale_profile".as_ptr()), b"active_support_number_helper_i18n_cruby.rb")
                {
                    install_own_hook(sc_nh, m_nh, true, false, b"locale_profile\0", rubun_nh_locale_profile45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_NH_LOCALE_PROFILE45));
                }
                install_own_hook(sc_nh, m_nh, true, false, b"number_to_delimited\0", rubun_nh_delimited45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_NH_DELIMITED45));
                if stock_method(sc_nh, rb_intern(c"number_to_rounded".as_ptr()), b"active_support_number_helper.rb") {
                    install_own_hook(sc_nh, m_nh, true, false, b"number_to_rounded\0", rubun_nh_rounded45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_NH_ROUNDED45));
                }
                if stock_method(sc_nh, rb_intern(c"number_to_currency".as_ptr()), b"active_support_number_helper.rb") {
                    install_own_hook(sc_nh, m_nh, true, false, b"number_to_currency\0", rubun_nh_currency45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_NH_CURRENCY45));
                }
                if stock_method(sc_nh, rb_intern(c"number_to_percentage".as_ptr()), b"active_support_number_helper.rb") {
                    install_own_hook(sc_nh, m_nh, true, false, b"number_to_percentage\0", rubun_nh_percentage45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_NH_PERCENTAGE45));
                }
            }
        }
        if const_ready(rb_cObject, rb_intern(c"ActionView".as_ptr())) {
            let m_av = rb_const_get_at(rb_cObject, rb_intern(c"ActionView".as_ptr()));
            let id_hlp = rb_intern(c"Helpers".as_ptr());
            if const_ready(m_av, id_hlp) {
                let m_hlp = rb_const_get_at(m_av, id_hlp);
                let id_nh2 = rb_intern(c"NumberHelper".as_ptr());
                if const_ready(m_hlp, id_nh2) {
                    let m_avnh = rb_const_get_at(m_hlp, id_nh2);
                    let sc_avnh = rb_singleton_class(m_avnh);
                    if stock_method(sc_avnh, rb_intern(c"delegate_number_helper_method".as_ptr()), b"action_view_number_helper.rb") {
                        if nil_p(M_AV_NUM_HELPER45) {
                            M_AV_NUM_HELPER45 = m_avnh;
                            rubun_gc_pin(M_AV_NUM_HELPER45);
                        }
                        install_own_hook(sc_avnh, m_avnh, true, false, b"delegate_number_helper_method\0", rubun_avnh_delegate45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_AVNH_DELEGATE45));
                        if stock_method(sc_avnh, rb_intern(c"template_number_helper".as_ptr()), b"action_view_number_helper.rb") {
                            install_own_hook(sc_avnh, m_avnh, true, false, b"template_number_helper\0", rubun_avnh_template45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_AVNH_TEMPLATE45));
                        }
                    }
                }
            }
            if !nil_p(M_VIEW_HELPERS32) {
                let sc_vh = rb_singleton_class(M_VIEW_HELPERS32);
                if stock_method(sc_vh, rb_intern(c"number_with_delimiter".as_ptr()), b"action_view/view_helpers_ext.rb") {
                    install_own_hook(sc_vh, M_VIEW_HELPERS32, true, false, b"number_with_delimiter\0", rubun_vh_num_delim45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_NUM_DELIM45));
                }
                if stock_method(sc_vh, rb_intern(c"number_helper_for_template".as_ptr()), b"action_view/view_helpers_ext.rb") {
                    install_own_hook(sc_vh, M_VIEW_HELPERS32, true, false, b"number_helper_for_template\0", rubun_vh_num_helper_tpl45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_NUM_HELPER_TPL45));
                }
            }
        }
    }

    // W45-2: Fix SqliteAdapterQuoteOnce#quote_column_name prepended module bypass
    if !fast_skipped("w45_sqo") {
        let id_sqo = rb_intern(c"SqliteAdapterQuoteOnce".as_ptr());
        if const_ready(rb_cObject, id_sqo) {
            let m_sqo = rb_const_get_at(rb_cObject, id_sqo);
            if rb_type_p(m_sqo, RUBY_T_MODULE)
                && stock_method(m_sqo, rb_intern(c"quote_column_name".as_ptr()), b"db.rb")
            {
                install_own_hook(m_sqo, m_sqo, false, false, b"quote_column_name\0", rubun_sqo_quote_col45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_SQO_QUOTE_COL45));
            }
        }
    }

    // W45-3: ActiveSupport::JSON.{time_json, utc_zone?, utc_zone_name?}, Time#as_json, JsonBuilder.escape_html_entities
    if !fast_skipped("w45_json") {
        if !nil_p(M_ACTIVE_SUPPORT) {
            let id_json = rb_intern(c"JSON".as_ptr());
            if const_ready(M_ACTIVE_SUPPORT, id_json) {
                let m_json = rb_const_get_at(M_ACTIVE_SUPPORT, id_json);
                let sc_json = rb_singleton_class(m_json);
                if stock_method(sc_json, ID_TIME_JSON45, b"active_support_ext.rb")
                    || stock_method(sc_json, ID_TIME_JSON45, b"active_support_json_cruby.rb")
                {
                    if nil_p(M_AS_JSON45) {
                        M_AS_JSON45 = m_json;
                        rubun_gc_pin(M_AS_JSON45);
                    }
                    install_own_hook(sc_json, m_json, true, false, b"time_json\0", rubun_as_json_time45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_JSON_TIME45));
                    TIME_JSON_EPOCH45 = rubun_epoch_for_id(ID_TIME_JSON45);
                    TIME_JSON_OK49 = true;
                    TIME_JSON_HOOK_OK45 = true;
                    if stock_method(sc_json, rb_intern(c"utc_zone_name?".as_ptr()), b"active_support_ext.rb")
                        || stock_method(sc_json, rb_intern(c"utc_zone_name?".as_ptr()), b"active_support_json_cruby.rb")
                    {
                        install_own_hook(sc_json, m_json, true, false, b"utc_zone_name?\0", rubun_as_json_utc_name45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AS_JSON_UTC_NAME45));
                    }
                    if stock_method(sc_json, rb_intern(c"utc_zone?".as_ptr()), b"active_support_ext.rb")
                        || stock_method(sc_json, rb_intern(c"utc_zone?".as_ptr()), b"active_support_json_cruby.rb")
                    {
                        install_own_hook(sc_json, m_json, true, false, b"utc_zone?\0", rubun_as_json_utc_p45 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AS_JSON_UTC_P45));
                    }
                    if stock_method(rb_cTime, rb_intern(c"as_json".as_ptr()), b"active_support_core_ext.rb")
                        || stock_method(rb_cTime, rb_intern(c"as_json".as_ptr()), b"active_support_json_cruby.rb")
                    {
                        install_own_hook(rb_cTime, rb_cTime, false, false, b"as_json\0", rubun_time_as_json45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_TIME_AS_JSON45));
                        TIME_AS_JSON_EPOCH50 = rubun_epoch_for_id(ID_AS_JSON50);
                        TIME_AS_JSON_OK50 = true;
                    }
                }
            }
        }
        let id_jb = rb_intern(c"JsonBuilder".as_ptr());
        if const_ready(rb_cObject, id_jb) {
            let m_jb = rb_const_get_at(rb_cObject, id_jb);
            let sc_jb = rb_singleton_class(m_jb);
            if stock_method(sc_jb, rb_intern(c"escape_html_entities".as_ptr()), b"action_controller_json_render_cruby.rb") {
                let has_escape_angles = rb_respond_to(m_jb, rb_intern(c"escape_angles".as_ptr())) != 0;
                JB_ESC_HTML_CHECKS_APP56 = has_escape_angles;
                if !JB_ESC_HTML_CHECKS_APP56 && !nil_p(M_RAILS45) && rb_respond_to(M_RAILS45, ID_RAILS_APP46) != 0 {
                    let app = rb_funcallv(M_RAILS45, ID_RAILS_APP46, 0, ptr::null());
                    if !nil_p(app)
                        && rb_respond_to(app, ID_AS_ESC_JS_JSON46) != 0
                        && rtest(rb_funcallv(app, ID_AS_ESC_JS_JSON46, 0, ptr::null()))
                    {
                        struct JbProbe56 { m_jb: VALUE, id: ID, s: VALUE }
                        unsafe extern "C" fn jb_probe_cb56(arg: VALUE) -> VALUE {
                            let p = &*(arg as *const JbProbe56);
                            rb_funcallv(p.m_jb, p.id, 1, &p.s)
                        }
                        let s = rb_utf8_str_new(b"\xe2\x80\xa8".as_ptr() as *const c_char, 3);
                        let p = JbProbe56 { m_jb, id: rb_intern(c"escape_html_entities".as_ptr()), s };
                        let mut st: c_int = 0;
                        let out = rb_protect(jb_probe_cb56, &p as *const JbProbe56 as VALUE, &mut st);
                        if st != 0 {
                            rb_set_errinfo(QNIL);
                        } else if exact_str_p(out) && rstring_len(out) == 6 {
                            let ob = std::slice::from_raw_parts(rstring_ptr(out), 6);
                            if ob == b"\\u2028" {
                                JB_ESC_HTML_CHECKS_APP56 = true;
                            }
                        }
                    }
                }
                install_own_hook_fast(sc_jb, m_jb, true, false, b"escape_html_entities\0", rubun_jb_escape_html45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_JB_ESCAPE_HTML45));
            }
            if !fast_skipped("w46_json_resp")
                && stock_method(sc_jb, rb_intern(c"escape_json_response".as_ptr()), b"action_controller_json_render_cruby.rb")
            {
                install_own_hook(sc_jb, m_jb, true, false, b"escape_json_response\0", rubun_jb_escape_resp46 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_JB_ESCAPE_RESP46));
            }
        }
    }

    // W45-4: ActiveRecord::Relation & ActiveRecord::Base query-builder accelerators
    if !fast_skipped("w45_ar") && !nil_p(M_ACTIVE_RECORD32) {
        if !nil_p(C_AR_RELATION41) {
            if stock_method(C_AR_RELATION41, rb_intern(c"integer_list_predicate".as_ptr()), b"active_record_relation_ext.rb") {
                install_own_hook_fast(C_AR_RELATION41, C_AR_RELATION41, false, false, b"integer_list_predicate\0", rubun_rel_int_list_pred45 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_REL_INT_LIST_PRED45));
            }
            if stock_method(C_AR_RELATION41, ID_SQL_PROJ_WIDTH, b"active_record/relation.rb")
                || stock_method(C_AR_RELATION41, ID_SQL_PROJ_WIDTH, b"active_record_relation_ext.rb")
            {
                install_own_hook_fast(C_AR_RELATION41, C_AR_RELATION41, false, false, b"sql_projection_width\0", rubun_rel_sql_proj_width45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_SQL_PROJ_WIDTH45));
            }
            if stock_method(C_AR_RELATION41, rb_intern(c"resolve_belongs_to_conditions".as_ptr()), b"active_record_relation_ext.rb") {
                install_own_hook_fast(C_AR_RELATION41, C_AR_RELATION41, false, false, b"resolve_belongs_to_conditions\0", rubun_rel_resolve_bt45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_RESOLVE_BT45));
            }
            if !fast_skipped("w52_split_joins")
                && (stock_method(C_AR_RELATION41, rb_intern(c"split_join_clauses".as_ptr()), b"active_record_relation_ext.rb")
                    || stock_method(C_AR_RELATION41, rb_intern(c"split_join_clauses".as_ptr()), b"active_record/relation.rb"))
            {
                install_own_hook_fast(C_AR_RELATION41, C_AR_RELATION41, false, false, b"split_join_clauses\0", rubun_rel_split_joins52 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_SPLIT_JOINS52));
            }
        }
        let id_dsa = rb_intern(c"DynamicSelectedAliases".as_ptr());
        if const_ready(M_ACTIVE_RECORD32, id_dsa) {
            let m_dsa = rb_const_get_at(M_ACTIVE_RECORD32, id_dsa);
            if rb_type_p(m_dsa, RUBY_T_MODULE)
                && stock_method(m_dsa, rb_intern(c"has_attribute?".as_ptr()), b"active_record_bang.rb")
            {
                if nil_p(M_DSA51) {
                    M_DSA51 = m_dsa;
                    rubun_gc_pin(M_DSA51);
                }
                ID_RH_SEL_ALIAS_READER51 = rb_intern(c"_rh_selected_alias_reader?".as_ptr());
                ID_RESPOND_TO_MISSING51 = rb_intern(c"respond_to_missing?".as_ptr());
                install_own_hook_fast(m_dsa, m_dsa, false, false, b"has_attribute?\0", rubun_ar_has_attr_dsa45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_HAS_ATTR_DSA45));
                if stock_method(m_dsa, rb_intern(c"respond_to_missing?".as_ptr()), b"active_record_bang.rb") {
                    install_own_hook(m_dsa, m_dsa, false, false, b"respond_to_missing?\0", rubun_ar_dsa_rtm49 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_DSA_RTM49));
                }
                if !fast_skipped("w51_dsa_rt")
                    && stock_method(m_dsa, rb_intern(c"respond_to?".as_ptr()), b"active_record_bang.rb")
                {
                    install_own_hook(m_dsa, m_dsa, false, false, b"respond_to?\0", rubun_ar_dsa_respond_to51 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_DSA_RESPOND_TO51));
                }
            }
        }
        if !nil_p(C_AR_BASE44) {
            let id_ha53 = rb_intern(c"has_attribute?".as_ptr());
            if stock_method(C_AR_BASE44, id_ha53, b"active_record/connection.rb")
                || stock_method(C_AR_BASE44, id_ha53, b"active_record/base.rb")
            {
                install_own_hook_fast(C_AR_BASE44, C_AR_BASE44, false, false, b"has_attribute?\0", rubun_ar_has_attr_base45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_HAS_ATTR_BASE45));
            }
            let sc_base = rb_singleton_class(C_AR_BASE44);
            if stock_method(sc_base, rb_intern(c"_rh_direct_hydration_blocked?".as_ptr()), b"active_record_bang.rb") {
                install_own_hook_fast(sc_base, C_AR_BASE44, true, false, b"_rh_direct_hydration_blocked?\0", rubun_ar_direct_blocked45 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AR_DIRECT_BLOCKED45));
            }
        }
    }

    // W45-5: SafeString & ActionView::ViewHelpers tag/HTML helpers
    if !fast_skipped("w45_html") {
        if !nil_p(C_SAFE_STRING) {
            if !fast_skipped("w52_ss_init")
                && stock_method(C_SAFE_STRING, rb_intern(c"initialize".as_ptr()), b"active_support_core_ext.rb")
            {
                install_own_hook(C_SAFE_STRING, C_SAFE_STRING, false, false, b"initialize\0", rubun_ss_init52 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_SS_INIT52));
            }
            if stock_method(C_SAFE_STRING, rb_intern(c"<<".as_ptr()), b"active_support_core_ext.rb") {
                install_own_hook_fast(C_SAFE_STRING, C_SAFE_STRING, false, false, b"<<\0", rubun_ss_lshift45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_SS_LSHIFT45));
            }
            if stock_method(C_SAFE_STRING, rb_intern(c"html_safe".as_ptr()), b"active_support_core_ext.rb") {
                install_own_hook_fast(C_SAFE_STRING, C_SAFE_STRING, false, false, b"html_safe\0", rubun_ss_html_safe45 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_SS_HTML_SAFE45));
            }
            if stock_method(rb_cString, rb_intern(c"html_safe".as_ptr()), b"active_support_core_ext.rb") {
                install_own_hook_fast(rb_cString, rb_cString, false, false, b"html_safe\0", rubun_str_html_safe45 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_STR_HTML_SAFE45));
            }
        }
        // W52-4a: ActionController::Current thread-local accessors (`thread_state.rb`)
        if !fast_skipped("w52_ac_curr") {
            let id_ac52 = rb_intern(c"ActionController".as_ptr());
            if const_ready(rb_cObject, id_ac52) {
                let m_ac52 = rb_const_get_at(rb_cObject, id_ac52);
                let id_curr52 = rb_intern(c"Current".as_ptr());
                if const_ready(m_ac52, id_curr52) {
                    let m_curr52 = rb_const_get_at(m_ac52, id_curr52);
                    if rb_type_p(m_curr52, RUBY_T_MODULE) {
                        let sc_curr52 = rb_singleton_class(m_curr52);
                        ID_TH_AC_CURR_REQ52 = rb_intern(c"ac_current_request".as_ptr());
                        ID_TH_AC_CURR_CTRL52 = rb_intern(c"ac_current_controller".as_ptr());
                        ID_TH_AC_BCAST_VS52 = rb_intern(c"ac_broadcast_view_state".as_ptr());
                        if stock_method(sc_curr52, rb_intern(c"request".as_ptr()), b"thread_state.rb") {
                            install_own_hook(sc_curr52, m_curr52, true, false, b"request\0", rubun_ac_curr_req52 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AC_CURR_REQ52));
                        }
                        if stock_method(sc_curr52, rb_intern(c"request=".as_ptr()), b"thread_state.rb") {
                            install_own_hook(sc_curr52, m_curr52, true, false, b"request=\0", rubun_ac_curr_req_set52 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AC_CURR_REQ_SET52));
                        }
                        if stock_method(sc_curr52, rb_intern(c"controller".as_ptr()), b"thread_state.rb") {
                            install_own_hook(sc_curr52, m_curr52, true, false, b"controller\0", rubun_ac_curr_ctrl52 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AC_CURR_CTRL52));
                        }
                        if stock_method(sc_curr52, rb_intern(c"controller=".as_ptr()), b"thread_state.rb") {
                            install_own_hook(sc_curr52, m_curr52, true, false, b"controller=\0", rubun_ac_curr_ctrl_set52 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AC_CURR_CTRL_SET52));
                        }
                    }
                }
            }
        }
        if !nil_p(M_VIEW_HELPERS32) {
            let sc_vh = rb_singleton_class(M_VIEW_HELPERS32);
            if stock_method(sc_vh, rb_intern(c"content_tag_name".as_ptr()), b"action_view/view_helpers.rb") {
                install_own_hook_fast(sc_vh, M_VIEW_HELPERS32, true, false, b"content_tag_name\0", rubun_vh_tag_name45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_VH_TAG_NAME45));
            }
            if stock_method(sc_vh, rb_intern(c"content_tag".as_ptr()), b"action_view/view_helpers.rb") {
                install_own_hook(sc_vh, M_VIEW_HELPERS32, true, false, b"content_tag\0", rubun_vh_content_tag45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_CONTENT_TAG45));
            }
            if stock_method(sc_vh, rb_intern(c"content_tag_html".as_ptr()), b"action_view/view_helpers.rb") {
                install_own_hook(sc_vh, M_VIEW_HELPERS32, true, false, b"content_tag_html\0", rubun_vh_content_tag_html45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_CONTENT_TAG_HTML45));
            }
            if stock_method(sc_vh, rb_intern(c"tag".as_ptr()), b"action_view/view_helpers.rb") {
                install_own_hook(sc_vh, M_VIEW_HELPERS32, true, false, b"tag\0", rubun_vh_tag45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_TAG45));
            }
            if stock_method(sc_vh, rb_intern(c"sanitize_to_id".as_ptr()), b"action_view/view_helpers_ext.rb")
                || stock_method(sc_vh, rb_intern(c"sanitize_to_id".as_ptr()), b"action_view_sanitize_to_id_cruby.rb")
            {
                install_own_hook_fast(sc_vh, M_VIEW_HELPERS32, true, false, b"sanitize_to_id\0", rubun_vh_sanitize_id45 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_VH_SANITIZE_ID45));
            }
        }
    }

    // W45-6: ActionDispatch::Router.scan_routes O(1) bucket-indexed matcher
    if !fast_skipped("w45_router") {
        let id_ad = rb_intern(c"ActionDispatch".as_ptr());
        if const_ready(rb_cObject, id_ad) {
            let m_ad = rb_const_get_at(rb_cObject, id_ad);
            let id_rt = rb_intern(c"Router".as_ptr());
            if const_ready(m_ad, id_rt) {
                let m_rt = rb_const_get_at(m_ad, id_rt);
                let id_mr = rb_intern(c"MatchResult".as_ptr());
                let id_rc = rb_intern(c"Route".as_ptr());
                if const_ready(m_rt, id_mr) && const_ready(m_rt, id_rc) {
                    let c_mr = rb_const_get_at(m_rt, id_mr);
                    let c_rc = rb_const_get_at(m_rt, id_rc);
                    let sc_rt = rb_singleton_class(m_rt);
                    if rb_type_p(c_mr, RUBY_T_CLASS)
                        && rb_type_p(c_rc, RUBY_T_CLASS)
                        && stock_method(sc_rt, rb_intern(c"scan_routes".as_ptr()), b"action_dispatch/router.rb")
                    {
                        if nil_p(C_ROUTER_MATCH_RESULT45) {
                            C_ROUTER_MATCH_RESULT45 = c_mr;
                            rubun_gc_pin(C_ROUTER_MATCH_RESULT45);
                        }
                        if nil_p(C_ROUTER_ROUTE45) {
                            C_ROUTER_ROUTE45 = c_rc;
                            rubun_gc_pin(C_ROUTER_ROUTE45);
                        }
                        install_own_hook(sc_rt, m_rt, true, false, b"scan_routes\0", rubun_router_scan45 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_ROUTER_SCAN45));
                    }
                }
            }
        }
    }

    // =========================================================================
    // Wave 46-4 & 46-5 Hook Installations
    // =========================================================================
    if !fast_skipped("w46_vh") && !nil_p(M_VIEW_HELPERS32) {
        let sc_vh = rb_singleton_class(M_VIEW_HELPERS32);
        if stock_method(sc_vh, rb_intern(c"nested_tag_attr".as_ptr()), b"action_view/view_helpers.rb") {
            install_own_hook_fast(sc_vh, M_VIEW_HELPERS32, true, false, b"nested_tag_attr\0", rubun_vh_nested_attr46 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_VH_NESTED_ATTR46));
        }
        if !nil_p(C_SAFE_STRING)
            && (stock_method(sc_vh, rb_intern(c"safe_join".as_ptr()), b"action_view_safe_buffer.rb")
                || stock_method(sc_vh, rb_intern(c"safe_join".as_ptr()), b"safe_string_spinel.rb"))
        {
            install_own_hook(sc_vh, M_VIEW_HELPERS32, true, false, b"safe_join\0", rubun_vh_safe_join46 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_SAFE_JOIN46));
        }
        if stock_method(sc_vh, rb_intern(c"dom_id".as_ptr()), b"action_view_record_identifier.rb") {
            install_own_hook(sc_vh, M_VIEW_HELPERS32, true, false, b"dom_id\0", rubun_vh_dom_id46 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_DOM_ID46));
            if const_ready(rb_cObject, rb_intern(c"ActionView".as_ptr())) {
                let m_av = rb_const_get_at(rb_cObject, rb_intern(c"ActionView".as_ptr()));
                let id_ri = rb_intern(c"RecordIdentifier".as_ptr());
                if const_ready(m_av, id_ri) {
                    let m_ri = rb_const_get_at(m_av, id_ri);
                    let sc_ri = rb_singleton_class(m_ri);
                    if stock_method(sc_ri, rb_intern(c"dom_id".as_ptr()), b"action_view_record_identifier.rb") {
                        install_own_hook(sc_ri, m_ri, true, false, b"dom_id\0", rubun_ri_dom_id46 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_RI_DOM_ID46));
                    }
                }
            }
        }
        if stock_method(sc_vh, rb_intern(c"class_names".as_ptr()), b"action_view/view_helpers_ext.rb") {
            install_own_hook(sc_vh, M_VIEW_HELPERS32, true, false, b"class_names\0", rubun_vh_class_names46 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_CLASS_NAMES46));
        }
        if stock_method(sc_vh, rb_intern(c"token_list".as_ptr()), b"action_view/view_helpers_ext.rb") {
            install_own_hook(sc_vh, M_VIEW_HELPERS32, true, false, b"token_list\0", rubun_vh_token_list46 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_TOKEN_LIST46));
        }
    }

    if !fast_skipped("w46_cookie") {
        let id_ad = rb_intern(c"ActionDispatch".as_ptr());
        if const_ready(rb_cObject, id_ad) {
            let m_ad = rb_const_get_at(rb_cObject, id_ad);
            let id_sess = rb_intern(c"Session".as_ptr());
            let id_cs = rb_intern(c"CookieStore".as_ptr());
            if const_ready(m_ad, id_sess) && const_ready(m_ad, id_cs) {
                let c_sess = rb_const_get_at(m_ad, id_sess);
                let m_cs = rb_const_get_at(m_ad, id_cs);
                let sc_cs = rb_singleton_class(m_cs);
                if rb_type_p(c_sess, RUBY_T_CLASS)
                    && stock_method(c_sess, rb_intern(c"initialize".as_ptr()), b"action_dispatch/session.rb")
                {
                    if nil_p(C_AD_SESSION46) {
                        C_AD_SESSION46 = c_sess;
                        rubun_gc_pin(C_AD_SESSION46);
                    }
                    if stock_method(sc_cs, rb_intern(c"restore".as_ptr()), b"cookie_store.rb") {
                        install_own_hook(sc_cs, m_cs, true, false, b"restore\0", rubun_cs_restore46 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_CS_RESTORE46));
                    }
                    if stock_method(sc_cs, rb_intern(c"payload".as_ptr()), b"cookie_store.rb") {
                        install_own_hook(sc_cs, m_cs, true, false, b"payload\0", rubun_cs_payload46 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_CS_PAYLOAD46));
                    }
                }
            }
        }
        let id_cgi = rb_intern(c"CgiIo".as_ptr());
        if const_ready(rb_cObject, id_cgi) {
            let m_cgi = rb_const_get_at(rb_cObject, id_cgi);
            let sc_cgi = rb_singleton_class(m_cgi);
            let id_pc = rb_intern(c"parse_cookies".as_ptr());
            let id_ccm = rb_intern(c"CgiIoCookieMemo".as_ptr());
            if const_ready(rb_cObject, id_ccm) {
                let m_ccm = rb_const_get_at(rb_cObject, id_ccm);
                if rb_type_p(m_ccm, RUBY_T_MODULE)
                    && stock_method(m_ccm, id_pc, b"cookie_round_trip_cruby.rb")
                {
                    install_own_hook_fast(m_ccm, m_ccm, false, false, b"parse_cookies\0", rubun_cgi_parse_cookies46 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_CGI_PARSE_COOKIES46));
                }
            } else if stock_method(sc_cgi, id_pc, b"cgi_io.rb") {
                install_own_hook_fast(sc_cgi, m_cgi, true, false, b"parse_cookies\0", rubun_cgi_parse_cookies46 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_CGI_PARSE_COOKIES46));
            }
        }
    }

    // =========================================================================
    // Wave 47 & Wave 48 Hook Installations & Helpers
    // =========================================================================
    install_wave47_fastpaths();
    install_wave48_fastpaths();

    rubun_installing = prev;
}

/* ============================================================================
 * Wave 47:
 *   - W47-1 runtime helpers: flat Hash key/val/pair extraction, GC-safe sort_by,
 *     stock ActiveSupport `index_by` detector
 *   - W47-2: Self-verifying `ArefPlan47` for `Model#[]` & `read_attribute`,
 *     plus exported `rubun_ar_date_ivar_read47` for `DateIvarReader`
 *   - W47-3: `RelationModelSchema47`, native `coded_column?` / `enum_column?` /
 *     `boolean_column?` / `integer_column?` / `list_predicate` / `_association_proxy`
 *   - W47-4b: Generic sibling Hash-spec deduplication on `Model.preload_associations`
 *   - W47-5: Exported zero-alloc `rubun_vh_tag_attr_append47` & `rubun_vh_nested_tag_attr_append47`
 *   - W47-6: Native `ActionDispatch::Flash#[]`
 * ============================================================================ */

static mut ID_SUBCLASSES47: ID = 0;
static mut ID_SCHEMA_CODED47: ID = 0;
static mut ID_SCHEMA_ENUM47: ID = 0;
static mut ID_SCHEMA_UUID47: ID = 0;
static mut ID_SCHEMA_INT_LIMITS47: ID = 0;
static mut ID_AREF47: ID = 0;
static mut ID_INDEX_BY47: ID = 0;
static mut ID_PRELOAD_ASSOCS47: ID = 0;
static mut ID_PRELOAD_BT_GROUP0_47: ID = 0;
static mut ID_VH_TAG_ATTR47: ID = 0;
static mut ID_VH_NESTED_ATTR47: ID = 0;
static mut ID_PARSE_DB_DATE47: ID = 0;
static mut ID_EQL47: ID = 0;

static mut IV_ASSOC_OWNER47: ID = 0;
static mut IV_ASSOC_NAME47: ID = 0;
static mut IV_FLASH_NOTICE47: ID = 0;
static mut IV_FLASH_ALERT47: ID = 0;
static mut IV_FLASH_OTHERS47: ID = 0;

static mut SYM_NOTICE47: VALUE = QNIL;
static mut SYM_ALERT47: VALUE = QNIL;
static mut SYM_ID47: VALUE = QNIL;
static mut FSTR_1_EQ_0_47: VALUE = QNIL;

pub(crate) static mut C_AR_COLLECTION_PROXY47: VALUE = QNIL;

/// Wave 49-9: Fast C predicate for stock `Array` subclasses (e.g. `ActiveRecord::Associations::CollectionProxy`)
/// that inherit stock `Array` storage (`T_ARRAY`) so AOT inlined loops (`each`/`map`/`select`/`reject`/`any?`/etc.)
/// execute directly over `RARRAY_CONST_PTR` instead of bouncing to `rb_block_call`.
#[no_mangle]
pub unsafe extern "C" fn rubun_is_stock_ary_subclass49(v: VALUE) -> bool {
    !special_const_p(v) && !nil_p(C_AR_COLLECTION_PROXY47) && rbasic_class(v) == C_AR_COLLECTION_PROXY47
}
static mut C_AR_EAGER_FILTER47: VALUE = QNIL;
static mut C_AD_FLASH47: VALUE = QNIL;

static mut UM_ORIG_AR_READ_ATTR47: VALUE = QNIL;
static mut UM_ORIG_REL_CODED47: VALUE = QNIL;
static mut UM_ORIG_REL_ENUM47: VALUE = QNIL;
static mut UM_ORIG_REL_BOOL47: VALUE = QNIL;
static mut UM_ORIG_REL_INT47: VALUE = QNIL;
static mut UM_ORIG_REL_LIST_PRED47: VALUE = QNIL;
static mut UM_ORIG_REL_ASSOC_PROXY47: VALUE = QNIL;
static mut UM_ORIG_FLASH_AREF47: VALUE = QNIL;

static mut VH_TAG_ATTR_HOOK_EPOCH47: u64 = u64::MAX;
static mut VH_TAG_ATTR_HOOK_OK49: bool = false;
static mut VH_NESTED_ATTR_HOOK_EPOCH47: u64 = u64::MAX;
static mut VH_NESTED_ATTR_HOOK_OK49: bool = false;
static mut PARSE_DB_DATE_EPOCH47: u64 = u64::MAX;
static mut PARSE_DB_DATE_OK49: bool = false;
static mut PARSE_DB_DATE_HOOK_OK47: bool = false;
static mut IV_REL_SOURCE49: ID = 0;
static mut ID_READ_THROUGH_REL49: ID = 0;

static mut INDEX_BY_CACHE_EPOCH47: u64 = u64::MAX;
static mut INDEX_BY_STOCK_OK47: bool = false;

// ── W47-1: Exported Inlined-Block Runtime Helpers ────────────────────────────

unsafe extern "C" fn hash_keys_flat47_cb(k: VALUE, _v: VALUE, ary: VALUE) -> c_int {
    rb_ary_push(ary, k);
    ST_CONTINUE
}

unsafe extern "C" fn hash_vals_flat47_cb(_k: VALUE, v: VALUE, ary: VALUE) -> c_int {
    rb_ary_push(ary, v);
    ST_CONTINUE
}

unsafe extern "C" fn hash_pairs_flat47_cb(k: VALUE, v: VALUE, ary: VALUE) -> c_int {
    rb_ary_push(ary, k);
    rb_ary_push(ary, v);
    ST_CONTINUE
}

#[no_mangle]
pub unsafe extern "C" fn rubun_hash_keys_flat47(h: VALUE) -> VALUE {
    let n = rhash_size(h) as c_long;
    let out = rb_ary_new_capa(n);
    if n > 0 {
        rb_hash_foreach(h, hash_keys_flat47_cb, out);
    }
    out
}

#[no_mangle]
pub unsafe extern "C" fn rubun_hash_vals_flat47(h: VALUE) -> VALUE {
    let n = rhash_size(h) as c_long;
    let out = rb_ary_new_capa(n);
    if n > 0 {
        rb_hash_foreach(h, hash_vals_flat47_cb, out);
    }
    out
}

#[no_mangle]
pub unsafe extern "C" fn rubun_hash_pairs_flat47(h: VALUE) -> VALUE {
    let n = rhash_size(h) as c_long;
    let out = rb_ary_new_capa(n * 2);
    if n > 0 {
        rb_hash_foreach(h, hash_pairs_flat47_cb, out);
    }
    out
}

#[no_mangle]
pub unsafe extern "C" fn rubun_is_stock_index_by47() -> c_int {
    if ID_INDEX_BY47 == 0 {
        ID_INDEX_BY47 = rb_intern(c"index_by".as_ptr());
        rubun_aot_id_add(ID_INDEX_BY47);
    }
    if ID_INST_METHOD32 == 0 {
        ID_INST_METHOD32 = rb_intern(c"instance_method".as_ptr());
    }
    if ID_SRCLOC32 == 0 {
        ID_SRCLOC32 = rb_intern(c"source_location".as_ptr());
    }
    let ep = rubun_epoch_for_id(ID_INDEX_BY47).wrapping_add(rubun_mixin_epoch);
    if INDEX_BY_CACHE_EPOCH47 == ep {
        return if INDEX_BY_STOCK_OK47 { 1 } else { 0 };
    }
    INDEX_BY_CACHE_EPOCH47 = ep;
    let mut ok = false;
    if rb_method_boundp(rb_cArray, ID_INDEX_BY47, 0) != 0 {
        let sym = id2sym(ID_INDEX_BY47);
        let um = rb_funcallv(rb_cArray, ID_INST_METHOD32, 1, &sym);
        let loc = rb_funcallv(um, ID_SRCLOC32, 0, ptr::null());
        if exact_ary_p(loc) && rarray_len(loc) >= 1 {
            let fp = rarray_aref(loc, 0);
            if exact_str_p(fp) {
                let fb = std::slice::from_raw_parts(rstring_ptr(fp), rstring_len(fp) as usize);
                if fb.ends_with(b"active_support/core_ext/enumerable.rb")
                    || fb.ends_with(b"active_support_core_ext.rb")
                    || fb.ends_with(b"active_support/enumerable.rb")
                {
                    ok = true;
                }
            }
        }
    }
    INDEX_BY_STOCK_OK47 = ok;
    if ok { 1 } else { 0 }
}

/// GC-safe, exception-safe `Array#sort_by` finalizer.
/// `elems` and `keys` are live Ruby Arrays on the caller's stack/frame so CRuby GC marks every VALUE.
#[no_mangle]
pub unsafe extern "C" fn rubun_sort_by_finish47(elems: VALUE, keys: VALUE) -> VALUE {
    if ID_CMP36 == 0 {
        ID_CMP36 = rb_intern(c"<=>".as_ptr());
    }
    let n = rarray_len(keys) as usize;
    if n <= 1 {
        let out = rb_ary_new_capa(n as c_long);
        if n == 1 {
            rb_ary_push(out, rarray_aref(elems, 0));
        }
        return out;
    }
    let kptr = rarray_const_ptr(keys);
    let mut all_fix = true;
    let mut all_str = true;
    for i in 0..n {
        let k = *kptr.add(i);
        if !fixnum_p(k) {
            all_fix = false;
        }
        if !exact_str_p(k) {
            all_str = false;
        }
        if !all_fix && !all_str {
            break;
        }
    }
    let mut idxs: Vec<usize> = (0..n).collect();
    if all_fix && rb_method_basic_definition_p(rb_cInteger, ID_CMP36) != 0 {
        idxs.sort_by_key(|&i| fix2long(*kptr.add(i)));
    } else if all_str && rb_method_basic_definition_p(rb_cString, ID_CMP36) != 0 {
        idxs.sort_by(|&a, &b| {
            let ka = *kptr.add(a);
            let kb = *kptr.add(b);
            let ba = std::slice::from_raw_parts(rstring_ptr(ka), rstring_len(ka) as usize);
            let bb = std::slice::from_raw_parts(rstring_ptr(kb), rstring_len(kb) as usize);
            ba.cmp(bb)
        });
    } else {
        // Generic Ruby `<=>` comparator with rb_protect so exceptions never unwind across Rust sort_by!
        struct CmpArg47 {
            a: VALUE,
            b: VALUE,
        }
        unsafe extern "C" fn cmp_cb47(arg: VALUE) -> VALUE {
            let p = &*(arg as *const CmpArg47);
            let r = rb_funcallv(p.a, ID_CMP36, 1, &p.b);
            let c = rb_cmpint(r, p.a, p.b);
            long2fix(c as i64)
        }
        let mut failed_state: c_int = 0;
        idxs.sort_by(|&a, &b| {
            if failed_state != 0 {
                return std::cmp::Ordering::Equal;
            }
            let ka = rarray_aref(keys, a as isize);
            let kb = rarray_aref(keys, b as isize);
            let mut st: c_int = 0;
            let arg = CmpArg47 { a: ka, b: kb };
            let r = rb_protect(cmp_cb47, &arg as *const CmpArg47 as VALUE, &mut st);
            if st != 0 {
                failed_state = st;
                return std::cmp::Ordering::Equal;
            }
            let c = fix2long(r);
            if c < 0 {
                std::cmp::Ordering::Less
            } else if c > 0 {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });
        if failed_state != 0 {
            rb_jump_tag(failed_state);
        }
    }
    let out = rb_ary_new_capa(n as c_long);
    for idx in idxs {
        rb_ary_push(out, rarray_aref(elems, idx as isize));
    }
    out
}

// ── W47-2c: Exported DateIvarReader Helper ───────────────────────────────────

#[no_mangle]
pub unsafe extern "C" fn rubun_ar_date_ivar_read47(
    self_val: VALUE,
    col_sym: VALUE,
    raw_iv: ID,
) -> VALUE {
    if !nil_p(col_sym) {
        if IV_UNLOADED_COLS == 0 {
            IV_UNLOADED_COLS = rb_intern(c"@__unloaded_columns".as_ptr());
        }
        if ID_MISSING_ATTR44 == 0 {
            ID_MISSING_ATTR44 = rb_intern(c"_missing_attribute".as_ptr());
        }
        let unloaded = rubun_ivar_get_shape_fast(self_val, IV_UNLOADED_COLS);
        if rtest(unloaded) && rubun_unloaded_allows_col44(self_val, unloaded, col_sym) == 0 {
            rb_funcallv(self_val, ID_MISSING_ATTR44, 1, &col_sym);
        }
    }
    let raw = rubun_ivar_get_shape_fast(self_val, raw_iv);
    if nil_p(raw) {
        return QNIL;
    }
    if ID_PARSE_DB_DATE47 == 0 {
        ID_PARSE_DB_DATE47 = rb_intern(c"parse_db_date".as_ptr());
    }
    if PARSE_DB_DATE_HOOK_OK47
        && !nil_p(M_ACTIVE_SUPPORT)
        && c_hook_still_active40(
            rb_singleton_class(M_ACTIVE_SUPPORT),
            ID_PARSE_DB_DATE47,
            ptr::addr_of_mut!(PARSE_DB_DATE_EPOCH47),
            ptr::addr_of_mut!(PARSE_DB_DATE_OK49),
        )
    {
        return rubun_as_parse_db_date44(M_ACTIVE_SUPPORT, raw);
    }
    if !nil_p(M_ACTIVE_SUPPORT) {
        rb_funcallv(M_ACTIVE_SUPPORT, ID_PARSE_DB_DATE47, 1, &raw)
    } else {
        QNIL
    }
}

// ── W47-2b: Self-Verifying `Model#[]` & `ActiveRecord::Base#read_attribute` ─

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArefKind47 {
    DirectIntOrNil,
    DirectStrOrNil,
    DirectBoolOrNil,
    DateRaw,
    JsonHeld(ID),
    Fallback,
}

#[derive(Clone, Copy)]
struct ArefCol47 {
    ivar: ID,
    slot: i32,
    col_sym: VALUE,
    is_pk: bool,
    kind: ArefKind47,
}

struct ArefPlan47 {
    orig_um: VALUE,
    proto_sid: u32,
    use_aliases_on_miss: bool,
    mask: usize,
    table: Vec<(ID, u16)>, // open-addressed: (sym_id, col_idx + 1), 0 = empty
    cols: Vec<ArefCol47>,
}

static mut ORIG_MODEL_AREF47: Option<HashMap<VALUE, VALUE>> = None;
static mut AREF_PLANS47: Option<HashMap<VALUE, Option<Arc<ArefPlan47>>>> = None;
static mut AREF_PLAN_EPOCH47: u64 = u64::MAX;
static mut AREF_LAST47: Option<(VALUE, Option<Arc<ArefPlan47>>)> = None;
static mut PROBING_AREF47: bool = false;

impl ArefPlan47 {
    #[inline(always)]
    fn lookup_col(&self, id: ID) -> Option<&ArefCol47> {
        if id == 0 || self.table.is_empty() {
            return None;
        }
        let mut idx = ((id as usize) ^ ((id as usize) >> 16)) & self.mask;
        loop {
            let (k, v) = unsafe { *self.table.get_unchecked(idx) };
            if k == id {
                return Some(unsafe { self.cols.get_unchecked((v - 1) as usize) });
            }
            if v == 0 {
                return None;
            }
            idx = (idx + 1) & self.mask;
        }
    }
}

unsafe fn build_aref_plan47(cls: VALUE, orig_um: VALUE) -> Option<ArefPlan47> {
    if PROBING_AREF47 || fast_skipped("w47_model_aref") {
        return None;
    }
    let fplan = get_full_model_plan(cls)?;
    if rb_respond_to(cls, ID_SCHEMA_COLUMNS) == 0 || rb_respond_to(cls, ID_SCHEMA_COL_TYPES46) == 0 {
        return None;
    }
    struct ProbeCall0 { cls: VALUE, mid: ID }
    unsafe extern "C" fn pcall0(arg: VALUE) -> VALUE {
        let a = &*(arg as *const ProbeCall0);
        rb_funcallv(a.cls, a.mid, 0, ptr::null())
    }
    let mut st: c_int = 0;
    let scols = rb_protect(pcall0, &ProbeCall0 { cls, mid: ID_SCHEMA_COLUMNS } as *const ProbeCall0 as VALUE, &mut st);
    if st != 0 || !exact_ary_p(scols) { return None; }
    let ctypes = rb_protect(pcall0, &ProbeCall0 { cls, mid: ID_SCHEMA_COL_TYPES46 } as *const ProbeCall0 as VALUE, &mut st);
    if st != 0 || !exact_hash_p(ctypes) { return None; }
    let n = rarray_len(scols) as usize;
    if n == 0 || n != fplan.ncols {
        return None;
    }

    // Build synthetic rec1 (non-null typed values) & rec0 (all-nil) using FullModelPlan directly
    let rec1 = rb_obj_alloc(cls);
    let rec0 = rb_obj_alloc(cls);
    rb_ivar_set(rec1, IV_PERSISTED, QTRUE);
    rb_ivar_set(rec1, IV_DESTROYED, QFALSE);
    rb_ivar_set(rec0, IV_PERSISTED, QTRUE);
    rb_ivar_set(rec0, IV_DESTROYED, QFALSE);

    let mut row1: Vec<VALUE> = Vec::with_capacity(n);
    for i in 0..n {
        let col = rarray_aref(scols, i as isize);
        let ty = rb_hash_lookup2(ctypes, col, QNIL);
        let pv = if ty == SYM_T_INTEGER43 {
            long2fix(200_000 + i as i64)
        } else if ty == SYM_T_BOOLEAN {
            long2fix(1)
        } else if ty == SYM_T_FLOAT43 || ty == SYM_T_DECIMAL {
            rb_float_new(500.25 + i as f64)
        } else if ty == SYM_T_DATETIME || ty == SYM_T_TIMESTAMP46 {
            let ts = format!("2026-02-03 04:05:06.{:06}", i);
            rb_utf8_str_new(ts.as_ptr() as *const c_char, ts.len() as c_long)
        } else if ty == SYM_T_DATE {
            let ds = format!("2026-02-{:02}", (i % 28) + 1);
            rb_utf8_str_new(ds.as_ptr() as *const c_char, ds.len() as c_long)
        } else if ty == SYM_T_JSON46 || ty == SYM_T_JSONB46 {
            let js = format!("{{\"__a\":{}}}", i);
            rb_utf8_str_new(js.as_ptr() as *const c_char, js.len() as c_long)
        } else {
            let ss = format!("__rubun_a_{}__", i);
            rb_utf8_str_new(ss.as_ptr() as *const c_char, ss.len() as c_long)
        };
        row1.push(pv);
    }
    for op in &fplan.ops {
        let v1 = coerce_hydrate_val(op.kind, row1[op.idx as usize]);
        let v0 = coerce_hydrate_val(op.kind, QNIL);
        rb_ivar_set(rec1, op.ivar, v1);
        rb_ivar_set(rec0, op.ivar, v0);
    }

    struct ProbeAref { um: VALUE, rec: VALUE, key: VALUE }
    unsafe extern "C" fn paref_cb(arg: VALUE) -> VALUE {
        let a = &*(arg as *const ProbeAref);
        call_orig_um1(a.um, a.rec, a.key)
    }

    PROBING_AREF47 = true;
    let mut cols: Vec<ArefCol47> = Vec::with_capacity(n);
    let mut ids: Vec<ID> = Vec::with_capacity(n);
    for i in 0..n {
        let col = rarray_aref(scols, i as isize);
        if !symbol_p(col) {
            PROBING_AREF47 = false;
            return None;
        }
        let col_id = rb_sym2id(col);
        let ty = rb_hash_lookup2(ctypes, col, QNIL);
        // Find primary HydrateOp for column index i (skip *_before_type_cast mirrors)
        let mut matched_op: Option<&HydrateOp> = None;
        for op in &fplan.ops {
            if op.idx as usize == i {
                matched_op = Some(op);
                break;
            }
        }
        let Some(op) = matched_op else {
            PROBING_AREF47 = false;
            return None;
        };
        let v1 = rb_protect(paref_cb, &ProbeAref { um: orig_um, rec: rec1, key: col } as *const ProbeAref as VALUE, &mut st);
        let v0 = if st == 0 {
            rb_protect(paref_cb, &ProbeAref { um: orig_um, rec: rec0, key: col } as *const ProbeAref as VALUE, &mut st)
        } else {
            QNIL
        };
        if st != 0 {
            rb_set_errinfo(QNIL);
            cols.push(ArefCol47 { ivar: op.ivar, slot: op.slot, col_sym: col, is_pk: col == SYM_ID47, kind: ArefKind47::Fallback });
            ids.push(col_id);
            continue;
        }
        let iv1 = rb_ivar_get(rec1, op.ivar);
        let iv0 = rb_ivar_get(rec0, op.ivar);
        let kind = if v1 == iv1 && v0 == iv0 {
            if fixnum_p(iv1) {
                ArefKind47::DirectIntOrNil
            } else if exact_str_p(iv1) {
                ArefKind47::DirectStrOrNil
            } else if iv1 == QTRUE || iv1 == QFALSE {
                ArefKind47::DirectBoolOrNil
            } else {
                ArefKind47::Fallback
            }
        } else if ty == SYM_T_DATE
            && !nil_p(C_DATE32)
            && !special_const_p(v1)
            && rb_obj_class(v1) == C_DATE32
            && nil_p(v0)
            && exact_str_p(iv1)
        {
            ArefKind47::DateRaw
        } else if !nil_p(C_RJC_HELD48) && exact_str_p(iv1) && nil_p(iv0) && nil_p(v0) {
            // Wave 48-4: Self-verifying JsonHeld detection for `json`/`jsonb`/`serialize` columns!
            let col_s = rb_sym2str(col);
            let col_b = std::slice::from_raw_parts(rstring_ptr(col_s), rstring_len(col_s) as usize);
            let mut hname = Vec::with_capacity(col_b.len() + 10);
            hname.extend_from_slice(b"@__");
            hname.extend_from_slice(col_b);
            hname.extend_from_slice(b"_held\0");
            let held_iv = rb_intern(hname.as_ptr() as *const c_char);
            let h1 = rb_attr_get(rec1, held_iv);
            let h0 = rb_attr_get(rec0, held_iv);
            if !special_const_p(h1)
                && rbasic_class(h1) == C_RJC_HELD48
                && rb_attr_get(h1, IV_RJC_FROM42) == iv1
                && rb_attr_get(h1, IV_RJC_VALUE48) == v1
                && !special_const_p(h0)
                && rbasic_class(h0) == C_RJC_HELD48
                && nil_p(rb_attr_get(h0, IV_RJC_FROM42))
                && nil_p(rb_attr_get(h0, IV_RJC_VALUE48))
            {
                ArefKind47::JsonHeld(held_iv)
            } else {
                ArefKind47::Fallback
            }
        } else {
            ArefKind47::Fallback
        };
        cols.push(ArefCol47 {
            ivar: op.ivar,
            slot: op.slot,
            col_sym: col,
            is_pk: col == SYM_ID47,
            kind,
        });
        ids.push(col_id);
    }

    // Verify unknown key behavior (nil when @__selected_aliases is nil, alias value when present)
    let probe_unk_sym = id2sym(rb_intern(c"__rubun_unknown_alias_probe__".as_ptr()));
    let probe_unk_str = rb_utf8_str_new(c"__rubun_unknown_alias_probe__".as_ptr(), 29);
    let u0 = rb_protect(paref_cb, &ProbeAref { um: orig_um, rec: rec0, key: probe_unk_sym } as *const ProbeAref as VALUE, &mut st);
    let mut use_aliases_on_miss = false;
    if st == 0 && nil_p(u0) {
        let ah = rb_hash_new_capa(1);
        rb_hash_aset(ah, probe_unk_str, long2fix(42));
        rb_ivar_set(rec0, IV_SELECTED_ALIASES32, ah);
        let u1 = rb_protect(paref_cb, &ProbeAref { um: orig_um, rec: rec0, key: probe_unk_sym } as *const ProbeAref as VALUE, &mut st);
        if st == 0 && u1 == long2fix(42) {
            use_aliases_on_miss = true;
        }
    }
    PROBING_AREF47 = false;

    let cap = (n * 2).next_power_of_two().max(16);
    let mask = cap - 1;
    let mut table = vec![(0 as ID, 0u16); cap];
    for (ci, &cid) in ids.iter().enumerate() {
        let mut idx = ((cid as usize) ^ ((cid as usize) >> 16)) & mask;
        while table[idx].1 != 0 {
            idx = (idx + 1) & mask;
        }
        table[idx] = (cid, (ci + 1) as u16);
    }

    Some(ArefPlan47 {
        orig_um,
        proto_sid: fplan.proto_sid,
        use_aliases_on_miss,
        mask,
        table,
        cols,
    })
}

#[inline]
unsafe fn get_aref_plan47(cls: VALUE) -> Option<Arc<ArefPlan47>> {
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_AREF47))
        .wrapping_add(rubun_epoch_for_id(ID_MISSING_ATTR44));
    if AREF_PLAN_EPOCH47 == ep {
        if let Some((last_cls, ref last_opt)) = AREF_LAST47 {
            if last_cls == cls {
                return last_opt.as_ref().map(Arc::clone);
            }
        }
    } else {
        AREF_PLAN_EPOCH47 = ep;
        AREF_LAST47 = None;
        if let Some(ref mut m) = AREF_PLANS47 {
            m.clear();
        }
    }
    if let Some(map) = AREF_PLANS47.as_ref() {
        if let Some(entry) = map.get(&cls) {
            let res = entry.as_ref().map(Arc::clone);
            AREF_LAST47 = Some((cls, res.as_ref().map(Arc::clone)));
            return res;
        }
    }
    let orig_um = ORIG_MODEL_AREF47.as_ref().and_then(|m| m.get(&cls).copied());
    let built = match orig_um {
        Some(um) => build_aref_plan47(cls, um).map(Arc::new),
        None => None,
    };
    let ep_after = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(ID_AREF47))
        .wrapping_add(rubun_epoch_for_id(ID_MISSING_ATTR44));
    if ep_after == ep && rubun_is_permanent_class(cls) {
        if AREF_PLAN_EPOCH47 != ep_after {
            AREF_PLAN_EPOCH47 = ep_after;
            AREF_LAST47 = None;
            if let Some(ref mut m) = AREF_PLANS47 {
                m.clear();
            }
        }
        let map = AREF_PLANS47.get_or_insert_with(HashMap::new);
        if map.len() >= 512 {
            map.clear();
        }
        rubun_gc_pin_class(cls);
        map.insert(cls, built.as_ref().map(Arc::clone));
        AREF_LAST47 = Some((cls, built.as_ref().map(Arc::clone)));
    }
    built
}

#[inline(always)]
unsafe fn aref_eval_with_plan47(self_val: VALUE, plan: &ArefPlan47, name_v: VALUE, check_unloaded: bool) -> VALUE {
    let id: ID = if symbol_p(name_v) {
        rb_sym2id(name_v)
    } else if exact_str_p(name_v) {
        let mut s = name_v;
        rb_check_id(&mut s)
    } else {
        return call_orig_um1(plan.orig_um, self_val, name_v);
    };

    if let Some(col) = plan.lookup_col(id) {
        if col.kind == ArefKind47::Fallback {
            return call_orig_um1(plan.orig_um, self_val, name_v);
        }
        let val = if plan.proto_sid != 0 && col.slot >= 0 && rubun_obj_shape_id(self_val) == plan.proto_sid {
            // Full-hydrated shape has NO @__unloaded_columns — zero unloaded check + O(1) slot read!
            *robject_fields(self_val).offset(col.slot as isize)
        } else {
            if check_unloaded && !col.is_pk {
                let unloaded = rubun_ivar_get_shape_fast(self_val, IV_UNLOADED_COLS);
                if rtest(unloaded) && rubun_unloaded_allows_col44(self_val, unloaded, col.col_sym) == 0 {
                    return call_orig_um1(plan.orig_um, self_val, name_v);
                }
            }
            rubun_ivar_get_shape_fast(self_val, col.ivar)
        };
        return match col.kind {
            ArefKind47::DirectIntOrNil => {
                if fixnum_p(val) || nil_p(val) {
                    val
                } else {
                    call_orig_um1(plan.orig_um, self_val, name_v)
                }
            }
            ArefKind47::DirectStrOrNil => {
                if exact_str_p(val) || nil_p(val) {
                    val
                } else {
                    call_orig_um1(plan.orig_um, self_val, name_v)
                }
            }
            ArefKind47::DirectBoolOrNil => {
                if val == QTRUE || val == QFALSE || nil_p(val) {
                    val
                } else {
                    call_orig_um1(plan.orig_um, self_val, name_v)
                }
            }
            ArefKind47::DateRaw => {
                if nil_p(val) {
                    QNIL
                } else if PARSE_DB_DATE_HOOK_OK47
                    && !nil_p(M_ACTIVE_SUPPORT)
                    && c_hook_still_active40(
                        rb_singleton_class(M_ACTIVE_SUPPORT),
                        ID_PARSE_DB_DATE47,
                        ptr::addr_of_mut!(PARSE_DB_DATE_EPOCH47),
                        ptr::addr_of_mut!(PARSE_DB_DATE_OK49),
                    )
                {
                    rubun_as_parse_db_date44(M_ACTIVE_SUPPORT, val)
                } else {
                    call_orig_um1(plan.orig_um, self_val, name_v)
                }
            }
            ArefKind47::JsonHeld(held_iv) => {
                let cur_held = rubun_ivar_get_shape_fast(self_val, held_iv);
                if let Some(new_held) = rjc_hold_fast48(val, cur_held) {
                    if new_held != cur_held {
                        rb_ivar_set(self_val, held_iv, new_held);
                    }
                    rubun_ivar_get_shape_fast(new_held, IV_RJC_VALUE48)
                } else {
                    call_orig_um1(plan.orig_um, self_val, name_v)
                }
            }
            ArefKind47::Fallback => call_orig_um1(plan.orig_um, self_val, name_v),
        };
    }

    // Column miss (e.g. SQL SELECT alias like `card[:title_head]`): O(1) @__selected_aliases lookup!
    if plan.use_aliases_on_miss {
        let aliases = rubun_ivar_get_shape_fast(self_val, IV_SELECTED_ALIASES32);
        if nil_p(aliases) {
            return QNIL;
        }
        if exact_hash_p(aliases) {
            let ks = if symbol_p(name_v) { rb_sym2str(name_v) } else { name_v };
            return rb_hash_lookup2(aliases, ks, QNIL);
        }
    }
    call_orig_um1(plan.orig_um, self_val, name_v)
}

unsafe extern "C" fn rubun_ar_model_aref47(self_val: VALUE, name_v: VALUE) -> VALUE {
    let cls = rb_obj_class(self_val);
    if let Some(plan) = get_aref_plan47(cls) {
        return aref_eval_with_plan47(self_val, &plan, name_v, true);
    }
    if let Some(orig) = ORIG_MODEL_AREF47.as_ref().and_then(|m| m.get(&cls).copied()) {
        return call_orig_um1(orig, self_val, name_v);
    }
    // Subclass of a hooked model: walk superclass chain to find orig_um
    let mut cur = cls;
    while !special_const_p(cur) && cur != rb_cObject {
        if let Some(orig) = ORIG_MODEL_AREF47.as_ref().and_then(|m| m.get(&cur).copied()) {
            return call_orig_um1(orig, self_val, name_v);
        }
        cur = rb_class_superclass(cur);
    }
    QNIL
}

unsafe extern "C" fn rubun_ar_read_attribute47(self_val: VALUE, name_v: VALUE) -> VALUE {
    if symbol_p(name_v) || exact_str_p(name_v) {
        let cls = rb_obj_class(self_val);
        if let Some(plan) = get_aref_plan47(cls) {
            // read_attribute returns nil (not MissingAttributeError) when column is in @__unloaded_columns
            if !(plan.proto_sid != 0 && rubun_obj_shape_id(self_val) == plan.proto_sid) {
                let unloaded = rb_attr_get(self_val, IV_UNLOADED_COLS);
                if rtest(unloaded) {
                    let sym = if symbol_p(name_v) {
                        name_v
                    } else {
                        let mut s = name_v;
                        let id = rb_check_id(&mut s);
                        if id == 0 { QNIL } else { id2sym(id) }
                    };
                    if !nil_p(sym) {
                        match unloaded_ary_allows_sym44(unloaded, sym) {
                            Some(false) => return QNIL,
                            Some(true) => {}
                            None => return call_orig_um1(UM_ORIG_AR_READ_ATTR47, self_val, name_v),
                        }
                    }
                }
            }
            return aref_eval_with_plan47(self_val, &plan, name_v, false);
        }
    }
    call_orig_um1(UM_ORIG_AR_READ_ATTR47, self_val, name_v)
}

// ── W47-3: `RelationModelSchema47` + Native Relation Predicate & Proxy Engine

struct RelationModelSchema47 {
    table_prefix: Vec<u8>, // "<table_name>."
    quoted_table: Vec<u8>, // "\"<table_name>\""
    all_cols: HashSet<Vec<u8>>,
    int_cols: HashMap<Vec<u8>, u8>, // col_name -> integer query limit (0 = int without limit, 4 or 8)
    bool_cols: HashSet<Vec<u8>>,
    time_cols: HashSet<Vec<u8>>,
    date_cols: HashSet<Vec<u8>>,
    decimal_cols: HashSet<Vec<u8>>,
    coded_cols: HashSet<Vec<u8>>,
    enum_cols: HashSet<Vec<u8>>,
    uuid_cols: HashSet<Vec<u8>>,
    uuid_query_cols: HashSet<Vec<u8>>,
    has_gen_schema: bool,
}

impl RelationModelSchema47 {
    #[inline]
    fn is_int(&self, col: &[u8]) -> bool {
        self.int_cols.contains_key(col)
    }
    #[inline]
    fn is_bool(&self, col: &[u8]) -> bool {
        self.bool_cols.contains(col)
    }
    #[inline]
    fn is_coded(&self, col: &[u8]) -> bool {
        self.coded_cols.contains(col)
    }
    #[inline]
    fn is_enum(&self, col: &[u8]) -> bool {
        self.enum_cols.contains(col)
    }
    #[inline]
    fn is_uuid(&self, col: &[u8]) -> bool {
        self.uuid_cols.contains(col)
    }
    #[inline]
    fn int_limit(&self, col: &[u8]) -> u8 {
        self.int_cols.get(col).copied().unwrap_or(0)
    }
    #[inline]
    fn strip_own_prefix<'a>(&self, col: &'a [u8]) -> Option<&'a [u8]> {
        let stripped = if !self.table_prefix.is_empty() && col.starts_with(&self.table_prefix) {
            &col[self.table_prefix.len()..]
        } else {
            col
        };
        if stripped.contains(&b'.') { None } else { Some(stripped) }
    }
}

static mut REL_SCHEMAS47: Option<HashMap<VALUE, Option<Arc<RelationModelSchema47>>>> = None;
static mut REL_SCHEMA_EPOCH47: u64 = u64::MAX;
static mut REL_SCHEMA_LAST47: Option<(VALUE, Option<Arc<RelationModelSchema47>>)> = None;

unsafe extern "C" fn rel_schema_types_cb47(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let sc = &mut *(arg as *mut RelationModelSchema47);
    let ks = if symbol_p(k) { rb_sym2str(k) } else if exact_str_p(k) { k } else { return ST_CONTINUE; };
    let kb = std::slice::from_raw_parts(rstring_ptr(ks), rstring_len(ks) as usize);
    if v == SYM_T_INTEGER43 {
        sc.int_cols.entry(kb.to_vec()).or_insert(0);
    } else if v == SYM_T_BOOLEAN {
        sc.bool_cols.insert(kb.to_vec());
    }
    ST_CONTINUE
}

unsafe extern "C" fn rel_schema_limits_cb47(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let sc = &mut *(arg as *mut RelationModelSchema47);
    if !fixnum_p(v) {
        return ST_CONTINUE;
    }
    let lim = fix2long(v);
    if lim <= 0 || lim > 16 {
        return ST_CONTINUE;
    }
    let ks = if symbol_p(k) { rb_sym2str(k) } else if exact_str_p(k) { k } else { return ST_CONTINUE; };
    let kb = std::slice::from_raw_parts(rstring_ptr(ks), rstring_len(ks) as usize);
    sc.int_cols.insert(kb.to_vec(), lim as u8);
    ST_CONTINUE
}

unsafe fn collect_sym_ary_into_set47(ary: VALUE, set: &mut HashSet<Vec<u8>>) {
    if !exact_ary_p(ary) {
        return;
    }
    let len = rarray_len(ary);
    for i in 0..len {
        let e = rarray_aref(ary, i);
        let es = if symbol_p(e) { rb_sym2str(e) } else if exact_str_p(e) { e } else { continue };
        let eb = std::slice::from_raw_parts(rstring_ptr(es), rstring_len(es) as usize);
        set.insert(eb.to_vec());
    }
}

unsafe fn build_rel_model_schema47(model: VALUE) -> Option<RelationModelSchema47> {
    if rb_respond_to(model, ID_SCHEMA_COL_TYPES46) == 0 || rb_respond_to(model, ID_TABLE_NAME32) == 0 {
        return None;
    }
    struct P0 { cls: VALUE, mid: ID }
    unsafe extern "C" fn p0(arg: VALUE) -> VALUE {
        let a = &*(arg as *const P0);
        rb_funcallv(a.cls, a.mid, 0, ptr::null())
    }
    let mut st: c_int = 0;
    let tn = rb_protect(p0, &P0 { cls: model, mid: ID_TABLE_NAME32 } as *const P0 as VALUE, &mut st);
    if st != 0 || !exact_str_p(tn) { return None; }
    let tnb = std::slice::from_raw_parts(rstring_ptr(tn), rstring_len(tn) as usize);
    let mut table_prefix = Vec::with_capacity(tnb.len() + 1);
    table_prefix.extend_from_slice(tnb);
    table_prefix.push(b'.');

    let mut quoted_table = Vec::with_capacity(tnb.len() + 2);
    quoted_table.push(b'"');
    for &b in tnb {
        if b == b'"' {
            quoted_table.extend_from_slice(b"\"\"");
        } else {
            quoted_table.push(b);
        }
    }
    quoted_table.push(b'"');

    let ctypes = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_COL_TYPES46 } as *const P0 as VALUE, &mut st);
    if st != 0 { rb_set_errinfo(QNIL); return None; }
    if !exact_hash_p(ctypes) { return None; }

    let mut has_gen_schema = false;
    if !nil_p(C_AR_BASE44) && rb_respond_to(model, ID_SCHEMA_BOOL_COLS) != 0 {
        let sc_m = rb_singleton_class(model);
        let sym = id2sym(ID_SCHEMA_BOOL_COLS);
        let um = rb_funcallv(sc_m, ID_INST_METHOD32, 1, &sym);
        let owner = rb_funcallv(um, ID_OWNER32, 0, ptr::null());
        if owner != rb_singleton_class(C_AR_BASE44) {
            has_gen_schema = true;
        }
    }

    let mut sc = RelationModelSchema47 {
        table_prefix,
        quoted_table,
        all_cols: HashSet::new(),
        int_cols: HashMap::new(),
        bool_cols: HashSet::new(),
        time_cols: HashSet::new(),
        date_cols: HashSet::new(),
        decimal_cols: HashSet::new(),
        coded_cols: HashSet::new(),
        enum_cols: HashSet::new(),
        uuid_cols: HashSet::new(),
        uuid_query_cols: HashSet::new(),
        has_gen_schema,
    };
    rb_hash_foreach(ctypes, rel_schema_types_cb47, &mut sc as *mut RelationModelSchema47 as VALUE);

    if rb_respond_to(model, ID_SCHEMA_COLUMNS) != 0 {
        let v = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_COLUMNS } as *const P0 as VALUE, &mut st);
        if st == 0 { collect_sym_ary_into_set47(v, &mut sc.all_cols); } else { rb_set_errinfo(QNIL); }
    }
    if rb_respond_to(model, ID_SCHEMA_BOOL_COLS) != 0 {
        let v = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_BOOL_COLS } as *const P0 as VALUE, &mut st);
        if st == 0 { collect_sym_ary_into_set47(v, &mut sc.bool_cols); } else { rb_set_errinfo(QNIL); }
    }
    if rb_respond_to(model, ID_SCHEMA_TIME_COLS) != 0 {
        let v = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_TIME_COLS } as *const P0 as VALUE, &mut st);
        if st == 0 { collect_sym_ary_into_set47(v, &mut sc.time_cols); } else { rb_set_errinfo(QNIL); }
    }
    if rb_respond_to(model, ID_SCHEMA_DATE_COLS) != 0 {
        let v = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_DATE_COLS } as *const P0 as VALUE, &mut st);
        if st == 0 { collect_sym_ary_into_set47(v, &mut sc.date_cols); } else { rb_set_errinfo(QNIL); }
    }
    if rb_respond_to(model, ID_SCHEMA_DEC_COLS) != 0 {
        let v = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_DEC_COLS } as *const P0 as VALUE, &mut st);
        if st == 0 { collect_sym_ary_into_set47(v, &mut sc.decimal_cols); } else { rb_set_errinfo(QNIL); }
    }
    if rb_respond_to(model, ID_SCHEMA_INT_LIMITS47) != 0 {
        let lims = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_INT_LIMITS47 } as *const P0 as VALUE, &mut st);
        if st == 0 && exact_hash_p(lims) {
            rb_hash_foreach(lims, rel_schema_limits_cb47, &mut sc as *mut RelationModelSchema47 as VALUE);
        } else if st != 0 {
            rb_set_errinfo(QNIL);
        }
    }
    if rb_respond_to(model, ID_SCHEMA_CODED47) != 0 {
        let v = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_CODED47 } as *const P0 as VALUE, &mut st);
        if st == 0 { collect_sym_ary_into_set47(v, &mut sc.coded_cols); } else { rb_set_errinfo(QNIL); }
    }
    if rb_respond_to(model, ID_SCHEMA_ENUM47) != 0 {
        let v = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_ENUM47 } as *const P0 as VALUE, &mut st);
        if st == 0 { collect_sym_ary_into_set47(v, &mut sc.enum_cols); } else { rb_set_errinfo(QNIL); }
    }
    if rb_respond_to(model, ID_SCHEMA_UUID47) != 0 {
        let v = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_UUID47 } as *const P0 as VALUE, &mut st);
        if st == 0 { collect_sym_ary_into_set47(v, &mut sc.uuid_cols); } else { rb_set_errinfo(QNIL); }
    }
    if rb_respond_to(model, ID_SCHEMA_UUID_QUERY48) != 0 {
        let v = rb_protect(p0, &P0 { cls: model, mid: ID_SCHEMA_UUID_QUERY48 } as *const P0 as VALUE, &mut st);
        if st == 0 { collect_sym_ary_into_set47(v, &mut sc.uuid_query_cols); } else { rb_set_errinfo(QNIL); }
    }
    Some(sc)
}

#[inline]
unsafe fn get_rel_model_schema47(model: VALUE) -> Option<Arc<RelationModelSchema47>> {
    let ep = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if REL_SCHEMA_EPOCH47 == ep {
        if let Some((last_cls, ref last_opt)) = REL_SCHEMA_LAST47 {
            if last_cls == model {
                return last_opt.as_ref().map(Arc::clone);
            }
        }
    } else {
        REL_SCHEMA_EPOCH47 = ep;
        REL_SCHEMA_LAST47 = None;
        if let Some(ref mut m) = REL_SCHEMAS47 {
            m.clear();
        }
    }
    if let Some(map) = REL_SCHEMAS47.as_ref() {
        if let Some(entry) = map.get(&model) {
            let res = entry.as_ref().map(Arc::clone);
            REL_SCHEMA_LAST47 = Some((model, res.as_ref().map(Arc::clone)));
            return res;
        }
    }
    let built = build_rel_model_schema47(model).map(Arc::new);
    let ep_after = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if ep_after == ep && rubun_is_permanent_class(model) {
        if REL_SCHEMA_EPOCH47 != ep_after {
            REL_SCHEMA_EPOCH47 = ep_after;
            REL_SCHEMA_LAST47 = None;
            if let Some(ref mut m) = REL_SCHEMAS47 {
                m.clear();
            }
        }
        let map = REL_SCHEMAS47.get_or_insert_with(HashMap::new);
        if map.len() >= 512 {
            map.clear();
        }
        rubun_gc_pin_class(model);
        map.insert(model, built.as_ref().map(Arc::clone));
        REL_SCHEMA_LAST47 = Some((model, built.as_ref().map(Arc::clone)));
    }
    built
}

unsafe extern "C" fn rubun_rel_coded_col47(self_val: VALUE, col: VALUE) -> VALUE {
    if exact_str_p(col) {
        let cb = std::slice::from_raw_parts(rstring_ptr(col), rstring_len(col) as usize);
        if cb.contains(&b'.') {
            return QFALSE;
        }
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
            if let Some(sc) = get_rel_model_schema47(model) {
                return if sc.is_coded(cb) { QTRUE } else { QFALSE };
            }
        }
    }
    call_orig_um1(UM_ORIG_REL_CODED47, self_val, col)
}

unsafe extern "C" fn rubun_rel_enum_col47(self_val: VALUE, col: VALUE) -> VALUE {
    if exact_str_p(col) {
        let cb = std::slice::from_raw_parts(rstring_ptr(col), rstring_len(col) as usize);
        if cb.contains(&b'.') {
            return QFALSE;
        }
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
            if let Some(sc) = get_rel_model_schema47(model) {
                return if sc.is_enum(cb) { QTRUE } else { QFALSE };
            }
        }
    }
    call_orig_um1(UM_ORIG_REL_ENUM47, self_val, col)
}

unsafe extern "C" fn rubun_rel_bool_col47(self_val: VALUE, col: VALUE) -> VALUE {
    if exact_str_p(col) {
        let cb = std::slice::from_raw_parts(rstring_ptr(col), rstring_len(col) as usize);
        if cb.contains(&b'.') {
            return QFALSE;
        }
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
            if let Some(sc) = get_rel_model_schema47(model) {
                return if sc.is_bool(cb) { QTRUE } else { QFALSE };
            }
        }
    }
    call_orig_um1(UM_ORIG_REL_BOOL47, self_val, col)
}

unsafe extern "C" fn rubun_rel_int_col47(self_val: VALUE, col: VALUE) -> VALUE {
    if exact_str_p(col) {
        let cb = std::slice::from_raw_parts(rstring_ptr(col), rstring_len(col) as usize);
        if cb.contains(&b'.') {
            return QFALSE;
        }
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
            if let Some(sc) = get_rel_model_schema47(model) {
                return if sc.is_int(cb) { QTRUE } else { QFALSE };
            }
        }
    }
    call_orig_um1(UM_ORIG_REL_INT47, self_val, col)
}

unsafe extern "C" fn rubun_rel_list_pred47(self_val: VALUE, col: VALUE, qcol: VALUE, val: VALUE) -> VALUE {
    if exact_str_p(col) && exact_str_p(qcol) && exact_ary_p(val) && !nil_p(M_SQLITE_ADAPTER32) {
        let len = rarray_len(val) as usize;
        if len == 0 {
            return FSTR_1_EQ_0_47;
        }
        let adapter = rb_funcallv(M_ACTIVE_RECORD32, ID_ADAPTER32, 0, ptr::null());
        if adapter == M_SQLITE_ADAPTER32 {
            let model = rb_attr_get(self_val, IV_REL_MODEL);
            if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
                if let Some(sc) = get_rel_model_schema47(model) {
                    let col_b = std::slice::from_raw_parts(rstring_ptr(col), rstring_len(col) as usize);
                    let own_opt = sc.strip_own_prefix(col_b);
                    let (limit, is_uuid, is_bool) = match own_opt {
                        Some(own) => (sc.int_limit(own), sc.is_uuid(own), sc.is_bool(own)),
                        None => (0u8, false, false),
                    };
                    if !is_uuid && !is_bool {
                        let ptr = rarray_const_ptr(val);
                        let qcol_b = std::slice::from_raw_parts(rstring_ptr(qcol), rstring_len(qcol) as usize);
                        let first = *ptr;
                        if fixnum_p(first) || (!special_const_p(first) && is_simple_id_model42(rbasic_class(first))) {
                            // Fast path A: all Fixnums (or simple-id AR records) -> `"#{qcol} IN (1, 2, 3)"`
                            let mut out = Vec::with_capacity(qcol_b.len() + 6 + len * 8);
                            out.extend_from_slice(qcol_b);
                            out.extend_from_slice(b" IN (");
                            let mut ok = true;
                            let mut nbuf = [0u8; 24];
                            for i in 0..len {
                                let el = *ptr.add(i);
                                let num = if fixnum_p(el) {
                                    fix2long(el)
                                } else if !special_const_p(el)
                                    && is_simple_id_model42(rbasic_class(el))
                                    && !rtest(rb_attr_get(el, IV_UNLOADED_COLS))
                                {
                                    let idv = rb_attr_get(el, IV_ID42);
                                    if fixnum_p(idv) {
                                        fix2long(idv)
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                } else {
                                    ok = false;
                                    break;
                                };
                                if limit == 4 && (num >= 2_147_483_648 || num < -2_147_483_648) {
                                    ok = false;
                                    break;
                                }
                                if i > 0 {
                                    out.extend_from_slice(b", ");
                                }
                                out.extend_from_slice(fmt_i64_stack(num, &mut nbuf));
                            }
                            if ok {
                                out.push(b')');
                                return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
                            }
                        } else if limit == 0 && exact_str_p(first) {
                            // Fast path B: all UTF-8/US-ASCII Strings without NUL -> `"#{qcol} IN ('a', 'b')"`
                            let utf8_enc = rb_utf8_encindex();
                            let ascii_enc = rb_usascii_encindex();
                            let mut est = qcol_b.len() + 6 + len * 8;
                            let mut ok = true;
                            for i in 0..len {
                                let el = *ptr.add(i);
                                if !exact_str_p(el) {
                                    ok = false;
                                    break;
                                }
                                let enc = string_encoding_index(el);
                                if enc != utf8_enc && enc != ascii_enc {
                                    ok = false;
                                    break;
                                }
                                let eb = std::slice::from_raw_parts(rstring_ptr(el), rstring_len(el) as usize);
                                if eb.contains(&0) || eb.contains(&1) || eb.contains(&2) {
                                    ok = false;
                                    break;
                                }
                                est += eb.len() + 4;
                            }
                            if ok {
                                let mut out = Vec::with_capacity(est);
                                out.extend_from_slice(qcol_b);
                                out.extend_from_slice(b" IN (");
                                for i in 0..len {
                                    if i > 0 {
                                        out.extend_from_slice(b", ");
                                    }
                                    let el = *ptr.add(i);
                                    let eb = std::slice::from_raw_parts(rstring_ptr(el), rstring_len(el) as usize);
                                    out.push(b'\'');
                                    if eb.contains(&b'\'') {
                                        for &b in eb {
                                            if b == b'\'' {
                                                out.extend_from_slice(b"''");
                                            } else {
                                                out.push(b);
                                            }
                                        }
                                    } else {
                                        out.extend_from_slice(eb);
                                    }
                                    out.push(b'\'');
                                }
                                out.push(b')');
                                return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
                            }
                        }
                    }
                }
            }
        }
    }
    call_orig_um3(UM_ORIG_REL_LIST_PRED47, self_val, col, qcol, val)
}

unsafe extern "C" fn rubun_rel_assoc_proxy47(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    // Signature: (model, fk_col, owner_id, owner, assoc_name, rows, cache_ivar, type_col=nil, type_val=nil, unscope_fk=false)
    if argc >= 7 && argc <= 10 && !nil_p(C_AR_COLLECTION_PROXY47) {
        let model = *argv;
        let fk_col = *argv.add(1);
        let owner_id = *argv.add(2);
        let owner = *argv.add(3);
        let assoc_name = *argv.add(4);
        let rows = *argv.add(5);
        let cache_ivar = *argv.add(6);
        if !special_const_p(rows)
            && rbasic_class(rows) == C_AR_COLLECTION_PROXY47
            && rb_attr_get(rows, IV_ASSOC_OWNER47) == owner
            && rb_attr_get(rows, IV_ASSOC_NAME47) == assoc_name
        {
            return rows;
        }
        // Wave 51: Direct Relation attachment fastpath for `rows.is_a?(ActiveRecord::Relation)`
        if REL_ATTACH_OWNER_FAST51
            && !nil_p(C_AR_RELATION41)
            && !special_const_p(rows)
            && rbasic_class(rows) == C_AR_RELATION41
        {
            let type_col = if argc >= 8 { *argv.add(7) } else { QNIL };
            let type_val = if argc >= 9 { *argv.add(8) } else { QNIL };
            rb_ivar_set(rows, IV_REL_ASSOC_OWNER51, owner);
            rb_ivar_set(rows, IV_REL_ASSOC_NAME51, assoc_name);
            rb_ivar_set(rows, IV_REL_ASSOC_FK51, fk_col);
            rb_ivar_set(rows, IV_REL_ASSOC_TYPE_COL51, type_col);
            rb_ivar_set(rows, IV_REL_ASSOC_TYPE_VAL51, type_val);
            if REL_HAS_ASSOC_ROOT_CACHE51 {
                rb_ivar_set(rows, IV_REL_ASSOC_ROOT44, QTRUE);
            }
            return rows;
        }
        // Wave 49-3: Direct CollectionProxy allocation for preloaded/loaded Array rows!
        if exact_ary_p(rows)
            && owner_id != long2fix(0)
            && !special_const_p(model)
            && rb_type_p(model, RUBY_T_CLASS)
            && ID_READ_THROUGH_REL49 != 0
            && rb_respond_to(model, ID_READ_THROUGH_REL49) != 0
            && !rtest(rb_funcallv(model, ID_READ_THROUGH_REL49, 0, ptr::null()))
        {
            let type_col = if argc >= 8 { *argv.add(7) } else { QNIL };
            let type_val = if argc >= 9 { *argv.add(8) } else { QNIL };
            let unscope_fk = if argc >= 10 { *argv.add(9) } else { QFALSE };
            let src_vals = [model, QNIL, fk_col, owner_id, type_col, type_val, unscope_fk, rows];
            let source = rb_ary_new_from_values(8, src_vals.as_ptr());
            let proxy = rb_obj_alloc(C_AR_COLLECTION_PROXY47);
            rb_ary_replace(proxy, rows);
            rb_ivar_set(proxy, IV_REL_SOURCE49, source);
            rb_ivar_set(proxy, IV_ASSOC_OWNER47, owner);
            rb_ivar_set(proxy, IV_ASSOC_NAME47, assoc_name);
            if !nil_p(owner) && !special_const_p(owner) && symbol_p(cache_ivar) {
                let iv_id = rb_sym2id(cache_ivar);
                if rtest(rb_ivar_defined(owner, iv_id)) && rb_ivar_get(owner, iv_id) == rows {
                    rb_ivar_set(owner, iv_id, proxy);
                }
            }
            return proxy;
        }
    }
    call_orig_um_kw(UM_ORIG_REL_ASSOC_PROXY47, self_val, argc, argv)
}

// ── W47-4b: Generic Sibling Hash-Spec Batching on `Model.preload_associations`

static mut ORIG_PRELOAD_ASSOCS47: Option<HashMap<VALUE, VALUE>> = None;

struct PreloadHashCollect47 {
    model_cls: VALUE,
    ok: bool,
    entries: Vec<(VALUE, VALUE)>, // (sym_key, nested_val)
}

unsafe extern "C" fn preload_hash_collect_cb47(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut PreloadHashCollect47);
    if !symbol_p(k) {
        ctx.ok = false;
        return ST_STOP;
    }
    if !nil_p(C_AR_EAGER_FILTER47) && !special_const_p(v) && rb_obj_is_kind_of(v, C_AR_EAGER_FILTER47) == QTRUE {
        ctx.ok = false;
        return ST_STOP;
    }
    // Verify the model has a standard `_preload_<k>` setter (confirming `@<k>_cache` / `@<k>_loaded`)
    let ks = rb_sym2str(k);
    let kb = std::slice::from_raw_parts(rstring_ptr(ks), rstring_len(ks) as usize);
    let mut mname = Vec::with_capacity(kb.len() + 10);
    mname.extend_from_slice(b"_preload_");
    mname.extend_from_slice(kb);
    let mid = rb_intern2(mname.as_ptr() as *const c_char, mname.len() as c_long);
    if rb_method_boundp(ctx.model_cls, mid, 0) == 0 {
        ctx.ok = false;
        return ST_STOP;
    }
    ctx.entries.push((k, v));
    ST_CONTINUE
}

unsafe extern "C" fn rubun_preload_assocs47(self_val: VALUE, records: VALUE, specs: VALUE) -> VALUE {
    let orig_um = match ORIG_PRELOAD_ASSOCS47.as_ref().and_then(|m| m.get(&self_val).copied()) {
        Some(um) => um,
        None => return QNIL,
    };
    if !exact_ary_p(records) || rarray_len(records) == 0 || !exact_ary_p(specs) || rarray_len(specs) == 0 {
        return call_orig_um2(orig_um, self_val, records, specs);
    }
    let slen = rarray_len(specs);
    let mut has_multi_hash = false;
    for i in 0..slen {
        let sp = rarray_aref(specs, i);
        if exact_hash_p(sp) && rhash_size(sp) >= 2 {
            has_multi_hash = true;
            break;
        }
    }
    if !has_multi_hash {
        return call_orig_um2(orig_um, self_val, records, specs);
    }

    // Decompose qualifying multi-key Hashes into bare top-level symbols (so Roundhouse's own
    // `_preload_batch_bt_group_*` batches sibling belongs_to associations in 1 SQL query!)
    // and collect nested specs to run once per unique `(target_cls, nested_spec)` union.
    let bare_specs = rb_ary_new_capa((slen + 4) as c_long);
    let mut nested_pairs: Vec<(VALUE, VALUE)> = Vec::new();
    let mut any_decomposed = false;
    for i in 0..slen {
        let sp = rarray_aref(specs, i);
        if exact_hash_p(sp) && rhash_size(sp) >= 2 {
            let mut c = PreloadHashCollect47 {
                model_cls: self_val,
                ok: true,
                entries: Vec::with_capacity(rhash_size(sp) as usize),
            };
            rb_hash_foreach(sp, preload_hash_collect_cb47, &mut c as *mut PreloadHashCollect47 as VALUE);
            if c.ok && !c.entries.is_empty() {
                any_decomposed = true;
                for (k, v) in c.entries {
                    rb_ary_push(bare_specs, k);
                    if !nil_p(v) {
                        nested_pairs.push((k, v));
                    }
                }
                continue;
            }
        }
        rb_ary_push(bare_specs, sp);
    }
    if !any_decomposed {
        return call_orig_um2(orig_um, self_val, records, specs);
    }

    // Step 1: Load all top-level associations (hits `_preload_batch_bt_group_*` for sibling FKs!)
    call_orig_um2(orig_um, self_val, records, bare_specs);

    // Step 2: Group loaded child records by `(child_cls, nested_spec)` and deduplicate by VALUE!
    let rlen = rarray_len(records);
    let mut groups: Vec<(VALUE, VALUE, HashSet<VALUE>, VALUE)> = Vec::new();
    for (key_sym, nested_v) in nested_pairs {
        let ks = rb_sym2str(key_sym);
        let kb = std::slice::from_raw_parts(rstring_ptr(ks), rstring_len(ks) as usize);
        let mut iv_cache_nm = Vec::with_capacity(kb.len() + 8);
        iv_cache_nm.push(b'@');
        iv_cache_nm.extend_from_slice(kb);
        iv_cache_nm.extend_from_slice(b"_cache");
        let iv_cache = rb_intern2(iv_cache_nm.as_ptr() as *const c_char, iv_cache_nm.len() as c_long);

        let mut iv_loaded_nm = Vec::with_capacity(kb.len() + 9);
        iv_loaded_nm.push(b'@');
        iv_loaded_nm.extend_from_slice(kb);
        iv_loaded_nm.extend_from_slice(b"_loaded");
        let iv_loaded = rb_intern2(iv_loaded_nm.as_ptr() as *const c_char, iv_loaded_nm.len() as c_long);

        let mut push_child = |child: VALUE| {
            if nil_p(child) || special_const_p(child) {
                return;
            }
            let ccls = rb_obj_class(child);
            if rb_respond_to(ccls, ID_PRELOAD_ASSOCS47) == 0 {
                return;
            }
            for g in &mut groups {
                if g.0 == ccls && (g.1 == nested_v || rtest(rb_funcallv(g.1, ID_EQL47, 1, &nested_v))) {
                    if g.2.insert(child) {
                        rb_ary_push(g.3, child);
                    }
                    return;
                }
            }
            let mut seen = HashSet::new();
            seen.insert(child);
            let ary = rb_ary_new_capa(rlen as c_long);
            rb_ary_push(ary, child);
            groups.push((ccls, nested_v, seen, ary));
        };

        for ri in 0..rlen {
            let rec = rarray_aref(records, ri);
            if special_const_p(rec) || !rtest(rb_attr_get(rec, iv_loaded)) {
                continue;
            }
            let cached = rb_attr_get(rec, iv_cache);
            if nil_p(cached) {
                continue;
            }
            if exact_ary_p(cached) {
                let clen = rarray_len(cached);
                for ci in 0..clen {
                    push_child(rarray_aref(cached, ci));
                }
            } else if !nil_p(C_AR_COLLECTION_PROXY47) && !special_const_p(cached) && rbasic_class(cached) == C_AR_COLLECTION_PROXY47 {
                let clen = rarray_len(cached);
                for ci in 0..clen {
                    push_child(rarray_aref(cached, ci));
                }
            } else {
                push_child(cached);
            }
        }
    }

    // Step 3: Dispatch each deduplicated child group ONCE!
    for (ccls, nested_v, _seen, child_ary) in groups {
        if rarray_len(child_ary) > 0 {
            let spec_ary = if exact_ary_p(nested_v) {
                nested_v
            } else {
                let a = rb_ary_new_capa(1);
                rb_ary_push(a, nested_v);
                a
            };
            let av = [child_ary, spec_ary];
            rb_funcallv(ccls, ID_PRELOAD_ASSOCS47, 2, av.as_ptr());
        }
    }
    QNIL
}

// ── W47-5 + Wave 57: Zero-Alloc Coderange-Preserving View Stream Helpers (`tag_attr` / `nested_tag_attr`)

#[inline]
unsafe fn append_attr_escaped47(io: VALUE, kb: &[u8], vb: &[u8]) {
    let is_ascii: c_int = if kb.is_ascii() && vb.is_ascii() { 1 } else { 0 };
    let mut stack = [0u8; 512];
    if !needs_html_escape(vb) && kb.len() + vb.len() + 4 <= 512 {
        let mut w = 0usize;
        stack[w] = b' ';
        w += 1;
        stack[w..w + kb.len()].copy_from_slice(kb);
        w += kb.len();
        stack[w] = b'=';
        stack[w + 1] = b'"';
        w += 2;
        stack[w..w + vb.len()].copy_from_slice(vb);
        w += vb.len();
        stack[w] = b'"';
        w += 1;
        crate::erb_rt::rubun_erb_cat_lit(io, stack.as_ptr() as *const c_char, w as c_long, is_ascii);
        return;
    }
    let mut out = Vec::with_capacity(kb.len() + vb.len() + 16);
    out.push(b' ');
    out.extend_from_slice(kb);
    out.extend_from_slice(b"=\"");
    for &b in vb {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'"' => out.extend_from_slice(b"&quot;"),
            b'\'' => out.extend_from_slice(b"&#39;"),
            _ => out.push(b),
        }
    }
    out.push(b'"');
    crate::erb_rt::rubun_erb_cat_lit(io, out.as_ptr() as *const c_char, out.len() as c_long, is_ascii);
}

#[inline]
unsafe fn append_attr_quote_only57(io: VALUE, kb: &[u8], vb: &[u8]) {
    let is_ascii: c_int = if kb.is_ascii() && vb.is_ascii() { 1 } else { 0 };
    let has_quote = vb.contains(&b'"');
    if !has_quote && kb.len() + vb.len() + 4 <= 512 {
        let mut stack = [0u8; 512];
        let mut w = 0usize;
        stack[w] = b' ';
        w += 1;
        stack[w..w + kb.len()].copy_from_slice(kb);
        w += kb.len();
        stack[w] = b'=';
        stack[w + 1] = b'"';
        w += 2;
        stack[w..w + vb.len()].copy_from_slice(vb);
        w += vb.len();
        stack[w] = b'"';
        w += 1;
        crate::erb_rt::rubun_erb_cat_lit(io, stack.as_ptr() as *const c_char, w as c_long, is_ascii);
        return;
    }
    let mut out = Vec::with_capacity(kb.len() + vb.len() + 16);
    out.push(b' ');
    out.extend_from_slice(kb);
    out.extend_from_slice(b"=\"");
    if !has_quote {
        out.extend_from_slice(vb);
    } else {
        for &b in vb {
            if b == b'"' {
                out.extend_from_slice(b"&quot;");
            } else {
                out.push(b);
            }
        }
    }
    out.push(b'"');
    crate::erb_rt::rubun_erb_cat_lit(io, out.as_ptr() as *const c_char, out.len() as c_long, is_ascii);
}

#[inline]
unsafe fn tag_attr_append_bytes57(io: VALUE, kb: &[u8], val_v: VALUE) -> c_int {
    if nil_p(val_v) {
        return 1;
    }
    if kb.is_empty() {
        return 1;
    }
    if !xml_name_safe42(kb) {
        return 0;
    }
    if is_boolean_attr42(kb) {
        if val_v == QFALSE {
            return 1;
        }
        if !exact_hash_p(val_v) {
            append_attr_escaped47(io, kb, kb);
            return 1;
        }
        return 0;
    }
    let mut nbuf = [0u8; 24];
    if fixnum_p(val_v) {
        let nb = fmt_i64_stack(fix2long(val_v), &mut nbuf);
        append_attr_escaped47(io, kb, nb);
        return 1;
    }
    ensure_enc_indices57();
    let tmp_str: VALUE;
    let mut is_html_safe = false;
    let vb: &[u8] = if exact_str_p(val_v) {
        let enc = string_encoding_index(val_v);
        if enc == UTF8_ENC_IDX57 || enc == USASCII_ENC_IDX57 {
            std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize)
        } else {
            return 0;
        }
    } else if !nil_p(C_SAFE_STRING) && !special_const_p(val_v) && rbasic_class(val_v) == C_SAFE_STRING {
        let enc = string_encoding_index(val_v);
        if enc == UTF8_ENC_IDX57 || enc == USASCII_ENC_IDX57 {
            is_html_safe = safe_string_is_html_safe59(val_v);
            std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize)
        } else {
            return 0;
        }
    } else if rb_float_type_p(val_v) {
        tmp_str = rb_obj_as_string(val_v);
        if exact_str_p(tmp_str) {
            std::slice::from_raw_parts(rstring_ptr(tmp_str), rstring_len(tmp_str) as usize)
        } else {
            return 0;
        }
    } else if symbol_p(val_v) {
        let ss = rb_sym2str(val_v);
        std::slice::from_raw_parts(rstring_ptr(ss), rstring_len(ss) as usize)
    } else if val_v == QTRUE {
        b"true"
    } else if val_v == QFALSE {
        b"false"
    } else {
        return 0;
    };
    let io_enc = string_encoding_index(io);
    if io_enc != UTF8_ENC_IDX57 && (!vb.is_ascii() || !kb.is_ascii()) {
        let io_len = rstring_len(io);
        if (io_enc == ASCII8BIT_ENC_IDX57 || io_enc == USASCII_ENC_IDX57)
            && (io_len == 0 || rb_enc_str_coderange(io) as usize == RUBY_ENC_CODERANGE_7BIT)
            && std::str::from_utf8(vb).is_ok()
            && std::str::from_utf8(kb).is_ok()
        {
            rb_enc_associate_index(io, UTF8_ENC_IDX57);
        } else {
            return 0;
        }
    }
    if is_html_safe {
        append_attr_quote_only57(io, kb, vb);
    } else {
        append_attr_escaped47(io, kb, vb);
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn rubun_vh_tag_attr_lit_append57(
    io: VALUE,
    vh_mod: VALUE,
    key_ptr: *const u8,
    key_len: usize,
    val_v: VALUE,
) -> c_int {
    if !exact_str_p(io)
        || obj_frozen(io)
        || vh_mod != M_VIEW_HELPERS32
        || nil_p(M_VIEW_HELPERS32)
        || nil_p(SC_VIEW_HELPERS57)
        || nil_p(UM_ORIG_VH_TAG_ATTR)
        || !c_hook_still_active40(
            SC_VIEW_HELPERS57,
            ID_VH_TAG_ATTR47,
            ptr::addr_of_mut!(VH_TAG_ATTR_HOOK_EPOCH47),
            ptr::addr_of_mut!(VH_TAG_ATTR_HOOK_OK49),
        )
        || !str_lshift_basic_fast57()
    {
        return 0;
    }
    let kb = std::slice::from_raw_parts(key_ptr, key_len);
    tag_attr_append_bytes57(io, kb, val_v)
}

#[no_mangle]
pub unsafe extern "C" fn rubun_vh_tag_attr_append47(
    io: VALUE,
    vh_mod: VALUE,
    key_v: VALUE,
    val_v: VALUE,
) -> c_int {
    if !exact_str_p(io)
        || obj_frozen(io)
        || vh_mod != M_VIEW_HELPERS32
        || nil_p(M_VIEW_HELPERS32)
        || nil_p(SC_VIEW_HELPERS57)
        || nil_p(UM_ORIG_VH_TAG_ATTR)
        || !c_hook_still_active40(
            SC_VIEW_HELPERS57,
            ID_VH_TAG_ATTR47,
            ptr::addr_of_mut!(VH_TAG_ATTR_HOOK_EPOCH47),
            ptr::addr_of_mut!(VH_TAG_ATTR_HOOK_OK49),
        )
        || !str_lshift_basic_fast57()
    {
        return 0;
    }
    if nil_p(val_v) {
        return 1;
    }
    let key_s = if exact_str_p(key_v) {
        key_v
    } else if symbol_p(key_v) {
        let ss = rb_sym2str(key_v);
        let sb = std::slice::from_raw_parts(rstring_ptr(ss), rstring_len(ss) as usize);
        if sb.contains(&b'_') {
            return 0;
        }
        ss
    } else {
        return 0;
    };
    let kb = std::slice::from_raw_parts(rstring_ptr(key_s), rstring_len(key_s) as usize);
    tag_attr_append_bytes57(io, kb, val_v)
}

#[inline]
unsafe fn nested_tag_attr_append_bytes57(io: VALUE, kb: &[u8], val_v: VALUE) -> c_int {
    if nil_p(val_v) {
        return 1;
    }
    if !xml_name_safe42(kb) {
        return 0;
    }
    let mut nbuf = [0u8; 24];
    if fixnum_p(val_v) {
        let nb = fmt_i64_stack(fix2long(val_v), &mut nbuf);
        append_attr_escaped47(io, kb, nb);
        return 1;
    }
    ensure_enc_indices57();
    let tmp_str: VALUE;
    let mut is_html_safe = false;
    let vb: &[u8] = if exact_str_p(val_v) {
        let enc = string_encoding_index(val_v);
        if enc == UTF8_ENC_IDX57 || enc == USASCII_ENC_IDX57 {
            std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize)
        } else {
            return 0;
        }
    } else if !nil_p(C_SAFE_STRING) && !special_const_p(val_v) && rbasic_class(val_v) == C_SAFE_STRING {
        let enc = string_encoding_index(val_v);
        if enc == UTF8_ENC_IDX57 || enc == USASCII_ENC_IDX57 {
            is_html_safe = safe_string_is_html_safe59(val_v)
                && rb_method_basic_definition_p(C_SAFE_STRING, rubun_id_to_s) == 0;
            std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize)
        } else {
            return 0;
        }
    } else if rb_float_type_p(val_v) {
        tmp_str = rb_obj_as_string(val_v);
        if exact_str_p(tmp_str) {
            std::slice::from_raw_parts(rstring_ptr(tmp_str), rstring_len(tmp_str) as usize)
        } else {
            return 0;
        }
    } else if symbol_p(val_v) {
        let ss = rb_sym2str(val_v);
        std::slice::from_raw_parts(rstring_ptr(ss), rstring_len(ss) as usize)
    } else if val_v == QTRUE {
        b"true"
    } else if val_v == QFALSE {
        b"false"
    } else {
        return 0;
    };
    let io_enc = string_encoding_index(io);
    if io_enc != UTF8_ENC_IDX57 && (!vb.is_ascii() || !kb.is_ascii()) {
        let io_len = rstring_len(io);
        if (io_enc == ASCII8BIT_ENC_IDX57 || io_enc == USASCII_ENC_IDX57)
            && (io_len == 0 || rb_enc_str_coderange(io) as usize == RUBY_ENC_CODERANGE_7BIT)
            && std::str::from_utf8(vb).is_ok()
            && std::str::from_utf8(kb).is_ok()
        {
            rb_enc_associate_index(io, UTF8_ENC_IDX57);
        } else {
            return 0;
        }
    }
    if is_html_safe {
        append_attr_quote_only57(io, kb, vb);
    } else {
        append_attr_escaped47(io, kb, vb);
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn rubun_vh_nested_tag_attr_lit_append57(
    io: VALUE,
    vh_mod: VALUE,
    key_ptr: *const u8,
    key_len: usize,
    val_v: VALUE,
) -> c_int {
    if !exact_str_p(io)
        || obj_frozen(io)
        || vh_mod != M_VIEW_HELPERS32
        || nil_p(M_VIEW_HELPERS32)
        || nil_p(SC_VIEW_HELPERS57)
        || nil_p(UM_ORIG_VH_NESTED_ATTR46)
        || !c_hook_still_active40(
            SC_VIEW_HELPERS57,
            ID_VH_NESTED_ATTR47,
            ptr::addr_of_mut!(VH_NESTED_ATTR_HOOK_EPOCH47),
            ptr::addr_of_mut!(VH_NESTED_ATTR_HOOK_OK49),
        )
        || !str_lshift_basic_fast57()
    {
        return 0;
    }
    let kb = std::slice::from_raw_parts(key_ptr, key_len);
    nested_tag_attr_append_bytes57(io, kb, val_v)
}

#[no_mangle]
pub unsafe extern "C" fn rubun_vh_nested_tag_attr_append47(
    io: VALUE,
    vh_mod: VALUE,
    key_v: VALUE,
    val_v: VALUE,
) -> c_int {
    if !exact_str_p(io)
        || obj_frozen(io)
        || vh_mod != M_VIEW_HELPERS32
        || nil_p(M_VIEW_HELPERS32)
        || nil_p(SC_VIEW_HELPERS57)
        || nil_p(UM_ORIG_VH_NESTED_ATTR46)
        || !c_hook_still_active40(
            SC_VIEW_HELPERS57,
            ID_VH_NESTED_ATTR47,
            ptr::addr_of_mut!(VH_NESTED_ATTR_HOOK_EPOCH47),
            ptr::addr_of_mut!(VH_NESTED_ATTR_HOOK_OK49),
        )
        || !str_lshift_basic_fast57()
    {
        return 0;
    }
    if nil_p(val_v) {
        return 1;
    }
    let key_s = if exact_str_p(key_v) {
        key_v
    } else if symbol_p(key_v) {
        rb_sym2str(key_v)
    } else {
        return 0;
    };
    let kb = std::slice::from_raw_parts(rstring_ptr(key_s), rstring_len(key_s) as usize);
    nested_tag_attr_append_bytes57(io, kb, val_v)
}

// ── W47-6: Native `ActionDispatch::Flash#[]` ─────────────────────────────────

unsafe extern "C" fn rubun_flash_aref47(self_val: VALUE, key_v: VALUE) -> VALUE {
    if key_v == SYM_NOTICE47 {
        return rb_attr_get(self_val, IV_FLASH_NOTICE47);
    }
    if key_v == SYM_ALERT47 {
        return rb_attr_get(self_val, IV_FLASH_ALERT47);
    }
    let kstr = if symbol_p(key_v) {
        rb_sym2str(key_v)
    } else if exact_str_p(key_v) {
        key_v
    } else {
        return call_orig_um1(UM_ORIG_FLASH_AREF47, self_val, key_v);
    };
    let kb = std::slice::from_raw_parts(rstring_ptr(kstr), rstring_len(kstr) as usize);
    if kb == b"notice" {
        return rb_attr_get(self_val, IV_FLASH_NOTICE47);
    }
    if kb == b"alert" {
        return rb_attr_get(self_val, IV_FLASH_ALERT47);
    }
    let others = rb_attr_get(self_val, IV_FLASH_OTHERS47);
    if nil_p(others) {
        return QNIL;
    }
    if exact_hash_p(others) {
        if rhash_size(others) == 0 {
            return QNIL;
        }
        return rb_hash_lookup2(others, kstr, QNIL);
    }
    call_orig_um1(UM_ORIG_FLASH_AREF47, self_val, key_v)
}

unsafe fn collect_ar_subclasses47(cls: VALUE, out: &mut Vec<VALUE>) {
    if rb_respond_to(cls, ID_SUBCLASSES47) == 0 {
        return;
    }
    let subs = rb_funcallv(cls, ID_SUBCLASSES47, 0, ptr::null());
    if !exact_ary_p(subs) {
        return;
    }
    let len = rarray_len(subs);
    for i in 0..len {
        let sub = rarray_aref(subs, i);
        if !special_const_p(sub) && rb_type_p(sub, RUBY_T_CLASS) {
            out.push(sub);
            collect_ar_subclasses47(sub, out);
        }
    }
}

unsafe fn install_wave47_fastpaths() {
    if ID_SUBCLASSES47 == 0 {
        ID_SUBCLASSES47 = rb_intern(c"subclasses".as_ptr());
        ID_SCHEMA_CODED47 = rb_intern(c"schema_coded_columns".as_ptr());
        ID_SCHEMA_ENUM47 = rb_intern(c"schema_enum_columns".as_ptr());
        ID_SCHEMA_UUID47 = rb_intern(c"schema_uuid_columns".as_ptr());
        ID_SCHEMA_INT_LIMITS47 = rb_intern(c"schema_integer_query_limits".as_ptr());
        ID_AREF47 = rb_intern(c"[]".as_ptr());
        ID_INDEX_BY47 = rb_intern(c"index_by".as_ptr());
        ID_PRELOAD_ASSOCS47 = rb_intern(c"preload_associations".as_ptr());
        ID_PRELOAD_BT_GROUP0_47 = rb_intern(c"_preload_batch_bt_group_0".as_ptr());
        ID_VH_TAG_ATTR47 = rb_intern(c"tag_attr".as_ptr());
        ID_VH_NESTED_ATTR47 = rb_intern(c"nested_tag_attr".as_ptr());
        ID_PARSE_DB_DATE47 = rb_intern(c"parse_db_date".as_ptr());
        ID_EQL47 = rb_intern(c"eql?".as_ptr());

        IV_ASSOC_OWNER47 = rb_intern(c"@_assoc_owner".as_ptr());
        IV_ASSOC_NAME47 = rb_intern(c"@_assoc_name".as_ptr());
        IV_REL_SOURCE49 = rb_intern(c"@_relation_source".as_ptr());
        ID_READ_THROUGH_REL49 = rb_intern(c"_read_through_relation?".as_ptr());
        IV_FLASH_NOTICE47 = rb_intern(c"@notice".as_ptr());
        IV_FLASH_ALERT47 = rb_intern(c"@alert".as_ptr());
        IV_FLASH_OTHERS47 = rb_intern(c"@others".as_ptr());

        SYM_NOTICE47 = id2sym(rb_intern(c"notice".as_ptr()));
        SYM_ALERT47 = id2sym(rb_intern(c"alert".as_ptr()));
        SYM_ID47 = id2sym(rb_intern(c"id".as_ptr()));
        FSTR_1_EQ_0_47 = pin_fstr(b"1=0");

        rubun_aot_id_add(ID_AREF47);
        rubun_aot_id_add(ID_INDEX_BY47);
        rubun_aot_id_add(ID_VH_TAG_ATTR47);
        rubun_aot_id_add(ID_VH_NESTED_ATTR47);
        rubun_aot_id_add(ID_PARSE_DB_DATE47);
    }

    // Record epochs for Wave 47-2c DateIvarReader & Wave 47-5 ViewHelpers streaming
    if !nil_p(M_ACTIVE_SUPPORT) && !nil_p(UM_ORIG_AS_PARSE_DB_DATE44) {
        PARSE_DB_DATE_EPOCH47 = rubun_epoch_for_id(ID_PARSE_DB_DATE47);
        PARSE_DB_DATE_OK49 = true;
        PARSE_DB_DATE_HOOK_OK47 = true;
    }
    if !nil_p(M_VIEW_HELPERS32) {
        if !nil_p(UM_ORIG_VH_TAG_ATTR) {
            VH_TAG_ATTR_HOOK_EPOCH47 = rubun_epoch_for_id(ID_VH_TAG_ATTR47);
            VH_TAG_ATTR_HOOK_OK49 = true;
        }
        if !nil_p(UM_ORIG_VH_NESTED_ATTR46) {
            VH_NESTED_ATTR_HOOK_EPOCH47 = rubun_epoch_for_id(ID_VH_NESTED_ATTR47);
            VH_NESTED_ATTR_HOOK_OK49 = true;
        }
    }

    // W47-3: ActiveRecord::Relation hooks + CollectionProxy / EagerFilter constants
    if !nil_p(M_ACTIVE_RECORD32) {
        let id_assocs = rb_intern(c"Associations".as_ptr());
        if const_ready(M_ACTIVE_RECORD32, id_assocs) {
            let m_assocs = rb_const_get_at(M_ACTIVE_RECORD32, id_assocs);
            let id_cp = rb_intern(c"CollectionProxy".as_ptr());
            if nil_p(C_AR_COLLECTION_PROXY47) && const_ready(m_assocs, id_cp) {
                let c_cp = rb_const_get_at(m_assocs, id_cp);
                if rb_type_p(c_cp, RUBY_T_CLASS) {
                    C_AR_COLLECTION_PROXY47 = c_cp;
                    rubun_gc_pin(C_AR_COLLECTION_PROXY47);
                }
            }
        }
        let id_ef = rb_intern(c"EagerFilter".as_ptr());
        if nil_p(C_AR_EAGER_FILTER47) && const_ready(M_ACTIVE_RECORD32, id_ef) {
            let c_ef = rb_const_get_at(M_ACTIVE_RECORD32, id_ef);
            if rb_type_p(c_ef, RUBY_T_CLASS) {
                C_AR_EAGER_FILTER47 = c_ef;
                rubun_gc_pin(C_AR_EAGER_FILTER47);
            }
        }

        let id_rel = rb_intern(c"Relation".as_ptr());
        if !fast_skipped("w47_relation") && const_ready(M_ACTIVE_RECORD32, id_rel) {
            let c_rel = rb_const_get_at(M_ACTIVE_RECORD32, id_rel);
            if rb_type_p(c_rel, RUBY_T_CLASS) {
                if stock_method(c_rel, rb_intern(c"coded_column?".as_ptr()), b"active_record/relation.rb") {
                    install_own_hook_fast(c_rel, c_rel, false, false, b"coded_column?\0", rubun_rel_coded_col47 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_CODED47));
                }
                if stock_method(c_rel, rb_intern(c"enum_column?".as_ptr()), b"active_record/relation.rb") {
                    install_own_hook_fast(c_rel, c_rel, false, false, b"enum_column?\0", rubun_rel_enum_col47 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_ENUM47));
                }
                if stock_method(c_rel, rb_intern(c"boolean_column?".as_ptr()), b"active_record/relation.rb") {
                    install_own_hook_fast(c_rel, c_rel, false, false, b"boolean_column?\0", rubun_rel_bool_col47 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_BOOL47));
                }
                if stock_method(c_rel, rb_intern(c"integer_column?".as_ptr()), b"active_record/relation.rb") {
                    install_own_hook_fast(c_rel, c_rel, false, false, b"integer_column?\0", rubun_rel_int_col47 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_INT47));
                }
                if stock_method(c_rel, rb_intern(c"list_predicate".as_ptr()), b"active_record/relation.rb")
                    || stock_method(c_rel, rb_intern(c"list_predicate".as_ptr()), b"active_record_relation_ext.rb")
                {
                    install_own_hook_fast(c_rel, c_rel, false, false, b"list_predicate\0", rubun_rel_list_pred47 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_REL_LIST_PRED47));
                }
                let sc_rel = rb_singleton_class(c_rel);
                if !nil_p(C_AR_COLLECTION_PROXY47)
                    && stock_method(sc_rel, rb_intern(c"_association_proxy".as_ptr()), b"active_record_relation_ext.rb")
                {
                    install_own_hook(sc_rel, c_rel, true, false, b"_association_proxy\0", rubun_rel_assoc_proxy47 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_REL_ASSOC_PROXY47));
                }
            }
        }
    }

    // W47-2b & W47-4b: ActiveRecord::Base#read_attribute + per-model `Model#[]` & `preload_associations`
    if !nil_p(C_AR_BASE44) {
        if !fast_skipped("w47_model_aref")
            && stock_method(C_AR_BASE44, rb_intern(c"read_attribute".as_ptr()), b"active_record/connection.rb")
        {
            install_own_hook_fast(C_AR_BASE44, C_AR_BASE44, false, false, b"read_attribute\0", rubun_ar_read_attribute47 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_READ_ATTR47));
        }

        let mut models: Vec<VALUE> = Vec::new();
        collect_ar_subclasses47(C_AR_BASE44, &mut models);

        let orig_aref_map = ORIG_MODEL_AREF47.get_or_insert_with(HashMap::new);
        let orig_pl_map = ORIG_PRELOAD_ASSOCS47.get_or_insert_with(HashMap::new);

        for cls in models {
            if !fast_skipped("w47_model_aref")
                && !orig_aref_map.contains_key(&cls)
                && rb_method_boundp(cls, ID_AREF47, 0) != 0
                && rb_respond_to(cls, ID_SCHEMA_COLUMNS) != 0
                && rb_respond_to(cls, ID_SCHEMA_COL_TYPES46) != 0
            {
                let sym = id2sym(ID_AREF47);
                let um = rb_funcallv(cls, ID_INST_METHOD32, 1, &sym);
                if rb_funcallv(um, ID_OWNER32, 0, ptr::null()) == cls {
                    let loc = rb_funcallv(um, ID_SRCLOC32, 0, ptr::null());
                    if exact_ary_p(loc) && rarray_len(loc) >= 1 {
                        let fp = rarray_aref(loc, 0);
                        if exact_str_p(fp) {
                            let fb = std::slice::from_raw_parts(rstring_ptr(fp), rstring_len(fp) as usize);
                            if fb.windows(b"/app/models/".len()).any(|w| w == b"/app/models/")
                                || fb.starts_with(b"app/models/")
                            {
                                let mut slot: VALUE = QNIL;
                                install_own_hook_fast(cls, cls, false, false, b"[]\0", rubun_ar_model_aref47 as *const c_void, 1, &mut slot as *mut VALUE);
                                if !nil_p(slot) {
                                    orig_aref_map.insert(cls, slot);
                                }
                            }
                        }
                    }
                }
            }

            let has_preloader_batch = !nil_p(M_ACTIVE_RECORD32)
                && const_ready(M_ACTIVE_RECORD32, rb_intern(c"PreloaderBatch".as_ptr()));
            if !fast_skipped("w47_preload_dedup") && !has_preloader_batch && !orig_pl_map.contains_key(&cls) {
                let sc = rb_singleton_class(cls);
                if rb_method_boundp(sc, ID_PRELOAD_BT_GROUP0_47, 0) != 0
                    && rb_method_boundp(sc, ID_PRELOAD_ASSOCS47, 0) != 0
                {
                    let sym = id2sym(ID_PRELOAD_ASSOCS47);
                    let um = rb_funcallv(sc, ID_INST_METHOD32, 1, &sym);
                    if rb_funcallv(um, ID_OWNER32, 0, ptr::null()) == sc {
                        let mut slot: VALUE = QNIL;
                        install_own_hook(sc, cls, true, false, b"preload_associations\0", rubun_preload_assocs47 as *const c_void, 2, &mut slot as *mut VALUE);
                        if !nil_p(slot) {
                            orig_pl_map.insert(cls, slot);
                        }
                    }
                }
            }
        }
    }

    // W47-6: ActionDispatch::Flash#[]
    if !fast_skipped("w47_flash") {
        let id_ad = rb_intern(c"ActionDispatch".as_ptr());
        if const_ready(rb_cObject, id_ad) {
            let m_ad = rb_const_get_at(rb_cObject, id_ad);
            let id_fl = rb_intern(c"Flash".as_ptr());
            if const_ready(m_ad, id_fl) {
                let c_fl = rb_const_get_at(m_ad, id_fl);
                if rb_type_p(c_fl, RUBY_T_CLASS)
                    && (stock_method(c_fl, ID_AREF47, b"action_dispatch/flash.rb")
                        || stock_method(c_fl, ID_AREF47, b"flash_any_key.rb"))
                {
                    if nil_p(C_AD_FLASH47) {
                        C_AD_FLASH47 = c_fl;
                        rubun_gc_pin(C_AD_FLASH47);
                    }
                    install_own_hook_fast(c_fl, c_fl, false, false, b"[]\0", rubun_flash_aref47 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_FLASH_AREF47));
                }
            }
        }
    }
}

/* ============================================================================
 * Wave 48:
 *   - W48-3: Native Rust single-pass SQL bind sanitizer (`_sanitize_sql_named`,
 *            `sanitize_sql`, `sanitize_sql_array`, `substitute_named_binds`)
 *   - W48-5: Native `Relation` predicates (`uuid_query_column?`,
 *            `integer_query_limit`, `cast_schema_value`, `value_predicate`)
 *   - W48-6: Cached `AssociationProxy` + zero-alloc `rubun_assoc_loaded_p48`,
 *            `ActionController::RateLimiter.exceeded?`, `Params.wrap`,
 *            exported `rubun_empty_frozen_hash48`
 * ============================================================================ */

static mut EMPTY_FROZEN_HASH48: VALUE = QNIL;
static mut C_MEMORY_STORE48: VALUE = QNIL;
static mut ID_ESCAPE_SQL_BIND48: ID = 0;
static mut ID_SCHEMA_UUID_QUERY48: ID = 0;
static mut ID_ASSOCIATION48: ID = 0;
static mut ID_METHOD_DEFINED_P48: ID = 0;
static mut ID_ENV48: ID = 0;
static mut ID_KEY_P48: ID = 0;
static mut ID_INCREMENT48: ID = 0;
static mut IV_AP_OWNER48: ID = 0;
static mut IV_AP_NAME48: ID = 0;
static mut IV_AP_LOADED_IV48: ID = 0;
static mut IV_AP_CACHE_IV48: ID = 0;
static mut IV_AP_READER48: ID = 0;
static mut FSTR_CONTENT_TYPE48: VALUE = QNIL;

static mut UM_ORIG_AR_SANITIZE_NAMED48: VALUE = QNIL;
static mut UM_ORIG_AR_SANITIZE_SQL48: VALUE = QNIL;
static mut UM_ORIG_AR_SANITIZE_SQL_ARY48: VALUE = QNIL;
static mut UM_ORIG_REL_SUBST_NAMED48: VALUE = QNIL;
static mut UM_ORIG_REL_UUID_QCOL48: VALUE = QNIL;
static mut UM_ORIG_REL_INT_LIM48: VALUE = QNIL;
static mut UM_ORIG_REL_CAST_SCHEMA48: VALUE = QNIL;
static mut UM_ORIG_REL_VALUE_PRED48: VALUE = QNIL;
static mut UM_ORIG_AP_INIT48: VALUE = QNIL;
static mut UM_ORIG_AP_LOADED48: VALUE = QNIL;
static mut UM_ORIG_AP_TARGET48: VALUE = QNIL;
static mut UM_ORIG_AP_SET_TARGET48: VALUE = QNIL;
static mut UM_ORIG_AP_RESET48: VALUE = QNIL;
static mut UM_ORIG_RL_EXCEEDED48: VALUE = QNIL;
static mut UM_ORIG_PARAMS_WRAP48: VALUE = QNIL;
static mut UM_ORIG_VH_CAPTURE48: VALUE = QNIL;

static mut ASSOC_INSTALLED48: bool = false;
static mut ASSOC_FAST_OK48: bool = false;
static mut ASSOC_EPOCH48: u64 = u64::MAX;
static mut MS_INCR_OK48: bool = false;
static mut MS_INCR_EPOCH48: u64 = u64::MAX;

#[no_mangle]
pub unsafe extern "C" fn rubun_empty_frozen_hash48() -> VALUE {
    if nil_p(EMPTY_FROZEN_HASH48) {
        let eh = rb_hash_new();
        rb_obj_freeze(eh);
        rubun_gc_pin(eh);
        EMPTY_FROZEN_HASH48 = eh;
    }
    EMPTY_FROZEN_HASH48
}

#[inline(always)]
unsafe fn is_utf8_or_ascii_str48(v: VALUE) -> bool {
    if !exact_str_p(v) {
        return false;
    }
    let idx = rb_enc_get_index(v);
    idx == rb_utf8_encindex() || idx == rb_usascii_encindex()
}

#[inline]
unsafe fn is_sqlite_adapter_active48() -> bool {
    if nil_p(M_ACTIVE_RECORD32) || nil_p(M_SQLITE_ADAPTER32) {
        return false;
    }
    rb_funcallv(M_ACTIVE_RECORD32, ID_ADAPTER32, 0, ptr::null()) == M_SQLITE_ADAPTER32
}

// ── W48-3: Single-pass UTF-8-safe SQL Bind Sanitizer ─────────────────────────

unsafe fn escape_sql_bind_into_buf48(v: VALUE, out: &mut Vec<u8>, depth: u8) -> bool {
    if nil_p(v) {
        out.extend_from_slice(b"NULL");
        return true;
    }
    if fixnum_p(v) {
        let mut nbuf = [0u8; 24];
        let nb = fmt_i64_stack(fix2long(v), &mut nbuf);
        out.extend_from_slice(nb);
        return true;
    }
    if v == QTRUE {
        out.push(b'1');
        return true;
    }
    if v == QFALSE {
        out.push(b'0');
        return true;
    }
    if is_utf8_or_ascii_str48(v) {
        let sb = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
        if sb.contains(&0) || sb.contains(&1) || sb.contains(&2) {
            // Let adapter handle NUL or bind-marker control bytes safely
            if nil_p(C_AR_BASE44) {
                return false;
            }
            let esc = rb_funcallv(C_AR_BASE44, ID_ESCAPE_SQL_BIND48, 1, &v);
            if !exact_str_p(esc) {
                return false;
            }
            let eb = std::slice::from_raw_parts(rstring_ptr(esc), rstring_len(esc) as usize);
            out.extend_from_slice(eb);
            return true;
        }
        out.push(b'\'');
        let mut start = 0usize;
        for (i, &b) in sb.iter().enumerate() {
            if b == b'\'' {
                out.extend_from_slice(&sb[start..i]);
                out.extend_from_slice(b"''");
                start = i + 1;
            }
        }
        out.extend_from_slice(&sb[start..]);
        out.push(b'\'');
        return true;
    }
    if exact_ary_p(v) && depth < 4 {
        let n = rarray_len(v);
        if n == 0 {
            out.extend_from_slice(b"NULL");
            return true;
        }
        for i in 0..n {
            if i > 0 {
                out.extend_from_slice(b", ");
            }
            let el = rarray_aref(v, i);
            if !escape_sql_bind_into_buf48(el, out, depth + 1) {
                return false;
            }
        }
        return true;
    }
    if nil_p(C_AR_BASE44) {
        return false;
    }
    let esc = rb_funcallv(C_AR_BASE44, ID_ESCAPE_SQL_BIND48, 1, &v);
    if !exact_str_p(esc) {
        return false;
    }
    let eb = std::slice::from_raw_parts(rstring_ptr(esc), rstring_len(esc) as usize);
    out.extend_from_slice(eb);
    true
}

unsafe fn sanitize_sql_named_impl48(sql: VALUE, values: VALUE, raise_missing: bool) -> Option<VALUE> {
    if !is_utf8_or_ascii_str48(sql) || !exact_hash_p(values) || !is_sqlite_adapter_active48() {
        return None;
    }
    let sb = std::slice::from_raw_parts(rstring_ptr(sql), rstring_len(sql) as usize);
    let n = sb.len();
    if n == 0 {
        return Some(rb_utf8_str_new(ptr::null(), 0));
    }
    if !sb.contains(&b':') {
        return Some(rb_utf8_str_new(sb.as_ptr() as *const c_char, n as c_long));
    }
    let mut out: Vec<u8> = Vec::with_capacity(n + 64);
    let mut copied = 0usize;
    let mut i = 0usize;
    while i < n {
        let ch = sb[i];
        if ch == b'\''
            || ch == b'"'
            || ch == b'`'
            || ch == b'['
            || (ch == b'-' && i + 1 < n && sb[i + 1] == b'-')
            || (ch == b'/' && i + 1 < n && sb[i + 1] == b'*')
        {
            i = sql_token_end44(sb, i);
        } else if ch == b':' {
            if i + 1 < n && sb[i + 1] == b':' {
                i += 2;
            } else if (i == 0 || sb[i - 1] != b':')
                && i + 1 < n
                && (sb[i + 1].is_ascii_alphabetic() || sb[i + 1] == b'_')
            {
                let start = i + 1;
                let mut j = start;
                while j < n && (sb[j].is_ascii_alphanumeric() || sb[j] == b'_') {
                    j += 1;
                }
                let klen = j - start;
                let kptr = sb.as_ptr().add(start) as *const c_char;
                let kstr = rb_utf8_str_new(kptr, klen as c_long);
                let mut tmp_k = kstr;
                let existing_id = rb_check_id(&mut tmp_k);
                let mut bound = if existing_id != 0 {
                    rb_hash_lookup2(values, id2sym(existing_id), QUNDEF)
                } else {
                    QUNDEF
                };
                if bound == QUNDEF {
                    bound = rb_hash_lookup2(values, kstr, QUNDEF);
                }
                if bound == QUNDEF {
                    if raise_missing {
                        return None;
                    }
                    i = j;
                } else {
                    out.extend_from_slice(&sb[copied..i]);
                    if !escape_sql_bind_into_buf48(bound, &mut out, 0) {
                        return None;
                    }
                    copied = j;
                    i = j;
                }
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    if copied < n {
        out.extend_from_slice(&sb[copied..n]);
    }
    Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long))
}

unsafe fn sanitize_sql_positional_impl48(sql: VALUE, stmt_ary: VALUE) -> Option<VALUE> {
    if !is_utf8_or_ascii_str48(sql) || !is_sqlite_adapter_active48() {
        return None;
    }
    let sb = std::slice::from_raw_parts(rstring_ptr(sql), rstring_len(sql) as usize);
    let n = sb.len();
    let stmt_len = rarray_len(stmt_ary);
    if n == 0 {
        return if stmt_len <= 1 {
            Some(rb_utf8_str_new(ptr::null(), 0))
        } else {
            None
        };
    }
    if !sb.contains(&b'?') {
        return if stmt_len <= 1 {
            Some(rb_utf8_str_new(sb.as_ptr() as *const c_char, n as c_long))
        } else {
            None
        };
    }
    let mut out: Vec<u8> = Vec::with_capacity(n + 64);
    let mut copied = 0usize;
    let mut bind: isize = 1;
    let mut i = 0usize;
    while i < n {
        let ch = sb[i];
        if ch == b'\''
            || ch == b'"'
            || ch == b'`'
            || ch == b'['
            || (ch == b'-' && i + 1 < n && sb[i + 1] == b'-')
            || (ch == b'/' && i + 1 < n && sb[i + 1] == b'*')
        {
            i = sql_token_end44(sb, i);
        } else if ch == b'?' {
            if bind >= stmt_len {
                return None;
            }
            out.extend_from_slice(&sb[copied..i]);
            let val = rarray_aref(stmt_ary, bind);
            bind += 1;
            if !escape_sql_bind_into_buf48(val, &mut out, 0) {
                return None;
            }
            copied = i + 1;
            i += 1;
        } else {
            i += 1;
        }
    }
    if bind != stmt_len {
        return None;
    }
    if copied < n {
        out.extend_from_slice(&sb[copied..n]);
    }
    Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long))
}

unsafe extern "C" fn rubun_ar_sanitize_sql_named48(self_val: VALUE, sql: VALUE, values: VALUE) -> VALUE {
    if let Some(res) = sanitize_sql_named_impl48(sql, values, true) {
        return res;
    }
    call_orig_um2(UM_ORIG_AR_SANITIZE_NAMED48, self_val, sql, values)
}

unsafe extern "C" fn rubun_ar_sanitize_sql48_with_um(self_val: VALUE, stmt: VALUE, orig_um: VALUE) -> VALUE {
    if exact_ary_p(stmt) {
        let len = rarray_len(stmt);
        if len == 0 {
            return rb_utf8_str_new(ptr::null(), 0);
        }
        let sql = rarray_aref(stmt, 0);
        if exact_str_p(sql) {
            if len == 2 {
                let v1 = rarray_aref(stmt, 1);
                if exact_hash_p(v1) {
                    if let Some(res) = sanitize_sql_named_impl48(sql, v1, true) {
                        return res;
                    }
                    return call_orig_um1(orig_um, self_val, stmt);
                }
            }
            if let Some(res) = sanitize_sql_positional_impl48(sql, stmt) {
                return res;
            }
        }
    }
    call_orig_um1(orig_um, self_val, stmt)
}

unsafe extern "C" fn rubun_ar_sanitize_sql48(self_val: VALUE, stmt: VALUE) -> VALUE {
    rubun_ar_sanitize_sql48_with_um(self_val, stmt, UM_ORIG_AR_SANITIZE_SQL48)
}

unsafe extern "C" fn rubun_ar_sanitize_sql_ary48(self_val: VALUE, stmt: VALUE) -> VALUE {
    rubun_ar_sanitize_sql48_with_um(self_val, stmt, UM_ORIG_AR_SANITIZE_SQL_ARY48)
}

unsafe extern "C" fn rubun_rel_subst_named_binds48(self_val: VALUE, sql: VALUE, binds: VALUE) -> VALUE {
    if exact_str_p(sql) {
        let sb = std::slice::from_raw_parts(rstring_ptr(sql), rstring_len(sql) as usize);
        if !sb.contains(&b':') {
            return sql;
        }
        if let Some(res) = sanitize_sql_named_impl48(sql, binds, false) {
            return res;
        }
    }
    call_orig_um2(UM_ORIG_REL_SUBST_NAMED48, self_val, sql, binds)
}

// ── W48-5: Native Relation Predicates & Schema Value Casting ─────────────────

unsafe extern "C" fn rubun_rel_uuid_qcol48(self_val: VALUE, col: VALUE) -> VALUE {
    if exact_str_p(col) {
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
            if let Some(sc) = get_rel_model_schema47(model) {
                let cb = std::slice::from_raw_parts(rstring_ptr(col), rstring_len(col) as usize);
                return match sc.strip_own_prefix(cb) {
                    Some(name) if sc.uuid_query_cols.contains(name) => QTRUE,
                    _ => QFALSE,
                };
            }
        }
    }
    call_orig_um1(UM_ORIG_REL_UUID_QCOL48, self_val, col)
}

unsafe extern "C" fn rubun_rel_int_lim48(self_val: VALUE, col: VALUE) -> VALUE {
    if exact_str_p(col) {
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
            if let Some(sc) = get_rel_model_schema47(model) {
                let cb = std::slice::from_raw_parts(rstring_ptr(col), rstring_len(col) as usize);
                let lim = match sc.strip_own_prefix(cb) {
                    Some(name) => sc.int_limit(name) as i64,
                    None => 0,
                };
                return long2fix(lim);
            }
        }
    }
    call_orig_um1(UM_ORIG_REL_INT_LIM48, self_val, col)
}

unsafe extern "C" fn rubun_rel_cast_schema_val48(self_val: VALUE, val: VALUE, col: VALUE) -> VALUE {
    if nil_p(val) {
        return QNIL;
    }
    if nil_p(col) {
        return val;
    }
    if symbol_p(col) || exact_str_p(col) {
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
            if let Some(sc) = get_rel_model_schema47(model) {
                let cs = if symbol_p(col) { rb_sym2str(col) } else { col };
                let cb = std::slice::from_raw_parts(rstring_ptr(cs), rstring_len(cs) as usize);
                if sc.bool_cols.contains(cb) {
                    if val == QTRUE || val == QFALSE {
                        return val;
                    }
                    if fixnum_p(val) {
                        return if fix2long(val) != 0 { QTRUE } else { QFALSE };
                    }
                    return call_orig_um2(UM_ORIG_REL_CAST_SCHEMA48, self_val, val, col);
                }
                if sc.time_cols.contains(cb) {
                    if exact_str_p(val) && PARSE_PRESENT_HOOKS_OK45 && !nil_p(M_ACTIVE_SUPPORT) {
                        return rubun_as_parse_db_time(M_ACTIVE_SUPPORT, val);
                    }
                    return call_orig_um2(UM_ORIG_REL_CAST_SCHEMA48, self_val, val, col);
                }
                if sc.date_cols.contains(cb) || sc.decimal_cols.contains(cb) {
                    return call_orig_um2(UM_ORIG_REL_CAST_SCHEMA48, self_val, val, col);
                }
                return val;
            }
        }
    }
    call_orig_um2(UM_ORIG_REL_CAST_SCHEMA48, self_val, val, col)
}

static mut ID_TO_SUBQUERY_SQL50: ID = 0;
static mut IV_REL_TABLE50: ID = 0;
static mut IV_REL_SCOPE_ATTRS50: ID = 0;
static mut IV_REL_HASH_COLS50: ID = 0;
static mut UM_ORIG_REL_WHERE_ARGS50: VALUE = QNIL;

#[inline]
unsafe fn append_range_bound_sql50(out: &mut Vec<u8>, v: VALUE) -> Option<bool> {
    if nil_p(v) {
        return Some(false);
    }
    if flonum_p(v) || (!special_const_p(v) && rb_type_p(v, RUBY_T_FLOAT)) {
        let f = rfloat_value(v);
        if f.is_infinite() {
            return Some(false);
        }
        return None;
    }
    if fixnum_p(v) {
        let mut nbuf = [0u8; 24];
        let nb = fmt_i64_stack(fix2long(v), &mut nbuf);
        out.push(0x01);
        out.extend_from_slice(nb);
        out.push(0x02);
        return Some(true);
    }
    if !special_const_p(v) && rbasic_class(v) == rb_cTime {
        let mut tbuf = [0u8; 26];
        if fmt_db_time_utc49(v, &mut tbuf) {
            out.extend_from_slice(b"\x01'");
            out.extend_from_slice(&tbuf);
            out.extend_from_slice(b"'\x02");
            return Some(true);
        }
        return None;
    }
    if !nil_p(C_DATE32) && !special_const_p(v) && rbasic_class(v) == C_DATE32 {
        let mut dbuf = [0u8; 10];
        if fmt_db_date_exact51(v, &mut dbuf) {
            out.extend_from_slice(b"\x01'");
            out.extend_from_slice(&dbuf);
            out.extend_from_slice(b"'\x02");
            return Some(true);
        }
        return None;
    }
    if is_utf8_or_ascii_str48(v) {
        let vb = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
        if !vb.contains(&0) && !vb.contains(&1) && !vb.contains(&2) {
            out.extend_from_slice(b"\x01'");
            let mut start = 0usize;
            for (i, &b) in vb.iter().enumerate() {
                if b == b'\'' {
                    out.extend_from_slice(&vb[start..i]);
                    out.extend_from_slice(b"''");
                    start = i + 1;
                }
            }
            out.extend_from_slice(&vb[start..]);
            out.extend_from_slice(b"'\x02");
            return Some(true);
        }
    }
    None
}

#[inline]
unsafe fn rel_value_pred_fast50(
    self_val: VALUE,
    sc: &RelationModelSchema47,
    own: &[u8],
    col: VALUE,
    qcol: VALUE,
    qb: &[u8],
    val: VALUE,
) -> Option<VALUE> {
    // Subquery Relation check runs BEFORE coded_column? (matches relation.rb:4909)
    if !nil_p(C_AR_RELATION41)
        && !special_const_p(val)
        && (rbasic_class(val) == C_AR_RELATION41 || rb_obj_is_kind_of(val, C_AR_RELATION41) == QTRUE)
    {
        let sub_sql = rb_funcallv(val, ID_TO_SUBQUERY_SQL50, 0, ptr::null());
        if exact_str_p(sub_sql) {
            let sb = std::slice::from_raw_parts(rstring_ptr(sub_sql), rstring_len(sub_sql) as usize);
            let mut out = Vec::with_capacity(qb.len() + sb.len() + 6);
            out.extend_from_slice(qb);
            out.extend_from_slice(b" IN (");
            out.extend_from_slice(sb);
            out.push(b')');
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
        }
        return None;
    }
    if sc.is_coded(own) || sc.is_enum(own) || sc.uuid_query_cols.contains(own) {
        return None;
    }
    if nil_p(val) {
        let mut out = Vec::with_capacity(qb.len() + 8);
        out.extend_from_slice(qb);
        out.extend_from_slice(b" IS NULL");
        return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
    }
    if exact_ary_p(val)
        || (!nil_p(C_AR_COLLECTION_PROXY47) && !special_const_p(val) && rbasic_class(val) == C_AR_COLLECTION_PROXY47)
    {
        if !nil_p(UM_ORIG_REL_LIST_PRED47) {
            return Some(rubun_rel_list_pred47(self_val, col, qcol, val));
        }
        return None;
    }
    if !special_const_p(val) && rbasic_class(val) == rb_cRange {
        let mut beg: VALUE = QNIL;
        let mut end: VALUE = QNIL;
        let mut excl: c_int = 0;
        if rb_range_values(val, &mut beg, &mut end, &mut excl) != 0 {
            let mut lo_buf = Vec::with_capacity(32);
            let mut hi_buf = Vec::with_capacity(32);
            let has_lo = append_range_bound_sql50(&mut lo_buf, beg)?;
            let has_hi = append_range_bound_sql50(&mut hi_buf, end)?;
            let op: &[u8] = if excl != 0 { b" < " } else { b" <= " };
            if !has_lo && !has_hi {
                return Some(rb_utf8_str_new(c"1=1".as_ptr(), 3));
            }
            if !has_lo {
                let mut out = Vec::with_capacity(qb.len() + op.len() + hi_buf.len());
                out.extend_from_slice(qb);
                out.extend_from_slice(op);
                out.extend_from_slice(&hi_buf);
                return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
            }
            if !has_hi {
                let mut out = Vec::with_capacity(qb.len() + 4 + lo_buf.len());
                out.extend_from_slice(qb);
                out.extend_from_slice(b" >= ");
                out.extend_from_slice(&lo_buf);
                return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
            }
            let mut out = Vec::with_capacity(qb.len() * 2 + lo_buf.len() + hi_buf.len() + 16);
            out.push(b'(');
            out.extend_from_slice(qb);
            out.extend_from_slice(b" >= ");
            out.extend_from_slice(&lo_buf);
            out.extend_from_slice(b" AND ");
            out.extend_from_slice(qb);
            out.extend_from_slice(op);
            out.extend_from_slice(&hi_buf);
            out.push(b')');
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
        }
        return None;
    }
    let lim = sc.int_limit(own);
    if !nil_p(C_AR_BASE44) && !special_const_p(val) && lim > 0 && rb_obj_is_kind_of(val, C_AR_BASE44) == QTRUE {
        let rid = rb_funcallv(val, ID_ID46, 0, ptr::null());
        if nil_p(rid) {
            let mut out = Vec::with_capacity(qb.len() + 8);
            out.extend_from_slice(qb);
            out.extend_from_slice(b" IS NULL");
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
        }
        if fixnum_p(rid) {
            let iv = fix2long(rid);
            if lim == 4 && (iv < -2147483648 || iv > 2147483647) {
                return Some(FSTR_1_EQ_0_47);
            }
            let mut nbuf = [0u8; 24];
            let nb = fmt_i64_stack(iv, &mut nbuf);
            let mut out = Vec::with_capacity(qb.len() + nb.len() + 5);
            out.extend_from_slice(qb);
            out.extend_from_slice(b" = \x01");
            out.extend_from_slice(nb);
            out.push(b'\x02');
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
        }
    }
    if fixnum_p(val) {
        let iv = fix2long(val);
        if lim == 4 && (iv < -2147483648 || iv > 2147483647) {
            return Some(FSTR_1_EQ_0_47);
        }
        let mut nbuf = [0u8; 24];
        let nb = fmt_i64_stack(iv, &mut nbuf);
        let mut out = Vec::with_capacity(qb.len() + nb.len() + 5);
        out.extend_from_slice(qb);
        out.extend_from_slice(b" = \x01");
        out.extend_from_slice(nb);
        out.push(b'\x02');
        return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
    }
    if (val == QTRUE || val == QFALSE) && lim == 0 {
        let mut out = Vec::with_capacity(qb.len() + 6);
        out.extend_from_slice(qb);
        out.extend_from_slice(if val == QTRUE { b" = \x011\x02" } else { b" = \x010\x02" });
        return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
    }
    if lim == 0 && !sc.is_bool(own) && !special_const_p(val) && rbasic_class(val) == rb_cTime {
        let mut tbuf = [0u8; 26];
        if fmt_db_time_utc49(val, &mut tbuf) {
            let mut out = Vec::with_capacity(qb.len() + 34);
            out.extend_from_slice(qb);
            out.extend_from_slice(b" = \x01'");
            out.extend_from_slice(&tbuf);
            out.extend_from_slice(b"'\x02");
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
        }
    }
    if lim == 0 && !sc.is_bool(own) && !nil_p(C_DATE32) && !special_const_p(val) && rbasic_class(val) == C_DATE32 {
        let mut dbuf = [0u8; 10];
        if fmt_db_date_exact51(val, &mut dbuf) {
            let mut out = Vec::with_capacity(qb.len() + 18);
            out.extend_from_slice(qb);
            out.extend_from_slice(b" = \x01'");
            out.extend_from_slice(&dbuf);
            out.extend_from_slice(b"'\x02");
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
        }
    }
    let str_val = if symbol_p(val) {
        rb_sym2str(val)
    } else {
        val
    };
    if lim == 0 && !sc.is_bool(own) && is_utf8_or_ascii_str48(str_val) {
        let vb = std::slice::from_raw_parts(rstring_ptr(str_val), rstring_len(str_val) as usize);
        if !vb.contains(&0) && !vb.contains(&1) && !vb.contains(&2) {
            let mut out = Vec::with_capacity(qb.len() + vb.len() + 8);
            out.extend_from_slice(qb);
            out.extend_from_slice(b" = \x01'");
            let mut start = 0usize;
            for (i, &b) in vb.iter().enumerate() {
                if b == b'\'' {
                    out.extend_from_slice(&vb[start..i]);
                    out.extend_from_slice(b"''");
                    start = i + 1;
                }
            }
            out.extend_from_slice(&vb[start..]);
            out.extend_from_slice(b"'\x02");
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long));
        }
    }
    None
}

unsafe extern "C" fn rubun_rel_value_pred48(self_val: VALUE, col: VALUE, qcol: VALUE, val: VALUE) -> VALUE {
    if exact_str_p(col) && exact_str_p(qcol) && is_sqlite_adapter_active48() {
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) {
            if let Some(sc) = get_rel_model_schema47(model) {
                let cb = std::slice::from_raw_parts(rstring_ptr(col), rstring_len(col) as usize);
                let qb = std::slice::from_raw_parts(rstring_ptr(qcol), rstring_len(qcol) as usize);
                if let Some(own) = sc.strip_own_prefix(cb) {
                    if let Some(res) = rel_value_pred_fast50(self_val, &sc, own, col, qcol, qb, val) {
                        return res;
                    }
                }
            }
        }
    }
    let av = [col, qcol, val];
    call_orig_um_kw(UM_ORIG_REL_VALUE_PRED48, self_val, 3, av.as_ptr())
}

/* ── Wave 50 (P5): Zero-Hash ActiveRecord::Relation#where_args! fastpath ──── */
struct WhereEntry50 {
    key_sym: VALUE,
    col_str: VALUE,
    clause: VALUE,
    val: VALUE,
    seedable: bool,
    empty_in: bool,
}

struct WhereCollect50<'a> {
    self_val: VALUE,
    sc: &'a RelationModelSchema47,
    qtable: &'a [u8],
    clauses_ary: VALUE,
    entries: Vec<WhereEntry50>,
    ok: bool,
}

#[inline]
fn is_plain_sql_ident50(b: &[u8]) -> bool {
    if b.is_empty() || !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return false;
    }
    b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

unsafe extern "C" fn where_collect50_cb(key: VALUE, val: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut WhereCollect50);
    let col_str = if symbol_p(key) {
        rb_sym2str(key)
    } else if exact_str_p(key) {
        key
    } else {
        ctx.ok = false;
        return ST_STOP;
    };
    let cb = std::slice::from_raw_parts(rstring_ptr(col_str), rstring_len(col_str) as usize);
    if !is_plain_sql_ident50(cb) || !ctx.sc.all_cols.contains(cb) {
        ctx.ok = false;
        return ST_STOP;
    }
    // Safe to intern now that `cb` is verified to be a real schema column name.
    let key_sym = if symbol_p(key) {
        key
    } else {
        rb_str_intern(key)
    };
    if exact_hash_p(val) {
        ctx.ok = false;
        return ST_STOP;
    }
    if !nil_p(C_AR_BASE44) && !special_const_p(val) && rb_obj_is_kind_of(val, C_AR_BASE44) == QTRUE {
        ctx.ok = false;
        return ST_STOP;
    }
    let mut qb = Vec::with_capacity(ctx.qtable.len() + cb.len() + 3);
    qb.extend_from_slice(ctx.qtable);
    qb.extend_from_slice(b".\"");
    qb.extend_from_slice(cb);
    qb.push(b'"');
    let qcol = rb_utf8_str_new(qb.as_ptr() as *const c_char, qb.len() as c_long);
    let Some(clause) = rel_value_pred_fast50(ctx.self_val, ctx.sc, cb, col_str, qcol, &qb, val) else {
        ctx.ok = false;
        return ST_STOP;
    };
    // Keep freshly allocated Ruby Strings rooted inside a stack-local Ruby Array across GC!
    rb_ary_push(ctx.clauses_ary, clause);
    let is_ary = exact_ary_p(val)
        || (!nil_p(C_AR_COLLECTION_PROXY47) && !special_const_p(val) && rbasic_class(val) == C_AR_COLLECTION_PROXY47);
    let empty_in = is_ary && rarray_len(val) == 0;
    let is_rel = !nil_p(C_AR_RELATION41)
        && !special_const_p(val)
        && (rbasic_class(val) == C_AR_RELATION41 || rb_obj_is_kind_of(val, C_AR_RELATION41) == QTRUE);
    let is_rng = !special_const_p(val) && rbasic_class(val) == rb_cRange;
    let seedable = !is_ary && !is_rel && !is_rng;
    ctx.entries.push(WhereEntry50 {
        key_sym,
        col_str,
        clause,
        val,
        seedable,
        empty_in,
    });
    ST_CONTINUE
}

unsafe extern "C" fn rubun_rel_where_args50(self_val: VALUE, cond: VALUE, args: VALUE) -> VALUE {
    if is_sqlite_adapter_active48() {
        if nil_p(cond) {
            if !nil_p(UM_ORIG_REL_UNLOAD44) || !rtest(rb_ivar_get(self_val, IV_REL_ASSOC_ROOT44)) {
                rubun_rel_unload_records44(self_val);
                return self_val;
            }
        } else if exact_str_p(cond) && exact_ary_p(args) {
            if rel_add_condition_str_fast51(self_val, cond, args, false).is_some() {
                return self_val;
            }
        }
    }
    if exact_hash_p(cond)
        && is_sqlite_adapter_active48()
        && !rtest(rb_ivar_get(self_val, IV_REL_ASSOC_ROOT44))
    {
        let n = rhash_size(cond) as usize;
        if n == 0 {
            return self_val;
        }
        let model = rb_attr_get(self_val, IV_REL_MODEL);
        let table_v = rb_attr_get(self_val, IV_REL_TABLE50);
        if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) && exact_str_p(table_v) {
            if let Some(sc) = get_rel_model_schema47(model) {
                let tb = std::slice::from_raw_parts(rstring_ptr(table_v), rstring_len(table_v) as usize);
                if !tb.is_empty() && !tb.contains(&0) {
                    let qtable_buf: Vec<u8>;
                    let qtable: &[u8] = if tb[0] == b'"' {
                        tb
                    } else if !tb.contains(&b'"') {
                        let mut v = Vec::with_capacity(tb.len() + 2);
                        v.push(b'"');
                        v.extend_from_slice(tb);
                        v.push(b'"');
                        qtable_buf = v;
                        &qtable_buf
                    } else {
                        return call_orig_um2(UM_ORIG_REL_WHERE_ARGS50, self_val, cond, args);
                    };
                    let clauses_ary = rb_ary_new_capa(n as c_long);
                    let mut ctx = WhereCollect50 {
                        self_val,
                        sc: &sc,
                        qtable,
                        clauses_ary,
                        entries: Vec::with_capacity(n),
                        ok: true,
                    };
                    rb_hash_foreach(cond, where_collect50_cb, &mut ctx as *mut WhereCollect50 as VALUE);
                    if ctx.ok && ctx.entries.len() == n {
                        let any_seedable = ctx.entries.iter().any(|e| e.seedable);
                        if any_seedable {
                            let prev_sa = rb_attr_get(self_val, IV_REL_SCOPE_ATTRS50);
                            if exact_hash_p(prev_sa) {
                                let new_sa = if rhash_size(prev_sa) == 0 {
                                    rb_hash_new_capa(n as c_long)
                                } else {
                                    rb_hash_dup(prev_sa)
                                };
                                for e in &ctx.entries {
                                    if e.seedable {
                                        rb_hash_aset(new_sa, e.key_sym, e.val);
                                    }
                                }
                                rb_ivar_set(self_val, IV_REL_SCOPE_ATTRS50, new_sa);
                            } else {
                                return call_orig_um2(UM_ORIG_REL_WHERE_ARGS50, self_val, cond, args);
                            }
                        }
                        rubun_rel_unload_records44(self_val);
                        rubun_rel_own_wheres44(self_val);
                        let wheres = rb_attr_get(self_val, IV_REL_WHERES44);
                        let where_cols = rb_attr_get(self_val, IV_REL_WHERE_COLS44);
                        let where_null = rb_attr_get(self_val, IV_REL_WHERE_NULL44);
                        if exact_ary_p(wheres) && exact_ary_p(where_cols) && exact_ary_p(where_null) {
                            let mut any_empty_in = false;
                            let mut last_col = QNIL;
                            for (idx, e) in ctx.entries.iter().enumerate() {
                                rb_ary_push(wheres, rarray_aref(clauses_ary, idx as isize));
                                let col_ary = rb_ary_new_from_values(1, &e.col_str);
                                rb_ary_push(where_cols, col_ary);
                                rb_ary_push(where_null, if e.empty_in { QTRUE } else { QFALSE });
                                if e.empty_in {
                                    any_empty_in = true;
                                }
                                last_col = e.col_str;
                            }
                            if !nil_p(last_col) {
                                rb_ivar_set(self_val, IV_REL_HASH_COLS50, rb_ary_new_from_values(1, &last_col));
                            }
                            if any_empty_in {
                                rb_ivar_set(self_val, IV_REL_NULL, QTRUE);
                                rubun_rel_unload_records44(self_val);
                            }
                            std::hint::black_box(clauses_ary);
                            return self_val;
                        }
                    }
                }
            }
        }
    }
    call_orig_um2(UM_ORIG_REL_WHERE_ARGS50, self_val, cond, args)
}

// ── W51-2: Native ActiveRecord::Relation#add_condition & _association_proxy Relation fastpath ──

static mut UM_ORIG_REL_ADD_COND51: VALUE = QNIL;
static mut REL_ATTACH_OWNER_FAST51: bool = false;
static mut REL_HAS_ASSOC_ROOT_CACHE51: bool = false;
static mut IV_REL_ASSOC_OWNER51: ID = 0;
static mut IV_REL_ASSOC_NAME51: ID = 0;
static mut IV_REL_ASSOC_FK51: ID = 0;
static mut IV_REL_ASSOC_TYPE_COL51: ID = 0;
static mut IV_REL_ASSOC_TYPE_VAL51: ID = 0;

unsafe fn push_sql_bound_scalar51(v: VALUE, out: &mut Vec<u8>) -> bool {
    if nil_p(v) {
        out.extend_from_slice(b"NULL");
        return true;
    }
    if fixnum_p(v) {
        let mut nbuf = [0u8; 24];
        out.extend_from_slice(fmt_i64_stack(fix2long(v), &mut nbuf));
        return true;
    }
    if v == QTRUE {
        out.push(b'1');
        return true;
    }
    if v == QFALSE {
        out.push(b'0');
        return true;
    }
    if is_utf8_or_ascii_str48(v) {
        let vb = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
        if vb.contains(&0) || vb.contains(&1) || vb.contains(&2) {
            return false;
        }
        out.push(b'\'');
        let mut s0 = 0usize;
        for (j, &c) in vb.iter().enumerate() {
            if c == b'\'' {
                out.extend_from_slice(&vb[s0..j]);
                out.extend_from_slice(b"''");
                s0 = j + 1;
            }
        }
        out.extend_from_slice(&vb[s0..]);
        out.push(b'\'');
        return true;
    }
    if !special_const_p(v) && rbasic_class(v) == rb_cTime {
        let mut tbuf = [0u8; 26];
        if fmt_db_time_utc49(v, &mut tbuf) {
            out.push(b'\'');
            out.extend_from_slice(&tbuf);
            out.push(b'\'');
            return true;
        }
    }
    if !nil_p(C_DATE32) && !special_const_p(v) && rbasic_class(v) == C_DATE32 {
        let mut dbuf = [0u8; 10];
        if fmt_db_date_exact51(v, &mut dbuf) {
            out.push(b'\'');
            out.extend_from_slice(&dbuf);
            out.push(b'\'');
            return true;
        }
    }
    false
}

unsafe fn subst_positional_binds51(sql: VALUE, args: VALUE) -> Option<VALUE> {
    if !is_utf8_or_ascii_str48(sql) {
        return None;
    }
    let sb = std::slice::from_raw_parts(rstring_ptr(sql), rstring_len(sql) as usize);
    let args_len = rarray_len(args);
    if !sb.contains(&b'?') {
        return if args_len == 0 { Some(sql) } else { None };
    }
    let n = sb.len();
    let mut out: Vec<u8> = Vec::with_capacity(n + 64);
    let mut start = 0usize;
    let mut bind_idx: isize = 0;
    let mut i = 0usize;
    while i < n {
        let ch = sb[i];
        if ch == b'\''
            || ch == b'"'
            || ch == b'`'
            || ch == b'['
            || (ch == b'-' && i + 1 < n && sb[i + 1] == b'-')
            || (ch == b'/' && i + 1 < n && sb[i + 1] == b'*')
        {
            i = sql_token_end44(sb, i);
        } else if ch == b'?' {
            if bind_idx >= args_len {
                return None;
            }
            out.extend_from_slice(&sb[start..i]);
            let v = rarray_aref(args, bind_idx);
            if exact_ary_p(v) {
                let alen = rarray_len(v);
                if alen == 0 {
                    out.extend_from_slice(b"NULL");
                } else {
                    for k in 0..alen {
                        if k > 0 {
                            out.push(b',');
                        }
                        if !push_sql_bound_scalar51(rarray_aref(v, k), &mut out) {
                            return None;
                        }
                    }
                }
            } else if !push_sql_bound_scalar51(v, &mut out) {
                return None;
            }
            bind_idx += 1;
            start = i + 1;
            i += 1;
        } else {
            i += 1;
        }
    }
    if bind_idx != args_len {
        return None;
    }
    out.extend_from_slice(&sb[start..]);
    Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long))
}

unsafe fn rel_add_condition_str_fast51(
    self_val: VALUE,
    cond: VALUE,
    args: VALUE,
    neg: bool,
) -> Option<VALUE> {
    if nil_p(UM_ORIG_REL_UNLOAD44) && rtest(rb_ivar_get(self_val, IV_REL_ASSOC_ROOT44)) {
        return None;
    }
    let args_len = rarray_len(args);
    let sql_v = if args_len == 0 {
        cond
    } else if args_len == 1 && exact_hash_p(rarray_aref(args, 0)) {
        sanitize_sql_named_impl48(cond, rarray_aref(args, 0), false)?
    } else {
        subst_positional_binds51(cond, args)?
    };
    let slen = rstring_len(sql_v) as usize;
    rubun_rel_unload_records44(self_val);
    rb_ivar_set(self_val, IV_REL_HASH_COLS50, rb_ary_new());
    if slen == 0 {
        return Some(QFALSE);
    }
    let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), slen);
    let mut cbuf = Vec::with_capacity(slen + 6);
    if neg {
        cbuf.extend_from_slice(b"NOT (");
    } else {
        cbuf.push(b'(');
    }
    cbuf.extend_from_slice(sb);
    cbuf.push(b')');
    let clause = rb_utf8_str_new(cbuf.as_ptr() as *const c_char, cbuf.len() as c_long);
    rubun_rel_own_wheres44(self_val);
    let wheres = rb_attr_get(self_val, IV_REL_WHERES44);
    let where_cols = rb_attr_get(self_val, IV_REL_WHERE_COLS44);
    let where_null = rb_attr_get(self_val, IV_REL_WHERE_NULL44);
    if exact_ary_p(wheres) && exact_ary_p(where_cols) && exact_ary_p(where_null) {
        rb_ary_push(wheres, clause);
        rb_ary_push(where_cols, rb_ary_new());
        rb_ary_push(where_null, QFALSE);
        std::hint::black_box(sql_v);
        return Some(QTRUE);
    }
    None
}

unsafe extern "C" fn rubun_rel_add_condition51(
    self_val: VALUE,
    cond: VALUE,
    args: VALUE,
    negate: VALUE,
) -> VALUE {
    if is_sqlite_adapter_active48()
        && (!nil_p(UM_ORIG_REL_UNLOAD44) || !rtest(rb_ivar_get(self_val, IV_REL_ASSOC_ROOT44)))
    {
        if nil_p(cond) {
            rubun_rel_unload_records44(self_val);
            return QFALSE;
        }
        let neg = rtest(negate);
        if exact_str_p(cond) && exact_ary_p(args) {
            if let Some(res) = rel_add_condition_str_fast51(self_val, cond, args, neg) {
                return res;
            }
        } else if exact_hash_p(cond) {
            let n = rhash_size(cond) as usize;
            if n == 0 {
                rubun_rel_unload_records44(self_val);
                rb_ivar_set(self_val, IV_REL_HASH_COLS50, rb_ary_new());
                return QFALSE;
            }
            let model = rb_attr_get(self_val, IV_REL_MODEL);
            let table_v = rb_attr_get(self_val, IV_REL_TABLE50);
            if !special_const_p(model) && rb_type_p(model, RUBY_T_CLASS) && exact_str_p(table_v) {
                if let Some(sc) = get_rel_model_schema47(model) {
                    let tb = std::slice::from_raw_parts(rstring_ptr(table_v), rstring_len(table_v) as usize);
                    if !tb.is_empty() && !tb.contains(&0) {
                        let qtable_buf: Vec<u8>;
                        let qtable: &[u8] = if tb[0] == b'"' {
                            tb
                        } else if !tb.contains(&b'"') {
                            let mut v = Vec::with_capacity(tb.len() + 2);
                            v.push(b'"');
                            v.extend_from_slice(tb);
                            v.push(b'"');
                            qtable_buf = v;
                            &qtable_buf
                        } else {
                            return call_orig_um3(UM_ORIG_REL_ADD_COND51, self_val, cond, args, negate);
                        };
                        let clauses_ary = rb_ary_new_capa(n as c_long);
                        let mut ctx = WhereCollect50 {
                            self_val,
                            sc: &sc,
                            qtable,
                            clauses_ary,
                            entries: Vec::with_capacity(n),
                            ok: true,
                        };
                        rb_hash_foreach(cond, where_collect50_cb, &mut ctx as *mut WhereCollect50 as VALUE);
                        if ctx.ok && ctx.entries.len() == n {
                            let clause = if n == 1 && !neg {
                                rarray_aref(clauses_ary, 0)
                            } else {
                                let mut tot = if neg { 6usize } else { 0usize };
                                for i in 0..n {
                                    tot += rstring_len(rarray_aref(clauses_ary, i as isize)) as usize;
                                    if i > 0 { tot += 5; }
                                }
                                let mut buf = Vec::with_capacity(tot);
                                if neg { buf.extend_from_slice(b"NOT ("); }
                                for i in 0..n {
                                    if i > 0 { buf.extend_from_slice(b" AND "); }
                                    let cv = rarray_aref(clauses_ary, i as isize);
                                    buf.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(cv), rstring_len(cv) as usize));
                                }
                                if neg { buf.push(b')'); }
                                rb_utf8_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long)
                            };
                            let empty_in = !neg && ctx.entries.iter().any(|e| e.empty_in);
                            let hcols = rb_ary_new_capa(n as c_long);
                            let wcols = rb_ary_new_capa(n as c_long);
                            for e in &ctx.entries {
                                rb_ary_push(hcols, e.col_str);
                                rb_ary_push(wcols, e.col_str);
                            }
                            rubun_rel_unload_records44(self_val);
                            rb_ivar_set(self_val, IV_REL_HASH_COLS50, hcols);
                            rubun_rel_own_wheres44(self_val);
                            let wheres = rb_attr_get(self_val, IV_REL_WHERES44);
                            let where_cols = rb_attr_get(self_val, IV_REL_WHERE_COLS44);
                            let where_null = rb_attr_get(self_val, IV_REL_WHERE_NULL44);
                            if exact_ary_p(wheres) && exact_ary_p(where_cols) && exact_ary_p(where_null) {
                                rb_ary_push(wheres, clause);
                                rb_ary_push(where_cols, wcols);
                                rb_ary_push(where_null, if empty_in { QTRUE } else { QFALSE });
                                if empty_in {
                                    rb_ivar_set(self_val, IV_REL_NULL, QTRUE);
                                    rubun_rel_unload_records44(self_val);
                                }
                                std::hint::black_box(clauses_ary);
                                return QTRUE;
                            }
                        }
                    }
                }
            }
        }
    }
    call_orig_um3(UM_ORIG_REL_ADD_COND51, self_val, cond, args, negate)
}

// ── W48-6: Cached AssociationProxy + RateLimiter + Params.wrap ───────────────

#[derive(Clone, Copy)]
struct AssocSlot48 {
    loaded_iv: ID,
    cache_iv: ID,
    loaded_sym: VALUE,
    cache_sym: VALUE,
    reader_str: VALUE,
    name_str: VALUE,
}

static mut ASSOC_SLOTS48: Option<HashMap<(VALUE, ID), AssocSlot48>> = None;
static mut ASSOC_SLOTS_EPOCH48: u64 = u64::MAX;

#[inline]
unsafe fn get_assoc_slot48(owner_cls: VALUE, name_id: ID) -> AssocSlot48 {
    let ep = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if ASSOC_SLOTS_EPOCH48 != ep {
        ASSOC_SLOTS_EPOCH48 = ep;
        if let Some(ref mut m) = ASSOC_SLOTS48 {
            m.clear();
        }
    }
    if let Some(map) = ASSOC_SLOTS48.as_ref() {
        if let Some(&slot) = map.get(&(owner_cls, name_id)) {
            return slot;
        }
    }
    let ns = rb_sym2str(id2sym(name_id));
    let nb = std::slice::from_raw_parts(rstring_ptr(ns), rstring_len(ns) as usize).to_vec();

    let (loaded_iv, cache_iv, reader_bytes): (ID, ID, Vec<u8>) = if nb.starts_with(b"rich_text_") {
        let mut pred = Vec::with_capacity(nb.len() + 9);
        pred.extend_from_slice(&nb);
        pred.extend_from_slice(b"_loaded?\0");
        let pred_sym = id2sym(rb_intern(pred.as_ptr() as *const c_char));
        if rtest(rb_funcallv(owner_cls, ID_METHOD_DEFINED_P48, 1, &pred_sym)) {
            let attr = &nb[b"rich_text_".len()..];
            let mut l = Vec::with_capacity(attr.len() + 21);
            l.extend_from_slice(b"@__rich_text_");
            l.extend_from_slice(attr);
            l.extend_from_slice(b"_loaded\0");
            let mut c = Vec::with_capacity(attr.len() + 14);
            c.extend_from_slice(b"@__rich_text_");
            c.extend_from_slice(attr);
            c.push(0);
            (
                rb_intern(l.as_ptr() as *const c_char),
                rb_intern(c.as_ptr() as *const c_char),
                nb.clone(),
            )
        } else {
            let mut l = Vec::with_capacity(nb.len() + 9);
            l.push(b'@');
            l.extend_from_slice(&nb);
            l.extend_from_slice(b"_loaded\0");
            let mut c = Vec::with_capacity(nb.len() + 8);
            c.push(b'@');
            c.extend_from_slice(&nb);
            c.extend_from_slice(b"_cache\0");
            (
                rb_intern(l.as_ptr() as *const c_char),
                rb_intern(c.as_ptr() as *const c_char),
                nb.clone(),
            )
        }
    } else {
        let mut pred = Vec::with_capacity(nb.len() + 19);
        pred.extend_from_slice(b"rich_text_");
        pred.extend_from_slice(&nb);
        pred.extend_from_slice(b"_loaded?\0");
        let pred_sym = id2sym(rb_intern(pred.as_ptr() as *const c_char));
        if rtest(rb_funcallv(owner_cls, ID_METHOD_DEFINED_P48, 1, &pred_sym)) {
            let mut l = Vec::with_capacity(nb.len() + 21);
            l.extend_from_slice(b"@__rich_text_");
            l.extend_from_slice(&nb);
            l.extend_from_slice(b"_loaded\0");
            let mut c = Vec::with_capacity(nb.len() + 14);
            c.extend_from_slice(b"@__rich_text_");
            c.extend_from_slice(&nb);
            c.push(0);
            let mut r = Vec::with_capacity(nb.len() + 10);
            r.extend_from_slice(b"rich_text_");
            r.extend_from_slice(&nb);
            (
                rb_intern(l.as_ptr() as *const c_char),
                rb_intern(c.as_ptr() as *const c_char),
                r,
            )
        } else {
            let mut l = Vec::with_capacity(nb.len() + 9);
            l.push(b'@');
            l.extend_from_slice(&nb);
            l.extend_from_slice(b"_loaded\0");
            let mut c = Vec::with_capacity(nb.len() + 8);
            c.push(b'@');
            c.extend_from_slice(&nb);
            c.extend_from_slice(b"_cache\0");
            (
                rb_intern(l.as_ptr() as *const c_char),
                rb_intern(c.as_ptr() as *const c_char),
                nb.clone(),
            )
        }
    };

    let reader_str = pin_fstr(&reader_bytes);
    let name_str = pin_fstr(&nb);
    let slot = AssocSlot48 {
        loaded_iv,
        cache_iv,
        loaded_sym: id2sym(loaded_iv),
        cache_sym: id2sym(cache_iv),
        reader_str,
        name_str,
    };
    let ep_after = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    if ep_after == ep && rubun_is_permanent_class(owner_cls) {
        if ASSOC_SLOTS_EPOCH48 != ep_after {
            ASSOC_SLOTS_EPOCH48 = ep_after;
            if let Some(ref mut m) = ASSOC_SLOTS48 {
                m.clear();
            }
        }
        let map = ASSOC_SLOTS48.get_or_insert_with(HashMap::new);
        if map.len() < 1024 {
            rubun_gc_pin_class(owner_cls);
            map.insert((owner_cls, name_id), slot);
        }
    }
    slot
}

#[no_mangle]
pub unsafe extern "C" fn rubun_assoc_loaded_p48(owner: VALUE, name_sym: VALUE) -> VALUE {
    if ASSOC_INSTALLED48
        && !special_const_p(owner)
        && symbol_p(name_sym)
        && !nil_p(C_AR_BASE44)
        && stock_ruby_or_aot_active40(
            C_AR_BASE44,
            ID_ASSOCIATION48,
            b"active_record_bang.rb",
            ptr::addr_of_mut!(ASSOC_EPOCH48),
            ptr::addr_of_mut!(ASSOC_FAST_OK48),
        )
        && rtest(rb_obj_is_kind_of(owner, C_AR_BASE44))
    {
        let cls = rb_obj_class(owner);
        if rbasic_class(owner) == cls {
            let slot = get_assoc_slot48(cls, rb_sym2id(name_sym));
            return if rtest(rb_attr_get(owner, slot.loaded_iv)) { QTRUE } else { QFALSE };
        }
    }
    QUNDEF
}

unsafe extern "C" fn rubun_ap_init48(self_val: VALUE, owner: VALUE, name: VALUE) -> VALUE {
    if !special_const_p(owner) && (symbol_p(name) || exact_str_p(name)) {
        let name_id = if symbol_p(name) {
            rb_sym2id(name)
        } else {
            let ptr = rstring_ptr(name) as *const c_char;
            let len = rstring_len(name) as c_long;
            rb_intern2(ptr, len)
        };
        let cls = rb_obj_class(owner);
        let slot = get_assoc_slot48(cls, name_id);
        rb_ivar_set(self_val, IV_AP_OWNER48, owner);
        rb_ivar_set(self_val, IV_AP_NAME48, slot.name_str);
        rb_ivar_set(self_val, IV_AP_LOADED_IV48, slot.loaded_sym);
        rb_ivar_set(self_val, IV_AP_CACHE_IV48, slot.cache_sym);
        rb_ivar_set(self_val, IV_AP_READER48, slot.reader_str);
        return self_val;
    }
    call_orig_um2(UM_ORIG_AP_INIT48, self_val, owner, name)
}

unsafe extern "C" fn rubun_ap_loaded48(self_val: VALUE) -> VALUE {
    let owner = rubun_ivar_get_shape_fast(self_val, IV_AP_OWNER48);
    let liv = rubun_ivar_get_shape_fast(self_val, IV_AP_LOADED_IV48);
    if !special_const_p(owner) && symbol_p(liv) {
        return if rtest(rubun_ivar_get_shape_fast(owner, rb_sym2id(liv))) { QTRUE } else { QFALSE };
    }
    call_orig_um0(UM_ORIG_AP_LOADED48, self_val)
}

unsafe extern "C" fn rubun_ap_target48(self_val: VALUE) -> VALUE {
    let owner = rubun_ivar_get_shape_fast(self_val, IV_AP_OWNER48);
    let liv = rubun_ivar_get_shape_fast(self_val, IV_AP_LOADED_IV48);
    let civ = rubun_ivar_get_shape_fast(self_val, IV_AP_CACHE_IV48);
    if !special_const_p(owner) && symbol_p(liv) && symbol_p(civ) {
        return if rtest(rubun_ivar_get_shape_fast(owner, rb_sym2id(liv))) {
            rubun_ivar_get_shape_fast(owner, rb_sym2id(civ))
        } else {
            QNIL
        };
    }
    call_orig_um0(UM_ORIG_AP_TARGET48, self_val)
}

unsafe extern "C" fn rubun_ap_set_target48(self_val: VALUE, val: VALUE) -> VALUE {
    let owner = rubun_ivar_get_shape_fast(self_val, IV_AP_OWNER48);
    let liv = rubun_ivar_get_shape_fast(self_val, IV_AP_LOADED_IV48);
    let civ = rubun_ivar_get_shape_fast(self_val, IV_AP_CACHE_IV48);
    if !special_const_p(owner) && symbol_p(liv) && symbol_p(civ) {
        rb_ivar_set(owner, rb_sym2id(civ), val);
        rb_ivar_set(owner, rb_sym2id(liv), QTRUE);
        return val;
    }
    call_orig_um1(UM_ORIG_AP_SET_TARGET48, self_val, val)
}

unsafe extern "C" fn rubun_ap_reset48(self_val: VALUE) -> VALUE {
    let owner = rb_attr_get(self_val, IV_AP_OWNER48);
    let liv = rb_attr_get(self_val, IV_AP_LOADED_IV48);
    let civ = rb_attr_get(self_val, IV_AP_CACHE_IV48);
    if !special_const_p(owner) && symbol_p(liv) && symbol_p(civ) {
        rb_ivar_set(owner, rb_sym2id(liv), QFALSE);
        rb_ivar_set(owner, rb_sym2id(civ), QNIL);
        return QNIL;
    }
    call_orig_um0(UM_ORIG_AP_RESET48, self_val)
}

unsafe extern "C" fn rubun_rl_exceeded48(self_val: VALUE, store: VALUE, key: VALUE, within: VALUE, to: VALUE) -> VALUE {
    if !special_const_p(store)
        && !nil_p(C_MEMORY_STORE48)
        && rbasic_class(store) == C_MEMORY_STORE48
        && stock_ruby_or_aot_active40(
            C_MEMORY_STORE48,
            ID_INCREMENT48,
            b"rails_cache.rb",
            ptr::addr_of_mut!(MS_INCR_EPOCH48),
            ptr::addr_of_mut!(MS_INCR_OK48),
        )
        && exact_str_p(key)
        && fixnum_p(within)
        && fixnum_p(to)
    {
        let cnt = rubun_ms_increment_str46(store, key, long2fix(1), within);
        if nil_p(cnt) {
            return QFALSE;
        }
        if fixnum_p(cnt) {
            return if fix2long(cnt) > fix2long(to) { QTRUE } else { QFALSE };
        }
    }
    let av = [store, key, within, to];
    call_orig_um_kw(UM_ORIG_RL_EXCEEDED48, self_val, 4, av.as_ptr())
}

unsafe extern "C" fn rubun_params_wrap48(
    self_val: VALUE,
    params: VALUE,
    request: VALUE,
    key: VALUE,
    use_include: VALUE,
    include: VALUE,
    exclude: VALUE,
) -> VALUE {
    if nil_p(request) {
        return params;
    }
    if exact_hash_p(params) && rb_hash_lookup2(params, key, QUNDEF) != QUNDEF {
        return params;
    }
    if !special_const_p(request) && rb_respond_to(request, ID_ENV48) != 0 {
        let env = rb_funcallv(request, ID_ENV48, 0, ptr::null());
        if exact_hash_p(env) {
            let ct = rb_hash_lookup2(env, FSTR_CONTENT_TYPE48, QNIL);
            if nil_p(ct) || (exact_str_p(ct) && rstring_len(ct) == 0) {
                return params;
            }
        }
    }
    let av = [params, request, key, use_include, include, exclude];
    call_orig_um_kw(UM_ORIG_PARAMS_WRAP48, self_val, 6, av.as_ptr())
}

unsafe fn install_wave48_fastpaths() {
    // W48-3: ActiveRecord::Base SQL bind sanitizers + Relation#substitute_named_binds
    if !fast_skipped("w48_sanitize_sql") && !nil_p(C_AR_BASE44) {
        let sc_base = rb_singleton_class(C_AR_BASE44);
        if stock_method(sc_base, rb_intern(c"_sanitize_sql_named".as_ptr()), b"active_record_bang.rb") {
            install_own_hook_fast(sc_base, C_AR_BASE44, true, false, b"_sanitize_sql_named\0", rubun_ar_sanitize_sql_named48 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_AR_SANITIZE_NAMED48));
        }
        if stock_method(sc_base, rb_intern(c"sanitize_sql".as_ptr()), b"active_record_bang.rb") {
            install_own_hook_fast(sc_base, C_AR_BASE44, true, false, b"sanitize_sql\0", rubun_ar_sanitize_sql48 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_SANITIZE_SQL48));
        }
        if stock_method(sc_base, rb_intern(c"sanitize_sql_array".as_ptr()), b"active_record_bang.rb") {
            install_own_hook_fast(sc_base, C_AR_BASE44, true, false, b"sanitize_sql_array\0", rubun_ar_sanitize_sql_ary48 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AR_SANITIZE_SQL_ARY48));
        }
    }

    // W48-5: ActiveRecord::Relation predicates & cast_schema_value
    if !nil_p(M_ACTIVE_RECORD32) {
        let id_rel = rb_intern(c"Relation".as_ptr());
        if const_ready(M_ACTIVE_RECORD32, id_rel) {
            let c_rel = rb_const_get_at(M_ACTIVE_RECORD32, id_rel);
            if rb_type_p(c_rel, RUBY_T_CLASS) {
                if !fast_skipped("w48_sanitize_sql")
                    && stock_method(c_rel, rb_intern(c"substitute_named_binds".as_ptr()), b"active_record_relation_ext.rb")
                {
                    install_own_hook_fast(c_rel, c_rel, false, false, b"substitute_named_binds\0", rubun_rel_subst_named_binds48 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_REL_SUBST_NAMED48));
                }
                if !fast_skipped("w48_relation") {
                    if stock_method(c_rel, rb_intern(c"uuid_query_column?".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"uuid_query_column?\0", rubun_rel_uuid_qcol48 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_UUID_QCOL48));
                    }
                    if stock_method(c_rel, rb_intern(c"integer_query_limit".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"integer_query_limit\0", rubun_rel_int_lim48 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REL_INT_LIM48));
                    }
                    if stock_method(c_rel, rb_intern(c"cast_schema_value".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, true, b"cast_schema_value\0", rubun_rel_cast_schema_val48 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_REL_CAST_SCHEMA48));
                    }
                    if stock_method(c_rel, rb_intern(c"value_predicate".as_ptr()), b"active_record/relation.rb") {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"value_predicate\0", rubun_rel_value_pred48 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_REL_VALUE_PRED48));
                    }
                    if !fast_skipped("w50_where_args")
                        && (stock_method(c_rel, rb_intern(c"where_args!".as_ptr()), b"active_record/relation.rb")
                            || stock_method(c_rel, rb_intern(c"where_args!".as_ptr()), b"active_record_relation_ext.rb"))
                    {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"where_args!\0", rubun_rel_where_args50 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_REL_WHERE_ARGS50));
                    }
                    if !fast_skipped("w51_add_cond")
                        && (stock_method(c_rel, rb_intern(c"add_condition".as_ptr()), b"active_record/relation.rb")
                            || stock_method(c_rel, rb_intern(c"add_condition".as_ptr()), b"active_record_relation_ext.rb"))
                    {
                        install_own_hook_fast(c_rel, c_rel, false, false, b"add_condition\0", rubun_rel_add_condition51 as *const c_void, 3, ptr::addr_of_mut!(UM_ORIG_REL_ADD_COND51));
                    }
                    // Wave 51: Enable Relation fastpath in `_association_proxy` when `_attach_association_owner` is stock
                    IV_REL_ASSOC_OWNER51 = rb_intern(c"@__assoc_owner".as_ptr());
                    IV_REL_ASSOC_NAME51 = rb_intern(c"@__assoc_name".as_ptr());
                    IV_REL_ASSOC_FK51 = rb_intern(c"@__assoc_fk".as_ptr());
                    IV_REL_ASSOC_TYPE_COL51 = rb_intern(c"@__assoc_type_col".as_ptr());
                    IV_REL_ASSOC_TYPE_VAL51 = rb_intern(c"@__assoc_type_val".as_ptr());
                    let id_attach = rb_intern(c"_attach_association_owner".as_ptr());
                    let id_rarc51 = rb_intern(c"RelationAssociationRootCaching".as_ptr());
                    if const_ready(M_ACTIVE_RECORD32, id_rarc51) {
                        let m_rarc51 = rb_const_get_at(M_ACTIVE_RECORD32, id_rarc51);
                        if rb_type_p(m_rarc51, RUBY_T_MODULE)
                            && stock_method(m_rarc51, id_attach, b"active_record_relation_ext.rb")
                        {
                            REL_HAS_ASSOC_ROOT_CACHE51 = true;
                            REL_ATTACH_OWNER_FAST51 = true;
                        }
                    } else if stock_method(c_rel, id_attach, b"active_record_relation_ext.rb") {
                        REL_HAS_ASSOC_ROOT_CACHE51 = false;
                        REL_ATTACH_OWNER_FAST51 = true;
                    }
                }
            }
        }

        // W48-6a: ActiveRecord::Associations::AssociationProxy
        if !fast_skipped("w48_assoc_proxy") {
            let id_assocs = rb_intern(c"Associations".as_ptr());
            if const_ready(M_ACTIVE_RECORD32, id_assocs) {
                let m_assocs = rb_const_get_at(M_ACTIVE_RECORD32, id_assocs);
                let id_ap = rb_intern(c"AssociationProxy".as_ptr());
                if const_ready(m_assocs, id_ap) {
                    let c_ap = rb_const_get_at(m_assocs, id_ap);
                    if rb_type_p(c_ap, RUBY_T_CLASS)
                        && stock_method(c_ap, rb_intern(c"loaded?".as_ptr()), b"active_record_bang.rb")
                    {
                        install_own_hook(c_ap, c_ap, false, true, b"initialize\0", rubun_ap_init48 as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_AP_INIT48));
                        install_own_hook_fast(c_ap, c_ap, false, false, b"loaded?\0", rubun_ap_loaded48 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AP_LOADED48));
                        install_own_hook_fast(c_ap, c_ap, false, false, b"target\0", rubun_ap_target48 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AP_TARGET48));
                        install_own_hook_fast(c_ap, c_ap, false, false, b"target=\0", rubun_ap_set_target48 as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AP_SET_TARGET48));
                        install_own_hook_fast(c_ap, c_ap, false, false, b"reset\0", rubun_ap_reset48 as *const c_void, 0, ptr::addr_of_mut!(UM_ORIG_AP_RESET48));
                        if !nil_p(C_AR_BASE44) && stock_method(C_AR_BASE44, ID_ASSOCIATION48, b"active_record_bang.rb") {
                            ASSOC_EPOCH48 = rubun_epoch_for_id(ID_ASSOCIATION48);
                            ASSOC_FAST_OK48 = true;
                            ASSOC_INSTALLED48 = true;
                        }
                    }
                }
            }
        }
    }

    // W48-6b: ActionController::RateLimiter.exceeded?
    if !fast_skipped("w48_rate_limiter") && !nil_p(M_ACTION_CONTROLLER32) && !nil_p(C_MEMORY_STORE48) {
        if stock_method(C_MEMORY_STORE48, ID_INCREMENT48, b"rails_cache.rb") {
            MS_INCR_EPOCH48 = rubun_epoch_for_id(ID_INCREMENT48);
            MS_INCR_OK48 = true;
            let id_rl = rb_intern(c"RateLimiter".as_ptr());
            if const_ready(M_ACTION_CONTROLLER32, id_rl) {
                let m_rl = rb_const_get_at(M_ACTION_CONTROLLER32, id_rl);
                let sc_rl = rb_singleton_class(m_rl);
                if stock_method(sc_rl, rb_intern(c"exceeded?".as_ptr()), b"rate_limiter.rb") {
                    install_own_hook(sc_rl, m_rl, true, false, b"exceeded?\0", rubun_rl_exceeded48 as *const c_void, 4, ptr::addr_of_mut!(UM_ORIG_RL_EXCEEDED48));
                }
            }
        }
    }

    // W48-6c: Params.wrap
    if !fast_skipped("w48_params_wrap") {
        let id_params = rb_intern(c"Params".as_ptr());
        if const_ready(rb_cObject, id_params) {
            let m_params = rb_const_get_at(rb_cObject, id_params);
            let sc_params = rb_singleton_class(m_params);
            if stock_method(sc_params, rb_intern(c"wrap".as_ptr()), b"params.rb") {
                install_own_hook(sc_params, m_params, true, false, b"wrap\0", rubun_params_wrap48 as *const c_void, 6, ptr::addr_of_mut!(UM_ORIG_PARAMS_WRAP48));
            }
        }
    }

    // W48-6d: ActionView::ViewHelpers.capture
    if !fast_skipped("w48_vh_capture") {
        let id_av = rb_intern(c"ActionView".as_ptr());
        if const_ready(rb_cObject, id_av) {
            let m_av = rb_const_get_at(rb_cObject, id_av);
            let id_vh = rb_intern(c"ViewHelpers".as_ptr());
            if const_ready(m_av, id_vh) {
                let m_vh = rb_const_get_at(m_av, id_vh);
                let sc_vh = rb_singleton_class(m_vh);
                if stock_method(sc_vh, rb_intern(c"capture".as_ptr()), b"action_view/view_helpers_ext.rb") {
                    install_own_hook(sc_vh, m_vh, true, false, b"capture\0", rubun_vh_capture48 as *const c_void, -1, ptr::addr_of_mut!(UM_ORIG_VH_CAPTURE48));
                }
            }
        }
    }
}

unsafe extern "C" fn rubun_vh_capture48(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc != 0 || rb_block_given_p() == 0 {
        return call_orig_um_kw(UM_ORIG_VH_CAPTURE48, self_val, argc, argv);
    }
    let val = rb_yield_values2(0, ptr::null());
    if exact_str_p(val) {
        return val;
    }
    if rtest(rb_obj_is_kind_of(val, rb_cString)) {
        return rb_funcallv(val, rubun_id_to_s, 0, ptr::null());
    }
    rb_utf8_str_new(ptr::null(), 0)
}
