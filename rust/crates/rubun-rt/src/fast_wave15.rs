#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_wave15.rs — Wave 15 Production +YJIT Guarded Accelerators
 *
 * 100% general Rails 8.1 & Ruby ecosystem fastpaths targeting steady-state +YJIT
 * bottlenecks revealed by X-ray profiling:
 *
 *   1. I18n::Base#config, #locale, #translate / #t:
 *        - Direct Fiber[:i18n_config] + owner check (eliminates 7 Ruby calls per config access)
 *        - Lock-free 256-slot epoch-guarded cache for simple I18n.translate calls
 *          (handles both hits and default-value fallbacks with zero MissingTranslation allocs;
 *           invalidated immediately on backend.store_translations / reload! / const_epoch)
 *   2. ActiveRecord::Result#hash_rows & JoinDependency::JoinPart#extract_record:
 *        - Direct C hash materialization with pre-sized rb_hash_new_capa
 *        - Cached (column_names_with_alias, column_indexes) direct-index extraction plan
 *          (eliminates tens of thousands of Ruby calls on eager_load / LEFT OUTER JOIN queries)
 *   3. ActiveSupport::TimeWithZone#xmlschema / #iso8601 / #rfc3339 & #utc + Time#xmlschema / #iso8601:
 *        - Branchless Howard Hinnant civil_from_days stack-buffer formatter (0 intermediate strings,
 *          0 regexes, 0 lazy @time allocation for non-UTC zones)
 *   4. ActionDispatch::RemoteIp::GetIp#calculate_ip & #to_s:
 *        - Native IPv4 parser + TRUSTED_PROXIES CIDR bitmask fastpath
 *          (eliminates ~250 pure-Ruby IPAddr calls per HTTP request)
 */

use crate::core_rt::*;
use crate::fast_rails::{fast_skipped, inherited_stock_method, rails_version_814, stock_method};
use crate::fast_wave13::rubun_lazy_attr_fetch_value_fast;
use crate::patch_rt::rubun_lookup_const_path;
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::ptr;

#[inline(always)]
fn fnv1a_bytes(mut h: u64, b: &[u8]) -> u64 {
    for &c in b {
        h ^= c as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[inline(always)]
fn fnv1a_u64(mut h: u64, v: u64) -> u64 {
    h ^= v;
    h.wrapping_mul(0x100000001b3)
}

/* ============================================================================
 * 1. I18n::Base#config, #locale, #translate / #t — Direct Fiber + 256-Slot Cache
 * ============================================================================ */

const I18N_CACHE_SIZE: usize = 256;
const I18N_MAX_KEY_LEN: usize = 128;
const I18N_MAX_VAL_LEN: usize = 512;

#[derive(Copy, Clone, PartialEq, Eq)]
enum I18nDefKind {
    None,
    Nil,
    EmptyHash,
    Str,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum I18nValKind {
    Immediate,
    EmptyHash,
    Str,
    FlatHash,
}

struct I18nCacheEntry {
    hash: u64,
    const_epoch: u64,
    i18n_gen: u64,
    locale: VALUE,
    backend: VALUE,
    translations: VALUE,
    is_sym_key: bool,
    key: Vec<u8>,
    scope: Vec<u8>,
    has_scope: bool,
    def_kind: I18nDefKind,
    def_str: Vec<u8>,
    val_kind: I18nValKind,
    val_imm: VALUE,
    val_str: Vec<u8>,
    valid: bool,
}

static mut I18N_CACHE: Option<Vec<I18nCacheEntry>> = None;
static mut I18N_ROOTS: VALUE = QNIL;
static mut I18N_GEN: u64 = 1;

static mut m_I18n15: VALUE = QNIL;
static mut m_I18nBase15: VALUE = QNIL;
static mut c_I18nConfig15: VALUE = QNIL;
static mut c_I18nSimple15: VALUE = QNIL;
static mut c_Fiber15: VALUE = QNIL;

static mut sym_i18n_config: VALUE = QNIL;
static mut sym_i18n_locale: VALUE = QNIL;
static mut sym_i18n_default: VALUE = QNIL;
static mut sym_i18n_scope: VALUE = QNIL;
static mut sym_i18n_throw: VALUE = QNIL;
static mut sym_i18n_raise: VALUE = QNIL;

static mut id_ivar_i18n_owner: ID = 0;
static mut id_ivar_i18n_locale: ID = 0;
static mut id_ivar_i18n_init: ID = 0;
static mut id_ivar_i18n_translations: ID = 0;
static mut id_cvar_i18n_default_locale: ID = 0;
static mut id_cvar_i18n_backend: ID = 0;
static mut id_cvar_i18n_enforce_avail: ID = 0;
static mut id_cvar_i18n_avail_set: ID = 0;
static mut id_m_i18n_aref: ID = 0;
static mut id_m_i18n_locale: ID = 0;
static mut id_m_i18n_backend: ID = 0;

static mut id_orig_i18n_config: ID = 0;
static mut id_orig_i18n_locale: ID = 0;
static mut id_orig_i18n_translate: ID = 0;
static mut id_orig_i18n_store_trans: ID = 0;
static mut id_orig_i18n_reload: ID = 0;
static mut id_m_i18n_owned_by: ID = 0;
static mut I18N_OWNED_BY_BASE_EP: u64 = 0;
static mut I18N_OWNED_BY_STILL_STOCK: bool = true;

static mut I18N_AVAIL_ROOT: VALUE = QNIL; // 2-slot Ruby Array: [last_set, last_loc]
static mut I18N_AVAIL_GEN: u64 = 0;
static mut I18N_AVAIL_OK: bool = false;

#[inline(always)]
unsafe fn i18n_owned_by_still_stock() -> bool {
    if id_m_i18n_owned_by == 0 {
        return true;
    }
    let cur = rubun_epoch_for_id(id_m_i18n_owned_by);
    if cur == I18N_OWNED_BY_BASE_EP {
        return I18N_OWNED_BY_STILL_STOCK;
    }
    I18N_OWNED_BY_STILL_STOCK = stock_method(c_I18nConfig15, id_m_i18n_owned_by, b"/i18n/config.rb");
    I18N_OWNED_BY_BASE_EP = cur;
    I18N_OWNED_BY_STILL_STOCK
}

#[inline(always)]
unsafe fn i18n_config_fast() -> VALUE {
    if nil_p(c_Fiber15) || nil_p(c_I18nConfig15) || !i18n_owned_by_still_stock() {
        return QUNDEF;
    }
    let cur = rb_funcallv(c_Fiber15, id_m_i18n_aref, 1, &sym_i18n_config);
    if !special_const_p(cur) && rbasic_class(cur) == c_I18nConfig15 {
        if rb_attr_get(cur, id_ivar_i18n_owner) == rb_fiber_current() {
            return cur;
        }
    }
    QUNDEF
}

#[inline]
unsafe fn i18n_locale_allowed_fast(loc: VALUE) -> bool {
    if loc == QFALSE || nil_p(loc) || nil_p(c_I18nConfig15) {
        return false;
    }
    if rb_cvar_defined(c_I18nConfig15, id_cvar_i18n_enforce_avail) == QFALSE {
        return false;
    }
    if !rtest(rb_cvar_get(c_I18nConfig15, id_cvar_i18n_enforce_avail)) {
        return true;
    }
    if rb_cvar_defined(c_I18nConfig15, id_cvar_i18n_avail_set) == QFALSE {
        return false;
    }
    let set = rb_cvar_get(c_I18nConfig15, id_cvar_i18n_avail_set);
    if special_const_p(set) {
        return false;
    }
    if nil_p(I18N_AVAIL_ROOT) {
        I18N_AVAIL_ROOT = rb_ary_new_capa(2);
        rb_ary_store(I18N_AVAIL_ROOT, 1, QNIL);
        rubun_gc_pin(I18N_AVAIL_ROOT);
    }
    if I18N_AVAIL_GEN == I18N_GEN
        && rarray_aref(I18N_AVAIL_ROOT, 0) == set
        && rarray_aref(I18N_AVAIL_ROOT, 1) == loc
    {
        return I18N_AVAIL_OK;
    }
    let ok = rb_funcallv(set, rubun_id_include_p, 1, &loc) == QTRUE;
    rb_ary_store(I18N_AVAIL_ROOT, 0, set);
    rb_ary_store(I18N_AVAIL_ROOT, 1, loc);
    I18N_AVAIL_GEN = I18N_GEN;
    I18N_AVAIL_OK = ok;
    ok
}

#[inline(always)]
pub(crate) unsafe fn i18n_locale_fast() -> VALUE {
    let cfg = i18n_config_fast();
    if cfg != QUNDEF {
        let loc = rb_attr_get(cfg, id_ivar_i18n_locale);
        if !nil_p(loc) {
            return loc;
        }
        if rb_cvar_defined(c_I18nConfig15, id_cvar_i18n_default_locale) != QFALSE {
            let dloc = rb_cvar_get(c_I18nConfig15, id_cvar_i18n_default_locale);
            if !nil_p(dloc) {
                return dloc;
            }
        }
    }
    if !nil_p(m_I18n15) && id_m_i18n_locale != 0 {
        return rb_funcallv(m_I18n15, id_m_i18n_locale, 0, ptr::null());
    }
    QNIL
}

#[inline(always)]
pub(crate) unsafe fn i18n_backend_fast() -> VALUE {
    if !nil_p(c_I18nConfig15) && rb_cvar_defined(c_I18nConfig15, id_cvar_i18n_backend) != QFALSE {
        let b = rb_cvar_get(c_I18nConfig15, id_cvar_i18n_backend);
        if !nil_p(b) {
            return b;
        }
    }
    if !nil_p(m_I18n15) && id_m_i18n_backend != 0 {
        return rb_funcallv(m_I18n15, id_m_i18n_backend, 0, ptr::null());
    }
    QNIL
}

unsafe extern "C" fn rubun_i18n_config(self_val: VALUE) -> VALUE {
    if self_val == m_I18n15 {
        let cfg = i18n_config_fast();
        if cfg != QUNDEF {
            return cfg;
        }
    }
    rb_funcallv(self_val, id_orig_i18n_config, 0, ptr::null())
}

unsafe extern "C" fn rubun_i18n_locale(self_val: VALUE) -> VALUE {
    if self_val == m_I18n15 {
        let cfg = i18n_config_fast();
        if cfg != QUNDEF {
            let loc = rb_attr_get(cfg, id_ivar_i18n_locale);
            if !nil_p(loc) {
                return loc;
            }
            if rb_cvar_defined(c_I18nConfig15, id_cvar_i18n_default_locale) != QFALSE {
                let dloc = rb_cvar_get(c_I18nConfig15, id_cvar_i18n_default_locale);
                if !nil_p(dloc) {
                    return dloc;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_i18n_locale, 0, ptr::null())
}

unsafe extern "C" fn rubun_i18n_store_translations(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    I18N_GEN = I18N_GEN.wrapping_add(1);
    rb_funcallv_kw(self_val, id_orig_i18n_store_trans, argc, argv as *const VALUE, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_i18n_reload(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    I18N_GEN = I18N_GEN.wrapping_add(1);
    rb_funcallv_kw(self_val, id_orig_i18n_reload, argc, argv as *const VALUE, rb_pass_called_keywords())
}

struct I18nKwParse {
    ok: bool,
    locale: VALUE,
    scope: VALUE,
    has_scope: bool,
    def_kind: I18nDefKind,
    def_val: VALUE,
}

unsafe extern "C" fn i18n_parse_kw_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let st = &mut *(arg as *mut I18nKwParse);
    if k == sym_i18n_locale {
        if nil_p(v) || symbol_p(v) {
            st.locale = v;
            return 0;
        }
        st.ok = false;
        return 1;
    }
    if k == sym_i18n_default {
        if nil_p(v) {
            st.def_kind = I18nDefKind::Nil;
            return 0;
        }
        if exact_hash_p(v) && rhash_size(v) == 0 {
            st.def_kind = I18nDefKind::EmptyHash;
            return 0;
        }
        if exact_str_p(v) && (rstring_len(v) as usize) <= I18N_MAX_KEY_LEN {
            st.def_kind = I18nDefKind::Str;
            st.def_val = v;
            return 0;
        }
        st.ok = false;
        return 1;
    }
    if k == sym_i18n_scope {
        if nil_p(v) {
            st.has_scope = false;
            return 0;
        }
        if symbol_p(v) || (exact_str_p(v) && (rstring_len(v) as usize) <= I18N_MAX_KEY_LEN) {
            st.scope = v;
            st.has_scope = true;
            return 0;
        }
        st.ok = false;
        return 1;
    }
    if k == sym_i18n_throw || k == sym_i18n_raise {
        if !rtest(v) {
            return 0;
        }
        st.ok = false;
        return 1;
    }
    // Interpolation variables or other options -> fallback
    st.ok = false;
    1
}

struct FlatHashCheck {
    ok: bool,
    count: usize,
}

unsafe extern "C" fn i18n_flat_hash_check_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let st = &mut *(arg as *mut FlatHashCheck);
    st.count += 1;
    if st.count > 24 {
        st.ok = false;
        return 1;
    }
    let k_ok = symbol_p(k) || exact_str_p(k);
    let v_ok = nil_p(v) || v == QTRUE || v == QFALSE || fixnum_p(v) || symbol_p(v) || (exact_str_p(v) && obj_frozen(v));
    if !k_ok || !v_ok {
        st.ok = false;
        return 1;
    }
    0
}

unsafe extern "C" fn rubun_i18n_translate(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if self_val == m_I18n15 && (argc == 1 || argc == 2) {
        let key = *argv;
        let is_sym_key = symbol_p(key);
        let key_str = if is_sym_key {
            rb_sym2str(key)
        } else if exact_str_p(key) {
            key
        } else {
            QNIL
        };
        if !nil_p(key_str) {
            let klen = rstring_len(key_str) as usize;
            if klen > 0 && klen <= I18N_MAX_KEY_LEN {
                let mut kwp = I18nKwParse {
                    ok: true,
                    locale: QNIL,
                    scope: QNIL,
                    has_scope: false,
                    def_kind: I18nDefKind::None,
                    def_val: QNIL,
                };
                if argc == 2 {
                    let kw = *argv.add(1);
                    if rb_keyword_given_p() != 0 && exact_hash_p(kw) {
                        if rhash_size(kw) > 0 {
                            rb_hash_foreach(kw, i18n_parse_kw_cb, &mut kwp as *mut I18nKwParse as VALUE);
                        }
                    } else {
                        kwp.ok = false;
                    }
                }
                if kwp.ok {
                    let locale = if !nil_p(kwp.locale) { kwp.locale } else { i18n_locale_fast() };
                    let backend = i18n_backend_fast();
                    if symbol_p(locale)
                        && !special_const_p(backend)
                        && rbasic_class(backend) == c_I18nSimple15
                        && rb_attr_get(backend, id_ivar_i18n_init) == QTRUE
                    {
                        let translations = rb_attr_get(backend, id_ivar_i18n_translations);
                        let key_bytes = std::slice::from_raw_parts(rstring_ptr(key_str), klen);
                        let scope_str = if kwp.has_scope {
                            if symbol_p(kwp.scope) { rb_sym2str(kwp.scope) } else { kwp.scope }
                        } else {
                            QNIL
                        };
                        let scope_bytes: &[u8] = if !nil_p(scope_str) {
                            std::slice::from_raw_parts(rstring_ptr(scope_str), rstring_len(scope_str) as usize)
                        } else {
                            &[]
                        };
                        let def_bytes: &[u8] = if kwp.def_kind == I18nDefKind::Str {
                            std::slice::from_raw_parts(rstring_ptr(kwp.def_val), rstring_len(kwp.def_val) as usize)
                        } else {
                            &[]
                        };

                        let mut h: u64 = 0xcbf29ce484222325;
                        h = fnv1a_u64(h, locale as u64);
                        h = fnv1a_u64(h, is_sym_key as u64);
                        h = fnv1a_bytes(h, key_bytes);
                        h = fnv1a_u64(h, kwp.has_scope as u64);
                        if kwp.has_scope {
                            h = fnv1a_bytes(h, scope_bytes);
                        }
                        h = fnv1a_u64(h, kwp.def_kind as u64);
                        if kwp.def_kind == I18nDefKind::Str {
                            h = fnv1a_bytes(h, def_bytes);
                        }
                        let slot = (h as usize) & (I18N_CACHE_SIZE - 1);
                        let ep = rubun_const_epoch;
                        let gen = I18N_GEN;

                        if let Some(ref cache) = I18N_CACHE {
                            let e = &cache[slot];
                            if e.valid
                                && e.hash == h
                                && e.const_epoch == ep
                                && e.i18n_gen == gen
                                && e.locale == locale
                                && e.backend == backend
                                && e.translations == translations
                                && e.is_sym_key == is_sym_key
                                && e.has_scope == kwp.has_scope
                                && e.def_kind == kwp.def_kind
                                && e.key.as_slice() == key_bytes
                                && (!kwp.has_scope || e.scope.as_slice() == scope_bytes)
                                && (kwp.def_kind != I18nDefKind::Str || e.def_str.as_slice() == def_bytes)
                            {
                                return match e.val_kind {
                                    I18nValKind::Immediate => e.val_imm,
                                    I18nValKind::EmptyHash => rb_hash_new(),
                                    I18nValKind::Str => rb_utf8_str_new(e.val_str.as_ptr() as *const c_char, e.val_str.len() as c_long),
                                    I18nValKind::FlatHash => rb_hash_dup(rarray_aref(I18N_ROOTS, slot as isize)),
                                };
                            }
                        }

                        // Miss: call original once and cache safe result
                        let res = rb_funcallv_kw(self_val, id_orig_i18n_translate, argc, argv as *const VALUE, rb_pass_called_keywords());
                        let mut vk: Option<I18nValKind> = None;
                        let mut root_val = QNIL;
                        if nil_p(res) || res == QTRUE || res == QFALSE || fixnum_p(res) || static_sym_p(res) {
                            vk = Some(I18nValKind::Immediate);
                        } else if exact_str_p(res) && (rstring_len(res) as usize) <= I18N_MAX_VAL_LEN {
                            vk = Some(I18nValKind::Str);
                        } else if exact_hash_p(res) {
                            if rhash_size(res) == 0 {
                                vk = Some(I18nValKind::EmptyHash);
                            } else {
                                let mut chk = FlatHashCheck { ok: true, count: 0 };
                                rb_hash_foreach(res, i18n_flat_hash_check_cb, &mut chk as *mut FlatHashCheck as VALUE);
                                if chk.ok {
                                    vk = Some(I18nValKind::FlatHash);
                                    root_val = rb_hash_dup(res);
                                }
                            }
                        }

                        if let Some(kind) = vk {
                            if !static_sym_p(locale) {
                                rubun_gc_pin(locale);
                            }
                            if let Some(ref mut cache) = I18N_CACHE {
                                let e = &mut cache[slot];
                                e.hash = h;
                                e.const_epoch = ep;
                                e.i18n_gen = gen;
                                e.locale = locale;
                                e.backend = backend;
                                e.translations = translations;
                                e.is_sym_key = is_sym_key;
                                e.key.clear();
                                e.key.extend_from_slice(key_bytes);
                                e.has_scope = kwp.has_scope;
                                e.scope.clear();
                                if kwp.has_scope {
                                    e.scope.extend_from_slice(scope_bytes);
                                }
                                e.def_kind = kwp.def_kind;
                                e.def_str.clear();
                                if kwp.def_kind == I18nDefKind::Str {
                                    e.def_str.extend_from_slice(def_bytes);
                                }
                                e.val_kind = kind;
                                e.val_imm = if kind == I18nValKind::Immediate { res } else { QNIL };
                                e.val_str.clear();
                                if kind == I18nValKind::Str {
                                    let rlen = rstring_len(res) as usize;
                                    e.val_str.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(res), rlen));
                                }
                                rb_ary_store(I18N_ROOTS, slot as c_long, root_val);
                                e.valid = true;
                            }
                        }
                        return res;
                    }
                }
            }
        }
    }
    rb_funcallv_kw(self_val, id_orig_i18n_translate, argc, argv as *const VALUE, rb_pass_called_keywords())
}

/* ============================================================================
 * 2. ActiveRecord::Result#hash_rows & JoinDependency::JoinPart#extract_record
 * ============================================================================ */

static mut c_ARResult15: VALUE = QNIL;
static mut c_ARIndexedRow15: VALUE = QNIL;
static mut c_JoinDepCol15: VALUE = QNIL;

static mut id_ivar_res_columns: ID = 0;
static mut id_ivar_res_rows: ID = 0;
static mut id_ivar_res_hash_rows: ID = 0;
static mut id_ivar_ir_col_idx: ID = 0;
static mut id_ivar_ir_row: ID = 0;

static mut id_orig_res_hash_rows: ID = 0;
static mut id_orig_jp_extract_rec: ID = 0;

const JP_PLAN_CAP: usize = 32;

struct JpPlan {
    len: usize,
    row_idxs: Vec<isize>,
    valid: bool,
}

static mut JP_PLANS: Option<Vec<JpPlan>> = None;
// GC-pinned Ruby Array storing 4 VALUEs per slot: [cols_ary, cols_first, col_idx, names_ary]
// Reading VALUEs from this Ruby Array guarantees GC marking AND GC.compact pointer updates!
static mut JP_PLAN_ROOTS: VALUE = QNIL;
static mut JP_PLAN_NEXT: usize = 0;

unsafe extern "C" fn rubun_ar_result_hash_rows(self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) == c_ARResult15 {
        let cached = rb_attr_get(self_val, id_ivar_res_hash_rows);
        if !nil_p(cached) {
            return cached;
        }
        let cols = rb_attr_get(self_val, id_ivar_res_columns);
        let rows = rb_attr_get(self_val, id_ivar_res_rows);
        if exact_ary_p(cols) && exact_ary_p(rows) {
            let ncols = rarray_len(cols) as usize;
            let nrows = rarray_len(rows) as usize;
            if nrows == 0 {
                let out = rb_ary_new();
                rb_ivar_set(self_val, id_ivar_res_hash_rows, out);
                return out;
            }
            // Build deduplicated (col_name_idx, last_row_idx) using pure integer indices
            // (never stores Ruby VALUEs in a Rust Vec across allocations -> 100% GC.compact safe!)
            let mut pairs: Vec<(isize, isize)> = Vec::with_capacity(ncols);
            let mut ok_cols = true;
            let ht_cap = (ncols.saturating_mul(2)).next_power_of_two().max(16);
            let ht_mask = ht_cap - 1;
            let mut ht: Vec<i32> = vec![-1; ht_cap];
            for i in 0..ncols {
                let cname = rarray_aref(cols, i as isize);
                if !exact_str_p(cname) {
                    ok_cols = false;
                    break;
                }
                let clen = rstring_len(cname);
                let cp = rstring_ptr(cname);
                let h = fnv1a_bytes(0xcbf29ce484222325, std::slice::from_raw_parts(cp, clen as usize)) as usize;
                let mut slot = h & ht_mask;
                loop {
                    let cur = ht[slot];
                    if cur < 0 {
                        ht[slot] = pairs.len() as i32;
                        pairs.push((i as isize, i as isize));
                        break;
                    }
                    let prev = rarray_aref(cols, pairs[cur as usize].0);
                    if prev == cname
                        || (rstring_len(prev) == clen
                            && libc::memcmp(rstring_ptr(prev) as *const c_void, cp as *const c_void, clen as usize) == 0)
                    {
                        pairs[cur as usize].1 = i as isize;
                        break;
                    }
                    slot = (slot + 1) & ht_mask;
                }
            }
            if ok_cols {
                let nuniq = pairs.len() as c_long;
                let out = rb_ary_new_capa(nrows as c_long);
                let mut ok = true;
                for ri in 0..nrows {
                    let row = rarray_aref(rows, ri as isize);
                    if !exact_ary_p(row) {
                        ok = false;
                        break;
                    }
                    let rlen = rarray_len(row);
                    let h = rb_hash_new_capa(nuniq);
                    for &(col_i, val_i) in &pairs {
                        let cname = rarray_aref(cols, col_i);
                        let v = if val_i < rlen { rarray_aref(row, val_i) } else { QNIL };
                        rb_hash_aset(h, cname, v);
                    }
                    rb_ary_push(out, h);
                }
                if ok {
                    rb_ivar_set(self_val, id_ivar_res_hash_rows, out);
                    return out;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_res_hash_rows, 0, ptr::null())
}

unsafe extern "C" fn rubun_join_part_extract_record(
    self_val: VALUE,
    row: VALUE,
    cols_with_alias: VALUE,
) -> VALUE {
    if exact_ary_p(cols_with_alias) && !special_const_p(row) {
        let len = rarray_len(cols_with_alias) as usize;
        if len == 0 {
            return rb_hash_new();
        }
        let rcls = rbasic_class(row);
        if rcls == rb_cHash {
            let h = rb_hash_new_capa(len as c_long);
            for i in 0..len {
                let col = rarray_aref(cols_with_alias, i as isize);
                if special_const_p(col) || rbasic_class(col) != c_JoinDepCol15 {
                    let args = [row, cols_with_alias];
                    return rb_funcallv(self_val, id_orig_jp_extract_rec, 2, args.as_ptr());
                }
                let name = rstruct_get(col, 0);
                let alias = rstruct_get(col, 1);
                let val = rb_hash_lookup2(row, alias, QNIL);
                rb_hash_aset(h, name, val);
            }
            return h;
        }
        if !nil_p(c_ARIndexedRow15) && rcls == c_ARIndexedRow15 {
            let col_idx = rb_attr_get(row, id_ivar_ir_col_idx);
            let raw_row = rb_attr_get(row, id_ivar_ir_row);
            if exact_hash_p(col_idx) && exact_ary_p(raw_row) {
                let first_col = rarray_aref(cols_with_alias, 0);
                let rlen = rarray_len(raw_row);

                // Check cached direct-index plan (reading all VALUEs from GC-tracked JP_PLAN_ROOTS)
                if let Some(ref plans) = JP_PLANS {
                    for (si, p) in plans.iter().enumerate() {
                        if p.valid && p.len == len {
                            let base = (si * 4) as isize;
                            if rarray_aref(JP_PLAN_ROOTS, base) == cols_with_alias
                                && rarray_aref(JP_PLAN_ROOTS, base + 1) == first_col
                                && rarray_aref(JP_PLAN_ROOTS, base + 2) == col_idx
                            {
                                let names_ary = rarray_aref(JP_PLAN_ROOTS, base + 3);
                                let h = rb_hash_new_capa(len as c_long);
                                for (k, &idx) in p.row_idxs.iter().enumerate() {
                                    let name = rarray_aref(names_ary, k as isize);
                                    let v = if idx >= 0 && idx < rlen { rarray_aref(raw_row, idx) } else { QNIL };
                                    rb_hash_aset(h, name, v);
                                }
                                return h;
                            }
                        }
                    }
                }

                // Build plan and extract simultaneously
                let mut row_idxs = Vec::with_capacity(len);
                let names_ary = rb_ary_new_capa(len as c_long);
                let h = rb_hash_new_capa(len as c_long);
                let mut ok = true;
                for i in 0..len {
                    let col = rarray_aref(cols_with_alias, i as isize);
                    if special_const_p(col) || rbasic_class(col) != c_JoinDepCol15 {
                        ok = false;
                        break;
                    }
                    let name = rstruct_get(col, 0);
                    let alias = rstruct_get(col, 1);
                    let iv = rb_hash_lookup2(col_idx, alias, QUNDEF);
                    let idx: isize = if fixnum_p(iv) { fix2long(iv) as isize } else { -1 };
                    let v = if idx >= 0 && idx < rlen { rarray_aref(raw_row, idx) } else { QNIL };
                    rb_hash_aset(h, name, v);
                    rb_ary_push(names_ary, name);
                    row_idxs.push(idx);
                }
                if ok {
                    if let Some(ref mut plans) = JP_PLANS {
                        let slot = JP_PLAN_NEXT & (JP_PLAN_CAP - 1);
                        JP_PLAN_NEXT = JP_PLAN_NEXT.wrapping_add(1);
                        let p = &mut plans[slot];
                        p.len = len;
                        p.row_idxs = row_idxs;
                        p.valid = true;
                        let base = (slot * 4) as c_long;
                        rb_ary_store(JP_PLAN_ROOTS, base, cols_with_alias);
                        rb_ary_store(JP_PLAN_ROOTS, base + 1, first_col);
                        rb_ary_store(JP_PLAN_ROOTS, base + 2, col_idx);
                        rb_ary_store(JP_PLAN_ROOTS, base + 3, names_ary);
                    }
                    return h;
                }
            }
        }
    }
    let args = [row, cols_with_alias];
    rb_funcallv(self_val, id_orig_jp_extract_rec, 2, args.as_ptr())
}

/* ============================================================================
 * 3. ActiveSupport::TimeWithZone#xmlschema / #iso8601 / #utc & Time#xmlschema
 * ============================================================================ */

static mut c_ASTimeWithZone15: VALUE = QNIL;
static mut c_ASTimeZone15: VALUE = QNIL;
static mut c_ASDuration15: VALUE = QNIL;
static mut m_Comparable15: VALUE = QNIL;
static mut c_Date15: VALUE = QNIL;
static mut m_DateAndTimeZones15: VALUE = QNIL;
static mut m_ASIsoExec15: VALUE = QNIL;
static mut c_I18nBackendBase15: VALUE = QNIL;
static mut m_AVTransHelper15: VALUE = QNIL;

static mut id_ivar_twz15_utc: ID = 0;
static mut id_ivar_twz15_time: ID = 0;
static mut id_ivar_twz15_is_utc: ID = 0;
static mut id_ivar_twz15_period: ID = 0;
static mut id_ivar_twz15_tz: ID = 0;
static mut id_ivar_tz_tzinfo15: ID = 0;
static mut id_ivar_zone_default15: ID = 0;
static mut id_ivar_dur_val15: ID = 0;
static mut id_ivar_dur_parts15: ID = 0;
static mut id_ivar_dur_var15: ID = 0;
static mut sym_dur_seconds15: VALUE = QNIL;
static mut sym_dur_minutes15: VALUE = QNIL;
static mut sym_dur_hours15: VALUE = QNIL;
static mut id_m_seconds15: ID = 0;
static mut id_m_minutes15: ID = 0;
static mut id_m_hours15: ID = 0;
static mut DUR_PARTS_CACHE15: VALUE = QNIL;
const DUR_PARTS_CACHE_LIMIT: usize = 128;
static mut id_m_period_for_utc15: ID = 0;
static mut id_m_utc_total_offset15: ID = 0;
static mut id_m_abbreviation15: ID = 0;
static mut id_m_utc_p15: ID = 0;
static mut id_m_utc_offset15: ID = 0;
static mut id_m_utc15: ID = 0;
static mut id_m_getutc15: ID = 0;
static mut id_m_in_time_zone15: ID = 0;
static mut id_m_to_date15: ID = 0;
static mut id_m_find_zone_bang15: ID = 0;
static mut id_m_zone15: ID = 0;
static mut id_m_zone_default15: ID = 0;
static mut id_m_current15: ID = 0;
static mut id_m_now15: ID = 0;
static mut id_m_time_now15: ID = 0;
static mut id_m_sum15: ID = 0;
static mut id_m_since15: ID = 0;
static mut id_m_cmp15: ID = 0;
static mut id_m_civil15: ID = 0;
static mut id_m_l15: ID = 0;
static mut id_m_localize15: ID = 0;
static mut id_m_trans_loc_fmt15: ID = 0;
static mut id_m_strftime15: ID = 0;
static mut id_m_enforce_avail15: ID = 0;
static mut id_m_locale_avail15: ID = 0;
static mut id_m_srcloc15: ID = 0;
static mut sym_time_zone15: VALUE = QNIL;

static mut id_orig_twz_xmlschema: ID = 0;
static mut id_orig_time_xmlschema: ID = 0;
static mut id_orig_time_current: ID = 0;
static mut id_orig_tz_now: ID = 0;
static mut id_orig_dur_ago: ID = 0;
static mut id_orig_dur_since: ID = 0;
static mut id_orig_twz_minus: ID = 0;
static mut id_orig_twz_plus: ID = 0;
static mut id_orig_num_seconds: ID = 0;
static mut id_orig_num_minutes: ID = 0;
static mut id_orig_num_hours: ID = 0;
static mut W25_TIME_CURRENT_PATCHED: bool = false;
static mut W25_TZ_NOW_PATCHED: bool = false;
static mut W25_TWZ_MINUS_PATCHED: bool = false;
static mut W25_TWZ_PLUS_PATCHED: bool = false;

/// Howard Hinnant's branchless Gregorian days-since-1970-01-01 to (year, month, day).
#[inline(always)]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

#[inline(always)]
fn put_2d(buf: &mut [u8], pos: usize, v: u32) {
    buf[pos] = b'0' + ((v / 10) as u8);
    buf[pos + 1] = b'0' + ((v % 10) as u8);
}

#[inline(always)]
fn put_4d(buf: &mut [u8], pos: usize, v: u32) {
    buf[pos] = b'0' + ((v / 1000) as u8);
    buf[pos + 1] = b'0' + (((v / 100) % 10) as u8);
    buf[pos + 2] = b'0' + (((v / 10) % 10) as u8);
    buf[pos + 3] = b'0' + ((v % 10) as u8);
}

#[inline]
unsafe fn format_iso8601_str(
    utc_sec: i64,
    nsec: i64,
    offset_sec: i32,
    use_z_for_zero: bool,
    prec: i32,
) -> VALUE {
    let local_sec = utc_sec + (offset_sec as i64);
    let days = local_sec.div_euclid(86400);
    let rem = local_sec.rem_euclid(86400) as u32;
    let (year, mon, day) = civil_from_days(days);
    if !(0..=9999).contains(&year) {
        return QUNDEF;
    }
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let mut buf = [0u8; 40];
    put_4d(&mut buf, 0, year as u32);
    buf[4] = b'-';
    put_2d(&mut buf, 5, mon);
    buf[7] = b'-';
    put_2d(&mut buf, 8, day);
    buf[10] = b'T';
    put_2d(&mut buf, 11, hour);
    buf[13] = b':';
    put_2d(&mut buf, 14, min);
    buf[16] = b':';
    put_2d(&mut buf, 17, sec);
    let mut pos = 19usize;

    if prec > 0 {
        buf[pos] = b'.';
        pos += 1;
        let mut ns = nsec.clamp(0, 999_999_999) as u32;
        let mut digits = [b'0'; 9];
        for i in (0..9).rev() {
            digits[i] = b'0' + (ns % 10) as u8;
            ns /= 10;
        }
        let p = prec as usize;
        buf[pos..pos + p].copy_from_slice(&digits[..p]);
        pos += p;
    }

    if offset_sec == 0 && use_z_for_zero {
        buf[pos] = b'Z';
        pos += 1;
    } else {
        let sign = if offset_sec < 0 { b'-' } else { b'+' };
        let abs_m = (offset_sec.unsigned_abs()) / 60;
        let oh = abs_m / 60;
        let om = abs_m % 60;
        if oh > 99 {
            return QUNDEF;
        }
        buf[pos] = sign;
        put_2d(&mut buf, pos + 1, oh);
        buf[pos + 3] = b':';
        put_2d(&mut buf, pos + 4, om);
        pos += 6;
    }

    rb_usascii_str_new(buf.as_ptr() as *const c_char, pos as c_long)
}

#[inline(always)]
unsafe fn parse_iso_prec(argc: c_int, argv: *mut VALUE) -> Option<i32> {
    if argc == 0 {
        return Some(0);
    }
    let v = *argv;
    if nil_p(v) {
        return Some(0);
    }
    if fixnum_p(v) {
        let p = fix2long(v);
        if p <= 0 {
            return Some(0);
        }
        if p <= 9 {
            return Some(p as i32);
        }
    }
    None
}

unsafe extern "C" fn rubun_twz_xmlschema(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc <= 1 && rbasic_class(self_val) == c_ASTimeWithZone15 {
        if let Some(prec) = parse_iso_prec(argc, argv) {
            static mut ivc_twz_utc: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_twz_is_utc: RubunIvarCache = RubunIvarCache::new();
            let utc_t = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_twz_utc), self_val, id_ivar_twz15_utc);
            if !special_const_p(utc_t) && rbasic_class(utc_t) == rb_cTime {
                let mut sec: i64 = 0;
                let mut nsec: i64 = 0;
                rubun_shim_time_timespec(utc_t, &mut sec, &mut nsec);
                let is_utc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_twz_is_utc), self_val, id_ivar_twz15_is_utc);
                if is_utc == QTRUE {
                    let s = format_iso8601_str(sec, nsec, 0, true, prec);
                    if s != QUNDEF {
                        return s;
                    }
                } else {
                    if let Some(off) = twz_offset_for_utc_fast(self_val, utc_t, sec) {
                        if off % 60 == 0 {
                            // TimeWithZone#xmlschema uses formatted_offset(true, "Z") -> "Z" when offset == 0
                            let s = format_iso8601_str(sec, nsec, off, true, prec);
                            if s != QUNDEF {
                                return s;
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_twz_xmlschema, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_time_xmlschema(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc <= 1 && rbasic_class(self_val) == rb_cTime {
        if let Some(prec) = parse_iso_prec(argc, argv) {
            let mut sec: i64 = 0;
            let mut nsec: i64 = 0;
            rubun_shim_time_timespec(self_val, &mut sec, &mut nsec);
            let is_utc = rb_funcallv(self_val, id_m_utc_p15, 0, ptr::null());
            if is_utc == QTRUE {
                let s = format_iso8601_str(sec, nsec, 0, true, prec);
                if s != QUNDEF {
                    return s;
                }
            } else {
                let off_v = rb_funcallv(self_val, id_m_utc_offset15, 0, ptr::null());
                if fixnum_p(off_v) {
                    let off = fix2long(off_v) as i32;
                    if off % 60 == 0 {
                        // Ruby Time#xmlschema uses "+00:00" when offset == 0 and !utc?
                        let s = format_iso8601_str(sec, nsec, off, false, prec);
                        if s != QUNDEF {
                            return s;
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_time_xmlschema, argc, argv as *const VALUE)
}

/* ============================================================================
 * 3c. Wave 23 AOT-Only Helpers (ZERO rb_define_method, ZERO rubun_aot_ids!)
 *     - rubun_aot_twz_sub (Time - Time, TWZ - TWZ, TWZ - Time)
 *     - rubun_aot_in_time_zone_to_date (fused <time/twz>.in_time_zone(z).to_date)
 *     - rubun_aot_localize_numeric (zero-Hash-alloc l/I18n.l numeric strftime)
 * ============================================================================ */

#[inline]
unsafe fn c_method_stock(klass: VALUE, mid: ID) -> bool {
    if rb_method_boundp(klass, mid, 0) == 0 {
        return false;
    }
    let sym = id2sym(mid);
    let um = rb_funcallv(klass, id_m_inst_method15, 1, &sym);
    if rb_funcallv(um, id_m_owner15, 0, ptr::null()) != klass {
        return false;
    }
    nil_p(rb_funcallv(um, id_m_srcloc15, 0, ptr::null()))
}

#[inline]
unsafe fn ensure_tz_period_cache_ready() -> bool {
    if nil_p(c_TZDataTimezone15) {
        let v = rubun_lookup_const_path(c"TZInfo::DataTimezone".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_TZDataTimezone15 = v;
            rubun_gc_pin(v);
        } else {
            return false;
        }
    }
    if nil_p(c_TZOffsetPeriod15) {
        let v = rubun_lookup_const_path(c"TZInfo::OffsetTimezonePeriod".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_TZOffsetPeriod15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(c_TZTransPeriod15) {
        let v = rubun_lookup_const_path(c"TZInfo::TransitionsTimezonePeriod".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_TZTransPeriod15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(c_TZTransition15) {
        let v = rubun_lookup_const_path(c"TZInfo::TimezoneTransition".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_TZTransition15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(TZ_PERIOD_ROOTS) {
        TZ_PERIOD_ROOTS = rb_ary_new_capa((TZ_CACHE_CAP * 2) as c_long);
        rb_ary_store(TZ_PERIOD_ROOTS, (TZ_CACHE_CAP * 2 - 1) as c_long, QNIL);
        rubun_gc_pin(TZ_PERIOD_ROOTS);
    }
    true
}

#[inline]
unsafe fn tz_period_for_utc_fast(tz_obj: VALUE, utc_sec: i64, utc_t: VALUE) -> Option<(VALUE, bool)> {
    if special_const_p(tz_obj) || nil_p(c_ASTimeZone15) || rbasic_class(tz_obj) != c_ASTimeZone15 {
        return None;
    }
    if !ensure_tz_period_cache_ready() {
        return None;
    }
    let tzinfo = rb_attr_get(tz_obj, id_ivar_tz_tzinfo15);
    if special_const_p(tzinfo) || rbasic_class(tzinfo) != c_TZDataTimezone15 {
        return None;
    }
    for i in 0..TZ_CACHE_CAP {
        let e = &TZ_PERIOD_CACHE[i];
        if e.valid
            && rarray_aref(TZ_PERIOD_ROOTS, (i * 2) as isize) == tzinfo
            && (!e.has_start || utc_sec >= e.start_ts)
            && (!e.has_end || utc_sec < e.end_ts)
        {
            return Some((rarray_aref(TZ_PERIOD_ROOTS, (i * 2 + 1) as isize), e.is_utc));
        }
    }
    let period = rb_funcallv(tzinfo, id_m_period_for_utc15, 1, &utc_t);
    if special_const_p(period) {
        return None;
    }
    let is_utc = tz_period_is_utc(period);
    tz_cache_store(tzinfo, period);
    Some((period, is_utc))
}

/// Pure-C read-only TZ_PERIOD_CACHE lookup for TimeWithZone JSON serialization (0 Ruby calls).
#[inline]
pub(crate) unsafe fn rubun_tz_offset_for_twz_cached(twz_val: VALUE, utc_sec: i64) -> Option<i32> {
    if nil_p(c_ASTimeZone15) || nil_p(c_TZDataTimezone15) || nil_p(TZ_PERIOD_ROOTS) {
        return None;
    }
    static mut ivc_jtz: RubunIvarCache = RubunIvarCache::new();
    let tz_obj = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_jtz), twz_val, id_ivar_twz15_tz);
    if special_const_p(tz_obj) || rbasic_class(tz_obj) != c_ASTimeZone15 {
        return None;
    }
    let tzinfo = rb_attr_get(tz_obj, id_ivar_tz_tzinfo15);
    if special_const_p(tzinfo) || rbasic_class(tzinfo) != c_TZDataTimezone15 {
        return None;
    }
    for i in 0..TZ_CACHE_CAP {
        let e = &TZ_PERIOD_CACHE[i];
        if e.valid
            && rarray_aref(TZ_PERIOD_ROOTS, (i * 2) as isize) == tzinfo
            && (!e.has_start || utc_sec >= e.start_ts)
            && (!e.has_end || utc_sec < e.end_ts)
        {
            return Some(e.utc_total_offset as i32);
        }
    }
    None
}

#[inline]
unsafe fn tz_offset_for_utc_fast(tz_obj: VALUE, utc_sec: i64, utc_t: VALUE, may_need_getutc: bool) -> Option<i32> {
    if special_const_p(tz_obj) || nil_p(c_ASTimeZone15) || rbasic_class(tz_obj) != c_ASTimeZone15 {
        return None;
    }
    if !ensure_tz_period_cache_ready() {
        return None;
    }
    let tzinfo = rb_attr_get(tz_obj, id_ivar_tz_tzinfo15);
    if special_const_p(tzinfo) || rbasic_class(tzinfo) != c_TZDataTimezone15 {
        return None;
    }
    for i in 0..TZ_CACHE_CAP {
        let e = &TZ_PERIOD_CACHE[i];
        if e.valid
            && rarray_aref(TZ_PERIOD_ROOTS, (i * 2) as isize) == tzinfo
            && (!e.has_start || utc_sec >= e.start_ts)
            && (!e.has_end || utc_sec < e.end_ts)
        {
            return Some(e.utc_total_offset as i32);
        }
    }
    let mut arg_t = utc_t;
    if may_need_getutc && rb_funcallv(arg_t, id_m_utc_p15, 0, ptr::null()) != QTRUE {
        arg_t = rb_funcallv(arg_t, id_m_getutc15, 0, ptr::null());
    }
    let period = rb_funcallv(tzinfo, id_m_period_for_utc15, 1, &arg_t);
    if special_const_p(period) {
        return None;
    }
    // Self-populate TZ_PERIOD_CACHE in case TZInfo was autoloaded after install().
    tz_cache_store(tzinfo, period);
    let off_v = rb_funcallv(period, id_m_utc_total_offset15, 0, ptr::null());
    if fixnum_p(off_v) {
        Some(fix2long(off_v) as i32)
    } else {
        None
    }
}

#[inline]
unsafe fn twz_offset_for_utc_fast(twz_val: VALUE, utc_t: VALUE, utc_sec: i64) -> Option<i32> {
    if !nil_p(c_ASTimeZone15) {
        let tz = rb_attr_get(twz_val, id_ivar_twz15_tz);
        if let Some(off) = tz_offset_for_utc_fast(tz, utc_sec, utc_t, false) {
            return Some(off);
        }
    }
    let mut period = rb_attr_get(twz_val, id_ivar_twz15_period);
    if nil_p(period) {
        let tz = rb_attr_get(twz_val, id_ivar_twz15_tz);
        if !special_const_p(tz) {
            period = rb_funcallv(tz, id_m_period_for_utc15, 1, &utc_t);
            rb_ivar_set(twz_val, id_ivar_twz15_period, period);
        }
    }
    if !special_const_p(period) {
        let off_v = rb_funcallv(period, id_m_utc_total_offset15, 0, ptr::null());
        if fixnum_p(off_v) {
            return Some(fix2long(off_v) as i32);
        }
    }
    None
}

const TZ_NAME_CAP: usize = 16;
#[derive(Copy, Clone)]
struct TzNameSlot {
    ep: u64,
    len: u8,
    bytes: [u8; 64],
}
static mut TZ_NAME_CACHE: [TzNameSlot; TZ_NAME_CAP] = [TzNameSlot {
    ep: 0,
    len: 0,
    bytes: [0u8; 64],
}; TZ_NAME_CAP];
static mut TZ_NAME_ROOTS: VALUE = QNIL;
static mut TZ_NAME_NEXT: usize = 0;

#[inline]
unsafe fn tz_find_by_name_fast(name_str: VALUE, ep: u64) -> VALUE {
    let slen = rstring_len(name_str) as usize;
    if slen == 0 || slen > 64 {
        return QUNDEF;
    }
    let sb = std::slice::from_raw_parts(rstring_ptr(name_str), slen);
    if nil_p(TZ_NAME_ROOTS) {
        TZ_NAME_ROOTS = rb_ary_new_capa(TZ_NAME_CAP as c_long);
        rb_ary_store(TZ_NAME_ROOTS, (TZ_NAME_CAP - 1) as c_long, QNIL);
        rubun_gc_pin(TZ_NAME_ROOTS);
    }
    for i in 0..TZ_NAME_CAP {
        let e = &TZ_NAME_CACHE[i];
        if e.ep == ep && (e.len as usize) == slen && &e.bytes[..slen] == sb {
            let v = rarray_aref(TZ_NAME_ROOTS, i as isize);
            if !special_const_p(v) && rbasic_class(v) == c_ASTimeZone15 {
                return v;
            }
        }
    }
    let tz = rb_funcallv(c_ASTimeZone15, id_m_i18n_aref, 1, &name_str);
    if !special_const_p(tz) && rbasic_class(tz) == c_ASTimeZone15 {
        let slot = TZ_NAME_NEXT & (TZ_NAME_CAP - 1);
        TZ_NAME_NEXT = TZ_NAME_NEXT.wrapping_add(1);
        rb_ary_store(TZ_NAME_ROOTS, slot as c_long, tz);
        TZ_NAME_CACHE[slot].ep = ep;
        TZ_NAME_CACHE[slot].len = slen as u8;
        TZ_NAME_CACHE[slot].bytes[..slen].copy_from_slice(sb);
        return tz;
    }
    QUNDEF
}

static mut W23_SUB_EP: u64 = 0;
static mut W23_SUB_TIME_OK: bool = false;
static mut W23_SUB_TWZ_OK: bool = false;

#[inline]
unsafe fn wave23_sub_check(need_time: bool, need_twz: bool) -> bool {
    let ep = rubun_wave23_tz_epoch
        .wrapping_add(rubun_const_epoch)
        .wrapping_add(rubun_mixin_epoch);
    if W23_SUB_EP != ep {
        if nil_p(c_ASTimeWithZone15) {
            let v = rubun_lookup_const_path(c"ActiveSupport::TimeWithZone".as_ptr());
            if rb_type_p(v, RUBY_T_CLASS) {
                c_ASTimeWithZone15 = v;
                rubun_gc_pin(v);
            }
        }
        W23_SUB_TIME_OK = rb_method_basic_definition_p(rb_cTime, rubun_id_minus) != 0
            || stock_method(
                rb_cTime,
                rubun_id_minus,
                b"/active_support/core_ext/time/calculations.rb",
            );
        W23_SUB_TWZ_OK = !nil_p(c_ASTimeWithZone15)
            && id_ivar_twz15_utc != 0
            && ((W25_TWZ_MINUS_PATCHED && c_method_stock(c_ASTimeWithZone15, rubun_id_minus))
                || stock_method(
                    c_ASTimeWithZone15,
                    rubun_id_minus,
                    b"/active_support/time_with_zone.rb",
                ));
        W23_SUB_EP = ep;
    }
    (!need_time || W23_SUB_TIME_OK) && (!need_twz || W23_SUB_TWZ_OK)
}

pub(crate) unsafe fn rubun_aot_twz_sub(a: VALUE, b: VALUE) -> VALUE {
    if special_const_p(a) || special_const_p(b) {
        return QUNDEF;
    }
    let ca = rbasic_class(a);
    let cb = rbasic_class(b);
    let a_time = ca == rb_cTime;
    let b_time = cb == rb_cTime;
    if a_time && b_time {
        if !wave23_sub_check(true, false) {
            return QUNDEF;
        }
        let mut sa: i64 = 0;
        let mut na: i64 = 0;
        let mut sb: i64 = 0;
        let mut nb: i64 = 0;
        rubun_shim_time_timespec(a, &mut sa, &mut na);
        rubun_shim_time_timespec(b, &mut sb, &mut nb);
        let ds = sa - sb;
        let dn = na - nb;
        let diff = if ds.abs() <= 4_000_000 {
            ((ds * 1_000_000_000 + dn) as f64) / 1_000_000_000.0
        } else {
            (ds as f64) + (dn as f64) / 1_000_000_000.0
        };
        return rb_float_new(diff);
    }
    if nil_p(c_ASTimeWithZone15) || ca != c_ASTimeWithZone15 {
        return QUNDEF;
    }
    let b_twz = cb == c_ASTimeWithZone15;
    if !b_time && !b_twz {
        return QUNDEF;
    }
    if !wave23_sub_check(false, true) {
        return QUNDEF;
    }
    static mut ivc_sub_twz_utc: RubunIvarCache = RubunIvarCache::new();
    let ta = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sub_twz_utc), a, id_ivar_twz15_utc);
    if special_const_p(ta) || rbasic_class(ta) != rb_cTime {
        return QUNDEF;
    }
    let tb = if b_time {
        b
    } else {
        let u = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sub_twz_utc), b, id_ivar_twz15_utc);
        if special_const_p(u) || rbasic_class(u) != rb_cTime {
            return QUNDEF;
        }
        u
    };
    let mut sa: i64 = 0;
    let mut na: i64 = 0;
    let mut sb: i64 = 0;
    let mut nb: i64 = 0;
    rubun_shim_time_timespec(ta, &mut sa, &mut na);
    rubun_shim_time_timespec(tb, &mut sb, &mut nb);
    let ds = sa - sb;
    let dn = na - nb;
    let diff = if ds.abs() <= 4_000_000 {
        ((ds * 1_000_000_000 + dn) as f64) / 1_000_000_000.0
    } else {
        (ds as f64) + (dn as f64) / 1_000_000_000.0
    };
    rb_float_new(diff)
}

/* ============================================================================
 * 3d. Wave 25 Time.current, TimeZone#now, Duration#ago/#since & AOT TWZ Cmp/Add
 *     (ZERO rubun_aot_ids; dedicated rubun_wave23_tz_epoch + travel_to safe!)
 * ============================================================================ */

#[inline(always)]
unsafe fn realtime_now_timespec() -> Option<(i64, i64)> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) == 0 {
        Some((ts.tv_sec as i64, ts.tv_nsec as i64))
    } else {
        None
    }
}

#[inline]
unsafe fn time_now_is_stock() -> bool {
    let scls = rb_singleton_class(rb_cTime);
    stock_method(scls, id_m_now15, b"<internal:timev>") || c_method_stock(scls, id_m_now15)
}

#[inline]
unsafe fn method_is_c_owned_by(klass: VALUE, mid: ID, expected_owner: VALUE) -> bool {
    if rb_method_boundp(klass, mid, 0) == 0 {
        return false;
    }
    let sym = id2sym(mid);
    let um = rb_funcallv(klass, id_m_inst_method15, 1, &sym);
    rb_funcallv(um, id_m_owner15, 0, ptr::null()) == expected_owner
        && nil_p(rb_funcallv(um, id_m_srcloc15, 0, ptr::null()))
}

#[inline]
unsafe fn current_time_zone_fast() -> VALUE {
    if nil_p(m_ASIsoExec15) {
        let v = rubun_lookup_const_path(c"ActiveSupport::IsolatedExecutionState".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) {
            m_ASIsoExec15 = v;
            rubun_gc_pin(v);
        } else {
            return QUNDEF;
        }
    }
    let scope = rb_attr_get(m_ASIsoExec15, id_ivar_iso_scope15);
    let cur = if scope == rb_cThread {
        rb_thread_current()
    } else if !nil_p(c_Fiber15) && scope == c_Fiber15 {
        rb_fiber_current()
    } else {
        return QUNDEF;
    };
    let state = rb_attr_get(cur, id_ivar_as_exec_state15);
    if exact_hash_p(state) {
        let tz = rb_hash_lookup2(state, sym_time_zone15, QNIL);
        if rtest(tz) {
            return tz;
        }
    } else if !nil_p(state) {
        return QUNDEF;
    }
    rb_attr_get(rb_cTime, id_ivar_zone_default15)
}

#[inline]
unsafe fn alloc_twz_from_utc_ts(sec: i64, nsec: i64, tz: VALUE) -> VALUE {
    // Keep strictly within Gregorian 4-digit year range [0001..9999]
    if nil_p(c_ASTimeWithZone15) || sec < -62_135_596_800 || sec > 253_402_300_799 {
        return QUNDEF;
    }
    let utc_t = rubun_shim_time_utc_new(sec, nsec);
    let Some((period, is_utc)) = tz_period_for_utc_fast(tz, sec, utc_t) else {
        return QUNDEF;
    };
    let twz = rb_obj_alloc(c_ASTimeWithZone15);
    rb_ivar_set(twz, id_ivar_twz15_tz, tz);
    rb_ivar_set(twz, id_ivar_twz15_time, QNIL);
    rb_ivar_set(twz, id_ivar_twz15_utc, utc_t);
    rb_ivar_set(twz, id_ivar_twz15_period, period);
    rb_ivar_set(twz, id_ivar_twz15_is_utc, if is_utc { QTRUE } else { QFALSE });
    twz
}

static mut W25_TIME_EP: u64 = 0;
static mut W25_TZ_NOW_OK: bool = false;
static mut W25_TIME_CURRENT_OK: bool = false;
static mut W25_DUR_OK: bool = false;
static mut W25_TWZ_ADD_OK: bool = false;
static mut W25_TWZ_SUB_DUR_OK: bool = false;
static mut W25_NUM_DUR_OK: bool = false;
static mut W25_CMP_TIME_OK: bool = false;
static mut W25_CMP_TWZ_OK: bool = false;

#[inline]
unsafe fn wave25_ensure_checked() {
    let ep = rubun_wave23_tz_epoch
        .wrapping_add(rubun_const_epoch)
        .wrapping_add(rubun_mixin_epoch);
    if W25_TIME_EP == ep {
        return;
    }
    if nil_p(c_ASTimeWithZone15) {
        let v = rubun_lookup_const_path(c"ActiveSupport::TimeWithZone".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ASTimeWithZone15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(c_ASTimeZone15) {
        let v = rubun_lookup_const_path(c"ActiveSupport::TimeZone".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ASTimeZone15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(c_ASDuration15) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Duration".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ASDuration15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(m_ASIsoExec15) {
        let v = rubun_lookup_const_path(c"ActiveSupport::IsolatedExecutionState".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) {
            m_ASIsoExec15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(m_Comparable15) {
        let v = rubun_lookup_const_path(c"Comparable".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) {
            m_Comparable15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(m_DateAndTimeZones15) {
        let v = rubun_lookup_const_path(c"DateAndTime::Zones".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) {
            m_DateAndTimeZones15 = v;
            rubun_gc_pin(v);
        }
    }

    let twz_init_ok = !nil_p(c_ASTimeWithZone15)
        && id_ivar_twz15_utc != 0
        && stock_method(
            c_ASTimeWithZone15,
            id_m_initialize15,
            b"/active_support/time_with_zone.rb",
        );
    let now_ok = time_now_is_stock();
    let in_tz_ok = !nil_p(m_DateAndTimeZones15) && {
        let sym_itz = id2sym(id_m_in_time_zone15);
        rb_method_boundp(rb_cTime, id_m_in_time_zone15, 0) != 0
            && rb_funcallv(
                rb_funcallv(rb_cTime, id_m_inst_method15, 1, &sym_itz),
                id_m_owner15,
                0,
                ptr::null(),
            ) == m_DateAndTimeZones15
            && stock_method(
                m_DateAndTimeZones15,
                id_m_in_time_zone15,
                b"/active_support/core_ext/date_and_time/zones.rb",
            )
    };
    let tz_now_body_ok = !nil_p(c_ASTimeZone15)
        && twz_init_ok
        && now_ok
        && stock_method(
            c_ASTimeZone15,
            id_m_time_now15,
            b"/active_support/values/time_zone.rb",
        )
        && in_tz_ok
        && rb_method_basic_definition_p(rb_cTime, id_m_utc15) != 0;
    W25_TZ_NOW_OK = tz_now_body_ok;

    let time_scls = rb_singleton_class(rb_cTime);
    let iso_scls = if !nil_p(m_ASIsoExec15) {
        rb_singleton_class(m_ASIsoExec15)
    } else {
        QNIL
    };
    let tz_now_dispatch_ok = tz_now_body_ok
        && ((W25_TZ_NOW_PATCHED && c_method_stock(c_ASTimeZone15, id_m_now15))
            || stock_method(c_ASTimeZone15, id_m_now15, b"/active_support/values/time_zone.rb"));
    let time_cur_dispatch_ok = (W25_TIME_CURRENT_PATCHED && c_method_stock(time_scls, id_m_current15))
        || stock_method(time_scls, id_m_current15, b"/active_support/core_ext/time/calculations.rb");
    W25_TIME_CURRENT_OK = tz_now_dispatch_ok
        && time_cur_dispatch_ok
        && !nil_p(m_ASIsoExec15)
        && stock_method(time_scls, id_m_zone15, b"/active_support/core_ext/time/zones.rb")
        && stock_method(time_scls, id_m_zone_default15, b"/active_support/core_ext/time/zones.rb")
        && (c_method_stock(iso_scls, id_m_i18n_aref)
            || stock_method(
                iso_scls,
                id_m_i18n_aref,
                b"/active_support/isolated_execution_state.rb",
            ));

    let twz_plus_ok = twz_init_ok
        && ((W25_TWZ_PLUS_PATCHED && c_method_stock(c_ASTimeWithZone15, rubun_id_plus))
            || stock_method(c_ASTimeWithZone15, rubun_id_plus, b"/active_support/time_with_zone.rb"));
    let twz_minus_ok = twz_init_ok
        && ((W25_TWZ_MINUS_PATCHED && c_method_stock(c_ASTimeWithZone15, rubun_id_minus))
            || stock_method(c_ASTimeWithZone15, rubun_id_minus, b"/active_support/time_with_zone.rb"));
    W25_TWZ_ADD_OK = twz_plus_ok && !nil_p(c_ASDuration15);
    W25_TWZ_SUB_DUR_OK = twz_minus_ok && !nil_p(c_ASDuration15);
    W25_DUR_OK = twz_plus_ok
        && !nil_p(c_ASDuration15)
        && stock_method(c_ASDuration15, id_m_sum15, b"/active_support/duration.rb")
        && ((W25_TWZ_PLUS_PATCHED && c_method_stock(c_ASTimeWithZone15, id_m_since15))
            || stock_method(c_ASTimeWithZone15, id_m_since15, b"/active_support/time_with_zone.rb"));
    W25_NUM_DUR_OK = !nil_p(c_ASDuration15) && {
        let dur_scls = rb_singleton_class(c_ASDuration15);
        stock_method(c_ASDuration15, id_m_initialize15, b"/active_support/duration.rb")
            && stock_method(dur_scls, id_m_seconds15, b"/active_support/duration.rb")
            && stock_method(dur_scls, id_m_minutes15, b"/active_support/duration.rb")
            && stock_method(dur_scls, id_m_hours15, b"/active_support/duration.rb")
    };

    let comp_ok = !nil_p(m_Comparable15)
        && method_is_c_owned_by(rb_cTime, rubun_id_lt, m_Comparable15)
        && method_is_c_owned_by(rb_cTime, rubun_id_le, m_Comparable15)
        && method_is_c_owned_by(rb_cTime, rubun_id_gt, m_Comparable15)
        && method_is_c_owned_by(rb_cTime, rubun_id_ge, m_Comparable15);
    W25_CMP_TIME_OK = comp_ok
        && (rb_method_basic_definition_p(rb_cTime, id_m_cmp15) != 0
            || stock_method(rb_cTime, id_m_cmp15, b"/active_support/core_ext/time/calculations.rb"));
    W25_CMP_TWZ_OK = !nil_p(c_ASTimeWithZone15)
        && !nil_p(m_Comparable15)
        && id_ivar_twz15_utc != 0
        && stock_method(c_ASTimeWithZone15, id_m_cmp15, b"/active_support/time_with_zone.rb")
        && method_is_c_owned_by(c_ASTimeWithZone15, rubun_id_lt, m_Comparable15)
        && method_is_c_owned_by(c_ASTimeWithZone15, rubun_id_le, m_Comparable15)
        && method_is_c_owned_by(c_ASTimeWithZone15, rubun_id_gt, m_Comparable15)
        && method_is_c_owned_by(c_ASTimeWithZone15, rubun_id_ge, m_Comparable15);

    W25_TIME_EP = ep;
}

/// Fast `Time.current` shared by both C method and AOT `rubun_thread_current(Time)`.
pub(crate) unsafe fn rubun_aot_time_current() -> VALUE {
    wave25_ensure_checked();
    if !W25_TIME_CURRENT_OK {
        return QUNDEF;
    }
    let tz = current_time_zone_fast();
    if special_const_p(tz) || rbasic_class(tz) != c_ASTimeZone15 {
        return QUNDEF;
    }
    let Some((sec, nsec)) = realtime_now_timespec() else {
        return QUNDEF;
    };
    alloc_twz_from_utc_ts(sec, nsec, tz)
}

unsafe extern "C" fn rubun_time_current(self_val: VALUE) -> VALUE {
    if self_val == rb_cTime {
        let v = rubun_aot_time_current();
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_time_current, 0, ptr::null())
}

unsafe extern "C" fn rubun_tz_now(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == c_ASTimeZone15 {
        wave25_ensure_checked();
        if W25_TZ_NOW_OK {
            if let Some((sec, nsec)) = realtime_now_timespec() {
                let v = alloc_twz_from_utc_ts(sec, nsec, self_val);
                if v != QUNDEF {
                    return v;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_tz_now, 0, ptr::null())
}

#[inline]
unsafe fn duration_fixed_sec(dur: VALUE) -> Option<i64> {
    if special_const_p(dur) || nil_p(c_ASDuration15) || rbasic_class(dur) != c_ASDuration15 {
        return None;
    }
    static mut ivc_dur_var: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_dur_val: RubunIvarCache = RubunIvarCache::new();
    if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dur_var), dur, id_ivar_dur_var15) != QFALSE {
        return None;
    }
    let val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dur_val), dur, id_ivar_dur_val15);
    if fixnum_p(val) {
        Some(fix2long(val) as i64)
    } else {
        None
    }
}

#[inline]
unsafe fn duration_shift_fast(self_val: VALUE, argc: c_int, argv: *mut VALUE, sign: i64) -> VALUE {
    if argc > 1 {
        return QUNDEF;
    }
    let Some(val_sec) = duration_fixed_sec(self_val) else {
        return QUNDEF;
    };
    let Some(delta) = val_sec.checked_mul(sign) else {
        return QUNDEF;
    };
    wave25_ensure_checked();
    if !W25_DUR_OK {
        return QUNDEF;
    }
    if argc == 0 {
        if !W25_TIME_CURRENT_OK {
            return QUNDEF;
        }
        let tz = current_time_zone_fast();
        if special_const_p(tz) || rbasic_class(tz) != c_ASTimeZone15 {
            return QUNDEF;
        }
        let Some((sec, nsec)) = realtime_now_timespec() else {
            return QUNDEF;
        };
        let Some(new_sec) = sec.checked_add(delta) else {
            return QUNDEF;
        };
        return alloc_twz_from_utc_ts(new_sec, nsec, tz);
    }
    let t = *argv;
    if special_const_p(t) {
        return QUNDEF;
    }
    let tcls = rbasic_class(t);
    if tcls == c_ASTimeWithZone15 {
        static mut ivc_dtwz_utc: RubunIvarCache = RubunIvarCache::new();
        static mut ivc_dtwz_tz: RubunIvarCache = RubunIvarCache::new();
        let utc_t = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dtwz_utc), t, id_ivar_twz15_utc);
        if special_const_p(utc_t) || rbasic_class(utc_t) != rb_cTime {
            return QUNDEF;
        }
        let tz = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dtwz_tz), t, id_ivar_twz15_tz);
        if special_const_p(tz) || rbasic_class(tz) != c_ASTimeZone15 {
            return QUNDEF;
        }
        let mut sec: i64 = 0;
        let mut nsec: i64 = 0;
        rubun_shim_time_timespec(utc_t, &mut sec, &mut nsec);
        let Some(new_sec) = sec.checked_add(delta) else {
            return QUNDEF;
        };
        return alloc_twz_from_utc_ts(new_sec, nsec, tz);
    }
    QUNDEF
}

unsafe extern "C" fn rubun_duration_ago(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    let v = duration_shift_fast(self_val, argc, argv, -1);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_orig_dur_ago, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_duration_since(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    let v = duration_shift_fast(self_val, argc, argv, 1);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_orig_dur_since, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_twz_minus(self_val: VALUE, other: VALUE) -> VALUE {
    let v = rubun_aot_twz_sub(self_val, other);
    if v != QUNDEF {
        return v;
    }
    let vd = rubun_aot_twz_duration_add(self_val, other, -1);
    if vd != QUNDEF {
        return vd;
    }
    rb_funcallv(self_val, id_orig_twz_minus, 1, &other)
}

unsafe extern "C" fn rubun_twz_plus(self_val: VALUE, other: VALUE) -> VALUE {
    let vd = rubun_aot_twz_duration_add(self_val, other, 1);
    if vd != QUNDEF {
        return vd;
    }
    rb_funcallv(self_val, id_orig_twz_plus, 1, &other)
}

#[inline]
unsafe fn alloc_fixed_duration_fast(val: i64, mult: i64, unit_idx: usize, unit_sym: VALUE) -> VALUE {
    let Some(sec_val) = val.checked_mul(mult) else {
        return QUNDEF;
    };
    if !fixable(sec_val) {
        return QUNDEF;
    }
    wave25_ensure_checked();
    if !W25_NUM_DUR_OK {
        return QUNDEF;
    }
    let parts = if val >= 0 && (val as usize) < DUR_PARTS_CACHE_LIMIT && !nil_p(DUR_PARTS_CACHE15) {
        let idx = (unit_idx * DUR_PARTS_CACHE_LIMIT + (val as usize)) as isize;
        let cached = rarray_aref(DUR_PARTS_CACHE15, idx);
        if !nil_p(cached) {
            cached
        } else {
            let h = rb_hash_new_capa(1);
            rb_hash_aset(h, unit_sym, long2fix(val));
            rb_obj_freeze(h);
            rb_ary_store(DUR_PARTS_CACHE15, idx as c_long, h);
            h
        }
    } else {
        let h = rb_hash_new_capa(1);
        rb_hash_aset(h, unit_sym, long2fix(val));
        rb_obj_freeze(h);
        h
    };
    let dur = rb_obj_alloc(c_ASDuration15);
    rb_ivar_set(dur, id_ivar_dur_val15, long2fix(sec_val));
    rb_ivar_set(dur, id_ivar_dur_parts15, parts);
    rb_ivar_set(dur, id_ivar_dur_var15, QFALSE);
    dur
}

unsafe extern "C" fn rubun_num_seconds(self_val: VALUE) -> VALUE {
    if fixnum_p(self_val) {
        let v = alloc_fixed_duration_fast(fix2long(self_val) as i64, 1, 0, sym_dur_seconds15);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_num_seconds, 0, ptr::null())
}

unsafe extern "C" fn rubun_num_minutes(self_val: VALUE) -> VALUE {
    if fixnum_p(self_val) {
        let v = alloc_fixed_duration_fast(fix2long(self_val) as i64, 60, 1, sym_dur_minutes15);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_num_minutes, 0, ptr::null())
}

unsafe extern "C" fn rubun_num_hours(self_val: VALUE) -> VALUE {
    if fixnum_p(self_val) {
        let v = alloc_fixed_duration_fast(fix2long(self_val) as i64, 3600, 2, sym_dur_hours15);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_num_hours, 0, ptr::null())
}

/// AOT-only `TimeWithZone + fixed_Duration` and `TimeWithZone - fixed_Duration`.
pub(crate) unsafe fn rubun_aot_twz_duration_add(a: VALUE, b: VALUE, sign: i64) -> VALUE {
    if special_const_p(a) || special_const_p(b) || nil_p(c_ASTimeWithZone15) {
        return QUNDEF;
    }
    if rbasic_class(a) != c_ASTimeWithZone15 {
        return QUNDEF;
    }
    let Some(val_sec) = duration_fixed_sec(b) else {
        return QUNDEF;
    };
    let Some(delta) = val_sec.checked_mul(sign) else {
        return QUNDEF;
    };
    wave25_ensure_checked();
    if (sign > 0 && !W25_TWZ_ADD_OK) || (sign < 0 && !W25_TWZ_SUB_DUR_OK) {
        return QUNDEF;
    }
    static mut ivc_atwz_utc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_atwz_tz: RubunIvarCache = RubunIvarCache::new();
    let utc_t = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_atwz_utc), a, id_ivar_twz15_utc);
    if special_const_p(utc_t) || rbasic_class(utc_t) != rb_cTime {
        return QUNDEF;
    }
    let tz = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_atwz_tz), a, id_ivar_twz15_tz);
    if special_const_p(tz) || rbasic_class(tz) != c_ASTimeZone15 {
        return QUNDEF;
    }
    let mut sec: i64 = 0;
    let mut nsec: i64 = 0;
    rubun_shim_time_timespec(utc_t, &mut sec, &mut nsec);
    let Some(new_sec) = sec.checked_add(delta) else {
        return QUNDEF;
    };
    alloc_twz_from_utc_ts(new_sec, nsec, tz)
}

/// AOT-only `Time` / `TimeWithZone` comparison (`<`, `<=`, `>`, `>=`).
/// Returns -1, 0, 1 on match, or -2 to fall back to `rb_funcallv`.
pub(crate) unsafe fn rubun_aot_twz_cmp(a: VALUE, b: VALUE) -> i8 {
    if special_const_p(a) || special_const_p(b) {
        return -2;
    }
    let ca = rbasic_class(a);
    let cb = rbasic_class(b);
    let a_time = ca == rb_cTime;
    let b_time = cb == rb_cTime;
    let a_twz = !a_time && !nil_p(c_ASTimeWithZone15) && ca == c_ASTimeWithZone15;
    let b_twz = !b_time && !nil_p(c_ASTimeWithZone15) && cb == c_ASTimeWithZone15;
    if !(a_time || a_twz) || !(b_time || b_twz) {
        return -2;
    }
    wave25_ensure_checked();
    if a_time && !W25_CMP_TIME_OK {
        return -2;
    }
    if a_twz && !W25_CMP_TWZ_OK {
        return -2;
    }
    static mut ivc_cmp_twz_utc: RubunIvarCache = RubunIvarCache::new();
    let ta = if a_time {
        a
    } else {
        let u = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cmp_twz_utc), a, id_ivar_twz15_utc);
        if special_const_p(u) || rbasic_class(u) != rb_cTime {
            return -2;
        }
        u
    };
    let tb = if b_time {
        b
    } else {
        let u = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cmp_twz_utc), b, id_ivar_twz15_utc);
        if special_const_p(u) || rbasic_class(u) != rb_cTime {
            return -2;
        }
        u
    };
    let mut sa: i64 = 0;
    let mut na: i64 = 0;
    let mut sb: i64 = 0;
    let mut nb: i64 = 0;
    rubun_shim_time_timespec(ta, &mut sa, &mut na);
    rubun_shim_time_timespec(tb, &mut sb, &mut nb);
    if sa < sb {
        -1
    } else if sa > sb {
        1
    } else if na < nb {
        -1
    } else if na > nb {
        1
    } else {
        0
    }
}

static mut W23_TZ_DATE_EP: u64 = 0;
static mut W23_TZ_DATE_OK: bool = false;

#[inline]
unsafe fn wave23_tz_to_date_stock() -> (bool, u64) {
    let ep = rubun_wave23_tz_epoch
        .wrapping_add(rubun_const_epoch)
        .wrapping_add(rubun_mixin_epoch);
    if W23_TZ_DATE_EP == ep {
        return (W23_TZ_DATE_OK, ep);
    }
    if nil_p(c_ASTimeWithZone15) {
        let v = rubun_lookup_const_path(c"ActiveSupport::TimeWithZone".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ASTimeWithZone15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(c_ASTimeZone15) {
        let v = rubun_lookup_const_path(c"ActiveSupport::TimeZone".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ASTimeZone15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(c_Date15) {
        let v = rubun_lookup_const_path(c"Date".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_Date15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(m_DateAndTimeZones15) {
        let v = rubun_lookup_const_path(c"DateAndTime::Zones".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) {
            m_DateAndTimeZones15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(c_ASTimeWithZone15)
        || nil_p(c_ASTimeZone15)
        || nil_p(c_Date15)
        || nil_p(m_DateAndTimeZones15)
        || !ensure_tz_period_cache_ready()
        || id_m_in_time_zone15 == 0
    {
        return (false, ep);
    }
    let ok = method_owner_eq(rb_cTime, id_m_in_time_zone15, m_DateAndTimeZones15)
        && stock_method(
            m_DateAndTimeZones15,
            id_m_in_time_zone15,
            b"/active_support/core_ext/date_and_time/zones.rb",
        )
        && stock_method(
            c_ASTimeWithZone15,
            id_m_in_time_zone15,
            b"/active_support/time_with_zone.rb",
        )
        && stock_method(
            c_ASTimeWithZone15,
            id_m_to_date15,
            b"/active_support/time_with_zone.rb",
        )
        && stock_method(
            rb_singleton_class(rb_cTime),
            id_m_find_zone_bang15,
            b"/active_support/core_ext/time/zones.rb",
        )
        && stock_method(
            rb_singleton_class(rb_cTime),
            id_m_zone15,
            b"/active_support/core_ext/time/zones.rb",
        )
        && stock_method(
            rb_singleton_class(c_ASTimeZone15),
            id_m_i18n_aref,
            b"/active_support/values/time_zone.rb",
        )
        && c_method_stock(rb_singleton_class(c_Date15), id_m_civil15)
        && rb_method_basic_definition_p(rb_cTime, id_m_utc_p15) != 0
        && rb_method_basic_definition_p(rb_cTime, id_m_utc_offset15) != 0;
    W23_TZ_DATE_OK = ok;
    W23_TZ_DATE_EP = ep;
    (ok, ep)
}

/// Fused AOT fastpath for `<time_or_twz>.in_time_zone(<zone?>).to_date`.
/// Pass `zone_arg == QUNDEF` for 0-arg `in_time_zone`. Returns `QUNDEF` on fallback.
pub unsafe fn rubun_aot_in_time_zone_to_date(recv: VALUE, zone_arg: VALUE) -> VALUE {
    if special_const_p(recv) {
        return QUNDEF;
    }
    let (ok, ep) = wave23_tz_to_date_stock();
    if !ok {
        return QUNDEF;
    }
    let rcls = rbasic_class(recv);
    let recv_is_time = rcls == rb_cTime;
    if !recv_is_time && rcls != c_ASTimeWithZone15 {
        return QUNDEF;
    }
    let zval = if zone_arg == QUNDEF {
        let tz = current_time_zone_fast();
        if tz != QUNDEF {
            tz
        } else {
            if nil_p(m_ASIsoExec15) {
                let v = rubun_lookup_const_path(c"ActiveSupport::IsolatedExecutionState".as_ptr());
                if rb_type_p(v, RUBY_T_MODULE) {
                    m_ASIsoExec15 = v;
                    rubun_gc_pin(v);
                } else {
                    return QUNDEF;
                }
            }
            let cur_z = rb_funcallv(m_ASIsoExec15, id_m_i18n_aref, 1, &sym_time_zone15);
            if rtest(cur_z) {
                cur_z
            } else {
                rb_funcallv(rb_cTime, id_m_zone_default15, 0, ptr::null())
            }
        }
    } else {
        zone_arg
    };
    if !rtest(zval) {
        return QUNDEF;
    }
    let tz_obj = if !special_const_p(zval) && rbasic_class(zval) == c_ASTimeZone15 {
        zval
    } else if exact_str_p(zval) {
        let found = tz_find_by_name_fast(zval, ep);
        if found == QUNDEF {
            return QUNDEF;
        }
        found
    } else {
        return QUNDEF;
    };

    let utc_t = if recv_is_time {
        recv
    } else {
        static mut ivc_tzd_utc: RubunIvarCache = RubunIvarCache::new();
        let u = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_tzd_utc), recv, id_ivar_twz15_utc);
        if special_const_p(u) || rbasic_class(u) != rb_cTime {
            return QUNDEF;
        }
        u
    };
    let mut utc_sec: i64 = 0;
    let mut utc_nsec: i64 = 0;
    rubun_shim_time_timespec(utc_t, &mut utc_sec, &mut utc_nsec);

    let Some(off_sec) = tz_offset_for_utc_fast(tz_obj, utc_sec, utc_t, recv_is_time) else {
        return QUNDEF;
    };
    let local_sec = utc_sec + (off_sec as i64);
    let (year, mon, day) = civil_from_days(local_sec.div_euclid(86400));
    if !(-9999..=9999).contains(&year) {
        return QUNDEF;
    }
    let args = [long2fix(year), long2fix(mon as i64), long2fix(day as i64)];
    rb_funcallv(c_Date15, id_m_civil15, 3, args.as_ptr())
}

#[inline]
unsafe fn format_twz_numeric_strftime(twz_val: VALUE, fbytes: &[u8], is_usascii: bool) -> VALUE {
    static mut ivc_fmt_utc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_fmt_is_utc: RubunIvarCache = RubunIvarCache::new();
    let utc_t = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_fmt_utc), twz_val, id_ivar_twz15_utc);
    if special_const_p(utc_t) || rbasic_class(utc_t) != rb_cTime {
        return QUNDEF;
    }
    let mut utc_sec: i64 = 0;
    let mut utc_nsec: i64 = 0;
    rubun_shim_time_timespec(utc_t, &mut utc_sec, &mut utc_nsec);
    let off_sec: i32 = if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_fmt_is_utc), twz_val, id_ivar_twz15_is_utc) == QTRUE {
        0
    } else {
        match twz_offset_for_utc_fast(twz_val, utc_t, utc_sec) {
            Some(off) => off,
            None => return QUNDEF,
        }
    };
    let local_sec = utc_sec + (off_sec as i64);
    let days = local_sec.div_euclid(86400);
    let rem = local_sec.rem_euclid(86400) as u32;
    let (year, mon, day) = civil_from_days(days);
    if !(0..=9999).contains(&year) {
        return QUNDEF;
    }
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let mut buf = [0u8; 160];
    let mut pos = 0usize;
    let mut i = 0usize;
    let n = fbytes.len();
    while i < n {
        let b = fbytes[i];
        if b == b'%' && i + 1 < n {
            if pos + 4 > buf.len() {
                return QUNDEF;
            }
            match fbytes[i + 1] {
                b'Y' => {
                    put_4d(&mut buf, pos, year as u32);
                    pos += 4;
                }
                b'y' => {
                    put_2d(&mut buf, pos, (year as u32) % 100);
                    pos += 2;
                }
                b'm' => {
                    put_2d(&mut buf, pos, mon);
                    pos += 2;
                }
                b'd' => {
                    put_2d(&mut buf, pos, day);
                    pos += 2;
                }
                b'H' => {
                    put_2d(&mut buf, pos, hour);
                    pos += 2;
                }
                b'M' => {
                    put_2d(&mut buf, pos, min);
                    pos += 2;
                }
                b'S' => {
                    put_2d(&mut buf, pos, sec);
                    pos += 2;
                }
                b'%' => {
                    buf[pos] = b'%';
                    pos += 1;
                }
                _ => return QUNDEF,
            }
            i += 2;
        } else {
            if pos >= buf.len() {
                return QUNDEF;
            }
            buf[pos] = b;
            pos += 1;
            i += 1;
        }
    }
    if is_usascii {
        rb_usascii_str_new(buf.as_ptr() as *const c_char, pos as c_long)
    } else {
        rb_utf8_str_new(buf.as_ptr() as *const c_char, pos as c_long)
    }
}

const HELPER_LOC_CAP: usize = 64;
static mut HELPER_LOC_EPOCHS: [u64; HELPER_LOC_CAP] = [0; HELPER_LOC_CAP];
static mut HELPER_LOC_OK: [bool; HELPER_LOC_CAP] = [false; HELPER_LOC_CAP];
static mut HELPER_LOC_ROOTS: VALUE = QNIL;

static mut W23_LOC_EP: u64 = 0;
static mut W23_LOC_I18N_OK: bool = false;
static mut W23_LOC_HELPER_MOD_OK: bool = false;
static mut W23_LOC_TWZ_STRFTIME_OK: bool = false;

#[inline]
unsafe fn wave23_localize_check(self_val: VALUE, is_helper: bool) -> bool {
    let ep = rubun_wave23_loc_epoch
        .wrapping_add(rubun_const_epoch)
        .wrapping_add(rubun_mixin_epoch);
    if W23_LOC_EP != ep {
        if nil_p(c_Date15) {
            let v = rubun_lookup_const_path(c"Date".as_ptr());
            if rb_type_p(v, RUBY_T_CLASS) {
                c_Date15 = v;
                rubun_gc_pin(v);
            }
        }
        if nil_p(c_ASTimeWithZone15) {
            let v = rubun_lookup_const_path(c"ActiveSupport::TimeWithZone".as_ptr());
            if rb_type_p(v, RUBY_T_CLASS) {
                c_ASTimeWithZone15 = v;
                rubun_gc_pin(v);
            }
        }
        if nil_p(c_ASTimeZone15) {
            let v = rubun_lookup_const_path(c"ActiveSupport::TimeZone".as_ptr());
            if rb_type_p(v, RUBY_T_CLASS) {
                c_ASTimeZone15 = v;
                rubun_gc_pin(v);
            }
        }
        if nil_p(c_I18nBackendBase15) {
            let v = rubun_lookup_const_path(c"I18n::Backend::Base".as_ptr());
            if rb_type_p(v, RUBY_T_MODULE) {
                c_I18nBackendBase15 = v;
                rubun_gc_pin(v);
            }
        }
        if nil_p(m_AVTransHelper15) {
            let v = rubun_lookup_const_path(c"ActionView::Helpers::TranslationHelper".as_ptr());
            if rb_type_p(v, RUBY_T_MODULE) {
                m_AVTransHelper15 = v;
                rubun_gc_pin(v);
            }
        }
        if nil_p(m_I18n15)
            || nil_p(m_I18nBase15)
            || nil_p(c_I18nConfig15)
            || nil_p(c_I18nSimple15)
            || nil_p(c_I18nBackendBase15)
            || id_m_l15 == 0
            || (is_helper && nil_p(m_AVTransHelper15))
        {
            return false;
        }
        W23_LOC_I18N_OK = method_owner_eq(rb_singleton_class(m_I18n15), id_m_l15, m_I18nBase15)
            && method_owner_eq(rb_singleton_class(m_I18n15), id_m_localize15, m_I18nBase15)
            && method_owner_eq(rb_singleton_class(m_I18n15), id_m_enforce_avail15, m_I18nBase15)
            && method_owner_eq(rb_singleton_class(m_I18n15), id_m_locale_avail15, m_I18nBase15)
            && stock_method(m_I18nBase15, id_m_l15, b"/i18n.rb")
            && stock_method(m_I18nBase15, id_m_localize15, b"/i18n.rb")
            && stock_method(m_I18nBase15, id_m_enforce_avail15, b"/i18n.rb")
            && stock_method(m_I18nBase15, id_m_locale_avail15, b"/i18n.rb")
            && method_owner_eq(c_I18nSimple15, id_m_localize15, c_I18nBackendBase15)
            && method_owner_eq(c_I18nSimple15, id_m_trans_loc_fmt15, c_I18nBackendBase15)
            && stock_method(c_I18nBackendBase15, id_m_localize15, b"/i18n/backend/base.rb")
            && stock_method(
                c_I18nBackendBase15,
                id_m_trans_loc_fmt15,
                b"/i18n/backend/base.rb",
            );
        W23_LOC_HELPER_MOD_OK = !nil_p(m_AVTransHelper15)
            && stock_method(
                m_AVTransHelper15,
                id_m_l15,
                b"/action_view/helpers/translation_helper.rb",
            )
            && stock_method(
                m_AVTransHelper15,
                id_m_localize15,
                b"/action_view/helpers/translation_helper.rb",
            );
        W23_LOC_TWZ_STRFTIME_OK = !nil_p(c_ASTimeWithZone15)
            && stock_method(
                c_ASTimeWithZone15,
                id_m_strftime15,
                b"/active_support/time_with_zone.rb",
            );
        W23_LOC_EP = ep;
    }
    if !W23_LOC_I18N_OK {
        return false;
    }
    if !is_helper {
        return self_val == m_I18n15;
    }
    if !W23_LOC_HELPER_MOD_OK || special_const_p(self_val) {
        return false;
    }
    let cls = rbasic_class(self_val);
    if nil_p(HELPER_LOC_ROOTS) {
        HELPER_LOC_ROOTS = rb_ary_new_capa(HELPER_LOC_CAP as c_long);
        rb_ary_store(HELPER_LOC_ROOTS, (HELPER_LOC_CAP - 1) as c_long, QNIL);
        rubun_gc_pin(HELPER_LOC_ROOTS);
    }
    let slot = (((cls as usize) >> 4) ^ ((cls as usize) >> 10)) & (HELPER_LOC_CAP - 1);
    if HELPER_LOC_EPOCHS[slot] == ep && rarray_aref(HELPER_LOC_ROOTS, slot as isize) == cls {
        return HELPER_LOC_OK[slot];
    }
    let ok = method_owner_eq(cls, id_m_l15, m_AVTransHelper15)
        && method_owner_eq(cls, id_m_localize15, m_AVTransHelper15);
    rb_ary_store(HELPER_LOC_ROOTS, slot as c_long, cls);
    HELPER_LOC_EPOCHS[slot] = ep;
    HELPER_LOC_OK[slot] = ok;
    ok
}

/// Zero-kw-Hash-alloc AOT fastpath for `l(obj, format: "<pure_numeric_strftime>")` and
/// `I18n.l(obj, format: "<pure_numeric_strftime>")`. Returns `QUNDEF` on fallback.
pub unsafe fn rubun_aot_localize_numeric(
    self_val: VALUE,
    obj: VALUE,
    fmt_str: VALUE,
    is_helper: bool,
) -> VALUE {
    if special_const_p(obj) || !exact_str_p(fmt_str) {
        return QUNDEF;
    }
    if !wave23_localize_check(self_val, is_helper) {
        return QUNDEF;
    }
    let loc = i18n_locale_fast();
    if !i18n_locale_allowed_fast(loc) {
        return QUNDEF;
    }
    let backend = i18n_backend_fast();
    if special_const_p(backend) || rbasic_class(backend) != c_I18nSimple15 {
        return QUNDEF;
    }
    let ocls = rbasic_class(obj);
    if !nil_p(c_Date15) && ocls == c_Date15 {
        return rb_funcallv(obj, id_m_strftime15, 1, &fmt_str);
    }
    if W23_LOC_TWZ_STRFTIME_OK && ocls == c_ASTimeWithZone15 {
        let enc = rb_enc_get_index(fmt_str);
        let is_utf8 = enc == rb_utf8_encindex();
        let is_usascii = !is_utf8 && enc == rb_usascii_encindex();
        if is_utf8 || is_usascii {
            let fbytes = std::slice::from_raw_parts(rstring_ptr(fmt_str), rstring_len(fmt_str) as usize);
            let s = format_twz_numeric_strftime(obj, fbytes, is_usascii);
            if s != QUNDEF {
                return s;
            }
        }
    }
    if ocls == rb_cTime {
        return rb_funcallv(obj, id_m_strftime15, 1, &fmt_str);
    }
    QUNDEF
}

/* ============================================================================
 * 4. ActionDispatch::RemoteIp::GetIp#calculate_ip & #to_s — Native IPv4 Bitmask
 * ============================================================================ */

static mut c_ADGetIp15: VALUE = QNIL;
static mut v_ADTrustedProxies: VALUE = QNIL;
static mut id_ivar_gip_req15: ID = 0;
static mut id_ivar_gip_proxies15: ID = 0;
static mut id_ivar_gip_ip15: ID = 0;
static mut id_ivar_req_env15: ID = 0;

static mut fstr_remote_addr: VALUE = QNIL;
static mut fstr_http_xff: VALUE = QNIL;
static mut fstr_http_client_ip: VALUE = QNIL;
static mut fstr_http_forwarded15: VALUE = QNIL;

static mut id_orig_gip_to_s: ID = 0;

/// Strict IPv4 parser matching Ruby IPAddr (dotted quad, no leading zeros except "0", 0..=255).
#[inline]
fn parse_ipv4_strict(b: &[u8]) -> Option<u32> {
    if b.len() < 7 || b.len() > 15 {
        return None;
    }
    let mut parts = [0u32; 4];
    let mut pi = 0usize;
    let mut i = 0usize;
    let n = b.len();
    while i < n {
        if pi >= 4 {
            return None;
        }
        let start = i;
        let mut val: u32 = 0;
        while i < n && b[i] != b'.' {
            let d = b[i].wrapping_sub(b'0');
            if d > 9 {
                return None;
            }
            val = val * 10 + (d as u32);
            if val > 255 {
                return None;
            }
            i += 1;
        }
        let digits = i - start;
        if digits == 0 || (digits > 1 && b[start] == b'0') {
            return None;
        }
        parts[pi] = val;
        pi += 1;
        if i < n {
            // Must be '.' and not trailing
            i += 1;
            if i == n {
                return None;
            }
        }
    }
    if pi != 4 {
        return None;
    }
    Some((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3])
}

/// Exact match to ActionDispatch::RemoteIp::TRUSTED_PROXIES IPv4 CIDRs:
/// 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16
#[inline(always)]
fn is_trusted_ipv4(ip: u32) -> bool {
    (ip & 0xFF00_0000) == 0x7F00_0000
        || (ip & 0xFF00_0000) == 0x0A00_0000
        || (ip & 0xFFF0_0000) == 0xAC10_0000
        || (ip & 0xFFFF_0000) == 0xC0A8_0000
        || (ip & 0xFFFF_0000) == 0xA9FE_0000
}

#[inline]
pub(crate) unsafe fn gip_calculate_ip_fast(self_val: VALUE) -> VALUE {
    if nil_p(c_ADGetIp15) || rbasic_class(self_val) != c_ADGetIp15 {
        return QUNDEF;
    }
    let proxies = rb_attr_get(self_val, id_ivar_gip_proxies15);
    if proxies != v_ADTrustedProxies {
        return QUNDEF;
    }
    let req = rb_attr_get(self_val, id_ivar_gip_req15);
    if special_const_p(req) {
        return QUNDEF;
    }
    let env = rb_attr_get(req, id_ivar_req_env15);
    if !exact_hash_p(env) {
        return QUNDEF;
    }
    // Bail if HTTP_CLIENT_IP or RFC 7239 HTTP_FORWARDED is set
    let client_ip = rb_hash_lookup2(env, fstr_http_client_ip, QNIL);
    if !nil_p(client_ip) {
        return QUNDEF;
    }
    let fwd = rb_hash_lookup2(env, fstr_http_forwarded15, QNIL);
    if !nil_p(fwd) {
        return QUNDEF;
    }

    let remote_addr = rb_hash_lookup2(env, fstr_remote_addr, QNIL);
    let xff = rb_hash_lookup2(env, fstr_http_xff, QNIL);

    // Collect up to 8 IPv4 slices from XFF (in reverse order, matching Ruby `ips_from(xff).reverse`)
    let mut xff_slices: [&[u8]; 8] = [&[]; 8];
    let mut xff_cnt = 0usize;
    if exact_str_p(xff) {
        let xb = std::slice::from_raw_parts(rstring_ptr(xff), rstring_len(xff) as usize);
        let mut i = 0usize;
        let xn = xb.len();
        while i < xn {
            while i < xn && (xb[i] == b',' || xb[i].is_ascii_whitespace()) {
                i += 1;
            }
            if i >= xn {
                break;
            }
            let start = i;
            while i < xn && xb[i] != b',' && !xb[i].is_ascii_whitespace() {
                i += 1;
            }
            if xff_cnt >= 8 {
                return QUNDEF;
            }
            xff_slices[xff_cnt] = &xb[start..i];
            xff_cnt += 1;
        }
    } else if !nil_p(xff) {
        return QUNDEF;
    }

    // Check forwarded_ips in reverse (Rails: `forwarded_ips = ips_from(@req.x_forwarded_for).reverse`)
    // Every IP must parse as strict IPv4 so we have 100% parity with IPAddr validation!
    let mut first_untrusted: Option<&[u8]> = None;
    for k in (0..xff_cnt).rev() {
        let s = xff_slices[k];
        let ip = match parse_ipv4_strict(s) {
            Some(v) => v,
            None => return QUNDEF,
        };
        if first_untrusted.is_none() && !is_trusted_ipv4(ip) {
            first_untrusted = Some(s);
        }
    }

    // Check remote_addr
    let mut ra_slice: Option<&[u8]> = None;
    if exact_str_p(remote_addr) {
        let rb = std::slice::from_raw_parts(rstring_ptr(remote_addr), rstring_len(remote_addr) as usize);
        let mut s = 0usize;
        let mut e = rb.len();
        while s < e && rb[s].is_ascii_whitespace() { s += 1; }
        while e > s && rb[e - 1].is_ascii_whitespace() { e -= 1; }
        let trimmed = &rb[s..e];
        let ip = match parse_ipv4_strict(trimmed) {
            Some(v) => v,
            None => return QUNDEF,
        };
        ra_slice = Some(trimmed);
        if first_untrusted.is_none() && !is_trusted_ipv4(ip) {
            first_untrusted = Some(trimmed);
        }
    } else if !nil_p(remote_addr) {
        return QUNDEF;
    }

    // Match Rails: `filter_proxies(ips + [remote_addr]).first || ips.last || remote_addr`
    // Note: ips is reversed XFF, so ips.last == xff_slices[0]!
    if let Some(best) = first_untrusted {
        if xff_cnt == 1 && exact_str_p(xff) && best.len() == (rstring_len(xff) as usize) {
            return rb_str_dup(xff);
        }
        return rb_utf8_str_new(best.as_ptr() as *const c_char, best.len() as c_long);
    }
    if xff_cnt > 0 {
        let fallback = xff_slices[0];
        return rb_utf8_str_new(fallback.as_ptr() as *const c_char, fallback.len() as c_long);
    }
    if let Some(ra) = ra_slice {
        return rb_utf8_str_new(ra.as_ptr() as *const c_char, ra.len() as c_long);
    }
    QNIL
}

unsafe extern "C" fn rubun_gip_to_s(self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) == c_ADGetIp15 {
        let cached = rb_attr_get(self_val, id_ivar_gip_ip15);
        if rtest(cached) {
            return cached;
        }
        let v = gip_calculate_ip_fast(self_val);
        if v != QUNDEF {
            rb_ivar_set(self_val, id_ivar_gip_ip15, v);
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_gip_to_s, 0, ptr::null())
}

/* ============================================================================
 * 5. ActiveRecord::Relation::Merger#merge — Sparse Hash Fastpath
 * ============================================================================ */

static mut c_ARMerger15: VALUE = QNIL;
static mut c_ARRelation15: VALUE = QNIL;
static mut c_ARWhereClause15: VALUE = QNIL;
static mut REL_SUBCLASS_ARY: VALUE = QNIL;
static mut REL_SUBCLASS_NEXT: usize = 0;
static mut MERGER_NORMAL_PAIRS: Option<Vec<(VALUE, ID)>> = None;

static mut id_ivar_m_relation: ID = 0;
static mut id_ivar_m_other: ID = 0;
static mut id_ivar_m_values: ID = 0;
static mut id_ivar_rel_values: ID = 0;
static mut id_ivar_rel_none: ID = 0;
static mut id_ivar_wc_predicates: ID = 0;

static mut sym_m_select: VALUE = QNIL;
static mut sym_m_reordering: VALUE = QNIL;
static mut sym_m_order: VALUE = QNIL;
static mut sym_m_extending: VALUE = QNIL;
static mut sym_m_lock: VALUE = QNIL;
static mut sym_m_create_with: VALUE = QNIL;
static mut sym_m_from: VALUE = QNIL;
static mut sym_m_where: VALUE = QNIL;
static mut sym_m_having: VALUE = QNIL;
static mut sym_m_preload: VALUE = QNIL;
static mut sym_m_includes: VALUE = QNIL;
static mut sym_m_joins: VALUE = QNIL;
static mut sym_m_left_outer_joins: VALUE = QNIL;

static mut id_m_none_bang: ID = 0;
static mut id_m_merge_select: ID = 0;
static mut id_m_merge_multi: ID = 0;
static mut id_m_merge_single: ID = 0;
static mut id_m_merge_clauses: ID = 0;
static mut id_m_merge_preloads: ID = 0;
static mut id_m_merge_joins: ID = 0;
static mut id_m_merge_outer_joins: ID = 0;
static mut id_orig_ar_merger_merge: ID = 0;

#[inline(always)]
unsafe fn is_ar_relation_fast(v: VALUE) -> bool {
    if special_const_p(v) {
        return false;
    }
    let cls = rbasic_class(v);
    if cls == c_ARRelation15 {
        return true;
    }
    let n = rarray_len(REL_SUBCLASS_ARY);
    for i in 0..n {
        if rarray_aref(REL_SUBCLASS_ARY, i) == cls {
            return true;
        }
    }
    if rb_obj_is_kind_of(v, c_ARRelation15) == QTRUE {
        // Only cache ordinary classes (not singleton classes of objects extended with NullRelation/etc.)
        if rubun_shim_instance_singleton_p(cls) == 0 {
            let slot = REL_SUBCLASS_NEXT & 15;
            REL_SUBCLASS_NEXT = REL_SUBCLASS_NEXT.wrapping_add(1);
            rb_ary_store(REL_SUBCLASS_ARY, slot as c_long, cls);
        }
        return true;
    }
    false
}

#[inline(always)]
unsafe fn hash_ary_nonempty(h: VALUE, k: VALUE) -> bool {
    let v = rb_hash_lookup2(h, k, QUNDEF);
    if v == QUNDEF || nil_p(v) {
        return false;
    }
    if exact_ary_p(v) {
        return rarray_len(v) > 0;
    }
    true
}

#[inline(always)]
unsafe fn hash_truthy(h: VALUE, k: VALUE) -> bool {
    let v = rb_hash_lookup2(h, k, QUNDEF);
    v != QUNDEF && rtest(v)
}

#[inline(always)]
unsafe fn hash_val_present_or_unknown(h: VALUE, k: VALUE) -> bool {
    let v = rb_hash_lookup2(h, k, QUNDEF);
    if v == QUNDEF || nil_p(v) {
        return false;
    }
    if exact_hash_p(v) {
        return rhash_size(v) > 0;
    }
    if exact_ary_p(v) {
        return rarray_len(v) > 0;
    }
    true
}

#[inline(always)]
unsafe fn clause_may_dedup(vals: VALUE, k: VALUE) -> bool {
    let v = rb_hash_lookup2(vals, k, QUNDEF);
    if v == QUNDEF || nil_p(v) {
        return false;
    }
    if !special_const_p(v) && rbasic_class(v) == c_ARWhereClause15 {
        let preds = rb_attr_get(v, id_ivar_wc_predicates);
        if exact_ary_p(preds) {
            return rarray_len(preds) > 1;
        }
    }
    true
}

unsafe extern "C" fn rubun_ar_merger_merge(self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) == c_ARMerger15 && rubun_as_blank_sealed != 0 {
        let relation = rb_attr_get(self_val, id_ivar_m_relation);
        let other = rb_attr_get(self_val, id_ivar_m_other);
        let values = rb_attr_get(self_val, id_ivar_m_values);
        if exact_hash_p(values)
            && is_ar_relation_fast(relation)
            && is_ar_relation_fast(other)
        {
            let rel_values = rb_attr_get(relation, id_ivar_rel_values);
            if exact_hash_p(rel_values) {
                let nvals = rhash_size(values);
                let other_none = rtest(rb_attr_get(other, id_ivar_rel_none));

                // Fast empty-other path
                if nvals == 0 {
                    if other_none {
                        rb_funcallv(relation, id_m_none_bang, 0, ptr::null());
                    }
                    if clause_may_dedup(rel_values, sym_m_where)
                        || clause_may_dedup(rel_values, sym_m_having)
                    {
                        rb_funcallv(self_val, id_m_merge_clauses, 0, ptr::null());
                    }
                    return relation;
                }

                // 1. NORMAL_VALUES loop (skip absent / nil / blank entries in C without Ruby dispatch)
                if let Some(ref pairs) = MERGER_NORMAL_PAIRS {
                    for &(sym, bang_id) in pairs.iter() {
                        let val = rb_hash_lookup2(values, sym, QUNDEF);
                        if val == QUNDEF || nil_p(val) {
                            continue;
                        }
                        if val != QFALSE {
                            if exact_ary_p(val) {
                                let alen = rarray_len(val);
                                if alen == 0 {
                                    continue;
                                }
                                rb_funcallv(relation, bang_id, alen as c_int, rarray_const_ptr(val));
                                continue;
                            }
                            if exact_hash_p(val) {
                                if rhash_size(val) == 0 {
                                    continue;
                                }
                                rb_funcallv(relation, bang_id, 1, &val);
                                continue;
                            }
                            if rtest(rubun_blank_p(val)) {
                                continue;
                            }
                        }
                        // Non-Array, non-blank scalar (or false): Ruby `*value` passes [value] unless to_a converts it
                        if val == QTRUE
                            || val == QFALSE
                            || fixnum_p(val)
                            || flonum_p(val)
                            || symbol_p(val)
                            || exact_str_p(val)
                        {
                            rb_funcallv(relation, bang_id, 1, &val);
                        } else {
                            // Rare custom object that might respond to to_a — fall back cleanly
                            let a = rb_check_array_type(val);
                            if !nil_p(a) && exact_ary_p(a) {
                                rb_funcallv(relation, bang_id, rarray_len(a) as c_int, rarray_const_ptr(a));
                            } else {
                                rb_funcallv(relation, bang_id, 1, &val);
                            }
                        }
                    }
                }

                // 2. null_relation?
                if other_none {
                    rb_funcallv(relation, id_m_none_bang, 0, ptr::null());
                }

                // 3. merge_select_values
                if hash_ary_nonempty(values, sym_m_select) {
                    rb_funcallv(self_val, id_m_merge_select, 0, ptr::null());
                }

                // 4. merge_multi_values (reordering, order, extending)
                if hash_truthy(values, sym_m_reordering)
                    || hash_ary_nonempty(values, sym_m_order)
                    || hash_ary_nonempty(values, sym_m_extending)
                {
                    rb_funcallv(self_val, id_m_merge_multi, 0, ptr::null());
                }

                // 5. merge_single_values (lock, create_with)
                if hash_truthy(values, sym_m_lock)
                    || hash_val_present_or_unknown(values, sym_m_create_with)
                {
                    rb_funcallv(self_val, id_m_merge_single, 0, ptr::null());
                }

                // 6. merge_clauses (from, where, having)
                if hash_val_present_or_unknown(values, sym_m_from)
                    || hash_val_present_or_unknown(values, sym_m_where)
                    || hash_val_present_or_unknown(values, sym_m_having)
                    || clause_may_dedup(rel_values, sym_m_where)
                    || clause_may_dedup(rel_values, sym_m_having)
                {
                    rb_funcallv(self_val, id_m_merge_clauses, 0, ptr::null());
                }

                // 7. merge_preloads (preload, includes)
                if hash_ary_nonempty(values, sym_m_preload)
                    || hash_ary_nonempty(values, sym_m_includes)
                {
                    rb_funcallv(self_val, id_m_merge_preloads, 0, ptr::null());
                }

                // 8. merge_joins
                if hash_ary_nonempty(values, sym_m_joins) {
                    rb_funcallv(self_val, id_m_merge_joins, 0, ptr::null());
                }

                // 9. merge_outer_joins
                if hash_ary_nonempty(values, sym_m_left_outer_joins) {
                    rb_funcallv(self_val, id_m_merge_outer_joins, 0, ptr::null());
                }

                return relation;
            }
        }
    }
    rb_funcallv(self_val, id_orig_ar_merger_merge, 0, ptr::null())
}

/* ============================================================================
 * 6. TZInfo::Timezone#period_for_utc & #period_for_local — 64-Slot Interval Cache
 * ============================================================================ */

const TZ_CACHE_CAP: usize = 64;

#[derive(Copy, Clone)]
struct TzPeriodSlot {
    start_ts: i64,
    end_ts: i64,
    utc_total_offset: i64,
    has_start: bool,
    has_end: bool,
    is_utc: bool,
    valid: bool,
}

static mut TZ_PERIOD_CACHE: [TzPeriodSlot; TZ_CACHE_CAP] = [TzPeriodSlot {
    start_ts: 0,
    end_ts: 0,
    utc_total_offset: 0,
    has_start: false,
    has_end: false,
    is_utc: false,
    valid: false,
}; TZ_CACHE_CAP];
static mut TZ_PERIOD_ROOTS: VALUE = QNIL;
static mut TZ_PERIOD_NEXT: usize = 0;

static mut c_TZTimezone15: VALUE = QNIL;
static mut c_TZDataTimezone15: VALUE = QNIL;
static mut c_TZOffsetPeriod15: VALUE = QNIL;
static mut c_TZTransPeriod15: VALUE = QNIL;
static mut c_TZTransition15: VALUE = QNIL;

static mut id_ivar_tz_start_tr: ID = 0;
static mut id_ivar_tz_end_tr: ID = 0;
static mut id_ivar_tz_ts_val: ID = 0;
static mut id_orig_tz_period_for_utc: ID = 0;
static mut id_orig_tz_period_for_local: ID = 0;

#[inline]
unsafe fn tz_period_is_utc(period: VALUE) -> bool {
    let abbr = rb_funcallv(period, id_m_abbreviation15, 0, ptr::null());
    if exact_str_p(abbr) {
        let s = std::slice::from_raw_parts(rstring_ptr(abbr), rstring_len(abbr) as usize);
        s == b"UTC" || s == b"UCT"
    } else if symbol_p(abbr) {
        let s = rb_sym2str(abbr);
        let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        b == b"UTC" || b == b"UCT"
    } else {
        false
    }
}

#[inline]
unsafe fn tz_cache_store(tz: VALUE, period: VALUE) {
    if special_const_p(period) {
        return;
    }
    let pcls = rbasic_class(period);
    let (has_start, start_ts, has_end, end_ts) = if pcls == c_TZOffsetPeriod15 {
        (false, 0i64, false, 0i64)
    } else if pcls == c_TZTransPeriod15 {
        let st = rb_attr_get(period, id_ivar_tz_start_tr);
        let et = rb_attr_get(period, id_ivar_tz_end_tr);
        let (hs, sts) = if nil_p(st) {
            (false, 0i64)
        } else if !special_const_p(st) && rbasic_class(st) == c_TZTransition15 {
            let v = rb_attr_get(st, id_ivar_tz_ts_val);
            if fixnum_p(v) { (true, fix2long(v) as i64) } else { return; }
        } else {
            return;
        };
        let (he, ets) = if nil_p(et) {
            (false, 0i64)
        } else if !special_const_p(et) && rbasic_class(et) == c_TZTransition15 {
            let v = rb_attr_get(et, id_ivar_tz_ts_val);
            if fixnum_p(v) { (true, fix2long(v) as i64) } else { return; }
        } else {
            return;
        };
        (hs, sts, he, ets)
    } else {
        return;
    };
    let off_v = rb_funcallv(period, id_m_utc_total_offset15, 0, ptr::null());
    if !fixnum_p(off_v) {
        return;
    }
    let off = fix2long(off_v) as i64;
    let is_utc = tz_period_is_utc(period);
    let slot = TZ_PERIOD_NEXT & (TZ_CACHE_CAP - 1);
    TZ_PERIOD_NEXT = TZ_PERIOD_NEXT.wrapping_add(1);
    rb_ary_store(TZ_PERIOD_ROOTS, (slot * 2) as c_long, tz);
    rb_ary_store(TZ_PERIOD_ROOTS, (slot * 2 + 1) as c_long, period);
    TZ_PERIOD_CACHE[slot] = TzPeriodSlot {
        start_ts,
        end_ts,
        utc_total_offset: off,
        has_start,
        has_end,
        is_utc,
        valid: true,
    };
}

#[inline(always)]
unsafe fn time_wallclock_sec(t: VALUE) -> Option<i64> {
    let mut sec: i64 = 0;
    let mut nsec: i64 = 0;
    rubun_shim_time_timespec(t, &mut sec, &mut nsec);
    let off_v = rb_funcallv(t, id_m_utc_offset15, 0, ptr::null());
    if fixnum_p(off_v) {
        Some(sec.saturating_add(fix2long(off_v) as i64))
    } else {
        None
    }
}

unsafe extern "C" fn rubun_tz_period_for_utc(self_val: VALUE, utc_time: VALUE) -> VALUE {
    if !special_const_p(utc_time)
        && rbasic_class(utc_time) == rb_cTime
        && rbasic_class(self_val) == c_TZDataTimezone15
    {
        if let Some(ts) = time_wallclock_sec(utc_time) {
            for i in 0..TZ_CACHE_CAP {
                let e = &TZ_PERIOD_CACHE[i];
                if e.valid
                    && rarray_aref(TZ_PERIOD_ROOTS, (i * 2) as isize) == self_val
                    && (!e.has_start || ts >= e.start_ts)
                    && (!e.has_end || ts < e.end_ts)
                {
                    return rarray_aref(TZ_PERIOD_ROOTS, (i * 2 + 1) as isize);
                }
            }
            let res = rb_funcallv(self_val, id_orig_tz_period_for_utc, 1, &utc_time);
            tz_cache_store(self_val, res);
            return res;
        }
    }
    rb_funcallv(self_val, id_orig_tz_period_for_utc, 1, &utc_time)
}

unsafe extern "C" fn rubun_tz_period_for_local(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if (argc == 1 || argc == 2)
        && rb_block_given_p() == 0
        && rbasic_class(self_val) == c_TZDataTimezone15
    {
        let local_time = *argv;
        if !special_const_p(local_time) && rbasic_class(local_time) == rb_cTime {
            if let Some(local_ts) = time_wallclock_sec(local_time) {
                for i in 0..TZ_CACHE_CAP {
                    let e = &TZ_PERIOD_CACHE[i];
                    if e.valid && rarray_aref(TZ_PERIOD_ROOTS, (i * 2) as isize) == self_val {
                        let utc_est = local_ts.saturating_sub(e.utc_total_offset);
                        // Require >= 24h margin from any DST transition boundary so unambiguously unique
                        let ok_s = !e.has_start || utc_est >= e.start_ts.saturating_add(86400);
                        let ok_e = !e.has_end || utc_est < e.end_ts.saturating_sub(86400);
                        if ok_s && ok_e {
                            return rarray_aref(TZ_PERIOD_ROOTS, (i * 2 + 1) as isize);
                        }
                    }
                }
                let res = rb_funcallv(self_val, id_orig_tz_period_for_local, argc, argv as *const VALUE);
                tz_cache_store(self_val, res);
                return res;
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_tz_period_for_local, argc, argv as *const VALUE)
}

/* ============================================================================
 * 7. ActiveRecord::Associations#deprecated_associations_api_guard — Zero-Cost Check
 * ============================================================================ */

static mut id_ivar_assoc_refl15: ID = 0;
static mut id_ivar_refl_deprecated15: ID = 0;
static mut id_orig_dep_assoc_guard: ID = 0;

unsafe extern "C" fn rubun_ar_deprecated_assoc_guard(
    self_val: VALUE,
    assoc: VALUE,
    method_name: VALUE,
) -> VALUE {
    if !special_const_p(assoc) {
        let refl = rb_attr_get(assoc, id_ivar_assoc_refl15);
        if !special_const_p(refl) {
            let dep = rb_attr_get(refl, id_ivar_refl_deprecated15);
            if dep == QFALSE {
                return QNIL;
            }
        }
    }
    let args = [assoc, method_name];
    rb_funcallv(self_val, id_orig_dep_assoc_guard, 2, args.as_ptr())
}

/* ============================================================================
 * 8. Loofah + Rails::HTML::PermitScrubber + Nokogiri HTML Sanitization Fastpaths
 * ============================================================================ */

static mut m_Nokogiri15: VALUE = QNIL;
static mut m_LoofahScrub15: VALUE = QNIL;
static mut c_LoofahScrubber15: VALUE = QNIL;
static mut c_PermitScrubber15: VALUE = QNIL;
static mut c_NokoElement15: VALUE = QNIL;
static mut c_NokoText15: VALUE = QNIL;
static mut c_NokoComment15: VALUE = QNIL;
static mut c_NokoCDATA15: VALUE = QNIL;
static mut c_NokoDocFrag15: VALUE = QNIL;
static mut c_NokoHtml4Frag15: VALUE = QNIL;
static mut c_NokoHtml5Frag15: VALUE = QNIL;
static mut v_LoofahContinue15: VALUE = QNIL;
static mut v_LoofahStop15: VALUE = QNIL;
static mut v_LoofahAllowedElems15: VALUE = QNIL;
static mut fstr_style15: VALUE = QNIL;
static mut NOKO_IS_LIBXML2: bool = false;
static mut BROKEN_ESC_ATTRS: Option<Vec<Vec<u8>>> = None;

static mut sym_bottom_up15: VALUE = QNIL;
static mut id_ivar_loofah_dir15: ID = 0;
static mut id_ivar_loofah_block15: ID = 0;
static mut id_ivar_ps_tags15: ID = 0;

static mut id_m_noko_child15: ID = 0;
static mut id_m_noko_next_sib15: ID = 0;
static mut id_m_noko_attribute15: ID = 0;
static mut id_m_noko_attr_nodes15: ID = 0;
static mut id_m_noko_name15: ID = 0;
static mut id_m_noko_value15: ID = 0;
static mut id_m_include_p15: ID = 0;
static mut id_m_ps_scrub15: ID = 0;
static mut id_m_ps_skip_node_p15: ID = 0;
static mut id_m_ps_scrub_node15: ID = 0;
static mut id_m_ps_keep_node_p15: ID = 0;
static mut id_m_ps_allowed_node_p15: ID = 0;
static mut id_m_ps_scrub_attrs15: ID = 0;
static mut id_m_ps_scrub_css_attr15: ID = 0;
static mut id_m_loofah_traverse15: ID = 0;
static mut id_m_loofah_trav_bu15: ID = 0;
static mut id_m_inst_method15: ID = 0;
static mut id_m_owner15: ID = 0;

static mut id_orig_cdata_needs_esc: ID = 0;
static mut id_orig_scrub_css_attr: ID = 0;
static mut id_orig_force_correct_attr_esc: ID = 0;
static mut id_orig_loofah_traverse: ID = 0;

const PERMIT_CLS_CAP: usize = 32;
// 0 = not eligible, 1 = stock bottom-up traversal (calls scrub), 2 = stock traversal + stock keep_node?/scrub_attributes
static mut PERMIT_CLS_STATE: [(u64, u8); PERMIT_CLS_CAP] = [(u64::MAX, 0); PERMIT_CLS_CAP];
static mut PERMIT_CLS_ROOTS: VALUE = QNIL;
static mut PERMIT_CLS_LEN: usize = 0;

unsafe extern "C" fn rubun_noko_jruby_false(_self_val: VALUE) -> VALUE {
    QNIL
}

unsafe extern "C" fn rubun_loofah_cdata_needs_esc(self_val: VALUE, node: VALUE) -> VALUE {
    if !special_const_p(node) {
        let ncls = rbasic_class(node);
        if ncls == c_NokoElement15 || ncls == c_NokoText15 || ncls == c_NokoComment15 {
            return QFALSE;
        }
        if ncls == c_NokoCDATA15 {
            return QTRUE;
        }
    }
    rb_funcallv(self_val, id_orig_cdata_needs_esc, 1, &node)
}

unsafe extern "C" fn rubun_loofah_scrub_css_attr(self_val: VALUE, node: VALUE) -> VALUE {
    if !special_const_p(node) && rbasic_class(node) == c_NokoElement15 {
        let style = rb_funcallv(node, id_m_noko_attribute15, 1, &fstr_style15);
        if nil_p(style) {
            return QNIL;
        }
    }
    rb_funcallv(self_val, id_orig_scrub_css_attr, 1, &node)
}

unsafe extern "C" fn rubun_loofah_force_correct_attr_esc(self_val: VALUE, node: VALUE) -> VALUE {
    if !NOKO_IS_LIBXML2 {
        return QNIL;
    }
    if !special_const_p(node) && rbasic_class(node) == c_NokoElement15 {
        if let Some(ref broken) = BROKEN_ESC_ATTRS {
            let attrs = rb_funcallv(node, id_m_noko_attr_nodes15, 0, ptr::null());
            if exact_ary_p(attrs) {
                let n = rarray_len(attrs);
                let mut needs_orig = false;
                for i in 0..n {
                    let attr = rarray_aref(attrs, i);
                    let aname = rb_funcallv(attr, id_m_noko_name15, 0, ptr::null());
                    if !exact_str_p(aname) {
                        needs_orig = true;
                        break;
                    }
                    let ab = std::slice::from_raw_parts(rstring_ptr(aname), rstring_len(aname) as usize);
                    if broken.iter().any(|b| b.as_slice() == ab) {
                        let aval = rb_funcallv(attr, id_m_noko_value15, 0, ptr::null());
                        if !exact_str_p(aval) {
                            needs_orig = true;
                            break;
                        }
                        let vb = std::slice::from_raw_parts(rstring_ptr(aval), rstring_len(aval) as usize);
                        if vb.contains(&b' ') || vb.contains(&b'"') {
                            needs_orig = true;
                            break;
                        }
                    }
                }
                if !needs_orig {
                    return attrs;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_force_correct_attr_esc, 1, &node)
}

#[inline]
unsafe fn method_owner_eq(cls: VALUE, mid: ID, expected_owner: VALUE) -> bool {
    if rb_method_boundp(cls, mid, 0) == 0 {
        return false;
    }
    let sym = id2sym(mid);
    let um = rb_funcallv(cls, id_m_inst_method15, 1, &sym);
    rb_funcallv(um, id_m_owner15, 0, ptr::null()) == expected_owner
}

unsafe fn permit_scrubber_mode(cls: VALUE) -> u8 {
    let ep = rubun_mixin_epoch
        .wrapping_add(rubun_const_epoch)
        .wrapping_add(rubun_epoch_for_id(id_m_loofah_traverse15))
        .wrapping_add(rubun_epoch_for_id(id_m_loofah_trav_bu15))
        .wrapping_add(rubun_epoch_for_id(id_m_ps_scrub15))
        .wrapping_add(rubun_epoch_for_id(id_m_ps_skip_node_p15))
        .wrapping_add(rubun_epoch_for_id(id_m_ps_scrub_node15))
        .wrapping_add(rubun_epoch_for_id(id_m_ps_keep_node_p15))
        .wrapping_add(rubun_epoch_for_id(id_m_ps_allowed_node_p15))
        .wrapping_add(rubun_epoch_for_id(id_m_ps_scrub_attrs15));
    let n = PERMIT_CLS_LEN;
    for i in 0..n {
        if PERMIT_CLS_STATE[i].0 == ep && rarray_aref(PERMIT_CLS_ROOTS, i as isize) == cls {
            return PERMIT_CLS_STATE[i].1;
        }
    }
    let mode: u8 = if !nil_p(c_PermitScrubber15)
        && (cls == c_PermitScrubber15 || rb_class_inherited_p(cls, c_PermitScrubber15) == QTRUE)
        && method_owner_eq(cls, id_m_loofah_traverse15, c_LoofahScrubber15)
        && method_owner_eq(cls, id_m_loofah_trav_bu15, c_LoofahScrubber15)
        && method_owner_eq(cls, id_m_ps_scrub15, c_PermitScrubber15)
        && method_owner_eq(cls, id_m_ps_skip_node_p15, c_PermitScrubber15)
        && method_owner_eq(cls, id_m_ps_scrub_node15, c_PermitScrubber15)
    {
        if method_owner_eq(cls, id_m_ps_keep_node_p15, c_PermitScrubber15) {
            if method_owner_eq(cls, id_m_ps_allowed_node_p15, c_PermitScrubber15)
                && method_owner_eq(cls, id_m_ps_scrub_attrs15, c_PermitScrubber15)
            {
                3 // fully stock PermitScrubber (inline keep_node? + skip zero-attr scrub_attributes)
            } else {
                2 // stock keep_node?, custom allowed_node? or scrub_attributes (skip scrub/cdata/skip_node?/element?/keep_node?)
            }
        } else {
            1 // stock traversal only
        }
    } else {
        0
    };
    for i in 0..n {
        if rarray_aref(PERMIT_CLS_ROOTS, i as isize) == cls {
            PERMIT_CLS_STATE[i] = (ep, mode);
            return mode;
        }
    }
    let slot = if n < PERMIT_CLS_CAP {
        PERMIT_CLS_LEN = n + 1;
        n
    } else {
        ((cls as usize) >> 4) & (PERMIT_CLS_CAP - 1)
    };
    rb_ary_store(PERMIT_CLS_ROOTS, slot as c_long, cls);
    PERMIT_CLS_STATE[slot] = (ep, mode);
    mode
}

unsafe fn permit_traverse_bu(scrubber: VALUE, node: VALUE, mode: u8, depth: u32) -> VALUE {
    if depth > 256 || special_const_p(node) {
        return rb_funcallv(scrubber, id_orig_loofah_traverse, 1, &node);
    }
    let ncls = rbasic_class(node);
    // Exact Nokogiri::XML::Text (NOT CDATA, which has class c_NokoCDATA15):
    // Text nodes have no children, cdata_needs_escaping? is false on CRuby, skip_node? is true -> instant CONTINUE!
    if ncls == c_NokoText15 {
        return v_LoofahContinue15;
    }
    if ncls == c_NokoElement15
        || ncls == c_NokoDocFrag15
        || (!nil_p(c_NokoHtml4Frag15) && ncls == c_NokoHtml4Frag15)
        || (!nil_p(c_NokoHtml5Frag15) && ncls == c_NokoHtml5Frag15)
    {
        let mut child = rb_funcallv(node, id_m_noko_child15, 0, ptr::null());
        while !nil_p(child) {
            let next = rb_funcallv(child, id_m_noko_next_sib15, 0, ptr::null());
            // Skip Text children immediately without recursing!
            if special_const_p(child) || rbasic_class(child) != c_NokoText15 {
                permit_traverse_bu(scrubber, child, mode, depth + 1);
            }
            child = next;
        }
        if ncls == c_NokoElement15 && mode >= 2 {
            let tags = rb_attr_get(scrubber, id_ivar_ps_tags15);
            let kept = if mode == 3 {
                let el_name = rb_funcallv(node, id_m_noko_name15, 0, ptr::null());
                if !nil_p(tags) {
                    rtest(rb_funcallv(tags, id_m_include_p15, 1, &el_name))
                } else {
                    rtest(rb_funcallv(v_LoofahAllowedElems15, id_m_include_p15, 1, &el_name))
                }
            } else if !nil_p(tags) {
                rtest(rb_funcallv(scrubber, id_m_ps_allowed_node_p15, 1, &node))
            } else {
                let el_name = rb_funcallv(node, id_m_noko_name15, 0, ptr::null());
                rtest(rb_funcallv(v_LoofahAllowedElems15, id_m_include_p15, 1, &el_name))
            };
            if !kept {
                let sr = rb_funcallv(scrubber, id_m_ps_scrub_node15, 1, &node);
                if sr != v_LoofahContinue15 {
                    return v_LoofahStop15;
                }
            }
            if mode == 3 {
                let attrs = rb_funcallv(node, id_m_noko_attr_nodes15, 0, ptr::null());
                if !exact_ary_p(attrs) || rarray_len(attrs) > 0 {
                    rb_funcallv(scrubber, id_m_ps_scrub_attrs15, 1, &node);
                }
            } else {
                rb_funcallv(scrubber, id_m_ps_scrub_attrs15, 1, &node);
            }
            return v_LoofahContinue15;
        }
        return rb_funcallv(scrubber, id_m_ps_scrub15, 1, &node);
    }
    if ncls == c_NokoComment15 || ncls == c_NokoCDATA15 {
        return rb_funcallv(scrubber, id_m_ps_scrub15, 1, &node);
    }
    rb_funcallv(scrubber, id_orig_loofah_traverse, 1, &node)
}

unsafe extern "C" fn rubun_loofah_scrubber_traverse(self_val: VALUE, node: VALUE) -> VALUE {
    if !special_const_p(node)
        && nil_p(rb_attr_get(self_val, id_ivar_loofah_block15))
        && rb_attr_get(self_val, id_ivar_loofah_dir15) == sym_bottom_up15
    {
        let mode = permit_scrubber_mode(rbasic_class(self_val));
        if mode > 0 {
            return permit_traverse_bu(self_val, node, mode, 0);
        }
    }
    rb_funcallv(self_val, id_orig_loofah_traverse, 1, &node)
}

/* ============================================================================
 * 9. ActiveModel::LazyAttributeSet#key?/#keys + BeforeTypeCast + foreign_key_for?
 * ============================================================================ */

static mut c_LazyAttrSet15: VALUE = QNIL;
static mut c_AMAttrFromDb15: VALUE = QNIL;
static mut c_AMAttrFromUser15: VALUE = QNIL;
static mut c_AMAttrWithCast15: VALUE = QNIL;
static mut c_AMAttrUninit15: VALUE = QNIL;
static mut c_AMAttrNull15: VALUE = QNIL;
static mut m_ARAttrMethods15: VALUE = QNIL;

static mut id_ivar_las_attrs15: ID = 0;
static mut id_ivar_las_values15: ID = 0;
static mut id_ivar_las_types15: ID = 0;
static mut id_ivar_las_def_attrs15: ID = 0;
static mut id_ivar_attr_vbtc15: ID = 0;
static mut id_ivar_ar_attrs15: ID = 0;
static mut id_ivar_refl_fk15: ID = 0;
static mut id_m__has_attr_p15: ID = 0;
static mut id_m_attr_aliases15: ID = 0;
static mut id_m_class_attr_aliases15: ID = 0;
static mut id_m_attr_btc15: ID = 0;

static mut id_orig_las_key_p: ID = 0;
static mut id_orig_las_keys: ID = 0;
static mut id_orig_attr_btc: ID = 0;
static mut id_orig_read_attr_btc: ID = 0;
static mut id_orig_assoc_fk_for_p: ID = 0;

const AA15_CAP: usize = 512;
static mut AA15_EPOCHS: [u64; AA15_CAP] = [u64::MAX; AA15_CAP];
// GC-pinned Ruby Array: 2 VALUEs per slot [cls, aa_hash]
static mut AA15_ROOTS: VALUE = QNIL;
pub(crate) static mut RUBUN_AA_GEN: u64 = 1;
static mut c_ARBase15: VALUE = QNIL;
static mut id_orig_ar_attr_aliases_eq: ID = 0;
static mut id_orig_ar_reflections_eq: ID = 0;
static mut REFL_GEN: u64 = 1;

unsafe extern "C" fn rubun_ar_attr_aliases_eq(self_val: VALUE, val: VALUE) -> VALUE {
    RUBUN_AA_GEN = RUBUN_AA_GEN.wrapping_add(1);
    rb_funcallv(self_val, id_orig_ar_attr_aliases_eq, 1, &val)
}

unsafe extern "C" fn rubun_ar_reflections_eq(self_val: VALUE, val: VALUE) -> VALUE {
    REFL_GEN = REFL_GEN.wrapping_add(1);
    rb_funcallv(self_val, id_orig_ar_reflections_eq, 1, &val)
}

const HA15_CAP: usize = 512;
static mut HA15_STATE: [(u64, bool); HA15_CAP] = [(u64::MAX, false); HA15_CAP];
static mut HA15_ROOTS: VALUE = QNIL;

#[inline(always)]
fn cls_slot512(cls: VALUE) -> usize {
    (((cls as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 55) as usize
}

#[inline(always)]
unsafe fn am_attr_initialized_fast(attr: VALUE) -> i8 {
    if special_const_p(attr) {
        return -1;
    }
    let cls = rbasic_class(attr);
    if cls == c_AMAttrFromDb15 || cls == c_AMAttrFromUser15 || cls == c_AMAttrWithCast15 {
        return 1;
    }
    if cls == c_AMAttrUninit15 || cls == c_AMAttrNull15 {
        return 0;
    }
    -1
}

#[inline(always)]
unsafe fn las_raw_value_fast(las: VALUE, name: VALUE) -> VALUE {
    let values = rb_attr_get(las, id_ivar_las_values15);
    if !special_const_p(values) {
        let vcls = rbasic_class(values);
        if !nil_p(c_ARIndexedRow15) && vcls == c_ARIndexedRow15 {
            let cidx = rb_attr_get(values, id_ivar_ir_col_idx);
            if exact_hash_p(cidx) {
                let idx = rb_hash_lookup2(cidx, name, QUNDEF);
                if fixnum_p(idx) {
                    let row = rb_attr_get(values, id_ivar_ir_row);
                    if exact_ary_p(row) {
                        let i = fix2long(idx) as isize;
                        if i >= 0 && i < rarray_len(row) {
                            return rarray_aref(row, i);
                        }
                    }
                }
            }
        } else if vcls == rb_cHash {
            return rb_hash_lookup2(values, name, QUNDEF);
        }
    }
    QUNDEF
}

#[inline]
unsafe fn las_key_p_fast(las: VALUE, name: VALUE) -> i8 {
    if special_const_p(las) || rbasic_class(las) != c_LazyAttrSet15 || !exact_str_p(name) {
        return -1;
    }
    let attrs = rb_attr_get(las, id_ivar_las_attrs15);
    if !exact_hash_p(attrs) {
        return -1;
    }
    if rhash_size(attrs) > 0 {
        let a = rb_hash_lookup2(attrs, name, QUNDEF);
        if a != QUNDEF {
            return am_attr_initialized_fast(a);
        }
    }
    let values = rb_attr_get(las, id_ivar_las_values15);
    if !special_const_p(values) {
        let vcls = rbasic_class(values);
        if !nil_p(c_ARIndexedRow15) && vcls == c_ARIndexedRow15 {
            let cidx = rb_attr_get(values, id_ivar_ir_col_idx);
            if !exact_hash_p(cidx) {
                return -1;
            }
            if rb_hash_lookup2(cidx, name, QUNDEF) != QUNDEF {
                return 1;
            }
        } else if vcls == rb_cHash {
            if rb_hash_lookup2(values, name, QUNDEF) != QUNDEF {
                return 1;
            }
        } else {
            return -1;
        }
    } else {
        return -1;
    }
    let types = rb_attr_get(las, id_ivar_las_types15);
    if !exact_hash_p(types) {
        return -1;
    }
    if rb_hash_lookup2(types, name, QUNDEF) == QUNDEF {
        return 0;
    }
    let def_attrs = rb_attr_get(las, id_ivar_las_def_attrs15);
    if !exact_hash_p(def_attrs) {
        return -1;
    }
    let da = rb_hash_lookup2(def_attrs, name, QUNDEF);
    if da == QUNDEF || nil_p(da) {
        return 0;
    }
    am_attr_initialized_fast(da)
}

unsafe extern "C" fn rubun_las_key_p(self_val: VALUE, name: VALUE) -> VALUE {
    let r = las_key_p_fast(self_val, name);
    if r == 1 {
        return QTRUE;
    }
    if r == 0 {
        return QFALSE;
    }
    rb_funcallv(self_val, id_orig_las_key_p, 1, &name)
}

struct LasKeysCtx {
    out: VALUE,
    val_hash: VALUE,
    types: VALUE,
    attrs: VALUE,
    def_attrs: VALUE,
    ok: bool,
}

unsafe extern "C" fn las_keys_pass1_cb(k: VALUE, _v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut LasKeysCtx);
    if rhash_size(ctx.attrs) > 0 {
        let a = rb_hash_lookup2(ctx.attrs, k, QUNDEF);
        if a != QUNDEF {
            let init = am_attr_initialized_fast(a);
            if init < 0 {
                ctx.ok = false;
                return 1;
            }
            if init == 1 {
                rb_ary_push(ctx.out, k);
            }
            return 0;
        }
    }
    // Every key present in @values is lazily FromDatabase -> initialized? == true!
    rb_ary_push(ctx.out, k);
    0
}

unsafe extern "C" fn las_keys_pass2_cb(k: VALUE, _v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut LasKeysCtx);
    if rb_hash_lookup2(ctx.val_hash, k, QUNDEF) != QUNDEF {
        return 0;
    }
    if rhash_size(ctx.attrs) > 0 {
        let a = rb_hash_lookup2(ctx.attrs, k, QUNDEF);
        if a != QUNDEF {
            let init = am_attr_initialized_fast(a);
            if init < 0 {
                ctx.ok = false;
                return 1;
            }
            if init == 1 {
                rb_ary_push(ctx.out, k);
            }
            return 0;
        }
    }
    let da = rb_hash_lookup2(ctx.def_attrs, k, QUNDEF);
    if da != QUNDEF && !nil_p(da) {
        let init = am_attr_initialized_fast(da);
        if init < 0 {
            ctx.ok = false;
            return 1;
        }
        if init == 1 {
            rb_ary_push(ctx.out, k);
        }
    }
    0
}

unsafe extern "C" fn las_keys_pass3_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut LasKeysCtx);
    if rb_hash_lookup2(ctx.val_hash, k, QUNDEF) != QUNDEF
        || rb_hash_lookup2(ctx.types, k, QUNDEF) != QUNDEF
    {
        return 0;
    }
    let init = am_attr_initialized_fast(v);
    if init < 0 {
        ctx.ok = false;
        return 1;
    }
    if init == 1 {
        rb_ary_push(ctx.out, k);
    }
    0
}

unsafe extern "C" fn rubun_las_keys(self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) == c_LazyAttrSet15 {
        let attrs = rb_attr_get(self_val, id_ivar_las_attrs15);
        let types = rb_attr_get(self_val, id_ivar_las_types15);
        let def_attrs = rb_attr_get(self_val, id_ivar_las_def_attrs15);
        let values = rb_attr_get(self_val, id_ivar_las_values15);
        if exact_hash_p(attrs) && exact_hash_p(types) && exact_hash_p(def_attrs) && !special_const_p(values) {
            let val_hash = if !nil_p(c_ARIndexedRow15) && rbasic_class(values) == c_ARIndexedRow15 {
                rb_attr_get(values, id_ivar_ir_col_idx)
            } else if rbasic_class(values) == rb_cHash {
                values
            } else {
                QNIL
            };
            if exact_hash_p(val_hash) {
                let capa = (rhash_size(val_hash) + rhash_size(attrs)) as c_long;
                let out = rb_ary_new_capa(capa.max(8));
                let mut ctx = LasKeysCtx {
                    out,
                    val_hash,
                    types,
                    attrs,
                    def_attrs,
                    ok: true,
                };
                rb_hash_foreach(val_hash, las_keys_pass1_cb, &mut ctx as *mut LasKeysCtx as VALUE);
                if ctx.ok {
                    rb_hash_foreach(types, las_keys_pass2_cb, &mut ctx as *mut LasKeysCtx as VALUE);
                }
                if ctx.ok && rhash_size(attrs) > 0 {
                    rb_hash_foreach(attrs, las_keys_pass3_cb, &mut ctx as *mut LasKeysCtx as VALUE);
                }
                if ctx.ok {
                    std::hint::black_box(out);
                    return out;
                }
                std::hint::black_box(out);
            }
        }
    }
    rb_funcallv(self_val, id_orig_las_keys, 0, ptr::null())
}

unsafe fn ar15_aliases_hash(cls: VALUE) -> VALUE {
    if nil_p(c_ARBase15) || rb_class_inherited_p(cls, c_ARBase15) != QTRUE {
        return QNIL;
    }
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(id_m_attr_aliases15))
        .wrapping_add(rubun_epoch_for_id(id_m_class_attr_aliases15))
        .wrapping_add(RUBUN_AA_GEN.wrapping_mul(0x9e3779b97f4a7c15));
    let slot = cls_slot512(cls);
    if AA15_EPOCHS[slot] == ep && rarray_aref(AA15_ROOTS, (slot * 2) as isize) == cls {
        return rarray_aref(AA15_ROOTS, (slot * 2 + 1) as isize);
    }
    let aa = rb_funcallv(cls, id_m_attr_aliases15, 0, ptr::null());
    if exact_hash_p(aa) {
        rb_ary_store(AA15_ROOTS, (slot * 2) as c_long, cls);
        rb_ary_store(AA15_ROOTS, (slot * 2 + 1) as c_long, aa);
        AA15_EPOCHS[slot] = ep;
        return aa;
    }
    QNIL
}

unsafe fn ar15_has_attr_stock(cls: VALUE) -> bool {
    let ep = rubun_mixin_epoch.wrapping_add(rubun_epoch_for_id(id_m__has_attr_p15));
    let slot = cls_slot512(cls);
    if HA15_STATE[slot].0 == ep && rarray_aref(HA15_ROOTS, slot as isize) == cls {
        return HA15_STATE[slot].1;
    }
    let ok = !nil_p(m_ARAttrMethods15) && method_owner_eq(cls, id_m__has_attr_p15, m_ARAttrMethods15);
    rb_ary_store(HA15_ROOTS, slot as c_long, cls);
    HA15_STATE[slot] = (ep, ok);
    ok
}

#[inline]
unsafe fn ar_attr_btc_fast(record: VALUE, name: VALUE) -> VALUE {
    if !exact_str_p(name) {
        return QUNDEF;
    }
    let las = rb_attr_get(record, id_ivar_ar_attrs15);
    if !special_const_p(las) && rbasic_class(las) == c_LazyAttrSet15 {
        let attrs = rb_attr_get(las, id_ivar_las_attrs15);
        if exact_hash_p(attrs) {
            if rhash_size(attrs) > 0 {
                let a = rb_hash_lookup2(attrs, name, QUNDEF);
                if a != QUNDEF {
                    if !special_const_p(a) {
                        let acls = rbasic_class(a);
                        if acls == c_AMAttrFromDb15 || acls == c_AMAttrFromUser15 || acls == c_AMAttrWithCast15 {
                            return rb_attr_get(a, id_ivar_attr_vbtc15);
                        }
                    }
                    return QUNDEF;
                }
            }
            return las_raw_value_fast(las, name);
        }
    }
    QUNDEF
}

unsafe extern "C" fn rubun_ar_attr_before_type_cast(self_val: VALUE, attr_name: VALUE) -> VALUE {
    let v = ar_attr_btc_fast(self_val, attr_name);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_orig_attr_btc, 1, &attr_name)
}

unsafe extern "C" fn rubun_ar_read_attr_before_type_cast(self_val: VALUE, attr_name: VALUE) -> VALUE {
    let name = if exact_str_p(attr_name) {
        attr_name
    } else if symbol_p(attr_name) {
        rb_sym2str(attr_name)
    } else {
        QUNDEF
    };
    if name != QUNDEF && rubun_epoch_for_id(id_m_attr_btc15) == 0 {
        let aa = ar15_aliases_hash(rb_obj_class(self_val));
        if exact_hash_p(aa) {
            let resolved = if rhash_size(aa) > 0 {
                let a = rb_hash_lookup2(aa, name, QUNDEF);
                if a != QUNDEF && exact_str_p(a) { a } else { name }
            } else {
                name
            };
            let v = ar_attr_btc_fast(self_val, resolved);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(self_val, id_orig_read_attr_btc, 1, &attr_name)
}

unsafe extern "C" fn rubun_assoc_foreign_key_for_p(self_val: VALUE, record: VALUE) -> VALUE {
    if !special_const_p(record) {
        let refl = rb_attr_get(self_val, id_ivar_assoc_refl15);
        if !special_const_p(refl) {
            let fk = rb_attr_get(refl, id_ivar_refl_fk15);
            if exact_str_p(fk) && ar15_has_attr_stock(rb_obj_class(record)) {
                let las = rb_attr_get(record, id_ivar_ar_attrs15);
                let r = las_key_p_fast(las, fk);
                if r == 1 {
                    return QTRUE;
                }
                if r == 0 {
                    return QFALSE;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_assoc_fk_for_p, 1, &record)
}

/* ============================================================================
 * 10. ActiveRecord Reflection / Association / Preloader Fastpaths
 * ============================================================================ */

const REFL_CACHE_CAP: usize = 512;
static mut REFL_CACHE_EPOCHS: [u64; REFL_CACHE_CAP] = [u64::MAX; REFL_CACHE_CAP];
// GC-pinned Ruby Array: 2 VALUEs per slot [model_cls, refls_hash]
static mut REFL_CACHE_ROOTS: VALUE = QNIL;

static mut m_ARReflectionCM15: VALUE = QNIL;
static mut c_ARBelongsToRefl15: VALUE = QNIL;
static mut c_ARHasOneRefl15: VALUE = QNIL;
static mut c_ARHasManyRefl15: VALUE = QNIL;
static mut c_ARHabtmRefl15: VALUE = QNIL;
static mut c_ARBelongsToAssoc15: VALUE = QNIL;
static mut c_ARHasOneAssoc15: VALUE = QNIL;
static mut c_ARHasManyAssoc15: VALUE = QNIL;
static mut c_PreloaderBranch15: VALUE = QNIL;
static mut c_Set15: VALUE = QNIL;

static mut id_m__reflections15: ID = 0;
static mut id_m_class_attr_refls15: ID = 0;
static mut id_m__reflect_on_assoc15: ID = 0;
static mut id_m_preloader_for15: ID = 0;
static mut id_m_new15: ID = 0;
static mut id_m_compare_by_id15: ID = 0;

static mut id_ivar_assoc_cache15: ID = 0;
static mut id_ivar_assoc_owner15: ID = 0;
static mut id_ivar_assoc_dis_joins15: ID = 0;
static mut id_ivar_assoc_loaded15: ID = 0;
static mut id_ivar_assoc_stale15: ID = 0;
static mut id_ivar_assoc_target15: ID = 0;
static mut id_ivar_assoc_future_t15: ID = 0;
static mut id_ivar_assoc_updated15: ID = 0;
static mut id_ivar_assoc_scope15: ID = 0;
static mut id_ivar_assoc_skip_sl15: ID = 0;
static mut id_ivar_assoc_rep_tgt15: ID = 0;
static mut id_ivar_assoc_ids15: ID = 0;
static mut id_ivar_refl_validated15: ID = 0;
static mut id_ivar_refl_options15: ID = 0;
static mut id_ivar_refl_scope15: ID = 0;
static mut id_ivar_refl_klass15: ID = 0;
static mut id_ivar_refl_name15: ID = 0;
static mut id_ivar_pb_scope15: ID = 0;
static mut id_ivar_pb_assoc_def15: ID = 0;

static mut sym_disable_joins15: VALUE = QNIL;
static mut sym_polymorphic15: VALUE = QNIL;

static mut id_orig_reflect_on_assoc: ID = 0;
static mut id_orig_ar_association: ID = 0;
static mut id_orig_preloader_loaded_p: ID = 0;
static mut id_orig_pb_preloaders_for_refl: ID = 0;

static mut ASSOC_BASE_STOCK: bool = false;
static mut ASSOC_BT_STOCK: bool = false;
static mut ASSOC_HO_STOCK: bool = false;
static mut ASSOC_HM_STOCK: bool = false;

#[inline]
unsafe fn ensure_assoc_classes_resolved() {
    if nil_p(c_ARBelongsToRefl15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Reflection::BelongsToReflection".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARBelongsToRefl15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARHasOneRefl15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Reflection::HasOneReflection".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARHasOneRefl15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARHasManyRefl15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Reflection::HasManyReflection".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARHasManyRefl15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARHabtmRefl15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Reflection::HasAndBelongsToManyReflection".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARHabtmRefl15 = v; rubun_gc_pin(v); }
    }
    if !ASSOC_BASE_STOCK {
        let c_as = rubun_lookup_const_path(c"ActiveRecord::Associations::Association".as_ptr());
        if rb_type_p(c_as, RUBY_T_CLASS) {
            let id_init = rb_intern(c"initialize".as_ptr());
            let id_rscp = rb_intern(c"reset_scope".as_ptr());
            if stock_method(c_as, id_init, b"/active_record/associations/association.rb")
                && stock_method(c_as, id_rscp, b"/active_record/associations/association.rb")
            {
                ASSOC_BASE_STOCK = true;
            }
        }
    }
    if nil_p(c_ARBelongsToAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::BelongsToAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ARBelongsToAssoc15 = v;
            rubun_gc_pin(v);
            let c_sa = rubun_lookup_const_path(c"ActiveRecord::Associations::SingularAssociation".as_ptr());
            let id_rst = rb_intern(c"reset".as_ptr());
            ASSOC_BT_STOCK = rb_type_p(c_sa, RUBY_T_CLASS)
                && stock_method(v, id_rst, b"/active_record/associations/belongs_to_association.rb")
                && stock_method(c_sa, id_rst, b"/active_record/associations/singular_association.rb");
        }
    }
    if nil_p(c_ARHasOneAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::HasOneAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ARHasOneAssoc15 = v;
            rubun_gc_pin(v);
            let c_sa = rubun_lookup_const_path(c"ActiveRecord::Associations::SingularAssociation".as_ptr());
            let id_rst = rb_intern(c"reset".as_ptr());
            ASSOC_HO_STOCK = rb_type_p(c_sa, RUBY_T_CLASS)
                && stock_method(c_sa, id_rst, b"/active_record/associations/singular_association.rb");
        }
    }
    if nil_p(c_ARHasManyAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::HasManyAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ARHasManyAssoc15 = v;
            rubun_gc_pin(v);
            let c_ca = rubun_lookup_const_path(c"ActiveRecord::Associations::CollectionAssociation".as_ptr());
            let id_rst = rb_intern(c"reset".as_ptr());
            ASSOC_HM_STOCK = rb_type_p(c_ca, RUBY_T_CLASS)
                && stock_method(c_ca, id_rst, b"/active_record/associations/collection_association.rb");
        }
    }
    if nil_p(c_ARHabtmAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::HasAndBelongsToManyAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ARHabtmAssoc15 = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(c_ARHasManyThroughAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::HasManyThroughAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ARHasManyThroughAssoc15 = v;
            rubun_gc_pin(v);
        }
    }
}

#[inline]
unsafe fn reflect_on_assoc_hash_fast(model_cls: VALUE) -> VALUE {
    if !rb_type_p(model_cls, RUBY_T_CLASS)
        || nil_p(c_ARBase15)
        || rb_class_inherited_p(model_cls, c_ARBase15) != QTRUE
    {
        return QNIL;
    }
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(id_m__reflections15))
        .wrapping_add(rubun_epoch_for_id(id_m_class_attr_refls15))
        .wrapping_add(REFL_GEN.wrapping_mul(0x9e3779b97f4a7c15));
    let slot = cls_slot512(model_cls);
    if REFL_CACHE_EPOCHS[slot] == ep && rarray_aref(REFL_CACHE_ROOTS, (slot * 2) as isize) == model_cls {
        return rarray_aref(REFL_CACHE_ROOTS, (slot * 2 + 1) as isize);
    }
    let refls = rb_funcallv(model_cls, id_m__reflections15, 0, ptr::null());
    if exact_hash_p(refls) {
        rb_ary_store(REFL_CACHE_ROOTS, (slot * 2) as c_long, model_cls);
        rb_ary_store(REFL_CACHE_ROOTS, (slot * 2 + 1) as c_long, refls);
        REFL_CACHE_EPOCHS[slot] = ep;
        return refls;
    }
    QNIL
}

unsafe extern "C" fn rubun_reflect_on_association(self_val: VALUE, name: VALUE) -> VALUE {
    let sym = if symbol_p(name) {
        name
    } else if exact_str_p(name) {
        let bytes = std::slice::from_raw_parts(rstring_ptr(name), rstring_len(name) as usize);
        id2sym(rubun_intern_bytes(bytes))
    } else {
        QUNDEF
    };
    if sym != QUNDEF {
        let refls = reflect_on_assoc_hash_fast(self_val);
        if exact_hash_p(refls) {
            return rb_hash_lookup2(refls, sym, QNIL);
        }
    }
    rb_funcallv(self_val, id_orig_reflect_on_assoc, 1, &name)
}

unsafe extern "C" fn rubun_ar_association(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_ac: RubunIvarCache = RubunIvarCache::new();
    let cache = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ac), self_val, id_ivar_assoc_cache15);
    if exact_hash_p(cache) {
        let hit = rb_hash_lookup2(cache, name, QUNDEF);
        if hit != QUNDEF && !nil_p(hit) {
            return hit;
        }
        if symbol_p(name) && rubun_epoch_for_id(id_m__reflect_on_assoc15) == 0 {
            if !ASSOC_BASE_STOCK || nil_p(c_ARBelongsToAssoc15) || nil_p(c_ARHasManyAssoc15) || nil_p(c_ARHasOneAssoc15) {
                ensure_assoc_classes_resolved();
            }
            if ASSOC_BASE_STOCK {
            let model_cls = rb_obj_class(self_val);
            let refls = reflect_on_assoc_hash_fast(model_cls);
            if exact_hash_p(refls) {
                let refl = rb_hash_lookup2(refls, name, QNIL);
                if !special_const_p(refl) && rb_attr_get(refl, id_ivar_refl_validated15) == QTRUE {
                    let opts = rb_attr_get(refl, id_ivar_refl_options15);
                    if exact_hash_p(opts) && !rtest(rb_hash_lookup2(opts, sym_disable_joins15, QNIL)) {
                        let rcls = rbasic_class(refl);
                        let assoc = if ASSOC_BT_STOCK
                            && !nil_p(c_ARBelongsToRefl15)
                            && rcls == c_ARBelongsToRefl15
                            && !rtest(rb_hash_lookup2(opts, sym_polymorphic15, QNIL))
                        {
                            let a = rb_obj_alloc(c_ARBelongsToAssoc15);
                            rb_ivar_set(a, id_ivar_assoc_owner15, self_val);
                            rb_ivar_set(a, id_ivar_assoc_refl15, refl);
                            rb_ivar_set(a, id_ivar_assoc_dis_joins15, QFALSE);
                            rb_ivar_set(a, id_ivar_assoc_loaded15, QFALSE);
                            rb_ivar_set(a, id_ivar_assoc_stale15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_target15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_future_t15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_updated15, QFALSE);
                            rb_ivar_set(a, id_ivar_assoc_scope15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_skip_sl15, QNIL);
                            a
                        } else if ASSOC_HO_STOCK && !nil_p(c_ARHasOneRefl15) && rcls == c_ARHasOneRefl15 {
                            let a = rb_obj_alloc(c_ARHasOneAssoc15);
                            rb_ivar_set(a, id_ivar_assoc_owner15, self_val);
                            rb_ivar_set(a, id_ivar_assoc_refl15, refl);
                            rb_ivar_set(a, id_ivar_assoc_dis_joins15, QFALSE);
                            rb_ivar_set(a, id_ivar_assoc_loaded15, QFALSE);
                            rb_ivar_set(a, id_ivar_assoc_stale15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_target15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_future_t15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_scope15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_skip_sl15, QNIL);
                            a
                        } else if ASSOC_HM_STOCK
                            && !nil_p(c_ARHasManyRefl15)
                            && rcls == c_ARHasManyRefl15
                            && !nil_p(c_Set15)
                        {
                            let a = rb_obj_alloc(c_ARHasManyAssoc15);
                            let tgt = rb_ary_new();
                            let s0 = rb_funcallv(c_Set15, id_m_new15, 0, ptr::null());
                            let rep = rb_funcallv(s0, id_m_compare_by_id15, 0, ptr::null());
                            rb_ivar_set(a, id_ivar_assoc_owner15, self_val);
                            rb_ivar_set(a, id_ivar_assoc_refl15, refl);
                            rb_ivar_set(a, id_ivar_assoc_dis_joins15, QFALSE);
                            rb_ivar_set(a, id_ivar_assoc_loaded15, QFALSE);
                            rb_ivar_set(a, id_ivar_assoc_stale15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_target15, tgt);
                            rb_ivar_set(a, id_ivar_assoc_rep_tgt15, rep);
                            rb_ivar_set(a, id_ivar_assoc_ids15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_scope15, QNIL);
                            rb_ivar_set(a, id_ivar_assoc_skip_sl15, QNIL);
                            a
                        } else {
                            QUNDEF
                        };
                        if assoc != QUNDEF {
                            rb_hash_aset(cache, name, assoc);
                            return assoc;
                        }
                    }
                }
            }
            }
        }
    }
    rb_funcallv(self_val, id_orig_ar_association, 1, &name)
}

unsafe extern "C" fn rubun_preloader_assoc_loaded_p(self_val: VALUE, owner: VALUE) -> VALUE {
    if !special_const_p(owner) {
        let refl = rb_attr_get(self_val, id_ivar_assoc_refl15);
        if !special_const_p(refl) {
            let rname = rb_attr_get(refl, id_ivar_refl_name15);
            if symbol_p(rname) {
                let cache = rb_attr_get(owner, id_ivar_assoc_cache15);
                if exact_hash_p(cache) {
                    let assoc = rb_hash_lookup2(cache, rname, QUNDEF);
                    if assoc == QUNDEF || nil_p(assoc) {
                        return QFALSE;
                    }
                    if !special_const_p(assoc) {
                        let ld = rb_attr_get(assoc, id_ivar_assoc_loaded15);
                        if ld == QTRUE || ld == QFALSE {
                            return ld;
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_preloader_loaded_p, 1, &owner)
}

unsafe extern "C" fn rubun_pb_preloaders_for_reflection(
    self_val: VALUE,
    reflection: VALUE,
    reflection_records: VALUE,
) -> VALUE {
    if rbasic_class(self_val) == c_PreloaderBranch15
        && !special_const_p(reflection)
        && exact_ary_p(reflection_records)
    {
        let n = rarray_len(reflection_records);
        if n == 0 {
            return rb_ary_new();
        }
        let rcls = rbasic_class(reflection);
        if rcls == c_ARBelongsToRefl15
            || rcls == c_ARHasOneRefl15
            || rcls == c_ARHasManyRefl15
            || (!nil_p(c_ARHabtmRefl15) && rcls == c_ARHabtmRefl15)
        {
            let opts = rb_attr_get(reflection, id_ivar_refl_options15);
            let rscope = rb_attr_get(reflection, id_ivar_refl_scope15);
            let rhs_klass = rb_attr_get(reflection, id_ivar_refl_klass15);
            if exact_hash_p(opts)
                && !rtest(rb_hash_lookup2(opts, sym_polymorphic15, QNIL))
                && nil_p(rscope)
                && !nil_p(rhs_klass)
            {
                let pcls = rb_funcallv(self_val, id_m_preloader_for15, 1, &reflection);
                let pb_scope = rb_attr_get(self_val, id_ivar_pb_scope15);
                let assoc_def = rb_attr_get(self_val, id_ivar_pb_assoc_def15);
                let args = [rhs_klass, reflection_records, reflection, pb_scope, QNIL, assoc_def];
                let loader = rb_funcallv(pcls, id_m_new15, 6, args.as_ptr());
                let out = rb_ary_new_capa(1);
                rb_ary_push(out, loader);
                return out;
            }
        }
    }
    let args = [reflection, reflection_records];
    rb_funcallv(self_val, id_orig_pb_preloaders_for_refl, 2, args.as_ptr())
}

/* ============================================================================
 * 12. Wave 15.10 / Wave 24 Hotpaths:
 *     - ActiveRecord::Associations::Builder::Association.define_readers (1-call C loaded reader)
 *     - ActiveRecord::Associations::Preloader::Association#derive_key
 *     - ActiveRecord::Relation::WhereClause.empty
 *     - ActiveRecord::ConnectionHandling#connection_specification_name
 *     - ActiveRecord::Core#hash
 * ============================================================================ */

static mut c_ARWhereClauseEmpty15: VALUE = QNIL;
static mut v_WhereClauseEmpty15: VALUE = QNIL;
static mut fstr_ar_base_name15: VALUE = QNIL;
static mut fstr_id15: VALUE = QNIL;
static mut m_ARPrimaryKey15: VALUE = QNIL;
static mut m_ARAssoc15: VALUE = QNIL;
static mut c_ARAssocBase15: VALUE = QNIL;
static mut c_ARSingularAssoc15: VALUE = QNIL;
static mut c_ARCollectionAssoc15: VALUE = QNIL;
static mut m_ARThroughAssoc15: VALUE = QNIL;
static mut c_ARCollectionProxy15: VALUE = QNIL;
static mut m_ARDelClassMethods15: VALUE = QNIL;
static mut m_ARScopingDefCM15: VALUE = QNIL;
static mut m_ARScopingNamedCM15: VALUE = QNIL;
static mut c_ARHabtmAssoc15: VALUE = QNIL;
static mut c_ARHasManyThroughAssoc15: VALUE = QNIL;

static mut id_m_primary_key15: ID = 0;
static mut id_m_id15: ID = 0;
static mut id_m_association15: ID = 0;
static mut id_m_dep_guard15: ID = 0;
static mut id_m_reader15: ID = 0;
static mut id_m_reset_scope15: ID = 0;
static mut id_m_stale_state15: ID = 0;
static mut id_m_create15: ID = 0;
static mut id_m_initialize15: ID = 0;
static mut id_m_extensions15: ID = 0;
static mut id_m_default_scope15: ID = 0;
static mut id_m_default_scopes15: ID = 0;
static mut id_m_default_extensions15: ID = 0;
static mut id_ivar_assoc_proxy15: ID = 0;
static mut id_ivar_assoc_through_refl15: ID = 0;
static mut id_ivar_refl_delegate15: ID = 0;
static mut id_ivar_refl_dep_nested15: ID = 0;
static mut id_ivar_cp_assoc15: ID = 0;
static mut id_ivar_cp_model15: ID = 0;
static mut id_ivar_cp_table15: ID = 0;
static mut id_ivar_cp_values15: ID = 0;
static mut id_ivar_cp_loaded15: ID = 0;
static mut id_ivar_cp_pb15: ID = 0;
static mut id_ivar_cp_del_m15: ID = 0;
static mut id_ivar_cp_fut15: ID = 0;
static mut id_ivar_cp_recs15: ID = 0;
static mut id_ivar_cp_async15: ID = 0;
static mut id_ivar_cp_none15: ID = 0;
static mut id_ivar_cp_offsets15: ID = 0;
static mut id_ivar_cp_take15: ID = 0;
static mut id_ivar_cp_scope15: ID = 0;
static mut id_ivar_rel_del_cache15: ID = 0;
static mut id_ivar_arel_table15: ID = 0;
static mut id_ivar_pred_builder15: ID = 0;
static mut id_ivar_iso_scope15: ID = 0;
static mut id_ivar_as_exec_state15: ID = 0;
static mut id_ivar_sr_current15: ID = 0;
static mut id_ivar_sr_global15: ID = 0;
static mut sym_extend15: VALUE = QNIL;
static mut sym_ar_scope_reg15: VALUE = QNIL;
static mut id_ivar_key_conv_req15: ID = 0;
static mut id_ivar_conn_spec_name15: ID = 0;

static mut id_orig_builder_define_readers: ID = 0;
static mut id_orig_w14_sing_reader15: ID = 0;
static mut id_orig_w14_coll_reader15: ID = 0;
static mut sym_reader15: VALUE = QNIL;
static mut id_orig_preloader_derive_key: ID = 0;
static mut id_orig_wc_empty: ID = 0;
static mut id_orig_conn_spec_name: ID = 0;
static mut id_orig_ar_core_hash: ID = 0;

const CP15_CAP: usize = 512;
static mut CP15_STATE: [(u64, bool); CP15_CAP] = [(u64::MAX, false); CP15_CAP];
static mut CP15_ROOTS: VALUE = QNIL;

const ASSOC_M_CAP: usize = 512;
static mut ASSOC_M_STATE: [(u64, bool); ASSOC_M_CAP] = [(u64::MAX, false); ASSOC_M_CAP];
static mut ASSOC_M_ROOTS: VALUE = QNIL;
static mut ASSOC_GLOBAL_EP: u64 = u64::MAX;
static mut ASSOC_GLOBAL_OK: bool = false;
static mut CP_CREATE_GLOBAL_OK: bool = false;

const CP_CR_CAP: usize = 512;
static mut CP_CR_EPOCHS: [u64; CP_CR_CAP] = [u64::MAX; CP_CR_CAP];
// 3 VALUEs per slot: [tgt_klass, proxy_cls (or QFALSE), default_scopes_ary (or QNIL)]
static mut CP_CR_ROOTS: VALUE = QNIL;

const PK15_CAP: usize = 512;
static mut PK15_STATE: [(u64, bool); PK15_CAP] = [(u64::MAX, false); PK15_CAP];
static mut PK15_ROOTS: VALUE = QNIL;

#[inline]
unsafe fn stock_or_rubun_c_method(cls: VALUE, mid: ID, sym: VALUE, orig_alias: ID, suffix: &[u8]) -> bool {
    if stock_method(cls, mid, suffix) {
        return true;
    }
    if rb_method_boundp(cls, orig_alias, 0) != 0 && method_owner_eq(cls, mid, cls) {
        let um = rb_funcallv(cls, id_m_inst_method15, 1, &sym);
        return nil_p(crate::patch_rt::rubun_raw_source_location(um));
    }
    false
}

#[inline(never)]
unsafe fn assoc_global_stock_refresh(ep: u64) -> bool {
    if nil_p(m_ARAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ARAssoc15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARAssocBase15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::Association".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARAssocBase15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARSingularAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::SingularAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARSingularAssoc15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARCollectionAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::CollectionAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARCollectionAssoc15 = v; rubun_gc_pin(v); }
    }
    if nil_p(m_ARThroughAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::ThroughAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ARThroughAssoc15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARRelation15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Relation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARRelation15 = v; rubun_gc_pin(v); }
    }
    if nil_p(m_ARDelClassMethods15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Delegation::ClassMethods".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ARDelClassMethods15 = v; rubun_gc_pin(v); }
    }
    if nil_p(m_ARScopingDefCM15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Scoping::Default::ClassMethods".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ARScopingDefCM15 = v; rubun_gc_pin(v); }
    }
    if nil_p(m_ARScopingNamedCM15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Scoping::Named::ClassMethods".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ARScopingNamedCM15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARBelongsToAssoc15) {
        ensure_assoc_classes_resolved();
    }
    let ok = !nil_p(m_ARAssoc15)
        && !nil_p(c_ARAssocBase15)
        && !nil_p(c_ARSingularAssoc15)
        && !nil_p(c_ARCollectionAssoc15)
        && !nil_p(c_ARBelongsToAssoc15)
        && stock_or_rubun_c_method(
            c_ARSingularAssoc15,
            id_m_reader15,
            sym_reader15,
            id_orig_w14_sing_reader15,
            b"/active_record/associations/singular_association.rb",
        )
        && stock_or_rubun_c_method(
            c_ARCollectionAssoc15,
            id_m_reader15,
            sym_reader15,
            id_orig_w14_coll_reader15,
            b"/active_record/associations/collection_association.rb",
        )
        && stock_method(c_ARAssocBase15, id_m_stale_state15, b"/active_record/associations/association.rb")
        && stock_method(c_ARBelongsToAssoc15, id_m_stale_state15, b"/active_record/associations/belongs_to_association.rb")
        && (nil_p(m_ARThroughAssoc15)
            || stock_method(m_ARThroughAssoc15, id_m_stale_state15, b"/active_record/associations/through_association.rb"));
    let cp_cr_ok = ok
        && !nil_p(c_ARCollectionProxy15)
        && !nil_p(c_ARRelation15)
        && !nil_p(m_ARDelClassMethods15)
        && !nil_p(m_ARScopingDefCM15)
        && !nil_p(m_ARScopingNamedCM15)
        && method_owner_eq(rb_singleton_class(c_ARCollectionProxy15), id_m_create15, m_ARDelClassMethods15)
        && stock_method(m_ARDelClassMethods15, id_m_create15, b"/active_record/relation/delegation.rb")
        && stock_method(c_ARCollectionProxy15, id_m_initialize15, b"/active_record/associations/collection_proxy.rb")
        && stock_method(c_ARRelation15, id_m_initialize15, b"/active_record/relation.rb")
        && stock_method(c_ARAssocBase15, id_m_extensions15, b"/active_record/associations/association.rb")
        && stock_method(m_ARScopingDefCM15, id_m_default_scope15, b"/active_record/scoping/default.rb")
        && stock_method(m_ARScopingNamedCM15, id_m_default_extensions15, b"/active_record/scoping/named.rb");
    // Only cache once core association classes have autoloaded.
    if !nil_p(c_ARSingularAssoc15) && !nil_p(c_ARCollectionAssoc15) && !nil_p(c_ARBelongsToAssoc15) {
        ASSOC_GLOBAL_EP = ep;
        ASSOC_GLOBAL_OK = ok;
        CP_CREATE_GLOBAL_OK = cp_cr_ok;
    }
    ok
}

#[inline]
unsafe fn assoc_reader_model_stock(cls: VALUE) -> bool {
    let ep = rubun_wave24_assoc_epoch.wrapping_add(rubun_mixin_epoch);
    let slot = cls_slot512(cls);
    if ASSOC_M_STATE[slot].0 == ep && rarray_aref(ASSOC_M_ROOTS, slot as isize) == cls {
        return ASSOC_M_STATE[slot].1;
    }
    let alt = slot ^ 1;
    if ASSOC_M_STATE[alt].0 == ep && rarray_aref(ASSOC_M_ROOTS, alt as isize) == cls {
        return ASSOC_M_STATE[alt].1;
    }
    assoc_reader_model_stock_slow(cls, ep, slot)
}

#[inline(never)]
unsafe fn assoc_reader_model_stock_slow(cls: VALUE, ep: u64, slot: usize) -> bool {
    let g_ok = if ASSOC_GLOBAL_EP == ep {
        ASSOC_GLOBAL_OK
    } else {
        assoc_global_stock_refresh(ep)
    };
    let ok = g_ok
        && !nil_p(m_ARAssoc15)
        && method_owner_eq(cls, id_m_association15, m_ARAssoc15)
        && method_owner_eq(cls, id_m_dep_guard15, m_ARAssoc15);
    if ASSOC_GLOBAL_EP == ep {
        let dst = if ASSOC_M_STATE[slot].0 == ep { slot ^ 1 } else { slot };
        rb_ary_store(ASSOC_M_ROOTS, dst as c_long, cls);
        ASSOC_M_STATE[dst] = (ep, ok);
    }
    ok
}

#[inline]
unsafe fn cp15_reset_scope_stock(proxy: VALUE, pcls: VALUE) -> bool {
    let ep = rubun_mixin_epoch.wrapping_add(rubun_wave24_assoc_epoch);
    let slot = cls_slot512(pcls);
    if CP15_STATE[slot].0 == ep && rarray_aref(CP15_ROOTS, slot as isize) == pcls {
        return CP15_STATE[slot].1;
    }
    let alt = slot ^ 1;
    if CP15_STATE[alt].0 == ep && rarray_aref(CP15_ROOTS, alt as isize) == pcls {
        return CP15_STATE[alt].1;
    }
    cp15_reset_scope_stock_slow(proxy, pcls, ep, slot)
}

#[inline(never)]
unsafe fn cp15_reset_scope_stock_slow(proxy: VALUE, pcls: VALUE, ep: u64, slot: usize) -> bool {
    if pcls != rb_obj_class(proxy) {
        return false;
    }
    if nil_p(c_ARCollectionProxy15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::CollectionProxy".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ARCollectionProxy15 = v;
            rubun_gc_pin(v);
        } else {
            return false;
        }
    }
    let ok = method_owner_eq(pcls, id_m_reset_scope15, c_ARCollectionProxy15);
    let dst = if CP15_STATE[slot].0 == ep { slot ^ 1 } else { slot };
    rb_ary_store(CP15_ROOTS, dst as c_long, pcls);
    CP15_STATE[dst] = (ep, ok);
    ok
}

#[inline]
unsafe fn scope_registry_empty() -> bool {
    if nil_p(m_ASIsoExec15) {
        let v = rubun_lookup_const_path(c"ActiveSupport::IsolatedExecutionState".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) {
            m_ASIsoExec15 = v;
            rubun_gc_pin(v);
        } else {
            return false;
        }
    }
    let scope = rb_attr_get(m_ASIsoExec15, id_ivar_iso_scope15);
    let cur = if scope == rb_cThread {
        rb_thread_current()
    } else if !nil_p(c_Fiber15) && scope == c_Fiber15 {
        rb_fiber_current()
    } else {
        return false;
    };
    let state = rb_attr_get(cur, id_ivar_as_exec_state15);
    if nil_p(state) {
        return true;
    }
    if !exact_hash_p(state) {
        return false;
    }
    let reg = rb_hash_lookup2(state, sym_ar_scope_reg15, QNIL);
    if nil_p(reg) {
        return true;
    }
    if special_const_p(reg) {
        return false;
    }
    static mut ivc_sr_cur: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_sr_glob: RubunIvarCache = RubunIvarCache::new();
    let cs = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sr_cur), reg, id_ivar_sr_current15);
    let gcs = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sr_glob), reg, id_ivar_sr_global15);
    exact_hash_p(cs) && rhash_empty_p(cs) && exact_hash_p(gcs) && rhash_empty_p(gcs)
}

#[inline]
unsafe fn cp_create_proxy_cls_fast(tgt_klass: VALUE) -> VALUE {
    if !CP_CREATE_GLOBAL_OK || nil_p(CP_CR_ROOTS) {
        return QFALSE;
    }
    let ep = rubun_wave24_assoc_epoch.wrapping_add(rubun_mixin_epoch);
    let slot = cls_slot512(tgt_klass);
    if CP_CR_EPOCHS[slot] == ep && rarray_aref(CP_CR_ROOTS, (slot * 3) as isize) == tgt_klass {
        let pcls = rarray_aref(CP_CR_ROOTS, (slot * 3 + 1) as isize);
        if pcls != QFALSE {
            let ds = rarray_aref(CP_CR_ROOTS, (slot * 3 + 2) as isize);
            if exact_ary_p(ds) && rarray_len(ds) == 0 {
                return pcls;
            }
        }
        return QFALSE;
    }
    let alt = slot ^ 1;
    if CP_CR_EPOCHS[alt] == ep && rarray_aref(CP_CR_ROOTS, (alt * 3) as isize) == tgt_klass {
        let pcls = rarray_aref(CP_CR_ROOTS, (alt * 3 + 1) as isize);
        if pcls != QFALSE {
            let ds = rarray_aref(CP_CR_ROOTS, (alt * 3 + 2) as isize);
            if exact_ary_p(ds) && rarray_len(ds) == 0 {
                return pcls;
            }
        }
        return QFALSE;
    }
    cp_create_proxy_cls_slow(tgt_klass, ep, slot)
}

#[inline(never)]
unsafe fn cp_create_proxy_cls_slow(tgt_klass: VALUE, ep: u64, slot: usize) -> VALUE {
    let mut pcls = QFALSE;
    let mut ds_save = QNIL;
    if rb_type_p(tgt_klass, RUBY_T_CLASS) {
        let scls = rb_singleton_class(tgt_klass);
        if method_owner_eq(scls, id_m_default_scope15, m_ARScopingDefCM15)
            && method_owner_eq(scls, id_m_default_extensions15, m_ARScopingNamedCM15)
        {
            let ds = rb_funcallv(tgt_klass, id_m_default_scopes15, 0, ptr::null());
            if exact_ary_p(ds) && rarray_len(ds) == 0 {
                let rdc = rb_attr_get(tgt_klass, id_ivar_rel_del_cache15);
                if exact_hash_p(rdc) {
                    let pc = rb_hash_lookup2(rdc, c_ARCollectionProxy15, QUNDEF);
                    if rb_type_p(pc, RUBY_T_CLASS)
                        && method_owner_eq(pc, id_m_initialize15, c_ARCollectionProxy15)
                        && method_owner_eq(pc, id_m_reset_scope15, c_ARCollectionProxy15)
                    {
                        pcls = pc;
                        ds_save = ds;
                    }
                }
            }
        }
    }
    let dst = if CP_CR_EPOCHS[slot] == ep { slot ^ 1 } else { slot };
    rb_ary_store(CP_CR_ROOTS, (dst * 3) as c_long, tgt_klass);
    rb_ary_store(CP_CR_ROOTS, (dst * 3 + 1) as c_long, pcls);
    rb_ary_store(CP_CR_ROOTS, (dst * 3 + 2) as c_long, ds_save);
    CP_CR_EPOCHS[dst] = ep;
    pcls
}

#[inline]
unsafe fn assoc_reader_collection_fast(
    assoc: VALUE,
    proxy: VALUE,
    tgt_klass: VALUE,
    eff_refl: VALUE,
) -> VALUE {
    if !special_const_p(proxy) {
        let pcls = rbasic_class(proxy);
        if cp15_reset_scope_stock(proxy, pcls) {
            static mut ivc_cp_off: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_cp_take: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_cp_scope: RubunIvarCache = RubunIvarCache::new();
            if !nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cp_off), proxy, id_ivar_cp_offsets15)) {
                rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_cp_off), proxy, id_ivar_cp_offsets15, QNIL);
            }
            if !nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cp_take), proxy, id_ivar_cp_take15)) {
                rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_cp_take), proxy, id_ivar_cp_take15, QNIL);
            }
            if !nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cp_scope), proxy, id_ivar_cp_scope15)) {
                rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_cp_scope), proxy, id_ivar_cp_scope15, QNIL);
            }
            return proxy;
        }
    } else if nil_p(proxy) {
        // Pure-C zero-Ruby-frame CollectionProxy creation on 1st read when unscoped & unextended!
        // Allocates 2 objects (proxy + @values={}) vs 8 in Ruby, preserving the exact 14-ivar object shape.
        let pcls = cp_create_proxy_cls_fast(tgt_klass);
        if pcls != QFALSE && nil_p(rb_attr_get(eff_refl, id_ivar_refl_scope15)) {
            let opts = rb_attr_get(eff_refl, id_ivar_refl_options15);
            if exact_hash_p(opts)
                && nil_p(rb_hash_lookup2(opts, sym_extend15, QNIL))
                && scope_registry_empty()
            {
                let arel_table = rb_attr_get(tgt_klass, id_ivar_arel_table15);
                let pred_builder = rb_attr_get(tgt_klass, id_ivar_pred_builder15);
                if !nil_p(arel_table) && !nil_p(pred_builder) {
                    let new_proxy = rb_obj_alloc(pcls);
                    let empty_vals = rb_hash_new();
                    rb_ivar_set(new_proxy, id_ivar_cp_assoc15, assoc);
                    rb_ivar_set(new_proxy, id_ivar_cp_model15, tgt_klass);
                    rb_ivar_set(new_proxy, id_ivar_cp_table15, arel_table);
                    rb_ivar_set(new_proxy, id_ivar_cp_values15, empty_vals);
                    rb_ivar_set(new_proxy, id_ivar_cp_loaded15, QFALSE);
                    rb_ivar_set(new_proxy, id_ivar_cp_pb15, pred_builder);
                    rb_ivar_set(new_proxy, id_ivar_cp_del_m15, QFALSE);
                    rb_ivar_set(new_proxy, id_ivar_cp_fut15, QNIL);
                    rb_ivar_set(new_proxy, id_ivar_cp_recs15, QNIL);
                    rb_ivar_set(new_proxy, id_ivar_cp_async15, QFALSE);
                    rb_ivar_set(new_proxy, id_ivar_cp_none15, QFALSE);
                    rb_ivar_set(new_proxy, id_ivar_cp_take15, QNIL);
                    rb_ivar_set(new_proxy, id_ivar_cp_offsets15, QNIL);
                    rb_ivar_set(new_proxy, id_ivar_cp_scope15, QNIL);
                    rb_ivar_set(assoc, id_ivar_assoc_proxy15, new_proxy);
                    return new_proxy;
                }
            }
        }
    }
    QUNDEF
}

unsafe extern "C" fn rubun_fast_assoc_reader(self_val: VALUE) -> VALUE {
    let mid = rb_frame_this_func();
    let sym = id2sym(mid);
    if !special_const_p(self_val) && assoc_reader_model_stock(rbasic_class(self_val)) {
        static mut ivc_ac: RubunIvarCache = RubunIvarCache::new();
        let cache = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ac), self_val, id_ivar_assoc_cache15);
        if exact_hash_p(cache) {
            let assoc = rb_hash_lookup2(cache, sym, QUNDEF);
            if assoc != QUNDEF && !special_const_p(assoc) {
                let acls = rbasic_class(assoc);
                if acls != c_ARBelongsToAssoc15
                    && acls != c_ARHasManyAssoc15
                    && acls != c_ARHasOneAssoc15
                    && acls != c_ARHabtmAssoc15
                    && acls != c_ARHasManyThroughAssoc15
                    && (nil_p(c_ARBelongsToAssoc15)
                        || nil_p(c_ARHasManyAssoc15)
                        || nil_p(c_ARHasOneAssoc15)
                        || nil_p(c_ARHabtmAssoc15)
                        || nil_p(c_ARHasManyThroughAssoc15))
                {
                    ensure_assoc_classes_resolved();
                }
                if !nil_p(c_ARBelongsToAssoc15) && acls == c_ARBelongsToAssoc15 {
                    static mut ivc_bt_loaded: RubunIvarCache = RubunIvarCache::new();
                    if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bt_loaded), assoc, id_ivar_assoc_loaded15) == QTRUE {
                        static mut ivc_bt_refl: RubunIvarCache = RubunIvarCache::new();
                        static mut ivc_bt_r_dep: RubunIvarCache = RubunIvarCache::new();
                        static mut ivc_bt_r_klass: RubunIvarCache = RubunIvarCache::new();
                        static mut ivc_bt_r_fk: RubunIvarCache = RubunIvarCache::new();
                        static mut ivc_bt_attrs: RubunIvarCache = RubunIvarCache::new();
                        static mut ivc_bt_stale: RubunIvarCache = RubunIvarCache::new();
                        static mut ivc_bt_target: RubunIvarCache = RubunIvarCache::new();
                        let refl = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bt_refl), assoc, id_ivar_assoc_refl15);
                        if !special_const_p(refl)
                            && rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bt_r_dep), refl, id_ivar_refl_deprecated15) == QFALSE
                            && !nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bt_r_klass), refl, id_ivar_refl_klass15))
                        {
                            let fk = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bt_r_fk), refl, id_ivar_refl_fk15);
                            if exact_str_p(fk) {
                                let las = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bt_attrs), self_val, id_ivar_ar_attrs15);
                                let cur = rubun_lazy_attr_fetch_value_fast(las, fk);
                                if cur != QUNDEF {
                                    let stale = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bt_stale), assoc, id_ivar_assoc_stale15);
                                    if cur == stale
                                        || (exact_str_p(cur)
                                            && exact_str_p(stale)
                                            && rb_str_equal(cur, stale) == QTRUE)
                                    {
                                        return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bt_target), assoc, id_ivar_assoc_target15);
                                    }
                                }
                            }
                        }
                    }
                } else if (!nil_p(c_ARHasManyAssoc15) && acls == c_ARHasManyAssoc15)
                    || (!nil_p(c_ARHabtmAssoc15) && acls == c_ARHabtmAssoc15)
                {
                    static mut ivc_hm_refl: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_hm_r_dep: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_hm_r_klass: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_hm_stale: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_hm_proxy: RubunIvarCache = RubunIvarCache::new();
                    let refl = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hm_refl), assoc, id_ivar_assoc_refl15);
                    if !special_const_p(refl)
                        && rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hm_r_dep), refl, id_ivar_refl_deprecated15) == QFALSE
                    {
                        let tgt_klass = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hm_r_klass), refl, id_ivar_refl_klass15);
                        if !nil_p(tgt_klass)
                            && nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hm_stale), assoc, id_ivar_assoc_stale15))
                        {
                            let proxy = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hm_proxy), assoc, id_ivar_assoc_proxy15);
                            let res = assoc_reader_collection_fast(assoc, proxy, tgt_klass, refl);
                            if res != QUNDEF {
                                return res;
                            }
                        }
                    }
                } else if !nil_p(c_ARHasManyThroughAssoc15) && acls == c_ARHasManyThroughAssoc15 {
                    static mut ivc_ht_refl: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ht_through: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ht_stale: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ht_proxy: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ht_r_klass: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ht_r_del: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ht_r_dnr: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ht_del_dep: RubunIvarCache = RubunIvarCache::new();
                    let refl = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ht_refl), assoc, id_ivar_assoc_refl15);
                    if !special_const_p(refl) {
                        let tgt_klass = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ht_r_klass), refl, id_ivar_refl_klass15);
                        let del_refl = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ht_r_del), refl, id_ivar_refl_delegate15);
                        let dnr = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ht_r_dnr), refl, id_ivar_refl_dep_nested15);
                        let through_refl = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ht_through), assoc, id_ivar_assoc_through_refl15);
                        if !nil_p(tgt_klass)
                            && !special_const_p(del_refl)
                            && rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ht_del_dep), del_refl, id_ivar_refl_deprecated15) == QFALSE
                            && exact_ary_p(dnr)
                            && rarray_len(dnr) == 0
                            && !special_const_p(through_refl)
                            && ((!nil_p(c_ARHasManyRefl15) && rbasic_class(through_refl) == c_ARHasManyRefl15)
                                || (!nil_p(c_ARHasOneRefl15) && rbasic_class(through_refl) == c_ARHasOneRefl15))
                            && nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ht_stale), assoc, id_ivar_assoc_stale15))
                        {
                            let proxy = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ht_proxy), assoc, id_ivar_assoc_proxy15);
                            let res = assoc_reader_collection_fast(assoc, proxy, tgt_klass, del_refl);
                            if res != QUNDEF {
                                return res;
                            }
                        }
                    }
                } else if !nil_p(c_ARHasOneAssoc15) && acls == c_ARHasOneAssoc15 {
                    static mut ivc_ho_loaded: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ho_stale: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ho_refl: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ho_r_dep: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ho_r_klass: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ho_target: RubunIvarCache = RubunIvarCache::new();
                    if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ho_loaded), assoc, id_ivar_assoc_loaded15) == QTRUE
                        && nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ho_stale), assoc, id_ivar_assoc_stale15))
                    {
                        let refl = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ho_refl), assoc, id_ivar_assoc_refl15);
                        if !special_const_p(refl)
                            && rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ho_r_dep), refl, id_ivar_refl_deprecated15) == QFALSE
                            && !nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ho_r_klass), refl, id_ivar_refl_klass15))
                        {
                            return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ho_target), assoc, id_ivar_assoc_target15);
                        }
                    }
                }
            }
        }
    }
    let assoc = rb_funcallv(self_val, id_m_association15, 1, &sym);
    let g_args = [assoc, sym];
    rb_funcallv(self_val, id_m_dep_guard15, 2, g_args.as_ptr());
    rb_funcallv(assoc, id_m_reader15, 0, ptr::null())
}

unsafe extern "C" fn rubun_builder_define_readers(
    self_val: VALUE,
    mixin: VALUE,
    name: VALUE,
) -> VALUE {
    if rb_type_p(mixin, RUBY_T_MODULE) && (symbol_p(name) || exact_str_p(name)) {
        let s = if symbol_p(name) { rb_sym2str(name) } else { name };
        let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        if !b.is_empty()
            && (b[0].is_ascii_alphabetic() || b[0] == b'_')
            && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
        {
            let mid = rubun_intern_bytes(b);
            let cname = rb_id2name(mid);
            if !cname.is_null() {
                rb_define_method(mixin, cname, rubun_fast_assoc_reader as *const c_void, 0);
                return id2sym(mid);
            }
        }
    }
    let args = [mixin, name];
    rb_funcallv(self_val, id_orig_builder_define_readers, 2, args.as_ptr())
}

unsafe extern "C" fn rubun_preloader_derive_key(
    self_val: VALUE,
    owner: VALUE,
    key: VALUE,
) -> VALUE {
    if exact_str_p(key)
        && !special_const_p(owner)
        && rb_attr_get(self_val, id_ivar_key_conv_req15) == QFALSE
    {
        let las = rb_attr_get(owner, id_ivar_ar_attrs15);
        let v = rubun_lazy_attr_fetch_value_fast(las, key);
        if v != QUNDEF {
            return v;
        }
    }
    let args = [owner, key];
    rb_funcallv(self_val, id_orig_preloader_derive_key, 2, args.as_ptr())
}

unsafe extern "C" fn rubun_wc_empty(self_val: VALUE) -> VALUE {
    if self_val == c_ARWhereClauseEmpty15 && !nil_p(v_WhereClauseEmpty15) {
        return v_WhereClauseEmpty15;
    }
    rb_funcallv(self_val, id_orig_wc_empty, 0, ptr::null())
}

unsafe extern "C" fn rubun_conn_spec_name(self_val: VALUE) -> VALUE {
    if rb_type_p(self_val, RUBY_T_CLASS) && !nil_p(c_ARBase15) {
        let mut cur = self_val;
        for _ in 0..16 {
            let v = rb_attr_get(cur, id_ivar_conn_spec_name15);
            if !nil_p(v) {
                return v;
            }
            if cur == c_ARBase15 {
                return fstr_ar_base_name15;
            }
            cur = rb_class_superclass(cur);
            if nil_p(cur) || !rb_type_p(cur, RUBY_T_CLASS) {
                break;
            }
        }
    }
    rb_funcallv(self_val, id_orig_conn_spec_name, 0, ptr::null())
}

unsafe fn ar15_simple_id_pk(cls: VALUE) -> bool {
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(id_m_primary_key15))
        .wrapping_add(rubun_epoch_for_id(id_m_id15));
    let slot = cls_slot512(cls);
    if PK15_STATE[slot].0 == ep && rarray_aref(PK15_ROOTS, slot as isize) == cls {
        return PK15_STATE[slot].1;
    }
    let pk = rb_funcallv(cls, id_m_primary_key15, 0, ptr::null());
    let ok = exact_str_p(pk)
        && rb_str_equal(pk, fstr_id15) == QTRUE
        && !nil_p(m_ARPrimaryKey15)
        && method_owner_eq(cls, id_m_id15, m_ARPrimaryKey15);
    rb_ary_store(PK15_ROOTS, slot as c_long, cls);
    PK15_STATE[slot] = (ep, ok);
    ok
}

unsafe extern "C" fn rubun_ar_core_hash(self_val: VALUE) -> VALUE {
    let cls = rb_obj_class(self_val);
    if ar15_simple_id_pk(cls) {
        let las = rb_attr_get(self_val, id_ivar_ar_attrs15);
        let id = rubun_lazy_attr_fetch_value_fast(las, fstr_id15);
        if fixnum_p(id) {
            let h1 = rb_hash(cls);
            let h2 = rb_hash(id);
            if fixnum_p(h1) && fixnum_p(h2) {
                return long2fix(fix2long(h1) ^ fix2long(h2));
            }
        }
    }
    rb_funcallv(self_val, id_orig_ar_core_hash, 0, ptr::null())
}

/* ============================================================================
 * 11. ActiveSupport::Inflector#apply_inflections — 256-Slot Epoch-Guarded Cache
 * ============================================================================ */

const INF_CACHE_SIZE: usize = 256;
const INF_MAX_WORD_LEN: usize = 96;

struct InfCacheEntry {
    hash: u64,
    gen: u64,
    const_epoch: u64,
    locale: VALUE,
    rules_len: isize,
    word_enc: c_int,
    res_enc: c_int,
    word: Vec<u8>,
    result: Vec<u8>,
    valid: bool,
}

static mut INF_CACHE: Option<Vec<InfCacheEntry>> = None;
// GC-pinned Ruby Array storing 256 `rules` Array VALUEs (compaction-safe!)
static mut INF_ROOTS: VALUE = QNIL;
static mut INF_GEN: u64 = 1;
static mut sym_en15: VALUE = QNIL;

static mut id_orig_apply_inflections: ID = 0;
static mut id_orig_inf_plural: ID = 0;
static mut id_orig_inf_singular: ID = 0;
static mut id_orig_inf_irregular: ID = 0;
static mut id_orig_inf_uncountable: ID = 0;
static mut id_orig_inf_clear: ID = 0;

unsafe extern "C" fn rubun_inf_bump_plural(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    INF_GEN = INF_GEN.wrapping_add(1);
    rb_funcallv_kw(self_val, id_orig_inf_plural, argc, argv as *const VALUE, rb_pass_called_keywords())
}
unsafe extern "C" fn rubun_inf_bump_singular(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    INF_GEN = INF_GEN.wrapping_add(1);
    rb_funcallv_kw(self_val, id_orig_inf_singular, argc, argv as *const VALUE, rb_pass_called_keywords())
}
unsafe extern "C" fn rubun_inf_bump_irregular(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    INF_GEN = INF_GEN.wrapping_add(1);
    rb_funcallv_kw(self_val, id_orig_inf_irregular, argc, argv as *const VALUE, rb_pass_called_keywords())
}
unsafe extern "C" fn rubun_inf_bump_uncountable(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    INF_GEN = INF_GEN.wrapping_add(1);
    rb_funcallv_kw(self_val, id_orig_inf_uncountable, argc, argv as *const VALUE, rb_pass_called_keywords())
}
unsafe extern "C" fn rubun_inf_bump_clear(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    INF_GEN = INF_GEN.wrapping_add(1);
    rb_funcallv_kw(self_val, id_orig_inf_clear, argc, argv as *const VALUE, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_apply_inflections(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 2 || argc == 3 {
        let word = *argv;
        let rules = *argv.add(1);
        let locale = if argc == 3 { *argv.add(2) } else { sym_en15 };
        if exact_str_p(word) && exact_ary_p(rules) && static_sym_p(locale) {
            let wlen = rstring_len(word) as usize;
            if wlen == 0 {
                return rb_str_dup(word);
            }
            if wlen <= INF_MAX_WORD_LEN {
                let wb = std::slice::from_raw_parts(rstring_ptr(word), wlen);
                let wenc = rb_enc_get_index(word);
                let rlen = rarray_len(rules);
                let mut h = fnv1a_bytes(0xcbf29ce484222325, wb);
                h = fnv1a_u64(h, locale as u64);
                h = fnv1a_u64(h, rlen as u64);
                h = fnv1a_u64(h, wenc as u64);
                let slot = (h as usize) & (INF_CACHE_SIZE - 1);
                let gen = INF_GEN;
                let ep = rubun_const_epoch;
                if let Some(ref cache) = INF_CACHE {
                    let e = &cache[slot];
                    if e.valid
                        && e.hash == h
                        && e.gen == gen
                        && e.const_epoch == ep
                        && e.locale == locale
                        && e.rules_len == rlen
                        && e.word_enc == wenc
                        && rarray_aref(INF_ROOTS, slot as isize) == rules
                        && e.word.as_slice() == wb
                    {
                        return rb_enc_str_new(
                            e.result.as_ptr() as *const c_char,
                            e.result.len() as c_long,
                            rb_enc_from_index(e.res_enc),
                        );
                    }
                }
                let res = rb_funcallv(self_val, id_orig_apply_inflections, argc, argv as *const VALUE);
                if exact_str_p(res) {
                    let res_len = rstring_len(res) as usize;
                    if res_len <= 160 {
                        let renc = rb_enc_get_index(res);
                        if let Some(ref mut cache) = INF_CACHE {
                            let e = &mut cache[slot];
                            e.hash = h;
                            e.gen = gen;
                            e.const_epoch = ep;
                            e.locale = locale;
                            e.rules_len = rlen;
                            e.word_enc = wenc;
                            e.res_enc = renc;
                            e.word.clear();
                            e.word.extend_from_slice(wb);
                            e.result.clear();
                            e.result.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(res), res_len));
                            rb_ary_store(INF_ROOTS, slot as c_long, rules);
                            e.valid = true;
                        }
                    }
                }
                return res;
            }
        }
    }
    rb_funcallv(self_val, id_orig_apply_inflections, argc, argv as *const VALUE)
}

/* ============================================================================
 * Wave 26: ActionController::AllowBrowser::BrowserBlocker#blocked? 64-Slot Cache
 *   Eliminates repeated UserAgent.parse (~15 regexes + ~25 allocs) and
 *   with_indifferent_access + UserAgent::Version.new on every HTML request!
 * ============================================================================ */

static mut c_BrowserBlocker15: VALUE = QNIL;
static mut fstr_HTTP_USER_AGENT15: VALUE = QNIL;
static mut id_orig_bb_blocked_p15: ID = 0;
static mut id_ivar_bb_request15: ID = 0;
static mut id_ivar_bb_versions15: ID = 0;
static mut id_ivar_bb_parsed_ua15: ID = 0;
static mut id_ivar_bb_exp_ver15: ID = 0;
static mut id_ivar_bb_env15: ID = 0;
static mut id_const_SETS15: ID = 0;
static mut id_m_user_agent15: ID = 0;
static mut id_m_bb_blocked_p15: ID = 0;
static mut id_m_bb_ua_reported_p15: ID = 0;
static mut id_m_bb_unsup_p15: ID = 0;
static mut id_m_bb_ver_guard_p15: ID = 0;
static mut id_m_bb_bot_p15: ID = 0;
static mut id_m_bb_ver_below_p15: ID = 0;
static mut id_m_bb_min_ver15: ID = 0;
static mut id_m_bb_exp_ver15: ID = 0;
static mut id_m_bb_norm_browser15: ID = 0;
static mut id_m_bb_parsed_ua15: ID = 0;
static mut id_m_bb_request15: ID = 0;
static mut id_m_bb_versions15: ID = 0;
static mut id_m_ua_parse15: ID = 0;

static mut BB_STOCK_EP: u64 = 0;
static mut BB_SELF_STOCK: bool = false;
static mut BB_UA_STOCK: bool = false;
static mut BB_REQ_STOCK_CLS: VALUE = QNIL;
static mut BB_REQ_STOCK_EP: u64 = 0;
static mut BB_REQ_STOCK_OK: bool = false;

const BB_CACHE_SLOTS: usize = 64;
const BB_MAX_UA_LEN: usize = 512;
const BB_MAX_VER_LEN: usize = 256;

#[derive(Clone, Copy)]
struct BbCacheSlot {
    epoch: u64,
    hash: u64,
    ua_len: u16,
    ver_len: u16,
    blocked: u8,
    ua: [u8; BB_MAX_UA_LEN],
    ver: [u8; BB_MAX_VER_LEN],
}

static mut BB_CACHE: [BbCacheSlot; BB_CACHE_SLOTS] = [BbCacheSlot {
    epoch: 0,
    hash: 0,
    ua_len: 0,
    ver_len: 0,
    blocked: 0,
    ua: [0u8; BB_MAX_UA_LEN],
    ver: [0u8; BB_MAX_VER_LEN],
}; BB_CACHE_SLOTS];

#[inline]
unsafe fn bb_refresh_stock(ep: u64) {
    if BB_STOCK_EP == ep {
        return;
    }
    BB_STOCK_EP = ep;
    let c = c_BrowserBlocker15;
    let f = b"/action_controller/metal/allow_browser.rb";
    BB_SELF_STOCK = rb_type_p(c, RUBY_T_CLASS)
        && stock_method(c, id_m_bb_ua_reported_p15, f)
        && stock_method(c, id_m_bb_unsup_p15, f)
        && stock_method(c, id_m_bb_ver_guard_p15, f)
        && stock_method(c, id_m_bb_bot_p15, f)
        && stock_method(c, id_m_bb_ver_below_p15, f)
        && stock_method(c, id_m_bb_min_ver15, f)
        && stock_method(c, id_m_bb_exp_ver15, f)
        && stock_method(c, id_m_bb_norm_browser15, f)
        && stock_method(c, id_m_bb_parsed_ua15, f)
        && stock_method(c, id_m_bb_request15, f)
        && stock_method(c, id_m_bb_versions15, f);
    if BB_SELF_STOCK {
        let c_ua = rubun_lookup_const_path(c"UserAgent".as_ptr());
        BB_UA_STOCK = (rb_type_p(c_ua, RUBY_T_CLASS) || rb_type_p(c_ua, RUBY_T_MODULE))
            && stock_method(rb_singleton_class(c_ua), id_m_ua_parse15, b"/user_agent.rb");
    } else {
        BB_UA_STOCK = false;
    }
}

struct BbVerCollector {
    keys: [VALUE; 16],
    vals: [VALUE; 16],
    count: usize,
    ok: bool,
}

unsafe extern "C" fn bb_ver_collect_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut BbVerCollector);
    if ctx.count >= 16 || (!symbol_p(k) && !exact_str_p(k)) {
        ctx.ok = false;
        return ST_STOP;
    }
    let val_ok = fixnum_p(v)
        || rb_float_type_p(v)
        || exact_str_p(v)
        || v == QTRUE
        || v == QFALSE
        || nil_p(v);
    if !val_ok {
        ctx.ok = false;
        return ST_STOP;
    }
    ctx.keys[ctx.count] = k;
    ctx.vals[ctx.count] = v;
    ctx.count += 1;
    ST_CONTINUE
}

unsafe fn bb_serialize_versions(versions: VALUE, out: &mut [u8; BB_MAX_VER_LEN]) -> Option<usize> {
    let v_hash = if symbol_p(versions) {
        if rb_const_defined_at(c_BrowserBlocker15, id_const_SETS15) == 0 {
            return None;
        }
        let sets = rb_const_get_at(c_BrowserBlocker15, id_const_SETS15);
        if !exact_hash_p(sets) {
            return None;
        }
        let found = rb_hash_lookup2(sets, versions, QUNDEF);
        if found == QUNDEF {
            return None;
        }
        found
    } else {
        versions
    };
    if !exact_hash_p(v_hash) || rhash_size(v_hash) > 16 {
        return None;
    }
    let mut col = BbVerCollector {
        keys: [QNIL; 16],
        vals: [QNIL; 16],
        count: 0,
        ok: true,
    };
    rb_hash_foreach(
        v_hash,
        bb_ver_collect_cb,
        &mut col as *mut BbVerCollector as VALUE,
    );
    if !col.ok {
        return None;
    }
    let mut kstrs = [QNIL; 16];
    let mut order = [0usize; 16];
    for i in 0..col.count {
        let k = col.keys[i];
        kstrs[i] = if symbol_p(k) { rb_sym2str(k) } else { k };
        order[i] = i;
    }
    /* Insertion-sort by key bytes for canonical cache key */
    for a in 1..col.count {
        let cur = order[a];
        let cur_s = std::slice::from_raw_parts(rstring_ptr(kstrs[cur]), rstring_len(kstrs[cur]) as usize);
        let mut b = a;
        while b > 0 {
            let prev = order[b - 1];
            let prev_s = std::slice::from_raw_parts(
                rstring_ptr(kstrs[prev]),
                rstring_len(kstrs[prev]) as usize,
            );
            if prev_s <= cur_s {
                break;
            }
            order[b] = prev;
            b -= 1;
        }
        order[b] = cur;
    }

    let mut pos: usize = 0;
    for oi in 0..col.count {
        let idx = order[oi];
        let ks = kstrs[idx];
        let kbytes = std::slice::from_raw_parts(rstring_ptr(ks), rstring_len(ks) as usize);
        if kbytes.len() > 250 || pos + 2 + kbytes.len() >= out.len() {
            return None;
        }
        out[pos] = kbytes.len() as u8;
        pos += 1;
        out[pos..pos + kbytes.len()].copy_from_slice(kbytes);
        pos += kbytes.len();

        let v = col.vals[idx];
        if fixnum_p(v) {
            if pos + 9 > out.len() {
                return None;
            }
            out[pos] = b'I';
            pos += 1;
            let bytes = (fix2long(v) as i64).to_le_bytes();
            out[pos..pos + 8].copy_from_slice(&bytes);
            pos += 8;
        } else if rb_float_type_p(v) {
            if pos + 9 > out.len() {
                return None;
            }
            out[pos] = b'F';
            pos += 1;
            let bytes = rb_num2dbl(v).to_bits().to_le_bytes();
            out[pos..pos + 8].copy_from_slice(&bytes);
            pos += 8;
        } else if exact_str_p(v) {
            let vbytes = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
            if vbytes.len() > 200 || pos + 2 + vbytes.len() > out.len() {
                return None;
            }
            out[pos] = b'S';
            out[pos + 1] = vbytes.len() as u8;
            pos += 2;
            out[pos..pos + vbytes.len()].copy_from_slice(vbytes);
            pos += vbytes.len();
        } else if v == QTRUE {
            if pos + 1 > out.len() {
                return None;
            }
            out[pos] = b'T';
            pos += 1;
        } else if v == QFALSE {
            if pos + 1 > out.len() {
                return None;
            }
            out[pos] = b'B';
            pos += 1;
        } else {
            if pos + 1 > out.len() {
                return None;
            }
            out[pos] = b'N';
            pos += 1;
        }
    }
    Some(pos)
}

unsafe extern "C" fn rubun_bb_blocked_p(self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) != c_BrowserBlocker15 {
        return rb_funcallv(self_val, id_orig_bb_blocked_p15, 0, ptr::null());
    }
    /* If ivars were already pre-populated (e.g. test injection), use original */
    if !nil_p(rb_attr_get(self_val, id_ivar_bb_parsed_ua15))
        || !nil_p(rb_attr_get(self_val, id_ivar_bb_exp_ver15))
    {
        return rb_funcallv(self_val, id_orig_bb_blocked_p15, 0, ptr::null());
    }

    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_wave26_url_epoch);
    bb_refresh_stock(ep);
    if !BB_SELF_STOCK {
        return rb_funcallv(self_val, id_orig_bb_blocked_p15, 0, ptr::null());
    }

    let req = rb_attr_get(self_val, id_ivar_bb_request15);
    let ua = if !special_const_p(req) {
        let rcls = rbasic_class(req);
        if BB_REQ_STOCK_CLS != rcls || BB_REQ_STOCK_EP != ep {
            BB_REQ_STOCK_CLS = rcls;
            BB_REQ_STOCK_EP = ep;
            BB_REQ_STOCK_OK = inherited_stock_method(rcls, id_m_user_agent15, b"/rack/request.rb");
        }
        if BB_REQ_STOCK_OK {
            let env = rb_attr_get(req, id_ivar_bb_env15);
            if exact_hash_p(env) {
                rb_hash_lookup2(env, fstr_HTTP_USER_AGENT15, QNIL)
            } else {
                rb_funcallv(req, id_m_user_agent15, 0, ptr::null())
            }
        } else {
            rb_funcallv(req, id_m_user_agent15, 0, ptr::null())
        }
    } else {
        rb_funcallv(req, id_m_user_agent15, 0, ptr::null())
    };

    /* Nil or ASCII-blank UA always returns false (short-circuits before UserAgent.parse) */
    if nil_p(ua) {
        return QFALSE;
    }
    if exact_str_p(ua) {
        let ulen = rstring_len(ua) as usize;
        let ubytes = std::slice::from_raw_parts(rstring_ptr(ua), ulen);
        let mut all_ws = true;
        for &b in ubytes {
            if !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                all_ws = false;
                break;
            }
        }
        if all_ws {
            return QFALSE;
        }
        if BB_UA_STOCK && ulen <= BB_MAX_UA_LEN {
            let versions = rb_attr_get(self_val, id_ivar_bb_versions15);
            let mut vbuf = [0u8; BB_MAX_VER_LEN];
            if let Some(vlen) = bb_serialize_versions(versions, &mut vbuf) {
                let mut h = fnv1a_bytes(0xcbf29ce484222325, ubytes);
                h = fnv1a_bytes(h, &[0xff]);
                h = fnv1a_bytes(h, &vbuf[..vlen]);
                let slot = (h as usize) & (BB_CACHE_SLOTS - 1);
                let e = ptr::addr_of_mut!(BB_CACHE[slot]);
                if (*e).epoch == ep
                    && (*e).hash == h
                    && ((*e).ua_len as usize) == ulen
                    && ((*e).ver_len as usize) == vlen
                    && std::slice::from_raw_parts(ptr::addr_of!((*e).ua) as *const u8, ulen)
                        == ubytes
                    && std::slice::from_raw_parts(ptr::addr_of!((*e).ver) as *const u8, vlen)
                        == &vbuf[..vlen]
                {
                    return if (*e).blocked != 0 { QTRUE } else { QFALSE };
                }
                let res = rb_funcallv(self_val, id_orig_bb_blocked_p15, 0, ptr::null());
                /* Re-check ep in case original call loaded/defined something */
                let ep_after = rubun_const_epoch
                    .wrapping_add(rubun_mixin_epoch)
                    .wrapping_add(rubun_wave26_url_epoch);
                if ep_after == ep {
                    (*e).epoch = ep;
                    (*e).hash = h;
                    (*e).ua_len = ulen as u16;
                    (*e).ver_len = vlen as u16;
                    (*e).blocked = if rtest(res) { 1 } else { 0 };
                    ptr::copy_nonoverlapping(
                        ubytes.as_ptr(),
                        ptr::addr_of_mut!((*e).ua) as *mut u8,
                        ulen,
                    );
                    ptr::copy_nonoverlapping(
                        vbuf.as_ptr(),
                        ptr::addr_of_mut!((*e).ver) as *mut u8,
                        vlen,
                    );
                }
                return res;
            }
        }
    }

    rb_funcallv(self_val, id_orig_bb_blocked_p15, 0, ptr::null())
}

/* ============================================================================
 * Public Installer (idempotent, safe to call repeatedly on require)
 * ============================================================================ */

pub unsafe fn install() {
    static mut INIT_IDS: bool = false;
    static mut DONE_I18N: bool = false;
    static mut DONE_JOIN_PART: bool = false;
    static mut DONE_RES_HASH_ROWS: bool = false;
    static mut DONE_TWZ_ISO: bool = false;
    static mut DONE_TIME_ISO: bool = false;
    static mut DONE_TIME_CURRENT: bool = false;
    static mut DONE_TZ_NOW: bool = false;
    static mut DONE_DUR_SHIFT: bool = false;
    static mut DONE_TWZ_ARITH: bool = false;
    static mut DONE_NUM_DUR: bool = false;
    static mut DONE_REMOTE_IP: bool = false;
    static mut DONE_AR_MERGER: bool = false;
    static mut DONE_TZ_PERIOD: bool = false;
    static mut DONE_DEP_ASSOC_GUARD: bool = false;
    static mut DONE_NOKO_JRUBY: bool = false;
    static mut DONE_LOOFAH_SCRUB: bool = false;
    static mut DONE_LOOFAH_TRAVERSE: bool = false;
    static mut DONE_LAS_META: bool = false;
    static mut DONE_BEFORE_TYPE_CAST: bool = false;
    static mut DONE_ASSOC_FK_FOR: bool = false;
    static mut DONE_AR_REFLECT: bool = false;
    static mut DONE_AR_ASSOCIATION: bool = false;
    static mut DONE_PRELOADER: bool = false;
    static mut DONE_INFLECTOR: bool = false;
    static mut DONE_BUILDER_READERS: bool = false;
    static mut DONE_WC_EMPTY: bool = false;
    static mut DONE_CONN_SPEC: bool = false;
    static mut DONE_AR_CORE_HASH: bool = false;
    static mut DONE_ALLOW_BROWSER: bool = false;

    if fast_skipped("wave15") {
        return;
    }

    if !INIT_IDS {
        INIT_IDS = true;
        sym_i18n_config = id2sym(rb_intern(c"i18n_config".as_ptr()));
        sym_i18n_locale = id2sym(rb_intern(c"locale".as_ptr()));
        sym_i18n_default = id2sym(rb_intern(c"default".as_ptr()));
        sym_i18n_scope = id2sym(rb_intern(c"scope".as_ptr()));
        sym_i18n_throw = id2sym(rb_intern(c"throw".as_ptr()));
        sym_i18n_raise = id2sym(rb_intern(c"raise".as_ptr()));

        id_ivar_i18n_owner = rb_intern(c"@owner".as_ptr());
        id_ivar_i18n_locale = rb_intern(c"@locale".as_ptr());
        id_ivar_i18n_init = rb_intern(c"@initialized".as_ptr());
        id_ivar_i18n_translations = rb_intern(c"@translations".as_ptr());
        id_cvar_i18n_default_locale = rb_intern(c"@@default_locale".as_ptr());
        id_cvar_i18n_backend = rb_intern(c"@@backend".as_ptr());
        id_cvar_i18n_enforce_avail = rb_intern(c"@@enforce_available_locales".as_ptr());
        id_cvar_i18n_avail_set = rb_intern(c"@@available_locales_set".as_ptr());
        id_m_i18n_aref = rb_intern(c"[]".as_ptr());
        id_m_i18n_locale = rb_intern(c"locale".as_ptr());
        id_m_i18n_backend = rb_intern(c"backend".as_ptr());

        id_ivar_res_columns = rb_intern(c"@columns".as_ptr());
        id_ivar_res_rows = rb_intern(c"@rows".as_ptr());
        id_ivar_res_hash_rows = rb_intern(c"@hash_rows".as_ptr());
        id_ivar_ir_col_idx = rb_intern(c"@column_indexes".as_ptr());
        id_ivar_ir_row = rb_intern(c"@row".as_ptr());

        id_ivar_twz15_utc = rb_intern(c"@utc".as_ptr());
        id_ivar_twz15_time = rb_intern(c"@time".as_ptr());
        id_ivar_twz15_is_utc = rb_intern(c"@is_utc".as_ptr());
        id_ivar_twz15_period = rb_intern(c"@period".as_ptr());
        id_ivar_twz15_tz = rb_intern(c"@time_zone".as_ptr());
        id_ivar_tz_tzinfo15 = rb_intern(c"@tzinfo".as_ptr());
        id_ivar_zone_default15 = rb_intern(c"@zone_default".as_ptr());
        id_ivar_dur_val15 = rb_intern(c"@value".as_ptr());
        id_ivar_dur_parts15 = rb_intern(c"@parts".as_ptr());
        id_ivar_dur_var15 = rb_intern(c"@variable".as_ptr());
        id_m_seconds15 = rb_intern(c"seconds".as_ptr());
        id_m_minutes15 = rb_intern(c"minutes".as_ptr());
        id_m_hours15 = rb_intern(c"hours".as_ptr());
        sym_dur_seconds15 = id2sym(id_m_seconds15);
        sym_dur_minutes15 = id2sym(id_m_minutes15);
        sym_dur_hours15 = id2sym(id_m_hours15);
        id_m_period_for_utc15 = rb_intern(c"period_for_utc".as_ptr());
        id_m_utc_total_offset15 = rb_intern(c"utc_total_offset".as_ptr());
        id_m_abbreviation15 = rb_intern(c"abbreviation".as_ptr());
        id_m_utc_p15 = rb_intern(c"utc?".as_ptr());
        id_m_utc_offset15 = rb_intern(c"utc_offset".as_ptr());
        id_m_utc15 = rb_intern(c"utc".as_ptr());

        fstr_HTTP_USER_AGENT15 = rb_utf8_str_new(c"HTTP_USER_AGENT".as_ptr(), 15);
        rb_obj_freeze(fstr_HTTP_USER_AGENT15);
        rubun_pin_static(ptr::addr_of_mut!(fstr_HTTP_USER_AGENT15));
        id_ivar_bb_request15 = rb_intern(c"@request".as_ptr());
        id_ivar_bb_versions15 = rb_intern(c"@versions".as_ptr());
        id_ivar_bb_parsed_ua15 = rb_intern(c"@parsed_user_agent".as_ptr());
        id_ivar_bb_exp_ver15 = rb_intern(c"@expanded_versions".as_ptr());
        id_ivar_bb_env15 = rb_intern(c"@env".as_ptr());
        id_const_SETS15 = rb_intern(c"SETS".as_ptr());
        id_m_user_agent15 = rb_intern(c"user_agent".as_ptr());
        id_m_bb_blocked_p15 = rb_intern(c"blocked?".as_ptr());
        id_m_bb_ua_reported_p15 = rb_intern(c"user_agent_version_reported?".as_ptr());
        id_m_bb_unsup_p15 = rb_intern(c"unsupported_browser?".as_ptr());
        id_m_bb_ver_guard_p15 = rb_intern(c"version_guarded_browser?".as_ptr());
        id_m_bb_bot_p15 = rb_intern(c"bot?".as_ptr());
        id_m_bb_ver_below_p15 = rb_intern(c"version_below_minimum_required?".as_ptr());
        id_m_bb_min_ver15 = rb_intern(c"minimum_browser_version_for_browser".as_ptr());
        id_m_bb_exp_ver15 = rb_intern(c"expanded_versions".as_ptr());
        id_m_bb_norm_browser15 = rb_intern(c"normalized_browser_name".as_ptr());
        id_m_bb_parsed_ua15 = rb_intern(c"parsed_user_agent".as_ptr());
        id_m_bb_request15 = rb_intern(c"request".as_ptr());
        id_m_bb_versions15 = rb_intern(c"versions".as_ptr());
        id_m_ua_parse15 = rb_intern(c"parse".as_ptr());
        id_m_getutc15 = rb_intern(c"getutc".as_ptr());
        id_m_in_time_zone15 = rb_intern(c"in_time_zone".as_ptr());
        id_m_to_date15 = rb_intern(c"to_date".as_ptr());
        id_m_find_zone_bang15 = rb_intern(c"find_zone!".as_ptr());
        id_m_zone15 = rb_intern(c"zone".as_ptr());
        id_m_zone_default15 = rb_intern(c"zone_default".as_ptr());
        id_m_current15 = rb_intern(c"current".as_ptr());
        id_m_now15 = rb_intern(c"now".as_ptr());
        id_m_time_now15 = rb_intern(c"time_now".as_ptr());
        id_m_sum15 = rb_intern(c"sum".as_ptr());
        id_m_since15 = rb_intern(c"since".as_ptr());
        id_m_cmp15 = rb_intern(c"<=>".as_ptr());
        id_m_civil15 = rb_intern(c"civil".as_ptr());
        id_m_l15 = rb_intern(c"l".as_ptr());
        id_m_localize15 = rb_intern(c"localize".as_ptr());
        id_m_trans_loc_fmt15 = rb_intern(c"translate_localization_format".as_ptr());
        id_m_strftime15 = rb_intern(c"strftime".as_ptr());
        id_m_enforce_avail15 = rb_intern(c"enforce_available_locales!".as_ptr());
        id_m_locale_avail15 = rb_intern(c"locale_available?".as_ptr());
        id_m_srcloc15 = rb_intern(c"source_location".as_ptr());
        sym_time_zone15 = id2sym(rb_intern(c"time_zone".as_ptr()));

        id_ivar_gip_req15 = rb_intern(c"@req".as_ptr());
        id_ivar_gip_proxies15 = rb_intern(c"@proxies".as_ptr());
        id_ivar_gip_ip15 = rb_intern(c"@ip".as_ptr());
        id_ivar_req_env15 = rb_intern(c"@env".as_ptr());

        id_ivar_m_relation = rb_intern(c"@relation".as_ptr());
        id_ivar_m_other = rb_intern(c"@other".as_ptr());
        id_ivar_m_values = rb_intern(c"@values".as_ptr());
        id_ivar_rel_values = rb_intern(c"@values".as_ptr());
        id_ivar_rel_none = rb_intern(c"@none".as_ptr());
        id_ivar_wc_predicates = rb_intern(c"@predicates".as_ptr());

        sym_m_select = id2sym(rb_intern(c"select".as_ptr()));
        sym_m_reordering = id2sym(rb_intern(c"reordering".as_ptr()));
        sym_m_order = id2sym(rb_intern(c"order".as_ptr()));
        sym_m_extending = id2sym(rb_intern(c"extending".as_ptr()));
        sym_m_lock = id2sym(rb_intern(c"lock".as_ptr()));
        sym_m_create_with = id2sym(rb_intern(c"create_with".as_ptr()));
        sym_m_from = id2sym(rb_intern(c"from".as_ptr()));
        sym_m_where = id2sym(rb_intern(c"where".as_ptr()));
        sym_m_having = id2sym(rb_intern(c"having".as_ptr()));
        sym_m_preload = id2sym(rb_intern(c"preload".as_ptr()));
        sym_m_includes = id2sym(rb_intern(c"includes".as_ptr()));
        sym_m_joins = id2sym(rb_intern(c"joins".as_ptr()));
        sym_m_left_outer_joins = id2sym(rb_intern(c"left_outer_joins".as_ptr()));

        id_m_none_bang = rb_intern(c"none!".as_ptr());
        id_m_merge_select = rb_intern(c"merge_select_values".as_ptr());
        id_m_merge_multi = rb_intern(c"merge_multi_values".as_ptr());
        id_m_merge_single = rb_intern(c"merge_single_values".as_ptr());
        id_m_merge_clauses = rb_intern(c"merge_clauses".as_ptr());
        id_m_merge_preloads = rb_intern(c"merge_preloads".as_ptr());
        id_m_merge_joins = rb_intern(c"merge_joins".as_ptr());
        id_m_merge_outer_joins = rb_intern(c"merge_outer_joins".as_ptr());

        id_ivar_tz_start_tr = rb_intern(c"@start_transition".as_ptr());
        id_ivar_tz_end_tr = rb_intern(c"@end_transition".as_ptr());
        id_ivar_tz_ts_val = rb_intern(c"@timestamp_value".as_ptr());
        id_ivar_assoc_refl15 = rb_intern(c"@reflection".as_ptr());
        id_ivar_refl_deprecated15 = rb_intern(c"@deprecated".as_ptr());

        sym_bottom_up15 = id2sym(rb_intern(c"bottom_up".as_ptr()));
        id_ivar_loofah_dir15 = rb_intern(c"@direction".as_ptr());
        id_ivar_loofah_block15 = rb_intern(c"@block".as_ptr());
        id_ivar_ps_tags15 = rb_intern(c"@tags".as_ptr());
        id_m_noko_child15 = rb_intern(c"child".as_ptr());
        id_m_noko_next_sib15 = rb_intern(c"next_sibling".as_ptr());
        id_m_noko_attribute15 = rb_intern(c"attribute".as_ptr());
        id_m_noko_attr_nodes15 = rb_intern(c"attribute_nodes".as_ptr());
        id_m_noko_name15 = rb_intern(c"name".as_ptr());
        id_m_noko_value15 = rb_intern(c"value".as_ptr());
        id_m_include_p15 = rb_intern(c"include?".as_ptr());
        id_m_ps_scrub15 = rb_intern(c"scrub".as_ptr());
        id_m_ps_skip_node_p15 = rb_intern(c"skip_node?".as_ptr());
        id_m_ps_scrub_node15 = rb_intern(c"scrub_node".as_ptr());
        id_m_ps_keep_node_p15 = rb_intern(c"keep_node?".as_ptr());
        id_m_ps_allowed_node_p15 = rb_intern(c"allowed_node?".as_ptr());
        id_m_ps_scrub_attrs15 = rb_intern(c"scrub_attributes".as_ptr());
        id_m_ps_scrub_css_attr15 = rb_intern(c"scrub_css_attribute".as_ptr());
        id_m_loofah_traverse15 = rb_intern(c"traverse".as_ptr());
        id_m_loofah_trav_bu15 = rb_intern(c"traverse_conditionally_bottom_up".as_ptr());
        id_m_inst_method15 = rb_intern(c"instance_method".as_ptr());
        id_m_owner15 = rb_intern(c"owner".as_ptr());
        fstr_style15 = rb_str_new_frozen(rb_utf8_str_new_cstr(c"style".as_ptr()));
        rubun_gc_pin(fstr_style15);

        id_ivar_las_attrs15 = rb_intern(c"@attributes".as_ptr());
        id_ivar_las_values15 = rb_intern(c"@values".as_ptr());
        id_ivar_las_types15 = rb_intern(c"@types".as_ptr());
        id_ivar_las_def_attrs15 = rb_intern(c"@default_attributes".as_ptr());
        id_ivar_attr_vbtc15 = rb_intern(c"@value_before_type_cast".as_ptr());
        id_ivar_ar_attrs15 = rb_intern(c"@attributes".as_ptr());
        id_ivar_refl_fk15 = rb_intern(c"@foreign_key".as_ptr());
        id_m__has_attr_p15 = rb_intern(c"_has_attribute?".as_ptr());
        id_m_attr_aliases15 = rb_intern(c"attribute_aliases".as_ptr());
        id_m_class_attr_aliases15 = rb_intern(c"__class_attr_attribute_aliases".as_ptr());
        id_m_attr_btc15 = rb_intern(c"attribute_before_type_cast".as_ptr());

        id_m__reflections15 = rb_intern(c"_reflections".as_ptr());
        id_m_class_attr_refls15 = rb_intern(c"__class_attr__reflections".as_ptr());
        id_m__reflect_on_assoc15 = rb_intern(c"_reflect_on_association".as_ptr());
        id_m_preloader_for15 = rb_intern(c"preloader_for".as_ptr());
        id_m_new15 = rb_intern(c"new".as_ptr());
        id_m_compare_by_id15 = rb_intern(c"compare_by_identity".as_ptr());

        id_ivar_assoc_cache15 = rb_intern(c"@association_cache".as_ptr());
        id_ivar_assoc_owner15 = rb_intern(c"@owner".as_ptr());
        id_ivar_assoc_dis_joins15 = rb_intern(c"@disable_joins".as_ptr());
        id_ivar_assoc_loaded15 = rb_intern(c"@loaded".as_ptr());
        id_ivar_assoc_stale15 = rb_intern(c"@stale_state".as_ptr());
        id_ivar_assoc_target15 = rb_intern(c"@target".as_ptr());
        id_ivar_assoc_future_t15 = rb_intern(c"@future_target".as_ptr());
        id_ivar_assoc_updated15 = rb_intern(c"@updated".as_ptr());
        id_ivar_assoc_scope15 = rb_intern(c"@association_scope".as_ptr());
        id_ivar_assoc_skip_sl15 = rb_intern(c"@skip_strict_loading".as_ptr());
        id_ivar_assoc_rep_tgt15 = rb_intern(c"@replaced_or_added_targets".as_ptr());
        id_ivar_assoc_ids15 = rb_intern(c"@association_ids".as_ptr());
        id_ivar_refl_validated15 = rb_intern(c"@validated".as_ptr());
        id_ivar_refl_options15 = rb_intern(c"@options".as_ptr());
        id_ivar_refl_scope15 = rb_intern(c"@scope".as_ptr());
        id_ivar_refl_klass15 = rb_intern(c"@klass".as_ptr());
        id_ivar_refl_name15 = rb_intern(c"@name".as_ptr());
        id_ivar_pb_scope15 = rb_intern(c"@scope".as_ptr());
        id_ivar_pb_assoc_def15 = rb_intern(c"@associate_by_default".as_ptr());

        sym_disable_joins15 = id2sym(rb_intern(c"disable_joins".as_ptr()));
        sym_polymorphic15 = id2sym(rb_intern(c"polymorphic".as_ptr()));
        sym_en15 = id2sym(rb_intern(c"en".as_ptr()));

        id_m_primary_key15 = rb_intern(c"primary_key".as_ptr());
        id_m_id15 = rb_intern(c"id".as_ptr());
        id_m_association15 = rb_intern(c"association".as_ptr());
        id_m_dep_guard15 = rb_intern(c"deprecated_associations_api_guard".as_ptr());
        id_m_reader15 = rb_intern(c"reader".as_ptr());
        sym_reader15 = id2sym(id_m_reader15);
        id_orig_w14_sing_reader15 = rb_intern(c"__rubun_orig_sing_assoc_reader".as_ptr());
        id_orig_w14_coll_reader15 = rb_intern(c"__rubun_orig_coll_assoc_reader".as_ptr());
        id_m_reset_scope15 = rb_intern(c"reset_scope".as_ptr());
        id_m_stale_state15 = rb_intern(c"stale_state".as_ptr());
        id_m_create15 = rb_intern(c"create".as_ptr());
        id_m_initialize15 = rb_intern(c"initialize".as_ptr());
        id_m_extensions15 = rb_intern(c"extensions".as_ptr());
        id_m_default_scope15 = rb_intern(c"default_scope".as_ptr());
        id_m_default_scopes15 = rb_intern(c"default_scopes".as_ptr());
        id_m_default_extensions15 = rb_intern(c"default_extensions".as_ptr());
        id_ivar_assoc_proxy15 = rb_intern(c"@proxy".as_ptr());
        id_ivar_assoc_through_refl15 = rb_intern(c"@through_reflection".as_ptr());
        id_ivar_refl_delegate15 = rb_intern(c"@delegate_reflection".as_ptr());
        id_ivar_refl_dep_nested15 = rb_intern(c"@deprecated_nested_reflections".as_ptr());
        id_ivar_cp_assoc15 = rb_intern(c"@association".as_ptr());
        id_ivar_cp_model15 = rb_intern(c"@model".as_ptr());
        id_ivar_cp_table15 = rb_intern(c"@table".as_ptr());
        id_ivar_cp_values15 = rb_intern(c"@values".as_ptr());
        id_ivar_cp_loaded15 = rb_intern(c"@loaded".as_ptr());
        id_ivar_cp_pb15 = rb_intern(c"@predicate_builder".as_ptr());
        id_ivar_cp_del_m15 = rb_intern(c"@delegate_to_model".as_ptr());
        id_ivar_cp_fut15 = rb_intern(c"@future_result".as_ptr());
        id_ivar_cp_recs15 = rb_intern(c"@records".as_ptr());
        id_ivar_cp_async15 = rb_intern(c"@async".as_ptr());
        id_ivar_cp_none15 = rb_intern(c"@none".as_ptr());
        id_ivar_cp_offsets15 = rb_intern(c"@offsets".as_ptr());
        id_ivar_cp_take15 = rb_intern(c"@take".as_ptr());
        id_ivar_cp_scope15 = rb_intern(c"@scope".as_ptr());
        id_ivar_rel_del_cache15 = rb_intern(c"@relation_delegate_cache".as_ptr());
        id_ivar_arel_table15 = rb_intern(c"@arel_table".as_ptr());
        id_ivar_pred_builder15 = rb_intern(c"@predicate_builder".as_ptr());
        id_ivar_iso_scope15 = rb_intern(c"@scope".as_ptr());
        id_ivar_as_exec_state15 = rb_intern(c"@active_support_execution_state".as_ptr());
        id_ivar_sr_current15 = rb_intern(c"@current_scope".as_ptr());
        id_ivar_sr_global15 = rb_intern(c"@global_current_scope".as_ptr());
        sym_extend15 = id2sym(rb_intern(c"extend".as_ptr()));
        sym_ar_scope_reg15 = id2sym(rb_intern(c"active_record_scope_registry".as_ptr()));
        id_ivar_key_conv_req15 = rb_intern(c"@key_conversion_required".as_ptr());
        id_ivar_conn_spec_name15 = rb_intern(c"@connection_specification_name".as_ptr());
        fstr_ar_base_name15 = rb_str_new_frozen(rb_utf8_str_new_cstr(c"ActiveRecord::Base".as_ptr()));
        fstr_id15 = rb_str_new_frozen(rb_utf8_str_new_cstr(c"id".as_ptr()));
        rubun_gc_pin(fstr_ar_base_name15);
        rubun_gc_pin(fstr_id15);

        let scls = rubun_lookup_const_path(c"Set".as_ptr());
        if rb_type_p(scls, RUBY_T_CLASS) {
            c_Set15 = scls;
            rubun_gc_pin(scls);
        }

        fstr_remote_addr = rb_str_new_frozen(rb_utf8_str_new_cstr(c"REMOTE_ADDR".as_ptr()));
        fstr_http_xff = rb_str_new_frozen(rb_utf8_str_new_cstr(c"HTTP_X_FORWARDED_FOR".as_ptr()));
        fstr_http_client_ip = rb_str_new_frozen(rb_utf8_str_new_cstr(c"HTTP_CLIENT_IP".as_ptr()));
        fstr_http_forwarded15 = rb_str_new_frozen(rb_utf8_str_new_cstr(c"HTTP_FORWARDED".as_ptr()));
        rubun_gc_pin(fstr_remote_addr);
        rubun_gc_pin(fstr_http_xff);
        rubun_gc_pin(fstr_http_client_ip);
        rubun_gc_pin(fstr_http_forwarded15);

        let f = rubun_lookup_const_path(c"Fiber".as_ptr());
        if rb_type_p(f, RUBY_T_CLASS) {
            c_Fiber15 = f;
            rubun_gc_pin(f);
        }
    }

    let prev = rubun_installing;
    rubun_installing = 1;

    // 1. I18n::Base#config, #locale, #translate/#t + Simple#store_translations/#reload! invalidators
    if !DONE_I18N && !fast_skipped("i18n_fast") && !nil_p(c_Fiber15) {
        let m_i18n = rubun_lookup_const_path(c"I18n".as_ptr());
        let m_base = rubun_lookup_const_path(c"I18n::Base".as_ptr());
        let c_cfg = rubun_lookup_const_path(c"I18n::Config".as_ptr());
        let c_simp = rubun_lookup_const_path(c"I18n::Backend::Simple".as_ptr());
        let id_cfg = rb_intern(c"config".as_ptr());
        let id_tr = rb_intern(c"translate".as_ptr());
        let id_st = rb_intern(c"store_translations".as_ptr());
        let id_rl = rb_intern(c"reload!".as_ptr());
        if rb_type_p(m_i18n, RUBY_T_MODULE)
            && rb_type_p(m_base, RUBY_T_MODULE)
            && rb_type_p(c_cfg, RUBY_T_CLASS)
            && rb_type_p(c_simp, RUBY_T_CLASS)
            && rb_respond_to(c_Fiber15, id_m_i18n_aref) != 0
            && stock_method(m_base, id_cfg, b"/i18n.rb")
            && stock_method(m_base, id_tr, b"/i18n.rb")
        {
            DONE_I18N = true;
            m_I18n15 = m_i18n;
            m_I18nBase15 = m_base;
            c_I18nConfig15 = c_cfg;
            c_I18nSimple15 = c_simp;
            for &v in &[m_i18n, m_base, c_cfg, c_simp] {
                rubun_gc_pin(v);
            }

            let mut v = Vec::with_capacity(I18N_CACHE_SIZE);
            for _ in 0..I18N_CACHE_SIZE {
                v.push(I18nCacheEntry {
                    hash: 0,
                    const_epoch: 0,
                    i18n_gen: 0,
                    locale: QNIL,
                    backend: QNIL,
                    translations: QNIL,
                    is_sym_key: false,
                    key: Vec::new(),
                    scope: Vec::new(),
                    has_scope: false,
                    def_kind: I18nDefKind::None,
                    def_str: Vec::new(),
                    val_kind: I18nValKind::Immediate,
                    val_imm: QNIL,
                    val_str: Vec::new(),
                    valid: false,
                });
            }
            I18N_CACHE = Some(v);
            I18N_ROOTS = rb_ary_new_capa(I18N_CACHE_SIZE as c_long);
            rb_ary_store(I18N_ROOTS, (I18N_CACHE_SIZE - 1) as c_long, QNIL);
            rubun_gc_pin(I18N_ROOTS);
            id_m_i18n_owned_by = rb_intern(c"owned_by?".as_ptr());
            rubun_aot_id_add(id_m_i18n_owned_by);
            I18N_OWNED_BY_BASE_EP = rubun_epoch_for_id(id_m_i18n_owned_by);

            id_orig_i18n_config = rb_intern(c"__rubun_orig_i18n_config".as_ptr());
            rubun_alias_once(m_base, id_orig_i18n_config, id_cfg);
            rb_define_method(m_base, c"config".as_ptr(), rubun_i18n_config as *const c_void, 0);

            if stock_method(m_base, id_m_i18n_locale, b"/i18n.rb") {
                id_orig_i18n_locale = rb_intern(c"__rubun_orig_i18n_locale".as_ptr());
                rubun_alias_once(m_base, id_orig_i18n_locale, id_m_i18n_locale);
                rb_define_method(m_base, c"locale".as_ptr(), rubun_i18n_locale as *const c_void, 0);
            }

            id_orig_i18n_translate = rb_intern(c"__rubun_orig_i18n_translate".as_ptr());
            rubun_alias_once(m_base, id_orig_i18n_translate, id_tr);
            rb_define_method(m_base, c"translate".as_ptr(), rubun_i18n_translate as *const c_void, -1);
            rb_define_method(m_base, c"t".as_ptr(), rubun_i18n_translate as *const c_void, -1);

            if rb_method_boundp(c_simp, id_st, 0) != 0 {
                id_orig_i18n_store_trans = rb_intern(c"__rubun_orig_i18n_store_trans".as_ptr());
                rubun_alias_once(c_simp, id_orig_i18n_store_trans, id_st);
                rb_define_method(c_simp, c"store_translations".as_ptr(), rubun_i18n_store_translations as *const c_void, -1);
            }
            if rb_method_boundp(c_simp, id_rl, 0) != 0 {
                id_orig_i18n_reload = rb_intern(c"__rubun_orig_i18n_reload".as_ptr());
                rubun_alias_once(c_simp, id_orig_i18n_reload, id_rl);
                rb_define_method(c_simp, c"reload!".as_ptr(), rubun_i18n_reload as *const c_void, -1);
            }
        }
    }

    // 2a. ActiveRecord::Result#hash_rows
    if !DONE_RES_HASH_ROWS && !fast_skipped("ar_hash_rows") {
        let c_res = rubun_lookup_const_path(c"ActiveRecord::Result".as_ptr());
        let id_hr = rb_intern(c"hash_rows".as_ptr());
        if rb_type_p(c_res, RUBY_T_CLASS) && stock_method(c_res, id_hr, b"/active_record/result.rb") {
            DONE_RES_HASH_ROWS = true;
            c_ARResult15 = c_res;
            rubun_gc_pin(c_res);
            let c_ir = rubun_lookup_const_path(c"ActiveRecord::Result::IndexedRow".as_ptr());
            if rb_type_p(c_ir, RUBY_T_CLASS) {
                c_ARIndexedRow15 = c_ir;
                rubun_gc_pin(c_ir);
            }
            id_orig_res_hash_rows = rb_intern(c"__rubun_orig_res_hash_rows".as_ptr());
            rubun_alias_once(c_res, id_orig_res_hash_rows, id_hr);
            rb_define_private_method(c_res, c"hash_rows".as_ptr(), rubun_ar_result_hash_rows as *const c_void, 0);
        }
    }

    // 2b. ActiveRecord::Associations::JoinDependency::JoinPart#extract_record
    if !DONE_JOIN_PART && !fast_skipped("join_part_extract") {
        let c_jp = rubun_lookup_const_path(c"ActiveRecord::Associations::JoinDependency::JoinPart".as_ptr());
        let c_col = rubun_lookup_const_path(c"ActiveRecord::Associations::JoinDependency::Aliases::Column".as_ptr());
        let id_ex = rb_intern(c"extract_record".as_ptr());
        if rb_type_p(c_jp, RUBY_T_CLASS)
            && rb_type_p(c_col, RUBY_T_CLASS)
            && stock_method(c_jp, id_ex, b"/active_record/associations/join_dependency/join_part.rb")
        {
            DONE_JOIN_PART = true;
            c_JoinDepCol15 = c_col;
            rubun_gc_pin(c_col);
            if nil_p(c_ARIndexedRow15) {
                let c_ir = rubun_lookup_const_path(c"ActiveRecord::Result::IndexedRow".as_ptr());
                if rb_type_p(c_ir, RUBY_T_CLASS) {
                    c_ARIndexedRow15 = c_ir;
                    rubun_gc_pin(c_ir);
                }
            }
            let mut plans = Vec::with_capacity(JP_PLAN_CAP);
            for _ in 0..JP_PLAN_CAP {
                plans.push(JpPlan {
                    len: 0,
                    row_idxs: Vec::new(),
                    valid: false,
                });
            }
            JP_PLANS = Some(plans);
            JP_PLAN_ROOTS = rb_ary_new_capa((JP_PLAN_CAP * 4) as c_long);
            rubun_gc_pin(JP_PLAN_ROOTS);

            id_orig_jp_extract_rec = rb_intern(c"__rubun_orig_jp_extract_rec".as_ptr());
            rubun_alias_once(c_jp, id_orig_jp_extract_rec, id_ex);
            rb_define_method(c_jp, c"extract_record".as_ptr(), rubun_join_part_extract_record as *const c_void, 2);
        }
    }

    // 3a. ActiveSupport::TimeWithZone#xmlschema / #iso8601 / #rfc3339
    // (Note: leave #utc / #comparable_time in Ruby so YJIT continues inlining @utc on comparisons!)
    if !DONE_TWZ_ISO && !fast_skipped("twz_iso8601") {
        let c_twz = rubun_lookup_const_path(c"ActiveSupport::TimeWithZone".as_ptr());
        let id_xs = rb_intern(c"xmlschema".as_ptr());
        if rb_type_p(c_twz, RUBY_T_CLASS)
            && stock_method(c_twz, id_xs, b"/active_support/time_with_zone.rb")
        {
            DONE_TWZ_ISO = true;
            c_ASTimeWithZone15 = c_twz;
            rubun_gc_pin(c_twz);
            if nil_p(c_ASTimeZone15) {
                let c_atz = rubun_lookup_const_path(c"ActiveSupport::TimeZone".as_ptr());
                if rb_type_p(c_atz, RUBY_T_CLASS) {
                    c_ASTimeZone15 = c_atz;
                    rubun_gc_pin(c_atz);
                }
            }

            id_orig_twz_xmlschema = rb_intern(c"__rubun_orig_twz_xmlschema".as_ptr());
            rubun_alias_once(c_twz, id_orig_twz_xmlschema, id_xs);
            rubun_define_rt_method(
                c_twz,
                c"xmlschema".as_ptr(),
                rubun_twz_xmlschema as *const c_void,
                -1,
                rubun_twz_xmlschema as *const c_void as *mut c_void,
                -1,
                0,
                0,
            );
            rubun_define_rt_method(
                c_twz,
                c"iso8601".as_ptr(),
                rubun_twz_xmlschema as *const c_void,
                -1,
                rubun_twz_xmlschema as *const c_void as *mut c_void,
                -1,
                0,
                0,
            );
            rubun_define_rt_method(
                c_twz,
                c"rfc3339".as_ptr(),
                rubun_twz_xmlschema as *const c_void,
                -1,
                rubun_twz_xmlschema as *const c_void as *mut c_void,
                -1,
                0,
                0,
            );
        }
    }

    // 3b. Time#xmlschema / #iso8601 / #rfc3339
    if !DONE_TIME_ISO && !fast_skipped("time_iso8601") {
        let id_xs = rb_intern(c"xmlschema".as_ptr());
        if rb_method_boundp(rb_cTime, id_xs, 0) != 0 && stock_method(rb_cTime, id_xs, b"/time.rb") {
            DONE_TIME_ISO = true;
            id_orig_time_xmlschema = rb_intern(c"__rubun_orig_time_xmlschema".as_ptr());
            rubun_alias_once(rb_cTime, id_orig_time_xmlschema, id_xs);
            rubun_define_rt_method(
                rb_cTime,
                c"xmlschema".as_ptr(),
                rubun_time_xmlschema as *const c_void,
                -1,
                rubun_time_xmlschema as *const c_void as *mut c_void,
                -1,
                0,
                0,
            );
            rubun_define_rt_method(
                rb_cTime,
                c"iso8601".as_ptr(),
                rubun_time_xmlschema as *const c_void,
                -1,
                rubun_time_xmlschema as *const c_void as *mut c_void,
                -1,
                0,
                0,
            );
            rubun_define_rt_method(
                rb_cTime,
                c"rfc3339".as_ptr(),
                rubun_time_xmlschema as *const c_void,
                -1,
                rubun_time_xmlschema as *const c_void as *mut c_void,
                -1,
                0,
                0,
            );
        }
    }

    // 4. ActionDispatch::RemoteIp::GetIp#to_s (and XFF IPv4 helper called by fast_rails#calculate_ip)
    if !DONE_REMOTE_IP && !fast_skipped("remote_ip_ipv4") {
        let c_rip = rubun_lookup_const_path(c"ActionDispatch::RemoteIp".as_ptr());
        let c_gip = rubun_lookup_const_path(c"ActionDispatch::RemoteIp::GetIp".as_ptr());
        let id_tos = rb_intern(c"to_s".as_ptr());
        let id_tp = rb_intern(c"TRUSTED_PROXIES".as_ptr());
        if rb_type_p(c_rip, RUBY_T_CLASS)
            && rb_type_p(c_gip, RUBY_T_CLASS)
            && rb_const_defined_at(c_rip, id_tp) != 0
            && stock_method(c_gip, id_tos, b"/action_dispatch/middleware/remote_ip.rb")
        {
            let tp = rb_const_get_at(c_rip, id_tp);
            if exact_ary_p(tp) && rarray_len(tp) == 8 {
                DONE_REMOTE_IP = true;
                c_ADGetIp15 = c_gip;
                v_ADTrustedProxies = tp;
                rubun_gc_pin(c_gip);
                rubun_gc_pin(tp);

                id_orig_gip_to_s = rb_intern(c"__rubun_orig_gip_to_s".as_ptr());
                rubun_alias_once(c_gip, id_orig_gip_to_s, id_tos);
                rb_define_method(c_gip, c"to_s".as_ptr(), rubun_gip_to_s as *const c_void, 0);
            }
        }
    }

    // 5. ActiveRecord::Relation::Merger#merge — sparse-values fastpath
    // Once ActiveRecord::Base is loaded (on_load(:active_record) has already fired),
    // safely resolve Relation / Merger / WhereClause autoloads so Merger#merge always installs.
    if !DONE_AR_MERGER && !fast_skipped("ar_relation_merger") {
        let m_ar = rubun_lookup_const_path(c"ActiveRecord".as_ptr());
        let c_base = rubun_lookup_const_path(c"ActiveRecord::Base".as_ptr());
        if rb_type_p(m_ar, RUBY_T_MODULE)
            && rails_version_814(m_ar)
            && rb_type_p(c_base, RUBY_T_CLASS)
        {
            let id_c_rel = rb_intern(c"Relation".as_ptr());
            let c_rel = if rb_const_defined_at(m_ar, id_c_rel) != 0 {
                rb_const_get_at(m_ar, id_c_rel)
            } else {
                QNIL
            };
            if rb_type_p(c_rel, RUBY_T_CLASS) {
                let id_c_merger = rb_intern(c"Merger".as_ptr());
                let id_c_wc = rb_intern(c"WhereClause".as_ptr());
                let c_mrg = if rb_const_defined_at(c_rel, id_c_merger) != 0 {
                    rb_const_get_at(c_rel, id_c_merger)
                } else {
                    QNIL
                };
                let c_wc = if rb_const_defined_at(c_rel, id_c_wc) != 0 {
                    rb_const_get_at(c_rel, id_c_wc)
                } else {
                    QNIL
                };
                let m_qm = rubun_lookup_const_path(c"ActiveRecord::QueryMethods".as_ptr());
                let id_merge = rb_intern(c"merge".as_ptr());
                let id_null_p = rb_intern(c"null_relation?".as_ptr());
                let id_nv = rb_intern(c"NORMAL_VALUES".as_ptr());
                if rb_type_p(c_mrg, RUBY_T_CLASS)
                    && rb_type_p(c_wc, RUBY_T_CLASS)
                    && rb_type_p(m_qm, RUBY_T_MODULE)
                    && rb_const_defined_at(c_mrg, id_nv) != 0
                    && stock_method(c_mrg, id_merge, b"/active_record/relation/merger.rb")
                    && stock_method(m_qm, id_null_p, b"/active_record/relation/query_methods.rb")
                {
                    let nv = rb_const_get_at(c_mrg, id_nv);
                    if exact_ary_p(nv) {
                        let n = rarray_len(nv) as usize;
                        let mut pairs = Vec::with_capacity(n);
                        let mut ok = true;
                        for i in 0..n {
                            let sym = rarray_aref(nv, i as isize);
                            if !symbol_p(sym) {
                                ok = false;
                                break;
                            }
                            let nm = rb_id2name(sym2id(sym));
                            if nm.is_null() {
                                ok = false;
                                break;
                            }
                            let mut buf = std::ffi::CStr::from_ptr(nm).to_bytes().to_vec();
                            buf.push(b'!');
                            buf.push(0);
                            let bang_id = rb_intern(buf.as_ptr() as *const c_char);
                            pairs.push((sym, bang_id));
                        }
                        if ok {
                            DONE_AR_MERGER = true;
                            c_ARMerger15 = c_mrg;
                            c_ARRelation15 = c_rel;
                            c_ARWhereClause15 = c_wc;
                            for &v in &[c_mrg, c_rel, c_wc] {
                                rubun_gc_pin(v);
                            }
                            REL_SUBCLASS_ARY = rb_ary_new_capa(16);
                            rubun_gc_pin(REL_SUBCLASS_ARY);
                            MERGER_NORMAL_PAIRS = Some(pairs);
                            id_orig_ar_merger_merge = rb_intern(c"__rubun_orig_ar_merger_merge".as_ptr());
                            rubun_alias_once(c_mrg, id_orig_ar_merger_merge, id_merge);
                            rb_define_method(c_mrg, c"merge".as_ptr(), rubun_ar_merger_merge as *const c_void, 0);
                        }
                    }
                }
            }
        }
    }

    // 6. TZInfo::Timezone#period_for_utc & #period_for_local — 64-slot interval cache
    if !DONE_TZ_PERIOD && !fast_skipped("tzinfo_period") {
        let c_tz = rubun_lookup_const_path(c"TZInfo::Timezone".as_ptr());
        let c_dtz = rubun_lookup_const_path(c"TZInfo::DataTimezone".as_ptr());
        let c_op = rubun_lookup_const_path(c"TZInfo::OffsetTimezonePeriod".as_ptr());
        let c_tp = rubun_lookup_const_path(c"TZInfo::TransitionsTimezonePeriod".as_ptr());
        let c_tr = rubun_lookup_const_path(c"TZInfo::TimezoneTransition".as_ptr());
        let id_pfu = rb_intern(c"period_for_utc".as_ptr());
        let id_pfl = rb_intern(c"period_for_local".as_ptr());
        if rb_type_p(c_tz, RUBY_T_CLASS)
            && rb_type_p(c_dtz, RUBY_T_CLASS)
            && rb_type_p(c_op, RUBY_T_CLASS)
            && rb_type_p(c_tp, RUBY_T_CLASS)
            && rb_type_p(c_tr, RUBY_T_CLASS)
            && stock_method(c_tz, id_pfu, b"/tzinfo/timezone.rb")
            && stock_method(c_tz, id_pfl, b"/tzinfo/timezone.rb")
        {
            DONE_TZ_PERIOD = true;
            c_TZTimezone15 = c_tz;
            c_TZDataTimezone15 = c_dtz;
            c_TZOffsetPeriod15 = c_op;
            c_TZTransPeriod15 = c_tp;
            c_TZTransition15 = c_tr;
            for &v in &[c_tz, c_dtz, c_op, c_tp, c_tr] {
                rubun_gc_pin(v);
            }
            TZ_PERIOD_ROOTS = rb_ary_new_capa((TZ_CACHE_CAP * 2) as c_long);
            rb_ary_store(TZ_PERIOD_ROOTS, (TZ_CACHE_CAP * 2 - 1) as c_long, QNIL);
            rubun_gc_pin(TZ_PERIOD_ROOTS);

            id_orig_tz_period_for_utc = rb_intern(c"__rubun_orig_tz_period_for_utc".as_ptr());
            rubun_alias_once(c_tz, id_orig_tz_period_for_utc, id_pfu);
            rb_define_method(c_tz, c"period_for_utc".as_ptr(), rubun_tz_period_for_utc as *const c_void, 1);

            id_orig_tz_period_for_local = rb_intern(c"__rubun_orig_tz_period_for_local".as_ptr());
            rubun_alias_once(c_tz, id_orig_tz_period_for_local, id_pfl);
            rb_define_method(c_tz, c"period_for_local".as_ptr(), rubun_tz_period_for_local as *const c_void, -1);
        }
    }

    // 7. ActiveRecord::Associations#deprecated_associations_api_guard
    if !DONE_DEP_ASSOC_GUARD && !fast_skipped("ar_deprecated_assoc_guard") {
        let m_assoc = rubun_lookup_const_path(c"ActiveRecord::Associations".as_ptr());
        let id_guard = rb_intern(c"deprecated_associations_api_guard".as_ptr());
        if rb_type_p(m_assoc, RUBY_T_MODULE)
            && stock_method(m_assoc, id_guard, b"/active_record/associations.rb")
        {
            DONE_DEP_ASSOC_GUARD = true;
            id_orig_dep_assoc_guard = rb_intern(c"__rubun_orig_dep_assoc_guard".as_ptr());
            rubun_alias_once(m_assoc, id_orig_dep_assoc_guard, id_guard);
            rb_define_private_method(
                m_assoc,
                c"deprecated_associations_api_guard".as_ptr(),
                rubun_ar_deprecated_assoc_guard as *const c_void,
                2,
            );
        }
    }

    // 8a. Nokogiri.jruby? (always nil on CRuby -> eliminates Singleton#instance + VersionInfo#jruby?)
    if !DONE_NOKO_JRUBY && !fast_skipped("loofah_scrub_fast") {
        let m_noko = rubun_lookup_const_path(c"Nokogiri".as_ptr());
        if rb_type_p(m_noko, RUBY_T_MODULE) {
            let scls = rb_singleton_class(m_noko);
            let id_jr = rb_intern(c"jruby?".as_ptr());
            if stock_method(scls, id_jr, b"/nokogiri/version/info.rb")
                && nil_p(rb_funcallv(m_noko, id_jr, 0, ptr::null()))
            {
                DONE_NOKO_JRUBY = true;
                m_Nokogiri15 = m_noko;
                rubun_gc_pin(m_noko);
                rb_define_singleton_method(m_noko, c"jruby?".as_ptr(), rubun_noko_jruby_false as *const c_void, 0);
            }
        }
    }

    // 8b. Loofah::HTML5::Scrub.{cdata_needs_escaping?, scrub_css_attribute, force_correct_attribute_escaping!}
    if !DONE_LOOFAH_SCRUB && !fast_skipped("loofah_scrub_fast") && DONE_NOKO_JRUBY {
        let m_ls = rubun_lookup_const_path(c"Loofah::HTML5::Scrub".as_ptr());
        let c_el = rubun_lookup_const_path(c"Nokogiri::XML::Element".as_ptr());
        let c_tx = rubun_lookup_const_path(c"Nokogiri::XML::Text".as_ptr());
        let c_cm = rubun_lookup_const_path(c"Nokogiri::XML::Comment".as_ptr());
        let c_cd = rubun_lookup_const_path(c"Nokogiri::XML::CDATA".as_ptr());
        let c_vi = rubun_lookup_const_path(c"Nokogiri::VersionInfo".as_ptr());
        let m_lw = rubun_lookup_const_path(c"Loofah::LibxmlWorkarounds".as_ptr());
        if rb_type_p(m_ls, RUBY_T_MODULE)
            && rb_type_p(c_el, RUBY_T_CLASS)
            && rb_type_p(c_tx, RUBY_T_CLASS)
            && rb_type_p(c_cm, RUBY_T_CLASS)
            && rb_type_p(c_cd, RUBY_T_CLASS)
            && rb_type_p(c_vi, RUBY_T_CLASS)
        {
            let scls = rb_singleton_class(m_ls);
            let id_cdata = rb_intern(c"cdata_needs_escaping?".as_ptr());
            let id_css = rb_intern(c"scrub_css_attribute".as_ptr());
            let id_force = rb_intern(c"force_correct_attribute_escaping!".as_ptr());
            if stock_method(scls, id_cdata, b"/loofah/html5/scrub.rb")
                && stock_method(scls, id_css, b"/loofah/html5/scrub.rb")
                && stock_method(scls, id_force, b"/loofah/html5/scrub.rb")
            {
                DONE_LOOFAH_SCRUB = true;
                m_LoofahScrub15 = m_ls;
                c_NokoElement15 = c_el;
                c_NokoText15 = c_tx;
                c_NokoComment15 = c_cm;
                c_NokoCDATA15 = c_cd;
                for &v in &[m_ls, c_el, c_tx, c_cm, c_cd] {
                    rubun_gc_pin(v);
                }
                let vi_inst = rb_funcallv(c_vi, rb_intern(c"instance".as_ptr()), 0, ptr::null());
                NOKO_IS_LIBXML2 = rtest(rb_funcallv(vi_inst, rb_intern(c"libxml2?".as_ptr()), 0, ptr::null()));
                if rb_type_p(m_lw, RUBY_T_MODULE) {
                    let id_ba = rb_intern(c"BROKEN_ESCAPING_ATTRIBUTES".as_ptr());
                    if rb_const_defined_at(m_lw, id_ba) != 0 {
                        let ba = rb_const_get_at(m_lw, id_ba);
                        let ary = rb_funcallv(ba, rb_intern(c"to_a".as_ptr()), 0, ptr::null());
                        if exact_ary_p(ary) {
                            let mut vec = Vec::new();
                            let mut ok = true;
                            for i in 0..rarray_len(ary) {
                                let s = rarray_aref(ary, i);
                                if exact_str_p(s) {
                                    vec.push(std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize).to_vec());
                                } else {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                BROKEN_ESC_ATTRS = Some(vec);
                            }
                        }
                    }
                }
                id_orig_cdata_needs_esc = rb_intern(c"__rubun_orig_cdata_needs_esc".as_ptr());
                rubun_alias_once(scls, id_orig_cdata_needs_esc, id_cdata);
                rb_define_singleton_method(m_ls, c"cdata_needs_escaping?".as_ptr(), rubun_loofah_cdata_needs_esc as *const c_void, 1);

                id_orig_scrub_css_attr = rb_intern(c"__rubun_orig_scrub_css_attr".as_ptr());
                rubun_alias_once(scls, id_orig_scrub_css_attr, id_css);
                rb_define_singleton_method(m_ls, c"scrub_css_attribute".as_ptr(), rubun_loofah_scrub_css_attr as *const c_void, 1);

                id_orig_force_correct_attr_esc = rb_intern(c"__rubun_orig_force_correct_attr_esc".as_ptr());
                rubun_alias_once(scls, id_orig_force_correct_attr_esc, id_force);
                rb_define_singleton_method(m_ls, c"force_correct_attribute_escaping!".as_ptr(), rubun_loofah_force_correct_attr_esc as *const c_void, 1);
            }
        }
    }

    // 8c. Loofah::Scrubber#traverse — zero-NodeSet fastpath for stock Rails::HTML::PermitScrubber
    if !DONE_LOOFAH_TRAVERSE && !fast_skipped("loofah_scrub_fast") && DONE_LOOFAH_SCRUB {
        let c_sc = rubun_lookup_const_path(c"Loofah::Scrubber".as_ptr());
        let c_ps = rubun_lookup_const_path(c"Rails::HTML::PermitScrubber".as_ptr());
        let m_sl = rubun_lookup_const_path(c"Loofah::HTML5::SafeList".as_ptr());
        let c_df = rubun_lookup_const_path(c"Nokogiri::XML::DocumentFragment".as_ptr());
        let c_h4f = rubun_lookup_const_path(c"Nokogiri::HTML4::DocumentFragment".as_ptr());
        let c_h5f = rubun_lookup_const_path(c"Nokogiri::HTML5::DocumentFragment".as_ptr());
        if rb_type_p(c_sc, RUBY_T_CLASS)
            && rb_type_p(c_ps, RUBY_T_CLASS)
            && rb_type_p(m_sl, RUBY_T_MODULE)
            && rb_type_p(c_df, RUBY_T_CLASS)
            && stock_method(c_sc, id_m_loofah_traverse15, b"/loofah/scrubber.rb")
            && stock_method(c_sc, id_m_loofah_trav_bu15, b"/loofah/scrubber.rb")
            && stock_method(c_ps, id_m_ps_scrub15, b"/rails/html/scrubbers.rb")
            && stock_method(c_ps, id_m_ps_skip_node_p15, b"/rails/html/scrubbers.rb")
            && stock_method(c_ps, id_m_ps_scrub_node15, b"/rails/html/scrubbers.rb")
        {
            let id_cont = rb_intern(c"CONTINUE".as_ptr());
            let id_stop = rb_intern(c"STOP".as_ptr());
            let id_ae = rb_intern(c"ALLOWED_ELEMENTS_WITH_LIBXML2".as_ptr());
            if rb_const_defined_at(c_sc, id_cont) != 0
                && rb_const_defined_at(c_sc, id_stop) != 0
                && rb_const_defined_at(m_sl, id_ae) != 0
            {
                DONE_LOOFAH_TRAVERSE = true;
                c_LoofahScrubber15 = c_sc;
                c_PermitScrubber15 = c_ps;
                c_NokoDocFrag15 = c_df;
                c_NokoHtml4Frag15 = if rb_type_p(c_h4f, RUBY_T_CLASS) { c_h4f } else { QNIL };
                c_NokoHtml5Frag15 = if rb_type_p(c_h5f, RUBY_T_CLASS) { c_h5f } else { QNIL };
                v_LoofahContinue15 = rb_const_get_at(c_sc, id_cont);
                v_LoofahStop15 = rb_const_get_at(c_sc, id_stop);
                v_LoofahAllowedElems15 = rb_const_get_at(m_sl, id_ae);
                for &v in &[c_sc, c_ps, c_df, v_LoofahContinue15, v_LoofahStop15, v_LoofahAllowedElems15] {
                    rubun_gc_pin(v);
                }
                if !nil_p(c_NokoHtml4Frag15) { rubun_gc_pin(c_NokoHtml4Frag15); }
                if !nil_p(c_NokoHtml5Frag15) { rubun_gc_pin(c_NokoHtml5Frag15); }
                PERMIT_CLS_ROOTS = rb_ary_new_capa(PERMIT_CLS_CAP as c_long);
                rubun_gc_pin(PERMIT_CLS_ROOTS);
                for &id in &[
                    id_m_loofah_traverse15,
                    id_m_loofah_trav_bu15,
                    id_m_ps_scrub15,
                    id_m_ps_skip_node_p15,
                    id_m_ps_scrub_node15,
                    id_m_ps_keep_node_p15,
                    id_m_ps_allowed_node_p15,
                    id_m_ps_scrub_attrs15,
                ] {
                    rubun_aot_id_add(id);
                }
                id_orig_loofah_traverse = rb_intern(c"__rubun_orig_loofah_traverse".as_ptr());
                rubun_alias_once(c_sc, id_orig_loofah_traverse, id_m_loofah_traverse15);
                rb_define_method(c_sc, c"traverse".as_ptr(), rubun_loofah_scrubber_traverse as *const c_void, 1);
            }
        }
    }

    // 9a. ActiveModel::LazyAttributeSet#key? & #keys (zero FromDatabase/Uninitialized allocs!)
    if !DONE_LAS_META && !fast_skipped("ar_lazy_attr_meta") {
        let c_las = rubun_lookup_const_path(c"ActiveModel::LazyAttributeSet".as_ptr());
        let c_fdb = rubun_lookup_const_path(c"ActiveModel::Attribute::FromDatabase".as_ptr());
        let c_fus = rubun_lookup_const_path(c"ActiveModel::Attribute::FromUser".as_ptr());
        let c_wcv = rubun_lookup_const_path(c"ActiveModel::Attribute::WithCastValue".as_ptr());
        let c_uni = rubun_lookup_const_path(c"ActiveModel::Attribute::Uninitialized".as_ptr());
        let c_nul = rubun_lookup_const_path(c"ActiveModel::Attribute::Null".as_ptr());
        let id_kp = rb_intern(c"key?".as_ptr());
        let id_ks = rb_intern(c"keys".as_ptr());
        if rb_type_p(c_las, RUBY_T_CLASS)
            && rb_type_p(c_fdb, RUBY_T_CLASS)
            && rb_type_p(c_fus, RUBY_T_CLASS)
            && rb_type_p(c_wcv, RUBY_T_CLASS)
            && rb_type_p(c_uni, RUBY_T_CLASS)
            && rb_type_p(c_nul, RUBY_T_CLASS)
            && stock_method(c_las, id_kp, b"/active_model/attribute_set/builder.rb")
            && stock_method(c_las, id_ks, b"/active_model/attribute_set/builder.rb")
        {
            DONE_LAS_META = true;
            c_LazyAttrSet15 = c_las;
            c_AMAttrFromDb15 = c_fdb;
            c_AMAttrFromUser15 = c_fus;
            c_AMAttrWithCast15 = c_wcv;
            c_AMAttrUninit15 = c_uni;
            c_AMAttrNull15 = c_nul;
            for &v in &[c_las, c_fdb, c_fus, c_wcv, c_uni, c_nul] {
                rubun_gc_pin(v);
            }
            if nil_p(c_ARIndexedRow15) {
                let c_ir = rubun_lookup_const_path(c"ActiveRecord::Result::IndexedRow".as_ptr());
                if rb_type_p(c_ir, RUBY_T_CLASS) {
                    c_ARIndexedRow15 = c_ir;
                    rubun_gc_pin(c_ir);
                }
            }
            id_orig_las_key_p = rb_intern(c"__rubun_orig_las_key_p".as_ptr());
            rubun_alias_once(c_las, id_orig_las_key_p, id_kp);
            rb_define_method(c_las, c"key?".as_ptr(), rubun_las_key_p as *const c_void, 1);

            id_orig_las_keys = rb_intern(c"__rubun_orig_las_keys".as_ptr());
            rubun_alias_once(c_las, id_orig_las_keys, id_ks);
            rb_define_method(c_las, c"keys".as_ptr(), rubun_las_keys as *const c_void, 0);
        }
    }

    // 9b. ActiveRecord::AttributeMethods::BeforeTypeCast#attribute_before_type_cast & #read_attribute_before_type_cast
    if nil_p(c_ARBase15) {
        let c_b = rubun_lookup_const_path(c"ActiveRecord::Base".as_ptr());
        if rb_type_p(c_b, RUBY_T_CLASS) {
            let scls = rb_singleton_class(c_b);
            let id_aa_eq = rb_intern(c"attribute_aliases=".as_ptr());
            let id_rf_eq = rb_intern(c"_reflections=".as_ptr());
            if rb_method_boundp(scls, id_aa_eq, 0) != 0 && rb_method_boundp(scls, id_rf_eq, 0) != 0 {
                c_ARBase15 = c_b;
                rubun_gc_pin(c_b);
                id_orig_ar_attr_aliases_eq = rb_intern(c"__rubun_orig_ar_attr_aliases_eq".as_ptr());
                rubun_alias_once(scls, id_orig_ar_attr_aliases_eq, id_aa_eq);
                rb_define_singleton_method(c_b, c"attribute_aliases=".as_ptr(), rubun_ar_attr_aliases_eq as *const c_void, 1);

                id_orig_ar_reflections_eq = rb_intern(c"__rubun_orig_ar_reflections_eq".as_ptr());
                rubun_alias_once(scls, id_orig_ar_reflections_eq, id_rf_eq);
                rb_define_singleton_method(c_b, c"_reflections=".as_ptr(), rubun_ar_reflections_eq as *const c_void, 1);
            }
        }
    }
    if !DONE_BEFORE_TYPE_CAST && !fast_skipped("ar_lazy_attr_meta") && DONE_LAS_META && !nil_p(c_ARBase15) {
        let m_btc = rubun_lookup_const_path(c"ActiveRecord::AttributeMethods::BeforeTypeCast".as_ptr());
        let id_abtc = rb_intern(c"attribute_before_type_cast".as_ptr());
        let id_rabtc = rb_intern(c"read_attribute_before_type_cast".as_ptr());
        if rb_type_p(m_btc, RUBY_T_MODULE)
            && stock_method(m_btc, id_abtc, b"/active_record/attribute_methods/before_type_cast.rb")
            && stock_method(m_btc, id_rabtc, b"/active_record/attribute_methods/before_type_cast.rb")
        {
            DONE_BEFORE_TYPE_CAST = true;
            AA15_ROOTS = rb_ary_new_capa((AA15_CAP * 2) as c_long);
            rb_ary_store(AA15_ROOTS, (AA15_CAP * 2 - 1) as c_long, QNIL);
            rubun_gc_pin(AA15_ROOTS);
            rubun_aot_id_add(id_m_attr_aliases15);
            rubun_aot_id_add(id_m_class_attr_aliases15);
            rubun_aot_id_add(id_m_attr_btc15);

            id_orig_attr_btc = rb_intern(c"__rubun_orig_attr_btc".as_ptr());
            rubun_alias_once(m_btc, id_orig_attr_btc, id_abtc);
            rb_define_private_method(m_btc, c"attribute_before_type_cast".as_ptr(), rubun_ar_attr_before_type_cast as *const c_void, 1);

            id_orig_read_attr_btc = rb_intern(c"__rubun_orig_read_attr_btc".as_ptr());
            rubun_alias_once(m_btc, id_orig_read_attr_btc, id_rabtc);
            rb_define_method(m_btc, c"read_attribute_before_type_cast".as_ptr(), rubun_ar_read_attr_before_type_cast as *const c_void, 1);
        }
    }

    // 9c. ActiveRecord::Associations::Association#foreign_key_for?
    if !DONE_ASSOC_FK_FOR && !fast_skipped("ar_lazy_attr_meta") && DONE_LAS_META {
        let c_assoc = rubun_lookup_const_path(c"ActiveRecord::Associations::Association".as_ptr());
        let m_am = rubun_lookup_const_path(c"ActiveRecord::AttributeMethods".as_ptr());
        let id_fkf = rb_intern(c"foreign_key_for?".as_ptr());
        if rb_type_p(c_assoc, RUBY_T_CLASS)
            && rb_type_p(m_am, RUBY_T_MODULE)
            && stock_method(c_assoc, id_fkf, b"/active_record/associations/association.rb")
            && stock_method(m_am, id_m__has_attr_p15, b"/active_record/attribute_methods.rb")
        {
            DONE_ASSOC_FK_FOR = true;
            m_ARAttrMethods15 = m_am;
            rubun_gc_pin(m_am);
            HA15_ROOTS = rb_ary_new_capa(HA15_CAP as c_long);
            rb_ary_store(HA15_ROOTS, (HA15_CAP - 1) as c_long, QNIL);
            rubun_gc_pin(HA15_ROOTS);
            rubun_aot_id_add(id_m__has_attr_p15);

            id_orig_assoc_fk_for_p = rb_intern(c"__rubun_orig_assoc_fk_for_p".as_ptr());
            rubun_alias_once(c_assoc, id_orig_assoc_fk_for_p, id_fkf);
            rb_define_private_method(c_assoc, c"foreign_key_for?".as_ptr(), rubun_assoc_foreign_key_for_p as *const c_void, 1);
        }
    }

    // 10a. ActiveRecord::Reflection::ClassMethods#_reflect_on_association
    if !DONE_AR_REFLECT && !fast_skipped("ar_assoc_preloader_fast") && !nil_p(c_ARBase15) {
        let m_rcm = rubun_lookup_const_path(c"ActiveRecord::Reflection::ClassMethods".as_ptr());
        let id_orig_11b = rb_intern(c"_rubun_orig_reflect_on_assoc".as_ptr());
        let has_11b = rb_type_p(m_rcm, RUBY_T_MODULE) && rb_method_boundp(m_rcm, id_orig_11b, 0) != 0;
        if rb_type_p(m_rcm, RUBY_T_MODULE)
            && (has_11b || stock_method(m_rcm, id_m__reflect_on_assoc15, b"/active_record/reflection.rb"))
        {
            DONE_AR_REFLECT = true;
            m_ARReflectionCM15 = m_rcm;
            rubun_gc_pin(m_rcm);
            REFL_CACHE_ROOTS = rb_ary_new_capa((REFL_CACHE_CAP * 2) as c_long);
            rb_ary_store(REFL_CACHE_ROOTS, (REFL_CACHE_CAP * 2 - 1) as c_long, QNIL);
            rubun_gc_pin(REFL_CACHE_ROOTS);
            rubun_aot_id_add(id_m__reflections15);
            rubun_aot_id_add(id_m_class_attr_refls15);
            rubun_aot_id_add(id_m__reflect_on_assoc15);

            if has_11b {
                id_orig_reflect_on_assoc = id_orig_11b;
            } else {
                id_orig_reflect_on_assoc = rb_intern(c"__rubun_orig_reflect_on_assoc".as_ptr());
                rubun_alias_once(m_rcm, id_orig_reflect_on_assoc, id_m__reflect_on_assoc15);
            }
            rb_define_method(
                m_rcm,
                c"_reflect_on_association".as_ptr(),
                rubun_reflect_on_association as *const c_void,
                1,
            );
        }
    }

    // 10b. ActiveRecord::Associations#association & Preloader fastpaths
    if (!DONE_AR_ASSOCIATION || !DONE_PRELOADER) && !fast_skipped("ar_assoc_preloader_fast") && DONE_AR_REFLECT {
        let m_ar = rubun_lookup_const_path(c"ActiveRecord".as_ptr());
        let c_base = rubun_lookup_const_path(c"ActiveRecord::Base".as_ptr());
        if rb_type_p(m_ar, RUBY_T_MODULE) && rails_version_814(m_ar) && rb_type_p(c_base, RUBY_T_CLASS) {
            let m_assoc = rubun_lookup_const_path(c"ActiveRecord::Associations".as_ptr());
            let m_refl = rubun_lookup_const_path(c"ActiveRecord::Reflection".as_ptr());
            if rb_type_p(m_assoc, RUBY_T_MODULE) && rb_type_p(m_refl, RUBY_T_MODULE) {
                ensure_assoc_classes_resolved();

                if !DONE_AR_ASSOCIATION {
                    let id_assoc = rb_intern(c"association".as_ptr());
                    let id_orig_assoc_prev = rb_intern(c"__rubun_orig_ar_association".as_ptr());
                    let has_w12_assoc = rb_method_boundp(m_assoc, id_orig_assoc_prev, 0) != 0;
                    if has_w12_assoc || stock_method(m_assoc, id_assoc, b"/active_record/associations.rb") {
                        DONE_AR_ASSOCIATION = true;
                        id_orig_ar_association = id_orig_assoc_prev;
                        if !has_w12_assoc {
                            rubun_alias_once(m_assoc, id_orig_ar_association, id_assoc);
                        }
                        rb_define_method(m_assoc, c"association".as_ptr(), rubun_ar_association as *const c_void, 1);
                    }
                }

                if !DONE_PRELOADER {
                    let id_pl = rb_intern(c"Preloader".as_ptr());
                    if rb_const_defined_at(m_assoc, id_pl) != 0 {
                        let c_pl = rb_const_get_at(m_assoc, id_pl);
                        if rb_type_p(c_pl, RUBY_T_CLASS) {
                            let id_br = rb_intern(c"Branch".as_ptr());
                            let id_pa = rb_intern(c"Association".as_ptr());
                            let c_br = if rb_const_defined_at(c_pl, id_br) != 0 { rb_const_get_at(c_pl, id_br) } else { QNIL };
                            let c_pa = if rb_const_defined_at(c_pl, id_pa) != 0 { rb_const_get_at(c_pl, id_pa) } else { QNIL };
                            let id_ld = rb_intern(c"loaded?".as_ptr());
                            let id_pfr = rb_intern(c"preloaders_for_reflection".as_ptr());
                            if rb_type_p(c_br, RUBY_T_CLASS)
                                && rb_type_p(c_pa, RUBY_T_CLASS)
                                && stock_method(c_pa, id_ld, b"/active_record/associations/preloader/association.rb")
                                && stock_method(c_br, id_pfr, b"/active_record/associations/preloader/branch.rb")
                            {
                                DONE_PRELOADER = true;
                                c_PreloaderBranch15 = c_br;
                                rubun_gc_pin(c_br);

                                id_orig_preloader_loaded_p = rb_intern(c"__rubun_orig_preloader_loaded_p".as_ptr());
                                rubun_alias_once(c_pa, id_orig_preloader_loaded_p, id_ld);
                                rb_define_method(c_pa, c"loaded?".as_ptr(), rubun_preloader_assoc_loaded_p as *const c_void, 1);

                                let id_dk = rb_intern(c"derive_key".as_ptr());
                                if stock_method(c_pa, id_dk, b"/active_record/associations/preloader/association.rb") {
                                    id_orig_preloader_derive_key = rb_intern(c"__rubun_orig_preloader_derive_key".as_ptr());
                                    rubun_alias_once(c_pa, id_orig_preloader_derive_key, id_dk);
                                    rb_define_private_method(c_pa, c"derive_key".as_ptr(), rubun_preloader_derive_key as *const c_void, 2);
                                }

                                id_orig_pb_preloaders_for_refl = rb_intern(c"__rubun_orig_pb_preloaders_for_refl".as_ptr());
                                rubun_alias_once(c_br, id_orig_pb_preloaders_for_refl, id_pfr);
                                rb_define_method(c_br, c"preloaders_for_reflection".as_ptr(), rubun_pb_preloaders_for_reflection as *const c_void, 2);
                            }
                        }
                    }
                }
            }
        }
    }

    // 11. ActiveSupport::Inflector#apply_inflections — 256-slot cache with Inflections mutation hooks
    if !DONE_INFLECTOR && !fast_skipped("as_inflector_cache") {
        let m_inf = rubun_lookup_const_path(c"ActiveSupport::Inflector".as_ptr());
        let c_infs = rubun_lookup_const_path(c"ActiveSupport::Inflector::Inflections".as_ptr());
        let id_ai = rb_intern(c"apply_inflections".as_ptr());
        let id_pl = rb_intern(c"plural".as_ptr());
        let id_sg = rb_intern(c"singular".as_ptr());
        let id_ir = rb_intern(c"irregular".as_ptr());
        let id_uc = rb_intern(c"uncountable".as_ptr());
        let id_cl = rb_intern(c"clear".as_ptr());
        if rb_type_p(m_inf, RUBY_T_MODULE)
            && rb_type_p(c_infs, RUBY_T_CLASS)
            && stock_method(m_inf, id_ai, b"/active_support/inflector/methods.rb")
            && stock_method(c_infs, id_pl, b"/active_support/inflector/inflections.rb")
            && stock_method(c_infs, id_sg, b"/active_support/inflector/inflections.rb")
            && stock_method(c_infs, id_ir, b"/active_support/inflector/inflections.rb")
            && stock_method(c_infs, id_uc, b"/active_support/inflector/inflections.rb")
            && stock_method(c_infs, id_cl, b"/active_support/inflector/inflections.rb")
        {
            DONE_INFLECTOR = true;
            let mut v = Vec::with_capacity(INF_CACHE_SIZE);
            for _ in 0..INF_CACHE_SIZE {
                v.push(InfCacheEntry {
                    hash: 0,
                    gen: 0,
                    const_epoch: 0,
                    locale: QNIL,
                    rules_len: 0,
                    word_enc: 0,
                    res_enc: 0,
                    word: Vec::new(),
                    result: Vec::new(),
                    valid: false,
                });
            }
            INF_CACHE = Some(v);
            INF_ROOTS = rb_ary_new_capa(INF_CACHE_SIZE as c_long);
            rubun_gc_pin(INF_ROOTS);

            id_orig_apply_inflections = rb_intern(c"__rubun_orig_apply_inflections".as_ptr());
            rubun_alias_once(m_inf, id_orig_apply_inflections, id_ai);
            rb_define_private_method(m_inf, c"apply_inflections".as_ptr(), rubun_apply_inflections as *const c_void, -1);

            id_orig_inf_plural = rb_intern(c"__rubun_orig_inf_plural".as_ptr());
            rubun_alias_once(c_infs, id_orig_inf_plural, id_pl);
            rb_define_method(c_infs, c"plural".as_ptr(), rubun_inf_bump_plural as *const c_void, -1);

            id_orig_inf_singular = rb_intern(c"__rubun_orig_inf_singular".as_ptr());
            rubun_alias_once(c_infs, id_orig_inf_singular, id_sg);
            rb_define_method(c_infs, c"singular".as_ptr(), rubun_inf_bump_singular as *const c_void, -1);

            id_orig_inf_irregular = rb_intern(c"__rubun_orig_inf_irregular".as_ptr());
            rubun_alias_once(c_infs, id_orig_inf_irregular, id_ir);
            rb_define_method(c_infs, c"irregular".as_ptr(), rubun_inf_bump_irregular as *const c_void, -1);

            id_orig_inf_uncountable = rb_intern(c"__rubun_orig_inf_uncountable".as_ptr());
            rubun_alias_once(c_infs, id_orig_inf_uncountable, id_uc);
            rb_define_method(c_infs, c"uncountable".as_ptr(), rubun_inf_bump_uncountable as *const c_void, -1);

            id_orig_inf_clear = rb_intern(c"__rubun_orig_inf_clear".as_ptr());
            rubun_alias_once(c_infs, id_orig_inf_clear, id_cl);
            rb_define_method(c_infs, c"clear".as_ptr(), rubun_inf_bump_clear as *const c_void, -1);
        }
    }

    // 12a. ActiveRecord::Associations::Builder::Association.define_readers — 1-call C loaded reader
    if !DONE_BUILDER_READERS && !fast_skipped("ar_assoc_fast_reader") && DONE_AR_ASSOCIATION {
        let c_ba = rubun_lookup_const_path(c"ActiveRecord::Associations::Builder::Association".as_ptr());
        if rb_type_p(c_ba, RUBY_T_CLASS) {
            let scls = rb_singleton_class(c_ba);
            let id_dr = rb_intern(c"define_readers".as_ptr());
            if stock_method(scls, id_dr, b"/active_record/associations/builder/association.rb") {
                DONE_BUILDER_READERS = true;
                let c_cp = rubun_lookup_const_path(c"ActiveRecord::Associations::CollectionProxy".as_ptr());
                if rb_type_p(c_cp, RUBY_T_CLASS) {
                    c_ARCollectionProxy15 = c_cp;
                    rubun_gc_pin(c_cp);
                }
                ensure_assoc_classes_resolved();
                CP15_ROOTS = rb_ary_new_capa(CP15_CAP as c_long);
                rb_ary_store(CP15_ROOTS, (CP15_CAP - 1) as c_long, QNIL);
                rubun_gc_pin(CP15_ROOTS);
                ASSOC_M_ROOTS = rb_ary_new_capa(ASSOC_M_CAP as c_long);
                rb_ary_store(ASSOC_M_ROOTS, (ASSOC_M_CAP - 1) as c_long, QNIL);
                rubun_gc_pin(ASSOC_M_ROOTS);
                CP_CR_ROOTS = rb_ary_new_capa((CP_CR_CAP * 3) as c_long);
                rb_ary_store(CP_CR_ROOTS, (CP_CR_CAP * 3 - 1) as c_long, QNIL);
                rubun_gc_pin(CP_CR_ROOTS);

                id_orig_builder_define_readers = rb_intern(c"__rubun_orig_builder_define_readers".as_ptr());
                rubun_alias_once(scls, id_orig_builder_define_readers, id_dr);
                rb_define_private_method(
                    scls,
                    c"define_readers".as_ptr(),
                    rubun_builder_define_readers as *const c_void,
                    2,
                );
            }
        }
    }

    // Retroactively upgrade already-eager-loaded models' stock GeneratedAssociationMethods readers
    // (only re-scans when ActiveRecord::Base.descendants count grows, O(1) steady-state)
    if DONE_BUILDER_READERS && !nil_p(c_ARBase15) {
        static mut LAST_DESC_COUNT: isize = -1;
        let id_desc = rb_intern(c"descendants".as_ptr());
        let id_gam = rb_intern(c"GeneratedAssociationMethods".as_ptr());
        let id_imeths = rb_intern(c"instance_methods".as_ptr());
        let id_im = rb_intern(c"instance_method".as_ptr());
        let id_ar = rb_intern(c"arity".as_ptr());
        if rb_method_boundp(rb_singleton_class(c_ARBase15), id_desc, 0) != 0 {
            let descs = rb_funcallv(c_ARBase15, id_desc, 0, ptr::null());
            if exact_ary_p(descs) && rarray_len(descs) != LAST_DESC_COUNT {
                let n = rarray_len(descs);
                LAST_DESC_COUNT = n;
                let false_arg = QFALSE;
                for i in 0..n {
                    let m = rarray_aref(descs, i);
                    if rb_type_p(m, RUBY_T_CLASS) && rb_const_defined_at(m, id_gam) != 0 {
                        let mixin = rb_const_get_at(m, id_gam);
                        if rb_type_p(mixin, RUBY_T_MODULE) {
                            let ms = rb_funcallv(mixin, id_imeths, 1, &false_arg);
                            if exact_ary_p(ms) {
                                let nm = rarray_len(ms);
                                for j in 0..nm {
                                    let sym = rarray_aref(ms, j);
                                    if symbol_p(sym) {
                                        let mid = rb_sym2id(sym);
                                        if stock_method(
                                            mixin,
                                            mid,
                                            b"/active_record/associations/builder/association.rb",
                                        ) {
                                            let um = rb_funcallv(mixin, id_im, 1, &sym);
                                            let ar = rb_funcallv(um, id_ar, 0, ptr::null());
                                            if ar == int2fix(0) {
                                                let cname = rb_id2name(mid);
                                                if !cname.is_null() {
                                                    rb_define_method(
                                                        mixin,
                                                        cname,
                                                        rubun_fast_assoc_reader as *const c_void,
                                                        0,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 12b. ActiveRecord::Relation::WhereClause.empty
    if !DONE_WC_EMPTY && !fast_skipped("ar_where_clause_empty") && !nil_p(c_ARWhereClause15) {
        let scls = rb_singleton_class(c_ARWhereClause15);
        let id_emp = rb_intern(c"empty".as_ptr());
        if stock_method(scls, id_emp, b"/active_record/relation/where_clause.rb") {
            DONE_WC_EMPTY = true;
            c_ARWhereClauseEmpty15 = c_ARWhereClause15;
            v_WhereClauseEmpty15 = rb_funcallv(c_ARWhereClause15, id_emp, 0, ptr::null());
            rubun_gc_pin(v_WhereClauseEmpty15);
            id_orig_wc_empty = rb_intern(c"__rubun_orig_wc_empty".as_ptr());
            rubun_alias_once(scls, id_orig_wc_empty, id_emp);
            rb_define_singleton_method(c_ARWhereClause15, c"empty".as_ptr(), rubun_wc_empty as *const c_void, 0);
        }
    }

    // 12c. ActiveRecord::ConnectionHandling#connection_specification_name
    if !DONE_CONN_SPEC && !fast_skipped("ar_conn_spec_name") && !nil_p(c_ARBase15) {
        let m_ch = rubun_lookup_const_path(c"ActiveRecord::ConnectionHandling".as_ptr());
        let id_csn = rb_intern(c"connection_specification_name".as_ptr());
        if rb_type_p(m_ch, RUBY_T_MODULE)
            && stock_method(m_ch, id_csn, b"/active_record/connection_handling.rb")
        {
            DONE_CONN_SPEC = true;
            id_orig_conn_spec_name = rb_intern(c"__rubun_orig_conn_spec_name".as_ptr());
            rubun_alias_once(m_ch, id_orig_conn_spec_name, id_csn);
            rb_define_method(m_ch, c"connection_specification_name".as_ptr(), rubun_conn_spec_name as *const c_void, 0);
        }
    }

    // 12d. ActiveRecord::Core#hash
    if !DONE_AR_CORE_HASH && !fast_skipped("ar_core_hash") && !nil_p(c_ARBase15) {
        let m_core = rubun_lookup_const_path(c"ActiveRecord::Core".as_ptr());
        let m_pk = rubun_lookup_const_path(c"ActiveRecord::AttributeMethods::PrimaryKey".as_ptr());
        let id_h = rb_intern(c"hash".as_ptr());
        let id_orig_pk = rb_intern(c"_rubun_orig_pk_id".as_ptr());
        if rb_type_p(m_core, RUBY_T_MODULE)
            && rb_type_p(m_pk, RUBY_T_MODULE)
            && stock_method(m_core, id_h, b"/active_record/core.rb")
            && (stock_method(m_pk, id_m_id15, b"/active_record/attribute_methods/primary_key.rb")
                || rb_method_boundp(m_pk, id_orig_pk, 0) != 0)
        {
            DONE_AR_CORE_HASH = true;
            m_ARPrimaryKey15 = m_pk;
            rubun_gc_pin(m_pk);
            PK15_ROOTS = rb_ary_new_capa(PK15_CAP as c_long);
            rb_ary_store(PK15_ROOTS, (PK15_CAP - 1) as c_long, QNIL);
            rubun_gc_pin(PK15_ROOTS);
            rubun_aot_id_add(id_m_primary_key15);
            rubun_aot_id_add(id_m_id15);

            id_orig_ar_core_hash = rb_intern(c"__rubun_orig_ar_core_hash".as_ptr());
            rubun_alias_once(m_core, id_orig_ar_core_hash, id_h);
            rb_define_method(m_core, c"hash".as_ptr(), rubun_ar_core_hash as *const c_void, 0);
        }
    }

    // 13. Wave 25: Time.current, ActiveSupport::TimeZone#now, ActiveSupport::Duration#ago/#since
    //     (2-alloc C factories replacing 6-12 alloc / 12-20 Ruby-frame chains; ZERO rubun_aot_ids!)
    if !fast_skipped("time_current_duration") {
        if !DONE_TIME_CURRENT {
            let time_scls = rb_singleton_class(rb_cTime);
            if stock_method(time_scls, id_m_current15, b"/active_support/core_ext/time/calculations.rb") {
                DONE_TIME_CURRENT = true;
                W25_TIME_CURRENT_PATCHED = true;
                id_orig_time_current = rb_intern(c"__rubun_orig_time_current".as_ptr());
                rubun_alias_once(time_scls, id_orig_time_current, id_m_current15);
                rb_define_singleton_method(
                    rb_cTime,
                    c"current".as_ptr(),
                    rubun_time_current as *const c_void,
                    0,
                );
                W25_TIME_EP = 0;
            }
        }
        if !DONE_TZ_NOW {
            let c_atz = if !nil_p(c_ASTimeZone15) {
                c_ASTimeZone15
            } else {
                rubun_lookup_const_path(c"ActiveSupport::TimeZone".as_ptr())
            };
            if rb_type_p(c_atz, RUBY_T_CLASS)
                && stock_method(c_atz, id_m_now15, b"/active_support/values/time_zone.rb")
            {
                DONE_TZ_NOW = true;
                W25_TZ_NOW_PATCHED = true;
                if nil_p(c_ASTimeZone15) {
                    c_ASTimeZone15 = c_atz;
                    rubun_gc_pin(c_atz);
                }
                id_orig_tz_now = rb_intern(c"__rubun_orig_tz_now".as_ptr());
                rubun_alias_once(c_atz, id_orig_tz_now, id_m_now15);
                rb_define_method(c_atz, c"now".as_ptr(), rubun_tz_now as *const c_void, 0);
                W25_TIME_EP = 0;
            }
        }
        if !DONE_DUR_SHIFT {
            let c_dur = if !nil_p(c_ASDuration15) {
                c_ASDuration15
            } else {
                rubun_lookup_const_path(c"ActiveSupport::Duration".as_ptr())
            };
            let id_ago = rb_intern(c"ago".as_ptr());
            let id_until = rb_intern(c"until".as_ptr());
            let id_before = rb_intern(c"before".as_ptr());
            let id_after = rb_intern(c"after".as_ptr());
            let id_from_now = rb_intern(c"from_now".as_ptr());
            if rb_type_p(c_dur, RUBY_T_CLASS)
                && stock_method(c_dur, id_ago, b"/active_support/duration.rb")
                && stock_method(c_dur, id_m_since15, b"/active_support/duration.rb")
            {
                DONE_DUR_SHIFT = true;
                if nil_p(c_ASDuration15) {
                    c_ASDuration15 = c_dur;
                    rubun_gc_pin(c_dur);
                }
                id_orig_dur_ago = rb_intern(c"__rubun_orig_dur_ago".as_ptr());
                rubun_alias_once(c_dur, id_orig_dur_ago, id_ago);
                rb_define_method(c_dur, c"ago".as_ptr(), rubun_duration_ago as *const c_void, -1);
                if stock_method(c_dur, id_until, b"/active_support/duration.rb") {
                    rb_define_method(c_dur, c"until".as_ptr(), rubun_duration_ago as *const c_void, -1);
                }
                if stock_method(c_dur, id_before, b"/active_support/duration.rb") {
                    rb_define_method(c_dur, c"before".as_ptr(), rubun_duration_ago as *const c_void, -1);
                }

                id_orig_dur_since = rb_intern(c"__rubun_orig_dur_since".as_ptr());
                rubun_alias_once(c_dur, id_orig_dur_since, id_m_since15);
                rb_define_method(c_dur, c"since".as_ptr(), rubun_duration_since as *const c_void, -1);
                if stock_method(c_dur, id_after, b"/active_support/duration.rb") {
                    rb_define_method(c_dur, c"after".as_ptr(), rubun_duration_since as *const c_void, -1);
                }
                if stock_method(c_dur, id_from_now, b"/active_support/duration.rb") {
                    rb_define_method(c_dur, c"from_now".as_ptr(), rubun_duration_since as *const c_void, -1);
                }
                W25_TIME_EP = 0;
            }
        }
        if !DONE_TWZ_ARITH {
            let c_twz = if !nil_p(c_ASTimeWithZone15) {
                c_ASTimeWithZone15
            } else {
                rubun_lookup_const_path(c"ActiveSupport::TimeWithZone".as_ptr())
            };
            if rb_type_p(c_twz, RUBY_T_CLASS)
                && stock_method(c_twz, rubun_id_minus, b"/active_support/time_with_zone.rb")
                && stock_method(c_twz, rubun_id_plus, b"/active_support/time_with_zone.rb")
            {
                DONE_TWZ_ARITH = true;
                W25_TWZ_MINUS_PATCHED = true;
                W25_TWZ_PLUS_PATCHED = true;
                if nil_p(c_ASTimeWithZone15) {
                    c_ASTimeWithZone15 = c_twz;
                    rubun_gc_pin(c_twz);
                }
                id_orig_twz_minus = rb_intern(c"__rubun_orig_twz_minus".as_ptr());
                rubun_alias_once(c_twz, id_orig_twz_minus, rubun_id_minus);
                rb_define_method(c_twz, c"-".as_ptr(), rubun_twz_minus as *const c_void, 1);

                id_orig_twz_plus = rb_intern(c"__rubun_orig_twz_plus".as_ptr());
                rubun_alias_once(c_twz, id_orig_twz_plus, rubun_id_plus);
                rb_define_method(c_twz, c"+".as_ptr(), rubun_twz_plus as *const c_void, 1);
                W25_TIME_EP = 0;
                W23_SUB_EP = 0;
            }
        }
        if !DONE_NUM_DUR {
            let c_num = rubun_lookup_const_path(c"Numeric".as_ptr());
            if rb_type_p(c_num, RUBY_T_CLASS)
                && stock_method(c_num, id_m_seconds15, b"/active_support/core_ext/numeric/time.rb")
                && stock_method(c_num, id_m_minutes15, b"/active_support/core_ext/numeric/time.rb")
                && stock_method(c_num, id_m_hours15, b"/active_support/core_ext/numeric/time.rb")
            {
                DONE_NUM_DUR = true;
                DUR_PARTS_CACHE15 = rb_ary_new_capa((DUR_PARTS_CACHE_LIMIT * 3) as c_long);
                rb_ary_store(DUR_PARTS_CACHE15, (DUR_PARTS_CACHE_LIMIT * 3 - 1) as c_long, QNIL);
                rubun_gc_pin(DUR_PARTS_CACHE15);

                id_orig_num_seconds = rb_intern(c"__rubun_orig_num_seconds".as_ptr());
                rubun_alias_once(c_num, id_orig_num_seconds, id_m_seconds15);
                rb_define_method(c_num, c"seconds".as_ptr(), rubun_num_seconds as *const c_void, 0);
                let id_sec = rb_intern(c"second".as_ptr());
                if stock_method(c_num, id_sec, b"/active_support/core_ext/numeric/time.rb") {
                    rb_define_method(c_num, c"second".as_ptr(), rubun_num_seconds as *const c_void, 0);
                }

                id_orig_num_minutes = rb_intern(c"__rubun_orig_num_minutes".as_ptr());
                rubun_alias_once(c_num, id_orig_num_minutes, id_m_minutes15);
                rb_define_method(c_num, c"minutes".as_ptr(), rubun_num_minutes as *const c_void, 0);
                let id_min = rb_intern(c"minute".as_ptr());
                if stock_method(c_num, id_min, b"/active_support/core_ext/numeric/time.rb") {
                    rb_define_method(c_num, c"minute".as_ptr(), rubun_num_minutes as *const c_void, 0);
                }

                id_orig_num_hours = rb_intern(c"__rubun_orig_num_hours".as_ptr());
                rubun_alias_once(c_num, id_orig_num_hours, id_m_hours15);
                rb_define_method(c_num, c"hours".as_ptr(), rubun_num_hours as *const c_void, 0);
                let id_hr = rb_intern(c"hour".as_ptr());
                if stock_method(c_num, id_hr, b"/active_support/core_ext/numeric/time.rb") {
                    rb_define_method(c_num, c"hour".as_ptr(), rubun_num_hours as *const c_void, 0);
                }
                W25_TIME_EP = 0;
            }
        }
    }

    /* Wave 26: ActionController::AllowBrowser::BrowserBlocker#blocked? 64-slot cache */
    if !DONE_ALLOW_BROWSER && !fast_skipped("allow_browser_cache") {
        let c_bb = rubun_lookup_const_path(
            c"ActionController::AllowBrowser::BrowserBlocker".as_ptr(),
        );
        if rb_type_p(c_bb, RUBY_T_CLASS)
            && stock_method(
                c_bb,
                id_m_bb_blocked_p15,
                b"/action_controller/metal/allow_browser.rb",
            )
        {
            DONE_ALLOW_BROWSER = true;
            c_BrowserBlocker15 = c_bb;
            rubun_gc_pin(c_bb);
            id_orig_bb_blocked_p15 = rb_intern(c"__rubun_orig_bb_blocked_p".as_ptr());
            rubun_alias_once(c_bb, id_orig_bb_blocked_p15, id_m_bb_blocked_p15);
            rb_define_method(
                c_bb,
                c"blocked?".as_ptr(),
                rubun_bb_blocked_p as *const c_void,
                0,
            );
            BB_STOCK_EP = 0;
        }
    }

    rubun_installing = prev;
}
