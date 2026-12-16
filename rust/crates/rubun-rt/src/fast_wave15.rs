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
use crate::fast_rails::{fast_skipped, rails_version_814, stock_method};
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
static mut c_Date15: VALUE = QNIL;
static mut id_ivar_twz15_utc: ID = 0;
static mut id_ivar_twz15_is_utc: ID = 0;
static mut id_ivar_twz15_period: ID = 0;
static mut id_ivar_twz15_tz: ID = 0;
static mut id_ivar_twz15_time: ID = 0;
static mut id_ivar_time_zone_default15: ID = 0;
static mut sym_time_zone15: VALUE = QNIL;
static mut id_m_period_for_utc15: ID = 0;
static mut id_m_utc_total_offset15: ID = 0;
static mut id_m_abbreviation15: ID = 0;
static mut id_m_utc_p15: ID = 0;
static mut id_m_utc_offset15: ID = 0;
static mut id_m_civil15: ID = 0;
static mut id_m_strftime15: ID = 0;
static mut id_m_now15: ID = 0;
static mut id_m_time_now15: ID = 0;
static mut id_m_zone15: ID = 0;
static mut id_m_current15: ID = 0;
static mut id_m_tz_aref15: ID = 0;
static mut id_m_twz_minus15: ID = 0;

static mut BASE_TIME_NOW_EP: u64 = 0;
static mut TIME_NOW_STILL_C: bool = true;
static mut BASE_TZ_TIME_NOW_EP: u64 = 0;
static mut TZ_TIME_NOW_STILL_STOCK: bool = true;
static mut BASE_TIME_ZONE_EP: u64 = 0;
static mut TIME_ZONE_STILL_STOCK: bool = true;
static mut BASE_TIME_CURRENT_EP: u64 = 0;
static mut BASE_TZ_AREF_EP: u64 = 0;
static mut TZ_AREF_STILL_STOCK: bool = true;
static mut BASE_TWZ_MINUS_EP: u64 = 0;
static mut TWZ_CORE_READY: bool = false;
static mut TIME_CURRENT_READY: bool = false;

#[inline(always)]
unsafe fn rt_method_still_active(target: VALUE, id: ID, cached_ep: *mut u64) -> bool {
    let cur = rubun_epoch_for_id(id);
    if cur == *cached_ep {
        return true;
    }
    let e = rubun_mt_lookup(target, id);
    if !e.is_null() && (*e).overridden == 0 {
        *cached_ep = cur;
        return true;
    }
    false
}

#[inline(always)]
unsafe fn time_now_still_c() -> bool {
    let cur = rubun_epoch_for_id(id_m_now15);
    if cur == BASE_TIME_NOW_EP {
        return TIME_NOW_STILL_C;
    }
    // Stock CRuby Time.now is a C method (source_location == nil); travel_to/stubs define Ruby Time.now.
    let scls = rb_singleton_class(rb_cTime);
    let sym = id2sym(id_m_now15);
    let um = rb_funcallv(scls, id_m_inst_method15, 1, &sym);
    let loc = crate::rubun_raw_source_location(um);
    TIME_NOW_STILL_C = nil_p(loc);
    BASE_TIME_NOW_EP = cur;
    TIME_NOW_STILL_C
}

#[inline(always)]
unsafe fn tz_time_now_still_stock() -> bool {
    let cur = rubun_epoch_for_id(id_m_time_now15);
    if cur == BASE_TZ_TIME_NOW_EP {
        return TZ_TIME_NOW_STILL_STOCK;
    }
    TZ_TIME_NOW_STILL_STOCK = stock_method(c_ASTimeZone15, id_m_time_now15, b"/active_support/values/time_zone.rb");
    BASE_TZ_TIME_NOW_EP = cur;
    TZ_TIME_NOW_STILL_STOCK
}

#[inline(always)]
unsafe fn time_zone_still_stock() -> bool {
    let cur = rubun_epoch_for_id(id_m_zone15);
    if cur == BASE_TIME_ZONE_EP {
        return TIME_ZONE_STILL_STOCK;
    }
    TIME_ZONE_STILL_STOCK = stock_method(rb_singleton_class(rb_cTime), id_m_zone15, b"/active_support/core_ext/time/zones.rb");
    BASE_TIME_ZONE_EP = cur;
    TIME_ZONE_STILL_STOCK
}

#[inline(always)]
unsafe fn tz_aref_still_stock() -> bool {
    let cur = rubun_epoch_for_id(id_m_tz_aref15);
    if cur == BASE_TZ_AREF_EP {
        return TZ_AREF_STILL_STOCK;
    }
    TZ_AREF_STILL_STOCK = stock_method(rb_singleton_class(c_ASTimeZone15), id_m_tz_aref15, b"/active_support/values/time_zone.rb");
    BASE_TZ_AREF_EP = cur;
    TZ_AREF_STILL_STOCK
}

static mut id_orig_twz_xmlschema: ID = 0;
static mut id_orig_time_xmlschema: ID = 0;
static mut id_orig_twz_minus: ID = 0;
static mut id_orig_twz_to_i: ID = 0;
static mut id_orig_twz_to_f: ID = 0;
static mut id_orig_twz_in_time_zone: ID = 0;
static mut id_orig_twz_to_date: ID = 0;
static mut id_orig_time_current: ID = 0;
static mut id_orig_tz_now: ID = 0;

// 32-slot TZInfo period window cache keyed by ActiveSupport::TimeZone pointer + UTC sec window.
const TZ_WIN_CAP: usize = 32;

#[derive(Clone, Copy)]
struct TzWinEntry {
    const_epoch: u64,
    start_sec: i64,
    end_sec: i64,
    offset_sec: i32,
    is_utc: bool,
    valid: bool,
}

static mut TZ_WIN_CACHE: [TzWinEntry; TZ_WIN_CAP] = [TzWinEntry {
    const_epoch: 0,
    start_sec: 0,
    end_sec: 0,
    offset_sec: 0,
    is_utc: false,
    valid: false,
}; TZ_WIN_CAP];
static mut TZ_WIN_ROOTS: VALUE = QNIL; // 2 VALUEs/slot: [tz, period]

#[inline]
unsafe fn tz_win_lookup(tz: VALUE, utc_t: VALUE, utc_sec: i64) -> Option<(VALUE, i32, bool)> {
    if nil_p(c_ASTimeZone15) || special_const_p(tz) || rbasic_class(tz) != c_ASTimeZone15 {
        return None;
    }
    if nil_p(TZ_WIN_ROOTS) {
        TZ_WIN_ROOTS = rb_ary_new_capa((TZ_WIN_CAP * 2) as c_long);
        rb_ary_store(TZ_WIN_ROOTS, (TZ_WIN_CAP * 2 - 1) as c_long, QNIL);
        rubun_gc_pin(TZ_WIN_ROOTS);
    }
    let slot = (((tz as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 59) as usize;
    let e = &TZ_WIN_CACHE[slot];
    let ep = rubun_const_epoch;
    if e.valid
        && e.const_epoch == ep
        && rarray_aref(TZ_WIN_ROOTS, (slot * 2) as isize) == tz
        && utc_sec >= e.start_sec
        && utc_sec < e.end_sec
    {
        return Some((
            rarray_aref(TZ_WIN_ROOTS, (slot * 2 + 1) as isize),
            e.offset_sec,
            e.is_utc,
        ));
    }
    // Slow miss: ask tz.period_for_utc(utc_t) once and extract exact transition bounds.
    let period = rb_funcallv(tz, id_m_period_for_utc15, 1, &utc_t);
    if special_const_p(period) {
        return None;
    }
    let pcls = rbasic_class(period);
    let (start_sec, end_sec) = if !nil_p(c_TZOffsetPeriod15) && pcls == c_TZOffsetPeriod15 {
        (i64::MIN, i64::MAX)
    } else if !nil_p(c_TZTransPeriod15) && pcls == c_TZTransPeriod15 {
        let st = rb_attr_get(period, id_ivar_tz_start_tr);
        let et = rb_attr_get(period, id_ivar_tz_end_tr);
        let s = if nil_p(st) {
            i64::MIN
        } else if !special_const_p(st) && rbasic_class(st) == c_TZTransition15 {
            let v = rb_attr_get(st, id_ivar_tz_ts_val);
            if fixnum_p(v) { fix2long(v) as i64 } else { return None; }
        } else {
            return None;
        };
        let en = if nil_p(et) {
            i64::MAX
        } else if !special_const_p(et) && rbasic_class(et) == c_TZTransition15 {
            let v = rb_attr_get(et, id_ivar_tz_ts_val);
            if fixnum_p(v) { fix2long(v) as i64 } else { return None; }
        } else {
            return None;
        };
        (s, en)
    } else {
        return None;
    };
    let off_v = rb_funcallv(period, id_m_utc_total_offset15, 0, ptr::null());
    if !fixnum_p(off_v) {
        return None;
    }
    let off = fix2long(off_v) as i32;
    let abbr = rb_funcallv(period, id_m_abbreviation15, 0, ptr::null());
    let is_utc = exact_str_p(abbr)
        && rstring_len(abbr) == 3
        && {
            let b = std::slice::from_raw_parts(rstring_ptr(abbr), 3);
            b == b"UTC" || b == b"UCT"
        };
    if utc_sec >= start_sec && utc_sec < end_sec {
        rb_ary_store(TZ_WIN_ROOTS, (slot * 2) as c_long, tz);
        rb_ary_store(TZ_WIN_ROOTS, (slot * 2 + 1) as c_long, period);
        TZ_WIN_CACHE[slot] = TzWinEntry {
            const_epoch: ep,
            start_sec,
            end_sec,
            offset_sec: off,
            is_utc,
            valid: true,
        };
    }
    Some((period, off, is_utc))
}

// 32-slot cache for ActiveSupport::TimeZone[name_str] lookups (e.g. "America/Sao_Paulo", "UTC").
const TZ_NAME_CAP: usize = 32;
const TZ_NAME_MAX_LEN: usize = 48;

#[derive(Clone, Copy)]
struct TzNameEntry {
    const_epoch: u64,
    hash: u64,
    len: u8,
    valid: bool,
    bytes: [u8; TZ_NAME_MAX_LEN],
}

static mut TZ_NAME_CACHE: [TzNameEntry; TZ_NAME_CAP] = [TzNameEntry {
    const_epoch: 0,
    hash: 0,
    len: 0,
    valid: false,
    bytes: [0u8; TZ_NAME_MAX_LEN],
}; TZ_NAME_CAP];
static mut TZ_NAME_ROOTS: VALUE = QNIL; // 1 VALUE/slot: tz

#[inline]
unsafe fn tz_find_by_name_fast(name_str: VALUE) -> VALUE {
    if nil_p(c_ASTimeZone15) || !exact_str_p(name_str) || !tz_aref_still_stock() {
        return QUNDEF;
    }
    let len = rstring_len(name_str) as usize;
    if len == 0 || len > TZ_NAME_MAX_LEN {
        return QUNDEF;
    }
    if nil_p(TZ_NAME_ROOTS) {
        TZ_NAME_ROOTS = rb_ary_new_capa(TZ_NAME_CAP as c_long);
        rb_ary_store(TZ_NAME_ROOTS, (TZ_NAME_CAP - 1) as c_long, QNIL);
        rubun_gc_pin(TZ_NAME_ROOTS);
    }
    let bytes = std::slice::from_raw_parts(rstring_ptr(name_str), len);
    let h = fnv1a_bytes(0xcbf29ce484222325, bytes);
    let slot = (h as usize) & (TZ_NAME_CAP - 1);
    let ep = rubun_const_epoch;
    let e = &TZ_NAME_CACHE[slot];
    if e.valid
        && e.const_epoch == ep
        && e.hash == h
        && (e.len as usize) == len
        && &e.bytes[..len] == bytes
    {
        return rarray_aref(TZ_NAME_ROOTS, slot as isize);
    }
    let tz = rb_funcallv(c_ASTimeZone15, id_m_tz_aref15, 1, &name_str);
    if !special_const_p(tz) && rbasic_class(tz) == c_ASTimeZone15 {
        rb_ary_store(TZ_NAME_ROOTS, slot as c_long, tz);
        let ent = &mut TZ_NAME_CACHE[slot];
        ent.const_epoch = ep;
        ent.hash = h;
        ent.len = len as u8;
        ent.bytes[..len].copy_from_slice(bytes);
        ent.valid = true;
        return tz;
    }
    QUNDEF
}

#[inline(always)]
unsafe fn alloc_twz_fast(tz: VALUE, utc_t: VALUE, period: VALUE, is_utc: bool) -> VALUE {
    // Exact 5-ivar Ruby 4.0 shape order for ActiveSupport::TimeWithZone!
    static mut ivc_set_tz: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_set_time: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_set_utc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_set_period: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_set_is_utc: RubunIvarCache = RubunIvarCache::new();
    let twz = rb_obj_alloc(c_ASTimeWithZone15);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_set_tz), twz, id_ivar_twz15_tz, tz);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_set_time), twz, id_ivar_twz15_time, QNIL);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_set_utc), twz, id_ivar_twz15_utc, utc_t);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_set_period), twz, id_ivar_twz15_period, period);
    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_set_is_utc),
        twz,
        id_ivar_twz15_is_utc,
        if is_utc { QTRUE } else { QFALSE },
    );
    twz
}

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
                    static mut ivc_twz_tz: RubunIvarCache = RubunIvarCache::new();
                    let tz = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_twz_tz), self_val, id_ivar_twz15_tz);
                    if let Some((_per, off, _iu)) = tz_win_lookup(tz, utc_t, sec) {
                        if off % 60 == 0 {
                            let s = format_iso8601_str(sec, nsec, off, true, prec);
                            if s != QUNDEF {
                                return s;
                            }
                        }
                    }
                    let mut period = rb_attr_get(self_val, id_ivar_twz15_period);
                    if nil_p(period) {
                        if !special_const_p(tz) {
                            period = rb_funcallv(tz, id_m_period_for_utc15, 1, &utc_t);
                            rb_ivar_set(self_val, id_ivar_twz15_period, period);
                        }
                    }
                    if !special_const_p(period) {
                        let off_v = rb_funcallv(period, id_m_utc_total_offset15, 0, ptr::null());
                        if fixnum_p(off_v) {
                            let off = fix2long(off_v) as i32;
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

#[inline(always)]
unsafe fn twz_minus_core(self_val: VALUE, other: VALUE) -> VALUE {
    if !special_const_p(self_val)
        && rbasic_class(self_val) == c_ASTimeWithZone15
        && !special_const_p(other)
    {
        let ocls = rbasic_class(other);
        if ocls == c_ASTimeWithZone15 || ocls == rb_cTime {
            static mut ivc_sub_u1: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_sub_u2: RubunIvarCache = RubunIvarCache::new();
            let u1 = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sub_u1), self_val, id_ivar_twz15_utc);
            let u2 = if ocls == c_ASTimeWithZone15 {
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sub_u2), other, id_ivar_twz15_utc)
            } else {
                other
            };
            if !special_const_p(u1)
                && rbasic_class(u1) == rb_cTime
                && !special_const_p(u2)
                && rbasic_class(u2) == rb_cTime
            {
                let mut s1: i64 = 0;
                let mut ns1: i64 = 0;
                let mut s2: i64 = 0;
                let mut ns2: i64 = 0;
                rubun_shim_time_timespec(u1, &mut s1, &mut ns1);
                rubun_shim_time_timespec(u2, &mut s2, &mut ns2);
                let ds = s1.wrapping_sub(s2);
                if ds.abs() < (1i64 << 45) {
                    let diff = (ds as f64) + ((ns1 - ns2) as f64) / 1_000_000_000.0;
                    return rb_float_new(diff);
                }
            }
        }
    }
    QUNDEF
}

pub(crate) unsafe fn rubun_twz_minus_inline(a: VALUE, b: VALUE) -> VALUE {
    if !TWZ_CORE_READY
        || !rt_method_still_active(c_ASTimeWithZone15, id_m_twz_minus15, ptr::addr_of_mut!(BASE_TWZ_MINUS_EP))
    {
        return QUNDEF;
    }
    twz_minus_core(a, b)
}

unsafe extern "C" fn rubun_twz_minus(self_val: VALUE, other: VALUE) -> VALUE {
    let v = twz_minus_core(self_val, other);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_orig_twz_minus, 1, &other)
}

unsafe extern "C" fn rubun_twz_to_i(self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) == c_ASTimeWithZone15 {
        static mut ivc_toi_u: RubunIvarCache = RubunIvarCache::new();
        let u = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_toi_u), self_val, id_ivar_twz15_utc);
        if !special_const_p(u) && rbasic_class(u) == rb_cTime {
            let mut sec: i64 = 0;
            let mut nsec: i64 = 0;
            rubun_shim_time_timespec(u, &mut sec, &mut nsec);
            if fixable(sec) {
                return long2fix(sec);
            }
        }
    }
    rb_funcallv(self_val, id_orig_twz_to_i, 0, ptr::null())
}

unsafe extern "C" fn rubun_twz_to_f(self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) == c_ASTimeWithZone15 {
        static mut ivc_tof_u: RubunIvarCache = RubunIvarCache::new();
        let u = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_tof_u), self_val, id_ivar_twz15_utc);
        if !special_const_p(u) && rbasic_class(u) == rb_cTime {
            let mut sec: i64 = 0;
            let mut nsec: i64 = 0;
            rubun_shim_time_timespec(u, &mut sec, &mut nsec);
            if sec.abs() < (1i64 << 45) {
                return rb_float_new((sec as f64) + (nsec as f64) / 1_000_000_000.0);
            }
        }
    }
    rb_funcallv(self_val, id_orig_twz_to_f, 0, ptr::null())
}

#[inline(always)]
unsafe fn current_time_zone_fast() -> VALUE {
    if !time_zone_still_stock() {
        return QUNDEF;
    }
    let mut tz = crate::rails_rt::rubun_ies_lookup_key(sym_time_zone15);
    if tz == QUNDEF {
        return QUNDEF;
    }
    if nil_p(tz) {
        tz = rb_attr_get(rb_cTime, id_ivar_time_zone_default15);
    }
    tz
}

unsafe extern "C" fn rubun_twz_in_time_zone(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc <= 1 && rbasic_class(self_val) == c_ASTimeWithZone15 && !nil_p(c_ASTimeZone15) {
        let tz = if argc == 0 {
            current_time_zone_fast()
        } else {
            let arg = *argv;
            if !special_const_p(arg) && rbasic_class(arg) == c_ASTimeZone15 {
                arg
            } else if exact_str_p(arg) {
                tz_find_by_name_fast(arg)
            } else {
                QUNDEF
            }
        };
        if tz != QUNDEF && !special_const_p(tz) && rbasic_class(tz) == c_ASTimeZone15 {
            static mut ivc_itz_tz: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_itz_u: RubunIvarCache = RubunIvarCache::new();
            let cur_tz = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_itz_tz), self_val, id_ivar_twz15_tz);
            if tz == cur_tz {
                return self_val;
            }
            let utc_t = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_itz_u), self_val, id_ivar_twz15_utc);
            if !special_const_p(utc_t) && rbasic_class(utc_t) == rb_cTime {
                let mut sec: i64 = 0;
                let mut nsec: i64 = 0;
                rubun_shim_time_timespec(utc_t, &mut sec, &mut nsec);
                if let Some((period, _off, is_utc)) = tz_win_lookup(tz, utc_t, sec) {
                    return alloc_twz_fast(tz, utc_t, period, is_utc);
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_twz_in_time_zone, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_twz_to_date(self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) == c_ASTimeWithZone15 && !nil_p(c_Date15) {
        static mut ivc_td_u: RubunIvarCache = RubunIvarCache::new();
        static mut ivc_td_iu: RubunIvarCache = RubunIvarCache::new();
        static mut ivc_td_tz: RubunIvarCache = RubunIvarCache::new();
        let utc_t = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_td_u), self_val, id_ivar_twz15_utc);
        if !special_const_p(utc_t) && rbasic_class(utc_t) == rb_cTime {
            let mut sec: i64 = 0;
            let mut nsec: i64 = 0;
            rubun_shim_time_timespec(utc_t, &mut sec, &mut nsec);
            let is_utc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_td_iu), self_val, id_ivar_twz15_is_utc);
            let off_opt = if is_utc == QTRUE {
                Some(0i32)
            } else {
                let tz = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_td_tz), self_val, id_ivar_twz15_tz);
                tz_win_lookup(tz, utc_t, sec).map(|(_, off, _)| off)
            };
            if let Some(off) = off_opt {
                let days = (sec + off as i64).div_euclid(86400);
                let (year, mon, day) = civil_from_days(days);
                if (1..=9999).contains(&year) {
                    let args = [int2fix(year), int2fix(mon as i64), int2fix(day as i64)];
                    return rb_funcallv(c_Date15, id_m_civil15, 3, args.as_ptr());
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_twz_to_date, 0, ptr::null())
}

#[inline(always)]
unsafe fn tz_now_core(tz: VALUE) -> VALUE {
    if !time_now_still_c() || !tz_time_now_still_stock() {
        return QUNDEF;
    }
    if special_const_p(tz) || rbasic_class(tz) != c_ASTimeZone15 {
        return QUNDEF;
    }
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) != 0 {
        return QUNDEF;
    }
    let utc_t = rb_time_timespec_new(&ts, c_int::MAX - 1);
    if let Some((period, _off, is_utc)) = tz_win_lookup(tz, utc_t, ts.tv_sec as i64) {
        return alloc_twz_fast(tz, utc_t, period, is_utc);
    }
    QUNDEF
}

pub(crate) unsafe fn rubun_time_current_inline() -> VALUE {
    if !TIME_CURRENT_READY
        || !rt_method_still_active(
            rb_singleton_class(rb_cTime),
            id_m_current15,
            ptr::addr_of_mut!(BASE_TIME_CURRENT_EP),
        )
    {
        return QUNDEF;
    }
    let tz = current_time_zone_fast();
    if tz != QUNDEF && !nil_p(tz) {
        return tz_now_core(tz);
    }
    QUNDEF
}

unsafe extern "C" fn rubun_time_current(self_val: VALUE) -> VALUE {
    if self_val == rb_cTime {
        let tz = current_time_zone_fast();
        if tz != QUNDEF && !nil_p(tz) {
            let v = tz_now_core(tz);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(self_val, id_orig_time_current, 0, ptr::null())
}

unsafe extern "C" fn rubun_tz_now(self_val: VALUE) -> VALUE {
    let v = tz_now_core(self_val);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_orig_tz_now, 0, ptr::null())
}

/* ============================================================================
 * 3c. I18n::Base#localize/#l & ActionView::Helpers::TranslationHelper#localize/#l
 * ============================================================================ */

static mut sym_i18n_format15: VALUE = QNIL;
static mut id_cvar_enforce_avail15: ID = 0;
static mut id_cvar_avail_set15: ID = 0;
static mut id_m_i18n_localize15: ID = 0;
static mut BASE_I18N_LOCALIZE_EP: u64 = 0;
static mut id_orig_i18n_localize: ID = 0;
static mut id_orig_av_localize: ID = 0;
static mut I18N_LOC_READY: bool = false;

// GC-pinned 2-element Array [@@available_locales_set, symbol_locale] for compaction-safe cache
static mut I18N_AVAIL_ROOT: VALUE = QNIL;

#[inline(always)]
unsafe fn i18n_locale_allowed_fast(locale: VALUE) -> bool {
    if locale == QFALSE || nil_p(locale) || nil_p(c_I18nConfig15) {
        return false;
    }
    if rb_cvar_defined(c_I18nConfig15, id_cvar_enforce_avail15) == QFALSE {
        return false;
    }
    if !rtest(rb_cvar_get(c_I18nConfig15, id_cvar_enforce_avail15)) {
        return true;
    }
    if rb_cvar_defined(c_I18nConfig15, id_cvar_avail_set15) == QFALSE {
        return false;
    }
    let aset = rb_cvar_get(c_I18nConfig15, id_cvar_avail_set15);
    if special_const_p(aset) {
        return false;
    }
    if nil_p(I18N_AVAIL_ROOT) {
        I18N_AVAIL_ROOT = rb_ary_new_capa(2);
        rb_ary_store(I18N_AVAIL_ROOT, 0, QNIL);
        rb_ary_store(I18N_AVAIL_ROOT, 1, QNIL);
        rubun_gc_pin(I18N_AVAIL_ROOT);
    }
    if symbol_p(locale)
        && rarray_aref(I18N_AVAIL_ROOT, 0) == aset
        && rarray_aref(I18N_AVAIL_ROOT, 1) == locale
    {
        return true;
    }
    if rtest(rb_funcallv(aset, id_m_include_p15, 1, &locale)) {
        if symbol_p(locale) {
            rb_ary_store(I18N_AVAIL_ROOT, 0, aset);
            rb_ary_store(I18N_AVAIL_ROOT, 1, locale);
        }
        return true;
    }
    false
}

struct I18nLocKw {
    ok: bool,
    fmt: VALUE,
    locale: VALUE,
}

unsafe extern "C" fn i18n_loc_kw_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let st = &mut *(arg as *mut I18nLocKw);
    if k == sym_i18n_format15 {
        st.fmt = v;
        ST_CONTINUE
    } else if k == sym_i18n_locale {
        st.locale = v;
        ST_CONTINUE
    } else {
        st.ok = false;
        ST_STOP
    }
}

#[inline(always)]
fn fmt_is_pure_numeric_strftime(b: &[u8]) -> bool {
    let n = b.len();
    if n == 0 || n > 64 {
        return false;
    }
    let mut i = 0usize;
    while i < n {
        if b[i] == b'%' {
            if i + 1 >= n {
                return false;
            }
            match b[i + 1] {
                b'Y' | b'y' | b'm' | b'd' | b'H' | b'M' | b'S' | b'%' => {
                    i += 2;
                }
                _ => return false,
            }
        } else {
            i += 1;
        }
    }
    true
}

#[inline]
unsafe fn format_twz_numeric_strftime(
    twz: VALUE,
    fmt_bytes: &[u8],
) -> VALUE {
    static mut ivc_loc_u: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_loc_iu: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_loc_tz: RubunIvarCache = RubunIvarCache::new();
    let utc_t = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_loc_u), twz, id_ivar_twz15_utc);
    if special_const_p(utc_t) || rbasic_class(utc_t) != rb_cTime {
        return QUNDEF;
    }
    let mut sec: i64 = 0;
    let mut nsec: i64 = 0;
    rubun_shim_time_timespec(utc_t, &mut sec, &mut nsec);
    let is_utc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_loc_iu), twz, id_ivar_twz15_is_utc);
    let off = if is_utc == QTRUE {
        0i32
    } else {
        let tz = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_loc_tz), twz, id_ivar_twz15_tz);
        match tz_win_lookup(tz, utc_t, sec) {
            Some((_, o, _)) => o,
            None => return QUNDEF,
        }
    };
    let local_sec = sec + (off as i64);
    let days = local_sec.div_euclid(86400);
    let rem = local_sec.rem_euclid(86400) as u32;
    let (year, mon, day) = civil_from_days(days);
    if !(0..=9999).contains(&year) {
        return QUNDEF;
    }
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sc = rem % 60;

    let mut out = [0u8; 128];
    let mut pos = 0usize;
    let n = fmt_bytes.len();
    let mut i = 0usize;
    while i < n {
        if fmt_bytes[i] == b'%' {
            let c = fmt_bytes[i + 1];
            i += 2;
            match c {
                b'Y' => {
                    if pos + 4 > out.len() { return QUNDEF; }
                    put_4d(&mut out, pos, year as u32);
                    pos += 4;
                }
                b'y' => {
                    if pos + 2 > out.len() { return QUNDEF; }
                    put_2d(&mut out, pos, (year as u32) % 100);
                    pos += 2;
                }
                b'm' => {
                    if pos + 2 > out.len() { return QUNDEF; }
                    put_2d(&mut out, pos, mon);
                    pos += 2;
                }
                b'd' => {
                    if pos + 2 > out.len() { return QUNDEF; }
                    put_2d(&mut out, pos, day);
                    pos += 2;
                }
                b'H' => {
                    if pos + 2 > out.len() { return QUNDEF; }
                    put_2d(&mut out, pos, hour);
                    pos += 2;
                }
                b'M' => {
                    if pos + 2 > out.len() { return QUNDEF; }
                    put_2d(&mut out, pos, min);
                    pos += 2;
                }
                b'S' => {
                    if pos + 2 > out.len() { return QUNDEF; }
                    put_2d(&mut out, pos, sc);
                    pos += 2;
                }
                b'%' => {
                    if pos + 1 > out.len() { return QUNDEF; }
                    out[pos] = b'%';
                    pos += 1;
                }
                _ => return QUNDEF,
            }
        } else {
            if pos + 1 > out.len() { return QUNDEF; }
            out[pos] = fmt_bytes[i];
            pos += 1;
            i += 1;
        }
    }
    rb_utf8_str_new(out.as_ptr() as *const c_char, pos as c_long)
}

#[inline]
unsafe fn i18n_localize_fast(argc: c_int, argv: *mut VALUE) -> VALUE {
    if !I18N_LOC_READY || argc != 2 || rb_keyword_given_p() == 0 {
        return QUNDEF;
    }
    let obj = *argv;
    let kw = *argv.add(1);
    if special_const_p(obj) || !exact_hash_p(kw) || rhash_size(kw) == 0 || rhash_size(kw) > 2 {
        return QUNDEF;
    }
    let mut kws = I18nLocKw {
        ok: true,
        fmt: QNIL,
        locale: QNIL,
    };
    rb_hash_foreach(kw, i18n_loc_kw_cb, &mut kws as *mut I18nLocKw as VALUE);
    if !kws.ok || !exact_str_p(kws.fmt) {
        return QUNDEF;
    }
    let fbytes = std::slice::from_raw_parts(rstring_ptr(kws.fmt), rstring_len(kws.fmt) as usize);
    if !fmt_is_pure_numeric_strftime(fbytes) {
        return QUNDEF;
    }
    let locale = if !nil_p(kws.locale) { kws.locale } else { i18n_locale_fast() };
    let backend = i18n_backend_fast();
    if special_const_p(backend)
        || rbasic_class(backend) != c_I18nSimple15
        || !i18n_locale_allowed_fast(locale)
    {
        return QUNDEF;
    }
    let ocls = rbasic_class(obj);
    if !nil_p(c_ASTimeWithZone15) && ocls == c_ASTimeWithZone15 {
        let enc = rb_enc_get_index(kws.fmt);
        if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() {
            return format_twz_numeric_strftime(obj, fbytes);
        }
        return QUNDEF;
    }
    if (!nil_p(c_Date15) && ocls == c_Date15) || ocls == rb_cTime {
        return rb_funcallv(obj, id_m_strftime15, 1, &kws.fmt);
    }
    QUNDEF
}

unsafe extern "C" fn rubun_i18n_localize(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if self_val == m_I18n15 {
        let v = i18n_localize_fast(argc, argv);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_i18n_localize,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_av_localize(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rt_method_still_active(m_I18nBase15, id_m_i18n_localize15, ptr::addr_of_mut!(BASE_I18N_LOCALIZE_EP)) {
        let v = i18n_localize_fast(argc, argv);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_av_localize,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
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
    valid: bool,
}

static mut TZ_PERIOD_CACHE: [TzPeriodSlot; TZ_CACHE_CAP] = [TzPeriodSlot {
    start_ts: 0,
    end_ts: 0,
    utc_total_offset: 0,
    has_start: false,
    has_end: false,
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

const AA15_CAP: usize = 128;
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

const HA15_CAP: usize = 128;
static mut HA15_STATE: [(u64, bool); HA15_CAP] = [(u64::MAX, false); HA15_CAP];
static mut HA15_ROOTS: VALUE = QNIL;

#[inline(always)]
fn cls_slot128(cls: VALUE) -> usize {
    let x = cls as usize;
    ((x >> 4) ^ (x >> 11)) & 127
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
    let slot = cls_slot128(cls);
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
    let slot = cls_slot128(cls);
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

const REFL_CACHE_CAP: usize = 128;
static mut REFL_CACHE_EPOCHS: [u64; REFL_CACHE_CAP] = [u64::MAX; REFL_CACHE_CAP];
// GC-pinned Ruby Array: 2 VALUEs per slot [model_cls, refls_hash]
static mut REFL_CACHE_ROOTS: VALUE = QNIL;

static mut m_ARAssociations15: VALUE = QNIL;
static mut m_ARReflectionCM15: VALUE = QNIL;
static mut c_ARBelongsToRefl15: VALUE = QNIL;
static mut c_ARHasOneRefl15: VALUE = QNIL;
static mut c_ARHasManyRefl15: VALUE = QNIL;
static mut c_ARHabtmRefl15: VALUE = QNIL;
static mut c_ARThroughRefl15: VALUE = QNIL;
static mut c_ARSingularAssoc15: VALUE = QNIL;
static mut c_ARCollectionAssoc15: VALUE = QNIL;
static mut c_ARBelongsToAssoc15: VALUE = QNIL;
static mut c_ARHasOneAssoc15: VALUE = QNIL;
static mut c_ARHasManyAssoc15: VALUE = QNIL;
static mut c_ARHasManyThroughAssoc15: VALUE = QNIL;
static mut c_PreloaderBranch15: VALUE = QNIL;
static mut c_Set15: VALUE = QNIL;
static mut AR_ASSOC_WRAPPED15: bool = false;
static mut DEP_GUARD_WRAPPED15: bool = false;
static mut id_m_through_refl15: ID = 0;
static mut id_m_belongs_to_p15: ID = 0;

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
    if nil_p(c_ARThroughRefl15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Reflection::ThroughReflection".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARThroughRefl15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARSingularAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::SingularAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARSingularAssoc15 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARCollectionAssoc15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::CollectionAssociation".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARCollectionAssoc15 = v; rubun_gc_pin(v); }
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
    let slot = cls_slot128(model_cls);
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
 * 12. Wave 15.10 Hotpaths:
 *     - ActiveRecord::Associations::Builder::Association.define_readers (1-call C reader!)
 *     - ActiveRecord::Associations::Preloader::Association#derive_key
 *     - ActiveRecord::Relation::WhereClause.empty
 *     - ActiveRecord::ConnectionHandling#connection_specification_name
 *     - ActiveRecord::Core#hash
 * ============================================================================ */

static mut c_ARCollectionProxy15: VALUE = QNIL;
static mut c_ARHabtmAssoc15: VALUE = QNIL;
static mut c_ARWhereClauseEmpty15: VALUE = QNIL;
static mut v_WhereClauseEmpty15: VALUE = QNIL;
static mut fstr_ar_base_name15: VALUE = QNIL;
static mut fstr_id15: VALUE = QNIL;
static mut m_ARPrimaryKey15: VALUE = QNIL;

static mut id_m_association15: ID = 0;
static mut id_m_dep_guard15: ID = 0;
static mut id_m_reader15: ID = 0;
static mut id_m_reset_scope15: ID = 0;
static mut id_m_primary_key15: ID = 0;
static mut id_m_id15: ID = 0;
static mut id_ivar_assoc_proxy15: ID = 0;
static mut id_ivar_cp_offsets15: ID = 0;
static mut id_ivar_cp_take15: ID = 0;
static mut id_ivar_cp_scope15: ID = 0;
static mut id_ivar_key_conv_req15: ID = 0;
static mut id_ivar_conn_spec_name15: ID = 0;

static mut id_orig_builder_define_readers: ID = 0;
static mut id_orig_preloader_derive_key: ID = 0;
static mut id_orig_wc_empty: ID = 0;
static mut id_orig_conn_spec_name: ID = 0;
static mut id_orig_ar_core_hash: ID = 0;

const AR_READER_CAP: usize = 128;
static mut AR_READER_STATE: [(u64, bool); AR_READER_CAP] = [(u64::MAX, false); AR_READER_CAP];
static mut AR_READER_ROOTS: VALUE = QNIL;

const HMT_REFL_CAP: usize = 64;
static mut HMT_REFL_STATE: [(u64, bool); HMT_REFL_CAP] = [(u64::MAX, false); HMT_REFL_CAP];
static mut HMT_REFL_ROOTS: VALUE = QNIL;

const CP15_CAP: usize = 128;
static mut CP15_STATE: [(u64, bool); CP15_CAP] = [(u64::MAX, false); CP15_CAP];
static mut CP15_ROOTS: VALUE = QNIL;

const PK15_CAP: usize = 128;
static mut PK15_STATE: [(u64, bool); PK15_CAP] = [(u64::MAX, false); PK15_CAP];
static mut PK15_ROOTS: VALUE = QNIL;

#[inline]
unsafe fn assoc_reader_guard_ep() -> u64 {
    rubun_mixin_epoch
        .wrapping_add(rubun_epoch_for_id(id_m_association15))
        .wrapping_add(rubun_epoch_for_id(id_m_dep_guard15))
        .wrapping_add(rubun_epoch_for_id(id_m_reader15))
}

unsafe fn method_stock_or_c_wrapper(mod_v: VALUE, mid: ID, suffix: &[u8], wrapped: bool) -> bool {
    if stock_method(mod_v, mid, suffix) {
        return true;
    }
    if wrapped {
        let sym = id2sym(mid);
        let um = rb_funcallv(mod_v, id_m_inst_method15, 1, &sym);
        return nil_p(crate::rubun_raw_source_location(um));
    }
    false
}

#[inline]
unsafe fn assoc_reader_model_stock(cls: VALUE) -> bool {
    if nil_p(m_ARAssociations15) || nil_p(AR_READER_ROOTS) {
        return false;
    }
    let ep = assoc_reader_guard_ep();
    let slot = cls_slot128(cls);
    if AR_READER_STATE[slot].0 == ep && rarray_aref(AR_READER_ROOTS, slot as isize) == cls {
        return AR_READER_STATE[slot].1;
    }
    ensure_assoc_classes_resolved();
    let mut ok = method_owner_eq(cls, id_m_association15, m_ARAssociations15)
        && method_owner_eq(cls, id_m_dep_guard15, m_ARAssociations15)
        && method_stock_or_c_wrapper(
            m_ARAssociations15,
            id_m_association15,
            b"/active_record/associations.rb",
            AR_ASSOC_WRAPPED15,
        )
        && method_stock_or_c_wrapper(
            m_ARAssociations15,
            id_m_dep_guard15,
            b"/active_record/associations.rb",
            DEP_GUARD_WRAPPED15,
        );
    if ok && !nil_p(c_ARSingularAssoc15) {
        ok = stock_method(
            c_ARSingularAssoc15,
            id_m_reader15,
            b"/active_record/associations/singular_association.rb",
        );
        if ok && !nil_p(c_ARBelongsToAssoc15) {
            ok = method_owner_eq(c_ARBelongsToAssoc15, id_m_reader15, c_ARSingularAssoc15);
        }
        if ok && !nil_p(c_ARHasOneAssoc15) {
            ok = method_owner_eq(c_ARHasOneAssoc15, id_m_reader15, c_ARSingularAssoc15);
        }
    }
    if ok && !nil_p(c_ARCollectionAssoc15) {
        ok = stock_method(
            c_ARCollectionAssoc15,
            id_m_reader15,
            b"/active_record/associations/collection_association.rb",
        );
        if ok && !nil_p(c_ARHasManyAssoc15) {
            ok = method_owner_eq(c_ARHasManyAssoc15, id_m_reader15, c_ARCollectionAssoc15);
        }
        if ok && !nil_p(c_ARHabtmAssoc15) {
            ok = method_owner_eq(c_ARHabtmAssoc15, id_m_reader15, c_ARCollectionAssoc15);
        }
        if ok && !nil_p(c_ARHasManyThroughAssoc15) {
            ok = method_owner_eq(c_ARHasManyThroughAssoc15, id_m_reader15, c_ARCollectionAssoc15);
        }
    }
    rb_ary_store(AR_READER_ROOTS, slot as c_long, cls);
    AR_READER_STATE[slot] = (ep, ok);
    ok
}

#[inline]
unsafe fn through_refl_non_belongs_to(refl: VALUE) -> bool {
    if special_const_p(refl) || nil_p(c_ARThroughRefl15) || rbasic_class(refl) != c_ARThroughRefl15 {
        return false;
    }
    if nil_p(HMT_REFL_ROOTS) {
        HMT_REFL_ROOTS = rb_ary_new_capa(HMT_REFL_CAP as c_long);
        rb_ary_store(HMT_REFL_ROOTS, (HMT_REFL_CAP - 1) as c_long, QNIL);
        rubun_gc_pin(HMT_REFL_ROOTS);
    }
    let ep = rubun_const_epoch.wrapping_add(rubun_mixin_epoch);
    let slot = ((((refl as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 58) as usize;
    if HMT_REFL_STATE[slot].0 == ep && rarray_aref(HMT_REFL_ROOTS, slot as isize) == refl {
        return HMT_REFL_STATE[slot].1;
    }
    let tr = rb_funcallv(refl, id_m_through_refl15, 0, ptr::null());
    let dep = rb_funcallv(refl, rb_intern(c"deprecated?".as_ptr()), 0, ptr::null());
    let kls = rb_funcallv(refl, rb_intern(c"klass".as_ptr()), 0, ptr::null());
    let ok = !special_const_p(tr)
        && !rtest(rb_funcallv(tr, id_m_belongs_to_p15, 0, ptr::null()))
        && !rtest(dep)
        && !nil_p(kls);
    rb_ary_store(HMT_REFL_ROOTS, slot as c_long, refl);
    HMT_REFL_STATE[slot] = (ep, ok);
    ok
}

unsafe fn cp15_reset_scope_stock(cls: VALUE) -> bool {
    if nil_p(c_ARCollectionProxy15) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Associations::CollectionProxy".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_ARCollectionProxy15 = v;
            rubun_gc_pin(v);
        } else {
            return false;
        }
    }
    let ep = rubun_mixin_epoch.wrapping_add(rubun_epoch_for_id(id_m_reset_scope15));
    let slot = cls_slot128(cls);
    if CP15_STATE[slot].0 == ep && rarray_aref(CP15_ROOTS, slot as isize) == cls {
        return CP15_STATE[slot].1;
    }
    let ok = method_owner_eq(cls, id_m_reset_scope15, c_ARCollectionProxy15);
    rb_ary_store(CP15_ROOTS, slot as c_long, cls);
    CP15_STATE[slot] = (ep, ok);
    ok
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
                static mut ivc_ar_refl: RubunIvarCache = RubunIvarCache::new();
                static mut ivc_ar_dep: RubunIvarCache = RubunIvarCache::new();
                static mut ivc_ar_cls: RubunIvarCache = RubunIvarCache::new();
                let refl = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_refl), assoc, id_ivar_assoc_refl15);
                if !special_const_p(refl) {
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
                    static mut ivc_ar_loaded: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ar_stale: RubunIvarCache = RubunIvarCache::new();
                    static mut ivc_ar_target: RubunIvarCache = RubunIvarCache::new();
                    if !nil_p(c_ARHasManyThroughAssoc15) && acls == c_ARHasManyThroughAssoc15 {
                        if through_refl_non_belongs_to(refl) {
                            static mut ivc_ar_hmt_proxy: RubunIvarCache = RubunIvarCache::new();
                            let proxy = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_hmt_proxy), assoc, id_ivar_assoc_proxy15);
                            if !special_const_p(proxy)
                                && nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_stale), assoc, id_ivar_assoc_stale15))
                                && cp15_reset_scope_stock(rbasic_class(proxy))
                            {
                                static mut ivc_cp_off: RubunIvarCache = RubunIvarCache::new();
                                static mut ivc_cp_tak: RubunIvarCache = RubunIvarCache::new();
                                static mut ivc_cp_scp: RubunIvarCache = RubunIvarCache::new();
                                rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_cp_off), proxy, id_ivar_cp_offsets15, QNIL);
                                rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_cp_tak), proxy, id_ivar_cp_take15, QNIL);
                                rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_cp_scp), proxy, id_ivar_cp_scope15, QNIL);
                                return proxy;
                            }
                        }
                    } else if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_dep), refl, id_ivar_refl_deprecated15) == QFALSE
                        && !nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_cls), refl, id_ivar_refl_klass15))
                    {
                        if !nil_p(c_ARBelongsToAssoc15) && acls == c_ARBelongsToAssoc15 {
                            if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_loaded), assoc, id_ivar_assoc_loaded15) == QTRUE {
                                let fk = rb_attr_get(refl, id_ivar_refl_fk15);
                                if exact_str_p(fk) {
                                    let las = rb_attr_get(self_val, id_ivar_ar_attrs15);
                                    let cur = rubun_lazy_attr_fetch_value_fast(las, fk);
                                    if cur != QUNDEF {
                                        let stale = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_stale), assoc, id_ivar_assoc_stale15);
                                        if cur == stale
                                            || (exact_str_p(cur)
                                                && exact_str_p(stale)
                                                && rb_str_equal(cur, stale) == QTRUE)
                                        {
                                            return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_target), assoc, id_ivar_assoc_target15);
                                        }
                                    }
                                }
                            }
                        } else if !nil_p(c_ARHasOneAssoc15) && acls == c_ARHasOneAssoc15 {
                            if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_loaded), assoc, id_ivar_assoc_loaded15) == QTRUE
                                && nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_stale), assoc, id_ivar_assoc_stale15))
                            {
                                return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_target), assoc, id_ivar_assoc_target15);
                            }
                        } else if (!nil_p(c_ARHasManyAssoc15) && acls == c_ARHasManyAssoc15)
                            || (!nil_p(c_ARHabtmAssoc15) && acls == c_ARHabtmAssoc15)
                        {
                            static mut ivc_ar_proxy: RubunIvarCache = RubunIvarCache::new();
                            let proxy = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_proxy), assoc, id_ivar_assoc_proxy15);
                            if !special_const_p(proxy)
                                && nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ar_stale), assoc, id_ivar_assoc_stale15))
                                && cp15_reset_scope_stock(rbasic_class(proxy))
                            {
                                static mut ivc_cp_off: RubunIvarCache = RubunIvarCache::new();
                                static mut ivc_cp_tak: RubunIvarCache = RubunIvarCache::new();
                                static mut ivc_cp_scp: RubunIvarCache = RubunIvarCache::new();
                                rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_cp_off), proxy, id_ivar_cp_offsets15, QNIL);
                                rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_cp_tak), proxy, id_ivar_cp_take15, QNIL);
                                rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_cp_scp), proxy, id_ivar_cp_scope15, QNIL);
                                return proxy;
                            }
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
    let slot = cls_slot128(cls);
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
 * 13. ActiveRecord::Associations::CollectionProxy — Loaded HasMany Fastpaths
 * ============================================================================ */

static mut id_ivar_cp_assoc15: ID = 0;
static mut id_m_load_target15: ID = 0;
static mut id_m_each15: ID = 0;
static mut id_m_map15: ID = 0;
static mut CP_LOAD_TARGET_BASE_EP: u64 = 0;

static mut id_orig_cp_records: ID = 0;
static mut id_orig_cp_load_target: ID = 0;
static mut id_orig_cp_size: ID = 0;
static mut id_orig_cp_length: ID = 0;
static mut id_orig_cp_empty_p: ID = 0;
static mut id_orig_cp_any_p: ID = 0;
static mut id_orig_cp_to_ary: ID = 0;
static mut id_orig_cp_to_a: ID = 0;
static mut id_orig_cp_each: ID = 0;
static mut id_orig_cp_map: ID = 0;
static mut id_orig_cp_collect: ID = 0;

#[inline(always)]
unsafe fn cp_loaded_hm_target(self_val: VALUE) -> VALUE {
    if special_const_p(self_val)
        || !rt_method_still_active(
            c_ARCollectionProxy15,
            id_m_load_target15,
            ptr::addr_of_mut!(CP_LOAD_TARGET_BASE_EP),
        )
    {
        return QUNDEF;
    }
    if nil_p(c_ARHasManyAssoc15) || nil_p(c_ARHasManyThroughAssoc15) {
        ensure_assoc_classes_resolved();
    }
    static mut ivc_cp_none: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_cp_assoc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_hm_loaded: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_hm_target: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_hm_stale: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_hm_refl: RubunIvarCache = RubunIvarCache::new();
    if rtest(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cp_none), self_val, id_ivar_rel_none)) {
        return QUNDEF;
    }
    let assoc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cp_assoc), self_val, id_ivar_cp_assoc15);
    if !special_const_p(assoc) {
        let acls = rbasic_class(assoc);
        let eligible = (!nil_p(c_ARHasManyAssoc15) && acls == c_ARHasManyAssoc15)
            || (!nil_p(c_ARHasManyThroughAssoc15)
                && acls == c_ARHasManyThroughAssoc15
                && nil_p(rubun_ivar_get_ic(
                    ptr::addr_of_mut!(ivc_hm_stale),
                    assoc,
                    id_ivar_assoc_stale15,
                ))
                && through_refl_non_belongs_to(rubun_ivar_get_ic(
                    ptr::addr_of_mut!(ivc_hm_refl),
                    assoc,
                    id_ivar_assoc_refl15,
                )));
        if eligible
            && rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hm_loaded), assoc, id_ivar_assoc_loaded15)
                == QTRUE
        {
            let target =
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hm_target), assoc, id_ivar_assoc_target15);
            if exact_ary_p(target) {
                return target;
            }
        }
    }
    QUNDEF
}

unsafe extern "C" fn rubun_cp_records(self_val: VALUE) -> VALUE {
    let t = cp_loaded_hm_target(self_val);
    if t != QUNDEF {
        return t;
    }
    rb_funcallv(self_val, id_orig_cp_records, 0, ptr::null())
}

unsafe extern "C" fn rubun_cp_load_target(self_val: VALUE) -> VALUE {
    let t = cp_loaded_hm_target(self_val);
    if t != QUNDEF {
        return t;
    }
    rb_funcallv(self_val, id_orig_cp_load_target, 0, ptr::null())
}

unsafe extern "C" fn rubun_cp_size(self_val: VALUE) -> VALUE {
    let t = cp_loaded_hm_target(self_val);
    if t != QUNDEF {
        return long2fix(rarray_len(t) as i64);
    }
    rb_funcallv(self_val, id_orig_cp_size, 0, ptr::null())
}

unsafe extern "C" fn rubun_cp_length(self_val: VALUE) -> VALUE {
    let t = cp_loaded_hm_target(self_val);
    if t != QUNDEF {
        return long2fix(rarray_len(t) as i64);
    }
    rb_funcallv(self_val, id_orig_cp_length, 0, ptr::null())
}

unsafe extern "C" fn rubun_cp_empty_p(self_val: VALUE) -> VALUE {
    let t = cp_loaded_hm_target(self_val);
    if t != QUNDEF {
        return if rarray_len(t) == 0 { QTRUE } else { QFALSE };
    }
    rb_funcallv(self_val, id_orig_cp_empty_p, 0, ptr::null())
}

#[inline]
unsafe fn rubun_cp_any_p_core(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
    has_block: bool,
) -> VALUE {
    if argc == 0 && !has_block {
        let t = cp_loaded_hm_target(self_val);
        if t != QUNDEF {
            return if rarray_len(t) > 0 { QTRUE } else { QFALSE };
        }
    }
    if has_block {
        rb_funcall_passing_block(self_val, id_orig_cp_any_p, argc, argv as *const VALUE)
    } else {
        rb_funcallv(self_val, id_orig_cp_any_p, argc, argv as *const VALUE)
    }
}

unsafe extern "C" fn rubun_cp_any_p(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    rubun_cp_any_p_core(argc, argv, self_val, rb_block_given_p() != 0)
}

unsafe extern "C" fn rubun_cp_any_p_fast(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    rubun_cp_any_p_core(argc, argv, self_val, false)
}

unsafe extern "C" fn rubun_cp_to_ary(self_val: VALUE) -> VALUE {
    let t = cp_loaded_hm_target(self_val);
    if t != QUNDEF {
        return rb_ary_dup(t);
    }
    rb_funcallv(self_val, id_orig_cp_to_ary, 0, ptr::null())
}

unsafe extern "C" fn rubun_cp_to_a(self_val: VALUE) -> VALUE {
    let t = cp_loaded_hm_target(self_val);
    if t != QUNDEF {
        return rb_ary_dup(t);
    }
    rb_funcallv(self_val, id_orig_cp_to_a, 0, ptr::null())
}

unsafe extern "C" fn rubun_cp_each(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 0 && rb_block_given_p() != 0 {
        let t = cp_loaded_hm_target(self_val);
        if t != QUNDEF {
            return rb_funcall_passing_block(t, id_m_each15, 0, ptr::null());
        }
    }
    rb_funcall_passing_block(self_val, id_orig_cp_each, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_cp_map(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 0 && rb_block_given_p() != 0 {
        let t = cp_loaded_hm_target(self_val);
        if t != QUNDEF {
            if rarray_len(t) == 0 {
                return rb_ary_new();
            }
            return rb_funcall_passing_block(t, id_m_map15, 0, ptr::null());
        }
    }
    rb_funcall_passing_block(self_val, id_orig_cp_map, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_cp_collect(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 0 && rb_block_given_p() != 0 {
        let t = cp_loaded_hm_target(self_val);
        if t != QUNDEF {
            if rarray_len(t) == 0 {
                return rb_ary_new();
            }
            return rb_funcall_passing_block(t, id_m_map15, 0, ptr::null());
        }
    }
    rb_funcall_passing_block(self_val, id_orig_cp_collect, argc, argv as *const VALUE)
}

/* ============================================================================
 * Public Installer (idempotent, safe to call repeatedly on require)
 * ============================================================================ */

pub unsafe fn install() {
    static mut INIT_IDS: bool = false;
    static mut DONE_I18N: bool = false;
    static mut DONE_I18N_LOC: bool = false;
    static mut DONE_AV_LOC: bool = false;
    static mut DONE_JOIN_PART: bool = false;
    static mut DONE_RES_HASH_ROWS: bool = false;
    static mut DONE_TWZ_ISO: bool = false;
    static mut DONE_TWZ_CORE: bool = false;
    static mut DONE_TIME_ISO: bool = false;
    static mut DONE_TIME_CURRENT: bool = false;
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
    static mut DONE_CP_FAST: bool = false;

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
        id_m_i18n_aref = rb_intern(c"[]".as_ptr());
        id_m_i18n_locale = rb_intern(c"locale".as_ptr());
        id_m_i18n_backend = rb_intern(c"backend".as_ptr());

        id_ivar_res_columns = rb_intern(c"@columns".as_ptr());
        id_ivar_res_rows = rb_intern(c"@rows".as_ptr());
        id_ivar_res_hash_rows = rb_intern(c"@hash_rows".as_ptr());
        id_ivar_ir_col_idx = rb_intern(c"@column_indexes".as_ptr());
        id_ivar_ir_row = rb_intern(c"@row".as_ptr());

        id_ivar_twz15_utc = rb_intern(c"@utc".as_ptr());
        id_ivar_twz15_is_utc = rb_intern(c"@is_utc".as_ptr());
        id_ivar_twz15_period = rb_intern(c"@period".as_ptr());
        id_ivar_twz15_tz = rb_intern(c"@time_zone".as_ptr());
        id_ivar_twz15_time = rb_intern(c"@time".as_ptr());
        id_ivar_time_zone_default15 = rb_intern(c"@zone_default".as_ptr());
        sym_time_zone15 = id2sym(rb_intern(c"time_zone".as_ptr()));
        id_m_period_for_utc15 = rb_intern(c"period_for_utc".as_ptr());
        id_m_utc_total_offset15 = rb_intern(c"utc_total_offset".as_ptr());
        id_m_abbreviation15 = rb_intern(c"abbreviation".as_ptr());
        id_m_utc_p15 = rb_intern(c"utc?".as_ptr());
        id_m_utc_offset15 = rb_intern(c"utc_offset".as_ptr());
        id_m_civil15 = rb_intern(c"civil".as_ptr());
        id_m_strftime15 = rb_intern(c"strftime".as_ptr());
        id_m_now15 = rb_intern(c"now".as_ptr());
        id_m_time_now15 = rb_intern(c"time_now".as_ptr());
        id_m_zone15 = rb_intern(c"zone".as_ptr());
        id_m_current15 = rb_intern(c"current".as_ptr());
        id_m_tz_aref15 = rb_intern(c"[]".as_ptr());
        id_m_twz_minus15 = rb_intern(c"-".as_ptr());

        sym_i18n_format15 = id2sym(rb_intern(c"format".as_ptr()));
        id_cvar_enforce_avail15 = rb_intern(c"@@enforce_available_locales".as_ptr());
        id_cvar_avail_set15 = rb_intern(c"@@available_locales_set".as_ptr());
        id_m_i18n_localize15 = rb_intern(c"localize".as_ptr());

        id_ivar_cp_assoc15 = rb_intern(c"@association".as_ptr());
        id_m_load_target15 = rb_intern(c"load_target".as_ptr());
        id_m_each15 = rb_intern(c"each".as_ptr());
        id_m_map15 = rb_intern(c"map".as_ptr());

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

        id_m_association15 = rb_intern(c"association".as_ptr());
        id_m_dep_guard15 = rb_intern(c"deprecated_associations_api_guard".as_ptr());
        id_m_reader15 = rb_intern(c"reader".as_ptr());
        id_m_reset_scope15 = rb_intern(c"reset_scope".as_ptr());
        id_m_through_refl15 = rb_intern(c"through_reflection".as_ptr());
        id_m_belongs_to_p15 = rb_intern(c"belongs_to?".as_ptr());
        id_m_primary_key15 = rb_intern(c"primary_key".as_ptr());
        id_m_id15 = rb_intern(c"id".as_ptr());
        id_ivar_assoc_proxy15 = rb_intern(c"@proxy".as_ptr());
        id_ivar_cp_offsets15 = rb_intern(c"@offsets".as_ptr());
        id_ivar_cp_take15 = rb_intern(c"@take".as_ptr());
        id_ivar_cp_scope15 = rb_intern(c"@scope".as_ptr());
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
            DEP_GUARD_WRAPPED15 = true;
            if nil_p(m_ARAssociations15) {
                m_ARAssociations15 = m_assoc;
                rubun_gc_pin(m_assoc);
            }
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
                        AR_ASSOC_WRAPPED15 = true;
                        if nil_p(m_ARAssociations15) {
                            m_ARAssociations15 = m_assoc;
                            rubun_gc_pin(m_assoc);
                        }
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
                let c_hb = rubun_lookup_const_path(c"ActiveRecord::Associations::HasAndBelongsToManyAssociation".as_ptr());
                if rb_type_p(c_hb, RUBY_T_CLASS) {
                    c_ARHabtmAssoc15 = c_hb;
                    rubun_gc_pin(c_hb);
                }
                CP15_ROOTS = rb_ary_new_capa(CP15_CAP as c_long);
                rb_ary_store(CP15_ROOTS, (CP15_CAP - 1) as c_long, QNIL);
                rubun_gc_pin(CP15_ROOTS);
                AR_READER_ROOTS = rb_ary_new_capa(AR_READER_CAP as c_long);
                rb_ary_store(AR_READER_ROOTS, (AR_READER_CAP - 1) as c_long, QNIL);
                rubun_gc_pin(AR_READER_ROOTS);
                if nil_p(m_ARAssociations15) {
                    let ma = rubun_lookup_const_path(c"ActiveRecord::Associations".as_ptr());
                    if rb_type_p(ma, RUBY_T_MODULE) {
                        m_ARAssociations15 = ma;
                        rubun_gc_pin(ma);
                    }
                }
                rubun_aot_id_add(id_m_association15);
                rubun_aot_id_add(id_m_dep_guard15);
                rubun_aot_id_add(id_m_reader15);
                rubun_aot_id_add(id_m_reset_scope15);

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

    // Ensure Date, ActiveSupport::TimeWithZone, TimeZone & TZInfo period classes are cached when loaded.
    if nil_p(c_ASTimeWithZone15) {
        let c_twz = rubun_lookup_const_path(c"ActiveSupport::TimeWithZone".as_ptr());
        if rb_type_p(c_twz, RUBY_T_CLASS) {
            c_ASTimeWithZone15 = c_twz;
            rubun_gc_pin(c_twz);
        }
    }
    if nil_p(c_Date15) {
        let cd = rubun_lookup_const_path(c"Date".as_ptr());
        if rb_type_p(cd, RUBY_T_CLASS) {
            c_Date15 = cd;
            rubun_gc_pin(cd);
        }
    }
    if nil_p(c_ASTimeZone15) {
        let ctz = rubun_lookup_const_path(c"ActiveSupport::TimeZone".as_ptr());
        if rb_type_p(ctz, RUBY_T_CLASS) {
            c_ASTimeZone15 = ctz;
            rubun_gc_pin(ctz);
        }
    }
    if nil_p(c_TZTransPeriod15) {
        let c_tp = rubun_lookup_const_path(c"TZInfo::TransitionsTimezonePeriod".as_ptr());
        let c_op = rubun_lookup_const_path(c"TZInfo::OffsetTimezonePeriod".as_ptr());
        let c_tr = rubun_lookup_const_path(c"TZInfo::TimezoneTransition".as_ptr());
        if rb_type_p(c_tp, RUBY_T_CLASS) {
            c_TZTransPeriod15 = c_tp;
            rubun_gc_pin(c_tp);
        }
        if rb_type_p(c_op, RUBY_T_CLASS) {
            c_TZOffsetPeriod15 = c_op;
            rubun_gc_pin(c_op);
        }
        if rb_type_p(c_tr, RUBY_T_CLASS) {
            c_TZTransition15 = c_tr;
            rubun_gc_pin(c_tr);
        }
    }

    // 13a. ActiveSupport::TimeWithZone#-, #to_i/#tv_sec, #to_f, #in_time_zone, #to_date
    if !DONE_TWZ_CORE
        && !fast_skipped("twz_fast_core")
        && !nil_p(c_ASTimeWithZone15)
        && !nil_p(c_ASTimeZone15)
    {
        let c_twz = c_ASTimeWithZone15;
        let id_sub = id_m_twz_minus15;
        let id_toi = rb_intern(c"to_i".as_ptr());
        let id_tof = rb_intern(c"to_f".as_ptr());
        let id_itz = rb_intern(c"in_time_zone".as_ptr());
        let id_td = rb_intern(c"to_date".as_ptr());
        if stock_method(c_twz, id_sub, b"/active_support/time_with_zone.rb")
            && stock_method(c_twz, id_itz, b"/active_support/time_with_zone.rb")
        {
            DONE_TWZ_CORE = true;
            rubun_aot_id_add(id_m_tz_aref15);
            rubun_aot_id_add(id_m_zone15);
            rubun_aot_id_add(id_m_twz_minus15);

            id_orig_twz_minus = rb_intern(c"__rubun_orig_twz_minus".as_ptr());
            rubun_alias_once(c_twz, id_orig_twz_minus, id_sub);
            rubun_define_rt_method(
                c_twz,
                c"-".as_ptr(),
                rubun_twz_minus as *const c_void,
                1,
                rubun_twz_minus as *const c_void as *mut c_void,
                1,
                0,
                0,
            );

            if stock_method(c_twz, id_toi, b"/active_support/time_with_zone.rb") {
                id_orig_twz_to_i = rb_intern(c"__rubun_orig_twz_to_i".as_ptr());
                rubun_alias_once(c_twz, id_orig_twz_to_i, id_toi);
                rubun_define_rt_method(
                    c_twz,
                    c"to_i".as_ptr(),
                    rubun_twz_to_i as *const c_void,
                    0,
                    rubun_twz_to_i as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
                rubun_define_rt_method(
                    c_twz,
                    c"tv_sec".as_ptr(),
                    rubun_twz_to_i as *const c_void,
                    0,
                    rubun_twz_to_i as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
            }
            if stock_method(c_twz, id_tof, b"/active_support/time_with_zone.rb") {
                id_orig_twz_to_f = rb_intern(c"__rubun_orig_twz_to_f".as_ptr());
                rubun_alias_once(c_twz, id_orig_twz_to_f, id_tof);
                rubun_define_rt_method(
                    c_twz,
                    c"to_f".as_ptr(),
                    rubun_twz_to_f as *const c_void,
                    0,
                    rubun_twz_to_f as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
            }

            id_orig_twz_in_time_zone = rb_intern(c"__rubun_orig_twz_in_time_zone".as_ptr());
            rubun_alias_once(c_twz, id_orig_twz_in_time_zone, id_itz);
            rubun_define_rt_method(
                c_twz,
                c"in_time_zone".as_ptr(),
                rubun_twz_in_time_zone as *const c_void,
                -1,
                rubun_twz_in_time_zone as *const c_void as *mut c_void,
                -1,
                0,
                0,
            );

            if !nil_p(c_Date15) && stock_method(c_twz, id_td, b"/active_support/time_with_zone.rb") {
                id_orig_twz_to_date = rb_intern(c"__rubun_orig_twz_to_date".as_ptr());
                rubun_alias_once(c_twz, id_orig_twz_to_date, id_td);
                rubun_define_rt_method(
                    c_twz,
                    c"to_date".as_ptr(),
                    rubun_twz_to_date as *const c_void,
                    0,
                    rubun_twz_to_date as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
            }

            BASE_TZ_AREF_EP = rubun_epoch_for_id(id_m_tz_aref15);
            TZ_AREF_STILL_STOCK = stock_method(rb_singleton_class(c_ASTimeZone15), id_m_tz_aref15, b"/active_support/values/time_zone.rb");
            BASE_TIME_ZONE_EP = rubun_epoch_for_id(id_m_zone15);
            TIME_ZONE_STILL_STOCK = stock_method(rb_singleton_class(rb_cTime), id_m_zone15, b"/active_support/core_ext/time/zones.rb");
            BASE_TWZ_MINUS_EP = rubun_epoch_for_id(id_m_twz_minus15);
            TWZ_CORE_READY = true;
        }
    }

    // 13b. Time.current & ActiveSupport::TimeZone#now
    if !DONE_TIME_CURRENT
        && !fast_skipped("time_current_fast")
        && !nil_p(c_ASTimeWithZone15)
        && !nil_p(c_ASTimeZone15)
    {
        let t_scls = rb_singleton_class(rb_cTime);
        if stock_method(t_scls, id_m_current15, b"/active_support/core_ext/time/calculations.rb")
            && stock_method(t_scls, id_m_zone15, b"/active_support/core_ext/time/zones.rb")
            && stock_method(c_ASTimeZone15, id_m_now15, b"/active_support/values/time_zone.rb")
            && stock_method(c_ASTimeZone15, id_m_time_now15, b"/active_support/values/time_zone.rb")
        {
            DONE_TIME_CURRENT = true;
            rubun_aot_id_add(id_m_now15);
            rubun_aot_id_add(id_m_time_now15);
            rubun_aot_id_add(id_m_zone15);
            rubun_aot_id_add(id_m_current15);

            id_orig_time_current = rb_intern(c"__rubun_orig_time_current".as_ptr());
            rubun_alias_once(t_scls, id_orig_time_current, id_m_current15);
            rubun_define_rt_method(
                rb_cTime,
                c"current".as_ptr(),
                rubun_time_current as *const c_void,
                0,
                rubun_time_current as *const c_void as *mut c_void,
                0,
                1,
                0,
            );

            id_orig_tz_now = rb_intern(c"__rubun_orig_tz_now".as_ptr());
            rubun_alias_once(c_ASTimeZone15, id_orig_tz_now, id_m_now15);
            rubun_define_rt_method(
                c_ASTimeZone15,
                c"now".as_ptr(),
                rubun_tz_now as *const c_void,
                0,
                rubun_tz_now as *const c_void as *mut c_void,
                0,
                0,
                0,
            );

            BASE_TIME_NOW_EP = rubun_epoch_for_id(id_m_now15);
            TIME_NOW_STILL_C = true;
            BASE_TZ_TIME_NOW_EP = rubun_epoch_for_id(id_m_time_now15);
            TZ_TIME_NOW_STILL_STOCK = true;
            BASE_TIME_ZONE_EP = rubun_epoch_for_id(id_m_zone15);
            TIME_ZONE_STILL_STOCK = true;
            BASE_TIME_CURRENT_EP = rubun_epoch_for_id(id_m_current15);
            TIME_CURRENT_READY = true;
        }
    }

    // 13c. I18n::Base#localize/#l & ActionView::Helpers::TranslationHelper#localize/#l
    if !DONE_I18N_LOC && DONE_I18N && !fast_skipped("i18n_localize_fast") {
        let id_loc = id_m_i18n_localize15;
        let id_l = rb_intern(c"l".as_ptr());
        if stock_method(m_I18nBase15, id_loc, b"/i18n.rb") {
            DONE_I18N_LOC = true;
            rubun_aot_id_add(id_loc);
            id_orig_i18n_localize = rb_intern(c"__rubun_orig_i18n_localize".as_ptr());
            rubun_alias_once(m_I18nBase15, id_orig_i18n_localize, id_loc);
            rubun_define_rt_method(
                m_I18nBase15,
                c"localize".as_ptr(),
                rubun_i18n_localize as *const c_void,
                -1,
                ptr::null_mut(),
                0,
                0,
                0,
            );
            if rb_method_boundp(m_I18nBase15, id_l, 0) != 0 {
                rubun_define_rt_method(
                    m_I18nBase15,
                    c"l".as_ptr(),
                    rubun_i18n_localize as *const c_void,
                    -1,
                    ptr::null_mut(),
                    0,
                    0,
                    0,
                );
            }
            BASE_I18N_LOCALIZE_EP = rubun_epoch_for_id(id_loc);
            I18N_LOC_READY = true;
        }
    }
    if !DONE_AV_LOC && DONE_I18N_LOC && !fast_skipped("i18n_localize_fast") {
        let m_th = rubun_lookup_const_path(c"ActionView::Helpers::TranslationHelper".as_ptr());
        let id_loc = id_m_i18n_localize15;
        let id_l = rb_intern(c"l".as_ptr());
        if rb_type_p(m_th, RUBY_T_MODULE)
            && stock_method(m_th, id_loc, b"/action_view/helpers/translation_helper.rb")
        {
            DONE_AV_LOC = true;
            id_orig_av_localize = rb_intern(c"__rubun_orig_av_localize".as_ptr());
            rubun_alias_once(m_th, id_orig_av_localize, id_loc);
            rubun_define_rt_method(
                m_th,
                c"localize".as_ptr(),
                rubun_av_localize as *const c_void,
                -1,
                ptr::null_mut(),
                0,
                0,
                0,
            );
            if rb_method_boundp(m_th, id_l, 0) != 0 {
                rubun_define_rt_method(
                    m_th,
                    c"l".as_ptr(),
                    rubun_av_localize as *const c_void,
                    -1,
                    ptr::null_mut(),
                    0,
                    0,
                    0,
                );
            }
        }
    }

    // 13d. ActiveRecord::Associations::CollectionProxy loaded HasMany fastpaths
    if !DONE_CP_FAST && !fast_skipped("cp_fast") {
        let c_cp = if !nil_p(c_ARCollectionProxy15) {
            c_ARCollectionProxy15
        } else {
            rubun_lookup_const_path(c"ActiveRecord::Associations::CollectionProxy".as_ptr())
        };
        let c_rel = rubun_lookup_const_path(c"ActiveRecord::Relation".as_ptr());
        let m_del = rubun_lookup_const_path(c"ActiveRecord::Delegation".as_ptr());
        let m_enum = rubun_lookup_const_path(c"Enumerable".as_ptr());
        if rb_type_p(c_cp, RUBY_T_CLASS)
            && rb_type_p(c_rel, RUBY_T_CLASS)
            && rb_type_p(m_del, RUBY_T_MODULE)
            && rb_type_p(m_enum, RUBY_T_MODULE)
            && stock_method(
                c_cp,
                id_m_load_target15,
                b"/active_record/associations/collection_proxy.rb",
            )
        {
            DONE_CP_FAST = true;
            if nil_p(c_ARCollectionProxy15) {
                c_ARCollectionProxy15 = c_cp;
                rubun_gc_pin(c_cp);
            }
            ensure_assoc_classes_resolved();
            rubun_aot_id_add(id_m_load_target15);

            let id_rec = rb_intern(c"records".as_ptr());
            let id_sz = rb_intern(c"size".as_ptr());
            let id_len = rb_intern(c"length".as_ptr());
            let id_emp = rb_intern(c"empty?".as_ptr());
            let id_any = rb_intern(c"any?".as_ptr());
            let id_tary = rb_intern(c"to_ary".as_ptr());
            let id_ta = rb_intern(c"to_a".as_ptr());
            let id_col = rb_intern(c"collect".as_ptr());

            if stock_method(c_cp, id_rec, b"/active_record/associations/collection_proxy.rb") {
                id_orig_cp_records = rb_intern(c"__rubun_orig_cp_records".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_records, id_rec);
                rubun_define_rt_method(
                    c_cp,
                    c"records".as_ptr(),
                    rubun_cp_records as *const c_void,
                    0,
                    rubun_cp_records as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
            }
            id_orig_cp_load_target = rb_intern(c"__rubun_orig_cp_load_target".as_ptr());
            rubun_alias_once(c_cp, id_orig_cp_load_target, id_m_load_target15);
            rubun_define_rt_method(
                c_cp,
                c"load_target".as_ptr(),
                rubun_cp_load_target as *const c_void,
                0,
                rubun_cp_load_target as *const c_void as *mut c_void,
                0,
                0,
                0,
            );
            if stock_method(c_cp, id_sz, b"/active_record/associations/collection_proxy.rb") {
                id_orig_cp_size = rb_intern(c"__rubun_orig_cp_size".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_size, id_sz);
                rubun_define_rt_method(
                    c_cp,
                    c"size".as_ptr(),
                    rubun_cp_size as *const c_void,
                    0,
                    rubun_cp_size as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
            }
            if method_owner_eq(c_cp, id_len, m_del) {
                id_orig_cp_length = rb_intern(c"__rubun_orig_cp_length".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_length, id_len);
                rubun_define_rt_method(
                    c_cp,
                    c"length".as_ptr(),
                    rubun_cp_length as *const c_void,
                    0,
                    rubun_cp_length as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
            }
            if stock_method(c_cp, id_emp, b"/active_record/associations/collection_proxy.rb") {
                id_orig_cp_empty_p = rb_intern(c"__rubun_orig_cp_empty_p".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_empty_p, id_emp);
                rubun_define_rt_method(
                    c_cp,
                    c"empty?".as_ptr(),
                    rubun_cp_empty_p as *const c_void,
                    0,
                    rubun_cp_empty_p as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
            }
            if method_owner_eq(c_cp, id_any, c_rel) {
                id_orig_cp_any_p = rb_intern(c"__rubun_orig_cp_any_p".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_any_p, id_any);
                rubun_define_rt_method(
                    c_cp,
                    c"any?".as_ptr(),
                    rubun_cp_any_p as *const c_void,
                    -1,
                    rubun_cp_any_p_fast as *const c_void as *mut c_void,
                    -1,
                    0,
                    0,
                );
            }
            if method_owner_eq(c_cp, id_tary, c_rel) {
                id_orig_cp_to_ary = rb_intern(c"__rubun_orig_cp_to_ary".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_to_ary, id_tary);
                rubun_define_rt_method(
                    c_cp,
                    c"to_ary".as_ptr(),
                    rubun_cp_to_ary as *const c_void,
                    0,
                    rubun_cp_to_ary as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
            }
            if method_owner_eq(c_cp, id_ta, c_rel) {
                id_orig_cp_to_a = rb_intern(c"__rubun_orig_cp_to_a".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_to_a, id_ta);
                rubun_define_rt_method(
                    c_cp,
                    c"to_a".as_ptr(),
                    rubun_cp_to_a as *const c_void,
                    0,
                    rubun_cp_to_a as *const c_void as *mut c_void,
                    0,
                    0,
                    0,
                );
            }
            if method_owner_eq(c_cp, id_m_each15, m_del) {
                id_orig_cp_each = rb_intern(c"__rubun_orig_cp_each".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_each, id_m_each15);
                rubun_define_rt_method(
                    c_cp,
                    c"each".as_ptr(),
                    rubun_cp_each as *const c_void,
                    -1,
                    ptr::null_mut(),
                    0,
                    0,
                    0,
                );
            }
            if method_owner_eq(c_cp, id_m_map15, m_enum) {
                id_orig_cp_map = rb_intern(c"__rubun_orig_cp_map".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_map, id_m_map15);
                rubun_define_rt_method(
                    c_cp,
                    c"map".as_ptr(),
                    rubun_cp_map as *const c_void,
                    -1,
                    ptr::null_mut(),
                    0,
                    0,
                    0,
                );
            }
            if method_owner_eq(c_cp, id_col, m_enum) {
                id_orig_cp_collect = rb_intern(c"__rubun_orig_cp_collect".as_ptr());
                rubun_alias_once(c_cp, id_orig_cp_collect, id_col);
                rubun_define_rt_method(
                    c_cp,
                    c"collect".as_ptr(),
                    rubun_cp_collect as *const c_void,
                    -1,
                    ptr::null_mut(),
                    0,
                    0,
                    0,
                );
            }
            CP_LOAD_TARGET_BASE_EP = rubun_epoch_for_id(id_m_load_target15);
        }
    }

    rubun_installing = prev;
}
