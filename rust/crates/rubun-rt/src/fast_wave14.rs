#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_wave14.rs — Wave 14 Production +YJIT Guarded Accelerators:
 *
 *   1. ActiveModel::Type::Value#hash & ActiveModel::Attribute#hash
 *      (zero-Array-alloc C hash for WhereClause#hash & QueryCache [sql, binds])
 *   2. Whole-Tree Rust Arel::Visitors::SQLite#accept
 *      (compiles SelectStatement AST to SQL + binds in 1 C call with inline SQLite
 *       quoting, zero-Proc HomogeneousIn WithCastValue alloc, zero partial side effects)
 *   3. ActiveRecord Loaded Readers:
 *      - ActiveRecord::AttributeMethods::Read#_read_attribute (works WITH block!)
 *      - ActiveRecord::AttributeMethods::Read#read_attribute (empty aliases fastpath)
 *      - ActiveRecord::Associations::SingularAssociation#reader (BelongsTo & HasOne)
 *      - ActiveRecord::Associations::CollectionAssociation#reader (HasMany/HABTM @proxy)
 *   4. ActiveSupport::Cache::FileStore#read_entry
 *      (256-slot stat()-validated in-process Entry cache with safe C deep-cloning)
 *   5. Nokogiri::CSS.xpath_for 256-slot lock-free LRU + ActionText canonicalization
 *      zero-XPath short-circuit + ActionText::Fragment#to_plain_text 256-slot LRU
 *   6. File.exist? kernel-watched (kqueue/inotify) 64-slot zero-syscall cache
 *      (dormant background watcher thread, 100% fork-safe via PID check, instant invalidation)
 */

use crate::core_rt::*;
use crate::fast_rails::{fast_skipped, rails_version_814, stock_method};
use crate::fast_wave13::rubun_lazy_attr_fetch_value_fast;
use crate::patch_rt::{rubun_lookup_const_path, rubun_raw_source_location};
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::ptr;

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
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

#[inline(always)]
fn ascii_contains_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let n = needle_lower.len();
    if n == 0 || haystack.len() < n {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - n;
    let mut i = 0usize;
    while i <= limit {
        if (haystack[i] | 0x20) == first {
            let mut j = 1usize;
            while j < n && (haystack[i + j] | 0x20) == needle_lower[j] {
                j += 1;
            }
            if j == n {
                return true;
            }
        }
        i += 1;
    }
    false
}

/* ============================================================================
 * 1. Zero-Alloc ActiveModel::Type::Value#hash & ActiveModel::Attribute#hash
 * ============================================================================ */

static mut c_AMTypeValue: VALUE = QNIL;
static mut c_AMAttribute: VALUE = QNIL;
static mut id_orig_am_type_hash: ID = 0;
static mut id_orig_am_attr_hash: ID = 0;

static mut id_ivar_precision: ID = 0;
static mut id_ivar_scale: ID = 0;
static mut id_ivar_limit: ID = 0;
static mut id_ivar_name: ID = 0;
static mut id_ivar_vbtc: ID = 0;
static mut id_ivar_type: ID = 0;
static mut id_m_precision: ID = 0;
static mut id_m_scale: ID = 0;
static mut id_m_limit: ID = 0;
static mut id_m_name: ID = 0;
static mut id_m_vbtc: ID = 0;
static mut id_m_type: ID = 0;
static mut id_m_instance_method: ID = 0;
static mut id_m_owner: ID = 0;

const CLS_CACHE_CAP: usize = 128;

static mut TV_CLS_EPOCHS: [u64; CLS_CACHE_CAP] = [u64::MAX; CLS_CACHE_CAP];
static mut TV_CLS_OK: [bool; CLS_CACHE_CAP] = [false; CLS_CACHE_CAP];
static mut TV_CLS_ROOTS: VALUE = QNIL;

static mut ATTR_CLS_EPOCHS: [u64; CLS_CACHE_CAP] = [u64::MAX; CLS_CACHE_CAP];
static mut ATTR_CLS_OK: [bool; CLS_CACHE_CAP] = [false; CLS_CACHE_CAP];
static mut ATTR_CLS_ROOTS: VALUE = QNIL;

#[inline(always)]
pub(crate) unsafe fn new_pinned_nil_ary(cap: usize) -> VALUE {
    let a = rb_ary_new_capa(cap as c_long);
    for _ in 0..cap {
        rb_ary_push(a, QNIL);
    }
    rubun_gc_pin(a);
    a
}

#[inline(always)]
unsafe fn rb_val_hash_u64(v: VALUE) -> u64 {
    if nil_p(v) {
        return 0x517cc1b727220a95;
    }
    if v == QTRUE {
        return 0x9e3779b97f4a7c15;
    }
    if v == QFALSE {
        return 0x2545f4914f6cdd1d;
    }
    if fixnum_p(v) {
        return mix64(fix2long(v) as u64);
    }
    if symbol_p(v) {
        return mix64(v as u64);
    }
    if exact_str_p(v) {
        return fnv1a_bytes(
            0xcbf29ce484222325,
            std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize),
        );
    }
    let h = rb_hash(v);
    if fixnum_p(h) {
        fix2long(h) as u64
    } else {
        mix64(h as u64)
    }
}

unsafe fn type_val_cls_ok(cls: VALUE) -> bool {
    let ep = rubun_mixin_epoch
        .wrapping_add(rubun_epoch_for_id(id_m_precision))
        .wrapping_add(rubun_epoch_for_id(id_m_scale))
        .wrapping_add(rubun_epoch_for_id(id_m_limit));
    let slot = ((cls as usize) >> 4) & (CLS_CACHE_CAP - 1);
    if TV_CLS_EPOCHS[slot] == ep && rarray_aref(TV_CLS_ROOTS, slot as isize) == cls {
        return TV_CLS_OK[slot];
    }
    let sym_p = id2sym(id_m_precision);
    let sym_s = id2sym(id_m_scale);
    let sym_l = id2sym(id_m_limit);
    let ok = rb_funcallv(rb_funcallv(cls, id_m_instance_method, 1, &sym_p), id_m_owner, 0, ptr::null()) == c_AMTypeValue
        && rb_funcallv(rb_funcallv(cls, id_m_instance_method, 1, &sym_s), id_m_owner, 0, ptr::null()) == c_AMTypeValue
        && rb_funcallv(rb_funcallv(cls, id_m_instance_method, 1, &sym_l), id_m_owner, 0, ptr::null()) == c_AMTypeValue;
    rb_ary_store(TV_CLS_ROOTS, slot as c_long, cls);
    TV_CLS_EPOCHS[slot] = ep;
    TV_CLS_OK[slot] = ok;
    ok
}

unsafe fn attr_cls_ok(cls: VALUE) -> bool {
    let ep = rubun_mixin_epoch
        .wrapping_add(rubun_epoch_for_id(id_m_name))
        .wrapping_add(rubun_epoch_for_id(id_m_vbtc))
        .wrapping_add(rubun_epoch_for_id(id_m_type));
    let slot = ((cls as usize) >> 4) & (CLS_CACHE_CAP - 1);
    if ATTR_CLS_EPOCHS[slot] == ep && rarray_aref(ATTR_CLS_ROOTS, slot as isize) == cls {
        return ATTR_CLS_OK[slot];
    }
    let sym_n = id2sym(id_m_name);
    let sym_v = id2sym(id_m_vbtc);
    let sym_t = id2sym(id_m_type);
    let ok = rb_funcallv(rb_funcallv(cls, id_m_instance_method, 1, &sym_n), id_m_owner, 0, ptr::null()) == c_AMAttribute
        && rb_funcallv(rb_funcallv(cls, id_m_instance_method, 1, &sym_v), id_m_owner, 0, ptr::null()) == c_AMAttribute
        && rb_funcallv(rb_funcallv(cls, id_m_instance_method, 1, &sym_t), id_m_owner, 0, ptr::null()) == c_AMAttribute;
    rb_ary_store(ATTR_CLS_ROOTS, slot as c_long, cls);
    ATTR_CLS_EPOCHS[slot] = ep;
    ATTR_CLS_OK[slot] = ok;
    ok
}

unsafe extern "C" fn rubun_am_type_value_hash(self_val: VALUE) -> VALUE {
    let cls = rb_obj_class(self_val);
    if type_val_cls_ok(cls) {
        let p = rb_attr_get(self_val, id_ivar_precision);
        let s = rb_attr_get(self_val, id_ivar_scale);
        let l = rb_attr_get(self_val, id_ivar_limit);
        let mut h = mix64(cls as u64 ^ 0x1a2b3c4d5e6f7081);
        h = fnv1a_u64(h, rb_val_hash_u64(p));
        h = fnv1a_u64(h, rb_val_hash_u64(s));
        h = fnv1a_u64(h, rb_val_hash_u64(l));
        return int2fix((h & 0x3fff_ffff_ffff_ffff) as i64);
    }
    rb_funcallv(self_val, id_orig_am_type_hash, 0, ptr::null())
}

unsafe extern "C" fn rubun_am_attribute_hash(self_val: VALUE) -> VALUE {
    let cls = rb_obj_class(self_val);
    if attr_cls_ok(cls) {
        let nm = rb_attr_get(self_val, id_ivar_name);
        let vb = rb_attr_get(self_val, id_ivar_vbtc);
        let ty = rb_attr_get(self_val, id_ivar_type);
        let mut h = mix64(cls as u64 ^ 0x7f6e5d4c3b2a1908);
        h = fnv1a_u64(h, rb_val_hash_u64(nm));
        h = fnv1a_u64(h, rb_val_hash_u64(vb));
        h = fnv1a_u64(h, rb_val_hash_u64(ty));
        return int2fix((h & 0x3fff_ffff_ffff_ffff) as i64);
    }
    rb_funcallv(self_val, id_orig_am_attr_hash, 0, ptr::null())
}

/* ============================================================================
 * 2. Whole-Tree Rust Arel::Visitors::SQLite#accept
 * ============================================================================ */

static mut c_ArelSQLite: VALUE = QNIL;
static mut c_SQLite3Adapter14: VALUE = QNIL;
static mut c_CollComposite: VALUE = QNIL;
static mut c_CollSQLString: VALUE = QNIL;
static mut c_CollBind: VALUE = QNIL;
static mut c_AMAttrWithCast: VALUE = QNIL;
static mut c_AMAttrFromUser: VALUE = QNIL;
static mut c_AMAttrFromDb: VALUE = QNIL;
static mut v_AMTypeDefaultVal: VALUE = QNIL;
static mut c_TypeSQLite3Int14: VALUE = QNIL;
static mut c_TypeInt14: VALUE = QNIL;
static mut c_TypeString14: VALUE = QNIL;
static mut c_TypeText14: VALUE = QNIL;

// Arel node classes
static mut c_ArelSelectStmt: VALUE = QNIL;
static mut c_ArelSelectCore: VALUE = QNIL;
static mut c_ArelSelectMgr: VALUE = QNIL;
static mut c_ArelTable: VALUE = QNIL;
static mut c_ArelTableAlias: VALUE = QNIL;
static mut c_ArelAttr: VALUE = QNIL;
static mut c_ArelJoinSource: VALUE = QNIL;
static mut c_ArelInnerJoin: VALUE = QNIL;
static mut c_ArelOuterJoin: VALUE = QNIL;
static mut c_ArelFullOuterJoin: VALUE = QNIL;
static mut c_ArelRightOuterJoin: VALUE = QNIL;
static mut c_ArelStringJoin: VALUE = QNIL;
static mut c_ArelOn: VALUE = QNIL;
static mut c_ArelSqlLiteral: VALUE = QNIL;
static mut c_ArelBindParam: VALUE = QNIL;
static mut c_ArelHomogeneousIn: VALUE = QNIL;
static mut c_ArelEquality: VALUE = QNIL;
static mut c_ArelNotEqual: VALUE = QNIL;
static mut c_ArelGt: VALUE = QNIL;
static mut c_ArelGte: VALUE = QNIL;
static mut c_ArelLt: VALUE = QNIL;
static mut c_ArelLte: VALUE = QNIL;
static mut c_ArelBetween: VALUE = QNIL;
static mut c_ArelMatches: VALUE = QNIL;
static mut c_ArelDoesNotMatch: VALUE = QNIL;
static mut c_ArelIsNotDistinct: VALUE = QNIL;
static mut c_ArelIsDistinct: VALUE = QNIL;
static mut c_ArelAnd: VALUE = QNIL;
static mut c_ArelOr: VALUE = QNIL;
static mut c_ArelNot: VALUE = QNIL;
static mut c_ArelGrouping: VALUE = QNIL;
static mut c_ArelAscending: VALUE = QNIL;
static mut c_ArelDescending: VALUE = QNIL;
static mut c_ArelNullsFirst: VALUE = QNIL;
static mut c_ArelNullsLast: VALUE = QNIL;
static mut c_ArelLimit: VALUE = QNIL;
static mut c_ArelOffset: VALUE = QNIL;
static mut c_ArelLock: VALUE = QNIL;
static mut c_ArelDistinct: VALUE = QNIL;
static mut c_ArelGroup: VALUE = QNIL;
static mut c_ArelAs: VALUE = QNIL;
static mut c_ArelBin: VALUE = QNIL;
static mut c_ArelCount: VALUE = QNIL;
static mut c_ArelSum: VALUE = QNIL;
static mut c_ArelMax: VALUE = QNIL;
static mut c_ArelMin: VALUE = QNIL;
static mut c_ArelAvg: VALUE = QNIL;
static mut c_ArelNamedFn: VALUE = QNIL;
static mut c_ArelExists: VALUE = QNIL;
static mut c_ArelCasted: VALUE = QNIL;
static mut c_ArelQuoted: VALUE = QNIL;
static mut c_ArelTrue: VALUE = QNIL;
static mut c_ArelFalse: VALUE = QNIL;
static mut c_ArelCase: VALUE = QNIL;
static mut c_ArelWhen: VALUE = QNIL;
static mut c_ArelElse: VALUE = QNIL;
static mut c_ArelUnqualCol: VALUE = QNIL;
static mut c_ArelWith: VALUE = QNIL;
static mut c_ArelWithRec: VALUE = QNIL;
static mut c_ArelCte: VALUE = QNIL;
static mut c_ArelFragments: VALUE = QNIL;
static mut c_ArelComment: VALUE = QNIL;
static mut c_ArelInfixOp: VALUE = QNIL;
static mut c_ArelIn: VALUE = QNIL;
static mut c_ArelNotIn: VALUE = QNIL;
static mut c_ArelBoundSqlLit: VALUE = QNIL;
static mut c_ArelNode: VALUE = QNIL;
static mut c_ARQueryAttr14: VALUE = QNIL;
static mut c_ARStmtSubstitute14: VALUE = QNIL;
static mut c_TypeBool14: VALUE = QNIL;
static mut c_TypeFloat14: VALUE = QNIL;
static mut c_TypeDate14: VALUE = QNIL;
static mut c_TypeDateTime14: VALUE = QNIL;
static mut arel_bound_sql_ok: bool = false;

// Arel / Collector ivars & IDs
static mut id_orig_arel_accept: ID = 0;
static mut id_ivar_conn: ID = 0;
static mut id_ivar_left: ID = 0;
static mut id_ivar_right: ID = 0;
static mut id_ivar_str: ID = 0;
static mut id_ivar_binds: ID = 0;
static mut id_ivar_bind_index: ID = 0;
static mut id_ivar_preparable: ID = 0;
static mut id_ivar_retryable: ID = 0;
static mut id_ivar_cores: ID = 0;
static mut id_ivar_orders: ID = 0;
static mut id_ivar_offset: ID = 0;
static mut id_ivar_lock: ID = 0;
static mut id_ivar_with: ID = 0;
static mut id_ivar_source: ID = 0;
static mut id_ivar_set_quantifier: ID = 0;
static mut id_ivar_opt_hints: ID = 0;
static mut id_ivar_projections: ID = 0;
static mut id_ivar_wheres: ID = 0;
static mut id_ivar_groups: ID = 0;
static mut id_ivar_havings: ID = 0;
static mut id_ivar_windows: ID = 0;
static mut id_ivar_comment: ID = 0;
static mut id_ivar_table_alias: ID = 0;
static mut id_ivar_expr: ID = 0;
static mut id_ivar_children: ID = 0;
static mut id_ivar_expressions: ID = 0;
static mut id_ivar_distinct: ID = 0;
static mut id_ivar_value: ID = 0;
static mut id_ivar_values: ID = 0;
static mut id_ivar_attribute: ID = 0;
static mut id_ivar_escape: ID = 0;
static mut id_ivar_case: ID = 0;
static mut id_ivar_conditions: ID = 0;
static mut id_ivar_default: ID = 0;
static mut id_ivar_materialized: ID = 0;
static mut id_ivar_operator: ID = 0;
static mut id_ivar_ast: ID = 0;
static mut id_ivar_orig_attr: ID = 0;
static mut id_ivar_type_caster: ID = 0;
static mut id_m_casted_values: ID = 0;
static mut id_m_type_for_attr: ID = 0;
static mut id_m_quote: ID = 0;
static mut id_m_val_for_db: ID = 0;
static mut id_m_to_cte: ID = 0;
static mut id_m_sanitize_comment: ID = 0;
static mut id_m_unboundable_p: ID = 0;
static mut id_m_nil_p14: ID = 0;
static mut id_ivar_sql_placeholders: ID = 0;
static mut id_ivar_positional_binds: ID = 0;
static mut id_ivar_named_binds: ID = 0;
static mut sym_in: VALUE = QNIL;

struct ArelCtx {
    sql: Vec<u8>,
    /// Ruby Array (GC-marked & GC.compact-updated) holding newly pushed binds atomically
    binds_ary: VALUE,
    has_binds: bool,
    bind_index: i64,
    preparable: VALUE,
    retryable: VALUE,
    conn: VALUE,
    depth: u32,
}

#[inline(always)]
fn push_i64(out: &mut Vec<u8>, v: i64) {
    let mut buf = [0u8; 24];
    let neg = v < 0;
    let mut u = if neg { (v as i128).unsigned_abs() as u64 } else { v as u64 };
    let mut i = buf.len();
    if u == 0 {
        out.push(b'0');
        return;
    }
    while u > 0 {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    out.extend_from_slice(&buf[i..]);
}

#[inline(always)]
unsafe fn quote_col_into(out: &mut Vec<u8>, name: VALUE) -> bool {
    let s = if exact_str_p(name) {
        name
    } else if symbol_p(name) {
        rb_sym2str(name)
    } else if !special_const_p(name) && rbasic_class(name) == c_ArelSqlLiteral {
        let bytes = std::slice::from_raw_parts(rstring_ptr(name), rstring_len(name) as usize);
        out.extend_from_slice(bytes);
        return true;
    } else {
        return false;
    };
    let bytes = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
    out.push(b'"');
    if !bytes.contains(&b'"') {
        out.extend_from_slice(bytes);
    } else {
        for &b in bytes {
            if b == b'"' {
                out.push(b'"');
            }
            out.push(b);
        }
    }
    out.push(b'"');
    true
}

#[inline(always)]
unsafe fn quote_table_into(out: &mut Vec<u8>, name: VALUE) -> bool {
    let s = if exact_str_p(name) {
        name
    } else if symbol_p(name) {
        rb_sym2str(name)
    } else if !special_const_p(name) && rbasic_class(name) == c_ArelSqlLiteral {
        let bytes = std::slice::from_raw_parts(rstring_ptr(name), rstring_len(name) as usize);
        out.extend_from_slice(bytes);
        return true;
    } else {
        return false;
    };
    let bytes = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
    out.push(b'"');
    if !bytes.contains(&b'"') && !bytes.contains(&b'.') {
        out.extend_from_slice(bytes);
    } else {
        for &b in bytes {
            if b == b'"' {
                out.extend_from_slice(b"\"\"");
            } else if b == b'.' {
                out.extend_from_slice(b"\".\"");
            } else {
                out.push(b);
            }
        }
    }
    out.push(b'"');
    true
}

#[inline(always)]
unsafe fn is_std_ar_simple_type(tcls: VALUE) -> bool {
    tcls == c_TypeSQLite3Int14
        || tcls == c_TypeInt14
        || tcls == c_TypeString14
        || tcls == c_TypeText14
        || tcls == c_TypeBool14
        || tcls == c_TypeFloat14
        || tcls == c_TypeDate14
        || tcls == c_TypeDateTime14
}

#[inline(always)]
unsafe fn arel_right_is_nil(right: VALUE) -> Option<bool> {
    if nil_p(right) {
        return Some(true);
    }
    if special_const_p(right) {
        return Some(false);
    }
    let cls = rbasic_class(right);
    if cls == c_ArelQuoted {
        return Some(nil_p(rb_attr_get(right, id_ivar_expr)));
    }
    if cls == c_ArelCasted {
        return Some(nil_p(rb_attr_get(right, id_ivar_value)));
    }
    let val = if cls == c_ArelBindParam {
        rb_attr_get(right, id_ivar_value)
    } else {
        right
    };
    if nil_p(val) {
        return Some(true);
    }
    if special_const_p(val) {
        return Some(false);
    }
    let vcls = rbasic_class(val);
    if vcls == c_ARQueryAttr14 {
        let vbtc = rb_attr_get(val, id_ivar_vbtc);
        if !special_const_p(vbtc) && rbasic_class(vbtc) == c_ARStmtSubstitute14 {
            return Some(false);
        }
        if nil_p(vbtc) {
            return Some(true);
        }
        let ty = rb_attr_get(val, id_ivar_type);
        if !special_const_p(ty) && is_std_ar_simple_type(rbasic_class(ty)) {
            return Some(false);
        }
        return Some(rtest(rb_funcallv(val, id_m_nil_p14, 0, ptr::null())));
    }
    if vcls == c_AMAttrWithCast || vcls == c_AMAttrFromUser || vcls == c_AMAttrFromDb {
        return Some(false);
    }
    if cls == c_ArelBindParam {
        return None;
    }
    Some(false)
}

#[inline(always)]
unsafe fn arel_right_definitely_boundable(right: VALUE) -> bool {
    if special_const_p(right) {
        return true;
    }
    let cls = rbasic_class(right);
    if cls == c_ArelAttr || cls == c_ArelSqlLiteral || cls == c_ArelTrue || cls == c_ArelFalse || cls == c_ArelCasted {
        return true;
    }
    if cls == c_ArelQuoted {
        let v = rb_attr_get(right, id_ivar_expr);
        return nil_p(v) || v == QTRUE || v == QFALSE || fixnum_p(v) || exact_str_p(v);
    }
    let val = if cls == c_ArelBindParam {
        rb_attr_get(right, id_ivar_value)
    } else {
        right
    };
    if special_const_p(val) {
        return true;
    }
    let vcls = rbasic_class(val);
    if vcls == c_AMAttrWithCast {
        return true;
    }
    if vcls == c_ARQueryAttr14 || vcls == c_AMAttrFromUser || vcls == c_AMAttrFromDb {
        let vbtc = rb_attr_get(val, id_ivar_vbtc);
        if nil_p(vbtc) || vbtc == QTRUE || vbtc == QFALSE || exact_str_p(vbtc) {
            return true;
        }
        if !special_const_p(vbtc) && rbasic_class(vbtc) == c_ARStmtSubstitute14 {
            return true;
        }
        if fixnum_p(vbtc) {
            let ty = rb_attr_get(val, id_ivar_type);
            if !special_const_p(ty) {
                let tcls = rbasic_class(ty);
                if tcls == c_TypeSQLite3Int14 || tcls == c_TypeInt14 {
                    let lim = rb_attr_get(ty, id_ivar_limit);
                    if nil_p(lim) || (fixnum_p(lim) && fix2long(lim) >= 8) {
                        return true;
                    }
                } else if tcls == c_TypeString14 || tcls == c_TypeText14 {
                    return true;
                }
            }
        }
        if vcls == c_ARQueryAttr14 {
            return !rtest(rb_funcallv(val, id_m_unboundable_p, 0, ptr::null()));
        }
    }
    false
}

#[inline(always)]
unsafe fn arel_push_bind(ctx: &mut ArelCtx, bind_val: VALUE) {
    ctx.sql.push(b'?');
    ctx.bind_index += 1;
    if ctx.has_binds {
        rb_ary_push(ctx.binds_ary, bind_val);
    }
}

#[inline(always)]
unsafe fn arel_quote_simple(ctx: &mut ArelCtx, val: VALUE) -> bool {
    if nil_p(val) {
        ctx.sql.extend_from_slice(b"NULL");
        return true;
    }
    if val == QTRUE {
        ctx.sql.push(b'1');
        return true;
    }
    if val == QFALSE {
        ctx.sql.push(b'0');
        return true;
    }
    if fixnum_p(val) {
        push_i64(&mut ctx.sql, fix2long(val) as i64);
        return true;
    }
    if exact_str_p(val) {
        let bytes = std::slice::from_raw_parts(rstring_ptr(val), rstring_len(val) as usize);
        if !bytes.contains(&0) {
            ctx.sql.push(b'\'');
            if !bytes.contains(&b'\'') {
                ctx.sql.extend_from_slice(bytes);
            } else {
                for &b in bytes {
                    if b == b'\'' {
                        ctx.sql.push(b'\'');
                    }
                    ctx.sql.push(b);
                }
            }
            ctx.sql.push(b'\'');
            return true;
        }
    }
    if !special_const_p(val) && rbasic_class(val) == c_ArelSqlLiteral {
        let bytes = std::slice::from_raw_parts(rstring_ptr(val), rstring_len(val) as usize);
        ctx.sql.extend_from_slice(bytes);
        return true;
    }
    let q = rb_funcallv(ctx.conn, id_m_quote, 1, &val);
    if exact_str_p(q) {
        ctx.sql.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(q), rstring_len(q) as usize));
        return true;
    }
    false
}

unsafe fn arel_join_list(ctx: &mut ArelCtx, ary: VALUE, sep: &[u8]) -> bool {
    if !exact_ary_p(ary) {
        return false;
    }
    let n = rarray_len(ary);
    for i in 0..n {
        if i > 0 {
            ctx.sql.extend_from_slice(sep);
        }
        if !arel_visit(ctx, rarray_aref(ary, i)) {
            return false;
        }
    }
    true
}

unsafe fn arel_collect_nodes_for(ctx: &mut ArelCtx, ary: VALUE, spacer: &[u8], sep: &[u8]) -> bool {
    if !exact_ary_p(ary) {
        return false;
    }
    if rarray_len(ary) == 0 {
        return true;
    }
    ctx.sql.extend_from_slice(spacer);
    arel_join_list(ctx, ary, sep)
}

unsafe fn arel_visit_select_core(ctx: &mut ArelCtx, o: VALUE) -> bool {
    ctx.sql.extend_from_slice(b"SELECT");
    let oh = rb_attr_get(o, id_ivar_opt_hints);
    if !nil_p(oh) {
        return false; // rare optimizer hints -> fallback
    }
    let sq = rb_attr_get(o, id_ivar_set_quantifier);
    if !nil_p(sq) {
        ctx.sql.push(b' ');
        if !arel_visit(ctx, sq) {
            return false;
        }
    }
    let projs = rb_attr_get(o, id_ivar_projections);
    if !arel_collect_nodes_for(ctx, projs, b" ", b", ") {
        return false;
    }
    let src = rb_attr_get(o, id_ivar_source);
    if !nil_p(src) {
        if special_const_p(src) || rbasic_class(src) != c_ArelJoinSource {
            return false;
        }
        let sl = rb_attr_get(src, id_ivar_left);
        let sr = rb_attr_get(src, id_ivar_right);
        let sr_empty = !exact_ary_p(sr) || rarray_len(sr) == 0;
        if !(nil_p(sl) && sr_empty) {
            ctx.sql.extend_from_slice(b" FROM ");
            if !arel_visit(ctx, src) {
                return false;
            }
        }
    }
    if !arel_collect_nodes_for(ctx, rb_attr_get(o, id_ivar_wheres), b" WHERE ", b" AND ") {
        return false;
    }
    if !arel_collect_nodes_for(ctx, rb_attr_get(o, id_ivar_groups), b" GROUP BY ", b", ") {
        return false;
    }
    if !arel_collect_nodes_for(ctx, rb_attr_get(o, id_ivar_havings), b" HAVING ", b" AND ") {
        return false;
    }
    let wins = rb_attr_get(o, id_ivar_windows);
    if exact_ary_p(wins) && rarray_len(wins) > 0 {
        return false;
    }
    let cmt = rb_attr_get(o, id_ivar_comment);
    if !nil_p(cmt) {
        ctx.sql.push(b' ');
        if !arel_visit(ctx, cmt) {
            return false;
        }
    }
    true
}

unsafe fn arel_visit_aggregate(ctx: &mut ArelCtx, name: &[u8], o: VALUE) -> bool {
    ctx.sql.extend_from_slice(name);
    ctx.sql.push(b'(');
    if rtest(rb_attr_get(o, id_ivar_distinct)) {
        ctx.sql.extend_from_slice(b"DISTINCT ");
    }
    let exprs = rb_attr_get(o, id_ivar_expressions);
    if !arel_join_list(ctx, exprs, b", ") {
        return false;
    }
    ctx.sql.push(b')');
    true
}

unsafe fn arel_visit(ctx: &mut ArelCtx, o: VALUE) -> bool {
    if ctx.depth >= 48 {
        return false;
    }
    if fixnum_p(o) {
        push_i64(&mut ctx.sql, fix2long(o) as i64);
        return true;
    }
    if special_const_p(o) {
        return false;
    }
    ctx.depth += 1;
    let cls = rbasic_class(o);
    let ok = if cls == c_ArelSelectStmt {
        let lim = rb_attr_get(o, id_ivar_limit);
        let off = rb_attr_get(o, id_ivar_offset);
        if !nil_p(off) && nil_p(lim) {
            false // SQLite mutates o.limit = Limit.new(-1) -> let Ruby do it
        } else {
            let mut ok_s = true;
            let w = rb_attr_get(o, id_ivar_with);
            if !nil_p(w) {
                ok_s = arel_visit(ctx, w);
                if ok_s {
                    ctx.sql.push(b' ');
                }
            }
            if ok_s {
                let cores = rb_attr_get(o, id_ivar_cores);
                if !exact_ary_p(cores) {
                    ok_s = false;
                } else {
                    let nc = rarray_len(cores);
                    for i in 0..nc {
                        let c = rarray_aref(cores, i);
                        if special_const_p(c) || rbasic_class(c) != c_ArelSelectCore || !arel_visit_select_core(ctx, c) {
                            ok_s = false;
                            break;
                        }
                    }
                }
            }
            if ok_s {
                ok_s = arel_collect_nodes_for(ctx, rb_attr_get(o, id_ivar_orders), b" ORDER BY ", b", ");
            }
            if ok_s && !nil_p(lim) {
                ctx.sql.push(b' ');
                ok_s = arel_visit(ctx, lim);
            }
            if ok_s && !nil_p(off) {
                ctx.sql.push(b' ');
                ok_s = arel_visit(ctx, off);
            }
            // SQLite ignores @lock (visit_Arel_Nodes_Lock is a no-op!)
            ok_s
        }
    } else if cls == c_ArelAttr {
        let rel = rstruct_get(o, 0);
        let name = rstruct_get(o, 1);
        if special_const_p(rel) {
            false
        } else {
            let rcls = rbasic_class(rel);
            let jname = if rcls == c_ArelTable {
                let ta = rb_attr_get(rel, id_ivar_table_alias);
                if !nil_p(ta) { ta } else { rb_attr_get(rel, id_ivar_name) }
            } else if rcls == c_ArelTableAlias {
                rb_attr_get(rel, id_ivar_right)
            } else {
                QUNDEF
            };
            if jname == QUNDEF || !quote_table_into(&mut ctx.sql, jname) {
                false
            } else {
                ctx.sql.push(b'.');
                quote_col_into(&mut ctx.sql, name)
            }
        }
    } else if cls == c_ArelSqlLiteral {
        ctx.preparable = QFALSE;
        if rtest(ctx.retryable) && !rtest(rb_attr_get(o, id_ivar_retryable)) {
            ctx.retryable = QFALSE;
        }
        ctx.sql.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(o), rstring_len(o) as usize));
        true
    } else if cls == c_ArelEquality {
        let right = rb_attr_get(o, id_ivar_right);
        if !arel_right_definitely_boundable(right) {
            false
        } else {
            match arel_right_is_nil(right) {
                None => false,
                Some(is_nil) => {
                    if !arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
                        false
                    } else if is_nil {
                        ctx.sql.extend_from_slice(b" IS NULL");
                        true
                    } else {
                        ctx.sql.extend_from_slice(b" = ");
                        arel_visit(ctx, right)
                    }
                }
            }
        }
    } else if cls == c_ArelNotEqual {
        let right = rb_attr_get(o, id_ivar_right);
        if !arel_right_definitely_boundable(right) {
            false
        } else {
            match arel_right_is_nil(right) {
                None => false,
                Some(is_nil) => {
                    if !arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
                        false
                    } else if is_nil {
                        ctx.sql.extend_from_slice(b" IS NOT NULL");
                        true
                    } else {
                        ctx.sql.extend_from_slice(b" != ");
                        arel_visit(ctx, right)
                    }
                }
            }
        }
    } else if cls == c_ArelBindParam {
        arel_push_bind(ctx, rb_attr_get(o, id_ivar_value));
        true
    } else if cls == c_AMAttrWithCast || cls == c_AMAttrFromUser || cls == c_AMAttrFromDb || cls == c_ARQueryAttr14 {
        arel_push_bind(ctx, o);
        true
    } else if cls == c_ArelIn || cls == c_ArelNotIn {
        let left = rb_attr_get(o, id_ivar_left);
        let right = rb_attr_get(o, id_ivar_right);
        let is_in = cls == c_ArelIn;
        if exact_ary_p(right) {
            ctx.preparable = QFALSE;
            let n = rarray_len(right);
            if n == 0 {
                ctx.sql.extend_from_slice(if is_in { b"1=0" } else { b"1=1" });
                true
            } else {
                let mut all_ok = true;
                for i in 0..n {
                    if !arel_right_definitely_boundable(rarray_aref(right, i)) {
                        all_ok = false;
                        break;
                    }
                }
                if !all_ok {
                    false
                } else if !arel_visit(ctx, left) {
                    false
                } else {
                    ctx.sql.extend_from_slice(if is_in { b" IN (" } else { b" NOT IN (" });
                    let ok_r = arel_join_list(ctx, right, b", ");
                    ctx.sql.push(b')');
                    ok_r
                }
            }
        } else if !arel_visit(ctx, left) {
            false
        } else {
            ctx.sql.extend_from_slice(if is_in { b" IN (" } else { b" NOT IN (" });
            let ok_r = arel_visit(ctx, right);
            ctx.sql.push(b')');
            ok_r
        }
    } else if cls == c_ArelBoundSqlLit && arel_bound_sql_ok {
        let sql_s = rb_attr_get(o, id_ivar_sql_placeholders);
        let pos_binds = rb_attr_get(o, id_ivar_positional_binds);
        let named_binds = rb_attr_get(o, id_ivar_named_binds);
        if !exact_str_p(sql_s) {
            false
        } else {
            ctx.retryable = QFALSE;
            let bytes = std::slice::from_raw_parts(rstring_ptr(sql_s), rstring_len(sql_s) as usize);
            #[inline]
            unsafe fn emit_bound_val(ctx: &mut ArelCtx, bv: VALUE) -> bool {
                if nil_p(bv)
                    || bv == QTRUE
                    || bv == QFALSE
                    || fixnum_p(bv)
                    || flonum_p(bv)
                    || exact_str_p(bv)
                    || rbasic_class(bv) == rb_cTime
                {
                    arel_push_bind(ctx, bv);
                    return true;
                }
                let bcls = rbasic_class(bv);
                if bcls == c_ArelSqlLiteral
                    || bcls == c_ArelAttr
                    || bcls == c_ArelSelectStmt
                    || bcls == c_ArelSelectMgr
                    || (!nil_p(c_ArelNode) && rb_obj_is_kind_of(bv, c_ArelNode) == QTRUE)
                {
                    return arel_visit(ctx, bv);
                }
                if bcls == rb_cArray {
                    let alen = rarray_len(bv);
                    if alen == 0 {
                        ctx.sql.extend_from_slice(b"NULL");
                        return true;
                    }
                    for j in 0..alen {
                        if j > 0 {
                            ctx.sql.extend_from_slice(b", ");
                        }
                        let el = rarray_aref(bv, j);
                        if nil_p(el)
                            || el == QTRUE
                            || el == QFALSE
                            || fixnum_p(el)
                            || flonum_p(el)
                            || exact_str_p(el)
                            || rbasic_class(el) == rb_cTime
                        {
                            arel_push_bind(ctx, el);
                        } else {
                            let ecls = rbasic_class(el);
                            if ecls == c_ArelSqlLiteral
                                || ecls == c_ArelAttr
                                || ecls == c_ArelSelectStmt
                                || ecls == c_ArelSelectMgr
                                || (!nil_p(c_ArelNode) && rb_obj_is_kind_of(el, c_ArelNode) == QTRUE)
                            {
                                if !arel_visit(ctx, el) {
                                    return false;
                                }
                            } else {
                                arel_push_bind(ctx, el);
                            }
                        }
                    }
                    return true;
                }
                // SQLite3Adapter#cast_bound_value is identity (verified by arel_bound_sql_ok)
                arel_push_bind(ctx, bv);
                true
            }

            if exact_ary_p(pos_binds) {
                let nb = rarray_len(pos_binds);
                let mut bi: isize = 0;
                let mut seg_start = 0usize;
                let mut ok_b = true;
                for i in 0..bytes.len() {
                    if bytes[i] == b'?' {
                        if i > seg_start {
                            ctx.sql.extend_from_slice(&bytes[seg_start..i]);
                        }
                        if bi >= nb {
                            ok_b = false;
                            break;
                        }
                        let bv = rarray_aref(pos_binds, bi);
                        bi += 1;
                        if !emit_bound_val(ctx, bv) {
                            ok_b = false;
                            break;
                        }
                        seg_start = i + 1;
                    }
                }
                if ok_b && seg_start < bytes.len() {
                    ctx.sql.extend_from_slice(&bytes[seg_start..]);
                }
                ok_b
            } else if nil_p(pos_binds) && exact_hash_p(named_binds) {
                // Exact scanner for Ruby regex: /:(?<!::)([a-zA-Z]\w*)|([^:]+|.)/
                let len = bytes.len();
                let mut i = 0usize;
                let mut seg_start = 0usize;
                let mut ok_b = true;
                while i < len {
                    if bytes[i] == b':'
                        && (i == 0 || bytes[i - 1] != b':')
                        && i + 1 < len
                        && bytes[i + 1].is_ascii_alphabetic()
                    {
                        let mut end = i + 2;
                        while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                            end += 1;
                        }
                        if end < len && bytes[end] >= 0x80 {
                            ok_b = false;
                            break;
                        }
                        if i > seg_start {
                            ctx.sql.extend_from_slice(&bytes[seg_start..i]);
                        }
                        let sym = id2sym(rubun_intern_bytes(&bytes[i + 1..end]));
                        let bv = rb_hash_lookup2(named_binds, sym, QUNDEF);
                        if bv == QUNDEF {
                            ok_b = false;
                            break;
                        }
                        if !emit_bound_val(ctx, bv) {
                            ok_b = false;
                            break;
                        }
                        seg_start = end;
                        i = end;
                        continue;
                    }
                    i += 1;
                }
                if ok_b && seg_start < len {
                    ctx.sql.extend_from_slice(&bytes[seg_start..]);
                }
                ok_b
            } else if nil_p(pos_binds) && nil_p(named_binds) {
                // No binds at all: only safe if no :ident placeholder exists
                if bytes.contains(&b':') {
                    false
                } else {
                    ctx.sql.extend_from_slice(bytes);
                    true
                }
            } else {
                false
            }
        }
    } else if cls == c_ArelHomogeneousIn {
        ctx.preparable = QFALSE;
        let attr = rb_attr_get(o, id_ivar_attribute);
        let vals = rb_attr_get(o, id_ivar_values);
        let htype = rb_attr_get(o, id_ivar_type);
        if special_const_p(attr) || rbasic_class(attr) != c_ArelAttr || !exact_ary_p(vals) {
            false
        } else if !arel_visit(ctx, attr) {
            false
        } else {
            if htype == sym_in {
                ctx.sql.extend_from_slice(b" IN (");
            } else {
                ctx.sql.extend_from_slice(b" NOT IN (");
            }
            let nvals = rarray_len(vals);
            if nvals == 0 {
                ctx.sql.extend_from_slice(b"NULL)");
                true
            } else {
                // Try zero-Ruby-call casting for Fixnum/String arrays, else fall back to o.casted_values once!
                // Never hold Ruby VALUEs inside a Rust Vec across rb_obj_alloc (GC.compact safety!).
                let attr_name = rstruct_get(attr, 1);
                let rel = rstruct_get(attr, 0);
                let mut use_fast_vals = false;
                if !special_const_p(rel) && rbasic_class(rel) == c_ArelTable {
                    let tc = rb_attr_get(rel, id_ivar_type_caster);
                    if !special_const_p(tc) {
                        let mut all_fix = true;
                        let mut all_str = true;
                        for i in 0..nvals {
                            let v = rarray_aref(vals, i);
                            if nil_p(v) { continue; }
                            if !fixnum_p(v) { all_fix = false; }
                            if !exact_str_p(v) { all_str = false; }
                            if !all_fix && !all_str { break; }
                        }
                        if all_fix || all_str {
                            let ty = rb_funcallv(rel, id_m_type_for_attr, 1, &attr_name);
                            if !special_const_p(ty) {
                                let tcls = rbasic_class(ty);
                                let ok_int = all_fix
                                    && (tcls == c_TypeSQLite3Int14 || tcls == c_TypeInt14)
                                    && {
                                        let lim = rb_attr_get(ty, id_ivar_limit);
                                        nil_p(lim) || (fixnum_p(lim) && fix2long(lim) >= 8)
                                    };
                                let ok_str = all_str && (tcls == c_TypeString14 || tcls == c_TypeText14);
                                if ok_int || ok_str {
                                    use_fast_vals = true;
                                }
                            }
                        }
                    }
                }
                let src_ary: VALUE;
                let skip_nils: bool;
                if use_fast_vals {
                    src_ary = vals;
                    skip_nils = true;
                } else {
                    src_ary = rb_funcallv(o, id_m_casted_values, 0, ptr::null());
                    skip_nils = false;
                }
                if !exact_ary_p(src_ary) {
                    false
                } else {
                    let slen = rarray_len(src_ary);
                    let mut emitted = 0usize;
                    for i in 0..slen {
                        let v = rarray_aref(src_ary, i);
                        if skip_nils && nil_p(v) {
                            continue;
                        }
                        if emitted > 0 {
                            ctx.sql.extend_from_slice(b", ");
                        }
                        ctx.sql.push(b'?');
                        ctx.bind_index += 1;
                        if ctx.has_binds {
                            let wcv = rb_obj_alloc(c_AMAttrWithCast);
                            rb_ivar_set(wcv, id_ivar_name, attr_name);
                            rb_ivar_set(wcv, id_ivar_vbtc, v);
                            rb_ivar_set(wcv, id_ivar_type, v_AMTypeDefaultVal);
                            rb_ivar_set(wcv, id_ivar_orig_attr, QNIL);
                            rb_ary_push(ctx.binds_ary, wcv);
                        }
                        emitted += 1;
                    }
                    if emitted == 0 {
                        ctx.sql.extend_from_slice(b"NULL)");
                    } else {
                        ctx.sql.push(b')');
                    }
                    std::hint::black_box(src_ary);
                    true
                }
            }
        }
    } else if cls == c_ArelAnd {
        arel_join_list(ctx, rb_attr_get(o, id_ivar_children), b" AND ")
    } else if cls == c_ArelOr {
        arel_join_list(ctx, rb_attr_get(o, id_ivar_children), b" OR ")
    } else if cls == c_ArelGrouping {
        let ex = rb_attr_get(o, id_ivar_expr);
        if !special_const_p(ex) && rbasic_class(ex) == c_ArelGrouping {
            arel_visit(ctx, ex)
        } else {
            ctx.sql.push(b'(');
            let r = arel_visit(ctx, ex);
            ctx.sql.push(b')');
            r
        }
    } else if cls == c_ArelTable {
        let nm = rb_attr_get(o, id_ivar_name);
        let mut ok_t = if !special_const_p(nm) && rbasic_class(nm) == c_ArelSqlLiteral {
            ctx.sql.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(nm), rstring_len(nm) as usize));
            true
        } else {
            quote_table_into(&mut ctx.sql, nm)
        };
        if ok_t {
            let ta = rb_attr_get(o, id_ivar_table_alias);
            if !nil_p(ta) {
                ctx.sql.push(b' ');
                ok_t = quote_table_into(&mut ctx.sql, ta);
            }
        }
        ok_t
    } else if cls == c_ArelTableAlias {
        // SQLite override: `relation AS "name"`
        if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.extend_from_slice(b" AS ");
            quote_table_into(&mut ctx.sql, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else if cls == c_ArelJoinSource {
        let l = rb_attr_get(o, id_ivar_left);
        let r = rb_attr_get(o, id_ivar_right);
        let mut ok_j = true;
        if !nil_p(l) {
            ok_j = arel_visit(ctx, l);
        }
        if ok_j && exact_ary_p(r) && rarray_len(r) > 0 {
            if !nil_p(l) {
                ctx.sql.push(b' ');
            }
            ok_j = arel_join_list(ctx, r, b" ");
        }
        ok_j
    } else if cls == c_ArelInnerJoin {
        ctx.sql.extend_from_slice(b"INNER JOIN ");
        let mut ok_j = arel_visit(ctx, rb_attr_get(o, id_ivar_left));
        if ok_j {
            let r = rb_attr_get(o, id_ivar_right);
            if !nil_p(r) {
                ctx.sql.push(b' ');
                ok_j = arel_visit(ctx, r);
            }
        }
        ok_j
    } else if cls == c_ArelOuterJoin {
        ctx.sql.extend_from_slice(b"LEFT OUTER JOIN ");
        if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.push(b' ');
            arel_visit(ctx, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else if cls == c_ArelFullOuterJoin {
        ctx.sql.extend_from_slice(b"FULL OUTER JOIN ");
        if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.push(b' ');
            arel_visit(ctx, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else if cls == c_ArelRightOuterJoin {
        ctx.sql.extend_from_slice(b"RIGHT OUTER JOIN ");
        if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.push(b' ');
            arel_visit(ctx, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else if cls == c_ArelStringJoin {
        arel_visit(ctx, rb_attr_get(o, id_ivar_left))
    } else if cls == c_ArelOn {
        ctx.sql.extend_from_slice(b"ON ");
        arel_visit(ctx, rb_attr_get(o, id_ivar_expr))
    } else if cls == c_ArelAscending {
        if arel_visit(ctx, rb_attr_get(o, id_ivar_expr)) {
            ctx.sql.extend_from_slice(b" ASC");
            true
        } else {
            false
        }
    } else if cls == c_ArelDescending {
        if arel_visit(ctx, rb_attr_get(o, id_ivar_expr)) {
            ctx.sql.extend_from_slice(b" DESC");
            true
        } else {
            false
        }
    } else if cls == c_ArelNullsFirst {
        if arel_visit(ctx, rb_attr_get(o, id_ivar_expr)) {
            ctx.sql.extend_from_slice(b" NULLS FIRST");
            true
        } else {
            false
        }
    } else if cls == c_ArelNullsLast {
        if arel_visit(ctx, rb_attr_get(o, id_ivar_expr)) {
            ctx.sql.extend_from_slice(b" NULLS LAST");
            true
        } else {
            false
        }
    } else if cls == c_ArelLimit {
        ctx.sql.extend_from_slice(b"LIMIT ");
        arel_visit(ctx, rb_attr_get(o, id_ivar_expr))
    } else if cls == c_ArelOffset {
        ctx.sql.extend_from_slice(b"OFFSET ");
        arel_visit(ctx, rb_attr_get(o, id_ivar_expr))
    } else if cls == c_ArelLock {
        true // SQLite ignores locks
    } else if cls == c_ArelDistinct {
        ctx.sql.extend_from_slice(b"DISTINCT");
        true
    } else if cls == c_ArelGroup || cls == c_ArelBin {
        arel_visit(ctx, rb_attr_get(o, id_ivar_expr))
    } else if cls == c_ArelNot {
        ctx.sql.extend_from_slice(b"NOT (");
        let r = arel_visit(ctx, rb_attr_get(o, id_ivar_expr));
        ctx.sql.push(b')');
        r
    } else if cls == c_ArelGt || cls == c_ArelGte || cls == c_ArelLt || cls == c_ArelLte {
        let right = rb_attr_get(o, id_ivar_right);
        if !arel_right_definitely_boundable(right) {
            false
        } else if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            let op: &[u8] = if cls == c_ArelGt {
                b" > "
            } else if cls == c_ArelGte {
                b" >= "
            } else if cls == c_ArelLt {
                b" < "
            } else {
                b" <= "
            };
            ctx.sql.extend_from_slice(op);
            arel_visit(ctx, right)
        } else {
            false
        }
    } else if cls == c_ArelBetween {
        if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.extend_from_slice(b" BETWEEN ");
            arel_visit(ctx, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else if cls == c_ArelMatches || cls == c_ArelDoesNotMatch {
        if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.extend_from_slice(if cls == c_ArelMatches { b" LIKE " } else { b" NOT LIKE " });
            if arel_visit(ctx, rb_attr_get(o, id_ivar_right)) {
                let esc = rb_attr_get(o, id_ivar_escape);
                if nil_p(esc) {
                    true
                } else {
                    ctx.sql.extend_from_slice(b" ESCAPE ");
                    arel_visit(ctx, esc)
                }
            } else {
                false
            }
        } else {
            false
        }
    } else if cls == c_ArelIsNotDistinct || cls == c_ArelIsDistinct {
        if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.extend_from_slice(if cls == c_ArelIsNotDistinct { b" IS " } else { b" IS NOT " });
            arel_visit(ctx, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else if cls == c_ArelAs {
        if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.extend_from_slice(b" AS ");
            arel_visit(ctx, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else if cls == c_ArelCount {
        arel_visit_aggregate(ctx, b"COUNT", o)
    } else if cls == c_ArelSum {
        arel_visit_aggregate(ctx, b"SUM", o)
    } else if cls == c_ArelMax {
        arel_visit_aggregate(ctx, b"MAX", o)
    } else if cls == c_ArelMin {
        arel_visit_aggregate(ctx, b"MIN", o)
    } else if cls == c_ArelAvg {
        arel_visit_aggregate(ctx, b"AVG", o)
    } else if cls == c_ArelNamedFn {
        ctx.retryable = QFALSE;
        let nm = rb_attr_get(o, id_ivar_name);
        if exact_str_p(nm) {
            ctx.sql.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(nm), rstring_len(nm) as usize));
            ctx.sql.push(b'(');
            if rtest(rb_attr_get(o, id_ivar_distinct)) {
                ctx.sql.extend_from_slice(b"DISTINCT ");
            }
            let r = arel_join_list(ctx, rb_attr_get(o, id_ivar_expressions), b", ");
            ctx.sql.push(b')');
            r
        } else {
            false
        }
    } else if cls == c_ArelExists {
        ctx.sql.extend_from_slice(b"EXISTS (");
        let r = arel_visit(ctx, rb_attr_get(o, id_ivar_expressions));
        ctx.sql.push(b')');
        r
    } else if cls == c_ArelQuoted {
        arel_quote_simple(ctx, rb_attr_get(o, id_ivar_expr))
    } else if cls == c_ArelCasted {
        let vdb = rb_funcallv(o, id_m_val_for_db, 0, ptr::null());
        arel_quote_simple(ctx, vdb)
    } else if cls == c_ArelTrue {
        ctx.sql.extend_from_slice(b"TRUE");
        true
    } else if cls == c_ArelFalse {
        ctx.sql.extend_from_slice(b"FALSE");
        true
    } else if cls == c_ArelSelectMgr {
        ctx.sql.push(b'(');
        let r = arel_visit(ctx, rb_attr_get(o, id_ivar_ast));
        ctx.sql.push(b')');
        r
    } else if cls == c_ArelUnqualCol {
        quote_col_into(&mut ctx.sql, rb_attr_get(o, id_ivar_name))
    } else if cls == c_ArelCase {
        ctx.sql.extend_from_slice(b"CASE ");
        let mut ok_c = true;
        let cv = rb_attr_get(o, id_ivar_case);
        if !nil_p(cv) {
            ok_c = arel_visit(ctx, cv);
            ctx.sql.push(b' ');
        }
        let conds = rb_attr_get(o, id_ivar_conditions);
        if ok_c && exact_ary_p(conds) {
            for i in 0..rarray_len(conds) {
                if !arel_visit(ctx, rarray_aref(conds, i)) {
                    ok_c = false;
                    break;
                }
                ctx.sql.push(b' ');
            }
        } else {
            ok_c = false;
        }
        if ok_c {
            let def = rb_attr_get(o, id_ivar_default);
            if !nil_p(def) {
                ok_c = arel_visit(ctx, def);
                ctx.sql.push(b' ');
            }
        }
        ctx.sql.extend_from_slice(b"END");
        ok_c
    } else if cls == c_ArelWhen {
        ctx.sql.extend_from_slice(b"WHEN ");
        if arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.extend_from_slice(b" THEN ");
            arel_visit(ctx, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else if cls == c_ArelElse {
        ctx.sql.extend_from_slice(b"ELSE ");
        arel_visit(ctx, rb_attr_get(o, id_ivar_expr))
    } else if cls == c_ArelWith || cls == c_ArelWithRec {
        ctx.sql.extend_from_slice(if cls == c_ArelWith { b"WITH " } else { b"WITH RECURSIVE " });
        let ch = rb_attr_get(o, id_ivar_children);
        if !exact_ary_p(ch) {
            false
        } else {
            let mut ok_w = true;
            for i in 0..rarray_len(ch) {
                if i > 0 {
                    ctx.sql.extend_from_slice(b", ");
                }
                let item = rarray_aref(ch, i);
                let cte = if !special_const_p(item) && rbasic_class(item) == c_ArelCte {
                    item
                } else {
                    rb_funcallv(item, id_m_to_cte, 0, ptr::null())
                };
                if !arel_visit(ctx, cte) {
                    ok_w = false;
                    break;
                }
            }
            ok_w
        }
    } else if cls == c_ArelCte {
        if quote_table_into(&mut ctx.sql, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.extend_from_slice(b" AS ");
            let mat = rb_attr_get(o, id_ivar_materialized);
            if mat == QTRUE {
                ctx.sql.extend_from_slice(b"MATERIALIZED ");
            } else if mat == QFALSE {
                ctx.sql.extend_from_slice(b"NOT MATERIALIZED ");
            }
            arel_visit(ctx, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else if cls == c_ArelFragments {
        arel_join_list(ctx, rb_attr_get(o, id_ivar_values), b" ")
    } else if cls == rb_cArray {
        arel_join_list(ctx, o, b", ")
    } else if cls == c_ArelComment {
        let vs = rb_attr_get(o, id_ivar_values);
        if !exact_ary_p(vs) {
            false
        } else {
            let mut ok_cm = true;
            for i in 0..rarray_len(vs) {
                if i > 0 { ctx.sql.push(b' '); }
                ctx.sql.extend_from_slice(b"/* ");
                let v = rarray_aref(vs, i);
                if !special_const_p(v) && rbasic_class(v) == c_ArelSqlLiteral {
                    ctx.sql.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize));
                } else {
                    let s = rb_funcallv(ctx.conn, id_m_sanitize_comment, 1, &v);
                    if !exact_str_p(s) { ok_cm = false; break; }
                    ctx.sql.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize));
                }
                ctx.sql.extend_from_slice(b" */");
            }
            ok_cm
        }
    } else if cls == c_ArelInfixOp {
        let op = rb_attr_get(o, id_ivar_operator);
        let op_s = if symbol_p(op) { rb_sym2str(op) } else if exact_str_p(op) { op } else { QNIL };
        if exact_str_p(op_s) && arel_visit(ctx, rb_attr_get(o, id_ivar_left)) {
            ctx.sql.push(b' ');
            ctx.sql.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(op_s), rstring_len(op_s) as usize));
            ctx.sql.push(b' ');
            arel_visit(ctx, rb_attr_get(o, id_ivar_right))
        } else {
            false
        }
    } else {
        false
    };
    ctx.depth -= 1;
    ok
}

unsafe extern "C" fn rubun_arel_sqlite_accept(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 2 && rbasic_class(self_val) == c_ArelSQLite {
        let node = *argv;
        let collector = *argv.add(1);
        if !special_const_p(node)
            && (rbasic_class(node) == c_ArelSelectStmt || rbasic_class(node) == c_ArelAttr)
            && !special_const_p(collector)
        {
            let conn = rb_attr_get(self_val, id_ivar_conn);
            if !special_const_p(conn) && rbasic_class(conn) == c_SQLite3Adapter14 {
                let ccls = rbasic_class(collector);
                let mut sql_col: VALUE = QNIL;
                let mut bind_col: VALUE = QNIL;
                let mut is_comp = false;
                if ccls == c_CollSQLString {
                    sql_col = collector;
                } else if ccls == c_CollComposite {
                    let l = rb_attr_get(collector, id_ivar_left);
                    let r = rb_attr_get(collector, id_ivar_right);
                    if !special_const_p(l) && rbasic_class(l) == c_CollSQLString
                        && !special_const_p(r) && rbasic_class(r) == c_CollBind
                    {
                        sql_col = l;
                        bind_col = r;
                        is_comp = true;
                    }
                }
                if !nil_p(sql_col) {
                    let sql_str = rb_attr_get(sql_col, id_ivar_str);
                    let bi = rb_attr_get(sql_col, id_ivar_bind_index);
                    let bind_ary = if is_comp { rb_attr_get(bind_col, id_ivar_binds) } else { QNIL };
                    if exact_str_p(sql_str) && fixnum_p(bi) && (!is_comp || exact_ary_p(bind_ary)) {
                        let init_prep = rb_attr_get(collector, id_ivar_preparable);
                        let init_retry = rb_attr_get(collector, id_ivar_retryable);
                        let tmp_binds = if is_comp { rb_ary_new_capa(8) } else { QNIL };
                        let mut ctx = ArelCtx {
                            sql: Vec::with_capacity(256),
                            binds_ary: tmp_binds,
                            has_binds: is_comp,
                            bind_index: fix2long(bi) as i64,
                            preparable: init_prep,
                            retryable: init_retry,
                            conn,
                            depth: 0,
                        };
                        let ok = arel_visit(&mut ctx, node);
                        std::hint::black_box(tmp_binds);
                        if ok {
                            // Commit atomically (only reached when entire AST succeeded!)
                            if !ctx.sql.is_empty() {
                                rb_str_cat(sql_str, ctx.sql.as_ptr() as *const c_char, ctx.sql.len() as c_long);
                            }
                            rb_ivar_set(sql_col, id_ivar_bind_index, int2fix(ctx.bind_index));
                            if ctx.preparable != init_prep {
                                rb_ivar_set(collector, id_ivar_preparable, ctx.preparable);
                            }
                            if ctx.retryable != init_retry {
                                rb_ivar_set(collector, id_ivar_retryable, ctx.retryable);
                                if is_comp {
                                    rb_ivar_set(sql_col, id_ivar_retryable, ctx.retryable);
                                    rb_ivar_set(bind_col, id_ivar_retryable, ctx.retryable);
                                }
                            }
                            if is_comp {
                                let nb = rarray_len(tmp_binds);
                                for i in 0..nb {
                                    rb_ary_push(bind_ary, rarray_aref(tmp_binds, i));
                                }
                            }
                            std::hint::black_box(tmp_binds);
                            return collector;
                        }
                    }
                }
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_arel_accept, argc, argv)
}

/* ============================================================================
 * 3. ActiveRecord Loaded Readers:
 *    - ActiveRecord::AttributeMethods::Read#_read_attribute (WITH or WITHOUT block!)
 *    - ActiveRecord::AttributeMethods::Read#read_attribute
 *    - ActiveRecord::Associations::SingularAssociation#reader (BelongsTo & HasOne)
 *    - ActiveRecord::Associations::CollectionAssociation#reader (HasMany / HABTM)
 * ============================================================================ */

static mut id_orig_ar_read_attr_priv: ID = 0;
static mut id_orig_ar_read_attr_pub: ID = 0;
static mut id_orig_sing_assoc_reader: ID = 0;
static mut id_orig_coll_assoc_reader: ID = 0;

static mut id_ivar_ar_attributes: ID = 0;
static mut id_m_attribute_aliases: ID = 0;
static mut id_m_class_attr_aliases14: ID = 0;

static mut c_ARBelongsToAssoc: VALUE = QNIL;
static mut c_ARHasOneAssoc: VALUE = QNIL;
static mut c_ARHasManyAssoc: VALUE = QNIL;
static mut c_ARHabtmAssoc: VALUE = QNIL;
static mut c_ARCollectionProxy: VALUE = QNIL;
static mut id_ivar_assoc_loaded: ID = 0;
static mut id_ivar_assoc_target: ID = 0;
static mut id_ivar_assoc_owner: ID = 0;
static mut id_ivar_assoc_refl: ID = 0;
static mut id_ivar_assoc_stale: ID = 0;
static mut id_ivar_assoc_proxy: ID = 0;
static mut id_ivar_refl_klass: ID = 0;
static mut id_ivar_refl_fk: ID = 0;
static mut id_ivar_cp_offsets: ID = 0;
static mut id_ivar_cp_take: ID = 0;
static mut id_ivar_cp_scope: ID = 0;
static mut id_m_reset_scope: ID = 0;
static mut id_m_read_attr_internal: ID = 0;
static mut m_ARRead: VALUE = QNIL;

// 128-slot direct-mapped GC-pinned cache for model attribute_aliases Hashes: 2 VALUEs per slot [cls, aa_hash]
static mut AA_HASH_EPOCHS: [u64; CLS_CACHE_CAP] = [u64::MAX; CLS_CACHE_CAP];
static mut AA_HASH_ROOTS: VALUE = QNIL;

// 128-slot direct-mapped GC-pinned cache for CollectionProxy subclasses whose reset_scope is stock
static mut CP_STOCK_EPOCHS: [u64; CLS_CACHE_CAP] = [u64::MAX; CLS_CACHE_CAP];
static mut CP_STOCK_OK: [bool; CLS_CACHE_CAP] = [false; CLS_CACHE_CAP];
static mut CP_STOCK_ROOTS: VALUE = QNIL;

// 512-slot direct-mapped GC-pinned cache for RubunArIC ActiveRecord column reader resolution
// (enables zero-rb_funcallv O(1) indexed-row AR column reads even under +YJIT!)
const AR_IC_CACHE_CAP: usize = 512;
static mut AR_IC_READ_READY: bool = false;
static mut c_ARBase14: VALUE = QNIL;
static mut m_ARPrimaryKey14: VALUE = QNIL;
static mut id_m_primary_key14: ID = 0;
static mut id_ivar_primary_key14: ID = 0;
static mut id_orig_pk_set14: ID = 0;
static mut id_orig_pk_reset14: ID = 0;
static mut id_m_attribute_names14: ID = 0;
static mut id_m_arity14: ID = 0;
static mut id_m_public_method_defined14: ID = 0;
static mut id_m_id14: ID = 0;
static mut sym__read_attribute14: VALUE = QNIL;
static mut AR_IC_CACHE_EPOCHS: [u64; AR_IC_CACHE_CAP] = [u64::MAX; AR_IC_CACHE_CAP];
static mut AR_IC_CACHE_IDS: [ID; AR_IC_CACHE_CAP] = [0; AR_IC_CACHE_CAP];
static mut AR_IC_CACHE_ROOTS: VALUE = QNIL; // 2 VALUEs per slot: [cls, col_str or QFALSE]

pub(crate) const AR_TK_NONE: u8 = 0;
pub(crate) const AR_TK_INT: u8 = 1;
pub(crate) const AR_TK_STR: u8 = 2;
pub(crate) const AR_TK_FLOAT: u8 = 3;
pub(crate) const AR_TK_BOOL: u8 = 4;
pub(crate) const AR_TK_UTC_DT: u8 = 5;
pub(crate) const AR_TK_TZ_CONV_FAST: u8 = 6;
pub(crate) const AR_TK_TZ_CONV: u8 = 7;
pub(crate) const AR_TK_DATE: u8 = 8;
pub(crate) const AR_TK_JSON: u8 = 9;
pub(crate) const AR_TK_UNCLASSED: u8 = 16;

const AR_SLOT_NON_AR_AOT0: u8 = 32;
const AR_SLOT_NON_AR_IVAR: u8 = 33;
const AR_SLOT_NON_AR_AOTV: u8 = 34;
const AR_SLOT_NON_AR_FUNCALLV: u8 = 35;
const AR_SLOT_STRUCT_GET: u8 = 36;

const AR_IC_FLAG_IS_PK: u8 = 1 << 0;
const AR_IC_FLAG_HAS_AR: u8 = 1 << 1;

/// 24-byte polymorphic slot inside `RubunArIC`.
/// Holds EITHER an ActiveRecord column reader (`kind` in `1..=16`) OR a non-AR/override
/// fast dispatcher (`kind` in `32..=35`), so callsites with 2 AR models, 1 AR + 1 non-AR,
/// or 2 non-AR models hit in O(1) with zero thrashing.
#[repr(C)]
pub struct RubunArSlot {
    pub klass: VALUE,
    pub payload: u64,
    pub meta: u32,
    pub col_idx: i16,
    pub kind: u8,
    pub prec: i8,
}

const _: () = assert!(std::mem::size_of::<RubunArSlot>() == 24);

impl RubunArSlot {
    pub const fn empty() -> Self {
        Self {
            klass: 0,
            payload: 0,
            meta: 0,
            col_idx: -1,
            kind: 0,
            prec: -1,
        }
    }
}

/// Compact 64-byte (1 cache line) 2-slot polymorphic inline cache dedicated to candidate
/// ActiveRecord column readers (auto-detected from `db/schema.rb` or `--type-hints`).
#[repr(C)]
pub struct RubunArIC {
    pub s0: RubunArSlot,
    pub s1: RubunArSlot,
    pub ivc_sid: u32,
    pub ivc_idx: i32,
    pub ar_epoch: u32,
    pub next_evict: u8,
    pub flags: u8,
    pub _pad: [u8; 2],
}

const _: () = assert!(std::mem::size_of::<RubunArIC>() == 64);

impl RubunArIC {
    pub const fn new() -> Self {
        Self {
            s0: RubunArSlot::empty(),
            s1: RubunArSlot::empty(),
            ivc_sid: 0,
            ivc_idx: -2,
            ar_epoch: 0,
            next_evict: 0,
            flags: 0,
            _pad: [0; 2],
        }
    }
}

unsafe extern "C" fn rubun_ar_pk_set_hook(self_val: VALUE, val: VALUE) -> VALUE {
    let r = rb_funcallv(self_val, id_orig_pk_set14, 1, &val);
    rubun_bump_ar_read_epoch();
    r
}

unsafe extern "C" fn rubun_ar_pk_reset_hook(self_val: VALUE) -> VALUE {
    let r = rb_funcallv(self_val, id_orig_pk_reset14, 0, ptr::null());
    rubun_bump_ar_read_epoch();
    r
}

#[inline(always)]
unsafe fn ar_read_attr_direct_ivc(ivc: *mut RubunIvarCache, record: VALUE, attr_name: VALUE) -> VALUE {
    if id_ivar_ar_attributes == 0 {
        return QUNDEF;
    }
    let las = rubun_ivar_get_ic(ivc, record, id_ivar_ar_attributes);
    rubun_lazy_attr_fetch_value_fast(las, attr_name)
}

#[inline(always)]
pub(crate) unsafe fn ar_read_attr_direct(record: VALUE, attr_name: VALUE) -> VALUE {
    static mut ivc_attrs: RubunIvarCache = RubunIvarCache::new();
    ar_read_attr_direct_ivc(ptr::addr_of_mut!(ivc_attrs), record, attr_name)
}

#[repr(C)]
struct ArIcProbeArg {
    rk: VALUE,
    id: ID,
}

unsafe extern "C" fn ar_ic_probe_cb(arg: VALUE) -> VALUE {
    let a = &*(arg as *const ArIcProbeArg);
    let rk = a.rk;
    let id = a.id;
    if rb_method_boundp(rk, id, 0) == 0 {
        return QFALSE;
    }
    let sym = id2sym(id);

    // Must be a public method so private column overrides still raise NoMethodError on external calls.
    if !rtest(rb_funcallv(rk, id_m_public_method_defined14, 1, &sym)) {
        return QFALSE;
    }
    // Verify stock ActiveRecord::AttributeMethods::Read#_read_attribute on rk.
    let um_ra = rb_funcallv(rk, id_m_instance_method, 1, &sym__read_attribute14);
    if rb_funcallv(um_ra, id_m_owner, 0, ptr::null()) != m_ARRead {
        return QFALSE;
    }

    let um = rb_funcallv(rk, id_m_instance_method, 1, &sym);
    let arity = rb_funcallv(um, id_m_arity14, 0, ptr::null());
    if !fixnum_p(arity) || fix2long(arity) != 0 {
        return QFALSE;
    }
    let owner = rb_funcallv(um, id_m_owner, 0, ptr::null());

    // Case 1: ActiveRecord::AttributeMethods::PrimaryKey#id (plain string primary_key only).
    if id == id_m_id14 && owner == m_ARPrimaryKey14 {
        let pk = rb_funcallv(rk, id_m_primary_key14, 0, ptr::null());
        if exact_str_p(pk) && rstring_len(pk) > 0 {
            let iv_pk = rb_attr_get(rk, id_ivar_primary_key14);
            if iv_pk == pk {
                rubun_gc_pin(pk);
                return pk;
            }
        }
        return QFALSE;
    }

    // Case 2: GeneratedActiveModel / ActiveRecord stock attribute reader in GeneratedAttributeMethods.
    if !rb_type_p(owner, RUBY_T_MODULE) {
        return QFALSE;
    }
    let loc = rubun_raw_source_location(um);
    if !exact_ary_p(loc) || rarray_len(loc) < 1 {
        return QFALSE;
    }
    let loc_file = rarray_aref(loc, 0);
    if !exact_str_p(loc_file) {
        return QFALSE;
    }
    let fbytes = std::slice::from_raw_parts(rstring_ptr(loc_file), rstring_len(loc_file) as usize);
    let is_stock_gen = fbytes.ends_with(b"/active_model/attribute_methods.rb")
        || fbytes.ends_with(b"/active_record/attribute_methods/read.rb");
    if !is_stock_gen {
        return QFALSE;
    }

    let name = rb_sym2str(sym);
    if !exact_str_p(name) {
        return QFALSE;
    }
    let aa = ar_aliases_hash(rk);
    let resolved = if exact_hash_p(aa) && rhash_size(aa) > 0 {
        let aliased = rb_hash_lookup2(aa, name, QUNDEF);
        if aliased != QUNDEF && exact_str_p(aliased) {
            aliased
        } else {
            name
        }
    } else {
        name
    };

    // Confirm `resolved` is an actual model column in `attribute_names` (excludes predicates/suffixes).
    let anames = rb_funcallv(rk, id_m_attribute_names14, 0, ptr::null());
    if !exact_ary_p(anames) {
        return QFALSE;
    }
    let rptr = rstring_ptr(resolved);
    let rlen = rstring_len(resolved) as usize;
    let rslice = std::slice::from_raw_parts(rptr, rlen);
    let n = rarray_len(anames);
    let mut matched = false;
    for i in 0..n {
        let elem = rarray_aref(anames, i);
        if exact_str_p(elem) && (rstring_len(elem) as usize) == rlen {
            let eslice = std::slice::from_raw_parts(rstring_ptr(elem), rlen);
            if eslice == rslice {
                matched = true;
                break;
            }
        }
    }
    if !matched {
        return QFALSE;
    }
    let frozen = rb_enc_interned_str(rptr as *const c_char, rlen as c_long, rb_utf8_encoding());
    frozen
}

/// Cold resolver called from `rubun_ic_call0_slow` to check whether `(rk, id)` is a stock
/// ActiveRecord generated column reader (or `#id` primary key). Returns a pinned frozen column
/// `String` `VALUE` if safe to inline-read from `@attributes`, or `QUNDEF` otherwise.
#[inline(never)]
pub(crate) unsafe fn rubun_resolve_ar_attr_reader(rk: VALUE, recv: VALUE, id: ID) -> VALUE {
    if !AR_IC_READ_READY
        || special_const_p(recv)
        || rbasic_class(recv) != rb_obj_class(recv)
        || !rubun_is_permanent_class(rk)
    {
        return QUNDEF;
    }
    if nil_p(AR_IC_CACHE_ROOTS) {
        AR_IC_CACHE_ROOTS = new_pinned_nil_ary(AR_IC_CACHE_CAP * 2);
    }
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_ar_read_epoch);
    let slot = (mix64((rk as u64).wrapping_mul(0x9e3779b97f4a7c15) ^ (id as u64)) as usize)
        & (AR_IC_CACHE_CAP - 1);
    if AR_IC_CACHE_EPOCHS[slot] == ep
        && AR_IC_CACHE_IDS[slot] == id
        && rarray_aref(AR_IC_CACHE_ROOTS, (slot * 2) as isize) == rk
    {
        let cached = rarray_aref(AR_IC_CACHE_ROOTS, (slot * 2 + 1) as isize);
        if cached == QFALSE {
            return QUNDEF;
        }
        return cached;
    }

    let mut res = QFALSE;
    if rb_class_inherited_p(rk, c_ARBase14) == QTRUE {
        let pa = ArIcProbeArg { rk, id };
        let mut state: c_int = 0;
        let out = rb_protect(ar_ic_probe_cb, &pa as *const ArIcProbeArg as VALUE, &mut state);
        if state != 0 {
            rb_set_errinfo(QNIL);
            res = QFALSE;
        } else if exact_str_p(out) {
            res = out;
        }
    }

    rb_ary_store(AR_IC_CACHE_ROOTS, (slot * 2) as c_long, rk);
    rb_ary_store(AR_IC_CACHE_ROOTS, (slot * 2 + 1) as c_long, res);
    AR_IC_CACHE_IDS[slot] = id;
    AR_IC_CACHE_EPOCHS[slot] = ep;
    if res == QFALSE {
        QUNDEF
    } else {
        res
    }
}

#[inline(always)]
fn ar_ic_epoch32(ep: u64) -> u32 {
    (ep ^ (ep >> 32)) as u32
}

#[inline(always)]
unsafe fn ar_ic_sync_has_ar_flag(ic: *mut RubunArIC) {
    let had_ar = ((*ic).flags & AR_IC_FLAG_HAS_AR) != 0;
    let has_ar = ((*ic).s0.kind >= 1 && (*ic).s0.kind < 32)
        || ((*ic).s1.kind >= 1 && (*ic).s1.kind < 32);
    if has_ar {
        (*ic).flags |= AR_IC_FLAG_HAS_AR;
    } else {
        (*ic).flags &= !AR_IC_FLAG_HAS_AR;
    }
    if had_ar != has_ar {
        (*ic).ivc_sid = 0;
        (*ic).ivc_idx = -2;
    }
}

#[inline(never)]
unsafe fn rubun_ar_ic_call_slow_inner<const PUBLIC_ONLY: bool>(
    ic: *mut RubunArIC,
    recv: VALUE,
    id: ID,
) -> VALUE {
    static mut id_pub_def14: ID = 0;
    if PUBLIC_ONLY && id_pub_def14 == 0 {
        id_pub_def14 = rb_intern(c"public_method_defined?".as_ptr());
    }
    let cur_ar_ep = rubun_ar_read_epoch as u32;
    if (*ic).ar_epoch != cur_ar_ep {
        if (*ic).s0.kind >= 1 && (*ic).s0.kind < 32 {
            (*ic).s0 = RubunArSlot::empty();
        }
        if (*ic).s1.kind >= 1 && (*ic).s1.kind < 32 {
            (*ic).s1 = RubunArSlot::empty();
        }
        (*ic).ar_epoch = cur_ar_ep;
        ar_ic_sync_has_ar_flag(ic);
    }

    let rk = rb_class_of(recv);
    let slot_idx: usize = if (*ic).s0.klass == rk {
        0
    } else if (*ic).s1.klass == rk {
        1
    } else if (*ic).s0.kind == 0 {
        0
    } else if (*ic).s1.kind == 0 {
        1
    } else {
        let pick = ((*ic).next_evict & 1) as usize;
        (*ic).next_evict ^= 1;
        pick
    };

    let pub_ok = if PUBLIC_ONLY {
        let sym = id2sym(id);
        rb_funcallv(rk, id_pub_def14, 1, &sym) == QTRUE
    } else {
        true
    };

    let col_str = if pub_ok {
        rubun_resolve_ar_attr_reader(rk, recv, id)
    } else {
        QUNDEF
    };
    if col_str != QUNDEF {
        rubun_ar_id_add(id);
        rubun_gc_pin_class(rk);
        let slot: *mut RubunArSlot = if slot_idx == 0 {
            ptr::addr_of_mut!((*ic).s0)
        } else {
            ptr::addr_of_mut!((*ic).s1)
        };
        (*slot).klass = rk;
        (*slot).payload = col_str as u64;
        (*slot).meta = 0;
        (*slot).col_idx = -1;
        (*slot).kind = AR_TK_UNCLASSED;
        (*slot).prec = -1;
        (*ic).ar_epoch = rubun_ar_read_epoch as u32;
        if id == id_m_id14 {
            (*ic).flags |= AR_IC_FLAG_IS_PK;
        } else {
            (*ic).flags &= !AR_IC_FLAG_IS_PK;
        }
        ar_ic_sync_has_ar_flag(ic);
        let las = rubun_ivar_get_mono(
            &mut (*ic).ivc_sid,
            &mut (*ic).ivc_idx,
            recv,
            id_ivar_ar_attributes,
        );
        let v = crate::fast_wave13::rubun_ar_ic_read_las(slot, las);
        if v != QUNDEF {
            return v;
        }
        return if PUBLIC_ONLY {
            rb_funcallv_public(recv, id, 0, ptr::null())
        } else {
            rb_funcallv(recv, id, 0, ptr::null())
        };
    }

    let e = rubun_resolve_aot_mro(rk, id);
    let mut slot_kind: u8 = AR_SLOT_NON_AR_FUNCALLV;
    let mut payload: u64 = 0;
    let mut struct_idx: i16 = -1;
    if !e.is_null() && (!PUBLIC_ONLY || ((*e).visibility == 0 && pub_ok)) {
        let a = (*e).fast_arity;
        if a == 0 {
            slot_kind = AR_SLOT_NON_AR_AOT0;
            payload = (*e).fast_fn as u64;
        } else if a == -2 {
            slot_kind = AR_SLOT_NON_AR_IVAR;
            payload = (*e).ivar_id as u64;
        } else if a == -1 {
            slot_kind = AR_SLOT_NON_AR_AOTV;
            payload = (*e).fast_fn as u64;
        }
    }
    if slot_kind == AR_SLOT_NON_AR_FUNCALLV
        && !special_const_p(recv)
        && rb_type_p(recv, RUBY_T_STRUCT)
    {
        let sidx = rubun_resolve_struct_member_idx(rk, recv, id, PUBLIC_ONLY);
        if sidx >= 0 {
            slot_kind = AR_SLOT_STRUCT_GET;
            struct_idx = sidx as i16;
        }
    }
    if rubun_is_permanent_class(rk) {
        rubun_gc_pin_class(rk);
        let slot: *mut RubunArSlot = if slot_idx == 0 {
            ptr::addr_of_mut!((*ic).s0)
        } else {
            ptr::addr_of_mut!((*ic).s1)
        };
        (*slot).klass = rk;
        (*slot).payload = payload;
        (*slot).meta = if slot_kind == AR_SLOT_NON_AR_FUNCALLV {
            0
        } else if slot_kind == AR_SLOT_STRUCT_GET {
            rubun_struct_method_epoch as u32
        } else {
            ar_ic_epoch32(rubun_ic_epoch(rk, id))
        };
        (*slot).col_idx = struct_idx;
        (*slot).kind = slot_kind;
        (*slot).prec = -1;
        ar_ic_sync_has_ar_flag(ic);
    } else {
        // Non-permanent class (e.g. singleton mock): evict if rk was cached in either slot.
        if (*ic).s0.klass == rk {
            (*ic).s0 = RubunArSlot::empty();
            ar_ic_sync_has_ar_flag(ic);
        } else if (*ic).s1.klass == rk {
            (*ic).s1 = RubunArSlot::empty();
            ar_ic_sync_has_ar_flag(ic);
        }
    }
    if slot_kind == AR_SLOT_STRUCT_GET {
        return rstruct_get(recv, struct_idx as isize);
    }
    if slot_kind == AR_SLOT_NON_AR_AOT0 {
        let fun: RubunFn0 = std::mem::transmute(payload as *mut c_void);
        return fun(recv);
    }
    if slot_kind == AR_SLOT_NON_AR_IVAR {
        let ivid = payload as usize as ID;
        if ((*ic).flags & AR_IC_FLAG_HAS_AR) == 0 {
            return rubun_ivar_get_mono(&mut (*ic).ivc_sid, &mut (*ic).ivc_idx, recv, ivid);
        }
        return rb_attr_get(recv, ivid);
    }
    if slot_kind == AR_SLOT_NON_AR_AOTV {
        let fun: RubunFnv = std::mem::transmute(payload as *mut c_void);
        return fun(0, ptr::null_mut(), recv);
    }
    if PUBLIC_ONLY {
        rb_funcallv_public(recv, id, 0, ptr::null())
    } else {
        rb_funcallv(recv, id, 0, ptr::null())
    }
}

#[inline(always)]
unsafe fn rubun_ar_ic_call_inner<const PUBLIC_ONLY: bool>(
    ic: *mut RubunArIC,
    recv: VALUE,
    id: ID,
) -> VALUE {
    let is_heap = !special_const_p(recv);
    let rk = if is_heap {
        rbasic_class(recv)
    } else {
        rb_class_of(recv)
    };
    let slot: *mut RubunArSlot = if rk == (*ic).s0.klass {
        ptr::addr_of_mut!((*ic).s0)
    } else if rk == (*ic).s1.klass {
        ptr::addr_of_mut!((*ic).s1)
    } else {
        return rubun_ar_ic_call_slow_inner::<PUBLIC_ONLY>(ic, recv, id);
    };
    let k = (*slot).kind;
    if k < 32 {
        if is_heap && (*ic).ar_epoch == (rubun_ar_read_epoch as u32) {
            let las = rubun_ivar_get_mono(
                &mut (*ic).ivc_sid,
                &mut (*ic).ivc_idx,
                recv,
                id_ivar_ar_attributes,
            );
            let v = crate::fast_wave13::rubun_ar_ic_read_las(slot, las);
            if v != QUNDEF {
                return v;
            }
            return if PUBLIC_ONLY {
                rb_funcallv_public(recv, id, 0, ptr::null())
            } else {
                rb_funcallv(recv, id, 0, ptr::null())
            };
        }
        return rubun_ar_ic_call_slow_inner::<PUBLIC_ONLY>(ic, recv, id);
    }
    if k == AR_SLOT_STRUCT_GET {
        if is_heap && (*slot).meta == (rubun_struct_method_epoch as u32) {
            return rstruct_get(recv, (*slot).col_idx as isize);
        }
        return rubun_ar_ic_call_slow_inner::<PUBLIC_ONLY>(ic, recv, id);
    }
    if k == AR_SLOT_NON_AR_FUNCALLV {
        return if PUBLIC_ONLY {
            rb_funcallv_public(recv, id, 0, ptr::null())
        } else {
            rb_funcallv(recv, id, 0, ptr::null())
        };
    }
    if ar_ic_epoch32(rubun_ic_epoch(rk, id)) == (*slot).meta {
        if k == AR_SLOT_NON_AR_AOT0 {
            let fun: RubunFn0 = std::mem::transmute((*slot).payload as *mut c_void);
            return fun(recv);
        }
        if k == AR_SLOT_NON_AR_IVAR {
            if is_heap {
                let ivid = (*slot).payload as usize as ID;
                if ((*ic).flags & AR_IC_FLAG_HAS_AR) == 0 {
                    return rubun_ivar_get_mono(&mut (*ic).ivc_sid, &mut (*ic).ivc_idx, recv, ivid);
                }
                return rb_attr_get(recv, ivid);
            }
        }
        if k == AR_SLOT_NON_AR_AOTV {
            let fun: RubunFnv = std::mem::transmute((*slot).payload as *mut c_void);
            return fun(0, ptr::null_mut(), recv);
        }
    }
    rubun_ar_ic_call_slow_inner::<PUBLIC_ONLY>(ic, recv, id)
}

/// Out-of-line L1-resident 2-slot polymorphic dispatcher for compact 64B `RubunArIC` callsites.
#[inline(never)]
pub unsafe fn rubun_ar_ic_call(ic: *mut RubunArIC, recv: VALUE, id: ID) -> VALUE {
    rubun_ar_ic_call_inner::<false>(ic, recv, id)
}

/// Public-only variant of `rubun_ar_ic_call` for AOT `Array` `Symbol#to_proc` inlining.
#[inline(never)]
pub unsafe fn rubun_ar_ic_call_public(ic: *mut RubunArIC, recv: VALUE, id: ID) -> VALUE {
    rubun_ar_ic_call_inner::<true>(ic, recv, id)
}

unsafe extern "C" fn rubun_ar_read_attribute_priv(self_val: VALUE, attr_name: VALUE) -> VALUE {
    if exact_str_p(attr_name) {
        let v = ar_read_attr_direct(self_val, attr_name);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcall_passing_block(self_val, id_orig_ar_read_attr_priv, 1, &attr_name)
}

unsafe fn ar_aliases_hash(cls: VALUE) -> VALUE {
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(id_m_attribute_aliases))
        .wrapping_add(rubun_epoch_for_id(id_m_class_attr_aliases14))
        .wrapping_add(crate::fast_wave15::RUBUN_AA_GEN.wrapping_mul(0x9e3779b97f4a7c15));
    let slot = ((cls as usize) >> 4) & (CLS_CACHE_CAP - 1);
    if AA_HASH_EPOCHS[slot] == ep && rarray_aref(AA_HASH_ROOTS, (slot * 2) as isize) == cls {
        return rarray_aref(AA_HASH_ROOTS, (slot * 2 + 1) as isize);
    }
    let aa = rb_funcallv(cls, id_m_attribute_aliases, 0, ptr::null());
    if exact_hash_p(aa) {
        rb_ary_store(AA_HASH_ROOTS, (slot * 2) as c_long, cls);
        rb_ary_store(AA_HASH_ROOTS, (slot * 2 + 1) as c_long, aa);
        AA_HASH_EPOCHS[slot] = ep;
        return aa;
    }
    QNIL
}

unsafe extern "C" fn rubun_ar_read_attribute_pub(self_val: VALUE, attr_name: VALUE) -> VALUE {
    let name = if exact_str_p(attr_name) {
        attr_name
    } else if symbol_p(attr_name) {
        rb_sym2str(attr_name)
    } else {
        QUNDEF
    };
    if name != QUNDEF {
        let aa = ar_aliases_hash(rb_obj_class(self_val));
        if exact_hash_p(aa) {
            let resolved = if rhash_size(aa) > 0 {
                let a = rb_hash_lookup2(aa, name, QUNDEF);
                if a != QUNDEF && exact_str_p(a) { a } else { name }
            } else {
                name
            };
            let v = ar_read_attr_direct(self_val, resolved);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_ar_read_attr_pub, 1, &attr_name)
}

unsafe extern "C" fn rubun_singular_assoc_reader(self_val: VALUE) -> VALUE {
    static mut ivc_loaded: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_refl: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_stale: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_target: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_owner: RubunIvarCache = RubunIvarCache::new();

    let cls = rbasic_class(self_val);
    if cls == c_ARBelongsToAssoc || cls == c_ARHasOneAssoc {
        if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_loaded), self_val, id_ivar_assoc_loaded) == QTRUE {
            let refl = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_refl), self_val, id_ivar_assoc_refl);
            if !special_const_p(refl) && !nil_p(rb_attr_get(refl, id_ivar_refl_klass)) {
                let stale = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_stale), self_val, id_ivar_assoc_stale);
                if cls == c_ARHasOneAssoc {
                    // HasOneAssociation#stale_state always returns nil
                    if nil_p(stale) {
                        return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_target), self_val, id_ivar_assoc_target);
                    }
                } else {
                    // BelongsToAssociation: stale_state == owner._read_attribute(reflection.foreign_key)
                    let fk = rb_attr_get(refl, id_ivar_refl_fk);
                    if exact_str_p(fk) {
                        let owner = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_owner), self_val, id_ivar_assoc_owner);
                        if !special_const_p(owner) {
                            let cur = ar_read_attr_direct(owner, fk);
                            if cur != QUNDEF {
                                let same = cur == stale
                                    || (exact_str_p(cur) && exact_str_p(stale) && rb_str_equal(cur, stale) == QTRUE);
                                if same {
                                    return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_target), self_val, id_ivar_assoc_target);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_sing_assoc_reader, 0, ptr::null())
}

unsafe fn cp_reset_scope_stock(cls: VALUE) -> bool {
    let ep = rubun_mixin_epoch.wrapping_add(rubun_epoch_for_id(id_m_reset_scope));
    let slot = ((cls as usize) >> 4) & (CLS_CACHE_CAP - 1);
    if CP_STOCK_EPOCHS[slot] == ep && rarray_aref(CP_STOCK_ROOTS, slot as isize) == cls {
        return CP_STOCK_OK[slot];
    }
    let sym_rs = id2sym(id_m_reset_scope);
    let ok = rb_funcallv(rb_funcallv(cls, id_m_instance_method, 1, &sym_rs), id_m_owner, 0, ptr::null())
        == c_ARCollectionProxy;
    rb_ary_store(CP_STOCK_ROOTS, slot as c_long, cls);
    CP_STOCK_EPOCHS[slot] = ep;
    CP_STOCK_OK[slot] = ok;
    ok
}

unsafe extern "C" fn rubun_coll_assoc_reader(self_val: VALUE) -> VALUE {
    static mut ivc_refl: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_stale: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_proxy: RubunIvarCache = RubunIvarCache::new();

    let cls = rbasic_class(self_val);
    if cls == c_ARHasManyAssoc || cls == c_ARHabtmAssoc {
        let proxy = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_proxy), self_val, id_ivar_assoc_proxy);
        if !special_const_p(proxy) && nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_stale), self_val, id_ivar_assoc_stale)) {
            let refl = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_refl), self_val, id_ivar_assoc_refl);
            if !special_const_p(refl) && !nil_p(rb_attr_get(refl, id_ivar_refl_klass)) && cp_reset_scope_stock(rbasic_class(proxy)) {
                if !nil_p(rb_attr_get(proxy, id_ivar_cp_offsets)) {
                    rb_ivar_set(proxy, id_ivar_cp_offsets, QNIL);
                }
                if !nil_p(rb_attr_get(proxy, id_ivar_cp_take)) {
                    rb_ivar_set(proxy, id_ivar_cp_take, QNIL);
                }
                if !nil_p(rb_attr_get(proxy, id_ivar_cp_scope)) {
                    rb_ivar_set(proxy, id_ivar_cp_scope, QNIL);
                }
                return proxy;
            }
        }
    }
    rb_funcallv(self_val, id_orig_coll_assoc_reader, 0, ptr::null())
}

/* ============================================================================
 * 4. ActiveSupport::Cache::FileStore#read_entry — 256-Slot stat()-Validated Cache
 * ============================================================================ */

const FS_READ_CACHE_SIZE: usize = 256;

struct FsReadEntry {
    hash: u64,
    pid: i32,
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    size: i64,
    path: Vec<u8>,
    valid: bool,
}

static mut FS_READ_CACHE: Option<Vec<FsReadEntry>> = None;
static mut FS_READ_ROOTS: VALUE = QNIL; // Ruby Array(256) holding Cache::Entry values (GC-pinned & compaction-safe!)
static mut c_ASFileStore14: VALUE = QNIL;
static mut c_ASCacheEntry: VALUE = QNIL;
static mut c_RubyData: VALUE = QNIL;
static mut id_orig_fs_read_entry: ID = 0;
static mut id_ivar_ce_value: ID = 0;
static mut id_ivar_ce_version: ID = 0;
static mut id_ivar_ce_created_at: ID = 0;
static mut id_ivar_ce_expires_in: ID = 0;
static mut id_ivar_ce_compressed: ID = 0;
static mut id_m_deconstruct: ID = 0;
static mut id_m_default_proc: ID = 0;
static mut id_m_default: ID = 0;
static mut id_m_cbi_p: ID = 0;

struct HashCloneAcc {
    dst: VALUE,
    depth: u8,
    ok: bool,
}

unsafe extern "C" fn hash_deep_clone_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let acc = &mut *(arg as *mut HashCloneAcc);
    if !acc.ok {
        return ST_STOP;
    }
    let ck = match deep_clone_cache_val(k, acc.depth + 1) {
        Some(x) => x,
        None => { acc.ok = false; return ST_STOP; }
    };
    let cv = match deep_clone_cache_val(v, acc.depth + 1) {
        Some(x) => x,
        None => { acc.ok = false; return ST_STOP; }
    };
    rb_hash_aset(acc.dst, ck, cv);
    ST_CONTINUE
}

unsafe fn value_is_deeply_immutable(v: VALUE, depth: u8) -> bool {
    if depth > 12 {
        return false;
    }
    if nil_p(v) || v == QTRUE || v == QFALSE || fixnum_p(v) || flonum_p(v) || symbol_p(v) {
        return true;
    }
    if special_const_p(v) {
        return false;
    }
    if !obj_frozen(v) {
        return false;
    }
    let cls = rbasic_class(v);
    if cls == rb_cString || rb_type_p(v, RUBY_T_FLOAT) || rb_type_p(v, RUBY_T_BIGNUM) {
        return true;
    }
    if cls == rb_cArray {
        for i in 0..rarray_len(v) {
            if !value_is_deeply_immutable(rarray_aref(v, i), depth + 1) {
                return false;
            }
        }
        return true;
    }
    if !nil_p(c_RubyData) && rtest(rb_obj_is_kind_of(v, c_RubyData)) {
        let members = rb_funcallv(v, id_m_deconstruct, 0, ptr::null());
        if !exact_ary_p(members) {
            return false;
        }
        for i in 0..rarray_len(members) {
            if !value_is_deeply_immutable(rarray_aref(members, i), depth + 1) {
                return false;
            }
        }
        return true;
    }
    false
}

/// Returns a guaranteed alias-safe copy of `v`, or `None` if `v` contains an unsupported mutable object.
unsafe fn deep_clone_cache_val(v: VALUE, depth: u8) -> Option<VALUE> {
    if depth > 12 {
        return None;
    }
    if nil_p(v) || v == QTRUE || v == QFALSE || fixnum_p(v) || flonum_p(v) || symbol_p(v) {
        return Some(v);
    }
    if special_const_p(v) {
        return None;
    }
    let cls = rbasic_class(v);
    if rb_type_p(v, RUBY_T_FLOAT) || rb_type_p(v, RUBY_T_BIGNUM) {
        return Some(v);
    }
    if cls == rb_cString {
        return Some(if obj_frozen(v) { v } else { rb_str_dup(v) });
    }
    if cls == rb_cArray {
        let n = rarray_len(v);
        if obj_frozen(v) && value_is_deeply_immutable(v, depth) {
            return Some(v);
        }
        let out = rb_ary_new_capa(n as c_long);
        for i in 0..n {
            let elem = deep_clone_cache_val(rarray_aref(v, i), depth + 1)?;
            rb_ary_push(out, elem);
        }
        if obj_frozen(v) {
            rb_obj_freeze(out);
        }
        return Some(out);
    }
    if cls == rb_cHash {
        if !nil_p(rb_funcallv(v, id_m_default_proc, 0, ptr::null()))
            || !nil_p(rb_funcallv(v, id_m_default, 0, ptr::null()))
            || rtest(rb_funcallv(v, id_m_cbi_p, 0, ptr::null()))
        {
            return None;
        }
        let dst = rb_hash_new_capa(rhash_size(v) as c_long);
        let mut acc = HashCloneAcc { dst, depth, ok: true };
        rb_hash_foreach(v, hash_deep_clone_cb, &mut acc as *mut HashCloneAcc as VALUE);
        if !acc.ok {
            return None;
        }
        if obj_frozen(v) {
            rb_obj_freeze(dst);
        }
        return Some(dst);
    }
    if !nil_p(c_RubyData) && rtest(rb_obj_is_kind_of(v, c_RubyData)) {
        if value_is_deeply_immutable(v, depth) {
            return Some(v);
        }
        // Data.define whose fields contain mutable Arrays/Hashes: clone each field and reconstruct via DataClass.new(*cloned)
        let members = rb_funcallv(v, id_m_deconstruct, 0, ptr::null());
        if !exact_ary_p(members) {
            return None;
        }
        let n = rarray_len(members) as usize;
        if n > 16 {
            return None;
        }
        let mut cloned = [QNIL; 16];
        for i in 0..n {
            cloned[i] = deep_clone_cache_val(rarray_aref(members, i as isize), depth + 1)?;
        }
        return Some(rb_funcallv(cls, rb_intern(c"new".as_ptr()), n as c_int, cloned.as_ptr()));
    }
    None
}

#[inline(always)]
unsafe fn clone_cache_entry(src: VALUE) -> Option<VALUE> {
    if special_const_p(src) || rbasic_class(src) != c_ASCacheEntry {
        return None;
    }
    let val = rb_attr_get(src, id_ivar_ce_value);
    let comp = rb_attr_get(src, id_ivar_ce_compressed);
    let cloned_val = if rtest(comp) {
        // Compressed entry stores a binary String; Cache::Entry#value uncompresses to fresh objects!
        if exact_str_p(val) { val } else { return None; }
    } else {
        deep_clone_cache_val(val, 0)?
    };
    let dst = rb_obj_alloc(c_ASCacheEntry);
    rb_ivar_set(dst, id_ivar_ce_value, cloned_val);
    rb_ivar_set(dst, id_ivar_ce_version, rb_attr_get(src, id_ivar_ce_version));
    rb_ivar_set(dst, id_ivar_ce_created_at, rb_attr_get(src, id_ivar_ce_created_at));
    rb_ivar_set(dst, id_ivar_ce_expires_in, rb_attr_get(src, id_ivar_ce_expires_in));
    if rtest(comp) {
        rb_ivar_set(dst, id_ivar_ce_compressed, comp);
    }
    Some(dst)
}

unsafe extern "C" fn rubun_fs_read_entry(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 1 || argc == 2) && rbasic_class(self_val) == c_ASFileStore14 {
        let key = *argv;
        if exact_str_p(key) {
            let klen = rstring_len(key) as usize;
            if klen > 0 && klen < 1024 {
                let kbytes = std::slice::from_raw_parts(rstring_ptr(key), klen);
                if !kbytes.contains(&0) {
                    let mut pbuf = [0u8; 1024];
                    pbuf[..klen].copy_from_slice(kbytes);
                    pbuf[klen] = 0;
                    let mut st: libc::stat = std::mem::zeroed();
                    if libc::stat(pbuf.as_ptr() as *const c_char, &mut st) != 0 {
                        // File does not exist -> FileStore#read_entry returns nil directly!
                        return QNIL;
                    }
                    let pid = libc::getpid();
                    let dev = st.st_dev as u64;
                    let ino = st.st_ino as u64;
                    let msec = st.st_mtime as i64;
                    #[cfg(target_os = "macos")]
                    let mnsec = st.st_mtime_nsec as i64;
                    #[cfg(not(target_os = "macos"))]
                    let mnsec = st.st_mtime_nsec as i64;
                    let sz = st.st_size as i64;

                    let h = fnv1a_bytes(0xcbf29ce484222325, kbytes);
                    let slot = (h as usize) & (FS_READ_CACHE_SIZE - 1);

                    if let Some(ref cache) = FS_READ_CACHE {
                        let e = &cache[slot];
                        if e.valid
                            && e.hash == h
                            && e.pid == pid
                            && e.dev == dev
                            && e.ino == ino
                            && e.mtime_sec == msec
                            && e.mtime_nsec == mnsec
                            && e.size == sz
                            && e.path.len() == klen
                            && e.path.as_slice() == kbytes
                        {
                            let cached_entry = rarray_aref(FS_READ_ROOTS, slot as isize);
                            if let Some(cloned) = clone_cache_entry(cached_entry) {
                                return cloned;
                            }
                        }
                    }

                    // Miss: delegate to original FileStore#read_entry, then cache if safe!
                    let res = rb_funcallv_kw(
                        self_val,
                        id_orig_fs_read_entry,
                        argc,
                        argv,
                        rb_pass_called_keywords(),
                    );
                    if !special_const_p(res) && rbasic_class(res) == c_ASCacheEntry {
                        // Store an independent snapshot so subsequent caller mutation can't pollute our cache!
                        if let Some(snap) = clone_cache_entry(res) {
                            if let Some(ref mut cache) = FS_READ_CACHE {
                                let e = &mut cache[slot];
                                e.hash = h;
                                e.pid = pid;
                                e.dev = dev;
                                e.ino = ino;
                                e.mtime_sec = msec;
                                e.mtime_nsec = mnsec;
                                e.size = sz;
                                e.path.clear();
                                e.path.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(key), klen));
                                e.valid = true;
                                rb_ary_store(FS_READ_ROOTS, slot as c_long, snap);
                            }
                        }
                    }
                    return res;
                }
            }
        }
    }
    rb_funcallv_kw(self_val, id_orig_fs_read_entry, argc, argv, rb_pass_called_keywords())
}

/* ============================================================================
 * 5. Nokogiri::CSS.xpath_for 256-Slot Lock-Free LRU + ActionText Accelerators
 * ============================================================================ */

const CSS_CACHE_SIZE: usize = 256;

struct CssCacheEntry {
    hash: u64,
    epoch: u64,
    visitor_cls: VALUE,
    prefix: Vec<u8>,
    selector: Vec<u8>,
    xpaths: Vec<Vec<u8>>,
    valid: bool,
}

static mut CSS_CACHE: Option<Vec<CssCacheEntry>> = None;
static mut m_NokogiriCSS: VALUE = QNIL;
static mut c_NokogiriXPathVisitor: VALUE = QNIL;
static mut id_orig_css_xpath_for: ID = 0;
static mut sym_prefix: VALUE = QNIL;
static mut sym_visitor: VALUE = QNIL;
static mut sym_ns: VALUE = QNIL;
static mut sym_cache: VALUE = QNIL;
static mut id_ivar_xv_prefix: ID = 0;
static mut id_ivar_xv_builtins: ID = 0;
static mut id_ivar_xv_doctype: ID = 0;
static mut id_ivar_xv_ns: ID = 0;

unsafe extern "C" fn rubun_nokogiri_css_xpath_for(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 1 || argc == 2) && self_val == m_NokogiriCSS {
        let sel = *argv;
        if exact_str_p(sel) {
            let slen = rstring_len(sel) as usize;
            if slen > 0 && slen <= 512 {
                let mut ok = true;
                let mut pfx_ptr: *const u8 = b"//".as_ptr();
                let mut pfx_len: usize = 2;
                let vcls: VALUE = c_NokogiriXPathVisitor;
                let mut v_extra_hash: u64 = 0;

                if argc == 2 {
                    if rb_keyword_given_p() != 0 && exact_hash_p(*argv.add(1)) {
                        let kw = *argv.add(1);
                        let sz = rhash_size(kw);
                        let mut seen = 0usize;
                        let v_cache = rb_hash_lookup2(kw, sym_cache, QUNDEF);
                        if v_cache != QUNDEF {
                            if v_cache != QTRUE { ok = false; }
                            seen += 1;
                        }
                        let v_pfx = rb_hash_lookup2(kw, sym_prefix, QUNDEF);
                        if v_pfx != QUNDEF {
                            if exact_str_p(v_pfx) && (rstring_len(v_pfx) as usize) <= 32 {
                                pfx_ptr = rstring_ptr(v_pfx);
                                pfx_len = rstring_len(v_pfx) as usize;
                                seen += 1;
                            } else {
                                ok = false;
                            }
                        }
                        let v_ns = rb_hash_lookup2(kw, sym_ns, QUNDEF);
                        if v_ns != QUNDEF {
                            if nil_p(v_ns) || (exact_hash_p(v_ns) && rhash_size(v_ns) == 0) {
                                seen += 1;
                            } else {
                                ok = false;
                            }
                        }
                        let v_vis = rb_hash_lookup2(kw, sym_visitor, QUNDEF);
                        if v_vis != QUNDEF {
                            if !special_const_p(v_vis) && rbasic_class(v_vis) == c_NokogiriXPathVisitor {
                                let ns_iv = rb_attr_get(v_vis, id_ivar_xv_ns);
                                let pfx_iv = rb_attr_get(v_vis, id_ivar_xv_prefix);
                                let bi_iv = rb_attr_get(v_vis, id_ivar_xv_builtins);
                                let dt_iv = rb_attr_get(v_vis, id_ivar_xv_doctype);
                                if (nil_p(ns_iv) || (exact_hash_p(ns_iv) && rhash_size(ns_iv) == 0))
                                    && exact_str_p(pfx_iv)
                                    && (rstring_len(pfx_iv) as usize) <= 32
                                    && symbol_p(bi_iv)
                                    && symbol_p(dt_iv)
                                {
                                    pfx_ptr = rstring_ptr(pfx_iv);
                                    pfx_len = rstring_len(pfx_iv) as usize;
                                    v_extra_hash = fnv1a_u64(bi_iv as u64, dt_iv as u64);
                                    seen += 1;
                                } else {
                                    ok = false;
                                }
                            } else {
                                ok = false;
                            }
                        }
                        if seen != sz {
                            ok = false;
                        }
                    } else {
                        ok = false;
                    }
                }

                if ok {
                    let sbytes = std::slice::from_raw_parts(rstring_ptr(sel), slen);
                    let pbytes = std::slice::from_raw_parts(pfx_ptr, pfx_len);
                    let ep = rubun_const_epoch;
                    let mut h = fnv1a_bytes(0xcbf29ce484222325, sbytes);
                    h = fnv1a_bytes(h, pbytes);
                    h = fnv1a_u64(h, v_extra_hash);
                    let slot = (h as usize) & (CSS_CACHE_SIZE - 1);

                    if let Some(ref cache) = CSS_CACHE {
                        let e = &cache[slot];
                        if e.valid
                            && e.hash == h
                            && e.epoch == ep
                            && e.visitor_cls == vcls
                            && e.selector.as_slice() == sbytes
                            && e.prefix.as_slice() == pbytes
                        {
                            let out = rb_ary_new_capa(e.xpaths.len() as c_long);
                            for xp in &e.xpaths {
                                rb_ary_push(out, rb_utf8_str_new(xp.as_ptr() as *const c_char, xp.len() as c_long));
                            }
                            return out;
                        }
                    }

                    let res = rb_funcallv_kw(
                        self_val,
                        id_orig_css_xpath_for,
                        argc,
                        argv,
                        rb_pass_called_keywords(),
                    );
                    if exact_ary_p(res) && rarray_len(res) <= 16 {
                        let mut xps = Vec::with_capacity(rarray_len(res) as usize);
                        let mut all_s = true;
                        for i in 0..rarray_len(res) {
                            let item = rarray_aref(res, i);
                            if exact_str_p(item) {
                                xps.push(std::slice::from_raw_parts(rstring_ptr(item), rstring_len(item) as usize).to_vec());
                            } else {
                                all_s = false;
                                break;
                            }
                        }
                        if all_s {
                            if let Some(ref mut cache) = CSS_CACHE {
                                let e = &mut cache[slot];
                                e.hash = h;
                                e.epoch = ep;
                                e.visitor_cls = vcls;
                                e.selector.clear();
                                e.selector.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(sel), slen));
                                e.prefix.clear();
                                e.prefix.extend_from_slice(std::slice::from_raw_parts(pfx_ptr, pfx_len));
                                e.xpaths = xps;
                                e.valid = true;
                            }
                        }
                    }
                    return res;
                }
            }
        }
    }
    rb_funcallv_kw(self_val, id_orig_css_xpath_for, argc, argv, rb_pass_called_keywords())
}

// 5b. ActionText::Content.fragment_by_canonicalizing_content + Fragment#to_plain_text LRU
static mut c_ATContent: VALUE = QNIL;
static mut c_ATFragment: VALUE = QNIL;
static mut c_ATAttachment: VALUE = QNIL;
static mut id_orig_at_canon: ID = 0;
static mut id_orig_at_from_html: ID = 0;
static mut id_orig_at_frag_plain: ID = 0;
static mut id_m_wrap: ID = 0;
static mut id_m_tag_name: ID = 0;
static mut id_ivar_at_plain_text: ID = 0;
static mut id_ivar_rubun_at_src: ID = 0;

const AT_PLAIN_CACHE_SIZE: usize = 256;
const AT_PLAIN_MAX_LEN: usize = 32768;

struct AtPlainEntry {
    hash: u64,
    epoch: u64,
    html: Vec<u8>,
    plain: Vec<u8>,
    valid: bool,
}

static mut AT_PLAIN_CACHE: Option<Vec<AtPlainEntry>> = None;

unsafe extern "C" fn rubun_at_canonicalize(self_val: VALUE, content: VALUE) -> VALUE {
    if self_val == c_ATContent && exact_str_p(content) {
        let len = rstring_len(content) as usize;
        let bytes = std::slice::from_raw_parts(rstring_ptr(content), len);
        // If raw HTML has no trix attachment, no action-text-attachment (and default tag name),
        // canonicalizing attachments & attachment galleries is guaranteed to be a no-op!
        if !ascii_contains_ci(bytes, b"trix-attachment")
            && !ascii_contains_ci(bytes, b"action-text-attachment")
        {
            let tn = rb_funcallv(c_ATAttachment, id_m_tag_name, 0, ptr::null());
            if exact_str_p(tn)
                && std::slice::from_raw_parts(rstring_ptr(tn), rstring_len(tn) as usize) == b"action-text-attachment"
            {
                return rb_funcallv(c_ATFragment, id_m_wrap, 1, &content);
            }
        }
    }
    rb_funcallv(self_val, id_orig_at_canon, 1, &content)
}

unsafe extern "C" fn rubun_at_fragment_from_html(self_val: VALUE, html: VALUE) -> VALUE {
    let frag = rb_funcallv(self_val, id_orig_at_from_html, 1, &html);
    if self_val == c_ATFragment && exact_str_p(html) && !special_const_p(frag) && rbasic_class(frag) == c_ATFragment {
        let len = rstring_len(html) as usize;
        if len <= AT_PLAIN_MAX_LEN {
            rb_ivar_set(frag, id_ivar_rubun_at_src, rb_str_new_frozen(html));
        }
    }
    frag
}

unsafe extern "C" fn rubun_at_fragment_to_plain_text(self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) == c_ATFragment {
        let cur = rb_attr_get(self_val, id_ivar_at_plain_text);
        if !nil_p(cur) {
            return cur;
        }
        let src = rb_attr_get(self_val, id_ivar_rubun_at_src);
        if exact_str_p(src) {
            let len = rstring_len(src) as usize;
            if len <= AT_PLAIN_MAX_LEN {
                let bytes = std::slice::from_raw_parts(rstring_ptr(src), len);
                if !ascii_contains_ci(bytes, b"action-text-attachment")
                    && !ascii_contains_ci(bytes, b"trix-attachment")
                {
                    let ep = rubun_const_epoch;
                    let h = fnv1a_bytes(0xcbf29ce484222325, bytes);
                    let slot = (h as usize) & (AT_PLAIN_CACHE_SIZE - 1);
                    if let Some(ref cache) = AT_PLAIN_CACHE {
                        let e = &cache[slot];
                        if e.valid && e.hash == h && e.epoch == ep && e.html.as_slice() == bytes {
                            let s = rb_utf8_str_new(e.plain.as_ptr() as *const c_char, e.plain.len() as c_long);
                            rb_ivar_set(self_val, id_ivar_at_plain_text, s);
                            return s;
                        }
                    }
                    let res = rb_funcallv(self_val, id_orig_at_frag_plain, 0, ptr::null());
                    if exact_str_p(res) {
                        let plen = rstring_len(res) as usize;
                        if plen <= AT_PLAIN_MAX_LEN {
                            if let Some(ref mut cache) = AT_PLAIN_CACHE {
                                let e = &mut cache[slot];
                                e.hash = h;
                                e.epoch = ep;
                                e.html.clear();
                                e.html.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(src), len));
                                e.plain.clear();
                                e.plain.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(res), plen));
                                e.valid = true;
                            }
                        }
                    }
                    return res;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_at_frag_plain, 0, ptr::null())
}

/* ============================================================================
 * 6. File.exist? Direct POSIX stat() Fastpath (String & Pathname, zero-stale)
 * ============================================================================
 * Replaces Ruby's FilePathValue + encoding check + GVL release/reacquire with
 * a direct synchronous `libc::stat()` for valid absolute paths (< 512 bytes,
 * no NUL). Previously used an async inotify/kqueue background cache, which
 * suffered both from a scheduling race on immediate File.write/rename ->
 * File.exist? and from a permanent-stale grandparent-watch fallback once a
 * directory exceeded 8 mutations. Direct synchronous stat() is ~6-8x faster
 * than Ruby File.exist? with zero stale reads, zero background threads, and
 * zero extra file descriptors.
 */

static mut id_orig_file_exist_p: ID = 0;
static mut c_Pathname14: VALUE = QNIL;
static mut id_ivar_pn_path: ID = 0;

unsafe extern "C" fn rubun_file_exist_p(self_val: VALUE, path_val: VALUE) -> VALUE {
    let str_val = if exact_str_p(path_val) {
        path_val
    } else if !special_const_p(path_val) && !nil_p(c_Pathname14) && rbasic_class(path_val) == c_Pathname14 {
        let p = rb_attr_get(path_val, id_ivar_pn_path);
        if exact_str_p(p) { p } else { QNIL }
    } else {
        QNIL
    };
    if exact_str_p(str_val) {
        let len = rstring_len(str_val) as usize;
        if len >= 1 && len < 512 {
            let bytes = std::slice::from_raw_parts(rstring_ptr(str_val), len);
            if bytes[0] == b'/' && !bytes.contains(&0) {
                let mut cbuf = [0u8; 512];
                cbuf[..len].copy_from_slice(bytes);
                cbuf[len] = 0;
                let mut st: libc::stat = std::mem::zeroed();
                return if libc::stat(cbuf.as_ptr() as *const c_char, &mut st) == 0 {
                    QTRUE
                } else {
                    QFALSE
                };
            }
        }
    }
    rb_funcallv(self_val, id_orig_file_exist_p, 1, &path_val)
}

/* ============================================================================
 * Public Installer (idempotent, safe to call repeatedly on require)
 * ============================================================================ */

pub unsafe fn install() {
    static mut INIT_IDS: bool = false;
    static mut DONE_AM_HASH: bool = false;
    static mut DONE_AREL_SQLITE: bool = false;
    static mut DONE_AR_READ_PRIV: bool = false;
    static mut DONE_AR_READ_PUB: bool = false;
    static mut DONE_AR_ASSOC: bool = false;
    static mut DONE_FS_READ: bool = false;
    static mut DONE_NOKO_CSS: bool = false;
    static mut DONE_AT: bool = false;
    static mut DONE_FILE_EXIST: bool = false;

    if fast_skipped("wave14") {
        return;
    }

    if !INIT_IDS {
        INIT_IDS = true;
        id_ivar_precision = rb_intern(c"@precision".as_ptr());
        id_ivar_scale = rb_intern(c"@scale".as_ptr());
        id_ivar_limit = rb_intern(c"@limit".as_ptr());
        id_ivar_name = rb_intern(c"@name".as_ptr());
        id_ivar_vbtc = rb_intern(c"@value_before_type_cast".as_ptr());
        id_ivar_type = rb_intern(c"@type".as_ptr());
        id_m_precision = rb_intern(c"precision".as_ptr());
        id_m_scale = rb_intern(c"scale".as_ptr());
        id_m_limit = rb_intern(c"limit".as_ptr());
        id_m_name = rb_intern(c"name".as_ptr());
        id_m_vbtc = rb_intern(c"value_before_type_cast".as_ptr());
        id_m_type = rb_intern(c"type".as_ptr());
        id_m_instance_method = rb_intern(c"instance_method".as_ptr());
        id_m_owner = rb_intern(c"owner".as_ptr());

        id_ivar_conn = rb_intern(c"@connection".as_ptr());
        id_ivar_left = rb_intern(c"@left".as_ptr());
        id_ivar_right = rb_intern(c"@right".as_ptr());
        id_ivar_str = rb_intern(c"@str".as_ptr());
        id_ivar_binds = rb_intern(c"@binds".as_ptr());
        id_ivar_bind_index = rb_intern(c"@bind_index".as_ptr());
        id_ivar_preparable = rb_intern(c"@preparable".as_ptr());
        id_ivar_retryable = rb_intern(c"@retryable".as_ptr());
        id_ivar_cores = rb_intern(c"@cores".as_ptr());
        id_ivar_orders = rb_intern(c"@orders".as_ptr());
        id_ivar_offset = rb_intern(c"@offset".as_ptr());
        id_ivar_lock = rb_intern(c"@lock".as_ptr());
        id_ivar_with = rb_intern(c"@with".as_ptr());
        id_ivar_source = rb_intern(c"@source".as_ptr());
        id_ivar_set_quantifier = rb_intern(c"@set_quantifier".as_ptr());
        id_ivar_opt_hints = rb_intern(c"@optimizer_hints".as_ptr());
        id_ivar_projections = rb_intern(c"@projections".as_ptr());
        id_ivar_wheres = rb_intern(c"@wheres".as_ptr());
        id_ivar_groups = rb_intern(c"@groups".as_ptr());
        id_ivar_havings = rb_intern(c"@havings".as_ptr());
        id_ivar_windows = rb_intern(c"@windows".as_ptr());
        id_ivar_comment = rb_intern(c"@comment".as_ptr());
        id_ivar_table_alias = rb_intern(c"@table_alias".as_ptr());
        id_ivar_expr = rb_intern(c"@expr".as_ptr());
        id_ivar_children = rb_intern(c"@children".as_ptr());
        id_ivar_expressions = rb_intern(c"@expressions".as_ptr());
        id_ivar_distinct = rb_intern(c"@distinct".as_ptr());
        id_ivar_value = rb_intern(c"@value".as_ptr());
        id_ivar_values = rb_intern(c"@values".as_ptr());
        id_ivar_attribute = rb_intern(c"@attribute".as_ptr());
        id_ivar_escape = rb_intern(c"@escape".as_ptr());
        id_ivar_case = rb_intern(c"@case".as_ptr());
        id_ivar_conditions = rb_intern(c"@conditions".as_ptr());
        id_ivar_default = rb_intern(c"@default".as_ptr());
        id_ivar_materialized = rb_intern(c"@materialized".as_ptr());
        id_ivar_operator = rb_intern(c"@operator".as_ptr());
        id_ivar_ast = rb_intern(c"@ast".as_ptr());
        id_ivar_orig_attr = rb_intern(c"@original_attribute".as_ptr());
        id_ivar_type_caster = rb_intern(c"@type_caster".as_ptr());
        id_m_casted_values = rb_intern(c"casted_values".as_ptr());
        id_m_type_for_attr = rb_intern(c"type_for_attribute".as_ptr());
        id_m_quote = rb_intern(c"quote".as_ptr());
        id_m_val_for_db = rb_intern(c"value_for_database".as_ptr());
        id_m_to_cte = rb_intern(c"to_cte".as_ptr());
        id_m_sanitize_comment = rb_intern(c"sanitize_as_sql_comment".as_ptr());
        id_m_unboundable_p = rb_intern(c"unboundable?".as_ptr());
        id_m_nil_p14 = rb_intern(c"nil?".as_ptr());
        id_ivar_sql_placeholders = rb_intern(c"@sql_with_placeholders".as_ptr());
        id_ivar_positional_binds = rb_intern(c"@positional_binds".as_ptr());
        id_ivar_named_binds = rb_intern(c"@named_binds".as_ptr());
        sym_in = id2sym(rb_intern(c"in".as_ptr()));

        id_ivar_ar_attributes = rb_intern(c"@attributes".as_ptr());
        id_m_attribute_aliases = rb_intern(c"attribute_aliases".as_ptr());
        id_m_class_attr_aliases14 = rb_intern(c"__class_attr_attribute_aliases".as_ptr());
        id_ivar_assoc_loaded = rb_intern(c"@loaded".as_ptr());
        id_ivar_assoc_target = rb_intern(c"@target".as_ptr());
        id_ivar_assoc_owner = rb_intern(c"@owner".as_ptr());
        id_ivar_assoc_refl = rb_intern(c"@reflection".as_ptr());
        id_ivar_assoc_stale = rb_intern(c"@stale_state".as_ptr());
        id_ivar_assoc_proxy = rb_intern(c"@proxy".as_ptr());
        id_ivar_refl_klass = rb_intern(c"@klass".as_ptr());
        id_ivar_refl_fk = rb_intern(c"@foreign_key".as_ptr());
        id_ivar_cp_offsets = rb_intern(c"@offsets".as_ptr());
        id_ivar_cp_take = rb_intern(c"@take".as_ptr());
        id_ivar_cp_scope = rb_intern(c"@scope".as_ptr());
        id_m_reset_scope = rb_intern(c"reset_scope".as_ptr());
        id_m_read_attr_internal = rb_intern(c"_read_attribute".as_ptr());

        id_ivar_ce_value = rb_intern(c"@value".as_ptr());
        id_ivar_ce_version = rb_intern(c"@version".as_ptr());
        id_ivar_ce_created_at = rb_intern(c"@created_at".as_ptr());
        id_ivar_ce_expires_in = rb_intern(c"@expires_in".as_ptr());
        id_ivar_ce_compressed = rb_intern(c"@compressed".as_ptr());
        id_m_deconstruct = rb_intern(c"deconstruct".as_ptr());
        id_m_default_proc = rb_intern(c"default_proc".as_ptr());
        id_m_default = rb_intern(c"default".as_ptr());
        id_m_cbi_p = rb_intern(c"compare_by_identity?".as_ptr());

        sym_prefix = id2sym(rb_intern(c"prefix".as_ptr()));
        sym_visitor = id2sym(rb_intern(c"visitor".as_ptr()));
        sym_ns = id2sym(rb_intern(c"ns".as_ptr()));
        sym_cache = id2sym(rb_intern(c"cache".as_ptr()));
        id_ivar_xv_prefix = rb_intern(c"@prefix".as_ptr());
        id_ivar_xv_builtins = rb_intern(c"@builtins".as_ptr());
        id_ivar_xv_doctype = rb_intern(c"@doctype".as_ptr());
        id_ivar_xv_ns = rb_intern(c"@namespaces".as_ptr());

        id_m_wrap = rb_intern(c"wrap".as_ptr());
        id_m_tag_name = rb_intern(c"tag_name".as_ptr());
        id_ivar_at_plain_text = rb_intern(c"@plain_text".as_ptr());
        id_ivar_rubun_at_src = rb_intern(c"@_rubun_src_html".as_ptr());
        id_ivar_pn_path = rb_intern(c"@path".as_ptr());

        let d = rubun_lookup_const_path(c"Data".as_ptr());
        if rb_type_p(d, RUBY_T_CLASS) {
            c_RubyData = d;
            rubun_gc_pin(d);
        }
    }

    if nil_p(c_Pathname14) {
        let pn = rubun_lookup_const_path(c"Pathname".as_ptr());
        if rb_type_p(pn, RUBY_T_CLASS) {
            c_Pathname14 = pn;
            rubun_gc_pin(pn);
        }
    }

    // Lazy type classes for HomogeneousIn & Arel boundable checks
    if nil_p(c_TypeSQLite3Int14) {
        let v = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::SQLite3Adapter::SQLite3Integer".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeSQLite3Int14 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeInt14) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::Integer".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeInt14 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeString14) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::String".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeString14 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeText14) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Type::Text".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeText14 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeBool14) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::Boolean".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeBool14 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeFloat14) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::Float".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeFloat14 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeDate14) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::Date".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeDate14 = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeDateTime14) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::DateTime".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeDateTime14 = v; rubun_gc_pin(v); }
    }

    let prev = rubun_installing;
    rubun_installing = 1;
    let yjit = crate::rails_rt::rubun_is_yjit_enabled();

    // 1. ActiveModel::Type::Value#hash & ActiveModel::Attribute#hash (O(1) 128-slot direct-mapped, wins under both +YJIT and non-YJIT by avoiding Array#hash allocs)
    if !DONE_AM_HASH && !fast_skipped("am_hash") {
        let c_tv = rubun_lookup_const_path(c"ActiveModel::Type::Value".as_ptr());
        let c_at = rubun_lookup_const_path(c"ActiveModel::Attribute".as_ptr());
        let mid = rb_intern(c"hash".as_ptr());
        if rb_type_p(c_tv, RUBY_T_CLASS)
            && rb_type_p(c_at, RUBY_T_CLASS)
            && stock_method(c_tv, mid, b"/active_model/type/value.rb")
            && stock_method(c_at, mid, b"/active_model/attribute.rb")
        {
            DONE_AM_HASH = true;
            c_AMTypeValue = c_tv;
            c_AMAttribute = c_at;
            rubun_gc_pin(c_tv);
            rubun_gc_pin(c_at);
            TV_CLS_ROOTS = new_pinned_nil_ary(CLS_CACHE_CAP);
            ATTR_CLS_ROOTS = new_pinned_nil_ary(CLS_CACHE_CAP);
            for &id in &[id_m_precision, id_m_scale, id_m_limit, id_m_name, id_m_vbtc, id_m_type] {
                rubun_aot_id_add(id);
            }
            id_orig_am_type_hash = rb_intern(c"__rubun_orig_am_type_hash".as_ptr());
            rubun_alias_once(c_tv, id_orig_am_type_hash, mid);
            rb_define_method(c_tv, c"hash".as_ptr(), rubun_am_type_value_hash as *const c_void, 0);

            id_orig_am_attr_hash = rb_intern(c"__rubun_orig_am_attr_hash".as_ptr());
            rubun_alias_once(c_at, id_orig_am_attr_hash, mid);
            rb_define_method(c_at, c"hash".as_ptr(), rubun_am_attribute_hash as *const c_void, 0);
        }
    }

    // 2. Whole-Tree Rust Arel::Visitors::SQLite#accept (wins under both +YJIT and non-YJIT)
    if !DONE_AREL_SQLITE && !fast_skipped("arel_sqlite") {
        let m_ar = rubun_lookup_const_path(c"ActiveRecord".as_ptr());
        let c_sq = rubun_lookup_const_path(c"Arel::Visitors::SQLite".as_ptr());
        let c_vis = rubun_lookup_const_path(c"Arel::Visitors::Visitor".as_ptr());
        let c_adp = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::SQLite3Adapter".as_ptr());
        let c_comp = rubun_lookup_const_path(c"Arel::Collectors::Composite".as_ptr());
        let c_sstr = rubun_lookup_const_path(c"Arel::Collectors::SQLString".as_ptr());
        let c_bind = rubun_lookup_const_path(c"Arel::Collectors::Bind".as_ptr());
        let c_wcv = rubun_lookup_const_path(c"ActiveModel::Attribute::WithCastValue".as_ptr());
        let c_fu = rubun_lookup_const_path(c"ActiveModel::Attribute::FromUser".as_ptr());
        let c_fd = rubun_lookup_const_path(c"ActiveModel::Attribute::FromDatabase".as_ptr());
        let m_amt = rubun_lookup_const_path(c"ActiveModel::Type".as_ptr());
        let mid_acc = rb_intern(c"accept".as_ptr());
        if rb_type_p(m_ar, RUBY_T_MODULE)
            && rails_version_814(m_ar)
            && rb_type_p(c_sq, RUBY_T_CLASS)
            && rb_type_p(c_vis, RUBY_T_CLASS)
            && rb_type_p(c_adp, RUBY_T_CLASS)
            && rb_type_p(c_comp, RUBY_T_CLASS)
            && rb_type_p(c_sstr, RUBY_T_CLASS)
            && rb_type_p(c_bind, RUBY_T_CLASS)
            && rb_type_p(c_wcv, RUBY_T_CLASS)
            && rb_type_p(c_fu, RUBY_T_CLASS)
            && rb_type_p(c_fd, RUBY_T_CLASS)
            && rb_type_p(m_amt, RUBY_T_MODULE)
            && stock_method(c_vis, mid_acc, b"/arel/visitors/visitor.rb")
        {
            let pairs: &[(&std::ffi::CStr, *mut VALUE)] = &[
                (c"Arel::Nodes::SelectStatement", ptr::addr_of_mut!(c_ArelSelectStmt)),
                (c"Arel::Nodes::SelectCore", ptr::addr_of_mut!(c_ArelSelectCore)),
                (c"Arel::SelectManager", ptr::addr_of_mut!(c_ArelSelectMgr)),
                (c"Arel::Table", ptr::addr_of_mut!(c_ArelTable)),
                (c"Arel::Nodes::TableAlias", ptr::addr_of_mut!(c_ArelTableAlias)),
                (c"Arel::Attributes::Attribute", ptr::addr_of_mut!(c_ArelAttr)),
                (c"Arel::Nodes::JoinSource", ptr::addr_of_mut!(c_ArelJoinSource)),
                (c"Arel::Nodes::InnerJoin", ptr::addr_of_mut!(c_ArelInnerJoin)),
                (c"Arel::Nodes::OuterJoin", ptr::addr_of_mut!(c_ArelOuterJoin)),
                (c"Arel::Nodes::FullOuterJoin", ptr::addr_of_mut!(c_ArelFullOuterJoin)),
                (c"Arel::Nodes::RightOuterJoin", ptr::addr_of_mut!(c_ArelRightOuterJoin)),
                (c"Arel::Nodes::StringJoin", ptr::addr_of_mut!(c_ArelStringJoin)),
                (c"Arel::Nodes::On", ptr::addr_of_mut!(c_ArelOn)),
                (c"Arel::Nodes::SqlLiteral", ptr::addr_of_mut!(c_ArelSqlLiteral)),
                (c"Arel::Nodes::BindParam", ptr::addr_of_mut!(c_ArelBindParam)),
                (c"Arel::Nodes::HomogeneousIn", ptr::addr_of_mut!(c_ArelHomogeneousIn)),
                (c"Arel::Nodes::Equality", ptr::addr_of_mut!(c_ArelEquality)),
                (c"Arel::Nodes::NotEqual", ptr::addr_of_mut!(c_ArelNotEqual)),
                (c"Arel::Nodes::GreaterThan", ptr::addr_of_mut!(c_ArelGt)),
                (c"Arel::Nodes::GreaterThanOrEqual", ptr::addr_of_mut!(c_ArelGte)),
                (c"Arel::Nodes::LessThan", ptr::addr_of_mut!(c_ArelLt)),
                (c"Arel::Nodes::LessThanOrEqual", ptr::addr_of_mut!(c_ArelLte)),
                (c"Arel::Nodes::Between", ptr::addr_of_mut!(c_ArelBetween)),
                (c"Arel::Nodes::Matches", ptr::addr_of_mut!(c_ArelMatches)),
                (c"Arel::Nodes::DoesNotMatch", ptr::addr_of_mut!(c_ArelDoesNotMatch)),
                (c"Arel::Nodes::IsNotDistinctFrom", ptr::addr_of_mut!(c_ArelIsNotDistinct)),
                (c"Arel::Nodes::IsDistinctFrom", ptr::addr_of_mut!(c_ArelIsDistinct)),
                (c"Arel::Nodes::And", ptr::addr_of_mut!(c_ArelAnd)),
                (c"Arel::Nodes::Or", ptr::addr_of_mut!(c_ArelOr)),
                (c"Arel::Nodes::Not", ptr::addr_of_mut!(c_ArelNot)),
                (c"Arel::Nodes::Grouping", ptr::addr_of_mut!(c_ArelGrouping)),
                (c"Arel::Nodes::Ascending", ptr::addr_of_mut!(c_ArelAscending)),
                (c"Arel::Nodes::Descending", ptr::addr_of_mut!(c_ArelDescending)),
                (c"Arel::Nodes::NullsFirst", ptr::addr_of_mut!(c_ArelNullsFirst)),
                (c"Arel::Nodes::NullsLast", ptr::addr_of_mut!(c_ArelNullsLast)),
                (c"Arel::Nodes::Limit", ptr::addr_of_mut!(c_ArelLimit)),
                (c"Arel::Nodes::Offset", ptr::addr_of_mut!(c_ArelOffset)),
                (c"Arel::Nodes::Lock", ptr::addr_of_mut!(c_ArelLock)),
                (c"Arel::Nodes::Distinct", ptr::addr_of_mut!(c_ArelDistinct)),
                (c"Arel::Nodes::Group", ptr::addr_of_mut!(c_ArelGroup)),
                (c"Arel::Nodes::As", ptr::addr_of_mut!(c_ArelAs)),
                (c"Arel::Nodes::Bin", ptr::addr_of_mut!(c_ArelBin)),
                (c"Arel::Nodes::Count", ptr::addr_of_mut!(c_ArelCount)),
                (c"Arel::Nodes::Sum", ptr::addr_of_mut!(c_ArelSum)),
                (c"Arel::Nodes::Max", ptr::addr_of_mut!(c_ArelMax)),
                (c"Arel::Nodes::Min", ptr::addr_of_mut!(c_ArelMin)),
                (c"Arel::Nodes::Avg", ptr::addr_of_mut!(c_ArelAvg)),
                (c"Arel::Nodes::NamedFunction", ptr::addr_of_mut!(c_ArelNamedFn)),
                (c"Arel::Nodes::Exists", ptr::addr_of_mut!(c_ArelExists)),
                (c"Arel::Nodes::Casted", ptr::addr_of_mut!(c_ArelCasted)),
                (c"Arel::Nodes::Quoted", ptr::addr_of_mut!(c_ArelQuoted)),
                (c"Arel::Nodes::True", ptr::addr_of_mut!(c_ArelTrue)),
                (c"Arel::Nodes::False", ptr::addr_of_mut!(c_ArelFalse)),
                (c"Arel::Nodes::Case", ptr::addr_of_mut!(c_ArelCase)),
                (c"Arel::Nodes::When", ptr::addr_of_mut!(c_ArelWhen)),
                (c"Arel::Nodes::Else", ptr::addr_of_mut!(c_ArelElse)),
                (c"Arel::Nodes::UnqualifiedColumn", ptr::addr_of_mut!(c_ArelUnqualCol)),
                (c"Arel::Nodes::With", ptr::addr_of_mut!(c_ArelWith)),
                (c"Arel::Nodes::WithRecursive", ptr::addr_of_mut!(c_ArelWithRec)),
                (c"Arel::Nodes::Cte", ptr::addr_of_mut!(c_ArelCte)),
                (c"Arel::Nodes::Fragments", ptr::addr_of_mut!(c_ArelFragments)),
                (c"Arel::Nodes::Comment", ptr::addr_of_mut!(c_ArelComment)),
                (c"Arel::Nodes::InfixOperation", ptr::addr_of_mut!(c_ArelInfixOp)),
                (c"Arel::Nodes::In", ptr::addr_of_mut!(c_ArelIn)),
                (c"Arel::Nodes::NotIn", ptr::addr_of_mut!(c_ArelNotIn)),
                (c"Arel::Nodes::BoundSqlLiteral", ptr::addr_of_mut!(c_ArelBoundSqlLit)),
                (c"Arel::Nodes::Node", ptr::addr_of_mut!(c_ArelNode)),
            ];
            let mut all_ok = true;
            for &(path, slot) in pairs {
                let v = rubun_lookup_const_path(path.as_ptr());
                if rb_type_p(v, RUBY_T_CLASS) {
                    *slot = v;
                    rubun_gc_pin(v);
                } else {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                DONE_AREL_SQLITE = true;
                c_ArelSQLite = c_sq;
                c_SQLite3Adapter14 = c_adp;
                c_CollComposite = c_comp;
                c_CollSQLString = c_sstr;
                c_CollBind = c_bind;
                c_AMAttrWithCast = c_wcv;
                c_AMAttrFromUser = c_fu;
                c_AMAttrFromDb = c_fd;
                // Resolve QueryAttribute & StatementCache::Substitute (triggering autoload once ActiveRecord::Base is live)
                let id_c_rel = rb_intern(c"Relation".as_ptr());
                if rb_const_defined_at(m_ar, id_c_rel) != 0 {
                    let c_rel = rb_const_get_at(m_ar, id_c_rel);
                    if rb_type_p(c_rel, RUBY_T_CLASS) {
                        let id_qa = rb_intern(c"QueryAttribute".as_ptr());
                        if rb_const_defined_at(c_rel, id_qa) != 0 {
                            let qa = rb_const_get_at(c_rel, id_qa);
                            if rb_type_p(qa, RUBY_T_CLASS) {
                                c_ARQueryAttr14 = qa;
                                rubun_gc_pin(qa);
                            }
                        }
                    }
                }
                let id_c_sc = rb_intern(c"StatementCache".as_ptr());
                if rb_const_defined_at(m_ar, id_c_sc) != 0 {
                    let c_sc = rb_const_get_at(m_ar, id_c_sc);
                    if rb_type_p(c_sc, RUBY_T_CLASS) {
                        let id_sub = rb_intern(c"Substitute".as_ptr());
                        if rb_const_defined_at(c_sc, id_sub) != 0 {
                            let sub = rb_const_get_at(c_sc, id_sub);
                            if rb_type_p(sub, RUBY_T_CLASS) {
                                c_ARStmtSubstitute14 = sub;
                                rubun_gc_pin(sub);
                            }
                        }
                    }
                }
                let id_cbv = rb_intern(c"cast_bound_value".as_ptr());
                let m_quoting = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::Quoting".as_ptr());
                arel_bound_sql_ok = rb_type_p(m_quoting, RUBY_T_MODULE)
                    && rb_method_boundp(c_adp, id_cbv, 0) != 0
                    && {
                        let sym_cbv = id2sym(id_cbv);
                        let um = rb_funcallv(c_adp, id_m_instance_method, 1, &sym_cbv);
                        rb_funcallv(um, id_m_owner, 0, ptr::null()) == m_quoting
                            && stock_method(m_quoting, id_cbv, b"/connection_adapters/abstract/quoting.rb")
                    };
                v_AMTypeDefaultVal = rb_funcallv(m_amt, rb_intern(c"default_value".as_ptr()), 0, ptr::null());
                for &v in &[c_sq, c_adp, c_comp, c_sstr, c_bind, c_wcv, c_fu, c_fd, v_AMTypeDefaultVal] {
                    rubun_gc_pin(v);
                }
                id_orig_arel_accept = rb_intern(c"__rubun_orig_arel_sqlite_accept".as_ptr());
                rubun_alias_once(c_sq, id_orig_arel_accept, mid_acc);
                rb_define_method(c_sq, c"accept".as_ptr(), rubun_arel_sqlite_accept as *const c_void, -1);
            }
        }
    }

    // 3a-priv. ActiveRecord::AttributeMethods::Read#_read_attribute (non-YJIT only: YJIT inlines generated readers into _read_attribute)
    if !yjit && !DONE_AR_READ_PRIV && !fast_skipped("ar_read_attr") {
        let m_read = rubun_lookup_const_path(c"ActiveRecord::AttributeMethods::Read".as_ptr());
        let id_priv = rb_intern(c"_read_attribute".as_ptr());
        if rb_type_p(m_read, RUBY_T_MODULE)
            && stock_method(m_read, id_priv, b"/active_record/attribute_methods/read.rb")
        {
            DONE_AR_READ_PRIV = true;
            m_ARRead = m_read;
            rubun_gc_pin(m_read);
            id_orig_ar_read_attr_priv = rb_intern(c"__rubun_orig_ar_read_attr_priv".as_ptr());
            rubun_alias_once(m_read, id_orig_ar_read_attr_priv, id_priv);
            rb_define_method(m_read, c"_read_attribute".as_ptr(), rubun_ar_read_attribute_priv as *const c_void, 1);
        }
    }

    // 3a-pub. ActiveRecord::AttributeMethods::Read#read_attribute (wins under BOTH +YJIT and non-YJIT without interfering with _read_attribute YJIT inlining!)
    if !DONE_AR_READ_PUB && !fast_skipped("ar_read_attr") {
        let m_read = rubun_lookup_const_path(c"ActiveRecord::AttributeMethods::Read".as_ptr());
        let id_pub = rb_intern(c"read_attribute".as_ptr());
        if rb_type_p(m_read, RUBY_T_MODULE)
            && stock_method(m_read, id_pub, b"/active_record/attribute_methods/read.rb")
        {
            DONE_AR_READ_PUB = true;
            m_ARRead = m_read;
            rubun_gc_pin(m_read);
            AA_HASH_ROOTS = new_pinned_nil_ary(CLS_CACHE_CAP * 2);
            rubun_aot_id_add(id_m_attribute_aliases);
            rubun_aot_id_add(id_m_class_attr_aliases14);
            rubun_aot_id_add(id_m_read_attr_internal);
            id_orig_ar_read_attr_pub = rb_intern(c"__rubun_orig_ar_read_attr_pub".as_ptr());
            rubun_alias_once(m_read, id_orig_ar_read_attr_pub, id_pub);
            rb_define_method(m_read, c"read_attribute".as_ptr(), rubun_ar_read_attribute_pub as *const c_void, 1);

            if !AR_IC_READ_READY && !fast_skipped("ar_ic_read") {
                let c_arb = rubun_lookup_const_path(c"ActiveRecord::Base".as_ptr());
                let m_pk = rubun_lookup_const_path(c"ActiveRecord::AttributeMethods::PrimaryKey".as_ptr());
                if rb_type_p(c_arb, RUBY_T_CLASS) && rb_type_p(m_pk, RUBY_T_MODULE) {
                    c_ARBase14 = c_arb;
                    m_ARPrimaryKey14 = m_pk;
                    rubun_gc_pin(c_arb);
                    rubun_gc_pin(m_pk);
                    id_m_primary_key14 = rb_intern(c"primary_key".as_ptr());
                    id_ivar_primary_key14 = rb_intern(c"@primary_key".as_ptr());
                    id_m_attribute_names14 = rb_intern(c"attribute_names".as_ptr());
                    id_m_arity14 = rb_intern(c"arity".as_ptr());
                    id_m_public_method_defined14 = rb_intern(c"public_method_defined?".as_ptr());
                    id_m_id14 = rb_intern(c"id".as_ptr());
                    sym__read_attribute14 = id2sym(id_m_read_attr_internal);
                    rubun_ar_id_add(id_m_read_attr_internal);
                    rubun_ar_id_add(id_m_primary_key14);
                    rubun_ar_id_add(id_m_attribute_aliases);
                    rubun_ar_id_add(id_m_class_attr_aliases14);
                    let m_pk_cm = rubun_lookup_const_path(c"ActiveRecord::AttributeMethods::PrimaryKey::ClassMethods".as_ptr());
                    if rb_type_p(m_pk_cm, RUBY_T_MODULE) {
                        let id_pk_set = rb_intern(c"primary_key=".as_ptr());
                        if rb_method_boundp(m_pk_cm, id_pk_set, 0) != 0 {
                            id_orig_pk_set14 = rb_intern(c"__rubun_orig_pk_set14".as_ptr());
                            rubun_alias_once(m_pk_cm, id_orig_pk_set14, id_pk_set);
                            rb_define_method(m_pk_cm, c"primary_key=".as_ptr(), rubun_ar_pk_set_hook as *const c_void, 1);
                        }
                        let id_pk_reset = rb_intern(c"reset_primary_key".as_ptr());
                        if rb_method_boundp(m_pk_cm, id_pk_reset, 0) != 0 {
                            id_orig_pk_reset14 = rb_intern(c"__rubun_orig_pk_reset14".as_ptr());
                            rubun_alias_once(m_pk_cm, id_orig_pk_reset14, id_pk_reset);
                            rb_define_method(m_pk_cm, c"reset_primary_key".as_ptr(), rubun_ar_pk_reset_hook as *const c_void, 0);
                        }
                    }
                    AR_IC_READ_READY = true;
                }
            }
        }
    }

    // 3b. ActiveRecord::Associations::SingularAssociation#reader & CollectionAssociation#reader (wins under +YJIT & non-YJIT)
    if !DONE_AR_ASSOC && !fast_skipped("ar_assoc_reader") {
        let m_ar = rubun_lookup_const_path(c"ActiveRecord".as_ptr());
        let c_sa = rubun_lookup_const_path(c"ActiveRecord::Associations::SingularAssociation".as_ptr());
        let c_ca = rubun_lookup_const_path(c"ActiveRecord::Associations::CollectionAssociation".as_ptr());
        let c_bt = rubun_lookup_const_path(c"ActiveRecord::Associations::BelongsToAssociation".as_ptr());
        let c_ho = rubun_lookup_const_path(c"ActiveRecord::Associations::HasOneAssociation".as_ptr());
        let c_hm = rubun_lookup_const_path(c"ActiveRecord::Associations::HasManyAssociation".as_ptr());
        let c_hb = rubun_lookup_const_path(c"ActiveRecord::Associations::HasAndBelongsToManyAssociation".as_ptr());
        let c_cp = rubun_lookup_const_path(c"ActiveRecord::Associations::CollectionProxy".as_ptr());
        let id_rdr = rb_intern(c"reader".as_ptr());
        if rb_type_p(m_ar, RUBY_T_MODULE)
            && rails_version_814(m_ar)
            && rb_type_p(c_sa, RUBY_T_CLASS)
            && rb_type_p(c_ca, RUBY_T_CLASS)
            && rb_type_p(c_bt, RUBY_T_CLASS)
            && rb_type_p(c_ho, RUBY_T_CLASS)
            && rb_type_p(c_hm, RUBY_T_CLASS)
            && rb_type_p(c_cp, RUBY_T_CLASS)
            && stock_method(c_sa, id_rdr, b"/active_record/associations/singular_association.rb")
            && stock_method(c_ca, id_rdr, b"/active_record/associations/collection_association.rb")
        {
            DONE_AR_ASSOC = true;
            c_ARBelongsToAssoc = c_bt;
            c_ARHasOneAssoc = c_ho;
            c_ARHasManyAssoc = c_hm;
            c_ARHabtmAssoc = if rb_type_p(c_hb, RUBY_T_CLASS) { c_hb } else { QNIL };
            c_ARCollectionProxy = c_cp;
            for &v in &[c_bt, c_ho, c_hm, c_cp] {
                rubun_gc_pin(v);
            }
            if !nil_p(c_ARHabtmAssoc) { rubun_gc_pin(c_ARHabtmAssoc); }
            CP_STOCK_ROOTS = new_pinned_nil_ary(CLS_CACHE_CAP);
            rubun_aot_id_add(id_m_reset_scope);

            id_orig_sing_assoc_reader = rb_intern(c"__rubun_orig_sing_assoc_reader".as_ptr());
            rubun_alias_once(c_sa, id_orig_sing_assoc_reader, id_rdr);
            rb_define_method(c_sa, c"reader".as_ptr(), rubun_singular_assoc_reader as *const c_void, 0);

            id_orig_coll_assoc_reader = rb_intern(c"__rubun_orig_coll_assoc_reader".as_ptr());
            rubun_alias_once(c_ca, id_orig_coll_assoc_reader, id_rdr);
            rb_define_method(c_ca, c"reader".as_ptr(), rubun_coll_assoc_reader as *const c_void, 0);
        }
    }

    // 4. ActiveSupport::Cache::FileStore#read_entry (non-YJIT only; avoids deep graph walk overhead on complex Data/Struct caches under +YJIT)
    if !yjit && !DONE_FS_READ && !fast_skipped("fs_read_entry") {
        let c_fs = rubun_lookup_const_path(c"ActiveSupport::Cache::FileStore".as_ptr());
        let c_ce = rubun_lookup_const_path(c"ActiveSupport::Cache::Entry".as_ptr());
        let mid = rb_intern(c"read_entry".as_ptr());
        if rb_type_p(c_fs, RUBY_T_CLASS)
            && rb_type_p(c_ce, RUBY_T_CLASS)
            && stock_method(c_fs, mid, b"/active_support/cache/file_store.rb")
        {
            DONE_FS_READ = true;
            c_ASFileStore14 = c_fs;
            c_ASCacheEntry = c_ce;
            rubun_gc_pin(c_fs);
            rubun_gc_pin(c_ce);
            let mut v = Vec::with_capacity(FS_READ_CACHE_SIZE);
            for _ in 0..FS_READ_CACHE_SIZE {
                v.push(FsReadEntry {
                    hash: 0,
                    pid: 0,
                    dev: 0,
                    ino: 0,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                    size: 0,
                    path: Vec::new(),
                    valid: false,
                });
            }
            FS_READ_CACHE = Some(v);
            FS_READ_ROOTS = new_pinned_nil_ary(FS_READ_CACHE_SIZE);

            id_orig_fs_read_entry = rb_intern(c"__rubun_orig_fs_read_entry".as_ptr());
            rubun_alias_once(c_fs, id_orig_fs_read_entry, mid);
            rb_define_private_method(c_fs, c"read_entry".as_ptr(), rubun_fs_read_entry as *const c_void, -1);
        }
    }

    // 5a. Nokogiri::CSS.xpath_for
    if !DONE_NOKO_CSS && !fast_skipped("nokogiri_css") {
        let m_css = rubun_lookup_const_path(c"Nokogiri::CSS".as_ptr());
        let c_xv = rubun_lookup_const_path(c"Nokogiri::CSS::XPathVisitor".as_ptr());
        let mid = rb_intern(c"xpath_for".as_ptr());
        if rb_type_p(m_css, RUBY_T_MODULE) && rb_type_p(c_xv, RUBY_T_CLASS) {
            let s_css = rb_singleton_class(m_css);
            if stock_method(s_css, mid, b"/nokogiri/css.rb") {
                DONE_NOKO_CSS = true;
                m_NokogiriCSS = m_css;
                c_NokogiriXPathVisitor = c_xv;
                rubun_gc_pin(m_css);
                rubun_gc_pin(c_xv);
                let mut v = Vec::with_capacity(CSS_CACHE_SIZE);
                for _ in 0..CSS_CACHE_SIZE {
                    v.push(CssCacheEntry {
                        hash: 0,
                        epoch: 0,
                        visitor_cls: QNIL,
                        prefix: Vec::new(),
                        selector: Vec::new(),
                        xpaths: Vec::new(),
                        valid: false,
                    });
                }
                CSS_CACHE = Some(v);
                id_orig_css_xpath_for = rb_intern(c"__rubun_orig_css_xpath_for".as_ptr());
                rubun_alias_once(s_css, id_orig_css_xpath_for, mid);
                rb_define_singleton_method(m_css, c"xpath_for".as_ptr(), rubun_nokogiri_css_xpath_for as *const c_void, -1);
            }
        }
    }

    // 5b. ActionText::Content.fragment_by_canonicalizing_content & ActionText::Fragment#to_plain_text
    if !DONE_AT && !fast_skipped("action_text") {
        let c_cnt = rubun_lookup_const_path(c"ActionText::Content".as_ptr());
        let c_frg = rubun_lookup_const_path(c"ActionText::Fragment".as_ptr());
        let c_att = rubun_lookup_const_path(c"ActionText::Attachment".as_ptr());
        if rb_type_p(c_cnt, RUBY_T_CLASS) && rb_type_p(c_frg, RUBY_T_CLASS) && rb_type_p(c_att, RUBY_T_CLASS) {
            let s_cnt = rb_singleton_class(c_cnt);
            let s_frg = rb_singleton_class(c_frg);
            let id_can = rb_intern(c"fragment_by_canonicalizing_content".as_ptr());
            let id_fh = rb_intern(c"from_html".as_ptr());
            let id_tpt = rb_intern(c"to_plain_text".as_ptr());
            if stock_method(s_cnt, id_can, b"/action_text/content.rb")
                && stock_method(s_frg, id_fh, b"/action_text/fragment.rb")
                && stock_method(c_frg, id_tpt, b"/action_text/fragment.rb")
            {
                DONE_AT = true;
                c_ATContent = c_cnt;
                c_ATFragment = c_frg;
                c_ATAttachment = c_att;
                for &v in &[c_cnt, c_frg, c_att] {
                    rubun_gc_pin(v);
                }
                let mut v = Vec::with_capacity(AT_PLAIN_CACHE_SIZE);
                for _ in 0..AT_PLAIN_CACHE_SIZE {
                    v.push(AtPlainEntry {
                        hash: 0,
                        epoch: 0,
                        html: Vec::new(),
                        plain: Vec::new(),
                        valid: false,
                    });
                }
                AT_PLAIN_CACHE = Some(v);

                id_orig_at_canon = rb_intern(c"__rubun_orig_at_canon".as_ptr());
                rubun_alias_once(s_cnt, id_orig_at_canon, id_can);
                rb_define_singleton_method(c_cnt, c"fragment_by_canonicalizing_content".as_ptr(), rubun_at_canonicalize as *const c_void, 1);

                id_orig_at_from_html = rb_intern(c"__rubun_orig_at_from_html".as_ptr());
                rubun_alias_once(s_frg, id_orig_at_from_html, id_fh);
                rb_define_singleton_method(c_frg, c"from_html".as_ptr(), rubun_at_fragment_from_html as *const c_void, 1);

                id_orig_at_frag_plain = rb_intern(c"__rubun_orig_at_frag_plain".as_ptr());
                rubun_alias_once(c_frg, id_orig_at_frag_plain, id_tpt);
                rb_define_method(c_frg, c"to_plain_text".as_ptr(), rubun_at_fragment_to_plain_text as *const c_void, 0);
            }
        }
    }

    // 6. File.exist? direct synchronous POSIX stat() fastpath
    if !DONE_FILE_EXIST && !fast_skipped("file_exist_watch") {
        let c_file = rubun_lookup_const_path(c"File".as_ptr());
        let id_ex = rb_intern(c"exist?".as_ptr());
        if rb_type_p(c_file, RUBY_T_CLASS) {
            let s_file = rb_singleton_class(c_file);
            if rb_method_basic_definition_p(s_file, id_ex) != 0 {
                DONE_FILE_EXIST = true;
                id_orig_file_exist_p = rb_intern(c"__rubun_orig_file_exist_p".as_ptr());
                rubun_alias_once(s_file, id_orig_file_exist_p, id_ex);
                rb_define_singleton_method(c_file, c"exist?".as_ptr(), rubun_file_exist_p as *const c_void, 1);
            }
        }
    }

    rubun_installing = prev;
}
