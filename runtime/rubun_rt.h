#ifndef RUBUN_RT_H
#define RUBUN_RT_H

#include <ruby.h>
#include <ruby/encoding.h>
#include <ruby/intern.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RUBUN_LIKELY(x)   __builtin_expect(!!(x), 1)
#define RUBUN_UNLIKELY(x) __builtin_expect(!!(x), 0)

/* Exact built-in class guards: fast inline paths only apply to unsubclassed core types,
 * preserving overrides on subclasses like HashWithIndifferentAccess, OrderedOptions,
 * Rack::Headers, and ActiveSupport::SafeBuffer! */
#define RUBUN_EXACT_STR_P(v)  (!RB_SPECIAL_CONST_P(v) && RBASIC_CLASS(v) == rb_cString)
#define RUBUN_EXACT_ARY_P(v)  (!RB_SPECIAL_CONST_P(v) && RBASIC_CLASS(v) == rb_cArray)
#define RUBUN_EXACT_HASH_P(v) (!RB_SPECIAL_CONST_P(v) && RBASIC_CLASS(v) == rb_cHash)

/* ── Function pointer typedefs for fast direct AOT ABI ──────────────────── */
typedef VALUE (*rubun_fn0_t)(VALUE);
typedef VALUE (*rubun_fn1_t)(VALUE, VALUE);
typedef VALUE (*rubun_fn2_t)(VALUE, VALUE, VALUE);
typedef VALUE (*rubun_fn3_t)(VALUE, VALUE, VALUE, VALUE);
typedef VALUE (*rubun_fn4_t)(VALUE, VALUE, VALUE, VALUE, VALUE);
typedef VALUE (*rubun_fn5_t)(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE);
typedef VALUE (*rubun_fn6_t)(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE);
typedef VALUE (*rubun_fnv_t)(int, VALUE *, VALUE);

/* ── Global state: Watchpoints, 2-Level Per-ID Epochs, Eval Policy, Builtin IDs ── */
#define RUBUN_ID_EPOCH_CAP 4096
extern uint64_t rubun_mixin_epoch; /* increments by (1ULL << 32) on mixin/eval */
extern uint32_t rubun_id_epoch[RUBUN_ID_EPOCH_CAP];
extern uint64_t rubun_const_epoch;
extern int      rubun_installing;
extern int      rubun_disallow_eval;
extern int      rubun_sealed_builtins;
extern int      rubun_as_blank_sealed;
extern VALUE    rubun_cHWIA;
extern VALUE    rubun_cRackHeaders;
extern VALUE    rubun_cOrderedOptions;
extern VALUE    rubun_cTimeWithZone;
extern VALUE    rubun_cSafeBuffer;
extern VALUE    rubun_cARBase;

static inline size_t rubun_id_epoch_bucket(ID id) {
    return (size_t)(((uint64_t)id * 0x9e3779b97f4a7c15ULL) >> 52) & (RUBUN_ID_EPOCH_CAP - 1);
}

static inline uint64_t rubun_epoch_for_id(ID id) {
    return rubun_mixin_epoch + (uint64_t)rubun_id_epoch[rubun_id_epoch_bucket(id)];
}

/* Per-AOT-method override table: 0 = untouched AOT method, 1 = monkey-patched at runtime */
#define RUBUN_MAX_METHODS 32768
extern uint8_t rubun_ov[RUBUN_MAX_METHODS];

/* Pre-interned common IDs */
extern ID rubun_id_plus;
extern ID rubun_id_minus;
extern ID rubun_id_mul;
extern ID rubun_id_div;
extern ID rubun_id_mod;
extern ID rubun_id_pow;
extern ID rubun_id_lt;
extern ID rubun_id_le;
extern ID rubun_id_gt;
extern ID rubun_id_ge;
extern ID rubun_id_eq;
extern ID rubun_id_neq;
extern ID rubun_id_eqq;
extern ID rubun_id_cmp;
extern ID rubun_id_lshift;
extern ID rubun_id_rshift;
extern ID rubun_id_band;
extern ID rubun_id_bor;
extern ID rubun_id_bxor;
extern ID rubun_id_uminus;
extern ID rubun_id_uplus;
extern ID rubun_id_tilde;
extern ID rubun_id_aref;
extern ID rubun_id_aset;
extern ID rubun_id_to_s;
extern ID rubun_id_to_i;
extern ID rubun_id_to_f;
extern ID rubun_id_to_sym;
extern ID rubun_id_to_a;
extern ID rubun_id_to_h;
extern ID rubun_id_length;
extern ID rubun_id_size;
extern ID rubun_id_bytesize;
extern ID rubun_id_empty_p;
extern ID rubun_id_nil_p;
extern ID rubun_id_zero_p;
extern ID rubun_id_present_p;
extern ID rubun_id_blank_p;
extern ID rubun_id_include_p;
extern ID rubun_id_start_with_p;
extern ID rubun_id_end_with_p;
extern ID rubun_id_index;
extern ID rubun_id_split;
extern ID rubun_id_strip;
extern ID rubun_id_downcase;
extern ID rubun_id_upcase;
extern ID rubun_id_dup;
extern ID rubun_id_freeze;
extern ID rubun_id_push;
extern ID rubun_id_pop;
extern ID rubun_id_first;
extern ID rubun_id_last;
extern ID rubun_id_join;
extern ID rubun_id_key_p;
extern ID rubun_id_fetch;
extern ID rubun_id_delete;
extern ID rubun_id_merge;
extern ID rubun_id_keys;
extern ID rubun_id_values;
extern ID rubun_id_each;
extern ID rubun_id_map;
extern ID rubun_id_select;
extern ID rubun_id_reject;
extern ID rubun_id_new;
extern ID rubun_id_initialize;
extern ID rubun_id_call;
extern ID rubun_id_match_p;
extern ID rubun_id_match;
extern ID rubun_id_gsub;
extern ID rubun_id_sub;
extern ID rubun_id_is_a_p;
extern ID rubun_id_respond_to_p;
extern ID rubun_id_eval;
extern ID rubun_id_instance_eval;
extern ID rubun_id_class_eval;
extern ID rubun_id_module_eval;
extern ID rubun_id_method_missing;
extern ID rubun_id_format_percent;
extern ID rubun_id_match_op;
extern ID rubun_id_not_match_op;

extern VALUE rubun_eEvalError;
extern VALUE rubun_top_self;
extern VALUE rubun_fstr_empty;
extern VALUE rubun_fstr_true;
extern VALUE rubun_fstr_false;

/* ── Runtime Initialization & Method Registration ────────────────────────── */
void rubun_rt_init(int disallow_eval, int sealed_builtins);
void rubun_rt_init_deferred(int disallow_eval, int sealed_builtins);
void rubun_install_watchpoints(void);
void rubun_gc_pin(VALUE v);

/* Install an AOT method onto klass (or singleton_class(klass) if is_singleton).
 * fast_arity >= 0 means fixed-arg fast_fn (rubun_fn0_t..rubun_fn6_t);
 * fast_arity == -1 means vararg rubun_fnv_t.
 */
void rubun_install_method(
    VALUE klass,
    ID id,
    VALUE (*cruby_wrapper)(),
    int cruby_arity,
    void *fast_fn,
    int fast_arity,
    int slot_id,
    int is_singleton,
    int visibility /* 0=public, 1=private, 2=protected */
);

/* Define an attr_reader / attr_writer / attr_accessor backed by fast C functions */
void rubun_install_attr_reader(VALUE klass, ID method_id, ID ivar_id, int slot_id, int visibility);
void rubun_install_attr_writer(VALUE klass, ID method_id, ID ivar_id, int slot_id, int visibility);

/* Dual-entry registration: leaves CRuby's native VM_METHOD_TYPE_IVAR / leaf YARV ISeq intact
 * for YARV callers (~3-5ns) while exposing fast direct C-to-C / shape-ivar entry to AOT RubunIC callers! */
void rubun_install_dual_method(VALUE klass, ID id, void *fast_fn, int fast_arity, int slot_id, int is_singleton, int visibility);
void rubun_install_dual_ivar(VALUE klass, ID method_id, ID ivar_id, int is_writer, int slot_id, int is_singleton, int visibility);
void rubun_install_memo_ivar(VALUE klass, ID id, ID cold_id, VALUE (*wrapper)(VALUE), int slot_id, int is_singleton, int visibility);

/* Incremental on-require patch hook registration (triggered whenever Kernel#require loads a new file) */
typedef void (*rubun_inc_patch_cb_t)(VALUE loaded_path);
void rubun_register_incremental_patcher(rubun_inc_patch_cb_t cb);
void rubun_refresh_runtime_fastpaths(void);

/* YARV interpreter fallback: defines a method by evaluating Ruby source in target_mod */
void rubun_define_yarv_method(VALUE target_mod, const char *src, size_t len, const char *file, int line);

/* Runtime class/module lookup or definition */
VALUE rubun_define_class(VALUE parent, const char *name, VALUE super);
VALUE rubun_define_module(VALUE parent, const char *name);

/* ── Constant Lookup with Lexical Nesting + Caching ──────────────────────── */
typedef struct {
    VALUE val;
    uint64_t epoch;
} RubunConstCache;

VALUE rubun_const_get_nested_slow(RubunConstCache *cc, const VALUE *nesting, int nlen, VALUE self_val, ID id);
VALUE rubun_const_get_path_slow(RubunConstCache *cc, VALUE base, ID id);

static inline VALUE rubun_const_get_nested(RubunConstCache *cc, const VALUE *nesting, int nlen, VALUE self_val, ID id) {
    if (RUBUN_LIKELY(cc->val != Qundef && cc->epoch == rubun_const_epoch)) {
        return cc->val;
    }
    return rubun_const_get_nested_slow(cc, nesting, nlen, self_val, id);
}

static inline VALUE rubun_const_get_path(RubunConstCache *cc, VALUE base, ID id) {
    if (RUBUN_LIKELY(cc->val != Qundef && cc->epoch == rubun_const_epoch)) {
        return cc->val;
    }
    return rubun_const_get_path_slow(cc, base, id);
}

void rubun_const_set(VALUE mod, ID id, VALUE val);

/* ── 2-Entry Polymorphic Object-Shape Inline @ivar Cache (1.2ns vs 15ns rb_ivar_get!) ── */
static inline uint32_t rubun_obj_shape_id(VALUE obj) {
#if RBASIC_SHAPE_ID_FIELD
    return (uint32_t)RBASIC(obj)->shape_id;
#else
    return (uint32_t)((uint64_t)RBASIC(obj)->flags >> 32);
#endif
}

typedef struct {
    uint32_t sid1;
    int32_t  idx1; /* >=0: ROBJECT_FIELDS(obj)[idx1], -1: known undefined (Qnil), -2: empty */
    uint32_t sid2;
    int32_t  idx2;
} RubunIvarCache;

#define RUBUN_IVAR_CACHE_INIT { 0, -2, 0, -2 }

VALUE rubun_ivar_get_slow(RubunIvarCache *ic, VALUE obj, ID ivar_id);
VALUE rubun_ivar_set_slow(RubunIvarCache *ic, VALUE obj, ID ivar_id, VALUE val);
VALUE rubun_ivar_defined_slow(RubunIvarCache *ic, VALUE obj, ID ivar_id);

static inline VALUE rubun_ivar_get_ic(RubunIvarCache *ic, VALUE obj, ID ivar_id) {
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(obj))) {
        if (RUBUN_LIKELY(RB_TYPE_P(obj, T_OBJECT))) {
            uint32_t sid = rubun_obj_shape_id(obj);
            if (RUBUN_LIKELY(sid == ic->sid1 && sid != 0)) {
                return (ic->idx1 >= 0) ? ROBJECT_FIELDS(obj)[ic->idx1] : Qnil;
            }
            if (RUBUN_LIKELY(sid == ic->sid2 && sid != 0)) {
                return (ic->idx2 >= 0) ? ROBJECT_FIELDS(obj)[ic->idx2] : Qnil;
            }
            return rubun_ivar_get_slow(ic, obj, ivar_id);
        }
        return rb_attr_get(obj, ivar_id);
    }
    return Qnil;
}

static inline VALUE rubun_ivar_set_ic(RubunIvarCache *ic, VALUE obj, ID ivar_id, VALUE val) {
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(obj) && RB_TYPE_P(obj, T_OBJECT) && !OBJ_FROZEN(obj))) {
        uint32_t sid = rubun_obj_shape_id(obj);
        if (RUBUN_LIKELY(sid == ic->sid1 && sid != 0 && ic->idx1 >= 0)) {
            RB_OBJ_WRITE(obj, &ROBJECT_FIELDS(obj)[ic->idx1], val);
            return val;
        }
        if (RUBUN_LIKELY(sid == ic->sid2 && sid != 0 && ic->idx2 >= 0)) {
            RB_OBJ_WRITE(obj, &ROBJECT_FIELDS(obj)[ic->idx2], val);
            return val;
        }
    }
    return rubun_ivar_set_slow(ic, obj, ivar_id, val);
}

static inline VALUE rubun_ivar_defined_ic(RubunIvarCache *ic, VALUE obj, ID ivar_id) {
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(obj) && RB_TYPE_P(obj, T_OBJECT))) {
        uint32_t sid = rubun_obj_shape_id(obj);
        if (RUBUN_LIKELY(sid == ic->sid1 && sid != 0)) {
            return (ic->idx1 >= 0) ? Qtrue : Qfalse;
        }
        if (RUBUN_LIKELY(sid == ic->sid2 && sid != 0)) {
            return (ic->idx2 >= 0) ? Qtrue : Qfalse;
        }
    }
    return rubun_ivar_defined_slow(ic, obj, ivar_id);
}

/* ── 2-Entry Polymorphic Inline Call Cache (IC) with Negative Caching + Shape Ivar + AOT Class#new ── */
typedef struct {
    VALUE klass;
    void *fn;
    int   fn_arity;  /* 0..6 fixed, -1 vararg, -2 ivar_get, -3 ivar_set, -4 non-AOT, -10..-14 AOT Class#new */
    ID    ivar_id;
    uint64_t epoch;
    VALUE klass2;
    void *fn2;
    int   fn_arity2;
    ID    ivar_id2;
    uint64_t epoch2;
    RubunIvarCache ivc;
} RubunIC;

#define RUBUN_IC_INIT { 0, NULL, 0, 0, ~0ULL, 0, NULL, 0, 0, ~0ULL, RUBUN_IVAR_CACHE_INIT }

VALUE rubun_ic_call0_slow(RubunIC *ic, VALUE recv, ID id);
VALUE rubun_ic_call1_slow(RubunIC *ic, VALUE recv, ID id, VALUE a0);
VALUE rubun_ic_call2_slow(RubunIC *ic, VALUE recv, ID id, VALUE a0, VALUE a1);
VALUE rubun_ic_call3_slow(RubunIC *ic, VALUE recv, ID id, VALUE a0, VALUE a1, VALUE a2);
VALUE rubun_ic_call4_slow(RubunIC *ic, VALUE recv, ID id, VALUE a0, VALUE a1, VALUE a2, VALUE a3);
VALUE rubun_ic_callv_slow(RubunIC *ic, VALUE recv, ID id, int argc, VALUE *argv, int kw_splat);

#define RUBUN_FAST_CLASS_OF(v) (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(v)) ? RBASIC_CLASS(v) : rb_class_of(v))

static inline uint64_t rubun_ic_epoch(ID id) {
    uint64_t ep = rubun_epoch_for_id(id);
    if (RUBUN_UNLIKELY(id == rubun_id_new)) ep ^= rubun_epoch_for_id(rubun_id_initialize);
    return ep;
}

static inline VALUE rubun_ic_call0(RubunIC *ic, VALUE recv, ID id) {
    VALUE rk = RUBUN_FAST_CLASS_OF(recv);
    uint64_t ep = rubun_ic_epoch(id);
    if (RUBUN_LIKELY(rk == ic->klass && ep == ic->epoch)) {
        int a = ic->fn_arity;
        if (a == 0)   return ((rubun_fn0_t)ic->fn)(recv);
        if (a == -2)  return rubun_ivar_get_ic(&ic->ivc, recv, ic->ivar_id);
        if (a == -4)  return rb_funcallv(recv, id, 0, NULL);
        if (a == -10) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn0_t)ic->fn)(obj); return obj; }
        if (a == -1)  return ((rubun_fnv_t)ic->fn)(0, NULL, recv);
    }
    if (RUBUN_LIKELY(rk == ic->klass2 && ep == ic->epoch2)) {
        int a = ic->fn_arity2;
        if (a == 0)   return ((rubun_fn0_t)ic->fn2)(recv);
        if (a == -2)  return rubun_ivar_get_ic(&ic->ivc, recv, ic->ivar_id2);
        if (a == -4)  return rb_funcallv(recv, id, 0, NULL);
        if (a == -10) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn0_t)ic->fn2)(obj); return obj; }
        if (a == -1)  return ((rubun_fnv_t)ic->fn2)(0, NULL, recv);
    }
    return rubun_ic_call0_slow(ic, recv, id);
}

static inline VALUE rubun_ic_call1(RubunIC *ic, VALUE recv, ID id, VALUE a0) {
    VALUE rk = RUBUN_FAST_CLASS_OF(recv);
    uint64_t ep = rubun_ic_epoch(id);
    if (RUBUN_LIKELY(rk == ic->klass && ep == ic->epoch)) {
        int a = ic->fn_arity;
        if (a == 1)   return ((rubun_fn1_t)ic->fn)(recv, a0);
        if (a == -3)  return rubun_ivar_set_ic(&ic->ivc, recv, ic->ivar_id, a0);
        if (a == -4)  return rb_funcallv(recv, id, 1, &a0);
        if (a == -11) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn1_t)ic->fn)(obj, a0); return obj; }
        if (a == -1)  { VALUE argv[1] = { a0 }; return ((rubun_fnv_t)ic->fn)(1, argv, recv); }
    }
    if (RUBUN_LIKELY(rk == ic->klass2 && ep == ic->epoch2)) {
        int a = ic->fn_arity2;
        if (a == 1)   return ((rubun_fn1_t)ic->fn2)(recv, a0);
        if (a == -3)  return rubun_ivar_set_ic(&ic->ivc, recv, ic->ivar_id2, a0);
        if (a == -4)  return rb_funcallv(recv, id, 1, &a0);
        if (a == -11) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn1_t)ic->fn2)(obj, a0); return obj; }
        if (a == -1)  { VALUE argv[1] = { a0 }; return ((rubun_fnv_t)ic->fn2)(1, argv, recv); }
    }
    return rubun_ic_call1_slow(ic, recv, id, a0);
}

static inline VALUE rubun_ic_call2(RubunIC *ic, VALUE recv, ID id, VALUE a0, VALUE a1) {
    VALUE rk = RUBUN_FAST_CLASS_OF(recv);
    uint64_t ep = rubun_ic_epoch(id);
    if (RUBUN_LIKELY(rk == ic->klass && ep == ic->epoch)) {
        int a = ic->fn_arity;
        if (a == 2)   return ((rubun_fn2_t)ic->fn)(recv, a0, a1);
        if (a == -4)  { VALUE argv[2] = { a0, a1 }; return rb_funcallv(recv, id, 2, argv); }
        if (a == -12) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn2_t)ic->fn)(obj, a0, a1); return obj; }
        if (a == -1)  { VALUE argv[2] = { a0, a1 }; return ((rubun_fnv_t)ic->fn)(2, argv, recv); }
    }
    if (RUBUN_LIKELY(rk == ic->klass2 && ep == ic->epoch2)) {
        int a = ic->fn_arity2;
        if (a == 2)   return ((rubun_fn2_t)ic->fn2)(recv, a0, a1);
        if (a == -4)  { VALUE argv[2] = { a0, a1 }; return rb_funcallv(recv, id, 2, argv); }
        if (a == -12) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn2_t)ic->fn2)(obj, a0, a1); return obj; }
        if (a == -1)  { VALUE argv[2] = { a0, a1 }; return ((rubun_fnv_t)ic->fn2)(2, argv, recv); }
    }
    return rubun_ic_call2_slow(ic, recv, id, a0, a1);
}

static inline VALUE rubun_ic_call3(RubunIC *ic, VALUE recv, ID id, VALUE a0, VALUE a1, VALUE a2) {
    VALUE rk = RUBUN_FAST_CLASS_OF(recv);
    uint64_t ep = rubun_ic_epoch(id);
    if (RUBUN_LIKELY(rk == ic->klass && ep == ic->epoch)) {
        int a = ic->fn_arity;
        if (a == 3)   return ((rubun_fn3_t)ic->fn)(recv, a0, a1, a2);
        if (a == -4)  { VALUE argv[3] = { a0, a1, a2 }; return rb_funcallv(recv, id, 3, argv); }
        if (a == -13) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn3_t)ic->fn)(obj, a0, a1, a2); return obj; }
        if (a == -1)  { VALUE argv[3] = { a0, a1, a2 }; return ((rubun_fnv_t)ic->fn)(3, argv, recv); }
    }
    if (RUBUN_LIKELY(rk == ic->klass2 && ep == ic->epoch2)) {
        int a = ic->fn_arity2;
        if (a == 3)   return ((rubun_fn3_t)ic->fn2)(recv, a0, a1, a2);
        if (a == -4)  { VALUE argv[3] = { a0, a1, a2 }; return rb_funcallv(recv, id, 3, argv); }
        if (a == -13) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn3_t)ic->fn2)(obj, a0, a1, a2); return obj; }
        if (a == -1)  { VALUE argv[3] = { a0, a1, a2 }; return ((rubun_fnv_t)ic->fn2)(3, argv, recv); }
    }
    return rubun_ic_call3_slow(ic, recv, id, a0, a1, a2);
}

static inline VALUE rubun_ic_call4(RubunIC *ic, VALUE recv, ID id, VALUE a0, VALUE a1, VALUE a2, VALUE a3) {
    VALUE rk = RUBUN_FAST_CLASS_OF(recv);
    uint64_t ep = rubun_ic_epoch(id);
    if (RUBUN_LIKELY(rk == ic->klass && ep == ic->epoch)) {
        int a = ic->fn_arity;
        if (a == 4)   return ((rubun_fn4_t)ic->fn)(recv, a0, a1, a2, a3);
        if (a == -4)  { VALUE argv[4] = { a0, a1, a2, a3 }; return rb_funcallv(recv, id, 4, argv); }
        if (a == -14) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn4_t)ic->fn)(obj, a0, a1, a2, a3); return obj; }
        if (a == -1)  { VALUE argv[4] = { a0, a1, a2, a3 }; return ((rubun_fnv_t)ic->fn)(4, argv, recv); }
    }
    if (RUBUN_LIKELY(rk == ic->klass2 && ep == ic->epoch2)) {
        int a = ic->fn_arity2;
        if (a == 4)   return ((rubun_fn4_t)ic->fn2)(recv, a0, a1, a2, a3);
        if (a == -4)  { VALUE argv[4] = { a0, a1, a2, a3 }; return rb_funcallv(recv, id, 4, argv); }
        if (a == -14) { VALUE obj = rb_obj_alloc(recv); ((rubun_fn4_t)ic->fn2)(obj, a0, a1, a2, a3); return obj; }
        if (a == -1)  { VALUE argv[4] = { a0, a1, a2, a3 }; return ((rubun_fnv_t)ic->fn2)(4, argv, recv); }
    }
    return rubun_ic_call4_slow(ic, recv, id, a0, a1, a2, a3);
}

static inline VALUE rubun_ic_callv(RubunIC *ic, VALUE recv, ID id, int argc, VALUE *argv, int kw_splat) {
    if (!kw_splat) {
        VALUE rk = rb_class_of(recv);
        uint64_t ep = rubun_epoch_for_id(id);
        if (RUBUN_LIKELY(rk == ic->klass && ep == ic->epoch)) {
            int a = ic->fn_arity;
            if (a == -4) return rb_funcallv(recv, id, argc, argv);
            if (a == -1) return ((rubun_fnv_t)ic->fn)(argc, argv, recv);
            if (a == argc) {
                switch (argc) {
                case 0: return ((rubun_fn0_t)ic->fn)(recv);
                case 1: return ((rubun_fn1_t)ic->fn)(recv, argv[0]);
                case 2: return ((rubun_fn2_t)ic->fn)(recv, argv[0], argv[1]);
                case 3: return ((rubun_fn3_t)ic->fn)(recv, argv[0], argv[1], argv[2]);
                case 4: return ((rubun_fn4_t)ic->fn)(recv, argv[0], argv[1], argv[2], argv[3]);
                case 5: return ((rubun_fn5_t)ic->fn)(recv, argv[0], argv[1], argv[2], argv[3], argv[4]);
                case 6: return ((rubun_fn6_t)ic->fn)(recv, argv[0], argv[1], argv[2], argv[3], argv[4], argv[5]);
                }
            }
        }
    }
    return rubun_ic_callv_slow(ic, recv, id, argc, argv, kw_splat);
}

/* ── Fast Sealed Built-in Inline Operations (Bun AOT Style) ──────────────── */

static inline VALUE rubun_add(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        long r = FIX2LONG(a) + FIX2LONG(b);
        if (RUBUN_LIKELY(FIXABLE(r))) return LONG2FIX(r);
        return rb_int2big(r);
    }
    if (RB_FLOAT_TYPE_P(a)) {
        if (RB_FLOAT_TYPE_P(b)) return DBL2NUM(RFLOAT_VALUE(a) + RFLOAT_VALUE(b));
        if (FIXNUM_P(b)) return DBL2NUM(RFLOAT_VALUE(a) + (double)FIX2LONG(b));
    }
    if (FIXNUM_P(a) && RB_FLOAT_TYPE_P(b)) {
        return DBL2NUM((double)FIX2LONG(a) + RFLOAT_VALUE(b));
    }
    if (RUBUN_EXACT_STR_P(a) && RUBUN_EXACT_STR_P(b)) {
        return rb_str_plus(a, b);
    }
    if (RUBUN_EXACT_ARY_P(a) && RUBUN_EXACT_ARY_P(b)) {
        return rb_ary_plus(a, b);
    }
    return rb_funcallv(a, rubun_id_plus, 1, &b);
}

static inline VALUE rubun_sub(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        long r = FIX2LONG(a) - FIX2LONG(b);
        if (RUBUN_LIKELY(FIXABLE(r))) return LONG2FIX(r);
        return rb_int2big(r);
    }
    if (RB_FLOAT_TYPE_P(a)) {
        if (RB_FLOAT_TYPE_P(b)) return DBL2NUM(RFLOAT_VALUE(a) - RFLOAT_VALUE(b));
        if (FIXNUM_P(b)) return DBL2NUM(RFLOAT_VALUE(a) - (double)FIX2LONG(b));
    }
    if (FIXNUM_P(a) && RB_FLOAT_TYPE_P(b)) {
        return DBL2NUM((double)FIX2LONG(a) - RFLOAT_VALUE(b));
    }
    return rb_funcallv(a, rubun_id_minus, 1, &b);
}

static inline VALUE rubun_mul(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        long la = FIX2LONG(a);
        long lb = FIX2LONG(b);
        long r;
        if (RUBUN_LIKELY(!__builtin_mul_overflow(la, lb, &r) && FIXABLE(r))) {
            return LONG2FIX(r);
        }
    } else if (RB_FLOAT_TYPE_P(a)) {
        if (RB_FLOAT_TYPE_P(b)) return DBL2NUM(RFLOAT_VALUE(a) * RFLOAT_VALUE(b));
        if (FIXNUM_P(b)) return DBL2NUM(RFLOAT_VALUE(a) * (double)FIX2LONG(b));
    } else if (FIXNUM_P(a) && RB_FLOAT_TYPE_P(b)) {
        return DBL2NUM((double)FIX2LONG(a) * RFLOAT_VALUE(b));
    }
    return rb_funcallv(a, rubun_id_mul, 1, &b);
}

static inline VALUE rubun_div(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        long lb = FIX2LONG(b);
        if (RUBUN_LIKELY(lb != 0)) {
            long la = FIX2LONG(a);
            /* Ruby floor division semantics */
            long q = la / lb;
            long rem = la % lb;
            if (rem != 0 && ((rem < 0) != (lb < 0))) q--;
            if (RUBUN_LIKELY(FIXABLE(q))) return LONG2FIX(q);
            return rb_int2big(q);
        }
    } else if (RB_FLOAT_TYPE_P(a) && RB_FLOAT_TYPE_P(b)) {
        return DBL2NUM(RFLOAT_VALUE(a) / RFLOAT_VALUE(b));
    } else if (RB_FLOAT_TYPE_P(a) && FIXNUM_P(b)) {
        return DBL2NUM(RFLOAT_VALUE(a) / (double)FIX2LONG(b));
    } else if (FIXNUM_P(a) && RB_FLOAT_TYPE_P(b)) {
        return DBL2NUM((double)FIX2LONG(a) / RFLOAT_VALUE(b));
    }
    return rb_funcallv(a, rubun_id_div, 1, &b);
}

static inline VALUE rubun_mod(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        long lb = FIX2LONG(b);
        if (RUBUN_LIKELY(lb != 0)) {
            long la = FIX2LONG(a);
            long rem = la % lb;
            if (rem != 0 && ((rem < 0) != (lb < 0))) rem += lb;
            return LONG2FIX(rem);
        }
    }
    return rb_funcallv(a, rubun_id_mod, 1, &b);
}

static inline VALUE rubun_lt(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        return ((long)a < (long)b) ? Qtrue : Qfalse;
    }
    if (RB_FLOAT_TYPE_P(a) && RB_FLOAT_TYPE_P(b)) {
        return (RFLOAT_VALUE(a) < RFLOAT_VALUE(b)) ? Qtrue : Qfalse;
    }
    if (FIXNUM_P(a) && RB_FLOAT_TYPE_P(b)) {
        return ((double)FIX2LONG(a) < RFLOAT_VALUE(b)) ? Qtrue : Qfalse;
    }
    if (RB_FLOAT_TYPE_P(a) && FIXNUM_P(b)) {
        return (RFLOAT_VALUE(a) < (double)FIX2LONG(b)) ? Qtrue : Qfalse;
    }
    return rb_funcallv(a, rubun_id_lt, 1, &b);
}

static inline VALUE rubun_le(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        return ((long)a <= (long)b) ? Qtrue : Qfalse;
    }
    if (RB_FLOAT_TYPE_P(a) && RB_FLOAT_TYPE_P(b)) {
        return (RFLOAT_VALUE(a) <= RFLOAT_VALUE(b)) ? Qtrue : Qfalse;
    }
    return rb_funcallv(a, rubun_id_le, 1, &b);
}

static inline VALUE rubun_gt(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        return ((long)a > (long)b) ? Qtrue : Qfalse;
    }
    if (RB_FLOAT_TYPE_P(a) && RB_FLOAT_TYPE_P(b)) {
        return (RFLOAT_VALUE(a) > RFLOAT_VALUE(b)) ? Qtrue : Qfalse;
    }
    return rb_funcallv(a, rubun_id_gt, 1, &b);
}

static inline VALUE rubun_ge(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        return ((long)a >= (long)b) ? Qtrue : Qfalse;
    }
    if (RB_FLOAT_TYPE_P(a) && RB_FLOAT_TYPE_P(b)) {
        return (RFLOAT_VALUE(a) >= RFLOAT_VALUE(b)) ? Qtrue : Qfalse;
    }
    return rb_funcallv(a, rubun_id_ge, 1, &b);
}

static inline VALUE rubun_eq(VALUE a, VALUE b) {
    if (a == b) {
        if (RUBUN_LIKELY(RB_FLOAT_TYPE_P(a))) {
            double d = RFLOAT_VALUE(a);
            return (d == d) ? Qtrue : Qfalse; /* NaN != NaN */
        }
        return Qtrue;
    }
    if (FIXNUM_P(a) && FIXNUM_P(b)) return Qfalse;
    if (SYMBOL_P(a) && SYMBOL_P(b)) return Qfalse;
    if (NIL_P(a) || a == Qtrue || a == Qfalse) return Qfalse;
    if ((NIL_P(b) || b == Qtrue || b == Qfalse) &&
        (FIXNUM_P(a) || SYMBOL_P(a) || RUBUN_EXACT_STR_P(a) || RUBUN_EXACT_ARY_P(a) || RUBUN_EXACT_HASH_P(a))) {
        return Qfalse;
    }
    if (RUBUN_EXACT_STR_P(a) && RUBUN_EXACT_STR_P(b)) {
        long la = RSTRING_LEN(a);
        if (la != RSTRING_LEN(b)) return Qfalse;
        return (memcmp(RSTRING_PTR(a), RSTRING_PTR(b), (size_t)la) == 0) ? Qtrue : Qfalse;
    }
    return rb_equal(a, b);
}

static inline VALUE rubun_neq(VALUE a, VALUE b) {
    return RTEST(rubun_eq(a, b)) ? Qfalse : Qtrue;
}

static inline VALUE rubun_lshift(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(a) && !OBJ_FROZEN(a))) {
        if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(b))) {
            return rb_str_buf_append(a, b);
        }
    } else if (RUBUN_EXACT_ARY_P(a) && !OBJ_FROZEN(a)) {
        return rb_ary_push(a, b);
    } else if (FIXNUM_P(a) && FIXNUM_P(b)) {
        long sh = FIX2LONG(b);
        if (sh >= 0 && sh < 62) {
            long la = FIX2LONG(a);
            if (la >= 0 && la < (1L << (62 - sh))) return LONG2FIX(la << sh);
        }
    }
    return rb_funcallv(a, rubun_id_lshift, 1, &b);
}

/* Ultra-fast literal append: io << "constant literal" with zero Ruby String allocation! */
static inline VALUE rubun_lshift_cstr(VALUE a, const char *s, long len, VALUE fallback_str) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(a) && !OBJ_FROZEN(a))) {
        return rb_str_cat(a, s, len);
    }
    if (RUBUN_EXACT_ARY_P(a) && !OBJ_FROZEN(a)) {
        return rb_ary_push(a, fallback_str);
    }
    return rb_funcallv(a, rubun_id_lshift, 1, &fallback_str);
}

/* Fast UTF-8 pre-sized string buffer */
static inline VALUE rubun_utf8_buf_new(long cap) {
    VALUE s = rb_str_buf_new(cap);
    rb_enc_associate_index(s, rb_utf8_encindex());
    return s;
}

/* Fast String interpolation append (handles String & Fixnum inline without temp String alloc!) */
static inline void rubun_str_append_val(VALUE buf, VALUE v) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(v))) {
        rb_str_buf_append(buf, v);
        return;
    }
    if (FIXNUM_P(v)) {
        char tmp[32];
        long n = FIX2LONG(v);
        int neg = n < 0;
        unsigned long u = neg ? (unsigned long)(-(n + 1)) + 1UL : (unsigned long)n;
        char *p = tmp + sizeof(tmp);
        do {
            *--p = (char)('0' + (u % 10));
            u /= 10;
        } while (u != 0);
        if (neg) *--p = '-';
        rb_str_cat(buf, p, (long)((tmp + sizeof(tmp)) - p));
        return;
    }
    if (NIL_P(v)) return;
    VALUE s = rb_obj_as_string(v);
    rb_str_buf_append(buf, s);
}

static inline VALUE rubun_to_s(VALUE v) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(v))) return v;
    if (NIL_P(v)) return rubun_fstr_empty;
    if (FIXNUM_P(v)) {
        char tmp[32];
        long n = FIX2LONG(v);
        int neg = n < 0;
        unsigned long u = neg ? (unsigned long)(-(n + 1)) + 1UL : (unsigned long)n;
        char *p = tmp + sizeof(tmp);
        do {
            *--p = (char)('0' + (u % 10));
            u /= 10;
        } while (u != 0);
        if (neg) *--p = '-';
        return rb_utf8_str_new(p, (long)((tmp + sizeof(tmp)) - p));
    }
    if (SYMBOL_P(v)) return rb_sym2str(v);
    if (v == Qtrue) return rubun_fstr_true;
    if (v == Qfalse) return rubun_fstr_false;
    return rb_funcallv(v, rubun_id_to_s, 0, NULL);
}

static inline VALUE rubun_str_eq_cstr(VALUE recv, const char *lit, long lit_len, VALUE lit_val) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(recv))) {
        if (RSTRING_LEN(recv) != lit_len) return Qfalse;
        return (memcmp(RSTRING_PTR(recv), lit, (size_t)lit_len) == 0) ? Qtrue : Qfalse;
    }
    if (NIL_P(recv) || recv == Qtrue || recv == Qfalse || FIXNUM_P(recv) || SYMBOL_P(recv)) return Qfalse;
    return rb_equal(recv, lit_val);
}

static inline VALUE rubun_str_neq_cstr(VALUE recv, const char *lit, long lit_len, VALUE lit_val) {
    return RTEST(rubun_str_eq_cstr(recv, lit, lit_len, lit_val)) ? Qfalse : Qtrue;
}

static inline VALUE rubun_length(VALUE v) {
    if (RUBUN_EXACT_STR_P(v))  return LONG2FIX(rb_str_strlen(v));
    if (RUBUN_EXACT_ARY_P(v))  return LONG2FIX(RARRAY_LEN(v));
    if (RUBUN_EXACT_HASH_P(v)) return LONG2FIX(RHASH_SIZE(v));
    return rb_funcallv(v, rubun_id_length, 0, NULL);
}

static inline VALUE rubun_size(VALUE v) {
    if (RUBUN_EXACT_STR_P(v))  return LONG2FIX(rb_str_strlen(v));
    if (RUBUN_EXACT_ARY_P(v))  return LONG2FIX(RARRAY_LEN(v));
    if (RUBUN_EXACT_HASH_P(v)) return LONG2FIX(RHASH_SIZE(v));
    return rb_funcallv(v, rubun_id_size, 0, NULL);
}

static inline VALUE rubun_bytesize(VALUE v) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(v))) return LONG2FIX(RSTRING_LEN(v));
    return rb_funcallv(v, rubun_id_bytesize, 0, NULL);
}

static inline VALUE rubun_empty_p(VALUE v) {
    if (RUBUN_EXACT_STR_P(v))  return (RSTRING_LEN(v) == 0) ? Qtrue : Qfalse;
    if (RUBUN_EXACT_ARY_P(v))  return (RARRAY_LEN(v) == 0) ? Qtrue : Qfalse;
    if (RUBUN_EXACT_HASH_P(v)) return (RHASH_SIZE(v) == 0) ? Qtrue : Qfalse;
    return rb_funcallv(v, rubun_id_empty_p, 0, NULL);
}

VALUE rubun_nil_p_slow(VALUE x);

static inline VALUE rubun_nil_p(VALUE x) {
    if (NIL_P(x)) return Qtrue;
    if (RUBUN_LIKELY(RB_SPECIAL_CONST_P(x) || RUBUN_EXACT_STR_P(x) || RUBUN_EXACT_ARY_P(x) || RUBUN_EXACT_HASH_P(x))) {
        return Qfalse;
    }
    return rubun_nil_p_slow(x);
}

static inline VALUE rubun_zero_p(VALUE v) {
    if (RUBUN_LIKELY(FIXNUM_P(v))) return (v == INT2FIX(0)) ? Qtrue : Qfalse;
    if (RB_FLOAT_TYPE_P(v)) return (RFLOAT_VALUE(v) == 0.0) ? Qtrue : Qfalse;
    return rb_funcallv(v, rubun_id_zero_p, 0, NULL);
}

static inline VALUE rubun_lower_ascii_key(VALUE key) {
    long len = RSTRING_LEN(key);
    const unsigned char *p = (const unsigned char *)RSTRING_PTR(key);
    int has_upper = 0;
    for (long i = 0; i < len; i++) {
        unsigned char c = p[i];
        if (RUBUN_UNLIKELY(c > 0x7f)) return Qundef;
        if (c >= 'A' && c <= 'Z') has_upper = 1;
    }
    if (RUBUN_LIKELY(!has_upper)) return key;
    if (RUBUN_LIKELY(len <= 128)) {
        unsigned char buf[128];
        for (long i = 0; i < len; i++) {
            unsigned char c = p[i];
            buf[i] = (c >= 'A' && c <= 'Z') ? (unsigned char)(c | 0x20) : c;
        }
        return rb_utf8_str_new((const char *)buf, len);
    }
    return Qundef;
}

static inline VALUE rubun_aref1(VALUE recv, VALUE k) {
    if (!RB_SPECIAL_CONST_P(recv)) {
        VALUE cls = RBASIC_CLASS(recv);
        if (cls == rb_cHash) {
            return rb_hash_aref(recv, k);
        }
        if (cls == rb_cArray && FIXNUM_P(k)) {
            long idx = FIX2LONG(k);
            long len = RARRAY_LEN(recv);
            if (idx < 0) idx += len;
            if (RUBUN_LIKELY(idx >= 0 && idx < len)) {
                return RARRAY_CONST_PTR(recv)[idx];
            }
            return Qnil;
        }
        if (cls == rubun_cHWIA) {
            VALUE kk = SYMBOL_P(k) ? rb_sym2str(k) : k;
            return rb_hash_aref(recv, kk);
        }
        if (cls == rubun_cRackHeaders && RUBUN_EXACT_STR_P(k)) {
            VALUE lk = rubun_lower_ascii_key(k);
            if (lk != Qundef) return rb_hash_aref(recv, lk);
        }
        if (cls == rubun_cOrderedOptions) {
            VALUE kk = SYMBOL_P(k) ? k : (RUBUN_EXACT_STR_P(k) ? rb_str_intern(k) : Qundef);
            if (kk != Qundef) return rb_hash_aref(recv, kk);
        }
    }
    return rb_funcallv(recv, rubun_id_aref, 1, &k);
}

static inline VALUE rubun_aset1(VALUE recv, VALUE k, VALUE val) {
    if (!RB_SPECIAL_CONST_P(recv) && !OBJ_FROZEN(recv)) {
        VALUE cls = RBASIC_CLASS(recv);
        if (cls == rb_cHash) {
            rb_hash_aset(recv, k, val);
            return val;
        }
        if (cls == rb_cArray && FIXNUM_P(k)) {
            rb_ary_store(recv, FIX2LONG(k), val);
            return val;
        }
        if (cls == rubun_cHWIA &&
            (RB_SPECIAL_CONST_P(val) || (!RB_TYPE_P(val, T_HASH) && !RB_TYPE_P(val, T_ARRAY)))) {
            VALUE kk = SYMBOL_P(k) ? rb_sym2str(k) : k;
            rb_hash_aset(recv, kk, val);
            return val;
        }
        if (cls == rubun_cRackHeaders && RUBUN_EXACT_STR_P(k)) {
            VALUE lk = rubun_lower_ascii_key(k);
            if (lk != Qundef) {
                rb_hash_aset(recv, lk, val);
                return val;
            }
        }
        if (cls == rubun_cOrderedOptions) {
            VALUE kk = SYMBOL_P(k) ? k : (RUBUN_EXACT_STR_P(k) ? rb_str_intern(k) : Qundef);
            if (kk != Qundef) {
                rb_hash_aset(recv, kk, val);
                return val;
            }
        }
    }
    VALUE args[2] = { k, val };
    rb_funcallv(recv, rubun_id_aset, 2, args);
    return val;
}

static inline VALUE rubun_str_start_with_cstr(VALUE recv, const char *lit, long lit_len, VALUE lit_val) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(recv))) {
        long rlen = RSTRING_LEN(recv);
        if (rlen < lit_len) return Qfalse;
        return (memcmp(RSTRING_PTR(recv), lit, (size_t)lit_len) == 0) ? Qtrue : Qfalse;
    }
    return rb_funcallv(recv, rubun_id_start_with_p, 1, &lit_val);
}

static inline VALUE rubun_str_end_with_cstr(VALUE recv, const char *lit, long lit_len, VALUE lit_val) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(recv))) {
        long rlen = RSTRING_LEN(recv);
        if (rlen < lit_len) return Qfalse;
        return (memcmp(RSTRING_PTR(recv) + (rlen - lit_len), lit, (size_t)lit_len) == 0) ? Qtrue : Qfalse;
    }
    return rb_funcallv(recv, rubun_id_end_with_p, 1, &lit_val);
}

static inline VALUE rubun_str_include_cstr(VALUE recv, const char *lit, long lit_len, VALUE lit_val) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(recv))) {
        long rlen = RSTRING_LEN(recv);
        if (lit_len == 0) return Qtrue;
        if (rlen < lit_len) return Qfalse;
        if (lit_len == 1) {
            return memchr(RSTRING_PTR(recv), (unsigned char)lit[0], (size_t)rlen) ? Qtrue : Qfalse;
        }
        return memmem(RSTRING_PTR(recv), (size_t)rlen, lit, (size_t)lit_len) ? Qtrue : Qfalse;
    }
    if (RUBUN_EXACT_ARY_P(recv)) {
        return rb_ary_includes(recv, lit_val);
    }
    return rb_funcallv(recv, rubun_id_include_p, 1, &lit_val);
}

static inline VALUE rubun_key_p(VALUE recv, VALUE k) {
    if (!RB_SPECIAL_CONST_P(recv)) {
        VALUE cls = RBASIC_CLASS(recv);
        if (RUBUN_LIKELY(cls == rb_cHash)) {
            return (rb_hash_lookup2(recv, k, Qundef) != Qundef) ? Qtrue : Qfalse;
        }
        if (cls == rubun_cHWIA) {
            VALUE kk = SYMBOL_P(k) ? rb_sym2str(k) : k;
            return (rb_hash_lookup2(recv, kk, Qundef) != Qundef) ? Qtrue : Qfalse;
        }
        if (cls == rubun_cRackHeaders && RUBUN_EXACT_STR_P(k)) {
            VALUE lk = rubun_lower_ascii_key(k);
            if (lk != Qundef) return (rb_hash_lookup2(recv, lk, Qundef) != Qundef) ? Qtrue : Qfalse;
        }
    }
    return rb_funcallv(recv, rubun_id_key_p, 1, &k);
}

static inline VALUE rubun_hash_fetch2(VALUE recv, VALUE k, VALUE def_val) {
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(recv))) {
        VALUE r = rb_hash_lookup2(recv, k, Qundef);
        return (r != Qundef) ? r : def_val;
    }
    VALUE args[2] = { k, def_val };
    return rb_funcallv(recv, rubun_id_fetch, 2, args);
}

static inline VALUE rubun_ary_first(VALUE recv) {
    if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(recv))) {
        return RARRAY_LEN(recv) > 0 ? RARRAY_CONST_PTR(recv)[0] : Qnil;
    }
    return rb_funcallv(recv, rubun_id_first, 0, NULL);
}

static inline VALUE rubun_ary_last(VALUE recv) {
    if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(recv))) {
        long len = RARRAY_LEN(recv);
        return len > 0 ? RARRAY_CONST_PTR(recv)[len - 1] : Qnil;
    }
    return rb_funcallv(recv, rubun_id_last, 0, NULL);
}

VALUE rubun_is_a_obj_slow(VALUE recv, VALUE mod);
VALUE rubun_case_eq_obj_slow(VALUE pattern, VALUE val);
VALUE rubun_frozen_p_slow(VALUE v);

static inline VALUE rubun_is_a(VALUE recv, VALUE mod) {
    if (RUBUN_LIKELY(RB_TYPE_P(mod, T_CLASS) || RB_TYPE_P(mod, T_MODULE))) {
        if (rb_obj_is_kind_of(recv, mod)) return Qtrue;
        if (!RB_SPECIAL_CONST_P(recv) && RB_TYPE_P(recv, T_OBJECT)) {
            if (RUBUN_UNLIKELY(RBASIC_CLASS(recv) == rubun_cTimeWithZone)) {
                return (mod == rb_cTime) ? Qtrue : Qfalse;
            }
            return rubun_is_a_obj_slow(recv, mod);
        }
        return Qfalse;
    }
    return rb_funcallv(recv, rubun_id_is_a_p, 1, &mod);
}

static inline VALUE rubun_uminus(VALUE a) {
    if (RUBUN_LIKELY(FIXNUM_P(a))) {
        long r = -FIX2LONG(a);
        if (RUBUN_LIKELY(FIXABLE(r))) return LONG2FIX(r);
        return rb_int2big(r);
    }
    if (RB_FLOAT_TYPE_P(a)) return DBL2NUM(-RFLOAT_VALUE(a));
    return rb_funcallv(a, rubun_id_uminus, 0, NULL);
}

static inline VALUE rubun_band(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        return LONG2FIX(FIX2LONG(a) & FIX2LONG(b));
    }
    return rb_funcallv(a, rubun_id_band, 1, &b);
}

static inline VALUE rubun_bor(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        return LONG2FIX(FIX2LONG(a) | FIX2LONG(b));
    }
    return rb_funcallv(a, rubun_id_bor, 1, &b);
}

static inline VALUE rubun_bxor(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        return LONG2FIX(FIX2LONG(a) ^ FIX2LONG(b));
    }
    return rb_funcallv(a, rubun_id_bxor, 1, &b);
}

static inline VALUE rubun_rshift(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(FIXNUM_P(a) && FIXNUM_P(b))) {
        long sh = FIX2LONG(b);
        if (sh >= 0 && sh < 63) return LONG2FIX(FIX2LONG(a) >> sh);
    }
    return rb_funcallv(a, rubun_id_rshift, 1, &b);
}

static inline VALUE rubun_to_i(VALUE v) {
    if (RUBUN_LIKELY(FIXNUM_P(v))) return v;
    if (RB_FLOAT_TYPE_P(v)) {
        double d = RFLOAT_VALUE(v);
        if (d >= -4611686018427387904.0 && d < 4611686018427387904.0) {
            return LONG2FIX((long)d);
        }
        return rb_dbl2big(d);
    }
    if (NIL_P(v)) return INT2FIX(0);
    if (RUBUN_EXACT_STR_P(v)) return rb_str_to_inum(v, 10, Qfalse);
    return rb_funcallv(v, rubun_id_to_i, 0, NULL);
}

static inline VALUE rubun_str_dup(VALUE v) {
    if (RUBUN_EXACT_STR_P(v))  return rb_str_dup(v);
    if (RUBUN_EXACT_ARY_P(v))  return rb_ary_dup(v);
    if (RUBUN_EXACT_HASH_P(v)) return rb_hash_dup(v);
    return rb_funcallv(v, rubun_id_dup, 0, NULL);
}

static inline VALUE rubun_str_freeze(VALUE v) {
    if (RB_SPECIAL_CONST_P(v)) return v;
    if (RUBUN_EXACT_STR_P(v) || RUBUN_EXACT_ARY_P(v) || RUBUN_EXACT_HASH_P(v)) return rb_obj_freeze(v);
    return rb_funcallv(v, rubun_id_freeze, 0, NULL);
}

static inline VALUE rubun_to_sym(VALUE v) {
    if (SYMBOL_P(v)) return v;
    if (RUBUN_EXACT_STR_P(v)) return rb_str_intern(v);
    return rb_funcallv(v, rubun_id_to_sym, 0, NULL);
}

static inline VALUE rubun_hash_delete(VALUE h, VALUE k) {
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(h) && !OBJ_FROZEN(h))) {
        return rb_hash_delete(h, k);
    }
    return rb_funcallv(h, rubun_id_delete, 1, &k);
}

static inline VALUE rubun_include_p(VALUE recv, VALUE v) {
    if (RUBUN_EXACT_HASH_P(recv)) {
        return (rb_hash_lookup2(recv, v, Qundef) != Qundef) ? Qtrue : Qfalse;
    }
    if (RUBUN_EXACT_ARY_P(recv)) {
        return rb_ary_includes(recv, v);
    }
    if (RUBUN_EXACT_STR_P(recv) && RUBUN_EXACT_STR_P(v)) {
        long rlen = RSTRING_LEN(recv);
        long vlen = RSTRING_LEN(v);
        if (vlen == 0) return Qtrue;
        if (rlen < vlen) return Qfalse;
        if (vlen == 1) {
            return memchr(RSTRING_PTR(recv), (unsigned char)RSTRING_PTR(v)[0], (size_t)rlen) ? Qtrue : Qfalse;
        }
        return memmem(RSTRING_PTR(recv), (size_t)rlen, RSTRING_PTR(v), (size_t)vlen) ? Qtrue : Qfalse;
    }
    return rb_funcallv(recv, rubun_id_include_p, 1, &v);
}

static inline VALUE rubun_ary_pop0(VALUE a) {
    if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(a) && !OBJ_FROZEN(a))) {
        return rb_ary_pop(a);
    }
    return rb_funcallv(a, rubun_id_pop, 0, NULL);
}

static inline VALUE rubun_ary_shift0(VALUE a) {
    if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(a) && !OBJ_FROZEN(a))) {
        return rb_ary_shift(a);
    }
    static ID id_shift = 0;
    if (RUBUN_UNLIKELY(!id_shift)) id_shift = rb_intern("shift");
    return rb_funcallv(a, id_shift, 0, NULL);
}

static inline VALUE rubun_clear0(VALUE v) {
    if (RUBUN_EXACT_ARY_P(v) && !OBJ_FROZEN(v))  return rb_ary_clear(v);
    if (RUBUN_EXACT_HASH_P(v) && !OBJ_FROZEN(v)) return rb_hash_clear(v);
    static ID id_clear = 0;
    if (RUBUN_UNLIKELY(!id_clear)) id_clear = rb_intern("clear");
    return rb_funcallv(v, id_clear, 0, NULL);
}

static inline VALUE rubun_frozen_p(VALUE v) {
    if (RB_SPECIAL_CONST_P(v) || RUBUN_EXACT_STR_P(v) || RUBUN_EXACT_ARY_P(v) || RUBUN_EXACT_HASH_P(v)) {
        return OBJ_FROZEN(v) ? Qtrue : Qfalse;
    }
    return rubun_frozen_p_slow(v);
}

static inline VALUE rubun_sym_name(VALUE v) {
    if (RUBUN_LIKELY(SYMBOL_P(v))) return rb_sym2str(v);
    static ID id_name = 0;
    if (RUBUN_UNLIKELY(!id_name)) id_name = rb_intern("name");
    return rb_funcallv(v, id_name, 0, NULL);
}

static inline VALUE rubun_thread_current(VALUE recv) {
    if (RUBUN_LIKELY(recv == rb_cThread)) return rb_thread_current();
    static ID id_current = 0;
    if (RUBUN_UNLIKELY(!id_current)) id_current = rb_intern("current");
    return rb_funcallv(recv, id_current, 0, NULL);
}

static inline VALUE rubun_str_downcase(VALUE v) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(v))) {
        long len = RSTRING_LEN(v);
        const unsigned char *p = (const unsigned char *)RSTRING_PTR(v);
        int has_upper = 0;
        for (long i = 0; i < len; i++) {
            unsigned char c = p[i];
            if (RUBUN_UNLIKELY(c > 0x7f)) return rb_funcallv(v, rubun_id_downcase, 0, NULL);
            if (c >= 'A' && c <= 'Z') has_upper = 1;
        }
        if (!has_upper) return rb_str_dup(v);
        VALUE out = rb_str_new(NULL, len);
        rb_enc_copy(out, v);
        unsigned char *dst = (unsigned char *)RSTRING_PTR(out);
        for (long i = 0; i < len; i++) {
            unsigned char c = p[i];
            dst[i] = (c >= 'A' && c <= 'Z') ? (unsigned char)(c | 0x20) : c;
        }
        return out;
    }
    return rb_funcallv(v, rubun_id_downcase, 0, NULL);
}

static inline VALUE rubun_str_strip(VALUE v) {
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(v))) {
        long len = RSTRING_LEN(v);
        if (len == 0) return rb_str_dup(v);
        const unsigned char *p = (const unsigned char *)RSTRING_PTR(v);
        /* Fast check: only handle pure ASCII outer whitespace, fallback on non-ASCII boundary bytes */
        long s = 0, e = len;
        while (s < e) {
            unsigned char c = p[s];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' || c == '\0') s++;
            else if (RUBUN_UNLIKELY(c > 0x7f)) return rb_funcallv(v, rubun_id_strip, 0, NULL);
            else break;
        }
        while (e > s) {
            unsigned char c = p[e - 1];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' || c == '\0') e--;
            else if (RUBUN_UNLIKELY(c > 0x7f)) return rb_funcallv(v, rubun_id_strip, 0, NULL);
            else break;
        }
        if (s == 0 && e == len) return rb_str_dup(v);
        VALUE out = rb_str_new((const char *)(p + s), e - s);
        rb_enc_copy(out, v);
        return out;
    }
    return rb_funcallv(v, rubun_id_strip, 0, NULL);
}

static inline VALUE rubun_ary_concat1(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(a) && !OBJ_FROZEN(a) && RUBUN_EXACT_ARY_P(b))) {
        return rb_ary_concat(a, b);
    }
    static ID id_concat = 0;
    if (RUBUN_UNLIKELY(!id_concat)) id_concat = rb_intern("concat");
    return rb_funcallv(a, id_concat, 1, &b);
}

static inline VALUE rubun_ary_unshift1(VALUE a, VALUE b) {
    if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(a) && !OBJ_FROZEN(a))) {
        return rb_ary_unshift(a, b);
    }
    static ID id_unshift = 0;
    if (RUBUN_UNLIKELY(!id_unshift)) id_unshift = rb_intern("unshift");
    return rb_funcallv(a, id_unshift, 1, &b);
}

static inline int rubun_cstr_ascii_blank(const unsigned char *p, long len) {
    for (long i = 0; i < len; i++) {
        unsigned char c = p[i];
        if (RUBUN_UNLIKELY(c > 0x7f)) return -1; /* non-ASCII: fallback */
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != '\v') return 0;
    }
    return 1;
}

static inline VALUE rubun_blank_p(VALUE v) {
    if (RUBUN_LIKELY(rubun_as_blank_sealed)) {
        if (NIL_P(v) || v == Qfalse) return Qtrue;
        if (v == Qtrue || FIXNUM_P(v) || RB_FLOAT_TYPE_P(v)) return Qfalse;
        if (RUBUN_EXACT_STR_P(v)) {
            long len = RSTRING_LEN(v);
            if (len == 0) return Qtrue;
            int r = rubun_cstr_ascii_blank((const unsigned char *)RSTRING_PTR(v), len);
            if (RUBUN_LIKELY(r >= 0)) return r ? Qtrue : Qfalse;
            return rb_funcallv(v, rubun_id_blank_p, 0, NULL);
        }
        if (RUBUN_EXACT_ARY_P(v))  return (RARRAY_LEN(v) == 0) ? Qtrue : Qfalse;
        if (RUBUN_EXACT_HASH_P(v)) return (RHASH_SIZE(v) == 0) ? Qtrue : Qfalse;
        if (SYMBOL_P(v)) {
            VALUE s = rb_sym2str(v);
            long len = RSTRING_LEN(s);
            if (len == 0) return Qtrue;
            int r = rubun_cstr_ascii_blank((const unsigned char *)RSTRING_PTR(s), len);
            if (RUBUN_LIKELY(r >= 0)) return r ? Qtrue : Qfalse;
            return rb_funcallv(v, rubun_id_blank_p, 0, NULL);
        }
    }
    return rb_funcallv(v, rubun_id_blank_p, 0, NULL);
}

static inline VALUE rubun_present_p(VALUE v) {
    if (RUBUN_LIKELY(rubun_as_blank_sealed)) {
        if (NIL_P(v) || v == Qfalse) return Qfalse;
        if (v == Qtrue || FIXNUM_P(v) || RB_FLOAT_TYPE_P(v)) return Qtrue;
        if (RUBUN_EXACT_STR_P(v)) {
            long len = RSTRING_LEN(v);
            if (len == 0) return Qfalse;
            int r = rubun_cstr_ascii_blank((const unsigned char *)RSTRING_PTR(v), len);
            if (RUBUN_LIKELY(r >= 0)) return r ? Qfalse : Qtrue;
            return rb_funcallv(v, rubun_id_present_p, 0, NULL);
        }
        if (RUBUN_EXACT_ARY_P(v))  return (RARRAY_LEN(v) != 0) ? Qtrue : Qfalse;
        if (RUBUN_EXACT_HASH_P(v)) return (RHASH_SIZE(v) != 0) ? Qtrue : Qfalse;
        if (SYMBOL_P(v)) {
            VALUE s = rb_sym2str(v);
            long len = RSTRING_LEN(s);
            if (len == 0) return Qfalse;
            int r = rubun_cstr_ascii_blank((const unsigned char *)RSTRING_PTR(s), len);
            if (RUBUN_LIKELY(r >= 0)) return r ? Qfalse : Qtrue;
            return rb_funcallv(v, rubun_id_present_p, 0, NULL);
        }
    }
    return rb_funcallv(v, rubun_id_present_p, 0, NULL);
}

VALUE rubun_obj_class_slow(VALUE v);

static inline VALUE rubun_obj_class(VALUE v) {
    if (RB_SPECIAL_CONST_P(v) || RUBUN_EXACT_STR_P(v) || RUBUN_EXACT_ARY_P(v) || RUBUN_EXACT_HASH_P(v) ||
        RB_TYPE_P(v, T_CLASS) || RB_TYPE_P(v, T_MODULE)) {
        return rb_obj_class(v);
    }
    return rubun_obj_class_slow(v);
}

static int rubun_collect_key_cb(VALUE k, VALUE v, VALUE ary) {
    (void)v;
    rb_ary_push(ary, k);
    return ST_CONTINUE;
}

static int rubun_collect_val_cb(VALUE k, VALUE v, VALUE ary) {
    (void)k;
    rb_ary_push(ary, v);
    return ST_CONTINUE;
}

static inline VALUE rubun_hash_keys0(VALUE v) {
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(v))) {
        VALUE ary = rb_ary_new_capa(RHASH_SIZE(v));
        rb_hash_foreach(v, rubun_collect_key_cb, ary);
        return ary;
    }
    return rb_funcallv(v, rubun_id_keys, 0, NULL);
}

static inline VALUE rubun_hash_values0(VALUE v) {
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(v))) {
        VALUE ary = rb_ary_new_capa(RHASH_SIZE(v));
        rb_hash_foreach(v, rubun_collect_val_cb, ary);
        return ary;
    }
    return rb_funcallv(v, rubun_id_values, 0, NULL);
}

static inline VALUE rubun_respond_to_id(VALUE recv, ID mid, VALUE sym) {
    (void)sym;
    return rb_respond_to(recv, mid) ? Qtrue : Qfalse;
}

static inline VALUE rubun_presence(VALUE v) {
    if (RUBUN_LIKELY(rubun_as_blank_sealed)) {
        return RTEST(rubun_present_p(v)) ? v : Qnil;
    }
    static ID id_presence = 0;
    if (RUBUN_UNLIKELY(!id_presence)) id_presence = rb_intern("presence");
    return rb_funcallv(v, id_presence, 0, NULL);
}

void rubun_check_as_blank_sealed(void);

static inline VALUE rubun_ary_push1(VALUE a, VALUE v) {
    if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(a) && !OBJ_FROZEN(a))) {
        return rb_ary_push(a, v);
    }
    return rb_funcallv(a, rubun_id_push, 1, &v);
}

static inline VALUE rubun_ary_join1(VALUE a, VALUE sep) {
    if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(a))) {
        return rb_ary_join(a, sep);
    }
    return rb_funcallv(a, rubun_id_join, 1, &sep);
}

static inline VALUE rubun_case_eq(VALUE pattern, VALUE val) {
    if (RB_TYPE_P(pattern, T_CLASS) || RB_TYPE_P(pattern, T_MODULE)) {
        if (rb_obj_is_kind_of(val, pattern)) return Qtrue;
        if (!RB_SPECIAL_CONST_P(val) && RB_TYPE_P(val, T_OBJECT)) {
            if (RUBUN_UNLIKELY(RBASIC_CLASS(val) == rubun_cTimeWithZone)) {
                return (pattern == rb_cTime) ? Qtrue : Qfalse;
            }
            return rubun_case_eq_obj_slow(pattern, val);
        }
        return Qfalse;
    }
    if (SYMBOL_P(pattern) || FIXNUM_P(pattern) || NIL_P(pattern) || pattern == Qtrue || pattern == Qfalse) {
        return (pattern == val) ? Qtrue : Qfalse;
    }
    if (RUBUN_EXACT_STR_P(pattern) && RUBUN_EXACT_STR_P(val)) {
        return rubun_eq(pattern, val);
    }
    return rb_funcallv(pattern, rubun_id_eqq, 1, &val);
}

/* ── Closure Environment (Zero-malloc Embedded Hidden T_ARRAY with GC Write Barrier!) ── */
static inline VALUE rubun_env_new(int count, VALUE self_val) {
    VALUE a = rb_ary_hidden_new(count);
    rb_ary_store(a, (long)(count - 1), Qnil);
    RARRAY_ASET(a, 0, self_val);
    return a;
}

static inline VALUE rubun_env_get(VALUE env_obj, long idx) {
    return RARRAY_CONST_PTR(env_obj)[idx];
}

static inline VALUE rubun_env_set(VALUE env_obj, long idx, VALUE val) {
    RARRAY_ASET(env_obj, idx, val);
    return val;
}

/* ── Multi-assignment coercion helper ────────────────────────────────────── */
VALUE rubun_to_ary_for_masgn(VALUE v);

/* ── Keyword arguments extraction helper ─────────────────────────────────── */
VALUE rubun_kw_extract(int argc, VALUE *argv, VALUE *out_kw_hash);
VALUE rubun_kw_get(VALUE kw_hash, VALUE sym_key, VALUE def_val);
VALUE rubun_kw_get_req(VALUE kw_hash, VALUE sym_key, const char *name);

/* ── Hash merge helper for **splat ───────────────────────────────────────── */
void rubun_hash_merge_bang(VALUE dst, VALUE src);

/* ── Eval helpers (honors --disallow-code-generation-from-strings) ────────── */
VALUE rubun_eval_call(VALUE recv, ID id, int argc, VALUE *argv);

/* Private-capable fcall with block (CRuby rb_block_call / rb_funcall_with_block enforce public!) */
VALUE rubun_fcall_block_kw(VALUE recv, ID id, int argc, const VALUE *argv, rb_block_call_func_t cb, VALUE data, int kw_splat);
VALUE rubun_fcall_with_block_kw(VALUE recv, ID id, int argc, const VALUE *argv, VALUE proc, int kw_splat);
VALUE rubun_fcall_passing_block_kw(VALUE recv, ID id, int argc, const VALUE *argv, int kw_splat);
VALUE rubun_lambda_new(rb_block_call_func_t cb, VALUE data);

/* Shared runtime method installers (used by rubun_rt.c & rubun_erb.c) */
void rubun_register_rt_fast(VALUE target, ID id, void *fast_fn, int fast_arity, int visibility);
void rubun_define_rt_method(VALUE klass, const char *name, VALUE (*fn)(), int cruby_arity, void *fast_fn, int fast_arity, int is_singleton, int visibility);

/* ── Native ERB, ActionView & Routing Runtime (runtime/rubun_erb.c) ─────── */
typedef VALUE (*rubun_erb_fn_t)(VALUE self, VALUE local_assigns, VALUE output_buffer, VALUE raw_buf);

void  rubun_erb_install_fastpaths(void);
void  rubun_erb_register_template(const char *rel_path, rubun_erb_fn_t fn, int has_strict_locals, const char *strict_keys_csv, long static_bytes, long build_mtime, int uses_yield);
int   rubun_erb_registered_count(void);
void  rubun_erb_cat_lit(VALUE dst, const char *lit, long len, int ascii_only);
void  rubun_erb_cat_fixnum(VALUE dst, long n);
int   rubun_erb_cat_str_raw(VALUE dst, VALUE src);
int   rubun_erb_html_escape_into(VALUE dst, VALUE src);
void  rubun_erb_append_expr(VALUE ob, VALUE raw_buf, VALUE val);
void  rubun_erb_append_safe_expr(VALUE ob, VALUE raw_buf, VALUE val);
VALUE rubun_erb_output_buffer_raw(VALUE ob);
VALUE rubun_erb_new_output_buffer(long cap_hint);
int   rubun_erb_tag_ok(VALUE view);
void  rubun_erb_cat_attr(VALUE dst, const char *prefix, long plen, VALUE val, int escape);
void  rubun_erb_cat_data_attr(VALUE dst, const char *prefix, long plen, VALUE val, int escape);
void  rubun_erb_cat_aria_attr(VALUE dst, const char *prefix, long plen, VALUE val, int escape);
void  rubun_erb_cat_class_attr(VALUE dst, VALUE val, int escape);
void  rubun_erb_cat_class_item(VALUE dst, VALUE val, int *cnt_ptr, int escape);
void  rubun_erb_cat_bool_attr(VALUE dst, const char *lit, long llen, VALUE val);
void  rubun_erb_cat_tag_options_hash(VALUE dst, VALUE hash, int escape);

#ifdef __cplusplus
}
#endif

#endif /* RUBUN_RT_H */
