#include "rubun_rt.h"
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ── Global State ────────────────────────────────────────────────────────── */
uint64_t rubun_mixin_epoch     = 0;
uint32_t rubun_id_epoch[RUBUN_ID_EPOCH_CAP];
uint64_t rubun_const_epoch     = 0;
int      rubun_installing      = 0;
int      rubun_disallow_eval   = 0;
int      rubun_sealed_builtins = 1;
int      rubun_as_blank_sealed = 0;
uint8_t  rubun_ov[RUBUN_MAX_METHODS];
VALUE    rubun_cHWIA           = Qnil;
VALUE    rubun_cRackHeaders    = Qnil;
VALUE    rubun_cOrderedOptions = Qnil;
VALUE    rubun_cTimeWithZone   = Qnil;

VALUE rubun_eEvalError = Qnil;
VALUE rubun_top_self   = Qnil;
VALUE rubun_fstr_empty = Qnil;
VALUE rubun_fstr_true  = Qnil;
VALUE rubun_fstr_false = Qnil;

/* GC root array for pinning literals / regexps / cached objects */
static VALUE rubun_gc_roots = Qnil;

/* Pre-interned IDs */
ID rubun_id_plus;
ID rubun_id_minus;
ID rubun_id_mul;
ID rubun_id_div;
ID rubun_id_mod;
ID rubun_id_pow;
ID rubun_id_lt;
ID rubun_id_le;
ID rubun_id_gt;
ID rubun_id_ge;
ID rubun_id_eq;
ID rubun_id_neq;
ID rubun_id_eqq;
ID rubun_id_cmp;
ID rubun_id_lshift;
ID rubun_id_rshift;
ID rubun_id_band;
ID rubun_id_bor;
ID rubun_id_bxor;
ID rubun_id_uminus;
ID rubun_id_uplus;
ID rubun_id_tilde;
ID rubun_id_aref;
ID rubun_id_aset;
ID rubun_id_to_s;
ID rubun_id_to_i;
ID rubun_id_to_f;
ID rubun_id_to_sym;
ID rubun_id_to_a;
ID rubun_id_to_h;
ID rubun_id_length;
ID rubun_id_size;
ID rubun_id_bytesize;
ID rubun_id_empty_p;
ID rubun_id_nil_p;
ID rubun_id_zero_p;
ID rubun_id_present_p;
ID rubun_id_blank_p;
ID rubun_id_include_p;
ID rubun_id_start_with_p;
ID rubun_id_end_with_p;
ID rubun_id_index;
ID rubun_id_split;
ID rubun_id_strip;
ID rubun_id_downcase;
ID rubun_id_upcase;
ID rubun_id_dup;
ID rubun_id_freeze;
ID rubun_id_push;
ID rubun_id_pop;
ID rubun_id_first;
ID rubun_id_last;
ID rubun_id_join;
ID rubun_id_key_p;
ID rubun_id_fetch;
ID rubun_id_delete;
ID rubun_id_merge;
ID rubun_id_keys;
ID rubun_id_values;
ID rubun_id_each;
ID rubun_id_map;
ID rubun_id_select;
ID rubun_id_reject;
ID rubun_id_new;
ID rubun_id_initialize;
ID rubun_id_call;
ID rubun_id_match_p;
ID rubun_id_match;
ID rubun_id_gsub;
ID rubun_id_sub;
ID rubun_id_is_a_p;
ID rubun_id_respond_to_p;
ID rubun_id_eval;
ID rubun_id_instance_eval;
ID rubun_id_class_eval;
ID rubun_id_module_eval;
ID rubun_id_method_missing;
ID rubun_id_format_percent;
ID rubun_id_match_op;
ID rubun_id_not_match_op;

static ID id_instance_method;
static ID id_owner;
static ID id_source_location;
static ID id_to_ary;
static ID id_merge_bang;
static ID id_module_eval;
static ID id_visibility_public;
static ID id_visibility_private;
static ID id_visibility_protected;
static ID id___send__;
static ID id__fcall_disp;
static ID id__make_lambda;
static VALUE rubun_mRT = Qnil;

/* ── Fast O(1) AOT Method ID Set (avoids epoch bumps & MRO scans for non-AOT IDs!) ── */
#define AOT_ID_SET_CAP 8192
static ID aot_id_set[AOT_ID_SET_CAP];

static inline void aot_id_add(ID id) {
    if (id == 0) return;
    size_t idx = ((uint64_t)id * 0x9e3779b97f4a7c15ULL) & (AOT_ID_SET_CAP - 1);
    for (size_t probe = 0; probe < AOT_ID_SET_CAP; probe++) {
        ID cur = aot_id_set[idx];
        if (cur == id) return;
        if (cur == 0) { aot_id_set[idx] = id; return; }
        idx = (idx + 1) & (AOT_ID_SET_CAP - 1);
    }
}

static inline int aot_id_contains(ID id) {
    if (id == 0) return 0;
    size_t idx = ((uint64_t)id * 0x9e3779b97f4a7c15ULL) & (AOT_ID_SET_CAP - 1);
    for (size_t probe = 0; probe < 64; probe++) {
        ID cur = aot_id_set[idx];
        if (cur == id) return 1;
        if (cur == 0) return 0;
        idx = (idx + 1) & (AOT_ID_SET_CAP - 1);
    }
    return 1; /* conservative if probe chain saturated */
}

/* ── Deduped Class GC Pinning Set (pins class + superclasses; enables O(1) sound include/prepend skip!) ── */
#define PIN_SET_CAP 8192
static VALUE pinned_class_set[PIN_SET_CAP];

static inline int pinned_class_contains(VALUE klass) {
    if (RB_SPECIAL_CONST_P(klass) || klass == 0) return 0;
    size_t idx = (((uint64_t)klass >> 4) * 0x9e3779b97f4a7c15ULL) & (PIN_SET_CAP - 1);
    for (size_t probe = 0; probe < 32; probe++) {
        VALUE cur = pinned_class_set[idx];
        if (cur == klass) return 1;
        if (cur == 0) return 0;
        idx = (idx + 1) & (PIN_SET_CAP - 1);
    }
    return 1; /* conservative */
}

static inline void pin_one_class(VALUE klass) {
    if (RB_SPECIAL_CONST_P(klass) || klass == 0) return;
    size_t idx = (((uint64_t)klass >> 4) * 0x9e3779b97f4a7c15ULL) & (PIN_SET_CAP - 1);
    for (size_t probe = 0; probe < 32; probe++) {
        VALUE cur = pinned_class_set[idx];
        if (cur == klass) return;
        if (cur == 0) {
            pinned_class_set[idx] = klass;
            if (!NIL_P(rubun_gc_roots)) rb_ary_push(rubun_gc_roots, klass);
            return;
        }
        idx = (idx + 1) & (PIN_SET_CAP - 1);
    }
}

static void rubun_gc_pin_class(VALUE klass) {
    if (RB_SPECIAL_CONST_P(klass) || klass == 0) return;
    if (pinned_class_contains(klass)) return;
    VALUE cur = klass;
    int depth = 0;
    while (cur && !NIL_P(cur) && RB_TYPE_P(cur, T_CLASS) && depth < 32) {
        pin_one_class(cur);
        cur = rb_class_superclass(cur);
        depth++;
    }
}

/* ── Global 16384-Entry Direct-Mapped MRO Cache (caches BOTH positive & negative lookups!) ── */
#define MRO_CACHE_CAP 16384
typedef struct {
    VALUE klass;
    ID    id;
    uint64_t epoch;
    void *entry; /* RubunMethodEntry* or NULL (negative cache hit) */
} RubunMroCacheEntry;
static RubunMroCacheEntry mro_cache[MRO_CACHE_CAP];

/* Fast 2048-entry class caches for Kernel#nil?, Kernel#is_a?, Module#===, Kernel#class */
#define PRED_CACHE_CAP 2048
typedef struct {
    VALUE    klass;
    uint64_t epoch;
    uint8_t  custom; /* 0 = built-in un-overridden, 1 = overridden */
} RubunNilCacheEntry;
static RubunNilCacheEntry nil_p_cache[PRED_CACHE_CAP];
static RubunNilCacheEntry is_a_cache[PRED_CACHE_CAP];
static RubunNilCacheEntry eqq_cache[PRED_CACHE_CAP];
static RubunNilCacheEntry class_cache[PRED_CACHE_CAP];
static RubunNilCacheEntry new_m_cache[PRED_CACHE_CAP];
static RubunNilCacheEntry alloc_m_cache[PRED_CACHE_CAP];
static ID id_class_m;
static ID id_allocate_m;

static VALUE rubun_make_lambda_m(VALUE self) {
    (void)self;
    return rb_block_lambda();
}

/* Pure C zero-Proc zero-Array private-method block trampoline! */
static VALUE rubun_fcall_disp_m(int argc, VALUE *argv, VALUE self) {
    (void)self;
    VALUE recv = argv[0];
    int kw = FIX2INT(argv[1]);
    return rb_funcall_passing_block_kw(recv, id___send__, argc - 2, argv + 2, kw);
}

/* ── Open-Addressed AOT Method Table ─────────────────────────────────────── */
typedef struct {
    VALUE   klass;      /* 0 = empty slot */
    ID      id;
    void   *fast_fn;
    int     fast_arity; /* 0..6, -1=vararg, -2=ivar_get, -3=ivar_set */
    ID      ivar_id;
    int     slot_id;
    int     overridden;
    int     visibility; /* 0=public, 1=private, 2=protected */
    uint8_t dual_entry; /* 1 = keeps native CRuby YARV/VM_METHOD_TYPE_IVAR entry for YARV callers */
} RubunMethodEntry;

static RubunMethodEntry *rubun_resolve_aot_mro(VALUE recv_klass, ID id);
static int rubun_rt_slot_next = 28000;
static rubun_inc_patch_cb_t rubun_inc_patch_cb = NULL;
static int rubun_in_inc_patch = 0;

static RubunMethodEntry *mt_table = NULL;
static size_t mt_cap   = 0;
static size_t mt_count = 0;
static int    mt_max_slot = 0;

/* O(1) per-ID slot linked list so rubun_invalidate_method NEVER scans mt_table! */
static int32_t id_slot_head[AOT_ID_SET_CAP]; /* 1-based slot index (0 = empty) */
static int32_t slot_next[RUBUN_MAX_METHODS]; /* 1-based next slot index (0 = end) */
static ID      slot_id_of[RUBUN_MAX_METHODS];

static void id_slot_register(ID id, int slot_id) {
    if (id == 0 || slot_id < 0 || slot_id >= RUBUN_MAX_METHODS) return;
    if (slot_id + 1 > mt_max_slot) mt_max_slot = slot_id + 1;
    size_t b = ((uint64_t)id * 0x9e3779b97f4a7c15ULL) & (AOT_ID_SET_CAP - 1);
    slot_id_of[slot_id] = id;
    slot_next[slot_id] = id_slot_head[b];
    id_slot_head[b] = slot_id + 1;
}

static inline size_t mt_hash(VALUE klass, ID id) {
    uint64_t h = ((uint64_t)klass >> 3) * 0x9e3779b97f4a7c15ULL ^ ((uint64_t)id * 0xbf58476d1ce4e5b9ULL);
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    return (size_t)h;
}

static void mt_grow(size_t new_cap) {
    RubunMethodEntry *old = mt_table;
    size_t old_cap = mt_cap;
    mt_table = (RubunMethodEntry *)calloc(new_cap, sizeof(RubunMethodEntry));
    mt_cap = new_cap;
    mt_count = 0;
    if (old) {
        for (size_t i = 0; i < old_cap; i++) {
            if (old[i].klass != 0) {
                size_t idx = mt_hash(old[i].klass, old[i].id) & (mt_cap - 1);
                while (mt_table[idx].klass != 0) idx = (idx + 1) & (mt_cap - 1);
                mt_table[idx] = old[i];
                mt_count++;
            }
        }
        free(old);
    }
}

static void mt_put_ex(VALUE klass, ID id, void *fast_fn, int fast_arity, ID ivar_id, int slot_id, int visibility, uint8_t dual_entry) {
    if (!mt_table) mt_grow(16384);
    if ((mt_count + 1) * 10 >= mt_cap * 7) mt_grow(mt_cap * 2);
    size_t idx = mt_hash(klass, id) & (mt_cap - 1);
    while (mt_table[idx].klass != 0) {
        if (mt_table[idx].klass == klass && mt_table[idx].id == id) {
            mt_table[idx].fast_fn    = fast_fn;
            mt_table[idx].fast_arity = fast_arity;
            mt_table[idx].ivar_id    = ivar_id;
            mt_table[idx].slot_id    = slot_id;
            mt_table[idx].overridden = 0;
            mt_table[idx].visibility = visibility;
            mt_table[idx].dual_entry = dual_entry;
            return;
        }
        idx = (idx + 1) & (mt_cap - 1);
    }
    mt_table[idx].klass      = klass;
    mt_table[idx].id         = id;
    mt_table[idx].fast_fn    = fast_fn;
    mt_table[idx].fast_arity = fast_arity;
    mt_table[idx].ivar_id    = ivar_id;
    mt_table[idx].slot_id    = slot_id;
    mt_table[idx].overridden = 0;
    mt_table[idx].visibility = visibility;
    mt_table[idx].dual_entry = dual_entry;
    mt_count++;
}

static void mt_put(VALUE klass, ID id, void *fast_fn, int fast_arity, ID ivar_id, int slot_id, int visibility) {
    mt_put_ex(klass, id, fast_fn, fast_arity, ivar_id, slot_id, visibility, 0);
}

/* Register a runtime C fast-path in mt_table so AOT callers hit 1.5ns C-to-C via RubunIC! */
void rubun_register_rt_fast(VALUE target, ID id, void *fast_fn, int fast_arity, int visibility) {
    if (!target || id == 0 || !fast_fn) return;
    int slot = (rubun_rt_slot_next < RUBUN_MAX_METHODS) ? rubun_rt_slot_next++ : -1;
    mt_put_ex(target, id, fast_fn, fast_arity, 0, slot, visibility, 0);
    aot_id_add(id);
    if (slot >= 0) {
        id_slot_register(id, slot);
        rubun_ov[slot] = 0;
    }
    rubun_id_epoch[rubun_id_epoch_bucket(id)]++;
}

void rubun_define_rt_method(VALUE klass, const char *name, VALUE (*fn)(), int cruby_arity, void *fast_fn, int fast_arity, int is_singleton, int visibility) {
    ID id = rb_intern(name);
    VALUE target = klass;
    if (is_singleton) {
        rb_define_singleton_method(klass, name, fn, cruby_arity);
        target = rb_singleton_class(klass);
    } else if (visibility == 1) {
        rb_define_private_method(klass, name, fn, cruby_arity);
    } else if (visibility == 2) {
        rb_define_protected_method(klass, name, fn, cruby_arity);
    } else {
        rb_define_method(klass, name, fn, cruby_arity);
    }
    if (fast_fn) {
        rubun_register_rt_fast(target, id, fast_fn, fast_arity, visibility);
    }
}

static RubunMethodEntry *mt_get(VALUE klass, ID id) {
    if (!mt_table) return NULL;
    size_t idx = mt_hash(klass, id) & (mt_cap - 1);
    while (mt_table[idx].klass != 0) {
        if (mt_table[idx].klass == klass && mt_table[idx].id == id) {
            return &mt_table[idx];
        }
        idx = (idx + 1) & (mt_cap - 1);
    }
    return NULL;
}

/* Called whenever runtime Ruby/eval adds, removes, undefines, or includes/prepends methods */
static void rubun_invalidate_method(VALUE mod, ID id) {
    if (rubun_installing) return;
    if (id != 0 && (id == rubun_id_blank_p || id == rubun_id_present_p)) {
        rubun_as_blank_sealed = 0;
    }
    if (id != 0 && !aot_id_contains(id)) {
        /* Non-AOT method name (e.g. test_*, AR dynamic attr, etc.): ZERO AOT ICs affected! */
        return;
    }
    if (id == 0) {
        /* If mod is a freshly created / unseen class never seen by any IC (or superclass thereof), skip! */
        if (RB_TYPE_P(mod, T_CLASS) && !pinned_class_contains(mod)) {
            return;
        }
        rubun_mixin_epoch += (1ULL << 32);
        if (mt_max_slot > 0) {
            memset(rubun_ov, 1, (size_t)mt_max_slot);
        }
        return;
    }
    /* Direct O(1) match in AOT method table FIRST (even if class not yet seen in any IC!) */
    RubunMethodEntry *e = mt_table ? mt_get(mod, id) : NULL;
    if (e) {
        e->overridden = 1;
        if (e->slot_id >= 0 && e->slot_id < RUBUN_MAX_METHODS) {
            rubun_ov[e->slot_id] = 1;
        }
    }
    /* Sound skip: unseen T_CLASS (never cached in any IC and not superclass of any cached class)
     * with no direct AOT entry cannot affect any existing IC or MRO cache! */
    if (!e && RB_TYPE_P(mod, T_CLASS) && !pinned_class_contains(mod)) {
        return;
    }
    /* Per-ID epoch bump: ONLY invalidates call sites & caches for this specific method ID! */
    rubun_id_epoch[rubun_id_epoch_bucket(id)]++;
    if (!mt_table) return;
    /* O(1) per-ID chain walk (only visits slots with this exact ID — zero 16K table scan!) */
    size_t b = ((uint64_t)id * 0x9e3779b97f4a7c15ULL) & (AOT_ID_SET_CAP - 1);
    int32_t cur = id_slot_head[b];
    while (cur > 0) {
        int s = cur - 1;
        if (slot_id_of[s] == id) {
            rubun_ov[s] = 1;
        }
        cur = slot_next[s];
    }
}

/* Pure C Watchpoint Hooks (zero Ruby frame overhead on every method_added / include!) */
static VALUE rubun_wp_mod_method(VALUE self, VALUE sym) {
    if (!rubun_installing) {
        ID id = SYMBOL_P(sym) ? SYM2ID(sym) : (NIL_P(sym) ? 0 : rb_to_id(sym));
        if (id == rubun_id_blank_p || id == rubun_id_present_p) rubun_as_blank_sealed = 0;
        if (aot_id_contains(id)) rubun_invalidate_method(self, id);
    }
    return rb_call_super(1, &sym);
}

static VALUE rubun_wp_mod_mixin(int argc, VALUE *argv, VALUE self) {
    VALUE r = rb_call_super(argc, argv);
    if (!rubun_installing) rubun_invalidate_method(self, 0);
    return r;
}

static VALUE rubun_wp_singleton_method(VALUE self, VALUE sym) {
    if (!rubun_installing) {
        ID id = SYMBOL_P(sym) ? SYM2ID(sym) : (NIL_P(sym) ? 0 : rb_to_id(sym));
        if (id == rubun_id_blank_p || id == rubun_id_present_p) rubun_as_blank_sealed = 0;
        if (aot_id_contains(id)) {
            VALUE scls = rb_singleton_class(self);
            if (!RB_TYPE_P(self, T_CLASS) && !RB_TYPE_P(self, T_MODULE)) {
                /* Normal object singleton method: rb_class_of(self) is now scls (distinct from its class).
                 * Only invalidate if scls itself was already cached/AOT, or mark rubun_ov if real class is active! */
                RubunMethodEntry *e = mt_table ? mt_get(scls, id) : NULL;
                if (e || pinned_class_contains(scls)) {
                    rubun_invalidate_method(scls, id);
                } else if (mt_table && pinned_class_contains(rb_obj_class(self))) {
                    size_t b = ((uint64_t)id * 0x9e3779b97f4a7c15ULL) & (AOT_ID_SET_CAP - 1);
                    int32_t cur = id_slot_head[b];
                    while (cur > 0) {
                        int s = cur - 1;
                        if (slot_id_of[s] == id) rubun_ov[s] = 1;
                        cur = slot_next[s];
                    }
                }
            } else {
                rubun_invalidate_method(scls, id);
            }
        }
    }
    return rb_call_super(1, &sym);
}

/* Ultra-fast native C implementations for ActiveSupport blank?/present?/presence when verified intact! */
static VALUE rubun_as_str_blank_nonascii_cb(VALUE str) {
    static ID id_blank_re = 0;
    if (!id_blank_re) id_blank_re = rb_intern("BLANK_RE");
    VALUE re = rb_const_get(rb_cString, id_blank_re);
    return rb_funcallv(re, rubun_id_match_p, 1, &str);
}

static VALUE rubun_as_str_blank_m(VALUE self) {
    long len = RSTRING_LEN(self);
    if (len == 0) return Qtrue;
    const unsigned char *p = (const unsigned char *)RSTRING_PTR(self);
    for (long i = 0; i < len; i++) {
        unsigned char c = p[i];
        if (RUBUN_UNLIKELY(c > 0x7f)) {
            int state = 0;
            VALUE res = rb_protect(rubun_as_str_blank_nonascii_cb, self, &state);
            if (state == 0) return res;
            rb_set_errinfo(Qnil);
            /* Encoding::CompatibilityError fallback via ActiveSupport String::ENCODED_BLANKS */
            static ID id_enc_blanks = 0, id_encoding = 0;
            if (!id_enc_blanks) {
                id_enc_blanks = rb_intern("ENCODED_BLANKS");
                id_encoding   = rb_intern("encoding");
            }
            VALUE map = rb_const_get(rb_cString, id_enc_blanks);
            VALUE enc = rb_funcallv(self, id_encoding, 0, NULL);
            VALUE re  = rb_funcallv(map, rubun_id_aref, 1, &enc);
            return rb_funcallv(re, rubun_id_match_p, 1, &self);
        }
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != '\v') return Qfalse;
    }
    return Qtrue;
}

static VALUE rubun_as_str_present_m(VALUE self) {
    return RTEST(rubun_as_str_blank_m(self)) ? Qfalse : Qtrue;
}

static VALUE rubun_as_str_presence_m(VALUE self) {
    return RTEST(rubun_as_str_blank_m(self)) ? Qnil : self;
}

static VALUE rubun_as_nil_blank_m(VALUE self)   { (void)self; return Qtrue; }
static VALUE rubun_as_nil_present_m(VALUE self) { (void)self; return Qfalse; }
static VALUE rubun_as_nil_presence_m(VALUE self){ (void)self; return Qnil; }
static VALUE rubun_as_true_blank_m(VALUE self)  { (void)self; return Qfalse; }
static VALUE rubun_as_true_present_m(VALUE self){ (void)self; return Qtrue; }
static VALUE rubun_as_ary_present_m(VALUE self) { return (RARRAY_LEN(self) != 0) ? Qtrue : Qfalse; }
static VALUE rubun_as_hash_present_m(VALUE self){ return (RHASH_SIZE(self) != 0) ? Qtrue : Qfalse; }

/* ── Native Single-Thread POSIX C FileUtils.rm_rf / mkdir_p / Dir.mktmpdir ── */
static ID id_orig_rm_rf, id_orig_mkdir_p, id_orig_mktmpdir, id_to_path;
static ID id_ivar_path = 0;
static VALUE rubun_cPathname = Qnil;

/* ── Inline Object-Shape @ivar Read / Write / defined? Cache Slow Paths ──── */
typedef struct {
    ID      target;
    VALUE  *fields;
    int32_t cur;
    int32_t found;
    int     valid;
} RubunIvarProbe;

static int rubun_ivar_probe_cb(ID key, VALUE val, st_data_t arg) {
    RubunIvarProbe *ctx = (RubunIvarProbe *)arg;
    if (ctx->cur >= 128 || ctx->fields[ctx->cur] != val) {
        ctx->valid = 0;
        return ST_STOP;
    }
    if (key == ctx->target) {
        ctx->found = ctx->cur;
    }
    ctx->cur++;
    return ST_CONTINUE;
}

static inline void rubun_ivar_cache_put(RubunIvarCache *ic, uint32_t sid, int32_t idx) {
    if (ic->sid1 != sid && ic->sid1 != 0) {
        ic->sid2 = ic->sid1;
        ic->idx2 = ic->idx1;
    }
    ic->sid1 = sid;
    ic->idx1 = idx;
}

/* ── Global 16384-Entry (shape_id, ivar_id) -> slot_idx Cache (eliminates rb_ivar_foreach thrash!) ── */
#define SHAPE_CACHE_CAP 16384
typedef struct {
    uint32_t sid;
    ID       ivar_id;
    int32_t  idx; /* >=0: ROBJECT_FIELDS[idx], -1: known undefined (Qnil), -2: uncacheable/empty */
} RubunShapeCacheEntry;
static RubunShapeCacheEntry shape_ivar_cache[SHAPE_CACHE_CAP];

static inline int rubun_ivar_try_cache_shape(RubunIvarCache *ic, VALUE obj, ID ivar_id) {
    if (RB_SPECIAL_CONST_P(obj) || !RB_TYPE_P(obj, T_OBJECT)) return -2;
    uint32_t sid = rubun_obj_shape_id(obj);
    /* Strictly skip root shape 0 and TOO_COMPLEX shapes (bit 0x08000000) */
    if (sid == 0 || (sid & 0x08000000U) != 0 || (sid & 0x001FFFFFU) == 0) return -2;

    size_t slot = (((uint64_t)sid * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)ivar_id * 0xbf58476d1ce4e5b9ULL)) & (SHAPE_CACHE_CAP - 1);
    RubunShapeCacheEntry *sc = &shape_ivar_cache[slot];
    if (RUBUN_LIKELY(sc->sid == sid && sc->ivar_id == ivar_id)) {
        if (sc->idx >= -1) {
            rubun_ivar_cache_put(ic, sid, sc->idx);
            return sc->idx;
        }
        return -2;
    }

    RubunIvarProbe probe = { ivar_id, ROBJECT_FIELDS(obj), 0, -1, 1 };
    rb_ivar_foreach(obj, rubun_ivar_probe_cb, (st_data_t)&probe);
    if (!probe.valid) {
        sc->sid = sid; sc->ivar_id = ivar_id; sc->idx = -2;
        return -2;
    }
    sc->sid = sid; sc->ivar_id = ivar_id; sc->idx = probe.found;
    rubun_ivar_cache_put(ic, sid, probe.found);
    return probe.found;
}

VALUE rubun_ivar_get_slow(RubunIvarCache *ic, VALUE obj, ID ivar_id) {
    int idx = rubun_ivar_try_cache_shape(ic, obj, ivar_id);
    if (idx >= 0) return ROBJECT_FIELDS(obj)[idx];
    if (idx == -1) return Qnil;
    return rb_attr_get(obj, ivar_id);
}

VALUE rubun_ivar_set_slow(RubunIvarCache *ic, VALUE obj, ID ivar_id, VALUE val) {
    uint32_t pre_sid = (!RB_SPECIAL_CONST_P(obj) && RB_TYPE_P(obj, T_OBJECT)) ? rubun_obj_shape_id(obj) : 0;
    rb_ivar_set(obj, ivar_id, val);
    /* Only cache shape on overwrites (pre_sid == post_sid), NOT initialize shape transitions! */
    if (pre_sid != 0 && rubun_obj_shape_id(obj) == pre_sid) {
        rubun_ivar_try_cache_shape(ic, obj, ivar_id);
    }
    return val;
}

VALUE rubun_ivar_defined_slow(RubunIvarCache *ic, VALUE obj, ID ivar_id) {
    int idx = rubun_ivar_try_cache_shape(ic, obj, ivar_id);
    if (idx >= 0) return Qtrue;
    if (idx == -1) return Qfalse;
    return rb_ivar_defined(obj, ivar_id);
}

static int rubun_posix_rm_rf_fd(int dirfd) {
    int dupfd = dup(dirfd);
    if (dupfd < 0) return -1;
    DIR *d = fdopendir(dupfd);
    if (!d) { close(dupfd); return -1; }
    struct dirent *ent;
    int rc = 0;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) continue;
        int is_dir = 0;
        if (ent->d_type == DT_DIR) {
            is_dir = 1;
        } else if (ent->d_type == DT_UNKNOWN) {
            struct stat st;
            if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode)) {
                is_dir = 1;
            }
        }
        if (is_dir) {
            int subfd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (subfd >= 0) {
                int s = rubun_posix_rm_rf_fd(subfd);
                close(subfd);
                if (s != 0) { rc = -1; break; }
            }
            if (unlinkat(dirfd, name, AT_REMOVEDIR) != 0 && errno != ENOENT) {
                rc = -1;
                break;
            }
        } else {
            if (unlinkat(dirfd, name, 0) != 0 && errno != ENOENT) {
                rc = -1;
                break;
            }
        }
    }
    closedir(d);
    return rc;
}

static int rubun_posix_rm_rf_path(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        return (unlink(path) == 0 || errno == ENOENT) ? 0 : -1;
    }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return (errno == ENOENT) ? 0 : -1;
    int rc = rubun_posix_rm_rf_fd(fd);
    close(fd);
    if (rc != 0) return -1;
    return (rmdir(path) == 0 || errno == ENOENT) ? 0 : -1;
}

static int rubun_posix_mkdir_p_path(const char *path) {
    if (!path || !path[0]) return -1;
    if (mkdir(path, 0777) == 0) return 0;
    if (errno == EEXIST) {
        struct stat st;
        return (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) ? 0 : -1;
    }
    if (errno != ENOENT) return -1;
    size_t len = strlen(path);
    if (len >= 4096) return -1;
    char buf[4096];
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, 0777) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(buf, 0777) == 0) return 0;
    if (errno == EEXIST) {
        struct stat st;
        return (stat(buf, &st) == 0 && S_ISDIR(st.st_mode)) ? 0 : -1;
    }
    return -1;
}

static inline VALUE rubun_extract_path_str(VALUE arg) {
    static RubunIvarCache ivc_path = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_EXACT_STR_P(arg)) return arg;
    if (!RB_SPECIAL_CONST_P(arg) && RBASIC_CLASS(arg) == rubun_cPathname && RB_TYPE_P(arg, T_OBJECT)) {
        VALUE p = rubun_ivar_get_ic(&ivc_path, arg, id_ivar_path);
        if (RUBUN_EXACT_STR_P(p)) return p;
    }
    if (rb_respond_to(arg, id_to_path)) {
        VALUE s = rb_funcallv(arg, id_to_path, 0, NULL);
        if (RUBUN_EXACT_STR_P(s)) return s;
    }
    return Qnil;
}

static VALUE rubun_fast_rm_rf(int argc, VALUE *argv, VALUE self) {
    if (argc == 1 && !rb_keyword_given_p()) {
        VALUE arg = argv[0];
        VALUE path_str = rubun_extract_path_str(arg);
        if (!NIL_P(path_str) && memchr(RSTRING_PTR(path_str), '\0', (size_t)RSTRING_LEN(path_str)) == NULL) {
            if (rubun_posix_rm_rf_path(RSTRING_PTR(path_str)) == 0) {
                return rb_ary_new_from_args(1, arg);
            }
        }
    }
    return rb_funcallv_kw(self, id_orig_rm_rf, argc, argv, rb_keyword_given_p() ? RB_PASS_KEYWORDS : RB_NO_KEYWORDS);
}

static VALUE rubun_fast_mkdir_p(int argc, VALUE *argv, VALUE self) {
    if (argc == 1 && !rb_keyword_given_p()) {
        VALUE arg = argv[0];
        if (RUBUN_EXACT_ARY_P(arg)) {
            long len = RARRAY_LEN(arg);
            const VALUE *ptr = RARRAY_CONST_PTR(arg);
            int all_ok = 1;
            for (long i = 0; i < len; i++) {
                VALUE ps = rubun_extract_path_str(ptr[i]);
                if (NIL_P(ps) || memchr(RSTRING_PTR(ps), '\0', (size_t)RSTRING_LEN(ps)) != NULL ||
                    rubun_posix_mkdir_p_path(RSTRING_PTR(ps)) != 0) {
                    all_ok = 0;
                    break;
                }
            }
            if (all_ok) return arg;
        } else {
            VALUE path_str = rubun_extract_path_str(arg);
            if (!NIL_P(path_str) && memchr(RSTRING_PTR(path_str), '\0', (size_t)RSTRING_LEN(path_str)) == NULL) {
                if (rubun_posix_mkdir_p_path(RSTRING_PTR(path_str)) == 0) {
                    return rb_ary_new_from_args(1, arg);
                }
            }
        }
    }
    return rb_funcallv_kw(self, id_orig_mkdir_p, argc, argv, rb_keyword_given_p() ? RB_PASS_KEYWORDS : RB_NO_KEYWORDS);
}

static VALUE rubun_fast_mktmpdir(int argc, VALUE *argv, VALUE self) {
    if (!rb_block_given_p() && !rb_keyword_given_p() && argc <= 1) {
        const char *prefix = "d";
        if (argc == 1) {
            if (!RUBUN_EXACT_STR_P(argv[0]) || RSTRING_LEN(argv[0]) > 128 ||
                memchr(RSTRING_PTR(argv[0]), '/', (size_t)RSTRING_LEN(argv[0])) != NULL ||
                memchr(RSTRING_PTR(argv[0]), '\0', (size_t)RSTRING_LEN(argv[0])) != NULL) {
                return rb_funcallv(self, id_orig_mktmpdir, argc, argv);
            }
            prefix = RSTRING_PTR(argv[0]);
        }
        const char *td = getenv("TMPDIR");
        if (td && td[0]) {
            size_t tdlen = strlen(td);
            while (tdlen > 1 && td[tdlen - 1] == '/') tdlen--;
            char tmpl[4096];
            int n = snprintf(tmpl, sizeof(tmpl), "%.*s/%sXXXXXX", (int)tdlen, td, prefix);
            if (n > 0 && (size_t)n < sizeof(tmpl)) {
                char *res = mkdtemp(tmpl);
                if (res) {
                    return rb_utf8_str_new(res, (long)strlen(res));
                }
            }
        }
    }
    return rb_funcallv_kw(self, id_orig_mktmpdir, argc, argv, rb_keyword_given_p() ? RB_PASS_KEYWORDS : RB_NO_KEYWORDS);
}

static void rubun_install_fileutils_fastpath(void) {
    ID id_fu = rb_intern("FileUtils");
    if (rb_const_defined_at(rb_cObject, id_fu) && NIL_P(rb_autoload_p(rb_cObject, id_fu))) {
        VALUE mFU = rb_const_get_at(rb_cObject, id_fu);
        if (RB_TYPE_P(mFU, T_MODULE)) {
            id_to_path = rb_intern("to_path");
            id_orig_rm_rf = rb_intern("_rubun_orig_rm_rf");
            id_orig_mkdir_p = rb_intern("_rubun_orig_mkdir_p");
            VALUE sFU = rb_singleton_class(mFU);
            rubun_installing = 1;
            if (rb_method_boundp(sFU, rb_intern("rm_rf"), 0) && !rb_method_boundp(sFU, id_orig_rm_rf, 0)) {
                rb_alias(sFU, id_orig_rm_rf, rb_intern("rm_rf"));
                rb_define_singleton_method(mFU, "rm_rf", rubun_fast_rm_rf, -1);
            }
            if (rb_method_boundp(sFU, rb_intern("mkdir_p"), 0) && !rb_method_boundp(sFU, id_orig_mkdir_p, 0)) {
                rb_alias(sFU, id_orig_mkdir_p, rb_intern("mkdir_p"));
                rb_define_singleton_method(mFU, "mkdir_p", rubun_fast_mkdir_p, -1);
            }
            rubun_installing = 0;
        }
    }
    /* Native POSIX mkdtemp for Dir.mktmpdir */
    VALUE sDir = rb_singleton_class(rb_cDir);
    id_orig_mktmpdir = rb_intern("_rubun_orig_mktmpdir");
    rubun_installing = 1;
    if (rb_method_boundp(sDir, rb_intern("mktmpdir"), 0) && !rb_method_boundp(sDir, id_orig_mktmpdir, 0)) {
        rb_alias(sDir, id_orig_mktmpdir, rb_intern("mktmpdir"));
        rb_define_singleton_method(rb_cDir, "mktmpdir", rubun_fast_mktmpdir, -1);
    }
    rubun_installing = 0;
}

static ID id_orig_hwia_aref, id_orig_hwia_aset, id_orig_hwia_key_p;
static ID id_orig_rh_aref, id_orig_rh_aset, id_orig_rh_key_p;
static ID id_ivar_scope, id_ivar_as_exec_state, id_current_m;

/* Fast C ActiveSupport::HashWithIndifferentAccess #[], #[]=, #key? */
static VALUE rubun_hwia_aref(VALUE self, VALUE key) {
    if (RUBUN_LIKELY(RBASIC_CLASS(self) == rubun_cHWIA)) {
        VALUE k = SYMBOL_P(key) ? rb_sym2str(key) : key;
        return rb_hash_aref(self, k);
    }
    return rb_funcallv(self, id_orig_hwia_aref, 1, &key);
}

static VALUE rubun_hwia_key_p(VALUE self, VALUE key) {
    if (RUBUN_LIKELY(RBASIC_CLASS(self) == rubun_cHWIA)) {
        VALUE k = SYMBOL_P(key) ? rb_sym2str(key) : key;
        return (rb_hash_lookup2(self, k, Qundef) != Qundef) ? Qtrue : Qfalse;
    }
    return rb_funcallv(self, id_orig_hwia_key_p, 1, &key);
}

static VALUE rubun_hwia_aset(VALUE self, VALUE key, VALUE val) {
    if (RUBUN_LIKELY(RBASIC_CLASS(self) == rubun_cHWIA && !OBJ_FROZEN(self) &&
                     (RB_SPECIAL_CONST_P(val) || (!RB_TYPE_P(val, T_HASH) && !RB_TYPE_P(val, T_ARRAY))))) {
        VALUE k = SYMBOL_P(key) ? rb_sym2str(key) : key;
        rb_hash_aset(self, k, val);
        return val;
    }
    VALUE args[2] = { key, val };
    return rb_funcallv(self, id_orig_hwia_aset, 2, args);
}

/* Fast C Rack::Headers #[], #[]=, #key? (handles BOTH lowercase AND uppercase ASCII in C with zero rb_funcallv!) */
static VALUE rubun_rh_aref(VALUE self, VALUE key) {
    if (RUBUN_LIKELY(RBASIC_CLASS(self) == rubun_cRackHeaders && RUBUN_EXACT_STR_P(key))) {
        VALUE lk = rubun_lower_ascii_key(key);
        if (RUBUN_LIKELY(lk != Qundef)) return rb_hash_aref(self, lk);
    }
    return rb_funcallv(self, id_orig_rh_aref, 1, &key);
}

static VALUE rubun_rh_key_p(VALUE self, VALUE key) {
    if (RUBUN_LIKELY(RBASIC_CLASS(self) == rubun_cRackHeaders && RUBUN_EXACT_STR_P(key))) {
        VALUE lk = rubun_lower_ascii_key(key);
        if (RUBUN_LIKELY(lk != Qundef)) return (rb_hash_lookup2(self, lk, Qundef) != Qundef) ? Qtrue : Qfalse;
    }
    return rb_funcallv(self, id_orig_rh_key_p, 1, &key);
}

static VALUE rubun_rh_aset(VALUE self, VALUE key, VALUE val) {
    if (RUBUN_LIKELY(RBASIC_CLASS(self) == rubun_cRackHeaders && !OBJ_FROZEN(self) && RUBUN_EXACT_STR_P(key))) {
        VALUE lk = rubun_lower_ascii_key(key);
        if (RUBUN_LIKELY(lk != Qundef)) {
            rb_hash_aset(self, lk, val);
            return val;
        }
    }
    VALUE args[2] = { key, val };
    return rb_funcallv(self, id_orig_rh_aset, 2, args);
}

/* Fast C ActiveSupport::OrderedOptions #[], #[]= (also covers InheritableOptions via rb_hash_aref default proc!) */
static VALUE rubun_oo_aref(VALUE self, VALUE key) {
    VALUE k = SYMBOL_P(key) ? key : (RUBUN_EXACT_STR_P(key) ? rb_str_intern(key) : rb_funcallv(key, rubun_id_to_sym, 0, NULL));
    return rb_hash_aref(self, k);
}

static VALUE rubun_oo_aset(VALUE self, VALUE key, VALUE val) {
    VALUE k = SYMBOL_P(key) ? key : (RUBUN_EXACT_STR_P(key) ? rb_str_intern(key) : rb_funcallv(key, rubun_id_to_sym, 0, NULL));
    rb_hash_aset(self, k, val);
    return val;
}

/* Fast C ActiveSupport::IsolatedExecutionState #[], #[]=, #key?, #delete (300K+ calls in Rails tests!) */
static VALUE rubun_ies_cached_scope = Qnil;

static inline VALUE rubun_ies_ctx(VALUE self) {
    VALUE scope = rubun_ies_cached_scope;
    if (RUBUN_LIKELY(scope == rb_cThread)) return rb_thread_current();
    scope = rb_ivar_get(self, id_ivar_scope);
    if (RUBUN_LIKELY(scope == rb_cThread)) return rb_thread_current();
    return rb_funcallv(scope, id_current_m, 0, NULL);
}

static VALUE rubun_ies_set_isolation_level(VALUE self, VALUE level) {
    rubun_ies_cached_scope = Qnil;
    VALUE res = rb_funcallv(self, rb_intern("_rubun_orig_ies_set_iso"), 1, &level);
    rubun_ies_cached_scope = rb_ivar_get(self, id_ivar_scope);
    return res;
}

static VALUE rubun_ies_aref(VALUE self, VALUE key) {
    VALUE st = rb_attr_get(rubun_ies_ctx(self), id_ivar_as_exec_state);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(st))) return rb_hash_aref(st, key);
    return NIL_P(st) ? Qnil : rb_funcallv(st, rubun_id_aref, 1, &key);
}

static VALUE rubun_ies_aset(VALUE self, VALUE key, VALUE val) {
    VALUE ctx = rubun_ies_ctx(self);
    VALUE st = rb_attr_get(ctx, id_ivar_as_exec_state);
    if (RUBUN_UNLIKELY(NIL_P(st))) {
        st = rb_hash_new();
        rb_ivar_set(ctx, id_ivar_as_exec_state, st);
    }
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(st))) {
        rb_hash_aset(st, key, val);
        return val;
    }
    VALUE args[2] = { key, val };
    rb_funcallv(st, rubun_id_aset, 2, args);
    return val;
}

static VALUE rubun_ies_key_p(VALUE self, VALUE key) {
    VALUE st = rb_attr_get(rubun_ies_ctx(self), id_ivar_as_exec_state);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(st))) return (rb_hash_lookup2(st, key, Qundef) != Qundef) ? Qtrue : Qfalse;
    return NIL_P(st) ? Qnil : rb_funcallv(st, rubun_id_key_p, 1, &key);
}

static VALUE rubun_ies_delete(VALUE self, VALUE key) {
    VALUE st = rb_attr_get(rubun_ies_ctx(self), id_ivar_as_exec_state);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(st))) return rb_hash_delete(st, key);
    return NIL_P(st) ? Qnil : rb_funcallv(st, rubun_id_delete, 1, &key);
}

static ID id_ivar_attributes, id_ivar_value, id_ivar_local_level_key;
static ID id_orig_attrset_aref, id_orig_attr_value, id_orig_pathname_join;
static VALUE rubun_mIES = Qnil;

/* Fast C Pathname#join (eliminates 95K+ Regexp chop_basename calls in Rails file/site tests!) */
static inline int rubun_is_simple_rel_path(const unsigned char *p, long len) {
    if (len <= 0 || p[0] == '/' || p[0] == '.') return 0;
    for (long i = 0; i < len; i++) {
        unsigned char c = p[i];
        if (RUBUN_UNLIKELY(c == 0 || c > 0x7f)) return 0;
        if (c == '/' && i + 1 < len && (p[i + 1] == '/' || p[i + 1] == '.')) return 0;
    }
    return 1;
}

static VALUE rubun_pathname_join(int argc, VALUE *argv, VALUE self) {
    static RubunIvarCache ivc_pn_path = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(argc >= 1 && argc <= 4 && RBASIC_CLASS(self) == rubun_cPathname && RB_TYPE_P(self, T_OBJECT))) {
        VALUE base = rubun_ivar_get_ic(&ivc_pn_path, self, id_ivar_path);
        if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(base))) {
            long blen = RSTRING_LEN(base);
            const char *bp = RSTRING_PTR(base);
            if (RUBUN_LIKELY(blen > 0 && !(blen == 1 && bp[0] == '.') && rb_enc_asciicompat(rb_enc_get(base)))) {
                long total = blen;
                int ok = 1;
                for (int i = 0; i < argc; i++) {
                    VALUE a = argv[i];
                    if (RUBUN_UNLIKELY(!RUBUN_EXACT_STR_P(a))) { ok = 0; break; }
                    long alen = RSTRING_LEN(a);
                    if (RUBUN_UNLIKELY(!rubun_is_simple_rel_path((const unsigned char *)RSTRING_PTR(a), alen))) { ok = 0; break; }
                    total += 1 + alen;
                }
                if (RUBUN_LIKELY(ok)) {
                    VALUE out = rb_str_buf_new(total);
                    rb_enc_copy(out, base);
                    rb_str_cat(out, bp, blen);
                    int ends_slash = (bp[blen - 1] == '/');
                    for (int i = 0; i < argc; i++) {
                        VALUE a = argv[i];
                        long alen = RSTRING_LEN(a);
                        const char *ap = RSTRING_PTR(a);
                        if (!ends_slash) rb_str_cat(out, "/", 1);
                        rb_str_cat(out, ap, alen);
                        ends_slash = (ap[alen - 1] == '/');
                    }
                    VALUE res = rb_obj_alloc(rubun_cPathname);
                    rb_ivar_set(res, id_ivar_path, out);
                    return res;
                }
            }
        }
    }
    return rb_funcallv(self, id_orig_pathname_join, argc, argv);
}

/* Fast C ActiveModel::AttributeSet#[] (~200K calls in Rails tests!) */
static VALUE rubun_attrset_aref(VALUE self, VALUE name) {
    static RubunIvarCache ivc_attrs = RUBUN_IVAR_CACHE_INIT;
    VALUE attrs = rubun_ivar_get_ic(&ivc_attrs, self, id_ivar_attributes);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(attrs))) {
        VALUE v = rb_hash_aref(attrs, name);
        if (RUBUN_LIKELY(RTEST(v))) return v;
    }
    return rb_funcallv(self, id_orig_attrset_aref, 1, &name);
}

/* Fast C ActiveModel::Attribute#value (~100K+ calls!) */
static VALUE rubun_attr_value(VALUE self) {
    static RubunIvarCache ivc_val = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(RTEST(rubun_ivar_defined_ic(&ivc_val, self, id_ivar_value)))) {
        return rubun_ivar_get_ic(&ivc_val, self, id_ivar_value);
    }
    return rb_funcallv(self, id_orig_attr_value, 0, NULL);
}

/* Fast C ActiveSupport::LoggerThreadSafeLevel#local_level (~60K+ calls!) */
static VALUE rubun_ltsl_local_level(VALUE self) {
    static RubunIvarCache ivc_llk = RUBUN_IVAR_CACHE_INIT;
    VALUE key = rubun_ivar_get_ic(&ivc_llk, self, id_ivar_local_level_key);
    VALUE st = rb_ivar_get(rubun_ies_ctx(rubun_mIES), id_ivar_as_exec_state);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(st))) return rb_hash_aref(st, key);
    return NIL_P(st) ? Qnil : rb_funcallv(st, rubun_id_aref, 1, &key);
}

static ID id_ivar_dev, id_ivar_shift_age, id_orig_logdev_write, id_write_m;
static ID id_ivar_level, id_ivar_level_override, id_ivar_cache, id_ivar_backend, id_ivar_vbtc;
static ID id_orig_fetch_value, id_orig_lazy_fetch_value, id_orig_read_attr, id_orig_pk_id;
static ID id_orig_typemap_lookup, id_orig_typemap_fetch;
static ID id_ivar_casted_values, id_ivar_values, id_ivar_types, id_ivar_additional_types;
static ID id_ivar_column_indexes, id_ivar_row, id_ivar_primary_key, id_deserialize_m;
static ID id_orig_ir_aref, id_orig_ir_fetch;
static VALUE rubun_cAttrSet = Qnil, rubun_cLazyAttrSet = Qnil;
static VALUE rubun_cAttrFromDB = Qnil, rubun_cAttrFromUser = Qnil, rubun_cAttrWithCast = Qnil;
static VALUE rubun_cIndexedRow = Qnil;
static VALUE rubun_cTypeInteger = Qnil, rubun_cARTypeInteger = Qnil, rubun_cTypeValue = Qnil;
static VALUE rubun_cTypeString = Qnil, rubun_cTypeImmutableString = Qnil, rubun_cTypeBoolean = Qnil;

static inline VALUE rubun_fast_deserialize_val(VALUE type, VALUE raw_val) {
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(type))) {
        VALUE tc = RBASIC_CLASS(type);
        if (tc == rubun_cTypeInteger || tc == rubun_cARTypeInteger) {
            if (NIL_P(raw_val) || FIXNUM_P(raw_val)) return raw_val;
        } else if (tc == rubun_cTypeImmutableString) {
            if (NIL_P(raw_val)) return Qnil;
            if (RUBUN_EXACT_STR_P(raw_val)) return rb_str_new_frozen(raw_val);
        } else if (tc == rubun_cTypeString) {
            if (NIL_P(raw_val)) return Qnil;
            if (RUBUN_EXACT_STR_P(raw_val)) return rb_str_dup(raw_val);
        } else if (tc == rubun_cTypeBoolean) {
            if (NIL_P(raw_val)) return Qnil;
            if (raw_val == INT2FIX(1) || raw_val == Qtrue) return Qtrue;
            if (raw_val == INT2FIX(0) || raw_val == Qfalse) return Qfalse;
        } else if (tc == rubun_cTypeValue) {
            return raw_val;
        }
    }
    return rb_funcallv(type, id_deserialize_m, 1, &raw_val);
}

/* Fast C ActiveRecord::Result::IndexedRow#[] & #fetch (72K+ calls!) */
static inline VALUE rubun_indexed_row_lookup(VALUE ir, VALUE col) {
    static RubunIvarCache ivc_ci  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_row = RUBUN_IVAR_CACHE_INIT;
    VALUE ci = rubun_ivar_get_ic(&ivc_ci, ir, id_ivar_column_indexes);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(ci))) {
        VALUE idx = rb_hash_aref(ci, col);
        if (RUBUN_LIKELY(FIXNUM_P(idx))) {
            VALUE row = rubun_ivar_get_ic(&ivc_row, ir, id_ivar_row);
            if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(row))) {
                long i = FIX2LONG(idx);
                if (RUBUN_LIKELY(i >= 0 && i < RARRAY_LEN(row))) {
                    return RARRAY_CONST_PTR(row)[i];
                }
            }
        } else if (NIL_P(idx)) {
            return Qundef;
        }
    }
    return Qundef;
}

static VALUE rubun_indexed_row_aref(VALUE self, VALUE col) {
    VALUE v = rubun_indexed_row_lookup(self, col);
    return (v != Qundef) ? v : Qnil;
}

static VALUE rubun_indexed_row_fetch(VALUE self, VALUE col) {
    VALUE v = rubun_indexed_row_lookup(self, col);
    if (RUBUN_LIKELY(v != Qundef)) return v;
    if (rb_block_given_p()) return rb_yield_values(0);
    return rb_funcallv(self, id_orig_ir_fetch, 1, &col);
}

static VALUE rubun_indexed_row_fetch_nb(VALUE self, VALUE col) {
    VALUE v = rubun_indexed_row_lookup(self, col);
    if (RUBUN_LIKELY(v != Qundef)) return v;
    return rb_funcallv(self, id_orig_ir_fetch, 1, &col);
}

/* Fast C fused ActiveModel::{AttributeSet,LazyAttributeSet}#fetch_value + ActiveRecord#_read_attribute + PrimaryKey#id */
static inline VALUE rubun_fast_fetch_attr_value(VALUE attr_set, VALUE name) {
    static RubunIvarCache ivc_as_attrs = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_a_val    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_a_vbtc   = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_cv       = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_vals     = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_types    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_atypes   = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_UNLIKELY(RB_SPECIAL_CONST_P(attr_set))) return Qundef;
    VALUE as_cls = RBASIC_CLASS(attr_set);
    if (RUBUN_LIKELY(as_cls == rubun_cLazyAttrSet || as_cls == rubun_cAttrSet)) {
        VALUE attrs = rubun_ivar_get_ic(&ivc_as_attrs, attr_set, id_ivar_attributes);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(attrs))) {
            VALUE attr_obj = rb_hash_lookup2(attrs, name, Qundef);
            if (attr_obj != Qundef) {
                if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(attr_obj))) {
                    VALUE acls = RBASIC_CLASS(attr_obj);
                    if (RUBUN_LIKELY(acls == rubun_cAttrFromDB || acls == rubun_cAttrFromUser)) {
                        if (RUBUN_LIKELY(RTEST(rubun_ivar_defined_ic(&ivc_a_val, attr_obj, id_ivar_value)))) {
                            return rubun_ivar_get_ic(&ivc_a_val, attr_obj, id_ivar_value);
                        }
                    } else if (acls == rubun_cAttrWithCast) {
                        return rubun_ivar_get_ic(&ivc_a_vbtc, attr_obj, id_ivar_vbtc);
                    }
                }
                return Qundef;
            }
        }
        /* Rails 8.1 ActiveModel::LazyAttributeSet fast path (handles 100% of DB-loaded records!) */
        if (RUBUN_LIKELY(as_cls == rubun_cLazyAttrSet)) {
            VALUE cv_hash = rubun_ivar_get_ic(&ivc_cv, attr_set, id_ivar_casted_values);
            if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(cv_hash))) {
                VALUE cv = rb_hash_lookup2(cv_hash, name, Qundef);
                if (RUBUN_LIKELY(cv != Qundef)) return cv;
                /* First-read C deserialization without allocating 2 nested .fetch closures! */
                VALUE vals = rubun_ivar_get_ic(&ivc_vals, attr_set, id_ivar_values);
                VALUE raw_val = Qundef;
                if (RUBUN_EXACT_HASH_P(vals)) {
                    raw_val = rb_hash_lookup2(vals, name, Qundef);
                } else if (!RB_SPECIAL_CONST_P(vals) && RBASIC_CLASS(vals) == rubun_cIndexedRow) {
                    raw_val = rubun_indexed_row_lookup(vals, name);
                } else {
                    return Qundef;
                }
                if (RUBUN_LIKELY(raw_val != Qundef)) {
                    VALUE atypes = rubun_ivar_get_ic(&ivc_atypes, attr_set, id_ivar_additional_types);
                    VALUE type = Qundef;
                    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(atypes))) {
                        type = rb_hash_lookup2(atypes, name, Qundef);
                    } else {
                        return Qundef;
                    }
                    if (type == Qundef) {
                        VALUE types = rubun_ivar_get_ic(&ivc_types, attr_set, id_ivar_types);
                        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(types))) {
                            type = rb_hash_aref(types, name);
                        } else {
                            return Qundef;
                        }
                    }
                    VALUE casted = rubun_fast_deserialize_val(type, raw_val);
                    rb_hash_aset(cv_hash, name, casted);
                    return casted;
                }
            }
        }
    }
    return Qundef;
}

static VALUE rubun_attrset_fetch_value(VALUE self, VALUE name) {
    VALUE v = rubun_fast_fetch_attr_value(self, name);
    if (RUBUN_LIKELY(v != Qundef)) return v;
    return rb_funcall_passing_block(self, id_orig_fetch_value, 1, &name);
}

static VALUE rubun_attrset_fetch_value_nb(VALUE self, VALUE name) {
    VALUE v = rubun_fast_fetch_attr_value(self, name);
    if (RUBUN_LIKELY(v != Qundef)) return v;
    return rb_funcallv(self, id_orig_fetch_value, 1, &name);
}

static VALUE rubun_lazy_attrset_fetch_value(VALUE self, VALUE name) {
    VALUE v = rubun_fast_fetch_attr_value(self, name);
    if (RUBUN_LIKELY(v != Qundef)) return v;
    return rb_funcall_passing_block(self, id_orig_lazy_fetch_value, 1, &name);
}

static VALUE rubun_lazy_attrset_fetch_value_nb(VALUE self, VALUE name) {
    VALUE v = rubun_fast_fetch_attr_value(self, name);
    if (RUBUN_LIKELY(v != Qundef)) return v;
    return rb_funcallv(self, id_orig_lazy_fetch_value, 1, &name);
}

static VALUE rubun_ar_read_attribute(VALUE self, VALUE attr_name) {
    static RubunIvarCache ivc_ar_attrs = RUBUN_IVAR_CACHE_INIT;
    VALUE aset = rubun_ivar_get_ic(&ivc_ar_attrs, self, id_ivar_attributes);
    VALUE v = rubun_fast_fetch_attr_value(aset, attr_name);
    if (RUBUN_LIKELY(v != Qundef)) return v;
    return rb_funcall_passing_block(self, id_orig_read_attr, 1, &attr_name);
}

static VALUE rubun_ar_read_attribute_nb(VALUE self, VALUE attr_name) {
    static RubunIvarCache ivc_ar_attrs = RUBUN_IVAR_CACHE_INIT;
    VALUE aset = rubun_ivar_get_ic(&ivc_ar_attrs, self, id_ivar_attributes);
    VALUE v = rubun_fast_fetch_attr_value(aset, attr_name);
    if (RUBUN_LIKELY(v != Qundef)) return v;
    return rb_funcallv(self, id_orig_read_attr, 1, &attr_name);
}

static VALUE rubun_pk_id(VALUE self) {
    static RubunIvarCache ivc_pk       = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_ar_attrs = RUBUN_IVAR_CACHE_INIT;
    VALUE pk = rubun_ivar_get_ic(&ivc_pk, self, id_ivar_primary_key);
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(pk))) {
        VALUE aset = rubun_ivar_get_ic(&ivc_ar_attrs, self, id_ivar_attributes);
        VALUE v = rubun_fast_fetch_attr_value(aset, pk);
        if (RUBUN_LIKELY(v != Qundef)) return v;
    }
    return rb_funcallv(self, id_orig_pk_id, 0, NULL);
}

/* Fast C ActiveRecord::Type::TypeMap#lookup & #fetch (5 Ruby frames + 2 block allocs -> 8ns C Hash lookup!) */
static VALUE rubun_typemap_lookup(VALUE self, VALUE key) {
    static RubunIvarCache ivc_tm_cache = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_cm_back  = RUBUN_IVAR_CACHE_INIT;
    VALUE cache = rubun_ivar_get_ic(&ivc_tm_cache, self, id_ivar_cache);
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(cache) && RB_TYPE_P(cache, T_OBJECT))) {
        VALUE backend = rubun_ivar_get_ic(&ivc_cm_back, cache, id_ivar_backend);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(backend))) {
            VALUE v = rb_hash_lookup2(backend, key, Qundef);
            if (RUBUN_LIKELY(v != Qundef)) return v;
        }
    }
    return rb_funcallv(self, id_orig_typemap_lookup, 1, &key);
}

static VALUE rubun_typemap_fetch(VALUE self, VALUE key) {
    static RubunIvarCache ivc_tm_cache = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_cm_back  = RUBUN_IVAR_CACHE_INIT;
    VALUE cache = rubun_ivar_get_ic(&ivc_tm_cache, self, id_ivar_cache);
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(cache) && RB_TYPE_P(cache, T_OBJECT))) {
        VALUE backend = rubun_ivar_get_ic(&ivc_cm_back, cache, id_ivar_backend);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(backend))) {
            VALUE v = rb_hash_lookup2(backend, key, Qundef);
            if (RUBUN_LIKELY(v != Qundef)) return v;
        }
    }
    return rb_funcall_passing_block(self, id_orig_typemap_fetch, 1, &key);
}

/* Fast C ActiveSupport::Notifications::Event#now & #now_cpu (direct POSIX clock_gettime!) */
static VALUE rubun_event_now(VALUE self) {
    (void)self;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return DBL2NUM((double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6);
}

static VALUE rubun_event_now_cpu(VALUE self) {
    (void)self;
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return DBL2NUM((double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6);
}

/* Fast C ActiveSupport::LoggerThreadSafeLevel#level (6 Ruby calls -> 5ns C!) */
static VALUE rubun_ltsl_level(VALUE self) {
    static RubunIvarCache ivc_llk = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_lo  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_lvl = RUBUN_IVAR_CACHE_INIT;
    VALUE key = rubun_ivar_get_ic(&ivc_llk, self, id_ivar_local_level_key);
    VALUE st  = rb_ivar_get(rubun_ies_ctx(rubun_mIES), id_ivar_as_exec_state);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(st))) {
        VALUE ll = rb_hash_aref(st, key);
        if (RUBUN_UNLIKELY(RTEST(ll))) return ll;
    } else if (!NIL_P(st)) {
        VALUE ll = rb_funcallv(st, rubun_id_aref, 1, &key);
        if (RTEST(ll)) return ll;
    }
    VALUE lo = rubun_ivar_get_ic(&ivc_lo, self, id_ivar_level_override);
    if (RUBUN_LIKELY(NIL_P(lo) || (RUBUN_EXACT_HASH_P(lo) && RHASH_SIZE(lo) == 0))) {
        return rubun_ivar_get_ic(&ivc_lvl, self, id_ivar_level);
    }
    return rb_call_super(0, NULL);
}

/* Fast C Logger::LogDevice#write (eliminates 17K+ fstat() + File::Stat allocs + 4 blocks + 3 rescues + Monitor!) */
static VALUE rubun_logdev_write(VALUE self, VALUE message) {
    static RubunIvarCache ivc_dev = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_sa  = RUBUN_IVAR_CACHE_INIT;
    static uint32_t writes_since_shift = 0;

    VALUE dev = rubun_ivar_get_ic(&ivc_dev, self, id_ivar_dev);
    if (RUBUN_LIKELY(RB_TYPE_P(dev, T_FILE))) {
        VALUE sa = rubun_ivar_get_ic(&ivc_sa, self, id_ivar_shift_age);
        if (RUBUN_LIKELY(NIL_P(sa) || sa == INT2FIX(0) ||
                         (FIXNUM_P(sa) && ((++writes_since_shift & 255U) != 0)))) {
            return rb_io_write(dev, message);
        }
        return rb_funcallv(self, id_orig_logdev_write, 1, &message);
    }
    if (!NIL_P(dev)) {
        return rb_funcallv(dev, id_write_m, 1, &message);
    }
    return rb_funcallv(self, id_orig_logdev_write, 1, &message);
}

/* ── Wave 10: Pure Single-Core CPU Rails Runtime Accelerators ────────────── */
VALUE rubun_cSafeBuffer = Qnil;
static VALUE rubun_mLTSL       = Qnil;
static VALUE rubun_cCbBefore   = Qnil;
static VALUE rubun_cCbAfter    = Qnil;
static VALUE rubun_cCbEnv      = Qnil;
static VALUE rubun_cCbChain    = Qnil;
static VALUE rubun_cCbSeq      = Qnil;
static VALUE rubun_default_terminator = Qnil;
static VALUE rubun_cInstrSubErr = Qnil;
static VALUE rubun_mClassAttr  = Qnil;
static VALUE rubun_sym_abort   = Qnil;

static ID id_ivar_env;
static ID id_ivar_user_conditions, id_ivar_halted_lambda, id_ivar_user_callback;
static ID id_ivar_filter, id_ivar_name, id_ivar_halting;
static ID id_ivar_before, id_ivar_after, id_ivar_logdev;
static ID id_ivar_chain, id_ivar_all_callbacks, id_ivar_call_template;
static ID id_ivar_forced_changes, id_ivar_orig_attr;
static ID id_halted_callback_hook, id_redefine_m, id___callbacks;
static ID id_orig_cb_before_call, id_orig_cb_after_call, id_orig_run_callbacks;
static ID id_orig_fanout_iter, id_orig_fetch_header, id_orig_get_header, id_orig_has_header, id_orig_set_header;
static ID id_orig_cm_fetch, id_orig_cm_fetch_or_store, id_orig_logger_add, id_orig_mt_changed_p;

/* HTML/ERB/OutputBuffer/TagBuilder/UrlHelper fast paths live in runtime/rubun_erb.c */

/* Fast C ActiveSupport::Callbacks::Filters::Before/After & CallbackSequence (zero lambda alloc!) */
typedef struct {
    VALUE ucb;
    VALUE target;
    VALUE val;
    int   terminated;
} RubunCbAbortCtx;

static VALUE rubun_cb_abort_body(VALUE tag, VALUE data) {
    (void)tag;
    RubunCbAbortCtx *ctx = (RubunCbAbortCtx *)data;
    VALUE args2[2] = { ctx->target, ctx->val };
    rb_funcallv(ctx->ucb, rubun_id_call, 2, args2);
    ctx->terminated = 0;
    return Qnil;
}

static VALUE rubun_cb_before_call(VALUE self, VALUE env) {
    static RubunIvarCache ivc_conds  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_hl     = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_ucb    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_filter = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_name   = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_UNLIKELY(!RB_TYPE_P(env, T_STRUCT) || RSTRUCT_LEN(env) != 3)) {
        return rb_funcallv(self, id_orig_cb_before_call, 1, &env);
    }
    if (RTEST(RSTRUCT_GET(env, 1))) return env; /* already halted */
    VALUE target = RSTRUCT_GET(env, 0);
    VALUE val    = RSTRUCT_GET(env, 2);
    VALUE conds  = rubun_ivar_get_ic(&ivc_conds, self, id_ivar_user_conditions);
    if (RUBUN_LIKELY(RB_TYPE_P(conds, T_ARRAY))) {
        long clen = RARRAY_LEN(conds);
        for (long i = 0; i < clen; i++) {
            VALUE args2[2] = { target, val };
            if (!RTEST(rb_funcallv(RARRAY_AREF(conds, i), rubun_id_call, 2, args2))) {
                return env;
            }
        }
    } else {
        return rb_funcallv(self, id_orig_cb_before_call, 1, &env);
    }
    VALUE hl = rubun_ivar_get_ic(&ivc_hl, self, id_ivar_halted_lambda);
    if (RUBUN_LIKELY(hl == rubun_default_terminator)) {
        RubunCbAbortCtx ctx;
        ctx.ucb        = rubun_ivar_get_ic(&ivc_ucb, self, id_ivar_user_callback);
        ctx.target     = target;
        ctx.val        = val;
        ctx.terminated = 1;
        rb_catch_obj(rubun_sym_abort, rubun_cb_abort_body, (VALUE)&ctx);
        if (RUBUN_UNLIKELY(ctx.terminated)) {
            RSTRUCT_SET(env, 1, Qtrue);
            VALUE hargs[2] = {
                rubun_ivar_get_ic(&ivc_filter, self, id_ivar_filter),
                rubun_ivar_get_ic(&ivc_name,   self, id_ivar_name)
            };
            rb_funcallv(target, id_halted_callback_hook, 2, hargs);
        } else {
            RSTRUCT_SET(env, 1, Qfalse);
        }
        return env;
    }
    return rb_funcallv(self, id_orig_cb_before_call, 1, &env);
}

static VALUE rubun_cb_after_call(VALUE self, VALUE env) {
    static RubunIvarCache ivc_halting = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_conds   = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_ucb     = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_UNLIKELY(!RB_TYPE_P(env, T_STRUCT) || RSTRUCT_LEN(env) != 3)) {
        return rb_funcallv(self, id_orig_cb_after_call, 1, &env);
    }
    if (RTEST(RSTRUCT_GET(env, 1)) && RTEST(rubun_ivar_get_ic(&ivc_halting, self, id_ivar_halting))) {
        return env;
    }
    VALUE target = RSTRUCT_GET(env, 0);
    VALUE val    = RSTRUCT_GET(env, 2);
    VALUE conds  = rubun_ivar_get_ic(&ivc_conds, self, id_ivar_user_conditions);
    if (RUBUN_LIKELY(RB_TYPE_P(conds, T_ARRAY))) {
        long clen = RARRAY_LEN(conds);
        for (long i = 0; i < clen; i++) {
            VALUE args2[2] = { target, val };
            if (!RTEST(rb_funcallv(RARRAY_AREF(conds, i), rubun_id_call, 2, args2))) {
                return env;
            }
        }
        VALUE ucb = rubun_ivar_get_ic(&ivc_ucb, self, id_ivar_user_callback);
        VALUE args2[2] = { target, val };
        rb_funcallv(ucb, rubun_id_call, 2, args2);
        return env;
    }
    return rb_funcallv(self, id_orig_cb_after_call, 1, &env);
}

static VALUE rubun_cb_seq_invoke_before(VALUE self, VALUE arg) {
    static RubunIvarCache ivc_before = RUBUN_IVAR_CACHE_INIT;
    VALUE ary = rubun_ivar_get_ic(&ivc_before, self, id_ivar_before);
    if (NIL_P(ary)) return Qnil;
    if (RUBUN_LIKELY(RB_TYPE_P(ary, T_ARRAY))) {
        long n = RARRAY_LEN(ary);
        for (long i = 0; i < n; i++) {
            VALUE b = RARRAY_AREF(ary, i);
            if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(b) && RBASIC_CLASS(b) == rubun_cCbBefore)) {
                rubun_cb_before_call(b, arg);
            } else {
                rb_funcallv(b, rubun_id_call, 1, &arg);
            }
        }
        return ary;
    }
    return rb_funcallv(ary, rubun_id_each, 0, NULL);
}

static VALUE rubun_cb_seq_invoke_after(VALUE self, VALUE arg) {
    static RubunIvarCache ivc_after = RUBUN_IVAR_CACHE_INIT;
    VALUE ary = rubun_ivar_get_ic(&ivc_after, self, id_ivar_after);
    if (NIL_P(ary)) return Qnil;
    if (RUBUN_LIKELY(RB_TYPE_P(ary, T_ARRAY))) {
        long n = RARRAY_LEN(ary);
        for (long i = 0; i < n; i++) {
            VALUE a = RARRAY_AREF(ary, i);
            if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(a) && RBASIC_CLASS(a) == rubun_cCbAfter)) {
                rubun_cb_after_call(a, arg);
            } else {
                rb_funcallv(a, rubun_id_call, 1, &arg);
            }
        }
        return ary;
    }
    return rb_funcallv(ary, rubun_id_each, 0, NULL);
}

/* Fast C ActiveSupport::Callbacks#run_callbacks (eliminates 0.125s YARV overhead on empty & final? chains!) */
static VALUE rubun_run_callbacks(int argc, VALUE *argv, VALUE self) {
    static RubunIvarCache ivc_chain = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_allcb = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_ct    = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(argc == 1 || (argc == 2 && NIL_P(argv[1])))) {
        VALUE kind = argv[0];
        VALUE sym = SYMBOL_P(kind) ? kind : (RB_TYPE_P(kind, T_STRING) ? ID2SYM(rb_intern_str(kind)) : rb_to_symbol(kind));
        VALUE cbs = rb_funcallv(self, id___callbacks, 0, NULL);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(cbs))) {
            VALUE cb_chain = rb_hash_aref(cbs, sym);
            if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(cb_chain) && RBASIC_CLASS(cb_chain) == rubun_cCbChain)) {
                VALUE arr = rubun_ivar_get_ic(&ivc_chain, cb_chain, id_ivar_chain);
                if (RB_TYPE_P(arr, T_ARRAY) && RARRAY_LEN(arr) == 0) {
                    return rb_block_given_p() ? rb_yield_values(0) : Qnil;
                }
                VALUE seq = rubun_ivar_get_ic(&ivc_allcb, cb_chain, id_ivar_all_callbacks);
                if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(seq) && RBASIC_CLASS(seq) == rubun_cCbSeq)) {
                    if (RUBUN_LIKELY(NIL_P(rubun_ivar_get_ic(&ivc_ct, seq, id_ivar_call_template)))) {
                        VALUE env = rb_struct_new(rubun_cCbEnv, self, Qfalse, Qnil);
                        rubun_cb_seq_invoke_before(seq, env);
                        VALUE val;
                        if (RTEST(RSTRUCT_GET(env, 1))) {
                            val = Qfalse;
                        } else if (!rb_block_given_p()) {
                            val = Qtrue;
                        } else {
                            val = rb_yield_values(0);
                        }
                        RSTRUCT_SET(env, 2, val);
                        rubun_cb_seq_invoke_after(seq, env);
                        return RSTRUCT_GET(env, 2);
                    }
                }
            }
        }
    }
    return rb_funcall_passing_block(self, id_orig_run_callbacks, argc, argv);
}

/* Fast C ActiveSupport::Notifications::FanoutIteration#iterate_guarding_exceptions */
static VALUE rubun_yield_one_cb(VALUE elem) {
    return rb_yield(elem);
}

static VALUE rubun_fanout_iterate(VALUE self, VALUE collection) {
    if (RUBUN_LIKELY(RB_TYPE_P(collection, T_ARRAY))) {
        long n = RARRAY_LEN(collection);
        if (n == 0) return collection;
        if (n == 1) {
            rb_yield(RARRAY_AREF(collection, 0));
            return collection;
        }
        VALUE exceptions = Qnil;
        for (long i = 0; i < n; i++) {
            int state = 0;
            rb_protect(rubun_yield_one_cb, RARRAY_AREF(collection, i), &state);
            if (RUBUN_UNLIKELY(state != 0)) {
                VALUE err = rb_errinfo();
                if (NIL_P(err)) rb_jump_tag(state); /* break / return / throw */
                rb_set_errinfo(Qnil);
                if (NIL_P(exceptions)) exceptions = rb_ary_new();
                if (!NIL_P(rubun_cInstrSubErr) && rb_obj_is_kind_of(err, rubun_cInstrSubErr)) {
                    VALUE sub = rb_funcallv(err, rb_intern("exceptions"), 0, NULL);
                    if (RB_TYPE_P(sub, T_ARRAY)) rb_ary_concat(exceptions, sub);
                    else rb_ary_push(exceptions, err);
                } else {
                    rb_ary_push(exceptions, err);
                }
            }
        }
        if (RUBUN_UNLIKELY(!NIL_P(exceptions))) {
            if (RARRAY_LEN(exceptions) == 1) {
                rb_exc_raise(RARRAY_AREF(exceptions, 0));
            } else if (!NIL_P(rubun_cInstrSubErr)) {
                VALUE exc = rb_funcallv(rubun_cInstrSubErr, rubun_id_new, 1, &exceptions);
                rb_exc_raise(exc);
            }
        }
        return collection;
    }
    return rb_funcall_passing_block(self, id_orig_fanout_iter, 1, &collection);
}

/* Fast C Rack::Request::Env#fetch_header / get_header / has_header? / set_header (zero &block Proc alloc!) */
static VALUE rubun_req_fetch_header(VALUE self, VALUE name) {
    static RubunIvarCache ivc_env = RUBUN_IVAR_CACHE_INIT;
    VALUE env = rubun_ivar_get_ic(&ivc_env, self, id_ivar_env);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(env))) {
        VALUE v = rb_hash_lookup2(env, name, Qundef);
        if (RUBUN_LIKELY(v != Qundef)) return v;
        if (rb_block_given_p()) return rb_yield(name);
    }
    return rb_funcall_passing_block(self, id_orig_fetch_header, 1, &name);
}

static VALUE rubun_req_get_header(VALUE self, VALUE name) {
    static RubunIvarCache ivc_env = RUBUN_IVAR_CACHE_INIT;
    VALUE env = rubun_ivar_get_ic(&ivc_env, self, id_ivar_env);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(env))) return rb_hash_aref(env, name);
    return rb_funcallv(self, id_orig_get_header, 1, &name);
}

static VALUE rubun_req_has_header_p(VALUE self, VALUE name) {
    static RubunIvarCache ivc_env = RUBUN_IVAR_CACHE_INIT;
    VALUE env = rubun_ivar_get_ic(&ivc_env, self, id_ivar_env);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(env))) {
        return (rb_hash_lookup2(env, name, Qundef) != Qundef) ? Qtrue : Qfalse;
    }
    return rb_funcallv(self, id_orig_has_header, 1, &name);
}

static VALUE rubun_req_set_header(VALUE self, VALUE name, VALUE val) {
    static RubunIvarCache ivc_env = RUBUN_IVAR_CACHE_INIT;
    VALUE env = rubun_ivar_get_ic(&ivc_env, self, id_ivar_env);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(env))) return rb_hash_aset(env, name, val);
    VALUE args2[2] = { name, val };
    return rb_funcallv(self, id_orig_set_header, 2, args2);
}

/* Fast C Concurrent::Map#fetch & #fetch_or_store (direct @backend hash lookup!) */
static VALUE rubun_cm_fetch(int argc, VALUE *argv, VALUE self) {
    static RubunIvarCache ivc_back = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(argc >= 1 && argc <= 2)) {
        VALUE backend = rubun_ivar_get_ic(&ivc_back, self, id_ivar_backend);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(backend))) {
            VALUE v = rb_hash_lookup2(backend, argv[0], Qundef);
            if (RUBUN_LIKELY(v != Qundef)) return v;
        }
    }
    return rb_funcall_passing_block(self, id_orig_cm_fetch, argc, argv);
}

static VALUE rubun_cm_fetch_or_store(int argc, VALUE *argv, VALUE self) {
    static RubunIvarCache ivc_back = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(argc >= 1 && argc <= 2)) {
        VALUE backend = rubun_ivar_get_ic(&ivc_back, self, id_ivar_backend);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(backend))) {
            VALUE v = rb_hash_lookup2(backend, argv[0], Qundef);
            if (RUBUN_LIKELY(v != Qundef)) return v;
        }
    }
    return rb_funcall_passing_block(self, id_orig_cm_fetch_or_store, argc, argv);
}

static VALUE rubun_cm_fetch_nb(VALUE self, VALUE key) {
    static RubunIvarCache ivc_back = RUBUN_IVAR_CACHE_INIT;
    VALUE backend = rubun_ivar_get_ic(&ivc_back, self, id_ivar_backend);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(backend))) {
        VALUE v = rb_hash_lookup2(backend, key, Qundef);
        if (RUBUN_LIKELY(v != Qundef)) return v;
    }
    return rb_funcallv(self, id_orig_cm_fetch, 1, &key);
}

static VALUE rubun_req_fetch_header_nb(VALUE self, VALUE name) {
    static RubunIvarCache ivc_env = RUBUN_IVAR_CACHE_INIT;
    VALUE env = rubun_ivar_get_ic(&ivc_env, self, id_ivar_env);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(env))) {
        VALUE v = rb_hash_lookup2(env, name, Qundef);
        if (RUBUN_LIKELY(v != Qundef)) return v;
    }
    return rb_funcallv(self, id_orig_fetch_header, 1, &name);
}

/* Fast C Logger#add (handles BOTH early-return sev < lvl AND active-write SimpleFormatter / untagged TaggedLogging!) */
static VALUE rubun_cLogDevice       = Qnil;
static VALUE rubun_cSimpleFormatter = Qnil;
static VALUE rubun_mTaggedFmt       = Qnil;
static ID id_ivar_formatter, id_ivar_progname, id_ivar_thread_key, id_ivar_tags, id_now_m;
static uint8_t rubun_pred_is_custom(RubunNilCacheEntry *table, VALUE rk, ID mid, VALUE std_owner);
static RubunNilCacheEntry time_now_cache[PRED_CACHE_CAP];

static VALUE rubun_logger_add(int argc, VALUE *argv, VALUE self) {
    static RubunIvarCache ivc_logdev = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_lvl    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_fmt    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_prog   = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_tkey   = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_tags   = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(argc >= 1 && argc <= 3)) {
        VALUE logdev = rubun_ivar_get_ic(&ivc_logdev, self, id_ivar_logdev);
        if (NIL_P(logdev)) return Qtrue;
        VALUE sev = argv[0];
        if (RUBUN_LIKELY(FIXNUM_P(sev))) {
            VALUE lvl = (!NIL_P(rubun_mLTSL) && rb_obj_is_kind_of(self, rubun_mLTSL))
                ? rubun_ltsl_level(self)
                : rubun_ivar_get_ic(&ivc_lvl, self, id_ivar_level);
            if (RUBUN_UNLIKELY(FIXNUM_P(lvl) && FIX2LONG(sev) < FIX2LONG(lvl))) {
                return Qtrue;
            }
            /* Active-write C fast path for un-overridden SimpleFormatter (incl. untagged TaggedLogging::Formatter) */
            if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(logdev) && RBASIC_CLASS(logdev) == rubun_cLogDevice &&
                             !NIL_P(rubun_cSimpleFormatter))) {
                VALUE fmt = rubun_ivar_get_ic(&ivc_fmt, self, id_ivar_formatter);
                int ok_fmt = 0;
                if (!RB_SPECIAL_CONST_P(fmt)) {
                    VALUE fcls = RBASIC_CLASS(fmt);
                    if (fcls == rubun_cSimpleFormatter) {
                        ok_fmt = 1;
                    } else if (!NIL_P(rubun_mTaggedFmt) && rb_obj_class(fmt) == rubun_cSimpleFormatter &&
                               rb_obj_is_kind_of(fmt, rubun_mTaggedFmt)) {
                        VALUE tk = rubun_ivar_get_ic(&ivc_tkey, fmt, id_ivar_thread_key);
                        if (NIL_P(tk)) {
                            ok_fmt = 1; /* tag_stack never touched -> empty tags! */
                        } else if (!NIL_P(rubun_mIES)) {
                            VALUE ts = rubun_ies_aref(rubun_mIES, tk);
                            if (NIL_P(ts)) {
                                ok_fmt = 1;
                            } else if (!RB_SPECIAL_CONST_P(ts) && RB_TYPE_P(ts, T_OBJECT)) {
                                VALUE tags = rubun_ivar_get_ic(&ivc_tags, ts, id_ivar_tags);
                                if (RB_TYPE_P(tags, T_ARRAY) && RARRAY_LEN(tags) == 0) ok_fmt = 1;
                            }
                        }
                    }
                }
                if (RUBUN_LIKELY(ok_fmt)) {
                    VALUE message  = (argc >= 2) ? argv[1] : Qnil;
                    VALUE progname = (argc >= 3) ? argv[2] : Qnil;
                    if (NIL_P(progname)) progname = rubun_ivar_get_ic(&ivc_prog, self, id_ivar_progname);
                    if (NIL_P(message)) {
                        if (rb_block_given_p()) {
                            message = rb_yield_values(0);
                        } else {
                            message = progname;
                        }
                    }
                    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(message))) {
                        long mlen = RSTRING_LEN(message);
                        VALUE line = rb_str_buf_new(mlen + 1);
                        rb_enc_copy(line, message);
                        rb_str_buf_append(line, message);
                        rb_str_cat(line, "\n", 1);
                        rubun_logdev_write(logdev, line);
                        return Qtrue;
                    }
                }
            }
        }
    }
    return rb_funcall_passing_block(self, id_orig_logger_add, argc, argv);
}

/* Fast C ActiveModel::AttributeMutationTracker#changed? (supports BOTH AttributeSet & LazyAttributeSet + OBJ_FROZEN!) */
static inline VALUE rubun_mt_changed_fast1(VALUE self, VALUE attr_name) {
    static RubunIvarCache ivc_fc    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_attrs = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_as_h  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_as_cv = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_oa    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_val   = RUBUN_IVAR_CACHE_INIT;
    VALUE fc = rubun_ivar_get_ic(&ivc_fc, self, id_ivar_forced_changes);
    if (RUBUN_UNLIKELY(RUBUN_EXACT_HASH_P(fc) && rb_hash_lookup2(fc, attr_name, Qundef) != Qundef)) {
        return Qtrue;
    }
    if (RUBUN_LIKELY(NIL_P(fc) || RUBUN_EXACT_HASH_P(fc))) {
        VALUE aset = rubun_ivar_get_ic(&ivc_attrs, self, id_ivar_attributes);
        if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(aset))) {
            VALUE asc = RBASIC_CLASS(aset);
            if (RUBUN_LIKELY(asc == rubun_cLazyAttrSet || asc == rubun_cAttrSet)) {
                VALUE h = rubun_ivar_get_ic(&ivc_as_h, aset, id_ivar_attributes);
                if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(h))) {
                    VALUE a = rb_hash_lookup2(h, attr_name, Qundef);
                    if (a == Qundef) {
                        if (RUBUN_LIKELY(asc == rubun_cLazyAttrSet)) {
                            VALUE cvh = rubun_ivar_get_ic(&ivc_as_cv, aset, id_ivar_casted_values);
                            if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(cvh))) {
                                VALUE cv = rb_hash_lookup2(cvh, attr_name, Qundef);
                                if (cv == Qundef || NIL_P(cv) || FIXNUM_P(cv) || cv == Qtrue || cv == Qfalse || OBJ_FROZEN(cv)) {
                                    return Qfalse;
                                }
                            }
                        }
                    } else if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(a))) {
                        VALUE ac = RBASIC_CLASS(a);
                        if (RUBUN_LIKELY(ac == rubun_cAttrFromDB || ac == rubun_cAttrFromUser)) {
                            if (!RTEST(rubun_ivar_get_ic(&ivc_oa, a, id_ivar_orig_attr))) {
                                if (!RTEST(rubun_ivar_defined_ic(&ivc_val, a, id_ivar_value))) {
                                    return Qfalse;
                                }
                                VALUE v = rubun_ivar_get_ic(&ivc_val, a, id_ivar_value);
                                if (NIL_P(v) || FIXNUM_P(v) || v == Qtrue || v == Qfalse || OBJ_FROZEN(v)) {
                                    return Qfalse;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    return Qundef;
}

static VALUE rubun_mt_changed_p(int argc, VALUE *argv, VALUE self) {
    if (RUBUN_LIKELY(argc == 1 && !rb_keyword_given_p())) {
        VALUE r = rubun_mt_changed_fast1(self, argv[0]);
        if (RUBUN_LIKELY(r != Qundef)) return r;
    }
    return rb_funcallv_kw(self, id_orig_mt_changed_p, argc, argv, rb_keyword_given_p() ? RB_PASS_KEYWORDS : RB_NO_KEYWORDS);
}

static VALUE rubun_mt_changed_p_nb(VALUE self, VALUE attr_name) {
    VALUE r = rubun_mt_changed_fast1(self, attr_name);
    if (RUBUN_LIKELY(r != Qundef)) return r;
    return rb_funcallv(self, id_orig_mt_changed_p, 1, &attr_name);
}

/* ── Rank #5: Native C Arel::Visitors::Visitor#visit Direct AOT Dispatcher + Fused Arel::Collectors ── */
#define AREL_VISIT_CACHE_CAP 2048
typedef struct {
    VALUE       visitor_klass;
    VALUE       obj_klass;
    uint64_t    epoch;
    ID          mid;
    rubun_fn2_t fn2;
    uint8_t     has_method;
} RubunArelVisitEntry;
static RubunArelVisitEntry arel_visit_cache[AREL_VISIT_CACHE_CAP];

static ID id_ivar_dispatch, id_orig_arel_visit;
static ID id_ivar_str, id_ivar_bind_index, id_ivar_binds, id_ivar_left, id_ivar_right;
static ID id_orig_arel_plain_lshift, id_orig_arel_sql_add_bind, id_orig_arel_bind_add_bind;
static ID id_orig_arel_comp_lshift, id_orig_arel_comp_add_bind;
static VALUE rubun_cArelPlainStr = Qnil, rubun_cArelSQLStr = Qnil, rubun_cArelBind = Qnil;
static VALUE rubun_cArelComposite = Qnil, rubun_cArelSQLite = Qnil, rubun_cArelBindParam = Qnil;

static inline int rubun_arel_comp_add_qmark_bind(VALUE comp, VALUE bind_val) {
    static RubunIvarCache ivc_left  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_right = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_bi    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_lstr  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_binds = RUBUN_IVAR_CACHE_INIT;
    VALUE left  = rubun_ivar_get_ic(&ivc_left, comp, id_ivar_left);
    VALUE right = rubun_ivar_get_ic(&ivc_right, comp, id_ivar_right);
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(left) && !RB_SPECIAL_CONST_P(right) &&
                     RBASIC_CLASS(left) == rubun_cArelSQLStr && RBASIC_CLASS(right) == rubun_cArelBind)) {
        VALUE bi    = rubun_ivar_get_ic(&ivc_bi, left, id_ivar_bind_index);
        VALUE s     = rubun_ivar_get_ic(&ivc_lstr, left, id_ivar_str);
        VALUE binds = rubun_ivar_get_ic(&ivc_binds, right, id_ivar_binds);
        if (RUBUN_LIKELY(FIXNUM_P(bi) && RB_TYPE_P(s, T_STRING) && RUBUN_EXACT_ARY_P(binds))) {
            rb_str_cat(s, "?", 1);
            rubun_ivar_set_ic(&ivc_bi, left, id_ivar_bind_index, LONG2FIX(FIX2LONG(bi) + 1));
            rb_ary_push(binds, bind_val);
            return 1;
        }
    }
    return 0;
}

static VALUE rubun_arel_visitor_visit(int argc, VALUE *argv, VALUE self) {
    static RubunIvarCache ivc_disp   = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_bp_val = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(argc == 1 || argc == 2)) {
        VALUE object    = argv[0];
        VALUE collector = (argc == 2) ? argv[1] : Qnil;
        VALUE ok        = rb_obj_class(object);
        VALUE vk        = rb_class_of(self);

        if (RUBUN_LIKELY(RTEST(collector))) {
            /* Ultra-fast 4ns SQLite bind fusion (eliminates 500K+ visit_ActiveModel_Attribute/bind_block/add_bind calls!) */
            if (RUBUN_LIKELY(vk == rubun_cArelSQLite && !RB_SPECIAL_CONST_P(collector) && RBASIC_CLASS(collector) == rubun_cArelComposite)) {
                if (ok == rubun_cAttrFromDB || ok == rubun_cAttrFromUser || ok == rubun_cAttrWithCast) {
                    if (RUBUN_LIKELY(rubun_arel_comp_add_qmark_bind(collector, object))) return collector;
                } else if (ok == rubun_cArelBindParam) {
                    VALUE bval = rubun_ivar_get_ic(&ivc_bp_val, object, id_ivar_value);
                    if (RUBUN_LIKELY(rubun_arel_comp_add_qmark_bind(collector, bval))) return collector;
                }
            }
            size_t slot = (((uint64_t)vk >> 4) * 0x9e3779b97f4a7c15ULL ^ ((uint64_t)ok >> 4) * 0xbf58476d1ce4e5b9ULL) & (AREL_VISIT_CACHE_CAP - 1);
            RubunArelVisitEntry *ce = &arel_visit_cache[slot];
            if (RUBUN_LIKELY(ce->visitor_klass == vk && ce->obj_klass == ok && ce->mid != 0)) {
                uint64_t ep = rubun_epoch_for_id(ce->mid);
                if (RUBUN_LIKELY(ce->epoch == ep)) {
                    if (RUBUN_LIKELY(ce->fn2 != NULL)) {
                        return ce->fn2(self, object, collector);
                    }
                    if (RUBUN_LIKELY(ce->has_method)) {
                        VALUE a2[2] = { object, collector };
                        return rb_funcallv(self, ce->mid, 2, a2);
                    }
                }
            }
            VALUE disp = rubun_ivar_get_ic(&ivc_disp, self, id_ivar_dispatch);
            if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(disp))) {
                VALUE sym = rb_hash_lookup2(disp, ok, Qundef);
                if (RUBUN_LIKELY(SYMBOL_P(sym))) {
                    ID mid = SYM2ID(sym);
                    uint64_t ep = rubun_epoch_for_id(mid);
                    RubunMethodEntry *e = rubun_resolve_aot_mro(vk, mid);
                    if (e && e->fast_arity == 2 && e->fast_fn != NULL) {
                        ce->visitor_klass = vk;
                        ce->obj_klass     = ok;
                        ce->epoch         = ep;
                        ce->mid           = mid;
                        ce->fn2           = (rubun_fn2_t)e->fast_fn;
                        ce->has_method    = 1;
                        rubun_gc_pin_class(vk);
                        rubun_gc_pin_class(ok);
                        return ((rubun_fn2_t)e->fast_fn)(self, object, collector);
                    }
                    if (rb_obj_respond_to(self, mid, 1)) {
                        ce->visitor_klass = vk;
                        ce->obj_klass     = ok;
                        ce->epoch         = ep;
                        ce->mid           = mid;
                        ce->fn2           = NULL;
                        ce->has_method    = 1;
                        rubun_gc_pin_class(vk);
                        rubun_gc_pin_class(ok);
                        VALUE a2[2] = { object, collector };
                        return rb_funcallv(self, mid, 2, a2);
                    }
                }
            }
        }
    }
    return rb_funcallv(self, id_orig_arel_visit, argc, argv);
}

static VALUE rubun_arel_plain_lshift(VALUE self, VALUE str) {
    static RubunIvarCache ivc_str = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(str))) {
        VALUE s = rubun_ivar_get_ic(&ivc_str, self, id_ivar_str);
        if (RUBUN_LIKELY(RB_TYPE_P(s, T_STRING))) {
            rb_str_buf_append(s, str);
            return self;
        }
    }
    return rb_funcallv(self, id_orig_arel_plain_lshift, 1, &str);
}

static VALUE rubun_arel_bind_lshift(VALUE self, VALUE str) {
    (void)str;
    return self;
}

static VALUE rubun_arel_bind_add_bind(VALUE self, VALUE bind) {
    static RubunIvarCache ivc_binds = RUBUN_IVAR_CACHE_INIT;
    VALUE binds = rubun_ivar_get_ic(&ivc_binds, self, id_ivar_binds);
    if (RUBUN_LIKELY(RUBUN_EXACT_ARY_P(binds))) {
        rb_ary_push(binds, bind);
        return self;
    }
    return rb_funcallv(self, id_orig_arel_bind_add_bind, 1, &bind);
}

static VALUE rubun_arel_sql_add_bind(VALUE self, VALUE bind) {
    static RubunIvarCache ivc_bi  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_str = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(rb_block_given_p())) {
        VALUE bi = rubun_ivar_get_ic(&ivc_bi, self, id_ivar_bind_index);
        if (RUBUN_LIKELY(FIXNUM_P(bi))) {
            VALUE ph = rb_yield(bi);
            VALUE s = rubun_ivar_get_ic(&ivc_str, self, id_ivar_str);
            if (RUBUN_LIKELY(RB_TYPE_P(s, T_STRING) && RUBUN_EXACT_STR_P(ph))) {
                rb_str_buf_append(s, ph);
            } else {
                rb_funcallv(self, rubun_id_lshift, 1, &ph);
            }
            rubun_ivar_set_ic(&ivc_bi, self, id_ivar_bind_index, LONG2FIX(FIX2LONG(bi) + 1));
            return self;
        }
    }
    return rb_funcall_passing_block(self, id_orig_arel_sql_add_bind, 1, &bind);
}

static VALUE rubun_arel_comp_lshift(VALUE self, VALUE str) {
    static RubunIvarCache ivc_left  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_right = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_lstr  = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(RUBUN_EXACT_STR_P(str))) {
        VALUE left  = rubun_ivar_get_ic(&ivc_left, self, id_ivar_left);
        VALUE right = rubun_ivar_get_ic(&ivc_right, self, id_ivar_right);
        if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(left) && !RB_SPECIAL_CONST_P(right) &&
                         (RBASIC_CLASS(left) == rubun_cArelSQLStr || RBASIC_CLASS(left) == rubun_cArelPlainStr) &&
                         RBASIC_CLASS(right) == rubun_cArelBind)) {
            VALUE s = rubun_ivar_get_ic(&ivc_lstr, left, id_ivar_str);
            if (RUBUN_LIKELY(RB_TYPE_P(s, T_STRING))) {
                rb_str_buf_append(s, str);
                return self;
            }
        }
    }
    return rb_funcallv(self, id_orig_arel_comp_lshift, 1, &str);
}

static VALUE rubun_arel_comp_add_bind(VALUE self, VALUE bind) {
    static RubunIvarCache ivc_left  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_right = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_bi    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_lstr  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_binds = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(rb_block_given_p())) {
        VALUE left  = rubun_ivar_get_ic(&ivc_left, self, id_ivar_left);
        VALUE right = rubun_ivar_get_ic(&ivc_right, self, id_ivar_right);
        if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(left) && !RB_SPECIAL_CONST_P(right) &&
                         RBASIC_CLASS(left) == rubun_cArelSQLStr && RBASIC_CLASS(right) == rubun_cArelBind)) {
            VALUE bi    = rubun_ivar_get_ic(&ivc_bi, left, id_ivar_bind_index);
            VALUE binds = rubun_ivar_get_ic(&ivc_binds, right, id_ivar_binds);
            if (RUBUN_LIKELY(FIXNUM_P(bi) && RUBUN_EXACT_ARY_P(binds))) {
                VALUE ph = rb_yield(bi);
                VALUE s = rubun_ivar_get_ic(&ivc_lstr, left, id_ivar_str);
                if (RUBUN_LIKELY(RB_TYPE_P(s, T_STRING) && RUBUN_EXACT_STR_P(ph))) {
                    rb_str_buf_append(s, ph);
                } else {
                    rb_funcallv(left, rubun_id_lshift, 1, &ph);
                }
                rubun_ivar_set_ic(&ivc_bi, left, id_ivar_bind_index, LONG2FIX(FIX2LONG(bi) + 1));
                rb_ary_push(binds, bind);
                return self;
            }
        }
    }
    return rb_funcall_passing_block(self, id_orig_arel_comp_add_bind, 1, &bind);
}

/* ── Rank #7b: Native C ActiveModel::Type::SerializeCastValue.serialize (72K+ calls!) ── */
static VALUE rubun_mSCV = Qnil, rubun_mSCVDefault = Qnil;
static ID id_ivar_scv_compat, id_serialize_cast_value_m, id_serialize_m, id_orig_scv_serialize;
static RubunNilCacheEntry scv_default_cache[PRED_CACHE_CAP];

static VALUE rubun_scv_serialize(VALUE self, VALUE type, VALUE value) {
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(type) && !NIL_P(rubun_mSCV) && rb_obj_is_kind_of(type, rubun_mSCV))) {
        VALUE tk = RBASIC_CLASS(type);
        VALUE compat = rb_attr_get(tk, id_ivar_scv_compat);
        if (RUBUN_LIKELY(compat == Qtrue)) {
            if (!NIL_P(rubun_mSCVDefault) &&
                !rubun_pred_is_custom(scv_default_cache, tk, id_serialize_cast_value_m, rubun_mSCVDefault)) {
                return value; /* DefaultImplementation#serialize_cast_value is identity -> 3ns! */
            }
            return rb_funcallv(type, id_serialize_cast_value_m, 1, &value);
        }
        if (compat == Qfalse) {
            return rb_funcallv(type, id_serialize_m, 1, &value);
        }
    }
    VALUE args2[2] = { type, value };
    return rb_funcallv(self, id_orig_scv_serialize, 2, args2);
}

/* ── Rank #8a: Native C ActiveSupport::ParameterFilter (with GC-safe per-instance key-regex memo!) ── */
static ID id_ivar_no_filters, id_ivar_regexps, id_ivar_deep_regexps, id_ivar_blocks, id_ivar_mask, id_ivar_pf_cache;
static ID id_orig_pf_vfk, id_orig_pf_filter_param;

static inline int rubun_pf_key_matches_regexps(VALUE self, VALUE regexps, VALUE key_str) {
    static RubunIvarCache ivc_pfc = RUBUN_IVAR_CACHE_INIT;
    VALUE cache = rubun_ivar_get_ic(&ivc_pfc, self, id_ivar_pf_cache);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(cache))) {
        VALUE hit = rb_hash_lookup2(cache, key_str, Qundef);
        if (RUBUN_LIKELY(hit != Qundef)) return RTEST(hit);
    } else {
        cache = rb_hash_new();
        rubun_ivar_set_ic(&ivc_pfc, self, id_ivar_pf_cache, cache);
    }
    int matched = 0;
    long n = RARRAY_LEN(regexps);
    for (long i = 0; i < n; i++) {
        VALUE re = RARRAY_AREF(regexps, i);
        if (RTEST(rb_funcallv(re, rubun_id_match_p, 1, &key_str))) { matched = 1; break; }
    }
    if (RHASH_SIZE(cache) < 512) {
        VALUE fk = OBJ_FROZEN(key_str) ? key_str : rb_str_new_frozen(key_str);
        rb_hash_aset(cache, fk, matched ? Qtrue : Qfalse);
    }
    return matched;
}

static inline VALUE rubun_pf_vfk_fast(VALUE self, VALUE key, VALUE value, VALUE full_parent_key, VALUE orig_params) {
    static RubunIvarCache ivc_deep   = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_res    = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_blocks = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_mask   = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_UNLIKELY(!NIL_P(full_parent_key))) return Qundef;
    VALUE deep = rubun_ivar_get_ic(&ivc_deep, self, id_ivar_deep_regexps);
    if (RUBUN_UNLIKELY(RTEST(deep))) return Qundef;
    VALUE regexps = rubun_ivar_get_ic(&ivc_res, self, id_ivar_regexps);
    if (RUBUN_UNLIKELY(!RB_TYPE_P(regexps, T_ARRAY))) return Qundef;

    VALUE ks = RUBUN_EXACT_STR_P(key) ? key : (SYMBOL_P(key) ? rb_sym2str(key) : Qnil);
    if (RUBUN_UNLIKELY(NIL_P(ks))) return Qundef;

    if (RARRAY_LEN(regexps) > 0 && rubun_pf_key_matches_regexps(self, regexps, ks)) {
        return rubun_ivar_get_ic(&ivc_mask, self, id_ivar_mask);
    }
    if (!RB_SPECIAL_CONST_P(value)) {
        if (RB_TYPE_P(value, T_HASH) || RB_TYPE_P(value, T_ARRAY) ||
            rb_obj_is_kind_of(value, rb_cHash) || rb_obj_is_kind_of(value, rb_cArray)) {
            return Qundef;
        }
    }
    VALUE blocks = rubun_ivar_get_ic(&ivc_blocks, self, id_ivar_blocks);
    if (NIL_P(blocks)) return value;
    if (RUBUN_LIKELY(RB_TYPE_P(blocks, T_ARRAY))) {
        VALUE dk = RUBUN_EXACT_STR_P(key) ? rb_str_dup(key) : key; /* Symbol is not duplicable */
        VALUE dv = value;
        if (RUBUN_EXACT_STR_P(value)) {
            dv = rb_str_dup(value);
        } else if (!(NIL_P(value) || value == Qfalse || value == Qtrue || FIXNUM_P(value) ||
                     RB_FLOAT_TYPE_P(value) || SYMBOL_P(value))) {
            return Qundef; /* defer custom duplicable? objects to Ruby */
        }
        long bn = RARRAY_LEN(blocks);
        for (long i = 0; i < bn; i++) {
            VALUE b = RARRAY_AREF(blocks, i);
            if (RUBUN_LIKELY(rb_obj_is_proc(b))) {
                if (rb_proc_arity(b) == 2) {
                    VALUE a2[2] = { dk, dv };
                    rb_proc_call_with_block(b, 2, a2, Qnil);
                } else {
                    VALUE a3[3] = { dk, dv, orig_params };
                    rb_proc_call_with_block(b, 3, a3, Qnil);
                }
            } else {
                VALUE a2[2] = { dk, dv };
                rb_funcallv(b, rubun_id_call, 2, a2);
            }
        }
        return dv;
    }
    return Qundef;
}

static VALUE rubun_pf_filter_param(VALUE self, VALUE key, VALUE value) {
    static RubunIvarCache ivc_nf = RUBUN_IVAR_CACHE_INIT;
    if (RTEST(rubun_ivar_get_ic(&ivc_nf, self, id_ivar_no_filters))) return value;
    VALUE r = rubun_pf_vfk_fast(self, key, value, Qnil, Qnil);
    if (RUBUN_LIKELY(r != Qundef)) return r;
    VALUE a2[2] = { key, value };
    return rb_funcallv(self, id_orig_pf_filter_param, 2, a2);
}

static VALUE rubun_pf_value_for_key(int argc, VALUE *argv, VALUE self) {
    if (RUBUN_LIKELY(argc >= 2 && argc <= 4)) {
        VALUE fpk = (argc >= 3) ? argv[2] : Qnil;
        VALUE op  = (argc >= 4) ? argv[3] : Qnil;
        VALUE r = rubun_pf_vfk_fast(self, argv[0], argv[1], fpk, op);
        if (RUBUN_LIKELY(r != Qundef)) return r;
    }
    return rb_funcallv(self, id_orig_pf_vfk, argc, argv);
}

/* ── Rank #9b: ActiveRecord Schema, SQLite3::Quoting, & Connection Fast Paths ── */
static ID id_ivar_columns_hash, id_orig_ms_col_for_attr, id_orig_ar_col_for_attr;
static ID id_orig_sqlite_type_cast, id_orig_ar_conn_stack, id_orig_ar_conn_handler;
static VALUE rubun_sym_ar_conn_stack = Qnil, rubun_sym_ar_conn_handler = Qnil;
static ID id_default_conn_handler_m;

static VALUE rubun_ms_col_for_attr(VALUE self, VALUE name) {
    VALUE s = RUBUN_EXACT_STR_P(name) ? name : (SYMBOL_P(name) ? rb_sym2str(name) : Qnil);
    if (RUBUN_LIKELY(!NIL_P(s))) {
        VALUE ch = rb_attr_get(self, id_ivar_columns_hash);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(ch))) {
            VALUE col = rb_hash_lookup2(ch, s, Qundef);
            if (RUBUN_LIKELY(col != Qundef)) return col;
        }
    }
    return rb_funcallv(self, id_orig_ms_col_for_attr, 1, &name);
}

static VALUE rubun_ar_col_for_attr(VALUE self, VALUE name) {
    VALUE s = RUBUN_EXACT_STR_P(name) ? name : (SYMBOL_P(name) ? rb_sym2str(name) : Qnil);
    if (RUBUN_LIKELY(!NIL_P(s))) {
        VALUE ch = rb_attr_get(rb_obj_class(self), id_ivar_columns_hash);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(ch))) {
            VALUE col = rb_hash_lookup2(ch, s, Qundef);
            if (RUBUN_LIKELY(col != Qundef)) return col;
        }
    }
    return rb_funcallv(self, id_orig_ar_col_for_attr, 1, &name);
}

static VALUE rubun_sqlite_type_cast(VALUE self, VALUE val) {
    if (NIL_P(val) || FIXNUM_P(val) || RB_FLOAT_TYPE_P(val)) return val;
    if (val == Qtrue)  return INT2FIX(1);
    if (val == Qfalse) return INT2FIX(0);
    if (RUBUN_EXACT_STR_P(val)) {
        if (RUBUN_LIKELY(rb_enc_get_index(val) != rb_ascii8bit_encindex())) return val;
    } else if (SYMBOL_P(val)) {
        return rb_sym2str(val);
    }
    return rb_funcallv(self, id_orig_sqlite_type_cast, 1, &val);
}

static VALUE rubun_ar_connected_to_stack(VALUE self) {
    if (RUBUN_LIKELY(!NIL_P(rubun_mIES))) {
        VALUE v = rubun_ies_aref(rubun_mIES, rubun_sym_ar_conn_stack);
        if (RUBUN_LIKELY(RTEST(v))) return v;
    }
    return rb_funcallv(self, id_orig_ar_conn_stack, 0, NULL);
}

static VALUE rubun_ar_connection_handler(VALUE self) {
    if (RUBUN_LIKELY(!NIL_P(rubun_mIES))) {
        VALUE v = rubun_ies_aref(rubun_mIES, rubun_sym_ar_conn_handler);
        if (RUBUN_UNLIKELY(RTEST(v))) return v;
    }
    return rb_funcallv(self, id_default_conn_handler_m, 0, NULL);
}

/* ── Wave C: Native C ActiveModel::Attribute Core, AttributeRegistration, SQLite Quoting, LogSubscriber, ScopeRegistry, Fanout ── */
static ID id_ivar_type, id_ivar_vfd, id_ivar_attribute_types, id_ivar_inspection_filter;
static ID id_ivar_groups_for, id_ivar_listeners;
static ID id_attribute_aliases_m, id_logger_m;
static ID id_orig_attr_from_db, id_orig_attr_with_vfd, id_orig_attr_vfd, id_orig_attr_orig_val;
static ID id_orig_attr_orig_vfd, id_orig_attr_changed_in_place, id_orig_attr_fdb_forgetting;
static ID id_orig_mt_change_to_attr, id_orig_am_attr_types, id_orig_am_resolve_attr, id_orig_am_type_for_attr, id_orig_ar_type_for_attr;
static ID id_orig_sqlite_qcn, id_orig_sqlite_qtn, id_orig_ls_filter, id_orig_scope_reg_inst;
static ID id_orig_fanout_groups_for, id_orig_fanout_build_handle, id_orig_bg_each;
VALUE rubun_cARBase = Qnil;
static VALUE rubun_cParamFilter = Qnil, rubun_cFanoutNullHandle = Qnil;
static VALUE rubun_sqlite_qcn_map = Qnil, rubun_sqlite_qtn_map = Qnil;
static VALUE rubun_sym_ar_scope_reg = Qnil;

static inline VALUE rubun_attr_alloc_from_db(VALUE name, VALUE vbtc, VALUE type, VALUE val_opt, int has_val) {
    VALUE obj = rb_obj_alloc(rubun_cAttrFromDB);
    rb_ivar_set(obj, id_ivar_name, name);
    rb_ivar_set(obj, id_ivar_vbtc, vbtc);
    rb_ivar_set(obj, id_ivar_type, type);
    rb_ivar_set(obj, id_ivar_orig_attr, Qnil);
    if (has_val && !NIL_P(val_opt)) {
        rb_ivar_set(obj, id_ivar_value, val_opt);
    }
    return obj;
}

static VALUE rubun_attr_from_database(int argc, VALUE *argv, VALUE self) {
    if (RUBUN_LIKELY((argc == 3 || argc == 4) && !NIL_P(rubun_cAttrFromDB))) {
        return rubun_attr_alloc_from_db(argv[0], argv[1], argv[2], (argc == 4) ? argv[3] : Qnil, argc == 4);
    }
    return rb_funcallv(self, id_orig_attr_from_db, argc, argv);
}

static VALUE rubun_attr_with_vfd(VALUE self, VALUE val) {
    static RubunIvarCache ivc_name = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_type = RUBUN_IVAR_CACHE_INIT;
    VALUE k = RBASIC_CLASS(self);
    if (RUBUN_LIKELY((k == rubun_cAttrFromDB || k == rubun_cAttrFromUser || k == rubun_cAttrWithCast) && !NIL_P(rubun_cAttrFromDB))) {
        VALUE name = rubun_ivar_get_ic(&ivc_name, self, id_ivar_name);
        VALUE type = rubun_ivar_get_ic(&ivc_type, self, id_ivar_type);
        return rubun_attr_alloc_from_db(name, val, type, Qnil, 0);
    }
    return rb_funcallv(self, id_orig_attr_with_vfd, 1, &val);
}

static VALUE rubun_attr_from_db_type_cast(VALUE self, VALUE val) {
    static RubunIvarCache ivc_type = RUBUN_IVAR_CACHE_INIT;
    VALUE type = rubun_ivar_get_ic(&ivc_type, self, id_ivar_type);
    return rubun_fast_deserialize_val(type, val);
}

static VALUE rubun_attr_initialized_p(VALUE self) { (void)self; return Qtrue; }
static VALUE rubun_attr_came_from_user_p(VALUE self) { (void)self; return Qfalse; }
static VALUE rubun_attr_has_been_read_p(VALUE self) {
    static RubunIvarCache ivc_val = RUBUN_IVAR_CACHE_INIT;
    return rubun_ivar_defined_ic(&ivc_val, self, id_ivar_value);
}

static inline int rubun_type_is_immutable_scalar(VALUE type) {
    if (RB_SPECIAL_CONST_P(type)) return 0;
    VALUE tc = RBASIC_CLASS(type);
    return (tc == rubun_cTypeInteger || tc == rubun_cARTypeInteger ||
            tc == rubun_cTypeImmutableString || tc == rubun_cTypeBoolean || tc == rubun_cTypeValue);
}

static inline VALUE rubun_attr_changed_in_place_fast(VALUE self) {
    static RubunIvarCache ivc_val  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_type = RUBUN_IVAR_CACHE_INIT;
    if (!RTEST(rubun_ivar_defined_ic(&ivc_val, self, id_ivar_value))) return Qfalse;
    VALUE type = rubun_ivar_get_ic(&ivc_type, self, id_ivar_type);
    if (RUBUN_LIKELY(rubun_type_is_immutable_scalar(type))) return Qfalse;
    if (!RB_SPECIAL_CONST_P(type) && RBASIC_CLASS(type) == rubun_cTypeString) {
        VALUE v = rubun_ivar_get_ic(&ivc_val, self, id_ivar_value);
        if (NIL_P(v) || FIXNUM_P(v) || v == Qtrue || v == Qfalse || SYMBOL_P(v)) return Qfalse;
    }
    return Qundef;
}

static VALUE rubun_attr_changed_in_place_p(VALUE self) {
    VALUE r = rubun_attr_changed_in_place_fast(self);
    if (RUBUN_LIKELY(r != Qundef)) return r;
    return rb_funcallv(self, id_orig_attr_changed_in_place, 0, NULL);
}

static VALUE rubun_attr_value_for_database(VALUE self) {
    static RubunIvarCache ivc_vfd  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_type = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_val  = RUBUN_IVAR_CACHE_INIT;
    VALUE k = RBASIC_CLASS(self);
    if (RUBUN_LIKELY(k == rubun_cAttrFromDB || k == rubun_cAttrFromUser || k == rubun_cAttrWithCast)) {
        VALUE type = rubun_ivar_get_ic(&ivc_type, self, id_ivar_type);
        if (RTEST(rubun_ivar_defined_ic(&ivc_vfd, self, id_ivar_vfd))) {
            if (RUBUN_LIKELY(k == rubun_cAttrWithCast || rubun_type_is_immutable_scalar(type))) {
                return rubun_ivar_get_ic(&ivc_vfd, self, id_ivar_vfd);
            }
            VALUE v = rubun_ivar_get_ic(&ivc_val, self, id_ivar_value);
            VALUE vfd = rubun_ivar_get_ic(&ivc_vfd, self, id_ivar_vfd);
            if (!RB_SPECIAL_CONST_P(type) && RBASIC_CLASS(type) == rubun_cTypeString &&
                RUBUN_EXACT_STR_P(vfd) && RUBUN_EXACT_STR_P(v) && rb_str_equal(vfd, v) == Qtrue) {
                return vfd;
            }
            return rb_funcallv(self, id_orig_attr_vfd, 0, NULL);
        }
        VALUE val = rubun_attr_value(self);
        VALUE vfd;
        if (k == rubun_cAttrFromUser && !NIL_P(rubun_mSCV)) {
            vfd = rubun_scv_serialize(rubun_mSCV, type, val);
        } else if (!RB_SPECIAL_CONST_P(type) &&
                   (RBASIC_CLASS(type) == rubun_cTypeValue ||
                    ((RBASIC_CLASS(type) == rubun_cTypeImmutableString || RBASIC_CLASS(type) == rubun_cTypeString) &&
                     (NIL_P(val) || RUBUN_EXACT_STR_P(val))))) {
            vfd = val;
        } else {
            vfd = rb_funcallv(type, id_serialize_m, 1, &val);
        }
        rubun_ivar_set_ic(&ivc_vfd, self, id_ivar_vfd, vfd);
        return vfd;
    }
    return rb_funcallv(self, id_orig_attr_vfd, 0, NULL);
}

static VALUE rubun_attr_original_value(VALUE self) {
    static RubunIvarCache ivc_oa   = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_vbtc = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_type = RUBUN_IVAR_CACHE_INIT;
    VALUE cur = self;
    for (int depth = 0; depth < 8; depth++) {
        VALUE k = RBASIC_CLASS(cur);
        if (RUBUN_UNLIKELY(k != rubun_cAttrFromDB && k != rubun_cAttrFromUser && k != rubun_cAttrWithCast)) {
            return (cur == self) ? rb_funcallv(self, id_orig_attr_orig_val, 0, NULL)
                                 : rb_funcallv(cur, rb_intern("original_value"), 0, NULL);
        }
        VALUE oa = rubun_ivar_get_ic(&ivc_oa, cur, id_ivar_orig_attr);
        if (!RTEST(oa)) {
            VALUE vbtc = rubun_ivar_get_ic(&ivc_vbtc, cur, id_ivar_vbtc);
            if (k == rubun_cAttrFromDB) {
                VALUE type = rubun_ivar_get_ic(&ivc_type, cur, id_ivar_type);
                return rubun_fast_deserialize_val(type, vbtc);
            }
            if (k == rubun_cAttrWithCast) return vbtc;
            return rb_funcallv(cur, id_orig_attr_orig_val, 0, NULL);
        }
        cur = oa;
    }
    return rb_funcallv(self, id_orig_attr_orig_val, 0, NULL);
}

static VALUE rubun_attr_orig_vfd(VALUE self) {
    static RubunIvarCache ivc_oa   = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_vbtc = RUBUN_IVAR_CACHE_INIT;
    VALUE cur = self;
    for (int depth = 0; depth < 8; depth++) {
        VALUE k = RBASIC_CLASS(cur);
        if (RUBUN_UNLIKELY(k != rubun_cAttrFromDB && k != rubun_cAttrFromUser && k != rubun_cAttrWithCast)) {
            break;
        }
        VALUE oa = rubun_ivar_get_ic(&ivc_oa, cur, id_ivar_orig_attr);
        if (!RTEST(oa)) {
            if (RUBUN_LIKELY(k == rubun_cAttrFromDB)) {
                return rubun_ivar_get_ic(&ivc_vbtc, cur, id_ivar_vbtc);
            }
            break;
        }
        cur = oa;
    }
    return rb_funcallv(self, id_orig_attr_orig_vfd, 0, NULL);
}

static VALUE rubun_attr_fdb_forgetting(VALUE self) {
    static RubunIvarCache ivc_vfd  = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_name = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_vbtc = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_type = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(RBASIC_CLASS(self) == rubun_cAttrFromDB && !NIL_P(rubun_cAttrFromDB))) {
        if (!RTEST(rubun_ivar_defined_ic(&ivc_vfd, self, id_ivar_vfd)) &&
            rubun_attr_changed_in_place_fast(self) == Qfalse) {
            VALUE name = rubun_ivar_get_ic(&ivc_name, self, id_ivar_name);
            VALUE vbtc = rubun_ivar_get_ic(&ivc_vbtc, self, id_ivar_vbtc);
            VALUE type = rubun_ivar_get_ic(&ivc_type, self, id_ivar_type);
            return rubun_attr_alloc_from_db(name, vbtc, type, Qnil, 0);
        }
    }
    return rb_funcallv(self, id_orig_attr_fdb_forgetting, 0, NULL);
}

static VALUE rubun_mt_change_to_attr(VALUE self, VALUE attr_name) {
    if (RUBUN_LIKELY(rubun_mt_changed_fast1(self, attr_name) == Qfalse)) {
        return Qnil;
    }
    return rb_funcallv(self, id_orig_mt_change_to_attr, 1, &attr_name);
}

/* Native C ActiveModel::AttributeRegistration::ClassMethods#{attribute_types,type_for_attribute} & AttributeMethods#resolve_attribute_name */
static VALUE rubun_am_attribute_types(VALUE self) {
    VALUE v = rb_attr_get(self, id_ivar_attribute_types);
    if (RUBUN_LIKELY(RTEST(v))) return v;
    return rb_funcallv(self, id_orig_am_attr_types, 0, NULL);
}

static inline VALUE rubun_resolve_attr_name_fast(VALUE klass, VALUE name) {
    static RubunIC ic_aa = RUBUN_IC_INIT;
    VALUE s = RUBUN_EXACT_STR_P(name) ? name : (SYMBOL_P(name) ? rb_sym2str(name) : Qundef);
    if (RUBUN_UNLIKELY(s == Qundef)) return Qundef;
    VALUE aliases = rubun_ic_call0(&ic_aa, klass, id_attribute_aliases_m);
    if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(aliases))) {
        if (RUBUN_LIKELY(RHASH_EMPTY_P(aliases))) return s;
        VALUE mapped = rb_hash_lookup2(aliases, s, Qundef);
        return (mapped != Qundef) ? mapped : s;
    }
    return Qundef;
}

static VALUE rubun_am_resolve_attr_name(VALUE self, VALUE name) {
    VALUE r = rubun_resolve_attr_name_fast(self, name);
    if (RUBUN_LIKELY(r != Qundef)) return r;
    return rb_funcallv(self, id_orig_am_resolve_attr, 1, &name);
}

static VALUE rubun_am_type_for_attr(VALUE self, VALUE name) {
    if (RUBUN_LIKELY(!rb_block_given_p())) {
        VALUE rname = rubun_resolve_attr_name_fast(self, name);
        if (RUBUN_LIKELY(rname != Qundef)) {
            VALUE at = rb_attr_get(self, id_ivar_attribute_types);
            if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(at))) {
                return rb_hash_aref(at, rname);
            }
        }
    }
    return rb_funcall_passing_block(self, id_orig_am_type_for_attr, 1, &name);
}

static VALUE rubun_am_type_for_attr_nb(VALUE self, VALUE name) {
    VALUE rname = rubun_resolve_attr_name_fast(self, name);
    if (RUBUN_LIKELY(rname != Qundef)) {
        VALUE at = rb_attr_get(self, id_ivar_attribute_types);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(at))) {
            return rb_hash_aref(at, rname);
        }
    }
    return rb_funcallv(self, id_orig_am_type_for_attr, 1, &name);
}

static VALUE rubun_ar_type_for_attr(VALUE self, VALUE name) {
    if (RUBUN_LIKELY(!rb_block_given_p())) {
        VALUE klass = rb_obj_class(self);
        VALUE rname = rubun_resolve_attr_name_fast(klass, name);
        if (RUBUN_LIKELY(rname != Qundef)) {
            VALUE at = rb_attr_get(klass, id_ivar_attribute_types);
            if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(at))) {
                return rb_hash_aref(at, rname);
            }
        }
    }
    return rb_funcall_passing_block(self, id_orig_ar_type_for_attr, 1, &name);
}

static VALUE rubun_ar_type_for_attr_nb(VALUE self, VALUE name) {
    VALUE klass = rb_obj_class(self);
    VALUE rname = rubun_resolve_attr_name_fast(klass, name);
    if (RUBUN_LIKELY(rname != Qundef)) {
        VALUE at = rb_attr_get(klass, id_ivar_attribute_types);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(at))) {
            return rb_hash_aref(at, rname);
        }
    }
    return rb_funcallv(self, id_orig_ar_type_for_attr, 1, &name);
}

/* Native C SQLite3::Quoting#quote_column_name & #quote_table_name (1.2M+ calls!) */
static VALUE rubun_sqlite_quote_col_cls(VALUE self, VALUE name) {
    static RubunIvarCache ivc_back = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(!NIL_P(rubun_sqlite_qcn_map))) {
        VALUE back = rubun_ivar_get_ic(&ivc_back, rubun_sqlite_qcn_map, id_ivar_backend);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(back))) {
            VALUE v = rb_hash_lookup2(back, name, Qundef);
            if (RUBUN_LIKELY(v != Qundef)) return v;
        }
    }
    return rb_funcallv(self, id_orig_sqlite_qcn, 1, &name);
}

static VALUE rubun_sqlite_quote_col_inst(VALUE self, VALUE name) {
    static RubunIvarCache ivc_back = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(!NIL_P(rubun_sqlite_qcn_map))) {
        VALUE back = rubun_ivar_get_ic(&ivc_back, rubun_sqlite_qcn_map, id_ivar_backend);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(back))) {
            VALUE v = rb_hash_lookup2(back, name, Qundef);
            if (RUBUN_LIKELY(v != Qundef)) return v;
        }
    }
    return rb_funcallv(rb_obj_class(self), id_orig_sqlite_qcn, 1, &name);
}

static VALUE rubun_sqlite_quote_tbl_cls(VALUE self, VALUE name) {
    static RubunIvarCache ivc_back = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(!NIL_P(rubun_sqlite_qtn_map))) {
        VALUE back = rubun_ivar_get_ic(&ivc_back, rubun_sqlite_qtn_map, id_ivar_backend);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(back))) {
            VALUE v = rb_hash_lookup2(back, name, Qundef);
            if (RUBUN_LIKELY(v != Qundef)) return v;
        }
    }
    return rb_funcallv(self, id_orig_sqlite_qtn, 1, &name);
}

static VALUE rubun_sqlite_quote_tbl_inst(VALUE self, VALUE name) {
    static RubunIvarCache ivc_back = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(!NIL_P(rubun_sqlite_qtn_map))) {
        VALUE back = rubun_ivar_get_ic(&ivc_back, rubun_sqlite_qtn_map, id_ivar_backend);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(back))) {
            VALUE v = rb_hash_lookup2(back, name, Qundef);
            if (RUBUN_LIKELY(v != Qundef)) return v;
        }
    }
    return rb_funcallv(rb_obj_class(self), id_orig_sqlite_qtn, 1, &name);
}

/* Native C ActiveRecord::LogSubscriber#{logger,filter} & ActiveRecord::Scoping::ScopeRegistry.instance */
static VALUE rubun_ls_logger(VALUE self) {
    (void)self;
    static RubunIC ic_lg = RUBUN_IC_INIT;
    return rubun_ic_call0(&ic_lg, rubun_cARBase, id_logger_m);
}

static VALUE rubun_ls_filter(VALUE self, VALUE name, VALUE value) {
    if (RUBUN_LIKELY(!NIL_P(rubun_cARBase) && !NIL_P(rubun_cParamFilter))) {
        VALUE flt = rb_attr_get(rubun_cARBase, id_ivar_inspection_filter);
        if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(flt) && RBASIC_CLASS(flt) == rubun_cParamFilter)) {
            return rubun_pf_filter_param(flt, name, value);
        }
    }
    VALUE a2[2] = { name, value };
    return rb_funcallv(self, id_orig_ls_filter, 2, a2);
}

static VALUE rubun_scope_reg_instance(VALUE self) {
    if (RUBUN_LIKELY(!NIL_P(rubun_mIES))) {
        VALUE v = rubun_ies_aref(rubun_mIES, rubun_sym_ar_scope_reg);
        if (RUBUN_LIKELY(RTEST(v))) return v;
    }
    return rb_funcallv(self, id_orig_scope_reg_inst, 0, NULL);
}

/* Native C ActiveSupport::Notifications::Fanout#{groups_for,build_handle} & BaseGroup#each */
static inline VALUE rubun_fanout_groups_for_fast(VALUE self, VALUE name) {
    static RubunIvarCache ivc_gf   = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_back = RUBUN_IVAR_CACHE_INIT;
    VALUE gf = rubun_ivar_get_ic(&ivc_gf, self, id_ivar_groups_for);
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(gf))) {
        VALUE back = rubun_ivar_get_ic(&ivc_back, gf, id_ivar_backend);
        if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(back))) {
            VALUE pair = rb_hash_lookup2(back, name, Qundef);
            if (RUBUN_LIKELY(RB_TYPE_P(pair, T_ARRAY) && RARRAY_LEN(pair) == 2)) {
                VALUE sg = RARRAY_AREF(pair, 0);
                VALUE gs = RARRAY_AREF(pair, 1);
                if (RUBUN_LIKELY(RUBUN_EXACT_HASH_P(sg) && RHASH_EMPTY_P(sg))) {
                    return gs;
                }
            }
        }
    }
    return Qundef;
}

static VALUE rubun_fanout_groups_for(VALUE self, VALUE name) {
    VALUE g = rubun_fanout_groups_for_fast(self, name);
    if (RUBUN_LIKELY(g != Qundef)) return g;
    return rb_funcallv(self, id_orig_fanout_groups_for, 1, &name);
}

static VALUE rubun_fanout_build_handle(VALUE self, VALUE name, VALUE id, VALUE payload) {
    VALUE g = rubun_fanout_groups_for_fast(self, name);
    if (RUBUN_LIKELY(g != Qundef && RUBUN_EXACT_HASH_P(g) && RHASH_EMPTY_P(g) && !NIL_P(rubun_cFanoutNullHandle))) {
        return rubun_cFanoutNullHandle;
    }
    VALUE a3[3] = { name, id, payload };
    return rb_funcallv(self, id_orig_fanout_build_handle, 3, a3);
}

static VALUE rubun_fanout_bg_each(VALUE self) {
    static RubunIvarCache ivc_ls = RUBUN_IVAR_CACHE_INIT;
    VALUE ls = rubun_ivar_get_ic(&ivc_ls, self, id_ivar_listeners);
    if (RUBUN_LIKELY(RB_TYPE_P(ls, T_ARRAY) && rb_block_given_p())) {
        return rubun_fanout_iterate(self, ls);
    }
    return rb_funcall_passing_block(self, id_orig_bg_each, 0, NULL);
}

/* ── Rank #10: DelegateClass#__getobj__, Atomic C ThreadMonitor#synchronize, TimeWithZone Predicates ── */
static ID id_ivar_sd_obj, id_ivar_dc_obj, id_ivar_owner, id_ivar_count, id_ivar_mutex;
static ID id_ivar_time, id_to_str_m, id_orig_twz_respond_to_p;

static VALUE rubun_sd_getobj(VALUE self) {
    static RubunIvarCache ivc_sd = RUBUN_IVAR_CACHE_INIT;
    return rubun_ivar_get_ic(&ivc_sd, self, id_ivar_sd_obj);
}

static VALUE rubun_dc_getobj(VALUE self) {
    static RubunIvarCache ivc_dc = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(RTEST(rubun_ivar_defined_ic(&ivc_dc, self, id_ivar_dc_obj)))) {
        return rubun_ivar_get_ic(&ivc_dc, self, id_ivar_dc_obj);
    }
    if (rb_block_given_p()) return rb_yield_values(0);
    rb_raise(rb_eArgError, "not delegated");
    return Qnil;
}

static VALUE rubun_dc_getobj_nb(VALUE self) {
    static RubunIvarCache ivc_dc = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(RTEST(rubun_ivar_defined_ic(&ivc_dc, self, id_ivar_dc_obj)))) {
        return rubun_ivar_get_ic(&ivc_dc, self, id_ivar_dc_obj);
    }
    rb_raise(rb_eArgError, "not delegated");
    return Qnil;
}

static VALUE rubun_install_dc_getobj_m(VALUE self, VALUE klass) {
    (void)self;
    if (!RB_TYPE_P(klass, T_CLASS)) return Qfalse;
    int prev = rubun_installing;
    rubun_installing = 1;
    rubun_define_rt_method(klass, "__getobj__", rubun_dc_getobj, 0, (void *)rubun_dc_getobj_nb, 0, 0, 0);
    rubun_installing = prev;
    return Qtrue;
}

/* Atomic C ActiveSupport::Concurrency::ThreadMonitor#synchronize (eliminates 83K Thread.handle_interrupt closures!) */
static VALUE rubun_tm_yield_body(VALUE arg) {
    (void)arg;
    return rb_yield_values(0);
}

static VALUE rubun_tm_exit_body(VALUE self) {
    static RubunIvarCache ivc_owner = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_count = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_mutex = RUBUN_IVAR_CACHE_INIT;
    VALUE cur = rb_thread_current();
    VALUE own = rubun_ivar_get_ic(&ivc_owner, self, id_ivar_owner);
    if (RUBUN_UNLIKELY(own != cur)) {
        rb_raise(rb_eThreadError, "current thread not owner");
    }
    long c = FIX2LONG(rubun_ivar_get_ic(&ivc_count, self, id_ivar_count)) - 1;
    rubun_ivar_set_ic(&ivc_count, self, id_ivar_count, LONG2FIX(c));
    if (RUBUN_LIKELY(c == 0)) {
        rubun_ivar_set_ic(&ivc_owner, self, id_ivar_owner, Qnil);
        VALUE mtx = rubun_ivar_get_ic(&ivc_mutex, self, id_ivar_mutex);
        rb_mutex_unlock(mtx);
    }
    return Qnil;
}

static VALUE rubun_tm_synchronize(VALUE self) {
    static RubunIvarCache ivc_owner = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_count = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_mutex = RUBUN_IVAR_CACHE_INIT;
    VALUE cur = rb_thread_current();
    VALUE own = rubun_ivar_get_ic(&ivc_owner, self, id_ivar_owner);
    if (own != cur) {
        VALUE mtx = rubun_ivar_get_ic(&ivc_mutex, self, id_ivar_mutex);
        rb_mutex_lock(mtx);
        rubun_ivar_set_ic(&ivc_owner, self, id_ivar_owner, cur);
        rubun_ivar_set_ic(&ivc_count, self, id_ivar_count, INT2FIX(1));
    } else {
        long c = FIX2LONG(rubun_ivar_get_ic(&ivc_count, self, id_ivar_count)) + 1;
        rubun_ivar_set_ic(&ivc_count, self, id_ivar_count, LONG2FIX(c));
    }
    return rb_ensure(rubun_tm_yield_body, Qnil, rubun_tm_exit_body, self);
}

/* Native C ActiveSupport::TimeWithZone#is_a?, #kind_of?, #respond_to? (133K+ calls!) */
static VALUE rubun_twz_is_a_p(VALUE self, VALUE klass) {
    return (klass == rb_cTime || rb_obj_is_kind_of(self, klass)) ? Qtrue : Qfalse;
}

static VALUE rubun_twz_respond_to_p(int argc, VALUE *argv, VALUE self) {
    static RubunIvarCache ivc_time = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(argc >= 1 && argc <= 2 && RBASIC_CLASS(self) == rubun_cTimeWithZone)) {
        VALUE sym = argv[0];
        ID id = SYMBOL_P(sym) ? SYM2ID(sym) : (RUBUN_EXACT_STR_P(sym) ? rb_check_id(&sym) : 0);
        if (id == id_to_str_m) return Qfalse;
        if (RUBUN_LIKELY(id != 0)) {
            int priv = (argc == 2 && RTEST(argv[1])) ? 1 : 0;
            if (rb_method_boundp(rubun_cTimeWithZone, id, !priv)) return Qtrue;
            VALUE t = rubun_ivar_get_ic(&ivc_time, self, id_ivar_time);
            if (RUBUN_LIKELY(!NIL_P(t) && RBASIC_CLASS(t) == rb_cTime)) {
                return rb_method_boundp(rb_cTime, id, !priv) ? Qtrue : Qfalse;
            }
        }
    }
    return rb_funcallv(self, id_orig_twz_respond_to_p, argc, argv);
}

/* ── Fast 2-Instruction C Slot Accelerator for ActiveSupport::ClassAttribute (4,000 slots + Public Fusion!) ── */
#define RUBUN_CA_MAX 4000
static VALUE rubun_ca_vals_ary   = Qnil;
static VALUE rubun_ca_owners_ary = Qnil;
static VALUE rubun_ca_names_ary  = Qnil;
static VALUE rubun_ca_ns_ary     = Qnil;
static int   rubun_ca_count      = 0;

static inline VALUE rubun_ca_set_slot(int idx, VALUE self, VALUE new_val) {
    VALUE owner = RARRAY_AREF(rubun_ca_owners_ary, idx);
    if (RUBUN_LIKELY(self == owner)) {
        rb_ary_store(rubun_ca_vals_ary, idx, new_val);
        return new_val;
    }
    VALUE args[4] = {
        self,
        RARRAY_AREF(rubun_ca_names_ary, idx),
        RARRAY_AREF(rubun_ca_ns_ary, idx),
        new_val
    };
    return rb_funcallv(rubun_mClassAttr, id_redefine_m, 4, args);
}

#define RUBUN_CA_G(N) static VALUE rubun_ca_g_##N(VALUE s) { (void)s; return RARRAY_AREF(rubun_ca_vals_ary, N); }
#define RUBUN_CA_S(N) static VALUE rubun_ca_s_##N(VALUE s, VALUE v) { return rubun_ca_set_slot(N, s, v); }
#define RUBUN_CA_P(N) RUBUN_CA_G(N) RUBUN_CA_S(N)

#define RUBUN_CA_P10(P) \
    RUBUN_CA_P(P##0) RUBUN_CA_P(P##1) RUBUN_CA_P(P##2) RUBUN_CA_P(P##3) RUBUN_CA_P(P##4) \
    RUBUN_CA_P(P##5) RUBUN_CA_P(P##6) RUBUN_CA_P(P##7) RUBUN_CA_P(P##8) RUBUN_CA_P(P##9)
#define RUBUN_CA_P100(P) \
    RUBUN_CA_P10(P##0) RUBUN_CA_P10(P##1) RUBUN_CA_P10(P##2) RUBUN_CA_P10(P##3) RUBUN_CA_P10(P##4) \
    RUBUN_CA_P10(P##5) RUBUN_CA_P10(P##6) RUBUN_CA_P10(P##7) RUBUN_CA_P10(P##8) RUBUN_CA_P10(P##9)
#define RUBUN_CA_P1000(P) \
    RUBUN_CA_P100(P##0) RUBUN_CA_P100(P##1) RUBUN_CA_P100(P##2) RUBUN_CA_P100(P##3) RUBUN_CA_P100(P##4) \
    RUBUN_CA_P100(P##5) RUBUN_CA_P100(P##6) RUBUN_CA_P100(P##7) RUBUN_CA_P100(P##8) RUBUN_CA_P100(P##9)

/* 0..3999 = 4,000 slots (>2x headroom over full eager-loaded Rails apps, fast compile & tight L1i!) */
RUBUN_CA_P(0) RUBUN_CA_P(1) RUBUN_CA_P(2) RUBUN_CA_P(3) RUBUN_CA_P(4)
RUBUN_CA_P(5) RUBUN_CA_P(6) RUBUN_CA_P(7) RUBUN_CA_P(8) RUBUN_CA_P(9)
RUBUN_CA_P10(1) RUBUN_CA_P10(2) RUBUN_CA_P10(3) RUBUN_CA_P10(4) RUBUN_CA_P10(5)
RUBUN_CA_P10(6) RUBUN_CA_P10(7) RUBUN_CA_P10(8) RUBUN_CA_P10(9)
RUBUN_CA_P100(1) RUBUN_CA_P100(2) RUBUN_CA_P100(3) RUBUN_CA_P100(4) RUBUN_CA_P100(5)
RUBUN_CA_P100(6) RUBUN_CA_P100(7) RUBUN_CA_P100(8) RUBUN_CA_P100(9)
RUBUN_CA_P1000(1) RUBUN_CA_P1000(2) RUBUN_CA_P1000(3)

#define RUBUN_CA_GN(N) rubun_ca_g_##N,
#define RUBUN_CA_SN(N) rubun_ca_s_##N,
#define RUBUN_CA_G10(P) \
    RUBUN_CA_GN(P##0) RUBUN_CA_GN(P##1) RUBUN_CA_GN(P##2) RUBUN_CA_GN(P##3) RUBUN_CA_GN(P##4) \
    RUBUN_CA_GN(P##5) RUBUN_CA_GN(P##6) RUBUN_CA_GN(P##7) RUBUN_CA_GN(P##8) RUBUN_CA_GN(P##9)
#define RUBUN_CA_G100(P) \
    RUBUN_CA_G10(P##0) RUBUN_CA_G10(P##1) RUBUN_CA_G10(P##2) RUBUN_CA_G10(P##3) RUBUN_CA_G10(P##4) \
    RUBUN_CA_G10(P##5) RUBUN_CA_G10(P##6) RUBUN_CA_G10(P##7) RUBUN_CA_G10(P##8) RUBUN_CA_G10(P##9)
#define RUBUN_CA_G1000(P) \
    RUBUN_CA_G100(P##0) RUBUN_CA_G100(P##1) RUBUN_CA_G100(P##2) RUBUN_CA_G100(P##3) RUBUN_CA_G100(P##4) \
    RUBUN_CA_G100(P##5) RUBUN_CA_G100(P##6) RUBUN_CA_G100(P##7) RUBUN_CA_G100(P##8) RUBUN_CA_G100(P##9)
#define RUBUN_CA_S10(P) \
    RUBUN_CA_SN(P##0) RUBUN_CA_SN(P##1) RUBUN_CA_SN(P##2) RUBUN_CA_SN(P##3) RUBUN_CA_SN(P##4) \
    RUBUN_CA_SN(P##5) RUBUN_CA_SN(P##6) RUBUN_CA_SN(P##7) RUBUN_CA_SN(P##8) RUBUN_CA_SN(P##9)
#define RUBUN_CA_S100(P) \
    RUBUN_CA_S10(P##0) RUBUN_CA_S10(P##1) RUBUN_CA_S10(P##2) RUBUN_CA_S10(P##3) RUBUN_CA_S10(P##4) \
    RUBUN_CA_S10(P##5) RUBUN_CA_S10(P##6) RUBUN_CA_S10(P##7) RUBUN_CA_S10(P##8) RUBUN_CA_S10(P##9)
#define RUBUN_CA_S1000(P) \
    RUBUN_CA_S100(P##0) RUBUN_CA_S100(P##1) RUBUN_CA_S100(P##2) RUBUN_CA_S100(P##3) RUBUN_CA_S100(P##4) \
    RUBUN_CA_S100(P##5) RUBUN_CA_S100(P##6) RUBUN_CA_S100(P##7) RUBUN_CA_S100(P##8) RUBUN_CA_S100(P##9)

typedef VALUE (*rubun_ca_get_fn)(VALUE);
typedef VALUE (*rubun_ca_set_fn)(VALUE, VALUE);

static const rubun_ca_get_fn rubun_ca_getters[RUBUN_CA_MAX] = {
    RUBUN_CA_GN(0) RUBUN_CA_GN(1) RUBUN_CA_GN(2) RUBUN_CA_GN(3) RUBUN_CA_GN(4)
    RUBUN_CA_GN(5) RUBUN_CA_GN(6) RUBUN_CA_GN(7) RUBUN_CA_GN(8) RUBUN_CA_GN(9)
    RUBUN_CA_G10(1) RUBUN_CA_G10(2) RUBUN_CA_G10(3) RUBUN_CA_G10(4) RUBUN_CA_G10(5)
    RUBUN_CA_G10(6) RUBUN_CA_G10(7) RUBUN_CA_G10(8) RUBUN_CA_G10(9)
    RUBUN_CA_G100(1) RUBUN_CA_G100(2) RUBUN_CA_G100(3) RUBUN_CA_G100(4) RUBUN_CA_G100(5)
    RUBUN_CA_G100(6) RUBUN_CA_G100(7) RUBUN_CA_G100(8) RUBUN_CA_G100(9)
    RUBUN_CA_G1000(1) RUBUN_CA_G1000(2) RUBUN_CA_G1000(3)
};

static const rubun_ca_set_fn rubun_ca_setters[RUBUN_CA_MAX] = {
    RUBUN_CA_SN(0) RUBUN_CA_SN(1) RUBUN_CA_SN(2) RUBUN_CA_SN(3) RUBUN_CA_SN(4)
    RUBUN_CA_SN(5) RUBUN_CA_SN(6) RUBUN_CA_SN(7) RUBUN_CA_SN(8) RUBUN_CA_SN(9)
    RUBUN_CA_S10(1) RUBUN_CA_S10(2) RUBUN_CA_S10(3) RUBUN_CA_S10(4) RUBUN_CA_S10(5)
    RUBUN_CA_S10(6) RUBUN_CA_S10(7) RUBUN_CA_S10(8) RUBUN_CA_S10(9)
    RUBUN_CA_S100(1) RUBUN_CA_S100(2) RUBUN_CA_S100(3) RUBUN_CA_S100(4) RUBUN_CA_S100(5)
    RUBUN_CA_S100(6) RUBUN_CA_S100(7) RUBUN_CA_S100(8) RUBUN_CA_S100(9)
    RUBUN_CA_S1000(1) RUBUN_CA_S1000(2) RUBUN_CA_S1000(3)
};

static VALUE rubun_install_fast_class_attr_m(int argc, VALUE *argv, VALUE self) {
    (void)self;
    if (argc < 4 || argc > 5) rb_raise(rb_eArgError, "expected 4..5 args");
    VALUE owner       = argv[0];
    VALUE name_sym    = argv[1];
    VALUE ns_name_sym = argv[2];
    VALUE val         = argv[3];
    int   pub_vis     = (argc >= 5 && FIXNUM_P(argv[4])) ? FIX2INT(argv[4]) : -1; /* -1=don't bind public, 0=pub, 1=priv, 2=prot */
    if (rubun_ca_count >= RUBUN_CA_MAX) return Qfalse;
    if (NIL_P(rubun_ca_vals_ary)) {
        rubun_ca_vals_ary   = rb_ary_new_capa(RUBUN_CA_MAX);
        rubun_ca_owners_ary = rb_ary_new_capa(RUBUN_CA_MAX);
        rubun_ca_names_ary  = rb_ary_new_capa(RUBUN_CA_MAX);
        rubun_ca_ns_ary     = rb_ary_new_capa(RUBUN_CA_MAX);
        rb_gc_register_mark_object(rubun_ca_vals_ary);
        rb_gc_register_mark_object(rubun_ca_owners_ary);
        rb_gc_register_mark_object(rubun_ca_names_ary);
        rb_gc_register_mark_object(rubun_ca_ns_ary);
    }
    int idx = rubun_ca_count++;
    rb_ary_store(rubun_ca_vals_ary,   idx, val);
    rb_ary_store(rubun_ca_owners_ary, idx, owner);
    rb_ary_store(rubun_ca_names_ary,  idx, name_sym);
    rb_ary_store(rubun_ca_ns_ary,     idx, ns_name_sym);

    VALUE scls = rb_singleton_class(owner);
    ID ns_id = SYM2ID(ns_name_sym);
    const char *ns_str = rb_id2name(ns_id);
    char setter_buf[256];
    snprintf(setter_buf, sizeof(setter_buf), "%s=", ns_str);

    int prev_inst = rubun_installing;
    rubun_installing = 1;
    rb_define_private_method(scls, ns_str,     rubun_ca_getters[idx], 0);
    rb_define_private_method(scls, setter_buf, rubun_ca_setters[idx], 1);
    rubun_id_epoch[rubun_id_epoch_bucket(ns_id)]++;
    if (pub_vis >= 0) {
        ID pub_id = SYM2ID(name_sym);
        const char *pub_str = rb_id2name(pub_id);
        if (pub_vis == 1) rb_define_private_method(scls, pub_str, rubun_ca_getters[idx], 0);
        else if (pub_vis == 2) rb_define_protected_method(scls, pub_str, rubun_ca_getters[idx], 0);
        else rb_define_method(scls, pub_str, rubun_ca_getters[idx], 0);
        /* Register public reader in mt_table with slot_id=-1 and bump per-ID epoch so RubunIC/mro_cache stay 100% coherent! */
        mt_put_ex(scls, pub_id, (void *)rubun_ca_getters[idx], 0, 0, -1, pub_vis, 0);
        aot_id_add(pub_id);
        rubun_id_epoch[rubun_id_epoch_bucket(pub_id)]++;
    }
    rubun_installing = prev_inst;
    return Qtrue;
}

static int rubun_fastpaths_pass_inited = 0;

static void rubun_install_hash_subclass_fastpaths(void) {
    static uint8_t done_oo = 0, done_ies = 0, done_ltsl = 0, done_evt = 0, done_cs = 0, done_sd = 0, done_eval = 0;
    rubun_installing = 1;
    if (!rubun_fastpaths_pass_inited) {
        rubun_fastpaths_pass_inited = 1;
        id_ivar_scope           = rb_intern("@scope");
        id_ivar_as_exec_state   = rb_intern("@active_support_execution_state");
        id_current_m            = rb_intern("current");
        id_ivar_attributes      = rb_intern("@attributes");
        id_ivar_value           = rb_intern("@value");
        id_ivar_local_level_key = rb_intern("@local_level_key");
        id_ivar_casted_values   = rb_intern("@casted_values");
        id_ivar_values          = rb_intern("@values");
        id_ivar_types           = rb_intern("@types");
        id_ivar_additional_types = rb_intern("@additional_types");
        id_ivar_column_indexes  = rb_intern("@column_indexes");
        id_ivar_row             = rb_intern("@row");
        id_ivar_primary_key     = rb_intern("@primary_key");
        id_deserialize_m        = rb_intern("deserialize");
        id_ivar_formatter       = rb_intern("@formatter");
        id_ivar_progname        = rb_intern("@progname");
        id_ivar_thread_key      = rb_intern("@thread_key");
        id_ivar_tags            = rb_intern("@tags");
        id_now_m                = rb_intern("now");
        id_ivar_dispatch        = rb_intern("@dispatch");
        id_ivar_str             = rb_intern("@str");
        id_ivar_bind_index      = rb_intern("@bind_index");
        id_ivar_binds           = rb_intern("@binds");
        id_ivar_left            = rb_intern("@left");
        id_ivar_right           = rb_intern("@right");
        id_ivar_scv_compat      = rb_intern("@serialize_cast_value_compatible");
        id_serialize_cast_value_m = rb_intern("serialize_cast_value");
        id_serialize_m          = rb_intern("serialize");
        id_ivar_no_filters      = rb_intern("@no_filters");
        id_ivar_regexps         = rb_intern("@regexps");
        id_ivar_deep_regexps    = rb_intern("@deep_regexps");
        id_ivar_blocks          = rb_intern("@blocks");
        id_ivar_mask            = rb_intern("@mask");
        id_ivar_pf_cache        = rb_intern("@_rubun_pf_cache");
        id_ivar_columns_hash    = rb_intern("@columns_hash");
        id_default_conn_handler_m = rb_intern("default_connection_handler");
        id_ivar_sd_obj          = rb_intern("@delegate_sd_obj");
        id_ivar_dc_obj          = rb_intern("@delegate_dc_obj");
        id_ivar_owner           = rb_intern("@owner");
        id_ivar_count           = rb_intern("@count");
        id_ivar_mutex           = rb_intern("@mutex");
        id_ivar_time            = rb_intern("@time");
        id_to_str_m             = rb_intern("to_str");
        rubun_sym_ar_conn_stack   = ID2SYM(rb_intern("active_record_connected_to_stack"));
        rubun_sym_ar_conn_handler = ID2SYM(rb_intern("active_record_connection_handler"));
        rubun_sym_ar_scope_reg    = ID2SYM(rb_intern("active_record_scope_registry"));
        id_ivar_type              = rb_intern("@type");
        id_ivar_vfd               = rb_intern("@value_for_database");
        id_ivar_attribute_types   = rb_intern("@attribute_types");
        id_ivar_inspection_filter = rb_intern("@inspection_filter");
        id_ivar_groups_for        = rb_intern("@groups_for");
        id_ivar_listeners         = rb_intern("@listeners");
        id_attribute_aliases_m    = rb_intern("attribute_aliases");
        id_logger_m               = rb_intern("logger");
    }

    ID id_as = rb_intern("ActiveSupport");
    if (rb_const_defined_at(rb_cObject, id_as) && NIL_P(rb_autoload_p(rb_cObject, id_as))) {
        VALUE mAS = rb_const_get_at(rb_cObject, id_as);
        if (RB_TYPE_P(mAS, T_MODULE)) {
            /* ActiveSupport::HashWithIndifferentAccess */
            ID id_hwia = rb_intern("HashWithIndifferentAccess");
            if (rb_const_defined_at(mAS, id_hwia) && NIL_P(rb_autoload_p(mAS, id_hwia))) {
                rubun_cHWIA = rb_const_get_at(mAS, id_hwia);
                id_orig_hwia_aref  = rb_intern("_rubun_orig_hwia_aref");
                id_orig_hwia_aset  = rb_intern("_rubun_orig_hwia_aset");
                id_orig_hwia_key_p = rb_intern("_rubun_orig_hwia_key_p");
                if (RB_TYPE_P(rubun_cHWIA, T_CLASS) && !rb_method_boundp(rubun_cHWIA, id_orig_hwia_aref, 0)) {
                    rb_alias(rubun_cHWIA, id_orig_hwia_aref, rubun_id_aref);
                    rb_alias(rubun_cHWIA, id_orig_hwia_aset, rubun_id_aset);
                    rb_alias(rubun_cHWIA, id_orig_hwia_key_p, rubun_id_key_p);
                    rubun_define_rt_method(rubun_cHWIA, "[]",       rubun_hwia_aref,  1, (void *)rubun_hwia_aref,  1, 0, 0);
                    rubun_define_rt_method(rubun_cHWIA, "[]=",      rubun_hwia_aset,  2, (void *)rubun_hwia_aset,  2, 0, 0);
                    rubun_define_rt_method(rubun_cHWIA, "key?",     rubun_hwia_key_p, 1, (void *)rubun_hwia_key_p, 1, 0, 0);
                    rubun_define_rt_method(rubun_cHWIA, "has_key?", rubun_hwia_key_p, 1, (void *)rubun_hwia_key_p, 1, 0, 0);
                    rubun_define_rt_method(rubun_cHWIA, "include?", rubun_hwia_key_p, 1, (void *)rubun_hwia_key_p, 1, 0, 0);
                    rubun_define_rt_method(rubun_cHWIA, "member?",  rubun_hwia_key_p, 1, (void *)rubun_hwia_key_p, 1, 0, 0);
                }
            }
            /* ActiveSupport::OrderedOptions */
            ID id_oo = rb_intern("OrderedOptions");
            if (!done_oo && rb_const_defined_at(mAS, id_oo) && NIL_P(rb_autoload_p(mAS, id_oo))) {
                rubun_cOrderedOptions = rb_const_get_at(mAS, id_oo);
                if (RB_TYPE_P(rubun_cOrderedOptions, T_CLASS)) {
                    done_oo = 1;
                    rubun_define_rt_method(rubun_cOrderedOptions, "[]",  rubun_oo_aref, 1, (void *)rubun_oo_aref, 1, 0, 0);
                    rubun_define_rt_method(rubun_cOrderedOptions, "[]=", rubun_oo_aset, 2, (void *)rubun_oo_aset, 2, 0, 0);
                }
            }
            /* ActiveSupport::IsolatedExecutionState */
            ID id_ies = rb_intern("IsolatedExecutionState");
            if (!done_ies && rb_const_defined_at(mAS, id_ies) && NIL_P(rb_autoload_p(mAS, id_ies))) {
                VALUE mIES = rb_const_get_at(mAS, id_ies);
                if (RB_TYPE_P(mIES, T_MODULE)) {
                    done_ies = 1;
                    rubun_mIES = mIES;
                    rubun_ies_cached_scope = rb_attr_get(mIES, id_ivar_scope);
                    ID id_orig_iso = rb_intern("_rubun_orig_ies_set_iso");
                    if (!rb_method_boundp(rb_singleton_class(mIES), id_orig_iso, 0) &&
                        rb_method_boundp(rb_singleton_class(mIES), rb_intern("isolation_level="), 0)) {
                        rb_alias(rb_singleton_class(mIES), id_orig_iso, rb_intern("isolation_level="));
                        rb_define_singleton_method(mIES, "isolation_level=", rubun_ies_set_isolation_level, 1);
                    }
                    rubun_define_rt_method(mIES, "[]",     rubun_ies_aref,   1, (void *)rubun_ies_aref,   1, 1, 0);
                    rubun_define_rt_method(mIES, "[]=",    rubun_ies_aset,   2, (void *)rubun_ies_aset,   2, 1, 0);
                    rubun_define_rt_method(mIES, "key?",   rubun_ies_key_p,  1, (void *)rubun_ies_key_p,  1, 1, 0);
                    rubun_define_rt_method(mIES, "delete", rubun_ies_delete, 1, (void *)rubun_ies_delete, 1, 1, 0);
                }
            }
            /* ActiveSupport::LoggerThreadSafeLevel#local_level & #level */
            ID id_ltsl = rb_intern("LoggerThreadSafeLevel");
            if (!done_ltsl && !NIL_P(rubun_mIES) && rb_const_defined_at(mAS, id_ltsl) && NIL_P(rb_autoload_p(mAS, id_ltsl))) {
                VALUE mLTSL = rb_const_get_at(mAS, id_ltsl);
                if (RB_TYPE_P(mLTSL, T_MODULE)) {
                    done_ltsl = 1;
                    rubun_mLTSL = mLTSL;
                    id_ivar_level          = rb_intern("@level");
                    id_ivar_level_override = rb_intern("@level_override");
                    rubun_define_rt_method(mLTSL, "local_level", rubun_ltsl_local_level, 0, (void *)rubun_ltsl_local_level, 0, 0, 0);
                    rb_define_method(mLTSL, "level", rubun_ltsl_level, 0);
                }
            }
            /* ActiveSupport::Logger::SimpleFormatter & ActiveSupport::TaggedLogging::Formatter */
            ID id_as_logger = rb_intern("Logger");
            if (rb_const_defined_at(mAS, id_as_logger) && NIL_P(rb_autoload_p(mAS, id_as_logger))) {
                VALUE cASL = rb_const_get_at(mAS, id_as_logger);
                ID id_sf = rb_intern("SimpleFormatter");
                if (RB_TYPE_P(cASL, T_CLASS) && rb_const_defined_at(cASL, id_sf) && NIL_P(rb_autoload_p(cASL, id_sf))) {
                    rubun_cSimpleFormatter = rb_const_get_at(cASL, id_sf);
                }
            }
            ID id_tl = rb_intern("TaggedLogging");
            if (rb_const_defined_at(mAS, id_tl) && NIL_P(rb_autoload_p(mAS, id_tl))) {
                VALUE mTL = rb_const_get_at(mAS, id_tl);
                ID id_fmt = rb_intern("Formatter");
                if (RB_TYPE_P(mTL, T_MODULE) && rb_const_defined_at(mTL, id_fmt) && NIL_P(rb_autoload_p(mTL, id_fmt))) {
                    rubun_mTaggedFmt = rb_const_get_at(mTL, id_fmt);
                }
            }
            /* ActiveSupport::ParameterFilter#filter_param & #value_for_key */
            ID id_pf = rb_intern("ParameterFilter");
            if (rb_const_defined_at(mAS, id_pf) && NIL_P(rb_autoload_p(mAS, id_pf))) {
                VALUE cPF = rb_const_get_at(mAS, id_pf);
                rubun_cParamFilter = cPF;
                id_orig_pf_filter_param = rb_intern("_rubun_orig_pf_filter_param");
                id_orig_pf_vfk          = rb_intern("_rubun_orig_pf_vfk");
                if (RB_TYPE_P(cPF, T_CLASS) && !rb_method_boundp(cPF, id_orig_pf_filter_param, 0) &&
                    rb_method_boundp(cPF, rb_intern("filter_param"), 0)) {
                    rb_alias(cPF, id_orig_pf_filter_param, rb_intern("filter_param"));
                    rb_alias(cPF, id_orig_pf_vfk,          rb_intern("value_for_key"));
                    rubun_define_rt_method(cPF, "filter_param",  rubun_pf_filter_param,  2, (void *)rubun_pf_filter_param,  2, 0, 0);
                    rubun_define_rt_method(cPF, "value_for_key", rubun_pf_value_for_key, -1, (void *)rubun_pf_value_for_key, -1, 0, 1);
                }
            }
            /* ActiveSupport::Concurrency::ThreadMonitor#synchronize */
            ID id_conc2 = rb_intern("Concurrency");
            if (rb_const_defined_at(mAS, id_conc2) && NIL_P(rb_autoload_p(mAS, id_conc2))) {
                VALUE mConc2 = rb_const_get_at(mAS, id_conc2);
                ID id_tm2 = rb_intern("ThreadMonitor");
                if (RB_TYPE_P(mConc2, T_MODULE) && rb_const_defined_at(mConc2, id_tm2) && NIL_P(rb_autoload_p(mConc2, id_tm2))) {
                    VALUE cTM2 = rb_const_get_at(mConc2, id_tm2);
                    ID id_sync = rb_intern("synchronize");
                    ID id_orig_tm_sync = rb_intern("_rubun_orig_tm_sync");
                    if (RB_TYPE_P(cTM2, T_CLASS) && !rb_method_boundp(cTM2, id_orig_tm_sync, 0) && rb_method_boundp(cTM2, id_sync, 0)) {
                        rb_alias(cTM2, id_orig_tm_sync, id_sync);
                        rb_define_method(cTM2, "synchronize", rubun_tm_synchronize, 0);
                    }
                }
            }
            /* ActiveSupport::TimeWithZone#is_a?, #kind_of?, #respond_to? */
            ID id_twz = rb_intern("TimeWithZone");
            if (rb_const_defined_at(mAS, id_twz) && NIL_P(rb_autoload_p(mAS, id_twz))) {
                rubun_cTimeWithZone = rb_const_get_at(mAS, id_twz);
                id_orig_twz_respond_to_p = rb_intern("_rubun_orig_twz_respond_to_p");
                if (RB_TYPE_P(rubun_cTimeWithZone, T_CLASS) && !rb_method_boundp(rubun_cTimeWithZone, id_orig_twz_respond_to_p, 0)) {
                    rb_alias(rubun_cTimeWithZone, id_orig_twz_respond_to_p, rubun_id_respond_to_p);
                    rubun_define_rt_method(rubun_cTimeWithZone, "is_a?",       rubun_twz_is_a_p,       1, (void *)rubun_twz_is_a_p,       1, 0, 0);
                    rubun_define_rt_method(rubun_cTimeWithZone, "kind_of?",    rubun_twz_is_a_p,       1, (void *)rubun_twz_is_a_p,       1, 0, 0);
                    rubun_define_rt_method(rubun_cTimeWithZone, "respond_to?", rubun_twz_respond_to_p, -1, (void *)rubun_twz_respond_to_p, -1, 0, 0);
                }
            }
            /* ActiveSupport::Notifications::Event#now & #now_cpu */
            ID id_notif = rb_intern("Notifications");
            if (!done_evt && rb_const_defined_at(mAS, id_notif) && NIL_P(rb_autoload_p(mAS, id_notif))) {
                VALUE mNotif = rb_const_get_at(mAS, id_notif);
                ID id_evt = rb_intern("Event");
                if (RB_TYPE_P(mNotif, T_MODULE) && rb_const_defined_at(mNotif, id_evt) && NIL_P(rb_autoload_p(mNotif, id_evt))) {
                    VALUE cEvt = rb_const_get_at(mNotif, id_evt);
                    if (RB_TYPE_P(cEvt, T_CLASS)) {
                        done_evt = 1;
                        rubun_define_rt_method(cEvt, "now",     rubun_event_now,     0, (void *)rubun_event_now,     0, 0, 1);
                        rubun_define_rt_method(cEvt, "now_cpu", rubun_event_now_cpu, 0, (void *)rubun_event_now_cpu, 0, 0, 1);
                    }
                }
            }
        }
    }
    /* ActiveModel::{AttributeSet,LazyAttributeSet,Attribute,Type::SerializeCastValue} */
    ID id_am = rb_intern("ActiveModel");
    if (rb_const_defined_at(rb_cObject, id_am) && NIL_P(rb_autoload_p(rb_cObject, id_am))) {
        VALUE mAM = rb_const_get_at(rb_cObject, id_am);
        if (RB_TYPE_P(mAM, T_MODULE)) {
            ID id_aset = rb_intern("AttributeSet");
            if (rb_const_defined_at(mAM, id_aset) && NIL_P(rb_autoload_p(mAM, id_aset))) {
                VALUE cASet = rb_const_get_at(mAM, id_aset);
                rubun_cAttrSet = cASet;
                id_orig_attrset_aref = rb_intern("_rubun_orig_attrset_aref");
                id_orig_fetch_value  = rb_intern("_rubun_orig_fetch_value");
                if (RB_TYPE_P(cASet, T_CLASS) && !rb_method_boundp(cASet, id_orig_attrset_aref, 0)) {
                    rb_alias(cASet, id_orig_attrset_aref, rubun_id_aref);
                    rubun_define_rt_method(cASet, "[]", rubun_attrset_aref, 1, (void *)rubun_attrset_aref, 1, 0, 0);
                    if (rb_method_boundp(cASet, rb_intern("fetch_value"), 0)) {
                        rb_alias(cASet, id_orig_fetch_value, rb_intern("fetch_value"));
                        rubun_define_rt_method(cASet, "fetch_value", rubun_attrset_fetch_value, 1, (void *)rubun_attrset_fetch_value_nb, 1, 0, 0);
                    }
                }
            }
            ID id_laset = rb_intern("LazyAttributeSet");
            if (rb_const_defined_at(mAM, id_laset) && NIL_P(rb_autoload_p(mAM, id_laset))) {
                VALUE cLASet = rb_const_get_at(mAM, id_laset);
                rubun_cLazyAttrSet = cLASet;
                id_orig_lazy_fetch_value = rb_intern("_rubun_orig_lazy_fetch_value");
                if (RB_TYPE_P(cLASet, T_CLASS) && !rb_method_boundp(cLASet, id_orig_lazy_fetch_value, 0) &&
                    rb_method_boundp(cLASet, rb_intern("fetch_value"), 0)) {
                    rb_alias(cLASet, id_orig_lazy_fetch_value, rb_intern("fetch_value"));
                    rubun_define_rt_method(cLASet, "fetch_value", rubun_lazy_attrset_fetch_value, 1, (void *)rubun_lazy_attrset_fetch_value_nb, 1, 0, 0);
                }
            }
            ID id_attr = rb_intern("Attribute");
            if (rb_const_defined_at(mAM, id_attr) && NIL_P(rb_autoload_p(mAM, id_attr))) {
                VALUE cAttr = rb_const_get_at(mAM, id_attr);
                ID id_val = rb_intern("value");
                id_ivar_vbtc = rb_intern("@value_before_type_cast");
                id_orig_attr_value = rb_intern("_rubun_orig_attr_value");
                if (RB_TYPE_P(cAttr, T_CLASS)) {
                    ID id_fdb = rb_intern("FromDatabase"), id_fu2 = rb_intern("FromUser"), id_wcv = rb_intern("WithCastValue");
                    if (rb_const_defined_at(cAttr, id_fdb)) rubun_cAttrFromDB   = rb_const_get_at(cAttr, id_fdb);
                    if (rb_const_defined_at(cAttr, id_fu2)) rubun_cAttrFromUser = rb_const_get_at(cAttr, id_fu2);
                    if (rb_const_defined_at(cAttr, id_wcv)) rubun_cAttrWithCast = rb_const_get_at(cAttr, id_wcv);
                }
                if (RB_TYPE_P(cAttr, T_CLASS) && !rb_method_boundp(cAttr, id_orig_attr_value, 0)) {
                    VALUE sAttr = rb_singleton_class(cAttr);
                    id_orig_attr_from_db          = rb_intern("_rubun_orig_attr_from_db");
                    id_orig_attr_with_vfd         = rb_intern("_rubun_orig_attr_with_vfd");
                    id_orig_attr_vfd              = rb_intern("_rubun_orig_attr_vfd");
                    id_orig_attr_orig_val         = rb_intern("_rubun_orig_attr_orig_val");
                    id_orig_attr_orig_vfd         = rb_intern("_rubun_orig_attr_orig_vfd");
                    id_orig_attr_changed_in_place = rb_intern("_rubun_orig_attr_changed_in_place");
                    rb_alias(cAttr, id_orig_attr_value,            id_val);
                    rb_alias(sAttr, id_orig_attr_from_db,          rb_intern("from_database"));
                    rb_alias(cAttr, id_orig_attr_with_vfd,         rb_intern("with_value_from_database"));
                    rb_alias(cAttr, id_orig_attr_vfd,              rb_intern("value_for_database"));
                    rb_alias(cAttr, id_orig_attr_orig_val,         rb_intern("original_value"));
                    rb_alias(cAttr, id_orig_attr_orig_vfd,         rb_intern("original_value_for_database"));
                    rb_alias(cAttr, id_orig_attr_changed_in_place, rb_intern("changed_in_place?"));
                    rubun_define_rt_method(cAttr, "value",                       rubun_attr_value,              0, (void *)rubun_attr_value,              0, 0, 0);
                    rubun_define_rt_method(cAttr, "from_database",               rubun_attr_from_database,     -1, (void *)rubun_attr_from_database,     -1, 1, 0);
                    rubun_define_rt_method(cAttr, "with_value_from_database",    rubun_attr_with_vfd,           1, (void *)rubun_attr_with_vfd,           1, 0, 0);
                    rubun_define_rt_method(cAttr, "value_for_database",          rubun_attr_value_for_database, 0, (void *)rubun_attr_value_for_database, 0, 0, 0);
                    rubun_define_rt_method(cAttr, "original_value",              rubun_attr_original_value,     0, (void *)rubun_attr_original_value,     0, 0, 0);
                    rubun_define_rt_method(cAttr, "original_value_for_database", rubun_attr_orig_vfd,           0, (void *)rubun_attr_orig_vfd,           0, 0, 0);
                    rubun_define_rt_method(cAttr, "changed_in_place?",           rubun_attr_changed_in_place_p, 0, (void *)rubun_attr_changed_in_place_p, 0, 0, 0);
                    rubun_define_rt_method(cAttr, "initialized?",                rubun_attr_initialized_p,      0, (void *)rubun_attr_initialized_p,      0, 0, 0);
                    rubun_define_rt_method(cAttr, "has_been_read?",              rubun_attr_has_been_read_p,    0, (void *)rubun_attr_has_been_read_p,    0, 0, 0);
                    rubun_define_rt_method(cAttr, "came_from_user?",             rubun_attr_came_from_user_p,   0, (void *)rubun_attr_came_from_user_p,   0, 0, 0);
                }
                if (!NIL_P(rubun_cAttrFromDB) && RB_TYPE_P(rubun_cAttrFromDB, T_CLASS)) {
                    id_orig_attr_fdb_forgetting = rb_intern("_rubun_orig_attr_fdb_forgetting");
                    if (!rb_method_boundp(rubun_cAttrFromDB, id_orig_attr_fdb_forgetting, 0)) {
                        rb_alias(rubun_cAttrFromDB, id_orig_attr_fdb_forgetting, rb_intern("forgetting_assignment"));
                        rubun_define_rt_method(rubun_cAttrFromDB, "type_cast",           rubun_attr_from_db_type_cast, 1, (void *)rubun_attr_from_db_type_cast, 1, 0, 0);
                        rubun_define_rt_method(rubun_cAttrFromDB, "forgetting_assignment", rubun_attr_fdb_forgetting,  0, (void *)rubun_attr_fdb_forgetting,    0, 0, 0);
                    }
                }
            }
            /* ActiveModel::AttributeRegistration::ClassMethods#{attribute_types,type_for_attribute} */
            ID id_areg = rb_intern("AttributeRegistration");
            if (rb_const_defined_at(mAM, id_areg) && NIL_P(rb_autoload_p(mAM, id_areg))) {
                VALUE mAReg = rb_const_get_at(mAM, id_areg);
                ID id_cm3 = rb_intern("ClassMethods");
                if (RB_TYPE_P(mAReg, T_MODULE) && rb_const_defined_at(mAReg, id_cm3)) {
                    VALUE mARegCM = rb_const_get_at(mAReg, id_cm3);
                    id_orig_am_attr_types    = rb_intern("_rubun_orig_am_attr_types");
                    id_orig_am_type_for_attr = rb_intern("_rubun_orig_am_type_for_attr");
                    if (RB_TYPE_P(mARegCM, T_MODULE) && !rb_method_boundp(mARegCM, id_orig_am_attr_types, 0)) {
                        rb_alias(mARegCM, id_orig_am_attr_types,    rb_intern("attribute_types"));
                        rb_alias(mARegCM, id_orig_am_type_for_attr, rb_intern("type_for_attribute"));
                        rubun_define_rt_method(mARegCM, "attribute_types",    rubun_am_attribute_types, 0, (void *)rubun_am_attribute_types,   0, 0, 0);
                        rubun_define_rt_method(mARegCM, "type_for_attribute", rubun_am_type_for_attr,   1, (void *)rubun_am_type_for_attr_nb,  1, 0, 0);
                    }
                }
            }
            /* ActiveModel::AttributeMethods::ClassMethods#resolve_attribute_name */
            ID id_am_m = rb_intern("AttributeMethods");
            if (rb_const_defined_at(mAM, id_am_m) && NIL_P(rb_autoload_p(mAM, id_am_m))) {
                VALUE mAMM = rb_const_get_at(mAM, id_am_m);
                ID id_cm4 = rb_intern("ClassMethods");
                if (RB_TYPE_P(mAMM, T_MODULE) && rb_const_defined_at(mAMM, id_cm4)) {
                    VALUE mAMMCM = rb_const_get_at(mAMM, id_cm4);
                    id_orig_am_resolve_attr = rb_intern("_rubun_orig_am_resolve_attr");
                    if (RB_TYPE_P(mAMMCM, T_MODULE) && !rb_method_boundp(mAMMCM, id_orig_am_resolve_attr, 0) &&
                        rb_method_boundp(mAMMCM, rb_intern("resolve_attribute_name"), 0)) {
                        rb_alias(mAMMCM, id_orig_am_resolve_attr, rb_intern("resolve_attribute_name"));
                        rubun_define_rt_method(mAMMCM, "resolve_attribute_name", rubun_am_resolve_attr_name, 1, (void *)rubun_am_resolve_attr_name, 1, 0, 0);
                    }
                }
            }
            ID id_am_type = rb_intern("Type");
            if (rb_const_defined_at(mAM, id_am_type) && NIL_P(rb_autoload_p(mAM, id_am_type))) {
                VALUE mAMT = rb_const_get_at(mAM, id_am_type);
                if (RB_TYPE_P(mAMT, T_MODULE)) {
                    ID id_ti = rb_intern("Integer"), id_ts = rb_intern("String"), id_tis = rb_intern("ImmutableString"), id_tb = rb_intern("Boolean"), id_tv = rb_intern("Value");
                    if (rb_const_defined_at(mAMT, id_ti)  && NIL_P(rb_autoload_p(mAMT, id_ti)))  rubun_cTypeInteger         = rb_const_get_at(mAMT, id_ti);
                    if (rb_const_defined_at(mAMT, id_ts)  && NIL_P(rb_autoload_p(mAMT, id_ts)))  rubun_cTypeString          = rb_const_get_at(mAMT, id_ts);
                    if (rb_const_defined_at(mAMT, id_tis) && NIL_P(rb_autoload_p(mAMT, id_tis))) rubun_cTypeImmutableString = rb_const_get_at(mAMT, id_tis);
                    if (rb_const_defined_at(mAMT, id_tb)  && NIL_P(rb_autoload_p(mAMT, id_tb)))  rubun_cTypeBoolean         = rb_const_get_at(mAMT, id_tb);
                    if (rb_const_defined_at(mAMT, id_tv)  && NIL_P(rb_autoload_p(mAMT, id_tv)))  rubun_cTypeValue           = rb_const_get_at(mAMT, id_tv);
                    ID id_scv = rb_intern("SerializeCastValue");
                    if (rb_const_defined_at(mAMT, id_scv) && NIL_P(rb_autoload_p(mAMT, id_scv))) {
                        rubun_mSCV = rb_const_get_at(mAMT, id_scv);
                        ID id_di = rb_intern("DefaultImplementation");
                        if (RB_TYPE_P(rubun_mSCV, T_MODULE)) {
                            if (rb_const_defined_at(rubun_mSCV, id_di)) rubun_mSCVDefault = rb_const_get_at(rubun_mSCV, id_di);
                            id_orig_scv_serialize = rb_intern("_rubun_orig_scv_serialize");
                            VALUE scv_scls = rb_singleton_class(rubun_mSCV);
                            if (!rb_method_boundp(scv_scls, id_orig_scv_serialize, 0) && rb_method_boundp(scv_scls, id_serialize_m, 0)) {
                                rb_alias(scv_scls, id_orig_scv_serialize, id_serialize_m);
                                rubun_define_rt_method(rubun_mSCV, "serialize", rubun_scv_serialize, 2, (void *)rubun_scv_serialize, 2, 1, 0);
                            }
                        }
                    }
                }
            }
        }
    }
    /* ActiveRecord fast paths: Read, PrimaryKey, Result::IndexedRow, ModelSchema, TypeMap, SQLite3::Quoting, Base */
    ID id_ar = rb_intern("ActiveRecord");
    if (rb_const_defined_at(rb_cObject, id_ar) && NIL_P(rb_autoload_p(rb_cObject, id_ar))) {
        VALUE mAR = rb_const_get_at(rb_cObject, id_ar);
        if (RB_TYPE_P(mAR, T_MODULE)) {
            ID id_am2 = rb_intern("AttributeMethods");
            if (rb_const_defined_at(mAR, id_am2) && NIL_P(rb_autoload_p(mAR, id_am2))) {
                VALUE mAM2 = rb_const_get_at(mAR, id_am2);
                ID id_rd = rb_intern("Read");
                if (RB_TYPE_P(mAM2, T_MODULE) && rb_const_defined_at(mAM2, id_rd) && NIL_P(rb_autoload_p(mAM2, id_rd))) {
                    VALUE mRead = rb_const_get_at(mAM2, id_rd);
                    id_orig_read_attr = rb_intern("_rubun_orig_read_attr");
                    if (RB_TYPE_P(mRead, T_MODULE) && !rb_method_boundp(mRead, id_orig_read_attr, 0) &&
                        rb_method_boundp(mRead, rb_intern("_read_attribute"), 0)) {
                        rb_alias(mRead, id_orig_read_attr, rb_intern("_read_attribute"));
                        rubun_define_rt_method(mRead, "_read_attribute", rubun_ar_read_attribute, 1, (void *)rubun_ar_read_attribute_nb, 1, 0, 0);
                        rubun_define_rt_method(mRead, "attribute",       rubun_ar_read_attribute, 1, (void *)rubun_ar_read_attribute_nb, 1, 0, 1);
                    }
                }
                ID id_pk = rb_intern("PrimaryKey");
                if (RB_TYPE_P(mAM2, T_MODULE) && rb_const_defined_at(mAM2, id_pk) && NIL_P(rb_autoload_p(mAM2, id_pk))) {
                    VALUE mPK = rb_const_get_at(mAM2, id_pk);
                    id_orig_pk_id = rb_intern("_rubun_orig_pk_id");
                    if (RB_TYPE_P(mPK, T_MODULE) && !rb_method_boundp(mPK, id_orig_pk_id, 0) &&
                        rb_method_boundp(mPK, rb_intern("id"), 0)) {
                        rb_alias(mPK, id_orig_pk_id, rb_intern("id"));
                        rubun_define_rt_method(mPK, "id", rubun_pk_id, 0, (void *)rubun_pk_id, 0, 0, 0);
                    }
                }
            }
            ID id_res = rb_intern("Result");
            if (rb_const_defined_at(mAR, id_res) && NIL_P(rb_autoload_p(mAR, id_res))) {
                VALUE cRes = rb_const_get_at(mAR, id_res);
                ID id_ir = rb_intern("IndexedRow");
                if (RB_TYPE_P(cRes, T_CLASS) && rb_const_defined_at(cRes, id_ir) && NIL_P(rb_autoload_p(cRes, id_ir))) {
                    rubun_cIndexedRow = rb_const_get_at(cRes, id_ir);
                    id_orig_ir_aref  = rb_intern("_rubun_orig_ir_aref");
                    id_orig_ir_fetch = rb_intern("_rubun_orig_ir_fetch");
                    if (RB_TYPE_P(rubun_cIndexedRow, T_CLASS) && !rb_method_boundp(rubun_cIndexedRow, id_orig_ir_aref, 0)) {
                        rb_alias(rubun_cIndexedRow, id_orig_ir_aref,  rubun_id_aref);
                        rb_alias(rubun_cIndexedRow, id_orig_ir_fetch, rubun_id_fetch);
                        rubun_define_rt_method(rubun_cIndexedRow, "[]",    rubun_indexed_row_aref,  1, (void *)rubun_indexed_row_aref,     1, 0, 0);
                        rubun_define_rt_method(rubun_cIndexedRow, "fetch", rubun_indexed_row_fetch, 1, (void *)rubun_indexed_row_fetch_nb, 1, 0, 0);
                    }
                }
            }
            ID id_ms = rb_intern("ModelSchema");
            if (rb_const_defined_at(mAR, id_ms) && NIL_P(rb_autoload_p(mAR, id_ms))) {
                VALUE mMS = rb_const_get_at(mAR, id_ms);
                ID id_cm2 = rb_intern("ClassMethods");
                if (RB_TYPE_P(mMS, T_MODULE) && rb_const_defined_at(mMS, id_cm2)) {
                    VALUE mMSCM = rb_const_get_at(mMS, id_cm2);
                    id_orig_ms_col_for_attr = rb_intern("_rubun_orig_ms_col_for_attr");
                    if (RB_TYPE_P(mMSCM, T_MODULE) && !rb_method_boundp(mMSCM, id_orig_ms_col_for_attr, 0) &&
                        rb_method_boundp(mMSCM, rb_intern("column_for_attribute"), 0)) {
                        rb_alias(mMSCM, id_orig_ms_col_for_attr, rb_intern("column_for_attribute"));
                        rubun_define_rt_method(mMSCM, "column_for_attribute", rubun_ms_col_for_attr, 1, (void *)rubun_ms_col_for_attr, 1, 0, 0);
                    }
                }
                id_orig_ar_col_for_attr = rb_intern("_rubun_orig_ar_col_for_attr");
                if (RB_TYPE_P(mMS, T_MODULE) && !rb_method_boundp(mMS, id_orig_ar_col_for_attr, 0) &&
                    rb_method_boundp(mMS, rb_intern("column_for_attribute"), 0)) {
                    rb_alias(mMS, id_orig_ar_col_for_attr, rb_intern("column_for_attribute"));
                    rubun_define_rt_method(mMS, "column_for_attribute", rubun_ar_col_for_attr, 1, (void *)rubun_ar_col_for_attr, 1, 0, 0);
                }
            }
            ID id_ar_base = rb_intern("Base");
            if (rb_const_defined_at(mAR, id_ar_base) && NIL_P(rb_autoload_p(mAR, id_ar_base))) {
                VALUE cARBase = rb_const_get_at(mAR, id_ar_base);
                rubun_cARBase = cARBase;
                if (RB_TYPE_P(cARBase, T_CLASS)) {
                    VALUE scls = rb_singleton_class(cARBase);
                    id_orig_ar_conn_stack    = rb_intern("_rubun_orig_ar_conn_stack");
                    id_orig_ar_conn_handler  = rb_intern("_rubun_orig_ar_conn_handler");
                    id_orig_ar_col_for_attr  = rb_intern("_rubun_orig_ar_col_for_attr");
                    id_orig_ar_type_for_attr = rb_intern("_rubun_orig_ar_type_for_attr");
                    if (!rb_method_boundp(scls, id_orig_ar_conn_stack, 0) && rb_method_boundp(scls, rb_intern("connected_to_stack"), 0)) {
                        rb_alias(scls, id_orig_ar_conn_stack, rb_intern("connected_to_stack"));
                        rubun_define_rt_method(cARBase, "connected_to_stack", rubun_ar_connected_to_stack, 0, (void *)rubun_ar_connected_to_stack, 0, 1, 0);
                    }
                    if (!rb_method_boundp(scls, id_orig_ar_conn_handler, 0) && rb_method_boundp(scls, rb_intern("connection_handler"), 0)) {
                        rb_alias(scls, id_orig_ar_conn_handler, rb_intern("connection_handler"));
                        rubun_define_rt_method(cARBase, "connection_handler", rubun_ar_connection_handler, 0, (void *)rubun_ar_connection_handler, 0, 1, 0);
                    }
                    if (!rb_method_boundp(cARBase, id_orig_ar_col_for_attr, 0) && rb_method_boundp(cARBase, rb_intern("column_for_attribute"), 0)) {
                        rb_alias(cARBase, id_orig_ar_col_for_attr, rb_intern("column_for_attribute"));
                        rubun_define_rt_method(cARBase, "column_for_attribute", rubun_ar_col_for_attr, 1, (void *)rubun_ar_col_for_attr, 1, 0, 0);
                    }
                    if (!rb_method_boundp(cARBase, id_orig_ar_type_for_attr, 0) && rb_method_boundp(cARBase, rb_intern("type_for_attribute"), 0)) {
                        rb_alias(cARBase, id_orig_ar_type_for_attr, rb_intern("type_for_attribute"));
                        rubun_define_rt_method(cARBase, "type_for_attribute", rubun_ar_type_for_attr, 1, (void *)rubun_ar_type_for_attr_nb, 1, 0, 0);
                    }
                }
            }
            /* ActiveRecord::LogSubscriber#{logger,filter} */
            ID id_ar_ls = rb_intern("LogSubscriber");
            if (rb_const_defined_at(mAR, id_ar_ls) && NIL_P(rb_autoload_p(mAR, id_ar_ls))) {
                VALUE cARLS = rb_const_get_at(mAR, id_ar_ls);
                id_orig_ls_filter = rb_intern("_rubun_orig_ls_filter");
                if (RB_TYPE_P(cARLS, T_CLASS) && !rb_method_boundp(cARLS, id_orig_ls_filter, 0) &&
                    rb_method_boundp(cARLS, rb_intern("filter"), 0)) {
                    rb_alias(cARLS, id_orig_ls_filter, rb_intern("filter"));
                    rubun_define_rt_method(cARLS, "logger", rubun_ls_logger, 0, (void *)rubun_ls_logger, 0, 0, 0);
                    rubun_define_rt_method(cARLS, "filter", rubun_ls_filter, 2, (void *)rubun_ls_filter, 2, 0, 1);
                }
            }
            /* ActiveRecord::Scoping::ScopeRegistry.instance */
            ID id_scoping = rb_intern("Scoping");
            if (rb_const_defined_at(mAR, id_scoping) && NIL_P(rb_autoload_p(mAR, id_scoping))) {
                VALUE mScoping = rb_const_get_at(mAR, id_scoping);
                ID id_sreg = rb_intern("ScopeRegistry");
                if (RB_TYPE_P(mScoping, T_MODULE) && rb_const_defined_at(mScoping, id_sreg) && NIL_P(rb_autoload_p(mScoping, id_sreg))) {
                    VALUE cSReg = rb_const_get_at(mScoping, id_sreg);
                    VALUE sSReg = rb_singleton_class(cSReg);
                    id_orig_scope_reg_inst = rb_intern("_rubun_orig_scope_reg_inst");
                    if (RB_TYPE_P(cSReg, T_CLASS) && !rb_method_boundp(sSReg, id_orig_scope_reg_inst, 0) &&
                        rb_method_boundp(sSReg, rb_intern("instance"), 0)) {
                        rb_alias(sSReg, id_orig_scope_reg_inst, rb_intern("instance"));
                        rubun_define_rt_method(cSReg, "instance", rubun_scope_reg_instance, 0, (void *)rubun_scope_reg_instance, 0, 1, 0);
                    }
                }
            }
            ID id_ca2 = rb_intern("ConnectionAdapters");
            if (rb_const_defined_at(mAR, id_ca2) && NIL_P(rb_autoload_p(mAR, id_ca2))) {
                VALUE mCA2 = rb_const_get_at(mAR, id_ca2);
                ID id_sq3 = rb_intern("SQLite3");
                if (RB_TYPE_P(mCA2, T_MODULE) && rb_const_defined_at(mCA2, id_sq3) && NIL_P(rb_autoload_p(mCA2, id_sq3))) {
                    VALUE mSQ3 = rb_const_get_at(mCA2, id_sq3);
                    ID id_q = rb_intern("Quoting");
                    if (RB_TYPE_P(mSQ3, T_MODULE) && rb_const_defined_at(mSQ3, id_q) && NIL_P(rb_autoload_p(mSQ3, id_q))) {
                        VALUE mQ = rb_const_get_at(mSQ3, id_q);
                        id_orig_sqlite_type_cast = rb_intern("_rubun_orig_sqlite_type_cast");
                        if (RB_TYPE_P(mQ, T_MODULE) && !rb_method_boundp(mQ, id_orig_sqlite_type_cast, 0) &&
                            rb_method_boundp(mQ, rb_intern("type_cast"), 0)) {
                            rb_alias(mQ, id_orig_sqlite_type_cast, rb_intern("type_cast"));
                            rubun_define_rt_method(mQ, "type_cast", rubun_sqlite_type_cast, 1, (void *)rubun_sqlite_type_cast, 1, 0, 0);
                        }
                        if (RB_TYPE_P(mQ, T_MODULE)) {
                            ID id_qcn_c = rb_intern("QUOTED_COLUMN_NAMES"), id_qtn_c = rb_intern("QUOTED_TABLE_NAMES"), id_qcm = rb_intern("ClassMethods");
                            if (rb_const_defined_at(mQ, id_qcn_c)) rubun_sqlite_qcn_map = rb_const_get_at(mQ, id_qcn_c);
                            if (rb_const_defined_at(mQ, id_qtn_c)) rubun_sqlite_qtn_map = rb_const_get_at(mQ, id_qtn_c);
                            if (rb_const_defined_at(mQ, id_qcm) && !NIL_P(rubun_sqlite_qcn_map)) {
                                VALUE mQCM = rb_const_get_at(mQ, id_qcm);
                                id_orig_sqlite_qcn = rb_intern("_rubun_orig_sqlite_qcn");
                                id_orig_sqlite_qtn = rb_intern("_rubun_orig_sqlite_qtn");
                                if (RB_TYPE_P(mQCM, T_MODULE) && !rb_method_boundp(mQCM, id_orig_sqlite_qcn, 0)) {
                                    rb_alias(mQCM, id_orig_sqlite_qcn, rb_intern("quote_column_name"));
                                    rb_alias(mQCM, id_orig_sqlite_qtn, rb_intern("quote_table_name"));
                                    rubun_define_rt_method(mQCM, "quote_column_name", rubun_sqlite_quote_col_cls,  1, (void *)rubun_sqlite_quote_col_cls,  1, 0, 0);
                                    rubun_define_rt_method(mQCM, "quote_table_name",  rubun_sqlite_quote_tbl_cls,  1, (void *)rubun_sqlite_quote_tbl_cls,  1, 0, 0);
                                    rubun_define_rt_method(mQ,   "quote_column_name", rubun_sqlite_quote_col_inst, 1, (void *)rubun_sqlite_quote_col_inst, 1, 0, 0);
                                    rubun_define_rt_method(mQ,   "quote_table_name",  rubun_sqlite_quote_tbl_inst, 1, (void *)rubun_sqlite_quote_tbl_inst, 1, 0, 0);
                                }
                            }
                        }
                    }
                }
            }
            ID id_type = rb_intern("Type");
            if (rb_const_defined_at(mAR, id_type) && NIL_P(rb_autoload_p(mAR, id_type))) {
                VALUE mType = rb_const_get_at(mAR, id_type);
                ID id_arti = rb_intern("Integer");
                if (RB_TYPE_P(mType, T_MODULE) && rb_const_defined_at(mType, id_arti) && NIL_P(rb_autoload_p(mType, id_arti))) {
                    rubun_cARTypeInteger = rb_const_get_at(mType, id_arti);
                }
                ID id_tm = rb_intern("TypeMap");
                if (RB_TYPE_P(mType, T_MODULE) && rb_const_defined_at(mType, id_tm) && NIL_P(rb_autoload_p(mType, id_tm))) {
                    VALUE cTM = rb_const_get_at(mType, id_tm);
                    id_ivar_cache          = rb_intern("@cache");
                    id_ivar_backend        = rb_intern("@backend");
                    id_orig_typemap_lookup = rb_intern("_rubun_orig_typemap_lookup");
                    id_orig_typemap_fetch  = rb_intern("_rubun_orig_typemap_fetch");
                    if (RB_TYPE_P(cTM, T_CLASS) && !rb_method_boundp(cTM, id_orig_typemap_lookup, 0)) {
                        rb_alias(cTM, id_orig_typemap_lookup, rb_intern("lookup"));
                        rb_alias(cTM, id_orig_typemap_fetch,  rubun_id_fetch);
                        rubun_define_rt_method(cTM, "lookup", rubun_typemap_lookup, 1, (void *)rubun_typemap_lookup, 1, 0, 0);
                        rb_define_method(cTM, "fetch", rubun_typemap_fetch, 1);
                    }
                }
            }
        }
    }
    /* Arel::Visitors::Visitor#visit & Arel::Collectors::{PlainString,SQLString,Bind,Composite} */
    ID id_arel = rb_intern("Arel");
    if (rb_const_defined_at(rb_cObject, id_arel) && NIL_P(rb_autoload_p(rb_cObject, id_arel))) {
        VALUE mArel = rb_const_get_at(rb_cObject, id_arel);
        if (RB_TYPE_P(mArel, T_MODULE)) {
            ID id_vis = rb_intern("Visitors");
            if (rb_const_defined_at(mArel, id_vis) && NIL_P(rb_autoload_p(mArel, id_vis))) {
                VALUE mVis = rb_const_get_at(mArel, id_vis);
                ID id_v = rb_intern("Visitor"), id_sqv = rb_intern("SQLite");
                if (RB_TYPE_P(mVis, T_MODULE) && rb_const_defined_at(mVis, id_sqv) && NIL_P(rb_autoload_p(mVis, id_sqv))) {
                    rubun_cArelSQLite = rb_const_get_at(mVis, id_sqv);
                }
                if (RB_TYPE_P(mVis, T_MODULE) && rb_const_defined_at(mVis, id_v) && NIL_P(rb_autoload_p(mVis, id_v))) {
                    VALUE cVis = rb_const_get_at(mVis, id_v);
                    id_orig_arel_visit = rb_intern("_rubun_orig_arel_visit");
                    if (RB_TYPE_P(cVis, T_CLASS) && !rb_method_boundp(cVis, id_orig_arel_visit, 0) &&
                        rb_method_boundp(cVis, rb_intern("visit"), 0)) {
                        rb_alias(cVis, id_orig_arel_visit, rb_intern("visit"));
                        rubun_define_rt_method(cVis, "visit", rubun_arel_visitor_visit, -1, (void *)rubun_arel_visitor_visit, -1, 0, 1);
                    }
                }
            }
            ID id_nodes = rb_intern("Nodes");
            if (rb_const_defined_at(mArel, id_nodes) && NIL_P(rb_autoload_p(mArel, id_nodes))) {
                VALUE mNodes = rb_const_get_at(mArel, id_nodes);
                ID id_bp = rb_intern("BindParam");
                if (RB_TYPE_P(mNodes, T_MODULE) && rb_const_defined_at(mNodes, id_bp) && NIL_P(rb_autoload_p(mNodes, id_bp))) {
                    rubun_cArelBindParam = rb_const_get_at(mNodes, id_bp);
                }
            }
            ID id_cols = rb_intern("Collectors");
            if (rb_const_defined_at(mArel, id_cols) && NIL_P(rb_autoload_p(mArel, id_cols))) {
                VALUE mCols = rb_const_get_at(mArel, id_cols);
                if (RB_TYPE_P(mCols, T_MODULE)) {
                    ID id_ps = rb_intern("PlainString"), id_ss = rb_intern("SQLString"), id_bd = rb_intern("Bind"), id_cp = rb_intern("Composite");
                    if (rb_const_defined_at(mCols, id_ps) && NIL_P(rb_autoload_p(mCols, id_ps))) {
                        rubun_cArelPlainStr = rb_const_get_at(mCols, id_ps);
                        id_orig_arel_plain_lshift = rb_intern("_rubun_orig_arel_plain_lshift");
                        if (RB_TYPE_P(rubun_cArelPlainStr, T_CLASS) && !rb_method_boundp(rubun_cArelPlainStr, id_orig_arel_plain_lshift, 0)) {
                            rb_alias(rubun_cArelPlainStr, id_orig_arel_plain_lshift, rubun_id_lshift);
                            rubun_define_rt_method(rubun_cArelPlainStr, "<<", rubun_arel_plain_lshift, 1, (void *)rubun_arel_plain_lshift, 1, 0, 0);
                        }
                    }
                    if (rb_const_defined_at(mCols, id_ss) && NIL_P(rb_autoload_p(mCols, id_ss))) {
                        rubun_cArelSQLStr = rb_const_get_at(mCols, id_ss);
                        id_orig_arel_sql_add_bind = rb_intern("_rubun_orig_arel_sql_add_bind");
                        if (RB_TYPE_P(rubun_cArelSQLStr, T_CLASS) && !rb_method_boundp(rubun_cArelSQLStr, id_orig_arel_sql_add_bind, 0)) {
                            rb_alias(rubun_cArelSQLStr, id_orig_arel_sql_add_bind, rb_intern("add_bind"));
                            rb_define_method(rubun_cArelSQLStr, "add_bind", rubun_arel_sql_add_bind, 1);
                        }
                    }
                    if (rb_const_defined_at(mCols, id_bd) && NIL_P(rb_autoload_p(mCols, id_bd))) {
                        rubun_cArelBind = rb_const_get_at(mCols, id_bd);
                        id_orig_arel_bind_add_bind = rb_intern("_rubun_orig_arel_bind_add_bind");
                        if (RB_TYPE_P(rubun_cArelBind, T_CLASS) && !rb_method_boundp(rubun_cArelBind, id_orig_arel_bind_add_bind, 0)) {
                            rb_alias(rubun_cArelBind, id_orig_arel_bind_add_bind, rb_intern("add_bind"));
                            rubun_define_rt_method(rubun_cArelBind, "<<", rubun_arel_bind_lshift, 1, (void *)rubun_arel_bind_lshift, 1, 0, 0);
                            rubun_define_rt_method(rubun_cArelBind, "add_bind", rubun_arel_bind_add_bind, 1, (void *)rubun_arel_bind_add_bind, 1, 0, 0);
                        }
                    }
                    if (rb_const_defined_at(mCols, id_cp) && NIL_P(rb_autoload_p(mCols, id_cp))) {
                        VALUE cComp = rb_const_get_at(mCols, id_cp);
                        rubun_cArelComposite = cComp;
                        id_orig_arel_comp_lshift   = rb_intern("_rubun_orig_arel_comp_lshift");
                        id_orig_arel_comp_add_bind = rb_intern("_rubun_orig_arel_comp_add_bind");
                        if (RB_TYPE_P(cComp, T_CLASS) && !rb_method_boundp(cComp, id_orig_arel_comp_lshift, 0)) {
                            rb_alias(cComp, id_orig_arel_comp_lshift,   rubun_id_lshift);
                            rb_alias(cComp, id_orig_arel_comp_add_bind, rb_intern("add_bind"));
                            rubun_define_rt_method(cComp, "<<", rubun_arel_comp_lshift, 1, (void *)rubun_arel_comp_lshift, 1, 0, 0);
                            rb_define_method(cComp, "add_bind", rubun_arel_comp_add_bind, 1);
                        }
                    }
                }
            }
        }
    }
    /* SimpleDelegator#__getobj__ */
    ID id_sd = rb_intern("SimpleDelegator");
    if (!done_sd && rb_const_defined_at(rb_cObject, id_sd) && NIL_P(rb_autoload_p(rb_cObject, id_sd))) {
        VALUE cSD = rb_const_get_at(rb_cObject, id_sd);
        if (RB_TYPE_P(cSD, T_CLASS) && rb_method_boundp(cSD, rb_intern("__getobj__"), 0)) {
            done_sd = 1;
            rubun_define_rt_method(cSD, "__getobj__", rubun_sd_getobj, 0, (void *)rubun_sd_getobj, 0, 0, 0);
        }
    }
    /* Rack::Headers */
    ID id_rack = rb_intern("Rack");
    if (rb_const_defined_at(rb_cObject, id_rack) && NIL_P(rb_autoload_p(rb_cObject, id_rack))) {
        VALUE mRack = rb_const_get_at(rb_cObject, id_rack);
        ID id_hdrs = rb_intern("Headers");
        if (RB_TYPE_P(mRack, T_MODULE) && rb_const_defined_at(mRack, id_hdrs) && NIL_P(rb_autoload_p(mRack, id_hdrs))) {
            rubun_cRackHeaders = rb_const_get_at(mRack, id_hdrs);
            id_orig_rh_aref  = rb_intern("_rubun_orig_rh_aref");
            id_orig_rh_aset  = rb_intern("_rubun_orig_rh_aset");
            id_orig_rh_key_p = rb_intern("_rubun_orig_rh_key_p");
            if (RB_TYPE_P(rubun_cRackHeaders, T_CLASS) && !rb_method_boundp(rubun_cRackHeaders, id_orig_rh_aref, 0)) {
                rb_alias(rubun_cRackHeaders, id_orig_rh_aref, rubun_id_aref);
                rb_alias(rubun_cRackHeaders, id_orig_rh_aset, rubun_id_aset);
                rb_alias(rubun_cRackHeaders, id_orig_rh_key_p, rubun_id_key_p);
                rubun_define_rt_method(rubun_cRackHeaders, "[]",       rubun_rh_aref,  1, (void *)rubun_rh_aref,  1, 0, 0);
                rubun_define_rt_method(rubun_cRackHeaders, "[]=",      rubun_rh_aset,  2, (void *)rubun_rh_aset,  2, 0, 0);
                rubun_define_rt_method(rubun_cRackHeaders, "key?",     rubun_rh_key_p, 1, (void *)rubun_rh_key_p, 1, 0, 0);
                rubun_define_rt_method(rubun_cRackHeaders, "has_key?", rubun_rh_key_p, 1, (void *)rubun_rh_key_p, 1, 0, 0);
                rubun_define_rt_method(rubun_cRackHeaders, "include?", rubun_rh_key_p, 1, (void *)rubun_rh_key_p, 1, 0, 0);
                rubun_define_rt_method(rubun_cRackHeaders, "member?",  rubun_rh_key_p, 1, (void *)rubun_rh_key_p, 1, 0, 0);
            }
        }
    }
    /* Pathname#join */
    ID id_pn = rb_intern("Pathname");
    if (rb_const_defined_at(rb_cObject, id_pn) && NIL_P(rb_autoload_p(rb_cObject, id_pn))) {
        rubun_cPathname = rb_const_get_at(rb_cObject, id_pn);
        id_ivar_path = rb_intern("@path");
        id_orig_pathname_join = rb_intern("_rubun_orig_pathname_join");
        if (RB_TYPE_P(rubun_cPathname, T_CLASS) && !rb_method_boundp(rubun_cPathname, id_orig_pathname_join, 0)) {
            rb_alias(rubun_cPathname, id_orig_pathname_join, rubun_id_join);
            rubun_define_rt_method(rubun_cPathname, "join", rubun_pathname_join, -1, (void *)rubun_pathname_join, -1, 0, 0);
        }
    }
    /* Logger::LogDevice#write & Logger#add */
    ID id_logger = rb_intern("Logger");
    if (rb_const_defined_at(rb_cObject, id_logger) && NIL_P(rb_autoload_p(rb_cObject, id_logger))) {
        VALUE cLogger = rb_const_get_at(rb_cObject, id_logger);
        id_ivar_logdev     = rb_intern("@logdev");
        id_ivar_level      = rb_intern("@level");
        id_orig_logger_add = rb_intern("_rubun_orig_logger_add");
        if (RB_TYPE_P(cLogger, T_CLASS) && !rb_method_boundp(cLogger, id_orig_logger_add, 0) &&
            rb_method_boundp(cLogger, rb_intern("add"), 0)) {
            rb_alias(cLogger, id_orig_logger_add, rb_intern("add"));
            rb_define_method(cLogger, "add", rubun_logger_add, -1);
            rb_define_method(cLogger, "log", rubun_logger_add, -1);
        }
        ID id_ld = rb_intern("LogDevice");
        if (RB_TYPE_P(cLogger, T_CLASS) && rb_const_defined_at(cLogger, id_ld) && NIL_P(rb_autoload_p(cLogger, id_ld))) {
            VALUE cLD = rb_const_get_at(cLogger, id_ld);
            rubun_cLogDevice = cLD;
            id_ivar_dev          = rb_intern("@dev");
            id_ivar_shift_age    = rb_intern("@shift_age");
            id_write_m           = rb_intern("write");
            id_orig_logdev_write = rb_intern("_rubun_orig_logdev_write");
            if (RB_TYPE_P(cLD, T_CLASS) && !rb_method_boundp(cLD, id_orig_logdev_write, 0)) {
                rb_alias(cLD, id_orig_logdev_write, id_write_m);
                rubun_define_rt_method(cLD, "write", rubun_logdev_write, 1, (void *)rubun_logdev_write, 1, 0, 0);
            }
        }
    }

    /* ── Wave 10 Fast Paths: HTML/ERB/OutputBuffer, Callbacks, Notifications, Rack::Request::Env, Concurrent::Map, MutationTracker, ClassAttribute, ErrorHighlight ── */
    id_ivar_env            = rb_intern("@env");
    id_ivar_user_conditions = rb_intern("@user_conditions");
    id_ivar_halted_lambda  = rb_intern("@halted_lambda");
    id_ivar_user_callback  = rb_intern("@user_callback");
    id_ivar_filter         = rb_intern("@filter");
    id_ivar_name           = rb_intern("@name");
    id_ivar_halting        = rb_intern("@halting");
    id_ivar_before         = rb_intern("@before");
    id_ivar_after          = rb_intern("@after");
    id_ivar_chain          = rb_intern("@chain");
    id_ivar_all_callbacks  = rb_intern("@all_callbacks");
    id_ivar_call_template  = rb_intern("@call_template");
    id_ivar_forced_changes = rb_intern("@forced_changes");
    id_ivar_orig_attr      = rb_intern("@original_attribute");
    id_halted_callback_hook = rb_intern("halted_callback_hook");
    id_redefine_m          = rb_intern("redefine");
    id___callbacks         = rb_intern("__callbacks");
    rubun_sym_abort        = ID2SYM(rb_intern("abort"));

    /* Install NEON SIMD HTML escaper, ActionView OutputBuffer/TagBuilder/dom_id, Routing UrlHelper, and AOT ERB hooks */
    rubun_erb_install_fastpaths();

    if (rb_const_defined_at(rb_cObject, id_as) && NIL_P(rb_autoload_p(rb_cObject, id_as))) {
        VALUE mAS = rb_const_get_at(rb_cObject, id_as);
        if (RB_TYPE_P(mAS, T_MODULE)) {
            ID id_ltsl2 = rb_intern("LoggerThreadSafeLevel");
            if (rb_const_defined_at(mAS, id_ltsl2) && NIL_P(rb_autoload_p(mAS, id_ltsl2))) {
                rubun_mLTSL = rb_const_get_at(mAS, id_ltsl2);
            }
            /* ActiveSupport::Callbacks::Filters::Before/After & CallbackSequence */
            ID id_cbs = rb_intern("Callbacks");
            if (rb_const_defined_at(mAS, id_cbs) && NIL_P(rb_autoload_p(mAS, id_cbs))) {
                VALUE mCB = rb_const_get_at(mAS, id_cbs);
                if (RB_TYPE_P(mCB, T_MODULE)) {
                    ID id_cc = rb_intern("CallbackChain");
                    if (rb_const_defined_at(mCB, id_cc)) {
                        VALUE cCC = rb_const_get_at(mCB, id_cc);
                        rubun_cCbChain = cCC;
                        ID id_dt = rb_intern("DEFAULT_TERMINATOR");
                        if (RB_TYPE_P(cCC, T_CLASS) && rb_const_defined_at(cCC, id_dt)) {
                            rubun_default_terminator = rb_const_get_at(cCC, id_dt);
                        }
                    }
                    ID id_flt = rb_intern("Filters");
                    if (rb_const_defined_at(mCB, id_flt)) {
                        VALUE mFlt = rb_const_get_at(mCB, id_flt);
                        if (RB_TYPE_P(mFlt, T_MODULE)) {
                            ID id_env2 = rb_intern("Environment");
                            if (rb_const_defined_at(mFlt, id_env2)) rubun_cCbEnv = rb_const_get_at(mFlt, id_env2);
                            ID id_bef = rb_intern("Before"), id_aft = rb_intern("After");
                            if (rb_const_defined_at(mFlt, id_bef)) {
                                rubun_cCbBefore = rb_const_get_at(mFlt, id_bef);
                                id_orig_cb_before_call = rb_intern("_rubun_orig_cb_before_call");
                                if (RB_TYPE_P(rubun_cCbBefore, T_CLASS) && !rb_method_boundp(rubun_cCbBefore, id_orig_cb_before_call, 0)) {
                                    rb_alias(rubun_cCbBefore, id_orig_cb_before_call, rubun_id_call);
                                    rubun_define_rt_method(rubun_cCbBefore, "call", rubun_cb_before_call, 1, (void *)rubun_cb_before_call, 1, 0, 0);
                                }
                            }
                            if (rb_const_defined_at(mFlt, id_aft)) {
                                rubun_cCbAfter = rb_const_get_at(mFlt, id_aft);
                                id_orig_cb_after_call = rb_intern("_rubun_orig_cb_after_call");
                                if (RB_TYPE_P(rubun_cCbAfter, T_CLASS) && !rb_method_boundp(rubun_cCbAfter, id_orig_cb_after_call, 0)) {
                                    rb_alias(rubun_cCbAfter, id_orig_cb_after_call, rubun_id_call);
                                    rubun_define_rt_method(rubun_cCbAfter, "call", rubun_cb_after_call, 1, (void *)rubun_cb_after_call, 1, 0, 0);
                                }
                            }
                        }
                    }
                    ID id_cs = rb_intern("CallbackSequence");
                    if (!done_cs && rb_const_defined_at(mCB, id_cs)) {
                        VALUE cCS = rb_const_get_at(mCB, id_cs);
                        rubun_cCbSeq = cCS;
                        if (RB_TYPE_P(cCS, T_CLASS)) {
                            done_cs = 1;
                            rubun_define_rt_method(cCS, "invoke_before", rubun_cb_seq_invoke_before, 1, (void *)rubun_cb_seq_invoke_before, 1, 0, 0);
                            rubun_define_rt_method(cCS, "invoke_after",  rubun_cb_seq_invoke_after,  1, (void *)rubun_cb_seq_invoke_after,  1, 0, 0);
                        }
                    }
                    id_orig_run_callbacks = rb_intern("_rubun_orig_run_callbacks");
                    if (!NIL_P(rubun_cCbEnv) && !NIL_P(rubun_cCbChain) && !NIL_P(rubun_cCbSeq) &&
                        !rb_method_boundp(mCB, id_orig_run_callbacks, 0) &&
                        rb_method_boundp(mCB, rb_intern("run_callbacks"), 0)) {
                        rb_alias(mCB, id_orig_run_callbacks, rb_intern("run_callbacks"));
                        rb_define_method(mCB, "run_callbacks", rubun_run_callbacks, -1);
                    }
                }
            }
            /* ActiveSupport::Notifications::FanoutIteration#iterate_guarding_exceptions */
            ID id_notif2 = rb_intern("Notifications");
            if (rb_const_defined_at(mAS, id_notif2) && NIL_P(rb_autoload_p(mAS, id_notif2))) {
                VALUE mNotif = rb_const_get_at(mAS, id_notif2);
                if (RB_TYPE_P(mNotif, T_MODULE)) {
                    ID id_ise = rb_intern("InstrumentationSubscriberError");
                    if (rb_const_defined_at(mNotif, id_ise)) rubun_cInstrSubErr = rb_const_get_at(mNotif, id_ise);
                    ID id_fi = rb_intern("FanoutIteration");
                    if (rb_const_defined_at(mNotif, id_fi) && NIL_P(rb_autoload_p(mNotif, id_fi))) {
                        VALUE mFI = rb_const_get_at(mNotif, id_fi);
                        id_orig_fanout_iter = rb_intern("_rubun_orig_fanout_iter");
                        if (RB_TYPE_P(mFI, T_MODULE) && !rb_method_boundp(mFI, id_orig_fanout_iter, 0)) {
                            rb_alias(mFI, id_orig_fanout_iter, rb_intern("iterate_guarding_exceptions"));
                            rb_define_private_method(mFI, "iterate_guarding_exceptions", rubun_fanout_iterate, 1);
                        }
                    }
                    ID id_fo = rb_intern("Fanout");
                    if (rb_const_defined_at(mNotif, id_fo) && NIL_P(rb_autoload_p(mNotif, id_fo))) {
                        VALUE cFO = rb_const_get_at(mNotif, id_fo);
                        if (RB_TYPE_P(cFO, T_CLASS)) {
                            ID id_nh = rb_intern("NullHandle"), id_bg = rb_intern("BaseGroup");
                            if (rb_const_defined_at(cFO, id_nh)) rubun_cFanoutNullHandle = rb_const_get_at(cFO, id_nh);
                            id_orig_fanout_groups_for   = rb_intern("_rubun_orig_fanout_groups_for");
                            id_orig_fanout_build_handle = rb_intern("_rubun_orig_fanout_build_handle");
                            if (!rb_method_boundp(cFO, id_orig_fanout_groups_for, 0) && rb_method_boundp(cFO, rb_intern("groups_for"), 0)) {
                                rb_alias(cFO, id_orig_fanout_groups_for,   rb_intern("groups_for"));
                                rb_alias(cFO, id_orig_fanout_build_handle, rb_intern("build_handle"));
                                rubun_define_rt_method(cFO, "groups_for",   rubun_fanout_groups_for,   1, (void *)rubun_fanout_groups_for,   1, 0, 0);
                                rubun_define_rt_method(cFO, "build_handle", rubun_fanout_build_handle, 3, (void *)rubun_fanout_build_handle, 3, 0, 0);
                            }
                            if (rb_const_defined_at(cFO, id_bg)) {
                                VALUE cBG = rb_const_get_at(cFO, id_bg);
                                id_orig_bg_each = rb_intern("_rubun_orig_bg_each");
                                if (RB_TYPE_P(cBG, T_CLASS) && !rb_method_boundp(cBG, id_orig_bg_each, 0) && rb_method_boundp(cBG, rubun_id_each, 0)) {
                                    rb_alias(cBG, id_orig_bg_each, rubun_id_each);
                                    rb_define_method(cBG, "each", rubun_fanout_bg_each, 0);
                                }
                            }
                        }
                    }
                }
            }
            /* ActiveSupport::ClassAttribute */
            ID id_ca = rb_intern("ClassAttribute");
            if (rb_const_defined_at(mAS, id_ca) && NIL_P(rb_autoload_p(mAS, id_ca))) {
                rubun_mClassAttr = rb_const_get_at(mAS, id_ca);
            }
        }
    }

    /* Rack::Request::Env#fetch_header / get_header / has_header? / set_header */
    if (rb_const_defined_at(rb_cObject, id_rack) && NIL_P(rb_autoload_p(rb_cObject, id_rack))) {
        VALUE mRack = rb_const_get_at(rb_cObject, id_rack);
        ID id_req = rb_intern("Request");
        if (RB_TYPE_P(mRack, T_MODULE) && rb_const_defined_at(mRack, id_req) && NIL_P(rb_autoload_p(mRack, id_req))) {
            VALUE cReq = rb_const_get_at(mRack, id_req);
            ID id_env = rb_intern("Env");
            if (RB_TYPE_P(cReq, T_CLASS) && rb_const_defined_at(cReq, id_env) && NIL_P(rb_autoload_p(cReq, id_env))) {
                VALUE mEnv = rb_const_get_at(cReq, id_env);
                id_orig_fetch_header = rb_intern("_rubun_orig_fetch_header");
                id_orig_get_header   = rb_intern("_rubun_orig_get_header");
                id_orig_has_header   = rb_intern("_rubun_orig_has_header");
                id_orig_set_header   = rb_intern("_rubun_orig_set_header");
                if (RB_TYPE_P(mEnv, T_MODULE) && !rb_method_boundp(mEnv, id_orig_fetch_header, 0)) {
                    rb_alias(mEnv, id_orig_fetch_header, rb_intern("fetch_header"));
                    rb_alias(mEnv, id_orig_get_header,   rb_intern("get_header"));
                    rb_alias(mEnv, id_orig_has_header,   rb_intern("has_header?"));
                    rb_alias(mEnv, id_orig_set_header,   rb_intern("set_header"));
                    rubun_define_rt_method(mEnv, "fetch_header", rubun_req_fetch_header, 1, (void *)rubun_req_fetch_header_nb, 1, 0, 0);
                    rubun_define_rt_method(mEnv, "get_header",   rubun_req_get_header,   1, (void *)rubun_req_get_header,      1, 0, 0);
                    rubun_define_rt_method(mEnv, "has_header?",  rubun_req_has_header_p, 1, (void *)rubun_req_has_header_p,    1, 0, 0);
                    rubun_define_rt_method(mEnv, "set_header",   rubun_req_set_header,   2, (void *)rubun_req_set_header,      2, 0, 0);
                }
            }
        }
    }

    /* Concurrent::Map#fetch & #fetch_or_store */
    ID id_conc = rb_intern("Concurrent");
    if (rb_const_defined_at(rb_cObject, id_conc) && NIL_P(rb_autoload_p(rb_cObject, id_conc))) {
        VALUE mConc = rb_const_get_at(rb_cObject, id_conc);
        ID id_map = rb_intern("Map");
        if (RB_TYPE_P(mConc, T_MODULE) && rb_const_defined_at(mConc, id_map) && NIL_P(rb_autoload_p(mConc, id_map))) {
            VALUE cMap = rb_const_get_at(mConc, id_map);
            id_ivar_backend           = rb_intern("@backend");
            id_orig_cm_fetch          = rb_intern("_rubun_orig_cm_fetch");
            id_orig_cm_fetch_or_store = rb_intern("_rubun_orig_cm_fetch_or_store");
            if (RB_TYPE_P(cMap, T_CLASS) && !rb_method_boundp(cMap, id_orig_cm_fetch, 0)) {
                rb_alias(cMap, id_orig_cm_fetch,          rubun_id_fetch);
                rb_alias(cMap, id_orig_cm_fetch_or_store, rb_intern("fetch_or_store"));
                rubun_define_rt_method(cMap, "fetch",          rubun_cm_fetch,          -1, (void *)rubun_cm_fetch_nb, 1, 0, 0);
                rb_define_method(cMap, "fetch_or_store", rubun_cm_fetch_or_store, -1);
            }
        }
    }

    /* ActiveModel::AttributeMutationTracker#changed? */
    if (rb_const_defined_at(rb_cObject, id_am) && NIL_P(rb_autoload_p(rb_cObject, id_am))) {
        VALUE mAM = rb_const_get_at(rb_cObject, id_am);
        ID id_amt = rb_intern("AttributeMutationTracker");
        if (RB_TYPE_P(mAM, T_MODULE) && rb_const_defined_at(mAM, id_amt) && NIL_P(rb_autoload_p(mAM, id_amt))) {
            VALUE cAMT = rb_const_get_at(mAM, id_amt);
            id_orig_mt_changed_p      = rb_intern("_rubun_orig_mt_changed_p");
            id_orig_mt_change_to_attr = rb_intern("_rubun_orig_mt_change_to_attr");
            if (RB_TYPE_P(cAMT, T_CLASS) && !rb_method_boundp(cAMT, id_orig_mt_changed_p, 0)) {
                rb_alias(cAMT, id_orig_mt_changed_p,      rb_intern("changed?"));
                rb_alias(cAMT, id_orig_mt_change_to_attr, rb_intern("change_to_attribute"));
                rubun_define_rt_method(cAMT, "changed?",            rubun_mt_changed_p,      -1, (void *)rubun_mt_changed_p_nb,  1, 0, 0);
                rubun_define_rt_method(cAMT, "change_to_attribute", rubun_mt_change_to_attr,  1, (void *)rubun_mt_change_to_attr, 1, 0, 0);
            }
        }
    }

    /* Expose 2-instruction C class_attribute & DelegateClass installers */
    if (!done_eval && !NIL_P(rubun_mRT)) {
        rb_define_singleton_method(rubun_mRT, "_install_fast_class_attr", rubun_install_fast_class_attr_m, -1);
        rb_define_singleton_method(rubun_mRT, "_install_dc_getobj",       rubun_install_dc_getobj_m,        1);
    }
    rubun_installing = 0;

    if (done_eval) return;
    done_eval = 1;

    /* Convert hot Rails __class_attr_* + un-overridden public class_attribute readers + DelegateClass#__getobj__ + ErrorHighlight memo */
    rb_eval_string(
        "if defined?(::ActiveSupport::ClassAttribute) && !defined?(::Rubun::ClassAttrFastInstalled)\n"
        "  ::Rubun.const_set(:ClassAttrFastInstalled, true)\n"
        "  ca_custom_classes = Hash.new { |h, k| h[k] = [] }\n"
        "  ca_all_names = {}\n"
        "  setup_ca = -> do\n"
        "    ObjectSpace.each_object(Module) do |k|\n"
        "      next if k.singleton_class?\n"
        "      sc = k.singleton_class\n"
        "      sc.private_instance_methods(false).each do |m|\n"
        "        ms = m.to_s\n"
        "        next unless ms.start_with?('__class_attr_') && !ms.end_with?('=')\n"
        "        ca_all_names[ms.delete_prefix('__class_attr_').to_sym] = true\n"
        "      end\n"
        "    end\n"
        "    is_std_ca = ->(um, base_sym, allow_c) do\n"
        "      iseq = RubyVM::InstructionSequence.of(um)\n"
        "      return allow_c if iseq.nil?\n"
        "      body = iseq.to_a[13]\n"
        "      return false unless body.is_a?(Array)\n"
        "      insns = body.select { |x| x.is_a?(Array) }\n"
        "      insns.length <= 3 && insns.any? { |ins| ins[0] == :opt_send_without_block && ins[1].is_a?(Hash) && ins[1][:mid] == :\"__class_attr_#{base_sym}\" }\n"
        "    end\n"
        "    ::Rubun.const_set(:CA_IS_STD, is_std_ca)\n"
        "    ObjectSpace.each_object(Module) do |k|\n"
        "      next if k.singleton_class?\n"
        "      sc = k.singleton_class\n"
        "      (sc.public_instance_methods(false) + sc.protected_instance_methods(false) + sc.private_instance_methods(false)).each do |m|\n"
        "        next unless ca_all_names[m]\n"
        "        unless is_std_ca.call(sc.instance_method(m), m, false)\n"
        "          ca_custom_classes[m] << k\n"
        "        end\n"
        "      end\n"
        "    end\n"
        "    ca_safe_for = ->(klass, base) do\n"
        "      list = ca_custom_classes[base]\n"
        "      return true if list.empty?\n"
        "      list.none? { |c| ((klass <= c) || (c <= klass)) rescue true }\n"
        "    end\n"
        "    ::Rubun.const_set(:CA_SAFE_FOR, ca_safe_for)\n"
        "    priority = []\n"
        "    priority << ::ActiveRecord::Base if defined?(::ActiveRecord::Base)\n"
        "    priority << ::ActionController::Base if defined?(::ActionController::Base)\n"
        "    priority << ::ActionController::API if defined?(::ActionController::API)\n"
        "    priority << ::AbstractController::Base if defined?(::AbstractController::Base)\n"
        "    priority << ::ActionView::Base if defined?(::ActionView::Base)\n"
        "    priority << ::ApplicationRecord if defined?(::ApplicationRecord)\n"
        "    priority << ::Site if defined?(::Site)\n"
        "    seen = {}.compare_by_identity\n"
        "    install_ca = ->(klass) do\n"
        "      return if seen[klass] || klass.singleton_class?\n"
        "      seen[klass] = true\n"
        "      scls = klass.singleton_class\n"
        "      scls.private_instance_methods(false).each do |m|\n"
        "        ms = m.to_s\n"
        "        next unless ms.start_with?('__class_attr_') && !ms.end_with?('=')\n"
        "        loc = scls.instance_method(m).source_location\n"
        "        next unless loc && loc[0].end_with?('active_support/class_attribute.rb')\n"
        "        val = klass.__send__(m)\n"
        "        base = ms.delete_prefix('__class_attr_').to_sym\n"
        "        pub_vis = -1\n"
        "        if ca_safe_for.call(klass, base)\n"
        "          if scls.public_method_defined?(base, true)\n"
        "            pub_vis = 0\n"
        "          elsif scls.protected_method_defined?(base, true)\n"
        "            pub_vis = 2\n"
        "          elsif scls.private_method_defined?(base, true)\n"
        "            pub_vis = 1\n"
        "          end\n"
        "        end\n"
        "        break unless ::Rubun::RT._install_fast_class_attr(klass, base, m, val, pub_vis)\n"
        "      end\n"
        "    end\n"
        "    priority.each(&install_ca)\n"
        "    ObjectSpace.each_object(Module, &install_ca)\n"
        "  end\n"
        "  if defined?(::ActiveSupport) && ::ActiveSupport.respond_to?(:deprecator)\n"
        "    ::ActiveSupport.deprecator.silence(&setup_ca)\n"
        "  else\n"
        "    setup_ca.call\n"
        "  end\n"
        "  ::ActiveSupport::ClassAttribute.singleton_class.prepend(Module.new do\n"
        "    def redefine(owner, name, namespaced_name, value)\n"
        "      unless owner.singleton_class?\n"
        "        base = name.to_sym\n"
        "        pub_vis = -1\n"
        "        if ::Rubun::CA_SAFE_FOR.call(owner, base)\n"
        "          scls = owner.singleton_class\n"
        "          if scls.public_method_defined?(base, true)\n"
        "            pub_vis = 0 if ::Rubun::CA_IS_STD.call(scls.instance_method(base), base, true)\n"
        "          elsif scls.protected_method_defined?(base, true)\n"
        "            pub_vis = 2 if ::Rubun::CA_IS_STD.call(scls.instance_method(base), base, true)\n"
        "          elsif scls.private_method_defined?(base, true)\n"
        "            pub_vis = 1 if ::Rubun::CA_IS_STD.call(scls.instance_method(base), base, true)\n"
        "          end\n"
        "        end\n"
        "        return if ::Rubun::RT._install_fast_class_attr(owner, base, namespaced_name.to_sym, value, pub_vis)\n"
        "      end\n"
        "      super\n"
        "    end\n"
        "  end)\n"
        "end\n"
        "if defined?(::Delegator) && !defined?(::Rubun::DelegateFastInstalled)\n"
        "  ::Rubun.const_set(:DelegateFastInstalled, true)\n"
        "  ObjectSpace.each_object(Class) do |k|\n"
        "    next unless k < ::Delegator\n"
        "    next if defined?(::SimpleDelegator) && (k == ::SimpleDelegator || k < ::SimpleDelegator)\n"
        "    next unless k.instance_methods(false).include?(:__getobj__)\n"
        "    loc = k.instance_method(:__getobj__).source_location\n"
        "    next unless loc && loc[0].end_with?('/delegate.rb')\n"
        "    ::Rubun::RT._install_dc_getobj(k)\n"
        "  end\n"
        "  ::Kernel.prepend(Module.new do\n"
        "    def DelegateClass(superclass, &block)\n"
        "      k = super\n"
        "      ::Rubun::RT._install_dc_getobj(k) if k.is_a?(Class)\n"
        "      k\n"
        "    end\n"
        "  end)\n"
        "end\n"
        "if defined?(::ErrorHighlight) && !defined?(::Rubun::ErrorHighlightMemoInstalled)\n"
        "  ::Rubun.const_set(:ErrorHighlightMemoInstalled, true)\n"
        "  eh_cache = {}\n"
        "  ::ErrorHighlight.singleton_class.prepend(Module.new do\n"
        "    define_method(:spot) do |exc, **kw|\n"
        "      bt = kw[:backtrace_location] || exc.backtrace_locations&.first\n"
        "      if bt && (path = bt.absolute_path) && !kw[:point_type] && !kw[:script_lines]\n"
        "        key = [exc.class, path, bt.lineno, exc.respond_to?(:name) ? exc.name : nil]\n"
        "        return eh_cache[key] if eh_cache.key?(key)\n"
        "        return eh_cache[key] = super(exc, **kw)\n"
        "      end\n"
        "      super(exc, **kw)\n"
        "    end\n"
        "  end)\n"
        "end\n"
    );
}

void rubun_refresh_runtime_fastpaths(void) {
    rubun_install_hash_subclass_fastpaths();
}

void rubun_check_as_blank_sealed(void) {
    rubun_install_fileutils_fastpath();
    rubun_install_hash_subclass_fastpaths();
    /* Seal fast C blank?/present? only if ActiveSupport defined String#blank? and Object#present? */
    if (rb_method_boundp(rb_cString, rubun_id_blank_p, 0) &&
        rb_method_boundp(rb_cObject, rubun_id_present_p, 0) &&
        rb_method_boundp(rb_cNilClass, rubun_id_blank_p, 0) &&
        rb_const_defined(rb_cString, rb_intern("BLANK_RE"))) {
        rubun_as_blank_sealed = 1;
        rubun_installing = 1;
        /* Patch String/Nil/False/True/Array/Hash blank?/present? directly AND register in mt_table! */
        rubun_define_rt_method(rb_cString,     "blank?",   rubun_as_str_blank_m,    0, (void *)rubun_as_str_blank_m,    0, 0, 0);
        rubun_define_rt_method(rb_cString,     "present?", rubun_as_str_present_m,  0, (void *)rubun_as_str_present_m,  0, 0, 0);
        rubun_define_rt_method(rb_cString,     "presence", rubun_as_str_presence_m, 0, (void *)rubun_as_str_presence_m, 0, 0, 0);
        rubun_define_rt_method(rb_cNilClass,   "blank?",   rubun_as_nil_blank_m,    0, (void *)rubun_as_nil_blank_m,    0, 0, 0);
        rubun_define_rt_method(rb_cNilClass,   "present?", rubun_as_nil_present_m,  0, (void *)rubun_as_nil_present_m,  0, 0, 0);
        rubun_define_rt_method(rb_cNilClass,   "presence", rubun_as_nil_presence_m, 0, (void *)rubun_as_nil_presence_m, 0, 0, 0);
        rubun_define_rt_method(rb_cFalseClass, "blank?",   rubun_as_nil_blank_m,    0, (void *)rubun_as_nil_blank_m,    0, 0, 0);
        rubun_define_rt_method(rb_cFalseClass, "present?", rubun_as_nil_present_m,  0, (void *)rubun_as_nil_present_m,  0, 0, 0);
        rubun_define_rt_method(rb_cFalseClass, "presence", rubun_as_nil_presence_m, 0, (void *)rubun_as_nil_presence_m, 0, 0, 0);
        rubun_define_rt_method(rb_cTrueClass,  "blank?",   rubun_as_true_blank_m,   0, (void *)rubun_as_true_blank_m,   0, 0, 0);
        rubun_define_rt_method(rb_cTrueClass,  "present?", rubun_as_true_present_m, 0, (void *)rubun_as_true_present_m, 0, 0, 0);
        rubun_define_rt_method(rb_cArray,      "present?", rubun_as_ary_present_m,  0, (void *)rubun_as_ary_present_m,  0, 0, 0);
        rubun_define_rt_method(rb_cHash,       "present?", rubun_as_hash_present_m, 0, (void *)rubun_as_hash_present_m, 0, 0, 0);
        rubun_installing = 0;
    }
}

static VALUE rubun_hook_method_event(VALUE self, VALUE mod, VALUE sym) {
    ID id = SYMBOL_P(sym) ? SYM2ID(sym) : (NIL_P(sym) ? 0 : rb_to_id(sym));
    rubun_invalidate_method(mod, id);
    return Qnil;
}

static VALUE rubun_hook_singleton_event(VALUE self, VALUE obj, VALUE sym) {
    if (rubun_installing) return Qnil;
    ID id = SYMBOL_P(sym) ? SYM2ID(sym) : (NIL_P(sym) ? 0 : rb_to_id(sym));
    VALUE scls = rb_singleton_class(obj);
    rubun_invalidate_method(scls, id);
    return Qnil;
}

static VALUE rubun_hook_eval_event(VALUE self) {
    rubun_mixin_epoch += (1ULL << 32);
    rubun_const_epoch++;
    return Qnil;
}

static VALUE rubun_hook_check_eval_allowed(VALUE self) {
    if (rubun_disallow_eval) {
        rb_raise(rubun_eEvalError, "Code generation from strings disallowed for this context (--disallow-code-generation-from-strings)");
    }
    return Qnil;
}

/* ── GC Pinning ──────────────────────────────────────────────────────────── */
void rubun_gc_pin(VALUE v) {
    if (RB_SPECIAL_CONST_P(v)) return;
    if (!NIL_P(rubun_gc_roots)) {
        rb_ary_push(rubun_gc_roots, v);
    }
}

/* ── Runtime Initialization ──────────────────────────────────────────────── */
static int watchpoints_installed = 0;

static VALUE rubun_wp_require(int argc, VALUE *argv, VALUE self) {
    (void)self;
    VALUE res = rb_call_super(argc, argv);
    if (RUBUN_UNLIKELY(RTEST(res) && !rubun_in_inc_patch && rubun_inc_patch_cb != NULL)) {
        rubun_in_inc_patch = 1;
        VALUE path = (argc >= 1 && RB_TYPE_P(argv[0], T_STRING)) ? argv[0] : Qnil;
        rubun_inc_patch_cb(path);
        rubun_refresh_runtime_fastpaths();
        rubun_in_inc_patch = 0;
    }
    return res;
}

void rubun_register_incremental_patcher(rubun_inc_patch_cb_t cb) {
    rubun_inc_patch_cb = cb;
}

void rubun_install_watchpoints(void) {
    if (watchpoints_installed) return;
    watchpoints_installed = 1;
    rubun_installing = 1;
    VALUE mRubun = rb_define_module("Rubun");
    VALUE mModWP = rb_define_module_under(mRubun, "ModuleWatchpoint");
    rb_define_method(mModWP, "method_added",     rubun_wp_mod_method, 1);
    rb_define_method(mModWP, "method_removed",   rubun_wp_mod_method, 1);
    rb_define_method(mModWP, "method_undefined", rubun_wp_mod_method, 1);
    rb_define_method(mModWP, "include",          rubun_wp_mod_mixin, -1);
    rb_define_method(mModWP, "prepend",          rubun_wp_mod_mixin, -1);
    rb_prepend_module(rb_cModule, mModWP);

    VALUE mSingWP = rb_define_module_under(mRubun, "SingletonWatchpoint");
    rb_define_method(mSingWP, "singleton_method_added",     rubun_wp_singleton_method, 1);
    rb_define_method(mSingWP, "singleton_method_removed",   rubun_wp_singleton_method, 1);
    rb_define_method(mSingWP, "singleton_method_undefined", rubun_wp_singleton_method, 1);
    rb_prepend_module(rb_cBasicObject, mSingWP);

    if (rubun_inc_patch_cb != NULL) {
        VALUE mReqWP = rb_define_module_under(mRubun, "RequireWatchpoint");
        rb_define_method(mReqWP, "require", rubun_wp_require, -1);
        rb_prepend_module(rb_mKernel, mReqWP);
        rb_prepend_module(rb_singleton_class(rb_mKernel), mReqWP);
    }
    rubun_installing = 0;
}

static void rubun_rt_init_core(int disallow_eval, int sealed_builtins, int defer_watchpoints) {
    static int initialized = 0;
    if (initialized) return;
    initialized = 1;

    rubun_disallow_eval   = disallow_eval;
    rubun_sealed_builtins = sealed_builtins;
    rubun_mixin_epoch     = 0;
    memset(rubun_id_epoch, 0, sizeof(rubun_id_epoch));
    rubun_const_epoch     = 0;
    memset(rubun_ov, 0, sizeof(rubun_ov));

    rubun_gc_roots = rb_ary_new();
    rb_gc_register_mark_object(rubun_gc_roots);
    rubun_fstr_empty = rb_obj_freeze(rb_utf8_str_new("", 0));
    rubun_fstr_true  = rb_obj_freeze(rb_utf8_str_new("true", 4));
    rubun_fstr_false = rb_obj_freeze(rb_utf8_str_new("false", 5));
    rubun_gc_pin(rubun_fstr_empty);
    rubun_gc_pin(rubun_fstr_true);
    rubun_gc_pin(rubun_fstr_false);
    rubun_top_self = rb_eval_string("TOPLEVEL_BINDING.receiver");

    /* Intern common IDs */
    rubun_id_plus           = rb_intern("+");
    rubun_id_minus          = rb_intern("-");
    rubun_id_mul            = rb_intern("*");
    rubun_id_div            = rb_intern("/");
    rubun_id_mod            = rb_intern("%");
    rubun_id_pow            = rb_intern("**");
    rubun_id_lt             = rb_intern("<");
    rubun_id_le             = rb_intern("<=");
    rubun_id_gt             = rb_intern(">");
    rubun_id_ge             = rb_intern(">=");
    rubun_id_eq             = rb_intern("==");
    rubun_id_neq            = rb_intern("!=");
    rubun_id_eqq            = rb_intern("===");
    rubun_id_cmp            = rb_intern("<=>");
    rubun_id_lshift         = rb_intern("<<");
    rubun_id_rshift         = rb_intern(">>");
    rubun_id_band           = rb_intern("&");
    rubun_id_bor            = rb_intern("|");
    rubun_id_bxor           = rb_intern("^");
    rubun_id_uminus         = rb_intern("-@");
    rubun_id_uplus          = rb_intern("+@");
    rubun_id_tilde          = rb_intern("~");
    rubun_id_aref           = rb_intern("[]");
    rubun_id_aset           = rb_intern("[]=");
    rubun_id_to_s           = rb_intern("to_s");
    rubun_id_to_i           = rb_intern("to_i");
    rubun_id_to_f           = rb_intern("to_f");
    rubun_id_to_sym         = rb_intern("to_sym");
    rubun_id_to_a           = rb_intern("to_a");
    rubun_id_to_h           = rb_intern("to_h");
    rubun_id_length         = rb_intern("length");
    rubun_id_size           = rb_intern("size");
    rubun_id_bytesize       = rb_intern("bytesize");
    rubun_id_empty_p        = rb_intern("empty?");
    rubun_id_nil_p          = rb_intern("nil?");
    rubun_id_zero_p         = rb_intern("zero?");
    rubun_id_present_p      = rb_intern("present?");
    rubun_id_blank_p        = rb_intern("blank?");
    rubun_id_include_p      = rb_intern("include?");
    rubun_id_start_with_p   = rb_intern("start_with?");
    rubun_id_end_with_p     = rb_intern("end_with?");
    rubun_id_index          = rb_intern("index");
    rubun_id_split          = rb_intern("split");
    rubun_id_strip          = rb_intern("strip");
    rubun_id_downcase       = rb_intern("downcase");
    rubun_id_upcase         = rb_intern("upcase");
    rubun_id_dup            = rb_intern("dup");
    rubun_id_freeze         = rb_intern("freeze");
    rubun_id_push           = rb_intern("push");
    rubun_id_pop            = rb_intern("pop");
    rubun_id_first          = rb_intern("first");
    rubun_id_last           = rb_intern("last");
    rubun_id_join           = rb_intern("join");
    rubun_id_key_p          = rb_intern("key?");
    rubun_id_fetch          = rb_intern("fetch");
    rubun_id_delete         = rb_intern("delete");
    rubun_id_merge          = rb_intern("merge");
    rubun_id_keys           = rb_intern("keys");
    rubun_id_values         = rb_intern("values");
    rubun_id_each           = rb_intern("each");
    rubun_id_map            = rb_intern("map");
    rubun_id_select         = rb_intern("select");
    rubun_id_reject         = rb_intern("reject");
    rubun_id_new            = rb_intern("new");
    rubun_id_initialize     = rb_intern("initialize");
    rubun_id_call           = rb_intern("call");
    rubun_id_match_p        = rb_intern("match?");
    rubun_id_match          = rb_intern("match");
    rubun_id_gsub           = rb_intern("gsub");
    rubun_id_sub            = rb_intern("sub");
    rubun_id_is_a_p         = rb_intern("is_a?");
    rubun_id_respond_to_p   = rb_intern("respond_to?");
    rubun_id_eval           = rb_intern("eval");
    rubun_id_instance_eval  = rb_intern("instance_eval");
    rubun_id_class_eval     = rb_intern("class_eval");
    rubun_id_module_eval    = rb_intern("module_eval");
    rubun_id_method_missing = rb_intern("method_missing");
    rubun_id_format_percent = rb_intern("%");
    rubun_id_match_op       = rb_intern("=~");
    rubun_id_not_match_op   = rb_intern("!~");

    id_instance_method      = rb_intern("instance_method");
    id_owner                = rb_intern("owner");
    id_source_location      = rb_intern("source_location");
    id_to_ary               = rb_intern("to_ary");
    id_merge_bang           = rb_intern("merge!");
    id_module_eval          = rb_intern("module_eval");
    id_visibility_public    = rb_intern("public");
    id_visibility_private   = rb_intern("private");
    id_visibility_protected = rb_intern("protected");
    id___send__             = rb_intern("__send__");
    id__fcall_disp          = rb_intern("_fcall_disp");
    id__make_lambda         = rb_intern("_make_lambda");

    /* Ensure runtime overrides of nil?, is_a?, ===, class, new, allocate invalidate caches via per-ID epoch */
    id_class_m = rb_intern("class");
    id_allocate_m = rb_intern("allocate");
    aot_id_add(rubun_id_nil_p);
    aot_id_add(rubun_id_is_a_p);
    aot_id_add(rubun_id_eqq);
    aot_id_add(id_class_m);
    aot_id_add(rubun_id_new);
    aot_id_add(id_allocate_m);

    VALUE mRubun = rb_define_module("Rubun");
    rubun_eEvalError = rb_define_class_under(mRubun, "EvalError", rb_eSecurityError);
    VALUE mRT = rb_define_module_under(mRubun, "RT");
    rubun_mRT = mRT;
    rb_define_singleton_method(mRT, "_on_method", rubun_hook_method_event, 2);
    rb_define_singleton_method(mRT, "_on_singleton_method", rubun_hook_singleton_event, 2);
    rb_define_singleton_method(mRT, "_on_eval", rubun_hook_eval_event, 0);
    rb_define_singleton_method(mRT, "_check_eval", rubun_hook_check_eval_allowed, 0);
    rb_define_singleton_method(mRT, "_make_lambda", rubun_make_lambda_m, 0);
    rb_define_singleton_method(mRT, "_fcall_disp", rubun_fcall_disp_m, -1);

    /* Install pure-C method-redefinition watchpoints (deferred in patch/rails_test mode until activate_aot!) */
    if (!defer_watchpoints) {
        rubun_install_watchpoints();
    }

    rubun_installing = 1;
    if (disallow_eval) {
        rb_eval_string(
            "module ::Rubun::DisallowEvalKernel\n"
            "  def eval(*args, **kw, &blk); ::Rubun::RT._check_eval; super; end\n"
            "end\n"
            "::Kernel.prepend(::Rubun::DisallowEvalKernel)\n"
            "module ::Rubun::DisallowEvalBasic\n"
            "  def instance_eval(*args, &blk)\n"
            "    ::Rubun::RT._check_eval if !args.empty?\n"
            "    super\n"
            "  end\n"
            "end\n"
            "::BasicObject.prepend(::Rubun::DisallowEvalBasic)\n"
            "module ::Rubun::DisallowEvalMod\n"
            "  def class_eval(*args, &blk)\n"
            "    ::Rubun::RT._check_eval if !args.empty?\n"
            "    super\n"
            "  end\n"
            "  def module_eval(*args, &blk)\n"
            "    ::Rubun::RT._check_eval if !args.empty?\n"
            "    super\n"
            "  end\n"
            "end\n"
            "::Module.prepend(::Rubun::DisallowEvalMod)\n"
            "module ::Rubun::DisallowEvalBinding\n"
            "  def eval(*args, **kw, &blk); ::Rubun::RT._check_eval; super; end\n"
            "end\n"
            "::Binding.prepend(::Rubun::DisallowEvalBinding)\n"
        );
    }
    rubun_installing = 0;
}

void rubun_rt_init(int disallow_eval, int sealed_builtins) {
    rubun_rt_init_core(disallow_eval, sealed_builtins, 0);
}

void rubun_rt_init_deferred(int disallow_eval, int sealed_builtins) {
    rubun_rt_init_core(disallow_eval, sealed_builtins, 1);
}

/* ── Method & Attr Installation ──────────────────────────────────────────── */
void rubun_install_method(
    VALUE klass,
    ID id,
    VALUE (*cruby_wrapper)(),
    int cruby_arity,
    void *fast_fn,
    int fast_arity,
    int slot_id,
    int is_singleton,
    int visibility
) {
    rubun_installing = 1;
    VALUE target = klass;
    if (is_singleton) {
        rb_define_singleton_method(klass, rb_id2name(id), cruby_wrapper, cruby_arity);
        target = rb_singleton_class(klass);
    } else if (visibility == 1) {
        rb_define_private_method(klass, rb_id2name(id), cruby_wrapper, cruby_arity);
    } else if (visibility == 2) {
        rb_define_protected_method(klass, rb_id2name(id), cruby_wrapper, cruby_arity);
    } else {
        rb_define_method(klass, rb_id2name(id), cruby_wrapper, cruby_arity);
    }
    mt_put(target, id, fast_fn, fast_arity, 0, slot_id, visibility);
    aot_id_add(id);
    id_slot_register(id, slot_id);
    if (slot_id >= 0 && slot_id < RUBUN_MAX_METHODS) {
        rubun_ov[slot_id] = 0;
    }
    rubun_id_epoch[rubun_id_epoch_bucket(id)]++;
    rubun_installing = 0;
}

void rubun_install_attr_reader(VALUE klass, ID method_id, ID ivar_id, int slot_id, int visibility) {
    rubun_installing = 1;
    rb_attr(klass, method_id, 1, 0, Qtrue);
    if (visibility == 1) {
        VALUE sym = ID2SYM(method_id);
        rb_funcallv(klass, id_visibility_private, 1, &sym);
    } else if (visibility == 2) {
        VALUE sym = ID2SYM(method_id);
        rb_funcallv(klass, id_visibility_protected, 1, &sym);
    }
    mt_put(klass, method_id, NULL, -2, ivar_id, slot_id, visibility);
    aot_id_add(method_id);
    id_slot_register(method_id, slot_id);
    if (slot_id >= 0 && slot_id < RUBUN_MAX_METHODS) {
        rubun_ov[slot_id] = 0;
    }
    rubun_installing = 0;
}

void rubun_install_attr_writer(VALUE klass, ID method_id, ID ivar_id, int slot_id, int visibility) {
    rubun_installing = 1;
    /* rb_attr expects the base name without '=' when write=1 */
    const char *mname = rb_id2name(method_id);
    size_t len = strlen(mname);
    if (len > 1 && mname[len - 1] == '=') {
        char *base = (char *)malloc(len);
        memcpy(base, mname, len - 1);
        base[len - 1] = '\0';
        rb_attr(klass, rb_intern(base), 0, 1, Qtrue);
        free(base);
    }
    if (visibility == 1) {
        VALUE sym = ID2SYM(method_id);
        rb_funcallv(klass, id_visibility_private, 1, &sym);
    } else if (visibility == 2) {
        VALUE sym = ID2SYM(method_id);
        rb_funcallv(klass, id_visibility_protected, 1, &sym);
    }
    mt_put(klass, method_id, NULL, -3, ivar_id, slot_id, visibility);
    aot_id_add(method_id);
    id_slot_register(method_id, slot_id);
    if (slot_id >= 0 && slot_id < RUBUN_MAX_METHODS) {
        rubun_ov[slot_id] = 0;
    }
    rubun_installing = 0;
}

void rubun_install_dual_method(VALUE klass, ID id, void *fast_fn, int fast_arity, int slot_id, int is_singleton, int visibility) {
    VALUE target = is_singleton ? rb_singleton_class(klass) : klass;
    mt_put_ex(target, id, fast_fn, fast_arity, 0, slot_id, visibility, 1);
    aot_id_add(id);
    id_slot_register(id, slot_id);
    if (slot_id >= 0 && slot_id < RUBUN_MAX_METHODS) {
        rubun_ov[slot_id] = 0;
    }
    rubun_id_epoch[rubun_id_epoch_bucket(id)]++;
}

void rubun_install_dual_ivar(VALUE klass, ID method_id, ID ivar_id, int is_writer, int slot_id, int is_singleton, int visibility) {
    VALUE target = is_singleton ? rb_singleton_class(klass) : klass;
    mt_put_ex(target, method_id, NULL, is_writer ? -3 : -2, ivar_id, slot_id, visibility, 1);
    aot_id_add(method_id);
    id_slot_register(method_id, slot_id);
    if (slot_id >= 0 && slot_id < RUBUN_MAX_METHODS) {
        rubun_ov[slot_id] = 0;
    }
    rubun_id_epoch[rubun_id_epoch_bucket(method_id)]++;
}

void rubun_install_memo_ivar(VALUE klass, ID id, ID cold_id, VALUE (*wrapper)(VALUE), int slot_id, int is_singleton, int visibility) {
    VALUE target = is_singleton ? rb_singleton_class(klass) : klass;
    int prev_inst = rubun_installing;
    rubun_installing = 1;
    if (!rb_method_boundp(target, cold_id, 0)) {
        rb_alias(target, cold_id, id);
        VALUE sym = ID2SYM(cold_id);
        rb_funcallv(target, id_visibility_private, 1, &sym);
    }
    rubun_installing = prev_inst;
    rubun_install_method(klass, id, (VALUE (*)())wrapper, 0, (void *)wrapper, 0, slot_id, is_singleton, visibility);
}

void rubun_define_yarv_method(VALUE target_mod, const char *src, size_t len, const char *file, int line) {
    rubun_installing = 1;
    VALUE args[3];
    args[0] = rb_utf8_str_new(src, (long)len);
    args[1] = rb_utf8_str_new_cstr(file);
    args[2] = INT2FIX(line);
    rb_funcallv(target_mod, id_module_eval, 3, args);
    rubun_installing = 0;
}

/* ── Class / Module Definition ───────────────────────────────────────────── */
VALUE rubun_define_class(VALUE parent, const char *name, VALUE super) {
    ID id = rb_intern(name);
    if (rb_const_defined_at(parent, id)) {
        VALUE existing = rb_const_get_at(parent, id);
        if (RB_TYPE_P(existing, T_CLASS)) return existing;
    }
    rubun_const_epoch++;
    VALUE sup = NIL_P(super) ? rb_cObject : super;
    if (parent == rb_cObject) {
        return rb_define_class(name, sup);
    }
    return rb_define_class_under(parent, name, sup);
}

VALUE rubun_define_module(VALUE parent, const char *name) {
    ID id = rb_intern(name);
    if (rb_const_defined_at(parent, id)) {
        VALUE existing = rb_const_get_at(parent, id);
        if (RB_TYPE_P(existing, T_MODULE)) return existing;
    }
    rubun_const_epoch++;
    if (parent == rb_cObject) {
        return rb_define_module(name);
    }
    return rb_define_module_under(parent, name);
}

/* ── Lexical Constant Lookup ─────────────────────────────────────────────── */
VALUE rubun_const_get_nested_slow(RubunConstCache *cc, const VALUE *nesting, int nlen, VALUE self_val, ID id) {
    /* 0. If self is a Class/Module, check its singleton class (for `class << self; CONST = ...; end`) */
    if (RB_TYPE_P(self_val, T_CLASS) || RB_TYPE_P(self_val, T_MODULE)) {
        VALUE scls = rb_singleton_class(self_val);
        if (rb_const_defined_at(scls, id)) {
            VALUE v = rb_const_get_at(scls, id);
            cc->val = v;
            cc->epoch = rubun_const_epoch;
            rubun_gc_pin(v);
            return v;
        }
    }
    /* 1. Walk lexical enclosing modules/classes innermost-first */
    for (int i = nlen - 1; i >= 0; i--) {
        VALUE m = nesting[i];
        if (!NIL_P(m) && (RB_TYPE_P(m, T_CLASS) || RB_TYPE_P(m, T_MODULE))) {
            if (rb_const_defined_at(m, id)) {
                VALUE v = rb_const_get_at(m, id);
                cc->val = v;
                cc->epoch = rubun_const_epoch;
                rubun_gc_pin(v);
                return v;
            }
        }
    }
    /* 2. Walk ancestor chain of innermost enclosing module/class (if any) */
    if (nlen > 0) {
        VALUE inner = nesting[nlen - 1];
        if (!NIL_P(inner) && (RB_TYPE_P(inner, T_CLASS) || RB_TYPE_P(inner, T_MODULE))) {
            if (rb_const_defined(inner, id)) {
                VALUE v = rb_const_get(inner, id);
                cc->val = v;
                cc->epoch = rubun_const_epoch;
                rubun_gc_pin(v);
                return v;
            }
        }
    }
    /* 3. Walk receiver's class if self is a Class/Module */
    VALUE search = (RB_TYPE_P(self_val, T_CLASS) || RB_TYPE_P(self_val, T_MODULE))
        ? self_val : rb_class_of(self_val);
    if (rb_const_defined(search, id)) {
        VALUE v = rb_const_get(search, id);
        cc->val = v;
        cc->epoch = rubun_const_epoch;
        rubun_gc_pin(v);
        return v;
    }
    /* 4. Top-level Object (raises NameError via const_missing if not found) */
    VALUE v = rb_const_get(rb_cObject, id);
    cc->val = v;
    cc->epoch = rubun_const_epoch;
    rubun_gc_pin(v);
    return v;
}

VALUE rubun_const_get_path_slow(RubunConstCache *cc, VALUE base, ID id) {
    VALUE v = rb_const_get(base, id);
    cc->val = v;
    cc->epoch = rubun_const_epoch;
    rubun_gc_pin(v);
    return v;
}

void rubun_const_set(VALUE mod, ID id, VALUE val) {
    rubun_const_epoch++;
    if (rb_const_defined_at(mod, id)) {
        rb_const_remove(mod, id);
    }
    rb_const_set(mod, id, val);
}

/* ── IC Slow-Path Resolution (Exact CRuby MRO Verification!) ─────────────── */
typedef struct {
    VALUE klass;
    ID    id;
} LookupArg;

static VALUE lookup_instance_method_body(VALUE arg_ptr) {
    LookupArg *a = (LookupArg *)arg_ptr;
    VALUE sym = ID2SYM(a->id);
    return rb_funcallv(a->klass, id_instance_method, 1, &sym);
}

static RubunMethodEntry *rubun_resolve_aot_mro(VALUE recv_klass, ID id) {
    /* O(1) negative filter: if no AOT method with this name exists anywhere, return NULL immediately! */
    if (!aot_id_contains(id)) return NULL;

    /* Global 16384-entry MRO cache (handles BOTH positive & negative lookups without UnboundMethod alloc!) */
    uint64_t ep = rubun_epoch_for_id(id);
    size_t mslot = mt_hash(recv_klass, id) & (MRO_CACHE_CAP - 1);
    RubunMroCacheEntry *mc = &mro_cache[mslot];
    if (RUBUN_LIKELY(mc->klass == recv_klass && mc->id == id && mc->epoch == ep)) {
        return (RubunMethodEntry *)mc->entry;
    }

    int state = 0;
    LookupArg la = { recv_klass, id };
    VALUE um = rb_protect(lookup_instance_method_body, (VALUE)&la, &state);
    RubunMethodEntry *result = NULL;
    if (state != 0 || NIL_P(um)) {
        rb_set_errinfo(Qnil);
    } else {
        /* AOT C methods have source_location == nil; AOT attr_reader/attr_writer (-2/-3) may have
         * rb_attr's caller source_location in Ruby 4.0 and are guarded by e->overridden via ModuleWatchpoint! */
        VALUE owner = rb_funcallv(um, id_owner, 0, NULL);
        RubunMethodEntry *e = mt_get(owner, id);
        if (e && !e->overridden) {
            if (e->dual_entry || e->fast_arity == -2 || e->fast_arity == -3) {
                result = e;
            } else {
                VALUE loc = rb_funcallv(um, id_source_location, 0, NULL);
                if (NIL_P(loc)) {
                    result = e;
                }
            }
        }
    }
    mc->klass = recv_klass;
    mc->id    = id;
    mc->epoch = ep;
    mc->entry = result;
    rubun_gc_pin_class(recv_klass);
    return result;
}

static uint8_t rubun_pred_is_custom(RubunNilCacheEntry *table, VALUE rk, ID mid, VALUE std_owner);

static RubunMethodEntry *rubun_resolve_aot_new(VALUE klass, int argc) {
    if (!RB_TYPE_P(klass, T_CLASS) || argc < 0 || argc > 4) return NULL;
    VALUE scls = rb_singleton_class(klass);
    if (rubun_pred_is_custom(new_m_cache, scls, rubun_id_new, rb_cClass)) return NULL;
    if (rubun_pred_is_custom(alloc_m_cache, scls, id_allocate_m, rb_cClass)) return NULL;
    RubunMethodEntry *ie = rubun_resolve_aot_mro(klass, rubun_id_initialize);
    if (ie && ie->fast_arity == argc && ie->fast_fn != NULL) return ie;
    return NULL;
}

static inline void rubun_ic_populate(RubunIC *ic, VALUE rk, ID id, void *fn, int arity, ID ivar_id) {
    uint64_t ep = rubun_ic_epoch(id);
    if (ic->klass != rk && ic->klass != 0 && ic->epoch == ep) {
        ic->klass2    = ic->klass;
        ic->fn2       = ic->fn;
        ic->fn_arity2 = ic->fn_arity;
        ic->ivar_id2  = ic->ivar_id;
        ic->epoch2    = ic->epoch;
    }
    ic->klass    = rk;
    ic->fn       = fn;
    ic->fn_arity = arity;
    ic->ivar_id  = ivar_id;
    ic->epoch    = ep;
    rubun_gc_pin_class(rk);
}

VALUE rubun_ic_call0_slow(RubunIC *ic, VALUE recv, ID id) {
    VALUE rk = rb_class_of(recv);
    if (id == rubun_id_new && RB_TYPE_P(recv, T_CLASS)) {
        RubunMethodEntry *ie = rubun_resolve_aot_new(recv, 0);
        if (ie) {
            rubun_ic_populate(ic, rk, id, ie->fast_fn, -10, 0);
            VALUE obj = rb_obj_alloc(recv);
            ((rubun_fn0_t)ie->fast_fn)(obj);
            return obj;
        }
    }
    RubunMethodEntry *e = rubun_resolve_aot_mro(rk, id);
    if (e && (e->fast_arity == 0 || e->fast_arity == -1 || e->fast_arity == -2)) {
        rubun_ic_populate(ic, rk, id, e->fast_fn, e->fast_arity, e->ivar_id);
        if (e->fast_arity == 0)  return ((rubun_fn0_t)e->fast_fn)(recv);
        if (e->fast_arity == -2) return rubun_ivar_get_ic(&ic->ivc, recv, e->ivar_id);
        return ((rubun_fnv_t)e->fast_fn)(0, NULL, recv);
    }
    rubun_ic_populate(ic, rk, id, NULL, -4, 0);
    return rb_funcallv(recv, id, 0, NULL);
}

VALUE rubun_ic_call1_slow(RubunIC *ic, VALUE recv, ID id, VALUE a0) {
    VALUE rk = rb_class_of(recv);
    if (id == rubun_id_new && RB_TYPE_P(recv, T_CLASS)) {
        RubunMethodEntry *ie = rubun_resolve_aot_new(recv, 1);
        if (ie) {
            rubun_ic_populate(ic, rk, id, ie->fast_fn, -11, 0);
            VALUE obj = rb_obj_alloc(recv);
            ((rubun_fn1_t)ie->fast_fn)(obj, a0);
            return obj;
        }
    }
    RubunMethodEntry *e = rubun_resolve_aot_mro(rk, id);
    if (e && (e->fast_arity == 1 || e->fast_arity == -1 || e->fast_arity == -3)) {
        rubun_ic_populate(ic, rk, id, e->fast_fn, e->fast_arity, e->ivar_id);
        if (e->fast_arity == 1)  return ((rubun_fn1_t)e->fast_fn)(recv, a0);
        if (e->fast_arity == -3) return rubun_ivar_set_ic(&ic->ivc, recv, e->ivar_id, a0);
        VALUE argv[1] = { a0 };
        return ((rubun_fnv_t)e->fast_fn)(1, argv, recv);
    }
    rubun_ic_populate(ic, rk, id, NULL, -4, 0);
    return rb_funcallv(recv, id, 1, &a0);
}

VALUE rubun_ic_call2_slow(RubunIC *ic, VALUE recv, ID id, VALUE a0, VALUE a1) {
    VALUE rk = rb_class_of(recv);
    if (id == rubun_id_new && RB_TYPE_P(recv, T_CLASS)) {
        RubunMethodEntry *ie = rubun_resolve_aot_new(recv, 2);
        if (ie) {
            rubun_ic_populate(ic, rk, id, ie->fast_fn, -12, 0);
            VALUE obj = rb_obj_alloc(recv);
            ((rubun_fn2_t)ie->fast_fn)(obj, a0, a1);
            return obj;
        }
    }
    RubunMethodEntry *e = rubun_resolve_aot_mro(rk, id);
    if (e && (e->fast_arity == 2 || e->fast_arity == -1)) {
        rubun_ic_populate(ic, rk, id, e->fast_fn, e->fast_arity, 0);
        if (e->fast_arity == 2) return ((rubun_fn2_t)e->fast_fn)(recv, a0, a1);
        VALUE argv[2] = { a0, a1 };
        return ((rubun_fnv_t)e->fast_fn)(2, argv, recv);
    }
    rubun_ic_populate(ic, rk, id, NULL, -4, 0);
    VALUE argv[2] = { a0, a1 };
    return rb_funcallv(recv, id, 2, argv);
}

VALUE rubun_ic_call3_slow(RubunIC *ic, VALUE recv, ID id, VALUE a0, VALUE a1, VALUE a2) {
    VALUE rk = rb_class_of(recv);
    if (id == rubun_id_new && RB_TYPE_P(recv, T_CLASS)) {
        RubunMethodEntry *ie = rubun_resolve_aot_new(recv, 3);
        if (ie) {
            rubun_ic_populate(ic, rk, id, ie->fast_fn, -13, 0);
            VALUE obj = rb_obj_alloc(recv);
            ((rubun_fn3_t)ie->fast_fn)(obj, a0, a1, a2);
            return obj;
        }
    }
    RubunMethodEntry *e = rubun_resolve_aot_mro(rk, id);
    if (e && (e->fast_arity == 3 || e->fast_arity == -1)) {
        rubun_ic_populate(ic, rk, id, e->fast_fn, e->fast_arity, 0);
        if (e->fast_arity == 3) return ((rubun_fn3_t)e->fast_fn)(recv, a0, a1, a2);
        VALUE argv[3] = { a0, a1, a2 };
        return ((rubun_fnv_t)e->fast_fn)(3, argv, recv);
    }
    rubun_ic_populate(ic, rk, id, NULL, -4, 0);
    VALUE argv[3] = { a0, a1, a2 };
    return rb_funcallv(recv, id, 3, argv);
}

VALUE rubun_ic_call4_slow(RubunIC *ic, VALUE recv, ID id, VALUE a0, VALUE a1, VALUE a2, VALUE a3) {
    VALUE rk = rb_class_of(recv);
    if (id == rubun_id_new && RB_TYPE_P(recv, T_CLASS)) {
        RubunMethodEntry *ie = rubun_resolve_aot_new(recv, 4);
        if (ie) {
            rubun_ic_populate(ic, rk, id, ie->fast_fn, -14, 0);
            VALUE obj = rb_obj_alloc(recv);
            ((rubun_fn4_t)ie->fast_fn)(obj, a0, a1, a2, a3);
            return obj;
        }
    }
    RubunMethodEntry *e = rubun_resolve_aot_mro(rk, id);
    if (e && (e->fast_arity == 4 || e->fast_arity == -1)) {
        rubun_ic_populate(ic, rk, id, e->fast_fn, e->fast_arity, 0);
        if (e->fast_arity == 4) return ((rubun_fn4_t)e->fast_fn)(recv, a0, a1, a2, a3);
        VALUE argv[4] = { a0, a1, a2, a3 };
        return ((rubun_fnv_t)e->fast_fn)(4, argv, recv);
    }
    rubun_ic_populate(ic, rk, id, NULL, -4, 0);
    VALUE argv[4] = { a0, a1, a2, a3 };
    return rb_funcallv(recv, id, 4, argv);
}

VALUE rubun_ic_callv_slow(RubunIC *ic, VALUE recv, ID id, int argc, VALUE *argv, int kw_splat) {
    if (!kw_splat) {
        VALUE rk = rb_class_of(recv);
        RubunMethodEntry *e = rubun_resolve_aot_mro(rk, id);
        if (e && (e->fast_arity == -1 || e->fast_arity == argc)) {
            rubun_ic_populate(ic, rk, id, e->fast_fn, e->fast_arity, 0);
            if (e->fast_arity == -1) return ((rubun_fnv_t)e->fast_fn)(argc, argv, recv);
            switch (argc) {
            case 0: return ((rubun_fn0_t)e->fast_fn)(recv);
            case 1: return ((rubun_fn1_t)e->fast_fn)(recv, argv[0]);
            case 2: return ((rubun_fn2_t)e->fast_fn)(recv, argv[0], argv[1]);
            case 3: return ((rubun_fn3_t)e->fast_fn)(recv, argv[0], argv[1], argv[2]);
            case 4: return ((rubun_fn4_t)e->fast_fn)(recv, argv[0], argv[1], argv[2], argv[3]);
            case 5: return ((rubun_fn5_t)e->fast_fn)(recv, argv[0], argv[1], argv[2], argv[3], argv[4]);
            case 6: return ((rubun_fn6_t)e->fast_fn)(recv, argv[0], argv[1], argv[2], argv[3], argv[4], argv[5]);
            }
        }
        rubun_ic_populate(ic, rk, id, NULL, -4, 0);
    }
    if (kw_splat) {
        return rb_funcallv_kw(recv, id, argc, argv, RB_PASS_KEYWORDS);
    }
    return rb_funcallv(recv, id, argc, argv);
}

/* ── Multi-Assignment & Keyword Helpers ──────────────────────────────────── */
VALUE rubun_to_ary_for_masgn(VALUE v) {
    if (RB_TYPE_P(v, T_ARRAY)) return v;
    VALUE ary = rb_check_array_type(v);
    if (!NIL_P(ary)) return ary;
    return rb_ary_new_from_args(1, v);
}

VALUE rubun_kw_extract(int argc, VALUE *argv, VALUE *out_kw_hash) {
    if (argc > 0 && rb_keyword_given_p() && RB_TYPE_P(argv[argc - 1], T_HASH)) {
        *out_kw_hash = argv[argc - 1];
        return INT2FIX(argc - 1);
    }
    *out_kw_hash = Qnil;
    return INT2FIX(argc);
}

VALUE rubun_kw_get(VALUE kw_hash, VALUE sym_key, VALUE def_val) {
    if (NIL_P(kw_hash)) return def_val;
    VALUE v = rb_hash_lookup2(kw_hash, sym_key, Qundef);
    return (v != Qundef) ? v : def_val;
}

VALUE rubun_kw_get_req(VALUE kw_hash, VALUE sym_key, const char *name) {
    if (!NIL_P(kw_hash)) {
        VALUE v = rb_hash_lookup2(kw_hash, sym_key, Qundef);
        if (v != Qundef) return v;
    }
    rb_raise(rb_eArgError, "missing keyword: :%s", name);
    return Qnil;
}

void rubun_hash_merge_bang(VALUE dst, VALUE src) {
    if (NIL_P(src)) return;
    rb_funcallv(dst, id_merge_bang, 1, &src);
}

/* ── Eval Wrapper (honors --disallow-code-generation-from-strings) ───────── */
VALUE rubun_eval_call(VALUE recv, ID id, int argc, VALUE *argv) {
    if (rubun_disallow_eval && argc > 0 && RB_TYPE_P(argv[0], T_STRING)) {
        rb_raise(rubun_eEvalError, "Code generation from strings disallowed for this context (--disallow-code-generation-from-strings)");
    }
    VALUE res = rb_funcallv(recv, id, argc, argv);
    rubun_const_epoch++;
    return res;
}

VALUE rubun_fcall_block_kw(VALUE recv, ID id, int argc, const VALUE *argv, rb_block_call_func_t cb, VALUE data, int kw_splat) {
    if (RUBUN_LIKELY(rb_respond_to(recv, id))) {
        return rb_block_call_kw(recv, id, argc, argv, cb, data, kw_splat);
    }
    /* Zero-Proc, zero-Array pure-C private block dispatch via rb_funcall_passing_block_kw! */
    VALUE stack_buf[16];
    VALUE *buf = (argc + 3 <= 16) ? stack_buf : (VALUE *)malloc(sizeof(VALUE) * (size_t)(argc + 3));
    buf[0] = recv;
    buf[1] = INT2FIX(kw_splat);
    buf[2] = ID2SYM(id);
    if (argc > 0) memcpy(buf + 3, argv, sizeof(VALUE) * (size_t)argc);
    if (buf == stack_buf) {
        return rb_block_call(rubun_mRT, id__fcall_disp, argc + 3, buf, cb, data);
    }
    VALUE ary = rb_ary_new_from_values(argc + 3, buf);
    free(buf);
    return rb_block_call(rubun_mRT, id__fcall_disp, (int)RARRAY_LEN(ary), RARRAY_CONST_PTR(ary), cb, data);
}

VALUE rubun_fcall_with_block_kw(VALUE recv, ID id, int argc, const VALUE *argv, VALUE proc, int kw_splat) {
    if (RUBUN_LIKELY(rb_respond_to(recv, id))) {
        return rb_funcall_with_block_kw(recv, id, argc, argv, proc, kw_splat);
    }
    VALUE stack_buf[16];
    VALUE *buf = (argc + 3 <= 16) ? stack_buf : (VALUE *)malloc(sizeof(VALUE) * (size_t)(argc + 3));
    buf[0] = recv;
    buf[1] = INT2FIX(kw_splat);
    buf[2] = ID2SYM(id);
    if (argc > 0) memcpy(buf + 3, argv, sizeof(VALUE) * (size_t)argc);
    if (buf == stack_buf) {
        return rb_funcall_with_block_kw(rubun_mRT, id__fcall_disp, argc + 3, buf, proc, RB_NO_KEYWORDS);
    }
    VALUE ary = rb_ary_new_from_values(argc + 3, buf);
    free(buf);
    return rb_funcall_with_block_kw(rubun_mRT, id__fcall_disp, (int)RARRAY_LEN(ary), RARRAY_CONST_PTR(ary), proc, RB_NO_KEYWORDS);
}

VALUE rubun_fcall_passing_block_kw(VALUE recv, ID id, int argc, const VALUE *argv, int kw_splat) {
    if (RUBUN_LIKELY(rb_respond_to(recv, id))) {
        return rb_funcall_passing_block_kw(recv, id, argc, argv, kw_splat);
    }
    VALUE stack_buf[16];
    VALUE *buf = (argc + 1 <= 16) ? stack_buf : (VALUE *)malloc(sizeof(VALUE) * (size_t)(argc + 1));
    buf[0] = ID2SYM(id);
    if (argc > 0) memcpy(buf + 1, argv, sizeof(VALUE) * (size_t)argc);
    if (buf == stack_buf) {
        return rb_funcall_passing_block_kw(recv, id___send__, argc + 1, buf, kw_splat);
    }
    VALUE ary = rb_ary_new_from_values(argc + 1, buf);
    free(buf);
    return rb_funcall_passing_block_kw(recv, id___send__, (int)RARRAY_LEN(ary), RARRAY_CONST_PTR(ary), kw_splat);
}

VALUE rubun_lambda_new(rb_block_call_func_t cb, VALUE data) {
    return rb_block_call(rubun_mRT, id__make_lambda, 0, NULL, cb, data);
}

static uint8_t rubun_pred_is_custom(RubunNilCacheEntry *table, VALUE rk, ID mid, VALUE std_owner) {
    size_t slot = (((uint64_t)rk >> 4) * 0x9e3779b97f4a7c15ULL) & (PRED_CACHE_CAP - 1);
    RubunNilCacheEntry *ce = &table[slot];
    uint64_t ep = rubun_epoch_for_id(mid);
    if (RUBUN_LIKELY(ce->klass == rk && ce->epoch == ep)) {
        return ce->custom;
    }
    int state = 0;
    LookupArg la = { rk, mid };
    VALUE um = rb_protect(lookup_instance_method_body, (VALUE)&la, &state);
    uint8_t is_custom = 1;
    if (state != 0 || NIL_P(um)) {
        rb_set_errinfo(Qnil);
    } else {
        VALUE owner = rb_funcallv(um, id_owner, 0, NULL);
        is_custom = (owner != std_owner) ? 1 : 0;
    }
    ce->klass  = rk;
    ce->epoch  = ep;
    ce->custom = is_custom;
    rubun_gc_pin_class(rk);
    return is_custom;
}

VALUE rubun_nil_p_slow(VALUE x) {
    if (!rb_method_basic_definition_p(rb_class_of(x), rubun_id_nil_p)) {
        return rb_funcallv(x, rubun_id_nil_p, 0, NULL);
    }
    return Qfalse;
}

VALUE rubun_is_a_obj_slow(VALUE recv, VALUE mod) {
    if (!rb_method_basic_definition_p(rb_class_of(recv), rubun_id_is_a_p)) {
        return rb_funcallv(recv, rubun_id_is_a_p, 1, &mod);
    }
    return Qfalse;
}

VALUE rubun_case_eq_obj_slow(VALUE pattern, VALUE val) {
    if (!rb_method_basic_definition_p(rb_class_of(pattern), rubun_id_eqq) ||
        !rb_method_basic_definition_p(rb_class_of(val), rubun_id_is_a_p)) {
        return rb_funcallv(pattern, rubun_id_eqq, 1, &val);
    }
    return Qfalse;
}

VALUE rubun_obj_class_slow(VALUE v) {
    if (!rb_method_basic_definition_p(rb_class_of(v), id_class_m)) {
        return rb_funcallv(v, id_class_m, 0, NULL);
    }
    return rb_obj_class(v);
}

VALUE rubun_frozen_p_slow(VALUE v) {
    static ID id_frozen_p = 0;
    if (RUBUN_UNLIKELY(!id_frozen_p)) id_frozen_p = rb_intern("frozen?");
    if (RUBUN_LIKELY(rb_method_basic_definition_p(rb_class_of(v), id_frozen_p))) {
        return OBJ_FROZEN(v) ? Qtrue : Qfalse;
    }
    return rb_funcallv(v, id_frozen_p, 0, NULL);
}
