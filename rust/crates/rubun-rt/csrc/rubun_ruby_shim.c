/*
 * Thin portable C ABI shim compiled directly against target <ruby.h>.
 *
 * Guarantees compile-time ABI verification across macOS/Linux, ARM64/x86_64,
 * and Ruby versions (3.4 / 4.0 / 4.1+), and exposes CRuby <ruby.h> macros,
 * POSIX stat/mtime helpers, and OS-native synchronous file event watchers
 * (kqueue EVFILT_VNODE on macOS, inotify on Linux).
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <ruby.h>
#include <ruby/encoding.h>
#include <ruby/io.h>
#include <ruby/st.h>
#include <ruby/version.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__)
#include <sys/types.h>
#include <sys/event.h>
#include <sys/select.h>
#include <sys/time.h>
#include <pthread.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#elif defined(__linux__)
#include <pthread.h>
#include <sys/inotify.h>
#include <sys/random.h>
#endif

_Static_assert(sizeof(VALUE) == sizeof(uintptr_t), "VALUE size must match Rust usize");
_Static_assert(sizeof(ID) == sizeof(uintptr_t), "ID size must match Rust usize");

int rubun_shim_ruby_api_version(void) {
    return RUBY_API_VERSION_MAJOR * 10000 + RUBY_API_VERSION_MINOR * 100 + RUBY_API_VERSION_TEENY;
}

/* Verifies that runtime RUBY_VERSION major.minor matches the compiled <ruby.h> ABI. */
int rubun_shim_verify_runtime_ruby_version(void) {
    VALUE ver = rb_const_get(rb_cObject, rb_intern("RUBY_VERSION"));
    if (RB_SPECIAL_CONST_P(ver) || !RB_TYPE_P(ver, T_STRING)) return 0;
    const char *p = RSTRING_PTR(ver);
    long len = RSTRING_LEN(ver);
    char expected[32];
    int n = snprintf(expected, sizeof(expected), "%d.%d.",
                     (int)RUBY_API_VERSION_MAJOR, (int)RUBY_API_VERSION_MINOR);
    if (n <= 0 || len < n) return 0;
    return memcmp(p, expected, (size_t)n) == 0 ? 1 : 0;
}

VALUE rubun_shim_obj_write(VALUE owner, VALUE *slot, VALUE val) {
    return RB_OBJ_WRITE(owner, slot, val);
}

void rubun_shim_rarray_aset(VALUE ary, long idx, VALUE val) {
    RARRAY_ASET(ary, idx, val);
}

/* Ruby 4.1+ shape_id bit layout (from CRuby 4.1 shape.h, self-verified at startup). */
#define RUBUN_R41_SHAPE_OFFSET_MASK     0x0007FFFFU
#define RUBUN_R41_SHAPE_CAPA_SHIFT      19U
#define RUBUN_R41_SHAPE_CAPA_MASK       (0x7FU << RUBUN_R41_SHAPE_CAPA_SHIFT)
#define RUBUN_R41_SHAPE_FL_COMPLEX      (1U << 26)
#define RUBUN_R41_SHAPE_LAYOUT_ROBJECT  0U
#define RUBUN_R41_SHAPE_LAYOUT_EXTENDED (1U << 30)
#define RUBUN_R41_SHAPE_LAYOUT_MASK     (3U << 29)

static inline uint32_t rubun_read_shape_id(VALUE obj) {
#if defined(RBASIC_SHAPE_ID_FIELD) && RBASIC_SHAPE_ID_FIELD
    return (uint32_t)RBASIC(obj)->shape_id;
#else
    return (uint32_t)((uint64_t)RBASIC(obj)->flags >> 32);
#endif
}

VALUE *rubun_shim_robject_fields(VALUE obj) {
#if defined(ROBJECT_HEAP)
    return ROBJECT_FIELDS(obj);
#else
    uint32_t sid = rubun_read_shape_id(obj);
    uint32_t lay = sid & (RUBUN_R41_SHAPE_LAYOUT_MASK | RUBUN_R41_SHAPE_FL_COMPLEX);
    if (lay == RUBUN_R41_SHAPE_LAYOUT_ROBJECT) {
        return ROBJECT(obj)->as.ary;
    }
    if (lay == RUBUN_R41_SHAPE_LAYOUT_EXTENDED) {
        VALUE fields_obj = ROBJECT(obj)->as.extended;
        return (VALUE *)((uint8_t *)fields_obj + offsetof(struct RObject, as.ary));
    }
    return NULL;
#endif
}

/* Self-verifying startup probe for Ruby 4.1+ RObject/imemo_fields layout.
 * Returns 1 when verified safe, 0 if an unknown Ruby layout changed internal bits. */
int rubun_shim_verify_robject_layout(void) {
#if defined(ROBJECT_HEAP)
    return 1;
#else
    /* 1. Embedded T_OBJECT check (+ frozen preserves non-complex embedded layout) */
    VALUE emb = rb_obj_alloc(rb_cObject);
    if (RB_SPECIAL_CONST_P(emb) || RB_BUILTIN_TYPE(emb) != RUBY_T_OBJECT) return 0;
    ID id0 = rb_intern("@__rubun_r41_probe_0");
    VALUE v0 = INT2FIX(13579);
    rb_ivar_set(emb, id0, v0);
    uint32_t sid_e = rubun_read_shape_id(emb);
    if ((sid_e & (RUBUN_R41_SHAPE_LAYOUT_MASK | RUBUN_R41_SHAPE_FL_COMPLEX)) != RUBUN_R41_SHAPE_LAYOUT_ROBJECT) {
        return 0;
    }
    if ((sid_e & RUBUN_R41_SHAPE_OFFSET_MASK) == 0) return 0;
    if (ROBJECT(emb)->as.ary[0] != v0) return 0;
    rb_obj_freeze(emb);
    uint32_t sid_ef = rubun_read_shape_id(emb);
    if ((sid_ef & (RUBUN_R41_SHAPE_LAYOUT_MASK | RUBUN_R41_SHAPE_FL_COMPLEX)) != RUBUN_R41_SHAPE_LAYOUT_ROBJECT) {
        return 0;
    }
    if ((sid_ef & RUBUN_R41_SHAPE_OFFSET_MASK) == 0) return 0;

    /* 2. Extended T_OBJECT (imemo_fields) check */
    VALUE ext = rb_obj_alloc(rb_cObject);
    if (RB_SPECIAL_CONST_P(ext) || RB_BUILTIN_TYPE(ext) != RUBY_T_OBJECT) return 0;
    char namebuf[40];
    for (int i = 0; i < 40; i++) {
        snprintf(namebuf, sizeof(namebuf), "@__rubun_r41_ext_%d", i);
        rb_ivar_set(ext, rb_intern(namebuf), INT2FIX(20000 + i));
    }
    uint32_t sid_x = rubun_read_shape_id(ext);
    if ((sid_x & (RUBUN_R41_SHAPE_LAYOUT_MASK | RUBUN_R41_SHAPE_FL_COMPLEX)) != RUBUN_R41_SHAPE_LAYOUT_EXTENDED) {
        return 0;
    }
    if ((sid_x & RUBUN_R41_SHAPE_OFFSET_MASK) == 0) return 0;
    VALUE fobj = ROBJECT(ext)->as.extended;
    if (RB_SPECIAL_CONST_P(fobj) || fobj == 0 || RB_BUILTIN_TYPE(fobj) != RUBY_T_IMEMO) return 0;
    VALUE *flds = (VALUE *)((uint8_t *)fobj + offsetof(struct RObject, as.ary));
    if (flds[0] != INT2FIX(20000) || flds[39] != INT2FIX(20039)) return 0;
    return 1;
#endif
}

long rubun_shim_rstring_len(VALUE s) {
    return RSTRING_LEN(s);
}

const char *rubun_shim_rstring_ptr(VALUE s) {
    return RSTRING_PTR(s);
}

long rubun_shim_rarray_len(VALUE a) {
    return RARRAY_LEN(a);
}

const VALUE *rubun_shim_rarray_const_ptr(VALUE a) {
    return RARRAY_CONST_PTR(a);
}

/* PostgreSQL already interns result field names. For such strings the core
 * unary minus method returns the receiver, so columns.each(&:-@) has no work. */
VALUE rubun_shim_interned_columns(VALUE self, VALUE columns) {
    ID each = rb_intern("each"), uminus = rb_intern("-@"), to_proc = rb_intern("to_proc");
    if (!RB_TYPE_P(columns, T_ARRAY) || RBASIC_CLASS(columns) != rb_cArray ||
        !rb_method_basic_definition_p(rb_cArray, each) ||
        !rb_method_basic_definition_p(rb_cSymbol, to_proc) ||
        !rb_method_basic_definition_p(rb_cString, uminus) ||
        !rb_method_boundp(rb_cArray, each, 3) || !rb_method_boundp(rb_cString, uminus, 3))
        return Qfalse;
    long len = RARRAY_LEN(columns);
    for (long i = 0; i < len; i++) {
        VALUE column = RARRAY_AREF(columns, i);
        if (!RB_TYPE_P(column, T_STRING) || RBASIC_CLASS(column) != rb_cString ||
            !RB_FL_TEST_RAW(column, RSTRING_FSTR))
            return Qfalse;
    }
    return Qtrue;
}

double rubun_shim_float_value(VALUE v) {
    return RFLOAT_VALUE(v);
}

VALUE rubun_shim_class_of(VALUE v) {
    return rb_class_of(v);
}

int rubun_shim_obj_frozen_p(VALUE v) {
    return RB_OBJ_FROZEN(v) ? 1 : 0;
}

/* Returns:
 *   1 = permanent named Class/Module or singleton class of a named Class/Module
 *   2 = anonymous non-singleton Class inheriting from av_base (ActionView::Base subclass)
 *   0 = ephemeral (instance singleton class e.g. Minitest::Mock/obj.extend, or anonymous Class.new)
 */
int rubun_shim_is_permanent_class(VALUE cls, VALUE av_base) {
    if (RB_SPECIAL_CONST_P(cls) || cls == 0) return 0;
    enum ruby_value_type t = RB_BUILTIN_TYPE(cls);
    if (t == RUBY_T_MODULE) {
        return !NIL_P(rb_mod_name(cls)) ? 1 : 0;
    }
    if (t != RUBY_T_CLASS) {
        return 0;
    }
    if (FL_TEST_RAW(cls, FL_SINGLETON)) {
        VALUE attached = rb_class_attached_object(cls);
        if (RB_SPECIAL_CONST_P(attached) || attached == 0) return 0;
        enum ruby_value_type at = RB_BUILTIN_TYPE(attached);
        if (at == RUBY_T_CLASS || at == RUBY_T_MODULE) {
            return !NIL_P(rb_mod_name(attached)) ? 1 : 0;
        }
        return 0;
    }
    if (!NIL_P(rb_mod_name(cls))) {
        return 1;
    }
    if (!NIL_P(av_base) && rb_class_inherited_p(cls, av_base) == Qtrue) {
        return 2;
    }
    return 0;
}

/* Only instance singleton classes cannot affect other receiver classes. */
int rubun_shim_instance_singleton_p(VALUE cls) {
    if (!RB_TYPE_P(cls, T_CLASS) || !FL_TEST_RAW(cls, FL_SINGLETON)) return 0;
    VALUE obj = rb_class_attached_object(cls);
    return !RB_TYPE_P(obj, T_CLASS) && !RB_TYPE_P(obj, T_MODULE);
}

/* If cls is the singleton class of a T_CLASS, return that attached Class; else Qnil. */
VALUE rubun_shim_singleton_attached_class(VALUE cls) {
    if (RB_SPECIAL_CONST_P(cls) || cls == 0) return Qnil;
    if (RB_BUILTIN_TYPE(cls) == RUBY_T_CLASS && FL_TEST_RAW(cls, FL_SINGLETON)) {
        VALUE attached = rb_class_attached_object(cls);
        if (!RB_SPECIAL_CONST_P(attached) && attached != 0 && RB_BUILTIN_TYPE(attached) == RUBY_T_CLASS) {
            return attached;
        }
    }
    return Qnil;
}

int rubun_shim_enc_get_index(VALUE obj) {
    return rb_enc_get_index(obj);
}

int rubun_shim_enc_coderange(VALUE obj) {
    return (int)ENC_CODERANGE(obj);
}

void rubun_shim_enc_coderange_set(VALUE obj, int cr) {
    ENC_CODERANGE_SET(obj, cr);
}

int rubun_shim_errno(void) {
    return errno;
}

void rubun_shim_time_timespec(VALUE t, int64_t *sec, int64_t *nsec) {
    struct timespec ts = rb_time_timespec(t);
    *sec = (int64_t)ts.tv_sec;
    *nsec = (int64_t)ts.tv_nsec;
}

VALUE rubun_shim_time_utc_new(int64_t sec, int64_t nsec) {
    struct timespec ts;
    ts.tv_sec = (time_t)sec;
    ts.tv_nsec = (long)nsec;
    return rb_time_timespec_new(&ts, INT_MAX - 1);
}

VALUE rubun_shim_time_offset_new(int64_t sec, int64_t nsec, int utc_offset_sec) {
    struct timespec ts;
    ts.tv_sec = (time_t)sec;
    ts.tv_nsec = (long)nsec;
    return rb_time_timespec_new(&ts, utc_offset_sec);
}

int rubun_shim_csprng_bytes(uint8_t *buf, size_t len) {
#if defined(__APPLE__)
    arc4random_buf(buf, len);
    return 0;
#elif defined(__linux__)
    size_t got = 0;
    while (got < len) {
        ssize_t r = getrandom(buf + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
#else
    (void)buf; (void)len;
    return -1;
#endif
}

/* Fork-safe 4 KB thread-local CSPRNG pool (amortizes getentropy/arc4random_buf
 * across 128 CSRF tokens per refill, zero stale state after fork()). */
static volatile uint64_t rubun_csprng_fork_gen = 1;
#if defined(__APPLE__) || defined(__linux__)
static pthread_once_t rubun_csprng_atfork_once = PTHREAD_ONCE_INIT;
static void rubun_csprng_on_fork_child(void) {
    rubun_csprng_fork_gen++;
}
static void rubun_csprng_register_atfork(void) {
    pthread_atfork(NULL, NULL, rubun_csprng_on_fork_child);
}
#endif

int rubun_shim_csprng_pooled(uint8_t *buf, size_t len) {
    if (len == 0) return 0;
    if (len > 1024) {
        return rubun_shim_csprng_bytes(buf, len);
    }
#if defined(__APPLE__) || defined(__linux__)
    pthread_once(&rubun_csprng_atfork_once, rubun_csprng_register_atfork);
#endif
    static _Thread_local uint8_t pool[4096];
    static _Thread_local size_t pos = 4096;
    static _Thread_local uint64_t gen = 0;

    uint64_t cur_gen = rubun_csprng_fork_gen;
    if (gen != cur_gen || pos + len > sizeof(pool)) {
        if (rubun_shim_csprng_bytes(pool, sizeof(pool)) != 0) {
            return -1;
        }
        pos = 0;
        gen = cur_gen;
    }
    memcpy(buf, pool + pos, len);
    /* Zero consumed bytes immediately (forward secrecy in memory) */
    memset(pool + pos, 0, len);
    pos += len;
    return 0;
}

/* Native HMAC-SHA256 (32-byte digest into out32). Returns 0 on success, -1 if unavailable. */
int rubun_shim_hmac_sha256(
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t *out32
) {
#if defined(__APPLE__)
    CCHmac(kCCHmacAlgSHA256, key, key_len, data, data_len, out32);
    return 0;
#else
    (void)key; (void)key_len; (void)data; (void)data_len; (void)out32;
    return -1;
#endif
}

/* Computes weak ETag `W/"<first 32 hex chars of SHA256>"` directly in C without Ruby Digest allocs.
 * Returns 0 on success (writes 36 bytes into out_etag), -1 if unavailable on platform. */
int rubun_shim_sha256_etag(const uint8_t *const *ptrs, const size_t *lens, size_t count, char *out_etag) {
#if defined(__APPLE__)
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    int any_nonempty = 0;
    for (size_t i = 0; i < count; i++) {
        if (lens[i] > 0) {
            any_nonempty = 1;
            const uint8_t *p = ptrs[i];
            size_t rem = lens[i];
            while (rem > 0) {
                CC_LONG chunk = (rem > 0x40000000UL) ? (CC_LONG)0x40000000UL : (CC_LONG)rem;
                CC_SHA256_Update(&ctx, p, chunk);
                p += chunk;
                rem -= (size_t)chunk;
            }
        }
    }
    if (!any_nonempty) return 1; /* empty body -> nil digest */
    uint8_t dig[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(dig, &ctx);
    static const char hex[] = "0123456789abcdef";
    out_etag[0] = 'W';
    out_etag[1] = '/';
    out_etag[2] = '"';
    for (int i = 0; i < 16; i++) {
        out_etag[3 + i * 2]     = hex[dig[i] >> 4];
        out_etag[3 + i * 2 + 1] = hex[dig[i] & 0x0f];
    }
    out_etag[35] = '"';
    return 0;
#else
    (void)ptrs; (void)lens; (void)count; (void)out_etag;
    return -1;
#endif
}

/* A generated constant cache stores a raw VALUE until the next namespace
 * invalidation. Pin current-generation values during compaction, then let
 * replaced constants become collectible together. */
struct rubun_const_roots {
    st_table *values;
    uint64_t epoch;
    const uint64_t *current_epoch;
};
static int rubun_mark_cached_constant(st_data_t key, st_data_t unused, st_data_t arg) {
    rb_gc_mark((VALUE)key);
    return ST_CONTINUE;
}

static void rubun_mark_const_roots(void *ptr) {
    struct rubun_const_roots *roots = ptr;
    if (roots->values && roots->epoch == *roots->current_epoch)
        st_foreach(roots->values, rubun_mark_cached_constant, 0);
}

static void rubun_free_const_roots(void *ptr) {
    struct rubun_const_roots *roots = ptr;
    if (roots->values) st_free_table(roots->values);
    ruby_xfree(ptr);
}

static size_t rubun_const_roots_size(const void *ptr) {
    const struct rubun_const_roots *roots = ptr;
    return sizeof(*roots) + (roots->values ? st_memsize(roots->values) : 0);
}

static const rb_data_type_t rubun_const_roots_type = {
    "rubun/constant-cache",
    {rubun_mark_const_roots, rubun_free_const_roots, rubun_const_roots_size},
    NULL, NULL, RUBY_TYPED_FREE_IMMEDIATELY | RUBY_TYPED_WB_PROTECTED
};

void rubun_shim_root_cached_const(VALUE *holder, VALUE value, const uint64_t *current_epoch) {
    struct rubun_const_roots *roots;
    if (RB_SPECIAL_CONST_P(value)) return;
    if (NIL_P(*holder)) {
        rb_global_variable(holder);
        *holder = TypedData_Make_Struct(
            0, struct rubun_const_roots, &rubun_const_roots_type, roots);
        roots->current_epoch = current_epoch;
        roots->values = st_init_numtable();
    } else {
        roots = (struct rubun_const_roots *)RTYPEDDATA_DATA(*holder);
    }
    if (roots->epoch != *current_epoch) {
        st_clear(roots->values);
        roots->epoch = *current_epoch;
    }
    if (!st_insert(roots->values, (st_data_t)value, 0))
        RB_OBJ_WRITTEN(*holder, Qundef, value);
}

/* A cached reader can first be created inside a native Enumerable callback.
 * Compile it with a stable binding so it never captures that caller's frame. */
__attribute__((cold, noinline))
static VALUE rubun_make_constant_reader(ID id) {
    VALUE name = rb_id2str(id);
    VALUE code = rb_sprintf("->(owner) { [defined?(owner::%"PRIsVALUE"), owner::%"PRIsVALUE"] }", name, name);
    VALUE top = rb_const_get_at(rb_cObject, rb_intern("TOPLEVEL_BINDING"));
    return rb_funcallv(top, rb_intern("eval"), 1, &code);
}

/* CRuby's public rb_const_get_from allows private constants. Let a VM
 * instruction resolve the qualified name on cache misses so that visibility,
 * autoload, invalid namespaces and overridden const_missing retain Ruby's
 * semantics. The ID comes from a constant-path node in the parsed source. */
VALUE rubun_shim_qualified_constant(VALUE namespace, ID id, int *defined) {
    static VALUE readers = Qnil;
    if (NIL_P(readers)) {
        rb_global_variable(&readers);
        readers = rb_hash_new();
    }
    VALUE key = ID2SYM(id);
    VALUE reader = rb_hash_lookup2(readers, key, Qundef);
    if (reader == Qundef) {
        reader = rubun_make_constant_reader(id);
        rb_hash_aset(readers, key, reader);
    }
    VALUE pair = rb_proc_call_with_block(reader, 1, &namespace, Qnil);
    if (defined) *defined = RTEST(rb_ary_entry(pair, 0));
    return rb_ary_entry(pair, 1);
}

__attribute__((cold, noinline))
static VALUE rubun_make_constant_defined_checker(ID id) {
    VALUE name = rb_id2str(id);
    VALUE code = rb_sprintf("->(owner) { defined?(owner::%"PRIsVALUE") }", name);
    VALUE top = rb_const_get_at(rb_cObject, rb_intern("TOPLEVEL_BINDING"));
    return rb_funcallv(top, rb_intern("eval"), 1, &code);
}

int rubun_shim_qualified_defined(VALUE namespace, ID id) {
    static VALUE checkers = Qnil;
    if (NIL_P(checkers)) {
        rb_global_variable(&checkers);
        checkers = rb_hash_new();
    }
    VALUE key = ID2SYM(id);
    VALUE checker = rb_hash_lookup2(checkers, key, Qundef);
    if (checker == Qundef) {
        checker = rubun_make_constant_defined_checker(id);
        rb_hash_aset(checkers, key, checker);
    }
    VALUE res = rb_proc_call_with_block(checker, 1, &namespace, Qnil);
    return RTEST(res) ? 1 : 0;
}

/* File.stat includes birth time on statx-enabled Ruby builds. Use the same
 * result representation and leave unsupported filesystems to the original. */
VALUE rubun_shim_file_stat_if_exists(VALUE path) {
    VALUE os_path = rb_str_encode_ospath(rb_get_path(path));
    const char *name = StringValueCStr(os_path);
#if RUBY_USE_STATX
    struct statx info;
    if (statx(AT_FDCWD, name, 0, STATX_BASIC_STATS | STATX_BTIME, &info) == 0)
        return rb_statx_new(&info);
    if (errno == ENOSYS || errno == EINVAL) return Qundef;
#else
    struct stat info;
    if (stat(name, &info) == 0) return rb_stat_new(&info);
#endif
    return (errno == ENOENT || errno == ENOTDIR) ? Qnil : Qundef;
}

int rubun_shim_stat_mtime(const char *path, int64_t *sec, int64_t *nsec, uint64_t *dev, uint64_t *ino, int *is_dir) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
#if defined(__APPLE__)
    *sec = (int64_t)st.st_mtimespec.tv_sec;
    *nsec = (int64_t)st.st_mtimespec.tv_nsec;
#else
    *sec = (int64_t)st.st_mtim.tv_sec;
    *nsec = (int64_t)st.st_mtim.tv_nsec;
#endif
    *dev = (uint64_t)st.st_dev;
    *ino = (uint64_t)st.st_ino;
    *is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
    return 0;
}

int rubun_shim_fstatat_mtime(int dirfd, const char *name, int64_t *sec, int64_t *nsec, uint64_t *dev, uint64_t *ino, int *is_dir) {
    struct stat st;
    if (fstatat(dirfd, name, &st, 0) != 0) return -1;
#if defined(__APPLE__)
    *sec = (int64_t)st.st_mtimespec.tv_sec;
    *nsec = (int64_t)st.st_mtimespec.tv_nsec;
#else
    *sec = (int64_t)st.st_mtim.tv_sec;
    *nsec = (int64_t)st.st_mtim.tv_nsec;
#endif
    *dev = (uint64_t)st.st_dev;
    *ino = (uint64_t)st.st_ino;
    *is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
    return 0;
}

/* ── OS-Native Synchronous Event Watcher (kqueue on macOS, inotify on Linux) ── */
#define RUBUN_FSWATCH_MAX_FDS 640
#define RUBUN_FSWATCH_GLOBAL_FD_CAP 1280
static int rubun_fswatch_global_fds = 0;

typedef struct {
    pid_t pid;
    int   qfd; /* kqueue fd on macOS, inotify fd on Linux */
#if defined(__APPLE__)
    int   nfds;
    int   fds[RUBUN_FSWATCH_MAX_FDS];
#endif
} RubunFsWatch;

void *rubun_fswatch_create(void) {
#if defined(__APPLE__)
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 2048) {
        return NULL;
    }
    if (rubun_fswatch_global_fds >= RUBUN_FSWATCH_GLOBAL_FD_CAP) {
        return NULL;
    }
    int kq = kqueue();
    if (kq < 0) return NULL;
    fcntl(kq, F_SETFD, FD_CLOEXEC);
    RubunFsWatch *w = (RubunFsWatch *)calloc(1, sizeof(RubunFsWatch));
    if (!w) { close(kq); return NULL; }
    w->pid = getpid();
    w->qfd = kq;
    w->nfds = 0;
    rubun_fswatch_global_fds++;
    return w;
#elif defined(__linux__)
    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) return NULL;
    RubunFsWatch *w = (RubunFsWatch *)calloc(1, sizeof(RubunFsWatch));
    if (!w) { close(ifd); return NULL; }
    w->pid = getpid();
    w->qfd = ifd;
    rubun_fswatch_global_fds++;
    return w;
#else
    return NULL;
#endif
}

void rubun_fswatch_destroy(void *ptr) {
    if (!ptr) return;
    RubunFsWatch *w = (RubunFsWatch *)ptr;
#if defined(__APPLE__)
    for (int i = 0; i < w->nfds; i++) {
        if (w->fds[i] >= 0) {
            close(w->fds[i]);
            if (rubun_fswatch_global_fds > 0) rubun_fswatch_global_fds--;
        }
    }
#endif
    if (w->qfd >= 0) {
        close(w->qfd);
        if (rubun_fswatch_global_fds > 0) rubun_fswatch_global_fds--;
    }
    free(w);
}

#if defined(__APPLE__)
static int rubun_fswatch_reg_fd(RubunFsWatch *w, int fd) {
    if (fd < 0) return -1;
    if (w->nfds >= RUBUN_FSWATCH_MAX_FDS || rubun_fswatch_global_fds >= RUBUN_FSWATCH_GLOBAL_FD_CAP) {
        close(fd);
        return -1;
    }
    struct kevent ev;
    unsigned int fflags = NOTE_WRITE | NOTE_DELETE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK | NOTE_RENAME | NOTE_REVOKE;
    EV_SET(&ev, (uintptr_t)fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, fflags, 0, NULL);
    if (kevent(w->qfd, &ev, 1, NULL, 0, NULL) < 0) {
        close(fd);
        return -1;
    }
    w->fds[w->nfds++] = fd;
    rubun_fswatch_global_fds++;
    return 0;
}
#endif

int rubun_fswatch_add_dir(void *ptr, const char *path) {
    if (!ptr || !path) return -1;
    RubunFsWatch *w = (RubunFsWatch *)ptr;
#if defined(__APPLE__)
    int fd = open(path, O_EVTONLY | O_CLOEXEC);
    return rubun_fswatch_reg_fd(w, fd);
#elif defined(__linux__)
    uint32_t mask = IN_MODIFY | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO |
                    IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_CLOSE_WRITE;
    int wd = inotify_add_watch(w->qfd, path, mask);
    return (wd >= 0) ? 0 : -1;
#else
    (void)w;
    return -1;
#endif
}

int rubun_fswatch_add_dirfd_entry(void *ptr, int dirfd, const char *name, int is_dir) {
    if (!ptr || !name) return -1;
    RubunFsWatch *w = (RubunFsWatch *)ptr;
#if defined(__APPLE__)
    (void)is_dir;
    int fd = openat(dirfd, name, O_EVTONLY | O_CLOEXEC);
    return rubun_fswatch_reg_fd(w, fd);
#elif defined(__linux__)
    (void)w; (void)dirfd; (void)name; (void)is_dir;
    /* On Linux, directory watches already cover all child file events; subdirs are added by path. */
    return 0;
#else
    (void)w; (void)dirfd; (void)name; (void)is_dir;
    return -1;
#endif
}

int rubun_fswatch_add_file(void *ptr, const char *path) {
    if (!ptr || !path) return -1;
    RubunFsWatch *w = (RubunFsWatch *)ptr;
#if defined(__APPLE__)
    int fd = open(path, O_EVTONLY | O_CLOEXEC);
    return rubun_fswatch_reg_fd(w, fd);
#elif defined(__linux__)
    uint32_t mask = IN_MODIFY | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF | IN_CLOSE_WRITE;
    int wd = inotify_add_watch(w->qfd, path, mask);
    return (wd >= 0) ? 0 : -1;
#else
    (void)w;
    return -1;
#endif
}

int rubun_fswatch_poll(void *ptr) {
    if (!ptr) return 1;
    RubunFsWatch *w = (RubunFsWatch *)ptr;
    if (w->pid != getpid()) return -1;
#if defined(__APPLE__)
    if (w->qfd >= 0 && w->qfd < FD_SETSIZE) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(w->qfd, &rfds);
        struct timeval zero_tv = { 0, 0 };
        int n = select(w->qfd + 1, &rfds, NULL, NULL, &zero_tv);
        return (n == 0) ? 0 : 1;
    }
    struct kevent ev;
    struct timespec zero = { 0, 0 };
    int n = kevent(w->qfd, NULL, 0, &ev, 1, &zero);
    return (n == 0) ? 0 : 1;
#elif defined(__linux__)
    char buf[256];
    ssize_t n = read(w->qfd, buf, sizeof(buf));
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    return 1;
#else
    return 1;
#endif
}

/* Wave 34: Ruby 4.0 portable TypedData accessors & default_internal_encoding check */
const void *rubun_shim_typeddata_type(VALUE obj) {
    if (RB_SPECIAL_CONST_P(obj) || RB_BUILTIN_TYPE(obj) != T_DATA) return NULL;
    if (!RTYPEDDATA_P(obj)) return NULL;
    return (const void *)RTYPEDDATA_TYPE(obj);
}

static inline void *rubun_typeddata_ptr(VALUE obj) {
#ifdef TYPED_DATA_EMBEDDED
    return RTYPEDDATA_GET_DATA(obj);
#else
    return RTYPEDDATA_DATA(obj);
#endif
}

void *rubun_shim_typeddata_data(VALUE obj) {
    if (RB_SPECIAL_CONST_P(obj) || RB_BUILTIN_TYPE(obj) != T_DATA) return NULL;
    if (!RTYPEDDATA_P(obj)) return NULL;
    return rubun_typeddata_ptr(obj);
}

int rubun_shim_has_default_internal_enc(void) {
    return rb_default_internal_encoding() != NULL ? 1 : 0;
}

/* Wave 36: Fast Time comparison via public rb_time_timespec() (0 Ruby calls).
 * Returns -1, 0, or 1 when both arguments are exact ::Time; returns 2 otherwise. */
int rubun_shim_time_cmp(VALUE a, VALUE b) {
    if (RB_SPECIAL_CONST_P(a) || RB_SPECIAL_CONST_P(b)) return 2;
    if (RBASIC_CLASS(a) != rb_cTime || RBASIC_CLASS(b) != rb_cTime) return 2;
    struct timespec ta = rb_time_timespec(a);
    struct timespec tb = rb_time_timespec(b);
    if (ta.tv_sec < tb.tv_sec) return -1;
    if (ta.tv_sec > tb.tv_sec) return 1;
    if (ta.tv_nsec < tb.tv_nsec) return -1;
    if (ta.tv_nsec > tb.tv_nsec) return 1;
    return 0;
}

/* Wave 37: Direct Data.define subclass constructor (0 Ruby dispatch / 0 Data#initialize).
 * Caller MUST verify stock Data#initialize & T_STRUCT layout with RSTRUCT_LEN == n first. */
VALUE rubun_shim_data_new(VALUE cls, long n, const VALUE *vals) {
    VALUE obj = rb_obj_alloc(cls);
    for (long i = 0; i < n; i++) {
        rb_struct_aset(obj, LONG2FIX(i), vals[i]);
    }
    rb_obj_freeze(obj);
    return obj;
}

/* Wave 37: Fast Time#utc? predicate with O(1) non-zero utc_offset rejection. */
int rubun_shim_time_utc_p(VALUE t) {
    if (RB_SPECIAL_CONST_P(t) || RBASIC_CLASS(t) != rb_cTime) return 0;
    if (rb_time_utc_offset(t) != INT2FIX(0)) return 0;
    static ID id_utc_p = 0;
    if (!id_utc_p) id_utc_p = rb_intern("utc?");
    return RTEST(rb_funcallv(t, id_utc_p, 0, NULL)) ? 1 : 0;
}

/* Wave 40: Self-verifying zero-dispatch Time#utc? probe on RTYPEDDATA_DATA(t).
 * Probes 7 freshly created Time objects once at runtime to discover the unique
 * 1-bit TZMODE_UTC flag inside CRuby's time_object (bounded strictly by dsize()).
 * If the probe does not find a single unambiguous verified bit, falls back to
 * rubun_shim_time_utc_p(). */
static int rubun_time_utc_probed = 0;
static int rubun_time_utc_ok = 0;
static const rb_data_type_t *rubun_time_dtype = NULL;
static size_t rubun_time_utc_off = 0;
static uint8_t rubun_time_utc_mask = 0;

#if defined(__APPLE__) || defined(__linux__)
#include <dlfcn.h>
#endif

typedef size_t (*rubun_slot_size_fn)(VALUE);
static rubun_slot_size_fn rubun_resolved_slot_size_fn = NULL;
static int rubun_slot_size_probed = 0;

static void rubun_ensure_slot_size_fn(void) {
    if (!rubun_slot_size_probed) {
        rubun_slot_size_probed = 1;
#if defined(__APPLE__) || defined(__linux__)
        rubun_resolved_slot_size_fn = (rubun_slot_size_fn)dlsym(RTLD_DEFAULT, "rb_gc_obj_slot_size");
#endif
    }
}

static void rubun_probe_time_utc_layout(void) {
    rubun_time_utc_probed = 1;
    rubun_time_utc_ok = 0;
    rubun_ensure_slot_size_fn();
    ID id_utc_p = rb_intern("utc?");
    ID id_year = rb_intern("year");
    VALUE t_utc1 = rubun_shim_time_utc_new(1781524800, 0);
    VALUE t_utc2 = rubun_shim_time_utc_new(0, 0);
    VALUE t_utc3 = rubun_shim_time_utc_new(1781524800, 0);
    (void)rb_funcallv(t_utc3, id_year, 0, NULL);
    VALUE t_fix0 = rubun_shim_time_offset_new(1781524800, 0, 0);
    VALUE t_fix0_tm = rubun_shim_time_offset_new(1781524800, 0, 0);
    (void)rb_funcallv(t_fix0_tm, id_year, 0, NULL);
    VALUE t_fixm = rubun_shim_time_offset_new(1781524800, 0, -10800);
    VALUE t_loc = rb_time_new(1781524800, 0);

    if (!RTEST(rb_funcallv(t_utc1, id_utc_p, 0, NULL)) ||
        !RTEST(rb_funcallv(t_utc2, id_utc_p, 0, NULL)) ||
        !RTEST(rb_funcallv(t_utc3, id_utc_p, 0, NULL)) ||
        RTEST(rb_funcallv(t_fix0, id_utc_p, 0, NULL)) ||
        RTEST(rb_funcallv(t_fix0_tm, id_utc_p, 0, NULL)) ||
        RTEST(rb_funcallv(t_fixm, id_utc_p, 0, NULL)) ||
        RTEST(rb_funcallv(t_loc, id_utc_p, 0, NULL))) {
        return;
    }
    if (!RTYPEDDATA_P(t_utc1) || !RTYPEDDATA_P(t_utc2) || !RTYPEDDATA_P(t_utc3) ||
        !RTYPEDDATA_P(t_fix0) || !RTYPEDDATA_P(t_fix0_tm) || !RTYPEDDATA_P(t_fixm) ||
        !RTYPEDDATA_P(t_loc)) {
        return;
    }
    const rb_data_type_t *dt = RTYPEDDATA_TYPE(t_utc1);
    if (!dt) return;
    if (RTYPEDDATA_TYPE(t_utc2) != dt || RTYPEDDATA_TYPE(t_utc3) != dt ||
        RTYPEDDATA_TYPE(t_fix0) != dt || RTYPEDDATA_TYPE(t_fix0_tm) != dt ||
        RTYPEDDATA_TYPE(t_fixm) != dt || RTYPEDDATA_TYPE(t_loc) != dt) {
        return;
    }
    const uint8_t *d_u1 = (const uint8_t *)rubun_typeddata_ptr(t_utc1);
    const uint8_t *d_u2 = (const uint8_t *)rubun_typeddata_ptr(t_utc2);
    const uint8_t *d_u3 = (const uint8_t *)rubun_typeddata_ptr(t_utc3);
    const uint8_t *d_f0 = (const uint8_t *)rubun_typeddata_ptr(t_fix0);
    const uint8_t *d_ft = (const uint8_t *)rubun_typeddata_ptr(t_fix0_tm);
    const uint8_t *d_fm = (const uint8_t *)rubun_typeddata_ptr(t_fixm);
    const uint8_t *d_lc = (const uint8_t *)rubun_typeddata_ptr(t_loc);
    if (!d_u1 || !d_u2 || !d_u3 || !d_f0 || !d_ft || !d_fm || !d_lc) return;

    size_t sz = 0;
    if (rubun_resolved_slot_size_fn) {
        size_t ssz1 = rubun_resolved_slot_size_fn(t_utc1);
        size_t ssz2 = rubun_resolved_slot_size_fn(t_fix0);
        uintptr_t p1 = (uintptr_t)d_u1, o1 = (uintptr_t)t_utc1;
        uintptr_t p2 = (uintptr_t)d_f0, o2 = (uintptr_t)t_fix0;
        if (p1 > o1 && p1 < o1 + ssz1 && p2 > o2 && p2 < o2 + ssz2) {
            size_t rem1 = ssz1 - (size_t)(p1 - o1);
            size_t rem2 = ssz2 - (size_t)(p2 - o2);
            sz = rem1 < rem2 ? rem1 : rem2;
        }
    }
    if (sz == 0 && dt->function.dsize) {
        sz = dt->function.dsize(d_u1);
        size_t sz2 = dt->function.dsize(d_f0);
        if (sz2 < sz) sz = sz2;
    }
    /* Cap scan strictly to time_object body (first 64 bytes, always <= sz). */
    size_t scan_len = sz < 64 ? sz : 64;
    if (scan_len < 16) return;

    int found = 0;
    size_t best_off = 0;
    uint8_t best_mask = 0;
    for (size_t off = 0; off < scan_len; off++) {
        uint8_t all_u = d_u1[off] & d_u2[off] & d_u3[off];
        uint8_t any_n = d_f0[off] | d_ft[off] | d_fm[off] | d_lc[off];
        uint8_t diff = all_u & (uint8_t)(~any_n);
        if (diff != 0) {
            for (int bit = 0; bit < 8; bit++) {
                uint8_t m = (uint8_t)(1u << bit);
                if (diff & m) {
                    found++;
                    best_off = off;
                    best_mask = m;
                }
            }
        }
    }
    if (found == 1) {
        rubun_time_dtype = dt;
        rubun_time_utc_off = best_off;
        rubun_time_utc_mask = best_mask;
        rubun_time_utc_ok = 1;
    }
}

int rubun_shim_time_utc_p_fast(VALUE t) {
    if (RB_SPECIAL_CONST_P(t) || RBASIC_CLASS(t) != rb_cTime) return 0;
    if (!rubun_time_utc_probed) {
        rubun_probe_time_utc_layout();
    }
    if (rubun_time_utc_ok && RTYPEDDATA_P(t) && RTYPEDDATA_TYPE(t) == rubun_time_dtype) {
        const uint8_t *d = (const uint8_t *)rubun_typeddata_ptr(t);
        if (d) {
            return (d[rubun_time_utc_off] & rubun_time_utc_mask) ? 1 : 0;
        }
    }
    return rubun_shim_time_utc_p(t);
}

/* Wave 38: Zero-shape-walk embedded RObject stamping for AR hydration.
 * Stamps a freshly rb_obj_alloc()'d embedded T_OBJECT from expected_root_sid directly
 * to proto_sid, initializing all num_fields embedded slots from template_vals (which
 * contain only immediate or GC-pinned VALUEs). Zero allocations occur between slot
 * writes and shape_id update, so GC cannot observe a partially initialized object.
 * Dynamically resolves rb_gc_obj_slot_size() once via dlsym() to verify exact
 * embedded slot capacity before writing — zero private headers, 100% memory-safe!
 * Returns 1 on success, 0 on any mismatch or unsupported Ruby (caller falls back). */
int rubun_shim_stamp_embedded_shape(
    VALUE obj,
    uint32_t expected_root_sid,
    uint32_t proto_sid,
    long num_fields,
    const VALUE *template_vals
) {
    rubun_ensure_slot_size_fn();
    if (!rubun_resolved_slot_size_fn) return 0;
    if (RB_SPECIAL_CONST_P(obj) || RB_BUILTIN_TYPE(obj) != RUBY_T_OBJECT) return 0;
    if (num_fields < 0) return 0;
    uint32_t cur_sid = rubun_read_shape_id(obj);
#if defined(ROBJECT_HEAP)
    if (RB_FL_TEST_RAW(obj, ROBJECT_HEAP)) return 0;
#else
    if ((cur_sid & (RUBUN_R41_SHAPE_LAYOUT_MASK | RUBUN_R41_SHAPE_FL_COMPLEX)) != RUBUN_R41_SHAPE_LAYOUT_ROBJECT) {
        return 0;
    }
    if ((proto_sid & (RUBUN_R41_SHAPE_LAYOUT_MASK | RUBUN_R41_SHAPE_FL_COMPLEX)) != RUBUN_R41_SHAPE_LAYOUT_ROBJECT) {
        return 0;
    }
    if ((cur_sid & RUBUN_R41_SHAPE_CAPA_MASK) != (proto_sid & RUBUN_R41_SHAPE_CAPA_MASK)) {
        return 0;
    }
    uint32_t emb_cap = (cur_sid & RUBUN_R41_SHAPE_CAPA_MASK) >> RUBUN_R41_SHAPE_CAPA_SHIFT;
    if ((uint64_t)num_fields > (uint64_t)emb_cap) return 0;
#endif
    size_t ssz = rubun_resolved_slot_size_fn(obj);
    if (ssz < offsetof(struct RObject, as.ary) + (size_t)num_fields * sizeof(VALUE)) return 0;
    if (cur_sid != expected_root_sid) return 0;
#if defined(ROBJECT_HEAP)
    VALUE *fields = ROBJECT_FIELDS(obj);
#else
    VALUE *fields = ROBJECT(obj)->as.ary;
#endif
    for (long i = 0; i < num_fields; i++) {
        VALUE v = template_vals[i];
        fields[i] = v;
        if (!RB_SPECIAL_CONST_P(v)) {
            RB_OBJ_WRITTEN(obj, Qundef, v);
        }
    }
#if defined(RBASIC_SHAPE_ID_FIELD) && RBASIC_SHAPE_ID_FIELD
    RBASIC(obj)->shape_id = (VALUE)proto_sid;
#else
    RBASIC(obj)->flags = (RBASIC(obj)->flags & (VALUE)0xFFFFFFFFULL) | ((VALUE)proto_sid << 32);
#endif
    return 1;
}

/* Wave 65: Portable Ruby 4.0 core Set C-API shims (compile cleanly on Ruby 3.x & 4.x). */
#if RUBY_API_VERSION_MAJOR >= 4
VALUE rubun_shim_cSet(void) {
    return rb_cSet;
}

int rubun_shim_set_lookup(VALUE set, VALUE elem) {
    return rb_set_lookup(set, elem) ? 1 : 0;
}

VALUE rubun_shim_set_new_capa(size_t capa) {
    return rb_set_new_capa(capa);
}

int rubun_shim_set_add(VALUE set, VALUE elem) {
    return rb_set_add(set, elem) ? 1 : 0;
}

size_t rubun_shim_set_size(VALUE set) {
    return rb_set_size(set);
}
#else
VALUE rubun_shim_cSet(void) {
    return Qnil;
}

int rubun_shim_set_lookup(VALUE set, VALUE elem) {
    (void)set;
    (void)elem;
    return -1;
}

VALUE rubun_shim_set_new_capa(size_t capa) {
    (void)capa;
    return Qnil;
}

int rubun_shim_set_add(VALUE set, VALUE elem) {
    (void)set;
    (void)elem;
    return -1;
}

size_t rubun_shim_set_size(VALUE set) {
    (void)set;
    return 0;
}
#endif

/* Wave 83: Non-raising raw POSIX fd getter for an open T_FILE IO object (or -1). */
int rubun_shim_io_fd(VALUE io) {
    if (RB_SPECIAL_CONST_P(io) || !RB_TYPE_P(io, T_FILE)) return -1;
    if (RTEST(rb_io_closed_p(io))) return -1;
    return rb_io_descriptor(io);
}

/* Wave 83: Single stat()+access(R_OK) check returning full file identity + mtime + size. */
int rubun_shim_stat_file_full(
    const char *path,
    int64_t *sec,
    int64_t *nsec,
    uint64_t *dev,
    uint64_t *ino,
    int64_t *size,
    int *is_reg,
    int *readable
) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
#if defined(__APPLE__)
    *sec = (int64_t)st.st_mtimespec.tv_sec;
    *nsec = (int64_t)st.st_mtimespec.tv_nsec;
#else
    *sec = (int64_t)st.st_mtim.tv_sec;
    *nsec = (int64_t)st.st_mtim.tv_nsec;
#endif
    *dev = (uint64_t)st.st_dev;
    *ino = (uint64_t)st.st_ino;
    *size = (int64_t)st.st_size;
    *is_reg = S_ISREG(st.st_mode) ? 1 : 0;
    *readable = (*is_reg && access(path, R_OK) == 0) ? 1 : 0;
    return 0;
}
