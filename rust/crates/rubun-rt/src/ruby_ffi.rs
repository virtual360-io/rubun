#![allow(non_camel_case_types, non_upper_case_globals, non_snake_case, dead_code)]

use libc::{c_char, c_double, c_int, c_long, c_void, size_t};

pub type VALUE = usize;
pub type ID = usize;

pub type RbBlockCallFunc =
    unsafe extern "C" fn(VALUE, VALUE, c_int, *const VALUE, VALUE) -> VALUE;

pub type RubunFn0 = unsafe extern "C" fn(VALUE) -> VALUE;
pub type RubunFn1 = unsafe extern "C" fn(VALUE, VALUE) -> VALUE;
pub type RubunFn2 = unsafe extern "C" fn(VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn3 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn4 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn5 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn6 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn7 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn8 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn9 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn10 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn11 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn12 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn13 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn14 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFn15 = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE) -> VALUE;
pub type RubunFnv = unsafe extern "C" fn(c_int, *mut VALUE, VALUE) -> VALUE;
pub type RubunErbFn = unsafe extern "C" fn(VALUE, VALUE, VALUE, VALUE, *const crate::erb_rt::RubunErbStackLocals) -> VALUE;

/* ── CRuby ABI Constants & Struct Offsets (auto-probed at build time from <ruby.h>) ── */
include!(concat!(env!("OUT_DIR"), "/ruby_abi.rs"));

/* ── Portable C Shim Symbols (compiled directly against target <ruby.h>) ── */
extern "C" {
    pub fn rubun_shim_ruby_api_version() -> c_int;
    pub fn rubun_shim_verify_runtime_ruby_version() -> c_int;
    pub fn rubun_shim_verify_robject_layout() -> c_int;
    pub fn rubun_shim_obj_write(owner: VALUE, slot: *mut VALUE, val: VALUE) -> VALUE;
    pub fn rubun_shim_rarray_aset(ary: VALUE, idx: c_long, val: VALUE);
    pub fn rubun_shim_robject_fields(obj: VALUE) -> *mut VALUE;
    pub fn rubun_shim_rstring_len(s: VALUE) -> c_long;
    pub fn rubun_shim_rstring_ptr(s: VALUE) -> *const c_char;
    pub fn rubun_shim_rarray_len(a: VALUE) -> c_long;
    pub fn rubun_shim_rarray_const_ptr(a: VALUE) -> *const VALUE;
    pub fn rubun_shim_interned_columns(module: VALUE, columns: VALUE) -> VALUE;
    pub fn rubun_shim_float_value(v: VALUE) -> c_double;
    pub fn rubun_shim_class_of(v: VALUE) -> VALUE;
    pub fn rubun_shim_obj_frozen_p(v: VALUE) -> c_int;
    pub fn rubun_shim_is_permanent_class(cls: VALUE, av_base: VALUE) -> c_int;
    pub fn rb_class_subclasses(klass: VALUE) -> VALUE;
    pub fn rubun_shim_instance_singleton_p(klass: VALUE) -> c_int;
    pub fn rubun_shim_singleton_attached_class(cls: VALUE) -> VALUE;
    pub fn rubun_shim_enc_get_index(obj: VALUE) -> c_int;
    pub fn rubun_shim_enc_coderange(obj: VALUE) -> c_int;
    pub fn rubun_shim_enc_coderange_set(obj: VALUE, cr: c_int);
    pub fn rubun_shim_errno() -> c_int;
    pub fn rubun_shim_time_timespec(t: VALUE, sec: *mut i64, nsec: *mut i64);
    pub fn rubun_shim_time_utc_new(sec: i64, nsec: i64) -> VALUE;
    pub fn rubun_shim_time_offset_new(sec: i64, nsec: i64, utc_offset_sec: c_int) -> VALUE;
    pub fn rubun_shim_csprng_bytes(buf: *mut u8, len: size_t) -> c_int;
    pub fn rubun_shim_csprng_pooled(buf: *mut u8, len: size_t) -> c_int;
    pub fn rubun_shim_hmac_sha256(
        key: *const u8,
        key_len: size_t,
        data: *const u8,
        data_len: size_t,
        out32: *mut u8,
    ) -> c_int;
    pub fn rubun_shim_sha256_etag(
        ptrs: *const *const u8,
        lens: *const size_t,
        count: size_t,
        out_etag: *mut c_char,
    ) -> c_int;
    pub fn rubun_shim_root_cached_const(holder: *mut VALUE, value: VALUE, epoch: *const u64);
    pub fn rubun_shim_typeddata_type(obj: VALUE) -> *const c_void;
    pub fn rubun_shim_typeddata_data(obj: VALUE) -> *mut c_void;
    pub fn rubun_shim_has_default_internal_enc() -> c_int;
    pub fn rubun_shim_time_cmp(a: VALUE, b: VALUE) -> c_int;
    pub fn rubun_shim_data_new(cls: VALUE, n: c_long, vals: *const VALUE) -> VALUE;
    pub fn rubun_shim_time_utc_p(t: VALUE) -> c_int;
    pub fn rubun_shim_time_utc_p_fast(t: VALUE) -> c_int;
    pub fn rubun_shim_stamp_embedded_shape(
        obj: VALUE,
        expected_root_sid: u32,
        proto_sid: u32,
        num_fields: c_long,
        template_vals: *const VALUE,
    ) -> c_int;
    pub fn rubun_shim_qualified_constant(namespace: VALUE, id: ID, defined: *mut c_int) -> VALUE;
    pub fn rubun_shim_qualified_defined(namespace: VALUE, id: ID) -> c_int;
    pub fn rubun_shim_file_stat_if_exists(path: VALUE) -> VALUE;
    pub fn rubun_shim_stat_mtime(
        path: *const c_char,
        sec: *mut i64,
        nsec: *mut i64,
        dev: *mut u64,
        ino: *mut u64,
        is_dir: *mut c_int,
    ) -> c_int;
    pub fn rubun_shim_fstatat_mtime(
        dirfd: c_int,
        name: *const c_char,
        sec: *mut i64,
        nsec: *mut i64,
        dev: *mut u64,
        ino: *mut u64,
        is_dir: *mut c_int,
    ) -> c_int;
    pub fn rubun_fswatch_create() -> *mut c_void;
    pub fn rubun_fswatch_destroy(w: *mut c_void);
    pub fn rubun_fswatch_add_dir(w: *mut c_void, path: *const c_char) -> c_int;
    pub fn rubun_fswatch_add_dirfd_entry(
        w: *mut c_void,
        dirfd: c_int,
        name: *const c_char,
        is_dir: c_int,
    ) -> c_int;
    pub fn rubun_fswatch_add_file(w: *mut c_void, path: *const c_char) -> c_int;
    pub fn rubun_fswatch_poll(w: *mut c_void) -> c_int;
    pub fn rubun_shim_cSet() -> VALUE;
    pub fn rubun_shim_set_lookup(set: VALUE, elem: VALUE) -> c_int;
    pub fn rubun_shim_set_new_capa(capa: size_t) -> VALUE;
    pub fn rubun_shim_set_add(set: VALUE, elem: VALUE) -> c_int;
    pub fn rubun_shim_set_size(set: VALUE) -> size_t;
    pub fn rubun_shim_io_fd(io: VALUE) -> c_int;
    pub fn rubun_shim_stat_file_full(
        path: *const c_char,
        sec: *mut i64,
        nsec: *mut i64,
        dev: *mut u64,
        ino: *mut u64,
        size: *mut i64,
        is_reg: *mut c_int,
        readable: *mut c_int,
    ) -> c_int;
}

/* ── Zero-Overhead Inline Layout Helpers (using exact <ruby.h> probed offsets) ── */

#[inline(always)]
pub fn rtest(v: VALUE) -> bool {
    (v & !QNIL) != 0
}

#[inline(always)]
pub fn nil_p(v: VALUE) -> bool {
    v == QNIL
}

#[inline(always)]
pub fn fixnum_p(v: VALUE) -> bool {
    (v & RUBY_FIXNUM_FLAG) != 0
}

#[inline(always)]
pub fn fix2long(v: VALUE) -> i64 {
    (v as isize >> 1) as i64
}

pub fn fmt_i64_bytes(value: i64, buf: &mut [u8; 24]) -> &[u8] {
    let mut digits = value.unsigned_abs();
    let mut start = buf.len();
    loop {
        start -= 1;
        buf[start] = b'0' + (digits % 10) as u8;
        digits /= 10;
        if digits == 0 { break; }
    }
    if value < 0 {
        start -= 1;
        buf[start] = b'-';
    }
    &buf[start..]
}

#[inline(always)]
pub fn long2fix(n: i64) -> VALUE {
    (((n as isize) << 1) | 1) as VALUE
}

#[inline(always)]
pub fn int2fix(n: i64) -> VALUE {
    long2fix(n)
}

#[inline(always)]
pub fn fixable(n: i64) -> bool {
    n >= RUBY_FIXNUM_MIN_VAL && n <= RUBY_FIXNUM_MAX_VAL
}

#[inline(always)]
pub unsafe fn long2num(n: i64) -> VALUE {
    if fixable(n) {
        long2fix(n)
    } else {
        rb_int2big(n as isize)
    }
}

#[inline(always)]
pub fn flonum_p(v: VALUE) -> bool {
    (v & RUBY_FLONUM_MASK) == RUBY_FLONUM_FLAG
}

#[inline(always)]
pub fn static_sym_p(v: VALUE) -> bool {
    (v & 0xff) == RUBY_SYMBOL_FLAG
}

#[inline(always)]
pub fn special_const_p(v: VALUE) -> bool {
    ((v & RUBY_IMMEDIATE_MASK) != 0) || !rtest(v) || v == QTRUE || v == QUNDEF
}

#[inline(always)]
pub unsafe fn rbasic_flags(v: VALUE) -> usize {
    *((v as *const u8).add(OFFSETOF_RBASIC_FLAGS) as *const usize)
}

#[inline(always)]
pub unsafe fn rbasic_flags_mut(v: VALUE) -> *mut usize {
    (v as *mut u8).add(OFFSETOF_RBASIC_FLAGS) as *mut usize
}

#[inline(always)]
pub unsafe fn rbasic_class(v: VALUE) -> VALUE {
    *((v as *const u8).add(OFFSETOF_RBASIC_KLASS) as *const VALUE)
}

#[inline(always)]
pub unsafe fn rb_type(v: VALUE) -> usize {
    if special_const_p(v) {
        return 0;
    }
    rbasic_flags(v) & RUBY_T_MASK
}

#[inline(always)]
pub unsafe fn rb_type_p(v: VALUE, t: usize) -> bool {
    !special_const_p(v) && (rbasic_flags(v) & RUBY_T_MASK) == t
}

#[inline(always)]
pub unsafe fn symbol_p(v: VALUE) -> bool {
    static_sym_p(v) || rb_type_p(v, RUBY_T_SYMBOL)
}

#[inline(always)]
pub unsafe fn rb_float_type_p(v: VALUE) -> bool {
    flonum_p(v) || rb_type_p(v, RUBY_T_FLOAT)
}

#[inline(always)]
pub unsafe fn exact_str_p(v: VALUE) -> bool {
    !special_const_p(v) && rbasic_class(v) == rb_cString
}

#[inline(always)]
pub unsafe fn exact_ary_p(v: VALUE) -> bool {
    !special_const_p(v) && rbasic_class(v) == rb_cArray
}

#[inline(always)]
pub unsafe fn exact_hash_p(v: VALUE) -> bool {
    !special_const_p(v) && rbasic_class(v) == rb_cHash
}

#[inline(always)]
pub unsafe fn obj_frozen(v: VALUE) -> bool {
    if special_const_p(v) {
        true
    } else {
        (rbasic_flags(v) & RUBY_FL_FREEZE) != 0
    }
}

#[inline(always)]
pub unsafe fn rb_class_of(v: VALUE) -> VALUE {
    if fixnum_p(v) {
        return rb_cInteger;
    }
    if v == QNIL {
        return rb_cNilClass;
    }
    if v == QFALSE {
        return rb_cFalseClass;
    }
    if v == QTRUE {
        return rb_cTrueClass;
    }
    if flonum_p(v) {
        return rb_cFloat;
    }
    if static_sym_p(v) {
        return rb_cSymbol;
    }
    rbasic_class(v)
}

#[inline(always)]
pub unsafe fn rstring_len(s: VALUE) -> isize {
    *((s as *const u8).add(OFFSETOF_RSTRING_LEN) as *const c_long) as isize
}

#[inline(always)]
pub unsafe fn rstring_ptr(s: VALUE) -> *const u8 {
    let base = s as *const u8;
    if (rbasic_flags(s) & RSTRING_NOEMBED) != 0 {
        *(base.add(OFFSETOF_RSTRING_HEAP_PTR) as *const *const u8)
    } else {
        base.add(OFFSETOF_RSTRING_EMBED_ARY)
    }
}

#[inline(always)]
pub unsafe fn rstring_ptr_mut(s: VALUE) -> *mut u8 {
    let base = s as *mut u8;
    if (rbasic_flags(s) & RSTRING_NOEMBED) != 0 {
        *(base.add(OFFSETOF_RSTRING_HEAP_PTR) as *const *mut u8)
    } else {
        base.add(OFFSETOF_RSTRING_EMBED_ARY)
    }
}

#[inline(always)]
pub unsafe fn rarray_len(a: VALUE) -> isize {
    let flags = rbasic_flags(a);
    if (flags & RARRAY_EMBED_FLAG) != 0 {
        ((flags & RARRAY_EMBED_LEN_MASK) >> RARRAY_EMBED_LEN_SHIFT) as isize
    } else {
        *((a as *const u8).add(OFFSETOF_RARRAY_HEAP_LEN) as *const c_long) as isize
    }
}

#[inline(always)]
pub unsafe fn rarray_const_ptr(a: VALUE) -> *const VALUE {
    let base = a as *const u8;
    if (rbasic_flags(a) & RARRAY_EMBED_FLAG) != 0 {
        base.add(OFFSETOF_RARRAY_EMBED_ARY) as *const VALUE
    } else {
        *(base.add(OFFSETOF_RARRAY_HEAP_PTR) as *const *const VALUE)
    }
}

#[inline(always)]
pub unsafe fn rarray_ptr_mut(a: VALUE) -> *mut VALUE {
    let base = a as *mut u8;
    if (rbasic_flags(a) & RARRAY_EMBED_FLAG) != 0 {
        base.add(OFFSETOF_RARRAY_EMBED_ARY) as *mut VALUE
    } else {
        *(base.add(OFFSETOF_RARRAY_HEAP_PTR) as *const *mut VALUE)
    }
}

#[inline(always)]
pub unsafe fn rarray_aref(a: VALUE, idx: isize) -> VALUE {
    *rarray_const_ptr(a).offset(idx)
}

#[inline(always)]
pub unsafe fn rarray_aset(a: VALUE, idx: isize, val: VALUE) {
    *rarray_ptr_mut(a).offset(idx) = val;
    if !special_const_p(val) {
        rb_gc_writebarrier(a, val);
    }
}

/* Ruby 4.1+ shape_id layout bits (self-verified at startup by rubun_shim_verify_robject_layout). */
pub const R41_SHAPE_OFFSET_MASK: u32 = 0x0007_FFFF;
pub const R41_SHAPE_FL_COMPLEX: u32 = 1 << 26;
pub const R41_SHAPE_LAYOUT_ROBJECT: u32 = 0;
pub const R41_SHAPE_LAYOUT_EXTENDED: u32 = 1 << 30;
pub const R41_SHAPE_LAYOUT_MASK: u32 = 3 << 29;

pub static mut RUBUN_ROBJECT_LAYOUT_OK: bool = !ROBJECT_USES_EXTENDED_IMEMO;

#[inline(always)]
pub unsafe fn rubun_obj_shape_id(obj: VALUE) -> u32 {
    if RBASIC_HAS_SHAPE_ID_FIELD {
        *((obj as *const u8).add(OFFSETOF_RBASIC_SHAPE_ID) as *const VALUE) as u32
    } else {
        ((rbasic_flags(obj) as u64) >> 32) as u32
    }
}

#[inline(always)]
pub unsafe fn robject_shape_cacheable(sid: u32) -> bool {
    if ROBJECT_USES_EXTENDED_IMEMO {
        if !RUBUN_ROBJECT_LAYOUT_OK || sid == 0 {
            return false;
        }
        if (sid & R41_SHAPE_FL_COMPLEX) != 0 || (sid & R41_SHAPE_OFFSET_MASK) == 0 {
            return false;
        }
        let lay = sid & R41_SHAPE_LAYOUT_MASK;
        lay == R41_SHAPE_LAYOUT_ROBJECT || lay == R41_SHAPE_LAYOUT_EXTENDED
    } else {
        sid != 0 && (sid & 0x0800_0000) == 0 && (sid & 0x001F_FFFF) != 0
    }
}

#[inline(always)]
pub unsafe fn robject_embedded_p(obj: VALUE) -> bool {
    if ROBJECT_USES_EXTENDED_IMEMO {
        RUBUN_ROBJECT_LAYOUT_OK
            && (rubun_obj_shape_id(obj) & (R41_SHAPE_LAYOUT_MASK | R41_SHAPE_FL_COMPLEX))
                == R41_SHAPE_LAYOUT_ROBJECT
    } else {
        (rbasic_flags(obj) & ROBJECT_HEAP) == 0
    }
}

#[inline(always)]
pub unsafe fn robject_fields(obj: VALUE) -> *mut VALUE {
    let base = obj as *mut u8;
    if ROBJECT_USES_EXTENDED_IMEMO {
        let sid = rubun_obj_shape_id(obj);
        if (sid & R41_SHAPE_LAYOUT_MASK) == R41_SHAPE_LAYOUT_EXTENDED {
            let fields_obj = *(base.add(OFFSETOF_ROBJECT_EXTENDED) as *const VALUE);
            return (fields_obj as *mut u8).add(OFFSETOF_ROBJECT_EMBED_ARY) as *mut VALUE;
        }
        base.add(OFFSETOF_ROBJECT_EMBED_ARY) as *mut VALUE
    } else if (rbasic_flags(obj) & ROBJECT_HEAP) != 0 {
        *(base.add(OFFSETOF_ROBJECT_HEAP_FIELDS) as *const *mut VALUE)
    } else {
        base.add(OFFSETOF_ROBJECT_EMBED_ARY) as *mut VALUE
    }
}

/// Returns `(fields_ptr, write_barrier_owner)` for a non-complex `T_OBJECT`.
/// On Ruby 4.1+ extended objects, fields live inside `as.extended` (`T_IMEMO`), which is the
/// GC write-barrier owner rather than `obj`.
#[inline(always)]
pub unsafe fn robject_fields_and_owner(obj: VALUE) -> (*mut VALUE, VALUE) {
    let base = obj as *mut u8;
    if ROBJECT_USES_EXTENDED_IMEMO {
        let sid = rubun_obj_shape_id(obj);
        if (sid & R41_SHAPE_LAYOUT_MASK) == R41_SHAPE_LAYOUT_EXTENDED {
            let fields_obj = *(base.add(OFFSETOF_ROBJECT_EXTENDED) as *const VALUE);
            return (
                (fields_obj as *mut u8).add(OFFSETOF_ROBJECT_EMBED_ARY) as *mut VALUE,
                fields_obj,
            );
        }
        (base.add(OFFSETOF_ROBJECT_EMBED_ARY) as *mut VALUE, obj)
    } else if (rbasic_flags(obj) & ROBJECT_HEAP) != 0 {
        (*(base.add(OFFSETOF_ROBJECT_HEAP_FIELDS) as *const *mut VALUE), obj)
    } else {
        (base.add(OFFSETOF_ROBJECT_EMBED_ARY) as *mut VALUE, obj)
    }
}

/// Writes `val` to field slot `slot` of a non-complex `T_OBJECT` with the exact GC write-barrier
/// owner (safe across Ruby 4.0 and Ruby 4.1+ embedded/extended `imemo_fields` and `GC.compact`).
#[inline(always)]
pub unsafe fn robject_field_write(obj: VALUE, slot: isize, val: VALUE) {
    let (fields, owner) = robject_fields_and_owner(obj);
    rb_obj_write(owner, fields.offset(slot), val);
}

#[inline(always)]
pub unsafe fn rb_obj_write(owner: VALUE, slot: *mut VALUE, val: VALUE) {
    *slot = val;
    if !special_const_p(val) {
        rb_gc_writebarrier(owner, val);
    }
}

#[inline(always)]
pub unsafe fn rb_enc_coderange(obj: VALUE) -> usize {
    rbasic_flags(obj) & RUBY_ENC_CODERANGE_MASK
}

/// Mirrors CRuby's RB_ENCODING_GET for a known String, including external indices.
#[inline(always)]
pub unsafe fn string_encoding_index(string: VALUE) -> c_int {
    const INLINE_MAX: usize = RUBY_ENCODING_MASK >> RUBY_ENCODING_SHIFT;
    let inline = (rbasic_flags(string) & RUBY_ENCODING_MASK) >> RUBY_ENCODING_SHIFT;
    if inline == INLINE_MAX {
        rb_enc_get_index(string)
    } else {
        inline as c_int
    }
}

#[inline(always)]
pub unsafe fn rb_enc_coderange_set(obj: VALUE, cr: usize) {
    let fp = rbasic_flags_mut(obj);
    *fp = (*fp & !RUBY_ENC_CODERANGE_MASK) | (cr & RUBY_ENC_CODERANGE_MASK);
}

#[inline(always)]
pub unsafe fn rhash_size(h: VALUE) -> usize {
    rb_hash_size_num(h)
}

#[inline(always)]
pub unsafe fn rhash_empty_p(h: VALUE) -> bool {
    rb_hash_size_num(h) == 0
}

#[inline(always)]
pub unsafe fn rstruct_len(s: VALUE) -> isize {
    fix2long(rb_struct_size(s)) as isize
}

#[inline(always)]
pub unsafe fn rstruct_get(s: VALUE, idx: isize) -> VALUE {
    rb_struct_aref(s, int2fix(idx as i64))
}

#[inline(always)]
pub unsafe fn rfloat_value(v: VALUE) -> f64 {
    rb_float_value(v)
}

#[inline(always)]
pub unsafe fn id2sym(id: ID) -> VALUE {
    rb_id2sym(id)
}

#[inline(always)]
pub unsafe fn sym2id(sym: VALUE) -> ID {
    rb_sym2id(sym)
}

#[inline(always)]
pub unsafe fn rb_pass_called_keywords() -> c_int {
    if rb_keyword_given_p() != 0 {
        RB_PASS_KEYWORDS
    } else {
        RB_NO_KEYWORDS
    }
}

/* ── External CRuby 4.0.6 Symbols (libruby.4.0.dylib) ───────────────────── */

extern "C" {
    /* Core Ruby class/module/exception globals */
    pub static rb_cBasicObject: VALUE;
    pub static rb_cObject: VALUE;
    pub static rb_cModule: VALUE;
    pub static rb_cClass: VALUE;
    pub static rb_cString: VALUE;
    pub static rb_cArray: VALUE;
    pub static rb_cHash: VALUE;
    pub static rb_cInteger: VALUE;
    pub static rb_cFloat: VALUE;
    pub static rb_cSymbol: VALUE;
    pub static rb_cNilClass: VALUE;
    pub static rb_cTrueClass: VALUE;
    pub static rb_cFalseClass: VALUE;
    pub static rb_cTime: VALUE;
    pub static rb_cRange: VALUE;
    pub static rb_cRegexp: VALUE;
    pub static rb_cProc: VALUE;
    pub static rb_cStruct: VALUE;
    pub static rb_cNumeric: VALUE;
    pub static rb_cThread: VALUE;
    pub static rb_cIO: VALUE;
    pub static rb_cFile: VALUE;
    pub static rb_cDir: VALUE;
    pub static rb_cEncoding: VALUE;
    pub static rb_cEnumerator: VALUE;
    pub static rb_mKernel: VALUE;
    pub static rb_eException: VALUE;
    pub static rb_eStandardError: VALUE;
    pub static rb_eSecurityError: VALUE;
    pub static rb_eRuntimeError: VALUE;
    pub static rb_eArgError: VALUE;
    pub static rb_eNameError: VALUE;
    pub static rb_eNoMethodError: VALUE;
    pub static rb_eTypeError: VALUE;
    pub static rb_eIndexError: VALUE;
    pub static rb_eKeyError: VALUE;
    pub static rb_eRangeError: VALUE;
    pub static rb_eZeroDivError: VALUE;
    pub static rb_eSystemExit: VALUE;
    pub static rb_eLocalJumpError: VALUE;
    pub static rb_eFrozenError: VALUE;

    /* VM lifecycle */
    pub fn ruby_sysinit(argc: *mut c_int, argv: *mut *mut *mut c_char);
    pub fn ruby_init_stack(addr: *mut VALUE);
    pub fn ruby_init();
    pub fn ruby_options(argc: c_int, argv: *mut *mut c_char) -> *mut c_void;
    pub fn ruby_executable_node(n: *mut c_void, status: *mut c_int) -> c_int;
    pub fn ruby_exec_node(n: *mut c_void) -> c_int;
    pub fn ruby_cleanup(ex: c_int) -> c_int;

    /* Intern / ID / Symbol */
    pub fn rb_intern(name: *const c_char) -> ID;
    pub fn rb_intern2(name: *const c_char, len: c_long) -> ID;
    pub fn rb_intern_str(s: VALUE) -> ID;
    pub fn rb_fiber_current() -> VALUE;
    pub fn rb_id2name(id: ID) -> *const c_char;
    pub fn rb_id2sym(id: ID) -> VALUE;
    pub fn rb_sym2id(sym: VALUE) -> ID;
    pub fn rb_sym2str(sym: VALUE) -> VALUE;
    pub fn rb_to_id(v: VALUE) -> ID;
    pub fn rb_to_symbol(v: VALUE) -> VALUE;
    pub fn rb_is_instance_id(id: ID) -> c_int;
    pub fn rb_check_id(p: *mut VALUE) -> ID;
    pub fn rb_check_symbol_cstr(name: *const c_char, len: c_long, enc: *mut c_void) -> VALUE;

    /* Strings & Encodings */
    pub fn rb_str_new(ptr: *const c_char, len: c_long) -> VALUE;
    pub fn rb_str_new_cstr(ptr: *const c_char) -> VALUE;
    pub fn rb_utf8_str_new(ptr: *const c_char, len: c_long) -> VALUE;
    pub fn rb_utf8_str_new_cstr(ptr: *const c_char) -> VALUE;
    pub fn rb_usascii_str_new(ptr: *const c_char, len: c_long) -> VALUE;
    pub fn rb_enc_str_new(ptr: *const c_char, len: c_long, enc: *mut c_void) -> VALUE;
    pub fn rb_str_buf_new(capa: c_long) -> VALUE;
    pub fn rb_str_buf_cat(str_val: VALUE, ptr: *const c_char, len: c_long) -> VALUE;
    pub fn rb_str_buf_append(str_val: VALUE, str2: VALUE) -> VALUE;
    pub fn rb_str_cat(str_val: VALUE, ptr: *const c_char, len: c_long) -> VALUE;
    pub fn rb_str_cat2(str_val: VALUE, ptr: *const c_char) -> VALUE;
    pub fn rb_str_concat(str_val: VALUE, str2: VALUE) -> VALUE;
    pub fn rb_str_plus(str1: VALUE, str2: VALUE) -> VALUE;
    pub fn rb_str_times(str1: VALUE, times: VALUE) -> VALUE;
    pub fn rb_str_dup(str_val: VALUE) -> VALUE;
    pub fn rb_str_new_frozen(orig: VALUE) -> VALUE;
    pub fn rb_str_replace(dst: VALUE, src: VALUE) -> VALUE;
    pub fn rb_ary_replace(copy: VALUE, orig: VALUE) -> VALUE;
    pub fn rb_str_modify(str_val: VALUE);
    pub fn rb_str_modify_expand(str_val: VALUE, capa: c_long);
    pub fn rb_str_set_len(str_val: VALUE, len: c_long);
    pub fn rb_str_capacity(str_val: VALUE) -> size_t;
    pub fn rb_str_strlen(str_val: VALUE) -> c_long;
    pub fn rb_str_substr(str_val: VALUE, beg: c_long, len: c_long) -> VALUE;
    pub fn rb_str_equal(str1: VALUE, str2: VALUE) -> VALUE;
    pub fn rb_str_cmp(str1: VALUE, str2: VALUE) -> c_int;
    pub fn rb_str_intern(str_val: VALUE) -> VALUE;
    pub fn rb_str_to_inum(str_val: VALUE, base: c_int, badcheck: c_int) -> VALUE;
    pub fn rb_cstr_to_inum(s: *const c_char, base: c_int, badcheck: c_int) -> VALUE;
    pub fn rb_string_value_cstr(v: *mut VALUE) -> *const c_char;
    pub fn rb_obj_as_string(v: VALUE) -> VALUE;

    pub fn rb_utf8_encindex() -> c_int;
    pub fn rb_usascii_encindex() -> c_int;
    pub fn rb_ascii8bit_encindex() -> c_int;
    pub fn rb_enc_from_index(idx: c_int) -> *mut c_void;
    pub fn rb_enc_interned_str(ptr: *const c_char, len: c_long, encoding: *mut c_void) -> VALUE;
    pub fn rb_utf8_encoding() -> *mut c_void;
    pub fn rb_enc_from_encoding(enc: *mut c_void) -> VALUE;
    pub fn rb_enc_str_coderange(obj: VALUE) -> c_int;
    pub fn rb_enc_get_index(obj: VALUE) -> c_int;
    pub fn rb_enc_associate_index(obj: VALUE, encidx: c_int) -> VALUE;
    pub fn rb_enc_copy(dst: VALUE, src: VALUE);
    pub fn rb_enc_compatible(str1: VALUE, str2: VALUE) -> *mut c_void;
    pub fn rb_obj_dup(obj: VALUE) -> VALUE;
    pub fn rb_obj_clone(obj: VALUE) -> VALUE;
    pub fn rb_time_utc_offset(t: VALUE) -> VALUE;
    pub fn rb_struct_aset(st: VALUE, k: VALUE, v: VALUE) -> VALUE;
    pub fn rb_thread_check_ints();
    pub fn rb_ll2inum(v: i64) -> VALUE;

    /* Arrays */
    pub fn rb_ary_new() -> VALUE;
    pub fn rb_ary_new_capa(capa: c_long) -> VALUE;
    pub fn rb_ary_new_from_values(n: c_long, elts: *const VALUE) -> VALUE;
    pub fn rb_ary_hidden_new(capa: c_long) -> VALUE;
    pub fn rb_ary_push(ary: VALUE, elem: VALUE) -> VALUE;
    pub fn rb_ary_pop(ary: VALUE) -> VALUE;
    pub fn rb_ary_shift(ary: VALUE) -> VALUE;
    pub fn rb_ary_unshift(ary: VALUE, elem: VALUE) -> VALUE;
    pub fn rb_ary_concat(ary: VALUE, other: VALUE) -> VALUE;
    pub fn rb_ary_plus(ary: VALUE, other: VALUE) -> VALUE;
    pub fn rb_ary_join(ary: VALUE, sep: VALUE) -> VALUE;
    pub fn rb_ary_store(ary: VALUE, idx: c_long, val: VALUE);
    pub fn rb_ary_includes(ary: VALUE, elem: VALUE) -> VALUE;
    pub fn rb_ary_dup(ary: VALUE) -> VALUE;
    pub fn rb_ary_clear(ary: VALUE) -> VALUE;
    pub fn rb_ary_reverse(ary: VALUE) -> VALUE;
    pub fn rb_ary_subseq(ary: VALUE, beg: c_long, len: c_long) -> VALUE;
    pub fn rb_ary_to_ary(obj: VALUE) -> VALUE;
    pub fn rb_check_convert_type(v: VALUE, ty: c_int, name: *const c_char, method: *const c_char) -> VALUE;
    pub fn rb_check_array_type(obj: VALUE) -> VALUE;

    /* Hashes */
    pub fn rb_hash(obj: VALUE) -> VALUE;
    pub fn rb_str_hash(str: VALUE) -> usize;
    pub fn rb_hash_new() -> VALUE;
    pub fn rb_time_timespec_new(ts: *const libc::timespec, offset: c_int) -> VALUE;
    pub fn rb_hash_new_capa(capa: c_long) -> VALUE;
    pub fn rb_hash_aref(hash: VALUE, key: VALUE) -> VALUE;
    pub fn rb_hash_aset(hash: VALUE, key: VALUE, val: VALUE) -> VALUE;
    pub fn rb_hash_lookup2(hash: VALUE, key: VALUE, def: VALUE) -> VALUE;
    pub fn rb_hash_delete(hash: VALUE, key: VALUE) -> VALUE;
    pub fn rb_hash_size_num(hash: VALUE) -> size_t;
    pub fn rb_hash_bulk_insert(argc: c_long, argv: *const VALUE, hash: VALUE);
    pub fn rb_hash_dup(hash: VALUE) -> VALUE;
    pub fn rb_hash_clear(hash: VALUE) -> VALUE;
    pub fn rb_hash_update_by(left: VALUE, right: VALUE, conflict: unsafe extern "C" fn(VALUE, VALUE, VALUE) -> VALUE) -> VALUE;
    pub fn rb_hash_foreach(
        hash: VALUE,
        func: unsafe extern "C" fn(VALUE, VALUE, VALUE) -> c_int,
        farg: VALUE,
    );

    /* Structs, Regexps, Ranges, Numerics */
    pub fn rb_struct_new(klass: VALUE, ...) -> VALUE;
    pub fn rb_struct_size(s: VALUE) -> VALUE;
    pub fn rb_struct_aref(s: VALUE, idx: VALUE) -> VALUE;
    pub fn rb_reg_new(s: *const c_char, len: c_long, options: c_int) -> VALUE;
    pub fn rb_reg_new_str(s: VALUE, options: c_int) -> VALUE;
    pub fn rb_reg_match(re: VALUE, s: VALUE) -> VALUE;
    pub fn rb_reg_search(re: VALUE, s: VALUE, pos: c_long, dir: c_int) -> c_long;
    pub fn rb_backref_get() -> VALUE;
    pub fn rb_backref_set(val: VALUE);
    pub fn rb_thread_alone() -> c_int;
    pub fn rb_thread_current() -> VALUE;
    pub fn rb_fiber_scheduler_current() -> VALUE;
    pub fn rb_frame_callee() -> ID;
    pub fn rb_frame_this_func() -> ID;
    pub fn rb_reg_nth_match(nth: c_int, match_obj: VALUE) -> VALUE;
    pub fn rb_reg_last_match(match_obj: VALUE) -> VALUE;
    pub fn rb_reg_match_pre(match_obj: VALUE) -> VALUE;
    pub fn rb_reg_match_post(match_obj: VALUE) -> VALUE;
    pub fn rb_reg_match_last(match_obj: VALUE) -> VALUE;
    pub fn rb_range_new(beg: VALUE, end: VALUE, excl: c_int) -> VALUE;
    pub fn rb_range_values(range: VALUE, begp: *mut VALUE, endp: *mut VALUE, exclp: *mut c_int) -> c_int;
    pub fn rb_int2big(n: isize) -> VALUE;
    pub fn rb_dbl2big(d: c_double) -> VALUE;
    pub fn rb_float_new(d: c_double) -> VALUE;
    pub fn rb_float_value(v: VALUE) -> c_double;
    pub fn rb_num2dbl(v: VALUE) -> c_double;
    pub fn rb_num2long(v: VALUE) -> c_long;
    pub fn rb_rational_raw(num: VALUE, den: VALUE) -> VALUE;
    pub fn rb_rational_new(num: VALUE, den: VALUE) -> VALUE;

    /* Objects, Classes, Modules, Constants, Ivars, Globals */
    pub fn rb_obj_alloc(klass: VALUE) -> VALUE;
    pub fn rb_obj_class(obj: VALUE) -> VALUE;
    pub fn rb_obj_is_kind_of(obj: VALUE, klass: VALUE) -> VALUE;
    pub fn rb_obj_freeze(obj: VALUE) -> VALUE;
    pub fn rb_obj_is_proc(obj: VALUE) -> VALUE;
    pub fn rb_obj_respond_to(obj: VALUE, id: ID, priv_flag: c_int) -> c_int;
    pub fn rb_respond_to(obj: VALUE, id: ID) -> c_int;
    pub fn rb_equal(a: VALUE, b: VALUE) -> VALUE;
    pub fn rb_class_name(klass: VALUE) -> VALUE;
    pub fn rb_singleton_class(obj: VALUE) -> VALUE;
    pub fn rb_class_superclass(klass: VALUE) -> VALUE;
    pub fn rb_class_inherited_p(mod1: VALUE, mod2: VALUE) -> VALUE;
    pub fn rb_mod_ancestors(mod_val: VALUE) -> VALUE;
    pub fn rb_define_class(name: *const c_char, super_cls: VALUE) -> VALUE;
    pub fn rb_define_class_under(outer: VALUE, name: *const c_char, super_cls: VALUE) -> VALUE;
    pub fn rb_define_module(name: *const c_char) -> VALUE;
    pub fn rb_define_module_under(outer: VALUE, name: *const c_char) -> VALUE;
    pub fn rb_include_module(klass: VALUE, module: VALUE);
    pub fn rb_prepend_module(klass: VALUE, module: VALUE);
    pub fn rb_define_const(klass: VALUE, name: *const c_char, val: VALUE);
    pub fn rb_const_get(klass: VALUE, id: ID) -> VALUE;
    pub fn rb_const_get_at(klass: VALUE, id: ID) -> VALUE;
    pub fn rb_const_defined(klass: VALUE, id: ID) -> c_int;
    pub fn rb_const_defined_at(klass: VALUE, id: ID) -> c_int;
    pub fn rb_const_set(klass: VALUE, id: ID, val: VALUE);
    pub fn rb_autoload_p(klass: VALUE, id: ID) -> VALUE;
    pub fn rb_ivar_get(obj: VALUE, id: ID) -> VALUE;
    pub fn rb_ivar_set(obj: VALUE, id: ID, val: VALUE) -> VALUE;
    pub fn rb_ivar_defined(obj: VALUE, id: ID) -> VALUE;
    pub fn rb_ivar_count(obj: VALUE) -> usize;
    pub fn rb_ivar_foreach(
        obj: VALUE,
        func: unsafe extern "C" fn(ID, VALUE, VALUE) -> c_int,
        arg: VALUE,
    );
    pub fn rb_attr_get(obj: VALUE, id: ID) -> VALUE;
    pub fn rb_obj_id(obj: VALUE) -> VALUE;
    pub fn rb_cvar_get(klass: VALUE, id: ID) -> VALUE;
    pub fn rb_inspect(obj: VALUE) -> VALUE;
    pub fn rb_cvar_set(klass: VALUE, id: ID, val: VALUE);
    pub fn rb_cvar_defined(klass: VALUE, id: ID) -> VALUE;
    pub fn rb_gv_get(name: *const c_char) -> VALUE;
    pub fn rb_gv_set(name: *const c_char, val: VALUE) -> VALUE;

    /* Methods & Dispatch */
    pub fn rb_define_method(
        klass: VALUE,
        name: *const c_char,
        func: *const c_void,
        argc: c_int,
    );
    pub fn rb_define_private_method(
        klass: VALUE,
        name: *const c_char,
        func: *const c_void,
        argc: c_int,
    );
    pub fn rb_define_protected_method(
        klass: VALUE,
        name: *const c_char,
        func: *const c_void,
        argc: c_int,
    );
    pub fn rb_define_singleton_method(
        obj: VALUE,
        name: *const c_char,
        func: *const c_void,
        argc: c_int,
    );
    pub fn rb_define_module_function(
        module: VALUE,
        name: *const c_char,
        func: *const c_void,
        argc: c_int,
    );
    pub fn rb_alias(klass: VALUE, new_id: ID, old_id: ID);
    pub fn rb_attr(
        klass: VALUE,
        id: ID,
        read: c_int,
        write: c_int,
        ex: c_int,
    );
    #[link_name = "rb_method_boundp"]
    pub fn rb_method_boundp_raw(klass: VALUE, id: ID, ex: c_int) -> c_int;
    pub fn rb_method_basic_definition_p(klass: VALUE, id: ID) -> c_int;

    pub fn rb_funcallv_public(recv: VALUE, mid: ID, argc: c_int, argv: *const VALUE) -> VALUE;
    pub fn rb_funcallv(recv: VALUE, mid: ID, argc: c_int, argv: *const VALUE) -> VALUE;
    pub fn rb_funcallv_kw(
        recv: VALUE,
        mid: ID,
        argc: c_int,
        argv: *const VALUE,
        kw_splat: c_int,
    ) -> VALUE;
    pub fn rb_funcall_with_block_kw(
        recv: VALUE,
        mid: ID,
        argc: c_int,
        argv: *const VALUE,
        proc_val: VALUE,
        kw_splat: c_int,
    ) -> VALUE;
    pub fn rb_funcall_passing_block(
        recv: VALUE,
        mid: ID,
        argc: c_int,
        argv: *const VALUE,
    ) -> VALUE;
    pub fn rb_funcall_passing_block_kw(
        recv: VALUE,
        mid: ID,
        argc: c_int,
        argv: *const VALUE,
        kw_splat: c_int,
    ) -> VALUE;
    pub fn rb_block_call(
        recv: VALUE,
        mid: ID,
        argc: c_int,
        argv: *const VALUE,
        proc_cb: RbBlockCallFunc,
        data2: VALUE,
    ) -> VALUE;
    pub fn rb_block_call_kw(
        recv: VALUE,
        mid: ID,
        argc: c_int,
        argv: *const VALUE,
        proc_cb: RbBlockCallFunc,
        data2: VALUE,
        kw_splat: c_int,
    ) -> VALUE;
    pub fn rb_call_super(argc: c_int, argv: *const VALUE) -> VALUE;
    pub fn rb_call_super_kw(argc: c_int, argv: *const VALUE, kw_splat: c_int) -> VALUE;
    pub fn rb_class_new_instance_kw(
        argc: c_int,
        argv: *const VALUE,
        klass: VALUE,
        kw_splat: c_int,
    ) -> VALUE;

    /* Blocks, Procs, Yield, Exceptions, GC, Threading, Eval */
    pub fn rb_yield(val: VALUE) -> VALUE;
    pub fn rb_yield_values(n: c_int, ...) -> VALUE;
    pub fn rb_yield_values2(argc: c_int, argv: *const VALUE) -> VALUE;
    pub fn rb_yield_values_kw(n: c_int, argv: *const VALUE, kw_splat: c_int) -> VALUE;
    pub fn rb_iter_break_value(val: VALUE) -> !;
    pub fn rb_block_given_p() -> c_int;
    pub fn rb_block_proc() -> VALUE;
    pub fn rb_block_lambda() -> VALUE;
    pub fn rb_keyword_given_p() -> c_int;
    pub fn rb_proc_new(func: RbBlockCallFunc, val: VALUE) -> VALUE;
    pub fn rb_proc_arity(proc_val: VALUE) -> c_int;
    pub fn rb_proc_call_with_block(
        recv: VALUE,
        argc: c_int,
        argv: *const VALUE,
        passed_proc: VALUE,
    ) -> VALUE;
    pub fn rb_current_receiver() -> VALUE;
    pub fn rb_cmpint(val: VALUE, a: VALUE, b: VALUE) -> c_int;
    pub fn rb_protect(
        proc_fn: unsafe extern "C" fn(VALUE) -> VALUE,
        data: VALUE,
        state: *mut c_int,
    ) -> VALUE;
    pub fn rb_ensure(
        b_proc: unsafe extern "C" fn(VALUE) -> VALUE,
        data1: VALUE,
        e_proc: unsafe extern "C" fn(VALUE) -> VALUE,
        data2: VALUE,
    ) -> VALUE;
    pub fn rb_catch_obj(
        tag: VALUE,
        func: RbBlockCallFunc,
        data: VALUE,
    ) -> VALUE;
    pub fn rb_jump_tag(state: c_int) -> !;
    pub fn rb_errinfo() -> VALUE;
    pub fn rb_set_errinfo(err: VALUE);
    pub fn rb_exc_raise(exc: VALUE) -> !;
    pub fn rb_raise(exc: VALUE, fmt: *const c_char, ...) -> !;
    pub fn rb_get_kwargs(hash: VALUE, ids: *const ID, required: c_int, optional: c_int, values: *mut VALUE) -> c_int;
    pub fn rb_error_arity(argc: c_int, min: c_int, max: c_int) -> !;
    pub fn rb_eval_string_protect(s: *const c_char, state: *mut c_int) -> VALUE;
    pub fn rb_eval_string(str_c: *const c_char) -> VALUE;
    pub fn rb_gc_register_mark_object(obj: VALUE);
    pub fn rb_gc_register_address(valptr: *mut VALUE);
    pub fn rb_gc_writebarrier(a: VALUE, b: VALUE);
    pub fn rb_gc_stat(key_or_buf: VALUE) -> usize;
    pub fn rb_ull2inum(val: u64) -> VALUE;
    pub fn rb_thread_local_aref(th: VALUE, id: ID) -> VALUE;
    pub fn rb_thread_local_aset(th: VALUE, id: ID, val: VALUE) -> VALUE;
    pub fn rb_mutex_trylock(mutex: VALUE) -> VALUE;
    pub fn rb_mutex_lock(mutex: VALUE) -> VALUE;
    pub fn rb_mutex_unlock(mutex: VALUE) -> VALUE;
    pub fn rb_io_write(io: VALUE, str_val: VALUE) -> VALUE;
}

/* CRuby 4.0-safe wrapper around rb_method_boundp:
 * Raw rb_method_boundp(T_MODULE, id, ex) populates a callable_m_tbl entry inside
 * a T_MODULE's classext that GC.compact fails to update, leaving a dangling T_NONE
 * that triggers `[BUG] try to mark T_NONE object` on the next GC!
 * For T_CLASS (including singleton classes), raw rb_method_boundp is O(1) and safe;
 * for T_MODULE, use Module#method_defined? / #private_method_defined?. */
#[inline]
pub unsafe fn rb_method_boundp(klass: VALUE, id: ID, ex: c_int) -> c_int {
    if rb_type_p(klass, RUBY_T_MODULE) {
        static mut ID_METHOD_DEFINED_P: ID = 0;
        static mut ID_PRIVATE_METHOD_DEFINED_P: ID = 0;
        if ID_METHOD_DEFINED_P == 0 {
            ID_METHOD_DEFINED_P = rb_intern(c"method_defined?".as_ptr());
            ID_PRIVATE_METHOD_DEFINED_P = rb_intern(c"private_method_defined?".as_ptr());
        }
        let sym = id2sym(id);
        if rtest(rb_funcallv(klass, ID_METHOD_DEFINED_P, 1, &sym)) {
            return 1;
        }
        if ex == 0 && rtest(rb_funcallv(klass, ID_PRIVATE_METHOD_DEFINED_P, 1, &sym)) {
            return 1;
        }
        return 0;
    }
    rb_method_boundp_raw(klass, id, ex)
}
