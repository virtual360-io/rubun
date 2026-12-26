#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

use crate::core_rt::*;
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::mem;
use std::ptr;

/* ── Local CRuby 4.0.6 FFI & Encoding / Struct Helpers ────────────────────── */

const RUBY_T_FILE: usize = 0x0b;

#[repr(C)]
struct RbEncoding {
    precise_mbc_enc_len: *const c_void,
    name: *const c_char,
    max_enc_len: c_int,
    min_enc_len: c_int,
}

extern "C" {
    static rb_eThreadError: VALUE;
    fn rb_struct_aset(st: VALUE, k: VALUE, v: VALUE) -> VALUE;
    fn rb_enc_get(obj: VALUE) -> *const RbEncoding;
    fn rb_enc_dummy_p(enc: *const RbEncoding) -> c_int;
}

#[inline(always)]
unsafe fn rstruct_set(st: VALUE, idx: isize, val: VALUE) -> VALUE {
    rb_struct_aset(st, int2fix(idx as i64), val)
}

#[inline(always)]
unsafe fn rb_enc_asciicompat(enc: *const RbEncoding) -> bool {
    !enc.is_null() && (*enc).min_enc_len == 1 && rb_enc_dummy_p(enc) == 0
}

#[inline(always)]
unsafe fn get_errno() -> c_int {
    rubun_shim_errno()
}

#[inline(always)]
unsafe fn const_ready(parent: VALUE, id: ID) -> bool {
    rb_const_defined_at(parent, id) != 0 && nil_p(rb_autoload_p(parent, id))
}

#[inline(always)]
unsafe fn rt_alias(klass: VALUE, new_id: ID, old_id: ID) {
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(klass, new_id, old_id);
    rubun_installing = prev;
}

#[inline(always)]
unsafe fn rt_define_method(klass: VALUE, name: *const c_char, func: *const c_void, argc: c_int) {
    let prev = rubun_installing;
    rubun_installing = 1;
    rb_define_method(klass, name, func, argc);
    rubun_installing = prev;
    rubun_rt_protect_method(klass, rb_intern(name));
}

#[inline(always)]
unsafe fn rt_define_private_method(
    klass: VALUE,
    name: *const c_char,
    func: *const c_void,
    argc: c_int,
) {
    let prev = rubun_installing;
    rubun_installing = 1;
    rb_define_private_method(klass, name, func, argc);
    rubun_installing = prev;
    rubun_rt_protect_method(klass, rb_intern(name));
}

#[inline(always)]
unsafe fn rt_define_singleton_method(
    obj: VALUE,
    name: *const c_char,
    func: *const c_void,
    argc: c_int,
) {
    let prev = rubun_installing;
    rubun_installing = 1;
    rb_define_singleton_method(obj, name, func, argc);
    rubun_installing = prev;
    rubun_rt_protect_method(rb_singleton_class(obj), rb_intern(name));
}

#[inline(always)]
unsafe fn rt_define_fast(
    klass: VALUE,
    name: *const c_char,
    func: *const c_void,
    cruby_arity: c_int,
    fast_fn: *mut c_void,
    fast_arity: c_int,
    is_singleton: c_int,
    visibility: c_int,
) {
    let prev = rubun_installing;
    rubun_define_rt_method(
        klass,
        name,
        func,
        cruby_arity,
        fast_fn,
        fast_arity,
        is_singleton,
        visibility,
    );
    rubun_installing = prev;
}

/* ── Local MRO & Predicate Cache Helpers (for Arel & SerializeCastValue) ── */

#[repr(C)]
struct LookupArg {
    klass: VALUE,
    id: ID,
}

static mut id_local_imeth: ID = 0;
static mut id_local_owner: ID = 0;
static mut id_local_source_location: ID = 0;

unsafe extern "C" fn local_lookup_imeth_cb(arg: VALUE) -> VALUE {
    let la = &*(arg as *const LookupArg);
    let sym = id2sym(la.id);
    rb_funcallv(la.klass, id_local_imeth, 1, &sym)
}

#[derive(Clone, Copy)]
struct PredCacheEntry {
    klass: VALUE,
    epoch: u64,
    is_custom: u8,
}

const PRED_CACHE_CAP: usize = 2048;

unsafe fn local_pred_is_custom(
    table: *mut PredCacheEntry,
    rk: VALUE,
    mid: ID,
    std_owner: VALUE,
) -> bool {
    let ep = rubun_epoch_for_id(mid);
    let slot = (((rk as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15) as usize)
        & (PRED_CACHE_CAP - 1);
    let ce = &mut *table.add(slot);
    if ce.klass == rk && ce.epoch == ep {
        return ce.is_custom != 0;
    }
    let mut custom = true;
    let mut state: c_int = 0;
    let la = LookupArg { klass: rk, id: mid };
    let um = rb_protect(
        local_lookup_imeth_cb,
        &la as *const LookupArg as VALUE,
        &mut state,
    );
    if state != 0 || nil_p(um) {
        rb_set_errinfo(QNIL);
    } else {
        let owner = rb_funcallv(um, id_local_owner, 0, ptr::null());
        if owner == std_owner {
            custom = false;
        }
    }
    if rubun_is_permanent_class(rk) {
        ce.klass = rk;
        ce.epoch = ep;
        ce.is_custom = if custom { 1 } else { 0 };
        rubun_gc_pin_class(rk);
    }
    custom
}

unsafe fn local_resolve_aot_mro(klass: VALUE, id: ID) -> *mut MtEntry {
    if rb_method_boundp(klass, id, 0) == 0 {
        return ptr::null_mut();
    }
    let mut state: c_int = 0;
    let la = LookupArg { klass, id };
    let um = rb_protect(
        local_lookup_imeth_cb,
        &la as *const LookupArg as VALUE,
        &mut state,
    );
    if state != 0 || nil_p(um) {
        rb_set_errinfo(QNIL);
        return ptr::null_mut();
    }
    let owner = rb_funcallv(um, id_local_owner, 0, ptr::null());
    let e = rubun_mt_lookup(owner, id);
    if !e.is_null() && (*e).overridden == 0 {
        if (*e).dual_entry != 0 || (*e).fast_arity == -2 || (*e).fast_arity == -3 {
            return e;
        }
        let loc = crate::patch_rt::rubun_raw_source_location(um);
        if nil_p(loc) {
            return e;
        }
    }
    ptr::null_mut()
}

/* ── Fastpath Toggle Helper (for runtime control / YJIT tuning) ────────── */

static mut yjit_detect_state: i8 = -1; // -1 = unknown, 0 = off, 1 = on

pub unsafe fn rubun_is_yjit_enabled() -> bool {
    if yjit_detect_state >= 0 {
        return yjit_detect_state != 0;
    }
    let force = libc::getenv(c"RUBUN_FORCE_RT".as_ptr());
    if !force.is_null() && *force as u8 == b'1' {
        yjit_detect_state = 0;
        return false;
    }
    if rubun_yjit_active {
        yjit_detect_state = 1;
        return true;
    }
    // Also detect YJIT in --patch-bundle mode where rubun_main isn't the entry point
    let id_rvm = rb_intern(c"RubyVM".as_ptr());
    if const_ready(rb_cObject, id_rvm) {
        let c_rvm = rb_const_get_at(rb_cObject, id_rvm);
        let id_yj = rb_intern(c"YJIT".as_ptr());
        if const_ready(c_rvm, id_yj) {
            let m_yj = rb_const_get_at(c_rvm, id_yj);
            let id_en = rb_intern(c"enabled?".as_ptr());
            if rb_respond_to(m_yj, id_en) != 0 && rtest(rb_funcallv(m_yj, id_en, 0, ptr::null())) {
                yjit_detect_state = 1;
                return true;
            }
        }
    }
    yjit_detect_state = 0;
    false
}

unsafe fn rt_skipped(name: &str) -> bool {
    let env = libc::getenv(c"RUBUN_SKIP_RT".as_ptr());
    if env.is_null() {
        return false;
    }
    let s = std::ffi::CStr::from_ptr(env).to_str().unwrap_or("");
    if s.is_empty() {
        return false;
    }
    for tok in s.split(',') {
        let t = tok.trim();
        if t == "all" || t == name {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy)]
struct PolyIvarSlot {
    sid: u32,
    idx: i32,
}

struct PolyIvarCache {
    slots: [PolyIvarSlot; 64],
}

impl PolyIvarCache {
    const fn new() -> Self {
        Self {
            slots: [PolyIvarSlot { sid: 0, idx: -1 }; 64],
        }
    }
}

#[inline(always)]
unsafe fn rubun_poly_ivar_get(cache: *mut PolyIvarCache, obj: VALUE, ivar_id: ID) -> VALUE {
    if !special_const_p(obj) && rb_type_p(obj, RUBY_T_OBJECT) {
        let sid = rubun_obj_shape_id(obj);
        if sid != 0 {
            let slot = &mut (*cache).slots[(sid as usize) & 63];
            if slot.sid == sid {
                return if slot.idx >= 0 {
                    *robject_fields(obj).offset(slot.idx as isize)
                } else {
                    QNIL
                };
            }
            let mut tmp = RubunIvarCache::new();
            let v = rubun_ivar_get_ic(&mut tmp, obj, ivar_id);
            if tmp.sid1 == sid {
                slot.sid = sid;
                slot.idx = tmp.idx1;
            }
            return v;
        }
    }
    rb_attr_get(obj, ivar_id)
}

/* ── ActiveSupport blank? / present? / presence Native Fast Paths ───────── */

static mut id_orig_string_blank: ID = 0;

unsafe extern "C" fn rubun_as_str_blank_m(self_val: VALUE) -> VALUE {
    rubun_ascii_string_blank(self_val).unwrap_or_else(||
        rb_funcallv(self_val, id_orig_string_blank, 0, ptr::null()))
}

unsafe extern "C" fn rubun_as_str_present_m(self_val: VALUE) -> VALUE {
    if rtest(rubun_as_str_blank_m(self_val)) {
        QFALSE
    } else {
        QTRUE
    }
}

unsafe extern "C" fn rubun_as_str_presence_m(self_val: VALUE) -> VALUE {
    if rtest(rubun_as_str_blank_m(self_val)) {
        QNIL
    } else {
        self_val
    }
}

unsafe extern "C" fn rubun_as_nil_blank_m(_self: VALUE) -> VALUE {
    QTRUE
}

unsafe extern "C" fn rubun_as_nil_present_m(_self: VALUE) -> VALUE {
    QFALSE
}

unsafe extern "C" fn rubun_as_nil_presence_m(_self: VALUE) -> VALUE {
    QNIL
}

unsafe extern "C" fn rubun_as_true_blank_m(_self: VALUE) -> VALUE {
    QFALSE
}

unsafe extern "C" fn rubun_as_true_present_m(_self: VALUE) -> VALUE {
    QTRUE
}

unsafe extern "C" fn rubun_as_ary_present_m(self_val: VALUE) -> VALUE {
    if rarray_len(self_val) != 0 {
        QTRUE
    } else {
        QFALSE
    }
}

unsafe extern "C" fn rubun_as_hash_present_m(self_val: VALUE) -> VALUE {
    if rhash_size(self_val) != 0 {
        QTRUE
    } else {
        QFALSE
    }
}

unsafe fn rubun_install_as_blank_fastpaths() {
    static mut done_as_blank: bool = false;
    if done_as_blank {
        return;
    }
    if rb_method_boundp(rb_cString, rubun_id_blank_p, 0) != 0
        && rb_method_boundp(rb_cObject, rubun_id_present_p, 0) != 0
        && rb_method_boundp(rb_cNilClass, rubun_id_blank_p, 0) != 0
        && (rb_const_defined(rb_cString, rb_intern(c"BLANK_RE".as_ptr())) != 0
            || crate::fast_rails::stock_method(rb_cString, rubun_id_blank_p, b"/active_support_core_ext.rb"))
    {
        done_as_blank = true;
        id_orig_string_blank = rb_intern(c"__rubun_orig_string_blank?".as_ptr());
        rt_alias(rb_cString, id_orig_string_blank, rubun_id_blank_p);
        rubun_as_blank_sealed = 1;
        rt_define_fast(
            rb_cString,
            c"blank?".as_ptr(),
            rubun_as_str_blank_m as *const c_void,
            0,
            rubun_as_str_blank_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cString,
            c"present?".as_ptr(),
            rubun_as_str_present_m as *const c_void,
            0,
            rubun_as_str_present_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cString,
            c"presence".as_ptr(),
            rubun_as_str_presence_m as *const c_void,
            0,
            rubun_as_str_presence_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cNilClass,
            c"blank?".as_ptr(),
            rubun_as_nil_blank_m as *const c_void,
            0,
            rubun_as_nil_blank_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cNilClass,
            c"present?".as_ptr(),
            rubun_as_nil_present_m as *const c_void,
            0,
            rubun_as_nil_present_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cNilClass,
            c"presence".as_ptr(),
            rubun_as_nil_presence_m as *const c_void,
            0,
            rubun_as_nil_presence_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cFalseClass,
            c"blank?".as_ptr(),
            rubun_as_nil_blank_m as *const c_void,
            0,
            rubun_as_nil_blank_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cFalseClass,
            c"present?".as_ptr(),
            rubun_as_nil_present_m as *const c_void,
            0,
            rubun_as_nil_present_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cFalseClass,
            c"presence".as_ptr(),
            rubun_as_nil_presence_m as *const c_void,
            0,
            rubun_as_nil_presence_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cTrueClass,
            c"blank?".as_ptr(),
            rubun_as_true_blank_m as *const c_void,
            0,
            rubun_as_true_blank_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cTrueClass,
            c"present?".as_ptr(),
            rubun_as_true_present_m as *const c_void,
            0,
            rubun_as_true_present_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cArray,
            c"present?".as_ptr(),
            rubun_as_ary_present_m as *const c_void,
            0,
            rubun_as_ary_present_m as *mut c_void,
            0,
            0,
            0,
        );
        rt_define_fast(
            rb_cHash,
            c"present?".as_ptr(),
            rubun_as_hash_present_m as *const c_void,
            0,
            rubun_as_hash_present_m as *mut c_void,
            0,
            0,
            0,
        );
    }
}

/* ── Native POSIX FileUtils.rm_rf / mkdir_p / Dir.mktmpdir ──────────────── */

static mut id_orig_rm_rf: ID = 0;
static mut id_orig_mkdir_p: ID = 0;
static mut id_orig_mktmpdir: ID = 0;
static mut id_to_path: ID = 0;
static mut id_ivar_path: ID = 0;
static mut rubun_cPathname: VALUE = QNIL;

unsafe fn rubun_posix_rm_rf_fd(dirfd: c_int) -> c_int {
    let dupfd = libc::dup(dirfd);
    if dupfd < 0 {
        return -1;
    }
    let d = libc::fdopendir(dupfd);
    if d.is_null() {
        libc::close(dupfd);
        return -1;
    }
    let mut rc: c_int = 0;
    loop {
        let ent = libc::readdir(d);
        if ent.is_null() {
            break;
        }
        let name = (*ent).d_name.as_ptr();
        if *name == b'.' as c_char
            && (*name.add(1) == 0 || (*name.add(1) == b'.' as c_char && *name.add(2) == 0))
        {
            continue;
        }
        let mut is_dir = false;
        if (*ent).d_type == libc::DT_DIR {
            is_dir = true;
        } else if (*ent).d_type == libc::DT_UNKNOWN {
            let mut st: libc::stat = mem::zeroed();
            if libc::fstatat(dirfd, name, &mut st, libc::AT_SYMLINK_NOFOLLOW) == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
            {
                is_dir = true;
            }
        }
        if is_dir {
            let subfd = libc::openat(
                dirfd,
                name,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            );
            if subfd >= 0 {
                let s = rubun_posix_rm_rf_fd(subfd);
                libc::close(subfd);
                if s != 0 {
                    rc = -1;
                    break;
                }
            }
            if libc::unlinkat(dirfd, name, libc::AT_REMOVEDIR) != 0 && get_errno() != libc::ENOENT {
                rc = -1;
                break;
            }
        } else if libc::unlinkat(dirfd, name, 0) != 0 && get_errno() != libc::ENOENT {
            rc = -1;
            break;
        }
    }
    libc::closedir(d);
    rc
}

unsafe fn rubun_posix_rm_rf_path(path: *const c_char) -> c_int {
    let mut st: libc::stat = mem::zeroed();
    if libc::lstat(path, &mut st) != 0 {
        return if get_errno() == libc::ENOENT { 0 } else { -1 };
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return if libc::unlink(path) == 0 || get_errno() == libc::ENOENT {
            0
        } else {
            -1
        };
    }
    let fd = libc::open(
        path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    );
    if fd < 0 {
        return if get_errno() == libc::ENOENT { 0 } else { -1 };
    }
    let rc = rubun_posix_rm_rf_fd(fd);
    libc::close(fd);
    if rc != 0 {
        return -1;
    }
    if libc::rmdir(path) == 0 || get_errno() == libc::ENOENT {
        0
    } else {
        -1
    }
}

unsafe fn rubun_posix_mkdir_p_path(path: *const c_char) -> c_int {
    if path.is_null() || *path == 0 {
        return -1;
    }
    if libc::mkdir(path, 0o777 as libc::mode_t) == 0 {
        return 0;
    }
    let err = get_errno();
    if err == libc::EEXIST {
        let mut st: libc::stat = mem::zeroed();
        return if libc::stat(path, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            0
        } else {
            -1
        };
    }
    if err != libc::ENOENT {
        return -1;
    }
    let len = libc::strlen(path);
    if len >= 4096 {
        return -1;
    }
    let mut buf = [0u8; 4096];
    ptr::copy_nonoverlapping(path as *const u8, buf.as_mut_ptr(), len + 1);
    let mut i = 1usize;
    while i < len {
        if buf[i] == b'/' {
            buf[i] = 0;
            if libc::mkdir(buf.as_ptr() as *const c_char, 0o777 as libc::mode_t) != 0
                && get_errno() != libc::EEXIST
            {
                return -1;
            }
            buf[i] = b'/';
        }
        i += 1;
    }
    if libc::mkdir(buf.as_ptr() as *const c_char, 0o777 as libc::mode_t) == 0 {
        return 0;
    }
    if get_errno() == libc::EEXIST {
        let mut st: libc::stat = mem::zeroed();
        return if libc::stat(buf.as_ptr() as *const c_char, &mut st) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        {
            0
        } else {
            -1
        };
    }
    -1
}

#[inline(always)]
unsafe fn rubun_extract_path_str(arg: VALUE) -> VALUE {
    static mut ivc_path: RubunIvarCache = RubunIvarCache::new();
    if exact_str_p(arg) {
        return arg;
    }
    if !special_const_p(arg)
        && rbasic_class(arg) == rubun_cPathname
        && rb_type_p(arg, RUBY_T_OBJECT)
    {
        let p = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_path), arg, id_ivar_path);
        if exact_str_p(p) {
            return p;
        }
    }
    if rb_respond_to(arg, id_to_path) != 0 {
        let s = rb_funcallv(arg, id_to_path, 0, ptr::null());
        if exact_str_p(s) {
            return s;
        }
    }
    QNIL
}

/* ── Fork-Safe O(1) Rename-Deferred Temp Directory Reaper (--rails-test) ─── */
use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};

struct AsyncRmState {
    pid: libc::pid_t,
    trash_dir: String,
    seq: u64,
    queue: VecDeque<String>,
    shutting_down: bool,
}

static mut ASYNC_RM_CTX: *const (Mutex<AsyncRmState>, Condvar) = ptr::null();
static mut ASYNC_RM_PID: libc::pid_t = 0;

extern "C" fn rubun_async_rm_atexit() {
    unsafe {
        let ctx_ptr = ASYNC_RM_CTX;
        if ctx_ptr.is_null() || ASYNC_RM_PID != libc::getpid() {
            return;
        }
        let (lock, cv) = &*ctx_ptr;
        let trash = {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.shutting_down = true;
            cv.notify_all();
            while let Some(p) = st.queue.pop_front() {
                if let Ok(cs) = std::ffi::CString::new(p) {
                    rubun_posix_rm_rf_path(cs.as_ptr());
                }
            }
            st.trash_dir.clone()
        };
        if let Ok(cs) = std::ffi::CString::new(trash) {
            rubun_posix_rm_rf_path(cs.as_ptr());
        }
    }
}

unsafe fn rubun_try_async_rm_rf_dir(path_bytes: &[u8], path_cstr: *const c_char) -> bool {
    if std::env::var_os("RUBUN_ASYNC_RM_RF").is_none()
        || std::env::var_os("RUBUN_SYNC_RM_RF").is_some()
    {
        return false;
    }
    // Only defer deletion of temporary directories under /tmp/, /var/folders/, /private/var/folders/, or $TMPDIR
    let in_tmp = path_bytes.starts_with(b"/tmp/")
        || path_bytes.starts_with(b"/private/tmp/")
        || path_bytes.starts_with(b"/var/folders/")
        || path_bytes.starts_with(b"/private/var/folders/")
        || path_bytes.starts_with(b"/dev/shm/");
    if !in_tmp {
        return false;
    }
    let mut st: libc::stat = std::mem::zeroed();
    if libc::lstat(path_cstr, &mut st) != 0 {
        return false; // ENOENT or error -> let normal fast_rm_rf return 0 immediately
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return false; // Only directories benefit from rename deferral
    }

    let cur_pid = libc::getpid();
    if ASYNC_RM_CTX.is_null() || ASYNC_RM_PID != cur_pid {
        // Create per-process trash dir in same parent temp root (same filesystem -> atomic rename!)
        let base_tmp = std::env::temp_dir();
        let trash = base_tmp.join(format!("rubun_trash_{}", cur_pid));
        let trash_s = match trash.to_str() {
            Some(s) => s.to_string(),
            None => return false,
        };
        if let Ok(cs) = std::ffi::CString::new(trash_s.as_str()) {
            let _ = libc::mkdir(cs.as_ptr(), 0o700);
        }
        let boxed = Box::new((
            Mutex::new(AsyncRmState {
                pid: cur_pid,
                trash_dir: trash_s,
                seq: 0,
                queue: VecDeque::new(),
                shutting_down: false,
            }),
            Condvar::new(),
        ));
        let raw = Box::into_raw(boxed) as *const (Mutex<AsyncRmState>, Condvar);
        ASYNC_RM_CTX = raw;
        ASYNC_RM_PID = cur_pid;
        libc::atexit(rubun_async_rm_atexit);

        let raw_addr = raw as usize;
        let _ = std::thread::Builder::new()
            .name("rubun-rm-reaper".to_string())
            .spawn(move || {
                let (lock, cv) = &*(raw_addr as *const (Mutex<AsyncRmState>, Condvar));
                loop {
                    let item = {
                        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while st.queue.is_empty() && !st.shutting_down {
                            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                        if let Some(p) = st.queue.pop_front() {
                            Some(p)
                        } else {
                            break;
                        }
                    };
                    if let Some(p) = item {
                        if let Ok(cs) = std::ffi::CString::new(p) {
                            rubun_posix_rm_rf_path(cs.as_ptr());
                        }
                    }
                }
            });
    }

    let (lock, cv) = &*ASYNC_RM_CTX;
    let dst_str = {
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.seq += 1;
        format!("{}/d_{}", st.trash_dir, st.seq)
    };
    let dst_cstr = match std::ffi::CString::new(dst_str.as_str()) {
        Ok(c) => c,
        Err(_) => return false,
    };
    if libc::rename(path_cstr, dst_cstr.as_ptr()) == 0 {
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.queue.push_back(dst_str);
        cv.notify_one();
        return true;
    }
    false
}

unsafe extern "C" fn rubun_fast_rm_rf(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 && rb_keyword_given_p() == 0 {
        let arg = *argv;
        let path_str = rubun_extract_path_str(arg);
        if !nil_p(path_str)
            && libc::memchr(
                rstring_ptr(path_str) as *const c_void,
                0,
                rstring_len(path_str) as usize,
            )
            .is_null()
        {
            let pbytes = std::slice::from_raw_parts(
                rstring_ptr(path_str),
                rstring_len(path_str) as usize,
            );
            let pcstr = rstring_ptr(path_str) as *const c_char;
            crate::fast_sqlite::drain_pool_for_prefix(pbytes);
            if rubun_try_async_rm_rf_dir(pbytes, pcstr) || rubun_posix_rm_rf_path(pcstr) == 0 {
                return rb_ary_new_from_values(1, &arg);
            }
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_rm_rf,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_fast_mkdir_p(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 && rb_keyword_given_p() == 0 {
        let arg = *argv;
        if exact_ary_p(arg) {
            let len = rarray_len(arg);
            let mut all_ok = true;
            let mut i: isize = 0;
            while i < len {
                let elem = *rarray_const_ptr(arg).offset(i);
                let ps = rubun_extract_path_str(elem);
                if nil_p(ps)
                    || !libc::memchr(
                        rstring_ptr(ps) as *const c_void,
                        0,
                        rstring_len(ps) as usize,
                    )
                    .is_null()
                    || rubun_posix_mkdir_p_path(rstring_ptr(ps) as *const c_char) != 0
                {
                    all_ok = false;
                    break;
                }
                i += 1;
            }
            if all_ok {
                return arg;
            }
        } else {
            let path_str = rubun_extract_path_str(arg);
            if !nil_p(path_str)
                && libc::memchr(
                    rstring_ptr(path_str) as *const c_void,
                    0,
                    rstring_len(path_str) as usize,
                )
                .is_null()
            {
                if rubun_posix_mkdir_p_path(rstring_ptr(path_str) as *const c_char) == 0 {
                    return rb_ary_new_from_values(1, &arg);
                }
            }
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_mkdir_p,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_fast_mktmpdir(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rb_block_given_p() == 0 && rb_keyword_given_p() == 0 && argc <= 1 {
        let (prefix_ptr, prefix_len): (*const u8, usize) = if argc == 1 {
            let a0 = *argv;
            if !exact_str_p(a0)
                || rstring_len(a0) > 128
                || !libc::memchr(
                    rstring_ptr(a0) as *const c_void,
                    b'/' as c_int,
                    rstring_len(a0) as usize,
                )
                .is_null()
                || !libc::memchr(rstring_ptr(a0) as *const c_void, 0, rstring_len(a0) as usize)
                    .is_null()
            {
                return rb_funcallv(self_val, id_orig_mktmpdir, argc, argv as *const VALUE);
            }
            (rstring_ptr(a0), rstring_len(a0) as usize)
        } else {
            (b"d".as_ptr(), 1)
        };
        let td = libc::getenv(c"TMPDIR".as_ptr());
        if !td.is_null() && *td != 0 {
            let mut tdlen = libc::strlen(td);
            while tdlen > 1 && *td.add(tdlen - 1) == b'/' as c_char {
                tdlen -= 1;
            }
            let total = tdlen + 1 + prefix_len + 6;
            if total < 4096 {
                let mut tmpl = [0u8; 4096];
                ptr::copy_nonoverlapping(td as *const u8, tmpl.as_mut_ptr(), tdlen);
                tmpl[tdlen] = b'/';
                ptr::copy_nonoverlapping(prefix_ptr, tmpl.as_mut_ptr().add(tdlen + 1), prefix_len);
                ptr::copy_nonoverlapping(
                    b"XXXXXX\0".as_ptr(),
                    tmpl.as_mut_ptr().add(tdlen + 1 + prefix_len),
                    7,
                );
                let res = libc::mkdtemp(tmpl.as_mut_ptr() as *mut c_char);
                if !res.is_null() {
                    return rb_utf8_str_new(res, libc::strlen(res) as c_long);
                }
            }
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_mktmpdir,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe fn rubun_install_fileutils_fastpath() {
    let id_fu = rb_intern(c"FileUtils".as_ptr());
    if const_ready(rb_cObject, id_fu) {
        let m_fu = rb_const_get_at(rb_cObject, id_fu);
        if rb_type_p(m_fu, RUBY_T_MODULE) {
            id_to_path = rb_intern(c"to_path".as_ptr());
            id_orig_rm_rf = rb_intern(c"_rubun_orig_rm_rf".as_ptr());
            id_orig_mkdir_p = rb_intern(c"_rubun_orig_mkdir_p".as_ptr());
            let s_fu = rb_singleton_class(m_fu);
            let id_rm_rf = rb_intern(c"rm_rf".as_ptr());
            let id_mkdir_p = rb_intern(c"mkdir_p".as_ptr());
            if rb_method_boundp(s_fu, id_rm_rf, 0) != 0
                && !rubun_orig_installed(s_fu, id_orig_rm_rf)
            {
                rt_alias(s_fu, id_orig_rm_rf, id_rm_rf);
                rt_define_singleton_method(m_fu, c"rm_rf".as_ptr(), rubun_fast_rm_rf as *const c_void, -1);
            }
            if rb_method_boundp(s_fu, id_mkdir_p, 0) != 0
                && !rubun_orig_installed(s_fu, id_orig_mkdir_p)
            {
                rt_alias(s_fu, id_orig_mkdir_p, id_mkdir_p);
                rt_define_singleton_method(
                    m_fu,
                    c"mkdir_p".as_ptr(),
                    rubun_fast_mkdir_p as *const c_void,
                    -1,
                );
            }
        }
    }
    /* Native POSIX mkdtemp for Dir.mktmpdir */
    let s_dir = rb_singleton_class(rb_cDir);
    id_orig_mktmpdir = rb_intern(c"_rubun_orig_mktmpdir".as_ptr());
    let id_mktmpdir = rb_intern(c"mktmpdir".as_ptr());
    if rb_method_boundp(s_dir, id_mktmpdir, 0) != 0
        && !rubun_orig_installed(s_dir, id_orig_mktmpdir)
    {
        rt_alias(s_dir, id_orig_mktmpdir, id_mktmpdir);
        rt_define_singleton_method(
            rb_cDir,
            c"mktmpdir".as_ptr(),
            rubun_fast_mktmpdir as *const c_void,
            -1,
        );
    }
}

/* ── HashWithIndifferentAccess, Rack::Headers, OrderedOptions, IES ──────── */

static mut id_orig_hwia_aref: ID = 0;
static mut id_orig_hwia_aset: ID = 0;
static mut id_orig_hwia_key_p: ID = 0;
static mut id_orig_rh_aref: ID = 0;
static mut id_orig_rh_aset: ID = 0;
static mut id_orig_rh_key_p: ID = 0;
static mut rubun_cRackHeaderHash: VALUE = QNIL;
static mut id_ivar_hh_names: ID = 0;
static mut id_orig_rhh_aref: ID = 0;
static mut id_orig_rhh_aset: ID = 0;
static mut id_orig_rhh_key_p: ID = 0;
static mut id_orig_rhh_delete: ID = 0;
static mut id_orig_hash_sym_keys: ID = 0;
static mut id_orig_hash_str_keys: ID = 0;
static mut id_orig_hash_deep_sym_keys: ID = 0;
static mut id_orig_hash_deep_str_keys: ID = 0;
static mut rubun_cAMErrors: VALUE = QNIL;
static mut id_ivar_am_errors: ID = 0;
static mut id_orig_ame_clear: ID = 0;
static mut id_orig_ame_empty_p: ID = 0;
static mut id_orig_ame_size: ID = 0;
static mut rubun_cACParameters: VALUE = QNIL;
static mut id_ivar_ac_params: ID = 0;
static mut id_orig_acp_empty_p: ID = 0;
static mut id_orig_acp_include_p: ID = 0;
static mut rubun_cStringInquirer: VALUE = QNIL;
static mut id_orig_si_mm: ID = 0;
static mut id_ivar_scope: ID = 0;
static mut id_ivar_as_exec_state: ID = 0;
static mut id_current_m: ID = 0;
static mut id_orig_ies_set_iso: ID = 0;

unsafe extern "C" fn rubun_hwia_aref(self_val: VALUE, key: VALUE) -> VALUE {
    if rbasic_class(self_val) == rubun_cHWIA {
        let k = if symbol_p(key) { rb_sym2str(key) } else { key };
        return rb_hash_aref(self_val, k);
    }
    rb_funcallv(self_val, id_orig_hwia_aref, 1, &key)
}

unsafe extern "C" fn rubun_hwia_key_p(self_val: VALUE, key: VALUE) -> VALUE {
    if rbasic_class(self_val) == rubun_cHWIA {
        let k = if symbol_p(key) { rb_sym2str(key) } else { key };
        return if rb_hash_lookup2(self_val, k, QUNDEF) != QUNDEF {
            QTRUE
        } else {
            QFALSE
        };
    }
    rb_funcallv(self_val, id_orig_hwia_key_p, 1, &key)
}

unsafe extern "C" fn rubun_hwia_aset(self_val: VALUE, key: VALUE, val: VALUE) -> VALUE {
    if rbasic_class(self_val) == rubun_cHWIA
        && !obj_frozen(self_val)
        && (special_const_p(val)
            || (!rb_type_p(val, RUBY_T_HASH) && !rb_type_p(val, RUBY_T_ARRAY)))
    {
        let k = if symbol_p(key) { rb_sym2str(key) } else { key };
        rb_hash_aset(self_val, k, val);
        return val;
    }
    let args = [key, val];
    rb_funcallv(self_val, id_orig_hwia_aset, 2, args.as_ptr())
}

unsafe extern "C" fn rubun_rh_aref(self_val: VALUE, key: VALUE) -> VALUE {
    if rbasic_class(self_val) == rubun_cRackHeaders && exact_str_p(key) {
        let lk = rubun_lower_ascii_key(key);
        if lk != QUNDEF {
            return rb_hash_aref(self_val, lk);
        }
    }
    rb_funcallv(self_val, id_orig_rh_aref, 1, &key)
}

unsafe extern "C" fn rubun_rh_key_p(self_val: VALUE, key: VALUE) -> VALUE {
    if rbasic_class(self_val) == rubun_cRackHeaders && exact_str_p(key) {
        let lk = rubun_lower_ascii_key(key);
        if lk != QUNDEF {
            return if rb_hash_lookup2(self_val, lk, QUNDEF) != QUNDEF {
                QTRUE
            } else {
                QFALSE
            };
        }
    }
    rb_funcallv(self_val, id_orig_rh_key_p, 1, &key)
}

unsafe extern "C" fn rubun_rh_aset(self_val: VALUE, key: VALUE, val: VALUE) -> VALUE {
    if rbasic_class(self_val) == rubun_cRackHeaders && !obj_frozen(self_val) && exact_str_p(key) {
        let lk = rubun_lower_ascii_key(key);
        if lk != QUNDEF {
            rb_hash_aset(self_val, lk, val);
            return val;
        }
    }
    let args = [key, val];
    rb_funcallv(self_val, id_orig_rh_aset, 2, args.as_ptr())
}

/* ── Wave 10: Rack 2.2 Rack::Utils::HeaderHash C Fast Path ──────────────── */

unsafe extern "C" fn rubun_rhh_aref(self_val: VALUE, key: VALUE) -> VALUE {
    static mut ivc_names: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cRackHeaderHash && exact_str_p(key) {
        let direct = rb_hash_lookup2(self_val, key, QUNDEF);
        if direct != QUNDEF && rtest(direct) {
            return direct;
        }
        let names = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_names), self_val, id_ivar_hh_names);
        if exact_hash_p(names) {
            let lk = rubun_lower_ascii_key(key);
            if lk != QUNDEF {
                let real_k = rb_hash_lookup2(names, lk, QUNDEF);
                if real_k != QUNDEF {
                    return rb_hash_aref(self_val, real_k);
                }
                return rb_hash_aref(self_val, QNIL);
            }
        }
    }
    rb_funcallv(self_val, id_orig_rhh_aref, 1, &key)
}

unsafe extern "C" fn rubun_rhh_key_p(self_val: VALUE, key: VALUE) -> VALUE {
    static mut ivc_names: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cRackHeaderHash && exact_str_p(key) {
        if rb_hash_lookup2(self_val, key, QUNDEF) != QUNDEF {
            return QTRUE;
        }
        let names = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_names), self_val, id_ivar_hh_names);
        if exact_hash_p(names) {
            let lk = rubun_lower_ascii_key(key);
            if lk != QUNDEF {
                return if rb_hash_lookup2(names, lk, QUNDEF) != QUNDEF {
                    QTRUE
                } else {
                    QFALSE
                };
            }
        }
    }
    rb_funcallv(self_val, id_orig_rhh_key_p, 1, &key)
}

unsafe extern "C" fn rubun_rhh_aset(self_val: VALUE, key: VALUE, val: VALUE) -> VALUE {
    static mut ivc_names: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cRackHeaderHash && !obj_frozen(self_val) && exact_str_p(key)
    {
        let names = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_names), self_val, id_ivar_hh_names);
        if exact_hash_p(names) && !obj_frozen(names) {
            let lk = rubun_lower_ascii_key(key);
            if lk != QUNDEF {
                let canon = if obj_frozen(lk) {
                    lk
                } else {
                    rb_str_new_frozen(lk)
                };
                let prev_k = rb_hash_lookup2(names, canon, QUNDEF);
                if prev_k != QUNDEF && prev_k != key && rb_str_equal(prev_k, key) == QFALSE {
                    rb_hash_delete(self_val, prev_k);
                }
                rb_hash_aset(names, canon, key);
                rb_hash_aset(self_val, key, val);
                return val;
            }
        }
    }
    let args = [key, val];
    rb_funcallv(self_val, id_orig_rhh_aset, 2, args.as_ptr())
}

unsafe extern "C" fn rubun_rhh_delete(self_val: VALUE, key: VALUE) -> VALUE {
    static mut ivc_names: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cRackHeaderHash && !obj_frozen(self_val) && exact_str_p(key) && rb_block_given_p() == 0
    {
        let names = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_names), self_val, id_ivar_hh_names);
        if exact_hash_p(names) && !obj_frozen(names) {
            let lk = rubun_lower_ascii_key(key);
            if lk != QUNDEF {
                let real_k = rb_hash_delete(names, lk);
                return rb_hash_delete(self_val, real_k);
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_rhh_delete, 1, &key)
}

/* ── Wave 10: Hash#symbolize_keys / stringify_keys / deep_* C Fast Paths ── */

#[repr(C)]
struct HashKeyXform {
    out: VALUE,
    to_sym: bool,
    deep: bool,
    depth: u32,
    ok: bool,
}

unsafe fn xform_deep_val(v: VALUE, to_sym: bool, depth: u32) -> Option<VALUE> {
    if special_const_p(v) {
        return Some(v);
    }
    if rb_type_p(v, RUBY_T_HASH) {
        if !exact_hash_p(v) || depth >= 32 {
            return None;
        }
        return xform_hash_c(v, to_sym, true, depth + 1);
    }
    if rb_type_p(v, RUBY_T_ARRAY) {
        if !exact_ary_p(v) || depth >= 32 {
            return None;
        }
        let len = rarray_len(v);
        let out = rb_ary_new_capa(len as c_long);
        let mut i = 0isize;
        while i < len {
            let el = rarray_aref(v, i);
            let mapped = xform_deep_val(el, to_sym, depth + 1)?;
            rb_ary_push(out, mapped);
            i += 1;
        }
        return Some(out);
    }
    Some(v)
}

unsafe extern "C" fn hash_key_xform_cb(key: VALUE, val: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut HashKeyXform);
    let new_k = if ctx.to_sym {
        if symbol_p(key) {
            key
        } else if exact_str_p(key) {
            rb_str_intern(key)
        } else {
            ctx.ok = false;
            return 1; // ST_STOP
        }
    } else if exact_str_p(key) {
        key
    } else if symbol_p(key) {
        rb_sym2str(key)
    } else if fixnum_p(key) {
        let mut buf = [0; 24];
        let digits = fmt_i64_bytes(fix2long(key), &mut buf);
        rb_usascii_str_new(digits.as_ptr().cast(), digits.len() as c_long)
    } else {
        ctx.ok = false;
        return 1;
    };
    let new_v = if ctx.deep {
        match xform_deep_val(val, ctx.to_sym, ctx.depth) {
            Some(mv) => mv,
            None => {
                ctx.ok = false;
                return 1;
            }
        }
    } else {
        val
    };
    rb_hash_aset(ctx.out, new_k, new_v);
    0 // ST_CONTINUE
}

unsafe fn xform_hash_c(h: VALUE, to_sym: bool, deep: bool, depth: u32) -> Option<VALUE> {
    let out = rb_hash_new_capa(rhash_size(h) as c_long);
    let mut ctx = HashKeyXform {
        out,
        to_sym,
        deep,
        depth,
        ok: true,
    };
    rb_hash_foreach(h, hash_key_xform_cb, &mut ctx as *mut HashKeyXform as VALUE);
    if ctx.ok {
        Some(out)
    } else {
        None
    }
}

unsafe extern "C" fn rubun_hash_symbolize_keys(self_val: VALUE) -> VALUE {
    if exact_hash_p(self_val) && rb_block_given_p() == 0 {
        if let Some(out) = xform_hash_c(self_val, true, false, 0) {
            return out;
        }
    }
    rb_funcallv(self_val, id_orig_hash_sym_keys, 0, ptr::null())
}

unsafe extern "C" fn rubun_hash_stringify_keys(self_val: VALUE) -> VALUE {
    if exact_hash_p(self_val) && rb_block_given_p() == 0 {
        if let Some(out) = xform_hash_c(self_val, false, false, 0) {
            return out;
        }
    }
    rb_funcallv(self_val, id_orig_hash_str_keys, 0, ptr::null())
}

unsafe extern "C" fn rubun_hash_deep_symbolize_keys(self_val: VALUE) -> VALUE {
    if exact_hash_p(self_val) && rb_block_given_p() == 0 {
        if let Some(out) = xform_hash_c(self_val, true, true, 0) {
            return out;
        }
    }
    rb_funcallv(self_val, id_orig_hash_deep_sym_keys, 0, ptr::null())
}

unsafe extern "C" fn rubun_hash_deep_stringify_keys(self_val: VALUE) -> VALUE {
    if exact_hash_p(self_val) && rb_block_given_p() == 0 {
        if let Some(out) = xform_hash_c(self_val, false, true, 0) {
            return out;
        }
    }
    rb_funcallv(self_val, id_orig_hash_deep_str_keys, 0, ptr::null())
}

/* ── Wave 10: ActiveModel::Errors, AC::Parameters & StringInquirer ──────── */

unsafe extern "C" fn rubun_ame_clear(self_val: VALUE) -> VALUE {
    static mut ivc: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cAMErrors {
        let ary = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc), self_val, id_ivar_am_errors);
        if exact_ary_p(ary) && !obj_frozen(ary) {
            return rb_ary_clear(ary);
        }
    }
    rb_funcallv(self_val, id_orig_ame_clear, 0, ptr::null())
}

unsafe extern "C" fn rubun_ame_empty_p(self_val: VALUE) -> VALUE {
    static mut ivc: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cAMErrors {
        let ary = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc), self_val, id_ivar_am_errors);
        if exact_ary_p(ary) {
            return if rarray_len(ary) == 0 { QTRUE } else { QFALSE };
        }
    }
    rb_funcallv(self_val, id_orig_ame_empty_p, 0, ptr::null())
}

unsafe extern "C" fn rubun_ame_size(self_val: VALUE) -> VALUE {
    static mut ivc: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cAMErrors {
        let ary = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc), self_val, id_ivar_am_errors);
        if exact_ary_p(ary) {
            return long2num(rarray_len(ary) as i64);
        }
    }
    rb_funcallv(self_val, id_orig_ame_size, 0, ptr::null())
}

unsafe extern "C" fn rubun_acp_empty_p(self_val: VALUE) -> VALUE {
    static mut ivc: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cACParameters {
        let p = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc), self_val, id_ivar_ac_params);
        if !special_const_p(p)
            && (rbasic_class(p) == rubun_cHWIA || exact_hash_p(p))
        {
            return if rhash_empty_p(p) { QTRUE } else { QFALSE };
        }
    }
    rb_funcallv(self_val, id_orig_acp_empty_p, 0, ptr::null())
}

unsafe extern "C" fn rubun_acp_include_p(self_val: VALUE, key: VALUE) -> VALUE {
    static mut ivc: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cACParameters {
        let p = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc), self_val, id_ivar_ac_params);
        if !special_const_p(p) {
            let pc = rbasic_class(p);
            if pc == rubun_cHWIA {
                let k = if symbol_p(key) { rb_sym2str(key) } else { key };
                return if rb_hash_lookup2(p, k, QUNDEF) != QUNDEF {
                    QTRUE
                } else {
                    QFALSE
                };
            }
            if exact_hash_p(p) {
                return if rb_hash_lookup2(p, key, QUNDEF) != QUNDEF {
                    QTRUE
                } else {
                    QFALSE
                };
            }
        }
    }
    rb_funcallv(self_val, id_orig_acp_include_p, 1, &key)
}

unsafe extern "C" fn rubun_si_method_missing(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 1 && rbasic_class(self_val) == rubun_cStringInquirer && symbol_p(*argv) {
        let sym_s = rb_sym2str(*argv);
        let slen = rstring_len(sym_s) as usize;
        if slen > 0 {
            let sp = rstring_ptr(sym_s);
            if *sp.add(slen - 1) == b'?' {
                let self_len = rstring_len(self_val) as usize;
                let self_p = rstring_ptr(self_val);
                let sbytes = std::slice::from_raw_parts(sp, slen - 1);
                let self_bytes = std::slice::from_raw_parts(self_p, self_len);
                if sbytes.iter().all(|&b| b < 0x80) && self_bytes.iter().all(|&b| b < 0x80) {
                    return if self_len == slen - 1 && self_bytes == sbytes {
                        QTRUE
                    } else {
                        QFALSE
                    };
                }
            }
        }
    }
    rubun_fcall_passing_block_kw(
        self_val,
        id_orig_si_mm,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_oo_aref(self_val: VALUE, key: VALUE) -> VALUE {
    let k = if symbol_p(key) {
        key
    } else if exact_str_p(key) {
        rb_str_intern(key)
    } else {
        rb_funcallv(key, rubun_id_to_sym, 0, ptr::null())
    };
    rb_hash_aref(self_val, k)
}

unsafe extern "C" fn rubun_oo_aset(self_val: VALUE, key: VALUE, val: VALUE) -> VALUE {
    let k = if symbol_p(key) {
        key
    } else if exact_str_p(key) {
        rb_str_intern(key)
    } else {
        rb_funcallv(key, rubun_id_to_sym, 0, ptr::null())
    };
    rb_hash_aset(self_val, k, val);
    val
}

static mut id_orig_oo_mm: ID = 0;
static mut rubun_cInheritableOptions: VALUE = QNIL;

unsafe extern "C" fn rubun_oo_method_missing(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc >= 1 {
        let cls = rbasic_class(self_val);
        if cls == rubun_cOrderedOptions || cls == rubun_cInheritableOptions {
            let sym = *argv;
            if symbol_p(sym) {
                let cname = rb_id2name(sym2id(sym));
                if !cname.is_null() {
                    let len = libc::strlen(cname);
                    if len > 0 {
                        let last = *cname.add(len - 1) as u8;
                        if last != b'=' && last != b'!' {
                            return rb_hash_aref(self_val, sym);
                        }
                        if last == b'=' && len > 1 && !obj_frozen(self_val) {
                            let val = if argc >= 2 { *argv.add(1) } else { QNIL };
                            let key_id = rb_intern2(cname, (len - 1) as c_long);
                            rb_hash_aset(self_val, id2sym(key_id), val);
                            return val;
                        }
                    }
                }
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_oo_mm, argc, argv as *const VALUE)
}

pub(crate) unsafe extern "C" fn rubun_ies_context(self_val: VALUE) -> VALUE {
    rubun_ies_ctx(self_val)
}

static mut rubun_ies_cached_scope: VALUE = QNIL;
pub(crate) static mut rubun_mIES: VALUE = QNIL;

#[inline(always)]
unsafe fn rubun_ies_ctx(self_val: VALUE) -> VALUE {
    let mut scope = rubun_ies_cached_scope;
    if scope == rb_cThread {
        return rb_thread_current();
    }
    scope = rb_ivar_get(self_val, id_ivar_scope);
    if scope == rb_cThread {
        return rb_thread_current();
    }
    rb_funcallv(scope, id_current_m, 0, ptr::null())
}

unsafe extern "C" fn rubun_ies_set_isolation_level(self_val: VALUE, level: VALUE) -> VALUE {
    rubun_ies_cached_scope = QNIL;
    let res = rb_funcallv(self_val, id_orig_ies_set_iso, 1, &level);
    rubun_ies_cached_scope = rb_ivar_get(self_val, id_ivar_scope);
    res
}

pub(crate) unsafe fn rubun_ies_lookup_key(key: VALUE) -> VALUE {
    if nil_p(rubun_mIES) || id_ivar_as_exec_state == 0 {
        return QUNDEF;
    }
    let st = rb_attr_get(rubun_ies_ctx(rubun_mIES), id_ivar_as_exec_state);
    if exact_hash_p(st) {
        rb_hash_lookup2(st, key, QNIL)
    } else if nil_p(st) {
        QNIL
    } else {
        QUNDEF
    }
}

pub(crate) unsafe fn rubun_ies_lookup_raw(key: VALUE) -> VALUE {
    if nil_p(rubun_mIES) || id_ivar_as_exec_state == 0 {
        return QUNDEF;
    }
    let st = rb_attr_get(rubun_ies_ctx(rubun_mIES), id_ivar_as_exec_state);
    if exact_hash_p(st) {
        rb_hash_lookup2(st, key, QUNDEF)
    } else {
        QUNDEF
    }
}

pub(crate) unsafe extern "C" fn rubun_ies_aref(self_val: VALUE, key: VALUE) -> VALUE {
    let st = rb_attr_get(rubun_ies_ctx(self_val), id_ivar_as_exec_state);
    if exact_hash_p(st) {
        return rb_hash_aref(st, key);
    }
    if nil_p(st) {
        QNIL
    } else {
        rb_funcallv(st, rubun_id_aref, 1, &key)
    }
}

pub(crate) unsafe extern "C" fn rubun_ies_aset(self_val: VALUE, key: VALUE, val: VALUE) -> VALUE {
    let ctx = rubun_ies_ctx(self_val);
    let mut st = rb_attr_get(ctx, id_ivar_as_exec_state);
    if nil_p(st) {
        st = rb_hash_new();
        rb_ivar_set(ctx, id_ivar_as_exec_state, st);
    }
    if exact_hash_p(st) {
        rb_hash_aset(st, key, val);
        return val;
    }
    let args = [key, val];
    rb_funcallv(st, rubun_id_aset, 2, args.as_ptr());
    val
}

unsafe extern "C" fn rubun_ies_key_p(self_val: VALUE, key: VALUE) -> VALUE {
    let st = rb_attr_get(rubun_ies_ctx(self_val), id_ivar_as_exec_state);
    if exact_hash_p(st) {
        return if rb_hash_lookup2(st, key, QUNDEF) != QUNDEF {
            QTRUE
        } else {
            QFALSE
        };
    }
    if nil_p(st) {
        QNIL
    } else {
        rb_funcallv(st, rubun_id_key_p, 1, &key)
    }
}

pub(crate) unsafe extern "C" fn rubun_ies_delete(self_val: VALUE, key: VALUE) -> VALUE {
    let st = rb_attr_get(rubun_ies_ctx(self_val), id_ivar_as_exec_state);
    if exact_hash_p(st) {
        return rb_hash_delete(st, key);
    }
    if nil_p(st) {
        QNIL
    } else {
        rb_funcallv(st, rubun_id_delete, 1, &key)
    }
}

/* ── Pathname#join ──────────────────────────────────────────────────────── */

static mut id_ivar_attributes: ID = 0;
static mut id_ivar_value: ID = 0;
static mut id_ivar_local_level_key: ID = 0;
static mut id_orig_attrset_aref: ID = 0;
static mut id_orig_attr_value: ID = 0;
static mut id_orig_pathname_join: ID = 0;

#[inline(always)]
unsafe fn rubun_is_simple_rel_path(p: *const u8, len: isize) -> bool {
    if len <= 0 || *p == b'/' || *p == b'.' {
        return false;
    }
    let mut i: isize = 0;
    while i < len {
        let c = *p.offset(i);
        if c == 0 || c > 0x7f {
            return false;
        }
        if c == b'/' && i + 1 < len {
            let nxt = *p.offset(i + 1);
            if nxt == b'/' || nxt == b'.' {
                return false;
            }
        }
        i += 1;
    }
    true
}

unsafe extern "C" fn rubun_pathname_join(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    static mut ivc_pn_path: RubunIvarCache = RubunIvarCache::new();
    if argc >= 1
        && argc <= 4
        && rbasic_class(self_val) == rubun_cPathname
        && rb_type_p(self_val, RUBY_T_OBJECT)
    {
        let base = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_pn_path), self_val, id_ivar_path);
        if exact_str_p(base) {
            let blen = rstring_len(base);
            let bp = rstring_ptr(base);
            if blen > 0
                && !(blen == 1 && *bp == b'.')
                && rb_enc_asciicompat(rb_enc_get(base))
            {
                let mut total = blen;
                let mut ok = true;
                for i in 0..(argc as isize) {
                    let a = *argv.offset(i);
                    if !exact_str_p(a) {
                        ok = false;
                        break;
                    }
                    let alen = rstring_len(a);
                    if !rubun_is_simple_rel_path(rstring_ptr(a), alen) {
                        ok = false;
                        break;
                    }
                    total += 1 + alen;
                }
                if ok {
                    let out = rb_str_buf_new(total as c_long);
                    rb_enc_copy(out, base);
                    let bp2 = rstring_ptr(base);
                    rb_str_cat(out, bp2 as *const c_char, blen as c_long);
                    let mut ends_slash = *bp2.offset(blen - 1) == b'/';
                    for i in 0..(argc as isize) {
                        let a = *argv.offset(i);
                        let alen = rstring_len(a);
                        if !ends_slash {
                            rb_str_cat(out, c"/".as_ptr(), 1);
                        }
                        let ap = rstring_ptr(a);
                        rb_str_cat(out, ap as *const c_char, alen as c_long);
                        ends_slash = *ap.offset(alen - 1) == b'/';
                    }
                    let res = rb_obj_alloc(rubun_cPathname);
                    rb_ivar_set(res, id_ivar_path, out);
                    return res;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_pathname_join, argc, argv as *const VALUE)
}

/* ── ActiveModel::AttributeSet / Attribute / LazyAttributeSet / IndexedRow / TypeMap ── */

unsafe extern "C" fn rubun_attrset_aref(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_attrs: RubunIvarCache = RubunIvarCache::new();
    let attrs = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_attrs), self_val, id_ivar_attributes);
    if exact_hash_p(attrs) {
        let v = rb_hash_aref(attrs, name);
        if rtest(v) {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_attrset_aref, 1, &name)
}

unsafe extern "C" fn rubun_attr_value(self_val: VALUE) -> VALUE {
    static mut ivc_val: RubunIvarCache = RubunIvarCache::new();
    if rtest(rubun_ivar_defined_ic(
        ptr::addr_of_mut!(ivc_val),
        self_val,
        id_ivar_value,
    )) {
        return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_val), self_val, id_ivar_value);
    }
    rb_funcallv(self_val, id_orig_attr_value, 0, ptr::null())
}

unsafe extern "C" fn rubun_ltsl_local_level(self_val: VALUE) -> VALUE {
    static mut ivc_llk: RubunIvarCache = RubunIvarCache::new();
    let key = rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_llk),
        self_val,
        id_ivar_local_level_key,
    );
    let st = rb_attr_get(rubun_ies_ctx(rubun_mIES), id_ivar_as_exec_state);
    if exact_hash_p(st) {
        return rb_hash_aref(st, key);
    }
    if nil_p(st) {
        QNIL
    } else {
        rb_funcallv(st, rubun_id_aref, 1, &key)
    }
}

static mut id_write_m: ID = 0;
static mut id_ivar_level: ID = 0;
static mut id_ivar_level_override: ID = 0;
static mut id_ivar_cache: ID = 0;
static mut id_ivar_backend: ID = 0;
static mut id_ivar_vbtc: ID = 0;
static mut id_orig_fetch_value: ID = 0;
static mut id_orig_lazy_fetch_value: ID = 0;
static mut id_orig_read_attr: ID = 0;
static mut id_orig_pk_id: ID = 0;
static mut id_orig_typemap_lookup: ID = 0;
static mut id_orig_typemap_fetch: ID = 0;
static mut id_ivar_casted_values: ID = 0;
static mut id_ivar_values: ID = 0;
static mut id_ivar_types: ID = 0;
static mut id_ivar_additional_types: ID = 0;
static mut id_ivar_column_indexes: ID = 0;
static mut id_ivar_row: ID = 0;
static mut id_ivar_primary_key: ID = 0;
static mut id_deserialize_m: ID = 0;
static mut id_orig_ir_aref: ID = 0;
static mut id_orig_ir_fetch: ID = 0;

static mut rubun_cAttrSet: VALUE = QNIL;
static mut rubun_cLazyAttrSet: VALUE = QNIL;
static mut rubun_cAttrFromDB: VALUE = QNIL;
static mut rubun_cAttrFromUser: VALUE = QNIL;
static mut rubun_cAttrWithCast: VALUE = QNIL;
static mut rubun_cIndexedRow: VALUE = QNIL;
static mut rubun_cTypeInteger: VALUE = QNIL;
static mut rubun_cARTypeInteger: VALUE = QNIL;
static mut rubun_cTypeValue: VALUE = QNIL;
static mut rubun_cTypeString: VALUE = QNIL;
static mut rubun_cTypeImmutableString: VALUE = QNIL;
static mut rubun_cTypeBoolean: VALUE = QNIL;
static mut rubun_cTypeDateTime: VALUE = QNIL;
static mut rubun_cARTypeDateTime: VALUE = QNIL;
static mut rubun_cARTypeText: VALUE = QNIL;
static mut rubun_cPGDateTime: VALUE = QNIL;
static mut rubun_cPGTimestamp: VALUE = QNIL;
static mut rubun_cPGSpecializedString: VALUE = QNIL;
static mut rubun_cPGUuid: VALUE = QNIL;
static mut rubun_cASTimeZone: VALUE = QNIL;
static mut rubun_cTimeZoneConverter: VALUE = QNIL;
static mut rubun_mActiveRecord: VALUE = QNIL;
static mut id_ivar_delegate_dc_obj: ID = 0;
static mut id_ivar_timezone_dt: ID = 0;
static mut id_ivar_default_timezone: ID = 0;
static mut id_ivar_zone_default: ID = 0;
static mut id_ivar_tz_name: ID = 0;
static mut id_ivar_twz_time_zone: ID = 0;
static mut id_ivar_twz_time: ID = 0;
static mut id_ivar_twz_utc: ID = 0;
static mut id_ivar_twz_period: ID = 0;
static mut id_ivar_twz_is_utc: ID = 0;
static mut sym_utc_val: VALUE = QNIL;
static mut sym_time_zone_key: VALUE = QNIL;
static mut cached_utc_tz: VALUE = QNIL;
static mut cached_utc_period: VALUE = QNIL;

#[inline(always)]
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m64 = m as u64;
    let doy = (153 * (if m > 2 { m64 - 3 } else { m64 + 9 }) + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

#[inline(always)]
fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

#[inline(always)]
unsafe fn parse_2d(p: *const u8) -> i32 {
    let a = (*p).wrapping_sub(b'0');
    let b = (*p.add(1)).wrapping_sub(b'0');
    if a > 9 || b > 9 {
        return -1;
    }
    (a as i32) * 10 + (b as i32)
}

/// Fast parser for SQLite / ISO8601 UTC timestamps: "YYYY-MM-DD HH:MM:SS[.frac][Z]"
#[inline(always)]
unsafe fn parse_iso_utc_timestamp(p: *const u8, len: usize) -> Option<(i64, i64)> {
    // Minimum "YYYY-MM-DD HH:MM:SS" = 19 bytes
    if len < 19 || len > 32 {
        return None;
    }
    if *p.add(4) != b'-' || *p.add(7) != b'-' || *p.add(13) != b':' || *p.add(16) != b':' {
        return None;
    }
    let sep = *p.add(10);
    if sep != b' ' && sep != b'T' {
        return None;
    }
    let y_hi = parse_2d(p);
    let y_lo = parse_2d(p.add(2));
    let mo = parse_2d(p.add(5));
    let da = parse_2d(p.add(8));
    let hh = parse_2d(p.add(11));
    let mm = parse_2d(p.add(14));
    let ss = parse_2d(p.add(17));
    if y_hi < 0 || y_lo < 0 || mo < 1 || mo > 12 || da < 1 || hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 59 {
        return None;
    }
    let year = (y_hi as i64) * 100 + (y_lo as i64);
    if year < 1970 || year > 2100 {
        return None;
    }
    let max_d = match mo {
        2 => if is_leap_year(year) { 29 } else { 28 },
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if da > max_d {
        return None;
    }
    let mut pos = 19usize;
    let mut nsec: i64 = 0;
    if pos < len && *p.add(pos) == b'.' {
        pos += 1;
        let mut mul: i64 = 100_000_000;
        let mut digits = 0usize;
        while pos < len {
            let c = *p.add(pos);
            if c < b'0' || c > b'9' {
                break;
            }
            if mul > 0 {
                nsec += ((c - b'0') as i64) * mul;
                mul /= 10;
            }
            digits += 1;
            pos += 1;
        }
        if digits == 0 {
            return None;
        }
    }
    if pos < len {
        if pos + 1 == len && *p.add(pos) == b'Z' {
            pos += 1;
        } else {
            return None;
        }
    }
    if pos != len {
        return None;
    }
    let days = days_from_civil(year, mo as u32, da as u32);
    let sec = days * 86400 + (hh as i64) * 3600 + (mm as i64) * 60 + (ss as i64);
    Some((sec, nsec))
}

#[inline(never)]
#[cold]
unsafe fn rubun_is_canonical_uuid_36(p: *const u8, len: usize) -> bool {
    if len != 36 {
        return false;
    }
    if *p.add(8) != b'-' || *p.add(13) != b'-' || *p.add(18) != b'-' || *p.add(23) != b'-' {
        return false;
    }
    let mut i = 0usize;
    while i < 36 {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            i += 1;
            continue;
        }
        let b = *p.add(i);
        if !((b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f')) {
            return false;
        }
        i += 1;
    }
    true
}

#[inline(always)]
unsafe fn rubun_is_dt_type_class(sc: VALUE) -> bool {
    sc == rubun_cARTypeDateTime
        || sc == rubun_cTypeDateTime
        || (!nil_p(rubun_cPGDateTime) && sc == rubun_cPGDateTime)
        || (!nil_p(rubun_cPGTimestamp) && sc == rubun_cPGTimestamp)
}

#[inline(never)]
#[cold]
unsafe fn rubun_fast_deserialize_tzc_slow(tz: VALUE, sec: i64, nsec: i64) -> VALUE {
    let tz_name = rb_attr_get(tz, id_ivar_tz_name);
    if exact_str_p(tz_name)
        && rstring_len(tz_name) == 3
        && libc::memcmp(
            rstring_ptr(tz_name) as *const c_void,
            b"UTC".as_ptr() as *const c_void,
            3,
        ) == 0
    {
        let probe_t = rubun_shim_time_utc_new(946_684_800, 0);
        let args = [probe_t, tz];
        let sample_twz = rb_funcallv(rubun_cTimeWithZone, rubun_id_new, 2, args.as_ptr());
        let period = rb_attr_get(sample_twz, id_ivar_twz_period);
        let is_utc = rb_attr_get(sample_twz, id_ivar_twz_is_utc);
        if !nil_p(period) && is_utc == QTRUE {
            cached_utc_tz = tz;
            cached_utc_period = period;
            rubun_gc_pin(tz);
            rubun_gc_pin(period);
            let utc_t = rubun_shim_time_utc_new(sec, nsec);
            let twz = rb_obj_alloc(rubun_cTimeWithZone);
            rb_ivar_set(twz, id_ivar_twz_time_zone, cached_utc_tz);
            rb_ivar_set(twz, id_ivar_twz_time, QNIL);
            rb_ivar_set(twz, id_ivar_twz_utc, utc_t);
            rb_ivar_set(twz, id_ivar_twz_period, cached_utc_period);
            rb_ivar_set(twz, id_ivar_twz_is_utc, QTRUE);
            return twz;
        }
    }
    if !nil_p(rubun_cASTimeZone) && rbasic_class(tz) == rubun_cASTimeZone {
        let utc_t = rubun_shim_time_utc_new(sec, nsec);
        let args = [utc_t, tz];
        return rb_funcallv(rubun_cTimeWithZone, rubun_id_new, 2, args.as_ptr());
    }
    QUNDEF
}

#[inline(always)]
unsafe fn rubun_fast_deserialize_tzc(type_val: VALUE, raw_val: VALUE) -> VALUE {
    if nil_p(raw_val) {
        return QNIL;
    }
    if !exact_str_p(raw_val) || nil_p(rubun_cTimeWithZone) || nil_p(rubun_mActiveRecord) {
        return QUNDEF;
    }
    static mut ivc_dc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_dt_tz: RubunIvarCache = RubunIvarCache::new();
    let sub = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dc), type_val, id_ivar_delegate_dc_obj);
    if special_const_p(sub) {
        return QUNDEF;
    }
    let sc = rbasic_class(sub);
    if !rubun_is_dt_type_class(sc) {
        return QUNDEF;
    }
    let dt_tz = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dt_tz), sub, id_ivar_timezone_dt);
    if !nil_p(dt_tz) && dt_tz != sym_utc_val {
        return QUNDEF;
    }
    if nil_p(dt_tz) && rb_attr_get(rubun_mActiveRecord, id_ivar_default_timezone) != sym_utc_val {
        return QUNDEF;
    }

    let mut tz = QNIL;
    if !nil_p(rubun_mIES) {
        let scope = rb_attr_get(rubun_mIES, id_ivar_scope);
        let ctx = if scope == rb_cThread {
            rb_thread_current()
        } else {
            return QUNDEF;
        };
        let st = rb_attr_get(ctx, id_ivar_as_exec_state);
        if exact_hash_p(st) {
            tz = rb_hash_aref(st, sym_time_zone_key);
        } else if !nil_p(st) {
            return QUNDEF;
        }
    } else {
        return QUNDEF;
    }
    if nil_p(tz) {
        tz = rb_attr_get(rb_cTime, id_ivar_zone_default);
    }
    if nil_p(tz) || special_const_p(tz) {
        return QUNDEF;
    }

    let len = rstring_len(raw_val) as usize;
    let p = rstring_ptr(raw_val);
    let Some((sec, nsec)) = parse_iso_utc_timestamp(p, len) else {
        return QUNDEF;
    };

    if tz == cached_utc_tz {
        let utc_t = rubun_shim_time_utc_new(sec, nsec);
        let twz = rb_obj_alloc(rubun_cTimeWithZone);
        rb_ivar_set(twz, id_ivar_twz_time_zone, cached_utc_tz);
        rb_ivar_set(twz, id_ivar_twz_time, QNIL);
        rb_ivar_set(twz, id_ivar_twz_utc, utc_t);
        rb_ivar_set(twz, id_ivar_twz_period, cached_utc_period);
        rb_ivar_set(twz, id_ivar_twz_is_utc, QTRUE);
        return twz;
    }

    rubun_fast_deserialize_tzc_slow(tz, sec, nsec)
}

#[inline(always)]
unsafe fn parse_pg_ascii_i64(p: *const u8, len: usize) -> Option<i64> {
    if len == 0 || len > 18 {
        return None;
    }
    let mut i = 0usize;
    let neg = if *p == b'-' {
        i = 1;
        true
    } else {
        false
    };
    if i >= len {
        return None;
    }
    let first = *p.add(i);
    if first < b'0' || first > b'9' {
        return None;
    }
    if first == b'0' && i + 1 < len {
        return None; // avoid octal / unusual leading zero
    }
    let mut acc: i64 = (first - b'0') as i64;
    i += 1;
    while i < len {
        let c = *p.add(i);
        if c < b'0' || c > b'9' {
            return None;
        }
        acc = acc * 10 + (c - b'0') as i64;
        i += 1;
    }
    let val = if neg { -acc } else { acc };
    // Ensure fits cleanly inside Ruby Fixnum (62-bit signed)
    if val >= -(1i64 << 60) && val <= (1i64 << 60) {
        Some(val)
    } else {
        None
    }
}

#[inline(always)]
pub(crate) unsafe fn rubun_fast_deserialize_val(type_val: VALUE, raw_val: VALUE) -> VALUE {
    if !special_const_p(type_val) {
        let tc = rbasic_class(type_val);
        if tc == rubun_cTypeInteger || tc == rubun_cARTypeInteger {
            if nil_p(raw_val) || fixnum_p(raw_val) {
                return raw_val;
            }
            if exact_str_p(raw_val) {
                let len = rstring_len(raw_val) as usize;
                if len == 0 {
                    return QNIL;
                }
                if let Some(n) = parse_pg_ascii_i64(rstring_ptr(raw_val), len) {
                    return int2fix(n);
                }
            }
        } else if tc == rubun_cTypeImmutableString {
            if nil_p(raw_val) {
                return QNIL;
            }
            if exact_str_p(raw_val) {
                return rb_str_new_frozen(raw_val);
            }
        } else if tc == rubun_cTypeString || tc == rubun_cARTypeText {
            if nil_p(raw_val) {
                return QNIL;
            }
            if exact_str_p(raw_val) {
                return rb_str_dup(raw_val);
            }
        } else if tc == rubun_cTypeBoolean {
            if nil_p(raw_val) {
                return QNIL;
            }
            if raw_val == int2fix(1) || raw_val == QTRUE {
                return QTRUE;
            }
            if raw_val == int2fix(0) || raw_val == QFALSE {
                return QFALSE;
            }
            if exact_str_p(raw_val) {
                let len = rstring_len(raw_val) as usize;
                if len == 0 {
                    return QNIL;
                }
                let p = rstring_ptr(raw_val);
                if len == 1 {
                    let b0 = *p;
                    if b0 == b't' || b0 == b'1' {
                        return QTRUE;
                    }
                    if b0 == b'f' || b0 == b'0' {
                        return QFALSE;
                    }
                } else if len == 4 && libc::memcmp(p as *const c_void, b"true".as_ptr() as *const c_void, 4) == 0 {
                    return QTRUE;
                } else if len == 5 && libc::memcmp(p as *const c_void, b"false".as_ptr() as *const c_void, 5) == 0 {
                    return QFALSE;
                }
            }
        } else if tc == rubun_cTimeZoneConverter && !nil_p(rubun_cTimeZoneConverter) {
            let r = rubun_fast_deserialize_tzc(type_val, raw_val);
            if r != QUNDEF {
                return r;
            }
        } else if tc == rubun_cTypeValue {
            return raw_val;
        } else if !nil_p(rubun_cPGDateTime) {
            let r = rubun_fast_deserialize_pg_slow(type_val, tc, raw_val);
            if r != QUNDEF {
                return r;
            }
        }
    }
    rb_funcallv(type_val, id_deserialize_m, 1, &raw_val)
}

#[inline(never)]
unsafe fn rubun_fast_deserialize_pg_slow(type_val: VALUE, tc: VALUE, raw_val: VALUE) -> VALUE {
    if !nil_p(rubun_cPGSpecializedString) && tc == rubun_cPGSpecializedString {
        if nil_p(raw_val) {
            return QNIL;
        }
        if exact_str_p(raw_val) {
            return rb_str_dup(raw_val);
        }
    } else if !nil_p(rubun_cPGUuid) && tc == rubun_cPGUuid {
        if nil_p(raw_val) {
            return QNIL;
        }
        if exact_str_p(raw_val)
            && rubun_is_canonical_uuid_36(rstring_ptr(raw_val), rstring_len(raw_val) as usize)
        {
            return raw_val;
        }
    } else if rubun_is_dt_type_class(tc) && !nil_p(rubun_mActiveRecord) {
        if nil_p(raw_val) {
            return QNIL;
        }
        if exact_str_p(raw_val) {
            let dt_tz = rb_attr_get(type_val, id_ivar_timezone_dt);
            let is_utc_dt = dt_tz == sym_utc_val
                || (nil_p(dt_tz)
                    && rb_attr_get(rubun_mActiveRecord, id_ivar_default_timezone) == sym_utc_val);
            if is_utc_dt {
                if let Some((sec, nsec)) =
                    parse_iso_utc_timestamp(rstring_ptr(raw_val), rstring_len(raw_val) as usize)
                {
                    return rubun_shim_time_utc_new(sec, nsec);
                }
            }
        }
    }
    QUNDEF
}

#[inline(always)]
unsafe fn rubun_indexed_row_lookup(ir: VALUE, col: VALUE) -> VALUE {
    static mut ivc_ci: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_row: RubunIvarCache = RubunIvarCache::new();
    let ci = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ci), ir, id_ivar_column_indexes);
    if exact_hash_p(ci) {
        let idx = rb_hash_aref(ci, col);
        if fixnum_p(idx) {
            let row = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_row), ir, id_ivar_row);
            if exact_ary_p(row) {
                let i = fix2long(idx) as isize;
                if i >= 0 && i < rarray_len(row) {
                    return *rarray_const_ptr(row).offset(i);
                }
            }
        } else if nil_p(idx) {
            return QUNDEF;
        }
    }
    QUNDEF
}

unsafe extern "C" fn rubun_indexed_row_aref(self_val: VALUE, col: VALUE) -> VALUE {
    let v = rubun_indexed_row_lookup(self_val, col);
    if v != QUNDEF { v } else { QNIL }
}

unsafe extern "C" fn rubun_indexed_row_fetch(self_val: VALUE, col: VALUE) -> VALUE {
    let v = rubun_indexed_row_lookup(self_val, col);
    if v != QUNDEF {
        return v;
    }
    if rb_block_given_p() != 0 {
        return rb_yield_values(0);
    }
    rb_funcallv(self_val, id_orig_ir_fetch, 1, &col)
}

unsafe extern "C" fn rubun_indexed_row_fetch_nb(self_val: VALUE, col: VALUE) -> VALUE {
    let v = rubun_indexed_row_lookup(self_val, col);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_orig_ir_fetch, 1, &col)
}

#[inline(always)]
unsafe fn rubun_fast_fetch_attr_value(attr_set: VALUE, name: VALUE) -> VALUE {
    static mut ivc_as_attrs: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_a_val: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_a_vbtc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_cv: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_vals: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_types: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_atypes: RubunIvarCache = RubunIvarCache::new();
    if special_const_p(attr_set) {
        return QUNDEF;
    }
    let as_cls = rbasic_class(attr_set);
    if as_cls == rubun_cLazyAttrSet || as_cls == rubun_cAttrSet {
        let attrs = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_as_attrs),
            attr_set,
            id_ivar_attributes,
        );
        if exact_hash_p(attrs) && !rhash_empty_p(attrs) {
            let attr_obj = rb_hash_lookup2(attrs, name, QUNDEF);
            if attr_obj != QUNDEF {
                if !special_const_p(attr_obj) {
                    let acls = rbasic_class(attr_obj);
                    if acls == rubun_cAttrFromDB || acls == rubun_cAttrFromUser {
                        if rtest(rubun_ivar_defined_ic(
                            ptr::addr_of_mut!(ivc_a_val),
                            attr_obj,
                            id_ivar_value,
                        )) {
                            return rubun_ivar_get_ic(
                                ptr::addr_of_mut!(ivc_a_val),
                                attr_obj,
                                id_ivar_value,
                            );
                        }
                    } else if acls == rubun_cAttrWithCast {
                        return rubun_ivar_get_ic(
                            ptr::addr_of_mut!(ivc_a_vbtc),
                            attr_obj,
                            id_ivar_vbtc,
                        );
                    }
                }
                return QUNDEF;
            }
        }
        /* Rails 8.1 ActiveModel::LazyAttributeSet fast path */
        if as_cls == rubun_cLazyAttrSet {
            let cv_hash = rubun_ivar_get_ic(
                ptr::addr_of_mut!(ivc_cv),
                attr_set,
                id_ivar_casted_values,
            );
            if exact_hash_p(cv_hash) {
                if !rhash_empty_p(cv_hash) {
                    let cv = rb_hash_lookup2(cv_hash, name, QUNDEF);
                    if cv != QUNDEF {
                        return cv;
                    }
                }
                let vals =
                    rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vals), attr_set, id_ivar_values);
                let raw_val = if exact_hash_p(vals) {
                    rb_hash_lookup2(vals, name, QUNDEF)
                } else if !special_const_p(vals) && rbasic_class(vals) == rubun_cIndexedRow {
                    rubun_indexed_row_lookup(vals, name)
                } else {
                    return QUNDEF;
                };
                if raw_val != QUNDEF {
                    let atypes = rubun_ivar_get_ic(
                        ptr::addr_of_mut!(ivc_atypes),
                        attr_set,
                        id_ivar_additional_types,
                    );
                    let mut type_val = if exact_hash_p(atypes) {
                        if rhash_empty_p(atypes) {
                            QUNDEF
                        } else {
                            rb_hash_lookup2(atypes, name, QUNDEF)
                        }
                    } else {
                        return QUNDEF;
                    };
                    if type_val == QUNDEF {
                        let types = rubun_ivar_get_ic(
                            ptr::addr_of_mut!(ivc_types),
                            attr_set,
                            id_ivar_types,
                        );
                        if exact_hash_p(types) {
                            type_val = rb_hash_aref(types, name);
                        } else {
                            return QUNDEF;
                        }
                    }
                    let casted = rubun_fast_deserialize_val(type_val, raw_val);
                    rb_hash_aset(cv_hash, name, casted);
                    return casted;
                }
            }
        }
    }
    QUNDEF
}

unsafe extern "C" fn rubun_attrset_fetch_value(self_val: VALUE, name: VALUE) -> VALUE {
    let v = rubun_fast_fetch_attr_value(self_val, name);
    if v != QUNDEF {
        return v;
    }
    rb_funcall_passing_block(self_val, id_orig_fetch_value, 1, &name)
}

unsafe extern "C" fn rubun_attrset_fetch_value_nb(self_val: VALUE, name: VALUE) -> VALUE {
    let v = rubun_fast_fetch_attr_value(self_val, name);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_orig_fetch_value, 1, &name)
}

unsafe extern "C" fn rubun_lazy_attrset_fetch_value(self_val: VALUE, name: VALUE) -> VALUE {
    let v = rubun_fast_fetch_attr_value(self_val, name);
    if v != QUNDEF {
        return v;
    }
    rb_funcall_passing_block(self_val, id_orig_lazy_fetch_value, 1, &name)
}

unsafe extern "C" fn rubun_lazy_attrset_fetch_value_nb(self_val: VALUE, name: VALUE) -> VALUE {
    let v = rubun_fast_fetch_attr_value(self_val, name);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_orig_lazy_fetch_value, 1, &name)
}

pub(crate) unsafe fn rubun_try_fast_ar_read_attr(self_val: VALUE, attr_name: VALUE) -> VALUE {
    static mut pic_ar_attrs: PolyIvarCache = PolyIvarCache::new();
    if id_ivar_attributes == 0 {
        return QUNDEF;
    }
    let aset = rubun_poly_ivar_get(
        ptr::addr_of_mut!(pic_ar_attrs),
        self_val,
        id_ivar_attributes,
    );
    rubun_fast_fetch_attr_value(aset, attr_name)
}

unsafe extern "C" fn rubun_ar_read_attribute(self_val: VALUE, attr_name: VALUE) -> VALUE {
    static mut pic_ar_attrs: PolyIvarCache = PolyIvarCache::new();
    let aset = rubun_poly_ivar_get(
        ptr::addr_of_mut!(pic_ar_attrs),
        self_val,
        id_ivar_attributes,
    );
    let v = rubun_fast_fetch_attr_value(aset, attr_name);
    if v != QUNDEF {
        return v;
    }
    rb_funcall_passing_block(self_val, id_orig_read_attr, 1, &attr_name)
}

unsafe extern "C" fn rubun_ar_read_attribute_nb(self_val: VALUE, attr_name: VALUE) -> VALUE {
    static mut pic_ar_attrs: PolyIvarCache = PolyIvarCache::new();
    let aset = rubun_poly_ivar_get(
        ptr::addr_of_mut!(pic_ar_attrs),
        self_val,
        id_ivar_attributes,
    );
    let v = rubun_fast_fetch_attr_value(aset, attr_name);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_orig_read_attr, 1, &attr_name)
}

unsafe extern "C" fn rubun_pk_id(self_val: VALUE) -> VALUE {
    static mut pic_pk: PolyIvarCache = PolyIvarCache::new();
    static mut pic_ar_attrs: PolyIvarCache = PolyIvarCache::new();
    let pk = rubun_poly_ivar_get(ptr::addr_of_mut!(pic_pk), self_val, id_ivar_primary_key);
    if exact_str_p(pk) {
        let aset = rubun_poly_ivar_get(
            ptr::addr_of_mut!(pic_ar_attrs),
            self_val,
            id_ivar_attributes,
        );
        let v = rubun_fast_fetch_attr_value(aset, pk);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_pk_id, 0, ptr::null())
}

unsafe extern "C" fn rubun_typemap_lookup(self_val: VALUE, key: VALUE) -> VALUE {
    static mut ivc_tm_cache: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_cm_back: RubunIvarCache = RubunIvarCache::new();
    let cache = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_tm_cache), self_val, id_ivar_cache);
    if !special_const_p(cache) && rb_type_p(cache, RUBY_T_OBJECT) {
        let backend = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cm_back), cache, id_ivar_backend);
        if exact_hash_p(backend) {
            let v = rb_hash_lookup2(backend, key, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(self_val, id_orig_typemap_lookup, 1, &key)
}

unsafe extern "C" fn rubun_typemap_fetch(self_val: VALUE, key: VALUE) -> VALUE {
    static mut ivc_tm_cache: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_cm_back: RubunIvarCache = RubunIvarCache::new();
    let cache = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_tm_cache), self_val, id_ivar_cache);
    if !special_const_p(cache) && rb_type_p(cache, RUBY_T_OBJECT) {
        let backend = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cm_back), cache, id_ivar_backend);
        if exact_hash_p(backend) {
            let v = rb_hash_lookup2(backend, key, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_typemap_fetch, 1, &key)
}

/* ── ActiveSupport::Notifications::Event#now & #now_cpu ─────────────────── */

unsafe extern "C" fn rubun_event_now(_self: VALUE) -> VALUE {
    let mut ts: libc::timespec = mem::zeroed();
    libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    rb_float_new((ts.tv_sec as f64) * 1000.0 + (ts.tv_nsec as f64) * 1e-6)
}

unsafe extern "C" fn rubun_event_now_cpu(_self: VALUE) -> VALUE {
    let mut ts: libc::timespec = mem::zeroed();
    libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts);
    rb_float_new((ts.tv_sec as f64) * 1000.0 + (ts.tv_nsec as f64) * 1e-6)
}

/* ── LoggerThreadSafeLevel#level & Logger::LogDevice#write ──────────────── */

pub(crate) unsafe extern "C" fn rubun_ltsl_level(self_val: VALUE) -> VALUE {
    static mut ivc_llk: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_lo: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_lvl: RubunIvarCache = RubunIvarCache::new();
    let key = rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_llk),
        self_val,
        id_ivar_local_level_key,
    );
    let st = rb_attr_get(rubun_ies_ctx(rubun_mIES), id_ivar_as_exec_state);
    if exact_hash_p(st) {
        let ll = rb_hash_aref(st, key);
        if rtest(ll) {
            return ll;
        }
    } else if !nil_p(st) {
        let ll = rb_funcallv(st, rubun_id_aref, 1, &key);
        if rtest(ll) {
            return ll;
        }
    }
    let lo = rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_lo),
        self_val,
        id_ivar_level_override,
    );
    if nil_p(lo) || (exact_hash_p(lo) && rhash_size(lo) == 0) {
        return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lvl), self_val, id_ivar_level);
    }
    rb_call_super(0, ptr::null())
}


/* ── Wave 10: Callbacks, Fanout, Rack::Request::Env, Concurrent::Map, Logger#add, MutationTracker ── */

pub(crate) static mut rubun_mLTSL: VALUE = QNIL;
static mut rubun_cCbBefore: VALUE = QNIL;
static mut rubun_cCbAfter: VALUE = QNIL;
static mut rubun_cCbEnv: VALUE = QNIL;
static mut rubun_cCbChain: VALUE = QNIL;
static mut rubun_cCbSeq: VALUE = QNIL;
static mut rubun_cCtMethodCall: VALUE = QNIL;
static mut rubun_cCtObjectCall: VALUE = QNIL;
static mut rubun_default_terminator: VALUE = QNIL;
static mut rubun_ac_terminators: Option<std::collections::HashSet<VALUE>> = None;
static mut rubun_non_ac_terminators: Option<std::collections::HashSet<VALUE>> = None;
static mut id_performed_p_cb: ID = 0;
static mut id_source_location_cb: ID = 0;
static mut rubun_cInstrSubErr: VALUE = QNIL;
static mut rubun_mClassAttr: VALUE = QNIL;
static mut rubun_sym_abort: VALUE = QNIL;

static mut id_ivar_env: ID = 0;
static mut id_ivar_user_conditions: ID = 0;
static mut id_ivar_halted_lambda: ID = 0;
static mut id_ivar_user_callback: ID = 0;
static mut id_ivar_filter: ID = 0;
static mut id_ivar_name: ID = 0;
static mut id_ivar_halting: ID = 0;
static mut id_ivar_before: ID = 0;
static mut id_ivar_after: ID = 0;
static mut id_ivar_logdev: ID = 0;
static mut id_ivar_chain: ID = 0;
static mut id_ivar_all_callbacks: ID = 0;
static mut id_ivar_call_template: ID = 0;
static mut id_ivar_nested: ID = 0;
static mut id_ivar_method_name: ID = 0;
static mut id_ivar_override_target: ID = 0;
static mut id_ivar_cb_mid: ID = 0;
static mut id_ivar_cb_inv_mid: ID = 0;
static mut id_ivar_cb_obj_mid: ID = 0;
static mut id_ivar_cb_obj_inv_mid: ID = 0;
static mut id_ivar_cb_obj_target: ID = 0;
static mut id_ivar_forced_changes: ID = 0;
static mut id_ivar_orig_attr: ID = 0;
static mut id_halted_callback_hook: ID = 0;
static mut id_redefine_m: ID = 0;
static mut id___callbacks: ID = 0;
static mut id_exceptions_m: ID = 0;
static mut id_original_value_m: ID = 0;
static mut id_orig_ct_mc_make: ID = 0;
static mut id_orig_ct_mc_inv: ID = 0;
static mut id_orig_ct_oc_make: ID = 0;
static mut id_orig_ct_oc_inv: ID = 0;
static mut id_cb___send__: ID = 0;

static mut id_orig_cb_before_call: ID = 0;
static mut id_orig_cb_after_call: ID = 0;
static mut id_orig_run_callbacks: ID = 0;
static mut id_orig_fanout_iter: ID = 0;
static mut id_orig_fetch_header: ID = 0;
static mut id_orig_get_header: ID = 0;
static mut id_orig_has_header: ID = 0;
static mut id_orig_set_header: ID = 0;
static mut id_orig_cm_fetch: ID = 0;
static mut id_orig_cm_fetch_or_store: ID = 0;
static mut id_orig_logger_add: ID = 0;
static mut id_orig_mt_changed_p: ID = 0;

/* Tag CallTemplate::{MethodCall,ObjectCall} lambdas with hidden ivars on the returned
 * Proc so rubun_cb_eval_callable dispatches directly to target.<method> in C without
 * Proc#call + YARV frame + Kernel#send (100% GC.compact-safe, zero leaks, genuine Proc!). */
unsafe extern "C" fn rubun_ct_mc_make_lambda(self_val: VALUE) -> VALUE {
    let p = rb_funcallv(self_val, id_orig_ct_mc_make, 0, ptr::null());
    if !special_const_p(p) && !obj_frozen(p) {
        let mn = rb_attr_get(self_val, id_ivar_method_name);
        if symbol_p(mn) {
            rb_ivar_set(p, id_ivar_cb_mid, mn);
        }
    }
    p
}

unsafe extern "C" fn rubun_ct_mc_inverted_lambda(self_val: VALUE) -> VALUE {
    let p = rb_funcallv(self_val, id_orig_ct_mc_inv, 0, ptr::null());
    if !special_const_p(p) && !obj_frozen(p) {
        let mn = rb_attr_get(self_val, id_ivar_method_name);
        if symbol_p(mn) {
            rb_ivar_set(p, id_ivar_cb_inv_mid, mn);
        }
    }
    p
}

unsafe extern "C" fn rubun_ct_oc_make_lambda(self_val: VALUE) -> VALUE {
    let p = rb_funcallv(self_val, id_orig_ct_oc_make, 0, ptr::null());
    if !special_const_p(p) && !obj_frozen(p) {
        let mn = rb_attr_get(self_val, id_ivar_method_name);
        if symbol_p(mn) {
            let ov = rb_attr_get(self_val, id_ivar_override_target);
            rb_ivar_set(p, id_ivar_cb_obj_target, ov);
            rb_ivar_set(p, id_ivar_cb_obj_mid, mn);
        }
    }
    p
}

unsafe extern "C" fn rubun_ct_oc_inverted_lambda(self_val: VALUE) -> VALUE {
    let p = rb_funcallv(self_val, id_orig_ct_oc_inv, 0, ptr::null());
    if !special_const_p(p) && !obj_frozen(p) {
        let mn = rb_attr_get(self_val, id_ivar_method_name);
        if symbol_p(mn) {
            let ov = rb_attr_get(self_val, id_ivar_override_target);
            rb_ivar_set(p, id_ivar_cb_obj_target, ov);
            rb_ivar_set(p, id_ivar_cb_obj_inv_mid, mn);
        }
    }
    p
}

#[inline(always)]
unsafe fn rubun_cb_eval_callable(cb: VALUE, target: VALUE, val: VALUE) -> VALUE {
    if !special_const_p(cb) {
        let mid_sym = rb_attr_get(cb, id_ivar_cb_mid);
        if symbol_p(mid_sym) {
            return rb_funcallv(target, sym2id(mid_sym), 0, ptr::null());
        }
        let inv_sym = rb_attr_get(cb, id_ivar_cb_inv_mid);
        if symbol_p(inv_sym) {
            return if rtest(rb_funcallv(target, sym2id(inv_sym), 0, ptr::null())) {
                QFALSE
            } else {
                QTRUE
            };
        }
        let obj_mid = rb_attr_get(cb, id_ivar_cb_obj_mid);
        if symbol_p(obj_mid) {
            let ov = rb_attr_get(cb, id_ivar_cb_obj_target);
            let recv = if rtest(ov) { ov } else { target };
            return rb_funcallv(recv, sym2id(obj_mid), 1, &target);
        }
        let obj_inv = rb_attr_get(cb, id_ivar_cb_obj_inv_mid);
        if symbol_p(obj_inv) {
            let ov = rb_attr_get(cb, id_ivar_cb_obj_target);
            let recv = if rtest(ov) { ov } else { target };
            return if rtest(rb_funcallv(recv, sym2id(obj_inv), 1, &target)) {
                QFALSE
            } else {
                QTRUE
            };
        }
    }
    let args2 = [target, val];
    rb_funcallv(cb, rubun_id_call, 2, args2.as_ptr())
}

#[repr(C)]
struct RubunCbAbortCtx {
    ucb: VALUE,
    target: VALUE,
    val: VALUE,
    terminated: c_int,
}

unsafe extern "C" fn rubun_cb_abort_body(
    _tag: VALUE,
    data: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    let ctx = &mut *(data as *mut RubunCbAbortCtx);
    rubun_cb_eval_callable(ctx.ucb, ctx.target, ctx.val);
    ctx.terminated = 0;
    QNIL
}

unsafe fn is_ac_controller_terminator(hl: VALUE) -> bool {
    if special_const_p(hl) {
        return false;
    }
    if let Some(ref set) = rubun_ac_terminators {
        if set.contains(&hl) {
            return true;
        }
    }
    if let Some(ref set) = rubun_non_ac_terminators {
        if set.contains(&hl) {
            return false;
        }
    }
    if !rtest(rb_obj_is_proc(hl)) {
        return false;
    }
    let loc = rb_funcallv(hl, id_source_location_cb, 0, ptr::null());
    let matched = if exact_ary_p(loc) && rarray_len(loc) >= 1 {
        let f = rarray_aref(loc, 0);
        if exact_str_p(f) {
            let bytes = std::slice::from_raw_parts(rstring_ptr(f) as *const u8, rstring_len(f) as usize);
            bytes.ends_with(b"/abstract_controller/callbacks.rb")
        } else {
            false
        }
    } else {
        false
    };
    if matched {
        rubun_gc_pin(hl);
        rubun_ac_terminators.get_or_insert_with(Default::default).insert(hl);
    } else {
        let set = rubun_non_ac_terminators.get_or_insert_with(Default::default);
        if set.len() < 128 {
            rubun_gc_pin(hl);
            set.insert(hl);
        }
    }
    matched
}

#[cold]
#[inline(never)]
unsafe fn rubun_cb_before_ac_terminator(
    self_val: VALUE,
    env: VALUE,
    target: VALUE,
    val: VALUE,
    hl: VALUE,
) -> VALUE {
    static mut ivc_ucb: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_filter: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_name: RubunIvarCache = RubunIvarCache::new();
    if is_ac_controller_terminator(hl) {
        let ucb = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_ucb),
            self_val,
            id_ivar_user_callback,
        );
        rubun_cb_eval_callable(ucb, target, val);
        let halted = rb_funcallv(target, id_performed_p_cb, 0, ptr::null());
        rstruct_set(env, 1, halted);
        if rtest(halted) {
            let hargs = [
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_filter), self_val, id_ivar_filter),
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_name), self_val, id_ivar_name),
            ];
            rb_funcallv(target, id_halted_callback_hook, 2, hargs.as_ptr());
        }
        return env;
    }
    rb_funcallv(self_val, id_orig_cb_before_call, 1, &env)
}

unsafe extern "C" fn rubun_cb_before_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_conds: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_hl: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ucb: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_filter: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_name: RubunIvarCache = RubunIvarCache::new();
    if !rb_type_p(env, RUBY_T_STRUCT) || rstruct_len(env) != 3 {
        return rb_funcallv(self_val, id_orig_cb_before_call, 1, &env);
    }
    if rtest(rstruct_get(env, 1)) {
        return env;
    }
    let target = rstruct_get(env, 0);
    let val = rstruct_get(env, 2);
    let conds = rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_conds),
        self_val,
        id_ivar_user_conditions,
    );
    if rb_type_p(conds, RUBY_T_ARRAY) {
        let clen = rarray_len(conds);
        let mut i: isize = 0;
        while i < clen {
            if !rtest(rubun_cb_eval_callable(rarray_aref(conds, i), target, val)) {
                return env;
            }
            i += 1;
        }
    } else {
        return rb_funcallv(self_val, id_orig_cb_before_call, 1, &env);
    }
    let hl = rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_hl),
        self_val,
        id_ivar_halted_lambda,
    );
    if hl == rubun_default_terminator {
        let mut ctx = RubunCbAbortCtx {
            ucb: rubun_ivar_get_ic(
                ptr::addr_of_mut!(ivc_ucb),
                self_val,
                id_ivar_user_callback,
            ),
            target,
            val,
            terminated: 1,
        };
        rb_catch_obj(
            rubun_sym_abort,
            rubun_cb_abort_body,
            &mut ctx as *mut RubunCbAbortCtx as VALUE,
        );
        if ctx.terminated != 0 {
            rstruct_set(env, 1, QTRUE);
            let hargs = [
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_filter), self_val, id_ivar_filter),
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_name), self_val, id_ivar_name),
            ];
            rb_funcallv(target, id_halted_callback_hook, 2, hargs.as_ptr());
        } else {
            rstruct_set(env, 1, QFALSE);
        }
        return env;
    }
    if !rubun_yjit_active {
        return rubun_cb_before_ac_terminator(self_val, env, target, val, hl);
    }
    rb_funcallv(self_val, id_orig_cb_before_call, 1, &env)
}

unsafe extern "C" fn rubun_cb_after_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_halting: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_conds: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ucb: RubunIvarCache = RubunIvarCache::new();
    if !rb_type_p(env, RUBY_T_STRUCT) || rstruct_len(env) != 3 {
        return rb_funcallv(self_val, id_orig_cb_after_call, 1, &env);
    }
    if rtest(rstruct_get(env, 1))
        && rtest(rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_halting),
            self_val,
            id_ivar_halting,
        ))
    {
        return env;
    }
    let target = rstruct_get(env, 0);
    let val = rstruct_get(env, 2);
    let conds = rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_conds),
        self_val,
        id_ivar_user_conditions,
    );
    if rb_type_p(conds, RUBY_T_ARRAY) {
        let clen = rarray_len(conds);
        let mut i: isize = 0;
        while i < clen {
            if !rtest(rubun_cb_eval_callable(rarray_aref(conds, i), target, val)) {
                return env;
            }
            i += 1;
        }
        let ucb = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_ucb),
            self_val,
            id_ivar_user_callback,
        );
        rubun_cb_eval_callable(ucb, target, val);
        return env;
    }
    rb_funcallv(self_val, id_orig_cb_after_call, 1, &env)
}

unsafe extern "C" fn rubun_cb_seq_invoke_before(self_val: VALUE, arg: VALUE) -> VALUE {
    static mut ivc_before: RubunIvarCache = RubunIvarCache::new();
    let ary = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_before), self_val, id_ivar_before);
    if nil_p(ary) {
        return QNIL;
    }
    if rb_type_p(ary, RUBY_T_ARRAY) {
        let n = rarray_len(ary);
        let mut i: isize = 0;
        while i < n {
            let b = rarray_aref(ary, i);
            if !special_const_p(b) && rbasic_class(b) == rubun_cCbBefore {
                rubun_cb_before_call(b, arg);
            } else {
                rb_funcallv(b, rubun_id_call, 1, &arg);
            }
            i += 1;
        }
        return ary;
    }
    rb_funcallv(ary, rubun_id_each, 0, ptr::null())
}

unsafe extern "C" fn rubun_cb_seq_invoke_after(self_val: VALUE, arg: VALUE) -> VALUE {
    static mut ivc_after: RubunIvarCache = RubunIvarCache::new();
    let ary = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_after), self_val, id_ivar_after);
    if nil_p(ary) {
        return QNIL;
    }
    if rb_type_p(ary, RUBY_T_ARRAY) {
        let n = rarray_len(ary);
        let mut i: isize = 0;
        while i < n {
            let a = rarray_aref(ary, i);
            if !special_const_p(a) && rbasic_class(a) == rubun_cCbAfter {
                rubun_cb_after_call(a, arg);
            } else {
                rb_funcallv(a, rubun_id_call, 1, &arg);
            }
            i += 1;
        }
        return ary;
    }
    rb_funcallv(ary, rubun_id_each, 0, ptr::null())
}

/* Thread-local slot stack for non-final (`around`) CallbackSequence chains.
 * Passing an immediate Fixnum slot index as `data2` to `rb_block_call` is 100% GC-safe
 * (never hands CRuby's GC a raw C stack pointer!) and calling `rb_block_call(recv, mid, ...)`
 * directly invokes private/protected/public methods with our trampoline block (zero `__send__`,
 * zero `Proc.new`, zero `expand_call_template` Array allocs!). */
#[repr(C)]
#[derive(Clone, Copy)]
struct RubunAroundState {
    env: VALUE,
    next_seq: VALUE,
    outer_block: VALUE,
    in_use: bool,
}

const AROUND_STACK_CAP: usize = 32;
thread_local! {
    static AROUND_STACK: std::cell::UnsafeCell<[RubunAroundState; AROUND_STACK_CAP]> =
        const { std::cell::UnsafeCell::new([RubunAroundState { env: QNIL, next_seq: QNIL, outer_block: QNIL, in_use: false }; AROUND_STACK_CAP]) };
}

#[repr(C)]
struct RubunAroundCallArg {
    recv: VALUE,
    mid: ID,
    argc: c_int,
    argv: [VALUE; 1],
    slot_fixnum: VALUE,
}

unsafe extern "C" fn rubun_around_yield_trampoline(
    _yielded: VALUE,
    data: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    let slot = fix2long(data) as usize;
    rubun_around_drive(slot)
}

unsafe extern "C" fn rubun_around_invoke_cb(arg: VALUE) -> VALUE {
    let a = &*(arg as *const RubunAroundCallArg);
    rb_block_call(
        a.recv,
        a.mid,
        a.argc,
        if a.argc > 0 { a.argv.as_ptr() } else { ptr::null() },
        rubun_around_yield_trampoline,
        a.slot_fixnum,
    )
}

unsafe fn rubun_cb_seq_skip_p(seq: VALUE, env: VALUE) -> bool {
    if rtest(rstruct_get(env, 1)) {
        return true;
    }
    let conds = rb_attr_get(seq, id_ivar_user_conditions);
    if !rb_type_p(conds, RUBY_T_ARRAY) {
        return false;
    }
    let target = rstruct_get(env, 0);
    let val = rstruct_get(env, 2);
    let clen = rarray_len(conds);
    let mut i: isize = 0;
    while i < clen {
        if !rtest(rubun_cb_eval_callable(rarray_aref(conds, i), target, val)) {
            return true;
        }
        i += 1;
    }
    false
}

unsafe fn rubun_cb_around_chain_supported(mut seq: VALUE) -> bool {
    let mut depth = 0usize;
    while depth < 16 {
        if special_const_p(seq) || rbasic_class(seq) != rubun_cCbSeq {
            return false;
        }
        let ct = rb_attr_get(seq, id_ivar_call_template);
        if nil_p(ct) {
            return true;
        }
        if special_const_p(ct) {
            return false;
        }
        let ctc = rbasic_class(ct);
        if ctc == rubun_cCtMethodCall || ctc == rubun_cCtObjectCall {
            if !symbol_p(rb_attr_get(ct, id_ivar_method_name)) {
                return false;
            }
        } else {
            return false;
        }
        seq = rb_attr_get(seq, id_ivar_nested);
        depth += 1;
    }
    false
}

unsafe fn rubun_around_drive(slot: usize) -> VALUE {
    let env = AROUND_STACK.with(|cell| (*cell.get())[slot].env);
    let mut skipped = [0 as VALUE; 16];
    let mut skipped_len = 0usize;
    loop {
        let current = AROUND_STACK.with(|cell| (*cell.get())[slot].next_seq);
        rubun_cb_seq_invoke_before(current, env);
        let ct = rb_attr_get(current, id_ivar_call_template);
        if nil_p(ct) {
            let outer_block = AROUND_STACK.with(|cell| (*cell.get())[slot].outer_block);
            let val = if rtest(rstruct_get(env, 1)) {
                QFALSE
            } else if nil_p(outer_block) {
                QTRUE
            } else {
                rb_proc_call_with_block(outer_block, 0, ptr::null(), QNIL)
            };
            rstruct_set(env, 2, val);
        } else if rubun_cb_seq_skip_p(current, env) {
            skipped[skipped_len] = current;
            skipped_len += 1;
            let nxt = rb_attr_get(current, id_ivar_nested);
            AROUND_STACK.with(|cell| (*cell.get())[slot].next_seq = nxt);
            continue;
        } else {
            let target = rstruct_get(env, 0);
            let mname = rb_attr_get(ct, id_ivar_method_name);
            let mid = sym2id(mname);
            let (recv, argc, arg0) = if rbasic_class(ct) == rubun_cCtMethodCall {
                (target, 0, QNIL)
            } else {
                let ov = rb_attr_get(ct, id_ivar_override_target);
                let r = if rtest(ov) { ov } else { target };
                (r, 1, target)
            };
            let nxt = rb_attr_get(current, id_ivar_nested);
            AROUND_STACK.with(|cell| (*cell.get())[slot].next_seq = nxt);
            let call_arg = RubunAroundCallArg {
                recv,
                mid,
                argc,
                argv: [arg0],
                slot_fixnum: int2fix(slot as i64),
            };
            let mut jstate: c_int = 0;
            rb_protect(
                rubun_around_invoke_cb,
                (&call_arg as *const RubunAroundCallArg) as VALUE,
                &mut jstate,
            );
            AROUND_STACK.with(|cell| (*cell.get())[slot].next_seq = current);
            if jstate != 0 {
                rb_jump_tag(jstate);
            }
        }
        rubun_cb_seq_invoke_after(current, env);
        while skipped_len > 0 {
            skipped_len -= 1;
            rubun_cb_seq_invoke_after(skipped[skipped_len], env);
        }
        return rstruct_get(env, 2);
    }
}

unsafe extern "C" fn rubun_around_top_cb(slot_v: VALUE) -> VALUE {
    rubun_around_drive(fix2long(slot_v) as usize)
}

unsafe extern "C" fn rubun_run_callbacks(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc_chain: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_allcb: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ct: RubunIvarCache = RubunIvarCache::new();
    if argc == 1 || (argc == 2 && nil_p(*argv.offset(1))) {
        let kind = *argv;
        let sym = if symbol_p(kind) {
            kind
        } else if rb_type_p(kind, RUBY_T_STRING) {
            id2sym(rb_intern_str(kind))
        } else {
            rb_to_symbol(kind)
        };
        let cbs = rb_funcallv(self_val, id___callbacks, 0, ptr::null());
        if exact_hash_p(cbs) {
            let cb_chain = rb_hash_aref(cbs, sym);
            if !special_const_p(cb_chain) && rbasic_class(cb_chain) == rubun_cCbChain {
                let arr =
                    rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_chain), cb_chain, id_ivar_chain);
                if rb_type_p(arr, RUBY_T_ARRAY) && rarray_len(arr) == 0 {
                    return if rb_block_given_p() != 0 {
                        rb_yield_values(0)
                    } else {
                        QNIL
                    };
                }
                let seq = rubun_ivar_get_ic(
                    ptr::addr_of_mut!(ivc_allcb),
                    cb_chain,
                    id_ivar_all_callbacks,
                );
                if !special_const_p(seq) && rbasic_class(seq) == rubun_cCbSeq {
                    if nil_p(rubun_ivar_get_ic(
                        ptr::addr_of_mut!(ivc_ct),
                        seq,
                        id_ivar_call_template,
                    )) {
                        let env = rb_struct_new(rubun_cCbEnv, self_val, QFALSE, QNIL);
                        rubun_cb_seq_invoke_before(seq, env);
                        let val = if rtest(rstruct_get(env, 1)) {
                            QFALSE
                        } else if rb_block_given_p() == 0 {
                            QTRUE
                        } else {
                            rb_yield_values(0)
                        };
                        rstruct_set(env, 2, val);
                        rubun_cb_seq_invoke_after(seq, env);
                        return rstruct_get(env, 2);
                    } else if !nil_p(rubun_cCtMethodCall) && rubun_cb_around_chain_supported(seq) {
                        let slot_opt = AROUND_STACK.with(|cell| {
                            let arr = &mut *cell.get();
                            for i in 0..AROUND_STACK_CAP {
                                if !arr[i].in_use {
                                    arr[i].in_use = true;
                                    return Some(i);
                                }
                            }
                            None
                        });
                        if let Some(slot) = slot_opt {
                            let env = rb_struct_new(rubun_cCbEnv, self_val, QFALSE, QNIL);
                            let outer_block = if rb_block_given_p() != 0 {
                                rb_block_proc()
                            } else {
                                QNIL
                            };
                            AROUND_STACK.with(|cell| {
                                let st = &mut (*cell.get())[slot];
                                st.env = env;
                                st.next_seq = seq;
                                st.outer_block = outer_block;
                            });
                            let mut jstate: c_int = 0;
                            let res = rb_protect(
                                rubun_around_top_cb,
                                int2fix(slot as i64),
                                &mut jstate,
                            );
                            AROUND_STACK.with(|cell| {
                                let st = &mut (*cell.get())[slot];
                                st.env = QNIL;
                                st.next_seq = QNIL;
                                st.outer_block = QNIL;
                                st.in_use = false;
                            });
                            // Keep stack values alive across rb_protect for conservative GC scan
                            std::hint::black_box((env, seq, outer_block));
                            if jstate != 0 {
                                rb_jump_tag(jstate);
                            }
                            return res;
                        }
                    }
                }
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_run_callbacks, argc, argv as *const VALUE)
}

/* ── ActiveSupport::Notifications::FanoutIteration ──────────────────────── */

unsafe extern "C" fn rubun_yield_one_cb(elem: VALUE) -> VALUE {
    rb_yield(elem)
}

unsafe extern "C" fn rubun_fanout_iterate(self_val: VALUE, collection: VALUE) -> VALUE {
    if rb_type_p(collection, RUBY_T_ARRAY) {
        let n = rarray_len(collection);
        if n == 0 {
            return collection;
        }
        if n == 1 {
            rb_yield(rarray_aref(collection, 0));
            return collection;
        }
        let mut exceptions = QNIL;
        let mut i: isize = 0;
        while i < n {
            let mut state: c_int = 0;
            rb_protect(rubun_yield_one_cb, rarray_aref(collection, i), &mut state);
            if state != 0 {
                let err = rb_errinfo();
                if nil_p(err) {
                    rb_jump_tag(state);
                }
                rb_set_errinfo(QNIL);
                if nil_p(exceptions) {
                    exceptions = rb_ary_new();
                }
                if !nil_p(rubun_cInstrSubErr) && rtest(rb_obj_is_kind_of(err, rubun_cInstrSubErr)) {
                    let sub = rb_funcallv(err, id_exceptions_m, 0, ptr::null());
                    if rb_type_p(sub, RUBY_T_ARRAY) {
                        rb_ary_concat(exceptions, sub);
                    } else {
                        rb_ary_push(exceptions, err);
                    }
                } else {
                    rb_ary_push(exceptions, err);
                }
            }
            i += 1;
        }
        if !nil_p(exceptions) {
            if rarray_len(exceptions) == 1 {
                rb_exc_raise(rarray_aref(exceptions, 0));
            } else if !nil_p(rubun_cInstrSubErr) {
                let exc = rb_funcallv(rubun_cInstrSubErr, rubun_id_new, 1, &exceptions);
                rb_exc_raise(exc);
            }
        }
        return collection;
    }
    rb_funcall_passing_block(self_val, id_orig_fanout_iter, 1, &collection)
}

/* ── Rack::Request::Env & Concurrent::Map ───────────────────────────────── */

unsafe extern "C" fn rubun_req_fetch_header(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_env: RubunIvarCache = RubunIvarCache::new();
    let env = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_env), self_val, id_ivar_env);
    if exact_hash_p(env) {
        let v = rb_hash_lookup2(env, name, QUNDEF);
        if v != QUNDEF {
            return v;
        }
        if rb_block_given_p() != 0 {
            return rb_yield(name);
        }
    }
    rb_funcall_passing_block(self_val, id_orig_fetch_header, 1, &name)
}

unsafe extern "C" fn rubun_req_fetch_header_nb(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_env: RubunIvarCache = RubunIvarCache::new();
    let env = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_env), self_val, id_ivar_env);
    if exact_hash_p(env) {
        let v = rb_hash_lookup2(env, name, QUNDEF);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_fetch_header, 1, &name)
}

unsafe extern "C" fn rubun_req_get_header(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_env: RubunIvarCache = RubunIvarCache::new();
    let env = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_env), self_val, id_ivar_env);
    if exact_hash_p(env) {
        return rb_hash_aref(env, name);
    }
    rb_funcallv(self_val, id_orig_get_header, 1, &name)
}

unsafe extern "C" fn rubun_req_has_header_p(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_env: RubunIvarCache = RubunIvarCache::new();
    let env = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_env), self_val, id_ivar_env);
    if exact_hash_p(env) {
        return if rb_hash_lookup2(env, name, QUNDEF) != QUNDEF {
            QTRUE
        } else {
            QFALSE
        };
    }
    rb_funcallv(self_val, id_orig_has_header, 1, &name)
}

unsafe extern "C" fn rubun_req_set_header(self_val: VALUE, name: VALUE, val: VALUE) -> VALUE {
    static mut ivc_env: RubunIvarCache = RubunIvarCache::new();
    let env = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_env), self_val, id_ivar_env);
    if exact_hash_p(env) {
        return rb_hash_aset(env, name, val);
    }
    let args2 = [name, val];
    rb_funcallv(self_val, id_orig_set_header, 2, args2.as_ptr())
}

static mut id_orig_cm_aref: ID = 0;
static mut id_orig_cm_cia: ID = 0;

unsafe extern "C" fn rubun_cm_aref(self_val: VALUE, key: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    let backend = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_back), self_val, id_ivar_backend);
    if exact_hash_p(backend) {
        return rb_hash_aref(backend, key);
    }
    rb_funcallv(self_val, id_orig_cm_aref, 1, &key)
}

unsafe extern "C" fn rubun_cm_compute_if_absent(self_val: VALUE, key: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    let backend = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_back), self_val, id_ivar_backend);
    if exact_hash_p(backend) {
        let v = rb_hash_lookup2(backend, key, QUNDEF);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcall_passing_block(self_val, id_orig_cm_cia, 1, &key)
}

unsafe extern "C" fn rubun_cm_fetch(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if argc >= 1 && argc <= 2 {
        let backend = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_back), self_val, id_ivar_backend);
        if exact_hash_p(backend) {
            let v = rb_hash_lookup2(backend, *argv, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_cm_fetch, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_cm_fetch_or_store(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if argc >= 1 && argc <= 2 {
        let backend = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_back), self_val, id_ivar_backend);
        if exact_hash_p(backend) {
            let v = rb_hash_lookup2(backend, *argv, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcall_passing_block(
        self_val,
        id_orig_cm_fetch_or_store,
        argc,
        argv as *const VALUE,
    )
}

unsafe extern "C" fn rubun_cm_fetch_nb(self_val: VALUE, key: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    let backend = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_back), self_val, id_ivar_backend);
    if exact_hash_p(backend) {
        let v = rb_hash_lookup2(backend, key, QUNDEF);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_cm_fetch, 1, &key)
}

/* ── Logger#add (Early Return + SimpleFormatter & Untagged TaggedLogging) ─ */

pub(crate) static mut rubun_cLogDevice: VALUE = QNIL;
pub(crate) static mut rubun_cSimpleFormatter: VALUE = QNIL;
pub(crate) static mut rubun_mTaggedFmt: VALUE = QNIL;
static mut id_ivar_formatter: ID = 0;
static mut id_ivar_progname: ID = 0;
static mut id_ivar_thread_key: ID = 0;
static mut id_ivar_tags: ID = 0;
static mut id_now_m: ID = 0;

pub(crate) unsafe extern "C" fn rubun_logger_add(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    static mut ivc_logdev: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_lvl: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_fmt: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_prog: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_tkey: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_tags: RubunIvarCache = RubunIvarCache::new();
    if argc >= 1 && argc <= 3 {
        let logdev = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_logdev), self_val, id_ivar_logdev);
        if nil_p(logdev) {
            return QTRUE;
        }
        let sev = *argv;
        if fixnum_p(sev) {
            let lvl = if !nil_p(rubun_mLTSL) && rtest(rb_obj_is_kind_of(self_val, rubun_mLTSL)) {
                rubun_ltsl_level(self_val)
            } else {
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lvl), self_val, id_ivar_level)
            };
            if fixnum_p(lvl) && fix2long(sev) < fix2long(lvl) {
                return QTRUE;
            }
            if !special_const_p(logdev)
                && rbasic_class(logdev) == rubun_cLogDevice
                && !nil_p(rubun_cSimpleFormatter)
            {
                let fmt =
                    rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_fmt), self_val, id_ivar_formatter);
                let mut ok_fmt = false;
                if !special_const_p(fmt) {
                    let fcls = rbasic_class(fmt);
                    if fcls == rubun_cSimpleFormatter {
                        ok_fmt = true;
                    } else if !nil_p(rubun_mTaggedFmt)
                        && rb_obj_class(fmt) == rubun_cSimpleFormatter
                        && rtest(rb_obj_is_kind_of(fmt, rubun_mTaggedFmt))
                    {
                        let tk = rubun_ivar_get_ic(
                            ptr::addr_of_mut!(ivc_tkey),
                            fmt,
                            id_ivar_thread_key,
                        );
                        if nil_p(tk) {
                            ok_fmt = true;
                        } else if !nil_p(rubun_mIES) {
                            let ts = rubun_ies_aref(rubun_mIES, tk);
                            if nil_p(ts) {
                                ok_fmt = true;
                            } else if !special_const_p(ts) && rb_type_p(ts, RUBY_T_OBJECT) {
                                let tags = rubun_ivar_get_ic(
                                    ptr::addr_of_mut!(ivc_tags),
                                    ts,
                                    id_ivar_tags,
                                );
                                if rb_type_p(tags, RUBY_T_ARRAY) && rarray_len(tags) == 0 {
                                    ok_fmt = true;
                                }
                            }
                        }
                    }
                }
                if ok_fmt {
                    let mut message = if argc >= 2 { *argv.offset(1) } else { QNIL };
                    let mut progname = if argc >= 3 { *argv.offset(2) } else { QNIL };
                    if nil_p(progname) {
                        progname = rubun_ivar_get_ic(
                            ptr::addr_of_mut!(ivc_prog),
                            self_val,
                            id_ivar_progname,
                        );
                    }
                    if nil_p(message) {
                        if rb_block_given_p() != 0 {
                            message = rb_yield_values(0);
                        } else {
                            message = progname;
                        }
                    }
                    if exact_str_p(message) {
                        let mlen = rstring_len(message);
                        let line = rb_str_buf_new((mlen + 1) as c_long);
                        rb_enc_copy(line, message);
                        rb_str_buf_append(line, message);
                        rb_str_cat(line, c"\n".as_ptr(), 1);
                        rb_funcallv(logdev, id_write_m, 1, &line);
                        return QTRUE;
                    }
                }
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_logger_add, argc, argv as *const VALUE)
}

/* ── ActiveModel::AttributeMutationTracker#changed? & #change_to_attribute ── */

#[inline(always)]
unsafe fn rubun_mt_changed_fast1(self_val: VALUE, attr_name: VALUE) -> VALUE {
    static mut ivc_fc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_attrs: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_as_h: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_as_cv: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_oa: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_val: RubunIvarCache = RubunIvarCache::new();
    let fc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_fc), self_val, id_ivar_forced_changes);
    if exact_hash_p(fc) && rb_hash_lookup2(fc, attr_name, QUNDEF) != QUNDEF {
        return QTRUE;
    }
    if nil_p(fc) || exact_hash_p(fc) {
        let aset = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_attrs), self_val, id_ivar_attributes);
        if !special_const_p(aset) {
            let asc = rbasic_class(aset);
            if asc == rubun_cLazyAttrSet || asc == rubun_cAttrSet {
                let h = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_as_h), aset, id_ivar_attributes);
                if exact_hash_p(h) {
                    let a = rb_hash_lookup2(h, attr_name, QUNDEF);
                    if a == QUNDEF {
                        if asc == rubun_cLazyAttrSet {
                            let cvh = rubun_ivar_get_ic(
                                ptr::addr_of_mut!(ivc_as_cv),
                                aset,
                                id_ivar_casted_values,
                            );
                            if exact_hash_p(cvh) {
                                let cv = rb_hash_lookup2(cvh, attr_name, QUNDEF);
                                if cv == QUNDEF
                                    || nil_p(cv)
                                    || fixnum_p(cv)
                                    || cv == QTRUE
                                    || cv == QFALSE
                                    || obj_frozen(cv)
                                {
                                    return QFALSE;
                                }
                            }
                        }
                    } else if !special_const_p(a) {
                        let ac = rbasic_class(a);
                        if ac == rubun_cAttrFromDB || ac == rubun_cAttrFromUser {
                            if !rtest(rubun_ivar_get_ic(
                                ptr::addr_of_mut!(ivc_oa),
                                a,
                                id_ivar_orig_attr,
                            )) {
                                if !rtest(rubun_ivar_defined_ic(
                                    ptr::addr_of_mut!(ivc_val),
                                    a,
                                    id_ivar_value,
                                )) {
                                    return QFALSE;
                                }
                                let v = rubun_ivar_get_ic(
                                    ptr::addr_of_mut!(ivc_val),
                                    a,
                                    id_ivar_value,
                                );
                                if nil_p(v)
                                    || fixnum_p(v)
                                    || v == QTRUE
                                    || v == QFALSE
                                    || obj_frozen(v)
                                {
                                    return QFALSE;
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

unsafe extern "C" fn rubun_mt_changed_p(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 && rb_keyword_given_p() == 0 {
        let r = rubun_mt_changed_fast1(self_val, *argv);
        if r != QUNDEF {
            return r;
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_mt_changed_p,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_mt_changed_p_nb(self_val: VALUE, attr_name: VALUE) -> VALUE {
    let r = rubun_mt_changed_fast1(self_val, attr_name);
    if r != QUNDEF {
        return r;
    }
    rb_funcallv(self_val, id_orig_mt_changed_p, 1, &attr_name)
}

/* ── Arel::Visitors::Visitor#visit & Arel::Collectors + SQLite Bind Fusion ─ */

const AREL_VISIT_CACHE_CAP: usize = 2048;

#[derive(Clone, Copy)]
struct RubunArelVisitEntry {
    visitor_klass: VALUE,
    obj_klass: VALUE,
    epoch: u64,
    mid: ID,
    fn2: Option<RubunFn2>,
    has_method: u8,
}

static mut arel_visit_cache: [RubunArelVisitEntry; AREL_VISIT_CACHE_CAP] = [RubunArelVisitEntry {
    visitor_klass: 0,
    obj_klass: 0,
    epoch: 0,
    mid: 0,
    fn2: None,
    has_method: 0,
}; AREL_VISIT_CACHE_CAP];

static mut id_ivar_dispatch: ID = 0;
static mut id_orig_arel_visit: ID = 0;
static mut id_ivar_str: ID = 0;
static mut id_ivar_bind_index: ID = 0;
static mut id_ivar_binds: ID = 0;
static mut id_ivar_left: ID = 0;
static mut id_ivar_right: ID = 0;
static mut id_orig_arel_plain_lshift: ID = 0;
static mut id_orig_arel_sql_add_bind: ID = 0;
static mut id_orig_arel_bind_add_bind: ID = 0;
static mut id_orig_arel_comp_lshift: ID = 0;
static mut id_orig_arel_comp_add_bind: ID = 0;

static mut rubun_cArelPlainStr: VALUE = QNIL;
static mut rubun_cArelSQLStr: VALUE = QNIL;
static mut rubun_cArelBind: VALUE = QNIL;
static mut rubun_cArelComposite: VALUE = QNIL;
static mut rubun_cArelSQLite: VALUE = QNIL;
static mut rubun_cArelPG: VALUE = QNIL;
static mut rubun_cArelBindParam: VALUE = QNIL;

#[inline(always)]
unsafe fn rubun_arel_comp_add_pg_bind(comp: VALUE, bind_val: VALUE) -> bool {
    static mut ivc_left: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_right: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_bi: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_lstr: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_binds: RubunIvarCache = RubunIvarCache::new();
    let left = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_left), comp, id_ivar_left);
    let right = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_right), comp, id_ivar_right);
    if !special_const_p(left)
        && !special_const_p(right)
        && rbasic_class(left) == rubun_cArelSQLStr
        && rbasic_class(right) == rubun_cArelBind
    {
        let bi = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bi), left, id_ivar_bind_index);
        let s = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lstr), left, id_ivar_str);
        let binds = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_binds), right, id_ivar_binds);
        if fixnum_p(bi) && rb_type_p(s, RUBY_T_STRING) && exact_ary_p(binds) {
            let n = fix2long(bi);
            if n >= 1 && n < 1_000_000_000 {
                let mut buf = [0u8; 24];
                let mut tmp = n as u64;
                let mut digits = [0u8; 20];
                let mut dlen = 0usize;
                while tmp > 0 {
                    digits[dlen] = b'0' + (tmp % 10) as u8;
                    tmp /= 10;
                    dlen += 1;
                }
                buf[0] = b'$';
                let mut k = 0usize;
                while k < dlen {
                    buf[1 + k] = digits[dlen - 1 - k];
                    k += 1;
                }
                rb_str_cat(s, buf.as_ptr() as *const c_char, (1 + dlen) as c_long);
                rubun_ivar_set_ic(
                    ptr::addr_of_mut!(ivc_bi),
                    left,
                    id_ivar_bind_index,
                    long2fix(n + 1),
                );
                rb_ary_push(binds, bind_val);
                return true;
            }
        }
    }
    false
}

#[inline(always)]
unsafe fn rubun_arel_comp_add_qmark_bind(comp: VALUE, bind_val: VALUE) -> bool {
    static mut ivc_left: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_right: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_bi: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_lstr: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_binds: RubunIvarCache = RubunIvarCache::new();
    let left = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_left), comp, id_ivar_left);
    let right = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_right), comp, id_ivar_right);
    if !special_const_p(left)
        && !special_const_p(right)
        && rbasic_class(left) == rubun_cArelSQLStr
        && rbasic_class(right) == rubun_cArelBind
    {
        let bi = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bi), left, id_ivar_bind_index);
        let s = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lstr), left, id_ivar_str);
        let binds = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_binds), right, id_ivar_binds);
        if fixnum_p(bi) && rb_type_p(s, RUBY_T_STRING) && exact_ary_p(binds) {
            rb_str_cat(s, c"?".as_ptr(), 1);
            rubun_ivar_set_ic(
                ptr::addr_of_mut!(ivc_bi),
                left,
                id_ivar_bind_index,
                long2fix(fix2long(bi) + 1),
            );
            rb_ary_push(binds, bind_val);
            return true;
        }
    }
    false
}

unsafe extern "C" fn rubun_arel_visitor_visit(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc_disp: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_bp_val: RubunIvarCache = RubunIvarCache::new();
    if argc == 1 || argc == 2 {
        let object = *argv;
        let collector = if argc == 2 { *argv.offset(1) } else { QNIL };
        let ok = rb_obj_class(object);
        let vk = rb_class_of(self_val);

        if rtest(collector) {
            /* Ultra-fast SQLite & PostgreSQL bind fusion */
            if (vk == rubun_cArelSQLite || (!nil_p(rubun_cArelPG) && vk == rubun_cArelPG))
                && !special_const_p(collector)
                && rbasic_class(collector) == rubun_cArelComposite
            {
                let is_pg = !nil_p(rubun_cArelPG) && vk == rubun_cArelPG;
                if ok == rubun_cAttrFromDB
                    || ok == rubun_cAttrFromUser
                    || ok == rubun_cAttrWithCast
                {
                    let ok_fused = if is_pg {
                        rubun_arel_comp_add_pg_bind(collector, object)
                    } else {
                        rubun_arel_comp_add_qmark_bind(collector, object)
                    };
                    if ok_fused {
                        return collector;
                    }
                } else if ok == rubun_cArelBindParam {
                    let bval =
                        rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bp_val), object, id_ivar_value);
                    let ok_fused = if is_pg {
                        rubun_arel_comp_add_pg_bind(collector, bval)
                    } else {
                        rubun_arel_comp_add_qmark_bind(collector, bval)
                    };
                    if ok_fused {
                        return collector;
                    }
                }
            }
            let slot = ((((vk as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                ^ (((ok as u64) >> 4).wrapping_mul(0xbf58_476d_1ce4_e5b9)))
                as usize
                & (AREL_VISIT_CACHE_CAP - 1);
            let ce = &mut arel_visit_cache[slot];
            if ce.visitor_klass == vk && ce.obj_klass == ok && ce.mid != 0 {
                let ep = rubun_epoch_for_id(ce.mid);
                if ce.epoch == ep {
                    if let Some(f2) = ce.fn2 {
                        return f2(self_val, object, collector);
                    }
                    if ce.has_method != 0 {
                        let a2 = [object, collector];
                        return rb_funcallv(self_val, ce.mid, 2, a2.as_ptr());
                    }
                }
            }
            let disp =
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_disp), self_val, id_ivar_dispatch);
            if exact_hash_p(disp) {
                let sym = rb_hash_lookup2(disp, ok, QUNDEF);
                if symbol_p(sym) {
                    let mid = sym2id(sym);
                    let ep = rubun_epoch_for_id(mid);
                    let e = local_resolve_aot_mro(vk, mid);
                    if !e.is_null() && (*e).fast_arity == 2 && !(*e).fast_fn.is_null() {
                        let f2: RubunFn2 = mem::transmute((*e).fast_fn);
                        if rubun_is_permanent_class(vk) && rubun_is_permanent_class(ok) {
                            ce.visitor_klass = vk;
                            ce.obj_klass = ok;
                            ce.epoch = ep;
                            ce.mid = mid;
                            ce.fn2 = Some(f2);
                            ce.has_method = 1;
                            rubun_gc_pin_class(vk);
                            rubun_gc_pin_class(ok);
                        }
                        return f2(self_val, object, collector);
                    }
                    if rb_obj_respond_to(self_val, mid, 1) != 0 {
                        if rubun_is_permanent_class(vk) && rubun_is_permanent_class(ok) {
                            ce.visitor_klass = vk;
                            ce.obj_klass = ok;
                            ce.epoch = ep;
                            ce.mid = mid;
                            ce.fn2 = None;
                            ce.has_method = 1;
                            rubun_gc_pin_class(vk);
                            rubun_gc_pin_class(ok);
                        }
                        let a2 = [object, collector];
                        return rb_funcallv(self_val, mid, 2, a2.as_ptr());
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_arel_visit, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_arel_plain_lshift(self_val: VALUE, str_val: VALUE) -> VALUE {
    static mut ivc_str: RubunIvarCache = RubunIvarCache::new();
    if exact_str_p(str_val) {
        let s = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_str), self_val, id_ivar_str);
        if rb_type_p(s, RUBY_T_STRING) {
            rb_str_buf_append(s, str_val);
            return self_val;
        }
    }
    rb_funcallv(self_val, id_orig_arel_plain_lshift, 1, &str_val)
}

unsafe extern "C" fn rubun_arel_bind_lshift(self_val: VALUE, _str_val: VALUE) -> VALUE {
    self_val
}

unsafe extern "C" fn rubun_arel_bind_add_bind(self_val: VALUE, bind: VALUE) -> VALUE {
    static mut ivc_binds: RubunIvarCache = RubunIvarCache::new();
    let binds = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_binds), self_val, id_ivar_binds);
    if exact_ary_p(binds) {
        rb_ary_push(binds, bind);
        return self_val;
    }
    rb_funcallv(self_val, id_orig_arel_bind_add_bind, 1, &bind)
}

unsafe extern "C" fn rubun_arel_sql_add_bind(self_val: VALUE, bind: VALUE) -> VALUE {
    static mut ivc_bi: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_str: RubunIvarCache = RubunIvarCache::new();
    if rb_block_given_p() != 0 {
        let bi = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bi), self_val, id_ivar_bind_index);
        if fixnum_p(bi) {
            let ph = rb_yield(bi);
            let s = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_str), self_val, id_ivar_str);
            if rb_type_p(s, RUBY_T_STRING) && exact_str_p(ph) {
                rb_str_buf_append(s, ph);
            } else {
                rb_funcallv(self_val, rubun_id_lshift, 1, &ph);
            }
            rubun_ivar_set_ic(
                ptr::addr_of_mut!(ivc_bi),
                self_val,
                id_ivar_bind_index,
                long2fix(fix2long(bi) + 1),
            );
            return self_val;
        }
    }
    rb_funcall_passing_block(self_val, id_orig_arel_sql_add_bind, 1, &bind)
}

unsafe extern "C" fn rubun_arel_comp_lshift(self_val: VALUE, str_val: VALUE) -> VALUE {
    static mut ivc_left: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_right: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_lstr: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cArelComposite && exact_str_p(str_val) {
        let left = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_left), self_val, id_ivar_left);
        let right = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_right), self_val, id_ivar_right);
        if !special_const_p(left)
            && !special_const_p(right)
            && (rbasic_class(left) == rubun_cArelSQLStr
                || rbasic_class(left) == rubun_cArelPlainStr)
            && rbasic_class(right) == rubun_cArelBind
        {
            let s = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lstr), left, id_ivar_str);
            if exact_str_p(s) {
                rb_str_buf_append(s, str_val);
                return self_val;
            }
        }
    }
    rb_funcallv(self_val, id_orig_arel_comp_lshift, 1, &str_val)
}

unsafe extern "C" fn rubun_arel_comp_add_bind(self_val: VALUE, bind: VALUE) -> VALUE {
    static mut ivc_left: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_right: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_bi: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_lstr: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_binds: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cArelComposite && rb_block_given_p() != 0 {
        let left = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_left), self_val, id_ivar_left);
        let right = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_right), self_val, id_ivar_right);
        if !special_const_p(left)
            && !special_const_p(right)
            && rbasic_class(left) == rubun_cArelSQLStr
            && rbasic_class(right) == rubun_cArelBind
        {
            let bi = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_bi), left, id_ivar_bind_index);
            let binds = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_binds), right, id_ivar_binds);
            if fixnum_p(bi) && exact_ary_p(binds) {
                let ph = rb_yield(bi);
                let s = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lstr), left, id_ivar_str);
                if rb_type_p(s, RUBY_T_STRING) && exact_str_p(ph) {
                    rb_str_buf_append(s, ph);
                } else {
                    rb_funcallv(left, rubun_id_lshift, 1, &ph);
                }
                rubun_ivar_set_ic(
                    ptr::addr_of_mut!(ivc_bi),
                    left,
                    id_ivar_bind_index,
                    long2fix(fix2long(bi) + 1),
                );
                rb_ary_push(binds, bind);
                return self_val;
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_arel_comp_add_bind, 1, &bind)
}

/* ── ActiveModel::Type::SerializeCastValue.serialize ────────────────────── */

static mut rubun_mSCV: VALUE = QNIL;
static mut rubun_mSCVDefault: VALUE = QNIL;
static mut id_ivar_scv_compat: ID = 0;
static mut id_serialize_cast_value_m: ID = 0;
static mut id_serialize_m: ID = 0;
static mut id_orig_scv_serialize: ID = 0;
static mut scv_default_cache: [PredCacheEntry; PRED_CACHE_CAP] = [PredCacheEntry {
    klass: 0,
    epoch: 0,
    is_custom: 0,
}; PRED_CACHE_CAP];

unsafe extern "C" fn rubun_scv_serialize(self_val: VALUE, type_val: VALUE, value: VALUE) -> VALUE {
    if !special_const_p(type_val)
        && !nil_p(rubun_mSCV)
        && rtest(rb_obj_is_kind_of(type_val, rubun_mSCV))
    {
        let tk = rbasic_class(type_val);
        let compat = rb_attr_get(tk, id_ivar_scv_compat);
        if compat == QTRUE {
            if !nil_p(rubun_mSCVDefault)
                && !local_pred_is_custom(
                    scv_default_cache.as_mut_ptr(),
                    tk,
                    id_serialize_cast_value_m,
                    rubun_mSCVDefault,
                )
            {
                return value;
            }
            return rb_funcallv(type_val, id_serialize_cast_value_m, 1, &value);
        }
        if compat == QFALSE {
            return rb_funcallv(type_val, id_serialize_m, 1, &value);
        }
    }
    let args2 = [type_val, value];
    rb_funcallv(self_val, id_orig_scv_serialize, 2, args2.as_ptr())
}

/* ── ActiveSupport::ParameterFilter ─────────────────────────────────────── */

static mut id_ivar_no_filters: ID = 0;
static mut id_ivar_regexps: ID = 0;
static mut id_ivar_deep_regexps: ID = 0;
static mut id_ivar_blocks: ID = 0;
static mut id_ivar_mask: ID = 0;
static mut id_ivar_pf_cache: ID = 0;
static mut id_orig_pf_vfk: ID = 0;
static mut id_orig_pf_filter_param: ID = 0;

#[inline(always)]
unsafe fn rubun_pf_key_matches_regexps(self_val: VALUE, regexps: VALUE, key_str: VALUE) -> bool {
    static mut ivc_pfc: RubunIvarCache = RubunIvarCache::new();
    let mut cache = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_pfc), self_val, id_ivar_pf_cache);
    if exact_hash_p(cache) {
        let hit = rb_hash_lookup2(cache, key_str, QUNDEF);
        if hit != QUNDEF {
            return rtest(hit);
        }
    } else {
        cache = rb_hash_new();
        rubun_ivar_set_ic(
            ptr::addr_of_mut!(ivc_pfc),
            self_val,
            id_ivar_pf_cache,
            cache,
        );
    }
    let mut matched = false;
    let n = rarray_len(regexps);
    let mut i: isize = 0;
    while i < n {
        let re = rarray_aref(regexps, i);
        if rtest(rb_funcallv(re, rubun_id_match_p, 1, &key_str)) {
            matched = true;
            break;
        }
        i += 1;
    }
    if rhash_size(cache) < 512 {
        let fk = if obj_frozen(key_str) {
            key_str
        } else {
            rb_str_new_frozen(key_str)
        };
        rb_hash_aset(cache, fk, if matched { QTRUE } else { QFALSE });
    }
    matched
}

#[inline(always)]
unsafe fn rubun_pf_vfk_fast(
    self_val: VALUE,
    key: VALUE,
    value: VALUE,
    full_parent_key: VALUE,
    orig_params: VALUE,
) -> VALUE {
    static mut ivc_deep: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_res: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_blocks: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_mask: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(full_parent_key) {
        return QUNDEF;
    }
    let deep = rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_deep),
        self_val,
        id_ivar_deep_regexps,
    );
    if rtest(deep) {
        return QUNDEF;
    }
    let regexps = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_res), self_val, id_ivar_regexps);
    if !rb_type_p(regexps, RUBY_T_ARRAY) {
        return QUNDEF;
    }

    let ks = if exact_str_p(key) {
        key
    } else if symbol_p(key) {
        rb_sym2str(key)
    } else {
        QNIL
    };
    if nil_p(ks) {
        return QUNDEF;
    }

    if rarray_len(regexps) > 0 && rubun_pf_key_matches_regexps(self_val, regexps, ks) {
        return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_mask), self_val, id_ivar_mask);
    }
    if !special_const_p(value) {
        if rb_type_p(value, RUBY_T_HASH)
            || rb_type_p(value, RUBY_T_ARRAY)
            || rtest(rb_obj_is_kind_of(value, rb_cHash))
            || rtest(rb_obj_is_kind_of(value, rb_cArray))
        {
            return QUNDEF;
        }
    }
    let blocks = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_blocks), self_val, id_ivar_blocks);
    if nil_p(blocks) {
        return value;
    }
    if rb_type_p(blocks, RUBY_T_ARRAY) {
        let dk = if exact_str_p(key) {
            rb_str_dup(key)
        } else {
            key
        };
        let dv = if exact_str_p(value) {
            rb_str_dup(value)
        } else if nil_p(value)
            || value == QFALSE
            || value == QTRUE
            || fixnum_p(value)
            || rb_float_type_p(value)
            || symbol_p(value)
        {
            value
        } else {
            return QUNDEF;
        };
        let bn = rarray_len(blocks);
        let mut i: isize = 0;
        while i < bn {
            let b = rarray_aref(blocks, i);
            if rtest(rb_obj_is_proc(b)) {
                if rb_proc_arity(b) == 2 {
                    let a2 = [dk, dv];
                    rb_proc_call_with_block(b, 2, a2.as_ptr(), QNIL);
                } else {
                    let a3 = [dk, dv, orig_params];
                    rb_proc_call_with_block(b, 3, a3.as_ptr(), QNIL);
                }
            } else {
                let a2 = [dk, dv];
                rb_funcallv(b, rubun_id_call, 2, a2.as_ptr());
            }
            i += 1;
        }
        return dv;
    }
    QUNDEF
}

pub(crate) unsafe extern "C" fn rubun_pf_filter_param(self_val: VALUE, key: VALUE, value: VALUE) -> VALUE {
    static mut ivc_nf: RubunIvarCache = RubunIvarCache::new();
    if rtest(rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_nf),
        self_val,
        id_ivar_no_filters,
    )) {
        return value;
    }
    let r = rubun_pf_vfk_fast(self_val, key, value, QNIL, QNIL);
    if r != QUNDEF {
        return r;
    }
    let a2 = [key, value];
    rb_funcallv(self_val, id_orig_pf_filter_param, 2, a2.as_ptr())
}

unsafe extern "C" fn rubun_pf_value_for_key(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc >= 2 && argc <= 4 {
        let fpk = if argc >= 3 { *argv.offset(2) } else { QNIL };
        let op = if argc >= 4 { *argv.offset(3) } else { QNIL };
        let r = rubun_pf_vfk_fast(self_val, *argv, *argv.offset(1), fpk, op);
        if r != QUNDEF {
            return r;
        }
    }
    rb_funcallv(self_val, id_orig_pf_vfk, argc, argv as *const VALUE)
}

/* ── ActiveRecord Schema, SQLite3::Quoting, & Connection Fast Paths ─────── */

static mut id_ivar_columns_hash: ID = 0;
static mut id_orig_ms_col_for_attr: ID = 0;
static mut id_orig_ar_col_for_attr: ID = 0;
static mut id_orig_sqlite_type_cast: ID = 0;
static mut id_orig_ar_conn_stack: ID = 0;
static mut id_orig_ar_conn_handler: ID = 0;
static mut rubun_sym_ar_conn_stack: VALUE = QNIL;
static mut rubun_sym_ar_conn_handler: VALUE = QNIL;
static mut id_default_conn_handler_m: ID = 0;

unsafe extern "C" fn rubun_ms_col_for_attr(self_val: VALUE, name: VALUE) -> VALUE {
    let s = if exact_str_p(name) {
        name
    } else if symbol_p(name) {
        rb_sym2str(name)
    } else {
        QNIL
    };
    if !nil_p(s) {
        let ch = rb_attr_get(self_val, id_ivar_columns_hash);
        if exact_hash_p(ch) {
            let col = rb_hash_lookup2(ch, s, QUNDEF);
            if col != QUNDEF {
                return col;
            }
        }
    }
    rb_funcallv(self_val, id_orig_ms_col_for_attr, 1, &name)
}

unsafe extern "C" fn rubun_ar_col_for_attr(self_val: VALUE, name: VALUE) -> VALUE {
    let s = if exact_str_p(name) {
        name
    } else if symbol_p(name) {
        rb_sym2str(name)
    } else {
        QNIL
    };
    if !nil_p(s) {
        let ch = rb_attr_get(rb_obj_class(self_val), id_ivar_columns_hash);
        if exact_hash_p(ch) {
            let col = rb_hash_lookup2(ch, s, QUNDEF);
            if col != QUNDEF {
                return col;
            }
        }
    }
    rb_funcallv(self_val, id_orig_ar_col_for_attr, 1, &name)
}

unsafe extern "C" fn rubun_sqlite_type_cast(self_val: VALUE, val: VALUE) -> VALUE {
    if nil_p(val) || fixnum_p(val) || rb_float_type_p(val) {
        return val;
    }
    if val == QTRUE {
        return int2fix(1);
    }
    if val == QFALSE {
        return int2fix(0);
    }
    if exact_str_p(val) {
        if rb_enc_get_index(val) != rb_ascii8bit_encindex() {
            return val;
        }
    } else if symbol_p(val) {
        return rb_sym2str(val);
    }
    rb_funcallv(self_val, id_orig_sqlite_type_cast, 1, &val)
}

static mut id_orig_ar_current_role: ID = 0;
static mut id_orig_ar_current_shard: ID = 0;
static mut id_orig_ar_current_preventing_writes: ID = 0;
static mut id_orig_ar_preventing_writes_p: ID = 0;
static mut id_default_role_m: ID = 0;
static mut id_default_shard_m: ID = 0;
static mut rubun_cConcurrentArray: VALUE = QNIL;
static mut rubun_sym_role: VALUE = QNIL;
static mut rubun_sym_shard: VALUE = QNIL;
static mut rubun_sym_prevent_writes: VALUE = QNIL;
static mut rubun_sym_klasses: VALUE = QNIL;
static mut rubun_sym_strict: VALUE = QNIL;

#[inline(always)]
unsafe fn rubun_is_conn_stack_ary(v: VALUE) -> bool {
    if !rb_type_p(v, RUBY_T_ARRAY) {
        return false;
    }
    let cls = rbasic_class(v);
    cls == rb_cArray || (!nil_p(rubun_cConcurrentArray) && cls == rubun_cConcurrentArray)
}

/// Fast C lookup on ActiveRecord::Base.connected_to_stack (which is a Concurrent::Array in Rails 8.1!).
/// Returns:
///   Some(Some(val)) => matched entry for ActiveRecord::Base, return val immediately
///   Some(None)      => stack empty or no entry set this key, use default
///   None            => non-standard entry or subclass-specific klasses, fall back to Ruby
#[inline(never)]
#[cold]
unsafe fn rubun_ar_stack_lookup_nonempty(
    st: VALUE,
    key_sym: VALUE,
    allow_false: bool,
) -> Option<Option<VALUE>> {
    if !rubun_is_conn_stack_ary(st) {
        return None;
    }
    let len = rarray_len(st);
    if len == 0 {
        return Some(None);
    }
    let mut i = len - 1;
    loop {
        let entry = rarray_aref(st, i);
        if !exact_hash_p(entry) {
            return None;
        }
        let val = rb_hash_lookup2(entry, key_sym, QUNDEF);
        let present = if allow_false {
            val != QUNDEF && !nil_p(val)
        } else {
            val != QUNDEF && rtest(val)
        };
        if present {
            let klasses = rb_hash_lookup2(entry, rubun_sym_klasses, QUNDEF);
            if !rubun_is_conn_stack_ary(klasses) {
                return None;
            }
            let klen = rarray_len(klasses);
            let mut j = 0;
            while j < klen {
                if rarray_aref(klasses, j) == rubun_cARBase {
                    return Some(Some(val));
                }
                j += 1;
            }
            return None;
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    Some(None)
}

#[inline(always)]
unsafe fn rubun_ar_stack_lookup(
    st: VALUE,
    key_sym: VALUE,
    allow_false: bool,
) -> Option<Option<VALUE>> {
    if nil_p(st) || (exact_ary_p(st) && rarray_len(st) == 0) {
        return Some(None);
    }
    rubun_ar_stack_lookup_nonempty(st, key_sym, allow_false)
}

unsafe extern "C" fn rubun_ar_connected_to_stack(self_val: VALUE) -> VALUE {
    if !nil_p(rubun_mIES) {
        let v = rubun_ies_aref(rubun_mIES, rubun_sym_ar_conn_stack);
        if rtest(v) {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_ar_conn_stack, 0, ptr::null())
}

unsafe extern "C" fn rubun_ar_current_role(self_val: VALUE) -> VALUE {
    if !nil_p(rubun_mIES) && !nil_p(rubun_cARBase) {
        let st = rubun_ies_aref(rubun_mIES, rubun_sym_ar_conn_stack);
        match rubun_ar_stack_lookup(st, rubun_sym_role, false) {
            Some(Some(val)) => return val,
            Some(None) => return rb_funcallv(self_val, id_default_role_m, 0, ptr::null()),
            None => {}
        }
    }
    rb_funcallv(self_val, id_orig_ar_current_role, 0, ptr::null())
}

unsafe extern "C" fn rubun_ar_current_shard(self_val: VALUE) -> VALUE {
    if !nil_p(rubun_mIES) && !nil_p(rubun_cARBase) {
        let st = rubun_ies_aref(rubun_mIES, rubun_sym_ar_conn_stack);
        match rubun_ar_stack_lookup(st, rubun_sym_shard, false) {
            Some(Some(val)) => return val,
            Some(None) => return rb_funcallv(self_val, id_default_shard_m, 0, ptr::null()),
            None => {}
        }
    }
    rb_funcallv(self_val, id_orig_ar_current_shard, 0, ptr::null())
}

unsafe extern "C" fn rubun_ar_current_preventing_writes(self_val: VALUE) -> VALUE {
    if !nil_p(rubun_mIES) && !nil_p(rubun_cARBase) {
        let st = rubun_ies_aref(rubun_mIES, rubun_sym_ar_conn_stack);
        match rubun_ar_stack_lookup(st, rubun_sym_prevent_writes, true) {
            Some(Some(val)) => return val,
            Some(None) => return QFALSE,
            None => {}
        }
    }
    rb_funcallv(self_val, id_orig_ar_current_preventing_writes, 0, ptr::null())
}

unsafe extern "C" fn rubun_ar_preventing_writes_p(self_val: VALUE, class_name: VALUE) -> VALUE {
    if !nil_p(rubun_mIES) && !nil_p(rubun_cARBase) {
        let st = rubun_ies_aref(rubun_mIES, rubun_sym_ar_conn_stack);
        match rubun_ar_stack_lookup(st, rubun_sym_prevent_writes, true) {
            Some(Some(val)) => return val,
            Some(None) => return QFALSE,
            None => {}
        }
    }
    rb_funcallv(self_val, id_orig_ar_preventing_writes_p, 1, &class_name)
}

/* ── Flyweight Arel::Table#[] Cache (eliminates 888/296/252 Attribute allocs/req!) ── */
static mut rubun_cArelTable: VALUE = QNIL;
static mut rubun_cArelAttr: VALUE = QNIL;
static mut id_orig_arel_table_aref: ID = 0;
static mut id_ivar_arel_klass: ID = 0;
static mut id_ivar_rubun_attr_cache: ID = 0;

unsafe extern "C" fn rubun_arel_table_aref(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    static mut ivc_klass: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_cache: RubunIvarCache = RubunIvarCache::new();
    static mut ic_aliases: RubunIC = RubunIC::new();

    if argc == 1 && !special_const_p(self_val) && rbasic_class(self_val) == rubun_cArelTable {
        let raw_name = *argv;
        let name_str = if symbol_p(raw_name) {
            rb_sym2str(raw_name)
        } else if exact_str_p(raw_name) {
            raw_name
        } else {
            QNIL
        };
        if !nil_p(name_str) {
            let klass = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_klass), self_val, id_ivar_arel_klass);
            let mut resolved = name_str;
            let mut alias_ok = true;
            if rtest(klass) {
                let aliases = rubun_ic_call0(ptr::addr_of_mut!(ic_aliases), klass, id_attribute_aliases_m);
                if exact_hash_p(aliases) {
                    if !rhash_empty_p(aliases) {
                        let a = rb_hash_lookup2(aliases, name_str, QUNDEF);
                        if a != QUNDEF && rtest(a) {
                            resolved = a;
                        }
                    }
                } else {
                    alias_ok = false;
                }
            }
            if alias_ok && exact_str_p(resolved) {
                let mut cache = rubun_ivar_get_ic(
                    ptr::addr_of_mut!(ivc_cache),
                    self_val,
                    id_ivar_rubun_attr_cache,
                );
                if exact_hash_p(cache) {
                    let hit = rb_hash_lookup2(cache, resolved, QUNDEF);
                    if hit != QUNDEF {
                        return hit;
                    }
                } else if nil_p(cache) && !obj_frozen(self_val) {
                    cache = rb_hash_new();
                    rubun_ivar_set_ic(
                        ptr::addr_of_mut!(ivc_cache),
                        self_val,
                        id_ivar_rubun_attr_cache,
                        cache,
                    );
                }
                if exact_hash_p(cache) {
                    let key_f = if obj_frozen(resolved) {
                        resolved
                    } else {
                        rb_str_new_frozen(resolved)
                    };
                    let args2 = [self_val, key_f];
                    let attr = rb_funcallv(rubun_cArelAttr, rubun_id_new, 2, args2.as_ptr());
                    rb_hash_aset(cache, key_f, attr);
                    return attr;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_arel_table_aref, argc, argv)
}

unsafe extern "C" fn rubun_ar_connection_handler(self_val: VALUE) -> VALUE {
    if !nil_p(rubun_mIES) {
        let v = rubun_ies_aref(rubun_mIES, rubun_sym_ar_conn_handler);
        if rtest(v) {
            return v;
        }
    }
    rb_funcallv(self_val, id_default_conn_handler_m, 0, ptr::null())
}

/* ── ActiveModel::Attribute Core, AttributeRegistration, SQLite Quoting, LogSubscriber, ScopeRegistry, Fanout ── */

static mut id_ivar_type: ID = 0;
static mut id_ivar_vfd: ID = 0;
static mut id_ivar_attribute_types: ID = 0;
pub(crate) static mut id_ivar_inspection_filter: ID = 0;
static mut id_ivar_groups_for: ID = 0;
static mut id_ivar_listeners: ID = 0;
static mut id_attribute_aliases_m: ID = 0;
static mut id_logger_m: ID = 0;

static mut id_orig_attr_from_db: ID = 0;
static mut id_orig_attr_with_vfd: ID = 0;
static mut id_orig_attr_vfd: ID = 0;
static mut id_orig_attr_orig_val: ID = 0;
static mut id_orig_attr_orig_vfd: ID = 0;
static mut id_orig_attr_changed_in_place: ID = 0;
static mut id_orig_attr_fdb_forgetting: ID = 0;
static mut id_orig_mt_change_to_attr: ID = 0;
static mut id_orig_am_attr_types: ID = 0;
static mut id_orig_am_resolve_attr: ID = 0;
static mut id_orig_am_type_for_attr: ID = 0;
static mut id_orig_ar_type_for_attr: ID = 0;
static mut id_orig_sqlite_qcn: ID = 0;
static mut id_orig_sqlite_qtn: ID = 0;
static mut id_orig_ls_filter: ID = 0;
static mut id_orig_scope_reg_inst: ID = 0;
static mut id_orig_fanout_groups_for: ID = 0;
static mut id_orig_fanout_build_handle: ID = 0;
static mut id_orig_bg_each: ID = 0;

pub(crate) static mut rubun_cParamFilter: VALUE = QNIL;
static mut rubun_cFanoutNullHandle: VALUE = QNIL;
static mut rubun_sqlite_qcn_map: VALUE = QNIL;
static mut rubun_sqlite_qtn_map: VALUE = QNIL;
static mut rubun_pg_qcn_map: VALUE = QNIL;
static mut rubun_pg_qtn_map: VALUE = QNIL;
static mut id_orig_pg_qcn: ID = 0;
static mut id_orig_pg_qtn: ID = 0;
static mut rubun_cASExecCtxRecord: VALUE = QNIL;
static mut rubun_sym_as_exec_ctx: VALUE = QNIL;
static mut id_ivar_current_attributes_instances: ID = 0;
static mut id_ivar_current_instances_key: ID = 0;
static mut id_orig_current_attrs_instance: ID = 0;
static mut rubun_cConnHandler: VALUE = QNIL;
static mut rubun_cPoolManager: VALUE = QNIL;
static mut rubun_cPoolConfig: VALUE = QNIL;
static mut id_ivar_conn_name_to_pm: ID = 0;
static mut id_ivar_role_to_shard: ID = 0;
static mut id_ivar_pool: ID = 0;
static mut id_orig_pool_config_pool: ID = 0;
static mut id_orig_ch_retrieve_pool: ID = 0;
static mut rubun_sym_ar_scope_reg: VALUE = QNIL;

#[inline(always)]
unsafe fn rubun_attr_alloc_from_db(
    name: VALUE,
    vbtc: VALUE,
    type_val: VALUE,
    val_opt: VALUE,
    has_val: bool,
) -> VALUE {
    let obj = rb_obj_alloc(rubun_cAttrFromDB);
    rb_ivar_set(obj, id_ivar_name, name);
    rb_ivar_set(obj, id_ivar_vbtc, vbtc);
    rb_ivar_set(obj, id_ivar_type, type_val);
    rb_ivar_set(obj, id_ivar_orig_attr, QNIL);
    if has_val && !nil_p(val_opt) {
        rb_ivar_set(obj, id_ivar_value, val_opt);
    }
    obj
}

unsafe extern "C" fn rubun_attr_from_database(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 3 || argc == 4) && !nil_p(rubun_cAttrFromDB) {
        let val_opt = if argc == 4 { *argv.offset(3) } else { QNIL };
        return rubun_attr_alloc_from_db(
            *argv,
            *argv.offset(1),
            *argv.offset(2),
            val_opt,
            argc == 4,
        );
    }
    rb_funcallv(self_val, id_orig_attr_from_db, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_attr_with_vfd(self_val: VALUE, val: VALUE) -> VALUE {
    static mut ivc_name: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_type: RubunIvarCache = RubunIvarCache::new();
    let k = rbasic_class(self_val);
    if (k == rubun_cAttrFromDB || k == rubun_cAttrFromUser || k == rubun_cAttrWithCast)
        && !nil_p(rubun_cAttrFromDB)
    {
        let name = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_name), self_val, id_ivar_name);
        let type_val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_type), self_val, id_ivar_type);
        return rubun_attr_alloc_from_db(name, val, type_val, QNIL, false);
    }
    rb_funcallv(self_val, id_orig_attr_with_vfd, 1, &val)
}

unsafe extern "C" fn rubun_attr_from_db_type_cast(self_val: VALUE, val: VALUE) -> VALUE {
    static mut ivc_type: RubunIvarCache = RubunIvarCache::new();
    let type_val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_type), self_val, id_ivar_type);
    rubun_fast_deserialize_val(type_val, val)
}

unsafe extern "C" fn rubun_attr_initialized_p(_self: VALUE) -> VALUE {
    QTRUE
}

unsafe extern "C" fn rubun_attr_came_from_user_p(_self: VALUE) -> VALUE {
    QFALSE
}

unsafe extern "C" fn rubun_attr_has_been_read_p(self_val: VALUE) -> VALUE {
    static mut ivc_val: RubunIvarCache = RubunIvarCache::new();
    rubun_ivar_defined_ic(ptr::addr_of_mut!(ivc_val), self_val, id_ivar_value)
}

#[inline(always)]
unsafe fn rubun_type_is_immutable_scalar(type_val: VALUE) -> bool {
    if special_const_p(type_val) {
        return false;
    }
    let tc = rbasic_class(type_val);
    tc == rubun_cTypeInteger
        || tc == rubun_cARTypeInteger
        || tc == rubun_cTypeImmutableString
        || tc == rubun_cTypeBoolean
        || tc == rubun_cTypeValue
}

#[inline(always)]
unsafe fn rubun_attr_changed_in_place_fast(self_val: VALUE) -> VALUE {
    static mut ivc_val: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_type: RubunIvarCache = RubunIvarCache::new();
    if !rtest(rubun_ivar_defined_ic(
        ptr::addr_of_mut!(ivc_val),
        self_val,
        id_ivar_value,
    )) {
        return QFALSE;
    }
    let type_val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_type), self_val, id_ivar_type);
    if rubun_type_is_immutable_scalar(type_val) {
        return QFALSE;
    }
    if !special_const_p(type_val) && rbasic_class(type_val) == rubun_cTypeString {
        let v = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_val), self_val, id_ivar_value);
        if nil_p(v) || fixnum_p(v) || v == QTRUE || v == QFALSE || symbol_p(v) {
            return QFALSE;
        }
    }
    QUNDEF
}

unsafe extern "C" fn rubun_attr_changed_in_place_p(self_val: VALUE) -> VALUE {
    let r = rubun_attr_changed_in_place_fast(self_val);
    if r != QUNDEF {
        return r;
    }
    rb_funcallv(self_val, id_orig_attr_changed_in_place, 0, ptr::null())
}

unsafe extern "C" fn rubun_attr_value_for_database(self_val: VALUE) -> VALUE {
    static mut ivc_vfd: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_type: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_val: RubunIvarCache = RubunIvarCache::new();
    let k = rbasic_class(self_val);
    if k == rubun_cAttrFromDB || k == rubun_cAttrFromUser || k == rubun_cAttrWithCast {
        let type_val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_type), self_val, id_ivar_type);
        if rtest(rubun_ivar_defined_ic(
            ptr::addr_of_mut!(ivc_vfd),
            self_val,
            id_ivar_vfd,
        )) {
            if k == rubun_cAttrWithCast || rubun_type_is_immutable_scalar(type_val) {
                return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vfd), self_val, id_ivar_vfd);
            }
            let v = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_val), self_val, id_ivar_value);
            let vfd = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vfd), self_val, id_ivar_vfd);
            if !special_const_p(type_val)
                && rbasic_class(type_val) == rubun_cTypeString
                && exact_str_p(vfd)
                && exact_str_p(v)
                && rb_str_equal(vfd, v) == QTRUE
            {
                return vfd;
            }
            return rb_funcallv(self_val, id_orig_attr_vfd, 0, ptr::null());
        }
        let val = rubun_attr_value(self_val);
        let vfd = if k == rubun_cAttrFromUser && !nil_p(rubun_mSCV) {
            rubun_scv_serialize(rubun_mSCV, type_val, val)
        } else if !special_const_p(type_val)
            && (rbasic_class(type_val) == rubun_cTypeValue
                || ((rbasic_class(type_val) == rubun_cTypeImmutableString
                    || rbasic_class(type_val) == rubun_cTypeString)
                    && (nil_p(val) || exact_str_p(val))))
        {
            val
        } else {
            rb_funcallv(type_val, id_serialize_m, 1, &val)
        };
        rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_vfd), self_val, id_ivar_vfd, vfd);
        return vfd;
    }
    rb_funcallv(self_val, id_orig_attr_vfd, 0, ptr::null())
}

unsafe extern "C" fn rubun_attr_original_value(self_val: VALUE) -> VALUE {
    static mut ivc_oa: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_vbtc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_type: RubunIvarCache = RubunIvarCache::new();
    let mut cur = self_val;
    for _ in 0..8 {
        if special_const_p(cur) {
            return rb_funcallv(self_val, id_orig_attr_orig_val, 0, ptr::null());
        }
        let k = rbasic_class(cur);
        if k != rubun_cAttrFromDB && k != rubun_cAttrFromUser && k != rubun_cAttrWithCast {
            return if cur == self_val {
                rb_funcallv(self_val, id_orig_attr_orig_val, 0, ptr::null())
            } else {
                rb_funcallv(cur, id_original_value_m, 0, ptr::null())
            };
        }
        let oa = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_oa), cur, id_ivar_orig_attr);
        if !rtest(oa) {
            let vbtc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vbtc), cur, id_ivar_vbtc);
            if k == rubun_cAttrFromDB {
                let type_val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_type), cur, id_ivar_type);
                return rubun_fast_deserialize_val(type_val, vbtc);
            }
            if k == rubun_cAttrWithCast {
                return vbtc;
            }
            return rb_funcallv(cur, id_orig_attr_orig_val, 0, ptr::null());
        }
        cur = oa;
    }
    rb_funcallv(self_val, id_orig_attr_orig_val, 0, ptr::null())
}

unsafe extern "C" fn rubun_attr_orig_vfd(self_val: VALUE) -> VALUE {
    static mut ivc_oa: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_vbtc: RubunIvarCache = RubunIvarCache::new();
    let mut cur = self_val;
    for _ in 0..8 {
        if special_const_p(cur) {
            break;
        }
        let k = rbasic_class(cur);
        if k != rubun_cAttrFromDB && k != rubun_cAttrFromUser && k != rubun_cAttrWithCast {
            break;
        }
        let oa = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_oa), cur, id_ivar_orig_attr);
        if !rtest(oa) {
            if k == rubun_cAttrFromDB {
                return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vbtc), cur, id_ivar_vbtc);
            }
            break;
        }
        cur = oa;
    }
    rb_funcallv(self_val, id_orig_attr_orig_vfd, 0, ptr::null())
}

unsafe extern "C" fn rubun_attr_fdb_forgetting(self_val: VALUE) -> VALUE {
    static mut ivc_vfd: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_name: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_vbtc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_type: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == rubun_cAttrFromDB && !nil_p(rubun_cAttrFromDB) {
        if !rtest(rubun_ivar_defined_ic(
            ptr::addr_of_mut!(ivc_vfd),
            self_val,
            id_ivar_vfd,
        )) && rubun_attr_changed_in_place_fast(self_val) == QFALSE
        {
            let name = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_name), self_val, id_ivar_name);
            let vbtc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vbtc), self_val, id_ivar_vbtc);
            let type_val =
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_type), self_val, id_ivar_type);
            return rubun_attr_alloc_from_db(name, vbtc, type_val, QNIL, false);
        }
    }
    rb_funcallv(self_val, id_orig_attr_fdb_forgetting, 0, ptr::null())
}

unsafe extern "C" fn rubun_mt_change_to_attr(self_val: VALUE, attr_name: VALUE) -> VALUE {
    if rubun_mt_changed_fast1(self_val, attr_name) == QFALSE {
        return QNIL;
    }
    rb_funcallv(self_val, id_orig_mt_change_to_attr, 1, &attr_name)
}

/* ── ActiveModel::AttributeRegistration & AttributeMethods ──────────────── */

unsafe extern "C" fn rubun_am_attribute_types(self_val: VALUE) -> VALUE {
    let v = rb_attr_get(self_val, id_ivar_attribute_types);
    if rtest(v) {
        return v;
    }
    rb_funcallv(self_val, id_orig_am_attr_types, 0, ptr::null())
}

#[inline(always)]
unsafe fn rubun_resolve_attr_name_fast(klass: VALUE, name: VALUE) -> VALUE {
    static mut ic_aa: RubunIC = RubunIC::new();
    let s = if exact_str_p(name) {
        name
    } else if symbol_p(name) {
        rb_sym2str(name)
    } else {
        QUNDEF
    };
    if s == QUNDEF {
        return QUNDEF;
    }
    let aliases = rubun_ic_call0(ptr::addr_of_mut!(ic_aa), klass, id_attribute_aliases_m);
    if exact_hash_p(aliases) {
        if rhash_empty_p(aliases) {
            return s;
        }
        let mapped = rb_hash_lookup2(aliases, s, QUNDEF);
        return if mapped != QUNDEF { mapped } else { s };
    }
    QUNDEF
}

unsafe extern "C" fn rubun_am_resolve_attr_name(self_val: VALUE, name: VALUE) -> VALUE {
    let r = rubun_resolve_attr_name_fast(self_val, name);
    if r != QUNDEF {
        return r;
    }
    rb_funcallv(self_val, id_orig_am_resolve_attr, 1, &name)
}

unsafe extern "C" fn rubun_am_type_for_attr(self_val: VALUE, name: VALUE) -> VALUE {
    if rb_block_given_p() == 0 {
        let rname = rubun_resolve_attr_name_fast(self_val, name);
        if rname != QUNDEF {
            let at = rb_attr_get(self_val, id_ivar_attribute_types);
            if exact_hash_p(at) {
                return rb_hash_aref(at, rname);
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_am_type_for_attr, 1, &name)
}

unsafe extern "C" fn rubun_am_type_for_attr_nb(self_val: VALUE, name: VALUE) -> VALUE {
    let rname = rubun_resolve_attr_name_fast(self_val, name);
    if rname != QUNDEF {
        let at = rb_attr_get(self_val, id_ivar_attribute_types);
        if exact_hash_p(at) {
            return rb_hash_aref(at, rname);
        }
    }
    rb_funcallv(self_val, id_orig_am_type_for_attr, 1, &name)
}

unsafe extern "C" fn rubun_ar_type_for_attr(self_val: VALUE, name: VALUE) -> VALUE {
    if rb_block_given_p() == 0 {
        let klass = rb_obj_class(self_val);
        let rname = rubun_resolve_attr_name_fast(klass, name);
        if rname != QUNDEF {
            let at = rb_attr_get(klass, id_ivar_attribute_types);
            if exact_hash_p(at) {
                return rb_hash_aref(at, rname);
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_ar_type_for_attr, 1, &name)
}

unsafe extern "C" fn rubun_ar_type_for_attr_nb(self_val: VALUE, name: VALUE) -> VALUE {
    let klass = rb_obj_class(self_val);
    let rname = rubun_resolve_attr_name_fast(klass, name);
    if rname != QUNDEF {
        let at = rb_attr_get(klass, id_ivar_attribute_types);
        if exact_hash_p(at) {
            return rb_hash_aref(at, rname);
        }
    }
    rb_funcallv(self_val, id_orig_ar_type_for_attr, 1, &name)
}

/* ── SQLite3::Quoting#quote_column_name & #quote_table_name ─────────────── */

unsafe extern "C" fn rubun_sqlite_quote_col_cls(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(rubun_sqlite_qcn_map) {
        let back = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_back),
            rubun_sqlite_qcn_map,
            id_ivar_backend,
        );
        if exact_hash_p(back) {
            let v = rb_hash_lookup2(back, name, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(self_val, id_orig_sqlite_qcn, 1, &name)
}

unsafe extern "C" fn rubun_sqlite_quote_col_inst(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(rubun_sqlite_qcn_map) {
        let back = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_back),
            rubun_sqlite_qcn_map,
            id_ivar_backend,
        );
        if exact_hash_p(back) {
            let v = rb_hash_lookup2(back, name, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(rb_obj_class(self_val), id_orig_sqlite_qcn, 1, &name)
}

unsafe extern "C" fn rubun_sqlite_quote_tbl_cls(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(rubun_sqlite_qtn_map) {
        let back = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_back),
            rubun_sqlite_qtn_map,
            id_ivar_backend,
        );
        if exact_hash_p(back) {
            let v = rb_hash_lookup2(back, name, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(self_val, id_orig_sqlite_qtn, 1, &name)
}

unsafe extern "C" fn rubun_sqlite_quote_tbl_inst(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(rubun_sqlite_qtn_map) {
        let back = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_back),
            rubun_sqlite_qtn_map,
            id_ivar_backend,
        );
        if exact_hash_p(back) {
            let v = rb_hash_lookup2(back, name, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(rb_obj_class(self_val), id_orig_sqlite_qtn, 1, &name)
}

/* ── PostgreSQL::Quoting#quote_column_name & #quote_table_name ──────────── */

unsafe extern "C" fn rubun_pg_quote_col_cls(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(rubun_pg_qcn_map) {
        let back = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_back),
            rubun_pg_qcn_map,
            id_ivar_backend,
        );
        if exact_hash_p(back) {
            let v = rb_hash_lookup2(back, name, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(self_val, id_orig_pg_qcn, 1, &name)
}

unsafe extern "C" fn rubun_pg_quote_col_inst(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(rubun_pg_qcn_map) {
        let back = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_back),
            rubun_pg_qcn_map,
            id_ivar_backend,
        );
        if exact_hash_p(back) {
            let v = rb_hash_lookup2(back, name, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(rb_obj_class(self_val), id_orig_pg_qcn, 1, &name)
}

unsafe extern "C" fn rubun_pg_quote_tbl_cls(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(rubun_pg_qtn_map) {
        let back = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_back),
            rubun_pg_qtn_map,
            id_ivar_backend,
        );
        if exact_hash_p(back) {
            let v = rb_hash_lookup2(back, name, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(self_val, id_orig_pg_qtn, 1, &name)
}

unsafe extern "C" fn rubun_pg_quote_tbl_inst(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(rubun_pg_qtn_map) {
        let back = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_back),
            rubun_pg_qtn_map,
            id_ivar_backend,
        );
        if exact_hash_p(back) {
            let v = rb_hash_lookup2(back, name, QUNDEF);
            if v != QUNDEF {
                return v;
            }
        }
    }
    rb_funcallv(rb_obj_class(self_val), id_orig_pg_qtn, 1, &name)
}

/* ── ActiveSupport::CurrentAttributes.instance ──────────────────────────── */

unsafe extern "C" fn rubun_current_attrs_instance(self_val: VALUE) -> VALUE {
    static mut ivc_insts: RubunIvarCache = RubunIvarCache::new();
    if !nil_p(rubun_mIES) && !nil_p(rubun_cASExecCtxRecord) {
        let rec = rubun_ies_aref(rubun_mIES, rubun_sym_as_exec_ctx);
        if !special_const_p(rec) && rbasic_class(rec) == rubun_cASExecCtxRecord {
            let insts = rubun_ivar_get_ic(
                ptr::addr_of_mut!(ivc_insts),
                rec,
                id_ivar_current_attributes_instances,
            );
            let key = rb_attr_get(self_val, id_ivar_current_instances_key);
            if exact_hash_p(insts) && symbol_p(key) {
                let inst = rb_hash_lookup2(insts, key, QUNDEF);
                if inst != QUNDEF && rtest(inst) {
                    return inst;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_current_attrs_instance, 0, ptr::null())
}

/* ── ConnectionHandler#retrieve_connection_pool & PoolConfig#pool ───────── */

unsafe extern "C" fn rubun_pool_config_pool(self_val: VALUE) -> VALUE {
    static mut ivc_pool: RubunIvarCache = RubunIvarCache::new();
    if !special_const_p(self_val) && rbasic_class(self_val) == rubun_cPoolConfig {
        let p = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_pool), self_val, id_ivar_pool);
        if rtest(p) {
            return p;
        }
    }
    rb_funcallv(self_val, id_orig_pool_config_pool, 0, ptr::null())
}

unsafe extern "C" fn rubun_ch_retrieve_connection_pool(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc_pm_map: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_pm_back: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_rts: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_pool: RubunIvarCache = RubunIvarCache::new();

    if !special_const_p(self_val)
        && rbasic_class(self_val) == rubun_cConnHandler
        && (argc == 1 || (argc == 2 && rb_keyword_given_p() != 0))
    {
        let conn_name = *argv;
        let mut role = QUNDEF;
        let mut shard = QUNDEF;
        let mut strict = false;
        let mut ok = true;

        if argc == 2 {
            let kw = *argv.offset(1);
            if exact_hash_p(kw) {
                let mut seen: usize = 0;
                let r = rb_hash_lookup2(kw, rubun_sym_role, QUNDEF);
                if r != QUNDEF {
                    role = r;
                    seen += 1;
                }
                let s = rb_hash_lookup2(kw, rubun_sym_shard, QUNDEF);
                if s != QUNDEF {
                    shard = s;
                    seen += 1;
                }
                let st = rb_hash_lookup2(kw, rubun_sym_strict, QUNDEF);
                if st != QUNDEF {
                    strict = rtest(st);
                    seen += 1;
                }
                if seen != rhash_size(kw) {
                    ok = false;
                }
            } else {
                ok = false;
            }
        }

        if ok {
            let pm_map = rubun_ivar_get_ic(
                ptr::addr_of_mut!(ivc_pm_map),
                self_val,
                id_ivar_conn_name_to_pm,
            );
            if !special_const_p(pm_map) {
                let back = rubun_ivar_get_ic(
                    ptr::addr_of_mut!(ivc_pm_back),
                    pm_map,
                    id_ivar_backend,
                );
                if exact_hash_p(back) {
                    let pm = rb_hash_lookup2(back, conn_name, QUNDEF);
                    if pm == QUNDEF || nil_p(pm) {
                        if !strict {
                            return QNIL;
                        }
                    } else if !special_const_p(pm) && rbasic_class(pm) == rubun_cPoolManager {
                        if role == QUNDEF {
                            role = rubun_ar_current_role(rubun_cARBase);
                        }
                        if shard == QUNDEF {
                            shard = rubun_ar_current_shard(rubun_cARBase);
                        }
                        let rts = rubun_ivar_get_ic(
                            ptr::addr_of_mut!(ivc_rts),
                            pm,
                            id_ivar_role_to_shard,
                        );
                        if exact_hash_p(rts) {
                            let sm = rb_hash_lookup2(rts, role, QUNDEF);
                            if sm == QUNDEF || nil_p(sm) {
                                if !strict {
                                    return QNIL;
                                }
                            } else if exact_hash_p(sm) {
                                let pc = rb_hash_lookup2(sm, shard, QUNDEF);
                                if pc == QUNDEF || nil_p(pc) {
                                    if !strict {
                                        return QNIL;
                                    }
                                } else if !special_const_p(pc) && rbasic_class(pc) == rubun_cPoolConfig {
                                    let p = rubun_ivar_get_ic(
                                        ptr::addr_of_mut!(ivc_pool),
                                        pc,
                                        id_ivar_pool,
                                    );
                                    if rtest(p) {
                                        return p;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_ch_retrieve_pool,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

/* ── ActiveRecord::LogSubscriber & ActiveRecord::Scoping::ScopeRegistry ─── */

unsafe extern "C" fn rubun_ls_logger(_self: VALUE) -> VALUE {
    static mut ic_lg: RubunIC = RubunIC::new();
    rubun_ic_call0(ptr::addr_of_mut!(ic_lg), rubun_cARBase, id_logger_m)
}

unsafe extern "C" fn rubun_ls_filter(self_val: VALUE, name: VALUE, value: VALUE) -> VALUE {
    if !nil_p(rubun_cARBase) && !nil_p(rubun_cParamFilter) {
        let flt = rb_attr_get(rubun_cARBase, id_ivar_inspection_filter);
        if !special_const_p(flt) && rbasic_class(flt) == rubun_cParamFilter {
            return rubun_pf_filter_param(flt, name, value);
        }
    }
    let a2 = [name, value];
    rb_funcallv(self_val, id_orig_ls_filter, 2, a2.as_ptr())
}

unsafe extern "C" fn rubun_scope_reg_instance(self_val: VALUE) -> VALUE {
    if !nil_p(rubun_mIES) {
        let v = rubun_ies_aref(rubun_mIES, rubun_sym_ar_scope_reg);
        if rtest(v) {
            return v;
        }
    }
    rb_funcallv(self_val, id_orig_scope_reg_inst, 0, ptr::null())
}

/* ── ActiveSupport::Notifications::Fanout & BaseGroup ───────────────────── */

#[inline(always)]
unsafe fn rubun_fanout_groups_for_fast(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_gf: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_back: RubunIvarCache = RubunIvarCache::new();
    let gf = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_gf), self_val, id_ivar_groups_for);
    if !special_const_p(gf) {
        let back = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_back), gf, id_ivar_backend);
        if exact_hash_p(back) {
            let pair = rb_hash_lookup2(back, name, QUNDEF);
            if rb_type_p(pair, RUBY_T_ARRAY) && rarray_len(pair) == 2 {
                let sg = rarray_aref(pair, 0);
                let gs = rarray_aref(pair, 1);
                if exact_hash_p(sg) && rhash_empty_p(sg) {
                    return gs;
                }
            }
        }
    }
    QUNDEF
}

unsafe extern "C" fn rubun_fanout_groups_for(self_val: VALUE, name: VALUE) -> VALUE {
    let g = rubun_fanout_groups_for_fast(self_val, name);
    if g != QUNDEF {
        return g;
    }
    rb_funcallv(self_val, id_orig_fanout_groups_for, 1, &name)
}

unsafe extern "C" fn rubun_fanout_build_handle(
    self_val: VALUE,
    name: VALUE,
    id: VALUE,
    payload: VALUE,
) -> VALUE {
    let g = rubun_fanout_groups_for_fast(self_val, name);
    if g != QUNDEF && exact_hash_p(g) && rhash_empty_p(g) && !nil_p(rubun_cFanoutNullHandle) {
        return rubun_cFanoutNullHandle;
    }
    let a3 = [name, id, payload];
    rb_funcallv(self_val, id_orig_fanout_build_handle, 3, a3.as_ptr())
}

unsafe extern "C" fn rubun_fanout_bg_each(self_val: VALUE) -> VALUE {
    static mut ivc_ls: RubunIvarCache = RubunIvarCache::new();
    let ls = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ls), self_val, id_ivar_listeners);
    if rb_type_p(ls, RUBY_T_ARRAY) && rb_block_given_p() != 0 {
        return rubun_fanout_iterate(self_val, ls);
    }
    rb_funcall_passing_block(self_val, id_orig_bg_each, 0, ptr::null())
}

/* ── SimpleDelegator, DelegateClass, ThreadMonitor, TimeWithZone ────────── */

static mut id_ivar_sd_obj: ID = 0;
static mut id_ivar_dc_obj: ID = 0;
static mut id_ivar_owner: ID = 0;
static mut id_ivar_count: ID = 0;
static mut id_ivar_mutex: ID = 0;
static mut id_ivar_time: ID = 0;
static mut id_to_str_m: ID = 0;
static mut id_orig_twz_respond_to_p: ID = 0;

unsafe extern "C" fn rubun_sd_getobj(self_val: VALUE) -> VALUE {
    static mut ivc_sd: RubunIvarCache = RubunIvarCache::new();
    rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sd), self_val, id_ivar_sd_obj)
}

unsafe extern "C" fn rubun_dc_getobj(self_val: VALUE) -> VALUE {
    static mut ivc_dc: RubunIvarCache = RubunIvarCache::new();
    if rtest(rubun_ivar_defined_ic(
        ptr::addr_of_mut!(ivc_dc),
        self_val,
        id_ivar_dc_obj,
    )) {
        return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dc), self_val, id_ivar_dc_obj);
    }
    if rb_block_given_p() != 0 {
        return rb_yield_values(0);
    }
    rb_raise(rb_eArgError, c"not delegated".as_ptr());
}

unsafe extern "C" fn rubun_dc_getobj_nb(self_val: VALUE) -> VALUE {
    static mut ivc_dc: RubunIvarCache = RubunIvarCache::new();
    if rtest(rubun_ivar_defined_ic(
        ptr::addr_of_mut!(ivc_dc),
        self_val,
        id_ivar_dc_obj,
    )) {
        return rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dc), self_val, id_ivar_dc_obj);
    }
    rb_raise(rb_eArgError, c"not delegated".as_ptr());
}

unsafe extern "C" fn rubun_install_dc_getobj_m(_self: VALUE, klass: VALUE) -> VALUE {
    if !rb_type_p(klass, RUBY_T_CLASS) {
        return QFALSE;
    }
    rt_define_fast(
        klass,
        c"__getobj__".as_ptr(),
        rubun_dc_getobj as *const c_void,
        0,
        rubun_dc_getobj_nb as *mut c_void,
        0,
        0,
        0,
    );
    QTRUE
}

/* Atomic ActiveSupport::Concurrency::ThreadMonitor#synchronize */

unsafe extern "C" fn rubun_tm_yield_body(_arg: VALUE) -> VALUE {
    rb_yield_values(0)
}

unsafe extern "C" fn rubun_tm_exit_body(self_val: VALUE) -> VALUE {
    static mut ivc_owner: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_count: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_mutex: RubunIvarCache = RubunIvarCache::new();
    let cur = rb_thread_current();
    let own = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_owner), self_val, id_ivar_owner);
    if own != cur {
        rb_raise(rb_eThreadError, c"current thread not owner".as_ptr());
    }
    let c = fix2long(rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_count),
        self_val,
        id_ivar_count,
    )) - 1;
    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_count),
        self_val,
        id_ivar_count,
        long2fix(c),
    );
    if c == 0 {
        rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_owner), self_val, id_ivar_owner, QNIL);
        let mtx = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_mutex), self_val, id_ivar_mutex);
        rb_mutex_unlock(mtx);
    }
    QNIL
}

unsafe extern "C" fn rubun_tm_synchronize(self_val: VALUE) -> VALUE {
    static mut ivc_owner: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_count: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_mutex: RubunIvarCache = RubunIvarCache::new();
    let cur = rb_thread_current();
    let own = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_owner), self_val, id_ivar_owner);
    if own != cur {
        let mtx = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_mutex), self_val, id_ivar_mutex);
        rb_mutex_lock(mtx);
        rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_owner), self_val, id_ivar_owner, cur);
        rubun_ivar_set_ic(
            ptr::addr_of_mut!(ivc_count),
            self_val,
            id_ivar_count,
            int2fix(1),
        );
    } else {
        let c = fix2long(rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_count),
            self_val,
            id_ivar_count,
        )) + 1;
        rubun_ivar_set_ic(
            ptr::addr_of_mut!(ivc_count),
            self_val,
            id_ivar_count,
            long2fix(c),
        );
    }
    rb_ensure(rubun_tm_yield_body, QNIL, rubun_tm_exit_body, self_val)
}

/* Native ActiveSupport::TimeWithZone#is_a?, #kind_of?, #respond_to? */

unsafe extern "C" fn rubun_twz_is_a_p(self_val: VALUE, klass: VALUE) -> VALUE {
    if klass == rb_cTime || rtest(rb_obj_is_kind_of(self_val, klass)) {
        QTRUE
    } else {
        QFALSE
    }
}

unsafe extern "C" fn rubun_twz_respond_to_p(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc_time: RubunIvarCache = RubunIvarCache::new();
    if argc >= 1 && argc <= 2 && rbasic_class(self_val) == rubun_cTimeWithZone {
        let mut sym = *argv;
        let id = if symbol_p(sym) {
            sym2id(sym)
        } else if exact_str_p(sym) {
            rb_check_id(&mut sym)
        } else {
            0
        };
        if id == id_to_str_m {
            return QFALSE;
        }
        if id != 0 {
            let ex: c_int = if argc == 2 && rtest(*argv.offset(1)) {
                0
            } else {
                1
            };
            if rb_method_boundp(rubun_cTimeWithZone, id, ex) != 0 {
                return QTRUE;
            }
            let t = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_time), self_val, id_ivar_time);
            if !nil_p(t) && !special_const_p(t) && rbasic_class(t) == rb_cTime {
                return if rb_method_boundp(rb_cTime, id, ex) != 0 {
                    QTRUE
                } else {
                    QFALSE
                };
            }
        }
    }
    rb_funcallv(self_val, id_orig_twz_respond_to_p, argc, argv as *const VALUE)
}

/* ── ActiveSupport::ClassAttribute 4,000-Slot Const-Generic Accelerator ─── */

const RUBUN_CA_BUCKETS: usize = 4;
const RUBUN_CA_MAX: usize = RUBUN_CA_BUCKETS * 1000;
static mut rubun_ca_vals_ary: VALUE = QNIL;
static mut rubun_ca_owners_ary: VALUE = QNIL;
static mut rubun_ca_names_ary: VALUE = QNIL;
static mut rubun_ca_ns_ary: VALUE = QNIL;
static mut rubun_ca_count: usize = 0;

#[inline(always)]
unsafe fn rubun_ca_set_slot(idx: isize, self_val: VALUE, new_val: VALUE) -> VALUE {
    let owner = rarray_aref(rubun_ca_owners_ary, idx);
    if self_val == owner {
        rb_ary_store(rubun_ca_vals_ary, idx as c_long, new_val);
        return new_val;
    }
    let args = [
        self_val,
        rarray_aref(rubun_ca_names_ary, idx),
        rarray_aref(rubun_ca_ns_ary, idx),
        new_val,
    ];
    rb_funcallv(rubun_mClassAttr, id_redefine_m, 4, args.as_ptr())
}

unsafe extern "C" fn rubun_ca_get<const N: usize>(_self: VALUE) -> VALUE {
    rarray_aref(rubun_ca_vals_ary, N as isize)
}

unsafe extern "C" fn rubun_ca_set<const N: usize>(self_val: VALUE, new_val: VALUE) -> VALUE {
    rubun_ca_set_slot(N as isize, self_val, new_val)
}

macro_rules! ca_table_10 {
    ($f:ident, $ty:ty, $b:expr) => {
        [
            $f::<{ $b + 0 }> as $ty,
            $f::<{ $b + 1 }> as $ty,
            $f::<{ $b + 2 }> as $ty,
            $f::<{ $b + 3 }> as $ty,
            $f::<{ $b + 4 }> as $ty,
            $f::<{ $b + 5 }> as $ty,
            $f::<{ $b + 6 }> as $ty,
            $f::<{ $b + 7 }> as $ty,
            $f::<{ $b + 8 }> as $ty,
            $f::<{ $b + 9 }> as $ty,
        ]
    };
}

macro_rules! ca_table_100 {
    ($f:ident, $ty:ty, $b:expr) => {
        [
            ca_table_10!($f, $ty, $b + 0),
            ca_table_10!($f, $ty, $b + 10),
            ca_table_10!($f, $ty, $b + 20),
            ca_table_10!($f, $ty, $b + 30),
            ca_table_10!($f, $ty, $b + 40),
            ca_table_10!($f, $ty, $b + 50),
            ca_table_10!($f, $ty, $b + 60),
            ca_table_10!($f, $ty, $b + 70),
            ca_table_10!($f, $ty, $b + 80),
            ca_table_10!($f, $ty, $b + 90),
        ]
    };
}

macro_rules! ca_table_1000 {
    ($f:ident, $ty:ty, $b:expr) => {
        [
            ca_table_100!($f, $ty, $b + 0),
            ca_table_100!($f, $ty, $b + 100),
            ca_table_100!($f, $ty, $b + 200),
            ca_table_100!($f, $ty, $b + 300),
            ca_table_100!($f, $ty, $b + 400),
            ca_table_100!($f, $ty, $b + 500),
            ca_table_100!($f, $ty, $b + 600),
            ca_table_100!($f, $ty, $b + 700),
            ca_table_100!($f, $ty, $b + 800),
            ca_table_100!($f, $ty, $b + 900),
        ]
    };
}

static RUBUN_CA_GETTERS: [[[[RubunFn0; 10]; 10]; 10]; RUBUN_CA_BUCKETS] = [
    ca_table_1000!(rubun_ca_get, RubunFn0, 0),
    ca_table_1000!(rubun_ca_get, RubunFn0, 1000),
    ca_table_1000!(rubun_ca_get, RubunFn0, 2000),
    ca_table_1000!(rubun_ca_get, RubunFn0, 3000),
];

static RUBUN_CA_SETTERS: [[[[RubunFn1; 10]; 10]; 10]; RUBUN_CA_BUCKETS] = [
    ca_table_1000!(rubun_ca_set, RubunFn1, 0),
    ca_table_1000!(rubun_ca_set, RubunFn1, 1000),
    ca_table_1000!(rubun_ca_set, RubunFn1, 2000),
    ca_table_1000!(rubun_ca_set, RubunFn1, 3000),
];

const _: () = assert!(RUBUN_CA_MAX == RUBUN_CA_GETTERS.len() * 1000);
const _: () = assert!(RUBUN_CA_MAX == RUBUN_CA_SETTERS.len() * 1000);

#[inline(always)]
fn ca_getter(idx: usize) -> RubunFn0 {
    RUBUN_CA_GETTERS[idx / 1000][(idx / 100) % 10][(idx / 10) % 10][idx % 10]
}

#[inline(always)]
fn ca_setter(idx: usize) -> RubunFn1 {
    RUBUN_CA_SETTERS[idx / 1000][(idx / 100) % 10][(idx / 10) % 10][idx % 10]
}

unsafe extern "C" fn rubun_install_fast_class_attr_m(
    argc: c_int,
    argv: *mut VALUE,
    _self: VALUE,
) -> VALUE {
    if argc < 4 || argc > 5 {
        rb_raise(rb_eArgError, c"expected 4..5 args".as_ptr());
    }
    let owner = *argv;
    let name_sym = *argv.offset(1);
    let ns_name_sym = *argv.offset(2);
    let val = *argv.offset(3);
    let pub_vis: c_int = if argc >= 5 && fixnum_p(*argv.offset(4)) {
        fix2long(*argv.offset(4)) as c_int
    } else {
        -1
    };
    if rubun_ca_count >= RUBUN_CA_MAX {
        return QFALSE;
    }
    if nil_p(rubun_ca_vals_ary) {
        rubun_ca_vals_ary = rb_ary_new_capa(RUBUN_CA_MAX as c_long);
        rubun_ca_owners_ary = rb_ary_new_capa(RUBUN_CA_MAX as c_long);
        rubun_ca_names_ary = rb_ary_new_capa(RUBUN_CA_MAX as c_long);
        rubun_ca_ns_ary = rb_ary_new_capa(RUBUN_CA_MAX as c_long);
        rb_gc_register_mark_object(rubun_ca_vals_ary);
        rb_gc_register_mark_object(rubun_ca_owners_ary);
        rb_gc_register_mark_object(rubun_ca_names_ary);
        rb_gc_register_mark_object(rubun_ca_ns_ary);
    }
    let idx = rubun_ca_count;
    rubun_ca_count += 1;
    rb_ary_store(rubun_ca_vals_ary, idx as c_long, val);
    rb_ary_store(rubun_ca_owners_ary, idx as c_long, owner);
    rb_ary_store(rubun_ca_names_ary, idx as c_long, name_sym);
    rb_ary_store(rubun_ca_ns_ary, idx as c_long, ns_name_sym);

    let scls = rb_singleton_class(owner);
    let ns_id = sym2id(ns_name_sym);
    let ns_str = rb_id2name(ns_id);
    let mut setter_buf = [0u8; 256];
    let ns_len = libc::strlen(ns_str);
    let copy_len = if ns_len < setter_buf.len() - 2 {
        ns_len
    } else {
        setter_buf.len() - 2
    };
    ptr::copy_nonoverlapping(ns_str as *const u8, setter_buf.as_mut_ptr(), copy_len);
    setter_buf[copy_len] = b'=';
    setter_buf[copy_len + 1] = 0;

    let getter = ca_getter(idx);
    let setter = ca_setter(idx);

    let prev_inst = rubun_installing;
    rubun_installing = 1;
    rb_define_private_method(scls, ns_str, getter as *const c_void, 0);
    rb_define_private_method(
        scls,
        setter_buf.as_ptr() as *const c_char,
        setter as *const c_void,
        1,
    );
    rubun_bump_id_epoch(ns_id);
    if pub_vis >= 0 {
        let pub_id = sym2id(name_sym);
        let pub_str = rb_id2name(pub_id);
        if pub_vis == 1 {
            rb_define_private_method(scls, pub_str, getter as *const c_void, 0);
        } else if pub_vis == 2 {
            rb_define_protected_method(scls, pub_str, getter as *const c_void, 0);
        } else {
            rb_define_method(scls, pub_str, getter as *const c_void, 0);
        }
        rubun_register_rt_fast(scls, pub_id, getter as *mut c_void, 0, pub_vis);
    }
    rubun_installing = prev_inst;
    QTRUE
}

/* ── Master Rails 8.1 Fast-Path Installer (Idempotent, Incremental-Safe) ── */

static mut rubun_fastpaths_pass_inited: bool = false;

unsafe fn rubun_init_rails_ids() {
    if rubun_fastpaths_pass_inited {
        return;
    }
    rubun_fastpaths_pass_inited = true;

    id_local_imeth = rb_intern(c"instance_method".as_ptr());
    id_local_owner = rb_intern(c"owner".as_ptr());
    id_local_source_location = rb_intern(c"source_location".as_ptr());

    id_ivar_scope = rb_intern(c"@scope".as_ptr());
    id_ivar_as_exec_state = rb_intern(c"@active_support_execution_state".as_ptr());
    id_current_m = rb_intern(c"current".as_ptr());
    id_orig_ies_set_iso = rb_intern(c"_rubun_orig_ies_set_iso".as_ptr());
    id_ivar_attributes = rb_intern(c"@attributes".as_ptr());
    id_ivar_value = rb_intern(c"@value".as_ptr());
    id_ivar_local_level_key = rb_intern(c"@local_level_key".as_ptr());
    id_ivar_casted_values = rb_intern(c"@casted_values".as_ptr());
    id_ivar_values = rb_intern(c"@values".as_ptr());
    id_ivar_types = rb_intern(c"@types".as_ptr());
    id_ivar_additional_types = rb_intern(c"@additional_types".as_ptr());
    id_ivar_column_indexes = rb_intern(c"@column_indexes".as_ptr());
    id_ivar_row = rb_intern(c"@row".as_ptr());
    id_ivar_primary_key = rb_intern(c"@primary_key".as_ptr());
    id_deserialize_m = rb_intern(c"deserialize".as_ptr());
    id_ivar_formatter = rb_intern(c"@formatter".as_ptr());
    id_ivar_progname = rb_intern(c"@progname".as_ptr());
    id_ivar_thread_key = rb_intern(c"@thread_key".as_ptr());
    id_ivar_tags = rb_intern(c"@tags".as_ptr());
    id_now_m = rb_intern(c"now".as_ptr());
    id_ivar_dispatch = rb_intern(c"@dispatch".as_ptr());
    id_ivar_str = rb_intern(c"@str".as_ptr());
    id_ivar_bind_index = rb_intern(c"@bind_index".as_ptr());
    id_ivar_binds = rb_intern(c"@binds".as_ptr());
    id_ivar_left = rb_intern(c"@left".as_ptr());
    id_ivar_right = rb_intern(c"@right".as_ptr());
    id_ivar_scv_compat = rb_intern(c"@serialize_cast_value_compatible".as_ptr());
    id_serialize_cast_value_m = rb_intern(c"serialize_cast_value".as_ptr());
    id_serialize_m = rb_intern(c"serialize".as_ptr());
    id_ivar_no_filters = rb_intern(c"@no_filters".as_ptr());
    id_ivar_regexps = rb_intern(c"@regexps".as_ptr());
    id_ivar_deep_regexps = rb_intern(c"@deep_regexps".as_ptr());
    id_ivar_blocks = rb_intern(c"@blocks".as_ptr());
    id_ivar_mask = rb_intern(c"@mask".as_ptr());
    id_ivar_pf_cache = rb_intern(c"@_rubun_pf_cache".as_ptr());
    id_ivar_columns_hash = rb_intern(c"@columns_hash".as_ptr());
    id_default_conn_handler_m = rb_intern(c"default_connection_handler".as_ptr());
    id_ivar_sd_obj = rb_intern(c"@delegate_sd_obj".as_ptr());
    id_ivar_dc_obj = rb_intern(c"@delegate_dc_obj".as_ptr());
    id_ivar_owner = rb_intern(c"@owner".as_ptr());
    id_ivar_count = rb_intern(c"@count".as_ptr());
    id_ivar_mutex = rb_intern(c"@mutex".as_ptr());
    id_ivar_time = rb_intern(c"@time".as_ptr());
    id_to_str_m = rb_intern(c"to_str".as_ptr());
    rubun_sym_ar_conn_stack = id2sym(rb_intern(c"active_record_connected_to_stack".as_ptr()));
    rubun_sym_ar_conn_handler = id2sym(rb_intern(c"active_record_connection_handler".as_ptr()));
    rubun_sym_ar_scope_reg = id2sym(rb_intern(c"active_record_scope_registry".as_ptr()));
    rubun_sym_role = id2sym(rb_intern(c"role".as_ptr()));
    rubun_sym_shard = id2sym(rb_intern(c"shard".as_ptr()));
    rubun_sym_prevent_writes = id2sym(rb_intern(c"prevent_writes".as_ptr()));
    rubun_sym_klasses = id2sym(rb_intern(c"klasses".as_ptr()));
    rubun_sym_strict = id2sym(rb_intern(c"strict".as_ptr()));
    rubun_sym_as_exec_ctx = id2sym(rb_intern(c"active_support_execution_context".as_ptr()));
    id_ivar_current_attributes_instances =
        rb_intern(c"@current_attributes_instances".as_ptr());
    id_ivar_current_instances_key = rb_intern(c"@current_instances_key".as_ptr());
    id_ivar_conn_name_to_pm = rb_intern(c"@connection_name_to_pool_manager".as_ptr());
    id_ivar_role_to_shard = rb_intern(c"@role_to_shard_mapping".as_ptr());
    id_ivar_pool = rb_intern(c"@pool".as_ptr());
    id_ivar_type = rb_intern(c"@type".as_ptr());
    id_ivar_vfd = rb_intern(c"@value_for_database".as_ptr());
    id_ivar_attribute_types = rb_intern(c"@attribute_types".as_ptr());
    id_ivar_inspection_filter = rb_intern(c"@inspection_filter".as_ptr());
    id_ivar_groups_for = rb_intern(c"@groups_for".as_ptr());
    id_ivar_listeners = rb_intern(c"@listeners".as_ptr());
    id_attribute_aliases_m = rb_intern(c"attribute_aliases".as_ptr());
    id_logger_m = rb_intern(c"logger".as_ptr());

    id_ivar_env = rb_intern(c"@env".as_ptr());
    id_ivar_user_conditions = rb_intern(c"@user_conditions".as_ptr());
    id_ivar_halted_lambda = rb_intern(c"@halted_lambda".as_ptr());
    id_ivar_user_callback = rb_intern(c"@user_callback".as_ptr());
    id_ivar_filter = rb_intern(c"@filter".as_ptr());
    id_ivar_name = rb_intern(c"@name".as_ptr());
    id_ivar_halting = rb_intern(c"@halting".as_ptr());
    id_ivar_before = rb_intern(c"@before".as_ptr());
    id_ivar_after = rb_intern(c"@after".as_ptr());
    id_ivar_chain = rb_intern(c"@chain".as_ptr());
    id_ivar_all_callbacks = rb_intern(c"@all_callbacks".as_ptr());
    id_ivar_call_template = rb_intern(c"@call_template".as_ptr());
    id_ivar_nested = rb_intern(c"@nested".as_ptr());
    id_ivar_method_name = rb_intern(c"@method_name".as_ptr());
    id_ivar_override_target = rb_intern(c"@override_target".as_ptr());
    id_ivar_cb_mid = rb_intern(c"@_rubun_cb_mid".as_ptr());
    id_ivar_cb_inv_mid = rb_intern(c"@_rubun_cb_inv_mid".as_ptr());
    id_ivar_cb_obj_mid = rb_intern(c"@_rubun_cb_obj_mid".as_ptr());
    id_ivar_cb_obj_inv_mid = rb_intern(c"@_rubun_cb_obj_inv_mid".as_ptr());
    id_ivar_cb_obj_target = rb_intern(c"@_rubun_cb_obj_target".as_ptr());
    id_cb___send__ = rb_intern(c"__send__".as_ptr());
    id_ivar_forced_changes = rb_intern(c"@forced_changes".as_ptr());
    id_ivar_orig_attr = rb_intern(c"@original_attribute".as_ptr());
    id_halted_callback_hook = rb_intern(c"halted_callback_hook".as_ptr());
    id_performed_p_cb = rb_intern(c"performed?".as_ptr());
    id_source_location_cb = rb_intern(c"source_location".as_ptr());
    id_redefine_m = rb_intern(c"redefine".as_ptr());
    id___callbacks = rb_intern(c"__callbacks".as_ptr());
    id_exceptions_m = rb_intern(c"exceptions".as_ptr());
    id_original_value_m = rb_intern(c"original_value".as_ptr());
    rubun_sym_abort = id2sym(rb_intern(c"abort".as_ptr()));

    id_ivar_delegate_dc_obj = rb_intern(c"@delegate_dc_obj".as_ptr());
    id_ivar_timezone_dt = rb_intern(c"@timezone".as_ptr());
    id_ivar_default_timezone = rb_intern(c"@default_timezone".as_ptr());
    id_ivar_zone_default = rb_intern(c"@zone_default".as_ptr());
    id_ivar_tz_name = rb_intern(c"@name".as_ptr());
    id_ivar_twz_time_zone = rb_intern(c"@time_zone".as_ptr());
    id_ivar_twz_time = rb_intern(c"@time".as_ptr());
    id_ivar_twz_utc = rb_intern(c"@utc".as_ptr());
    id_ivar_twz_period = rb_intern(c"@period".as_ptr());
    id_ivar_twz_is_utc = rb_intern(c"@is_utc".as_ptr());
    sym_utc_val = id2sym(rb_intern(c"utc".as_ptr()));
    sym_time_zone_key = id2sym(rb_intern(c"time_zone".as_ptr()));
}

unsafe fn rubun_install_hash_subclass_fastpaths() {
    static mut done_oo: bool = false;
    static mut done_ies: bool = false;
    static mut done_ltsl: bool = false;
    static mut done_evt: bool = false;
    static mut done_cs: bool = false;
    static mut done_sd: bool = false;
    static mut done_rt_helpers: bool = false;
    static mut done_ca_eval: bool = false;
    static mut done_delegator_eval: bool = false;
    static mut done_eh_eval: bool = false;

    rubun_init_rails_ids();
    let yjit = rubun_is_yjit_enabled();

    /* ── ActiveSupport ──────────────────────────────────────────────────── */
    let id_as = rb_intern(c"ActiveSupport".as_ptr());
    if const_ready(rb_cObject, id_as) {
        let m_as = rb_const_get_at(rb_cObject, id_as);
        if rb_type_p(m_as, RUBY_T_MODULE) {
            /* ActiveSupport::HashWithIndifferentAccess (YJIT-safe leaf C path!) */
            let id_hwia = rb_intern(c"HashWithIndifferentAccess".as_ptr());
            if !rt_skipped("hwia") && const_ready(m_as, id_hwia) {
                rubun_cHWIA = rb_const_get_at(m_as, id_hwia);
                id_orig_hwia_aref = rb_intern(c"_rubun_orig_hwia_aref".as_ptr());
                id_orig_hwia_aset = rb_intern(c"_rubun_orig_hwia_aset".as_ptr());
                id_orig_hwia_key_p = rb_intern(c"_rubun_orig_hwia_key_p".as_ptr());
                if rb_type_p(rubun_cHWIA, RUBY_T_CLASS)
                    && !rubun_orig_installed(rubun_cHWIA, id_orig_hwia_aref)
                    && rb_method_boundp(rubun_cHWIA, rubun_id_aref, 0) != 0
                    && rb_method_boundp(rubun_cHWIA, rubun_id_aset, 0) != 0
                    && rb_method_boundp(rubun_cHWIA, rubun_id_key_p, 0) != 0
                {
                    rt_alias(rubun_cHWIA, id_orig_hwia_aref, rubun_id_aref);
                    rt_alias(rubun_cHWIA, id_orig_hwia_aset, rubun_id_aset);
                    rt_alias(rubun_cHWIA, id_orig_hwia_key_p, rubun_id_key_p);
                    rt_define_fast(rubun_cHWIA, c"[]".as_ptr(), rubun_hwia_aref as *const c_void, 1, rubun_hwia_aref as *mut c_void, 1, 0, 0);
                    rt_define_fast(rubun_cHWIA, c"[]=".as_ptr(), rubun_hwia_aset as *const c_void, 2, rubun_hwia_aset as *mut c_void, 2, 0, 0);
                    rt_define_fast(rubun_cHWIA, c"key?".as_ptr(), rubun_hwia_key_p as *const c_void, 1, rubun_hwia_key_p as *mut c_void, 1, 0, 0);
                    rt_define_fast(rubun_cHWIA, c"has_key?".as_ptr(), rubun_hwia_key_p as *const c_void, 1, rubun_hwia_key_p as *mut c_void, 1, 0, 0);
                    rt_define_fast(rubun_cHWIA, c"include?".as_ptr(), rubun_hwia_key_p as *const c_void, 1, rubun_hwia_key_p as *mut c_void, 1, 0, 0);
                    rt_define_fast(rubun_cHWIA, c"member?".as_ptr(), rubun_hwia_key_p as *const c_void, 1, rubun_hwia_key_p as *mut c_void, 1, 0, 0);
                }
            }
            /* ActiveSupport::OrderedOptions (YJIT-safe leaf C path!) */
            let id_oo = rb_intern(c"OrderedOptions".as_ptr());
            let id_io = rb_intern(c"InheritableOptions".as_ptr());
            if const_ready(m_as, id_io) {
                rubun_cInheritableOptions = rb_const_get_at(m_as, id_io);
            }
            if !done_oo && !rt_skipped("ordered_options") && const_ready(m_as, id_oo) {
                rubun_cOrderedOptions = rb_const_get_at(m_as, id_oo);
                if rb_type_p(rubun_cOrderedOptions, RUBY_T_CLASS) {
                    done_oo = true;
                    rt_define_fast(rubun_cOrderedOptions, c"[]".as_ptr(), rubun_oo_aref as *const c_void, 1, rubun_oo_aref as *mut c_void, 1, 0, 0);
                    rt_define_fast(rubun_cOrderedOptions, c"[]=".as_ptr(), rubun_oo_aset as *const c_void, 2, rubun_oo_aset as *mut c_void, 2, 0, 0);
                    id_orig_oo_mm = rb_intern(c"_rubun_orig_oo_mm".as_ptr());
                    let id_mm = rb_intern(c"method_missing".as_ptr());
                    if !rubun_orig_installed(rubun_cOrderedOptions, id_orig_oo_mm)
                        && rb_method_boundp(rubun_cOrderedOptions, id_mm, 0) != 0
                    {
                        rt_alias(rubun_cOrderedOptions, id_orig_oo_mm, id_mm);
                        rt_define_method(
                            rubun_cOrderedOptions,
                            c"method_missing".as_ptr(),
                            rubun_oo_method_missing as *const c_void,
                            -1,
                        );
                    }
                }
            }
            /* ActiveSupport::IsolatedExecutionState */
            let id_ies = rb_intern(c"IsolatedExecutionState".as_ptr());
            if !done_ies && const_ready(m_as, id_ies) {
                let m_ies = rb_const_get_at(m_as, id_ies);
                if rb_type_p(m_ies, RUBY_T_MODULE) {
                    let scope_val = rb_attr_get(m_ies, id_ivar_scope);
                    let s_ies = rb_singleton_class(m_ies);
                    let id_iso_eq = rb_intern(c"isolation_level=".as_ptr());
                    let is_rails_ies = rb_method_boundp(s_ies, id_iso_eq, 0) != 0
                        && !nil_p(scope_val);
                    if is_rails_ies {
                        done_ies = true;
                        rubun_mIES = m_ies;
                        rubun_ies_cached_scope = scope_val;
                        if !rubun_orig_installed(s_ies, id_orig_ies_set_iso) {
                            rt_alias(s_ies, id_orig_ies_set_iso, id_iso_eq);
                            rt_define_singleton_method(
                                m_ies,
                                c"isolation_level=".as_ptr(),
                                rubun_ies_set_isolation_level as *const c_void,
                                1,
                            );
                        }
                        if !rt_skipped("ies") {
                            rt_define_fast(m_ies, c"[]".as_ptr(), rubun_ies_aref as *const c_void, 1, rubun_ies_aref as *mut c_void, 1, 1, 0);
                            rt_define_fast(m_ies, c"[]=".as_ptr(), rubun_ies_aset as *const c_void, 2, rubun_ies_aset as *mut c_void, 2, 1, 0);
                            rt_define_fast(m_ies, c"key?".as_ptr(), rubun_ies_key_p as *const c_void, 1, rubun_ies_key_p as *mut c_void, 1, 1, 0);
                            rt_define_fast(m_ies, c"delete".as_ptr(), rubun_ies_delete as *const c_void, 1, rubun_ies_delete as *mut c_void, 1, 1, 0);
                            let id_ctx = rb_intern(c"context".as_ptr());
                            if rb_method_boundp(s_ies, id_ctx, 0) != 0 {
                                rt_define_fast(m_ies, c"context".as_ptr(), rubun_ies_context as *const c_void, 0, rubun_ies_context as *mut c_void, 0, 1, 0);
                            }
                        }
                    }
                }
            }
            /* ActiveSupport::TimeZone (for non-UTC TimeZoneConverter deserialization) */
            let id_tz_cls = rb_intern(c"TimeZone".as_ptr());
            if nil_p(rubun_cASTimeZone) && const_ready(m_as, id_tz_cls) {
                let c_tz = rb_const_get_at(m_as, id_tz_cls);
                if rb_type_p(c_tz, RUBY_T_CLASS) {
                    rubun_cASTimeZone = c_tz;
                }
            }
            /* ActiveSupport::CurrentAttributes.instance (!yjit only — YJIT inlines the Ruby leaf) */
            let id_ec = rb_intern(c"ExecutionContext".as_ptr());
            let id_cur_attrs = rb_intern(c"CurrentAttributes".as_ptr());
            if !yjit
                && !rt_skipped("current_attributes")
                && !nil_p(rubun_mIES)
                && const_ready(m_as, id_ec)
                && const_ready(m_as, id_cur_attrs)
            {
                let m_ec = rb_const_get_at(m_as, id_ec);
                let id_rec = rb_intern(c"Record".as_ptr());
                if const_ready(m_ec, id_rec) {
                    let c_rec = rb_const_get_at(m_ec, id_rec);
                    let c_cur = rb_const_get_at(m_as, id_cur_attrs);
                    if rb_type_p(c_rec, RUBY_T_CLASS) && rb_type_p(c_cur, RUBY_T_CLASS) {
                        rubun_cASExecCtxRecord = c_rec;
                        let s_cur = rb_singleton_class(c_cur);
                        id_orig_current_attrs_instance =
                            rb_intern(c"_rubun_orig_current_attrs_instance".as_ptr());
                        let id_inst = rb_intern(c"instance".as_ptr());
                        if !rubun_orig_installed(s_cur, id_orig_current_attrs_instance)
                            && rb_method_boundp(s_cur, id_inst, 0) != 0
                        {
                            rt_alias(s_cur, id_orig_current_attrs_instance, id_inst);
                            rt_define_fast(
                                c_cur,
                                c"instance".as_ptr(),
                                rubun_current_attrs_instance as *const c_void,
                                0,
                                rubun_current_attrs_instance as *mut c_void,
                                0,
                                1,
                                0,
                            );
                        }
                    }
                }
            }
            /* ActiveSupport::LoggerThreadSafeLevel#local_level & #level (YJIT-safe leaf C path!) */
            let id_ltsl = rb_intern(c"LoggerThreadSafeLevel".as_ptr());
            if !rt_skipped("ltsl") && const_ready(m_as, id_ltsl) {
                let m_ltsl = rb_const_get_at(m_as, id_ltsl);
                rubun_mLTSL = m_ltsl;
                if !done_ltsl && !nil_p(rubun_mIES) && rb_type_p(m_ltsl, RUBY_T_MODULE) {
                    done_ltsl = true;
                    id_ivar_level = rb_intern(c"@level".as_ptr());
                    id_ivar_level_override = rb_intern(c"@level_override".as_ptr());
                    rt_define_fast(
                        m_ltsl,
                        c"local_level".as_ptr(),
                        rubun_ltsl_local_level as *const c_void,
                        0,
                        rubun_ltsl_local_level as *mut c_void,
                        0,
                        0,
                        0,
                    );
                    rt_define_method(m_ltsl, c"level".as_ptr(), rubun_ltsl_level as *const c_void, 0);
                }
            }
            /* ActiveSupport::Logger::SimpleFormatter & ActiveSupport::TaggedLogging::Formatter */
            let id_as_logger = rb_intern(c"Logger".as_ptr());
            if const_ready(m_as, id_as_logger) {
                let c_asl = rb_const_get_at(m_as, id_as_logger);
                let id_sf = rb_intern(c"SimpleFormatter".as_ptr());
                if rb_type_p(c_asl, RUBY_T_CLASS) && const_ready(c_asl, id_sf) {
                    rubun_cSimpleFormatter = rb_const_get_at(c_asl, id_sf);
                }
            }
            let id_tl = rb_intern(c"TaggedLogging".as_ptr());
            if const_ready(m_as, id_tl) {
                let m_tl = rb_const_get_at(m_as, id_tl);
                let id_fmt = rb_intern(c"Formatter".as_ptr());
                if rb_type_p(m_tl, RUBY_T_MODULE) && const_ready(m_tl, id_fmt) {
                    rubun_mTaggedFmt = rb_const_get_at(m_tl, id_fmt);
                }
            }
            /* ActiveSupport::ParameterFilter#filter_param & #value_for_key (YJIT-safe leaf C path!) */
            let id_pf = rb_intern(c"ParameterFilter".as_ptr());
            if !rt_skipped("param_filter") && const_ready(m_as, id_pf) {
                let c_pf = rb_const_get_at(m_as, id_pf);
                rubun_cParamFilter = c_pf;
                id_orig_pf_filter_param = rb_intern(c"_rubun_orig_pf_filter_param".as_ptr());
                id_orig_pf_vfk = rb_intern(c"_rubun_orig_pf_vfk".as_ptr());
                let id_fp = rb_intern(c"filter_param".as_ptr());
                let id_vfk = rb_intern(c"value_for_key".as_ptr());
                if rb_type_p(c_pf, RUBY_T_CLASS)
                    && !rubun_orig_installed(c_pf, id_orig_pf_filter_param)
                    && rb_method_boundp(c_pf, id_fp, 0) != 0
                    && rb_method_boundp(c_pf, id_vfk, 0) != 0
                {
                    rt_alias(c_pf, id_orig_pf_filter_param, id_fp);
                    rt_alias(c_pf, id_orig_pf_vfk, id_vfk);
                    rt_define_fast(c_pf, c"filter_param".as_ptr(), rubun_pf_filter_param as *const c_void, 2, rubun_pf_filter_param as *mut c_void, 2, 0, 0);
                    rt_define_fast(c_pf, c"value_for_key".as_ptr(), rubun_pf_value_for_key as *const c_void, -1, rubun_pf_value_for_key as *mut c_void, -1, 0, 1);
                }
            }
            /* ActiveSupport::Concurrency::ThreadMonitor#synchronize */
            let id_conc2 = rb_intern(c"Concurrency".as_ptr());
            if !yjit && !rt_skipped("thread_monitor") && const_ready(m_as, id_conc2) {
                let m_conc2 = rb_const_get_at(m_as, id_conc2);
                let id_tm2 = rb_intern(c"ThreadMonitor".as_ptr());
                if rb_type_p(m_conc2, RUBY_T_MODULE) && const_ready(m_conc2, id_tm2) {
                    let c_tm2 = rb_const_get_at(m_conc2, id_tm2);
                    let id_sync = rb_intern(c"synchronize".as_ptr());
                    let id_orig_tm_sync = rb_intern(c"_rubun_orig_tm_sync".as_ptr());
                    if rb_type_p(c_tm2, RUBY_T_CLASS)
                        && !rubun_orig_installed(c_tm2, id_orig_tm_sync)
                        && rb_method_boundp(c_tm2, id_sync, 0) != 0
                    {
                        rt_alias(c_tm2, id_orig_tm_sync, id_sync);
                        rt_define_method(c_tm2, c"synchronize".as_ptr(), rubun_tm_synchronize as *const c_void, 0);
                    }
                }
            }
            /* ActiveSupport::TimeWithZone#is_a?, #kind_of?, #respond_to? (YJIT-safe leaf C path!) */
            let id_twz = rb_intern(c"TimeWithZone".as_ptr());
            if const_ready(m_as, id_twz) {
                rubun_cTimeWithZone = rb_const_get_at(m_as, id_twz);
                if !rt_skipped("twz") {
                    id_orig_twz_respond_to_p = rb_intern(c"_rubun_orig_twz_respond_to_p".as_ptr());
                    if rb_type_p(rubun_cTimeWithZone, RUBY_T_CLASS)
                        && !rubun_orig_installed(rubun_cTimeWithZone, id_orig_twz_respond_to_p)
                        && rb_method_boundp(rubun_cTimeWithZone, rubun_id_respond_to_p, 0) != 0
                    {
                        rt_alias(rubun_cTimeWithZone, id_orig_twz_respond_to_p, rubun_id_respond_to_p);
                        rt_define_fast(rubun_cTimeWithZone, c"is_a?".as_ptr(), rubun_twz_is_a_p as *const c_void, 1, rubun_twz_is_a_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(rubun_cTimeWithZone, c"kind_of?".as_ptr(), rubun_twz_is_a_p as *const c_void, 1, rubun_twz_is_a_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(rubun_cTimeWithZone, c"respond_to?".as_ptr(), rubun_twz_respond_to_p as *const c_void, -1, rubun_twz_respond_to_p as *mut c_void, -1, 0, 0);
                    }
                }
            }
            /* ActiveSupport::Notifications (Event, FanoutIteration, Fanout, BaseGroup) */
            let id_notif = rb_intern(c"Notifications".as_ptr());
            if !rt_skipped("notifications") && const_ready(m_as, id_notif) {
                let m_notif = rb_const_get_at(m_as, id_notif);
                if rb_type_p(m_notif, RUBY_T_MODULE) {
                    let id_evt = rb_intern(c"Event".as_ptr());
                    if !done_evt && const_ready(m_notif, id_evt) {
                        let c_evt = rb_const_get_at(m_notif, id_evt);
                        if rb_type_p(c_evt, RUBY_T_CLASS) {
                            done_evt = true;
                            rt_define_fast(c_evt, c"now".as_ptr(), rubun_event_now as *const c_void, 0, rubun_event_now as *mut c_void, 0, 0, 1);
                            rt_define_fast(c_evt, c"now_cpu".as_ptr(), rubun_event_now_cpu as *const c_void, 0, rubun_event_now_cpu as *mut c_void, 0, 0, 1);
                        }
                    }
                    if !yjit {
                    let id_ise = rb_intern(c"InstrumentationSubscriberError".as_ptr());
                    if rb_const_defined_at(m_notif, id_ise) != 0 {
                        rubun_cInstrSubErr = rb_const_get_at(m_notif, id_ise);
                    }
                    let id_fi = rb_intern(c"FanoutIteration".as_ptr());
                    if const_ready(m_notif, id_fi) {
                        let m_fi = rb_const_get_at(m_notif, id_fi);
                        id_orig_fanout_iter = rb_intern(c"_rubun_orig_fanout_iter".as_ptr());
                        let id_ige = rb_intern(c"iterate_guarding_exceptions".as_ptr());
                        if rb_type_p(m_fi, RUBY_T_MODULE)
                            && !rubun_orig_installed(m_fi, id_orig_fanout_iter)
                            && rb_method_boundp(m_fi, id_ige, 0) != 0
                        {
                            rt_alias(m_fi, id_orig_fanout_iter, id_ige);
                            rt_define_private_method(
                                m_fi,
                                c"iterate_guarding_exceptions".as_ptr(),
                                rubun_fanout_iterate as *const c_void,
                                1,
                            );
                        }
                    }
                    let id_fo = rb_intern(c"Fanout".as_ptr());
                    if const_ready(m_notif, id_fo) {
                        let c_fo = rb_const_get_at(m_notif, id_fo);
                        if rb_type_p(c_fo, RUBY_T_CLASS) {
                            let id_nh = rb_intern(c"NullHandle".as_ptr());
                            let id_bg = rb_intern(c"BaseGroup".as_ptr());
                            if rb_const_defined_at(c_fo, id_nh) != 0 {
                                rubun_cFanoutNullHandle = rb_const_get_at(c_fo, id_nh);
                            }
                            id_orig_fanout_groups_for =
                                rb_intern(c"_rubun_orig_fanout_groups_for".as_ptr());
                            id_orig_fanout_build_handle =
                                rb_intern(c"_rubun_orig_fanout_build_handle".as_ptr());
                            let id_gf = rb_intern(c"groups_for".as_ptr());
                            let id_bh = rb_intern(c"build_handle".as_ptr());
                            if !rubun_orig_installed(c_fo, id_orig_fanout_groups_for)
                                && rb_method_boundp(c_fo, id_gf, 0) != 0
                                && rb_method_boundp(c_fo, id_bh, 0) != 0
                            {
                                rt_alias(c_fo, id_orig_fanout_groups_for, id_gf);
                                rt_alias(c_fo, id_orig_fanout_build_handle, id_bh);
                                rt_define_fast(c_fo, c"groups_for".as_ptr(), rubun_fanout_groups_for as *const c_void, 1, rubun_fanout_groups_for as *mut c_void, 1, 0, 0);
                                rt_define_fast(c_fo, c"build_handle".as_ptr(), rubun_fanout_build_handle as *const c_void, 3, rubun_fanout_build_handle as *mut c_void, 3, 0, 0);
                            }
                            if rb_const_defined_at(c_fo, id_bg) != 0 {
                                let c_bg = rb_const_get_at(c_fo, id_bg);
                                id_orig_bg_each = rb_intern(c"_rubun_orig_bg_each".as_ptr());
                                if rb_type_p(c_bg, RUBY_T_CLASS)
                                    && !rubun_orig_installed(c_bg, id_orig_bg_each)
                                    && rb_method_boundp(c_bg, rubun_id_each, 0) != 0
                                {
                                    rt_alias(c_bg, id_orig_bg_each, rubun_id_each);
                                    rt_define_method(c_bg, c"each".as_ptr(), rubun_fanout_bg_each as *const c_void, 0);
                                }
                            }
                        }
                    }
                    } /* !yjit */
                }
            }
            /* ActiveSupport::Callbacks */
            let id_cbs = rb_intern(c"Callbacks".as_ptr());
            if !yjit && !rt_skipped("callbacks") && const_ready(m_as, id_cbs) {
                let m_cb = rb_const_get_at(m_as, id_cbs);
                if rb_type_p(m_cb, RUBY_T_MODULE) {
                    let id_cc = rb_intern(c"CallbackChain".as_ptr());
                    if rb_const_defined_at(m_cb, id_cc) != 0 {
                        let c_cc = rb_const_get_at(m_cb, id_cc);
                        rubun_cCbChain = c_cc;
                        let id_dt = rb_intern(c"DEFAULT_TERMINATOR".as_ptr());
                        if rb_type_p(c_cc, RUBY_T_CLASS) && rb_const_defined_at(c_cc, id_dt) != 0 {
                            rubun_default_terminator = rb_const_get_at(c_cc, id_dt);
                        }
                    }
                    let id_flt = rb_intern(c"Filters".as_ptr());
                    if rb_const_defined_at(m_cb, id_flt) != 0 {
                        let m_flt = rb_const_get_at(m_cb, id_flt);
                        if rb_type_p(m_flt, RUBY_T_MODULE) {
                            let id_env2 = rb_intern(c"Environment".as_ptr());
                            if rb_const_defined_at(m_flt, id_env2) != 0 {
                                rubun_cCbEnv = rb_const_get_at(m_flt, id_env2);
                            }
                            let id_bef = rb_intern(c"Before".as_ptr());
                            let id_aft = rb_intern(c"After".as_ptr());
                            if rb_const_defined_at(m_flt, id_bef) != 0 {
                                rubun_cCbBefore = rb_const_get_at(m_flt, id_bef);
                                id_orig_cb_before_call =
                                    rb_intern(c"_rubun_orig_cb_before_call".as_ptr());
                                if rb_type_p(rubun_cCbBefore, RUBY_T_CLASS)
                                    && !rubun_orig_installed(rubun_cCbBefore, id_orig_cb_before_call)
                                    && rb_method_boundp(rubun_cCbBefore, rubun_id_call, 0) != 0
                                {
                                    rt_alias(rubun_cCbBefore, id_orig_cb_before_call, rubun_id_call);
                                    rt_define_fast(rubun_cCbBefore, c"call".as_ptr(), rubun_cb_before_call as *const c_void, 1, rubun_cb_before_call as *mut c_void, 1, 0, 0);
                                }
                            }
                            if rb_const_defined_at(m_flt, id_aft) != 0 {
                                rubun_cCbAfter = rb_const_get_at(m_flt, id_aft);
                                id_orig_cb_after_call =
                                    rb_intern(c"_rubun_orig_cb_after_call".as_ptr());
                                if rb_type_p(rubun_cCbAfter, RUBY_T_CLASS)
                                    && !rubun_orig_installed(rubun_cCbAfter, id_orig_cb_after_call)
                                    && rb_method_boundp(rubun_cCbAfter, rubun_id_call, 0) != 0
                                {
                                    rt_alias(rubun_cCbAfter, id_orig_cb_after_call, rubun_id_call);
                                    rt_define_fast(rubun_cCbAfter, c"call".as_ptr(), rubun_cb_after_call as *const c_void, 1, rubun_cb_after_call as *mut c_void, 1, 0, 0);
                                }
                            }
                        }
                    }
                    let id_cs = rb_intern(c"CallbackSequence".as_ptr());
                    if !done_cs && rb_const_defined_at(m_cb, id_cs) != 0 {
                        let c_cs = rb_const_get_at(m_cb, id_cs);
                        rubun_cCbSeq = c_cs;
                        if rb_type_p(c_cs, RUBY_T_CLASS) {
                            done_cs = true;
                            rt_define_fast(c_cs, c"invoke_before".as_ptr(), rubun_cb_seq_invoke_before as *const c_void, 1, rubun_cb_seq_invoke_before as *mut c_void, 1, 0, 0);
                            rt_define_fast(c_cs, c"invoke_after".as_ptr(), rubun_cb_seq_invoke_after as *const c_void, 1, rubun_cb_seq_invoke_after as *mut c_void, 1, 0, 0);
                        }
                    }
                    let id_ct_mod = rb_intern(c"CallTemplate".as_ptr());
                    if rb_const_defined_at(m_cb, id_ct_mod) != 0 {
                        let m_ct = rb_const_get_at(m_cb, id_ct_mod);
                        if rb_type_p(m_ct, RUBY_T_MODULE) {
                            let id_ml = rb_intern(c"make_lambda".as_ptr());
                            let id_il = rb_intern(c"inverted_lambda".as_ptr());
                            let id_mc = rb_intern(c"MethodCall".as_ptr());
                            if rb_const_defined_at(m_ct, id_mc) != 0 {
                                let c_mc = rb_const_get_at(m_ct, id_mc);
                                rubun_cCtMethodCall = c_mc;
                                id_orig_ct_mc_make = rb_intern(c"_rubun_orig_ct_mc_make".as_ptr());
                                id_orig_ct_mc_inv = rb_intern(c"_rubun_orig_ct_mc_inv".as_ptr());
                                if rb_type_p(c_mc, RUBY_T_CLASS)
                                    && !rubun_orig_installed(c_mc, id_orig_ct_mc_make)
                                    && rb_method_boundp(c_mc, id_ml, 0) != 0
                                    && rb_method_boundp(c_mc, id_il, 0) != 0
                                {
                                    rt_alias(c_mc, id_orig_ct_mc_make, id_ml);
                                    rt_alias(c_mc, id_orig_ct_mc_inv, id_il);
                                    rt_define_method(c_mc, c"make_lambda".as_ptr(), rubun_ct_mc_make_lambda as *const c_void, 0);
                                    rt_define_method(c_mc, c"inverted_lambda".as_ptr(), rubun_ct_mc_inverted_lambda as *const c_void, 0);
                                }
                            }
                            let id_oc = rb_intern(c"ObjectCall".as_ptr());
                            if rb_const_defined_at(m_ct, id_oc) != 0 {
                                let c_oc = rb_const_get_at(m_ct, id_oc);
                                rubun_cCtObjectCall = c_oc;
                                id_orig_ct_oc_make = rb_intern(c"_rubun_orig_ct_oc_make".as_ptr());
                                id_orig_ct_oc_inv = rb_intern(c"_rubun_orig_ct_oc_inv".as_ptr());
                                if rb_type_p(c_oc, RUBY_T_CLASS)
                                    && !rubun_orig_installed(c_oc, id_orig_ct_oc_make)
                                    && rb_method_boundp(c_oc, id_ml, 0) != 0
                                    && rb_method_boundp(c_oc, id_il, 0) != 0
                                {
                                    rt_alias(c_oc, id_orig_ct_oc_make, id_ml);
                                    rt_alias(c_oc, id_orig_ct_oc_inv, id_il);
                                    rt_define_method(c_oc, c"make_lambda".as_ptr(), rubun_ct_oc_make_lambda as *const c_void, 0);
                                    rt_define_method(c_oc, c"inverted_lambda".as_ptr(), rubun_ct_oc_inverted_lambda as *const c_void, 0);
                                }
                            }
                        }
                    }
                    id_orig_run_callbacks = rb_intern(c"_rubun_orig_run_callbacks".as_ptr());
                    let id_rcb = rb_intern(c"run_callbacks".as_ptr());
                    if !nil_p(rubun_cCbEnv)
                        && !nil_p(rubun_cCbChain)
                        && !nil_p(rubun_cCbSeq)
                        && !rubun_orig_installed(m_cb, id_orig_run_callbacks)
                        && rb_method_boundp(m_cb, id_rcb, 0) != 0
                    {
                        rt_alias(m_cb, id_orig_run_callbacks, id_rcb);
                        rt_define_method(m_cb, c"run_callbacks".as_ptr(), rubun_run_callbacks as *const c_void, -1);
                    }
                }
            }
            /* ActiveSupport::ClassAttribute */
            let id_ca = rb_intern(c"ClassAttribute".as_ptr());
            if const_ready(m_as, id_ca) {
                rubun_mClassAttr = rb_const_get_at(m_as, id_ca);
            }
        }
    }

    /* ── ActiveModel ────────────────────────────────────────────────────── */
    let id_am = rb_intern(c"ActiveModel".as_ptr());
    if !rt_skipped("active_model") && const_ready(rb_cObject, id_am) {
        let m_am = rb_const_get_at(rb_cObject, id_am);
        if rb_type_p(m_am, RUBY_T_MODULE) {
            let id_aset = rb_intern(c"AttributeSet".as_ptr());
            if const_ready(m_am, id_aset) {
                let c_aset = rb_const_get_at(m_am, id_aset);
                rubun_cAttrSet = c_aset;
                id_orig_attrset_aref = rb_intern(c"_rubun_orig_attrset_aref".as_ptr());
                id_orig_fetch_value = rb_intern(c"_rubun_orig_fetch_value".as_ptr());
                let id_fv = rb_intern(c"fetch_value".as_ptr());
                if rb_type_p(c_aset, RUBY_T_CLASS)
                    && !rubun_orig_installed(c_aset, id_orig_attrset_aref)
                    && rb_method_boundp(c_aset, rubun_id_aref, 0) != 0
                {
                    rt_alias(c_aset, id_orig_attrset_aref, rubun_id_aref);
                    rt_define_fast(c_aset, c"[]".as_ptr(), rubun_attrset_aref as *const c_void, 1, rubun_attrset_aref as *mut c_void, 1, 0, 0);
                    if rb_method_boundp(c_aset, id_fv, 0) != 0 {
                        rt_alias(c_aset, id_orig_fetch_value, id_fv);
                        rt_define_fast(c_aset, c"fetch_value".as_ptr(), rubun_attrset_fetch_value as *const c_void, 1, rubun_attrset_fetch_value_nb as *mut c_void, 1, 0, 0);
                    }
                }
            }
            let id_laset = rb_intern(c"LazyAttributeSet".as_ptr());
            if const_ready(m_am, id_laset) {
                let c_laset = rb_const_get_at(m_am, id_laset);
                rubun_cLazyAttrSet = c_laset;
                id_orig_lazy_fetch_value = rb_intern(c"_rubun_orig_lazy_fetch_value".as_ptr());
                let id_fv = rb_intern(c"fetch_value".as_ptr());
                if rb_type_p(c_laset, RUBY_T_CLASS)
                    && !rubun_orig_installed(c_laset, id_orig_lazy_fetch_value)
                    && rb_method_boundp(c_laset, id_fv, 0) != 0
                {
                    rt_alias(c_laset, id_orig_lazy_fetch_value, id_fv);
                    rt_define_fast(c_laset, c"fetch_value".as_ptr(), rubun_lazy_attrset_fetch_value as *const c_void, 1, rubun_lazy_attrset_fetch_value_nb as *mut c_void, 1, 0, 0);
                }
            }
            let id_attr = rb_intern(c"Attribute".as_ptr());
            if const_ready(m_am, id_attr) {
                let c_attr = rb_const_get_at(m_am, id_attr);
                let id_val = rb_intern(c"value".as_ptr());
                id_ivar_vbtc = rb_intern(c"@value_before_type_cast".as_ptr());
                id_orig_attr_value = rb_intern(c"_rubun_orig_attr_value".as_ptr());
                if rb_type_p(c_attr, RUBY_T_CLASS) {
                    let id_fdb = rb_intern(c"FromDatabase".as_ptr());
                    let id_fu2 = rb_intern(c"FromUser".as_ptr());
                    let id_wcv = rb_intern(c"WithCastValue".as_ptr());
                    if rb_const_defined_at(c_attr, id_fdb) != 0 {
                        rubun_cAttrFromDB = rb_const_get_at(c_attr, id_fdb);
                    }
                    if rb_const_defined_at(c_attr, id_fu2) != 0 {
                        rubun_cAttrFromUser = rb_const_get_at(c_attr, id_fu2);
                    }
                    if rb_const_defined_at(c_attr, id_wcv) != 0 {
                        rubun_cAttrWithCast = rb_const_get_at(c_attr, id_wcv);
                    }
                    let s_attr = rb_singleton_class(c_attr);
                    let id_from_db = rb_intern(c"from_database".as_ptr());
                    let id_wvfd = rb_intern(c"with_value_from_database".as_ptr());
                    let id_vfd = rb_intern(c"value_for_database".as_ptr());
                    let id_ov = rb_intern(c"original_value".as_ptr());
                    let id_ovfd = rb_intern(c"original_value_for_database".as_ptr());
                    let id_cip = rb_intern(c"changed_in_place?".as_ptr());
                    if !rubun_orig_installed(c_attr, id_orig_attr_value)
                        && rb_method_boundp(c_attr, id_val, 0) != 0
                        && rb_method_boundp(s_attr, id_from_db, 0) != 0
                        && rb_method_boundp(c_attr, id_wvfd, 0) != 0
                        && rb_method_boundp(c_attr, id_vfd, 0) != 0
                        && rb_method_boundp(c_attr, id_ov, 0) != 0
                        && rb_method_boundp(c_attr, id_ovfd, 0) != 0
                        && rb_method_boundp(c_attr, id_cip, 0) != 0
                    {
                        id_orig_attr_from_db = rb_intern(c"_rubun_orig_attr_from_db".as_ptr());
                        id_orig_attr_with_vfd = rb_intern(c"_rubun_orig_attr_with_vfd".as_ptr());
                        id_orig_attr_vfd = rb_intern(c"_rubun_orig_attr_vfd".as_ptr());
                        id_orig_attr_orig_val = rb_intern(c"_rubun_orig_attr_orig_val".as_ptr());
                        id_orig_attr_orig_vfd = rb_intern(c"_rubun_orig_attr_orig_vfd".as_ptr());
                        id_orig_attr_changed_in_place =
                            rb_intern(c"_rubun_orig_attr_changed_in_place".as_ptr());
                        rt_alias(c_attr, id_orig_attr_value, id_val);
                        rt_alias(s_attr, id_orig_attr_from_db, id_from_db);
                        rt_alias(c_attr, id_orig_attr_with_vfd, id_wvfd);
                        rt_alias(c_attr, id_orig_attr_vfd, id_vfd);
                        rt_alias(c_attr, id_orig_attr_orig_val, id_ov);
                        rt_alias(c_attr, id_orig_attr_orig_vfd, id_ovfd);
                        rt_alias(c_attr, id_orig_attr_changed_in_place, id_cip);
                        rt_define_fast(c_attr, c"value".as_ptr(), rubun_attr_value as *const c_void, 0, rubun_attr_value as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_attr, c"from_database".as_ptr(), rubun_attr_from_database as *const c_void, -1, rubun_attr_from_database as *mut c_void, -1, 1, 0);
                        rt_define_fast(c_attr, c"with_value_from_database".as_ptr(), rubun_attr_with_vfd as *const c_void, 1, rubun_attr_with_vfd as *mut c_void, 1, 0, 0);
                        rt_define_fast(c_attr, c"value_for_database".as_ptr(), rubun_attr_value_for_database as *const c_void, 0, rubun_attr_value_for_database as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_attr, c"original_value".as_ptr(), rubun_attr_original_value as *const c_void, 0, rubun_attr_original_value as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_attr, c"original_value_for_database".as_ptr(), rubun_attr_orig_vfd as *const c_void, 0, rubun_attr_orig_vfd as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_attr, c"changed_in_place?".as_ptr(), rubun_attr_changed_in_place_p as *const c_void, 0, rubun_attr_changed_in_place_p as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_attr, c"initialized?".as_ptr(), rubun_attr_initialized_p as *const c_void, 0, rubun_attr_initialized_p as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_attr, c"has_been_read?".as_ptr(), rubun_attr_has_been_read_p as *const c_void, 0, rubun_attr_has_been_read_p as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_attr, c"came_from_user?".as_ptr(), rubun_attr_came_from_user_p as *const c_void, 0, rubun_attr_came_from_user_p as *mut c_void, 0, 0, 0);
                    }
                    if !nil_p(rubun_cAttrFromDB) && rb_type_p(rubun_cAttrFromDB, RUBY_T_CLASS) {
                        id_orig_attr_fdb_forgetting =
                            rb_intern(c"_rubun_orig_attr_fdb_forgetting".as_ptr());
                        let id_fa = rb_intern(c"forgetting_assignment".as_ptr());
                        if !rubun_orig_installed(rubun_cAttrFromDB, id_orig_attr_fdb_forgetting)
                            && rb_method_boundp(rubun_cAttrFromDB, id_fa, 0) != 0
                        {
                            rt_alias(rubun_cAttrFromDB, id_orig_attr_fdb_forgetting, id_fa);
                            rt_define_fast(rubun_cAttrFromDB, c"type_cast".as_ptr(), rubun_attr_from_db_type_cast as *const c_void, 1, rubun_attr_from_db_type_cast as *mut c_void, 1, 0, 0);
                            rt_define_fast(rubun_cAttrFromDB, c"forgetting_assignment".as_ptr(), rubun_attr_fdb_forgetting as *const c_void, 0, rubun_attr_fdb_forgetting as *mut c_void, 0, 0, 0);
                        }
                    }
                }
            }
            /* ActiveModel::AttributeRegistration::ClassMethods */
            let id_areg = rb_intern(c"AttributeRegistration".as_ptr());
            if const_ready(m_am, id_areg) {
                let m_areg = rb_const_get_at(m_am, id_areg);
                let id_cm3 = rb_intern(c"ClassMethods".as_ptr());
                if rb_type_p(m_areg, RUBY_T_MODULE) && rb_const_defined_at(m_areg, id_cm3) != 0 {
                    let m_areg_cm = rb_const_get_at(m_areg, id_cm3);
                    id_orig_am_attr_types = rb_intern(c"_rubun_orig_am_attr_types".as_ptr());
                    id_orig_am_type_for_attr = rb_intern(c"_rubun_orig_am_type_for_attr".as_ptr());
                    let id_at = rb_intern(c"attribute_types".as_ptr());
                    let id_tfa = rb_intern(c"type_for_attribute".as_ptr());
                    if rb_type_p(m_areg_cm, RUBY_T_MODULE)
                        && !rubun_orig_installed(m_areg_cm, id_orig_am_attr_types)
                        && rb_method_boundp(m_areg_cm, id_at, 0) != 0
                        && rb_method_boundp(m_areg_cm, id_tfa, 0) != 0
                    {
                        rt_alias(m_areg_cm, id_orig_am_attr_types, id_at);
                        rt_alias(m_areg_cm, id_orig_am_type_for_attr, id_tfa);
                        rt_define_fast(m_areg_cm, c"attribute_types".as_ptr(), rubun_am_attribute_types as *const c_void, 0, rubun_am_attribute_types as *mut c_void, 0, 0, 0);
                        rt_define_fast(m_areg_cm, c"type_for_attribute".as_ptr(), rubun_am_type_for_attr as *const c_void, 1, rubun_am_type_for_attr_nb as *mut c_void, 1, 0, 0);
                    }
                }
            }
            /* ActiveModel::AttributeMethods::ClassMethods#resolve_attribute_name */
            let id_am_m = rb_intern(c"AttributeMethods".as_ptr());
            if const_ready(m_am, id_am_m) {
                let m_amm = rb_const_get_at(m_am, id_am_m);
                let id_cm4 = rb_intern(c"ClassMethods".as_ptr());
                if rb_type_p(m_amm, RUBY_T_MODULE) && rb_const_defined_at(m_amm, id_cm4) != 0 {
                    let m_amm_cm = rb_const_get_at(m_amm, id_cm4);
                    id_orig_am_resolve_attr = rb_intern(c"_rubun_orig_am_resolve_attr".as_ptr());
                    let id_ran = rb_intern(c"resolve_attribute_name".as_ptr());
                    if rb_type_p(m_amm_cm, RUBY_T_MODULE)
                        && !rubun_orig_installed(m_amm_cm, id_orig_am_resolve_attr)
                        && rb_method_boundp(m_amm_cm, id_ran, 0) != 0
                    {
                        rt_alias(m_amm_cm, id_orig_am_resolve_attr, id_ran);
                        rt_define_fast(m_amm_cm, c"resolve_attribute_name".as_ptr(), rubun_am_resolve_attr_name as *const c_void, 1, rubun_am_resolve_attr_name as *mut c_void, 1, 0, 0);
                    }
                }
            }
            /* ActiveModel::Type::{Integer,String,ImmutableString,Boolean,Value,SerializeCastValue} */
            let id_am_type = rb_intern(c"Type".as_ptr());
            if const_ready(m_am, id_am_type) {
                let m_amt = rb_const_get_at(m_am, id_am_type);
                if rb_type_p(m_amt, RUBY_T_MODULE) {
                    let id_ti = rb_intern(c"Integer".as_ptr());
                    let id_ts = rb_intern(c"String".as_ptr());
                    let id_tis = rb_intern(c"ImmutableString".as_ptr());
                    let id_tb = rb_intern(c"Boolean".as_ptr());
                    let id_tv = rb_intern(c"Value".as_ptr());
                    if const_ready(m_amt, id_ti) {
                        rubun_cTypeInteger = rb_const_get_at(m_amt, id_ti);
                    }
                    if const_ready(m_amt, id_ts) {
                        rubun_cTypeString = rb_const_get_at(m_amt, id_ts);
                    }
                    if const_ready(m_amt, id_tis) {
                        rubun_cTypeImmutableString = rb_const_get_at(m_amt, id_tis);
                    }
                    if const_ready(m_amt, id_tb) {
                        rubun_cTypeBoolean = rb_const_get_at(m_amt, id_tb);
                    }
                    if const_ready(m_amt, id_tv) {
                        rubun_cTypeValue = rb_const_get_at(m_amt, id_tv);
                    }
                    let id_tdt = rb_intern(c"DateTime".as_ptr());
                    if const_ready(m_amt, id_tdt) {
                        rubun_cTypeDateTime = rb_const_get_at(m_amt, id_tdt);
                    }
                    let id_scv = rb_intern(c"SerializeCastValue".as_ptr());
                    if const_ready(m_amt, id_scv) {
                        rubun_mSCV = rb_const_get_at(m_amt, id_scv);
                        let id_di = rb_intern(c"DefaultImplementation".as_ptr());
                        if rb_type_p(rubun_mSCV, RUBY_T_MODULE) {
                            if rb_const_defined_at(rubun_mSCV, id_di) != 0 {
                                rubun_mSCVDefault = rb_const_get_at(rubun_mSCV, id_di);
                            }
                            id_orig_scv_serialize =
                                rb_intern(c"_rubun_orig_scv_serialize".as_ptr());
                            let scv_scls = rb_singleton_class(rubun_mSCV);
                            if !rubun_orig_installed(scv_scls, id_orig_scv_serialize)
                                && rb_method_boundp(scv_scls, id_serialize_m, 0) != 0
                            {
                                rt_alias(scv_scls, id_orig_scv_serialize, id_serialize_m);
                                rt_define_fast(rubun_mSCV, c"serialize".as_ptr(), rubun_scv_serialize as *const c_void, 2, rubun_scv_serialize as *mut c_void, 2, 1, 0);
                            }
                        }
                    }
                }
            }
            /* ActiveModel::AttributeMutationTracker#changed? & #change_to_attribute */
            let id_amt = rb_intern(c"AttributeMutationTracker".as_ptr());
            if const_ready(m_am, id_amt) {
                let c_amt = rb_const_get_at(m_am, id_amt);
                id_orig_mt_changed_p = rb_intern(c"_rubun_orig_mt_changed_p".as_ptr());
                id_orig_mt_change_to_attr = rb_intern(c"_rubun_orig_mt_change_to_attr".as_ptr());
                let id_chgp = rb_intern(c"changed?".as_ptr());
                let id_cta = rb_intern(c"change_to_attribute".as_ptr());
                if rb_type_p(c_amt, RUBY_T_CLASS)
                    && !rubun_orig_installed(c_amt, id_orig_mt_changed_p)
                    && rb_method_boundp(c_amt, id_chgp, 0) != 0
                    && rb_method_boundp(c_amt, id_cta, 0) != 0
                {
                    rt_alias(c_amt, id_orig_mt_changed_p, id_chgp);
                    rt_alias(c_amt, id_orig_mt_change_to_attr, id_cta);
                    rt_define_fast(c_amt, c"changed?".as_ptr(), rubun_mt_changed_p as *const c_void, -1, rubun_mt_changed_p_nb as *mut c_void, 1, 0, 0);
                    rt_define_fast(c_amt, c"change_to_attribute".as_ptr(), rubun_mt_change_to_attr as *const c_void, 1, rubun_mt_change_to_attr as *mut c_void, 1, 0, 0);
                }
            }
        }
    }

    /* ── ActiveRecord ───────────────────────────────────────────────────── */
    let id_ar = rb_intern(c"ActiveRecord".as_ptr());
    if !rt_skipped("active_record") && const_ready(rb_cObject, id_ar) {
        let m_ar = rb_const_get_at(rb_cObject, id_ar);
        if rb_type_p(m_ar, RUBY_T_MODULE) {
            rubun_mActiveRecord = m_ar;
            let id_am2 = rb_intern(c"AttributeMethods".as_ptr());
            if const_ready(m_ar, id_am2) {
                let m_am2 = rb_const_get_at(m_ar, id_am2);
                if rb_type_p(m_am2, RUBY_T_MODULE) {
                    let id_tzc_m = rb_intern(c"TimeZoneConversion".as_ptr());
                    if const_ready(m_am2, id_tzc_m) {
                        let m_tzc = rb_const_get_at(m_am2, id_tzc_m);
                        let id_tzc_c = rb_intern(c"TimeZoneConverter".as_ptr());
                        if rb_type_p(m_tzc, RUBY_T_MODULE) && const_ready(m_tzc, id_tzc_c) {
                            rubun_cTimeZoneConverter = rb_const_get_at(m_tzc, id_tzc_c);
                        }
                    }
                    let id_rd = rb_intern(c"Read".as_ptr());
                    if const_ready(m_am2, id_rd) {
                        let m_read = rb_const_get_at(m_am2, id_rd);
                        id_orig_read_attr = rb_intern(c"_rubun_orig_read_attr".as_ptr());
                        let id_ra = rb_intern(c"_read_attribute".as_ptr());
                        if rb_type_p(m_read, RUBY_T_MODULE)
                            && !rubun_orig_installed(m_read, id_orig_read_attr)
                            && rb_method_boundp(m_read, id_ra, 0) != 0
                        {
                            rt_alias(m_read, id_orig_read_attr, id_ra);
                            rt_define_fast(m_read, c"_read_attribute".as_ptr(), rubun_ar_read_attribute as *const c_void, 1, rubun_ar_read_attribute_nb as *mut c_void, 1, 0, 0);
                            rt_define_fast(m_read, c"attribute".as_ptr(), rubun_ar_read_attribute as *const c_void, 1, rubun_ar_read_attribute_nb as *mut c_void, 1, 0, 1);
                        }
                    }
                    let id_pk = rb_intern(c"PrimaryKey".as_ptr());
                    if const_ready(m_am2, id_pk) {
                        let m_pk = rb_const_get_at(m_am2, id_pk);
                        id_orig_pk_id = rb_intern(c"_rubun_orig_pk_id".as_ptr());
                        let id_id = rb_intern(c"id".as_ptr());
                        if rb_type_p(m_pk, RUBY_T_MODULE)
                            && !rubun_orig_installed(m_pk, id_orig_pk_id)
                            && rb_method_boundp(m_pk, id_id, 0) != 0
                        {
                            rt_alias(m_pk, id_orig_pk_id, id_id);
                            rt_define_fast(m_pk, c"id".as_ptr(), rubun_pk_id as *const c_void, 0, rubun_pk_id as *mut c_void, 0, 0, 0);
                        }
                    }
                }
            }
            let id_res = rb_intern(c"Result".as_ptr());
            if const_ready(m_ar, id_res) {
                let c_res = rb_const_get_at(m_ar, id_res);
                let id_ir = rb_intern(c"IndexedRow".as_ptr());
                if rb_type_p(c_res, RUBY_T_CLASS) && const_ready(c_res, id_ir) {
                    rubun_cIndexedRow = rb_const_get_at(c_res, id_ir);
                    id_orig_ir_aref = rb_intern(c"_rubun_orig_ir_aref".as_ptr());
                    id_orig_ir_fetch = rb_intern(c"_rubun_orig_ir_fetch".as_ptr());
                    if rb_type_p(rubun_cIndexedRow, RUBY_T_CLASS)
                        && !rubun_orig_installed(rubun_cIndexedRow, id_orig_ir_aref)
                        && rb_method_boundp(rubun_cIndexedRow, rubun_id_aref, 0) != 0
                        && rb_method_boundp(rubun_cIndexedRow, rubun_id_fetch, 0) != 0
                    {
                        rt_alias(rubun_cIndexedRow, id_orig_ir_aref, rubun_id_aref);
                        rt_alias(rubun_cIndexedRow, id_orig_ir_fetch, rubun_id_fetch);
                        rt_define_fast(rubun_cIndexedRow, c"[]".as_ptr(), rubun_indexed_row_aref as *const c_void, 1, rubun_indexed_row_aref as *mut c_void, 1, 0, 0);
                        rt_define_fast(rubun_cIndexedRow, c"fetch".as_ptr(), rubun_indexed_row_fetch as *const c_void, 1, rubun_indexed_row_fetch_nb as *mut c_void, 1, 0, 0);
                    }
                }
            }
            let id_ms = rb_intern(c"ModelSchema".as_ptr());
            if const_ready(m_ar, id_ms) {
                let m_ms = rb_const_get_at(m_ar, id_ms);
                let id_cm2 = rb_intern(c"ClassMethods".as_ptr());
                let id_cfa = rb_intern(c"column_for_attribute".as_ptr());
                if rb_type_p(m_ms, RUBY_T_MODULE) && rb_const_defined_at(m_ms, id_cm2) != 0 {
                    let m_ms_cm = rb_const_get_at(m_ms, id_cm2);
                    id_orig_ms_col_for_attr = rb_intern(c"_rubun_orig_ms_col_for_attr".as_ptr());
                    if rb_type_p(m_ms_cm, RUBY_T_MODULE)
                        && !rubun_orig_installed(m_ms_cm, id_orig_ms_col_for_attr)
                        && rb_method_boundp(m_ms_cm, id_cfa, 0) != 0
                    {
                        rt_alias(m_ms_cm, id_orig_ms_col_for_attr, id_cfa);
                        rt_define_fast(m_ms_cm, c"column_for_attribute".as_ptr(), rubun_ms_col_for_attr as *const c_void, 1, rubun_ms_col_for_attr as *mut c_void, 1, 0, 0);
                    }
                }
                id_orig_ar_col_for_attr = rb_intern(c"_rubun_orig_ar_col_for_attr".as_ptr());
                if rb_type_p(m_ms, RUBY_T_MODULE)
                    && !rubun_orig_installed(m_ms, id_orig_ar_col_for_attr)
                    && rb_method_boundp(m_ms, id_cfa, 0) != 0
                {
                    rt_alias(m_ms, id_orig_ar_col_for_attr, id_cfa);
                    rt_define_fast(m_ms, c"column_for_attribute".as_ptr(), rubun_ar_col_for_attr as *const c_void, 1, rubun_ar_col_for_attr as *mut c_void, 1, 0, 0);
                }
            }
            let id_ar_base = rb_intern(c"Base".as_ptr());
            if const_ready(m_ar, id_ar_base) {
                let c_ar_base = rb_const_get_at(m_ar, id_ar_base);
                rubun_cARBase = c_ar_base;
                if rb_type_p(c_ar_base, RUBY_T_CLASS) {
                    let scls = rb_singleton_class(c_ar_base);
                    id_orig_ar_conn_stack = rb_intern(c"_rubun_orig_ar_conn_stack".as_ptr());
                    id_orig_ar_conn_handler = rb_intern(c"_rubun_orig_ar_conn_handler".as_ptr());
                    id_orig_ar_col_for_attr = rb_intern(c"_rubun_orig_ar_col_for_attr".as_ptr());
                    id_orig_ar_type_for_attr = rb_intern(c"_rubun_orig_ar_type_for_attr".as_ptr());
                    let id_cts = rb_intern(c"connected_to_stack".as_ptr());
                    let id_ch = rb_intern(c"connection_handler".as_ptr());
                    let id_cfa = rb_intern(c"column_for_attribute".as_ptr());
                    let id_tfa = rb_intern(c"type_for_attribute".as_ptr());
                    if !rubun_orig_installed(scls, id_orig_ar_conn_stack)
                        && rb_method_boundp(scls, id_cts, 0) != 0
                    {
                        rt_alias(scls, id_orig_ar_conn_stack, id_cts);
                        rt_define_fast(c_ar_base, c"connected_to_stack".as_ptr(), rubun_ar_connected_to_stack as *const c_void, 0, rubun_ar_connected_to_stack as *mut c_void, 0, 1, 0);
                    }
                    id_orig_ar_current_role = rb_intern(c"_rubun_orig_ar_current_role".as_ptr());
                    id_orig_ar_current_shard = rb_intern(c"_rubun_orig_ar_current_shard".as_ptr());
                    id_orig_ar_current_preventing_writes = rb_intern(c"_rubun_orig_ar_current_pw".as_ptr());
                    id_orig_ar_preventing_writes_p = rb_intern(c"_rubun_orig_ar_pw_p".as_ptr());
                    id_default_role_m = rb_intern(c"default_role".as_ptr());
                    id_default_shard_m = rb_intern(c"default_shard".as_ptr());
                    let id_concurrent = rb_intern(c"Concurrent".as_ptr());
                    if nil_p(rubun_cConcurrentArray) && const_ready(rb_cObject, id_concurrent) {
                        let m_conc = rb_const_get_at(rb_cObject, id_concurrent);
                        let id_ary = rb_intern(c"Array".as_ptr());
                        if rb_type_p(m_conc, RUBY_T_MODULE) && const_ready(m_conc, id_ary) {
                            let c_ca = rb_const_get_at(m_conc, id_ary);
                            if rb_type_p(c_ca, RUBY_T_CLASS) {
                                rubun_cConcurrentArray = c_ca;
                            }
                        }
                    }
                    let id_cr = rb_intern(c"current_role".as_ptr());
                    let id_cs = rb_intern(c"current_shard".as_ptr());
                    let id_cpw = rb_intern(c"current_preventing_writes".as_ptr());
                    let id_pwp = rb_intern(c"preventing_writes?".as_ptr());
                    if !rubun_orig_installed(scls, id_orig_ar_current_role)
                        && rb_method_boundp(scls, id_cr, 0) != 0
                    {
                        rt_alias(scls, id_orig_ar_current_role, id_cr);
                        rt_define_fast(c_ar_base, c"current_role".as_ptr(), rubun_ar_current_role as *const c_void, 0, rubun_ar_current_role as *mut c_void, 0, 1, 0);
                    }
                    if !rubun_orig_installed(scls, id_orig_ar_current_shard)
                        && rb_method_boundp(scls, id_cs, 0) != 0
                    {
                        rt_alias(scls, id_orig_ar_current_shard, id_cs);
                        rt_define_fast(c_ar_base, c"current_shard".as_ptr(), rubun_ar_current_shard as *const c_void, 0, rubun_ar_current_shard as *mut c_void, 0, 1, 0);
                    }
                    if !rubun_orig_installed(scls, id_orig_ar_current_preventing_writes)
                        && rb_method_boundp(scls, id_cpw, 0) != 0
                    {
                        rt_alias(scls, id_orig_ar_current_preventing_writes, id_cpw);
                        rt_define_fast(c_ar_base, c"current_preventing_writes".as_ptr(), rubun_ar_current_preventing_writes as *const c_void, 0, rubun_ar_current_preventing_writes as *mut c_void, 0, 1, 0);
                    }
                    if !yjit
                        && !rubun_orig_installed(scls, id_orig_ar_preventing_writes_p)
                        && rb_method_boundp(scls, id_pwp, 0) != 0
                    {
                        rt_alias(scls, id_orig_ar_preventing_writes_p, id_pwp);
                        rt_define_fast(c_ar_base, c"preventing_writes?".as_ptr(), rubun_ar_preventing_writes_p as *const c_void, 1, rubun_ar_preventing_writes_p as *mut c_void, 1, 1, 0);
                    }
                    if !rubun_orig_installed(scls, id_orig_ar_conn_handler)
                        && rb_method_boundp(scls, id_ch, 0) != 0
                    {
                        rt_alias(scls, id_orig_ar_conn_handler, id_ch);
                        rt_define_fast(c_ar_base, c"connection_handler".as_ptr(), rubun_ar_connection_handler as *const c_void, 0, rubun_ar_connection_handler as *mut c_void, 0, 1, 0);
                    }
                    if !rubun_orig_installed(c_ar_base, id_orig_ar_col_for_attr)
                        && rb_method_boundp(c_ar_base, id_cfa, 0) != 0
                    {
                        rt_alias(c_ar_base, id_orig_ar_col_for_attr, id_cfa);
                        rt_define_fast(c_ar_base, c"column_for_attribute".as_ptr(), rubun_ar_col_for_attr as *const c_void, 1, rubun_ar_col_for_attr as *mut c_void, 1, 0, 0);
                    }
                    if !rubun_orig_installed(c_ar_base, id_orig_ar_type_for_attr)
                        && rb_method_boundp(c_ar_base, id_tfa, 0) != 0
                    {
                        rt_alias(c_ar_base, id_orig_ar_type_for_attr, id_tfa);
                        rt_define_fast(c_ar_base, c"type_for_attribute".as_ptr(), rubun_ar_type_for_attr as *const c_void, 1, rubun_ar_type_for_attr_nb as *mut c_void, 1, 0, 0);
                    }
                }
            }
            /* ActiveRecord::LogSubscriber#{logger,filter} */
            let id_ar_ls = rb_intern(c"LogSubscriber".as_ptr());
            if const_ready(m_ar, id_ar_ls) {
                let c_arls = rb_const_get_at(m_ar, id_ar_ls);
                id_orig_ls_filter = rb_intern(c"_rubun_orig_ls_filter".as_ptr());
                let id_flt_m = rb_intern(c"filter".as_ptr());
                if rb_type_p(c_arls, RUBY_T_CLASS)
                    && !rubun_orig_installed(c_arls, id_orig_ls_filter)
                    && rb_method_boundp(c_arls, id_flt_m, 0) != 0
                {
                    rt_alias(c_arls, id_orig_ls_filter, id_flt_m);
                    rt_define_fast(c_arls, c"logger".as_ptr(), rubun_ls_logger as *const c_void, 0, rubun_ls_logger as *mut c_void, 0, 0, 0);
                    rt_define_fast(c_arls, c"filter".as_ptr(), rubun_ls_filter as *const c_void, 2, rubun_ls_filter as *mut c_void, 2, 0, 1);
                }
            }
            /* ActiveRecord::Scoping::ScopeRegistry.instance */
            let id_scoping = rb_intern(c"Scoping".as_ptr());
            if const_ready(m_ar, id_scoping) {
                let m_scoping = rb_const_get_at(m_ar, id_scoping);
                let id_sreg = rb_intern(c"ScopeRegistry".as_ptr());
                if rb_type_p(m_scoping, RUBY_T_MODULE) && const_ready(m_scoping, id_sreg) {
                    let c_sreg = rb_const_get_at(m_scoping, id_sreg);
                    if rb_type_p(c_sreg, RUBY_T_CLASS) {
                        let s_sreg = rb_singleton_class(c_sreg);
                        id_orig_scope_reg_inst = rb_intern(c"_rubun_orig_scope_reg_inst".as_ptr());
                        let id_inst = rb_intern(c"instance".as_ptr());
                        if !rubun_orig_installed(s_sreg, id_orig_scope_reg_inst)
                            && rb_method_boundp(s_sreg, id_inst, 0) != 0
                        {
                            rt_alias(s_sreg, id_orig_scope_reg_inst, id_inst);
                            rt_define_fast(c_sreg, c"instance".as_ptr(), rubun_scope_reg_instance as *const c_void, 0, rubun_scope_reg_instance as *mut c_void, 0, 1, 0);
                        }
                    }
                }
            }
            /* ActiveRecord::ConnectionAdapters::SQLite3::Quoting */
            let id_ca2 = rb_intern(c"ConnectionAdapters".as_ptr());
            if const_ready(m_ar, id_ca2) {
                let m_ca2 = rb_const_get_at(m_ar, id_ca2);
                let id_sq3 = rb_intern(c"SQLite3".as_ptr());
                if rb_type_p(m_ca2, RUBY_T_MODULE) && const_ready(m_ca2, id_sq3) {
                    let m_sq3 = rb_const_get_at(m_ca2, id_sq3);
                    let id_q = rb_intern(c"Quoting".as_ptr());
                    if rb_type_p(m_sq3, RUBY_T_MODULE) && const_ready(m_sq3, id_q) {
                        let m_q = rb_const_get_at(m_sq3, id_q);
                        id_orig_sqlite_type_cast =
                            rb_intern(c"_rubun_orig_sqlite_type_cast".as_ptr());
                        let id_tc = rb_intern(c"type_cast".as_ptr());
                        if rb_type_p(m_q, RUBY_T_MODULE) {
                            if !rubun_orig_installed(m_q, id_orig_sqlite_type_cast)
                                && rb_method_boundp(m_q, id_tc, 0) != 0
                            {
                                rt_alias(m_q, id_orig_sqlite_type_cast, id_tc);
                                rt_define_fast(m_q, c"type_cast".as_ptr(), rubun_sqlite_type_cast as *const c_void, 1, rubun_sqlite_type_cast as *mut c_void, 1, 0, 0);
                            }
                            let id_qcn_c = rb_intern(c"QUOTED_COLUMN_NAMES".as_ptr());
                            let id_qtn_c = rb_intern(c"QUOTED_TABLE_NAMES".as_ptr());
                            let id_qcm = rb_intern(c"ClassMethods".as_ptr());
                            if rb_const_defined_at(m_q, id_qcn_c) != 0 {
                                rubun_sqlite_qcn_map = rb_const_get_at(m_q, id_qcn_c);
                            }
                            if rb_const_defined_at(m_q, id_qtn_c) != 0 {
                                rubun_sqlite_qtn_map = rb_const_get_at(m_q, id_qtn_c);
                            }
                            if rb_const_defined_at(m_q, id_qcm) != 0
                                && !nil_p(rubun_sqlite_qcn_map)
                            {
                                let m_qcm = rb_const_get_at(m_q, id_qcm);
                                id_orig_sqlite_qcn = rb_intern(c"_rubun_orig_sqlite_qcn".as_ptr());
                                id_orig_sqlite_qtn = rb_intern(c"_rubun_orig_sqlite_qtn".as_ptr());
                                let id_qcn_m = rb_intern(c"quote_column_name".as_ptr());
                                let id_qtn_m = rb_intern(c"quote_table_name".as_ptr());
                                if rb_type_p(m_qcm, RUBY_T_MODULE)
                                    && !rubun_orig_installed(m_qcm, id_orig_sqlite_qcn)
                                    && rb_method_boundp(m_qcm, id_qcn_m, 0) != 0
                                    && rb_method_boundp(m_qcm, id_qtn_m, 0) != 0
                                {
                                    rt_alias(m_qcm, id_orig_sqlite_qcn, id_qcn_m);
                                    rt_alias(m_qcm, id_orig_sqlite_qtn, id_qtn_m);
                                    rt_define_fast(m_qcm, c"quote_column_name".as_ptr(), rubun_sqlite_quote_col_cls as *const c_void, 1, rubun_sqlite_quote_col_cls as *mut c_void, 1, 0, 0);
                                    rt_define_fast(m_qcm, c"quote_table_name".as_ptr(), rubun_sqlite_quote_tbl_cls as *const c_void, 1, rubun_sqlite_quote_tbl_cls as *mut c_void, 1, 0, 0);
                                    rt_define_fast(m_q, c"quote_column_name".as_ptr(), rubun_sqlite_quote_col_inst as *const c_void, 1, rubun_sqlite_quote_col_inst as *mut c_void, 1, 0, 0);
                                    rt_define_fast(m_q, c"quote_table_name".as_ptr(), rubun_sqlite_quote_tbl_inst as *const c_void, 1, rubun_sqlite_quote_tbl_inst as *mut c_void, 1, 0, 0);
                                }
                            }
                        }
                    }
                }
                /* ActiveRecord::ConnectionAdapters::PostgreSQL::{Quoting,OID} */
                let id_pg = rb_intern(c"PostgreSQL".as_ptr());
                if rb_type_p(m_ca2, RUBY_T_MODULE) && const_ready(m_ca2, id_pg) {
                    let m_pg = rb_const_get_at(m_ca2, id_pg);
                    if rb_type_p(m_pg, RUBY_T_MODULE) {
                        let id_oid = rb_intern(c"OID".as_ptr());
                        if const_ready(m_pg, id_oid) {
                            let m_oid = rb_const_get_at(m_pg, id_oid);
                            if rb_type_p(m_oid, RUBY_T_MODULE) {
                                let id_pg_dt = rb_intern(c"DateTime".as_ptr());
                                let id_pg_ts = rb_intern(c"Timestamp".as_ptr());
                                let id_pg_ss = rb_intern(c"SpecializedString".as_ptr());
                                let id_pg_uuid = rb_intern(c"Uuid".as_ptr());
                                if nil_p(rubun_cPGDateTime) && const_ready(m_oid, id_pg_dt) {
                                    let c = rb_const_get_at(m_oid, id_pg_dt);
                                    if rb_type_p(c, RUBY_T_CLASS) {
                                        rubun_cPGDateTime = c;
                                    }
                                }
                                if nil_p(rubun_cPGTimestamp) && const_ready(m_oid, id_pg_ts) {
                                    let c = rb_const_get_at(m_oid, id_pg_ts);
                                    if rb_type_p(c, RUBY_T_CLASS) {
                                        rubun_cPGTimestamp = c;
                                    }
                                }
                                if nil_p(rubun_cPGSpecializedString) && const_ready(m_oid, id_pg_ss) {
                                    let c = rb_const_get_at(m_oid, id_pg_ss);
                                    if rb_type_p(c, RUBY_T_CLASS) {
                                        rubun_cPGSpecializedString = c;
                                    }
                                }
                                if nil_p(rubun_cPGUuid) && const_ready(m_oid, id_pg_uuid) {
                                    let c = rb_const_get_at(m_oid, id_pg_uuid);
                                    if rb_type_p(c, RUBY_T_CLASS) {
                                        rubun_cPGUuid = c;
                                    }
                                }
                            }
                        }
                    }
                    let id_q = rb_intern(c"Quoting".as_ptr());
                    if rb_type_p(m_pg, RUBY_T_MODULE) && const_ready(m_pg, id_q) {
                        let m_q = rb_const_get_at(m_pg, id_q);
                        if rb_type_p(m_q, RUBY_T_MODULE) {
                            let id_qcn_c = rb_intern(c"QUOTED_COLUMN_NAMES".as_ptr());
                            let id_qtn_c = rb_intern(c"QUOTED_TABLE_NAMES".as_ptr());
                            let id_qcm = rb_intern(c"ClassMethods".as_ptr());
                            if rb_const_defined_at(m_q, id_qcn_c) != 0 {
                                rubun_pg_qcn_map = rb_const_get_at(m_q, id_qcn_c);
                            }
                            if rb_const_defined_at(m_q, id_qtn_c) != 0 {
                                rubun_pg_qtn_map = rb_const_get_at(m_q, id_qtn_c);
                            }
                            if rb_const_defined_at(m_q, id_qcm) != 0
                                && !nil_p(rubun_pg_qcn_map)
                            {
                                let m_qcm = rb_const_get_at(m_q, id_qcm);
                                id_orig_pg_qcn = rb_intern(c"_rubun_orig_pg_qcn".as_ptr());
                                id_orig_pg_qtn = rb_intern(c"_rubun_orig_pg_qtn".as_ptr());
                                let id_qcn_m = rb_intern(c"quote_column_name".as_ptr());
                                let id_qtn_m = rb_intern(c"quote_table_name".as_ptr());
                                if rb_type_p(m_qcm, RUBY_T_MODULE)
                                    && !rubun_orig_installed(m_qcm, id_orig_pg_qcn)
                                    && rb_method_boundp(m_qcm, id_qcn_m, 0) != 0
                                    && rb_method_boundp(m_qcm, id_qtn_m, 0) != 0
                                {
                                    rt_alias(m_qcm, id_orig_pg_qcn, id_qcn_m);
                                    rt_alias(m_qcm, id_orig_pg_qtn, id_qtn_m);
                                    rt_define_fast(m_qcm, c"quote_column_name".as_ptr(), rubun_pg_quote_col_cls as *const c_void, 1, rubun_pg_quote_col_cls as *mut c_void, 1, 0, 0);
                                    rt_define_fast(m_qcm, c"quote_table_name".as_ptr(), rubun_pg_quote_tbl_cls as *const c_void, 1, rubun_pg_quote_tbl_cls as *mut c_void, 1, 0, 0);
                                    rt_define_fast(m_q, c"quote_column_name".as_ptr(), rubun_pg_quote_col_inst as *const c_void, 1, rubun_pg_quote_col_inst as *mut c_void, 1, 0, 0);
                                    rt_define_fast(m_q, c"quote_table_name".as_ptr(), rubun_pg_quote_tbl_inst as *const c_void, 1, rubun_pg_quote_tbl_inst as *mut c_void, 1, 0, 0);
                                }
                            }
                        }
                    }
                }
                /* ActiveRecord::ConnectionAdapters::{ConnectionHandler,PoolManager,PoolConfig} (!yjit only) */
                let id_ch_c = rb_intern(c"ConnectionHandler".as_ptr());
                let id_pm_c = rb_intern(c"PoolManager".as_ptr());
                let id_pc_c = rb_intern(c"PoolConfig".as_ptr());
                if !yjit
                    && !rt_skipped("conn_handler")
                    && rb_type_p(m_ca2, RUBY_T_MODULE)
                    && const_ready(m_ca2, id_ch_c)
                    && const_ready(m_ca2, id_pm_c)
                    && const_ready(m_ca2, id_pc_c)
                {
                    let c_ch = rb_const_get_at(m_ca2, id_ch_c);
                    let c_pm = rb_const_get_at(m_ca2, id_pm_c);
                    let c_pc = rb_const_get_at(m_ca2, id_pc_c);
                    if rb_type_p(c_ch, RUBY_T_CLASS)
                        && rb_type_p(c_pm, RUBY_T_CLASS)
                        && rb_type_p(c_pc, RUBY_T_CLASS)
                    {
                        rubun_cConnHandler = c_ch;
                        rubun_cPoolManager = c_pm;
                        rubun_cPoolConfig = c_pc;
                        id_orig_pool_config_pool = rb_intern(c"_rubun_orig_pool_config_pool".as_ptr());
                        let id_pool_m = rb_intern(c"pool".as_ptr());
                        if !rubun_orig_installed(c_pc, id_orig_pool_config_pool)
                            && rb_method_boundp(c_pc, id_pool_m, 0) != 0
                        {
                            rt_alias(c_pc, id_orig_pool_config_pool, id_pool_m);
                            rt_define_fast(c_pc, c"pool".as_ptr(), rubun_pool_config_pool as *const c_void, 0, rubun_pool_config_pool as *mut c_void, 0, 0, 0);
                        }
                        id_orig_ch_retrieve_pool = rb_intern(c"_rubun_orig_ch_retrieve_pool".as_ptr());
                        let id_rcp_m = rb_intern(c"retrieve_connection_pool".as_ptr());
                        if !rubun_orig_installed(c_ch, id_orig_ch_retrieve_pool)
                            && rb_method_boundp(c_ch, id_rcp_m, 0) != 0
                        {
                            rt_alias(c_ch, id_orig_ch_retrieve_pool, id_rcp_m);
                            rt_define_method(c_ch, c"retrieve_connection_pool".as_ptr(), rubun_ch_retrieve_connection_pool as *const c_void, -1);
                        }
                    }
                }
            }
            /* ActiveRecord::Type::{Integer,TypeMap} */
            let id_type = rb_intern(c"Type".as_ptr());
            if const_ready(m_ar, id_type) {
                let m_type = rb_const_get_at(m_ar, id_type);
                if rb_type_p(m_type, RUBY_T_MODULE) {
                    let id_arti = rb_intern(c"Integer".as_ptr());
                    if const_ready(m_type, id_arti) {
                        rubun_cARTypeInteger = rb_const_get_at(m_type, id_arti);
                    }
                    let id_artdt = rb_intern(c"DateTime".as_ptr());
                    if const_ready(m_type, id_artdt) {
                        rubun_cARTypeDateTime = rb_const_get_at(m_type, id_artdt);
                    }
                    let id_artxt = rb_intern(c"Text".as_ptr());
                    if nil_p(rubun_cARTypeText) && const_ready(m_type, id_artxt) {
                        let c = rb_const_get_at(m_type, id_artxt);
                        if rb_type_p(c, RUBY_T_CLASS) {
                            rubun_cARTypeText = c;
                        }
                    }
                    let id_tm = rb_intern(c"TypeMap".as_ptr());
                    if const_ready(m_type, id_tm) {
                        let c_tm = rb_const_get_at(m_type, id_tm);
                        id_ivar_cache = rb_intern(c"@cache".as_ptr());
                        id_ivar_backend = rb_intern(c"@backend".as_ptr());
                        id_orig_typemap_lookup = rb_intern(c"_rubun_orig_typemap_lookup".as_ptr());
                        id_orig_typemap_fetch = rb_intern(c"_rubun_orig_typemap_fetch".as_ptr());
                        let id_lkp = rb_intern(c"lookup".as_ptr());
                        if rb_type_p(c_tm, RUBY_T_CLASS)
                            && !rubun_orig_installed(c_tm, id_orig_typemap_lookup)
                            && rb_method_boundp(c_tm, id_lkp, 0) != 0
                            && rb_method_boundp(c_tm, rubun_id_fetch, 0) != 0
                        {
                            rt_alias(c_tm, id_orig_typemap_lookup, id_lkp);
                            rt_alias(c_tm, id_orig_typemap_fetch, rubun_id_fetch);
                            rt_define_fast(c_tm, c"lookup".as_ptr(), rubun_typemap_lookup as *const c_void, 1, rubun_typemap_lookup as *mut c_void, 1, 0, 0);
                            rt_define_method(c_tm, c"fetch".as_ptr(), rubun_typemap_fetch as *const c_void, 1);
                        }
                    }
                }
            }
        }
    }

    /* ── Arel (Collectors + Table#[] Flyweight are YJIT-safe; Visitor#visit stays !yjit!) ── */
    let id_arel = rb_intern(c"Arel".as_ptr());
    if !rt_skipped("arel") && const_ready(rb_cObject, id_arel) {
        let m_arel = rb_const_get_at(rb_cObject, id_arel);
        if rb_type_p(m_arel, RUBY_T_MODULE) {
            /* Arel::Table#[] flyweight cache (active under BOTH YJIT and non-YJIT!) */
            let id_tbl = rb_intern(c"Table".as_ptr());
            let id_attrs_m = rb_intern(c"Attributes".as_ptr());
            if !rt_skipped("arel_table") && const_ready(m_arel, id_tbl) && const_ready(m_arel, id_attrs_m) {
                let c_tbl = rb_const_get_at(m_arel, id_tbl);
                let m_attrs = rb_const_get_at(m_arel, id_attrs_m);
                let id_attr_c = rb_intern(c"Attribute".as_ptr());
                if rb_type_p(c_tbl, RUBY_T_CLASS)
                    && rb_type_p(m_attrs, RUBY_T_MODULE)
                    && const_ready(m_attrs, id_attr_c)
                {
                    let c_attr = rb_const_get_at(m_attrs, id_attr_c);
                    id_orig_arel_table_aref = rb_intern(c"_rubun_orig_arel_table_aref".as_ptr());
                    id_ivar_arel_klass = rb_intern(c"@klass".as_ptr());
                    id_ivar_rubun_attr_cache = rb_intern(c"@_rubun_attr_cache".as_ptr());
                    if rb_type_p(c_attr, RUBY_T_CLASS)
                        && !rubun_orig_installed(c_tbl, id_orig_arel_table_aref)
                        && rb_method_boundp(c_tbl, rubun_id_aref, 0) != 0
                    {
                        rubun_cArelTable = c_tbl;
                        rubun_cArelAttr = c_attr;
                        rt_alias(c_tbl, id_orig_arel_table_aref, rubun_id_aref);
                        rt_define_method(c_tbl, c"[]".as_ptr(), rubun_arel_table_aref as *const c_void, -1);
                    }
                }
            }
            let id_vis = rb_intern(c"Visitors".as_ptr());
            if !yjit && const_ready(m_arel, id_vis) {
                let m_vis = rb_const_get_at(m_arel, id_vis);
                if rb_type_p(m_vis, RUBY_T_MODULE) {
                    let id_v = rb_intern(c"Visitor".as_ptr());
                    let id_sqv = rb_intern(c"SQLite".as_ptr());
                    if const_ready(m_vis, id_sqv) {
                        rubun_cArelSQLite = rb_const_get_at(m_vis, id_sqv);
                    }
                    let id_pgv = rb_intern(c"PostgreSQL".as_ptr());
                    if nil_p(rubun_cArelPG) && const_ready(m_vis, id_pgv) {
                        let c = rb_const_get_at(m_vis, id_pgv);
                        if rb_type_p(c, RUBY_T_CLASS) {
                            rubun_cArelPG = c;
                        }
                    }
                    if const_ready(m_vis, id_v) {
                        let c_vis = rb_const_get_at(m_vis, id_v);
                        id_orig_arel_visit = rb_intern(c"_rubun_orig_arel_visit".as_ptr());
                        let id_visit = rb_intern(c"visit".as_ptr());
                        if rb_type_p(c_vis, RUBY_T_CLASS)
                            && !rubun_orig_installed(c_vis, id_orig_arel_visit)
                            && rb_method_boundp(c_vis, id_visit, 0) != 0
                        {
                            rt_alias(c_vis, id_orig_arel_visit, id_visit);
                            rt_define_fast(c_vis, c"visit".as_ptr(), rubun_arel_visitor_visit as *const c_void, -1, rubun_arel_visitor_visit as *mut c_void, -1, 0, 1);
                        }
                    }
                }
            }
            let id_nodes = rb_intern(c"Nodes".as_ptr());
            if const_ready(m_arel, id_nodes) {
                let m_nodes = rb_const_get_at(m_arel, id_nodes);
                let id_bp = rb_intern(c"BindParam".as_ptr());
                if rb_type_p(m_nodes, RUBY_T_MODULE) && const_ready(m_nodes, id_bp) {
                    rubun_cArelBindParam = rb_const_get_at(m_nodes, id_bp);
                }
            }
            let id_cols = rb_intern(c"Collectors".as_ptr());
            if const_ready(m_arel, id_cols) {
                let m_cols = rb_const_get_at(m_arel, id_cols);
                if rb_type_p(m_cols, RUBY_T_MODULE) {
                    let id_ps = rb_intern(c"PlainString".as_ptr());
                    let id_ss = rb_intern(c"SQLString".as_ptr());
                    let id_bd = rb_intern(c"Bind".as_ptr());
                    let id_cp = rb_intern(c"Composite".as_ptr());
                    let id_add_bind = rb_intern(c"add_bind".as_ptr());
                    if const_ready(m_cols, id_ps) {
                        rubun_cArelPlainStr = rb_const_get_at(m_cols, id_ps);
                        id_orig_arel_plain_lshift =
                            rb_intern(c"_rubun_orig_arel_plain_lshift".as_ptr());
                        if rb_type_p(rubun_cArelPlainStr, RUBY_T_CLASS)
                            && !rubun_orig_installed(rubun_cArelPlainStr, id_orig_arel_plain_lshift)
                            && rb_method_boundp(rubun_cArelPlainStr, rubun_id_lshift, 0) != 0
                        {
                            rt_alias(rubun_cArelPlainStr, id_orig_arel_plain_lshift, rubun_id_lshift);
                            rt_define_fast(rubun_cArelPlainStr, c"<<".as_ptr(), rubun_arel_plain_lshift as *const c_void, 1, rubun_arel_plain_lshift as *mut c_void, 1, 0, 0);
                        }
                    }
                    if const_ready(m_cols, id_ss) {
                        rubun_cArelSQLStr = rb_const_get_at(m_cols, id_ss);
                        id_orig_arel_sql_add_bind =
                            rb_intern(c"_rubun_orig_arel_sql_add_bind".as_ptr());
                        if rb_type_p(rubun_cArelSQLStr, RUBY_T_CLASS)
                            && !rubun_orig_installed(rubun_cArelSQLStr, id_orig_arel_sql_add_bind)
                            && rb_method_boundp(rubun_cArelSQLStr, id_add_bind, 0) != 0
                        {
                            rt_alias(rubun_cArelSQLStr, id_orig_arel_sql_add_bind, id_add_bind);
                            rt_define_method(rubun_cArelSQLStr, c"add_bind".as_ptr(), rubun_arel_sql_add_bind as *const c_void, 1);
                        }
                    }
                    if const_ready(m_cols, id_bd) {
                        rubun_cArelBind = rb_const_get_at(m_cols, id_bd);
                        id_orig_arel_bind_add_bind =
                            rb_intern(c"_rubun_orig_arel_bind_add_bind".as_ptr());
                        if rb_type_p(rubun_cArelBind, RUBY_T_CLASS)
                            && !rubun_orig_installed(rubun_cArelBind, id_orig_arel_bind_add_bind)
                            && rb_method_boundp(rubun_cArelBind, id_add_bind, 0) != 0
                        {
                            rt_alias(rubun_cArelBind, id_orig_arel_bind_add_bind, id_add_bind);
                            rt_define_fast(rubun_cArelBind, c"<<".as_ptr(), rubun_arel_bind_lshift as *const c_void, 1, rubun_arel_bind_lshift as *mut c_void, 1, 0, 0);
                            rt_define_fast(rubun_cArelBind, c"add_bind".as_ptr(), rubun_arel_bind_add_bind as *const c_void, 1, rubun_arel_bind_add_bind as *mut c_void, 1, 0, 0);
                        }
                    }
                    if const_ready(m_cols, id_cp) {
                        let c_comp = rb_const_get_at(m_cols, id_cp);
                        rubun_cArelComposite = c_comp;
                        id_orig_arel_comp_lshift =
                            rb_intern(c"_rubun_orig_arel_comp_lshift".as_ptr());
                        id_orig_arel_comp_add_bind =
                            rb_intern(c"_rubun_orig_arel_comp_add_bind".as_ptr());
                        if rb_type_p(c_comp, RUBY_T_CLASS)
                            && !rubun_orig_installed(c_comp, id_orig_arel_comp_lshift)
                            && rb_method_boundp(c_comp, rubun_id_lshift, 0) != 0
                            && rb_method_boundp(c_comp, id_add_bind, 0) != 0
                        {
                            rt_alias(c_comp, id_orig_arel_comp_lshift, rubun_id_lshift);
                            rt_alias(c_comp, id_orig_arel_comp_add_bind, id_add_bind);
                            rt_define_fast(c_comp, c"<<".as_ptr(), rubun_arel_comp_lshift as *const c_void, 1, rubun_arel_comp_lshift as *mut c_void, 1, 0, 0);
                            rt_define_method(c_comp, c"add_bind".as_ptr(), rubun_arel_comp_add_bind as *const c_void, 1);
                        }
                    }
                }
            }
        }
    }

    /* ── SimpleDelegator#__getobj__ ─────────────────────────────────────── */
    let id_sd = rb_intern(c"SimpleDelegator".as_ptr());
    if !yjit && !done_sd && !rt_skipped("delegator") && const_ready(rb_cObject, id_sd) {
        let c_sd = rb_const_get_at(rb_cObject, id_sd);
        if rb_type_p(c_sd, RUBY_T_CLASS)
            && rb_method_boundp(c_sd, rb_intern(c"__getobj__".as_ptr()), 0) != 0
        {
            done_sd = true;
            rt_define_fast(c_sd, c"__getobj__".as_ptr(), rubun_sd_getobj as *const c_void, 0, rubun_sd_getobj as *mut c_void, 0, 0, 0);
        }
    }

    /* ── Rack::Headers & Rack::Request::Env (YJIT-safe leaf C path!) ────── */
    let id_rack = rb_intern(c"Rack".as_ptr());
    if !rt_skipped("rack") && const_ready(rb_cObject, id_rack) {
        let m_rack = rb_const_get_at(rb_cObject, id_rack);
        if rb_type_p(m_rack, RUBY_T_MODULE) {
            let id_hdrs = rb_intern(c"Headers".as_ptr());
            if const_ready(m_rack, id_hdrs) {
                rubun_cRackHeaders = rb_const_get_at(m_rack, id_hdrs);
                id_orig_rh_aref = rb_intern(c"_rubun_orig_rh_aref".as_ptr());
                id_orig_rh_aset = rb_intern(c"_rubun_orig_rh_aset".as_ptr());
                id_orig_rh_key_p = rb_intern(c"_rubun_orig_rh_key_p".as_ptr());
                if rb_type_p(rubun_cRackHeaders, RUBY_T_CLASS)
                    && !rubun_orig_installed(rubun_cRackHeaders, id_orig_rh_aref)
                    && rb_method_boundp(rubun_cRackHeaders, rubun_id_aref, 0) != 0
                    && rb_method_boundp(rubun_cRackHeaders, rubun_id_aset, 0) != 0
                    && rb_method_boundp(rubun_cRackHeaders, rubun_id_key_p, 0) != 0
                {
                    rt_alias(rubun_cRackHeaders, id_orig_rh_aref, rubun_id_aref);
                    rt_alias(rubun_cRackHeaders, id_orig_rh_aset, rubun_id_aset);
                    rt_alias(rubun_cRackHeaders, id_orig_rh_key_p, rubun_id_key_p);
                    rt_define_fast(rubun_cRackHeaders, c"[]".as_ptr(), rubun_rh_aref as *const c_void, 1, rubun_rh_aref as *mut c_void, 1, 0, 0);
                    rt_define_fast(rubun_cRackHeaders, c"[]=".as_ptr(), rubun_rh_aset as *const c_void, 2, rubun_rh_aset as *mut c_void, 2, 0, 0);
                    rt_define_fast(rubun_cRackHeaders, c"key?".as_ptr(), rubun_rh_key_p as *const c_void, 1, rubun_rh_key_p as *mut c_void, 1, 0, 0);
                    rt_define_fast(rubun_cRackHeaders, c"has_key?".as_ptr(), rubun_rh_key_p as *const c_void, 1, rubun_rh_key_p as *mut c_void, 1, 0, 0);
                    rt_define_fast(rubun_cRackHeaders, c"include?".as_ptr(), rubun_rh_key_p as *const c_void, 1, rubun_rh_key_p as *mut c_void, 1, 0, 0);
                    rt_define_fast(rubun_cRackHeaders, c"member?".as_ptr(), rubun_rh_key_p as *const c_void, 1, rubun_rh_key_p as *mut c_void, 1, 0, 0);
                }
            }
            /* Rack 2.2 Rack::Utils::HeaderHash */
            let id_utils = rb_intern(c"Utils".as_ptr());
            if !yjit && const_ready(m_rack, id_utils) {
                let m_utils = rb_const_get_at(m_rack, id_utils);
                let id_hh = rb_intern(c"HeaderHash".as_ptr());
                if rb_type_p(m_utils, RUBY_T_MODULE) && const_ready(m_utils, id_hh) {
                    rubun_cRackHeaderHash = rb_const_get_at(m_utils, id_hh);
                    id_ivar_hh_names = rb_intern(c"@names".as_ptr());
                    id_orig_rhh_aref = rb_intern(c"_rubun_orig_rhh_aref".as_ptr());
                    id_orig_rhh_aset = rb_intern(c"_rubun_orig_rhh_aset".as_ptr());
                    id_orig_rhh_key_p = rb_intern(c"_rubun_orig_rhh_key_p".as_ptr());
                    id_orig_rhh_delete = rb_intern(c"_rubun_orig_rhh_delete".as_ptr());
                    let id_del = rb_intern(c"delete".as_ptr());
                    if rb_type_p(rubun_cRackHeaderHash, RUBY_T_CLASS)
                        && !rubun_orig_installed(rubun_cRackHeaderHash, id_orig_rhh_aref)
                        && rb_method_boundp(rubun_cRackHeaderHash, rubun_id_aref, 0) != 0
                        && rb_method_boundp(rubun_cRackHeaderHash, rubun_id_aset, 0) != 0
                        && rb_method_boundp(rubun_cRackHeaderHash, rubun_id_key_p, 0) != 0
                        && rb_method_boundp(rubun_cRackHeaderHash, id_del, 0) != 0
                    {
                        rt_alias(rubun_cRackHeaderHash, id_orig_rhh_aref, rubun_id_aref);
                        rt_alias(rubun_cRackHeaderHash, id_orig_rhh_aset, rubun_id_aset);
                        rt_alias(rubun_cRackHeaderHash, id_orig_rhh_key_p, rubun_id_key_p);
                        rt_alias(rubun_cRackHeaderHash, id_orig_rhh_delete, id_del);
                        rt_define_fast(rubun_cRackHeaderHash, c"[]".as_ptr(), rubun_rhh_aref as *const c_void, 1, rubun_rhh_aref as *mut c_void, 1, 0, 0);
                        rt_define_fast(rubun_cRackHeaderHash, c"[]=".as_ptr(), rubun_rhh_aset as *const c_void, 2, rubun_rhh_aset as *mut c_void, 2, 0, 0);
                        rt_define_fast(rubun_cRackHeaderHash, c"key?".as_ptr(), rubun_rhh_key_p as *const c_void, 1, rubun_rhh_key_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(rubun_cRackHeaderHash, c"has_key?".as_ptr(), rubun_rhh_key_p as *const c_void, 1, rubun_rhh_key_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(rubun_cRackHeaderHash, c"include?".as_ptr(), rubun_rhh_key_p as *const c_void, 1, rubun_rhh_key_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(rubun_cRackHeaderHash, c"member?".as_ptr(), rubun_rhh_key_p as *const c_void, 1, rubun_rhh_key_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(rubun_cRackHeaderHash, c"delete".as_ptr(), rubun_rhh_delete as *const c_void, 1, rubun_rhh_delete as *mut c_void, 1, 0, 0);
                    }
                }
            }
            let id_req = rb_intern(c"Request".as_ptr());
            if const_ready(m_rack, id_req) {
                let c_req = rb_const_get_at(m_rack, id_req);
                let id_env = rb_intern(c"Env".as_ptr());
                if rb_type_p(c_req, RUBY_T_CLASS) && const_ready(c_req, id_env) {
                    let m_env = rb_const_get_at(c_req, id_env);
                    id_orig_fetch_header = rb_intern(c"_rubun_orig_fetch_header".as_ptr());
                    id_orig_get_header = rb_intern(c"_rubun_orig_get_header".as_ptr());
                    id_orig_has_header = rb_intern(c"_rubun_orig_has_header".as_ptr());
                    id_orig_set_header = rb_intern(c"_rubun_orig_set_header".as_ptr());
                    let id_fh = rb_intern(c"fetch_header".as_ptr());
                    let id_gh = rb_intern(c"get_header".as_ptr());
                    let id_hh = rb_intern(c"has_header?".as_ptr());
                    let id_sh = rb_intern(c"set_header".as_ptr());
                    if rb_type_p(m_env, RUBY_T_MODULE)
                        && !rubun_orig_installed(m_env, id_orig_fetch_header)
                        && rb_method_boundp(m_env, id_fh, 0) != 0
                        && rb_method_boundp(m_env, id_gh, 0) != 0
                        && rb_method_boundp(m_env, id_hh, 0) != 0
                        && rb_method_boundp(m_env, id_sh, 0) != 0
                    {
                        rt_alias(m_env, id_orig_fetch_header, id_fh);
                        rt_alias(m_env, id_orig_get_header, id_gh);
                        rt_alias(m_env, id_orig_has_header, id_hh);
                        rt_alias(m_env, id_orig_set_header, id_sh);
                        rt_define_fast(m_env, c"fetch_header".as_ptr(), rubun_req_fetch_header as *const c_void, 1, rubun_req_fetch_header_nb as *mut c_void, 1, 0, 0);
                        rt_define_fast(m_env, c"get_header".as_ptr(), rubun_req_get_header as *const c_void, 1, rubun_req_get_header as *mut c_void, 1, 0, 0);
                        rt_define_fast(m_env, c"has_header?".as_ptr(), rubun_req_has_header_p as *const c_void, 1, rubun_req_has_header_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(m_env, c"set_header".as_ptr(), rubun_req_set_header as *const c_void, 2, rubun_req_set_header as *mut c_void, 2, 0, 0);
                    }
                }
            }
        }
    }

    /* ── Pathname#join ──────────────────────────────────────────────────── */
    let id_pn = rb_intern(c"Pathname".as_ptr());
    if !rt_skipped("pathname") && const_ready(rb_cObject, id_pn) {
        rubun_cPathname = rb_const_get_at(rb_cObject, id_pn);
        id_ivar_path = rb_intern(c"@path".as_ptr());
        id_orig_pathname_join = rb_intern(c"_rubun_orig_pathname_join".as_ptr());
        if rb_type_p(rubun_cPathname, RUBY_T_CLASS)
            && !rubun_orig_installed(rubun_cPathname, id_orig_pathname_join)
            && rb_method_boundp(rubun_cPathname, rubun_id_join, 0) != 0
        {
            rt_alias(rubun_cPathname, id_orig_pathname_join, rubun_id_join);
            rt_define_fast(rubun_cPathname, c"join".as_ptr(), rubun_pathname_join as *const c_void, -1, rubun_pathname_join as *mut c_void, -1, 0, 0);
        }
    }

    /* ── Logger::LogDevice#write & Logger#add / #log ────────────────────── */
    let id_logger = rb_intern(c"Logger".as_ptr());
    if !rt_skipped("logger") && const_ready(rb_cObject, id_logger) {
        let c_logger = rb_const_get_at(rb_cObject, id_logger);
        id_ivar_logdev = rb_intern(c"@logdev".as_ptr());
        id_ivar_level = rb_intern(c"@level".as_ptr());
        id_orig_logger_add = rb_intern(c"_rubun_orig_logger_add".as_ptr());
        let id_add = rb_intern(c"add".as_ptr());
        if !yjit
            && rb_type_p(c_logger, RUBY_T_CLASS)
            && !rubun_orig_installed(c_logger, id_orig_logger_add)
            && rb_method_boundp(c_logger, id_add, 0) != 0
        {
            rt_alias(c_logger, id_orig_logger_add, id_add);
            rt_define_method(c_logger, c"add".as_ptr(), rubun_logger_add as *const c_void, -1);
            rt_define_method(c_logger, c"log".as_ptr(), rubun_logger_add as *const c_void, -1);
        }
        let id_ld = rb_intern(c"LogDevice".as_ptr());
        if rb_type_p(c_logger, RUBY_T_CLASS) && const_ready(c_logger, id_ld) {
            let c_ld = rb_const_get_at(c_logger, id_ld);
            rubun_cLogDevice = c_ld;
            // LogDevice owns IO encoding, rotation, synchronization and its error policy.
            id_write_m = rb_intern(c"write".as_ptr());
        }
    }

    /* ── Concurrent::Map#fetch & #fetch_or_store ────────────────────────── */
    let id_conc = rb_intern(c"Concurrent".as_ptr());
    if !yjit && !rt_skipped("concurrent_map") && const_ready(rb_cObject, id_conc) {
        let m_conc = rb_const_get_at(rb_cObject, id_conc);
        let id_map = rb_intern(c"Map".as_ptr());
        if rb_type_p(m_conc, RUBY_T_MODULE) && const_ready(m_conc, id_map) {
            let c_map = rb_const_get_at(m_conc, id_map);
            id_ivar_backend = rb_intern(c"@backend".as_ptr());
            id_orig_cm_fetch = rb_intern(c"_rubun_orig_cm_fetch".as_ptr());
            id_orig_cm_fetch_or_store = rb_intern(c"_rubun_orig_cm_fetch_or_store".as_ptr());
            let id_fos = rb_intern(c"fetch_or_store".as_ptr());
            if rb_type_p(c_map, RUBY_T_CLASS)
                && !rubun_orig_installed(c_map, id_orig_cm_fetch)
                && rb_method_boundp(c_map, rubun_id_fetch, 0) != 0
                && rb_method_boundp(c_map, id_fos, 0) != 0
            {
                rt_alias(c_map, id_orig_cm_fetch, rubun_id_fetch);
                rt_alias(c_map, id_orig_cm_fetch_or_store, id_fos);
                rt_define_fast(c_map, c"fetch".as_ptr(), rubun_cm_fetch as *const c_void, -1, rubun_cm_fetch_nb as *mut c_void, 1, 0, 0);
                rt_define_method(c_map, c"fetch_or_store".as_ptr(), rubun_cm_fetch_or_store as *const c_void, -1);
            }
            // Also accelerate Concurrent::Map#[] and #compute_if_absent (lock-free read fast path)
            id_orig_cm_aref = rb_intern(c"_rubun_orig_cm_aref".as_ptr());
            id_orig_cm_cia = rb_intern(c"_rubun_orig_cm_cia".as_ptr());
            let id_cia = rb_intern(c"compute_if_absent".as_ptr());
            if rb_type_p(c_map, RUBY_T_CLASS)
                && !rubun_orig_installed(c_map, id_orig_cm_aref)
                && rb_method_boundp(c_map, rubun_id_aref, 0) != 0
            {
                rt_alias(c_map, id_orig_cm_aref, rubun_id_aref);
                rt_define_fast(c_map, c"[]".as_ptr(), rubun_cm_aref as *const c_void, 1, rubun_cm_aref as *mut c_void, 1, 0, 0);
            }
            if rb_type_p(c_map, RUBY_T_CLASS)
                && !rubun_orig_installed(c_map, id_orig_cm_cia)
                && rb_method_boundp(c_map, id_cia, 0) != 0
            {
                rt_alias(c_map, id_orig_cm_cia, id_cia);
                rt_define_method(c_map, c"compute_if_absent".as_ptr(), rubun_cm_compute_if_absent as *const c_void, 1);
            }
        }
    }

    /* ── Expose RubunRT._install_fast_class_attr & _install_dc_getobj ───── */
    if !done_rt_helpers && !nil_p(rubun_mRT) {
        done_rt_helpers = true;
        rt_define_singleton_method(
            rubun_mRT,
            c"_install_fast_class_attr".as_ptr(),
            rubun_install_fast_class_attr_m as *const c_void,
            -1,
        );
        rt_define_singleton_method(
            rubun_mRT,
            c"_install_dc_getobj".as_ptr(),
            rubun_install_dc_getobj_m as *const c_void,
            1,
        );
    }

    /* ── Ruby Setup Hooks: ClassAttribute (YJIT-safe!), DelegateClass, ErrorHighlight ── */
    if !done_ca_eval && !rt_skipped("class_attr") && !nil_p(rubun_mClassAttr) && !nil_p(rubun_mRT) {
        done_ca_eval = true;
        rb_eval_string(
            cr#"if defined?(::ActiveSupport::ClassAttribute) && !defined?(::Rubun::ClassAttrFastInstalled)
  ::Rubun.const_set(:ClassAttrFastInstalled, true)
  ca_custom_classes = Hash.new { |h, k| h[k] = [] }
  ca_all_names = {}
  setup_ca = -> do
    k_class = ::Kernel.instance_method(:class)
    dep_proxy = defined?(::ActiveSupport::Deprecation::DeprecatedConstantProxy) ? ::ActiveSupport::Deprecation::DeprecatedConstantProxy : nil
    is_dep_proxy = ->(obj) { dep_proxy && k_class.bind_call(obj) <= dep_proxy }
    ca_owners = []
    all_mods = []
    ObjectSpace.each_object(Module) do |k|
      next if is_dep_proxy.call(k)
      next if k.singleton_class?
      sc = k.singleton_class
      all_mods << [k, sc]
      has_ca = false
      sc.private_instance_methods(false).each do |m|
        ms = m.to_s
        next unless ms.start_with?('__class_attr_') && !ms.end_with?('=')
        ca_all_names[ms.delete_prefix('__class_attr_').to_sym] = true
        has_ca = true
      end
      ca_owners << k if has_ca
    end
    is_std_ca = ->(um, base_sym, allow_c) do
      iseq = RubyVM::InstructionSequence.of(um)
      return allow_c if iseq.nil?
      body = iseq.to_a[13]
      return false unless body.is_a?(Array)
      insns = body.select { |x| x.is_a?(Array) }
      insns.length <= 3 && insns.any? { |ins| ins[0] == :opt_send_without_block && ins[1].is_a?(Hash) && ins[1][:mid] == :"__class_attr_#{base_sym}" }
    end
    ::Rubun.const_set(:CA_IS_STD, is_std_ca)
    all_mods.each do |k, sc|
      (sc.public_instance_methods(false) + sc.protected_instance_methods(false) + sc.private_instance_methods(false)).each do |m|
        next unless ca_all_names[m]
        unless is_std_ca.call(sc.instance_method(m), m, false)
          ca_custom_classes[m] << k
        end
      end
    end
    ca_safe_for = ->(klass, base) do
      list = ca_custom_classes[base]
      return true if list.empty?
      list.none? { |c| ((klass <= c) || (c <= klass)) rescue true }
    end
    ::Rubun.const_set(:CA_SAFE_FOR, ca_safe_for)
    priority = []
    priority << ::ActiveRecord::Base if defined?(::ActiveRecord::Base)
    priority << ::ActiveModel::Validations if defined?(::ActiveModel::Validations)
    priority << ::ActionController::Base if defined?(::ActionController::Base)
    priority << ::ActionController::API if defined?(::ActionController::API)
    priority << ::AbstractController::Base if defined?(::AbstractController::Base)
    priority << ::ActionView::Base if defined?(::ActionView::Base)
    priority << ::ActiveJob::Base if defined?(::ActiveJob::Base)
    priority << ::ActionMailer::Base if defined?(::ActionMailer::Base)
    priority << ::ApplicationRecord if defined?(::ApplicationRecord)
    priority << ::ApplicationController if defined?(::ApplicationController)
    priority << ::ApplicationJob if defined?(::ApplicationJob)
    priority << ::ApplicationMailer if defined?(::ApplicationMailer)
    restore_ca_pub = ->(klass, base, ns_name, pub_vis) do
      return if pub_vis < 0
      scls = klass.singleton_class
      um = (scls.instance_method(base) rescue nil)
      return unless um && um.owner != scls && RubyVM::InstructionSequence.of(um).nil?
      vis_kw = pub_vis == 1 ? 'private' : (pub_vis == 2 ? 'protected' : 'public')
      scls.class_eval("def #{base}; #{ns_name}; end; #{vis_kw} :#{base}", __FILE__, __LINE__)
    end
    ::Rubun.const_set(:CA_RESTORE_PUB, restore_ca_pub)
    ca_owners.sort_by! { |k| k.ancestors.length }
    seen = {}.compare_by_identity
    ca_full = false
    install_ca = ->(klass) do
      return if seen[klass] || is_dep_proxy.call(klass) || klass.singleton_class?
      seen[klass] = true
      scls = klass.singleton_class
      scls.private_instance_methods(false).each do |m|
        ms = m.to_s
        next unless ms.start_with?('__class_attr_') && !ms.end_with?('=')
        loc = scls.instance_method(m).source_location
        next unless loc && loc[0].end_with?('active_support/class_attribute.rb')
        base = ms.delete_prefix('__class_attr_').to_sym
        pub_vis = -1
        if ca_safe_for.call(klass, base)
          if scls.public_method_defined?(base, true)
            pub_vis = 0
          elsif scls.protected_method_defined?(base, true)
            pub_vis = 2
          elsif scls.private_method_defined?(base, true)
            pub_vis = 1
          end
        end
        if ca_full
          restore_ca_pub.call(klass, base, m, pub_vis)
        else
          val = klass.__send__(m)
          unless ::RubunRT._install_fast_class_attr(klass, base, m, val, pub_vis)
            ca_full = true
            restore_ca_pub.call(klass, base, m, pub_vis)
          end
        end
      end
    end
    priority.each(&install_ca)
    ca_owners.each(&install_ca)
  end
  if defined?(::ActiveSupport) && ::ActiveSupport.respond_to?(:deprecator)
    ::ActiveSupport.deprecator.silence(&setup_ca)
  else
    setup_ca.call
  end
  ::ActiveSupport::ClassAttribute.singleton_class.prepend(Module.new do
    def redefine(owner, name, namespaced_name, value)
      pub_vis = -1
      base = name.to_sym
      unless owner.singleton_class?
        if ::Rubun::CA_SAFE_FOR.call(owner, base)
          scls = owner.singleton_class
          if scls.public_method_defined?(base, true)
            pub_vis = 0 if ::Rubun::CA_IS_STD.call(scls.instance_method(base), base, true)
          elsif scls.protected_method_defined?(base, true)
            pub_vis = 2 if ::Rubun::CA_IS_STD.call(scls.instance_method(base), base, true)
          elsif scls.private_method_defined?(base, true)
            pub_vis = 1 if ::Rubun::CA_IS_STD.call(scls.instance_method(base), base, true)
          end
        end
        if ::RubunRT._install_fast_class_attr(owner, base, namespaced_name.to_sym, value, pub_vis)
          ::Rubun::AJ_QA_SYNC.call(owner) if base == :_queue_adapter && defined?(::Rubun::AJ_QA_SYNC)
          return
        end
      end
      res = super
      ::Rubun::CA_RESTORE_PUB.call(owner, base, namespaced_name, pub_vis) unless owner.singleton_class?
      ::Rubun::AJ_QA_SYNC.call(owner) if base == :_queue_adapter && defined?(::Rubun::AJ_QA_SYNC)
      res
    end
  end)
end
"#.as_ptr(),
        );
    }

    let id_delegator = rb_intern(c"Delegator".as_ptr());
    if !yjit && !done_delegator_eval && !rt_skipped("delegator") && !nil_p(rubun_mRT) && const_ready(rb_cObject, id_delegator) {
        done_delegator_eval = true;
        rb_eval_string(
            cr#"if defined?(::Delegator) && !defined?(::Rubun::DelegateFastInstalled)
  ::Rubun.const_set(:DelegateFastInstalled, true)
  ObjectSpace.each_object(Class) do |k|
    next unless k < ::Delegator
    next if defined?(::SimpleDelegator) && (k == ::SimpleDelegator || k < ::SimpleDelegator)
    next unless k.instance_methods(false).include?(:__getobj__)
    loc = k.instance_method(:__getobj__).source_location
    next unless loc && loc[0].end_with?('/delegate.rb')
    ::RubunRT._install_dc_getobj(k)
  end
  ::Kernel.prepend(Module.new do
    def DelegateClass(superclass, &block)
      k = super
      ::RubunRT._install_dc_getobj(k) if k.is_a?(Class)
      k
    end
  end)
end
"#.as_ptr(),
        );
    }

    let id_eh = rb_intern(c"ErrorHighlight".as_ptr());
    if !done_eh_eval && !rt_skipped("error_highlight") && const_ready(rb_cObject, id_eh) {
        done_eh_eval = true;
        rb_eval_string(
            cr#"if defined?(::ErrorHighlight) && !defined?(::Rubun::ErrorHighlightMemoInstalled)
  ::Rubun.const_set(:ErrorHighlightMemoInstalled, true)
  eh_prism_index = {}
  eh_spot_cache = {}
  eh_file_index = ->(path, mtime) do
    cached = eh_prism_index[path]
    return cached[1] if cached && cached[0] == mtime
    require "prism"
    return nil if ::Prism::VERSION < "1.0.0"
    eh_prism_index.clear if eh_prism_index.size >= 128
    parsed = ::Prism.parse_file(path)
    idx = {}
    root = parsed.value
    if root
      stack = [root]
      while (n = stack.pop)
        idx[n.node_id] = n
        n.compact_child_nodes.each { |c| stack << c }
      end
    end
    eh_prism_index[path] = [mtime, idx]
    idx
  end
  ::ErrorHighlight.singleton_class.prepend(Module.new do
    define_method(:prism_find) do |location|
      path = location.absolute_path
      return nil unless path
      mtime = File.mtime(path) rescue nil
      return super(location) unless mtime
      node_id = ::RubyVM::AbstractSyntaxTree.node_id_for_backtrace_location(location)
      idx = eh_file_index.call(path, mtime)
      idx ? idx[node_id] : super(location)
    end
    private :prism_find

    define_method(:spot) do |obj, **kw|
      if ::Exception === obj && !kw[:script_lines]
        loc = kw[:backtrace_location]
        pt = kw.fetch(:point_type, :name)
        name = nil
        unless loc
          pt = :args if ::TypeError === obj || ::ArgumentError === obj
          locs = obj.backtrace_locations
          return nil unless locs && (loc = locs.first)
          name = obj.name if ::NameError === obj
        end
        if ::Thread::Backtrace::Location === loc && (path = loc.absolute_path)
          mtime = File.mtime(path) rescue nil
          node_id = (::RubyVM::AbstractSyntaxTree.node_id_for_backtrace_location(loc) rescue nil)
          if mtime && node_id
            key = [path, mtime, node_id, pt, name]
            if eh_spot_cache.key?(key)
              res = eh_spot_cache[key]
              return res ? res.dup : nil
            end
            eh_spot_cache.clear if eh_spot_cache.size >= 4096
            idx = eh_file_index.call(path, mtime)
            if idx
              node = idx[node_id]
              res = node ? super(node, point_type: pt, name: name) : nil
              eh_spot_cache[key] = res
              return res ? res.dup : nil
            end
            res = super(obj, **kw)
            eh_spot_cache[key] = res
            return res ? res.dup : nil
          end
        end
      end
      super(obj, **kw)
    rescue ::SyntaxError, ::SystemCallError, ::ArgumentError
      nil
    end
  end)
end
if defined?(::ActionDispatch::ExceptionWrapper) && !defined?(::Rubun::ExceptionWrapperCacheInstalled)
  ::Rubun.const_set(:ExceptionWrapperCacheInstalled, true)
  ew_lines_cache = {}
  ::ActionDispatch::ExceptionWrapper.prepend(Module.new do
    define_method(:source_fragment) do |path, line|
      return unless defined?(::Rails) && ::Rails.respond_to?(:root) && ::Rails.root
      full = ::Rails.root.join(path).to_s
      st = File.stat(full) rescue nil
      return nil unless st && st.file?
      mtime = st.mtime
      cached = ew_lines_cache[full]
      if cached && cached[0] == mtime
        lines = cached[1]
      else
        ew_lines_cache.clear if ew_lines_cache.size >= 128
        lines = File.readlines(full)
        ew_lines_cache[full] = [mtime, lines]
      end
      extract_source_fragment_lines(lines, line)
    end
    private :source_fragment
  end)
end
"#.as_ptr(),
        );
    }
}

pub unsafe fn rubun_install_rails_fastpaths() {
    static mut ROOTS_PINNED: bool = false;
    if !ROOTS_PINNED {
        ROOTS_PINNED = true;
        rubun_pin_static(ptr::addr_of_mut!(rubun_cPathname));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cInheritableOptions));
        rubun_pin_static(ptr::addr_of_mut!(rubun_ies_cached_scope));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mIES));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cAttrSet));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cLazyAttrSet));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cAttrFromDB));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cAttrFromUser));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cAttrWithCast));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cIndexedRow));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cTypeInteger));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cARTypeInteger));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cTypeValue));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cTypeString));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cTypeImmutableString));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cTypeBoolean));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cTypeDateTime));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cARTypeDateTime));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cARTypeText));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cPGDateTime));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cPGTimestamp));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cPGSpecializedString));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cPGUuid));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cASTimeZone));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cTimeZoneConverter));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mActiveRecord));
        rubun_pin_static(ptr::addr_of_mut!(cached_utc_tz));
        rubun_pin_static(ptr::addr_of_mut!(cached_utc_period));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mLTSL));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cCbBefore));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cCbAfter));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cCbEnv));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cCbChain));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cCbSeq));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cCtMethodCall));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cCtObjectCall));
        rubun_pin_static(ptr::addr_of_mut!(rubun_default_terminator));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cInstrSubErr));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mClassAttr));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cLogDevice));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cSimpleFormatter));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mTaggedFmt));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cArelPlainStr));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cArelSQLStr));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cArelBind));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cArelComposite));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cArelSQLite));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cArelPG));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cArelBindParam));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mSCV));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mSCVDefault));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cArelTable));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cArelAttr));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cParamFilter));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cFanoutNullHandle));
        rubun_pin_static(ptr::addr_of_mut!(rubun_sqlite_qcn_map));
        rubun_pin_static(ptr::addr_of_mut!(rubun_sqlite_qtn_map));
        rubun_pin_static(ptr::addr_of_mut!(rubun_pg_qcn_map));
        rubun_pin_static(ptr::addr_of_mut!(rubun_pg_qtn_map));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cARBase));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cConcurrentArray));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cASExecCtxRecord));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cConnHandler));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cPoolManager));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cPoolConfig));
        rubun_pin_static(ptr::addr_of_mut!(rubun_ca_vals_ary));
        rubun_pin_static(ptr::addr_of_mut!(rubun_ca_owners_ary));
        rubun_pin_static(ptr::addr_of_mut!(rubun_ca_names_ary));
        rubun_pin_static(ptr::addr_of_mut!(rubun_ca_ns_ary));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cRackHeaderHash));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cAMErrors));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cACParameters));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cStringInquirer));
    }
    if !rt_skipped("as_blank") {
        rubun_install_as_blank_fastpaths();
    }
    if !rt_skipped("fileutils") {
        rubun_install_fileutils_fastpath();
    }
    rubun_install_hash_subclass_fastpaths();
    crate::erb_rt::rubun_erb_install_fastpaths();
    crate::fast_rails::rubun_install_fast_rails_accelerators();
    rubun_install_late_fastpaths();
}

/// Lightweight incremental installer called from `rubun_install_rails_fastpaths()` AND
/// from `patch_rt::rubun_on_require_patch` whenever `$LOADED_FEATURES` grows.
/// Picks up Rails/PostgreSQL/Test framework classes loaded AFTER `config/environment.rb`
/// (e.g., `rails/test_help`, `ActiveJob::TestHelper`, `ActiveRecord::TestFixtures`,
/// `PostgreSQL::OID`, `Arel::Visitors::PostgreSQL`, `PostgreSQLAdapter`).
pub unsafe fn rubun_install_late_fastpaths() {
    static mut DONE_PG_QUOTING: bool = false;
    static mut DONE_PG_OID: bool = false;
    static mut DONE_AREL_PG: bool = false;
    static mut DONE_AJ_TEST_HELPER: bool = false;
    static mut DONE_PIN_CONN: bool = false;
    static mut DONE_HASH_KEYS: bool = false;
    static mut DONE_AM_ERRORS: bool = false;
    static mut DONE_AC_PARAMS: bool = false;
    static mut DONE_STR_INQ: bool = false;
    static mut DONE_WEBMOCK: bool = false;

    let yjit = rubun_is_yjit_enabled();

    // 1. Re-check late-loaded fast_rails PostgreSQL / ConnectionPool / YAML / Sprockets hooks
    crate::fast_rails::rubun_install_late_fast_rails();

    // 2. Late-loaded ActiveRecord::ConnectionAdapters::PostgreSQL::{Quoting,OID} & Arel::Visitors::PostgreSQL
    if !DONE_PG_QUOTING || !DONE_PG_OID {
        let id_ar = rb_intern(c"ActiveRecord".as_ptr());
        if const_ready(rb_cObject, id_ar) {
            let m_ar = rb_const_get_at(rb_cObject, id_ar);
            let id_ca2 = rb_intern(c"ConnectionAdapters".as_ptr());
            if rb_type_p(m_ar, RUBY_T_MODULE) && const_ready(m_ar, id_ca2) {
                let m_ca2 = rb_const_get_at(m_ar, id_ca2);
                let id_pg = rb_intern(c"PostgreSQL".as_ptr());
                if rb_type_p(m_ca2, RUBY_T_MODULE) && const_ready(m_ca2, id_pg) {
                    let m_pg = rb_const_get_at(m_ca2, id_pg);
                    if rb_type_p(m_pg, RUBY_T_MODULE) {
                        if !DONE_PG_OID {
                            let id_oid = rb_intern(c"OID".as_ptr());
                            if const_ready(m_pg, id_oid) {
                                let m_oid = rb_const_get_at(m_pg, id_oid);
                                if rb_type_p(m_oid, RUBY_T_MODULE) {
                                    let id_pg_dt = rb_intern(c"DateTime".as_ptr());
                                    let id_pg_ts = rb_intern(c"Timestamp".as_ptr());
                                    let id_pg_ss = rb_intern(c"SpecializedString".as_ptr());
                                    let id_pg_uuid = rb_intern(c"Uuid".as_ptr());
                                    if nil_p(rubun_cPGDateTime) && const_ready(m_oid, id_pg_dt) {
                                        let c = rb_const_get_at(m_oid, id_pg_dt);
                                        if rb_type_p(c, RUBY_T_CLASS) {
                                            rubun_cPGDateTime = c;
                                        }
                                    }
                                    if nil_p(rubun_cPGTimestamp) && const_ready(m_oid, id_pg_ts) {
                                        let c = rb_const_get_at(m_oid, id_pg_ts);
                                        if rb_type_p(c, RUBY_T_CLASS) {
                                            rubun_cPGTimestamp = c;
                                        }
                                    }
                                    if nil_p(rubun_cPGSpecializedString)
                                        && const_ready(m_oid, id_pg_ss)
                                    {
                                        let c = rb_const_get_at(m_oid, id_pg_ss);
                                        if rb_type_p(c, RUBY_T_CLASS) {
                                            rubun_cPGSpecializedString = c;
                                        }
                                    }
                                    if nil_p(rubun_cPGUuid) && const_ready(m_oid, id_pg_uuid) {
                                        let c = rb_const_get_at(m_oid, id_pg_uuid);
                                        if rb_type_p(c, RUBY_T_CLASS) {
                                            rubun_cPGUuid = c;
                                        }
                                    }
                                    if !nil_p(rubun_cPGDateTime)
                                        && !nil_p(rubun_cPGTimestamp)
                                        && !nil_p(rubun_cPGSpecializedString)
                                        && !nil_p(rubun_cPGUuid)
                                    {
                                        DONE_PG_OID = true;
                                    }
                                }
                            }
                        }
                        if !DONE_PG_QUOTING && !rt_skipped("active_record") {
                            let id_q = rb_intern(c"Quoting".as_ptr());
                            if const_ready(m_pg, id_q) {
                                let m_q = rb_const_get_at(m_pg, id_q);
                                if rb_type_p(m_q, RUBY_T_MODULE) {
                                    let id_qcn_c = rb_intern(c"QUOTED_COLUMN_NAMES".as_ptr());
                                    let id_qtn_c = rb_intern(c"QUOTED_TABLE_NAMES".as_ptr());
                                    let id_qcm = rb_intern(c"ClassMethods".as_ptr());
                                    if nil_p(rubun_pg_qcn_map)
                                        && rb_const_defined_at(m_q, id_qcn_c) != 0
                                    {
                                        rubun_pg_qcn_map = rb_const_get_at(m_q, id_qcn_c);
                                    }
                                    if nil_p(rubun_pg_qtn_map)
                                        && rb_const_defined_at(m_q, id_qtn_c) != 0
                                    {
                                        rubun_pg_qtn_map = rb_const_get_at(m_q, id_qtn_c);
                                    }
                                    if rb_const_defined_at(m_q, id_qcm) != 0
                                        && !nil_p(rubun_pg_qcn_map)
                                    {
                                        let m_qcm = rb_const_get_at(m_q, id_qcm);
                                        if id_orig_pg_qcn == 0 {
                                            id_orig_pg_qcn = rb_intern(c"_rubun_orig_pg_qcn".as_ptr());
                                            id_orig_pg_qtn = rb_intern(c"_rubun_orig_pg_qtn".as_ptr());
                                        }
                                        let id_qcn_m = rb_intern(c"quote_column_name".as_ptr());
                                        let id_qtn_m = rb_intern(c"quote_table_name".as_ptr());
                                        if rb_type_p(m_qcm, RUBY_T_MODULE)
                                            && rb_method_boundp(m_qcm, id_qcn_m, 0) != 0
                                            && rb_method_boundp(m_qcm, id_qtn_m, 0) != 0
                                        {
                                            if !rubun_orig_installed(m_qcm, id_orig_pg_qcn) {
                                                rt_alias(m_qcm, id_orig_pg_qcn, id_qcn_m);
                                                rt_alias(m_qcm, id_orig_pg_qtn, id_qtn_m);
                                                rt_define_fast(m_qcm, c"quote_column_name".as_ptr(), rubun_pg_quote_col_cls as *const c_void, 1, rubun_pg_quote_col_cls as *mut c_void, 1, 0, 0);
                                                rt_define_fast(m_qcm, c"quote_table_name".as_ptr(), rubun_pg_quote_tbl_cls as *const c_void, 1, rubun_pg_quote_tbl_cls as *mut c_void, 1, 0, 0);
                                                rt_define_fast(m_q, c"quote_column_name".as_ptr(), rubun_pg_quote_col_inst as *const c_void, 1, rubun_pg_quote_col_inst as *mut c_void, 1, 0, 0);
                                                rt_define_fast(m_q, c"quote_table_name".as_ptr(), rubun_pg_quote_tbl_inst as *const c_void, 1, rubun_pg_quote_tbl_inst as *mut c_void, 1, 0, 0);
                                            }
                                            DONE_PG_QUOTING = true;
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

    if !DONE_AREL_PG && !yjit {
        let id_arel = rb_intern(c"Arel".as_ptr());
        if const_ready(rb_cObject, id_arel) {
            let m_arel = rb_const_get_at(rb_cObject, id_arel);
            let id_vis = rb_intern(c"Visitors".as_ptr());
            if rb_type_p(m_arel, RUBY_T_MODULE) && const_ready(m_arel, id_vis) {
                let m_vis = rb_const_get_at(m_arel, id_vis);
                let id_pgv = rb_intern(c"PostgreSQL".as_ptr());
                if rb_type_p(m_vis, RUBY_T_MODULE) && const_ready(m_vis, id_pgv) {
                    let c = rb_const_get_at(m_vis, id_pgv);
                    if rb_type_p(c, RUBY_T_CLASS) {
                        rubun_cArelPG = c;
                        DONE_AREL_PG = true;
                    }
                }
            }
        }
    }

    // 3. Generic Rails 8.1 ActiveJob::TestHelper#queue_adapter_changed_jobs O(1) tracker (!yjit only)
    //    Eliminates O(N_jobs) ObjectSpace/descendants + public_instance_methods(false) scan 2x/test.
    if !yjit && !DONE_AJ_TEST_HELPER && !rt_skipped("activejob_test_helper") {
        let id_aj = rb_intern(c"ActiveJob".as_ptr());
        if const_ready(rb_cObject, id_aj) {
            let m_aj = rb_const_get_at(rb_cObject, id_aj);
            let id_th = rb_intern(c"TestHelper".as_ptr());
            let id_base = rb_intern(c"Base".as_ptr());
            if rb_type_p(m_aj, RUBY_T_MODULE)
                && const_ready(m_aj, id_th)
                && const_ready(m_aj, id_base)
            {
                let m_th = rb_const_get_at(m_aj, id_th);
                let c_base = rb_const_get_at(m_aj, id_base);
                let id_qacj = rb_intern(c"queue_adapter_changed_jobs".as_ptr());
                if rb_type_p(m_th, RUBY_T_MODULE)
                    && rb_type_p(c_base, RUBY_T_CLASS)
                    && rb_method_boundp(m_th, id_qacj, 0) != 0
                {
                    DONE_AJ_TEST_HELPER = true;
                    rb_eval_string(
                        cr#"if defined?(::ActiveJob::TestHelper) && defined?(::ActiveJob::Base) && !defined?(::Rubun::AJ_QA_CHANGED)
  qa_set = {}.compare_by_identity
  qa_sync = ->(klass) do
    return unless ::Class === klass && klass <= ::ActiveJob::Base
    if klass.singleton_class.public_instance_methods(false).include?(:_queue_adapter)
      qa_set[klass] = true
    else
      qa_set.delete(klass)
    end
  end
  ::Rubun.const_set(:AJ_QA_CHANGED, qa_set)
  ::Rubun.const_set(:AJ_QA_SYNC, qa_sync)
  (::ActiveJob::Base.descendants << ::ActiveJob::Base).each(&qa_sync)
  ::ActiveJob::Base.singleton_class.prepend(Module.new do
    def inherited(subclass)
      super
      ::Rubun::AJ_QA_SYNC.call(subclass)
    end
    def singleton_method_added(mid)
      super
      ::Rubun::AJ_QA_SYNC.call(self) if mid == :_queue_adapter
    end
    def singleton_method_removed(mid)
      super
      ::Rubun::AJ_QA_CHANGED.delete(self) if mid == :_queue_adapter
    end
    def singleton_method_undefined(mid)
      super
      ::Rubun::AJ_QA_CHANGED.delete(self) if mid == :_queue_adapter
    end
  end)
  ::ActiveJob::TestHelper.prepend(Module.new do
    private
      def queue_adapter_changed_jobs
        out = []
        ::Rubun::AJ_QA_CHANGED.each_key do |klass|
          if klass.singleton_class.public_instance_methods(false).include?(:_queue_adapter)
            out << klass
          else
            ::Rubun::AJ_QA_CHANGED.delete(klass)
          end
        end
        out
      end
  end)
end
"#.as_ptr(),
                    );
                }
            }
        }
    }

    // 4. Generic Rails 8.1 ConnectionPool#pin_connection! & pinned #checkout fast path (!yjit + TestFixtures only)
    //    Uses Rails' built-in lazy transaction (`_lazy: true`) on pinned fixture pools + 30s
    //    fork/reconnect/PG::CONNECTION_OK-safe verify throttle so untouched DB pools cost 0 round-trips.
    if !yjit && !DONE_PIN_CONN && !rt_skipped("pin_connection") {
        let id_ar = rb_intern(c"ActiveRecord".as_ptr());
        if const_ready(rb_cObject, id_ar) {
            let m_ar = rb_const_get_at(rb_cObject, id_ar);
            let id_tf = rb_intern(c"TestFixtures".as_ptr());
            let id_ca = rb_intern(c"ConnectionAdapters".as_ptr());
            if rb_type_p(m_ar, RUBY_T_MODULE)
                && const_ready(m_ar, id_tf)
                && const_ready(m_ar, id_ca)
            {
                let m_ca = rb_const_get_at(m_ar, id_ca);
                let id_cp = rb_intern(c"ConnectionPool".as_ptr());
                if rb_type_p(m_ca, RUBY_T_MODULE) && const_ready(m_ca, id_cp) {
                    let c_cp = rb_const_get_at(m_ca, id_cp);
                    let id_pin = rb_intern(c"pin_connection!".as_ptr());
                    let id_co = rb_intern(c"checkout".as_ptr());
                    if rb_type_p(c_cp, RUBY_T_CLASS)
                        && rb_method_boundp(c_cp, id_pin, 0) != 0
                        && rb_method_boundp(c_cp, id_co, 0) != 0
                    {
                        DONE_PIN_CONN = true;
                        rb_eval_string(
                            cr#"if defined?(::ActiveRecord::ConnectionAdapters::ConnectionPool) && !defined?(::Rubun::PinConnFastInstalled)
  ::Rubun.const_set(:PinConnFastInstalled, true)
  ::ActiveRecord::ConnectionAdapters::ConnectionPool.prepend(Module.new do
    def pin_connection!(lock_thread)
      @pinned_connection ||= (connection_lease&.connection || checkout)
      @pinned_connections_depth += 1
      unless @connections.include?(@pinned_connection)
        @connections << @pinned_connection
      end
      @pinned_connection.lock_thread = ::ActiveSupport::IsolatedExecutionState.context if lock_thread
      @pinned_connection.pinned = true
      _rubun_verify_pinned!(@pinned_connection)
      @pinned_connection.begin_transaction(joinable: false, _lazy: true)
    end

    def checkout(checkout_timeout = @checkout_timeout)
      return checkout_and_verify(acquire_connection(checkout_timeout)) unless @pinned_connection

      @pinned_connection.lock.synchronize do
        synchronize do
          if @pinned_connection
            _rubun_verify_pinned!(@pinned_connection)
            unless @connections.include?(@pinned_connection)
              @connections << @pinned_connection
            end
            @pinned_connection
          else
            checkout_and_verify(acquire_connection(checkout_timeout))
          end
        end
      end
    end

    private
      def _rubun_verify_pinned!(conn)
        raw = conn.instance_variable_get(:@raw_connection)
        if raw && !conn.instance_variable_get(:@unconfigured_connection) &&
           conn.instance_variable_get(:@_rubun_verified_raw_id) == raw.object_id &&
           conn.instance_variable_get(:@_rubun_verified_pid) == ::Process.pid &&
           (now = ::Process.clock_gettime(::Process::CLOCK_MONOTONIC)) - (conn.instance_variable_get(:@_rubun_verified_at) || 0.0) < 30.0 &&
           (if defined?(::PG::CONNECTION_OK) && raw.respond_to?(:status)
              !raw.finished? && raw.status == ::PG::CONNECTION_OK
            else
              conn.connected?
            end)
          conn.instance_variable_set(:@last_activity, now)
          conn.instance_variable_set(:@verified, true)
          return
        end
        conn.verify!
        if (r2 = conn.instance_variable_get(:@raw_connection))
          conn.instance_variable_set(:@_rubun_verified_raw_id, r2.object_id)
          conn.instance_variable_set(:@_rubun_verified_pid, ::Process.pid)
          conn.instance_variable_set(:@_rubun_verified_at, ::Process.clock_gettime(::Process::CLOCK_MONOTONIC))
        end
      end
  end)
end
"#.as_ptr(),
                        );
                    }
                }
            }
        }
    }

    // 5. Wave 10: Hash#symbolize_keys / stringify_keys / deep_* leaf C fastpaths
    if !yjit && !DONE_HASH_KEYS && !rt_skipped("hash_keys") {
        let id_sk = rb_intern(c"symbolize_keys".as_ptr());
        let id_strk = rb_intern(c"stringify_keys".as_ptr());
        let id_dsk = rb_intern(c"deep_symbolize_keys".as_ptr());
        let id_dstrk = rb_intern(c"deep_stringify_keys".as_ptr());
        if rb_method_boundp(rb_cHash, id_sk, 0) != 0
            && rb_method_boundp(rb_cHash, id_strk, 0) != 0
            && rb_method_boundp(rb_cHash, id_dsk, 0) != 0
            && rb_method_boundp(rb_cHash, id_dstrk, 0) != 0
        {
            DONE_HASH_KEYS = true;
            id_orig_hash_sym_keys = rb_intern(c"_rubun_orig_hash_sym_keys".as_ptr());
            id_orig_hash_str_keys = rb_intern(c"_rubun_orig_hash_str_keys".as_ptr());
            id_orig_hash_deep_sym_keys = rb_intern(c"_rubun_orig_hash_deep_sym_keys".as_ptr());
            id_orig_hash_deep_str_keys = rb_intern(c"_rubun_orig_hash_deep_str_keys".as_ptr());
            if !rubun_orig_installed(rb_cHash, id_orig_hash_sym_keys) {
                rt_alias(rb_cHash, id_orig_hash_sym_keys, id_sk);
                rt_alias(rb_cHash, id_orig_hash_str_keys, id_strk);
                rt_alias(rb_cHash, id_orig_hash_deep_sym_keys, id_dsk);
                rt_alias(rb_cHash, id_orig_hash_deep_str_keys, id_dstrk);
                rt_define_fast(rb_cHash, c"symbolize_keys".as_ptr(), rubun_hash_symbolize_keys as *const c_void, 0, rubun_hash_symbolize_keys as *mut c_void, 0, 0, 0);
                rt_define_fast(rb_cHash, c"stringify_keys".as_ptr(), rubun_hash_stringify_keys as *const c_void, 0, rubun_hash_stringify_keys as *mut c_void, 0, 0, 0);
                rt_define_fast(rb_cHash, c"deep_symbolize_keys".as_ptr(), rubun_hash_deep_symbolize_keys as *const c_void, 0, rubun_hash_deep_symbolize_keys as *mut c_void, 0, 0, 0);
                rt_define_fast(rb_cHash, c"deep_stringify_keys".as_ptr(), rubun_hash_deep_stringify_keys as *const c_void, 0, rubun_hash_deep_stringify_keys as *mut c_void, 0, 0, 0);
            }
        }
    }

    // 6. Wave 10: ActiveModel::Errors#clear/empty?/size leaf C fastpaths
    if !yjit && !DONE_AM_ERRORS && !rt_skipped("am_errors") {
        let id_am = rb_intern(c"ActiveModel".as_ptr());
        if const_ready(rb_cObject, id_am) {
            let m_am = rb_const_get_at(rb_cObject, id_am);
            let id_err = rb_intern(c"Errors".as_ptr());
            if rb_type_p(m_am, RUBY_T_MODULE) && const_ready(m_am, id_err) {
                let c_err = rb_const_get_at(m_am, id_err);
                let id_clr = rb_intern(c"clear".as_ptr());
                let id_emp = rb_intern(c"empty?".as_ptr());
                let id_sz = rb_intern(c"size".as_ptr());
                if rb_type_p(c_err, RUBY_T_CLASS)
                    && rb_method_boundp(c_err, id_clr, 0) != 0
                    && rb_method_boundp(c_err, id_emp, 0) != 0
                    && rb_method_boundp(c_err, id_sz, 0) != 0
                {
                    DONE_AM_ERRORS = true;
                    rubun_cAMErrors = c_err;
                    id_ivar_am_errors = rb_intern(c"@errors".as_ptr());
                    id_orig_ame_clear = rb_intern(c"_rubun_orig_ame_clear".as_ptr());
                    id_orig_ame_empty_p = rb_intern(c"_rubun_orig_ame_empty_p".as_ptr());
                    id_orig_ame_size = rb_intern(c"_rubun_orig_ame_size".as_ptr());
                    if !rubun_orig_installed(c_err, id_orig_ame_clear) {
                        rt_alias(c_err, id_orig_ame_clear, id_clr);
                        rt_alias(c_err, id_orig_ame_empty_p, id_emp);
                        rt_alias(c_err, id_orig_ame_size, id_sz);
                        rt_define_fast(c_err, c"clear".as_ptr(), rubun_ame_clear as *const c_void, 0, rubun_ame_clear as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_err, c"empty?".as_ptr(), rubun_ame_empty_p as *const c_void, 0, rubun_ame_empty_p as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_err, c"size".as_ptr(), rubun_ame_size as *const c_void, 0, rubun_ame_size as *mut c_void, 0, 0, 0);
                    }
                }
            }
        }
    }

    // 7. Wave 10: ActionController::Parameters#empty?/include? leaf C fastpaths
    if !yjit && !DONE_AC_PARAMS && !rt_skipped("ac_params") && !nil_p(rubun_cHWIA) {
        let id_ac = rb_intern(c"ActionController".as_ptr());
        if const_ready(rb_cObject, id_ac) {
            let m_ac = rb_const_get_at(rb_cObject, id_ac);
            let id_pr = rb_intern(c"Parameters".as_ptr());
            if rb_type_p(m_ac, RUBY_T_MODULE) && const_ready(m_ac, id_pr) {
                let c_pr = rb_const_get_at(m_ac, id_pr);
                let id_emp = rb_intern(c"empty?".as_ptr());
                let id_inc = rb_intern(c"include?".as_ptr());
                if rb_type_p(c_pr, RUBY_T_CLASS)
                    && rb_method_boundp(c_pr, id_emp, 0) != 0
                    && rb_method_boundp(c_pr, id_inc, 0) != 0
                {
                    DONE_AC_PARAMS = true;
                    rubun_cACParameters = c_pr;
                    id_ivar_ac_params = rb_intern(c"@parameters".as_ptr());
                    id_orig_acp_empty_p = rb_intern(c"_rubun_orig_acp_empty_p".as_ptr());
                    id_orig_acp_include_p = rb_intern(c"_rubun_orig_acp_include_p".as_ptr());
                    if !rubun_orig_installed(c_pr, id_orig_acp_empty_p) {
                        rt_alias(c_pr, id_orig_acp_empty_p, id_emp);
                        rt_alias(c_pr, id_orig_acp_include_p, id_inc);
                        rt_define_fast(c_pr, c"empty?".as_ptr(), rubun_acp_empty_p as *const c_void, 0, rubun_acp_empty_p as *mut c_void, 0, 0, 0);
                        rt_define_fast(c_pr, c"include?".as_ptr(), rubun_acp_include_p as *const c_void, 1, rubun_acp_include_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(c_pr, c"has_key?".as_ptr(), rubun_acp_include_p as *const c_void, 1, rubun_acp_include_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(c_pr, c"key?".as_ptr(), rubun_acp_include_p as *const c_void, 1, rubun_acp_include_p as *mut c_void, 1, 0, 0);
                        rt_define_fast(c_pr, c"member?".as_ptr(), rubun_acp_include_p as *const c_void, 1, rubun_acp_include_p as *mut c_void, 1, 0, 0);
                    }
                }
            }
        }
    }

    // 8. Wave 10: ActiveSupport::StringInquirer#method_missing zero-alloc C fastpath
    if !yjit && !DONE_STR_INQ && !rt_skipped("string_inquirer") {
        let id_as = rb_intern(c"ActiveSupport".as_ptr());
        if const_ready(rb_cObject, id_as) {
            let m_as = rb_const_get_at(rb_cObject, id_as);
            let id_si = rb_intern(c"StringInquirer".as_ptr());
            if rb_type_p(m_as, RUBY_T_MODULE) && const_ready(m_as, id_si) {
                let c_si = rb_const_get_at(m_as, id_si);
                let id_mm = rb_intern(c"method_missing".as_ptr());
                if rb_type_p(c_si, RUBY_T_CLASS) && rb_method_boundp(c_si, id_mm, 0) != 0 {
                    DONE_STR_INQ = true;
                    rubun_cStringInquirer = c_si;
                    id_orig_si_mm = rb_intern(c"_rubun_orig_si_mm".as_ptr());
                    if !rubun_orig_installed(c_si, id_orig_si_mm) {
                        rt_alias(c_si, id_orig_si_mm, id_mm);
                        rt_define_private_method(c_si, c"method_missing".as_ptr(), rubun_si_method_missing as *const c_void, -1);
                    }
                }
            }
        }
    }

    // 9. Wave 10: WebMock::StubRegistry#request_stub_for O(1) method pre-filter (!yjit only)
    if !yjit && !DONE_WEBMOCK && !rt_skipped("webmock") {
        let id_wm = rb_intern(c"WebMock".as_ptr());
        if const_ready(rb_cObject, id_wm) {
            let m_wm = rb_const_get_at(rb_cObject, id_wm);
            let id_sr = rb_intern(c"StubRegistry".as_ptr());
            if rb_type_p(m_wm, RUBY_T_MODULE) && const_ready(m_wm, id_sr) {
                let c_sr = rb_const_get_at(m_wm, id_sr);
                let id_rsf = rb_intern(c"request_stub_for".as_ptr());
                if rb_type_p(c_sr, RUBY_T_CLASS) && rb_method_boundp(c_sr, id_rsf, 0) != 0 {
                    DONE_WEBMOCK = true;
                    let mut st_wm: c_int = 0;
                    rb_eval_string_protect(
                        cr#"if defined?(::WebMock::StubRegistry) && !defined?(::Rubun::WebMockFastInstalled)
  ::WebMock::StubRegistry.prepend(Module.new do
    private

    def request_stub_for(signature)
      before = global_stubs[:before_local_stubs]
      local = request_stubs
      after = global_stubs[:after_local_stubs]
      # Match against a snapshot: a request predicate may register or remove stubs.
      snapshot = before.empty? && after.empty? ? local.dup : before + local + after
      snapshot.detect { |stub| stub.request_pattern.matches?(signature) }
    end
  end)
  # WebMock 3.26 checks Content-Type before the HTTP method. Move that work
  # below the method predicate. Subclasses and custom matchers keep dispatch.
  spec = Gem.loaded_specs["webmock"]
  if spec && spec.version.segments.first(2) == [3, 26] &&
      ::WebMock::RequestPattern.instance_method(:matches?).source_location&.first ==
        File.join(spec.full_gem_path, "lib/webmock/request_pattern.rb")
    ::WebMock::RequestPattern.class_eval do
      def matches?(signature)
        return false unless @method_pattern.matches?(signature.method)
        content_type = signature.headers['Content-Type'] if signature.headers
        content_type = content_type.split(';').first if content_type
        @uri_pattern.matches?(signature.uri) &&
          (@body_pattern.nil? || @body_pattern.matches?(signature.body, content_type || "")) &&
          (@headers_pattern.nil? || @headers_pattern.matches?(signature.headers)) &&
          (@with_block.nil? || @with_block.call(signature))
      end
    end
  end
  ::Rubun.const_set(:WebMockFastInstalled, true)
end
"#.as_ptr(),
                        &mut st_wm,
                    );
                    if st_wm != 0 {
                        rb_set_errinfo(QNIL);
                    }
                }
            }
        }
    }
}
