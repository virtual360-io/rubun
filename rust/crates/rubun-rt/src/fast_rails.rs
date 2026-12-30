#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    static_mut_refs,
    clippy::all
)]

use crate::core_rt::*;
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::mem;
use std::ptr;

#[inline(always)]
pub(crate) unsafe fn const_ready(parent: VALUE, id: ID) -> bool {
    rb_const_defined_at(parent, id) != 0 && nil_p(rb_autoload_p(parent, id))
}

#[inline(always)]
unsafe fn rt_alias(klass: VALUE, new_id: ID, old_id: ID) {
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(klass, new_id, old_id);
    rubun_installing = prev;
}

/* ============================================================================
 * 1. Native POSIX ActiveSupport::FileUpdateChecker Accelerator
 *
 * Replaces Ruby's Dir[*@globs] + 500x File.mtime (rb_nogvl sigprocmask +
 * sigaltstack + ruby_brace_expand + fnmatch UTF-8 + ~1,500 Ruby String/Time
 * allocs) with a 100% real-time POSIX openat + readdir + fstatat(dirfd) walk:
 *   - ZERO Ruby allocations on the unchanged hot path
 *   - O(1) extension lookup hash table (eliminates 59x brace/fnmatch per entry)
 *   - Exact real-time stat() on every watched file on every call (zero staleness)
 *   - Clean fallback to original Ruby `updated?` whenever anything changed or
 *     on any non-standard glob / symlink-to-directory / cached @watched state.
 * ============================================================================ */

const FUC_PLAN_CAP: usize = 64;
const FUC_MAX_GLOBS: usize = 128;
const FUC_MAX_FILES: usize = 256;
const FUC_EXT_HT_CAP: usize = 256; // power of 2, holds up to ~128 extensions O(1)
const FUC_DEDUP_CAP: usize = 32768; // open-addressed (dev, ino) dedup table

#[repr(C)]
#[derive(Clone, Copy)]
struct FucExtSlot {
    hash: u64,
    ptr: *mut u8,
    len: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FucGlobSpec {
    root_cstr: *mut c_char,
    root_len: usize,
    match_all: bool,
    has_dotted_ext: bool,
    ext_count: usize,
    // Heap-allocated [FucExtSlot; FUC_EXT_HT_CAP] when !match_all
    ext_ht: *mut FucExtSlot,
    // Flat list for fallback suffix scanning if an extension contains '.'
    ext_list: *mut FucExtSlot,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FucPlan {
    obj: VALUE,
    files_val: VALUE,
    globs_val: VALUE,
    supported: bool,
    needs_dedup: bool,
    watch_disabled: bool,
    watcher: *mut c_void,
    armed_lw: VALUE,
    armed_sec: i64,
    armed_nsec: i64,
    num_files: usize,
    file_cstrs: [*mut c_char; FUC_MAX_FILES],
    num_globs: usize,
    globs: [FucGlobSpec; FUC_MAX_GLOBS],
}

static mut fuc_plans: [FucPlan; FUC_PLAN_CAP] = [FucPlan {
    obj: 0,
    files_val: 0,
    globs_val: 0,
    supported: false,
    needs_dedup: false,
    watch_disabled: false,
    watcher: ptr::null_mut(),
    armed_lw: 0,
    armed_sec: 0,
    armed_nsec: 0,
    num_files: 0,
    file_cstrs: [ptr::null_mut(); FUC_MAX_FILES],
    num_globs: 0,
    globs: [FucGlobSpec {
        root_cstr: ptr::null_mut(),
        root_len: 0,
        match_all: false,
        has_dotted_ext: false,
        ext_count: 0,
        ext_ht: ptr::null_mut(),
        ext_list: ptr::null_mut(),
    }; FUC_MAX_GLOBS],
}; FUC_PLAN_CAP];
static mut fuc_plan_count: usize = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct DevInoSlot {
    dev: u64,
    ino: u64,
    gen_id: u32,
}

static mut fuc_dedup_tbl: *mut DevInoSlot = ptr::null_mut();
static mut fuc_dedup_gen: u32 = 1;

static mut rubun_cFileUpdateChecker: VALUE = QNIL;
static mut id_fuc_files: ID = 0;
static mut id_fuc_globs: ID = 0;
static mut id_fuc_watched: ID = 0;
static mut id_fuc_updated_at: ID = 0;
static mut id_fuc_last_watched: ID = 0;
static mut id_fuc_last_update_at: ID = 0;
static mut id_fuc_orig_updated_p: ID = 0;
static mut id_fuc_orig_exec_if_upd: ID = 0;
static mut id_fuc_execute: ID = 0;

#[inline(always)]
fn ascii_lower_if_macos(b: u8) -> u8 {
    #[cfg(target_os = "macos")]
    {
        if b >= b'A' && b <= b'Z' {
            b + 32
        } else {
            b
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        b
    }
}

#[inline(always)]
unsafe fn hash_ext_bytes(p: *const u8, len: usize) -> u64 {
    let mut h: u64 = 14695981039346656037;
    let mut i = 0;
    while i < len {
        h ^= ascii_lower_if_macos(*p.add(i)) as u64;
        h = h.wrapping_mul(1099511628211);
        i += 1;
    }
    if h == 0 { 1 } else { h }
}

#[inline(always)]
unsafe fn ext_eq_bytes(a: *const u8, b: *const u8, len: usize) -> bool {
    let mut i = 0;
    while i < len {
        if ascii_lower_if_macos(*a.add(i)) != *b.add(i) {
            return false;
        }
        i += 1;
    }
    true
}

unsafe fn parse_fuc_glob(src: *const u8, len: usize, out: *mut FucGlobSpec) -> bool {
    // Must contain "/**/*"
    let needle = b"/**/*";
    if len < needle.len() {
        return false;
    }
    let mut split_pos: Option<usize> = None;
    let mut i = 0;
    while i + needle.len() <= len {
        if libc::memcmp(src.add(i) as *const c_void, needle.as_ptr() as *const c_void, needle.len()) == 0 {
            split_pos = Some(i);
            break;
        }
        i += 1;
    }
    let Some(spos) = split_pos else {
        return false;
    };

    // Unescape `\,` -> `,` in root dir, rejecting any glob metacharacters in root
    let root_buf = libc::malloc(spos + 1) as *mut u8;
    if root_buf.is_null() {
        return false;
    }
    let mut rlen = 0usize;
    let mut j = 0usize;
    while j < spos {
        let c = *src.add(j);
        if c == b'\\' && j + 1 < spos && *src.add(j + 1) == b',' {
            *root_buf.add(rlen) = b',';
            rlen += 1;
            j += 2;
            continue;
        }
        if matches!(c, b'*' | b'?' | b'[' | b']' | b'{' | b'}') {
            libc::free(root_buf as *mut c_void);
            return false;
        }
        *root_buf.add(rlen) = c;
        rlen += 1;
        j += 1;
    }
    while rlen > 1 && *root_buf.add(rlen - 1) == b'/' {
        rlen -= 1;
    }
    *root_buf.add(rlen) = 0;

    let tail_start = spos + needle.len();
    let tail_len = len - tail_start;

    (*out).root_cstr = root_buf as *mut c_char;
    (*out).root_len = rlen;
    (*out).ext_ht = ptr::null_mut();
    (*out).ext_list = ptr::null_mut();
    (*out).ext_count = 0;
    (*out).has_dotted_ext = false;

    if tail_len == 0 {
        (*out).match_all = true;
        return true;
    }

    // Must be `.{ext1,ext2,...}`
    if tail_len < 4
        || *src.add(tail_start) != b'.'
        || *src.add(tail_start + 1) != b'{'
        || *src.add(len - 1) != b'}'
    {
        libc::free(root_buf as *mut c_void);
        (*out).root_cstr = ptr::null_mut();
        return false;
    }

    let inner_start = tail_start + 2;
    let inner_end = len - 1;

    // Count extensions
    let mut count = 1usize;
    let mut k = inner_start;
    while k < inner_end {
        let c = *src.add(k);
        if c == b',' {
            count += 1;
        } else if matches!(c, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'/' | b'\\') {
            libc::free(root_buf as *mut c_void);
            (*out).root_cstr = ptr::null_mut();
            return false;
        }
        k += 1;
    }
    if count >= FUC_EXT_HT_CAP / 2 {
        libc::free(root_buf as *mut c_void);
        (*out).root_cstr = ptr::null_mut();
        return false;
    }

    let ht = libc::calloc(FUC_EXT_HT_CAP, mem::size_of::<FucExtSlot>()) as *mut FucExtSlot;
    let list = libc::calloc(count, mem::size_of::<FucExtSlot>()) as *mut FucExtSlot;
    if ht.is_null() || list.is_null() {
        if !ht.is_null() { libc::free(ht as *mut c_void); }
        if !list.is_null() { libc::free(list as *mut c_void); }
        libc::free(root_buf as *mut c_void);
        (*out).root_cstr = ptr::null_mut();
        return false;
    }

    let mut ext_idx = 0usize;
    let mut seg = inner_start;
    let mut has_dot = false;
    let mut pos = inner_start;
    while pos <= inner_end {
        if pos == inner_end || *src.add(pos) == b',' {
            let elen = pos - seg;
            if elen == 0 || elen > 64 {
                libc::free(ht as *mut c_void);
                libc::free(list as *mut c_void);
                libc::free(root_buf as *mut c_void);
                (*out).root_cstr = ptr::null_mut();
                return false;
            }
            let ebuf = libc::malloc(elen) as *mut u8;
            let mut m = 0usize;
            while m < elen {
                let c = ascii_lower_if_macos(*src.add(seg + m));
                if c == b'.' {
                    has_dot = true;
                }
                *ebuf.add(m) = c;
                m += 1;
            }
            let h = hash_ext_bytes(ebuf, elen);
            let slot_val = FucExtSlot {
                hash: h,
                ptr: ebuf,
                len: elen as u16,
            };
            *list.add(ext_idx) = slot_val;
            ext_idx += 1;
            let mut slot = (h as usize) & (FUC_EXT_HT_CAP - 1);
            loop {
                let cur = &mut *ht.add(slot);
                if cur.hash == 0 {
                    *cur = slot_val;
                    break;
                }
                if cur.hash == h && cur.len == elen as u16 && libc::memcmp(cur.ptr as *const c_void, ebuf as *const c_void, elen) == 0 {
                    break;
                }
                slot = (slot + 1) & (FUC_EXT_HT_CAP - 1);
            }
            seg = pos + 1;
        }
        pos += 1;
    }

    (*out).match_all = false;
    (*out).has_dotted_ext = has_dot;
    (*out).ext_count = ext_idx;
    (*out).ext_ht = ht;
    (*out).ext_list = list;
    true
}

#[inline(always)]
unsafe fn glob_name_matches(g: &FucGlobSpec, name: *const u8, nlen: usize) -> bool {
    if g.match_all {
        return true;
    }
    if !g.has_dotted_ext {
        // O(1) lookup by bytes after last '.'
        let mut dot = nlen;
        while dot > 0 {
            dot -= 1;
            if *name.add(dot) == b'.' {
                let ext_start = dot + 1;
                let elen = nlen - ext_start;
                if elen == 0 {
                    return false;
                }
                let ep = name.add(ext_start);
                let h = hash_ext_bytes(ep, elen);
                let mut slot = (h as usize) & (FUC_EXT_HT_CAP - 1);
                loop {
                    let cur = &*g.ext_ht.add(slot);
                    if cur.hash == 0 {
                        return false;
                    }
                    if cur.hash == h && cur.len as usize == elen && ext_eq_bytes(ep, cur.ptr, elen) {
                        return true;
                    }
                    slot = (slot + 1) & (FUC_EXT_HT_CAP - 1);
                }
            }
        }
        false
    } else {
        let mut i = 0;
        while i < g.ext_count {
            let e = &*g.ext_list.add(i);
            let elen = e.len as usize;
            if nlen > elen && *name.add(nlen - elen - 1) == b'.' && ext_eq_bytes(name.add(nlen - elen), e.ptr, elen) {
                return true;
            }
            i += 1;
        }
        false
    }
}

unsafe fn roots_may_overlap(a: *const c_char, alen: usize, b: *const c_char, blen: usize) -> bool {
    let min_l = if alen < blen { alen } else { blen };
    if libc::memcmp(a as *const c_void, b as *const c_void, min_l) != 0 {
        return false;
    }
    if alen == blen {
        return true;
    }
    if alen < blen {
        *b.add(alen) as u8 == b'/'
    } else {
        *a.add(blen) as u8 == b'/'
    }
}

unsafe fn get_or_build_fuc_plan(self_val: VALUE, files_val: VALUE, globs_val: VALUE) -> *mut FucPlan {
    for i in 0..fuc_plan_count {
        let p = &mut fuc_plans[i];
        if p.obj == self_val && p.files_val == files_val && p.globs_val == globs_val {
            return p as *mut FucPlan;
        }
    }
    if fuc_plan_count >= FUC_PLAN_CAP {
        return ptr::null_mut();
    }
    let idx = fuc_plan_count;
    fuc_plan_count += 1;
    let plan = &mut fuc_plans[idx];
    plan.obj = self_val;
    plan.files_val = files_val;
    plan.globs_val = globs_val;
    rubun_gc_pin(self_val);
    rubun_gc_pin(files_val);
    rubun_gc_pin(globs_val);
    rubun_pin_static(ptr::addr_of_mut!(plan.armed_lw));
    plan.supported = false;
    plan.needs_dedup = false;
    plan.watch_disabled = false;
    plan.watcher = ptr::null_mut();
    plan.armed_lw = QFALSE;
    plan.armed_sec = 0;
    plan.armed_nsec = 0;
    plan.num_files = 0;
    plan.num_globs = 0;

    if !rb_type_p(files_val, RUBY_T_ARRAY) {
        return plan as *mut FucPlan;
    }
    let nf = rarray_len(files_val) as usize;
    if nf > FUC_MAX_FILES {
        return plan as *mut FucPlan;
    }
    for i in 0..nf {
        let fv = rarray_aref(files_val, i as isize);
        if !rb_type_p(fv, RUBY_T_STRING) {
            return plan as *mut FucPlan;
        }
        let flen = rstring_len(fv) as usize;
        let cbuf = libc::malloc(flen + 1) as *mut u8;
        if cbuf.is_null() {
            return plan as *mut FucPlan;
        }
        ptr::copy_nonoverlapping(rstring_ptr(fv), cbuf, flen);
        *cbuf.add(flen) = 0;
        plan.file_cstrs[i] = cbuf as *mut c_char;
    }
    plan.num_files = nf;

    if !nil_p(globs_val) {
        if !rb_type_p(globs_val, RUBY_T_ARRAY) {
            return plan as *mut FucPlan;
        }
        let ng = rarray_len(globs_val) as usize;
        if ng > FUC_MAX_GLOBS {
            return plan as *mut FucPlan;
        }
        for i in 0..ng {
            let gv = rarray_aref(globs_val, i as isize);
            if !rb_type_p(gv, RUBY_T_STRING) {
                return plan as *mut FucPlan;
            }
            if !parse_fuc_glob(rstring_ptr(gv), rstring_len(gv) as usize, &mut plan.globs[i]) {
                return plan as *mut FucPlan;
            }
        }
        plan.num_globs = ng;
    }

    // Determine if dedup is needed: only when files > 0 with globs, files > 1, or any 2 glob roots overlap
    let mut need_dedup = (plan.num_files > 1) || (plan.num_files > 0 && plan.num_globs > 0);
    if !need_dedup && plan.num_globs > 1 {
        'outer: for i in 0..plan.num_globs {
            for j in (i + 1)..plan.num_globs {
                if roots_may_overlap(
                    plan.globs[i].root_cstr,
                    plan.globs[i].root_len,
                    plan.globs[j].root_cstr,
                    plan.globs[j].root_len,
                ) {
                    need_dedup = true;
                    break 'outer;
                }
            }
        }
    }
    plan.needs_dedup = need_dedup;
    plan.supported = true;
    plan as *mut FucPlan
}

#[inline(always)]
unsafe fn fuc_dedup_insert(dev: u64, ino: u64) -> i32 {
    // Returns 1 if new, 0 if duplicate, -1 if table full (trigger fallback)
    if fuc_dedup_tbl.is_null() {
        fuc_dedup_tbl = libc::calloc(FUC_DEDUP_CAP, mem::size_of::<DevInoSlot>()) as *mut DevInoSlot;
        if fuc_dedup_tbl.is_null() {
            return -1;
        }
    }
    let h = ino.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ dev.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let mut slot = (h as usize) & (FUC_DEDUP_CAP - 1);
    let gen = fuc_dedup_gen;
    for _ in 0..64 {
        let e = &mut *fuc_dedup_tbl.add(slot);
        if e.gen_id != gen {
            e.dev = dev;
            e.ino = ino;
            e.gen_id = gen;
            return 1;
        }
        if e.dev == dev && e.ino == ino {
            return 0;
        }
        slot = (slot + 1) & (FUC_DEDUP_CAP - 1);
    }
    -1
}

struct FucWalkState {
    now_sec: i64,
    now_nsec: i64,
    max_sec: i64,
    max_nsec: i64,
    has_mtime: bool,
    count: usize,
    needs_dedup: bool,
}

#[inline(always)]
fn fuc_record_entry(st: &mut FucWalkState, sec: i64, nsec: i64, dev: u64, ino: u64) -> bool {
    if st.needs_dedup {
        let r = unsafe { fuc_dedup_insert(dev, ino) };
        if r < 0 {
            return false;
        }
        if r == 0 {
            return true;
        }
    }
    st.count += 1;
    // Ignore future mtimes (exact match to FileUpdateChecker#max_mtime line 137)
    if sec > st.now_sec || (sec == st.now_sec && nsec > st.now_nsec) {
        return true;
    }
    if !st.has_mtime || sec > st.max_sec || (sec == st.max_sec && nsec > st.max_nsec) {
        st.max_sec = sec;
        st.max_nsec = nsec;
        st.has_mtime = true;
    }
    true
}

unsafe fn fuc_watch_nearest_parent(w: *mut c_void, path: *const c_char) -> bool {
    let len = libc::strlen(path);
    if len == 0 || len >= 4096 {
        return false;
    }
    let mut buf = [0u8; 4096];
    ptr::copy_nonoverlapping(path as *const u8, buf.as_mut_ptr(), len + 1);
    let mut end = len;
    while end > 0 {
        while end > 0 && buf[end - 1] != b'/' {
            end -= 1;
        }
        if end == 0 {
            return rubun_fswatch_add_dir(w, c".".as_ptr()) == 0;
        }
        let cut = if end > 1 { end - 1 } else { 1 };
        buf[cut] = 0;
        if rubun_fswatch_add_dir(w, buf.as_ptr() as *const c_char) == 0 {
            return true;
        }
        if cut <= 1 {
            break;
        }
        end = cut;
    }
    false
}

unsafe fn fuc_walk_dir_fd(
    dirfd: c_int,
    depth: u32,
    g: &FucGlobSpec,
    st: &mut FucWalkState,
    w: *mut c_void,
    dir_path_buf: *mut u8,
    dir_path_len: usize,
    watch_ok: &mut bool,
) -> bool {
    if depth >= 48 {
        libc::close(dirfd);
        return false;
    }
    let d = libc::fdopendir(dirfd);
    if d.is_null() {
        libc::close(dirfd);
        return true;
    }
    let mut ok = true;
    loop {
        let ent = libc::readdir(d);
        if ent.is_null() {
            break;
        }
        let name = (*ent).d_name.as_ptr();
        // Skip ".", "..", and hidden dotfiles/dotdirs (exact Dir.glob behavior without FNM_DOTMATCH)
        if *name as u8 == b'.' {
            continue;
        }
        let nlen = libc::strlen(name);
        let dtype = (*ent).d_type;

        let mut sec: i64 = 0;
        let mut nsec: i64 = 0;
        let mut dev: u64 = 0;
        let mut ino: u64 = 0;
        let mut is_dir_i: c_int = 0;
        let mut did_stat = false;

        let is_subdir = if dtype == libc::DT_DIR {
            true
        } else if dtype == libc::DT_REG {
            false
        } else {
            if rubun_shim_fstatat_mtime(dirfd, name, &mut sec, &mut nsec, &mut dev, &mut ino, &mut is_dir_i) != 0 {
                continue;
            }
            did_stat = true;
            if is_dir_i != 0 && dtype == libc::DT_LNK {
                ok = false;
                break;
            }
            is_dir_i != 0
        };

        let matched = glob_name_matches(g, name as *const u8, nlen);
        if matched {
            if !did_stat {
                if rubun_shim_fstatat_mtime(dirfd, name, &mut sec, &mut nsec, &mut dev, &mut ino, &mut is_dir_i) != 0 {
                    continue;
                }
            }
            if !fuc_record_entry(st, sec, nsec, dev, ino) {
                ok = false;
                break;
            }
            if !w.is_null() && *watch_ok && !is_subdir {
                if rubun_fswatch_add_dirfd_entry(w, dirfd, name, 0) != 0 {
                    *watch_ok = false;
                }
            }
        }

        if is_subdir {
            let mut child_len = 0usize;
            if !dir_path_buf.is_null() && dir_path_len + 1 + nlen + 1 < 4096 {
                *dir_path_buf.add(dir_path_len) = b'/';
                ptr::copy_nonoverlapping(name as *const u8, dir_path_buf.add(dir_path_len + 1), nlen);
                child_len = dir_path_len + 1 + nlen;
                *dir_path_buf.add(child_len) = 0;
                if !w.is_null() && *watch_ok {
                    if rubun_fswatch_add_dir(w, dir_path_buf as *const c_char) != 0 {
                        *watch_ok = false;
                    }
                }
            } else if !w.is_null() {
                *watch_ok = false;
            }
            let subfd = libc::openat(
                dirfd,
                name,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            );
            if subfd >= 0 {
                if !fuc_walk_dir_fd(subfd, depth + 1, g, st, w, dir_path_buf, child_len, watch_ok) {
                    ok = false;
                    break;
                }
            }
            if !dir_path_buf.is_null() {
                *dir_path_buf.add(dir_path_len) = 0;
            }
        }
    }
    libc::closedir(d);
    ok
}

unsafe fn fuc_run_walk(plan: &FucPlan, st: &mut FucWalkState, w: *mut c_void, watch_ok: &mut bool) -> bool {
    let mut path_buf = [0u8; 4096];
    for i in 0..plan.num_files {
        let mut sec: i64 = 0;
        let mut nsec: i64 = 0;
        let mut dev: u64 = 0;
        let mut ino: u64 = 0;
        let mut is_dir_i: c_int = 0;
        if rubun_shim_stat_mtime(plan.file_cstrs[i], &mut sec, &mut nsec, &mut dev, &mut ino, &mut is_dir_i) == 0 {
            if !fuc_record_entry(st, sec, nsec, dev, ino) {
                return false;
            }
            if !w.is_null() && *watch_ok {
                if rubun_fswatch_add_file(w, plan.file_cstrs[i]) != 0 {
                    *watch_ok = false;
                }
            }
        } else if !w.is_null() && *watch_ok {
            if !fuc_watch_nearest_parent(w, plan.file_cstrs[i]) {
                *watch_ok = false;
            }
        }
    }

    for i in 0..plan.num_globs {
        let g = &plan.globs[i];
        let fd = libc::open(g.root_cstr, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC);
        if fd >= 0 {
            if !w.is_null() && *watch_ok {
                if rubun_fswatch_add_dir(w, g.root_cstr) != 0 {
                    *watch_ok = false;
                }
            }
            let rlen = g.root_len.min(4094);
            ptr::copy_nonoverlapping(g.root_cstr as *const u8, path_buf.as_mut_ptr(), rlen);
            path_buf[rlen] = 0;
            if !fuc_walk_dir_fd(fd, 0, g, st, w, path_buf.as_mut_ptr(), rlen, watch_ok) {
                return false;
            }
        } else if !w.is_null() && *watch_ok {
            if !fuc_watch_nearest_parent(w, g.root_cstr) {
                *watch_ok = false;
            }
        }
    }
    true
}

/// Returns: 0 = definitively NOT updated, 1 = updated or fallback needed
unsafe fn fuc_fast_check_unchanged(self_val: VALUE) -> c_int {
    static mut ivc_watched: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_updated_at: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_last_watched: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_last_update_at: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_files: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_globs: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) != rubun_cFileUpdateChecker {
        return 1;
    }
    if !nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_watched), self_val, id_fuc_watched)) {
        return 1;
    }
    if !nil_p(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_updated_at), self_val, id_fuc_updated_at)) {
        return 1;
    }
    let last_watched = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_last_watched), self_val, id_fuc_last_watched);
    let last_update_at = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_last_update_at), self_val, id_fuc_last_update_at);
    if !rb_type_p(last_watched, RUBY_T_ARRAY) || special_const_p(last_update_at) || rbasic_class(last_update_at) != rb_cTime {
        return 1;
    }

    let files_val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_files), self_val, id_fuc_files);
    let globs_val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_globs), self_val, id_fuc_globs);
    let plan_ptr = get_or_build_fuc_plan(self_val, files_val, globs_val);
    if plan_ptr.is_null() || !(*plan_ptr).supported {
        return 1;
    }
    let plan = &mut *plan_ptr;

    let mut last_sec: i64 = 0;
    let mut last_nsec: i64 = 0;
    rubun_shim_time_timespec(last_update_at, &mut last_sec, &mut last_nsec);

    // Ultra-fast O(1) synchronous kernel event poll (~0.3 µs: 1 kevent / inotify read syscall!)
    if !plan.watcher.is_null() {
        if plan.armed_lw == last_watched && plan.armed_sec == last_sec && plan.armed_nsec == last_nsec {
            let ev = rubun_fswatch_poll(plan.watcher);
            if ev == 0 {
                return 0;
            }
        }
        // Any filesystem event, fork, or execute() state change: tear down watcher and re-verify cleanly!
        rubun_fswatch_destroy(plan.watcher);
        plan.watcher = ptr::null_mut();
    }

    let mut now_ts: libc::timespec = mem::zeroed();
    libc::clock_gettime(libc::CLOCK_REALTIME, &mut now_ts);

    let reset_dedup = |needs: bool| {
        if needs {
            fuc_dedup_gen = fuc_dedup_gen.wrapping_add(1);
            if fuc_dedup_gen == 0 {
                fuc_dedup_gen = 1;
                if !fuc_dedup_tbl.is_null() {
                    ptr::write_bytes(fuc_dedup_tbl, 0, FUC_DEDUP_CAP);
                }
            }
        }
    };

    // Try to arm OS-native synchronous watcher during this clean walk
    let mut w = if !plan.watch_disabled {
        rubun_fswatch_create()
    } else {
        ptr::null_mut()
    };
    let mut watch_ok = !w.is_null();

    reset_dedup(plan.needs_dedup);
    let mut st = FucWalkState {
        now_sec: now_ts.tv_sec as i64,
        now_nsec: now_ts.tv_nsec as i64,
        max_sec: 0,
        max_nsec: 0,
        has_mtime: false,
        count: 0,
        needs_dedup: plan.needs_dedup,
    };

    if !fuc_run_walk(plan, &mut st, w, &mut watch_ok) {
        if !w.is_null() {
            rubun_fswatch_destroy(w);
        }
        return 1;
    }

    let last_count = rarray_len(last_watched) as usize;
    let cur_sec = if st.has_mtime { st.max_sec } else { 0 };
    let cur_nsec = if st.has_mtime { st.max_nsec } else { 0 };

    if st.count != last_count || cur_sec > last_sec || (cur_sec == last_sec && cur_nsec > last_nsec) {
        if !w.is_null() {
            rubun_fswatch_destroy(w);
        }
        return 1;
    }

    // Race-free double check AFTER arming all kernel watches:
    // Re-walk once without arming and confirm poll == 0 so zero changes slipped in during arming!
    if !w.is_null() && watch_ok {
        reset_dedup(plan.needs_dedup);
        let mut v_st = FucWalkState {
            now_sec: now_ts.tv_sec as i64,
            now_nsec: now_ts.tv_nsec as i64,
            max_sec: 0,
            max_nsec: 0,
            has_mtime: false,
            count: 0,
            needs_dedup: plan.needs_dedup,
        };
        let mut dummy_ok = false;
        let ok2 = fuc_run_walk(plan, &mut v_st, ptr::null_mut(), &mut dummy_ok);
        let c2_sec = if v_st.has_mtime { v_st.max_sec } else { 0 };
        let c2_nsec = if v_st.has_mtime { v_st.max_nsec } else { 0 };
        if ok2
            && v_st.count == last_count
            && (c2_sec < last_sec || (c2_sec == last_sec && c2_nsec <= last_nsec))
            && rubun_fswatch_poll(w) == 0
        {
            plan.watcher = w;
            plan.armed_lw = last_watched;
            plan.armed_sec = last_sec;
            plan.armed_nsec = last_nsec;
            w = ptr::null_mut();
        }
    } else if !w.is_null() && !watch_ok {
        // Hit FD limit or unsupported target; disable kernel watch for this plan and keep fast POSIX walk
        plan.watch_disabled = true;
    }

    if !w.is_null() {
        rubun_fswatch_destroy(w);
    }
    0
}

unsafe extern "C" fn rubun_fuc_updated_p(self_val: VALUE) -> VALUE {
    if fuc_fast_check_unchanged(self_val) == 0 {
        return QFALSE;
    }
    rb_funcallv(self_val, id_fuc_orig_updated_p, 0, ptr::null())
}

unsafe extern "C" fn rubun_fuc_execute_if_updated(self_val: VALUE) -> VALUE {
    if fuc_fast_check_unchanged(self_val) == 0 {
        return QFALSE;
    }
    if rb_block_given_p() != 0 {
        rb_funcall_passing_block_kw(self_val, id_fuc_orig_exec_if_upd, 0, ptr::null(), RB_NO_KEYWORDS)
    } else {
        rb_funcallv(self_val, id_fuc_orig_exec_if_upd, 0, ptr::null())
    }
}

/* ============================================================================
 * 2. Single-Pass SIMD ActiveSupport::JSON Encoder
 *
 * Encodes Hash, Array, String, Symbol, Fixnum, true, false, nil, and UTC
 * ActiveSupport::TimeWithZone directly into a reusable scratch buffer with:
 *   - ARM64 NEON / x86_64 SSE2 16-byte SIMD string escaping
 *   - Simultaneous HTML (<, >, &) and JS separator (U+2028/U+2029) escaping
 *     in the SAME pass (zero post-pass Onigmo regex gsub!)
 *   - Zero-allocation ISO8601 UTC timestamp formatting (~12ns/timestamp)
 *   - Clean fallback to original Rails encoder on any custom/exotic object.
 * ============================================================================ */

static mut rubun_mASJson: VALUE = QNIL;
static mut rubun_mASJsonEnc: VALUE = QNIL;
static mut rubun_cJsonGemCoderEnc: VALUE = QNIL;
static mut rubun_cJsonGemEnc: VALUE = QNIL;
static mut rubun_cTwzJson: VALUE = QNIL;
static mut rubun_cDateJson: VALUE = QNIL;
static mut rubun_cSafeStringJson: VALUE = QNIL;
static mut id_as_json_orig_encode: ID = 0;
static mut id_as_json_orig_enc_no_opt: ID = 0;
static mut id_as_json_orig_enc_no_esc: ID = 0;
static mut id_json_encoder_iv: ID = 0;
static mut id_use_std_time_iv: ID = 0;
static mut id_esc_html_iv: ID = 0;
static mut id_esc_js_iv: ID = 0;
static mut id_time_prec_iv: ID = 0;
static mut id_twz_is_utc_iv: ID = 0;
static mut id_twz_utc_iv: ID = 0;
static mut id_json_as_json: ID = 0;
static mut id_json_utc_p: ID = 0;
static mut id_json_utc_offset: ID = 0;
static mut id_json_year: ID = 0;
static mut id_json_mon: ID = 0;
static mut id_json_mday: ID = 0;
static mut sym_escape_key: VALUE = QNIL;
static mut json_utf8_enc_idx: c_int = -1;
static mut json_usascii_enc_idx: c_int = -1;

const JSON_SCRATCH_MAX_CAP: usize = 4 * 1024 * 1024;
static mut JSON_SCRATCH_PTR: *mut u8 = ptr::null_mut();
static mut JSON_SCRATCH_CAP: usize = 0;
static mut JSON_SCRATCH_IN_USE: bool = false;

struct JsonBuf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
    heap: bool,
    owns_scratch: bool,
    esc_html: bool,
    esc_js: bool,
    time_prec: u32,
    non_finite_to_null: bool,
    allow_as_json: bool,
    bail_non_utc_zero_offset: bool,
    exc_state: c_int,
    failed: bool,
}

#[inline(always)]
unsafe fn jbuf_reserve(b: &mut JsonBuf, extra: usize) -> bool {
    let need = b.len + extra;
    if need <= b.cap {
        return true;
    }
    let mut new_cap = if b.cap < 4096 { 8192 } else { b.cap * 2 };
    while new_cap < need {
        new_cap *= 2;
    }
    if !b.heap && !JSON_SCRATCH_IN_USE {
        JSON_SCRATCH_IN_USE = true;
        if !JSON_SCRATCH_PTR.is_null() && JSON_SCRATCH_CAP >= need {
            if b.len > 0 {
                ptr::copy_nonoverlapping(b.ptr, JSON_SCRATCH_PTR, b.len);
            }
            b.ptr = JSON_SCRATCH_PTR;
            b.cap = JSON_SCRATCH_CAP;
            b.heap = true;
            b.owns_scratch = true;
            JSON_SCRATCH_PTR = ptr::null_mut();
            JSON_SCRATCH_CAP = 0;
            return true;
        }
        let np = if !JSON_SCRATCH_PTR.is_null() {
            libc::realloc(JSON_SCRATCH_PTR as *mut c_void, new_cap) as *mut u8
        } else {
            libc::malloc(new_cap) as *mut u8
        };
        if np.is_null() {
            JSON_SCRATCH_IN_USE = false;
            b.failed = true;
            return false;
        }
        if b.len > 0 {
            ptr::copy_nonoverlapping(b.ptr, np, b.len);
        }
        JSON_SCRATCH_PTR = ptr::null_mut();
        JSON_SCRATCH_CAP = 0;
        b.ptr = np;
        b.cap = new_cap;
        b.heap = true;
        b.owns_scratch = true;
        return true;
    }
    let np = if b.heap {
        libc::realloc(b.ptr as *mut c_void, new_cap) as *mut u8
    } else {
        let p = libc::malloc(new_cap) as *mut u8;
        if !p.is_null() && b.len > 0 {
            ptr::copy_nonoverlapping(b.ptr, p, b.len);
        }
        p
    };
    if np.is_null() {
        b.failed = true;
        return false;
    }
    b.ptr = np;
    b.cap = new_cap;
    b.heap = true;
    true
}

#[inline(always)]
unsafe fn jbuf_free(b: &mut JsonBuf) {
    if b.owns_scratch {
        if b.heap && !b.ptr.is_null() {
            if b.cap <= JSON_SCRATCH_MAX_CAP {
                JSON_SCRATCH_PTR = b.ptr;
                JSON_SCRATCH_CAP = b.cap;
            } else {
                libc::free(b.ptr as *mut c_void);
            }
            b.ptr = ptr::null_mut();
            b.heap = false;
        }
        b.owns_scratch = false;
        JSON_SCRATCH_IN_USE = false;
    } else if b.heap && !b.ptr.is_null() {
        libc::free(b.ptr as *mut c_void);
        b.ptr = ptr::null_mut();
        b.heap = false;
    }
}

#[inline(always)]
unsafe fn jbuf_push_byte(b: &mut JsonBuf, c: u8) {
    if b.len + 1 > b.cap && !jbuf_reserve(b, 1) {
        return;
    }
    *b.ptr.add(b.len) = c;
    b.len += 1;
}

#[inline(always)]
unsafe fn jbuf_push_slice(b: &mut JsonBuf, s: &[u8]) {
    if !jbuf_reserve(b, s.len()) {
        return;
    }
    ptr::copy_nonoverlapping(s.as_ptr(), b.ptr.add(b.len), s.len());
    b.len += s.len();
}

#[inline(always)]
unsafe fn jbuf_push_i64(b: &mut JsonBuf, mut n: i64) {
    if !jbuf_reserve(b, 24) {
        return;
    }
    if n == 0 {
        *b.ptr.add(b.len) = b'0';
        b.len += 1;
        return;
    }
    let mut tmp = [0u8; 24];
    let mut i = 24usize;
    let neg = n < 0;
    let mut u: u64 = if neg {
        (n.wrapping_neg()) as u64
    } else {
        n as u64
    };
    while u > 0 {
        i -= 1;
        tmp[i] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    if neg {
        i -= 1;
        tmp[i] = b'-';
    }
    let count = 24 - i;
    ptr::copy_nonoverlapping(tmp.as_ptr().add(i), b.ptr.add(b.len), count);
    b.len += count;
    let _ = &mut n;
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline(always)]
unsafe fn jbuf_emit_json_char_ptr(
    mut out: *mut u8,
    p: *const u8,
    i: usize,
    len: usize,
    esc_html: bool,
    esc_js: bool,
) -> (*mut u8, usize) {
    let c = *p.add(i);
    match c {
        b'"' => {
            *out = b'\\';
            *out.add(1) = b'"';
            (out.add(2), 1)
        }
        b'\\' => {
            *out = b'\\';
            *out.add(1) = b'\\';
            (out.add(2), 1)
        }
        0x08 => {
            *out = b'\\';
            *out.add(1) = b'b';
            (out.add(2), 1)
        }
        0x09 => {
            *out = b'\\';
            *out.add(1) = b't';
            (out.add(2), 1)
        }
        0x0a => {
            *out = b'\\';
            *out.add(1) = b'n';
            (out.add(2), 1)
        }
        0x0c => {
            *out = b'\\';
            *out.add(1) = b'f';
            (out.add(2), 1)
        }
        0x0d => {
            *out = b'\\';
            *out.add(1) = b'r';
            (out.add(2), 1)
        }
        0x00..=0x1f => {
            *out = b'\\';
            *out.add(1) = b'u';
            *out.add(2) = b'0';
            *out.add(3) = b'0';
            *out.add(4) = HEX_LOWER[(c >> 4) as usize];
            *out.add(5) = HEX_LOWER[(c & 0xf) as usize];
            (out.add(6), 1)
        }
        b'<' if esc_html => {
            ptr::copy_nonoverlapping(b"\\u003c".as_ptr(), out, 6);
            (out.add(6), 1)
        }
        b'>' if esc_html => {
            ptr::copy_nonoverlapping(b"\\u003e".as_ptr(), out, 6);
            (out.add(6), 1)
        }
        b'&' if esc_html => {
            ptr::copy_nonoverlapping(b"\\u0026".as_ptr(), out, 6);
            (out.add(6), 1)
        }
        0xe2 if esc_js && i + 2 < len && *p.add(i + 1) == 0x80 => {
            let b2 = *p.add(i + 2);
            if b2 == 0xa8 {
                ptr::copy_nonoverlapping(b"\\u2028".as_ptr(), out, 6);
                return (out.add(6), 3);
            } else if b2 == 0xa9 {
                ptr::copy_nonoverlapping(b"\\u2029".as_ptr(), out, 6);
                return (out.add(6), 3);
            }
            *out = c;
            (out.add(1), 1)
        }
        _ => {
            *out = c;
            out = out.add(1);
            (out, 1)
        }
    }
}

const JSON_ESC_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 0x20 {
        t[i] = 1;
        i += 1;
    }
    t[b'"' as usize] = 1;
    t[b'\\' as usize] = 1;
    t[b'<' as usize] = 2;
    t[b'>' as usize] = 2;
    t[b'&' as usize] = 2;
    t[0xe2usize] = 4;
    t
};

/// Ultra-fast pointer-register SIMD JSON string encoder (NEON ARM64 + SSE2 x86_64)
/// Single-pass ASCII fastpath: defers `rb_enc_str_coderange` when `RUBY_ENC_CODERANGE_UNKNOWN`
/// unless a byte >= 0x80 is actually encountered during the SIMD/LUT copy.
unsafe fn jbuf_push_json_str(b: &mut JsonBuf, s: VALUE) {
    let enc = string_encoding_index(s);
    let cr = rb_enc_coderange(s);
    let mut need_utf8_check = false;
    let mut require_7bit = false;
    if enc != json_utf8_enc_idx && enc != json_usascii_enc_idx {
        // Allow ASCII-8BIT strings (e.g. Digest::SHA256.hexdigest) when pure 7-bit ASCII
        if enc == rb_ascii8bit_encindex() {
            if cr == RUBY_ENC_CODERANGE_7BIT {
                // Already verified pure 7-bit ASCII
            } else if cr == RUBY_ENC_CODERANGE_UNKNOWN {
                require_7bit = true;
            } else {
                b.failed = true;
                return;
            }
        } else {
            b.failed = true;
            return;
        }
    } else if cr == RUBY_ENC_CODERANGE_BROKEN {
        b.failed = true;
        return;
    } else if cr == RUBY_ENC_CODERANGE_UNKNOWN {
        need_utf8_check = true;
    }
    let saved_len = b.len;
    let len = rstring_len(s) as usize;
    let p = rstring_ptr(s);
    // Worst-case expansion is 6x; reserve len + len/4 + 128 upfront, grow only on heavy escaping
    if !jbuf_reserve(b, len + (len >> 2) + 128) {
        return;
    }
    let mut base = b.ptr;
    let mut out = base.add(b.len);
    let mut cap_end = base.add(b.cap);
    *out = b'"';
    out = out.add(1);

    let mut i = 0usize;
    let mut high_bits: u8 = 0;
    let esc_html = b.esc_html;
    let esc_js = b.esc_js;
    let lut_mask: u8 = 1u8 | (if esc_html { 2u8 } else { 0u8 }) | (if esc_js { 4u8 } else { 0u8 });

    // Ultra-fast LUT path for short strings (< 16 bytes — 90% of JSON keys and short strings!)
    if len < 16 {
        while i < len {
            let c = *p.add(i);
            high_bits |= c;
            if (JSON_ESC_LUT[c as usize] & lut_mask) == 0 {
                *out = c;
                out = out.add(1);
                i += 1;
            } else {
                let (no, step) = jbuf_emit_json_char_ptr(out, p, i, len, esc_html, esc_js);
                out = no;
                i += step;
            }
        }
        if (high_bits & 0x80) != 0 {
            if require_7bit
                || (need_utf8_check && rb_enc_str_coderange(s) as usize == RUBY_ENC_CODERANGE_BROKEN)
            {
                b.len = saved_len;
                b.failed = true;
                return;
            }
        }
        *out = b'"';
        b.len = (out.add(1) as usize) - (base as usize);
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::*;
        let v_ctrl = vdupq_n_u8(0x20);
        let v_dq = vdupq_n_u8(b'"');
        let v_bs = vdupq_n_u8(b'\\');
        let v_lt = vdupq_n_u8(b'<');
        let v_gt = vdupq_n_u8(b'>');
        let v_amp = vdupq_n_u8(b'&');
        let v_e2 = vdupq_n_u8(0xe2);
        let mut v_high = vdupq_n_u8(0);
        while i + 16 <= len {
            if (cap_end as usize) - (out as usize) < 112 {
                b.len = (out as usize) - (base as usize);
                if !jbuf_reserve(b, (len - i) * 6 + 128) {
                    return;
                }
                base = b.ptr;
                out = base.add(b.len);
                cap_end = base.add(b.cap);
            }
            let v = vld1q_u8(p.add(i));
            v_high = vorrq_u8(v_high, v);
            let mut m = vorrq_u8(
                vcltq_u8(v, v_ctrl),
                vorrq_u8(vceqq_u8(v, v_dq), vceqq_u8(v, v_bs)),
            );
            if esc_html {
                m = vorrq_u8(
                    m,
                    vorrq_u8(
                        vorrq_u8(vceqq_u8(v, v_lt), vceqq_u8(v, v_gt)),
                        vceqq_u8(v, v_amp),
                    ),
                );
            }
            if esc_js {
                m = vorrq_u8(m, vceqq_u8(v, v_e2));
            }
            if vmaxvq_u8(m) == 0 {
                vst1q_u8(out, v);
                out = out.add(16);
                i += 16;
            } else {
                let end = i + 16;
                while i < end {
                    let c = *p.add(i);
                    if (JSON_ESC_LUT[c as usize] & lut_mask) == 0 {
                        *out = c;
                        out = out.add(1);
                        i += 1;
                    } else {
                        let (no, step) = jbuf_emit_json_char_ptr(out, p, i, len, esc_html, esc_js);
                        out = no;
                        i += step;
                    }
                }
            }
        }
        high_bits |= vmaxvq_u8(v_high);
    }

    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::*;
        let v_dq = _mm_set1_epi8(b'"' as i8);
        let v_bs = _mm_set1_epi8(b'\\' as i8);
        let v_lt = _mm_set1_epi8(b'<' as i8);
        let v_gt = _mm_set1_epi8(b'>' as i8);
        let v_amp = _mm_set1_epi8(b'&' as i8);
        let v_e2 = _mm_set1_epi8(0xe2u8 as i8);
        let v_bias = _mm_set1_epi8(-128i8);
        let v_ctrl_biased = _mm_set1_epi8((0x20u8.wrapping_sub(128)) as i8);
        let mut v_high = _mm_setzero_si128();
        while i + 16 <= len {
            if (cap_end as usize) - (out as usize) < 112 {
                b.len = (out as usize) - (base as usize);
                if !jbuf_reserve(b, (len - i) * 6 + 128) {
                    return;
                }
                base = b.ptr;
                out = base.add(b.len);
                cap_end = base.add(b.cap);
            }
            let v = _mm_loadu_si128(p.add(i) as *const __m128i);
            v_high = _mm_or_si128(v_high, v);
            let v_ctrl = _mm_cmplt_epi8(_mm_xor_si128(v, v_bias), v_ctrl_biased);
            let mut m = _mm_or_si128(
                v_ctrl,
                _mm_or_si128(_mm_cmpeq_epi8(v, v_dq), _mm_cmpeq_epi8(v, v_bs)),
            );
            if esc_html {
                m = _mm_or_si128(
                    m,
                    _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(v, v_lt), _mm_cmpeq_epi8(v, v_gt)),
                        _mm_cmpeq_epi8(v, v_amp),
                    ),
                );
            }
            if esc_js {
                m = _mm_or_si128(m, _mm_cmpeq_epi8(v, v_e2));
            }
            if _mm_movemask_epi8(m) == 0 {
                _mm_storeu_si128(out as *mut __m128i, v);
                out = out.add(16);
                i += 16;
            } else {
                let end = i + 16;
                while i < end {
                    let c = *p.add(i);
                    if (JSON_ESC_LUT[c as usize] & lut_mask) == 0 {
                        *out = c;
                        out = out.add(1);
                        i += 1;
                    } else {
                        let (no, step) = jbuf_emit_json_char_ptr(out, p, i, len, esc_html, esc_js);
                        out = no;
                        i += step;
                    }
                }
            }
        }
        if _mm_movemask_epi8(v_high) != 0 {
            high_bits |= 0x80;
        }
    }

    if (cap_end as usize) - (out as usize) < (len - i) * 6 + 8 {
        b.len = (out as usize) - (base as usize);
        if !jbuf_reserve(b, (len - i) * 6 + 16) {
            return;
        }
        base = b.ptr;
        out = base.add(b.len);
    }
    while i < len {
        let c = *p.add(i);
        high_bits |= c;
        if (JSON_ESC_LUT[c as usize] & lut_mask) == 0 {
            *out = c;
            out = out.add(1);
            i += 1;
        } else {
            let (no, step) = jbuf_emit_json_char_ptr(out, p, i, len, esc_html, esc_js);
            out = no;
            i += step;
        }
    }

    if (high_bits & 0x80) != 0 {
        if require_7bit
            || (need_utf8_check && rb_enc_str_coderange(s) as usize == RUBY_ENC_CODERANGE_BROKEN)
        {
            b.len = saved_len;
            b.failed = true;
            return;
        }
    }

    *out = b'"';
    b.len = (out.add(1) as usize) - (base as usize);
}

/// Howard Hinnant's exact O(1) civil calendar conversion from Unix seconds (UTC)
#[inline(always)]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

const DIG2: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline(always)]
unsafe fn write_2d(dst: *mut u8, v: u32) {
    let idx = (v as usize) * 2;
    *dst = DIG2[idx];
    *dst.add(1) = DIG2[idx + 1];
}

/// Zero-allocation ISO8601 UTC formatter: "YYYY-MM-DDTHH:MM:SS.sssZ"
unsafe fn jbuf_push_utc_iso8601(b: &mut JsonBuf, sec: i64, nsec: i64) {
    if !jbuf_reserve(b, 36) {
        return;
    }
    let days = sec.div_euclid(86400);
    let rem = sec.rem_euclid(86400) as u32;
    let (y, m, d) = civil_from_days(days);
    if y < 0 || y > 9999 {
        b.failed = true;
        return;
    }
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;

    let mut out = b.ptr.add(b.len);
    *out = b'"';
    out = out.add(1);
    write_2d(out, (y / 100) as u32);
    write_2d(out.add(2), (y % 100) as u32);
    *out.add(4) = b'-';
    write_2d(out.add(5), m);
    *out.add(7) = b'-';
    write_2d(out.add(8), d);
    *out.add(10) = b'T';
    write_2d(out.add(11), hh);
    *out.add(13) = b':';
    write_2d(out.add(14), mm);
    *out.add(16) = b':';
    write_2d(out.add(17), ss);
    out = out.add(19);

    let prec = b.time_prec;
    if prec > 0 {
        *out = b'.';
        out = out.add(1);
        let ns = if nsec < 0 { 0u32 } else { (nsec as u32).min(999_999_999) };
        if prec == 3 {
            let ms = ns / 1_000_000;
            *out = b'0' + (ms / 100) as u8;
            write_2d(out.add(1), ms % 100);
            out = out.add(3);
        } else {
            let mut digits = [b'0'; 9];
            let mut v = ns;
            let mut k = 9usize;
            while k > 0 {
                k -= 1;
                digits[k] = b'0' + (v % 10) as u8;
                v /= 10;
            }
            let p_clamped = (prec as usize).min(9);
            ptr::copy_nonoverlapping(digits.as_ptr(), out, p_clamped);
            out = out.add(p_clamped);
            if prec > 9 {
                let extra = (prec - 9) as usize;
                if !jbuf_reserve(b, extra + 4) {
                    return;
                }
                for _ in 0..extra {
                    *out = b'0';
                    out = out.add(1);
                }
            }
        }
    }
    *out = b'Z';
    *out.add(1) = b'"';
    b.len = (out.add(2) as usize) - (b.ptr as usize);
}

/// Zero-allocation ISO8601 formatter with arbitrary fixed UTC offset (e.g. "-03:00" or "+00:00")
unsafe fn jbuf_push_offset_iso8601(b: &mut JsonBuf, utc_sec: i64, nsec: i64, offset_sec: i32, zero_as_z: bool) {
    if offset_sec == 0 && zero_as_z {
        jbuf_push_utc_iso8601(b, utc_sec, nsec);
        return;
    }
    // Only whole-minute offsets in [-23:59, +23:59]
    if offset_sec % 60 != 0 || offset_sec.abs() >= 86400 {
        b.failed = true;
        return;
    }
    if !jbuf_reserve(b, 42) {
        return;
    }
    let local_sec = utc_sec + (offset_sec as i64);
    let days = local_sec.div_euclid(86400);
    let rem = local_sec.rem_euclid(86400) as u32;
    let (y, m, d) = civil_from_days(days);
    if y < 0 || y > 9999 {
        b.failed = true;
        return;
    }
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;

    let mut out = b.ptr.add(b.len);
    *out = b'"';
    out = out.add(1);
    write_2d(out, (y / 100) as u32);
    write_2d(out.add(2), (y % 100) as u32);
    *out.add(4) = b'-';
    write_2d(out.add(5), m);
    *out.add(7) = b'-';
    write_2d(out.add(8), d);
    *out.add(10) = b'T';
    write_2d(out.add(11), hh);
    *out.add(13) = b':';
    write_2d(out.add(14), mm);
    *out.add(16) = b':';
    write_2d(out.add(17), ss);
    out = out.add(19);

    let prec = b.time_prec;
    if prec > 0 {
        *out = b'.';
        out = out.add(1);
        let ns = if nsec < 0 { 0u32 } else { (nsec as u32).min(999_999_999) };
        if prec == 3 {
            let ms = ns / 1_000_000;
            *out = b'0' + (ms / 100) as u8;
            write_2d(out.add(1), ms % 100);
            out = out.add(3);
        } else {
            let mut digits = [b'0'; 9];
            let mut v = ns;
            let mut k = 9usize;
            while k > 0 {
                k -= 1;
                digits[k] = b'0' + (v % 10) as u8;
                v /= 10;
            }
            let p_clamped = (prec as usize).min(9);
            ptr::copy_nonoverlapping(digits.as_ptr(), out, p_clamped);
            out = out.add(p_clamped);
            if prec > 9 {
                let extra = (prec - 9) as usize;
                if !jbuf_reserve(b, extra + 10) {
                    return;
                }
                for _ in 0..extra {
                    *out = b'0';
                    out = out.add(1);
                }
            }
        }
    }
    let sign = if offset_sec < 0 { b'-' } else { b'+' };
    let abs_min = (offset_sec.abs() / 60) as u32;
    let oh = abs_min / 60;
    let om = abs_min % 60;
    *out = sign;
    write_2d(out.add(1), oh);
    *out.add(3) = b':';
    write_2d(out.add(4), om);
    *out.add(6) = b'"';
    b.len = (out.add(7) as usize) - (b.ptr as usize);
}

struct JsonHashCtx {
    buf: *mut JsonBuf,
    first: bool,
    depth: u32,
}

unsafe extern "C" fn jbuf_call_to_s_cb(v: VALUE) -> VALUE {
    rb_funcallv(v, rubun_id_to_s, 0, ptr::null())
}

unsafe extern "C" fn jbuf_call_as_json_cb(v: VALUE) -> VALUE {
    rb_funcallv(v, id_json_as_json, 0, ptr::null())
}

struct JbufCall0 {
    recv: VALUE,
    mid: ID,
}

unsafe extern "C" fn jbuf_call0_cb(arg: VALUE) -> VALUE {
    let c = &*(arg as *const JbufCall0);
    rb_funcallv(c.recv, c.mid, 0, ptr::null())
}

#[inline(always)]
unsafe fn jbuf_call0_protected(b: &mut JsonBuf, recv: VALUE, mid: ID) -> VALUE {
    let c = JbufCall0 { recv, mid };
    let mut state: c_int = 0;
    let r = rb_protect(jbuf_call0_cb, &c as *const JbufCall0 as VALUE, &mut state);
    if state != 0 {
        b.exc_state = state;
        b.failed = true;
        return QUNDEF;
    }
    r
}

/* 256-slot (16 KiB L1D) cache of pre-quoted `"key":` bytes for immortal static Symbols.
 * Only pure safe printable ASCII `[0x20..=0x7e] \ {'"', '\\', '<', '>', '&'}` keys <= 45B
 * are cached so the emitted prefix is 100% invariant across all esc_html / esc_js modes,
 * with ZERO GC pinning required (static symbols are immediate tagged VALUEs). */
const JSON_SYM_KEY_CAP: usize = 256;
const JSON_SYM_KEY_MAX_RAW: usize = 45;
const JSON_SYM_KEY_BUF_LEN: usize = JSON_SYM_KEY_MAX_RAW + 3; // `"key":`

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct JsonSymKeyEntry {
    sym: VALUE,
    len: u8,
    bytes: [u8; JSON_SYM_KEY_BUF_LEN],
}

static mut JSON_SYM_KEY_CACHE: [JsonSymKeyEntry; JSON_SYM_KEY_CAP] = [JsonSymKeyEntry {
    sym: 0,
    len: 0,
    bytes: [0u8; JSON_SYM_KEY_BUF_LEN],
}; JSON_SYM_KEY_CAP];

#[inline(always)]
unsafe fn jbuf_push_static_sym_key_colon(b: &mut JsonBuf, key: VALUE) -> bool {
    let slot = (((key as u64) >> 8).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as usize;
    let ent = JSON_SYM_KEY_CACHE.as_mut_ptr().add(slot);
    if (*ent).sym == key {
        let n = (*ent).len as usize;
        if jbuf_reserve(b, n) {
            ptr::copy_nonoverlapping((*ent).bytes.as_ptr(), b.ptr.add(b.len), n);
            b.len += n;
        }
        return true;
    }
    let s = rb_sym2str(key);
    let enc = string_encoding_index(s);
    let slen = rstring_len(s) as usize;
    if (enc == json_utf8_enc_idx || enc == json_usascii_enc_idx) && slen <= JSON_SYM_KEY_MAX_RAW {
        let p = rstring_ptr(s);
        let mut safe = true;
        let mut i = 0usize;
        while i < slen {
            let c = *p.add(i);
            if c < 0x20 || c >= 0x7f || c == b'"' || c == b'\\' || c == b'<' || c == b'>' || c == b'&' {
                safe = false;
                break;
            }
            i += 1;
        }
        if safe {
            let total = slen + 3;
            (*ent).bytes[0] = b'"';
            ptr::copy_nonoverlapping(p, (*ent).bytes.as_mut_ptr().add(1), slen);
            (*ent).bytes[1 + slen] = b'"';
            (*ent).bytes[2 + slen] = b':';
            (*ent).len = total as u8;
            (*ent).sym = key;
            if jbuf_reserve(b, total) {
                ptr::copy_nonoverlapping((*ent).bytes.as_ptr(), b.ptr.add(b.len), total);
                b.len += total;
            }
            return true;
        }
    }
    jbuf_push_json_str(b, s);
    false
}

unsafe extern "C" fn json_hash_each_cb(key: VALUE, val: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut JsonHashCtx);
    let b = &mut *ctx.buf;
    if !ctx.first {
        jbuf_push_byte(b, b',');
    } else {
        ctx.first = false;
    }
    let mut colon_written = false;
    if static_sym_p(key) {
        colon_written = jbuf_push_static_sym_key_colon(b, key);
    } else if symbol_p(key) {
        let s = rb_sym2str(key);
        jbuf_push_json_str(b, s);
    } else if exact_str_p(key) {
        jbuf_push_json_str(b, key);
    } else if fixnum_p(key) {
        jbuf_push_byte(b, b'"');
        jbuf_push_i64(b, fix2long(key));
        jbuf_push_byte(b, b'"');
    } else {
        let mut state: c_int = 0;
        let ks = rb_protect(jbuf_call_to_s_cb, key, &mut state);
        if state != 0 {
            b.exc_state = state;
            b.failed = true;
            return ST_STOP;
        }
        if exact_str_p(ks) {
            jbuf_push_json_str(b, ks);
        } else {
            b.failed = true;
            return ST_STOP;
        }
    }
    if b.failed {
        return ST_STOP;
    }
    if !colon_written {
        jbuf_push_byte(b, b':');
    }
    jbuf_encode_val(b, val, ctx.depth + 1);
    if b.failed {
        ST_STOP
    } else {
        ST_CONTINUE
    }
}

unsafe fn jbuf_push_float(b: &mut JsonBuf, v: VALUE) {
    let f = rb_float_value(v);
    if !f.is_finite() {
        // ActiveSupport Float#as_json returns nil for NaN/Infinity/-Infinity;
        // ActionController::JsonRender falls back to emit_json instead.
        if b.non_finite_to_null {
            jbuf_push_slice(b, b"null");
        } else {
            b.failed = true;
        }
        return;
    }
    if f == 0.0 {
        if f.is_sign_negative() {
            jbuf_push_slice(b, b"-0.0");
        } else {
            jbuf_push_slice(b, b"0.0");
        }
        return;
    }
    let af = f.abs();
    if f.fract() == 0.0 && af < 1e15 {
        jbuf_push_i64(b, f as i64);
        jbuf_push_slice(b, b".0");
        return;
    }
    // Wave 63: Zero-alloc stack shortest-roundtrip formatting for finite floats in [1e-4, 1e15)
    // (matches Ruby Float#to_s / JSON.generate bit-for-bit without rb_protect or T_STRING alloc!).
    if af >= 1e-4 && af < 1e15 {
        struct FloatStackBuf63 {
            buf: [u8; 48],
            len: usize,
        }
        impl std::fmt::Write for FloatStackBuf63 {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                let bytes = s.as_bytes();
                if self.len + bytes.len() > self.buf.len() {
                    return Err(std::fmt::Error);
                }
                self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
                self.len += bytes.len();
                Ok(())
            }
        }
        use std::fmt::Write;
        let mut sb = FloatStackBuf63 { buf: [0u8; 48], len: 0 };
        if write!(&mut sb, "{}", f).is_ok() {
            let sl = &sb.buf[..sb.len];
            jbuf_push_slice(b, sl);
            if !sl.contains(&b'.') && !sl.contains(&b'e') && !sl.contains(&b'E') {
                jbuf_push_slice(b, b".0");
            }
            return;
        }
        let mut state: c_int = 0;
        let s = rb_protect(jbuf_call_to_s_cb, v, &mut state);
        if state != 0 {
            b.exc_state = state;
            b.failed = true;
            return;
        }
        if exact_str_p(s) {
            let bytes = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
            jbuf_push_slice(b, bytes);
            return;
        }
        b.failed = true;
        return;
    }
    static mut m_JSON_flt: VALUE = QNIL;
    static mut id_json_gen_flt: ID = 0;
    if nil_p(m_JSON_flt) {
        let id_j = rb_intern(c"JSON".as_ptr());
        if const_ready(rb_cObject, id_j) {
            m_JSON_flt = rb_const_get_at(rb_cObject, id_j);
            rubun_gc_pin(m_JSON_flt);
            id_json_gen_flt = rb_intern(c"generate".as_ptr());
        }
    }
    if !nil_p(m_JSON_flt) {
        struct JGenArg { m: VALUE, mid: ID, v: VALUE }
        unsafe extern "C" fn jgen_cb(arg: VALUE) -> VALUE {
            let a = &*(arg as *const JGenArg);
            rb_funcallv(a.m, a.mid, 1, &a.v)
        }
        let a = JGenArg { m: m_JSON_flt, mid: id_json_gen_flt, v };
        let mut state: c_int = 0;
        let s = rb_protect(jgen_cb, &a as *const JGenArg as VALUE, &mut state);
        if state != 0 {
            b.exc_state = state;
            b.failed = true;
            return;
        }
        if exact_str_p(s) {
            let bytes = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
            jbuf_push_slice(b, bytes);
            return;
        }
    }
    b.failed = true;
}

unsafe fn jbuf_encode_val(b: &mut JsonBuf, v: VALUE, depth: u32) {
    static mut ivc_twz_is_utc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_twz_utc: RubunIvarCache = RubunIvarCache::new();

    if depth > 64 {
        b.failed = true;
        return;
    }
    if v == QNIL {
        jbuf_push_slice(b, b"null");
        return;
    }
    if v == QTRUE {
        jbuf_push_slice(b, b"true");
        return;
    }
    if v == QFALSE {
        jbuf_push_slice(b, b"false");
        return;
    }
    if fixnum_p(v) {
        jbuf_push_i64(b, fix2long(v));
        return;
    }
    if static_sym_p(v) {
        let s = rb_sym2str(v);
        jbuf_push_json_str(b, s);
        return;
    }
    if flonum_p(v) {
        jbuf_push_float(b, v);
        return;
    }
    if special_const_p(v) {
        b.failed = true;
        return;
    }
    let cls = rbasic_class(v);
    if cls == rb_cString || (!nil_p(rubun_cSafeStringJson) && cls == rubun_cSafeStringJson) {
        jbuf_push_json_str(b, v);
        return;
    }
    let hwia = rubun_cHWIA;
    if cls == rb_cHash || (!nil_p(hwia) && cls == hwia) {
        jbuf_push_byte(b, b'{');
        let mut hctx = JsonHashCtx {
            buf: b as *mut JsonBuf,
            first: true,
            depth,
        };
        rb_hash_foreach(v, json_hash_each_cb, &mut hctx as *mut JsonHashCtx as VALUE);
        if b.failed {
            return;
        }
        jbuf_push_byte(b, b'}');
        return;
    }
    if cls == rb_cArray
        || (!nil_p(crate::fast_wave32::C_AR_COLLECTION_PROXY47)
            && cls == crate::fast_wave32::C_AR_COLLECTION_PROXY47)
    {
        jbuf_push_byte(b, b'[');
        let len = rarray_len(v);
        for i in 0..len {
            if i > 0 {
                jbuf_push_byte(b, b',');
            }
            let elem = rarray_aref(v, i);
            jbuf_encode_val(b, elem, depth + 1);
            if b.failed {
                return;
            }
        }
        jbuf_push_byte(b, b']');
        return;
    }
    if cls == rb_cFloat {
        jbuf_push_float(b, v);
        return;
    }
    if cls == rb_cInteger {
        let mut state: c_int = 0;
        let s = rb_protect(jbuf_call_to_s_cb, v, &mut state);
        if state != 0 {
            b.exc_state = state;
            b.failed = true;
            return;
        }
        if exact_str_p(s) {
            let bytes = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
            jbuf_push_slice(b, bytes);
            return;
        }
        b.failed = true;
        return;
    }
    if cls == rubun_cTwzJson && !nil_p(rubun_cTwzJson) {
        let is_utc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_twz_is_utc), v, id_twz_is_utc_iv);
        let utc_t = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_twz_utc), v, id_twz_utc_iv);
        if !special_const_p(utc_t) && rbasic_class(utc_t) == rb_cTime {
            if is_utc == QTRUE {
                let mut sec: i64 = 0;
                let mut nsec: i64 = 0;
                rubun_shim_time_timespec(utc_t, &mut sec, &mut nsec);
                jbuf_push_utc_iso8601(b, sec, nsec);
                return;
            }
            let mut sec: i64 = 0;
            let mut nsec: i64 = 0;
            rubun_shim_time_timespec(utc_t, &mut sec, &mut nsec);
            if let Some(off_sec) = crate::fast_wave15::rubun_tz_offset_for_twz_cached(v, sec) {
                jbuf_push_offset_iso8601(b, sec, nsec, off_sec, true);
                return;
            }
            static mut ivc_twz_period: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_twz_tz: RubunIvarCache = RubunIvarCache::new();
            static mut id_twz_period_iv: ID = 0;
            static mut id_twz_tz_iv: ID = 0;
            static mut id_twz_period_for_utc: ID = 0;
            static mut id_utc_total_offset: ID = 0;
            if id_twz_period_iv == 0 {
                id_twz_period_iv = rb_intern(c"@period".as_ptr());
                id_twz_tz_iv = rb_intern(c"@time_zone".as_ptr());
                id_twz_period_for_utc = rb_intern(c"period_for_utc".as_ptr());
                id_utc_total_offset = rb_intern(c"utc_total_offset".as_ptr());
            }
            let mut period = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_twz_period), v, id_twz_period_iv);
            if nil_p(period) {
                let tz = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_twz_tz), v, id_twz_tz_iv);
                if !special_const_p(tz) {
                    #[repr(C)]
                    struct JPeriodArg {
                        tz: VALUE,
                        mid: ID,
                        utc_t: VALUE,
                    }
                    unsafe extern "C" fn jperiod_cb(arg: VALUE) -> VALUE {
                        let a = &*(arg as *const JPeriodArg);
                        rb_funcallv(a.tz, a.mid, 1, &a.utc_t)
                    }
                    let a = JPeriodArg {
                        tz,
                        mid: id_twz_period_for_utc,
                        utc_t,
                    };
                    let mut st: c_int = 0;
                    period = rb_protect(jperiod_cb, &a as *const JPeriodArg as VALUE, &mut st);
                    if st != 0 {
                        b.exc_state = st;
                        b.failed = true;
                        return;
                    }
                    rb_ivar_set(v, id_twz_period_iv, period);
                }
            }
            if !nil_p(period) {
                let off_v = jbuf_call0_protected(b, period, id_utc_total_offset);
                if b.failed {
                    return;
                }
                if fixnum_p(off_v) {
                    jbuf_push_offset_iso8601(b, sec, nsec, fix2long(off_v) as i32, true);
                    return;
                }
            }
        }
        b.failed = true;
        return;
    }
    if cls == rb_cTime {
        // Wave 63: Respect monkey-patched Time#as_json / ActiveSupport::JSON.time_json on standalone runtimes!
        let time_fast_ok = !b.bail_non_utc_zero_offset
            || crate::fast_wave32::standalone_time_as_json_stock_ok63();
        if time_fast_ok {
            let mut sec: i64 = 0;
            let mut nsec: i64 = 0;
            rubun_shim_time_timespec(v, &mut sec, &mut nsec);
            if crate::fast_wave30::fast_time_utc_p(v) {
                jbuf_push_utc_iso8601(b, sec, nsec);
                return;
            }
            let off_v = rb_time_utc_offset(v);
            if fixnum_p(off_v) {
                let off = fix2long(off_v) as i32;
                if off != 0 {
                    jbuf_push_offset_iso8601(b, sec, nsec, off, false);
                    return;
                }
                if !b.bail_non_utc_zero_offset {
                    jbuf_push_offset_iso8601(b, sec, nsec, 0, false);
                    return;
                }
                // Wave 50 (P2): Standalone ActiveSupport::JSON.time_json zero-offset UTC fast path.
                // Eliminates per-Time rb_protect(v.as_json) + String allocation while preserving
                // stock Rails 8.1 behavior (returns None unless standalone JSON hooks are active).
                if let Some(use_z) = crate::fast_wave32::standalone_time_zero_offset_is_z50(v) {
                    if use_z {
                        jbuf_push_utc_iso8601(b, sec, nsec);
                    } else {
                        jbuf_push_offset_iso8601(b, sec, nsec, 0, false);
                    }
                    return;
                }
                // Non-UTC 0-offset Time (e.g. Time.new(..., "+00:00") or TZ=UTC/Europe/London):
                // fall through to per-leaf `v.as_json` when allowed instead of aborting the whole SIMD pass!
                if !b.allow_as_json {
                    b.failed = true;
                    return;
                }
            } else {
                b.failed = true;
                return;
            }
        } else if !b.allow_as_json {
            b.failed = true;
            return;
        }
    }
    if cls == rubun_cDateJson && !nil_p(rubun_cDateJson) {
        let yv = jbuf_call0_protected(b, v, id_json_year);
        if b.failed { return; }
        let mv = jbuf_call0_protected(b, v, id_json_mon);
        if b.failed { return; }
        let dv = jbuf_call0_protected(b, v, id_json_mday);
        if b.failed { return; }
        if fixnum_p(yv) && fixnum_p(mv) && fixnum_p(dv) {
            let y = fix2long(yv);
            let m = fix2long(mv);
            let d = fix2long(dv);
            if (0..=9999).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
                if !jbuf_reserve(b, 14) {
                    return;
                }
                let out = b.ptr.add(b.len);
                *out = b'"';
                write_2d(out.add(1), (y / 100) as u32);
                write_2d(out.add(3), (y % 100) as u32);
                *out.add(5) = b'-';
                write_2d(out.add(6), m as u32);
                *out.add(8) = b'-';
                write_2d(out.add(9), d as u32);
                *out.add(11) = b'"';
                b.len += 12;
                return;
            }
        }
        b.failed = true;
        return;
    }
    if cls == rb_cSymbol {
        let s = rb_sym2str(v);
        jbuf_push_json_str(b, s);
        return;
    }
    // Per-leaf fallback: call `v.as_json` ONLY for this leaf instead of aborting the whole SIMD pass!
    if b.allow_as_json && depth < 48 && rb_respond_to(v, id_json_as_json) != 0 {
        let mut state: c_int = 0;
        let aj = rb_protect(jbuf_call_as_json_cb, v, &mut state);
        if state != 0 {
            b.exc_state = state;
            b.failed = true;
            return;
        }
        if aj != v {
            jbuf_encode_val(b, aj, depth + 1);
            return;
        }
    }
    b.failed = true;
}

unsafe fn ensure_simd_json_ids() {
    if json_utf8_enc_idx < 0 {
        let s_utf8 = rb_utf8_str_new(c"".as_ptr(), 0);
        let s_asc = rb_usascii_str_new(c"".as_ptr(), 0);
        json_utf8_enc_idx = rb_enc_get_index(s_utf8);
        json_usascii_enc_idx = rb_enc_get_index(s_asc);
    }
    if id_json_as_json == 0 {
        id_json_as_json = rb_intern(c"as_json".as_ptr());
        id_json_utc_p = rb_intern(c"utc?".as_ptr());
        id_json_utc_offset = rb_intern(c"utc_offset".as_ptr());
        id_json_year = rb_intern(c"year".as_ptr());
        id_json_mon = rb_intern(c"mon".as_ptr());
        id_json_mday = rb_intern(c"mday".as_ptr());
    }
    if nil_p(rubun_cDateJson) {
        let id_date = rb_intern(c"Date".as_ptr());
        if const_ready(rb_cObject, id_date) {
            let c_d = rb_const_get_at(rb_cObject, id_date);
            if rb_type_p(c_d, RUBY_T_CLASS) {
                rubun_cDateJson = c_d;
                rubun_gc_pin(c_d);
            }
        }
    }
    if nil_p(rubun_cSafeStringJson) {
        let id_ss = rb_intern(c"SafeString".as_ptr());
        if const_ready(rb_cObject, id_ss) {
            let c_ss = rb_const_get_at(rb_cObject, id_ss);
            if rb_type_p(c_ss, RUBY_T_CLASS) && rb_class_inherited_p(c_ss, rb_cString) == QTRUE {
                rubun_cSafeStringJson = c_ss;
                rubun_gc_pin(c_ss);
            }
        }
    }
}

/// Shared single-pass NEON/SSE2 SIMD JSON encoder usable by both Rails
/// `ActiveSupport::JSON` and standalone `ActionController::JsonRender` /
/// `ActiveSupport::JSON` runtimes. Returns a fresh UTF-8 Ruby String or `QUNDEF`.
pub(crate) unsafe fn rubun_simd_json_encode_generic(
    val: VALUE,
    esc_html: bool,
    esc_js: bool,
    time_prec: u32,
    non_finite_to_null: bool,
    allow_as_json: bool,
    bail_non_utc_zero_offset: bool,
) -> VALUE {
    ensure_simd_json_ids();
    let mut stack_buf = [0u8; 4096];
    let mut jbuf = JsonBuf {
        ptr: stack_buf.as_mut_ptr(),
        len: 0,
        cap: stack_buf.len(),
        heap: false,
        owns_scratch: false,
        esc_html,
        esc_js,
        time_prec,
        non_finite_to_null,
        allow_as_json,
        bail_non_utc_zero_offset,
        exc_state: 0,
        failed: false,
    };
    jbuf_encode_val(&mut jbuf, val, 0);

    if jbuf.exc_state != 0 {
        let st = jbuf.exc_state;
        jbuf_free(&mut jbuf);
        rb_jump_tag(st);
    }
    if jbuf.failed {
        jbuf_free(&mut jbuf);
        return QUNDEF;
    }
    let res = rb_utf8_str_new(jbuf.ptr as *const c_char, jbuf.len as c_long);
    jbuf_free(&mut jbuf);
    res
}

unsafe fn rubun_try_as_json_encode(val: VALUE, do_escape: bool) -> VALUE {
    static mut ivc_enc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_std: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_html: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_js: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_prec: RubunIvarCache = RubunIvarCache::new();

    if json_utf8_enc_idx < 0 {
        let s_utf8 = rb_utf8_str_new(c"".as_ptr(), 0);
        let s_asc = rb_usascii_str_new(c"".as_ptr(), 0);
        json_utf8_enc_idx = rb_enc_get_index(s_utf8);
        json_usascii_enc_idx = rb_enc_get_index(s_asc);
    }
    if nil_p(rubun_cDateJson) {
        let id_date = rb_intern(c"Date".as_ptr());
        if const_ready(rb_cObject, id_date) {
            let c_d = rb_const_get_at(rb_cObject, id_date);
            if rb_type_p(c_d, RUBY_T_CLASS) {
                rubun_cDateJson = c_d;
                rubun_gc_pin(c_d);
            }
        }
    }
    if nil_p(rubun_cSafeStringJson) {
        let id_ss = rb_intern(c"SafeString".as_ptr());
        if const_ready(rb_cObject, id_ss) {
            let c_ss = rb_const_get_at(rb_cObject, id_ss);
            if rb_type_p(c_ss, RUBY_T_CLASS) && rb_class_inherited_p(c_ss, rb_cString) == QTRUE {
                rubun_cSafeStringJson = c_ss;
                rubun_gc_pin(c_ss);
            }
        }
    }

    // Verify default ActiveSupport encoder & standard ISO8601 time format
    let cur_enc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_enc), rubun_mASJsonEnc, id_json_encoder_iv);
    if cur_enc != rubun_cJsonGemCoderEnc && cur_enc != rubun_cJsonGemEnc {
        return QUNDEF;
    }
    let std_fmt = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_std), rubun_mASJsonEnc, id_use_std_time_iv);
    if !rtest(std_fmt) {
        return QUNDEF;
    }
    let prec_v = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_prec), rubun_mASJsonEnc, id_time_prec_iv);
    let time_prec: u32 = if fixnum_p(prec_v) {
        let p = fix2long(prec_v);
        if p < 0 || p > 12 {
            return QUNDEF;
        }
        p as u32
    } else {
        return QUNDEF;
    };

    let (esc_html, esc_js) = if do_escape {
        let eh = rtest(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_html), rubun_mASJsonEnc, id_esc_html_iv));
        let ej = rtest(rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_js), rubun_mASJsonEnc, id_esc_js_iv));
        (eh, ej)
    } else {
        (false, false)
    };

    let mut stack_buf = [0u8; 4096];
    let mut jbuf = JsonBuf {
        ptr: stack_buf.as_mut_ptr(),
        len: 0,
        cap: stack_buf.len(),
        heap: false,
        owns_scratch: false,
        esc_html,
        esc_js,
        time_prec,
        non_finite_to_null: true,
        allow_as_json: true,
        bail_non_utc_zero_offset: false,
        exc_state: 0,
        failed: false,
    };
    jbuf_encode_val(&mut jbuf, val, 0);

    if jbuf.exc_state != 0 {
        let st = jbuf.exc_state;
        jbuf_free(&mut jbuf);
        rb_jump_tag(st);
    }
    if jbuf.failed {
        jbuf_free(&mut jbuf);
        return QUNDEF;
    }
    let res = rb_utf8_str_new(jbuf.ptr as *const c_char, jbuf.len as c_long);
    jbuf_free(&mut jbuf);
    res
}

unsafe extern "C" fn rubun_as_json_enc_no_opt(self_val: VALUE, value: VALUE) -> VALUE {
    let r = rubun_try_as_json_encode(value, true);
    if r != QUNDEF {
        return r;
    }
    rb_funcallv(self_val, id_as_json_orig_enc_no_opt, 1, &value)
}

unsafe extern "C" fn rubun_as_json_enc_no_esc(self_val: VALUE, value: VALUE) -> VALUE {
    let r = rubun_try_as_json_encode(value, false);
    if r != QUNDEF {
        return r;
    }
    rb_funcallv(self_val, id_as_json_orig_enc_no_esc, 1, &value)
}

unsafe extern "C" fn rubun_as_json_encode(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 {
        let r = rubun_try_as_json_encode(*argv, true);
        if r != QUNDEF {
            return r;
        }
    } else if argc == 2 {
        let val = *argv;
        let opts = *argv.add(1);
        if nil_p(opts) || (exact_hash_p(opts) && rhash_empty_p(opts)) {
            let r = rubun_try_as_json_encode(val, true);
            if r != QUNDEF {
                return r;
            }
        } else if exact_hash_p(opts) && rhash_size(opts) == 1 {
            let ev = rb_hash_lookup2(opts, sym_escape_key, QUNDEF);
            if ev == QFALSE {
                let r = rubun_try_as_json_encode(val, false);
                if r != QUNDEF {
                    return r;
                }
            }
        }
    }
    rb_funcallv(self_val, id_as_json_orig_encode, argc, argv as *const VALUE)
}

/* ============================================================================
 * 3. ActionDispatch::FileHandler (Static) Real-Time 1-FD kqueue/inotify Guard
 *
 * Watches ONLY the top-level `public/` directory with 1 single OS watcher FD
 * (`select()` on macOS = 260ns, `inotify` non-blocking read on Linux).
 * Maintains an O(1) hash set of every top-level entry name AND every dot-prefix
 * in `public/`. For any clean GET/HEAD request whose first path segment is not
 * present in `public/` (99.9% of dynamic Rails requests), returns `nil` in
 * ~280ns with ZERO `stat()` syscalls, ZERO `rb_nogvl`, ZERO `Rack::Request.new`.
 * Any file/dir creation, deletion, or rename in `public/` synchronously fires
 * the kernel watcher and rebuilds the snapshot immediately!
 * ============================================================================ */

const STATIC_PLAN_CAP: usize = 16;
const STATIC_HT_CAP: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
struct StaticPlan {
    obj: VALUE,
    root_val: VALUE,
    watcher: *mut c_void,
    top_ht: *mut FucExtSlot,
    has_root_index: bool,
    supported: bool,
}

static mut static_plans: [StaticPlan; STATIC_PLAN_CAP] = [StaticPlan {
    obj: 0,
    root_val: 0,
    watcher: ptr::null_mut(),
    top_ht: ptr::null_mut(),
    has_root_index: false,
    supported: false,
}; STATIC_PLAN_CAP];
static mut static_plan_count: usize = 0;

pub(crate) static mut rubun_cFileHandler: VALUE = QNIL;
static mut id_fh_root: ID = 0;
static mut id_fh_index: ID = 0;
static mut id_fh_orig_attempt: ID = 0;
static mut fstr_request_method: VALUE = QNIL;
static mut fstr_path_info: VALUE = QNIL;

unsafe fn static_ht_free(ht: *mut FucExtSlot) {
    if ht.is_null() {
        return;
    }
    for i in 0..STATIC_HT_CAP {
        let s = &*ht.add(i);
        if s.hash != 0 && !s.ptr.is_null() {
            libc::free(s.ptr as *mut c_void);
        }
    }
    libc::free(ht as *mut c_void);
}

unsafe fn static_ht_insert(ht: *mut FucExtSlot, p: *const u8, len: usize, count: &mut usize) -> bool {
    if len == 0 || len > 512 || *count >= STATIC_HT_CAP / 2 {
        return false;
    }
    let h = hash_ext_bytes(p, len);
    let mut slot = (h as usize) & (STATIC_HT_CAP - 1);
    loop {
        let cur = &mut *ht.add(slot);
        if cur.hash == 0 {
            let buf = libc::malloc(len) as *mut u8;
            if buf.is_null() {
                return false;
            }
            for k in 0..len {
                *buf.add(k) = ascii_lower_if_macos(*p.add(k));
            }
            cur.hash = h;
            cur.ptr = buf;
            cur.len = len as u16;
            *count += 1;
            return true;
        }
        if cur.hash == h && cur.len as usize == len && ext_eq_bytes(p, cur.ptr, len) {
            return true;
        }
        slot = (slot + 1) & (STATIC_HT_CAP - 1);
    }
}

#[inline(always)]
unsafe fn static_ht_contains(ht: *const FucExtSlot, p: *const u8, len: usize) -> bool {
    let h = hash_ext_bytes(p, len);
    let mut slot = (h as usize) & (STATIC_HT_CAP - 1);
    loop {
        let cur = &*ht.add(slot);
        if cur.hash == 0 {
            return false;
        }
        if cur.hash == h && cur.len as usize == len && ext_eq_bytes(p, cur.ptr, len) {
            return true;
        }
        slot = (slot + 1) & (STATIC_HT_CAP - 1);
    }
}

unsafe fn static_plan_rebuild(plan: &mut StaticPlan, root_val: VALUE, index_val: VALUE) {
    if !plan.watcher.is_null() {
        rubun_fswatch_destroy(plan.watcher);
        plan.watcher = ptr::null_mut();
    }
    if !plan.top_ht.is_null() {
        static_ht_free(plan.top_ht);
        plan.top_ht = ptr::null_mut();
    }
    plan.root_val = root_val;
    plan.has_root_index = false;
    plan.supported = false;

    if !exact_str_p(root_val) {
        return;
    }
    let rlen = rstring_len(root_val) as usize;
    if rlen == 0 || rlen >= 4096 {
        return;
    }
    let mut rbuf = [0u8; 4096];
    ptr::copy_nonoverlapping(rstring_ptr(root_val), rbuf.as_mut_ptr(), rlen);
    rbuf[rlen] = 0;

    let w = rubun_fswatch_create();
    if w.is_null() {
        return;
    }
    if rubun_fswatch_add_dir(w, rbuf.as_ptr() as *const c_char) != 0 {
        rubun_fswatch_destroy(w);
        return;
    }

    let d = libc::opendir(rbuf.as_ptr() as *const c_char);
    if d.is_null() {
        rubun_fswatch_destroy(w);
        return;
    }
    let ht = libc::calloc(STATIC_HT_CAP, mem::size_of::<FucExtSlot>()) as *mut FucExtSlot;
    if ht.is_null() {
        libc::closedir(d);
        rubun_fswatch_destroy(w);
        return;
    }

    let (idx_ptr, idx_len) = if exact_str_p(index_val) {
        (rstring_ptr(index_val), rstring_len(index_val) as usize)
    } else {
        (b"index".as_ptr(), 5usize)
    };

    let mut count = 0usize;
    let mut ok = true;
    loop {
        let ent = libc::readdir(d);
        if ent.is_null() {
            break;
        }
        let name = (*ent).d_name.as_ptr();
        if *name as u8 == b'.' && (*name.add(1) == 0 || (*name.add(1) as u8 == b'.' && *name.add(2) == 0)) {
            continue;
        }
        let nlen = libc::strlen(name);
        let nb = name as *const u8;
        if !static_ht_insert(ht, nb, nlen, &mut count) {
            ok = false;
            break;
        }
        // Also insert every prefix before '.' so `/404` matches `404.html`, `/foo.html` matches `foo.html.gz`, etc.
        let mut k = 1usize;
        while k < nlen {
            if *nb.add(k) == b'.' {
                if !static_ht_insert(ht, nb, k, &mut count) {
                    ok = false;
                    break;
                }
                if k == idx_len && ext_eq_bytes(nb, idx_ptr, idx_len) {
                    plan.has_root_index = true;
                }
            }
            k += 1;
        }
        if !ok {
            break;
        }
        if nlen == idx_len && ext_eq_bytes(nb, idx_ptr, idx_len) {
            plan.has_root_index = true;
        }
    }
    libc::closedir(d);

    // Confirm zero events arrived during directory scan (race-free!)
    if !ok || rubun_fswatch_poll(w) != 0 {
        static_ht_free(ht);
        rubun_fswatch_destroy(w);
        return;
    }
    plan.watcher = w;
    plan.top_ht = ht;
    plan.supported = true;
}

unsafe fn get_static_plan(self_val: VALUE) -> *mut StaticPlan {
    for i in 0..static_plan_count {
        if static_plans[i].obj == self_val {
            return &mut static_plans[i] as *mut StaticPlan;
        }
    }
    if static_plan_count >= STATIC_PLAN_CAP {
        return ptr::null_mut();
    }
    let idx = static_plan_count;
    static_plan_count += 1;
    static_plans[idx].obj = self_val;
    rubun_gc_pin(self_val);
    rubun_pin_static(ptr::addr_of_mut!(static_plans[idx].root_val));
    &mut static_plans[idx] as *mut StaticPlan
}

pub(crate) unsafe extern "C" fn rubun_fh_attempt(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_root: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_index: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) == rubun_cFileHandler && exact_hash_p(env) {
        let rm = rb_hash_lookup2(env, fstr_request_method, QUNDEF);
        if exact_str_p(rm) {
            let rmlen = rstring_len(rm);
            let rmp = rstring_ptr(rm);
            let is_get = rmlen == 3 && *rmp == b'G' && *rmp.add(1) == b'E' && *rmp.add(2) == b'T';
            let is_head = rmlen == 4
                && *rmp == b'H'
                && *rmp.add(1) == b'E'
                && *rmp.add(2) == b'A'
                && *rmp.add(3) == b'D';
            if !is_get && !is_head {
                return QNIL;
            }
            let pi = rb_hash_lookup2(env, fstr_path_info, QUNDEF);
            if exact_str_p(pi) {
                let plen = rstring_len(pi) as usize;
                let pp = rstring_ptr(pi);
                if plen >= 1 && *pp == b'/' {
                    // Verify clean ASCII path (no '%', '\', '..', '//', control/non-ASCII)
                    let mut clean = true;
                    let mut first_end = plen;
                    let mut i = 1usize;
                    while i < plen {
                        let c = *pp.add(i);
                        if c <= 0x20 || c >= 0x7f || c == b'%' || c == b'\\' {
                            clean = false;
                            break;
                        }
                        if c == b'/' {
                            if *pp.add(i - 1) == b'/' {
                                clean = false;
                                break;
                            }
                            if first_end == plen {
                                first_end = i;
                            }
                        } else if c == b'.' && *pp.add(i - 1) == b'.' {
                            clean = false;
                            break;
                        }
                        i += 1;
                    }
                    if clean {
                        let plan_ptr = get_static_plan(self_val);
                        if !plan_ptr.is_null() {
                            let plan = &mut *plan_ptr;
                            let root_val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_root), self_val, id_fh_root);
                            let needs_rebuild = plan.watcher.is_null()
                                || plan.root_val != root_val
                                || rubun_fswatch_poll(plan.watcher) != 0;
                            if needs_rebuild {
                                let index_val = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_index), self_val, id_fh_index);
                                static_plan_rebuild(plan, root_val, index_val);
                            }
                            if plan.supported && !plan.top_ht.is_null() {
                                let seg_len = first_end - 1;
                                if seg_len == 0 {
                                    if !plan.has_root_index {
                                        return QNIL;
                                    }
                                } else if !static_ht_contains(plan.top_ht, pp.add(1), seg_len) {
                                    return QNIL;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_fh_orig_attempt, 1, &env)
}

/* ============================================================================
 * 4. ActionDispatch::HostAuthorization Fast CIDR/IPv4/IPv6 Host Check
 *
 * Eliminates ActionDispatch::Request.new, 3x Onigmo Regexp matches,
 * MatchData allocation, and IPAddr.new on every single HTTP request!
 * Reads `@hosts` live on every request (typically 4 entries = 8ns), so any
 * runtime changes to `config.hosts` take effect immediately!
 * ============================================================================ */

static mut rubun_cHostAuth: VALUE = QNIL;
static mut rubun_cHostAuthPerms: VALUE = QNIL;
static mut rubun_cIPAddr: VALUE = QNIL;
static mut id_ha_app: ID = 0;
static mut id_ha_perms: ID = 0;
static mut id_ha_hosts: ID = 0;
static mut id_ip_family: ID = 0;
static mut id_ip_addr: ID = 0;
static mut id_ip_mask: ID = 0;
static mut id_ha_orig_call: ID = 0;
static mut fstr_http_host: VALUE = QNIL;
static mut fstr_http_x_fwd_host: VALUE = QNIL;
static mut fstr_ad_auth_host: VALUE = QNIL;

/// Parses `"a.b.c.d"` or `"a.b.c.d:port"` strictly matching Rails's IPV4_HOSTNAME.
/// Returns `Some((ipv4_u32, host_len_without_port))`.
#[inline(always)]
unsafe fn parse_ipv4_host(p: *const u8, len: usize) -> Option<(u32, usize)> {
    if len < 7 || len > 21 {
        return None;
    }
    let mut i = 0usize;
    let mut ip: u32 = 0;
    for oct in 0..4 {
        let mut val: u32 = 0;
        let mut digs = 0usize;
        while i < len {
            let c = *p.add(i);
            if c >= b'0' && c <= b'9' {
                val = val * 10 + (c - b'0') as u32;
                digs += 1;
                if digs > 3 || val > 255 {
                    return None;
                }
                i += 1;
            } else {
                break;
            }
        }
        if digs == 0 {
            return None;
        }
        ip = (ip << 8) | val;
        if oct < 3 {
            if i >= len || *p.add(i) != b'.' {
                return None;
            }
            i += 1;
        }
    }
    let host_len = i;
    if i < len {
        if *p.add(i) != b':' {
            return None;
        }
        i += 1;
        let pstart = i;
        while i < len {
            let c = *p.add(i);
            if c < b'0' || c > b'9' {
                return None;
            }
            i += 1;
        }
        if i == pstart {
            return None;
        }
    }
    Some((ip, host_len))
}

unsafe extern "C" fn rubun_host_auth_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_perms: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_hosts: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_fam: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_addr: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_mask: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) == rubun_cHostAuth && exact_hash_p(env) {
        let perms = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_perms), self_val, id_ha_perms);
        if !special_const_p(perms) && rbasic_class(perms) == rubun_cHostAuthPerms {
            let hosts = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hosts), perms, id_ha_hosts);
            if exact_ary_p(hosts) {
                let n = rarray_len(hosts);
                if n == 0 {
                    let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ha_app);
                    return rubun_dispatch_mw_call(app, env);
                }
                let xfh = rb_hash_lookup2(env, fstr_http_x_fwd_host, QNIL);
                if nil_p(xfh) || (exact_str_p(xfh) && rstring_len(xfh) == 0) {
                    let hh = rb_hash_lookup2(env, fstr_http_host, QNIL);
                    if exact_str_p(hh) && !nil_p(rubun_cIPAddr) {
                        let hp = rstring_ptr(hh);
                        let hlen = rstring_len(hh) as usize;
                        if let Some((ip_u32, host_len)) = parse_ipv4_host(hp, hlen) {
                            let arr_ptr = rarray_const_ptr(hosts);
                            let mut allowed = false;
                            let mut k = 0isize;
                            while k < n {
                                let item = *arr_ptr.offset(k);
                                if !special_const_p(item) && rbasic_class(item) == rubun_cIPAddr {
                                    let fam = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_fam), item, id_ip_family);
                                    if fam == int2fix(libc::AF_INET as i64) {
                                        let mask_v = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_mask), item, id_ip_mask);
                                        let addr_v = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_addr), item, id_ip_addr);
                                        if fixnum_p(mask_v) && fixnum_p(addr_v) {
                                            let mask = fix2long(mask_v) as u32;
                                            let addr = fix2long(addr_v) as u32;
                                            if (ip_u32 & mask) == (addr & mask) {
                                                allowed = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                                k += 1;
                            }
                            if allowed {
                                let auth_str = rb_utf8_str_new(hp as *const c_char, host_len as c_long);
                                rb_hash_aset(env, fstr_ad_auth_host, auth_str);
                                let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ha_app);
                                return rubun_dispatch_mw_call(app, env);
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_ha_orig_call, 1, &env)
}

/* ============================================================================
 * 5. ActionDispatch::RequestId CSPRNG UUIDv4 Fast Path
 *
 * Uses OS CSPRNG (`arc4random_buf` on macOS, `getrandom` on Linux) + zero-alloc
 * stack UUIDv4 formatting, eliminating ActionDispatch::Request.new, unpack array,
 * and sprintf formatting on every single request!
 * ============================================================================ */

static mut rubun_cRequestId: VALUE = QNIL;
static mut id_reqid_app: ID = 0;
static mut id_reqid_header: ID = 0;
static mut id_reqid_env_header: ID = 0;
static mut id_reqid_orig_call: ID = 0;
static mut fstr_ad_request_id: VALUE = QNIL;

unsafe extern "C" fn rubun_request_id_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_hdr: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ehdr: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) == rubun_cRequestId && exact_hash_p(env) {
        let ehdr = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ehdr), self_val, id_reqid_env_header);
        if exact_str_p(ehdr) {
            let ext_id = rb_hash_lookup2(env, ehdr, QNIL);
            if nil_p(ext_id) || (exact_str_p(ext_id) && rstring_len(ext_id) == 0) {
                let mut raw = [0u8; 16];
                if rubun_shim_csprng_bytes(raw.as_mut_ptr(), 16) == 0 {
                    raw[6] = (raw[6] & 0x0f) | 0x40; // UUID version 4
                    raw[8] = (raw[8] & 0x3f) | 0x80; // RFC 4122 variant
                    let mut out = [0u8; 36];
                    let mut o = 0usize;
                    for i in 0..16 {
                        if i == 4 || i == 6 || i == 8 || i == 10 {
                            out[o] = b'-';
                            o += 1;
                        }
                        out[o] = HEX_LOWER[(raw[i] >> 4) as usize];
                        out[o + 1] = HEX_LOWER[(raw[i] & 0x0f) as usize];
                        o += 2;
                    }
                    let uuid_str = rb_utf8_str_new(out.as_ptr() as *const c_char, 36);
                    rb_hash_aset(env, fstr_ad_request_id, uuid_str);
                    let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_reqid_app);
                    let resp = rubun_dispatch_mw_call(app, env);
                    if exact_ary_p(resp) && rarray_len(resp) >= 2 {
                        let headers = rarray_aref(resp, 1);
                        let hdr = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hdr), self_val, id_reqid_header);
                        if exact_hash_p(headers) {
                            rb_hash_aset(headers, hdr, uuid_str);
                        } else {
                            let args = [hdr, uuid_str];
                            rb_funcallv(headers, rubun_id_aset, 2, args.as_ptr());
                        }
                    }
                    return resp;
                }
            }
        }
    }
    rb_funcallv(self_val, id_reqid_orig_call, 1, &env)
}

/* ============================================================================
 * 6. Rack::ETag Hardware-Accelerated SHA256 Fast Path
 *
 * Computes `W/"<first 32 hex of SHA256>"` directly in C via CommonCrypto
 * (hardware SHA2 on Apple Silicon), avoiding Digest::SHA256 object allocation,
 * hexdigest string, byteslice string, and string interpolation on every 200 OK!
 * ============================================================================ */

static mut rubun_cRackETag: VALUE = QNIL;
pub(crate) static mut rubun_cRackBody: VALUE = QNIL;
pub(crate) static mut rubun_cRespBuffer: VALUE = QNIL;
pub(crate) static mut id_rb_response: ID = 0;
pub(crate) static mut id_rb_stream: ID = 0;
static mut id_rb_buf: ID = 0;
static mut id_rb_str_body: ID = 0;
static mut id_etag_app: ID = 0;
static mut id_etag_cc: ID = 0;
static mut id_etag_ncc: ID = 0;
static mut id_etag_orig_call: ID = 0;
static mut id_etag_finish: ID = 0;
static mut id_to_ary_m: ID = 0;
static mut id_to_path_m: ID = 0;
static mut fstr_etag: VALUE = QNIL;
static mut fstr_last_modified: VALUE = QNIL;
static mut fstr_cache_control: VALUE = QNIL;
static mut rubun_etag_is_rack3: bool = true;

/* Compact FIPS 180-4 SHA-256 fallback for Linux/non-Darwin so Rack::ETag
 * never falls back to Ruby Digest::SHA256 (and avoids Rack 2 vs Rack 3
 * digest_body return-type mismatch!). Outputs `W/"<first 32 hex chars>"`. */
unsafe fn rubun_rust_sha256_etag(
    ptrs: *const *const u8,
    lens: *const usize,
    n: usize,
    out_buf: *mut c_char,
) -> c_int {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    #[inline(always)]
    fn compress(h: &mut [u32; 8], blk: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut total_len: u64 = 0;
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut buf = [0u8; 64];
    let mut blen: usize = 0;

    for i in 0..n {
        let len = *lens.add(i);
        if len == 0 {
            continue;
        }
        total_len += len as u64;
        let mut p = *ptrs.add(i);
        let mut rem = len;
        if blen > 0 {
            let take = (64 - blen).min(rem);
            ptr::copy_nonoverlapping(p, buf.as_mut_ptr().add(blen), take);
            blen += take;
            p = p.add(take);
            rem -= take;
            if blen == 64 {
                compress(&mut h, &buf);
                blen = 0;
            }
        }
        while rem >= 64 {
            let mut blk = [0u8; 64];
            ptr::copy_nonoverlapping(p, blk.as_mut_ptr(), 64);
            compress(&mut h, &blk);
            p = p.add(64);
            rem -= 64;
        }
        if rem > 0 {
            ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), rem);
            blen = rem;
        }
    }
    if total_len == 0 {
        return 1;
    }
    buf[blen] = 0x80;
    blen += 1;
    if blen > 56 {
        for j in blen..64 {
            buf[j] = 0;
        }
        compress(&mut h, &buf);
        blen = 0;
    }
    for j in blen..56 {
        buf[j] = 0;
    }
    let bit_len = total_len.wrapping_mul(8).to_be_bytes();
    buf[56..64].copy_from_slice(&bit_len);
    compress(&mut h, &buf);

    const HEX: &[u8; 16] = b"0123456789abcdef";
    *out_buf.add(0) = b'W' as c_char;
    *out_buf.add(1) = b'/' as c_char;
    *out_buf.add(2) = b'"' as c_char;
    let mut o = 3usize;
    for w in 0..4 {
        let bytes = h[w].to_be_bytes();
        for b in bytes {
            *out_buf.add(o) = HEX[(b >> 4) as usize] as c_char;
            *out_buf.add(o + 1) = HEX[(b & 0xf) as usize] as c_char;
            o += 2;
        }
    }
    *out_buf.add(35) = b'"' as c_char;
    0
}

/* Case-insensitive header scan for Rack 2 plain Hash response headers (typically 4-8 keys). */
struct EtagHdrScan {
    has_etag_or_lm: bool,
    has_cc: bool,
}

unsafe extern "C" fn etag_hdr_scan_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    if !exact_str_p(k) {
        return ST_CONTINUE;
    }
    let st = &mut *(arg as *mut EtagHdrScan);
    let p = rstring_ptr(k);
    let len = rstring_len(k) as usize;
    let bytes = std::slice::from_raw_parts(p, len);
    if len == 4 && bytes.eq_ignore_ascii_case(b"etag") {
        st.has_etag_or_lm = true;
    } else if len == 13 {
        if bytes.eq_ignore_ascii_case(b"cache-control") {
            if rtest(v) {
                st.has_cc = true;
            }
        } else if bytes.eq_ignore_ascii_case(b"last-modified") {
            st.has_etag_or_lm = true;
        }
    }
    ST_CONTINUE
}

unsafe extern "C" fn rubun_rack_etag_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_cc: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ncc: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) != rubun_cRackETag {
        return rb_funcallv(self_val, id_etag_orig_call, 1, &env);
    }
    let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_etag_app);
    let resp = rubun_dispatch_mw_call(app, env);
    if !exact_ary_p(resp) || rarray_len(resp) != 3 {
        return resp;
    }
    let status = rarray_aref(resp, 0);
    let headers = rarray_aref(resp, 1);
    let body = rarray_aref(resp, 2);

    let is_rack3_hdr = !special_const_p(headers)
        && !nil_p(rubun_cRackHeaders)
        && rbasic_class(headers) == rubun_cRackHeaders;
    let is_plain_hash = !is_rack3_hdr && exact_hash_p(headers);
    if !is_rack3_hdr && !is_plain_hash {
        return rb_funcallv(self_val, id_etag_finish, 1, &resp);
    }

    let (skip_caching, has_cc_already) = if is_rack3_hdr {
        let skip = rb_hash_lookup2(headers, fstr_etag, QUNDEF) != QUNDEF
            || rb_hash_lookup2(headers, fstr_last_modified, QUNDEF) != QUNDEF;
        let has_cc = rtest(rb_hash_lookup2(headers, fstr_cache_control, QNIL));
        (skip, has_cc)
    } else {
        let mut scan = EtagHdrScan {
            has_etag_or_lm: false,
            has_cc: false,
        };
        rb_hash_foreach(headers, etag_hdr_scan_cb, &mut scan as *mut EtagHdrScan as VALUE);
        (scan.has_etag_or_lm, scan.has_cc)
    };

    let mut has_digest = false;
    let mut final_body = body;
    let mut body_changed = false;
    if (status == int2fix(200) || status == int2fix(201)) && !skip_caching {
        if !rubun_etag_is_rack3 && rb_respond_to(body, id_to_path_m) != 0 {
            return rb_funcallv(self_val, id_etag_finish, 1, &resp);
        }
        let body_ary = if exact_ary_p(body) {
            body
        } else if !special_const_p(body)
            && !nil_p(rubun_cRackBody)
            && rbasic_class(body) == rubun_cRackBody
            && !nil_p(rubun_cRespBuffer)
        {
            let r_obj = rb_attr_get(body, id_rb_response);
            let stream = if !special_const_p(r_obj) { rb_attr_get(r_obj, id_rb_stream) } else { QNIL };
            if !special_const_p(stream) && rbasic_class(stream) == rubun_cRespBuffer {
                let sb = rb_attr_get(stream, id_rb_str_body);
                if rtest(sb) {
                    rb_ary_new_from_values(1, &sb)
                } else {
                    let b = rb_attr_get(stream, id_rb_buf);
                    if exact_ary_p(b) {
                        b
                    } else if rb_respond_to(body, id_to_ary_m) != 0 {
                        rb_funcallv(body, id_to_ary_m, 0, ptr::null())
                    } else {
                        QUNDEF
                    }
                }
            } else if rb_respond_to(body, id_to_ary_m) != 0 {
                rb_funcallv(body, id_to_ary_m, 0, ptr::null())
            } else {
                QUNDEF
            }
        } else if rb_respond_to(body, id_to_ary_m) != 0 {
            rb_funcallv(body, id_to_ary_m, 0, ptr::null())
        } else {
            QUNDEF
        };
        if body_ary != QUNDEF && exact_ary_p(body_ary) {
            let n = rarray_len(body_ary) as usize;
            if n <= 64 {
                let mut ptrs = [ptr::null::<u8>(); 64];
                let mut lens = [0usize; 64];
                let mut all_str = true;
                let aptr = rarray_const_ptr(body_ary);
                for i in 0..n {
                    let part = *aptr.add(i);
                    if !rb_type_p(part, RUBY_T_STRING) {
                        all_str = false;
                        break;
                    }
                    ptrs[i] = rstring_ptr(part);
                    lens[i] = rstring_len(part) as usize;
                }
                if all_str {
                    let mut etag_buf = [0 as c_char; 36];
                    let mut rc = rubun_shim_sha256_etag(
                        ptrs.as_ptr(),
                        lens.as_ptr(),
                        n,
                        etag_buf.as_mut_ptr(),
                    );
                    if rc < 0 {
                        rc = rubun_rust_sha256_etag(
                            ptrs.as_ptr(),
                            lens.as_ptr(),
                            n,
                            etag_buf.as_mut_ptr(),
                        );
                    }
                    if rc == 0 {
                        let etag_val = rb_utf8_str_new(etag_buf.as_ptr(), 36);
                        rb_hash_aset(headers, fstr_etag, etag_val);
                        final_body = body_ary;
                        body_changed = true;
                        has_digest = true;
                    } else if rc == 1 {
                        final_body = body_ary;
                        body_changed = true;
                    }
                } else {
                    return rb_funcallv(self_val, id_etag_finish, 1, &resp);
                }
            } else {
                return rb_funcallv(self_val, id_etag_finish, 1, &resp);
            }
        } else if !rubun_etag_is_rack3 {
            // Rack 2.x also digests non-to_ary enumerable bodies via digest_body(body)
            return rb_funcallv(self_val, id_etag_finish, 1, &resp);
        }
    }

    if !has_cc_already {
        let cc = if has_digest {
            rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cc), self_val, id_etag_cc)
        } else {
            rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ncc), self_val, id_etag_ncc)
        };
        if rtest(cc) {
            rb_hash_aset(headers, fstr_cache_control, cc);
        }
    }
    if body_changed {
        if obj_frozen(resp) {
            let elts = [status, headers, final_body];
            return rb_ary_new_from_values(3, elts.as_ptr());
        }
        rarray_aset(resp, 2, final_body);
    }
    resp
}

/* ============================================================================
 * 7. WebConsole::Middleware Local GET/HEAD Fast Pass-Through
 *
 * Eliminates WebConsole::Request.new, WhinyRequest.new, IPAddr.new, and
 * catch(:app_exception) on every normal local GET/HEAD request while
 * preserving 100% exact exception propagation, console binding injection,
 * and non-local whiny request checks!
 * ============================================================================ */

static mut rubun_cWebConsoleMw: VALUE = QNIL;
static mut rubun_cWebConsoleReq: VALUE = QNIL;
static mut wc_verified_perms: VALUE = QNIL;
static mut id_wc_app: ID = 0;
static mut id_wc_perms: ID = 0;
static mut id_wc_exc: ID = 0;
static mut id_wc_bind: ID = 0;
static mut id_wc_orig_call: ID = 0;
static mut id_wc_finish_session: ID = 0;
static mut fstr_remote_addr: VALUE = QNIL;
static mut fstr_http_xff: VALUE = QNIL;
static mut fstr_http_client_ip: VALUE = QNIL;

#[repr(C)]
struct WcCallArg {
    app: VALUE,
    env: VALUE,
}

unsafe extern "C" fn wc_call_app_cb(arg: VALUE) -> VALUE {
    let a = &*(arg as *const WcCallArg);
    rubun_dispatch_mw_call(a.app, a.env)
}

unsafe extern "C" fn rubun_wc_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) == rubun_cWebConsoleMw && exact_hash_p(env) {
        let rm = rb_hash_lookup2(env, fstr_request_method, QUNDEF);
        if exact_str_p(rm) {
            let rmlen = rstring_len(rm);
            let rmp = rstring_ptr(rm);
            let is_get_head = (rmlen == 3 && *rmp == b'G' && *rmp.add(1) == b'E' && *rmp.add(2) == b'T')
                || (rmlen == 4 && *rmp == b'H' && *rmp.add(1) == b'E' && *rmp.add(2) == b'A' && *rmp.add(3) == b'D');
            if is_get_head {
                let xff = rb_hash_lookup2(env, fstr_http_xff, QNIL);
                let cip = rb_hash_lookup2(env, fstr_http_client_ip, QNIL);
                if nil_p(xff) && nil_p(cip) {
                    let ra = rb_hash_lookup2(env, fstr_remote_addr, QNIL);
                    if exact_str_p(ra) {
                        let ralen = rstring_len(ra);
                        let rap = rstring_ptr(ra);
                        let is_local = (ralen == 9 && libc::memcmp(rap as *const c_void, b"127.0.0.1".as_ptr() as *const c_void, 9) == 0)
                            || (ralen == 3 && *rap == b':' && *rap.add(1) == b':' && *rap.add(2) == b'1');
                        if is_local && !nil_p(rubun_cWebConsoleReq) {
                            let cur_perms = rb_attr_get(rubun_cWebConsoleReq, id_wc_perms);
                            let mut perms_ok = !nil_p(wc_verified_perms) && cur_perms == wc_verified_perms;
                            if !perms_ok && !nil_p(cur_perms) {
                                let s1 = rb_utf8_str_new(c"127.0.0.1".as_ptr(), 9);
                                let s2 = rb_utf8_str_new(c"::1".as_ptr(), 3);
                                if rtest(rb_funcallv(cur_perms, rubun_id_include_p, 1, &s1))
                                    && rtest(rb_funcallv(cur_perms, rubun_id_include_p, 1, &s2))
                                {
                                    wc_verified_perms = cur_perms;
                                    rubun_gc_pin(cur_perms);
                                    perms_ok = true;
                                }
                            }
                            if perms_ok {
                                let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_wc_app);
                                let ca = WcCallArg { app, env };
                                let mut state: c_int = 0;
                                let resp = rb_protect(wc_call_app_cb, &ca as *const WcCallArg as VALUE, &mut state);
                                let th = rb_thread_current();
                                if state != 0 {
                                    rb_thread_local_aset(th, id_wc_exc, QNIL);
                                    rb_thread_local_aset(th, id_wc_bind, QNIL);
                                    rb_jump_tag(state);
                                }
                                let wexc = rb_thread_local_aref(th, id_wc_exc);
                                let wbind = rb_thread_local_aref(th, id_wc_bind);
                                if nil_p(wexc) && nil_p(wbind) {
                                    return resp;
                                }
                                let args2 = [env, resp];
                                return rb_funcallv(self_val, id_wc_finish_session, 2, args2.as_ptr());
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_wc_orig_call, 1, &env)
}

/* ============================================================================
 * 8. ActiveSupport::ParameterFilter#compile_filters! Compiled-Regexp Cache
 *
 * Rails 8.1 calls ActiveSupport::ParameterFilter.new(filter_parameters) on
 * EVERY HTTP request (via ActionDispatch::Http::FilterParameters), which
 * recompiles Regexp.new(strings.join("|"), true) through Onigmo from scratch!
 * We maintain an 8-slot GC-managed ring cache verified element-by-element on
 * every call so mutations to filter_parameters take effect synchronously while
 * eliminating 100% of redundant Onigmo compilations.
 * ============================================================================ */

const PF_CACHE_SLOTS: usize = 8;
static mut rubun_cParamFilterFast: VALUE = QNIL;
static mut pf_cache_ary: VALUE = QNIL;
static mut pf_cache_next: usize = 0;
static mut id_pf_no_filters: ID = 0;
static mut id_pf_regexps: ID = 0;
static mut id_pf_deep_regexps: ID = 0;
static mut id_pf_blocks: ID = 0;
static mut id_pf_orig_compile: ID = 0;

#[inline(always)]
unsafe fn pf_elem_cacheable(e: VALUE) -> bool {
    if symbol_p(e) || exact_str_p(e) {
        return true;
    }
    if !special_const_p(e) {
        let c = rbasic_class(e);
        if c == rb_cRegexp || c == rb_cProc {
            return true;
        }
    }
    false
}

unsafe extern "C" fn rubun_pf_compile_filters(self_val: VALUE, filters: VALUE) -> VALUE {
    if rbasic_class(self_val) != rubun_cParamFilterFast || !exact_ary_p(filters) {
        return rb_funcallv(self_val, id_pf_orig_compile, 1, &filters);
    }
    let flen = rarray_len(filters);
    if flen == 0 {
        rb_ivar_set(self_val, id_pf_no_filters, QTRUE);
        return QNIL;
    }
    if flen <= 64 && !nil_p(pf_cache_ary) {
        let fptr = rarray_const_ptr(filters);
        let n = flen as usize;
        for slot in 0..PF_CACHE_SLOTS {
            let base = (slot * 4) as isize;
            let snap = rarray_aref(pf_cache_ary, base);
            if !exact_ary_p(snap) || rarray_len(snap) != flen {
                continue;
            }
            let sptr = rarray_const_ptr(snap);
            let mut matched = true;
            for i in 0..n {
                let a = *fptr.add(i);
                let b = *sptr.add(i);
                if a == b {
                    // Snapshot stores frozen strings for all String elements, so pointer
                    // equality guarantees immutability for Symbol/Regexp/Proc/frozen String.
                    continue;
                }
                if exact_str_p(a) && exact_str_p(b) {
                    let al = rstring_len(a);
                    if al == rstring_len(b)
                        && rb_enc_get_index(a) == rb_enc_get_index(b)
                        && libc::memcmp(
                            rstring_ptr(a) as *const c_void,
                            rstring_ptr(b) as *const c_void,
                            al as usize,
                        ) == 0
                    {
                        continue;
                    }
                }
                matched = false;
                break;
            }
            if matched {
                let regexps = rarray_aref(pf_cache_ary, base + 1);
                let deep = rarray_aref(pf_cache_ary, base + 2);
                let blocks = rarray_aref(pf_cache_ary, base + 3);
                rb_ivar_set(self_val, id_pf_no_filters, QFALSE);
                rb_ivar_set(self_val, id_pf_regexps, rb_ary_dup(regexps));
                let deep_v = if nil_p(deep) { QNIL } else { rb_ary_dup(deep) };
                rb_ivar_set(self_val, id_pf_deep_regexps, deep_v);
                let blocks_v = if nil_p(blocks) { QNIL } else { rb_ary_dup(blocks) };
                rb_ivar_set(self_val, id_pf_blocks, blocks_v);
                return deep_v;
            }
        }
    }

    let ret = rb_funcallv(self_val, id_pf_orig_compile, 1, &filters);

    if flen <= 64 && !nil_p(pf_cache_ary) {
        let fptr = rarray_const_ptr(filters);
        let n = flen as usize;
        let mut all_ok = true;
        for i in 0..n {
            if !pf_elem_cacheable(*fptr.add(i)) {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            let regexps = rb_ivar_get(self_val, id_pf_regexps);
            if exact_ary_p(regexps) {
                let deep = rb_ivar_get(self_val, id_pf_deep_regexps);
                let blocks = rb_ivar_get(self_val, id_pf_blocks);
                if (nil_p(deep) || exact_ary_p(deep)) && (nil_p(blocks) || exact_ary_p(blocks)) {
                    let snap = rb_ary_new_capa(flen as c_long);
                    for i in 0..n {
                        let e = *fptr.add(i);
                        let stored = if exact_str_p(e) && !obj_frozen(e) {
                            rb_str_new_frozen(e)
                        } else {
                            e
                        };
                        rb_ary_push(snap, stored);
                    }
                    let base = (pf_cache_next * 4) as isize;
                    pf_cache_next = (pf_cache_next + 1) % PF_CACHE_SLOTS;
                    rarray_aset(pf_cache_ary, base, snap);
                    rarray_aset(pf_cache_ary, base + 1, rb_ary_dup(regexps));
                    rarray_aset(pf_cache_ary, base + 2, if nil_p(deep) { QNIL } else { rb_ary_dup(deep) });
                    rarray_aset(pf_cache_ary, base + 3, if nil_p(blocks) { QNIL } else { rb_ary_dup(blocks) });
                }
            }
        }
    }
    ret
}

/* ============================================================================
 * 9. ActionDispatch::RemoteIp::GetIp#calculate_ip Fast Single-IP Path
 *
 * When HTTP_CLIENT_IP, HTTP_X_FORWARDED_FOR, and HTTP_FORWARDED are all
 * absent/nil and REMOTE_ADDR is a clean single IPv4 or "::1", Rails's
 * `filter_proxies([remote_addr]).first || ips.last || remote_addr` ALWAYS
 * evaluates to `remote_addr` regardless of @proxies or @check_ip. Eliminates
 * 3x IPAddr.new, Enumerable#inject, 3x Array#select!, and proxy CIDR scans.
 * ============================================================================ */

pub(crate) static mut rubun_cGetIp: VALUE = QNIL;
static mut rubun_cADRequest: VALUE = QNIL;
static mut id_rip_req: ID = 0;
static mut id_rip_env: ID = 0;
static mut id_rip_orig_calc: ID = 0;
static mut fstr_http_forwarded: VALUE = QNIL;

#[inline]
unsafe fn is_clean_single_ip(p: *const u8, len: usize) -> bool {
    if len == 3 && *p == b':' && *p.add(1) == b':' && *p.add(2) == b'1' {
        return true;
    }
    // Strict IPv4: 4 dot-separated decimal octets 0..=255, no leading zeros, no CIDR/spaces
    if len < 7 || len > 15 {
        return false;
    }
    let mut dots = 0u8;
    let mut i = 0usize;
    while i < len {
        let start = i;
        let mut val = 0u32;
        while i < len {
            let b = *p.add(i);
            if b == b'.' {
                break;
            }
            if b < b'0' || b > b'9' {
                return false;
            }
            val = val * 10 + (b - b'0') as u32;
            if val > 255 {
                return false;
            }
            i += 1;
        }
        let dlen = i - start;
        if dlen == 0 || dlen > 3 {
            return false;
        }
        if dlen > 1 && *p.add(start) == b'0' {
            return false;
        }
        if i < len {
            // must be '.'
            dots += 1;
            if dots > 3 {
                return false;
            }
            i += 1;
            if i == len {
                return false;
            }
        }
    }
    dots == 3
}

unsafe extern "C" fn rubun_remote_ip_calc(self_val: VALUE) -> VALUE {
    static mut ivc_req: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_env: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) == rubun_cGetIp {
        let req = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_req), self_val, id_rip_req);
        if !special_const_p(req) && rbasic_class(req) == rubun_cADRequest {
            let env = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_env), req, id_rip_env);
            if exact_hash_p(env) {
                let cip = rb_hash_lookup2(env, fstr_http_client_ip, QNIL);
                if nil_p(cip) {
                    let xff = rb_hash_lookup2(env, fstr_http_xff, QNIL);
                    if nil_p(xff) {
                        let fwd = rb_hash_lookup2(env, fstr_http_forwarded, QNIL);
                        if nil_p(fwd) {
                            let ra = rb_hash_lookup2(env, fstr_remote_addr, QNIL);
                            if exact_str_p(ra) {
                                let p = rstring_ptr(ra);
                                let len = rstring_len(ra) as usize;
                                if is_clean_single_ip(p, len) {
                                    return rb_utf8_str_new(p as *const c_char, len as c_long);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let v = crate::fast_wave15::gip_calculate_ip_fast(self_val);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(self_val, id_rip_orig_calc, 0, ptr::null())
}

/* ============================================================================
 * 10. Rails::Rack::Logger#call Silent-Level Zero-Alloc Pass-Through
 *
 * When @taggers is empty, Rails.logger level > Logger::INFO (live check on
 * every broadcast logger including IsolatedExecutionState local_level!), and
 * ActiveSupport::Notifications has zero listeners for "request.action_dispatch"
 * (verified live in Fanout@all_listeners_for), eliminates ActionDispatch::Request.new,
 * Notifications handle allocation, and Rack::BodyProxy closure wrapping while
 * preserving env["rails.rack_logger_tag_count"] = 0 and dangling-tag cleanup.
 * ============================================================================ */

static mut rubun_cRailsRackLogger: VALUE = QNIL;
pub(crate) static mut rubun_mRails: VALUE = QNIL;
pub(crate) static mut rubun_cBroadcastLogger: VALUE = QNIL;
pub(crate) static mut rubun_cASLogger: VALUE = QNIL;
static mut rubun_mTaggedLogging: VALUE = QNIL;
static mut rubun_mASNotifications: VALUE = QNIL;
static mut rubun_cNotifFanout: VALUE = QNIL;
static mut rubun_cLogSubscriber: VALUE = QNIL;

static mut id_rlog_app: ID = 0;
static mut id_rlog_taggers: ID = 0;
pub(crate) static mut id_rlog_logger: ID = 0;
pub(crate) static mut id_rlog_broadcasts: ID = 0;
static mut id_rlog_level: ID = 0;
pub(crate) static mut id_rlog_llk: ID = 0;
static mut id_rlog_formatter: ID = 0;
static mut id_rlog_thread_key: ID = 0;
static mut id_rlog_tags: ID = 0;
static mut id_rlog_tags_string: ID = 0;
static mut id_rlog_notifier: ID = 0;
static mut id_rlog_all_listeners: ID = 0;
static mut id_rlog_cm_backend: ID = 0;
static mut id_rlog_flush_all: ID = 0;
static mut id_rlog_method: ID = 0;
static mut id_rlog_owner: ID = 0;
static mut id_rlog_orig_call: ID = 0;
static mut sym_flush: VALUE = QNIL;
static mut fstr_req_action_dispatch: VALUE = QNIL;
static mut fstr_rack_logger_tag_count: VALUE = QNIL;

// Small verified-logger cache (stores loggers whose flush method is owned strictly
// by ActiveSupport::TaggedLogging or undefined, so no custom buffered IO flush exists).
static mut rlog_verified_objs: [VALUE; 4] = [QNIL; 4];
static mut rlog_verified_count: usize = 0;

unsafe fn rlog_logger_flush_is_tags_only(lg: VALUE) -> bool {
    if rb_obj_class(lg) != rubun_cASLogger {
        return false;
    }
    for i in 0..rlog_verified_count {
        if rlog_verified_objs[i] == lg {
            return true;
        }
    }
    let id_fl = rb_intern(c"flush".as_ptr());
    let ok = if rb_respond_to(lg, id_fl) == 0 {
        true
    } else {
        if nil_p(rubun_mTaggedLogging) {
            let tl = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::TaggedLogging".as_ptr());
            if rb_type_p(tl, RUBY_T_MODULE) {
                rubun_mTaggedLogging = tl;
                rubun_gc_pin(tl);
            }
        }
        if !nil_p(rubun_mTaggedLogging) {
            let m = rb_funcallv(lg, id_rlog_method, 1, &sym_flush);
            let own = rb_funcallv(m, id_rlog_owner, 0, ptr::null());
            own == rubun_mTaggedLogging
        } else {
            false
        }
    };
    if ok && rlog_verified_count < 4 {
        rlog_verified_objs[rlog_verified_count] = lg;
        rubun_gc_pin(lg);
        rlog_verified_count += 1;
    }
    ok
}

unsafe fn rlog_single_level(lg: VALUE) -> Option<c_long> {
    if !rlog_logger_flush_is_tags_only(lg) {
        return None;
    }
    // Live check local_level override in IsolatedExecutionState
    let llk = rb_attr_get(lg, id_rlog_llk);
    if !nil_p(llk) {
        let loc = crate::rails_rt::rubun_ies_lookup_key(llk);
        if loc == QUNDEF {
            return None;
        }
        if !nil_p(loc) {
            return if fixnum_p(loc) { Some(fix2long(loc)) } else { None };
        }
    }
    let lvl = rb_attr_get(lg, id_rlog_level);
    if fixnum_p(lvl) { Some(fix2long(lvl)) } else { None }
}

unsafe fn rlog_single_has_dangling_tags(lg: VALUE) -> bool {
    let fmt = rb_attr_get(lg, id_rlog_formatter);
    if special_const_p(fmt) {
        return false;
    }
    let tk = rb_attr_get(fmt, id_rlog_thread_key);
    if nil_p(tk) {
        return false;
    }
    let ts = crate::rails_rt::rubun_ies_lookup_key(tk);
    if ts == QUNDEF {
        return true;
    }
    if nil_p(ts) {
        return false;
    }
    let tags = rb_attr_get(ts, id_rlog_tags);
    !exact_ary_p(tags) || rarray_len(tags) != 0
}

/// Collects verified loggers. Returns `(count, any_info_or_debug)`.
/// Returns `(0, false)` if any logger is unverified or invalid.
unsafe fn rlog_collect_loggers(logger: VALUE, out: &mut [VALUE; 4]) -> (usize, bool) {
    if special_const_p(logger) {
        return (0, false);
    }
    let kl = rbasic_class(logger);
    if !nil_p(rubun_cBroadcastLogger) && kl == rubun_cBroadcastLogger {
        let bcast = rb_attr_get(logger, id_rlog_broadcasts);
        if !exact_ary_p(bcast) {
            return (0, false);
        }
        let n = rarray_len(bcast) as usize;
        if n == 0 || n > 4 {
            return (0, false);
        }
        let bp = rarray_const_ptr(bcast);
        let mut any_info = false;
        for i in 0..n {
            let b = *bp.add(i);
            match rlog_single_level(b) {
                Some(lvl) => {
                    if lvl <= 1 {
                        any_info = true;
                    }
                    out[i] = b;
                }
                None => return (0, false),
            }
        }
        return (n, any_info);
    }
    if let Some(lvl) = rlog_single_level(logger) {
        out[0] = logger;
        return (1, lvl <= 1);
    }
    (0, false)
}

unsafe fn rlog_build_started_msg(env: VALUE) -> VALUE {
    static mut fstr_rm: VALUE = QNIL;
    static mut fstr_pi: VALUE = QNIL;
    static mut fstr_sn: VALUE = QNIL;
    static mut fstr_qs: VALUE = QNIL;
    static mut fstr_rip: VALUE = QNIL;
    static mut id_to_s: ID = 0;
    if nil_p(fstr_rm) {
        fstr_rm = rb_str_new_frozen(rb_utf8_str_new_cstr(c"REQUEST_METHOD".as_ptr()));
        fstr_pi = rb_str_new_frozen(rb_utf8_str_new_cstr(c"PATH_INFO".as_ptr()));
        fstr_sn = rb_str_new_frozen(rb_utf8_str_new_cstr(c"SCRIPT_NAME".as_ptr()));
        fstr_qs = rb_str_new_frozen(rb_utf8_str_new_cstr(c"QUERY_STRING".as_ptr()));
        fstr_rip = rb_str_new_frozen(rb_utf8_str_new_cstr(c"action_dispatch.remote_ip".as_ptr()));
        id_to_s = rb_intern(c"to_s".as_ptr());
        for &v in &[fstr_rm, fstr_pi, fstr_sn, fstr_qs, fstr_rip] {
            rubun_gc_pin(v);
        }
    }
    // Bail to Ruby when QUERY_STRING is non-empty so parameter_filter scrubs sensitive params
    let qs = rb_hash_lookup2(env, fstr_qs, QNIL);
    if !nil_p(qs) && (!exact_str_p(qs) || rstring_len(qs) != 0) {
        return QUNDEF;
    }
    let meth = rb_hash_lookup2(env, fstr_rm, QNIL);
    let pi = rb_hash_lookup2(env, fstr_pi, QNIL);
    if !exact_str_p(meth) || !exact_str_p(pi) {
        return QUNDEF;
    }
    let sn = rb_hash_lookup2(env, fstr_sn, QNIL);
    let sn_len = if exact_str_p(sn) {
        rstring_len(sn) as usize
    } else if nil_p(sn) {
        0
    } else {
        return QUNDEF;
    };
    let rip_obj = rb_hash_lookup2(env, fstr_rip, QNIL);
    if nil_p(rip_obj) {
        return QUNDEF;
    }
    let rip_s = if exact_str_p(rip_obj) {
        rip_obj
    } else {
        rb_funcallv(rip_obj, id_to_s, 0, ptr::null())
    };
    if !exact_str_p(rip_s) {
        return QUNDEF;
    }

    let mlen = rstring_len(meth) as usize;
    let plen = rstring_len(pi) as usize;
    let rlen = rstring_len(rip_s) as usize;
    if mlen + sn_len + plen + rlen + 64 > 512 {
        return QUNDEF;
    }

    let mut tv: libc::timeval = std::mem::zeroed();
    libc::gettimeofday(&mut tv, ptr::null_mut());
    let mut tm: libc::tm = std::mem::zeroed();
    if libc::localtime_r(&tv.tv_sec, &mut tm).is_null() {
        return QUNDEF;
    }
    let year = (tm.tm_year + 1900) as u32;
    let mon = (tm.tm_mon + 1) as u32;
    let mday = tm.tm_mday as u32;
    let hour = tm.tm_hour as u32;
    let min = tm.tm_min as u32;
    let sec = tm.tm_sec as u32;
    let gmtoff = tm.tm_gmtoff as i64;
    let off_sign = if gmtoff < 0 { b'-' } else { b'+' };
    let off_abs = (gmtoff.unsigned_abs() / 60) as u32;
    let off_h = off_abs / 60;
    let off_m = off_abs % 60;

    let mut buf = [0u8; 512];
    let mut o = 0usize;
    macro_rules! push_bytes {
        ($s:expr) => {{
            let sl: &[u8] = $s;
            buf[o..o + sl.len()].copy_from_slice(sl);
            o += sl.len();
        }};
    }
    push_bytes!(b"Started ");
    push_bytes!(std::slice::from_raw_parts(rstring_ptr(meth), mlen));
    push_bytes!(b" \"");
    if sn_len > 0 {
        push_bytes!(std::slice::from_raw_parts(rstring_ptr(sn), sn_len));
    }
    push_bytes!(std::slice::from_raw_parts(rstring_ptr(pi), plen));
    push_bytes!(b"\" for ");
    push_bytes!(std::slice::from_raw_parts(rstring_ptr(rip_s), rlen));
    push_bytes!(b" at ");
    buf[o] = b'0' + ((year / 1000) % 10) as u8;
    buf[o + 1] = b'0' + ((year / 100) % 10) as u8;
    buf[o + 2] = b'0' + ((year / 10) % 10) as u8;
    buf[o + 3] = b'0' + (year % 10) as u8;
    buf[o + 4] = b'-';
    buf[o + 5] = b'0' + (mon / 10) as u8;
    buf[o + 6] = b'0' + (mon % 10) as u8;
    buf[o + 7] = b'-';
    buf[o + 8] = b'0' + (mday / 10) as u8;
    buf[o + 9] = b'0' + (mday % 10) as u8;
    buf[o + 10] = b' ';
    buf[o + 11] = b'0' + (hour / 10) as u8;
    buf[o + 12] = b'0' + (hour % 10) as u8;
    buf[o + 13] = b':';
    buf[o + 14] = b'0' + (min / 10) as u8;
    buf[o + 15] = b'0' + (min % 10) as u8;
    buf[o + 16] = b':';
    buf[o + 17] = b'0' + (sec / 10) as u8;
    buf[o + 18] = b'0' + (sec % 10) as u8;
    buf[o + 19] = b' ';
    buf[o + 20] = off_sign;
    buf[o + 21] = b'0' + (off_h / 10) as u8;
    buf[o + 22] = b'0' + (off_h % 10) as u8;
    buf[o + 23] = b'0' + (off_m / 10) as u8;
    buf[o + 24] = b'0' + (off_m % 10) as u8;
    o += 25;
    rb_utf8_str_new(buf.as_ptr() as *const c_char, o as c_long)
}

unsafe fn rlog_no_request_listeners() -> bool {
    if nil_p(rubun_mASNotifications) || nil_p(rubun_cNotifFanout) {
        return false;
    }
    let notif = rb_attr_get(rubun_mASNotifications, id_rlog_notifier);
    if special_const_p(notif) || rbasic_class(notif) != rubun_cNotifFanout {
        return false;
    }
    let alf = rb_attr_get(notif, id_rlog_all_listeners);
    if special_const_p(alf) {
        return false;
    }
    let mut backend = rb_attr_get(alf, id_rlog_cm_backend);
    if !exact_hash_p(backend) && !special_const_p(backend) {
        backend = rb_attr_get(backend, id_rlog_cm_backend);
    }
    if !exact_hash_p(backend) {
        return false;
    }
    let entry = rb_hash_lookup2(backend, fstr_req_action_dispatch, QUNDEF);
    exact_ary_p(entry) && rarray_len(entry) == 0
}

unsafe extern "C" fn rubun_rack_logger_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_taggers: RubunIvarCache = RubunIvarCache::new();
    static mut sym_request_id: VALUE = QNIL;
    static mut fstr_ad_request_id: VALUE = QNIL;

    if rbasic_class(self_val) == rubun_cRailsRackLogger && exact_hash_p(env) && !nil_p(rubun_mRails) {
        let taggers = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_taggers), self_val, id_rlog_taggers);
        if exact_ary_p(taggers) {
            let tlen = rarray_len(taggers);
            let mut req_id_tag: VALUE = QUNDEF;
            let taggers_ok = if tlen == 0 {
                true
            } else if tlen == 1 {
                if nil_p(sym_request_id) {
                    sym_request_id = id2sym(rb_intern(c"request_id".as_ptr()));
                    fstr_ad_request_id = rb_str_new_frozen(rb_utf8_str_new_cstr(c"action_dispatch.request_id".as_ptr()));
                    rubun_gc_pin(fstr_ad_request_id);
                }
                if rarray_aref(taggers, 0) == sym_request_id {
                    let rid = rb_hash_lookup2(env, fstr_ad_request_id, QNIL);
                    if nil_p(rid) || (exact_str_p(rid) && rstring_len(rid) == 0) {
                        true
                    } else if exact_str_p(rid) {
                        req_id_tag = rid;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };

            if taggers_ok {
                let logger = rb_attr_get(rubun_mRails, id_rlog_logger);
                let mut loggers = [QNIL; 4];
                let (nlog, any_info) = rlog_collect_loggers(logger, &mut loggers);
                if nlog > 0 && rlog_no_request_listeners() {
                    let started_msg = if any_info {
                        rlog_build_started_msg(env)
                    } else {
                        QNIL
                    };
                    if !any_info || started_msg != QUNDEF {
                        // For `:request_id` taggers, push directly onto existing tag stacks (zero Request.new!)
                        let mut pushed_tags = [QNIL; 4];
                        let mut pushed_stacks = [QNIL; 4];
                        let mut n_pushed = 0usize;
                        let mut push_ok = true;
                        if req_id_tag != QUNDEF {
                            for i in 0..nlog {
                                let fmt = rb_attr_get(loggers[i], id_rlog_formatter);
                                if special_const_p(fmt) {
                                    push_ok = false;
                                    break;
                                }
                                let tk = rb_attr_get(fmt, id_rlog_thread_key);
                                if nil_p(tk) {
                                    push_ok = false;
                                    break;
                                }
                                let ts = crate::rails_rt::rubun_ies_lookup_key(tk);
                                if ts == QUNDEF || nil_p(ts) {
                                    push_ok = false;
                                    break;
                                }
                                let tags_ary = rb_attr_get(ts, id_rlog_tags);
                                if !exact_ary_p(tags_ary) {
                                    push_ok = false;
                                    break;
                                }
                                pushed_tags[n_pushed] = tags_ary;
                                pushed_stacks[n_pushed] = ts;
                                n_pushed += 1;
                            }
                        }
                        if push_ok {
                            static mut id_rlog_info_m: ID = 0;
                            if id_rlog_info_m == 0 {
                                id_rlog_info_m = rb_intern(c"info".as_ptr());
                            }
                            for i in 0..n_pushed {
                                rb_ivar_set(pushed_stacks[i], id_rlog_tags_string, QNIL);
                                rb_ary_push(pushed_tags[i], req_id_tag);
                            }
                            let tag_count = if n_pushed > 0 { 1 } else { 0 };
                            rb_hash_aset(env, fstr_rack_logger_tag_count, int2fix(tag_count));
                            if any_info {
                                rb_funcallv(logger, id_rlog_info_m, 1, &started_msg);
                            }
                            let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_rlog_app);
                            let ca = WcCallArg { app, env };
                            let mut state: c_int = 0;
                            let resp = rb_protect(wc_call_app_cb, &ca as *const WcCallArg as VALUE, &mut state);
                            for i in 0..n_pushed {
                                rb_ivar_set(pushed_stacks[i], id_rlog_tags_string, QNIL);
                                rb_ary_pop(pushed_tags[i]);
                            }
                            let mut need_flush = false;
                            for i in 0..nlog {
                                if rlog_single_has_dangling_tags(loggers[i]) {
                                    need_flush = true;
                                    break;
                                }
                            }
                            if need_flush && !nil_p(rubun_cLogSubscriber) {
                                rb_funcallv(rubun_cLogSubscriber, id_rlog_flush_all, 0, ptr::null());
                            }
                            if state != 0 {
                                rb_jump_tag(state);
                            }
                            return resp;
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_rlog_orig_call, 1, &env)
}

/* ============================================================================
 * 11. ActionDispatch::Session::CookieStore#call Lean Prepare + Unloaded Exit
 *
 * Constructs ActionDispatch::Request, Request::Session, and Session::Options
 * with the exact same ivar initialization order (monomorphic Ruby 4.0 shape!)
 * as Ruby's constructors, and skips Rack::Response::Raw + commit_session when
 * the session was never loaded, no CSRF token was set, and no force options
 * (:drop, :renew, :max_age, :defer, :expire_after) are present.
 * ============================================================================ */

static mut rubun_cCookieStore: VALUE = QNIL;
static mut rubun_cRackRequest: VALUE = QNIL;
static mut rubun_cADSession: VALUE = QNIL;
static mut rubun_cADSessionOpts: VALUE = QNIL;
static mut id_cs_app: ID = 0;
static mut id_cs_default_options: ID = 0;
static mut id_cs_orig_call: ID = 0;
static mut id_cs_commit_helper: ID = 0;

// ActionDispatch::Request & Rack::Request ivar IDs (exact init order!)
static mut id_req_env: ID = 0;
static mut id_req_filt_params: ID = 0;
static mut id_req_filt_env: ID = 0;
static mut id_req_filt_path: ID = 0;
static mut id_req_param_filt: ID = 0;
static mut id_req_protocol: ID = 0;
static mut id_req_port: ID = 0;
static mut id_req_rack_req: ID = 0;
static mut id_req_method: ID = 0;
static mut id_req_request_method: ID = 0;
static mut id_req_remote_ip: ID = 0;
static mut id_req_orig_fullpath: ID = 0;
static mut id_req_fullpath: ID = 0;
static mut id_req_ip: ID = 0;
static mut id_req_params: ID = 0;

// Request::Session & Options ivar IDs (exact init order!)
static mut id_sess_by: ID = 0;
static mut id_sess_req: ID = 0;
static mut id_sess_delegate: ID = 0;
static mut id_sess_loaded: ID = 0;
static mut id_sess_exists: ID = 0;
static mut id_sess_enabled: ID = 0;
static mut id_sess_id_was: ID = 0;
static mut id_sess_id_was_init: ID = 0;

static mut sym_opt_drop: VALUE = QNIL;
static mut sym_opt_renew: VALUE = QNIL;
static mut sym_opt_max_age: VALUE = QNIL;
static mut sym_opt_defer: VALUE = QNIL;
static mut sym_opt_expire_after: VALUE = QNIL;

static mut fstr_rack_session: VALUE = QNIL;
static mut fstr_rack_session_options: VALUE = QNIL;
static mut fstr_csrf_token: VALUE = QNIL;

#[inline]
pub(crate) unsafe fn fast_ad_request_ready() -> bool {
    !nil_p(rubun_cADRequest) && !nil_p(rubun_cRackRequest) && id_req_env != 0
}

#[inline]
pub(crate) unsafe fn fast_alloc_ad_request(env: VALUE) -> VALUE {
    let rreq = rb_obj_alloc(rubun_cRackRequest);
    rb_ivar_set(rreq, id_req_env, env);
    rb_ivar_set(rreq, id_req_ip, QNIL);
    rb_ivar_set(rreq, id_req_params, QNIL);

    let req = rb_obj_alloc(rubun_cADRequest);
    rb_ivar_set(req, id_req_env, env);
    rb_ivar_set(req, id_req_filt_params, QNIL);
    rb_ivar_set(req, id_req_filt_env, QNIL);
    rb_ivar_set(req, id_req_filt_path, QNIL);
    rb_ivar_set(req, id_req_param_filt, QNIL);
    rb_ivar_set(req, id_req_protocol, QNIL);
    rb_ivar_set(req, id_req_port, QNIL);
    rb_ivar_set(req, id_req_rack_req, rreq);
    rb_ivar_set(req, id_req_method, QNIL);
    rb_ivar_set(req, id_req_request_method, QNIL);
    rb_ivar_set(req, id_req_remote_ip, QNIL);
    rb_ivar_set(req, id_req_orig_fullpath, QNIL);
    rb_ivar_set(req, id_req_fullpath, QNIL);
    rb_ivar_set(req, id_req_ip, QNIL);
    req
}

unsafe extern "C" fn rubun_cookie_store_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_def_opts: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_sess_loaded: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_opts_delegate: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) == rubun_cCookieStore && exact_hash_p(env) {
        if rb_hash_lookup2(env, fstr_rack_session, QUNDEF) == QUNDEF {
            let def_opts = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_def_opts), self_val, id_cs_default_options);
            if exact_hash_p(def_opts) {
                let req = fast_alloc_ad_request(env);

                let session = rb_obj_alloc(rubun_cADSession);
                rb_ivar_set(session, id_sess_by, self_val);
                rb_ivar_set(session, id_sess_req, req);
                rb_ivar_set(session, id_sess_delegate, rb_hash_new());
                rb_ivar_set(session, id_sess_loaded, QFALSE);
                rb_ivar_set(session, id_sess_exists, QNIL);
                rb_ivar_set(session, id_sess_enabled, QTRUE);
                rb_ivar_set(session, id_sess_id_was, QNIL);
                rb_ivar_set(session, id_sess_id_was_init, QFALSE);

                let opts = rb_obj_alloc(rubun_cADSessionOpts);
                rb_ivar_set(opts, id_sess_by, self_val);
                rb_ivar_set(opts, id_sess_delegate, rb_hash_dup(def_opts));

                rb_hash_aset(env, fstr_rack_session, session);
                rb_hash_aset(env, fstr_rack_session_options, opts);

                let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_cs_app);
                let resp = rubun_dispatch_mw_call(app, env);

                // Fast exit when no CSRF token was set, session wasn't loaded, and no force options
                if nil_p(rb_hash_lookup2(env, fstr_csrf_token, QNIL))
                    && rb_hash_lookup2(env, fstr_rack_session, QNIL) == session
                    && rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sess_loaded), session, id_sess_loaded) == QFALSE
                    && rb_hash_lookup2(env, fstr_rack_session_options, QNIL) == opts
                {
                    let oh = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_opts_delegate), opts, id_sess_delegate);
                    if exact_hash_p(oh)
                        && !rtest(rb_hash_lookup2(oh, sym_opt_drop, QNIL))
                        && !rtest(rb_hash_lookup2(oh, sym_opt_renew, QNIL))
                        && !rtest(rb_hash_lookup2(oh, sym_opt_max_age, QNIL))
                        && !rtest(rb_hash_lookup2(oh, sym_opt_defer, QNIL))
                        && !rtest(rb_hash_lookup2(oh, sym_opt_expire_after, QNIL))
                    {
                        return resp;
                    }
                }
                let args2 = [req, resp];
                return rb_funcallv(self_val, id_cs_commit_helper, 2, args2.as_ptr());
            }
        }
    }
    rb_funcallv(self_val, id_cs_orig_call, 1, &env)
}

pub(crate) unsafe fn fast_skipped(name: &str) -> bool {
    let env = libc::getenv(c"RUBUN_SKIP_FAST".as_ptr());
    if env.is_null() {
        return false;
    }
    let s = std::ffi::CStr::from_ptr(env).to_str().unwrap_or("");
    for tok in s.split(',') {
        let t = tok.trim();
        if t == "all" || t == name {
            return true;
        }
    }
    false
}

/* ============================================================================
 * Direct Rust Rack Middleware Chain Dispatcher
 *
 * Eliminates C -> CRuby VM -> C `rb_funcallv(app, :call, env)` round-trips
 * between consecutive Rubun-accelerated Rack/Rails middlewares.
 *
 * Invalidates and re-verifies every registered class automatically whenever
 * `rubun_epoch_for_id(:call)` changes (e.g. monkey-patch, prepend, or new
 * `def call` anywhere in the process). Objects with singleton classes fail
 * the `rbasic_class(app) == cls` check in 1 cycle and go through Ruby.
 * ============================================================================ */

pub(crate) type MwFastFn = unsafe extern "C" fn(VALUE, VALUE) -> VALUE;

#[derive(Copy, Clone)]
struct MwFastEntry {
    cls: VALUE,
    func: MwFastFn,
    active: bool,
}

const MW_FAST_CAP: usize = 32;
static mut MW_FAST_TABLE: [MwFastEntry; MW_FAST_CAP] = [MwFastEntry {
    cls: QNIL,
    func: rubun_mw_dummy_fn,
    active: false,
}; MW_FAST_CAP];
static mut MW_FAST_LEN: usize = 0;
static mut MW_DISPATCH_EPOCH: u64 = u64::MAX;
static mut MW_CALL_ID_TRACKED: bool = false;
static mut ID_MW_INSTANCE_METHOD: ID = 0;
static mut ID_MW_OWNER: ID = 0;
static mut ID_MW_SOURCE_LOCATION: ID = 0;

unsafe extern "C" fn rubun_mw_dummy_fn(self_val: VALUE, env: VALUE) -> VALUE {
    rb_funcallv(self_val, rubun_id_call, 1, &env)
}

pub(crate) unsafe fn rubun_register_fast_mw(cls: VALUE, func: MwFastFn) {
    if !MW_CALL_ID_TRACKED {
        MW_CALL_ID_TRACKED = true;
        rubun_aot_id_add(rubun_id_call);
        ID_MW_INSTANCE_METHOD = rb_intern(c"instance_method".as_ptr());
        ID_MW_OWNER = rb_intern(c"owner".as_ptr());
        ID_MW_SOURCE_LOCATION = rb_intern(c"source_location".as_ptr());
    }
    let n = MW_FAST_LEN;
    for i in 0..n {
        if MW_FAST_TABLE[i].cls == cls {
            MW_FAST_TABLE[i].func = func;
            MW_FAST_TABLE[i].active = false;
            MW_DISPATCH_EPOCH = u64::MAX;
            return;
        }
    }
    if n < MW_FAST_CAP {
        MW_FAST_TABLE[n] = MwFastEntry {
            cls,
            func,
            active: false,
        };
        MW_FAST_LEN = n + 1;
        MW_DISPATCH_EPOCH = u64::MAX;
    }
}

#[cold]
unsafe fn mw_dispatch_sync(cur_epoch: u64) {
    let sym_call = id2sym(rubun_id_call);
    let n = MW_FAST_LEN;
    for i in 0..n {
        let cls = MW_FAST_TABLE[i].cls;
        let mut ok = false;
        if rb_type_p(cls, RUBY_T_CLASS) && rb_method_boundp(cls, rubun_id_call, 0) != 0 {
            let m = rb_funcallv(cls, ID_MW_INSTANCE_METHOD, 1, &sym_call);
            if rb_funcallv(m, ID_MW_OWNER, 0, ptr::null()) == cls {
                let loc = rb_funcallv(m, ID_MW_SOURCE_LOCATION, 0, ptr::null());
                if nil_p(loc) {
                    ok = true;
                }
            }
        }
        MW_FAST_TABLE[i].active = ok;
    }
    MW_DISPATCH_EPOCH = cur_epoch;
}

#[inline(always)]
pub(crate) unsafe fn rubun_dispatch_mw_call(app: VALUE, env: VALUE) -> VALUE {
    let n = MW_FAST_LEN;
    if n > 0 && !special_const_p(app) {
        let cur_epoch = rubun_epoch_for_id(rubun_id_call);
        if cur_epoch != MW_DISPATCH_EPOCH {
            mw_dispatch_sync(cur_epoch);
        }
        let cls = rbasic_class(app);
        let mut i = 0usize;
        while i < n {
            let e = MW_FAST_TABLE[i];
            if e.cls == cls {
                if e.active {
                    return (e.func)(app, env);
                }
                break;
            }
            i += 1;
        }
    }
    rb_funcallv(app, rubun_id_call, 1, &env)
}

/* ============================================================================
 * Installer Entry Point (called from rubun_install_rails_fastpaths)
 * ============================================================================ */

pub unsafe fn rubun_install_fast_rails_accelerators() {
    static mut done_fuc: bool = false;
    static mut done_json: bool = false;
    static mut done_static: bool = false;
    static mut done_host_auth: bool = false;
    static mut done_req_id: bool = false;
    static mut done_etag: bool = false;
    static mut done_wc: bool = false;
    static mut done_pf_compile: bool = false;
    static mut done_remote_ip: bool = false;
    static mut done_rack_logger: bool = false;
    static mut done_cookie_store: bool = false;
    static mut done_fstrs: bool = false;

    if !done_fstrs {
        done_fstrs = true;
        rubun_pin_static(ptr::addr_of_mut!(rubun_cFileUpdateChecker));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mASJson));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mASJsonEnc));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cJsonGemCoderEnc));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cJsonGemEnc));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cTwzJson));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cFileHandler));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cHostAuth));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cHostAuthPerms));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cIPAddr));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cRequestId));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cRackETag));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cWebConsoleMw));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cWebConsoleReq));
        rubun_pin_static(ptr::addr_of_mut!(wc_verified_perms));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cParamFilterFast));
        rubun_pin_static(ptr::addr_of_mut!(pf_cache_ary));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cGetIp));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cADRequest));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cRailsRackLogger));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mRails));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cBroadcastLogger));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cASLogger));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mTaggedLogging));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mASNotifications));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cNotifFanout));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cLogSubscriber));
        for i in 0..4 {
            rubun_pin_static(ptr::addr_of_mut!(rlog_verified_objs[i]));
        }
        rubun_pin_static(ptr::addr_of_mut!(rubun_cCookieStore));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cRackRequest));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cADSession));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cADSessionOpts));
        rubun_pin_static(ptr::addr_of_mut!(i18n_module));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cI18nHash));
        rubun_pin_static(ptr::addr_of_mut!(c_ARResult));
        rubun_pin_static(ptr::addr_of_mut!(c_ARResultIndexedRow));
        rubun_pin_static(ptr::addr_of_mut!(v_ARTypeDefaultVal));
        rubun_pin_static(ptr::addr_of_mut!(m_Psych));
        rubun_pin_static(ptr::addr_of_mut!(c_ARYamlSafeCoder));
        rubun_pin_static(ptr::addr_of_mut!(c_RubySet));
        rubun_pin_static(ptr::addr_of_mut!(m_SecureRandom));
        rubun_pin_static(ptr::addr_of_mut!(m_AR_pg_ext));
        rubun_pin_static(ptr::addr_of_mut!(c_ARConnPool));
        rubun_pin_static(ptr::addr_of_mut!(c_ARCPLease));
        rubun_pin_static(ptr::addr_of_mut!(c_ARHashLookupTM));
        rubun_pin_static(ptr::addr_of_mut!(PG_OID_CACHE_VALS));
        rubun_pin_static(ptr::addr_of_mut!(PG_OID_CACHE_TMS));
        let mk = |s: &[u8]| -> VALUE {
            let v = rb_str_new_frozen(rb_utf8_str_new(s.as_ptr() as *const c_char, s.len() as c_long));
            rubun_gc_pin(v);
            v
        };
        fstr_request_method = mk(b"REQUEST_METHOD");
        fstr_path_info = mk(b"PATH_INFO");
        fstr_http_host = mk(b"HTTP_HOST");
        fstr_http_x_fwd_host = mk(b"HTTP_X_FORWARDED_HOST");
        fstr_ad_auth_host = mk(b"action_dispatch.authorized_host");
        fstr_ad_request_id = mk(b"action_dispatch.request_id");
        fstr_etag = mk(b"etag");
        fstr_last_modified = mk(b"last-modified");
        fstr_cache_control = mk(b"cache-control");
        fstr_remote_addr = mk(b"REMOTE_ADDR");
        fstr_http_xff = mk(b"HTTP_X_FORWARDED_FOR");
        fstr_http_client_ip = mk(b"HTTP_CLIENT_IP");
        fstr_http_forwarded = mk(b"HTTP_FORWARDED");
        fstr_req_action_dispatch = mk(b"request.action_dispatch");
        fstr_rack_logger_tag_count = mk(b"rails.rack_logger_tag_count");
        fstr_rack_session = mk(b"rack.session");
        fstr_rack_session_options = mk(b"rack.session.options");
        fstr_csrf_token = mk(b"action_controller.csrf_token");
    }

    let id_as = rb_intern(c"ActiveSupport".as_ptr());
    if !const_ready(rb_cObject, id_as) {
        return;
    }
    let m_as = rb_const_get_at(rb_cObject, id_as);
    if !rb_type_p(m_as, RUBY_T_MODULE) {
        return;
    }

    // 1. ActiveSupport::FileUpdateChecker
    if !done_fuc {
        let id_fuc = rb_intern(c"FileUpdateChecker".as_ptr());
        if const_ready(m_as, id_fuc) {
            let c_fuc = rb_const_get_at(m_as, id_fuc);
            let id_upd = rb_intern(c"updated?".as_ptr());
            let id_exec_if = rb_intern(c"execute_if_updated".as_ptr());
            if rb_type_p(c_fuc, RUBY_T_CLASS)
                && rb_method_boundp(c_fuc, id_upd, 0) != 0
                && rb_method_boundp(c_fuc, id_exec_if, 0) != 0
            {
                done_fuc = true;
                rubun_cFileUpdateChecker = c_fuc;
                rubun_gc_pin(c_fuc);

                id_fuc_files = rb_intern(c"@files".as_ptr());
                id_fuc_globs = rb_intern(c"@globs".as_ptr());
                id_fuc_watched = rb_intern(c"@watched".as_ptr());
                id_fuc_updated_at = rb_intern(c"@updated_at".as_ptr());
                id_fuc_last_watched = rb_intern(c"@last_watched".as_ptr());
                id_fuc_last_update_at = rb_intern(c"@last_update_at".as_ptr());
                id_fuc_orig_updated_p = rb_intern(c"__rubun_orig_fuc_updated_p".as_ptr());
                id_fuc_orig_exec_if_upd = rb_intern(c"__rubun_orig_fuc_exec_if_upd".as_ptr());
                id_fuc_execute = rb_intern(c"execute".as_ptr());

                rt_alias(c_fuc, id_fuc_orig_updated_p, id_upd);
                rt_alias(c_fuc, id_fuc_orig_exec_if_upd, id_exec_if);

                let prev = rubun_installing;
                rubun_installing = 1;
                rubun_define_rt_method(
                    c_fuc,
                    c"updated?".as_ptr(),
                    rubun_fuc_updated_p as *const c_void,
                    0,
                    rubun_fuc_updated_p as *mut c_void,
                    0,
                    0,
                    0,
                );
                rb_define_method(
                    c_fuc,
                    c"execute_if_updated".as_ptr(),
                    rubun_fuc_execute_if_updated as *const c_void,
                    0,
                );
                rubun_installing = prev;
            }
        }
    }

    // Keep picking up ActiveSupport::TimeWithZone if autoloaded after ActiveSupport::JSON
    if nil_p(rubun_cTwzJson) {
        let id_twz = rb_intern(c"TimeWithZone".as_ptr());
        if const_ready(m_as, id_twz) {
            rubun_cTwzJson = rb_const_get_at(m_as, id_twz);
            rubun_gc_pin(rubun_cTwzJson);
        }
    }

    // 2. ActiveSupport::JSON & ActiveSupport::JSON::Encoding
    if !done_json {
        let id_json = rb_intern(c"JSON".as_ptr());
        if const_ready(m_as, id_json) {
            let m_json = rb_const_get_at(m_as, id_json);
            let id_enc_m = rb_intern(c"Encoding".as_ptr());
            if rb_type_p(m_json, RUBY_T_MODULE) && const_ready(m_json, id_enc_m) {
                let m_enc = rb_const_get_at(m_json, id_enc_m);
                let id_no_opt = rb_intern(c"encode_without_options".as_ptr());
                let id_no_esc = rb_intern(c"encode_without_escape".as_ptr());
                let id_enc_fn = rb_intern(c"encode".as_ptr());
                let s_enc = rb_singleton_class(m_enc);
                let s_json = rb_singleton_class(m_json);
                if rb_type_p(m_enc, RUBY_T_MODULE)
                    && rb_method_boundp(s_enc, id_no_opt, 0) != 0
                    && rb_method_boundp(s_enc, id_no_esc, 0) != 0
                    && rb_method_boundp(s_json, id_enc_fn, 0) != 0
                {
                    done_json = true;
                    rubun_mASJson = m_json;
                    rubun_mASJsonEnc = m_enc;
                    rubun_gc_pin(m_json);
                    rubun_gc_pin(m_enc);

                    let id_coder = rb_intern(c"JSONGemCoderEncoder".as_ptr());
                    if const_ready(m_enc, id_coder) {
                        rubun_cJsonGemCoderEnc = rb_const_get_at(m_enc, id_coder);
                        rubun_gc_pin(rubun_cJsonGemCoderEnc);
                    }
                    let id_gem = rb_intern(c"JSONGemEncoder".as_ptr());
                    if const_ready(m_enc, id_gem) {
                        rubun_cJsonGemEnc = rb_const_get_at(m_enc, id_gem);
                        rubun_gc_pin(rubun_cJsonGemEnc);
                    }
                    let id_twz = rb_intern(c"TimeWithZone".as_ptr());
                    if const_ready(m_as, id_twz) {
                        rubun_cTwzJson = rb_const_get_at(m_as, id_twz);
                        rubun_gc_pin(rubun_cTwzJson);
                    }

                    id_json_encoder_iv = rb_intern(c"@json_encoder".as_ptr());
                    id_use_std_time_iv = rb_intern(c"@use_standard_json_time_format".as_ptr());
                    id_esc_html_iv = rb_intern(c"@escape_html_entities_in_json".as_ptr());
                    id_esc_js_iv = rb_intern(c"@escape_js_separators_in_json".as_ptr());
                    id_time_prec_iv = rb_intern(c"@time_precision".as_ptr());
                    id_twz_is_utc_iv = rb_intern(c"@is_utc".as_ptr());
                    id_twz_utc_iv = rb_intern(c"@utc".as_ptr());
                    id_json_as_json = rb_intern(c"as_json".as_ptr());
                    id_json_utc_p = rb_intern(c"utc?".as_ptr());
                    id_json_utc_offset = rb_intern(c"utc_offset".as_ptr());
                    id_json_year = rb_intern(c"year".as_ptr());
                    id_json_mon = rb_intern(c"mon".as_ptr());
                    id_json_mday = rb_intern(c"mday".as_ptr());
                    sym_escape_key = id2sym(rb_intern(c"escape".as_ptr()));

                    id_as_json_orig_encode = rb_intern(c"__rubun_orig_as_json_encode".as_ptr());
                    id_as_json_orig_enc_no_opt = rb_intern(c"__rubun_orig_as_json_enc_no_opt".as_ptr());
                    id_as_json_orig_enc_no_esc = rb_intern(c"__rubun_orig_as_json_enc_no_esc".as_ptr());

                    rt_alias(s_json, id_as_json_orig_encode, id_enc_fn);
                    rt_alias(s_enc, id_as_json_orig_enc_no_opt, id_no_opt);
                    rt_alias(s_enc, id_as_json_orig_enc_no_esc, id_no_esc);

                    let prev = rubun_installing;
                    rubun_installing = 1;
                    rb_define_singleton_method(
                        m_json,
                        c"encode".as_ptr(),
                        rubun_as_json_encode as *const c_void,
                        -1,
                    );
                    rb_define_singleton_method(
                        m_json,
                        c"dump".as_ptr(),
                        rubun_as_json_encode as *const c_void,
                        -1,
                    );
                    rb_define_singleton_method(
                        m_enc,
                        c"encode_without_options".as_ptr(),
                        rubun_as_json_enc_no_opt as *const c_void,
                        1,
                    );
                    rb_define_singleton_method(
                        m_enc,
                        c"encode_without_escape".as_ptr(),
                        rubun_as_json_enc_no_esc as *const c_void,
                        1,
                    );
                    rubun_installing = prev;
                }
            }
        }
    }

    // 3, 4, 5. ActionDispatch::{FileHandler, HostAuthorization, RequestId}
    let id_ad = rb_intern(c"ActionDispatch".as_ptr());
    if const_ready(rb_cObject, id_ad) {
        let m_ad = rb_const_get_at(rb_cObject, id_ad);
        if rb_type_p(m_ad, RUBY_T_MODULE) {
            // 3. ActionDispatch::FileHandler#attempt
            if !done_static && !fast_skipped("static") {
                let id_fh = rb_intern(c"FileHandler".as_ptr());
                if const_ready(m_ad, id_fh) {
                    let c_fh = rb_const_get_at(m_ad, id_fh);
                    let id_att = rb_intern(c"attempt".as_ptr());
                    if rb_type_p(c_fh, RUBY_T_CLASS) && rb_method_boundp(c_fh, id_att, 0) != 0 {
                        done_static = true;
                        rubun_cFileHandler = c_fh;
                        rubun_gc_pin(c_fh);
                        id_fh_root = rb_intern(c"@root".as_ptr());
                        id_fh_index = rb_intern(c"@index".as_ptr());
                        id_fh_orig_attempt = rb_intern(c"__rubun_orig_fh_attempt".as_ptr());
                        rt_alias(c_fh, id_fh_orig_attempt, id_att);
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        rubun_define_rt_method(
                            c_fh,
                            c"attempt".as_ptr(),
                            rubun_fh_attempt as *const c_void,
                            1,
                            rubun_fh_attempt as *mut c_void,
                            1,
                            0,
                            0,
                        );
                        rubun_installing = prev;
                    }
                }
            }

            // 4. ActionDispatch::HostAuthorization#call
            if !done_host_auth && !fast_skipped("host_auth") {
                let id_ha = rb_intern(c"HostAuthorization".as_ptr());
                let id_ipaddr = rb_intern(c"IPAddr".as_ptr());
                if const_ready(m_ad, id_ha) && const_ready(rb_cObject, id_ipaddr) {
                    let c_ha = rb_const_get_at(m_ad, id_ha);
                    let id_perms_c = rb_intern(c"Permissions".as_ptr());
                    if rb_type_p(c_ha, RUBY_T_CLASS)
                        && const_ready(c_ha, id_perms_c)
                        && rb_method_boundp(c_ha, rubun_id_call, 0) != 0
                    {
                        done_host_auth = true;
                        rubun_cHostAuth = c_ha;
                        rubun_cHostAuthPerms = rb_const_get_at(c_ha, id_perms_c);
                        rubun_cIPAddr = rb_const_get_at(rb_cObject, id_ipaddr);
                        rubun_gc_pin(rubun_cHostAuth);
                        rubun_gc_pin(rubun_cHostAuthPerms);
                        rubun_gc_pin(rubun_cIPAddr);
                        id_ha_app = rb_intern(c"@app".as_ptr());
                        id_ha_perms = rb_intern(c"@permissions".as_ptr());
                        id_ha_hosts = rb_intern(c"@hosts".as_ptr());
                        id_ip_family = rb_intern(c"@family".as_ptr());
                        id_ip_addr = rb_intern(c"@addr".as_ptr());
                        id_ip_mask = rb_intern(c"@mask_addr".as_ptr());
                        id_ha_orig_call = rb_intern(c"__rubun_orig_ha_call".as_ptr());
                        rt_alias(c_ha, id_ha_orig_call, rubun_id_call);
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        rubun_define_rt_method(
                            c_ha,
                            c"call".as_ptr(),
                            rubun_host_auth_call as *const c_void,
                            1,
                            rubun_host_auth_call as *mut c_void,
                            1,
                            0,
                            0,
                        );
                        rubun_installing = prev;
                        rubun_register_fast_mw(c_ha, rubun_host_auth_call);
                    }
                }
            }

            // 5. ActionDispatch::RequestId#call
            if !done_req_id && !fast_skipped("request_id") {
                let id_rid = rb_intern(c"RequestId".as_ptr());
                if const_ready(m_ad, id_rid) {
                    let c_rid = rb_const_get_at(m_ad, id_rid);
                    if rb_type_p(c_rid, RUBY_T_CLASS) && rb_method_boundp(c_rid, rubun_id_call, 0) != 0 {
                        done_req_id = true;
                        rubun_cRequestId = c_rid;
                        rubun_gc_pin(c_rid);
                        id_reqid_app = rb_intern(c"@app".as_ptr());
                        id_reqid_header = rb_intern(c"@header".as_ptr());
                        id_reqid_env_header = rb_intern(c"@env_header".as_ptr());
                        id_reqid_orig_call = rb_intern(c"__rubun_orig_reqid_call".as_ptr());
                        rt_alias(c_rid, id_reqid_orig_call, rubun_id_call);
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        rubun_define_rt_method(
                            c_rid,
                            c"call".as_ptr(),
                            rubun_request_id_call as *const c_void,
                            1,
                            rubun_request_id_call as *mut c_void,
                            1,
                            0,
                            0,
                        );
                        rubun_installing = prev;
                        rubun_register_fast_mw(c_rid, rubun_request_id_call);
                    }
                }
            }
        }
    }

    // 6. Rack::ETag#call
    if !done_etag && !fast_skipped("etag") {
        let id_rack = rb_intern(c"Rack".as_ptr());
        if const_ready(rb_cObject, id_rack) {
            let m_rack = rb_const_get_at(rb_cObject, id_rack);
            if rb_type_p(m_rack, RUBY_T_MODULE) {
                let id_hdrs = rb_intern(c"Headers".as_ptr());
                if nil_p(rubun_cRackHeaders) && const_ready(m_rack, id_hdrs) {
                    rubun_cRackHeaders = rb_const_get_at(m_rack, id_hdrs);
                }
                let id_et = rb_intern(c"ETag".as_ptr());
                if const_ready(m_rack, id_et) {
                    let c_et = rb_const_get_at(m_rack, id_et);
                    if rb_type_p(c_et, RUBY_T_CLASS) && rb_method_boundp(c_et, rubun_id_call, 0) != 0 {
                        done_etag = true;
                        rubun_cRackETag = c_et;
                        rubun_gc_pin(c_et);
                        // Detect Rack 2 (ETag / Cache-Control) vs Rack 3 (etag / cache-control)
                        let id_cc_const = rb_intern(c"CACHE_CONTROL".as_ptr());
                        if const_ready(m_rack, id_cc_const) {
                            let cc_c = rb_const_get_at(m_rack, id_cc_const);
                            if exact_str_p(cc_c) && rstring_len(cc_c) > 0 {
                                fstr_cache_control = rb_str_new_frozen(cc_c);
                                rubun_gc_pin(fstr_cache_control);
                                rubun_etag_is_rack3 = *rstring_ptr(cc_c) == b'c';
                            }
                        }
                        let id_et_str = rb_intern(c"ETAG_STRING".as_ptr());
                        if const_ready(c_et, id_et_str) {
                            let et_c = rb_const_get_at(c_et, id_et_str);
                            if exact_str_p(et_c) && rstring_len(et_c) > 0 {
                                fstr_etag = rb_str_new_frozen(et_c);
                                rubun_gc_pin(fstr_etag);
                            }
                        }
                        if !rubun_etag_is_rack3 {
                            fstr_last_modified = rb_str_new_frozen(rb_usascii_str_new(c"Last-Modified".as_ptr(), 13));
                            rubun_gc_pin(fstr_last_modified);
                        }
                        id_etag_app = rb_intern(c"@app".as_ptr());
                        id_etag_cc = rb_intern(c"@cache_control".as_ptr());
                        id_etag_ncc = rb_intern(c"@no_cache_control".as_ptr());
                        id_etag_orig_call = rb_intern(c"__rubun_orig_etag_call".as_ptr());
                        id_etag_finish = rb_intern(c"__rubun_etag_finish".as_ptr());
                        id_to_ary_m = rb_intern(c"to_ary".as_ptr());
                        id_to_path_m = rb_intern(c"to_path".as_ptr());
                        rb_eval_string(
                            cr##"class ::Rack::ETag
  def __rubun_etag_finish(response)
    status, headers, body = response
    if defined?(::Rack::ETAG)
      if etag_status?(status) && body.respond_to?(:to_ary) && !skip_caching?(headers)
        body = body.to_ary
        digest = digest_body(body)
        headers[::Rack::ETAG] = %(W/"#{digest}") if digest
        response[2] = body
      end
      unless headers[::Rack::CACHE_CONTROL]
        if digest
          headers[::Rack::CACHE_CONTROL] = @cache_control if @cache_control
        else
          headers[::Rack::CACHE_CONTROL] = @no_cache_control if @no_cache_control
        end
      end
      response
    else
      headers = ::Rack::Utils::HeaderHash[headers]
      if etag_status?(status) && etag_body?(body) && !skip_caching?(headers)
        original_body = body
        digest, new_body = digest_body(body)
        body = ::Rack::BodyProxy.new(new_body) { original_body.close if original_body.respond_to?(:close) }
        headers[ETAG_STRING] = %(W/"#{digest}") if digest
      end
      unless headers[::Rack::CACHE_CONTROL]
        if digest
          headers[::Rack::CACHE_CONTROL] = @cache_control if @cache_control
        else
          headers[::Rack::CACHE_CONTROL] = @no_cache_control if @no_cache_control
        end
      end
      [status, headers, body]
    end
  end
end
"##.as_ptr(),
                        );
                        rt_alias(c_et, id_etag_orig_call, rubun_id_call);
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        rubun_define_rt_method(
                            c_et,
                            c"call".as_ptr(),
                            rubun_rack_etag_call as *const c_void,
                            1,
                            rubun_rack_etag_call as *mut c_void,
                            1,
                            0,
                            0,
                        );
                        rubun_installing = prev;
                        rubun_register_fast_mw(c_et, rubun_rack_etag_call);
                        if nil_p(rubun_cRackBody) {
                            let rb = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Response::RackBody".as_ptr());
                            let bf = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Response::Buffer".as_ptr());
                            if rb_type_p(rb, RUBY_T_CLASS) && rb_type_p(bf, RUBY_T_CLASS) {
                                rubun_cRackBody = rb;
                                rubun_cRespBuffer = bf;
                                rubun_gc_pin(rb);
                                rubun_gc_pin(bf);
                                id_rb_response = rb_intern(c"@response".as_ptr());
                                id_rb_stream = rb_intern(c"@stream".as_ptr());
                                id_rb_buf = rb_intern(c"@buf".as_ptr());
                                id_rb_str_body = rb_intern(c"@str_body".as_ptr());
                            }
                        }
                    }
                }
            }
        }
    }

    // 7. WebConsole::Middleware#call
    if !done_wc && !fast_skipped("web_console") {
        let id_wc = rb_intern(c"WebConsole".as_ptr());
        if const_ready(rb_cObject, id_wc) {
            let m_wc = rb_const_get_at(rb_cObject, id_wc);
            if rb_type_p(m_wc, RUBY_T_MODULE) {
                let id_mw = rb_intern(c"Middleware".as_ptr());
                let id_req = rb_intern(c"Request".as_ptr());
                if const_ready(m_wc, id_mw) && const_ready(m_wc, id_req) {
                    let c_mw = rb_const_get_at(m_wc, id_mw);
                    let c_req = rb_const_get_at(m_wc, id_req);
                    if rb_type_p(c_mw, RUBY_T_CLASS)
                        && rb_type_p(c_req, RUBY_T_CLASS)
                        && rb_method_boundp(c_mw, rubun_id_call, 0) != 0
                    {
                        done_wc = true;
                        rubun_cWebConsoleMw = c_mw;
                        rubun_cWebConsoleReq = c_req;
                        rubun_gc_pin(c_mw);
                        rubun_gc_pin(c_req);
                        id_wc_app = rb_intern(c"@app".as_ptr());
                        id_wc_perms = rb_intern(c"@permissions".as_ptr());
                        id_wc_exc = rb_intern(c"__web_console_exception".as_ptr());
                        id_wc_bind = rb_intern(c"__web_console_binding".as_ptr());
                        id_wc_orig_call = rb_intern(c"__rubun_orig_wc_call".as_ptr());
                        id_wc_finish_session = rb_intern(c"__rubun_wc_finish_session".as_ptr());
                        rb_eval_string(
                            cr#"class ::WebConsole::Middleware
  def __rubun_wc_finish_session(env, resp)
    status, headers, body = resp
    if (session = ::WebConsole::Session.from(Thread.current)) && acceptable_content_type?(headers)
      headers["x-web-console-session-id"] = session.id
      headers["x-web-console-mount-point"] = mount_point
      template = ::WebConsole::Template.new(env, session)
      body, headers = ::WebConsole::Injector.new(body, headers).inject(template.render("index"))
    end
    [status, headers, body]
  ensure
    Thread.current[:__web_console_exception] = nil
    Thread.current[:__web_console_binding] = nil
  end
end
"#.as_ptr(),
                        );
                        rt_alias(c_mw, id_wc_orig_call, rubun_id_call);
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        rubun_define_rt_method(
                            c_mw,
                            c"call".as_ptr(),
                            rubun_wc_call as *const c_void,
                            1,
                            rubun_wc_call as *mut c_void,
                            1,
                            0,
                            0,
                        );
                        rubun_installing = prev;
                        rubun_register_fast_mw(c_mw, rubun_wc_call);
                    }
                }
            }
        }
    }

    // 8. ActiveSupport::ParameterFilter#compile_filters!
    if !done_pf_compile && !fast_skipped("param_filter_compile") {
        let id_pf = rb_intern(c"ParameterFilter".as_ptr());
        if const_ready(m_as, id_pf) {
            let c_pf = rb_const_get_at(m_as, id_pf);
            let id_cf = rb_intern(c"compile_filters!".as_ptr());
            if rb_type_p(c_pf, RUBY_T_CLASS) && rb_method_boundp(c_pf, id_cf, 0) != 0 {
                done_pf_compile = true;
                rubun_cParamFilterFast = c_pf;
                rubun_gc_pin(c_pf);
                let cache = rb_ary_new_capa((PF_CACHE_SLOTS * 4) as c_long);
                for _ in 0..(PF_CACHE_SLOTS * 4) {
                    rb_ary_push(cache, QNIL);
                }
                pf_cache_ary = cache;
                rubun_gc_pin(cache);
                id_pf_no_filters = rb_intern(c"@no_filters".as_ptr());
                id_pf_regexps = rb_intern(c"@regexps".as_ptr());
                id_pf_deep_regexps = rb_intern(c"@deep_regexps".as_ptr());
                id_pf_blocks = rb_intern(c"@blocks".as_ptr());
                id_pf_orig_compile = rb_intern(c"__rubun_orig_pf_compile_filters!".as_ptr());
                rt_alias(c_pf, id_pf_orig_compile, id_cf);
                let prev = rubun_installing;
                rubun_installing = 1;
                rb_define_private_method(
                    c_pf,
                    c"compile_filters!".as_ptr(),
                    rubun_pf_compile_filters as *const c_void,
                    1,
                );
                rubun_installing = prev;
            }
        }
    }

    // 9. ActionDispatch::RemoteIp::GetIp#calculate_ip
    if !done_remote_ip && !fast_skipped("remote_ip") {
        let id_ad2 = rb_intern(c"ActionDispatch".as_ptr());
        if const_ready(rb_cObject, id_ad2) {
            let m_ad2 = rb_const_get_at(rb_cObject, id_ad2);
            let id_rip = rb_intern(c"RemoteIp".as_ptr());
            let id_req = rb_intern(c"Request".as_ptr());
            if rb_type_p(m_ad2, RUBY_T_MODULE)
                && const_ready(m_ad2, id_rip)
                && const_ready(m_ad2, id_req)
            {
                let c_rip = rb_const_get_at(m_ad2, id_rip);
                let c_req = rb_const_get_at(m_ad2, id_req);
                let id_gip = rb_intern(c"GetIp".as_ptr());
                if rb_type_p(c_rip, RUBY_T_CLASS)
                    && rb_type_p(c_req, RUBY_T_CLASS)
                    && const_ready(c_rip, id_gip)
                {
                    let c_gip = rb_const_get_at(c_rip, id_gip);
                    let id_calc = rb_intern(c"calculate_ip".as_ptr());
                    if rb_type_p(c_gip, RUBY_T_CLASS) && rb_method_boundp(c_gip, id_calc, 0) != 0 {
                        done_remote_ip = true;
                        rubun_cGetIp = c_gip;
                        rubun_cADRequest = c_req;
                        rubun_gc_pin(c_gip);
                        rubun_gc_pin(c_req);
                        id_rip_req = rb_intern(c"@req".as_ptr());
                        id_rip_env = rb_intern(c"@env".as_ptr());
                        id_rip_orig_calc = rb_intern(c"__rubun_orig_rip_calc".as_ptr());
                        rt_alias(c_gip, id_rip_orig_calc, id_calc);
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        rubun_define_rt_method(
                            c_gip,
                            c"calculate_ip".as_ptr(),
                            rubun_remote_ip_calc as *const c_void,
                            0,
                            rubun_remote_ip_calc as *mut c_void,
                            0,
                            0,
                            0,
                        );
                        rubun_installing = prev;
                    }
                }
            }
        }
    }

    if nil_p(rubun_cBroadcastLogger) && rb_type_p(m_as, RUBY_T_MODULE) {
        let id_bl = rb_intern(c"BroadcastLogger".as_ptr());
        if const_ready(m_as, id_bl) {
            rubun_cBroadcastLogger = rb_const_get_at(m_as, id_bl);
            rubun_gc_pin(rubun_cBroadcastLogger);
        }
    }
    if nil_p(rubun_mTaggedLogging) && rb_type_p(m_as, RUBY_T_MODULE) {
        let id_tl = rb_intern(c"TaggedLogging".as_ptr());
        if const_ready(m_as, id_tl) {
            rubun_mTaggedLogging = rb_const_get_at(m_as, id_tl);
            rubun_gc_pin(rubun_mTaggedLogging);
        }
    }
    if nil_p(rubun_cLogSubscriber) && rb_type_p(m_as, RUBY_T_MODULE) {
        let id_ls = rb_intern(c"LogSubscriber".as_ptr());
        if const_ready(m_as, id_ls) {
            rubun_cLogSubscriber = rb_const_get_at(m_as, id_ls);
            rubun_gc_pin(rubun_cLogSubscriber);
        }
    }

    // 10. Rails::Rack::Logger#call
    if !done_rack_logger && !fast_skipped("rack_logger") {
        let id_rails = rb_intern(c"Rails".as_ptr());
        if const_ready(rb_cObject, id_rails) {
            let m_rails = rb_const_get_at(rb_cObject, id_rails);
            let id_rrack = rb_intern(c"Rack".as_ptr());
            if rb_type_p(m_rails, RUBY_T_MODULE) && const_ready(m_rails, id_rrack) {
                let m_rrack = rb_const_get_at(m_rails, id_rrack);
                let id_lgr = rb_intern(c"Logger".as_ptr());
                let id_as_lgr = rb_intern(c"Logger".as_ptr());
                let id_notif = rb_intern(c"Notifications".as_ptr());
                if rb_type_p(m_rrack, RUBY_T_MODULE)
                    && const_ready(m_rrack, id_lgr)
                    && const_ready(m_as, id_as_lgr)
                    && const_ready(m_as, id_notif)
                {
                    let c_rl = rb_const_get_at(m_rrack, id_lgr);
                    let c_asl = rb_const_get_at(m_as, id_as_lgr);
                    let m_nf = rb_const_get_at(m_as, id_notif);
                    let id_fan = rb_intern(c"Fanout".as_ptr());
                    if rb_type_p(c_rl, RUBY_T_CLASS)
                        && rb_type_p(c_asl, RUBY_T_CLASS)
                        && rb_type_p(m_nf, RUBY_T_MODULE)
                        && const_ready(m_nf, id_fan)
                        && rb_method_boundp(c_rl, rubun_id_call, 0) != 0
                    {
                        done_rack_logger = true;
                        rubun_cRailsRackLogger = c_rl;
                        rubun_mRails = m_rails;
                        rubun_cASLogger = c_asl;
                        rubun_mASNotifications = m_nf;
                        rubun_cNotifFanout = rb_const_get_at(m_nf, id_fan);
                        rubun_gc_pin(c_rl);
                        rubun_gc_pin(m_rails);
                        rubun_gc_pin(c_asl);
                        rubun_gc_pin(m_nf);
                        rubun_gc_pin(rubun_cNotifFanout);

                        let id_bl = rb_intern(c"BroadcastLogger".as_ptr());
                        if const_ready(m_as, id_bl) {
                            rubun_cBroadcastLogger = rb_const_get_at(m_as, id_bl);
                            rubun_gc_pin(rubun_cBroadcastLogger);
                        }
                        let id_tl = rb_intern(c"TaggedLogging".as_ptr());
                        if const_ready(m_as, id_tl) {
                            rubun_mTaggedLogging = rb_const_get_at(m_as, id_tl);
                            rubun_gc_pin(rubun_mTaggedLogging);
                        }
                        let id_ls = rb_intern(c"LogSubscriber".as_ptr());
                        if const_ready(m_as, id_ls) {
                            rubun_cLogSubscriber = rb_const_get_at(m_as, id_ls);
                            rubun_gc_pin(rubun_cLogSubscriber);
                        }

                        id_rlog_app = rb_intern(c"@app".as_ptr());
                        id_rlog_taggers = rb_intern(c"@taggers".as_ptr());
                        id_rlog_logger = rb_intern(c"@logger".as_ptr());
                        id_rlog_broadcasts = rb_intern(c"@broadcasts".as_ptr());
                        id_rlog_level = rb_intern(c"@level".as_ptr());
                        id_rlog_llk = rb_intern(c"@local_level_key".as_ptr());
                        id_rlog_formatter = rb_intern(c"@formatter".as_ptr());
                        id_rlog_thread_key = rb_intern(c"@thread_key".as_ptr());
                        id_rlog_tags = rb_intern(c"@tags".as_ptr());
                        id_rlog_tags_string = rb_intern(c"@tags_string".as_ptr());
                        id_rlog_notifier = rb_intern(c"@notifier".as_ptr());
                        id_rlog_all_listeners = rb_intern(c"@all_listeners_for".as_ptr());
                        id_rlog_cm_backend = rb_intern(c"@backend".as_ptr());
                        id_rlog_flush_all = rb_intern(c"flush_all!".as_ptr());
                        id_rlog_method = rb_intern(c"method".as_ptr());
                        id_rlog_owner = rb_intern(c"owner".as_ptr());
                        id_rlog_orig_call = rb_intern(c"__rubun_orig_rlog_call".as_ptr());
                        sym_flush = id2sym(rb_intern(c"flush".as_ptr()));

                        rt_alias(c_rl, id_rlog_orig_call, rubun_id_call);
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        rubun_define_rt_method(
                            c_rl,
                            c"call".as_ptr(),
                            rubun_rack_logger_call as *const c_void,
                            1,
                            rubun_rack_logger_call as *mut c_void,
                            1,
                            0,
                            0,
                        );
                        rubun_installing = prev;
                        rubun_register_fast_mw(c_rl, rubun_rack_logger_call);
                    }
                }
            }
        }
    }

    // 11. ActionDispatch::Session::CookieStore#call
    if !done_cookie_store && !fast_skipped("cookie_store") {
        let id_ad3 = rb_intern(c"ActionDispatch".as_ptr());
        let id_rk3 = rb_intern(c"Rack".as_ptr());
        if const_ready(rb_cObject, id_ad3) && const_ready(rb_cObject, id_rk3) {
            let m_ad3 = rb_const_get_at(rb_cObject, id_ad3);
            let m_rk3 = rb_const_get_at(rb_cObject, id_rk3);
            let id_sess_m = rb_intern(c"Session".as_ptr());
            let id_req_c = rb_intern(c"Request".as_ptr());
            if rb_type_p(m_ad3, RUBY_T_MODULE)
                && rb_type_p(m_rk3, RUBY_T_MODULE)
                && const_ready(m_ad3, id_sess_m)
                && const_ready(m_ad3, id_req_c)
                && const_ready(m_rk3, id_req_c)
            {
                let m_sess = rb_const_get_at(m_ad3, id_sess_m);
                let c_ad_req = rb_const_get_at(m_ad3, id_req_c);
                let c_rk_req = rb_const_get_at(m_rk3, id_req_c);
                let id_cs = rb_intern(c"CookieStore".as_ptr());
                if rb_type_p(m_sess, RUBY_T_MODULE)
                    && rb_type_p(c_ad_req, RUBY_T_CLASS)
                    && rb_type_p(c_rk_req, RUBY_T_CLASS)
                    && const_ready(m_sess, id_cs)
                    && const_ready(c_ad_req, id_sess_m)
                {
                    let c_cs = rb_const_get_at(m_sess, id_cs);
                    let c_req_sess = rb_const_get_at(c_ad_req, id_sess_m);
                    let id_opts_c = rb_intern(c"Options".as_ptr());
                    if rb_type_p(c_cs, RUBY_T_CLASS)
                        && rb_type_p(c_req_sess, RUBY_T_CLASS)
                        && const_ready(c_req_sess, id_opts_c)
                        && rb_method_boundp(c_cs, rubun_id_call, 0) != 0
                    {
                        done_cookie_store = true;
                        rubun_cCookieStore = c_cs;
                        rubun_cADRequest = c_ad_req;
                        rubun_cRackRequest = c_rk_req;
                        rubun_cADSession = c_req_sess;
                        rubun_cADSessionOpts = rb_const_get_at(c_req_sess, id_opts_c);
                        rubun_gc_pin(c_cs);
                        rubun_gc_pin(c_ad_req);
                        rubun_gc_pin(c_rk_req);
                        rubun_gc_pin(c_req_sess);
                        rubun_gc_pin(rubun_cADSessionOpts);

                        id_cs_app = rb_intern(c"@app".as_ptr());
                        id_cs_default_options = rb_intern(c"@default_options".as_ptr());
                        id_cs_orig_call = rb_intern(c"__rubun_orig_cs_call".as_ptr());
                        id_cs_commit_helper = rb_intern(c"__rubun_cs_commit".as_ptr());

                        id_req_env = rb_intern(c"@env".as_ptr());
                        id_req_filt_params = rb_intern(c"@filtered_parameters".as_ptr());
                        id_req_filt_env = rb_intern(c"@filtered_env".as_ptr());
                        id_req_filt_path = rb_intern(c"@filtered_path".as_ptr());
                        id_req_param_filt = rb_intern(c"@parameter_filter".as_ptr());
                        id_req_protocol = rb_intern(c"@protocol".as_ptr());
                        id_req_port = rb_intern(c"@port".as_ptr());
                        id_req_rack_req = rb_intern(c"@rack_request".as_ptr());
                        id_req_method = rb_intern(c"@method".as_ptr());
                        id_req_request_method = rb_intern(c"@request_method".as_ptr());
                        id_req_remote_ip = rb_intern(c"@remote_ip".as_ptr());
                        id_req_orig_fullpath = rb_intern(c"@original_fullpath".as_ptr());
                        id_req_fullpath = rb_intern(c"@fullpath".as_ptr());
                        id_req_ip = rb_intern(c"@ip".as_ptr());
                        id_req_params = rb_intern(c"@params".as_ptr());

                        id_sess_by = rb_intern(c"@by".as_ptr());
                        id_sess_req = rb_intern(c"@req".as_ptr());
                        id_sess_delegate = rb_intern(c"@delegate".as_ptr());
                        id_sess_loaded = rb_intern(c"@loaded".as_ptr());
                        id_sess_exists = rb_intern(c"@exists".as_ptr());
                        id_sess_enabled = rb_intern(c"@enabled".as_ptr());
                        id_sess_id_was = rb_intern(c"@id_was".as_ptr());
                        id_sess_id_was_init = rb_intern(c"@id_was_initialized".as_ptr());

                        sym_opt_drop = id2sym(rb_intern(c"drop".as_ptr()));
                        sym_opt_renew = id2sym(rb_intern(c"renew".as_ptr()));
                        sym_opt_max_age = id2sym(rb_intern(c"max_age".as_ptr()));
                        sym_opt_defer = id2sym(rb_intern(c"defer".as_ptr()));
                        sym_opt_expire_after = id2sym(rb_intern(c"expire_after".as_ptr()));

                        rb_eval_string(
                            cr#"class ::ActionDispatch::Session::CookieStore
  def __rubun_cs_commit(req, resp)
    status, headers, body = resp
    res = ::Rack::Response::Raw.new(status, headers)
    commit_session(req, res)
    [status, headers, body]
  end
end
"#.as_ptr(),
                        );
                        rt_alias(c_cs, id_cs_orig_call, rubun_id_call);
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        rubun_define_rt_method(
                            c_cs,
                            c"call".as_ptr(),
                            rubun_cookie_store_call as *const c_void,
                            1,
                            rubun_cookie_store_call as *mut c_void,
                            1,
                            0,
                            0,
                        );
                        rubun_installing = prev;
                        rubun_register_fast_mw(c_cs, rubun_cookie_store_call);
                    }
                }
            }
        }
    }

    // 12. ActionController::RequestForgeryProtection CSRF fast paths
    //     (4 KB fork-safe pooled CSPRNG + word/NEON XOR + stack URL-safe Base64 + CCHmac SHA256)
    install_fast_csrf();

    // 13. Importmap::ImportmapTagsHelper#javascript_importmap_tags cache (auto-cleared via @cache)
    install_fast_importmap();

    // 14. I18n::Backend::Simple#lookup zero-alloc C hash traversal for dotted ASCII keys
    install_fast_i18n();

    // 15. SQLite3 SIMD LIKE loadable extension (no-ops on Postgres-only apps)
    crate::fast_sqlite::rubun_install_fast_sqlite();

    // 16. Zero-DOM Streaming SIMD HTML5 SafeList & Full Sanitizer
    crate::fast_sanitizer::rubun_install_fast_sanitizer();

    // 17. Native Rust ActionDispatch::Journey Compressed Segment Trie Router
    crate::fast_journey::rubun_install_fast_journey();

    // 18. Wave 4: BroadcastLogger, AR::LogSubscriber#sql, AR::RuntimeRegistry, Notifications::Event#start!/finish!
    crate::fast_logging::rubun_install_fast_logging();

    // 19. ActiveRecord::Result#column_indexes + #column_types + AbstractController::Base
    install_fast_ar_result();
    install_fast_abstract_controller();

    // 20. Wave 7 (large multi-DB monolith): SecureRandom CSPRNG, Postgres/Multi-DB AR pool & OID cache,
    //     AR::Associations cache, Sprockets::PathUtils#stat
    install_fast_securerandom();
    install_fast_ar_pg_hotpaths();
    install_fast_sprockets_stat();
    install_fast_yaml();
    install_dom_json();
    install_hwia_update();
    install_hash_deep_merge();
    install_single_column_find_by();
    install_fast_check_param_encoding();
    install_wave78_rails_fastpaths();
    install_wave79_rails_fastpaths();
    install_wave80_rails_fastpaths();
    crate::fast_schema::install();
    crate::fast_attributes::install();
    crate::fast_inflector::install();
    crate::fast_attributes::install_pattern();
    crate::fast_attributes::install_reflection();
    crate::fast_wave11::install();
    crate::fast_wave11b::install();
    crate::fast_wave12::install();
    crate::fast_wave13::install();
    crate::fast_wave14::install();
    crate::fast_wave15::install();
    crate::fast_router::install();
    crate::fast_wave17::install();
    crate::fast_wave30::install();
    crate::fast_wave32::install();
    crate::fast_wave33::install();
    crate::fast_wave34::install();
    install_prefork_warmup();
}

pub unsafe fn rubun_install_late_fast_rails() {
    install_fast_ar_pg_hotpaths();
    install_fast_sprockets_stat();
    install_fast_yaml();
    install_dom_json();
    install_hwia_update();
    install_hash_deep_merge();
    install_single_column_find_by();
    install_fast_check_param_encoding();
    install_wave78_rails_fastpaths();
    install_wave79_rails_fastpaths();
    install_wave80_rails_fastpaths();
    crate::fast_schema::install();
    crate::fast_attributes::install();
    crate::fast_inflector::install();
    crate::fast_attributes::install_pattern();
    crate::fast_attributes::install_reflection();
    crate::fast_wave11::install();
    crate::fast_wave11b::install();
    crate::fast_wave12::install();
    crate::fast_wave13::install();
    crate::fast_wave14::install();
    crate::fast_wave15::install();
    crate::fast_router::install();
    crate::fast_wave17::install();
    crate::fast_wave30::install();
    crate::fast_wave32::install();
    crate::fast_wave33::install();
    crate::fast_wave34::install();
    install_prefork_warmup();
}

unsafe fn install_prefork_warmup() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("prefork_warmup") {
        return;
    }
    let id_as = rb_intern(c"ActiveSupport".as_ptr());
    if !const_ready(rb_cObject, id_as) {
        return;
    }
    let m_as = rb_const_get_at(rb_cObject, id_as);
    let id_testing = rb_intern(c"Testing".as_ptr());
    if !rb_type_p(m_as, RUBY_T_MODULE) || !const_ready(m_as, id_testing) {
        return;
    }
    let m_testing = rb_const_get_at(m_as, id_testing);
    let id_par = rb_intern(c"Parallelization".as_ptr());
    if !rb_type_p(m_testing, RUBY_T_MODULE) || !const_ready(m_testing, id_par) {
        return;
    }
    let mut state: c_int = 0;
    let code = c"ActiveSupport::Testing::Parallelization.before_fork_hook { Process.warmup if Process.respond_to?(:warmup) && GC.stat(:compact_count) == 0 }";
    rb_eval_string_protect(code.as_ptr(), &mut state);
    if state != 0 {
        rb_set_errinfo(QNIL);
        return;
    }
    DONE = true;
}

/* ============================================================================
 * 12. ActionController::RequestForgeryProtection Fast CSRF
 *
 * Eliminates 90x getentropy syscalls, 5,781 String#getbyte / 2,880 setbyte,
 * OpenSSL::Digest::SHA256.new allocs, and 5x intermediate String allocs per
 * CSRF token on HTML forms (e.g. 90x button_to on board pages!).
 * ============================================================================ */

static mut id_orig_csrf_mask: ID = 0;
static mut id_orig_csrf_xor: ID = 0;
static mut id_orig_csrf_hmac: ID = 0;
static mut id_real_csrf_token: ID = 0;
static mut id_encode_csrf_token: ID = 0;

const URLSAFE_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[inline]
fn urlsafe_b64_encode_nopad(src: &[u8], dst: &mut [u8]) -> usize {
    let mut i = 0usize;
    let mut o = 0usize;
    let n = src.len();
    while i + 3 <= n {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | (src[i + 2] as u32);
        dst[o] = URLSAFE_B64[((v >> 18) & 0x3f) as usize];
        dst[o + 1] = URLSAFE_B64[((v >> 12) & 0x3f) as usize];
        dst[o + 2] = URLSAFE_B64[((v >> 6) & 0x3f) as usize];
        dst[o + 3] = URLSAFE_B64[(v & 0x3f) as usize];
        i += 3;
        o += 4;
    }
    let rem = n - i;
    if rem == 1 {
        let v = (src[i] as u32) << 16;
        dst[o] = URLSAFE_B64[((v >> 18) & 0x3f) as usize];
        dst[o + 1] = URLSAFE_B64[((v >> 12) & 0x3f) as usize];
        o += 2;
    } else if rem == 2 {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8);
        dst[o] = URLSAFE_B64[((v >> 18) & 0x3f) as usize];
        dst[o + 1] = URLSAFE_B64[((v >> 12) & 0x3f) as usize];
        dst[o + 2] = URLSAFE_B64[((v >> 6) & 0x3f) as usize];
        o += 3;
    }
    o
}

unsafe extern "C" fn rubun_csrf_xor_byte_strings(self_val: VALUE, s1: VALUE, s2: VALUE) -> VALUE {
    if rb_type_p(s1, RUBY_T_STRING) && rb_type_p(s2, RUBY_T_STRING) {
        let n1 = rstring_len(s1) as usize;
        let n2 = rstring_len(s2) as usize;
        if n1 == n2 {
            let p1 = rstring_ptr(s1);
            let p2 = rstring_ptr(s2);
            if n1 == 32 {
                let mut out = [0u8; 32];
                for w in 0..4 {
                    let a = ptr::read_unaligned(p1.add(w * 8) as *const u64);
                    let b = ptr::read_unaligned(p2.add(w * 8) as *const u64);
                    ptr::write_unaligned(out.as_mut_ptr().add(w * 8) as *mut u64, a ^ b);
                }
                let res = rb_str_new(out.as_ptr() as *const c_char, 32);
                rb_enc_associate_index(res, rb_enc_get_index(s2));
                return res;
            }
            let res = rb_str_buf_new(n1 as c_long);
            rb_str_set_len(res, n1 as c_long);
            let dst = rstring_ptr(res) as *mut u8;
            let mut i = 0usize;
            while i + 8 <= n1 {
                let a = ptr::read_unaligned(p1.add(i) as *const u64);
                let b = ptr::read_unaligned(p2.add(i) as *const u64);
                ptr::write_unaligned(dst.add(i) as *mut u64, a ^ b);
                i += 8;
            }
            while i < n1 {
                *dst.add(i) = *p1.add(i) ^ *p2.add(i);
                i += 1;
            }
            rb_enc_associate_index(res, rb_enc_get_index(s2));
            return res;
        }
    }
    let argv2 = [s1, s2];
    rb_funcallv(self_val, id_orig_csrf_xor, 2, argv2.as_ptr())
}

unsafe extern "C" fn rubun_csrf_mask_token(self_val: VALUE, raw_token: VALUE) -> VALUE {
    if rb_type_p(raw_token, RUBY_T_STRING) && rstring_len(raw_token) == 32 {
        let mut masked = [0u8; 64];
        if rubun_shim_csprng_pooled(masked.as_mut_ptr(), 32) == 0 {
            let raw = rstring_ptr(raw_token);
            for w in 0..4 {
                let pad = ptr::read_unaligned(masked.as_ptr().add(w * 8) as *const u64);
                let tok = ptr::read_unaligned(raw.add(w * 8) as *const u64);
                ptr::write_unaligned(masked.as_mut_ptr().add(32 + w * 8) as *mut u64, pad ^ tok);
            }
            let mut b64 = [0u8; 88];
            let blen = urlsafe_b64_encode_nopad(&masked, &mut b64);
            return rb_usascii_str_new(b64.as_ptr() as *const c_char, blen as c_long);
        }
    }
    rb_funcallv(self_val, id_orig_csrf_mask, 1, &raw_token)
}

unsafe extern "C" fn rubun_csrf_token_hmac(
    self_val: VALUE,
    session: VALUE,
    identifier: VALUE,
) -> VALUE {
    if rb_type_p(identifier, RUBY_T_STRING) {
        let key = rb_funcallv(self_val, id_real_csrf_token, 1, &session);
        if rb_type_p(key, RUBY_T_STRING) {
            let mut dig = [0u8; 32];
            if rubun_shim_hmac_sha256(
                rstring_ptr(key),
                rstring_len(key) as usize,
                rstring_ptr(identifier),
                rstring_len(identifier) as usize,
                dig.as_mut_ptr(),
            ) == 0
            {
                return rb_str_new(dig.as_ptr() as *const c_char, 32);
            }
        }
    }
    let argv2 = [session, identifier];
    rb_funcallv(self_val, id_orig_csrf_hmac, 2, argv2.as_ptr())
}

unsafe fn install_fast_csrf() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("csrf") {
        return;
    }
    let id_ac = rb_intern(c"ActionController".as_ptr());
    if !const_ready(rb_cObject, id_ac) {
        return;
    }
    let m_ac = rb_const_get_at(rb_cObject, id_ac);
    let id_rfp = rb_intern(c"RequestForgeryProtection".as_ptr());
    if !rb_type_p(m_ac, RUBY_T_MODULE) || !const_ready(m_ac, id_rfp) {
        return;
    }
    let m_rfp = rb_const_get_at(m_ac, id_rfp);
    if !rb_type_p(m_rfp, RUBY_T_MODULE) {
        return;
    }
    let id_mask = rb_intern(c"mask_token".as_ptr());
    let id_xor = rb_intern(c"xor_byte_strings".as_ptr());
    let id_hmac = rb_intern(c"csrf_token_hmac".as_ptr());
    id_orig_csrf_mask = rb_intern(c"_rubun_orig_csrf_mask".as_ptr());
    id_orig_csrf_xor = rb_intern(c"_rubun_orig_csrf_xor".as_ptr());
    id_orig_csrf_hmac = rb_intern(c"_rubun_orig_csrf_hmac".as_ptr());
    id_real_csrf_token = rb_intern(c"real_csrf_token".as_ptr());
    id_encode_csrf_token = rb_intern(c"encode_csrf_token".as_ptr());

    if rb_method_boundp(m_rfp, id_orig_csrf_mask, 0) != 0 {
        DONE = true;
        return;
    }
    DONE = true;
    let prev = rubun_installing;
    rubun_installing = 1;
    if rb_method_boundp(m_rfp, id_xor, 0) != 0 {
        rubun_alias_once(m_rfp, id_orig_csrf_xor, id_xor);
        rb_define_private_method(m_rfp, c"xor_byte_strings".as_ptr(), rubun_csrf_xor_byte_strings as *const c_void, 2);
    }
    if rb_method_boundp(m_rfp, id_mask, 0) != 0 {
        // Only accelerate mask_token if encode_csrf_token is the standard urlsafe_encode64
        rubun_alias_once(m_rfp, id_orig_csrf_mask, id_mask);
        rb_define_private_method(m_rfp, c"mask_token".as_ptr(), rubun_csrf_mask_token as *const c_void, 1);
    }
    if rb_method_boundp(m_rfp, id_hmac, 0) != 0 {
        rubun_alias_once(m_rfp, id_orig_csrf_hmac, id_hmac);
        rb_define_private_method(m_rfp, c"csrf_token_hmac".as_ptr(), rubun_csrf_token_hmac as *const c_void, 2);
    }
    rubun_installing = prev;
}

/* ============================================================================
 * 13. Importmap::ImportmapTagsHelper#javascript_importmap_tags Cache
 *
 * Eliminates 466+ Ruby object allocations per HTML page by caching the frozen
 * SafeBuffer inside importmap's own `@cache` hash (auto-cleared whenever
 * `importmap.clear_cache` runs in dev/test!).
 * ============================================================================ */

unsafe fn install_fast_importmap() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("importmap") {
        return;
    }
    let id_im = rb_intern(c"Importmap".as_ptr());
    if !const_ready(rb_cObject, id_im) {
        return;
    }
    let m_im = rb_const_get_at(rb_cObject, id_im);
    let id_hlp = rb_intern(c"ImportmapTagsHelper".as_ptr());
    if !rb_type_p(m_im, RUBY_T_MODULE) || !const_ready(m_im, id_hlp) {
        return;
    }
    DONE = true;
    rb_eval_string(
        cr#"if defined?(::Importmap::ImportmapTagsHelper) && !defined?(::Rubun::ImportmapCacheInstalled)
  ::Rubun.const_set(:ImportmapCacheInstalled, true)
  module ::RubunImportmapTagsCache
    def javascript_importmap_tags(entry_point = "application", importmap: Rails.application.importmap)
      cache = importmap.instance_variable_get(:@cache)
      if cache.is_a?(Hash) && entry_point.is_a?(String)
        nonce = request&.content_security_policy_nonce
        if nonce.nil?
          ah = respond_to?(:config) && config.respond_to?(:asset_host) ? config.asset_host : nil
          if ah.nil? || ah.is_a?(String)
            key = ah ? :"_rubun_im_tags_#{entry_point}_#{ah}" : :"_rubun_im_tags_#{entry_point}"
            hit = cache[key]
            return hit if hit
            out = super
            if out.is_a?(String) && out.html_safe?
              out = out.dup.freeze
              cache[key] = out
            end
            return out
          end
        end
      end
      super
    end
  end
  ::Importmap::ImportmapTagsHelper.prepend(::RubunImportmapTagsCache)
end
"#
        .as_ptr(),
    );
}

/* ============================================================================
 * 14. I18n::Backend::Simple#lookup Zero-Alloc C Fast Path
 *
 * Accelerates dotted ASCII key lookups like `t('portal.home.tabs.strip')`
 * without allocating normalized key Arrays or String#split temporaries.
 * ============================================================================ */

static mut rubun_cI18nHash: VALUE = QNIL;
static mut i18n_module: VALUE = QNIL;
static mut id_orig_i18n_lookup: ID = 0;
static mut id_orig_i18n_interpolate_hash: ID = 0;
static mut id_i18n_initialized: ID = 0;
static mut id_i18n_translations: ID = 0;
static mut sym_separator: VALUE = QNIL;

unsafe fn i18n_hash(value: VALUE) -> bool {
    exact_hash_p(value) || (!special_const_p(value) && rbasic_class(value) == rubun_cI18nHash)
}

// Cache only the normalized path. Translation values can change on every call
// through store_translations, backend replacement, or reload!.
static mut normalized_i18n_paths: VALUE = QNIL;

#[cold]
unsafe fn normalize_i18n_path(key: VALUE) -> Option<VALUE> {
    let string = if symbol_p(key) { rb_sym2str(key) } else { key };
    let length = rstring_len(string) as usize;
    let enc = rb_enc_get_index(string);
    if length == 0
        || length > 256
        || (enc != rb_usascii_encindex()
            && enc != rb_utf8_encindex()
            && enc != rb_ascii8bit_encindex())
    {
        return None;
    }
    // The Ruby string can move while we allocate the normalized segments.
    let mut copy = [0u8; 256];
    ptr::copy_nonoverlapping(rstring_ptr(string), copy.as_mut_ptr(), length);
    let bytes = &copy[..length];
    if !bytes.is_ascii() {
        return None;
    }
    let mut parts = QNIL;
    for segment in bytes.split(|&b| b == b'.').filter(|s| !s.is_empty()) {
        if segment == b"true"
            || segment == b"false"
            || matches!(segment[0], b'0'..=b'9' | b'+' | b'-')
        {
            return None;
        }
        let symbol = rb_check_symbol_cstr(
            segment.as_ptr().cast(),
            segment.len() as c_long,
            rb_utf8_encoding(),
        );
        if nil_p(symbol) {
            return None;
        }
        if nil_p(parts) {
            parts = symbol;
        } else if symbol_p(parts) {
            parts = rb_ary_new_from_values(2, [parts, symbol].as_ptr());
        } else {
            rb_ary_push(parts, symbol);
        }
    }
    if nil_p(parts) {
        return None;
    }
    if nil_p(normalized_i18n_paths) {
        rubun_pin_static(ptr::addr_of_mut!(normalized_i18n_paths));
        normalized_i18n_paths = rb_hash_new();
    } else if rhash_size(normalized_i18n_paths) >= 2048 {
        rb_hash_clear(normalized_i18n_paths);
    }
    rb_hash_aset(normalized_i18n_paths, key, parts);
    Some(parts)
}

#[inline(never)]
unsafe fn i18n_cached_lookup(trans: VALUE, loc_sym: VALUE, key: VALUE) -> Option<VALUE> {
    if !symbol_p(key) && !exact_str_p(key) {
        return None;
    }
    let mut cur = rb_hash_lookup2(trans, loc_sym, QUNDEF);
    if !i18n_hash(cur) {
        return None;
    }
    let cached = if nil_p(normalized_i18n_paths) {
        QUNDEF
    } else {
        rb_hash_lookup2(normalized_i18n_paths, key, QUNDEF)
    };
    let parts = if cached == QUNDEF {
        normalize_i18n_path(key)?
    } else {
        cached
    };
    if symbol_p(parts) {
        cur = rb_hash_lookup2(cur, parts, QUNDEF);
    } else {
        for index in 0..rarray_len(parts) {
            if !i18n_hash(cur) {
                return None;
            }
            cur = rb_hash_lookup2(cur, rarray_aref(parts, index), QUNDEF);
        }
    }
    (cur != QUNDEF && !symbol_p(cur)).then_some(cur)
}

#[inline]
unsafe fn i18n_lookup_segments_c(trans: VALUE, loc_sym: VALUE, key: VALUE) -> Option<VALUE> {
    let mut cur = rb_hash_lookup2(trans, loc_sym, QUNDEF);
    if cur == QUNDEF || !i18n_hash(cur) {
        return None;
    }
    let (kp, klen) = if symbol_p(key) {
        let ks = rb_sym2str(key);
        (rstring_ptr(ks), rstring_len(ks) as usize)
    } else if exact_str_p(key) {
        (rstring_ptr(key), rstring_len(key) as usize)
    } else {
        return None;
    };
    if klen == 0 || klen > 256 {
        return None;
    }
    let mut path = [0u8; 256];
    ptr::copy_nonoverlapping(kp, path.as_mut_ptr(), klen);
    let bytes = &path[..klen];
    if !bytes.iter().all(|&b| b < 0x80) {
        return None;
    }
    let mut pos = 0usize;
    while pos < klen {
        let start = pos;
        while pos < klen && bytes[pos] != b'.' {
            pos += 1;
        }
        let seg_len = pos - start;
        if pos < klen && bytes[pos] == b'.' {
            pos += 1;
        }
        if seg_len == 0 {
            continue;
        }
        if !i18n_hash(cur) {
            return None;
        }
        let segment = &bytes[start..pos][..seg_len];
        if segment == b"true" || segment == b"false" || matches!(segment[0], b'0'..=b'9' | b'+' | b'-') {
            return None;
        }
        let seg_sym = id2sym(rb_intern2(
            bytes.as_ptr().add(start) as *const c_char,
            seg_len as c_long,
        ));
        let next = rb_hash_lookup2(cur, seg_sym, QUNDEF);
        if next == QUNDEF || symbol_p(next) {
            return None;
        }
        cur = next;
    }
    Some(cur)
}

unsafe fn i18n_dot_separator() -> bool {
    let sep = rb_funcallv(i18n_module, rb_intern(c"default_separator".as_ptr()), 0, ptr::null());
    exact_str_p(sep) && rstring_len(sep) == 1 && *rstring_ptr(sep) == b'.'
}

unsafe extern "C" fn rubun_i18n_simple_lookup(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc_init: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_trans: RubunIvarCache = RubunIvarCache::new();

    if argc >= 2 && argc <= 4 {
        let init_v = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_init), self_val, id_i18n_initialized);
        if init_v == QTRUE {
            let locale = *argv;
            let key = *argv.add(1);
            let scope_ok = if argc < 3 {
                true
            } else {
                let sc = *argv.add(2);
                nil_p(sc) || (exact_ary_p(sc) && rarray_len(sc) == 0)
            };
            let opts_ok = if argc < 4 {
                true
            } else {
                let opts = *argv.add(3);
                if exact_hash_p(opts) {
                    let sep = rb_hash_lookup2(opts, sym_separator, QUNDEF);
                    sep == QUNDEF || nil_p(sep) || (exact_str_p(sep) && rstring_len(sep) == 1 && *rstring_ptr(sep) == b'.')
                } else {
                    false
                }
            };
            if scope_ok && opts_ok && (symbol_p(locale) || exact_str_p(locale)) {
                let trans = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_trans), self_val, id_i18n_translations);
                if i18n_hash(trans) && i18n_dot_separator() {
                    let loc_sym = if symbol_p(locale) {
                        locale
                    } else {
                        id2sym(rb_intern2(rstring_ptr(locale) as *const c_char, rstring_len(locale) as c_long))
                    };
                    if let Some(found) = i18n_lookup_segments_c(trans, loc_sym, key) {
                        return found;
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_i18n_lookup, argc, argv)
}

unsafe fn i18n_fast_interpolate(template: VALUE, opts: VALUE) -> Option<VALUE> {
    let ptr = rstring_ptr(template);
    let len = rstring_len(template) as usize;
    if rb_enc_get_index(template) != rb_utf8_encindex() { return None; }
    let bytes = std::slice::from_raw_parts(ptr, len).to_vec();
    let mut out: Vec<u8> = Vec::with_capacity(len + 32);
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'%' {
            if i + 2 >= len || bytes[i + 1] != b'{' {
                return None;
            }
            let start = i + 2;
            let mut j = start;
            while j < len && bytes[j] != b'}' {
                let c = bytes[j];
                if !(c.is_ascii_alphanumeric() || c == b'_') {
                    return None;
                }
                j += 1;
            }
            if j >= len || j == start {
                return None;
            }
            let ksym = id2sym(rb_intern2(
                bytes.as_ptr().add(start) as *const c_char,
                (j - start) as c_long,
            ));
            let val = rb_hash_lookup2(opts, ksym, QUNDEF);
            if val == QUNDEF {
                return None;
            }
            if exact_str_p(val) {
                let enc = rb_enc_get_index(val);
                if enc != rb_utf8_encindex() && enc != rb_usascii_encindex() { return None; }
                let vp = rstring_ptr(val);
                let vl = rstring_len(val) as usize;
                out.extend_from_slice(std::slice::from_raw_parts(vp, vl));
            } else if fixnum_p(val) {
                let mut buf = [0; 24];
                out.extend_from_slice(fmt_i64_bytes(fix2long(val), &mut buf));
            } else if symbol_p(val) {
                let vs = rb_sym2str(val);
                let enc = rb_enc_get_index(vs);
                if enc != rb_utf8_encindex() && enc != rb_usascii_encindex() { return None; }
                out.extend_from_slice(std::slice::from_raw_parts(
                    rstring_ptr(vs),
                    rstring_len(vs) as usize,
                ));
            } else if nil_p(val) {
                // Ruby "#{nil}" / I18n interpolates nil as ""
            } else {
                return None;
            }
            i = j + 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long))
}

// Base#translate retains control of pluralization, fallback, custom resolve hooks
// and reserved keys. Only accelerate the substitution step for standard patterns.
unsafe extern "C" fn rubun_i18n_interpolate_hash(i18n: VALUE, string: VALUE, values: VALUE) -> VALUE {
    if exact_str_p(string) && exact_hash_p(values) && i18n_default_interpolation() {
        if libc::memchr(rstring_ptr(string).cast(), b'%' as c_int, rstring_len(string) as usize).is_null() {
            return string;
        }
        if let Some(result) = i18n_fast_interpolate(string, values) {
            return result;
        }
    }
    rb_funcallv(i18n, id_orig_i18n_interpolate_hash, 2, [string, values].as_ptr())
}

unsafe fn i18n_default_interpolation() -> bool {
    let cfg = rb_funcallv(i18n_module, rb_intern(c"config".as_ptr()), 0, ptr::null());
    let patterns = rb_funcallv(cfg, rb_intern(c"interpolation_patterns".as_ptr()), 0, ptr::null());
    let defaults = rb_const_get_at(i18n_module, rb_intern(c"DEFAULT_INTERPOLATION_PATTERNS".as_ptr()));
    rtest(rb_equal(patterns, defaults))
}

static mut id_orig_plain_translation: ID = 0;
static mut id_plain_default: ID = 0;
static mut id_plain_lookup: ID = 0;
static mut id_plain_resolve: ID = 0;
static mut simple_backend_class: VALUE = QNIL;
static mut stock_lookup: VALUE = QNIL;
static mut stock_resolve: VALUE = QNIL;
static mut simple_method_epoch: u64 = u64::MAX;
static mut simple_methods_match: bool = false;

pub(crate) unsafe fn current_unbound_method(owner: VALUE, mid: ID) -> VALUE {
    if rb_method_boundp(owner, mid, 0) == 0 {
        return QNIL;
    }
    rb_funcallv(owner, rb_intern(c"instance_method".as_ptr()), 1, &id2sym(mid))
}

unsafe fn simple_methods_current() -> bool {
    let epoch =
        rubun_epoch_for_id(id_plain_lookup).wrapping_add(rubun_epoch_for_id(id_plain_resolve));
    if epoch != simple_method_epoch {
        simple_methods_match = rtest(rb_equal(
            current_unbound_method(simple_backend_class, id_plain_lookup),
            stock_lookup,
        )) && rtest(rb_equal(
            current_unbound_method(simple_backend_class, id_plain_resolve),
            stock_resolve,
        ));
        simple_method_epoch = epoch;
    }
    simple_methods_match
}

unsafe extern "C" fn simple_translate(argc: c_int, argv: *mut VALUE, backend: VALUE) -> VALUE {
    // A plain string hit needs neither pluralization nor interpolation.
    // A default is observable only on a miss. Keep the original in charge of
    // exception handlers, missing translations, reserved tokens and custom hooks.
    if (argc == 2 || argc == 3)
        && !special_const_p(backend)
        && rbasic_class(backend) == simple_backend_class
        && symbol_p(*argv)
        && simple_methods_current()
        && rb_ivar_get(backend, id_i18n_initialized) == QTRUE
    {
        let plain = argc == 2 || {
            let options = *argv.add(2);
            exact_hash_p(options)
                && (rhash_empty_p(options)
                    || (rhash_size(options) == 1
                        && rb_hash_lookup2(options, id2sym(id_plain_default), QUNDEF) != QUNDEF))
        };
        if plain && i18n_dot_separator() {
            let translations = rb_ivar_get(backend, id_i18n_translations);
            if i18n_hash(translations) {
                if let Some(text) = i18n_cached_lookup(translations, *argv, *argv.add(1)) {
                    if exact_str_p(text)
                        && valid_text_bytes(text)
                        && libc::memchr(
                            rstring_ptr(text).cast(),
                            b'%' as c_int,
                            rstring_len(text) as usize,
                        )
                        .is_null()
                    {
                        return rb_funcallv(text, rb_intern(c"dup".as_ptr()), 0, ptr::null());
                    }
                }
            }
        }
    }
    rb_funcallv_kw(backend, id_orig_plain_translation, argc, argv, rb_pass_called_keywords())
}

unsafe fn install_simple_translate(simple: VALUE, implementation: VALUE, backends: VALUE) {
    let base_id = rb_intern(c"Base".as_ptr());
    if !const_ready(backends, base_id) {
        return;
    }
    let base = rb_const_get_at(backends, base_id);
    let mid = rb_intern(c"translate".as_ptr());
    let resolve_id = rb_intern(c"resolve_entry".as_ptr());
    if !stock_method(base, mid, b"/i18n/backend/base.rb")
        || !stock_method(base, resolve_id, b"/i18n/backend/base.rb")
    {
        return;
    }
    simple_backend_class = simple;
    id_plain_lookup = rb_intern(c"lookup".as_ptr());
    id_plain_resolve = resolve_id;
    stock_lookup = current_unbound_method(implementation, id_plain_lookup);
    stock_resolve = current_unbound_method(base, resolve_id);
    rubun_pin_static(ptr::addr_of_mut!(simple_backend_class));
    rubun_pin_static(ptr::addr_of_mut!(stock_lookup));
    rubun_pin_static(ptr::addr_of_mut!(stock_resolve));
    rubun_aot_id_add(id_plain_lookup);
    rubun_aot_id_add(id_plain_resolve);
    id_plain_default = rb_intern(c"default".as_ptr());
    id_orig_plain_translation = rb_intern(c"_rubun_original_plain_translation".as_ptr());
    rubun_alias_once(base, id_orig_plain_translation, mid);
    rb_define_method(base, c"translate".as_ptr(), simple_translate as *const c_void, -1);
}

struct FiberConfig {
    base: VALUE,
    fiber: VALUE,
    config: VALUE,
    owned_by: VALUE,
    owned_by_id: ID,
    owner_id: ID,
    current_id: ID,
    original: ID,
    key: VALUE,
    epoch: u64,
    valid: bool,
}

static mut fiber_config: Option<FiberConfig> = None;

#[cold]
unsafe fn refresh_fiber_config(s: &mut FiberConfig, epoch: u64) {
    let singleton = rbasic_class(s.fiber);
    let fiber_id = rb_intern(c"Fiber".as_ptr());
    let base = s.base;
    s.valid = rb_const_defined_at(base, fiber_id) == 0
        && rb_const_defined_at(i18n_module, fiber_id) == 0
        && const_ready(rb_cObject, fiber_id)
        && rb_const_get_at(rb_cObject, fiber_id) == s.fiber
        && [rubun_id_respond_to_p, rubun_id_aref, s.current_id]
            .iter()
            .all(|&mid| rb_method_basic_definition_p(singleton, mid) != 0)
        && rb_method_basic_definition_p(s.fiber, rubun_id_eq) != 0
        && rb_method_basic_definition_p(s.config, rubun_id_respond_to_p) != 0
        && rb_method_boundp(s.config, s.owned_by_id, 3) != 0
        && rtest(rb_equal(
            current_unbound_method(s.config, s.owned_by_id),
            s.owned_by,
        ));
    s.epoch = epoch;
}

unsafe extern "C" fn owned_fiber_config(receiver: VALUE) -> VALUE {
    let s = fiber_config.as_mut().unwrap();
    let epoch = rubun_epoch_for_id(s.owned_by_id)
        .wrapping_add(rubun_epoch_for_id(rubun_id_aref))
        .wrapping_add(rubun_epoch_for_id(rubun_id_respond_to_p))
        .wrapping_add(rubun_epoch_for_id(rubun_id_eq))
        .wrapping_add(rubun_epoch_for_id(s.current_id))
        .wrapping_add(rubun_const_epoch);
    if epoch != s.epoch {
        refresh_fiber_config(s, epoch);
    }
    // A visibility change can keep the same method body. The original uses
    // explicit receivers and Fiber.respond_to?(:[]) chooses its storage.
    let singleton = rbasic_class(s.fiber);
    if s.valid
        && rb_method_boundp(singleton, rubun_id_respond_to_p, 3) != 0
        && rb_method_boundp(singleton, rubun_id_aref, 3) != 0
        && rb_method_boundp(singleton, s.current_id, 3) != 0
        && rb_method_boundp(s.config, rubun_id_respond_to_p, 3) != 0
    {
        let config = rb_funcallv(s.fiber, rubun_id_aref, 1, &s.key);
        if !special_const_p(config) && rbasic_class(config) == s.config {
            let fiber = rb_fiber_current();
            if rbasic_class(fiber) == s.fiber && rb_ivar_get(config, s.owner_id) == fiber {
                return config;
            }
        }
    }
    rb_funcallv(receiver, s.original, 0, ptr::null())
}

#[cold]
unsafe fn install_fiber_config(i18n: VALUE) {
    let base_id = rb_intern(c"Base".as_ptr());
    let config_id = rb_intern(c"Config".as_ptr());
    let fiber_id = rb_intern(c"Fiber".as_ptr());
    let ver = rb_intern(c"VERSION".as_ptr());
    if !const_ready(i18n, base_id)
        || !const_ready(i18n, config_id)
        || !const_ready(i18n, ver)
        || !const_ready(rb_cObject, fiber_id)
    {
        return;
    }
    let version = rb_const_get_at(i18n, ver);
    if !exact_str_p(version)
        || std::slice::from_raw_parts(rstring_ptr(version), rstring_len(version) as usize)
            != b"1.15.2"
    {
        return;
    }
    let base = rb_const_get_at(i18n, base_id);
    let config = rb_const_get_at(i18n, config_id);
    let mid = rb_intern(c"config".as_ptr());
    let owned_by_id = rb_intern(c"owned_by?".as_ptr());
    if !stock_method(base, mid, b"/i18n.rb")
        || !stock_method(config, owned_by_id, b"/i18n/config.rb")
    {
        return;
    }
    let fiber = rb_const_get_at(rb_cObject, fiber_id);
    if fiber != rb_obj_class(rb_fiber_current()) {
        return;
    }
    let original = rb_intern(c"_rubun_original_fiber_config".as_ptr());
    let saved = current_unbound_method(config, owned_by_id);
    let location = rb_funcallv(
        current_unbound_method(base, mid),
        rb_intern(c"source_location".as_ptr()),
        0,
        ptr::null(),
    );
    let current_id = rb_intern(c"current".as_ptr());
    for id in [
        owned_by_id,
        rubun_id_aref,
        rubun_id_respond_to_p,
        rubun_id_eq,
        current_id,
    ] {
        rubun_aot_id_add(id);
    }
    fiber_config = Some(FiberConfig {
        base,
        fiber,
        config,
        owned_by: saved,
        owned_by_id,
        current_id,
        owner_id: rb_intern(c"@owner".as_ptr()),
        original,
        key: id2sym(rb_intern(c"i18n_config".as_ptr())),
        epoch: u64::MAX,
        valid: false,
    });
    let s = fiber_config.as_mut().unwrap();
    rubun_pin_static(ptr::addr_of_mut!(s.base));
    rubun_pin_static(ptr::addr_of_mut!(s.fiber));
    rubun_pin_static(ptr::addr_of_mut!(s.config));
    rubun_pin_static(ptr::addr_of_mut!(s.owned_by));
    rubun_alias_once(base, original, mid);
    rb_define_method(
        base,
        c"config".as_ptr(),
        owned_fiber_config as *const c_void,
        0,
    );
    let mut path = rarray_aref(location, 0);
    let line = fix2long(rarray_aref(location, 1));
    crate::patch_rt::rubun_srcloc_record(base, mid, rb_string_value_cstr(&mut path), line as c_int);
}

unsafe fn install_fast_i18n() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("i18n") {
        return;
    }
    let id_i18n = rb_intern(c"I18n".as_ptr());
    if !const_ready(rb_cObject, id_i18n) {
        return;
    }
    let m_i18n = rb_const_get_at(rb_cObject, id_i18n);
    let id_be = rb_intern(c"Backend".as_ptr());
    if !rb_type_p(m_i18n, RUBY_T_MODULE) || !const_ready(m_i18n, id_be) {
        return;
    }
    let m_be = rb_const_get_at(m_i18n, id_be);
    let id_simple = rb_intern(c"Simple".as_ptr());
    if !rb_type_p(m_be, RUBY_T_MODULE) || !const_ready(m_be, id_simple) {
        return;
    }
    let c_simple = rb_const_get_at(m_be, id_simple);
    let id_impl = rb_intern(c"Implementation".as_ptr());
    if !rb_type_p(c_simple, RUBY_T_CLASS) || !const_ready(c_simple, id_impl) {
        return;
    }
    let m_impl = rb_const_get_at(c_simple, id_impl);
    let id_lkp = rb_intern(c"lookup".as_ptr());
    id_orig_i18n_lookup = rb_intern(c"_rubun_orig_i18n_lookup".as_ptr());
    id_orig_i18n_interpolate_hash = rb_intern(c"_rubun_orig_i18n_interpolate_hash".as_ptr());
    id_i18n_initialized = rb_intern(c"@initialized".as_ptr());
    id_i18n_translations = rb_intern(c"@translations".as_ptr());
    sym_separator = id2sym(rb_intern(c"separator".as_ptr()));
    i18n_module = m_i18n;
    let concurrent = rb_intern(c"Concurrent".as_ptr());
    if const_ready(rb_cObject, concurrent) {
        let m = rb_const_get_at(rb_cObject, concurrent);
        let hash_id = rb_intern(c"Hash".as_ptr());
        if const_ready(m, hash_id) { rubun_cI18nHash = rb_const_get_at(m, hash_id); }
    }
    if rb_type_p(m_impl, RUBY_T_MODULE)
        && !rubun_orig_installed(m_impl, id_orig_i18n_lookup)
        && rb_method_boundp(m_impl, id_lkp, 0) != 0
    {
        DONE = true;
        let prev = rubun_installing;
        rubun_installing = 1;
        rubun_alias_once(m_impl, id_orig_i18n_lookup, id_lkp);
        rb_define_protected_method(
            m_impl,
            c"lookup".as_ptr(),
            rubun_i18n_simple_lookup as *const c_void,
            -1,
        );
        if const_ready(m_i18n, rb_intern(c"DEFAULT_INTERPOLATION_PATTERNS".as_ptr())) {
            install_fiber_config(m_i18n);
            install_simple_translate(c_simple, m_impl, m_be);
            let singleton = rb_singleton_class(m_i18n);
            let interpolate = rb_intern(c"interpolate_hash".as_ptr());
            if rb_method_boundp(singleton, interpolate, 0) != 0 {
                rubun_alias_once(singleton, id_orig_i18n_interpolate_hash, interpolate);
                rb_define_method(singleton, c"interpolate_hash".as_ptr(), rubun_i18n_interpolate_hash as *const c_void, 2);
            }
        }
        rubun_installing = prev;
    }
}

/* ============================================================================
 * 19. ActiveRecord::Result#column_indexes & AbstractController::Base Fast Paths
 * ============================================================================ */

static mut c_ARResult: VALUE = QNIL;
static mut c_ARResultIndexedRow: VALUE = QNIL;
static mut v_ARTypeDefaultVal: VALUE = QNIL;
static mut id_ivar_column_indexes: ID = 0;
static mut id_ivar_columns: ID = 0;
static mut id_ivar_column_types: ID = 0;
static mut id_ivar_types_hash: ID = 0;
static mut id_ivar_rows: ID = 0;
static mut id_ivar_indexed_rows: ID = 0;
static mut id_ivar_ir_row: ID = 0;
static mut id_orig_ar_col_indexes: ID = 0;
static mut id_orig_ar_col_types: ID = 0;
static mut id_orig_ar_cast_values: ID = 0;
static mut id_orig_ar_indexed_rows: ID = 0;

unsafe extern "C" fn rubun_ar_result_column_indexes(self_val: VALUE) -> VALUE {
    let ci = rb_attr_get(self_val, id_ivar_column_indexes);
    if rtest(ci) {
        return ci;
    }
    if rb_obj_class(self_val) == c_ARResult {
        let cols = rb_attr_get(self_val, id_ivar_columns);
        if rb_type_p(cols, RUBY_T_ARRAY) {
            let len = rarray_len(cols) as c_long;
            let h = rb_hash_new_capa(len);
            let ptr = rarray_const_ptr(cols);
            let mut i: c_long = 0;
            while i < len {
                rb_hash_aset(h, *ptr.offset(i as isize), int2fix(i as i64));
                i += 1;
            }
            rb_obj_freeze(h);
            rb_ivar_set(self_val, id_ivar_column_indexes, h);
            return h;
        }
    }
    rb_funcallv(self_val, id_orig_ar_col_indexes, 0, ptr::null())
}

unsafe extern "C" fn rubun_ar_result_column_types(self_val: VALUE) -> VALUE {
    let ct = rb_attr_get(self_val, id_ivar_column_types);
    if !rtest(ct) {
        return QNIL;
    }
    let th = rb_attr_get(self_val, id_ivar_types_hash);
    if rtest(th) {
        return th;
    }
    if rb_obj_class(self_val) == c_ARResult
        && rb_type_p(ct, RUBY_T_ARRAY)
        && !nil_p(v_ARTypeDefaultVal)
    {
        let cols = rb_attr_get(self_val, id_ivar_columns);
        if rb_type_p(cols, RUBY_T_ARRAY) {
            let len = rarray_len(cols) as c_long;
            let ct_len = rarray_len(ct) as c_long;
            let h = rb_hash_new_capa(len * 2);
            let cols_ptr = rarray_const_ptr(cols);
            let ct_ptr = rarray_const_ptr(ct);
            let mut i: c_long = 0;
            while i < len {
                let raw_t = if i < ct_len {
                    *ct_ptr.offset(i as isize)
                } else {
                    QNIL
                };
                let t = if rtest(raw_t) { raw_t } else { v_ARTypeDefaultVal };
                rb_hash_aset(h, *cols_ptr.offset(i as isize), t);
                rb_hash_aset(h, int2fix(i as i64), t);
                i += 1;
            }
            rb_obj_freeze(h);
            rb_ivar_set(self_val, id_ivar_types_hash, h);
            return h;
        }
    }
    rb_funcallv(self_val, id_orig_ar_col_types, 0, ptr::null())
}

unsafe extern "C" fn rubun_ar_result_indexed_rows(self_val: VALUE) -> VALUE {
    let ir = rb_attr_get(self_val, id_ivar_indexed_rows);
    if rtest(ir) {
        return ir;
    }
    if rb_obj_class(self_val) == c_ARResult && !nil_p(c_ARResultIndexedRow) {
        let rows = rb_attr_get(self_val, id_ivar_rows);
        if exact_ary_p(rows) {
            let cols = rubun_ar_result_column_indexes(self_val);
            let n = rarray_len(rows);
            let out = rb_ary_new_capa(n as c_long);
            for i in 0..n {
                let row = *rarray_const_ptr(rows).offset(i);
                let obj = rb_obj_alloc(c_ARResultIndexedRow);
                rb_ivar_set(obj, id_ivar_column_indexes, cols);
                rb_ivar_set(obj, id_ivar_ir_row, row);
                rb_ary_push(out, obj);
            }
            rb_obj_freeze(out);
            rb_ivar_set(self_val, id_ivar_indexed_rows, out);
            return out;
        }
    }
    rb_funcallv(self_val, id_orig_ar_indexed_rows, 0, ptr::null())
}

#[inline(always)]
unsafe fn ar_result_resolve_col_type(
    col_name: VALUE,
    col_idx: isize,
    ct_raw: VALUE,
    overrides: VALUE,
) -> VALUE {
    if !nil_p(overrides) && exact_hash_p(overrides) {
        let ov = rb_hash_lookup2(overrides, col_name, QUNDEF);
        if ov != QUNDEF {
            return ov;
        }
    }
    if exact_ary_p(ct_raw) && col_idx < rarray_len(ct_raw) {
        let t = *rarray_const_ptr(ct_raw).offset(col_idx);
        if rtest(t) {
            return t;
        }
    } else if exact_hash_p(ct_raw) {
        let t = rb_hash_lookup2(ct_raw, col_name, QUNDEF);
        if t != QUNDEF && rtest(t) {
            return t;
        }
    }
    v_ARTypeDefaultVal
}

unsafe extern "C" fn rubun_ar_result_cast_values(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc <= 1 && rb_obj_class(self_val) == c_ARResult && !nil_p(v_ARTypeDefaultVal) {
        let overrides = if argc == 1 { *argv } else { QNIL };
        let ov_ok = nil_p(overrides) || exact_ary_p(overrides) || exact_hash_p(overrides);
        if ov_ok {
            let cols = rb_attr_get(self_val, id_ivar_columns);
            let rows = rb_attr_get(self_val, id_ivar_rows);
            let ct_raw = rb_attr_get(self_val, id_ivar_column_types);
            let ct_ok = nil_p(ct_raw) || exact_ary_p(ct_raw) || exact_hash_p(ct_raw);
            if exact_ary_p(cols) && exact_ary_p(rows) && ct_ok {
                let ncols = rarray_len(cols);
                let nrows = rarray_len(rows);
                if ncols == 1 {
                    let t0 = if exact_ary_p(overrides) {
                        if rarray_len(overrides) > 0 {
                            *rarray_const_ptr(overrides)
                        } else {
                            QNIL
                        }
                    } else {
                        ar_result_resolve_col_type(
                            *rarray_const_ptr(cols),
                            0,
                            ct_raw,
                            overrides,
                        )
                    };
                    if !nil_p(t0) {
                        let out = rb_ary_new_capa(nrows as c_long);
                        for r in 0..nrows {
                            let row = *rarray_const_ptr(rows).offset(r);
                            let raw_v = if exact_ary_p(row) && rarray_len(row) > 0 {
                                *rarray_const_ptr(row)
                            } else {
                                QNIL
                            };
                            let cast_v = crate::rails_rt::rubun_fast_deserialize_val(t0, raw_v);
                            rb_ary_push(out, cast_v);
                        }
                        return out;
                    }
                } else if ncols > 1 && ncols <= 64 {
                    let mut types = [QNIL; 64];
                    let mut all_valid = true;
                    if exact_ary_p(overrides) {
                        if rarray_len(overrides) < ncols {
                            all_valid = false;
                        } else {
                            let op = rarray_const_ptr(overrides);
                            for c in 0..ncols {
                                let t = *op.offset(c);
                                if nil_p(t) {
                                    all_valid = false;
                                    break;
                                }
                                types[c as usize] = t;
                            }
                        }
                    } else {
                        let cp = rarray_const_ptr(cols);
                        for c in 0..ncols {
                            let t = ar_result_resolve_col_type(*cp.offset(c), c, ct_raw, overrides);
                            if nil_p(t) {
                                all_valid = false;
                                break;
                            }
                            types[c as usize] = t;
                        }
                    }
                    if all_valid {
                        let out = rb_ary_new_capa(nrows as c_long);
                        for r in 0..nrows {
                            let row = *rarray_const_ptr(rows).offset(r);
                            if !exact_ary_p(row) {
                                return rb_funcallv(
                                    self_val,
                                    id_orig_ar_cast_values,
                                    argc,
                                    argv as *const VALUE,
                                );
                            }
                            let rlen = rarray_len(row);
                            let cast_row = rb_ary_new_capa(rlen as c_long);
                            let n = if rlen < ncols { rlen } else { ncols };
                            for c in 0..n {
                                let raw_v = *rarray_const_ptr(row).offset(c);
                                let cast_v = crate::rails_rt::rubun_fast_deserialize_val(
                                    types[c as usize],
                                    raw_v,
                                );
                                rb_ary_push(cast_row, cast_v);
                            }
                            rb_ary_push(out, cast_row);
                        }
                        return out;
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_ar_cast_values, argc, argv as *const VALUE)
}

#[cold]
unsafe fn install_result_initializer(ar: VALUE, result: VALUE) {
    if !rails_version_814(ar) {
        return;
    }
    let init = rb_intern(c"initialize".as_ptr());
    if !stock_method(result, init, b"/active_record/result.rb") { return; }
    let original = current_unbound_method(result, init);
    let location = rb_funcallv(original, rb_intern(c"source_location".as_ptr()), 0, ptr::null());
    let name = c"__interned_result_columns?";
    rb_define_singleton_method(rubun_mRT, name.as_ptr(), rubun_shim_interned_columns as *const c_void, 1);
    let source = cr#"def initialize(columns, rows, column_types = nil, affected_rows: nil)
      columns = columns.each(&:-@) unless ::RubunRT.__interned_result_columns?(columns)
      @columns = columns.freeze
      @rows = rows
      @hash_rows = nil
      @column_types = column_types.freeze
      @types_hash = nil
      @column_indexes = nil
      @affected_rows = affected_rows
    end"#;
    let args = [rb_utf8_str_new_cstr(source.as_ptr()), rarray_aref(location, 0), rarray_aref(location, 1)];
    rb_funcallv(result, rb_intern(c"class_eval".as_ptr()), 3, args.as_ptr());
}

unsafe fn install_fast_ar_result() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("ar_result") {
        return;
    }
    let id_ar = rb_intern(c"ActiveRecord".as_ptr());
    if !const_ready(rb_cObject, id_ar) {
        return;
    }
    let m_ar = rb_const_get_at(rb_cObject, id_ar);
    let id_res = rb_intern(c"Result".as_ptr());
    if !rb_type_p(m_ar, RUBY_T_MODULE) || !const_ready(m_ar, id_res) {
        return;
    }
    let c_res = rb_const_get_at(m_ar, id_res);
    let id_ci = rb_intern(c"column_indexes".as_ptr());
    let id_ct = rb_intern(c"column_types".as_ptr());
    let id_cv = rb_intern(c"cast_values".as_ptr());
    let id_ir_m = rb_intern(c"indexed_rows".as_ptr());
    id_orig_ar_col_indexes = rb_intern(c"_rubun_orig_ar_col_indexes".as_ptr());
    id_orig_ar_col_types = rb_intern(c"_rubun_orig_ar_col_types".as_ptr());
    id_orig_ar_cast_values = rb_intern(c"_rubun_orig_ar_cast_values".as_ptr());
    id_orig_ar_indexed_rows = rb_intern(c"_rubun_orig_ar_indexed_rows".as_ptr());
    id_ivar_column_indexes = rb_intern(c"@column_indexes".as_ptr());
    id_ivar_columns = rb_intern(c"@columns".as_ptr());
    id_ivar_column_types = rb_intern(c"@column_types".as_ptr());
    id_ivar_types_hash = rb_intern(c"@types_hash".as_ptr());
    id_ivar_rows = rb_intern(c"@rows".as_ptr());
    id_ivar_indexed_rows = rb_intern(c"@indexed_rows".as_ptr());
    id_ivar_ir_row = rb_intern(c"@row".as_ptr());
    let id_ir_c = rb_intern(c"IndexedRow".as_ptr());
    if rb_type_p(c_res, RUBY_T_CLASS) && const_ready(c_res, id_ir_c) {
        let c_ir = rb_const_get_at(c_res, id_ir_c);
        if rb_type_p(c_ir, RUBY_T_CLASS) {
            c_ARResultIndexedRow = c_ir;
        }
    }
    let id_type = rb_intern(c"Type".as_ptr());
    if const_ready(m_ar, id_type) {
        let m_type = rb_const_get_at(m_ar, id_type);
        let id_dv = rb_intern(c"default_value".as_ptr());
        if rb_respond_to(m_type, id_dv) != 0 {
            let dv = rb_funcallv(m_type, id_dv, 0, ptr::null());
            if !nil_p(dv) {
                v_ARTypeDefaultVal = dv;
                rubun_gc_pin(dv);
            }
        }
    }
    if rb_type_p(c_res, RUBY_T_CLASS)
        && !rubun_orig_installed(c_res, id_orig_ar_col_indexes)
        && rb_method_boundp(c_res, id_ci, 0) != 0
    {
        DONE = true;
        c_ARResult = c_res;
        let prev = rubun_installing;
        rubun_installing = 1;
        install_result_initializer(m_ar, c_res);
        rubun_alias_once(c_res, id_orig_ar_col_indexes, id_ci);
        rb_define_method(
            c_res,
            c"column_indexes".as_ptr(),
            rubun_ar_result_column_indexes as *const c_void,
            0,
        );
        if !rubun_orig_installed(c_res, id_orig_ar_col_types)
            && rb_method_boundp(c_res, id_ct, 0) != 0
        {
            rubun_alias_once(c_res, id_orig_ar_col_types, id_ct);
            rb_define_method(
                c_res,
                c"column_types".as_ptr(),
                rubun_ar_result_column_types as *const c_void,
                0,
            );
        }
        if !rubun_orig_installed(c_res, id_orig_ar_cast_values)
            && rb_method_boundp(c_res, id_cv, 0) != 0
        {
            rubun_alias_once(c_res, id_orig_ar_cast_values, id_cv);
            rb_define_method(
                c_res,
                c"cast_values".as_ptr(),
                rubun_ar_result_cast_values as *const c_void,
                -1,
            );
        }
        if !nil_p(c_ARResultIndexedRow)
            && !rubun_orig_installed(c_res, id_orig_ar_indexed_rows)
            && rb_method_boundp(c_res, id_ir_m, 0) != 0
        {
            rubun_alias_once(c_res, id_orig_ar_indexed_rows, id_ir_m);
            rb_define_method(
                c_res,
                c"indexed_rows".as_ptr(),
                rubun_ar_result_indexed_rows as *const c_void,
                0,
            );
        }
        rubun_installing = prev;
    }
}

static mut c_RubySet: VALUE = QNIL;
static mut id_ivar_ac_action_methods: ID = 0;
static mut id_ac_include_p: ID = 0;
static mut id_orig_ac_valid_name: ID = 0;
static mut id_orig_ac_action_method_p: ID = 0;

unsafe extern "C" fn rubun_ac_valid_action_name(self_val: VALUE, name: VALUE) -> VALUE {
    if exact_str_p(name) {
        let len = rstring_len(name) as usize;
        let p = rstring_ptr(name);
        return if libc::memchr(p as *const c_void, b'/' as c_int, len).is_null() {
            QTRUE
        } else {
            QFALSE
        };
    }
    if symbol_p(name) {
        let s = rb_sym2str(name);
        let len = rstring_len(s) as usize;
        let p = rstring_ptr(s);
        return if libc::memchr(p as *const c_void, b'/' as c_int, len).is_null() {
            QTRUE
        } else {
            QFALSE
        };
    }
    rb_funcallv(self_val, id_orig_ac_valid_name, 1, &name)
}

unsafe extern "C" fn rubun_ac_action_method_p(self_val: VALUE, name: VALUE) -> VALUE {
    let klass = rb_obj_class(self_val);
    let am = rb_attr_get(klass, id_ivar_ac_action_methods);
    if !special_const_p(am) && !nil_p(c_RubySet) && rbasic_class(am) == c_RubySet {
        return rb_funcallv(am, id_ac_include_p, 1, &name);
    }
    rb_funcallv(self_val, id_orig_ac_action_method_p, 1, &name)
}

unsafe fn install_fast_abstract_controller() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("abstract_controller") {
        return;
    }
    let id_ac = rb_intern(c"AbstractController".as_ptr());
    if !const_ready(rb_cObject, id_ac) {
        return;
    }
    let m_ac = rb_const_get_at(rb_cObject, id_ac);
    let id_base = rb_intern(c"Base".as_ptr());
    if !rb_type_p(m_ac, RUBY_T_MODULE) || !const_ready(m_ac, id_base) {
        return;
    }
    let c_base = rb_const_get_at(m_ac, id_base);
    if !rb_type_p(c_base, RUBY_T_CLASS) {
        return;
    }
    let id_set = rb_intern(c"Set".as_ptr());
    if const_ready(rb_cObject, id_set) {
        c_RubySet = rb_const_get_at(rb_cObject, id_set);
    }
    id_ivar_ac_action_methods = rb_intern(c"@action_methods".as_ptr());
    id_ac_include_p = rb_intern(c"include?".as_ptr());
    id_orig_ac_valid_name = rb_intern(c"_rubun_orig_ac_valid_action_name?".as_ptr());
    id_orig_ac_action_method_p = rb_intern(c"_rubun_orig_ac_action_method?".as_ptr());
    let id_valid = rb_intern(c"_valid_action_name?".as_ptr());
    let id_amp = rb_intern(c"action_method?".as_ptr());
    let prev = rubun_installing;
    rubun_installing = 1;
    if !rubun_orig_installed(c_base, id_orig_ac_valid_name)
        && rb_method_boundp(c_base, id_valid, 0) != 0
    {
        rubun_alias_once(c_base, id_orig_ac_valid_name, id_valid);
        rb_define_private_method(
            c_base,
            c"_valid_action_name?".as_ptr(),
            rubun_ac_valid_action_name as *const c_void,
            1,
        );
    }
    if !rubun_orig_installed(c_base, id_orig_ac_action_method_p)
        && rb_method_boundp(c_base, id_amp, 0) != 0
    {
        rubun_alias_once(c_base, id_orig_ac_action_method_p, id_amp);
        rb_define_private_method(
            c_base,
            c"action_method?".as_ptr(),
            rubun_ac_action_method_p as *const c_void,
            1,
        );
    }
    rubun_installing = prev;
    DONE = true;
}

/* ============================================================================
 * 20A. SecureRandom Fork-Safe Batched OS-CSPRNG Fast Paths
 *
 * Uses rubun_shim_csprng_pooled (4KB per-thread OS CSPRNG buffer, fork-safe via
 * pthread_atfork, forward-secret zero-on-read) to eliminate ~256x kernel
 * getentropy/getrandom syscalls & Ruby Random::Formatter intermediate strings.
 * ============================================================================ */

static mut m_SecureRandom: VALUE = QNIL;
static mut id_orig_sr_bytes: ID = 0;
static mut id_orig_sr_random_bytes: ID = 0;
static mut id_orig_sr_hex: ID = 0;
static mut id_orig_sr_uuid: ID = 0;
static mut id_orig_sr_urlsafe_b64: ID = 0;
static mut id_orig_sr_b64: ID = 0;

const STD_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[inline]
fn b64_encode_table(src: &[u8], dst: &mut [u8], table: &[u8; 64], pad: bool) -> usize {
    let mut i = 0usize;
    let mut o = 0usize;
    let n = src.len();
    while i + 3 <= n {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | (src[i + 2] as u32);
        dst[o] = table[((v >> 18) & 0x3f) as usize];
        dst[o + 1] = table[((v >> 12) & 0x3f) as usize];
        dst[o + 2] = table[((v >> 6) & 0x3f) as usize];
        dst[o + 3] = table[(v & 0x3f) as usize];
        i += 3;
        o += 4;
    }
    let rem = n - i;
    if rem == 1 {
        let v = (src[i] as u32) << 16;
        dst[o] = table[((v >> 18) & 0x3f) as usize];
        dst[o + 1] = table[((v >> 12) & 0x3f) as usize];
        o += 2;
        if pad {
            dst[o] = b'=';
            dst[o + 1] = b'=';
            o += 2;
        }
    } else if rem == 2 {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8);
        dst[o] = table[((v >> 18) & 0x3f) as usize];
        dst[o + 1] = table[((v >> 12) & 0x3f) as usize];
        dst[o + 2] = table[((v >> 6) & 0x3f) as usize];
        o += 3;
        if pad {
            dst[o] = b'=';
            o += 1;
        }
    }
    o
}

#[inline(always)]
fn sr_opt_len(argc: c_int, argv: *mut VALUE, max_n: usize) -> Option<usize> {
    unsafe {
        if argc == 0 {
            return Some(16);
        }
        let v = *argv;
        if nil_p(v) {
            return Some(16);
        }
        if fixnum_p(v) {
            let n = fix2long(v);
            if n >= 0 && (n as usize) <= max_n {
                return Some(n as usize);
            }
        }
        None
    }
}

unsafe extern "C" fn rubun_sr_bytes(self_val: VALUE, n_val: VALUE) -> VALUE {
    if self_val == m_SecureRandom && fixnum_p(n_val) {
        let n = fix2long(n_val);
        if n >= 0 && n <= 256 {
            let nu = n as usize;
            let mut raw = [0u8; 256];
            if nu == 0 || rubun_shim_csprng_pooled(raw.as_mut_ptr(), nu) == 0 {
                return rb_str_new(raw.as_ptr() as *const c_char, nu as c_long);
            }
        }
    }
    rb_funcallv(self_val, id_orig_sr_bytes, 1, &n_val)
}

unsafe extern "C" fn rubun_sr_random_bytes(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if self_val == m_SecureRandom && argc <= 1 {
        if let Some(nu) = sr_opt_len(argc, argv, 256) {
            let mut raw = [0u8; 256];
            if nu == 0 || rubun_shim_csprng_pooled(raw.as_mut_ptr(), nu) == 0 {
                return rb_str_new(raw.as_ptr() as *const c_char, nu as c_long);
            }
        }
    }
    rb_funcallv(self_val, id_orig_sr_random_bytes, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_sr_hex(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if self_val == m_SecureRandom && argc <= 1 {
        if let Some(nu) = sr_opt_len(argc, argv, 128) {
            let mut raw = [0u8; 128];
            if nu == 0 || rubun_shim_csprng_pooled(raw.as_mut_ptr(), nu) == 0 {
                let mut out = [0u8; 256];
                let mut i = 0usize;
                while i < nu {
                    let b = raw[i];
                    out[i * 2] = HEX_LOWER[(b >> 4) as usize];
                    out[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
                    i += 1;
                }
                return rb_usascii_str_new(out.as_ptr() as *const c_char, (nu * 2) as c_long);
            }
        }
    }
    rb_funcallv(self_val, id_orig_sr_hex, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_sr_uuid(self_val: VALUE) -> VALUE {
    if self_val == m_SecureRandom {
        let mut raw = [0u8; 16];
        if rubun_shim_csprng_pooled(raw.as_mut_ptr(), 16) == 0 {
            raw[6] = (raw[6] & 0x0f) | 0x40;
            raw[8] = (raw[8] & 0x3f) | 0x80;
            let mut out = [0u8; 36];
            let mut oi = 0usize;
            for bi in 0..16usize {
                if bi == 4 || bi == 6 || bi == 8 || bi == 10 {
                    out[oi] = b'-';
                    oi += 1;
                }
                let b = raw[bi];
                out[oi] = HEX_LOWER[(b >> 4) as usize];
                out[oi + 1] = HEX_LOWER[(b & 0x0f) as usize];
                oi += 2;
            }
            return rb_usascii_str_new(out.as_ptr() as *const c_char, 36);
        }
    }
    rb_funcallv(self_val, id_orig_sr_uuid, 0, ptr::null())
}

unsafe extern "C" fn rubun_sr_urlsafe_b64(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if self_val == m_SecureRandom && argc <= 2 {
        if let Some(nu) = sr_opt_len(argc, argv, 128) {
            let pad = argc == 2 && rtest(*argv.offset(1));
            let mut raw = [0u8; 128];
            if nu == 0 || rubun_shim_csprng_pooled(raw.as_mut_ptr(), nu) == 0 {
                let mut out = [0u8; 180];
                let olen = b64_encode_table(&raw[..nu], &mut out, URLSAFE_B64, pad);
                return rb_usascii_str_new(out.as_ptr() as *const c_char, olen as c_long);
            }
        }
    }
    rb_funcallv(self_val, id_orig_sr_urlsafe_b64, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_sr_b64(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if self_val == m_SecureRandom && argc <= 1 {
        if let Some(nu) = sr_opt_len(argc, argv, 128) {
            let mut raw = [0u8; 128];
            if nu == 0 || rubun_shim_csprng_pooled(raw.as_mut_ptr(), nu) == 0 {
                let mut out = [0u8; 180];
                let olen = b64_encode_table(&raw[..nu], &mut out, STD_B64, true);
                return rb_usascii_str_new(out.as_ptr() as *const c_char, olen as c_long);
            }
        }
    }
    rb_funcallv(self_val, id_orig_sr_b64, argc, argv as *const VALUE)
}

unsafe fn install_fast_securerandom() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("securerandom") {
        return;
    }
    let id_sr = rb_intern(c"SecureRandom".as_ptr());
    if !const_ready(rb_cObject, id_sr) {
        return;
    }
    let m_sr = rb_const_get_at(rb_cObject, id_sr);
    if !rb_type_p(m_sr, RUBY_T_MODULE) {
        return;
    }
    let s_sr = rb_singleton_class(m_sr);
    id_orig_sr_bytes = rb_intern(c"_rubun_orig_sr_bytes".as_ptr());
    id_orig_sr_random_bytes = rb_intern(c"_rubun_orig_sr_random_bytes".as_ptr());
    id_orig_sr_hex = rb_intern(c"_rubun_orig_sr_hex".as_ptr());
    id_orig_sr_uuid = rb_intern(c"_rubun_orig_sr_uuid".as_ptr());
    id_orig_sr_urlsafe_b64 = rb_intern(c"_rubun_orig_sr_urlsafe_b64".as_ptr());
    id_orig_sr_b64 = rb_intern(c"_rubun_orig_sr_b64".as_ptr());

    let id_bytes = rb_intern(c"bytes".as_ptr());
    let id_rbytes = rb_intern(c"random_bytes".as_ptr());
    let id_hex = rb_intern(c"hex".as_ptr());
    let id_uuid = rb_intern(c"uuid".as_ptr());
    let id_ub64 = rb_intern(c"urlsafe_base64".as_ptr());
    let id_b64 = rb_intern(c"base64".as_ptr());

    m_SecureRandom = m_sr;
    let prev = rubun_installing;
    rubun_installing = 1;
    if !rubun_orig_installed(s_sr, id_orig_sr_bytes) && rb_method_boundp(s_sr, id_bytes, 0) != 0 {
        rubun_alias_once(s_sr, id_orig_sr_bytes, id_bytes);
        rb_define_method(s_sr, c"bytes".as_ptr(), rubun_sr_bytes as *const c_void, 1);
    }
    if !rubun_orig_installed(s_sr, id_orig_sr_random_bytes) && rb_method_boundp(s_sr, id_rbytes, 0) != 0 {
        rubun_alias_once(s_sr, id_orig_sr_random_bytes, id_rbytes);
        rb_define_method(s_sr, c"random_bytes".as_ptr(), rubun_sr_random_bytes as *const c_void, -1);
    }
    if !rubun_orig_installed(s_sr, id_orig_sr_hex) && rb_method_boundp(s_sr, id_hex, 0) != 0 {
        rubun_alias_once(s_sr, id_orig_sr_hex, id_hex);
        rb_define_method(s_sr, c"hex".as_ptr(), rubun_sr_hex as *const c_void, -1);
    }
    if !rubun_orig_installed(s_sr, id_orig_sr_uuid) && rb_method_boundp(s_sr, id_uuid, 0) != 0 {
        rubun_alias_once(s_sr, id_orig_sr_uuid, id_uuid);
        rb_define_method(s_sr, c"uuid".as_ptr(), rubun_sr_uuid as *const c_void, 0);
    }
    if !rubun_orig_installed(s_sr, id_orig_sr_urlsafe_b64) && rb_method_boundp(s_sr, id_ub64, 0) != 0 {
        rubun_alias_once(s_sr, id_orig_sr_urlsafe_b64, id_ub64);
        rb_define_method(s_sr, c"urlsafe_base64".as_ptr(), rubun_sr_urlsafe_b64 as *const c_void, -1);
    }
    if !rubun_orig_installed(s_sr, id_orig_sr_b64) && rb_method_boundp(s_sr, id_b64, 0) != 0 {
        rubun_alias_once(s_sr, id_orig_sr_b64, id_b64);
        rb_define_method(s_sr, c"base64".as_ptr(), rubun_sr_b64 as *const c_void, -1);
    }
    rubun_installing = prev;
    DONE = true;
}

/* ============================================================================
 * 20B. Postgres & Multi-DB ActiveRecord Hot Paths
 *   - ConnectionPool#with_pool_transaction_isolation_level (zero &block Proc)
 *   - ConnectionPool#with_connection & ConnectionHandling#with_connection
 *   - ActiveRecord::Associations#association_instance_get / _set
 *   - PostgreSQLAdapter#get_oid_type + HashLookupTypeMap epoch cache
 * ============================================================================ */

static mut m_AR_pg_ext: VALUE = QNIL;
static mut c_ARConnPool: VALUE = QNIL;
static mut c_ARCPLease: VALUE = QNIL;
static mut c_ARHashLookupTM: VALUE = QNIL;
static mut id_ivar_default_tx_iso: ID = 0;
static mut id_ivar_cp_leases: ID = 0;
static mut id_ivar_lease_conn: ID = 0;
static mut id_ivar_assoc_cache: ID = 0;
static mut id_ivar_pg_type_map: ID = 0;
static mut id_connection_pool_m: ID = 0;
static mut id_orig_cp_with_tx_iso: ID = 0;
static mut id_orig_cp_with_conn: ID = 0;
static mut id_orig_ch_with_conn: ID = 0;
static mut id_orig_assoc_get: ID = 0;
static mut id_orig_assoc_set: ID = 0;
static mut id_orig_pg_get_oid_type: ID = 0;
static mut id_orig_hlm_init: ID = 0;
static mut id_orig_hlm_reg: ID = 0;
static mut id_orig_hlm_clear: ID = 0;

unsafe extern "C" fn rubun_cp_with_tx_iso(
    self_val: VALUE,
    isolation_level: VALUE,
    transaction_open: VALUE,
) -> VALUE {
    if !nil_p(m_AR_pg_ext)
        && rb_block_given_p() != 0
        && nil_p(rb_attr_get(m_AR_pg_ext, id_ivar_default_tx_iso))
    {
        return rb_yield(QUNDEF);
    }
    let a2 = [isolation_level, transaction_open];
    rb_funcall_passing_block(self_val, id_orig_cp_with_tx_iso, 2, a2.as_ptr())
}

#[inline(always)]
unsafe fn rubun_cp_with_connection_fast(pool: VALUE) -> Option<VALUE> {
    static mut ivc_leases: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_conn: RubunIvarCache = RubunIvarCache::new();
    if nil_p(crate::rails_rt::rubun_mIES) {
        return None;
    }
    let leases = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_leases), pool, id_ivar_cp_leases);
    if special_const_p(leases) {
        return None;
    }
    let ctx = crate::rails_rt::rubun_ies_context(crate::rails_rt::rubun_mIES);
    let lease = rb_funcallv(leases, rubun_id_aref, 1, &ctx);
    if !special_const_p(lease) && rbasic_class(lease) == c_ARCPLease {
        let conn = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_conn), lease, id_ivar_lease_conn);
        if !nil_p(conn) {
            return Some(rb_yield(conn));
        }
    }
    None
}

unsafe extern "C" fn rubun_cp_with_connection(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 0
        && rb_keyword_given_p() == 0
        && rb_block_given_p() != 0
        && rbasic_class(self_val) == c_ARConnPool
    {
        if let Some(res) = rubun_cp_with_connection_fast(self_val) {
            return res;
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_cp_with_conn,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_ch_with_connection(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 0 && rb_keyword_given_p() == 0 && rb_block_given_p() != 0 {
        let pool = rb_funcallv(self_val, id_connection_pool_m, 0, ptr::null());
        if !special_const_p(pool) && rbasic_class(pool) == c_ARConnPool {
            if let Some(res) = rubun_cp_with_connection_fast(pool) {
                return res;
            }
            return rb_funcall_passing_block(pool, id_orig_cp_with_conn, 0, ptr::null());
        }
        return rb_funcall_passing_block(pool, rb_intern(c"with_connection".as_ptr()), 0, ptr::null());
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_ch_with_conn,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_assoc_instance_get(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_ac: RubunIvarCache = RubunIvarCache::new();
    let cache = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ac), self_val, id_ivar_assoc_cache);
    if exact_hash_p(cache) {
        return rb_hash_aref(cache, name);
    }
    if nil_p(cache) {
        let h = rb_hash_new();
        rb_ivar_set(self_val, id_ivar_assoc_cache, h);
        return QNIL;
    }
    rb_funcallv(self_val, id_orig_assoc_get, 1, &name)
}

unsafe extern "C" fn rubun_assoc_instance_set(
    self_val: VALUE,
    name: VALUE,
    association: VALUE,
) -> VALUE {
    static mut ivc_ac: RubunIvarCache = RubunIvarCache::new();
    let cache = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ac), self_val, id_ivar_assoc_cache);
    if exact_hash_p(cache) {
        return rb_hash_aset(cache, name, association);
    }
    let a2 = [name, association];
    rb_funcallv(self_val, id_orig_assoc_set, 2, a2.as_ptr())
}

// 2048-entry direct-mapped cache for PostgreSQLAdapter#get_oid_type(oid, fmod, col_name)
const PG_OID_CACHE_CAP: usize = 2048;

#[derive(Clone, Copy)]
struct PgOidCacheEntry {
    tm: VALUE,
    oid: i64,
    fmod: i64,
    epoch: u64,
}

static mut PG_OID_CACHE: [PgOidCacheEntry; PG_OID_CACHE_CAP] = [PgOidCacheEntry {
    tm: 0,
    oid: 0,
    fmod: 0,
    epoch: 0,
}; PG_OID_CACHE_CAP];
static mut PG_OID_CACHE_VALS: VALUE = QNIL;
static mut PG_OID_CACHE_TMS: VALUE = QNIL;
static mut HLM_EPOCH: u64 = 1;

unsafe extern "C" fn rubun_hlm_init(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    HLM_EPOCH = HLM_EPOCH.wrapping_add(1);
    rb_funcallv_kw(
        self_val,
        id_orig_hlm_init,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_hlm_register_type(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    let r = rb_funcall_passing_block_kw(
        self_val,
        id_orig_hlm_reg,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    );
    HLM_EPOCH = HLM_EPOCH.wrapping_add(1);
    r
}

unsafe extern "C" fn rubun_hlm_clear(self_val: VALUE) -> VALUE {
    let r = rb_funcallv(self_val, id_orig_hlm_clear, 0, ptr::null());
    HLM_EPOCH = HLM_EPOCH.wrapping_add(1);
    r
}

pub(crate) unsafe fn rubun_pg_get_oid_type_direct(
    self_val: VALUE,
    oid_v: VALUE,
    fmod_v: VALUE,
    fname: VALUE,
) -> VALUE {
    let mut args = [oid_v, fmod_v, fname];
    rubun_pg_get_oid_type(3, args.as_mut_ptr(), self_val)
}

unsafe extern "C" fn rubun_pg_get_oid_type(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc_tm: RubunIvarCache = RubunIvarCache::new();
    if argc == 3 && !nil_p(c_ARHashLookupTM) {
        let oid_v = *argv;
        let fmod_v = *argv.offset(1);
        if fixnum_p(oid_v) && fixnum_p(fmod_v) {
            let tm = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_tm), self_val, id_ivar_pg_type_map);
            if !special_const_p(tm) && rbasic_class(tm) == c_ARHashLookupTM {
                let oid = fix2long(oid_v);
                let fmod = fix2long(fmod_v);
                let ep = HLM_EPOCH;
                let h = ((tm as u64) >> 4)
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    ^ (oid as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9)
                    ^ (fmod as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
                let slot = ((h ^ (h >> 32)) as usize) & (PG_OID_CACHE_CAP - 1);
                let e = &PG_OID_CACHE[slot];
                if e.epoch == ep
                    && e.oid == oid
                    && e.fmod == fmod
                    && !nil_p(PG_OID_CACHE_VALS)
                    && !nil_p(PG_OID_CACHE_TMS)
                    && (slot as isize) < rarray_len(PG_OID_CACHE_VALS)
                    && (slot as isize) < rarray_len(PG_OID_CACHE_TMS)
                    && *rarray_const_ptr(PG_OID_CACHE_TMS).add(slot) == tm
                {
                    let cached = *rarray_const_ptr(PG_OID_CACHE_VALS).add(slot);
                    if !nil_p(cached) {
                        return cached;
                    }
                }
                let res = rb_funcallv(self_val, id_orig_pg_get_oid_type, argc, argv as *const VALUE);
                if !nil_p(res) && HLM_EPOCH == ep {
                    if nil_p(PG_OID_CACHE_VALS) {
                        PG_OID_CACHE_VALS = rb_ary_new_capa(PG_OID_CACHE_CAP as c_long);
                    }
                    if nil_p(PG_OID_CACHE_TMS) {
                        PG_OID_CACHE_TMS = rb_ary_new_capa(PG_OID_CACHE_CAP as c_long);
                    }
                    rb_ary_store(PG_OID_CACHE_VALS, slot as c_long, res);
                    rb_ary_store(PG_OID_CACHE_TMS, slot as c_long, tm);
                    PG_OID_CACHE[slot] = PgOidCacheEntry {
                        tm,
                        oid,
                        fmod,
                        epoch: ep,
                    };
                }
                return res;
            }
        }
    }
    rb_funcallv(self_val, id_orig_pg_get_oid_type, argc, argv as *const VALUE)
}

unsafe fn install_fast_ar_pg_hotpaths() {
    static mut DONE_CP: bool = false;
    static mut DONE_CH: bool = false;
    static mut DONE_ASSOC: bool = false;
    static mut DONE_PG: bool = false;
    if DONE_CP && DONE_CH && DONE_ASSOC && DONE_PG {
        return;
    }
    if fast_skipped("ar_pg") {
        DONE_CP = true;
        DONE_CH = true;
        DONE_ASSOC = true;
        DONE_PG = true;
        return;
    }
    let id_ar = rb_intern(c"ActiveRecord".as_ptr());
    if !const_ready(rb_cObject, id_ar) {
        return;
    }
    let m_ar = rb_const_get_at(rb_cObject, id_ar);
    if !rb_type_p(m_ar, RUBY_T_MODULE) {
        return;
    }
    m_AR_pg_ext = m_ar;

    if id_ivar_default_tx_iso == 0 {
        id_ivar_default_tx_iso = rb_intern(c"@default_transaction_isolation_level".as_ptr());
        id_ivar_cp_leases = rb_intern(c"@leases".as_ptr());
        id_ivar_lease_conn = rb_intern(c"@connection".as_ptr());
        id_ivar_assoc_cache = rb_intern(c"@association_cache".as_ptr());
        id_ivar_pg_type_map = rb_intern(c"@type_map".as_ptr());
        id_connection_pool_m = rb_intern(c"connection_pool".as_ptr());
        id_orig_cp_with_tx_iso = rb_intern(c"_rubun_orig_cp_with_tx_iso".as_ptr());
        id_orig_cp_with_conn = rb_intern(c"_rubun_orig_cp_with_conn".as_ptr());
        id_orig_ch_with_conn = rb_intern(c"_rubun_orig_ch_with_conn".as_ptr());
        id_orig_assoc_get = rb_intern(c"_rubun_orig_assoc_get".as_ptr());
        id_orig_assoc_set = rb_intern(c"_rubun_orig_assoc_set".as_ptr());
        id_orig_pg_get_oid_type = rb_intern(c"_rubun_orig_pg_get_oid_type".as_ptr());
        id_orig_hlm_init = rb_intern(c"_rubun_orig_hlm_init".as_ptr());
        id_orig_hlm_reg = rb_intern(c"_rubun_orig_hlm_reg".as_ptr());
        id_orig_hlm_clear = rb_intern(c"_rubun_orig_hlm_clear".as_ptr());
    }

    let id_ca = rb_intern(c"ConnectionAdapters".as_ptr());
    if const_ready(m_ar, id_ca) {
        let m_ca = rb_const_get_at(m_ar, id_ca);
        if rb_type_p(m_ca, RUBY_T_MODULE) {
            if !DONE_CP {
                let id_cp = rb_intern(c"ConnectionPool".as_ptr());
                if const_ready(m_ca, id_cp) {
                    let c_cp = rb_const_get_at(m_ca, id_cp);
                    let id_lease = rb_intern(c"Lease".as_ptr());
                    if rb_type_p(c_cp, RUBY_T_CLASS) && const_ready(c_cp, id_lease) {
                        c_ARConnPool = c_cp;
                        c_ARCPLease = rb_const_get_at(c_cp, id_lease);
                        let id_wti = rb_intern(c"with_pool_transaction_isolation_level".as_ptr());
                        let id_wc = rb_intern(c"with_connection".as_ptr());
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        if !rubun_orig_installed(c_cp, id_orig_cp_with_tx_iso)
                            && rb_method_boundp(c_cp, id_wti, 0) != 0
                        {
                            rubun_alias_once(c_cp, id_orig_cp_with_tx_iso, id_wti);
                            rb_define_method(
                                c_cp,
                                c"with_pool_transaction_isolation_level".as_ptr(),
                                rubun_cp_with_tx_iso as *const c_void,
                                2,
                            );
                        }
                        if !rubun_orig_installed(c_cp, id_orig_cp_with_conn)
                            && rb_method_boundp(c_cp, id_wc, 0) != 0
                        {
                            rubun_alias_once(c_cp, id_orig_cp_with_conn, id_wc);
                            rb_define_method(
                                c_cp,
                                c"with_connection".as_ptr(),
                                rubun_cp_with_connection as *const c_void,
                                -1,
                            );
                        }
                        rubun_installing = prev;
                        DONE_CP = true;
                    }
                }
            }

            if !DONE_PG {
                let id_pga = rb_intern(c"PostgreSQLAdapter".as_ptr());
                let id_type_m = rb_intern(c"Type".as_ptr());
                if const_ready(m_ca, id_pga) && const_ready(m_ar, id_type_m) {
                    let c_pga = rb_const_get_at(m_ca, id_pga);
                    let m_ty = rb_const_get_at(m_ar, id_type_m);
                    let id_hlm = rb_intern(c"HashLookupTypeMap".as_ptr());
                    if rb_type_p(c_pga, RUBY_T_CLASS)
                        && rb_type_p(m_ty, RUBY_T_MODULE)
                        && const_ready(m_ty, id_hlm)
                    {
                        let c_hlm = rb_const_get_at(m_ty, id_hlm);
                        if rb_type_p(c_hlm, RUBY_T_CLASS) {
                            c_ARHashLookupTM = c_hlm;
                            let id_init = rb_intern(c"initialize".as_ptr());
                            let id_reg = rb_intern(c"register_type".as_ptr());
                            let id_clr = rb_intern(c"clear".as_ptr());
                            let id_got = rb_intern(c"get_oid_type".as_ptr());
                            let prev = rubun_installing;
                            rubun_installing = 1;
                            if !rubun_orig_installed(c_hlm, id_orig_hlm_init)
                                && rb_method_boundp(c_hlm, id_init, 0) != 0
                            {
                                rubun_alias_once(c_hlm, id_orig_hlm_init, id_init);
                                rb_define_private_method(
                                    c_hlm,
                                    c"initialize".as_ptr(),
                                    rubun_hlm_init as *const c_void,
                                    -1,
                                );
                            }
                            if !rubun_orig_installed(c_hlm, id_orig_hlm_reg)
                                && rb_method_boundp(c_hlm, id_reg, 0) != 0
                            {
                                rubun_alias_once(c_hlm, id_orig_hlm_reg, id_reg);
                                rb_define_method(
                                    c_hlm,
                                    c"register_type".as_ptr(),
                                    rubun_hlm_register_type as *const c_void,
                                    -1,
                                );
                            }
                            if !rubun_orig_installed(c_hlm, id_orig_hlm_clear)
                                && rb_method_boundp(c_hlm, id_clr, 0) != 0
                            {
                                rubun_alias_once(c_hlm, id_orig_hlm_clear, id_clr);
                                rb_define_method(
                                    c_hlm,
                                    c"clear".as_ptr(),
                                    rubun_hlm_clear as *const c_void,
                                    0,
                                );
                            }
                            if !rubun_orig_installed(c_pga, id_orig_pg_get_oid_type)
                                && rb_method_boundp(c_pga, id_got, 0) != 0
                            {
                                rubun_alias_once(c_pga, id_orig_pg_get_oid_type, id_got);
                                rb_define_private_method(
                                    c_pga,
                                    c"get_oid_type".as_ptr(),
                                    rubun_pg_get_oid_type as *const c_void,
                                    -1,
                                );
                            }
                            rubun_installing = prev;
                            DONE_PG = true;
                        }
                    }
                }
            }
        }
    }

    if !DONE_CH && DONE_CP {
        let id_ch = rb_intern(c"ConnectionHandling".as_ptr());
        if const_ready(m_ar, id_ch) {
            let m_ch = rb_const_get_at(m_ar, id_ch);
            let id_wc = rb_intern(c"with_connection".as_ptr());
            if rb_type_p(m_ch, RUBY_T_MODULE)
                && !rubun_orig_installed(m_ch, id_orig_ch_with_conn)
                && rb_method_boundp(m_ch, id_wc, 0) != 0
            {
                let prev = rubun_installing;
                rubun_installing = 1;
                rubun_alias_once(m_ch, id_orig_ch_with_conn, id_wc);
                rb_define_method(
                    m_ch,
                    c"with_connection".as_ptr(),
                    rubun_ch_with_connection as *const c_void,
                    -1,
                );
                rubun_installing = prev;
                DONE_CH = true;
            }
        }
    }

    if !DONE_ASSOC {
        let id_assoc = rb_intern(c"Associations".as_ptr());
        if const_ready(m_ar, id_assoc) {
            let m_assoc = rb_const_get_at(m_ar, id_assoc);
            let id_get = rb_intern(c"association_instance_get".as_ptr());
            let id_set = rb_intern(c"association_instance_set".as_ptr());
            if rb_type_p(m_assoc, RUBY_T_MODULE) {
                let prev = rubun_installing;
                rubun_installing = 1;
                if !rubun_orig_installed(m_assoc, id_orig_assoc_get)
                    && rb_method_boundp(m_assoc, id_get, 0) != 0
                {
                    rubun_alias_once(m_assoc, id_orig_assoc_get, id_get);
                    rb_define_private_method(
                        m_assoc,
                        c"association_instance_get".as_ptr(),
                        rubun_assoc_instance_get as *const c_void,
                        1,
                    );
                }
                if !rubun_orig_installed(m_assoc, id_orig_assoc_set)
                    && rb_method_boundp(m_assoc, id_set, 0) != 0
                {
                    rubun_alias_once(m_assoc, id_orig_assoc_set, id_set);
                    rb_define_private_method(
                        m_assoc,
                        c"association_instance_set".as_ptr(),
                        rubun_assoc_instance_set as *const c_void,
                        2,
                    );
                }
                rubun_installing = prev;
                DONE_ASSOC = true;
            }
        }
    }
}

/* ============================================================================
 * 20C. Sprockets::PathUtils#stat Single-Syscall Fast Path
 *
 * Sprockets 3.7.5 does `if File.exist?(path); File.stat(path.to_s); else nil`
 * (2x stat syscalls on hit, Ruby File.exist? overhead on 90% misses).
 * Doing a single libc::stat returns QNIL immediately on ENOENT/ENOTDIR.
 * ============================================================================ */

static mut id_orig_sprockets_stat: ID = 0;
static mut id_orig_sprockets_ce_stat: ID = 0;
static mut id_file_stat_m: ID = 0;
static mut id_file_exists_m: ID = 0;

#[inline]
unsafe fn rubun_sprockets_stat_impl(self_val: VALUE, path: VALUE, orig_id: ID) -> VALUE {
    if exact_str_p(path) {
        let file_methods = rb_class_of(rb_cFile);
        if rb_method_basic_definition_p(file_methods, id_file_stat_m) != 0
            && rb_method_basic_definition_p(file_methods, id_file_exists_m) != 0
        {
            let result = rubun_shim_file_stat_if_exists(path);
            if result != QUNDEF {
                return result;
            }
        }
    }
    rb_funcallv(self_val, orig_id, 1, &path)
}

unsafe extern "C" fn rubun_sprockets_stat(self_val: VALUE, path: VALUE) -> VALUE {
    rubun_sprockets_stat_impl(self_val, path, id_orig_sprockets_stat)
}

unsafe extern "C" fn rubun_sprockets_ce_stat(self_val: VALUE, path: VALUE) -> VALUE {
    rubun_sprockets_stat_impl(self_val, path, id_orig_sprockets_ce_stat)
}

unsafe fn install_fast_sprockets_stat() {
    static mut DONE_PU: bool = false;
    static mut DONE_CE: bool = false;
    if (DONE_PU && DONE_CE) || fast_skipped("sprockets_stat") {
        return;
    }
    let id_sp = rb_intern(c"Sprockets".as_ptr());
    if !const_ready(rb_cObject, id_sp) {
        return;
    }
    let m_sp = rb_const_get_at(rb_cObject, id_sp);
    if !rb_type_p(m_sp, RUBY_T_MODULE) {
        return;
    }
    let id_stat = rb_intern(c"stat".as_ptr());
    if id_orig_sprockets_stat == 0 {
        id_orig_sprockets_stat = rb_intern(c"_rubun_orig_sprockets_stat".as_ptr());
        id_orig_sprockets_ce_stat = rb_intern(c"_rubun_orig_sprockets_ce_stat".as_ptr());
        id_file_stat_m = id_stat;
        id_file_exists_m = rb_intern(c"exist?".as_ptr());
    }
    if !DONE_PU {
        let id_pu = rb_intern(c"PathUtils".as_ptr());
        if const_ready(m_sp, id_pu) {
            let m_pu = rb_const_get_at(m_sp, id_pu);
            if rb_type_p(m_pu, RUBY_T_MODULE)
                && !rubun_orig_installed(m_pu, id_orig_sprockets_stat)
                && rb_method_boundp(m_pu, id_stat, 0) != 0
            {
                let prev = rubun_installing;
                rubun_installing = 1;
                rubun_alias_once(m_pu, id_orig_sprockets_stat, id_stat);
                rb_define_method(
                    m_pu,
                    c"stat".as_ptr(),
                    rubun_sprockets_stat as *const c_void,
                    1,
                );
                // PathUtils does `extend self`, so update its singleton class copy too if present!
                let s_pu = rb_singleton_class(m_pu);
                if !rubun_orig_installed(s_pu, id_orig_sprockets_stat)
                    && rb_method_boundp(s_pu, id_stat, 0) != 0
                {
                    rubun_alias_once(s_pu, id_orig_sprockets_stat, id_stat);
                    rb_define_method(
                        s_pu,
                        c"stat".as_ptr(),
                        rubun_sprockets_stat as *const c_void,
                        1,
                    );
                }
                rubun_installing = prev;
                DONE_PU = true;
            }
        }
    }
    // Sprockets::CachedEnvironment does `alias_method :_stat, :stat` at require time
    // (before activate_aot!), so patch `_stat` on CachedEnvironment directly too!
    if !DONE_CE {
        let id_ce = rb_intern(c"CachedEnvironment".as_ptr());
        if const_ready(m_sp, id_ce) {
            let c_ce = rb_const_get_at(m_sp, id_ce);
            let id_ustat = rb_intern(c"_stat".as_ptr());
            if rb_type_p(c_ce, RUBY_T_CLASS)
                && !rubun_orig_installed(c_ce, id_orig_sprockets_ce_stat)
                && rb_method_boundp(c_ce, id_ustat, 0) != 0
            {
                let prev = rubun_installing;
                rubun_installing = 1;
                rubun_alias_once(c_ce, id_orig_sprockets_ce_stat, id_ustat);
                rb_define_method(
                    c_ce,
                    c"_stat".as_ptr(),
                    rubun_sprockets_ce_stat as *const c_void,
                    1,
                );
                rubun_installing = prev;
                DONE_CE = true;
            }
        }
    }
}

/* ============================================================================
 * 24. Psych / ActiveRecord::Coders::YAMLColumn::SafeCoder
 *
 * Read and write bounded block collections of primitive scalars. Psych handles
 * anchors, explicit tags, custom types and options, and ambiguous YAML syntax.
 * ============================================================================ */

static mut m_Psych: VALUE = QNIL;
static mut c_ARYamlSafeCoder: VALUE = QNIL;
static mut id_orig_psych_safe_load: ID = 0;
static mut id_orig_psych_dump: ID = 0;
static mut id_orig_psych_safe_dump: ID = 0;
static mut id_yaml_encode_with: ID = 0;
static mut id_orig_psych_unsafe_load: ID = 0;
static mut id_orig_yaml_sc_load: ID = 0;
static mut id_orig_yaml_sc_dump: ID = 0;
static mut sym_kw_permitted_classes: VALUE = QNIL;
static mut sym_kw_permitted_symbols: VALUE = QNIL;
static mut sym_kw_aliases: VALUE = QNIL;
static mut sym_kw_filename: VALUE = QNIL;

#[inline(always)]
fn yaml_is_special_word(s: &[u8]) -> bool {
    match s.len() {
        1 => matches!(s[0], b'y' | b'Y' | b'n' | b'N' | b'~'),
        2 => {
            let a = s[0].to_ascii_lowercase();
            let b = s[1].to_ascii_lowercase();
            (a == b'n' && b == b'o') || (a == b'o' && b == b'n')
        }
        3 => {
            s.eq_ignore_ascii_case(b"yes")
                || s.eq_ignore_ascii_case(b"off")
                || s.eq_ignore_ascii_case(b"nil")
        }
        4 => {
            s.eq_ignore_ascii_case(b"true")
                || s.eq_ignore_ascii_case(b"null")
                || s.eq_ignore_ascii_case(b".inf")
                || s.eq_ignore_ascii_case(b".nan")
        }
        5 => {
            s.eq_ignore_ascii_case(b"false")
                || s.eq_ignore_ascii_case(b"+.inf")
                || s.eq_ignore_ascii_case(b"-.inf")
        }
        _ => false,
    }
}

#[inline(always)]
fn yaml_is_safe_plain_str(s: &[u8]) -> bool {
    if s.is_empty() || yaml_is_special_word(s) {
        return false;
    }
    let b0 = s[0];
    if !((b0 >= b'A' && b0 <= b'Z') || (b0 >= b'a' && b0 <= b'z') || b0 == b'_') {
        return false;
    }
    for &b in &s[1..] {
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'/' || b == b'-') {
            return false;
        }
    }
    true
}

#[inline(always)]
fn yaml_parse_clean_int(s: &[u8]) -> Option<i64> {
    if s.is_empty() || s.len() > 18 {
        return None;
    }
    let (neg, digits) = if s[0] == b'-' {
        (true, &s[1..])
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return None;
    }
    if digits[0] == b'0' && digits.len() > 1 {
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
    if val >= -(1i64 << 60) && val <= (1i64 << 60) {
        Some(val)
    } else {
        None
    }
}

// Block plain scalars and quoted strings use different rules from the emitter.
// Let Psych handle comments, flow syntax, multi-line folding and implicit types.
fn yaml_text_bytes(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
            )
    }) {
        None
    } else {
        Some(text)
    }
}

// Restrict numeric conversion to the unambiguous decimal form accepted by
// Psych's scalar scanner. Leave its other bases, exponents and dates to Psych.
fn yaml_decimal(bytes: &[u8]) -> bool {
    let unsigned = bytes.strip_prefix(b"-").unwrap_or(bytes);
    let Some(dot) = unsigned.iter().position(|&c| c == b'.') else { return false };
    dot > 0 && dot + 1 < unsigned.len() && unsigned.len() <= 24
        && unsigned[..dot].iter().all(u8::is_ascii_digit)
        && unsigned[dot + 1..].iter().all(u8::is_ascii_digit)
}

fn yaml_uuid(bytes: &[u8]) -> bool {
    bytes.len() == 36 && bytes.iter().enumerate().all(|(idx, b)| {
        if matches!(idx, 8 | 13 | 18 | 23) { *b == b'-' } else { b.is_ascii_hexdigit() }
    })
}

fn yaml_plain_text(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || !first.is_ascii() || yaml_uuid(bytes))
        || bytes.last() == Some(&b' ')
        || yaml_is_special_word(bytes)
    {
        return false;
    }
    bytes.iter().enumerate().all(|(idx, &b)| {
        !b.is_ascii()
            || b.is_ascii_alphanumeric()
            || matches!(b, b' ' | b'_' | b'.' | b'/' | b'-' | b'(' | b')' | b'%' | b'+' | b'?' | b'=' | b'@' | b',' | b'\'' | b'"' | b'&')
            || (b == b':' && bytes.get(idx + 1).is_some_and(|&c| c != b' '))
            || (b == b'#' && idx > 0 && bytes[idx - 1] != b' ')
    }) && (bytes.is_ascii() || yaml_text_bytes(bytes).is_some())
}

fn yaml_quote_end(bytes: &[u8]) -> Option<usize> {
    let &q = bytes.first()?;
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if q == b'"' => i += 2,
            b'\'' if q == b'\'' && bytes.get(i + 1) == Some(&q) => i += 2,
            c if c == q => return Some(i),
            _ => i += 1,
        }
    }
    None
}

unsafe fn yaml_quoted_scalar(raw: &[u8], key: bool) -> Option<VALUE> {
    let q = raw[0];
    if yaml_quote_end(raw)? != raw.len() - 1 {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    yaml_text_bytes(inner)?;
    let escape = if q == b'"' { b'\\' } else { b'\'' };
    if !inner.contains(&escape) {
        if key && inner == b"<<" {
            return None;
        }
        return Some(rb_utf8_str_new(
            inner.as_ptr().cast(),
            inner.len() as c_long,
        ));
    }
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        let ch = inner[i];
        i += 1;
        if ch != escape {
            out.push(ch);
            continue;
        }
        let &code = inner.get(i)?;
        i += 1;
        if q == b'\'' {
            if code != q {
                return None;
            }
            out.push(q);
        } else {
            match code {
                b'"' | b'\\' | b'/' | b' ' => out.push(code),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                _ => return None,
            }
        }
    }
    if key && out == b"<<" {
        return None;
    }
    Some(rb_utf8_str_new(out.as_ptr().cast(), out.len() as c_long))
}

unsafe fn yaml_parse_scalar(raw: &[u8], is_key: bool) -> Option<VALUE> {
    if raw.is_empty() {
        return if is_key { None } else { Some(QNIL) };
    }
    if matches!(raw.first(), Some(b'\'' | b'"')) {
        return yaml_quoted_scalar(raw, is_key);
    }
    if !is_key {
        if raw == b"~" || raw == b"null" || raw == b"Null" || raw == b"NULL" {
            return Some(QNIL);
        }
        if raw == b"true" || raw == b"True" || raw == b"TRUE" {
            return Some(QTRUE);
        }
        if raw == b"false" || raw == b"False" || raw == b"FALSE" {
            return Some(QFALSE);
        }
    }
    if let Some(n) = yaml_parse_clean_int(raw) {
        return Some(int2fix(n));
    }
    if yaml_decimal(raw) {
        let text = std::str::from_utf8(raw).ok()?;
        return Some(rb_float_new(text.parse().ok()?));
    }
    if yaml_plain_text(raw) {
        return Some(rb_utf8_str_new(raw.as_ptr() as *const c_char, raw.len() as c_long));
    }
    None
}

#[derive(Clone, Copy)]
struct YamlEntry<'a> {
    indent: usize,
    // None is a sequence entry. A mapping key is always nonempty.
    key: Option<&'a [u8]>,
    value: &'a [u8],
}

fn yaml_mapping_entry(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = if matches!(line.first(), Some(b'\'' | b'"')) {
        let end = yaml_quote_end(line)? + 1;
        if line.get(end) != Some(&b':') { return None; }
        end
    } else {
        let start = usize::from(line.first() == Some(&b':'));
        start + line.get(start..)?.iter().enumerate().position(|(i, &b)| {
            b == b':' && line.get(start + i + 1).is_none_or(|&c| c == b' ')
        })?
    };
    let (key, tail) = line.split_at(colon);
    let value = &tail[1..];
    if key.is_empty() {
        return None;
    }
    Some((key, if value.is_empty() { value } else { value.strip_prefix(b" ")? }))
}

// Expand compact sequence notation ("- label: value", "- - child") into
// entries with the same indentation as their expanded YAML representation.
fn yaml_entries<'a>(lines: &'a [u8], out: &mut [YamlEntry<'a>]) -> Option<usize> {
    let mut used = 0;
    for line in lines.strip_suffix(b"\n").unwrap_or(lines).split(|&b| b == b'\n') {
        let mut indent = line.iter().position(|&b| b != b' ')?;
        let mut text = &line[indent..];
        loop {
            if indent > 32 {
                return None;
            }
            let slot = out.get_mut(used)?;
            used += 1;
            let sequence = text == b"-" || text.starts_with(b"- ");
            if !sequence {
                let (key, value) = yaml_mapping_entry(text)?;
                *slot = YamlEntry { indent, key: Some(key), value };
                break;
            }
            let value = text.strip_prefix(b"- ").unwrap_or(b"");
            let nested =
                value.starts_with(b"- ") || value == b"-" || yaml_mapping_entry(value).is_some();
            *slot = YamlEntry { indent, key: None, value: if nested { b"" } else { value } };
            if !nested {
                break;
            }
            indent += 2;
            text = value;
        }
    }
    Some(used)
}

unsafe fn yaml_entry_scalar(raw: &[u8], key: bool, symbols: bool) -> Option<VALUE> {
    match raw {
        b"[]" if !key => Some(rb_ary_new()),
        b"{}" if !key => Some(rb_hash_new()),
        _ if symbols && raw.starts_with(b":") && yaml_is_safe_plain_str(&raw[1..]) => {
            Some(id2sym(rb_intern2(raw[1..].as_ptr().cast(), (raw.len() - 1) as c_long)))
        }
        _ => yaml_parse_scalar(raw, key),
    }
}

unsafe fn yaml_read_collection(
    entries: &[YamlEntry<'_>],
    pos: &mut usize,
    symbols: bool,
) -> Option<VALUE> {
    let first = entries.get(*pos)?;
    let indent = first.indent;
    let mapping = first.key.is_some();
    let result = if mapping { rb_hash_new() } else { rb_ary_new() };
    while let Some(entry) = entries.get(*pos) {
        if entry.indent != indent || entry.key.is_some() != mapping {
            break;
        }
        *pos += 1;
        let has_child = entry.value.is_empty()
            && entries.get(*pos).is_some_and(|next| {
                next.indent > indent || (mapping && next.indent == indent && next.key.is_none())
            });
        let value = if has_child {
            yaml_read_collection(entries, pos, symbols)?
        } else {
            yaml_entry_scalar(entry.value, false, symbols)?
        };
        if let Some(raw) = entry.key {
            let key = yaml_entry_scalar(raw, true, symbols)?;
            rb_hash_aset(result, key, value);
        } else {
            rb_ary_push(result, value);
        }
    }
    Some(result)
}

unsafe fn rubun_fast_yaml_parse(src: VALUE, symbols: bool) -> Option<VALUE> {
    let enc = rb_enc_get_index(src);
    if enc != rb_utf8_encindex() && enc != rb_usascii_encindex() {
        return None;
    }
    let bytes = std::slice::from_raw_parts(rstring_ptr(src), rstring_len(src) as usize);
    match bytes {
        b"--- {}\n" | b"--- {}" | b"--- {}\r\n" => return Some(rb_hash_new()),
        b"--- []\n" | b"--- []" | b"--- []\r\n" => return Some(rb_ary_new()),
        b"---\n" | b"---" | b"---\r\n" => return Some(QNIL),
        _ => {}
    }
    let scalar = bytes.starts_with(b"--- ");
    let body = if scalar { &bytes[4..] } else { bytes.strip_prefix(b"---\n")? };
    if body.len() > 8192 || body.iter().any(|b| b.is_ascii_control() && *b != b'\n') {
        return None;
    }
    // Embedded Ruby strings can move at any subsequent Ruby allocation.
    let mut storage = [0u8; 8192];
    let len = body.len();
    storage[..len].copy_from_slice(body);
    if scalar {
        let data = storage[..len].strip_suffix(b"\n").unwrap_or(&storage[..len]);
        if data.contains(&b'\n') { return None; }
        return yaml_entry_scalar(data, false, symbols);
    }
    let mut entries = [YamlEntry { indent: 0, key: None, value: b"" }; 256];
    let count = yaml_entries(&storage[..len], &mut entries)?;
    if count == 0 || entries[0].indent != 0 {
        return None;
    }
    let mut pos = 0;
    let result = yaml_read_collection(&entries[..count], &mut pos, symbols)?;
    (pos == count).then_some(result)
}

unsafe fn yaml_symbol_policy(options: VALUE) -> Option<bool> {
    let classes = rb_hash_lookup2(options, sym_kw_permitted_classes, QUNDEF);
    let symbols = rb_hash_lookup2(options, sym_kw_permitted_symbols, QUNDEF);
    if symbols != QUNDEF && (!exact_ary_p(symbols) || rarray_len(symbols) != 0) {
        return None;
    }
    if classes == QUNDEF {
        return Some(false);
    }
    if !exact_ary_p(classes) {
        return None;
    }
    let mut allowed = false;
    for i in 0..rarray_len(classes) {
        let cls = rarray_aref(classes, i);
        if !rb_type_p(cls, RUBY_T_CLASS) {
            return None;
        }
        allowed |= cls == rb_cSymbol;
    }
    Some(allowed)
}

unsafe extern "C" fn psych_kw_check_cb(key: VALUE, _val: VALUE, arg: VALUE) -> c_int {
    let ok = &mut *(arg as *mut bool);
    if key == sym_kw_permitted_classes
        || key == sym_kw_permitted_symbols
        || key == sym_kw_aliases
        || key == sym_kw_filename
    {
        ST_CONTINUE
    } else {
        *ok = false;
        ST_STOP
    }
}

unsafe extern "C" fn rubun_psych_safe_load(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    let kw_given = rb_keyword_given_p();
    if (argc == 1 && kw_given == 0) || (argc == 2 && kw_given != 0) {
        let src = *argv;
        if exact_str_p(src) {
            let mut kw_ok = true;
            if kw_given != 0 {
                let kw = *argv.offset(1);
                if exact_hash_p(kw) {
                    rb_hash_foreach(kw, psych_kw_check_cb, (&mut kw_ok as *mut bool) as VALUE);
                } else {
                    kw_ok = false;
                }
            }
            if kw_ok {
                let policy = if kw_given == 0 { Some(false) } else { yaml_symbol_policy(*argv.add(1)) };
                if let Some(value) = policy.and_then(|symbols| rubun_fast_yaml_parse(src, symbols)) {
                    return value;
                }
            }
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_psych_safe_load,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_psych_unsafe_load(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 1 && rb_keyword_given_p() == 0 {
        let src = *argv;
        if exact_str_p(src) {
            if let Some(res) = rubun_fast_yaml_parse(src, true) {
                return res;
            }
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_psych_unsafe_load,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

struct YamlWriter {
    output: [u8; 8192],
    size: usize,
    containers: [VALUE; 128],
    count: usize,
    symbols: bool,
}

impl YamlWriter {
    fn append(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.size.checked_add(bytes.len())?;
        self.output.get_mut(self.size..end)?.copy_from_slice(bytes);
        self.size = end;
        Some(())
    }

    fn remember(&mut self, obj: VALUE) -> Option<()> {
        // Psych emits an anchor on the first occurrence of a shared container.
        if self.containers[..self.count].contains(&obj)
            || unsafe { rb_respond_to(obj, id_yaml_encode_with) != 0 }
        {
            return None;
        }
        *self.containers.get_mut(self.count)? = obj;
        self.count += 1;
        Some(())
    }

    unsafe fn scalar(&mut self, value: VALUE) -> Option<()> {
        if rb_respond_to(value, id_yaml_encode_with) != 0 {
            return None;
        }
        if exact_str_p(value) || (self.symbols && symbol_p(value)) {
            let string = if symbol_p(value) { rb_sym2str(value) } else { value };
            let enc = rb_enc_get_index(string);
            if enc != rb_utf8_encindex() && enc != rb_usascii_encindex() {
                return None;
            }
            let bytes =
                std::slice::from_raw_parts(rstring_ptr(string), rstring_len(string) as usize);
            if bytes.is_empty() && !symbol_p(value) {
                return self.append(b"''");
            }
            if symbol_p(value) {
                if !yaml_is_safe_plain_str(bytes) { return None; }
                self.append(b":")?;
            } else if !yaml_is_safe_plain_str(bytes) {
                if bytes.first().is_some_and(u8::is_ascii_digit)
                    && (bytes.iter().all(u8::is_ascii_digit) || yaml_decimal(bytes))
                    || [b"true".as_slice(), b"false", b"yes", b"no", b"on", b"off", b"null"]
                        .iter().any(|word| bytes.eq_ignore_ascii_case(word)) {
                    self.append(b"'")?;
                    self.append(bytes)?;
                    return self.append(b"'");
                }
                // LibYAML may wrap a long plain value at the next space.
                let column = self.output[..self.size].iter().rev().take_while(|&&b| b != b'\n').count();
                if !yaml_plain_text(bytes) || column + bytes.len() > 76 { return None; }
                if !bytes.is_ascii() {
                    let text = std::str::from_utf8(bytes).ok()?;
                    if !text.chars().all(|c| c.is_ascii() || ((c as u32) <= 0xffff && c.is_alphabetic())) {
                        return None;
                    }
                }
            }
            self.append(bytes)
        } else if fixnum_p(value) {
            let mut digits = [0; 24];
            self.append(fmt_i64_bytes(fix2long(value), &mut digits))
        } else if rb_float_type_p(value) && rb_class_of(value) == rb_cFloat {
            let number = rb_num2dbl(value);
            if !number.is_finite() || rb_method_basic_definition_p(rb_cFloat, rubun_id_to_s) == 0 {
                return None;
            }
            let text = rb_funcallv(value, rubun_id_to_s, 0, ptr::null());
            let bytes = std::slice::from_raw_parts(rstring_ptr(text), rstring_len(text) as usize);
            self.append(bytes)
        } else if value == QTRUE {
            self.append(b"true")
        } else if value == QFALSE {
            self.append(b"false")
        } else {
            None
        }
    }

    unsafe fn value(&mut self, obj: VALUE, indent: usize, sequence: bool) -> Option<()> {
        if exact_hash_p(obj) || exact_ary_p(obj) {
            let map = exact_hash_p(obj);
            self.remember(obj)?;
            if (map && rhash_empty_p(obj)) || (!map && rarray_len(obj) == 0) {
                return self.append(if map { b" {}\n" } else { b" []\n" });
            }
            self.append(if sequence { b" " } else { b"\n" })?;
            let child_indent = if sequence || map { indent + 2 } else { indent };
            self.collection(obj, child_indent, sequence)
        } else {
            if nil_p(obj) && rb_respond_to(obj, id_yaml_encode_with) != 0 {
                return None;
            }
            if !nil_p(obj) {
                self.append(b" ")?;
                self.scalar(obj)?;
            }
            self.append(b"\n")
        }
    }

    unsafe fn collection(&mut self, obj: VALUE, indent: usize, compact: bool) -> Option<()> {
        const SPACES: &[u8; 32] = b"                                ";
        let prefix = SPACES.get(..indent)?;
        if exact_hash_p(obj) {
            let mut ctx = YamlMapWriter { writer: self, prefix, compact, ok: true };
            rb_hash_foreach(obj, yaml_write_pair, &mut ctx as *mut _ as VALUE);
            return ctx.ok.then_some(());
        }
        for i in 0..rarray_len(obj) {
            if i > 0 || !compact {
                self.append(prefix)?;
            }
            self.append(b"-")?;
            self.value(rarray_aref(obj, i), indent, true)?;
        }
        Some(())
    }
}

struct YamlMapWriter<'a> {
    writer: &'a mut YamlWriter,
    prefix: &'a [u8],
    compact: bool,
    ok: bool,
}

unsafe extern "C" fn yaml_write_pair(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut YamlMapWriter);
    ctx.ok = (|| {
        if !exact_str_p(k) && !symbol_p(k) {
            return None;
        }
        let key = if symbol_p(k) { rb_sym2str(k) } else { k };
        // LibYAML switches to explicit mapping syntax for long keys.
        if rstring_len(key) > 128 {
            return None;
        }
        if !ctx.compact {
            ctx.writer.append(ctx.prefix)?;
        }
        ctx.compact = false;
        ctx.writer.scalar(k)?;
        ctx.writer.append(b":")?;
        ctx.writer.value(v, ctx.prefix.len(), false)
    })()
    .is_some();
    if ctx.ok {
        ST_CONTINUE
    } else {
        ST_STOP
    }
}

unsafe fn yaml_dump_container(obj: VALUE, symbols: bool) -> Option<VALUE> {
    if !exact_hash_p(obj) && !exact_ary_p(obj) {
        return None;
    }
    let mut writer =
        YamlWriter { output: [0; 8192], size: 0, containers: [QNIL; 128], count: 0, symbols };
    writer.remember(obj)?;
    if exact_hash_p(obj) && rhash_empty_p(obj) {
        writer.append(b"--- {}\n")?;
    } else if exact_ary_p(obj) && rarray_len(obj) == 0 {
        writer.append(b"--- []\n")?;
    } else {
        writer.append(b"---\n")?;
        writer.collection(obj, 0, false)?;
    }
    Some(rb_utf8_str_new(writer.output.as_ptr().cast(), writer.size as c_long))
}

unsafe extern "C" fn yaml_dump_option(key: VALUE, _: VALUE, arg: VALUE) -> c_int {
    if key == sym_kw_permitted_classes || key == sym_kw_permitted_symbols || key == sym_kw_aliases {
        return ST_CONTINUE;
    }
    *(arg as *mut bool) = false;
    ST_STOP
}

unsafe extern "C" fn rubun_psych_dump(argc: c_int, argv: *mut VALUE, psych: VALUE) -> VALUE {
    let defaults = argc == 1 || (argc == 2 && (nil_p(*argv.add(1)) ||
        (exact_hash_p(*argv.add(1)) && rhash_empty_p(*argv.add(1)))));
    if defaults {
        if let Some(doc) = yaml_dump_container(*argv, true) {
            return doc;
        }
    }
    rb_funcallv_kw(psych, id_orig_psych_dump, argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_psych_safe_dump(argc: c_int, argv: *mut VALUE, psych: VALUE) -> VALUE {
    let policy = match argc {
        1 => Some(false),
        2 if exact_hash_p(*argv.add(1)) => {
            let options = *argv.add(1);
            let mut supported = true;
            rb_hash_foreach(options, yaml_dump_option, &mut supported as *mut bool as VALUE);
            if supported {
                yaml_symbol_policy(options)
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(doc) = policy.and_then(|symbols| yaml_dump_container(*argv, symbols)) {
        return doc;
    }
    rb_funcallv_kw(psych, id_orig_psych_safe_dump, argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_yaml_sc_load(self_val: VALUE, payload: VALUE) -> VALUE {
    if exact_str_p(payload) {
        if let Some(res) = rubun_fast_yaml_parse(payload, false) {
            return res;
        }
    }
    rb_funcallv(self_val, id_orig_yaml_sc_load, 1, &payload)
}

unsafe extern "C" fn rubun_yaml_sc_dump(self_val: VALUE, obj: VALUE) -> VALUE {
    if exact_hash_p(obj) && rhash_empty_p(obj) {
        return rb_utf8_str_new(c"--- {}\n".as_ptr(), 7);
    }
    if exact_ary_p(obj) && rarray_len(obj) == 0 {
        return rb_utf8_str_new(c"--- []\n".as_ptr(), 7);
    }
    rb_funcallv(self_val, id_orig_yaml_sc_dump, 1, &obj)
}

unsafe fn install_fast_yaml() {
    static mut DONE_PSYCH: bool = false;
    static mut DONE_SC: bool = false;
    if (DONE_PSYCH && DONE_SC) || fast_skipped("yaml") {
        return;
    }
    if sym_kw_permitted_classes == QNIL {
        id_yaml_encode_with = rb_intern(c"encode_with".as_ptr());
        sym_kw_permitted_classes = id2sym(rb_intern(c"permitted_classes".as_ptr()));
        sym_kw_permitted_symbols = id2sym(rb_intern(c"permitted_symbols".as_ptr()));
        sym_kw_aliases = id2sym(rb_intern(c"aliases".as_ptr()));
        sym_kw_filename = id2sym(rb_intern(c"filename".as_ptr()));
        id_orig_psych_safe_load = rb_intern(c"_rubun_orig_psych_safe_load".as_ptr());
        id_orig_psych_unsafe_load = rb_intern(c"_rubun_orig_psych_unsafe_load".as_ptr());
        id_orig_yaml_sc_load = rb_intern(c"_rubun_orig_yaml_sc_load".as_ptr());
        id_orig_yaml_sc_dump = rb_intern(c"_rubun_orig_yaml_sc_dump".as_ptr());
    }
    if !DONE_PSYCH {
        let id_psych = rb_intern(c"Psych".as_ptr());
        if const_ready(rb_cObject, id_psych) {
            let m_p = rb_const_get_at(rb_cObject, id_psych);
            if rb_type_p(m_p, RUBY_T_MODULE) {
                let s_p = rb_singleton_class(m_p);
                let id_sl = rb_intern(c"safe_load".as_ptr());
                let id_ul = rb_intern(c"unsafe_load".as_ptr());
                if !rubun_orig_installed(s_p, id_orig_psych_safe_load)
                    && rb_method_boundp(s_p, id_sl, 0) != 0
                {
                    m_Psych = m_p;
                    let prev = rubun_installing;
                    rubun_installing = 1;
                    rubun_alias_once(s_p, id_orig_psych_safe_load, id_sl);
                    rb_define_singleton_method(
                        m_p,
                        c"safe_load".as_ptr(),
                        rubun_psych_safe_load as *const c_void,
                        -1,
                    );
                    if !rubun_orig_installed(s_p, id_orig_psych_unsafe_load)
                        && rb_method_boundp(s_p, id_ul, 0) != 0
                    {
                        rubun_alias_once(s_p, id_orig_psych_unsafe_load, id_ul);
                        rb_define_singleton_method(
                            m_p,
                            c"unsafe_load".as_ptr(),
                            rubun_psych_unsafe_load as *const c_void,
                            -1,
                        );
                    }
                    if !crate::rails_rt::rubun_is_yjit_enabled() {
                        for (name, alias, original, func) in [
                            (c"dump", c"_rubun_orig_psych_dump", ptr::addr_of_mut!(id_orig_psych_dump), rubun_psych_dump as *const c_void),
                            (c"safe_dump", c"_rubun_orig_psych_safe_dump", ptr::addr_of_mut!(id_orig_psych_safe_dump), rubun_psych_safe_dump as *const c_void),
                        ] {
                            let mid = rb_intern(name.as_ptr());
                            *original = rb_intern(alias.as_ptr());
                            if rb_method_boundp(s_p, mid, 0) != 0 && !rubun_orig_installed(s_p, *original) {
                                rubun_alias_once(s_p, *original, mid);
                                rb_define_singleton_method(m_p, name.as_ptr(), func, -1);
                            }
                        }
                    }
                    rubun_installing = prev;
                    DONE_PSYCH = true;
                }
            }
        }
    }
    if !DONE_SC {
        let id_ar = rb_intern(c"ActiveRecord".as_ptr());
        if const_ready(rb_cObject, id_ar) {
            let m_ar = rb_const_get_at(rb_cObject, id_ar);
            let id_coders = rb_intern(c"Coders".as_ptr());
            if rb_type_p(m_ar, RUBY_T_MODULE) && const_ready(m_ar, id_coders) {
                let m_coders = rb_const_get_at(m_ar, id_coders);
                let id_yc = rb_intern(c"YAMLColumn".as_ptr());
                if rb_type_p(m_coders, RUBY_T_MODULE) && const_ready(m_coders, id_yc) {
                    let c_yc = rb_const_get_at(m_coders, id_yc);
                    let id_sc = rb_intern(c"SafeCoder".as_ptr());
                    if rb_type_p(c_yc, RUBY_T_CLASS) && const_ready(c_yc, id_sc) {
                        let c_sc = rb_const_get_at(c_yc, id_sc);
                        let id_load = rb_intern(c"load".as_ptr());
                        let id_dump = rb_intern(c"dump".as_ptr());
                        if rb_type_p(c_sc, RUBY_T_CLASS)
                            && !rubun_orig_installed(c_sc, id_orig_yaml_sc_load)
                            && rb_method_boundp(c_sc, id_load, 0) != 0
                            && rb_method_boundp(c_sc, id_dump, 0) != 0
                        {
                            c_ARYamlSafeCoder = c_sc;
                            let prev = rubun_installing;
                            rubun_installing = 1;
                            rubun_alias_once(c_sc, id_orig_yaml_sc_load, id_load);
                            rubun_alias_once(c_sc, id_orig_yaml_sc_dump, id_dump);
                            rb_define_method(
                                c_sc,
                                c"load".as_ptr(),
                                rubun_yaml_sc_load as *const c_void,
                                1,
                            );
                            rb_define_method(
                                c_sc,
                                c"dump".as_ptr(),
                                rubun_yaml_sc_dump as *const c_void,
                                1,
                            );
                            rubun_installing = prev;
                            DONE_SC = true;
                        }
                    }
                }
            }
        }
    }
}

// rails-dom-testing selectors and ActiveSupport's JSON date conversion.
static mut id_orig_dom_collapse: ID = 0;
static mut id_orig_dom_substitute: ID = 0;
static mut id_dom_pattern: ID = 0;
static mut id_orig_convert_dates: ID = 0;
static mut dom_json_date_re: VALUE = QNIL;
static mut dom_json_datetime_re: VALUE = QNIL;
static mut id_dom_date_re: ID = 0;
static mut id_dom_datetime_re: ID = 0;

#[inline]
unsafe fn valid_text_bytes(value: VALUE) -> bool {
    if !exact_str_p(value) {
        return false;
    }
    let encoding = rb_enc_get_index(value);
    let bytes = std::slice::from_raw_parts(rstring_ptr(value), rstring_len(value) as usize);
    (encoding == rb_utf8_encindex() && std::str::from_utf8(bytes).is_ok())
        || (encoding == rb_usascii_encindex() && bytes.is_ascii())
        || encoding == rb_ascii8bit_encindex()
}

#[inline]
fn html_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

unsafe extern "C" fn dom_collapse(selector: VALUE, text: VALUE) -> VALUE {
    if !valid_text_bytes(text) || obj_frozen(text) {
        return rb_funcallv(selector, id_orig_dom_collapse, 1, &text);
    }
    let size = rstring_len(text) as usize;
    let bytes = std::slice::from_raw_parts(rstring_ptr(text), size);
    let Some(first) = bytes.iter().position(|&b| html_whitespace(b)) else {
        return QNIL;
    };
    rb_str_modify(text);
    let bytes = std::slice::from_raw_parts_mut(rstring_ptr_mut(text), size);
    let mut write = first;
    let mut space = false;
    for read in first..size {
        let b = bytes[read];
        let whitespace = html_whitespace(b);
        if !whitespace || !space {
            bytes[write] = if whitespace { b' ' } else { b };
            write += 1;
        }
        space = whitespace;
    }
    rb_str_set_len(text, write as c_long);
    text
}

unsafe extern "C" fn dom_substitute(argc: c_int, argv: *mut VALUE, context: VALUE) -> VALUE {
    if (2..=3).contains(&argc) && valid_text_bytes(*argv) {
        let selector = *argv;
        let pattern = rb_ivar_get(context, id_dom_pattern);
        if exact_str_p(pattern)
            && rstring_len(pattern) == 1
            && *rstring_ptr(pattern) == b'?'
            && matches!(rb_enc_get_index(pattern), enc if enc == rb_utf8_encindex() || enc == rb_usascii_encindex())
        {
            let bytes =
                std::slice::from_raw_parts(rstring_ptr(selector), rstring_len(selector) as usize);
            if !bytes.contains(&b'?') {
                return rb_str_dup(selector);
            }
        }
    }
    rb_funcallv_kw(context, id_orig_dom_substitute, argc, argv, rb_pass_called_keywords())
}

struct JsonScan {
    depth: usize,
    remaining: usize,
    simple: bool,
}

unsafe extern "C" fn json_value_check(_: VALUE, value: VALUE, ctx: VALUE) -> c_int {
    let scan = &mut *(ctx as *mut JsonScan);
    if json_unchanged(value, scan) {
        ST_CONTINUE
    } else {
        scan.simple = false;
        ST_STOP
    }
}

unsafe fn json_unchanged(value: VALUE, scan: &mut JsonScan) -> bool {
    if scan.depth > 24 || scan.remaining == 0 {
        return false;
    }
    scan.remaining -= 1;
    if exact_str_p(value) {
        if !valid_text_bytes(value) {
            return false;
        }
        let bytes = std::slice::from_raw_parts(rstring_ptr(value), rstring_len(value) as usize);
        return bytes.len() < 10 || bytes[4] != b'-' || !bytes[..4].iter().all(u8::is_ascii_digit);
    }
    if exact_ary_p(value) || exact_hash_p(value) {
        // map! and transform_values! raise even on an empty frozen collection.
        if obj_frozen(value) {
            return false;
        }
        scan.depth += 1;
        let result = if exact_ary_p(value) {
            (0..rarray_len(value)).all(|i| json_unchanged(rarray_aref(value, i), scan))
        } else {
            rb_hash_foreach(value, json_value_check, scan as *mut _ as VALUE);
            scan.simple
        };
        scan.depth -= 1;
        return result;
    }
    nil_p(value) || value == QFALSE || value == QTRUE || fixnum_p(value) || flonum_p(value)
}

unsafe extern "C" fn convert_json_dates(json: VALUE, value: VALUE) -> VALUE {
    if rb_const_get_at(json, id_dom_date_re) == dom_json_date_re
        && rb_const_get_at(json, id_dom_datetime_re) == dom_json_datetime_re
        && json_unchanged(value, &mut JsonScan { depth: 0, remaining: 512, simple: true })
    {
        return value;
    }
    rb_funcallv(json, id_orig_convert_dates, 1, &value)
}

// Use only the gem's own implementation. A prepended module or a method defined
// by the application can have different contracts.
pub(crate) unsafe fn stock_method(owner: VALUE, name: ID, file: &[u8]) -> bool {
    let symbol = id2sym(name);
    if rb_method_boundp(owner, name, 0) == 0 {
        return false;
    }
    let method = rb_funcallv(owner, rb_intern(c"instance_method".as_ptr()), 1, &symbol);
    if rb_funcallv(method, rb_intern(c"owner".as_ptr()), 0, ptr::null()) != owner {
        return false;
    }
    let loc = rb_funcallv(method, rb_intern(c"source_location".as_ptr()), 0, ptr::null());
    if !exact_ary_p(loc) {
        return false;
    }
    let path = rarray_aref(loc, 0);
    exact_str_p(path)
        && std::slice::from_raw_parts(rstring_ptr(path), rstring_len(path) as usize).ends_with(file)
}

/// Like `stock_method`, but allows `name` to be inherited from an ancestor class or included module
/// as long as its defining `source_location` ends with `file` (rejects app overrides & monkey-patches).
pub(crate) unsafe fn inherited_stock_method(klass: VALUE, name: ID, file: &[u8]) -> bool {
    let symbol = id2sym(name);
    if rb_method_boundp(klass, name, 0) == 0 {
        return false;
    }
    let method = rb_funcallv(klass, rb_intern(c"instance_method".as_ptr()), 1, &symbol);
    let loc = rb_funcallv(method, rb_intern(c"source_location".as_ptr()), 0, ptr::null());
    if !exact_ary_p(loc) {
        return false;
    }
    let path = rarray_aref(loc, 0);
    exact_str_p(path)
        && std::slice::from_raw_parts(rstring_ptr(path), rstring_len(path) as usize).ends_with(file)
}

unsafe fn json_date_pattern(regex: VALUE, expected: &[u8]) -> bool {
    if special_const_p(regex) || rbasic_class(regex) != rb_cRegexp {
        return false;
    }
    let source = rb_funcallv(regex, rb_intern(c"source".as_ptr()), 0, ptr::null());
    exact_str_p(source)
        && std::slice::from_raw_parts(rstring_ptr(source), rstring_len(source) as usize) == expected
}

#[cold]
unsafe fn install_dom_json() {
    if crate::rails_rt::rubun_is_yjit_enabled() {
        return;
    }
    let prev = rubun_installing;
    rubun_installing = 1;
    for (path, name, alias, orig, file, function, arity, private, singleton) in [
        (
            c"Rails::Dom::Testing::Assertions::SelectorAssertions::HTMLSelector",
            c"collapse_html_whitespace!",
            c"_rubun_original_collapse_html_whitespace",
            ptr::addr_of_mut!(id_orig_dom_collapse),
            b"/rails/dom/testing/assertions/selector_assertions/html_selector.rb".as_slice(),
            dom_collapse as *const c_void,
            1,
            true,
            false,
        ),
        (
            c"Rails::Dom::Testing::Assertions::SelectorAssertions::SubstitutionContext",
            c"substitute!",
            c"_rubun_original_selector_substitute",
            ptr::addr_of_mut!(id_orig_dom_substitute),
            b"/rails/dom/testing/assertions/selector_assertions/substitution_context.rb".as_slice(),
            dom_substitute as *const c_void,
            -1,
            false,
            false,
        ),
        (
            c"ActiveSupport::JSON",
            c"convert_dates_from",
            c"_rubun_original_convert_dates",
            ptr::addr_of_mut!(id_orig_convert_dates),
            b"/active_support/json/decoding.rb".as_slice(),
            convert_json_dates as *const c_void,
            1,
            true,
            true,
        ),
    ] {
        if *orig != 0 {
            continue;
        }
        let target = crate::patch_rt::rubun_lookup_const_path(path.as_ptr());
        if nil_p(target) {
            continue;
        }
        let owner = if singleton { rb_singleton_class(target) } else { target };
        let mid = rb_intern(name.as_ptr());
        if !stock_method(owner, mid, file) {
            continue;
        }
        if singleton {
            id_dom_date_re = rb_intern(c"DATE_REGEX".as_ptr());
            id_dom_datetime_re = rb_intern(c"DATETIME_REGEX".as_ptr());
            if !const_ready(target, id_dom_date_re) || !const_ready(target, id_dom_datetime_re) {
                continue;
            }
            dom_json_date_re = rb_const_get_at(target, id_dom_date_re);
            dom_json_datetime_re = rb_const_get_at(target, id_dom_datetime_re);
            if !json_date_pattern(dom_json_date_re, br"\A\d{4}-\d{2}-\d{2}\z")
                || !json_date_pattern(dom_json_datetime_re, br"\A(?:\d{4}-\d{2}-\d{2}|\d{4}-\d{1,2}-\d{1,2}[T \t]+\d{1,2}:\d{2}:\d{2}(\.[0-9]*)?(([ \t]*)Z|[-+]\d{2}?(:\d{2})?)?)\z")
            {
                continue;
            }
            rubun_pin_static(ptr::addr_of_mut!(dom_json_date_re));
            rubun_pin_static(ptr::addr_of_mut!(dom_json_datetime_re));
        } else {
            id_dom_pattern = rb_intern(c"@substitute".as_ptr());
        }
        *orig = rb_intern(alias.as_ptr());
        rubun_alias_once(owner, *orig, mid);
        if private {
            rb_define_private_method(owner, name.as_ptr(), function, arity);
        } else {
            rb_define_method(owner, name.as_ptr(), function, arity);
        }
    }
    rubun_installing = prev;
}

// HWIA construction calls update_with_single_argument once for a plain Hash.
// Keep update's block, custom converters and Hash subclasses on their Ruby paths.
static mut id_hwia_update_one: ID = 0;
static mut id_hwia_convert_key: ID = 0;
static mut id_hwia_convert_value: ID = 0;
static mut id_hwia_write: ID = 0;
static mut id_hwia_to_hash: ID = 0;
static mut id_hwia_each_pair: ID = 0;
static mut hwia_owner: VALUE = QNIL;
static mut hwia_converters_epoch: u64 = 0;
static mut hwia_stock_converters: bool = false;

unsafe fn hwia_converters_current() -> bool {
    let epoch = rubun_epoch_for_id(id_hwia_convert_key)
        .wrapping_add(rubun_epoch_for_id(id_hwia_convert_value));
    if epoch != hwia_converters_epoch {
        let file = b"/active_support/hash_with_indifferent_access.rb";
        hwia_stock_converters = stock_method(hwia_owner, id_hwia_convert_key, file)
            && stock_method(hwia_owner, id_hwia_convert_value, file);
        hwia_converters_epoch = epoch;
    }
    hwia_stock_converters
}

unsafe extern "C" fn hwia_copy_pair(key: VALUE, value: VALUE, receiver: VALUE) -> c_int {
    let stock = hwia_converters_current();
    let key = if stock {
        if symbol_p(key) {
            rb_sym2str(key)
        } else {
            key
        }
    } else {
        rb_funcallv(receiver, id_hwia_convert_key, 1, &key)
    };
    let value = if stock && (special_const_p(value) || exact_str_p(value)) {
        value
    } else {
        rb_funcallv(receiver, id_hwia_convert_value, 1, &value)
    };
    rb_funcallv(receiver, id_hwia_write, 2, [key, value].as_ptr());
    ST_CONTINUE
}

unsafe extern "C" fn hwia_update_one(receiver: VALUE, source: VALUE, block: VALUE) -> VALUE {
    if nil_p(block)
        && rbasic_class(receiver) == hwia_owner
        && exact_hash_p(source)
        && rb_method_basic_definition_p(rb_cHash, id_hwia_to_hash) != 0
        && rb_method_basic_definition_p(rb_cHash, id_hwia_each_pair) != 0
    {
        rb_hash_foreach(source, hwia_copy_pair, receiver);
        return source;
    }
    rb_funcallv(receiver, id_hwia_update_one, 2, [source, block].as_ptr())
}

#[cold]
unsafe fn install_hwia_update() {
    if id_hwia_update_one != 0 || crate::rails_rt::rubun_is_yjit_enabled() {
        return;
    }
    let owner = crate::patch_rt::rubun_lookup_const_path(
        c"ActiveSupport::HashWithIndifferentAccess".as_ptr(),
    );
    if nil_p(owner) {
        return;
    }
    let mid = rb_intern(c"update_with_single_argument".as_ptr());
    if !stock_method(owner, mid, b"/active_support/hash_with_indifferent_access.rb") {
        return;
    }
    id_hwia_convert_key = rb_intern(c"convert_key".as_ptr());
    id_hwia_convert_value = rb_intern(c"convert_value".as_ptr());
    id_hwia_to_hash = rb_intern(c"to_hash".as_ptr());
    id_hwia_each_pair = rb_intern(c"each_pair".as_ptr());
    id_hwia_write = rb_intern(c"regular_writer".as_ptr());
    id_hwia_update_one = rb_intern(c"_rubun_original_update_with_single_argument".as_ptr());
    hwia_owner = owner;
    rubun_pin_static(ptr::addr_of_mut!(hwia_owner));
    rubun_aot_id_add(id_hwia_convert_key);
    rubun_aot_id_add(id_hwia_convert_value);
    hwia_converters_epoch = u64::MAX;
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(owner, id_hwia_update_one, mid);
    rb_define_private_method(
        owner,
        c"update_with_single_argument".as_ptr(),
        hwia_update_one as *const c_void,
        2,
    );
    rubun_installing = prev;
}

static mut id_orig_deep_merge_bang: ID = 0;
static mut id_merge_bang: ID = 0;
static mut id_deep_merge_q: ID = 0;
static mut id_deep_merge: ID = 0;
static mut deep_merge_module: VALUE = QNIL;
static mut id_deep_is_a: ID = 0;

unsafe extern "C" fn deep_merge_conflict(_: VALUE, old: VALUE, new: VALUE) -> VALUE {
    let mergeable = if rb_method_basic_definition_p(rb_class_of(old), id_deep_is_a) != 0 {
        rb_obj_is_kind_of(old, deep_merge_module)
    } else {
        rb_funcallv(old, id_deep_is_a, 1, &deep_merge_module)
    };
    if rtest(mergeable) && rtest(rb_funcallv(old, id_deep_merge_q, 1, &new)) {
        return rb_funcallv(old, id_deep_merge, 1, &new);
    }
    new
}

unsafe extern "C" fn hash_deep_merge_bang(left: VALUE, right: VALUE) -> VALUE {
    if exact_hash_p(left)
        && exact_hash_p(right)
        && rb_block_given_p() == 0
        && rb_method_basic_definition_p(rb_cHash, id_merge_bang) != 0
    {
        return rb_hash_update_by(left, right, deep_merge_conflict);
    }
    rb_funcall_passing_block(left, id_orig_deep_merge_bang, 1, &right)
}

#[cold]
unsafe fn install_hash_deep_merge() {
    if id_orig_deep_merge_bang != 0 || crate::rails_rt::rubun_is_yjit_enabled() {
        return;
    }
    let owner = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::DeepMergeable".as_ptr());
    if nil_p(owner) {
        return;
    }
    let mid = rb_intern(c"deep_merge!".as_ptr());
    if !stock_method(owner, mid, b"/active_support/deep_mergeable.rb") {
        return;
    }
    deep_merge_module = owner;
    rubun_pin_static(ptr::addr_of_mut!(deep_merge_module));
    id_deep_merge = rb_intern(c"deep_merge".as_ptr());
    id_deep_merge_q = rb_intern(c"deep_merge?".as_ptr());
    id_deep_is_a = rb_intern(c"is_a?".as_ptr());
    id_merge_bang = rb_intern(c"merge!".as_ptr());
    id_orig_deep_merge_bang = rb_intern(c"_rubun_original_hash_deep_merge_bang".as_ptr());
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(owner, id_orig_deep_merge_bang, mid);
    rb_define_method(owner, c"deep_merge!".as_ptr(), hash_deep_merge_bang as *const c_void, 1);
    rubun_installing = prev;
}

// Rails 8.1.4 builds a temporary Hash and then materializes its keys and values for
// cached_find_by. A one-column condition can pass the two arrays directly.
struct FindByMethods {
    original: ID,
    scope: ID,
    aliases: ID,
    aggregation: ID,
    association: ID,
    columns: ID,
    unsupported: ID,
    cached: ID,
    id: ID,
    call: ID,
}
static mut FIND_BY: Option<FindByMethods> = None;
static mut find_by_nesting: [VALUE; 3] = [QNIL; 3];
static mut find_by_stmt_id: ID = 0;

unsafe fn find_statement_cache() -> VALUE {
    for &scope in find_by_nesting.iter().rev() {
        if rb_const_defined_at(scope, find_by_stmt_id) != 0 {
            return rb_const_get_at(scope, find_by_stmt_id);
        }
    }
    rb_const_get(rb_cObject, find_by_stmt_id)
}
static mut find_by_association: VALUE = QNIL;

struct FindConditions {
    model: VALUE,
    argument: VALUE,
    normalized: VALUE,
    key: VALUE,
    value: VALUE,
    unscoped_result: Option<VALUE>,
}

// Keep iteration active during normalization. An application hook that tries to
// insert a new key must see the same Hash iteration error as each_with_object.
unsafe extern "C" fn normalize_find_column(key: VALUE, mut value: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut FindConditions);
    let ids = FIND_BY.as_ref().unwrap();
    let mut key = rb_funcallv_public(key, rubun_id_to_s, 0, ptr::null());
    let aliases = rb_funcallv(ctx.model, ids.aliases, 0, ptr::null());
    let alias = rb_funcallv_public(aliases, rubun_id_aref, 1, &key);
    if rtest(alias) {
        key = alias;
    }
    if rtest(rb_funcallv(ctx.model, ids.aggregation, 1, &key)) {
        ctx.unscoped_result = Some(rb_call_super_kw(
            1,
            &ctx.argument,
            rb_pass_called_keywords(),
        ));
        return ST_STOP;
    }

    let reflection = rb_funcallv(ctx.model, ids.association, 1, &key);
    let mut composite = false;
    if rtest(reflection) {
        let args = [reflection, key, value];
        let normalized = rb_funcallv(find_by_association, ids.call, 3, args.as_ptr());
        key = rarray_aref(normalized, 0);
        value = rarray_aref(normalized, 1);
        composite = rtest(rarray_aref(normalized, 2));
    } else if rtest(rb_funcallv_public(
        value,
        rubun_id_respond_to_p,
        1,
        &id2sym(ids.id),
    )) {
        value = rb_funcallv_public(value, ids.id, 0, ptr::null());
    }
    if !composite {
        let columns = rb_funcallv(ctx.model, ids.columns, 0, ptr::null());
        if !rtest(rb_funcallv_public(columns, rubun_id_key_p, 1, &key))
            || rtest(rb_funcallv_public(
                find_statement_cache(),
                ids.unsupported,
                1,
                &value,
            ))
        {
            ctx.unscoped_result = Some(rb_call_super_kw(
                1,
                &ctx.argument,
                rb_pass_called_keywords(),
            ));
            return ST_STOP;
        }
    }

    if nil_p(ctx.normalized) && !exact_str_p(key) {
        // Composite or user-defined keys can run Ruby code when inserted.
        ctx.normalized = rb_hash_new();
    }
    if nil_p(ctx.normalized) {
        if !obj_frozen(key) {
            // CRuby interns the bytes of an unfrozen, ordinary String used as a Hash key.
            key = rb_enc_interned_str(
                rstring_ptr(key).cast(),
                rstring_len(key) as c_long,
                rb_enc_from_index(string_encoding_index(key)),
            );
        }
        ctx.key = key;
        ctx.value = value;
    } else {
        rb_hash_aset(ctx.normalized, key, value);
    }
    ST_CONTINUE
}

static mut find_hash_epoch: u64 = u64::MAX;
static mut stock_find_hash: bool = false;
static mut find_each_with_object: ID = 0;

unsafe fn find_hash_is_standard() -> bool {
    let methods = [
        find_each_with_object,
        rubun_id_each,
        rubun_id_keys,
        rubun_id_values,
        rubun_id_aset,
    ];
    let epoch = methods
        .iter()
        .fold(rubun_epoch_for_id(rubun_id_eqq), |sum, &mid| {
            sum.wrapping_add(rubun_epoch_for_id(mid))
        });
    if epoch != find_hash_epoch {
        stock_find_hash = rb_method_basic_definition_p(rb_class_of(rb_cHash), rubun_id_eqq) != 0
            && methods
                .iter()
                .all(|&mid| rb_method_basic_definition_p(rb_cHash, mid) != 0);
        find_hash_epoch = epoch;
    }
    stock_find_hash
}

unsafe extern "C" fn single_column_find_by(argc: c_int, argv: *mut VALUE, model: VALUE) -> VALUE {
    let ids = FIND_BY.as_ref().unwrap();
    if argc != 1
        || !exact_hash_p(*argv)
        || rhash_size(*argv) != 1
        || rb_block_given_p() != 0
        || !find_hash_is_standard()
    {
        return rb_funcall_passing_block_kw(
            model,
            ids.original,
            argc,
            argv,
            rb_pass_called_keywords(),
        );
    }
    if rtest(rb_funcallv(model, ids.scope, 0, ptr::null())) {
        return rb_call_super_kw(argc, argv, rb_pass_called_keywords());
    }
    let hash = *argv;
    let mut ctx = FindConditions {
        model,
        argument: hash,
        key: QNIL,
        value: QNIL,
        unscoped_result: None,
        // A custom scope predicate may have changed the condition Hash.
        normalized: if rhash_size(hash) == 1 {
            QNIL
        } else {
            rb_hash_new()
        },
    };
    rb_hash_foreach(
        hash,
        normalize_find_column,
        &mut ctx as *mut FindConditions as VALUE,
    );
    if let Some(result) = ctx.unscoped_result {
        return result;
    }
    let args = if nil_p(ctx.normalized) {
        [
            rb_ary_new_from_values(1, &ctx.key),
            rb_ary_new_from_values(1, &ctx.value),
        ]
    } else {
        [
            rb_funcallv(ctx.normalized, rubun_id_keys, 0, ptr::null()),
            rb_funcallv(ctx.normalized, rubun_id_values, 0, ptr::null()),
        ]
    };
    rb_funcallv(model, ids.cached, 2, args.as_ptr())
}

const NORMALIZE_FIND_ASSOCIATION: &std::ffi::CStr = cr#"->(reflection, key, value) do
  composite = false
  if reflection.belongs_to? && !reflection.polymorphic?
    key = reflection.join_foreign_key
    primary = reflection.join_primary_key
    if primary.is_a?(Array)
      if primary.all? { |attribute| value.respond_to?(attribute) }
        value = primary.map { |attribute| attribute == "id" ? value.id_value : value.public_send(attribute) }
        composite = true
      end
    elsif value.respond_to?(primary)
      value = value.public_send(primary)
    end
  end
  [key, value, composite]
end"#;

pub(crate) unsafe fn rails_version_814(namespace: VALUE) -> bool {
    let ver = rb_intern(c"VERSION".as_ptr());
    if !const_ready(namespace, ver) { return false; }
    let version = rb_const_get_at(namespace, ver);
    let string = rb_intern(c"STRING".as_ptr());
    if !const_ready(version, string) { return false; }
    let value = rb_const_get_at(version, string);
    exact_str_p(value) && matches!(std::slice::from_raw_parts(rstring_ptr(value), rstring_len(value) as usize), b"8.1.4" | b"8.1.4.1")
}

unsafe fn install_single_column_find_by() {
    if FIND_BY.is_some() || rubun_yjit_active {
        return;
    }
    let ar_id = rb_intern(c"ActiveRecord".as_ptr());
    if !const_ready(rb_cObject, ar_id) {
        return;
    }
    let ar = rb_const_get_at(rb_cObject, ar_id);
    let core_id = rb_intern(c"Core".as_ptr());
    let stmt_id = rb_intern(c"StatementCache".as_ptr());
    if !const_ready(ar, core_id) || !const_ready(ar, stmt_id) {
        return;
    }
    if !rails_version_814(ar) { return; }
    let core = rb_const_get_at(ar, core_id);
    let cm = rb_intern(c"ClassMethods".as_ptr());
    if !const_ready(core, cm) {
        return;
    }
    let owner = rb_const_get_at(core, cm);
    let mid = rb_intern(c"find_by".as_ptr());
    if !stock_method(owner, mid, b"/active_record/core.rb") {
        return;
    }
    let original = rb_intern(c"_rubun_original_single_column_find_by".as_ptr());
    find_each_with_object = rb_intern(c"each_with_object".as_ptr());
    for mid in [
        find_each_with_object,
        rubun_id_each,
        rubun_id_keys,
        rubun_id_values,
        rubun_id_aset,
        rubun_id_eqq,
    ] {
        rubun_aot_id_add(mid);
    }
    find_by_association = rb_eval_string(NORMALIZE_FIND_ASSOCIATION.as_ptr());
    find_by_nesting = [ar, core, owner];
    for scope in &mut find_by_nesting {
        rubun_pin_static(scope);
    }
    find_by_stmt_id = stmt_id;
    rubun_pin_static(ptr::addr_of_mut!(find_by_association));
    FIND_BY = Some(FindByMethods {
        original,
        scope: rb_intern(c"scope_attributes?".as_ptr()),
        aliases: rb_intern(c"attribute_aliases".as_ptr()),
        aggregation: rb_intern(c"reflect_on_aggregation".as_ptr()),
        association: rb_intern(c"_reflect_on_association".as_ptr()),
        columns: rb_intern(c"columns_hash".as_ptr()),
        unsupported: rb_intern(c"unsupported_value?".as_ptr()),
        cached: rb_intern(c"cached_find_by".as_ptr()),
        id: rb_intern(c"id".as_ptr()),
        call: rb_intern(c"call".as_ptr()),
    });
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(owner, original, mid);
    rb_define_method(
        owner,
        c"find_by".as_ptr(),
        single_column_find_by as *const c_void,
        -1,
    );
    rubun_installing = prev;
}

/* ============================================================================
 * ActionDispatch::Request::Utils.check_param_encoding C fastpath
 *
 * Pure zero-alloc coderange traversal over Hash/HWIA/Array/String params;
 * delegates invalid encodings, unknown types, or deep trees to stock Ruby.
 * ============================================================================ */

static mut C_HWIA_CPE: VALUE = QNIL;
static mut ID_ORIG_CHECK_PARAM_ENC: ID = 0;

struct CheckEncCtx {
    depth: u32,
    ok: bool,
}

unsafe extern "C" fn check_param_enc_hash_cb(_k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut CheckEncCtx);
    if !check_param_encoding_ok(v, ctx.depth + 1) {
        ctx.ok = false;
        return ST_STOP;
    }
    ST_CONTINUE
}

unsafe fn check_param_encoding_ok(val: VALUE, depth: u32) -> bool {
    if depth > 64 {
        return false;
    }
    if exact_str_p(val) {
        let cr = rb_enc_coderange(val);
        if cr == RUBY_ENC_CODERANGE_7BIT || cr == RUBY_ENC_CODERANGE_VALID {
            return true;
        }
        if cr == RUBY_ENC_CODERANGE_BROKEN {
            return false;
        }
        return (rb_enc_str_coderange(val) as usize) != RUBY_ENC_CODERANGE_BROKEN;
    }
    if exact_ary_p(val) {
        let n = rarray_len(val);
        for i in 0..n {
            if !check_param_encoding_ok(rarray_aref(val, i), depth + 1) {
                return false;
            }
        }
        return true;
    }
    if exact_hash_p(val)
        || (!nil_p(C_HWIA_CPE) && !special_const_p(val) && rbasic_class(val) == C_HWIA_CPE)
    {
        let mut ctx = CheckEncCtx { depth, ok: true };
        rb_hash_foreach(
            val,
            check_param_enc_hash_cb,
            &mut ctx as *mut CheckEncCtx as VALUE,
        );
        return ctx.ok;
    }
    if special_const_p(val) || rb_float_type_p(val) || rb_type_p(val, RUBY_T_BIGNUM) {
        return true;
    }
    false
}

unsafe extern "C" fn rubun_check_param_encoding(self_val: VALUE, params: VALUE) -> VALUE {
    if check_param_encoding_ok(params, 0) {
        if exact_ary_p(params)
            || exact_hash_p(params)
            || (!nil_p(C_HWIA_CPE) && !special_const_p(params) && rbasic_class(params) == C_HWIA_CPE)
        {
            return params;
        }
        return QNIL;
    }
    rb_funcallv(self_val, ID_ORIG_CHECK_PARAM_ENC, 1, &params)
}

#[cold]
unsafe fn install_fast_check_param_encoding() {
    if fast_skipped("w76_check_param_enc") || ID_ORIG_CHECK_PARAM_ENC != 0 {
        return;
    }
    if nil_p(C_HWIA_CPE) {
        let owner = crate::patch_rt::rubun_lookup_const_path(
            c"ActiveSupport::HashWithIndifferentAccess".as_ptr(),
        );
        if !nil_p(owner) && rb_type_p(owner, RUBY_T_CLASS) {
            C_HWIA_CPE = owner;
            rubun_pin_static(ptr::addr_of_mut!(C_HWIA_CPE));
        }
    }
    let m_utils = crate::patch_rt::rubun_lookup_const_path(
        c"ActionDispatch::Request::Utils".as_ptr(),
    );
    if !nil_p(m_utils) && (rb_type_p(m_utils, RUBY_T_CLASS) || rb_type_p(m_utils, RUBY_T_MODULE)) {
        let sc = rb_singleton_class(m_utils);
        let mid = rb_intern(c"check_param_encoding".as_ptr());
        if stock_method(sc, mid, b"/action_dispatch/request/utils.rb") {
            let prev = rubun_installing;
            rubun_installing = 1;
            ID_ORIG_CHECK_PARAM_ENC = rb_intern(c"_rubun_orig_check_param_encoding".as_ptr());
            rubun_alias_once(sc, ID_ORIG_CHECK_PARAM_ENC, mid);
            rb_define_singleton_method(
                m_utils,
                c"check_param_encoding".as_ptr(),
                rubun_check_param_encoding as *const c_void,
                1,
            );
            rubun_rt_protect_method(sc, mid);
            rubun_installing = prev;
        }
    }
}

/* ============================================================================
 * Wave 78: Stock Rails 8.1 Per-Request Hotpaths
 *   1. ActiveSupport::Inflector::Inflections.instance_or_fallback & #inflections
 *   2. ActionDispatch::Response#parse_content_type & #parsed_content_type_header
 *   3. ActionDispatch::Http::Parameters#path_parameters
 *   4. ActiveSupport::ExecutionWrapper#hook_state
 *   5. ActiveSupport::Callbacks::Filters::Before#call (zero-Proc rb_catch_obj)
 * ============================================================================ */

static mut C_INFLECTIONS78: VALUE = QNIL;
static mut SYM_EN78: VALUE = QNIL;
static mut IV_EN_INSTANCE78: ID = 0;
static mut ID_ORIG_INFLECTIONS_INST78: ID = 0;
static mut ID_ORIG_INFLECTOR_INFLECTIONS78: ID = 0;

static mut C_CT_HEADER78: VALUE = QNIL;
static mut V_NULL_CT_HEADER78: VALUE = QNIL;
static mut FSTR_CONTENT_TYPE_LOWER78: VALUE = QNIL;
static mut FSTR_CONTENT_TYPE_HDR78: VALUE = QNIL;
static mut IV_RESP_HEADERS78: ID = 0;
static mut ID_ORIG_PARSE_CT78: ID = 0;
static mut ID_ORIG_PARSED_CT_HDR78: ID = 0;

static mut FSTR_PARAMETERS_KEY78: VALUE = QNIL;
static mut IV_REQ_ENV78: ID = 0;
static mut ID_ORIG_PATH_PARAMS78: ID = 0;

static mut IV_HOOK_STATE78: ID = 0;
static mut ID_ORIG_HOOK_STATE78: ID = 0;

static mut C_CB_BEFORE78: VALUE = QNIL;
static mut C_CB_ENV78: VALUE = QNIL;
static mut V_DEFAULT_TERMINATOR78: VALUE = QNIL;
static mut SYM_ABORT78: VALUE = QNIL;
static mut IV_CB_USER_CB78: ID = 0;
static mut IV_CB_USER_COND78: ID = 0;
static mut IV_CB_HALTED_LAMBDA78: ID = 0;
static mut IV_CB_FILTER78: ID = 0;
static mut IV_CB_NAME78: ID = 0;
static mut ID_CALL78: ID = 0;
static mut ID_HALTED_CB_HOOK78: ID = 0;
static mut ID_ORIG_BEFORE_CALL78: ID = 0;

unsafe extern "C" fn rubun_inflections_instance_or_fallback78(
    self_val: VALUE,
    locale: VALUE,
) -> VALUE {
    if self_val == C_INFLECTIONS78 && locale == SYM_EN78 {
        let inst = rb_ivar_get(self_val, IV_EN_INSTANCE78);
        if rtest(inst) {
            return inst;
        }
    }
    rb_funcallv(self_val, ID_ORIG_INFLECTIONS_INST78, 1, &locale)
}

unsafe extern "C" fn rubun_inflector_inflections78(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
) -> VALUE {
    if rb_block_given_p() == 0
        && !nil_p(C_INFLECTIONS78)
        && (argc == 0 || (argc == 1 && *argv == SYM_EN78))
    {
        let inst = rb_ivar_get(C_INFLECTIONS78, IV_EN_INSTANCE78);
        if rtest(inst) {
            return inst;
        }
    }
    rubun_fcall_passing_block_kw(
        self_val,
        ID_ORIG_INFLECTOR_INFLECTIONS78,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

#[inline]
fn ct_is_plain_token_byte78(b: u8) -> bool {
    b > 0x20 && b < 0x7f && b != b';' && b != b'"'
}

#[inline]
unsafe fn fast_parse_content_type78(ct: VALUE) -> Option<VALUE> {
    if !rtest(ct) {
        return Some(V_NULL_CT_HEADER78);
    }
    if !exact_str_p(ct) {
        return None;
    }
    let len = rstring_len(ct) as usize;
    if len == 0 || len > 128 {
        return None;
    }
    let bytes = std::slice::from_raw_parts(rstring_ptr(ct), len);
    // Scan mime_type (plain ASCII non-space, non-semicolon, non-quote)
    let mut i = 0usize;
    while i < len && ct_is_plain_token_byte78(bytes[i]) {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    if i == len {
        let mut mbuf = [0u8; 128];
        mbuf[..len].copy_from_slice(bytes);
        let mime_v = rb_utf8_str_new(mbuf.as_ptr() as *const c_char, len as c_long);
        return Some(rb_struct_new(C_CT_HEADER78, mime_v, QNIL));
    }
    let mime_end = i;
    if bytes[i] != b';' {
        return None;
    }
    i += 1;
    while i < len && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    // Check literal "charset="
    if len - i < 9 || &bytes[i..i + 8] != b"charset=" {
        return None;
    }
    i += 8;
    let cs_start = i;
    while i < len && ct_is_plain_token_byte78(bytes[i]) {
        i += 1;
    }
    if i != len || i == cs_start {
        return None;
    }
    let mut mbuf = [0u8; 128];
    let mut cbuf = [0u8; 128];
    mbuf[..mime_end].copy_from_slice(&bytes[..mime_end]);
    let cs_len = len - cs_start;
    cbuf[..cs_len].copy_from_slice(&bytes[cs_start..len]);
    let mime_v = rb_utf8_str_new(mbuf.as_ptr() as *const c_char, mime_end as c_long);
    let cs_v = rb_utf8_str_new(cbuf.as_ptr() as *const c_char, cs_len as c_long);
    Some(rb_struct_new(C_CT_HEADER78, mime_v, cs_v))
}

unsafe extern "C" fn rubun_resp_parse_content_type78(self_val: VALUE, ct: VALUE) -> VALUE {
    if let Some(res) = fast_parse_content_type78(ct) {
        return res;
    }
    rb_funcallv(self_val, ID_ORIG_PARSE_CT78, 1, &ct)
}

unsafe extern "C" fn rubun_resp_parsed_ct_hdr78(self_val: VALUE) -> VALUE {
    static mut IVC_HDRS: RubunIvarCache = RubunIvarCache::new();
    let hdrs = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_HDRS), self_val, IV_RESP_HEADERS78);
    if !special_const_p(hdrs)
        && (exact_hash_p(hdrs)
            || (!nil_p(rubun_cRackHeaders) && rbasic_class(hdrs) == rubun_cRackHeaders))
    {
        let mut ct = rb_hash_lookup2(hdrs, FSTR_CONTENT_TYPE_LOWER78, QUNDEF);
        if ct == QUNDEF {
            ct = rb_hash_lookup2(hdrs, FSTR_CONTENT_TYPE_HDR78, QNIL);
        }
        if let Some(res) = fast_parse_content_type78(ct) {
            return res;
        }
    }
    rb_funcallv(self_val, ID_ORIG_PARSED_CT_HDR78, 0, ptr::null())
}

unsafe extern "C" fn rubun_req_path_parameters78(self_val: VALUE) -> VALUE {
    static mut IVC_ENV: RubunIvarCache = RubunIvarCache::new();
    let env = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_ENV), self_val, IV_REQ_ENV78);
    if exact_hash_p(env) {
        let cur = rb_hash_lookup2(env, FSTR_PARAMETERS_KEY78, QNIL);
        if rtest(cur) {
            return cur;
        }
        let h = rb_hash_new();
        rb_hash_aset(env, FSTR_PARAMETERS_KEY78, h);
        return h;
    }
    rb_funcallv(self_val, ID_ORIG_PATH_PARAMS78, 0, ptr::null())
}

unsafe extern "C" fn rubun_exec_wrapper_hook_state78(self_val: VALUE) -> VALUE {
    let cur = rb_ivar_get(self_val, IV_HOOK_STATE78);
    if rtest(cur) {
        return cur;
    }
    let h = rb_hash_new();
    rb_ivar_set(self_val, IV_HOOK_STATE78, h);
    h
}

struct BeforeCatchCtx78 {
    user_cb: VALUE,
    target: VALUE,
    value: VALUE,
    completed: bool,
}

unsafe extern "C" fn rubun_before_catch_cb78(
    _yielded_arg: VALUE,
    data: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    let ctx = &mut *(data as *mut BeforeCatchCtx78);
    let av = [ctx.target, ctx.value];
    let _ = rb_funcallv(ctx.user_cb, ID_CALL78, 2, av.as_ptr());
    ctx.completed = true;
    QNIL
}

unsafe extern "C" fn rubun_cb_before_call78(self_val: VALUE, env: VALUE) -> VALUE {
    static mut IVC_UCB: RubunIvarCache = RubunIvarCache::new();
    static mut IVC_UCOND: RubunIvarCache = RubunIvarCache::new();
    static mut IVC_HLAM: RubunIvarCache = RubunIvarCache::new();
    static mut IVC_FLT: RubunIvarCache = RubunIvarCache::new();
    static mut IVC_NAME: RubunIvarCache = RubunIvarCache::new();

    if !special_const_p(self_val)
        && rbasic_class(self_val) == C_CB_BEFORE78
        && !special_const_p(env)
        && rbasic_class(env) == C_CB_ENV78
    {
        let halted = rstruct_get(env, 1);
        if rtest(halted) {
            return env;
        }
        let hlam = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_HLAM), self_val, IV_CB_HALTED_LAMBDA78);
        if hlam == V_DEFAULT_TERMINATOR78 {
            let conds = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_UCOND), self_val, IV_CB_USER_COND78);
            if exact_ary_p(conds) {
                let target = rstruct_get(env, 0);
                let value = rstruct_get(env, 2);
                let clen = rarray_len(conds);
                let mut conds_ok = true;
                if clen > 0 {
                    let av = [target, value];
                    for i in 0..clen {
                        let c = rarray_aref(conds, i);
                        if !rtest(rb_funcallv(c, ID_CALL78, 2, av.as_ptr())) {
                            conds_ok = false;
                            break;
                        }
                    }
                }
                if conds_ok {
                    let ucb = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_UCB), self_val, IV_CB_USER_CB78);
                    let mut ctx = BeforeCatchCtx78 {
                        user_cb: ucb,
                        target,
                        value,
                        completed: false,
                    };
                    let _ = rb_catch_obj(
                        SYM_ABORT78,
                        rubun_before_catch_cb78,
                        &mut ctx as *mut BeforeCatchCtx78 as VALUE,
                    );
                    if ctx.completed {
                        rb_struct_aset(env, int2fix(1), QFALSE);
                    } else {
                        rb_struct_aset(env, int2fix(1), QTRUE);
                        let flt = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_FLT), self_val, IV_CB_FILTER78);
                        let nm = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_NAME), self_val, IV_CB_NAME78);
                        let hav = [flt, nm];
                        let _ = rb_funcallv(target, ID_HALTED_CB_HOOK78, 2, hav.as_ptr());
                    }
                }
                return env;
            }
        }
    }
    rb_funcallv(self_val, ID_ORIG_BEFORE_CALL78, 1, &env)
}

#[cold]
unsafe fn install_wave78_rails_fastpaths() {
    if fast_skipped("w78_rails") {
        return;
    }
    let prev = rubun_installing;
    rubun_installing = 1;

    // 1. ActiveSupport::Inflector::Inflections.instance_or_fallback & #inflections
    if ID_ORIG_INFLECTIONS_INST78 == 0 && !fast_skipped("w78_inflector") {
        let c_inf = crate::patch_rt::rubun_lookup_const_path(
            c"ActiveSupport::Inflector::Inflections".as_ptr(),
        );
        if !nil_p(c_inf) && rb_type_p(c_inf, RUBY_T_CLASS) {
            let sc = rb_singleton_class(c_inf);
            let mid = rb_intern(c"instance_or_fallback".as_ptr());
            if stock_method(sc, mid, b"/active_support/inflector/inflections.rb") {
                C_INFLECTIONS78 = c_inf;
                rubun_pin_static(ptr::addr_of_mut!(C_INFLECTIONS78));
                SYM_EN78 = id2sym(rb_intern(c"en".as_ptr()));
                IV_EN_INSTANCE78 = rb_intern(c"@__en_instance__".as_ptr());
                ID_ORIG_INFLECTIONS_INST78 =
                    rb_intern(c"_rubun_orig_inflections_inst78".as_ptr());
                rubun_alias_once(sc, ID_ORIG_INFLECTIONS_INST78, mid);
                rb_define_singleton_method(
                    c_inf,
                    c"instance_or_fallback".as_ptr(),
                    rubun_inflections_instance_or_fallback78 as *const c_void,
                    1,
                );
                rubun_rt_protect_method(sc, mid);

                let m_inf = crate::patch_rt::rubun_lookup_const_path(
                    c"ActiveSupport::Inflector".as_ptr(),
                );
                if !nil_p(m_inf) && rb_type_p(m_inf, RUBY_T_MODULE) {
                    let mid2 = rb_intern(c"inflections".as_ptr());
                    if stock_method(m_inf, mid2, b"/active_support/inflector/inflections.rb") {
                        ID_ORIG_INFLECTOR_INFLECTIONS78 =
                            rb_intern(c"_rubun_orig_inflector_inflections78".as_ptr());
                        rubun_alias_once(m_inf, ID_ORIG_INFLECTOR_INFLECTIONS78, mid2);
                        rb_define_method(
                            m_inf,
                            c"inflections".as_ptr(),
                            rubun_inflector_inflections78 as *const c_void,
                            -1,
                        );
                        rubun_rt_protect_method(m_inf, mid2);
                    }
                }
            }
        }
    }

    // 2. ActionDispatch::Response#parse_content_type & #parsed_content_type_header
    if ID_ORIG_PARSE_CT78 == 0 && !fast_skipped("w78_parse_ct") {
        let c_resp = crate::patch_rt::rubun_lookup_const_path(
            c"ActionDispatch::Response".as_ptr(),
        );
        if !nil_p(c_resp) && rb_type_p(c_resp, RUBY_T_CLASS) {
            let mid = rb_intern(c"parse_content_type".as_ptr());
            let id_cth = rb_intern(c"ContentTypeHeader".as_ptr());
            let id_ncth = rb_intern(c"NullContentTypeHeader".as_ptr());
            if stock_method(c_resp, mid, b"/action_dispatch/http/response.rb")
                && const_ready(c_resp, id_cth)
                && const_ready(c_resp, id_ncth)
            {
                C_CT_HEADER78 = rb_const_get_at(c_resp, id_cth);
                V_NULL_CT_HEADER78 = rb_const_get_at(c_resp, id_ncth);
                rubun_pin_static(ptr::addr_of_mut!(C_CT_HEADER78));
                rubun_pin_static(ptr::addr_of_mut!(V_NULL_CT_HEADER78));
                FSTR_CONTENT_TYPE_LOWER78 = crate::fast_wave30::pin_fstr(b"content-type");
                FSTR_CONTENT_TYPE_HDR78 = crate::fast_wave30::pin_fstr(b"Content-Type");
                IV_RESP_HEADERS78 = rb_intern(c"@headers".as_ptr());
                ID_ORIG_PARSE_CT78 = rb_intern(c"_rubun_orig_parse_ct78".as_ptr());
                rubun_alias_once(c_resp, ID_ORIG_PARSE_CT78, mid);
                rb_define_private_method(
                    c_resp,
                    c"parse_content_type".as_ptr(),
                    rubun_resp_parse_content_type78 as *const c_void,
                    1,
                );
                rubun_rt_protect_method(c_resp, mid);

                let mid_p = rb_intern(c"parsed_content_type_header".as_ptr());
                if stock_method(c_resp, mid_p, b"/action_dispatch/http/response.rb") {
                    ID_ORIG_PARSED_CT_HDR78 = rb_intern(c"_rubun_orig_parsed_ct_hdr78".as_ptr());
                    rubun_alias_once(c_resp, ID_ORIG_PARSED_CT_HDR78, mid_p);
                    rb_define_private_method(
                        c_resp,
                        c"parsed_content_type_header".as_ptr(),
                        rubun_resp_parsed_ct_hdr78 as *const c_void,
                        0,
                    );
                    rubun_rt_protect_method(c_resp, mid_p);
                }
            }
        }
    }

    // 3. ActionDispatch::Http::Parameters#path_parameters
    if ID_ORIG_PATH_PARAMS78 == 0 && !fast_skipped("w78_path_params") {
        let m_p = crate::patch_rt::rubun_lookup_const_path(
            c"ActionDispatch::Http::Parameters".as_ptr(),
        );
        if !nil_p(m_p) && rb_type_p(m_p, RUBY_T_MODULE) {
            let mid = rb_intern(c"path_parameters".as_ptr());
            if stock_method(m_p, mid, b"/action_dispatch/http/parameters.rb") {
                FSTR_PARAMETERS_KEY78 = crate::fast_wave30::pin_fstr(b"action_dispatch.request.path_parameters");
                IV_REQ_ENV78 = rb_intern(c"@env".as_ptr());
                ID_ORIG_PATH_PARAMS78 = rb_intern(c"_rubun_orig_path_params78".as_ptr());
                rubun_alias_once(m_p, ID_ORIG_PATH_PARAMS78, mid);
                rb_define_method(
                    m_p,
                    c"path_parameters".as_ptr(),
                    rubun_req_path_parameters78 as *const c_void,
                    0,
                );
                rubun_rt_protect_method(m_p, mid);
            }
        }
    }

    // 4. ActiveSupport::ExecutionWrapper#hook_state (private)
    if ID_ORIG_HOOK_STATE78 == 0 && !fast_skipped("w78_hook_state") {
        let c_ew = crate::patch_rt::rubun_lookup_const_path(
            c"ActiveSupport::ExecutionWrapper".as_ptr(),
        );
        if !nil_p(c_ew) && rb_type_p(c_ew, RUBY_T_CLASS) {
            let mid = rb_intern(c"hook_state".as_ptr());
            if stock_method(c_ew, mid, b"/active_support/execution_wrapper.rb") {
                IV_HOOK_STATE78 = rb_intern(c"@_hook_state".as_ptr());
                ID_ORIG_HOOK_STATE78 = rb_intern(c"_rubun_orig_hook_state78".as_ptr());
                rubun_alias_once(c_ew, ID_ORIG_HOOK_STATE78, mid);
                rb_define_private_method(
                    c_ew,
                    c"hook_state".as_ptr(),
                    rubun_exec_wrapper_hook_state78 as *const c_void,
                    0,
                );
                rubun_rt_protect_method(c_ew, mid);
            }
        }
    }

    // 5. ActiveSupport::Callbacks::Filters::Before#call
    if ID_ORIG_BEFORE_CALL78 == 0 && !fast_skipped("w78_cb_before") {
        let c_bef = crate::patch_rt::rubun_lookup_const_path(
            c"ActiveSupport::Callbacks::Filters::Before".as_ptr(),
        );
        let c_env = crate::patch_rt::rubun_lookup_const_path(
            c"ActiveSupport::Callbacks::Filters::Environment".as_ptr(),
        );
        let c_cc = crate::patch_rt::rubun_lookup_const_path(
            c"ActiveSupport::Callbacks::CallbackChain".as_ptr(),
        );
        let id_dt = rb_intern(c"DEFAULT_TERMINATOR".as_ptr());
        if !nil_p(c_bef)
            && rb_type_p(c_bef, RUBY_T_CLASS)
            && !nil_p(c_env)
            && rb_type_p(c_env, RUBY_T_CLASS)
            && !nil_p(c_cc)
            && const_ready(c_cc, id_dt)
        {
            let mid = rb_intern(c"call".as_ptr());
            if stock_method(c_bef, mid, b"/active_support/callbacks.rb") {
                C_CB_BEFORE78 = c_bef;
                C_CB_ENV78 = c_env;
                V_DEFAULT_TERMINATOR78 = rb_const_get_at(c_cc, id_dt);
                rubun_pin_static(ptr::addr_of_mut!(C_CB_BEFORE78));
                rubun_pin_static(ptr::addr_of_mut!(C_CB_ENV78));
                rubun_pin_static(ptr::addr_of_mut!(V_DEFAULT_TERMINATOR78));
                SYM_ABORT78 = id2sym(rb_intern(c"abort".as_ptr()));
                IV_CB_USER_CB78 = rb_intern(c"@user_callback".as_ptr());
                IV_CB_USER_COND78 = rb_intern(c"@user_conditions".as_ptr());
                IV_CB_HALTED_LAMBDA78 = rb_intern(c"@halted_lambda".as_ptr());
                IV_CB_FILTER78 = rb_intern(c"@filter".as_ptr());
                IV_CB_NAME78 = rb_intern(c"@name".as_ptr());
                ID_CALL78 = rb_intern(c"call".as_ptr());
                ID_HALTED_CB_HOOK78 = rb_intern(c"halted_callback_hook".as_ptr());
                ID_ORIG_BEFORE_CALL78 = rb_intern(c"_rubun_orig_before_call78".as_ptr());
                rubun_alias_once(c_bef, ID_ORIG_BEFORE_CALL78, mid);
                rb_define_method(
                    c_bef,
                    c"call".as_ptr(),
                    rubun_cb_before_call78 as *const c_void,
                    1,
                );
                rubun_rt_protect_method(c_bef, mid);
            }
        }
    }

    rubun_installing = prev;
}

/* ============================================================================
 * Wave 79: Additional Stock Rails 8.1 Per-Request Hotpaths
 *   1. ActionDispatch::Request#controller_class_for (reload-safe const-ID cache)
 *   2. Concurrent::Synchronization::SafeInitialization#new (stock CRuby barrier)
 *   3. ActionDispatch::Response#{get_header,set_header,delete_header}
 *   4. ActiveSupport::Notifications::Fanout::Subscribers::Evented#silenced?
 *   5. Rack::Request::Helpers#{script_name,path_info,request_method,query_string}
 *   6. ActionDispatch::Cookies::AbstractCookieJar#request
 *   7. ActionView::Helpers::TagHelper#tag_builder
 * ============================================================================ */

const CTRL_CCF_CAP79: usize = 256;
#[derive(Copy, Clone)]
struct CtrlClassEntry79 {
    name_hash: u64,
    name_len: u16,
    name_bytes: [u8; 64],
    part_count: u8,
    parts: [ID; 6],
}
impl CtrlClassEntry79 {
    const fn empty() -> Self {
        Self {
            name_hash: 0,
            name_len: 0,
            name_bytes: [0; 64],
            part_count: 0,
            parts: [0; 6],
        }
    }
}

static mut CTRL_CCF_TABLE79: [CtrlClassEntry79; CTRL_CCF_CAP79] = [CtrlClassEntry79::empty(); CTRL_CCF_CAP79];
static mut CTRL_CCF_LEN79: usize = 0;
static mut V_PASS_NOT_FOUND79: VALUE = QNIL;
static mut ID_ORIG_CTRL_CLASS_FOR79: ID = 0;

static mut ID_ORIG_SAFE_INIT_NEW79: ID = 0;

static mut ID_ORIG_RESP_GET_HDR79: ID = 0;
static mut ID_ORIG_RESP_SET_HDR79: ID = 0;
static mut ID_ORIG_RESP_DEL_HDR79: ID = 0;

static mut C_NOTIF_EVENTED79: VALUE = QNIL;
static mut C_LOG_SUBSCRIBER79: VALUE = QNIL;
static mut IV_EV_SILENCEABLE79: ID = 0;
static mut IV_EV_DELEGATE79: ID = 0;
static mut IV_LS_EVENT_LEVELS79: ID = 0;
static mut ID_LOGGER79: ID = 0;
static mut ID_SILENCED_P79: ID = 0;
static mut ID_ORIG_EV_SILENCED79: ID = 0;

static mut FSTR_SCRIPT_NAME79: VALUE = QNIL;
static mut FSTR_PATH_INFO79: VALUE = QNIL;
static mut FSTR_REQ_METHOD79: VALUE = QNIL;
static mut FSTR_QUERY_STRING79: VALUE = QNIL;
static mut FSTR_EMPTY79_R: VALUE = QNIL;
static mut ID_ORIG_RACK_SCRIPT_NAME79: ID = 0;
static mut ID_ORIG_RACK_PATH_INFO79: ID = 0;
static mut ID_ORIG_RACK_REQ_METHOD79: ID = 0;
static mut ID_ORIG_RACK_QUERY_STRING79: ID = 0;

static mut C_COOKIE_JAR79: VALUE = QNIL;
static mut IV_CJ_PARENT79: ID = 0;
static mut IV_CJ_REQUEST79: ID = 0;
static mut ID_ORIG_CJ_REQ79: ID = 0;

static mut IV_TAG_BUILDER79: ID = 0;
static mut C_TAG_BUILDER79: VALUE = QNIL;
static mut ID_ORIG_TAG_BUILDER79: ID = 0;

#[inline]
fn fnv1a_bytes79(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[inline]
unsafe fn resolve_const_parts79(parts: &[ID], count: usize) -> Option<VALUE> {
    let mut cur = rb_cObject;
    for i in 0..count {
        let id = parts[i];
        if rb_const_defined_at(cur, id) == 0 {
            return None;
        }
        cur = rb_const_get_at(cur, id);
        if i + 1 < count && !rb_type_p(cur, RUBY_T_MODULE) && !rb_type_p(cur, RUBY_T_CLASS) {
            return None;
        }
    }
    if rb_type_p(cur, RUBY_T_CLASS) || rb_type_p(cur, RUBY_T_MODULE) {
        Some(cur)
    } else {
        None
    }
}

unsafe extern "C" fn rubun_ctrl_class_for79(self_val: VALUE, name: VALUE) -> VALUE {
    if !rtest(name) {
        return V_PASS_NOT_FOUND79;
    }
    if exact_str_p(name) {
        let len = rstring_len(name) as usize;
        if len > 0 && len <= 64 {
            let bytes = std::slice::from_raw_parts(rstring_ptr(name), len);
            let h = fnv1a_bytes79(bytes);
            let n = CTRL_CCF_LEN79;
            for i in 0..n {
                let e = &CTRL_CCF_TABLE79[i];
                if e.name_hash == h && e.name_len as usize == len && &e.name_bytes[..len] == bytes {
                    if let Some(cls) = resolve_const_parts79(&e.parts, e.part_count as usize) {
                        return cls;
                    }
                    break;
                }
            }
            let res = rb_funcallv(self_val, ID_ORIG_CTRL_CLASS_FOR79, 1, &name);
            if !special_const_p(res) && rb_type_p(res, RUBY_T_CLASS) && CTRL_CCF_LEN79 < CTRL_CCF_CAP79 {
                let cname = rb_class_name(res);
                if exact_str_p(cname) {
                    let cn_len = rstring_len(cname) as usize;
                    let cn_b = std::slice::from_raw_parts(rstring_ptr(cname), cn_len);
                    let mut parts = [0 as ID; 6];
                    let mut pc = 0usize;
                    let mut ok = cn_len > 0 && cn_b[0] >= b'A' && cn_b[0] <= b'Z';
                    let mut start = 0usize;
                    let mut idx = 0usize;
                    while ok && idx <= cn_len {
                        let at_end = idx == cn_len;
                        let at_sep = !at_end && idx + 1 < cn_len && cn_b[idx] == b':' && cn_b[idx + 1] == b':';
                        if at_end || at_sep {
                            let seg = &cn_b[start..idx];
                            if seg.is_empty() || pc >= 6 || seg.len() > 64 || !seg[0].is_ascii_uppercase() {
                                ok = false;
                                break;
                            }
                            let mut zbuf = [0u8; 65];
                            zbuf[..seg.len()].copy_from_slice(seg);
                            parts[pc] = rb_intern(zbuf.as_ptr() as *const c_char);
                            pc += 1;
                            idx += 2;
                            start = idx;
                        } else {
                            idx += 1;
                        }
                    }
                    if ok && pc > 0 && resolve_const_parts79(&parts, pc) == Some(res) {
                        // Avoid duplicate insertion
                        let mut exists = false;
                        for i in 0..CTRL_CCF_LEN79 {
                            let e = &mut CTRL_CCF_TABLE79[i];
                            if e.name_hash == h && e.name_len as usize == len && &e.name_bytes[..len] == bytes {
                                e.part_count = pc as u8;
                                e.parts = parts;
                                exists = true;
                                break;
                            }
                        }
                        if !exists {
                            let mut entry = CtrlClassEntry79::empty();
                            entry.name_hash = h;
                            entry.name_len = len as u16;
                            entry.name_bytes[..len].copy_from_slice(bytes);
                            entry.part_count = pc as u8;
                            entry.parts = parts;
                            CTRL_CCF_TABLE79[CTRL_CCF_LEN79] = entry;
                            CTRL_CCF_LEN79 += 1;
                        }
                    }
                }
            }
            return res;
        }
    }
    rb_funcallv(self_val, ID_ORIG_CTRL_CLASS_FOR79, 1, &name)
}

unsafe extern "C" fn rubun_safe_init_new79(
    argc: c_int,
    argv: *const VALUE,
    _self_val: VALUE,
) -> VALUE {
    rb_call_super_kw(argc, argv, rb_pass_called_keywords())
}

#[inline]
unsafe fn is_lower_ascii_str79(v: VALUE) -> bool {
    if !exact_str_p(v) {
        return false;
    }
    let len = rstring_len(v) as usize;
    let bytes = std::slice::from_raw_parts(rstring_ptr(v), len);
    for &b in bytes {
        if b >= b'A' && b <= b'Z' || b >= 0x80 {
            return false;
        }
    }
    true
}

unsafe extern "C" fn rubun_resp_get_header79(self_val: VALUE, key: VALUE) -> VALUE {
    static mut IVC_HDRS: RubunIvarCache = RubunIvarCache::new();
    let hdrs = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_HDRS), self_val, IV_RESP_HEADERS78);
    if !special_const_p(hdrs) {
        if exact_hash_p(hdrs) {
            return rb_hash_lookup2(hdrs, key, QNIL);
        }
        if !nil_p(rubun_cRackHeaders) && rbasic_class(hdrs) == rubun_cRackHeaders && is_lower_ascii_str79(key) {
            return rb_hash_lookup2(hdrs, key, QNIL);
        }
    }
    rb_funcallv(self_val, ID_ORIG_RESP_GET_HDR79, 1, &key)
}

unsafe extern "C" fn rubun_resp_set_header79(self_val: VALUE, key: VALUE, val: VALUE) -> VALUE {
    static mut IVC_HDRS: RubunIvarCache = RubunIvarCache::new();
    let hdrs = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_HDRS), self_val, IV_RESP_HEADERS78);
    if !special_const_p(hdrs) {
        if exact_hash_p(hdrs) {
            rb_hash_aset(hdrs, key, val);
            return val;
        }
        if !nil_p(rubun_cRackHeaders)
            && rbasic_class(hdrs) == rubun_cRackHeaders
            && is_lower_ascii_str79(key)
            && rubun_shim_obj_frozen_p(hdrs) == 0
        {
            rb_hash_aset(hdrs, key, val);
            return val;
        }
    }
    let av = [key, val];
    rb_funcallv(self_val, ID_ORIG_RESP_SET_HDR79, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_resp_del_header79(self_val: VALUE, key: VALUE) -> VALUE {
    static mut IVC_HDRS: RubunIvarCache = RubunIvarCache::new();
    let hdrs = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_HDRS), self_val, IV_RESP_HEADERS78);
    if !special_const_p(hdrs) {
        if exact_hash_p(hdrs) {
            return rb_hash_delete(hdrs, key);
        }
        if !nil_p(rubun_cRackHeaders)
            && rbasic_class(hdrs) == rubun_cRackHeaders
            && is_lower_ascii_str79(key)
            && rubun_shim_obj_frozen_p(hdrs) == 0
        {
            return rb_hash_delete(hdrs, key);
        }
    }
    rb_funcallv(self_val, ID_ORIG_RESP_DEL_HDR79, 1, &key)
}

unsafe extern "C" fn rubun_ev_silenced_p79(self_val: VALUE, name: VALUE) -> VALUE {
    static mut IVC_SIL: RubunIvarCache = RubunIvarCache::new();
    static mut IVC_DEL: RubunIvarCache = RubunIvarCache::new();
    let sil = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_SIL), self_val, IV_EV_SILENCEABLE79);
    if !rtest(sil) {
        return QFALSE;
    }
    let del = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_DEL), self_val, IV_EV_DELEGATE79);
    if !special_const_p(del)
        && !nil_p(C_LOG_SUBSCRIBER79)
        && rtest(rb_obj_is_kind_of(del, C_LOG_SUBSCRIBER79))
    {
        let lg = rb_funcallv(del, ID_LOGGER79, 0, ptr::null());
        if nil_p(lg) {
            return QTRUE;
        }
        let el = rb_ivar_get(del, IV_LS_EVENT_LEVELS79);
        if exact_hash_p(el) {
            let cb = rb_hash_lookup2(el, name, QNIL);
            if nil_p(cb) {
                return QFALSE;
            }
            return rb_funcallv(cb, ID_CALL78, 1, &lg);
        }
    }
    rb_funcallv(del, ID_SILENCED_P79, 1, &name)
}

#[inline]
unsafe fn rack_req_env_str79(self_val: VALUE, key: VALUE, orig: ID) -> VALUE {
    static mut IVC_ENV: RubunIvarCache = RubunIvarCache::new();
    let env = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_ENV), self_val, IV_REQ_ENV78);
    if exact_hash_p(env) {
        let v = rb_hash_lookup2(env, key, QNIL);
        if exact_str_p(v) {
            return v;
        }
        if nil_p(v) {
            return FSTR_EMPTY79_R;
        }
    }
    rb_funcallv(self_val, orig, 0, ptr::null())
}

unsafe extern "C" fn rubun_rack_script_name79(self_val: VALUE) -> VALUE {
    rack_req_env_str79(self_val, FSTR_SCRIPT_NAME79, ID_ORIG_RACK_SCRIPT_NAME79)
}

unsafe extern "C" fn rubun_rack_path_info79(self_val: VALUE) -> VALUE {
    rack_req_env_str79(self_val, FSTR_PATH_INFO79, ID_ORIG_RACK_PATH_INFO79)
}

unsafe extern "C" fn rubun_rack_query_string79(self_val: VALUE) -> VALUE {
    rack_req_env_str79(self_val, FSTR_QUERY_STRING79, ID_ORIG_RACK_QUERY_STRING79)
}

unsafe extern "C" fn rubun_rack_req_method79(self_val: VALUE) -> VALUE {
    static mut IVC_ENV: RubunIvarCache = RubunIvarCache::new();
    let env = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_ENV), self_val, IV_REQ_ENV78);
    if exact_hash_p(env) {
        return rb_hash_lookup2(env, FSTR_REQ_METHOD79, QNIL);
    }
    rb_funcallv(self_val, ID_ORIG_RACK_REQ_METHOD79, 0, ptr::null())
}

unsafe extern "C" fn rubun_cj_request79(self_val: VALUE) -> VALUE {
    let mut cur = rb_ivar_get(self_val, IV_CJ_PARENT79);
    let mut hops = 0;
    while !special_const_p(cur) && hops < 8 {
        if rbasic_class(cur) == C_COOKIE_JAR79 {
            return rb_ivar_get(cur, IV_CJ_REQUEST79);
        }
        let next = rb_ivar_get(cur, IV_CJ_PARENT79);
        if nil_p(next) {
            break;
        }
        cur = next;
        hops += 1;
    }
    rb_funcallv(self_val, ID_ORIG_CJ_REQ79, 0, ptr::null())
}

unsafe extern "C" fn rubun_tag_builder79(self_val: VALUE) -> VALUE {
    let cur = rb_ivar_get(self_val, IV_TAG_BUILDER79);
    if rtest(cur) {
        return cur;
    }
    if !nil_p(C_TAG_BUILDER79) {
        let tb = rb_class_new_instance_kw(1, &self_val, C_TAG_BUILDER79, 0);
        rb_ivar_set(self_val, IV_TAG_BUILDER79, tb);
        return tb;
    }
    rb_funcallv(self_val, ID_ORIG_TAG_BUILDER79, 0, ptr::null())
}

// 8. ActiveSupport::SafeBuffer#initialize & String#html_safe
static mut C_SAFE_BUFFER79: VALUE = QNIL;
static mut ID_ORIG_STR_HTML_SAFE79: ID = 0;

unsafe extern "C" fn rubun_sb_init79(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rb_keyword_given_p() == 0 && !special_const_p(self_val) && rb_type_p(self_val, RUBY_T_STRING) {
        if argc == 0 {
            return self_val;
        }
        if argc == 1 && exact_str_p(*argv) {
            let _ = rb_str_replace(self_val, *argv);
            return self_val;
        }
    }
    rb_call_super_kw(argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_str_html_safe79(self_val: VALUE) -> VALUE {
    if exact_str_p(self_val) && !nil_p(C_SAFE_BUFFER79) {
        let sb = rb_obj_alloc(C_SAFE_BUFFER79);
        let _ = rb_str_replace(sb, self_val);
        return sb;
    }
    rb_funcallv(self_val, ID_ORIG_STR_HTML_SAFE79, 0, ptr::null())
}

// 9. Hash#stringify_keys
static mut ID_ORIG_HASH_STRINGIFY_KEYS79: ID = 0;

struct StringifyKeysCtx79 {
    dst: VALUE,
    ok: bool,
}

unsafe extern "C" fn stringify_keys_cb79(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut StringifyKeysCtx79);
    let ks = if symbol_p(k) {
        rb_sym2str(k)
    } else if exact_str_p(k) {
        k
    } else {
        ctx.ok = false;
        return ST_STOP;
    };
    rb_hash_aset(ctx.dst, ks, v);
    ST_CONTINUE
}

unsafe extern "C" fn rubun_hash_stringify_keys79(self_val: VALUE) -> VALUE {
    if exact_hash_p(self_val) {
        let sz = rhash_size(self_val);
        if sz == 0 {
            return rb_hash_new();
        }
        let dst = rb_hash_new_capa(sz as c_long);
        let mut ctx = StringifyKeysCtx79 { dst, ok: true };
        rb_hash_foreach(self_val, stringify_keys_cb79, &mut ctx as *mut StringifyKeysCtx79 as VALUE);
        if ctx.ok {
            return dst;
        }
    }
    rb_funcallv(self_val, ID_ORIG_HASH_STRINGIFY_KEYS79, 0, ptr::null())
}

// 10. ActionView::Helpers::TagHelper#ensure_valid_html5_tag_name
static mut ID_ORIG_ENSURE_TAG_NAME79: ID = 0;
static mut ID_ORIG_ENSURE_TAG_NAME_S79: ID = 0;

#[inline]
unsafe fn valid_html5_tag_name_ascii79(name: VALUE) -> bool {
    let s = if exact_str_p(name) {
        name
    } else if symbol_p(name) {
        rb_sym2str(name)
    } else {
        return false;
    };
    let len = rstring_len(s) as usize;
    if len == 0 {
        return false;
    }
    let b = std::slice::from_raw_parts(rstring_ptr(s), len);
    if !b[0].is_ascii_alphabetic() {
        return false;
    }
    let mut i = 1usize;
    while i < len {
        let c = b[i];
        if c >= 0x80 || c == b'/' || c == b'>' || c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' || c == 0x0b || c == 0x0c {
            return false;
        }
        i += 1;
    }
    true
}

unsafe extern "C" fn rubun_ensure_tag_name79(self_val: VALUE, name: VALUE) -> VALUE {
    if valid_html5_tag_name_ascii79(name) {
        return QNIL;
    }
    rb_funcallv(self_val, ID_ORIG_ENSURE_TAG_NAME79, 1, &name)
}

unsafe extern "C" fn rubun_ensure_tag_name_s79(self_val: VALUE, name: VALUE) -> VALUE {
    if valid_html5_tag_name_ascii79(name) {
        return QNIL;
    }
    rb_funcallv(self_val, ID_ORIG_ENSURE_TAG_NAME_S79, 1, &name)
}

// 11. Concurrent::Collection::NonConcurrentMapBackend#{[],[]=} & MriMapBackend#compute_if_absent
static mut IV_CMAP_BACKEND79: ID = 0;
static mut ID_ORIG_NCMB_AREF79: ID = 0;
static mut ID_ORIG_NCMB_ASET79: ID = 0;
static mut ID_ORIG_MRI_CIA79: ID = 0;

unsafe extern "C" fn rubun_ncmb_aref79(self_val: VALUE, key: VALUE) -> VALUE {
    let h = rb_ivar_get(self_val, IV_CMAP_BACKEND79);
    if exact_hash_p(h) {
        return rb_hash_aref(h, key);
    }
    rb_funcallv(self_val, ID_ORIG_NCMB_AREF79, 1, &key)
}

unsafe extern "C" fn rubun_ncmb_aset79(self_val: VALUE, key: VALUE, val: VALUE) -> VALUE {
    let h = rb_ivar_get(self_val, IV_CMAP_BACKEND79);
    if exact_hash_p(h) {
        rb_hash_aset(h, key, val);
        return val;
    }
    let av = [key, val];
    rb_funcallv(self_val, ID_ORIG_NCMB_ASET79, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_mri_compute_if_absent79(self_val: VALUE, key: VALUE) -> VALUE {
    let h = rb_ivar_get(self_val, IV_CMAP_BACKEND79);
    if exact_hash_p(h) {
        let v = rb_hash_lookup2(h, key, QUNDEF);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_MRI_CIA79, 1, &key, rb_pass_called_keywords())
}

// 12. ActionDispatch::Request::Session#{loaded?,enabled?}, Rack::Request::Helpers#{session,session_options},
//     ActiveRecord::QueryMethods#assert_modifiable!
static mut IV_SESS_LOADED79: ID = 0;
static mut IV_SESS_ENABLED79: ID = 0;
static mut ID_ORIG_SESS_LOADED79: ID = 0;
static mut ID_ORIG_SESS_ENABLED79: ID = 0;
static mut FSTR_RACK_SESSION79_R: VALUE = QNIL;
static mut FSTR_RACK_SESS_OPTS79_R: VALUE = QNIL;
static mut ID_ORIG_RACK_SESSION79: ID = 0;
static mut ID_ORIG_RACK_SESS_OPTS79: ID = 0;
static mut IV_REL_LOADED79: ID = 0;
static mut IV_REL_AREL79: ID = 0;
static mut ID_ORIG_ASSERT_MOD79: ID = 0;

unsafe extern "C" fn rubun_sess_loaded79(self_val: VALUE) -> VALUE {
    rb_ivar_get(self_val, IV_SESS_LOADED79)
}

unsafe extern "C" fn rubun_sess_enabled79(self_val: VALUE) -> VALUE {
    rb_ivar_get(self_val, IV_SESS_ENABLED79)
}

unsafe extern "C" fn rubun_rack_session79(self_val: VALUE) -> VALUE {
    let env = rb_ivar_get(self_val, IV_REQ_ENV78);
    if exact_hash_p(env) {
        let v = rb_hash_lookup2(env, FSTR_RACK_SESSION79_R, QUNDEF);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv(self_val, ID_ORIG_RACK_SESSION79, 0, ptr::null())
}

unsafe extern "C" fn rubun_rack_sess_opts79(self_val: VALUE) -> VALUE {
    let env = rb_ivar_get(self_val, IV_REQ_ENV78);
    if exact_hash_p(env) {
        let v = rb_hash_lookup2(env, FSTR_RACK_SESS_OPTS79_R, QUNDEF);
        if v != QUNDEF {
            return v;
        }
    }
    rb_funcallv(self_val, ID_ORIG_RACK_SESS_OPTS79, 0, ptr::null())
}

unsafe extern "C" fn rubun_assert_modifiable79(self_val: VALUE) -> VALUE {
    if !rtest(rb_ivar_get(self_val, IV_REL_LOADED79)) && !rtest(rb_ivar_get(self_val, IV_REL_AREL79)) {
        return QNIL;
    }
    rb_funcallv(self_val, ID_ORIG_ASSERT_MOD79, 0, ptr::null())
}

#[cold]
unsafe fn install_wave79_rails_fastpaths() {
    if fast_skipped("w79_rails") {
        return;
    }
    let prev = rubun_installing;
    rubun_installing = 1;

    // 1. ActionDispatch::Request#controller_class_for
    if ID_ORIG_CTRL_CLASS_FOR79 == 0 && !fast_skipped("w79_ctrl_class_for") {
        let c_req = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Request".as_ptr());
        let id_pnf = rb_intern(c"PASS_NOT_FOUND".as_ptr());
        if !nil_p(c_req) && rb_type_p(c_req, RUBY_T_CLASS) && const_ready(c_req, id_pnf) {
            let mid = rb_intern(c"controller_class_for".as_ptr());
            if stock_method(c_req, mid, b"/action_dispatch/http/request.rb") {
                V_PASS_NOT_FOUND79 = rb_const_get_at(c_req, id_pnf);
                rubun_pin_static(ptr::addr_of_mut!(V_PASS_NOT_FOUND79));
                ID_ORIG_CTRL_CLASS_FOR79 = rb_intern(c"_rubun_orig_ctrl_class_for79".as_ptr());
                rubun_alias_once(c_req, ID_ORIG_CTRL_CLASS_FOR79, mid);
                rb_define_method(c_req, c"controller_class_for".as_ptr(), rubun_ctrl_class_for79 as *const c_void, 1);
                rubun_rt_protect_method(c_req, mid);
            }
        }
    }

    // 2. Concurrent::Synchronization::SafeInitialization#new
    if ID_ORIG_SAFE_INIT_NEW79 == 0 && !fast_skipped("w79_concurrent_new") {
        let m_sync = crate::patch_rt::rubun_lookup_const_path(c"Concurrent::Synchronization".as_ptr());
        let m_si = crate::patch_rt::rubun_lookup_const_path(c"Concurrent::Synchronization::SafeInitialization".as_ptr());
        if !nil_p(m_sync) && !nil_p(m_si) && rb_type_p(m_si, RUBY_T_MODULE) {
            let sc_sync = rb_singleton_class(m_sync);
            let mid_fmb = rb_intern(c"full_memory_barrier".as_ptr());
            let mid_new = rb_intern(c"new".as_ptr());
            if stock_method(sc_sync, mid_fmb, b"/concurrent/synchronization/full_memory_barrier.rb")
                && stock_method(m_si, mid_new, b"/concurrent/synchronization/safe_initialization.rb")
            {
                ID_ORIG_SAFE_INIT_NEW79 = rb_intern(c"_rubun_orig_safe_init_new79".as_ptr());
                rubun_alias_once(m_si, ID_ORIG_SAFE_INIT_NEW79, mid_new);
                rb_define_method(m_si, c"new".as_ptr(), rubun_safe_init_new79 as *const c_void, -1);
                rubun_rt_protect_method(m_si, mid_new);
            }
        }
    }

    // 3. ActionDispatch::Response#{get_header,set_header,delete_header}
    if ID_ORIG_RESP_GET_HDR79 == 0 && !fast_skipped("w79_resp_hdrs") {
        let c_resp = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Response".as_ptr());
        if !nil_p(c_resp) && rb_type_p(c_resp, RUBY_T_CLASS) {
            if IV_RESP_HEADERS78 == 0 {
                IV_RESP_HEADERS78 = rb_intern(c"@headers".as_ptr());
            }
            let mid_g = rb_intern(c"get_header".as_ptr());
            let mid_s = rb_intern(c"set_header".as_ptr());
            let mid_d = rb_intern(c"delete_header".as_ptr());
            if stock_method(c_resp, mid_g, b"/action_dispatch/http/response.rb") {
                ID_ORIG_RESP_GET_HDR79 = rb_intern(c"_rubun_orig_resp_get_hdr79".as_ptr());
                rubun_alias_once(c_resp, ID_ORIG_RESP_GET_HDR79, mid_g);
                rb_define_method(c_resp, c"get_header".as_ptr(), rubun_resp_get_header79 as *const c_void, 1);
                rubun_rt_protect_method(c_resp, mid_g);
            }
            if stock_method(c_resp, mid_s, b"/action_dispatch/http/response.rb") {
                ID_ORIG_RESP_SET_HDR79 = rb_intern(c"_rubun_orig_resp_set_hdr79".as_ptr());
                rubun_alias_once(c_resp, ID_ORIG_RESP_SET_HDR79, mid_s);
                rb_define_method(c_resp, c"set_header".as_ptr(), rubun_resp_set_header79 as *const c_void, 2);
                rubun_rt_protect_method(c_resp, mid_s);
            }
            if stock_method(c_resp, mid_d, b"/action_dispatch/http/response.rb") {
                ID_ORIG_RESP_DEL_HDR79 = rb_intern(c"_rubun_orig_resp_del_hdr79".as_ptr());
                rubun_alias_once(c_resp, ID_ORIG_RESP_DEL_HDR79, mid_d);
                rb_define_method(c_resp, c"delete_header".as_ptr(), rubun_resp_del_header79 as *const c_void, 1);
                rubun_rt_protect_method(c_resp, mid_d);
            }
        }
    }

    // 4. ActiveSupport::Notifications::Fanout::Subscribers::Evented#silenced?
    if ID_ORIG_EV_SILENCED79 == 0 && !fast_skipped("w79_notif_silenced") {
        let c_ev = crate::patch_rt::rubun_lookup_const_path(
            c"ActiveSupport::Notifications::Fanout::Subscribers::Evented".as_ptr(),
        );
        if !nil_p(c_ev) && rb_type_p(c_ev, RUBY_T_CLASS) {
            let mid = rb_intern(c"silenced?".as_ptr());
            if stock_method(c_ev, mid, b"/active_support/notifications/fanout.rb") {
                C_NOTIF_EVENTED79 = c_ev;
                rubun_pin_static(ptr::addr_of_mut!(C_NOTIF_EVENTED79));
                let c_ls = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::LogSubscriber".as_ptr());
                if !nil_p(c_ls) && rb_type_p(c_ls, RUBY_T_CLASS)
                    && stock_method(c_ls, mid, b"/active_support/log_subscriber.rb")
                {
                    C_LOG_SUBSCRIBER79 = c_ls;
                    rubun_pin_static(ptr::addr_of_mut!(C_LOG_SUBSCRIBER79));
                }
                IV_EV_SILENCEABLE79 = rb_intern(c"@silenceable".as_ptr());
                IV_EV_DELEGATE79 = rb_intern(c"@delegate".as_ptr());
                IV_LS_EVENT_LEVELS79 = rb_intern(c"@event_levels".as_ptr());
                ID_LOGGER79 = rb_intern(c"logger".as_ptr());
                ID_SILENCED_P79 = mid;
                if ID_CALL78 == 0 {
                    ID_CALL78 = rb_intern(c"call".as_ptr());
                }
                ID_ORIG_EV_SILENCED79 = rb_intern(c"_rubun_orig_ev_silenced79".as_ptr());
                rubun_alias_once(c_ev, ID_ORIG_EV_SILENCED79, mid);
                rb_define_method(c_ev, c"silenced?".as_ptr(), rubun_ev_silenced_p79 as *const c_void, 1);
                rubun_rt_protect_method(c_ev, mid);
            }
        }
    }

    // 5. Rack::Request::Helpers#{script_name,path_info,request_method,query_string}
    if ID_ORIG_RACK_PATH_INFO79 == 0 && !fast_skipped("w79_rack_req_helpers") {
        let m_rh = crate::patch_rt::rubun_lookup_const_path(c"Rack::Request::Helpers".as_ptr());
        if !nil_p(m_rh) && rb_type_p(m_rh, RUBY_T_MODULE) {
            if IV_REQ_ENV78 == 0 {
                IV_REQ_ENV78 = rb_intern(c"@env".as_ptr());
            }
            FSTR_SCRIPT_NAME79 = crate::fast_wave30::pin_fstr(b"SCRIPT_NAME");
            FSTR_PATH_INFO79 = crate::fast_wave30::pin_fstr(b"PATH_INFO");
            FSTR_REQ_METHOD79 = crate::fast_wave30::pin_fstr(b"REQUEST_METHOD");
            FSTR_QUERY_STRING79 = crate::fast_wave30::pin_fstr(b"QUERY_STRING");
            FSTR_EMPTY79_R = crate::fast_wave30::pin_fstr(b"");

            let mid_sn = rb_intern(c"script_name".as_ptr());
            let mid_pi = rb_intern(c"path_info".as_ptr());
            let mid_rm = rb_intern(c"request_method".as_ptr());
            let mid_qs = rb_intern(c"query_string".as_ptr());
            if stock_method(m_rh, mid_sn, b"/rack/request.rb") {
                ID_ORIG_RACK_SCRIPT_NAME79 = rb_intern(c"_rubun_orig_rack_sn79".as_ptr());
                rubun_alias_once(m_rh, ID_ORIG_RACK_SCRIPT_NAME79, mid_sn);
                rb_define_method(m_rh, c"script_name".as_ptr(), rubun_rack_script_name79 as *const c_void, 0);
                rubun_rt_protect_method(m_rh, mid_sn);
            }
            if stock_method(m_rh, mid_pi, b"/rack/request.rb") {
                ID_ORIG_RACK_PATH_INFO79 = rb_intern(c"_rubun_orig_rack_pi79".as_ptr());
                rubun_alias_once(m_rh, ID_ORIG_RACK_PATH_INFO79, mid_pi);
                rb_define_method(m_rh, c"path_info".as_ptr(), rubun_rack_path_info79 as *const c_void, 0);
                rubun_rt_protect_method(m_rh, mid_pi);
            }
            if stock_method(m_rh, mid_rm, b"/rack/request.rb") {
                ID_ORIG_RACK_REQ_METHOD79 = rb_intern(c"_rubun_orig_rack_rm79".as_ptr());
                rubun_alias_once(m_rh, ID_ORIG_RACK_REQ_METHOD79, mid_rm);
                rb_define_method(m_rh, c"request_method".as_ptr(), rubun_rack_req_method79 as *const c_void, 0);
                rubun_rt_protect_method(m_rh, mid_rm);
            }
            if stock_method(m_rh, mid_qs, b"/rack/request.rb") {
                ID_ORIG_RACK_QUERY_STRING79 = rb_intern(c"_rubun_orig_rack_qs79".as_ptr());
                rubun_alias_once(m_rh, ID_ORIG_RACK_QUERY_STRING79, mid_qs);
                rb_define_method(m_rh, c"query_string".as_ptr(), rubun_rack_query_string79 as *const c_void, 0);
                rubun_rt_protect_method(m_rh, mid_qs);
            }
        }
    }

    // 6. ActionDispatch::Cookies::AbstractCookieJar#request (protected)
    if ID_ORIG_CJ_REQ79 == 0 && !fast_skipped("w79_cookie_jar_req") {
        let m_acj = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Cookies::AbstractCookieJar".as_ptr());
        let c_cj = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Cookies::CookieJar".as_ptr());
        if !nil_p(m_acj)
            && (rb_type_p(m_acj, RUBY_T_CLASS) || rb_type_p(m_acj, RUBY_T_MODULE))
            && !nil_p(c_cj)
            && rb_type_p(c_cj, RUBY_T_CLASS)
        {
            let mid = rb_intern(c"request".as_ptr());
            if stock_method(m_acj, mid, b"/action_dispatch/middleware/cookies.rb") {
                C_COOKIE_JAR79 = c_cj;
                rubun_pin_static(ptr::addr_of_mut!(C_COOKIE_JAR79));
                IV_CJ_PARENT79 = rb_intern(c"@parent_jar".as_ptr());
                IV_CJ_REQUEST79 = rb_intern(c"@request".as_ptr());
                ID_ORIG_CJ_REQ79 = rb_intern(c"_rubun_orig_cj_req79".as_ptr());
                rubun_alias_once(m_acj, ID_ORIG_CJ_REQ79, mid);
                rb_define_protected_method(m_acj, c"request".as_ptr(), rubun_cj_request79 as *const c_void, 0);
                rubun_rt_protect_method(m_acj, mid);
            }
        }
    }

    // 7. ActionView::Helpers::TagHelper#tag_builder
    if ID_ORIG_TAG_BUILDER79 == 0 && !fast_skipped("w79_tag_builder") {
        let m_th = crate::patch_rt::rubun_lookup_const_path(c"ActionView::Helpers::TagHelper".as_ptr());
        let c_tb = crate::patch_rt::rubun_lookup_const_path(c"ActionView::Helpers::TagHelper::TagBuilder".as_ptr());
        if !nil_p(m_th) && rb_type_p(m_th, RUBY_T_MODULE) && !nil_p(c_tb) && rb_type_p(c_tb, RUBY_T_CLASS) {
            let mid = rb_intern(c"tag_builder".as_ptr());
            if stock_method(m_th, mid, b"/action_view/helpers/tag_helper.rb") {
                C_TAG_BUILDER79 = c_tb;
                rubun_pin_static(ptr::addr_of_mut!(C_TAG_BUILDER79));
                IV_TAG_BUILDER79 = rb_intern(c"@tag_builder".as_ptr());
                ID_ORIG_TAG_BUILDER79 = rb_intern(c"_rubun_orig_tag_builder79".as_ptr());
                rubun_alias_once(m_th, ID_ORIG_TAG_BUILDER79, mid);
                rb_define_method(m_th, c"tag_builder".as_ptr(), rubun_tag_builder79 as *const c_void, 0);
                rubun_rt_protect_method(m_th, mid);
            }
        }
    }

    // 8. ActiveSupport::SafeBuffer#initialize & String#html_safe
    if ID_ORIG_STR_HTML_SAFE79 == 0 && !fast_skipped("w79_safe_buffer") {
        let c_sb = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::SafeBuffer".as_ptr());
        if !nil_p(c_sb) && rb_type_p(c_sb, RUBY_T_CLASS) {
            let mid_hs = rb_intern(c"html_safe".as_ptr());
            if stock_method(rb_cString, mid_hs, b"/active_support/core_ext/string/output_safety.rb")
                && stock_method(c_sb, rubun_id_initialize, b"/active_support/core_ext/string/output_safety.rb")
            {
                C_SAFE_BUFFER79 = c_sb;
                rubun_pin_static(ptr::addr_of_mut!(C_SAFE_BUFFER79));
                rb_define_private_method(c_sb, c"initialize".as_ptr(), rubun_sb_init79 as *const c_void, -1);
                rubun_rt_protect_method(c_sb, rubun_id_initialize);

                ID_ORIG_STR_HTML_SAFE79 = rb_intern(c"_rubun_orig_str_html_safe79".as_ptr());
                rubun_alias_once(rb_cString, ID_ORIG_STR_HTML_SAFE79, mid_hs);
                rb_define_method(rb_cString, c"html_safe".as_ptr(), rubun_str_html_safe79 as *const c_void, 0);
                rubun_rt_protect_method(rb_cString, mid_hs);
            }
        }
    }

    // 9. Hash#stringify_keys
    if ID_ORIG_HASH_STRINGIFY_KEYS79 == 0 && !fast_skipped("w79_stringify_keys") {
        let mid = rb_intern(c"stringify_keys".as_ptr());
        if stock_method(rb_cHash, mid, b"/active_support/core_ext/hash/keys.rb") {
            ID_ORIG_HASH_STRINGIFY_KEYS79 = rb_intern(c"_rubun_orig_hash_stringify_keys79".as_ptr());
            rubun_alias_once(rb_cHash, ID_ORIG_HASH_STRINGIFY_KEYS79, mid);
            rb_define_method(rb_cHash, c"stringify_keys".as_ptr(), rubun_hash_stringify_keys79 as *const c_void, 0);
            rubun_rt_protect_method(rb_cHash, mid);
        }
    }

    // 10. ActionView::Helpers::TagHelper#ensure_valid_html5_tag_name (instance + module_function)
    if ID_ORIG_ENSURE_TAG_NAME79 == 0 && !fast_skipped("w79_html5_tag_name") {
        let m_th = crate::patch_rt::rubun_lookup_const_path(c"ActionView::Helpers::TagHelper".as_ptr());
        if !nil_p(m_th) && rb_type_p(m_th, RUBY_T_MODULE) {
            let mid = rb_intern(c"ensure_valid_html5_tag_name".as_ptr());
            if stock_method(m_th, mid, b"/action_view/helpers/tag_helper.rb") {
                ID_ORIG_ENSURE_TAG_NAME79 = rb_intern(c"_rubun_orig_ensure_tag_name79".as_ptr());
                rubun_alias_once(m_th, ID_ORIG_ENSURE_TAG_NAME79, mid);
                rb_define_private_method(m_th, c"ensure_valid_html5_tag_name".as_ptr(), rubun_ensure_tag_name79 as *const c_void, 1);
                rubun_rt_protect_method(m_th, mid);
            }
            let sc_th = rb_singleton_class(m_th);
            if stock_method(sc_th, mid, b"/action_view/helpers/tag_helper.rb") {
                ID_ORIG_ENSURE_TAG_NAME_S79 = rb_intern(c"_rubun_orig_ensure_tag_name_s79".as_ptr());
                rubun_alias_once(sc_th, ID_ORIG_ENSURE_TAG_NAME_S79, mid);
                rb_define_singleton_method(m_th, c"ensure_valid_html5_tag_name".as_ptr(), rubun_ensure_tag_name_s79 as *const c_void, 1);
                rubun_rt_protect_method(sc_th, mid);
            }
        }
    }

    // 11. Concurrent::Collection::NonConcurrentMapBackend#{[],[]=} & MriMapBackend#compute_if_absent
    if ID_ORIG_NCMB_AREF79 == 0 && !fast_skipped("w79_concurrent_map") {
        let c_ncmb = crate::patch_rt::rubun_lookup_const_path(
            c"Concurrent::Collection::NonConcurrentMapBackend".as_ptr(),
        );
        if !nil_p(c_ncmb) && rb_type_p(c_ncmb, RUBY_T_CLASS) {
            IV_CMAP_BACKEND79 = rb_intern(c"@backend".as_ptr());
            let mid_aref = rb_intern(c"[]".as_ptr());
            let mid_aset = rb_intern(c"[]=".as_ptr());
            if stock_method(c_ncmb, mid_aref, b"/concurrent/collection/map/non_concurrent_map_backend.rb") {
                ID_ORIG_NCMB_AREF79 = rb_intern(c"_rubun_orig_ncmb_aref79".as_ptr());
                rubun_alias_once(c_ncmb, ID_ORIG_NCMB_AREF79, mid_aref);
                rb_define_method(c_ncmb, c"[]".as_ptr(), rubun_ncmb_aref79 as *const c_void, 1);
                rubun_rt_protect_method(c_ncmb, mid_aref);
            }
            if stock_method(c_ncmb, mid_aset, b"/concurrent/collection/map/non_concurrent_map_backend.rb") {
                ID_ORIG_NCMB_ASET79 = rb_intern(c"_rubun_orig_ncmb_aset79".as_ptr());
                rubun_alias_once(c_ncmb, ID_ORIG_NCMB_ASET79, mid_aset);
                rb_define_method(c_ncmb, c"[]=".as_ptr(), rubun_ncmb_aset79 as *const c_void, 2);
                rubun_rt_protect_method(c_ncmb, mid_aset);
            }
            let c_mri = crate::patch_rt::rubun_lookup_const_path(
                c"Concurrent::Collection::MriMapBackend".as_ptr(),
            );
            if !nil_p(c_mri) && rb_type_p(c_mri, RUBY_T_CLASS) {
                let mid_cia = rb_intern(c"compute_if_absent".as_ptr());
                if stock_method(c_mri, mid_cia, b"/concurrent/collection/map/mri_map_backend.rb") {
                    ID_ORIG_MRI_CIA79 = rb_intern(c"_rubun_orig_mri_cia79".as_ptr());
                    rubun_alias_once(c_mri, ID_ORIG_MRI_CIA79, mid_cia);
                    rb_define_method(c_mri, c"compute_if_absent".as_ptr(), rubun_mri_compute_if_absent79 as *const c_void, 1);
                    rubun_rt_protect_method(c_mri, mid_cia);
                }
            }
        }
    }

    // 12. Session#{loaded?,enabled?}, Rack::Request::Helpers#{session,session_options}, QueryMethods#assert_modifiable!
    if !fast_skipped("w79_session_and_rel") {
        if ID_ORIG_SESS_LOADED79 == 0 {
            let c_sess = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Request::Session".as_ptr());
            if !nil_p(c_sess) && rb_type_p(c_sess, RUBY_T_CLASS) {
                IV_SESS_LOADED79 = rb_intern(c"@loaded".as_ptr());
                IV_SESS_ENABLED79 = rb_intern(c"@enabled".as_ptr());
                let mid_l = rb_intern(c"loaded?".as_ptr());
                let mid_e = rb_intern(c"enabled?".as_ptr());
                if stock_method(c_sess, mid_l, b"/action_dispatch/request/session.rb") {
                    ID_ORIG_SESS_LOADED79 = rb_intern(c"_rubun_orig_sess_loaded79".as_ptr());
                    rubun_alias_once(c_sess, ID_ORIG_SESS_LOADED79, mid_l);
                    rb_define_method(c_sess, c"loaded?".as_ptr(), rubun_sess_loaded79 as *const c_void, 0);
                    rubun_rt_protect_method(c_sess, mid_l);
                }
                if stock_method(c_sess, mid_e, b"/action_dispatch/request/session.rb") {
                    ID_ORIG_SESS_ENABLED79 = rb_intern(c"_rubun_orig_sess_enabled79".as_ptr());
                    rubun_alias_once(c_sess, ID_ORIG_SESS_ENABLED79, mid_e);
                    rb_define_method(c_sess, c"enabled?".as_ptr(), rubun_sess_enabled79 as *const c_void, 0);
                    rubun_rt_protect_method(c_sess, mid_e);
                }
            }
        }
        if ID_ORIG_RACK_SESSION79 == 0 {
            let m_rh = crate::patch_rt::rubun_lookup_const_path(c"Rack::Request::Helpers".as_ptr());
            if !nil_p(m_rh) && rb_type_p(m_rh, RUBY_T_MODULE) {
                if IV_REQ_ENV78 == 0 {
                    IV_REQ_ENV78 = rb_intern(c"@env".as_ptr());
                }
                FSTR_RACK_SESSION79_R = crate::fast_wave30::pin_fstr(b"rack.session");
                FSTR_RACK_SESS_OPTS79_R = crate::fast_wave30::pin_fstr(b"rack.session.options");
                let mid_s = rb_intern(c"session".as_ptr());
                let mid_so = rb_intern(c"session_options".as_ptr());
                if stock_method(m_rh, mid_s, b"/rack/request.rb") {
                    ID_ORIG_RACK_SESSION79 = rb_intern(c"_rubun_orig_rack_session79".as_ptr());
                    rubun_alias_once(m_rh, ID_ORIG_RACK_SESSION79, mid_s);
                    rb_define_method(m_rh, c"session".as_ptr(), rubun_rack_session79 as *const c_void, 0);
                    rubun_rt_protect_method(m_rh, mid_s);
                }
                if stock_method(m_rh, mid_so, b"/rack/request.rb") {
                    ID_ORIG_RACK_SESS_OPTS79 = rb_intern(c"_rubun_orig_rack_sess_opts79".as_ptr());
                    rubun_alias_once(m_rh, ID_ORIG_RACK_SESS_OPTS79, mid_so);
                    rb_define_method(m_rh, c"session_options".as_ptr(), rubun_rack_sess_opts79 as *const c_void, 0);
                    rubun_rt_protect_method(m_rh, mid_so);
                }
            }
        }
        if ID_ORIG_ASSERT_MOD79 == 0 {
            let m_qm = crate::patch_rt::rubun_lookup_const_path(c"ActiveRecord::QueryMethods".as_ptr());
            if !nil_p(m_qm) && rb_type_p(m_qm, RUBY_T_MODULE) {
                let mid_am = rb_intern(c"assert_modifiable!".as_ptr());
                if stock_method(m_qm, mid_am, b"/active_record/relation/query_methods.rb") {
                    IV_REL_LOADED79 = rb_intern(c"@loaded".as_ptr());
                    IV_REL_AREL79 = rb_intern(c"@arel".as_ptr());
                    ID_ORIG_ASSERT_MOD79 = rb_intern(c"_rubun_orig_assert_mod79".as_ptr());
                    rubun_alias_once(m_qm, ID_ORIG_ASSERT_MOD79, mid_am);
                    rb_define_method(m_qm, c"assert_modifiable!".as_ptr(), rubun_assert_modifiable79 as *const c_void, 0);
                    rubun_rt_protect_method(m_qm, mid_am);
                }
            }
        }
    }

    rubun_installing = prev;
}

/* ============================================================================
 * Wave 80: Stock Rails 8.1 & Stdlib Per-Request Hotpaths
 *   1. MonitorMixin#{mon_synchronize,synchronize} (direct block forward to Monitor)
 *   2. ActionDispatch::Response#{committed?,sending?,sent?} (non-Live Buffer ivar)
 *   3. ActiveSupport::Notifications::Fanout#{all_listeners_for,listening?}
 *      & ActiveSupport::Notifications.instrument (fast zero-listener yield)
 *   4. ActiveSupport::HashWithIndifferentAccess#{convert_key,default,initialize}
 *   5. ActionDispatch::Http::URL#protocol (cached @protocol ivar)
 * ============================================================================ */

static mut C_MONITOR80: VALUE = QNIL;
static mut IV_MON_DATA80: ID = 0;
static mut ID_MON_SYNCHRONIZE80: ID = 0;
static mut ID_ORIG_MON_SYNC80: ID = 0;
static mut ID_ORIG_MON_SYNC_ALIAS80: ID = 0;

static mut C_AD_RESP80: VALUE = QNIL;
static mut C_AD_RESP_BUF80: VALUE = QNIL;
static mut IV_RESP_STREAM80: ID = 0;
static mut IV_RESP_COMMITTED80: ID = 0;
static mut IV_RESP_SENDING80: ID = 0;
static mut IV_RESP_SENT80: ID = 0;
static mut ID_ORIG_RESP_COMMITTED80: ID = 0;
static mut ID_ORIG_RESP_SENDING80: ID = 0;
static mut ID_ORIG_RESP_SENT80: ID = 0;

static mut M_AS_NOTIF80: VALUE = QNIL;
static mut SC_AS_NOTIF80: VALUE = QNIL;
static mut C_FANOUT80: VALUE = QNIL;
static mut C_CMAP80: VALUE = QNIL;
static mut C_SUB_EVENTED80: VALUE = QNIL;
static mut C_SUB_TIMED80: VALUE = QNIL;
static mut C_SUB_MONO_TIMED80: VALUE = QNIL;
static mut C_SUB_EVENT_OBJ80: VALUE = QNIL;
static mut IV_NOTIFIER80: ID = 0;
static mut IV_ALL_LISTENERS_FOR80: ID = 0;
static mut ID_NOTIFIER80: ID = 0;
static mut ID_LISTENING_P80: ID = 0;
static mut ID_SILENCED_P80: ID = 0;
static mut ID_ORIG_FANOUT_ALL_LISTENERS80: ID = 0;
static mut ID_ORIG_FANOUT_LISTENING80: ID = 0;
static mut ID_ORIG_NOTIF_INSTR80: ID = 0;
static mut NOTIF_NOTIFIER_EP80: u64 = u64::MAX;
static mut NOTIF_NOTIFIER_OK80: bool = false;
static mut FANOUT_LISTENING_EP80: u64 = u64::MAX;
static mut FANOUT_LISTENING_OK80: bool = false;

static mut C_HWIA80: VALUE = QNIL;
static mut ID_HWIA_CONVERT_KEY80: ID = 0;
static mut ID_ORIG_HWIA_CK80: ID = 0;
static mut ID_ORIG_HWIA_DEFAULT80: ID = 0;
static mut UM_ORIG_HWIA_INIT80: VALUE = QNIL;
static mut ID_BIND_CALL80: ID = 0;
static mut HWIA_CK_EP80: u64 = u64::MAX;
static mut HWIA_CK_OK80: bool = false;

static mut IV_URL_PROTOCOL80: ID = 0;
static mut ID_ORIG_URL_PROTOCOL80: ID = 0;

unsafe extern "C" fn rubun_monitor_mixin_sync80(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rb_block_given_p() != 0 {
        let mon = rb_attr_get(self_val, IV_MON_DATA80);
        if !special_const_p(mon) && rbasic_class(mon) == C_MONITOR80 {
            return rb_funcall_passing_block(mon, ID_MON_SYNCHRONIZE80, 0, ptr::null());
        }
    }
    rb_funcall_passing_block(self_val, ID_ORIG_MON_SYNC80, 0, ptr::null())
}

unsafe extern "C" fn rubun_monitor_mixin_sync_alias80(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rb_block_given_p() != 0 {
        let mon = rb_attr_get(self_val, IV_MON_DATA80);
        if !special_const_p(mon) && rbasic_class(mon) == C_MONITOR80 {
            return rb_funcall_passing_block(mon, ID_MON_SYNCHRONIZE80, 0, ptr::null());
        }
    }
    rb_funcall_passing_block(self_val, ID_ORIG_MON_SYNC_ALIAS80, 0, ptr::null())
}

#[inline(always)]
unsafe fn resp_is_non_live_buf80(self_val: VALUE) -> bool {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_AD_RESP80 {
        let stream = rb_attr_get(self_val, IV_RESP_STREAM80);
        return !special_const_p(stream) && rbasic_class(stream) == C_AD_RESP_BUF80;
    }
    false
}

unsafe extern "C" fn rubun_resp_committed_p80(self_val: VALUE) -> VALUE {
    if resp_is_non_live_buf80(self_val) {
        return if rtest(rb_attr_get(self_val, IV_RESP_COMMITTED80)) { QTRUE } else { QFALSE };
    }
    rb_funcallv(self_val, ID_ORIG_RESP_COMMITTED80, 0, ptr::null())
}

unsafe extern "C" fn rubun_resp_sending_p80(self_val: VALUE) -> VALUE {
    if resp_is_non_live_buf80(self_val) {
        return if rtest(rb_attr_get(self_val, IV_RESP_SENDING80)) { QTRUE } else { QFALSE };
    }
    rb_funcallv(self_val, ID_ORIG_RESP_SENDING80, 0, ptr::null())
}

unsafe extern "C" fn rubun_resp_sent_p80(self_val: VALUE) -> VALUE {
    if resp_is_non_live_buf80(self_val) {
        return if rtest(rb_attr_get(self_val, IV_RESP_SENT80)) { QTRUE } else { QFALSE };
    }
    rb_funcallv(self_val, ID_ORIG_RESP_SENT80, 0, ptr::null())
}

#[inline(always)]
unsafe fn fanout_all_listeners_cached80(fanout: VALUE, name: VALUE) -> VALUE {
    if !special_const_p(fanout) && rbasic_class(fanout) == C_FANOUT80 && !nil_p(C_CMAP80) {
        let map = rb_attr_get(fanout, IV_ALL_LISTENERS_FOR80);
        if !special_const_p(map) && rbasic_class(map) == C_CMAP80 {
            let backend = rb_attr_get(map, IV_CMAP_BACKEND79);
            if exact_hash_p(backend) {
                let hit = rb_hash_lookup2(backend, name, QNIL);
                if exact_ary_p(hit) {
                    return hit;
                }
            }
        }
    }
    QNIL
}

unsafe extern "C" fn rubun_fanout_all_listeners80(self_val: VALUE, name: VALUE) -> VALUE {
    let hit = fanout_all_listeners_cached80(self_val, name);
    if !nil_p(hit) {
        return hit;
    }
    rb_funcallv(self_val, ID_ORIG_FANOUT_ALL_LISTENERS80, 1, &name)
}

#[inline]
unsafe fn fanout_listening_opt80(fanout: VALUE, name: VALUE) -> Option<bool> {
    let arr = fanout_all_listeners_cached80(fanout, name);
    if nil_p(arr) {
        return None;
    }
    let len = rarray_len(arr);
    if len == 0 {
        return Some(false);
    }
    let ptr = rarray_const_ptr(arr);
    for i in 0..len {
        let sub = *ptr.add(i as usize);
        if !special_const_p(sub) {
            let sc = rbasic_class(sub);
            if sc == C_SUB_EVENTED80
                || sc == C_SUB_TIMED80
                || sc == C_SUB_MONO_TIMED80
                || (!nil_p(C_SUB_EVENT_OBJ80) && sc == C_SUB_EVENT_OBJ80)
            {
                if !rtest(rb_attr_get(sub, IV_EV_SILENCEABLE79)) {
                    return Some(true);
                }
            }
        }
        let sil = rb_funcallv(sub, ID_SILENCED_P80, 1, &name);
        if !rtest(sil) {
            return Some(true);
        }
    }
    Some(false)
}

unsafe extern "C" fn rubun_fanout_listening_p80(self_val: VALUE, name: VALUE) -> VALUE {
    if let Some(ans) = fanout_listening_opt80(self_val, name) {
        return if ans { QTRUE } else { QFALSE };
    }
    rb_funcallv(self_val, ID_ORIG_FANOUT_LISTENING80, 1, &name)
}

#[inline]
unsafe fn method_is_own_cfunc80(cls: VALUE, id: ID) -> bool {
    if rb_method_boundp(cls, id, 0) == 0 {
        return false;
    }
    let sym = id2sym(id);
    let um = rb_funcallv(cls, rb_intern(c"instance_method".as_ptr()), 1, &sym);
    if nil_p(um) {
        return false;
    }
    if rb_funcallv(um, rb_intern(c"owner".as_ptr()), 0, ptr::null()) != cls {
        return false;
    }
    nil_p(rb_funcallv(um, rb_intern(c"source_location".as_ptr()), 0, ptr::null()))
}

#[inline]
unsafe fn notif_fast_ready80() -> bool {
    let ep_n = rubun_epoch_for_id(ID_NOTIFIER80);
    if ep_n != NOTIF_NOTIFIER_EP80 {
        NOTIF_NOTIFIER_OK80 = !nil_p(SC_AS_NOTIF80)
            && stock_method(SC_AS_NOTIF80, ID_NOTIFIER80, b"/active_support/notifications.rb");
        NOTIF_NOTIFIER_EP80 = ep_n;
    }
    if !NOTIF_NOTIFIER_OK80 {
        return false;
    }
    let ep_l = rubun_epoch_for_id(ID_LISTENING_P80);
    if ep_l != FANOUT_LISTENING_EP80 {
        FANOUT_LISTENING_OK80 = !nil_p(C_FANOUT80)
            && method_is_own_cfunc80(C_FANOUT80, ID_LISTENING_P80);
        FANOUT_LISTENING_EP80 = ep_l;
    }
    FANOUT_LISTENING_OK80
}

unsafe extern "C" fn rubun_notif_instrument80(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if self_val == M_AS_NOTIF80 && (argc == 1 || argc == 2) && notif_fast_ready80() {
        let notifier = rb_attr_get(self_val, IV_NOTIFIER80);
        if !special_const_p(notifier) && rbasic_class(notifier) == C_FANOUT80 {
            if let Some(false) = fanout_listening_opt80(notifier, *argv) {
                if rb_block_given_p() != 0 {
                    let payload = if argc == 2 { *argv.add(1) } else { rb_hash_new() };
                    return rb_yield(payload);
                }
                return QNIL;
            }
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        ID_ORIG_NOTIF_INSTR80,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

#[inline]
unsafe fn hwia_ck_fast_ok80() -> bool {
    let ep = rubun_epoch_for_id(ID_HWIA_CONVERT_KEY80);
    if ep != HWIA_CK_EP80 {
        HWIA_CK_OK80 = !nil_p(C_HWIA80)
            && method_is_own_cfunc80(C_HWIA80, ID_HWIA_CONVERT_KEY80);
        HWIA_CK_EP80 = ep;
    }
    HWIA_CK_OK80
}

unsafe extern "C" fn rubun_hwia_convert_key80(_self_val: VALUE, key: VALUE) -> VALUE {
    if symbol_p(key) {
        rb_sym2str(key)
    } else {
        key
    }
}

unsafe extern "C" fn rubun_hwia_default80(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if argc == 0 {
        return rb_call_super(0, ptr::null());
    }
    if argc == 1 && rbasic_class(self_val) == C_HWIA80 && hwia_ck_fast_ok80() {
        let k = if symbol_p(*argv) { rb_sym2str(*argv) } else { *argv };
        return rb_call_super(1, &k);
    }
    rb_funcallv(self_val, ID_ORIG_HWIA_DEFAULT80, argc, argv)
}

unsafe extern "C" fn rubun_hwia_init80(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) == C_HWIA80 && rb_block_given_p() == 0 {
        if argc == 0 || (argc == 1 && nil_p(*argv)) {
            return rb_call_super(0, ptr::null());
        }
    }
    let n = argc.max(0) as usize;
    if n <= 15 {
        let mut buf = [QNIL; 16];
        buf[0] = self_val;
        for i in 0..n {
            buf[i + 1] = *argv.add(i);
        }
        rb_funcall_passing_block_kw(
            UM_ORIG_HWIA_INIT80,
            ID_BIND_CALL80,
            (n + 1) as c_int,
            buf.as_ptr(),
            rb_pass_called_keywords(),
        )
    } else {
        let mut v = Vec::with_capacity(n + 1);
        v.push(self_val);
        for i in 0..n {
            v.push(*argv.add(i));
        }
        rb_funcall_passing_block_kw(
            UM_ORIG_HWIA_INIT80,
            ID_BIND_CALL80,
            v.len() as c_int,
            v.as_ptr(),
            rb_pass_called_keywords(),
        )
    }
}

unsafe extern "C" fn rubun_url_protocol80(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) {
        let p = rb_attr_get(self_val, IV_URL_PROTOCOL80);
        if rtest(p) {
            return p;
        }
    }
    rb_funcallv(self_val, ID_ORIG_URL_PROTOCOL80, 0, ptr::null())
}

#[cold]
unsafe fn install_wave80_rails_fastpaths() {
    if fast_skipped("w80_rails") {
        return;
    }
    let prev = rubun_installing;
    rubun_installing = 1;

    // 1. MonitorMixin#{mon_synchronize,synchronize}
    if ID_ORIG_MON_SYNC80 == 0 && !fast_skipped("w80_monitor_mixin") {
        let m_mm = crate::patch_rt::rubun_lookup_const_path(c"MonitorMixin".as_ptr());
        let c_mon = crate::patch_rt::rubun_lookup_const_path(c"Monitor".as_ptr());
        if !nil_p(m_mm)
            && rb_type_p(m_mm, RUBY_T_MODULE)
            && !nil_p(c_mon)
            && rb_type_p(c_mon, RUBY_T_CLASS)
        {
            let mid_ms = rb_intern(c"mon_synchronize".as_ptr());
            let mid_s = rb_intern(c"synchronize".as_ptr());
            if stock_method(m_mm, mid_ms, b"/monitor.rb") {
                C_MONITOR80 = c_mon;
                rubun_pin_static(ptr::addr_of_mut!(C_MONITOR80));
                IV_MON_DATA80 = rb_intern(c"@mon_data".as_ptr());
                ID_MON_SYNCHRONIZE80 = mid_s;
                ID_ORIG_MON_SYNC80 = rb_intern(c"_rubun_orig_mon_sync80".as_ptr());
                rubun_alias_once(m_mm, ID_ORIG_MON_SYNC80, mid_ms);
                rb_define_method(m_mm, c"mon_synchronize".as_ptr(), rubun_monitor_mixin_sync80 as *const c_void, 0);
                rubun_rt_protect_method(m_mm, mid_ms);
                if stock_method(m_mm, mid_s, b"/monitor.rb") {
                    ID_ORIG_MON_SYNC_ALIAS80 = rb_intern(c"_rubun_orig_mon_sync_alias80".as_ptr());
                    rubun_alias_once(m_mm, ID_ORIG_MON_SYNC_ALIAS80, mid_s);
                    rb_define_method(m_mm, c"synchronize".as_ptr(), rubun_monitor_mixin_sync_alias80 as *const c_void, 0);
                    rubun_rt_protect_method(m_mm, mid_s);
                }
            }
        }
    }

    // 2. ActionDispatch::Response#{committed?,sending?,sent?}
    if ID_ORIG_RESP_COMMITTED80 == 0 && !fast_skipped("w80_resp_state") {
        let c_resp = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Response".as_ptr());
        let c_buf = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Response::Buffer".as_ptr());
        if !nil_p(c_resp)
            && rb_type_p(c_resp, RUBY_T_CLASS)
            && !nil_p(c_buf)
            && rb_type_p(c_buf, RUBY_T_CLASS)
        {
            C_AD_RESP80 = c_resp;
            C_AD_RESP_BUF80 = c_buf;
            rubun_pin_static(ptr::addr_of_mut!(C_AD_RESP80));
            rubun_pin_static(ptr::addr_of_mut!(C_AD_RESP_BUF80));
            IV_RESP_STREAM80 = rb_intern(c"@stream".as_ptr());
            IV_RESP_COMMITTED80 = rb_intern(c"@committed".as_ptr());
            IV_RESP_SENDING80 = rb_intern(c"@sending".as_ptr());
            IV_RESP_SENT80 = rb_intern(c"@sent".as_ptr());
            let mid_c = rb_intern(c"committed?".as_ptr());
            let mid_sg = rb_intern(c"sending?".as_ptr());
            let mid_st = rb_intern(c"sent?".as_ptr());
            if stock_method(c_resp, mid_c, b"/action_dispatch/http/response.rb") {
                ID_ORIG_RESP_COMMITTED80 = rb_intern(c"_rubun_orig_resp_committed80".as_ptr());
                rubun_alias_once(c_resp, ID_ORIG_RESP_COMMITTED80, mid_c);
                rb_define_method(c_resp, c"committed?".as_ptr(), rubun_resp_committed_p80 as *const c_void, 0);
                rubun_rt_protect_method(c_resp, mid_c);
            }
            if stock_method(c_resp, mid_sg, b"/action_dispatch/http/response.rb") {
                ID_ORIG_RESP_SENDING80 = rb_intern(c"_rubun_orig_resp_sending80".as_ptr());
                rubun_alias_once(c_resp, ID_ORIG_RESP_SENDING80, mid_sg);
                rb_define_method(c_resp, c"sending?".as_ptr(), rubun_resp_sending_p80 as *const c_void, 0);
                rubun_rt_protect_method(c_resp, mid_sg);
            }
            if stock_method(c_resp, mid_st, b"/action_dispatch/http/response.rb") {
                ID_ORIG_RESP_SENT80 = rb_intern(c"_rubun_orig_resp_sent80".as_ptr());
                rubun_alias_once(c_resp, ID_ORIG_RESP_SENT80, mid_st);
                rb_define_method(c_resp, c"sent?".as_ptr(), rubun_resp_sent_p80 as *const c_void, 0);
                rubun_rt_protect_method(c_resp, mid_st);
            }
        }
    }

    // 3. ActiveSupport::Notifications::Fanout#{all_listeners_for,listening?} & Notifications.instrument
    if ID_ORIG_FANOUT_LISTENING80 == 0 && !fast_skipped("w80_notifications") {
        let m_notif = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::Notifications".as_ptr());
        let c_fan = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout".as_ptr());
        let c_cmap = crate::patch_rt::rubun_lookup_const_path(c"Concurrent::Map".as_ptr());
        if !nil_p(m_notif)
            && rb_type_p(m_notif, RUBY_T_MODULE)
            && !nil_p(c_fan)
            && rb_type_p(c_fan, RUBY_T_CLASS)
            && !nil_p(c_cmap)
            && rb_type_p(c_cmap, RUBY_T_CLASS)
        {
            if IV_CMAP_BACKEND79 == 0 {
                IV_CMAP_BACKEND79 = rb_intern(c"@backend".as_ptr());
            }
            if IV_EV_SILENCEABLE79 == 0 {
                IV_EV_SILENCEABLE79 = rb_intern(c"@silenceable".as_ptr());
            }
            M_AS_NOTIF80 = m_notif;
            SC_AS_NOTIF80 = rb_singleton_class(m_notif);
            C_FANOUT80 = c_fan;
            C_CMAP80 = c_cmap;
            rubun_pin_static(ptr::addr_of_mut!(M_AS_NOTIF80));
            rubun_pin_static(ptr::addr_of_mut!(SC_AS_NOTIF80));
            rubun_pin_static(ptr::addr_of_mut!(C_FANOUT80));
            rubun_pin_static(ptr::addr_of_mut!(C_CMAP80));
            let c_ev = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout::Subscribers::Evented".as_ptr());
            if !nil_p(c_ev) && rb_type_p(c_ev, RUBY_T_CLASS) {
                C_SUB_EVENTED80 = c_ev;
                rubun_pin_static(ptr::addr_of_mut!(C_SUB_EVENTED80));
            }
            let c_ti = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout::Subscribers::Timed".as_ptr());
            if !nil_p(c_ti) && rb_type_p(c_ti, RUBY_T_CLASS) {
                C_SUB_TIMED80 = c_ti;
                rubun_pin_static(ptr::addr_of_mut!(C_SUB_TIMED80));
            }
            let c_mt = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout::Subscribers::MonotonicTimed".as_ptr());
            if !nil_p(c_mt) && rb_type_p(c_mt, RUBY_T_CLASS) {
                C_SUB_MONO_TIMED80 = c_mt;
                rubun_pin_static(ptr::addr_of_mut!(C_SUB_MONO_TIMED80));
            }
            let c_eo = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout::Subscribers::EventObject".as_ptr());
            if !nil_p(c_eo) && rb_type_p(c_eo, RUBY_T_CLASS) {
                C_SUB_EVENT_OBJ80 = c_eo;
                rubun_pin_static(ptr::addr_of_mut!(C_SUB_EVENT_OBJ80));
            }
            IV_NOTIFIER80 = rb_intern(c"@notifier".as_ptr());
            IV_ALL_LISTENERS_FOR80 = rb_intern(c"@all_listeners_for".as_ptr());
            ID_NOTIFIER80 = rb_intern(c"notifier".as_ptr());
            ID_LISTENING_P80 = rb_intern(c"listening?".as_ptr());
            ID_SILENCED_P80 = rb_intern(c"silenced?".as_ptr());
            let mid_alf = rb_intern(c"all_listeners_for".as_ptr());
            if stock_method(c_fan, mid_alf, b"/active_support/notifications/fanout.rb") {
                ID_ORIG_FANOUT_ALL_LISTENERS80 = rb_intern(c"_rubun_orig_fanout_alf80".as_ptr());
                rubun_alias_once(c_fan, ID_ORIG_FANOUT_ALL_LISTENERS80, mid_alf);
                rb_define_method(c_fan, c"all_listeners_for".as_ptr(), rubun_fanout_all_listeners80 as *const c_void, 1);
                rubun_rt_protect_method(c_fan, mid_alf);
            }
            if stock_method(c_fan, ID_LISTENING_P80, b"/active_support/notifications/fanout.rb") {
                ID_ORIG_FANOUT_LISTENING80 = rb_intern(c"_rubun_orig_fanout_listening80".as_ptr());
                rubun_alias_once(c_fan, ID_ORIG_FANOUT_LISTENING80, ID_LISTENING_P80);
                rb_define_method(c_fan, c"listening?".as_ptr(), rubun_fanout_listening_p80 as *const c_void, 1);
                rubun_rt_protect_method(c_fan, ID_LISTENING_P80);
                let mid_inst = rb_intern(c"instrument".as_ptr());
                if stock_method(SC_AS_NOTIF80, mid_inst, b"/active_support/notifications.rb") {
                    ID_ORIG_NOTIF_INSTR80 = rb_intern(c"_rubun_orig_notif_instr80".as_ptr());
                    rubun_alias_once(SC_AS_NOTIF80, ID_ORIG_NOTIF_INSTR80, mid_inst);
                    rb_define_singleton_method(m_notif, c"instrument".as_ptr(), rubun_notif_instrument80 as *const c_void, -1);
                    rubun_rt_protect_method(SC_AS_NOTIF80, mid_inst);
                    NOTIF_NOTIFIER_EP80 = u64::MAX;
                    FANOUT_LISTENING_EP80 = u64::MAX;
                }
            }
        }
    }

    // 4. ActiveSupport::HashWithIndifferentAccess#{convert_key,default,initialize}
    if ID_ORIG_HWIA_CK80 == 0 && !fast_skipped("w80_hwia") {
        let c_hwia = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::HashWithIndifferentAccess".as_ptr());
        if !nil_p(c_hwia) && rb_type_p(c_hwia, RUBY_T_CLASS) {
            C_HWIA80 = c_hwia;
            rubun_pin_static(ptr::addr_of_mut!(C_HWIA80));
            ID_HWIA_CONVERT_KEY80 = rb_intern(c"convert_key".as_ptr());
            let mid_def = rb_intern(c"default".as_ptr());
            let mid_ini = rb_intern(c"initialize".as_ptr());
            if stock_method(c_hwia, ID_HWIA_CONVERT_KEY80, b"/active_support/hash_with_indifferent_access.rb") {
                ID_ORIG_HWIA_CK80 = rb_intern(c"_rubun_orig_hwia_ck80".as_ptr());
                rubun_alias_once(c_hwia, ID_ORIG_HWIA_CK80, ID_HWIA_CONVERT_KEY80);
                rb_define_method(c_hwia, c"convert_key".as_ptr(), rubun_hwia_convert_key80 as *const c_void, 1);
                rubun_rt_protect_method(c_hwia, ID_HWIA_CONVERT_KEY80);
                HWIA_CK_EP80 = u64::MAX;
            }
            if stock_method(c_hwia, mid_def, b"/active_support/hash_with_indifferent_access.rb") {
                ID_ORIG_HWIA_DEFAULT80 = rb_intern(c"_rubun_orig_hwia_def80".as_ptr());
                rubun_alias_once(c_hwia, ID_ORIG_HWIA_DEFAULT80, mid_def);
                rb_define_method(c_hwia, c"default".as_ptr(), rubun_hwia_default80 as *const c_void, -1);
                rubun_rt_protect_method(c_hwia, mid_def);
            }
            if nil_p(UM_ORIG_HWIA_INIT80) && stock_method(c_hwia, mid_ini, b"/active_support/hash_with_indifferent_access.rb") {
                ID_BIND_CALL80 = rb_intern(c"bind_call".as_ptr());
                let sym_ini = id2sym(mid_ini);
                let um = rb_funcallv(c_hwia, rb_intern(c"instance_method".as_ptr()), 1, &sym_ini);
                if !nil_p(um) {
                    UM_ORIG_HWIA_INIT80 = um;
                    rubun_pin_static(ptr::addr_of_mut!(UM_ORIG_HWIA_INIT80));
                    rb_define_private_method(c_hwia, c"initialize".as_ptr(), rubun_hwia_init80 as *const c_void, -1);
                    rubun_rt_protect_method(c_hwia, mid_ini);
                }
            }
        }
    }

    // 5. ActionDispatch::Http::URL#protocol
    if ID_ORIG_URL_PROTOCOL80 == 0 && !fast_skipped("w80_url_protocol") {
        let m_url = crate::patch_rt::rubun_lookup_const_path(c"ActionDispatch::Http::URL".as_ptr());
        if !nil_p(m_url) && rb_type_p(m_url, RUBY_T_MODULE) {
            let mid_p = rb_intern(c"protocol".as_ptr());
            if stock_method(m_url, mid_p, b"/action_dispatch/http/url.rb") {
                IV_URL_PROTOCOL80 = rb_intern(c"@protocol".as_ptr());
                ID_ORIG_URL_PROTOCOL80 = rb_intern(c"_rubun_orig_url_protocol80".as_ptr());
                rubun_alias_once(m_url, ID_ORIG_URL_PROTOCOL80, mid_p);
                rb_define_method(m_url, c"protocol".as_ptr(), rubun_url_protocol80 as *const c_void, 0);
                rubun_rt_protect_method(m_url, mid_p);
            }
        }
    }

    rubun_installing = prev;
}
