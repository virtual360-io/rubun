#![allow(non_camel_case_types, non_upper_case_globals, non_snake_case, dead_code, unused_variables, static_mut_refs)]

use crate::core_rt::*;
use crate::rails_rt::*;
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::ptr;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RubunPatchEntry {
    pub kind: u8,
    pub is_singleton: u8,
    pub cruby_arity: i8,
    pub fast_arity: i8,
    pub mid_index: u32,
    pub ivar_index: u32,
    pub wrapper: *const c_void,
    pub fast_fn: *mut c_void,
    pub ov_ptr: *mut u8,
    pub line: c_int,
}
unsafe impl Sync for RubunPatchEntry {}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RubunPatchGroup {
    pub owner_path: *const c_char,
    pub file_path: *const c_char,
    pub entries: *const RubunPatchEntry,
    pub count: c_int,
    pub patched: u8,
}
unsafe impl Sync for RubunPatchGroup {}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RubunPatchFile {
    pub file_path: *const c_char,
    pub start_grp: c_int,
    pub grp_count: c_int,
    pub done: u8,
}
unsafe impl Sync for RubunPatchFile {}

struct PatchPart {
    ids: &'static RubunIdPool,
    groups: *mut RubunPatchGroup,
    groups_len: usize,
    files: *mut RubunPatchFile,
    files_len: usize,
    is_gem: bool,
}

static mut PATCH_PARTS: Vec<PatchPart> = Vec::new();
static mut PATCH_FILE_HT: Vec<(u32, u32)> = Vec::new();
static mut PATCH_HT_READY: bool = false;
static mut PATCH_LAST_LF_LEN: isize = 0;
pub static mut rubun_yjit_dual: bool = false;

static mut pid_imeth: ID = 0;
static mut pid_owner: ID = 0;
static mut pid_srcloc: ID = 0;
static mut pid_orig_srcloc: ID = 0;
static mut pid_name: ID = 0;
static mut pid_orig_name: ID = 0;
static mut pid_bind_call: ID = 0;
static mut module_instance_method: VALUE = QNIL;
static mut module_private_method_defined: VALUE = QNIL;
static mut module_protected_method_defined: VALUE = QNIL;
// Paths belong to the loaded native bundle. Materialize Ruby Strings/Arrays only
// when Ruby code asks for the location; storing them per method burdens every GC.
type SourceLocation = (*const c_char, c_int);
static mut source_locations: Option<std::collections::HashMap<(VALUE, ID), SourceLocation>> = None;
static mut rubun_srcloc_hooked: bool = false;

pub unsafe fn rubun_srcloc_record(target: VALUE, mid: ID, file_path: *const c_char, line: c_int) {
    if !file_path.is_null() && line > 0 {
        rubun_gc_pin(target);
        source_locations.get_or_insert_with(Default::default).insert((target, mid), (file_path, line));
    }
}

pub unsafe fn rubun_srcloc_clear(target: VALUE, mid: ID) {
    if let Some(map) = source_locations.as_mut() {
        map.remove(&(target, mid));
    }
}

/// Calls CRuby's unhooked `source_location` so internal CFUNC checks (`nil_p(loc)`)
/// continue to recognize AOT CFUNCs even after `rubun_install_srcloc_hooks()` preserves
/// `[file, line]` for user-facing `Method#source_location` / `UnboundMethod#source_location`.
#[inline]
pub unsafe fn rubun_raw_source_location(um: VALUE) -> VALUE {
    let mid = if rubun_srcloc_hooked {
        pid_orig_srcloc
    } else {
        if pid_srcloc == 0 {
            pid_srcloc = rb_intern(b"source_location\0".as_ptr() as *const c_char);
        }
        pid_srcloc
    };
    rb_funcallv(um, mid, 0, ptr::null())
}

unsafe extern "C" fn rubun_method_source_location(self_val: VALUE) -> VALUE {
    let orig = rb_funcallv(self_val, pid_orig_srcloc, 0, ptr::null());
    if !nil_p(orig) || source_locations.is_none() {
        return orig;
    }
    let owner = rb_funcallv(self_val, pid_owner, 0, ptr::null());
    for name in [pid_orig_name, pid_name] {
        let sym = rb_funcallv(self_val, name, 0, ptr::null());
        if symbol_p(sym) {
            if let Some((file, line)) = source_locations.as_ref().and_then(|m| m.get(&(owner, sym2id(sym)))).copied() {
                let path = rb_enc_interned_str(file, libc::strlen(file) as c_long, rb_utf8_encoding());
                let elts = [path, int2fix(line as i64)];
                return rb_ary_new_from_values(2, elts.as_ptr());
            }
        }
    }
    QNIL
}

unsafe fn rubun_install_srcloc_hooks() {
    if rubun_srcloc_hooked {
        return;
    }
    rubun_srcloc_hooked = true;
    pid_orig_srcloc = rb_intern(b"__rubun_orig_source_location\0".as_ptr() as *const c_char);
    pid_name = rb_intern(b"name\0".as_ptr() as *const c_char);
    pid_orig_name = rb_intern(b"original_name\0".as_ptr() as *const c_char);
    let prev = rubun_installing;
    rubun_installing = 1;
    for cname in [b"Method\0".as_ptr(), b"UnboundMethod\0".as_ptr()] {
        let id_c = rb_intern(cname as *const c_char);
        if rb_const_defined_at(rb_cObject, id_c) != 0 {
            let cls = rb_const_get_at(rb_cObject, id_c);
            if rb_type_p(cls, RUBY_T_CLASS)
                && rb_method_boundp(cls, pid_srcloc, 0) != 0
                && rb_method_boundp(cls, pid_orig_srcloc, 0) == 0
            {
                rb_alias(cls, pid_orig_srcloc, pid_srcloc);
                rb_define_method(
                    cls,
                    b"source_location\0".as_ptr() as *const c_char,
                    rubun_method_source_location as *const c_void,
                    0,
                );
            }
        }
    }
    rubun_installing = prev;
}

// CRuby reports a generic (*args) signature for variable-arity C functions.
// Preserve the original callable for reflection on patched keyword methods,
// including aliases, inherited methods and handles obtained before redefinition.
static mut keyword_originals: VALUE = QNIL;
static mut pid_orig_parameters: ID = 0;
static mut pid_orig_arity: ID = 0;
static mut pid_unbind: ID = 0;

unsafe extern "C" fn keyword_signature<const BOUND: bool, const ARITY: bool>(
    method: VALUE,
) -> VALUE {
    let id = if ARITY { pid_orig_arity } else { pid_orig_parameters };
    let key = if BOUND { rb_funcallv(method, pid_unbind, 0, ptr::null()) } else { method };
    let original = rb_hash_lookup2(keyword_originals, key, QUNDEF);
    rb_funcallv(if original == QUNDEF { method } else { original }, id, 0, ptr::null())
}

unsafe fn remember_keyword_signature(target: VALUE, mid: ID, original: VALUE) {
    if nil_p(keyword_originals) {
        keyword_originals = rb_hash_new();
        rubun_pin_static(ptr::addr_of_mut!(keyword_originals));
        pid_unbind = rb_intern(c"unbind".as_ptr());
        pid_orig_parameters = rb_intern(c"__rubun_orig_parameters".as_ptr());
        pid_orig_arity = rb_intern(c"__rubun_orig_arity".as_ptr());
        let prev = rubun_installing;
        rubun_installing = 1;
        for (klass_name, params, arity) in [
            (
                c"Method",
                keyword_signature::<true, false> as *const c_void,
                keyword_signature::<true, true> as *const c_void,
            ),
            (
                c"UnboundMethod",
                keyword_signature::<false, false> as *const c_void,
                keyword_signature::<false, true> as *const c_void,
            ),
        ] {
            let klass = rb_const_get_at(rb_cObject, rb_intern(klass_name.as_ptr()));
            for (name, alias, function) in
                [(c"parameters", pid_orig_parameters, params), (c"arity", pid_orig_arity, arity)]
            {
                rb_alias(klass, alias, rb_intern(name.as_ptr()));
                rb_define_method(klass, name.as_ptr(), function, 0);
            }
        }
        rubun_installing = prev;
    }
    let sym = id2sym(mid);
    let native = rb_funcallv(target, pid_imeth, 1, &sym);
    rb_hash_aset(keyword_originals, native, original);
}

pub unsafe fn rubun_rt_register_patch_part(
    groups: *mut RubunPatchGroup,
    groups_len: usize,
    files: *mut RubunPatchFile,
    files_len: usize,
    ids: &'static RubunIdPool,
) {
    rubun_rt_register_patch_part_ex(groups, groups_len, files, files_len, ids, false);
}

pub unsafe fn rubun_rt_register_patch_part_ex(
    groups: *mut RubunPatchGroup,
    groups_len: usize,
    files: *mut RubunPatchFile,
    files_len: usize,
    ids: &'static RubunIdPool,
    is_gem: bool,
) {
    if groups_len == 0 && files_len == 0 {
        return;
    }
    PATCH_PARTS.push(PatchPart {
        ids,
        groups,
        groups_len,
        files,
        files_len,
        is_gem,
    });
    PATCH_HT_READY = false;
}

unsafe fn rubun_fnv1a(mut s: *const c_char) -> u64 {
    let mut h: u64 = 14695981039346656037;
    while *s != 0 {
        h ^= (*s as u8) as u64;
        h = h.wrapping_mul(1099511628211);
        s = s.add(1);
    }
    h
}

unsafe fn rubun_pf_ht_init() {
    if PATCH_HT_READY {
        return;
    }
    PATCH_HT_READY = true;
    let total_files: usize = PATCH_PARTS.iter().map(|p| p.files_len).sum();
    let cap = (total_files.saturating_mul(4)).max(64).next_power_of_two();
    PATCH_FILE_HT.clear();
    PATCH_FILE_HT.resize(cap, (0, 0));
    let mask = cap - 1;
    for (pidx, part) in PATCH_PARTS.iter().enumerate() {
        for fidx in 0..part.files_len {
            let fp = (*part.files.add(fidx)).file_path;
            if fp.is_null() {
                continue;
            }
            let mut slot = (rubun_fnv1a(fp) as usize) & mask;
            while PATCH_FILE_HT[slot].0 != 0 {
                slot = (slot + 1) & mask;
            }
            PATCH_FILE_HT[slot] = ((pidx as u32) + 1, fidx as u32);
        }
    }
}

pub unsafe fn rubun_lookup_const_path(path: *const c_char) -> VALUE {
    let mut cur: VALUE = rb_cObject;
    let mut p = path;
    while *p != 0 {
        let sep = libc::strstr(p, b"::\0".as_ptr() as *const c_char);
        let len = if !sep.is_null() {
            (sep as usize) - (p as usize)
        } else {
            libc::strlen(p)
        };
        let id = rb_intern2(p, len as c_long);
        if rb_const_defined_at(cur, id) == 0 {
            return QNIL;
        }
        if !nil_p(rb_autoload_p(cur, id)) {
            return QNIL;
        }
        cur = rb_const_get_at(cur, id);
        if !rb_type_p(cur, RUBY_T_CLASS) && !rb_type_p(cur, RUBY_T_MODULE) {
            return QNIL;
        }
        if sep.is_null() {
            break;
        }
        p = sep.add(2);
    }
    cur
}

#[repr(C)]
struct PatchLookup {
    mod_val: VALUE,
    id: ID,
}

// Binding the same Module queries to each owner avoids filling the VM call
// cache with three reflection call sites per singleton class scanned at boot.
unsafe fn module_query(query: VALUE, owner: VALUE, name: VALUE) -> VALUE {
    rb_funcallv(query, pid_bind_call, 2, [owner, name].as_ptr())
}

unsafe fn module_query_method(name: ID) -> VALUE {
    let method = rb_funcallv(rb_cModule, pid_imeth, 1, &id2sym(name));
    rubun_gc_pin(method);
    method
}

unsafe extern "C" fn patch_imeth_cb(p: VALUE) -> VALUE {
    let pl = &*(p as *const PatchLookup);
    let sym = id2sym(pl.id);
    module_query(module_instance_method, pl.mod_val, sym)
}

unsafe fn rubun_verify_method_loc(
    target_mod: VALUE,
    id: ID,
    expected_file: *const c_char,
    expected_line: c_int,
    matched_file_out: &mut *const c_char,
) -> c_int {
    *matched_file_out = expected_file;
    if rb_method_boundp(target_mod, id, 0) == 0 {
        return -1;
    }
    let mut state: c_int = 0;
    let pl = PatchLookup {
        mod_val: target_mod,
        id,
    };
    let um = rb_protect(patch_imeth_cb, &pl as *const PatchLookup as VALUE, &mut state);
    if state != 0 || nil_p(um) {
        rb_set_errinfo(QNIL);
        return -1;
    }
    let owner = rb_funcallv(um, pid_owner, 0, ptr::null());
    if owner != target_mod {
        return -1;
    }
    // A native fastpath can expose its original Ruby location through our hook.
    // Only replace a definition whose VM location still matches the input.
    let loc = rubun_raw_source_location(um);
    if !rb_type_p(loc, RUBY_T_ARRAY) || rarray_len(loc) < 2 {
        return -1;
    }
    let fval = rarray_aref(loc, 0);
    let lval = rarray_aref(loc, 1);
    if !rb_type_p(fval, RUBY_T_STRING) || !fixnum_p(lval) {
        return -1;
    }
    if fix2long(lval) != expected_line as i64 {
        return -1;
    }
    let fbytes = std::slice::from_raw_parts(rstring_ptr(fval) as *const u8, rstring_len(fval) as usize);
    let ebytes = std::ffi::CStr::from_ptr(expected_file).to_bytes();
    let path_eq = if fbytes == ebytes {
        true
    } else {
        #[cfg(target_os = "macos")]
        {
            if let Some(stripped) = ebytes.strip_prefix(b"/private") {
                if fbytes == stripped {
                    *matched_file_out = expected_file.add(8);
                    true
                } else {
                    false
                }
            } else if let Some(stripped) = fbytes.strip_prefix(b"/private") {
                stripped == ebytes
            } else {
                false
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    };
    if !path_eq {
        return -1;
    }
    let sym = id2sym(id);
    if rtest(module_query(module_private_method_defined, target_mod, sym)) {
        return 1;
    }
    if rtest(module_query(module_protected_method_defined, target_mod, sym)) {
        return 2;
    }
    0
}

unsafe fn rubun_patch_one_group(g: *mut RubunPatchGroup, ids: &RubunIdPool) -> c_int {
    if (*g).patched != 0 || (*g).owner_path.is_null() {
        return 0;
    }
    // Wave 50 (P1): Under --yjit dual mode, skip entire cold groups that contain
    // no NativeKernelMethod, DualMethod/Ivar, or YJIT-reachable Method entry
    // before touching constant lookup, singleton class, or method reflection.
    if rubun_yjit_dual {
        let mut any_live = false;
        for j in 0..((*g).count as usize) {
            let pe = &*(*g).entries.add(j);
            if pe.kind != 0
                || ((pe.is_singleton & 0x02) != 0
                    && !pe.fast_fn.is_null()
                    && pe.fast_arity != -4)
            {
                any_live = true;
                break;
            }
        }
        if !any_live {
            (*g).patched = 1;
            return 0;
        }
    }
    let mod_val = rubun_lookup_const_path((*g).owner_path);
    if nil_p(mod_val) {
        return 0;
    }
    let mut smod: VALUE = QNIL;
    let mut patched: c_int = 0;
    for j in 0..((*g).count as usize) {
        let pe = &*(*g).entries.add(j);
        let is_sing = (pe.is_singleton & 0x01) != 0;
        let yjit_reach = (pe.is_singleton & 0x02) != 0;
        if rubun_yjit_dual && pe.kind == 0 {
            if !yjit_reach || pe.fast_fn.is_null() || pe.fast_arity == -4 {
                continue;
            }
        }
        let mid = ids.get(pe.mid_index as usize);
        let target = if is_sing {
            if nil_p(smod) {
                smod = rb_singleton_class(mod_val);
            }
            smod
        } else {
            mod_val
        };
        if rubun_rt_is_protected(target, mid) || !rubun_mt_lookup(target, mid).is_null() {
            continue;
        }
        let mut matched_file = (*g).file_path;
        let vis = rubun_verify_method_loc(target, mid, (*g).file_path, pe.line, &mut matched_file);
        if vis < 0 {
            continue;
        }
        let sing_i = if is_sing { 1 } else { 0 };
        match pe.kind {
            0 => {
                if rubun_yjit_dual {
                    if !pe.fast_fn.is_null() && pe.fast_arity != -4 {
                        rubun_install_dual_method(
                            mod_val,
                            mid,
                            pe.fast_fn,
                            pe.fast_arity as c_int,
                            pe.ov_ptr,
                            sing_i,
                            vis,
                        );
                    }
                } else {
                    let original = if pe.cruby_arity == -1 {
                        rb_funcallv(target, pid_imeth, 1, &id2sym(mid))
                    } else { QNIL };
                    rubun_install_method_by_id(
                        mod_val,
                        mid,
                        pe.wrapper,
                        pe.cruby_arity as c_int,
                        pe.fast_fn,
                        pe.fast_arity as c_int,
                        pe.ov_ptr,
                        sing_i,
                        vis,
                    );
                    if !nil_p(original) { remember_keyword_signature(target, mid, original); }
                    rubun_srcloc_record(target, mid, matched_file, pe.line);
                }
            }
            1 => rubun_install_dual_method(
                mod_val,
                mid,
                pe.fast_fn,
                pe.fast_arity as c_int,
                pe.ov_ptr,
                sing_i,
                vis,
            ),
            2 | 4 => rubun_install_dual_ivar(
                mod_val,
                mid,
                ids.get(pe.ivar_index as usize),
                0,
                pe.ov_ptr,
                sing_i,
                vis,
            ),
            3 | 5 => rubun_install_dual_ivar(
                mod_val,
                mid,
                ids.get(pe.ivar_index as usize),
                1,
                pe.ov_ptr,
                sing_i,
                vis,
            ),
            6 => {
                // NativeKernelMethod: contains a super-linear / allocation-eliminating native Rust
                // kernel (e.g. chunked caller_locations.find, fused each_line/strip/split pipelines)
                // that beats YJIT decisively; install as CFUNC even under rubun_yjit_dual.
                let original = if pe.cruby_arity == -1 {
                    rb_funcallv(target, pid_imeth, 1, &id2sym(mid))
                } else { QNIL };
                rubun_install_method_by_id(
                    mod_val,
                    mid,
                    pe.wrapper,
                    pe.cruby_arity as c_int,
                    pe.fast_fn,
                    pe.fast_arity as c_int,
                    pe.ov_ptr,
                    sing_i,
                    vis,
                );
                if !nil_p(original) { remember_keyword_signature(target, mid, original); }
                rubun_srcloc_record(target, mid, matched_file, pe.line);
            }
            _ => {}
        }
        patched += 1;
    }
    (*g).patched = 1;
    patched
}

unsafe fn rubun_patch_file_by_path_exact(path: *const c_char) -> c_int {
    let cap = PATCH_FILE_HT.len();
    if cap == 0 {
        return 0;
    }
    let mask = cap - 1;
    let mut slot = (rubun_fnv1a(path) as usize) & mask;
    while PATCH_FILE_HT[slot].0 != 0 {
        let (pidx1, fidx) = PATCH_FILE_HT[slot];
        let part = &PATCH_PARTS[(pidx1 - 1) as usize];
        let pf = &mut *part.files.add(fidx as usize);
        if libc::strcmp(pf.file_path, path) == 0 {
            if pf.done != 0 {
                return 0;
            }
            let mut patched: c_int = 0;
            for k in 0..(pf.grp_count as usize) {
                patched += rubun_patch_one_group(part.groups.add((pf.start_grp as usize) + k), part.ids);
            }
            pf.done = 1;
            return patched;
        }
        slot = (slot + 1) & mask;
    }
    -1
}

unsafe fn rubun_patch_file_by_path(path: *const c_char) -> c_int {
    let r = rubun_patch_file_by_path_exact(path);
    if r >= 0 {
        return r;
    }
    #[cfg(target_os = "macos")]
    {
        // macOS maps /var -> /private/var and /tmp -> /private/tmp; Ruby's
        // $LOADED_FEATURES may use the symlink while rubun-rs canonicalized paths.
        let bytes = std::ffi::CStr::from_ptr(path).to_bytes();
        if bytes.starts_with(b"/var/") || bytes.starts_with(b"/tmp/") {
            let mut buf = Vec::with_capacity(8 + bytes.len() + 1);
            buf.extend_from_slice(b"/private");
            buf.extend_from_slice(bytes);
            buf.push(0);
            let r2 = rubun_patch_file_by_path_exact(buf.as_ptr() as *const c_char);
            if r2 >= 0 {
                return r2;
            }
        } else if let Some(stripped) = bytes.strip_prefix(b"/private") {
            if stripped.starts_with(b"/var/") || stripped.starts_with(b"/tmp/") {
                let mut buf = Vec::with_capacity(stripped.len() + 1);
                buf.extend_from_slice(stripped);
                buf.push(0);
                let r2 = rubun_patch_file_by_path_exact(buf.as_ptr() as *const c_char);
                if r2 >= 0 {
                    return r2;
                }
            }
        }
    }
    0
}

unsafe extern "C" fn rubun_on_require_patch(_req_path: VALUE) {
    let lf = rb_gv_get(b"$LOADED_FEATURES\0".as_ptr() as *const c_char);
    if !rb_type_p(lf, RUBY_T_ARRAY) {
        return;
    }
    let cur_len = rarray_len(lf);
    if cur_len < PATCH_LAST_LF_LEN {
        PATCH_LAST_LF_LEN = 0;
    }
    if cur_len > PATCH_LAST_LF_LEN {
        let mut i = PATCH_LAST_LF_LEN;
        while i < cur_len {
            let mut s = rarray_aref(lf, i);
            if rb_type_p(s, RUBY_T_STRING) {
                rubun_patch_file_by_path(rb_string_value_cstr(&mut s));
            }
            i += 1;
        }
        PATCH_LAST_LF_LEN = cur_len;
    }
}

pub unsafe fn rubun_rt_activate_patch() -> VALUE {
    let yjit_on = rubun_is_yjit_enabled();
    if yjit_on {
        rubun_yjit_active = true;
    }
    let dual_env = libc::getenv(b"RUBUN_YJIT_DUAL\0".as_ptr() as *const c_char);
    if !dual_env.is_null() {
        rubun_yjit_dual = *dual_env as u8 != b'0';
    } else {
        rubun_yjit_dual = yjit_on;
    }
    pid_imeth = rb_intern(b"instance_method\0".as_ptr() as *const c_char);
    pid_owner = rb_intern(b"owner\0".as_ptr() as *const c_char);
    pid_srcloc = rb_intern(b"source_location\0".as_ptr() as *const c_char);
    if nil_p(module_instance_method) {
        pid_bind_call = rb_intern(c"bind_call".as_ptr());
        module_instance_method = module_query_method(pid_imeth);
        module_private_method_defined = module_query_method(rb_intern(c"private_method_defined?".as_ptr()));
        module_protected_method_defined = module_query_method(rb_intern(c"protected_method_defined?".as_ptr()));
    }
    rubun_install_srcloc_hooks();
    rubun_pf_ht_init();
    // Install C implementations while their Ruby originals are still available
    // for aliasing. Their own requires must finish before scanning loaded files.
    rubun_refresh_runtime_fastpaths();

    let mut patched: c_int = 0;
    let lf = rb_gv_get(b"$LOADED_FEATURES\0".as_ptr() as *const c_char);
    if rb_type_p(lf, RUBY_T_ARRAY) {
        let len = rarray_len(lf);
        for i in 0..len {
            let mut s = rarray_aref(lf, i);
            if rb_type_p(s, RUBY_T_STRING) {
                patched += rubun_patch_file_by_path(rb_string_value_cstr(&mut s));
            }
        }
        PATCH_LAST_LF_LEN = len;
    }
    for part in PATCH_PARTS.iter() {
        // Gem parts are patched strictly on demand via $LOADED_FEATURES and
        // rubun_on_require_patch so cold/unloaded gem files never fault pages,
        // trigger autoload probes, or pin classes at startup.
        if part.is_gem {
            continue;
        }
        for i in 0..part.groups_len {
            let g = part.groups.add(i);
            if (*g).patched != 0 {
                continue;
            }
            let p = rubun_patch_one_group(g, part.ids);
            if p == 0 {
                (*g).patched = 0;
            } else {
                patched += p;
            }
        }
    }
    rubun_register_incremental_patcher(rubun_on_require_patch);
    rubun_check_as_blank_sealed();
    rubun_install_watchpoints();
    long2num(patched as i64)
}
