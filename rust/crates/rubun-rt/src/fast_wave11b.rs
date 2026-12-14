#![allow(non_camel_case_types, non_upper_case_globals, non_snake_case, dead_code, unused_variables, static_mut_refs)]

//! Wave 11B high-impact generic Rails / Ruby C fastpaths (active when YJIT is off):
//!
//! 1. Zero-CodeGenerator C-native ActiveModel::AttributeMethods#define_proxy_call,
//!    ActiveModel::Attributes#define_method_attribute=, and
//!    ActiveRecord::AttributeMethods::{Read#define_method_attribute, Write#define_method_attribute=}:
//!    eliminates module_eval / String#inspect / ISeq compilation for ~19 generated methods per column,
//!    AND accelerates stock ActiveRecord column reads directly via rubun_try_fast_ar_read_attr!
//! 2. rubun_fswatch-guarded (kqueue/inotify, fork-safe) Dir.glob cache + shared
//!    Sprockets::CachedEnvironment (@entries everywhere, @stats on Linux inotify) across instantiations.
//! 3. ActiveSupport::Concurrency::ThreadMonitor#synchronize C fastpath (using rb_mutex_trylock,
//!    zero Proc alloc, thread-safe & async-interrupt-safe),
//!    ActiveRecord::Scoping::ScopeRegistry empty-hash fastpaths (current_scope, ignore_default_scope,
//!    global_current_scope, value_for), and
//!    ActiveRecord::Reflection::ClassMethods#_reflect_on_association fastpath.

use crate::core_rt::*;
use crate::fast_rails::{const_ready, fast_skipped};
use crate::rails_rt::{rubun_is_yjit_enabled, rubun_try_fast_ar_read_attr};
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::hash::{BuildHasherDefault, Hasher};
use std::path::Path;
use std::ptr;

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517cc1b727220a95;
        let mut h = self.0;
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let v = u64::from_ne_bytes(c.try_into().unwrap());
            h = (h.rotate_left(5) ^ v).wrapping_mul(K);
        }
        for &b in chunks.remainder() {
            h = (h.rotate_left(5) ^ (b as u64)).wrapping_mul(K);
        }
        self.0 = h;
    }
    #[inline(always)]
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x517cc1b727220a95);
    }
    #[inline(always)]
    fn write_usize(&mut self, v: usize) {
        self.0 = (self.0.rotate_left(5) ^ (v as u64)).wrapping_mul(0x517cc1b727220a95);
    }
}

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

/* ============================================================================
 * 1. Zero-CodeGenerator ActiveModel / ActiveRecord AttributeMethods Bypass
 * ============================================================================ */

#[derive(Clone, Copy)]
struct ProxySpec {
    target_id: ID,
    attr_str: VALUE,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProxyKind {
    Arity0,
    Arity1,
    KwOnly,
    VarArgs,
}

static mut PROXY_UNIQUE: Option<FxHashMap<ID, Option<ProxySpec>>> = None;
static mut PROXY_BY_CLS: Option<FxHashMap<(VALUE, ID), ProxySpec>> = None;

static mut READ_UNIQUE: Option<FxHashMap<ID, Option<VALUE>>> = None;
static mut READ_BY_CLS: Option<FxHashMap<(VALUE, ID), VALUE>> = None;

static mut WRITE_UNIQUE: Option<FxHashMap<ID, Option<VALUE>>> = None;
static mut WRITE_BY_CLS: Option<FxHashMap<(VALUE, ID), VALUE>> = None;

// Stock _read_attribute owner cache (invalidated automatically via rubun_method_epoch).
static mut READ_ATTR_STOCK_EPOCH: u64 = u64::MAX;
static mut READ_ATTR_STOCK_MAP: Option<FxHashMap<VALUE, bool>> = None;

#[derive(Clone, Copy)]
enum PendingDef {
    Proxy {
        cls: VALUE,
        pub_mid: ID,
        spec: ProxySpec,
        kind: ProxyKind,
    },
    Read {
        cls: VALUE,
        pub_mid: ID,
        attr_str: VALUE,
    },
    Write {
        cls: VALUE,
        pub_mid: ID,
        attr_str: VALUE,
    },
}

struct PendingBatch {
    ns_order: Vec<ID>,
    ns_defs: FxHashMap<ID, Vec<PendingDef>>,
    seen: HashSet<(ID, ID)>,
}

static mut CG_NEXT_ID: usize = 1;
static mut CG_PENDING: Option<FxHashMap<usize, PendingBatch>> = None;

static mut c_ASCodeGenerator: VALUE = QNIL;
static mut m_ARAttrRead: VALUE = QNIL;
static mut id_ivar_cg_owner: ID = 0;
static mut id_ivar_cg_namespaces: ID = 0;
static mut id_ivar_cg_sources: ID = 0;
static mut id_ivar_cg_path: ID = 0;
static mut id_ivar_cg_line: ID = 0;
static mut id_ivar_rubun_cg_id: ID = 0;
static mut id_orig_cg_execute: ID = 0;
static mut id_orig_define_proxy_call: ID = 0;
static mut id_orig_define_method_attr: ID = 0;
static mut id_orig_define_method_attr_eq: ID = 0;
static mut id_orig_am_define_method_attr_eq: ID = 0;
static mut id__read_attribute: ID = 0;
static mut id__write_attribute: ID = 0;
static mut id_missing_attribute: ID = 0;
static mut id_caller_m: ID = 0;
static mut id_instance_method_m: ID = 0;
static mut id_owner_m: ID = 0;
static mut id___send___m: ID = 0;
static mut id_keys_m: ID = 0;
static mut id_apply_m: ID = 0;
static mut id_clear_m: ID = 0;
static mut id_ns_active_record: ID = 0;
static mut id_ns_active_model: ID = 0;
static mut sym__read_attribute: VALUE = QNIL;
static mut sym_as_kw: VALUE = QNIL;
static mut sym_owner_kw: VALUE = QNIL;
static mut sym_namespace_kw: VALUE = QNIL;

#[inline(always)]
unsafe fn str_or_sym_bytes<'a>(v: VALUE) -> Option<&'a [u8]> {
    let s = if symbol_p(v) {
        rb_sym2str(v)
    } else if exact_str_p(v) {
        v
    } else {
        return None;
    };
    if !exact_str_p(s) {
        return None;
    }
    let b = std::slice::from_raw_parts(rstring_ptr(s) as *const u8, rstring_len(s) as usize);
    if b.contains(&0) {
        return None;
    }
    Some(b)
}

#[inline(always)]
unsafe fn proxy_namespace_id(ns_val: VALUE, proxy_target: VALUE) -> Option<ID> {
    let ns_b = str_or_sym_bytes(ns_val)?;
    let tgt_b = str_or_sym_bytes(proxy_target)?;
    let mut buf = Vec::with_capacity(ns_b.len() + 1 + tgt_b.len());
    buf.extend_from_slice(ns_b);
    buf.push(b'_');
    buf.extend_from_slice(tgt_b);
    Some(rb_intern2(buf.as_ptr() as *const c_char, buf.len() as c_long))
}

unsafe fn sync_pending_namespaces_to_ruby(cg: VALUE) {
    if special_const_p(cg) || rbasic_class(cg) != c_ASCodeGenerator {
        return;
    }
    let id_val = rb_attr_get(cg, id_ivar_rubun_cg_id);
    if !fixnum_p(id_val) {
        return;
    }
    let batch_id = fix2long(id_val) as usize;
    let ns_hash = rb_attr_get(cg, id_ivar_cg_namespaces);
    if !exact_hash_p(ns_hash) {
        return;
    }
    if let Some(ref map) = CG_PENDING {
        if let Some(batch) = map.get(&batch_id) {
            for &ns_id in &batch.ns_order {
                let _ = rb_hash_aref(ns_hash, id2sym(ns_id));
            }
        }
    }
}

unsafe fn enqueue_pending_def(cg: VALUE, ns_id: ID, pub_mid: ID, def: PendingDef) {
    let id_val = rb_attr_get(cg, id_ivar_rubun_cg_id);
    let batch_id = if fixnum_p(id_val) {
        fix2long(id_val) as usize
    } else {
        let next = CG_NEXT_ID;
        CG_NEXT_ID = CG_NEXT_ID.wrapping_add(1).max(1);
        rb_ivar_set(cg, id_ivar_rubun_cg_id, long2fix(next as i64));
        next
    };
    let map = CG_PENDING
        .get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(8, Default::default()));
    let batch = map.entry(batch_id).or_insert_with(|| PendingBatch {
        ns_order: Vec::with_capacity(24),
        ns_defs: FxHashMap::with_capacity_and_hasher(24, Default::default()),
        seen: HashSet::with_capacity(64),
    });
    let is_new_ns = !batch.ns_defs.contains_key(&ns_id);
    if is_new_ns {
        batch.ns_order.push(ns_id);
        let ns_hash = rb_attr_get(cg, id_ivar_cg_namespaces);
        if exact_hash_p(ns_hash) && rhash_size(ns_hash) > 0 {
            let _ = rb_hash_aref(ns_hash, id2sym(ns_id));
        }
    }
    if batch.seen.insert((ns_id, pub_mid)) {
        batch.ns_defs.entry(ns_id).or_default().push(def);
    }
}

unsafe fn apply_pending_def(target_mod: VALUE, def: PendingDef) {
    match def {
        PendingDef::Proxy {
            cls,
            pub_mid,
            spec,
            kind,
        } => {
            PROXY_BY_CLS
                .get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(128, Default::default()))
                .insert((cls, pub_mid), spec);
            let uniq = PROXY_UNIQUE
                .get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(128, Default::default()));
            match uniq.get(&pub_mid) {
                None => {
                    uniq.insert(pub_mid, Some(spec));
                }
                Some(Some(prev))
                    if prev.target_id == spec.target_id && prev.attr_str == spec.attr_str => {}
                _ => {
                    uniq.insert(pub_mid, None);
                }
            }
            let (fn_ptr, arity): (*const c_void, c_int) = match kind {
                ProxyKind::Arity0 => (rubun_am_proxy_0 as *const c_void, 0),
                ProxyKind::Arity1 => (rubun_am_proxy_1 as *const c_void, 1),
                ProxyKind::KwOnly => (rubun_am_proxy_kw as *const c_void, -1),
                ProxyKind::VarArgs => (rubun_am_proxy_var as *const c_void, -1),
            };
            rb_define_method(target_mod, rb_id2name(pub_mid), fn_ptr, arity);
        }
        PendingDef::Read {
            cls,
            pub_mid,
            attr_str,
        } => {
            READ_BY_CLS
                .get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(64, Default::default()))
                .insert((cls, pub_mid), attr_str);
            let uniq = READ_UNIQUE
                .get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(64, Default::default()));
            match uniq.get(&pub_mid) {
                None => {
                    uniq.insert(pub_mid, Some(attr_str));
                }
                Some(Some(prev)) if *prev == attr_str => {}
                _ => {
                    uniq.insert(pub_mid, None);
                }
            }
            rb_define_method(
                target_mod,
                rb_id2name(pub_mid),
                rubun_ar_attr_read as *const c_void,
                0,
            );
        }
        PendingDef::Write {
            cls,
            pub_mid,
            attr_str,
        } => {
            WRITE_BY_CLS
                .get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(64, Default::default()))
                .insert((cls, pub_mid), attr_str);
            let uniq = WRITE_UNIQUE
                .get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(64, Default::default()));
            match uniq.get(&pub_mid) {
                None => {
                    uniq.insert(pub_mid, Some(attr_str));
                }
                Some(Some(prev)) if *prev == attr_str => {}
                _ => {
                    uniq.insert(pub_mid, None);
                }
            }
            rb_define_method(
                target_mod,
                rb_id2name(pub_mid),
                rubun_ar_attr_write as *const c_void,
                1,
            );
        }
    }
}

unsafe extern "C" fn rubun_cg_execute(self_val: VALUE) -> VALUE {
    let id_val = rb_attr_get(self_val, id_ivar_rubun_cg_id);
    if fixnum_p(id_val) {
        let batch_id = fix2long(id_val) as usize;
        rb_ivar_set(self_val, id_ivar_rubun_cg_id, QNIL);
        if let Some(mut batch) = CG_PENDING.as_mut().and_then(|m| m.remove(&batch_id)) {
            let target_mod = rb_attr_get(self_val, id_ivar_cg_owner);
            let ns_hash = rb_attr_get(self_val, id_ivar_cg_namespaces);
            let has_ruby_ns = exact_hash_p(ns_hash) && rhash_size(ns_hash) > 0;
            if !has_ruby_ns {
                for &ns_id in &batch.ns_order {
                    if let Some(defs) = batch.ns_defs.get(&ns_id) {
                        for &def in defs {
                            apply_pending_def(target_mod, def);
                        }
                    }
                }
                let sources = rb_attr_get(self_val, id_ivar_cg_sources);
                if exact_ary_p(sources) && rarray_len(sources) == 0 {
                    return QNIL;
                }
                return rb_funcallv(self_val, id_orig_cg_execute, 0, ptr::null());
            }

            let keys = rb_funcallv(ns_hash, id_keys_m, 0, ptr::null());
            let path = rb_attr_get(self_val, id_ivar_cg_path);
            let line_v = rb_attr_get(self_val, id_ivar_cg_line);
            let line_m1 = if fixnum_p(line_v) {
                long2fix(fix2long(line_v) - 1)
            } else {
                line_v
            };
            if exact_ary_p(keys) {
                let len = rarray_len(keys);
                for i in 0..len {
                    let k = rarray_aref(keys, i);
                    let ms = rb_hash_aref(ns_hash, k);
                    let args = [target_mod, path, line_m1];
                    rb_funcallv(ms, id_apply_m, 3, args.as_ptr());
                    if symbol_p(k) {
                        if let Some(defs) = batch.ns_defs.remove(&sym2id(k)) {
                            for def in defs {
                                apply_pending_def(target_mod, def);
                            }
                        }
                    }
                }
            }
            for &ns_id in &batch.ns_order {
                if let Some(defs) = batch.ns_defs.remove(&ns_id) {
                    for def in defs {
                        apply_pending_def(target_mod, def);
                    }
                }
            }
            rb_funcallv(ns_hash, id_clear_m, 0, ptr::null());
            let sources = rb_attr_get(self_val, id_ivar_cg_sources);
            if exact_ary_p(sources) && rarray_len(sources) == 0 {
                return QNIL;
            }
            return rb_funcallv(self_val, id_orig_cg_execute, 0, ptr::null());
        }
    }
    rb_funcallv(self_val, id_orig_cg_execute, 0, ptr::null())
}

#[inline(always)]
unsafe fn str_or_sym_to_id(v: VALUE) -> Option<ID> {
    if symbol_p(v) {
        let s = rb_sym2str(v);
        if exact_str_p(s) {
            let b = std::slice::from_raw_parts(rstring_ptr(s) as *const u8, rstring_len(s) as usize);
            if b.contains(&0) {
                return None;
            }
        }
        Some(sym2id(v))
    } else if exact_str_p(v) {
        let len = rstring_len(v) as usize;
        let ptr = rstring_ptr(v);
        let b = std::slice::from_raw_parts(ptr as *const u8, len);
        if b.contains(&0) {
            return None;
        }
        Some(rb_intern2(ptr as *const c_char, len as c_long))
    } else {
        None
    }
}

#[inline(always)]
unsafe fn intern_pinned_utf8(s: VALUE) -> VALUE {
    let v = rb_enc_interned_str(
        rstring_ptr(s) as *const c_char,
        rstring_len(s) as c_long,
        rb_utf8_encoding(),
    );
    rubun_gc_pin(v);
    v
}

#[inline(always)]
unsafe fn lookup_proxy_spec(self_val: VALUE, mid: ID) -> Option<ProxySpec> {
    let uniq = PROXY_UNIQUE.as_ref()?;
    match uniq.get(&mid)? {
        Some(spec) => Some(*spec),
        None => {
            let by_cls = PROXY_BY_CLS.as_ref()?;
            let mut cls = rb_obj_class(self_val);
            while !nil_p(cls) && cls != 0 {
                if let Some(spec) = by_cls.get(&(cls, mid)) {
                    return Some(*spec);
                }
                cls = rb_class_superclass(cls);
            }
            None
        }
    }
}

#[inline(always)]
unsafe fn lookup_rw_attr(
    uniq_opt: &Option<FxHashMap<ID, Option<VALUE>>>,
    by_cls_opt: &Option<FxHashMap<(VALUE, ID), VALUE>>,
    self_val: VALUE,
    mid: ID,
) -> Option<VALUE> {
    let uniq = uniq_opt.as_ref()?;
    match uniq.get(&mid)? {
        Some(v) => Some(*v),
        None => {
            let by_cls = by_cls_opt.as_ref()?;
            let mut cls = rb_obj_class(self_val);
            while !nil_p(cls) && cls != 0 {
                if let Some(v) = by_cls.get(&(cls, mid)) {
                    return Some(*v);
                }
                cls = rb_class_superclass(cls);
            }
            None
        }
    }
}

#[inline(always)]
unsafe fn has_stock_ar_read_attribute(self_val: VALUE) -> bool {
    if nil_p(m_ARAttrRead) {
        return false;
    }
    let cls = rbasic_class(self_val);
    if cls != rb_obj_class(self_val) {
        // Object has a singleton class — do not bypass potential singleton override.
        return false;
    }
    let ep = rubun_epoch_for_id(id__read_attribute);
    if READ_ATTR_STOCK_EPOCH != ep {
        if let Some(ref mut m) = READ_ATTR_STOCK_MAP {
            m.clear();
        }
        READ_ATTR_STOCK_EPOCH = ep;
    }
    let map = READ_ATTR_STOCK_MAP.get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(64, Default::default()));
    if let Some(&ok) = map.get(&cls) {
        return ok;
    }
    if !rubun_is_permanent_class(cls) {
        return false;
    }
    let um = rb_funcallv(cls, id_instance_method_m, 1, &sym__read_attribute);
    let owner = rb_funcallv(um, id_owner_m, 0, ptr::null());
    let ok = owner == m_ARAttrRead;
    rubun_gc_pin_class(cls);
    map.insert(cls, ok);
    ok
}

unsafe extern "C" fn rubun_am_proxy_0(self_val: VALUE) -> VALUE {
    let mid = rb_frame_this_func();
    if let Some(spec) = lookup_proxy_spec(self_val, mid) {
        return rb_funcallv(self_val, spec.target_id, 1, &spec.attr_str);
    }
    QNIL
}

unsafe extern "C" fn rubun_am_proxy_1(self_val: VALUE, arg1: VALUE) -> VALUE {
    let mid = rb_frame_this_func();
    if let Some(spec) = lookup_proxy_spec(self_val, mid) {
        let args = [spec.attr_str, arg1];
        return rb_funcallv(self_val, spec.target_id, 2, args.as_ptr());
    }
    QNIL
}

unsafe extern "C" fn rubun_am_proxy_kw(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    let mid = rb_frame_this_func();
    if let Some(spec) = lookup_proxy_spec(self_val, mid) {
        if argc == 0 {
            return rb_funcallv(self_val, spec.target_id, 1, &spec.attr_str);
        }
        if argc == 1 && rb_keyword_given_p() != 0 {
            let args = [spec.attr_str, *argv];
            return rb_funcallv_kw(self_val, spec.target_id, 2, args.as_ptr(), RB_PASS_KEYWORDS);
        }
        rb_error_arity(argc, 0, 0);
    }
    QNIL
}

unsafe extern "C" fn rubun_am_proxy_var(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    let mid = rb_frame_this_func();
    if let Some(spec) = lookup_proxy_spec(self_val, mid) {
        let kw_splat = rb_pass_called_keywords();
        let n = argc as usize;
        if rb_block_given_p() == 0 {
            if n <= 7 {
                let mut buf = [QNIL; 8];
                buf[0] = spec.attr_str;
                for i in 0..n {
                    buf[1 + i] = *argv.add(i);
                }
                return rb_funcallv_kw(
                    self_val,
                    spec.target_id,
                    argc + 1,
                    buf.as_ptr(),
                    kw_splat,
                );
            }
            let mut buf = Vec::with_capacity(n + 1);
            buf.push(spec.attr_str);
            for i in 0..n {
                buf.push(*argv.add(i));
            }
            return rb_funcallv_kw(
                self_val,
                spec.target_id,
                argc + 1,
                buf.as_ptr(),
                kw_splat,
            );
        }
        // Block given: dispatch through public `__send__` so private proxy targets work too.
        let mut buf = Vec::with_capacity(n + 2);
        buf.push(id2sym(spec.target_id));
        buf.push(spec.attr_str);
        for i in 0..n {
            buf.push(*argv.add(i));
        }
        return rb_funcall_passing_block_kw(
            self_val,
            id___send___m,
            argc + 2,
            buf.as_ptr(),
            kw_splat,
        );
    }
    QNIL
}

unsafe extern "C" fn rubun_missing_attr_block_cb(
    yielded_arg: VALUE,
    data: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    let bt = rb_funcallv(data, id_caller_m, 0, ptr::null());
    let args = [yielded_arg, bt];
    rb_funcallv(data, id_missing_attribute, 2, args.as_ptr())
}

unsafe extern "C" fn rubun_ar_attr_read(self_val: VALUE) -> VALUE {
    let mid = rb_frame_this_func();
    if let Some(attr_str) = lookup_rw_attr(&READ_UNIQUE, &READ_BY_CLS, self_val, mid) {
        if has_stock_ar_read_attribute(self_val) {
            let v = rubun_try_fast_ar_read_attr(self_val, attr_str);
            if v != QUNDEF {
                return v;
            }
        }
        return rb_block_call(
            self_val,
            id__read_attribute,
            1,
            &attr_str,
            rubun_missing_attr_block_cb,
            self_val,
        );
    }
    QNIL
}

unsafe extern "C" fn rubun_ar_attr_write(self_val: VALUE, val: VALUE) -> VALUE {
    let mid = rb_frame_this_func();
    if let Some(attr_str) = lookup_rw_attr(&WRITE_UNIQUE, &WRITE_BY_CLS, self_val, mid) {
        let args = [attr_str, val];
        return rb_funcallv(self_val, id__write_attribute, 2, args.as_ptr());
    }
    QNIL
}

#[inline]
unsafe fn classify_proxy_parameters(params: VALUE) -> Option<ProxyKind> {
    // In ActiveModel::AttributeMethods:
    //   parameters: false -> `def #{name}()` (0 args)
    //   parameters: nil   -> `def #{name}()` (0 args; AttributeMethodPattern converts nil to "...")
    if params == QFALSE || nil_p(params) {
        return Some(ProxyKind::Arity0);
    }
    if !exact_str_p(params) {
        return None;
    }
    let b = std::slice::from_raw_parts(rstring_ptr(params) as *const u8, rstring_len(params) as usize);
    match b {
        b"" => Some(ProxyKind::Arity0),
        b"value" => Some(ProxyKind::Arity1),
        b"**options" => Some(ProxyKind::KwOnly),
        b"..." | b"*args" | b"*args, &block" | b"*args, **kwargs, &block" => Some(ProxyKind::VarArgs),
        _ => None,
    }
}

unsafe extern "C" fn rubun_define_proxy_call(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    // Signature: define_proxy_call(code_generator, name, proxy_target, parameters, *call_args, namespace:, as: name)
    if argc == 6
        && rb_keyword_given_p() != 0
        && !nil_p(c_ASCodeGenerator)
        && rb_type_p(self_val, RUBY_T_CLASS)
        && rubun_is_permanent_class(self_val)
    {
        let cg = *argv;
        let name = *argv.add(1);
        let proxy_target = *argv.add(2);
        let parameters = *argv.add(3);
        let arg0 = *argv.add(4);
        let kw = *argv.add(5);
        if !special_const_p(cg)
            && rbasic_class(cg) == c_ASCodeGenerator
            && exact_str_p(arg0)
            && exact_hash_p(kw)
        {
            let target_mod = rb_attr_get(cg, id_ivar_cg_owner);
            if rb_type_p(target_mod, RUBY_T_MODULE) {
                let as_raw = rb_hash_lookup2(kw, sym_as_kw, QUNDEF);
                let ns_raw = rb_hash_lookup2(kw, sym_namespace_kw, QUNDEF);
                let pub_val = if as_raw != QUNDEF && !nil_p(as_raw) { as_raw } else { name };
                if let (Some(pub_mid), Some(target_id), Some(kind), Some(ns_id)) = (
                    str_or_sym_to_id(pub_val),
                    str_or_sym_to_id(proxy_target),
                    classify_proxy_parameters(parameters),
                    if ns_raw != QUNDEF {
                        proxy_namespace_id(ns_raw, proxy_target)
                    } else {
                        None
                    },
                ) {
                    let attr_str = intern_pinned_utf8(arg0);
                    let spec = ProxySpec { target_id, attr_str };
                    rubun_gc_pin_class(self_val);
                    enqueue_pending_def(
                        cg,
                        ns_id,
                        pub_mid,
                        PendingDef::Proxy {
                            cls: self_val,
                            pub_mid,
                            spec,
                            kind,
                        },
                    );
                    return id2sym(pub_mid);
                }
            }
        }
    }
    if argc >= 1 && !nil_p(c_ASCodeGenerator) {
        sync_pending_namespaces_to_ruby(*argv);
    }
    rb_funcallv_kw(
        self_val,
        id_orig_define_proxy_call,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_define_method_attribute(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    // Signature: define_method_attribute(canonical_name, owner:, as: canonical_name)
    if argc == 2
        && rb_keyword_given_p() != 0
        && !nil_p(c_ASCodeGenerator)
        && rb_type_p(self_val, RUBY_T_CLASS)
        && rubun_is_permanent_class(self_val)
    {
        let canonical_name = *argv;
        let kw = *argv.add(1);
        if exact_str_p(canonical_name) && exact_hash_p(kw) {
            let cg = rb_hash_lookup2(kw, sym_owner_kw, QUNDEF);
            if cg != QUNDEF && !special_const_p(cg) && rbasic_class(cg) == c_ASCodeGenerator {
                let target_mod = rb_attr_get(cg, id_ivar_cg_owner);
                if rb_type_p(target_mod, RUBY_T_MODULE) {
                    let as_raw = rb_hash_lookup2(kw, sym_as_kw, QUNDEF);
                    let pub_val = if as_raw != QUNDEF && !nil_p(as_raw) {
                        as_raw
                    } else {
                        canonical_name
                    };
                    if let Some(pub_mid) = str_or_sym_to_id(pub_val) {
                        let attr_str = intern_pinned_utf8(canonical_name);
                        rubun_gc_pin_class(self_val);
                        enqueue_pending_def(
                            cg,
                            id_ns_active_record,
                            pub_mid,
                            PendingDef::Read {
                                cls: self_val,
                                pub_mid,
                                attr_str,
                            },
                        );
                        return id2sym(pub_mid);
                    }
                }
            }
        }
    }
    if argc == 2 && rb_keyword_given_p() != 0 && !nil_p(c_ASCodeGenerator) {
        let kw = *argv.add(1);
        if exact_hash_p(kw) {
            let cg = rb_hash_lookup2(kw, sym_owner_kw, QUNDEF);
            if cg != QUNDEF {
                sync_pending_namespaces_to_ruby(cg);
            }
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_define_method_attr,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

#[inline(always)]
unsafe fn define_method_attribute_eq_impl(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
    orig_id: ID,
    ns_id: ID,
) -> VALUE {
    // Signature: define_method_attribute=(canonical_name, owner:, as: canonical_name)
    if argc == 2
        && rb_keyword_given_p() != 0
        && !nil_p(c_ASCodeGenerator)
        && rb_type_p(self_val, RUBY_T_CLASS)
        && rubun_is_permanent_class(self_val)
    {
        let canonical_name = *argv;
        let kw = *argv.add(1);
        if exact_str_p(canonical_name) && exact_hash_p(kw) {
            let cg = rb_hash_lookup2(kw, sym_owner_kw, QUNDEF);
            if cg != QUNDEF && !special_const_p(cg) && rbasic_class(cg) == c_ASCodeGenerator {
                let target_mod = rb_attr_get(cg, id_ivar_cg_owner);
                if rb_type_p(target_mod, RUBY_T_MODULE) {
                    let as_raw = rb_hash_lookup2(kw, sym_as_kw, QUNDEF);
                    let pub_val = if as_raw != QUNDEF && !nil_p(as_raw) {
                        as_raw
                    } else {
                        canonical_name
                    };
                    let base_s = if symbol_p(pub_val) {
                        rb_sym2str(pub_val)
                    } else if exact_str_p(pub_val) {
                        pub_val
                    } else {
                        QNIL
                    };
                    if exact_str_p(base_s) {
                        let blen = rstring_len(base_s) as usize;
                        let bslice = std::slice::from_raw_parts(rstring_ptr(base_s) as *const u8, blen);
                        if !bslice.contains(&0) {
                            let mut name_buf = Vec::with_capacity(blen + 1);
                            name_buf.extend_from_slice(bslice);
                            name_buf.push(b'=');
                            let pub_mid = rb_intern2(
                                name_buf.as_ptr() as *const c_char,
                                name_buf.len() as c_long,
                            );
                            let attr_str = intern_pinned_utf8(canonical_name);
                            rubun_gc_pin_class(self_val);
                            enqueue_pending_def(
                                cg,
                                ns_id,
                                pub_mid,
                                PendingDef::Write {
                                    cls: self_val,
                                    pub_mid,
                                    attr_str,
                                },
                            );
                            return id2sym(pub_mid);
                        }
                    }
                }
            }
        }
    }
    if argc == 2 && rb_keyword_given_p() != 0 && !nil_p(c_ASCodeGenerator) {
        let kw = *argv.add(1);
        if exact_hash_p(kw) {
            let cg = rb_hash_lookup2(kw, sym_owner_kw, QUNDEF);
            if cg != QUNDEF {
                sync_pending_namespaces_to_ruby(cg);
            }
        }
    }
    rb_funcallv_kw(
        self_val,
        orig_id,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_define_method_attribute_eq(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    define_method_attribute_eq_impl(
        argc,
        argv,
        self_val,
        id_orig_define_method_attr_eq,
        id_ns_active_record,
    )
}

unsafe extern "C" fn rubun_am_define_method_attribute_eq(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    define_method_attribute_eq_impl(
        argc,
        argv,
        self_val,
        id_orig_am_define_method_attr_eq,
        id_ns_active_model,
    )
}

unsafe fn install_fast_am_codegen() {
    static mut DONE_CG: bool = false;
    static mut DONE_AM: bool = false;
    static mut DONE_AM_WRITE: bool = false;
    static mut DONE_AR_READ: bool = false;
    static mut DONE_AR_WRITE: bool = false;
    if rubun_is_yjit_enabled() || fast_skipped("am_codegen") {
        return;
    }
    if nil_p(c_ASCodeGenerator) {
        let id_as = rb_intern(c"ActiveSupport".as_ptr());
        if const_ready(rb_cObject, id_as) {
            let m_as = rb_const_get_at(rb_cObject, id_as);
            let id_cg = rb_intern(c"CodeGenerator".as_ptr());
            if rb_type_p(m_as, RUBY_T_MODULE) && const_ready(m_as, id_cg) {
                let c_cg = rb_const_get_at(m_as, id_cg);
                let id_exec = rb_intern(c"execute".as_ptr());
                if rb_type_p(c_cg, RUBY_T_CLASS) && rb_method_boundp(c_cg, id_exec, 0) != 0 {
                    c_ASCodeGenerator = c_cg;
                    rubun_pin_static(ptr::addr_of_mut!(c_ASCodeGenerator));
                    id_ivar_cg_owner = rb_intern(c"@owner".as_ptr());
                    id_ivar_cg_namespaces = rb_intern(c"@namespaces".as_ptr());
                    id_ivar_cg_sources = rb_intern(c"@sources".as_ptr());
                    id_ivar_cg_path = rb_intern(c"@path".as_ptr());
                    id_ivar_cg_line = rb_intern(c"@line".as_ptr());
                    id_ivar_rubun_cg_id = rb_intern(c"@_rubun_cg_id".as_ptr());
                    id_orig_cg_execute = rb_intern(c"_rubun_orig_cg_execute".as_ptr());
                    id__read_attribute = rb_intern(c"_read_attribute".as_ptr());
                    id__write_attribute = rb_intern(c"_write_attribute".as_ptr());
                    id_missing_attribute = rb_intern(c"missing_attribute".as_ptr());
                    id_caller_m = rb_intern(c"caller".as_ptr());
                    id_instance_method_m = rb_intern(c"instance_method".as_ptr());
                    id_owner_m = rb_intern(c"owner".as_ptr());
                    id___send___m = rb_intern(c"__send__".as_ptr());
                    id_keys_m = rb_intern(c"keys".as_ptr());
                    id_apply_m = rb_intern(c"apply".as_ptr());
                    id_clear_m = rb_intern(c"clear".as_ptr());
                    id_ns_active_record = rb_intern(c"active_record".as_ptr());
                    id_ns_active_model = rb_intern(c"active_model".as_ptr());
                    sym__read_attribute = id2sym(id__read_attribute);
                    sym_as_kw = id2sym(rb_intern(c"as".as_ptr()));
                    sym_owner_kw = id2sym(rb_intern(c"owner".as_ptr()));
                    sym_namespace_kw = id2sym(rb_intern(c"namespace".as_ptr()));
                    let prev = rubun_installing;
                    rubun_installing = 1;
                    rubun_alias_once(c_cg, id_orig_cg_execute, id_exec);
                    rb_define_method(
                        c_cg,
                        c"execute".as_ptr(),
                        rubun_cg_execute as *const c_void,
                        0,
                    );
                    rubun_installing = prev;
                    DONE_CG = true;
                }
            }
        }
    }
    if nil_p(c_ASCodeGenerator) || !DONE_CG {
        return;
    }

    if !DONE_AM || !DONE_AM_WRITE {
        let id_am = rb_intern(c"ActiveModel".as_ptr());
        if const_ready(rb_cObject, id_am) {
            let m_am = rb_const_get_at(rb_cObject, id_am);
            if rb_type_p(m_am, RUBY_T_MODULE) {
                if !DONE_AM {
                    let id_attrm = rb_intern(c"AttributeMethods".as_ptr());
                    if const_ready(m_am, id_attrm) {
                        let m_attrm = rb_const_get_at(m_am, id_attrm);
                        let id_cm = rb_intern(c"ClassMethods".as_ptr());
                        if rb_type_p(m_attrm, RUBY_T_MODULE) && const_ready(m_attrm, id_cm) {
                            let m_cm = rb_const_get_at(m_attrm, id_cm);
                            let id_dpc = rb_intern(c"define_proxy_call".as_ptr());
                            if rb_type_p(m_cm, RUBY_T_MODULE) && rb_method_boundp(m_cm, id_dpc, 0) != 0 {
                                id_orig_define_proxy_call = rb_intern(c"_rubun_orig_define_proxy_call".as_ptr());
                                let prev = rubun_installing;
                                rubun_installing = 1;
                                rubun_alias_once(m_cm, id_orig_define_proxy_call, id_dpc);
                                rb_define_private_method(
                                    m_cm,
                                    c"define_proxy_call".as_ptr(),
                                    rubun_define_proxy_call as *const c_void,
                                    -1,
                                );
                                rubun_installing = prev;
                                DONE_AM = true;
                            }
                        }
                    }
                }
                if !DONE_AM_WRITE {
                    let id_attrs = rb_intern(c"Attributes".as_ptr());
                    if const_ready(m_am, id_attrs) {
                        let m_attrs = rb_const_get_at(m_am, id_attrs);
                        let id_cm = rb_intern(c"ClassMethods".as_ptr());
                        if rb_type_p(m_attrs, RUBY_T_MODULE) && const_ready(m_attrs, id_cm) {
                            let m_cm = rb_const_get_at(m_attrs, id_cm);
                            let id_dmae = rb_intern(c"define_method_attribute=".as_ptr());
                            if rb_type_p(m_cm, RUBY_T_MODULE) && rb_method_boundp(m_cm, id_dmae, 0) != 0 {
                                id_orig_am_define_method_attr_eq =
                                    rb_intern(c"_rubun_orig_am_define_method_attribute_eq".as_ptr());
                                let prev = rubun_installing;
                                rubun_installing = 1;
                                rubun_alias_once(m_cm, id_orig_am_define_method_attr_eq, id_dmae);
                                rb_define_private_method(
                                    m_cm,
                                    c"define_method_attribute=".as_ptr(),
                                    rubun_am_define_method_attribute_eq as *const c_void,
                                    -1,
                                );
                                rubun_installing = prev;
                                DONE_AM_WRITE = true;
                            }
                        }
                    }
                }
            }
        }
    }

    if !DONE_AR_READ || !DONE_AR_WRITE {
        let id_ar = rb_intern(c"ActiveRecord".as_ptr());
        if const_ready(rb_cObject, id_ar) {
            let m_ar = rb_const_get_at(rb_cObject, id_ar);
            let id_attrm = rb_intern(c"AttributeMethods".as_ptr());
            if rb_type_p(m_ar, RUBY_T_MODULE) && const_ready(m_ar, id_attrm) {
                let m_attrm = rb_const_get_at(m_ar, id_attrm);
                if !DONE_AR_READ {
                    let id_read = rb_intern(c"Read".as_ptr());
                    if rb_type_p(m_attrm, RUBY_T_MODULE) && const_ready(m_attrm, id_read) {
                        let m_read = rb_const_get_at(m_attrm, id_read);
                        let id_cm = rb_intern(c"ClassMethods".as_ptr());
                        if rb_type_p(m_read, RUBY_T_MODULE) && const_ready(m_read, id_cm) {
                            let m_cm = rb_const_get_at(m_read, id_cm);
                            let id_dma = rb_intern(c"define_method_attribute".as_ptr());
                            if rb_type_p(m_cm, RUBY_T_MODULE) && rb_method_boundp(m_cm, id_dma, 0) != 0 {
                                m_ARAttrRead = m_read;
                                rubun_pin_static(ptr::addr_of_mut!(m_ARAttrRead));
                                id_orig_define_method_attr =
                                    rb_intern(c"_rubun_orig_define_method_attribute".as_ptr());
                                let prev = rubun_installing;
                                rubun_installing = 1;
                                rubun_alias_once(m_cm, id_orig_define_method_attr, id_dma);
                                rb_define_private_method(
                                    m_cm,
                                    c"define_method_attribute".as_ptr(),
                                    rubun_define_method_attribute as *const c_void,
                                    -1,
                                );
                                rubun_installing = prev;
                                DONE_AR_READ = true;
                            }
                        }
                    }
                }
                if !DONE_AR_WRITE {
                    let id_write = rb_intern(c"Write".as_ptr());
                    if rb_type_p(m_attrm, RUBY_T_MODULE) && const_ready(m_attrm, id_write) {
                        let m_write = rb_const_get_at(m_attrm, id_write);
                        let id_cm = rb_intern(c"ClassMethods".as_ptr());
                        if rb_type_p(m_write, RUBY_T_MODULE) && const_ready(m_write, id_cm) {
                            let m_cm = rb_const_get_at(m_write, id_cm);
                            let id_dmae = rb_intern(c"define_method_attribute=".as_ptr());
                            if rb_type_p(m_cm, RUBY_T_MODULE) && rb_method_boundp(m_cm, id_dmae, 0) != 0 {
                                id_orig_define_method_attr_eq =
                                    rb_intern(c"_rubun_orig_define_method_attribute_eq".as_ptr());
                                let prev = rubun_installing;
                                rubun_installing = 1;
                                rubun_alias_once(m_cm, id_orig_define_method_attr_eq, id_dmae);
                                rb_define_private_method(
                                    m_cm,
                                    c"define_method_attribute=".as_ptr(),
                                    rubun_define_method_attribute_eq as *const c_void,
                                    -1,
                                );
                                rubun_installing = prev;
                                DONE_AR_WRITE = true;
                            }
                        }
                    }
                }
            }
        }
    }
}

/* ============================================================================
 * 2. rubun_fswatch-guarded Dir.glob cache + Shared Sprockets::CachedEnvironment
 * ============================================================================ */

#[cfg(target_os = "linux")]
const FSWATCH_DIR_CAP: usize = 2048;
#[cfg(not(target_os = "linux"))]
const FSWATCH_DIR_CAP: usize = 400;

unsafe fn fswatch_add_one(
    w: *mut c_void,
    dir: &Path,
    seen: &mut HashSet<String>,
    max_dirs: usize,
) -> bool {
    let Some(s) = dir.to_str() else { return false };
    if seen.contains(s) {
        return true;
    }
    if seen.len() >= max_dirs {
        return false;
    }
    let Ok(cs) = CString::new(s) else { return false };
    if rubun_fswatch_add_dir(w, cs.as_ptr()) != 0 {
        return false;
    }
    seen.insert(s.to_string());
    true
}

unsafe fn fswatch_add_tree(
    w: *mut c_void,
    dir: &Path,
    seen: &mut HashSet<String>,
    max_dirs: usize,
) -> bool {
    if !fswatch_add_one(w, dir, seen, max_dirs) {
        return false;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return true };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            if !fswatch_add_tree(w, &entry.path(), seen, max_dirs) {
                return false;
            }
        }
    }
    true
}

// 2A. Dir.glob cache (kqueue/inotify + fork-safe via rubun_fswatch_poll)
static mut id_orig_dir_glob: ID = 0;
static mut sym_base_kw: VALUE = QNIL;
static mut sym_sort_kw: VALUE = QNIL;
static mut GLOB_WATCHER: *mut c_void = ptr::null_mut();
static mut GLOB_WATCHED_DIRS: Option<HashSet<String>> = None;
static mut GLOB_CACHE: Option<HashMap<(String, String, i64, bool), Vec<String>>> = None;

fn is_volatile_dir(p: &str) -> bool {
    p.starts_with("/tmp")
        || p.starts_with("/private/tmp")
        || p.starts_with("/var/folders")
        || p.starts_with("/private/var/folders")
        || p.contains("/tmp/")
        || p.ends_with("/tmp")
}

fn split_static_prefix(pattern: &str) -> (&str, bool) {
    let bytes = pattern.as_bytes();
    let mut first_meta = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(b, b'*' | b'?' | b'[' | b'{' | b'\\') {
            first_meta = i;
            break;
        }
    }
    let prefix = &pattern[..first_meta];
    let tail = &pattern[first_meta..];
    // Need recursive watch whenever wildcards can cross subdirectories (`**` or `*.../...`).
    let needs_tree = tail.contains('/') || tail.contains("**");
    let dir = if let Some(slash) = prefix.rfind('/') {
        if slash == 0 { "/" } else { &prefix[..slash] }
    } else {
        "."
    };
    (dir, needs_tree)
}

unsafe extern "C" fn rubun_dir_glob(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rb_block_given_p() == 0 && argc >= 1 && argc <= 3 && exact_str_p(*argv) {
        let kw_given = rb_keyword_given_p() != 0;
        let mut flags: i64 = 0;
        let mut base_opt: Option<String> = None;
        let mut sort_flag = true;
        let mut ok = true;

        let pos_argc = if kw_given { argc - 1 } else { argc };
        if pos_argc == 2 {
            let f = *argv.add(1);
            if fixnum_p(f) {
                flags = fix2long(f);
            } else {
                ok = false;
            }
        } else if pos_argc > 2 {
            ok = false;
        }

        if ok && kw_given {
            let kw = *argv.add((argc - 1) as usize);
            if exact_hash_p(kw) {
                let sz = rhash_size(kw);
                let mut seen = 0usize;
                let base_v = rb_hash_lookup2(kw, sym_base_kw, QUNDEF);
                if base_v != QUNDEF {
                    seen += 1;
                    if nil_p(base_v) {
                        base_opt = None;
                    } else if exact_str_p(base_v) {
                        let s = std::slice::from_raw_parts(
                            rstring_ptr(base_v) as *const u8,
                            rstring_len(base_v) as usize,
                        );
                        if let Ok(bs) = std::str::from_utf8(s) {
                            base_opt = Some(bs.to_string());
                        } else {
                            ok = false;
                        }
                    } else {
                        ok = false;
                    }
                }
                let sort_v = rb_hash_lookup2(kw, sym_sort_kw, QUNDEF);
                if sort_v != QUNDEF {
                    seen += 1;
                    sort_flag = rtest(sort_v);
                }
                if seen != sz {
                    ok = false;
                }
            } else {
                ok = false;
            }
        }

        if ok {
            let pat_bytes = std::slice::from_raw_parts(
                rstring_ptr(*argv) as *const u8,
                rstring_len(*argv) as usize,
            );
            if let Ok(pat_str) = std::str::from_utf8(pat_bytes) {
                if !pat_str.contains('{') && !pat_str.contains("..") {
                    let base_dir = match base_opt {
                        Some(b) => b,
                        None if pat_str.starts_with('/') => String::new(),
                        None => std::env::current_dir()
                            .ok()
                            .and_then(|p| p.to_str().map(|s| s.to_string()))
                            .unwrap_or_default(),
                    };
                    if (pat_str.starts_with('/') || !base_dir.is_empty())
                        && !is_volatile_dir(&base_dir)
                        && !is_volatile_dir(pat_str)
                    {
                        // Poll kernel watcher (~0.3 us): auto-invalidates on FS event OR fork!
                        if !GLOB_WATCHER.is_null() && rubun_fswatch_poll(GLOB_WATCHER) != 0 {
                            rubun_fswatch_destroy(GLOB_WATCHER);
                            GLOB_WATCHER = ptr::null_mut();
                            if let Some(ref mut d) = GLOB_WATCHED_DIRS {
                                d.clear();
                            }
                            if let Some(ref mut m) = GLOB_CACHE {
                                m.clear();
                            }
                        }
                        let key = (base_dir.clone(), pat_str.to_string(), flags, sort_flag);
                        if let Some(ref cache) = GLOB_CACHE {
                            if let Some(entries) = cache.get(&key) {
                                let out = rb_ary_new_capa(entries.len() as c_long);
                                for e in entries {
                                    let s = rb_utf8_str_new(e.as_ptr() as *const c_char, e.len() as c_long);
                                    rb_ary_push(out, s);
                                }
                                return out;
                            }
                        }
                        let res = rb_funcall_passing_block_kw(
                            self_val,
                            id_orig_dir_glob,
                            argc,
                            argv as *const VALUE,
                            rb_pass_called_keywords(),
                        );
                        if exact_ary_p(res) {
                            let (prefix, needs_tree) = split_static_prefix(pat_str);
                            let full_dir = if Path::new(prefix).is_absolute() {
                                Path::new(prefix).to_path_buf()
                            } else {
                                Path::new(&base_dir).join(prefix)
                            };
                            let full_str = full_dir.to_string_lossy();
                            if full_dir.is_dir() && !is_volatile_dir(&full_str) {
                                if GLOB_WATCHER.is_null() {
                                    GLOB_WATCHER = rubun_fswatch_create();
                                    if let Some(ref mut d) = GLOB_WATCHED_DIRS {
                                        d.clear();
                                    }
                                }
                                if !GLOB_WATCHER.is_null() {
                                    let watched = GLOB_WATCHED_DIRS
                                        .get_or_insert_with(|| HashSet::with_capacity(256));
                                    let watch_ok = if needs_tree {
                                        fswatch_add_tree(
                                            GLOB_WATCHER,
                                            &full_dir,
                                            watched,
                                            FSWATCH_DIR_CAP,
                                        )
                                    } else {
                                        fswatch_add_one(
                                            GLOB_WATCHER,
                                            &full_dir,
                                            watched,
                                            FSWATCH_DIR_CAP,
                                        )
                                    };
                                    if watch_ok {
                                        let len = rarray_len(res);
                                        let mut vec = Vec::with_capacity(len as usize);
                                        let mut all_utf8 = true;
                                        for i in 0..len {
                                            let elem = rarray_aref(res, i);
                                            if exact_str_p(elem) {
                                                let eb = std::slice::from_raw_parts(
                                                    rstring_ptr(elem) as *const u8,
                                                    rstring_len(elem) as usize,
                                                );
                                                if let Ok(es) = std::str::from_utf8(eb) {
                                                    vec.push(es.to_string());
                                                } else {
                                                    all_utf8 = false;
                                                    break;
                                                }
                                            } else {
                                                all_utf8 = false;
                                                break;
                                            }
                                        }
                                        if all_utf8 {
                                            let cache = GLOB_CACHE.get_or_insert_with(|| HashMap::with_capacity(512));
                                            if cache.len() < 4096 {
                                                cache.insert(key, vec);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        return res;
                    }
                }
            }
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_dir_glob,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe fn install_fast_dir_glob() {
    static mut DONE: bool = false;
    if DONE || rubun_is_yjit_enabled() || fast_skipped("dir_glob") {
        return;
    }
    let id_dir = rb_intern(c"Dir".as_ptr());
    if !const_ready(rb_cObject, id_dir) {
        return;
    }
    let c_dir = rb_const_get_at(rb_cObject, id_dir);
    let sc = rb_singleton_class(c_dir);
    let id_glob = rb_intern(c"glob".as_ptr());
    if rb_method_boundp(sc, id_glob, 0) == 0 {
        return;
    }
    id_orig_dir_glob = rb_intern(c"_rubun_orig_dir_glob".as_ptr());
    sym_base_kw = id2sym(rb_intern(c"base".as_ptr()));
    sym_sort_kw = id2sym(rb_intern(c"sort".as_ptr()));
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(sc, id_orig_dir_glob, id_glob);
    rb_define_method(sc, c"glob".as_ptr(), rubun_dir_glob as *const c_void, -1);
    rubun_installing = prev;
    DONE = true;
}

// 2B. Shared Sprockets::CachedEnvironment (@entries everywhere; @stats on Linux inotify)
static mut id_orig_sp_ce_init: ID = 0;
static mut id_ivar_sp_stats: ID = 0;
static mut id_ivar_sp_entries: ID = 0;
static mut id_sp_paths: ID = 0;
static mut id_sp_version: ID = 0;

static mut SP_ENV_VAL: VALUE = QNIL;
static mut SP_PATHS_SNAP: VALUE = QNIL;
static mut SP_VERSION_SNAP: VALUE = QNIL;
static mut SP_SHARED_STATS: VALUE = QNIL;
static mut SP_SHARED_ENTRIES: VALUE = QNIL;
static mut SP_WATCHER: *mut c_void = ptr::null_mut();

unsafe extern "C" fn rubun_sp_ce_init(self_val: VALUE, env: VALUE) -> VALUE {
    let r = rb_funcallv(self_val, id_orig_sp_ce_init, 1, &env);
    let paths = rb_funcallv(env, id_sp_paths, 0, ptr::null());
    let version = rb_funcallv(env, id_sp_version, 0, ptr::null());
    if !exact_ary_p(paths) {
        return r;
    }
    if !SP_WATCHER.is_null()
        && SP_ENV_VAL == env
        && rtest(rb_equal(SP_PATHS_SNAP, paths))
        && rtest(rb_equal(SP_VERSION_SNAP, version))
        && rubun_fswatch_poll(SP_WATCHER) == 0
        && !nil_p(SP_SHARED_ENTRIES)
    {
        rb_ivar_set(self_val, id_ivar_sp_entries, SP_SHARED_ENTRIES);
        // On Linux inotify watches IN_MODIFY|IN_ATTRIB|IN_CLOSE_WRITE on child files too,
        // so sharing @stats (File.stat) is exact. On macOS kqueue directory vnodes only see
        // add/remove/rename, so share @entries only on macOS.
        #[cfg(target_os = "linux")]
        if !nil_p(SP_SHARED_STATS) {
            rb_ivar_set(self_val, id_ivar_sp_stats, SP_SHARED_STATS);
        }
        return r;
    }
    if !SP_WATCHER.is_null() {
        rubun_fswatch_destroy(SP_WATCHER);
        SP_WATCHER = ptr::null_mut();
    }
    let w = rubun_fswatch_create();
    if !w.is_null() {
        let mut seen = HashSet::with_capacity(256);
        let mut all_ok = true;
        let plen = rarray_len(paths);
        for i in 0..plen {
            let p = rarray_aref(paths, i);
            if exact_str_p(p) {
                let pb = std::slice::from_raw_parts(rstring_ptr(p) as *const u8, rstring_len(p) as usize);
                if let Ok(ps) = std::str::from_utf8(pb) {
                    let path = Path::new(ps);
                    if path.is_dir() && !fswatch_add_tree(w, path, &mut seen, FSWATCH_DIR_CAP) {
                        all_ok = false;
                        break;
                    }
                } else {
                    all_ok = false;
                    break;
                }
            }
        }
        if all_ok {
            SP_WATCHER = w;
            SP_ENV_VAL = env;
            SP_PATHS_SNAP = rb_ary_dup(paths);
            SP_VERSION_SNAP = version;
            SP_SHARED_STATS = rb_ivar_get(self_val, id_ivar_sp_stats);
            SP_SHARED_ENTRIES = rb_ivar_get(self_val, id_ivar_sp_entries);
        } else {
            rubun_fswatch_destroy(w);
        }
    }
    r
}

unsafe fn install_fast_sprockets_cache() {
    static mut DONE: bool = false;
    if DONE || rubun_is_yjit_enabled() || fast_skipped("sprockets_cache") {
        return;
    }
    let id_sp = rb_intern(c"Sprockets".as_ptr());
    if !const_ready(rb_cObject, id_sp) {
        return;
    }
    let m_sp = rb_const_get_at(rb_cObject, id_sp);
    let id_ce = rb_intern(c"CachedEnvironment".as_ptr());
    if !rb_type_p(m_sp, RUBY_T_MODULE) || !const_ready(m_sp, id_ce) {
        return;
    }
    let c_ce = rb_const_get_at(m_sp, id_ce);
    let id_init = rb_intern(c"initialize".as_ptr());
    if !rb_type_p(c_ce, RUBY_T_CLASS) || rb_method_boundp(c_ce, id_init, 0) == 0 {
        return;
    }
    id_orig_sp_ce_init = rb_intern(c"_rubun_orig_sp_ce_init".as_ptr());
    id_ivar_sp_stats = rb_intern(c"@stats".as_ptr());
    id_ivar_sp_entries = rb_intern(c"@entries".as_ptr());
    id_sp_paths = rb_intern(c"paths".as_ptr());
    id_sp_version = rb_intern(c"version".as_ptr());
    rubun_pin_static(ptr::addr_of_mut!(SP_ENV_VAL));
    rubun_pin_static(ptr::addr_of_mut!(SP_PATHS_SNAP));
    rubun_pin_static(ptr::addr_of_mut!(SP_VERSION_SNAP));
    rubun_pin_static(ptr::addr_of_mut!(SP_SHARED_STATS));
    rubun_pin_static(ptr::addr_of_mut!(SP_SHARED_ENTRIES));

    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(c_ce, id_orig_sp_ce_init, id_init);
    rb_define_private_method(
        c_ce,
        c"initialize".as_ptr(),
        rubun_sp_ce_init as *const c_void,
        1,
    );
    rubun_installing = prev;
    DONE = true;
}

/* ============================================================================
 * 3. ThreadMonitor#synchronize + ScopeRegistry + _reflect_on_association
 * ============================================================================ */

static mut c_ThreadMutex: VALUE = QNIL;
static mut id_orig_tm_sync: ID = 0;
static mut id_ivar_tm_owner: ID = 0;
static mut id_ivar_tm_count: ID = 0;
static mut id_ivar_tm_mutex: ID = 0;

unsafe extern "C" fn rubun_yield_zero_cb(_: VALUE) -> VALUE {
    rb_yield_values2(0, ptr::null())
}

unsafe extern "C" fn rubun_tm_synchronize(self_val: VALUE) -> VALUE {
    static mut ivc_owner: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_count: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_mutex: RubunIvarCache = RubunIvarCache::new();
    if rb_block_given_p() != 0 {
        let cur = rb_thread_current();
        let owner = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_owner), self_val, id_ivar_tm_owner);
        let cnt_v = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_count), self_val, id_ivar_tm_count);
        let mutex = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_mutex), self_val, id_ivar_tm_mutex);
        if fixnum_p(cnt_v) && !special_const_p(mutex) && rbasic_class(mutex) == c_ThreadMutex {
            let acquired = if owner == cur {
                true
            } else if rb_mutex_trylock(mutex) == QTRUE {
                rb_ivar_set(self_val, id_ivar_tm_owner, cur);
                true
            } else {
                false
            };
            if acquired {
                let cnt = fix2long(cnt_v);
                rb_ivar_set(self_val, id_ivar_tm_count, int2fix(cnt + 1));
                let mut state: c_int = 0;
                let res = rb_protect(rubun_yield_zero_cb, QNIL, &mut state);
                let cur_cnt_v = rb_ivar_get(self_val, id_ivar_tm_count);
                let new_cnt = if fixnum_p(cur_cnt_v) { fix2long(cur_cnt_v) - 1 } else { 0 };
                rb_ivar_set(self_val, id_ivar_tm_count, int2fix(new_cnt));
                if new_cnt == 0 {
                    rb_ivar_set(self_val, id_ivar_tm_owner, QNIL);
                    rb_mutex_unlock(mutex);
                }
                if state != 0 {
                    rb_jump_tag(state);
                }
                return res;
            }
        }
    }
    rb_funcall_passing_block_kw(self_val, id_orig_tm_sync, 0, ptr::null(), RB_NO_KEYWORDS)
}

// ActiveRecord::Scoping::ScopeRegistry fastpaths
static mut id_orig_sr_value_for: ID = 0;
static mut id_orig_sr_current_scope: ID = 0;
static mut id_orig_sr_ignore_default_scope: ID = 0;
static mut id_orig_sr_global_current_scope: ID = 0;
static mut id_ivar_sr_current_scope: ID = 0;
static mut id_ivar_sr_ignore_default_scope: ID = 0;
static mut id_ivar_sr_global_current_scope: ID = 0;

unsafe extern "C" fn rubun_sr_value_for(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 2 || argc == 3) && exact_hash_p(*argv) && rhash_empty_p(*argv) {
        return QNIL;
    }
    rb_funcallv(self_val, id_orig_sr_value_for, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_sr_current_scope(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc: RubunIvarCache = RubunIvarCache::new();
    if argc == 1 || argc == 2 {
        let h = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc), self_val, id_ivar_sr_current_scope);
        if exact_hash_p(h) && rhash_empty_p(h) {
            return QNIL;
        }
    }
    rb_funcallv(self_val, id_orig_sr_current_scope, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_sr_ignore_default_scope(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc: RubunIvarCache = RubunIvarCache::new();
    if argc == 1 || argc == 2 {
        let h = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc), self_val, id_ivar_sr_ignore_default_scope);
        if exact_hash_p(h) && rhash_empty_p(h) {
            return QNIL;
        }
    }
    rb_funcallv(self_val, id_orig_sr_ignore_default_scope, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_sr_global_current_scope(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc: RubunIvarCache = RubunIvarCache::new();
    if argc == 1 || argc == 2 {
        let h = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc), self_val, id_ivar_sr_global_current_scope);
        if exact_hash_p(h) && rhash_empty_p(h) {
            return QNIL;
        }
    }
    rb_funcallv(self_val, id_orig_sr_global_current_scope, argc, argv as *const VALUE)
}

// ActiveRecord::Reflection::ClassMethods#_reflect_on_association
static mut id_orig_reflect_on_assoc: ID = 0;
static mut id__reflections_m: ID = 0;

unsafe extern "C" fn rubun_reflect_on_assoc(self_val: VALUE, assoc: VALUE) -> VALUE {
    let refs = rb_funcallv(self_val, id__reflections_m, 0, ptr::null());
    if exact_hash_p(refs) {
        if rhash_empty_p(refs) {
            return QNIL;
        }
        if symbol_p(assoc) {
            return rb_hash_lookup2(refs, assoc, QNIL);
        }
        if exact_str_p(assoc) {
            let mut s = assoc;
            let id = rb_check_id(&mut s);
            if id == 0 {
                return QNIL;
            }
            return rb_hash_lookup2(refs, id2sym(id), QNIL);
        }
    }
    rb_funcallv(self_val, id_orig_reflect_on_assoc, 1, &assoc)
}

unsafe fn install_fast_ar_core_wave11b() {
    static mut DONE_TM: bool = false;
    static mut DONE_SR: bool = false;
    static mut DONE_REF: bool = false;
    if rubun_is_yjit_enabled() {
        return;
    }

    if !DONE_TM && !fast_skipped("thread_monitor") {
        let id_as = rb_intern(c"ActiveSupport".as_ptr());
        let id_mu = rb_intern(c"Mutex".as_ptr());
        if const_ready(rb_cObject, id_as) && const_ready(rb_cObject, id_mu) {
            let m_as = rb_const_get_at(rb_cObject, id_as);
            let id_conc = rb_intern(c"Concurrency".as_ptr());
            if rb_type_p(m_as, RUBY_T_MODULE) && const_ready(m_as, id_conc) {
                let m_conc = rb_const_get_at(m_as, id_conc);
                let id_tm = rb_intern(c"ThreadMonitor".as_ptr());
                if rb_type_p(m_conc, RUBY_T_MODULE) && const_ready(m_conc, id_tm) {
                    let c_tm = rb_const_get_at(m_conc, id_tm);
                    let id_sync = rb_intern(c"synchronize".as_ptr());
                    if rb_type_p(c_tm, RUBY_T_CLASS) && rb_method_boundp(c_tm, id_sync, 0) != 0 {
                        c_ThreadMutex = rb_const_get_at(rb_cObject, id_mu);
                        rubun_pin_static(ptr::addr_of_mut!(c_ThreadMutex));
                        id_orig_tm_sync = rb_intern(c"_rubun_orig_tm_synchronize".as_ptr());
                        id_ivar_tm_owner = rb_intern(c"@owner".as_ptr());
                        id_ivar_tm_count = rb_intern(c"@count".as_ptr());
                        id_ivar_tm_mutex = rb_intern(c"@mutex".as_ptr());
                        let prev = rubun_installing;
                        rubun_installing = 1;
                        rubun_alias_once(c_tm, id_orig_tm_sync, id_sync);
                        rb_define_method(
                            c_tm,
                            c"synchronize".as_ptr(),
                            rubun_tm_synchronize as *const c_void,
                            0,
                        );
                        rubun_installing = prev;
                        DONE_TM = true;
                    }
                }
            }
        }
    }

    let id_ar = rb_intern(c"ActiveRecord".as_ptr());
    if !const_ready(rb_cObject, id_ar) {
        return;
    }
    let m_ar = rb_const_get_at(rb_cObject, id_ar);
    if !rb_type_p(m_ar, RUBY_T_MODULE) {
        return;
    }

    if !DONE_SR && !fast_skipped("scope_registry") {
        let id_sc = rb_intern(c"Scoping".as_ptr());
        if const_ready(m_ar, id_sc) {
            let m_sc = rb_const_get_at(m_ar, id_sc);
            let id_sr = rb_intern(c"ScopeRegistry".as_ptr());
            if rb_type_p(m_sc, RUBY_T_MODULE) && const_ready(m_sc, id_sr) {
                let c_sr = rb_const_get_at(m_sc, id_sr);
                let id_vf = rb_intern(c"value_for".as_ptr());
                let id_cs = rb_intern(c"current_scope".as_ptr());
                let id_ids = rb_intern(c"ignore_default_scope".as_ptr());
                let id_gcs = rb_intern(c"global_current_scope".as_ptr());
                if rb_type_p(c_sr, RUBY_T_CLASS)
                    && rb_method_boundp(c_sr, id_vf, 0) != 0
                    && rb_method_boundp(c_sr, id_cs, 0) != 0
                    && rb_method_boundp(c_sr, id_ids, 0) != 0
                    && rb_method_boundp(c_sr, id_gcs, 0) != 0
                {
                    id_orig_sr_value_for = rb_intern(c"_rubun_orig_sr_value_for".as_ptr());
                    id_orig_sr_current_scope = rb_intern(c"_rubun_orig_sr_current_scope".as_ptr());
                    id_orig_sr_ignore_default_scope = rb_intern(c"_rubun_orig_sr_ignore_default_scope".as_ptr());
                    id_orig_sr_global_current_scope = rb_intern(c"_rubun_orig_sr_global_current_scope".as_ptr());
                    id_ivar_sr_current_scope = rb_intern(c"@current_scope".as_ptr());
                    id_ivar_sr_ignore_default_scope = rb_intern(c"@ignore_default_scope".as_ptr());
                    id_ivar_sr_global_current_scope = rb_intern(c"@global_current_scope".as_ptr());
                    let prev = rubun_installing;
                    rubun_installing = 1;
                    rubun_alias_once(c_sr, id_orig_sr_value_for, id_vf);
                    rb_define_private_method(
                        c_sr,
                        c"value_for".as_ptr(),
                        rubun_sr_value_for as *const c_void,
                        -1,
                    );
                    rubun_alias_once(c_sr, id_orig_sr_current_scope, id_cs);
                    rb_define_method(
                        c_sr,
                        c"current_scope".as_ptr(),
                        rubun_sr_current_scope as *const c_void,
                        -1,
                    );
                    rubun_alias_once(c_sr, id_orig_sr_ignore_default_scope, id_ids);
                    rb_define_method(
                        c_sr,
                        c"ignore_default_scope".as_ptr(),
                        rubun_sr_ignore_default_scope as *const c_void,
                        -1,
                    );
                    rubun_alias_once(c_sr, id_orig_sr_global_current_scope, id_gcs);
                    rb_define_method(
                        c_sr,
                        c"global_current_scope".as_ptr(),
                        rubun_sr_global_current_scope as *const c_void,
                        -1,
                    );
                    rubun_installing = prev;
                    DONE_SR = true;
                }
            }
        }
    }

    if !DONE_REF && !fast_skipped("reflect_on_assoc") {
        let id_ref = rb_intern(c"Reflection".as_ptr());
        if const_ready(m_ar, id_ref) {
            let m_ref = rb_const_get_at(m_ar, id_ref);
            let id_cm = rb_intern(c"ClassMethods".as_ptr());
            if rb_type_p(m_ref, RUBY_T_MODULE) && const_ready(m_ref, id_cm) {
                let m_cm = rb_const_get_at(m_ref, id_cm);
                let id_roa = rb_intern(c"_reflect_on_association".as_ptr());
                if rb_type_p(m_cm, RUBY_T_MODULE) && rb_method_boundp(m_cm, id_roa, 0) != 0 {
                    id_orig_reflect_on_assoc = rb_intern(c"_rubun_orig_reflect_on_assoc".as_ptr());
                    id__reflections_m = rb_intern(c"_reflections".as_ptr());
                    let prev = rubun_installing;
                    rubun_installing = 1;
                    rubun_alias_once(m_cm, id_orig_reflect_on_assoc, id_roa);
                    rb_define_method(
                        m_cm,
                        c"_reflect_on_association".as_ptr(),
                        rubun_reflect_on_assoc as *const c_void,
                        1,
                    );
                    rubun_installing = prev;
                    DONE_REF = true;
                }
            }
        }
    }
}

pub unsafe fn install() {
    if rubun_is_yjit_enabled() {
        return;
    }
    install_fast_am_codegen();
    install_fast_dir_glob();
    install_fast_sprockets_cache();
    install_fast_ar_core_wave11b();
}
