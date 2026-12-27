#![allow(non_camel_case_types, non_upper_case_globals, non_snake_case, dead_code, unused_variables, static_mut_refs)]

use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::ptr;

/* ── Global State: Watchpoints, 2-Level Per-ID Epochs, Builtin IDs ──────── */
pub const RUBUN_ID_EPOCH_CAP: usize = 16384;

pub static mut rubun_mixin_epoch: u64 = 1u64 << 32;
pub static mut rubun_id_epoch: [u32; RUBUN_ID_EPOCH_CAP] = [0; RUBUN_ID_EPOCH_CAP];
pub static mut rubun_const_epoch: u64 = 1;
pub static mut rubun_installing: c_int = 0;
pub static mut rubun_disallow_eval: c_int = 0;
pub static mut rubun_sealed_builtins: c_int = 1;
pub static mut rubun_as_blank_sealed: c_int = 0;
pub static mut rubun_caller_loc_clean: c_int = 1;
pub static mut rubun_str_ops_clean: c_int = 1;
pub static mut rubun_wave23_tz_epoch: u64 = 1;
pub static mut rubun_wave23_loc_epoch: u64 = 1;
pub static mut rubun_wave24_assoc_epoch: u64 = 1;
pub static mut rubun_struct_method_epoch: u64 = 1;
pub static mut rubun_yjit_active: bool = false;

pub static mut rubun_cHWIA: VALUE = QNIL;
pub static mut rubun_cRackHeaders: VALUE = QNIL;
pub static mut rubun_cOrderedOptions: VALUE = QNIL;
pub static mut rubun_cTimeWithZone: VALUE = QNIL;
pub static mut rubun_cSafeBuffer: VALUE = QNIL;
pub static mut rubun_cARBase: VALUE = QNIL;
pub static mut rubun_cActionViewBase: VALUE = QNIL;

pub static mut rubun_eEvalError: VALUE = QNIL;
pub static mut rubun_top_self: VALUE = QNIL;
pub static mut rubun_fstr_empty: VALUE = QNIL;
pub static mut rubun_fstr_true: VALUE = QNIL;
pub static mut rubun_fstr_false: VALUE = QNIL;

static mut rubun_gc_roots: VALUE = QNIL;
pub static mut rubun_mRT: VALUE = QNIL;
static mut rubun_inc_patcher: Option<unsafe extern "C" fn(VALUE)> = None;

/* Pre-interned common IDs */
pub static mut rubun_id_plus: ID = 0;
pub static mut rubun_id_minus: ID = 0;
pub static mut rubun_id_mul: ID = 0;
pub static mut rubun_id_div: ID = 0;
pub static mut rubun_id_mod: ID = 0;
pub static mut rubun_id_pow: ID = 0;
pub static mut rubun_id_lt: ID = 0;
pub static mut rubun_id_le: ID = 0;
pub static mut rubun_id_gt: ID = 0;
pub static mut rubun_id_ge: ID = 0;
pub static mut rubun_id_eq: ID = 0;
pub static mut rubun_id_neq: ID = 0;
pub static mut rubun_id_eqq: ID = 0;
pub static mut rubun_id_cmp: ID = 0;
pub static mut rubun_id_lshift: ID = 0;
pub static mut rubun_id_rshift: ID = 0;
pub static mut rubun_id_band: ID = 0;
pub static mut rubun_id_bor: ID = 0;
pub static mut rubun_id_bxor: ID = 0;
pub static mut rubun_id_uminus: ID = 0;
pub static mut rubun_id_uplus: ID = 0;
pub static mut rubun_id_tilde: ID = 0;
pub static mut rubun_id_aref: ID = 0;
static mut hash_identity_predicate: ID = 0;
static mut string_eql_predicate: ID = 0;
pub static mut rubun_id_aset: ID = 0;
pub static mut rubun_id_to_s: ID = 0;
pub static mut rubun_id_to_i: ID = 0;
pub static mut rubun_id_to_f: ID = 0;
pub static mut rubun_id_to_sym: ID = 0;
pub static mut rubun_id_to_a: ID = 0;
pub static mut rubun_id_to_ary: ID = 0;
pub static mut rubun_id_to_h: ID = 0;
pub static mut rubun_id_kernel_array: ID = 0;
pub static mut rubun_id_length: ID = 0;
pub static mut rubun_id_size: ID = 0;
pub static mut rubun_id_bytesize: ID = 0;
pub static mut rubun_id_empty_p: ID = 0;
pub static mut rubun_id_any_p: ID = 0;
pub static mut rubun_id_nil_p: ID = 0;
pub static mut rubun_id_zero_p: ID = 0;
pub static mut rubun_id_present_p: ID = 0;
pub static mut rubun_id_blank_p: ID = 0;
pub static mut rubun_id_include_p: ID = 0;
pub static mut rubun_id_start_with_p: ID = 0;
pub static mut rubun_id_end_with_p: ID = 0;
pub static mut rubun_id_index: ID = 0;
pub static mut rubun_id_split: ID = 0;
pub static mut rubun_id_strip: ID = 0;
pub static mut rubun_id_downcase: ID = 0;
pub static mut rubun_id_upcase: ID = 0;
pub static mut rubun_id_getbyte: ID = 0;
pub static mut rubun_id_setbyte: ID = 0;
pub static mut rubun_id_b: ID = 0;
pub static mut rubun_id_ascii_only_p: ID = 0;
pub static mut rubun_id_casecmp: ID = 0;
pub static mut rubun_id_casecmp_p: ID = 0;
pub static mut rubun_id_format_fn: ID = 0;
pub static mut rubun_id_dup: ID = 0;
pub static mut rubun_id_freeze: ID = 0;
pub static mut rubun_id_push: ID = 0;
pub static mut rubun_id_pop: ID = 0;
pub static mut rubun_id_first: ID = 0;
pub static mut rubun_id_last: ID = 0;
pub static mut rubun_id_join: ID = 0;
pub static mut rubun_id_key_p: ID = 0;
pub static mut rubun_id_fetch: ID = 0;
pub static mut rubun_id_delete: ID = 0;
pub static mut rubun_id_merge: ID = 0;
pub static mut rubun_id_keys: ID = 0;
pub static mut rubun_id_values: ID = 0;
pub static mut rubun_id_each: ID = 0;
pub static mut rubun_id_map: ID = 0;
pub static mut rubun_id_select: ID = 0;
pub static mut rubun_id_reject: ID = 0;
pub static mut rubun_id_new: ID = 0;
pub static mut rubun_id_initialize: ID = 0;
pub static mut rubun_id_call: ID = 0;
pub static mut rubun_id_match_p: ID = 0;
pub static mut rubun_id_match: ID = 0;
pub static mut rubun_id_gsub: ID = 0;
pub static mut rubun_id_sub: ID = 0;
pub static mut rubun_id_is_a_p: ID = 0;
pub static mut rubun_id_respond_to_p: ID = 0;
pub static mut rubun_id_eval: ID = 0;
pub static mut rubun_id_instance_eval: ID = 0;
pub static mut rubun_id_class_eval: ID = 0;
pub static mut rubun_id_module_eval: ID = 0;
pub static mut rubun_id_method_missing: ID = 0;
pub static mut rubun_id_format_percent: ID = 0;
pub static mut rubun_id_match_op: ID = 0;
pub static mut rubun_id_not_match_op: ID = 0;

static mut id_imeth: ID = 0;
static mut id_owner: ID = 0;
static mut id_source_location: ID = 0;
static mut id_allocate_m: ID = 0;
static mut id_visibility_private: ID = 0;
static mut id__make_lambda: ID = 0;
static mut id__fcall_disp: ID = 0;
static mut id_hash_pair_block: ID = 0;
static mut id___send__: ID = 0;
static mut id_class_m: ID = 0;
static mut id_frozen_p: ID = 0;
static mut id_presence: ID = 0;
static mut id_name: ID = 0;

#[inline(always)]
pub unsafe fn rubun_intern_bytes(s: &[u8]) -> ID {
    rb_intern2(s.as_ptr() as *const c_char, s.len() as c_long)
}

#[inline(always)]
pub fn rubun_id_epoch_bucket(id: ID) -> usize {
    (((id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 50) as usize & (RUBUN_ID_EPOCH_CAP - 1)
}

#[inline(always)]
pub unsafe fn rubun_epoch_for_id(id: ID) -> u64 {
    rubun_mixin_epoch.wrapping_add(rubun_id_epoch[rubun_id_epoch_bucket(id)] as u64)
}

#[inline(always)]
pub unsafe fn rubun_bump_id_epoch(id: ID) {
    let b = rubun_id_epoch_bucket(id);
    rubun_id_epoch[b] = rubun_id_epoch[b].wrapping_add(1);
}

/* ── Per-Class `:new` Epoch (isolates `Time.singleton_class#new` stubs from global `.new` ICs) ── */
const CLS_NEW_EPOCH_BUCKETS: usize = 4096;
static mut rubun_cls_new_epoch: [u64; CLS_NEW_EPOCH_BUCKETS] = [0; CLS_NEW_EPOCH_BUCKETS];
#[inline(always)]
fn cls_new_bucket(rk: VALUE) -> usize {
    (((rk as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15) as usize) & (CLS_NEW_EPOCH_BUCKETS - 1)
}

#[inline(always)]
pub(crate) unsafe fn rubun_epoch_for_class_new(scls: VALUE) -> u64 {
    rubun_epoch_for_id(rubun_id_new).wrapping_add(rubun_cls_new_epoch[cls_new_bucket(scls)])
}

// Ask the VM on mutation. A user-defined inherited callback need not call super.
#[cold]
unsafe fn rubun_bump_epoch_for_class_id(cls: VALUE, id: ID) {
    if id == rubun_id_new {
        let attached = rubun_shim_singleton_attached_class(cls);
        if !nil_p(attached) && rarray_len(rb_class_subclasses(attached)) == 0 {
            let bucket = cls_new_bucket(cls);
            rubun_cls_new_epoch[bucket] = rubun_cls_new_epoch[bucket].wrapping_add(1);
            return;
        }
    }
    rubun_bump_id_epoch(id);
}

/* ── GC Pinning & Deduped Permanent Class Pin Set ─────────────────────────
 *
 * CRITICAL (CRuby 4.0 Process.warmup / GC.compact):
 * Storing a VALUE in a Ruby RArray only marks elements via `rb_gc_mark_movable`,
 * so `GC.compact` STILL RELOCATES them and leaves raw `static mut VALUE` caches
 * holding stale `T_MOVED` addresses (SIGABRT in `str_duplicate` / `heap_idx_for_size`).
 * Calling `rb_gc_register_mark_object(v)` directly marks `v` via `rb_gc_mark`
 * (TRUE non-movable pin) and `rb_gc_register_address(ptr)` pins mutable static slots!
 */

static mut RUBUN_PINNED_SET: Option<std::collections::HashSet<VALUE>> = None;
static mut RUBUN_STATIC_ADDRS: Option<std::collections::HashSet<usize>> = None;
static mut RUBUN_CACHED_CLASSES: Option<std::collections::HashSet<VALUE>> = None;
static mut RUBUN_ANON_VIEW_PINNED: usize = 0;
const RUBUN_ANON_VIEW_PIN_LIMIT: usize = 512;

pub unsafe fn rubun_gc_pin(v: VALUE) {
    if special_const_p(v) || v == 0 {
        return;
    }
    let set = RUBUN_PINNED_SET.get_or_insert_with(|| std::collections::HashSet::with_capacity(4096));
    if set.insert(v) {
        rb_gc_register_mark_object(v);
    }
}

// ID slots live in the compiled Ruby extension. CRuby calls all entries with
// the GVL held, and interned IDs remain valid across garbage collections.
pub struct RubunIdPool {
    slots: *mut ID,
    names: &'static [u8],
    offsets: &'static [u32],
}
unsafe impl Sync for RubunIdPool {}

impl RubunIdPool {
    /// The extension owns one zero-initialized slot per name for its lifetime.
    /// Offsets index the concatenated bytes, including a final end offset.
    pub const unsafe fn new(slots: *mut ID, names: &'static [u8], offsets: &'static [u32]) -> Self {
        Self { slots, names, offsets }
    }

    #[inline(always)]
    pub unsafe fn get(&self, index: usize) -> ID {
        let slot = self.slots.add(index);
        if *slot == 0 {
            return self.intern(index);
        }
        *slot
    }

    #[cold]
    #[inline(never)]
    unsafe fn intern(&self, index: usize) -> ID {
        let name = &self.names[self.offsets[index] as usize..self.offsets[index + 1] as usize];
        let id = rb_intern2(name.as_ptr().cast(), name.len() as c_long);
        *self.slots.add(index) = id;
        id
    }
}

/// Literal slots are accessed with the GVL. Pin only materialized objects, so
/// a large bundle does not add its unused constants to every GC root scan.
#[inline]
pub unsafe fn rubun_string_literal(slot: *mut VALUE, bytes: &'static [u8]) -> VALUE {
    if nil_p(*slot) {
        let val = rb_enc_interned_str(bytes.as_ptr().cast(), bytes.len() as c_long, rb_utf8_encoding());
        rubun_gc_pin(val);
        *slot = val;
    }
    *slot
}

#[inline]
pub unsafe fn rubun_regexp_literal(slot: *mut VALUE, bytes: &'static [u8], flags: c_int, binary: bool) -> VALUE {
    if nil_p(*slot) {
        let ptr = bytes.as_ptr().cast();
        let len = bytes.len() as c_long;
        let val = if binary {
            rb_reg_new(ptr, len, flags)
        } else {
            rb_reg_new_str(rb_utf8_str_new(ptr, len), flags)
        };
        rb_obj_freeze(val);
        rubun_gc_pin(val);
        *slot = val;
    }
    *slot
}

pub unsafe fn rubun_pin_static(slot: *mut VALUE) {
    if slot.is_null() {
        return;
    }
    let addr = slot as usize;
    let set = RUBUN_STATIC_ADDRS.get_or_insert_with(|| std::collections::HashSet::with_capacity(256));
    if set.insert(addr) {
        rb_gc_register_address(slot);
    }
}

#[inline]
pub unsafe fn rubun_is_permanent_class(cls: VALUE) -> bool {
    if special_const_p(cls) || cls == 0 {
        return false;
    }
    if let Some(ref set) = RUBUN_CACHED_CLASSES {
        if set.contains(&cls) {
            return true;
        }
    }
    match rubun_shim_is_permanent_class(cls, rubun_cActionViewBase) {
        1 => true,
        2 => RUBUN_ANON_VIEW_PINNED < RUBUN_ANON_VIEW_PIN_LIMIT,
        _ => false,
    }
}

pub unsafe fn rubun_gc_pin_class(cls: VALUE) {
    if special_const_p(cls) || cls == 0 {
        return;
    }
    let set = RUBUN_CACHED_CLASSES.get_or_insert_with(|| std::collections::HashSet::with_capacity(4096));
    if set.insert(cls) {
        if rubun_shim_is_permanent_class(cls, rubun_cActionViewBase) == 2 {
            RUBUN_ANON_VIEW_PINNED += 1;
        }
        rubun_gc_pin(cls);
    }
}

pub unsafe fn rubun_class_was_pinned(cls: VALUE) -> bool {
    if special_const_p(cls) || cls == 0 {
        return false;
    }
    if let Some(ref set) = RUBUN_CACHED_CLASSES {
        set.contains(&cls)
    } else {
        false
    }
}

/* ── Safe Once-Only Method Alias & RT Fastpath Protection Registry ────────── */

static mut RUBUN_ALIASED_PAIRS: Option<std::collections::HashSet<(VALUE, ID)>> = None;
static mut RUBUN_RT_PROTECTED: Option<std::collections::HashSet<(VALUE, ID)>> = None;

/// Zero-heap RAII guard that preserves CRuby's frame-local `$~` / `$1` backref
/// across AOT CFUNC calls (CRuby CFUNCs share the caller's svar frame).
pub struct RubunBackrefGuard {
    saved: VALUE,
}

impl RubunBackrefGuard {
    #[inline(always)]
    pub unsafe fn save() -> Self {
        let saved = rb_backref_get();
        if !nil_p(saved) {
            // Detach caller's MatchData from svar before the callee runs any
            // regex so CRuby cannot reuse/mutate the caller's MatchData in place,
            // and so the callee starts with a fresh nil $~ just like Ruby frames.
            rb_backref_set(QNIL);
        }
        Self { saved }
    }
}

impl Drop for RubunBackrefGuard {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            rb_backref_set(self.saved);
        }
    }
}

#[inline]
pub unsafe fn rubun_rt_protect_method(target: VALUE, mid: ID) {
    if target == 0 || mid == 0 {
        return;
    }
    rubun_gc_pin(target);
    RUBUN_RT_PROTECTED
        .get_or_insert_with(|| std::collections::HashSet::with_capacity(256))
        .insert((target, mid));
}

#[inline]
pub unsafe fn rubun_rt_is_protected(target: VALUE, mid: ID) -> bool {
    if let Some(ref set) = RUBUN_RT_PROTECTED {
        set.contains(&(target, mid))
    } else {
        false
    }
}

#[inline]
pub unsafe fn rubun_orig_installed(klass: VALUE, orig_id: ID) -> bool {
    if let Some(ref set) = RUBUN_ALIASED_PAIRS {
        if set.contains(&(klass, orig_id)) {
            return true;
        }
    }
    rb_method_boundp(klass, orig_id, 0) != 0
}

static mut MOD_IMETH_UM: VALUE = QNIL;
static mut MOD_DEFMETH_UM: VALUE = QNIL;
static mut ID_ALIAS_BIND_CALL: ID = 0;
static mut ID_ALIAS_OWNER: ID = 0;
static mut ID_ALIAS_SUPER_METHOD: ID = 0;

struct AliasProtCall {
    recv: VALUE,
    mid: ID,
    argc: c_int,
    argv: [VALUE; 3],
}

unsafe extern "C" fn alias_prot_cb(arg: VALUE) -> VALUE {
    let ctx = &*(arg as *const AliasProtCall);
    rb_funcallv(ctx.recv, ctx.mid, ctx.argc, ctx.argv.as_ptr())
}

// When a module is prepended to `klass` and wraps `old_id` via `super`,
// `rb_alias(klass, new_id, old_id)` copies the prepended wrapper onto `klass`
// itself; installing a C replacement on `klass` then creates an infinite loop
// (`prepend -> super -> C wrapper -> new_id (prepend copy) -> super -> ...`).
// Unwrap past any prepended ancestors so `new_id` binds the method at or after
// `klass` in the ancestor chain.
unsafe fn rubun_alias_bypassing_prepend(klass: VALUE, new_id: ID, old_id: ID) -> bool {
    let anc = rb_mod_ancestors(klass);
    if !rb_type_p(anc, RUBY_T_ARRAY) {
        return false;
    }
    let alen = rarray_len(anc);
    if alen <= 1 || rarray_aref(anc, 0) == klass {
        return false;
    }
    let mut klass_idx: isize = -1;
    for i in 0..alen {
        if rarray_aref(anc, i) == klass {
            klass_idx = i;
            break;
        }
    }
    if klass_idx <= 0 {
        return false;
    }
    if nil_p(MOD_IMETH_UM) {
        let id_im = rb_intern(b"instance_method\0".as_ptr() as *const c_char);
        let id_dm = rb_intern(b"define_method\0".as_ptr() as *const c_char);
        ID_ALIAS_BIND_CALL = rb_intern(b"bind_call\0".as_ptr() as *const c_char);
        ID_ALIAS_OWNER = rb_intern(b"owner\0".as_ptr() as *const c_char);
        ID_ALIAS_SUPER_METHOD = rb_intern(b"super_method\0".as_ptr() as *const c_char);
        let im_sym = id2sym(id_im);
        let dm_sym = id2sym(id_dm);
        MOD_IMETH_UM = rb_funcallv(rb_cModule, id_im, 1, &im_sym);
        MOD_DEFMETH_UM = rb_funcallv(rb_cModule, id_im, 1, &dm_sym);
        rubun_gc_pin(MOD_IMETH_UM);
        rubun_gc_pin(MOD_DEFMETH_UM);
    }
    let mut state: c_int = 0;
    let get_ctx = AliasProtCall {
        recv: MOD_IMETH_UM,
        mid: ID_ALIAS_BIND_CALL,
        argc: 2,
        argv: [klass, id2sym(old_id), QNIL],
    };
    let mut um = rb_protect(alias_prot_cb, &get_ctx as *const AliasProtCall as VALUE, &mut state);
    if state != 0 {
        rb_set_errinfo(QNIL);
        return false;
    }
    let mut skipped_prepend = false;
    while !nil_p(um) {
        let owner = rb_funcallv(um, ID_ALIAS_OWNER, 0, ptr::null());
        let mut is_prepended = false;
        for i in 0..klass_idx {
            if rarray_aref(anc, i) == owner {
                is_prepended = true;
                break;
            }
        }
        if !is_prepended {
            break;
        }
        skipped_prepend = true;
        um = rb_funcallv(um, ID_ALIAS_SUPER_METHOD, 0, ptr::null());
    }
    if !skipped_prepend || nil_p(um) {
        return false;
    }
    state = 0;
    let def_ctx = AliasProtCall {
        recv: MOD_DEFMETH_UM,
        mid: ID_ALIAS_BIND_CALL,
        argc: 3,
        argv: [klass, id2sym(new_id), um],
    };
    rb_protect(alias_prot_cb, &def_ctx as *const AliasProtCall as VALUE, &mut state);
    if state != 0 {
        rb_set_errinfo(QNIL);
        return false;
    }
    true
}

#[inline]
pub unsafe fn rubun_alias_once(klass: VALUE, new_id: ID, old_id: ID) {
    rubun_gc_pin(klass);
    RUBUN_ALIASED_PAIRS
        .get_or_insert_with(std::collections::HashSet::new)
        .insert((klass, new_id));
    rubun_rt_protect_method(klass, old_id);
    if !rubun_alias_bypassing_prepend(klass, new_id, old_id) {
        rb_alias(klass, new_id, old_id);
    }
}

/* ── Fast O(1) AOT Method ID Set ────────────────────────────────────────── */
const AOT_ID_SET_CAP: usize = 131072;
static mut rubun_aot_ids: [ID; AOT_ID_SET_CAP] = [0; AOT_ID_SET_CAP];
static mut rubun_aot_ids_overflow: Option<std::collections::HashSet<ID>> = None;

pub(crate) unsafe fn rubun_aot_id_add(id: ID) {
    if id == 0 {
        return;
    }
    let mut slot = ((id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (AOT_ID_SET_CAP - 1);
    for _ in 0..64 {
        if rubun_aot_ids[slot] == id {
            return;
        }
        if rubun_aot_ids[slot] == 0 {
            rubun_aot_ids[slot] = id;
            return;
        }
        slot = (slot + 1) & (AOT_ID_SET_CAP - 1);
    }
    rubun_aot_ids_overflow
        .get_or_insert_with(std::collections::HashSet::new)
        .insert(id);
}

unsafe fn rubun_aot_id_has(id: ID) -> bool {
    if id == 0 {
        return false;
    }
    let mut slot = ((id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (AOT_ID_SET_CAP - 1);
    for _ in 0..64 {
        let cur = rubun_aot_ids[slot];
        if cur == id {
            return true;
        }
        if cur == 0 {
            return false;
        }
        slot = (slot + 1) & (AOT_ID_SET_CAP - 1);
    }
    if let Some(ref set) = rubun_aot_ids_overflow {
        set.contains(&id)
    } else {
        false
    }
}

/* ── Dedicated ActiveRecord Column Watchpoint Epoch & ID Set ──────────────
 * Kept completely separate from `rubun_aot_ids` so watching common AR column
 * names (`id`, `name`, `title`, `status`, `slug`, ...) never pollutes AOT MRO
 * tables or bumps global `rubun_id_epoch` buckets for non-AR classes.
 */
pub static mut rubun_ar_read_epoch: u64 = 1;

const AR_ID_SET_CAP: usize = 1024;
static mut rubun_ar_ids: [ID; AR_ID_SET_CAP] = [0; AR_ID_SET_CAP];
static mut rubun_ar_ids_overflow: Option<std::collections::HashSet<ID>> = None;

#[inline(always)]
pub(crate) unsafe fn rubun_bump_ar_read_epoch() {
    let next = rubun_ar_read_epoch.wrapping_add(1);
    rubun_ar_read_epoch = if (next as u32) == 0 { next.wrapping_add(1) } else { next };
}

pub(crate) unsafe fn rubun_ar_id_add(id: ID) {
    if id == 0 {
        return;
    }
    let mut slot = ((id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (AR_ID_SET_CAP - 1);
    for _ in 0..64 {
        if rubun_ar_ids[slot] == id {
            return;
        }
        if rubun_ar_ids[slot] == 0 {
            rubun_ar_ids[slot] = id;
            return;
        }
        slot = (slot + 1) & (AR_ID_SET_CAP - 1);
    }
    rubun_ar_ids_overflow
        .get_or_insert_with(std::collections::HashSet::new)
        .insert(id);
}

unsafe fn rubun_ar_id_has(id: ID) -> bool {
    if id == 0 {
        return false;
    }
    let mut slot = ((id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (AR_ID_SET_CAP - 1);
    for _ in 0..64 {
        let cur = rubun_ar_ids[slot];
        if cur == id {
            return true;
        }
        if cur == 0 {
            return false;
        }
        slot = (slot + 1) & (AR_ID_SET_CAP - 1);
    }
    if let Some(ref set) = rubun_ar_ids_overflow {
        set.contains(&id)
    } else {
        false
    }
}

/* ── Dedicated Runtime Guard Watchpoint Epoch & ID Set (Wave 28) ──────────
 * Kept completely separate from `rubun_aot_ids` so guarding Rails runtime
 * fastpaths (`url_options`, `option_value_selected?`, `log`, `level`, `step`,
 * `controller`, `routes`, `logger`, ...) NEVER pollutes AOT MRO tables or
 * triggers `rubun_resolve_aot_mro` on unrelated AOT callsites.
 */
pub static mut rubun_rt_guard_epoch: u64 = 1;

const GUARD_ID_SET_CAP: usize = 256;
static mut rubun_guard_ids: [ID; GUARD_ID_SET_CAP] = [0; GUARD_ID_SET_CAP];
static mut rubun_guard_ids_overflow: Option<std::collections::HashSet<ID>> = None;

#[inline(always)]
pub(crate) unsafe fn rubun_bump_rt_guard_epoch() {
    let next = rubun_rt_guard_epoch.wrapping_add(1);
    rubun_rt_guard_epoch = if next == 0 { 1 } else { next };
}

pub(crate) unsafe fn rubun_guard_id_add(id: ID) {
    if id == 0 {
        return;
    }
    let mut slot =
        ((id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (GUARD_ID_SET_CAP - 1);
    for _ in 0..32 {
        if rubun_guard_ids[slot] == id {
            return;
        }
        if rubun_guard_ids[slot] == 0 {
            rubun_guard_ids[slot] = id;
            return;
        }
        slot = (slot + 1) & (GUARD_ID_SET_CAP - 1);
    }
    rubun_guard_ids_overflow
        .get_or_insert_with(std::collections::HashSet::new)
        .insert(id);
}

#[inline]
unsafe fn rubun_guard_id_has(id: ID) -> bool {
    if id == 0 {
        return false;
    }
    let mut slot =
        ((id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (GUARD_ID_SET_CAP - 1);
    for _ in 0..32 {
        let cur = rubun_guard_ids[slot];
        if cur == id {
            return true;
        }
        if cur == 0 {
            return false;
        }
        slot = (slot + 1) & (GUARD_ID_SET_CAP - 1);
    }
    if let Some(ref set) = rubun_guard_ids_overflow {
        set.contains(&id)
    } else {
        false
    }
}

/* ── Open-Addressed AOT Method Table & 16384-Entry MRO Cache ────────────── */

#[derive(Clone, Copy)]
#[repr(C)]
pub struct MtEntry {
    pub klass: VALUE,
    pub id: ID,
    pub fast_fn: *mut c_void,
    pub ivar_id: ID,
    pub ov_ptr: *mut u8,
    pub fast_arity: i8,
    pub visibility: u8, // 0=public, 1=private, 2=protected
    pub dual_entry: u8,
    pub overridden: u8,
}

const MT_INIT_CAP: usize = 65536;
static mut mt_table: *mut MtEntry = ptr::null_mut();
static mut mt_cap: usize = 0;
static mut mt_len: usize = 0;
static mut MT_IDS_BY_KLASS: Option<std::collections::HashMap<VALUE, Vec<ID>>> = None;

unsafe fn mt_ensure_init() {
    if mt_table.is_null() {
        mt_cap = MT_INIT_CAP;
        mt_table = libc::calloc(mt_cap, std::mem::size_of::<MtEntry>()) as *mut MtEntry;
    }
}

#[inline(always)]
fn mt_hash(klass: VALUE, id: ID) -> usize {
    let h = ((klass as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (id as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    (h ^ (h >> 30)) as usize
}

unsafe fn mt_grow() {
    let old_cap = mt_cap;
    let old = mt_table;
    mt_cap = old_cap * 2;
    mt_table = libc::calloc(mt_cap, std::mem::size_of::<MtEntry>()) as *mut MtEntry;
    let mask = mt_cap - 1;
    for i in 0..old_cap {
        let e = *old.add(i);
        if e.klass != 0 && e.overridden == 0 {
            let mut idx = mt_hash(e.klass, e.id) & mask;
            while (*mt_table.add(idx)).klass != 0 {
                idx = (idx + 1) & mask;
            }
            *mt_table.add(idx) = e;
        }
    }
    // Resolved MRO entries point into the old allocation.
    rubun_mixin_epoch = rubun_mixin_epoch.wrapping_add(1u64 << 32);
    libc::free(old as *mut c_void);
}

pub unsafe fn rubun_mt_put_ex(
    klass: VALUE,
    id: ID,
    fast_fn: *mut c_void,
    fast_arity: i8,
    ivar_id: ID,
    visibility: u8,
    ov_ptr: *mut u8,
    dual_entry: u8,
) {
    mt_ensure_init();
    if mt_len * 2 >= mt_cap {
        mt_grow();
    }
    rubun_aot_id_add(id);
    rubun_gc_pin_class(klass);
    let mask = mt_cap - 1;
    let mut idx = mt_hash(klass, id) & mask;
    loop {
        let e = &mut *mt_table.add(idx);
        if e.klass == 0 {
            *e = MtEntry {
                klass,
                id,
                fast_fn,
                ivar_id,
                ov_ptr,
                fast_arity,
                visibility,
                dual_entry,
                overridden: 0,
            };
            mt_len += 1;
            MT_IDS_BY_KLASS
                .get_or_insert_with(|| std::collections::HashMap::with_capacity(2048))
                .entry(klass)
                .or_default()
                .push(id);
            return;
        }
        if e.klass == klass && e.id == id {
            e.fast_fn = fast_fn;
            e.ivar_id = ivar_id;
            e.ov_ptr = ov_ptr;
            e.fast_arity = fast_arity;
            e.visibility = visibility;
            e.dual_entry = dual_entry;
            e.overridden = 0;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

pub unsafe fn rubun_mt_put(
    klass: VALUE,
    id: ID,
    fast_fn: *mut c_void,
    fast_arity: i8,
    visibility: u8,
    ov_ptr: *mut u8,
) {
    rubun_mt_put_ex(klass, id, fast_fn, fast_arity, 0, visibility, ov_ptr, 0);
}

pub unsafe fn rubun_mt_lookup(klass: VALUE, id: ID) -> *mut MtEntry {
    if mt_table.is_null() {
        return ptr::null_mut();
    }
    let mask = mt_cap - 1;
    let mut idx = mt_hash(klass, id) & mask;
    loop {
        let e = mt_table.add(idx);
        if (*e).klass == 0 {
            return ptr::null_mut();
        }
        if (*e).klass == klass && (*e).id == id {
            return if (*e).overridden != 0 { ptr::null_mut() } else { e };
        }
        idx = (idx + 1) & mask;
    }
}

pub unsafe fn rubun_mt_invalidate(klass: VALUE, id: ID) {
    if mt_table.is_null() {
        return;
    }
    let mask = mt_cap - 1;
    let mut idx = mt_hash(klass, id) & mask;
    loop {
        let e = &mut *mt_table.add(idx);
        if e.klass == 0 {
            return;
        }
        if e.klass == klass && e.id == id {
            if !e.ov_ptr.is_null() {
                *e.ov_ptr = 1;
            }
            e.fast_fn = ptr::null_mut();
            e.overridden = 1;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

pub unsafe fn rubun_mt_invalidate_prepended(klass: VALUE, argc: c_int, argv: *const VALUE) {
    if mt_table.is_null() {
        return;
    }
    let Some(ref by_klass) = MT_IDS_BY_KLASS else {
        return;
    };
    let Some(ids) = by_klass.get(&klass) else {
        return;
    };
    for &id in ids.iter() {
        let e_ptr = rubun_mt_lookup(klass, id);
        if e_ptr.is_null() {
            continue;
        }
        let e = &mut *e_ptr;
        if e.overridden == 0 {
            let mut shadowed = argc <= 0;
            let mut j = 0;
            while !shadowed && j < argc {
                let m = *argv.offset(j as isize);
                if rb_type_p(m, RUBY_T_MODULE) && rb_method_boundp(m, id, 0) != 0 {
                    shadowed = true;
                }
                j += 1;
            }
            if shadowed {
                if !e.ov_ptr.is_null() {
                    *e.ov_ptr = 1;
                }
                e.fast_fn = ptr::null_mut();
                e.overridden = 1;
                rubun_bump_id_epoch(id);
            }
        }
    }
}

/* Global 16384-Entry MRO Cache */
#[derive(Clone, Copy)]
#[repr(C)]
struct MroCacheEntry {
    klass: VALUE,
    id: ID,
    epoch: u64,
    entry: *mut MtEntry,
}

const MRO_CACHE_CAP: usize = 32768;
static mut rubun_mro_cache: [MroCacheEntry; MRO_CACHE_CAP] = [MroCacheEntry {
    klass: 0,
    id: 0,
    epoch: 0,
    entry: ptr::null_mut(),
}; MRO_CACHE_CAP];

#[repr(C)]
struct LookupArg {
    klass: VALUE,
    id: ID,
}

unsafe extern "C" fn lookup_imeth_cb(arg: VALUE) -> VALUE {
    let la = &*(arg as *const LookupArg);
    let sym = id2sym(la.id);
    rb_funcallv(la.klass, id_imeth, 1, &sym)
}

pub(crate) unsafe fn rubun_resolve_aot_mro(klass: VALUE, id: ID) -> *mut MtEntry {
    if !rubun_aot_id_has(id) {
        return ptr::null_mut();
    }
    let mut ep = rubun_epoch_for_id(id);
    if id == rubun_id_new {
        ep = ep.wrapping_add(rubun_cls_new_epoch[cls_new_bucket(klass)]);
    }
    let slot = mt_hash(klass, id) & (MRO_CACHE_CAP - 1);
    let cached = rubun_mro_cache[slot];
    if cached.klass == klass && cached.id == id && cached.epoch == ep {
        return cached.entry;
    }
    // Decorated instances often have a fresh singleton class per object.
    // Method#owner reflection cannot be amortized there. Let the VM dispatch.
    if !rubun_is_permanent_class(klass) {
        return ptr::null_mut();
    }

    let mut result: *mut MtEntry = ptr::null_mut();
    if rb_method_boundp(klass, id, 0) != 0 {
        let mut state: c_int = 0;
        let la = LookupArg { klass, id };
        let um = rb_protect(lookup_imeth_cb, &la as *const LookupArg as VALUE, &mut state);
        if state != 0 || nil_p(um) {
            rb_set_errinfo(QNIL);
        } else {
            let owner = rb_funcallv(um, id_owner, 0, ptr::null());
            let e = rubun_mt_lookup(owner, id);
            if !e.is_null() && (*e).overridden == 0 {
                if (*e).dual_entry != 0 || (*e).fast_arity == -2 || (*e).fast_arity == -3 {
                    result = e;
                } else {
                    let loc = crate::patch_rt::rubun_raw_source_location(um);
                    if nil_p(loc) {
                        result = e;
                    }
                }
            }
        }
    }

    rubun_gc_pin_class(klass);
    rubun_mro_cache[slot] = MroCacheEntry { klass, id, epoch: ep, entry: result };
    result
}

/* Predicate cache for Class#new / Class#allocate AOT elision */
#[derive(Clone, Copy)]
struct PredCacheEntry {
    klass: VALUE,
    epoch: u64,
    is_custom: u8,
}

const PRED_CACHE_CAP: usize = 4096;
static mut new_m_cache: [PredCacheEntry; PRED_CACHE_CAP] = [PredCacheEntry {
    klass: 0,
    epoch: 0,
    is_custom: 0,
}; PRED_CACHE_CAP];
static mut alloc_m_cache: [PredCacheEntry; PRED_CACHE_CAP] = [PredCacheEntry {
    klass: 0,
    epoch: 0,
    is_custom: 0,
}; PRED_CACHE_CAP];

unsafe fn rubun_pred_is_custom(table: *mut PredCacheEntry, rk: VALUE, mid: ID, std_owner: VALUE) -> bool {
    let mut ep = rubun_epoch_for_id(mid);
    if mid == rubun_id_new {
        ep = ep.wrapping_add(rubun_cls_new_epoch[cls_new_bucket(rk)]);
    }
    let slot = (((rk as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15) as usize) & (PRED_CACHE_CAP - 1);
    let ce = &mut *table.add(slot);
    if ce.klass == rk && ce.epoch == ep {
        return ce.is_custom != 0;
    }
    let mut custom = true;
    let mut state: c_int = 0;
    let la = LookupArg { klass: rk, id: mid };
    let um = rb_protect(lookup_imeth_cb, &la as *const LookupArg as VALUE, &mut state);
    if state != 0 || nil_p(um) {
        rb_set_errinfo(QNIL);
    } else {
        let owner = rb_funcallv(um, id_owner, 0, ptr::null());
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

unsafe fn rubun_resolve_aot_new(klass: VALUE, argc: c_int) -> *mut MtEntry {
    if !rb_type_p(klass, RUBY_T_CLASS) || argc < 0 || argc > 4 {
        return ptr::null_mut();
    }
    let scls = rb_singleton_class(klass);
    if rubun_pred_is_custom(new_m_cache.as_mut_ptr(), scls, rubun_id_new, rb_cClass) {
        return ptr::null_mut();
    }
    if rubun_pred_is_custom(alloc_m_cache.as_mut_ptr(), scls, id_allocate_m, rb_cClass) {
        return ptr::null_mut();
    }
    let ie = rubun_resolve_aot_mro(klass, rubun_id_initialize);
    if !ie.is_null() && (*ie).fast_arity as c_int == argc && !(*ie).fast_fn.is_null() {
        return ie;
    }
    ptr::null_mut()
}

/* ── 2-Entry Object-Shape Inline @ivar Cache (1.2ns vs 15ns rb_ivar_get!) ─ */

#[derive(Clone, Copy)]
#[repr(C)]
pub struct RubunIvarCache {
    pub sid1: u32,
    pub idx1: i32, // >=0: robject_fields(obj)[idx], -1: known undefined (QNIL), -2: empty
    pub sid2: u32,
    pub idx2: i32,
}

impl RubunIvarCache {
    pub const fn new() -> Self {
        Self { sid1: 0, idx1: 0, sid2: 0, idx2: 0 }
    }
}

#[repr(C)]
struct IvarProbe {
    obj: VALUE,
    sid: u32,
    target: ID,
    fields: *mut VALUE,
    cur: i32,
    found: i32,
    valid: bool,
    skipped_oid: bool,
    oid_val: VALUE,
    visited_len: usize,
    visited_keys: [ID; 256],
    visited_idxs: [i32; 256],
    visited_vals: [VALUE; 256],
}

unsafe extern "C" fn rubun_ivar_probe_cb(key: ID, val: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut IvarProbe);
    // Wave 55: Skip QUNDEF holes (removed ivars); safe in-bounds because rb_ivar_foreach
    // guarantees this live ivar exists at some slot >= ctx.cur.
    let mut undef_skips = 0;
    while ctx.cur < 256 && undef_skips < 16 && *ctx.fields.offset(ctx.cur as isize) == QUNDEF {
        ctx.cur += 1;
        undef_skips += 1;
    }
    if ctx.cur >= 256 {
        ctx.valid = false;
        return ST_STOP;
    }
    let fv = *ctx.fields.offset(ctx.cur as isize);
    if fv != val {
        // Wave 55: Ruby 4.0 stores Object#object_id as a hidden SHAPE_OBJ_ID field inside
        // RObject fields[] that rb_ivar_foreach skips. Detect it without mutating shape:
        // only when fv is a Fixnum and calling rb_obj_id(obj) leaves shape_id unchanged and
        // matches fv, and no earlier ivar coincidentally held the same Fixnum value.
        if !ctx.skipped_oid && fixnum_p(fv) {
            let oid = rb_obj_id(ctx.obj);
            if rubun_obj_shape_id(ctx.obj) == ctx.sid && fv == oid {
                for j in 0..ctx.visited_len {
                    if ctx.visited_vals[j] == oid {
                        ctx.valid = false;
                        return ST_STOP;
                    }
                }
                ctx.skipped_oid = true;
                ctx.oid_val = oid;
                ctx.cur += 1;
                let mut post_skips = 0;
                while ctx.cur < 256 && post_skips < 16 && *ctx.fields.offset(ctx.cur as isize) == QUNDEF {
                    ctx.cur += 1;
                    post_skips += 1;
                }
                if ctx.cur >= 256 || *ctx.fields.offset(ctx.cur as isize) != val {
                    ctx.valid = false;
                    return ST_STOP;
                }
            } else {
                ctx.valid = false;
                return ST_STOP;
            }
        } else {
            ctx.valid = false;
            return ST_STOP;
        }
    }
    if ctx.visited_len < 256 {
        let vi = ctx.visited_len;
        ctx.visited_keys[vi] = key;
        ctx.visited_idxs[vi] = ctx.cur;
        ctx.visited_vals[vi] = val;
        ctx.visited_len = vi + 1;
    }
    if key == ctx.target {
        ctx.found = ctx.cur;
    }
    ctx.cur += 1;
    ST_CONTINUE
}

#[inline(always)]
unsafe fn rubun_ivar_cache_put(ic: *mut RubunIvarCache, sid: u32, idx: i32) {
    if (*ic).sid1 != sid && (*ic).sid1 != 0 {
        (*ic).sid2 = (*ic).sid1;
        (*ic).idx2 = (*ic).idx1;
    }
    (*ic).sid1 = sid;
    (*ic).idx1 = idx;
}

const SHAPE_CACHE_CAP: usize = 32768;
#[derive(Clone, Copy)]
struct ShapeCacheEntry {
    sid: u32,
    ivar_id: ID,
    idx: i32,
}
// Wave 55: Zero-initialized so this 512 KB table resides in .bss (sid == 0 never matches).
static mut shape_ivar_cache: [ShapeCacheEntry; SHAPE_CACHE_CAP] = [ShapeCacheEntry {
    sid: 0,
    ivar_id: 0,
    idx: 0,
}; SHAPE_CACHE_CAP];

#[inline(always)]
fn shape_cache_slot(sid: u32, ivar_id: ID) -> usize {
    (((sid as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
        ^ ((ivar_id as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9))) as usize
        & (SHAPE_CACHE_CAP - 1)
}

unsafe fn rubun_ivar_try_cache_shape(ic: *mut RubunIvarCache, obj: VALUE, ivar_id: ID) -> i32 {
    if special_const_p(obj) || !rb_type_p(obj, RUBY_T_OBJECT) {
        return -2;
    }
    let sid = rubun_obj_shape_id(obj);
    if !robject_shape_cacheable(sid) {
        return -2;
    }
    let slot = shape_cache_slot(sid, ivar_id);
    let sc = &mut shape_ivar_cache[slot];
    if sc.sid == sid && sc.ivar_id == ivar_id {
        if sc.idx >= -1 {
            rubun_ivar_cache_put(ic, sid, sc.idx);
            return sc.idx;
        }
        return -2;
    }
    let mut probe = IvarProbe {
        obj,
        sid,
        target: ivar_id,
        fields: robject_fields(obj),
        cur: 0,
        found: -1,
        valid: true,
        skipped_oid: false,
        oid_val: QUNDEF,
        visited_len: 0,
        visited_keys: [0; 256],
        visited_idxs: [0; 256],
        visited_vals: [0; 256],
    };
    rb_ivar_foreach(obj, rubun_ivar_probe_cb, &mut probe as *mut IvarProbe as VALUE);
    if !probe.valid {
        let sc = &mut shape_ivar_cache[slot];
        sc.sid = sid;
        sc.ivar_id = ivar_id;
        sc.idx = -2;
        return -2;
    }
    // Wave 55: Bulk-populate shape_ivar_cache for every ivar visited in this single walk.
    for j in 0..probe.visited_len {
        let k = probe.visited_keys[j];
        let s = shape_cache_slot(sid, k);
        let e = &mut shape_ivar_cache[s];
        e.sid = sid;
        e.ivar_id = k;
        e.idx = probe.visited_idxs[j];
    }
    let sc = &mut shape_ivar_cache[slot];
    sc.sid = sid;
    sc.ivar_id = ivar_id;
    sc.idx = probe.found;
    rubun_ivar_cache_put(ic, sid, probe.found);
    probe.found
}

#[inline(never)]
unsafe fn rubun_ivar_get_shape_slow(obj: VALUE, ivar_id: ID) -> VALUE {
    let mut tmp = RubunIvarCache::new();
    let idx = rubun_ivar_try_cache_shape(&mut tmp, obj, ivar_id);
    if idx >= 0 {
        return *robject_fields(obj).offset(idx as isize);
    }
    if idx == -1 {
        return QNIL;
    }
    rb_attr_get(obj, ivar_id)
}

/// Wave 55: O(1) shape-cached ivar read for runtime C hooks (eliminates 50+ deep
/// `rb_shape_get_iv_index` walks on large ActiveRecord models).
#[inline]
pub(crate) unsafe fn rubun_ivar_get_shape_fast(obj: VALUE, ivar_id: ID) -> VALUE {
    if !special_const_p(obj) && rb_type_p(obj, RUBY_T_OBJECT) {
        let sid = rubun_obj_shape_id(obj);
        if robject_shape_cacheable(sid) {
            let sc = &shape_ivar_cache[shape_cache_slot(sid, ivar_id)];
            if sc.sid == sid && sc.ivar_id == ivar_id {
                if sc.idx >= 0 {
                    return *robject_fields(obj).offset(sc.idx as isize);
                }
                if sc.idx == -1 {
                    return QNIL;
                }
                return rb_attr_get(obj, ivar_id);
            }
            return rubun_ivar_get_shape_slow(obj, ivar_id);
        }
    }
    rb_attr_get(obj, ivar_id)
}

pub(crate) unsafe fn rubun_ivar_probe_shape_idx(obj: VALUE, ivar_id: ID) -> i32 {
    let mut tmp = RubunIvarCache::new();
    rubun_ivar_try_cache_shape(&mut tmp, obj, ivar_id)
}

#[inline(never)]
pub unsafe fn rubun_ivar_get_slow(ic: *mut RubunIvarCache, obj: VALUE, ivar_id: ID) -> VALUE {
    let idx = rubun_ivar_try_cache_shape(ic, obj, ivar_id);
    if idx >= 0 {
        return *robject_fields(obj).offset(idx as isize);
    }
    if idx == -1 {
        return QNIL;
    }
    rb_attr_get(obj, ivar_id)
}

#[inline(never)]
pub unsafe fn rubun_ivar_set_slow(ic: *mut RubunIvarCache, obj: VALUE, ivar_id: ID, val: VALUE) -> VALUE {
    let pre_sid = if !special_const_p(obj) && rb_type_p(obj, RUBY_T_OBJECT) {
        rubun_obj_shape_id(obj)
    } else {
        0
    };
    rb_ivar_set(obj, ivar_id, val);
    if pre_sid != 0 && rubun_obj_shape_id(obj) == pre_sid {
        rubun_ivar_try_cache_shape(ic, obj, ivar_id);
    }
    val
}

#[inline(never)]
pub unsafe fn rubun_ivar_defined_slow(ic: *mut RubunIvarCache, obj: VALUE, ivar_id: ID) -> VALUE {
    let idx = rubun_ivar_try_cache_shape(ic, obj, ivar_id);
    if idx >= 0 {
        return QTRUE;
    }
    if idx == -1 {
        return QFALSE;
    }
    rb_ivar_defined(obj, ivar_id)
}

#[inline(never)]
unsafe fn rubun_ivar_get_mono_slow(
    sid_slot: *mut u32,
    idx_slot: *mut i32,
    obj: VALUE,
    ivar_id: ID,
) -> VALUE {
    let mut tmp = RubunIvarCache::new();
    let idx = rubun_ivar_try_cache_shape(&mut tmp, obj, ivar_id);
    if idx >= -1 {
        *sid_slot = tmp.sid1;
        *idx_slot = idx;
        return if idx >= 0 { *robject_fields(obj).offset(idx as isize) } else { QNIL };
    }
    rb_attr_get(obj, ivar_id)
}

#[inline(always)]
pub(crate) unsafe fn rubun_ivar_get_mono(
    sid_slot: *mut u32,
    idx_slot: *mut i32,
    obj: VALUE,
    ivar_id: ID,
) -> VALUE {
    if !special_const_p(obj) {
        if rb_type_p(obj, RUBY_T_OBJECT) {
            let sid = rubun_obj_shape_id(obj);
            if sid == *sid_slot && sid != 0 {
                let idx = *idx_slot;
                return if idx >= 0 { *robject_fields(obj).offset(idx as isize) } else { QNIL };
            }
            return rubun_ivar_get_mono_slow(sid_slot, idx_slot, obj, ivar_id);
        }
        return rb_attr_get(obj, ivar_id);
    }
    QNIL
}

#[inline]
pub unsafe fn rubun_ivar_get_ic(ic: *mut RubunIvarCache, obj: VALUE, ivar_id: ID) -> VALUE {
    if !special_const_p(obj) {
        if rb_type_p(obj, RUBY_T_OBJECT) {
            let sid = rubun_obj_shape_id(obj);
            if sid == (*ic).sid1 && sid != 0 {
                return if (*ic).idx1 >= 0 { *robject_fields(obj).offset((*ic).idx1 as isize) } else { QNIL };
            }
            if sid == (*ic).sid2 && sid != 0 {
                return if (*ic).idx2 >= 0 { *robject_fields(obj).offset((*ic).idx2 as isize) } else { QNIL };
            }
            return rubun_ivar_get_slow(ic, obj, ivar_id);
        }
        return rb_attr_get(obj, ivar_id);
    }
    QNIL
}

#[inline]
pub unsafe fn rubun_ivar_set_ic(ic: *mut RubunIvarCache, obj: VALUE, ivar_id: ID, val: VALUE) -> VALUE {
    if !special_const_p(obj) && rb_type_p(obj, RUBY_T_OBJECT) && !obj_frozen(obj) {
        let sid = rubun_obj_shape_id(obj);
        if sid == (*ic).sid1 && sid != 0 && (*ic).idx1 >= 0 {
            robject_field_write(obj, (*ic).idx1 as isize, val);
            return val;
        }
        if sid == (*ic).sid2 && sid != 0 && (*ic).idx2 >= 0 {
            robject_field_write(obj, (*ic).idx2 as isize, val);
            return val;
        }
    }
    rubun_ivar_set_slow(ic, obj, ivar_id, val)
}

#[inline]
pub unsafe fn rubun_ivar_defined_ic(ic: *mut RubunIvarCache, obj: VALUE, ivar_id: ID) -> VALUE {
    if !special_const_p(obj) && rb_type_p(obj, RUBY_T_OBJECT) {
        let sid = rubun_obj_shape_id(obj);
        if sid == (*ic).sid1 && sid != 0 {
            return if (*ic).idx1 >= 0 { QTRUE } else { QFALSE };
        }
        if sid == (*ic).sid2 && sid != 0 {
            return if (*ic).idx2 >= 0 { QTRUE } else { QFALSE };
        }
    }
    rubun_ivar_defined_slow(ic, obj, ivar_id)
}

/* ── 2-Entry Polymorphic Inline Call Cache (IC) + Const Cache ───────────── */

#[derive(Clone, Copy)]
#[repr(C)]
pub struct RubunIC {
    pub klass: VALUE,
    pub fast_fn: *mut c_void,
    pub fast_arity: i8, // 0..6 fixed, -1 vararg, -2 ivar_get, -3 ivar_set, -4 non-AOT, -10..-14 AOT Class#new
    pub ivar_id: ID,
    pub epoch: u64,
    pub klass2: VALUE,
    pub fast_fn2: *mut c_void,
    pub fast_arity2: i8,
    pub ivar_id2: ID,
    pub epoch2: u64,
    pub ivc: RubunIvarCache,
}

impl RubunIC {
    pub const fn new() -> Self {
        Self {
            klass: 0,
            fast_fn: ptr::null_mut(),
            fast_arity: 0,
            ivar_id: 0,
            epoch: 0,
            klass2: 0,
            fast_fn2: ptr::null_mut(),
            fast_arity2: 0,
            ivar_id2: 0,
            epoch2: 0,
            ivc: RubunIvarCache::new(),
        }
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct RubunConstCache {
    pub val: VALUE,
    pub epoch: u64,
}

impl RubunConstCache {
    pub const fn new() -> Self {
        Self { val: 0, epoch: 0 }
    }
}

#[inline]
pub(crate) unsafe fn rubun_ic_epoch(rk: VALUE, id: ID) -> u64 {
    let mut ep = rubun_epoch_for_id(id);
    if id == rubun_id_new {
        ep = ep.wrapping_add(rubun_id_epoch[rubun_id_epoch_bucket(rubun_id_initialize)] as u64)
            .wrapping_add(rubun_id_epoch[rubun_id_epoch_bucket(id_allocate_m)] as u64)
            .wrapping_add(rubun_cls_new_epoch[cls_new_bucket(rk)]);
    }
    if ep == 0 { 1 } else { ep }
}

#[inline]
unsafe fn rubun_ic_populate(ic: *mut RubunIC, rk: VALUE, id: ID, f: *mut c_void, arity: i8, ivar_id: ID) {
    if !rubun_is_permanent_class(rk) {
        return;
    }
    let ep = rubun_ic_epoch(rk, id);
    if (*ic).klass != rk && (*ic).klass != 0 && (*ic).epoch == ep {
        (*ic).klass2 = (*ic).klass;
        (*ic).fast_fn2 = (*ic).fast_fn;
        (*ic).fast_arity2 = (*ic).fast_arity;
        (*ic).ivar_id2 = (*ic).ivar_id;
        (*ic).epoch2 = (*ic).epoch;
    }
    (*ic).klass = rk;
    (*ic).fast_fn = f;
    (*ic).fast_arity = arity;
    (*ic).ivar_id = ivar_id;
    (*ic).epoch = ep;
    rubun_gc_pin_class(rk);
}

#[inline]
pub(crate) unsafe fn fast_class_of(v: VALUE) -> VALUE {
    if !special_const_p(v) {
        rbasic_class(v)
    } else {
        rb_class_of(v)
    }
}

/// Guard a speculative direct self-call against the method CRuby currently
/// resolves for this receiver. Singleton methods and late overrides can differ
/// even when static analysis found a single definition in the source bundle.
pub struct RubunDirectCache {
    class: VALUE,
    epoch: u64,
    matches: bool,
}

impl RubunDirectCache {
    pub const fn new() -> Self {
        Self { class: 0, epoch: 0, matches: false }
    }
}

#[inline]
pub unsafe fn rubun_direct_matches(
    cache: *mut RubunDirectCache,
    recv: VALUE,
    mid: ID,
    target: *mut c_void,
) -> bool {
    let class = fast_class_of(recv);
    let epoch = rubun_ic_epoch(class, mid);
    if (*cache).class == class && (*cache).epoch == epoch {
        return (*cache).matches;
    }
    rubun_direct_refresh(cache, class, mid, target, epoch)
}

#[inline(never)]
unsafe fn rubun_direct_refresh(
    cache: *mut RubunDirectCache,
    class: VALUE,
    mid: ID,
    target: *mut c_void,
    epoch: u64,
) -> bool {
    if !rubun_is_permanent_class(class) {
        return false;
    }
    let entry = rubun_resolve_aot_mro(class, mid);
    let matches = !entry.is_null() && (*entry).fast_fn == target;
    (*cache).class = class;
    (*cache).matches = matches;
    (*cache).epoch = epoch;
    rubun_gc_pin_class(class);
    matches
}

#[repr(C)]
struct StructProbeArg {
    rk: VALUE,
    recv: VALUE,
    id: ID,
    public_only: bool,
}

unsafe extern "C" fn rubun_struct_member_probe_cb(arg: VALUE) -> VALUE {
    static mut id_pub_def: ID = 0;
    static mut id_inst_meth: ID = 0;
    static mut id_arity: ID = 0;
    static mut id_orig_name: ID = 0;
    static mut id_owner: ID = 0;
    static mut id_members: ID = 0;
    if id_pub_def == 0 {
        id_pub_def = rb_intern(c"public_method_defined?".as_ptr());
        id_inst_meth = rb_intern(c"instance_method".as_ptr());
        id_arity = rb_intern(c"arity".as_ptr());
        id_orig_name = rb_intern(c"original_name".as_ptr());
        id_owner = rb_intern(c"owner".as_ptr());
        id_members = rb_intern(c"members".as_ptr());
    }
    let a = &*(arg as *const StructProbeArg);
    let rk = a.rk;
    let id = a.id;
    if rb_method_boundp(rk, id, 0) == 0 {
        return QFALSE;
    }
    let sym = id2sym(id);
    if a.public_only && rb_funcallv(rk, id_pub_def, 1, &sym) != QTRUE {
        return QFALSE;
    }
    let um = rb_funcallv(rk, id_inst_meth, 1, &sym);
    if rb_funcallv(um, id_arity, 0, ptr::null()) != int2fix(0) {
        return QFALSE;
    }
    if rb_funcallv(um, id_orig_name, 0, ptr::null()) != sym {
        return QFALSE;
    }
    if !nil_p(crate::patch_rt::rubun_raw_source_location(um)) {
        return QFALSE;
    }
    let owner = rb_funcallv(um, id_owner, 0, ptr::null());
    if !rb_type_p(owner, RUBY_T_CLASS) || owner == rb_cStruct || owner == rubun_cData_wp {
        return QFALSE;
    }
    let owner_is_sd = rb_class_inherited_p(owner, rb_cStruct) == QTRUE
        || (!nil_p(rubun_cData_wp) && rb_class_inherited_p(owner, rubun_cData_wp) == QTRUE);
    if !owner_is_sd {
        return QFALSE;
    }
    let members = rb_funcallv(rk, id_members, 0, ptr::null());
    if !exact_ary_p(members) {
        return QFALSE;
    }
    let n = rarray_len(members);
    if n <= 0 || n >= 32767 || rstruct_len(a.recv) != n {
        return QFALSE;
    }
    for i in 0..n {
        if rarray_aref(members, i) == sym {
            return int2fix(i as i64);
        }
    }
    QFALSE
}

#[inline(never)]
pub(crate) unsafe fn rubun_resolve_struct_member_idx(
    rk: VALUE,
    recv: VALUE,
    id: ID,
    public_only: bool,
) -> isize {
    if special_const_p(recv)
        || !rb_type_p(recv, RUBY_T_STRUCT)
        || rbasic_class(recv) != rb_obj_class(recv)
        || !rubun_is_permanent_class(rk)
        || rk == rb_cStruct
        || rk == rubun_cData_wp
    {
        return -1;
    }
    let is_sd = rb_class_inherited_p(rk, rb_cStruct) == QTRUE
        || (!nil_p(rubun_cData_wp) && rb_class_inherited_p(rk, rubun_cData_wp) == QTRUE);
    if !is_sd {
        return -1;
    }
    let pa = StructProbeArg { rk, recv, id, public_only };
    let mut state: c_int = 0;
    let out = rb_protect(
        rubun_struct_member_probe_cb,
        &pa as *const StructProbeArg as VALUE,
        &mut state,
    );
    if state != 0 {
        rb_set_errinfo(QNIL);
        return -1;
    }
    if fixnum_p(out) {
        let idx = fix2long(out) as isize;
        if idx >= 0 && idx < 32767 {
            return idx;
        }
    }
    -1
}

/// Out-of-line cold fallback for AOT `Array` `Symbol#to_proc` callsites when receiver
/// is not a plain Array or Array/Symbol methods were monkey-patched.
#[inline(never)]
pub unsafe fn rubun_sym_block_pass_fallback(recv: VALUE, mid: ID, sym_id: ID) -> VALUE {
    static mut id_to_proc_fb: ID = 0;
    if id_to_proc_fb == 0 {
        id_to_proc_fb = rb_intern(c"to_proc".as_ptr());
    }
    let bp = rb_funcallv(id2sym(sym_id), id_to_proc_fb, 0, ptr::null());
    rb_funcall_with_block_kw(recv, mid, 0, ptr::null(), bp, RB_NO_KEYWORDS)
}

/* Fast IC Callers 0..4 + vararg */

#[inline]
pub unsafe fn rubun_ic_call0(ic: *mut RubunIC, recv: VALUE, id: ID) -> VALUE {
    let rk = fast_class_of(recv);
    let ep = rubun_ic_epoch(rk, id);
    if (*ic).klass == rk && (*ic).epoch == ep {
        let a = (*ic).fast_arity;
        if a == 0 {
            let fun: RubunFn0 = std::mem::transmute((*ic).fast_fn);
            return fun(recv);
        }
        if a == -2 {
            return rubun_ivar_get_ic(&mut (*ic).ivc, recv, (*ic).ivar_id);
        }
        if a == -5 {
            if ((*ic).fast_fn as usize as u64) == rubun_struct_method_epoch && !special_const_p(recv) {
                return rstruct_get(recv, (*ic).ivar_id as isize);
            }
            return rubun_ic_call0_slow(ic, recv, id);
        }
    }
    rubun_ic_call0_miss(ic, recv, id, rk, ep)
}

#[inline(never)]
unsafe fn rubun_ic_call0_miss(ic: *mut RubunIC, recv: VALUE, id: ID, rk: VALUE, ep: u64) -> VALUE {
    if (*ic).klass == rk && (*ic).epoch == ep {
        let a = (*ic).fast_arity;
        if a == -5 {
            if ((*ic).fast_fn as usize as u64) == rubun_struct_method_epoch && !special_const_p(recv) {
                return rstruct_get(recv, (*ic).ivar_id as isize);
            }
            return rubun_ic_call0_slow(ic, recv, id);
        }
        if a == -4 {
            return rb_funcallv(recv, id, 0, ptr::null());
        }
        if a == -10 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn0 = std::mem::transmute((*ic).fast_fn);
            fun(obj);
            return obj;
        }
        if a == -1 {
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn);
            return fun(0, ptr::null_mut(), recv);
        }
    }
    if (*ic).klass2 == rk && (*ic).epoch2 == ep {
        let a = (*ic).fast_arity2;
        if a == 0 {
            let fun: RubunFn0 = std::mem::transmute((*ic).fast_fn2);
            return fun(recv);
        }
        if a == -2 {
            return rubun_ivar_get_ic(&mut (*ic).ivc, recv, (*ic).ivar_id2);
        }
        if a == -5 {
            if ((*ic).fast_fn2 as usize as u64) == rubun_struct_method_epoch && !special_const_p(recv) {
                return rstruct_get(recv, (*ic).ivar_id2 as isize);
            }
            return rubun_ic_call0_slow(ic, recv, id);
        }
        if a == -4 {
            return rb_funcallv(recv, id, 0, ptr::null());
        }
        if a == -10 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn0 = std::mem::transmute((*ic).fast_fn2);
            fun(obj);
            return obj;
        }
        if a == -1 {
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn2);
            return fun(0, ptr::null_mut(), recv);
        }
    }
    rubun_ic_call0_slow(ic, recv, id)
}

#[inline(never)]
pub unsafe fn rubun_ic_call0_slow(ic: *mut RubunIC, recv: VALUE, id: ID) -> VALUE {
    let rk = rb_class_of(recv);
    if id == rubun_id_new && rb_type_p(recv, RUBY_T_CLASS) {
        let ie = rubun_resolve_aot_new(recv, 0);
        if !ie.is_null() {
            rubun_ic_populate(ic, rb_class_of(recv), id, (*ie).fast_fn, -10, 0);
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn0 = std::mem::transmute((*ie).fast_fn);
            fun(obj);
            return obj;
        }
    }
    let e = rubun_resolve_aot_mro(rk, id);
    if !e.is_null() {
        let a = (*e).fast_arity;
        if a == 0 || a == -1 || a == -2 {
            rubun_ic_populate(ic, rk, id, (*e).fast_fn, a, (*e).ivar_id);
            if a == 0 {
                let fun: RubunFn0 = std::mem::transmute((*e).fast_fn);
                return fun(recv);
            }
            if a == -2 {
                return rubun_ivar_get_ic(&mut (*ic).ivc, recv, (*e).ivar_id);
            }
            let fun: RubunFnv = std::mem::transmute((*e).fast_fn);
            return fun(0, ptr::null_mut(), recv);
        }
    }
    if !special_const_p(recv) && rb_type_p(recv, RUBY_T_STRUCT) {
        let sidx = rubun_resolve_struct_member_idx(rk, recv, id, false);
        if sidx >= 0 {
            rubun_ic_populate(
                ic,
                rk,
                id,
                rubun_struct_method_epoch as usize as *mut c_void,
                -5,
                sidx as ID,
            );
            return rstruct_get(recv, sidx);
        }
    }
    rubun_ic_populate(ic, rk, id, ptr::null_mut(), -4, 0);
    rb_funcallv(recv, id, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_ic_call0_public(ic: *mut RubunIC, recv: VALUE, id: ID) -> VALUE {
    let rk = fast_class_of(recv);
    let ep = rubun_ic_epoch(rk, id);
    if (*ic).klass == rk && (*ic).epoch == ep {
        let a = (*ic).fast_arity;
        if a == 0 {
            let fun: RubunFn0 = std::mem::transmute((*ic).fast_fn);
            return fun(recv);
        }
        if a == -2 {
            return rubun_ivar_get_ic(&mut (*ic).ivc, recv, (*ic).ivar_id);
        }
        if a == -5 {
            if ((*ic).fast_fn as usize as u64) == rubun_struct_method_epoch && !special_const_p(recv) {
                return rstruct_get(recv, (*ic).ivar_id as isize);
            }
        }
    }
    rubun_ic_call0_public_miss(ic, recv, id, rk, ep)
}

#[inline(never)]
unsafe fn rubun_ic_call0_public_miss(ic: *mut RubunIC, recv: VALUE, id: ID, rk: VALUE, ep: u64) -> VALUE {
    if (*ic).klass == rk && (*ic).epoch == ep {
        let a = (*ic).fast_arity;
        if a == -5 {
            if ((*ic).fast_fn as usize as u64) == rubun_struct_method_epoch && !special_const_p(recv) {
                return rstruct_get(recv, (*ic).ivar_id as isize);
            }
            return rubun_ic_call0_public_slow(ic, recv, id);
        }
        if a == -4 {
            return rb_funcallv_public(recv, id, 0, ptr::null());
        }
        if a == -1 {
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn);
            return fun(0, ptr::null_mut(), recv);
        }
    }
    if (*ic).klass2 == rk && (*ic).epoch2 == ep {
        let a = (*ic).fast_arity2;
        if a == 0 {
            let fun: RubunFn0 = std::mem::transmute((*ic).fast_fn2);
            return fun(recv);
        }
        if a == -2 {
            return rubun_ivar_get_ic(&mut (*ic).ivc, recv, (*ic).ivar_id2);
        }
        if a == -5 {
            if ((*ic).fast_fn2 as usize as u64) == rubun_struct_method_epoch && !special_const_p(recv) {
                return rstruct_get(recv, (*ic).ivar_id2 as isize);
            }
            return rubun_ic_call0_public_slow(ic, recv, id);
        }
        if a == -4 {
            return rb_funcallv_public(recv, id, 0, ptr::null());
        }
        if a == -1 {
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn2);
            return fun(0, ptr::null_mut(), recv);
        }
    }
    rubun_ic_call0_public_slow(ic, recv, id)
}

#[inline(never)]
pub unsafe fn rubun_ic_call0_public_slow(ic: *mut RubunIC, recv: VALUE, id: ID) -> VALUE {
    static mut id_pub_def: ID = 0;
    if id_pub_def == 0 {
        id_pub_def = rb_intern(c"public_method_defined?".as_ptr());
    }
    let rk = rb_class_of(recv);
    let e = rubun_resolve_aot_mro(rk, id);
    if !e.is_null() && (*e).visibility == 0 {
        let sym = id2sym(id);
        if rb_funcallv(rk, id_pub_def, 1, &sym) == QTRUE {
            let a = (*e).fast_arity;
            if a == 0 || a == -1 || a == -2 {
                rubun_ic_populate(ic, rk, id, (*e).fast_fn, a, (*e).ivar_id);
                if a == 0 {
                    let fun: RubunFn0 = std::mem::transmute((*e).fast_fn);
                    return fun(recv);
                }
                if a == -2 {
                    return rubun_ivar_get_ic(&mut (*ic).ivc, recv, (*e).ivar_id);
                }
                let fun: RubunFnv = std::mem::transmute((*e).fast_fn);
                return fun(0, ptr::null_mut(), recv);
            }
        }
    }
    if !special_const_p(recv) && rb_type_p(recv, RUBY_T_STRUCT) {
        let sidx = rubun_resolve_struct_member_idx(rk, recv, id, true);
        if sidx >= 0 {
            rubun_ic_populate(
                ic,
                rk,
                id,
                rubun_struct_method_epoch as usize as *mut c_void,
                -5,
                sidx as ID,
            );
            return rstruct_get(recv, sidx);
        }
    }
    rubun_ic_populate(ic, rk, id, ptr::null_mut(), -4, 0);
    rb_funcallv_public(recv, id, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_ic_call1(ic: *mut RubunIC, recv: VALUE, id: ID, a0: VALUE) -> VALUE {
    let rk = fast_class_of(recv);
    let ep = rubun_ic_epoch(rk, id);
    if (*ic).klass == rk && (*ic).epoch == ep {
        let a = (*ic).fast_arity;
        if a == 1 {
            let fun: RubunFn1 = std::mem::transmute((*ic).fast_fn);
            return fun(recv, a0);
        }
        if a == -3 {
            return rubun_ivar_set_ic(&mut (*ic).ivc, recv, (*ic).ivar_id, a0);
        }
    }
    rubun_ic_call1_miss(ic, recv, id, a0, rk, ep)
}

#[inline(never)]
unsafe fn rubun_ic_call1_miss(ic: *mut RubunIC, recv: VALUE, id: ID, a0: VALUE, rk: VALUE, ep: u64) -> VALUE {
    if (*ic).klass == rk && (*ic).epoch == ep {
        let a = (*ic).fast_arity;
        if a == -4 {
            return rb_funcallv(recv, id, 1, &a0);
        }
        if a == -11 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn1 = std::mem::transmute((*ic).fast_fn);
            fun(obj, a0);
            return obj;
        }
        if a == -1 {
            let mut av = [a0];
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn);
            return fun(1, av.as_mut_ptr(), recv);
        }
    }
    if (*ic).klass2 == rk && (*ic).epoch2 == ep {
        let a = (*ic).fast_arity2;
        if a == 1 {
            let fun: RubunFn1 = std::mem::transmute((*ic).fast_fn2);
            return fun(recv, a0);
        }
        if a == -3 {
            return rubun_ivar_set_ic(&mut (*ic).ivc, recv, (*ic).ivar_id2, a0);
        }
        if a == -4 {
            return rb_funcallv(recv, id, 1, &a0);
        }
        if a == -11 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn1 = std::mem::transmute((*ic).fast_fn2);
            fun(obj, a0);
            return obj;
        }
        if a == -1 {
            let mut av = [a0];
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn2);
            return fun(1, av.as_mut_ptr(), recv);
        }
    }
    rubun_ic_call1_slow(ic, recv, id, a0)
}

#[inline(never)]
pub unsafe fn rubun_ic_call1_slow(ic: *mut RubunIC, recv: VALUE, id: ID, a0: VALUE) -> VALUE {
    let rk = rb_class_of(recv);
    if id == rubun_id_new && rb_type_p(recv, RUBY_T_CLASS) {
        let ie = rubun_resolve_aot_new(recv, 1);
        if !ie.is_null() {
            rubun_ic_populate(ic, rb_class_of(recv), id, (*ie).fast_fn, -11, 0);
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn1 = std::mem::transmute((*ie).fast_fn);
            fun(obj, a0);
            return obj;
        }
    }
    let e = rubun_resolve_aot_mro(rk, id);
    if !e.is_null() {
        let a = (*e).fast_arity;
        if a == 1 || a == -1 || a == -3 {
            rubun_ic_populate(ic, rk, id, (*e).fast_fn, a, (*e).ivar_id);
            if a == 1 {
                let fun: RubunFn1 = std::mem::transmute((*e).fast_fn);
                return fun(recv, a0);
            }
            if a == -3 {
                return rubun_ivar_set_ic(&mut (*ic).ivc, recv, (*e).ivar_id, a0);
            }
            let mut av = [a0];
            let fun: RubunFnv = std::mem::transmute((*e).fast_fn);
            return fun(1, av.as_mut_ptr(), recv);
        }
    }
    rubun_ic_populate(ic, rk, id, ptr::null_mut(), -4, 0);
    rb_funcallv(recv, id, 1, &a0)
}

#[inline(never)]
pub unsafe fn rubun_ic_call2(ic: *mut RubunIC, recv: VALUE, id: ID, a0: VALUE, a1: VALUE) -> VALUE {
    let rk = fast_class_of(recv);
    let ep = rubun_ic_epoch(rk, id);
    if (*ic).klass == rk && (*ic).epoch == ep {
        let a = (*ic).fast_arity;
        if a == 2 {
            let fun: RubunFn2 = std::mem::transmute((*ic).fast_fn);
            return fun(recv, a0, a1);
        }
        if a == -4 {
            let av = [a0, a1];
            return rb_funcallv(recv, id, 2, av.as_ptr());
        }
        if a == -12 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn2 = std::mem::transmute((*ic).fast_fn);
            fun(obj, a0, a1);
            return obj;
        }
        if a == -1 {
            let mut av = [a0, a1];
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn);
            return fun(2, av.as_mut_ptr(), recv);
        }
    }
    if (*ic).klass2 == rk && (*ic).epoch2 == ep {
        let a = (*ic).fast_arity2;
        if a == 2 {
            let fun: RubunFn2 = std::mem::transmute((*ic).fast_fn2);
            return fun(recv, a0, a1);
        }
        if a == -4 {
            let av = [a0, a1];
            return rb_funcallv(recv, id, 2, av.as_ptr());
        }
        if a == -12 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn2 = std::mem::transmute((*ic).fast_fn2);
            fun(obj, a0, a1);
            return obj;
        }
        if a == -1 {
            let mut av = [a0, a1];
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn2);
            return fun(2, av.as_mut_ptr(), recv);
        }
    }
    rubun_ic_call2_slow(ic, recv, id, a0, a1)
}

#[inline(never)]
pub unsafe fn rubun_ic_call2_slow(ic: *mut RubunIC, recv: VALUE, id: ID, a0: VALUE, a1: VALUE) -> VALUE {
    let rk = rb_class_of(recv);
    if id == rubun_id_new && rb_type_p(recv, RUBY_T_CLASS) {
        let ie = rubun_resolve_aot_new(recv, 2);
        if !ie.is_null() {
            rubun_ic_populate(ic, rb_class_of(recv), id, (*ie).fast_fn, -12, 0);
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn2 = std::mem::transmute((*ie).fast_fn);
            fun(obj, a0, a1);
            return obj;
        }
    }
    let e = rubun_resolve_aot_mro(rk, id);
    if !e.is_null() {
        let a = (*e).fast_arity;
        if a == 2 || a == -1 {
            rubun_ic_populate(ic, rk, id, (*e).fast_fn, a, 0);
            if a == 2 {
                let fun: RubunFn2 = std::mem::transmute((*e).fast_fn);
                return fun(recv, a0, a1);
            }
            let mut av = [a0, a1];
            let fun: RubunFnv = std::mem::transmute((*e).fast_fn);
            return fun(2, av.as_mut_ptr(), recv);
        }
    }
    rubun_ic_populate(ic, rk, id, ptr::null_mut(), -4, 0);
    let av = [a0, a1];
    rb_funcallv(recv, id, 2, av.as_ptr())
}

#[inline(never)]
pub unsafe fn rubun_ic_call3(
    ic: *mut RubunIC,
    recv: VALUE,
    id: ID,
    a0: VALUE,
    a1: VALUE,
    a2: VALUE,
) -> VALUE {
    let rk = fast_class_of(recv);
    let ep = rubun_ic_epoch(rk, id);
    if (*ic).klass == rk && (*ic).epoch == ep {
        let a = (*ic).fast_arity;
        if a == 3 {
            let fun: RubunFn3 = std::mem::transmute((*ic).fast_fn);
            return fun(recv, a0, a1, a2);
        }
        if a == -4 {
            let av = [a0, a1, a2];
            return rb_funcallv(recv, id, 3, av.as_ptr());
        }
        if a == -13 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn3 = std::mem::transmute((*ic).fast_fn);
            fun(obj, a0, a1, a2);
            return obj;
        }
        if a == -1 {
            let mut av = [a0, a1, a2];
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn);
            return fun(3, av.as_mut_ptr(), recv);
        }
    }
    if (*ic).klass2 == rk && (*ic).epoch2 == ep {
        let a = (*ic).fast_arity2;
        if a == 3 {
            let fun: RubunFn3 = std::mem::transmute((*ic).fast_fn2);
            return fun(recv, a0, a1, a2);
        }
        if a == -4 {
            let av = [a0, a1, a2];
            return rb_funcallv(recv, id, 3, av.as_ptr());
        }
        if a == -13 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn3 = std::mem::transmute((*ic).fast_fn2);
            fun(obj, a0, a1, a2);
            return obj;
        }
        if a == -1 {
            let mut av = [a0, a1, a2];
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn2);
            return fun(3, av.as_mut_ptr(), recv);
        }
    }
    rubun_ic_call3_slow(ic, recv, id, a0, a1, a2)
}

#[inline(never)]
pub unsafe fn rubun_ic_call3_slow(
    ic: *mut RubunIC,
    recv: VALUE,
    id: ID,
    a0: VALUE,
    a1: VALUE,
    a2: VALUE,
) -> VALUE {
    let rk = rb_class_of(recv);
    if id == rubun_id_new && rb_type_p(recv, RUBY_T_CLASS) {
        let ie = rubun_resolve_aot_new(recv, 3);
        if !ie.is_null() {
            rubun_ic_populate(ic, rb_class_of(recv), id, (*ie).fast_fn, -13, 0);
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn3 = std::mem::transmute((*ie).fast_fn);
            fun(obj, a0, a1, a2);
            return obj;
        }
    }
    let e = rubun_resolve_aot_mro(rk, id);
    if !e.is_null() {
        let a = (*e).fast_arity;
        if a == 3 || a == -1 {
            rubun_ic_populate(ic, rk, id, (*e).fast_fn, a, 0);
            if a == 3 {
                let fun: RubunFn3 = std::mem::transmute((*e).fast_fn);
                return fun(recv, a0, a1, a2);
            }
            let mut av = [a0, a1, a2];
            let fun: RubunFnv = std::mem::transmute((*e).fast_fn);
            return fun(3, av.as_mut_ptr(), recv);
        }
    }
    rubun_ic_populate(ic, rk, id, ptr::null_mut(), -4, 0);
    let av = [a0, a1, a2];
    rb_funcallv(recv, id, 3, av.as_ptr())
}

#[inline(never)]
pub unsafe fn rubun_ic_call4(
    ic: *mut RubunIC,
    recv: VALUE,
    id: ID,
    a0: VALUE,
    a1: VALUE,
    a2: VALUE,
    a3: VALUE,
) -> VALUE {
    let rk = fast_class_of(recv);
    let ep = rubun_ic_epoch(rk, id);
    if (*ic).klass == rk && (*ic).epoch == ep {
        let a = (*ic).fast_arity;
        if a == 4 {
            let fun: RubunFn4 = std::mem::transmute((*ic).fast_fn);
            return fun(recv, a0, a1, a2, a3);
        }
        if a == -4 {
            let av = [a0, a1, a2, a3];
            return rb_funcallv(recv, id, 4, av.as_ptr());
        }
        if a == -14 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn4 = std::mem::transmute((*ic).fast_fn);
            fun(obj, a0, a1, a2, a3);
            return obj;
        }
        if a == -1 {
            let mut av = [a0, a1, a2, a3];
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn);
            return fun(4, av.as_mut_ptr(), recv);
        }
    }
    if (*ic).klass2 == rk && (*ic).epoch2 == ep {
        let a = (*ic).fast_arity2;
        if a == 4 {
            let fun: RubunFn4 = std::mem::transmute((*ic).fast_fn2);
            return fun(recv, a0, a1, a2, a3);
        }
        if a == -4 {
            let av = [a0, a1, a2, a3];
            return rb_funcallv(recv, id, 4, av.as_ptr());
        }
        if a == -14 {
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn4 = std::mem::transmute((*ic).fast_fn2);
            fun(obj, a0, a1, a2, a3);
            return obj;
        }
        if a == -1 {
            let mut av = [a0, a1, a2, a3];
            let fun: RubunFnv = std::mem::transmute((*ic).fast_fn2);
            return fun(4, av.as_mut_ptr(), recv);
        }
    }
    rubun_ic_call4_slow(ic, recv, id, a0, a1, a2, a3)
}

#[inline(never)]
pub unsafe fn rubun_ic_call4_slow(
    ic: *mut RubunIC,
    recv: VALUE,
    id: ID,
    a0: VALUE,
    a1: VALUE,
    a2: VALUE,
    a3: VALUE,
) -> VALUE {
    let rk = rb_class_of(recv);
    if id == rubun_id_new && rb_type_p(recv, RUBY_T_CLASS) {
        let ie = rubun_resolve_aot_new(recv, 4);
        if !ie.is_null() {
            rubun_ic_populate(ic, rb_class_of(recv), id, (*ie).fast_fn, -14, 0);
            let obj = rb_obj_alloc(recv);
            let fun: RubunFn4 = std::mem::transmute((*ie).fast_fn);
            fun(obj, a0, a1, a2, a3);
            return obj;
        }
    }
    let e = rubun_resolve_aot_mro(rk, id);
    if !e.is_null() {
        let a = (*e).fast_arity;
        if a == 4 || a == -1 {
            rubun_ic_populate(ic, rk, id, (*e).fast_fn, a, 0);
            if a == 4 {
                let fun: RubunFn4 = std::mem::transmute((*e).fast_fn);
                return fun(recv, a0, a1, a2, a3);
            }
            let mut av = [a0, a1, a2, a3];
            let fun: RubunFnv = std::mem::transmute((*e).fast_fn);
            return fun(4, av.as_mut_ptr(), recv);
        }
    }
    rubun_ic_populate(ic, rk, id, ptr::null_mut(), -4, 0);
    let av = [a0, a1, a2, a3];
    rb_funcallv(recv, id, 4, av.as_ptr())
}

pub unsafe fn rubun_ic_callv(
    ic: *mut RubunIC,
    recv: VALUE,
    id: ID,
    argc: c_int,
    argv: *mut VALUE,
    kw_splat: c_int,
) -> VALUE {
    if kw_splat == 0 {
        let rk = rb_class_of(recv);
        let ep = rubun_ic_epoch(rk, id);
        if (*ic).klass == rk && (*ic).epoch == ep {
            let a = (*ic).fast_arity;
            if a == -4 {
                return rb_funcallv(recv, id, argc, argv as *const VALUE);
            }
            if a == -1 {
                let fun: RubunFnv = std::mem::transmute((*ic).fast_fn);
                return fun(argc, argv, recv);
            }
            if a as c_int == argc {
                return match argc {
                    0 => (std::mem::transmute::<*mut c_void, RubunFn0>((*ic).fast_fn))(recv),
                    1 => (std::mem::transmute::<*mut c_void, RubunFn1>((*ic).fast_fn))(recv, *argv),
                    2 => (std::mem::transmute::<*mut c_void, RubunFn2>((*ic).fast_fn))(recv, *argv, *argv.add(1)),
                    3 => (std::mem::transmute::<*mut c_void, RubunFn3>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2)),
                    4 => (std::mem::transmute::<*mut c_void, RubunFn4>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3)),
                    5 => (std::mem::transmute::<*mut c_void, RubunFn5>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4)),
                    6 => (std::mem::transmute::<*mut c_void, RubunFn6>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5)),
                    7 => (std::mem::transmute::<*mut c_void, RubunFn7>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6)),
                    8 => (std::mem::transmute::<*mut c_void, RubunFn8>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7)),
                    9 => (std::mem::transmute::<*mut c_void, RubunFn9>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8)),
                    10 => (std::mem::transmute::<*mut c_void, RubunFn10>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9)),
                    11 => (std::mem::transmute::<*mut c_void, RubunFn11>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10)),
                    12 => (std::mem::transmute::<*mut c_void, RubunFn12>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10), *argv.add(11)),
                    13 => (std::mem::transmute::<*mut c_void, RubunFn13>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10), *argv.add(11), *argv.add(12)),
                    14 => (std::mem::transmute::<*mut c_void, RubunFn14>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10), *argv.add(11), *argv.add(12), *argv.add(13)),
                    15 => (std::mem::transmute::<*mut c_void, RubunFn15>((*ic).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10), *argv.add(11), *argv.add(12), *argv.add(13), *argv.add(14)),
                    _ => rb_funcallv(recv, id, argc, argv as *const VALUE),
                };
            }
        }
        let e = rubun_resolve_aot_mro(rk, id);
        if !e.is_null() && ((*e).fast_arity == -1 || (*e).fast_arity as c_int == argc) {
            let a = (*e).fast_arity;
            rubun_ic_populate(ic, rk, id, (*e).fast_fn, a, 0);
            if a == -1 {
                let fun: RubunFnv = std::mem::transmute((*e).fast_fn);
                return fun(argc, argv, recv);
            }
            return match argc {
                0 => (std::mem::transmute::<*mut c_void, RubunFn0>((*e).fast_fn))(recv),
                1 => (std::mem::transmute::<*mut c_void, RubunFn1>((*e).fast_fn))(recv, *argv),
                2 => (std::mem::transmute::<*mut c_void, RubunFn2>((*e).fast_fn))(recv, *argv, *argv.add(1)),
                3 => (std::mem::transmute::<*mut c_void, RubunFn3>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2)),
                4 => (std::mem::transmute::<*mut c_void, RubunFn4>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3)),
                5 => (std::mem::transmute::<*mut c_void, RubunFn5>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4)),
                6 => (std::mem::transmute::<*mut c_void, RubunFn6>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5)),
                7 => (std::mem::transmute::<*mut c_void, RubunFn7>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6)),
                8 => (std::mem::transmute::<*mut c_void, RubunFn8>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7)),
                9 => (std::mem::transmute::<*mut c_void, RubunFn9>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8)),
                10 => (std::mem::transmute::<*mut c_void, RubunFn10>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9)),
                11 => (std::mem::transmute::<*mut c_void, RubunFn11>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10)),
                12 => (std::mem::transmute::<*mut c_void, RubunFn12>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10), *argv.add(11)),
                13 => (std::mem::transmute::<*mut c_void, RubunFn13>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10), *argv.add(11), *argv.add(12)),
                14 => (std::mem::transmute::<*mut c_void, RubunFn14>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10), *argv.add(11), *argv.add(12), *argv.add(13)),
                15 => (std::mem::transmute::<*mut c_void, RubunFn15>((*e).fast_fn))(recv, *argv, *argv.add(1), *argv.add(2), *argv.add(3), *argv.add(4), *argv.add(5), *argv.add(6), *argv.add(7), *argv.add(8), *argv.add(9), *argv.add(10), *argv.add(11), *argv.add(12), *argv.add(13), *argv.add(14)),
                _ => rb_funcallv(recv, id, argc, argv as *const VALUE),
            };
        }
        rubun_ic_populate(ic, rk, id, ptr::null_mut(), -4, 0);
        return rb_funcallv(recv, id, argc, argv as *const VALUE);
    }
    rb_funcallv_kw(recv, id, argc, argv as *const VALUE, kw_splat)
}

/* ── Method & Runtime Fast-Path Installation ────────────────────────────── */

pub unsafe fn rubun_register_rt_fast(
    target: VALUE,
    id: ID,
    fast_fn: *mut c_void,
    fast_arity: c_int,
    visibility: c_int,
) {
    rubun_mt_put(target, id, fast_fn, fast_arity as i8, visibility as u8, ptr::null_mut());
    rubun_bump_id_epoch(id);
}

pub unsafe fn rubun_define_rt_method(
    klass: VALUE,
    name: *const c_char,
    func: *const c_void,
    cruby_arity: c_int,
    fast_fn: *mut c_void,
    fast_arity: c_int,
    is_singleton: c_int,
    visibility: c_int,
) {
    let prev_inst = rubun_installing;
    rubun_installing = 1;
    let target = if is_singleton != 0 {
        rb_singleton_class(klass)
    } else {
        klass
    };
    if visibility == 1 {
        rb_define_private_method(target, name, func, cruby_arity);
    } else if visibility == 2 {
        rb_define_protected_method(target, name, func, cruby_arity);
    } else {
        rb_define_method(target, name, func, cruby_arity);
    }
    rubun_installing = prev_inst;
    let id = rb_intern(name);
    rubun_rt_protect_method(target, id);
    if !fast_fn.is_null() {
        rubun_register_rt_fast(target, id, fast_fn, fast_arity, visibility);
    } else {
        rubun_bump_id_epoch(id);
    }
}

pub unsafe fn rubun_install_method(
    klass: VALUE,
    is_singleton: c_int,
    name: *const c_char,
    wrapper: *const c_void,
    cruby_arity: c_int,
    fast_fn: *mut c_void,
    fast_arity: c_int,
    ov_ptr: *mut u8,
    visibility: c_int,
) {
    let target = if is_singleton != 0 {
        rb_singleton_class(klass)
    } else {
        klass
    };
    let prev_inst = rubun_installing;
    rubun_installing = 1;
    if visibility == 1 {
        rb_define_private_method(target, name, wrapper, cruby_arity);
    } else if visibility == 2 {
        rb_define_protected_method(target, name, wrapper, cruby_arity);
    } else {
        rb_define_method(target, name, wrapper, cruby_arity);
    }
    rubun_installing = prev_inst;
    let id = rb_intern(name);
    if !ov_ptr.is_null() {
        *ov_ptr = 0;
    }
    if !fast_fn.is_null() {
        rubun_mt_put(target, id, fast_fn, fast_arity as i8, visibility as u8, ov_ptr);
    } else if !wrapper.is_null() {
        // Still track `needs_cfunc_frame` methods (arity -4, never directly IC-called)
        // so `rubun_mt_invalidate` / `rubun_mt_invalidate_prepended` flip `*ov_ptr = 1`
        // and `rubun_direct_matches` can verify the active method entry.
        rubun_mt_put(target, id, wrapper as *mut c_void, -4, visibility as u8, ov_ptr);
    }
    rubun_bump_id_epoch(id);
}

pub unsafe fn rubun_install_dual_method(
    klass: VALUE,
    id: ID,
    fast_fn: *mut c_void,
    fast_arity: c_int,
    ov_ptr: *mut u8,
    is_singleton: c_int,
    visibility: c_int,
) {
    let target = if is_singleton != 0 {
        rb_singleton_class(klass)
    } else {
        klass
    };
    if !ov_ptr.is_null() {
        *ov_ptr = 0;
    }
    rubun_mt_put_ex(target, id, fast_fn, fast_arity as i8, 0, visibility as u8, ov_ptr, 1);
    rubun_bump_id_epoch(id);
}

pub unsafe fn rubun_install_dual_ivar(
    klass: VALUE,
    method_id: ID,
    ivar_id: ID,
    is_writer: c_int,
    ov_ptr: *mut u8,
    is_singleton: c_int,
    visibility: c_int,
) {
    let target = if is_singleton != 0 {
        rb_singleton_class(klass)
    } else {
        klass
    };
    if !ov_ptr.is_null() {
        *ov_ptr = 0;
    }
    rubun_mt_put_ex(
        target,
        method_id,
        ptr::null_mut(),
        if is_writer != 0 { -3 } else { -2 },
        ivar_id,
        visibility as u8,
        ov_ptr,
        1,
    );
    rubun_bump_id_epoch(method_id);
}

pub unsafe fn rubun_install_memo_ivar(
    klass: VALUE,
    id: ID,
    cold_id: ID,
    wrapper: RubunFn0,
    ov_ptr: *mut u8,
    is_singleton: c_int,
    visibility: c_int,
) {
    let target = if is_singleton != 0 {
        rb_singleton_class(klass)
    } else {
        klass
    };
    let prev_inst = rubun_installing;
    rubun_installing = 1;
    if rb_method_boundp(target, cold_id, 0) == 0 {
        rb_alias(target, cold_id, id);
        let sym = id2sym(cold_id);
        rb_funcallv(target, id_visibility_private, 1, &sym);
    }
    rubun_installing = prev_inst;
    let cname = rb_id2name(id);
    rubun_install_method(
        klass,
        is_singleton,
        cname,
        wrapper as *const c_void,
        0,
        wrapper as *mut c_void,
        0,
        ov_ptr,
        visibility,
    );
}

pub unsafe fn rubun_install_attr_reader(
    klass: VALUE,
    method_id: ID,
    ivar_id: ID,
    ov_ptr: *mut u8,
    visibility: c_int,
) {
    let prev_inst = rubun_installing;
    rubun_installing = 1;
    rb_attr(klass, method_id, 1, 0, if visibility != 0 { 1 } else { 0 });
    rubun_installing = prev_inst;
    if !ov_ptr.is_null() {
        *ov_ptr = 0;
    }
    rubun_mt_put_ex(klass, method_id, ptr::null_mut(), -2, ivar_id, visibility as u8, ov_ptr, 0);
    rubun_bump_id_epoch(method_id);
}

pub unsafe fn rubun_install_attr_writer(
    klass: VALUE,
    method_id: ID,
    ivar_id: ID,
    ov_ptr: *mut u8,
    visibility: c_int,
) {
    let prev_inst = rubun_installing;
    rubun_installing = 1;
    let name_c = rb_id2name(method_id);
    let len = libc::strlen(name_c);
    let base_id = if len > 0 && *name_c.add(len - 1) as u8 == b'=' {
        rb_intern2(name_c, (len - 1) as c_long)
    } else {
        method_id
    };
    rb_attr(klass, base_id, 0, 1, if visibility != 0 { 1 } else { 0 });
    rubun_installing = prev_inst;
    if !ov_ptr.is_null() {
        *ov_ptr = 0;
    }
    rubun_mt_put_ex(klass, method_id, ptr::null_mut(), -3, ivar_id, visibility as u8, ov_ptr, 0);
    rubun_bump_id_epoch(method_id);
}

pub unsafe fn rubun_define_yarv_method(
    target_mod: VALUE,
    src: *const c_char,
    len: usize,
    file: *const c_char,
    line: c_int,
) {
    let args = [
        rb_utf8_str_new(src, len as c_long),
        rb_utf8_str_new_cstr(file),
        int2fix(line as i64),
    ];
    if rb_type_p(target_mod, RUBY_T_CLASS) || rb_type_p(target_mod, RUBY_T_MODULE) {
        rb_funcallv(target_mod, rubun_id_module_eval, 3, args.as_ptr());
    } else {
        static mut id_instance_eval: ID = 0;
        if id_instance_eval == 0 {
            id_instance_eval = rb_intern(c"instance_eval".as_ptr());
        }
        rb_funcallv(target_mod, id_instance_eval, 3, args.as_ptr());
    }
}

/* ── Class / Module Definition & Constant Lookup ────────────────────────── */

pub unsafe fn rubun_define_class(parent: VALUE, name: *const c_char, super_cls: VALUE) -> VALUE {
    let id = rb_intern(name);
    if rb_const_defined_at(parent, id) != 0 {
        let existing = rb_const_get_at(parent, id);
        if rb_type_p(existing, RUBY_T_CLASS) {
            return existing;
        }
    }
    let s = if nil_p(super_cls) { rb_cObject } else { super_cls };
    let c = if parent == rb_cObject {
        rb_define_class(name, s)
    } else {
        rb_define_class_under(parent, name, s)
    };
    rubun_const_epoch = rubun_const_epoch.wrapping_add(1);
    c
}

pub unsafe fn rubun_define_module(parent: VALUE, name: *const c_char) -> VALUE {
    let id = rb_intern(name);
    if rb_const_defined_at(parent, id) != 0 {
        let existing = rb_const_get_at(parent, id);
        if rb_type_p(existing, RUBY_T_MODULE) {
            return existing;
        }
    }
    let m = if parent == rb_cObject {
        rb_define_module(name)
    } else {
        rb_define_module_under(parent, name)
    };
    rubun_const_epoch = rubun_const_epoch.wrapping_add(1);
    m
}

#[inline]
pub unsafe fn rubun_const_get_nested(
    cc: *mut RubunConstCache,
    nesting: *const VALUE,
    nlen: c_int,
    self_val: VALUE,
    id: ID,
) -> VALUE {
    if (*cc).val != QUNDEF && (*cc).epoch == rubun_const_epoch {
        return (*cc).val;
    }
    rubun_const_get_nested_slow(cc, nesting, nlen, self_val, id)
}

#[inline]
pub unsafe fn rubun_const_get_path(cc: *mut RubunConstCache, base: VALUE, id: ID) -> VALUE {
    if (*cc).val != QUNDEF && (*cc).epoch == rubun_const_epoch {
        return (*cc).val;
    }
    rubun_const_get_path_slow(cc, base, id)
}

pub unsafe fn rubun_const_set(mod_val: VALUE, id: ID, val: VALUE) {
    rb_const_set(mod_val, id, val);
    rubun_const_epoch = rubun_const_epoch.wrapping_add(1);
}

#[inline]
pub unsafe fn rubun_const_cache_store(cc: *mut RubunConstCache, v: VALUE) -> VALUE {
    static mut ROOT_HOLDER: VALUE = QNIL;
    rubun_shim_root_cached_const(ptr::addr_of_mut!(ROOT_HOLDER), v, ptr::addr_of!(rubun_const_epoch));
    (*cc).val = v;
    (*cc).epoch = rubun_const_epoch;
    v
}

pub unsafe fn rubun_const_get_nested_slow(
    cc: *mut RubunConstCache,
    nesting: *const VALUE,
    nlen: c_int,
    _self_val: VALUE,
    id: ID,
) -> VALUE {
    let epoch = rubun_const_epoch;
    for i in (0..nlen).rev() {
        let m = *nesting.offset(i as isize);
        if !nil_p(m) && rb_const_defined_at(m, id) != 0 {
            let v = rb_const_get_at(m, id);
            return if rubun_const_epoch == epoch { rubun_const_cache_store(cc, v) } else { v };
        }
    }
    let inner = if nlen > 0 { *nesting.offset((nlen - 1) as isize) } else { QNIL };
    let cls = if nil_p(inner) { rb_cObject } else { inner };
    let defined = rb_const_defined(cls, id) != 0;
    let value = rb_const_get(cls, id);
    if defined && rubun_const_epoch == epoch { rubun_const_cache_store(cc, value) } else { value }
}

pub unsafe fn rubun_const_defined_nested(
    nesting: *const VALUE,
    nlen: c_int,
    _self_val: VALUE,
    id: ID,
) -> bool {
    for i in (0..nlen).rev() {
        let m = *nesting.offset(i as isize);
        if !nil_p(m) && rb_const_defined_at(m, id) != 0 {
            return true;
        }
    }
    let inner = if nlen > 0 { *nesting.offset((nlen - 1) as isize) } else { QNIL };
    let cls = if nil_p(inner) { rb_cObject } else { inner };
    rb_const_defined(cls, id) != 0
}

unsafe fn rubun_const_lookup_no_autoload(container: VALUE, seg: ID) -> Option<VALUE> {
    let ancs = rb_mod_ancestors(container);
    if exact_ary_p(ancs) {
        let alen = rarray_len(ancs);
        for ai in 0..alen {
            let a = rarray_aref(ancs, ai);
            if rb_const_defined_at(a, seg) != 0 {
                if !nil_p(rb_autoload_p(a, seg)) {
                    return None;
                }
                return Some(rb_const_get_at(a, seg));
            }
        }
    }
    None
}

unsafe fn rubun_const_defined_root(
    nesting: *const VALUE,
    nlen: c_int,
    is_cbase: c_int,
    id0: ID,
    is_last: bool,
) -> Option<VALUE> {
    if is_cbase != 0 {
        if rubun_shim_qualified_defined(rb_cObject, id0) == 0 {
            return None;
        }
        if is_last {
            return Some(QTRUE);
        }
        return rubun_const_lookup_no_autoload(rb_cObject, id0);
    }
    for i in (0..nlen).rev() {
        let m = *nesting.offset(i as isize);
        if !nil_p(m) && rb_const_defined_at(m, id0) != 0 {
            if is_last {
                return Some(QTRUE);
            }
            if !nil_p(rb_autoload_p(m, id0)) {
                return None;
            }
            return Some(rb_const_get_at(m, id0));
        }
    }
    let inner = if nlen > 0 { *nesting.offset((nlen - 1) as isize) } else { QNIL };
    let cls = if nil_p(inner) { rb_cObject } else { inner };
    let ancs = rb_mod_ancestors(cls);
    let mut saw_object = false;
    if exact_ary_p(ancs) {
        let alen = rarray_len(ancs);
        for ai in 0..alen {
            let a = rarray_aref(ancs, ai);
            if a == rb_cObject {
                saw_object = true;
            }
            if rb_const_defined_at(a, id0) != 0 {
                if is_last {
                    return Some(QTRUE);
                }
                if !nil_p(rb_autoload_p(a, id0)) {
                    return None;
                }
                return Some(rb_const_get_at(a, id0));
            }
        }
    }
    if !saw_object && rb_const_defined_at(rb_cObject, id0) != 0 {
        if is_last {
            return Some(QTRUE);
        }
        if !nil_p(rb_autoload_p(rb_cObject, id0)) {
            return None;
        }
        return Some(rb_const_get_at(rb_cObject, id0));
    }
    None
}

/// Wave 75: Native epoch-cached `defined?(A::B::C)` / `defined?(::A::B::C)` without `rb_eval_string`.
/// Preserves exact CRuby semantics (private_constant, unloaded autoloads, non-module parents,
/// Object non-inheritance on qualified paths, zero const_missing).
#[inline(never)]
pub unsafe fn rubun_const_path_defined_cached(
    cc: *mut RubunConstCache,
    nesting: *const VALUE,
    nlen: c_int,
    is_cbase: c_int,
    ids: *const ID,
    id_len: usize,
    fstr_const: VALUE,
) -> VALUE {
    if id_len == 0 {
        return QNIL;
    }
    if !cc.is_null() && (*cc).val != QUNDEF && (*cc).epoch == rubun_const_epoch {
        return (*cc).val;
    }
    let ep = rubun_const_epoch;
    let mut res = QNIL;
    if let Some(mut cur) = rubun_const_defined_root(nesting, nlen, is_cbase, *ids, id_len == 1) {
        if id_len == 1 {
            res = fstr_const;
        } else {
            let mut ok = true;
            for idx in 1..id_len {
                if !(rb_type_p(cur, RUBY_T_CLASS) || rb_type_p(cur, RUBY_T_MODULE)) {
                    ok = false;
                    break;
                }
                let seg = *ids.add(idx);
                if rubun_shim_qualified_defined(cur, seg) == 0 {
                    ok = false;
                    break;
                }
                if idx + 1 == id_len {
                    break;
                }
                match rubun_const_lookup_no_autoload(cur, seg) {
                    Some(v) => cur = v,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                res = fstr_const;
            }
        }
    }
    if !cc.is_null() && rubun_const_epoch == ep {
        (*cc).val = res;
        (*cc).epoch = ep;
    }
    res
}

pub unsafe fn rubun_const_get_path_slow(cc: *mut RubunConstCache, base: VALUE, id: ID) -> VALUE {
    let epoch = rubun_const_epoch;
    let mut defined = 0;
    let v = rubun_shim_qualified_constant(base, id, &mut defined);
    if defined != 0 && rubun_const_epoch == epoch { rubun_const_cache_store(cc, v) } else { v }
}

/* ── Watchpoints & Runtime Init ─────────────────────────────────────────── */

unsafe extern "C" fn rubun_make_lambda_m(_self: VALUE) -> VALUE {
    rb_block_lambda()
}

unsafe extern "C" fn rubun_fcall_disp_m(argc: c_int, argv: *mut VALUE, _self: VALUE) -> VALUE {
    if argc < 3 {
        return QNIL;
    }
    let recv = *argv.offset(0);
    let kw_splat = fix2long(*argv.offset(1)) as c_int;
    rb_funcall_passing_block_kw(recv, id___send__, argc - 2, argv.offset(2) as *const VALUE, kw_splat)
}

unsafe extern "C" fn rubun_hook_method_event(_self: VALUE, mod_val: VALUE, sym: VALUE) -> VALUE {
    if rubun_installing != 0 {
        return QNIL;
    }
    if symbol_p(sym) {
        let id = sym2id(sym);
        if rubun_guard_id_has(id) {
            rubun_bump_rt_guard_epoch();
        }
        if rubun_aot_id_has(id) {
            rubun_mt_invalidate(mod_val, id);
            rubun_bump_id_epoch(id);
        }
    }
    QNIL
}

unsafe extern "C" fn rubun_hook_singleton_event(_self: VALUE, obj: VALUE, sym: VALUE) -> VALUE {
    if rubun_installing != 0 {
        return QNIL;
    }
    if symbol_p(sym) {
        let id = sym2id(sym);
        if rubun_guard_id_has(id) {
            rubun_bump_rt_guard_epoch();
        }
        if rubun_aot_id_has(id) {
            let sc = rb_singleton_class(obj);
            rubun_mt_invalidate(sc, id);
            rubun_bump_id_epoch(id);
        }
    }
    QNIL
}

unsafe extern "C" fn rubun_hook_mixin_event(_self: VALUE, mod_val: VALUE) -> VALUE {
    if rubun_installing != 0 {
        return QNIL;
    }
    if rubun_class_was_pinned(mod_val) {
        rubun_mixin_epoch = rubun_mixin_epoch.wrapping_add(1u64 << 32);
    }
    QNIL
}

unsafe extern "C" fn rubun_hook_eval_event(_self: VALUE) -> VALUE {
    rubun_mixin_epoch = rubun_mixin_epoch.wrapping_add(1u64 << 32);
    rubun_const_epoch = rubun_const_epoch.wrapping_add(1);
    QNIL
}

unsafe extern "C" fn rubun_hook_check_eval_allowed(_self: VALUE) -> VALUE {
    if rubun_disallow_eval != 0 {
        rb_raise(
            rubun_eEvalError,
            c"Code generation from strings disallowed (--disallow-code-generation-from-strings)".as_ptr(),
        );
    }
    QNIL
}

unsafe extern "C" fn rubun_hook_on_require(_self: VALUE, path: VALUE) -> VALUE {
    if let Some(f) = rubun_inc_patcher {
        f(path);
    }
    QNIL
}

pub unsafe fn rubun_register_incremental_patcher(f: unsafe extern "C" fn(VALUE)) {
    rubun_inc_patcher = Some(f);
}

pub unsafe fn rubun_refresh_runtime_fastpaths() {
    crate::rails_rt::rubun_install_rails_fastpaths();
}

pub static mut rubun_mRubun: VALUE = QNIL;
static mut wp_installed: bool = false;
static mut rubun_in_inc_patch: bool = false;
static mut rubun_mModMethodCbWp: VALUE = QNIL;
static mut id_wp_method_added: ID = 0;
static mut id_wp_method_removed: ID = 0;
static mut id_wp_method_undefined: ID = 0;
static mut id_wp_caller_locations: ID = 0;
static mut id_wp_each_caller_location: ID = 0;
static mut id_wp_each_line: ID = 0;
static mut id_wp_collect: ID = 0;
static mut id_wp_find: ID = 0;
static mut id_wp_detect: ID = 0;
static mut id_wp_filter: ID = 0;
static mut id_wp_uniq: ID = 0;
static mut id_wp_in_time_zone: ID = 0;
static mut id_wp_to_date: ID = 0;
static mut id_wp_zone: ID = 0;
static mut id_wp_find_zone_bang: ID = 0;
static mut id_wp_civil: ID = 0;
static mut id_wp_utc_p: ID = 0;
static mut id_wp_utc_offset: ID = 0;
static mut id_wp_period_for_utc: ID = 0;
static mut id_wp_current: ID = 0;
static mut id_wp_now: ID = 0;
static mut id_wp_time_now: ID = 0;
static mut id_wp_zone_default: ID = 0;
static mut id_wp_ago: ID = 0;
static mut id_wp_since: ID = 0;
static mut id_wp_until: ID = 0;
static mut id_wp_before: ID = 0;
static mut id_wp_after: ID = 0;
static mut id_wp_from_now: ID = 0;
static mut id_wp_sum: ID = 0;
static mut id_wp_abbreviation: ID = 0;
static mut id_wp_cmp: ID = 0;
static mut id_wp_seconds: ID = 0;
static mut id_wp_minutes: ID = 0;
static mut id_wp_hours: ID = 0;
static mut id_wp_l: ID = 0;
static mut id_wp_localize: ID = 0;
static mut id_wp_trans_loc_fmt: ID = 0;
static mut id_wp_strftime: ID = 0;
static mut id_wp_enforce_avail: ID = 0;
static mut id_wp_locale_avail: ID = 0;
static mut id_wp_association: ID = 0;
static mut id_wp_dep_guard: ID = 0;
static mut id_wp_reader: ID = 0;
static mut id_wp_reset_scope: ID = 0;
static mut id_wp_stale_state: ID = 0;
static mut id_wp_default_scopes: ID = 0;
static mut id_wp_default_scope: ID = 0;
static mut id_wp_default_extensions: ID = 0;
static mut id_wp_extensions: ID = 0;
static mut id_wp_create: ID = 0;
static mut rubun_mEnumerable_wp: VALUE = QNIL;
static mut rubun_cData_wp: VALUE = QNIL;
static mut rubun_struct_has_mixin: bool = false;

#[inline]
unsafe fn rubun_is_struct_or_data_cls(owner: VALUE) -> bool {
    rb_type_p(owner, RUBY_T_CLASS)
        && (rb_class_inherited_p(owner, rb_cStruct) == QTRUE
            || (!nil_p(rubun_cData_wp) && rb_class_inherited_p(owner, rubun_cData_wp) == QTRUE))
}

#[inline]
unsafe fn rubun_wp_check_struct_inval(owner: VALUE, is_mixin: bool) {
    if is_mixin {
        if rubun_is_struct_or_data_cls(owner) {
            rubun_struct_has_mixin = true;
            rubun_struct_method_epoch = rubun_struct_method_epoch.wrapping_add(1);
        }
    } else if rubun_is_struct_or_data_cls(owner)
        || (rubun_struct_has_mixin && rb_type_p(owner, RUBY_T_MODULE))
    {
        rubun_struct_method_epoch = rubun_struct_method_epoch.wrapping_add(1);
    }
}

#[inline]
unsafe fn rubun_wp_check_wave23_inval(id: ID) {
    if id == 0 {
        return;
    }
    if id == id_wp_in_time_zone
        || id == id_wp_to_date
        || id == id_wp_zone
        || id == id_wp_find_zone_bang
        || id == rubun_id_aref
        || id == id_wp_civil
        || id == id_wp_utc_p
        || id == id_wp_utc_offset
        || id == id_wp_period_for_utc
        || id == id_wp_current
        || id == id_wp_now
        || id == id_wp_time_now
        || id == id_wp_zone_default
        || id == id_wp_ago
        || id == id_wp_since
        || id == id_wp_until
        || id == id_wp_before
        || id == id_wp_after
        || id == id_wp_from_now
        || id == id_wp_sum
        || id == id_wp_abbreviation
        || id == id_wp_cmp
        || id == id_wp_seconds
        || id == id_wp_minutes
        || id == id_wp_hours
        || id == rubun_id_plus
        || id == rubun_id_minus
        || id == rubun_id_lt
        || id == rubun_id_le
        || id == rubun_id_gt
        || id == rubun_id_ge
    {
        rubun_wave23_tz_epoch = rubun_wave23_tz_epoch.wrapping_add(1);
    }
    if id == id_wp_l
        || id == id_wp_localize
        || id == id_wp_trans_loc_fmt
        || id == id_wp_strftime
        || id == id_wp_enforce_avail
        || id == id_wp_locale_avail
    {
        rubun_wave23_loc_epoch = rubun_wave23_loc_epoch.wrapping_add(1);
    }
    if id == id_wp_association
        || id == id_wp_dep_guard
        || id == id_wp_reader
        || id == id_wp_reset_scope
        || id == id_wp_stale_state
        || id == id_wp_default_scopes
        || id == id_wp_default_scope
        || id == id_wp_default_extensions
        || id == id_wp_extensions
        || id == id_wp_create
    {
        rubun_wave24_assoc_epoch = rubun_wave24_assoc_epoch.wrapping_add(1);
    }
}

#[inline]
unsafe fn rubun_wp_check_stage2_inval(owner: VALUE, id: ID) {
    if (id == id_wp_caller_locations || id == id_wp_each_caller_location) && id != 0 {
        rubun_caller_loc_clean = 0;
    }
    rubun_wp_check_wave23_inval(id);
    rubun_wp_check_struct_inval(owner, false);
    if rubun_str_ops_clean != 0
        && (owner == rb_cString
            || owner == rb_cArray
            || owner == rb_cEnumerator
            || (!nil_p(rubun_mEnumerable_wp) && owner == rubun_mEnumerable_wp))
    {
        if id == rubun_id_strip
            || id == rubun_id_downcase
            || id == rubun_id_upcase
            || id == rubun_id_getbyte
            || id == rubun_id_setbyte
            || id == rubun_id_b
            || id == rubun_id_ascii_only_p
            || id == rubun_id_casecmp
            || id == rubun_id_casecmp_p
            || id == rubun_id_aref
            || id == rubun_id_lshift
            || id == rubun_id_split
            || id == rubun_id_sub
            || id == rubun_id_to_s
            || id == rubun_id_map
            || id == rubun_id_select
            || id == rubun_id_reject
            || id == id_wp_each_line
            || id == id_wp_collect
            || id == id_wp_find
            || id == id_wp_detect
            || id == id_wp_filter
            || id == id_wp_uniq
        {
            rubun_str_ops_clean = 0;
        }
    }
}

unsafe extern "C" fn rubun_wp_mod_method(self_val: VALUE, sym: VALUE) -> VALUE {
    if rubun_installing == 0 && rubun_shim_instance_singleton_p(self_val) == 0 {
        let id = if symbol_p(sym) {
            sym2id(sym)
        } else if nil_p(sym) {
            0
        } else {
            rb_to_id(sym)
        };
        if id == rubun_id_blank_p || id == rubun_id_present_p {
            rubun_as_blank_sealed = 0;
        }
        rubun_wp_check_stage2_inval(self_val, id);
        if rubun_ar_id_has(id) {
            rubun_bump_ar_read_epoch();
        }
        if rubun_guard_id_has(id) {
            rubun_bump_rt_guard_epoch();
        }
        if rubun_aot_id_has(id) {
            rubun_mt_invalidate(self_val, id);
            rubun_bump_epoch_for_class_id(self_val, id);
            crate::patch_rt::rubun_srcloc_clear(self_val, id);
        }
    }
    rb_call_super(1, &sym)
}

unsafe fn rubun_wp_invalidate_method(owner: VALUE, name: VALUE) {
    let id = if symbol_p(name) {
        sym2id(name)
    } else if rb_type_p(name, RUBY_T_STRING) {
        rb_to_id(name)
    } else {
        return;
    };
    if id == rubun_id_blank_p || id == rubun_id_present_p {
        rubun_as_blank_sealed = 0;
    }
    rubun_wp_check_stage2_inval(owner, id);
    if rubun_ar_id_has(id) {
        rubun_bump_ar_read_epoch();
    }
    if rubun_guard_id_has(id) {
        rubun_bump_rt_guard_epoch();
    }
    if rubun_aot_id_has(id) {
        rubun_mt_invalidate(owner, id);
        rubun_bump_epoch_for_class_id(owner, id);
        crate::patch_rt::rubun_srcloc_clear(owner, id);
    }
}

unsafe extern "C" fn rubun_wp_mod_mutator_first(argc: c_int, argv: *mut VALUE, owner: VALUE) -> VALUE {
    let result = rb_call_super_kw(argc, argv, rb_pass_called_keywords());
    if rubun_installing == 0 && argc > 0 && rubun_shim_instance_singleton_p(owner) == 0 {
        rubun_wp_invalidate_method(owner, *argv);
    }
    result
}

unsafe extern "C" fn rubun_wp_mod_mutator(argc: c_int, argv: *mut VALUE, owner: VALUE) -> VALUE {
    let result = rb_call_super_kw(argc, argv, rb_pass_called_keywords());
    if rubun_installing == 0 && rubun_shim_instance_singleton_p(owner) == 0 {
        for i in 0..argc {
            rubun_wp_invalidate_method(owner, *argv.add(i as usize));
        }
    }
    result
}

unsafe extern "C" fn rubun_wp_mod_mixin(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    let r = rb_call_super(argc, argv as *const VALUE);
    if rubun_installing == 0 && rubun_shim_instance_singleton_p(self_val) == 0 {
        rubun_const_epoch = rubun_const_epoch.wrapping_add(1);
        rubun_bump_ar_read_epoch();
        rubun_wp_check_struct_inval(self_val, true);
    }
    if rubun_installing == 0 && rubun_class_was_pinned(self_val) {
        rubun_mixin_epoch = rubun_mixin_epoch.wrapping_add(1u64 << 32);
    }
    r
}

unsafe extern "C" fn rubun_wp_mod_prepend(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    let r = rb_call_super(argc, argv as *const VALUE);
    if rubun_installing == 0 && rubun_shim_instance_singleton_p(self_val) == 0 {
        rubun_mt_invalidate_prepended(self_val, argc, argv as *const VALUE);
        rubun_mixin_epoch = rubun_mixin_epoch.wrapping_add(1u64 << 32);
        rubun_const_epoch = rubun_const_epoch.wrapping_add(1);
        rubun_bump_ar_read_epoch();
        rubun_wp_check_struct_inval(self_val, true);
        if self_val == rb_cString
            || self_val == rb_cArray
            || self_val == rb_cEnumerator
            || (!nil_p(rubun_mEnumerable_wp) && self_val == rubun_mEnumerable_wp)
        {
            rubun_str_ops_clean = 0;
        }
        if self_val == rb_mKernel || self_val == rb_cObject {
            rubun_caller_loc_clean = 0;
        }
    }
    r
}

unsafe extern "C" fn rubun_wp_mod_const(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rubun_installing == 0 && rubun_shim_instance_singleton_p(self_val) == 0 {
        rubun_const_epoch = rubun_const_epoch.wrapping_add(1);
    }
    rb_call_super(argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_wp_singleton_method(self_val: VALUE, sym: VALUE) -> VALUE {
    if rubun_installing == 0 {
        let id = if symbol_p(sym) {
            sym2id(sym)
        } else if nil_p(sym) {
            0
        } else {
            rb_to_id(sym)
        };
        if (id == id_wp_caller_locations || id == id_wp_each_caller_location) && id != 0 {
            rubun_caller_loc_clean = 0;
        }
        rubun_wp_check_wave23_inval(id);
        if rb_type_p(self_val, RUBY_T_CLASS) || rb_type_p(self_val, RUBY_T_MODULE) {
            let scls = rb_singleton_class(self_val);
            if id == rubun_id_blank_p || id == rubun_id_present_p {
                rubun_as_blank_sealed = 0;
            }
            if rubun_ar_id_has(id) {
                rubun_bump_ar_read_epoch();
            }
            if rubun_guard_id_has(id) {
                rubun_bump_rt_guard_epoch();
            }
            if rubun_aot_id_has(id) {
                rubun_mt_invalidate(scls, id);
                rubun_bump_epoch_for_class_id(scls, id);
                crate::patch_rt::rubun_srcloc_clear(scls, id);
            }
            // If a class/module defines custom `def self.method_added` (without calling `super`),
            // prepend our lightweight callback watchpoint onto its singleton class so subsequent
            // method definitions on that class still invalidate AOT caches cleanly.
            if !nil_p(rubun_mModMethodCbWp)
                && (id == id_wp_method_added || id == id_wp_method_removed || id == id_wp_method_undefined)
            {
                let prev_inst = rubun_installing;
                rubun_installing = 1;
                rb_prepend_module(scls, rubun_mModMethodCbWp);
                rubun_installing = prev_inst;
            }
        }
    }
    rb_call_super(1, &sym)
}

unsafe extern "C" fn rubun_wp_require(argc: c_int, argv: *mut VALUE, _self: VALUE) -> VALUE {
    let res = rb_call_super(argc, argv as *const VALUE);
    if rtest(res) && !rubun_in_inc_patch {
        if let Some(f) = rubun_inc_patcher {
            rubun_in_inc_patch = true;
            let path = if argc >= 1 && rb_type_p(*argv, RUBY_T_STRING) {
                *argv
            } else {
                QNIL
            };
            rubun_refresh_runtime_fastpaths();
            f(path);
            rubun_in_inc_patch = false;
        }
    }
    res
}

pub unsafe fn rubun_install_watchpoints() {
    if !wp_installed {
        wp_installed = true;
        rubun_installing = 1;
        let m_rubun = rb_define_module(c"Rubun".as_ptr());
        rubun_mRubun = m_rubun;
        rubun_gc_pin(m_rubun);

        let m_mod_cb_wp = rb_define_module_under(m_rubun, c"ModuleMethodCbWatchpoint".as_ptr());
        rb_define_private_method(m_mod_cb_wp, c"method_added".as_ptr(), rubun_wp_mod_method as *const c_void, 1);
        rb_define_private_method(m_mod_cb_wp, c"method_removed".as_ptr(), rubun_wp_mod_method as *const c_void, 1);
        rb_define_private_method(m_mod_cb_wp, c"method_undefined".as_ptr(), rubun_wp_mod_method as *const c_void, 1);
        rubun_mModMethodCbWp = m_mod_cb_wp;
        rubun_gc_pin(m_mod_cb_wp);
        id_wp_method_added = rb_intern(c"method_added".as_ptr());
        id_wp_method_removed = rb_intern(c"method_removed".as_ptr());
        id_wp_method_undefined = rb_intern(c"method_undefined".as_ptr());
        id_wp_caller_locations = rb_intern(c"caller_locations".as_ptr());
        id_wp_each_caller_location = rb_intern(c"each_caller_location".as_ptr());
        id_wp_each_line = rb_intern(c"each_line".as_ptr());
        id_wp_collect = rb_intern(c"collect".as_ptr());
        id_wp_find = rb_intern(c"find".as_ptr());
        id_wp_detect = rb_intern(c"detect".as_ptr());
        id_wp_filter = rb_intern(c"filter".as_ptr());
        id_wp_uniq = rb_intern(c"uniq".as_ptr());
        id_wp_in_time_zone = rb_intern(c"in_time_zone".as_ptr());
        id_wp_to_date = rb_intern(c"to_date".as_ptr());
        id_wp_zone = rb_intern(c"zone".as_ptr());
        id_wp_find_zone_bang = rb_intern(c"find_zone!".as_ptr());
        id_wp_civil = rb_intern(c"civil".as_ptr());
        id_wp_utc_p = rb_intern(c"utc?".as_ptr());
        id_wp_utc_offset = rb_intern(c"utc_offset".as_ptr());
        id_wp_period_for_utc = rb_intern(c"period_for_utc".as_ptr());
        id_wp_current = rb_intern(c"current".as_ptr());
        id_wp_now = rb_intern(c"now".as_ptr());
        id_wp_time_now = rb_intern(c"time_now".as_ptr());
        id_wp_zone_default = rb_intern(c"zone_default".as_ptr());
        id_wp_ago = rb_intern(c"ago".as_ptr());
        id_wp_since = rb_intern(c"since".as_ptr());
        id_wp_until = rb_intern(c"until".as_ptr());
        id_wp_before = rb_intern(c"before".as_ptr());
        id_wp_after = rb_intern(c"after".as_ptr());
        id_wp_from_now = rb_intern(c"from_now".as_ptr());
        id_wp_sum = rb_intern(c"sum".as_ptr());
        id_wp_abbreviation = rb_intern(c"abbreviation".as_ptr());
        id_wp_cmp = rb_intern(c"<=>".as_ptr());
        id_wp_seconds = rb_intern(c"seconds".as_ptr());
        id_wp_minutes = rb_intern(c"minutes".as_ptr());
        id_wp_hours = rb_intern(c"hours".as_ptr());
        id_wp_l = rb_intern(c"l".as_ptr());
        id_wp_localize = rb_intern(c"localize".as_ptr());
        id_wp_trans_loc_fmt = rb_intern(c"translate_localization_format".as_ptr());
        id_wp_strftime = rb_intern(c"strftime".as_ptr());
        id_wp_enforce_avail = rb_intern(c"enforce_available_locales!".as_ptr());
        id_wp_locale_avail = rb_intern(c"locale_available?".as_ptr());
        id_wp_association = rb_intern(c"association".as_ptr());
        id_wp_dep_guard = rb_intern(c"deprecated_associations_api_guard".as_ptr());
        id_wp_reader = rb_intern(c"reader".as_ptr());
        id_wp_reset_scope = rb_intern(c"reset_scope".as_ptr());
        id_wp_stale_state = rb_intern(c"stale_state".as_ptr());
        id_wp_default_scopes = rb_intern(c"default_scopes".as_ptr());
        id_wp_default_scope = rb_intern(c"default_scope".as_ptr());
        id_wp_default_extensions = rb_intern(c"default_extensions".as_ptr());
        id_wp_extensions = rb_intern(c"extensions".as_ptr());
        id_wp_create = rb_intern(c"create".as_ptr());
        let m_enum = crate::patch_rt::rubun_lookup_const_path(c"Enumerable".as_ptr());
        if rb_type_p(m_enum, RUBY_T_MODULE) {
            rubun_mEnumerable_wp = m_enum;
            rubun_gc_pin(m_enum);
        }
        let c_data = crate::patch_rt::rubun_lookup_const_path(c"Data".as_ptr());
        if rb_type_p(c_data, RUBY_T_CLASS) {
            rubun_cData_wp = c_data;
            rubun_gc_pin(c_data);
        }

        let m_mod_wp = rb_define_module_under(m_rubun, c"ModuleWatchpoint".as_ptr());
        rb_define_method(m_mod_wp, c"include".as_ptr(), rubun_wp_mod_mixin as *const c_void, -1);
        rb_define_method(m_mod_wp, c"prepend".as_ptr(), rubun_wp_mod_prepend as *const c_void, -1);
        rb_define_method(m_mod_wp, c"define_method".as_ptr(), rubun_wp_mod_mutator_first as *const c_void, -1);
        rb_define_method(m_mod_wp, c"alias_method".as_ptr(), rubun_wp_mod_mutator_first as *const c_void, -1);
        rb_define_method(m_mod_wp, c"remove_method".as_ptr(), rubun_wp_mod_mutator as *const c_void, -1);
        rb_define_method(m_mod_wp, c"undef_method".as_ptr(), rubun_wp_mod_mutator as *const c_void, -1);
        rb_define_method(m_mod_wp, c"const_set".as_ptr(), rubun_wp_mod_const as *const c_void, -1);
        rb_define_private_method(m_mod_wp, c"const_added".as_ptr(), rubun_wp_mod_const as *const c_void, -1);
        rb_define_method(m_mod_wp, c"private_constant".as_ptr(), rubun_wp_mod_const as *const c_void, -1);
        rb_define_method(m_mod_wp, c"public_constant".as_ptr(), rubun_wp_mod_const as *const c_void, -1);
        rb_define_method(m_mod_wp, c"autoload".as_ptr(), rubun_wp_mod_const as *const c_void, -1);
        rb_define_private_method(m_mod_wp, c"remove_const".as_ptr(), rubun_wp_mod_const as *const c_void, -1);
        rb_prepend_module(rb_cModule, m_mod_cb_wp);
        rb_prepend_module(rb_cModule, m_mod_wp);

        let m_sing_wp = rb_define_module_under(m_rubun, c"SingletonWatchpoint".as_ptr());
        rb_define_private_method(m_sing_wp, c"singleton_method_added".as_ptr(), rubun_wp_singleton_method as *const c_void, 1);
        rb_define_private_method(m_sing_wp, c"singleton_method_removed".as_ptr(), rubun_wp_singleton_method as *const c_void, 1);
        rb_define_private_method(m_sing_wp, c"singleton_method_undefined".as_ptr(), rubun_wp_singleton_method as *const c_void, 1);
        rb_prepend_module(rb_cBasicObject, m_sing_wp);

        if rubun_inc_patcher.is_some() {
            let m_req_wp = rb_define_module_under(m_rubun, c"RequireWatchpoint".as_ptr());
            rb_define_method(m_req_wp, c"require".as_ptr(), rubun_wp_require as *const c_void, -1);
            rb_prepend_module(rb_mKernel, m_req_wp);
            rb_prepend_module(rb_singleton_class(rb_mKernel), m_req_wp);
        }
        rubun_installing = 0;
        if rubun_disallow_eval != 0 {
            let disallow_rb = c"
module ::RubunDisallowEvalKernel
  def eval(*a, **kw, &b); ::RubunRT.__check_eval; super; end
end
::Kernel.prepend(::RubunDisallowEvalKernel)
module ::RubunDisallowEvalObj
  def instance_eval(*a, &b); ::RubunRT.__check_eval if a.first.is_a?(String); super; end
end
::BasicObject.prepend(::RubunDisallowEvalObj)
module ::RubunDisallowEvalMod
  def class_eval(*a, &b); ::RubunRT.__check_eval if a.first.is_a?(String); super; end
  def module_eval(*a, &b); ::RubunRT.__check_eval if a.first.is_a?(String); super; end
end
::Module.prepend(::RubunDisallowEvalMod)
";
            rb_eval_string(disallow_rb.as_ptr());
        }
    }
}

unsafe fn rubun_init_common(disallow_eval: c_int, sealed_builtins: c_int) {
    static mut INITED: bool = false;
    if INITED {
        return;
    }
    INITED = true;
    rubun_disallow_eval = disallow_eval;
    rubun_sealed_builtins = sealed_builtins;
    mt_ensure_init();

    rubun_pin_static(ptr::addr_of_mut!(rubun_cHWIA));
    rubun_pin_static(ptr::addr_of_mut!(rubun_cRackHeaders));
    rubun_pin_static(ptr::addr_of_mut!(rubun_cOrderedOptions));
    rubun_pin_static(ptr::addr_of_mut!(rubun_cTimeWithZone));
    rubun_pin_static(ptr::addr_of_mut!(rubun_cSafeBuffer));
    rubun_pin_static(ptr::addr_of_mut!(rubun_cARBase));
    rubun_pin_static(ptr::addr_of_mut!(rubun_cActionViewBase));
    rubun_pin_static(ptr::addr_of_mut!(rubun_eEvalError));
    rubun_pin_static(ptr::addr_of_mut!(rubun_mRT));
    rubun_pin_static(ptr::addr_of_mut!(rubun_mModMethodCbWp));

    rubun_top_self = rb_eval_string(c"self".as_ptr());
    rubun_gc_pin(rubun_top_self);

    rubun_fstr_empty = rb_utf8_str_new(c"".as_ptr(), 0);
    rb_obj_freeze(rubun_fstr_empty);
    rubun_gc_pin(rubun_fstr_empty);

    rubun_fstr_true = rb_utf8_str_new(c"true".as_ptr(), 4);
    rb_obj_freeze(rubun_fstr_true);
    rubun_gc_pin(rubun_fstr_true);

    // Startup ABI self-check against compiled <ruby.h> C shim and runtime RUBY_VERSION
    let expected_api = RUBY_API_VER_MAJOR * 10000 + RUBY_API_VER_MINOR * 100 + RUBY_API_VER_TEENY;
    let shim_api = rubun_shim_ruby_api_version();
    if shim_api != expected_api
        || rubun_shim_verify_runtime_ruby_version() == 0
        || rubun_shim_rstring_len(rubun_fstr_true) as isize != rstring_len(rubun_fstr_true)
    {
        rb_raise(
            rb_eRuntimeError,
            c"rubun-rt ABI mismatch between compiled headers and linked libruby".as_ptr(),
        );
    }
    RUBUN_ROBJECT_LAYOUT_OK = rubun_shim_verify_robject_layout() != 0;

    rubun_fstr_false = rb_utf8_str_new(c"false".as_ptr(), 5);
    rb_obj_freeze(rubun_fstr_false);
    rubun_gc_pin(rubun_fstr_false);

    let m_rubun = rb_define_module(c"Rubun".as_ptr());
    rubun_eEvalError = rb_define_class_under(m_rubun, c"EvalError".as_ptr(), rb_eSecurityError);

    rubun_mRT = rb_define_module(c"RubunRT".as_ptr());
    rb_define_singleton_method(rubun_mRT, c"__make_lambda".as_ptr(), rubun_make_lambda_m as *const c_void, 0);
    rb_define_singleton_method(rubun_mRT, c"__fcall_disp".as_ptr(), rubun_fcall_disp_m as *const c_void, -1);
    rb_define_singleton_method(rubun_mRT, c"__method_ev".as_ptr(), rubun_hook_method_event as *const c_void, 2);
    rb_define_singleton_method(rubun_mRT, c"__smethod_ev".as_ptr(), rubun_hook_singleton_event as *const c_void, 2);
    rb_define_singleton_method(rubun_mRT, c"__mixin_ev".as_ptr(), rubun_hook_mixin_event as *const c_void, 1);
    rb_define_singleton_method(rubun_mRT, c"__eval_ev".as_ptr(), rubun_hook_eval_event as *const c_void, 0);
    rb_define_singleton_method(rubun_mRT, c"__check_eval".as_ptr(), rubun_hook_check_eval_allowed as *const c_void, 0);
    rb_define_singleton_method(rubun_mRT, c"__on_require".as_ptr(), rubun_hook_on_require as *const c_void, 1);

    id_imeth = rb_intern(c"instance_method".as_ptr());
    id_owner = rb_intern(c"owner".as_ptr());
    id_source_location = rb_intern(c"source_location".as_ptr());
    id_allocate_m = rb_intern(c"allocate".as_ptr());
    id_visibility_private = rb_intern(c"private".as_ptr());
    id__make_lambda = rb_intern(c"__make_lambda".as_ptr());
    id__fcall_disp = rb_intern(c"__fcall_disp".as_ptr());
    id___send__ = rb_intern(c"__send__".as_ptr());
    id_class_m = rb_intern(c"class".as_ptr());
    id_frozen_p = rb_intern(c"frozen?".as_ptr());
    id_presence = rb_intern(c"presence".as_ptr());
    id_name = rb_intern(c"name".as_ptr());

    rubun_id_plus = rb_intern(c"+".as_ptr());
    rubun_id_minus = rb_intern(c"-".as_ptr());
    rubun_id_mul = rb_intern(c"*".as_ptr());
    rubun_id_div = rb_intern(c"/".as_ptr());
    rubun_id_mod = rb_intern(c"%".as_ptr());
    rubun_id_pow = rb_intern(c"**".as_ptr());
    rubun_id_lt = rb_intern(c"<".as_ptr());
    rubun_id_le = rb_intern(c"<=".as_ptr());
    rubun_id_gt = rb_intern(c">".as_ptr());
    rubun_id_ge = rb_intern(c">=".as_ptr());
    rubun_id_eq = rb_intern(c"==".as_ptr());
    rubun_id_neq = rb_intern(c"!=".as_ptr());
    rubun_id_eqq = rb_intern(c"===".as_ptr());
    rubun_id_cmp = rb_intern(c"<=>".as_ptr());
    rubun_id_lshift = rb_intern(c"<<".as_ptr());
    rubun_id_rshift = rb_intern(c">>".as_ptr());
    rubun_id_band = rb_intern(c"&".as_ptr());
    rubun_id_bor = rb_intern(c"|".as_ptr());
    rubun_id_bxor = rb_intern(c"^".as_ptr());
    rubun_id_uminus = rb_intern(c"-@".as_ptr());
    rubun_id_uplus = rb_intern(c"+@".as_ptr());
    rubun_id_tilde = rb_intern(c"~".as_ptr());
    rubun_id_aref = rb_intern(c"[]".as_ptr());
    hash_identity_predicate = rb_intern(c"compare_by_identity?".as_ptr());
    string_eql_predicate = rb_intern(c"eql?".as_ptr());
    rubun_id_aset = rb_intern(c"[]=".as_ptr());
    rubun_id_to_s = rb_intern(c"to_s".as_ptr());
    rubun_id_to_i = rb_intern(c"to_i".as_ptr());
    rubun_id_to_f = rb_intern(c"to_f".as_ptr());
    rubun_id_to_sym = rb_intern(c"to_sym".as_ptr());
    rubun_id_to_a = rb_intern(c"to_a".as_ptr());
    rubun_id_to_ary = rb_intern(c"to_ary".as_ptr());
    rubun_id_to_h = rb_intern(c"to_h".as_ptr());
    rubun_id_kernel_array = rb_intern(c"Array".as_ptr());
    rubun_id_length = rb_intern(c"length".as_ptr());
    rubun_id_size = rb_intern(c"size".as_ptr());
    rubun_id_bytesize = rb_intern(c"bytesize".as_ptr());
    rubun_id_empty_p = rb_intern(c"empty?".as_ptr());
    rubun_id_any_p = rb_intern(c"any?".as_ptr());
    rubun_id_nil_p = rb_intern(c"nil?".as_ptr());
    rubun_id_zero_p = rb_intern(c"zero?".as_ptr());
    rubun_id_present_p = rb_intern(c"present?".as_ptr());
    rubun_id_blank_p = rb_intern(c"blank?".as_ptr());
    rubun_id_include_p = rb_intern(c"include?".as_ptr());
    rubun_id_start_with_p = rb_intern(c"start_with?".as_ptr());
    rubun_id_end_with_p = rb_intern(c"end_with?".as_ptr());
    rubun_id_index = rb_intern(c"index".as_ptr());
    rubun_id_split = rb_intern(c"split".as_ptr());
    rubun_id_strip = rb_intern(c"strip".as_ptr());
    rubun_id_downcase = rb_intern(c"downcase".as_ptr());
    rubun_id_upcase = rb_intern(c"upcase".as_ptr());
    rubun_id_getbyte = rb_intern(c"getbyte".as_ptr());
    rubun_id_setbyte = rb_intern(c"setbyte".as_ptr());
    rubun_id_b = rb_intern(c"b".as_ptr());
    rubun_id_ascii_only_p = rb_intern(c"ascii_only?".as_ptr());
    rubun_id_casecmp = rb_intern(c"casecmp".as_ptr());
    rubun_id_casecmp_p = rb_intern(c"casecmp?".as_ptr());
    rubun_id_format_fn = rb_intern(c"format".as_ptr());
    rubun_id_dup = rb_intern(c"dup".as_ptr());
    rubun_id_freeze = rb_intern(c"freeze".as_ptr());
    rubun_id_push = rb_intern(c"push".as_ptr());
    rubun_id_pop = rb_intern(c"pop".as_ptr());
    rubun_id_first = rb_intern(c"first".as_ptr());
    rubun_id_last = rb_intern(c"last".as_ptr());
    rubun_id_join = rb_intern(c"join".as_ptr());
    rubun_id_key_p = rb_intern(c"key?".as_ptr());
    rubun_id_fetch = rb_intern(c"fetch".as_ptr());
    rubun_id_delete = rb_intern(c"delete".as_ptr());
    rubun_id_merge = rb_intern(c"merge".as_ptr());
    rubun_id_keys = rb_intern(c"keys".as_ptr());
    rubun_id_values = rb_intern(c"values".as_ptr());
    rubun_id_each = rb_intern(c"each".as_ptr());
    rubun_id_map = rb_intern(c"map".as_ptr());
    rubun_id_select = rb_intern(c"select".as_ptr());
    rubun_id_reject = rb_intern(c"reject".as_ptr());
    rubun_id_new = rb_intern(c"new".as_ptr());
    // Constructor ICs depend on these even when neither method is AOT compiled.
    rubun_aot_id_add(rubun_id_new);
    rubun_aot_id_add(id_allocate_m);
    rubun_id_initialize = rb_intern(c"initialize".as_ptr());
    rubun_id_call = rb_intern(c"call".as_ptr());
    rubun_id_match_p = rb_intern(c"match?".as_ptr());
    rubun_id_match = rb_intern(c"match".as_ptr());
    rubun_id_gsub = rb_intern(c"gsub".as_ptr());
    rubun_id_sub = rb_intern(c"sub".as_ptr());
    rubun_id_is_a_p = rb_intern(c"is_a?".as_ptr());
    rubun_id_respond_to_p = rb_intern(c"respond_to?".as_ptr());
    rubun_id_eval = rb_intern(c"eval".as_ptr());
    rubun_id_instance_eval = rb_intern(c"instance_eval".as_ptr());
    rubun_id_class_eval = rb_intern(c"class_eval".as_ptr());
    rubun_id_module_eval = rb_intern(c"module_eval".as_ptr());
    rubun_id_method_missing = rb_intern(c"method_missing".as_ptr());
    rubun_id_format_percent = rb_intern(c"%".as_ptr());
    rubun_id_match_op = rb_intern(c"=~".as_ptr());
    rubun_id_not_match_op = rb_intern(c"!~".as_ptr());
    rubun_init_set_fast65();
}

pub unsafe fn rubun_rt_init(disallow_eval: c_int, sealed_builtins: c_int) {
    rubun_init_common(disallow_eval, sealed_builtins);
    rubun_install_watchpoints();
    rubun_refresh_runtime_fastpaths();
}

pub unsafe fn rubun_rt_init_deferred(disallow_eval: c_int, sealed_builtins: c_int) {
    rubun_init_common(disallow_eval, sealed_builtins);
}

pub unsafe fn rubun_check_as_blank_sealed() {
    if rb_method_boundp(rb_cString, rubun_id_blank_p, 0) != 0
        && rb_method_boundp(rb_cNilClass, rubun_id_blank_p, 0) != 0
    {
        rubun_as_blank_sealed = 1;
    }
}

/* ── Fast Inline Operators & Sealed Built-ins ───────────────────────────── */

#[inline(never)]
unsafe fn rubun_add_slow(a: VALUE, b: VALUE) -> VALUE {
    let v = crate::fast_wave15::rubun_aot_twz_duration_add(a, b, 1);
    if v != QUNDEF {
        return v;
    }
    rb_funcallv(a, rubun_id_plus, 1, &b)
}

#[inline]
pub unsafe fn rubun_add(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        let x = fix2long(a);
        let y = fix2long(b);
        if let Some(r) = x.checked_add(y) {
            if fixable(r) {
                return long2fix(r);
            }
        }
    }
    if rb_float_type_p(a) && rb_float_type_p(b) {
        return rb_float_new(rfloat_value(a) + rfloat_value(b));
    }
    if exact_str_p(a) && exact_str_p(b) {
        return rb_str_plus(a, b);
    }
    rubun_add_slow(a, b)
}

#[inline(never)]
unsafe fn rubun_sub_slow(a: VALUE, b: VALUE) -> VALUE {
    let v = crate::fast_wave15::rubun_aot_twz_sub(a, b);
    if v != QUNDEF {
        return v;
    }
    let vd = crate::fast_wave15::rubun_aot_twz_duration_add(a, b, -1);
    if vd != QUNDEF {
        return vd;
    }
    rb_funcallv(a, rubun_id_minus, 1, &b)
}

#[inline]
pub unsafe fn rubun_sub(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        let x = fix2long(a);
        let y = fix2long(b);
        if let Some(r) = x.checked_sub(y) {
            if fixable(r) {
                return long2fix(r);
            }
        }
    }
    if rb_float_type_p(a) && rb_float_type_p(b) {
        return rb_float_new(rfloat_value(a) - rfloat_value(b));
    }
    rubun_sub_slow(a, b)
}

#[inline]
pub unsafe fn rubun_mul(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        let x = fix2long(a);
        let y = fix2long(b);
        if let Some(r) = x.checked_mul(y) {
            if fixable(r) {
                return long2fix(r);
            }
        }
    }
    if rb_float_type_p(a) && rb_float_type_p(b) {
        return rb_float_new(rfloat_value(a) * rfloat_value(b));
    }
    rb_funcallv(a, rubun_id_mul, 1, &b)
}

#[inline]
pub unsafe fn rubun_div(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        let y = fix2long(b);
        if y != 0 {
            let x = fix2long(a);
            if !(x == i64::MIN && y == -1) {
                let mut q = x / y;
                let r = x % y;
                if r != 0 && ((x ^ y) < 0) {
                    q -= 1;
                }
                if fixable(q) {
                    return long2fix(q);
                }
            }
        }
    }
    if rb_float_type_p(a) && rb_float_type_p(b) {
        return rb_float_new(rfloat_value(a) / rfloat_value(b));
    }
    rb_funcallv(a, rubun_id_div, 1, &b)
}

#[inline]
pub unsafe fn rubun_mod(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        let y = fix2long(b);
        if y != 0 {
            let x = fix2long(a);
            if !(x == i64::MIN && y == -1) {
                let mut r = x % y;
                if r != 0 && ((r ^ y) < 0) {
                    r += y;
                }
                return long2fix(r);
            }
        }
    }
    rb_funcallv(a, rubun_id_mod, 1, &b)
}

#[inline(never)]
unsafe fn rubun_cmp_slow<const OP: u8>(a: VALUE, b: VALUE) -> VALUE {
    let c = crate::fast_wave15::rubun_aot_twz_cmp(a, b);
    if c != -2 {
        let ok = match OP {
            0 => c < 0,
            1 => c <= 0,
            2 => c > 0,
            _ => c >= 0,
        };
        return if ok { QTRUE } else { QFALSE };
    }
    let mid = match OP {
        0 => rubun_id_lt,
        1 => rubun_id_le,
        2 => rubun_id_gt,
        _ => rubun_id_ge,
    };
    rb_funcallv(a, mid, 1, &b)
}

#[inline]
pub unsafe fn rubun_lt(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        return if (a as isize) < (b as isize) { QTRUE } else { QFALSE };
    }
    if rb_float_type_p(a) && rb_float_type_p(b) {
        return if rfloat_value(a) < rfloat_value(b) { QTRUE } else { QFALSE };
    }
    rubun_cmp_slow::<0>(a, b)
}

#[inline]
pub unsafe fn rubun_le(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        return if (a as isize) <= (b as isize) { QTRUE } else { QFALSE };
    }
    if rb_float_type_p(a) && rb_float_type_p(b) {
        return if rfloat_value(a) <= rfloat_value(b) { QTRUE } else { QFALSE };
    }
    rubun_cmp_slow::<1>(a, b)
}

#[inline]
pub unsafe fn rubun_gt(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        return if (a as isize) > (b as isize) { QTRUE } else { QFALSE };
    }
    if rb_float_type_p(a) && rb_float_type_p(b) {
        return if rfloat_value(a) > rfloat_value(b) { QTRUE } else { QFALSE };
    }
    rubun_cmp_slow::<2>(a, b)
}

#[inline]
pub unsafe fn rubun_ge(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        return if (a as isize) >= (b as isize) { QTRUE } else { QFALSE };
    }
    if rb_float_type_p(a) && rb_float_type_p(b) {
        return if rfloat_value(a) >= rfloat_value(b) { QTRUE } else { QFALSE };
    }
    rubun_cmp_slow::<3>(a, b)
}

#[inline]
pub unsafe fn rubun_eq(a: VALUE, b: VALUE) -> VALUE {
    if a == b {
        if flonum_p(a) || rb_type_p(a, RUBY_T_FLOAT) {
            let d = rfloat_value(a);
            return if d == d { QTRUE } else { QFALSE };
        }
        return QTRUE;
    }
    if fixnum_p(a) && fixnum_p(b) {
        return QFALSE;
    }
    if symbol_p(a) && symbol_p(b) {
        return QFALSE;
    }
    if exact_str_p(a) && exact_str_p(b) {
        return rb_str_equal(a, b);
    }
    if (a == QNIL || a == QTRUE || a == QFALSE) && (b == QNIL || b == QTRUE || b == QFALSE) {
        return QFALSE;
    }
    rb_funcallv(a, rubun_id_eq, 1, &b)
}

#[inline]
pub unsafe fn rubun_neq(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        return if a != b { QTRUE } else { QFALSE };
    }
    if symbol_p(a) && symbol_p(b) {
        return if a != b { QTRUE } else { QFALSE };
    }
    if exact_str_p(a) && exact_str_p(b) {
        return if rtest(rb_str_equal(a, b)) { QFALSE } else { QTRUE };
    }
    rb_funcallv(a, rubun_id_neq, 1, &b)
}

#[inline]
pub unsafe fn rubun_lshift(a: VALUE, b: VALUE) -> VALUE {
    if exact_ary_p(a) && !obj_frozen(a) {
        return rb_ary_push(a, b);
    }
    if exact_str_p(a) && exact_str_p(b) && !obj_frozen(a) {
        return rb_str_concat(a, b);
    }
    if exact_set_p65(a)
        && !obj_frozen(a)
        && set_c_method_stock65(
            rubun_id_lshift,
            ptr::addr_of_mut!(SET_LSHIFT_EP69),
            ptr::addr_of_mut!(SET_LSHIFT_OK69),
        )
    {
        if rubun_shim_set_add(a, b) >= 0 {
            return a;
        }
    }
    rb_funcallv(a, rubun_id_lshift, 1, &b)
}

#[inline]
pub unsafe fn rubun_utf8_buf_new(cap: isize) -> VALUE {
    let s = rb_str_buf_new(cap as c_long);
    rb_enc_associate_index(s, rb_utf8_encindex());
    s
}

#[inline]
pub unsafe fn rubun_interpolation_part(value: VALUE) -> VALUE {
    if rb_type_p(value, RUBY_T_STRING) {
        return value;
    }
    if fixnum_p(value) && rb_method_basic_definition_p(rb_cInteger, rubun_id_to_s) != 0 {
        return value;
    }
    rb_obj_as_string(value)
}

const RUBUN_INTERP_DEFAULT_UTF8: bool =
    RUBY_API_VER_MAJOR > 4 || (RUBY_API_VER_MAJOR == 4 && RUBY_API_VER_MINOR >= 1);

pub unsafe fn rubun_interpolate(parts: &[VALUE]) -> VALUE {
    let mut small = std::mem::MaybeUninit::<[u8; 512]>::uninit();
    let sptr = small.as_mut_ptr() as *mut u8;
    let mut used = 0usize;
    let utf8 = rb_utf8_encindex();
    let ascii = rb_usascii_encindex();
    let mut has_utf8 = false;
    for &part in parts {
        let mut digits = [0u8; 24];
        let bytes = if fixnum_p(part) {
            fmt_i64_bytes(fix2long(part), &mut digits)
        } else {
            let enc = string_encoding_index(part);
            let sl = std::slice::from_raw_parts(rstring_ptr(part), rstring_len(part) as usize);
            if enc == utf8 {
                has_utf8 = true;
                sl
            } else if enc == ascii && is_bytes_all_ascii(sl) {
                sl
            } else {
                return interpolate_long_or_mixed(parts);
            }
        };
        let blen = bytes.len();
        if blen > 512 - used {
            return interpolate_long_or_mixed(parts);
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), sptr.add(used), blen);
        used += blen;
    }
    if RUBUN_INTERP_DEFAULT_UTF8 || has_utf8 {
        rb_utf8_str_new(sptr.cast(), used as c_long)
    } else {
        rb_usascii_str_new(sptr.cast(), used as c_long)
    }
}

#[inline(never)]
unsafe fn interpolate_long_or_mixed(parts: &[VALUE]) -> VALUE {
    let utf8 = rb_utf8_encindex();
    let ascii = rb_usascii_encindex();
    // Fast single-allocation pass for long UTF-8 / 7-bit US-ASCII / Fixnum interpolations
    // (eliminates intermediate Fixnum Ruby Strings and dynamic buffer reallocs).
    let mut total: usize = 0;
    let mut has_utf8 = false;
    let mut all_fast = true;
    for &part in parts {
        if fixnum_p(part) {
            total += 24;
        } else {
            let enc = string_encoding_index(part);
            let len = rstring_len(part) as usize;
            if enc == utf8 {
                has_utf8 = true;
                total += len;
            } else if enc == ascii && is_bytes_all_ascii(std::slice::from_raw_parts(rstring_ptr(part), len)) {
                total += len;
            } else {
                all_fast = false;
                break;
            }
        }
    }
    if all_fast {
        let out = rb_str_buf_new(total as c_long);
        rb_enc_associate_index(out, if RUBUN_INTERP_DEFAULT_UTF8 || has_utf8 { utf8 } else { ascii });
        for &part in parts {
            if fixnum_p(part) {
                let mut digits = [0u8; 24];
                let bytes = fmt_i64_bytes(fix2long(part), &mut digits);
                rb_str_buf_cat(out, bytes.as_ptr().cast(), bytes.len() as c_long);
            } else {
                let len = rstring_len(part) as c_long;
                if len > 0 {
                    rb_str_buf_cat(out, rstring_ptr(part).cast(), len);
                }
            }
        }
        return out;
    }

    if RUBUN_INTERP_DEFAULT_UTF8 {
        // CRuby 4.1+ prepends an empty source-encoding (UTF-8) string literal
        // before concatenating interpolation parts.
        let out = rb_str_buf_new(128);
        rb_enc_associate_index(out, utf8);
        for &part in parts {
            let string = if fixnum_p(part) {
                let mut digits = [0; 24];
                let bytes = fmt_i64_bytes(fix2long(part), &mut digits);
                rb_usascii_str_new(bytes.as_ptr().cast(), bytes.len() as c_long)
            } else {
                part
            };
            rb_str_buf_append(out, string);
        }
        return out;
    }

    let first = parts[0];
    let first_encoding = if fixnum_p(first) { ascii } else { string_encoding_index(first) };
    let out = rb_str_buf_new(128);
    rb_enc_associate_index(out, first_encoding);
    for &part in parts {
        let string = if fixnum_p(part) {
            let mut digits = [0; 24];
            let bytes = fmt_i64_bytes(fix2long(part), &mut digits);
            rb_usascii_str_new(bytes.as_ptr().cast(), bytes.len() as c_long)
        } else {
            part
        };
        let enc = string_encoding_index(string);
        rb_str_buf_append(out, string);
        if enc != ascii && string_encoding_index(out) == ascii {
            rb_enc_associate_index(out, enc);
        }
    }
    out
}

#[inline]
pub unsafe fn rubun_str_append_val(buf: VALUE, v: VALUE) {
    if exact_str_p(v) {
        rb_str_buf_append(buf, v);
        return;
    }
    if fixnum_p(v) {
        let mut tmp = [0u8; 32];
        let n = fix2long(v);
        let neg = n < 0;
        let mut u = if neg { (-(n + 1)) as u64 + 1 } else { n as u64 };
        let mut idx = tmp.len();
        loop {
            idx -= 1;
            tmp[idx] = b'0' + (u % 10) as u8;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        if neg {
            idx -= 1;
            tmp[idx] = b'-';
        }
        rb_str_cat(buf, tmp.as_ptr().add(idx) as *const c_char, (tmp.len() - idx) as c_long);
        return;
    }
    if nil_p(v) {
        return;
    }
    let s = rb_obj_as_string(v);
    rb_str_buf_append(buf, s);
}

#[inline]
pub unsafe fn rubun_to_s(v: VALUE) -> VALUE {
    if exact_str_p(v) {
        return v;
    }
    if nil_p(v) {
        return rubun_fstr_empty;
    }
    if fixnum_p(v) {
        let mut tmp = [0u8; 32];
        let n = fix2long(v);
        let neg = n < 0;
        let mut u = if neg { (-(n + 1)) as u64 + 1 } else { n as u64 };
        let mut idx = tmp.len();
        loop {
            idx -= 1;
            tmp[idx] = b'0' + (u % 10) as u8;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        if neg {
            idx -= 1;
            tmp[idx] = b'-';
        }
        return rb_utf8_str_new(tmp.as_ptr().add(idx) as *const c_char, (tmp.len() - idx) as c_long);
    }
    if symbol_p(v) {
        return rb_sym2str(v);
    }
    if v == QTRUE {
        return rubun_fstr_true;
    }
    if v == QFALSE {
        return rubun_fstr_false;
    }
    rb_funcallv(v, rubun_id_to_s, 0, ptr::null())
}

#[inline]
unsafe fn string_literal_arg<const FROZEN: bool>(literal: VALUE) -> VALUE {
    if FROZEN { literal } else { rb_str_dup(literal) }
}

#[inline]
pub unsafe fn rubun_str_eq_cstr<const FROZEN: bool>(recv: VALUE, lit: *const u8, lit_len: isize, lit_val: VALUE) -> VALUE {
    if exact_str_p(recv) {
        if rstring_len(recv) != lit_len {
            return QFALSE;
        }
        return if libc::memcmp(rstring_ptr(recv) as *const c_void, lit as *const c_void, lit_len as usize) == 0 {
            QTRUE
        } else {
            QFALSE
        };
    }
    if nil_p(recv) || recv == QTRUE || recv == QFALSE || fixnum_p(recv) || symbol_p(recv) {
        return QFALSE;
    }
    rb_equal(recv, string_literal_arg::<FROZEN>(lit_val))
}

#[inline]
pub unsafe fn rubun_str_neq_cstr<const FROZEN: bool>(recv: VALUE, lit: *const u8, lit_len: isize, lit_val: VALUE) -> VALUE {
    if exact_str_p(recv) {
        return if rtest(rubun_str_eq_cstr::<FROZEN>(recv, lit, lit_len, lit_val)) { QFALSE } else { QTRUE };
    }
    let argument = string_literal_arg::<FROZEN>(lit_val);
    rb_funcallv(recv, rb_intern(c"!=".as_ptr()), 1, &argument)
}

static mut ID_ENC_W41: ID = 0;
static mut ID_EQ_W41: ID = 0;
static mut ID_NEQ_W41: ID = 0;
static mut ID_INST_METH_W41: ID = 0;
static mut ID_SRCLOC_W41: ID = 0;
static mut C_ENC_W41: VALUE = QNIL;
static mut ENC_OBJ_BIN_W41: VALUE = QNIL;
static mut ENC_OBJ_UTF8_W41: VALUE = QNIL;
static mut ENC_OBJ_ASCII_W41: VALUE = QNIL;
static mut ENC_IDX_BIN_W41: c_int = -1;
static mut ENC_IDX_UTF8_W41: c_int = -1;
static mut ENC_IDX_ASCII_W41: c_int = -1;
static mut ENC_EPOCH_W41: u64 = u64::MAX;
static mut ENC_FAST_OK_W41: bool = false;

#[cold]
#[inline(never)]
unsafe fn init_str_enc_w41() {
    ID_ENC_W41 = rb_intern(c"encoding".as_ptr());
    ID_EQ_W41 = rb_intern(c"==".as_ptr());
    ID_NEQ_W41 = rb_intern(c"!=".as_ptr());
    ID_INST_METH_W41 = rb_intern(c"instance_method".as_ptr());
    ID_SRCLOC_W41 = rb_intern(c"source_location".as_ptr());
    let c_enc = rb_const_get(rb_cObject, rb_intern(c"Encoding".as_ptr()));
    C_ENC_W41 = c_enc;
    ENC_OBJ_BIN_W41 = rb_const_get(c_enc, rb_intern(c"BINARY".as_ptr()));
    ENC_OBJ_UTF8_W41 = rb_const_get(c_enc, rb_intern(c"UTF_8".as_ptr()));
    ENC_OBJ_ASCII_W41 = rb_const_get(c_enc, rb_intern(c"US_ASCII".as_ptr()));
    ENC_IDX_BIN_W41 = rb_ascii8bit_encindex();
    ENC_IDX_UTF8_W41 = rb_utf8_encindex();
    ENC_IDX_ASCII_W41 = rb_usascii_encindex();
}

#[cold]
#[inline(never)]
unsafe fn refresh_str_enc_epoch_w41(ep: u64) -> bool {
    let is_c_meth = |cls: VALUE, id: ID| -> bool {
        let sym = id2sym(id);
        let um = rb_funcallv(cls, ID_INST_METH_W41, 1, &sym);
        nil_p(rb_funcallv(um, ID_SRCLOC_W41, 0, ptr::null()))
    };
    let ok = is_c_meth(rb_cString, ID_ENC_W41)
        && is_c_meth(C_ENC_W41, ID_EQ_W41)
        && is_c_meth(C_ENC_W41, ID_NEQ_W41);
    ENC_FAST_OK_W41 = ok;
    ENC_EPOCH_W41 = ep;
    ok
}

/// Wave 41-6: Fast `s.encoding ==/!= Encoding::BINARY|UTF_8|US_ASCII` (zero dispatch when unmodified).
#[inline]
pub unsafe fn rubun_str_enc_cmp_const<const NEQ: bool, const TARGET_KIND: u8>(
    recv: VALUE,
    rhs: VALUE,
) -> VALUE {
    if ID_ENC_W41 == 0 {
        init_str_enc_w41();
    }
    if exact_str_p(recv) {
        let (exp_obj, exp_idx) = match TARGET_KIND {
            0 => (ENC_OBJ_BIN_W41, ENC_IDX_BIN_W41),
            1 => (ENC_OBJ_UTF8_W41, ENC_IDX_UTF8_W41),
            _ => (ENC_OBJ_ASCII_W41, ENC_IDX_ASCII_W41),
        };
        if rhs == exp_obj {
            let ep = rubun_epoch_for_id(ID_ENC_W41)
                .wrapping_add(rubun_epoch_for_id(ID_EQ_W41))
                .wrapping_add(rubun_epoch_for_id(ID_NEQ_W41));
            let ok = if ep == ENC_EPOCH_W41 {
                ENC_FAST_OK_W41
            } else {
                refresh_str_enc_epoch_w41(ep)
            };
            if ok {
                let is_eq = rb_enc_get_index(recv) == exp_idx;
                return if is_eq ^ NEQ { QTRUE } else { QFALSE };
            }
        }
    }
    let enc = rb_funcallv(recv, ID_ENC_W41, 0, ptr::null());
    if NEQ {
        rb_funcallv(enc, ID_NEQ_W41, 1, &rhs)
    } else {
        rb_funcallv(enc, ID_EQ_W41, 1, &rhs)
    }
}

/* Wave 65: Ruby 4.0 core Set C-API fastpaths (portable no-op on Ruby 3.x). */
static mut RUBUN_C_SET65: VALUE = QNIL;
static mut SET_INCLUDE_EP65: u64 = u64::MAX;
static mut SET_INCLUDE_OK65: bool = false;
static mut SET_SIZE_EP65: u64 = u64::MAX;
static mut SET_SIZE_OK65: bool = false;
static mut SET_LENGTH_EP65: u64 = u64::MAX;
static mut SET_LENGTH_OK65: bool = false;
static mut SET_EMPTY_EP65: u64 = u64::MAX;
static mut SET_EMPTY_OK65: bool = false;
static mut SET_LSHIFT_EP69: u64 = u64::MAX;
static mut SET_LSHIFT_OK69: bool = false;

unsafe fn rubun_init_set_fast65() {
    let cs = rubun_shim_cSet();
    if !nil_p(cs) {
        RUBUN_C_SET65 = cs;
        rubun_gc_pin_class(cs);
        rubun_aot_id_add(rubun_id_include_p);
        rubun_aot_id_add(rubun_id_size);
        rubun_aot_id_add(rubun_id_length);
        rubun_aot_id_add(rubun_id_empty_p);
        rubun_aot_id_add(rubun_id_lshift);
    }
}

#[inline]
unsafe fn exact_set_p65(v: VALUE) -> bool {
    !special_const_p(v) && !nil_p(RUBUN_C_SET65) && rbasic_class(v) == RUBUN_C_SET65
}

#[inline]
unsafe fn set_c_method_stock65(mid: ID, ep_slot: *mut u64, ok_slot: *mut bool) -> bool {
    let ep = rubun_epoch_for_id(mid).wrapping_add(rubun_mixin_epoch);
    if *ep_slot == ep {
        return *ok_slot;
    }
    let sym = id2sym(mid);
    let um = rb_funcallv(RUBUN_C_SET65, id_imeth, 1, &sym);
    let ok = rb_funcallv(um, id_owner, 0, ptr::null()) == RUBUN_C_SET65
        && nil_p(crate::patch_rt::rubun_raw_source_location(um));
    *ep_slot = ep;
    *ok_slot = ok;
    ok
}

#[inline]
fn bytes_contains_memchr65(hay: &[u8], ndl: &[u8]) -> bool {
    let m = ndl.len();
    if m == 0 {
        return true;
    }
    if m > hay.len() {
        return false;
    }
    if m == 1 {
        return unsafe {
            !libc::memchr(hay.as_ptr() as *const c_void, ndl[0] as c_int, hay.len()).is_null()
        };
    }
    let b0 = ndl[0];
    let last = ndl[m - 1];
    let limit = hay.len() - m + 1;
    let mut pos = 0usize;
    while pos < limit {
        let p = unsafe {
            libc::memchr(
                hay.as_ptr().add(pos) as *const c_void,
                b0 as c_int,
                limit - pos,
            )
        };
        if p.is_null() {
            return false;
        }
        let idx = (p as usize) - (hay.as_ptr() as usize);
        if hay[idx + m - 1] == last && &hay[idx..idx + m] == ndl {
            return true;
        }
        pos = idx + 1;
    }
    false
}

#[inline]
pub unsafe fn rubun_length(v: VALUE) -> VALUE {
    if exact_str_p(v) {
        return long2fix(rb_str_strlen(v) as i64);
    }
    if exact_ary_p(v) {
        return long2fix(rarray_len(v) as i64);
    }
    if exact_hash_p(v) {
        return long2fix(rhash_size(v) as i64);
    }
    if exact_set_p65(v)
        && set_c_method_stock65(
            rubun_id_length,
            ptr::addr_of_mut!(SET_LENGTH_EP65),
            ptr::addr_of_mut!(SET_LENGTH_OK65),
        )
    {
        return long2fix(rubun_shim_set_size(v) as i64);
    }
    rb_funcallv(v, rubun_id_length, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_size(v: VALUE) -> VALUE {
    if exact_str_p(v) {
        return long2fix(rb_str_strlen(v) as i64);
    }
    if exact_ary_p(v) {
        return long2fix(rarray_len(v) as i64);
    }
    if exact_hash_p(v) {
        return long2fix(rhash_size(v) as i64);
    }
    if exact_set_p65(v)
        && set_c_method_stock65(
            rubun_id_size,
            ptr::addr_of_mut!(SET_SIZE_EP65),
            ptr::addr_of_mut!(SET_SIZE_OK65),
        )
    {
        return long2fix(rubun_shim_set_size(v) as i64);
    }
    rb_funcallv(v, rubun_id_size, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_bytesize(v: VALUE) -> VALUE {
    if exact_str_p(v) {
        return long2fix(rstring_len(v) as i64);
    }
    rb_funcallv(v, rubun_id_bytesize, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_empty_p(v: VALUE) -> VALUE {
    if exact_str_p(v) {
        return if rstring_len(v) == 0 { QTRUE } else { QFALSE };
    }
    if exact_ary_p(v) {
        return if rarray_len(v) == 0 { QTRUE } else { QFALSE };
    }
    if exact_hash_p(v) {
        return if rhash_empty_p(v) { QTRUE } else { QFALSE };
    }
    if exact_set_p65(v)
        && set_c_method_stock65(
            rubun_id_empty_p,
            ptr::addr_of_mut!(SET_EMPTY_EP65),
            ptr::addr_of_mut!(SET_EMPTY_OK65),
        )
    {
        return if rubun_shim_set_size(v) == 0 { QTRUE } else { QFALSE };
    }
    rb_funcallv(v, rubun_id_empty_p, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_any0(v: VALUE) -> VALUE {
    if exact_ary_p(v) && rb_method_basic_definition_p(rb_cArray, rubun_id_any_p) != 0 {
        let n = rarray_len(v);
        let p = rarray_const_ptr(v);
        for i in 0..n {
            if rtest(*p.offset(i)) {
                return QTRUE;
            }
        }
        return QFALSE;
    }
    if exact_hash_p(v) && rb_method_basic_definition_p(rb_cHash, rubun_id_any_p) != 0 {
        return if rhash_empty_p(v) { QFALSE } else { QTRUE };
    }
    rb_funcallv(v, rubun_id_any_p, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_nil_p(x: VALUE) -> VALUE {
    if nil_p(x) {
        return QTRUE;
    }
    if special_const_p(x) || exact_str_p(x) || exact_ary_p(x) || exact_hash_p(x) {
        return QFALSE;
    }
    if rb_method_basic_definition_p(rb_class_of(x), rubun_id_nil_p) == 0 {
        return rb_funcallv(x, rubun_id_nil_p, 0, ptr::null());
    }
    QFALSE
}

#[inline]
pub unsafe fn rubun_zero_p(v: VALUE) -> VALUE {
    if fixnum_p(v) {
        return if v == int2fix(0) { QTRUE } else { QFALSE };
    }
    if rb_float_type_p(v) {
        return if rfloat_value(v) == 0.0 { QTRUE } else { QFALSE };
    }
    rb_funcallv(v, rubun_id_zero_p, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_lower_ascii_key(key: VALUE) -> VALUE {
    let len = rstring_len(key) as usize;
    let p = rstring_ptr(key);
    let mut has_upper = false;
    for i in 0..len {
        let c = *p.add(i);
        if c > 0x7f {
            return QUNDEF;
        }
        if c >= b'A' && c <= b'Z' {
            has_upper = true;
        }
    }
    if !has_upper {
        return key;
    }
    if len <= 128 {
        let mut buf = [0u8; 128];
        for i in 0..len {
            let c = *p.add(i);
            buf[i] = if c >= b'A' && c <= b'Z' { c | 0x20 } else { c };
        }
        return rb_utf8_str_new(buf.as_ptr() as *const c_char, len as c_long);
    }
    QUNDEF
}

// A mutable literal must be materialized if an override or the hash default can
// observe it. For a normal Hash hit, CRuby compares ordinary String keys by
// their contents and the temporary object never escapes.
#[inline]
pub unsafe fn rubun_aref_mutable_literal(recv: VALUE, literal: VALUE) -> VALUE {
    if exact_hash_p(recv)
        && rb_method_basic_definition_p(rb_cHash, rubun_id_aref) != 0
        && rb_method_basic_definition_p(rb_cString, string_eql_predicate) != 0
        && rb_method_basic_definition_p(rb_cHash, hash_identity_predicate) != 0
        && !rtest(rb_funcallv(recv, hash_identity_predicate, 0, ptr::null()))
    {
        let hit = rb_hash_lookup2(recv, literal, QUNDEF);
        if hit != QUNDEF {
            return hit;
        }
        let key = rb_str_dup(literal);
        return rb_hash_aref(recv, key);
    }
    let key = rb_str_dup(literal);
    rb_funcallv_public(recv, rubun_id_aref, 1, &key)
}

#[inline]
pub unsafe fn rubun_aref1(recv: VALUE, k: VALUE) -> VALUE {
    if !special_const_p(recv) {
        let cls = rbasic_class(recv);
        if cls == rb_cHash {
            return rb_hash_aref(recv, k);
        }
        if cls == rb_cArray && fixnum_p(k) {
            let mut idx = fix2long(k) as isize;
            let len = rarray_len(recv);
            if idx < 0 {
                idx += len;
            }
            if idx >= 0 && idx < len {
                return rarray_aref(recv, idx);
            }
            return QNIL;
        }
        if cls == rubun_cHWIA {
            let kk = if symbol_p(k) { rb_sym2str(k) } else { k };
            return rb_hash_aref(recv, kk);
        }
        if cls == rubun_cRackHeaders && exact_str_p(k) {
            let lk = rubun_lower_ascii_key(k);
            if lk != QUNDEF {
                return rb_hash_aref(recv, lk);
            }
        }
        if cls == rubun_cOrderedOptions {
            let kk = if symbol_p(k) {
                k
            } else if exact_str_p(k) {
                rb_str_intern(k)
            } else {
                QUNDEF
            };
            if kk != QUNDEF {
                return rb_hash_aref(recv, kk);
            }
        }
    }
    rb_funcallv(recv, rubun_id_aref, 1, &k)
}

#[inline]
pub unsafe fn rubun_aref2(recv: VALUE, a0: VALUE, a1: VALUE) -> VALUE {
    if !special_const_p(recv) && fixnum_p(a0) && fixnum_p(a1) {
        let cls = rbasic_class(recv);
        if cls == rb_cString {
            return rb_str_substr(recv, fix2long(a0) as c_long, fix2long(a1) as c_long);
        }
        if cls == rb_cArray {
            let mut beg = fix2long(a0) as c_long;
            let len = fix2long(a1) as c_long;
            if beg < 0 {
                beg += rarray_len(recv) as c_long;
                if beg < 0 {
                    return QNIL;
                }
            }
            return rb_ary_subseq(recv, beg, len);
        }
    }
    let av = [a0, a1];
    rb_funcallv(recv, rubun_id_aref, 2, av.as_ptr())
}

#[inline]
pub unsafe fn rubun_aset2(recv: VALUE, k: VALUE, val: VALUE) -> VALUE {
    if !special_const_p(recv) && !obj_frozen(recv) {
        let cls = rbasic_class(recv);
        if cls == rb_cHash {
            rb_hash_aset(recv, k, val);
            return val;
        }
        if cls == rb_cArray && fixnum_p(k) {
            let idx = fix2long(k);
            if idx >= 0 {
                rb_ary_store(recv, idx as c_long, val);
                return val;
            }
        }
    }
    let av = [k, val];
    rb_funcallv(recv, rubun_id_aset, 2, av.as_ptr());
    val
}

#[inline]
pub unsafe fn rubun_literal_array_includes(values: &[VALUE], needle: VALUE) -> VALUE {
    if rb_method_basic_definition_p(rb_cArray, rubun_id_include_p) != 0 {
        for &value in values {
            if value == needle || rtest(rb_equal(value, needle)) {
                return QTRUE;
            }
        }
        return QFALSE;
    }
    let array = rb_ary_new_from_values(values.len() as c_long, values.as_ptr());
    // Like CRuby's opt_newarray_send / opt_duparray_send instructions, call
    // a replacement implementation with the materialized, mutable receiver.
    rb_funcallv(array, rubun_id_include_p, 1, &needle)
}

#[inline]
pub unsafe fn rubun_include_p(recv: VALUE, arg: VALUE) -> VALUE {
    if exact_ary_p(recv) {
        if rb_method_basic_definition_p(rb_cArray, rubun_id_include_p) != 0
            && rb_method_boundp(rb_cArray, rubun_id_include_p, 3) == 1
        {
            return rb_ary_includes(recv, arg);
        }
        return rb_funcallv_public(recv, rubun_id_include_p, 1, &arg);
    }
    if exact_hash_p(recv) {
        return if rb_hash_lookup2(recv, arg, QUNDEF) != QUNDEF { QTRUE } else { QFALSE };
    }
    if exact_set_p65(recv)
        && set_c_method_stock65(
            rubun_id_include_p,
            ptr::addr_of_mut!(SET_INCLUDE_EP65),
            ptr::addr_of_mut!(SET_INCLUDE_OK65),
        )
    {
        let hit = rubun_shim_set_lookup(recv, arg);
        if hit >= 0 {
            return if hit != 0 { QTRUE } else { QFALSE };
        }
    }
    if exact_str_p(recv) && exact_str_p(arg) {
        let n = rstring_len(recv) as usize;
        let m = rstring_len(arg) as usize;
        if m == 0 {
            return QTRUE;
        }
        if m > n {
            return QFALSE;
        }
        let hay = std::slice::from_raw_parts(rstring_ptr(recv), n);
        let ndl = std::slice::from_raw_parts(rstring_ptr(arg), m);
        return if bytes_contains_memchr65(hay, ndl) { QTRUE } else { QFALSE };
    }
    rb_funcallv(recv, rubun_id_include_p, 1, &arg)
}

#[inline]
pub unsafe fn rubun_key_p(recv: VALUE, k: VALUE) -> VALUE {
    if exact_hash_p(recv) {
        return if rb_hash_lookup2(recv, k, QUNDEF) != QUNDEF { QTRUE } else { QFALSE };
    }
    if !special_const_p(recv) && rbasic_class(recv) == rubun_cHWIA {
        let kk = if symbol_p(k) { rb_sym2str(k) } else { k };
        return if rb_hash_lookup2(recv, kk, QUNDEF) != QUNDEF { QTRUE } else { QFALSE };
    }
    rb_funcallv(recv, rubun_id_key_p, 1, &k)
}

#[inline]
pub unsafe fn rubun_fetch2(recv: VALUE, k: VALUE, def: VALUE) -> VALUE {
    if exact_hash_p(recv) {
        let v = rb_hash_lookup2(recv, k, QUNDEF);
        return if v != QUNDEF { v } else { def };
    }
    let av = [k, def];
    rb_funcallv(recv, rubun_id_fetch, 2, av.as_ptr())
}

#[inline]
pub unsafe fn rubun_delete1(recv: VALUE, k: VALUE) -> VALUE {
    if exact_hash_p(recv) && !obj_frozen(recv) {
        return rb_hash_delete(recv, k);
    }
    rb_funcallv(recv, rubun_id_delete, 1, &k)
}

#[inline]
pub unsafe fn rubun_start_with_p(recv: VALUE, pref: VALUE) -> VALUE {
    if exact_str_p(recv) && exact_str_p(pref) {
        let n = rstring_len(recv) as usize;
        let m = rstring_len(pref) as usize;
        if m > n {
            return QFALSE;
        }
        return if libc::memcmp(rstring_ptr(recv) as *const c_void, rstring_ptr(pref) as *const c_void, m) == 0 {
            QTRUE
        } else {
            QFALSE
        };
    }
    rb_funcallv(recv, rubun_id_start_with_p, 1, &pref)
}

#[inline]
pub unsafe fn rubun_end_with_p(recv: VALUE, suf: VALUE) -> VALUE {
    if exact_str_p(recv) && exact_str_p(suf) {
        let n = rstring_len(recv) as usize;
        let m = rstring_len(suf) as usize;
        if m > n {
            return QFALSE;
        }
        return if libc::memcmp(
            rstring_ptr(recv).add(n - m) as *const c_void,
            rstring_ptr(suf) as *const c_void,
            m,
        ) == 0
        {
            QTRUE
        } else {
            QFALSE
        };
    }
    rb_funcallv(recv, rubun_id_end_with_p, 1, &suf)
}

/// A regex can raise for malformed bytes anywhere in the string, including after visible text.
#[inline]
pub(crate) unsafe fn rubun_ascii_string_blank(string: VALUE) -> Option<VALUE> {
    let len = rstring_len(string) as usize;
    if len == 0 {
        return Some(QTRUE);
    }
    let mut range = rb_enc_coderange(string);
    if range == RUBY_ENC_CODERANGE_UNKNOWN {
        range = rb_enc_str_coderange(string) as usize;
    }
    let bytes = std::slice::from_raw_parts(rstring_ptr(string), len);
    if range == RUBY_ENC_CODERANGE_7BIT {
        return Some(if bytes.iter().all(|byte| matches!(*byte, b' ' | 9..=13)) { QTRUE } else { QFALSE });
    }
    // In a validated UTF-8 or binary string an ASCII nonspace prefix decides the result.
    if range == RUBY_ENC_CODERANGE_VALID && matches!(bytes[0], 0x21..=0x7f) {
        let encoding = string_encoding_index(string);
        if encoding == rb_utf8_encindex() || encoding == rb_ascii8bit_encindex() {
            return Some(QFALSE);
        }
    }
    None
}

#[inline]
pub unsafe fn rubun_blank_p(v: VALUE) -> VALUE {
    if rubun_as_blank_sealed != 0 {
        if v == QNIL || v == QFALSE {
            return QTRUE;
        }
        if v == QTRUE || fixnum_p(v) || flonum_p(v) {
            return QFALSE;
        }
        if exact_str_p(v) {
            if let Some(blank) = rubun_ascii_string_blank(v) {
                return blank;
            }
        }
        if exact_ary_p(v) {
            return if rarray_len(v) == 0 { QTRUE } else { QFALSE };
        }
        if exact_hash_p(v) {
            return if rhash_empty_p(v) { QTRUE } else { QFALSE };
        }
    }
    rb_funcallv(v, rubun_id_blank_p, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_present_p(v: VALUE) -> VALUE {
    if rubun_as_blank_sealed != 0 {
        return if rtest(rubun_blank_p(v)) { QFALSE } else { QTRUE };
    }
    rb_funcallv(v, rubun_id_present_p, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_presence(v: VALUE) -> VALUE {
    if rubun_as_blank_sealed != 0 {
        return if rtest(rubun_present_p(v)) { v } else { QNIL };
    }
    rb_funcallv(v, id_presence, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_ary_push1(a: VALUE, v: VALUE) -> VALUE {
    if exact_ary_p(a) && !obj_frozen(a) {
        return rb_ary_push(a, v);
    }
    rb_funcallv(a, rubun_id_push, 1, &v)
}

#[inline]
pub unsafe fn rubun_ary_join1(a: VALUE, sep: VALUE) -> VALUE {
    if exact_ary_p(a) {
        return rb_ary_join(a, sep);
    }
    rb_funcallv(a, rubun_id_join, 1, &sep)
}

#[inline]
pub unsafe fn rubun_sym_name(v: VALUE) -> VALUE {
    if symbol_p(v) {
        return rb_sym2str(v);
    }
    rb_funcallv(v, id_name, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_obj_class(v: VALUE) -> VALUE {
    if special_const_p(v) || exact_str_p(v) || exact_ary_p(v) || exact_hash_p(v) {
        return rb_class_of(v);
    }
    if rb_method_basic_definition_p(rb_class_of(v), id_class_m) != 0 {
        return rb_obj_class(v);
    }
    rb_funcallv(v, id_class_m, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_frozen_p(v: VALUE) -> VALUE {
    if special_const_p(v) || exact_str_p(v) || exact_ary_p(v) || exact_hash_p(v) {
        return if obj_frozen(v) { QTRUE } else { QFALSE };
    }
    if rb_method_basic_definition_p(rb_class_of(v), id_frozen_p) != 0 {
        return if obj_frozen(v) { QTRUE } else { QFALSE };
    }
    rb_funcallv(v, id_frozen_p, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_is_a_p(recv: VALUE, mod_val: VALUE) -> VALUE {
    if rb_method_basic_definition_p(rb_class_of(recv), rubun_id_is_a_p) != 0 {
        rb_obj_is_kind_of(recv, mod_val)
    } else {
        rb_funcallv(recv, rubun_id_is_a_p, 1, &mod_val)
    }
}

#[inline]
pub unsafe fn rubun_case_eq(pattern: VALUE, val: VALUE) -> VALUE {
    if rb_type_p(pattern, RUBY_T_CLASS) || rb_type_p(pattern, RUBY_T_MODULE) {
        if rb_method_basic_definition_p(rb_class_of(pattern), rubun_id_eqq) != 0 {
            return rb_obj_is_kind_of(val, pattern);
        }
        return rb_funcallv(pattern, rubun_id_eqq, 1, &val);
    }
    if symbol_p(pattern) || fixnum_p(pattern) || nil_p(pattern) || pattern == QTRUE || pattern == QFALSE {
        return if pattern == val { QTRUE } else { QFALSE };
    }
    if exact_str_p(pattern) && exact_str_p(val) {
        return rubun_eq(pattern, val);
    }
    rb_funcallv(pattern, rubun_id_eqq, 1, &val)
}

/* ── Closure Env, Multi-Assign, Kwargs, Hash Merge, Eval, Block Callers ─── */

#[inline]
pub unsafe fn rubun_env_new(count: c_int, self_val: VALUE) -> VALUE {
    let a = rb_ary_hidden_new(count as c_long);
    rb_ary_store(a, (count - 1) as c_long, QNIL);
    rarray_aset(a, 0, self_val);
    a
}

#[inline]
pub unsafe fn rubun_env_get(env_obj: VALUE, idx: isize) -> VALUE {
    rarray_aref(env_obj, idx)
}

#[inline]
pub unsafe fn rubun_env_set(env_obj: VALUE, idx: isize, val: VALUE) -> VALUE {
    rarray_aset(env_obj, idx, val);
    val
}

pub unsafe fn rubun_concat_splat(out: VALUE, value: VALUE) {
    if nil_p(value) { return; }
    let ary = rb_check_convert_type(value, RUBY_T_ARRAY as c_int, c"Array".as_ptr(), c"to_a".as_ptr());
    if nil_p(ary) { rb_ary_push(out, value); } else { rb_ary_concat(out, ary); }
}

pub unsafe fn rubun_to_ary_for_masgn(v: VALUE) -> VALUE {
    if exact_ary_p(v) {
        return v;
    }
    let a = rb_check_array_type(v);
    if !nil_p(a) {
        return a;
    }
    rb_ary_new_from_values(1, &v)
}

/// Wave 50 (P1): Zero-allocation keyword extraction when there is no `**kwrest`.
/// Reads directly via `rb_hash_lookup2` without mutating or duping `kw_hash`, and
/// only falls back to `rb_get_kwargs(rb_hash_dup(kw_hash), ...)` on ArgumentError.
#[inline(never)]
pub unsafe fn rubun_extract_kwargs_no_rest(
    kw_hash: VALUE,
    ids: *const ID,
    req_count: c_int,
    opt_count: c_int,
    values: *mut VALUE,
) {
    if nil_p(kw_hash) {
        if req_count == 0 {
            return;
        }
        rb_get_kwargs(QNIL, ids, req_count, opt_count, values);
        return;
    }
    if rb_type_p(kw_hash, RUBY_T_HASH) {
        let total = (req_count + opt_count) as usize;
        let mut matched: usize = 0;
        let mut ok = true;
        for i in 0..total {
            let v = rb_hash_lookup2(kw_hash, id2sym(*ids.add(i)), QUNDEF);
            if v != QUNDEF {
                *values.add(i) = v;
                matched += 1;
            } else if i < (req_count as usize) {
                ok = false;
                break;
            }
        }
        if ok && (rhash_size(kw_hash) as usize) == matched {
            return;
        }
    }
    let kw_rest = if nil_p(kw_hash) { QNIL } else { rb_hash_dup(kw_hash) };
    rb_get_kwargs(kw_rest, ids, req_count, opt_count, values);
}

pub unsafe fn rubun_kw_extract(argc: c_int, argv: *mut VALUE, out_kw_hash: *mut VALUE) -> VALUE {
    if argc > 0 && rb_keyword_given_p() != 0 {
        let last = *argv.offset((argc - 1) as isize);
        if rb_type_p(last, RUBY_T_HASH) {
            *out_kw_hash = last;
            return long2fix((argc - 1) as i64);
        }
    }
    *out_kw_hash = QNIL;
    long2fix(argc as i64)
}

pub unsafe fn rubun_kw_get(kw_hash: VALUE, sym_key: VALUE, def_val: VALUE) -> VALUE {
    if nil_p(kw_hash) {
        return def_val;
    }
    let v = rb_hash_lookup2(kw_hash, sym_key, QUNDEF);
    if v == QUNDEF { def_val } else { v }
}

pub unsafe fn rubun_kw_get_req(kw_hash: VALUE, sym_key: VALUE, name: *const c_char) -> VALUE {
    if !nil_p(kw_hash) {
        let v = rb_hash_lookup2(kw_hash, sym_key, QUNDEF);
        if v != QUNDEF {
            return v;
        }
    }
    rb_raise(rb_eArgError, c"missing keyword: :%s".as_ptr(), name);
}

unsafe extern "C" fn hash_merge_i(key: VALUE, val: VALUE, dst: VALUE) -> c_int {
    rb_hash_aset(dst, key, val);
    ST_CONTINUE
}

pub unsafe fn rubun_hash_merge_bang(dst: VALUE, src: VALUE) {
    if nil_p(src) {
        return;
    }
    if rb_type_p(src, RUBY_T_HASH) {
        rb_hash_foreach(src, hash_merge_i, dst);
    } else {
        let h = rb_funcallv(src, rubun_id_to_h, 0, ptr::null());
        if rb_type_p(h, RUBY_T_HASH) {
            rb_hash_foreach(h, hash_merge_i, dst);
        }
    }
}

pub unsafe fn rubun_eval_call(recv: VALUE, id: ID, argc: c_int, argv: *mut VALUE) -> VALUE {
    if rubun_disallow_eval != 0 && argc > 0 && rb_type_p(*argv, RUBY_T_STRING) {
        rb_raise(
            rubun_eEvalError,
            c"Code generation from strings disallowed (--disallow-code-generation-from-strings)".as_ptr(),
        );
    }
    let res = rb_funcallv(recv, id, argc, argv as *const VALUE);
    rubun_mixin_epoch = rubun_mixin_epoch.wrapping_add(1u64 << 32);
    rubun_const_epoch = rubun_const_epoch.wrapping_add(1);
    res
}

unsafe extern "C" fn yield_hash_pair(key: VALUE, value: VALUE, _data: VALUE) -> c_int {
    rb_yield_values2(2, [key, value].as_ptr());
    ST_CONTINUE
}

unsafe extern "C" fn yield_hash_pairs(_rt: VALUE, hash: VALUE) -> VALUE {
    rb_hash_foreach(hash, yield_hash_pair, 0);
    hash
}

#[cold]
#[inline(never)]
unsafe fn install_hash_pair_yielder() {
    // Only applications with a native two-parameter Hash iterator need a Ruby frame here.
    id_hash_pair_block = rb_intern(c"__each_hash_pair".as_ptr());
    rb_define_private_method(rb_singleton_class(rubun_mRT), c"__each_hash_pair".as_ptr(), yield_hash_pairs as *const c_void, 1);
}

// CRuby recognizes a two-argument ISeq block and yields the key and value separately.
// A native block has no ISeq arity, so ordinary Hash#each would allocate a pair per entry.
pub unsafe fn rubun_hash_pair_block(hash: VALUE, mid: ID, cb: RbBlockCallFunc, data: VALUE) -> VALUE {
    if rb_class_of(hash) == rb_cHash && rb_method_basic_definition_p(rb_cHash, mid) != 0
        && rb_method_boundp(rb_cHash, mid, 3) == 1
    {
        if id_hash_pair_block == 0 {
            install_hash_pair_yielder();
        }
        return rb_block_call(rubun_mRT, id_hash_pair_block, 1, &hash, cb, data);
    }
    rb_block_call_kw(hash, mid, 0, ptr::null(), cb, data, RB_NO_KEYWORDS)
}

pub unsafe fn rubun_fcall_block_kw(
    recv: VALUE,
    id: ID,
    argc: c_int,
    argv: *const VALUE,
    cb: RbBlockCallFunc,
    data: VALUE,
    kw_splat: c_int,
) -> VALUE {
    if rb_respond_to(recv, id) != 0 {
        return rb_block_call_kw(recv, id, argc, argv, cb, data, kw_splat);
    }
    let mut stack_buf = [0usize; 16];
    let n = (argc + 3) as usize;
    if n <= 16 {
        stack_buf[0] = recv;
        stack_buf[1] = int2fix(kw_splat as i64);
        stack_buf[2] = id2sym(id);
        if argc > 0 {
            ptr::copy_nonoverlapping(argv, stack_buf.as_mut_ptr().add(3), argc as usize);
        }
        rb_block_call(rubun_mRT, id__fcall_disp, argc + 3, stack_buf.as_ptr(), cb, data)
    } else {
        let ary = rb_ary_new_capa(n as c_long);
        rb_ary_push(ary, recv);
        rb_ary_push(ary, int2fix(kw_splat as i64));
        rb_ary_push(ary, id2sym(id));
        for i in 0..(argc as isize) {
            rb_ary_push(ary, *argv.offset(i));
        }
        rb_block_call(rubun_mRT, id__fcall_disp, rarray_len(ary) as c_int, rarray_const_ptr(ary), cb, data)
    }
}

pub unsafe fn rubun_fcall_with_block_kw(
    recv: VALUE,
    id: ID,
    argc: c_int,
    argv: *const VALUE,
    proc_val: VALUE,
    kw_splat: c_int,
) -> VALUE {
    if rb_respond_to(recv, id) != 0 {
        return rb_funcall_with_block_kw(recv, id, argc, argv, proc_val, kw_splat);
    }
    let mut stack_buf = [0usize; 16];
    let n = (argc + 3) as usize;
    if n <= 16 {
        stack_buf[0] = recv;
        stack_buf[1] = int2fix(kw_splat as i64);
        stack_buf[2] = id2sym(id);
        if argc > 0 {
            ptr::copy_nonoverlapping(argv, stack_buf.as_mut_ptr().add(3), argc as usize);
        }
        rb_funcall_with_block_kw(rubun_mRT, id__fcall_disp, argc + 3, stack_buf.as_ptr(), proc_val, RB_NO_KEYWORDS)
    } else {
        let ary = rb_ary_new_capa(n as c_long);
        rb_ary_push(ary, recv);
        rb_ary_push(ary, int2fix(kw_splat as i64));
        rb_ary_push(ary, id2sym(id));
        for i in 0..(argc as isize) {
            rb_ary_push(ary, *argv.offset(i));
        }
        rb_funcall_with_block_kw(rubun_mRT, id__fcall_disp, rarray_len(ary) as c_int, rarray_const_ptr(ary), proc_val, RB_NO_KEYWORDS)
    }
}

pub unsafe fn rubun_fcall_passing_block_kw(
    recv: VALUE,
    id: ID,
    argc: c_int,
    argv: *const VALUE,
    kw_splat: c_int,
) -> VALUE {
    if rb_respond_to(recv, id) != 0 {
        return rb_funcall_passing_block_kw(recv, id, argc, argv, kw_splat);
    }
    let mut stack_buf = [0usize; 16];
    let n = (argc + 1) as usize;
    if n <= 16 {
        stack_buf[0] = id2sym(id);
        if argc > 0 {
            ptr::copy_nonoverlapping(argv, stack_buf.as_mut_ptr().add(1), argc as usize);
        }
        rb_funcall_passing_block_kw(recv, id___send__, argc + 1, stack_buf.as_ptr(), kw_splat)
    } else {
        let ary = rb_ary_new_capa(n as c_long);
        rb_ary_push(ary, id2sym(id));
        for i in 0..(argc as isize) {
            rb_ary_push(ary, *argv.offset(i));
        }
        rb_funcall_passing_block_kw(recv, id___send__, rarray_len(ary) as c_int, rarray_const_ptr(ary), kw_splat)
    }
}

pub unsafe fn rubun_lambda_new(cb: RbBlockCallFunc, data: VALUE) -> VALUE {
    rb_block_call(rubun_mRT, id__make_lambda, 0, ptr::null(), cb, data)
}

/* ── Extra Sealed Built-In Fast Paths Used by Codegen ───────────────────── */

pub unsafe fn rubun_install_method_by_id(
    klass: VALUE,
    id: ID,
    wrapper: *const c_void,
    cruby_arity: c_int,
    fast_fn: *mut c_void,
    fast_arity: c_int,
    ov_ptr: *mut u8,
    is_singleton: c_int,
    visibility: c_int,
) {
    let cname = rb_id2name(id);
    rubun_install_method(
        klass,
        is_singleton,
        cname,
        wrapper,
        cruby_arity,
        fast_fn,
        fast_arity,
        ov_ptr,
        visibility,
    );
}

#[inline]
pub unsafe fn rubun_rshift(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        let s = fix2long(b);
        if s >= 0 && s < 63 {
            return long2fix(fix2long(a) >> s);
        }
    }
    rb_funcallv(a, rubun_id_rshift, 1, &b)
}

#[inline]
pub unsafe fn rubun_band(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        return a & b;
    }
    rb_funcallv(a, rubun_id_band, 1, &b)
}

#[inline]
pub unsafe fn rubun_bor(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        return a | b;
    }
    rb_funcallv(a, rubun_id_bor, 1, &b)
}

#[inline]
pub unsafe fn rubun_bxor(a: VALUE, b: VALUE) -> VALUE {
    if fixnum_p(a) && fixnum_p(b) {
        return long2fix(fix2long(a) ^ fix2long(b));
    }
    rb_funcallv(a, rubun_id_bxor, 1, &b)
}

#[inline]
pub unsafe fn rubun_uminus(v: VALUE) -> VALUE {
    if fixnum_p(v) {
        let n = fix2long(v);
        if fixable(-n) {
            return long2fix(-n);
        }
    }
    rb_funcallv(v, rubun_id_uminus, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_aset1(recv: VALUE, k: VALUE, val: VALUE) -> VALUE {
    rubun_aset2(recv, k, val)
}

#[inline]
pub unsafe fn rubun_ary_concat1(a: VALUE, other: VALUE) -> VALUE {
    if exact_ary_p(a) && !obj_frozen(a) && exact_ary_p(other) {
        return rb_ary_concat(a, other);
    }
    rb_funcallv(a, rb_intern(c"concat".as_ptr()), 1, &other)
}

#[inline]
pub unsafe fn rubun_ary_unshift1(a: VALUE, v: VALUE) -> VALUE {
    if exact_ary_p(a) && !obj_frozen(a) {
        return rb_ary_unshift(a, v);
    }
    rb_funcallv(a, rb_intern(c"unshift".as_ptr()), 1, &v)
}

#[inline]
pub unsafe fn rubun_ary_first(a: VALUE) -> VALUE {
    if exact_ary_p(a) {
        return if rarray_len(a) > 0 { rarray_aref(a, 0) } else { QNIL };
    }
    rb_funcallv(a, rubun_id_first, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_ary_last(a: VALUE) -> VALUE {
    if exact_ary_p(a) {
        let len = rarray_len(a);
        return if len > 0 { rarray_aref(a, len - 1) } else { QNIL };
    }
    rb_funcallv(a, rubun_id_last, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_ary_pop0(a: VALUE) -> VALUE {
    if exact_ary_p(a) && !obj_frozen(a) {
        return rb_ary_pop(a);
    }
    rb_funcallv(a, rubun_id_pop, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_ary_shift0(a: VALUE) -> VALUE {
    if exact_ary_p(a) && !obj_frozen(a) {
        return rb_ary_shift(a);
    }
    rb_funcallv(a, rb_intern(c"shift".as_ptr()), 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_hash_keys0(h: VALUE) -> VALUE {
    rb_funcallv(h, rubun_id_keys, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_hash_values0(h: VALUE) -> VALUE {
    rb_funcallv(h, rubun_id_values, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_hash_delete(h: VALUE, k: VALUE) -> VALUE {
    rubun_delete1(h, k)
}

#[inline]
pub unsafe fn rubun_hash_fetch2(h: VALUE, k: VALUE, def: VALUE) -> VALUE {
    rubun_fetch2(h, k, def)
}

#[inline]
pub unsafe fn rubun_to_i(v: VALUE) -> VALUE {
    if fixnum_p(v) {
        return v;
    }
    if rb_float_type_p(v) && rb_method_basic_definition_p(rb_cFloat, rubun_id_to_i) != 0 {
        let d = rfloat_value(v);
        if d >= -4_500_000_000_000_000_000.0 && d <= 4_500_000_000_000_000_000.0 {
            return long2fix(d as i64);
        }
    }
    if nil_p(v) {
        return int2fix(0);
    }
    if exact_str_p(v) {
        return rb_str_to_inum(v, 10, 0);
    }
    rb_funcallv(v, rubun_id_to_i, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_to_sym(v: VALUE) -> VALUE {
    if symbol_p(v) {
        return v;
    }
    if exact_str_p(v) {
        return rb_str_intern(v);
    }
    rb_funcallv(v, rubun_id_to_sym, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_str_dup(v: VALUE) -> VALUE {
    if exact_str_p(v) {
        return rb_str_dup(v);
    }
    if exact_ary_p(v) {
        return rb_ary_dup(v);
    }
    if exact_hash_p(v) {
        return rb_hash_dup(v);
    }
    rb_funcallv(v, rubun_id_dup, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_str_freeze(v: VALUE) -> VALUE {
    if exact_str_p(v) || exact_ary_p(v) || exact_hash_p(v) {
        return rb_obj_freeze(v);
    }
    rb_funcallv(v, rubun_id_freeze, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_str_downcase(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(v) {
        let len = rstring_len(v);
        if len >= 0 && len <= 128 {
            let p = rstring_ptr(v);
            let mut has_upper = false;
            let mut non_ascii = false;
            for i in 0..(len as usize) {
                let c = *p.add(i);
                if c >= 0x80 {
                    non_ascii = true;
                    break;
                }
                if c >= b'A' && c <= b'Z' {
                    has_upper = true;
                }
            }
            if !non_ascii {
                if !has_upper {
                    return rb_str_dup(v);
                }
                let mut buf = [0u8; 128];
                for i in 0..(len as usize) {
                    let c = *p.add(i);
                    buf[i] = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
                }
                let out = rb_str_new(buf.as_ptr() as *const c_char, len as c_long);
                rb_enc_copy(out, v);
                return out;
            }
        }
    }
    rb_funcallv(v, rubun_id_downcase, 0, ptr::null())
}

#[inline(always)]
fn is_ruby_strip_ws(b: u8) -> bool {
    matches!(b, 0 | 9..=13 | 32)
}

#[inline(always)]
unsafe fn is_ascii_compat_enc(v: VALUE) -> bool {
    let enc = string_encoding_index(v);
    enc == rb_utf8_encindex() || enc == rb_usascii_encindex() || enc == rb_ascii8bit_encindex()
}

#[inline]
pub unsafe fn rubun_str_strip(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(v) && is_ascii_compat_enc(v) {
        let len = rstring_len(v) as usize;
        let p = rstring_ptr(v);
        let bytes = std::slice::from_raw_parts(p, len);
        let mut s = 0usize;
        let mut e = len;
        while s < e && is_ruby_strip_ws(bytes[s]) {
            s += 1;
        }
        while e > s && is_ruby_strip_ws(bytes[e - 1]) {
            e -= 1;
        }
        let out = rb_str_new(p.add(s) as *const c_char, (e - s) as c_long);
        rb_enc_copy(out, v);
        return out;
    }
    rb_funcallv(v, rubun_id_strip, 0, ptr::null())
}

#[inline(never)]
pub unsafe fn rubun_str_strip_downcase(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(v) && is_ascii_compat_enc(v) {
        let len = rstring_len(v) as usize;
        let p = rstring_ptr(v);
        let bytes = std::slice::from_raw_parts(p, len);
        let mut s = 0usize;
        let mut e = len;
        while s < e && is_ruby_strip_ws(bytes[s]) {
            s += 1;
        }
        while e > s && is_ruby_strip_ws(bytes[e - 1]) {
            e -= 1;
        }
        let n = e - s;
        let slice = &bytes[s..e];
        let mut has_upper = false;
        let mut non_ascii = false;
        for &c in slice {
            if c >= 0x80 {
                non_ascii = true;
                break;
            }
            if c >= b'A' && c <= b'Z' {
                has_upper = true;
            }
        }
        if !non_ascii {
            static mut UTF8_ENC_IDX_SD: c_int = -1;
            if UTF8_ENC_IDX_SD < 0 {
                UTF8_ENC_IDX_SD = rb_enc_get_index(rb_utf8_str_new(c"".as_ptr(), 0));
            }
            let is_utf8 = string_encoding_index(v) == UTF8_ENC_IDX_SD;
            if !has_upper {
                if is_utf8 {
                    return rb_utf8_str_new(p.add(s) as *const c_char, n as c_long);
                }
                let out = rb_str_new(p.add(s) as *const c_char, n as c_long);
                rb_enc_copy(out, v);
                return out;
            }
            if n <= 128 {
                let mut buf = [0u8; 128];
                for i in 0..n {
                    let c = slice[i];
                    buf[i] = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
                }
                if is_utf8 {
                    return rb_utf8_str_new(buf.as_ptr() as *const c_char, n as c_long);
                }
                let out = rb_str_new(buf.as_ptr() as *const c_char, n as c_long);
                rb_enc_copy(out, v);
                return out;
            } else {
                let mut buf = vec![0u8; n];
                for i in 0..n {
                    let c = slice[i];
                    buf[i] = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
                }
                if is_utf8 {
                    return rb_utf8_str_new(buf.as_ptr() as *const c_char, n as c_long);
                }
                let out = rb_str_new(buf.as_ptr() as *const c_char, n as c_long);
                rb_enc_copy(out, v);
                return out;
            }
        }
    }
    let stripped = rb_funcallv(v, rubun_id_strip, 0, ptr::null());
    rb_funcallv(stripped, rubun_id_downcase, 0, ptr::null())
}

#[inline(never)]
pub unsafe fn rubun_str_strip_upcase(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(v) && is_ascii_compat_enc(v) {
        let len = rstring_len(v) as usize;
        let p = rstring_ptr(v);
        let bytes = std::slice::from_raw_parts(p, len);
        let mut s = 0usize;
        let mut e = len;
        while s < e && is_ruby_strip_ws(bytes[s]) {
            s += 1;
        }
        while e > s && is_ruby_strip_ws(bytes[e - 1]) {
            e -= 1;
        }
        let n = e - s;
        let slice = &bytes[s..e];
        let mut has_lower = false;
        let mut non_ascii = false;
        for &c in slice {
            if c >= 0x80 {
                non_ascii = true;
                break;
            }
            if c >= b'a' && c <= b'z' {
                has_lower = true;
            }
        }
        if !non_ascii {
            if !has_lower {
                let out = rb_str_new(p.add(s) as *const c_char, n as c_long);
                rb_enc_copy(out, v);
                return out;
            }
            if n <= 128 {
                let mut buf = [0u8; 128];
                for i in 0..n {
                    let c = slice[i];
                    buf[i] = if c >= b'a' && c <= b'z' { c - 32 } else { c };
                }
                let out = rb_str_new(buf.as_ptr() as *const c_char, n as c_long);
                rb_enc_copy(out, v);
                return out;
            } else {
                let mut buf = vec![0u8; n];
                for i in 0..n {
                    let c = slice[i];
                    buf[i] = if c >= b'a' && c <= b'z' { c - 32 } else { c };
                }
                let out = rb_str_new(buf.as_ptr() as *const c_char, n as c_long);
                rb_enc_copy(out, v);
                return out;
            }
        }
    }
    let stripped = rb_funcallv(v, rubun_id_strip, 0, ptr::null());
    rb_funcallv(stripped, rubun_id_upcase, 0, ptr::null())
}

/// Zero-alloc scanner for `str.each_line.map(&:strip).find(&:present?)` (strip_out=true)
/// and `str.each_line.find { |l| l.strip.present? }` (strip_out=false).
/// Returns QUNDEF when any watchpoint, encoding, `$/`, or ambiguous Unicode whitespace check fails.
#[inline(never)]
pub unsafe fn rubun_str_first_present_line(v: VALUE, strip_out: bool) -> VALUE {
    if rubun_str_ops_clean == 0 || rubun_as_blank_sealed == 0 || !exact_str_p(v) {
        return QUNDEF;
    }
    let rs = rb_gv_get(c"$/".as_ptr());
    if !exact_str_p(rs) || rstring_len(rs) != 1 || *rstring_ptr(rs) != b'\n' {
        return QUNDEF;
    }
    let len = rstring_len(v) as usize;
    if len == 0 {
        return QNIL;
    }
    let mut range = rb_enc_coderange(v);
    if range == RUBY_ENC_CODERANGE_UNKNOWN {
        range = rb_enc_str_coderange(v) as usize;
    }
    let enc = string_encoding_index(v);
    let ok_enc = range == RUBY_ENC_CODERANGE_7BIT
        || (range == RUBY_ENC_CODERANGE_VALID
            && (enc == rb_utf8_encindex() || enc == rb_usascii_encindex() || enc == rb_ascii8bit_encindex()));
    if !ok_enc {
        return QUNDEF;
    }

    let p = rstring_ptr(v);
    let bytes = std::slice::from_raw_parts(p, len);
    let mut pos = 0usize;
    while pos < len {
        let nl_ptr = libc::memchr(p.add(pos) as *const c_void, b'\n' as c_int, len - pos);
        let line_end = if nl_ptr.is_null() {
            len
        } else {
            (nl_ptr as usize) - (p as usize) + 1
        };
        let mut ts = pos;
        let mut te = line_end;
        while ts < te && is_ruby_strip_ws(bytes[ts]) {
            ts += 1;
        }
        while te > ts && is_ruby_strip_ws(bytes[te - 1]) {
            te -= 1;
        }
        if ts < te {
            let mut guaranteed_present = false;
            for &b in &bytes[ts..te] {
                if (b >= 0x21 && b <= 0x7f)
                    || (b >= 0xC3 && b != 0xE1 && b != 0xE2 && b != 0xE3 && b != 0xEF)
                {
                    guaranteed_present = true;
                    break;
                }
            }
            if !guaranteed_present {
                return QUNDEF;
            }
            let (out_s, out_e) = if strip_out { (ts, te) } else { (pos, line_end) };
            let out = rb_str_new(p.add(out_s) as *const c_char, (out_e - out_s) as c_long);
            rb_enc_copy(out, v);
            return out;
        }
        pos = line_end;
    }
    QNIL
}

/// Zero-regex prefix strip for `str.sub(/\A<ch>+\s*/, "")` when `$~` is dead.
#[inline(never)]
pub unsafe fn rubun_str_sub_prefix_char_ws(v: VALUE, ch: u8) -> VALUE {
    if rubun_str_ops_clean == 0 || !exact_str_p(v) || !is_ascii_compat_enc(v) {
        return QUNDEF;
    }
    let mut range = rb_enc_coderange(v);
    if range == RUBY_ENC_CODERANGE_UNKNOWN {
        range = rb_enc_str_coderange(v) as usize;
    }
    if range != RUBY_ENC_CODERANGE_7BIT && range != RUBY_ENC_CODERANGE_VALID {
        return QUNDEF;
    }
    let len = rstring_len(v) as usize;
    let p = rstring_ptr(v);
    if len == 0 || *p != ch {
        return rb_str_dup(v);
    }
    let bytes = std::slice::from_raw_parts(p, len);
    let mut i = 1usize;
    while i < len && bytes[i] == ch {
        i += 1;
    }
    while i < len && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
        i += 1;
    }
    let out = rb_str_new(p.add(i) as *const c_char, (len - i) as c_long);
    rb_enc_copy(out, v);
    out
}

/// Fast single-byte ASCII split for `str.split("<ch>")` (where ch != b' ' and no limit).
#[inline(never)]
pub unsafe fn rubun_str_split_byte(v: VALUE, sep: u8) -> VALUE {
    if rubun_str_ops_clean == 0 || !exact_str_p(v) || !is_ascii_compat_enc(v) {
        return QUNDEF;
    }
    let len = rstring_len(v) as usize;
    if len == 0 {
        return rb_ary_new();
    }
    let mut range = rb_enc_coderange(v);
    if range == RUBY_ENC_CODERANGE_UNKNOWN {
        range = rb_enc_str_coderange(v) as usize;
    }
    if range != RUBY_ENC_CODERANGE_7BIT && range != RUBY_ENC_CODERANGE_VALID {
        return QUNDEF;
    }
    let p = rstring_ptr(v);
    let mut spans: [(usize, usize); 16] = [(0, 0); 16];
    let mut n = 0usize;
    let mut extra: Option<Vec<(usize, usize)>> = None;
    let mut pos = 0usize;
    loop {
        let hit = libc::memchr(p.add(pos) as *const c_void, sep as c_int, len - pos);
        let end = if hit.is_null() {
            len
        } else {
            (hit as usize) - (p as usize)
        };
        if let Some(ref mut vec) = extra {
            vec.push((pos, end));
        } else if n < 16 {
            spans[n] = (pos, end);
            n += 1;
        } else {
            let mut vec = Vec::with_capacity(32);
            vec.extend_from_slice(&spans);
            vec.push((pos, end));
            extra = Some(vec);
        }
        if hit.is_null() {
            break;
        }
        pos = end + 1;
    }
    if let Some(mut vec) = extra {
        while let Some(&(s, e)) = vec.last() {
            if s == e { vec.pop(); } else { break; }
        }
        let ary = rb_ary_new_capa(vec.len() as c_long);
        for (s, e) in vec {
            let sub = rb_str_new(p.add(s) as *const c_char, (e - s) as c_long);
            rb_enc_copy(sub, v);
            rb_ary_push(ary, sub);
        }
        ary
    } else {
        while n > 0 && spans[n - 1].0 == spans[n - 1].1 {
            n -= 1;
        }
        let ary = rb_ary_new_capa(n as c_long);
        for i in 0..n {
            let (s, e) = spans[i];
            let sub = rb_str_new(p.add(s) as *const c_char, (e - s) as c_long);
            rb_enc_copy(sub, v);
            rb_ary_push(ary, sub);
        }
        ary
    }
}

#[inline]
pub unsafe fn rubun_ary_reject_blank(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && rubun_as_blank_sealed != 0 && exact_ary_p(v) {
        let len = rarray_len(v);
        if len == 0 {
            return rb_ary_new();
        }
        let out = rb_ary_new_capa(len as c_long);
        for i in 0..len {
            let el = rarray_aref(v, i);
            if !rtest(rubun_blank_p(el)) {
                rb_ary_push(out, el);
            }
        }
        return out;
    }
    QUNDEF
}

#[inline]
pub unsafe fn rubun_ary_select_present(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && rubun_as_blank_sealed != 0 && exact_ary_p(v) {
        let len = rarray_len(v);
        if len == 0 {
            return rb_ary_new();
        }
        let out = rb_ary_new_capa(len as c_long);
        for i in 0..len {
            let el = rarray_aref(v, i);
            if rtest(rubun_present_p(el)) {
                rb_ary_push(out, el);
            }
        }
        return out;
    }
    QUNDEF
}

#[inline]
pub unsafe fn rubun_ary_map_strip(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_ary_p(v) {
        let len = rarray_len(v);
        if len == 0 {
            return rb_ary_new();
        }
        let out = rb_ary_new_capa(len as c_long);
        for i in 0..len {
            let el = rarray_aref(v, i);
            rb_ary_push(out, rubun_str_strip(el));
        }
        return out;
    }
    QUNDEF
}

#[inline]
pub unsafe fn rubun_ary_map_to_s(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_ary_p(v) {
        let len = rarray_len(v);
        if len == 0 {
            return rb_ary_new();
        }
        let out = rb_ary_new_capa(len as c_long);
        for i in 0..len {
            let el = rarray_aref(v, i);
            rb_ary_push(out, rubun_to_s(el));
        }
        return out;
    }
    QUNDEF
}

#[inline]
pub unsafe fn rubun_ary_uniq0(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_ary_p(v) {
        let len = rarray_len(v);
        if len == 0 {
            return rb_ary_new();
        }
        if len == 1 {
            let el = rarray_aref(v, 0);
            let out = rb_ary_new_capa(1);
            rb_ary_push(out, el);
            return out;
        }
    }
    rb_funcallv(v, id_wp_uniq, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_clear0(v: VALUE) -> VALUE {
    if exact_ary_p(v) && !obj_frozen(v) {
        return rb_ary_clear(v);
    }
    if exact_hash_p(v) && !obj_frozen(v) {
        return rb_hash_clear(v);
    }
    rb_funcallv(v, rb_intern(c"clear".as_ptr()), 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_thread_current(recv: VALUE) -> VALUE {
    if recv == rb_cThread {
        return rb_thread_current();
    }
    if recv == rb_cTime {
        let v = crate::fast_wave15::rubun_aot_time_current();
        if v != QUNDEF {
            return v;
        }
    }
    static mut id_cur: ID = 0;
    if id_cur == 0 {
        id_cur = rb_intern(c"current".as_ptr());
    }
    rb_funcallv(recv, id_cur, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_lshift_cstr<const FROZEN: bool>(recv: VALUE, lit: *const u8, len: isize, lit_val: VALUE) -> VALUE {
    if exact_str_p(recv) && !obj_frozen(recv) {
        let enc = string_encoding_index(recv);
        if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() {
            let b = std::slice::from_raw_parts(lit, len as usize);
            if b.is_ascii() {
                crate::erb_rt::rubun_erb_cat_lit(recv, lit as *const c_char, len as c_long, 1);
                return recv;
            }
            if std::str::from_utf8(b).is_ok() {
                crate::erb_rt::rubun_erb_cat_lit(recv, lit as *const c_char, len as c_long, 0);
                return recv;
            }
        }
        return rb_str_cat(recv, lit as *const c_char, len as c_long);
    }
    if exact_ary_p(recv) && !obj_frozen(recv) {
        return rb_ary_push(recv, string_literal_arg::<FROZEN>(lit_val));
    }
    let argument = string_literal_arg::<FROZEN>(lit_val);
    rb_funcallv(recv, rubun_id_lshift, 1, &argument)
}

#[inline]
pub unsafe fn rubun_str_start_with_cstr<const FROZEN: bool>(recv: VALUE, lit: *const u8, len: isize, lit_val: VALUE) -> VALUE {
    if exact_str_p(recv) {
        let rlen = rstring_len(recv);
        if rlen >= len && (len == 0 || libc::memcmp(rstring_ptr(recv) as *const c_void, lit as *const c_void, len as usize) == 0) {
            return QTRUE;
        }
        return QFALSE;
    }
    let argument = string_literal_arg::<FROZEN>(lit_val);
    rb_funcallv(recv, rubun_id_start_with_p, 1, &argument)
}

#[inline]
pub unsafe fn rubun_str_start_with_val(recv: VALUE, arg: VALUE) -> VALUE {
    if exact_str_p(recv) && exact_str_p(arg) && rb_method_basic_definition_p(rb_cString, rubun_id_start_with_p) != 0 {
        if rb_enc_get_index(recv) == rb_enc_get_index(arg) {
            let rlen = rstring_len(recv);
            let alen = rstring_len(arg);
            if rlen >= alen
                && (alen == 0
                    || libc::memcmp(
                        rstring_ptr(recv) as *const c_void,
                        rstring_ptr(arg) as *const c_void,
                        alen as usize,
                    ) == 0)
            {
                return QTRUE;
            }
            return QFALSE;
        }
    }
    rb_funcallv(recv, rubun_id_start_with_p, 1, &arg)
}

#[inline]
pub unsafe fn rubun_str_end_with_cstr<const FROZEN: bool>(recv: VALUE, lit: *const u8, len: isize, lit_val: VALUE) -> VALUE {
    if exact_str_p(recv) {
        let rlen = rstring_len(recv);
        if rlen >= len && (len == 0 || libc::memcmp(rstring_ptr(recv).offset(rlen - len) as *const c_void, lit as *const c_void, len as usize) == 0) {
            return QTRUE;
        }
        return QFALSE;
    }
    let argument = string_literal_arg::<FROZEN>(lit_val);
    rb_funcallv(recv, rubun_id_end_with_p, 1, &argument)
}

#[inline]
pub unsafe fn rubun_str_end_with_val(recv: VALUE, arg: VALUE) -> VALUE {
    if exact_str_p(recv) && exact_str_p(arg) && rb_method_basic_definition_p(rb_cString, rubun_id_end_with_p) != 0 {
        if rb_enc_get_index(recv) == rb_enc_get_index(arg) {
            let rlen = rstring_len(recv);
            let alen = rstring_len(arg);
            if rlen >= alen
                && (alen == 0
                    || libc::memcmp(
                        rstring_ptr(recv).offset(rlen - alen) as *const c_void,
                        rstring_ptr(arg) as *const c_void,
                        alen as usize,
                    ) == 0)
            {
                return QTRUE;
            }
            return QFALSE;
        }
    }
    rb_funcallv(recv, rubun_id_end_with_p, 1, &arg)
}

#[inline]
pub unsafe fn rubun_str_include_cstr<const FROZEN: bool>(recv: VALUE, lit: *const u8, len: isize, lit_val: VALUE) -> VALUE {
    if exact_str_p(recv) {
        let rlen = rstring_len(recv);
        if len == 0 {
            return QTRUE;
        }
        if rlen < len {
            return QFALSE;
        }
        let hay = std::slice::from_raw_parts(rstring_ptr(recv), rlen as usize);
        let ndl = std::slice::from_raw_parts(lit, len as usize);
        return if bytes_contains_memchr65(hay, ndl) { QTRUE } else { QFALSE };
    }
    if exact_set_p65(recv)
        && set_c_method_stock65(
            rubun_id_include_p,
            ptr::addr_of_mut!(SET_INCLUDE_EP65),
            ptr::addr_of_mut!(SET_INCLUDE_OK65),
        )
    {
        let hit = rubun_shim_set_lookup(recv, lit_val);
        if hit >= 0 {
            return if hit != 0 { QTRUE } else { QFALSE };
        }
    }
    let argument = string_literal_arg::<FROZEN>(lit_val);
    rb_funcallv(recv, rubun_id_include_p, 1, &argument)
}

#[inline]
fn pick_non_alpha_anchor_core(ndl: &[u8]) -> Option<(usize, u8)> {
    for &pref in &[
        b':', b'@', b'/', b'.', b'?', b'#', b'=', b'_', b'-',
    ] {
        if let Some(pos) = ndl.iter().position(|&b| b == pref) {
            return Some((pos, pref));
        }
    }
    for (i, &b) in ndl.iter().enumerate() {
        if !b.is_ascii_alphabetic() {
            return Some((i, b));
        }
    }
    None
}

/// Returns true iff `hay` contains any UTF-8 byte sequence that case-folds to ASCII
/// under Onigmo Unicode `/i` (`U+017F` ſ = C5 BF, `U+212A` K = E2 84 AA,
/// `U+00DF` ß = C3 9F, `U+1E9E` ẞ = E1 BA 9E, `U+FB00..U+FB06` ligatures = EF AC 80..86).
#[inline]
pub(crate) fn hay_has_unicode_ascii_fold(hay: &[u8]) -> bool {
    let n = hay.len();
    let mut i = 0usize;
    while i < n {
        let b = hay[i];
        if b >= 0xC3 {
            if b == 0xC5 && i + 1 < n && hay[i + 1] == 0xBF {
                return true;
            }
            if b == 0xC3 && i + 1 < n && hay[i + 1] == 0x9F {
                return true;
            }
            if b == 0xE2 && i + 2 < n && hay[i + 1] == 0x84 && hay[i + 2] == 0xAA {
                return true;
            }
            if b == 0xE1 && i + 2 < n && hay[i + 1] == 0xBA && hay[i + 2] == 0x9E {
                return true;
            }
            if b == 0xEF && i + 2 < n && hay[i + 1] == 0xAC && hay[i + 2] >= 0x80 && hay[i + 2] <= 0x86 {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Zero-Onigmo literal-ASCII `String#match?(/lit/i)` / `String#match?(/lit/)` fastpath.
/// Wave 62: Uses hardware SIMD `memchr` on a guaranteed non-folding punctuation/digit anchor
/// byte so UTF-8 multibyte strings (e.g. accented text) NEVER drop into Onigmo `mbc_case_fold`
/// unless an actual Unicode-to-ASCII case-fold sequence (`ſ`, `K`, `ß`, `ẞ`, `ﬀ..ﬆ`) is present!
#[inline(never)]
pub unsafe fn rubun_str_match_p_lit<const CI: bool, const NEEDLE_HAS_KS: bool>(
    recv: VALUE,
    needle: *const u8,
    needle_len: usize,
    re_val: VALUE,
) -> VALUE {
    if exact_str_p(recv) && rb_method_basic_definition_p(rb_cString, rubun_id_match_p) != 0 {
        let mut range = rb_enc_coderange(recv);
        if range == RUBY_ENC_CODERANGE_UNKNOWN {
            range = rb_enc_str_coderange(recv) as usize;
        }
        let enc_ok = range == RUBY_ENC_CODERANGE_7BIT
            || (range == RUBY_ENC_CODERANGE_VALID && is_ascii_compat_enc(recv));
        if enc_ok {
            if needle_len == 0 {
                return QTRUE;
            }
            let hlen = rstring_len(recv) as usize;
            let hay = std::slice::from_raw_parts(rstring_ptr(recv), hlen);
            let ndl = std::slice::from_raw_parts(needle, needle_len);
            if !CI {
                if hlen < needle_len {
                    return QFALSE;
                }
                let (aoff, ab) = pick_non_alpha_anchor_core(ndl).unwrap_or((0, ndl[0]));
                let end_anchor = hlen - (needle_len - 1 - aoff);
                let mut cur = aoff;
                while cur < end_anchor {
                    let mp = libc::memchr(
                        hay.as_ptr().add(cur) as *const c_void,
                        ab as c_int,
                        end_anchor - cur,
                    );
                    if mp.is_null() {
                        return QFALSE;
                    }
                    let pos = (mp as usize) - (hay.as_ptr() as usize);
                    let idx = pos - aoff;
                    if &hay[idx..idx + needle_len] == ndl {
                        return QTRUE;
                    }
                    cur = pos + 1;
                }
                return QFALSE;
            } else {
                // Fast punctuation/digit SIMD memchr anchor: non-alpha ASCII bytes NEVER
                // participate in Unicode case-folding, so a miss is unconditionally QFALSE!
                if let Some((aoff, ab)) = pick_non_alpha_anchor_core(ndl) {
                    if libc::memchr(hay.as_ptr() as *const c_void, ab as c_int, hlen).is_null() {
                        return QFALSE;
                    }
                    if hlen >= needle_len {
                        let end_anchor = hlen - (needle_len - 1 - aoff);
                        let mut cur = aoff;
                        while cur < end_anchor {
                            let mp = libc::memchr(
                                hay.as_ptr().add(cur) as *const c_void,
                                ab as c_int,
                                end_anchor - cur,
                            );
                            if mp.is_null() {
                                break;
                            }
                            let pos = (mp as usize) - (hay.as_ptr() as usize);
                            let idx = pos - aoff;
                            if hay[idx..idx + needle_len].eq_ignore_ascii_case(ndl) {
                                return QTRUE;
                            }
                            cur = pos + 1;
                        }
                    }
                } else if hlen >= needle_len {
                    let last = hlen - needle_len;
                    let b0_lo = ndl[0];
                    let b0_hi = b0_lo.to_ascii_uppercase();
                    for idx in 0..=last {
                        let c = hay[idx];
                        if (c == b0_lo || c == b0_hi) && hay[idx..idx + needle_len].eq_ignore_ascii_case(ndl) {
                            return QTRUE;
                        }
                    }
                }
                if range == RUBY_ENC_CODERANGE_7BIT
                    || !NEEDLE_HAS_KS
                    || !hay_has_unicode_ascii_fold(hay)
                {
                    return QFALSE;
                }
            }
        }
    }
    rb_funcallv(recv, rubun_id_match_p, 1, &re_val)
}

#[inline]
pub unsafe fn rubun_is_a(recv: VALUE, mod_val: VALUE) -> VALUE {
    rubun_is_a_p(recv, mod_val)
}

#[inline]
pub unsafe fn rubun_kind_of(recv: VALUE, module: VALUE) -> VALUE {
    let mid = rb_intern(c"kind_of?".as_ptr());
    if rb_method_basic_definition_p(rb_class_of(recv), mid) != 0 {
        rb_obj_is_kind_of(recv, module)
    } else {
        rb_funcallv(recv, mid, 1, &module)
    }
}

#[inline]
pub unsafe fn rubun_respond_to_id(recv: VALUE, mid: ID, sym: VALUE) -> VALUE {
    if special_const_p(recv) || exact_str_p(recv) || exact_ary_p(recv) || exact_hash_p(recv) {
        return if rb_respond_to(recv, mid) != 0 { QTRUE } else { QFALSE };
    }
    if rb_method_basic_definition_p(rb_class_of(recv), rubun_id_respond_to_p) != 0 {
        return if rb_respond_to(recv, mid) != 0 { QTRUE } else { QFALSE };
    }
    rb_funcallv(recv, rubun_id_respond_to_p, 1, &sym)
}

/* ── Wave 17: Sealed Byte / String / ASCII Loop Intrinsics ───────────────── */

#[inline]
unsafe fn is_bytes_all_ascii(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    let n = bytes.len();
    while i + 8 <= n {
        let w = u64::from_ne_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        if (w & 0x8080_8080_8080_8080) != 0 {
            return false;
        }
        i += 8;
    }
    while i < n {
        if bytes[i] >= 0x80 {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
pub unsafe fn rubun_str_getbyte(v: VALUE, idx: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(v) && fixnum_p(idx) {
        let len = rstring_len(v) as i64;
        let mut i = fix2long(idx);
        if i < 0 {
            i += len;
        }
        if i >= 0 && i < len {
            return long2fix(*rstring_ptr(v).add(i as usize) as i64);
        }
        return QNIL;
    }
    rb_funcallv(v, rubun_id_getbyte, 1, &idx)
}

#[inline]
pub unsafe fn rubun_str_setbyte(v: VALUE, idx: VALUE, byte: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(v) && fixnum_p(idx) && fixnum_p(byte) && !obj_frozen(v) {
        let len = rstring_len(v) as i64;
        let mut i = fix2long(idx);
        if i < 0 {
            i += len;
        }
        if i >= 0 && i < len {
            let b = (fix2long(byte) & 0xff) as u8;
            rb_str_modify(v);
            *rstring_ptr_mut(v).add(i as usize) = b;
            if b >= 0x80 || rb_enc_coderange(v) != RUBY_ENC_CODERANGE_7BIT {
                rb_enc_coderange_set(v, RUBY_ENC_CODERANGE_UNKNOWN);
            }
            return byte;
        }
    }
    let args = [idx, byte];
    rb_funcallv(v, rubun_id_setbyte, 2, args.as_ptr())
}

#[inline]
pub unsafe fn rubun_str_b(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(v) {
        let len = rstring_len(v);
        return rb_str_new(rstring_ptr(v) as *const c_char, len as c_long);
    }
    rb_funcallv(v, rubun_id_b, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_str_ascii_only_p(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(v) && is_ascii_compat_enc(v) {
        let cr = rb_enc_coderange(v);
        if cr == RUBY_ENC_CODERANGE_7BIT {
            return QTRUE;
        }
        if cr == RUBY_ENC_CODERANGE_VALID || cr == RUBY_ENC_CODERANGE_BROKEN {
            return QFALSE;
        }
        let bytes = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
        if is_bytes_all_ascii(bytes) {
            rb_enc_coderange_set(v, RUBY_ENC_CODERANGE_7BIT);
            return QTRUE;
        }
        return QFALSE;
    }
    rb_funcallv(v, rubun_id_ascii_only_p, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_str_upcase(v: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(v) {
        let len = rstring_len(v);
        if len >= 0 && len <= 128 {
            let p = rstring_ptr(v);
            let mut has_lower = false;
            let mut non_ascii = false;
            for i in 0..(len as usize) {
                let c = *p.add(i);
                if c >= 0x80 {
                    non_ascii = true;
                    break;
                }
                if c >= b'a' && c <= b'z' {
                    has_lower = true;
                }
            }
            if !non_ascii {
                if !has_lower {
                    return rb_str_dup(v);
                }
                let mut buf = [0u8; 128];
                for i in 0..(len as usize) {
                    let c = *p.add(i);
                    buf[i] = if c >= b'a' && c <= b'z' { c - 32 } else { c };
                }
                let out = rb_str_new(buf.as_ptr() as *const c_char, len as c_long);
                rb_enc_copy(out, v);
                return out;
            }
        }
    }
    rb_funcallv(v, rubun_id_upcase, 0, ptr::null())
}

#[inline]
pub unsafe fn rubun_str_casecmp(a: VALUE, b: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(a) && exact_str_p(b)
        && is_ascii_compat_enc(a) && is_ascii_compat_enc(b)
    {
        let sa = std::slice::from_raw_parts(rstring_ptr(a), rstring_len(a) as usize);
        let sb = std::slice::from_raw_parts(rstring_ptr(b), rstring_len(b) as usize);
        let same_enc = string_encoding_index(a) == string_encoding_index(b);
        let ok = same_enc
            || rb_enc_coderange(a) == RUBY_ENC_CODERANGE_7BIT
            || rb_enc_coderange(b) == RUBY_ENC_CODERANGE_7BIT
            || is_bytes_all_ascii(sa)
            || is_bytes_all_ascii(sb);
        if ok {
            let min_len = sa.len().min(sb.len());
            for i in 0..min_len {
                let ca = sa[i].to_ascii_lowercase();
                let cb = sb[i].to_ascii_lowercase();
                if ca != cb {
                    return long2fix(if ca < cb { -1 } else { 1 });
                }
            }
            return long2fix(if sa.len() == sb.len() {
                0
            } else if sa.len() < sb.len() {
                -1
            } else {
                1
            });
        }
    }
    rb_funcallv(a, rubun_id_casecmp, 1, &b)
}

#[inline]
pub unsafe fn rubun_str_casecmp_p(a: VALUE, b: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(a) && exact_str_p(b)
        && is_ascii_compat_enc(a) && is_ascii_compat_enc(b)
    {
        let sa = std::slice::from_raw_parts(rstring_ptr(a), rstring_len(a) as usize);
        let sb = std::slice::from_raw_parts(rstring_ptr(b), rstring_len(b) as usize);
        let a7 = rb_enc_coderange(a) == RUBY_ENC_CODERANGE_7BIT || is_bytes_all_ascii(sa);
        let b7 = rb_enc_coderange(b) == RUBY_ENC_CODERANGE_7BIT || is_bytes_all_ascii(sb);
        if a7 && b7 {
            if sa.len() != sb.len() {
                return QFALSE;
            }
            for i in 0..sa.len() {
                if sa[i].to_ascii_lowercase() != sb[i].to_ascii_lowercase() {
                    return QFALSE;
                }
            }
            return QTRUE;
        }
    }
    rb_funcallv(a, rubun_id_casecmp_p, 1, &b)
}

#[inline(never)]
pub unsafe fn rubun_str_slice_eq_cstr<const TO_S: bool, const NEQ: bool, const FROZEN: bool>(
    s: VALUE,
    idx: VALUE,
    slen: VALUE,
    lit: *const u8,
    lit_len: isize,
    lit_val: VALUE,
) -> VALUE {
    if rubun_str_ops_clean != 0 && exact_str_p(s) && fixnum_p(idx) && fixnum_p(slen) && is_ascii_compat_enc(s) {
        let len = rstring_len(s) as i64;
        let p = rstring_ptr(s);
        let bytes = std::slice::from_raw_parts(p, len as usize);
        let is_single_byte = rb_enc_coderange(s) == RUBY_ENC_CODERANGE_7BIT
            || string_encoding_index(s) == rb_ascii8bit_encindex()
            || is_bytes_all_ascii(bytes);
        if is_single_byte {
            let mut i = fix2long(idx);
            let n = fix2long(slen);
            let eq = if n < 0 {
                TO_S && lit_len == 0
            } else {
                if i < 0 {
                    i += len;
                }
                if i < 0 || i > len {
                    TO_S && lit_len == 0
                } else {
                    let avail = (len - i).min(n) as usize;
                    avail == (lit_len as usize)
                        && (avail == 0
                            || libc::memcmp(
                                p.add(i as usize) as *const c_void,
                                lit as *const c_void,
                                avail,
                            ) == 0)
                }
            };
            let res = if NEQ { !eq } else { eq };
            return if res { QTRUE } else { QFALSE };
        }
    }
    let mut sub = rubun_aref2(s, idx, slen);
    if TO_S {
        sub = rubun_to_s(sub);
    }
    if NEQ {
        rubun_str_neq_cstr::<FROZEN>(sub, lit, lit_len, lit_val)
    } else {
        rubun_str_eq_cstr::<FROZEN>(sub, lit, lit_len, lit_val)
    }
}

#[inline]
pub unsafe fn rubun_str_lshift_hex2<const UPPER: bool>(out: VALUE, val: VALUE, self_val: VALUE, fmt_val: VALUE) -> VALUE {
    if rubun_str_ops_clean != 0
        && exact_str_p(out)
        && !obj_frozen(out)
        && fixnum_p(val)
        && rb_method_basic_definition_p(rb_class_of(self_val), rubun_id_format_fn) != 0
    {
        let v = fix2long(val);
        if v >= 0 && v <= 255 {
            const HEX_LO: &[u8; 16] = b"0123456789abcdef";
            const HEX_HI: &[u8; 16] = b"0123456789ABCDEF";
            let tbl = if UPPER { HEX_HI } else { HEX_LO };
            let buf = [tbl[((v >> 4) & 0xf) as usize], tbl[(v & 0xf) as usize]];
            return rb_str_buf_cat(out, buf.as_ptr() as *const c_char, 2);
        }
    }
    let args = [fmt_val, val];
    let formatted = rb_funcallv(self_val, rubun_id_format_fn, 2, args.as_ptr());
    rubun_lshift(out, formatted)
}

/* ── Wave 50 (P4): Fused Single-Pass Split-Pipeline & Hash#slice Kernels ─── */

pub const RUBUN_SPLIT_PIPE_TO_S: u32 = 1 << 0;
pub const RUBUN_SPLIT_PIPE_STRIP: u32 = 1 << 1;
pub const RUBUN_SPLIT_PIPE_DOWNCASE: u32 = 1 << 2;
pub const RUBUN_SPLIT_PIPE_REJECT_EMPTY: u32 = 1 << 3;
pub const RUBUN_SPLIT_PIPE_REJECT_BLANK: u32 = 1 << 4;
pub const RUBUN_SPLIT_PIPE_UNIQ: u32 = 1 << 5;

static mut ID_PIPE_MAP50: ID = 0;
static mut ID_PIPE_REJECT50: ID = 0;
static mut ID_PIPE_SELECT50: ID = 0;
static mut ID_PIPE_UNIQ50: ID = 0;
static mut ID_PIPE_SLICE50: ID = 0;

#[inline(always)]
fn is_ascii_ws50(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline(always)]
fn slice_eq_ci50(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
    }
    true
}

/// Fused single-pass `str[.to_s].split(sep)[.map(&:strip|downcase)][.reject(&:empty?|blank?)|select(&:present?)][.uniq]`
/// Zero intermediate Ruby Arrays, Hashes, or dropped Strings. Returns `QUNDEF` on any edge case.
#[inline(never)]
pub unsafe fn rubun_str_split_pipeline50(v: VALUE, sep: u8, flags: u32) -> VALUE {
    if rubun_str_ops_clean == 0 {
        return QUNDEF;
    }
    if (flags & RUBUN_SPLIT_PIPE_REJECT_BLANK) != 0 && rubun_as_blank_sealed == 0 {
        return QUNDEF;
    }
    if ID_PIPE_MAP50 == 0 {
        ID_PIPE_MAP50 = rb_intern(c"map".as_ptr());
        ID_PIPE_REJECT50 = rb_intern(c"reject".as_ptr());
        ID_PIPE_SELECT50 = rb_intern(c"select".as_ptr());
        ID_PIPE_UNIQ50 = rb_intern(c"uniq".as_ptr());
    }
    if (flags & (RUBUN_SPLIT_PIPE_STRIP | RUBUN_SPLIT_PIPE_DOWNCASE)) != 0
        && rb_method_basic_definition_p(rb_cArray, ID_PIPE_MAP50) == 0
    {
        return QUNDEF;
    }
    if (flags & (RUBUN_SPLIT_PIPE_REJECT_EMPTY | RUBUN_SPLIT_PIPE_REJECT_BLANK)) != 0
        && (rb_method_basic_definition_p(rb_cArray, ID_PIPE_REJECT50) == 0
            || rb_method_basic_definition_p(rb_cArray, ID_PIPE_SELECT50) == 0)
    {
        return QUNDEF;
    }
    if (flags & RUBUN_SPLIT_PIPE_UNIQ) != 0
        && rb_method_basic_definition_p(rb_cArray, ID_PIPE_UNIQ50) == 0
    {
        return QUNDEF;
    }
    if nil_p(v) {
        if (flags & RUBUN_SPLIT_PIPE_TO_S) != 0
            && rb_method_basic_definition_p(rb_cNilClass, rubun_id_to_s) != 0
        {
            return rb_ary_new();
        }
        return QUNDEF;
    }
    if !exact_str_p(v) || !is_ascii_compat_enc(v) {
        return QUNDEF;
    }
    let len = rstring_len(v) as usize;
    if len == 0 {
        return rb_ary_new();
    }
    let mut range = rb_enc_coderange(v);
    if range == RUBY_ENC_CODERANGE_UNKNOWN {
        range = rb_enc_str_coderange(v) as usize;
    }
    if range != RUBY_ENC_CODERANGE_7BIT && range != RUBY_ENC_CODERANGE_VALID {
        return QUNDEF;
    }
    let do_strip = (flags & RUBUN_SPLIT_PIPE_STRIP) != 0;
    let do_down = (flags & RUBUN_SPLIT_PIPE_DOWNCASE) != 0;
    let do_rej_empty = (flags & RUBUN_SPLIT_PIPE_REJECT_EMPTY) != 0;
    let do_rej_blank = (flags & RUBUN_SPLIT_PIPE_REJECT_BLANK) != 0;
    let do_uniq = (flags & RUBUN_SPLIT_PIPE_UNIQ) != 0;

    // Conservative bailout on non-ASCII when downcase is requested (Unicode case folding).
    if do_down && range != RUBY_ENC_CODERANGE_7BIT {
        return QUNDEF;
    }

    let bytes = std::slice::from_raw_parts(rstring_ptr(v), len);
    let mut spans: [(usize, usize); 16] = [(0, 0); 16];
    let mut n = 0usize;
    let mut extra: Option<Vec<(usize, usize)>> = None;
    let mut pos = 0usize;
    let p = bytes.as_ptr();
    loop {
        let hit = libc::memchr(p.add(pos) as *const c_void, sep as c_int, len - pos);
        let end = if hit.is_null() {
            len
        } else {
            (hit as usize) - (p as usize)
        };
        if let Some(ref mut vec) = extra {
            vec.push((pos, end));
        } else if n < 16 {
            spans[n] = (pos, end);
            n += 1;
        } else {
            let mut vec = Vec::with_capacity(32);
            vec.extend_from_slice(&spans);
            vec.push((pos, end));
            extra = Some(vec);
        }
        if hit.is_null() {
            break;
        }
        pos = end + 1;
    }
    // Ruby String#split(sep) suppresses trailing empty fields before subsequent stages.
    if let Some(ref mut vec) = extra {
        while let Some(&(s, e)) = vec.last() {
            if s == e { vec.pop(); } else { break; }
        }
    } else {
        while n > 0 && spans[n - 1].0 == spans[n - 1].1 {
            n -= 1;
        }
    }

    let raw_slice: &[(usize, usize)] = match extra.as_ref() {
        Some(vec) => vec.as_slice(),
        None => &spans[..n],
    };
    let mut kept_stack: [(usize, usize); 16] = [(0, 0); 16];
    let mut kept_n = 0usize;
    let mut kept_vec: Option<Vec<(usize, usize)>> = None;

    for &(mut s, mut e) in raw_slice {
        if do_strip {
            // CRuby String#strip trims ASCII whitespace + NUL; bail on non-ASCII boundary bytes
            // only if blank? check follows (Ruby String#strip itself only strips ASCII whitespace + \0).
            while s < e && (is_ascii_ws50(bytes[s]) || bytes[s] == 0) {
                s += 1;
            }
            while e > s && (is_ascii_ws50(bytes[e - 1]) || bytes[e - 1] == 0) {
                e -= 1;
            }
        }
        if do_rej_blank {
            if s == e {
                continue;
            }
            if !do_strip {
                if range != RUBY_ENC_CODERANGE_7BIT {
                    // Check if any non-ASCII byte is present in this token; bail conservatively for Unicode whitespace
                    let mut all_ws = true;
                    for k in s..e {
                        let b = bytes[k];
                        if b >= 0x80 {
                            return QUNDEF;
                        }
                        if !is_ascii_ws50(b) {
                            all_ws = false;
                            break;
                        }
                    }
                    if all_ws {
                        continue;
                    }
                } else {
                    let mut all_ws = true;
                    for k in s..e {
                        if !is_ascii_ws50(bytes[k]) {
                            all_ws = false;
                            break;
                        }
                    }
                    if all_ws {
                        continue;
                    }
                }
            } else if range != RUBY_ENC_CODERANGE_7BIT && bytes[s..e].iter().all(|&b| b >= 0x80 || is_ascii_ws50(b)) {
                return QUNDEF;
            }
        } else if do_rej_empty && s == e {
            continue;
        }
        if do_uniq {
            let tok = &bytes[s..e];
            let prev: &[(usize, usize)] = match kept_vec.as_ref() {
                Some(kv) => kv.as_slice(),
                None => &kept_stack[..kept_n],
            };
            let mut dup = false;
            if do_down {
                for &(ps, pe) in prev {
                    if slice_eq_ci50(&bytes[ps..pe], tok) {
                        dup = true;
                        break;
                    }
                }
            } else {
                for &(ps, pe) in prev {
                    if &bytes[ps..pe] == tok {
                        dup = true;
                        break;
                    }
                }
            }
            if dup {
                continue;
            }
        }
        if let Some(ref mut kv) = kept_vec {
            kv.push((s, e));
        } else if kept_n < 16 {
            kept_stack[kept_n] = (s, e);
            kept_n += 1;
        } else {
            let mut kv = Vec::with_capacity(raw_slice.len());
            kv.extend_from_slice(&kept_stack);
            kv.push((s, e));
            kept_vec = Some(kv);
        }
    }

    let final_spans: &[(usize, usize)] = match kept_vec.as_ref() {
        Some(kv) => kv.as_slice(),
        None => &kept_stack[..kept_n],
    };
    let ary = rb_ary_new_capa(final_spans.len() as c_long);
    let mut low_buf = [0u8; 256];
    for &(s, e) in final_spans {
        // Re-fetch rstring_ptr(v) before every allocation for GC.compact safety.
        let cur_p = rstring_ptr(v);
        let sub_len = e - s;
        let sub = if do_down && sub_len > 0 {
            if sub_len <= low_buf.len() {
                let src_sl = std::slice::from_raw_parts(cur_p.add(s), sub_len);
                for k in 0..sub_len {
                    low_buf[k] = src_sl[k].to_ascii_lowercase();
                }
                rb_str_new(low_buf.as_ptr() as *const c_char, sub_len as c_long)
            } else {
                let src_sl = std::slice::from_raw_parts(cur_p.add(s), sub_len);
                let lowered: Vec<u8> = src_sl.iter().map(|b| b.to_ascii_lowercase()).collect();
                rb_str_new(lowered.as_ptr() as *const c_char, sub_len as c_long)
            }
        } else {
            rb_str_new(cur_p.add(s) as *const c_char, sub_len as c_long)
        };
        rb_enc_copy(sub, v);
        rb_ary_push(ary, sub);
    }
    ary
}

/// Wave 50 (P4): Fast exact `Hash#slice(k1, ..., kn)` avoiding Ruby vararg dispatch.
#[inline(never)]
pub unsafe fn rubun_hash_slice50(recv: VALUE, keys: *const VALUE, n: c_int) -> VALUE {
    if ID_PIPE_SLICE50 == 0 {
        ID_PIPE_SLICE50 = rb_intern(c"slice".as_ptr());
    }
    if exact_hash_p(recv) && rb_method_basic_definition_p(rb_cHash, ID_PIPE_SLICE50) != 0 {
        let out = rb_hash_new();
        for i in 0..(n as usize) {
            let k = *keys.add(i);
            let v = rb_hash_lookup2(recv, k, QUNDEF);
            if v != QUNDEF {
                rb_hash_aset(out, k, v);
            }
        }
        return out;
    }
    QUNDEF
}

// ── Wave 51: Fast Kernel#Array(x) and Data/Struct/Hash/Nil#to_h ─────────────

static mut KA51_EPOCH: u64 = u64::MAX;
static mut KA51_NIL_OK: bool = false;
static mut KA51_ARY_OK: bool = false;
static mut KA51_STR_OK: bool = false;
static mut KA51_INT_OK: bool = false;
static mut KA51_SYM_OK: bool = false;
static mut KA51_TRUE_OK: bool = false;
static mut KA51_FALSE_OK: bool = false;
static mut KA51_CLS_EPOCH: u64 = u64::MAX;
static mut KA51_CLS_CACHE: Option<std::collections::HashMap<VALUE, bool>> = None;

unsafe extern "C" fn rubun_ka_owner_probe51(cls: VALUE) -> VALUE {
    let id_im51 = rb_intern(c"instance_method".as_ptr());
    let id_own51 = rb_intern(c"owner".as_ptr());
    let sym = id2sym(rubun_id_kernel_array);
    let um = rb_funcallv(cls, id_im51, 1, &sym);
    if !nil_p(um) && rb_funcallv(um, id_own51, 0, ptr::null()) == rb_mKernel {
        QTRUE
    } else {
        QFALSE
    }
}

#[inline]
unsafe fn ka51_self_uses_stock_kernel_array(self_val: VALUE) -> bool {
    let cls = rb_class_of(self_val);
    if rb_method_basic_definition_p(cls, rubun_id_kernel_array) != 0 {
        return true;
    }
    let ep = rubun_const_epoch
        .wrapping_add(1)
        .wrapping_mul(31)
        .wrapping_add(rubun_epoch_for_id(rubun_id_kernel_array));
    if KA51_CLS_EPOCH != ep {
        if let Some(m) = KA51_CLS_CACHE.as_mut() {
            m.clear();
        }
        KA51_CLS_EPOCH = ep;
    }
    let cacheable = rubun_is_permanent_class(cls)
        || ((rb_type_p(self_val, RUBY_T_CLASS) || rb_type_p(self_val, RUBY_T_MODULE))
            && rubun_is_permanent_class(self_val));
    if !cacheable {
        return false;
    }
    if let Some(m) = KA51_CLS_CACHE.as_ref() {
        if let Some(&ok) = m.get(&cls) {
            return ok;
        }
    }
    let mut state: c_int = 0;
    let res = rb_protect(rubun_ka_owner_probe51, cls, &mut state);
    let ok = if state != 0 {
        rb_set_errinfo(QNIL);
        false
    } else {
        res == QTRUE
    };
    // Re-check epoch and borrow HashMap ONLY after rb_protect returns (zero &mut aliasing across GVL switch).
    let ep_after = rubun_const_epoch
        .wrapping_add(1)
        .wrapping_mul(31)
        .wrapping_add(rubun_epoch_for_id(rubun_id_kernel_array));
    if ep_after == ep {
        if KA51_CLS_EPOCH != ep_after {
            if let Some(m) = KA51_CLS_CACHE.as_mut() {
                m.clear();
            }
            KA51_CLS_EPOCH = ep_after;
        }
        let map = KA51_CLS_CACHE.get_or_insert_with(std::collections::HashMap::new);
        if map.len() < 1024 {
            rubun_gc_pin_class(cls);
            map.insert(cls, ok);
        }
    }
    ok
}

#[inline]
unsafe fn ka51_refresh_target_flags() {
    let ep = rubun_const_epoch
        .wrapping_add(1)
        .wrapping_mul(31)
        .wrapping_add(rubun_epoch_for_id(rubun_id_to_ary))
        .wrapping_mul(31)
        .wrapping_add(rubun_epoch_for_id(rubun_id_to_a));
    if KA51_EPOCH == ep {
        return;
    }
    KA51_NIL_OK = rb_method_basic_definition_p(rb_cNilClass, rubun_id_to_a) != 0
        && rb_method_boundp(rb_cNilClass, rubun_id_to_ary, 0) == 0;
    KA51_ARY_OK = rb_method_basic_definition_p(rb_cArray, rubun_id_to_ary) != 0;
    KA51_STR_OK = rb_method_boundp(rb_cString, rubun_id_to_ary, 0) == 0
        && rb_method_boundp(rb_cString, rubun_id_to_a, 0) == 0;
    KA51_INT_OK = rb_method_boundp(rb_cInteger, rubun_id_to_ary, 0) == 0
        && rb_method_boundp(rb_cInteger, rubun_id_to_a, 0) == 0;
    KA51_SYM_OK = rb_method_boundp(rb_cSymbol, rubun_id_to_ary, 0) == 0
        && rb_method_boundp(rb_cSymbol, rubun_id_to_a, 0) == 0;
    KA51_TRUE_OK = rb_method_boundp(rb_cTrueClass, rubun_id_to_ary, 0) == 0
        && rb_method_boundp(rb_cTrueClass, rubun_id_to_a, 0) == 0;
    KA51_FALSE_OK = rb_method_boundp(rb_cFalseClass, rubun_id_to_ary, 0) == 0
        && rb_method_boundp(rb_cFalseClass, rubun_id_to_a, 0) == 0;
    KA51_EPOCH = ep;
}

static mut KA51_OBJ_EPOCH56: u64 = u64::MAX;
static mut KA51_OBJ_LAST_CLS56: VALUE = 0;
static mut KA51_OBJ_LAST_MODE56: u8 = 0;
static mut KA51_OBJ_CACHE56: Option<std::collections::HashMap<VALUE, u8>> = None;
static mut KA51_ID_RTM56: ID = 0;
static mut KA51_IV_SEL_ALIASES56: ID = 0;

unsafe extern "C" fn rubun_ka_obj_probe56(vc: VALUE) -> VALUE {
    if rb_method_boundp(vc, rubun_id_to_ary, 0) != 0
        || rb_method_boundp(vc, rubun_id_to_a, 0) != 0
    {
        return long2fix(0);
    }
    let rt_basic = rb_method_basic_definition_p(vc, rubun_id_respond_to_p) != 0;
    let rtm_basic = rb_method_basic_definition_p(vc, KA51_ID_RTM56) != 0;
    if rt_basic && rtm_basic {
        return long2fix(1);
    }
    let id_ar = rb_intern(c"ActiveRecord".as_ptr());
    if rb_const_defined_at(rb_cObject, id_ar) == 0 {
        return long2fix(0);
    }
    let m_ar = rb_const_get_at(rb_cObject, id_ar);
    let id_dsa = rb_intern(c"DynamicSelectedAliases".as_ptr());
    if !rb_type_p(m_ar, RUBY_T_MODULE) || rb_const_defined_at(m_ar, id_dsa) == 0 {
        return long2fix(0);
    }
    let m_dsa = rb_const_get_at(m_ar, id_dsa);
    let id_im = rb_intern(c"instance_method".as_ptr());
    let id_own = rb_intern(c"owner".as_ptr());
    let rt_ok = if rt_basic {
        true
    } else {
        let sym_rt = id2sym(rubun_id_respond_to_p);
        let um = rb_funcallv(vc, id_im, 1, &sym_rt);
        let own = rb_funcallv(um, id_own, 0, ptr::null());
        own == rb_mKernel || own == m_dsa
    };
    if !rt_ok {
        return long2fix(0);
    }
    let rtm_ok = if rtm_basic {
        true
    } else {
        let sym_rtm = id2sym(KA51_ID_RTM56);
        let um = rb_funcallv(vc, id_im, 1, &sym_rtm);
        let own = rb_funcallv(um, id_own, 0, ptr::null());
        own == rb_mKernel || own == m_dsa
    };
    long2fix(if rtm_ok { 2 } else { 0 })
}

#[inline]
unsafe fn ka51_obj_is_plain_wrap56(v: VALUE) -> bool {
    if KA51_ID_RTM56 == 0 {
        KA51_ID_RTM56 = rb_intern(c"respond_to_missing?".as_ptr());
        KA51_IV_SEL_ALIASES56 = rb_intern(c"@__selected_aliases".as_ptr());
    }
    let ep = rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_mul(31)
        .wrapping_add(rubun_epoch_for_id(rubun_id_to_ary))
        .wrapping_mul(31)
        .wrapping_add(rubun_epoch_for_id(rubun_id_to_a))
        .wrapping_mul(31)
        .wrapping_add(rubun_epoch_for_id(rubun_id_respond_to_p))
        .wrapping_mul(31)
        .wrapping_add(rubun_epoch_for_id(KA51_ID_RTM56));
    let vc = rbasic_class(v);
    let mode = if KA51_OBJ_EPOCH56 == ep && KA51_OBJ_LAST_CLS56 == vc {
        KA51_OBJ_LAST_MODE56
    } else {
        if KA51_OBJ_EPOCH56 != ep {
            if let Some(m) = KA51_OBJ_CACHE56.as_mut() {
                m.clear();
            }
            KA51_OBJ_LAST_CLS56 = 0;
            KA51_OBJ_LAST_MODE56 = 0;
            KA51_OBJ_EPOCH56 = ep;
        }
        let cached_m = if let Some(map) = KA51_OBJ_CACHE56.as_ref() {
            map.get(&vc).copied()
        } else {
            None
        };
        if let Some(m) = cached_m {
            KA51_OBJ_LAST_CLS56 = vc;
            KA51_OBJ_LAST_MODE56 = m;
            m
        } else {
            if vc != rb_obj_class(v) || !rubun_is_permanent_class(vc) {
                return false;
            }
            let mut state: c_int = 0;
            let res = rb_protect(rubun_ka_obj_probe56, vc, &mut state);
            let m = if state != 0 {
                rb_set_errinfo(QNIL);
                0
            } else if fixnum_p(res) {
                fix2long(res) as u8
            } else {
                0
            };
            // Re-borrow HashMap ONLY after rb_protect returns (zero &mut aliasing across GVL switch).
            let ep_after = rubun_const_epoch
                .wrapping_add(rubun_mixin_epoch)
                .wrapping_mul(31)
                .wrapping_add(rubun_epoch_for_id(rubun_id_to_ary))
                .wrapping_mul(31)
                .wrapping_add(rubun_epoch_for_id(rubun_id_to_a))
                .wrapping_mul(31)
                .wrapping_add(rubun_epoch_for_id(rubun_id_respond_to_p))
                .wrapping_mul(31)
                .wrapping_add(rubun_epoch_for_id(KA51_ID_RTM56));
            if ep_after == ep {
                if KA51_OBJ_EPOCH56 != ep_after {
                    if let Some(cm) = KA51_OBJ_CACHE56.as_mut() {
                        cm.clear();
                    }
                    KA51_OBJ_LAST_CLS56 = 0;
                    KA51_OBJ_LAST_MODE56 = 0;
                    KA51_OBJ_EPOCH56 = ep_after;
                }
                let map = KA51_OBJ_CACHE56.get_or_insert_with(std::collections::HashMap::new);
                if map.len() < 1024 {
                    rubun_gc_pin_class(vc);
                    map.insert(vc, m);
                    KA51_OBJ_LAST_CLS56 = vc;
                    KA51_OBJ_LAST_MODE56 = m;
                }
            }
            m
        }
    };
    match mode {
        1 => true,
        2 => nil_p(rubun_ivar_get_shape_fast(v, KA51_IV_SEL_ALIASES56)),
        _ => false,
    }
}

/// Wave 51 + Wave 56: Fast receiverless `Kernel#Array(v)` intrinsic.
#[inline]
pub unsafe fn rubun_kernel_array51(self_val: VALUE, v: VALUE) -> VALUE {
    if ka51_self_uses_stock_kernel_array(self_val) {
        ka51_refresh_target_flags();
        if nil_p(v) && KA51_NIL_OK {
            return rb_ary_new();
        }
        if exact_ary_p(v) && KA51_ARY_OK {
            return v;
        }
        if (exact_str_p(v) && KA51_STR_OK)
            || (fixnum_p(v) && KA51_INT_OK)
            || (symbol_p(v) && KA51_SYM_OK)
            || (v == QTRUE && KA51_TRUE_OK)
            || (v == QFALSE && KA51_FALSE_OK)
        {
            return rb_ary_new_from_values(1, &v);
        }
        if !special_const_p(v) && rb_type_p(v, RUBY_T_OBJECT) && ka51_obj_is_plain_wrap56(v) {
            return rb_ary_new_from_values(1, &v);
        }
    }
    rb_funcallv(self_val, rubun_id_kernel_array, 1, &v)
}

static mut TO_H_STRUCT_EPOCH51: u64 = u64::MAX;
static mut TO_H_STRUCT_CACHE51: Option<std::collections::HashMap<VALUE, Option<VALUE>>> = None;

unsafe extern "C" fn rubun_to_h_struct_probe51(rk: VALUE) -> VALUE {
    let id_im51 = rb_intern(c"instance_method".as_ptr());
    let id_own51 = rb_intern(c"owner".as_ptr());
    let id_members51 = rb_intern(c"members".as_ptr());
    let sym = id2sym(rubun_id_to_h);
    let um = rb_funcallv(rk, id_im51, 1, &sym);
    if nil_p(um) {
        return QFALSE;
    }
    let owner = rb_funcallv(um, id_own51, 0, ptr::null());
    let stock_owner = owner == rb_cStruct || (!nil_p(rubun_cData_wp) && owner == rubun_cData_wp);
    if !stock_owner {
        return QFALSE;
    }
    let members = rb_funcallv(rk, id_members51, 0, ptr::null());
    if !exact_ary_p(members) {
        return QFALSE;
    }
    let n = rarray_len(members);
    if n < 0 || n >= 32767 {
        return QFALSE;
    }
    for i in 0..n {
        if !symbol_p(rarray_aref(members, i)) {
            return QFALSE;
        }
    }
    members
}

#[inline(never)]
unsafe fn rubun_data_struct_to_h51(recv: VALUE) -> VALUE {
    let rk = rbasic_class(recv);
    if rk != rb_obj_class(recv) || rk == rb_cStruct || rk == rubun_cData_wp || !rubun_is_permanent_class(rk) {
        return rb_funcallv(recv, rubun_id_to_h, 0, ptr::null());
    }
    let ep = rubun_const_epoch
        .wrapping_add(1)
        .wrapping_mul(31)
        .wrapping_add(rubun_epoch_for_id(rubun_id_to_h));
    if TO_H_STRUCT_EPOCH51 != ep {
        if let Some(m) = TO_H_STRUCT_CACHE51.as_mut() {
            m.clear();
        }
        TO_H_STRUCT_EPOCH51 = ep;
    }
    let cached_entry = if let Some(map) = TO_H_STRUCT_CACHE51.as_ref() {
        map.get(&rk).copied()
    } else {
        None
    };
    let members_opt = if let Some(entry) = cached_entry {
        entry
    } else {
        let mut state: c_int = 0;
        let out = rb_protect(rubun_to_h_struct_probe51, rk, &mut state);
        let entry = if state != 0 {
            rb_set_errinfo(QNIL);
            None
        } else if exact_ary_p(out) {
            rubun_gc_pin(out);
            Some(out)
        } else {
            None
        };
        let ep_after = rubun_const_epoch
            .wrapping_add(1)
            .wrapping_mul(31)
            .wrapping_add(rubun_epoch_for_id(rubun_id_to_h));
        if ep_after == ep {
            if TO_H_STRUCT_EPOCH51 != ep_after {
                if let Some(m) = TO_H_STRUCT_CACHE51.as_mut() {
                    m.clear();
                }
                TO_H_STRUCT_EPOCH51 = ep_after;
            }
            let map = TO_H_STRUCT_CACHE51.get_or_insert_with(std::collections::HashMap::new);
            if map.len() < 1024 {
                rubun_gc_pin_class(rk);
                map.insert(rk, entry);
            }
        }
        entry
    };
    if let Some(members) = members_opt {
        let n = rarray_len(members);
        if rstruct_len(recv) == n {
            let h = rb_hash_new_capa(n as c_long);
            for i in 0..n {
                rb_hash_aset(h, rarray_aref(members, i), rstruct_get(recv, i));
            }
            return h;
        }
    }
    rb_funcallv(recv, rubun_id_to_h, 0, ptr::null())
}

/// Wave 51: Fast 0-arg, 0-block `.to_h` for Hash, NilClass, empty Array, Data, and Struct.
#[inline]
pub unsafe fn rubun_to_h0(recv: VALUE) -> VALUE {
    if exact_hash_p(recv) && rb_method_basic_definition_p(rb_cHash, rubun_id_to_h) != 0 {
        return recv;
    }
    if nil_p(recv) && rb_method_basic_definition_p(rb_cNilClass, rubun_id_to_h) != 0 {
        return rb_hash_new();
    }
    if exact_ary_p(recv) && rarray_len(recv) == 0 && rb_method_basic_definition_p(rb_cArray, rubun_id_to_h) != 0 {
        return rb_hash_new();
    }
    if !special_const_p(recv) && rb_type_p(recv, RUBY_T_STRUCT) {
        return rubun_data_struct_to_h51(recv);
    }
    rb_funcallv(recv, rubun_id_to_h, 0, ptr::null())
}

/// Duplicates a `**kwrest` Ruby Hash (including `Hash` subclasses like `HashWithIndifferentAccess`)
/// matching CRuby 4.0's exact `**kw` capture semantics (fresh dup preserving subclass).
#[no_mangle]
pub unsafe extern "C" fn rubun_kwrest_dup59(raw: VALUE) -> VALUE {
    if exact_hash_p(raw) {
        rb_hash_dup(raw)
    } else {
        rb_obj_dup(raw)
    }
}
