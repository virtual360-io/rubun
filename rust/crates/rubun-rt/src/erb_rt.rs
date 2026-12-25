#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * erb_rt.rs — High-Performance Pure Rust ERB, ActionView & Routing Runtime
 *
 * Ported 1:1 from runtime/rubun_erb.c with full CRuby longjmp safety (zero Drop
 * values live across any rb_* call).
 *
 * Implements:
 *   1. ARM64 NEON SIMD HTML Escaper + ENC_CODERANGE-preserving direct buffer ops
 *      (eliminates repeated coderange_scan() & per-char rb_str_buf_cat()!)
 *   2. Native ActionView::OutputBuffer, ActiveSupport::SafeBuffer & ERB::Util
 *   3. Native ActionView::Helpers::TagHelper::TagBuilder (tag_options,
 *      content_tag_string, self_closing_tag_string), RecordIdentifier#dom_id,
 *      and AOT Direct-Stream Tag Fusion helpers
 *   4. Native ActionDispatch OptimizedUrlHelper#call (pre-flattened route plan)
 *      & Journey::Router::Utils.escape_segment / escape_path / escape_fragment (256-byte LUT)
 *   5. AOT ERB Template Registry & Direct Partial / Collection Streaming engine
 */

use crate::core_rt::*;
use crate::fast_rails::{fast_skipped, inherited_stock_method, stock_method};
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::ptr;

#[repr(C)]
pub struct RubunErbStackLocals {
    pub keys: *const ID,
    pub vals: *const VALUE,
    pub len: usize,
}

#[inline(always)]
pub unsafe fn rubun_erb_stack_local_get_from(p: *const RubunErbStackLocals, id: ID) -> VALUE {
    if p.is_null() {
        return QUNDEF;
    }
    let sl = &*p;
    let mut i = sl.len;
    while i > 0 {
        i -= 1;
        if *sl.keys.add(i) == id {
            return *sl.vals.add(i);
        }
    }
    QUNDEF
}

#[inline(always)]
pub unsafe fn rubun_erb_stack_locals_len_from(p: *const RubunErbStackLocals) -> usize {
    if p.is_null() {
        0
    } else {
        (*p).len
    }
}

#[inline(never)]
pub unsafe fn rubun_erb_stack_locals_to_hash_from(p: *const RubunErbStackLocals) -> VALUE {
    if p.is_null() {
        return rb_hash_new();
    }
    let sl = &*p;
    let h = rb_hash_new_capa(sl.len as c_long);
    for i in 0..sl.len {
        rb_hash_aset(h, id2sym(*sl.keys.add(i)), *sl.vals.add(i));
    }
    h
}

/// Fast HTML-escape returning a plain `String` with exact CRuby encoding parity
/// (used by fused `ERB::Escape.html_escape(expr.to_s)` / `CGI.escapeHTML(expr.to_s)`
/// when static type hints predict `Integer`/`String`/`nil`).
/// Returns `QUNDEF` if the input cannot be handled on the fast SIMD path so caller falls back.
#[inline(always)]
pub unsafe fn rubun_erb_html_escape_str_direct(val: VALUE) -> VALUE {
    rubun_erb_init_enc_indices();
    if nil_p(val) {
        return rubun_erb_usascii_buf_new(0);
    }
    if fixnum_p(val) {
        let dst = rubun_erb_usascii_buf_new(24);
        rubun_erb_cat_fixnum(dst, fix2long(val) as c_long);
        return dst;
    }
    if exact_str_p(val) {
        let enc = string_encoding_index(val);
        let len = rstring_len(val);
        let dst = if enc == rubun_utf8_idx {
            if len == 0 {
                return rb_utf8_str_new(ptr::null(), 0);
            }
            rubun_erb_utf8_buf_new((len + 16) as c_long)
        } else if enc == rubun_usascii_idx {
            if len == 0 {
                return rubun_erb_usascii_buf_new(0);
            }
            rubun_erb_usascii_buf_new((len + 16) as c_long)
        } else {
            return QUNDEF;
        };
        if rubun_erb_html_escape_into(dst, val) != 0 {
            return dst;
        }
    }
    QUNDEF
}

#[inline(always)]
unsafe fn rubun_is_stdlib_html_escape(recv: VALUE, is_cgi: bool) -> bool {
    static mut C_ERB_ESCAPE: VALUE = QUNDEF;
    static mut C_CGI: VALUE = QUNDEF;
    let expected = if is_cgi {
        if C_CGI == QUNDEF {
            let id_cgi = rb_intern(c"CGI".as_ptr());
            if rb_const_defined_at(rb_cObject, id_cgi) != 0 {
                let c = rb_const_get_at(rb_cObject, id_cgi);
                if rb_type_p(c, RUBY_T_CLASS) || rb_type_p(c, RUBY_T_MODULE) {
                    C_CGI = c;
                    rubun_pin_static(ptr::addr_of_mut!(C_CGI));
                }
            }
        }
        C_CGI
    } else {
        if C_ERB_ESCAPE == QUNDEF {
            let id_erb = rb_intern(c"ERB".as_ptr());
            if rb_const_defined_at(rb_cObject, id_erb) != 0 {
                let c_erb = rb_const_get_at(rb_cObject, id_erb);
                if rb_type_p(c_erb, RUBY_T_CLASS) || rb_type_p(c_erb, RUBY_T_MODULE) {
                    let id_esc = rb_intern(c"Escape".as_ptr());
                    if rb_const_defined_at(c_erb, id_esc) != 0 {
                        let c = rb_const_get_at(c_erb, id_esc);
                        if rb_type_p(c, RUBY_T_CLASS) || rb_type_p(c, RUBY_T_MODULE) {
                            C_ERB_ESCAPE = c;
                            rubun_pin_static(ptr::addr_of_mut!(C_ERB_ESCAPE));
                        }
                    }
                }
            }
        }
        C_ERB_ESCAPE
    };
    expected != QUNDEF && recv == expected
}

/// Checked stdlib `ERB::Escape.html_escape(val.to_s)` / `CGI.escapeHTML(val.to_s)` fast path.
/// Verifies `recv` matches top-level `::ERB::Escape` (is_cgi=false) or `::CGI` (is_cgi=true)
/// before escaping `val` directly without allocating an intermediate `.to_s` String.
#[inline(always)]
pub unsafe fn rubun_erb_html_escape_checked(recv: VALUE, val: VALUE, is_cgi: bool) -> VALUE {
    if !rubun_is_stdlib_html_escape(recv, is_cgi) {
        return QUNDEF;
    }
    rubun_erb_html_escape_str_direct(val)
}

/// Zero-allocation fused `dst << ERB::Escape.html_escape(val.to_s)` / `dst << CGI.escapeHTML(val.to_s)`.
/// Escapes `val` directly into `dst` (single NEON SIMD pass for String, direct decimal write for Fixnum)
/// when `dst` is an unfrozen exact UTF-8/US-ASCII `String` and `esc_recv` is stdlib `ERB::Escape`/`CGI`.
/// Returns 1 on fast-path completion, 0 to fall back to exact Ruby dispatch.
#[inline(always)]
pub unsafe fn rubun_erb_html_escape_append_checked(
    dst: VALUE,
    esc_recv: VALUE,
    val: VALUE,
    is_cgi: bool,
) -> c_int {
    rubun_erb_init_enc_indices();
    if !exact_str_p(dst)
        || obj_frozen(dst)
        || !rubun_erb_enc_ok(string_encoding_index(dst))
        || !rubun_is_stdlib_html_escape(esc_recv, is_cgi)
    {
        return 0;
    }
    if nil_p(val) {
        return 1;
    }
    if fixnum_p(val) {
        rubun_erb_cat_fixnum(dst, fix2long(val) as c_long);
        return 1;
    }
    if exact_str_p(val) {
        return rubun_erb_html_escape_into(dst, val);
    }
    0
}

// A view helper may capture, store, or rebind its block. Give it a Ruby Proc
// with the source arity and a managed lexical frame, including when one helper
// invokes another from its block.
pub unsafe fn rubun_erb_helper_proc(view: VALUE, callback: RbBlockCallFunc, data: VALUE, single_arg: bool) -> VALUE {
    static mut FACTORIES: [VALUE; 2] = [QNIL; 2];
    let factory = ptr::addr_of_mut!(FACTORIES[single_arg as usize]);
    if nil_p(*factory) {
        rubun_pin_static(factory);
        let wrapper = if single_arg {
            c"Module.new { def wrap(cb); proc { |value| instance_exec(value, &cb) }; end }.instance_method(:wrap)"
        } else {
            c"Module.new { def wrap(cb); proc { instance_exec(&cb) }; end }.instance_method(:wrap)"
        };
        *factory = rb_eval_string(wrapper.as_ptr());
    }
    let arguments = [view, rb_proc_new(callback, data)];
    rb_funcallv(*factory, rb_intern(c"bind_call".as_ptr()), 2, arguments.as_ptr())
}

/* ── Cached classes, modules & IDs ──────────────────────────────────────── */
static mut rubun_cOutputBuffer: VALUE = QNIL;
static mut rubun_cTagBuilder: VALUE = QNIL;
static mut rubun_mTagHelper: VALUE = QNIL;
static mut rubun_mOutputSafetyHelper: VALUE = QNIL;
static mut rubun_mUrlHelper: VALUE = QNIL;
static mut rubun_mRoutingUrlFor: VALUE = QNIL;
static mut rubun_cBigDecimal: VALUE = QNIL;
static mut rubun_cJourneyFmt: VALUE = QNIL;
static mut rubun_cJourneyParam: VALUE = QNIL;
static mut rubun_journey_escape_segment: VALUE = QNIL;
static mut rubun_cRouteSet: VALUE = QNIL;
static mut rubun_cLazyRouteSet: VALUE = QNIL;
static mut rubun_cUrlHelper: VALUE = QNIL;
static mut rubun_mFormOptionsHelper: VALUE = QNIL;
static mut rubun_mControllerHelper: VALUE = QNIL;
static mut rubun_mARRead_erb: VALUE = QNIL;
static mut rubun_mARPrimaryKey_erb: VALUE = QNIL;
static mut rubun_rs_PATH: VALUE = QNIL;
static mut rubun_cFanout: VALUE = QNIL;
static mut rubun_mNotif: VALUE = QNIL;

static mut fstr_ad_routes: VALUE = QNIL;
static mut fstr_script_name: VALUE = QNIL;
static mut fstr_orig_script_name: VALUE = QNIL;

static mut rubun_utf8_idx: c_int = -1;
static mut rubun_usascii_idx: c_int = -1;
static mut rubun_bin_idx: c_int = -1;

static mut id_ivar_html_unsafe: ID = 0;
static mut id_ivar_raw_buffer: ID = 0;
static mut id_ivar_route: ID = 0;
static mut id_ivar_options: ID = 0;
static mut id_ivar_required_parts: ID = 0;
static mut id_ivar_segment_keys: ID = 0;
static mut id_ivar_arg_size: ID = 0;
static mut id_ivar_path_formatter: ID = 0;
static mut id_ivar_parts: ID = 0;
static mut id_ivar_path: ID = 0;
static mut id_ivar_requirements: ID = 0;
static mut id_ivar_defaults: ID = 0;
static mut id_ivar_relative_url_root: ID = 0;
static mut id_ivar_default_url_options: ID = 0;
static mut id_ivar__routes: ID = 0;
static mut id_ivar__controller: ID = 0;
static mut id_ivar__request: ID = 0;
static mut id_ivar__url_options: ID = 0;
static mut id_ivar_env: ID = 0;
static mut id_ivar_primary_key_erb: ID = 0;
static mut id_ivar_output_buffer: ID = 0;
static mut id_ivar_virtual_path: ID = 0;
static mut id_ivar_current_template: ID = 0;

static mut id_html_safe_p: ID = 0;
static mut id_html_safe: ID = 0;
static mut id_to_json: ID = 0;
static mut id_to_param: ID = 0;
static mut id_to_key: ID = 0;
static mut id_to_model: ID = 0;
static mut id_model_name: ID = 0;
static mut id_param_key: ID = 0;
static mut id_m_id_erb: ID = 0;
static mut id__read_attribute_erb: ID = 0;
static mut id_url_options: ID = 0;
static mut id_optimize_routes_p: ID = 0;
static mut id__routes: ID = 0;
static mut id_default_url_options: ID = 0;
static mut id_m_controller: ID = 0;
static mut id_m_routes: ID = 0;
static mut id_m_script_name: ID = 0;
static mut id_m_original_script_name: ID = 0;
static mut id_m_engine_script_name: ID = 0;
static mut id_required_parts: ID = 0;
static mut id_reqs_missing_keys_check: ID = 0;
static mut id_match_p: ID = 0;
static mut id_option_text_and_value: ID = 0;
static mut id_option_html_attributes: ID = 0;
static mut id_option_value_selected_p: ID = 0;
static mut id_extract_selected_and_disabled: ID = 0;
static mut id_m_option: ID = 0;
static mut id_listening: ID = 0;
static mut id_notifier_ivar: ID = 0;
static mut id_orig_ob_safe_concat: ID = 0;
static mut id_orig_ob_lshift: ID = 0;
static mut id_orig_ob_safe_expr: ID = 0;
static mut id_orig_erb_unwrapped: ID = 0;
static mut id_orig_xml_name_esc: ID = 0;
static mut id_orig_tag_options: ID = 0;
static mut id_orig_content_tag_string: ID = 0;
static mut id_orig_self_closing_tag_string: ID = 0;
static mut id_orig_time_tag: ID = 0;
static mut id_orig_truncate: ID = 0;
static mut id_m_source_rx: ID = 0;
static mut id_m_iso8601_erb: ID = 0;
static mut id_m_xmlschema_erb: ID = 0;
static mut id_m_truncate_erb: ID = 0;
static mut sym_escape: VALUE = QNIL;
static mut sym_datetime: VALUE = QNIL;
static mut sym_length: VALUE = QNIL;
static mut sym_omission: VALUE = QNIL;
static mut fstr_format_key: VALUE = QNIL;
static mut fstr_datetime_key: VALUE = QNIL;
static mut rubun_time_tag_ok_epoch: u64 = 0;
static mut rubun_time_tag_ok_val: bool = false;
static mut rubun_truncate_ok_epoch: u64 = 0;
static mut rubun_truncate_ok_val: bool = false;
static mut id_orig_dom_id: ID = 0;
static mut id_orig_safe_join: ID = 0;
static mut id_orig_token_list: ID = 0;
static mut id_orig_class_names: ID = 0;
static mut id_orig_link_to: ID = 0;
static mut id_orig_options_for_select: ID = 0;
static mut id_orig_opt_url_call: ID = 0;
static mut id_orig_base_url_call: ID = 0;
static mut id_orig_escape_segment: ID = 0;

static mut sym_trailing_slash: VALUE = QNIL;
static mut sym_original_script_name: VALUE = QNIL;
static mut sym_script_name: VALUE = QNIL;
static mut sym_params: VALUE = QNIL;
static mut sym_anchor: VALUE = QNIL;
static mut sym_format: VALUE = QNIL;

#[inline(always)]
unsafe fn rubun_erb_init_enc_indices() {
    if rubun_utf8_idx < 0 {
        rubun_utf8_idx = rb_utf8_encindex();
        rubun_usascii_idx = rb_usascii_encindex();
        rubun_bin_idx = rb_ascii8bit_encindex();
    }
}

#[inline(always)]
pub unsafe fn rubun_erb_utf8_buf_new(cap: c_long) -> VALUE {
    rubun_erb_init_enc_indices();
    let s = rb_str_buf_new(cap);
    rb_enc_associate_index(s, rubun_utf8_idx);
    rb_enc_coderange_set(s, RUBY_ENC_CODERANGE_7BIT);
    s
}

#[inline(always)]
pub unsafe fn rubun_erb_usascii_buf_new(cap: c_long) -> VALUE {
    rubun_erb_init_enc_indices();
    let s = rb_str_buf_new(cap);
    rb_enc_associate_index(s, rubun_usascii_idx);
    rb_enc_coderange_set(s, RUBY_ENC_CODERANGE_7BIT);
    s
}

/* ── Fast HTML safety check ─────────────────────────────────────────────── */

#[inline(always)]
unsafe fn rubun_erb_is_html_safe(s: VALUE) -> bool {
    static mut ivc_sb_unsafe: RubunIvarCache = RubunIvarCache::new();
    if special_const_p(s) {
        return false;
    }
    let cls = rbasic_class(s);
    if cls == rb_cString {
        return false;
    }
    if cls == rubun_cSafeBuffer {
        return nil_p(rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_sb_unsafe),
            s,
            id_ivar_html_unsafe,
        ));
    }
    if id_html_safe_p == 0 {
        id_html_safe_p = rb_intern(c"html_safe?".as_ptr());
    }
    rtest(rb_funcallv(s, id_html_safe_p, 0, ptr::null()))
}

#[inline(always)]
unsafe fn rubun_erb_enc_ok(enc: c_int) -> bool {
    enc == rubun_utf8_idx || enc == rubun_usascii_idx
}

/* Geometric buffer growth avoiding O(N^2) reallocs on repeated appends */
#[inline(always)]
unsafe fn rubun_erb_ensure_cap(dst: VALUE, cur_len: isize, extra: isize) {
    let capa = rb_str_capacity(dst);
    let need = cur_len + extra;
    if (need as usize) > capa {
        let mut new_capa = (capa as isize) + ((capa as isize) >> 1);
        if new_capa < need {
            new_capa = need;
        }
        if new_capa < 128 {
            new_capa = 128;
        }
        rb_str_modify_expand(dst, (new_capa - cur_len) as c_long);
    } else {
        rb_str_modify(dst);
    }
}

/* Compute exact resulting coderange without triggering coderange_scan! */
#[inline(always)]
unsafe fn rubun_merge_coderange(
    dst: VALUE,
    dst_enc: c_int,
    old_len: isize,
    mut old_cr: usize,
    src_is_7bit: bool,
    src_cr: usize,
    src_enc: c_int,
) -> usize {
    if old_len == 0 && old_cr == RUBY_ENC_CODERANGE_UNKNOWN {
        old_cr = RUBY_ENC_CODERANGE_7BIT;
    }
    if src_is_7bit || src_cr == RUBY_ENC_CODERANGE_7BIT {
        if old_cr == RUBY_ENC_CODERANGE_7BIT {
            return RUBY_ENC_CODERANGE_7BIT;
        }
        if old_cr == RUBY_ENC_CODERANGE_VALID {
            return RUBY_ENC_CODERANGE_VALID;
        }
        return RUBY_ENC_CODERANGE_UNKNOWN;
    }
    if src_cr == RUBY_ENC_CODERANGE_VALID && src_enc == rubun_utf8_idx {
        if dst_enc == rubun_usascii_idx {
            rb_enc_associate_index(dst, rubun_utf8_idx);
        }
        if old_cr == RUBY_ENC_CODERANGE_7BIT || old_cr == RUBY_ENC_CODERANGE_VALID {
            return RUBY_ENC_CODERANGE_VALID;
        }
    } else if dst_enc == rubun_usascii_idx && src_enc == rubun_utf8_idx {
        rb_enc_associate_index(dst, rubun_utf8_idx);
    }
    RUBY_ENC_CODERANGE_UNKNOWN
}

/* ── Section 1: Exported Direct Buffer & NEON SIMD HTML Escaper ─────────── */

pub unsafe fn rubun_erb_cat_lit(dst: VALUE, lit: *const c_char, len: c_long, ascii_only: c_int) {
    if len <= 0 {
        return;
    }
    rubun_erb_init_enc_indices();
    let dst_enc = string_encoding_index(dst);
    let is_ascii = ascii_only != 0;
    if !rubun_erb_enc_ok(dst_enc) {
        if dst_enc == rubun_bin_idx {
            let old_len = rstring_len(dst);
            let old_cr = rb_enc_coderange(dst);
            if is_ascii {
                rb_str_cat(dst, lit, len);
                if old_len == 0 || old_cr == RUBY_ENC_CODERANGE_7BIT {
                    rb_enc_coderange_set(dst, RUBY_ENC_CODERANGE_7BIT);
                } else if old_cr == RUBY_ENC_CODERANGE_VALID {
                    rb_enc_coderange_set(dst, RUBY_ENC_CODERANGE_VALID);
                }
                return;
            }
            if old_len == 0
                || old_cr == RUBY_ENC_CODERANGE_7BIT
                || rb_enc_str_coderange(dst) as usize == RUBY_ENC_CODERANGE_7BIT
            {
                rb_str_cat(dst, lit, len);
                rb_enc_associate_index(dst, rubun_utf8_idx);
                rb_enc_coderange_set(dst, RUBY_ENC_CODERANGE_VALID);
                return;
            }
        }
        let s = rb_utf8_str_new(lit, len);
        rb_str_concat(dst, s);
        return;
    }
    let old_len = rstring_len(dst);
    let old_cr = rb_enc_coderange(dst);
    // CRuby checks mutability, grows the buffer, and publishes its length in one call.
    rb_str_cat(dst, lit, len);
    let new_cr = rubun_merge_coderange(
        dst,
        dst_enc,
        old_len,
        old_cr,
        is_ascii,
        if is_ascii {
            RUBY_ENC_CODERANGE_7BIT
        } else {
            RUBY_ENC_CODERANGE_VALID
        },
        if is_ascii {
            rubun_usascii_idx
        } else {
            rubun_utf8_idx
        },
    );
    rb_enc_coderange_set(dst, new_cr);
}

pub unsafe fn rubun_erb_cat_fixnum(dst: VALUE, n: c_long) {
    let mut tmp = [0u8; 32];
    let neg = n < 0;
    let mut u: u64 = if neg {
        (-(n + 1)) as u64 + 1
    } else {
        n as u64
    };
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
    rubun_erb_cat_lit(
        dst,
        tmp.as_ptr().add(idx) as *const c_char,
        (tmp.len() - idx) as c_long,
        1,
    );
}

pub unsafe fn rubun_erb_cat_str_raw(dst: VALUE, src: VALUE) -> c_int {
    rubun_erb_init_enc_indices();
    if dst == src {
        rb_str_concat(dst, src);
        return 1;
    }
    let slen = rstring_len(src);
    if slen == 0 {
        return 1;
    }
    let dst_enc = string_encoding_index(dst);
    let src_enc = string_encoding_index(src);
    let old_len = rstring_len(dst);
    let old_cr = rb_enc_coderange(dst);
    let src_cr = rb_enc_coderange(src);
    if !rubun_erb_enc_ok(dst_enc) || !rubun_erb_enc_ok(src_enc) {
        if dst_enc == rubun_bin_idx && rubun_erb_enc_ok(src_enc) {
            if src_cr == RUBY_ENC_CODERANGE_7BIT {
                rubun_erb_ensure_cap(dst, old_len, slen);
                let sp = rstring_ptr(src);
                ptr::copy_nonoverlapping(sp, rstring_ptr_mut(dst).offset(old_len), slen as usize);
                rb_str_set_len(dst, (old_len + slen) as c_long);
                if old_len == 0 || old_cr == RUBY_ENC_CODERANGE_7BIT {
                    rb_enc_coderange_set(dst, RUBY_ENC_CODERANGE_7BIT);
                } else if old_cr == RUBY_ENC_CODERANGE_VALID {
                    rb_enc_coderange_set(dst, RUBY_ENC_CODERANGE_VALID);
                }
                return 1;
            }
            if src_cr == RUBY_ENC_CODERANGE_VALID
                && src_enc == rubun_utf8_idx
                && (old_len == 0
                    || old_cr == RUBY_ENC_CODERANGE_7BIT
                    || rb_enc_str_coderange(dst) as usize == RUBY_ENC_CODERANGE_7BIT)
            {
                rubun_erb_ensure_cap(dst, old_len, slen);
                let sp = rstring_ptr(src);
                ptr::copy_nonoverlapping(sp, rstring_ptr_mut(dst).offset(old_len), slen as usize);
                rb_str_set_len(dst, (old_len + slen) as c_long);
                rb_enc_associate_index(dst, rubun_utf8_idx);
                rb_enc_coderange_set(dst, RUBY_ENC_CODERANGE_VALID);
                return 1;
            }
        } else if dst_enc == rubun_bin_idx && src_enc == rubun_bin_idx {
            rubun_erb_ensure_cap(dst, old_len, slen);
            let sp = rstring_ptr(src);
            ptr::copy_nonoverlapping(sp, rstring_ptr_mut(dst).offset(old_len), slen as usize);
            rb_str_set_len(dst, (old_len + slen) as c_long);
            if src_cr == RUBY_ENC_CODERANGE_7BIT && (old_len == 0 || old_cr == RUBY_ENC_CODERANGE_7BIT) {
                rb_enc_coderange_set(dst, RUBY_ENC_CODERANGE_7BIT);
            }
            return 1;
        }
        return 0;
    }
    rubun_erb_ensure_cap(dst, old_len, slen);
    /* Re-read src ptr AFTER modify_expand in case dst/src shared a COW buffer */
    let sp = rstring_ptr(src);
    ptr::copy_nonoverlapping(sp, rstring_ptr_mut(dst).offset(old_len), slen as usize);
    rb_str_set_len(dst, (old_len + slen) as c_long);
    let new_cr = rubun_merge_coderange(
        dst,
        dst_enc,
        old_len,
        old_cr,
        src_cr == RUBY_ENC_CODERANGE_7BIT,
        src_cr,
        src_enc,
    );
    if new_cr != RUBY_ENC_CODERANGE_UNKNOWN {
        rb_enc_coderange_set(dst, new_cr);
    }
    1
}

/* Inline helper to emit a single byte or HTML entity into out buffer */
#[inline(always)]
unsafe fn rubun_emit_html_byte(out: *mut u8, c: u8) -> *mut u8 {
    match c {
        b'&' => {
            ptr::copy_nonoverlapping(b"&amp;".as_ptr(), out, 5);
            out.add(5)
        }
        b'<' => {
            ptr::copy_nonoverlapping(b"&lt;".as_ptr(), out, 4);
            out.add(4)
        }
        b'>' => {
            ptr::copy_nonoverlapping(b"&gt;".as_ptr(), out, 4);
            out.add(4)
        }
        b'"' => {
            ptr::copy_nonoverlapping(b"&quot;".as_ptr(), out, 6);
            out.add(6)
        }
        b'\'' => {
            ptr::copy_nonoverlapping(b"&#39;".as_ptr(), out, 5);
            out.add(5)
        }
        _ => {
            *out = c;
            out.add(1)
        }
    }
}

/*
 * ARM64 NEON SIMD HTML Escaper with single-pass direct write & exact
 * ENC_CODERANGE propagation!
 *
 * Scans 16 bytes/iter via NEON (or scalar fallback on non-ARM64):
 *   - Clean strings (no & < > " '): 1 single memcpy, 0 allocs, exact coderange!
 *   - Dirty strings (e.g. 1.12MB docs/api.md): pre-reserves once, NEON-copies
 *     clean 16-byte blocks with vst1q_u8, writes entities inline, sets len
 *     ONCE, and preserves exact ENC_CODERANGE so CRuby NEVER runs coderange_scan!
 */
#[cold]
#[inline(never)]
unsafe fn rubun_erb_html_escape_into_bin(dst: VALUE, src: VALUE, src_enc: c_int) -> c_int {
    let old_len = rstring_len(dst);
    let old_cr = if old_len == 0 {
        RUBY_ENC_CODERANGE_7BIT
    } else {
        let cr = rb_enc_coderange(dst);
        if cr == RUBY_ENC_CODERANGE_UNKNOWN {
            rb_enc_str_coderange(dst) as usize
        } else {
            cr
        }
    };
    if old_cr != RUBY_ENC_CODERANGE_7BIT {
        return 0;
    }
    let mut src_cr = rb_enc_coderange(src);
    if src_cr == RUBY_ENC_CODERANGE_UNKNOWN {
        src_cr = rb_enc_str_coderange(src) as usize;
    }
    if src_cr == RUBY_ENC_CODERANGE_BROKEN {
        return 0;
    }
    let src_7bit = src_cr == RUBY_ENC_CODERANGE_7BIT;
    if !src_7bit && src_enc != rubun_utf8_idx {
        return 0;
    }
    rb_enc_associate_index(dst, if src_7bit { rubun_usascii_idx } else { rubun_utf8_idx });
    rb_enc_coderange_set(dst, RUBY_ENC_CODERANGE_7BIT);
    let ok = rubun_erb_html_escape_into(dst, src);
    if ok == 0 || src_7bit {
        rb_enc_associate_index(dst, rubun_bin_idx);
        rb_enc_coderange_set(dst, RUBY_ENC_CODERANGE_7BIT);
    }
    ok
}

pub unsafe fn rubun_erb_html_escape_into(dst: VALUE, src: VALUE) -> c_int {
    rubun_erb_init_enc_indices();
    if dst == src || !rb_type_p(src, RUBY_T_STRING) {
        return 0;
    }
    let dst_enc = string_encoding_index(dst);
    let src_enc = string_encoding_index(src);
    if !rubun_erb_enc_ok(src_enc) {
        return 0;
    }
    if !rubun_erb_enc_ok(dst_enc) {
        if dst_enc == rubun_bin_idx {
            let len = rstring_len(src);
            if len == 0 {
                return 1;
            }
            return rubun_erb_html_escape_into_bin(dst, src, src_enc);
        }
        return 0;
    }

    let len = rstring_len(src);
    if len == 0 {
        return 1;
    }

    let mut p = rstring_ptr(src);
    let mut i: isize = 0;
    let mut hi_bits: u8 = 0;

    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::*;
        let v_amp = vdupq_n_u8(b'&');
        let v_lt = vdupq_n_u8(b'<');
        let v_gt = vdupq_n_u8(b'>');
        let v_dq = vdupq_n_u8(b'"');
        let v_sq = vdupq_n_u8(b'\'');
        let mut v_hi = vdupq_n_u8(0);
        while i + 16 <= len {
            let v = vld1q_u8(p.offset(i));
            v_hi = vorrq_u8(v_hi, v);
            let m = vorrq_u8(
                vorrq_u8(vceqq_u8(v, v_amp), vceqq_u8(v, v_lt)),
                vorrq_u8(
                    vorrq_u8(vceqq_u8(v, v_gt), vceqq_u8(v, v_dq)),
                    vceqq_u8(v, v_sq),
                ),
            );
            if vmaxvq_u8(m) != 0 {
                break;
            }
            i += 16;
        }
        hi_bits |= vmaxvq_u8(v_hi);
    }

    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::*;
        let v_amp = _mm_set1_epi8(b'&' as i8);
        let v_lt = _mm_set1_epi8(b'<' as i8);
        let v_gt = _mm_set1_epi8(b'>' as i8);
        let v_dq = _mm_set1_epi8(b'"' as i8);
        let v_sq = _mm_set1_epi8(b'\'' as i8);
        let mut v_hi = _mm_setzero_si128();
        while i + 16 <= len {
            let v = _mm_loadu_si128(p.offset(i) as *const __m128i);
            v_hi = _mm_or_si128(v_hi, v);
            let m = _mm_or_si128(
                _mm_or_si128(_mm_cmpeq_epi8(v, v_amp), _mm_cmpeq_epi8(v, v_lt)),
                _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(v, v_gt), _mm_cmpeq_epi8(v, v_dq)),
                    _mm_cmpeq_epi8(v, v_sq),
                ),
            );
            if _mm_movemask_epi8(m) != 0 {
                break;
            }
            i += 16;
        }
        if _mm_movemask_epi8(v_hi) != 0 {
            hi_bits |= 0x80;
        }
    }

    while i < len {
        let c = *p.offset(i);
        if c == b'&' || c == b'<' || c == b'>' || c == b'"' || c == b'\'' {
            break;
        }
        hi_bits |= c;
        i += 1;
    }

    let old_cr = rb_enc_coderange(dst);
    let src_cr = rb_enc_coderange(src);
    let old_len = rstring_len(dst);

    /* Fast path: ZERO special characters in src! */
    if i == len {
        let src_7bit = (hi_bits < 0x80) || (src_cr == RUBY_ENC_CODERANGE_7BIT);
        rubun_erb_ensure_cap(dst, old_len, len);
        p = rstring_ptr(src);
        ptr::copy_nonoverlapping(p, rstring_ptr_mut(dst).offset(old_len), len as usize);
        rb_str_set_len(dst, (old_len + len) as c_long);
        let new_cr =
            rubun_merge_coderange(dst, dst_enc, old_len, old_cr, src_7bit, src_cr, src_enc);
        if new_cr != RUBY_ENC_CODERANGE_UNKNOWN {
            rb_enc_coderange_set(dst, new_cr);
        }
        return 1;
    }

    /* Dirty path: reserve upfront once (len + 12.5% + 96), grow only on extreme escaping */
    let est_extra = len + (len >> 3) + 96;
    rubun_erb_ensure_cap(dst, old_len, est_extra);
    p = rstring_ptr(src); /* re-fetch after modify_expand */
    let mut base = rstring_ptr_mut(dst);
    let mut capa = rb_str_capacity(dst);
    let mut out = base.offset(old_len);
    if i > 0 {
        ptr::copy_nonoverlapping(p, out, i as usize);
        out = out.offset(i);
    }

    /* Emit the triggering special char at p[i] */
    out = rubun_emit_html_byte(out, *p.offset(i));
    i += 1;

    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::*;
        let v_amp = vdupq_n_u8(b'&');
        let v_lt = vdupq_n_u8(b'<');
        let v_gt = vdupq_n_u8(b'>');
        let v_dq = vdupq_n_u8(b'"');
        let v_sq = vdupq_n_u8(b'\'');
        let mut v_hi = vdupq_n_u8(0);
        while i + 16 <= len {
            let out_pos = out.offset_from(base);
            if ((out_pos + 112) as usize) > capa {
                rb_str_set_len(dst, out_pos as c_long);
                let rem = len - i;
                let grow = rem + (rem >> 1) + 256;
                rb_str_modify_expand(dst, grow as c_long);
                p = rstring_ptr(src);
                base = rstring_ptr_mut(dst);
                capa = rb_str_capacity(dst);
                out = base.offset(out_pos);
            }
            let v = vld1q_u8(p.offset(i));
            v_hi = vorrq_u8(v_hi, v);
            let m = vorrq_u8(
                vorrq_u8(vceqq_u8(v, v_amp), vceqq_u8(v, v_lt)),
                vorrq_u8(
                    vorrq_u8(vceqq_u8(v, v_gt), vceqq_u8(v, v_dq)),
                    vceqq_u8(v, v_sq),
                ),
            );
            if vmaxvq_u8(m) == 0 {
                vst1q_u8(out, v);
                out = out.add(16);
                i += 16;
            } else {
                let q = p.offset(i);
                for k in 0..16usize {
                    out = rubun_emit_html_byte(out, *q.add(k));
                }
                i += 16;
            }
        }
        hi_bits |= vmaxvq_u8(v_hi);
    }

    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::*;
        let v_amp = _mm_set1_epi8(b'&' as i8);
        let v_lt = _mm_set1_epi8(b'<' as i8);
        let v_gt = _mm_set1_epi8(b'>' as i8);
        let v_dq = _mm_set1_epi8(b'"' as i8);
        let v_sq = _mm_set1_epi8(b'\'' as i8);
        let mut v_hi = _mm_setzero_si128();
        while i + 16 <= len {
            let out_pos = out.offset_from(base);
            if ((out_pos + 112) as usize) > capa {
                rb_str_set_len(dst, out_pos as c_long);
                let rem = len - i;
                let grow = rem + (rem >> 1) + 256;
                rb_str_modify_expand(dst, grow as c_long);
                p = rstring_ptr(src);
                base = rstring_ptr_mut(dst);
                capa = rb_str_capacity(dst);
                out = base.offset(out_pos);
            }
            let v = _mm_loadu_si128(p.offset(i) as *const __m128i);
            v_hi = _mm_or_si128(v_hi, v);
            let m = _mm_or_si128(
                _mm_or_si128(_mm_cmpeq_epi8(v, v_amp), _mm_cmpeq_epi8(v, v_lt)),
                _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(v, v_gt), _mm_cmpeq_epi8(v, v_dq)),
                    _mm_cmpeq_epi8(v, v_sq),
                ),
            );
            if _mm_movemask_epi8(m) == 0 {
                _mm_storeu_si128(out as *mut __m128i, v);
                out = out.add(16);
                i += 16;
            } else {
                let q = p.offset(i);
                for k in 0..16usize {
                    out = rubun_emit_html_byte(out, *q.add(k));
                }
                i += 16;
            }
        }
        if _mm_movemask_epi8(v_hi) != 0 {
            hi_bits |= 0x80;
        }
    }

    /* Scalar tail (< 16 bytes on NEON, or full remainder on non-NEON) */
    while i < len {
        let out_pos = out.offset_from(base);
        if ((out_pos + 16) as usize) > capa {
            rb_str_set_len(dst, out_pos as c_long);
            let rem = len - i;
            rb_str_modify_expand(dst, (rem * 6 + 64) as c_long);
            p = rstring_ptr(src);
            base = rstring_ptr_mut(dst);
            capa = rb_str_capacity(dst);
            out = base.offset(out_pos);
        }
        let c = *p.offset(i);
        i += 1;
        hi_bits |= c;
        out = rubun_emit_html_byte(out, c);
    }

    let final_len = out.offset_from(base);
    rb_str_set_len(dst, final_len as c_long);

    let src_7bit = (hi_bits < 0x80) || (src_cr == RUBY_ENC_CODERANGE_7BIT);
    let new_cr = rubun_merge_coderange(dst, dst_enc, old_len, old_cr, src_7bit, src_cr, src_enc);
    if new_cr != RUBY_ENC_CODERANGE_UNKNOWN {
        rb_enc_coderange_set(dst, new_cr);
    }
    1
}

/* Escape ONLY double quotes (") -> &quot; into dst (for html_safe? or escape:false attr values!) */
unsafe fn rubun_erb_quote_escape_into(dst: VALUE, src: VALUE) -> c_int {
    rubun_erb_init_enc_indices();
    if dst == src || !rb_type_p(src, RUBY_T_STRING) {
        return 0;
    }
    let dst_enc = string_encoding_index(dst);
    let src_enc = string_encoding_index(src);
    if !rubun_erb_enc_ok(dst_enc) || !rubun_erb_enc_ok(src_enc) {
        return 0;
    }

    let len = rstring_len(src);
    if len == 0 {
        return 1;
    }

    let mut p = rstring_ptr(src);
    let q = libc::memchr(p as *const c_void, b'"' as c_int, len as usize);
    if q.is_null() {
        return rubun_erb_cat_str_raw(dst, src);
    }

    let old_cr = rb_enc_coderange(dst);
    let src_cr = rb_enc_coderange(src);
    let old_len = rstring_len(dst);
    rubun_erb_ensure_cap(dst, old_len, len + 32);
    p = rstring_ptr(src);
    let mut base = rstring_ptr_mut(dst);
    let mut capa = rb_str_capacity(dst);
    let mut out = base.offset(old_len);
    let mut seg: isize = 0;
    for i in 0..len {
        if *p.offset(i) == b'"' {
            let span = i - seg;
            let out_pos = out.offset_from(base);
            if ((out_pos + span + 16) as usize) > capa {
                rb_str_set_len(dst, out_pos as c_long);
                rb_str_modify_expand(dst, ((len - i) * 6 + span + 64) as c_long);
                p = rstring_ptr(src);
                base = rstring_ptr_mut(dst);
                capa = rb_str_capacity(dst);
                out = base.offset(out_pos);
            }
            if span > 0 {
                ptr::copy_nonoverlapping(p.offset(seg), out, span as usize);
                out = out.offset(span);
            }
            ptr::copy_nonoverlapping(b"&quot;".as_ptr(), out, 6);
            out = out.add(6);
            seg = i + 1;
        }
    }
    if seg < len {
        let span = len - seg;
        let out_pos = out.offset_from(base);
        if ((out_pos + span) as usize) > capa {
            rb_str_set_len(dst, out_pos as c_long);
            rb_str_modify_expand(dst, (span + 32) as c_long);
            p = rstring_ptr(src);
            base = rstring_ptr_mut(dst);
            out = base.offset(out_pos);
        }
        ptr::copy_nonoverlapping(p.offset(seg), out, span as usize);
        out = out.offset(span);
    }
    rb_str_set_len(dst, out.offset_from(base) as c_long);
    let new_cr = rubun_merge_coderange(
        dst,
        dst_enc,
        old_len,
        old_cr,
        src_cr == RUBY_ENC_CODERANGE_7BIT,
        src_cr,
        src_enc,
    );
    if new_cr != RUBY_ENC_CODERANGE_UNKNOWN {
        rb_enc_coderange_set(dst, new_cr);
    }
    1
}

/* Core `<%= expr %>` fast append directly into @raw_buffer */
pub unsafe fn rubun_erb_append_expr(ob: VALUE, raw_buf: VALUE, val: VALUE) {
    if nil_p(val) {
        return;
    }
    if !nil_p(raw_buf) {
        if fixnum_p(val) {
            rubun_erb_cat_fixnum(raw_buf, fix2long(val) as c_long);
            return;
        }
        if exact_str_p(val) {
            if rubun_erb_html_escape_into(raw_buf, val) != 0 {
                return;
            }
            rb_funcallv(ob, id_orig_ob_lshift, 1, &val);
            return;
        }
        if !special_const_p(val) && rbasic_class(val) == rubun_cSafeBuffer {
            if rubun_erb_is_html_safe(val) {
                if rubun_erb_cat_str_raw(raw_buf, val) != 0 {
                    return;
                }
            } else if rubun_erb_html_escape_into(raw_buf, val) != 0 {
                return;
            }
            rb_funcallv(ob, id_orig_ob_lshift, 1, &val);
            return;
        }
        if symbol_p(val) {
            let s = rb_sym2str(val);
            if rubun_erb_html_escape_into(raw_buf, s) != 0 {
                return;
            }
        } else if val == QTRUE {
            rubun_erb_cat_lit(raw_buf, c"true".as_ptr(), 4, 1);
            return;
        } else if val == QFALSE {
            rubun_erb_cat_lit(raw_buf, c"false".as_ptr(), 5, 1);
            return;
        }
        let s = rb_obj_as_string(val);
        if rb_type_p(s, RUBY_T_STRING) {
            if rubun_erb_is_html_safe(s) {
                if rubun_erb_cat_str_raw(raw_buf, s) != 0 {
                    return;
                }
            } else if rubun_erb_html_escape_into(raw_buf, s) != 0 {
                return;
            }
        }
    }
    static mut ic_append: RubunIC = RubunIC::new();
    static mut id_append_eq: ID = 0;
    if id_append_eq == 0 {
        id_append_eq = rb_intern(c"append=".as_ptr());
    }
    rubun_ic_call1(ptr::addr_of_mut!(ic_append), ob, id_append_eq, val);
}

/* Core `<%== expr %>` fast append directly into @raw_buffer */
pub unsafe fn rubun_erb_append_safe_expr(ob: VALUE, raw_buf: VALUE, val: VALUE) {
    if nil_p(val) {
        return;
    }
    if !nil_p(raw_buf) {
        if fixnum_p(val) {
            rubun_erb_cat_fixnum(raw_buf, fix2long(val) as c_long);
            return;
        }
        if rb_type_p(val, RUBY_T_STRING) {
            if rubun_erb_cat_str_raw(raw_buf, val) != 0 {
                return;
            }
        } else {
            let s = rb_obj_as_string(val);
            if rb_type_p(s, RUBY_T_STRING) && rubun_erb_cat_str_raw(raw_buf, s) != 0 {
                return;
            }
        }
    }
    static mut ic_safe_expr: RubunIC = RubunIC::new();
    static mut id_safe_expr_eq: ID = 0;
    if id_safe_expr_eq == 0 {
        id_safe_expr_eq = rb_intern(c"safe_expr_append=".as_ptr());
    }
    rubun_ic_call1(ptr::addr_of_mut!(ic_safe_expr), ob, id_safe_expr_eq, val);
}

/* Extract @raw_buffer if ob is an exact ActionView::OutputBuffer with T_STRING @raw_buffer */
#[inline]
pub unsafe fn rubun_erb_output_buffer_raw(ob: VALUE) -> VALUE {
    static mut ivc_raw: RubunIvarCache = RubunIvarCache::new();
    if !special_const_p(ob) && rbasic_class(ob) == rubun_cOutputBuffer {
        let raw = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_raw), ob, id_ivar_raw_buffer);
        if rb_type_p(raw, RUBY_T_STRING) {
            return raw;
        }
    }
    QNIL
}

/* Create a pre-sized ActionView::OutputBuffer directly in Rust! */
pub unsafe fn rubun_erb_new_output_buffer(mut cap_hint: c_long) -> VALUE {
    static mut ivc_raw: RubunIvarCache = RubunIvarCache::new();
    if nil_p(rubun_cOutputBuffer) {
        return QNIL;
    }
    if cap_hint < 64 {
        cap_hint = 64;
    }
    let ob = rb_obj_alloc(rubun_cOutputBuffer);
    let raw = rubun_erb_utf8_buf_new(cap_hint);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_raw), ob, id_ivar_raw_buffer, raw);
    ob
}

/* ── Section 2: ActionView::OutputBuffer, SafeBuffer & ERB::Util Methods ── */

unsafe extern "C" fn rubun_obj_html_safe_p(_self: VALUE) -> VALUE {
    QFALSE
}

unsafe extern "C" fn rubun_sb_html_safe_p(self_val: VALUE) -> VALUE {
    static mut ivc_sb_unsafe: RubunIvarCache = RubunIvarCache::new();
    if nil_p(rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_sb_unsafe),
        self_val,
        id_ivar_html_unsafe,
    )) {
        QTRUE
    } else {
        QFALSE
    }
}

unsafe extern "C" fn rubun_sb_to_s(self_val: VALUE) -> VALUE {
    self_val
}

unsafe extern "C" fn rubun_ob_safe_concat(self_val: VALUE, val: VALUE) -> VALUE {
    static mut ivc_raw: RubunIvarCache = RubunIvarCache::new();
    let raw = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_raw), self_val, id_ivar_raw_buffer);
    if !nil_p(val) && rb_type_p(raw, RUBY_T_STRING) && rb_type_p(val, RUBY_T_STRING) {
        if rubun_erb_cat_str_raw(raw, val) != 0 {
            return self_val;
        }
    }
    rb_funcallv(self_val, id_orig_ob_safe_concat, 1, &val)
}

unsafe extern "C" fn rubun_ob_lshift(self_val: VALUE, val: VALUE) -> VALUE {
    static mut ivc_raw: RubunIvarCache = RubunIvarCache::new();
    if nil_p(val) {
        return self_val;
    }
    let raw = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_raw), self_val, id_ivar_raw_buffer);
    if rb_type_p(raw, RUBY_T_STRING) {
        if fixnum_p(val) {
            rubun_erb_cat_fixnum(raw, fix2long(val) as c_long);
            return self_val;
        }
        if exact_str_p(val) {
            if rubun_erb_html_escape_into(raw, val) != 0 {
                return self_val;
            }
        } else if !special_const_p(val) && rbasic_class(val) == rubun_cSafeBuffer {
            if rubun_erb_is_html_safe(val) {
                if rubun_erb_cat_str_raw(raw, val) != 0 {
                    return self_val;
                }
            } else if rubun_erb_html_escape_into(raw, val) != 0 {
                return self_val;
            }
        } else {
            let s = if rb_type_p(val, RUBY_T_STRING) {
                val
            } else {
                rb_obj_as_string(val)
            };
            if rb_type_p(s, RUBY_T_STRING) {
                if rubun_erb_is_html_safe(s) {
                    if rubun_erb_cat_str_raw(raw, s) != 0 {
                        return self_val;
                    }
                } else if rubun_erb_html_escape_into(raw, s) != 0 {
                    return self_val;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_ob_lshift, 1, &val)
}

unsafe extern "C" fn rubun_ob_safe_expr_append(self_val: VALUE, val: VALUE) -> VALUE {
    static mut ivc_raw: RubunIvarCache = RubunIvarCache::new();
    if nil_p(val) {
        return self_val;
    }
    let raw = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_raw), self_val, id_ivar_raw_buffer);
    if rb_type_p(raw, RUBY_T_STRING) {
        if fixnum_p(val) {
            rubun_erb_cat_fixnum(raw, fix2long(val) as c_long);
            return self_val;
        }
        let s = if rb_type_p(val, RUBY_T_STRING) {
            val
        } else {
            rb_obj_as_string(val)
        };
        if rb_type_p(s, RUBY_T_STRING) && rubun_erb_cat_str_raw(raw, s) != 0 {
            return self_val;
        }
    }
    rb_funcallv(self_val, id_orig_ob_safe_expr, 1, &val)
}

unsafe extern "C" fn rubun_erb_unwrapped_html_escape(self_val: VALUE, mut s: VALUE) -> VALUE {
    rubun_erb_init_enc_indices();
    if !rb_type_p(s, RUBY_T_STRING) {
        s = rb_obj_as_string(s);
    }
    if rubun_erb_is_html_safe(s) {
        return s;
    }
    let enc = string_encoding_index(s);
    if rubun_erb_enc_ok(enc) {
        let p = rstring_ptr(s);
        let len = rstring_len(s);
        let mut i: isize = 0;

        #[cfg(target_arch = "aarch64")]
        {
            use std::arch::aarch64::*;
            let v_amp = vdupq_n_u8(b'&');
            let v_lt = vdupq_n_u8(b'<');
            let v_gt = vdupq_n_u8(b'>');
            let v_dq = vdupq_n_u8(b'"');
            let v_sq = vdupq_n_u8(b'\'');
            while i + 16 <= len {
                let v = vld1q_u8(p.offset(i));
                let m = vorrq_u8(
                    vorrq_u8(vceqq_u8(v, v_amp), vceqq_u8(v, v_lt)),
                    vorrq_u8(
                        vorrq_u8(vceqq_u8(v, v_gt), vceqq_u8(v, v_dq)),
                        vceqq_u8(v, v_sq),
                    ),
                );
                if vmaxvq_u8(m) != 0 {
                    break;
                }
                i += 16;
            }
        }

        while i < len {
            let c = *p.offset(i);
            if c == b'&' || c == b'<' || c == b'>' || c == b'"' || c == b'\'' {
                break;
            }
            i += 1;
        }
        if i == len {
            return s; /* zero allocation when already clean! */
        }
        let out = rb_str_buf_new((len + (len >> 3) + 32) as c_long);
        rb_enc_associate_index(out, enc);
        rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
        if rubun_erb_html_escape_into(out, s) != 0 {
            return out;
        }
    }
    rb_funcallv(self_val, id_orig_erb_unwrapped, 1, &s)
}

unsafe extern "C" fn rubun_erb_html_escape(self_val: VALUE, s: VALUE) -> VALUE {
    let u = rubun_erb_unwrapped_html_escape(self_val, s);
    if !special_const_p(u) && rbasic_class(u) == rubun_cSafeBuffer {
        if rubun_erb_is_html_safe(u) {
            return u;
        }
    }
    if rb_type_p(u, RUBY_T_STRING) && !nil_p(rubun_cSafeBuffer) {
        let sb = rb_obj_alloc(rubun_cSafeBuffer);
        rb_str_replace(sb, u);
        return sb;
    }
    rb_funcallv(u, id_html_safe, 0, ptr::null())
}

unsafe extern "C" fn rubun_xml_name_escape(self_val: VALUE, name: VALUE) -> VALUE {
    rubun_erb_init_enc_indices();
    let s = if rb_type_p(name, RUBY_T_STRING) {
        name
    } else if symbol_p(name) {
        rb_sym2str(name)
    } else {
        rb_obj_as_string(name)
    };
    if rb_type_p(s, RUBY_T_STRING) && rubun_erb_enc_ok(string_encoding_index(s)) {
        let p = rstring_ptr(s);
        let len = rstring_len(s);
        if len == 0 {
            return rb_utf8_str_new(c"".as_ptr(), 0);
        }
        let c0 = *p;
        if (c0 >= b'A' && c0 <= b'Z')
            || (c0 >= b'a' && c0 <= b'z')
            || c0 == b'_'
            || c0 == b':'
            || c0 == b'@'
        {
            let mut i: isize = 1;
            while i < len {
                let c = *p.offset(i);
                if !((c >= b'A' && c <= b'Z')
                    || (c >= b'a' && c <= b'z')
                    || (c >= b'0' && c <= b'9')
                    || c == b'_'
                    || c == b'-'
                    || c == b'.'
                    || c == b':'
                    || c == b'@')
                {
                    break;
                }
                i += 1;
            }
            if i == len {
                return s; /* valid ASCII XML name in 3ns, zero regex! */
            }
        }
    }
    rb_funcallv(self_val, id_orig_xml_name_esc, 1, &name)
}

/* ── Section 3: Native Rust TagBuilder, dom_id & Direct-Stream Fusion ───── */

#[inline(always)]
unsafe fn rubun_bytes_blank_p(p: *const u8, len: isize) -> c_int {
    for i in 0..len {
        let c = *p.offset(i);
        if c > 0x20 && c < 0x80 {
            return 0;
        }
        if c >= 0x80 {
            return -1; /* non-ASCII: defer to Ruby blank? */
        }
        if c != b' ' && c != b'\t' && c != b'\n' && c != b'\r' && c != 0x0c && c != 0x0b {
            return 0;
        }
    }
    1
}

#[inline(always)]
unsafe fn rubun_is_valid_ascii_xml_name(p: *const u8, len: isize) -> bool {
    if len <= 0 {
        return false;
    }
    let c0 = *p;
    if !((c0 >= b'A' && c0 <= b'Z')
        || (c0 >= b'a' && c0 <= b'z')
        || c0 == b'_'
        || c0 == b':'
        || c0 == b'@')
    {
        return false;
    }
    for i in 1..len {
        let c = *p.offset(i);
        if !((c >= b'A' && c <= b'Z')
            || (c >= b'a' && c <= b'z')
            || (c >= b'0' && c <= b'9')
            || c == b'_'
            || c == b'-'
            || c == b'.'
            || c == b':'
            || c == b'@')
        {
            return false;
        }
    }
    true
}

/* Exact 44 HTML boolean attributes from ActionView::Helpers::TagHelper::BOOLEAN_ATTRIBUTES */
#[inline]
unsafe fn rubun_is_boolean_attr(s: *const u8, len: isize) -> bool {
    if len < 4 || len > 19 {
        return false;
    }
    let bytes = std::slice::from_raw_parts(s, len as usize);
    matches!(
        bytes,
        b"async"
            | b"autoplay"
            | b"autofocus"
            | b"allowfullscreen"
            | b"allowpaymentrequest"
            | b"checked"
            | b"compact"
            | b"controls"
            | b"defer"
            | b"declare"
            | b"default"
            | b"disabled"
            | b"defaultmuted"
            | b"defaultchecked"
            | b"defaultselected"
            | b"enabled"
            | b"formnovalidate"
            | b"hidden"
            | b"inert"
            | b"ismap"
            | b"itemscope"
            | b"indeterminate"
            | b"loop"
            | b"muted"
            | b"multiple"
            | b"nohref"
            | b"nowrap"
            | b"noshade"
            | b"nomodule"
            | b"noresize"
            | b"novalidate"
            | b"open"
            | b"pauseonexit"
            | b"playsinline"
            | b"readonly"
            | b"required"
            | b"reversed"
            | b"scoped"
            | b"seamless"
            | b"selected"
            | b"sortable"
            | b"truespeed"
            | b"typemustmatch"
            | b"visible"
    )
}

/* Append attribute value into dst with exact TagBuilder#tag_option escaping rules:
 * - if escape && !html_safe?: full HTML escape (& < > " ')
 * - if !escape || html_safe?: quote-only escape (" -> &quot;)
 */
unsafe fn rubun_append_attr_val_scalar(dst: VALUE, val: VALUE, escape: c_int) -> c_int {
    if nil_p(val) {
        return 1;
    }
    if fixnum_p(val) {
        rubun_erb_cat_fixnum(dst, fix2long(val) as c_long);
        return 1;
    }
    if val == QTRUE {
        rubun_erb_cat_lit(dst, c"true".as_ptr(), 4, 1);
        return 1;
    }
    if val == QFALSE {
        rubun_erb_cat_lit(dst, c"false".as_ptr(), 5, 1);
        return 1;
    }
    if symbol_p(val) {
        let s = rb_sym2str(val);
        return if escape != 0 {
            rubun_erb_html_escape_into(dst, s)
        } else {
            rubun_erb_quote_escape_into(dst, s)
        };
    }
    if exact_str_p(val) {
        return if escape != 0 {
            rubun_erb_html_escape_into(dst, val)
        } else {
            rubun_erb_quote_escape_into(dst, val)
        };
    }
    if !special_const_p(val) && rbasic_class(val) == rubun_cSafeBuffer {
        if escape != 0 && !rubun_erb_is_html_safe(val) {
            return rubun_erb_html_escape_into(dst, val);
        }
        return rubun_erb_quote_escape_into(dst, val);
    }
    if rb_type_p(val, RUBY_T_REGEXP) {
        static mut id_source: ID = 0;
        if id_source == 0 {
            id_source = rb_intern(c"source".as_ptr());
        }
        let src = rb_funcallv(val, id_source, 0, ptr::null());
        return if escape != 0 {
            rubun_erb_html_escape_into(dst, src)
        } else {
            rubun_erb_quote_escape_into(dst, src)
        };
    }
    let s = if rb_type_p(val, RUBY_T_STRING) {
        val
    } else {
        rb_obj_as_string(val)
    };
    if !rb_type_p(s, RUBY_T_STRING) {
        return 0;
    }
    if escape != 0 && !rubun_erb_is_html_safe(s) {
        return rubun_erb_html_escape_into(dst, s);
    }
    rubun_erb_quote_escape_into(dst, s)
}

#[repr(C)]
struct RubunTagValCtx {
    dst: VALUE,
    escape: c_int,
    count: c_int,
    failed: c_int,
}

unsafe extern "C" fn rubun_btv_hash_i(key: VALUE, val: VALUE, arg: VALUE) -> c_int {
    let ctx = arg as *mut RubunTagValCtx;
    if !rtest(val) {
        return ST_CONTINUE;
    }
    if nil_p(key) || key == QFALSE {
        return ST_CONTINUE;
    }
    let ks = if symbol_p(key) {
        rb_sym2str(key)
    } else if exact_str_p(key) {
        key
    } else {
        if !rtest(rubun_present_p(key)) {
            return ST_CONTINUE;
        }
        rb_obj_as_string(key)
    };
    let bp = rubun_bytes_blank_p(rstring_ptr(ks), rstring_len(ks));
    if bp == 1 {
        return ST_CONTINUE;
    }
    if bp < 0 && !rtest(rubun_present_p(ks)) {
        return ST_CONTINUE;
    }

    if (*ctx).count > 0 {
        rubun_erb_cat_lit((*ctx).dst, c" ".as_ptr(), 1, 1);
    }
    if rubun_append_attr_val_scalar((*ctx).dst, ks, (*ctx).escape) == 0 {
        (*ctx).failed = 1;
        return ST_STOP;
    }
    (*ctx).count += 1;
    ST_CONTINUE
}

/* Streams ActionView::Helpers::TagHelper.build_tag_values(val) directly into ctx->dst! */
unsafe fn rubun_stream_build_tag_values(ctx: *mut RubunTagValCtx, val: VALUE) -> c_int {
    if nil_p(val) || val == QFALSE {
        return 1;
    }
    if rb_type_p(val, RUBY_T_HASH) {
        rb_hash_foreach(val, rubun_btv_hash_i, ctx as VALUE);
        return if (*ctx).failed == 0 { 1 } else { 0 };
    }
    if rb_type_p(val, RUBY_T_ARRAY) {
        let n = rarray_len(val);
        for i in 0..n {
            let elem = *rarray_const_ptr(val).offset(i);
            if rubun_stream_build_tag_values(ctx, elem) == 0 {
                return 0;
            }
        }
        return 1;
    }
    if exact_str_p(val) || (!special_const_p(val) && rbasic_class(val) == rubun_cSafeBuffer) {
        let bp = rubun_bytes_blank_p(rstring_ptr(val), rstring_len(val));
        if bp == 1 {
            return 1;
        }
        if bp < 0 && !rtest(rubun_present_p(val)) {
            return 1;
        }
        if (*ctx).count > 0 {
            rubun_erb_cat_lit((*ctx).dst, c" ".as_ptr(), 1, 1);
        }
        if rubun_append_attr_val_scalar((*ctx).dst, val, (*ctx).escape) == 0 {
            (*ctx).failed = 1;
            return 0;
        }
        (*ctx).count += 1;
        return 1;
    }
    if symbol_p(val) {
        let s = rb_sym2str(val);
        let bp = rubun_bytes_blank_p(rstring_ptr(s), rstring_len(s));
        if bp == 1 {
            return 1;
        }
        if (*ctx).count > 0 {
            rubun_erb_cat_lit((*ctx).dst, c" ".as_ptr(), 1, 1);
        }
        if rubun_append_attr_val_scalar((*ctx).dst, s, (*ctx).escape) == 0 {
            (*ctx).failed = 1;
            return 0;
        }
        (*ctx).count += 1;
        return 1;
    }
    if fixnum_p(val) || val == QTRUE {
        if (*ctx).count > 0 {
            rubun_erb_cat_lit((*ctx).dst, c" ".as_ptr(), 1, 1);
        }
        rubun_append_attr_val_scalar((*ctx).dst, val, (*ctx).escape);
        (*ctx).count += 1;
        return 1;
    }
    if !rtest(rubun_present_p(val)) {
        return 1;
    }
    if (*ctx).count > 0 {
        rubun_erb_cat_lit((*ctx).dst, c" ".as_ptr(), 1, 1);
    }
    if rubun_append_attr_val_scalar((*ctx).dst, val, (*ctx).escape) == 0 {
        (*ctx).failed = 1;
        return 0;
    }
    (*ctx).count += 1;
    1
}

/* Append " prefix-dasherized_key=\"" directly into dst; returns 0 if key needs fallback, -1 if blank */
unsafe fn rubun_append_prefixed_attr_name(
    dst: VALUE,
    prefix: *const c_char,
    plen: isize,
    k: VALUE,
    escape: c_int,
) -> c_int {
    if nil_p(k) || k == QFALSE {
        return -1; /* skip blank */
    }
    let ks = if symbol_p(k) {
        rb_sym2str(k)
    } else if exact_str_p(k) {
        k
    } else {
        if rtest(rubun_blank_p(k)) {
            return -1;
        }
        let s = rb_obj_as_string(k);
        if !rb_type_p(s, RUBY_T_STRING) {
            return 0;
        }
        s
    };
    let kp = rstring_ptr(ks);
    let klen = rstring_len(ks);
    let bp = rubun_bytes_blank_p(kp, klen);
    if bp == 1 {
        return -1;
    }
    if bp < 0 {
        return 0;
    }

    /* Dasherize + validate ASCII XML name in a stack buffer (99.9% <= 128 bytes) */
    if plen + 1 + klen + 4 > 256 {
        return 0;
    }
    let mut tmp = [0u8; 256];
    let mut pos: usize = 0;
    tmp[pos] = b' ';
    pos += 1;
    ptr::copy_nonoverlapping(prefix as *const u8, tmp.as_mut_ptr().add(pos), plen as usize);
    pos += plen as usize;
    tmp[pos] = b'-';
    pos += 1;
    for i in 0..klen {
        let mut c = *kp.offset(i);
        if c == b'_' {
            c = b'-';
        }
        if escape != 0 {
            if !((c >= b'A' && c <= b'Z')
                || (c >= b'a' && c <= b'z')
                || (c >= b'0' && c <= b'9')
                || c == b'-'
                || c == b'.'
                || c == b':'
                || c == b'@')
            {
                return 0; /* non-trivial XML escape: fallback */
            }
        } else if c >= 0x80 {
            return 0;
        }
        tmp[pos] = c;
        pos += 1;
    }
    tmp[pos] = b'=';
    pos += 1;
    tmp[pos] = b'"';
    pos += 1;
    rubun_erb_cat_lit(dst, tmp.as_ptr() as *const c_char, pos as c_long, 1);
    1
}

#[repr(C)]
struct RubunPrefixCtx {
    dst: VALUE,
    escape: c_int,
    failed: c_int,
    prefix: *const c_char,
    prefix_len: isize,
}

unsafe extern "C" fn rubun_data_hash_i(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let pctx = arg as *mut RubunPrefixCtx;
    if nil_p(v) {
        return ST_CONTINUE;
    }
    let rc = rubun_append_prefixed_attr_name(
        (*pctx).dst,
        (*pctx).prefix,
        (*pctx).prefix_len,
        k,
        (*pctx).escape,
    );
    if rc < 0 {
        return ST_CONTINUE;
    }
    if rc == 0 {
        (*pctx).failed = 1;
        return ST_STOP;
    }

    /* prefix_tag_option: String, Symbol, BigDecimal skip to_json; Fixnum/true/false JSON == to_s! */
    if exact_str_p(v)
        || symbol_p(v)
        || fixnum_p(v)
        || v == QTRUE
        || v == QFALSE
        || (!special_const_p(v) && rbasic_class(v) == rubun_cSafeBuffer)
    {
        if rubun_append_attr_val_scalar((*pctx).dst, v, (*pctx).escape) == 0 {
            (*pctx).failed = 1;
            return ST_STOP;
        }
    } else if !nil_p(rubun_cBigDecimal) && rtest(rb_obj_is_kind_of(v, rubun_cBigDecimal)) {
        if rubun_append_attr_val_scalar((*pctx).dst, v, (*pctx).escape) == 0 {
            (*pctx).failed = 1;
            return ST_STOP;
        }
    } else {
        let jv = rb_funcallv(v, id_to_json, 0, ptr::null());
        if rubun_append_attr_val_scalar((*pctx).dst, jv, (*pctx).escape) == 0 {
            (*pctx).failed = 1;
            return ST_STOP;
        }
    }
    rubun_erb_cat_lit((*pctx).dst, c"\"".as_ptr(), 1, 1);
    ST_CONTINUE
}

unsafe extern "C" fn rubun_aria_hash_i(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let pctx = arg as *mut RubunPrefixCtx;
    if nil_p(v) {
        return ST_CONTINUE;
    }
    if rb_type_p(v, RUBY_T_ARRAY) || rb_type_p(v, RUBY_T_HASH) {
        /* Must omit entire aria-* attr if tokens.none?! Save len and rollback if count == 0! */
        let saved_len = rstring_len((*pctx).dst);
        let saved_cr = rb_enc_coderange((*pctx).dst);
        let rc = rubun_append_prefixed_attr_name(
            (*pctx).dst,
            (*pctx).prefix,
            (*pctx).prefix_len,
            k,
            (*pctx).escape,
        );
        if rc < 0 {
            return ST_CONTINUE;
        }
        if rc == 0 {
            (*pctx).failed = 1;
            return ST_STOP;
        }
        let mut vctx = RubunTagValCtx {
            dst: (*pctx).dst,
            escape: (*pctx).escape,
            count: 0,
            failed: 0,
        };
        if rubun_stream_build_tag_values(&mut vctx, v) == 0 {
            (*pctx).failed = 1;
            return ST_STOP;
        }
        if vctx.count == 0 {
            rb_str_set_len((*pctx).dst, saved_len as c_long);
            if saved_cr != RUBY_ENC_CODERANGE_UNKNOWN {
                rb_enc_coderange_set((*pctx).dst, saved_cr);
            }
            return ST_CONTINUE;
        }
        rubun_erb_cat_lit((*pctx).dst, c"\"".as_ptr(), 1, 1);
        return ST_CONTINUE;
    }
    let rc = rubun_append_prefixed_attr_name(
        (*pctx).dst,
        (*pctx).prefix,
        (*pctx).prefix_len,
        k,
        (*pctx).escape,
    );
    if rc < 0 {
        return ST_CONTINUE;
    }
    if rc == 0 {
        (*pctx).failed = 1;
        return ST_STOP;
    }
    if rubun_append_attr_val_scalar((*pctx).dst, v, (*pctx).escape) == 0 {
        (*pctx).failed = 1;
        return ST_STOP;
    }
    rubun_erb_cat_lit((*pctx).dst, c"\"".as_ptr(), 1, 1);
    ST_CONTINUE
}

#[repr(C)]
struct RubunTagOptsCtx {
    dst: VALUE,
    escape: c_int,
    failed: c_int,
}

unsafe extern "C" fn rubun_tag_opts_hash_i(key: VALUE, value: VALUE, arg: VALUE) -> c_int {
    let ctx = arg as *mut RubunTagOptsCtx;
    if nil_p(key) || key == QFALSE {
        return ST_CONTINUE;
    }

    let name_str = if symbol_p(key) {
        rb_sym2str(key)
    } else if exact_str_p(key) {
        key
    } else {
        if rtest(rubun_blank_p(key)) {
            return ST_CONTINUE;
        }
        let s = rb_obj_as_string(key);
        if !rb_type_p(s, RUBY_T_STRING) {
            (*ctx).failed = 1;
            return ST_STOP;
        }
        s
    };
    let np = rstring_ptr(name_str);
    let nlen = rstring_len(name_str);
    let bp = rubun_bytes_blank_p(np, nlen);
    if bp == 1 {
        return ST_CONTINUE;
    }
    if bp < 0 {
        (*ctx).failed = 1;
        return ST_STOP;
    }

    /* :data / "data" + Hash */
    if nlen == 4
        && libc::memcmp(np as *const c_void, b"data".as_ptr() as *const c_void, 4) == 0
        && rb_type_p(value, RUBY_T_HASH)
    {
        let mut pctx = RubunPrefixCtx {
            dst: (*ctx).dst,
            escape: (*ctx).escape,
            failed: 0,
            prefix: c"data".as_ptr(),
            prefix_len: 4,
        };
        rb_hash_foreach(value, rubun_data_hash_i, &mut pctx as *mut RubunPrefixCtx as VALUE);
        if pctx.failed != 0 {
            (*ctx).failed = 1;
            return ST_STOP;
        }
        return ST_CONTINUE;
    }
    /* :aria / "aria" + Hash */
    if nlen == 4
        && libc::memcmp(np as *const c_void, b"aria".as_ptr() as *const c_void, 4) == 0
        && rb_type_p(value, RUBY_T_HASH)
    {
        let mut pctx = RubunPrefixCtx {
            dst: (*ctx).dst,
            escape: (*ctx).escape,
            failed: 0,
            prefix: c"aria".as_ptr(),
            prefix_len: 4,
        };
        rb_hash_foreach(value, rubun_aria_hash_i, &mut pctx as *mut RubunPrefixCtx as VALUE);
        if pctx.failed != 0 {
            (*ctx).failed = 1;
            return ST_STOP;
        }
        return ST_CONTINUE;
    }
    /* Boolean attributes */
    if rubun_is_boolean_attr(np, nlen) {
        if rtest(value) {
            let mut bbuf = [0u8; 64];
            let nu = nlen as usize;
            bbuf[0] = b' ';
            ptr::copy_nonoverlapping(np, bbuf.as_mut_ptr().add(1), nu);
            bbuf[1 + nu] = b'=';
            bbuf[2 + nu] = b'"';
            ptr::copy_nonoverlapping(np, bbuf.as_mut_ptr().add(3 + nu), nu);
            bbuf[3 + nu + nu] = b'"';
            rubun_erb_cat_lit((*ctx).dst, bbuf.as_ptr() as *const c_char, (4 + nlen + nlen) as c_long, 1);
        }
        return ST_CONTINUE;
    }

    if nil_p(value) {
        return ST_CONTINUE;
    }

    /* Validate XML name when escape == true */
    if (*ctx).escape != 0 && !rubun_is_valid_ascii_xml_name(np, nlen) {
        (*ctx).failed = 1;
        return ST_STOP;
    }

    let is_class =
        nlen == 5 && libc::memcmp(np as *const c_void, b"class".as_ptr() as *const c_void, 5) == 0;

    rubun_erb_cat_lit((*ctx).dst, c" ".as_ptr(), 1, 1);
    rubun_erb_cat_lit((*ctx).dst, rstring_ptr(name_str) as *const c_char, nlen as c_long, 1);
    rubun_erb_cat_lit((*ctx).dst, c"=\"".as_ptr(), 2, 1);

    if rb_type_p(value, RUBY_T_ARRAY) || rb_type_p(value, RUBY_T_HASH) {
        if is_class {
            let mut vctx = RubunTagValCtx {
                dst: (*ctx).dst,
                escape: (*ctx).escape,
                count: 0,
                failed: 0,
            };
            if rubun_stream_build_tag_values(&mut vctx, value) == 0 {
                (*ctx).failed = 1;
                return ST_STOP;
            }
        } else if rb_type_p(value, RUBY_T_ARRAY) {
            let alen = rarray_len(value);
            for i in 0..alen {
                if i > 0 {
                    rubun_erb_cat_lit((*ctx).dst, c" ".as_ptr(), 1, 1);
                }
                let el = *rarray_const_ptr(value).offset(i);
                if rb_type_p(el, RUBY_T_ARRAY) || rb_type_p(el, RUBY_T_HASH) {
                    (*ctx).failed = 1;
                    return ST_STOP;
                }
                if rubun_append_attr_val_scalar((*ctx).dst, el, (*ctx).escape) == 0 {
                    (*ctx).failed = 1;
                    return ST_STOP;
                }
            }
        } else {
            (*ctx).failed = 1;
            return ST_STOP;
        }
    } else if rubun_append_attr_val_scalar((*ctx).dst, value, (*ctx).escape) == 0 {
        (*ctx).failed = 1;
        return ST_STOP;
    }

    rubun_erb_cat_lit((*ctx).dst, c"\"".as_ptr(), 1, 1);
    ST_CONTINUE
}

/* Stream TagBuilder#tag_options directly into dst; returns 1 on success, 0 on fallback */
unsafe fn rubun_stream_tag_options(dst: VALUE, options: VALUE, escape: c_int) -> c_int {
    if nil_p(options) {
        return 1;
    }
    if !rb_type_p(options, RUBY_T_HASH) {
        return 0;
    }
    if rhash_empty_p(options) {
        return 1;
    }
    let mut ctx = RubunTagOptsCtx {
        dst,
        escape,
        failed: 0,
    };
    rb_hash_foreach(options, rubun_tag_opts_hash_i, &mut ctx as *mut RubunTagOptsCtx as VALUE);
    if ctx.failed == 0 { 1 } else { 0 }
}

unsafe extern "C" fn rubun_tb_tag_options(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc < 1 || argc > 2 {
        return rb_funcallv(self_val, id_orig_tag_options, argc, argv as *const VALUE);
    }
    let options = *argv.offset(0);
    let escape: c_int = if argc == 2 {
        if rtest(*argv.offset(1)) { 1 } else { 0 }
    } else {
        1
    };
    if nil_p(options) {
        return QNIL;
    }
    if rb_type_p(options, RUBY_T_HASH) {
        if rhash_empty_p(options) {
            return QNIL;
        }
        let out = rubun_erb_utf8_buf_new(128);
        if rubun_stream_tag_options(out, options, escape) != 0 {
            return if rstring_len(out) == 0 { QNIL } else { out };
        }
    }
    rb_funcallv(self_val, id_orig_tag_options, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_tb_content_tag_string(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc < 3 || argc > 4 || nil_p(rubun_cSafeBuffer) {
        return rb_funcallv(self_val, id_orig_content_tag_string, argc, argv as *const VALUE);
    }
    let name = *argv.offset(0);
    let content = *argv.offset(1);
    let options = *argv.offset(2);
    let escape: c_int = if argc == 4 {
        if rtest(*argv.offset(3)) { 1 } else { 0 }
    } else {
        1
    };

    let name_s = if symbol_p(name) {
        rb_sym2str(name)
    } else if exact_str_p(name) {
        name
    } else {
        QNIL
    };
    if nil_p(name_s) {
        return rb_funcallv(self_val, id_orig_content_tag_string, argc, argv as *const VALUE);
    }
    /* Only fast-path simple content types so custom #present? overrides stay exact */
    let content_simple = nil_p(content)
        || fixnum_p(content)
        || symbol_p(content)
        || content == QTRUE
        || content == QFALSE
        || exact_str_p(content)
        || (!special_const_p(content) && rbasic_class(content) == rubun_cSafeBuffer);
    if !content_simple {
        return rb_funcallv(self_val, id_orig_content_tag_string, argc, argv as *const VALUE);
    }

    rubun_erb_init_enc_indices();
    let nlen = rstring_len(name_s);
    let is_textarea = nlen == 8
        && libc::memcmp(
            rstring_ptr(name_s) as *const c_void,
            b"textarea".as_ptr() as *const c_void,
            8,
        ) == 0;
    let clen = if rb_type_p(content, RUBY_T_STRING) {
        rstring_len(content)
    } else {
        16
    };
    let cap = (nlen * 2) + clen + if nil_p(options) { 8 } else { 128 };

    let sb = rb_obj_alloc(rubun_cSafeBuffer);
    rb_str_modify_expand(sb, cap as c_long);
    rb_enc_associate_index(sb, rubun_utf8_idx);
    rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);

    rubun_erb_cat_lit(sb, c"<".as_ptr(), 1, 1);
    if rubun_erb_cat_str_raw(sb, name_s) == 0 {
        return rb_funcallv(self_val, id_orig_content_tag_string, argc, argv as *const VALUE);
    }
    if !nil_p(options) && rubun_stream_tag_options(sb, options, escape) == 0 {
        return rb_funcallv(self_val, id_orig_content_tag_string, argc, argv as *const VALUE);
    }
    rubun_erb_cat_lit(sb, c">".as_ptr(), 1, 1);

    /* PRE_CONTENT_STRINGS[:textarea] == "\n" */
    if is_textarea {
        rubun_erb_cat_lit(sb, c"\n".as_ptr(), 1, 1);
    }

    if !nil_p(content) {
        if fixnum_p(content) {
            rubun_erb_cat_fixnum(sb, fix2long(content) as c_long);
        } else if content == QTRUE {
            rubun_erb_cat_lit(sb, c"true".as_ptr(), 4, 1);
        } else if content == QFALSE {
            rubun_erb_cat_lit(sb, c"false".as_ptr(), 5, 1);
        } else if symbol_p(content) {
            let cs = rb_sym2str(content);
            let ok = if escape != 0 {
                rubun_erb_html_escape_into(sb, cs)
            } else {
                rubun_erb_cat_str_raw(sb, cs)
            };
            if ok == 0 {
                return rb_funcallv(self_val, id_orig_content_tag_string, argc, argv as *const VALUE);
            }
        } else if rb_type_p(content, RUBY_T_STRING) {
            let ok = if escape != 0 && !rubun_erb_is_html_safe(content) {
                rubun_erb_html_escape_into(sb, content)
            } else {
                rubun_erb_cat_str_raw(sb, content)
            };
            if ok == 0 {
                return rb_funcallv(self_val, id_orig_content_tag_string, argc, argv as *const VALUE);
            }
        }
    }

    rubun_erb_cat_lit(sb, c"</".as_ptr(), 2, 1);
    rubun_erb_cat_str_raw(sb, name_s);
    rubun_erb_cat_lit(sb, c">".as_ptr(), 1, 1);
    sb
}

/* Wave 28: ActionView::Helpers::DateHelper#time_tag fastpath
 * Handles `time_tag(time_or_twz, content)` and `time_tag(time_or_twz, content, opts)`
 * with zero `extract_options!`, zero `reverse_merge`, and zero intermediate `iso8601` String! */
#[inline]
unsafe fn rubun_av_time_tag_stock_ok() -> bool {
    let ep = rubun_mixin_epoch.wrapping_add(rubun_rt_guard_epoch);
    if rubun_time_tag_ok_epoch == ep {
        return rubun_time_tag_ok_val;
    }
    let mut ok = true;
    // Check Time#iso8601 / Time#xmlschema & TimeWithZone#iso8601 / #xmlschema haven't been user-overridden
    if rb_method_boundp(rb_cTime, id_m_iso8601_erb, 0) != 0 {
        let sym = id2sym(id_m_iso8601_erb);
        let um = rb_funcallv(rb_cTime, rb_intern(c"instance_method".as_ptr()), 1, &sym);
        let loc = rb_funcallv(um, rb_intern(c"source_location".as_ptr()), 0, ptr::null());
        if !nil_p(loc) {
            if !exact_ary_p(loc)
                || !exact_str_p(rarray_aref(loc, 0))
                || !std::slice::from_raw_parts(
                    rstring_ptr(rarray_aref(loc, 0)),
                    rstring_len(rarray_aref(loc, 0)) as usize,
                )
                .ends_with(b"/time.rb")
            {
                ok = false;
            }
        }
    }
    rubun_time_tag_ok_val = ok;
    rubun_time_tag_ok_epoch = ep;
    ok
}

unsafe extern "C" fn rubun_av_time_tag(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if rb_block_given_p() == 0
        && !nil_p(rubun_cSafeBuffer)
        && (argc == 2 || argc == 3)
        && rubun_av_time_tag_stock_ok()
    {
        let dt = *argv.offset(0);
        let content = *argv.offset(1);
        let opts = if argc == 3 { *argv.offset(2) } else { QNIL };
        let content_ok = rtest(content)
            && !exact_hash_p(content)
            && (exact_str_p(content)
                || (!special_const_p(content) && rbasic_class(content) == rubun_cSafeBuffer));
        let opts_ok = if argc == 2 {
            true
        } else {
            exact_hash_p(opts)
                && rb_hash_lookup2(opts, sym_format, QUNDEF) == QUNDEF
                && rb_hash_lookup2(opts, sym_datetime, QUNDEF) == QUNDEF
                && rb_hash_lookup2(opts, fstr_format_key, QUNDEF) == QUNDEF
                && rb_hash_lookup2(opts, fstr_datetime_key, QUNDEF) == QUNDEF
        };
        if content_ok && opts_ok {
            let mut iso_buf = [0u8; 40];
            let iso_len = crate::fast_wave15::rubun_format_iso8601_buf(dt, &mut iso_buf);
            if iso_len > 0 {
                rubun_erb_init_enc_indices();
                let clen = rstring_len(content);
                let cap = 48 + clen + if nil_p(opts) { 0 } else { 96 };
                let sb = rb_obj_alloc(rubun_cSafeBuffer);
                rb_str_modify_expand(sb, cap as c_long);
                rb_enc_associate_index(sb, rubun_utf8_idx);
                rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);

                rubun_erb_cat_lit(sb, c"<time datetime=\"".as_ptr(), 16, 1);
                rubun_erb_cat_lit(sb, iso_buf.as_ptr() as *const c_char, iso_len as c_long, 1);
                rubun_erb_cat_lit(sb, c"\"".as_ptr(), 1, 1);
                let attrs_ok = if !nil_p(opts) && rhash_size(opts) > 0 {
                    rubun_stream_tag_options(sb, opts, 1) != 0
                } else {
                    true
                };
                if attrs_ok {
                    rubun_erb_cat_lit(sb, c">".as_ptr(), 1, 1);
                    let body_ok = if !rubun_erb_is_html_safe(content) {
                        rubun_erb_html_escape_into(sb, content) != 0
                    } else {
                        rubun_erb_cat_str_raw(sb, content) != 0
                    };
                    if body_ok {
                        rubun_erb_cat_lit(sb, c"</time>".as_ptr(), 7, 1);
                        return sb;
                    }
                }
            }
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_time_tag,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

/* Wave 28: ActionView::Helpers::TextHelper#truncate fastpath
 * Single-pass UTF-8/ASCII length check + HTML-escaped SafeBuffer without intermediate String#truncate! */
#[inline]
unsafe fn rubun_av_truncate_stock_ok() -> bool {
    let ep = rubun_mixin_epoch.wrapping_add(rubun_rt_guard_epoch);
    if rubun_truncate_ok_epoch == ep {
        return rubun_truncate_ok_val;
    }
    let ok = stock_method(rb_cString, id_m_truncate_erb, b"/core_ext/string/filters.rb");
    rubun_truncate_ok_val = ok;
    rubun_truncate_ok_epoch = ep;
    ok
}

#[inline]
unsafe fn rubun_erb_cat_escaped_slice(sb: VALUE, ptr: *const u8, len: usize, is_7bit: bool) {
    let slice = std::slice::from_raw_parts(ptr, len);
    let mut start = 0usize;
    let mut i = 0usize;
    while i < len {
        let ent: Option<(&[u8], c_long)> = match slice[i] {
            b'&' => Some((b"&amp;", 5)),
            b'<' => Some((b"&lt;", 4)),
            b'>' => Some((b"&gt;", 4)),
            b'"' => Some((b"&quot;", 6)),
            b'\'' => Some((b"&#39;", 5)),
            _ => None,
        };
        if let Some((eb, elen)) = ent {
            if i > start {
                rubun_erb_cat_lit(
                    sb,
                    ptr.add(start) as *const c_char,
                    (i - start) as c_long,
                    if is_7bit { 1 } else { 0 },
                );
            }
            rubun_erb_cat_lit(sb, eb.as_ptr() as *const c_char, elen, 1);
            start = i + 1;
        }
        i += 1;
    }
    if start < len {
        rubun_erb_cat_lit(
            sb,
            ptr.add(start) as *const c_char,
            (len - start) as c_long,
            if is_7bit { 1 } else { 0 },
        );
    }
}

unsafe extern "C" fn rubun_av_truncate(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if rb_block_given_p() == 0
        && !nil_p(rubun_cSafeBuffer)
        && (argc == 1 || argc == 2)
        && rubun_av_truncate_stock_ok()
    {
        let text = *argv.offset(0);
        if !rtest(text) {
            return QNIL;
        }
        if exact_str_p(text) {
            let mut length: isize = 30;
            let mut escape = true;
            let mut om_ptr: *const u8 = b"...".as_ptr();
            let mut om_len: usize = 3;
            let mut om_chars: isize = 3;
            let mut opts_ok = true;

            if argc == 2 {
                let opts = *argv.offset(1);
                if exact_hash_p(opts) {
                    let sz = rhash_size(opts);
                    let mut seen = 0usize;
                    let lv = rb_hash_lookup2(opts, sym_length, QUNDEF);
                    if lv != QUNDEF {
                        if fixnum_p(lv) && fix2long(lv) >= 0 {
                            length = fix2long(lv) as isize;
                            seen += 1;
                        } else {
                            opts_ok = false;
                        }
                    }
                    let ev = rb_hash_lookup2(opts, sym_escape, QUNDEF);
                    if ev != QUNDEF {
                        escape = ev != QFALSE;
                        seen += 1;
                    }
                    let ov = rb_hash_lookup2(opts, sym_omission, QUNDEF);
                    if ov != QUNDEF {
                        if exact_str_p(ov) && rb_enc_coderange(ov) == RUBY_ENC_CODERANGE_7BIT {
                            om_ptr = rstring_ptr(ov);
                            om_len = rstring_len(ov) as usize;
                            om_chars = om_len as isize;
                            seen += 1;
                        } else {
                            opts_ok = false;
                        }
                    }
                    if seen != sz {
                        opts_ok = false;
                    }
                } else {
                    opts_ok = false;
                }
            }

            if opts_ok {
                rubun_erb_init_enc_indices();
                let enc = string_encoding_index(text);
                if rubun_erb_enc_ok(enc) {
                    let cr = rb_enc_coderange(text);
                    let blen = rstring_len(text);
                    if cr == RUBY_ENC_CODERANGE_7BIT || cr == RUBY_ENC_CODERANGE_VALID {
                        let is_7bit = cr == RUBY_ENC_CODERANGE_7BIT;
                        let ptr = rstring_ptr(text);
                        let mut needs_trunc = false;
                        let mut cut_bytes: usize = blen as usize;

                        if is_7bit {
                            if blen > length {
                                if om_chars <= length {
                                    needs_trunc = true;
                                    cut_bytes = (length - om_chars) as usize;
                                } else {
                                    opts_ok = false;
                                }
                            }
                        } else if blen > length {
                            // Valid UTF-8: count codepoints and track byte offset of (length - om_chars)
                            let target = length - om_chars;
                            if target < 0 {
                                opts_ok = false;
                            } else {
                                let slice = std::slice::from_raw_parts(ptr, blen as usize);
                                let mut chars: isize = 0;
                                let mut cut_off: usize = 0;
                                let mut idx: usize = 0;
                                while idx < slice.len() {
                                    if (slice[idx] & 0xc0) != 0x80 {
                                        if chars == target {
                                            cut_off = idx;
                                        }
                                        chars += 1;
                                        if chars > length {
                                            needs_trunc = true;
                                            cut_bytes = cut_off;
                                            break;
                                        }
                                    }
                                    idx += 1;
                                }
                            }
                        }

                        if opts_ok {
                            let sb = rb_obj_alloc(rubun_cSafeBuffer);
                            let out_cap = cut_bytes + if needs_trunc { om_len } else { 0 } + 16;
                            rb_str_modify_expand(sb, out_cap as c_long);
                            rb_enc_associate_index(sb, rubun_utf8_idx);
                            rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);

                            if !needs_trunc {
                                let ok = if escape {
                                    rubun_erb_html_escape_into(sb, text) != 0
                                } else {
                                    rubun_erb_cat_str_raw(sb, text) != 0
                                };
                                if ok {
                                    return sb;
                                }
                            } else {
                                if escape {
                                    rubun_erb_cat_escaped_slice(sb, ptr, cut_bytes, is_7bit);
                                    if om_len > 0 {
                                        rubun_erb_cat_escaped_slice(sb, om_ptr, om_len, true);
                                    }
                                } else {
                                    if cut_bytes > 0 {
                                        rubun_erb_cat_lit(
                                            sb,
                                            ptr as *const c_char,
                                            cut_bytes as c_long,
                                            if is_7bit { 1 } else { 0 },
                                        );
                                    }
                                    if om_len > 0 {
                                        rubun_erb_cat_lit(
                                            sb,
                                            om_ptr as *const c_char,
                                            om_len as c_long,
                                            1,
                                        );
                                    }
                                }
                                return sb;
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_truncate,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_tb_self_closing_tag_string(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc < 2 || argc > 4 || nil_p(rubun_cSafeBuffer) {
        return rb_funcallv(
            self_val,
            id_orig_self_closing_tag_string,
            argc,
            argv as *const VALUE,
        );
    }
    let name = *argv.offset(0);
    let options = *argv.offset(1);
    let escape: c_int = if argc >= 3 {
        if rtest(*argv.offset(2)) { 1 } else { 0 }
    } else {
        1
    };
    let suffix = if argc == 4 { *argv.offset(3) } else { QNIL };

    let name_s = if symbol_p(name) {
        rb_sym2str(name)
    } else if exact_str_p(name) {
        name
    } else {
        QNIL
    };
    if nil_p(name_s) || (!nil_p(suffix) && !rb_type_p(suffix, RUBY_T_STRING)) {
        return rb_funcallv(
            self_val,
            id_orig_self_closing_tag_string,
            argc,
            argv as *const VALUE,
        );
    }

    rubun_erb_init_enc_indices();
    let sb = rb_obj_alloc(rubun_cSafeBuffer);
    rb_str_modify_expand(sb, (rstring_len(name_s) + 96) as c_long);
    rb_enc_associate_index(sb, rubun_utf8_idx);
    rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);

    rubun_erb_cat_lit(sb, c"<".as_ptr(), 1, 1);
    if rubun_erb_cat_str_raw(sb, name_s) == 0 {
        return rb_funcallv(
            self_val,
            id_orig_self_closing_tag_string,
            argc,
            argv as *const VALUE,
        );
    }
    if !nil_p(options) && rubun_stream_tag_options(sb, options, escape) == 0 {
        return rb_funcallv(
            self_val,
            id_orig_self_closing_tag_string,
            argc,
            argv as *const VALUE,
        );
    }
    if nil_p(suffix) {
        rubun_erb_cat_lit(sb, c" />".as_ptr(), 3, 1);
    } else if rubun_erb_cat_str_raw(sb, suffix) == 0 {
        return rb_funcallv(
            self_val,
            id_orig_self_closing_tag_string,
            argc,
            argv as *const VALUE,
        );
    }
    sb
}

/* ── Exported Direct-Stream Tag Fusion Helpers (called by AOT ERB codegen!) ── */

/* Fast cached guard: verify view.method(:tag) is standard ActionView::Helpers::TagHelper#tag (~1ns!) */
const TAG_OK_CACHE_CAP: usize = 64;

#[derive(Clone, Copy)]
#[repr(C)]
struct RubunTagOkEntry {
    epoch: u64,
    ok: u8,
}

static mut rubun_tag_ok_cache: [RubunTagOkEntry; TAG_OK_CACHE_CAP] = [RubunTagOkEntry {
    epoch: 0,
    ok: 0,
}; TAG_OK_CACHE_CAP];
static mut rubun_tag_ok_klasses: VALUE = QNIL;

static mut id_tag_m: ID = 0;
static mut id_imeth_tag: ID = 0;
static mut id_owner_tag: ID = 0;

#[repr(C)]
struct TagLookupArg {
    cls: VALUE,
    mid: ID,
}

unsafe extern "C" fn tag_imeth_cb(arg: VALUE) -> VALUE {
    let a = &*(arg as *const TagLookupArg);
    let sym = id2sym(a.mid);
    rb_funcallv(a.cls, id_imeth_tag, 1, &sym)
}

pub unsafe fn rubun_erb_tag_ok(view: VALUE) -> c_int {
    if nil_p(rubun_mTagHelper) || special_const_p(view) {
        return 0;
    }
    if id_tag_m == 0 {
        id_tag_m = rb_intern(c"tag".as_ptr());
        id_imeth_tag = rb_intern(c"instance_method".as_ptr());
        id_owner_tag = rb_intern(c"owner".as_ptr());
    }
    let cls = rbasic_class(view);
    let ep = rubun_epoch_for_id(id_tag_m);
    let slot =
        (((cls as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (TAG_OK_CACHE_CAP - 1);
    let ce = ptr::addr_of_mut!(rubun_tag_ok_cache[slot]);
    if !nil_p(rubun_tag_ok_klasses)
        && (slot as isize) < rarray_len(rubun_tag_ok_klasses)
        && *rarray_const_ptr(rubun_tag_ok_klasses).add(slot) == cls
        && (*ce).epoch == ep
    {
        return (*ce).ok as c_int;
    }
    let mut state: c_int = 0;
    let la = TagLookupArg { cls, mid: id_tag_m };
    let um = rb_protect(tag_imeth_cb, &la as *const TagLookupArg as VALUE, &mut state);
    let mut ok: u8 = 0;
    if state != 0 || nil_p(um) {
        rb_set_errinfo(QNIL);
    } else {
        let owner = rb_funcallv(um, id_owner_tag, 0, ptr::null());
        if owner == rubun_mTagHelper {
            ok = 1;
        }
    }
    if nil_p(rubun_tag_ok_klasses) {
        rubun_tag_ok_klasses = rb_ary_new_capa(TAG_OK_CACHE_CAP as c_long);
        rubun_pin_static(ptr::addr_of_mut!(rubun_tag_ok_klasses));
    }
    rb_ary_store(rubun_tag_ok_klasses, slot as c_long, cls);
    (*ce).epoch = ep;
    (*ce).ok = ok;
    ok as c_int
}

pub unsafe fn rubun_erb_cat_attr(
    dst: VALUE,
    prefix: *const c_char,
    plen: c_long,
    val: VALUE,
    escape: c_int,
) {
    if nil_p(val) {
        return;
    }
    rubun_erb_cat_lit(dst, prefix, plen, 1);
    if rubun_append_attr_val_scalar(dst, val, escape) == 0 {
        let s = rb_obj_as_string(val);
        rb_str_concat(dst, s);
    }
    rubun_erb_cat_lit(dst, c"\"".as_ptr(), 1, 1);
}

pub unsafe fn rubun_erb_cat_data_attr(
    dst: VALUE,
    prefix: *const c_char,
    plen: c_long,
    val: VALUE,
    escape: c_int,
) {
    if nil_p(val) {
        return;
    }
    rubun_erb_cat_lit(dst, prefix, plen, 1);
    if exact_str_p(val)
        || symbol_p(val)
        || fixnum_p(val)
        || val == QTRUE
        || val == QFALSE
        || (!special_const_p(val) && rbasic_class(val) == rubun_cSafeBuffer)
    {
        rubun_append_attr_val_scalar(dst, val, escape);
    } else if !nil_p(rubun_cBigDecimal) && rtest(rb_obj_is_kind_of(val, rubun_cBigDecimal)) {
        rubun_append_attr_val_scalar(dst, val, escape);
    } else {
        let jv = rb_funcallv(val, id_to_json, 0, ptr::null());
        rubun_append_attr_val_scalar(dst, jv, escape);
    }
    rubun_erb_cat_lit(dst, c"\"".as_ptr(), 1, 1);
}

pub unsafe fn rubun_erb_cat_aria_attr(
    dst: VALUE,
    prefix: *const c_char,
    plen: c_long,
    val: VALUE,
    escape: c_int,
) {
    if nil_p(val) {
        return;
    }
    if rb_type_p(val, RUBY_T_ARRAY) || rb_type_p(val, RUBY_T_HASH) {
        let saved_len = rstring_len(dst);
        let saved_cr = rb_enc_coderange(dst);
        rubun_erb_cat_lit(dst, prefix, plen, 1);
        let mut vctx = RubunTagValCtx {
            dst,
            escape,
            count: 0,
            failed: 0,
        };
        rubun_stream_build_tag_values(&mut vctx, val);
        if vctx.count == 0 {
            rb_str_set_len(dst, saved_len as c_long);
            if saved_cr != RUBY_ENC_CODERANGE_UNKNOWN {
                rb_enc_coderange_set(dst, saved_cr);
            }
            return;
        }
        rubun_erb_cat_lit(dst, c"\"".as_ptr(), 1, 1);
        return;
    }
    rubun_erb_cat_lit(dst, prefix, plen, 1);
    rubun_append_attr_val_scalar(dst, val, escape);
    rubun_erb_cat_lit(dst, c"\"".as_ptr(), 1, 1);
}

pub unsafe fn rubun_erb_cat_class_attr(dst: VALUE, val: VALUE, escape: c_int) {
    if nil_p(val) {
        return;
    }
    rubun_erb_cat_lit(dst, c" class=\"".as_ptr(), 8, 1);
    if rb_type_p(val, RUBY_T_ARRAY) || rb_type_p(val, RUBY_T_HASH) {
        let mut vctx = RubunTagValCtx {
            dst,
            escape,
            count: 0,
            failed: 0,
        };
        rubun_stream_build_tag_values(&mut vctx, val);
    } else {
        rubun_append_attr_val_scalar(dst, val, escape);
    }
    rubun_erb_cat_lit(dst, c"\"".as_ptr(), 1, 1);
}

pub unsafe fn rubun_erb_cat_class_item(
    dst: VALUE,
    val: VALUE,
    cnt_ptr: *mut c_int,
    escape: c_int,
) {
    let mut vctx = RubunTagValCtx {
        dst,
        escape,
        count: *cnt_ptr,
        failed: 0,
    };
    rubun_stream_build_tag_values(&mut vctx, val);
    *cnt_ptr = vctx.count;
}

pub unsafe fn rubun_erb_cat_bool_attr(
    dst: VALUE,
    lit: *const c_char,
    llen: c_long,
    val: VALUE,
) {
    if rtest(val) {
        rubun_erb_cat_lit(dst, lit, llen, 1);
    }
}

pub unsafe fn rubun_erb_cat_tag_options_hash(dst: VALUE, hash: VALUE, escape: c_int) {
    if nil_p(hash) {
        return;
    }
    let original_len = rstring_len(dst);
    let original_coderange = rb_enc_coderange(dst);
    let original_encoding = string_encoding_index(dst);
    if rubun_stream_tag_options(dst, hash, escape) != 0 {
        return;
    }
    // The native writer may decline an attribute after it appended earlier attributes.
    rb_str_set_len(dst, original_len as c_long);
    rb_enc_associate_index(dst, original_encoding);
    rb_enc_coderange_set(dst, original_coderange);
    let tb = rb_obj_alloc(rubun_cTagBuilder);
    let args = [hash, if escape != 0 { QTRUE } else { QFALSE }];
    let s = rb_funcallv(tb, id_orig_tag_options, 2, args.as_ptr());
    if rb_type_p(s, RUBY_T_STRING) && rubun_erb_cat_str_raw(dst, s) == 0 {
        rb_str_concat(dst, s);
    }
}

/* ── Native Rust ActionView::Helpers::OutputSafetyHelper#safe_join,
 *    TagHelper#token_list/#class_names, and UrlHelper#link_to ───────────── */

unsafe fn rubun_av_resolve_owner(cls: VALUE, mid: ID) -> VALUE {
    if id_imeth_tag == 0 {
        id_imeth_tag = rb_intern(c"instance_method".as_ptr());
        id_owner_tag = rb_intern(c"owner".as_ptr());
    }
    let mut state: c_int = 0;
    let la = TagLookupArg { cls, mid };
    let um = rb_protect(tag_imeth_cb, &la as *const TagLookupArg as VALUE, &mut state);
    if state != 0 || nil_p(um) {
        rb_set_errinfo(QNIL);
        return QNIL;
    }
    rb_funcallv(um, id_owner_tag, 0, ptr::null())
}

/* 1. ActionView::Helpers::OutputSafetyHelper#safe_join(array, sep = $,) */

#[inline(always)]
unsafe fn rubun_safe_join_append_sep(sb: VALUE, sep: VALUE, sep_is_safe: bool) -> bool {
    if nil_p(sep) || rstring_len(sep) == 0 {
        return true;
    }
    if sep_is_safe {
        rubun_erb_cat_str_raw(sb, sep) != 0
    } else {
        rubun_erb_html_escape_into(sb, sep) != 0
    }
}

unsafe fn rubun_safe_join_walk(
    sb: VALUE,
    ary: VALUE,
    sep: VALUE,
    sep_is_safe: bool,
    count: &mut usize,
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    let n = rarray_len(ary);
    for i in 0..n {
        let el = *rarray_const_ptr(ary).offset(i);
        if exact_ary_p(el) {
            if !rubun_safe_join_walk(sb, el, sep, sep_is_safe, count, depth + 1) {
                return false;
            }
            continue;
        }
        let is_sb = !special_const_p(el) && rbasic_class(el) == rubun_cSafeBuffer;
        if !nil_p(el)
            && !exact_str_p(el)
            && !is_sb
            && !fixnum_p(el)
            && !symbol_p(el)
            && el != QTRUE
            && el != QFALSE
        {
            return false;
        }
        if *count > 0 && !rubun_safe_join_append_sep(sb, sep, sep_is_safe) {
            return false;
        }
        *count += 1;
        if nil_p(el) {
            continue;
        }
        if exact_str_p(el) {
            if rubun_erb_html_escape_into(sb, el) == 0 {
                return false;
            }
        } else if is_sb {
            let ok = if rubun_erb_is_html_safe(el) {
                rubun_erb_cat_str_raw(sb, el)
            } else {
                rubun_erb_html_escape_into(sb, el)
            };
            if ok == 0 {
                return false;
            }
        } else if fixnum_p(el) {
            rubun_erb_cat_fixnum(sb, fix2long(el) as c_long);
        } else if el == QTRUE {
            rubun_erb_cat_lit(sb, c"true".as_ptr(), 4, 1);
        } else if el == QFALSE {
            rubun_erb_cat_lit(sb, c"false".as_ptr(), 5, 1);
        } else if symbol_p(el) {
            let ss = rb_sym2str(el);
            if rubun_erb_html_escape_into(sb, ss) == 0 {
                return false;
            }
        }
    }
    true
}

unsafe extern "C" fn rubun_av_safe_join(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if (argc == 1 || argc == 2) && !nil_p(rubun_cSafeBuffer) {
        let ary = *argv;
        if exact_ary_p(ary) {
            let sep = if argc == 2 {
                *argv.add(1)
            } else {
                rb_gv_get(c"$,".as_ptr())
            };
            let (sep_ok, sep_is_safe) = if nil_p(sep) {
                (true, true)
            } else if exact_str_p(sep) {
                (true, false)
            } else if !special_const_p(sep) && rbasic_class(sep) == rubun_cSafeBuffer {
                (true, rubun_erb_is_html_safe(sep))
            } else {
                (false, false)
            };
            if sep_ok {
                rubun_erb_init_enc_indices();
                let n = rarray_len(ary);
                let init_cap = if n <= 0 {
                    0
                } else {
                    (n * 32).min(4096) as c_long
                };
                let sb = rb_obj_alloc(rubun_cSafeBuffer);
                if init_cap > 0 {
                    rb_str_modify_expand(sb, init_cap);
                }
                rb_enc_associate_index(sb, rubun_utf8_idx);
                rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);
                let mut count: usize = 0;
                if rubun_safe_join_walk(sb, ary, sep, sep_is_safe, &mut count, 0) {
                    return sb;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_safe_join, argc, argv as *const VALUE)
}

/* 2. ActionView::Helpers::TagHelper#token_list & #class_names */

static mut rubun_tl_ok_cache: [RubunTagOkEntry; TAG_OK_CACHE_CAP] = [RubunTagOkEntry {
    epoch: 0,
    ok: 0,
}; TAG_OK_CACHE_CAP];
static mut rubun_tl_ok_klasses: VALUE = QNIL;
static mut id_build_tag_values_m: ID = 0;
static mut id_safe_join_m: ID = 0;

unsafe fn rubun_av_token_list_ok(view: VALUE) -> c_int {
    if nil_p(rubun_mTagHelper) || nil_p(rubun_mOutputSafetyHelper) || special_const_p(view) {
        return 0;
    }
    if id_build_tag_values_m == 0 {
        id_build_tag_values_m = rb_intern(c"build_tag_values".as_ptr());
        id_safe_join_m = rb_intern(c"safe_join".as_ptr());
    }
    let cls = rbasic_class(view);
    let ep = rubun_epoch_for_id(id_build_tag_values_m)
        .wrapping_add(rubun_epoch_for_id(id_safe_join_m))
        .wrapping_add(rubun_mixin_epoch);
    let slot =
        (((cls as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (TAG_OK_CACHE_CAP - 1);
    let ce = ptr::addr_of_mut!(rubun_tl_ok_cache[slot]);
    if !nil_p(rubun_tl_ok_klasses)
        && (slot as isize) < rarray_len(rubun_tl_ok_klasses)
        && *rarray_const_ptr(rubun_tl_ok_klasses).add(slot) == cls
        && (*ce).epoch == ep
    {
        return (*ce).ok as c_int;
    }
    let o_btv = rubun_av_resolve_owner(cls, id_build_tag_values_m);
    let o_sj = rubun_av_resolve_owner(cls, id_safe_join_m);
    let ok: u8 = if o_btv == rubun_mTagHelper && o_sj == rubun_mOutputSafetyHelper {
        1
    } else {
        0
    };
    if nil_p(rubun_tl_ok_klasses) {
        rubun_tl_ok_klasses = rb_ary_new_capa(TAG_OK_CACHE_CAP as c_long);
        rubun_pin_static(ptr::addr_of_mut!(rubun_tl_ok_klasses));
    }
    rb_ary_store(rubun_tl_ok_klasses, slot as c_long, cls);
    (*ce).epoch = ep;
    (*ce).ok = ok;
    ok as c_int
}

const TOKEN_LIST_MAX_TOKENS: usize = 64;
const TOKEN_LIST_BUF_CAP: usize = 2048;

#[repr(C)]
struct RubunTokenListCtx {
    buf: [u8; TOKEN_LIST_BUF_CAP],
    buf_len: usize,
    tok_off: [u16; TOKEN_LIST_MAX_TOKENS],
    tok_len: [u16; TOKEN_LIST_MAX_TOKENS],
    tok_hash: [u64; TOKEN_LIST_MAX_TOKENS],
    tok_count: usize,
    needs_escape: bool,
    failed: bool,
}

#[inline(always)]
fn is_ruby_ascii_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\x0b')
}

unsafe fn rubun_tl_add_bytes(ctx: *mut RubunTokenListCtx, bytes: &[u8]) {
    let n = bytes.len();
    if n == 0 {
        return;
    }
    // Check if blank (all ASCII whitespace -> build_tag_values skips because .present? is false).
    // Note: if non-blank AND starts with ASCII whitespace, Ruby `" foo".split(/\s+/)` produces
    // a leading "" token, so fall back to preserve 100% parity on leading-whitespace inputs.
    let mut first_non_ws = 0usize;
    while first_non_ws < n && is_ruby_ascii_ws(bytes[first_non_ws]) {
        first_non_ws += 1;
    }
    if first_non_ws == n {
        return;
    }
    if first_non_ws > 0 {
        (*ctx).failed = true;
        return;
    }
    let mut i = 0usize;
    while i < n {
        while i < n && is_ruby_ascii_ws(bytes[i]) {
            i += 1;
        }
        if i >= n {
            break;
        }
        let start = i;
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut esc = false;
        while i < n && !is_ruby_ascii_ws(bytes[i]) {
            let c = bytes[i];
            if c >= 0x80 || c == b'&' {
                (*ctx).failed = true;
                return;
            }
            if c == b'<' || c == b'>' || c == b'"' || c == b'\'' {
                esc = true;
            }
            h ^= c as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
            i += 1;
        }
        let tlen = i - start;
        let tok = &bytes[start..i];
        let cnt = (*ctx).tok_count;
        let mut dup = false;
        for j in 0..cnt {
            if (*ctx).tok_hash[j] == h && ((*ctx).tok_len[j] as usize) == tlen {
                let off = (*ctx).tok_off[j] as usize;
                if libc::memcmp(
                    (*ctx).buf.as_ptr().add(off) as *const c_void,
                    tok.as_ptr() as *const c_void,
                    tlen,
                ) == 0
                {
                    dup = true;
                    break;
                }
            }
        }
        if !dup {
            if cnt >= TOKEN_LIST_MAX_TOKENS || (*ctx).buf_len + tlen > TOKEN_LIST_BUF_CAP {
                (*ctx).failed = true;
                return;
            }
            let off = (*ctx).buf_len;
            ptr::copy_nonoverlapping(tok.as_ptr(), (*ctx).buf.as_mut_ptr().add(off), tlen);
            (*ctx).tok_off[cnt] = off as u16;
            (*ctx).tok_len[cnt] = tlen as u16;
            (*ctx).tok_hash[cnt] = h;
            (*ctx).buf_len = off + tlen;
            (*ctx).tok_count = cnt + 1;
            if esc {
                (*ctx).needs_escape = true;
            }
        }
    }
}

unsafe fn rubun_tl_add_fixnum(ctx: *mut RubunTokenListCtx, n: i64) {
    let mut tmp = [0u8; 32];
    let neg = n < 0;
    let mut u: u64 = if neg {
        (-(n + 1)) as u64 + 1
    } else {
        n as u64
    };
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
    rubun_tl_add_bytes(ctx, &tmp[idx..]);
}

unsafe extern "C" fn rubun_tl_hash_i(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = arg as *mut RubunTokenListCtx;
    if !rtest(v) || nil_p(k) || k == QFALSE {
        return ST_CONTINUE;
    }
    if exact_str_p(k) || (!special_const_p(k) && rbasic_class(k) == rubun_cSafeBuffer) {
        if !rubun_erb_enc_ok(string_encoding_index(k)) {
            (*ctx).failed = true;
            return ST_STOP;
        }
        let s = std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize);
        rubun_tl_add_bytes(ctx, s);
    } else if symbol_p(k) {
        let ks = rb_sym2str(k);
        if !rubun_erb_enc_ok(string_encoding_index(ks)) {
            (*ctx).failed = true;
            return ST_STOP;
        }
        let s = std::slice::from_raw_parts(rstring_ptr(ks), rstring_len(ks) as usize);
        rubun_tl_add_bytes(ctx, s);
    } else if k == QTRUE {
        rubun_tl_add_bytes(ctx, b"true");
    } else if fixnum_p(k) {
        rubun_tl_add_fixnum(ctx, fix2long(k));
    } else {
        (*ctx).failed = true;
        return ST_STOP;
    }
    if (*ctx).failed {
        ST_STOP
    } else {
        ST_CONTINUE
    }
}

unsafe fn rubun_tl_walk(ctx: *mut RubunTokenListCtx, val: VALUE, depth: usize) {
    if (*ctx).failed || depth > 16 {
        (*ctx).failed = true;
        return;
    }
    if nil_p(val) || val == QFALSE {
        return;
    }
    if exact_str_p(val) || (!special_const_p(val) && rbasic_class(val) == rubun_cSafeBuffer) {
        if !rubun_erb_enc_ok(string_encoding_index(val)) {
            (*ctx).failed = true;
            return;
        }
        let s = std::slice::from_raw_parts(rstring_ptr(val), rstring_len(val) as usize);
        rubun_tl_add_bytes(ctx, s);
    } else if symbol_p(val) {
        let ks = rb_sym2str(val);
        if !rubun_erb_enc_ok(string_encoding_index(ks)) {
            (*ctx).failed = true;
            return;
        }
        let s = std::slice::from_raw_parts(rstring_ptr(ks), rstring_len(ks) as usize);
        rubun_tl_add_bytes(ctx, s);
    } else if exact_ary_p(val) {
        let n = rarray_len(val);
        for i in 0..n {
            let el = *rarray_const_ptr(val).offset(i);
            rubun_tl_walk(ctx, el, depth + 1);
            if (*ctx).failed {
                return;
            }
        }
    } else if exact_hash_p(val) {
        if !rhash_empty_p(val) {
            rb_hash_foreach(val, rubun_tl_hash_i, ctx as VALUE);
        }
    } else if val == QTRUE {
        rubun_tl_add_bytes(ctx, b"true");
    } else if fixnum_p(val) {
        rubun_tl_add_fixnum(ctx, fix2long(val));
    } else {
        (*ctx).failed = true;
    }
}

#[inline]
unsafe fn rubun_av_token_list_core(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
    orig_id: ID,
    kw_splat: c_int,
) -> VALUE {
    if !nil_p(rubun_cSafeBuffer) && rubun_av_token_list_ok(self_val) != 0 {
        rubun_erb_init_enc_indices();
        let mut ctx = RubunTokenListCtx {
            buf: [0u8; TOKEN_LIST_BUF_CAP],
            buf_len: 0,
            tok_off: [0u16; TOKEN_LIST_MAX_TOKENS],
            tok_len: [0u16; TOKEN_LIST_MAX_TOKENS],
            tok_hash: [0u64; TOKEN_LIST_MAX_TOKENS],
            tok_count: 0,
            needs_escape: false,
            failed: false,
        };
        for i in 0..(argc as isize) {
            rubun_tl_walk(&mut ctx, *argv.offset(i), 0);
            if ctx.failed {
                break;
            }
        }
        if !ctx.failed {
            let sb = rb_obj_alloc(rubun_cSafeBuffer);
            if ctx.tok_count == 0 {
                rb_enc_associate_index(sb, rubun_utf8_idx);
                rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);
                return sb;
            }
            if !ctx.needs_escape {
                let total = ctx.buf_len + (ctx.tok_count - 1);
                rb_str_modify_expand(sb, total as c_long);
                let mut out = rstring_ptr_mut(sb);
                for j in 0..ctx.tok_count {
                    if j > 0 {
                        *out = b' ';
                        out = out.add(1);
                    }
                    let off = ctx.tok_off[j] as usize;
                    let tlen = ctx.tok_len[j] as usize;
                    ptr::copy_nonoverlapping(ctx.buf.as_ptr().add(off), out, tlen);
                    out = out.add(tlen);
                }
                rb_str_set_len(sb, total as c_long);
                rb_enc_associate_index(sb, rubun_utf8_idx);
                rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);
                return sb;
            } else {
                let max_cap = ctx.buf_len * 6 + ctx.tok_count;
                rb_str_modify_expand(sb, max_cap as c_long);
                let base = rstring_ptr_mut(sb);
                let mut out = base;
                for j in 0..ctx.tok_count {
                    if j > 0 {
                        *out = b' ';
                        out = out.add(1);
                    }
                    let off = ctx.tok_off[j] as usize;
                    let tlen = ctx.tok_len[j] as usize;
                    for k in 0..tlen {
                        out = rubun_emit_html_byte(out, ctx.buf[off + k]);
                    }
                }
                rb_str_set_len(sb, out.offset_from(base) as c_long);
                rb_enc_associate_index(sb, rubun_utf8_idx);
                rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);
                return sb;
            }
        }
    }
    rb_funcallv_kw(self_val, orig_id, argc, argv as *const VALUE, kw_splat)
}

unsafe extern "C" fn rubun_av_token_list(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    rubun_av_token_list_core(argc, argv, self_val, id_orig_token_list, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_av_token_list_fast(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    rubun_av_token_list_core(argc, argv, self_val, id_orig_token_list, RB_NO_KEYWORDS)
}

unsafe extern "C" fn rubun_av_class_names(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    rubun_av_token_list_core(argc, argv, self_val, id_orig_class_names, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_av_class_names_fast(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    rubun_av_token_list_core(argc, argv, self_val, id_orig_class_names, RB_NO_KEYWORDS)
}

/* 3. ActionView::Helpers::UrlHelper#link_to(name, url_str[, html_options]) */

static mut rubun_lt_ok_cache: [RubunTagOkEntry; TAG_OK_CACHE_CAP] = [RubunTagOkEntry {
    epoch: 0,
    ok: 0,
}; TAG_OK_CACHE_CAP];
static mut rubun_lt_ok_klasses: VALUE = QNIL;
static mut id_url_for_m: ID = 0;
static mut id_url_target_m: ID = 0;
static mut id_convert_opts_m: ID = 0;
static mut id_content_tag_m: ID = 0;
static mut id_tag_builder_m: ID = 0;

unsafe fn rubun_av_link_to_ok(view: VALUE) -> c_int {
    if nil_p(rubun_mUrlHelper) || nil_p(rubun_mTagHelper) || special_const_p(view) {
        return 0;
    }
    if nil_p(rubun_mRoutingUrlFor) {
        let id_av = rb_intern(c"ActionView".as_ptr());
        if rb_const_defined_at(rb_cObject, id_av) != 0 && nil_p(rb_autoload_p(rb_cObject, id_av)) {
            let mAV = rb_const_get_at(rb_cObject, id_av);
            let id_ruf = rb_intern(c"RoutingUrlFor".as_ptr());
            if rb_type_p(mAV, RUBY_T_MODULE)
                && rb_const_defined_at(mAV, id_ruf) != 0
                && nil_p(rb_autoload_p(mAV, id_ruf))
            {
                let m = rb_const_get_at(mAV, id_ruf);
                if rb_type_p(m, RUBY_T_MODULE) {
                    rubun_mRoutingUrlFor = m;
                    rubun_gc_pin(m);
                }
            }
        }
    }
    if id_url_for_m == 0 {
        id_url_for_m = rb_intern(c"url_for".as_ptr());
        id_url_target_m = rb_intern(c"url_target".as_ptr());
        id_convert_opts_m = rb_intern(c"convert_options_to_data_attributes".as_ptr());
        id_content_tag_m = rb_intern(c"content_tag".as_ptr());
        id_tag_builder_m = rb_intern(c"tag_builder".as_ptr());
    }
    let cls = rbasic_class(view);
    let ep = rubun_epoch_for_id(id_url_for_m)
        .wrapping_add(rubun_epoch_for_id(id_url_target_m))
        .wrapping_add(rubun_epoch_for_id(id_convert_opts_m))
        .wrapping_add(rubun_epoch_for_id(id_content_tag_m))
        .wrapping_add(rubun_epoch_for_id(id_tag_builder_m))
        .wrapping_add(rubun_mixin_epoch);
    let slot =
        (((cls as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (TAG_OK_CACHE_CAP - 1);
    let ce = ptr::addr_of_mut!(rubun_lt_ok_cache[slot]);
    if !nil_p(rubun_lt_ok_klasses)
        && (slot as isize) < rarray_len(rubun_lt_ok_klasses)
        && *rarray_const_ptr(rubun_lt_ok_klasses).add(slot) == cls
        && (*ce).epoch == ep
    {
        return (*ce).ok as c_int;
    }
    let o_uf = rubun_av_resolve_owner(cls, id_url_for_m);
    let uf_ok = o_uf == rubun_mUrlHelper || (!nil_p(rubun_mRoutingUrlFor) && o_uf == rubun_mRoutingUrlFor);
    let ok: u8 = if uf_ok
        && rubun_av_resolve_owner(cls, id_url_target_m) == rubun_mUrlHelper
        && rubun_av_resolve_owner(cls, id_convert_opts_m) == rubun_mUrlHelper
        && rubun_av_resolve_owner(cls, id_content_tag_m) == rubun_mTagHelper
        && rubun_av_resolve_owner(cls, id_tag_builder_m) == rubun_mTagHelper
    {
        1
    } else {
        0
    };
    if nil_p(rubun_lt_ok_klasses) {
        rubun_lt_ok_klasses = rb_ary_new_capa(TAG_OK_CACHE_CAP as c_long);
        rubun_pin_static(ptr::addr_of_mut!(rubun_lt_ok_klasses));
    }
    rb_ary_store(rubun_lt_ok_klasses, slot as c_long, cls);
    (*ce).epoch = ep;
    (*ce).ok = ok;
    ok as c_int
}

#[repr(C)]
struct RubunLinkToOptsCheck {
    saw_sym: bool,
    saw_str: bool,
    failed: bool,
}

unsafe extern "C" fn rubun_link_to_scan_opts_i(k: VALUE, _v: VALUE, arg: VALUE) -> c_int {
    let chk = &mut *(arg as *mut RubunLinkToOptsCheck);
    let ks = if symbol_p(k) {
        chk.saw_sym = true;
        rb_sym2str(k)
    } else if exact_str_p(k) {
        chk.saw_str = true;
        k
    } else {
        chk.failed = true;
        return ST_STOP;
    };
    if chk.saw_sym && chk.saw_str {
        chk.failed = true;
        return ST_STOP;
    }
    let len = rstring_len(ks);
    if len == 4 || len == 6 {
        let p = rstring_ptr(ks);
        if (len == 4 && libc::memcmp(p as *const c_void, b"href".as_ptr() as *const c_void, 4) == 0)
            || (len == 6
                && (libc::memcmp(p as *const c_void, b"method".as_ptr() as *const c_void, 6) == 0
                    || libc::memcmp(p as *const c_void, b"remote".as_ptr() as *const c_void, 6)
                        == 0))
        {
            chk.failed = true;
            return ST_STOP;
        }
    }
    ST_CONTINUE
}

#[inline]
unsafe fn rubun_av_link_to_core(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
    has_block: bool,
    kw_splat: c_int,
) -> VALUE {
    if !has_block && (argc == 2 || argc == 3) && !nil_p(rubun_cSafeBuffer) {
        let name = *argv;
        let url = *argv.add(1);
        let url_is_str =
            exact_str_p(url) || (!special_const_p(url) && rbasic_class(url) == rubun_cSafeBuffer);
        if url_is_str {
            let name_simple = nil_p(name)
                || name == QFALSE
                || name == QTRUE
                || fixnum_p(name)
                || symbol_p(name)
                || exact_str_p(name)
                || (!special_const_p(name) && rbasic_class(name) == rubun_cSafeBuffer);
            let html_options = if argc == 3 { *argv.add(2) } else { QNIL };
            let opts_ok = if nil_p(html_options) || html_options == QFALSE {
                true
            } else if exact_hash_p(html_options) {
                if rhash_empty_p(html_options) {
                    true
                } else {
                    let mut chk = RubunLinkToOptsCheck {
                        saw_sym: false,
                        saw_str: false,
                        failed: false,
                    };
                    rb_hash_foreach(
                        html_options,
                        rubun_link_to_scan_opts_i,
                        &mut chk as *mut RubunLinkToOptsCheck as VALUE,
                    );
                    !chk.failed
                }
            } else {
                false
            };
            if name_simple && opts_ok && rubun_av_link_to_ok(self_val) != 0 {
                let content = if rtest(name) { name } else { url };
                let ulen = rstring_len(url);
                let clen = if rb_type_p(content, RUBY_T_STRING) {
                    rstring_len(content)
                } else {
                    16
                };
                let has_opts = exact_hash_p(html_options) && !rhash_empty_p(html_options);
                let cap = ulen + clen + if has_opts { 128 } else { 24 };

                rubun_erb_init_enc_indices();
                let sb = rb_obj_alloc(rubun_cSafeBuffer);
                rb_str_modify_expand(sb, cap as c_long);
                rb_enc_associate_index(sb, rubun_utf8_idx);
                rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);

                let mut ok = true;
                rubun_erb_cat_lit(sb, c"<a".as_ptr(), 2, 1);
                if has_opts && rubun_stream_tag_options(sb, html_options, 1) == 0 {
                    ok = false;
                }
                if ok {
                    rubun_erb_cat_lit(sb, c" href=\"".as_ptr(), 7, 1);
                    if rubun_append_attr_val_scalar(sb, url, 1) == 0 {
                        ok = false;
                    }
                }
                if ok {
                    rubun_erb_cat_lit(sb, c"\">".as_ptr(), 2, 1);
                    if fixnum_p(content) {
                        rubun_erb_cat_fixnum(sb, fix2long(content) as c_long);
                    } else if content == QTRUE {
                        rubun_erb_cat_lit(sb, c"true".as_ptr(), 4, 1);
                    } else if symbol_p(content) {
                        let cs = rb_sym2str(content);
                        if rubun_erb_html_escape_into(sb, cs) == 0 {
                            ok = false;
                        }
                    } else if rb_type_p(content, RUBY_T_STRING) {
                        let rc = if !rubun_erb_is_html_safe(content) {
                            rubun_erb_html_escape_into(sb, content)
                        } else {
                            rubun_erb_cat_str_raw(sb, content)
                        };
                        if rc == 0 {
                            ok = false;
                        }
                    }
                }
                if ok {
                    rubun_erb_cat_lit(sb, c"</a>".as_ptr(), 4, 1);
                    return sb;
                }
            }
        }
    }
    if has_block {
        rb_funcall_passing_block_kw(self_val, id_orig_link_to, argc, argv as *const VALUE, kw_splat)
    } else {
        rb_funcallv_kw(self_val, id_orig_link_to, argc, argv as *const VALUE, kw_splat)
    }
}

unsafe extern "C" fn rubun_av_link_to(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    rubun_av_link_to_core(
        argc,
        argv,
        self_val,
        rb_block_given_p() != 0,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_av_link_to_fast(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    rubun_av_link_to_core(argc, argv, self_val, false, RB_NO_KEYWORDS)
}

/* ── Native Rust ActionView::RecordIdentifier#dom_id ────────────────────── */

const DOM_ID_CACHE_CAP: usize = 256;

#[derive(Clone, Copy)]
#[repr(C)]
struct RubunDomIdCache {
    klass: VALUE,
    epoch: u64,
    param_key: VALUE, /* frozen String e.g. "card" */
    fast_ar: c_int,   /* 1 if standard ActiveRecord subclass with stock to_model */
    direct_id: c_int, /* 1 if to_key/id/_read_attribute are stock -> zero-Array direct PK read */
}

static mut rubun_dom_id_cache: [RubunDomIdCache; DOM_ID_CACHE_CAP] = [RubunDomIdCache {
    klass: 0,
    epoch: 0,
    param_key: QNIL,
    fast_ar: 0,
    direct_id: 0,
}; DOM_ID_CACHE_CAP];

unsafe fn rubun_dom_id_lookup(cls: VALUE) -> *mut RubunDomIdCache {
    let slot =
        (((cls as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (DOM_ID_CACHE_CAP - 1);
    let e = ptr::addr_of_mut!(rubun_dom_id_cache[slot]);
    let ep = rubun_mixin_epoch
        .wrapping_add(rubun_ar_read_epoch)
        .wrapping_add(rubun_rt_guard_epoch);
    if (*e).klass == cls && (*e).epoch == ep {
        return e;
    }

    /* Populate cache only for permanent ActiveRecord::Base subclasses with stock to_model */
    if !nil_p(rubun_cARBase) && rubun_is_permanent_class(cls) {
        if rb_class_inherited_p(cls, rubun_cARBase) == QTRUE
            && inherited_stock_method(cls, id_to_model, b"/active_model/conversion.rb")
        {
            let mn = rb_funcallv(cls, id_model_name, 0, ptr::null());
            let pk = rb_funcallv(mn, id_param_key, 0, ptr::null());
            if rb_type_p(pk, RUBY_T_STRING) {
                if nil_p(rubun_mARRead_erb) {
                    let m_read = crate::patch_rt::rubun_lookup_const_path(
                        c"ActiveRecord::AttributeMethods::Read".as_ptr(),
                    );
                    if rb_type_p(m_read, RUBY_T_MODULE) {
                        rubun_mARRead_erb = m_read;
                    }
                }
                if nil_p(rubun_mARPrimaryKey_erb) {
                    let m_pk = crate::patch_rt::rubun_lookup_const_path(
                        c"ActiveRecord::AttributeMethods::PrimaryKey".as_ptr(),
                    );
                    if rb_type_p(m_pk, RUBY_T_MODULE) {
                        rubun_mARPrimaryKey_erb = m_pk;
                    }
                }
                let read_ok = inherited_stock_method(
                    cls,
                    id__read_attribute_erb,
                    b"/active_record/attribute_methods/read.rb",
                ) || (!nil_p(rubun_mARRead_erb)
                    && rubun_av_resolve_owner(cls, id__read_attribute_erb) == rubun_mARRead_erb);
                let id_ok = inherited_stock_method(
                    cls,
                    id_m_id_erb,
                    b"/active_record/attribute_methods/primary_key.rb",
                ) || (!nil_p(rubun_mARPrimaryKey_erb)
                    && rubun_av_resolve_owner(cls, id_m_id_erb) == rubun_mARPrimaryKey_erb);
                let direct = if read_ok
                    && id_ok
                    && inherited_stock_method(
                        cls,
                        id_to_key,
                        b"/active_record/attribute_methods/primary_key.rb",
                    ) {
                    1
                } else {
                    0
                };
                (*e).klass = cls;
                (*e).epoch = ep;
                (*e).param_key = pk;
                (*e).fast_ar = 1;
                (*e).direct_id = direct;
                rubun_gc_pin_class(cls);
                rubun_gc_pin(pk);
                return e;
            }
        } else {
            // Negative cache for permanent non-AR classes (POROs / Data / Struct)
            (*e).klass = cls;
            (*e).epoch = ep;
            (*e).param_key = QNIL;
            (*e).fast_ar = 0;
            (*e).direct_id = 0;
            rubun_gc_pin_class(cls);
            return e;
        }
    }
    ptr::null_mut()
}

unsafe fn rubun_dom_id_format_fixnum(
    idv: VALUE,
    pk: VALUE,
    pklen: isize,
    ps: VALUE,
    has_prefix: bool,
    pflen: isize,
    non_7bit: bool,
) -> VALUE {
    let mut num = [0u8; 32];
    let n = fix2long(idv);
    let neg = n < 0;
    let mut u: u64 = if neg {
        (-(n + 1)) as u64 + 1
    } else {
        n as u64
    };
    let mut idx = num.len();
    loop {
        idx -= 1;
        num[idx] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    if neg {
        idx -= 1;
        num[idx] = b'-';
    }
    let nlen = (num.len() - idx) as isize;

    let total = (if has_prefix { pflen + 1 } else { 0 }) + pklen + 1 + nlen;
    let out = rubun_erb_utf8_buf_new(total as c_long);
    let mut o = rstring_ptr_mut(out);
    if has_prefix {
        ptr::copy_nonoverlapping(rstring_ptr(ps), o, pflen as usize);
        o = o.offset(pflen);
        *o = b'_';
        o = o.add(1);
    }
    ptr::copy_nonoverlapping(rstring_ptr(pk), o, pklen as usize);
    o = o.offset(pklen);
    *o = b'_';
    o = o.add(1);
    ptr::copy_nonoverlapping(num.as_ptr().add(idx), o, nlen as usize);
    rb_str_set_len(out, total as c_long);
    if non_7bit {
        rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_UNKNOWN);
    }
    out
}

unsafe fn rubun_dom_id_format_new(
    pk: VALUE,
    pklen: isize,
    ps: VALUE,
    has_prefix: bool,
    pflen: isize,
    non_7bit: bool,
) -> VALUE {
    let eff_pflen = if has_prefix { pflen } else { 3 };
    let total = eff_pflen + 1 + pklen;
    let out = rubun_erb_utf8_buf_new(total as c_long);
    let mut o = rstring_ptr_mut(out);
    if has_prefix {
        ptr::copy_nonoverlapping(rstring_ptr(ps), o, pflen as usize);
    } else {
        ptr::copy_nonoverlapping(b"new".as_ptr(), o, 3);
    }
    o = o.offset(eff_pflen);
    *o = b'_';
    o = o.add(1);
    ptr::copy_nonoverlapping(rstring_ptr(pk), o, pklen as usize);
    rb_str_set_len(out, total as c_long);
    if non_7bit {
        rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_UNKNOWN);
    }
    out
}

unsafe extern "C" fn rubun_av_dom_id(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc < 1 || argc > 2 {
        return rb_funcallv(self_val, id_orig_dom_id, argc, argv as *const VALUE);
    }
    let rec = *argv.offset(0);
    let prefix = if argc == 2 { *argv.offset(1) } else { QNIL };
    if !rtest(rec) || special_const_p(rec) || rb_type_p(rec, RUBY_T_CLASS) {
        return rb_funcallv(self_val, id_orig_dom_id, argc, argv as *const VALUE);
    }

    let cls = rbasic_class(rec);
    let ce = rubun_dom_id_lookup(cls);
    if !ce.is_null() && (*ce).fast_ar != 0 {
        let pk = (*ce).param_key;
        let pklen = rstring_len(pk);

        let ps = if rtest(prefix) {
            if symbol_p(prefix) {
                rb_sym2str(prefix)
            } else if exact_str_p(prefix) {
                prefix
            } else {
                rb_obj_as_string(prefix)
            }
        } else {
            QNIL
        };
        let has_prefix = !nil_p(ps);
        let pflen = if has_prefix { rstring_len(ps) } else { 0 };
        let non_7bit = (rb_enc_coderange(pk) != RUBY_ENC_CODERANGE_7BIT)
            || (has_prefix && rb_enc_coderange(ps) != RUBY_ENC_CODERANGE_7BIT);

        /* Wave 26: Zero-Array direct primary-key read (bypasses to_key Array alloc!) */
        if (*ce).direct_id != 0 {
            static mut ivc_dom_pk: RubunIvarCache = RubunIvarCache::new();
            let rec_pk =
                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dom_pk), rec, id_ivar_primary_key_erb);
            if exact_str_p(rec_pk) && rstring_len(rec_pk) > 0 {
                let idv = crate::fast_wave14::ar_read_attr_direct(rec, rec_pk);
                if fixnum_p(idv) {
                    return rubun_dom_id_format_fixnum(idv, pk, pklen, ps, has_prefix, pflen, non_7bit);
                }
                if nil_p(idv) {
                    return rubun_dom_id_format_new(pk, pklen, ps, has_prefix, pflen, non_7bit);
                }
            }
        }

        /* Fallback: Call to_key via fast IC (handles custom to_key / composite PK / string PK) */
        static mut ic_to_key: RubunIC = RubunIC::new();
        let key = rubun_ic_call0(ptr::addr_of_mut!(ic_to_key), rec, id_to_key);

        if rb_type_p(key, RUBY_T_ARRAY) && rarray_len(key) == 1 {
            let idv = *rarray_const_ptr(key).offset(0);
            if fixnum_p(idv) {
                return rubun_dom_id_format_fixnum(idv, pk, pklen, ps, has_prefix, pflen, non_7bit);
            }
            if nil_p(idv) {
                return rubun_dom_id_format_new(pk, pklen, ps, has_prefix, pflen, non_7bit);
            }
        } else if nil_p(key) {
            return rubun_dom_id_format_new(pk, pklen, ps, has_prefix, pflen, non_7bit);
        }
    }
    rb_funcallv(self_val, id_orig_dom_id, argc, argv as *const VALUE)
}

/* ── Native Rust ActionView::Helpers::FormOptionsHelper#options_for_select ─ */

const OPT_SEL_OK_CAP: usize = 32;

#[derive(Clone, Copy)]
struct RubunOptSelOk {
    epoch: u64,
    ok: u8,
}

static mut rubun_opt_sel_ok_cache: [RubunOptSelOk; OPT_SEL_OK_CAP] =
    [RubunOptSelOk { epoch: 0, ok: 0 }; OPT_SEL_OK_CAP];
static mut rubun_opt_sel_klasses: VALUE = QNIL;

unsafe fn rubun_av_options_for_select_ok(view: VALUE) -> bool {
    if nil_p(rubun_mFormOptionsHelper) || nil_p(rubun_cTagBuilder) || special_const_p(view) {
        return false;
    }
    if id_tag_builder_m == 0 {
        id_tag_builder_m = rb_intern(c"tag_builder".as_ptr());
    }
    let cls = rbasic_class(view);
    let ep = rubun_mixin_epoch.wrapping_add(rubun_rt_guard_epoch);
    let slot =
        (((cls as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize & (OPT_SEL_OK_CAP - 1);
    let ce = ptr::addr_of_mut!(rubun_opt_sel_ok_cache[slot]);
    if !nil_p(rubun_opt_sel_klasses)
        && (slot as isize) < rarray_len(rubun_opt_sel_klasses)
        && *rarray_const_ptr(rubun_opt_sel_klasses).add(slot) == cls
        && (*ce).epoch == ep
    {
        return (*ce).ok != 0;
    }
    let ok = inherited_stock_method(
        cls,
        id_option_text_and_value,
        b"/action_view/helpers/form_options_helper.rb",
    ) && inherited_stock_method(
        cls,
        id_option_html_attributes,
        b"/action_view/helpers/form_options_helper.rb",
    ) && inherited_stock_method(
        cls,
        id_option_value_selected_p,
        b"/action_view/helpers/form_options_helper.rb",
    ) && inherited_stock_method(
        cls,
        id_extract_selected_and_disabled,
        b"/action_view/helpers/form_options_helper.rb",
    ) && inherited_stock_method(cls, id_tag_builder_m, b"/action_view/helpers/tag_helper.rb")
        && stock_method(
            rubun_cTagBuilder,
            id_m_option,
            b"/action_view/helpers/tag_helper.rb",
        );

    if rubun_is_permanent_class(cls) {
        if nil_p(rubun_opt_sel_klasses) {
            rubun_opt_sel_klasses = rb_ary_new_capa(OPT_SEL_OK_CAP as c_long);
            rubun_pin_static(ptr::addr_of_mut!(rubun_opt_sel_klasses));
        }
        rb_ary_store(rubun_opt_sel_klasses, slot as c_long, cls);
        (*ce).epoch = ep;
        (*ce).ok = if ok { 1 } else { 0 };
        rubun_gc_pin_class(cls);
    }
    ok
}

#[inline(always)]
unsafe fn rubun_opt_sel_scalar_bytes<'a>(v: VALUE, num_buf: &'a mut [u8; 32]) -> Option<&'a [u8]> {
    if exact_str_p(v) {
        Some(std::slice::from_raw_parts(
            rstring_ptr(v),
            rstring_len(v) as usize,
        ))
    } else if symbol_p(v) {
        let s = rb_sym2str(v);
        Some(std::slice::from_raw_parts(
            rstring_ptr(s),
            rstring_len(s) as usize,
        ))
    } else if fixnum_p(v) {
        let n = fix2long(v);
        let neg = n < 0;
        let mut u: u64 = if neg {
            (-(n + 1)) as u64 + 1
        } else {
            n as u64
        };
        let mut idx = num_buf.len();
        loop {
            idx -= 1;
            num_buf[idx] = b'0' + (u % 10) as u8;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        if neg {
            idx -= 1;
            num_buf[idx] = b'-';
        }
        Some(&num_buf[idx..])
    } else if nil_p(v) {
        Some(b"")
    } else if v == QTRUE {
        Some(b"true")
    } else if v == QFALSE {
        Some(b"false")
    } else {
        None
    }
}

#[inline(always)]
unsafe fn rubun_opt_sel_cat_val(sb: VALUE, v: VALUE) -> bool {
    if exact_str_p(v) {
        rubun_erb_html_escape_into(sb, v) != 0
    } else if symbol_p(v) {
        rubun_erb_html_escape_into(sb, rb_sym2str(v)) != 0
    } else if fixnum_p(v) {
        rubun_erb_cat_fixnum(sb, fix2long(v) as c_long);
        true
    } else if nil_p(v) {
        true
    } else if v == QTRUE {
        rubun_erb_cat_lit(sb, c"true".as_ptr(), 4, 1);
        true
    } else if v == QFALSE {
        rubun_erb_cat_lit(sb, c"false".as_ptr(), 5, 1);
        true
    } else {
        false
    }
}

#[inline(always)]
unsafe fn rubun_opt_sel_cat_text(sb: VALUE, v: VALUE) -> bool {
    if exact_str_p(v) {
        rubun_erb_html_escape_into(sb, v) != 0
    } else if !special_const_p(v) && rbasic_class(v) == rubun_cSafeBuffer {
        if rubun_erb_is_html_safe(v) {
            rubun_erb_cat_str_raw(sb, v) != 0
        } else {
            rubun_erb_html_escape_into(sb, v) != 0
        }
    } else if symbol_p(v) {
        rubun_erb_html_escape_into(sb, rb_sym2str(v)) != 0
    } else if fixnum_p(v) {
        rubun_erb_cat_fixnum(sb, fix2long(v) as c_long);
        true
    } else if nil_p(v) {
        true
    } else if v == QTRUE {
        rubun_erb_cat_lit(sb, c"true".as_ptr(), 4, 1);
        true
    } else if v == QFALSE {
        rubun_erb_cat_lit(sb, c"false".as_ptr(), 5, 1);
        true
    } else {
        false
    }
}

unsafe extern "C" fn rubun_av_options_for_select(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc < 1 || argc > 2 {
        return rb_funcallv(self_val, id_orig_options_for_select, argc, argv as *const VALUE);
    }
    let container = *argv.offset(0);
    let selected = if argc == 2 { *argv.offset(1) } else { QNIL };

    /* Exact match for `return container if String === container` (including SafeBuffer) */
    if rb_type_p(container, RUBY_T_STRING) {
        return container;
    }

    if exact_ary_p(container) && !nil_p(rubun_cSafeBuffer) && rubun_av_options_for_select_ok(self_val)
    {
        /* Parse `selected` into up to 32 normalized byte slices stored in stack buf */
        const MAX_SEL: usize = 32;
        let mut sel_buf = [0u8; 1024];
        let mut sel_pos: usize = 0;
        let mut sel_offs = [0usize; MAX_SEL];
        let mut sel_lens = [0usize; MAX_SEL];
        let mut sel_cnt: usize = 0;
        let mut sel_ok = true;

        if nil_p(selected) {
            /* Array.wrap(nil) => [] -> nothing selected */
        } else if exact_ary_p(selected) {
            let slen = rarray_len(selected) as usize;
            if slen > MAX_SEL {
                sel_ok = false;
            } else {
                let mut nb = [0u8; 32];
                for si in 0..slen {
                    let sv = rarray_aref(selected, si as isize);
                    if rb_type_p(sv, RUBY_T_HASH) {
                        sel_ok = false;
                        break;
                    }
                    if let Some(bytes) = rubun_opt_sel_scalar_bytes(sv, &mut nb) {
                        if sel_pos + bytes.len() > sel_buf.len() {
                            sel_ok = false;
                            break;
                        }
                        sel_buf[sel_pos..sel_pos + bytes.len()].copy_from_slice(bytes);
                        sel_offs[sel_cnt] = sel_pos;
                        sel_lens[sel_cnt] = bytes.len();
                        sel_pos += bytes.len();
                        sel_cnt += 1;
                    } else {
                        sel_ok = false;
                        break;
                    }
                }
            }
        } else {
            let mut nb = [0u8; 32];
            if let Some(bytes) = rubun_opt_sel_scalar_bytes(selected, &mut nb) {
                if bytes.len() <= sel_buf.len() {
                    sel_buf[0..bytes.len()].copy_from_slice(bytes);
                    sel_offs[0] = 0;
                    sel_lens[0] = bytes.len();
                    sel_cnt = 1;
                } else {
                    sel_ok = false;
                }
            } else {
                sel_ok = false;
            }
        }

        if sel_ok {
            let n = rarray_len(container) as usize;
            rubun_erb_init_enc_indices();
            let cap = if n == 0 { 0 } else { (n as c_long * 48).max(64) };
            let sb = rb_obj_alloc(rubun_cSafeBuffer);
            if cap > 0 {
                rb_str_modify_expand(sb, cap);
            }
            rb_enc_associate_index(sb, rubun_utf8_idx);
            rb_enc_coderange_set(sb, RUBY_ENC_CODERANGE_7BIT);

            let mut ok = true;
            let mut vnb = [0u8; 32];
            for i in 0..n {
                let elem = rarray_aref(container, i as isize);
                let (text, val) = if exact_ary_p(elem) {
                    if rarray_len(elem) != 2 {
                        ok = false;
                        break;
                    }
                    let e0 = rarray_aref(elem, 0);
                    let e1 = rarray_aref(elem, 1);
                    if rb_type_p(e0, RUBY_T_HASH) || rb_type_p(e1, RUBY_T_HASH) {
                        ok = false;
                        break;
                    }
                    (e0, e1)
                } else if exact_str_p(elem)
                    || fixnum_p(elem)
                    || symbol_p(elem)
                    || nil_p(elem)
                    || elem == QTRUE
                    || elem == QFALSE
                {
                    (elem, elem)
                } else {
                    ok = false;
                    break;
                };

                let val_bytes = match rubun_opt_sel_scalar_bytes(val, &mut vnb) {
                    Some(b) => b,
                    None => {
                        ok = false;
                        break;
                    }
                };

                let mut is_sel = false;
                for si in 0..sel_cnt {
                    let sb_slice = &sel_buf[sel_offs[si]..sel_offs[si] + sel_lens[si]];
                    if sb_slice == val_bytes {
                        is_sel = true;
                        break;
                    }
                }

                if i > 0 {
                    rubun_erb_cat_lit(sb, c"\n".as_ptr(), 1, 1);
                }
                if is_sel {
                    rubun_erb_cat_lit(
                        sb,
                        c"<option selected=\"selected\" value=\"".as_ptr(),
                        35,
                        1,
                    );
                } else {
                    rubun_erb_cat_lit(sb, c"<option value=\"".as_ptr(), 15, 1);
                }
                if !rubun_opt_sel_cat_val(sb, val) {
                    ok = false;
                    break;
                }
                rubun_erb_cat_lit(sb, c"\">".as_ptr(), 2, 1);
                if !rubun_opt_sel_cat_text(sb, text) {
                    ok = false;
                    break;
                }
                rubun_erb_cat_lit(sb, c"</option>".as_ptr(), 9, 1);
            }
            if ok {
                return sb;
            }
        }
    }

    rb_funcallv(self_val, id_orig_options_for_select, argc, argv as *const VALUE)
}

/* ── Section 4: Native Rust Route URL Helpers & 256-Byte LUT URI Escaping ─ */

/* RFC 3986 UNRESERVED + SUB_DELIMS + ":@" */
static mut rubun_uri_seg_safe: [u8; 256] = [0; 256];
static mut rubun_uri_path_safe: [u8; 256] = [0; 256];
static mut rubun_uri_frag_safe: [u8; 256] = [0; 256];
const RUBUN_HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

unsafe fn rubun_init_uri_luts() {
    rubun_uri_seg_safe = [0; 256];
    rubun_uri_path_safe = [0; 256];
    rubun_uri_frag_safe = [0; 256];
    for c in b'a'..=b'z' {
        rubun_uri_seg_safe[c as usize] = 1;
    }
    for c in b'A'..=b'Z' {
        rubun_uri_seg_safe[c as usize] = 1;
    }
    for c in b'0'..=b'9' {
        rubun_uri_seg_safe[c as usize] = 1;
    }
    for &c in b"-._~!$&'()*+,;=:@" {
        rubun_uri_seg_safe[c as usize] = 1;
    }
    rubun_uri_path_safe = rubun_uri_seg_safe;
    rubun_uri_path_safe[b'/' as usize] = 1;
    rubun_uri_frag_safe = rubun_uri_path_safe;
    rubun_uri_frag_safe[b'?' as usize] = 1;
}

unsafe fn rubun_cat_uri_escaped_str(dst: VALUE, src: VALUE, lut: *const u8) {
    let mut p = rstring_ptr(src);
    let len = rstring_len(src);
    /* Fast scan: 99.9% of segments/slugs/IDs need ZERO percent-encoding! */
    let mut i: isize = 0;
    while i < len && *lut.add(*p.offset(i) as usize) != 0 {
        i += 1;
    }
    if i == len {
        rubun_erb_cat_lit(dst, p as *const c_char, len as c_long, 1);
        return;
    }
    let old_len = rstring_len(dst);
    let old_cr = rb_enc_coderange(dst);
    rubun_erb_ensure_cap(dst, old_len, len * 3);
    p = rstring_ptr(src); /* re-fetch after modify_expand */
    let base = rstring_ptr_mut(dst);
    let mut out = base.offset(old_len);
    if i > 0 {
        ptr::copy_nonoverlapping(p, out, i as usize);
        out = out.offset(i);
    }
    while i < len {
        let c = *p.offset(i);
        if *lut.add(c as usize) != 0 {
            *out = c;
            out = out.add(1);
        } else {
            *out = b'%';
            *out.add(1) = RUBUN_HEX_UPPER[(c >> 4) as usize];
            *out.add(2) = RUBUN_HEX_UPPER[(c & 0x0f) as usize];
            out = out.add(3);
        }
        i += 1;
    }
    rb_str_set_len(dst, out.offset_from(base) as c_long);
    if old_cr == RUBY_ENC_CODERANGE_7BIT || old_cr == RUBY_ENC_CODERANGE_VALID {
        rb_enc_coderange_set(dst, old_cr);
    }
}

unsafe fn rubun_uri_escape_lut(str_val: VALUE, lut: *const u8) -> VALUE {
    let s = if rb_type_p(str_val, RUBY_T_STRING) {
        str_val
    } else {
        rb_obj_as_string(str_val)
    };
    let p = rstring_ptr(s);
    let len = rstring_len(s);
    let mut i: isize = 0;
    while i < len && *lut.add(*p.offset(i) as usize) != 0 {
        i += 1;
    }
    if i == len {
        return rb_usascii_str_new(p as *const c_char, len as c_long);
    }
    let out = rubun_erb_usascii_buf_new((len + 16) as c_long);
    rubun_cat_uri_escaped_str(out, s, lut);
    out
}

unsafe extern "C" fn rubun_utils_escape_segment(_self: VALUE, seg: VALUE) -> VALUE {
    rubun_uri_escape_lut(seg, ptr::addr_of!(rubun_uri_seg_safe) as *const u8)
}

unsafe extern "C" fn rubun_utils_escape_path(_self: VALUE, path: VALUE) -> VALUE {
    rubun_uri_escape_lut(path, ptr::addr_of!(rubun_uri_path_safe) as *const u8)
}

unsafe extern "C" fn rubun_utils_escape_fragment(_self: VALUE, frag: VALUE) -> VALUE {
    rubun_uri_escape_lut(frag, ptr::addr_of!(rubun_uri_frag_safe) as *const u8)
}

/* Pre-flattened Route Plan Cache for OptimizedUrlHelper#call & base UrlHelper#call */
const ROUTE_PLAN_CAP: usize = 4096;
const ROUTE_PLAN_MAX_SEGS: usize = 8;

const REQ_KIND_NONE: u8 = 0;
const REQ_KIND_DIGITS: u8 = 1;     /* \d+ (or [0-9]+) */
const REQ_KIND_DNS_SLUG: u8 = 2;   /* [a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])? */
const REQ_KIND_SLUG_US: u8 = 3;    /* [a-z0-9_-]+ */
const REQ_KIND_SLUG_DASH: u8 = 4;  /* [a-z0-9-]+ */
const REQ_KIND_NO_SLASH: u8 = 5;   /* [^/]+ */
const REQ_KIND_REGEXP: u8 = 6;     /* fallback Regexp in dense rubun_route_plan_rx_pool */

struct RubunRoutePlan {
    helper_obj: VALUE,
    eligible: c_int, /* 1 = fast-path eligible, -1 = ineligible */
    has_reqs: c_int, /* 1 if any segment has a constraint check */
    n_args: c_int,   /* required_parts.size */
    n_segs: c_int,   /* literal segments count (n_args + 1) */
    segs: [Vec<u8>; ROUTE_PLAN_MAX_SEGS],
    arg_map: [c_int; ROUTE_PLAN_MAX_SEGS], /* maps segment i -> required_parts index */
    req_syms: [VALUE; ROUTE_PLAN_MAX_SEGS], /* static Symbol for segment i (e.g. :slug, :id) */
    req_kind: [u8; ROUTE_PLAN_MAX_SEGS],
    req_rx_idx: [u16; ROUTE_PLAN_MAX_SEGS],
    static_len: c_long,
}

impl RubunRoutePlan {
    fn new_ineligible(helper_obj: VALUE) -> Self {
        Self {
            helper_obj,
            eligible: -1,
            has_reqs: 0,
            n_args: 0,
            n_segs: 0,
            segs: std::array::from_fn(|_| Vec::new()),
            arg_map: [0; ROUTE_PLAN_MAX_SEGS],
            req_syms: [QNIL; ROUTE_PLAN_MAX_SEGS],
            req_kind: [REQ_KIND_NONE; ROUTE_PLAN_MAX_SEGS],
            req_rx_idx: [0; ROUTE_PLAN_MAX_SEGS],
            static_len: 0,
        }
    }
}

static mut rubun_route_plans: Option<Box<[Option<std::sync::Arc<RubunRoutePlan>>]>> = None;
static mut rubun_route_plan_helpers: VALUE = QNIL;
static mut rubun_route_plan_rx_pool: VALUE = QNIL;

unsafe fn classify_route_req_rx(rx: VALUE) -> u8 {
    if nil_p(rx) || !rb_type_p(rx, RUBY_T_REGEXP) {
        return REQ_KIND_NONE;
    }
    let src = rb_funcallv(rx, id_m_source_rx, 0, ptr::null());
    if !exact_str_p(src) {
        return REQ_KIND_REGEXP;
    }
    let b = std::slice::from_raw_parts(rstring_ptr(src), rstring_len(src) as usize);
    /* Journey wraps requirements in /\A(?-mix:<pat>)\Z/ or /\A<pat>\Z/ */
    let inner = if b.starts_with(b"\\A(?-mix:") && b.ends_with(b")\\Z") && b.len() > 12 {
        &b[9..b.len() - 3]
    } else if b.starts_with(b"\\A") && (b.ends_with(b"\\Z") || b.ends_with(b"\\z")) && b.len() > 4 {
        &b[2..b.len() - 2]
    } else {
        return REQ_KIND_REGEXP;
    };
    match inner {
        b"\\d+" | b"[0-9]+" => REQ_KIND_DIGITS,
        b"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?" => REQ_KIND_DNS_SLUG,
        b"[a-z0-9_-]+" | b"[a-z0-9\\-_]+" => REQ_KIND_SLUG_US,
        b"[a-z0-9-]+" | b"[a-z0-9\\-]+" => REQ_KIND_SLUG_DASH,
        b"[^/]+" => REQ_KIND_NO_SLASH,
        _ => REQ_KIND_REGEXP,
    }
}

#[inline]
unsafe fn route_req_matches(kind: u8, rx_idx: u16, pv: VALUE) -> bool {
    match kind {
        REQ_KIND_NONE => true,
        REQ_KIND_DIGITS => {
            if fixnum_p(pv) {
                return fix2long(pv) >= 0;
            }
            if exact_str_p(pv) {
                let len = rstring_len(pv) as usize;
                if len == 0 {
                    return false;
                }
                let bs = std::slice::from_raw_parts(rstring_ptr(pv), len);
                return bs.iter().all(|&c| c >= b'0' && c <= b'9');
            }
            false
        }
        REQ_KIND_DNS_SLUG => {
            if fixnum_p(pv) {
                return fix2long(pv) >= 0;
            }
            if exact_str_p(pv) {
                let len = rstring_len(pv) as usize;
                if len == 0 || len > 63 {
                    return false;
                }
                let bs = std::slice::from_raw_parts(rstring_ptr(pv), len);
                let is_alnum = |c: u8| (c >= b'a' && c <= b'z') || (c >= b'0' && c <= b'9');
                if !is_alnum(bs[0]) || !is_alnum(bs[len - 1]) {
                    return false;
                }
                return bs.iter().all(|&c| is_alnum(c) || c == b'-');
            }
            false
        }
        REQ_KIND_SLUG_US => {
            if fixnum_p(pv) {
                return fix2long(pv) >= 0;
            }
            if exact_str_p(pv) {
                let len = rstring_len(pv) as usize;
                if len == 0 {
                    return false;
                }
                let bs = std::slice::from_raw_parts(rstring_ptr(pv), len);
                return bs
                    .iter()
                    .all(|&c| (c >= b'a' && c <= b'z') || (c >= b'0' && c <= b'9') || c == b'_' || c == b'-');
            }
            false
        }
        REQ_KIND_SLUG_DASH => {
            if fixnum_p(pv) {
                return fix2long(pv) >= 0;
            }
            if exact_str_p(pv) {
                let len = rstring_len(pv) as usize;
                if len == 0 {
                    return false;
                }
                let bs = std::slice::from_raw_parts(rstring_ptr(pv), len);
                return bs
                    .iter()
                    .all(|&c| (c >= b'a' && c <= b'z') || (c >= b'0' && c <= b'9') || c == b'-');
            }
            false
        }
        REQ_KIND_NO_SLASH => {
            if fixnum_p(pv) {
                return true;
            }
            if exact_str_p(pv) {
                let len = rstring_len(pv) as usize;
                if len == 0 {
                    return false;
                }
                let bs = std::slice::from_raw_parts(rstring_ptr(pv), len);
                return !bs.contains(&b'/') && !bs.contains(&b'\n');
            }
            false
        }
        REQ_KIND_REGEXP => {
            if nil_p(rubun_route_plan_rx_pool)
                || (rx_idx as isize) >= rarray_len(rubun_route_plan_rx_pool)
            {
                return false;
            }
            let rx = rarray_aref(rubun_route_plan_rx_pool, rx_idx as isize);
            let pstr = if fixnum_p(pv) {
                let mut nb = [0u8; 32];
                let n = fix2long(pv);
                let neg = n < 0;
                let mut u: u64 = if neg {
                    (-(n + 1)) as u64 + 1
                } else {
                    n as u64
                };
                let mut idx = nb.len();
                loop {
                    idx -= 1;
                    nb[idx] = b'0' + (u % 10) as u8;
                    u /= 10;
                    if u == 0 {
                        break;
                    }
                }
                if neg {
                    idx -= 1;
                    nb[idx] = b'-';
                }
                rb_usascii_str_new(
                    nb.as_ptr().add(idx) as *const c_char,
                    (nb.len() - idx) as c_long,
                )
            } else {
                pv
            };
            rtest(rb_funcallv(rx, id_match_p, 1, &pstr))
        }
        _ => false,
    }
}

unsafe fn store_route_plan_slot(slot: usize, helper: VALUE, plan: RubunRoutePlan) -> std::sync::Arc<RubunRoutePlan> {
    let arc = std::sync::Arc::new(plan);
    if nil_p(rubun_route_plan_helpers) {
        rubun_route_plan_helpers = rb_ary_new_capa(ROUTE_PLAN_CAP as c_long);
        rubun_pin_static(ptr::addr_of_mut!(rubun_route_plan_helpers));
    }
    let table = rubun_route_plans.get_or_insert_with(|| vec![None; ROUTE_PLAN_CAP].into_boxed_slice());
    rb_ary_store(rubun_route_plan_helpers, slot as c_long, helper);
    table[slot] = Some(std::sync::Arc::clone(&arc));
    arc
}

unsafe fn rubun_route_plan_for(helper: VALUE) -> std::sync::Arc<RubunRoutePlan> {
    let slot = (((helper as u64) >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize
        & (ROUTE_PLAN_CAP - 1);
    if !nil_p(rubun_route_plan_helpers)
        && (slot as isize) < rarray_len(rubun_route_plan_helpers)
        && *rarray_const_ptr(rubun_route_plan_helpers).add(slot) == helper
    {
        if let Some(table) = rubun_route_plans.as_ref() {
            if let Some(ref arc) = table[slot] {
                if arc.helper_obj == helper && arc.eligible != 0 {
                    return std::sync::Arc::clone(arc);
                }
            }
        }
    }

    // Build plan completely in a local struct before publishing into rubun_route_plans[slot]
    // so concurrent Puma threads never observe half-initialized or freed segment buffers!
    let mut plan = RubunRoutePlan::new_ineligible(helper);

    let route = rb_attr_get(helper, id_ivar_route);
    let opts = rb_attr_get(helper, id_ivar_options);
    if nil_p(route) {
        return store_route_plan_slot(slot, helper, plan);
    }

    /* Support both OptimizedUrlHelper (@required_parts/@arg_size) and base UrlHelper (route.required_parts) */
    let mut req_parts = rb_attr_get(helper, id_ivar_required_parts);
    if nil_p(req_parts) {
        req_parts = rb_funcallv(route, id_required_parts, 0, ptr::null());
    }
    if !rb_type_p(req_parts, RUBY_T_ARRAY) {
        return store_route_plan_slot(slot, helper, plan);
    }
    let n_args = rarray_len(req_parts) as c_int;
    let arg_sz_v = rb_attr_get(helper, id_ivar_arg_size);
    if !nil_p(arg_sz_v) && (!fixnum_p(arg_sz_v) || fix2long(arg_sz_v) != n_args as c_long) {
        return store_route_plan_slot(slot, helper, plan);
    }
    if n_args < 0 || (n_args as usize) >= ROUTE_PLAN_MAX_SEGS {
        return store_route_plan_slot(slot, helper, plan);
    }

    /* Verify @segment_keys matches required_parts in exact positional order (ignoring :format) */
    let seg_keys = rb_attr_get(helper, id_ivar_segment_keys);
    if rb_type_p(seg_keys, RUBY_T_ARRAY) {
        let sk_len = rarray_len(seg_keys);
        let mut r_idx: isize = 0;
        for si in 0..sk_len {
            let sk = *rarray_const_ptr(seg_keys).offset(si);
            if sk == sym_format {
                continue;
            }
            if r_idx >= n_args as isize || *rarray_const_ptr(req_parts).offset(r_idx) != sk {
                return store_route_plan_slot(slot, helper, plan);
            }
            r_idx += 1;
        }
        if r_idx != n_args as isize {
            return store_route_plan_slot(slot, helper, plan);
        }
    }

    /* Ensure route defaults (@options) have none of the special URL keys */
    if rb_type_p(opts, RUBY_T_HASH) {
        if !nil_p(rb_hash_lookup2(opts, sym_trailing_slash, QNIL))
            || !nil_p(rb_hash_lookup2(opts, sym_original_script_name, QNIL))
            || !nil_p(rb_hash_lookup2(opts, sym_script_name, QNIL))
            || !nil_p(rb_hash_lookup2(opts, sym_params, QNIL))
            || !nil_p(rb_hash_lookup2(opts, sym_anchor, QNIL))
            || !nil_p(rb_hash_lookup2(opts, sym_format, QNIL))
        {
            return store_route_plan_slot(slot, helper, plan);
        }
    }

    /* Ensure route.@defaults does not collide with required_parts */
    let rdefaults = rb_attr_get(route, id_ivar_defaults);
    if exact_hash_p(rdefaults) && !rhash_empty_p(rdefaults) {
        for k in 0..(n_args as isize) {
            let rp = *rarray_const_ptr(req_parts).offset(k);
            if rb_hash_lookup2(rdefaults, rp, QUNDEF) != QUNDEF {
                return store_route_plan_slot(slot, helper, plan);
            }
        }
    }

    /* Inspect route.path.requirements: classify common patterns in pure C, store exotic Regexps densely! */
    let mut tests_hash = QNIL;
    let mut has_reqs: c_int = 0;
    let rpath = rb_attr_get(route, id_ivar_path);
    if nil_p(rpath) {
        return store_route_plan_slot(slot, helper, plan);
    }
    let reqs_raw = rb_attr_get(rpath, id_ivar_requirements);
    if exact_hash_p(reqs_raw) && !rhash_empty_p(reqs_raw) {
        let n_reqs = rhash_size(reqs_raw);
        let tests = rb_funcallv(rpath, id_reqs_missing_keys_check, 0, ptr::null());
        if !exact_hash_p(tests) || rhash_size(tests) != n_reqs {
            return store_route_plan_slot(slot, helper, plan);
        }
        let mut matched_reqs: usize = 0;
        for k in 0..(n_args as isize) {
            let rp = *rarray_const_ptr(req_parts).offset(k);
            let rx = rb_hash_lookup2(tests, rp, QUNDEF);
            if rx != QUNDEF {
                if !rb_type_p(rx, RUBY_T_REGEXP) {
                    return store_route_plan_slot(slot, helper, plan);
                }
                matched_reqs += 1;
            }
        }
        if matched_reqs != n_reqs {
            return store_route_plan_slot(slot, helper, plan);
        }
        tests_hash = tests;
        has_reqs = 1;
    }

    let pf = rb_attr_get(route, id_ivar_path_formatter);
    if nil_p(pf) {
        return store_route_plan_slot(slot, helper, plan);
    }
    let parts = rb_attr_get(pf, id_ivar_parts);
    if !rb_type_p(parts, RUBY_T_ARRAY) {
        return store_route_plan_slot(slot, helper, plan);
    }

    /* Flatten static strings between Parameter slots; allow trailing optional (.:format) */
    let mut cur_buf = [0u8; 512];
    let mut cur_len: usize = 0;
    let mut seg_i: usize = 0;
    let mut seg_rxs = [QNIL; ROUTE_PLAN_MAX_SEGS];
    let mut seg_syms = [QNIL; ROUTE_PLAN_MAX_SEGS];
    let nparts = rarray_len(parts);
    for i in 0..nparts {
        let item = *rarray_const_ptr(parts).offset(i);
        if rb_type_p(item, RUBY_T_STRING) {
            let ilen = rstring_len(item) as usize;
            if cur_len + ilen >= cur_buf.len() {
                return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
            }
            ptr::copy_nonoverlapping(rstring_ptr(item), cur_buf.as_mut_ptr().add(cur_len), ilen);
            cur_len += ilen;
        } else if !nil_p(rubun_cJourneyParam) && rtest(rb_obj_is_kind_of(item, rubun_cJourneyParam))
        {
            if !nil_p(rubun_journey_escape_segment)
                && rstruct_get(item, 1) != rubun_journey_escape_segment
            {
                return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
            }
            let pname = rstruct_get(item, 0);
            if !static_sym_p(pname) {
                return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
            }
            let mut matched: c_int = -1;
            let req_len = rarray_len(req_parts);
            for k in 0..(n_args as isize) {
                if k < req_len && *rarray_const_ptr(req_parts).offset(k) == pname {
                    matched = k as c_int;
                    break;
                }
            }
            if matched < 0 || (seg_i as c_int) >= n_args {
                return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
            }
            seg_syms[seg_i] = pname;
            if has_reqs != 0 {
                seg_rxs[seg_i] = rb_hash_lookup2(tests_hash, pname, QNIL);
            }
            plan.segs[seg_i] = cur_buf[..cur_len].to_vec();
            plan.static_len += cur_len as c_long;
            plan.arg_map[seg_i] = matched;
            seg_i += 1;
            cur_len = 0;
        } else if !nil_p(rubun_cJourneyFmt) && rtest(rb_obj_is_kind_of(item, rubun_cJourneyFmt)) {
            let cparts = rb_attr_get(item, id_ivar_parts);
            if !rb_type_p(cparts, RUBY_T_ARRAY) || rarray_len(cparts) != 2 {
                return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
            }
            let cp1 = *rarray_const_ptr(cparts).offset(1);
            if nil_p(rubun_cJourneyParam) || !rtest(rb_obj_is_kind_of(cp1, rubun_cJourneyParam)) {
                return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
            }
            if rstruct_get(cp1, 0) != sym_format {
                return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
            }
        } else {
            return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
        }
    }
    if (seg_i as c_int) != n_args {
        return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
    }
    plan.segs[seg_i] = cur_buf[..cur_len].to_vec();
    plan.static_len += cur_len as c_long;
    plan.n_args = n_args;
    plan.n_segs = (seg_i + 1) as c_int;
    plan.has_reqs = has_reqs;
    for si in 0..(n_args as usize) {
        plan.req_syms[si] = seg_syms[si];
        if has_reqs != 0 && !nil_p(seg_rxs[si]) {
            let kind = classify_route_req_rx(seg_rxs[si]);
            plan.req_kind[si] = kind;
            if kind == REQ_KIND_REGEXP {
                if nil_p(rubun_route_plan_rx_pool) {
                    rubun_route_plan_rx_pool = rb_ary_new_capa(16);
                    rubun_pin_static(ptr::addr_of_mut!(rubun_route_plan_rx_pool));
                }
                let pool_len = rarray_len(rubun_route_plan_rx_pool) as usize;
                let mut found_idx: Option<usize> = None;
                for pi in 0..pool_len {
                    if rarray_aref(rubun_route_plan_rx_pool, pi as isize) == seg_rxs[si] {
                        found_idx = Some(pi);
                        break;
                    }
                }
                let idx = match found_idx {
                    Some(pi) => pi,
                    None => {
                        if pool_len >= 4096 {
                            return store_route_plan_slot(slot, helper, RubunRoutePlan::new_ineligible(helper));
                        }
                        rb_ary_push(rubun_route_plan_rx_pool, seg_rxs[si]);
                        pool_len
                    }
                };
                plan.req_rx_idx[si] = idx as u16;
            }
        }
    }
    plan.eligible = 1;
    store_route_plan_slot(slot, helper, plan)
}

/* Wave 26: Per-(view/controller/request) cache eliminating ActionController::UrlFor#url_options
 * Hash.dup + freeze + optimize_routes_generation? + _routes dispatch on every link! */
const URL_CTX_CACHE_CAP: usize = 32;

#[derive(Clone, Copy)]
struct RubunUrlCtxEntry {
    t_cls: VALUE,
    ctrl_cls: VALUE,
    req_cls: VALUE,
    epoch: u64,
    ok: c_int,
    is_view: u8,
}

static mut rubun_url_ctx_cache: [RubunUrlCtxEntry; URL_CTX_CACHE_CAP] = [RubunUrlCtxEntry {
    t_cls: 0,
    ctrl_cls: 0,
    req_cls: 0,
    epoch: 0,
    ok: 0,
    is_view: 0,
}; URL_CTX_CACHE_CAP];
static mut rubun_url_ctx_objs: VALUE = QNIL;

#[inline]
unsafe fn url_ctx_can_skip_url_options(t: VALUE) -> bool {
    if special_const_p(t) {
        return false;
    }
    let t_cls = rbasic_class(t);
    let is_view = !nil_p(rubun_cActionViewBase)
        && rb_class_inherited_p(t_cls, rubun_cActionViewBase) == QTRUE;

    static mut ivc_t_ctrl: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ctrl_req: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_t_routes: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ctrl_routes: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ctrl_uo: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_req_env: RubunIvarCache = RubunIvarCache::new();

    let ctrl = if is_view {
        let c = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_t_ctrl), t, id_ivar__controller);
        if special_const_p(c) {
            return false;
        }
        c
    } else {
        t
    };
    let ctrl_cls = rbasic_class(ctrl);
    let req = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ctrl_req), ctrl, id_ivar__request);
    if special_const_p(req) {
        return false;
    }
    let req_cls = rbasic_class(req);

    let ep = rubun_mixin_epoch.wrapping_add(rubun_rt_guard_epoch);
    let hash = ((t_cls as u64) >> 4)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ ((ctrl_cls as u64) >> 4).wrapping_mul(0x517c_c1b7_2722_0a95)
        ^ ((req_cls as u64) >> 4);
    let slot = (hash as usize) & (URL_CTX_CACHE_CAP - 1);
    let ce = ptr::addr_of_mut!(rubun_url_ctx_cache[slot]);

    if (*ce).t_cls != t_cls
        || (*ce).ctrl_cls != ctrl_cls
        || (*ce).req_cls != req_cls
        || (*ce).epoch != ep
    {
        let mut ok: c_int = -1;
        let mut t_rset = QNIL;
        let mut ctrl_def_uo = QNIL;

        if rubun_is_permanent_class(t_cls)
            && rubun_is_permanent_class(ctrl_cls)
            && rubun_is_permanent_class(req_cls)
        {
            let view_ok = if is_view {
                inherited_stock_method(t_cls, id_url_options, b"/action_view/routing_url_for.rb")
                    && inherited_stock_method(
                        t_cls,
                        id_optimize_routes_p,
                        b"/action_view/routing_url_for.rb",
                    )
                    && inherited_stock_method(
                        t_cls,
                        id__routes,
                        b"/action_dispatch/routing/route_set.rb",
                    )
                    && !nil_p(rubun_mControllerHelper)
                    && rubun_av_resolve_owner(t_cls, id_m_controller) == rubun_mControllerHelper
            } else {
                true
            };
            let ctrl_ok = view_ok
                && inherited_stock_method(
                    ctrl_cls,
                    id_url_options,
                    b"/action_controller/metal/url_for.rb",
                )
                && inherited_stock_method(
                    ctrl_cls,
                    id_optimize_routes_p,
                    b"/action_dispatch/routing/url_for.rb",
                )
                && inherited_stock_method(
                    ctrl_cls,
                    id__routes,
                    b"/action_dispatch/routing/route_set.rb",
                )
                && (inherited_stock_method(
                    ctrl_cls,
                    id_default_url_options,
                    b"/action_dispatch/routing/url_for.rb",
                ) || inherited_stock_method(
                    ctrl_cls,
                    id_default_url_options,
                    b"/active_support/core_ext/class/attribute.rb",
                ));
            let req_ok = ctrl_ok
                && inherited_stock_method(
                    req_cls,
                    id_m_routes,
                    b"/action_dispatch/http/request.rb",
                )
                && inherited_stock_method(
                    req_cls,
                    id_m_original_script_name,
                    b"/action_dispatch/http/request.rb",
                )
                && inherited_stock_method(
                    req_cls,
                    id_m_engine_script_name,
                    b"/action_dispatch/http/request.rb",
                )
                && inherited_stock_method(req_cls, id_m_script_name, b"/rack/request.rb");

            if req_ok
                && rb_method_boundp(rb_singleton_class(t_cls), id__routes, 0) != 0
                && rb_method_boundp(rb_singleton_class(ctrl_cls), id__routes, 0) != 0
                && rb_method_boundp(rb_singleton_class(ctrl_cls), id_default_url_options, 0) != 0
            {
                let tr = rb_funcallv(t_cls, id__routes, 0, ptr::null());
                let cr = if is_view {
                    rb_funcallv(ctrl_cls, id__routes, 0, ptr::null())
                } else {
                    tr
                };
                let cduo = rb_funcallv(ctrl_cls, id_default_url_options, 0, ptr::null());
                let tr_cls = if special_const_p(tr) {
                    QNIL
                } else {
                    rbasic_class(tr)
                };
                let rset_plain = (!nil_p(rubun_cRouteSet) && tr_cls == rubun_cRouteSet)
                    || (!nil_p(rubun_cLazyRouteSet) && tr_cls == rubun_cLazyRouteSet);
                if tr == cr && rset_plain && exact_hash_p(cduo) {
                    t_rset = tr;
                    ctrl_def_uo = cduo;
                    ok = 1;
                }
            }
            if nil_p(rubun_url_ctx_objs) {
                rubun_url_ctx_objs = rb_ary_new_capa((URL_CTX_CACHE_CAP * 2) as c_long);
                rubun_pin_static(ptr::addr_of_mut!(rubun_url_ctx_objs));
            }
            rb_ary_store(rubun_url_ctx_objs, (slot * 2) as c_long, t_rset);
            rb_ary_store(rubun_url_ctx_objs, (slot * 2 + 1) as c_long, ctrl_def_uo);
            rubun_gc_pin_class(t_cls);
            rubun_gc_pin_class(ctrl_cls);
            rubun_gc_pin_class(req_cls);
            (*ce).t_cls = t_cls;
            (*ce).ctrl_cls = ctrl_cls;
            (*ce).req_cls = req_cls;
            (*ce).epoch = ep;
            (*ce).ok = ok;
            (*ce).is_view = if is_view { 1 } else { 0 };
        } else {
            return false;
        }
    }

    if (*ce).ok != 1 {
        return false;
    }

    /* Fast per-call dynamic invariant checks (zero Ruby calls, zero allocations!) */
    if !nil_p(rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_t_routes),
        t,
        id_ivar__routes,
    )) {
        return false;
    }
    if (*ce).is_view != 0
        && !nil_p(rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_ctrl_routes),
            ctrl,
            id_ivar__routes,
        ))
    {
        return false;
    }

    let rset = rarray_aref(rubun_url_ctx_objs, (slot * 2) as isize);
    let ctrl_def_uo = rarray_aref(rubun_url_ctx_objs, (slot * 2 + 1) as isize);
    if !exact_hash_p(ctrl_def_uo) || !rhash_empty_p(ctrl_def_uo) {
        return false;
    }

    let rset_def_uo = rb_attr_get(rset, id_ivar_default_url_options);
    if !nil_p(rset_def_uo) && (!exact_hash_p(rset_def_uo) || !rhash_empty_p(rset_def_uo)) {
        return false;
    }
    let rur = rb_attr_get(rset, id_ivar_relative_url_root);
    if !nil_p(rur) && (!rb_type_p(rur, RUBY_T_STRING) || rstring_len(rur) != 0) {
        return false;
    }

    let uopts = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ctrl_uo), ctrl, id_ivar__url_options);
    if !nil_p(uopts) {
        if !exact_hash_p(uopts) {
            return false;
        }
        let sn = rb_hash_lookup2(uopts, sym_script_name, QNIL);
        if (!nil_p(sn) && (!rb_type_p(sn, RUBY_T_STRING) || rstring_len(sn) != 0))
            || rtest(rb_hash_lookup2(uopts, sym_trailing_slash, QNIL))
            || !nil_p(rb_hash_lookup2(uopts, sym_original_script_name, QNIL))
            || !nil_p(rb_hash_lookup2(uopts, sym_params, QNIL))
            || !nil_p(rb_hash_lookup2(uopts, sym_anchor, QNIL))
        {
            return false;
        }
    }

    let req_env = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_req_env), req, id_ivar_env);
    if !exact_hash_p(req_env) {
        return false;
    }
    if rb_hash_lookup2(req_env, fstr_ad_routes, QNIL) != rset {
        return false;
    }
    if rtest(rb_hash_lookup2(req_env, fstr_orig_script_name, QNIL)) {
        return false;
    }
    let sn = rb_hash_lookup2(req_env, fstr_script_name, QNIL);
    if !nil_p(sn) && (!rb_type_p(sn, RUBY_T_STRING) || rstring_len(sn) != 0) {
        return false;
    }
    true
}

#[inline]
fn is_reserved_url_opt_key(k: &[u8]) -> bool {
    matches!(
        k,
        b"anchor"
            | b"format"
            | b"trailing_slash"
            | b"script_name"
            | b"original_script_name"
            | b"only_path"
            | b"host"
            | b"port"
            | b"protocol"
            | b"subdomain"
            | b"domain"
            | b"tld_length"
            | b"params"
            | b"controller"
            | b"action"
            | b"use_route"
            | b"path_params"
    )
}

#[inline]
unsafe fn rubun_cat_www_form_escaped(dst: VALUE, src: VALUE) {
    let p = rstring_ptr(src);
    let len = rstring_len(src) as usize;
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut i = 0usize;
    let mut run_start = 0usize;
    while i < len {
        let b = *p.add(i);
        let safe = (b >= b'A' && b <= b'Z')
            || (b >= b'a' && b <= b'z')
            || (b >= b'0' && b <= b'9')
            || b == b'-'
            || b == b'_'
            || b == b'.'
            || b == b'~';
        if !safe {
            if i > run_start {
                rubun_erb_cat_lit(
                    dst,
                    p.add(run_start) as *const c_char,
                    (i - run_start) as c_long,
                    1,
                );
            }
            if b == b' ' {
                rubun_erb_cat_lit(dst, c"+".as_ptr(), 1, 1);
            } else {
                let esc = [b'%', HEX[(b >> 4) as usize], HEX[(b & 0xf) as usize]];
                rubun_erb_cat_lit(dst, esc.as_ptr() as *const c_char, 3, 1);
            }
            run_start = i + 1;
        }
        i += 1;
    }
    if len > run_start {
        rubun_erb_cat_lit(
            dst,
            p.add(run_start) as *const c_char,
            (len - run_start) as c_long,
            1,
        );
    }
}

#[inline]
fn append_www_form_bytes(buf: &mut [u8; 512], pos: &mut usize, src: &[u8]) -> bool {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in src {
        let safe = (b >= b'A' && b <= b'Z')
            || (b >= b'a' && b <= b'z')
            || (b >= b'0' && b <= b'9')
            || b == b'-'
            || b == b'_'
            || b == b'.'
            || b == b'~';
        if safe {
            if *pos >= buf.len() {
                return false;
            }
            buf[*pos] = b;
            *pos += 1;
        } else if b == b' ' {
            if *pos >= buf.len() {
                return false;
            }
            buf[*pos] = b'+';
            *pos += 1;
        } else {
            if *pos + 3 > buf.len() {
                return false;
            }
            buf[*pos] = b'%';
            buf[*pos + 1] = HEX[(b >> 4) as usize];
            buf[*pos + 2] = HEX[(b & 0xf) as usize];
            *pos += 3;
        }
    }
    true
}

const MAX_URL_QUERY_KVS: usize = 8;

struct MultiQueryCollector {
    plan: *const RubunRoutePlan,
    kw_mode: bool,
    kw_vals: [VALUE; ROUTE_PLAN_MAX_SEGS],
    kw_found_mask: u32,
    keys: [VALUE; MAX_URL_QUERY_KVS],
    vals: [VALUE; MAX_URL_QUERY_KVS],
    count: usize,
    has_anchor: bool,
    anchor_val: VALUE,
    ok: bool,
}

unsafe extern "C" fn multi_query_kv_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut MultiQueryCollector);
    if !symbol_p(k) && !exact_str_p(k) {
        ctx.ok = false;
        return ST_STOP;
    }
    if ctx.kw_mode {
        let plan = &*ctx.plan;
        let n_args = plan.n_args as usize;
        let mut matched_seg: Option<usize> = None;
        if static_sym_p(k) {
            for si in 0..n_args {
                if plan.req_syms[si] == k {
                    matched_seg = Some(si);
                    break;
                }
            }
        } else if exact_str_p(k) {
            let kb = std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize);
            for si in 0..n_args {
                let rs = rb_sym2str(plan.req_syms[si]);
                let rb = std::slice::from_raw_parts(rstring_ptr(rs), rstring_len(rs) as usize);
                if kb == rb {
                    matched_seg = Some(si);
                    break;
                }
            }
        }
        if let Some(si) = matched_seg {
            let bit = 1u32 << si;
            if (ctx.kw_found_mask & bit) != 0 {
                ctx.ok = false;
                return ST_STOP;
            }
            ctx.kw_found_mask |= bit;
            ctx.kw_vals[si] = v;
            return ST_CONTINUE;
        }
    }
    let ks = if symbol_p(k) { rb_sym2str(k) } else { k };
    let kbytes = std::slice::from_raw_parts(rstring_ptr(ks), rstring_len(ks) as usize);
    if kbytes == b"anchor" {
        if ctx.has_anchor {
            ctx.ok = false;
            return ST_STOP;
        }
        ctx.has_anchor = true;
        if nil_p(v) || v == QFALSE {
            ctx.anchor_val = QNIL;
        } else if exact_str_p(v) || fixnum_p(v) || symbol_p(v) || v == QTRUE {
            ctx.anchor_val = v;
        } else {
            ctx.ok = false;
            return ST_STOP;
        }
        return ST_CONTINUE;
    }
    if kbytes.is_empty()
        || is_reserved_url_opt_key(kbytes)
        || ctx.count >= MAX_URL_QUERY_KVS
        || !(nil_p(v)
            || exact_str_p(v)
            || fixnum_p(v)
            || symbol_p(v)
            || v == QTRUE
            || v == QFALSE)
    {
        ctx.ok = false;
        return ST_STOP;
    }
    ctx.keys[ctx.count] = k;
    ctx.vals[ctx.count] = v;
    ctx.count += 1;
    ST_CONTINUE
}

unsafe fn rubun_url_helper_call_impl(
    self_val: VALUE,
    t: VALUE,
    method_name: VALUE,
    args: VALUE,
    inner_options: VALUE,
    url_strategy: VALUE,
    orig_id: ID,
) -> VALUE {
    let has_opts = !nil_p(inner_options)
        && exact_hash_p(inner_options)
        && (rhash_size(inner_options) as usize) <= (MAX_URL_QUERY_KVS + ROUTE_PLAN_MAX_SEGS);
    if (nil_p(inner_options) || has_opts)
        && url_strategy == rubun_rs_PATH
        && rb_type_p(args, RUBY_T_ARRAY)
    {
        let plan_arc = rubun_route_plan_for(self_val);
        let plan: *const RubunRoutePlan = std::sync::Arc::as_ptr(&plan_arc);
        let n_args = (*plan).n_args as usize;
        let args_len = rarray_len(args) as usize;
        let pos_mode = args_len == n_args;
        let kw_mode = !pos_mode && args_len == 0 && n_args > 0 && has_opts;
        if (*plan).eligible == 1 && (pos_mode || kw_mode) {
            let mut q_kstrs = [QNIL; MAX_URL_QUERY_KVS];
            let mut q_vals = [QNIL; MAX_URL_QUERY_KVS];
            let mut q_cnt: usize = 0;
            let mut kw_vals = [QNIL; ROUTE_PLAN_MAX_SEGS];
            let mut anchor_val = QNIL;
            let mut query_ok = !has_opts;

            if has_opts {
                let mut col = MultiQueryCollector {
                    plan,
                    kw_mode,
                    kw_vals: [QNIL; ROUTE_PLAN_MAX_SEGS],
                    kw_found_mask: 0,
                    keys: [QNIL; MAX_URL_QUERY_KVS],
                    vals: [QNIL; MAX_URL_QUERY_KVS],
                    count: 0,
                    has_anchor: false,
                    anchor_val: QNIL,
                    ok: true,
                };
                rb_hash_foreach(
                    inner_options,
                    multi_query_kv_cb,
                    &mut col as *mut MultiQueryCollector as VALUE,
                );
                let kw_complete = !kw_mode || col.kw_found_mask == ((1u32 << n_args) - 1);
                if col.ok && kw_complete {
                    if col.count == 0 {
                        kw_vals = col.kw_vals;
                        anchor_val = col.anchor_val;
                        query_ok = true;
                    } else {
                        let route = rb_attr_get(self_val, id_ivar_route);
                        let rparts = if !nil_p(route) {
                            rb_attr_get(route, id_ivar_parts)
                        } else {
                            QNIL
                        };
                        let rdefaults = if !nil_p(route) {
                            rb_attr_get(route, id_ivar_defaults)
                        } else {
                            QNIL
                        };
                        let mut all_ok = exact_ary_p(rparts);
                        let plen = if all_ok { rarray_len(rparts) } else { 0 };
                        let mut seen_kstrs = [QNIL; MAX_URL_QUERY_KVS];
                        let mut seen_cnt: usize = 0;

                        for ci in 0..col.count {
                            if !all_ok {
                                break;
                            }
                            let k = col.keys[ci];
                            let ks = if symbol_p(k) { rb_sym2str(k) } else { k };
                            let kbytes = std::slice::from_raw_parts(
                                rstring_ptr(ks),
                                rstring_len(ks) as usize,
                            );
                            for sj in 0..seen_cnt {
                                let sk = seen_kstrs[sj];
                                let sbytes = std::slice::from_raw_parts(
                                    rstring_ptr(sk),
                                    rstring_len(sk) as usize,
                                );
                                if sbytes == kbytes {
                                    all_ok = false;
                                    break;
                                }
                            }
                            if !all_ok {
                                break;
                            }
                            seen_kstrs[seen_cnt] = ks;
                            seen_cnt += 1;

                            // Use non-interning rb_check_id to avoid immortal-symbol OOM DoS on attacker query keys.
                            let ksym_opt: Option<VALUE> = if symbol_p(k) {
                                Some(k)
                            } else {
                                let mut tmp_ks = ks;
                                let existing_id = rb_check_id(&mut tmp_ks);
                                if existing_id != 0 {
                                    Some(id2sym(existing_id))
                                } else {
                                    None
                                }
                            };
                            if let Some(ksym) = ksym_opt {
                                for pi in 0..plen {
                                    if rarray_aref(rparts, pi) == ksym {
                                        all_ok = false;
                                        break;
                                    }
                                }
                                if all_ok
                                    && exact_hash_p(rdefaults)
                                    && rb_hash_lookup2(rdefaults, ksym, QUNDEF) != QUNDEF
                                {
                                    all_ok = false;
                                }
                            }
                            if all_ok && !nil_p(col.vals[ci]) {
                                q_kstrs[q_cnt] = ks;
                                q_vals[q_cnt] = col.vals[ci];
                                q_cnt += 1;
                            }
                        }
                        if all_ok {
                            kw_vals = col.kw_vals;
                            anchor_val = col.anchor_val;
                            query_ok = true;
                        }
                    }
                }
            }

            if query_ok {
                /* Fast zero-alloc context check skips url_options Hash dup/freeze! */
                let ctx_ok = if url_ctx_can_skip_url_options(t) {
                    true
                } else {
                    static mut ic_opt_gen: RubunIC = RubunIC::new();
                    static mut ic_url_opts: RubunIC = RubunIC::new();
                    static mut ic_routes: RubunIC = RubunIC::new();
                    let mut slow_ok = false;
                    if rtest(rubun_ic_call0(
                        ptr::addr_of_mut!(ic_opt_gen),
                        t,
                        id_optimize_routes_p,
                    )) {
                        let uopts =
                            rubun_ic_call0(ptr::addr_of_mut!(ic_url_opts), t, id_url_options);
                        if rb_type_p(uopts, RUBY_T_HASH) {
                            let sn = rb_hash_lookup2(uopts, sym_script_name, QNIL);
                            let sn_empty = nil_p(sn)
                                || (rb_type_p(sn, RUBY_T_STRING) && rstring_len(sn) == 0);
                            if sn_empty
                                && !rtest(rb_hash_lookup2(uopts, sym_trailing_slash, QNIL))
                                && nil_p(rb_hash_lookup2(uopts, sym_original_script_name, QNIL))
                                && nil_p(rb_hash_lookup2(uopts, sym_params, QNIL))
                                && nil_p(rb_hash_lookup2(uopts, sym_anchor, QNIL))
                            {
                                let rset =
                                    rubun_ic_call0(ptr::addr_of_mut!(ic_routes), t, id__routes);
                                let rset_cls = if special_const_p(rset) {
                                    QNIL
                                } else {
                                    rbasic_class(rset)
                                };
                                let rset_plain = (!nil_p(rubun_cRouteSet)
                                    && rset_cls == rubun_cRouteSet)
                                    || (!nil_p(rubun_cLazyRouteSet)
                                        && rset_cls == rubun_cLazyRouteSet);
                                let rur = if !rset_plain {
                                    QUNDEF
                                } else {
                                    rb_attr_get(rset, id_ivar_relative_url_root)
                                };
                                if rur != QUNDEF
                                    && (nil_p(rur)
                                        || (rb_type_p(rur, RUBY_T_STRING) && rstring_len(rur) == 0))
                                {
                                    slow_ok = true;
                                }
                            }
                        }
                    }
                    slow_ok
                };

                if ctx_ok {
                    /* Fast path: parameterize args, validate requirements in pure C, build path in ONE String! */
                    let mut pvals = [QNIL; ROUTE_PLAN_MAX_SEGS];
                    let has_reqs = (*plan).has_reqs != 0;
                    let mut est: c_long = (*plan).static_len + 32;
                    static mut ic_to_param: RubunIC = RubunIC::new();
                    let mut ok = true;

                    for i in 0..n_args {
                        let a = if kw_mode {
                            kw_vals[i]
                        } else {
                            *rarray_const_ptr(args).offset((*plan).arg_map[i] as isize)
                        };
                        let pv = if exact_str_p(a) {
                            let alen = rstring_len(a);
                            if alen == 0 {
                                ok = false;
                                break;
                            }
                            est += alen as c_long;
                            a
                        } else if fixnum_p(a) {
                            est += 12;
                            a
                        } else {
                            let p =
                                rubun_ic_call0(ptr::addr_of_mut!(ic_to_param), a, id_to_param);
                            if nil_p(p) || !rb_type_p(p, RUBY_T_STRING) || rstring_len(p) == 0 {
                                ok = false;
                                break;
                            }
                            est += rstring_len(p) as c_long;
                            p
                        };

                        if has_reqs {
                            let kind = (*plan).req_kind[i];
                            if kind != REQ_KIND_NONE
                                && !route_req_matches(kind, (*plan).req_rx_idx[i], pv)
                            {
                                ok = false;
                                break;
                            }
                        }
                        pvals[i] = pv;
                    }

                    /* Pre-format multi-key query into stack buffer & sort lexicographically before alloc! */
                    let mut q_buf = [0u8; 512];
                    let mut q_offs = [0usize; MAX_URL_QUERY_KVS];
                    let mut q_lens = [0usize; MAX_URL_QUERY_KVS];
                    let mut q_order = [0usize; MAX_URL_QUERY_KVS];
                    if ok && q_cnt > 1 {
                        let mut q_pos: usize = 0;
                        let mut nb = [0u8; 32];
                        for qi in 0..q_cnt {
                            q_offs[qi] = q_pos;
                            let ks = q_kstrs[qi];
                            let kbytes = std::slice::from_raw_parts(
                                rstring_ptr(ks),
                                rstring_len(ks) as usize,
                            );
                            if !append_www_form_bytes(&mut q_buf, &mut q_pos, kbytes)
                                || q_pos >= q_buf.len()
                            {
                                ok = false;
                                break;
                            }
                            q_buf[q_pos] = b'=';
                            q_pos += 1;
                            let v = q_vals[qi];
                            let vbytes = match rubun_opt_sel_scalar_bytes(v, &mut nb) {
                                Some(b) => b,
                                None => {
                                    ok = false;
                                    break;
                                }
                            };
                            if !append_www_form_bytes(&mut q_buf, &mut q_pos, vbytes) {
                                ok = false;
                                break;
                            }
                            q_lens[qi] = q_pos - q_offs[qi];
                            q_order[qi] = qi;
                        }
                        if ok {
                            /* Insertion sort q_order by formatted "esc_k=esc_v" bytes (matches Hash#to_query) */
                            for a in 1..q_cnt {
                                let cur = q_order[a];
                                let cur_s = &q_buf[q_offs[cur]..q_offs[cur] + q_lens[cur]];
                                let mut b = a;
                                while b > 0 {
                                    let prev = q_order[b - 1];
                                    let prev_s =
                                        &q_buf[q_offs[prev]..q_offs[prev] + q_lens[prev]];
                                    if prev_s <= cur_s {
                                        break;
                                    }
                                    q_order[b] = prev;
                                    b -= 1;
                                }
                                q_order[b] = cur;
                            }
                            est += (q_pos + q_cnt + 2) as c_long;
                        }
                    }

                    if ok {
                        let out = rubun_erb_utf8_buf_new(est);
                        for i in 0..n_args {
                            let seg = &(*plan).segs[i];
                            if !seg.is_empty() {
                                rubun_erb_cat_lit(
                                    out,
                                    seg.as_ptr() as *const c_char,
                                    seg.len() as c_long,
                                    1,
                                );
                            }
                            let pv = pvals[i];
                            if fixnum_p(pv) {
                                rubun_erb_cat_fixnum(out, fix2long(pv) as c_long);
                            } else {
                                rubun_cat_uri_escaped_str(
                                    out,
                                    pv,
                                    ptr::addr_of!(rubun_uri_seg_safe) as *const u8,
                                );
                            }
                        }
                        let tail_seg = &(*plan).segs[n_args];
                        if !tail_seg.is_empty() {
                            rubun_erb_cat_lit(
                                out,
                                tail_seg.as_ptr() as *const c_char,
                                tail_seg.len() as c_long,
                                1,
                            );
                        }
                        if q_cnt == 1 {
                            rubun_erb_cat_lit(out, c"?".as_ptr(), 1, 1);
                            rubun_cat_www_form_escaped(out, q_kstrs[0]);
                            rubun_erb_cat_lit(out, c"=".as_ptr(), 1, 1);
                            let qv = q_vals[0];
                            if fixnum_p(qv) {
                                rubun_erb_cat_fixnum(out, fix2long(qv) as c_long);
                            } else if symbol_p(qv) {
                                rubun_cat_www_form_escaped(out, rb_sym2str(qv));
                            } else if qv == QTRUE {
                                rubun_erb_cat_lit(out, c"true".as_ptr(), 4, 1);
                            } else if qv == QFALSE {
                                rubun_erb_cat_lit(out, c"false".as_ptr(), 5, 1);
                            } else {
                                rubun_cat_www_form_escaped(out, qv);
                            }
                        } else if q_cnt > 1 {
                            for qi in 0..q_cnt {
                                rubun_erb_cat_lit(
                                    out,
                                    if qi == 0 {
                                        c"?".as_ptr()
                                    } else {
                                        c"&".as_ptr()
                                    },
                                    1,
                                    1,
                                );
                                let idx = q_order[qi];
                                rubun_erb_cat_lit(
                                    out,
                                    q_buf.as_ptr().add(q_offs[idx]) as *const c_char,
                                    q_lens[idx] as c_long,
                                    1,
                                );
                            }
                        }
                        if !nil_p(anchor_val) {
                            rubun_erb_cat_lit(out, c"#".as_ptr(), 1, 1);
                            if fixnum_p(anchor_val) {
                                rubun_erb_cat_fixnum(out, fix2long(anchor_val) as c_long);
                            } else if symbol_p(anchor_val) {
                                rubun_cat_uri_escaped_str(
                                    out,
                                    rb_sym2str(anchor_val),
                                    ptr::addr_of!(rubun_uri_frag_safe) as *const u8,
                                );
                            } else if anchor_val == QTRUE {
                                rubun_erb_cat_lit(out, c"true".as_ptr(), 4, 1);
                            } else {
                                rubun_cat_uri_escaped_str(
                                    out,
                                    anchor_val,
                                    ptr::addr_of!(rubun_uri_frag_safe) as *const u8,
                                );
                            }
                        }
                        return out;
                    }
                }
            }
        }
    }
    let argv5 = [t, method_name, args, inner_options, url_strategy];
    rb_funcallv(self_val, orig_id, 5, argv5.as_ptr())
}

unsafe extern "C" fn rubun_opt_url_helper_call(
    self_val: VALUE,
    t: VALUE,
    method_name: VALUE,
    args: VALUE,
    inner_options: VALUE,
    url_strategy: VALUE,
) -> VALUE {
    rubun_url_helper_call_impl(
        self_val,
        t,
        method_name,
        args,
        inner_options,
        url_strategy,
        id_orig_opt_url_call,
    )
}

unsafe extern "C" fn rubun_base_url_helper_call(
    self_val: VALUE,
    t: VALUE,
    method_name: VALUE,
    args: VALUE,
    inner_options: VALUE,
    url_strategy: VALUE,
) -> VALUE {
    /* If called via `super` from OptimizedUrlHelper fallback, go straight to original */
    if rbasic_class(self_val) != rubun_cUrlHelper {
        let argv5 = [t, method_name, args, inner_options, url_strategy];
        return rb_funcallv(self_val, id_orig_base_url_call, 5, argv5.as_ptr());
    }
    rubun_url_helper_call_impl(
        self_val,
        t,
        method_name,
        args,
        inner_options,
        url_strategy,
        id_orig_base_url_call,
    )
}

/* ── Section 5: AOT ERB Template Registry & Direct Partial/Collection Streaming ── */

#[derive(Clone, Copy)]
#[repr(C)]
struct RubunErbEntry {
    rel_path: *const c_char,       /* e.g. "app/views/boards/_card.html.erb" */
    fn_ptr: Option<RubunErbFn>,    /* fn(self, local_assigns, output_buffer, raw_buf) */
    has_strict_locals: c_int,
    strict_keys_csv: *const c_char, /* sorted comma-separated strict local names or NULL */
    static_bytes: c_long,           /* sum of literal HTML bytes for OutputBuffer pre-sizing! */
    high_water: c_long,             /* adaptive high-water mark */
    build_mtime: libc::time_t,      /* file mtime at compile time (for dev reload check) */
    uses_yield: c_int,              /* 1 if template body contains `yield` (needs _layout_for block!) */
}

const EMPTY_ERB_ENTRY: RubunErbEntry = RubunErbEntry {
    rel_path: ptr::null(),
    fn_ptr: None,
    has_strict_locals: 0,
    strict_keys_csv: ptr::null(),
    static_bytes: 0,
    high_water: 256,
    build_mtime: 0,
    uses_yield: 0,
};

/* Dynamic growable ERB template registry (supports 5,000+ templates for large Rails monoliths!) */
static mut rubun_erb_entries: *mut RubunErbEntry = ptr::null_mut();
static mut rubun_erb_cap: usize = 0;
static mut rubun_erb_count: c_int = 0;
static mut rubun_erb_path_hash: VALUE = QNIL; /* Hash: rel_path String => INT2FIX(idx) */
static mut rubun_erb_app_prefix: VALUE = QNIL; /* "#{Rails.root}/" */
static mut rubun_sym_fallback: VALUE = QNIL;

#[inline(always)]
unsafe fn rubun_erb_entry_ptr(idx: c_int) -> *mut RubunErbEntry {
    rubun_erb_entries.add(idx as usize)
}

pub unsafe fn rubun_erb_register_template(
    rel_path: *const c_char,
    fn_ptr: RubunErbFn,
    has_strict_locals: c_int,
    strict_keys_csv: *const c_char,
    static_bytes: c_long,
    build_mtime: c_long,
    uses_yield: c_int,
) {
    let idx = rubun_erb_count as usize;
    if idx >= rubun_erb_cap {
        let new_cap = if rubun_erb_cap == 0 { 256 } else { rubun_erb_cap * 2 };
        let new_bytes = new_cap * std::mem::size_of::<RubunErbEntry>();
        let new_ptr = if rubun_erb_entries.is_null() {
            libc::malloc(new_bytes)
        } else {
            libc::realloc(rubun_erb_entries as *mut c_void, new_bytes)
        } as *mut RubunErbEntry;
        if new_ptr.is_null() {
            return;
        }
        rubun_erb_entries = new_ptr;
        rubun_erb_cap = new_cap;
    }
    if nil_p(rubun_erb_path_hash) {
        rubun_erb_path_hash = rb_hash_new();
        rubun_gc_pin(rubun_erb_path_hash);
    }
    rubun_erb_count += 1;
    let hw = if static_bytes > 128 {
        static_bytes.saturating_mul(2)
    } else {
        256
    };
    *rubun_erb_entries.add(idx) = RubunErbEntry {
        rel_path,
        fn_ptr: Some(fn_ptr),
        has_strict_locals,
        strict_keys_csv,
        static_bytes,
        high_water: hw,
        build_mtime: build_mtime as libc::time_t,
        uses_yield,
    };
    let k = rb_utf8_str_new_cstr(rel_path);
    rb_obj_freeze(k);
    rb_hash_aset(rubun_erb_path_hash, k, int2fix(idx as i64));
}

#[inline]
pub unsafe fn rubun_erb_registered_count() -> c_int {
    rubun_erb_count
}

pub unsafe fn rubun_erb_lookup_index_by_identifier(identifier: VALUE) -> c_int {
    if rubun_erb_count == 0
        || nil_p(rubun_erb_path_hash)
        || !rb_type_p(identifier, RUBY_T_STRING)
    {
        return -1;
    }
    let mut rel = identifier;
    if !nil_p(rubun_erb_app_prefix) {
        let plen = rstring_len(rubun_erb_app_prefix);
        let ilen = rstring_len(identifier);
        if ilen > plen
            && libc::memcmp(
                rstring_ptr(identifier) as *const c_void,
                rstring_ptr(rubun_erb_app_prefix) as *const c_void,
                plen as usize,
            ) == 0
        {
            rel = rb_utf8_str_new(
                rstring_ptr(identifier).offset(plen) as *const c_char,
                (ilen - plen) as c_long,
            );
        }
    }
    let v = rb_hash_aref(rubun_erb_path_hash, rel);
    if fixnum_p(v) {
        let idx = fix2long(v) as c_int;
        if idx >= 0 && idx < rubun_erb_count {
            return idx;
        }
    }
    -1
}

/* Use the same listener predicate as ActiveSupport::Notifications.instrument. */
#[inline(always)]
unsafe fn erb_logger_silent_above(logger: VALUE, min_level: c_long) -> bool {
    if special_const_p(logger) {
        return false;
    }
    static mut id_bcast: ID = 0;
    static mut id_lvl: ID = 0;
    static mut id_llk: ID = 0;
    static mut c_bcast: VALUE = QNIL;
    static mut c_asl: VALUE = QNIL;
    if id_bcast == 0 {
        id_bcast = rb_intern(c"@broadcasts".as_ptr());
        id_lvl = rb_intern(c"@level".as_ptr());
        id_llk = rb_intern(c"@local_level_key".as_ptr());
    }
    if nil_p(c_bcast) {
        c_bcast = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::BroadcastLogger".as_ptr());
        if !nil_p(c_bcast) { rubun_gc_pin(c_bcast); }
    }
    if nil_p(c_asl) {
        c_asl = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport::Logger".as_ptr());
        if !nil_p(c_asl) { rubun_gc_pin(c_asl); }
    }
    let check_one = |lg: VALUE| -> bool {
        if special_const_p(lg) || nil_p(c_asl) {
            return false;
        }
        let kl = rb_obj_class(lg);
        if kl != c_asl && !rtest(rb_obj_is_kind_of(lg, c_asl)) {
            return false;
        }
        let llk = rb_attr_get(lg, id_llk);
        if !nil_p(llk) {
            let loc = crate::rails_rt::rubun_ies_lookup_key(llk);
            if loc == QUNDEF {
                return false;
            }
            if !nil_p(loc) {
                return fixnum_p(loc) && fix2long(loc) > min_level;
            }
        }
        let lvl = rb_attr_get(lg, id_lvl);
        fixnum_p(lvl) && fix2long(lvl) > min_level
    };
    let kl = rb_obj_class(logger);
    if !nil_p(c_bcast) && kl == c_bcast {
        let bcast = rb_attr_get(logger, id_bcast);
        if !exact_ary_p(bcast) {
            return false;
        }
        let n = rarray_len(bcast);
        if n == 0 || n > 4 {
            return false;
        }
        for i in 0..n {
            if !check_one(rarray_aref(bcast, i)) {
                return false;
            }
        }
        return true;
    }
    check_one(logger)
}

pub(crate) unsafe fn erb_rails_logger_silent_debug() -> bool {
    static mut id_rails_logger: ID = 0;
    static mut m_rails: VALUE = QNIL;
    if id_rails_logger == 0 {
        id_rails_logger = rb_intern(c"@logger".as_ptr());
    }
    if nil_p(m_rails) {
        m_rails = crate::patch_rt::rubun_lookup_const_path(c"Rails".as_ptr());
        if !nil_p(m_rails) { rubun_gc_pin(m_rails); }
    }
    if nil_p(m_rails) {
        return false;
    }
    let lg = rb_attr_get(m_rails, id_rails_logger);
    erb_logger_silent_above(lg, 0)
}

/// Checks if a single ActiveSupport::Notifications listener is a known production no-op
/// for ActionView render events:
///   1. ActionView::LogSubscriber when Rails.logger.level > min_log_level
///      (DEBUG=0 for render_partial/render_collection; INFO=1 for render_template/render_layout)
///   2. ActionView::StructuredEventSubscriber when ActiveSupport.event_reporter.subscribers is empty
pub(crate) unsafe fn erb_render_listener_quiet_kind(listener: VALUE, min_log_level: c_long) -> u8 {
    static mut INIT: bool = false;
    static mut id_delegate: ID = 0;
    static mut id_rails_logger: ID = 0;
    static mut id_as_event_reporter: ID = 0;
    static mut id_ev_subs: ID = 0;
    static mut m_rails: VALUE = QNIL;
    static mut m_as: VALUE = QNIL;
    static mut c_av_ls: VALUE = QNIL;
    static mut c_av_ses: VALUE = QNIL;

    if !INIT {
        INIT = true;
        id_delegate = rb_intern(c"@delegate".as_ptr());
        id_rails_logger = rb_intern(c"@logger".as_ptr());
        id_as_event_reporter = rb_intern(c"@event_reporter".as_ptr());
        id_ev_subs = rb_intern(c"@subscribers".as_ptr());
    }
    if nil_p(m_rails) {
        m_rails = crate::patch_rt::rubun_lookup_const_path(c"Rails".as_ptr());
        if !nil_p(m_rails) { rubun_gc_pin(m_rails); }
    }
    if nil_p(m_as) {
        m_as = crate::patch_rt::rubun_lookup_const_path(c"ActiveSupport".as_ptr());
        if !nil_p(m_as) { rubun_gc_pin(m_as); }
    }
    if nil_p(c_av_ls) {
        c_av_ls = crate::patch_rt::rubun_lookup_const_path(c"ActionView::LogSubscriber".as_ptr());
        if !nil_p(c_av_ls) { rubun_gc_pin(c_av_ls); }
    }
    if nil_p(c_av_ses) {
        c_av_ses = crate::patch_rt::rubun_lookup_const_path(c"ActionView::StructuredEventSubscriber".as_ptr());
        if !nil_p(c_av_ses) { rubun_gc_pin(c_av_ses); }
    }
    if special_const_p(listener) {
        return 0;
    }
    let del = rb_attr_get(listener, id_delegate);
    if special_const_p(del) {
        return 0;
    }
    let dcls = rbasic_class(del);
    if !nil_p(c_av_ls) && dcls == c_av_ls {
        if !nil_p(m_rails) {
            let lg = rb_attr_get(m_rails, id_rails_logger);
            if erb_logger_silent_above(lg, min_log_level) {
                return 1;
            }
        }
        return 0;
    }
    if !nil_p(c_av_ses) && dcls == c_av_ses {
        if !nil_p(m_as) {
            let ev = rb_attr_get(m_as, id_as_event_reporter);
            if !special_const_p(ev) {
                let subs = rb_attr_get(ev, id_ev_subs);
                if exact_ary_p(subs) && rarray_len(subs) == 0 {
                    return 2;
                }
            }
        }
        return 0;
    }
    0
}

pub(crate) unsafe fn erb_render_listener_is_quiet(listener: VALUE, min_log_level: c_long) -> bool {
    erb_render_listener_quiet_kind(listener, min_log_level) != 0
}

pub unsafe fn rubun_notif_has_no_subscribers(event_name: VALUE) -> c_int {
    if nil_p(rubun_mNotif) {
        return 0;
    }
    let notif = rb_attr_get(rubun_mNotif, id_notifier_ivar);
    if nil_p(notif) || special_const_p(notif) || rbasic_class(notif) != rubun_cFanout {
        return 0;
    }
    static mut id_ivar_alf: ID = 0;
    static mut id_ivar_backend: ID = 0;
    static mut id_all_listeners_for: ID = 0;
    if id_ivar_alf == 0 {
        id_ivar_alf = rb_intern(c"@all_listeners_for".as_ptr());
        id_ivar_backend = rb_intern(c"@backend".as_ptr());
        id_all_listeners_for = rb_intern(c"all_listeners_for".as_ptr());
    }
    // Zero-Ruby-call lookup into Fanout#@all_listeners_for.@backend[event_name]
    let mut ls: VALUE = QUNDEF;
    let alf = rb_attr_get(notif, id_ivar_alf);
    if !special_const_p(alf) {
        let mut backend = rb_attr_get(alf, id_ivar_backend);
        if !exact_hash_p(backend) && !special_const_p(backend) {
            backend = rb_attr_get(backend, id_ivar_backend);
        }
        if exact_hash_p(backend) {
            ls = rb_hash_lookup2(backend, event_name, QUNDEF);
        }
    }
    if ls == QUNDEF {
        ls = rb_funcallv(notif, id_all_listeners_for, 1, &event_name);
    }
    if exact_ary_p(ls) {
        let n = rarray_len(ls);
        if n == 0 {
            return 1;
        }
        if n <= 8 && exact_str_p(event_name) {
            let bytes = std::slice::from_raw_parts(rstring_ptr(event_name), rstring_len(event_name) as usize);
            let min_lvl: c_long = if bytes == b"render_partial.action_view" || bytes == b"render_collection.action_view" {
                0 // LogSubscriber uses debug{} -> silent at INFO/WARN/ERROR
            } else if bytes == b"render_template.action_view" || bytes == b"render_layout.action_view" {
                1 // LogSubscriber uses info{} -> silent at WARN/ERROR
            } else {
                -1
            };
            if min_lvl >= 0 {
                let mut all_quiet = true;
                for i in 0..n {
                    if !erb_render_listener_is_quiet(rarray_aref(ls, i), min_lvl) {
                        all_quiet = false;
                        break;
                    }
                }
                if all_quiet {
                    return 1;
                }
            }
        }
    }
    0
}

#[repr(C)]
struct RubunErbCallCtx {
    fn_ptr: RubunErbFn,
    view: VALUE,
    locals: VALUE,
    buffer: VALUE,
    raw_buf: VALUE,
    stack_locals: *const RubunErbStackLocals,
}

unsafe extern "C" fn rubun_erb_call_body(data: VALUE) -> VALUE {
    let c = &*(data as *const RubunErbCallCtx);
    (c.fn_ptr)(c.view, c.locals, c.buffer, c.raw_buf, c.stack_locals)
}

/* Ruby-callable bridge: Rubun.__erb_mtime_ok?(idx, path) -> true/false */
unsafe extern "C" fn rubun_rb_erb_mtime_ok_p(
    _self: VALUE,
    idx_v: VALUE,
    path_v: VALUE,
) -> VALUE {
    if !fixnum_p(idx_v) || !rb_type_p(path_v, RUBY_T_STRING) {
        return QFALSE;
    }
    let idx = fix2long(idx_v) as c_int;
    if idx < 0 || idx >= rubun_erb_count {
        return QFALSE;
    }
    let mut st: libc::stat = std::mem::zeroed();
    if libc::stat(rstring_ptr(path_v) as *const c_char, &mut st) != 0 {
        return QFALSE;
    }
    if st.st_mtime == (*rubun_erb_entry_ptr(idx)).build_mtime {
        QTRUE
    } else {
        QFALSE
    }
}

unsafe fn rubun_erb_exec_protected(
    entry: *mut RubunErbEntry,
    view: VALUE,
    tmpl: VALUE,
    locals: VALUE,
    buffer: VALUE,
    add_to_stack: c_int,
) -> VALUE {
    static mut ivc_ob: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_vp: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ct: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_tvp: RubunIvarCache = RubunIvarCache::new();

    let fn_ptr = match (*entry).fn_ptr {
        Some(f) => f,
        None => return QUNDEF,
    };

    let old_ob = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ob), view, id_ivar_output_buffer);
    let old_vp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path);
    let old_ct = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ct), view, id_ivar_current_template);

    if add_to_stack != 0 {
        rubun_ivar_set_ic(
            ptr::addr_of_mut!(ivc_ct),
            view,
            id_ivar_current_template,
            tmpl,
        );
    }
    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_ob),
        view,
        id_ivar_output_buffer,
        buffer,
    );
    let tvp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_tvp), tmpl, id_ivar_virtual_path);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path, tvp);

    let raw_buf = rubun_erb_output_buffer_raw(buffer);
    let ctx = RubunErbCallCtx {
        fn_ptr,
        view,
        locals,
        buffer,
        raw_buf,
        stack_locals: ptr::null(),
    };
    let mut state: c_int = 0;
    let res = rb_protect(
        rubun_erb_call_body,
        &ctx as *const RubunErbCallCtx as VALUE,
        &mut state,
    );

    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_ob),
        view,
        id_ivar_output_buffer,
        old_ob,
    );
    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_vp),
        view,
        id_ivar_virtual_path,
        old_vp,
    );
    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_ct),
        view,
        id_ivar_current_template,
        old_ct,
    );

    if state != 0 {
        rb_jump_tag(state);
    }
    /* Update adaptive high-water mark for buffer pre-sizing (tight +64B slack, capped at 256KB,
     * with gentle downward decay so one huge page doesn't permanently pin shared layouts!) */
    if !nil_p(raw_buf) && rb_type_p(raw_buf, RUBY_T_STRING) {
        let rlen = rstring_len(raw_buf) as c_long;
        let mut next_hw = rlen + 64;
        if next_hw > 262_144 {
            next_hw = 262_144;
        }
        if next_hw > (*entry).high_water {
            (*entry).high_water = next_hw;
        } else if (*entry).high_water > 4096 && next_hw < ((*entry).high_water >> 1) {
            (*entry).high_water = ((*entry).high_water + next_hw) >> 1;
        }
    }
    res
}

thread_local! {
    static TLS_LAYOUT_INNER_RAW: std::cell::Cell<VALUE> = const { std::cell::Cell::new(QUNDEF) };
    static TLS_LAYOUT_ACTIVE_OB: std::cell::Cell<VALUE> = const { std::cell::Cell::new(QNIL) };
}

/// Fast direct `<%= yield %>` inside AOT layouts!
/// When called inside Rubun's fused `render_with_layout` for this exact `erb_ob`,
/// appends the thread-local inner template raw buffer directly into `erb_raw_buf`
/// with ZERO intermediate SafeBuffer/OutputFlow/Proc/rb_yield overhead.
/// Otherwise falls back identically to `rb_yield_values(0, NULL)` + `rubun_erb_append_expr`.
pub unsafe fn rubun_erb_append_yield0(erb_ob: VALUE, erb_raw_buf: VALUE) {
    let active_ob = TLS_LAYOUT_ACTIVE_OB.with(|c| c.get());
    if active_ob == erb_ob && !nil_p(erb_raw_buf) && rb_type_p(erb_raw_buf, RUBY_T_STRING) {
        let inner = TLS_LAYOUT_INNER_RAW.with(|c| c.get());
        if inner != QUNDEF && rb_type_p(inner, RUBY_T_STRING) {
            let len = rstring_len(inner);
            if len > 0 {
                rb_str_cat(erb_raw_buf, rstring_ptr(inner) as *const c_char, len as c_long);
            }
            return;
        }
    }
    let v = rb_yield_values2(0, ptr::null());
    rubun_erb_append_expr(erb_ob, erb_raw_buf, v);
}

static mut id_tl_layout_raw: ID = 0;
static mut fstr_empty_layout: VALUE = QNIL;

unsafe extern "C" fn rubun_rb_erb_acquire_layout_buf(_self: VALUE, idx_v: VALUE) -> VALUE {
    if id_tl_layout_raw == 0 {
        id_tl_layout_raw = rb_intern(c"__rubun_layout_raw".as_ptr());
        fstr_empty_layout = rb_str_new_frozen(rb_utf8_str_new(c"".as_ptr(), 0));
        rubun_gc_pin(fstr_empty_layout);
    }
    let th = rb_thread_current();
    let cur = rb_thread_local_aref(th, id_tl_layout_raw);
    if !nil_p(cur) {
        rb_thread_local_aset(th, id_tl_layout_raw, QNIL);
        if exact_str_p(cur) && !obj_frozen(cur) {
            rb_str_modify(cur);
            rb_str_set_len(cur, 0);
            return cur;
        }
    }
    let mut cap_hint: c_long = 1024;
    if fixnum_p(idx_v) {
        let idx = fix2long(idx_v) as c_int;
        if idx >= 0 && idx < rubun_erb_count {
            cap_hint = (*rubun_erb_entry_ptr(idx)).high_water;
            if cap_hint < 64 {
                cap_hint = 64;
            }
        }
    }
    rubun_erb_utf8_buf_new(cap_hint)
}

unsafe extern "C" fn rubun_rb_erb_release_layout_buf(_self: VALUE, buf: VALUE) -> VALUE {
    if exact_str_p(buf) && !obj_frozen(buf) {
        let len = rstring_len(buf);
        if len > 524_288 {
            // Drop huge one-off buffers immediately so TLS never retains >512KB
            rb_str_replace(buf, fstr_empty_layout);
        } else {
            rb_str_modify(buf);
            rb_str_set_len(buf, 0);
            let th = rb_thread_current();
            if nil_p(rb_thread_local_aref(th, id_tl_layout_raw)) {
                rb_thread_local_aset(th, id_tl_layout_raw, buf);
            }
        }
    }
    QNIL
}

unsafe extern "C" fn rubun_rb_erb_render_to_raw(
    argc: c_int,
    argv: *mut VALUE,
    _self: VALUE,
) -> VALUE {
    if argc < 5 || nil_p(rubun_cOutputBuffer) {
        return rubun_sym_fallback;
    }
    let idx = fix2long(*argv.offset(0)) as c_int;
    if idx < 0 || idx >= rubun_erb_count {
        return rubun_sym_fallback;
    }
    let view = *argv.offset(1);
    let tmpl = *argv.offset(2);
    let locals = *argv.offset(3);
    let raw_buf = *argv.offset(4);
    if !exact_str_p(raw_buf) {
        return rubun_sym_fallback;
    }
    static mut ivc_raw_wrap: RubunIvarCache = RubunIvarCache::new();
    let ob = rb_obj_alloc(rubun_cOutputBuffer);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_raw_wrap), ob, id_ivar_raw_buffer, raw_buf);
    let e = rubun_erb_entry_ptr(idx);
    let res = rubun_erb_exec_protected(e, view, tmpl, locals, ob, 1);
    if res == QUNDEF {
        return rubun_sym_fallback;
    }
    QTRUE
}

unsafe extern "C" fn rubun_rb_erb_render_layout_from_raw(
    argc: c_int,
    argv: *mut VALUE,
    _self: VALUE,
) -> VALUE {
    if argc < 5 || nil_p(rubun_cOutputBuffer) {
        return rubun_sym_fallback;
    }
    let idx = fix2long(*argv.offset(0)) as c_int;
    if idx < 0 || idx >= rubun_erb_count {
        return rubun_sym_fallback;
    }
    let view = *argv.offset(1);
    let layout = *argv.offset(2);
    let locals = *argv.offset(3);
    let inner_raw = *argv.offset(4);
    if !exact_str_p(inner_raw) {
        return rubun_sym_fallback;
    }
    let e = rubun_erb_entry_ptr(idx);
    let fn_ptr = match (*e).fn_ptr {
        Some(f) => f,
        None => return rubun_sym_fallback,
    };

    // Exact output pre-size: inner HTML + layout static bytes + 512B slack (zero over-alloc!)
    let mut hint = (rstring_len(inner_raw) as c_long)
        .saturating_add((*e).static_bytes)
        .saturating_add(512);
    if hint < 256 {
        hint = 256;
    }
    let ob = rubun_erb_new_output_buffer(hint);
    let raw_buf = rubun_erb_output_buffer_raw(ob);

    static mut ivc_ob: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_vp: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ct: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_tvp: RubunIvarCache = RubunIvarCache::new();

    let old_ob = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ob), view, id_ivar_output_buffer);
    let old_vp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path);
    let old_ct = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ct), view, id_ivar_current_template);

    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_ct), view, id_ivar_current_template, layout);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_ob), view, id_ivar_output_buffer, ob);
    let tvp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_tvp), layout, id_ivar_virtual_path);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path, tvp);

    let prev_inner = TLS_LAYOUT_INNER_RAW.with(|c| c.replace(inner_raw));
    let prev_active = TLS_LAYOUT_ACTIVE_OB.with(|c| c.replace(ob));

    let ctx = RubunErbCallCtx {
        fn_ptr,
        view,
        locals,
        buffer: ob,
        raw_buf,
        stack_locals: ptr::null(),
    };
    let mut state: c_int = 0;
    let res = rb_protect(
        rubun_erb_call_body,
        &ctx as *const RubunErbCallCtx as VALUE,
        &mut state,
    );

    TLS_LAYOUT_INNER_RAW.with(|c| c.set(prev_inner));
    TLS_LAYOUT_ACTIVE_OB.with(|c| c.set(prev_active));
    std::hint::black_box(inner_raw);

    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_ob), view, id_ivar_output_buffer, old_ob);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path, old_vp);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_ct), view, id_ivar_current_template, old_ct);

    if state != 0 {
        rb_jump_tag(state);
    }
    if res == QUNDEF {
        return rubun_sym_fallback;
    }
    if !special_const_p(res) && rbasic_class(res) == rubun_cOutputBuffer {
        static mut ivc_raw_l: RubunIvarCache = RubunIvarCache::new();
        let raw = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_raw_l), res, id_ivar_raw_buffer);
        if rb_type_p(raw, RUBY_T_STRING) && !nil_p(rubun_cSafeBuffer) {
            let sb = rb_obj_alloc(rubun_cSafeBuffer);
            rb_str_replace(sb, raw);
            return sb;
        }
        return rb_funcallv(res, rubun_id_to_s, 0, ptr::null());
    }
    res
}

/* Ruby-callable bridge: Rubun.__erb_lookup_index(identifier) -> Integer idx or nil */
unsafe extern "C" fn rubun_rb_erb_lookup(_self: VALUE, identifier: VALUE) -> VALUE {
    let idx = rubun_erb_lookup_index_by_identifier(identifier);
    if idx < 0 {
        return QNIL;
    }
    int2fix(idx as i64)
}

/* Ruby-callable bridge: Rubun.__erb_strict_keys(idx) -> Array of Symbols or nil */
unsafe extern "C" fn rubun_rb_erb_strict_keys(_self: VALUE, idx_v: VALUE) -> VALUE {
    if !fixnum_p(idx_v) {
        return QNIL;
    }
    let idx = fix2long(idx_v) as c_int;
    if idx < 0 || idx >= rubun_erb_count {
        return QNIL;
    }
    let has_strict = (*rubun_erb_entry_ptr(idx)).has_strict_locals;
    let csv = (*rubun_erb_entry_ptr(idx)).strict_keys_csv;
    if has_strict == 0 {
        return QNIL;
    }
    let ary = rb_ary_new();
    if !csv.is_null() && *csv != 0 {
        let mut p = csv;
        while *p != 0 {
            let comma = libc::strchr(p, b',' as c_int) as *const c_char;
            let len = if !comma.is_null() {
                comma.offset_from(p) as c_long
            } else {
                libc::strlen(p) as c_long
            };
            if len > 0 {
                rb_ary_push(ary, id2sym(rb_intern2(p, len)));
            }
            if comma.is_null() {
                break;
            }
            p = comma.add(1);
        }
    }
    rb_obj_freeze(ary);
    ary
}

/// Zero-copy nested partial streaming directly into an existing parent AOT OutputBuffer + raw_buf!
/// Returns QNIL on success (caller skips append), or QUNDEF on fallback (strict locals, capture swap, etc.).
pub unsafe fn rubun_erb_render_partial_into(
    idx: c_int,
    view: VALUE,
    tmpl: VALUE,
    locals: VALUE,
    dst_ob: VALUE,
    dst_raw: VALUE,
) -> VALUE {
    rubun_erb_render_partial_into_ex(idx, view, tmpl, locals, ptr::null(), dst_ob, dst_raw)
}

pub unsafe fn rubun_erb_render_partial_into_stack(
    idx: c_int,
    view: VALUE,
    tmpl: VALUE,
    stack_locals: *const RubunErbStackLocals,
    dst_ob: VALUE,
    dst_raw: VALUE,
) -> VALUE {
    rubun_erb_render_partial_into_ex(idx, view, tmpl, QUNDEF, stack_locals, dst_ob, dst_raw)
}

unsafe fn rubun_erb_render_partial_into_ex(
    idx: c_int,
    view: VALUE,
    tmpl: VALUE,
    locals: VALUE,
    stack_locals: *const RubunErbStackLocals,
    dst_ob: VALUE,
    dst_raw: VALUE,
) -> VALUE {
    if idx < 0 || idx >= rubun_erb_count || nil_p(dst_raw) {
        return QUNDEF;
    }
    let e = rubun_erb_entry_ptr(idx);
    let fn_ptr = match (*e).fn_ptr {
        Some(f) if ((*e).uses_yield & 1) == 0 => f,
        _ => return QUNDEF,
    };

    static mut ivc_ob: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_vp: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ct: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_tvp: RubunIvarCache = RubunIvarCache::new();

    // Guard against capture { ... } swapping @output_buffer away from dst_ob!
    if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ob), view, id_ivar_output_buffer) != dst_ob {
        return QUNDEF;
    }

    let old_vp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path);
    let old_ct = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ct), view, id_ivar_current_template);

    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_ct), view, id_ivar_current_template, tmpl);
    let tvp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_tvp), tmpl, id_ivar_virtual_path);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path, tvp);

    let ctx = RubunErbCallCtx {
        fn_ptr,
        view,
        locals,
        buffer: dst_ob,
        raw_buf: dst_raw,
        stack_locals,
    };
    let mut state: c_int = 0;
    let res = rb_protect(
        rubun_erb_call_body,
        &ctx as *const RubunErbCallCtx as VALUE,
        &mut state,
    );

    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path, old_vp);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_ct), view, id_ivar_current_template, old_ct);

    if state != 0 {
        rb_jump_tag(state);
    }
    if res == QUNDEF {
        return QUNDEF;
    }
    QNIL
}

/// Direct Rust bridge for fast_wave13 RenderingHelper#render partial fastpath.
/// Returns QUNDEF on strict-locals fallback or invalid idx; otherwise returns SafeBuffer.
pub unsafe fn rubun_erb_render_partial_direct(
    idx: c_int,
    view: VALUE,
    tmpl: VALUE,
    locals: VALUE,
) -> VALUE {
    if idx < 0 || idx >= rubun_erb_count {
        return QUNDEF;
    }
    let e = rubun_erb_entry_ptr(idx);
    if ((*e).uses_yield & 1) != 0 || (*e).fn_ptr.is_none() {
        return QUNDEF;
    }
    let ob = rubun_erb_new_output_buffer((*e).high_water);
    let res = rubun_erb_exec_protected(e, view, tmpl, locals, ob, 1);
    if res == QUNDEF {
        return QUNDEF;
    }
    if !special_const_p(res) && rbasic_class(res) == rubun_cOutputBuffer {
        static mut ivc_raw_d: RubunIvarCache = RubunIvarCache::new();
        let raw = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_raw_d), res, id_ivar_raw_buffer);
        if rb_type_p(raw, RUBY_T_STRING) && !nil_p(rubun_cSafeBuffer) {
            let sb = rb_obj_alloc(rubun_cSafeBuffer);
            rb_str_replace(sb, raw);
            return sb;
        }
        return rb_funcallv(res, rubun_id_to_s, 0, ptr::null());
    }
    res
}

pub unsafe fn rubun_erb_uses_yield_idx(idx: c_int) -> bool {
    if idx < 0 || idx >= rubun_erb_count {
        return true;
    }
    ((*rubun_erb_entry_ptr(idx)).uses_yield & 1) != 0
}

/* Ruby-callable bridge: Rubun.__erb_render_aot(idx, view, tmpl, locals, buffer, add_to_stack, &block)
 * Executes an AOT-compiled ERB template directly in Rust!
 * Returns :_rubun_fallback if strict_locals validation fails (caller falls back to Rails super!).
 */
unsafe extern "C" fn rubun_rb_erb_render_aot(
    argc: c_int,
    argv: *mut VALUE,
    _self: VALUE,
) -> VALUE {
    if argc < 5 {
        return rubun_sym_fallback;
    }
    let idx = fix2long(*argv.offset(0)) as c_int;
    if idx < 0 || idx >= rubun_erb_count {
        return rubun_sym_fallback;
    }
    let view = *argv.offset(1);
    let tmpl = *argv.offset(2);
    let locals = *argv.offset(3);
    let buffer = *argv.offset(4);
    let add_to_stack: c_int = if argc >= 6 {
        if rtest(*argv.offset(5)) { 1 } else { 0 }
    } else {
        1
    };

    let e = rubun_erb_entry_ptr(idx);
    if !nil_p(buffer) {
        let res = rubun_erb_exec_protected(e, view, tmpl, locals, buffer, add_to_stack);
        if res == QUNDEF {
            return rubun_sym_fallback;
        }
        return QNIL;
    }
    let ob = rubun_erb_new_output_buffer((*e).high_water);
    let res = rubun_erb_exec_protected(e, view, tmpl, locals, ob, add_to_stack);
    if res == QUNDEF {
        return rubun_sym_fallback;
    }
    if !special_const_p(res) && rbasic_class(res) == rubun_cOutputBuffer {
        static mut ivc_raw: RubunIvarCache = RubunIvarCache::new();
        let raw = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_raw), res, id_ivar_raw_buffer);
        if rb_type_p(raw, RUBY_T_STRING) && !nil_p(rubun_cSafeBuffer) {
            let sb = rb_obj_alloc(rubun_cSafeBuffer);
            rb_str_replace(sb, raw);
            return sb;
        }
        return rb_funcallv(res, rubun_id_to_s, 0, ptr::null());
    }
    res
}

/* Ruby-callable bridge: Rubun.__erb_stream_collection(idx, view, tmpl, locals, items_ary, as_sym, counter_sym, iter_sym, partial_iter, pass_counter, pass_iter)
 * Streams ALL items of a homogeneous collection directly into ONE single pre-sized OutputBuffer!
 * Eliminates N-1 OutputBuffer allocs, N-1 SafeBuffer allocs, N-1 RenderedTemplate allocs,
 * N-1 Notifications.instrument calls, and the final 150KB RenderedCollection#body join copy!
 */
unsafe extern "C" fn rubun_rb_erb_stream_collection(
    argc: c_int,
    argv: *mut VALUE,
    _self: VALUE,
) -> VALUE {
    if argc < 11 {
        return QNIL;
    }
    let idx = fix2long(*argv.offset(0)) as c_int;
    let view = *argv.offset(1);
    let tmpl = *argv.offset(2);
    let locals = *argv.offset(3);
    let items = *argv.offset(4);
    let as_sym = *argv.offset(5);
    let counter_sym = *argv.offset(6);
    let iter_sym = *argv.offset(7);
    let partial_iter = *argv.offset(8);
    let pass_counter = rtest(*argv.offset(9));
    let pass_iter = rtest(*argv.offset(10));

    if idx < 0
        || idx >= rubun_erb_count
        || !rb_type_p(items, RUBY_T_ARRAY)
        || !rb_type_p(locals, RUBY_T_HASH)
    {
        return QNIL;
    }
    let e = rubun_erb_entry_ptr(idx);
    let fn_ptr = match (*e).fn_ptr {
        Some(f) => f,
        None => return QNIL,
    };
    let n = rarray_len(items);
    if n == 0 {
        return QNIL;
    }

    /* Pre-size ONE single OutputBuffer for the entire collection (capped at 256KB)! */
    let mut total_hint = (*e).high_water.saturating_mul(n as c_long);
    if total_hint > 262_144 {
        total_hint = 262_144;
    }
    let ob = rubun_erb_new_output_buffer(total_hint);
    let raw_buf = rubun_erb_output_buffer_raw(ob);

    static mut ivc_ob: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_vp: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ct: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_tvp: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_pi_idx: RubunIvarCache = RubunIvarCache::new();
    static mut id_ivar_index: ID = 0;
    if id_ivar_index == 0 {
        id_ivar_index = rb_intern(c"@index".as_ptr());
    }

    let old_ob = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ob), view, id_ivar_output_buffer);
    let old_vp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path);
    let old_ct = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ct), view, id_ivar_current_template);

    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_ct),
        view,
        id_ivar_current_template,
        tmpl,
    );
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_ob), view, id_ivar_output_buffer, ob);
    let tvp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_tvp), tmpl, id_ivar_virtual_path);
    rubun_ivar_set_ic(ptr::addr_of_mut!(ivc_vp), view, id_ivar_virtual_path, tvp);

    if pass_iter {
        rb_hash_aset(locals, iter_sym, partial_iter);
    }

    #[repr(C)]
    struct RubunErbStreamLoopCtx {
        fn_ptr: RubunErbFn,
        view: VALUE,
        locals: VALUE,
        ob: VALUE,
        raw_buf: VALUE,
        items: VALUE,
        as_sym: VALUE,
        counter_sym: VALUE,
        partial_iter: VALUE,
        n: isize,
        pass_counter: bool,
        pass_iter: bool,
        ivc_pi_idx: *mut RubunIvarCache,
        id_ivar_index: ID,
    }
    unsafe extern "C" fn rubun_erb_stream_loop_body(arg: VALUE) -> VALUE {
        let c = &*(arg as *const RubunErbStreamLoopCtx);
        for i in 0..c.n {
            let item = *rarray_const_ptr(c.items).offset(i);
            rb_hash_aset(c.locals, c.as_sym, item);
            if c.pass_counter {
                rb_hash_aset(c.locals, c.counter_sym, long2fix(i as i64));
            }
            if c.pass_iter {
                rubun_ivar_set_ic(
                    c.ivc_pi_idx,
                    c.partial_iter,
                    c.id_ivar_index,
                    long2fix(i as i64),
                );
            }
            let r = (c.fn_ptr)(c.view, c.locals, c.ob, c.raw_buf, ptr::null());
            if r == QUNDEF {
                return QUNDEF;
            }
        }
        QTRUE
    }

    let mut state: c_int = 0;
    let lctx = RubunErbStreamLoopCtx {
        fn_ptr,
        view,
        locals,
        ob,
        raw_buf,
        items,
        as_sym,
        counter_sym,
        partial_iter,
        n,
        pass_counter,
        pass_iter,
        ivc_pi_idx: ptr::addr_of_mut!(ivc_pi_idx),
        id_ivar_index,
    };
    let r = rb_protect(
        rubun_erb_stream_loop_body,
        &lctx as *const RubunErbStreamLoopCtx as VALUE,
        &mut state,
    );
    let fell_back = state == 0 && r == QUNDEF;

    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_ob),
        view,
        id_ivar_output_buffer,
        old_ob,
    );
    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_vp),
        view,
        id_ivar_virtual_path,
        old_vp,
    );
    rubun_ivar_set_ic(
        ptr::addr_of_mut!(ivc_ct),
        view,
        id_ivar_current_template,
        old_ct,
    );

    if state != 0 {
        rb_jump_tag(state);
    }
    if fell_back {
        return QNIL;
    }

    if !nil_p(raw_buf) && rb_type_p(raw_buf, RUBY_T_STRING) && n > 0 {
        let per_item = ((rstring_len(raw_buf) / n) + 64) as c_long;
        if per_item > (*e).high_water && per_item < 256 * 1024 {
            (*e).high_water = per_item;
        }
        if !nil_p(rubun_cSafeBuffer) {
            let sb = rb_obj_alloc(rubun_cSafeBuffer);
            rb_str_replace(sb, raw_buf);
            return sb;
        }
    }
    rb_funcallv(ob, rubun_id_to_s, 0, ptr::null())
}

unsafe extern "C" fn rubun_rb_erb_uses_yield_p(_self: VALUE, idx_v: VALUE) -> VALUE {
    if !fixnum_p(idx_v) {
        return QTRUE;
    }
    let idx = fix2long(idx_v) as c_int;
    if idx < 0 || idx >= rubun_erb_count {
        return QTRUE;
    }
    if ((*rubun_erb_entry_ptr(idx)).uses_yield & 1) != 0 {
        QTRUE
    } else {
        QFALSE
    }
}

unsafe extern "C" fn rubun_rb_erb_direct_layout_yield_p(_self: VALUE, idx_v: VALUE) -> VALUE {
    if !fixnum_p(idx_v) {
        return QFALSE;
    }
    let idx = fix2long(idx_v) as c_int;
    if idx < 0 || idx >= rubun_erb_count {
        return QFALSE;
    }
    if ((*rubun_erb_entry_ptr(idx)).uses_yield & 2) != 0 {
        QTRUE
    } else {
        QFALSE
    }
}

unsafe extern "C" fn rubun_rb_notif_quiet_p(_self: VALUE, event_name: VALUE) -> VALUE {
    if rubun_notif_has_no_subscribers(event_name) != 0 {
        QTRUE
    } else {
        QFALSE
    }
}

/* ── Ruby hook installed on ActionView::Template, PartialRenderer & CollectionRenderer ── */
const RUBUN_ERB_HOOK_RB: &std::ffi::CStr = cr#"# frozen_string_literal: true
if defined?(::ActionView::Template) && ::Rubun.respond_to?(:__erb_lookup_index)
  module ::RubunErbTemplatePatch
    def _rubun_aot_index
      if defined?(@_rubun_aot_idx)
        return @_rubun_aot_idx unless @_rubun_reloading && @_rubun_aot_idx
        return ::Rubun.__erb_mtime_ok?(@_rubun_aot_idx, @identifier) ? @_rubun_aot_idx : nil
      end
      if ActionView::Template.respond_to?(:frozen_string_literal) && ActionView::Template.frozen_string_literal
        return @_rubun_aot_idx = nil
      end
      idx = ::Rubun.__erb_lookup_index(@identifier)
      @_rubun_reloading = defined?(Rails) && Rails.respond_to?(:application) && !!Rails.application&.config&.enable_reloading
      if idx && @_rubun_reloading && !::Rubun.__erb_mtime_ok?(idx, @identifier)
        idx = nil
      end
      @_rubun_aot_idx = idx
    end

    def render(view, locals, buffer = nil, implicit_locals: [], add_to_stack: true, &block)
      idx = _rubun_aot_index
      if idx
        if strict_locals?
          @strict_local_keys ||= ::Rubun.__erb_strict_keys(idx)
          if @strict_local_keys && !implicit_locals.empty?
            locals_to_ignore = implicit_locals - @strict_local_keys
            locals.except!(*locals_to_ignore) unless locals_to_ignore.empty?
          end
        end
        if ::Rubun.__erb_notif_quiet?('!render_template.action_view')
          begin
            res = ::Rubun.__erb_render_aot(idx, view, self, locals, buffer, add_to_stack, &block)
            return res unless res.equal?(:_rubun_fallback)
          rescue => e
            handle_render_error(view, e)
          end
        else
          begin
            res = instrument_render_template do
              ::Rubun.__erb_render_aot(idx, view, self, locals, buffer, add_to_stack, &block)
            end
            return res unless res.equal?(:_rubun_fallback)
          rescue => e
            handle_render_error(view, e)
          end
        end
      end
      super
    end
  end
  unless ::ActionView::Template.ancestors.include?(::RubunErbTemplatePatch)
    ::ActionView::Template.prepend(::RubunErbTemplatePatch)
  end

  if defined?(::ActionView::PartialRenderer)
    module ::RubunErbPartialPatch
      def render_partial_template(view, locals, template, layout, block)
        if !layout && !block && (idx = template._rubun_aot_index) &&
           ::Rubun.__erb_notif_quiet?('!render_template.action_view')
          if template.strict_locals?
            sk = template.instance_variable_get(:@strict_local_keys) || ::Rubun.__erb_strict_keys(idx)
            template.instance_variable_set(:@strict_local_keys, sk)
          end
          needs_yield = ::Rubun.__erb_uses_yield?(idx)
          if ::Rubun.__erb_notif_quiet?('render_partial.action_view')
            begin
              content = if needs_yield
                ::Rubun.__erb_render_aot(idx, view, template, locals, nil, true) { |*name| view._layout_for(*name) }
              else
                ::Rubun.__erb_render_aot(idx, view, template, locals, nil, true)
              end
              return build_rendered_template(content, template) unless content.equal?(:_rubun_fallback)
            rescue => e
              template.send(:handle_render_error, view, e)
            end
          else
            res = ActiveSupport::Notifications.instrument('render_partial.action_view', identifier: template.identifier, layout: nil, locals: locals) do |payload|
              begin
                content = if needs_yield
                  ::Rubun.__erb_render_aot(idx, view, template, locals, nil, true) { |*name| view._layout_for(*name) }
                else
                  ::Rubun.__erb_render_aot(idx, view, template, locals, nil, true)
                end
                if content.equal?(:_rubun_fallback)
                  :_rubun_fallback
                else
                  payload[:cache_hit] = view.view_renderer.cache_hits[template.virtual_path]
                  build_rendered_template(content, template)
                end
              rescue => e
                template.send(:handle_render_error, view, e)
              end
            end
            return res unless res.equal?(:_rubun_fallback)
          end
        end
        super
      end
    end
    unless ::ActionView::PartialRenderer.ancestors.include?(::RubunErbPartialPatch)
      ::ActionView::PartialRenderer.prepend(::RubunErbPartialPatch)
    end
  end

  if defined?(::ActionView::CollectionRenderer)
    module ::RubunErbCollectionPatch
      def render_collection(collection, view, path, template, layout, block)
        if template && !layout && !block && !@options[:cached] && !@options.key?(:spacer_template) &&
           (idx = template._rubun_aot_index) && !::Rubun.__erb_uses_yield?(idx) &&
           ::Rubun.__erb_notif_quiet?('!render_template.action_view')
          collection.preload! if collection.respond_to?(:preload!)
          items = collection.instance_variable_get(:@collection)
          items = items.to_a unless items.is_a?(Array)
          return ::ActionView::AbstractRenderer::RenderedCollection.empty(@lookup_context.formats.first) if items.empty?
          vars = collection.instance_variable_get(:@variables)
          if vars.is_a?(Array) && vars.length == 3
            as_sym, counter_sym, iter_sym = vars[0], vars[1], vars[2]
            locals = @locals.dup
            pass_counter = true
            pass_iter = true
            if template.strict_locals?
              sk = template.instance_variable_get(:@strict_local_keys) || ::Rubun.__erb_strict_keys(idx)
              template.instance_variable_set(:@strict_local_keys, sk)
              if sk
                pass_counter = sk.include?(counter_sym)
                pass_iter    = sk.include?(iter_sym)
              end
            end
            pi = ::ActionView::PartialIteration.new(items.length)
            run_stream = lambda do
              begin
                body = ::Rubun.__erb_stream_collection(idx, view, template, locals, items, as_sym, counter_sym, iter_sym, pi, pass_counter, pass_iter)
                body ? build_rendered_template(body, template) : :_rubun_fallback
              rescue => e
                template.send(:handle_render_error, view, e)
              end
            end
            if ::Rubun.__erb_notif_quiet?('render_collection.action_view')
              res = run_stream.call
              return res unless res.equal?(:_rubun_fallback)
            else
              res = ActiveSupport::Notifications.instrument('render_collection.action_view', identifier: template.identifier, layout: nil, count: items.length) { run_stream.call }
              return res unless res.equal?(:_rubun_fallback)
            end
          end
        end
        super
      end
    end
    unless ::ActionView::CollectionRenderer.ancestors.include?(::RubunErbCollectionPatch)
      ::ActionView::CollectionRenderer.prepend(::RubunErbCollectionPatch)
    end
  end

  if defined?(::ActionView::TemplateRenderer) && defined?(::ActionView::OutputFlow)
    module ::RubunErbTemplateRendererPatch
      def render_template(view, template, layout_name, locals)
        if layout_name &&
           instance_of?(::ActionView::TemplateRenderer) &&
           template.is_a?(::ActionView::Template) &&
           (t_idx = template._rubun_aot_index) &&
           !::Rubun.__erb_uses_yield?(t_idx) &&
           !template.strict_locals? &&
           view.view_flow.instance_of?(::ActionView::OutputFlow) &&
           !view.view_flow.content.key?(:layout) &&
           ::Rubun.__erb_notif_quiet?('!render_template.action_view')
          layout = find_layout(layout_name, locals.keys, [formats.first])
          if layout &&
             layout.is_a?(::ActionView::Template) &&
             (l_idx = layout._rubun_aot_index) &&
             !layout.strict_locals? &&
             ::Rubun.__erb_direct_layout_yield?(l_idx)
            inner_buf = ::Rubun.__erb_acquire_layout_buf(t_idx)
            begin
              quiet_l = ::Rubun.__erb_notif_quiet?('render_layout.action_view')
              quiet_t = ::Rubun.__erb_notif_quiet?('render_template.action_view')
              if quiet_l && quiet_t
                ok = begin
                  ::Rubun.__erb_render_to_raw(t_idx, view, template, locals, inner_buf)
                rescue => e
                  template.send(:handle_render_error, view, e)
                end
                body = if ok.equal?(:_rubun_fallback)
                  :_rubun_fallback
                else
                  begin
                    ::Rubun.__erb_render_layout_from_raw(l_idx, view, layout, locals, inner_buf) { |*name| view._layout_for(*name) }
                  rescue => e
                    layout.send(:handle_render_error, view, e)
                  end
                end
              else
                run_inner = lambda do
                  begin
                    ::Rubun.__erb_render_to_raw(t_idx, view, template, locals, inner_buf)
                  rescue => e
                    template.send(:handle_render_error, view, e)
                  end
                end
                run_both = lambda do
                  ok = if quiet_t
                    run_inner.call
                  else
                    ActiveSupport::Notifications.instrument(
                      'render_template.action_view',
                      identifier: template.identifier,
                      layout: layout.virtual_path,
                      locals: locals
                    ) { run_inner.call }
                  end
                  return :_rubun_fallback if ok.equal?(:_rubun_fallback)
                  begin
                    ::Rubun.__erb_render_layout_from_raw(l_idx, view, layout, locals, inner_buf) { |*name| view._layout_for(*name) }
                  rescue => e
                    layout.send(:handle_render_error, view, e)
                  end
                end
                body = if quiet_l
                  run_both.call
                else
                  ActiveSupport::Notifications.instrument('render_layout.action_view', identifier: layout.identifier) { run_both.call }
                end
              end
              return build_rendered_template(body, template) unless body.equal?(:_rubun_fallback)
            ensure
              ::Rubun.__erb_release_layout_buf(inner_buf)
            end
          end
        end
        super
      end
    end
    unless ::ActionView::TemplateRenderer.ancestors.include?(::RubunErbTemplateRendererPatch)
      ::ActionView::TemplateRenderer.prepend(::RubunErbTemplateRendererPatch)
    end
  end
end
"#;

/* ── Section 6: Installer called from rubun_install_rails_fastpaths() ───── */

pub unsafe fn rubun_erb_install_fastpaths() {
    static mut ids_inited: bool = false;
    if !ids_inited {
        ids_inited = true;
        rubun_pin_static(ptr::addr_of_mut!(rubun_cOutputBuffer));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cTagBuilder));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mTagHelper));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cBigDecimal));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cJourneyFmt));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cJourneyParam));
        rubun_pin_static(ptr::addr_of_mut!(rubun_journey_escape_segment));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cRouteSet));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cLazyRouteSet));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cUrlHelper));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mFormOptionsHelper));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mControllerHelper));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mARRead_erb));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mARPrimaryKey_erb));
        rubun_pin_static(ptr::addr_of_mut!(rubun_rs_PATH));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cFanout));
        rubun_pin_static(ptr::addr_of_mut!(rubun_mNotif));
        rubun_pin_static(ptr::addr_of_mut!(rubun_erb_path_hash));
        rubun_pin_static(ptr::addr_of_mut!(rubun_erb_app_prefix));
        rubun_pin_static(ptr::addr_of_mut!(rubun_tag_ok_klasses));
        rubun_pin_static(ptr::addr_of_mut!(rubun_route_plan_helpers));
        rubun_pin_static(ptr::addr_of_mut!(rubun_route_plan_rx_pool));
        rubun_pin_static(ptr::addr_of_mut!(rubun_url_ctx_objs));
        rubun_pin_static(ptr::addr_of_mut!(rubun_opt_sel_klasses));
        rubun_erb_init_enc_indices();
        rubun_init_uri_luts();

        fstr_ad_routes = rb_utf8_str_new(c"action_dispatch.routes".as_ptr(), 22);
        rb_obj_freeze(fstr_ad_routes);
        rubun_pin_static(ptr::addr_of_mut!(fstr_ad_routes));
        fstr_script_name = rb_utf8_str_new(c"SCRIPT_NAME".as_ptr(), 11);
        rb_obj_freeze(fstr_script_name);
        rubun_pin_static(ptr::addr_of_mut!(fstr_script_name));
        fstr_orig_script_name = rb_utf8_str_new(c"ORIGINAL_SCRIPT_NAME".as_ptr(), 20);
        rb_obj_freeze(fstr_orig_script_name);
        rubun_pin_static(ptr::addr_of_mut!(fstr_orig_script_name));

        id_ivar_html_unsafe = rb_intern(c"@html_unsafe".as_ptr());
        id_ivar_raw_buffer = rb_intern(c"@raw_buffer".as_ptr());
        id_ivar_route = rb_intern(c"@route".as_ptr());
        id_ivar_options = rb_intern(c"@options".as_ptr());
        id_ivar_required_parts = rb_intern(c"@required_parts".as_ptr());
        id_ivar_segment_keys = rb_intern(c"@segment_keys".as_ptr());
        id_ivar_arg_size = rb_intern(c"@arg_size".as_ptr());
        id_ivar_path_formatter = rb_intern(c"@path_formatter".as_ptr());
        id_ivar_parts = rb_intern(c"@parts".as_ptr());
        id_ivar_path = rb_intern(c"@path".as_ptr());
        id_ivar_requirements = rb_intern(c"@requirements".as_ptr());
        id_ivar_defaults = rb_intern(c"@defaults".as_ptr());
        id_ivar_relative_url_root = rb_intern(c"@relative_url_root".as_ptr());
        id_ivar_default_url_options = rb_intern(c"@default_url_options".as_ptr());
        id_ivar__routes = rb_intern(c"@_routes".as_ptr());
        id_ivar__controller = rb_intern(c"@_controller".as_ptr());
        id_ivar__request = rb_intern(c"@_request".as_ptr());
        id_ivar__url_options = rb_intern(c"@_url_options".as_ptr());
        id_ivar_env = rb_intern(c"@env".as_ptr());
        id_ivar_primary_key_erb = rb_intern(c"@primary_key".as_ptr());
        id_ivar_output_buffer = rb_intern(c"@output_buffer".as_ptr());
        id_ivar_virtual_path = rb_intern(c"@virtual_path".as_ptr());
        id_ivar_current_template = rb_intern(c"@current_template".as_ptr());

        id_html_safe_p = rb_intern(c"html_safe?".as_ptr());
        id_html_safe = rb_intern(c"html_safe".as_ptr());
        id_to_json = rb_intern(c"to_json".as_ptr());
        id_to_param = rb_intern(c"to_param".as_ptr());
        id_to_key = rb_intern(c"to_key".as_ptr());
        id_to_model = rb_intern(c"to_model".as_ptr());
        id_model_name = rb_intern(c"model_name".as_ptr());
        id_param_key = rb_intern(c"param_key".as_ptr());
        id_m_id_erb = rb_intern(c"id".as_ptr());
        id__read_attribute_erb = rb_intern(c"_read_attribute".as_ptr());
        id_url_options = rb_intern(c"url_options".as_ptr());
        id_optimize_routes_p = rb_intern(c"optimize_routes_generation?".as_ptr());
        id__routes = rb_intern(c"_routes".as_ptr());
        id_default_url_options = rb_intern(c"default_url_options".as_ptr());
        id_m_controller = rb_intern(c"controller".as_ptr());
        id_m_routes = rb_intern(c"routes".as_ptr());
        id_m_script_name = rb_intern(c"script_name".as_ptr());
        id_m_original_script_name = rb_intern(c"original_script_name".as_ptr());
        id_m_engine_script_name = rb_intern(c"engine_script_name".as_ptr());
        id_required_parts = rb_intern(c"required_parts".as_ptr());
        id_reqs_missing_keys_check = rb_intern(c"requirements_for_missing_keys_check".as_ptr());
        id_match_p = rb_intern(c"match?".as_ptr());
        id_m_source_rx = rb_intern(c"source".as_ptr());
        sym_escape = id2sym(rb_intern(c"escape".as_ptr()));
        sym_datetime = id2sym(rb_intern(c"datetime".as_ptr()));
        sym_length = id2sym(rb_intern(c"length".as_ptr()));
        sym_omission = id2sym(rb_intern(c"omission".as_ptr()));
        fstr_format_key = rb_str_new_frozen(rb_utf8_str_new_cstr(c"format".as_ptr()));
        fstr_datetime_key = rb_str_new_frozen(rb_utf8_str_new_cstr(c"datetime".as_ptr()));
        rubun_gc_pin(fstr_format_key);
        rubun_gc_pin(fstr_datetime_key);
        id_m_iso8601_erb = rb_intern(c"iso8601".as_ptr());
        id_m_xmlschema_erb = rb_intern(c"xmlschema".as_ptr());
        id_m_truncate_erb = rb_intern(c"truncate".as_ptr());
        id_option_text_and_value = rb_intern(c"option_text_and_value".as_ptr());
        id_option_html_attributes = rb_intern(c"option_html_attributes".as_ptr());
        id_option_value_selected_p = rb_intern(c"option_value_selected?".as_ptr());
        id_extract_selected_and_disabled = rb_intern(c"extract_selected_and_disabled".as_ptr());
        id_m_option = rb_intern(c"option".as_ptr());
        id_tag_builder_m = rb_intern(c"tag_builder".as_ptr());
        // Wave 28: Register ALL runtime guard IDs in dedicated `rubun_guard_ids` (ZERO `rubun_aot_ids` pollution!)
        for &wid in &[
            id_to_model,
            id_to_key,
            id_m_id_erb,
            id__read_attribute_erb,
            id_url_options,
            id_optimize_routes_p,
            id__routes,
            id_default_url_options,
            id_m_controller,
            id_m_routes,
            id_m_script_name,
            id_m_original_script_name,
            id_m_engine_script_name,
            id_option_text_and_value,
            id_option_html_attributes,
            id_option_value_selected_p,
            id_extract_selected_and_disabled,
            id_tag_builder_m,
            id_m_option,
            id_m_iso8601_erb,
            id_m_xmlschema_erb,
            id_m_truncate_erb,
        ] {
            rubun_guard_id_add(wid);
        }
        id_notifier_ivar = rb_intern(c"@notifier".as_ptr());
        id_listening = rb_intern(c"listening?".as_ptr());

        sym_trailing_slash = id2sym(rb_intern(c"trailing_slash".as_ptr()));
        sym_original_script_name = id2sym(rb_intern(c"original_script_name".as_ptr()));
        sym_script_name = id2sym(rb_intern(c"script_name".as_ptr()));
        sym_params = id2sym(rb_intern(c"params".as_ptr()));
        sym_anchor = id2sym(rb_intern(c"anchor".as_ptr()));
        sym_format = id2sym(rb_intern(c"format".as_ptr()));
        rubun_sym_fallback = id2sym(rb_intern(c"_rubun_fallback".as_ptr()));
    }

    /* Cache BigDecimal if loaded */
    let id_bd = rb_intern(c"BigDecimal".as_ptr());
    if nil_p(rubun_cBigDecimal)
        && rb_const_defined_at(rb_cObject, id_bd) != 0
        && nil_p(rb_autoload_p(rb_cObject, id_bd))
    {
        rubun_cBigDecimal = rb_const_get_at(rb_cObject, id_bd);
    }

    /* ActiveSupport::SafeBuffer + ERB::Util + Notifications cache */
    let id_as = rb_intern(c"ActiveSupport".as_ptr());
    if rb_const_defined_at(rb_cObject, id_as) != 0 && nil_p(rb_autoload_p(rb_cObject, id_as)) {
        let mAS = rb_const_get_at(rb_cObject, id_as);
        if rb_type_p(mAS, RUBY_T_MODULE) {
            let id_sb = rb_intern(c"SafeBuffer".as_ptr());
            if rb_const_defined_at(mAS, id_sb) != 0 && nil_p(rb_autoload_p(mAS, id_sb)) {
                rubun_cSafeBuffer = rb_const_get_at(mAS, id_sb);
                if rb_type_p(rubun_cSafeBuffer, RUBY_T_CLASS) {
                    rubun_define_rt_method(
                        rb_cObject,
                        c"html_safe?".as_ptr(),
                        rubun_obj_html_safe_p as *const c_void,
                        0,
                        rubun_obj_html_safe_p as *const c_void as *mut c_void,
                        0,
                        0,
                        0,
                    );
                    rubun_define_rt_method(
                        rubun_cSafeBuffer,
                        c"html_safe?".as_ptr(),
                        rubun_sb_html_safe_p as *const c_void,
                        0,
                        rubun_sb_html_safe_p as *const c_void as *mut c_void,
                        0,
                        0,
                        0,
                    );
                    rubun_define_rt_method(
                        rubun_cSafeBuffer,
                        c"to_s".as_ptr(),
                        rubun_sb_to_s as *const c_void,
                        0,
                        rubun_sb_to_s as *const c_void as *mut c_void,
                        0,
                        0,
                        0,
                    );
                }
            }
            let id_ce = rb_intern(c"CoreExt".as_ptr());
            if rb_const_defined_at(mAS, id_ce) != 0 && nil_p(rb_autoload_p(mAS, id_ce)) {
                let mCE = rb_const_get_at(mAS, id_ce);
                let id_eu = rb_intern(c"ERBUtil".as_ptr());
                if rb_type_p(mCE, RUBY_T_MODULE)
                    && rb_const_defined_at(mCE, id_eu) != 0
                    && nil_p(rb_autoload_p(mCE, id_eu))
                {
                    let mEU = rb_const_get_at(mCE, id_eu);
                    id_orig_erb_unwrapped = rb_intern(c"_rubun_orig_erb_unwrapped".as_ptr());
                    let id_unwrapped = rb_intern(c"unwrapped_html_escape".as_ptr());
                    if rb_type_p(mEU, RUBY_T_MODULE)
                        && !rubun_orig_installed(mEU, id_orig_erb_unwrapped)
                        && rb_method_boundp(mEU, id_unwrapped, 0) != 0
                    {
                        rubun_alias_once(mEU, id_orig_erb_unwrapped, id_unwrapped);
                        rubun_define_rt_method(
                            mEU,
                            c"unwrapped_html_escape".as_ptr(),
                            rubun_erb_unwrapped_html_escape as *const c_void,
                            1,
                            rubun_erb_unwrapped_html_escape as *const c_void as *mut c_void,
                            1,
                            0,
                            0,
                        );
                        rubun_define_rt_method(
                            mEU,
                            c"html_escape".as_ptr(),
                            rubun_erb_html_escape as *const c_void,
                            1,
                            rubun_erb_html_escape as *const c_void as *mut c_void,
                            1,
                            0,
                            0,
                        );
                        rubun_define_rt_method(
                            mEU,
                            c"h".as_ptr(),
                            rubun_erb_html_escape as *const c_void,
                            1,
                            rubun_erb_html_escape as *const c_void as *mut c_void,
                            1,
                            0,
                            0,
                        );
                    }
                }
            }
            let id_notif = rb_intern(c"Notifications".as_ptr());
            if rb_const_defined_at(mAS, id_notif) != 0 && nil_p(rb_autoload_p(mAS, id_notif)) {
                rubun_mNotif = rb_const_get_at(mAS, id_notif);
                let id_fo = rb_intern(c"Fanout".as_ptr());
                if rb_type_p(rubun_mNotif, RUBY_T_MODULE)
                    && rb_const_defined_at(rubun_mNotif, id_fo) != 0
                    && nil_p(rb_autoload_p(rubun_mNotif, id_fo))
                {
                    rubun_cFanout = rb_const_get_at(rubun_mNotif, id_fo);
                }
            }
        }
    }

    /* ERB::Util.unwrapped_html_escape, html_escape, h, xml_name_escape */
    let id_erb = rb_intern(c"ERB".as_ptr());
    if rb_const_defined_at(rb_cObject, id_erb) != 0 && nil_p(rb_autoload_p(rb_cObject, id_erb)) {
        let cERB = rb_const_get_at(rb_cObject, id_erb);
        let id_util = rb_intern(c"Util".as_ptr());
        if rb_type_p(cERB, RUBY_T_CLASS)
            && rb_const_defined_at(cERB, id_util) != 0
            && nil_p(rb_autoload_p(cERB, id_util))
        {
            let mUtil = rb_const_get_at(cERB, id_util);
            id_orig_erb_unwrapped = rb_intern(c"_rubun_orig_erb_unwrapped".as_ptr());
            let id_unwrapped = rb_intern(c"unwrapped_html_escape".as_ptr());
            if rb_type_p(mUtil, RUBY_T_MODULE)
                && !rubun_orig_installed(mUtil, id_orig_erb_unwrapped)
                && rb_method_boundp(mUtil, id_unwrapped, 0) != 0
            {
                rubun_alias_once(mUtil, id_orig_erb_unwrapped, id_unwrapped);
                rubun_define_rt_method(
                    mUtil,
                    c"unwrapped_html_escape".as_ptr(),
                    rubun_erb_unwrapped_html_escape as *const c_void,
                    1,
                    rubun_erb_unwrapped_html_escape as *const c_void as *mut c_void,
                    1,
                    0,
                    0,
                );
                rubun_define_rt_method(
                    mUtil,
                    c"html_escape".as_ptr(),
                    rubun_erb_html_escape as *const c_void,
                    1,
                    rubun_erb_html_escape as *const c_void as *mut c_void,
                    1,
                    0,
                    0,
                );
                rubun_define_rt_method(
                    mUtil,
                    c"h".as_ptr(),
                    rubun_erb_html_escape as *const c_void,
                    1,
                    rubun_erb_html_escape as *const c_void as *mut c_void,
                    1,
                    0,
                    0,
                );
                rb_define_singleton_method(
                    mUtil,
                    c"unwrapped_html_escape".as_ptr(),
                    rubun_erb_unwrapped_html_escape as *const c_void,
                    1,
                );
                rb_define_singleton_method(
                    mUtil,
                    c"html_escape".as_ptr(),
                    rubun_erb_html_escape as *const c_void,
                    1,
                );
                rb_define_singleton_method(
                    mUtil,
                    c"h".as_ptr(),
                    rubun_erb_html_escape as *const c_void,
                    1,
                );
                let s_util = rb_singleton_class(mUtil);
                rubun_register_rt_fast(
                    s_util,
                    id_unwrapped,
                    rubun_erb_unwrapped_html_escape as *const c_void as *mut c_void,
                    1,
                    0,
                );
                rubun_register_rt_fast(
                    s_util,
                    rb_intern(c"html_escape".as_ptr()),
                    rubun_erb_html_escape as *const c_void as *mut c_void,
                    1,
                    0,
                );
                rubun_register_rt_fast(
                    s_util,
                    rb_intern(c"h".as_ptr()),
                    rubun_erb_html_escape as *const c_void as *mut c_void,
                    1,
                    0,
                );
            }
            id_orig_xml_name_esc = rb_intern(c"_rubun_orig_xml_name_esc".as_ptr());
            let id_xne = rb_intern(c"xml_name_escape".as_ptr());
            if rb_type_p(mUtil, RUBY_T_MODULE)
                && !rubun_orig_installed(mUtil, id_orig_xml_name_esc)
                && rb_method_boundp(mUtil, id_xne, 0) != 0
            {
                rubun_alias_once(mUtil, id_orig_xml_name_esc, id_xne);
                rb_define_module_function(
                    mUtil,
                    c"xml_name_escape".as_ptr(),
                    rubun_xml_name_escape as *const c_void,
                    1,
                );
                rubun_register_rt_fast(
                    rb_singleton_class(mUtil),
                    id_xne,
                    rubun_xml_name_escape as *const c_void as *mut c_void,
                    1,
                    0,
                );
            }
        }
    }

    /* ActionView::OutputBuffer, TagBuilder, RecordIdentifier, Template */
    let id_av = rb_intern(c"ActionView".as_ptr());
    if rb_const_defined_at(rb_cObject, id_av) != 0 && nil_p(rb_autoload_p(rb_cObject, id_av)) {
        let mAV = rb_const_get_at(rb_cObject, id_av);
        if rb_type_p(mAV, RUBY_T_MODULE) {
            let id_av_base = rb_intern(c"Base".as_ptr());
            if nil_p(rubun_cActionViewBase)
                && rb_const_defined_at(mAV, id_av_base) != 0
                && nil_p(rb_autoload_p(mAV, id_av_base))
            {
                let c_avb = rb_const_get_at(mAV, id_av_base);
                if rb_type_p(c_avb, RUBY_T_CLASS) {
                    rubun_cActionViewBase = c_avb;
                }
            }
            let id_ob = rb_intern(c"OutputBuffer".as_ptr());
            if rb_const_defined_at(mAV, id_ob) != 0 && nil_p(rb_autoload_p(mAV, id_ob)) {
                let cOB = rb_const_get_at(mAV, id_ob);
                rubun_cOutputBuffer = cOB;
                id_orig_ob_safe_concat = rb_intern(c"_rubun_orig_ob_safe_concat".as_ptr());
                id_orig_ob_lshift = rb_intern(c"_rubun_orig_ob_lshift".as_ptr());
                id_orig_ob_safe_expr = rb_intern(c"_rubun_orig_ob_safe_expr".as_ptr());
                let id_safe_concat = rb_intern(c"safe_concat".as_ptr());
                let id_safe_expr = rb_intern(c"safe_expr_append=".as_ptr());
                if rb_type_p(cOB, RUBY_T_CLASS)
                    && !nil_p(rubun_cSafeBuffer)
                    && !rubun_orig_installed(cOB, id_orig_ob_safe_concat)
                    && rb_method_boundp(cOB, id_safe_concat, 0) != 0
                    && rb_method_boundp(cOB, rubun_id_lshift, 0) != 0
                    && rb_method_boundp(cOB, id_safe_expr, 0) != 0
                {
                    rubun_alias_once(cOB, id_orig_ob_safe_concat, id_safe_concat);
                    rubun_alias_once(cOB, id_orig_ob_lshift, rubun_id_lshift);
                    rubun_alias_once(cOB, id_orig_ob_safe_expr, id_safe_expr);
                    rubun_define_rt_method(
                        cOB,
                        c"safe_concat".as_ptr(),
                        rubun_ob_safe_concat as *const c_void,
                        1,
                        rubun_ob_safe_concat as *const c_void as *mut c_void,
                        1,
                        0,
                        0,
                    );
                    rubun_define_rt_method(
                        cOB,
                        c"safe_append=".as_ptr(),
                        rubun_ob_safe_concat as *const c_void,
                        1,
                        rubun_ob_safe_concat as *const c_void as *mut c_void,
                        1,
                        0,
                        0,
                    );
                    rubun_define_rt_method(
                        cOB,
                        c"<<".as_ptr(),
                        rubun_ob_lshift as *const c_void,
                        1,
                        rubun_ob_lshift as *const c_void as *mut c_void,
                        1,
                        0,
                        0,
                    );
                    rubun_define_rt_method(
                        cOB,
                        c"concat".as_ptr(),
                        rubun_ob_lshift as *const c_void,
                        1,
                        rubun_ob_lshift as *const c_void as *mut c_void,
                        1,
                        0,
                        0,
                    );
                    rubun_define_rt_method(
                        cOB,
                        c"append=".as_ptr(),
                        rubun_ob_lshift as *const c_void,
                        1,
                        rubun_ob_lshift as *const c_void as *mut c_void,
                        1,
                        0,
                        0,
                    );
                    rubun_define_rt_method(
                        cOB,
                        c"safe_expr_append=".as_ptr(),
                        rubun_ob_safe_expr_append as *const c_void,
                        1,
                        rubun_ob_safe_expr_append as *const c_void as *mut c_void,
                        1,
                        0,
                        0,
                    );
                }
            }

            /* ActionView::Helpers::TagHelper::TagBuilder, token_list/class_names,
             * OutputSafetyHelper#safe_join, and UrlHelper#link_to */
            let id_helpers = rb_intern(c"Helpers".as_ptr());
            if rb_const_defined_at(mAV, id_helpers) != 0 && nil_p(rb_autoload_p(mAV, id_helpers)) {
                let mHelpers = rb_const_get_at(mAV, id_helpers);
                if rb_type_p(mHelpers, RUBY_T_MODULE) {
                    /* ActionView::Helpers::OutputSafetyHelper#safe_join */
                    let id_osh = rb_intern(c"OutputSafetyHelper".as_ptr());
                    if rb_const_defined_at(mHelpers, id_osh) != 0
                        && nil_p(rb_autoload_p(mHelpers, id_osh))
                    {
                        let mOSH = rb_const_get_at(mHelpers, id_osh);
                        if rb_type_p(mOSH, RUBY_T_MODULE) {
                            rubun_mOutputSafetyHelper = mOSH;
                            id_orig_safe_join = rb_intern(c"_rubun_orig_safe_join".as_ptr());
                            let id_sj = rb_intern(c"safe_join".as_ptr());
                            if !fast_skipped("av_safe_join")
                                && !rubun_orig_installed(mOSH, id_orig_safe_join)
                                && rb_method_boundp(mOSH, id_sj, 0) != 0
                                && stock_method(
                                    mOSH,
                                    id_sj,
                                    b"/action_view/helpers/output_safety_helper.rb",
                                )
                            {
                                rubun_alias_once(mOSH, id_orig_safe_join, id_sj);
                                rubun_define_rt_method(
                                    mOSH,
                                    c"safe_join".as_ptr(),
                                    rubun_av_safe_join as *const c_void,
                                    -1,
                                    rubun_av_safe_join as *const c_void as *mut c_void,
                                    -1,
                                    0,
                                    0,
                                );
                            }
                        }
                    }

                    /* ActionView::Helpers::TagHelper + TagBuilder */
                    let id_th = rb_intern(c"TagHelper".as_ptr());
                    if rb_const_defined_at(mHelpers, id_th) != 0
                        && nil_p(rb_autoload_p(mHelpers, id_th))
                    {
                        let mTH = rb_const_get_at(mHelpers, id_th);
                        rubun_mTagHelper = mTH;
                        if rb_type_p(mTH, RUBY_T_MODULE) {
                            id_orig_token_list = rb_intern(c"_rubun_orig_token_list".as_ptr());
                            id_orig_class_names = rb_intern(c"_rubun_orig_class_names".as_ptr());
                            let id_tl = rb_intern(c"token_list".as_ptr());
                            let id_cn = rb_intern(c"class_names".as_ptr());
                            if !fast_skipped("av_token_list")
                                && !rubun_orig_installed(mTH, id_orig_token_list)
                                && rb_method_boundp(mTH, id_tl, 0) != 0
                                && stock_method(mTH, id_tl, b"/action_view/helpers/tag_helper.rb")
                            {
                                rubun_alias_once(mTH, id_orig_token_list, id_tl);
                                rubun_define_rt_method(
                                    mTH,
                                    c"token_list".as_ptr(),
                                    rubun_av_token_list as *const c_void,
                                    -1,
                                    rubun_av_token_list_fast as *const c_void as *mut c_void,
                                    -1,
                                    0,
                                    0,
                                );
                                if !rubun_orig_installed(mTH, id_orig_class_names)
                                    && rb_method_boundp(mTH, id_cn, 0) != 0
                                    && stock_method(
                                        mTH,
                                        id_cn,
                                        b"/action_view/helpers/tag_helper.rb",
                                    )
                                {
                                    rubun_alias_once(mTH, id_orig_class_names, id_cn);
                                    rubun_define_rt_method(
                                        mTH,
                                        c"class_names".as_ptr(),
                                        rubun_av_class_names as *const c_void,
                                        -1,
                                        rubun_av_class_names_fast as *const c_void as *mut c_void,
                                        -1,
                                        0,
                                        0,
                                    );
                                }
                            }
                            let id_tb = rb_intern(c"TagBuilder".as_ptr());
                            if rb_const_defined_at(mTH, id_tb) != 0 {
                                let cTB = rb_const_get_at(mTH, id_tb);
                                rubun_cTagBuilder = cTB;
                                id_orig_tag_options = rb_intern(c"_rubun_orig_tag_options".as_ptr());
                                id_orig_content_tag_string =
                                    rb_intern(c"_rubun_orig_content_tag_string".as_ptr());
                                id_orig_self_closing_tag_string =
                                    rb_intern(c"_rubun_orig_self_closing_tag_string".as_ptr());
                                let id_to = rb_intern(c"tag_options".as_ptr());
                                let id_cts = rb_intern(c"content_tag_string".as_ptr());
                                let id_scts = rb_intern(c"self_closing_tag_string".as_ptr());
                                if rb_type_p(cTB, RUBY_T_CLASS)
                                    && !rubun_orig_installed(cTB, id_orig_tag_options)
                                    && rb_method_boundp(cTB, id_to, 0) != 0
                                    && rb_method_boundp(cTB, id_cts, 0) != 0
                                    && rb_method_boundp(cTB, id_scts, 0) != 0
                                {
                                    rubun_alias_once(cTB, id_orig_tag_options, id_to);
                                    rubun_alias_once(cTB, id_orig_content_tag_string, id_cts);
                                    rubun_alias_once(cTB, id_orig_self_closing_tag_string, id_scts);
                                    rubun_define_rt_method(
                                        cTB,
                                        c"tag_options".as_ptr(),
                                        rubun_tb_tag_options as *const c_void,
                                        -1,
                                        rubun_tb_tag_options as *const c_void as *mut c_void,
                                        -1,
                                        0,
                                        0,
                                    );
                                    rubun_define_rt_method(
                                        cTB,
                                        c"content_tag_string".as_ptr(),
                                        rubun_tb_content_tag_string as *const c_void,
                                        -1,
                                        rubun_tb_content_tag_string as *const c_void as *mut c_void,
                                        -1,
                                        0,
                                        0,
                                    );
                                    rubun_define_rt_method(
                                        cTB,
                                        c"self_closing_tag_string".as_ptr(),
                                        rubun_tb_self_closing_tag_string as *const c_void,
                                        -1,
                                        rubun_tb_self_closing_tag_string as *const c_void
                                            as *mut c_void,
                                        -1,
                                        0,
                                        1,
                                    );
                                }
                            }
                        }
                    }

                    /* ActionView::Helpers::UrlHelper#link_to */
                    let id_uh = rb_intern(c"UrlHelper".as_ptr());
                    if rb_const_defined_at(mHelpers, id_uh) != 0
                        && nil_p(rb_autoload_p(mHelpers, id_uh))
                    {
                        let mUH = rb_const_get_at(mHelpers, id_uh);
                        if rb_type_p(mUH, RUBY_T_MODULE) {
                            rubun_mUrlHelper = mUH;
                            id_orig_link_to = rb_intern(c"_rubun_orig_link_to".as_ptr());
                            let id_lt = rb_intern(c"link_to".as_ptr());
                            if !fast_skipped("av_link_to")
                                && !rubun_orig_installed(mUH, id_orig_link_to)
                                && rb_method_boundp(mUH, id_lt, 0) != 0
                                && stock_method(mUH, id_lt, b"/action_view/helpers/url_helper.rb")
                            {
                                rubun_alias_once(mUH, id_orig_link_to, id_lt);
                                rubun_define_rt_method(
                                    mUH,
                                    c"link_to".as_ptr(),
                                    rubun_av_link_to as *const c_void,
                                    -1,
                                    rubun_av_link_to_fast as *const c_void as *mut c_void,
                                    -1,
                                    0,
                                    0,
                                );
                            }
                        }
                    }

                    /* Cache ActionView::Helpers::ControllerHelper for url_ctx_can_skip_url_options */
                    let id_ch = rb_intern(c"ControllerHelper".as_ptr());
                    if nil_p(rubun_mControllerHelper)
                        && rb_const_defined_at(mHelpers, id_ch) != 0
                        && nil_p(rb_autoload_p(mHelpers, id_ch))
                    {
                        let mCH = rb_const_get_at(mHelpers, id_ch);
                        if rb_type_p(mCH, RUBY_T_MODULE) {
                            rubun_mControllerHelper = mCH;
                        }
                    }

                    /* ActionView::Helpers::FormOptionsHelper#options_for_select (Wave 26) */
                    let id_foh = rb_intern(c"FormOptionsHelper".as_ptr());
                    if rb_const_defined_at(mHelpers, id_foh) != 0
                        && nil_p(rb_autoload_p(mHelpers, id_foh))
                    {
                        let mFOH = rb_const_get_at(mHelpers, id_foh);
                        if rb_type_p(mFOH, RUBY_T_MODULE) {
                            rubun_mFormOptionsHelper = mFOH;
                            id_orig_options_for_select =
                                rb_intern(c"_rubun_orig_options_for_select".as_ptr());
                            let id_ofs = rb_intern(c"options_for_select".as_ptr());
                            if !fast_skipped("av_options_for_select")
                                && !rubun_orig_installed(mFOH, id_orig_options_for_select)
                                && rb_method_boundp(mFOH, id_ofs, 0) != 0
                                && stock_method(
                                    mFOH,
                                    id_ofs,
                                    b"/action_view/helpers/form_options_helper.rb",
                                )
                            {
                                rubun_alias_once(mFOH, id_orig_options_for_select, id_ofs);
                                rubun_define_rt_method(
                                    mFOH,
                                    c"options_for_select".as_ptr(),
                                    rubun_av_options_for_select as *const c_void,
                                    -1,
                                    rubun_av_options_for_select as *const c_void as *mut c_void,
                                    -1,
                                    0,
                                    0,
                                );
                            }
                        }
                    }

                    /* ActionView::Helpers::DateHelper#time_tag (Wave 28) */
                    let id_dh = rb_intern(c"DateHelper".as_ptr());
                    if rb_const_defined_at(mHelpers, id_dh) != 0
                        && nil_p(rb_autoload_p(mHelpers, id_dh))
                    {
                        let mDH = rb_const_get_at(mHelpers, id_dh);
                        if rb_type_p(mDH, RUBY_T_MODULE) {
                            id_orig_time_tag = rb_intern(c"_rubun_orig_time_tag".as_ptr());
                            let id_tt = rb_intern(c"time_tag".as_ptr());
                            if !fast_skipped("av_time_tag")
                                && !rubun_orig_installed(mDH, id_orig_time_tag)
                                && rb_method_boundp(mDH, id_tt, 0) != 0
                                && stock_method(mDH, id_tt, b"/action_view/helpers/date_helper.rb")
                            {
                                rubun_alias_once(mDH, id_orig_time_tag, id_tt);
                                rubun_define_rt_method(
                                    mDH,
                                    c"time_tag".as_ptr(),
                                    rubun_av_time_tag as *const c_void,
                                    -1,
                                    rubun_av_time_tag as *const c_void as *mut c_void,
                                    -1,
                                    0,
                                    0,
                                );
                            }
                        }
                    }

                    /* ActionView::Helpers::TextHelper#truncate (Wave 28) */
                    let id_txh = rb_intern(c"TextHelper".as_ptr());
                    if rb_const_defined_at(mHelpers, id_txh) != 0
                        && nil_p(rb_autoload_p(mHelpers, id_txh))
                    {
                        let mTXH = rb_const_get_at(mHelpers, id_txh);
                        if rb_type_p(mTXH, RUBY_T_MODULE) {
                            id_orig_truncate = rb_intern(c"_rubun_orig_truncate".as_ptr());
                            let id_tr = rb_intern(c"truncate".as_ptr());
                            if !fast_skipped("av_truncate")
                                && !rubun_orig_installed(mTXH, id_orig_truncate)
                                && rb_method_boundp(mTXH, id_tr, 0) != 0
                                && stock_method(mTXH, id_tr, b"/action_view/helpers/text_helper.rb")
                            {
                                rubun_alias_once(mTXH, id_orig_truncate, id_tr);
                                rubun_define_rt_method(
                                    mTXH,
                                    c"truncate".as_ptr(),
                                    rubun_av_truncate as *const c_void,
                                    -1,
                                    rubun_av_truncate as *const c_void as *mut c_void,
                                    -1,
                                    0,
                                    0,
                                );
                            }
                        }
                    }
                }
            }

            /* Cache ActiveRecord::AttributeMethods::Read if loaded (for zero-Array dom_id) */
            if nil_p(rubun_mARRead_erb) {
                let m_read = crate::patch_rt::rubun_lookup_const_path(
                    c"ActiveRecord::AttributeMethods::Read".as_ptr(),
                );
                if rb_type_p(m_read, RUBY_T_MODULE) {
                    rubun_mARRead_erb = m_read;
                }
            }

            /* Cache ActionView::RoutingUrlFor if already loaded */
            let id_ruf = rb_intern(c"RoutingUrlFor".as_ptr());
            if nil_p(rubun_mRoutingUrlFor)
                && rb_const_defined_at(mAV, id_ruf) != 0
                && nil_p(rb_autoload_p(mAV, id_ruf))
            {
                let mRUF = rb_const_get_at(mAV, id_ruf);
                if rb_type_p(mRUF, RUBY_T_MODULE) {
                    rubun_mRoutingUrlFor = mRUF;
                    rubun_gc_pin(mRUF);
                }
            }

            /* ActionView::RecordIdentifier#dom_id */
            let id_ri = rb_intern(c"RecordIdentifier".as_ptr());
            if rb_const_defined_at(mAV, id_ri) != 0 && nil_p(rb_autoload_p(mAV, id_ri)) {
                let mRI = rb_const_get_at(mAV, id_ri);
                id_orig_dom_id = rb_intern(c"_rubun_orig_dom_id".as_ptr());
                let id_dom = rb_intern(c"dom_id".as_ptr());
                if rb_type_p(mRI, RUBY_T_MODULE)
                    && !rubun_orig_installed(mRI, id_orig_dom_id)
                    && rb_method_boundp(mRI, id_dom, 0) != 0
                {
                    rubun_alias_once(mRI, id_orig_dom_id, id_dom);
                    rubun_define_rt_method(
                        mRI,
                        c"dom_id".as_ptr(),
                        rubun_av_dom_id as *const c_void,
                        -1,
                        rubun_av_dom_id as *const c_void as *mut c_void,
                        -1,
                        0,
                        0,
                    );
                    rb_define_singleton_method(
                        mRI,
                        c"dom_id".as_ptr(),
                        rubun_av_dom_id as *const c_void,
                        -1,
                    );
                }
            }
        }
    }

    /* ActionDispatch::Journey::Router::Utils + OptimizedUrlHelper */
    let id_ad = rb_intern(c"ActionDispatch".as_ptr());
    if rb_const_defined_at(rb_cObject, id_ad) != 0 && nil_p(rb_autoload_p(rb_cObject, id_ad)) {
        let mAD = rb_const_get_at(rb_cObject, id_ad);
        if rb_type_p(mAD, RUBY_T_MODULE) {
            let id_journey = rb_intern(c"Journey".as_ptr());
            if rb_const_defined_at(mAD, id_journey) != 0 && nil_p(rb_autoload_p(mAD, id_journey)) {
                let mJ = rb_const_get_at(mAD, id_journey);
                if rb_type_p(mJ, RUBY_T_MODULE) {
                    let id_fmt = rb_intern(c"Format".as_ptr());
                    if rb_const_defined_at(mJ, id_fmt) != 0 && nil_p(rb_autoload_p(mJ, id_fmt)) {
                        rubun_cJourneyFmt = rb_const_get_at(mJ, id_fmt);
                        let id_param = rb_intern(c"Parameter".as_ptr());
                        if rb_type_p(rubun_cJourneyFmt, RUBY_T_CLASS)
                            && rb_const_defined_at(rubun_cJourneyFmt, id_param) != 0
                        {
                            rubun_cJourneyParam = rb_const_get_at(rubun_cJourneyFmt, id_param);
                        }
                        let id_esc_seg_c = rb_intern(c"ESCAPE_SEGMENT".as_ptr());
                        if rb_type_p(rubun_cJourneyFmt, RUBY_T_CLASS)
                            && rb_const_defined_at(rubun_cJourneyFmt, id_esc_seg_c) != 0
                        {
                            rubun_journey_escape_segment =
                                rb_const_get_at(rubun_cJourneyFmt, id_esc_seg_c);
                        }
                    }
                    let id_router = rb_intern(c"Router".as_ptr());
                    if rb_const_defined_at(mJ, id_router) != 0
                        && nil_p(rb_autoload_p(mJ, id_router))
                    {
                        let cRouter = rb_const_get_at(mJ, id_router);
                        let id_utils = rb_intern(c"Utils".as_ptr());
                        if rb_type_p(cRouter, RUBY_T_CLASS)
                            && rb_const_defined_at(cRouter, id_utils) != 0
                            && nil_p(rb_autoload_p(cRouter, id_utils))
                        {
                            let cUtils = rb_const_get_at(cRouter, id_utils);
                            id_orig_escape_segment =
                                rb_intern(c"_rubun_orig_escape_segment".as_ptr());
                            let id_esc_seg = rb_intern(c"escape_segment".as_ptr());
                            if rb_type_p(cUtils, RUBY_T_CLASS)
                                && rb_method_boundp(
                                    rb_singleton_class(cUtils),
                                    id_orig_escape_segment,
                                    0,
                                ) == 0
                                && rb_method_boundp(
                                    rb_singleton_class(cUtils),
                                    id_esc_seg,
                                    0,
                                ) != 0
                            {
                                rubun_alias_once(
                                    rb_singleton_class(cUtils),
                                    id_orig_escape_segment,
                                    id_esc_seg,
                                );
                                rubun_define_rt_method(
                                    cUtils,
                                    c"escape_segment".as_ptr(),
                                    rubun_utils_escape_segment as *const c_void,
                                    1,
                                    rubun_utils_escape_segment as *const c_void as *mut c_void,
                                    1,
                                    1,
                                    0,
                                );
                                rubun_define_rt_method(
                                    cUtils,
                                    c"escape_path".as_ptr(),
                                    rubun_utils_escape_path as *const c_void,
                                    1,
                                    rubun_utils_escape_path as *const c_void as *mut c_void,
                                    1,
                                    1,
                                    0,
                                );
                                rubun_define_rt_method(
                                    cUtils,
                                    c"escape_fragment".as_ptr(),
                                    rubun_utils_escape_fragment as *const c_void,
                                    1,
                                    rubun_utils_escape_fragment as *const c_void as *mut c_void,
                                    1,
                                    1,
                                    0,
                                );
                            }
                        }
                    }
                }
            }

            let id_routing = rb_intern(c"Routing".as_ptr());
            if rb_const_defined_at(mAD, id_routing) != 0 && nil_p(rb_autoload_p(mAD, id_routing)) {
                let mRouting = rb_const_get_at(mAD, id_routing);
                let id_rs = rb_intern(c"RouteSet".as_ptr());
                if rb_type_p(mRouting, RUBY_T_MODULE)
                    && rb_const_defined_at(mRouting, id_rs) != 0
                    && nil_p(rb_autoload_p(mRouting, id_rs))
                {
                    let cRS = rb_const_get_at(mRouting, id_rs);
                    if rb_type_p(cRS, RUBY_T_CLASS) {
                        rubun_cRouteSet = cRS;
                        let id_rails = rb_intern(c"Rails".as_ptr());
                        if rb_const_defined_at(rb_cObject, id_rails) != 0 {
                            let mRails = rb_const_get_at(rb_cObject, id_rails);
                            let id_eng = rb_intern(c"Engine".as_ptr());
                            if rb_type_p(mRails, RUBY_T_MODULE) && rb_const_defined_at(mRails, id_eng) != 0 {
                                let cEng = rb_const_get_at(mRails, id_eng);
                                let id_lrs = rb_intern(c"LazyRouteSet".as_ptr());
                                if rb_type_p(cEng, RUBY_T_CLASS) && rb_const_defined_at(cEng, id_lrs) != 0 {
                                    let cLRS = rb_const_get_at(cEng, id_lrs);
                                    if rb_type_p(cLRS, RUBY_T_CLASS) {
                                        rubun_cLazyRouteSet = cLRS;
                                    }
                                }
                            }
                        }
                        let id_PATH = rb_intern(c"PATH".as_ptr());
                        if rb_const_defined_at(cRS, id_PATH) != 0 {
                            rubun_rs_PATH = rb_const_get_at(cRS, id_PATH);
                        }
                        let id_nrc = rb_intern(c"NamedRouteCollection".as_ptr());
                        if rb_const_defined_at(cRS, id_nrc) != 0 {
                            let cNRC = rb_const_get_at(cRS, id_nrc);
                            let id_uh = rb_intern(c"UrlHelper".as_ptr());
                            if rb_type_p(cNRC, RUBY_T_CLASS)
                                && rb_const_defined_at(cNRC, id_uh) != 0
                            {
                                let cUH = rb_const_get_at(cNRC, id_uh);
                                if rb_type_p(cUH, RUBY_T_CLASS) {
                                    rubun_cUrlHelper = cUH;
                                    /* Wave 26: Base UrlHelper#call fastpath for constrained routes! */
                                    id_orig_base_url_call =
                                        rb_intern(c"_rubun_orig_base_url_call".as_ptr());
                                    if !fast_skipped("base_url_helper")
                                        && !rubun_orig_installed(cUH, id_orig_base_url_call)
                                        && rb_method_boundp(cUH, rubun_id_call, 0) != 0
                                        && stock_method(
                                            cUH,
                                            rubun_id_call,
                                            b"/action_dispatch/routing/route_set.rb",
                                        )
                                    {
                                        rubun_alias_once(cUH, id_orig_base_url_call, rubun_id_call);
                                        rubun_define_rt_method(
                                            cUH,
                                            c"call".as_ptr(),
                                            rubun_base_url_helper_call as *const c_void,
                                            5,
                                            rubun_base_url_helper_call as *const c_void
                                                as *mut c_void,
                                            5,
                                            0,
                                            0,
                                        );
                                    }
                                    let id_ouh = rb_intern(c"OptimizedUrlHelper".as_ptr());
                                    if rb_const_defined_at(cUH, id_ouh) != 0 {
                                        let cOUH = rb_const_get_at(cUH, id_ouh);
                                        id_orig_opt_url_call =
                                            rb_intern(c"_rubun_orig_opt_url_call".as_ptr());
                                        if rb_type_p(cOUH, RUBY_T_CLASS)
                                            && !rubun_orig_installed(cOUH, id_orig_opt_url_call)
                                            && rb_method_boundp(cOUH, rubun_id_call, 0) != 0
                                        {
                                            rubun_alias_once(
                                                cOUH,
                                                id_orig_opt_url_call,
                                                rubun_id_call,
                                            );
                                            rubun_define_rt_method(
                                                cOUH,
                                                c"call".as_ptr(),
                                                rubun_opt_url_helper_call as *const c_void,
                                                5,
                                                rubun_opt_url_helper_call as *const c_void
                                                    as *mut c_void,
                                                5,
                                                0,
                                                0,
                                            );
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

    /* Install AOT ERB template hooks when any AOT ERB templates are registered! */
    if rubun_erb_count > 0 {
        let mRubun = rb_define_module(c"Rubun".as_ptr());
        if nil_p(rubun_mRubun) {
            rubun_mRubun = mRubun;
            rubun_gc_pin(mRubun);
        }
        if rb_method_boundp(
            rb_singleton_class(mRubun),
            rb_intern(c"__erb_lookup_index".as_ptr()),
            0,
        ) == 0
        {
            rb_define_singleton_method(
                mRubun,
                c"__erb_lookup_index".as_ptr(),
                rubun_rb_erb_lookup as *const c_void,
                1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_mtime_ok?".as_ptr(),
                rubun_rb_erb_mtime_ok_p as *const c_void,
                2,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_strict_keys".as_ptr(),
                rubun_rb_erb_strict_keys as *const c_void,
                1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_render_aot".as_ptr(),
                rubun_rb_erb_render_aot as *const c_void,
                -1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_stream_collection".as_ptr(),
                rubun_rb_erb_stream_collection as *const c_void,
                -1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_uses_yield?".as_ptr(),
                rubun_rb_erb_uses_yield_p as *const c_void,
                1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_direct_layout_yield?".as_ptr(),
                rubun_rb_erb_direct_layout_yield_p as *const c_void,
                1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_acquire_layout_buf".as_ptr(),
                rubun_rb_erb_acquire_layout_buf as *const c_void,
                1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_release_layout_buf".as_ptr(),
                rubun_rb_erb_release_layout_buf as *const c_void,
                1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_render_to_raw".as_ptr(),
                rubun_rb_erb_render_to_raw as *const c_void,
                -1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_render_layout_from_raw".as_ptr(),
                rubun_rb_erb_render_layout_from_raw as *const c_void,
                -1,
            );
            rb_define_singleton_method(
                mRubun,
                c"__erb_notif_quiet?".as_ptr(),
                rubun_rb_notif_quiet_p as *const c_void,
                1,
            );
        }
        if nil_p(rubun_erb_app_prefix) {
            let id_app_dir = rb_intern(c"APP_DIR".as_ptr());
            if rb_const_defined_at(mRubun, id_app_dir) != 0 {
                let ad = rb_const_get_at(mRubun, id_app_dir);
                if rb_type_p(ad, RUBY_T_STRING) {
                    let pref = rb_str_dup(ad);
                    rb_str_cat2(pref, c"/".as_ptr());
                    rb_obj_freeze(pref);
                    rubun_erb_app_prefix = pref;
                    rubun_gc_pin(pref);
                }
            }
        }
        rb_eval_string(RUBUN_ERB_HOOK_RB.as_ptr());
    }
}
