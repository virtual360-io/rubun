/*
 * rubun_erb.c — High-Performance Native C ERB, ActionView & Routing Runtime
 *
 * Implements:
 *   1. ARM64 NEON SIMD HTML Escaper + ENC_CODERANGE-preserving direct buffer ops
 *      (eliminates repeated coderange_scan() & per-char rb_str_buf_cat()!)
 *   2. Native ActionView::OutputBuffer, ActiveSupport::SafeBuffer & ERB::Util
 *   3. Native ActionView::Helpers::TagHelper::TagBuilder (tag_options,
 *      content_tag_string, self_closing_tag_string), RecordIdentifier#dom_id,
 *      TagHelper#token_list, and AOT Direct-Stream Tag Fusion helpers
 *   4. Native ActionDispatch OptimizedUrlHelper#call (pre-flattened route plan)
 *      & Journey::Router::Utils.escape_segment / escape_path (256-byte LUT)
 *   5. AOT ERB Template Registry & Direct Partial / Collection Streaming engine
 */

#include "rubun_rt.h"
#include <sys/stat.h>

#if defined(__aarch64__) || defined(__ARM_NEON)
#include <arm_neon.h>
#define RUBUN_HAS_NEON 1
#else
#define RUBUN_HAS_NEON 0
#endif

/* ── Cached classes, modules & IDs ──────────────────────────────────────── */
static VALUE rubun_cOutputBuffer = Qnil;
static VALUE rubun_cTagBuilder   = Qnil;
static VALUE rubun_mTagHelper    = Qnil;
static VALUE rubun_cBigDecimal   = Qnil;
static VALUE rubun_cJourneyFmt   = Qnil;
static VALUE rubun_cJourneyParam = Qnil;
static VALUE rubun_rs_PATH       = Qnil;
static VALUE rubun_cFanout       = Qnil;
static VALUE rubun_mNotif        = Qnil;

static int rubun_utf8_idx    = -1;
static int rubun_usascii_idx = -1;

static ID id_ivar_html_unsafe, id_ivar_raw_buffer;
static ID id_ivar_route, id_ivar_options, id_ivar_required_parts, id_ivar_arg_size;
static ID id_ivar_path_formatter, id_ivar_parts, id_ivar_relative_url_root;
static ID id_ivar_output_buffer, id_ivar_virtual_path, id_ivar_current_template;

static ID id_html_safe_p, id_html_safe, id_to_json, id_to_param, id_to_key, id_to_model;
static ID id_model_name, id_param_key, id_url_options, id_optimize_routes_p, id__routes;
static ID id_groups_for, id_notifier_ivar;
static ID id_orig_ob_safe_concat, id_orig_ob_lshift, id_orig_ob_safe_expr;
static ID id_orig_erb_unwrapped, id_orig_xml_name_esc;
static ID id_orig_tag_options, id_orig_content_tag_string, id_orig_self_closing_tag_string;
static ID id_orig_dom_id;
static ID id_orig_opt_url_call, id_orig_escape_segment;

static VALUE sym_trailing_slash, sym_original_script_name, sym_script_name;
static VALUE sym_params, sym_anchor, sym_format;

static void rubun_erb_init_enc_indices(void) {
    if (RUBUN_UNLIKELY(rubun_utf8_idx < 0)) {
        rubun_utf8_idx    = rb_utf8_encindex();
        rubun_usascii_idx = rb_usascii_encindex();
    }
}

static inline VALUE rubun_erb_utf8_buf_new(long cap) {
    rubun_erb_init_enc_indices();
    VALUE s = rb_str_buf_new(cap);
    rb_enc_associate_index(s, rubun_utf8_idx);
    RB_ENC_CODERANGE_SET(s, RUBY_ENC_CODERANGE_7BIT);
    return s;
}

static inline VALUE rubun_erb_usascii_buf_new(long cap) {
    rubun_erb_init_enc_indices();
    VALUE s = rb_str_buf_new(cap);
    rb_enc_associate_index(s, rubun_usascii_idx);
    RB_ENC_CODERANGE_SET(s, RUBY_ENC_CODERANGE_7BIT);
    return s;
}

/* ── Fast HTML safety check ─────────────────────────────────────────────── */
static inline int rubun_erb_is_html_safe(VALUE s) {
    static RubunIvarCache ivc_sb_unsafe = RUBUN_IVAR_CACHE_INIT;
    if (RB_SPECIAL_CONST_P(s)) return 0;
    VALUE cls = RBASIC_CLASS(s);
    if (cls == rb_cString) return 0;
    if (cls == rubun_cSafeBuffer) {
        return NIL_P(rubun_ivar_get_ic(&ivc_sb_unsafe, s, id_ivar_html_unsafe));
    }
    return RTEST(rb_funcallv(s, id_html_safe_p, 0, NULL));
}

static inline int rubun_erb_enc_ok(int enc) {
    return (enc == rubun_utf8_idx || enc == rubun_usascii_idx);
}

/* Geometric buffer growth avoiding O(N^2) reallocs on repeated appends */
static inline void rubun_erb_ensure_cap(VALUE dst, long cur_len, long extra) {
    size_t capa = rb_str_capacity(dst);
    long need = cur_len + extra;
    if (RUBUN_UNLIKELY((size_t)need > capa)) {
        long new_capa = (long)capa + ((long)capa >> 1);
        if (new_capa < need) new_capa = need;
        if (new_capa < 128) new_capa = 128;
        rb_str_modify_expand(dst, new_capa - cur_len);
    } else {
        rb_str_modify(dst);
    }
}

/* Compute exact resulting coderange without triggering coderange_scan! */
static inline enum ruby_coderange_type rubun_merge_coderange(
    VALUE dst, int dst_enc, long old_len, int old_cr,
    int src_is_7bit, int src_cr, int src_enc
) {
    if (old_len == 0 && old_cr == RUBY_ENC_CODERANGE_UNKNOWN) {
        old_cr = RUBY_ENC_CODERANGE_7BIT;
    }
    if (src_is_7bit || src_cr == RUBY_ENC_CODERANGE_7BIT) {
        if (old_cr == RUBY_ENC_CODERANGE_7BIT)  return RUBY_ENC_CODERANGE_7BIT;
        if (old_cr == RUBY_ENC_CODERANGE_VALID) return RUBY_ENC_CODERANGE_VALID;
        return RUBY_ENC_CODERANGE_UNKNOWN;
    }
    if (src_cr == RUBY_ENC_CODERANGE_VALID && src_enc == rubun_utf8_idx) {
        if (dst_enc == rubun_usascii_idx) {
            rb_enc_associate_index(dst, rubun_utf8_idx);
        }
        if (old_cr == RUBY_ENC_CODERANGE_7BIT || old_cr == RUBY_ENC_CODERANGE_VALID) {
            return RUBY_ENC_CODERANGE_VALID;
        }
    } else if (dst_enc == rubun_usascii_idx && src_enc == rubun_utf8_idx) {
        rb_enc_associate_index(dst, rubun_utf8_idx);
    }
    return RUBY_ENC_CODERANGE_UNKNOWN;
}

/* ── Section 1: Exported Direct Buffer & NEON SIMD HTML Escaper ─────────── */

void rubun_erb_cat_lit(VALUE dst, const char *lit, long len, int ascii_only) {
    if (RUBUN_UNLIKELY(len <= 0)) return;
    rubun_erb_init_enc_indices();
    int dst_enc = rb_enc_get_index(dst);
    if (RUBUN_UNLIKELY(!rubun_erb_enc_ok(dst_enc))) {
        VALUE s = rb_utf8_str_new(lit, len);
        rb_str_concat(dst, s);
        return;
    }
    long old_len = RSTRING_LEN(dst);
    int old_cr = RB_ENC_CODERANGE(dst);
    rubun_erb_ensure_cap(dst, old_len, len);
    memcpy(RSTRING_PTR(dst) + old_len, lit, (size_t)len);
    rb_str_set_len(dst, old_len + len);
    enum ruby_coderange_type new_cr = rubun_merge_coderange(
        dst, dst_enc, old_len, old_cr,
        ascii_only, ascii_only ? RUBY_ENC_CODERANGE_7BIT : RUBY_ENC_CODERANGE_VALID,
        ascii_only ? rubun_usascii_idx : rubun_utf8_idx
    );
    if (new_cr != RUBY_ENC_CODERANGE_UNKNOWN) {
        RB_ENC_CODERANGE_SET(dst, new_cr);
    }
}

void rubun_erb_cat_fixnum(VALUE dst, long n) {
    char tmp[32];
    int neg = n < 0;
    unsigned long u = neg ? (unsigned long)(-(n + 1)) + 1UL : (unsigned long)n;
    char *p = tmp + sizeof(tmp);
    do {
        *--p = (char)('0' + (u % 10));
        u /= 10;
    } while (u != 0);
    if (neg) *--p = '-';
    rubun_erb_cat_lit(dst, p, (long)((tmp + sizeof(tmp)) - p), 1);
}

int rubun_erb_cat_str_raw(VALUE dst, VALUE src) {
    rubun_erb_init_enc_indices();
    if (RUBUN_UNLIKELY(dst == src)) {
        rb_str_concat(dst, src);
        return 1;
    }
    long slen = RSTRING_LEN(src);
    if (slen == 0) return 1;
    int dst_enc = rb_enc_get_index(dst);
    int src_enc = rb_enc_get_index(src);
    if (RUBUN_UNLIKELY(!rubun_erb_enc_ok(dst_enc) || !rubun_erb_enc_ok(src_enc))) {
        return 0;
    }
    long old_len = RSTRING_LEN(dst);
    int old_cr = RB_ENC_CODERANGE(dst);
    int src_cr = RB_ENC_CODERANGE(src);
    rubun_erb_ensure_cap(dst, old_len, slen);
    /* Re-read src ptr AFTER modify_expand in case dst/src shared a COW buffer */
    const char *sp = RSTRING_PTR(src);
    memcpy(RSTRING_PTR(dst) + old_len, sp, (size_t)slen);
    rb_str_set_len(dst, old_len + slen);
    enum ruby_coderange_type new_cr = rubun_merge_coderange(
        dst, dst_enc, old_len, old_cr,
        (src_cr == RUBY_ENC_CODERANGE_7BIT), src_cr, src_enc
    );
    if (new_cr != RUBY_ENC_CODERANGE_UNKNOWN) {
        RB_ENC_CODERANGE_SET(dst, new_cr);
    }
    return 1;
}

/* Inline helper to emit a single byte or HTML entity into out buffer */
static inline char *rubun_emit_html_byte(char *out, unsigned char c) {
    switch (c) {
    case '&':  memcpy(out, "&amp;",  5); return out + 5;
    case '<':  memcpy(out, "&lt;",   4); return out + 4;
    case '>':  memcpy(out, "&gt;",   4); return out + 4;
    case '"':  memcpy(out, "&quot;", 6); return out + 6;
    case '\'': memcpy(out, "&#39;",  5); return out + 5;
    default:   *out++ = (char)c;         return out;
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
int rubun_erb_html_escape_into(VALUE dst, VALUE src) {
    rubun_erb_init_enc_indices();
    if (RUBUN_UNLIKELY(dst == src || !RB_TYPE_P(src, T_STRING))) return 0;
    int dst_enc = rb_enc_get_index(dst);
    int src_enc = rb_enc_get_index(src);
    if (RUBUN_UNLIKELY(!rubun_erb_enc_ok(dst_enc) || !rubun_erb_enc_ok(src_enc))) return 0;

    long len = RSTRING_LEN(src);
    if (len == 0) return 1;

    const unsigned char *p = (const unsigned char *)RSTRING_PTR(src);
    long i = 0;
    unsigned char hi_bits = 0;

#if RUBUN_HAS_NEON
    const uint8x16_t v_amp = vdupq_n_u8('&');
    const uint8x16_t v_lt  = vdupq_n_u8('<');
    const uint8x16_t v_gt  = vdupq_n_u8('>');
    const uint8x16_t v_dq  = vdupq_n_u8('"');
    const uint8x16_t v_sq  = vdupq_n_u8('\'');
    uint8x16_t v_hi = vdupq_n_u8(0);
    while (i + 16 <= len) {
        uint8x16_t v = vld1q_u8(p + i);
        v_hi = vorrq_u8(v_hi, v);
        uint8x16_t m = vorrq_u8(
            vorrq_u8(vceqq_u8(v, v_amp), vceqq_u8(v, v_lt)),
            vorrq_u8(vorrq_u8(vceqq_u8(v, v_gt), vceqq_u8(v, v_dq)), vceqq_u8(v, v_sq))
        );
        if (vmaxvq_u8(m) != 0) break;
        i += 16;
    }
    hi_bits |= vmaxvq_u8(v_hi);
#endif
    while (i < len) {
        unsigned char c = p[i];
        if (c == '&' || c == '<' || c == '>' || c == '"' || c == '\'') break;
        hi_bits |= c;
        i++;
    }

    int old_cr = RB_ENC_CODERANGE(dst);
    int src_cr = RB_ENC_CODERANGE(src);
    long old_len = RSTRING_LEN(dst);

    /* Fast path: ZERO special characters in src! */
    if (RUBUN_LIKELY(i == len)) {
        int src_7bit = (hi_bits < 0x80) || (src_cr == RUBY_ENC_CODERANGE_7BIT);
        rubun_erb_ensure_cap(dst, old_len, len);
        p = (const unsigned char *)RSTRING_PTR(src);
        memcpy(RSTRING_PTR(dst) + old_len, p, (size_t)len);
        rb_str_set_len(dst, old_len + len);
        enum ruby_coderange_type new_cr = rubun_merge_coderange(
            dst, dst_enc, old_len, old_cr, src_7bit, src_cr, src_enc
        );
        if (new_cr != RUBY_ENC_CODERANGE_UNKNOWN) {
            RB_ENC_CODERANGE_SET(dst, new_cr);
        }
        return 1;
    }

    /* Dirty path: reserve upfront once (len + 12.5% + 96), grow only on extreme escaping */
    long est_extra = len + (len >> 3) + 96;
    rubun_erb_ensure_cap(dst, old_len, est_extra);
    p = (const unsigned char *)RSTRING_PTR(src); /* re-fetch after modify_expand */
    char *base = RSTRING_PTR(dst);
    size_t capa = rb_str_capacity(dst);
    char *out = base + old_len;
    if (i > 0) {
        memcpy(out, p, (size_t)i);
        out += i;
    }

    /* Emit the triggering special char at p[i] */
    out = rubun_emit_html_byte(out, p[i]);
    i++;

#if RUBUN_HAS_NEON
    while (i + 16 <= len) {
        long out_pos = (long)(out - base);
        if (RUBUN_UNLIKELY((size_t)(out_pos + 112) > capa)) {
            rb_str_set_len(dst, out_pos);
            long rem = len - i;
            long grow = rem + (rem >> 1) + 256;
            rb_str_modify_expand(dst, grow);
            p = (const unsigned char *)RSTRING_PTR(src);
            base = RSTRING_PTR(dst);
            capa = rb_str_capacity(dst);
            out = base + out_pos;
        }
        uint8x16_t v = vld1q_u8(p + i);
        v_hi = vorrq_u8(v_hi, v);
        uint8x16_t m = vorrq_u8(
            vorrq_u8(vceqq_u8(v, v_amp), vceqq_u8(v, v_lt)),
            vorrq_u8(vorrq_u8(vceqq_u8(v, v_gt), vceqq_u8(v, v_dq)), vceqq_u8(v, v_sq))
        );
        if (vmaxvq_u8(m) == 0) {
            vst1q_u8((uint8_t *)out, v);
            out += 16;
            i += 16;
        } else {
            const unsigned char *q = p + i;
            for (int k = 0; k < 16; k++) {
                out = rubun_emit_html_byte(out, q[k]);
            }
            i += 16;
        }
    }
    hi_bits |= vmaxvq_u8(v_hi);
#endif
    /* Scalar tail (< 16 bytes on NEON, or full remainder on non-NEON) */
    while (i < len) {
        long out_pos = (long)(out - base);
        if (RUBUN_UNLIKELY((size_t)(out_pos + 16) > capa)) {
            rb_str_set_len(dst, out_pos);
            long rem = len - i;
            rb_str_modify_expand(dst, rem * 6 + 64);
            p = (const unsigned char *)RSTRING_PTR(src);
            base = RSTRING_PTR(dst);
            capa = rb_str_capacity(dst);
            out = base + out_pos;
        }
        unsigned char c = p[i++];
        hi_bits |= c;
        out = rubun_emit_html_byte(out, c);
    }

    long final_len = (long)(out - base);
    rb_str_set_len(dst, final_len);

    int src_7bit = (hi_bits < 0x80) || (src_cr == RUBY_ENC_CODERANGE_7BIT);
    enum ruby_coderange_type new_cr = rubun_merge_coderange(
        dst, dst_enc, old_len, old_cr, src_7bit, src_cr, src_enc
    );
    if (new_cr != RUBY_ENC_CODERANGE_UNKNOWN) {
        RB_ENC_CODERANGE_SET(dst, new_cr);
    }
    return 1;
}

/* Escape ONLY double quotes (") -> &quot; into dst (for html_safe? or escape:false attr values!) */
static int rubun_erb_quote_escape_into(VALUE dst, VALUE src) {
    rubun_erb_init_enc_indices();
    if (RUBUN_UNLIKELY(dst == src || !RB_TYPE_P(src, T_STRING))) return 0;
    int dst_enc = rb_enc_get_index(dst);
    int src_enc = rb_enc_get_index(src);
    if (RUBUN_UNLIKELY(!rubun_erb_enc_ok(dst_enc) || !rubun_erb_enc_ok(src_enc))) return 0;

    long len = RSTRING_LEN(src);
    if (len == 0) return 1;

    const unsigned char *p = (const unsigned char *)RSTRING_PTR(src);
    const unsigned char *q = (const unsigned char *)memchr(p, '"', (size_t)len);
    if (RUBUN_LIKELY(!q)) {
        return rubun_erb_cat_str_raw(dst, src);
    }

    int old_cr = RB_ENC_CODERANGE(dst);
    int src_cr = RB_ENC_CODERANGE(src);
    long old_len = RSTRING_LEN(dst);
    rubun_erb_ensure_cap(dst, old_len, len + 32);
    p = (const unsigned char *)RSTRING_PTR(src);
    char *base = RSTRING_PTR(dst);
    size_t capa = rb_str_capacity(dst);
    char *out = base + old_len;
    long seg = 0;
    for (long i = 0; i < len; i++) {
        if (p[i] == '"') {
            long span = i - seg;
            long out_pos = (long)(out - base);
            if (RUBUN_UNLIKELY((size_t)(out_pos + span + 16) > capa)) {
                rb_str_set_len(dst, out_pos);
                rb_str_modify_expand(dst, (len - i) * 6 + span + 64);
                p = (const unsigned char *)RSTRING_PTR(src);
                base = RSTRING_PTR(dst);
                capa = rb_str_capacity(dst);
                out = base + out_pos;
            }
            if (span > 0) { memcpy(out, p + seg, (size_t)span); out += span; }
            memcpy(out, "&quot;", 6);
            out += 6;
            seg = i + 1;
        }
    }
    if (seg < len) {
        long span = len - seg;
        long out_pos = (long)(out - base);
        if (RUBUN_UNLIKELY((size_t)(out_pos + span) > capa)) {
            rb_str_set_len(dst, out_pos);
            rb_str_modify_expand(dst, span + 32);
            p = (const unsigned char *)RSTRING_PTR(src);
            base = RSTRING_PTR(dst);
            out = base + out_pos;
        }
        memcpy(out, p + seg, (size_t)span);
        out += span;
    }
    rb_str_set_len(dst, (long)(out - base));
    enum ruby_coderange_type new_cr = rubun_merge_coderange(
        dst, dst_enc, old_len, old_cr, (src_cr == RUBY_ENC_CODERANGE_7BIT), src_cr, src_enc
    );
    if (new_cr != RUBY_ENC_CODERANGE_UNKNOWN) {
        RB_ENC_CODERANGE_SET(dst, new_cr);
    }
    return 1;
}

/* Core `<%= expr %>` fast append directly into @raw_buffer */
void rubun_erb_append_expr(VALUE ob, VALUE raw_buf, VALUE val) {
    if (NIL_P(val)) return;
    if (RUBUN_LIKELY(!NIL_P(raw_buf))) {
        if (FIXNUM_P(val)) {
            rubun_erb_cat_fixnum(raw_buf, FIX2LONG(val));
            return;
        }
        if (RUBUN_EXACT_STR_P(val)) {
            if (RUBUN_LIKELY(rubun_erb_html_escape_into(raw_buf, val))) return;
            rb_funcallv(ob, id_orig_ob_lshift, 1, &val);
            return;
        }
        if (!RB_SPECIAL_CONST_P(val) && RBASIC_CLASS(val) == rubun_cSafeBuffer) {
            if (rubun_erb_is_html_safe(val)) {
                if (RUBUN_LIKELY(rubun_erb_cat_str_raw(raw_buf, val))) return;
            } else {
                if (RUBUN_LIKELY(rubun_erb_html_escape_into(raw_buf, val))) return;
            }
            rb_funcallv(ob, id_orig_ob_lshift, 1, &val);
            return;
        }
        if (SYMBOL_P(val)) {
            VALUE s = rb_sym2str(val);
            if (RUBUN_LIKELY(rubun_erb_html_escape_into(raw_buf, s))) return;
        } else if (val == Qtrue) {
            rubun_erb_cat_lit(raw_buf, "true", 4, 1);
            return;
        } else if (val == Qfalse) {
            rubun_erb_cat_lit(raw_buf, "false", 5, 1);
            return;
        }
        VALUE s = rb_obj_as_string(val);
        if (RUBUN_LIKELY(RB_TYPE_P(s, T_STRING))) {
            if (rubun_erb_is_html_safe(s)) {
                if (RUBUN_LIKELY(rubun_erb_cat_str_raw(raw_buf, s))) return;
            } else {
                if (RUBUN_LIKELY(rubun_erb_html_escape_into(raw_buf, s))) return;
            }
        }
    }
    static RubunIC ic_append = RUBUN_IC_INIT;
    static ID id_append_eq = 0;
    if (RUBUN_UNLIKELY(!id_append_eq)) id_append_eq = rb_intern("append=");
    rubun_ic_call1(&ic_append, ob, id_append_eq, val);
}

/* Core `<%== expr %>` fast append directly into @raw_buffer */
void rubun_erb_append_safe_expr(VALUE ob, VALUE raw_buf, VALUE val) {
    if (NIL_P(val)) return;
    if (RUBUN_LIKELY(!NIL_P(raw_buf))) {
        if (FIXNUM_P(val)) {
            rubun_erb_cat_fixnum(raw_buf, FIX2LONG(val));
            return;
        }
        if (RB_TYPE_P(val, T_STRING)) {
            if (RUBUN_LIKELY(rubun_erb_cat_str_raw(raw_buf, val))) return;
        } else {
            VALUE s = rb_obj_as_string(val);
            if (RUBUN_LIKELY(RB_TYPE_P(s, T_STRING) && rubun_erb_cat_str_raw(raw_buf, s))) return;
        }
    }
    static RubunIC ic_safe_expr = RUBUN_IC_INIT;
    static ID id_safe_expr_eq = 0;
    if (RUBUN_UNLIKELY(!id_safe_expr_eq)) id_safe_expr_eq = rb_intern("safe_expr_append=");
    rubun_ic_call1(&ic_safe_expr, ob, id_safe_expr_eq, val);
}

/* Extract @raw_buffer if ob is an exact ActionView::OutputBuffer with T_STRING @raw_buffer */
VALUE rubun_erb_output_buffer_raw(VALUE ob) {
    static RubunIvarCache ivc_raw = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(ob) && RBASIC_CLASS(ob) == rubun_cOutputBuffer)) {
        VALUE raw = rubun_ivar_get_ic(&ivc_raw, ob, id_ivar_raw_buffer);
        if (RUBUN_LIKELY(RB_TYPE_P(raw, T_STRING))) return raw;
    }
    return Qnil;
}

/* Create a pre-sized ActionView::OutputBuffer directly in C! */
VALUE rubun_erb_new_output_buffer(long cap_hint) {
    static RubunIvarCache ivc_raw = RUBUN_IVAR_CACHE_INIT;
    if (RUBUN_UNLIKELY(NIL_P(rubun_cOutputBuffer))) {
        return Qnil;
    }
    if (cap_hint < 64) cap_hint = 64;
    VALUE ob = rb_obj_alloc(rubun_cOutputBuffer);
    VALUE raw = rubun_erb_utf8_buf_new(cap_hint);
    rubun_ivar_set_ic(&ivc_raw, ob, id_ivar_raw_buffer, raw);
    return ob;
}

/* ── Section 2: ActionView::OutputBuffer, SafeBuffer & ERB::Util Methods ── */

static VALUE rubun_obj_html_safe_p(VALUE self) {
    (void)self;
    return Qfalse;
}

static VALUE rubun_sb_html_safe_p(VALUE self) {
    static RubunIvarCache ivc_sb_unsafe = RUBUN_IVAR_CACHE_INIT;
    return NIL_P(rubun_ivar_get_ic(&ivc_sb_unsafe, self, id_ivar_html_unsafe)) ? Qtrue : Qfalse;
}

static VALUE rubun_sb_to_s(VALUE self) {
    return self;
}

static VALUE rubun_ob_safe_concat(VALUE self, VALUE val) {
    static RubunIvarCache ivc_raw = RUBUN_IVAR_CACHE_INIT;
    VALUE raw = rubun_ivar_get_ic(&ivc_raw, self, id_ivar_raw_buffer);
    if (RUBUN_LIKELY(!NIL_P(val) && RB_TYPE_P(raw, T_STRING) && RB_TYPE_P(val, T_STRING))) {
        if (RUBUN_LIKELY(rubun_erb_cat_str_raw(raw, val))) return self;
    }
    return rb_funcallv(self, id_orig_ob_safe_concat, 1, &val);
}

static VALUE rubun_ob_lshift(VALUE self, VALUE val) {
    static RubunIvarCache ivc_raw = RUBUN_IVAR_CACHE_INIT;
    if (NIL_P(val)) return self;
    VALUE raw = rubun_ivar_get_ic(&ivc_raw, self, id_ivar_raw_buffer);
    if (RUBUN_LIKELY(RB_TYPE_P(raw, T_STRING))) {
        if (FIXNUM_P(val)) {
            rubun_erb_cat_fixnum(raw, FIX2LONG(val));
            return self;
        }
        if (RUBUN_EXACT_STR_P(val)) {
            if (RUBUN_LIKELY(rubun_erb_html_escape_into(raw, val))) return self;
        } else if (!RB_SPECIAL_CONST_P(val) && RBASIC_CLASS(val) == rubun_cSafeBuffer) {
            if (rubun_erb_is_html_safe(val)) {
                if (RUBUN_LIKELY(rubun_erb_cat_str_raw(raw, val))) return self;
            } else {
                if (RUBUN_LIKELY(rubun_erb_html_escape_into(raw, val))) return self;
            }
        } else {
            VALUE s = RB_TYPE_P(val, T_STRING) ? val : rb_obj_as_string(val);
            if (RUBUN_LIKELY(RB_TYPE_P(s, T_STRING))) {
                if (rubun_erb_is_html_safe(s)) {
                    if (RUBUN_LIKELY(rubun_erb_cat_str_raw(raw, s))) return self;
                } else {
                    if (RUBUN_LIKELY(rubun_erb_html_escape_into(raw, s))) return self;
                }
            }
        }
    }
    return rb_funcallv(self, id_orig_ob_lshift, 1, &val);
}

static VALUE rubun_ob_safe_expr_append(VALUE self, VALUE val) {
    static RubunIvarCache ivc_raw = RUBUN_IVAR_CACHE_INIT;
    if (NIL_P(val)) return self;
    VALUE raw = rubun_ivar_get_ic(&ivc_raw, self, id_ivar_raw_buffer);
    if (RUBUN_LIKELY(RB_TYPE_P(raw, T_STRING))) {
        if (FIXNUM_P(val)) {
            rubun_erb_cat_fixnum(raw, FIX2LONG(val));
            return self;
        }
        VALUE s = RB_TYPE_P(val, T_STRING) ? val : rb_obj_as_string(val);
        if (RUBUN_LIKELY(RB_TYPE_P(s, T_STRING) && rubun_erb_cat_str_raw(raw, s))) return self;
    }
    return rb_funcallv(self, id_orig_ob_safe_expr, 1, &val);
}

static VALUE rubun_erb_unwrapped_html_escape(VALUE self, VALUE s) {
    rubun_erb_init_enc_indices();
    if (!RB_TYPE_P(s, T_STRING)) s = rb_obj_as_string(s);
    if (rubun_erb_is_html_safe(s)) return s;
    int enc = rb_enc_get_index(s);
    if (RUBUN_LIKELY(rubun_erb_enc_ok(enc))) {
        const unsigned char *p = (const unsigned char *)RSTRING_PTR(s);
        long len = RSTRING_LEN(s);
        long i = 0;
#if RUBUN_HAS_NEON
        const uint8x16_t v_amp = vdupq_n_u8('&');
        const uint8x16_t v_lt  = vdupq_n_u8('<');
        const uint8x16_t v_gt  = vdupq_n_u8('>');
        const uint8x16_t v_dq  = vdupq_n_u8('"');
        const uint8x16_t v_sq  = vdupq_n_u8('\'');
        while (i + 16 <= len) {
            uint8x16_t v = vld1q_u8(p + i);
            uint8x16_t m = vorrq_u8(
                vorrq_u8(vceqq_u8(v, v_amp), vceqq_u8(v, v_lt)),
                vorrq_u8(vorrq_u8(vceqq_u8(v, v_gt), vceqq_u8(v, v_dq)), vceqq_u8(v, v_sq))
            );
            if (vmaxvq_u8(m) != 0) break;
            i += 16;
        }
#endif
        for (; i < len; i++) {
            unsigned char c = p[i];
            if (c == '&' || c == '<' || c == '>' || c == '"' || c == '\'') break;
        }
        if (i == len) return s; /* zero allocation when already clean! */
        VALUE out = rb_str_buf_new(len + (len >> 3) + 32);
        rb_enc_associate_index(out, enc);
        RB_ENC_CODERANGE_SET(out, RUBY_ENC_CODERANGE_7BIT);
        if (RUBUN_LIKELY(rubun_erb_html_escape_into(out, s))) return out;
    }
    return rb_funcallv(self, id_orig_erb_unwrapped, 1, &s);
}

static VALUE rubun_erb_html_escape(VALUE self, VALUE s) {
    VALUE u = rubun_erb_unwrapped_html_escape(self, s);
    if (!RB_SPECIAL_CONST_P(u) && RBASIC_CLASS(u) == rubun_cSafeBuffer) {
        if (rubun_erb_is_html_safe(u)) return u;
    }
    if (RUBUN_LIKELY(RB_TYPE_P(u, T_STRING) && !NIL_P(rubun_cSafeBuffer))) {
        VALUE sb = rb_obj_alloc(rubun_cSafeBuffer);
        rb_str_replace(sb, u);
        return sb;
    }
    return rb_funcallv(u, id_html_safe, 0, NULL);
}

static VALUE rubun_xml_name_escape(VALUE self, VALUE name) {
    rubun_erb_init_enc_indices();
    VALUE s = RB_TYPE_P(name, T_STRING) ? name : (SYMBOL_P(name) ? rb_sym2str(name) : rb_obj_as_string(name));
    if (RUBUN_LIKELY(RB_TYPE_P(s, T_STRING) && rubun_erb_enc_ok(rb_enc_get_index(s)))) {
        const unsigned char *p = (const unsigned char *)RSTRING_PTR(s);
        long len = RSTRING_LEN(s);
        if (len == 0) return rb_utf8_str_new("", 0);
        unsigned char c0 = p[0];
        if ((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_' || c0 == ':' || c0 == '@') {
            long i = 1;
            for (; i < len; i++) {
                unsigned char c = p[i];
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':' || c == '@')) {
                    break;
                }
            }
            if (i == len) return s; /* valid ASCII XML name in 3ns, zero regex! */
        }
    }
    return rb_funcallv(self, id_orig_xml_name_esc, 1, &name);
}

/* ── Section 3: Native C TagBuilder, dom_id, token_list & Direct-Stream Fusion ── */

static inline int rubun_bytes_blank_p(const unsigned char *p, long len) {
    for (long i = 0; i < len; i++) {
        unsigned char c = p[i];
        if (c > 0x20 && c < 0x80) return 0;
        if (c >= 0x80) return -1; /* non-ASCII: defer to Ruby blank? */
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != '\v') return 0;
    }
    return 1;
}

static inline int rubun_is_valid_ascii_xml_name(const unsigned char *p, long len) {
    if (len <= 0) return 0;
    unsigned char c0 = p[0];
    if (!((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_' || c0 == ':' || c0 == '@')) return 0;
    for (long i = 1; i < len; i++) {
        unsigned char c = p[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':' || c == '@')) {
            return 0;
        }
    }
    return 1;
}

/* Exact 44 HTML boolean attributes from ActionView::Helpers::TagHelper::BOOLEAN_ATTRIBUTES */
static int rubun_is_boolean_attr(const char *s, long len) {
    if (len < 4 || len > 19) return 0;
    switch (s[0]) {
    case 'a':
        if (len == 5 && memcmp(s, "async", 5) == 0) return 1;
        if (len == 8 && memcmp(s, "autoplay", 8) == 0) return 1;
        if (len == 9 && memcmp(s, "autofocus", 9) == 0) return 1;
        if (len == 15 && memcmp(s, "allowfullscreen", 15) == 0) return 1;
        if (len == 19 && memcmp(s, "allowpaymentrequest", 19) == 0) return 1;
        return 0;
    case 'c':
        if (len == 7 && (memcmp(s, "checked", 7) == 0 || memcmp(s, "compact", 7) == 0)) return 1;
        if (len == 8 && memcmp(s, "controls", 8) == 0) return 1;
        return 0;
    case 'd':
        if (len == 5 && memcmp(s, "defer", 5) == 0) return 1;
        if (len == 7 && (memcmp(s, "declare", 7) == 0 || memcmp(s, "default", 7) == 0)) return 1;
        if (len == 8 && memcmp(s, "disabled", 8) == 0) return 1;
        if (len == 12 && memcmp(s, "defaultmuted", 12) == 0) return 1;
        if (len == 14 && memcmp(s, "defaultchecked", 14) == 0) return 1;
        if (len == 15 && memcmp(s, "defaultselected", 15) == 0) return 1;
        return 0;
    case 'e':
        return (len == 7 && memcmp(s, "enabled", 7) == 0);
    case 'f':
        return (len == 14 && memcmp(s, "formnovalidate", 14) == 0);
    case 'h':
        return (len == 6 && memcmp(s, "hidden", 6) == 0);
    case 'i':
        if (len == 5 && (memcmp(s, "inert", 5) == 0 || memcmp(s, "ismap", 5) == 0)) return 1;
        if (len == 9 && memcmp(s, "itemscope", 9) == 0) return 1;
        if (len == 13 && memcmp(s, "indeterminate", 13) == 0) return 1;
        return 0;
    case 'l':
        return (len == 4 && memcmp(s, "loop", 4) == 0);
    case 'm':
        if (len == 5 && memcmp(s, "muted", 5) == 0) return 1;
        if (len == 8 && memcmp(s, "multiple", 8) == 0) return 1;
        return 0;
    case 'n':
        if (len == 6 && (memcmp(s, "nohref", 6) == 0 || memcmp(s, "nowrap", 6) == 0)) return 1;
        if (len == 7 && memcmp(s, "noshade", 7) == 0) return 1;
        if (len == 8 && (memcmp(s, "nomodule", 8) == 0 || memcmp(s, "noresize", 8) == 0)) return 1;
        if (len == 10 && memcmp(s, "novalidate", 10) == 0) return 1;
        return 0;
    case 'o':
        return (len == 4 && memcmp(s, "open", 4) == 0);
    case 'p':
        if (len == 11 && (memcmp(s, "pauseonexit", 11) == 0 || memcmp(s, "playsinline", 11) == 0)) return 1;
        return 0;
    case 'r':
        if (len == 8 && (memcmp(s, "readonly", 8) == 0 || memcmp(s, "required", 8) == 0 || memcmp(s, "reversed", 8) == 0)) return 1;
        return 0;
    case 's':
        if (len == 6 && memcmp(s, "scoped", 6) == 0) return 1;
        if (len == 8 && (memcmp(s, "seamless", 8) == 0 || memcmp(s, "selected", 8) == 0 || memcmp(s, "sortable", 8) == 0)) return 1;
        return 0;
    case 't':
        if (len == 9 && memcmp(s, "truespeed", 9) == 0) return 1;
        if (len == 13 && memcmp(s, "typemustmatch", 13) == 0) return 1;
        return 0;
    case 'v':
        return (len == 7 && memcmp(s, "visible", 7) == 0);
    default:
        return 0;
    }
}

/* Append attribute value into dst with exact TagBuilder#tag_option escaping rules:
 * - if escape && !html_safe?: full HTML escape (& < > " ')
 * - if !escape || html_safe?: quote-only escape (" -> &quot;)
 */
static int rubun_append_attr_val_scalar(VALUE dst, VALUE val, int escape) {
    if (NIL_P(val)) return 1;
    if (FIXNUM_P(val)) {
        rubun_erb_cat_fixnum(dst, FIX2LONG(val));
        return 1;
    }
    if (val == Qtrue)  { rubun_erb_cat_lit(dst, "true", 4, 1);  return 1; }
    if (val == Qfalse) { rubun_erb_cat_lit(dst, "false", 5, 1); return 1; }
    if (SYMBOL_P(val)) {
        VALUE s = rb_sym2str(val);
        return escape ? rubun_erb_html_escape_into(dst, s) : rubun_erb_quote_escape_into(dst, s);
    }
    if (RUBUN_EXACT_STR_P(val)) {
        return escape ? rubun_erb_html_escape_into(dst, val) : rubun_erb_quote_escape_into(dst, val);
    }
    if (!RB_SPECIAL_CONST_P(val) && RBASIC_CLASS(val) == rubun_cSafeBuffer) {
        if (escape && !rubun_erb_is_html_safe(val)) {
            return rubun_erb_html_escape_into(dst, val);
        }
        return rubun_erb_quote_escape_into(dst, val);
    }
    if (RB_TYPE_P(val, T_REGEXP)) {
        static ID id_source = 0;
        if (RUBUN_UNLIKELY(!id_source)) id_source = rb_intern("source");
        VALUE src = rb_funcallv(val, id_source, 0, NULL);
        return escape ? rubun_erb_html_escape_into(dst, src) : rubun_erb_quote_escape_into(dst, src);
    }
    VALUE s = RB_TYPE_P(val, T_STRING) ? val : rb_obj_as_string(val);
    if (!RB_TYPE_P(s, T_STRING)) return 0;
    if (escape && !rubun_erb_is_html_safe(s)) {
        return rubun_erb_html_escape_into(dst, s);
    }
    return rubun_erb_quote_escape_into(dst, s);
}

typedef struct {
    VALUE dst;
    int   escape;
    int   count;
    int   failed;
} RubunTagValCtx;

static int rubun_stream_build_tag_values(RubunTagValCtx *ctx, VALUE val);

static int rubun_btv_hash_i(VALUE key, VALUE val, VALUE arg) {
    RubunTagValCtx *ctx = (RubunTagValCtx *)arg;
    if (!RTEST(val)) return ST_CONTINUE;
    if (NIL_P(key) || key == Qfalse) return ST_CONTINUE;
    VALUE ks;
    if (SYMBOL_P(key)) {
        ks = rb_sym2str(key);
    } else if (RUBUN_EXACT_STR_P(key)) {
        ks = key;
    } else {
        if (!RTEST(rubun_present_p(key))) return ST_CONTINUE;
        ks = rb_obj_as_string(key);
    }
    int bp = rubun_bytes_blank_p((const unsigned char *)RSTRING_PTR(ks), RSTRING_LEN(ks));
    if (bp == 1) return ST_CONTINUE;
    if (bp < 0 && !RTEST(rubun_present_p(ks))) return ST_CONTINUE;

    if (ctx->count > 0) rubun_erb_cat_lit(ctx->dst, " ", 1, 1);
    if (!rubun_append_attr_val_scalar(ctx->dst, ks, ctx->escape)) {
        ctx->failed = 1;
        return ST_STOP;
    }
    ctx->count++;
    return ST_CONTINUE;
}

/* Streams ActionView::Helpers::TagHelper.build_tag_values(val) directly into ctx->dst! */
static int rubun_stream_build_tag_values(RubunTagValCtx *ctx, VALUE val) {
    if (NIL_P(val) || val == Qfalse) return 1;
    if (RB_TYPE_P(val, T_HASH)) {
        rb_hash_foreach(val, rubun_btv_hash_i, (VALUE)ctx);
        return !ctx->failed;
    }
    if (RB_TYPE_P(val, T_ARRAY)) {
        long n = RARRAY_LEN(val);
        for (long i = 0; i < n; i++) {
            if (!rubun_stream_build_tag_values(ctx, RARRAY_CONST_PTR(val)[i])) return 0;
        }
        return 1;
    }
    if (RUBUN_EXACT_STR_P(val) || (!RB_SPECIAL_CONST_P(val) && RBASIC_CLASS(val) == rubun_cSafeBuffer)) {
        int bp = rubun_bytes_blank_p((const unsigned char *)RSTRING_PTR(val), RSTRING_LEN(val));
        if (bp == 1) return 1;
        if (bp < 0 && !RTEST(rubun_present_p(val))) return 1;
        if (ctx->count > 0) rubun_erb_cat_lit(ctx->dst, " ", 1, 1);
        if (!rubun_append_attr_val_scalar(ctx->dst, val, ctx->escape)) { ctx->failed = 1; return 0; }
        ctx->count++;
        return 1;
    }
    if (SYMBOL_P(val)) {
        VALUE s = rb_sym2str(val);
        int bp = rubun_bytes_blank_p((const unsigned char *)RSTRING_PTR(s), RSTRING_LEN(s));
        if (bp == 1) return 1;
        if (ctx->count > 0) rubun_erb_cat_lit(ctx->dst, " ", 1, 1);
        if (!rubun_append_attr_val_scalar(ctx->dst, s, ctx->escape)) { ctx->failed = 1; return 0; }
        ctx->count++;
        return 1;
    }
    if (FIXNUM_P(val) || val == Qtrue) {
        if (ctx->count > 0) rubun_erb_cat_lit(ctx->dst, " ", 1, 1);
        rubun_append_attr_val_scalar(ctx->dst, val, ctx->escape);
        ctx->count++;
        return 1;
    }
    if (!RTEST(rubun_present_p(val))) return 1;
    if (ctx->count > 0) rubun_erb_cat_lit(ctx->dst, " ", 1, 1);
    if (!rubun_append_attr_val_scalar(ctx->dst, val, ctx->escape)) { ctx->failed = 1; return 0; }
    ctx->count++;
    return 1;
}

/* Append " prefix-dasherized_key=\"" directly into dst; returns 0 if key needs fallback */
static int rubun_append_prefixed_attr_name(VALUE dst, const char *prefix, long plen, VALUE k, int escape) {
    if (NIL_P(k) || k == Qfalse) return -1; /* skip blank */
    VALUE ks;
    if (SYMBOL_P(k)) {
        ks = rb_sym2str(k);
    } else if (RUBUN_EXACT_STR_P(k)) {
        ks = k;
    } else {
        if (RTEST(rubun_blank_p(k))) return -1;
        ks = rb_obj_as_string(k);
        if (!RB_TYPE_P(ks, T_STRING)) return 0;
    }
    const unsigned char *kp = (const unsigned char *)RSTRING_PTR(ks);
    long klen = RSTRING_LEN(ks);
    int bp = rubun_bytes_blank_p(kp, klen);
    if (bp == 1) return -1;
    if (bp < 0) return 0;

    /* Dasherize + validate ASCII XML name in a stack buffer (99.9% <= 128 bytes) */
    if (RUBUN_UNLIKELY(plen + 1 + klen + 4 > 256)) return 0;
    char tmp[256];
    long pos = 0;
    tmp[pos++] = ' ';
    memcpy(tmp + pos, prefix, (size_t)plen);
    pos += plen;
    tmp[pos++] = '-';
    for (long i = 0; i < klen; i++) {
        unsigned char c = kp[i];
        if (c == '_') c = '-';
        if (escape) {
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '.' || c == ':' || c == '@')) {
                return 0; /* non-trivial XML escape: fallback */
            }
        } else if (c >= 0x80) {
            return 0;
        }
        tmp[pos++] = (char)c;
    }
    tmp[pos++] = '=';
    tmp[pos++] = '"';
    rubun_erb_cat_lit(dst, tmp, pos, 1);
    return 1;
}

typedef struct {
    VALUE dst;
    int   escape;
    int   failed;
    const char *prefix;
    long  prefix_len;
} RubunPrefixCtx;

static int rubun_data_hash_i(VALUE k, VALUE v, VALUE arg) {
    RubunPrefixCtx *pctx = (RubunPrefixCtx *)arg;
    if (NIL_P(v)) return ST_CONTINUE;
    int rc = rubun_append_prefixed_attr_name(pctx->dst, pctx->prefix, pctx->prefix_len, k, pctx->escape);
    if (rc < 0) return ST_CONTINUE;
    if (rc == 0) { pctx->failed = 1; return ST_STOP; }

    /* prefix_tag_option: String, Symbol, BigDecimal skip to_json; Fixnum/true/false JSON == to_s! */
    if (RUBUN_EXACT_STR_P(v) || SYMBOL_P(v) || FIXNUM_P(v) || v == Qtrue || v == Qfalse ||
        (!RB_SPECIAL_CONST_P(v) && RBASIC_CLASS(v) == rubun_cSafeBuffer)) {
        if (!rubun_append_attr_val_scalar(pctx->dst, v, pctx->escape)) { pctx->failed = 1; return ST_STOP; }
    } else if (!NIL_P(rubun_cBigDecimal) && rb_obj_is_kind_of(v, rubun_cBigDecimal)) {
        if (!rubun_append_attr_val_scalar(pctx->dst, v, pctx->escape)) { pctx->failed = 1; return ST_STOP; }
    } else {
        VALUE jv = rb_funcallv(v, id_to_json, 0, NULL);
        if (!rubun_append_attr_val_scalar(pctx->dst, jv, pctx->escape)) { pctx->failed = 1; return ST_STOP; }
    }
    rubun_erb_cat_lit(pctx->dst, "\"", 1, 1);
    return ST_CONTINUE;
}

static int rubun_aria_hash_i(VALUE k, VALUE v, VALUE arg) {
    RubunPrefixCtx *pctx = (RubunPrefixCtx *)arg;
    if (NIL_P(v)) return ST_CONTINUE;
    if (RB_TYPE_P(v, T_ARRAY) || RB_TYPE_P(v, T_HASH)) {
        /* Must omit entire aria-* attr if tokens.none?! Save len and rollback if count == 0! */
        long saved_len = RSTRING_LEN(pctx->dst);
        int saved_cr = RB_ENC_CODERANGE(pctx->dst);
        int rc = rubun_append_prefixed_attr_name(pctx->dst, pctx->prefix, pctx->prefix_len, k, pctx->escape);
        if (rc < 0) return ST_CONTINUE;
        if (rc == 0) { pctx->failed = 1; return ST_STOP; }
        RubunTagValCtx vctx = { pctx->dst, pctx->escape, 0, 0 };
        if (!rubun_stream_build_tag_values(&vctx, v)) { pctx->failed = 1; return ST_STOP; }
        if (vctx.count == 0) {
            rb_str_set_len(pctx->dst, saved_len);
            if (saved_cr != RUBY_ENC_CODERANGE_UNKNOWN) RB_ENC_CODERANGE_SET(pctx->dst, saved_cr);
            return ST_CONTINUE;
        }
        rubun_erb_cat_lit(pctx->dst, "\"", 1, 1);
        return ST_CONTINUE;
    }
    int rc = rubun_append_prefixed_attr_name(pctx->dst, pctx->prefix, pctx->prefix_len, k, pctx->escape);
    if (rc < 0) return ST_CONTINUE;
    if (rc == 0) { pctx->failed = 1; return ST_STOP; }
    if (!rubun_append_attr_val_scalar(pctx->dst, v, pctx->escape)) { pctx->failed = 1; return ST_STOP; }
    rubun_erb_cat_lit(pctx->dst, "\"", 1, 1);
    return ST_CONTINUE;
}

typedef struct {
    VALUE dst;
    int   escape;
    int   failed;
} RubunTagOptsCtx;

static int rubun_tag_opts_hash_i(VALUE key, VALUE value, VALUE arg) {
    RubunTagOptsCtx *ctx = (RubunTagOptsCtx *)arg;
    if (NIL_P(key) || key == Qfalse) return ST_CONTINUE;

    VALUE name_str;
    if (SYMBOL_P(key)) {
        name_str = rb_sym2str(key);
    } else if (RUBUN_EXACT_STR_P(key)) {
        name_str = key;
    } else {
        if (RTEST(rubun_blank_p(key))) return ST_CONTINUE;
        name_str = rb_obj_as_string(key);
        if (!RB_TYPE_P(name_str, T_STRING)) { ctx->failed = 1; return ST_STOP; }
    }
    const unsigned char *np = (const unsigned char *)RSTRING_PTR(name_str);
    long nlen = RSTRING_LEN(name_str);
    int bp = rubun_bytes_blank_p(np, nlen);
    if (bp == 1) return ST_CONTINUE;
    if (bp < 0) { ctx->failed = 1; return ST_STOP; }

    /* :data / "data" + Hash */
    if (nlen == 4 && memcmp(np, "data", 4) == 0 && RB_TYPE_P(value, T_HASH)) {
        RubunPrefixCtx pctx = { ctx->dst, ctx->escape, 0, "data", 4 };
        rb_hash_foreach(value, rubun_data_hash_i, (VALUE)&pctx);
        if (pctx.failed) { ctx->failed = 1; return ST_STOP; }
        return ST_CONTINUE;
    }
    /* :aria / "aria" + Hash */
    if (nlen == 4 && memcmp(np, "aria", 4) == 0 && RB_TYPE_P(value, T_HASH)) {
        RubunPrefixCtx pctx = { ctx->dst, ctx->escape, 0, "aria", 4 };
        rb_hash_foreach(value, rubun_aria_hash_i, (VALUE)&pctx);
        if (pctx.failed) { ctx->failed = 1; return ST_STOP; }
        return ST_CONTINUE;
    }
    /* Boolean attributes */
    if (rubun_is_boolean_attr((const char *)np, nlen)) {
        if (RTEST(value)) {
            char bbuf[64];
            bbuf[0] = ' ';
            memcpy(bbuf + 1, np, (size_t)nlen);
            bbuf[1 + nlen] = '=';
            bbuf[2 + nlen] = '"';
            memcpy(bbuf + 3 + nlen, np, (size_t)nlen);
            bbuf[3 + nlen + nlen] = '"';
            rubun_erb_cat_lit(ctx->dst, bbuf, 4 + nlen + nlen, 1);
        }
        return ST_CONTINUE;
    }

    if (NIL_P(value)) return ST_CONTINUE;

    /* Validate XML name when escape == true */
    if (ctx->escape && !rubun_is_valid_ascii_xml_name(np, nlen)) {
        ctx->failed = 1;
        return ST_STOP;
    }

    rubun_erb_cat_lit(ctx->dst, " ", 1, 1);
    rubun_erb_cat_lit(ctx->dst, (const char *)np, nlen, 1);
    rubun_erb_cat_lit(ctx->dst, "=\"", 2, 1);

    if (RB_TYPE_P(value, T_ARRAY) || RB_TYPE_P(value, T_HASH)) {
        if (nlen == 5 && memcmp(np, "class", 5) == 0) {
            RubunTagValCtx vctx = { ctx->dst, ctx->escape, 0, 0 };
            if (!rubun_stream_build_tag_values(&vctx, value)) { ctx->failed = 1; return ST_STOP; }
        } else if (RB_TYPE_P(value, T_ARRAY)) {
            long alen = RARRAY_LEN(value);
            for (long i = 0; i < alen; i++) {
                if (i > 0) rubun_erb_cat_lit(ctx->dst, " ", 1, 1);
                VALUE el = RARRAY_CONST_PTR(value)[i];
                if (RB_TYPE_P(el, T_ARRAY) || RB_TYPE_P(el, T_HASH)) { ctx->failed = 1; return ST_STOP; }
                if (!rubun_append_attr_val_scalar(ctx->dst, el, ctx->escape)) { ctx->failed = 1; return ST_STOP; }
            }
        } else {
            ctx->failed = 1;
            return ST_STOP;
        }
    } else {
        if (!rubun_append_attr_val_scalar(ctx->dst, value, ctx->escape)) {
            ctx->failed = 1;
            return ST_STOP;
        }
    }

    rubun_erb_cat_lit(ctx->dst, "\"", 1, 1);
    return ST_CONTINUE;
}

/* Stream TagBuilder#tag_options directly into dst; returns 1 on success, 0 on fallback */
static int rubun_stream_tag_options(VALUE dst, VALUE options, int escape) {
    if (NIL_P(options)) return 1;
    if (RUBUN_UNLIKELY(!RB_TYPE_P(options, T_HASH))) return 0;
    if (RHASH_EMPTY_P(options)) return 1;
    RubunTagOptsCtx ctx = { dst, escape, 0 };
    rb_hash_foreach(options, rubun_tag_opts_hash_i, (VALUE)&ctx);
    return !ctx.failed;
}

static VALUE rubun_tb_tag_options(int argc, VALUE *argv, VALUE self) {
    if (RUBUN_UNLIKELY(argc < 1 || argc > 2)) {
        return rb_funcallv(self, id_orig_tag_options, argc, argv);
    }
    VALUE options = argv[0];
    int escape = (argc == 2) ? RTEST(argv[1]) : 1;
    if (NIL_P(options)) return Qnil;
    if (RUBUN_LIKELY(RB_TYPE_P(options, T_HASH))) {
        if (RHASH_EMPTY_P(options)) return Qnil;
        VALUE out = rubun_erb_utf8_buf_new(128);
        if (RUBUN_LIKELY(rubun_stream_tag_options(out, options, escape))) {
            return (RSTRING_LEN(out) == 0) ? Qnil : out;
        }
    }
    return rb_funcallv(self, id_orig_tag_options, argc, argv);
}

static VALUE rubun_tb_content_tag_string(int argc, VALUE *argv, VALUE self) {
    if (RUBUN_UNLIKELY(argc < 3 || argc > 4 || NIL_P(rubun_cSafeBuffer))) {
        return rb_funcallv(self, id_orig_content_tag_string, argc, argv);
    }
    VALUE name    = argv[0];
    VALUE content = argv[1];
    VALUE options = argv[2];
    int escape    = (argc == 4) ? RTEST(argv[3]) : 1;

    VALUE name_s = SYMBOL_P(name) ? rb_sym2str(name) : (RUBUN_EXACT_STR_P(name) ? name : Qnil);
    if (RUBUN_UNLIKELY(NIL_P(name_s))) {
        return rb_funcallv(self, id_orig_content_tag_string, argc, argv);
    }
    /* Only fast-path simple content types so custom #present? overrides stay exact */
    int content_simple = (NIL_P(content) || FIXNUM_P(content) || SYMBOL_P(content) ||
                          content == Qtrue || content == Qfalse ||
                          RUBUN_EXACT_STR_P(content) ||
                          (!RB_SPECIAL_CONST_P(content) && RBASIC_CLASS(content) == rubun_cSafeBuffer));
    if (RUBUN_UNLIKELY(!content_simple)) {
        return rb_funcallv(self, id_orig_content_tag_string, argc, argv);
    }

    const char *np = RSTRING_PTR(name_s);
    long nlen = RSTRING_LEN(name_s);
    long clen = RB_TYPE_P(content, T_STRING) ? RSTRING_LEN(content) : 16;
    long cap = (nlen * 2) + clen + (NIL_P(options) ? 8 : 128);

    VALUE sb = rb_obj_alloc(rubun_cSafeBuffer);
    rb_str_modify_expand(sb, cap);
    rb_enc_associate_index(sb, rubun_utf8_idx);
    RB_ENC_CODERANGE_SET(sb, RUBY_ENC_CODERANGE_7BIT);

    rubun_erb_cat_lit(sb, "<", 1, 1);
    if (!rubun_erb_cat_str_raw(sb, name_s)) {
        return rb_funcallv(self, id_orig_content_tag_string, argc, argv);
    }
    if (!NIL_P(options) && !rubun_stream_tag_options(sb, options, escape)) {
        return rb_funcallv(self, id_orig_content_tag_string, argc, argv);
    }
    rubun_erb_cat_lit(sb, ">", 1, 1);

    /* PRE_CONTENT_STRINGS[:textarea] == "\n" */
    if (RUBUN_UNLIKELY(nlen == 8 && memcmp(np, "textarea", 8) == 0)) {
        rubun_erb_cat_lit(sb, "\n", 1, 1);
    }

    if (!NIL_P(content)) {
        if (FIXNUM_P(content)) {
            rubun_erb_cat_fixnum(sb, FIX2LONG(content));
        } else if (content == Qtrue) {
            rubun_erb_cat_lit(sb, "true", 4, 1);
        } else if (content == Qfalse) {
            rubun_erb_cat_lit(sb, "false", 5, 1);
        } else if (SYMBOL_P(content)) {
            VALUE cs = rb_sym2str(content);
            int ok = escape ? rubun_erb_html_escape_into(sb, cs) : rubun_erb_cat_str_raw(sb, cs);
            if (!ok) return rb_funcallv(self, id_orig_content_tag_string, argc, argv);
        } else if (RB_TYPE_P(content, T_STRING)) {
            int ok;
            if (escape && !rubun_erb_is_html_safe(content)) {
                ok = rubun_erb_html_escape_into(sb, content);
            } else {
                ok = rubun_erb_cat_str_raw(sb, content);
            }
            if (!ok) return rb_funcallv(self, id_orig_content_tag_string, argc, argv);
        }
    }

    rubun_erb_cat_lit(sb, "</", 2, 1);
    rubun_erb_cat_str_raw(sb, name_s);
    rubun_erb_cat_lit(sb, ">", 1, 1);
    return sb;
}

static VALUE rubun_tb_self_closing_tag_string(int argc, VALUE *argv, VALUE self) {
    if (RUBUN_UNLIKELY(argc < 2 || argc > 4 || NIL_P(rubun_cSafeBuffer))) {
        return rb_funcallv(self, id_orig_self_closing_tag_string, argc, argv);
    }
    VALUE name    = argv[0];
    VALUE options = argv[1];
    int escape    = (argc >= 3) ? RTEST(argv[2]) : 1;
    VALUE suffix  = (argc == 4) ? argv[3] : Qnil;

    VALUE name_s = SYMBOL_P(name) ? rb_sym2str(name) : (RUBUN_EXACT_STR_P(name) ? name : Qnil);
    if (RUBUN_UNLIKELY(NIL_P(name_s) || (!NIL_P(suffix) && !RB_TYPE_P(suffix, T_STRING)))) {
        return rb_funcallv(self, id_orig_self_closing_tag_string, argc, argv);
    }

    VALUE sb = rb_obj_alloc(rubun_cSafeBuffer);
    rb_str_modify_expand(sb, RSTRING_LEN(name_s) + 96);
    rb_enc_associate_index(sb, rubun_utf8_idx);
    RB_ENC_CODERANGE_SET(sb, RUBY_ENC_CODERANGE_7BIT);

    rubun_erb_cat_lit(sb, "<", 1, 1);
    if (!rubun_erb_cat_str_raw(sb, name_s)) {
        return rb_funcallv(self, id_orig_self_closing_tag_string, argc, argv);
    }
    if (!NIL_P(options) && !rubun_stream_tag_options(sb, options, escape)) {
        return rb_funcallv(self, id_orig_self_closing_tag_string, argc, argv);
    }
    if (NIL_P(suffix)) {
        rubun_erb_cat_lit(sb, " />", 3, 1);
    } else {
        rubun_erb_cat_str_raw(sb, suffix);
    }
    return sb;
}

/* ── Exported Direct-Stream Tag Fusion Helpers (called by AOT ERB codegen!) ── */

/* Fast cached guard: verify view.method(:tag) is standard ActionView::Helpers::TagHelper#tag (~1ns!) */
#define TAG_OK_CACHE_CAP 64
typedef struct {
    VALUE    klass;
    uint64_t epoch;
    uint8_t  ok;
} RubunTagOkEntry;

static RubunTagOkEntry rubun_tag_ok_cache[TAG_OK_CACHE_CAP];
static ID id_tag_m = 0, id_imeth_tag = 0, id_owner_tag = 0;

typedef struct { VALUE cls; ID mid; } TagLookupArg;
static VALUE tag_imeth_cb(VALUE arg) {
    TagLookupArg *a = (TagLookupArg *)arg;
    VALUE sym = ID2SYM(a->mid);
    return rb_funcallv(a->cls, id_imeth_tag, 1, &sym);
}

int rubun_erb_tag_ok(VALUE view) {
    if (RUBUN_UNLIKELY(NIL_P(rubun_mTagHelper) || RB_SPECIAL_CONST_P(view))) return 0;
    if (RUBUN_UNLIKELY(!id_tag_m)) {
        id_tag_m = rb_intern("tag");
        id_imeth_tag = rb_intern("instance_method");
        id_owner_tag = rb_intern("owner");
    }
    VALUE cls = RBASIC_CLASS(view);
    uint64_t ep = rubun_epoch_for_id(id_tag_m);
    size_t slot = (((uint64_t)cls >> 4) * 0x9e3779b97f4a7c15ULL) & (TAG_OK_CACHE_CAP - 1);
    RubunTagOkEntry *ce = &rubun_tag_ok_cache[slot];
    if (RUBUN_LIKELY(ce->klass == cls && ce->epoch == ep)) {
        return ce->ok;
    }
    int state = 0;
    TagLookupArg la = { cls, id_tag_m };
    VALUE um = rb_protect(tag_imeth_cb, (VALUE)&la, &state);
    uint8_t ok = 0;
    if (state != 0 || NIL_P(um)) {
        rb_set_errinfo(Qnil);
    } else {
        VALUE owner = rb_funcallv(um, id_owner_tag, 0, NULL);
        ok = (owner == rubun_mTagHelper) ? 1 : 0;
    }
    ce->klass = cls;
    ce->epoch = ep;
    ce->ok    = ok;
    rubun_gc_pin(cls);
    return ok;
}

void rubun_erb_cat_attr(VALUE dst, const char *prefix, long plen, VALUE val, int escape) {
    if (NIL_P(val)) return;
    rubun_erb_cat_lit(dst, prefix, plen, 1);
    if (!rubun_append_attr_val_scalar(dst, val, escape)) {
        VALUE s = rb_obj_as_string(val);
        rb_str_concat(dst, s);
    }
    rubun_erb_cat_lit(dst, "\"", 1, 1);
}

void rubun_erb_cat_data_attr(VALUE dst, const char *prefix, long plen, VALUE val, int escape) {
    if (NIL_P(val)) return;
    rubun_erb_cat_lit(dst, prefix, plen, 1);
    if (RUBUN_EXACT_STR_P(val) || SYMBOL_P(val) || FIXNUM_P(val) || val == Qtrue || val == Qfalse ||
        (!RB_SPECIAL_CONST_P(val) && RBASIC_CLASS(val) == rubun_cSafeBuffer)) {
        rubun_append_attr_val_scalar(dst, val, escape);
    } else if (!NIL_P(rubun_cBigDecimal) && rb_obj_is_kind_of(val, rubun_cBigDecimal)) {
        rubun_append_attr_val_scalar(dst, val, escape);
    } else {
        VALUE jv = rb_funcallv(val, id_to_json, 0, NULL);
        rubun_append_attr_val_scalar(dst, jv, escape);
    }
    rubun_erb_cat_lit(dst, "\"", 1, 1);
}

void rubun_erb_cat_aria_attr(VALUE dst, const char *prefix, long plen, VALUE val, int escape) {
    if (NIL_P(val)) return;
    if (RB_TYPE_P(val, T_ARRAY) || RB_TYPE_P(val, T_HASH)) {
        long saved_len = RSTRING_LEN(dst);
        int saved_cr = RB_ENC_CODERANGE(dst);
        rubun_erb_cat_lit(dst, prefix, plen, 1);
        RubunTagValCtx vctx = { dst, escape, 0, 0 };
        rubun_stream_build_tag_values(&vctx, val);
        if (vctx.count == 0) {
            rb_str_set_len(dst, saved_len);
            if (saved_cr != RUBY_ENC_CODERANGE_UNKNOWN) RB_ENC_CODERANGE_SET(dst, saved_cr);
            return;
        }
        rubun_erb_cat_lit(dst, "\"", 1, 1);
        return;
    }
    rubun_erb_cat_lit(dst, prefix, plen, 1);
    rubun_append_attr_val_scalar(dst, val, escape);
    rubun_erb_cat_lit(dst, "\"", 1, 1);
}

void rubun_erb_cat_class_attr(VALUE dst, VALUE val, int escape) {
    if (NIL_P(val)) return;
    rubun_erb_cat_lit(dst, " class=\"", 8, 1);
    if (RB_TYPE_P(val, T_ARRAY) || RB_TYPE_P(val, T_HASH)) {
        RubunTagValCtx vctx = { dst, escape, 0, 0 };
        rubun_stream_build_tag_values(&vctx, val);
    } else {
        rubun_append_attr_val_scalar(dst, val, escape);
    }
    rubun_erb_cat_lit(dst, "\"", 1, 1);
}

void rubun_erb_cat_class_item(VALUE dst, VALUE val, int *cnt_ptr, int escape) {
    RubunTagValCtx vctx = { dst, escape, *cnt_ptr, 0 };
    rubun_stream_build_tag_values(&vctx, val);
    *cnt_ptr = vctx.count;
}

void rubun_erb_cat_bool_attr(VALUE dst, const char *lit, long llen, VALUE val) {
    if (RTEST(val)) {
        rubun_erb_cat_lit(dst, lit, llen, 1);
    }
}

void rubun_erb_cat_tag_options_hash(VALUE dst, VALUE hash, int escape) {
    if (NIL_P(hash)) return;
    if (RUBUN_LIKELY(rubun_stream_tag_options(dst, hash, escape))) return;
    /* Fallback to Ruby TagBuilder#tag_options */
    VALUE tb = rb_obj_alloc(rubun_cTagBuilder);
    VALUE args[2] = { hash, escape ? Qtrue : Qfalse };
    VALUE s = rb_funcallv(tb, id_orig_tag_options, 2, args);
    if (RB_TYPE_P(s, T_STRING)) rubun_erb_cat_str_raw(dst, s);
}

/* ── Native C ActionView::RecordIdentifier#dom_id ───────────────────────── */
#define DOM_ID_CACHE_CAP 256
typedef struct {
    VALUE    klass;
    uint64_t epoch;
    VALUE    param_key; /* frozen String e.g. "card" */
    int      fast_ar;   /* 1 if standard ActiveRecord subclass without custom to_model/to_key */
} RubunDomIdCache;

static RubunDomIdCache rubun_dom_id_cache[DOM_ID_CACHE_CAP];

static RubunDomIdCache *rubun_dom_id_lookup(VALUE cls) {
    size_t slot = (((uint64_t)cls >> 4) * 0x9e3779b97f4a7c15ULL) & (DOM_ID_CACHE_CAP - 1);
    RubunDomIdCache *e = &rubun_dom_id_cache[slot];
    uint64_t ep = rubun_mixin_epoch + (uint64_t)rubun_id_epoch[rubun_id_epoch_bucket(id_to_model)]
                                    + (uint64_t)rubun_id_epoch[rubun_id_epoch_bucket(id_to_key)];
    if (RUBUN_LIKELY(e->klass == cls && e->epoch == ep)) return e;

    /* Populate cache only for ActiveRecord::Base subclasses */
    if (!NIL_P(rubun_cARBase) && rb_class_inherited_p(cls, rubun_cARBase) == Qtrue) {
        VALUE mn = rb_funcallv(cls, id_model_name, 0, NULL);
        VALUE pk = rb_funcallv(mn, id_param_key, 0, NULL);
        if (RB_TYPE_P(pk, T_STRING)) {
            e->klass = cls;
            e->epoch = ep;
            e->param_key = pk;
            e->fast_ar = 1;
            rubun_gc_pin(cls);
            rubun_gc_pin(pk);
            return e;
        }
    }
    return NULL;
}

static VALUE rubun_av_dom_id(int argc, VALUE *argv, VALUE self) {
    if (RUBUN_UNLIKELY(argc < 1 || argc > 2)) {
        return rb_funcallv(self, id_orig_dom_id, argc, argv);
    }
    VALUE rec = argv[0];
    VALUE prefix = (argc == 2) ? argv[1] : Qnil;
    if (RUBUN_UNLIKELY(!RTEST(rec) || RB_SPECIAL_CONST_P(rec) || RB_TYPE_P(rec, T_CLASS))) {
        return rb_funcallv(self, id_orig_dom_id, argc, argv);
    }

    VALUE cls = RBASIC_CLASS(rec);
    RubunDomIdCache *ce = rubun_dom_id_lookup(cls);
    if (RUBUN_LIKELY(ce && ce->fast_ar)) {
        /* Call to_key via fast IC (usually [id]) */
        static RubunIC ic_to_key = RUBUN_IC_INIT;
        VALUE key = rubun_ic_call0(&ic_to_key, rec, id_to_key);
        VALUE pk = ce->param_key;
        const char *pkp = RSTRING_PTR(pk);
        long pklen = RSTRING_LEN(pk);

        const char *pfp = NULL;
        long pflen = 0;
        if (RTEST(prefix)) {
            VALUE ps = SYMBOL_P(prefix) ? rb_sym2str(prefix) : (RUBUN_EXACT_STR_P(prefix) ? prefix : rb_obj_as_string(prefix));
            pfp = RSTRING_PTR(ps);
            pflen = RSTRING_LEN(ps);
        }

        if (RB_TYPE_P(key, T_ARRAY) && RARRAY_LEN(key) == 1) {
            VALUE idv = RARRAY_CONST_PTR(key)[0];
            if (FIXNUM_P(idv)) {
                char num[32];
                long n = FIX2LONG(idv);
                int neg = n < 0;
                unsigned long u = neg ? (unsigned long)(-(n + 1)) + 1UL : (unsigned long)n;
                char *q = num + sizeof(num);
                do { *--q = (char)('0' + (u % 10)); u /= 10; } while (u != 0);
                if (neg) *--q = '-';
                long nlen = (long)((num + sizeof(num)) - q);

                long total = (pfp ? pflen + 1 : 0) + pklen + 1 + nlen;
                VALUE out = rubun_erb_utf8_buf_new(total);
                char *o = RSTRING_PTR(out);
                if (pfp) { memcpy(o, pfp, (size_t)pflen); o += pflen; *o++ = '_'; }
                memcpy(o, pkp, (size_t)pklen); o += pklen;
                *o++ = '_';
                memcpy(o, q, (size_t)nlen);
                rb_str_set_len(out, total);
                return out;
            }
            if (NIL_P(idv)) {
                /* New record -> "#{prefix || 'new'}_#{param_key}" */
                if (!pfp) { pfp = "new"; pflen = 3; }
                long total = pflen + 1 + pklen;
                VALUE out = rubun_erb_utf8_buf_new(total);
                char *o = RSTRING_PTR(out);
                memcpy(o, pfp, (size_t)pflen); o += pflen;
                *o++ = '_';
                memcpy(o, pkp, (size_t)pklen);
                rb_str_set_len(out, total);
                return out;
            }
        } else if (NIL_P(key)) {
            if (!pfp) { pfp = "new"; pflen = 3; }
            long total = pflen + 1 + pklen;
            VALUE out = rubun_erb_utf8_buf_new(total);
            char *o = RSTRING_PTR(out);
            memcpy(o, pfp, (size_t)pflen); o += pflen;
            *o++ = '_';
            memcpy(o, pkp, (size_t)pklen);
            rb_str_set_len(out, total);
            return out;
        }
    }
    return rb_funcallv(self, id_orig_dom_id, argc, argv);
}

/* ── Section 4: Native C Route URL Helpers & 256-Byte LUT URI Escaping ──── */

/* RFC 3986 UNRESERVED + SUB_DELIMS + ":@" */
static unsigned char rubun_uri_seg_safe[256];
static unsigned char rubun_uri_path_safe[256];
static unsigned char rubun_uri_frag_safe[256];
static const char RUBUN_HEX_UPPER[16] = "0123456789ABCDEF";

static void rubun_init_uri_luts(void) {
    memset(rubun_uri_seg_safe,  0, 256);
    memset(rubun_uri_path_safe, 0, 256);
    memset(rubun_uri_frag_safe, 0, 256);
    for (int c = 'a'; c <= 'z'; c++) rubun_uri_seg_safe[c] = 1;
    for (int c = 'A'; c <= 'Z'; c++) rubun_uri_seg_safe[c] = 1;
    for (int c = '0'; c <= '9'; c++) rubun_uri_seg_safe[c] = 1;
    const char *extra = "-._~!$&'()*+,;=:@";
    for (const char *p = extra; *p; p++) rubun_uri_seg_safe[(unsigned char)*p] = 1;
    memcpy(rubun_uri_path_safe, rubun_uri_seg_safe, 256);
    rubun_uri_path_safe['/'] = 1;
    memcpy(rubun_uri_frag_safe, rubun_uri_path_safe, 256);
    rubun_uri_frag_safe['?'] = 1;
}

static void rubun_cat_uri_escaped(VALUE dst, const unsigned char *p, long len, const unsigned char *lut) {
    /* Fast scan: 99.9% of segments/slugs/IDs need ZERO percent-encoding! */
    long i = 0;
    while (i < len && lut[p[i]]) i++;
    if (RUBUN_LIKELY(i == len)) {
        rubun_erb_cat_lit(dst, (const char *)p, len, 1);
        return;
    }
    long old_len = RSTRING_LEN(dst);
    rubun_erb_ensure_cap(dst, old_len, len * 3);
    char *out = RSTRING_PTR(dst) + old_len;
    if (i > 0) { memcpy(out, p, (size_t)i); out += i; }
    for (; i < len; i++) {
        unsigned char c = p[i];
        if (lut[c]) {
            *out++ = (char)c;
        } else {
            *out++ = '%';
            *out++ = RUBUN_HEX_UPPER[c >> 4];
            *out++ = RUBUN_HEX_UPPER[c & 0x0F];
        }
    }
    rb_str_set_len(dst, (long)(out - RSTRING_PTR(dst)));
}

static VALUE rubun_uri_escape_lut(VALUE str, const unsigned char *lut) {
    VALUE s = RB_TYPE_P(str, T_STRING) ? str : rb_obj_as_string(str);
    const unsigned char *p = (const unsigned char *)RSTRING_PTR(s);
    long len = RSTRING_LEN(s);
    long i = 0;
    while (i < len && lut[p[i]]) i++;
    if (RUBUN_LIKELY(i == len)) {
        VALUE out = rb_usascii_str_new((const char *)p, len);
        return out;
    }
    VALUE out = rubun_erb_usascii_buf_new(len + 16);
    rubun_cat_uri_escaped(out, p, len, lut);
    return out;
}

static VALUE rubun_utils_escape_segment(VALUE self, VALUE seg) {
    (void)self;
    return rubun_uri_escape_lut(seg, rubun_uri_seg_safe);
}

static VALUE rubun_utils_escape_path(VALUE self, VALUE path) {
    (void)self;
    return rubun_uri_escape_lut(path, rubun_uri_path_safe);
}

static VALUE rubun_utils_escape_fragment(VALUE self, VALUE frag) {
    (void)self;
    return rubun_uri_escape_lut(frag, rubun_uri_frag_safe);
}

/* Pre-flattened Route Plan Cache for OptimizedUrlHelper#call */
#define ROUTE_PLAN_CAP 1024
#define ROUTE_PLAN_MAX_SEGS 8

typedef struct {
    VALUE helper_obj;
    int   eligible;       /* 1 = fast-path eligible, -1 = ineligible */
    int   n_args;         /* @arg_size */
    int   n_segs;         /* literal segments count (n_args + 1) */
    char *segs[ROUTE_PLAN_MAX_SEGS];
    long  seg_lens[ROUTE_PLAN_MAX_SEGS];
    int   arg_map[ROUTE_PLAN_MAX_SEGS]; /* maps positional parameter slot -> args[idx] */
    long  static_len;
} RubunRoutePlan;

static RubunRoutePlan rubun_route_plans[ROUTE_PLAN_CAP];

static RubunRoutePlan *rubun_route_plan_for(VALUE helper) {
    size_t slot = (((uint64_t)helper >> 4) * 0x9e3779b97f4a7c15ULL) & (ROUTE_PLAN_CAP - 1);
    RubunRoutePlan *plan = &rubun_route_plans[slot];
    if (RUBUN_LIKELY(plan->helper_obj == helper && plan->eligible != 0)) {
        return plan;
    }
    /* Free any evicted segments if slot collision */
    if (plan->helper_obj != 0) {
        for (int i = 0; i < ROUTE_PLAN_MAX_SEGS; i++) {
            free(plan->segs[i]);
            plan->segs[i] = NULL;
        }
    }
    memset(plan, 0, sizeof(*plan));
    plan->helper_obj = helper;
    plan->eligible = -1;

    VALUE route = rb_attr_get(helper, id_ivar_route);
    VALUE opts  = rb_attr_get(helper, id_ivar_options);
    VALUE req_parts = rb_attr_get(helper, id_ivar_required_parts);
    VALUE arg_sz_v  = rb_attr_get(helper, id_ivar_arg_size);

    if (!FIXNUM_P(arg_sz_v) || !RB_TYPE_P(req_parts, T_ARRAY) || NIL_P(route)) return plan;
    int n_args = (int)FIX2LONG(arg_sz_v);
    if (n_args < 0 || n_args >= ROUTE_PLAN_MAX_SEGS) return plan;

    /* Ensure route defaults (@options) have none of the special URL keys */
    if (RB_TYPE_P(opts, T_HASH)) {
        if (!NIL_P(rb_hash_lookup2(opts, sym_trailing_slash, Qnil)) ||
            !NIL_P(rb_hash_lookup2(opts, sym_original_script_name, Qnil)) ||
            !NIL_P(rb_hash_lookup2(opts, sym_script_name, Qnil)) ||
            !NIL_P(rb_hash_lookup2(opts, sym_params, Qnil)) ||
            !NIL_P(rb_hash_lookup2(opts, sym_anchor, Qnil)) ||
            !NIL_P(rb_hash_lookup2(opts, sym_format, Qnil))) {
            return plan;
        }
    }

    VALUE pf = rb_attr_get(route, id_ivar_path_formatter);
    if (NIL_P(pf)) return plan;
    VALUE parts = rb_attr_get(pf, id_ivar_parts);
    if (!RB_TYPE_P(parts, T_ARRAY)) return plan;

    /* Flatten static strings between Parameter slots; allow trailing optional (.:format) */
    char cur_buf[512];
    long cur_len = 0;
    int seg_i = 0;
    long nparts = RARRAY_LEN(parts);
    for (long i = 0; i < nparts; i++) {
        VALUE item = RARRAY_CONST_PTR(parts)[i];
        if (RB_TYPE_P(item, T_STRING)) {
            long ilen = RSTRING_LEN(item);
            if (cur_len + ilen >= (long)sizeof(cur_buf)) goto fail;
            memcpy(cur_buf + cur_len, RSTRING_PTR(item), (size_t)ilen);
            cur_len += ilen;
        } else if (!NIL_P(rubun_cJourneyParam) && rb_obj_is_kind_of(item, rubun_cJourneyParam)) {
            VALUE pname = RSTRUCT_GET(item, 0); /* Parameter = Struct.new(:name, :escaper) */
            int matched = -1;
            for (int k = 0; k < n_args; k++) {
                if (RARRAY_CONST_PTR(req_parts)[k] == pname) { matched = k; break; }
            }
            if (matched < 0 || seg_i >= n_args) goto fail;
            plan->segs[seg_i] = (char *)malloc((size_t)(cur_len + 1));
            memcpy(plan->segs[seg_i], cur_buf, (size_t)cur_len);
            plan->segs[seg_i][cur_len] = '\0';
            plan->seg_lens[seg_i] = cur_len;
            plan->static_len += cur_len;
            plan->arg_map[seg_i] = matched;
            seg_i++;
            cur_len = 0;
        } else if (!NIL_P(rubun_cJourneyFmt) && rb_obj_is_kind_of(item, rubun_cJourneyFmt)) {
            /* Child Format: only allow if it's purely optional (.:format) which evaluates to "" */
            VALUE cparts = rb_attr_get(item, id_ivar_parts);
            if (!RB_TYPE_P(cparts, T_ARRAY) || RARRAY_LEN(cparts) != 2) goto fail;
            VALUE cp1 = RARRAY_CONST_PTR(cparts)[1];
            if (NIL_P(rubun_cJourneyParam) || !rb_obj_is_kind_of(cp1, rubun_cJourneyParam)) goto fail;
            if (RSTRUCT_GET(cp1, 0) != sym_format) goto fail;
            /* Safe to skip optional (.:format) since :format is not in @options or args! */
        } else {
            goto fail;
        }
    }
    if (seg_i != n_args) goto fail;
    plan->segs[seg_i] = (char *)malloc((size_t)(cur_len + 1));
    memcpy(plan->segs[seg_i], cur_buf, (size_t)cur_len);
    plan->segs[seg_i][cur_len] = '\0';
    plan->seg_lens[seg_i] = cur_len;
    plan->static_len += cur_len;
    plan->n_args = n_args;
    plan->n_segs = seg_i + 1;
    plan->eligible = 1;
    return plan;

fail:
    for (int i = 0; i < ROUTE_PLAN_MAX_SEGS; i++) {
        free(plan->segs[i]);
        plan->segs[i] = NULL;
    }
    plan->eligible = -1;
    return plan;
}

static VALUE rubun_opt_url_helper_call(VALUE self, VALUE t, VALUE method_name, VALUE args, VALUE inner_options, VALUE url_strategy) {
    if (RUBUN_LIKELY(NIL_P(inner_options) && url_strategy == rubun_rs_PATH && RB_TYPE_P(args, T_ARRAY))) {
        RubunRoutePlan *plan = rubun_route_plan_for(self);
        if (RUBUN_LIKELY(plan->eligible == 1 && RARRAY_LEN(args) == plan->n_args)) {
            /* Verify optimize_routes_generation?(t) and no special url_options / script_name */
            static RubunIC ic_opt_gen = RUBUN_IC_INIT;
            static RubunIC ic_url_opts = RUBUN_IC_INIT;
            static RubunIC ic_routes = RUBUN_IC_INIT;
            if (RUBUN_LIKELY(RTEST(rubun_ic_call0(&ic_opt_gen, t, id_optimize_routes_p)))) {
                VALUE uopts = rubun_ic_call0(&ic_url_opts, t, id_url_options);
                if (RUBUN_LIKELY(RB_TYPE_P(uopts, T_HASH))) {
                    VALUE sn = rb_hash_lookup2(uopts, sym_script_name, Qnil);
                    int sn_empty = NIL_P(sn) || (RB_TYPE_P(sn, T_STRING) && RSTRING_LEN(sn) == 0);
                    if (RUBUN_LIKELY(sn_empty &&
                        !RTEST(rb_hash_lookup2(uopts, sym_trailing_slash, Qnil)) &&
                        NIL_P(rb_hash_lookup2(uopts, sym_original_script_name, Qnil)) &&
                        NIL_P(rb_hash_lookup2(uopts, sym_params, Qnil)) &&
                        NIL_P(rb_hash_lookup2(uopts, sym_anchor, Qnil)))) {
                        VALUE rset = rubun_ic_call0(&ic_routes, t, id__routes);
                        VALUE rur = NIL_P(rset) ? Qnil : rb_attr_get(rset, id_ivar_relative_url_root);
                        if (RUBUN_LIKELY(NIL_P(rur) || (RB_TYPE_P(rur, T_STRING) && RSTRING_LEN(rur) == 0))) {
                            /* Fast path: parameterize args & build path in ONE single String! */
                            VALUE pvals[ROUTE_PLAN_MAX_SEGS];
                            long est = plan->static_len + 16;
                            static RubunIC ic_to_param = RUBUN_IC_INIT;
                            int ok = 1;
                            for (int i = 0; i < plan->n_args; i++) {
                                VALUE a = RARRAY_CONST_PTR(args)[plan->arg_map[i]];
                                VALUE pv;
                                if (RUBUN_EXACT_STR_P(a)) {
                                    pv = a;
                                } else if (FIXNUM_P(a)) {
                                    pv = a; /* formatted directly below without String alloc! */
                                    est += 12;
                                    pvals[i] = pv;
                                    continue;
                                } else {
                                    pv = rubun_ic_call0(&ic_to_param, a, id_to_param);
                                }
                                if (RUBUN_UNLIKELY(NIL_P(pv) || !RB_TYPE_P(pv, T_STRING) || RSTRING_LEN(pv) == 0)) {
                                    ok = 0;
                                    break;
                                }
                                est += RSTRING_LEN(pv);
                                pvals[i] = pv;
                            }
                            if (RUBUN_LIKELY(ok)) {
                                VALUE out = rubun_erb_utf8_buf_new(est);
                                for (int i = 0; i < plan->n_args; i++) {
                                    if (plan->seg_lens[i] > 0) {
                                        rubun_erb_cat_lit(out, plan->segs[i], plan->seg_lens[i], 1);
                                    }
                                    VALUE pv = pvals[i];
                                    if (FIXNUM_P(pv)) {
                                        rubun_erb_cat_fixnum(out, FIX2LONG(pv));
                                    } else {
                                        rubun_cat_uri_escaped(out, (const unsigned char *)RSTRING_PTR(pv), RSTRING_LEN(pv), rubun_uri_seg_safe);
                                    }
                                }
                                if (plan->seg_lens[plan->n_args] > 0) {
                                    rubun_erb_cat_lit(out, plan->segs[plan->n_args], plan->seg_lens[plan->n_args], 1);
                                }
                                return out;
                            }
                        }
                    }
                }
            }
        }
    }
    VALUE argv5[5] = { t, method_name, args, inner_options, url_strategy };
    return rb_funcallv(self, id_orig_opt_url_call, 5, argv5);
}

/* ── Section 5: AOT ERB Template Registry & Direct Partial/Collection Streaming ── */

typedef struct {
    const char      *rel_path;    /* e.g. "app/views/boards/_card.html.erb" */
    rubun_erb_fn_t   fn;          /* C function: VALUE fn(VALUE self, VALUE local_assigns, VALUE output_buffer, VALUE raw_buf) */
    int              has_strict_locals;
    const char      *strict_keys_csv; /* sorted comma-separated strict local names or NULL */
    long             static_bytes;    /* sum of literal HTML bytes for OutputBuffer pre-sizing! */
    long             high_water;      /* adaptive high-water mark */
    time_t           build_mtime;     /* file mtime at compile time (for dev reload check) */
    int              uses_yield;      /* 1 if template body contains `yield` (needs _layout_for block!) */
} RubunErbEntry;

#define RUBUN_MAX_ERB_TEMPLATES 2048
static RubunErbEntry rubun_erb_table[RUBUN_MAX_ERB_TEMPLATES];
static int rubun_erb_count = 0;
static VALUE rubun_erb_path_hash = Qnil; /* Hash: rel_path String => INT2FIX(idx) */
static VALUE rubun_erb_app_prefix = Qnil; /* "#{Rails.root}/" */

void rubun_erb_register_template(
    const char *rel_path,
    rubun_erb_fn_t fn,
    int has_strict_locals,
    const char *strict_keys_csv,
    long static_bytes,
    long build_mtime,
    int uses_yield
) {
    if (rubun_erb_count >= RUBUN_MAX_ERB_TEMPLATES) return;
    if (NIL_P(rubun_erb_path_hash)) {
        rubun_erb_path_hash = rb_hash_new();
        rubun_gc_pin(rubun_erb_path_hash);
    }
    int idx = rubun_erb_count++;
    RubunErbEntry *e = &rubun_erb_table[idx];
    e->rel_path          = rel_path;
    e->fn                = fn;
    e->has_strict_locals = has_strict_locals;
    e->strict_keys_csv   = strict_keys_csv;
    e->static_bytes      = static_bytes;
    e->high_water        = (static_bytes > 128) ? (static_bytes * 2) : 256;
    e->build_mtime       = (time_t)build_mtime;
    e->uses_yield        = uses_yield;
    VALUE k = rb_utf8_str_new_cstr(rel_path);
    rb_obj_freeze(k);
    rb_hash_aset(rubun_erb_path_hash, k, INT2FIX(idx));
}

int rubun_erb_registered_count(void) {
    return rubun_erb_count;
}

static RubunErbEntry *rubun_erb_lookup_by_identifier(VALUE identifier) {
    if (rubun_erb_count == 0 || NIL_P(rubun_erb_path_hash) || !RB_TYPE_P(identifier, T_STRING)) {
        return NULL;
    }
    VALUE rel = identifier;
    if (!NIL_P(rubun_erb_app_prefix)) {
        long plen = RSTRING_LEN(rubun_erb_app_prefix);
        long ilen = RSTRING_LEN(identifier);
        if (ilen > plen && memcmp(RSTRING_PTR(identifier), RSTRING_PTR(rubun_erb_app_prefix), (size_t)plen) == 0) {
            rel = rb_utf8_str_new(RSTRING_PTR(identifier) + plen, ilen - plen);
        }
    }
    VALUE v = rb_hash_aref(rubun_erb_path_hash, rel);
    if (FIXNUM_P(v)) {
        long idx = FIX2LONG(v);
        if (idx >= 0 && idx < rubun_erb_count) return &rubun_erb_table[idx];
    }
    return NULL;
}

/* Check if ActiveSupport::Notifications has zero subscribers for a given event name (2ns fast path!) */
static inline int rubun_notif_has_no_subscribers(VALUE event_name) {
    if (RUBUN_UNLIKELY(NIL_P(rubun_mNotif))) return 0;
    VALUE notif = rb_attr_get(rubun_mNotif, id_notifier_ivar);
    if (RUBUN_UNLIKELY(NIL_P(notif) || RBASIC_CLASS(notif) != rubun_cFanout)) return 0;
    static RubunIC ic_gf = RUBUN_IC_INIT;
    VALUE groups = rubun_ic_call1(&ic_gf, notif, id_groups_for, event_name);
    if (RB_TYPE_P(groups, T_HASH))  return RHASH_EMPTY_P(groups);
    if (RB_TYPE_P(groups, T_ARRAY)) return (RARRAY_LEN(groups) == 0);
    return 0;
}

typedef struct {
    rubun_erb_fn_t fn;
    VALUE view;
    VALUE locals;
    VALUE buffer;
    VALUE raw_buf;
} RubunErbCallCtx;

static VALUE rubun_erb_call_body(VALUE data) {
    RubunErbCallCtx *c = (RubunErbCallCtx *)data;
    return c->fn(c->view, c->locals, c->buffer, c->raw_buf);
}

/* Ruby-callable bridge: Rubun.__erb_mtime_ok?(idx, path) -> true/false */
static VALUE rubun_rb_erb_mtime_ok_p(VALUE self, VALUE idx_v, VALUE path_v) {
    (void)self;
    if (!FIXNUM_P(idx_v) || !RB_TYPE_P(path_v, T_STRING)) return Qfalse;
    long idx = FIX2LONG(idx_v);
    if (idx < 0 || idx >= rubun_erb_count) return Qfalse;
    struct stat st;
    if (stat(RSTRING_PTR(path_v), &st) != 0) return Qfalse;
    return (st.st_mtime == rubun_erb_table[idx].build_mtime) ? Qtrue : Qfalse;
}

static VALUE rubun_erb_exec_protected(
    RubunErbEntry *entry,
    VALUE view,
    VALUE tmpl,
    VALUE locals,
    VALUE buffer,
    int add_to_stack
) {
    static RubunIvarCache ivc_ob = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_vp = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_ct = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_tvp = RUBUN_IVAR_CACHE_INIT;

    VALUE old_ob = rubun_ivar_get_ic(&ivc_ob, view, id_ivar_output_buffer);
    VALUE old_vp = rubun_ivar_get_ic(&ivc_vp, view, id_ivar_virtual_path);
    VALUE old_ct = rubun_ivar_get_ic(&ivc_ct, view, id_ivar_current_template);

    if (add_to_stack) rubun_ivar_set_ic(&ivc_ct, view, id_ivar_current_template, tmpl);
    rubun_ivar_set_ic(&ivc_ob, view, id_ivar_output_buffer, buffer);
    VALUE tvp = rubun_ivar_get_ic(&ivc_tvp, tmpl, id_ivar_virtual_path);
    rubun_ivar_set_ic(&ivc_vp, view, id_ivar_virtual_path, tvp);

    VALUE raw_buf = rubun_erb_output_buffer_raw(buffer);
    RubunErbCallCtx ctx = { entry->fn, view, locals, buffer, raw_buf };
    int state = 0;
    VALUE res = rb_protect(rubun_erb_call_body, (VALUE)&ctx, &state);

    rubun_ivar_set_ic(&ivc_ob, view, id_ivar_output_buffer, old_ob);
    rubun_ivar_set_ic(&ivc_vp, view, id_ivar_virtual_path, old_vp);
    rubun_ivar_set_ic(&ivc_ct, view, id_ivar_current_template, old_ct);

    if (RUBUN_UNLIKELY(state != 0)) {
        rb_jump_tag(state);
    }
    /* Update adaptive high-water mark for buffer pre-sizing (capped at 256KB to keep RAM tight!) */
    if (!NIL_P(raw_buf) && RB_TYPE_P(raw_buf, T_STRING)) {
        long rlen = RSTRING_LEN(raw_buf);
        long next_hw = rlen + (rlen >> 3);
        if (next_hw > 262144) next_hw = 262144;
        if (next_hw > entry->high_water) {
            entry->high_water = next_hw;
        }
    }
    return res;
}

/* Ruby-callable bridge: Rubun.__erb_lookup_index(identifier) -> Integer idx or nil */
static VALUE rubun_rb_erb_lookup(VALUE self, VALUE identifier) {
    (void)self;
    RubunErbEntry *e = rubun_erb_lookup_by_identifier(identifier);
    if (!e) return Qnil;
    return INT2FIX((int)(e - rubun_erb_table));
}

/* Ruby-callable bridge: Rubun.__erb_strict_keys(idx) -> Array of Symbols or nil */
static VALUE rubun_rb_erb_strict_keys(VALUE self, VALUE idx_v) {
    (void)self;
    if (!FIXNUM_P(idx_v)) return Qnil;
    long idx = FIX2LONG(idx_v);
    if (idx < 0 || idx >= rubun_erb_count) return Qnil;
    RubunErbEntry *e = &rubun_erb_table[idx];
    if (!e->has_strict_locals) return Qnil;
    VALUE ary = rb_ary_new();
    if (e->strict_keys_csv && e->strict_keys_csv[0] != '\0') {
        const char *p = e->strict_keys_csv;
        while (*p) {
            const char *comma = strchr(p, ',');
            long len = comma ? (long)(comma - p) : (long)strlen(p);
            if (len > 0) {
                rb_ary_push(ary, ID2SYM(rb_intern2(p, len)));
            }
            if (!comma) break;
            p = comma + 1;
        }
    }
    rb_obj_freeze(ary);
    return ary;
}

/* Ruby-callable bridge: Rubun.__erb_render_aot(idx, view, tmpl, locals, buffer, add_to_stack, &block)
 * Executes an AOT-compiled ERB template directly in C!
 * Returns :_rubun_fallback if strict_locals validation fails (caller falls back to Rails super!).
 */
static VALUE rubun_sym_fallback = Qnil;

static VALUE rubun_rb_erb_render_aot(int argc, VALUE *argv, VALUE self) {
    (void)self;
    if (RUBUN_UNLIKELY(argc < 5)) return rubun_sym_fallback;
    long idx = FIX2LONG(argv[0]);
    VALUE view = argv[1];
    VALUE tmpl = argv[2];
    VALUE locals = argv[3];
    VALUE buffer = argv[4];
    int add_to_stack = (argc >= 6) ? RTEST(argv[5]) : 1;

    RubunErbEntry *e = &rubun_erb_table[idx];
    if (!NIL_P(buffer)) {
        VALUE res = rubun_erb_exec_protected(e, view, tmpl, locals, buffer, add_to_stack);
        if (RUBUN_UNLIKELY(res == Qundef)) return rubun_sym_fallback;
        return Qnil;
    }
    VALUE ob = rubun_erb_new_output_buffer(e->high_water);
    VALUE res = rubun_erb_exec_protected(e, view, tmpl, locals, ob, add_to_stack);
    if (RUBUN_UNLIKELY(res == Qundef)) return rubun_sym_fallback;
    if (RUBUN_LIKELY(!RB_SPECIAL_CONST_P(res) && RBASIC_CLASS(res) == rubun_cOutputBuffer)) {
        static RubunIvarCache ivc_raw = RUBUN_IVAR_CACHE_INIT;
        VALUE raw = rubun_ivar_get_ic(&ivc_raw, res, id_ivar_raw_buffer);
        if (RUBUN_LIKELY(RB_TYPE_P(raw, T_STRING) && !NIL_P(rubun_cSafeBuffer))) {
            VALUE sb = rb_obj_alloc(rubun_cSafeBuffer);
            rb_str_replace(sb, raw);
            return sb;
        }
        return rb_funcallv(res, rubun_id_to_s, 0, NULL);
    }
    return res;
}

/* Ruby-callable bridge: Rubun.__erb_stream_collection(idx, view, tmpl, locals, items_ary, as_sym, counter_sym, iter_sym, partial_iter)
 * Streams ALL items of a homogeneous collection directly into ONE single pre-sized OutputBuffer!
 * Eliminates N-1 OutputBuffer allocs, N-1 SafeBuffer allocs, N-1 RenderedTemplate allocs,
 * N-1 Notifications.instrument calls, and the final 150KB RenderedCollection#body join copy!
 */
static VALUE rubun_rb_erb_stream_collection(int argc, VALUE *argv, VALUE self) {
    (void)self;
    if (RUBUN_UNLIKELY(argc < 11)) return Qnil;
    long idx = FIX2LONG(argv[0]);
    VALUE view = argv[1];
    VALUE tmpl = argv[2];
    VALUE locals = argv[3];
    VALUE items = argv[4];
    VALUE as_sym = argv[5];
    VALUE counter_sym = argv[6];
    VALUE iter_sym = argv[7];
    VALUE partial_iter = argv[8];
    int pass_counter = RTEST(argv[9]);
    int pass_iter    = RTEST(argv[10]);

    if (RUBUN_UNLIKELY(idx < 0 || idx >= rubun_erb_count || !RB_TYPE_P(items, T_ARRAY) || !RB_TYPE_P(locals, T_HASH))) {
        return Qnil;
    }
    RubunErbEntry *e = &rubun_erb_table[idx];
    long n = RARRAY_LEN(items);
    if (n == 0) return Qnil;

    /* Pre-size ONE single OutputBuffer for the entire collection (capped at 256KB)! */
    long total_hint = e->high_water * n;
    if (total_hint > 262144) total_hint = 262144;
    VALUE ob = rubun_erb_new_output_buffer(total_hint);
    VALUE raw_buf = rubun_erb_output_buffer_raw(ob);

    static RubunIvarCache ivc_ob = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_vp = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_ct = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_tvp = RUBUN_IVAR_CACHE_INIT;
    static RubunIvarCache ivc_pi_idx = RUBUN_IVAR_CACHE_INIT;
    static ID id_ivar_index = 0;
    if (RUBUN_UNLIKELY(!id_ivar_index)) id_ivar_index = rb_intern("@index");

    VALUE old_ob = rubun_ivar_get_ic(&ivc_ob, view, id_ivar_output_buffer);
    VALUE old_vp = rubun_ivar_get_ic(&ivc_vp, view, id_ivar_virtual_path);
    VALUE old_ct = rubun_ivar_get_ic(&ivc_ct, view, id_ivar_current_template);

    rubun_ivar_set_ic(&ivc_ct, view, id_ivar_current_template, tmpl);
    rubun_ivar_set_ic(&ivc_ob, view, id_ivar_output_buffer, ob);
    VALUE tvp = rubun_ivar_get_ic(&ivc_tvp, tmpl, id_ivar_virtual_path);
    rubun_ivar_set_ic(&ivc_vp, view, id_ivar_virtual_path, tvp);

    if (pass_iter) rb_hash_aset(locals, iter_sym, partial_iter);

    int state = 0;
    int fell_back = 0;
    for (long i = 0; i < n; i++) {
        rb_hash_aset(locals, as_sym, RARRAY_CONST_PTR(items)[i]);
        if (pass_counter) rb_hash_aset(locals, counter_sym, LONG2FIX(i));
        if (pass_iter)    rubun_ivar_set_ic(&ivc_pi_idx, partial_iter, id_ivar_index, LONG2FIX(i));

        RubunErbCallCtx ctx = { e->fn, view, locals, ob, raw_buf };
        VALUE r = rb_protect(rubun_erb_call_body, (VALUE)&ctx, &state);
        if (RUBUN_UNLIKELY(state != 0)) break;
        if (RUBUN_UNLIKELY(r == Qundef)) { fell_back = 1; break; }
    }

    rubun_ivar_set_ic(&ivc_ob, view, id_ivar_output_buffer, old_ob);
    rubun_ivar_set_ic(&ivc_vp, view, id_ivar_virtual_path, old_vp);
    rubun_ivar_set_ic(&ivc_ct, view, id_ivar_current_template, old_ct);

    if (RUBUN_UNLIKELY(state != 0)) {
        rb_jump_tag(state);
    }
    if (RUBUN_UNLIKELY(fell_back)) return Qnil;

    if (!NIL_P(raw_buf) && RB_TYPE_P(raw_buf, T_STRING) && n > 0) {
        long per_item = (RSTRING_LEN(raw_buf) / n) + 64;
        if (per_item > e->high_water && per_item < 256 * 1024) {
            e->high_water = per_item;
        }
        VALUE sb = rb_obj_alloc(rubun_cSafeBuffer);
        rb_str_replace(sb, raw_buf);
        return sb;
    }
    return rb_funcallv(ob, rubun_id_to_s, 0, NULL);
}

/* Direct partial streaming called from AOT ERB templates:
 * When `render "partial", ...` resolves to an AOT template and there are no active
 * render_partial.action_view / !render_template.action_view subscribers, streams
 * straight into the caller's raw_buf with ZERO intermediate OutputBuffer or SafeBuffer!
 */
static VALUE rubun_rb_erb_uses_yield_p(VALUE self, VALUE idx_v) {
    (void)self;
    if (!FIXNUM_P(idx_v)) return Qtrue;
    long idx = FIX2LONG(idx_v);
    if (idx < 0 || idx >= rubun_erb_count) return Qtrue;
    return rubun_erb_table[idx].uses_yield ? Qtrue : Qfalse;
}

static VALUE rubun_rb_notif_quiet_p(VALUE self, VALUE event_name) {
    (void)self;
    return rubun_notif_has_no_subscribers(event_name) ? Qtrue : Qfalse;
}

/* ── Ruby hook installed on ActionView::Template, PartialRenderer & CollectionRenderer ── */
static const char RUBUN_ERB_HOOK_RB[] =
    "if defined?(::ActionView::Template) && ::Rubun.respond_to?(:__erb_lookup_index)\n"
    "  module ::RubunErbTemplatePatch\n"
    "    def _rubun_aot_index\n"
    "      if defined?(@_rubun_aot_idx)\n"
    "        return @_rubun_aot_idx unless @_rubun_reloading && @_rubun_aot_idx\n"
    "        return ::Rubun.__erb_mtime_ok?(@_rubun_aot_idx, @identifier) ? @_rubun_aot_idx : nil\n"
    "      end\n"
    "      idx = ::Rubun.__erb_lookup_index(@identifier)\n"
    "      @_rubun_reloading = defined?(Rails) && Rails.respond_to?(:application) && !!Rails.application&.config&.enable_reloading\n"
    "      if idx && @_rubun_reloading && !::Rubun.__erb_mtime_ok?(idx, @identifier)\n"
    "        idx = nil\n"
    "      end\n"
    "      @_rubun_aot_idx = idx\n"
    "    end\n"
    "\n"
    "    def render(view, locals, buffer = nil, implicit_locals: [], add_to_stack: true, &block)\n"
    "      idx = _rubun_aot_index\n"
    "      if idx\n"
    "        if strict_locals?\n"
    "          @strict_local_keys ||= ::Rubun.__erb_strict_keys(idx)\n"
    "          if @strict_local_keys && !implicit_locals.empty?\n"
    "            locals_to_ignore = implicit_locals - @strict_local_keys\n"
    "            locals.except!(*locals_to_ignore) unless locals_to_ignore.empty?\n"
    "          end\n"
    "        end\n"
    "        if ::Rubun.__erb_notif_quiet?('!render_template.action_view')\n"
    "          begin\n"
    "            res = ::Rubun.__erb_render_aot(idx, view, self, locals, buffer, add_to_stack, &block)\n"
    "            return res unless res.equal?(:_rubun_fallback)\n"
    "          rescue => e\n"
    "            handle_render_error(view, e)\n"
    "          end\n"
    "        else\n"
    "          begin\n"
    "            res = instrument_render_template do\n"
    "              ::Rubun.__erb_render_aot(idx, view, self, locals, buffer, add_to_stack, &block)\n"
    "            end\n"
    "            return res unless res.equal?(:_rubun_fallback)\n"
    "          rescue => e\n"
    "            handle_render_error(view, e)\n"
    "          end\n"
    "        end\n"
    "      end\n"
    "      super\n"
    "    end\n"
    "  end\n"
    "  unless ::ActionView::Template.ancestors.include?(::RubunErbTemplatePatch)\n"
    "    ::ActionView::Template.prepend(::RubunErbTemplatePatch)\n"
    "  end\n"
    "\n"
    "  if defined?(::ActionView::PartialRenderer)\n"
    "    module ::RubunErbPartialPatch\n"
    "      def render_partial_template(view, locals, template, layout, block)\n"
    "        if !layout && !block && (idx = template._rubun_aot_index) &&\n"
    "           ::Rubun.__erb_notif_quiet?('!render_template.action_view')\n"
    "          if template.strict_locals?\n"
    "            sk = template.instance_variable_get(:@strict_local_keys) || ::Rubun.__erb_strict_keys(idx)\n"
    "            template.instance_variable_set(:@strict_local_keys, sk)\n"
    "          end\n"
    "          needs_yield = ::Rubun.__erb_uses_yield?(idx)\n"
    "          if ::Rubun.__erb_notif_quiet?('render_partial.action_view')\n"
    "            begin\n"
    "              content = if needs_yield\n"
    "                ::Rubun.__erb_render_aot(idx, view, template, locals, nil, true) { |*name| view._layout_for(*name) }\n"
    "              else\n"
    "                ::Rubun.__erb_render_aot(idx, view, template, locals, nil, true)\n"
    "              end\n"
    "              return build_rendered_template(content, template) unless content.equal?(:_rubun_fallback)\n"
    "            rescue => e\n"
    "              template.send(:handle_render_error, view, e)\n"
    "            end\n"
    "          else\n"
    "            res = ActiveSupport::Notifications.instrument('render_partial.action_view', identifier: template.identifier, layout: nil, locals: locals) do |payload|\n"
    "              begin\n"
    "                content = if needs_yield\n"
    "                  ::Rubun.__erb_render_aot(idx, view, template, locals, nil, true) { |*name| view._layout_for(*name) }\n"
    "                else\n"
    "                  ::Rubun.__erb_render_aot(idx, view, template, locals, nil, true)\n"
    "                end\n"
    "                if content.equal?(:_rubun_fallback)\n"
    "                  :_rubun_fallback\n"
    "                else\n"
    "                  payload[:cache_hit] = view.view_renderer.cache_hits[template.virtual_path]\n"
    "                  build_rendered_template(content, template)\n"
    "                end\n"
    "              rescue => e\n"
    "                template.send(:handle_render_error, view, e)\n"
    "              end\n"
    "            end\n"
    "            return res unless res.equal?(:_rubun_fallback)\n"
    "          end\n"
    "        end\n"
    "        super\n"
    "      end\n"
    "    end\n"
    "    unless ::ActionView::PartialRenderer.ancestors.include?(::RubunErbPartialPatch)\n"
    "      ::ActionView::PartialRenderer.prepend(::RubunErbPartialPatch)\n"
    "    end\n"
    "  end\n"
    "\n"
    "  if defined?(::ActionView::CollectionRenderer)\n"
    "    module ::RubunErbCollectionPatch\n"
    "      def render_collection(collection, view, path, template, layout, block)\n"
    "        if template && !layout && !block && !@options[:cached] && !@options.key?(:spacer_template) &&\n"
    "           (idx = template._rubun_aot_index) && !::Rubun.__erb_uses_yield?(idx) &&\n"
    "           ::Rubun.__erb_notif_quiet?('!render_template.action_view')\n"
    "          collection.preload! if collection.respond_to?(:preload!)\n"
    "          items = collection.instance_variable_get(:@collection)\n"
    "          items = items.to_a unless items.is_a?(Array)\n"
    "          return ::ActionView::AbstractRenderer::RenderedCollection.empty(@lookup_context.formats.first) if items.empty?\n"
    "          vars = collection.instance_variable_get(:@variables)\n"
    "          if vars.is_a?(Array) && vars.length == 3\n"
    "            as_sym, counter_sym, iter_sym = vars[0], vars[1], vars[2]\n"
    "            locals = @locals.dup\n"
    "            pass_counter = true\n"
    "            pass_iter = true\n"
    "            if template.strict_locals?\n"
    "              sk = template.instance_variable_get(:@strict_local_keys) || ::Rubun.__erb_strict_keys(idx)\n"
    "              template.instance_variable_set(:@strict_local_keys, sk)\n"
    "              if sk\n"
    "                pass_counter = sk.include?(counter_sym)\n"
    "                pass_iter    = sk.include?(iter_sym)\n"
    "              end\n"
    "            end\n"
    "            pi = ::ActionView::PartialIteration.new(items.length)\n"
    "            run_stream = lambda do\n"
    "              begin\n"
    "                body = ::Rubun.__erb_stream_collection(idx, view, template, locals, items, as_sym, counter_sym, iter_sym, pi, pass_counter, pass_iter)\n"
    "                body ? build_rendered_template(body, template) : :_rubun_fallback\n"
    "              rescue => e\n"
    "                template.send(:handle_render_error, view, e)\n"
    "              end\n"
    "            end\n"
    "            if ::Rubun.__erb_notif_quiet?('render_collection.action_view')\n"
    "              res = run_stream.call\n"
    "              return res unless res.equal?(:_rubun_fallback)\n"
    "            else\n"
    "              res = ActiveSupport::Notifications.instrument('render_collection.action_view', identifier: template.identifier, layout: nil, count: items.length) { run_stream.call }\n"
    "              return res unless res.equal?(:_rubun_fallback)\n"
    "            end\n"
    "          end\n"
    "        end\n"
    "        super\n"
    "      end\n"
    "    end\n"
    "    unless ::ActionView::CollectionRenderer.ancestors.include?(::RubunErbCollectionPatch)\n"
    "      ::ActionView::CollectionRenderer.prepend(::RubunErbCollectionPatch)\n"
    "    end\n"
    "  end\n"
    "end\n";

/* ── Section 6: Installer called from rubun_install_rails_fastpaths() ───── */

void rubun_erb_install_fastpaths(void) {
    static int ids_inited = 0;
    if (!ids_inited) {
        ids_inited = 1;
        rubun_erb_init_enc_indices();
        rubun_init_uri_luts();

        id_ivar_html_unsafe        = rb_intern("@html_unsafe");
        id_ivar_raw_buffer         = rb_intern("@raw_buffer");
        id_ivar_route              = rb_intern("@route");
        id_ivar_options            = rb_intern("@options");
        id_ivar_required_parts     = rb_intern("@required_parts");
        id_ivar_arg_size           = rb_intern("@arg_size");
        id_ivar_path_formatter     = rb_intern("@path_formatter");
        id_ivar_parts              = rb_intern("@parts");
        id_ivar_relative_url_root  = rb_intern("@relative_url_root");
        id_ivar_output_buffer      = rb_intern("@output_buffer");
        id_ivar_virtual_path       = rb_intern("@virtual_path");
        id_ivar_current_template   = rb_intern("@current_template");

        id_html_safe_p             = rb_intern("html_safe?");
        id_html_safe               = rb_intern("html_safe");
        id_to_json                 = rb_intern("to_json");
        id_to_param                = rb_intern("to_param");
        id_to_key                  = rb_intern("to_key");
        id_to_model                = rb_intern("to_model");
        id_model_name              = rb_intern("model_name");
        id_param_key               = rb_intern("param_key");
        id_url_options             = rb_intern("url_options");
        id_optimize_routes_p       = rb_intern("optimize_routes_generation?");
        id__routes                 = rb_intern("_routes");
        id_notifier_ivar           = rb_intern("@notifier");
        id_groups_for              = rb_intern("groups_for");

        sym_trailing_slash         = ID2SYM(rb_intern("trailing_slash"));
        sym_original_script_name   = ID2SYM(rb_intern("original_script_name"));
        sym_script_name            = ID2SYM(rb_intern("script_name"));
        sym_params                 = ID2SYM(rb_intern("params"));
        sym_anchor                 = ID2SYM(rb_intern("anchor"));
        sym_format                 = ID2SYM(rb_intern("format"));
        rubun_sym_fallback         = ID2SYM(rb_intern("_rubun_fallback"));
    }

    /* Cache BigDecimal if loaded */
    ID id_bd = rb_intern("BigDecimal");
    if (NIL_P(rubun_cBigDecimal) && rb_const_defined_at(rb_cObject, id_bd) && NIL_P(rb_autoload_p(rb_cObject, id_bd))) {
        rubun_cBigDecimal = rb_const_get_at(rb_cObject, id_bd);
    }

    /* ActiveSupport::SafeBuffer + ERB::Util + Notifications cache */
    ID id_as = rb_intern("ActiveSupport");
    if (rb_const_defined_at(rb_cObject, id_as) && NIL_P(rb_autoload_p(rb_cObject, id_as))) {
        VALUE mAS = rb_const_get_at(rb_cObject, id_as);
        if (RB_TYPE_P(mAS, T_MODULE)) {
            ID id_sb = rb_intern("SafeBuffer");
            if (rb_const_defined_at(mAS, id_sb) && NIL_P(rb_autoload_p(mAS, id_sb))) {
                rubun_cSafeBuffer = rb_const_get_at(mAS, id_sb);
                if (RB_TYPE_P(rubun_cSafeBuffer, T_CLASS)) {
                    rubun_define_rt_method(rb_cObject,        "html_safe?", rubun_obj_html_safe_p, 0, (void *)rubun_obj_html_safe_p, 0, 0, 0);
                    rubun_define_rt_method(rubun_cSafeBuffer, "html_safe?", rubun_sb_html_safe_p,  0, (void *)rubun_sb_html_safe_p,  0, 0, 0);
                    rubun_define_rt_method(rubun_cSafeBuffer, "to_s",       rubun_sb_to_s,         0, (void *)rubun_sb_to_s,         0, 0, 0);
                }
            }
            ID id_ce = rb_intern("CoreExt");
            if (rb_const_defined_at(mAS, id_ce) && NIL_P(rb_autoload_p(mAS, id_ce))) {
                VALUE mCE = rb_const_get_at(mAS, id_ce);
                ID id_eu = rb_intern("ERBUtil");
                if (RB_TYPE_P(mCE, T_MODULE) && rb_const_defined_at(mCE, id_eu) && NIL_P(rb_autoload_p(mCE, id_eu))) {
                    VALUE mEU = rb_const_get_at(mCE, id_eu);
                    id_orig_erb_unwrapped = rb_intern("_rubun_orig_erb_unwrapped");
                    if (RB_TYPE_P(mEU, T_MODULE) && !rb_method_boundp(mEU, id_orig_erb_unwrapped, 0) &&
                        rb_method_boundp(mEU, rb_intern("unwrapped_html_escape"), 0)) {
                        rb_alias(mEU, id_orig_erb_unwrapped, rb_intern("unwrapped_html_escape"));
                        rubun_define_rt_method(mEU, "unwrapped_html_escape", rubun_erb_unwrapped_html_escape, 1, (void *)rubun_erb_unwrapped_html_escape, 1, 0, 0);
                        rubun_define_rt_method(mEU, "html_escape",           rubun_erb_html_escape,           1, (void *)rubun_erb_html_escape,           1, 0, 0);
                        rubun_define_rt_method(mEU, "h",                     rubun_erb_html_escape,           1, (void *)rubun_erb_html_escape,           1, 0, 0);
                    }
                }
            }
            ID id_notif = rb_intern("Notifications");
            if (rb_const_defined_at(mAS, id_notif) && NIL_P(rb_autoload_p(mAS, id_notif))) {
                rubun_mNotif = rb_const_get_at(mAS, id_notif);
                ID id_fo = rb_intern("Fanout");
                if (RB_TYPE_P(rubun_mNotif, T_MODULE) && rb_const_defined_at(rubun_mNotif, id_fo) && NIL_P(rb_autoload_p(rubun_mNotif, id_fo))) {
                    rubun_cFanout = rb_const_get_at(rubun_mNotif, id_fo);
                }
            }
        }
    }

    /* ERB::Util.unwrapped_html_escape, html_escape, h, xml_name_escape */
    ID id_erb = rb_intern("ERB");
    if (rb_const_defined_at(rb_cObject, id_erb) && NIL_P(rb_autoload_p(rb_cObject, id_erb))) {
        VALUE cERB = rb_const_get_at(rb_cObject, id_erb);
        ID id_util = rb_intern("Util");
        if (RB_TYPE_P(cERB, T_CLASS) && rb_const_defined_at(cERB, id_util) && NIL_P(rb_autoload_p(cERB, id_util))) {
            VALUE mUtil = rb_const_get_at(cERB, id_util);
            id_orig_erb_unwrapped = rb_intern("_rubun_orig_erb_unwrapped");
            if (RB_TYPE_P(mUtil, T_MODULE) && !rb_method_boundp(mUtil, id_orig_erb_unwrapped, 0) &&
                rb_method_boundp(mUtil, rb_intern("unwrapped_html_escape"), 0)) {
                rb_alias(mUtil, id_orig_erb_unwrapped, rb_intern("unwrapped_html_escape"));
                rubun_define_rt_method(mUtil, "unwrapped_html_escape", rubun_erb_unwrapped_html_escape, 1, (void *)rubun_erb_unwrapped_html_escape, 1, 0, 0);
                rubun_define_rt_method(mUtil, "html_escape",           rubun_erb_html_escape,           1, (void *)rubun_erb_html_escape,           1, 0, 0);
                rubun_define_rt_method(mUtil, "h",                     rubun_erb_html_escape,           1, (void *)rubun_erb_html_escape,           1, 0, 0);
                rb_define_singleton_method(mUtil, "unwrapped_html_escape", rubun_erb_unwrapped_html_escape, 1);
                rb_define_singleton_method(mUtil, "html_escape",           rubun_erb_html_escape,           1);
                rb_define_singleton_method(mUtil, "h",                     rubun_erb_html_escape,           1);
                rubun_register_rt_fast(rb_singleton_class(mUtil), rb_intern("unwrapped_html_escape"), (void *)rubun_erb_unwrapped_html_escape, 1, 0);
                rubun_register_rt_fast(rb_singleton_class(mUtil), rb_intern("html_escape"),           (void *)rubun_erb_html_escape,           1, 0);
                rubun_register_rt_fast(rb_singleton_class(mUtil), rb_intern("h"),                     (void *)rubun_erb_html_escape,           1, 0);
            }
            id_orig_xml_name_esc = rb_intern("_rubun_orig_xml_name_esc");
            if (RB_TYPE_P(mUtil, T_MODULE) && !rb_method_boundp(mUtil, id_orig_xml_name_esc, 0) &&
                rb_method_boundp(mUtil, rb_intern("xml_name_escape"), 0)) {
                rb_alias(mUtil, id_orig_xml_name_esc, rb_intern("xml_name_escape"));
                rb_define_module_function(mUtil, "xml_name_escape", rubun_xml_name_escape, 1);
                rubun_register_rt_fast(rb_singleton_class(mUtil), rb_intern("xml_name_escape"), (void *)rubun_xml_name_escape, 1, 0);
            }
        }
    }

    /* ActionView::OutputBuffer, TagBuilder, RecordIdentifier, Template */
    ID id_av = rb_intern("ActionView");
    if (rb_const_defined_at(rb_cObject, id_av) && NIL_P(rb_autoload_p(rb_cObject, id_av))) {
        VALUE mAV = rb_const_get_at(rb_cObject, id_av);
        if (RB_TYPE_P(mAV, T_MODULE)) {
            ID id_ob = rb_intern("OutputBuffer");
            if (rb_const_defined_at(mAV, id_ob)) {
                VALUE cOB = rb_const_get_at(mAV, id_ob);
                rubun_cOutputBuffer = cOB;
                id_orig_ob_safe_concat = rb_intern("_rubun_orig_ob_safe_concat");
                id_orig_ob_lshift      = rb_intern("_rubun_orig_ob_lshift");
                id_orig_ob_safe_expr   = rb_intern("_rubun_orig_ob_safe_expr");
                if (RB_TYPE_P(cOB, T_CLASS) && !rb_method_boundp(cOB, id_orig_ob_safe_concat, 0)) {
                    rb_alias(cOB, id_orig_ob_safe_concat, rb_intern("safe_concat"));
                    rb_alias(cOB, id_orig_ob_lshift,      rubun_id_lshift);
                    rb_alias(cOB, id_orig_ob_safe_expr,   rb_intern("safe_expr_append="));
                    rubun_define_rt_method(cOB, "safe_concat",       rubun_ob_safe_concat,      1, (void *)rubun_ob_safe_concat,      1, 0, 0);
                    rubun_define_rt_method(cOB, "safe_append=",      rubun_ob_safe_concat,      1, (void *)rubun_ob_safe_concat,      1, 0, 0);
                    rubun_define_rt_method(cOB, "<<",                rubun_ob_lshift,           1, (void *)rubun_ob_lshift,           1, 0, 0);
                    rubun_define_rt_method(cOB, "concat",            rubun_ob_lshift,           1, (void *)rubun_ob_lshift,           1, 0, 0);
                    rubun_define_rt_method(cOB, "append=",           rubun_ob_lshift,           1, (void *)rubun_ob_lshift,           1, 0, 0);
                    rubun_define_rt_method(cOB, "safe_expr_append=", rubun_ob_safe_expr_append, 1, (void *)rubun_ob_safe_expr_append, 1, 0, 0);
                }
            }

            /* ActionView::Helpers::TagHelper::TagBuilder */
            ID id_helpers = rb_intern("Helpers");
            if (rb_const_defined_at(mAV, id_helpers) && NIL_P(rb_autoload_p(mAV, id_helpers))) {
                VALUE mHelpers = rb_const_get_at(mAV, id_helpers);
                ID id_th = rb_intern("TagHelper");
                if (RB_TYPE_P(mHelpers, T_MODULE) && rb_const_defined_at(mHelpers, id_th) && NIL_P(rb_autoload_p(mHelpers, id_th))) {
                    VALUE mTH = rb_const_get_at(mHelpers, id_th);
                    rubun_mTagHelper = mTH;
                    ID id_tb = rb_intern("TagBuilder");
                    if (RB_TYPE_P(mTH, T_MODULE) && rb_const_defined_at(mTH, id_tb)) {
                        VALUE cTB = rb_const_get_at(mTH, id_tb);
                        rubun_cTagBuilder = cTB;
                        id_orig_tag_options = rb_intern("_rubun_orig_tag_options");
                        id_orig_content_tag_string = rb_intern("_rubun_orig_content_tag_string");
                        id_orig_self_closing_tag_string = rb_intern("_rubun_orig_self_closing_tag_string");
                        if (RB_TYPE_P(cTB, T_CLASS) && !rb_method_boundp(cTB, id_orig_tag_options, 0)) {
                            rb_alias(cTB, id_orig_tag_options,             rb_intern("tag_options"));
                            rb_alias(cTB, id_orig_content_tag_string,      rb_intern("content_tag_string"));
                            rb_alias(cTB, id_orig_self_closing_tag_string, rb_intern("self_closing_tag_string"));
                            rubun_define_rt_method(cTB, "tag_options",             rubun_tb_tag_options,             -1, (void *)rubun_tb_tag_options,             -1, 0, 0);
                            rubun_define_rt_method(cTB, "content_tag_string",      rubun_tb_content_tag_string,      -1, (void *)rubun_tb_content_tag_string,      -1, 0, 0);
                            rubun_define_rt_method(cTB, "self_closing_tag_string", rubun_tb_self_closing_tag_string, -1, (void *)rubun_tb_self_closing_tag_string, -1, 0, 1);
                        }
                    }
                }
            }

            /* ActionView::RecordIdentifier#dom_id */
            ID id_ri = rb_intern("RecordIdentifier");
            if (rb_const_defined_at(mAV, id_ri) && NIL_P(rb_autoload_p(mAV, id_ri))) {
                VALUE mRI = rb_const_get_at(mAV, id_ri);
                id_orig_dom_id = rb_intern("_rubun_orig_dom_id");
                if (RB_TYPE_P(mRI, T_MODULE) && !rb_method_boundp(mRI, id_orig_dom_id, 0) &&
                    rb_method_boundp(mRI, rb_intern("dom_id"), 0)) {
                    rb_alias(mRI, id_orig_dom_id, rb_intern("dom_id"));
                    rubun_define_rt_method(mRI, "dom_id", rubun_av_dom_id, -1, (void *)rubun_av_dom_id, -1, 0, 0);
                    rb_define_singleton_method(mRI, "dom_id", rubun_av_dom_id, -1);
                }
            }
        }
    }

    /* ActionDispatch::Journey::Router::Utils + OptimizedUrlHelper */
    ID id_ad = rb_intern("ActionDispatch");
    if (rb_const_defined_at(rb_cObject, id_ad) && NIL_P(rb_autoload_p(rb_cObject, id_ad))) {
        VALUE mAD = rb_const_get_at(rb_cObject, id_ad);
        if (RB_TYPE_P(mAD, T_MODULE)) {
            ID id_journey = rb_intern("Journey");
            if (rb_const_defined_at(mAD, id_journey) && NIL_P(rb_autoload_p(mAD, id_journey))) {
                VALUE mJ = rb_const_get_at(mAD, id_journey);
                if (RB_TYPE_P(mJ, T_MODULE)) {
                    ID id_fmt = rb_intern("Format");
                    if (rb_const_defined_at(mJ, id_fmt) && NIL_P(rb_autoload_p(mJ, id_fmt))) {
                        rubun_cJourneyFmt = rb_const_get_at(mJ, id_fmt);
                        ID id_param = rb_intern("Parameter");
                        if (RB_TYPE_P(rubun_cJourneyFmt, T_CLASS) && rb_const_defined_at(rubun_cJourneyFmt, id_param)) {
                            rubun_cJourneyParam = rb_const_get_at(rubun_cJourneyFmt, id_param);
                        }
                    }
                    ID id_router = rb_intern("Router");
                    if (rb_const_defined_at(mJ, id_router) && NIL_P(rb_autoload_p(mJ, id_router))) {
                        VALUE cRouter = rb_const_get_at(mJ, id_router);
                        ID id_utils = rb_intern("Utils");
                        if (RB_TYPE_P(cRouter, T_CLASS) && rb_const_defined_at(cRouter, id_utils) && NIL_P(rb_autoload_p(cRouter, id_utils))) {
                            VALUE cUtils = rb_const_get_at(cRouter, id_utils);
                            id_orig_escape_segment = rb_intern("_rubun_orig_escape_segment");
                            if (RB_TYPE_P(cUtils, T_CLASS) && !rb_method_boundp(rb_singleton_class(cUtils), id_orig_escape_segment, 0)) {
                                rb_alias(rb_singleton_class(cUtils), id_orig_escape_segment, rb_intern("escape_segment"));
                                rubun_define_rt_method(cUtils, "escape_segment",  rubun_utils_escape_segment,  1, (void *)rubun_utils_escape_segment,  1, 1, 0);
                                rubun_define_rt_method(cUtils, "escape_path",     rubun_utils_escape_path,     1, (void *)rubun_utils_escape_path,     1, 1, 0);
                                rubun_define_rt_method(cUtils, "escape_fragment", rubun_utils_escape_fragment, 1, (void *)rubun_utils_escape_fragment, 1, 1, 0);
                            }
                        }
                    }
                }
            }

            ID id_routing = rb_intern("Routing");
            if (rb_const_defined_at(mAD, id_routing) && NIL_P(rb_autoload_p(mAD, id_routing))) {
                VALUE mRouting = rb_const_get_at(mAD, id_routing);
                ID id_rs = rb_intern("RouteSet");
                if (RB_TYPE_P(mRouting, T_MODULE) && rb_const_defined_at(mRouting, id_rs) && NIL_P(rb_autoload_p(mRouting, id_rs))) {
                    VALUE cRS = rb_const_get_at(mRouting, id_rs);
                    if (RB_TYPE_P(cRS, T_CLASS)) {
                        ID id_PATH = rb_intern("PATH");
                        if (rb_const_defined_at(cRS, id_PATH)) {
                            rubun_rs_PATH = rb_const_get_at(cRS, id_PATH);
                        }
                        ID id_nrc = rb_intern("NamedRouteCollection");
                        if (rb_const_defined_at(cRS, id_nrc)) {
                            VALUE cNRC = rb_const_get_at(cRS, id_nrc);
                            ID id_uh = rb_intern("UrlHelper");
                            if (RB_TYPE_P(cNRC, T_CLASS) && rb_const_defined_at(cNRC, id_uh)) {
                                VALUE cUH = rb_const_get_at(cNRC, id_uh);
                                ID id_ouh = rb_intern("OptimizedUrlHelper");
                                if (RB_TYPE_P(cUH, T_CLASS) && rb_const_defined_at(cUH, id_ouh)) {
                                    VALUE cOUH = rb_const_get_at(cUH, id_ouh);
                                    id_orig_opt_url_call = rb_intern("_rubun_orig_opt_url_call");
                                    if (RB_TYPE_P(cOUH, T_CLASS) && !rb_method_boundp(cOUH, id_orig_opt_url_call, 0)) {
                                        rb_alias(cOUH, id_orig_opt_url_call, rubun_id_call);
                                        rubun_define_rt_method(cOUH, "call", rubun_opt_url_helper_call, 5, (void *)rubun_opt_url_helper_call, 5, 0, 0);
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
    if (rubun_erb_count > 0) {
        VALUE mRubun = rb_define_module("Rubun");
        if (!rb_method_boundp(rb_singleton_class(mRubun), rb_intern("__erb_lookup_index"), 0)) {
            rb_define_singleton_method(mRubun, "__erb_lookup_index",      rubun_rb_erb_lookup,            1);
            rb_define_singleton_method(mRubun, "__erb_mtime_ok?",         rubun_rb_erb_mtime_ok_p,        2);
            rb_define_singleton_method(mRubun, "__erb_strict_keys",       rubun_rb_erb_strict_keys,       1);
            rb_define_singleton_method(mRubun, "__erb_render_aot",        rubun_rb_erb_render_aot,       -1);
            rb_define_singleton_method(mRubun, "__erb_stream_collection", rubun_rb_erb_stream_collection, -1);
            rb_define_singleton_method(mRubun, "__erb_uses_yield?",       rubun_rb_erb_uses_yield_p,       1);
            rb_define_singleton_method(mRubun, "__erb_notif_quiet?",      rubun_rb_notif_quiet_p,          1);
        }
        if (NIL_P(rubun_erb_app_prefix)) {
            ID id_app_dir = rb_intern("APP_DIR");
            if (rb_const_defined_at(mRubun, id_app_dir)) {
                VALUE ad = rb_const_get_at(mRubun, id_app_dir);
                if (RB_TYPE_P(ad, T_STRING)) {
                    VALUE pref = rb_str_dup(ad);
                    rb_str_cat2(pref, "/");
                    rb_obj_freeze(pref);
                    rubun_erb_app_prefix = pref;
                    rubun_gc_pin(pref);
                }
            }
        }
        rb_eval_string(RUBUN_ERB_HOOK_RB);
    }
}
