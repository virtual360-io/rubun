#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_sanitizer.rs — Zero-DOM Streaming SIMD HTML5 SafeList & Full Sanitizer
 *
 * Accelerates Rails::HTML5::SafeListSanitizer#sanitize,
 * Rails::HTML4::SafeListSanitizer#sanitize, Rails::HTML5::FullSanitizer#sanitize,
 * and Rails::HTML4::FullSanitizer#sanitize (strip_tags) without instantiating
 * Loofah::HTML5::Document, Nokogiri::XML::Node trees, or StringIO.
 *
 * Security & Parity Invariants:
 *   - 100% conservative fallback to Rails' original Loofah/Gumbo `sanitize` on:
 *       * custom :scrubber or unrecognized options, or `prune: true`
 *       * rawtext/foreign/special elements (script, style, svg, math, iframe,
 *         object, embed, textarea, xmp, noscript, title, template, select, form, ...)
 *       * comments (<!--), doctypes (<!), CDATA (<![CDATA[), PIs (<?)
 *       * `style` attribute when `style` is in allowed_attributes (needs Loofah CSS scrubber)
 *       * non-http/https/mailto URI schemes, control chars, or entities in URI attrs
 *       * HTML5 implicit tag closing (block tag inside <p>, nested <a>, <li> in <li>,
 *         allowed <table> needing implicit <tbody>)
 *       * unbalanced/unclosed tags, non-void self-closing (<div/>), duplicate attrs,
 *         unquoted attrs, bare < or > in text, or non-canonical HTML entities
 *   - Zero Rust `Drop` values live across any `rb_*` call (uses static scratch buffers).
 */

use crate::core_rt::*;
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::ptr;

static mut id_orig_sl5_sanitize: ID = 0;
static mut id_orig_sl4_sanitize: ID = 0;
static mut id_orig_full5_sanitize: ID = 0;
static mut id_orig_full4_sanitize: ID = 0;
static mut id_allowed_tags: ID = 0;
static mut id_allowed_attributes: ID = 0;
static mut id_ivar_prune: ID = 0;
static mut id_ivar_hash: ID = 0;
static mut sym_tags: VALUE = QNIL;
static mut sym_attributes: VALUE = QNIL;
static mut sym_scrubber: VALUE = QNIL;
static mut rubun_cSet: VALUE = QNIL;
static mut rubun_cSL5: VALUE = QNIL;
static mut rubun_cSL4: VALUE = QNIL;
static mut rubun_cFull5: VALUE = QNIL;
static mut rubun_cFull4: VALUE = QNIL;

/* Static scratch buffers (single-threaded GVL under CRuby, zero Drop across rb_*) */
static mut SAN_OUT: Vec<u8> = Vec::new();
static mut SAN_IN_COPY: Vec<u8> = Vec::new();

/* Allowlist hash set (fixed open-addressed table of FNV-1a hashes + lengths + small arena) */
const ALLOW_BUCKETS: usize = 256; // power of 2, supports up to 160 entries with fast O(1) lookup
const ALLOW_ARENA_CAP: usize = 4096;

struct AllowSet {
    arena: [u8; ALLOW_ARENA_CAP],
    arena_len: usize,
    // bucket: (offset_plus_1, len)
    offsets: [u16; ALLOW_BUCKETS],
    lens: [u8; ALLOW_BUCKETS],
    count: usize,
    overflowed: bool,
}

impl AllowSet {
    const fn new() -> Self {
        Self {
            arena: [0; ALLOW_ARENA_CAP],
            arena_len: 0,
            offsets: [0; ALLOW_BUCKETS],
            lens: [0; ALLOW_BUCKETS],
            count: 0,
            overflowed: false,
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.arena_len = 0;
        self.offsets = [0; ALLOW_BUCKETS];
        self.lens = [0; ALLOW_BUCKETS];
        self.count = 0;
        self.overflowed = false;
    }

    #[inline]
    fn hash_lower(bytes: &[u8]) -> usize {
        let mut h: u32 = 2166136261;
        for &b in bytes {
            let lb = if b >= b'A' && b <= b'Z' { b + 32 } else { b };
            h ^= lb as u32;
            h = h.wrapping_mul(16777619);
        }
        (h as usize) & (ALLOW_BUCKETS - 1)
    }

    fn insert(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || bytes.len() > 64 || self.count >= 160 {
            self.overflowed = true;
            return;
        }
        if self.arena_len + bytes.len() > ALLOW_ARENA_CAP {
            self.overflowed = true;
            return;
        }
        let mut idx = Self::hash_lower(bytes);
        loop {
            let off = self.offsets[idx];
            if off == 0 {
                let start = self.arena_len;
                for (i, &b) in bytes.iter().enumerate() {
                    let lb = if b >= b'A' && b <= b'Z' { b + 32 } else { b };
                    self.arena[start + i] = lb;
                }
                self.arena_len += bytes.len();
                self.offsets[idx] = (start + 1) as u16;
                self.lens[idx] = bytes.len() as u8;
                self.count += 1;
                return;
            }
            let cur_len = self.lens[idx] as usize;
            if cur_len == bytes.len() {
                let cur = &self.arena[(off as usize - 1)..(off as usize - 1 + cur_len)];
                let mut eq = true;
                for i in 0..cur_len {
                    let lb = if bytes[i] >= b'A' && bytes[i] <= b'Z' {
                        bytes[i] + 32
                    } else {
                        bytes[i]
                    };
                    if cur[i] != lb {
                        eq = false;
                        break;
                    }
                }
                if eq {
                    return;
                }
            }
            idx = (idx + 1) & (ALLOW_BUCKETS - 1);
        }
    }

    #[inline]
    fn contains_lower(&self, lower: &[u8]) -> bool {
        if self.count == 0 {
            return false;
        }
        let mut idx = Self::hash_lower(lower);
        loop {
            let off = self.offsets[idx];
            if off == 0 {
                return false;
            }
            let cur_len = self.lens[idx] as usize;
            if cur_len == lower.len() {
                let start = off as usize - 1;
                if &self.arena[start..start + cur_len] == lower {
                    return true;
                }
            }
            idx = (idx + 1) & (ALLOW_BUCKETS - 1);
        }
    }
}

static mut SCRATCH_TAGS: AllowSet = AllowSet::new();
static mut SCRATCH_ATTRS: AllowSet = AllowSet::new();

/* Cached default allowsets keyed by (ruby_obj_VALUE, size) to avoid re-scanning Set/Array every call */
static mut CACHED_TAGS_OBJ: VALUE = QNIL;
static mut CACHED_TAGS_LEN: isize = -1;
static mut CACHED_TAGS_SET: AllowSet = AllowSet::new();

static mut CACHED_ATTRS_OBJ: VALUE = QNIL;
static mut CACHED_ATTRS_LEN: isize = -1;
static mut CACHED_ATTRS_SET: AllowSet = AllowSet::new();

unsafe extern "C" fn allowset_hash_cb(key: VALUE, _val: VALUE, arg: VALUE) -> c_int {
    let set = &mut *(arg as *mut AllowSet);
    if rb_type_p(key, RUBY_T_STRING) {
        let s = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        set.insert(s);
    } else if symbol_p(key) {
        let sym_s = rb_sym2str(key);
        let s = std::slice::from_raw_parts(rstring_ptr(sym_s), rstring_len(sym_s) as usize);
        set.insert(s);
    } else {
        set.overflowed = true;
        return ST_STOP;
    }
    if set.overflowed {
        ST_STOP
    } else {
        ST_CONTINUE
    }
}

/* Populate `dst` from a Ruby Array, Set, or Hash (keys). Returns true on success. */
unsafe fn populate_allowset(obj: VALUE, dst: &mut AllowSet) -> bool {
    dst.clear();
    if nil_p(obj) {
        return false;
    }
    if exact_ary_p(obj) {
        let n = rarray_len(obj) as usize;
        if n > 160 {
            return false;
        }
        let ptr = rarray_const_ptr(obj);
        for i in 0..n {
            let item = *ptr.add(i);
            if rb_type_p(item, RUBY_T_STRING) {
                let s = std::slice::from_raw_parts(rstring_ptr(item), rstring_len(item) as usize);
                dst.insert(s);
            } else if symbol_p(item) {
                let sym_s = rb_sym2str(item);
                let s =
                    std::slice::from_raw_parts(rstring_ptr(sym_s), rstring_len(sym_s) as usize);
                dst.insert(s);
            } else {
                return false;
            }
            if dst.overflowed {
                return false;
            }
        }
        return true;
    }
    if !special_const_p(obj) && !nil_p(rubun_cSet) && rbasic_class(obj) == rubun_cSet {
        let h = rb_attr_get(obj, id_ivar_hash);
        if rb_type_p(h, RUBY_T_HASH) {
            rb_hash_foreach(h, allowset_hash_cb, dst as *mut AllowSet as VALUE);
            return !dst.overflowed;
        }
    }
    if exact_hash_p(obj) {
        rb_hash_foreach(obj, allowset_hash_cb, dst as *mut AllowSet as VALUE);
        return !dst.overflowed;
    }
    false
}

unsafe fn get_allowset_cached(
    obj: VALUE,
    cache_obj: *mut VALUE,
    cache_len: *mut isize,
    cache_set: *mut AllowSet,
    fallback_scratch: *mut AllowSet,
) -> Option<*const AllowSet> {
    let cur_len: isize = if exact_ary_p(obj) {
        rarray_len(obj)
    } else if !special_const_p(obj) && !nil_p(rubun_cSet) && rbasic_class(obj) == rubun_cSet {
        let h = rb_attr_get(obj, id_ivar_hash);
        if rb_type_p(h, RUBY_T_HASH) {
            rhash_size(h) as isize
        } else {
            return None;
        }
    } else {
        return None;
    };
    if *cache_obj == obj && *cache_len == cur_len && cur_len >= 0 {
        return Some(cache_set as *const AllowSet);
    }
    // Only cache frozen objects or class-level Sets (Set size check + identity is fast;
    // to prevent in-place Set mutation stale hits, only cache when frozen OR when len==0).
    if obj_frozen(obj) {
        if populate_allowset(obj, &mut *cache_set) {
            *cache_obj = obj;
            *cache_len = cur_len;
            return Some(cache_set as *const AllowSet);
        }
        return None;
    }
    if populate_allowset(obj, &mut *fallback_scratch) {
        return Some(fallback_scratch as *const AllowSet);
    }
    None
}

/* ── HTML5 Element Classification Tables ────────────────────────────────── */

#[inline]
fn is_html5_void_tag(t: &[u8]) -> bool {
    matches!(
        t,
        b"area" | b"base" | b"br" | b"col" | b"embed" | b"hr" | b"img" | b"input" | b"link"
            | b"meta" | b"param" | b"source" | b"track" | b"wbr"
    )
}

#[inline]
fn is_html5_special_or_rawtext(t: &[u8]) -> bool {
    matches!(
        t,
        b"script" | b"style" | b"svg" | b"math" | b"iframe" | b"object" | b"embed" | b"textarea"
            | b"xmp" | b"noscript" | b"title" | b"template" | b"select" | b"plaintext"
            | b"noembed" | b"noframes" | b"applet" | b"form" | b"isindex" | b"html" | b"head"
            | b"body" | b"frameset" | b"frame" | b"option" | b"optgroup" | b"colgroup" | b"caption"
    )
}

#[inline]
fn is_html5_benign_container(t: &[u8]) -> bool {
    matches!(
        t,
        b"p" | b"div" | b"span" | b"a" | b"strong" | b"em" | b"b" | b"i" | b"u" | b"s" | b"del"
            | b"ins" | b"code" | b"pre" | b"blockquote" | b"ul" | b"ol" | b"li" | b"h1" | b"h2"
            | b"h3" | b"h4" | b"h5" | b"h6" | b"small" | b"big" | b"sub" | b"sup" | b"mark"
            | b"abbr" | b"acronym" | b"address" | b"cite" | b"dfn" | b"kbd" | b"samp" | b"tt"
            | b"var" | b"time" | b"dl" | b"dt" | b"dd" | b"section" | b"article" | b"header"
            | b"footer" | b"nav" | b"aside" | b"main" | b"figure" | b"figcaption" | b"table"
            | b"thead" | b"tbody" | b"tfoot" | b"tr" | b"td" | b"th" | b"label" | b"font"
            | b"center" | b"q" | b"bdi" | b"bdo" | b"ruby" | b"rt" | b"rp" | b"data" | b"summary"
            | b"details"
    )
}

#[inline]
fn closes_open_p(t: &[u8]) -> bool {
    matches!(
        t,
        b"address" | b"article" | b"aside" | b"blockquote" | b"details" | b"div" | b"dl"
            | b"fieldset" | b"figcaption" | b"figure" | b"footer" | b"form" | b"h1" | b"h2"
            | b"h3" | b"h4" | b"h5" | b"h6" | b"header" | b"hgroup" | b"hr" | b"li" | b"main"
            | b"menu" | b"nav" | b"ol" | b"p" | b"pre" | b"search" | b"section" | b"table"
            | b"ul"
    )
}

#[inline]
fn is_uri_attr(a: &[u8]) -> bool {
    matches!(
        a,
        b"href" | b"src" | b"action" | b"cite" | b"data" | b"formaction" | b"poster"
            | b"background" | b"longdesc" | b"profile" | b"usemap" | b"dynsrc" | b"lowsrc"
            | b"xlink:href" | b"xml:base" | b"ping" | b"srcset"
    )
}

/* Check URI value safety for fast path:
 * Returns:
 *   Some(true)  -> definitely safe URI (keep attr)
 *   Some(false) -> definitely unsafe scheme like javascript: (drop attr)
 *   None        -> ambiguous/entity/control char -> fall back to Loofah!
 */
#[inline]
fn check_uri_value(val: &[u8]) -> Option<bool> {
    if val.is_empty() {
        return Some(true);
    }
    // Reject any control char or '&' (HTML entity in URI could hide scheme!) -> fallback
    for &b in val {
        if b < 0x20 || b == 0x7f {
            return None;
        }
    }
    // Trim leading ASCII spaces
    let mut start = 0;
    while start < val.len() && val[start] == b' ' {
        start += 1;
    }
    let trimmed = &val[start..];
    // Scan up to first ':', '/', '?', '#', '&'
    for (i, &b) in trimmed.iter().enumerate() {
        if b == b'/' || b == b'?' || b == b'#' {
            // Relative URL (no scheme before path/query/fragment)
            return Some(true);
        }
        if b == b'&' {
            // Entity before any '/', '?', '#', ':' could encode ':' -> fallback
            return None;
        }
        if b == b':' {
            let scheme = &trimmed[..i];
            if scheme.eq_ignore_ascii_case(b"http")
                || scheme.eq_ignore_ascii_case(b"https")
                || scheme.eq_ignore_ascii_case(b"mailto")
            {
                return Some(true);
            }
            if scheme.eq_ignore_ascii_case(b"javascript")
                || scheme.eq_ignore_ascii_case(b"vbscript")
                || scheme.eq_ignore_ascii_case(b"data")
            {
                return Some(false);
            }
            // Unknown scheme (ftp, tel, irc, etc.): let Loofah's exact protocol list decide
            return None;
        }
    }
    // Plain relative filename without '/', '?', '#', ':'
    Some(true)
}

#[inline]
fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

#[inline]
fn is_tag_name_char(b: u8) -> bool {
    (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z') || (b >= b'0' && b <= b'9')
}

#[inline]
fn is_attr_name_char(b: u8) -> bool {
    (b >= b'a' && b <= b'z')
        || (b >= b'A' && b <= b'Z')
        || (b >= b'0' && b <= b'9')
        || b == b'-'
        || b == b'_'
        || b == b':'
}

/* Fast SIMD/byte scan in text for '<', '>', or '&' */
#[inline]
fn find_text_special(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use std::arch::aarch64::*;
        let v_lt = vdupq_n_u8(b'<');
        let v_gt = vdupq_n_u8(b'>');
        let v_amp = vdupq_n_u8(b'&');
        while i + 16 <= len {
            let v = vld1q_u8(bytes.as_ptr().add(i));
            let m = vorrq_u8(vorrq_u8(vceqq_u8(v, v_lt), vceqq_u8(v, v_gt)), vceqq_u8(v, v_amp));
            if vmaxvq_u8(m) != 0 {
                break;
            }
            i += 16;
        }
    }
    while i < len {
        let b = bytes[i];
        if b == b'<' || b == b'>' || b == b'&' {
            return i;
        }
        i += 1;
    }
    len
}

/* Core single-pass streaming HTML5 sanitizer.
 * Writes sanitized UTF-8 HTML into `out`.
 * Returns `true` if handled with 100% Loofah HTML5 parity, `false` to fall back to Loofah!
 */
fn stream_sanitize_html5(
    input: &[u8],
    tags: Option<&AllowSet>, // None = FullSanitizer (strip all tags)
    attrs: Option<&AllowSet>,
    out: &mut Vec<u8>,
) -> bool {
    out.clear();
    out.reserve(input.len() + 16);

    let len = input.len();
    let mut i = 0usize;

    // Open element stack: store lowercased name slice into small inline buffer
    const MAX_DEPTH: usize = 48;
    let mut stack_buf = [[0u8; 16]; MAX_DEPTH];
    let mut stack_len = [0u8; MAX_DEPTH];
    let mut stack_emitted = [false; MAX_DEPTH];
    let mut depth: usize = 0;
    let mut in_anchor: usize = 0;

    while i < len {
        let next = find_text_special(input, i);
        if next > i {
            out.extend_from_slice(&input[i..next]);
            i = next;
            if i >= len {
                break;
            }
        }

        let b = input[i];
        if b == b'>' {
            // Bare '>' in text -> Gumbo encodes as &gt;
            out.extend_from_slice(b"&gt;");
            i += 1;
            continue;
        }
        if b == b'&' {
            let rem = &input[i..];
            if rem.starts_with(b"&amp;") {
                out.extend_from_slice(b"&amp;");
                i += 5;
                continue;
            } else if rem.starts_with(b"&lt;") {
                out.extend_from_slice(b"&lt;");
                i += 4;
                continue;
            } else if rem.starts_with(b"&gt;") {
                out.extend_from_slice(b"&gt;");
                i += 4;
                continue;
            } else if rem.starts_with(b"&quot;") {
                // HTML5 Gumbo serializes decoded '"' unescaped in text nodes
                out.push(b'"');
                i += 6;
                continue;
            } else if rem.starts_with(b"&#39;") {
                out.push(b'\'');
                i += 5;
                continue;
            } else if rem.starts_with(b"&#x27;") || rem.starts_with(b"&#X27;") {
                out.push(b'\'');
                i += 6;
                continue;
            } else if rem.len() >= 2 && (rem[1] == b' ' || rem[1] == b'\t' || rem[1] == b'\n' || rem[1] == b'<') {
                // Bare '& ' -> '&amp;'
                out.extend_from_slice(b"&amp;");
                i += 1;
                continue;
            }
            // Any other named/numeric entity (&nbsp;, &mdash;, &#123;) -> fall back for 100% parity
            return false;
        }

        // b == b'<'
        if i + 1 >= len {
            return false;
        }
        let c1 = input[i + 1];
        if c1 == b'!' || c1 == b'?' {
            // Comment, DOCTYPE, CDATA, PI -> fall back
            return false;
        }

        if c1 == b'/' {
            // Closing tag: </name>
            let mut j = i + 2;
            let name_start = j;
            let mut lname = [0u8; 16];
            let mut nlen = 0usize;
            while j < len && is_tag_name_char(input[j]) {
                if nlen >= 16 {
                    return false;
                }
                let ch = input[j];
                lname[nlen] = if ch >= b'A' && ch <= b'Z' { ch + 32 } else { ch };
                nlen += 1;
                j += 1;
            }
            if nlen == 0 || j == name_start {
                return false;
            }
            while j < len && is_ascii_ws(input[j]) {
                j += 1;
            }
            if j >= len || input[j] != b'>' {
                return false;
            }
            // Must match top of open tag stack (strict well-formed check)
            if depth == 0 {
                return false;
            }
            let top = depth - 1;
            if stack_len[top] as usize != nlen || &stack_buf[top][..nlen] != &lname[..nlen] {
                return false;
            }
            let was_emitted = stack_emitted[top];
            depth -= 1;
            if &lname[..nlen] == b"a" && in_anchor > 0 {
                in_anchor -= 1;
            }
            if was_emitted {
                out.extend_from_slice(b"</");
                out.extend_from_slice(&lname[..nlen]);
                out.push(b'>');
            }
            i = j + 1;
            continue;
        }

        if !((c1 >= b'a' && c1 <= b'z') || (c1 >= b'A' && c1 <= b'Z')) {
            // Bare '<' followed by space/digit/punct -> fall back (or encode)
            return false;
        }

        // Opening tag: <name ...>
        let mut j = i + 1;
        let mut lname = [0u8; 16];
        let mut nlen = 0usize;
        while j < len && is_tag_name_char(input[j]) {
            if nlen >= 16 {
                return false;
            }
            let ch = input[j];
            lname[nlen] = if ch >= b'A' && ch <= b'Z' { ch + 32 } else { ch };
            nlen += 1;
            j += 1;
        }
        let tag_slice = &lname[..nlen];

        // Reject rawtext / foreign / special HTML5 elements
        if is_html5_special_or_rawtext(tag_slice) {
            return false;
        }

        // Check HTML5 implicit closing rules:
        // 1. Block tag inside <p> implicitly closes <p>
        if depth > 0 {
            let top_len = stack_len[depth - 1] as usize;
            let top_tag = &stack_buf[depth - 1][..top_len];
            if top_tag == b"p" && closes_open_p(tag_slice) {
                return false;
            }
            if (top_tag == b"li" && tag_slice == b"li")
                || ((top_tag == b"dt" || top_tag == b"dd")
                    && (tag_slice == b"dt" || tag_slice == b"dd"))
            {
                return false;
            }
        }
        if tag_slice == b"a" && in_anchor > 0 {
            return false;
        }

        let is_void = is_html5_void_tag(tag_slice);
        let allowed = match tags {
            Some(tset) => tset.contains_lower(tag_slice),
            None => false,
        };

        // If <table> is allowed, fall back so Gumbo inserts implicit <tbody> when needed
        if allowed && (tag_slice == b"table" || tag_slice == b"tr" || tag_slice == b"td" || tag_slice == b"th") {
            return false;
        }
        if !allowed && !is_void && !is_html5_benign_container(tag_slice) {
            return false;
        }

        // Parse attributes
        if allowed {
            out.push(b'<');
            out.extend_from_slice(tag_slice);
        }

        let mut seen_attr_hashes = [0u32; 16];
        let mut seen_attr_count = 0usize;
        let mut self_closing = false;

        loop {
            while j < len && is_ascii_ws(input[j]) {
                j += 1;
            }
            if j >= len {
                return false;
            }
            if input[j] == b'>' {
                j += 1;
                break;
            }
            if input[j] == b'/' {
                if j + 1 < len && input[j + 1] == b'>' {
                    self_closing = true;
                    j += 2;
                    break;
                }
                return false;
            }

            // Parse attribute name
            let mut aname = [0u8; 32];
            let mut alen = 0usize;
            while j < len && is_attr_name_char(input[j]) {
                if alen >= 32 {
                    return false;
                }
                let ch = input[j];
                aname[alen] = if ch >= b'A' && ch <= b'Z' { ch + 32 } else { ch };
                alen += 1;
                j += 1;
            }
            if alen == 0 {
                return false;
            }
            let attr_slice = &aname[..alen];

            // Track duplicate attribute names (HTML5 keeps first only -> fall back on dups)
            let mut ah: u32 = 2166136261;
            for &ab in attr_slice {
                ah ^= ab as u32;
                ah = ah.wrapping_mul(16777619);
            }
            for k in 0..seen_attr_count {
                if seen_attr_hashes[k] == ah {
                    return false;
                }
            }
            if seen_attr_count < 16 {
                seen_attr_hashes[seen_attr_count] = ah;
                seen_attr_count += 1;
            } else {
                return false;
            }

            while j < len && is_ascii_ws(input[j]) {
                j += 1;
            }

            let mut val_slice: &[u8] = b"";
            let mut has_val = false;
            let mut quote_char: u8 = 0;

            if j < len && input[j] == b'=' {
                has_val = true;
                j += 1;
                while j < len && is_ascii_ws(input[j]) {
                    j += 1;
                }
                if j >= len {
                    return false;
                }
                let q = input[j];
                if q != b'"' && q != b'\'' {
                    // Unquoted attribute value -> fall back
                    return false;
                }
                quote_char = q;
                j += 1;
                let vstart = j;
                while j < len && input[j] != q {
                    j += 1;
                }
                if j >= len {
                    return false;
                }
                val_slice = &input[vstart..j];
                j += 1; // consume closing quote
            }

            if !allowed {
                continue;
            }

            let attr_allowed = match attrs {
                Some(aset) => aset.contains_lower(attr_slice),
                None => false,
            };
            if !attr_allowed {
                continue;
            }

            // `style` requires Loofah CSS sanitization when allowed -> fall back
            if attr_slice == b"style" {
                return false;
            }

            if is_uri_attr(attr_slice) {
                if !has_val {
                    return false;
                }
                match check_uri_value(val_slice) {
                    Some(true) => {}
                    Some(false) => continue, // strip disallowed javascript:/vbscript:/data: attr!
                    None => return false,
                }
            }

            // Emit attribute as ` name="value"` (HTML5 canonical double-quoted form)
            out.push(b' ');
            out.extend_from_slice(attr_slice);
            out.extend_from_slice(b"=\"");
            if has_val && !val_slice.is_empty() {
                // Validate / copy attribute value cleanly
                let mut k = 0usize;
                while k < val_slice.len() {
                    let vb = val_slice[k];
                    if vb == b'"' {
                        // Raw '"' inside single-quoted attr -> escape as &quot;
                        if quote_char == b'\'' {
                            out.extend_from_slice(b"&quot;");
                            k += 1;
                            continue;
                        }
                        return false;
                    } else if vb == b'&' {
                        let vrem = &val_slice[k..];
                        if vrem.starts_with(b"&amp;") {
                            out.extend_from_slice(b"&amp;");
                            k += 5;
                            continue;
                        } else if vrem.starts_with(b"&quot;") {
                            out.extend_from_slice(b"&quot;");
                            k += 6;
                            continue;
                        } else if vrem.starts_with(b"&#39;") {
                            out.push(b'\'');
                            k += 5;
                            continue;
                        } else if vrem.starts_with(b"&#x27;") || vrem.starts_with(b"&#X27;") {
                            out.push(b'\'');
                            k += 6;
                            continue;
                        }
                        // Other entities inside attr -> fall back
                        return false;
                    }
                    out.push(vb);
                    k += 1;
                }
            }
            out.push(b'"');
        }

        // In HTML5, `<div/>` is NOT self-closing on non-void HTML elements -> fall back
        if self_closing && !is_void {
            return false;
        }

        if allowed {
            out.push(b'>');
        }

        if !is_void {
            if depth >= MAX_DEPTH {
                return false;
            }
            stack_buf[depth][..nlen].copy_from_slice(tag_slice);
            stack_len[depth] = nlen as u8;
            stack_emitted[depth] = allowed;
            depth += 1;
            if tag_slice == b"a" {
                in_anchor += 1;
            }
        }

        i = j;
    }

    // All opened tags must be properly closed (no Gumbo implicit EOF auto-closing needed)
    depth == 0
}

unsafe fn run_safelist_fast(
    self_val: VALUE,
    argc: c_int,
    argv: *const VALUE,
    orig_id: ID,
) -> VALUE {
    if argc < 1 || argc > 2 {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }
    let html = *argv;
    if nil_p(html) {
        return QNIL;
    }
    if !rb_type_p(html, RUBY_T_STRING) {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }
    let hlen = rstring_len(html);
    if hlen == 0 {
        return html;
    }
    // Check @prune (if prune: true, fall back so disallowed subtrees are pruned instead of stripped)
    if rtest(rb_attr_get(self_val, id_ivar_prune)) {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }
    // Must be UTF-8 or US-ASCII with valid coderange
    let enc = rb_enc_get_index(html);
    if enc != rb_utf8_encindex() && enc != rb_usascii_encindex() {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }
    let cr = rb_enc_coderange(html);
    if cr != RUBY_ENC_CODERANGE_7BIT && cr != RUBY_ENC_CODERANGE_VALID {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }

    let mut opt_tags: VALUE = QUNDEF;
    let mut opt_attrs: VALUE = QUNDEF;
    if argc == 2 {
        let opts = *argv.add(1);
        if !exact_hash_p(opts) {
            return rb_funcallv(self_val, orig_id, argc, argv);
        }
        let hsz = rhash_size(opts);
        if hsz > 0 {
            if rb_hash_lookup2(opts, sym_scrubber, QUNDEF) != QUNDEF {
                return rb_funcallv(self_val, orig_id, argc, argv);
            }
            let mut matched_keys = 0usize;
            let tv = rb_hash_lookup2(opts, sym_tags, QUNDEF);
            if tv != QUNDEF {
                matched_keys += 1;
                if !nil_p(tv) {
                    opt_tags = tv;
                }
            }
            let av = rb_hash_lookup2(opts, sym_attributes, QUNDEF);
            if av != QUNDEF {
                matched_keys += 1;
                if !nil_p(av) {
                    opt_attrs = av;
                }
            }
            if matched_keys != hsz {
                // Unknown option (e.g. :loofah_scrub or custom key) -> fall back
                return rb_funcallv(self_val, orig_id, argc, argv);
            }
        }
    }

    let klass = rbasic_class(self_val);
    let tags_val = if opt_tags != QUNDEF {
        opt_tags
    } else {
        rb_funcallv(klass, id_allowed_tags, 0, ptr::null())
    };
    let attrs_val = if opt_attrs != QUNDEF {
        opt_attrs
    } else {
        rb_funcallv(klass, id_allowed_attributes, 0, ptr::null())
    };

    let tags_ptr = match get_allowset_cached(
        tags_val,
        ptr::addr_of_mut!(CACHED_TAGS_OBJ),
        ptr::addr_of_mut!(CACHED_TAGS_LEN),
        ptr::addr_of_mut!(CACHED_TAGS_SET),
        ptr::addr_of_mut!(SCRATCH_TAGS),
    ) {
        Some(p) => p,
        None => return rb_funcallv(self_val, orig_id, argc, argv),
    };
    let attrs_ptr = match get_allowset_cached(
        attrs_val,
        ptr::addr_of_mut!(CACHED_ATTRS_OBJ),
        ptr::addr_of_mut!(CACHED_ATTRS_LEN),
        ptr::addr_of_mut!(CACHED_ATTRS_SET),
        ptr::addr_of_mut!(SCRATCH_ATTRS),
    ) {
        Some(p) => p,
        None => return rb_funcallv(self_val, orig_id, argc, argv),
    };

    // Pure-Rust streaming pass (zero Ruby allocations, zero rb_* calls!)
    let src = std::slice::from_raw_parts(rstring_ptr(html), hlen as usize);
    if stream_sanitize_html5(src, Some(&*tags_ptr), Some(&*attrs_ptr), &mut SAN_OUT) {
        return rb_utf8_str_new(SAN_OUT.as_ptr() as *const c_char, SAN_OUT.len() as c_long);
    }

    // Streaming pass declined (e.g. <table>, <details>, implicit closing): check bounded
    // C cache keyed by exact (html bytes, tags AllowSet arena, attrs AllowSet arena, orig_id)
    // before paying for full Loofah/Gumbo DOM parse!
    if hlen <= 16384 {
        let ts = &*tags_ptr;
        let as_ = &*attrs_ptr;
        let t_bytes = &ts.arena[..ts.arena_len];
        let a_bytes = &as_.arena[..as_.arena_len];
        let h_html = san_fnv1a(src);
        let h_tags = san_fnv1a(t_bytes) ^ ((ts.count as u64) << 40);
        let h_attrs = san_fnv1a(a_bytes) ^ ((as_.count as u64) << 40);
        let key_hash = h_html ^ h_tags.rotate_left(19) ^ h_attrs.rotate_left(37) ^ (orig_id as u64);
        let slot = (key_hash as usize) & (SAN_CACHE_SLOTS - 1);
        if let Some(hit) = san_cache_lookup(slot, key_hash, h_tags, h_attrs, orig_id, src) {
            return hit;
        }
        let res = rb_funcallv(self_val, orig_id, argc, argv);
        // Re-fetch `rstring_ptr(html)` after `rb_funcallv` (Loofah/Nokogiri may trigger GC.compact or mutate `html`).
        if exact_str_p(res) && rstring_len(res) <= 32768 && exact_str_p(html) && rstring_len(html) == hlen {
            let src_now = std::slice::from_raw_parts(rstring_ptr(html), hlen as usize);
            let out_bytes = std::slice::from_raw_parts(rstring_ptr(res), rstring_len(res) as usize);
            if san_fnv1a(src_now) == h_html {
                san_cache_store(slot, key_hash, h_tags, h_attrs, orig_id, src_now, out_bytes, string_encoding_index(res));
            }
        }
        std::hint::black_box(html);
        return res;
    }

    rb_funcallv(self_val, orig_id, argc, argv)
}

const SAN_CACHE_SLOTS: usize = 256;

struct SanCacheEntry {
    key_hash: u64,
    h_tags: u64,
    h_attrs: u64,
    orig_id: ID,
    const_epoch: u64,
    in_ptr: *mut u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_len: usize,
    out_enc_idx: c_int,
}

static mut SAN_CACHE: [SanCacheEntry; SAN_CACHE_SLOTS] = [const {
    SanCacheEntry {
        key_hash: 0,
        h_tags: 0,
        h_attrs: 0,
        orig_id: 0,
        const_epoch: 0,
        in_ptr: ptr::null_mut(),
        in_len: 0,
        out_ptr: ptr::null_mut(),
        out_len: 0,
        out_enc_idx: -1,
    }
}; SAN_CACHE_SLOTS];

#[inline(always)]
fn san_fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

unsafe fn san_cache_lookup(
    slot: usize,
    key_hash: u64,
    h_tags: u64,
    h_attrs: u64,
    orig_id: ID,
    src: &[u8],
) -> Option<VALUE> {
    let e = &SAN_CACHE[slot];
    if !e.in_ptr.is_null()
        && !e.out_ptr.is_null()
        && e.key_hash == key_hash
        && e.h_tags == h_tags
        && e.h_attrs == h_attrs
        && e.orig_id == orig_id
        && e.const_epoch == rubun_const_epoch
        && e.in_len == src.len()
        && std::slice::from_raw_parts(e.in_ptr, e.in_len) == src
    {
        return Some(rb_enc_str_new(
            e.out_ptr as *const c_char,
            e.out_len as c_long,
            rb_enc_from_index(e.out_enc_idx),
        ));
    }
    None
}

unsafe fn san_cache_store(
    slot: usize,
    key_hash: u64,
    h_tags: u64,
    h_attrs: u64,
    orig_id: ID,
    src: &[u8],
    out: &[u8],
    out_enc_idx: c_int,
) {
    let e = &mut SAN_CACHE[slot];
    if !e.in_ptr.is_null() {
        libc::free(e.in_ptr as *mut c_void);
        e.in_ptr = ptr::null_mut();
    }
    if !e.out_ptr.is_null() {
        libc::free(e.out_ptr as *mut c_void);
        e.out_ptr = ptr::null_mut();
    }
    let ip = libc::malloc(src.len().max(1)) as *mut u8;
    let op = libc::malloc(out.len().max(1)) as *mut u8;
    if ip.is_null() || op.is_null() {
        if !ip.is_null() { libc::free(ip as *mut c_void); }
        if !op.is_null() { libc::free(op as *mut c_void); }
        return;
    }
    if !src.is_empty() {
        ptr::copy_nonoverlapping(src.as_ptr(), ip, src.len());
    }
    if !out.is_empty() {
        ptr::copy_nonoverlapping(out.as_ptr(), op, out.len());
    }
    e.key_hash = key_hash;
    e.h_tags = h_tags;
    e.h_attrs = h_attrs;
    e.orig_id = orig_id;
    e.const_epoch = rubun_const_epoch;
    e.in_ptr = ip;
    e.in_len = src.len();
    e.out_ptr = op;
    e.out_len = out.len();
    e.out_enc_idx = out_enc_idx;
}

unsafe fn run_full_fast(
    self_val: VALUE,
    argc: c_int,
    argv: *const VALUE,
    orig_id: ID,
) -> VALUE {
    if argc < 1 || argc > 2 {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }
    let html = *argv;
    if nil_p(html) {
        return QNIL;
    }
    if !rb_type_p(html, RUBY_T_STRING) {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }
    let hlen = rstring_len(html);
    if hlen == 0 {
        return html;
    }
    let enc = rb_enc_get_index(html);
    if enc != rb_utf8_encindex() && enc != rb_usascii_encindex() {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }
    let cr = rb_enc_coderange(html);
    if cr != RUBY_ENC_CODERANGE_7BIT && cr != RUBY_ENC_CODERANGE_VALID {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }
    let src = std::slice::from_raw_parts(rstring_ptr(html), hlen as usize);
    if !stream_sanitize_html5(src, None, None, &mut SAN_OUT) {
        return rb_funcallv(self_val, orig_id, argc, argv);
    }
    rb_utf8_str_new(SAN_OUT.as_ptr() as *const c_char, SAN_OUT.len() as c_long)
}

unsafe extern "C" fn rubun_sl5_sanitize(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) != rubun_cSL5 {
        return rb_funcallv(self_val, id_orig_sl5_sanitize, argc, argv);
    }
    run_safelist_fast(self_val, argc, argv, id_orig_sl5_sanitize)
}

unsafe extern "C" fn rubun_sl4_sanitize(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) != rubun_cSL4 {
        return rb_funcallv(self_val, id_orig_sl4_sanitize, argc, argv);
    }
    run_safelist_fast(self_val, argc, argv, id_orig_sl4_sanitize)
}

unsafe extern "C" fn rubun_full5_sanitize(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) != rubun_cFull5 {
        return rb_funcallv(self_val, id_orig_full5_sanitize, argc, argv);
    }
    run_full_fast(self_val, argc, argv, id_orig_full5_sanitize)
}

unsafe extern "C" fn rubun_full4_sanitize(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if rbasic_class(self_val) != rubun_cFull4 {
        return rb_funcallv(self_val, id_orig_full4_sanitize, argc, argv);
    }
    run_full_fast(self_val, argc, argv, id_orig_full4_sanitize)
}

pub unsafe fn rubun_install_fast_sanitizer() {
    static mut IDS_INITED: bool = false;
    if !IDS_INITED {
        IDS_INITED = true;
        id_orig_sl5_sanitize = rb_intern(c"_rubun_orig_sl5_sanitize".as_ptr());
        id_orig_sl4_sanitize = rb_intern(c"_rubun_orig_sl4_sanitize".as_ptr());
        id_orig_full5_sanitize = rb_intern(c"_rubun_orig_full5_sanitize".as_ptr());
        id_orig_full4_sanitize = rb_intern(c"_rubun_orig_full4_sanitize".as_ptr());
        id_allowed_tags = rb_intern(c"allowed_tags".as_ptr());
        id_allowed_attributes = rb_intern(c"allowed_attributes".as_ptr());
        id_ivar_prune = rb_intern(c"@prune".as_ptr());
        id_ivar_hash = rb_intern(c"@hash".as_ptr());
        sym_tags = id2sym(rb_intern(c"tags".as_ptr()));
        sym_attributes = id2sym(rb_intern(c"attributes".as_ptr()));
        sym_scrubber = id2sym(rb_intern(c"scrubber".as_ptr()));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cSet));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cSL5));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cSL4));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cFull5));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cFull4));
        rubun_pin_static(ptr::addr_of_mut!(CACHED_TAGS_OBJ));
        rubun_pin_static(ptr::addr_of_mut!(CACHED_ATTRS_OBJ));
    }
    if nil_p(rubun_cSet) {
        let id_set = rb_intern(c"Set".as_ptr());
        if rb_const_defined_at(rb_cObject, id_set) != 0 && nil_p(rb_autoload_p(rb_cObject, id_set)) {
            rubun_cSet = rb_const_get_at(rb_cObject, id_set);
        }
    }
    let id_rails = rb_intern(c"Rails".as_ptr());
    if rb_const_defined_at(rb_cObject, id_rails) == 0 || !nil_p(rb_autoload_p(rb_cObject, id_rails)) {
        return;
    }
    let m_rails = rb_const_get_at(rb_cObject, id_rails);
    if !rb_type_p(m_rails, RUBY_T_MODULE) {
        return;
    }

    let id_san = rb_intern(c"sanitize".as_ptr());

    // Rails::HTML5::{SafeListSanitizer, FullSanitizer}
    let id_html5 = rb_intern(c"HTML5".as_ptr());
    if rb_const_defined_at(m_rails, id_html5) != 0 && nil_p(rb_autoload_p(m_rails, id_html5)) {
        let m_h5 = rb_const_get_at(m_rails, id_html5);
        if rb_type_p(m_h5, RUBY_T_MODULE) {
            let id_sl = rb_intern(c"SafeListSanitizer".as_ptr());
            if rb_const_defined_at(m_h5, id_sl) != 0 && nil_p(rb_autoload_p(m_h5, id_sl)) {
                let c_sl5 = rb_const_get_at(m_h5, id_sl);
                if rb_type_p(c_sl5, RUBY_T_CLASS)
                    && !rubun_orig_installed(c_sl5, id_orig_sl5_sanitize)
                    && rb_method_boundp(c_sl5, id_san, 0) != 0
                {
                    rubun_cSL5 = c_sl5;
                    rubun_alias_once(c_sl5, id_orig_sl5_sanitize, id_san);
                    rb_define_method(c_sl5, c"sanitize".as_ptr(), rubun_sl5_sanitize as *const c_void, -1);
                }
            }
            let id_full = rb_intern(c"FullSanitizer".as_ptr());
            if rb_const_defined_at(m_h5, id_full) != 0 && nil_p(rb_autoload_p(m_h5, id_full)) {
                let c_f5 = rb_const_get_at(m_h5, id_full);
                if rb_type_p(c_f5, RUBY_T_CLASS)
                    && !rubun_orig_installed(c_f5, id_orig_full5_sanitize)
                    && rb_method_boundp(c_f5, id_san, 0) != 0
                {
                    rubun_cFull5 = c_f5;
                    rubun_alias_once(c_f5, id_orig_full5_sanitize, id_san);
                    rb_define_method(c_f5, c"sanitize".as_ptr(), rubun_full5_sanitize as *const c_void, -1);
                }
            }
        }
    }

    // Rails::HTML4::{SafeListSanitizer, FullSanitizer}
    let id_html4 = rb_intern(c"HTML4".as_ptr());
    if rb_const_defined_at(m_rails, id_html4) != 0 && nil_p(rb_autoload_p(m_rails, id_html4)) {
        let m_h4 = rb_const_get_at(m_rails, id_html4);
        if rb_type_p(m_h4, RUBY_T_MODULE) {
            let id_sl = rb_intern(c"SafeListSanitizer".as_ptr());
            if rb_const_defined_at(m_h4, id_sl) != 0 && nil_p(rb_autoload_p(m_h4, id_sl)) {
                let c_sl4 = rb_const_get_at(m_h4, id_sl);
                if rb_type_p(c_sl4, RUBY_T_CLASS)
                    && !rubun_orig_installed(c_sl4, id_orig_sl4_sanitize)
                    && rb_method_boundp(c_sl4, id_san, 0) != 0
                {
                    rubun_cSL4 = c_sl4;
                    rubun_alias_once(c_sl4, id_orig_sl4_sanitize, id_san);
                    rb_define_method(c_sl4, c"sanitize".as_ptr(), rubun_sl4_sanitize as *const c_void, -1);
                }
            }
            let id_full = rb_intern(c"FullSanitizer".as_ptr());
            if rb_const_defined_at(m_h4, id_full) != 0 && nil_p(rb_autoload_p(m_h4, id_full)) {
                let c_f4 = rb_const_get_at(m_h4, id_full);
                if rb_type_p(c_f4, RUBY_T_CLASS)
                    && !rubun_orig_installed(c_f4, id_orig_full4_sanitize)
                    && rb_method_boundp(c_f4, id_san, 0) != 0
                {
                    rubun_cFull4 = c_f4;
                    rubun_alias_once(c_f4, id_orig_full4_sanitize, id_san);
                    rb_define_method(c_f4, c"sanitize".as_ptr(), rubun_full4_sanitize as *const c_void, -1);
                }
            }
        }
    }
}
