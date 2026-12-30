#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_wave30.rs — Wave 30 Generic Puma / Rack / Router / HTTP & Cache Fastpaths
 *
 * 100% generic Ruby / Puma / Rack / standalone-runtime accelerations guarded
 * by CRuby constant/method watchpoints and strict type checks:
 *
 *   1. `Puma::Response#str_headers` (Puma 6/7/8.0 6-arg & Puma 8.2+ 5-arg):
 *      single-pass Rust header validation (256-byte RFC lookup tables),
 *      zero-alloc ASCII key downcasing, thread-local 1-second HTTP Date cache,
 *      and single `io_buffer.write` call.
 *   2. `ActionController` URL/location byte scanners (`find_substr`, `find_last`,
 *      `sanitize_location`, `location_host`, `url_port_of`,
 *      `url_host_without_port`, `build_host_url`).
 *   3. `ActionController::Base#render_content_type_parts`: regex-free MIME &
 *      charset parser with common-MIME fastpath.
 *   4. `ActionDispatch::CookieStore` empty-session/empty-flash fastpaths
 *      (`restore`, `payload`, `inbound_flash`, `commit_flash`).
 *   5. Standalone `Rails.application` & `Rails.env` memoization (guarded on
 *      `Rails::AppPath` so standard Rails is untouched).
 *   6. `ActionDispatch::Request` IP & authority helpers (`trusted_proxy_ip?`,
 *      `strip_ip_port`, `resolve_remote_ip`, `host_authority?`).
 *   7. `CgiIo` fastpaths (`parse_cookies`, `parse_form_into`, `parse_request`
 *      for GET/HEAD/DELETE/OPTIONS).
 *   8. `ActionDispatch::Runtime.clock_time` & `.header_value`.
 *   9. `Rails::MemoryStore#increment_str` direct `rb_mutex_trylock` shard RMW.
 */

use crate::core_rt::*;
use crate::fast_rails::fast_skipped;
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::cell::{Cell, RefCell};
use std::ptr;

#[inline(always)]
pub(crate) unsafe fn const_ready(parent: VALUE, id: ID) -> bool {
    rb_const_defined_at(parent, id) != 0 && nil_p(rb_autoload_p(parent, id))
}

#[inline]
pub(crate) unsafe fn pin_fstr(bytes: &[u8]) -> VALUE {
    let v = rb_str_new_frozen(rb_utf8_str_new(
        bytes.as_ptr() as *const c_char,
        bytes.len() as c_long,
    ));
    rubun_gc_pin(v);
    v
}

#[inline]
pub(crate) unsafe fn is_ascii_str(v: VALUE, bytes: &[u8]) -> bool {
    rb_enc_coderange(v) == RUBY_ENC_CODERANGE_7BIT || bytes.iter().all(|&b| b < 0x80)
}

#[inline]
pub(crate) fn monotonic_secs() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as f64) + (ts.tv_nsec as f64) * 1e-9
}

#[inline]
pub(crate) fn realtime_secs() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    (ts.tv_sec as f64) + (ts.tv_nsec as f64) * 1e-9
}

#[inline]
pub(crate) fn monotonic_nanos() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as i64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as i64)
}

/* ============================================================================
 * Owner-Safe UnboundMethod Fallback Helpers
 *
 * Walking `target.instance_method(mid)` down `.super_method` until
 * `owner == target` captures the exact original method on `origin(target)`
 * (skipping any prepended modules like cookie memoizers or search wrappers).
 * Defining our fastpath directly on `target` and falling back via
 * `UnboundMethod#bind_call` avoids BOTH:
 *   1. `rb_alias` recursion cycles with pre-existing prepended modules calling
 *      `super` (e.g. cookie memoizers, token recorders, search wrappers), AND
 *   2. `rb_prepend_module` shadowing/recursion with later `alias_method` or
 *      Minitest `Object#stub` calls on `target`.
 * ============================================================================ */

static mut ID_INSTANCE_METHOD: ID = 0;
static mut ID_OWNER: ID = 0;
static mut ID_SUPER_METHOD: ID = 0;
static mut ID_BIND_CALL: ID = 0;

unsafe fn find_own_instance_method(target: VALUE, mid: ID) -> VALUE {
    if ID_INSTANCE_METHOD == 0 {
        ID_INSTANCE_METHOD = rb_intern(c"instance_method".as_ptr());
        ID_OWNER = rb_intern(c"owner".as_ptr());
        ID_SUPER_METHOD = rb_intern(c"super_method".as_ptr());
        ID_BIND_CALL = rb_intern(c"bind_call".as_ptr());
    }
    let sym = id2sym(mid);
    let mut um = rb_funcallv(target, ID_INSTANCE_METHOD, 1, &sym);
    let mut hops = 0;
    while !nil_p(um) && hops < 64 {
        let owner = rb_funcallv(um, ID_OWNER, 0, ptr::null());
        if owner == target {
            return um;
        }
        um = rb_funcallv(um, ID_SUPER_METHOD, 0, ptr::null());
        hops += 1;
    }
    QNIL
}

#[inline]
pub(crate) unsafe fn call_orig_um0(um: VALUE, self_val: VALUE) -> VALUE {
    if rb_block_given_p() != 0 {
        rb_funcall_passing_block(um, ID_BIND_CALL, 1, &self_val)
    } else {
        rb_funcallv(um, ID_BIND_CALL, 1, &self_val)
    }
}

#[inline]
pub(crate) unsafe fn call_orig_um1(um: VALUE, self_val: VALUE, a0: VALUE) -> VALUE {
    let av = [self_val, a0];
    if rb_block_given_p() != 0 {
        rb_funcall_passing_block(um, ID_BIND_CALL, 2, av.as_ptr())
    } else {
        rb_funcallv(um, ID_BIND_CALL, 2, av.as_ptr())
    }
}

#[inline]
pub(crate) unsafe fn call_orig_um2(um: VALUE, self_val: VALUE, a0: VALUE, a1: VALUE) -> VALUE {
    let av = [self_val, a0, a1];
    if rb_block_given_p() != 0 {
        rb_funcall_passing_block(um, ID_BIND_CALL, 3, av.as_ptr())
    } else {
        rb_funcallv(um, ID_BIND_CALL, 3, av.as_ptr())
    }
}

#[inline]
pub(crate) unsafe fn call_orig_um3(um: VALUE, self_val: VALUE, a0: VALUE, a1: VALUE, a2: VALUE) -> VALUE {
    let av = [self_val, a0, a1, a2];
    if rb_block_given_p() != 0 {
        rb_funcall_passing_block(um, ID_BIND_CALL, 4, av.as_ptr())
    } else {
        rb_funcallv(um, ID_BIND_CALL, 4, av.as_ptr())
    }
}

#[inline]
pub(crate) unsafe fn call_orig_um4(
    um: VALUE,
    self_val: VALUE,
    a0: VALUE,
    a1: VALUE,
    a2: VALUE,
    a3: VALUE,
) -> VALUE {
    let av = [self_val, a0, a1, a2, a3];
    if rb_block_given_p() != 0 {
        rb_funcall_passing_block(um, ID_BIND_CALL, 5, av.as_ptr())
    } else {
        rb_funcallv(um, ID_BIND_CALL, 5, av.as_ptr())
    }
}

#[inline]
pub(crate) unsafe fn call_orig_um_kw(um: VALUE, self_val: VALUE, argc: c_int, argv: *const VALUE) -> VALUE {
    let n = argc.max(0) as usize;
    if n <= 15 {
        let mut buf = [QNIL; 16];
        buf[0] = self_val;
        if n > 0 {
            ptr::copy_nonoverlapping(argv, buf.as_mut_ptr().add(1), n);
        }
        rb_funcall_passing_block_kw(
            um,
            ID_BIND_CALL,
            (n + 1) as c_int,
            buf.as_ptr(),
            rb_pass_called_keywords(),
        )
    } else {
        let mut v = Vec::with_capacity(n + 1);
        v.push(self_val);
        v.extend_from_slice(std::slice::from_raw_parts(argv, n));
        rb_funcall_passing_block_kw(
            um,
            ID_BIND_CALL,
            (n + 1) as c_int,
            v.as_ptr(),
            rb_pass_called_keywords(),
        )
    }
}

pub(crate) unsafe fn install_own_hook(
    target: VALUE,
    define_on: VALUE,
    is_singleton: bool,
    is_private: bool,
    name: &[u8],
    fptr: *const c_void,
    arity: c_int,
    orig_slot: *mut VALUE,
) {
    if !nil_p(*orig_slot) {
        return;
    }
    let mid = rb_intern(name.as_ptr() as *const c_char);
    if rb_method_boundp(target, mid, 0) == 0 {
        return;
    }
    let orig_um = find_own_instance_method(target, mid);
    if nil_p(orig_um) {
        return;
    }
    *orig_slot = orig_um;
    rubun_gc_pin(orig_um);
    if is_singleton {
        rb_define_singleton_method(define_on, name.as_ptr() as *const c_char, fptr, arity);
    } else if is_private {
        rb_define_private_method(define_on, name.as_ptr() as *const c_char, fptr, arity);
    } else {
        rb_define_method(define_on, name.as_ptr() as *const c_char, fptr, arity);
    }
    rubun_rt_protect_method(target, mid);
}

/// Wave 56: Same as `install_own_hook`, plus registers pure fixed-arity (`0..=4`)
/// non-block/non-keyword C hooks in `rubun_mt` so AOT callsites dispatch directly
/// via `RubunIC` without `rb_funcallv` / CRuby cfunc frame overhead.
/// NEVER use on hooks that inspect `rb_block_given_p`, `rb_yield*`, `rb_keyword_given_p`,
/// `rb_pass_called_keywords`, `call_orig_um_kw`, `rb_call_super`, or `initialize`.
pub(crate) unsafe fn install_own_hook_fast(
    target: VALUE,
    define_on: VALUE,
    is_singleton: bool,
    is_private: bool,
    name: &[u8],
    fptr: *const c_void,
    arity: c_int,
    orig_slot: *mut VALUE,
) {
    let was_nil = nil_p(*orig_slot);
    install_own_hook(target, define_on, is_singleton, is_private, name, fptr, arity, orig_slot);
    if was_nil && !nil_p(*orig_slot) && arity >= 0 && arity <= 4 {
        let mid = rb_intern(name.as_ptr() as *const c_char);
        let vis: u8 = if is_private { 1 } else { 0 };
        crate::core_rt::rubun_mt_put_ex(
            target,
            mid,
            fptr as *mut c_void,
            arity as i8,
            0,
            vis,
            ptr::null_mut(),
            0,
        );
        crate::core_rt::rubun_bump_id_epoch(mid);
    }
}

/* ============================================================================
 * 1. Puma::Response#str_headers (Puma 6/7/8.0 6-arg & Puma 8.2+ 5-arg)
 * ============================================================================ */

static mut UM_ORIG_PUMA_STR_HEADERS: VALUE = QNIL;
pub(crate) static mut PUMA_HAS_DATE_HEADER: bool = false;
pub(crate) static mut C_RACK_HEADERS: VALUE = QNIL;
pub(crate) static mut H_PUMA_STATUS_CODES: VALUE = QNIL;
pub(crate) static mut IV_PUMA_QUEUE_REQUESTS: ID = 0;
pub(crate) static mut IV_PUMA_DATE_HEADER: ID = 0;
static mut ID_WRITE: ID = 0;
static mut ID_TO_I: ID = 0;

static mut FSTR_REQUEST_METHOD: VALUE = QNIL;
static mut FSTR_SERVER_PROTOCOL: VALUE = QNIL;
static mut FSTR_HTTP_CONNECTION: VALUE = QNIL;
static mut FSTR_PATH_INFO: VALUE = QNIL;
static mut FSTR_QUERY_STRING: VALUE = QNIL;
static mut FSTR_HTTP_COOKIE: VALUE = QNIL;
static mut FSTR_HTTP_ACCEPT: VALUE = QNIL;
static mut FSTR_EMPTY: VALUE = QNIL;
static mut FSTR_SLASH: VALUE = QNIL;
static mut FSTR_GET: VALUE = QNIL;
static mut FSTR_HEAD: VALUE = QNIL;
static mut FSTR_DELETE: VALUE = QNIL;
static mut FSTR_OPTIONS: VALUE = QNIL;
static mut FSTR_POST76: VALUE = QNIL;
static mut FSTR_PATCH76: VALUE = QNIL;
static mut FSTR_PUT76: VALUE = QNIL;
static mut FSTR_CONTENT_LENGTH76: VALUE = QNIL;
static mut FSTR_CONTENT_TYPE76: VALUE = QNIL;
static mut FSTR_UNDERSCORE_JSON76: VALUE = QNIL;
static mut FSTR_UNDERSCORE_METHOD76: VALUE = QNIL;
static mut ID_READ76: ID = 0;
static mut ID_TO_S76: ID = 0;
static mut ID_JSON_PARSE76: ID = 0;
static mut ID_CGI_JSON_MUNGE76: ID = 0;
static mut M_JSON76: VALUE = QNIL;
static mut C_JSON_PARSER_ERROR76: VALUE = QNIL;
static mut FSTR_FLASH: VALUE = QNIL;

static mut SYM_NO_BODY: VALUE = QNIL;
static mut SYM_ALLOW_CHUNKED: VALUE = QNIL;
static mut SYM_KEEP_ALIVE: VALUE = QNIL;
static mut SYM_RESPONSE_HIJACK: VALUE = QNIL;
static mut SYM_CONTENT_LENGTH: VALUE = QNIL;
static mut SYM_TRANSFER_ENCODING: VALUE = QNIL;
static mut SYM_HTTP_10_KEEP_ALIVE: VALUE = QNIL;

// 256-byte lookup table matching Puma::Const::ILLEGAL_HEADER_KEY_REGEX:
// /[\x00-\x20"(),\/:;<=>?@\[\]{}\\]/
const ILLEGAL_KEY_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i <= 0x20 {
        t[i] = 1;
        i += 1;
    }
    let delims = b"\"(),/:;<=>?@[\\]{}";
    let mut j = 0usize;
    while j < delims.len() {
        t[delims[j] as usize] = 1;
        j += 1;
    }
    t
};

#[inline]
pub(crate) fn illegal_header_key_bytes(b: &[u8]) -> bool {
    for &c in b {
        if ILLEGAL_KEY_LUT[c as usize] != 0 {
            return true;
        }
    }
    false
}

// Matching Puma::Const::ILLEGAL_HEADER_VALUE_REGEX: /[\x00-\x08\x0A-\x1F]/
#[inline]
pub(crate) fn illegal_header_value_bytes(b: &[u8]) -> bool {
    for &c in b {
        if c <= 0x1f && c != 0x09 {
            return true;
        }
    }
    false
}

#[inline]
pub(crate) fn puma_status_phrase(status: i64) -> Option<&'static [u8]> {
    match status {
        100 => Some(b"Continue"),
        101 => Some(b"Switching Protocols"),
        102 => Some(b"Processing"),
        103 => Some(b"Early Hints"),
        200 => Some(b"OK"),
        201 => Some(b"Created"),
        202 => Some(b"Accepted"),
        203 => Some(b"Non-Authoritative Information"),
        204 => Some(b"No Content"),
        205 => Some(b"Reset Content"),
        206 => Some(b"Partial Content"),
        207 => Some(b"Multi-Status"),
        301 => Some(b"Moved Permanently"),
        302 => Some(b"Found"),
        303 => Some(b"See Other"),
        304 => Some(b"Not Modified"),
        307 => Some(b"Temporary Redirect"),
        308 => Some(b"Permanent Redirect"),
        400 => Some(b"Bad Request"),
        401 => Some(b"Unauthorized"),
        402 => Some(b"Payment Required"),
        403 => Some(b"Forbidden"),
        404 => Some(b"Not Found"),
        405 => Some(b"Method Not Allowed"),
        406 => Some(b"Not Acceptable"),
        408 => Some(b"Request Timeout"),
        409 => Some(b"Conflict"),
        410 => Some(b"Gone"),
        411 => Some(b"Length Required"),
        412 => Some(b"Precondition Failed"),
        413 => Some(b"Content Too Large"),
        414 => Some(b"URI Too Long"),
        415 => Some(b"Unsupported Media Type"),
        416 => Some(b"Range Not Satisfiable"),
        422 => Some(b"Unprocessable Content"),
        426 => Some(b"Upgrade Required"),
        429 => Some(b"Too Many Requests"),
        431 => Some(b"Request Header Fields Too Large"),
        451 => Some(b"Unavailable For Legal Reasons"),
        500 => Some(b"Internal Server Error"),
        501 => Some(b"Not Implemented"),
        502 => Some(b"Bad Gateway"),
        503 => Some(b"Service Unavailable"),
        504 => Some(b"Gateway Timeout"),
        505 => Some(b"HTTP Version Not Supported"),
        _ => None,
    }
}

thread_local! {
    static TL_PUMA_HDR_BUF: RefCell<Option<Vec<u8>>> = RefCell::new(Some(Vec::with_capacity(1024)));
    static TL_PUMA_DATE_CACHE: Cell<(i64, [u8; 37])> = const { Cell::new((-1, [0u8; 37])) };
    static TL_STR_SCRATCH: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(256));
}

struct PumaHdrBufGuard {
    buf: Option<Vec<u8>>,
}

impl PumaHdrBufGuard {
    #[inline]
    fn take() -> Self {
        let mut v = TL_PUMA_HDR_BUF
            .try_with(|cell| cell.try_borrow_mut().ok().and_then(|mut opt| opt.take()))
            .ok()
            .flatten()
            .unwrap_or_else(|| Vec::with_capacity(1024));
        v.clear();
        Self { buf: Some(v) }
    }

    #[inline]
    fn get_mut(&mut self) -> &mut Vec<u8> {
        self.buf.as_mut().unwrap()
    }
}

impl Drop for PumaHdrBufGuard {
    fn drop(&mut self) {
        if let Some(mut v) = self.buf.take() {
            if v.capacity() <= 65536 {
                v.clear();
                let _ = TL_PUMA_HDR_BUF.try_with(|cell| {
                    if let Ok(mut opt) = cell.try_borrow_mut() {
                        if opt.is_none() {
                            *opt = Some(v);
                        }
                    }
                });
            }
        }
    }
}

const HTTP_DAYS: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const HTTP_MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

#[inline]
pub(crate) fn cached_http_date_header_bytes() -> [u8; 37] {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    let sec = ts.tv_sec as i64;
    TL_PUMA_DATE_CACHE.with(|cell| {
        let (cached_sec, cached_buf) = cell.get();
        if cached_sec == sec {
            return cached_buf;
        }
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let t = ts.tv_sec;
        unsafe { libc::gmtime_r(&t, &mut tm) };
        let wday = (tm.tm_wday as usize).min(6);
        let mon = (tm.tm_mon as usize).min(11);
        let year = tm.tm_year + 1900;
        let mday = tm.tm_mday;
        let hour = tm.tm_hour;
        let min = tm.tm_min;
        let s = tm.tm_sec;
        let mut out = [0u8; 37];
        // "date: DDD, DD MMM YYYY HH:MM:SS GMT\r\n"
        out[0..6].copy_from_slice(b"date: ");
        out[6..9].copy_from_slice(HTTP_DAYS[wday]);
        out[9] = b',';
        out[10] = b' ';
        out[11] = b'0' + ((mday / 10) as u8);
        out[12] = b'0' + ((mday % 10) as u8);
        out[13] = b' ';
        out[14..17].copy_from_slice(HTTP_MONTHS[mon]);
        out[17] = b' ';
        out[18] = b'0' + (((year / 1000) % 10) as u8);
        out[19] = b'0' + (((year / 100) % 10) as u8);
        out[20] = b'0' + (((year / 10) % 10) as u8);
        out[21] = b'0' + ((year % 10) as u8);
        out[22] = b' ';
        out[23] = b'0' + ((hour / 10) as u8);
        out[24] = b'0' + ((hour % 10) as u8);
        out[25] = b':';
        out[26] = b'0' + ((min / 10) as u8);
        out[27] = b'0' + ((min % 10) as u8);
        out[28] = b':';
        out[29] = b'0' + ((s / 10) as u8);
        out[30] = b'0' + ((s % 10) as u8);
        out[31..37].copy_from_slice(b" GMT\r\n");
        cell.set((sec, out));
        out
    })
}

#[inline]
pub(crate) fn request_has_close_bytes(conn: &[u8]) -> bool {
    if conn.len() < 5 {
        return false;
    }
    for part in conn.split(|&b| b == b',') {
        let mut s = 0;
        let mut e = part.len();
        while s < e && matches!(part[s], b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
            s += 1;
        }
        while e > s && matches!(part[e - 1], b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
            e -= 1;
        }
        if e - s == 5 && part[s..e].eq_ignore_ascii_case(b"close") {
            return true;
        }
    }
    false
}

struct PumaHeadersCtx<'a> {
    buf: &'a mut Vec<u8>,
    allow_chunked: bool,
    has_content_length: bool,
    content_length: VALUE,
    has_transfer_encoding: bool,
    transfer_encoding: VALUE,
    response_hijack: VALUE,
    has_date: bool,
    bail: bool,
}

unsafe extern "C" fn puma_str_headers_cb(k: VALUE, vs: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut PumaHeadersCtx);
    if !exact_str_p(k) {
        ctx.bail = true;
        return 1; // ST_STOP
    }
    let kb = std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize);
    // Bail on non-ASCII keys so Ruby Unicode downcase matches identically
    if !is_ascii_str(k, kb) {
        ctx.bail = true;
        return 1;
    }
    if illegal_header_key_bytes(kb) {
        return 0; // ST_CONTINUE
    }

    let mut lstack = [0u8; 128];
    let mut lheap: Vec<u8> = Vec::new();
    let lower: &[u8] = if kb.len() <= 128 {
        for i in 0..kb.len() {
            lstack[i] = kb[i].to_ascii_lowercase();
        }
        &lstack[..kb.len()]
    } else {
        lheap.reserve(kb.len());
        for &b in kb {
            lheap.push(b.to_ascii_lowercase());
        }
        lheap.as_slice()
    };

    if lower == b"content-length" {
        if nil_p(vs) {
            ctx.has_content_length = true;
            ctx.content_length = QNIL;
            return 0;
        }
        if exact_str_p(vs) {
            let vb = std::slice::from_raw_parts(rstring_ptr(vs), rstring_len(vs) as usize);
            if illegal_header_value_bytes(vb) {
                return 0;
            }
            ctx.has_content_length = true;
            if !vb.is_empty() && vb.len() <= 18 && vb.iter().all(|b| b.is_ascii_digit()) {
                let mut acc: i64 = 0;
                for &d in vb {
                    acc = acc * 10 + (d - b'0') as i64;
                }
                ctx.content_length = long2fix(acc);
            } else {
                ctx.content_length = rb_funcallv(vs, ID_TO_I, 0, ptr::null());
            }
            return 0;
        }
        ctx.bail = true;
        return 1;
    } else if lower == b"transfer-encoding" {
        if exact_str_p(vs) {
            let vb = std::slice::from_raw_parts(rstring_ptr(vs), rstring_len(vs) as usize);
            if illegal_header_value_bytes(vb) {
                if vb.contains(&b'\n') {
                    ctx.bail = true;
                    return 1;
                }
                return 0;
            }
        }
        ctx.allow_chunked = false;
        ctx.has_content_length = true;
        ctx.content_length = QNIL;
        ctx.has_transfer_encoding = true;
        ctx.transfer_encoding = vs;
    } else if lower == b"rack.hijack" {
        ctx.response_hijack = vs;
        return 0;
    } else if lower == b"date" {
        ctx.has_date = true;
    } else if lower.starts_with(b"rack.") || lower == b"status" {
        return 0;
    }

    if exact_str_p(vs) {
        let vb = std::slice::from_raw_parts(rstring_ptr(vs), rstring_len(vs) as usize);
        if vb.is_empty() || !illegal_header_value_bytes(vb) {
            ctx.buf.extend_from_slice(lower);
            ctx.buf.extend_from_slice(b": ");
            ctx.buf.extend_from_slice(vb);
            ctx.buf.extend_from_slice(b"\r\n");
            return 0;
        }
        if vb.contains(&b'\n') {
            // Multi-line Rack 2 header value: delegate to original Puma for exact Ruby split("\n")
            ctx.bail = true;
            return 1;
        }
        // Single-line string containing illegal control char -> skipped by Puma
        return 0;
    } else if exact_ary_p(vs) {
        let n = rarray_len(vs) as usize;
        if n == 0 {
            ctx.buf.extend_from_slice(lower);
            ctx.buf.extend_from_slice(b": []\r\n");
            return 0;
        }
        let ptr = rarray_const_ptr(vs);
        for i in 0..n {
            let v = *ptr.add(i);
            if !exact_str_p(v) {
                ctx.bail = true;
                return 1;
            }
            let vb = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
            if illegal_header_value_bytes(vb) {
                continue;
            }
            ctx.buf.extend_from_slice(lower);
            ctx.buf.extend_from_slice(b": ");
            ctx.buf.extend_from_slice(vb);
            ctx.buf.extend_from_slice(b"\r\n");
        }
        return 0;
    } else if nil_p(vs) {
        ctx.buf.extend_from_slice(lower);
        ctx.buf.extend_from_slice(b": \r\n");
        return 0;
    }

    ctx.bail = true;
    1
}

unsafe extern "C" fn rubun_puma_str_headers(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    let is_v82 = PUMA_HAS_DATE_HEADER;
    let expected_argc = if is_v82 { 5 } else { 6 };
    if argc != expected_argc || rb_keyword_given_p() != 0 {
        return call_orig_um_kw(UM_ORIG_PUMA_STR_HEADERS, self_val, argc, argv);
    }

    let env = *argv;
    let status_v = *argv.add(1);
    let headers = *argv.add(2);
    let io_buffer = if is_v82 { *argv.add(3) } else { *argv.add(4) };
    let force_keep_alive = if is_v82 { *argv.add(4) } else { *argv.add(5) };

    let headers_is_hash = exact_hash_p(headers)
        || (!nil_p(C_RACK_HEADERS) && !special_const_p(headers) && rbasic_class(headers) == C_RACK_HEADERS);
    if !exact_hash_p(env) || !fixnum_p(status_v) || !headers_is_hash {
        return call_orig_um_kw(UM_ORIG_PUMA_STR_HEADERS, self_val, argc, argv);
    }

    let status = fix2long(status_v);
    let req_method = rb_hash_lookup2(env, FSTR_REQUEST_METHOD, QNIL);
    let mut no_body_val: VALUE = if exact_str_p(req_method)
        && std::slice::from_raw_parts(rstring_ptr(req_method), rstring_len(req_method) as usize) == b"HEAD"
    {
        QTRUE
    } else {
        QFALSE
    };

    let proto_v = rb_hash_lookup2(env, FSTR_SERVER_PROTOCOL, QNIL);
    let proto_b: &[u8] = if exact_str_p(proto_v) {
        std::slice::from_raw_parts(rstring_ptr(proto_v), rstring_len(proto_v) as usize)
    } else if nil_p(proto_v) {
        b""
    } else {
        return call_orig_um_kw(UM_ORIG_PUMA_STR_HEADERS, self_val, argc, argv);
    };

    let http_11 = if is_v82 {
        proto_b == b"HTTP/1.1"
            || status == 505
            || (proto_b != b"HTTP/1.0" && proto_b.starts_with(b"HTTP/1."))
    } else {
        proto_b == b"HTTP/1.1"
    };

    let conn_v = rb_hash_lookup2(env, FSTR_HTTP_CONNECTION, QNIL);
    let conn_b: &[u8] = if exact_str_p(conn_v) {
        std::slice::from_raw_parts(rstring_ptr(conn_v), rstring_len(conn_v) as usize)
    } else if nil_p(conn_v) {
        b""
    } else {
        return call_orig_um_kw(UM_ORIG_PUMA_STR_HEADERS, self_val, argc, argv);
    };

    let mut allow_chunked = http_11;
    let mut keep_alive = if http_11 {
        if is_v82 {
            !request_has_close_bytes(conn_b)
        } else {
            !conn_b.eq_ignore_ascii_case(b"close")
        }
    } else {
        conn_b.eq_ignore_ascii_case(b"keep-alive")
    };

    if keep_alive {
        let qr = rb_ivar_get(self_val, IV_PUMA_QUEUE_REQUESTS);
        keep_alive = rtest(qr) && rtest(force_keep_alive);
    }

    let date_header_on = if is_v82 {
        rtest(rb_ivar_get(self_val, IV_PUMA_DATE_HEADER))
    } else {
        false
    };

    let mut bailed = false;
    let mut has_cl = false;
    let mut cl_val = QNIL;
    let mut has_te = false;
    let mut te_val = QNIL;
    let mut hijack_val = QNIL;
    let mut out_str = QNIL;

    let mut hdr_guard = PumaHdrBufGuard::take();
    {
        let buf = hdr_guard.get_mut();

        if status == 200 {
            buf.extend_from_slice(if http_11 {
                b"HTTP/1.1 200 OK\r\n"
            } else {
                b"HTTP/1.0 200 OK\r\n"
            });
        } else {
            buf.extend_from_slice(if http_11 { b"HTTP/1.1 " } else { b"HTTP/1.0 " });
            let mut nbuf = [0u8; 24];
            buf.extend_from_slice(fmt_i64_bytes(status, &mut nbuf));
            buf.push(b' ');
            if let Some(phrase) = puma_status_phrase(status) {
                buf.extend_from_slice(phrase);
            } else if !nil_p(H_PUMA_STATUS_CODES) {
                let pv = rb_hash_lookup2(H_PUMA_STATUS_CODES, status_v, QNIL);
                if exact_str_p(pv) {
                    buf.extend_from_slice(std::slice::from_raw_parts(
                        rstring_ptr(pv),
                        rstring_len(pv) as usize,
                    ));
                } else {
                    buf.extend_from_slice(b"CUSTOM");
                }
            } else {
                buf.extend_from_slice(b"CUSTOM");
            }
            buf.extend_from_slice(b"\r\n");
            if !rtest(no_body_val) {
                no_body_val = if status < 200 || status == 204 || status == 205 || status == 304 {
                    QTRUE
                } else {
                    QNIL
                };
            }
        }

        let mut ctx = PumaHeadersCtx {
            buf,
            allow_chunked,
            has_content_length: false,
            content_length: QNIL,
            has_transfer_encoding: false,
            transfer_encoding: QNIL,
            response_hijack: QNIL,
            has_date: false,
            bail: false,
        };
        rb_hash_foreach(
            headers,
            puma_str_headers_cb,
            &mut ctx as *mut PumaHeadersCtx as VALUE,
        );
        if ctx.bail {
            bailed = true;
        } else {
            allow_chunked = ctx.allow_chunked;
            has_cl = ctx.has_content_length;
            cl_val = ctx.content_length;
            has_te = ctx.has_transfer_encoding;
            te_val = ctx.transfer_encoding;
            hijack_val = ctx.response_hijack;

            if is_v82 {
                if date_header_on && !ctx.has_date && status >= 200 {
                    let d = cached_http_date_header_bytes();
                    ctx.buf.extend_from_slice(&d);
                }
                if http_11 && !keep_alive {
                    ctx.buf.extend_from_slice(b"connection: close\r\n");
                }
            } else if http_11 {
                if !keep_alive {
                    ctx.buf.extend_from_slice(b"connection: close\r\n");
                }
            } else if keep_alive {
                ctx.buf.extend_from_slice(b"connection: keep-alive\r\n");
            }

            out_str = rb_str_new(ctx.buf.as_ptr() as *const c_char, ctx.buf.len() as c_long);
        }
    }
    drop(hdr_guard);

    if bailed {
        return call_orig_um_kw(UM_ORIG_PUMA_STR_HEADERS, self_val, argc, argv);
    }

    rb_funcallv(io_buffer, ID_WRITE, 1, &out_str);

    let resp_info = rb_hash_new_capa(8);
    rb_hash_aset(resp_info, SYM_NO_BODY, no_body_val);
    rb_hash_aset(
        resp_info,
        SYM_ALLOW_CHUNKED,
        if allow_chunked { QTRUE } else { QFALSE },
    );
    rb_hash_aset(
        resp_info,
        SYM_KEEP_ALIVE,
        if keep_alive { QTRUE } else { QFALSE },
    );
    rb_hash_aset(resp_info, SYM_RESPONSE_HIJACK, hijack_val);
    if has_cl {
        rb_hash_aset(resp_info, SYM_CONTENT_LENGTH, cl_val);
    }
    if has_te {
        rb_hash_aset(resp_info, SYM_TRANSFER_ENCODING, te_val);
    }
    if is_v82 {
        rb_hash_aset(
            resp_info,
            SYM_HTTP_10_KEEP_ALIVE,
            if !http_11 && keep_alive { QTRUE } else { QFALSE },
        );
    }
    resp_info
}

/* ============================================================================
 * 2. ActionController URL / Location Byte Scanners
 * ============================================================================ */

static mut UM_ORIG_AC_FIND_SUBSTR: VALUE = QNIL;
static mut UM_ORIG_AC_FIND_LAST: VALUE = QNIL;
static mut UM_ORIG_AC_SANITIZE_LOC: VALUE = QNIL;
static mut UM_ORIG_AC_LOC_HOST: VALUE = QNIL;
static mut UM_ORIG_AC_URL_PORT_OF: VALUE = QNIL;
static mut UM_ORIG_AC_URL_HOST_NOPORT: VALUE = QNIL;
static mut UM_ORIG_AC_BUILD_HOST_URL: VALUE = QNIL;

#[inline]
fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if n == 0 {
        return Some(0);
    }
    if n > hay.len() {
        return None;
    }
    if n == 1 {
        let b0 = needle[0];
        return hay.iter().position(|&b| b == b0);
    }
    let first = needle[0];
    let last = hay.len() - n;
    let mut i = 0;
    while i <= last {
        if hay[i] == first && &hay[i..i + n] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
fn rfind_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if n == 0 {
        return Some(hay.len());
    }
    if n > hay.len() {
        return None;
    }
    if n == 1 {
        let b0 = needle[0];
        return hay.iter().rposition(|&b| b == b0);
    }
    let first = needle[0];
    let mut i = hay.len() - n;
    loop {
        if hay[i] == first && &hay[i..i + n] == needle {
            return Some(i);
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    None
}

unsafe extern "C" fn rubun_ac_find_substr(self_val: VALUE, hay_v: VALUE, needle_v: VALUE) -> VALUE {
    if exact_str_p(hay_v) && exact_str_p(needle_v) {
        let hb = std::slice::from_raw_parts(rstring_ptr(hay_v), rstring_len(hay_v) as usize);
        let nb = std::slice::from_raw_parts(rstring_ptr(needle_v), rstring_len(needle_v) as usize);
        if is_ascii_str(hay_v, hb) && is_ascii_str(needle_v, nb) {
            return match find_bytes(hb, nb) {
                Some(idx) => long2fix(idx as i64),
                None => long2fix(-1),
            };
        }
    }
    call_orig_um2(UM_ORIG_AC_FIND_SUBSTR, self_val, hay_v, needle_v)
}

unsafe extern "C" fn rubun_ac_find_last(self_val: VALUE, hay_v: VALUE, needle_v: VALUE) -> VALUE {
    if exact_str_p(hay_v) && exact_str_p(needle_v) {
        let hb = std::slice::from_raw_parts(rstring_ptr(hay_v), rstring_len(hay_v) as usize);
        let nb = std::slice::from_raw_parts(rstring_ptr(needle_v), rstring_len(needle_v) as usize);
        if is_ascii_str(hay_v, hb) && is_ascii_str(needle_v, nb) {
            return match rfind_bytes(hb, nb) {
                Some(idx) => long2fix(idx as i64),
                None => long2fix(-1),
            };
        }
    }
    call_orig_um2(UM_ORIG_AC_FIND_LAST, self_val, hay_v, needle_v)
}

#[inline]
fn is_ctrl_or_space(b: u8) -> bool {
    b <= 0x20 || b == 0x7f
}

unsafe extern "C" fn rubun_ac_sanitize_location(self_val: VALUE, path_v: VALUE) -> VALUE {
    if exact_str_p(path_v) {
        let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
        if is_ascii_str(path_v, pb) {
            // Fast check: no line breaks, no backslash, no leading/trailing space or control
            let needs_clean = pb
                .iter()
                .any(|&b| b == b'\r' || b == b'\n' || b == 0 || b == b'\t' || b == b'\\');
            if !needs_clean {
                let mut s = 0;
                let mut e = pb.len();
                while s < e && is_ctrl_or_space(pb[s]) {
                    s += 1;
                }
                while e > s && is_ctrl_or_space(pb[e - 1]) {
                    e -= 1;
                }
                return rb_utf8_str_new(pb.as_ptr().add(s) as *const c_char, (e - s) as c_long);
            }
            return TL_STR_SCRATCH.with(|cell| {
                let mut buf = cell.borrow_mut();
                buf.clear();
                for &b in pb {
                    if b == b'\r' || b == b'\n' || b == 0 || b == b'\t' {
                        continue;
                    }
                    buf.push(if b == b'\\' { b'/' } else { b });
                }
                let mut s = 0;
                let mut e = buf.len();
                while s < e && is_ctrl_or_space(buf[s]) {
                    s += 1;
                }
                while e > s && is_ctrl_or_space(buf[e - 1]) {
                    e -= 1;
                }
                rb_utf8_str_new(buf.as_ptr().add(s) as *const c_char, (e - s) as c_long)
            });
        }
    }
    call_orig_um1(UM_ORIG_AC_SANITIZE_LOC, self_val, path_v)
}

unsafe extern "C" fn rubun_ac_location_host(self_val: VALUE, url_v: VALUE) -> VALUE {
    if exact_str_p(url_v) {
        let sb = std::slice::from_raw_parts(rstring_ptr(url_v), rstring_len(url_v) as usize);
        if is_ascii_str(url_v, sb) {
            if sb.is_empty() {
                return rb_utf8_str_new(c"".as_ptr(), 0);
            }
            let rest: &[u8] = if sb.starts_with(b"//") {
                let r = &sb[2..];
                if r.is_empty() || r[0] == b'/' {
                    return rb_utf8_str_new(c".".as_ptr(), 1);
                }
                r
            } else {
                match find_bytes(sb, b"://") {
                    Some(at) => &sb[at + 3..],
                    None => return rb_utf8_str_new(c"".as_ptr(), 0),
                }
            };
            let mut hp = match rest.iter().position(|&b| b == b'/') {
                Some(i) => &rest[..i],
                None => rest,
            };
            if let Some(i) = hp.iter().position(|&b| b == b'?') {
                hp = &hp[..i];
            }
            if let Some(i) = hp.iter().position(|&b| b == b'#') {
                hp = &hp[..i];
            }
            if let Some(i) = hp.iter().rposition(|&b| b == b'@') {
                hp = &hp[i + 1..];
            }
            return TL_STR_SCRATCH.with(|cell| {
                let mut buf = cell.borrow_mut();
                buf.clear();
                for &b in hp {
                    buf.push(b.to_ascii_lowercase());
                }
                rb_utf8_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long)
            });
        }
    }
    call_orig_um1(UM_ORIG_AC_LOC_HOST, self_val, url_v)
}

#[inline]
fn url_port_slice(hp: &[u8]) -> &[u8] {
    if hp.ends_with(b"]") {
        return b"";
    }
    let Some(sep) = hp.iter().rposition(|&b| b == b':') else {
        return b"";
    };
    let digits = &hp[sep + 1..];
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return b"";
    }
    digits
}

#[inline]
fn url_host_without_port_slice(hp: &[u8]) -> &[u8] {
    if hp.ends_with(b":") {
        return &hp[..hp.len() - 1];
    }
    let port = url_port_slice(hp);
    if port.is_empty() {
        return hp;
    }
    &hp[..hp.len() - port.len() - 1]
}

unsafe extern "C" fn rubun_ac_url_port_of(self_val: VALUE, hp_v: VALUE) -> VALUE {
    if exact_str_p(hp_v) {
        let hp = std::slice::from_raw_parts(rstring_ptr(hp_v), rstring_len(hp_v) as usize);
        if is_ascii_str(hp_v, hp) {
            let p = url_port_slice(hp);
            return rb_utf8_str_new(p.as_ptr() as *const c_char, p.len() as c_long);
        }
    }
    call_orig_um1(UM_ORIG_AC_URL_PORT_OF, self_val, hp_v)
}

unsafe extern "C" fn rubun_ac_url_host_without_port(self_val: VALUE, hp_v: VALUE) -> VALUE {
    if exact_str_p(hp_v) {
        let hp = std::slice::from_raw_parts(rstring_ptr(hp_v), rstring_len(hp_v) as usize);
        if is_ascii_str(hp_v, hp) {
            let h = url_host_without_port_slice(hp);
            return rb_utf8_str_new(h.as_ptr() as *const c_char, h.len() as c_long);
        }
    }
    call_orig_um1(UM_ORIG_AC_URL_HOST_NOPORT, self_val, hp_v)
}

unsafe extern "C" fn rubun_ac_build_host_url(
    self_val: VALUE,
    proto_v: VALUE,
    host_v: VALUE,
    port_v: VALUE,
    path_v: VALUE,
) -> VALUE {
    if exact_str_p(proto_v) && exact_str_p(host_v) && exact_str_p(port_v) && exact_str_p(path_v) {
        let proto_in = std::slice::from_raw_parts(rstring_ptr(proto_v), rstring_len(proto_v) as usize);
        let host_in = std::slice::from_raw_parts(rstring_ptr(host_v), rstring_len(host_v) as usize);
        let port_in = std::slice::from_raw_parts(rstring_ptr(port_v), rstring_len(port_v) as usize);
        let path_in = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
        if is_ascii_str(proto_v, proto_in)
            && is_ascii_str(host_v, host_in)
            && is_ascii_str(port_v, port_in)
        {
            let (mut proto, mut h) = (proto_in, host_in);
            if let Some(at) = find_bytes(h, b"://") {
                if proto.is_empty() {
                    proto = &h[..at + 3];
                }
                h = &h[at + 3..];
            }
            h = url_host_without_port_slice(h);
            return TL_STR_SCRATCH.with(|cell| {
                let mut buf = cell.borrow_mut();
                buf.clear();
                let is_rel_proto: bool;
                let is_https: bool;
                if proto.is_empty() {
                    buf.extend_from_slice(b"http://");
                    is_rel_proto = false;
                    is_https = false;
                } else if proto == b"//" {
                    buf.extend_from_slice(b"//");
                    is_rel_proto = true;
                    is_https = false;
                } else {
                    let mut p = proto;
                    if p.ends_with(b"//") {
                        p = &p[..p.len() - 2];
                    }
                    if p.ends_with(b":") {
                        p = &p[..p.len() - 1];
                    }
                    buf.extend_from_slice(p);
                    buf.extend_from_slice(b"://");
                    is_rel_proto = false;
                    is_https = p == b"https";
                }
                buf.extend_from_slice(h);
                let std_port: &[u8] = if is_https { b"443" } else { b"80" };
                if !port_in.is_empty() && (is_rel_proto || port_in != std_port) {
                    buf.push(b':');
                    buf.extend_from_slice(port_in);
                }
                buf.extend_from_slice(path_in);
                rb_utf8_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long)
            });
        }
    }
    call_orig_um4(UM_ORIG_AC_BUILD_HOST_URL, self_val, proto_v, host_v, port_v, path_v)
}

/* ============================================================================
 * 4. ActionController::Base#render_content_type_parts
 * ============================================================================ */

static mut UM_ORIG_RENDER_CT_PARTS: VALUE = QNIL;

#[inline]
fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
}

unsafe fn mk_pair(a: &[u8], b: &[u8]) -> VALUE {
    let elts = [
        rb_utf8_str_new(a.as_ptr() as *const c_char, a.len() as c_long),
        rb_utf8_str_new(b.as_ptr() as *const c_char, b.len() as c_long),
    ];
    rb_ary_new_from_values(2, elts.as_ptr())
}

// Exact match for:
// /\A([^;\s]+\s*(?:;\s*(?:(?!charset)[^;\s])+)*)?(?:;\s*charset=("?)([^;\s]+)\2)?/
unsafe extern "C" fn rubun_render_content_type_parts(self_val: VALUE, value: VALUE) -> VALUE {
    if exact_str_p(value) {
        let vb = std::slice::from_raw_parts(rstring_ptr(value), rstring_len(value) as usize);
        if is_ascii_str(value, vb) {
            // Instant lookup for the 99% common Content-Type values
            match vb {
                b"" => return mk_pair(b"", b""),
                b"text/html" => return mk_pair(b"text/html", b""),
                b"text/html; charset=utf-8" => return mk_pair(b"text/html", b"utf-8"),
                b"text/html; charset=UTF-8" => return mk_pair(b"text/html", b"UTF-8"),
                b"application/json" => return mk_pair(b"application/json", b""),
                b"application/json; charset=utf-8" => return mk_pair(b"application/json", b"utf-8"),
                b"application/json; charset=UTF-8" => return mk_pair(b"application/json", b"UTF-8"),
                b"text/plain" => return mk_pair(b"text/plain", b""),
                b"text/plain; charset=utf-8" => return mk_pair(b"text/plain", b"utf-8"),
                b"text/plain; charset=UTF-8" => return mk_pair(b"text/plain", b"UTF-8"),
                b"application/javascript" => return mk_pair(b"application/javascript", b""),
                b"text/css" => return mk_pair(b"text/css", b""),
                _ => {}
            }
            // General fast path when no quotes are involved (quoted charset edge cases fall back to regex)
            if !vb.contains(&b'"') {
                let n = vb.len();
                let mut pos = 0usize;
                let mut group1_end = 0usize;
                if pos < n && vb[pos] != b';' && !is_ascii_ws(vb[pos]) {
                    while pos < n && vb[pos] != b';' && !is_ascii_ws(vb[pos]) {
                        pos += 1;
                    }
                    while pos < n && is_ascii_ws(vb[pos]) {
                        pos += 1;
                    }
                    group1_end = pos;
                    // Repeat (?:;\s*(?:(?!charset)[^;\s])+)*
                    while pos < n && vb[pos] == b';' {
                        let save = pos;
                        pos += 1;
                        while pos < n && is_ascii_ws(vb[pos]) {
                            pos += 1;
                        }
                        if pos >= n || vb[pos] == b';' || vb[pos..].starts_with(b"charset") {
                            pos = save;
                            break;
                        }
                        let mut seg_ok = false;
                        while pos < n && vb[pos] != b';' && !is_ascii_ws(vb[pos]) {
                            if vb[pos..].starts_with(b"charset") {
                                break;
                            }
                            pos += 1;
                            seg_ok = true;
                        }
                        if !seg_ok {
                            pos = save;
                            break;
                        }
                        group1_end = pos;
                    }
                }
                // Optional (?:;\s*charset=([^;\s]+))
                let mut cs_slice: &[u8] = b"";
                if pos < n && vb[pos] == b';' {
                    let mut p2 = pos + 1;
                    while p2 < n && is_ascii_ws(vb[p2]) {
                        p2 += 1;
                    }
                    if vb[p2..].starts_with(b"charset=") {
                        let cs_start = p2 + 8;
                        let mut cs_end = cs_start;
                        while cs_end < n && vb[cs_end] != b';' && !is_ascii_ws(vb[cs_end]) {
                            cs_end += 1;
                        }
                        if cs_end > cs_start {
                            cs_slice = &vb[cs_start..cs_end];
                        }
                    }
                }
                return mk_pair(&vb[..group1_end], cs_slice);
            }
        }
    }
    call_orig_um1(UM_ORIG_RENDER_CT_PARTS, self_val, value)
}

/* ============================================================================
 * 5. ActionDispatch::CookieStore Empty-Session / Empty-Flash Fastpaths
 * ============================================================================ */

static mut C_AD_SESSION: VALUE = QNIL;
static mut C_AD_FLASH: VALUE = QNIL;
static mut IV_DATA: ID = 0;
static mut IV_NOTICE: ID = 0;
static mut IV_ALERT: ID = 0;
static mut IV_OTHERS: ID = 0;
static mut UM_ORIG_CS_RESTORE: VALUE = QNIL;
static mut UM_ORIG_CS_PAYLOAD: VALUE = QNIL;
static mut CS_PAYLOAD_STOCK_JSON84: bool = false;
static mut UM_ORIG_CS_INBOUND_FLASH: VALUE = QNIL;
static mut UM_ORIG_CS_COMMIT_FLASH: VALUE = QNIL;

unsafe extern "C" fn rubun_cs_restore(self_val: VALUE, raw_v: VALUE, name_v: VALUE) -> VALUE {
    if exact_str_p(raw_v) && rstring_len(raw_v) == 0 && !nil_p(C_AD_SESSION) {
        let sess = rb_obj_alloc(C_AD_SESSION);
        rb_ivar_set(sess, IV_DATA, rb_hash_new());
        return sess;
    }
    call_orig_um2(UM_ORIG_CS_RESTORE, self_val, raw_v, name_v)
}

unsafe extern "C" fn cs_hash_has_nil_cb84(_k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    if nil_p(v) {
        *(arg as *mut bool) = true;
        return 1;
    }
    0
}

unsafe extern "C" fn rubun_cs_payload(self_val: VALUE, session_v: VALUE) -> VALUE {
    if !special_const_p(session_v) && rbasic_class(session_v) == C_AD_SESSION {
        let data = rb_ivar_get(session_v, IV_DATA);
        if exact_hash_p(data) {
            let sz = rhash_size(data);
            if sz == 0 {
                return rb_utf8_str_new(c"{}".as_ptr(), 2);
            }
            if CS_PAYLOAD_STOCK_JSON84 && sz <= 32 {
                let mut has_nil = false;
                rb_hash_foreach(
                    data,
                    cs_hash_has_nil_cb84,
                    &mut has_nil as *mut bool as VALUE,
                );
                if !has_nil {
                    let r = crate::fast_rails::rubun_simd_json_encode_generic(
                        data, true, false, 3, true, false, true,
                    );
                    if r != QUNDEF {
                        return r;
                    }
                }
            }
        }
    }
    call_orig_um1(UM_ORIG_CS_PAYLOAD, self_val, session_v)
}

unsafe extern "C" fn rubun_cs_inbound_flash(self_val: VALUE, session_v: VALUE) -> VALUE {
    if !special_const_p(session_v) && rbasic_class(session_v) == C_AD_SESSION {
        let data = rb_ivar_get(session_v, IV_DATA);
        if exact_hash_p(data) {
            if rhash_size(data) == 0 || nil_p(rb_hash_lookup2(data, FSTR_FLASH, QNIL)) {
                return rb_hash_new();
            }
        }
    }
    call_orig_um1(UM_ORIG_CS_INBOUND_FLASH, self_val, session_v)
}

unsafe extern "C" fn rubun_cs_commit_flash(
    self_val: VALUE,
    session_v: VALUE,
    flash_v: VALUE,
) -> VALUE {
    if !special_const_p(session_v)
        && rbasic_class(session_v) == C_AD_SESSION
        && !special_const_p(flash_v)
        && rbasic_class(flash_v) == C_AD_FLASH
    {
        let notice = rb_ivar_get(flash_v, IV_NOTICE);
        let alert = rb_ivar_get(flash_v, IV_ALERT);
        let others = rb_ivar_get(flash_v, IV_OTHERS);
        let others_empty = nil_p(others) || (exact_hash_p(others) && rhash_size(others) == 0);
        if nil_p(notice) && nil_p(alert) && others_empty {
            let data = rb_ivar_get(session_v, IV_DATA);
            if exact_hash_p(data) {
                if rhash_size(data) > 0 && rb_hash_lookup2(data, FSTR_FLASH, QUNDEF) != QUNDEF {
                    rb_hash_delete(data, FSTR_FLASH);
                }
                return session_v;
            }
        }
    }
    call_orig_um2(UM_ORIG_CS_COMMIT_FLASH, self_val, session_v, flash_v)
}

/* ============================================================================
 * 6. Standalone Rails.application & Rails.env Memoization
 * ============================================================================ */

static mut UM_ORIG_RAILS_APPLICATION: VALUE = QNIL;
static mut UM_ORIG_RAILS_ENV: VALUE = QNIL;
static mut IV_RAILS_ENV_NAME: ID = 0;
static mut CACHED_RAILS_APP: VALUE = QNIL;
static mut CACHED_ENV_PROD: VALUE = QNIL;
static mut CACHED_ENV_DEV: VALUE = QNIL;
static mut CACHED_ENV_TEST: VALUE = QNIL;

unsafe extern "C" fn rubun_rails_application(self_val: VALUE) -> VALUE {
    if !nil_p(CACHED_RAILS_APP) {
        return CACHED_RAILS_APP;
    }
    let app = call_orig_um0(UM_ORIG_RAILS_APPLICATION, self_val);
    if !nil_p(app) {
        CACHED_RAILS_APP = app;
        rubun_gc_pin(CACHED_RAILS_APP);
    }
    app
}

unsafe extern "C" fn rubun_rails_env(self_val: VALUE) -> VALUE {
    let env_name = rb_ivar_get(self_val, IV_RAILS_ENV_NAME);
    if nil_p(env_name) {
        if nil_p(CACHED_ENV_DEV) {
            CACHED_ENV_DEV = call_orig_um0(UM_ORIG_RAILS_ENV, self_val);
            rubun_gc_pin(CACHED_ENV_DEV);
        }
        return CACHED_ENV_DEV;
    }
    if exact_str_p(env_name) {
        let eb = std::slice::from_raw_parts(rstring_ptr(env_name), rstring_len(env_name) as usize);
        match eb {
            b"" | b"development" => {
                if nil_p(CACHED_ENV_DEV) {
                    CACHED_ENV_DEV = call_orig_um0(UM_ORIG_RAILS_ENV, self_val);
                    rubun_gc_pin(CACHED_ENV_DEV);
                }
                return CACHED_ENV_DEV;
            }
            b"production" => {
                if nil_p(CACHED_ENV_PROD) {
                    CACHED_ENV_PROD = call_orig_um0(UM_ORIG_RAILS_ENV, self_val);
                    rubun_gc_pin(CACHED_ENV_PROD);
                }
                return CACHED_ENV_PROD;
            }
            b"test" => {
                if nil_p(CACHED_ENV_TEST) {
                    CACHED_ENV_TEST = call_orig_um0(UM_ORIG_RAILS_ENV, self_val);
                    rubun_gc_pin(CACHED_ENV_TEST);
                }
                return CACHED_ENV_TEST;
            }
            _ => {}
        }
    }
    call_orig_um0(UM_ORIG_RAILS_ENV, self_val)
}

/* ============================================================================
 * 7. ActionDispatch::Request IP & Authority Helpers
 * ============================================================================ */

static mut UM_ORIG_REQ_TRUSTED_PROXY: VALUE = QNIL;
static mut UM_ORIG_REQ_STRIP_IP_PORT: VALUE = QNIL;
static mut UM_ORIG_REQ_RESOLVE_REMOTE_IP: VALUE = QNIL;
static mut UM_ORIG_REQ_HOST_AUTHORITY: VALUE = QNIL;

#[inline]
fn ascii_trim(b: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = b.len();
    while s < e && is_ascii_ws(b[s]) {
        s += 1;
    }
    while e > s && is_ascii_ws(b[e - 1]) {
        e -= 1;
    }
    &b[s..e]
}

#[inline]
fn parse_second_octet(after_first_dot: &[u8]) -> i32 {
    let mut n: i32 = 0;
    for &b in after_first_dot {
        if b == b'.' {
            break;
        }
        if b.is_ascii_digit() {
            n = n.saturating_mul(10).saturating_add((b - b'0') as i32);
        } else {
            break;
        }
    }
    n
}

fn is_trusted_proxy_ip_bytes(raw: &[u8]) -> bool {
    let trimmed = ascii_trim(raw);
    if trimmed.is_empty() {
        return false;
    }
    let mut buf = [0u8; 64];
    let mut heap: Vec<u8> = Vec::new();
    let mut low: &[u8] = if trimmed.len() <= 64 {
        for i in 0..trimmed.len() {
            buf[i] = trimmed[i].to_ascii_lowercase();
        }
        &buf[..trimmed.len()]
    } else {
        heap.extend(trimmed.iter().map(|b| b.to_ascii_lowercase()));
        heap.as_slice()
    };
    if low.len() > 7 && low.starts_with(b"::ffff:") {
        let rest = &low[7..];
        if rest.contains(&b'.') {
            low = rest;
        }
    }
    if low == b"::1" || low == b"localhost" {
        return true;
    }
    if low.starts_with(b"127.")
        || low.starts_with(b"10.")
        || low.starts_with(b"192.168.")
        || low.starts_with(b"169.254.")
    {
        return true;
    }
    if low.contains(&b':')
        && (low.starts_with(b"fc") || low.starts_with(b"fd") || low.starts_with(b"fe80:"))
    {
        return true;
    }
    if low.starts_with(b"172.") {
        let sec = parse_second_octet(&low[4..]);
        if (16..=31).contains(&sec) {
            return true;
        }
    }
    if low.starts_with(b"100.") {
        let sec = parse_second_octet(&low[4..]);
        if (64..=127).contains(&sec) {
            return true;
        }
    }
    false
}

#[inline]
fn strip_ip_port_bytes(raw: &[u8]) -> &[u8] {
    let t = ascii_trim(raw);
    if t.is_empty() {
        return b"";
    }
    if t[0] == b'[' {
        if let Some(close) = t.iter().position(|&b| b == b']') {
            if close > 1 {
                return &t[1..close];
            }
        }
        return t;
    }
    let mut colon_pos: Option<usize> = None;
    let mut colon_count = 0usize;
    for (i, &b) in t.iter().enumerate() {
        if b == b':' {
            colon_count += 1;
            if colon_count == 1 {
                colon_pos = Some(i);
            } else {
                break;
            }
        }
    }
    if colon_count == 1 {
        if let Some(c) = colon_pos {
            return &t[..c];
        }
    }
    t
}

unsafe extern "C" fn rubun_req_trusted_proxy_ip(self_val: VALUE, value: VALUE) -> VALUE {
    if nil_p(value) {
        return QFALSE;
    }
    if exact_str_p(value) {
        let vb = std::slice::from_raw_parts(rstring_ptr(value), rstring_len(value) as usize);
        if is_ascii_str(value, vb) {
            return if is_trusted_proxy_ip_bytes(vb) {
                QTRUE
            } else {
                QFALSE
            };
        }
    }
    call_orig_um1(UM_ORIG_REQ_TRUSTED_PROXY, self_val, value)
}

unsafe extern "C" fn rubun_req_strip_ip_port(self_val: VALUE, token: VALUE) -> VALUE {
    if nil_p(token) {
        return rb_utf8_str_new(c"".as_ptr(), 0);
    }
    if exact_str_p(token) {
        let tb = std::slice::from_raw_parts(rstring_ptr(token), rstring_len(token) as usize);
        if is_ascii_str(token, tb) {
            let out = strip_ip_port_bytes(tb);
            return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
        }
    }
    call_orig_um1(UM_ORIG_REQ_STRIP_IP_PORT, self_val, token)
}

unsafe extern "C" fn rubun_req_resolve_remote_ip(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 1 || argc == 2) && rb_keyword_given_p() == 0 {
        let ra = *argv;
        let xff = if argc == 2 { *argv.add(1) } else { FSTR_EMPTY };
        let ra_ok = nil_p(ra) || exact_str_p(ra);
        let xff_ok = nil_p(xff) || exact_str_p(xff);
        if ra_ok && xff_ok {
            let rab = if exact_str_p(ra) {
                std::slice::from_raw_parts(rstring_ptr(ra), rstring_len(ra) as usize)
            } else {
                b""
            };
            let xffb = if exact_str_p(xff) {
                std::slice::from_raw_parts(rstring_ptr(xff), rstring_len(xff) as usize)
            } else {
                b""
            };
            if (nil_p(ra) || is_ascii_str(ra, rab)) && (nil_p(xff) || is_ascii_str(xff, xffb)) {
                let peer = ascii_trim(rab);
                if peer.is_empty() || !is_trusted_proxy_ip_bytes(peer) {
                    return rb_utf8_str_new(peer.as_ptr() as *const c_char, peer.len() as c_long);
                }
                let x = ascii_trim(xffb);
                if x.is_empty() {
                    return rb_utf8_str_new(peer.as_ptr() as *const c_char, peer.len() as c_long);
                }
                let mut fallback: &[u8] = b"";
                for cand in x.rsplit(|&b| b == b',') {
                    let ip = strip_ip_port_bytes(cand);
                    if !ip.is_empty() {
                        fallback = ip;
                        if !is_trusted_proxy_ip_bytes(ip) {
                            return rb_utf8_str_new(
                                ip.as_ptr() as *const c_char,
                                ip.len() as c_long,
                            );
                        }
                    }
                }
                let out = if fallback.is_empty() { peer } else { fallback };
                return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
            }
        }
    }
    call_orig_um_kw(UM_ORIG_REQ_RESOLVE_REMOTE_IP, self_val, argc, argv)
}

// Exact match for:
// /\A(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?\z/
fn host_authority_bytes(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let n = b.len();
    let mut pos: usize;
    if b[0] == b'[' {
        pos = 1;
        let start = pos;
        while pos < n && b[pos] != b']' {
            let c = b[pos];
            if !(c.is_ascii_hexdigit() || c == b':' || c == b'.') {
                return false;
            }
            pos += 1;
        }
        if pos == start || pos >= n || b[pos] != b']' {
            return false;
        }
        pos += 1;
    } else {
        if !b[0].is_ascii_alphanumeric() {
            return false;
        }
        let end = b.iter().position(|&c| c == b':').unwrap_or(n);
        if end == 0 || !b[end - 1].is_ascii_alphanumeric() {
            return false;
        }
        for &c in &b[1..end] {
            if !(c.is_ascii_alphanumeric() || c == b'.' || c == b'-') {
                return false;
            }
        }
        pos = end;
    }
    if pos == n {
        return true;
    }
    if b[pos] != b':' {
        return false;
    }
    let port = &b[pos + 1..];
    !port.is_empty() && port.len() <= 5 && port.iter().all(|c| c.is_ascii_digit())
}

unsafe extern "C" fn rubun_req_host_authority(self_val: VALUE, value: VALUE) -> VALUE {
    if exact_str_p(value) {
        let vb = std::slice::from_raw_parts(rstring_ptr(value), rstring_len(value) as usize);
        if is_ascii_str(value, vb) {
            return if host_authority_bytes(vb) {
                QTRUE
            } else {
                QFALSE
            };
        }
    }
    call_orig_um1(UM_ORIG_REQ_HOST_AUTHORITY, self_val, value)
}

/* ============================================================================
 * 8. CgiIo Fastpaths (parse_cookies, parse_form_into, parse_request)
 * ============================================================================ */

static mut UM_ORIG_CGI_PARSE_COOKIES: VALUE = QNIL;
static mut UM_ORIG_CGI_PARSE_FORM_INTO: VALUE = QNIL;
static mut UM_ORIG_CGI_PARSE_REQUEST: VALUE = QNIL;

static mut SYM_METHOD: VALUE = QNIL;
static mut SYM_PATH: VALUE = QNIL;
static mut SYM_PARAMS: VALUE = QNIL;
static mut SYM_BODY_PARAMS: VALUE = QNIL;
static mut SYM_COOKIES: VALUE = QNIL;
static mut SYM_ACCEPT: VALUE = QNIL;
static mut SYM_BAD_REQUEST: VALUE = QNIL;
static mut SYM_RAW_BODY: VALUE = QNIL;

// Fast-path cookie parser for plain ASCII without '%' or '+'
pub(crate) unsafe fn try_parse_cookies_fast(header: VALUE) -> Option<VALUE> {
    if nil_p(header) {
        return Some(rb_hash_new());
    }
    if !exact_str_p(header) {
        return None;
    }
    let hlen = rstring_len(header) as usize;
    if hlen == 0 {
        return Some(rb_hash_new());
    }
    let hb = std::slice::from_raw_parts(rstring_ptr(header), hlen);
    if !is_ascii_str(header, hb) || hb.contains(&b'%') || hb.contains(&b'+') {
        return None;
    }
    // Copy header bytes before Ruby allocations (GC.compact safety + zero dangling slices).
    let mut stack_hdr = [0u8; 2048];
    let heap_hdr: Vec<u8>;
    let hbytes: &[u8] = if hlen <= stack_hdr.len() {
        stack_hdr[..hlen].copy_from_slice(hb);
        &stack_hdr[..hlen]
    } else {
        heap_hdr = hb.to_vec();
        heap_hdr.as_slice()
    };
    let out = rb_hash_new();
    for pair in hbytes.split(|&b| b == b';') {
        let p = ascii_trim(pair);
        let Some(eq) = p.iter().position(|&b| b == b'=') else {
            continue;
        };
        let name = ascii_trim(&p[..eq]);
        if name.is_empty() {
            continue;
        }
        let val = ascii_trim(&p[eq + 1..]);
        // Probe existing symbol first (zero alloc for known cookies!); only allocate
        // a String + GC-collectible dynamic symbol via rb_str_intern on unknown names.
        let mut sym = rb_check_symbol_cstr(
            name.as_ptr() as *const c_char,
            name.len() as c_long,
            rb_utf8_encoding(),
        );
        if nil_p(sym) {
            let nstr = rb_utf8_str_new(name.as_ptr() as *const c_char, name.len() as c_long);
            sym = rb_str_intern(nstr);
        }
        let vstr = rb_utf8_str_new(val.as_ptr() as *const c_char, val.len() as c_long);
        rb_hash_aset(out, sym, vstr);
    }
    std::hint::black_box(header);
    Some(out)
}

// Fast-path form parser for plain ASCII without '[', '%', or '+'
unsafe fn try_parse_form_into_fast(input: VALUE, into: VALUE) -> bool {
    if !exact_str_p(input) || !exact_hash_p(into) {
        return false;
    }
    let ilen = rstring_len(input) as usize;
    if ilen == 0 {
        return true;
    }
    let ib = std::slice::from_raw_parts(rstring_ptr(input), ilen);
    if !is_ascii_str(input, ib)
        || ib.contains(&b'[')
        || ib.contains(&b'%')
        || ib.contains(&b'+')
    {
        return false;
    }
    // Copy bytes before Ruby allocations (GC.compact safety).
    let mut stack_buf = [0u8; 2048];
    let heap_buf: Vec<u8>;
    let ibytes: &[u8] = if ilen <= stack_buf.len() {
        stack_buf[..ilen].copy_from_slice(ib);
        &stack_buf[..ilen]
    } else {
        heap_buf = ib.to_vec();
        heap_buf.as_slice()
    };
    for pair in ibytes.split(|&b| b == b'&') {
        if pair.is_empty() {
            continue;
        }
        let (rk, rv) = match pair.iter().position(|&b| b == b'=') {
            Some(eq) => (&pair[..eq], &pair[eq + 1..]),
            None => (pair, &[][..]),
        };
        let kstr = rb_utf8_str_new(rk.as_ptr() as *const c_char, rk.len() as c_long);
        let vstr = rb_utf8_str_new(rv.as_ptr() as *const c_char, rv.len() as c_long);
        rb_hash_aset(into, kstr, vstr);
    }
    std::hint::black_box(input);
    true
}

unsafe extern "C" fn rubun_cgi_parse_cookies(self_val: VALUE, header: VALUE) -> VALUE {
    if let Some(h) = try_parse_cookies_fast(header) {
        return h;
    }
    call_orig_um1(UM_ORIG_CGI_PARSE_COOKIES, self_val, header)
}

unsafe extern "C" fn rubun_cgi_parse_form_into(
    self_val: VALUE,
    input: VALUE,
    into: VALUE,
) -> VALUE {
    if try_parse_form_into_fast(input, into) {
        return QNIL;
    }
    call_orig_um2(UM_ORIG_CGI_PARSE_FORM_INTO, self_val, input, into)
}

/* ── Wave 60: Native Rust ParamBuilder.from_query_string & ParamBuilder.decode ── */
static mut HAS_PARAM_BUILDER60: bool = false;
static mut UM_ORIG_PB_FROM_QS60: VALUE = QNIL;
static mut UM_ORIG_PB_DECODE60: VALUE = QNIL;

#[inline]
fn pb_hex_nibble60(b: u8) -> i32 {
    match b {
        b'0'..=b'9' => (b - b'0') as i32,
        b'a'..=b'f' => (b - b'a' + 10) as i32,
        b'A'..=b'F' => (b - b'A' + 10) as i32,
        _ => -1,
    }
}

#[inline]
fn pb_decode_bytes_into60(src: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    out.reserve(src.len());
    let mut i = 0usize;
    let n = src.len();
    while i < n {
        let b = src[i];
        if b == b'+' {
            out.push(b' ');
            i += 1;
        } else if b == b'%' {
            if i + 2 >= n {
                return false;
            }
            let hi = pb_hex_nibble60(src[i + 1]);
            let lo = pb_hex_nibble60(src[i + 2]);
            if hi < 0 || lo < 0 {
                return false;
            }
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    true
}

unsafe extern "C" fn rubun_pb_decode60(self_val: VALUE, s: VALUE) -> VALUE {
    if exact_str_p(s) {
        let len = rstring_len(s) as usize;
        if len == 0 {
            return rb_utf8_str_new(ptr::null(), 0);
        }
        let sb = std::slice::from_raw_parts(rstring_ptr(s), len);
        if !sb.contains(&b'%') && !sb.contains(&b'+') {
            return rb_utf8_str_new(sb.as_ptr() as *const c_char, len as c_long);
        }
        let mut out = Vec::with_capacity(len);
        if !pb_decode_bytes_into60(sb, &mut out) {
            return QNIL;
        }
        std::hint::black_box(s);
        return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
    }
    call_orig_um1(UM_ORIG_PB_DECODE60, self_val, s)
}

/// Oracle-exact flat query-string parser matching `ParamBuilder.from_query_string`:
/// - `Some(QNIL)` -> malformed `%XX` or invalid UTF-8 (HTTP 400, no Ruby fallback needed).
/// - `Some(Hash)` -> valid flat key->String|nil params Hash (zero symbol interning).
/// - `None`       -> contains bracket nesting (`k[...]` with `[` at index >= 1) or non-String;
///                   caller delegates to Ruby `ParamBuilder.from_query_string`.
unsafe fn try_pb_from_query_string_fast60(input: VALUE) -> Option<VALUE> {
    if !exact_str_p(input) {
        return None;
    }
    let ilen = rstring_len(input) as usize;
    if ilen == 0 {
        return Some(rb_hash_new());
    }
    let ib = std::slice::from_raw_parts(rstring_ptr(input), ilen);
    // Copy raw bytes BEFORE any Ruby allocation (GC.compact safety).
    let mut stack_buf = [0u8; 2048];
    let heap_buf: Vec<u8>;
    let ibytes: &[u8] = if ilen <= stack_buf.len() {
        stack_buf[..ilen].copy_from_slice(ib);
        &stack_buf[..ilen]
    } else {
        heap_buf = ib.to_vec();
        heap_buf.as_slice()
    };

    // Single-pass parse & validate into Rust Vecs so a nested `[` bails with ZERO Ruby allocs.
    let mut pairs: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    let mut kbuf: Vec<u8> = Vec::new();
    let mut vbuf: Vec<u8> = Vec::new();
    for (idx, mut part) in ibytes.split(|&b| b == b'&').enumerate() {
        if idx > 0 {
            let mut j = 0usize;
            while j < part.len() && part[j] == b' ' {
                j += 1;
            }
            part = &part[j..];
        }
        if part.is_empty() {
            continue;
        }
        let eq_pos = part.iter().position(|&b| b == b'=');
        let raw_k = match eq_pos {
            Some(eq) => &part[..eq],
            None => part,
        };
        if !pb_decode_bytes_into60(raw_k, &mut kbuf) {
            return Some(QNIL);
        }
        let val_opt = if let Some(eq) = eq_pos {
            if !pb_decode_bytes_into60(&part[eq + 1..], &mut vbuf) {
                return Some(QNIL);
            }
            Some(vbuf.clone())
        } else {
            None
        };
        // Nested bracket key (`k[...]` with `[` at byte offset >= 1) -> delegate to Ruby ParamBuilder.
        if kbuf.len() > 1 && kbuf[1..].contains(&b'[') {
            return None;
        }
        if kbuf.is_empty() {
            // ParamBuilder.store returns nil (no-op) for empty key after %XX validation.
            continue;
        }
        if std::str::from_utf8(&kbuf).is_err() {
            return Some(QNIL);
        }
        if let Some(ref vb) = val_opt {
            if std::str::from_utf8(vb).is_err() {
                return Some(QNIL);
            }
        }
        pairs.push((kbuf.clone(), val_opt));
    }
    let out = rb_hash_new_capa(pairs.len() as c_long);
    for (kb, vo) in &pairs {
        let kstr = rb_utf8_str_new(kb.as_ptr() as *const c_char, kb.len() as c_long);
        let vval = match vo {
            Some(vb) => rb_utf8_str_new(vb.as_ptr() as *const c_char, vb.len() as c_long),
            None => QNIL,
        };
        rb_hash_aset(out, kstr, vval);
    }
    std::hint::black_box(input);
    Some(out)
}

unsafe extern "C" fn rubun_pb_from_query_string60(self_val: VALUE, s: VALUE) -> VALUE {
    if let Some(res) = try_pb_from_query_string_fast60(s) {
        return res;
    }
    call_orig_um1(UM_ORIG_PB_FROM_QS60, self_val, s)
}

// Wave 76: Strict single-pass RFC 8259 JSON parser with optional Rails deep_munge
// (drops `null` elements inside Arrays). Returns `None` on `\uXXXX`, Bignum ints,
// control chars, depth > 64, or any syntax error so caller falls back cleanly to CRuby JSON.parse.
struct FastJsonParser76<'a> {
    src: &'a [u8],
    pos: usize,
    deep_munge: bool,
}

impl<'a> FastJsonParser76<'a> {
    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    unsafe fn parse_string(&mut self) -> Option<VALUE> {
        if self.pos >= self.src.len() || self.src[self.pos] != b'"' {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        let mut has_esc = false;
        let mut non_ascii = false;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                let raw = &self.src[start..self.pos];
                self.pos += 1;
                if !has_esc {
                    if non_ascii && std::str::from_utf8(raw).is_err() {
                        return None;
                    }
                    let s = rb_utf8_str_new(raw.as_ptr() as *const c_char, raw.len() as c_long);
                    if !non_ascii {
                        rb_enc_coderange_set(s, RUBY_ENC_CODERANGE_7BIT);
                    }
                    return Some(s);
                }
                let mut out = Vec::with_capacity(raw.len());
                let mut i = 0usize;
                while i < raw.len() {
                    let c = raw[i];
                    if c == b'\\' {
                        i += 1;
                        if i >= raw.len() {
                            return None;
                        }
                        match raw[i] {
                            b'"' => out.push(b'"'),
                            b'\\' => out.push(b'\\'),
                            b'/' => out.push(b'/'),
                            b'b' => out.push(0x08),
                            b'f' => out.push(0x0c),
                            b'n' => out.push(b'\n'),
                            b'r' => out.push(b'\r'),
                            b't' => out.push(b'\t'),
                            _ => return None, // \uXXXX or invalid escape -> CRuby JSON.parse
                        }
                        i += 1;
                    } else {
                        out.push(c);
                        i += 1;
                    }
                }
                if non_ascii && std::str::from_utf8(&out).is_err() {
                    return None;
                }
                let s = rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long);
                if !non_ascii {
                    rb_enc_coderange_set(s, RUBY_ENC_CODERANGE_7BIT);
                }
                return Some(s);
            } else if b == b'\\' {
                has_esc = true;
                self.pos += 1;
                if self.pos >= self.src.len() || self.src[self.pos] == b'u' {
                    return None;
                }
                self.pos += 1;
            } else if b < 0x20 {
                return None;
            } else {
                if b >= 0x80 {
                    non_ascii = true;
                }
                self.pos += 1;
            }
        }
        None
    }

    unsafe fn parse_number(&mut self) -> Option<VALUE> {
        let start = self.pos;
        let neg = if self.pos < self.src.len() && self.src[self.pos] == b'-' {
            self.pos += 1;
            true
        } else {
            false
        };
        if self.pos >= self.src.len() {
            return None;
        }
        let d0 = self.src[self.pos];
        if d0 == b'0' {
            self.pos += 1;
            if self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                return None; // leading zero invalid in JSON
            }
        } else if d0.is_ascii_digit() {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        } else {
            return None;
        }
        let mut is_float = false;
        if self.pos < self.src.len() && self.src[self.pos] == b'.' {
            is_float = true;
            self.pos += 1;
            let fstart = self.pos;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == fstart {
                return None;
            }
        }
        if self.pos < self.src.len() && (self.src[self.pos] == b'e' || self.src[self.pos] == b'E') {
            is_float = true;
            self.pos += 1;
            if self.pos < self.src.len() && (self.src[self.pos] == b'+' || self.src[self.pos] == b'-') {
                self.pos += 1;
            }
            let estart = self.pos;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == estart {
                return None;
            }
        }
        let slice = &self.src[start..self.pos];
        let s = std::str::from_utf8(slice).ok()?;
        if is_float {
            let f: f64 = s.parse().ok()?;
            if !f.is_finite() {
                return None;
            }
            Some(rb_float_new(f))
        } else {
            let n: i64 = s.parse().ok()?;
            // Keep strictly within CRuby Fixnum range (62-bit signed)
            if !(-4_611_686_018_427_387_904..=4_611_686_018_427_387_903).contains(&n) {
                return None;
            }
            let _ = neg;
            Some(long2fix(n))
        }
    }

    unsafe fn parse_value(&mut self, depth: u32) -> Option<VALUE> {
        if depth > 64 {
            return None;
        }
        self.skip_ws();
        if self.pos >= self.src.len() {
            return None;
        }
        match self.src[self.pos] {
            b'"' => self.parse_string(),
            b'{' => {
                self.pos += 1;
                let h = rb_hash_new();
                self.skip_ws();
                if self.pos < self.src.len() && self.src[self.pos] == b'}' {
                    self.pos += 1;
                    return Some(h);
                }
                loop {
                    self.skip_ws();
                    let k = self.parse_string()?;
                    self.skip_ws();
                    if self.pos >= self.src.len() || self.src[self.pos] != b':' {
                        return None;
                    }
                    self.pos += 1;
                    let v = self.parse_value(depth + 1)?;
                    rb_hash_aset(h, k, v);
                    self.skip_ws();
                    if self.pos >= self.src.len() {
                        return None;
                    }
                    match self.src[self.pos] {
                        b',' => {
                            self.pos += 1;
                        }
                        b'}' => {
                            self.pos += 1;
                            return Some(h);
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let a = rb_ary_new();
                self.skip_ws();
                if self.pos < self.src.len() && self.src[self.pos] == b']' {
                    self.pos += 1;
                    return Some(a);
                }
                loop {
                    let v = self.parse_value(depth + 1)?;
                    if !self.deep_munge || !nil_p(v) {
                        rb_ary_push(a, v);
                    }
                    self.skip_ws();
                    if self.pos >= self.src.len() {
                        return None;
                    }
                    match self.src[self.pos] {
                        b',' => {
                            self.pos += 1;
                        }
                        b']' => {
                            self.pos += 1;
                            return Some(a);
                        }
                        _ => return None,
                    }
                }
            }
            b't' => {
                if self.src[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Some(QTRUE)
                } else {
                    None
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Some(QFALSE)
                } else {
                    None
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Some(QNIL)
                } else {
                    None
                }
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }
}

unsafe fn try_parse_json_munge76(raw_body: VALUE) -> Option<VALUE> {
    if !exact_str_p(raw_body) {
        return None;
    }
    let blen = rstring_len(raw_body) as usize;
    if blen == 0 {
        return None;
    }
    // Copy bytes before any Ruby allocation (GC.compact safety)
    let mut stack_buf = [0u8; 4096];
    let heap_buf: Vec<u8>;
    let src: &[u8] = {
        let raw = std::slice::from_raw_parts(rstring_ptr(raw_body), blen);
        if blen <= stack_buf.len() {
            stack_buf[..blen].copy_from_slice(raw);
            &stack_buf[..blen]
        } else {
            heap_buf = raw.to_vec();
            heap_buf.as_slice()
        }
    };
    let mut p = FastJsonParser76 {
        src,
        pos: 0,
        deep_munge: true,
    };
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return None;
    }
    Some(val)
}

unsafe extern "C" fn hash_copy_into_cb76(k: VALUE, v: VALUE, dst: VALUE) -> c_int {
    rb_hash_aset(dst, k, v);
    ST_CONTINUE
}

struct MungeHashCtx76 {
    cgi_mod: VALUE,
    dst: VALUE,
}

unsafe extern "C" fn hash_munge_into_cb76(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &*(arg as *const MungeHashCtx76);
    let ks = if exact_str_p(k) {
        k
    } else {
        rb_funcallv(k, ID_TO_S76, 0, ptr::null())
    };
    let mv = rb_funcallv(ctx.cgi_mod, ID_CGI_JSON_MUNGE76, 1, &v);
    rb_hash_aset(ctx.dst, ks, mv);
    ST_CONTINUE
}

unsafe extern "C" fn json_parse_protected_cb76(raw_body: VALUE) -> VALUE {
    rb_funcallv(M_JSON76, ID_JSON_PARSE76, 1, &raw_body)
}

#[inline]
fn parse_pos_content_length76(b: &[u8]) -> Option<usize> {
    let t = ascii_trim(b);
    if t.is_empty() || t.len() > 8 {
        return None;
    }
    let mut acc: usize = 0;
    for &c in t {
        if !c.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (c - b'0') as usize;
    }
    if acc > 0 && acc <= 4 * 1024 * 1024 {
        Some(acc)
    } else {
        None
    }
}

#[inline]
fn is_json_content_type76(b: &[u8]) -> bool {
    let media = match b.iter().position(|&c| c == b';') {
        Some(i) => &b[..i],
        None => b,
    };
    ascii_trim(media).eq_ignore_ascii_case(b"application/json")
}

unsafe extern "C" fn rubun_cgi_parse_request(
    self_val: VALUE,
    env: VALUE,
    stdin: VALUE,
) -> VALUE {
    if exact_hash_p(env) {
        let m_raw = rb_hash_lookup2(env, FSTR_REQUEST_METHOD, QNIL);
        let mut is_post = false;
        let method_v = if nil_p(m_raw) {
            FSTR_GET
        } else if exact_str_p(m_raw) {
            let mb = std::slice::from_raw_parts(rstring_ptr(m_raw), rstring_len(m_raw) as usize);
            match mb {
                b"GET" | b"get" => FSTR_GET,
                b"HEAD" | b"head" => FSTR_HEAD,
                b"DELETE" | b"delete" => FSTR_DELETE,
                b"OPTIONS" | b"options" => FSTR_OPTIONS,
                b"POST" | b"post" => {
                    is_post = true;
                    FSTR_POST76
                }
                _ => QNIL,
            }
        } else {
            QNIL
        };

        if !nil_p(method_v) {
            // For POST, verify JSON Content-Type + positive Content-Length + readable stdin
            // BEFORE consuming stdin so any non-JSON request falls back cleanly unread!
            let post_clen = if is_post {
                if nil_p(M_JSON76) || nil_p(C_JSON_PARSER_ERROR76) || rb_respond_to(stdin, ID_READ76) == 0 {
                    0
                } else {
                    let cl_v = rb_hash_lookup2(env, FSTR_CONTENT_LENGTH76, QNIL);
                    let ct_v = rb_hash_lookup2(env, FSTR_CONTENT_TYPE76, QNIL);
                    if exact_str_p(cl_v) && exact_str_p(ct_v) {
                        let cl_b = std::slice::from_raw_parts(rstring_ptr(cl_v), rstring_len(cl_v) as usize);
                        let ct_b = std::slice::from_raw_parts(rstring_ptr(ct_v), rstring_len(ct_v) as usize);
                        if is_json_content_type76(ct_b) {
                            parse_pos_content_length76(cl_b).unwrap_or(0)
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                }
            } else {
                0
            };

            if !is_post || post_clen > 0 {
                let path_raw = rb_hash_lookup2(env, FSTR_PATH_INFO, QNIL);
                let path_v = if nil_p(path_raw) { FSTR_SLASH } else { path_raw };
                let qs_raw = rb_hash_lookup2(env, FSTR_QUERY_STRING, QNIL);
                let qs_v = if nil_p(qs_raw) { FSTR_EMPTY } else { qs_raw };
                let ck_raw = rb_hash_lookup2(env, FSTR_HTTP_COOKIE, QNIL);
                let acc_raw = rb_hash_lookup2(env, FSTR_HTTP_ACCEPT, QNIL);

                if exact_str_p(path_v)
                    && exact_str_p(qs_v)
                    && (nil_p(acc_raw) || exact_str_p(acc_raw))
                {
                    let (qs_ok, query_params, mut bad_req) = if rstring_len(qs_v) == 0 {
                        (true, rb_hash_new(), QFALSE)
                    } else if HAS_PARAM_BUILDER60 {
                        match try_pb_from_query_string_fast60(qs_v) {
                            Some(res) if nil_p(res) => (true, rb_hash_new(), QTRUE),
                            Some(res) => (true, res, QFALSE),
                            None => (false, QNIL, QFALSE),
                        }
                    } else {
                        let p = rb_hash_new();
                        (try_parse_form_into_fast(qs_v, p), p, QFALSE)
                    };
                    if qs_ok {
                        if let Some(cookies) = try_parse_cookies_fast(ck_raw) {
                            let accept = if exact_str_p(acc_raw) { acc_raw } else { FSTR_EMPTY };
                            if !is_post {
                                let out = rb_hash_new_capa(8);
                                rb_hash_aset(out, SYM_METHOD, method_v);
                                rb_hash_aset(out, SYM_PATH, path_v);
                                rb_hash_aset(out, SYM_PARAMS, query_params);
                                rb_hash_aset(out, SYM_BODY_PARAMS, rb_hash_new());
                                rb_hash_aset(out, SYM_COOKIES, cookies);
                                rb_hash_aset(out, SYM_ACCEPT, accept);
                                rb_hash_aset(out, SYM_BAD_REQUEST, bad_req);
                                rb_hash_aset(out, SYM_RAW_BODY, FSTR_EMPTY);
                                return out;
                            }

                            // Safe point of no return: read POST body once and complete fully in C
                            let clen_v = long2fix(post_clen as i64);
                            let raw_v = rb_funcallv(stdin, ID_READ76, 1, &clen_v);
                            let raw_body = if nil_p(raw_v) {
                                FSTR_EMPTY
                            } else if exact_str_p(raw_v) {
                                raw_v
                            } else {
                                rb_funcallv(raw_v, ID_TO_S76, 0, ptr::null())
                            };

                            let body_params = if exact_str_p(raw_body) && rstring_len(raw_body) > 0 {
                                if let Some(parsed) = try_parse_json_munge76(raw_body) {
                                    if exact_hash_p(parsed) {
                                        parsed
                                    } else {
                                        let h = rb_hash_new_capa(1);
                                        rb_hash_aset(h, FSTR_UNDERSCORE_JSON76, parsed);
                                        h
                                    }
                                } else {
                                    // Fallback to CRuby JSON.parse + CgiIo.json_munge (already consumed stdin!)
                                    let mut state: c_int = 0;
                                    let parsed = rb_protect(json_parse_protected_cb76, raw_body, &mut state);
                                    if state != 0 {
                                        let err = rb_errinfo();
                                        if rb_obj_is_kind_of(err, C_JSON_PARSER_ERROR76) == QTRUE {
                                            rb_set_errinfo(QNIL);
                                            bad_req = QTRUE;
                                            rb_hash_new()
                                        } else {
                                            rb_jump_tag(state);
                                        }
                                    } else {
                                        let bp = rb_hash_new();
                                        if exact_hash_p(parsed) {
                                            let ctx = MungeHashCtx76 { cgi_mod: self_val, dst: bp };
                                            rb_hash_foreach(parsed, hash_munge_into_cb76, &ctx as *const MungeHashCtx76 as VALUE);
                                        } else {
                                            let mv = rb_funcallv(self_val, ID_CGI_JSON_MUNGE76, 1, &parsed);
                                            rb_hash_aset(bp, FSTR_UNDERSCORE_JSON76, mv);
                                        }
                                        bp
                                    }
                                }
                            } else {
                                rb_hash_new()
                            };

                            let params = if rhash_size(query_params) == 0 {
                                rb_hash_dup(body_params)
                            } else if HAS_PARAM_BUILDER60 {
                                // Newer Roundhouse: `body_params.merge(query_params)` (query wins)
                                let merged = rb_hash_dup(body_params);
                                rb_hash_foreach(query_params, hash_copy_into_cb76, merged);
                                merged
                            } else {
                                // Older Roundhouse: `body_params.each { |k, v| params[k] = v }` (body wins)
                                rb_hash_foreach(body_params, hash_copy_into_cb76, query_params);
                                query_params
                            };

                            let mut final_method = method_v;
                            if !HAS_PARAM_BUILDER60 && rb_hash_lookup2(params, FSTR_UNDERSCORE_METHOD76, QUNDEF) != QUNDEF {
                                let ov = rb_hash_delete(params, FSTR_UNDERSCORE_METHOD76);
                                if !nil_p(ov) {
                                    let os = if exact_str_p(ov) { ov } else { rb_funcallv(ov, ID_TO_S76, 0, ptr::null()) };
                                    if exact_str_p(os) {
                                        let ob = std::slice::from_raw_parts(rstring_ptr(os), rstring_len(os) as usize);
                                        if ob.eq_ignore_ascii_case(b"PATCH") {
                                            final_method = FSTR_PATCH76;
                                        } else if ob.eq_ignore_ascii_case(b"PUT") {
                                            final_method = FSTR_PUT76;
                                        } else if ob.eq_ignore_ascii_case(b"DELETE") {
                                            final_method = FSTR_DELETE;
                                        }
                                    }
                                }
                            }

                            let out = rb_hash_new_capa(8);
                            rb_hash_aset(out, SYM_METHOD, final_method);
                            rb_hash_aset(out, SYM_PATH, path_v);
                            rb_hash_aset(out, SYM_PARAMS, params);
                            rb_hash_aset(out, SYM_BODY_PARAMS, body_params);
                            rb_hash_aset(out, SYM_COOKIES, cookies);
                            rb_hash_aset(out, SYM_ACCEPT, accept);
                            rb_hash_aset(out, SYM_BAD_REQUEST, bad_req);
                            rb_hash_aset(out, SYM_RAW_BODY, raw_body);
                            return out;
                        }
                    }
                }
            }
        }
    }
    call_orig_um2(UM_ORIG_CGI_PARSE_REQUEST, self_val, env, stdin)
}

/* ============================================================================
 * 9. ActionDispatch::Runtime.clock_time & .header_value
 * ============================================================================ */

static mut UM_ORIG_RUNTIME_CLOCK_TIME: VALUE = QNIL;
static mut UM_ORIG_RUNTIME_HEADER_VALUE: VALUE = QNIL;

unsafe extern "C" fn rubun_runtime_clock_time(_self_val: VALUE) -> VALUE {
    rb_float_new(monotonic_secs())
}

unsafe extern "C" fn rubun_runtime_header_value(self_val: VALUE, started: VALUE) -> VALUE {
    if rb_float_type_p(started) || fixnum_p(started) {
        let s = if rb_float_type_p(started) {
            rfloat_value(started)
        } else {
            fix2long(started) as f64
        };
        let dt = monotonic_secs() - s;
        let mut buf = [0u8; 40];
        let n = libc::snprintf(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            c"%0.6f".as_ptr(),
            dt,
        );
        if n > 0 && (n as usize) < buf.len() {
            return rb_utf8_str_new(buf.as_ptr() as *const c_char, n as c_long);
        }
    }
    call_orig_um1(UM_ORIG_RUNTIME_HEADER_VALUE, self_val, started)
}

/* ============================================================================
 * 10. Rails::MemoryStore#increment_str (GVL-safe trylock shard RMW)
 * ============================================================================ */

static mut UM_ORIG_MS_INCREMENT_STR: VALUE = QNIL;
static mut IV_MS_SHARDS: ID = 0;
static mut IV_MS_MUTEXES: ID = 0;
static mut MS_HAS_CAP30: bool = false;

#[inline]
fn parse_ascii_i64(b: &[u8]) -> Option<i64> {
    if b.is_empty() || b.len() > 18 {
        return None;
    }
    let (neg, digits) = if b[0] == b'-' {
        (true, &b[1..])
    } else {
        (false, b)
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc: i64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (c - b'0') as i64;
    }
    Some(if neg { -acc } else { acc })
}

unsafe extern "C" fn rubun_ms_increment_str(
    self_val: VALUE,
    key_v: VALUE,
    amount_v: VALUE,
    ttl_v: VALUE,
) -> VALUE {
    if exact_str_p(key_v) && fixnum_p(amount_v) && fixnum_p(ttl_v) {
        let shards = rb_ivar_get(self_val, IV_MS_SHARDS);
        let mutexes = rb_ivar_get(self_val, IV_MS_MUTEXES);
        if exact_ary_p(shards) && exact_ary_p(mutexes) {
            let scnt = rarray_len(shards) as usize;
            if scnt > 0 && scnt == rarray_len(mutexes) as usize {
                let kb = std::slice::from_raw_parts(rstring_ptr(key_v), rstring_len(key_v) as usize);
                let s = if kb.is_empty() {
                    0usize
                } else {
                    (((kb[kb.len() - 1] as usize) * 31) + (kb[kb.len() / 2] as usize)) % scnt
                };
                let shard = rarray_aref(shards, s as isize);
                let mutex = rarray_aref(mutexes, s as isize);
                if exact_hash_p(shard) && rb_mutex_trylock(mutex) == QTRUE {
                    let amount = fix2long(amount_v);
                    let ttl = fix2long(ttl_v);
                    let now = realtime_secs();
                    let entry = rb_hash_lookup2(shard, key_v, QNIL);

                    let mut handled = false;
                    let mut result = QNIL;

                    if !nil_p(entry) && exact_ary_p(entry) && rarray_len(entry) >= 2 {
                        let v0 = rarray_aref(entry, 0);
                        let exp = rarray_aref(entry, 1);
                        let expired = if nil_p(exp) {
                            false
                        } else if rb_float_type_p(exp) {
                            now > rfloat_value(exp)
                        } else if fixnum_p(exp) {
                            now > (fix2long(exp) as f64)
                        } else {
                            // Exotic expiry type -> bail
                            rb_mutex_unlock(mutex);
                            return call_orig_um3(UM_ORIG_MS_INCREMENT_STR, self_val, key_v, amount_v, ttl_v);
                        };
                        if !expired && exact_str_p(v0) {
                            let v0b = std::slice::from_raw_parts(rstring_ptr(v0), rstring_len(v0) as usize);
                            if let Some(cur) = parse_ascii_i64(v0b) {
                                if let Some(next_val) = cur.checked_add(amount) {
                                    if fixable(next_val) {
                                        let mut nbuf = [0u8; 24];
                                        let nb = fmt_i64_bytes(next_val, &mut nbuf);
                                        let nstr = rb_str_new_frozen(rb_utf8_str_new(
                                            nb.as_ptr() as *const c_char,
                                            nb.len() as c_long,
                                        ));
                                        let pair = [nstr, exp];
                                        rb_hash_aset(shard, key_v, rb_ary_new_from_values(2, pair.as_ptr()));
                                        result = long2fix(next_val);
                                        handled = true;
                                    }
                                }
                            }
                        } else if expired || !exact_str_p(v0) {
                            let mut nbuf = [0u8; 24];
                            let nb = fmt_i64_bytes(amount, &mut nbuf);
                            let nstr = rb_str_new_frozen(rb_utf8_str_new(
                                nb.as_ptr() as *const c_char,
                                nb.len() as c_long,
                            ));
                            let exp_v = if ttl > 0 {
                                rb_float_new(now + (ttl as f64))
                            } else {
                                QNIL
                            };
                            let pair = [nstr, exp_v];
                            rb_hash_aset(shard, key_v, rb_ary_new_from_values(2, pair.as_ptr()));
                            result = amount_v;
                            handled = true;
                        }
                    } else if nil_p(entry) {
                        // Respect bounded shard eviction (e.g. MAX_ENTRIES_PER_SHARD = 1024 / store_in_shard)
                        if MS_HAS_CAP30 && rhash_size(shard) >= 1024 {
                            rb_mutex_unlock(mutex);
                            return call_orig_um3(UM_ORIG_MS_INCREMENT_STR, self_val, key_v, amount_v, ttl_v);
                        }
                        let mut nbuf = [0u8; 24];
                        let nb = fmt_i64_bytes(amount, &mut nbuf);
                        let nstr = rb_str_new_frozen(rb_utf8_str_new(
                            nb.as_ptr() as *const c_char,
                            nb.len() as c_long,
                        ));
                        let exp_v = if ttl > 0 {
                            rb_float_new(now + (ttl as f64))
                        } else {
                            QNIL
                        };
                        let pair = [nstr, exp_v];
                        rb_hash_aset(shard, key_v, rb_ary_new_from_values(2, pair.as_ptr()));
                        result = amount_v;
                        handled = true;
                    }

                    rb_mutex_unlock(mutex);
                    if handled {
                        return result;
                    }
                }
            }
        }
    }
    call_orig_um3(UM_ORIG_MS_INCREMENT_STR, self_val, key_v, amount_v, ttl_v)
}

/* ============================================================================
 * 11. Wave 31: Db.step? Native Fastpath (Zero Ruby clock_gettime / Float Allocs)
 * ============================================================================ */

static mut UM_ORIG_DB_STEP: VALUE = QNIL;
pub(crate) static mut DB_QC_CAPTURE_ROWS: isize = 16;
pub(crate) static mut DB_QC_MAX_ENTRY_BYTES49: isize = 0;
static mut ID_STMT_STEP: ID = 0;
pub(crate) static mut ID_DB_FLUSH_TIMING: ID = 0;
pub(crate) static mut DB_HAS_FLUSH_TIMING76: bool = false;
static mut ID_DB_STMT_FAILED: ID = 0;
static mut FSTR_STEP_OP: VALUE = QNIL;
pub(crate) static mut SYM_DB_REPLAY: VALUE = QNIL;
pub(crate) static mut SYM_DB_POS: VALUE = QNIL;
pub(crate) static mut SYM_DB_ROWS: VALUE = QNIL;
pub(crate) static mut SYM_DB_ROW: VALUE = QNIL;
pub(crate) static mut SYM_DB_EOF: VALUE = QNIL;
pub(crate) static mut SYM_DB_STALE: VALUE = QNIL;
pub(crate) static mut SYM_DB_STEPPED: VALUE = QNIL;
pub(crate) static mut SYM_DB_SQL: VALUE = QNIL;
pub(crate) static mut SYM_DB_STMT: VALUE = QNIL;
pub(crate) static mut SYM_DB_SQL_SPENT: VALUE = QNIL;
pub(crate) static mut SYM_DB_CAPTURE: VALUE = QNIL;
pub(crate) static mut SYM_DB_BYTES49: VALUE = QNIL;
pub(crate) static mut C_DB_STMT_HANDLE49: VALUE = QNIL;
pub(crate) static mut IV_DB_REPLAY: ID = 0;
pub(crate) static mut IV_DB_POS: ID = 0;
pub(crate) static mut IV_DB_ROW: ID = 0;
pub(crate) static mut IV_DB_STALE: ID = 0;
pub(crate) static mut IV_DB_STEPPED: ID = 0;
pub(crate) static mut IV_DB_SQL: ID = 0;
pub(crate) static mut IV_DB_STMT: ID = 0;
pub(crate) static mut IV_DB_SQL_SPENT: ID = 0;
pub(crate) static mut IV_DB_CAPTURE: ID = 0;
pub(crate) static mut IV_DB_CACHED: ID = 0;
pub(crate) static mut IV_DB_OPEN49: ID = 0;
pub(crate) static mut IV_DB_LIVE49: ID = 0;
pub(crate) static mut IV_DB_PROMOTED49: ID = 0;
pub(crate) static mut IV_DB_READ_AHEAD49: ID = 0;
pub(crate) static mut IV_DB_DONE49: ID = 0;
pub(crate) static mut IV_DB_CLOSED49: ID = 0;
pub(crate) static mut IV_DB_STEP_T0_49: ID = 0;

/// Wave 49-2b: Approximate row byte size matching Roundhouse v59 `Db.row_approx_bytes`.
#[inline]
pub(crate) unsafe fn db_row_approx_bytes49(row: VALUE) -> isize {
    let n = rarray_len(row);
    let mut bytes: isize = 64 + n * 8;
    for i in 0..n {
        let v = rarray_aref(row, i);
        if exact_str_p(v) {
            bytes += 40 + (rstring_len(v) as isize);
        }
    }
    bytes
}

/// Wave 49-2b: Bounded query-cache row capture respecting BOTH `DB_QC_CAPTURE_ROWS`
/// and `DB_QC_MAX_ENTRY_BYTES49` (Roundhouse v59 `Db::QC_MAX_ENTRY_BYTES`).
#[inline]
pub(crate) unsafe fn db_qc_append_row49(handle: VALUE, cap: &mut VALUE, cap_rows: VALUE, row: VALUE) {
    if rarray_len(cap_rows) >= DB_QC_CAPTURE_ROWS {
        db_handle_set49(handle, SYM_DB_CAPTURE, IV_DB_CAPTURE, QNIL);
        *cap = QNIL;
        return;
    }
    if DB_QC_MAX_ENTRY_BYTES49 > 0 {
        let prev_v = rb_hash_lookup2(*cap, SYM_DB_BYTES49, QNIL);
        let prev = if fixnum_p(prev_v) { fix2long(prev_v) as isize } else { 0 };
        let next = prev + db_row_approx_bytes49(row);
        if next > DB_QC_MAX_ENTRY_BYTES49 {
            db_handle_set49(handle, SYM_DB_CAPTURE, IV_DB_CAPTURE, QNIL);
            *cap = QNIL;
            return;
        }
        rb_hash_aset(*cap, SYM_DB_BYTES49, long2fix(next as i64));
    }
    rb_ary_push(cap_rows, row);
}

/// Wave 49-2b: Dual-compatible Db handle check & field access supporting both
/// Hash handles (`v58`) and `Db::StmtHandle` object handles (`v59`) at C speed.
#[inline(always)]
pub(crate) unsafe fn db_handle_is_valid49(handle: VALUE) -> bool {
    exact_hash_p(handle)
        || (!nil_p(C_DB_STMT_HANDLE49)
            && !special_const_p(handle)
            && rbasic_class(handle) == C_DB_STMT_HANDLE49)
}

#[inline(always)]
pub(crate) unsafe fn db_handle_get49(handle: VALUE, sym: VALUE, iv_id: ID) -> VALUE {
    if exact_hash_p(handle) {
        rb_hash_lookup2(handle, sym, QNIL)
    } else {
        rb_attr_get(handle, iv_id)
    }
}

#[inline(always)]
pub(crate) unsafe fn db_handle_set49(handle: VALUE, sym: VALUE, iv_id: ID, val: VALUE) {
    if exact_hash_p(handle) {
        rb_hash_aset(handle, sym, val);
    } else {
        rb_ivar_set(handle, iv_id, val);
    }
}

unsafe extern "C" fn db_call_stmt_step_cb(stmt: VALUE) -> VALUE {
    rb_funcallv(stmt, ID_STMT_STEP, 0, ptr::null())
}

#[inline]
pub(crate) fn is_plain_select_sql(b: &[u8]) -> bool {
    let n = b.len();
    let mut i = 0usize;
    // Skip leading ASCII whitespace and /*...*/ block comments (e.g. /*rh:...*/)
    loop {
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if i + 1 < n && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= n {
                return false;
            }
            i += 2;
            continue;
        }
        break;
    }
    let rem = &b[i..];
    if rem.len() >= 7
        && (rem[0] | 0x20) == b's'
        && (rem[1] | 0x20) == b'e'
        && (rem[2] | 0x20) == b'l'
        && (rem[3] | 0x20) == b'e'
        && (rem[4] | 0x20) == b'c'
        && (rem[5] | 0x20) == b't'
        && matches!(rem[6], b' ' | b'\t' | b'\n' | b'\r')
    {
        return true;
    }
    // Wave 50 (P5): Allow read-only CTE queries (`WITH ... SELECT`) provided no DML keyword appears
    // outside single-quoted literals.
    if rem.len() >= 5
        && (rem[0] | 0x20) == b'w'
        && (rem[1] | 0x20) == b'i'
        && (rem[2] | 0x20) == b't'
        && (rem[3] | 0x20) == b'h'
        && matches!(rem[4], b' ' | b'\t' | b'\n' | b'\r')
    {
        let mut j = 5usize;
        let rn = rem.len();
        let is_w = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        while j < rn {
            let c = rem[j];
            if c == b'\'' || c == b'"' {
                j += 1;
                while j < rn {
                    if rem[j] == c {
                        j += 1;
                        if j < rn && rem[j] == c {
                            j += 1;
                            continue;
                        }
                        break;
                    }
                    j += 1;
                }
                continue;
            }
            if is_w(c) && (j == 0 || !is_w(rem[j - 1])) {
                let start = j;
                while j < rn && is_w(rem[j]) {
                    j += 1;
                }
                let tok = &rem[start..j];
                if tok.eq_ignore_ascii_case(b"insert")
                    || tok.eq_ignore_ascii_case(b"update")
                    || tok.eq_ignore_ascii_case(b"delete")
                    || tok.eq_ignore_ascii_case(b"replace")
                {
                    return false;
                }
                continue;
            }
            j += 1;
        }
        return true;
    }
    false
}

#[inline(always)]
unsafe fn call_orig_db_step(self_val: VALUE, handle: VALUE) -> VALUE {
    if !nil_p(UM_ORIG_DB_STEP) {
        call_orig_um1(UM_ORIG_DB_STEP, self_val, handle)
    } else {
        rb_funcallv(self_val, rb_intern(c"step?".as_ptr()), 1, &handle)
    }
}

pub(crate) unsafe extern "C" fn rubun_db_step_p(self_val: VALUE, handle: VALUE) -> VALUE {
    if !db_handle_is_valid49(handle) {
        return call_orig_db_step(self_val, handle);
    }
    let hit = db_handle_get49(handle, SYM_DB_REPLAY, IV_DB_REPLAY);
    if rtest(hit) {
        if exact_hash_p(hit) {
            let pos_v = db_handle_get49(handle, SYM_DB_POS, IV_DB_POS);
            let rows_v = rb_hash_lookup2(hit, SYM_DB_ROWS, QNIL);
            if fixnum_p(pos_v) && exact_ary_p(rows_v) {
                let pos = fix2long(pos_v) as isize;
                if pos >= 0 && pos < rarray_len(rows_v) {
                    db_handle_set49(handle, SYM_DB_ROW, IV_DB_ROW, rarray_aref(rows_v, pos));
                    db_handle_set49(handle, SYM_DB_POS, IV_DB_POS, long2fix((pos + 1) as i64));
                    return QTRUE;
                }
                if rtest(rb_hash_lookup2(hit, SYM_DB_EOF, QNIL)) {
                    return QFALSE;
                }
            }
        }
        return call_orig_db_step(self_val, handle);
    }

    if rtest(db_handle_get49(handle, SYM_DB_STALE, IV_DB_STALE)) {
        return call_orig_db_step(self_val, handle);
    }

    let stepped = db_handle_get49(handle, SYM_DB_STEPPED, IV_DB_STEPPED);
    if !rtest(stepped) {
        let sql_v = db_handle_get49(handle, SYM_DB_SQL, IV_DB_SQL);
        if exact_str_p(sql_v) {
            let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
            if is_plain_select_sql(sb) {
                // SELECT ... is guaranteed non-write (write_sql? is false -> note_prepared_write is a no-op)
                db_handle_set49(handle, SYM_DB_STEPPED, IV_DB_STEPPED, QTRUE);
            } else {
                return call_orig_db_step(self_val, handle);
            }
        } else {
            return call_orig_db_step(self_val, handle);
        }
    }

    let stmt = db_handle_get49(handle, SYM_DB_STMT, IV_DB_STMT);
    if nil_p(stmt) {
        return call_orig_db_step(self_val, handle);
    }

    // Wave 34: Direct C libsqlite3 step fastpath (bails cleanly to Ruby on BUSY/LOCKED/ERROR)
    if let Some(ds) = crate::fast_sqlite::direct_sqlite_stmt(stmt) {
        let spent_v = db_handle_get49(handle, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT);
        let t0_ns = if rtest(spent_v) && fixnum_p(spent_v) {
            monotonic_nanos()
        } else {
            0
        };
        let t0_f = if rtest(spent_v) && !fixnum_p(spent_v) && rb_float_type_p(spent_v) {
            monotonic_secs()
        } else {
            0.0
        };
        let rc = ds.step();
        if rc == crate::fast_sqlite::SQLITE_ROW || rc == crate::fast_sqlite::SQLITE_DONE {
            let row = if rc == crate::fast_sqlite::SQLITE_ROW {
                let ncols = ds.column_count();
                let ary = rb_ary_new_capa(ncols as c_long);
                for i in 0..ncols {
                    rb_ary_push(ary, ds.column_value_rb(i));
                }
                rb_obj_freeze(ary);
                ary
            } else {
                ds.mark_done();
                QNIL
            };
            if rtest(spent_v) {
                if fixnum_p(spent_v) {
                    let dt = monotonic_nanos().wrapping_sub(t0_ns);
                    db_handle_set49(handle, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT, long2fix(fix2long(spent_v).wrapping_add(dt)));
                } else if rb_float_type_p(spent_v) {
                    let dt = monotonic_secs() - t0_f;
                    db_handle_set49(handle, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT, rb_float_new(rfloat_value(spent_v) + dt));
                }
                if nil_p(row) && DB_HAS_FLUSH_TIMING76 {
                    rb_funcallv(self_val, ID_DB_FLUSH_TIMING, 1, &handle);
                }
            }
            db_handle_set49(handle, SYM_DB_ROW, IV_DB_ROW, row);
            let mut cap = db_handle_get49(handle, SYM_DB_CAPTURE, IV_DB_CAPTURE);
            if exact_hash_p(cap) {
                if nil_p(row) {
                    rb_hash_aset(cap, SYM_DB_EOF, QTRUE);
                } else {
                    let rows = rb_hash_lookup2(cap, SYM_DB_ROWS, QNIL);
                    if exact_ary_p(rows) {
                        db_qc_append_row49(handle, &mut cap, rows, row);
                    }
                }
            }
            return if nil_p(row) { QFALSE } else { QTRUE };
        } else {
            let _ = ds.reset_and_clear_done();
            // Fall through to Ruby stmt.step so busy_handler / SQLite3::Exception works identically
        }
    }

    let spent_v = db_handle_get49(handle, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT);
    let mut state: c_int = 0;
    let row = if rtest(spent_v) {
        if fixnum_p(spent_v) {
            let prev_ns = fix2long(spent_v);
            let t0 = monotonic_nanos();
            let r = rb_protect(db_call_stmt_step_cb, stmt, &mut state);
            let dt = monotonic_nanos().wrapping_sub(t0);
            db_handle_set49(handle, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT, long2fix(prev_ns.wrapping_add(dt)));
            if state != 0 {
                let err = rb_errinfo();
                if rb_obj_is_kind_of(err, rb_eStandardError) == QTRUE {
                    rb_set_errinfo(QNIL);
                    let av = [handle, FSTR_STEP_OP, err];
                    return rb_funcallv(self_val, ID_DB_STMT_FAILED, 3, av.as_ptr());
                }
                rb_jump_tag(state);
            }
            if nil_p(r) && DB_HAS_FLUSH_TIMING76 {
                rb_funcallv(self_val, ID_DB_FLUSH_TIMING, 1, &handle);
            }
            r
        } else if rb_float_type_p(spent_v) {
            let prev_spent = rfloat_value(spent_v);
            let t0 = monotonic_secs();
            let r = rb_protect(db_call_stmt_step_cb, stmt, &mut state);
            let dt = monotonic_secs() - t0;
            db_handle_set49(handle, SYM_DB_SQL_SPENT, IV_DB_SQL_SPENT, rb_float_new(prev_spent + dt));
            if state != 0 {
                let err = rb_errinfo();
                if rb_obj_is_kind_of(err, rb_eStandardError) == QTRUE {
                    rb_set_errinfo(QNIL);
                    let av = [handle, FSTR_STEP_OP, err];
                    return rb_funcallv(self_val, ID_DB_STMT_FAILED, 3, av.as_ptr());
                }
                rb_jump_tag(state);
            }
            if nil_p(r) && DB_HAS_FLUSH_TIMING76 {
                rb_funcallv(self_val, ID_DB_FLUSH_TIMING, 1, &handle);
            }
            r
        } else {
            return call_orig_db_step(self_val, handle);
        }
    } else {
        let r = rb_protect(db_call_stmt_step_cb, stmt, &mut state);
        if state != 0 {
            let err = rb_errinfo();
            if rb_obj_is_kind_of(err, rb_eStandardError) == QTRUE {
                rb_set_errinfo(QNIL);
                let av = [handle, FSTR_STEP_OP, err];
                return rb_funcallv(self_val, ID_DB_STMT_FAILED, 3, av.as_ptr());
            }
            rb_jump_tag(state);
        }
        r
    };

    db_handle_set49(handle, SYM_DB_ROW, IV_DB_ROW, row);
    let mut cap = db_handle_get49(handle, SYM_DB_CAPTURE, IV_DB_CAPTURE);
    if exact_hash_p(cap) {
        if nil_p(row) {
            rb_hash_aset(cap, SYM_DB_EOF, QTRUE);
        } else {
            let rows = rb_hash_lookup2(cap, SYM_DB_ROWS, QNIL);
            if exact_ary_p(rows) {
                db_qc_append_row49(handle, &mut cap, rows, row);
            }
        }
    }
    if nil_p(row) { QFALSE } else { QTRUE }
}

/* ============================================================================
 * 11b. Wave 31: Db.column_* direct row readers & Db.write_sql? zero-regex scan
 * ============================================================================ */

static mut UM_ORIG_DB_COL_VAL: VALUE = QNIL;
static mut UM_ORIG_DB_COL_INT: VALUE = QNIL;
static mut UM_ORIG_DB_COL_INT_OPT: VALUE = QNIL;
static mut UM_ORIG_DB_COL_BOOL: VALUE = QNIL;
static mut UM_ORIG_DB_COL_BOOL_OPT: VALUE = QNIL;
static mut UM_ORIG_DB_COL_TEXT: VALUE = QNIL;
static mut UM_ORIG_DB_COL_TEXT_OPT: VALUE = QNIL;
static mut UM_ORIG_DB_WRITE_SQL_P: VALUE = QNIL;

#[inline(always)]
unsafe fn db_row_cell(handle: VALUE, idx_v: VALUE) -> Option<VALUE> {
    if db_handle_is_valid49(handle) && fixnum_p(idx_v) {
        let row = db_handle_get49(handle, SYM_DB_ROW, IV_DB_ROW);
        if exact_ary_p(row) {
            let i = fix2long(idx_v) as isize;
            if i >= 0 && i < rarray_len(row) {
                return Some(rarray_aref(row, i));
            }
        }
    }
    None
}

unsafe extern "C" fn rubun_db_column_value(self_val: VALUE, handle: VALUE, idx_v: VALUE) -> VALUE {
    if let Some(v) = db_row_cell(handle, idx_v) {
        if !exact_str_p(v) || string_encoding_index(v) != rb_ascii8bit_encindex() {
            return v;
        }
    }
    call_orig_um2(UM_ORIG_DB_COL_VAL, self_val, handle, idx_v)
}

unsafe extern "C" fn rubun_db_column_int(self_val: VALUE, handle: VALUE, idx_v: VALUE) -> VALUE {
    if let Some(v) = db_row_cell(handle, idx_v) {
        if fixnum_p(v) {
            return v;
        }
        if nil_p(v) {
            return long2fix(0);
        }
    }
    call_orig_um2(UM_ORIG_DB_COL_INT, self_val, handle, idx_v)
}

unsafe extern "C" fn rubun_db_column_int_opt(self_val: VALUE, handle: VALUE, idx_v: VALUE) -> VALUE {
    if let Some(v) = db_row_cell(handle, idx_v) {
        if nil_p(v) || fixnum_p(v) {
            return v;
        }
    }
    call_orig_um2(UM_ORIG_DB_COL_INT_OPT, self_val, handle, idx_v)
}

unsafe extern "C" fn rubun_db_column_bool(self_val: VALUE, handle: VALUE, idx_v: VALUE) -> VALUE {
    if let Some(v) = db_row_cell(handle, idx_v) {
        if fixnum_p(v) {
            return if fix2long(v) != 0 { QTRUE } else { QFALSE };
        }
        if nil_p(v) {
            return QFALSE;
        }
    }
    call_orig_um2(UM_ORIG_DB_COL_BOOL, self_val, handle, idx_v)
}

unsafe extern "C" fn rubun_db_column_bool_opt(self_val: VALUE, handle: VALUE, idx_v: VALUE) -> VALUE {
    if let Some(v) = db_row_cell(handle, idx_v) {
        if nil_p(v) {
            return QNIL;
        }
        if fixnum_p(v) {
            return if fix2long(v) != 0 { QTRUE } else { QFALSE };
        }
    }
    call_orig_um2(UM_ORIG_DB_COL_BOOL_OPT, self_val, handle, idx_v)
}

unsafe extern "C" fn rubun_db_column_text(self_val: VALUE, handle: VALUE, idx_v: VALUE) -> VALUE {
    if let Some(v) = db_row_cell(handle, idx_v) {
        if nil_p(v) {
            return FSTR_EMPTY;
        }
        if exact_str_p(v) && string_encoding_index(v) != rb_ascii8bit_encindex() {
            return v;
        }
    }
    call_orig_um2(UM_ORIG_DB_COL_TEXT, self_val, handle, idx_v)
}

unsafe extern "C" fn rubun_db_column_text_opt(self_val: VALUE, handle: VALUE, idx_v: VALUE) -> VALUE {
    if let Some(v) = db_row_cell(handle, idx_v) {
        if nil_p(v) {
            return QNIL;
        }
        if exact_str_p(v) && string_encoding_index(v) != rb_ascii8bit_encindex() {
            return v;
        }
    }
    call_orig_um2(UM_ORIG_DB_COL_TEXT_OPT, self_val, handle, idx_v)
}

/// Zero-regex classification of SQL leading verb (after whitespace, `--` and `/*...*/` trivia).
/// Returns `Some(true)` for DML/DDL write verbs, `Some(false)` for read/other non-WITH verbs,
/// and `None` to fall back to Ruby (e.g. CTE `WITH ...` or non-ASCII edge case).
#[inline]
fn classify_write_sql_bytes(b: &[u8]) -> Option<bool> {
    let n = b.len();
    let mut i = 0usize;
    loop {
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            i += 1;
        }
        if i + 1 < n && b[i] == b'-' && b[i + 1] == b'-' {
            i += 2;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            if i < n {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && b[i] == b'/' && b[i + 1] == b'*' {
            let mut j = i + 2;
            let mut closed = false;
            while j + 1 < n {
                if b[j] == b'*' && b[j + 1] == b'/' {
                    i = j + 2;
                    closed = true;
                    break;
                }
                j += 1;
            }
            if closed {
                continue;
            }
        }
        break;
    }
    if i >= n {
        return Some(false);
    }
    if b[i] >= 0x80 {
        return None;
    }
    let start = i;
    while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
        i += 1;
    }
    if i < n && b[i] >= 0x80 {
        return None;
    }
    let wlen = i - start;
    if wlen == 0 || wlen > 8 {
        return Some(false);
    }
    let mut up = [0u8; 8];
    for k in 0..wlen {
        up[k] = b[start + k].to_ascii_uppercase();
    }
    match &up[..wlen] {
        b"WITH" => None,
        b"INSERT" | b"UPDATE" | b"DELETE" | b"REPLACE" | b"CREATE" | b"DROP" | b"ALTER" | b"ROLLBACK" => {
            Some(true)
        }
        _ => Some(false),
    }
}

unsafe extern "C" fn rubun_db_write_sql_p(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if exact_str_p(sql_v) {
        let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
        if let Some(is_write) = classify_write_sql_bytes(sb) {
            return if is_write { QTRUE } else { QFALSE };
        }
    }
    call_orig_um1(UM_ORIG_DB_WRITE_SQL_P, self_val, sql_v)
}

/* ============================================================================
 * 12. Wave 31: ActiveSupport.parse_db_time & ActiveSupport.present_in_zone
 *     Zero-regex ASCII timestamp parser + direct rb_time_timespec_new
 * ============================================================================ */

static mut UM_ORIG_AS_PARSE_DB_TIME: VALUE = QNIL;
static mut UM_ORIG_AS_PRESENT_IN_ZONE: VALUE = QNIL;
pub(crate) static mut C_AS_TZDATA: VALUE = QNIL;
pub(crate) static mut A_AS_DEFAULT_ZONE: VALUE = QNIL;
pub(crate) static mut M_AS_RH_TIME_ZONES: VALUE = QNIL;
static mut M_AS_MOD30: VALUE = QNIL;
static mut IV_RH_UTC_ALIAS_TZ_COUNT63: ID = 0;
static mut ID_WM_AREF30: ID = 0;
static mut ID_WM_ASET30: ID = 0;
pub(crate) static mut ID_TH_RH_TIME_ZONE: ID = 0;
pub(crate) static mut IV_RH_ZONE: ID = 0;
pub(crate) static mut IV_RH_TIME_ZONE_NAME: ID = 0;
pub(crate) static mut AS_TAG_TIME_ZONE_NAME: bool = false;
pub(crate) static mut IV_TZ_NAME: ID = 0;

/// Wave 49-1b + Wave 63: Attach zone metadata using `ActiveSupport::RH_TIME_ZONES` WeakMap when
/// present (v58+/v59+: ZERO `FL_EXIVAR` and ZERO WeakMap storage on canonical `"UTC"`!),
/// maintaining `@__rh_utc_alias_tz_count` on `ActiveSupport` whenever a non-`"UTC"` UTC-alias
/// zone is stored in `RH_TIME_ZONES`, falling back to legacy `@__rh_zone` ivar only on older
/// runtimes without `RH_TIME_ZONES`.
#[inline]
pub(crate) unsafe fn rh_tag_time_zone(res: VALUE, zone: VALUE, name_v: VALUE) {
    if !nil_p(M_AS_RH_TIME_ZONES) {
        if exact_str_p(name_v) {
            let nb = std::slice::from_raw_parts(rstring_ptr(name_v), rstring_len(name_v) as usize);
            if nb == b"UTC" {
                return;
            }
            if is_utc_zone_name_bytes(nb) && !nil_p(M_AS_MOD30) && IV_RH_UTC_ALIAS_TZ_COUNT63 != 0 {
                let cur = rb_attr_get(M_AS_MOD30, IV_RH_UTC_ALIAS_TZ_COUNT63);
                let next = if fixnum_p(cur) { fix2long(cur) + 1 } else { 1 };
                rb_ivar_set(M_AS_MOD30, IV_RH_UTC_ALIAS_TZ_COUNT63, long2fix(next));
            }
        }
        let av = [res, zone];
        let _ = rb_funcallv(M_AS_RH_TIME_ZONES, ID_WM_ASET30, 2, av.as_ptr());
        return;
    }
    rb_ivar_set(res, IV_RH_ZONE, zone);
    if AS_TAG_TIME_ZONE_NAME && !nil_p(name_v) {
        rb_ivar_set(res, IV_RH_TIME_ZONE_NAME, name_v);
    }
}

#[inline]
pub(crate) unsafe fn rh_weakmap_get_zone(t: VALUE) -> VALUE {
    if nil_p(M_AS_RH_TIME_ZONES) {
        return QNIL;
    }
    rb_funcallv(M_AS_RH_TIME_ZONES, ID_WM_AREF30, 1, &t)
}
static mut IV_TZ_TRANSITIONS: ID = 0;
static mut IV_TZ_OFFSETS: ID = 0;
static mut IV_TZ_INITIAL_OFFSET: ID = 0;
static mut IV_TZ_RULE: ID = 0;

#[inline]
fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

#[inline]
pub(crate) fn days_in_month_greg(y: i64, mo: u32) -> u32 {
    match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(y) { 29 } else { 28 },
        _ => 0,
    }
}

#[inline]
pub(crate) fn days_from_civil(y: i64, mo: u32, d: u32) -> i64 {
    let y = y - if mo <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u32;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

#[inline]
fn parse_2d(b: &[u8], i: usize) -> Option<u32> {
    let d0 = b[i].wrapping_sub(b'0');
    let d1 = b[i + 1].wrapping_sub(b'0');
    if d0 <= 9 && d1 <= 9 {
        Some((d0 as u32) * 10 + (d1 as u32))
    } else {
        None
    }
}

#[inline]
fn parse_4d(b: &[u8], i: usize) -> Option<i64> {
    let hi = parse_2d(b, i)? as i64;
    let lo = parse_2d(b, i + 2)? as i64;
    Some(hi * 100 + lo)
}

/// Parses bare storage-form timestamp `YYYY-MM-DD[ T]HH:MM:SS(.d+)?` into `(epoch_sec, nsec)`.
#[inline]
fn parse_bare_db_timestamp(b: &[u8]) -> Option<(i64, i64)> {
    let n = b.len();
    if n < 19 || n > 36 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b' ' && b[10] != b'T') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y = parse_4d(b, 0)?;
    let mo = parse_2d(b, 5)?;
    let d = parse_2d(b, 8)?;
    let h = parse_2d(b, 11)?;
    let mi = parse_2d(b, 14)?;
    let s = parse_2d(b, 17)?;
    if mo < 1 || mo > 12 || d < 1 || d > days_in_month_greg(y, mo) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let mut usec: i64 = 0;
    if n > 19 {
        if b[19] != b'.' || n == 20 {
            return None;
        }
        let mut mul: i64 = 100_000;
        for &c in &b[20..n] {
            let dig = c.wrapping_sub(b'0');
            if dig > 9 {
                return None;
            }
            if mul > 0 {
                usec += (dig as i64) * mul;
                mul /= 10;
            }
        }
    }
    let days = days_from_civil(y, mo, d);
    let epoch = days * 86400 + (h as i64) * 3600 + (mi as i64) * 60 + (s as i64);
    Some((epoch, usec * 1000))
}

#[inline]
pub(crate) fn is_utc_zone_name_bytes(b: &[u8]) -> bool {
    matches!(
        b,
        b"UTC" | b"Etc/UTC" | b"Universal" | b"Etc/Universal" | b"Zulu" | b"Etc/Zulu" | b"UCT" | b"Etc/UCT"
    )
}

/// Resolves signed UTC offset in seconds for `TimeZoneData` at `epoch` (0 for UTC).
#[inline]
pub(crate) unsafe fn resolve_tzdata_offset_sec(zone: VALUE, epoch: i64) -> Option<i64> {
    let (off, _) = resolve_tzdata_offset(zone, epoch)?;
    if off == c_int::MAX - 1 {
        Some(0)
    } else {
        Some(off as i64)
    }
}

/// Resolves `TimeZoneData` presentation offset for `epoch` and its `@name` String:
/// `Some((c_int::MAX - 1, name_v))` for UTC, `Some((offset_sec, name_v))` for fixed offset,
/// `None` to fall back to Ruby.
#[inline]
pub(crate) unsafe fn resolve_tzdata_offset(zone: VALUE, epoch: i64) -> Option<(c_int, VALUE)> {
    if special_const_p(zone) || rbasic_class(zone) != C_AS_TZDATA {
        return None;
    }
    let name_v = rb_ivar_get(zone, IV_TZ_NAME);
    if exact_str_p(name_v) {
        let nb = std::slice::from_raw_parts(rstring_ptr(name_v), rstring_len(name_v) as usize);
        if is_utc_zone_name_bytes(nb) {
            // Ruby C API: INT_MAX - 1 creates a UTC Time; INT_MAX creates local Time.
            return Some((c_int::MAX - 1, name_v));
        }
    }
    let trans = rb_ivar_get(zone, IV_TZ_TRANSITIONS);
    let offs = rb_ivar_get(zone, IV_TZ_OFFSETS);
    let init_off = rb_ivar_get(zone, IV_TZ_INITIAL_OFFSET);
    let rule = rb_ivar_get(zone, IV_TZ_RULE);
    if !exact_ary_p(trans) || !exact_ary_p(offs) || !fixnum_p(init_off) || !exact_ary_p(rule) {
        return None;
    }
    let n = rarray_len(trans) as usize;
    let rlen = rarray_len(rule) as usize;
    let off_i64 = if n == 0 {
        if rlen == 0 {
            fix2long(init_off)
        } else if rlen == 1 {
            let r0 = rarray_aref(rule, 0);
            if !fixnum_p(r0) { return None; }
            fix2long(r0)
        } else {
            return None;
        }
    } else {
        let tptr = rarray_const_ptr(trans);
        let t0 = *tptr;
        if !fixnum_p(t0) { return None; }
        if epoch < fix2long(t0) {
            fix2long(init_off)
        } else {
            let tlast = *tptr.add(n - 1);
            if !fixnum_p(tlast) { return None; }
            if epoch >= fix2long(tlast) {
                if rlen == 0 {
                    let olast = rarray_aref(offs, (n - 1) as isize);
                    if !fixnum_p(olast) { return None; }
                    fix2long(olast)
                } else if rlen == 1 {
                    let r0 = rarray_aref(rule, 0);
                    if !fixnum_p(r0) { return None; }
                    fix2long(r0)
                } else {
                    return None;
                }
            } else {
                let mut lo: usize = 0;
                let mut hi: usize = n - 1;
                while lo < hi {
                    let mid = (lo + hi + 1) / 2;
                    let tv = *tptr.add(mid);
                    if !fixnum_p(tv) { return None; }
                    if fix2long(tv) <= epoch {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                let ov = rarray_aref(offs, lo as isize);
                if !fixnum_p(ov) { return None; }
                fix2long(ov)
            }
        }
    };
    if off_i64 <= -86400 || off_i64 >= 86400 {
        return None;
    }
    Some((off_i64 as c_int, name_v))
}

#[inline]
pub(crate) unsafe fn parse_db_time_bytes_fast(b: &[u8]) -> Option<VALUE> {
    if b.is_empty() {
        return Some(QNIL);
    }
    let (epoch, nsec) = parse_bare_db_timestamp(b)?;
    let th_zone = rb_thread_local_aref(rb_thread_current(), ID_TH_RH_TIME_ZONE);
    let zone = if !nil_p(th_zone) {
        th_zone
    } else if exact_ary_p(A_AS_DEFAULT_ZONE) && rarray_len(A_AS_DEFAULT_ZONE) > 0 {
        rarray_aref(A_AS_DEFAULT_ZONE, 0)
    } else {
        QNIL
    };
    let (off, name_v) = resolve_tzdata_offset(zone, epoch)?;
    let ts = libc::timespec {
        tv_sec: epoch as libc::time_t,
        tv_nsec: nsec as libc::c_long,
    };
    let res = rb_time_timespec_new(&ts, off);
    rh_tag_time_zone(res, zone, name_v);
    Some(res)
}

pub(crate) unsafe extern "C" fn rubun_as_parse_db_time(self_val: VALUE, str_v: VALUE) -> VALUE {
    if nil_p(str_v) {
        return QNIL;
    }
    if exact_str_p(str_v) {
        let len = rstring_len(str_v) as usize;
        if len == 0 {
            return QNIL;
        }
        let b = std::slice::from_raw_parts(rstring_ptr(str_v), len);
        if let Some(res) = parse_db_time_bytes_fast(b) {
            return res;
        }
    }
    call_orig_um1(UM_ORIG_AS_PARSE_DB_TIME, self_val, str_v)
}

static mut ID_UTC_P38: ID = 0;
static mut TIME_UTC_EPOCH40: u64 = u64::MAX;
static mut TIME_UTC_OK40: bool = false;
static mut IC_TIME_UTC_P38: crate::core_rt::RubunIC = crate::core_rt::RubunIC::new();

#[inline(always)]
pub(crate) unsafe fn fast_time_utc_p(t: VALUE) -> bool {
    if ID_UTC_P38 == 0 {
        ID_UTC_P38 = rb_intern(c"utc?".as_ptr());
    }
    let ep = rubun_epoch_for_id(ID_UTC_P38);
    if TIME_UTC_EPOCH40 != ep {
        let sym = id2sym(ID_UTC_P38);
        let um = rb_funcallv(rb_cTime, rb_intern(c"instance_method".as_ptr()), 1, &sym);
        TIME_UTC_OK40 = rb_funcallv(um, rb_intern(c"owner".as_ptr()), 0, ptr::null()) == rb_cTime
            && nil_p(rb_funcallv(um, rb_intern(c"source_location".as_ptr()), 0, ptr::null()));
        TIME_UTC_EPOCH40 = ep;
    }
    if TIME_UTC_OK40 {
        return rubun_shim_time_utc_p_fast(t) != 0;
    }
    if rb_time_utc_offset(t) != long2fix(0) {
        return false;
    }
    rtest(crate::core_rt::rubun_ic_call0(
        ptr::addr_of_mut!(IC_TIME_UTC_P38),
        t,
        ID_UTC_P38,
    ))
}

pub(crate) unsafe extern "C" fn rubun_as_present_in_zone(self_val: VALUE, t_v: VALUE, zone_v: VALUE) -> VALUE {
    if !special_const_p(t_v) && rbasic_class(t_v) == rb_cTime {
        // Wave 49-1b: v58+/v59+ WeakMap path (ZERO FL_EXIVAR, ZERO WeakMap on canonical "UTC"!)
        if !nil_p(M_AS_RH_TIME_ZONES) {
            if !special_const_p(zone_v) && rbasic_class(zone_v) == C_AS_TZDATA {
                let name_v = rb_ivar_get(zone_v, IV_TZ_NAME);
                if exact_str_p(name_v) {
                    let nb = std::slice::from_raw_parts(rstring_ptr(name_v), rstring_len(name_v) as usize);
                    if is_utc_zone_name_bytes(nb) {
                        let res = if fast_time_utc_p(t_v) {
                            if obj_frozen(t_v) { rb_obj_dup(t_v) } else { t_v }
                        } else {
                            let mut sec: i64 = 0;
                            let mut nsec: i64 = 0;
                            rubun_shim_time_timespec(t_v, &mut sec, &mut nsec);
                            rubun_shim_time_utc_new(sec, nsec)
                        };
                        if nb != b"UTC" {
                            rh_tag_time_zone(res, zone_v, name_v);
                        }
                        return res;
                    }
                }
                let mut sec: i64 = 0;
                let mut nsec: i64 = 0;
                rubun_shim_time_timespec(t_v, &mut sec, &mut nsec);
                if let Some((off, name_v)) = resolve_tzdata_offset(zone_v, sec) {
                    let existing = rh_weakmap_get_zone(t_v);
                    if existing == zone_v && rb_time_utc_offset(t_v) == long2fix(off as i64) {
                        return if obj_frozen(t_v) { rb_obj_dup(t_v) } else { t_v };
                    }
                    let ts = libc::timespec {
                        tv_sec: sec as libc::time_t,
                        tv_nsec: nsec as libc::c_long,
                    };
                    let res = rb_time_timespec_new(&ts, off);
                    rh_tag_time_zone(res, zone_v, name_v);
                    return res;
                }
            }
            return call_orig_um2(UM_ORIG_AS_PRESENT_IN_ZONE, self_val, t_v, zone_v);
        }

        // Legacy pre-v58 path (uses @__rh_zone ivar)
        if !special_const_p(zone_v) && rbasic_class(zone_v) == C_AS_TZDATA {
            let name_v = rb_ivar_get(zone_v, IV_TZ_NAME);
            if exact_str_p(name_v) {
                let nb = std::slice::from_raw_parts(rstring_ptr(name_v), rstring_len(name_v) as usize);
                if is_utc_zone_name_bytes(nb) {
                    if rtest(rb_ivar_defined(t_v, IV_RH_ZONE))
                        && rb_ivar_get(t_v, IV_RH_ZONE) == zone_v
                    {
                        let name_ok = if !AS_TAG_TIME_ZONE_NAME {
                            true
                        } else if rtest(rb_ivar_defined(t_v, IV_RH_TIME_ZONE_NAME)) {
                            let tn = rb_ivar_get(t_v, IV_RH_TIME_ZONE_NAME);
                            tn == name_v
                                || (exact_str_p(tn)
                                    && rstring_len(tn) == rstring_len(name_v)
                                    && libc::memcmp(
                                        rstring_ptr(tn) as *const c_void,
                                        rstring_ptr(name_v) as *const c_void,
                                        nb.len(),
                                    ) == 0)
                        } else {
                            false
                        };
                        if name_ok && fast_time_utc_p(t_v) {
                            return t_v;
                        }
                    }
                    let mut sec: i64 = 0;
                    let mut nsec: i64 = 0;
                    rubun_shim_time_timespec(t_v, &mut sec, &mut nsec);
                    let res = rubun_shim_time_utc_new(sec, nsec);
                    rb_ivar_set(res, IV_RH_ZONE, zone_v);
                    if AS_TAG_TIME_ZONE_NAME {
                        rb_ivar_set(res, IV_RH_TIME_ZONE_NAME, name_v);
                    }
                    return res;
                }
            }
        }
        let mut sec: i64 = 0;
        let mut nsec: i64 = 0;
        rubun_shim_time_timespec(t_v, &mut sec, &mut nsec);
        if let Some((off, name_v)) = resolve_tzdata_offset(zone_v, sec) {
            let ts = libc::timespec {
                tv_sec: sec as libc::time_t,
                tv_nsec: nsec as libc::c_long,
            };
            let res = rb_time_timespec_new(&ts, off);
            rb_ivar_set(res, IV_RH_ZONE, zone_v);
            if AS_TAG_TIME_ZONE_NAME && !nil_p(name_v) {
                rb_ivar_set(res, IV_RH_TIME_ZONE_NAME, name_v);
            }
            return res;
        }
    }
    call_orig_um2(UM_ORIG_AS_PRESENT_IN_ZONE, self_val, t_v, zone_v)
}

/* ============================================================================
 * 13. Wave 31: ActiveSupportNotificationsSqlName#_rh_normalize_notification_sql
 *     Zero-regex single-pass Rust byte scanner
 * ============================================================================ */

static mut UM_ORIG_RH_NORM_SQL: VALUE = QNIL;
static mut ID_TH_WILDCARD_COLS: ID = 0;
static mut ID_TH_WILDCARD_TBL: ID = 0;
static mut C_AR_BASE_SN: VALUE = QNIL;
static mut ID_CRUBY_MODELS_FOR_TBL: ID = 0;
static mut ID_IGNORED_COLUMNS: ID = 0;

struct IgnoredTblCache {
    epoch: u64,
    map: std::collections::HashMap<String, bool>,
}
static mut IGNORED_TBL_CACHE: Option<IgnoredTblCache> = None;

#[inline]
fn is_sql_ident_start(b: u8) -> bool {
    (b >= b'a' && b <= b'z') || b == b'_'
}

#[inline]
fn is_sql_ident_char(b: u8) -> bool {
    (b >= b'a' && b <= b'z') || (b >= b'0' && b <= b'9') || b == b'_'
}

#[inline]
fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

unsafe fn table_has_ignored_columns(tbl: &str) -> bool {
    if nil_p(C_AR_BASE_SN) || ID_CRUBY_MODELS_FOR_TBL == 0 {
        return false;
    }
    let ep = rubun_const_epoch;
    let cache = IGNORED_TBL_CACHE.get_or_insert_with(|| IgnoredTblCache {
        epoch: ep,
        map: std::collections::HashMap::with_capacity(64),
    });
    if cache.epoch != ep {
        cache.map.clear();
        cache.epoch = ep;
    }
    if let Some(&v) = cache.map.get(tbl) {
        return v;
    }
    let tv = rb_utf8_str_new(tbl.as_ptr() as *const c_char, tbl.len() as c_long);
    let models = rb_funcallv(C_AR_BASE_SN, ID_CRUBY_MODELS_FOR_TBL, 1, &tv);
    let mut has_ign = false;
    if exact_ary_p(models) {
        let n = rarray_len(models);
        for i in 0..n {
            let m = rarray_aref(models, i);
            if rb_respond_to(m, ID_IGNORED_COLUMNS) != 0 {
                let ic = rb_funcallv(m, ID_IGNORED_COLUMNS, 0, ptr::null());
                if exact_ary_p(ic) && rarray_len(ic) > 0 {
                    has_ign = true;
                    break;
                }
            }
        }
    }
    if cache.map.len() < 256 {
        cache.map.insert(tbl.to_string(), has_ign);
    }
    has_ign
}

/// Scans `tail` (portion after `" WHERE "`) and normalizes:
///   1) `"[a-z_][a-z0-9_]*"."[a-z_][a-z0-9_]*"\s+IN\s*\(\s*-?\d+(?:\s*,\s*-?\d+)*\s*\)`
///   2) `"[a-z_][a-z0-9_]*"."[a-z_][a-z0-9_]*"\s*=\s*-?\d+(?=\s|\)|;|\z)`
/// Returns `true` if any substitution was written to `out`.
fn normalize_where_tail(tail: &[u8], out: &mut Vec<u8>) -> bool {
    let n = tail.len();
    let mut changed = false;
    let mut copied = 0usize;
    let mut i = 0usize;
    while i < n {
        if tail[i] != b'"' {
            i += 1;
            continue;
        }
        // Try matching `"[a-z_][a-z0-9_]*"."[a-z_][a-z0-9_]*"`
        let start_q = i;
        let mut p = i + 1;
        if p >= n || !is_sql_ident_start(tail[p]) {
            i += 1;
            continue;
        }
        p += 1;
        while p < n && is_sql_ident_char(tail[p]) {
            p += 1;
        }
        if p + 3 >= n || tail[p] != b'"' || tail[p + 1] != b'.' || tail[p + 2] != b'"' {
            i += 1;
            continue;
        }
        p += 3;
        if p >= n || !is_sql_ident_start(tail[p]) {
            i += 1;
            continue;
        }
        p += 1;
        while p < n && is_sql_ident_char(tail[p]) {
            p += 1;
        }
        if p >= n || tail[p] != b'"' {
            i += 1;
            continue;
        }
        p += 1; // right after closing `"` of column name
        let ws_start = p;
        while p < n && is_ascii_ws(tail[p]) {
            p += 1;
        }
        let had_ws = p > ws_start;

        // Case 1: `\s+IN\s*\(\s*-?\d+(?:\s*,\s*-?\d+)*\s*\)` (case-insensitive IN)
        if had_ws
            && p + 2 < n
            && (tail[p] | 0x20) == b'i'
            && (tail[p + 1] | 0x20) == b'n'
        {
            let mut q = p + 2;
            while q < n && is_ascii_ws(tail[q]) {
                q += 1;
            }
            if q < n && tail[q] == b'(' {
                let open_end = q + 1;
                let mut r = open_end;
                while r < n && is_ascii_ws(tail[r]) {
                    r += 1;
                }
                let mut count = 0usize;
                let mut ok = false;
                loop {
                    if r < n && tail[r] == b'-' {
                        r += 1;
                    }
                    let d0 = r;
                    while r < n && tail[r].is_ascii_digit() {
                        r += 1;
                    }
                    if r == d0 {
                        break;
                    }
                    count += 1;
                    while r < n && is_ascii_ws(tail[r]) {
                        r += 1;
                    }
                    if r < n && tail[r] == b',' {
                        r += 1;
                        while r < n && is_ascii_ws(tail[r]) {
                            r += 1;
                        }
                        continue;
                    }
                    if r < n && tail[r] == b')' {
                        ok = true;
                    }
                    break;
                }
                if ok && count > 0 {
                    out.extend_from_slice(&tail[copied..open_end]);
                    for k in 0..count {
                        if k > 0 {
                            out.extend_from_slice(b", ");
                        }
                        out.push(b'?');
                    }
                    out.push(b')');
                    copied = r + 1;
                    i = r + 1;
                    changed = true;
                    continue;
                }
            }
        }

        // Case 2: `\s*=\s*-?\d+(?=\s|\)|;|\z)`
        if p < n && tail[p] == b'=' {
            let mut q = p + 1;
            while q < n && is_ascii_ws(tail[q]) {
                q += 1;
            }
            let num_start = q;
            if q < n && tail[q] == b'-' {
                q += 1;
            }
            let d0 = q;
            while q < n && tail[q].is_ascii_digit() {
                q += 1;
            }
            if q > d0 && (q == n || is_ascii_ws(tail[q]) || tail[q] == b')' || tail[q] == b';') {
                out.extend_from_slice(&tail[copied..num_start]);
                out.push(b'?');
                copied = q;
                i = q;
                changed = true;
                continue;
            }
        }

        i = start_q + 1;
    }
    if changed && copied < n {
        out.extend_from_slice(&tail[copied..n]);
    }
    changed
}

unsafe extern "C" fn rubun_rh_normalize_notification_sql(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if !exact_str_p(sql_v) {
        return sql_v;
    }
    let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
    let th = rb_thread_current();
    let w_cols = rb_thread_local_aref(th, ID_TH_WILDCARD_COLS);
    let w_tbl = rb_thread_local_aref(th, ID_TH_WILDCARD_TBL);

    let mut owned: Vec<u8> = Vec::new();
    let mut rewritten = false;

    // 1. Thread-local wildcard prefix collapse
    if rtest(w_cols) && rtest(w_tbl) {
        if !exact_str_p(w_cols) || !exact_str_p(w_tbl) {
            return call_orig_um1(UM_ORIG_RH_NORM_SQL, self_val, sql_v);
        }
        let cb = std::slice::from_raw_parts(rstring_ptr(w_cols), rstring_len(w_cols) as usize);
        let tb = std::slice::from_raw_parts(rstring_ptr(w_tbl), rstring_len(w_tbl) as usize);
        let plen = 7 + cb.len() + 6; // "SELECT " + cols + " FROM "
        if sb.len() >= plen
            && sb.starts_with(b"SELECT ")
            && &sb[7..7 + cb.len()] == cb
            && &sb[7 + cb.len()..plen] == b" FROM "
        {
            let rest = &sb[plen..];
            owned.reserve(sb.len() + 16);
            owned.extend_from_slice(b"SELECT \"");
            owned.extend_from_slice(tb);
            owned.extend_from_slice(b"\".* FROM ");
            if rest.starts_with(tb)
                && (rest.len() == tb.len() || is_ascii_ws(rest[tb.len()]))
            {
                owned.push(b'"');
                owned.extend_from_slice(tb);
                owned.push(b'"');
                owned.extend_from_slice(&rest[tb.len()..]);
            } else {
                owned.extend_from_slice(rest);
            }
            rewritten = true;
        }
    }

    // 2. Adapter-emitted `SELECT "t"."id" AS id, .*? FROM "?t"?(\s|\z)` collapse
    if !rewritten && sb.starts_with(b"SELECT \"") {
        let mut p = 8usize;
        if p < sb.len() && is_sql_ident_start(sb[p]) {
            p += 1;
            while p < sb.len() && is_sql_ident_char(sb[p]) {
                p += 1;
            }
            let tbl_b = &sb[8..p];
            if sb[p..].starts_with(b"\".\"id\" AS id, ") {
                let scan_from = p + 14;
                // Find first " FROM " without crossing a newline (`.` in Ruby regex excludes `\n`)
                let mut fpos: Option<usize> = None;
                let mut k = scan_from;
                while k + 6 <= sb.len() {
                    if sb[k] == b'\n' {
                        break;
                    }
                    if &sb[k..k + 6] == b" FROM " {
                        let after_f = &sb[k + 6..];
                        let mut a = 0usize;
                        if a < after_f.len() && after_f[a] == b'"' {
                            a += 1;
                        }
                        if after_f[a..].starts_with(tbl_b) {
                            a += tbl_b.len();
                            if a < after_f.len() && after_f[a] == b'"' {
                                a += 1;
                            }
                            if a == after_f.len() || is_ascii_ws(after_f[a]) {
                                fpos = Some(k + 6 + a);
                                break;
                            }
                        }
                    }
                    k += 1;
                }
                if let Some(after_idx) = fpos {
                    if let Ok(tbl_str) = std::str::from_utf8(tbl_b) {
                        if !table_has_ignored_columns(tbl_str) {
                            let after_from = &sb[after_idx..];
                            owned.reserve(sb.len() + 32);
                            owned.extend_from_slice(b"SELECT \"");
                            owned.extend_from_slice(tbl_b);
                            owned.extend_from_slice(b"\".* FROM \"");
                            owned.extend_from_slice(tbl_b);
                            owned.push(b'"');
                            // Replace `\b#{tbl}\.([a-z_][a-z0-9_]*)\b` with `"#{tbl}"."$1"`
                            let mut j = 0usize;
                            let an = after_from.len();
                            let tlen = tbl_b.len();
                            while j < an {
                                if j + tlen + 1 < an
                                    && after_from[j] == tbl_b[0]
                                    && (j == 0 || !is_word_char(after_from[j - 1]))
                                    && &after_from[j..j + tlen] == tbl_b
                                    && after_from[j + tlen] == b'.'
                                {
                                    let cstart = j + tlen + 1;
                                    if cstart < an && is_sql_ident_start(after_from[cstart]) {
                                        let mut cend = cstart + 1;
                                        while cend < an && is_sql_ident_char(after_from[cend]) {
                                            cend += 1;
                                        }
                                        if cend == an || !is_word_char(after_from[cend]) {
                                            owned.push(b'"');
                                            owned.extend_from_slice(tbl_b);
                                            owned.extend_from_slice(b"\".\"");
                                            owned.extend_from_slice(&after_from[cstart..cend]);
                                            owned.push(b'"');
                                            j = cend;
                                            continue;
                                        }
                                    }
                                }
                                owned.push(after_from[j]);
                                j += 1;
                            }
                            rewritten = true;
                        }
                    }
                }
            }
        }
    }

    // 3. `SELECT COUNT(*) AS n FROM "?([a-z_][a-z0-9_]*)"?(\s|\z)`
    {
        let cur: &[u8] = if rewritten { &owned } else { sb };
        if cur.starts_with(b"SELECT COUNT(*) AS n FROM ") {
            let rest = &cur[26..];
            let mut a = 0usize;
            if a < rest.len() && rest[a] == b'"' {
                a += 1;
            }
            let t0 = a;
            if a < rest.len() && is_sql_ident_start(rest[a]) {
                a += 1;
                while a < rest.len() && is_sql_ident_char(rest[a]) {
                    a += 1;
                }
                let t1 = a;
                if a < rest.len() && rest[a] == b'"' {
                    a += 1;
                }
                if a == rest.len() || is_ascii_ws(rest[a]) {
                    let mut next = Vec::with_capacity(cur.len() + 4);
                    next.extend_from_slice(b"SELECT COUNT(*) FROM \"");
                    next.extend_from_slice(&rest[t0..t1]);
                    next.push(b'"');
                    next.extend_from_slice(&rest[a..]);
                    owned = next;
                    rewritten = true;
                }
            }
        }
    }

    // 4. ` WHERE ` predicate literal normalization
    let cur: &[u8] = if rewritten { &owned } else { sb };
    if let Some(wpos) = find_bytes(cur, b" WHERE ") {
        let tail = &cur[wpos + 7..];
        let mut norm_tail = Vec::with_capacity(tail.len());
        if normalize_where_tail(tail, &mut norm_tail) {
            let mut final_buf = Vec::with_capacity(wpos + 7 + norm_tail.len());
            final_buf.extend_from_slice(&cur[..wpos + 7]);
            final_buf.extend_from_slice(&norm_tail);
            return rb_utf8_str_new(final_buf.as_ptr() as *const c_char, final_buf.len() as c_long);
        }
    }

    if rewritten {
        rb_utf8_str_new(owned.as_ptr() as *const c_char, owned.len() as c_long)
    } else {
        sql_v
    }
}

/* ============================================================================
 * 14. Wave 31: ActiveRecord::Relation.lift_binds single-pass byte scanner
 * ============================================================================ */

static mut UM_ORIG_REL_LIFT_BINDS: VALUE = QNIL;
pub(crate) static mut LIFT_BINDS_ORIG_IS_RELATION_RB30: bool = false;
static mut FSTR_BIND_I: VALUE = QNIL;
static mut FSTR_BIND_S: VALUE = QNIL;

/// Matches `ActiveRecord::Relation.bind_kind(text)`:
///   - `b's'` for plain single-quoted SQL string literal (with doubled `''` only)
///   - `b'i'` for optional `'-'` + 1..=18 ASCII digits
///   - `0` for anything left inline (NULL, floats, X'...' blobs, malformed)
#[inline]
fn classify_bind_literal(text: &[u8]) -> u8 {
    let n = text.len();
    if n == 0 {
        return 0;
    }
    if text[0] == b'\'' {
        if n < 2 || text[n - 1] != b'\'' {
            return 0;
        }
        let inner = &text[1..n - 1];
        let mut i = 0usize;
        while i < inner.len() {
            if inner[i] == b'\'' {
                if i + 1 < inner.len() && inner[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                return 0;
            }
            i += 1;
        }
        return b's';
    }
    let digits = if text[0] == b'-' { &text[1..] } else { text };
    if digits.is_empty() || digits.len() > 18 {
        return 0;
    }
    for &c in digits {
        if !c.is_ascii_digit() {
            return 0;
        }
    }
    b'i'
}

unsafe extern "C" fn rubun_rel_lift_binds(self_val: VALUE, sql_v: VALUE) -> VALUE {
    if exact_str_p(sql_v) {
        let enc = string_encoding_index(sql_v);
        if enc == rb_utf8_encindex() || enc == rb_usascii_encindex() {
            let sb = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
            if find_bytes(sb, b"--").is_none() && find_bytes(sb, b"/*").is_none() {
                let mut bound: Vec<u8> = Vec::with_capacity(sb.len());
                let mut inline: Vec<u8> = Vec::with_capacity(sb.len());
                // Store raw bytes (never Ruby VALUEs) in Rust Vec so GC cannot sweep unrooted values.
                let mut binds: Vec<(u8, Vec<u8>)> = Vec::new();
                let mut quotes: usize = 0;
                let mut pos: usize = 0;
                let mut bailed = false;

                while let Some(rel) = sb[pos..].iter().position(|&b| b == 0x01) {
                    let mark = pos + rel;
                    let prefix = &sb[pos..mark];
                    for &c in prefix {
                        if c == b'\'' {
                            quotes += 1;
                        }
                    }
                    if (quotes & 1) == 1 {
                        bailed = true;
                        break;
                    }
                    let after_open = mark + 1;
                    let Some(close_rel) = sb[after_open..].iter().position(|&b| b == 0x02) else {
                        bailed = true;
                        break;
                    };
                    let close = after_open + close_rel;
                    let text = &sb[after_open..close];
                    bound.extend_from_slice(prefix);
                    inline.extend_from_slice(prefix);

                    let kind = classify_bind_literal(text);
                    if kind == 0 {
                        bound.extend_from_slice(text);
                    } else if kind == b'i' {
                        bound.push(b'?');
                        binds.push((b'i', text.to_vec()));
                    } else {
                        bound.push(b'?');
                        let inner = &text[1..text.len() - 1];
                        let val_bytes = if inner.contains(&b'\'') {
                            let mut unesc = Vec::with_capacity(inner.len());
                            let mut k = 0usize;
                            while k < inner.len() {
                                if inner[k] == b'\'' && k + 1 < inner.len() && inner[k + 1] == b'\'' {
                                    unesc.push(b'\'');
                                    k += 2;
                                } else {
                                    unesc.push(inner[k]);
                                    k += 1;
                                }
                            }
                            unesc
                        } else {
                            inner.to_vec()
                        };
                        binds.push((b's', val_bytes));
                    }
                    inline.extend_from_slice(text);
                    pos = close + 1;
                }

                if !bailed {
                    bound.extend_from_slice(&sb[pos..]);
                    inline.extend_from_slice(&sb[pos..]);
                    let out = rb_ary_new_capa((2 + binds.len() * 2) as c_long);
                    let b_v = rb_utf8_str_new(bound.as_ptr() as *const c_char, bound.len() as c_long);
                    rb_ary_push(out, b_v);
                    let i_v = rb_utf8_str_new(inline.as_ptr() as *const c_char, inline.len() as c_long);
                    rb_ary_push(out, i_v);
                    for (k, bytes) in binds {
                        rb_ary_push(out, if k == b'i' { FSTR_BIND_I } else { FSTR_BIND_S });
                        let v = rb_utf8_str_new(bytes.as_ptr() as *const c_char, bytes.len() as c_long);
                        rb_ary_push(out, v);
                    }
                    return out;
                }
            }
        }
    }
    call_orig_um1(UM_ORIG_REL_LIFT_BINDS, self_val, sql_v)
}

/* ============================================================================
 * 15. Wave 31: Standalone ActiveRecord::Base#_attributes_snapshot (0 block yields)
 * ============================================================================ */

static mut UM_ORIG_AR_ATTRS_SNAP: VALUE = QNIL;
static mut ID_AR_ATTRIBUTES_W31: ID = 0;
static mut ID_DUP_W31: ID = 0;

unsafe extern "C" fn ar_snap_copy_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let dst = arg;
    let val = if exact_ary_p(v) {
        rb_ary_dup(v)
    } else if !special_const_p(v) && rb_obj_is_kind_of(v, rb_cArray) == QTRUE {
        rb_funcallv(v, ID_DUP_W31, 0, ptr::null())
    } else {
        v
    };
    rb_hash_aset(dst, k, val);
    0
}

unsafe extern "C" fn rubun_ar_attributes_snapshot(self_val: VALUE) -> VALUE {
    let attrs = rb_funcallv(self_val, ID_AR_ATTRIBUTES_W31, 0, ptr::null());
    if exact_hash_p(attrs) {
        let snap = rb_hash_new_capa(rhash_size(attrs) as c_long);
        rb_hash_foreach(attrs, ar_snap_copy_cb, snap);
        return snap;
    }
    call_orig_um0(UM_ORIG_AR_ATTRS_SNAP, self_val)
}

/* ============================================================================
 * Installer (safe to call both early and late; every hook is idempotent and
 * captures the target's own original UnboundMethod so fallbacks use
 * `UnboundMethod#bind_call` — safe with BOTH pre-existing prepended modules
 * and later Minitest `Object#stub` / `alias_method` calls!)
 * ============================================================================ */

pub unsafe fn install() {
    if fast_skipped("wave30") {
        return;
    }

    if nil_p(FSTR_REQUEST_METHOD) {
        FSTR_REQUEST_METHOD = pin_fstr(b"REQUEST_METHOD");
        FSTR_SERVER_PROTOCOL = pin_fstr(b"SERVER_PROTOCOL");
        FSTR_HTTP_CONNECTION = pin_fstr(b"HTTP_CONNECTION");
        FSTR_PATH_INFO = pin_fstr(b"PATH_INFO");
        FSTR_QUERY_STRING = pin_fstr(b"QUERY_STRING");
        FSTR_HTTP_COOKIE = pin_fstr(b"HTTP_COOKIE");
        FSTR_HTTP_ACCEPT = pin_fstr(b"HTTP_ACCEPT");
        FSTR_EMPTY = pin_fstr(b"");
        FSTR_SLASH = pin_fstr(b"/");
        FSTR_GET = pin_fstr(b"GET");
        FSTR_HEAD = pin_fstr(b"HEAD");
        FSTR_DELETE = pin_fstr(b"DELETE");
        FSTR_OPTIONS = pin_fstr(b"OPTIONS");
        FSTR_POST76 = pin_fstr(b"POST");
        FSTR_PATCH76 = pin_fstr(b"PATCH");
        FSTR_PUT76 = pin_fstr(b"PUT");
        FSTR_CONTENT_LENGTH76 = pin_fstr(b"CONTENT_LENGTH");
        FSTR_CONTENT_TYPE76 = pin_fstr(b"CONTENT_TYPE");
        FSTR_UNDERSCORE_JSON76 = pin_fstr(b"_json");
        FSTR_UNDERSCORE_METHOD76 = pin_fstr(b"_method");
        ID_READ76 = rb_intern(c"read".as_ptr());
        ID_TO_S76 = rb_intern(c"to_s".as_ptr());
        ID_JSON_PARSE76 = rb_intern(c"parse".as_ptr());
        ID_CGI_JSON_MUNGE76 = rb_intern(c"json_munge".as_ptr());
        FSTR_FLASH = pin_fstr(b"flash");

        SYM_NO_BODY = id2sym(rb_intern(c"no_body".as_ptr()));
        SYM_ALLOW_CHUNKED = id2sym(rb_intern(c"allow_chunked".as_ptr()));
        SYM_KEEP_ALIVE = id2sym(rb_intern(c"keep_alive".as_ptr()));
        SYM_RESPONSE_HIJACK = id2sym(rb_intern(c"response_hijack".as_ptr()));
        SYM_CONTENT_LENGTH = id2sym(rb_intern(c"content_length".as_ptr()));
        SYM_TRANSFER_ENCODING = id2sym(rb_intern(c"transfer_encoding".as_ptr()));
        SYM_HTTP_10_KEEP_ALIVE = id2sym(rb_intern(c"http_10_keep_alive".as_ptr()));

        SYM_METHOD = id2sym(rb_intern(c"method".as_ptr()));
        SYM_PATH = id2sym(rb_intern(c"path".as_ptr()));
        SYM_PARAMS = id2sym(rb_intern(c"params".as_ptr()));
        SYM_BODY_PARAMS = id2sym(rb_intern(c"body_params".as_ptr()));
        SYM_COOKIES = id2sym(rb_intern(c"cookies".as_ptr()));
        SYM_ACCEPT = id2sym(rb_intern(c"accept".as_ptr()));
        SYM_BAD_REQUEST = id2sym(rb_intern(c"bad_request".as_ptr()));
        SYM_RAW_BODY = id2sym(rb_intern(c"raw_body".as_ptr()));

        ID_WRITE = rb_intern(c"write".as_ptr());
        ID_TO_I = rb_intern(c"to_i".as_ptr());
        IV_PUMA_QUEUE_REQUESTS = rb_intern(c"@queue_requests".as_ptr());
        IV_PUMA_DATE_HEADER = rb_intern(c"@date_header".as_ptr());
        IV_DATA = rb_intern(c"@data".as_ptr());
        IV_NOTICE = rb_intern(c"@notice".as_ptr());
        IV_ALERT = rb_intern(c"@alert".as_ptr());
        IV_OTHERS = rb_intern(c"@others".as_ptr());
        IV_RAILS_ENV_NAME = rb_intern(c"@env_name".as_ptr());
        IV_MS_SHARDS = rb_intern(c"@shards".as_ptr());
        IV_MS_MUTEXES = rb_intern(c"@mutexes".as_ptr());

        // Wave 31 pinned symbols & IDs
        FSTR_STEP_OP = pin_fstr(b"step");
        SYM_DB_REPLAY = id2sym(rb_intern(c"replay".as_ptr()));
        SYM_DB_POS = id2sym(rb_intern(c"pos".as_ptr()));
        SYM_DB_ROWS = id2sym(rb_intern(c"rows".as_ptr()));
        SYM_DB_ROW = id2sym(rb_intern(c"row".as_ptr()));
        SYM_DB_EOF = id2sym(rb_intern(c"eof".as_ptr()));
        SYM_DB_STALE = id2sym(rb_intern(c"stale".as_ptr()));
        SYM_DB_STEPPED = id2sym(rb_intern(c"stepped".as_ptr()));
        SYM_DB_SQL = id2sym(rb_intern(c"sql".as_ptr()));
        SYM_DB_STMT = id2sym(rb_intern(c"stmt".as_ptr()));
        SYM_DB_SQL_SPENT = id2sym(rb_intern(c"sql_spent".as_ptr()));
        SYM_DB_CAPTURE = id2sym(rb_intern(c"capture".as_ptr()));
        SYM_DB_BYTES49 = id2sym(rb_intern(c"bytes".as_ptr()));
        IV_DB_REPLAY = rb_intern(c"@replay".as_ptr());
        IV_DB_POS = rb_intern(c"@pos".as_ptr());
        IV_DB_ROW = rb_intern(c"@row".as_ptr());
        IV_DB_STALE = rb_intern(c"@stale".as_ptr());
        IV_DB_STEPPED = rb_intern(c"@stepped".as_ptr());
        IV_DB_SQL = rb_intern(c"@sql".as_ptr());
        IV_DB_STMT = rb_intern(c"@stmt".as_ptr());
        IV_DB_SQL_SPENT = rb_intern(c"@sql_spent".as_ptr());
        IV_DB_CAPTURE = rb_intern(c"@capture".as_ptr());
        IV_DB_CACHED = rb_intern(c"@cached".as_ptr());
        IV_DB_OPEN49 = rb_intern(c"@open".as_ptr());
        IV_DB_LIVE49 = rb_intern(c"@live".as_ptr());
        IV_DB_PROMOTED49 = rb_intern(c"@promoted".as_ptr());
        IV_DB_READ_AHEAD49 = rb_intern(c"@read_ahead".as_ptr());
        IV_DB_DONE49 = rb_intern(c"@done".as_ptr());
        IV_DB_CLOSED49 = rb_intern(c"@closed".as_ptr());
        IV_DB_STEP_T0_49 = rb_intern(c"@step_t0".as_ptr());
        ID_STMT_STEP = rb_intern(c"step".as_ptr());
        ID_DB_FLUSH_TIMING = rb_intern(c"flush_statement_timing".as_ptr());
        ID_DB_STMT_FAILED = rb_intern(c"statement_failed".as_ptr());

        ID_TH_RH_TIME_ZONE = rb_intern(c"rh_time_zone".as_ptr());
        IV_RH_ZONE = rb_intern(c"@__rh_zone".as_ptr());
        IV_RH_TIME_ZONE_NAME = rb_intern(c"@__rh_time_zone_name".as_ptr());
        IV_TZ_NAME = rb_intern(c"@name".as_ptr());
        IV_TZ_TRANSITIONS = rb_intern(c"@transitions".as_ptr());
        IV_TZ_OFFSETS = rb_intern(c"@offsets".as_ptr());
        IV_TZ_INITIAL_OFFSET = rb_intern(c"@initial_offset".as_ptr());
        IV_TZ_RULE = rb_intern(c"@rule".as_ptr());

        ID_TH_WILDCARD_COLS = rb_intern(c"__rh_sql_wildcard_cols".as_ptr());
        ID_TH_WILDCARD_TBL = rb_intern(c"__rh_sql_wildcard_table".as_ptr());
        ID_IGNORED_COLUMNS = rb_intern(c"ignored_columns".as_ptr());
        FSTR_BIND_I = pin_fstr(b"i");
        FSTR_BIND_S = pin_fstr(b"s");
        ID_AR_ATTRIBUTES_W31 = rb_intern(c"attributes".as_ptr());
        ID_DUP_W31 = rb_intern(c"dup".as_ptr());
    }

    // Track Rack::Headers if loaded
    if nil_p(C_RACK_HEADERS) {
        let id_rack = rb_intern(c"Rack".as_ptr());
        if const_ready(rb_cObject, id_rack) {
            let m_rack = rb_const_get_at(rb_cObject, id_rack);
            let id_hdrs = rb_intern(c"Headers".as_ptr());
            if const_ready(m_rack, id_hdrs) {
                C_RACK_HEADERS = rb_const_get_at(m_rack, id_hdrs);
                rubun_gc_pin(C_RACK_HEADERS);
            }
        }
    }

    let prev = rubun_installing;
    rubun_installing = 1;

    // 1. Puma::Response#str_headers
    if !fast_skipped("puma_str_headers") {
        let id_puma = rb_intern(c"Puma".as_ptr());
        if const_ready(rb_cObject, id_puma) {
            let m_puma = rb_const_get_at(rb_cObject, id_puma);
            let id_sc = rb_intern(c"HTTP_STATUS_CODES".as_ptr());
            if nil_p(H_PUMA_STATUS_CODES) && const_ready(m_puma, id_sc) {
                let h = rb_const_get_at(m_puma, id_sc);
                if exact_hash_p(h) {
                    H_PUMA_STATUS_CODES = h;
                    rubun_gc_pin(H_PUMA_STATUS_CODES);
                }
            }
            let id_resp = rb_intern(c"Response".as_ptr());
            if const_ready(m_puma, id_resp) {
                let m_resp = rb_const_get_at(m_puma, id_resp);
                let id_sh = rb_intern(c"str_headers".as_ptr());
                if nil_p(UM_ORIG_PUMA_STR_HEADERS) && rb_method_boundp(m_resp, id_sh, 0) != 0 {
                    let id_cdh = rb_intern(c"cached_date_header".as_ptr());
                    PUMA_HAS_DATE_HEADER = rb_method_boundp(m_resp, id_cdh, 0) != 0;
                    install_own_hook(
                        m_resp,
                        m_resp,
                        false,
                        true,
                        b"str_headers\0",
                        rubun_puma_str_headers as *const c_void,
                        -1,
                        ptr::addr_of_mut!(UM_ORIG_PUMA_STR_HEADERS),
                    );
                }
            }
        }
    }

    // 4, 6, 8: ActionDispatch hooks
    let id_ad = rb_intern(c"ActionDispatch".as_ptr());
    if const_ready(rb_cObject, id_ad) {
        let m_ad = rb_const_get_at(rb_cObject, id_ad);

        // 4. ActionDispatch::CookieStore
        let id_sess = rb_intern(c"Session".as_ptr());
        if nil_p(C_AD_SESSION) && const_ready(m_ad, id_sess) {
            let v = rb_const_get_at(m_ad, id_sess);
            if rb_type_p(v, RUBY_T_CLASS) {
                C_AD_SESSION = v;
                rubun_gc_pin(C_AD_SESSION);
            }
        }
        let id_flash = rb_intern(c"Flash".as_ptr());
        if nil_p(C_AD_FLASH) && const_ready(m_ad, id_flash) {
            let v = rb_const_get_at(m_ad, id_flash);
            if rb_type_p(v, RUBY_T_CLASS) {
                C_AD_FLASH = v;
                rubun_gc_pin(C_AD_FLASH);
            }
        }
        let id_cs = rb_intern(c"CookieStore".as_ptr());
        if const_ready(m_ad, id_cs) && !nil_p(C_AD_SESSION) {
            let m_cs = rb_const_get_at(m_ad, id_cs);
            let sc = rb_singleton_class(m_cs);
            if nil_p(UM_ORIG_CS_PAYLOAD) {
                let id_pl = rb_intern(c"payload".as_ptr());
                CS_PAYLOAD_STOCK_JSON84 =
                    crate::fast_rails::stock_method(sc, id_pl, b"cookie_store.rb");
            }
            for (nm, fptr, arity, slot) in [
                (b"restore\0".as_slice(), rubun_cs_restore as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_CS_RESTORE)),
                (b"payload\0".as_slice(), rubun_cs_payload as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_CS_PAYLOAD)),
                (b"inbound_flash\0".as_slice(), rubun_cs_inbound_flash as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_CS_INBOUND_FLASH)),
                (b"commit_flash\0".as_slice(), rubun_cs_commit_flash as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_CS_COMMIT_FLASH)),
            ] {
                install_own_hook_fast(sc, m_cs, true, false, nm, fptr, arity, slot);
            }
        }

        // 7. ActionDispatch::Request IP & authority helpers
        let id_req = rb_intern(c"Request".as_ptr());
        if const_ready(m_ad, id_req) {
            let c_req = rb_const_get_at(m_ad, id_req);
            let sc = rb_singleton_class(c_req);
            for (nm, fptr, arity, slot) in [
                (b"trusted_proxy_ip?\0".as_slice(), rubun_req_trusted_proxy_ip as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REQ_TRUSTED_PROXY)),
                (b"strip_ip_port\0".as_slice(), rubun_req_strip_ip_port as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_REQ_STRIP_IP_PORT)),
            ] {
                install_own_hook_fast(sc, c_req, true, false, nm, fptr, arity, slot);
            }
            install_own_hook(
                sc,
                c_req,
                true,
                false,
                b"resolve_remote_ip\0",
                rubun_req_resolve_remote_ip as *const c_void,
                -1,
                ptr::addr_of_mut!(UM_ORIG_REQ_RESOLVE_REMOTE_IP),
            );
            install_own_hook_fast(
                c_req,
                c_req,
                false,
                false,
                b"host_authority?\0",
                rubun_req_host_authority as *const c_void,
                1,
                ptr::addr_of_mut!(UM_ORIG_REQ_HOST_AUTHORITY),
            );
        }

        // 9. ActionDispatch::Runtime.clock_time & .header_value
        let id_rt = rb_intern(c"Runtime".as_ptr());
        if const_ready(m_ad, id_rt) {
            let m_rt = rb_const_get_at(m_ad, id_rt);
            let sc = rb_singleton_class(m_rt);
            install_own_hook_fast(
                sc,
                m_rt,
                true,
                false,
                b"clock_time\0",
                rubun_runtime_clock_time as *const c_void,
                0,
                ptr::addr_of_mut!(UM_ORIG_RUNTIME_CLOCK_TIME),
            );
            install_own_hook_fast(
                sc,
                m_rt,
                true,
                false,
                b"header_value\0",
                rubun_runtime_header_value as *const c_void,
                1,
                ptr::addr_of_mut!(UM_ORIG_RUNTIME_HEADER_VALUE),
            );
        }
    }

    // 3 & 4. ActionController URL helpers & Base#render_content_type_parts
    let id_ac = rb_intern(c"ActionController".as_ptr());
    if const_ready(rb_cObject, id_ac) {
        let m_ac = rb_const_get_at(rb_cObject, id_ac);
        let sc = rb_singleton_class(m_ac);
        for (nm, fptr, arity, slot) in [
            (b"find_substr\0".as_slice(), rubun_ac_find_substr as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_AC_FIND_SUBSTR)),
            (b"find_last\0".as_slice(), rubun_ac_find_last as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_AC_FIND_LAST)),
            (b"sanitize_location\0".as_slice(), rubun_ac_sanitize_location as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AC_SANITIZE_LOC)),
            (b"location_host\0".as_slice(), rubun_ac_location_host as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AC_LOC_HOST)),
            (b"url_port_of\0".as_slice(), rubun_ac_url_port_of as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AC_URL_PORT_OF)),
            (b"url_host_without_port\0".as_slice(), rubun_ac_url_host_without_port as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_AC_URL_HOST_NOPORT)),
            (b"build_host_url\0".as_slice(), rubun_ac_build_host_url as *const c_void, 4, ptr::addr_of_mut!(UM_ORIG_AC_BUILD_HOST_URL)),
        ] {
            install_own_hook_fast(sc, m_ac, true, false, nm, fptr, arity, slot);
        }

        let id_base = rb_intern(c"Base".as_ptr());
        if const_ready(m_ac, id_base) {
            let c_base = rb_const_get_at(m_ac, id_base);
            install_own_hook_fast(
                c_base,
                c_base,
                false,
                false,
                b"render_content_type_parts\0",
                rubun_render_content_type_parts as *const c_void,
                1,
                ptr::addr_of_mut!(UM_ORIG_RENDER_CT_PARTS),
            );
        }
    }

    // 6 & 10. Standalone Rails.application / Rails.env / Rails::MemoryStore#increment_str
    let id_rails = rb_intern(c"Rails".as_ptr());
    if const_ready(rb_cObject, id_rails) {
        let m_rails = rb_const_get_at(rb_cObject, id_rails);
        let id_app_path = rb_intern(c"AppPath".as_ptr());
        if const_ready(m_rails, id_app_path) {
            let sc = rb_singleton_class(m_rails);
            install_own_hook_fast(
                sc,
                m_rails,
                true,
                false,
                b"application\0",
                rubun_rails_application as *const c_void,
                0,
                ptr::addr_of_mut!(UM_ORIG_RAILS_APPLICATION),
            );
            install_own_hook_fast(
                sc,
                m_rails,
                true,
                false,
                b"env\0",
                rubun_rails_env as *const c_void,
                0,
                ptr::addr_of_mut!(UM_ORIG_RAILS_ENV),
            );
        }

        let id_ms = rb_intern(c"MemoryStore".as_ptr());
        if const_ready(m_rails, id_ms) {
            let c_ms = rb_const_get_at(m_rails, id_ms);
            let has_ms_byte_cap = const_ready(c_ms, rb_intern(c"MAX_BYTES".as_ptr()))
                || const_ready(c_ms, rb_intern(c"MAX_BYTES_PER_SHARD".as_ptr()))
                || const_ready(c_ms, rb_intern(c"DEFAULT_MAX_BYTES".as_ptr()));
            if !has_ms_byte_cap {
                MS_HAS_CAP30 = rb_method_boundp(c_ms, rb_intern(c"store_in_shard".as_ptr()), 0) != 0
                    || const_ready(c_ms, rb_intern(c"MAX_ENTRIES_PER_SHARD".as_ptr()));
                install_own_hook_fast(
                    c_ms,
                    c_ms,
                    false,
                    false,
                    b"increment_str\0",
                    rubun_ms_increment_str as *const c_void,
                    3,
                    ptr::addr_of_mut!(UM_ORIG_MS_INCREMENT_STR),
                );
            }
        }
    }

    // 8a. Wave 60: ParamBuilder.from_query_string & ParamBuilder.decode fastpaths
    if !fast_skipped("w60_param_builder") {
        let id_pb = rb_intern(c"ParamBuilder".as_ptr());
        if const_ready(rb_cObject, id_pb) {
            let m_pb = rb_const_get_at(rb_cObject, id_pb);
            if rb_type_p(m_pb, RUBY_T_MODULE) {
                let sc_pb = rb_singleton_class(m_pb);
                let id_fqs = rb_intern(c"from_query_string".as_ptr());
                let id_dec = rb_intern(c"decode".as_ptr());
                if crate::stock_method(sc_pb, id_fqs, b"param_builder.rb") {
                    HAS_PARAM_BUILDER60 = true;
                    install_own_hook_fast(
                        sc_pb,
                        m_pb,
                        true,
                        false,
                        b"from_query_string\0",
                        rubun_pb_from_query_string60 as *const c_void,
                        1,
                        ptr::addr_of_mut!(UM_ORIG_PB_FROM_QS60),
                    );
                }
                if crate::stock_method(sc_pb, id_dec, b"param_builder.rb") {
                    install_own_hook_fast(
                        sc_pb,
                        m_pb,
                        true,
                        false,
                        b"decode\0",
                        rubun_pb_decode60 as *const c_void,
                        1,
                        ptr::addr_of_mut!(UM_ORIG_PB_DECODE60),
                    );
                }
            }
        }
    }

    // 8. CgiIo fastpaths
    let id_cgi = rb_intern(c"CgiIo".as_ptr());
    if const_ready(rb_cObject, id_cgi) {
        if nil_p(M_JSON76) {
            let id_json = rb_intern(c"JSON".as_ptr());
            if const_ready(rb_cObject, id_json) {
                let m_json = rb_const_get_at(rb_cObject, id_json);
                let id_pe = rb_intern(c"ParserError".as_ptr());
                if const_ready(m_json, id_pe) {
                    M_JSON76 = m_json;
                    C_JSON_PARSER_ERROR76 = rb_const_get_at(m_json, id_pe);
                    rubun_gc_pin(M_JSON76);
                    rubun_gc_pin(C_JSON_PARSER_ERROR76);
                }
            }
        }
        let m_cgi = rb_const_get_at(rb_cObject, id_cgi);
        let sc = rb_singleton_class(m_cgi);
        for (nm, fptr, arity, slot) in [
            (b"parse_cookies\0".as_slice(), rubun_cgi_parse_cookies as *const c_void, 1, ptr::addr_of_mut!(UM_ORIG_CGI_PARSE_COOKIES)),
            (b"parse_form_into\0".as_slice(), rubun_cgi_parse_form_into as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_CGI_PARSE_FORM_INTO)),
            (b"parse_request\0".as_slice(), rubun_cgi_parse_request as *const c_void, 2, ptr::addr_of_mut!(UM_ORIG_CGI_PARSE_REQUEST)),
        ] {
            install_own_hook_fast(sc, m_cgi, true, false, nm, fptr, arity, slot);
        }
    }

    // 11. Wave 31: Db.step?, Db.write_sql?, and Db.column_* direct row readers
    {
        let id_db = rb_intern(c"Db".as_ptr());
        let id_sq = rb_intern(c"SQLite3".as_ptr());
        if const_ready(rb_cObject, id_db) && const_ready(rb_cObject, id_sq) {
            let m_db = rb_const_get_at(rb_cObject, id_db);
            let id_sh = rb_intern(c"StmtHandle".as_ptr());
            if nil_p(C_DB_STMT_HANDLE49) && const_ready(m_db, id_sh) {
                let c_sh = rb_const_get_at(m_db, id_sh);
                if rb_type_p(c_sh, RUBY_T_CLASS) {
                    C_DB_STMT_HANDLE49 = c_sh;
                    rubun_gc_pin(C_DB_STMT_HANDLE49);
                }
            }
            let sc = rb_singleton_class(m_db);
            DB_HAS_FLUSH_TIMING76 = rb_method_boundp(sc, ID_DB_FLUSH_TIMING, 0) != 0;
            if rb_method_boundp(sc, ID_DB_STMT_FAILED, 0) != 0
            {
                if !fast_skipped("db_step") {
                    let id_cap = rb_intern(c"QC_CAPTURE_ROWS".as_ptr());
                    let id_qc_eb = rb_intern(c"QC_MAX_ENTRY_BYTES".as_ptr());
                    let has_qc_bytes_cap = const_ready(m_db, rb_intern(c"QC_MAX_BYTES".as_ptr()))
                        || const_ready(m_db, rb_intern(c"QC_CAPTURE_MAX_BYTES".as_ptr()))
                        || const_ready(m_db, id_qc_eb);
                    if const_ready(m_db, id_qc_eb) {
                        let vb = rb_const_get_at(m_db, id_qc_eb);
                        if fixnum_p(vb) && fix2long(vb) > 0 {
                            DB_QC_MAX_ENTRY_BYTES49 = fix2long(vb) as isize;
                        }
                    }
                    if const_ready(m_db, id_cap) {
                        let v = rb_const_get_at(m_db, id_cap);
                        if fixnum_p(v) && fix2long(v) > 0 {
                            let raw_cap = fix2long(v) as isize;
                            DB_QC_CAPTURE_ROWS = if raw_cap == 16 && !has_qc_bytes_cap && !fast_skipped("w47_qc_cap") {
                                512
                            } else {
                                raw_cap
                            };
                        }
                    }
                    if nil_p(UM_ORIG_DB_STEP) {
                        install_own_hook_fast(
                            sc,
                            m_db,
                            true,
                            false,
                            b"step?\0",
                            rubun_db_step_p as *const c_void,
                            1,
                            ptr::addr_of_mut!(UM_ORIG_DB_STEP),
                        );
                    }
                    if nil_p(UM_ORIG_DB_WRITE_SQL_P) {
                        install_own_hook_fast(
                            sc,
                            m_db,
                            true,
                            false,
                            b"write_sql?\0",
                            rubun_db_write_sql_p as *const c_void,
                            1,
                            ptr::addr_of_mut!(UM_ORIG_DB_WRITE_SQL_P),
                        );
                    }
                }
                if !fast_skipped("db_cols") {
                    for (nm, fptr, slot) in [
                        (b"column_value\0".as_slice(), rubun_db_column_value as *const c_void, ptr::addr_of_mut!(UM_ORIG_DB_COL_VAL)),
                        (b"column_int\0".as_slice(), rubun_db_column_int as *const c_void, ptr::addr_of_mut!(UM_ORIG_DB_COL_INT)),
                        (b"column_int_opt\0".as_slice(), rubun_db_column_int_opt as *const c_void, ptr::addr_of_mut!(UM_ORIG_DB_COL_INT_OPT)),
                        (b"column_bool\0".as_slice(), rubun_db_column_bool as *const c_void, ptr::addr_of_mut!(UM_ORIG_DB_COL_BOOL)),
                        (b"column_bool_opt\0".as_slice(), rubun_db_column_bool_opt as *const c_void, ptr::addr_of_mut!(UM_ORIG_DB_COL_BOOL_OPT)),
                        (b"column_text\0".as_slice(), rubun_db_column_text as *const c_void, ptr::addr_of_mut!(UM_ORIG_DB_COL_TEXT)),
                        (b"column_text_opt\0".as_slice(), rubun_db_column_text_opt as *const c_void, ptr::addr_of_mut!(UM_ORIG_DB_COL_TEXT_OPT)),
                    ] {
                        if nil_p(*slot) {
                            install_own_hook_fast(sc, m_db, true, false, nm, fptr, 2, slot);
                        }
                    }
                }
            }
        }
    }

    // 12. Wave 31: Standalone ActiveSupport.parse_db_time & .present_in_zone
    if !fast_skipped("as_db_time") {
        let id_as = rb_intern(c"ActiveSupport".as_ptr());
        if const_ready(rb_cObject, id_as) {
            let m_as = rb_const_get_at(rb_cObject, id_as);
            let id_tzd = rb_intern(c"TimeZoneData".as_ptr());
            let id_dz = rb_intern(c"DEFAULT_ZONE".as_ptr());
            if const_ready(m_as, id_tzd) && const_ready(m_as, id_dz) {
                if nil_p(C_AS_TZDATA) {
                    let c_tzd = rb_const_get_at(m_as, id_tzd);
                    let a_dz = rb_const_get_at(m_as, id_dz);
                    if rb_type_p(c_tzd, RUBY_T_CLASS) && exact_ary_p(a_dz) {
                        C_AS_TZDATA = c_tzd;
                        A_AS_DEFAULT_ZONE = a_dz;
                        rubun_gc_pin(C_AS_TZDATA);
                        rubun_gc_pin(A_AS_DEFAULT_ZONE);
                    }
                }
                if !nil_p(C_AS_TZDATA) {
                    if nil_p(M_AS_MOD30) {
                        M_AS_MOD30 = m_as;
                        rubun_gc_pin(M_AS_MOD30);
                    }
                    if IV_RH_UTC_ALIAS_TZ_COUNT63 == 0 {
                        IV_RH_UTC_ALIAS_TZ_COUNT63 = rb_intern(c"@__rh_utc_alias_tz_count".as_ptr());
                    }
                    let id_rh_tz = rb_intern(c"RH_TIME_ZONES".as_ptr());
                    if nil_p(M_AS_RH_TIME_ZONES) && const_ready(m_as, id_rh_tz) {
                        M_AS_RH_TIME_ZONES = rb_const_get_at(m_as, id_rh_tz);
                        rubun_gc_pin(M_AS_RH_TIME_ZONES);
                    }
                    if ID_WM_AREF30 == 0 {
                        ID_WM_AREF30 = rb_intern(c"[]".as_ptr());
                        ID_WM_ASET30 = rb_intern(c"[]=".as_ptr());
                    }
                    let sc = rb_singleton_class(m_as);
                    let id_shared_piz = rb_intern(c"_rh_shared_present_in_zone".as_ptr());
                    if rb_method_boundp(sc, id_shared_piz, 0) != 0 && nil_p(M_AS_RH_TIME_ZONES) {
                        AS_TAG_TIME_ZONE_NAME = true;
                    }
                    install_own_hook_fast(
                        sc,
                        m_as,
                        true,
                        false,
                        b"parse_db_time\0",
                        rubun_as_parse_db_time as *const c_void,
                        1,
                        ptr::addr_of_mut!(UM_ORIG_AS_PARSE_DB_TIME),
                    );
                    install_own_hook_fast(
                        sc,
                        m_as,
                        true,
                        false,
                        b"present_in_zone\0",
                        rubun_as_present_in_zone as *const c_void,
                        2,
                        ptr::addr_of_mut!(UM_ORIG_AS_PRESENT_IN_ZONE),
                    );
                }
            }
        }
    }

    // 13. Wave 31: ActiveSupportNotificationsSqlName#_rh_normalize_notification_sql
    if !fast_skipped("sql_norm") && nil_p(UM_ORIG_RH_NORM_SQL) {
        let id_sn = rb_intern(c"ActiveSupportNotificationsSqlName".as_ptr());
        if const_ready(rb_cObject, id_sn) {
            let m_sn = rb_const_get_at(rb_cObject, id_sn);
            if rb_type_p(m_sn, RUBY_T_MODULE) {
                let id_ar = rb_intern(c"ActiveRecord".as_ptr());
                if const_ready(rb_cObject, id_ar) {
                    let m_ar = rb_const_get_at(rb_cObject, id_ar);
                    let id_b = rb_intern(c"Base".as_ptr());
                    if const_ready(m_ar, id_b) {
                        let cb = rb_const_get_at(m_ar, id_b);
                        let id_cm = rb_intern(c"_cruby_models_for_table".as_ptr());
                        if rb_respond_to(cb, id_cm) != 0 {
                            C_AR_BASE_SN = cb;
                            rubun_gc_pin(C_AR_BASE_SN);
                            ID_CRUBY_MODELS_FOR_TBL = id_cm;
                        }
                    }
                }
                install_own_hook_fast(
                    m_sn,
                    m_sn,
                    false,
                    false,
                    b"_rh_normalize_notification_sql\0",
                    rubun_rh_normalize_notification_sql as *const c_void,
                    1,
                    ptr::addr_of_mut!(UM_ORIG_RH_NORM_SQL),
                );
            }
        }
    }

    // 14 & 15. Wave 31: ActiveRecord::Relation.lift_binds & ActiveRecord::Base#_attributes_snapshot
    {
        let id_ar = rb_intern(c"ActiveRecord".as_ptr());
        if const_ready(rb_cObject, id_ar) {
            let m_ar = rb_const_get_at(rb_cObject, id_ar);
            if !fast_skipped("lift_binds") && nil_p(UM_ORIG_REL_LIFT_BINDS) {
                let id_rel = rb_intern(c"Relation".as_ptr());
                if const_ready(m_ar, id_rel) {
                    let c_rel = rb_const_get_at(m_ar, id_rel);
                    let sc_rel = rb_singleton_class(c_rel);
                    let id_lb = rb_intern(c"lift_binds".as_ptr());
                    let id_bk = rb_intern(c"bind_kind".as_ptr());
                    if rb_method_boundp(sc_rel, id_lb, 0) != 0 && rb_method_boundp(sc_rel, id_bk, 0) != 0 {
                        // Wave 57: Record whether the pre-hook method came from stock
                        // `active_record/relation.rb` so `fast_wave32` can safely upgrade
                        // to its fused zero-alloc `Db.prepare_marked` path.
                        let sym_lb = id2sym(id_lb);
                        let id_im = rb_intern(c"instance_method".as_ptr());
                        let um_lb = rb_funcallv(sc_rel, id_im, 1, &sym_lb);
                        let loc = crate::patch_rt::rubun_raw_source_location(um_lb);
                        if exact_ary_p(loc) && rarray_len(loc) >= 1 {
                            let path_v = rarray_aref(loc, 0);
                            if exact_str_p(path_v) {
                                let pb = std::slice::from_raw_parts(
                                    rstring_ptr(path_v),
                                    rstring_len(path_v) as usize,
                                );
                                if pb.ends_with(b"active_record/relation.rb") {
                                    LIFT_BINDS_ORIG_IS_RELATION_RB30 = true;
                                }
                            }
                        }
                        install_own_hook_fast(
                            sc_rel,
                            c_rel,
                            true,
                            false,
                            b"lift_binds\0",
                            rubun_rel_lift_binds as *const c_void,
                            1,
                            ptr::addr_of_mut!(UM_ORIG_REL_LIFT_BINDS),
                        );
                    }
                }
            }
            if !fast_skipped("ar_snap") && nil_p(UM_ORIG_AR_ATTRS_SNAP) {
                let id_b = rb_intern(c"Base".as_ptr());
                if const_ready(m_ar, id_b) {
                    let c_b = rb_const_get_at(m_ar, id_b);
                    let id_ts = rb_intern(c"_typed_store_stored".as_ptr());
                    let id_as = rb_intern(c"_attributes_snapshot".as_ptr());
                    if rb_method_boundp(c_b, id_ts, 0) != 0 && rb_method_boundp(c_b, id_as, 0) != 0 {
                        install_own_hook_fast(
                            c_b,
                            c_b,
                            false,
                            false,
                            b"_attributes_snapshot\0",
                            rubun_ar_attributes_snapshot as *const c_void,
                            0,
                            ptr::addr_of_mut!(UM_ORIG_AR_ATTRS_SNAP),
                        );
                    }
                }
            }
        }
    }

    rubun_installing = prev;
}
