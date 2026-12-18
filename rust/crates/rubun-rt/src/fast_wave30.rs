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
unsafe fn const_ready(parent: VALUE, id: ID) -> bool {
    rb_const_defined_at(parent, id) != 0 && nil_p(rb_autoload_p(parent, id))
}

#[inline]
unsafe fn pin_fstr(bytes: &[u8]) -> VALUE {
    let v = rb_str_new_frozen(rb_utf8_str_new(
        bytes.as_ptr() as *const c_char,
        bytes.len() as c_long,
    ));
    rubun_gc_pin(v);
    v
}

#[inline]
unsafe fn is_ascii_str(v: VALUE, bytes: &[u8]) -> bool {
    rb_enc_coderange(v) == RUBY_ENC_CODERANGE_7BIT || bytes.iter().all(|&b| b < 0x80)
}

#[inline]
fn monotonic_secs() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as f64) + (ts.tv_nsec as f64) * 1e-9
}

/* ============================================================================
 * 1. Puma::Response#str_headers (Puma 6/7/8.0 6-arg & Puma 8.2+ 5-arg)
 * ============================================================================ */

static mut ID_ORIG_PUMA_STR_HEADERS: ID = 0;
static mut PUMA_HAS_DATE_HEADER: bool = false;
static mut C_RACK_HEADERS: VALUE = QNIL;
static mut H_PUMA_STATUS_CODES: VALUE = QNIL;
static mut IV_PUMA_QUEUE_REQUESTS: ID = 0;
static mut IV_PUMA_DATE_HEADER: ID = 0;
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
fn illegal_header_key_bytes(b: &[u8]) -> bool {
    for &c in b {
        if ILLEGAL_KEY_LUT[c as usize] != 0 {
            return true;
        }
    }
    false
}

// Matching Puma::Const::ILLEGAL_HEADER_VALUE_REGEX: /[\x00-\x08\x0A-\x1F]/
#[inline]
fn illegal_header_value_bytes(b: &[u8]) -> bool {
    for &c in b {
        if c <= 0x1f && c != 0x09 {
            return true;
        }
    }
    false
}

#[inline]
fn puma_status_phrase(status: i64) -> Option<&'static [u8]> {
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
    static TL_PUMA_HDR_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(1024));
    static TL_PUMA_DATE_CACHE: Cell<(i64, [u8; 37])> = const { Cell::new((-1, [0u8; 37])) };
    static TL_STR_SCRATCH: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(256));
}

const HTTP_DAYS: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const HTTP_MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

#[inline]
fn cached_http_date_header_bytes() -> [u8; 37] {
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
fn request_has_close_bytes(conn: &[u8]) -> bool {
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
        return rb_funcallv(self_val, ID_ORIG_PUMA_STR_HEADERS, argc, argv);
    }

    let env = *argv;
    let status_v = *argv.add(1);
    let headers = *argv.add(2);
    let io_buffer = if is_v82 { *argv.add(3) } else { *argv.add(4) };
    let force_keep_alive = if is_v82 { *argv.add(4) } else { *argv.add(5) };

    let headers_is_hash = exact_hash_p(headers)
        || (!nil_p(C_RACK_HEADERS) && !special_const_p(headers) && rbasic_class(headers) == C_RACK_HEADERS);
    if !exact_hash_p(env) || !fixnum_p(status_v) || !headers_is_hash {
        return rb_funcallv(self_val, ID_ORIG_PUMA_STR_HEADERS, argc, argv);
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
        return rb_funcallv(self_val, ID_ORIG_PUMA_STR_HEADERS, argc, argv);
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
        return rb_funcallv(self_val, ID_ORIG_PUMA_STR_HEADERS, argc, argv);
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

    TL_PUMA_HDR_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();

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
            buf: &mut buf,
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
            return;
        }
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

        out_str = rb_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long);
    });

    if bailed {
        return rb_funcallv(self_val, ID_ORIG_PUMA_STR_HEADERS, argc, argv);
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

static mut ID_ORIG_AC_FIND_SUBSTR: ID = 0;
static mut ID_ORIG_AC_FIND_LAST: ID = 0;
static mut ID_ORIG_AC_SANITIZE_LOC: ID = 0;
static mut ID_ORIG_AC_LOC_HOST: ID = 0;
static mut ID_ORIG_AC_URL_PORT_OF: ID = 0;
static mut ID_ORIG_AC_URL_HOST_NOPORT: ID = 0;
static mut ID_ORIG_AC_BUILD_HOST_URL: ID = 0;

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
    let av = [hay_v, needle_v];
    rb_funcallv(self_val, ID_ORIG_AC_FIND_SUBSTR, 2, av.as_ptr())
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
    let av = [hay_v, needle_v];
    rb_funcallv(self_val, ID_ORIG_AC_FIND_LAST, 2, av.as_ptr())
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
    rb_funcallv(self_val, ID_ORIG_AC_SANITIZE_LOC, 1, &path_v)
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
    rb_funcallv(self_val, ID_ORIG_AC_LOC_HOST, 1, &url_v)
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
    rb_funcallv(self_val, ID_ORIG_AC_URL_PORT_OF, 1, &hp_v)
}

unsafe extern "C" fn rubun_ac_url_host_without_port(self_val: VALUE, hp_v: VALUE) -> VALUE {
    if exact_str_p(hp_v) {
        let hp = std::slice::from_raw_parts(rstring_ptr(hp_v), rstring_len(hp_v) as usize);
        if is_ascii_str(hp_v, hp) {
            let h = url_host_without_port_slice(hp);
            return rb_utf8_str_new(h.as_ptr() as *const c_char, h.len() as c_long);
        }
    }
    rb_funcallv(self_val, ID_ORIG_AC_URL_HOST_NOPORT, 1, &hp_v)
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
    let av = [proto_v, host_v, port_v, path_v];
    rb_funcallv(self_val, ID_ORIG_AC_BUILD_HOST_URL, 4, av.as_ptr())
}

/* ============================================================================
 * 4. ActionController::Base#render_content_type_parts
 * ============================================================================ */

static mut ID_ORIG_RENDER_CT_PARTS: ID = 0;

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
    rb_funcallv(self_val, ID_ORIG_RENDER_CT_PARTS, 1, &value)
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
static mut ID_ORIG_CS_RESTORE: ID = 0;
static mut ID_ORIG_CS_PAYLOAD: ID = 0;
static mut ID_ORIG_CS_INBOUND_FLASH: ID = 0;
static mut ID_ORIG_CS_COMMIT_FLASH: ID = 0;

unsafe extern "C" fn rubun_cs_restore(self_val: VALUE, raw_v: VALUE, name_v: VALUE) -> VALUE {
    if exact_str_p(raw_v) && rstring_len(raw_v) == 0 && !nil_p(C_AD_SESSION) {
        let sess = rb_obj_alloc(C_AD_SESSION);
        rb_ivar_set(sess, IV_DATA, rb_hash_new());
        return sess;
    }
    let av = [raw_v, name_v];
    rb_funcallv(self_val, ID_ORIG_CS_RESTORE, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_cs_payload(self_val: VALUE, session_v: VALUE) -> VALUE {
    if !special_const_p(session_v) && rbasic_class(session_v) == C_AD_SESSION {
        let data = rb_ivar_get(session_v, IV_DATA);
        if exact_hash_p(data) && rhash_size(data) == 0 {
            return rb_utf8_str_new(c"{}".as_ptr(), 2);
        }
    }
    rb_funcallv(self_val, ID_ORIG_CS_PAYLOAD, 1, &session_v)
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
    rb_funcallv(self_val, ID_ORIG_CS_INBOUND_FLASH, 1, &session_v)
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
    let av = [session_v, flash_v];
    rb_funcallv(self_val, ID_ORIG_CS_COMMIT_FLASH, 2, av.as_ptr())
}

/* ============================================================================
 * 6. Standalone Rails.application & Rails.env Memoization
 * ============================================================================ */

static mut ID_ORIG_RAILS_APPLICATION: ID = 0;
static mut ID_ORIG_RAILS_ENV: ID = 0;
static mut IV_RAILS_ENV_NAME: ID = 0;
static mut CACHED_RAILS_APP: VALUE = QNIL;
static mut CACHED_ENV_PROD: VALUE = QNIL;
static mut CACHED_ENV_DEV: VALUE = QNIL;
static mut CACHED_ENV_TEST: VALUE = QNIL;

unsafe extern "C" fn rubun_rails_application(self_val: VALUE) -> VALUE {
    if !nil_p(CACHED_RAILS_APP) {
        return CACHED_RAILS_APP;
    }
    let app = rb_funcallv(self_val, ID_ORIG_RAILS_APPLICATION, 0, ptr::null());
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
            CACHED_ENV_DEV = rb_funcallv(self_val, ID_ORIG_RAILS_ENV, 0, ptr::null());
            rubun_gc_pin(CACHED_ENV_DEV);
        }
        return CACHED_ENV_DEV;
    }
    if exact_str_p(env_name) {
        let eb = std::slice::from_raw_parts(rstring_ptr(env_name), rstring_len(env_name) as usize);
        match eb {
            b"" | b"development" => {
                if nil_p(CACHED_ENV_DEV) {
                    CACHED_ENV_DEV = rb_funcallv(self_val, ID_ORIG_RAILS_ENV, 0, ptr::null());
                    rubun_gc_pin(CACHED_ENV_DEV);
                }
                return CACHED_ENV_DEV;
            }
            b"production" => {
                if nil_p(CACHED_ENV_PROD) {
                    CACHED_ENV_PROD = rb_funcallv(self_val, ID_ORIG_RAILS_ENV, 0, ptr::null());
                    rubun_gc_pin(CACHED_ENV_PROD);
                }
                return CACHED_ENV_PROD;
            }
            b"test" => {
                if nil_p(CACHED_ENV_TEST) {
                    CACHED_ENV_TEST = rb_funcallv(self_val, ID_ORIG_RAILS_ENV, 0, ptr::null());
                    rubun_gc_pin(CACHED_ENV_TEST);
                }
                return CACHED_ENV_TEST;
            }
            _ => {}
        }
    }
    rb_funcallv(self_val, ID_ORIG_RAILS_ENV, 0, ptr::null())
}

/* ============================================================================
 * 7. ActionDispatch::Request IP & Authority Helpers
 * ============================================================================ */

static mut ID_ORIG_REQ_TRUSTED_PROXY: ID = 0;
static mut ID_ORIG_REQ_STRIP_IP_PORT: ID = 0;
static mut ID_ORIG_REQ_RESOLVE_REMOTE_IP: ID = 0;
static mut ID_ORIG_REQ_HOST_AUTHORITY: ID = 0;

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
    rb_funcallv(self_val, ID_ORIG_REQ_TRUSTED_PROXY, 1, &value)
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
    rb_funcallv(self_val, ID_ORIG_REQ_STRIP_IP_PORT, 1, &token)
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
    rb_funcall_passing_block_kw(
        self_val,
        ID_ORIG_REQ_RESOLVE_REMOTE_IP,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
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
    rb_funcallv(self_val, ID_ORIG_REQ_HOST_AUTHORITY, 1, &value)
}

/* ============================================================================
 * 8. CgiIo Fastpaths (parse_cookies, parse_form_into, parse_request)
 * ============================================================================ */

static mut ID_ORIG_CGI_PARSE_COOKIES: ID = 0;
static mut ID_ORIG_CGI_PARSE_FORM_INTO: ID = 0;
static mut ID_ORIG_CGI_PARSE_REQUEST: ID = 0;

static mut SYM_METHOD: VALUE = QNIL;
static mut SYM_PATH: VALUE = QNIL;
static mut SYM_PARAMS: VALUE = QNIL;
static mut SYM_BODY_PARAMS: VALUE = QNIL;
static mut SYM_COOKIES: VALUE = QNIL;
static mut SYM_ACCEPT: VALUE = QNIL;
static mut SYM_BAD_REQUEST: VALUE = QNIL;
static mut SYM_RAW_BODY: VALUE = QNIL;

// Fast-path cookie parser for plain ASCII without '%' or '+'
unsafe fn try_parse_cookies_fast(header: VALUE) -> Option<VALUE> {
    if nil_p(header) {
        return Some(rb_hash_new());
    }
    if !exact_str_p(header) {
        return None;
    }
    let hb = std::slice::from_raw_parts(rstring_ptr(header), rstring_len(header) as usize);
    if hb.is_empty() {
        return Some(rb_hash_new());
    }
    if !is_ascii_str(header, hb) || hb.contains(&b'%') || hb.contains(&b'+') {
        return None;
    }
    let out = rb_hash_new();
    for pair in hb.split(|&b| b == b';') {
        let p = ascii_trim(pair);
        let Some(eq) = p.iter().position(|&b| b == b'=') else {
            continue;
        };
        let name = ascii_trim(&p[..eq]);
        if name.is_empty() {
            continue;
        }
        let val = ascii_trim(&p[eq + 1..]);
        let sym = id2sym(rb_intern2(name.as_ptr() as *const c_char, name.len() as c_long));
        let vstr = rb_utf8_str_new(val.as_ptr() as *const c_char, val.len() as c_long);
        rb_hash_aset(out, sym, vstr);
    }
    Some(out)
}

// Fast-path form parser for plain ASCII without '[', '%', or '+'
unsafe fn try_parse_form_into_fast(input: VALUE, into: VALUE) -> bool {
    if !exact_str_p(input) || !exact_hash_p(into) {
        return false;
    }
    let ib = std::slice::from_raw_parts(rstring_ptr(input), rstring_len(input) as usize);
    if ib.is_empty() {
        return true;
    }
    if !is_ascii_str(input, ib)
        || ib.contains(&b'[')
        || ib.contains(&b'%')
        || ib.contains(&b'+')
    {
        return false;
    }
    for pair in ib.split(|&b| b == b'&') {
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
    true
}

unsafe extern "C" fn rubun_cgi_parse_cookies(self_val: VALUE, header: VALUE) -> VALUE {
    if let Some(h) = try_parse_cookies_fast(header) {
        return h;
    }
    rb_funcallv(self_val, ID_ORIG_CGI_PARSE_COOKIES, 1, &header)
}

unsafe extern "C" fn rubun_cgi_parse_form_into(
    self_val: VALUE,
    input: VALUE,
    into: VALUE,
) -> VALUE {
    if try_parse_form_into_fast(input, into) {
        return QNIL;
    }
    let av = [input, into];
    rb_funcallv(self_val, ID_ORIG_CGI_PARSE_FORM_INTO, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_cgi_parse_request(
    self_val: VALUE,
    env: VALUE,
    stdin: VALUE,
) -> VALUE {
    if exact_hash_p(env) {
        let m_raw = rb_hash_lookup2(env, FSTR_REQUEST_METHOD, QNIL);
        let method_v = if nil_p(m_raw) {
            FSTR_GET
        } else if exact_str_p(m_raw) {
            let mb = std::slice::from_raw_parts(rstring_ptr(m_raw), rstring_len(m_raw) as usize);
            match mb {
                b"GET" | b"get" => FSTR_GET,
                b"HEAD" | b"head" => FSTR_HEAD,
                b"DELETE" | b"delete" => FSTR_DELETE,
                b"OPTIONS" | b"options" => FSTR_OPTIONS,
                _ => QNIL,
            }
        } else {
            QNIL
        };

        if !nil_p(method_v) {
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
                let params = rb_hash_new();
                let qs_ok = rstring_len(qs_v) == 0 || try_parse_form_into_fast(qs_v, params);
                if qs_ok {
                    if let Some(cookies) = try_parse_cookies_fast(ck_raw) {
                        let accept = if exact_str_p(acc_raw) { acc_raw } else { FSTR_EMPTY };
                        let out = rb_hash_new_capa(8);
                        rb_hash_aset(out, SYM_METHOD, method_v);
                        rb_hash_aset(out, SYM_PATH, path_v);
                        rb_hash_aset(out, SYM_PARAMS, params);
                        rb_hash_aset(out, SYM_BODY_PARAMS, rb_hash_new());
                        rb_hash_aset(out, SYM_COOKIES, cookies);
                        rb_hash_aset(out, SYM_ACCEPT, accept);
                        rb_hash_aset(out, SYM_BAD_REQUEST, QFALSE);
                        rb_hash_aset(out, SYM_RAW_BODY, FSTR_EMPTY);
                        return out;
                    }
                }
            }
        }
    }
    let av = [env, stdin];
    rb_funcallv(self_val, ID_ORIG_CGI_PARSE_REQUEST, 2, av.as_ptr())
}

/* ============================================================================
 * 9. ActionDispatch::Runtime.clock_time & .header_value
 * ============================================================================ */

static mut ID_ORIG_RUNTIME_CLOCK_TIME: ID = 0;
static mut ID_ORIG_RUNTIME_HEADER_VALUE: ID = 0;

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
    rb_funcallv(self_val, ID_ORIG_RUNTIME_HEADER_VALUE, 1, &started)
}

/* ============================================================================
 * 10. Rails::MemoryStore#increment_str (GVL-safe trylock shard RMW)
 * ============================================================================ */

static mut ID_ORIG_MS_INCREMENT_STR: ID = 0;
static mut IV_MS_SHARDS: ID = 0;
static mut IV_MS_MUTEXES: ID = 0;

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
                    let now = monotonic_secs();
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
                            let av = [key_v, amount_v, ttl_v];
                            return rb_funcallv(self_val, ID_ORIG_MS_INCREMENT_STR, 3, av.as_ptr());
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
    let av = [key_v, amount_v, ttl_v];
    rb_funcallv(self_val, ID_ORIG_MS_INCREMENT_STR, 3, av.as_ptr())
}

/* ============================================================================
 * Installer (safe to call both early and late; every hook is idempotent!)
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
                ID_ORIG_PUMA_STR_HEADERS = rb_intern(c"_rubun_orig_puma_str_headers".as_ptr());
                if rb_method_boundp(m_resp, id_sh, 0) != 0
                    && rb_method_boundp(m_resp, ID_ORIG_PUMA_STR_HEADERS, 0) == 0
                {
                    let id_cdh = rb_intern(c"cached_date_header".as_ptr());
                    PUMA_HAS_DATE_HEADER = rb_method_boundp(m_resp, id_cdh, 0) != 0;
                    rubun_alias_once(m_resp, ID_ORIG_PUMA_STR_HEADERS, id_sh);
                    rb_define_private_method(
                        m_resp,
                        c"str_headers".as_ptr(),
                        rubun_puma_str_headers as *const c_void,
                        -1,
                    );
                    rubun_rt_protect_method(m_resp, id_sh);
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
            let hooks: [(&[u8], &[u8], *const c_void, c_int, *mut ID); 4] = [
                (
                    b"restore\0",
                    b"_rubun_orig_cs_restore\0",
                    rubun_cs_restore as *const c_void,
                    2,
                    ptr::addr_of_mut!(ID_ORIG_CS_RESTORE),
                ),
                (
                    b"payload\0",
                    b"_rubun_orig_cs_payload\0",
                    rubun_cs_payload as *const c_void,
                    1,
                    ptr::addr_of_mut!(ID_ORIG_CS_PAYLOAD),
                ),
                (
                    b"inbound_flash\0",
                    b"_rubun_orig_cs_inbound_flash\0",
                    rubun_cs_inbound_flash as *const c_void,
                    1,
                    ptr::addr_of_mut!(ID_ORIG_CS_INBOUND_FLASH),
                ),
                (
                    b"commit_flash\0",
                    b"_rubun_orig_cs_commit_flash\0",
                    rubun_cs_commit_flash as *const c_void,
                    2,
                    ptr::addr_of_mut!(ID_ORIG_CS_COMMIT_FLASH),
                ),
            ];
            for (nm, onm, fptr, arity, slot) in hooks {
                let mid = rb_intern(nm.as_ptr() as *const c_char);
                let oid = rb_intern(onm.as_ptr() as *const c_char);
                *slot = oid;
                if rb_method_boundp(sc, mid, 0) != 0 && rb_method_boundp(sc, oid, 0) == 0 {
                    rubun_alias_once(sc, oid, mid);
                    rb_define_singleton_method(m_cs, nm.as_ptr() as *const c_char, fptr, arity);
                    rubun_rt_protect_method(sc, mid);
                }
            }
        }

        // 7. ActionDispatch::Request IP & authority helpers
        let id_req = rb_intern(c"Request".as_ptr());
        if const_ready(m_ad, id_req) {
            let c_req = rb_const_get_at(m_ad, id_req);
            let sc = rb_singleton_class(c_req);
            let shooks: [(&[u8], &[u8], *const c_void, c_int, *mut ID); 3] = [
                (
                    b"trusted_proxy_ip?\0",
                    b"_rubun_orig_req_tpi\0",
                    rubun_req_trusted_proxy_ip as *const c_void,
                    1,
                    ptr::addr_of_mut!(ID_ORIG_REQ_TRUSTED_PROXY),
                ),
                (
                    b"strip_ip_port\0",
                    b"_rubun_orig_req_sip\0",
                    rubun_req_strip_ip_port as *const c_void,
                    1,
                    ptr::addr_of_mut!(ID_ORIG_REQ_STRIP_IP_PORT),
                ),
                (
                    b"resolve_remote_ip\0",
                    b"_rubun_orig_req_rri\0",
                    rubun_req_resolve_remote_ip as *const c_void,
                    -1,
                    ptr::addr_of_mut!(ID_ORIG_REQ_RESOLVE_REMOTE_IP),
                ),
            ];
            for (nm, onm, fptr, arity, slot) in shooks {
                let mid = rb_intern(nm.as_ptr() as *const c_char);
                let oid = rb_intern(onm.as_ptr() as *const c_char);
                *slot = oid;
                if rb_method_boundp(sc, mid, 0) != 0 && rb_method_boundp(sc, oid, 0) == 0 {
                    rubun_alias_once(sc, oid, mid);
                    rb_define_singleton_method(c_req, nm.as_ptr() as *const c_char, fptr, arity);
                    rubun_rt_protect_method(sc, mid);
                }
            }
            let id_ha = rb_intern(c"host_authority?".as_ptr());
            ID_ORIG_REQ_HOST_AUTHORITY = rb_intern(c"_rubun_orig_req_ha".as_ptr());
            if rb_method_boundp(c_req, id_ha, 0) != 0
                && rb_method_boundp(c_req, ID_ORIG_REQ_HOST_AUTHORITY, 0) == 0
            {
                rubun_alias_once(c_req, ID_ORIG_REQ_HOST_AUTHORITY, id_ha);
                rb_define_method(
                    c_req,
                    c"host_authority?".as_ptr(),
                    rubun_req_host_authority as *const c_void,
                    1,
                );
                rubun_rt_protect_method(c_req, id_ha);
            }
        }

        // 9. ActionDispatch::Runtime.clock_time & .header_value
        let id_rt = rb_intern(c"Runtime".as_ptr());
        if const_ready(m_ad, id_rt) {
            let m_rt = rb_const_get_at(m_ad, id_rt);
            let sc = rb_singleton_class(m_rt);
            let id_ct = rb_intern(c"clock_time".as_ptr());
            let id_hv = rb_intern(c"header_value".as_ptr());
            ID_ORIG_RUNTIME_CLOCK_TIME = rb_intern(c"_rubun_orig_rt_ct".as_ptr());
            ID_ORIG_RUNTIME_HEADER_VALUE = rb_intern(c"_rubun_orig_rt_hv".as_ptr());
            if rb_method_boundp(sc, id_ct, 0) != 0
                && rb_method_boundp(sc, ID_ORIG_RUNTIME_CLOCK_TIME, 0) == 0
            {
                rubun_alias_once(sc, ID_ORIG_RUNTIME_CLOCK_TIME, id_ct);
                rb_define_singleton_method(
                    m_rt,
                    c"clock_time".as_ptr(),
                    rubun_runtime_clock_time as *const c_void,
                    0,
                );
                rubun_rt_protect_method(sc, id_ct);
            }
            if rb_method_boundp(sc, id_hv, 0) != 0
                && rb_method_boundp(sc, ID_ORIG_RUNTIME_HEADER_VALUE, 0) == 0
            {
                rubun_alias_once(sc, ID_ORIG_RUNTIME_HEADER_VALUE, id_hv);
                rb_define_singleton_method(
                    m_rt,
                    c"header_value".as_ptr(),
                    rubun_runtime_header_value as *const c_void,
                    1,
                );
                rubun_rt_protect_method(sc, id_hv);
            }
        }
    }

    // 3 & 4. ActionController URL helpers & Base#render_content_type_parts
    let id_ac = rb_intern(c"ActionController".as_ptr());
    if const_ready(rb_cObject, id_ac) {
        let m_ac = rb_const_get_at(rb_cObject, id_ac);
        let sc = rb_singleton_class(m_ac);
        let hooks: [(&[u8], &[u8], *const c_void, c_int, *mut ID); 7] = [
            (
                b"find_substr\0",
                b"_rubun_orig_ac_find_substr\0",
                rubun_ac_find_substr as *const c_void,
                2,
                ptr::addr_of_mut!(ID_ORIG_AC_FIND_SUBSTR),
            ),
            (
                b"find_last\0",
                b"_rubun_orig_ac_find_last\0",
                rubun_ac_find_last as *const c_void,
                2,
                ptr::addr_of_mut!(ID_ORIG_AC_FIND_LAST),
            ),
            (
                b"sanitize_location\0",
                b"_rubun_orig_ac_sanitize_loc\0",
                rubun_ac_sanitize_location as *const c_void,
                1,
                ptr::addr_of_mut!(ID_ORIG_AC_SANITIZE_LOC),
            ),
            (
                b"location_host\0",
                b"_rubun_orig_ac_loc_host\0",
                rubun_ac_location_host as *const c_void,
                1,
                ptr::addr_of_mut!(ID_ORIG_AC_LOC_HOST),
            ),
            (
                b"url_port_of\0",
                b"_rubun_orig_ac_url_port_of\0",
                rubun_ac_url_port_of as *const c_void,
                1,
                ptr::addr_of_mut!(ID_ORIG_AC_URL_PORT_OF),
            ),
            (
                b"url_host_without_port\0",
                b"_rubun_orig_ac_url_host_np\0",
                rubun_ac_url_host_without_port as *const c_void,
                1,
                ptr::addr_of_mut!(ID_ORIG_AC_URL_HOST_NOPORT),
            ),
            (
                b"build_host_url\0",
                b"_rubun_orig_ac_build_hurl\0",
                rubun_ac_build_host_url as *const c_void,
                4,
                ptr::addr_of_mut!(ID_ORIG_AC_BUILD_HOST_URL),
            ),
        ];
        for (nm, onm, fptr, arity, slot) in hooks {
            let mid = rb_intern(nm.as_ptr() as *const c_char);
            let oid = rb_intern(onm.as_ptr() as *const c_char);
            *slot = oid;
            if rb_method_boundp(sc, mid, 0) != 0 && rb_method_boundp(sc, oid, 0) == 0 {
                rubun_alias_once(sc, oid, mid);
                rb_define_singleton_method(m_ac, nm.as_ptr() as *const c_char, fptr, arity);
                rubun_rt_protect_method(sc, mid);
            }
        }

        let id_base = rb_intern(c"Base".as_ptr());
        if const_ready(m_ac, id_base) {
            let c_base = rb_const_get_at(m_ac, id_base);
            let id_rct = rb_intern(c"render_content_type_parts".as_ptr());
            ID_ORIG_RENDER_CT_PARTS = rb_intern(c"_rubun_orig_render_ct_parts".as_ptr());
            if rb_method_boundp(c_base, id_rct, 0) != 0
                && rb_method_boundp(c_base, ID_ORIG_RENDER_CT_PARTS, 0) == 0
            {
                rubun_alias_once(c_base, ID_ORIG_RENDER_CT_PARTS, id_rct);
                rb_define_method(
                    c_base,
                    c"render_content_type_parts".as_ptr(),
                    rubun_render_content_type_parts as *const c_void,
                    1,
                );
                rubun_rt_protect_method(c_base, id_rct);
            }
        }
    }

    // 6 & 10. Standalone Rails.application / Rails.env / Rails::MemoryStore#increment_str
    let id_rails = rb_intern(c"Rails".as_ptr());
    if const_ready(rb_cObject, id_rails) {
        let m_rails = rb_const_get_at(rb_cObject, id_rails);
        let id_app_path = rb_intern(c"AppPath".as_ptr());
        if const_ready(m_rails, id_app_path) {
            let sc = rb_singleton_class(m_rails);
            let id_app = rb_intern(c"application".as_ptr());
            let id_env = rb_intern(c"env".as_ptr());
            ID_ORIG_RAILS_APPLICATION = rb_intern(c"_rubun_orig_rails_app".as_ptr());
            ID_ORIG_RAILS_ENV = rb_intern(c"_rubun_orig_rails_env".as_ptr());
            if rb_method_boundp(sc, id_app, 0) != 0
                && rb_method_boundp(sc, ID_ORIG_RAILS_APPLICATION, 0) == 0
            {
                rubun_alias_once(sc, ID_ORIG_RAILS_APPLICATION, id_app);
                rb_define_singleton_method(
                    m_rails,
                    c"application".as_ptr(),
                    rubun_rails_application as *const c_void,
                    0,
                );
                rubun_rt_protect_method(sc, id_app);
            }
            if rb_method_boundp(sc, id_env, 0) != 0
                && rb_method_boundp(sc, ID_ORIG_RAILS_ENV, 0) == 0
            {
                rubun_alias_once(sc, ID_ORIG_RAILS_ENV, id_env);
                rb_define_singleton_method(
                    m_rails,
                    c"env".as_ptr(),
                    rubun_rails_env as *const c_void,
                    0,
                );
                rubun_rt_protect_method(sc, id_env);
            }
        }

        let id_ms = rb_intern(c"MemoryStore".as_ptr());
        if const_ready(m_rails, id_ms) {
            let c_ms = rb_const_get_at(m_rails, id_ms);
            let id_inc = rb_intern(c"increment_str".as_ptr());
            ID_ORIG_MS_INCREMENT_STR = rb_intern(c"_rubun_orig_ms_inc_str".as_ptr());
            if rb_method_boundp(c_ms, id_inc, 0) != 0
                && rb_method_boundp(c_ms, ID_ORIG_MS_INCREMENT_STR, 0) == 0
            {
                rubun_alias_once(c_ms, ID_ORIG_MS_INCREMENT_STR, id_inc);
                rb_define_method(
                    c_ms,
                    c"increment_str".as_ptr(),
                    rubun_ms_increment_str as *const c_void,
                    3,
                );
                rubun_rt_protect_method(c_ms, id_inc);
            }
        }
    }

    // 8. CgiIo fastpaths
    let id_cgi = rb_intern(c"CgiIo".as_ptr());
    if const_ready(rb_cObject, id_cgi) {
        let m_cgi = rb_const_get_at(rb_cObject, id_cgi);
        let sc = rb_singleton_class(m_cgi);
        let hooks: [(&[u8], &[u8], *const c_void, c_int, *mut ID); 3] = [
            (
                b"parse_cookies\0",
                b"_rubun_orig_cgi_parse_cookies\0",
                rubun_cgi_parse_cookies as *const c_void,
                1,
                ptr::addr_of_mut!(ID_ORIG_CGI_PARSE_COOKIES),
            ),
            (
                b"parse_form_into\0",
                b"_rubun_orig_cgi_parse_form_into\0",
                rubun_cgi_parse_form_into as *const c_void,
                2,
                ptr::addr_of_mut!(ID_ORIG_CGI_PARSE_FORM_INTO),
            ),
            (
                b"parse_request\0",
                b"_rubun_orig_cgi_parse_request\0",
                rubun_cgi_parse_request as *const c_void,
                2,
                ptr::addr_of_mut!(ID_ORIG_CGI_PARSE_REQUEST),
            ),
        ];
        for (nm, onm, fptr, arity, slot) in hooks {
            let mid = rb_intern(nm.as_ptr() as *const c_char);
            let oid = rb_intern(onm.as_ptr() as *const c_char);
            *slot = oid;
            if rb_method_boundp(sc, mid, 0) != 0 && rb_method_boundp(sc, oid, 0) == 0 {
                rubun_alias_once(sc, oid, mid);
                rb_define_singleton_method(m_cgi, nm.as_ptr() as *const c_char, fptr, arity);
                rubun_rt_protect_method(sc, mid);
            }
        }
    }

    rubun_installing = prev;
}
