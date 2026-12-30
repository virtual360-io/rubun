#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_wave33.rs — Wave 83 Generic Puma Wire / Static File / Conditional GET / MIME / Unicode Fastpaths
 *
 * 100% generic Ruby / Puma / Rack / standalone-runtime / Marcel accelerations,
 * strictly guarded by class/method watchpoints, fork safety, GC-compaction-safe
 * rooting, and stat(dev, ino, mtime_ns, size) freshness validation:
 *
 *   1. `Puma::Response#handle_request` (ThrusterCache pre-formatted HTTP/1.1 wire
 *      fastpath writing straight to plain TCPSocket fd via non-blocking send())
 *      + `Puma::Response#prepare_response` single-write fastpath for single-chunk
 *      String Array bodies (< 256 KiB) avoiding redundant TCP_INFO / TCP_CORK
 *      syscalls and IOBuffer copies.
 *   2. `Puma::Client#reset` & `Puma::Client#eagerly_finish` (eliminates redundant
 *      poll(0) syscall before non-blocking recv()).
 *   3. `ActionController::Base#expires_in`, `#stale?`, `#send_file`, `#send_data`,
 *      `.content_disposition` (stat-validated bounded file-body LRU cache in a
 *      GC-rooted slot pool, native SHA-256 ETag, TLS cached UTC httpdate).
 *   4. `Marcel::MimeType.for(name:)` dynamically synced with `Marcel::Magic::EXTENSIONS`.
 *   5. `String#unicode_normalize` 7-bit ASCII no-op fastpath.
 */

use crate::core_rt::*;
use crate::fast_rails::fast_skipped;
use crate::fast_wave17::{
    bytes_to_hex, hs_find_ascii_index, sha256_finish_from, tc_is_stock_middleware_nonempty83,
    tc_try_puma_wire_hit83, C_CACHE_CONTROL_STORE67, C_HEADER_STORE, FSTR_CACHE_CONTROL,
    FSTR_CC_LOWER, FSTR_ETAG, FSTR_ETAG_LOWER, FSTR_LAST_MODIFIED, FSTR_NO_CACHE, IV_AC_BODY,
    IV_AC_CACHE_CONTROL67, IV_AC_CONTENT_TYPE, IV_AC_HEADERS, IV_AC_STATUS, IV_CC_BOOLS67,
    IV_CC_EXTRAS67, IV_CC_MAX_AGE83, IV_CC_SIE83, IV_CC_SWR83, IV_HS_KEYS, IV_HS_LOWER,
    IV_HS_VALS, SHA256_H0,
};
use crate::fast_wave30::{
    cached_http_date_header_bytes, call_orig_um0, call_orig_um2, call_orig_um_kw, const_ready,
    illegal_header_key_bytes, illegal_header_value_bytes, install_own_hook, install_own_hook_fast,
    is_ascii_str, pin_fstr, puma_status_phrase, request_has_close_bytes, C_RACK_HEADERS,
    H_PUMA_STATUS_CODES, IV_PUMA_DATE_HEADER, IV_PUMA_QUEUE_REQUESTS, PUMA_HAS_DATE_HEADER,
};
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

#[cfg(target_os = "linux")]
pub(crate) const SEND_NONBLOCK_FLAGS: c_int = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
#[cfg(not(target_os = "linux"))]
pub(crate) const SEND_NONBLOCK_FLAGS: c_int = libc::MSG_DONTWAIT;

/* ============================================================================
 * Thread-Local Scratch Buffer (unwind-safe take/drop guard — never panics across FFI)
 * ============================================================================ */

thread_local! {
    static TL_WIRE_BUF83: RefCell<Option<Vec<u8>>> = RefCell::new(Some(Vec::with_capacity(4096)));
    static TL_HTTPDATE_CACHE83: Cell<(i64, [u8; 29])> = const { Cell::new((-1, [0u8; 29])) };
}

pub(crate) struct WireBufGuard83 {
    buf: Option<Vec<u8>>,
}

impl WireBufGuard83 {
    #[inline]
    pub(crate) fn take() -> Self {
        let mut v = TL_WIRE_BUF83
            .try_with(|cell| cell.try_borrow_mut().ok().and_then(|mut opt| opt.take()))
            .ok()
            .flatten()
            .unwrap_or_else(|| Vec::with_capacity(4096));
        v.clear();
        Self { buf: Some(v) }
    }

    #[inline]
    pub(crate) fn get_mut(&mut self) -> &mut Vec<u8> {
        self.buf.as_mut().unwrap()
    }
}

impl Drop for WireBufGuard83 {
    fn drop(&mut self) {
        if let Some(mut v) = self.buf.take() {
            if v.capacity() <= 512 * 1024 {
                v.clear();
                let _ = TL_WIRE_BUF83.try_with(|cell| {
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

const HTTP_DAYS83: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const HTTP_MONTHS83: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

#[inline]
fn format_httpdate_utc83(sec: i64) -> [u8; 29] {
    TL_HTTPDATE_CACHE83.with(|cell| {
        let (cached_sec, cached_buf) = cell.get();
        if cached_sec == sec {
            return cached_buf;
        }
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let t = sec as libc::time_t;
        unsafe { libc::gmtime_r(&t, &mut tm) };
        let wday = (tm.tm_wday as usize).min(6);
        let mon = (tm.tm_mon as usize).min(11);
        let year = tm.tm_year + 1900;
        let mday = tm.tm_mday;
        let hour = tm.tm_hour;
        let min = tm.tm_min;
        let s = tm.tm_sec;
        let mut out = [0u8; 29];
        // "DDD, DD MMM YYYY HH:MM:SS GMT"
        out[0..3].copy_from_slice(HTTP_DAYS83[wday]);
        out[3] = b',';
        out[4] = b' ';
        out[5] = b'0' + ((mday / 10) as u8);
        out[6] = b'0' + ((mday % 10) as u8);
        out[7] = b' ';
        out[8..11].copy_from_slice(HTTP_MONTHS83[mon]);
        out[11] = b' ';
        out[12] = b'0' + (((year / 1000) % 10) as u8);
        out[13] = b'0' + (((year / 100) % 10) as u8);
        out[14] = b'0' + (((year / 10) % 10) as u8);
        out[15] = b'0' + ((year % 10) as u8);
        out[16] = b' ';
        out[17] = b'0' + ((hour / 10) as u8);
        out[18] = b'0' + ((hour % 10) as u8);
        out[19] = b':';
        out[20] = b'0' + ((min / 10) as u8);
        out[21] = b'0' + ((min % 10) as u8);
        out[22] = b':';
        out[23] = b'0' + ((s / 10) as u8);
        out[24] = b'0' + ((s % 10) as u8);
        out[25..29].copy_from_slice(b" GMT");
        cell.set((sec, out));
        out
    })
}

/* ============================================================================
 * 1. Puma::Response#handle_request & #prepare_response Direct Wire Fastpaths
 * ============================================================================ */

static mut UM_ORIG_PUMA_HANDLE_REQ83: VALUE = QNIL;
static mut UM_ORIG_PUMA_PREPARE_RESP83: VALUE = QNIL;
static mut UM_ORIG_PUMA_CLIENT_RESET83: VALUE = QNIL;
static mut UM_ORIG_PUMA_CLIENT_EAGER83: VALUE = QNIL;
static mut UM_ORIG_PUMA_CLIENT_TRY_FIN83: VALUE = QNIL;
static mut UM_ORIG_PUMA_CLIENT_PROC_ENV83: VALUE = QNIL;
static mut UM_ORIG_PUMA_IO_BUF_RESET83: VALUE = QNIL;

pub(crate) static mut C_PUMA_CLIENT83: VALUE = QNIL;
pub(crate) static mut C_PUMA_IO_BUF83: VALUE = QNIL;
static mut V_PUMA_EMPTY_BODY83: VALUE = QNIL;
pub(crate) static mut E_PUMA_CONN_ERR83: VALUE = QNIL;
static mut E_PUMA_PARSER_ERR83: VALUE = QNIL;
static mut E_PUMA_PARSER_ERR501_83: VALUE = QNIL;
pub(crate) static mut C_TCP_SOCKET83: VALUE = QNIL;

pub(crate) static mut SYM_KEEP_ALIVE83: VALUE = QNIL;
pub(crate) static mut SYM_CLOSE83: VALUE = QNIL;
pub(crate) static mut SYM_RUN83: VALUE = QNIL;
pub(crate) static mut SYM_ANY83: VALUE = QNIL;
static mut SYM_FULL_HIJACK83: VALUE = QNIL;

pub(crate) static mut IV_PUMA_APP83: ID = 0;
pub(crate) static mut IV_PUMA_EARLY_HINTS83: ID = 0;
pub(crate) static mut IV_PUMA_STATUS83: ID = 0;
pub(crate) static mut IV_PUMA_ENABLE_KA83: ID = 0;
pub(crate) static mut IV_PUMA_MAX_KA83: ID = 0;

pub(crate) static mut IV_CL_IO83: ID = 0;
pub(crate) static mut IV_CL_ENV83: ID = 0;
static mut IV_CL_PROTO_ENV83: ID = 0;
pub(crate) static mut IV_CL_IO_BUF83: ID = 0;
static mut IV_CL_PARSER83: ID = 0;
pub(crate) static mut IV_CL_READ_HEADER83: ID = 0;
pub(crate) static mut IV_CL_READ_PROXY83: ID = 0;
static mut IV_CL_EXPECT_PROXY83: ID = 0;
pub(crate) static mut IV_CL_PARSED_BYTES83: ID = 0;
pub(crate) static mut IV_CL_READY83: ID = 0;
static mut IV_CL_BODY83: ID = 0;
static mut IV_CL_EMPTY_RACK_INPUT83: ID = 0;
static mut IV_CL_BODY_REMAIN83: ID = 0;
static mut IV_CL_BODY_READ_START83: ID = 0;
static mut IV_CL_CHUNKED_BODY83: ID = 0;
static mut IV_CL_PEERIP83: ID = 0;
static mut IV_CL_REMOTE_ADDR_HDR83: ID = 0;
static mut IV_CL_ENV_SET_HTTP_VER83: ID = 0;
pub(crate) static mut IV_CL_SUPP_METHODS83: ID = 0;
static mut IV_CL_IN_LAST_CHUNK83: ID = 0;
static mut IV_CL_CL_LIMIT_EXC83: ID = 0;
static mut IV_CL_ERR_STATUS83: ID = 0;
pub(crate) static mut IV_CL_HEADER_DEADLINE83: ID = 0;
pub(crate) static mut IV_CL_REQ_SERVED83: ID = 0;
pub(crate) static mut IV_CL_HIJACKED83: ID = 0;
static mut IV_CL_HIJACK_PROC83: ID = 0;
pub(crate) static mut IV_CL_PENDING_WRITE83: ID = 0;
pub(crate) static mut IV_CL_BUFFER83: ID = 0;
pub(crate) static mut IV_CL_BYTES_READ83: ID = 0;

static mut ID_FAST_WRITE_STR83: ID = 0;
pub(crate) static mut ID_RESET83: ID = 0;
pub(crate) static mut ID_LENGTH83: ID = 0;
static mut ID_PARSER_EXEC83: ID = 0;
static mut ID_PARSER_EXECUTE_RAW83: ID = 0;
static mut ID_PARSER_BODY83: ID = 0;
static mut ID_PARSER_FINISHED83: ID = 0;
static mut ID_PROCESS_ENV_BODY83: ID = 0;
static mut ID_METHOD83: ID = 0;
static mut ID_TO_PROC83: ID = 0;

pub(crate) static mut FSTR_SERVER_PROTOCOL83: VALUE = QNIL;
pub(crate) static mut FSTR_HTTP_CONNECTION83: VALUE = QNIL;
static mut FSTR_REQUEST_METHOD83: VALUE = QNIL;
static mut FSTR_REQUEST_URI83: VALUE = QNIL;
static mut FSTR_REQUEST_PATH83: VALUE = QNIL;
static mut FSTR_PATH_INFO83: VALUE = QNIL;
static mut FSTR_HTTP_HOST83: VALUE = QNIL;
static mut FSTR_SERVER_NAME83: VALUE = QNIL;
static mut FSTR_SERVER_PORT83: VALUE = QNIL;
static mut FSTR_REMOTE_ADDR83: VALUE = QNIL;
static mut FSTR_HTTP_VERSION83: VALUE = QNIL;
static mut FSTR_PUMA_SOCKET83: VALUE = QNIL;
static mut FSTR_HTTPS_KEY83: VALUE = QNIL;
static mut FSTR_HTTP_XFP83: VALUE = QNIL;
static mut FSTR_HTTP_XFS83: VALUE = QNIL;
static mut FSTR_HTTP_XFSSL83: VALUE = QNIL;
static mut FSTR_HTTP_TE83: VALUE = QNIL;
static mut FSTR_CONTENT_LEN83: VALUE = QNIL;
static mut FSTR_HTTP_EXPECT83: VALUE = QNIL;
static mut FSTR_HTTP_COMMA_CL83: VALUE = QNIL;
static mut FSTR_HTTP_COMMA_TE83: VALUE = QNIL;
static mut FSTR_HIJACK_P83: VALUE = QNIL;
static mut FSTR_HIJACK83: VALUE = QNIL;
static mut FSTR_RACK_INPUT83: VALUE = QNIL;
static mut FSTR_RACK_URL_SCHEME83: VALUE = QNIL;
pub(crate) static mut FSTR_RACK_AFTER_REPLY83: VALUE = QNIL;
pub(crate) static mut FSTR_RACK_RESP_FINISHED83: VALUE = QNIL;
static mut FSTR_PUMA_BODY_WAIT83: VALUE = QNIL;
static mut FSTR_PORT_80_83: VALUE = QNIL;
static mut FSTR_PORT_443_83: VALUE = QNIL;
static mut FSTR_HTTP_83: VALUE = QNIL;
static mut FSTR_HTTPS_83: VALUE = QNIL;
static mut FSTR_CLOSE_83: VALUE = QNIL;

/// Writes `wire` to plain TCPSocket `fd` via one non-blocking `libc::send`.
/// Falls back to Puma's `fast_write_str` on partial write or EAGAIN/EWOULDBLOCK;
/// raises `Puma::ConnectionError` on fatal socket write error (exact Puma parity).
#[inline]
unsafe fn send_wire_bytes_or_fallback83(
    server: VALUE,
    socket: VALUE,
    fd: c_int,
    wire: &[u8],
) {
    let total = wire.len();
    if total == 0 {
        return;
    }
    let written = libc::send(
        fd,
        wire.as_ptr() as *const c_void,
        total,
        SEND_NONBLOCK_FLAGS,
    );
    if written == total as isize {
        return;
    }
    if written > 0 {
        let rem = &wire[written as usize..];
        let s = rb_str_new(rem.as_ptr() as *const c_char, rem.len() as c_long);
        let av = [socket, s];
        rb_funcallv(server, ID_FAST_WRITE_STR83, 2, av.as_ptr());
        return;
    }
    let err = rubun_shim_errno();
    if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
        let s = rb_str_new(wire.as_ptr() as *const c_char, total as c_long);
        let av = [socket, s];
        rb_funcallv(server, ID_FAST_WRITE_STR83, 2, av.as_ptr());
        return;
    }
    if !nil_p(E_PUMA_CONN_ERR83) {
        rb_raise(E_PUMA_CONN_ERR83, c"Socket timeout writing data".as_ptr());
    }
    let s = rb_str_new(wire.as_ptr() as *const c_char, total as c_long);
    let av = [socket, s];
    rb_funcallv(server, ID_FAST_WRITE_STR83, 2, av.as_ptr());
}

thread_local! {
    static TL_LAST_REQ_TC_HIT84: Cell<bool> = const { Cell::new(false) };
}

#[inline]
pub(crate) fn set_last_req_tc_hit84(v: bool) {
    TL_LAST_REQ_TC_HIT84.with(|c| c.set(v));
}

#[inline]
pub(crate) fn take_last_req_tc_hit84() -> bool {
    TL_LAST_REQ_TC_HIT84.with(|c| c.replace(false))
}

unsafe extern "C" fn rubun_puma_handle_request83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    // Puma 8.2+: (processor, client, requests) = 3 args; Puma 6/7: (client, requests) = 2 args.
    if (argc == 3 || argc == 2) && rb_keyword_given_p() == 0 {
        let app = rb_ivar_get(self_val, IV_PUMA_APP83);
        if tc_is_stock_middleware_nonempty83(app)
            && !rtest(rb_ivar_get(self_val, IV_PUMA_EARLY_HINTS83))
            && rb_ivar_get(self_val, IV_PUMA_STATUS83) == SYM_RUN83
            && rtest(rb_ivar_get(self_val, IV_PUMA_QUEUE_REQUESTS))
        {
            let client = if argc == 3 { *argv.add(1) } else { *argv };
            if !special_const_p(client)
                && rbasic_class(client) == C_PUMA_CLIENT83
                && nil_p(rb_ivar_get(client, IV_CL_PENDING_WRITE83))
                && !rtest(rb_ivar_get(client, IV_CL_HIJACKED83))
            {
                let socket = rb_ivar_get(client, IV_CL_IO83);
                if !special_const_p(socket) && rbasic_class(socket) == C_TCP_SOCKET83 {
                    let fd = rubun_shim_io_fd(socket);
                    if fd >= 0 {
                        let env = rb_ivar_get(client, IV_CL_ENV83);
                        let hooks_empty = if exact_hash_p(env) {
                            let ar = rb_hash_lookup2(env, FSTR_RACK_AFTER_REPLY83, QNIL);
                            let rf = rb_hash_lookup2(env, FSTR_RACK_RESP_FINISHED83, QNIL);
                            (nil_p(ar) || (exact_ary_p(ar) && rarray_len(ar) == 0))
                                && (nil_p(rf) || (exact_ary_p(rf) && rarray_len(rf) == 0))
                        } else {
                            false
                        };
                        if hooks_empty {
                            let proto_v = rb_hash_lookup2(env, FSTR_SERVER_PROTOCOL83, QNIL);
                            if exact_str_p(proto_v)
                                && std::slice::from_raw_parts(
                                    rstring_ptr(proto_v),
                                    rstring_len(proto_v) as usize,
                                ) == b"HTTP/1.1"
                            {
                                let conn_v = rb_hash_lookup2(env, FSTR_HTTP_CONNECTION83, QNIL);
                                let conn_ok = nil_p(conn_v) || exact_str_p(conn_v);
                                if conn_ok {
                                    let conn_b: &[u8] = if exact_str_p(conn_v) {
                                        std::slice::from_raw_parts(
                                            rstring_ptr(conn_v),
                                            rstring_len(conn_v) as usize,
                                        )
                                    } else {
                                        b""
                                    };
                                    let req_served = rb_ivar_get(client, IV_CL_REQ_SERVED83);
                                    let max_ka = rb_ivar_get(self_val, IV_PUMA_MAX_KA83);
                                    let force_ka = rtest(rb_ivar_get(self_val, IV_PUMA_ENABLE_KA83))
                                        && fixnum_p(req_served)
                                        && fixnum_p(max_ka)
                                        && fix2long(req_served) < fix2long(max_ka);
                                    let keep_alive = force_ka && !request_has_close_bytes(conn_b);
                                    let date_on = PUMA_HAS_DATE_HEADER
                                        && rtest(rb_ivar_get(self_val, IV_PUMA_DATE_HEADER));

                                    let mut guard = WireBufGuard83::take();
                                    let hit = tc_try_puma_wire_hit83(
                                        env,
                                        date_on,
                                        keep_alive,
                                        guard.get_mut(),
                                    );
                                    if hit {
                                        // Release TLS buffer via guard drop even if send raises ConnectionError!
                                        let len = guard.get_mut().len();
                                        let ptr = guard.get_mut().as_ptr();
                                        let written = libc::send(
                                            fd,
                                            ptr as *const c_void,
                                            len,
                                            SEND_NONBLOCK_FLAGS,
                                        );
                                        if written == len as isize {
                                            drop(guard);
                                            if keep_alive {
                                                set_last_req_tc_hit84(true);
                                                return SYM_KEEP_ALIVE83;
                                            }
                                            return SYM_CLOSE83;
                                        }
                                        // Partial write / EAGAIN / error: copy out before dropping guard & calling Ruby
                                        let rem_str = if written > 0 {
                                            let rem = &guard.get_mut()[written as usize..];
                                            Some(rb_str_new(
                                                rem.as_ptr() as *const c_char,
                                                rem.len() as c_long,
                                            ))
                                        } else {
                                            let err = rubun_shim_errno();
                                            if err == libc::EAGAIN
                                                || err == libc::EWOULDBLOCK
                                                || err == libc::EINTR
                                            {
                                                Some(rb_str_new(
                                                    ptr as *const c_char,
                                                    len as c_long,
                                                ))
                                            } else {
                                                None
                                            }
                                        };
                                        drop(guard);
                                        if let Some(s) = rem_str {
                                            let av = [socket, s];
                                            rb_funcallv(
                                                self_val,
                                                ID_FAST_WRITE_STR83,
                                                2,
                                                av.as_ptr(),
                                            );
                                            return if keep_alive {
                                                SYM_KEEP_ALIVE83
                                            } else {
                                                SYM_CLOSE83
                                            };
                                        }
                                        if !nil_p(E_PUMA_CONN_ERR83) {
                                            rb_raise(
                                                E_PUMA_CONN_ERR83,
                                                c"Socket timeout writing data".as_ptr(),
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
    call_orig_um_kw(UM_ORIG_PUMA_HANDLE_REQ83, self_val, argc, argv)
}

struct PrepRespHdrCtx83<'a> {
    buf: &'a mut Vec<u8>,
    has_cl: bool,
    cl_val: i64,
    has_date: bool,
    bail: bool,
}

unsafe extern "C" fn prep_resp_hdr_cb83(k: VALUE, vs: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut PrepRespHdrCtx83);
    if !exact_str_p(k) {
        ctx.bail = true;
        return 1;
    }
    let kb = std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize);
    if !is_ascii_str(k, kb) {
        ctx.bail = true;
        return 1;
    }
    if illegal_header_key_bytes(kb) {
        return 0;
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
        if exact_str_p(vs) {
            let vb = std::slice::from_raw_parts(rstring_ptr(vs), rstring_len(vs) as usize);
            if illegal_header_value_bytes(vb) {
                return 0;
            }
            if !vb.is_empty() && vb.len() <= 18 && vb.iter().all(|b| b.is_ascii_digit()) {
                let mut acc: i64 = 0;
                for &d in vb {
                    acc = acc * 10 + (d - b'0') as i64;
                }
                ctx.has_cl = true;
                ctx.cl_val = acc;
                return 0;
            }
        }
        ctx.bail = true;
        return 1;
    }
    if lower == b"transfer-encoding" || lower == b"rack.hijack" {
        ctx.bail = true;
        return 1;
    }
    if lower == b"date" {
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
            ctx.bail = true;
            return 1;
        }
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

/// Wave 83: Single-write fastpath for `Puma::Response#prepare_response(status, headers, res_body, requests, client)`
/// on plain TCPSocket HTTP/1.1 single-chunk `< 256 KiB` Array bodies (eliminates redundant
/// `getsockopt(TCP_INFO)`, `setsockopt(TCP_CORK)` x2, `io_buffer` copies, and `resp_info` Hash
/// on uncached / SAML SSO / dynamic responses too!).
unsafe extern "C" fn rubun_puma_prepare_response83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 5 && rb_keyword_given_p() == 0 {
        let status_v = *argv;
        let headers = *argv.add(1);
        let res_body = *argv.add(2);
        let client = *argv.add(4);

        let headers_ok = exact_hash_p(headers)
            || (!nil_p(C_RACK_HEADERS)
                && !special_const_p(headers)
                && rbasic_class(headers) == C_RACK_HEADERS);

        if fixnum_p(status_v)
            && headers_ok
            && exact_ary_p(res_body)
            && !special_const_p(client)
            && rbasic_class(client) == C_PUMA_CLIENT83
            && rb_ivar_get(self_val, IV_PUMA_STATUS83) == SYM_RUN83
            && rtest(rb_ivar_get(self_val, IV_PUMA_QUEUE_REQUESTS))
            && nil_p(rb_ivar_get(client, IV_CL_PENDING_WRITE83))
        {
            let status = fix2long(status_v);
            let blen_ary = rarray_len(res_body);
            let is_no_body_status = status < 200 || status == 204 || status == 205 || status == 304;
            let body_str_opt: Option<VALUE> = if blen_ary == 0 {
                Some(QNIL)
            } else if blen_ary == 1 {
                let b0 = rarray_aref(res_body, 0);
                if exact_str_p(b0) && (rstring_len(b0) as usize) < (256 * 1024) {
                    Some(b0)
                } else {
                    None
                }
            } else {
                None
            };

            if status >= 200 && status <= 599 && body_str_opt.is_some() {
                let socket = rb_ivar_get(client, IV_CL_IO83);
                if !special_const_p(socket) && rbasic_class(socket) == C_TCP_SOCKET83 {
                    let fd = rubun_shim_io_fd(socket);
                    if fd >= 0 {
                        let env = rb_ivar_get(client, IV_CL_ENV83);
                        if exact_hash_p(env) {
                            let proto_v = rb_hash_lookup2(env, FSTR_SERVER_PROTOCOL83, QNIL);
                            let method_v = rb_hash_lookup2(env, FSTR_REQUEST_METHOD83, QNIL);
                            let conn_v = rb_hash_lookup2(env, FSTR_HTTP_CONNECTION83, QNIL);
                            let proto_11 = exact_str_p(proto_v)
                                && std::slice::from_raw_parts(
                                    rstring_ptr(proto_v),
                                    rstring_len(proto_v) as usize,
                                ) == b"HTTP/1.1";
                            let conn_ok = nil_p(conn_v) || exact_str_p(conn_v);
                            if proto_11 && conn_ok && exact_str_p(method_v) {
                                let is_head = std::slice::from_raw_parts(
                                    rstring_ptr(method_v),
                                    rstring_len(method_v) as usize,
                                ) == b"HEAD";
                                let no_body = is_head || is_no_body_status;
                                let conn_b: &[u8] = if exact_str_p(conn_v) {
                                    std::slice::from_raw_parts(
                                        rstring_ptr(conn_v),
                                        rstring_len(conn_v) as usize,
                                    )
                                } else {
                                    b""
                                };
                                let req_served = rb_ivar_get(client, IV_CL_REQ_SERVED83);
                                let max_ka = rb_ivar_get(self_val, IV_PUMA_MAX_KA83);
                                let force_ka = rtest(rb_ivar_get(self_val, IV_PUMA_ENABLE_KA83))
                                    && fixnum_p(req_served)
                                    && fixnum_p(max_ka)
                                    && fix2long(req_served) < fix2long(max_ka);
                                let keep_alive = force_ka && !request_has_close_bytes(conn_b);
                                let date_on = PUMA_HAS_DATE_HEADER
                                    && rtest(rb_ivar_get(self_val, IV_PUMA_DATE_HEADER));

                                let body_v = body_str_opt.unwrap();
                                let body_bytes_len = if nil_p(body_v) {
                                    0usize
                                } else {
                                    rstring_len(body_v) as usize
                                };

                                let mut guard = WireBufGuard83::take();
                                let bailed = {
                                    let buf = guard.get_mut();
                                    buf.reserve(512 + if no_body { 0 } else { body_bytes_len });
                                    if status == 200 {
                                        buf.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
                                    } else {
                                        buf.extend_from_slice(b"HTTP/1.1 ");
                                        let mut nbuf = [0u8; 24];
                                        buf.extend_from_slice(fmt_i64_bytes(status, &mut nbuf));
                                        buf.push(b' ');
                                        if let Some(phrase) = puma_status_phrase(status) {
                                            buf.extend_from_slice(phrase);
                                        } else if !nil_p(H_PUMA_STATUS_CODES) {
                                            let pv =
                                                rb_hash_lookup2(H_PUMA_STATUS_CODES, status_v, QNIL);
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
                                    }

                                    let mut ctx = PrepRespHdrCtx83 {
                                        buf,
                                        has_cl: false,
                                        cl_val: 0,
                                        has_date: false,
                                        bail: false,
                                    };
                                    rb_hash_foreach(
                                        headers,
                                        prep_resp_hdr_cb83,
                                        &mut ctx as *mut PrepRespHdrCtx83 as VALUE,
                                    );
                                    if ctx.bail {
                                        true
                                    } else {
                                        if date_on && !ctx.has_date && status >= 200 {
                                            let d = cached_http_date_header_bytes();
                                            ctx.buf.extend_from_slice(&d);
                                        }
                                        if !keep_alive {
                                            ctx.buf.extend_from_slice(b"connection: close\r\n");
                                        }
                                        let emit_cl = if no_body {
                                            if status == 204 || status == 304 {
                                                ctx.has_cl && status != 204
                                            } else {
                                                true
                                            }
                                        } else {
                                            true
                                        };
                                        if emit_cl {
                                            let cl = if ctx.has_cl {
                                                ctx.cl_val
                                            } else {
                                                body_bytes_len as i64
                                            };
                                            ctx.buf.extend_from_slice(b"content-length: ");
                                            let mut nbuf = [0u8; 24];
                                            ctx.buf.extend_from_slice(fmt_i64_bytes(cl, &mut nbuf));
                                            ctx.buf.extend_from_slice(b"\r\n");
                                        }
                                        ctx.buf.extend_from_slice(b"\r\n");
                                        if !no_body && body_bytes_len > 0 {
                                            ctx.buf.extend_from_slice(std::slice::from_raw_parts(
                                                rstring_ptr(body_v),
                                                body_bytes_len,
                                            ));
                                        }
                                        false
                                    }
                                };

                                if !bailed {
                                    let len = guard.get_mut().len();
                                    let ptr = guard.get_mut().as_ptr();
                                    let written = libc::send(
                                        fd,
                                        ptr as *const c_void,
                                        len,
                                        SEND_NONBLOCK_FLAGS,
                                    );
                                    if written == len as isize {
                                        drop(guard);
                                        return if keep_alive {
                                            SYM_KEEP_ALIVE83
                                        } else {
                                            SYM_CLOSE83
                                        };
                                    }
                                    let rem_str = if written > 0 {
                                        let rem = &guard.get_mut()[written as usize..];
                                        Some(rb_str_new(
                                            rem.as_ptr() as *const c_char,
                                            rem.len() as c_long,
                                        ))
                                    } else {
                                        let err = rubun_shim_errno();
                                        if err == libc::EAGAIN
                                            || err == libc::EWOULDBLOCK
                                            || err == libc::EINTR
                                        {
                                            Some(rb_str_new(ptr as *const c_char, len as c_long))
                                        } else {
                                            None
                                        }
                                    };
                                    drop(guard);
                                    if let Some(s) = rem_str {
                                        let av = [socket, s];
                                        rb_funcallv(self_val, ID_FAST_WRITE_STR83, 2, av.as_ptr());
                                        return if keep_alive {
                                            SYM_KEEP_ALIVE83
                                        } else {
                                            SYM_CLOSE83
                                        };
                                    }
                                    if !nil_p(E_PUMA_CONN_ERR83) {
                                        rb_raise(
                                            E_PUMA_CONN_ERR83,
                                            c"Socket timeout writing data".as_ptr(),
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
    call_orig_um_kw(UM_ORIG_PUMA_PREPARE_RESP83, self_val, argc, argv)
}

/* ============================================================================
 * 2. Puma::Client#reset & #eagerly_finish Fastpaths
 * ============================================================================ */

#[inline]
pub(crate) unsafe fn puma_io_buffer_reset_fast83(io_buf: VALUE) {
    if !special_const_p(io_buf)
        && rbasic_class(io_buf) == C_PUMA_IO_BUF83
        && rb_funcallv(io_buf, ID_LENGTH83, 0, ptr::null()) == long2fix(0)
    {
        return;
    }
    if !nil_p(io_buf) {
        rb_funcallv(io_buf, ID_RESET83, 0, ptr::null());
    }
}

unsafe extern "C" fn rubun_puma_io_buffer_reset83(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val)
        && rbasic_class(self_val) == C_PUMA_IO_BUF83
        && rb_funcallv(self_val, ID_LENGTH83, 0, ptr::null()) == long2fix(0)
    {
        return long2fix(0);
    }
    call_orig_um0(UM_ORIG_PUMA_IO_BUF_RESET83, self_val)
}

#[inline]
pub(crate) unsafe fn puma_client_reset_fast83(client: VALUE) -> bool {
    if !special_const_p(client) && rbasic_class(client) == C_PUMA_CLIENT83 {
        let proto_env = rb_ivar_get(client, IV_CL_PROTO_ENV83);
        let parser = rb_ivar_get(client, IV_CL_PARSER83);
        let io_buf = rb_ivar_get(client, IV_CL_IO_BUF83);
        if exact_hash_p(proto_env) && !nil_p(parser) && !nil_p(io_buf) {
            rb_funcallv(parser, ID_RESET83, 0, ptr::null());
            if rb_funcallv(io_buf, ID_LENGTH83, 0, ptr::null()) != long2fix(0) {
                rb_funcallv(io_buf, ID_RESET83, 0, ptr::null());
            }
            rb_ivar_set(client, IV_CL_READ_HEADER83, QTRUE);
            let exp_proxy = rb_ivar_get(client, IV_CL_EXPECT_PROXY83);
            let req_served = rb_ivar_get(client, IV_CL_REQ_SERVED83);
            let read_proxy = if rtest(exp_proxy) && req_served == long2fix(0) {
                QTRUE
            } else {
                QFALSE
            };
            rb_ivar_set(client, IV_CL_READ_PROXY83, read_proxy);
            rb_ivar_set(client, IV_CL_ENV83, rb_hash_dup(proto_env));
            rb_ivar_set(client, IV_CL_PARSED_BYTES83, long2fix(0));
            rb_ivar_set(client, IV_CL_READY83, QFALSE);
            rb_ivar_set(client, IV_CL_BODY_REMAIN83, long2fix(0));
            if rtest(rb_ivar_get(client, IV_CL_REMOTE_ADDR_HDR83)) {
                rb_ivar_set(client, IV_CL_PEERIP83, QNIL);
            }
            rb_ivar_set(client, IV_CL_IN_LAST_CHUNK83, QFALSE);
            rb_ivar_set(client, IV_CL_CL_LIMIT_EXC83, QNIL);
            rb_ivar_set(client, IV_CL_ERR_STATUS83, QNIL);
            rb_ivar_set(client, IV_CL_HEADER_DEADLINE83, QNIL);
            return true;
        }
    }
    false
}

unsafe extern "C" fn rubun_puma_client_reset83(self_val: VALUE) -> VALUE {
    if puma_client_reset_fast83(self_val) {
        return QNIL;
    }
    call_orig_um0(UM_ORIG_PUMA_CLIENT_RESET83, self_val)
}

unsafe extern "C" fn env_has_comma_http_hdr_cb83(k: VALUE, _v: VALUE, arg: VALUE) -> c_int {
    let found = &mut *(arg as *mut bool);
    if exact_str_p(k) {
        let kb = std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize);
        if kb.len() > 5 && &kb[..5] == b"HTTP_" && kb[5..].contains(&b',') {
            *found = true;
            return 1;
        }
    } else {
        *found = true;
        return 1;
    }
    0
}

/// Fused C implementation of `Puma::Client#process_env_body` (`validate_env` + `setup_body`
/// + `normalize_env` + `req_env_post_parse` + `set_ready`) for standard bodyless HTTP/1.1
/// requests (GET/HEAD/etc.) on established keep-alive connections (`@peerip` cached).
/// Returns `Some(QTRUE)` when handled, `None` to fall back cleanly to Ruby `process_env_body`.
unsafe fn puma_process_env_body_fast83(client: VALUE) -> Option<VALUE> {
    if special_const_p(client)
        || rbasic_class(client) != C_PUMA_CLIENT83
        || nil_p(V_PUMA_EMPTY_BODY83)
    {
        return None;
    }
    if !nil_p(rb_ivar_get(client, IV_CL_ERR_STATUS83))
        || !nil_p(rb_ivar_get(client, IV_CL_REMOTE_ADDR_HDR83))
    {
        return None;
    }
    let peerip = rb_ivar_get(client, IV_CL_PEERIP83);
    if !exact_str_p(peerip) || rstring_len(peerip) == 0 {
        return None;
    }
    let env = rb_ivar_get(client, IV_CL_ENV83);
    if !exact_hash_p(env) {
        return None;
    }
    let proto = rb_hash_lookup2(env, FSTR_SERVER_PROTOCOL83, QNIL);
    if !exact_str_p(proto)
        || std::slice::from_raw_parts(rstring_ptr(proto), rstring_len(proto) as usize) != b"HTTP/1.1"
    {
        return None;
    }
    let meth = rb_hash_lookup2(env, FSTR_REQUEST_METHOD83, QNIL);
    let supp = rb_ivar_get(client, IV_CL_SUPP_METHODS83);
    let meth_ok = exact_str_p(meth)
        && (supp == SYM_ANY83
            || (exact_hash_p(supp) && rb_hash_lookup2(supp, meth, QUNDEF) != QUNDEF));
    if !meth_ok {
        return None;
    }
    let host = rb_hash_lookup2(env, FSTR_HTTP_HOST83, QUNDEF);
    if host == QUNDEF || !exact_str_p(host) {
        return None;
    }
    let req_path = rb_hash_lookup2(env, FSTR_REQUEST_PATH83, QNIL);
    if !exact_str_p(req_path) {
        return None;
    }
    let req_uri = rb_hash_lookup2(env, FSTR_REQUEST_URI83, QNIL);
    if exact_str_p(req_uri)
        && std::slice::from_raw_parts(rstring_ptr(req_uri), rstring_len(req_uri) as usize) == b"*"
    {
        return None;
    }
    // Bail on Transfer-Encoding, Content-Length, Expect, HTTPS/peercert, or comma framing headers
    if rb_hash_lookup2(env, FSTR_HTTP_TE83, QUNDEF) != QUNDEF
        || rb_hash_lookup2(env, FSTR_CONTENT_LEN83, QUNDEF) != QUNDEF
        || rb_hash_lookup2(env, FSTR_HTTP_EXPECT83, QUNDEF) != QUNDEF
        || rb_hash_lookup2(env, FSTR_HTTPS_KEY83, QUNDEF) != QUNDEF
        || rb_hash_lookup2(env, FSTR_HTTP_COMMA_CL83, QUNDEF) != QUNDEF
        || rb_hash_lookup2(env, FSTR_HTTP_COMMA_TE83, QUNDEF) != QUNDEF
    {
        return None;
    }
    let mut has_comma_hdr = false;
    rb_hash_foreach(
        env,
        env_has_comma_http_hdr_cb83,
        &mut has_comma_hdr as *mut bool as VALUE,
    );
    if has_comma_hdr {
        return None;
    }

    // Read @parser.body
    let parser = rb_ivar_get(client, IV_CL_PARSER83);
    if nil_p(parser) {
        return None;
    }
    let parser_body = rb_funcallv(parser, ID_PARSER_BODY83, 0, ptr::null());
    if !exact_str_p(parser_body) {
        return None;
    }

    // 1. setup_body (bodyless fastpath)
    rb_ivar_set(client, IV_CL_READ_HEADER83, QFALSE);
    rb_ivar_set(client, IV_CL_CHUNKED_BODY83, QFALSE);
    rb_ivar_set(
        client,
        IV_CL_BUFFER83,
        if rstring_len(parser_body) == 0 {
            QNIL
        } else {
            parser_body
        },
    );
    rb_ivar_set(client, IV_CL_BODY83, V_PUMA_EMPTY_BODY83);
    rb_ivar_set(client, IV_CL_BODY_READ_START83, QNIL);

    // 2. normalize_env
    let is_https = {
        let xfp = rb_hash_lookup2(env, FSTR_HTTP_XFP83, QNIL);
        let xfs = rb_hash_lookup2(env, FSTR_HTTP_XFS83, QNIL);
        let xfssl = rb_hash_lookup2(env, FSTR_HTTP_XFSSL83, QNIL);
        (exact_str_p(xfp)
            && std::slice::from_raw_parts(rstring_ptr(xfp), rstring_len(xfp) as usize)
                .starts_with(b"https"))
            || (exact_str_p(xfs)
                && std::slice::from_raw_parts(rstring_ptr(xfs), rstring_len(xfs) as usize)
                    == b"https")
            || (exact_str_p(xfssl)
                && std::slice::from_raw_parts(rstring_ptr(xfssl), rstring_len(xfssl) as usize)
                    == b"on")
    };
    let default_port = if is_https { FSTR_PORT_443_83 } else { FSTR_PORT_80_83 };

    let hb = std::slice::from_raw_parts(rstring_ptr(host), rstring_len(host) as usize);
    let (sname, sport) = if !hb.starts_with(b"[") {
        if let Some(colon) = hb.iter().position(|&b| b == b':') {
            let sn = rb_str_new(hb.as_ptr() as *const c_char, colon as c_long);
            let sp_b = &hb[colon + 1..];
            let sp = if sp_b == b"80" {
                FSTR_PORT_80_83
            } else if sp_b == b"443" {
                FSTR_PORT_443_83
            } else {
                rb_str_new(sp_b.as_ptr() as *const c_char, sp_b.len() as c_long)
            };
            (sn, sp)
        } else {
            (host, default_port)
        }
    } else if let Some(pos) = hb.windows(2).rposition(|w| w == b"]:") {
        let sn = rb_str_new(hb.as_ptr() as *const c_char, (pos + 1) as c_long);
        let sp_b = &hb[pos + 2..];
        let sp = rb_str_new(sp_b.as_ptr() as *const c_char, sp_b.len() as c_long);
        (sn, sp)
    } else {
        (host, default_port)
    };
    rb_hash_aset(env, FSTR_SERVER_NAME83, sname);
    rb_hash_aset(env, FSTR_SERVER_PORT83, sport);
    rb_hash_aset(env, FSTR_PATH_INFO83, req_path);
    if rb_hash_lookup2(env, FSTR_REMOTE_ADDR83, QUNDEF) == QUNDEF {
        rb_hash_aset(env, FSTR_REMOTE_ADDR83, peerip);
    }
    if rtest(rb_ivar_get(client, IV_CL_ENV_SET_HTTP_VER83)) {
        rb_hash_aset(env, FSTR_HTTP_VERSION83, proto);
    }
    rb_hash_aset(env, FSTR_PUMA_SOCKET83, rb_ivar_get(client, IV_CL_IO83));
    rb_hash_aset(env, FSTR_HIJACK_P83, QTRUE);

    // Cache `method(:full_hijack).to_proc` once per Puma::Client connection (zero per-req alloc!)
    let mut hproc = rb_attr_get(client, IV_CL_HIJACK_PROC83);
    if nil_p(hproc) {
        let m = rb_funcallv(client, ID_METHOD83, 1, &SYM_FULL_HIJACK83);
        hproc = rb_funcallv(m, ID_TO_PROC83, 0, ptr::null());
        rb_ivar_set(client, IV_CL_HIJACK_PROC83, hproc);
    }
    rb_hash_aset(env, FSTR_HIJACK83, hproc);
    let empty_in = rb_ivar_get(client, IV_CL_EMPTY_RACK_INPUT83);
    if rtest(empty_in) {
        rb_hash_aset(env, FSTR_RACK_INPUT83, empty_in);
    }
    if !rtest(rb_hash_lookup2(env, FSTR_RACK_URL_SCHEME83, QNIL)) {
        rb_hash_aset(
            env,
            FSTR_RACK_URL_SCHEME83,
            if is_https { FSTR_HTTPS_83 } else { FSTR_HTTP_83 },
        );
    }

    // 3. req_env_post_parse (already verified zero comma HTTP headers above)
    if !rtest(rb_hash_lookup2(env, FSTR_RACK_AFTER_REPLY83, QNIL)) {
        rb_hash_aset(env, FSTR_RACK_AFTER_REPLY83, rb_ary_new());
    }
    if !rtest(rb_hash_lookup2(env, FSTR_RACK_RESP_FINISHED83, QNIL)) {
        rb_hash_aset(env, FSTR_RACK_RESP_FINISHED83, rb_ary_new());
    }

    // 4. set_ready
    let req_served = rb_ivar_get(client, IV_CL_REQ_SERVED83);
    let next_served = if fixnum_p(req_served) {
        long2num(fix2long(req_served) + 1)
    } else {
        long2fix(1)
    };
    rb_ivar_set(client, IV_CL_REQ_SERVED83, next_served);
    rb_ivar_set(client, IV_CL_READY83, QTRUE);
    Some(QTRUE)
}

unsafe extern "C" fn rubun_puma_client_process_env_body83(self_val: VALUE) -> VALUE {
    if let Some(res) = puma_process_env_body_fast83(self_val) {
        return res;
    }
    call_orig_um0(UM_ORIG_PUMA_CLIENT_PROC_ENV83, self_val)
}

/// Shared non-blocking `recv` + direct C `@parser.execute` + `process_env_body_fast83`
/// for both `Puma::Client#try_to_finish` (Reactor hot path!) and `#eagerly_finish`.
/// Returns:
///   Some(QFALSE) -> EAGAIN (nothing readable)
///   Some(QTRUE)  -> complete request parsed and ready!
///   None         -> EOF / error / partial / complex -> delegate to original Ruby
pub(crate) unsafe fn puma_client_try_read_and_parse83(client: VALUE) -> Option<VALUE> {
    if special_const_p(client) || rbasic_class(client) != C_PUMA_CLIENT83 {
        return None;
    }
    if !nil_p(rb_ivar_get(client, IV_CL_PENDING_WRITE83))
        || !nil_p(rb_ivar_get(client, IV_CL_BUFFER83))
        || !rtest(rb_ivar_get(client, IV_CL_READ_HEADER83))
        || rtest(rb_ivar_get(client, IV_CL_READ_PROXY83))
    {
        return None;
    }
    let socket = rb_ivar_get(client, IV_CL_IO83);
    if special_const_p(socket) || rbasic_class(socket) != C_TCP_SOCKET83 {
        return None;
    }
    let fd = rubun_shim_io_fd(socket);
    if fd < 0 {
        return None;
    }
    let mut rbuf = [0u8; 16384];
    let n = libc::recv(
        fd,
        rbuf.as_mut_ptr() as *mut c_void,
        rbuf.len(),
        libc::MSG_DONTWAIT,
    );
    if n < 0 {
        let err = rubun_shim_errno();
        if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
            return Some(QFALSE);
        }
        return None;
    }
    if n == 0 {
        return None; // EOF is sticky on socket -> original raises EOFError identically
    }
    puma_client_feed_bytes83(client, &rbuf[..n as usize])
}

/// Feeds already-received raw socket bytes into `Puma::Client` (`@bytes_read`, `@buffer`,
/// `@parser.execute`, `process_env_body`). Used by both `puma_client_try_read_and_parse83`
/// and Wave 84's zero-allocation Reactor fastpath on cache miss / complex request fallback.
pub(crate) unsafe fn puma_client_feed_bytes83(client: VALUE, raw_bytes: &[u8]) -> Option<VALUE> {
    let n = raw_bytes.len();
    let data = rb_str_new(raw_bytes.as_ptr() as *const c_char, n as c_long);
    let prev_br = rb_ivar_get(client, IV_CL_BYTES_READ83);
    if fixnum_p(prev_br) {
        rb_ivar_set(
            client,
            IV_CL_BYTES_READ83,
            long2num(fix2long(prev_br) + (n as i64)),
        );
    }
    let existing_buf = rb_ivar_get(client, IV_CL_BUFFER83);
    let buf_val = if exact_str_p(existing_buf) {
        rb_str_buf_append(existing_buf, data);
        existing_buf
    } else {
        rb_ivar_set(client, IV_CL_BUFFER83, data);
        data
    };

    // Call @parser.execute(@env, @buffer, @parsed_bytes) via parser_execute so any
    // HttpParserError/protocol/method checks run identically on malformed requests, OR
    // fastpath when @parser.execute succeeds cleanly on HTTP/1.1 + supported method!
    let parser = rb_ivar_get(client, IV_CL_PARSER83);
    let env = rb_ivar_get(client, IV_CL_ENV83);
    let pbytes = rb_ivar_get(client, IV_CL_PARSED_BYTES83);
    if !nil_p(parser) && exact_hash_p(env) && fixnum_p(pbytes) {
        let mut state: c_int = 0;
        struct ExecArgs {
            parser: VALUE,
            env: VALUE,
            buf: VALUE,
            off: VALUE,
        }
        unsafe extern "C" fn exec_cb(arg: VALUE) -> VALUE {
            let a = &*(arg as *const ExecArgs);
            let av = [a.env, a.buf, a.off];
            rb_funcallv(a.parser, ID_PARSER_EXECUTE_RAW83, 3, av.as_ptr())
        }
        let ea = ExecArgs {
            parser,
            env,
            buf: buf_val,
            off: pbytes,
        };
        let ret = rb_protect(exec_cb, &ea as *const ExecArgs as VALUE, &mut state);
        if state != 0 {
            if pbytes == long2fix(0) {
                // Reset parser so Ruby parser_execute re-parses @buffer from 0 and formats
                // exact Puma HttpParserError diagnostics ("Bad method/path/query/protocol/headers").
                rb_set_errinfo(QNIL);
                rb_funcallv(parser, ID_RESET83, 0, ptr::null());
                let parsed = rb_funcallv(client, ID_PARSER_EXEC83, 0, ptr::null());
                rb_ivar_set(client, IV_CL_PARSED_BYTES83, parsed);
                return if rtest(rb_funcallv(parser, ID_PARSER_FINISHED83, 0, ptr::null())) {
                    Some(rb_funcallv(client, ID_PROCESS_ENV_BODY83, 0, ptr::null()))
                } else {
                    Some(QFALSE)
                };
            }
            rb_hash_aset(env, FSTR_HTTP_CONNECTION83, FSTR_CLOSE_83);
            rb_jump_tag(state);
        }
        // Validate SERVER_PROTOCOL & supported_http_methods (mirrors puma/client.rb:373-381)
        let proto = rb_hash_lookup2(env, FSTR_SERVER_PROTOCOL83, QNIL);
        let proto_ok = nil_p(proto)
            || (exact_str_p(proto) && {
                let pb = std::slice::from_raw_parts(rstring_ptr(proto), rstring_len(proto) as usize);
                pb == b"HTTP/1.1" || pb.starts_with(b"HTTP/1.")
            });
        if !proto_ok {
            rb_ivar_set(client, IV_CL_ERR_STATUS83, long2fix(505));
            rb_hash_aset(env, FSTR_HTTP_CONNECTION83, FSTR_CLOSE_83);
            if !nil_p(E_PUMA_PARSER_ERR83) {
                let msg = if exact_str_p(proto) {
                    let mut v = Vec::with_capacity(32 + rstring_len(proto) as usize);
                    v.extend_from_slice(b"HTTP Version Not Supported: ");
                    v.extend_from_slice(std::slice::from_raw_parts(
                        rstring_ptr(proto),
                        rstring_len(proto) as usize,
                    ));
                    v.push(0);
                    v
                } else {
                    b"HTTP Version Not Supported\0".to_vec()
                };
                rb_raise(E_PUMA_PARSER_ERR83, c"%s".as_ptr(), msg.as_ptr());
            }
        }
        let meth = rb_hash_lookup2(env, FSTR_REQUEST_METHOD83, QNIL);
        let supp = rb_ivar_get(client, IV_CL_SUPP_METHODS83);
        let meth_ok = nil_p(meth)
            || nil_p(supp)
            || supp == SYM_ANY83
            || (exact_hash_p(supp) && rb_hash_lookup2(supp, meth, QUNDEF) != QUNDEF);
        if !meth_ok {
            rb_hash_aset(env, FSTR_HTTP_CONNECTION83, FSTR_CLOSE_83);
            if !nil_p(E_PUMA_PARSER_ERR501_83) {
                let msg = if exact_str_p(meth) {
                    let mut v = Vec::with_capacity(32 + rstring_len(meth) as usize);
                    v.extend_from_slice(std::slice::from_raw_parts(
                        rstring_ptr(meth),
                        rstring_len(meth) as usize,
                    ));
                    v.extend_from_slice(b" method is not supported\0");
                    v
                } else {
                    b"method is not supported\0".to_vec()
                };
                rb_raise(E_PUMA_PARSER_ERR501_83, c"%s".as_ptr(), msg.as_ptr());
            }
        }
        rb_ivar_set(client, IV_CL_PARSED_BYTES83, ret);
        if rtest(rb_funcallv(parser, ID_PARSER_FINISHED83, 0, ptr::null())) {
            if let Some(res) = puma_process_env_body_fast83(client) {
                return Some(res);
            }
            return Some(rb_funcallv(client, ID_PROCESS_ENV_BODY83, 0, ptr::null()));
        }
        return Some(QFALSE);
    }

    let parsed = rb_funcallv(client, ID_PARSER_EXEC83, 0, ptr::null());
    rb_ivar_set(client, IV_CL_PARSED_BYTES83, parsed);
    if rtest(rb_funcallv(parser, ID_PARSER_FINISHED83, 0, ptr::null())) {
        return Some(rb_funcallv(client, ID_PROCESS_ENV_BODY83, 0, ptr::null()));
    }
    Some(QFALSE)
}

unsafe extern "C" fn rubun_puma_client_try_to_finish83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 0 && rb_keyword_given_p() == 0 {
        if let Some(res) = puma_client_try_read_and_parse83(self_val) {
            return res;
        }
    }
    call_orig_um_kw(UM_ORIG_PUMA_CLIENT_TRY_FIN83, self_val, argc, argv)
}

/// Wave 83: Single non-blocking `libc::recv(fd, buf, 16384, MSG_DONTWAIT)` in
/// `Puma::Client#eagerly_finish`, eliminating the redundant `poll(0)` syscall
/// (`@to_io.wait_readable(0)`) on every keep-alive turn when no pipelined request
/// is already sitting in the kernel socket buffer.
unsafe extern "C" fn rubun_puma_client_eagerly_finish83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 0
        && rb_keyword_given_p() == 0
        && !special_const_p(self_val)
        && rbasic_class(self_val) == C_PUMA_CLIENT83
    {
        if rtest(rb_ivar_get(self_val, IV_CL_READY83)) {
            return QTRUE;
        }
        if let Some(res) = puma_client_try_read_and_parse83(self_val) {
            if res == QTRUE {
                return QTRUE;
            }
            // If no bytes were read (EAGAIN -> @buffer still nil), return QFALSE immediately!
            if nil_p(rb_ivar_get(self_val, IV_CL_BUFFER83)) {
                return QFALSE;
            }
            // Partial headers received: let original eagerly_finish continue reading
        }
    }
    call_orig_um_kw(UM_ORIG_PUMA_CLIENT_EAGER83, self_val, argc, argv)
}

/* ============================================================================
 * 3. ActionController::Base#expires_in, #stale?, #send_file, #send_data,
 *    .content_disposition (with stat-validated bounded file-body LRU cache)
 * ============================================================================ */

static mut C_AC_BASE83: VALUE = QNIL;
static mut UM_ORIG_EXPIRES_IN83: VALUE = QNIL;
static mut UM_ORIG_STALE_P83: VALUE = QNIL;
static mut UM_ORIG_SEND_FILE83: VALUE = QNIL;
static mut UM_ORIG_SEND_DATA83: VALUE = QNIL;
static mut UM_ORIG_CONTENT_DISP83: VALUE = QNIL;

static mut IV_AC_PERFORMED83: ID = 0;
static mut IV_AC_VARY_ON_ACCEPT83: ID = 0;
static mut IV_AC_REQUEST83: ID = 0;
static mut IV_REQ_ENV83: ID = 0;

static mut ID_ETAGGERS83: ID = 0;
static mut ID_VIEWS_DIGEST83: ID = 0;
static mut ID_HEAD83: ID = 0;
static mut ID_TO_S83: ID = 0;
static mut ID_APPLY_VARY83: ID = 0;

static mut SYM_PUBLIC83: VALUE = QNIL;
static mut SYM_PRIVATE83: VALUE = QNIL;
static mut SYM_MUST_REVAL83: VALUE = QNIL;
static mut SYM_SWR83: VALUE = QNIL;
static mut SYM_SIE83: VALUE = QNIL;
static mut SYM_IMMUTABLE83: VALUE = QNIL;

static mut SYM_ETAG83: VALUE = QNIL;
static mut SYM_WEAK_ETAG83: VALUE = QNIL;
static mut SYM_STRONG_ETAG83: VALUE = QNIL;
static mut SYM_LAST_MODIFIED83: VALUE = QNIL;
static mut SYM_CACHE_CONTROL83: VALUE = QNIL;
static mut SYM_TEMPLATE83: VALUE = QNIL;
static mut SYM_NOT_MODIFIED83: VALUE = QNIL;

static mut SYM_TYPE83: VALUE = QNIL;
static mut SYM_DISPOSITION83: VALUE = QNIL;
static mut SYM_FILENAME83: VALUE = QNIL;
static mut SYM_STATUS83: VALUE = QNIL;
static mut SYM_CONTENT_TYPE83: VALUE = QNIL;
static mut SYM_INLINE83: VALUE = QNIL;
static mut SYM_ATTACHMENT83: VALUE = QNIL;

static mut FSTR_LAST_MOD_LOWER83: VALUE = QNIL;
static mut FSTR_CONTENT_DISP83: VALUE = QNIL;
static mut FSTR_CONTENT_DISP_LOWER83: VALUE = QNIL;
static mut FSTR_CONTENT_TE83: VALUE = QNIL;
static mut FSTR_CONTENT_TE_LOWER83: VALUE = QNIL;
static mut FSTR_BINARY83: VALUE = QNIL;
static mut FSTR_INLINE83: VALUE = QNIL;
static mut FSTR_ATTACHMENT83: VALUE = QNIL;
static mut FSTR_HTTP_INM83: VALUE = QNIL;
static mut FSTR_HTTP_IMS83: VALUE = QNIL;
static mut FSTR_HTTP_TURBO_FRAME83: VALUE = QNIL;

// Cached VIEWS_DIGEST bytes (invalidated on rubun_const_epoch)
static mut VIEWS_DIGEST_EPOCH83: u64 = u64::MAX;
static mut VIEWS_DIGEST_VAL83: VALUE = QNIL;

// Per-controller-class cache of whether `_etaggers` is stock ActionController::Base#_etaggers
static ETAGGERS_STOCK_MAP83: RwLock<Option<(u64, HashMap<VALUE, bool>)>> = RwLock::new(None);

#[inline]
unsafe fn controller_etaggers_is_stock83(cls: VALUE) -> bool {
    let ep = rubun_epoch_for_id(ID_ETAGGERS83);
    {
        let guard = ETAGGERS_STOCK_MAP83.read().unwrap();
        if let Some((cep, ref m)) = *guard {
            if cep == ep {
                if let Some(&ok) = m.get(&cls) {
                    return ok;
                }
            }
        }
    }
    let sym = id2sym(ID_ETAGGERS83);
    let um = rb_funcallv(cls, rb_intern(c"instance_method".as_ptr()), 1, &sym);
    let owner = rb_funcallv(um, rb_intern(c"owner".as_ptr()), 0, ptr::null());
    let ok = owner == C_AC_BASE83;
    if rubun_is_permanent_class(cls) {
        let mut guard = ETAGGERS_STOCK_MAP83.write().unwrap();
        let entry = guard.get_or_insert_with(|| (ep, HashMap::new()));
        if entry.0 != ep || entry.1.len() >= 256 {
            entry.0 = ep;
            entry.1.clear();
        }
        rubun_gc_pin_class(cls);
        entry.1.insert(cls, ok);
    }
    ok
}

#[inline]
unsafe fn current_views_digest_val83() -> VALUE {
    let ep = rubun_const_epoch;
    if VIEWS_DIGEST_EPOCH83 == ep {
        return VIEWS_DIGEST_VAL83;
    }
    let v = if !nil_p(C_AC_BASE83) && const_ready(C_AC_BASE83, ID_VIEWS_DIGEST83) {
        let cv = rb_const_get_at(C_AC_BASE83, ID_VIEWS_DIGEST83);
        if exact_str_p(cv) {
            rubun_gc_pin(cv);
            cv
        } else {
            QNIL
        }
    } else {
        QNIL
    };
    VIEWS_DIGEST_EPOCH83 = ep;
    VIEWS_DIGEST_VAL83 = v;
    v
}

#[inline]
unsafe fn hs_set_known_ascii83(
    store: VALUE,
    key_fstr: VALUE,
    lower_fstr: VALUE,
    lower_bytes: &[u8],
    val_str: VALUE,
) -> bool {
    let lower = rb_ivar_get(store, IV_HS_LOWER);
    let keys = rb_ivar_get(store, IV_HS_KEYS);
    let vals = rb_ivar_get(store, IV_HS_VALS);
    if !exact_ary_p(lower) || !exact_ary_p(keys) || !exact_ary_p(vals) {
        return false;
    }
    match hs_find_ascii_index(lower, lower_bytes) {
        Some(idx) if idx >= 0 => {
            if idx < rarray_len(vals) {
                rarray_aset(vals, idx, val_str);
                return true;
            }
            false
        }
        Some(_) => {
            rb_ary_push(keys, key_fstr);
            rb_ary_push(lower, lower_fstr);
            rb_ary_push(vals, val_str);
            true
        }
        None => false,
    }
}

#[inline]
unsafe fn hs_delete_ascii83(store: VALUE, lower_bytes: &[u8]) -> bool {
    let lower = rb_ivar_get(store, IV_HS_LOWER);
    let keys = rb_ivar_get(store, IV_HS_KEYS);
    let vals = rb_ivar_get(store, IV_HS_VALS);
    if !exact_ary_p(lower) || !exact_ary_p(keys) || !exact_ary_p(vals) {
        return false;
    }
    match hs_find_ascii_index(lower, lower_bytes) {
        Some(idx) if idx < 0 => true,
        Some(_) => {
            // Rare: header already exists -> delete via Ruby HeaderStore#delete
            false
        }
        None => false,
    }
}

/// 3a. ActionController::Base#expires_in(seconds, public:, private:, must_revalidate:, stale_while_revalidate:, stale_if_error:, immutable:)
unsafe extern "C" fn rubun_ac_expires_in83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 1 || (argc == 2 && rb_keyword_given_p() != 0))
        && IV_AC_CACHE_CONTROL67 != 0
        && IV_CC_MAX_AGE83 != 0
    {
        let sec_v = *argv;
        if fixnum_p(sec_v) {
            let cc = rb_ivar_get(self_val, IV_AC_CACHE_CONTROL67);
            if !special_const_p(cc) && rbasic_class(cc) == C_CACHE_CONTROL_STORE67 {
                let mut pub_v = QFALSE;
                let mut must_rev = QFALSE;
                let mut swr_v: i64 = -1;
                let mut sie_v: i64 = -1;
                let mut immut = QFALSE;
                let mut ok = true;

                if argc == 2 {
                    let kw = *argv.add(1);
                    if !exact_hash_p(kw) {
                        ok = false;
                    } else {
                        struct ExpKwCtx {
                            pub_v: VALUE,
                            must_rev: VALUE,
                            swr_v: i64,
                            sie_v: i64,
                            immut: VALUE,
                            ok: bool,
                        }
                        unsafe extern "C" fn exp_kw_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
                            let c = &mut *(arg as *mut ExpKwCtx);
                            if k == SYM_PUBLIC83 {
                                c.pub_v = if rtest(v) { QTRUE } else { QFALSE };
                            } else if k == SYM_PRIVATE83 {
                                // Rails drops `private:` in expires_in
                            } else if k == SYM_MUST_REVAL83 {
                                c.must_rev = if rtest(v) { QTRUE } else { QFALSE };
                            } else if k == SYM_SWR83 {
                                if fixnum_p(v) {
                                    c.swr_v = fix2long(v);
                                } else {
                                    c.ok = false;
                                    return 1;
                                }
                            } else if k == SYM_SIE83 {
                                if fixnum_p(v) {
                                    c.sie_v = fix2long(v);
                                } else {
                                    c.ok = false;
                                    return 1;
                                }
                            } else if k == SYM_IMMUTABLE83 {
                                c.immut = if rtest(v) { QTRUE } else { QFALSE };
                            } else {
                                // Unknown **extras -> fall back to Ruby
                                c.ok = false;
                                return 1;
                            }
                            0
                        }
                        let mut kctx = ExpKwCtx {
                            pub_v: QFALSE,
                            must_rev: QFALSE,
                            swr_v: -1,
                            sie_v: -1,
                            immut: QFALSE,
                            ok: true,
                        };
                        rb_hash_foreach(kw, exp_kw_cb, &mut kctx as *mut ExpKwCtx as VALUE);
                        ok = kctx.ok;
                        pub_v = kctx.pub_v;
                        must_rev = kctx.must_rev;
                        swr_v = kctx.swr_v;
                        sie_v = kctx.sie_v;
                        immut = kctx.immut;
                    }
                }

                if ok {
                    // IV_CC_BOOLS67 = [public, private, no_store, no_cache, must_revalidate,
                    //                  must_understand, immutable, has_max_age, has_swr, has_sie]
                    rb_ivar_set(cc, IV_CC_BOOLS67[2], QFALSE); // no_store = false
                    rb_ivar_set(cc, IV_CC_MAX_AGE83, sec_v);
                    rb_ivar_set(cc, IV_CC_BOOLS67[7], QTRUE); // has_max_age = true
                    rb_ivar_set(cc, IV_CC_BOOLS67[0], pub_v); // public
                    rb_ivar_set(cc, IV_CC_BOOLS67[4], must_rev); // must_revalidate
                    if swr_v == -1 {
                        rb_ivar_set(cc, IV_CC_SWR83, long2fix(0));
                        rb_ivar_set(cc, IV_CC_BOOLS67[8], QFALSE);
                    } else {
                        rb_ivar_set(cc, IV_CC_SWR83, long2fix(swr_v));
                        rb_ivar_set(cc, IV_CC_BOOLS67[8], QTRUE);
                    }
                    if sie_v == -1 {
                        rb_ivar_set(cc, IV_CC_SIE83, long2fix(0));
                        rb_ivar_set(cc, IV_CC_BOOLS67[9], QFALSE);
                    } else {
                        rb_ivar_set(cc, IV_CC_SIE83, long2fix(sie_v));
                        rb_ivar_set(cc, IV_CC_BOOLS67[9], QTRUE);
                    }
                    rb_ivar_set(cc, IV_CC_BOOLS67[6], immut); // immutable
                    rb_ivar_set(cc, IV_CC_EXTRAS67, rb_ary_new());
                    return QNIL;
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_EXPIRES_IN83, self_val, argc, argv)
}

/// Appends primitive cache-key elements (matching `ActiveSupport::Cache.retrieve_cache_key`)
/// into `out`. Returns `false` if any non-primitive/AR object is encountered (triggers fallback).
unsafe fn append_primitive_cache_key83(val: VALUE, out: &mut Vec<u8>) -> bool {
    if nil_p(val) {
        return true;
    }
    if exact_str_p(val) {
        let b = std::slice::from_raw_parts(rstring_ptr(val), rstring_len(val) as usize);
        out.extend_from_slice(b);
        return true;
    }
    if fixnum_p(val) {
        let mut nbuf = [0u8; 24];
        out.extend_from_slice(fmt_i64_bytes(fix2long(val), &mut nbuf));
        return true;
    }
    if symbol_p(val) {
        let s = rb_sym2str(val);
        let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        out.extend_from_slice(b);
        return true;
    }
    if rb_float_type_p(val) {
        // Exact CRuby Float#to_s so ETag matches byte-for-byte
        let s = rb_funcallv(val, ID_TO_S83, 0, ptr::null());
        if exact_str_p(s) {
            let b = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
            out.extend_from_slice(b);
            return true;
        }
        return false;
    }
    if val == QTRUE {
        out.extend_from_slice(b"true");
        return true;
    }
    if val == QFALSE {
        out.extend_from_slice(b"false");
        return true;
    }
    if exact_ary_p(val) {
        let n = rarray_len(val);
        for i in 0..n {
            if i > 0 {
                out.push(b'/');
            }
            let el = rarray_aref(val, i);
            if !append_primitive_cache_key83(el, out) {
                return false;
            }
        }
        return true;
    }
    false
}

/// 3b. ActionController::Base#stale?(last_modified:, etag:, weak_etag:, strong_etag:, public:, template:)
unsafe extern "C" fn rubun_ac_stale_p83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 1 && rb_keyword_given_p() != 0 && exact_hash_p(*argv) {
        let store = rb_ivar_get(self_val, IV_AC_HEADERS);
        let cc = rb_ivar_get(self_val, IV_AC_CACHE_CONTROL67);
        let req = rb_ivar_get(self_val, IV_AC_REQUEST83);
        let cls = rb_class_of(self_val);

        if !special_const_p(store)
            && rbasic_class(store) == C_HEADER_STORE
            && !special_const_p(cc)
            && rbasic_class(cc) == C_CACHE_CONTROL_STORE67
            && !special_const_p(req)
            && controller_etaggers_is_stock83(cls)
        {
            let env = rb_ivar_get(req, IV_REQ_ENV83);
            if exact_hash_p(env) {
                // Bail on Turbo-Frame header or If-Modified-Since (rare; Ruby handles RFC2822 parse)
                let tf = rb_hash_lookup2(env, FSTR_HTTP_TURBO_FRAME83, QNIL);
                let ims = rb_hash_lookup2(env, FSTR_HTTP_IMS83, QNIL);
                let tf_empty = nil_p(tf) || (exact_str_p(tf) && rstring_len(tf) == 0);
                let ims_empty = nil_p(ims) || (exact_str_p(ims) && rstring_len(ims) == 0);

                if tf_empty && ims_empty {
                    struct StaleKwCtx {
                        etag: VALUE,
                        weak_etag: VALUE,
                        strong_etag: VALUE,
                        last_modified: VALUE,
                        public: bool,
                        template: VALUE,
                        ok: bool,
                    }
                    unsafe extern "C" fn stale_kw_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
                        let c = &mut *(arg as *mut StaleKwCtx);
                        if k == SYM_ETAG83 {
                            c.etag = v;
                        } else if k == SYM_WEAK_ETAG83 {
                            c.weak_etag = v;
                        } else if k == SYM_STRONG_ETAG83 {
                            c.strong_etag = v;
                        } else if k == SYM_LAST_MODIFIED83 {
                            c.last_modified = v;
                        } else if k == SYM_PUBLIC83 {
                            c.public = rtest(v);
                        } else if k == SYM_TEMPLATE83 {
                            c.template = v;
                        } else if k == SYM_CACHE_CONTROL83 {
                            if !nil_p(v) {
                                c.ok = false;
                                return 1;
                            }
                        } else {
                            c.ok = false;
                            return 1;
                        }
                        0
                    }
                    let mut kctx = StaleKwCtx {
                        etag: QNIL,
                        weak_etag: QNIL,
                        strong_etag: QNIL,
                        last_modified: QNIL,
                        public: false,
                        template: QNIL,
                        ok: true,
                    };
                    rb_hash_foreach(*argv, stale_kw_cb, &mut kctx as *mut StaleKwCtx as VALUE);

                    let lm_ok = nil_p(kctx.last_modified)
                        || (!special_const_p(kctx.last_modified)
                            && rbasic_class(kctx.last_modified) == rb_cTime);
                    let tpl_ok = nil_p(kctx.template) || kctx.template == QFALSE;

                    if kctx.ok && lm_ok && tpl_ok {
                        let strong = !nil_p(kctx.strong_etag);
                        let validator = if !nil_p(kctx.strong_etag) {
                            kctx.strong_etag
                        } else if !nil_p(kctx.weak_etag) {
                            kctx.weak_etag
                        } else {
                            kctx.etag
                        };

                        let mut etag_buf = [0u8; 36]; // `W/"<32 hex>"` or `"<32 hex>"`
                        let mut etag_len = 0usize;
                        let mut etag_ok = true;

                        if !nil_p(validator) {
                            let mut kbuf = WireBufGuard83::take();
                            if !append_primitive_cache_key83(validator, kbuf.get_mut()) {
                                etag_ok = false;
                            } else {
                                if kctx.template != QFALSE {
                                    let vd = current_views_digest_val83();
                                    if exact_str_p(vd) && rstring_len(vd) > 0 {
                                        let vdb = std::slice::from_raw_parts(
                                            rstring_ptr(vd),
                                            rstring_len(vd) as usize,
                                        );
                                        kbuf.get_mut().push(b'/');
                                        kbuf.get_mut().extend_from_slice(vdb);
                                    }
                                }
                                let digest = sha256_finish_from(SHA256_H0, 0, kbuf.get_mut());
                                let mut hex32 = [0u8; 32];
                                bytes_to_hex(&digest[..16], &mut hex32);
                                if strong {
                                    etag_buf[0] = b'"';
                                    etag_buf[1..33].copy_from_slice(&hex32);
                                    etag_buf[33] = b'"';
                                    etag_len = 34;
                                } else {
                                    etag_buf[0] = b'W';
                                    etag_buf[1] = b'/';
                                    etag_buf[2] = b'"';
                                    etag_buf[3..35].copy_from_slice(&hex32);
                                    etag_buf[35] = b'"';
                                    etag_len = 36;
                                }
                            }
                        }

                        if etag_ok {
                            // Commit freshness headers & cache_control flags
                            rb_ivar_set(cc, IV_CC_BOOLS67[2], QFALSE); // no_store = false
                            if kctx.public {
                                rb_ivar_set(cc, IV_CC_BOOLS67[0], QTRUE);
                            }
                            if etag_len > 0 {
                                let etag_v = rb_utf8_str_new(
                                    etag_buf.as_ptr() as *const c_char,
                                    etag_len as c_long,
                                );
                                hs_set_known_ascii83(
                                    store,
                                    FSTR_ETAG,
                                    FSTR_ETAG_LOWER,
                                    b"etag",
                                    etag_v,
                                );
                            }
                            if !nil_p(kctx.last_modified) {
                                let mut sec: i64 = 0;
                                let mut nsec: i64 = 0;
                                rubun_shim_time_timespec(kctx.last_modified, &mut sec, &mut nsec);
                                let hd = format_httpdate_utc83(sec);
                                let lm_v = rb_utf8_str_new(hd.as_ptr() as *const c_char, 29);
                                hs_set_known_ascii83(
                                    store,
                                    FSTR_LAST_MODIFIED,
                                    FSTR_LAST_MOD_LOWER83,
                                    b"last-modified",
                                    lm_v,
                                );
                            }

                            // Check request_fresh? (GET/HEAD + If-None-Match)
                            let method_v = rb_hash_lookup2(env, FSTR_REQUEST_METHOD83, QNIL);
                            let verb_ok = nil_p(method_v)
                                || (exact_str_p(method_v) && {
                                    let mb = std::slice::from_raw_parts(
                                        rstring_ptr(method_v),
                                        rstring_len(method_v) as usize,
                                    );
                                    mb.is_empty() || mb == b"GET" || mb == b"HEAD"
                                });
                            if !verb_ok {
                                return QTRUE;
                            }
                            let inm = rb_hash_lookup2(env, FSTR_HTTP_INM83, QNIL);
                            if nil_p(inm) || (exact_str_p(inm) && rstring_len(inm) == 0) {
                                return QTRUE;
                            }
                            // If-None-Match present -> match against our computed ETag
                            if etag_len > 0 && exact_str_p(inm) {
                                let inmb = std::slice::from_raw_parts(
                                    rstring_ptr(inm),
                                    rstring_len(inm) as usize,
                                );
                                let want_inner = if strong {
                                    &etag_buf[1..33]
                                } else {
                                    &etag_buf[3..35]
                                };
                                let mut matched = false;
                                for part in inmb.split(|&b| b == b',') {
                                    let mut s = 0usize;
                                    let mut e = part.len();
                                    while s < e && part[s].is_ascii_whitespace() {
                                        s += 1;
                                    }
                                    while e > s && part[e - 1].is_ascii_whitespace() {
                                        e -= 1;
                                    }
                                    let mut p = &part[s..e];
                                    if p == b"*" {
                                        matched = true;
                                        break;
                                    }
                                    if p.len() >= 2 && (p[0] == b'W' || p[0] == b'w') && p[1] == b'/'
                                    {
                                        p = &p[2..];
                                        while !p.is_empty() && p[0].is_ascii_whitespace() {
                                            p = &p[1..];
                                        }
                                    }
                                    if p.len() >= 2 && p[0] == b'"' && p[p.len() - 1] == b'"' {
                                        if &p[1..p.len() - 1] == want_inner {
                                            matched = true;
                                            break;
                                        }
                                    }
                                }
                                if matched {
                                    rb_funcallv(self_val, ID_HEAD83, 1, &SYM_NOT_MODIFIED83);
                                    return QFALSE;
                                }
                                return QTRUE;
                            }
                            return QTRUE;
                        }
                    }
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_STALE_P83, self_val, argc, argv)
}

/* 3c. Content-Disposition formatter (exact byte-for-byte port of action_controller_send_data.rb) */

#[inline]
fn cd_plain_byte83(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
            | b'!'
            | b'#'
            | b'$'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    )
}

fn format_content_disposition_into83(disp: &[u8], name: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.clear();
    out.reserve(disp.len() + name.len() * 3 + 32);
    out.extend_from_slice(disp);
    out.extend_from_slice(b"; filename=\"");
    for &b in name {
        if b >= 192 {
            out.extend_from_slice(b"%3F");
        } else if b >= 128 {
            // UTF-8 continuation byte skipped
        } else if b == b' ' || cd_plain_byte83(b) {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        }
    }
    out.extend_from_slice(b"\"; filename*=UTF-8''");
    for &b in name {
        if b == b'&' || cd_plain_byte83(b) {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        }
    }
}

unsafe extern "C" fn rubun_ac_content_disposition83(
    self_val: VALUE,
    disp_v: VALUE,
    filename_v: VALUE,
) -> VALUE {
    if exact_str_p(disp_v) && exact_str_p(filename_v) {
        let db = std::slice::from_raw_parts(rstring_ptr(disp_v), rstring_len(disp_v) as usize);
        let nb = std::slice::from_raw_parts(rstring_ptr(filename_v), rstring_len(filename_v) as usize);
        let mut guard = WireBufGuard83::take();
        format_content_disposition_into83(db, nb, guard.get_mut());
        let b = guard.get_mut();
        return rb_utf8_str_new(b.as_ptr() as *const c_char, b.len() as c_long);
    }
    call_orig_um2(UM_ORIG_CONTENT_DISP83, self_val, disp_v, filename_v)
}

/* 3d. Bounded Stat-Validated File-Body Cache for `ActionController::Base#send_file` */

const SF_MAX_FILE_BYTES83: usize = 512 * 1024;
const SF_MAX_TOTAL_BYTES83: usize = 32 * 1024 * 1024;

struct SfCacheItem83 {
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    size: i64,
    rb_slot: u32,
}

struct SfCache83 {
    pid: i32,
    entries: HashMap<Box<[u8]>, SfCacheItem83>,
    free_slots: Vec<u32>,
    next_slot: u32,
    total_bytes: usize,
}

static SF_FILE_CACHE83: RwLock<Option<SfCache83>> = RwLock::new(None);
static mut SF_RB_POOL83: VALUE = QNIL;

#[inline]
unsafe fn sf_ensure_rb_pool83() {
    if nil_p(SF_RB_POOL83) {
        SF_RB_POOL83 = rb_ary_new();
        rubun_gc_pin(SF_RB_POOL83);
    }
}

/// Reads file bytes with 100% stat(dev, ino, mtime_sec, mtime_nsec, size) freshness validation.
/// Returns a fresh COW Ruby ASCII-8BIT String (`rb_str_dup` of frozen pool entry) so caller
/// mutations never affect cached bytes, or `None` if file is missing/unreadable/too large.
unsafe fn sf_read_stat_validated83(path_bytes: &[u8]) -> Option<VALUE> {
    if path_bytes.is_empty() || path_bytes.len() >= 4096 || path_bytes.contains(&0) {
        return None;
    }
    let mut cpath = [0u8; 4096];
    cpath[..path_bytes.len()].copy_from_slice(path_bytes);
    cpath[path_bytes.len()] = 0;

    let mut sec: i64 = 0;
    let mut nsec: i64 = 0;
    let mut dev: u64 = 0;
    let mut ino: u64 = 0;
    let mut size: i64 = 0;
    let mut is_reg: c_int = 0;
    let mut readable: c_int = 0;
    if rubun_shim_stat_file_full(
        cpath.as_ptr() as *const c_char,
        &mut sec,
        &mut nsec,
        &mut dev,
        &mut ino,
        &mut size,
        &mut is_reg,
        &mut readable,
    ) != 0
    {
        return None;
    }
    if is_reg == 0 || readable == 0 || size < 0 {
        return None;
    }
    let usize_len = size as usize;
    if usize_len > SF_MAX_FILE_BYTES83 {
        return None;
    }

    let pid = libc::getpid();
    {
        let guard = SF_FILE_CACHE83.read().unwrap();
        if let Some(cache) = guard.as_ref() {
            if cache.pid == pid {
                if let Some(it) = cache.entries.get(path_bytes) {
                    if it.dev == dev
                        && it.ino == ino
                        && it.mtime_sec == sec
                        && it.mtime_nsec == nsec
                        && it.size == size
                        && !nil_p(SF_RB_POOL83)
                        && exact_ary_p(SF_RB_POOL83)
                        && (it.rb_slot as isize) < rarray_len(SF_RB_POOL83)
                    {
                        let cached = rarray_aref(SF_RB_POOL83, it.rb_slot as isize);
                        if exact_str_p(cached) {
                            return Some(rb_str_dup(cached));
                        }
                    }
                }
            }
        }
    }

    // Cache miss or file modified on disk: read fresh bytes from disk!
    let path_str = std::str::from_utf8(path_bytes).ok()?;
    let bytes = std::fs::read(path_str).ok()?;
    if bytes.len() > SF_MAX_FILE_BYTES83 {
        return None;
    }
    let bin_enc = rb_enc_from_index(rb_ascii8bit_encindex());
    let frozen_str = rb_enc_str_new(
        bytes.as_ptr() as *const c_char,
        bytes.len() as c_long,
        bin_enc,
    );
    rb_obj_freeze(frozen_str);

    sf_ensure_rb_pool83();
    let mut clear_slots: Vec<u32> = Vec::new();
    let slot: u32 = {
        let mut guard = SF_FILE_CACHE83.write().unwrap();
        let cache = guard.get_or_insert_with(|| SfCache83 {
            pid,
            entries: HashMap::new(),
            free_slots: Vec::new(),
            next_slot: 0,
            total_bytes: 0,
        });
        if cache.pid != pid || cache.total_bytes + bytes.len() > SF_MAX_TOTAL_BYTES83 {
            for (_, old) in cache.entries.drain() {
                clear_slots.push(old.rb_slot);
            }
            cache.total_bytes = 0;
            cache.pid = pid;
        }
        if let Some(s) = cache.free_slots.pop() {
            s
        } else {
            let s = cache.next_slot;
            cache.next_slot = cache.next_slot.wrapping_add(1);
            s
        }
    };

    for &s in &clear_slots {
        rb_ary_store(SF_RB_POOL83, s as c_long, QNIL);
    }
    rb_ary_store(SF_RB_POOL83, slot as c_long, frozen_str);

    let mut overwritten: Option<u32> = None;
    {
        let mut guard = SF_FILE_CACHE83.write().unwrap();
        if let Some(cache) = guard.as_mut() {
            if !clear_slots.is_empty() {
                cache.free_slots.extend_from_slice(&clear_slots);
            }
            if let Some(old) = cache.entries.insert(
                path_bytes.into(),
                SfCacheItem83 {
                    dev,
                    ino,
                    mtime_sec: sec,
                    mtime_nsec: nsec,
                    size: bytes.len() as i64,
                    rb_slot: slot,
                },
            ) {
                cache.total_bytes = cache.total_bytes.saturating_sub(old.size.max(0) as usize);
                overwritten = Some(old.rb_slot);
            }
            cache.total_bytes += bytes.len();
        }
    }
    if let Some(os) = overwritten {
        rb_ary_store(SF_RB_POOL83, os as c_long, QNIL);
        let mut guard = SF_FILE_CACHE83.write().unwrap();
        if let Some(cache) = guard.as_mut() {
            cache.free_slots.push(os);
        }
    }

    Some(rb_str_dup(frozen_str))
}

#[inline]
fn basename_slice83(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let trimmed = &path[..end];
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    }
}

unsafe fn send_data_core83(
    self_val: VALUE,
    store: VALUE,
    data_v: VALUE,
    sent_type: VALUE,
    disp_bytes: Option<&[u8]>,
    filename_bytes: Option<&[u8]>,
    status_opt: Option<i64>,
) -> bool {
    if !hs_delete_ascii83(store, b"content-type") {
        return false;
    }
    rb_ivar_set(self_val, IV_AC_BODY, data_v);
    rb_ivar_set(self_val, IV_AC_CONTENT_TYPE, sent_type);
    if let Some(st) = status_opt {
        rb_ivar_set(self_val, IV_AC_STATUS, long2fix(st));
    }
    rb_ivar_set(self_val, IV_AC_PERFORMED83, QTRUE);

    if let Some(db) = disp_bytes {
        let cd_val = match filename_bytes {
            None => {
                if db == b"inline" {
                    FSTR_INLINE83
                } else if db == b"attachment" {
                    FSTR_ATTACHMENT83
                } else {
                    rb_utf8_str_new(db.as_ptr() as *const c_char, db.len() as c_long)
                }
            }
            Some(nb) => {
                let mut guard = WireBufGuard83::take();
                format_content_disposition_into83(db, nb, guard.get_mut());
                let b = guard.get_mut();
                rb_utf8_str_new(b.as_ptr() as *const c_char, b.len() as c_long)
            }
        };
        hs_set_known_ascii83(
            store,
            FSTR_CONTENT_DISP83,
            FSTR_CONTENT_DISP_LOWER83,
            b"content-disposition",
            cd_val,
        );
    }
    hs_set_known_ascii83(
        store,
        FSTR_CONTENT_TE83,
        FSTR_CONTENT_TE_LOWER83,
        b"content-transfer-encoding",
        FSTR_BINARY83,
    );
    if rtest(rb_ivar_get(self_val, IV_AC_VARY_ON_ACCEPT83)) {
        rb_funcallv(self_val, ID_APPLY_VARY83, 0, ptr::null());
    }
    true
}

unsafe extern "C" fn rubun_ac_send_file83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 1 || (argc == 2 && rb_keyword_given_p() != 0)) && exact_str_p(*argv) {
        let store = rb_ivar_get(self_val, IV_AC_HEADERS);
        if !special_const_p(store) && rbasic_class(store) == C_HEADER_STORE {
            struct SfKwCtx {
                type_v: VALUE,
                disp_v: VALUE,
                filename_v: VALUE,
                status_v: VALUE,
                content_type_v: VALUE,
                ok: bool,
            }
            unsafe extern "C" fn sf_kw_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
                let c = &mut *(arg as *mut SfKwCtx);
                if k == SYM_TYPE83 {
                    c.type_v = v;
                } else if k == SYM_DISPOSITION83 {
                    c.disp_v = v;
                } else if k == SYM_FILENAME83 {
                    c.filename_v = v;
                } else if k == SYM_STATUS83 {
                    c.status_v = v;
                } else if k == SYM_CONTENT_TYPE83 {
                    c.content_type_v = v;
                } else {
                    c.ok = false;
                    return 1;
                }
                0
            }
            let mut kctx = SfKwCtx {
                type_v: QUNDEF,
                disp_v: SYM_ATTACHMENT83,
                filename_v: QNIL,
                status_v: QNIL,
                content_type_v: QNIL,
                ok: true,
            };
            if argc == 2 {
                if exact_hash_p(*argv.add(1)) {
                    rb_hash_foreach(*argv.add(1), sf_kw_cb, &mut kctx as *mut SfKwCtx as VALUE);
                } else {
                    kctx.ok = false;
                }
            }
            let sent_type = if exact_str_p(kctx.content_type_v) {
                kctx.content_type_v
            } else if nil_p(kctx.content_type_v) && exact_str_p(kctx.type_v) {
                kctx.type_v
            } else {
                QNIL
            };
            let status_num: Option<i64> = if nil_p(kctx.status_v) {
                Some(200)
            } else if fixnum_p(kctx.status_v) {
                Some(fix2long(kctx.status_v))
            } else {
                None
            };
            let disp_opt: Option<Option<&[u8]>> = if nil_p(kctx.disp_v) {
                Some(None)
            } else if kctx.disp_v == SYM_INLINE83 {
                Some(Some(b"inline"))
            } else if kctx.disp_v == SYM_ATTACHMENT83 {
                Some(Some(b"attachment"))
            } else if exact_str_p(kctx.disp_v) {
                Some(Some(std::slice::from_raw_parts(
                    rstring_ptr(kctx.disp_v),
                    rstring_len(kctx.disp_v) as usize,
                )))
            } else {
                None
            };
            let fn_ok = nil_p(kctx.filename_v) || exact_str_p(kctx.filename_v);

            if kctx.ok && !nil_p(sent_type) && status_num.is_some() && disp_opt.is_some() && fn_ok {
                let path_v = *argv;
                let path_b =
                    std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
                if let Some(body_str) = sf_read_stat_validated83(path_b) {
                    // Re-read slices safely after Ruby allocations in sf_read_stat_validated83
                    let path_b2 = std::slice::from_raw_parts(
                        rstring_ptr(path_v),
                        rstring_len(path_v) as usize,
                    );
                    let name_b: &[u8] = if exact_str_p(kctx.filename_v) {
                        std::slice::from_raw_parts(
                            rstring_ptr(kctx.filename_v),
                            rstring_len(kctx.filename_v) as usize,
                        )
                    } else {
                        basename_slice83(path_b2)
                    };
                    let disp_b2: Option<&[u8]> = if nil_p(kctx.disp_v) {
                        None
                    } else if kctx.disp_v == SYM_INLINE83 {
                        Some(b"inline")
                    } else if kctx.disp_v == SYM_ATTACHMENT83 {
                        Some(b"attachment")
                    } else {
                        Some(std::slice::from_raw_parts(
                            rstring_ptr(kctx.disp_v),
                            rstring_len(kctx.disp_v) as usize,
                        ))
                    };

                    // @_headers["Cache-Control"] = "no-cache" if @_headers["Cache-Control"].nil?
                    let lower = rb_ivar_get(store, IV_HS_LOWER);
                    if hs_find_ascii_index(lower, b"cache-control") == Some(-1) {
                        hs_set_known_ascii83(
                            store,
                            FSTR_CACHE_CONTROL,
                            FSTR_CC_LOWER,
                            b"cache-control",
                            FSTR_NO_CACHE,
                        );
                    }
                    if send_data_core83(
                        self_val,
                        store,
                        body_str,
                        sent_type,
                        disp_b2,
                        Some(name_b),
                        status_num,
                    ) {
                        return QNIL;
                    }
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_SEND_FILE83, self_val, argc, argv)
}

unsafe extern "C" fn rubun_ac_send_data83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 1 || (argc == 2 && rb_keyword_given_p() != 0)) && exact_str_p(*argv) {
        let store = rb_ivar_get(self_val, IV_AC_HEADERS);
        if !special_const_p(store) && rbasic_class(store) == C_HEADER_STORE {
            struct SdKwCtx {
                type_v: VALUE,
                disp_v: VALUE,
                filename_v: VALUE,
                status_v: VALUE,
                content_type_v: VALUE,
                ok: bool,
            }
            unsafe extern "C" fn sd_kw_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
                let c = &mut *(arg as *mut SdKwCtx);
                if k == SYM_TYPE83 {
                    c.type_v = v;
                } else if k == SYM_DISPOSITION83 {
                    c.disp_v = v;
                } else if k == SYM_FILENAME83 {
                    c.filename_v = v;
                } else if k == SYM_STATUS83 {
                    c.status_v = v;
                } else if k == SYM_CONTENT_TYPE83 {
                    c.content_type_v = v;
                } else {
                    c.ok = false;
                    return 1;
                }
                0
            }
            let mut kctx = SdKwCtx {
                type_v: QUNDEF,
                disp_v: SYM_ATTACHMENT83,
                filename_v: QNIL,
                status_v: QNIL,
                content_type_v: QNIL,
                ok: true,
            };
            if argc == 2 {
                if exact_hash_p(*argv.add(1)) {
                    rb_hash_foreach(*argv.add(1), sd_kw_cb, &mut kctx as *mut SdKwCtx as VALUE);
                } else {
                    kctx.ok = false;
                }
            }
            let sent_type = if exact_str_p(kctx.content_type_v) {
                kctx.content_type_v
            } else if nil_p(kctx.content_type_v) && exact_str_p(kctx.type_v) {
                kctx.type_v
            } else {
                QNIL
            };
            let status_opt: Option<Option<i64>> = if nil_p(kctx.status_v) {
                Some(None)
            } else if fixnum_p(kctx.status_v) {
                Some(Some(fix2long(kctx.status_v)))
            } else {
                None
            };
            let disp_opt: Option<Option<&[u8]>> = if nil_p(kctx.disp_v) {
                Some(None)
            } else if kctx.disp_v == SYM_INLINE83 {
                Some(Some(b"inline"))
            } else if kctx.disp_v == SYM_ATTACHMENT83 {
                Some(Some(b"attachment"))
            } else if exact_str_p(kctx.disp_v) {
                Some(Some(std::slice::from_raw_parts(
                    rstring_ptr(kctx.disp_v),
                    rstring_len(kctx.disp_v) as usize,
                )))
            } else {
                None
            };
            let fn_opt: Option<Option<&[u8]>> = if nil_p(kctx.filename_v) {
                Some(None)
            } else if exact_str_p(kctx.filename_v) {
                Some(Some(std::slice::from_raw_parts(
                    rstring_ptr(kctx.filename_v),
                    rstring_len(kctx.filename_v) as usize,
                )))
            } else {
                None
            };
            if kctx.ok
                && !nil_p(sent_type)
                && status_opt.is_some()
                && disp_opt.is_some()
                && fn_opt.is_some()
            {
                if send_data_core83(
                    self_val,
                    store,
                    *argv,
                    sent_type,
                    disp_opt.unwrap(),
                    fn_opt.unwrap(),
                    status_opt.unwrap(),
                ) {
                    return QNIL;
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_SEND_DATA83, self_val, argc, argv)
}

/* ============================================================================
 * 4. Marcel::MimeType.for(name:) Extension Fastpath
 * ============================================================================ */

static mut UM_ORIG_MARCEL_FOR83: VALUE = QNIL;
static mut UM_ORIG_MARCEL_ADD83: VALUE = QNIL;
static mut UM_ORIG_MARCEL_REMOVE83: VALUE = QNIL;
static mut H_MARCEL_EXTS83: VALUE = QNIL;
static mut SYM_NAME83: VALUE = QNIL;

static MARCEL_EDIT_GEN83: AtomicU64 = AtomicU64::new(1);

struct MarcelExtSnapshot83 {
    hash_len: usize,
    edit_gen: u64,
    const_epoch: u64,
    map: HashMap<Box<[u8]>, Box<[u8]>>,
}

static MARCEL_SNAPSHOT83: RwLock<Option<MarcelExtSnapshot83>> = RwLock::new(None);

unsafe extern "C" fn rubun_marcel_magic_add83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    let r = call_orig_um_kw(UM_ORIG_MARCEL_ADD83, self_val, argc, argv);
    MARCEL_EDIT_GEN83.fetch_add(1, Ordering::Relaxed);
    r
}

unsafe extern "C" fn rubun_marcel_magic_remove83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    let r = call_orig_um_kw(UM_ORIG_MARCEL_REMOVE83, self_val, argc, argv);
    MARCEL_EDIT_GEN83.fetch_add(1, Ordering::Relaxed);
    r
}

unsafe extern "C" fn collect_marcel_exts_cb83(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let map = &mut *(arg as *mut HashMap<Box<[u8]>, Box<[u8]>>);
    if exact_str_p(k) && exact_str_p(v) {
        let kb = std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize);
        let vb = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
        let mut lv = Vec::with_capacity(vb.len());
        for &b in vb {
            lv.push(b.to_ascii_lowercase());
        }
        map.insert(kb.into(), lv.into_boxed_slice());
    }
    0
}

/// Exact port of Ruby `File.extname(name)` returning the extension WITHOUT the leading `.`.
/// Returns `None` if no extension (e.g. `""`, `"foo"`, `".bashrc"`, `"foo."`).
#[inline]
fn ruby_extname_no_dot83(name: &[u8]) -> Option<&[u8]> {
    let base = basename_slice83(name);
    if base.len() < 2 {
        return None;
    }
    // Find last '.' that is not at index 0 and not at last index
    let mut dot = None;
    for i in (1..base.len()).rev() {
        if base[i] == b'.' {
            // Trailing dot ("foo.") has empty extname in Ruby
            if i + 1 == base.len() {
                return None;
            }
            dot = Some(i);
            break;
        }
    }
    let idx = dot?;
    // If all characters before dot are '.' (e.g. "..foo"), Ruby File.extname("..foo") == ""
    if base[..idx].iter().all(|&b| b == b'.') {
        return None;
    }
    Some(&base[idx + 1..])
}

unsafe extern "C" fn rubun_marcel_mime_for83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if !nil_p(H_MARCEL_EXTS83)
        && exact_hash_p(H_MARCEL_EXTS83)
        && rb_keyword_given_p() != 0
        && (argc == 1 || (argc == 2 && nil_p(*argv)))
    {
        let kw = *argv.add((argc - 1) as usize);
        if exact_hash_p(kw) && rhash_size(kw) == 1 {
            let name_v = rb_hash_lookup2(kw, SYM_NAME83, QUNDEF);
            if exact_str_p(name_v) {
                let nb =
                    std::slice::from_raw_parts(rstring_ptr(name_v), rstring_len(name_v) as usize);
                let Some(ext) = ruby_extname_no_dot83(nb) else {
                    return rb_utf8_str_new(c"application/octet-stream".as_ptr(), 24);
                };
                if ext.len() <= 32 && ext.is_ascii() {
                    let mut lex = [0u8; 32];
                    for i in 0..ext.len() {
                        lex[i] = ext[i].to_ascii_lowercase();
                    }
                    let ext_key = &lex[..ext.len()];
                    let hlen = rhash_size(H_MARCEL_EXTS83);
                    let egen = MARCEL_EDIT_GEN83.load(Ordering::Relaxed);
                    let cep = rubun_const_epoch;

                    let found_opt: Option<Option<VALUE>> = {
                        let guard = MARCEL_SNAPSHOT83.read().unwrap();
                        match guard.as_ref() {
                            Some(snap)
                                if snap.hash_len == hlen
                                    && snap.edit_gen == egen
                                    && snap.const_epoch == cep =>
                            {
                                Some(snap.map.get(ext_key).map(|mime| {
                                    rb_utf8_str_new(
                                        mime.as_ptr() as *const c_char,
                                        mime.len() as c_long,
                                    )
                                }))
                            }
                            _ => None,
                        }
                    };
                    if let Some(mime_opt) = found_opt {
                        return match mime_opt {
                            Some(s) => s,
                            None => rb_utf8_str_new(c"application/octet-stream".as_ptr(), 24),
                        };
                    }

                    // Rebuild snapshot outside lock, then publish
                    let mut new_map: HashMap<Box<[u8]>, Box<[u8]>> =
                        HashMap::with_capacity(hlen + 16);
                    rb_hash_foreach(
                        H_MARCEL_EXTS83,
                        collect_marcel_exts_cb83,
                        &mut new_map as *mut HashMap<Box<[u8]>, Box<[u8]>> as VALUE,
                    );
                    let ret = match new_map.get(ext_key) {
                        Some(mime) => rb_utf8_str_new(
                            mime.as_ptr() as *const c_char,
                            mime.len() as c_long,
                        ),
                        None => rb_utf8_str_new(c"application/octet-stream".as_ptr(), 24),
                    };
                    {
                        let mut w = MARCEL_SNAPSHOT83.write().unwrap();
                        *w = Some(MarcelExtSnapshot83 {
                            hash_len: hlen,
                            edit_gen: egen,
                            const_epoch: cep,
                            map: new_map,
                        });
                    }
                    return ret;
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_MARCEL_FOR83, self_val, argc, argv)
}

/* ============================================================================
 * 5. String#unicode_normalize 7-bit ASCII Fastpath
 * ============================================================================ */

static mut UM_ORIG_STR_UNORM83: VALUE = QNIL;
static mut SYM_NFC83: VALUE = QNIL;
static mut SYM_NFD83: VALUE = QNIL;
static mut SYM_NFKC83: VALUE = QNIL;
static mut SYM_NFKD83: VALUE = QNIL;
static mut ENC_UTF8_IDX83: c_int = -1;
static mut ENC_USASCII_IDX83: c_int = -1;

unsafe extern "C" fn rubun_str_unicode_normalize83(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if rb_keyword_given_p() == 0
        && exact_str_p(self_val)
        && rb_enc_coderange(self_val) == RUBY_ENC_CODERANGE_7BIT
    {
        let enc = string_encoding_index(self_val);
        if enc == ENC_UTF8_IDX83 || enc == ENC_USASCII_IDX83 {
            let form_ok = if argc == 0 {
                true
            } else if argc == 1 {
                let f = *argv;
                f == SYM_NFC83 || f == SYM_NFD83 || f == SYM_NFKC83 || f == SYM_NFKD83
            } else {
                false
            };
            if form_ok {
                return rb_str_dup(self_val);
            }
        }
    }
    call_orig_um_kw(UM_ORIG_STR_UNORM83, self_val, argc, argv)
}

/* ============================================================================
 * Installer
 * ============================================================================ */

pub unsafe fn install() {
    if fast_skipped("wave83") {
        return;
    }

    if SYM_KEEP_ALIVE83 == QNIL {
        SYM_KEEP_ALIVE83 = id2sym(rb_intern(c"keep_alive".as_ptr()));
        SYM_CLOSE83 = id2sym(rb_intern(c"close".as_ptr()));
        SYM_RUN83 = id2sym(rb_intern(c"run".as_ptr()));
        SYM_ANY83 = id2sym(rb_intern(c"any".as_ptr()));
        SYM_FULL_HIJACK83 = id2sym(rb_intern(c"full_hijack".as_ptr()));

        IV_PUMA_APP83 = rb_intern(c"@app".as_ptr());
        IV_PUMA_EARLY_HINTS83 = rb_intern(c"@early_hints".as_ptr());
        IV_PUMA_STATUS83 = rb_intern(c"@status".as_ptr());
        IV_PUMA_ENABLE_KA83 = rb_intern(c"@enable_keep_alives".as_ptr());
        IV_PUMA_MAX_KA83 = rb_intern(c"@max_keep_alive".as_ptr());

        IV_CL_IO83 = rb_intern(c"@io".as_ptr());
        IV_CL_ENV83 = rb_intern(c"@env".as_ptr());
        IV_CL_PROTO_ENV83 = rb_intern(c"@proto_env".as_ptr());
        IV_CL_IO_BUF83 = rb_intern(c"@io_buffer".as_ptr());
        IV_CL_PARSER83 = rb_intern(c"@parser".as_ptr());
        IV_CL_READ_HEADER83 = rb_intern(c"@read_header".as_ptr());
        IV_CL_READ_PROXY83 = rb_intern(c"@read_proxy".as_ptr());
        IV_CL_EXPECT_PROXY83 = rb_intern(c"@expect_proxy_proto".as_ptr());
        IV_CL_PARSED_BYTES83 = rb_intern(c"@parsed_bytes".as_ptr());
        IV_CL_READY83 = rb_intern(c"@ready".as_ptr());
        IV_CL_BODY83 = rb_intern(c"@body".as_ptr());
        IV_CL_EMPTY_RACK_INPUT83 = rb_intern(c"@empty_rack_input".as_ptr());
        IV_CL_BODY_REMAIN83 = rb_intern(c"@body_remain".as_ptr());
        IV_CL_BODY_READ_START83 = rb_intern(c"@body_read_start".as_ptr());
        IV_CL_CHUNKED_BODY83 = rb_intern(c"@chunked_body".as_ptr());
        IV_CL_PEERIP83 = rb_intern(c"@peerip".as_ptr());
        IV_CL_REMOTE_ADDR_HDR83 = rb_intern(c"@remote_addr_header".as_ptr());
        IV_CL_ENV_SET_HTTP_VER83 = rb_intern(c"@env_set_http_version".as_ptr());
        IV_CL_SUPP_METHODS83 = rb_intern(c"@supported_http_methods".as_ptr());
        IV_CL_IN_LAST_CHUNK83 = rb_intern(c"@in_last_chunk".as_ptr());
        IV_CL_CL_LIMIT_EXC83 = rb_intern(c"@http_content_length_limit_exceeded".as_ptr());
        IV_CL_ERR_STATUS83 = rb_intern(c"@error_status_code".as_ptr());
        IV_CL_HEADER_DEADLINE83 = rb_intern(c"@header_deadline".as_ptr());
        IV_CL_REQ_SERVED83 = rb_intern(c"@requests_served".as_ptr());
        IV_CL_HIJACKED83 = rb_intern(c"@hijacked".as_ptr());
        IV_CL_HIJACK_PROC83 = rb_intern(c"@__rubun_hijack_proc".as_ptr());
        IV_CL_PENDING_WRITE83 = rb_intern(c"@pending_write".as_ptr());
        IV_CL_BUFFER83 = rb_intern(c"@buffer".as_ptr());
        IV_CL_BYTES_READ83 = rb_intern(c"@bytes_read".as_ptr());

        ID_FAST_WRITE_STR83 = rb_intern(c"fast_write_str".as_ptr());
        ID_RESET83 = rb_intern(c"reset".as_ptr());
        ID_LENGTH83 = rb_intern(c"length".as_ptr());
        ID_PARSER_EXEC83 = rb_intern(c"parser_execute".as_ptr());
        ID_PARSER_EXECUTE_RAW83 = rb_intern(c"execute".as_ptr());
        ID_PARSER_BODY83 = rb_intern(c"body".as_ptr());
        ID_PARSER_FINISHED83 = rb_intern(c"finished?".as_ptr());
        ID_PROCESS_ENV_BODY83 = rb_intern(c"process_env_body".as_ptr());
        ID_METHOD83 = rb_intern(c"method".as_ptr());
        ID_TO_PROC83 = rb_intern(c"to_proc".as_ptr());

        FSTR_SERVER_PROTOCOL83 = pin_fstr(b"SERVER_PROTOCOL");
        FSTR_HTTP_CONNECTION83 = pin_fstr(b"HTTP_CONNECTION");
        FSTR_REQUEST_METHOD83 = pin_fstr(b"REQUEST_METHOD");
        FSTR_REQUEST_URI83 = pin_fstr(b"REQUEST_URI");
        FSTR_REQUEST_PATH83 = pin_fstr(b"REQUEST_PATH");
        FSTR_PATH_INFO83 = pin_fstr(b"PATH_INFO");
        FSTR_HTTP_HOST83 = pin_fstr(b"HTTP_HOST");
        FSTR_SERVER_NAME83 = pin_fstr(b"SERVER_NAME");
        FSTR_SERVER_PORT83 = pin_fstr(b"SERVER_PORT");
        FSTR_REMOTE_ADDR83 = pin_fstr(b"REMOTE_ADDR");
        FSTR_HTTP_VERSION83 = pin_fstr(b"HTTP_VERSION");
        FSTR_PUMA_SOCKET83 = pin_fstr(b"puma.socket");
        FSTR_HTTPS_KEY83 = pin_fstr(b"HTTPS");
        FSTR_HTTP_XFP83 = pin_fstr(b"HTTP_X_FORWARDED_PROTO");
        FSTR_HTTP_XFS83 = pin_fstr(b"HTTP_X_FORWARDED_SCHEME");
        FSTR_HTTP_XFSSL83 = pin_fstr(b"HTTP_X_FORWARDED_SSL");
        FSTR_HTTP_TE83 = pin_fstr(b"HTTP_TRANSFER_ENCODING");
        FSTR_CONTENT_LEN83 = pin_fstr(b"CONTENT_LENGTH");
        FSTR_HTTP_EXPECT83 = pin_fstr(b"HTTP_EXPECT");
        FSTR_HTTP_COMMA_CL83 = pin_fstr(b"HTTP_CONTENT,LENGTH");
        FSTR_HTTP_COMMA_TE83 = pin_fstr(b"HTTP_TRANSFER,ENCODING");
        FSTR_HIJACK_P83 = pin_fstr(b"rack.hijack?");
        FSTR_HIJACK83 = pin_fstr(b"rack.hijack");
        FSTR_RACK_INPUT83 = pin_fstr(b"rack.input");
        FSTR_RACK_URL_SCHEME83 = pin_fstr(b"rack.url_scheme");
        FSTR_RACK_AFTER_REPLY83 = pin_fstr(b"rack.after_reply");
        FSTR_RACK_RESP_FINISHED83 = pin_fstr(b"rack.response_finished");
        FSTR_PUMA_BODY_WAIT83 = pin_fstr(b"puma.request_body_wait");
        FSTR_PORT_80_83 = pin_fstr(b"80");
        FSTR_PORT_443_83 = pin_fstr(b"443");
        FSTR_HTTP_83 = pin_fstr(b"http");
        FSTR_HTTPS_83 = pin_fstr(b"https");
        FSTR_CLOSE_83 = pin_fstr(b"close");

        IV_AC_PERFORMED83 = rb_intern(c"@_performed".as_ptr());
        IV_AC_VARY_ON_ACCEPT83 = rb_intern(c"@vary_on_accept".as_ptr());
        IV_AC_REQUEST83 = rb_intern(c"@_request".as_ptr());
        IV_REQ_ENV83 = rb_intern(c"@env".as_ptr());

        ID_ETAGGERS83 = rb_intern(c"_etaggers".as_ptr());
        ID_VIEWS_DIGEST83 = rb_intern(c"VIEWS_DIGEST".as_ptr());
        ID_HEAD83 = rb_intern(c"head".as_ptr());
        ID_TO_S83 = rb_intern(c"to_s".as_ptr());
        ID_APPLY_VARY83 = rb_intern(c"apply_vary_header".as_ptr());

        SYM_PUBLIC83 = id2sym(rb_intern(c"public".as_ptr()));
        SYM_PRIVATE83 = id2sym(rb_intern(c"private".as_ptr()));
        SYM_MUST_REVAL83 = id2sym(rb_intern(c"must_revalidate".as_ptr()));
        SYM_SWR83 = id2sym(rb_intern(c"stale_while_revalidate".as_ptr()));
        SYM_SIE83 = id2sym(rb_intern(c"stale_if_error".as_ptr()));
        SYM_IMMUTABLE83 = id2sym(rb_intern(c"immutable".as_ptr()));

        SYM_ETAG83 = id2sym(rb_intern(c"etag".as_ptr()));
        SYM_WEAK_ETAG83 = id2sym(rb_intern(c"weak_etag".as_ptr()));
        SYM_STRONG_ETAG83 = id2sym(rb_intern(c"strong_etag".as_ptr()));
        SYM_LAST_MODIFIED83 = id2sym(rb_intern(c"last_modified".as_ptr()));
        SYM_CACHE_CONTROL83 = id2sym(rb_intern(c"cache_control".as_ptr()));
        SYM_TEMPLATE83 = id2sym(rb_intern(c"template".as_ptr()));
        SYM_NOT_MODIFIED83 = id2sym(rb_intern(c"not_modified".as_ptr()));

        SYM_TYPE83 = id2sym(rb_intern(c"type".as_ptr()));
        SYM_DISPOSITION83 = id2sym(rb_intern(c"disposition".as_ptr()));
        SYM_FILENAME83 = id2sym(rb_intern(c"filename".as_ptr()));
        SYM_STATUS83 = id2sym(rb_intern(c"status".as_ptr()));
        SYM_CONTENT_TYPE83 = id2sym(rb_intern(c"content_type".as_ptr()));
        SYM_INLINE83 = id2sym(rb_intern(c"inline".as_ptr()));
        SYM_ATTACHMENT83 = id2sym(rb_intern(c"attachment".as_ptr()));

        FSTR_LAST_MOD_LOWER83 = pin_fstr(b"last-modified");
        FSTR_CONTENT_DISP83 = pin_fstr(b"Content-Disposition");
        FSTR_CONTENT_DISP_LOWER83 = pin_fstr(b"content-disposition");
        FSTR_CONTENT_TE83 = pin_fstr(b"Content-Transfer-Encoding");
        FSTR_CONTENT_TE_LOWER83 = pin_fstr(b"content-transfer-encoding");
        FSTR_BINARY83 = pin_fstr(b"binary");
        FSTR_INLINE83 = pin_fstr(b"inline");
        FSTR_ATTACHMENT83 = pin_fstr(b"attachment");
        FSTR_HTTP_INM83 = pin_fstr(b"HTTP_IF_NONE_MATCH");
        FSTR_HTTP_IMS83 = pin_fstr(b"HTTP_IF_MODIFIED_SINCE");
        FSTR_HTTP_TURBO_FRAME83 = pin_fstr(b"HTTP_TURBO_FRAME");

        SYM_NAME83 = id2sym(rb_intern(c"name".as_ptr()));
        SYM_NFC83 = id2sym(rb_intern(c"nfc".as_ptr()));
        SYM_NFD83 = id2sym(rb_intern(c"nfd".as_ptr()));
        SYM_NFKC83 = id2sym(rb_intern(c"nfkc".as_ptr()));
        SYM_NFKD83 = id2sym(rb_intern(c"nfkd".as_ptr()));
        ENC_UTF8_IDX83 = rb_utf8_encindex();
        ENC_USASCII_IDX83 = rb_usascii_encindex();
    }

    if nil_p(C_TCP_SOCKET83) {
        let id_tcp = rb_intern(c"TCPSocket".as_ptr());
        if const_ready(rb_cObject, id_tcp) {
            let c = rb_const_get_at(rb_cObject, id_tcp);
            if rb_type_p(c, RUBY_T_CLASS) {
                C_TCP_SOCKET83 = c;
                rubun_gc_pin(C_TCP_SOCKET83);
            }
        }
    }

    let prev = rubun_installing;
    rubun_installing = 1;

    // 1 & 2. Puma::Response & Puma::Client fastpaths
    if !nil_p(C_TCP_SOCKET83) {
        let id_puma = rb_intern(c"Puma".as_ptr());
        if const_ready(rb_cObject, id_puma) {
            let m_puma = rb_const_get_at(rb_cObject, id_puma);
            let id_cl = rb_intern(c"Client".as_ptr());
            let id_ce = rb_intern(c"ConnectionError".as_ptr());
            let id_pe_err = rb_intern(c"HttpParserError".as_ptr());
            let id_pe501 = rb_intern(c"HttpParserError501".as_ptr());
            let id_iobuf = rb_intern(c"IOBuffer".as_ptr());
            if nil_p(C_PUMA_CLIENT83) && const_ready(m_puma, id_cl) {
                C_PUMA_CLIENT83 = rb_const_get_at(m_puma, id_cl);
                rubun_gc_pin(C_PUMA_CLIENT83);
            }
            if nil_p(C_PUMA_IO_BUF83) && const_ready(m_puma, id_iobuf) {
                C_PUMA_IO_BUF83 = rb_const_get_at(m_puma, id_iobuf);
                rubun_gc_pin(C_PUMA_IO_BUF83);
            }
            if nil_p(E_PUMA_CONN_ERR83) && const_ready(m_puma, id_ce) {
                E_PUMA_CONN_ERR83 = rb_const_get_at(m_puma, id_ce);
                rubun_gc_pin(E_PUMA_CONN_ERR83);
            }
            if nil_p(E_PUMA_PARSER_ERR83) && const_ready(m_puma, id_pe_err) {
                E_PUMA_PARSER_ERR83 = rb_const_get_at(m_puma, id_pe_err);
                rubun_gc_pin(E_PUMA_PARSER_ERR83);
            }
            if nil_p(E_PUMA_PARSER_ERR501_83) && const_ready(m_puma, id_pe501) {
                E_PUMA_PARSER_ERR501_83 = rb_const_get_at(m_puma, id_pe501);
                rubun_gc_pin(E_PUMA_PARSER_ERR501_83);
            }
            if !nil_p(C_PUMA_IO_BUF83)
                && !fast_skipped("w83_puma_iobuf_reset")
                && nil_p(UM_ORIG_PUMA_IO_BUF_RESET83)
            {
                let id_rs = rb_intern(c"reset".as_ptr());
                if crate::fast_rails::stock_method(C_PUMA_IO_BUF83, id_rs, b"puma/io_buffer.rb") {
                    install_own_hook_fast(
                        C_PUMA_IO_BUF83,
                        C_PUMA_IO_BUF83,
                        false,
                        false,
                        b"reset\0",
                        rubun_puma_io_buffer_reset83 as *const c_void,
                        0,
                        ptr::addr_of_mut!(UM_ORIG_PUMA_IO_BUF_RESET83),
                    );
                }
            }
            let id_resp = rb_intern(c"Response".as_ptr());
            if !nil_p(C_PUMA_CLIENT83) && const_ready(m_puma, id_resp) {
                let m_resp = rb_const_get_at(m_puma, id_resp);
                if !fast_skipped("w83_puma_handle_req") && nil_p(UM_ORIG_PUMA_HANDLE_REQ83) {
                    let id_hr = rb_intern(c"handle_request".as_ptr());
                    if crate::fast_rails::stock_method(m_resp, id_hr, b"puma/response.rb") {
                        install_own_hook(
                            m_resp,
                            m_resp,
                            false,
                            false,
                            b"handle_request\0",
                            rubun_puma_handle_request83 as *const c_void,
                            -1,
                            ptr::addr_of_mut!(UM_ORIG_PUMA_HANDLE_REQ83),
                        );
                    }
                }
                if !fast_skipped("w83_puma_prepare_resp") && nil_p(UM_ORIG_PUMA_PREPARE_RESP83) {
                    let id_pr = rb_intern(c"prepare_response".as_ptr());
                    if crate::fast_rails::stock_method(m_resp, id_pr, b"puma/response.rb") {
                        install_own_hook(
                            m_resp,
                            m_resp,
                            false,
                            false,
                            b"prepare_response\0",
                            rubun_puma_prepare_response83 as *const c_void,
                            -1,
                            ptr::addr_of_mut!(UM_ORIG_PUMA_PREPARE_RESP83),
                        );
                    }
                }
            }
            if !nil_p(C_PUMA_CLIENT83) {
                if nil_p(V_PUMA_EMPTY_BODY83) {
                    let id_eb = rb_intern(c"EmptyBody".as_ptr());
                    if const_ready(C_PUMA_CLIENT83, id_eb) {
                        V_PUMA_EMPTY_BODY83 = rb_const_get_at(C_PUMA_CLIENT83, id_eb);
                        rubun_gc_pin(V_PUMA_EMPTY_BODY83);
                    }
                }
                if !fast_skipped("w83_puma_client_reset") && nil_p(UM_ORIG_PUMA_CLIENT_RESET83) {
                    let id_rs = rb_intern(c"reset".as_ptr());
                    if crate::fast_rails::stock_method(C_PUMA_CLIENT83, id_rs, b"puma/client.rb") {
                        install_own_hook_fast(
                            C_PUMA_CLIENT83,
                            C_PUMA_CLIENT83,
                            false,
                            false,
                            b"reset\0",
                            rubun_puma_client_reset83 as *const c_void,
                            0,
                            ptr::addr_of_mut!(UM_ORIG_PUMA_CLIENT_RESET83),
                        );
                    }
                }
                if !fast_skipped("w83_puma_process_env") && nil_p(UM_ORIG_PUMA_CLIENT_PROC_ENV83) {
                    let id_pe = rb_intern(c"process_env_body".as_ptr());
                    if crate::fast_rails::stock_method(C_PUMA_CLIENT83, id_pe, b"puma/client.rb") {
                        install_own_hook_fast(
                            C_PUMA_CLIENT83,
                            C_PUMA_CLIENT83,
                            false,
                            false,
                            b"process_env_body\0",
                            rubun_puma_client_process_env_body83 as *const c_void,
                            0,
                            ptr::addr_of_mut!(UM_ORIG_PUMA_CLIENT_PROC_ENV83),
                        );
                    }
                }
                if !fast_skipped("w83_puma_try_to_finish") && nil_p(UM_ORIG_PUMA_CLIENT_TRY_FIN83) {
                    let id_tf = rb_intern(c"try_to_finish".as_ptr());
                    if crate::fast_rails::stock_method(C_PUMA_CLIENT83, id_tf, b"puma/client.rb") {
                        install_own_hook(
                            C_PUMA_CLIENT83,
                            C_PUMA_CLIENT83,
                            false,
                            false,
                            b"try_to_finish\0",
                            rubun_puma_client_try_to_finish83 as *const c_void,
                            -1,
                            ptr::addr_of_mut!(UM_ORIG_PUMA_CLIENT_TRY_FIN83),
                        );
                    }
                }
                if !fast_skipped("w83_puma_eagerly_finish") && nil_p(UM_ORIG_PUMA_CLIENT_EAGER83) {
                    let id_ef = rb_intern(c"eagerly_finish".as_ptr());
                    if crate::fast_rails::stock_method(C_PUMA_CLIENT83, id_ef, b"puma/client.rb") {
                        install_own_hook(
                            C_PUMA_CLIENT83,
                            C_PUMA_CLIENT83,
                            false,
                            false,
                            b"eagerly_finish\0",
                            rubun_puma_client_eagerly_finish83 as *const c_void,
                            -1,
                            ptr::addr_of_mut!(UM_ORIG_PUMA_CLIENT_EAGER83),
                        );
                    }
                }
            }
        }
    }

    // 3. ActionController::Base static/freshness hooks (Roundhouse standalone runtime only)
    if !fast_skipped("w83_ac_static")
        && !nil_p(C_HEADER_STORE)
        && !nil_p(C_CACHE_CONTROL_STORE67)
    {
        let id_ac = rb_intern(c"ActionController".as_ptr());
        if const_ready(rb_cObject, id_ac) {
            let m_ac = rb_const_get_at(rb_cObject, id_ac);
            let id_base = rb_intern(c"Base".as_ptr());
            if const_ready(m_ac, id_base) {
                let c_base = rb_const_get_at(m_ac, id_base);
                if nil_p(C_AC_BASE83) {
                    C_AC_BASE83 = c_base;
                    rubun_gc_pin(C_AC_BASE83);
                }
                let id_ei = rb_intern(c"expires_in".as_ptr());
                if nil_p(UM_ORIG_EXPIRES_IN83)
                    && crate::fast_rails::stock_method(
                        c_base,
                        id_ei,
                        b"action_controller_freshness.rb",
                    )
                {
                    install_own_hook(
                        c_base,
                        c_base,
                        false,
                        false,
                        b"expires_in\0",
                        rubun_ac_expires_in83 as *const c_void,
                        -1,
                        ptr::addr_of_mut!(UM_ORIG_EXPIRES_IN83),
                    );
                }
                let id_st = rb_intern(c"stale?".as_ptr());
                if nil_p(UM_ORIG_STALE_P83)
                    && crate::fast_rails::stock_method(
                        c_base,
                        id_st,
                        b"action_controller_freshness.rb",
                    )
                {
                    install_own_hook(
                        c_base,
                        c_base,
                        false,
                        false,
                        b"stale?\0",
                        rubun_ac_stale_p83 as *const c_void,
                        -1,
                        ptr::addr_of_mut!(UM_ORIG_STALE_P83),
                    );
                }
                let id_sf = rb_intern(c"send_file".as_ptr());
                if nil_p(UM_ORIG_SEND_FILE83)
                    && crate::fast_rails::stock_method(
                        c_base,
                        id_sf,
                        b"action_controller_send_data.rb",
                    )
                {
                    install_own_hook(
                        c_base,
                        c_base,
                        false,
                        false,
                        b"send_file\0",
                        rubun_ac_send_file83 as *const c_void,
                        -1,
                        ptr::addr_of_mut!(UM_ORIG_SEND_FILE83),
                    );
                }
                let id_sd = rb_intern(c"send_data".as_ptr());
                if nil_p(UM_ORIG_SEND_DATA83)
                    && crate::fast_rails::stock_method(
                        c_base,
                        id_sd,
                        b"action_controller_send_data.rb",
                    )
                {
                    install_own_hook(
                        c_base,
                        c_base,
                        false,
                        false,
                        b"send_data\0",
                        rubun_ac_send_data83 as *const c_void,
                        -1,
                        ptr::addr_of_mut!(UM_ORIG_SEND_DATA83),
                    );
                }
                let sc_base = rb_singleton_class(c_base);
                let id_cd = rb_intern(c"content_disposition".as_ptr());
                if nil_p(UM_ORIG_CONTENT_DISP83)
                    && crate::fast_rails::stock_method(
                        sc_base,
                        id_cd,
                        b"action_controller_send_data.rb",
                    )
                {
                    install_own_hook_fast(
                        sc_base,
                        c_base,
                        true,
                        false,
                        b"content_disposition\0",
                        rubun_ac_content_disposition83 as *const c_void,
                        2,
                        ptr::addr_of_mut!(UM_ORIG_CONTENT_DISP83),
                    );
                }
            }
        }
    }

    // 4. Marcel::MimeType.for(name:) fastpath
    if !fast_skipped("w83_marcel_mime") && nil_p(UM_ORIG_MARCEL_FOR83) {
        let id_marcel = rb_intern(c"Marcel".as_ptr());
        if const_ready(rb_cObject, id_marcel) {
            let m_marcel = rb_const_get_at(rb_cObject, id_marcel);
            let id_mt = rb_intern(c"MimeType".as_ptr());
            let id_magic = rb_intern(c"Magic".as_ptr());
            let id_exts = rb_intern(c"EXTENSIONS".as_ptr());
            if const_ready(m_marcel, id_mt) && const_ready(m_marcel, id_magic) {
                let c_mt = rb_const_get_at(m_marcel, id_mt);
                let c_magic = rb_const_get_at(m_marcel, id_magic);
                let h_exts = if const_ready(c_magic, id_exts) {
                    rb_const_get_at(c_magic, id_exts)
                } else if const_ready(m_marcel, id_exts) {
                    rb_const_get_at(m_marcel, id_exts)
                } else {
                    QNIL
                };
                if exact_hash_p(h_exts) {
                    H_MARCEL_EXTS83 = h_exts;
                    rubun_gc_pin(H_MARCEL_EXTS83);
                    let sc_mt = rb_singleton_class(c_mt);
                    let sc_magic = rb_singleton_class(c_magic);
                    let id_for = rb_intern(c"for".as_ptr());
                    if crate::fast_rails::stock_method(sc_mt, id_for, b"marcel/mime_type.rb") {
                        install_own_hook(
                            sc_mt,
                            c_mt,
                            true,
                            false,
                            b"for\0",
                            rubun_marcel_mime_for83 as *const c_void,
                            -1,
                            ptr::addr_of_mut!(UM_ORIG_MARCEL_FOR83),
                        );
                        install_own_hook(
                            sc_magic,
                            c_magic,
                            true,
                            false,
                            b"add\0",
                            rubun_marcel_magic_add83 as *const c_void,
                            -1,
                            ptr::addr_of_mut!(UM_ORIG_MARCEL_ADD83),
                        );
                        install_own_hook(
                            sc_magic,
                            c_magic,
                            true,
                            false,
                            b"remove\0",
                            rubun_marcel_magic_remove83 as *const c_void,
                            -1,
                            ptr::addr_of_mut!(UM_ORIG_MARCEL_REMOVE83),
                        );
                    }
                }
            }
        }
    }

    // 5. String#unicode_normalize 7-bit ASCII fastpath
    if !fast_skipped("w83_str_unicode_norm") && nil_p(UM_ORIG_STR_UNORM83) {
        let id_un = rb_intern(c"unicode_normalize".as_ptr());
        if rb_method_boundp(rb_cString, id_un, 0) != 0 {
            install_own_hook(
                rb_cString,
                rb_cString,
                false,
                false,
                b"unicode_normalize\0",
                rubun_str_unicode_normalize83 as *const c_void,
                -1,
                ptr::addr_of_mut!(UM_ORIG_STR_UNORM83),
            );
        }
    }

    rubun_installing = prev;
}

#[cfg(test)]
mod tests_w83 {
    use super::*;

    #[test]
    fn test_ruby_extname_no_dot83() {
        assert_eq!(ruby_extname_no_dot83(b"index.html"), Some(&b"html"[..]));
        assert_eq!(ruby_extname_no_dot83(b"a/b/c.min.js"), Some(&b"js"[..]));
        assert_eq!(ruby_extname_no_dot83(b"a/b/INDEX.HTML"), Some(&b"HTML"[..]));
        assert_eq!(ruby_extname_no_dot83(b".bashrc"), None);
        assert_eq!(ruby_extname_no_dot83(b"..foo"), None);
        assert_eq!(ruby_extname_no_dot83(b"foo."), None);
        assert_eq!(ruby_extname_no_dot83(b"foo"), None);
        assert_eq!(ruby_extname_no_dot83(b"a.d/foo"), None);
    }

    #[test]
    fn test_content_disposition_format83() {
        let mut buf = Vec::new();
        format_content_disposition_into83(b"inline", b"index.html", &mut buf);
        assert_eq!(
            &buf,
            b"inline; filename=\"index.html\"; filename*=UTF-8''index.html"
        );
        format_content_disposition_into83(b"inline", "Análise 1.html".as_bytes(), &mut buf);
        assert_eq!(
            &buf,
            b"inline; filename=\"An%3Flise 1.html\"; filename*=UTF-8''An%C3%A1lise%201.html"
        );
    }

    #[test]
    fn test_httpdate_utc83() {
        assert_eq!(&format_httpdate_utc83(0), b"Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            &format_httpdate_utc83(1735505434),
            b"Sun, 29 Dec 2024 20:50:34 GMT"
        );
    }
}
