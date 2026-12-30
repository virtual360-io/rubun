#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_wave34.rs — Wave 84 Compiled Puma Native Engine Fastpaths
 *
 * 100% generic Puma / Ruby / HTTP server engine accelerations, strictly guarded
 * by `stock_method` + runtime method-epoch watchpoints, GC-compaction-safe rooting,
 * fork safety, and Puma 6/7/8.2+ compatibility checks:
 *
 *   1. `Puma::Client` hot helpers (`#timeout`, `#set_timeout`, `#set_read_timeout`,
 *      `#io_ok?`, `#can_close?`, `#has_back_to_back_requests?`, `#write_pending?`):
 *      direct `clock_gettime(CLOCK_MONOTONIC)` (eliminating per-iteration Array
 *      allocation in `Client#timeout`) and direct fd/ivar checks.
 *   2. `Puma::Server` Linux socket syscalls (`#closed_socket?`, `#cork_socket`,
 *      `#uncork_socket`): stack-allocated `TCP_INFO` / `TCP_CORK` eliminating
 *      per-request `Socket::Option` + `unpack("C")` Array allocations.
 *   3. `Puma::Reactor` (`#interests`, `#add`, `#wakeup!`): direct C dispatch into
 *      stock `Puma::Server#reactor_wakeup`, zero-alloc timeout Hash management,
 *      and zero Ruby rescue frame overhead.
 *   4. `Puma::Server#reactor_wakeup`: inline non-blocking `ThrusterCache` HTTP/1.1
 *      wire fast-reply right on the Reactor thread (complete write OR lossless
 *      non-blocking tail handoff via Puma's `@pending_write`), eliminating
 *      `epoll_ctl(DEL/ADD)`, `eventfd`, `ThreadPool` Mutex/CondVar/GVL handoff,
 *      and `process_client` on keep-alive cache hits; plus zero-closure miss path.
 *   5. `Puma::Server#process_client`: zero-closure, zero-`@shutdown_mutex`
 *      steady-state keep-alive loop for uncached / dynamic / authenticated routes,
 *      preserving exact `StandardError -> client_error`, `ForceShutdown`,
 *      pipelining, and `ensure` (`io_buffer.reset` + `close_client_safely`) parity.
 */

use crate::core_rt::*;
use crate::fast_rails::fast_skipped;
use crate::fast_wave17::{
    tc_is_stock_middleware_nonempty83, tc_try_puma_wire_hit83, tc_try_raw_wire_hit84,
};
use crate::fast_wave30::{
    call_orig_um0, call_orig_um1, call_orig_um_kw, const_ready, install_own_hook,
    install_own_hook_fast, monotonic_secs, pin_fstr, request_has_close_bytes, IV_PUMA_DATE_HEADER,
    IV_PUMA_QUEUE_REQUESTS, PUMA_HAS_DATE_HEADER,
};
use crate::fast_wave33::{
    puma_client_feed_bytes83, puma_client_reset_fast83, puma_client_try_read_and_parse83,
    puma_io_buffer_reset_fast83, set_last_req_tc_hit84, take_last_req_tc_hit84, WireBufGuard83,
    C_PUMA_CLIENT83, C_TCP_SOCKET83,
    E_PUMA_CONN_ERR83, FSTR_HTTP_CONNECTION83, FSTR_RACK_AFTER_REPLY83,
    FSTR_RACK_RESP_FINISHED83, FSTR_SERVER_PROTOCOL83, ID_RESET83, IV_CL_BUFFER83,
    IV_CL_BYTES_READ83, IV_CL_ENV83, IV_CL_HEADER_DEADLINE83, IV_CL_HIJACKED83, IV_CL_IO83,
    IV_CL_IO_BUF83, IV_CL_PARSED_BYTES83, IV_CL_PENDING_WRITE83, IV_CL_READ_HEADER83,
    IV_CL_READ_PROXY83, IV_CL_READY83, IV_CL_REQ_SERVED83, IV_CL_SUPP_METHODS83, IV_PUMA_APP83,
    IV_PUMA_EARLY_HINTS83, IV_PUMA_ENABLE_KA83, IV_PUMA_MAX_KA83, IV_PUMA_STATUS83,
    SEND_NONBLOCK_FLAGS, SYM_ANY83, SYM_KEEP_ALIVE83, SYM_RUN83,
};
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::ptr;

/* ============================================================================
 * Cached Classes, Symbols, IDs, Original UnboundMethods & Epoch Watchpoints
 * ============================================================================ */

static mut C_PUMA_SERVER84: VALUE = QNIL;
static mut C_PUMA_REACTOR84: VALUE = QNIL;
static mut C_PUMA_TP84: VALUE = QNIL;
static mut M_PUMA_RESPONSE84: VALUE = QNIL;

static mut E_EOF_ERROR84: VALUE = QNIL;
static mut E_IO_ERROR84: VALUE = QNIL;
static mut E_THREAD_ERROR84: VALUE = QNIL;
static mut E_CLOSED_QUEUE84: VALUE = QNIL;

static mut SYM_R84: VALUE = QNIL;
static mut SYM_W84: VALUE = QNIL;
static mut SYM_ASYNC84: VALUE = QNIL;
static mut SYM_STOP84: VALUE = QNIL;
static mut SYM_RESTART84: VALUE = QNIL;

static mut FSTR_GET84: VALUE = QNIL;
static mut FSTR_HEAD84: VALUE = QNIL;

static mut UM_ORIG_CL_TIMEOUT84: VALUE = QNIL;
static mut UM_ORIG_CL_SET_TIMEOUT84: VALUE = QNIL;
static mut UM_ORIG_CL_SET_READ_TIMEOUT84: VALUE = QNIL;
static mut UM_ORIG_CL_IO_OK84: VALUE = QNIL;
static mut UM_ORIG_CL_CAN_CLOSE84: VALUE = QNIL;
static mut UM_ORIG_CL_B2B84: VALUE = QNIL;
static mut UM_ORIG_CL_WRITE_PENDING84: VALUE = QNIL;

#[cfg(target_os = "linux")]
static mut UM_ORIG_SRV_CLOSED_SOCKET84: VALUE = QNIL;
#[cfg(target_os = "linux")]
static mut UM_ORIG_SRV_CORK84: VALUE = QNIL;
#[cfg(target_os = "linux")]
static mut UM_ORIG_SRV_UNCORK84: VALUE = QNIL;

static mut UM_ORIG_REACTOR_INTERESTS84: VALUE = QNIL;
static mut UM_ORIG_REACTOR_ADD84: VALUE = QNIL;
static mut UM_ORIG_REACTOR_WAKEUP_BANG84: VALUE = QNIL;

static mut UM_ORIG_SRV_REACTOR_WAKEUP84: VALUE = QNIL;
static mut UM_ORIG_SRV_PROCESS_CLIENT84: VALUE = QNIL;

// Instance variable IDs
static mut IV_CL_TO_IO84: ID = 0;
static mut IV_CL_TIMEOUT_AT84: ID = 0;
static mut IV_CL_REACTOR_ERROR84: ID = 0;

static mut IV_SRV_PRECHECK_CLOSING84: ID = 0;
static mut IV_SRV_REQ_COUNT84: ID = 0;
static mut IV_SRV_PERSISTENT_TIMEOUT84: ID = 0;
static mut IV_SRV_FIRST_DATA_TIMEOUT84: ID = 0;
static mut IV_SRV_THREAD_POOL84: ID = 0;
static mut IV_SRV_REACTOR84: ID = 0;

static mut IV_TP_WAITING84: ID = 0;
static mut IV_TP_FORCE_SHUTDOWN84: ID = 0;
static mut IV_TP_OUT_OF_BAND84: ID = 0;

static mut IV_REACTOR_SELECTOR84: ID = 0;
static mut IV_REACTOR_INPUT84: ID = 0;
static mut IV_REACTOR_TIMEOUTS84: ID = 0;
static mut IV_REACTOR_EARLY_TIMEOUTS84: ID = 0;
static mut IV_REACTOR_EARLIEST84: ID = 0;
static mut IV_REACTOR_EARLY_EARLIEST84: ID = 0;
static mut IV_REACTOR_LAST_TIMEOUT_AT84: ID = 0;
static mut IV_REACTOR_EARLY_LAST_TIMEOUT_AT84: ID = 0;
static mut IV_REACTOR_NEEDS_EARLY_SORT84: ID = 0;
static mut IV_REACTOR_BLOCK84: ID = 0;
static mut IV_REACTOR_SIZE84: ID = 0;
static mut IV_REACTOR_RUBUN_SRV84: ID = 0;
static mut IV_REACTOR_RUBUN_BLK84: ID = 0;

// Method IDs
static mut ID_INST_METHOD84: ID = 0;
static mut ID_OWNER84: ID = 0;
static mut ID_SOURCE_LOCATION84: ID = 0;
static mut ID_CALL84: ID = 0;
static mut ID_LSHIFT84: ID = 0;
static mut ID_WAKEUP84: ID = 0;
static mut ID_DEREGISTER84: ID = 0;
static mut ID_DELETE_TIMEOUT84: ID = 0;
static mut ID_INSERT_TIMEOUT84: ID = 0;
static mut ID_SORT_EARLY_TIMEOUTS84: ID = 0;
static mut ID_REACTOR_WAKEUP84: ID = 0;
static mut ID_HANDLE_REQUEST84: ID = 0;
static mut ID_PROCESS_CLIENT84: ID = 0;
static mut ID_CLOSE_CLIENT_SAFELY84: ID = 0;
static mut ID_CLIENT_ERROR84: ID = 0;
static mut ID_TIMEOUT_BANG84: ID = 0;
static mut ID_WITH_MUTEX84: ID = 0;
static mut ID_WITH_FORCE_SHUTDOWN84: ID = 0;
static mut ID_PROC_B2B84: ID = 0;
static mut ID_EAGERLY_FINISH84: ID = 0;
static mut ID_FINISH84: ID = 0;
static mut ID_SHUTDOWN_BODY_LIMIT84: ID = 0;
static mut ID_ADD84: ID = 0;

// Epoch-cached watchpoints ensuring inline reactor fast-reply & direct wakeup
// automatically disable themselves if user code monkey-patches Puma methods.
static mut WP_RW_EP84: u64 = u64::MAX;
static mut WP_RW_OK84: bool = false;
static mut WP_HR_EP84: u64 = u64::MAX;
static mut WP_HR_OK84: bool = false;
static mut WP_PC_EP84: u64 = u64::MAX;
static mut WP_PC_OK84: bool = false;

#[inline]
unsafe fn num_to_f64_fast84(v: VALUE) -> Option<f64> {
    if flonum_p(v) || (!special_const_p(v) && rb_type_p(v, RUBY_T_FLOAT)) {
        Some(rfloat_value(v))
    } else if fixnum_p(v) {
        Some(fix2long(v) as f64)
    } else {
        None
    }
}

/// Returns true iff `cls#mid` resolves to an unchanged C hook (or stock Puma Ruby
/// method ending in `stock_suffix`), cached by `rubun_epoch_for_id(mid)`.
#[inline]
unsafe fn puma_method_stock_or_hook84(
    cls: VALUE,
    expected_owner: VALUE,
    mid: ID,
    stock_suffix: &[u8],
    last_ep: *mut u64,
    cached_ok: *mut bool,
) -> bool {
    let ep = rubun_epoch_for_id(mid);
    if *last_ep == ep {
        return *cached_ok;
    }
    let mut ok = false;
    if !nil_p(cls) && ID_INST_METHOD84 != 0 && rb_method_boundp(cls, mid, 0) != 0 {
        let sym = id2sym(mid);
        let um = rb_funcallv(cls, ID_INST_METHOD84, 1, &sym);
        let owner = rb_funcallv(um, ID_OWNER84, 0, ptr::null());
        if owner == expected_owner {
            let raw_loc = crate::patch_rt::rubun_raw_source_location(um);
            if nil_p(raw_loc) {
                ok = true;
            } else if exact_ary_p(raw_loc) && rarray_len(raw_loc) >= 1 {
                let p = rarray_aref(raw_loc, 0);
                if exact_str_p(p) {
                    let pb = std::slice::from_raw_parts(rstring_ptr(p), rstring_len(p) as usize);
                    ok = pb.ends_with(stock_suffix);
                }
            }
        }
    }
    *last_ep = ep;
    *cached_ok = ok;
    ok
}

#[inline]
unsafe fn reactor_wakeup_hook_active84() -> bool {
    let ep = rubun_epoch_for_id(ID_REACTOR_WAKEUP84);
    if WP_RW_EP84 == ep {
        return WP_RW_OK84;
    }
    let mut ok = false;
    if !nil_p(C_PUMA_SERVER84) && !nil_p(UM_ORIG_SRV_REACTOR_WAKEUP84) {
        let sym = id2sym(ID_REACTOR_WAKEUP84);
        let um = rb_funcallv(C_PUMA_SERVER84, ID_INST_METHOD84, 1, &sym);
        ok = rb_funcallv(um, ID_OWNER84, 0, ptr::null()) == C_PUMA_SERVER84
            && nil_p(crate::patch_rt::rubun_raw_source_location(um));
    }
    WP_RW_EP84 = ep;
    WP_RW_OK84 = ok;
    ok
}

/* ============================================================================
 * 1. Puma::Client Fast Helpers (Zero-Alloc Monotonic Timeouts & Socket Checks)
 * ============================================================================ */

#[inline]
unsafe fn puma_client_set_timeout_fast84(client: VALUE, val: VALUE) -> Option<VALUE> {
    if let Some(dv) = num_to_f64_fast84(val) {
        let t = rb_float_new(monotonic_secs() + dv);
        rb_ivar_set(client, IV_CL_TIMEOUT_AT84, t);
        return Some(t);
    }
    None
}

#[inline]
unsafe fn puma_client_set_read_timeout_fast84(client: VALUE, val: VALUE) -> Option<VALUE> {
    if let Some(dv) = num_to_f64_fast84(val) {
        let t = rb_float_new(monotonic_secs() + dv);
        rb_ivar_set(client, IV_CL_TIMEOUT_AT84, t);
        let in_data = !(rtest(rb_ivar_get(client, IV_CL_READ_HEADER83))
            || rtest(rb_ivar_get(client, IV_CL_READ_PROXY83)));
        if in_data {
            return Some(QNIL);
        }
        let hd = rb_ivar_get(client, IV_CL_HEADER_DEADLINE83);
        if rtest(hd) {
            rb_ivar_set(client, IV_CL_TIMEOUT_AT84, hd);
            return Some(hd);
        } else {
            rb_ivar_set(client, IV_CL_HEADER_DEADLINE83, t);
            return Some(t);
        }
    }
    None
}

unsafe extern "C" fn rubun_puma_client_timeout84(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_PUMA_CLIENT83 {
        let t_at = rb_ivar_get(self_val, IV_CL_TIMEOUT_AT84);
        if let Some(at_f) = num_to_f64_fast84(t_at) {
            let diff = at_f - monotonic_secs();
            return if diff > 0.0 {
                rb_float_new(diff)
            } else {
                long2fix(0)
            };
        }
    }
    call_orig_um0(UM_ORIG_CL_TIMEOUT84, self_val)
}

unsafe extern "C" fn rubun_puma_client_set_timeout84(self_val: VALUE, val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_PUMA_CLIENT83 {
        if let Some(res) = puma_client_set_timeout_fast84(self_val, val) {
            return res;
        }
    }
    call_orig_um1(UM_ORIG_CL_SET_TIMEOUT84, self_val, val)
}

unsafe extern "C" fn rubun_puma_client_set_read_timeout84(self_val: VALUE, val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_PUMA_CLIENT83 {
        if let Some(res) = puma_client_set_read_timeout_fast84(self_val, val) {
            return res;
        }
    }
    call_orig_um1(UM_ORIG_CL_SET_READ_TIMEOUT84, self_val, val)
}

unsafe extern "C" fn rubun_puma_client_io_ok84(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_PUMA_CLIENT83 {
        let to_io = rb_ivar_get(self_val, IV_CL_TO_IO84);
        if !special_const_p(to_io) && rbasic_class(to_io) == C_TCP_SOCKET83 {
            return if rubun_shim_io_fd(to_io) >= 0 {
                QTRUE
            } else {
                QFALSE
            };
        }
    }
    call_orig_um0(UM_ORIG_CL_IO_OK84, self_val)
}

unsafe extern "C" fn rubun_puma_client_can_close84(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_PUMA_CLIENT83 {
        let pb = rb_ivar_get(self_val, IV_CL_PARSED_BYTES83);
        if fixnum_p(pb) {
            return if pb == long2fix(0) { QTRUE } else { QFALSE };
        }
    }
    call_orig_um0(UM_ORIG_CL_CAN_CLOSE84, self_val)
}

unsafe extern "C" fn rubun_puma_client_has_b2b84(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_PUMA_CLIENT83 {
        let buf = rb_ivar_get(self_val, IV_CL_BUFFER83);
        if nil_p(buf) {
            return QFALSE;
        }
        if exact_str_p(buf) {
            return if rstring_len(buf) > 0 { QTRUE } else { QFALSE };
        }
    }
    call_orig_um0(UM_ORIG_CL_B2B84, self_val)
}

unsafe extern "C" fn rubun_puma_client_write_pending84(self_val: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_PUMA_CLIENT83 {
        if !nil_p(rb_ivar_get(self_val, IV_CL_PENDING_WRITE83)) {
            return QTRUE;
        }
        let io = rb_ivar_get(self_val, IV_CL_IO83);
        if !special_const_p(io) && rbasic_class(io) == C_TCP_SOCKET83 {
            return QFALSE;
        }
    }
    call_orig_um0(UM_ORIG_CL_WRITE_PENDING84, self_val)
}

/* ============================================================================
 * 2. Puma::Server Linux Socket Syscalls (Zero-Alloc TCP_INFO & TCP_CORK)
 * ============================================================================ */

#[cfg(target_os = "linux")]
unsafe extern "C" fn rubun_puma_server_closed_socket84(self_val: VALUE, socket: VALUE) -> VALUE {
    if !special_const_p(socket) && rbasic_class(socket) == C_TCP_SOCKET83 {
        if !rtest(rb_ivar_get(self_val, IV_SRV_PRECHECK_CLOSING84)) {
            return QFALSE;
        }
        let fd = rubun_shim_io_fd(socket);
        if fd >= 0 {
            let mut info = [0u8; 256];
            let mut len: libc::socklen_t = info.len() as libc::socklen_t;
            let rc = libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                info.as_mut_ptr() as *mut c_void,
                &mut len,
            );
            if rc < 0 {
                rb_ivar_set(self_val, IV_SRV_PRECHECK_CLOSING84, QFALSE);
                return QFALSE;
            }
            if len >= 1 {
                let state = info[0];
                // TIME_WAIT: 6, CLOSE: 7, CLOSE_WAIT: 8, LAST_ACK: 9, CLOSING: 11
                return if (state >= 6 && state <= 9) || state == 11 {
                    QTRUE
                } else {
                    QFALSE
                };
            }
        }
    }
    call_orig_um1(UM_ORIG_SRV_CLOSED_SOCKET84, self_val, socket)
}

#[cfg(target_os = "linux")]
unsafe extern "C" fn rubun_puma_server_cork_socket84(self_val: VALUE, socket: VALUE) -> VALUE {
    if !special_const_p(socket) && rbasic_class(socket) == C_TCP_SOCKET83 {
        let fd = rubun_shim_io_fd(socket);
        if fd >= 0 {
            let val: c_int = 1;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_CORK,
                &val as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as libc::socklen_t,
            );
            return QNIL;
        }
    }
    call_orig_um1(UM_ORIG_SRV_CORK84, self_val, socket)
}

#[cfg(target_os = "linux")]
unsafe extern "C" fn rubun_puma_server_uncork_socket84(self_val: VALUE, socket: VALUE) -> VALUE {
    if !special_const_p(socket) && rbasic_class(socket) == C_TCP_SOCKET83 {
        let fd = rubun_shim_io_fd(socket);
        if fd >= 0 {
            let val: c_int = 0;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_CORK,
                &val as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as libc::socklen_t,
            );
            return QNIL;
        }
    }
    call_orig_um1(UM_ORIG_SRV_UNCORK84, self_val, socket)
}

/* ============================================================================
 * 3. Puma::Reactor Fastpaths (#interests, #add, #wakeup!)
 * ============================================================================ */

unsafe extern "C" fn rubun_puma_reactor_interests84(self_val: VALUE, client: VALUE) -> VALUE {
    if !special_const_p(client) && rbasic_class(client) == C_PUMA_CLIENT83 {
        if !nil_p(rb_ivar_get(client, IV_CL_PENDING_WRITE83)) {
            return SYM_W84;
        }
        let io = rb_ivar_get(client, IV_CL_IO83);
        if !special_const_p(io) && rbasic_class(io) == C_TCP_SOCKET83 {
            return SYM_R84;
        }
    }
    call_orig_um1(UM_ORIG_REACTOR_INTERESTS84, self_val, client)
}

struct QueuePushArgs84 {
    queue: VALUE,
    item: VALUE,
}

unsafe extern "C" fn queue_push_cb84(arg: VALUE) -> VALUE {
    let a = &*(arg as *const QueuePushArgs84);
    rb_funcallv(a.queue, ID_LSHIFT84, 1, &a.item)
}

unsafe extern "C" fn selector_wakeup_cb84(sel: VALUE) -> VALUE {
    rb_funcallv(sel, ID_WAKEUP84, 0, ptr::null())
}

#[inline]
unsafe fn reactor_add_fast84(reactor: VALUE, client: VALUE) -> VALUE {
    if !special_const_p(reactor) && rbasic_class(reactor) == C_PUMA_REACTOR84 {
        let input = rb_ivar_get(reactor, IV_REACTOR_INPUT84);
        let selector = rb_ivar_get(reactor, IV_REACTOR_SELECTOR84);
        if !nil_p(input) && !nil_p(selector) {
            let mut state: c_int = 0;
            let qa = QueuePushArgs84 {
                queue: input,
                item: client,
            };
            rb_protect(queue_push_cb84, &qa as *const QueuePushArgs84 as VALUE, &mut state);
            if state != 0 {
                let err = rb_errinfo();
                if !nil_p(E_CLOSED_QUEUE84) && rtest(rb_obj_is_kind_of(err, E_CLOSED_QUEUE84)) {
                    rb_set_errinfo(QNIL);
                    return QFALSE;
                }
                rb_jump_tag(state);
            }
            let mut wstate: c_int = 0;
            rb_protect(selector_wakeup_cb84, selector, &mut wstate);
            if wstate != 0 {
                let err = rb_errinfo();
                if !nil_p(E_IO_ERROR84) && rtest(rb_obj_is_kind_of(err, E_IO_ERROR84)) {
                    rb_set_errinfo(QNIL);
                } else {
                    rb_jump_tag(wstate);
                }
            }
            return QTRUE;
        }
    }
    rb_funcallv(reactor, ID_ADD84, 1, &client)
}

unsafe extern "C" fn rubun_puma_reactor_add84(self_val: VALUE, client: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_PUMA_REACTOR84 {
        let input = rb_ivar_get(self_val, IV_REACTOR_INPUT84);
        let selector = rb_ivar_get(self_val, IV_REACTOR_SELECTOR84);
        if !nil_p(input) && !nil_p(selector) {
            return reactor_add_fast84(self_val, client);
        }
    }
    call_orig_um1(UM_ORIG_REACTOR_ADD84, self_val, client)
}

/// Checks if `reactor` is directly linked to stock `Puma::Server` via Ruby ivars
/// `@__rubun_srv` & `@__rubun_blk` (GC-marked & GC.compact-safe) and caches the link
/// on first wakeup.
#[inline]
unsafe fn maybe_link_reactor_to_server84(server: VALUE) {
    let reactor = rb_ivar_get(server, IV_SRV_REACTOR84);
    if special_const_p(reactor) || rbasic_class(reactor) != C_PUMA_REACTOR84 {
        return;
    }
    if rb_attr_get(reactor, IV_REACTOR_RUBUN_SRV84) == server {
        return;
    }
    let blk = rb_ivar_get(reactor, IV_REACTOR_BLOCK84);
    if nil_p(blk) {
        return;
    }
    // Verify block originates from stock puma/server.rb (`self.reactor_wakeup(c)`)
    let loc = rb_funcallv(blk, ID_SOURCE_LOCATION84, 0, ptr::null());
    if exact_ary_p(loc) && rarray_len(loc) >= 1 {
        let p = rarray_aref(loc, 0);
        if exact_str_p(p)
            && std::slice::from_raw_parts(rstring_ptr(p), rstring_len(p) as usize)
                .ends_with(b"puma/server.rb")
        {
            rb_ivar_set(reactor, IV_REACTOR_RUBUN_SRV84, server);
            rb_ivar_set(reactor, IV_REACTOR_RUBUN_BLK84, blk);
        }
    }
}

unsafe extern "C" fn rubun_puma_reactor_wakeup_bang84(self_val: VALUE, client: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == C_PUMA_REACTOR84 {
        let timeouts = rb_ivar_get(self_val, IV_REACTOR_TIMEOUTS84);
        let early_timeouts = rb_ivar_get(self_val, IV_REACTOR_EARLY_TIMEOUTS84);
        // Guard Puma 8.2+ Hash timeout maps (Puma 6/7 used Array @timeouts -> fallback)
        if exact_hash_p(timeouts) && exact_hash_p(early_timeouts) {
            let block = rb_ivar_get(self_val, IV_REACTOR_BLOCK84);
            let linked_blk = rb_attr_get(self_val, IV_REACTOR_RUBUN_BLK84);
            let linked_srv = rb_attr_get(self_val, IV_REACTOR_RUBUN_SRV84);

            let should_remove = if !nil_p(linked_srv)
                && linked_blk == block
                && !special_const_p(linked_srv)
                && rbasic_class(linked_srv) == C_PUMA_SERVER84
                && reactor_wakeup_hook_active84()
            {
                rtest(puma_server_reactor_wakeup_inner84(linked_srv, client))
            } else {
                rtest(rb_funcallv(block, ID_CALL84, 1, &client))
            };

            if should_remove {
                let selector = rb_ivar_get(self_val, IV_REACTOR_SELECTOR84);
                let to_io = if !special_const_p(client) && rbasic_class(client) == C_PUMA_CLIENT83 {
                    rb_ivar_get(client, IV_CL_TO_IO84)
                } else {
                    rb_funcallv(client, rb_intern(c"to_io".as_ptr()), 0, ptr::null())
                };
                rb_funcallv(selector, ID_DEREGISTER84, 1, &to_io);
                let rsize = rb_ivar_get(self_val, IV_REACTOR_SIZE84);
                if fixnum_p(rsize) {
                    rb_ivar_set(self_val, IV_REACTOR_SIZE84, long2num(fix2long(rsize) - 1));
                }
                if rtest(rb_hash_delete(timeouts, client)) {
                    if rb_ivar_get(self_val, IV_REACTOR_EARLIEST84) == client {
                        rb_ivar_set(self_val, IV_REACTOR_EARLIEST84, QNIL);
                    }
                    if rhash_size(timeouts) == 0 {
                        rb_ivar_set(self_val, IV_REACTOR_LAST_TIMEOUT_AT84, rb_float_new(0.0));
                    }
                } else if rtest(rb_hash_delete(early_timeouts, client)) {
                    if rb_ivar_get(self_val, IV_REACTOR_EARLY_EARLIEST84) == client {
                        rb_ivar_set(self_val, IV_REACTOR_EARLY_EARLIEST84, QNIL);
                    }
                    if rhash_size(early_timeouts) == 0 {
                        rb_ivar_set(
                            self_val,
                            IV_REACTOR_EARLY_LAST_TIMEOUT_AT84,
                            rb_float_new(0.0),
                        );
                    }
                }
                return QTRUE;
            } else {
                let mut queued_at = rb_hash_lookup2(timeouts, client, QNIL);
                if nil_p(queued_at) {
                    queued_at = rb_hash_lookup2(early_timeouts, client, QNIL);
                }
                if rtest(queued_at) {
                    let cat = if !special_const_p(client) && rbasic_class(client) == C_PUMA_CLIENT83 {
                        rb_ivar_get(client, IV_CL_TIMEOUT_AT84)
                    } else {
                        rb_funcallv(client, rb_intern(c"timeout_at".as_ptr()), 0, ptr::null())
                    };
                    let moved_earlier = match (num_to_f64_fast84(cat), num_to_f64_fast84(queued_at))
                    {
                        (Some(a), Some(b)) => a < b,
                        _ => rtest(rb_funcallv(cat, rb_intern(c"<".as_ptr()), 1, &queued_at)),
                    };
                    if moved_earlier {
                        rb_funcallv(self_val, ID_DELETE_TIMEOUT84, 1, &client);
                        rb_funcallv(self_val, ID_INSERT_TIMEOUT84, 1, &client);
                        if rtest(rb_ivar_get(self_val, IV_REACTOR_NEEDS_EARLY_SORT84)) {
                            rb_funcallv(self_val, ID_SORT_EARLY_TIMEOUTS84, 0, ptr::null());
                        }
                    }
                }
                return QFALSE;
            }
        }
    }
    call_orig_um1(UM_ORIG_REACTOR_WAKEUP_BANG84, self_val, client)
}

/* ============================================================================
 * 4. Puma::Server#reactor_wakeup (Inline ThrusterCache Fast-Reply + Zero-Closure Miss)
 * ============================================================================ */

struct HandToTpArgs84 {
    tp: VALUE,
    client: VALUE,
}

unsafe extern "C" fn hand_to_tp_cb84(arg: VALUE) -> VALUE {
    let a = &*(arg as *const HandToTpArgs84);
    rb_funcallv(a.tp, ID_LSHIFT84, 1, &a.client)
}

#[inline]
unsafe fn hand_to_thread_pool_fast84(server: VALUE, client: VALUE) -> VALUE {
    let tp = rb_ivar_get(server, IV_SRV_THREAD_POOL84);
    let mut state: c_int = 0;
    let args = HandToTpArgs84 { tp, client };
    rb_protect(hand_to_tp_cb84, &args as *const HandToTpArgs84 as VALUE, &mut state);
    if state != 0 {
        let err = rb_errinfo();
        if !nil_p(E_THREAD_ERROR84) && rtest(rb_obj_is_kind_of(err, E_THREAD_ERROR84)) {
            rb_set_errinfo(QNIL);
            return QTRUE;
        }
        if rtest(rb_obj_is_kind_of(err, rb_eStandardError)) {
            rb_set_errinfo(QNIL);
            rb_funcallv(server, ID_CLOSE_CLIENT_SAFELY84, 1, &client);
            return QTRUE;
        }
        rb_jump_tag(state);
    }
    QTRUE
}

struct ReadParseResult84 {
    res: Option<VALUE>,
}

struct ReadParseArgs84 {
    client: VALUE,
    out: *mut Option<VALUE>,
}

unsafe extern "C" fn try_read_parse_prot_cb84(arg: VALUE) -> VALUE {
    let a = &*(arg as *const ReadParseArgs84);
    *a.out = puma_client_try_read_and_parse83(a.client);
    QNIL
}

unsafe extern "C" fn client_timeout_bang_cb84(client: VALUE) -> VALUE {
    rb_funcallv(client, ID_TIMEOUT_BANG84, 0, ptr::null())
}

#[inline]
unsafe fn server_inc_requests_count84(server: VALUE) {
    let rc = rb_ivar_get(server, IV_SRV_REQ_COUNT84);
    let next = if fixnum_p(rc) {
        long2num(fix2long(rc) + 1)
    } else {
        long2fix(1)
    };
    rb_ivar_set(server, IV_SRV_REQ_COUNT84, next);
}

#[inline]
unsafe fn tp_has_no_out_of_band84(server: VALUE) -> bool {
    let tp = rb_ivar_get(server, IV_SRV_THREAD_POOL84);
    if special_const_p(tp) || rbasic_class(tp) != C_PUMA_TP84 {
        return false;
    }
    let oob = rb_ivar_get(tp, IV_TP_OUT_OF_BAND84);
    nil_p(oob) || (exact_ary_p(oob) && rarray_len(oob) == 0)
}

struct FeedBytesArgs84<'a> {
    client: VALUE,
    bytes: &'a [u8],
    out: *mut Option<VALUE>,
}

unsafe extern "C" fn feed_bytes_prot_cb84(arg: VALUE) -> VALUE {
    let a = &*(arg as *const FeedBytesArgs84<'_>);
    *a.out = puma_client_feed_bytes83(a.client, a.bytes);
    QNIL
}

/// Strict zero-allocation RFC 9112 parser for single, complete, bodyless HTTP/1.1
/// GET/HEAD requests with no trailing pipelined bytes. Returns `None` on ANY complex,
/// framing, malformed, duplicate-critical-header, or non-standard request so Puma's
/// C HTTP parser handles it with 100% parity.
struct SimpleHttp11Req84<'a> {
    method: &'a [u8],
    path: &'a [u8],
    query: &'a [u8],
    host: &'a [u8],
    connection: &'a [u8],
    if_none_match: &'a [u8],
    accept_encoding: &'a [u8],
}

#[inline]
fn is_http_tchar_no_underscore84(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'.'
            | b'^'
            | b'`'
            | b'|'
            | b'~'
    )
}

#[inline]
fn trim_ows84(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn parse_simple_http11_get_head84(buf: &[u8]) -> Option<SimpleHttp11Req84<'_>> {
    let len = buf.len();
    if len < 16 || !buf.ends_with(b"\r\n\r\n") {
        return None;
    }
    // Parse request line up to first \r\n
    let mut pos = 0usize;
    while pos + 1 < len {
        if buf[pos] == b'\r' && buf[pos + 1] == b'\n' {
            break;
        }
        if buf[pos] == b'\n' || buf[pos] == b'\r' {
            return None;
        }
        pos += 1;
    }
    if pos + 2 >= len {
        return None;
    }
    let req_line = &buf[..pos];
    let (method, rest) = if let Some(r) = req_line.strip_prefix(b"GET ") {
        (&b"GET"[..], r)
    } else if let Some(r) = req_line.strip_prefix(b"HEAD ") {
        (&b"HEAD"[..], r)
    } else {
        return None;
    };
    let target = rest.strip_suffix(b" HTTP/1.1")?;
    if target.is_empty() || target[0] != b'/' || target.len() >= 2048 {
        return None;
    }
    let mut qmark: Option<usize> = None;
    for (idx, &b) in target.iter().enumerate() {
        if b < 0x21 || b > 0x7E || b == b'#' {
            return None;
        }
        if b == b'?' && qmark.is_none() {
            qmark = Some(idx);
        }
    }
    let (path, query) = match qmark {
        Some(q) => (&target[..q], &target[q + 1..]),
        None => (target, &b""[..]),
    };

    // Walk header lines; final \r\n MUST coincide with buf.len() - 2 (no pipelining/body!)
    let mut cur = pos + 2;
    let mut host: Option<&[u8]> = None;
    let mut connection: Option<&[u8]> = None;
    let mut if_none_match: Option<&[u8]> = None;
    let mut accept_encoding: Option<&[u8]> = None;

    while cur < len {
        if cur + 1 < len && buf[cur] == b'\r' && buf[cur + 1] == b'\n' {
            // End of headers MUST be exact end of recv buffer
            if cur + 2 != len {
                return None;
            }
            break;
        }
        let line_start = cur;
        let mut colon: Option<usize> = None;
        while cur + 1 < len {
            let b = buf[cur];
            if b == b'\r' && buf[cur + 1] == b'\n' {
                break;
            }
            if b == b'\r' || b == b'\n' || b == 0 {
                return None;
            }
            if b == b':' && colon.is_none() {
                colon = Some(cur);
            }
            cur += 1;
        }
        if cur + 1 >= len || buf[cur] != b'\r' || buf[cur + 1] != b'\n' {
            return None;
        }
        let colon_pos = colon?;
        if colon_pos == line_start {
            return None;
        }
        let name = &buf[line_start..colon_pos];
        if !name.iter().all(|&b| is_http_tchar_no_underscore84(b)) {
            return None;
        }
        let raw_val = &buf[colon_pos + 1..cur];
        for &b in raw_val {
            if b != b'\t' && (b < 0x20 || b == 0x7F) {
                return None;
            }
        }
        let val = trim_ows84(raw_val);

        if name.eq_ignore_ascii_case(b"host") {
            if host.is_some() || val.is_empty() || val.len() > 512 {
                return None;
            }
            host = Some(val);
        } else if name.eq_ignore_ascii_case(b"connection") {
            if connection.is_some() {
                return None;
            }
            if val.eq_ignore_ascii_case(b"upgrade") {
                return None;
            }
            connection = Some(val);
        } else if name.eq_ignore_ascii_case(b"if-none-match") {
            if if_none_match.is_some() {
                return None;
            }
            if_none_match = Some(val);
        } else if name.eq_ignore_ascii_case(b"accept-encoding") {
            if accept_encoding.is_some() {
                return None;
            }
            accept_encoding = Some(val);
        } else if name.eq_ignore_ascii_case(b"content-length")
            || name.eq_ignore_ascii_case(b"transfer-encoding")
            || name.eq_ignore_ascii_case(b"expect")
            || name.eq_ignore_ascii_case(b"upgrade")
            || name.eq_ignore_ascii_case(b"range")
        {
            return None;
        }
        cur += 2;
    }

    let host = host?;
    Some(SimpleHttp11Req84 {
        method,
        path,
        query,
        host,
        connection: connection.unwrap_or(b""),
        if_none_match: if_none_match.unwrap_or(b""),
        accept_encoding: accept_encoding.unwrap_or(b""),
    })
}

/// Core implementation of `Puma::Server#reactor_wakeup(client)` callable both from
/// `Puma::Server#reactor_wakeup` and directly from `Puma::Reactor#wakeup!`.
unsafe fn puma_server_reactor_wakeup_inner84(server: VALUE, client: VALUE) -> VALUE {
    if !special_const_p(server)
        && rbasic_class(server) == C_PUMA_SERVER84
        && !special_const_p(client)
        && rbasic_class(client) == C_PUMA_CLIENT83
        && rb_ivar_get(server, IV_PUMA_STATUS83) == SYM_RUN83
        && rtest(rb_ivar_get(server, IV_PUMA_QUEUE_REQUESTS))
        && nil_p(rb_ivar_get(client, IV_CL_PENDING_WRITE83))
        && nil_p(rb_ivar_get(client, IV_CL_BUFFER83))
        && rtest(rb_ivar_get(client, IV_CL_READ_HEADER83))
        && !rtest(rb_ivar_get(client, IV_CL_READ_PROXY83))
        && !rtest(rb_ivar_get(client, IV_CL_HIJACKED83))
    {
        let socket = rb_ivar_get(client, IV_CL_IO83);
        if !special_const_p(socket) && rbasic_class(socket) == C_TCP_SOCKET83 {
            let fd = rubun_shim_io_fd(socket);
            if fd >= 0 {
                maybe_link_reactor_to_server84(server);
                let read_before = rb_ivar_get(client, IV_CL_BYTES_READ83);

                // Ultra-fast zero-Ruby-allocation inline Reactor path when ThrusterCache
                // is active and non-empty: recv() -> pure-Rust HTTP/1.1 parse -> raw cache
                // wire hit -> non-blocking send() -> zero rb_funcallv, zero Ruby allocs!
                let mut rbuf = [0u8; 16384];
                let mut raw_read_len: isize = -2; // -2 = not read yet
                if !fast_skipped("w84_reactor_inline_cache")
                    && !rtest(rb_ivar_get(server, IV_PUMA_EARLY_HINTS83))
                    && nil_p(rb_ivar_get(client, IV_CL_HEADER_DEADLINE83))
                {
                    let app = rb_ivar_get(server, IV_PUMA_APP83);
                    if tc_is_stock_middleware_nonempty83(app)
                        && tp_has_no_out_of_band84(server)
                        && puma_method_stock_or_hook84(
                            C_PUMA_SERVER84,
                            M_PUMA_RESPONSE84,
                            ID_HANDLE_REQUEST84,
                            b"puma/response.rb",
                            ptr::addr_of_mut!(WP_HR_EP84),
                            ptr::addr_of_mut!(WP_HR_OK84),
                        )
                        && puma_method_stock_or_hook84(
                            C_PUMA_SERVER84,
                            C_PUMA_SERVER84,
                            ID_PROCESS_CLIENT84,
                            b"puma/server.rb",
                            ptr::addr_of_mut!(WP_PC_EP84),
                            ptr::addr_of_mut!(WP_PC_OK84),
                        )
                    {
                        let n = libc::recv(
                            fd,
                            rbuf.as_mut_ptr() as *mut c_void,
                            rbuf.len(),
                            libc::MSG_DONTWAIT,
                        );
                        if n > 0 {
                            raw_read_len = n;
                            if let Some(req) =
                                parse_simple_http11_get_head84(&rbuf[..n as usize])
                            {
                                let supp = rb_ivar_get(client, IV_CL_SUPP_METHODS83);
                                let meth_fstr = if req.method == b"GET" {
                                    FSTR_GET84
                                } else {
                                    FSTR_HEAD84
                                };
                                let meth_ok = nil_p(supp)
                                    || supp == SYM_ANY83
                                    || (exact_hash_p(supp)
                                        && rb_hash_lookup2(supp, meth_fstr, QUNDEF) != QUNDEF);
                                let req_served = rb_ivar_get(client, IV_CL_REQ_SERVED83);
                                let max_ka = rb_ivar_get(server, IV_PUMA_MAX_KA83);
                                let keep_alive = meth_ok
                                    && rtest(rb_ivar_get(server, IV_PUMA_ENABLE_KA83))
                                    && fixnum_p(req_served)
                                    && fixnum_p(max_ka)
                                    && (fix2long(req_served) + 1) < fix2long(max_ka)
                                    && !request_has_close_bytes(req.connection);
                                if keep_alive {
                                    let date_on = PUMA_HAS_DATE_HEADER
                                        && rtest(rb_ivar_get(server, IV_PUMA_DATE_HEADER));
                                    let mut guard = WireBufGuard83::take();
                                    let hit = tc_try_raw_wire_hit84(
                                        req.method,
                                        req.path,
                                        req.query,
                                        req.host,
                                        req.if_none_match,
                                        req.accept_encoding,
                                        date_on,
                                        true,
                                        guard.get_mut(),
                                    );
                                    if hit && guard.get_mut().len() <= 65536 {
                                        let wlen = guard.get_mut().len();
                                        let wptr = guard.get_mut().as_ptr();
                                        let written = libc::send(
                                            fd,
                                            wptr as *const c_void,
                                            wlen,
                                            SEND_NONBLOCK_FLAGS,
                                        );
                                        if written == wlen as isize {
                                            drop(guard);
                                            server_inc_requests_count84(server);
                                            rb_ivar_set(
                                                client,
                                                IV_CL_REQ_SERVED83,
                                                long2num(fix2long(req_served) + 1),
                                            );
                                            if fixnum_p(read_before) {
                                                rb_ivar_set(
                                                    client,
                                                    IV_CL_BYTES_READ83,
                                                    long2num(fix2long(read_before) + n as i64),
                                                );
                                            }
                                            let pt = rb_ivar_get(
                                                server,
                                                IV_SRV_PERSISTENT_TIMEOUT84,
                                            );
                                            if puma_client_set_timeout_fast84(client, pt).is_none()
                                            {
                                                rb_funcallv(
                                                    client,
                                                    rb_intern(c"set_timeout".as_ptr()),
                                                    1,
                                                    &pt,
                                                );
                                            }
                                            rb_thread_check_ints();
                                            return QFALSE;
                                        }
                                        if written > 0 {
                                            let rem = &guard.get_mut()[written as usize..];
                                            let rem_str = rb_str_new(
                                                rem.as_ptr() as *const c_char,
                                                rem.len() as c_long,
                                            );
                                            drop(guard);
                                            server_inc_requests_count84(server);
                                            rb_ivar_set(
                                                client,
                                                IV_CL_REQ_SERVED83,
                                                long2num(fix2long(req_served) + 1),
                                            );
                                            if fixnum_p(read_before) {
                                                rb_ivar_set(
                                                    client,
                                                    IV_CL_BYTES_READ83,
                                                    long2num(fix2long(read_before) + n as i64),
                                                );
                                            }
                                            rb_ivar_set(client, IV_CL_PENDING_WRITE83, rem_str);
                                            let pt = rb_ivar_get(
                                                server,
                                                IV_SRV_PERSISTENT_TIMEOUT84,
                                            );
                                            let _ = puma_client_set_timeout_fast84(client, pt);
                                            return QFALSE;
                                        }
                                        let err = rubun_shim_errno();
                                        drop(guard);
                                        if err != libc::EAGAIN
                                            && err != libc::EWOULDBLOCK
                                            && err != libc::EINTR
                                        {
                                            rb_funcallv(
                                                server,
                                                ID_CLOSE_CLIENT_SAFELY84,
                                                1,
                                                &client,
                                            );
                                            return QTRUE;
                                        }
                                    } else {
                                        drop(guard);
                                    }
                                }
                            }
                        } else if n < 0 {
                            let err = rubun_shim_errno();
                            if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                                raw_read_len = -1; // EAGAIN already observed!
                            } else {
                                return call_orig_um1(
                                    UM_ORIG_SRV_REACTOR_WAKEUP84,
                                    server,
                                    client,
                                );
                            }
                        } else {
                            // n == 0 (EOF) -> delegate directly to original Ruby
                            return call_orig_um1(UM_ORIG_SRV_REACTOR_WAKEUP84, server, client);
                        }
                    }
                }

                // Feed already-read bytes (on cache miss / POST / Connection: close / etc.)
                // or perform standard C recv+parse when cache was empty/disabled.
                let mut parse_out: Option<VALUE> = None;
                let mut state: c_int = 0;
                if raw_read_len > 0 {
                    let fba = FeedBytesArgs84 {
                        client,
                        bytes: &rbuf[..raw_read_len as usize],
                        out: &mut parse_out as *mut Option<VALUE>,
                    };
                    rb_protect(
                        feed_bytes_prot_cb84,
                        &fba as *const FeedBytesArgs84 as VALUE,
                        &mut state,
                    );
                } else if raw_read_len == -1 {
                    parse_out = Some(QFALSE);
                } else {
                    let rpa = ReadParseArgs84 {
                        client,
                        out: &mut parse_out as *mut Option<VALUE>,
                    };
                    rb_protect(
                        try_read_parse_prot_cb84,
                        &rpa as *const ReadParseArgs84 as VALUE,
                        &mut state,
                    );
                }
                if state != 0 {
                    let err = rb_errinfo();
                    if (!nil_p(E_PUMA_CONN_ERR83) && rtest(rb_obj_is_kind_of(err, E_PUMA_CONN_ERR83)))
                        || (!nil_p(E_EOF_ERROR84) && rtest(rb_obj_is_kind_of(err, E_EOF_ERROR84)))
                    {
                        rb_set_errinfo(QNIL);
                        rb_funcallv(server, ID_CLOSE_CLIENT_SAFELY84, 1, &client);
                        return QTRUE;
                    }
                    if rtest(rb_obj_is_kind_of(err, rb_eStandardError)) {
                        rb_set_errinfo(QNIL);
                        rb_ivar_set(client, IV_CL_REACTOR_ERROR84, err);
                        return hand_to_thread_pool_fast84(server, client);
                    }
                    rb_jump_tag(state);
                }

                match parse_out {
                    Some(QTRUE) => {
                        // Complete request parsed! Try inline non-blocking ThrusterCache wire
                        // fast-reply directly on the Reactor thread (zero epoll_ctl DEL/ADD,
                        // zero eventfd, zero ThreadPool lock / GVL switch!)
                        if !fast_skipped("w84_reactor_inline_cache")
                            && nil_p(rb_ivar_get(client, IV_CL_BUFFER83))
                            && !rtest(rb_ivar_get(server, IV_PUMA_EARLY_HINTS83))
                        {
                            let app = rb_ivar_get(server, IV_PUMA_APP83);
                            if tc_is_stock_middleware_nonempty83(app)
                                && tp_has_no_out_of_band84(server)
                                && puma_method_stock_or_hook84(
                                    C_PUMA_SERVER84,
                                    M_PUMA_RESPONSE84,
                                    ID_HANDLE_REQUEST84,
                                    b"puma/response.rb",
                                    ptr::addr_of_mut!(WP_HR_EP84),
                                    ptr::addr_of_mut!(WP_HR_OK84),
                                )
                                && puma_method_stock_or_hook84(
                                    C_PUMA_SERVER84,
                                    C_PUMA_SERVER84,
                                    ID_PROCESS_CLIENT84,
                                    b"puma/server.rb",
                                    ptr::addr_of_mut!(WP_PC_EP84),
                                    ptr::addr_of_mut!(WP_PC_OK84),
                                )
                            {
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
                                        let conn_v =
                                            rb_hash_lookup2(env, FSTR_HTTP_CONNECTION83, QNIL);
                                        if nil_p(conn_v) || exact_str_p(conn_v) {
                                            let conn_b: &[u8] = if exact_str_p(conn_v) {
                                                std::slice::from_raw_parts(
                                                    rstring_ptr(conn_v),
                                                    rstring_len(conn_v) as usize,
                                                )
                                            } else {
                                                b""
                                            };
                                            let req_served = rb_ivar_get(client, IV_CL_REQ_SERVED83);
                                            let max_ka = rb_ivar_get(server, IV_PUMA_MAX_KA83);
                                            let keep_alive =
                                                rtest(rb_ivar_get(server, IV_PUMA_ENABLE_KA83))
                                                    && fixnum_p(req_served)
                                                    && fixnum_p(max_ka)
                                                    && fix2long(req_served) < fix2long(max_ka)
                                                    && !request_has_close_bytes(conn_b);
                                            if keep_alive {
                                                let date_on = PUMA_HAS_DATE_HEADER
                                                    && rtest(rb_ivar_get(
                                                        server,
                                                        IV_PUMA_DATE_HEADER,
                                                    ));
                                                let mut guard = WireBufGuard83::take();
                                                let hit = tc_try_puma_wire_hit83(
                                                    env,
                                                    date_on,
                                                    true,
                                                    guard.get_mut(),
                                                );
                                                if hit && guard.get_mut().len() <= 65536 {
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
                                                        server_inc_requests_count84(server);
                                                        if !puma_client_reset_fast83(client) {
                                                            rb_funcallv(
                                                                client,
                                                                ID_RESET83,
                                                                0,
                                                                ptr::null(),
                                                            );
                                                        }
                                                        let pt = rb_ivar_get(
                                                            server,
                                                            IV_SRV_PERSISTENT_TIMEOUT84,
                                                        );
                                                        if puma_client_set_timeout_fast84(
                                                            client, pt,
                                                        )
                                                        .is_none()
                                                        {
                                                            rb_funcallv(
                                                                client,
                                                                rb_intern(c"set_timeout".as_ptr()),
                                                                1,
                                                                &pt,
                                                            );
                                                        }
                                                        return QFALSE;
                                                    }
                                                    if written > 0 {
                                                        // Partial non-blocking write: hand remaining tail
                                                        // to Puma's own `@pending_write` state machine!
                                                        let rem = &guard.get_mut()[written as usize..];
                                                        let rem_str = rb_str_new(
                                                            rem.as_ptr() as *const c_char,
                                                            rem.len() as c_long,
                                                        );
                                                        drop(guard);
                                                        server_inc_requests_count84(server);
                                                        if !puma_client_reset_fast83(client) {
                                                            rb_funcallv(
                                                                client,
                                                                ID_RESET83,
                                                                0,
                                                                ptr::null(),
                                                            );
                                                        }
                                                        rb_ivar_set(
                                                            client,
                                                            IV_CL_PENDING_WRITE83,
                                                            rem_str,
                                                        );
                                                        let pt = rb_ivar_get(
                                                            server,
                                                            IV_SRV_PERSISTENT_TIMEOUT84,
                                                        );
                                                        let _ = puma_client_set_timeout_fast84(
                                                            client, pt,
                                                        );
                                                        return QFALSE;
                                                    }
                                                    let err = rubun_shim_errno();
                                                    drop(guard);
                                                    if err != libc::EAGAIN
                                                        && err != libc::EWOULDBLOCK
                                                        && err != libc::EINTR
                                                    {
                                                        rb_funcallv(
                                                            server,
                                                            ID_CLOSE_CLIENT_SAFELY84,
                                                            1,
                                                            &client,
                                                        );
                                                        return QTRUE;
                                                    }
                                                    // EAGAIN/EWOULDBLOCK: 0 bytes sent -> fall through to ThreadPool!
                                                } else {
                                                    drop(guard);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        return hand_to_thread_pool_fast84(server, client);
                    }
                    Some(QFALSE) => {
                        let t_at = rb_ivar_get(client, IV_CL_TIMEOUT_AT84);
                        let timed_out = match num_to_f64_fast84(t_at) {
                            Some(at_f) => at_f <= monotonic_secs(),
                            None => false,
                        };
                        if timed_out {
                            let mut tstate: c_int = 0;
                            rb_protect(client_timeout_bang_cb84, client, &mut tstate);
                            if tstate != 0 {
                                let err = rb_errinfo();
                                if (!nil_p(E_PUMA_CONN_ERR83)
                                    && rtest(rb_obj_is_kind_of(err, E_PUMA_CONN_ERR83)))
                                    || (!nil_p(E_EOF_ERROR84)
                                        && rtest(rb_obj_is_kind_of(err, E_EOF_ERROR84)))
                                {
                                    rb_set_errinfo(QNIL);
                                    rb_funcallv(server, ID_CLOSE_CLIENT_SAFELY84, 1, &client);
                                    return QTRUE;
                                }
                                if rtest(rb_obj_is_kind_of(err, rb_eStandardError)) {
                                    rb_set_errinfo(QNIL);
                                    rb_ivar_set(client, IV_CL_REACTOR_ERROR84, err);
                                    return hand_to_thread_pool_fast84(server, client);
                                }
                                rb_jump_tag(tstate);
                            }
                            return QTRUE;
                        }
                        let read_after = rb_ivar_get(client, IV_CL_BYTES_READ83);
                        if read_after != read_before {
                            let fdt = rb_ivar_get(server, IV_SRV_FIRST_DATA_TIMEOUT84);
                            if puma_client_set_read_timeout_fast84(client, fdt).is_none() {
                                rb_funcallv(
                                    client,
                                    rb_intern(c"set_read_timeout".as_ptr()),
                                    1,
                                    &fdt,
                                );
                            }
                        }
                        return QFALSE;
                    }
                    _ => {}
                }
            }
        }
    }
    call_orig_um1(UM_ORIG_SRV_REACTOR_WAKEUP84, server, client)
}

unsafe extern "C" fn rubun_puma_server_reactor_wakeup84(self_val: VALUE, client: VALUE) -> VALUE {
    puma_server_reactor_wakeup_inner84(self_val, client)
}

/* ============================================================================
 * 5. Puma::Server#process_client (Zero-Closure Steady-State Keep-Alive Loop)
 * ============================================================================ */

struct RequeueTpCtx84 {
    server: VALUE,
    tp: VALUE,
    client: VALUE,
    close_socket: *mut bool,
}

unsafe extern "C" fn requeue_tp_block_cb84(
    _yielded: VALUE,
    data2: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    let ctx = &*(data2 as *const RequeueTpCtx84);
    let st = rb_ivar_get(ctx.server, IV_PUMA_STATUS83);
    if st != SYM_STOP84 && st != SYM_RESTART84 {
        rb_funcallv(ctx.tp, ID_LSHIFT84, 1, &ctx.client);
        *ctx.close_socket = false;
    }
    QNIL
}

unsafe extern "C" fn shutdown_body_limit_block_cb84(
    _yielded: VALUE,
    server: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    rb_funcallv(server, ID_SHUTDOWN_BODY_LIMIT84, 0, ptr::null())
}

struct WithForceFinishCtx84 {
    server: VALUE,
    client: VALUE,
    fdt: VALUE,
}

unsafe extern "C" fn wfs_finish_cb84(
    _yielded: VALUE,
    data2: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    let ctx = &*(data2 as *const WithForceFinishCtx84);
    rb_block_call(
        ctx.client,
        ID_FINISH84,
        1,
        &ctx.fdt,
        shutdown_body_limit_block_cb84,
        ctx.server,
    )
}

unsafe extern "C" fn wfs_b2b_cb84(
    _yielded: VALUE,
    client: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    rb_funcallv(client, ID_PROC_B2B84, 0, ptr::null())
}

unsafe extern "C" fn wfs_eager_cb84(
    _yielded: VALUE,
    data2: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    let ctx = &*(data2 as *const WithForceFinishCtx84);
    rb_block_call(
        ctx.client,
        ID_EAGERLY_FINISH84,
        0,
        ptr::null(),
        shutdown_body_limit_block_cb84,
        ctx.server,
    )
}

struct ProcessClientBodyArgs84 {
    server: VALUE,
    processor: VALUE,
    client: VALUE,
    tp: VALUE,
    reactor: VALUE,
    close_socket: bool,
    requests: i64,
    early_return: bool,
    early_val: VALUE,
}

unsafe extern "C" fn process_client_body_cb84(arg: VALUE) -> VALUE {
    let ctx = &mut *(arg as *mut ProcessClientBodyArgs84);
    let server = ctx.server;
    let processor = ctx.processor;
    let client = ctx.client;
    let tp = ctx.tp;
    let reactor = ctx.reactor;

    let mut can_loop = true;
    while can_loop {
        can_loop = false;
        server_inc_requests_count84(server);
        set_last_req_tc_hit84(false);
        let req_num = long2num(ctx.requests + 1);
        let av = [processor, client, req_num];
        let res = rb_funcallv(server, ID_HANDLE_REQUEST84, 3, av.as_ptr());
        let last_was_tc_hit = take_last_req_tc_hit84();

        if res == SYM_ASYNC84 {
            ctx.close_socket = false;
        } else if res == SYM_KEEP_ALIVE83 {
            ctx.requests += 1;

            if !puma_client_reset_fast83(client) {
                rb_funcallv(client, ID_RESET83, 0, ptr::null());
            }

            let force_sd = rtest(rb_ivar_get(tp, IV_TP_FORCE_SHUTDOWN84));
            let buf = rb_ivar_get(client, IV_CL_BUFFER83);
            let has_b2b = !nil_p(buf) && exact_str_p(buf) && rstring_len(buf) > 0;

            let next_ready = if has_b2b {
                if force_sd {
                    rtest(rb_block_call(
                        server,
                        ID_WITH_FORCE_SHUTDOWN84,
                        1,
                        &client,
                        wfs_b2b_cb84,
                        client,
                    ))
                } else {
                    rtest(rb_funcallv(client, ID_PROC_B2B84, 0, ptr::null()))
                }
            } else if !force_sd {
                // Only when the request just served was a ThrusterCache wire hit, hand the
                // non-pipelined keep-alive socket to the Reactor so subsequent hits stay on the
                // zero-allocation inline Reactor fastpath instead of ping-ponging in ThreadPool.
                // Dynamic / SAML SSO / uncached sockets stay hot in this zero-hop loop!
                if last_was_tc_hit
                    && rtest(rb_ivar_get(server, IV_PUMA_QUEUE_REQUESTS))
                    && !fast_skipped("w84_reactor_inline_cache")
                    && !rtest(rb_ivar_get(server, IV_PUMA_EARLY_HINTS83))
                    && tp_has_no_out_of_band84(server)
                {
                    false
                } else if rtest(rb_ivar_get(client, IV_CL_READY83)) {
                    true
                } else {
                    match puma_client_try_read_and_parse83(client) {
                        Some(QTRUE) => true,
                        Some(QFALSE) if nil_p(rb_ivar_get(client, IV_CL_BUFFER83)) => false,
                        _ => {
                            let wctx = WithForceFinishCtx84 {
                                server,
                                client,
                                fdt: QNIL,
                            };
                            rtest(rb_block_call(
                                server,
                                ID_WITH_FORCE_SHUTDOWN84,
                                1,
                                &client,
                                wfs_eager_cb84,
                                &wctx as *const WithForceFinishCtx84 as VALUE,
                            ))
                        }
                    }
                }
            } else {
                let wctx = WithForceFinishCtx84 {
                    server,
                    client,
                    fdt: QNIL,
                };
                rtest(rb_block_call(
                    server,
                    ID_WITH_FORCE_SHUTDOWN84,
                    1,
                    &client,
                    wfs_eager_cb84,
                    &wctx as *const WithForceFinishCtx84 as VALUE,
                ))
            };

            if next_ready {
                let waiting = rb_ivar_get(tp, IV_TP_WAITING84);
                if fixnum_p(waiting) && fix2long(waiting) > 0 {
                    rb_thread_check_ints();
                    can_loop = true;
                } else {
                    let rctx = RequeueTpCtx84 {
                        server,
                        tp,
                        client,
                        close_socket: &mut ctx.close_socket as *mut bool,
                    };
                    rb_block_call(
                        tp,
                        ID_WITH_MUTEX84,
                        0,
                        ptr::null(),
                        requeue_tp_block_cb84,
                        &rctx as *const RequeueTpCtx84 as VALUE,
                    );
                }
            } else {
                let can_close = rb_ivar_get(client, IV_CL_PARSED_BYTES83) == long2fix(0);
                if can_close {
                    let pt = rb_ivar_get(server, IV_SRV_PERSISTENT_TIMEOUT84);
                    if puma_client_set_timeout_fast84(client, pt).is_none() {
                        rb_funcallv(client, rb_intern(c"set_timeout".as_ptr()), 1, &pt);
                    }
                } else {
                    let fdt = rb_ivar_get(server, IV_SRV_FIRST_DATA_TIMEOUT84);
                    if puma_client_set_read_timeout_fast84(client, fdt).is_none() {
                        rb_funcallv(client, rb_intern(c"set_read_timeout".as_ptr()), 1, &fdt);
                    }
                }
                if rtest(rb_ivar_get(server, IV_PUMA_QUEUE_REQUESTS))
                    && rtest(reactor_add_fast84(reactor, client))
                {
                    ctx.close_socket = false;
                } else {
                    let st = rb_ivar_get(server, IV_PUMA_STATUS83);
                    if (st == SYM_STOP84 || st == SYM_RESTART84) && !can_close {
                        let wctx = WithForceFinishCtx84 {
                            server,
                            client,
                            fdt: rb_ivar_get(server, IV_SRV_FIRST_DATA_TIMEOUT84),
                        };
                        rb_block_call(
                            server,
                            ID_WITH_FORCE_SHUTDOWN84,
                            1,
                            &client,
                            wfs_finish_cb84,
                            &wctx as *const WithForceFinishCtx84 as VALUE,
                        );
                        can_loop = true;
                    }
                }
            }
        }
    }
    QTRUE
}

struct ClientErrorArgs84 {
    server: VALUE,
    err: VALUE,
    client: VALUE,
    requests: VALUE,
}

unsafe extern "C" fn client_error_cb84(arg: VALUE) -> VALUE {
    let a = &*(arg as *const ClientErrorArgs84);
    let av = [a.err, a.client, a.requests];
    rb_funcallv(a.server, ID_CLIENT_ERROR84, 3, av.as_ptr())
}

unsafe extern "C" fn rubun_puma_server_process_client84(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    // Puma 8.2+ signature: (processor, client) = 2 args; Puma 6/7 has 1 arg -> fallback
    if argc == 2
        && rb_keyword_given_p() == 0
        && !special_const_p(self_val)
        && rbasic_class(self_val) == C_PUMA_SERVER84
        && rb_ivar_get(self_val, IV_PUMA_STATUS83) == SYM_RUN83
        && rtest(rb_ivar_get(self_val, IV_PUMA_QUEUE_REQUESTS))
    {
        let processor = *argv;
        let client = *argv.add(1);
        if !special_const_p(client)
            && rbasic_class(client) == C_PUMA_CLIENT83
            && nil_p(rb_ivar_get(client, IV_CL_REACTOR_ERROR84))
        {
            let tp = rb_ivar_get(self_val, IV_SRV_THREAD_POOL84);
            let reactor = rb_ivar_get(self_val, IV_SRV_REACTOR84);
            let socket = rb_ivar_get(client, IV_CL_IO83);
            if !special_const_p(tp)
                && rbasic_class(tp) == C_PUMA_TP84
                && !rtest(rb_ivar_get(tp, IV_TP_FORCE_SHUTDOWN84))
                && !nil_p(reactor)
                && !special_const_p(socket)
                && rbasic_class(socket) == C_TCP_SOCKET83
            {
                let mut ready = rtest(rb_ivar_get(client, IV_CL_READY83));
                if !ready {
                    // Fresh connection fastpath: try 1 non-blocking read+parse before delegating
                    let mut parse_out: Option<VALUE> = None;
                    let mut pstate: c_int = 0;
                    let rpa = ReadParseArgs84 {
                        client,
                        out: &mut parse_out as *mut Option<VALUE>,
                    };
                    rb_protect(
                        try_read_parse_prot_cb84,
                        &rpa as *const ReadParseArgs84 as VALUE,
                        &mut pstate,
                    );
                    if pstate != 0 {
                        let err = rb_errinfo();
                        if rtest(rb_obj_is_kind_of(err, rb_eStandardError)) {
                            rb_set_errinfo(QNIL);
                            let mut cestate: c_int = 0;
                            let cea = ClientErrorArgs84 {
                                server: self_val,
                                err,
                                client,
                                requests: long2fix(0),
                            };
                            rb_protect(
                                client_error_cb84,
                                &cea as *const ClientErrorArgs84 as VALUE,
                                &mut cestate,
                            );
                            puma_io_buffer_reset_fast83(rb_ivar_get(client, IV_CL_IO_BUF83));
                            rb_funcallv(self_val, ID_CLOSE_CLIENT_SAFELY84, 1, &client);
                            if cestate != 0 {
                                rb_jump_tag(cestate);
                            }
                            return QFALSE;
                        }
                        puma_io_buffer_reset_fast83(rb_ivar_get(client, IV_CL_IO_BUF83));
                        rb_funcallv(self_val, ID_CLOSE_CLIENT_SAFELY84, 1, &client);
                        rb_jump_tag(pstate);
                    }
                    match parse_out {
                        Some(QTRUE) => {
                            ready = true;
                        }
                        Some(QFALSE) if nil_p(rb_ivar_get(client, IV_CL_BUFFER83)) => {
                            let fdt = rb_ivar_get(self_val, IV_SRV_FIRST_DATA_TIMEOUT84);
                            if puma_client_set_read_timeout_fast84(client, fdt).is_none() {
                                rb_funcallv(
                                    client,
                                    rb_intern(c"set_read_timeout".as_ptr()),
                                    1,
                                    &fdt,
                                );
                            }
                            let added = rtest(reactor_add_fast84(reactor, client));
                            puma_io_buffer_reset_fast83(rb_ivar_get(client, IV_CL_IO_BUF83));
                            if added {
                                return QFALSE;
                            }
                            // Reactor closed concurrently: fall back to original Ruby
                            return call_orig_um_kw(
                                UM_ORIG_SRV_PROCESS_CLIENT84,
                                self_val,
                                argc,
                                argv,
                            );
                        }
                        _ => {
                            return call_orig_um_kw(
                                UM_ORIG_SRV_PROCESS_CLIENT84,
                                self_val,
                                argc,
                                argv,
                            );
                        }
                    }
                }

                if ready {
                    let mut ctx = ProcessClientBodyArgs84 {
                        server: self_val,
                        processor,
                        client,
                        tp,
                        reactor,
                        close_socket: true,
                        requests: 0,
                        early_return: false,
                        early_val: QTRUE,
                    };
                    let mut state: c_int = 0;
                    let ret = rb_protect(
                        process_client_body_cb84,
                        &mut ctx as *mut ProcessClientBodyArgs84 as VALUE,
                        &mut state,
                    );
                    if state != 0 {
                        let err = rb_errinfo();
                        if rtest(rb_obj_is_kind_of(err, rb_eStandardError)) {
                            rb_set_errinfo(QNIL);
                            let mut cestate: c_int = 0;
                            let cea = ClientErrorArgs84 {
                                server: self_val,
                                err,
                                client,
                                requests: long2num(ctx.requests),
                            };
                            rb_protect(
                                client_error_cb84,
                                &cea as *const ClientErrorArgs84 as VALUE,
                                &mut cestate,
                            );
                            // ensure: always reset io_buffer and close_client_safely if close_socket
                            puma_io_buffer_reset_fast83(rb_ivar_get(client, IV_CL_IO_BUF83));
                            if ctx.close_socket {
                                rb_funcallv(self_val, ID_CLOSE_CLIENT_SAFELY84, 1, &client);
                            }
                            if cestate != 0 {
                                rb_jump_tag(cestate);
                            }
                            return if ctx.requests > 0 { QTRUE } else { QFALSE };
                        }
                        // Non-StandardError exception: run ensure then re-jump
                        puma_io_buffer_reset_fast83(rb_ivar_get(client, IV_CL_IO_BUF83));
                        if ctx.close_socket {
                            rb_funcallv(self_val, ID_CLOSE_CLIENT_SAFELY84, 1, &client);
                        }
                        rb_set_errinfo(err);
                        rb_jump_tag(state);
                    }
                    // Normal return: run ensure
                    puma_io_buffer_reset_fast83(rb_ivar_get(client, IV_CL_IO_BUF83));
                    if ctx.close_socket {
                        rb_funcallv(self_val, ID_CLOSE_CLIENT_SAFELY84, 1, &client);
                    }
                    return ret;
                }
            }
        }
    }
    call_orig_um_kw(UM_ORIG_SRV_PROCESS_CLIENT84, self_val, argc, argv)
}

/* ============================================================================
 * Installer (called from fast_rails.rs after fast_wave33::install())
 * ============================================================================ */

pub(crate) unsafe fn install() {
    if fast_skipped("wave84") {
        return;
    }

    if ID_INST_METHOD84 == 0 {
        ID_INST_METHOD84 = rb_intern(c"instance_method".as_ptr());
        ID_OWNER84 = rb_intern(c"owner".as_ptr());
        ID_SOURCE_LOCATION84 = rb_intern(c"source_location".as_ptr());
        ID_CALL84 = rb_intern(c"call".as_ptr());
        ID_LSHIFT84 = rb_intern(c"<<".as_ptr());
        ID_WAKEUP84 = rb_intern(c"wakeup".as_ptr());
        ID_DEREGISTER84 = rb_intern(c"deregister".as_ptr());
        ID_DELETE_TIMEOUT84 = rb_intern(c"delete_timeout".as_ptr());
        ID_INSERT_TIMEOUT84 = rb_intern(c"insert_timeout".as_ptr());
        ID_SORT_EARLY_TIMEOUTS84 = rb_intern(c"sort_early_timeouts!".as_ptr());
        ID_REACTOR_WAKEUP84 = rb_intern(c"reactor_wakeup".as_ptr());
        ID_HANDLE_REQUEST84 = rb_intern(c"handle_request".as_ptr());
        ID_PROCESS_CLIENT84 = rb_intern(c"process_client".as_ptr());
        ID_CLOSE_CLIENT_SAFELY84 = rb_intern(c"close_client_safely".as_ptr());
        ID_CLIENT_ERROR84 = rb_intern(c"client_error".as_ptr());
        ID_TIMEOUT_BANG84 = rb_intern(c"timeout!".as_ptr());
        ID_WITH_MUTEX84 = rb_intern(c"with_mutex".as_ptr());
        ID_WITH_FORCE_SHUTDOWN84 = rb_intern(c"with_force_shutdown".as_ptr());
        ID_PROC_B2B84 = rb_intern(c"process_back_to_back_requests".as_ptr());
        ID_EAGERLY_FINISH84 = rb_intern(c"eagerly_finish".as_ptr());
        ID_FINISH84 = rb_intern(c"finish".as_ptr());
        ID_SHUTDOWN_BODY_LIMIT84 = rb_intern(c"shutdown_body_limit".as_ptr());
        ID_ADD84 = rb_intern(c"add".as_ptr());

        IV_CL_TO_IO84 = rb_intern(c"@to_io".as_ptr());
        IV_CL_TIMEOUT_AT84 = rb_intern(c"@timeout_at".as_ptr());
        IV_CL_REACTOR_ERROR84 = rb_intern(c"@reactor_error".as_ptr());

        IV_SRV_PRECHECK_CLOSING84 = rb_intern(c"@precheck_closing".as_ptr());
        IV_SRV_REQ_COUNT84 = rb_intern(c"@requests_count".as_ptr());
        IV_SRV_PERSISTENT_TIMEOUT84 = rb_intern(c"@persistent_timeout".as_ptr());
        IV_SRV_FIRST_DATA_TIMEOUT84 = rb_intern(c"@first_data_timeout".as_ptr());
        IV_SRV_THREAD_POOL84 = rb_intern(c"@thread_pool".as_ptr());
        IV_SRV_REACTOR84 = rb_intern(c"@reactor".as_ptr());

        IV_TP_WAITING84 = rb_intern(c"@waiting".as_ptr());
        IV_TP_FORCE_SHUTDOWN84 = rb_intern(c"@force_shutdown".as_ptr());
        IV_TP_OUT_OF_BAND84 = rb_intern(c"@out_of_band".as_ptr());

        IV_REACTOR_SELECTOR84 = rb_intern(c"@selector".as_ptr());
        IV_REACTOR_INPUT84 = rb_intern(c"@input".as_ptr());
        IV_REACTOR_TIMEOUTS84 = rb_intern(c"@timeouts".as_ptr());
        IV_REACTOR_EARLY_TIMEOUTS84 = rb_intern(c"@early_timeouts".as_ptr());
        IV_REACTOR_EARLIEST84 = rb_intern(c"@earliest".as_ptr());
        IV_REACTOR_EARLY_EARLIEST84 = rb_intern(c"@early_earliest".as_ptr());
        IV_REACTOR_LAST_TIMEOUT_AT84 = rb_intern(c"@last_timeout_at".as_ptr());
        IV_REACTOR_EARLY_LAST_TIMEOUT_AT84 = rb_intern(c"@early_last_timeout_at".as_ptr());
        IV_REACTOR_NEEDS_EARLY_SORT84 = rb_intern(c"@needs_early_sort".as_ptr());
        IV_REACTOR_BLOCK84 = rb_intern(c"@block".as_ptr());
        IV_REACTOR_SIZE84 = rb_intern(c"@reactor_size".as_ptr());
        IV_REACTOR_RUBUN_SRV84 = rb_intern(c"@__rubun_srv".as_ptr());
        IV_REACTOR_RUBUN_BLK84 = rb_intern(c"@__rubun_blk".as_ptr());

        SYM_R84 = id2sym(rb_intern(c"r".as_ptr()));
        SYM_W84 = id2sym(rb_intern(c"w".as_ptr()));
        SYM_ASYNC84 = id2sym(rb_intern(c"async".as_ptr()));
        SYM_STOP84 = id2sym(rb_intern(c"stop".as_ptr()));
        SYM_RESTART84 = id2sym(rb_intern(c"restart".as_ptr()));

        FSTR_GET84 = pin_fstr(b"GET");
        FSTR_HEAD84 = pin_fstr(b"HEAD");
    }

    if nil_p(E_EOF_ERROR84) {
        let id = rb_intern(c"EOFError".as_ptr());
        if const_ready(rb_cObject, id) {
            E_EOF_ERROR84 = rb_const_get_at(rb_cObject, id);
            rubun_gc_pin(E_EOF_ERROR84);
        }
    }
    if nil_p(E_IO_ERROR84) {
        let id = rb_intern(c"IOError".as_ptr());
        if const_ready(rb_cObject, id) {
            E_IO_ERROR84 = rb_const_get_at(rb_cObject, id);
            rubun_gc_pin(E_IO_ERROR84);
        }
    }
    if nil_p(E_THREAD_ERROR84) {
        let id = rb_intern(c"ThreadError".as_ptr());
        if const_ready(rb_cObject, id) {
            E_THREAD_ERROR84 = rb_const_get_at(rb_cObject, id);
            rubun_gc_pin(E_THREAD_ERROR84);
        }
    }
    if nil_p(E_CLOSED_QUEUE84) {
        let id = rb_intern(c"ClosedQueueError".as_ptr());
        if const_ready(rb_cObject, id) {
            E_CLOSED_QUEUE84 = rb_const_get_at(rb_cObject, id);
            rubun_gc_pin(E_CLOSED_QUEUE84);
        }
    }

    if nil_p(C_TCP_SOCKET83) {
        return;
    }

    let id_puma = rb_intern(c"Puma".as_ptr());
    if !const_ready(rb_cObject, id_puma) {
        return;
    }
    let m_puma = rb_const_get_at(rb_cObject, id_puma);

    let id_srv = rb_intern(c"Server".as_ptr());
    let id_rct = rb_intern(c"Reactor".as_ptr());
    let id_tp = rb_intern(c"ThreadPool".as_ptr());
    let id_resp = rb_intern(c"Response".as_ptr());

    if nil_p(C_PUMA_SERVER84) && const_ready(m_puma, id_srv) {
        C_PUMA_SERVER84 = rb_const_get_at(m_puma, id_srv);
        rubun_gc_pin(C_PUMA_SERVER84);
    }
    if nil_p(C_PUMA_REACTOR84) && const_ready(m_puma, id_rct) {
        C_PUMA_REACTOR84 = rb_const_get_at(m_puma, id_rct);
        rubun_gc_pin(C_PUMA_REACTOR84);
    }
    if nil_p(C_PUMA_TP84) && const_ready(m_puma, id_tp) {
        C_PUMA_TP84 = rb_const_get_at(m_puma, id_tp);
        rubun_gc_pin(C_PUMA_TP84);
    }
    if nil_p(M_PUMA_RESPONSE84) && const_ready(m_puma, id_resp) {
        M_PUMA_RESPONSE84 = rb_const_get_at(m_puma, id_resp);
        rubun_gc_pin(M_PUMA_RESPONSE84);
    }

    let prev = rubun_installing;
    rubun_installing = 1;

    // 1. Puma::Client hooks
    if !nil_p(C_PUMA_CLIENT83) {
        if !fast_skipped("w84_puma_client_timeout") && nil_p(UM_ORIG_CL_TIMEOUT84) {
            let mid = rb_intern(c"timeout".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_CLIENT83, mid, b"puma/client.rb") {
                install_own_hook_fast(
                    C_PUMA_CLIENT83,
                    C_PUMA_CLIENT83,
                    false,
                    false,
                    b"timeout\0",
                    rubun_puma_client_timeout84 as *const c_void,
                    0,
                    ptr::addr_of_mut!(UM_ORIG_CL_TIMEOUT84),
                );
            }
        }
        if !fast_skipped("w84_puma_client_set_timeout") && nil_p(UM_ORIG_CL_SET_TIMEOUT84) {
            let mid = rb_intern(c"set_timeout".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_CLIENT83, mid, b"puma/client.rb") {
                install_own_hook_fast(
                    C_PUMA_CLIENT83,
                    C_PUMA_CLIENT83,
                    false,
                    false,
                    b"set_timeout\0",
                    rubun_puma_client_set_timeout84 as *const c_void,
                    1,
                    ptr::addr_of_mut!(UM_ORIG_CL_SET_TIMEOUT84),
                );
            }
        }
        if !fast_skipped("w84_puma_client_set_read_timeout") && nil_p(UM_ORIG_CL_SET_READ_TIMEOUT84)
        {
            let mid = rb_intern(c"set_read_timeout".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_CLIENT83, mid, b"puma/client.rb") {
                install_own_hook_fast(
                    C_PUMA_CLIENT83,
                    C_PUMA_CLIENT83,
                    false,
                    false,
                    b"set_read_timeout\0",
                    rubun_puma_client_set_read_timeout84 as *const c_void,
                    1,
                    ptr::addr_of_mut!(UM_ORIG_CL_SET_READ_TIMEOUT84),
                );
            }
        }
        if !fast_skipped("w84_puma_client_io_ok") && nil_p(UM_ORIG_CL_IO_OK84) {
            let mid = rb_intern(c"io_ok?".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_CLIENT83, mid, b"puma/client.rb") {
                install_own_hook_fast(
                    C_PUMA_CLIENT83,
                    C_PUMA_CLIENT83,
                    false,
                    false,
                    b"io_ok?\0",
                    rubun_puma_client_io_ok84 as *const c_void,
                    0,
                    ptr::addr_of_mut!(UM_ORIG_CL_IO_OK84),
                );
            }
        }
        if !fast_skipped("w84_puma_client_can_close") && nil_p(UM_ORIG_CL_CAN_CLOSE84) {
            let mid = rb_intern(c"can_close?".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_CLIENT83, mid, b"puma/client.rb") {
                install_own_hook_fast(
                    C_PUMA_CLIENT83,
                    C_PUMA_CLIENT83,
                    false,
                    false,
                    b"can_close?\0",
                    rubun_puma_client_can_close84 as *const c_void,
                    0,
                    ptr::addr_of_mut!(UM_ORIG_CL_CAN_CLOSE84),
                );
            }
        }
        if !fast_skipped("w84_puma_client_b2b") && nil_p(UM_ORIG_CL_B2B84) {
            let mid = rb_intern(c"has_back_to_back_requests?".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_CLIENT83, mid, b"puma/client.rb") {
                install_own_hook_fast(
                    C_PUMA_CLIENT83,
                    C_PUMA_CLIENT83,
                    false,
                    false,
                    b"has_back_to_back_requests?\0",
                    rubun_puma_client_has_b2b84 as *const c_void,
                    0,
                    ptr::addr_of_mut!(UM_ORIG_CL_B2B84),
                );
            }
        }
        if !fast_skipped("w84_puma_client_write_pending") && nil_p(UM_ORIG_CL_WRITE_PENDING84) {
            let mid = rb_intern(c"write_pending?".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_CLIENT83, mid, b"puma/client.rb") {
                install_own_hook_fast(
                    C_PUMA_CLIENT83,
                    C_PUMA_CLIENT83,
                    false,
                    false,
                    b"write_pending?\0",
                    rubun_puma_client_write_pending84 as *const c_void,
                    0,
                    ptr::addr_of_mut!(UM_ORIG_CL_WRITE_PENDING84),
                );
            }
        }
    }

    // 2. Puma::Server Linux socket syscalls + core reactor_wakeup & process_client
    if !nil_p(C_PUMA_SERVER84) {
        #[cfg(target_os = "linux")]
        {
            if !fast_skipped("w84_puma_closed_socket") && nil_p(UM_ORIG_SRV_CLOSED_SOCKET84) {
                let mid = rb_intern(c"closed_socket?".as_ptr());
                if crate::fast_rails::stock_method(C_PUMA_SERVER84, mid, b"puma/server.rb") {
                    install_own_hook_fast(
                        C_PUMA_SERVER84,
                        C_PUMA_SERVER84,
                        false,
                        false,
                        b"closed_socket?\0",
                        rubun_puma_server_closed_socket84 as *const c_void,
                        1,
                        ptr::addr_of_mut!(UM_ORIG_SRV_CLOSED_SOCKET84),
                    );
                }
            }
            if !fast_skipped("w84_puma_cork_socket") && nil_p(UM_ORIG_SRV_CORK84) {
                let mid_c = rb_intern(c"cork_socket".as_ptr());
                let mid_u = rb_intern(c"uncork_socket".as_ptr());
                if crate::fast_rails::stock_method(C_PUMA_SERVER84, mid_c, b"puma/server.rb")
                    && crate::fast_rails::stock_method(C_PUMA_SERVER84, mid_u, b"puma/server.rb")
                {
                    install_own_hook_fast(
                        C_PUMA_SERVER84,
                        C_PUMA_SERVER84,
                        false,
                        false,
                        b"cork_socket\0",
                        rubun_puma_server_cork_socket84 as *const c_void,
                        1,
                        ptr::addr_of_mut!(UM_ORIG_SRV_CORK84),
                    );
                    install_own_hook_fast(
                        C_PUMA_SERVER84,
                        C_PUMA_SERVER84,
                        false,
                        false,
                        b"uncork_socket\0",
                        rubun_puma_server_uncork_socket84 as *const c_void,
                        1,
                        ptr::addr_of_mut!(UM_ORIG_SRV_UNCORK84),
                    );
                }
            }
        }

        if !fast_skipped("w84_puma_reactor_wakeup") && nil_p(UM_ORIG_SRV_REACTOR_WAKEUP84) {
            if crate::fast_rails::stock_method(
                C_PUMA_SERVER84,
                ID_REACTOR_WAKEUP84,
                b"puma/server.rb",
            ) {
                install_own_hook_fast(
                    C_PUMA_SERVER84,
                    C_PUMA_SERVER84,
                    false,
                    false,
                    b"reactor_wakeup\0",
                    rubun_puma_server_reactor_wakeup84 as *const c_void,
                    1,
                    ptr::addr_of_mut!(UM_ORIG_SRV_REACTOR_WAKEUP84),
                );
            }
        }

        if !fast_skipped("w84_puma_process_client") && nil_p(UM_ORIG_SRV_PROCESS_CLIENT84) {
            if crate::fast_rails::stock_method(
                C_PUMA_SERVER84,
                ID_PROCESS_CLIENT84,
                b"puma/server.rb",
            ) {
                install_own_hook(
                    C_PUMA_SERVER84,
                    C_PUMA_SERVER84,
                    false,
                    false,
                    b"process_client\0",
                    rubun_puma_server_process_client84 as *const c_void,
                    -1,
                    ptr::addr_of_mut!(UM_ORIG_SRV_PROCESS_CLIENT84),
                );
            }
        }
    }

    // 3. Puma::Reactor hooks
    if !nil_p(C_PUMA_REACTOR84) {
        if !fast_skipped("w84_puma_reactor_interests") && nil_p(UM_ORIG_REACTOR_INTERESTS84) {
            let mid = rb_intern(c"interests".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_REACTOR84, mid, b"puma/reactor.rb") {
                install_own_hook_fast(
                    C_PUMA_REACTOR84,
                    C_PUMA_REACTOR84,
                    false,
                    true,
                    b"interests\0",
                    rubun_puma_reactor_interests84 as *const c_void,
                    1,
                    ptr::addr_of_mut!(UM_ORIG_REACTOR_INTERESTS84),
                );
            }
        }
        if !fast_skipped("w84_puma_reactor_add") && nil_p(UM_ORIG_REACTOR_ADD84) {
            let mid = rb_intern(c"add".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_REACTOR84, mid, b"puma/reactor.rb") {
                install_own_hook_fast(
                    C_PUMA_REACTOR84,
                    C_PUMA_REACTOR84,
                    false,
                    false,
                    b"add\0",
                    rubun_puma_reactor_add84 as *const c_void,
                    1,
                    ptr::addr_of_mut!(UM_ORIG_REACTOR_ADD84),
                );
            }
        }
        if !fast_skipped("w84_puma_reactor_wakeup_bang") && nil_p(UM_ORIG_REACTOR_WAKEUP_BANG84) {
            let mid = rb_intern(c"wakeup!".as_ptr());
            if crate::fast_rails::stock_method(C_PUMA_REACTOR84, mid, b"puma/reactor.rb") {
                install_own_hook_fast(
                    C_PUMA_REACTOR84,
                    C_PUMA_REACTOR84,
                    false,
                    true,
                    b"wakeup!\0",
                    rubun_puma_reactor_wakeup_bang84 as *const c_void,
                    1,
                    ptr::addr_of_mut!(UM_ORIG_REACTOR_WAKEUP_BANG84),
                );
            }
        }
    }

    rubun_installing = prev;
}

#[cfg(test)]
mod tests_w84 {
    use super::*;

    #[test]
    fn test_parse_simple_http11_get_head84() {
        let req = parse_simple_http11_get_head84(
            b"GET /assets/docs/?v=1 HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip\r\nIf-None-Match: \"abc\"\r\nUser-Agent: wrk\r\n\r\n",
        )
        .expect("valid GET");
        assert_eq!(req.method, b"GET");
        assert_eq!(req.path, b"/assets/docs/");
        assert_eq!(req.query, b"v=1");
        assert_eq!(req.host, b"example.com");
        assert_eq!(req.accept_encoding, b"gzip");
        assert_eq!(req.if_none_match, b"\"abc\"");
        assert_eq!(req.connection, b"");

        let head = parse_simple_http11_get_head84(
            b"HEAD /cli/install.sh HTTP/1.1\r\nhost: localhost:3000\r\nconnection: keep-alive\r\n\r\n",
        )
        .expect("valid HEAD");
        assert_eq!(head.method, b"HEAD");
        assert_eq!(head.path, b"/cli/install.sh");
        assert_eq!(head.query, b"");
        assert_eq!(head.host, b"localhost:3000");
        assert_eq!(head.connection, b"keep-alive");

        // Must reject: POST, HTTP/1.0, missing Host, duplicate Host, pipelined, Range, Upgrade, CL/TE, underscore hdr, fragment
        assert!(parse_simple_http11_get_head84(b"POST /x HTTP/1.1\r\nHost: a\r\n\r\n").is_none());
        assert!(parse_simple_http11_get_head84(b"GET /x HTTP/1.0\r\nHost: a\r\n\r\n").is_none());
        assert!(parse_simple_http11_get_head84(b"GET /x HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_simple_http11_get_head84(b"GET /x HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n").is_none());
        assert!(parse_simple_http11_get_head84(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\nGET /y HTTP/1.1\r\nHost: a\r\n\r\n").is_none());
        assert!(parse_simple_http11_get_head84(b"GET /x HTTP/1.1\r\nHost: a\r\nRange: bytes=0-10\r\n\r\n").is_none());
        assert!(parse_simple_http11_get_head84(b"GET /x HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n").is_none());
        assert!(parse_simple_http11_get_head84(b"GET /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n").is_none());
        assert!(parse_simple_http11_get_head84(b"GET /x HTTP/1.1\r\nHost: a\r\nX_Bad: 1\r\n\r\n").is_none());
        assert!(parse_simple_http11_get_head84(b"GET /x#frag HTTP/1.1\r\nHost: a\r\n\r\n").is_none());
    }
}
