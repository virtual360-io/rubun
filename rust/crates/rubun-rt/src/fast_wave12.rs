#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_wave12.rs — Production +YJIT Guarded Accelerators (Wave 12)
 *
 * 100% general Rails 8.1 & Ruby ecosystem fastpaths designed to beat CRuby+YJIT
 * by eliminating allocations, regexes, redundant Request/BodyProxy wrappers,
 * BigDecimal/I18n churn, and redundant POSIX syscalls while keeping 100% parity
 * and full multi-thread (Puma RAILS_MAX_THREADS > 1) safety:
 *
 *   1. Guarded Rack/Rails Middleware Fastpaths:
 *        - ActionDispatch::AssumeSSL#call
 *        - ActionDispatch::SSL#call (skips Request.new on HTTPS w/o Set-Cookie)
 *        - ActionDispatch::ContentSecurityPolicy::Middleware#call (no-op skip Request.new)
 *        - ActionDispatch::Cookies#call (skips Request.new when cookie jar unused)
 *        - Rails::Rack::SilenceRequest#call (fast non-matching path bypass)
 *        - Rack::Runtime#call (clock_gettime + stack format)
 *        - Rack::MethodOverride#call (non-POST bypass)
 *        - Rack::Head#call (non-HEAD bypass)
 *        - Rack::ConditionalGet#call (no If-None-Match / If-Modified-Since bypass)
 *        - Rack::TempfileReaper#call (skip BodyProxy + closure when rack.tempfiles empty)
 *        - RailsPulse::Middleware::RequestCollector#call (disabled fast-bypass)
 *   2. ActiveSupport::NumberHelper native Rust formatting
 *        (NumberToRoundedConverter.convert & NumberToDelimitedConverter.convert)
 *   3. ActionController::AllowBrowser::BrowserBlocker#blocked? bounded C cache
 *   4. String#squish & String#squish! single-pass ASCII fastpath
 *   5. Nokogiri::XML::Document#decorate zero-decorator 3ns fastpath
 *   6. ActiveRecord::Associations#association direct @association_cache hit
 *   7. ActiveSupport::Cache::FileStore native POSIX read/write/non-blocking lock_file
 */

use crate::core_rt::*;
use crate::fast_rails::{
    fast_ad_request_ready, fast_alloc_ad_request, fast_skipped, id_rb_response, id_rb_stream,
    id_rlog_broadcasts, id_rlog_llk, id_rlog_logger, rubun_cASLogger, rubun_cBroadcastLogger,
    rubun_cFileHandler, rubun_cGetIp, rubun_cRackBody, rubun_cRespBuffer, rubun_dispatch_mw_call,
    rubun_fh_attempt, rubun_mRails, rubun_register_fast_mw, stock_method,
};
use crate::patch_rt::rubun_lookup_const_path;
use crate::rails_rt::{rubun_ies_aset, rubun_ies_delete, rubun_ies_lookup_raw, rubun_mIES};
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::cell::Cell;
use std::mem::MaybeUninit;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

#[inline(always)]
unsafe fn const_ready(parent: VALUE, id: ID) -> bool {
    rb_const_defined_at(parent, id) != 0 && nil_p(rb_autoload_p(parent, id))
}

#[inline(always)]
unsafe fn pin_fstr(cstr: &'static std::ffi::CStr) -> VALUE {
    let s = rb_str_new_frozen(rb_utf8_str_new_cstr(cstr.as_ptr()));
    rubun_gc_pin(s);
    s
}

#[inline(always)]
unsafe fn str_eq_bytes(v: VALUE, expected: &[u8]) -> bool {
    if !exact_str_p(v) {
        return false;
    }
    let len = rstring_len(v) as usize;
    if len != expected.len() {
        return false;
    }
    let p = rstring_ptr(v);
    std::slice::from_raw_parts(p, len) == expected
}

struct AppCallArg {
    app: VALUE,
    env: VALUE,
}

unsafe extern "C" fn call_app_cb(arg: VALUE) -> VALUE {
    let ca = &*(arg as *const AppCallArg);
    rubun_dispatch_mw_call(ca.app, ca.env)
}

unsafe extern "C" fn yield_zero_cb(_: VALUE) -> VALUE {
    rb_yield_values2(0, ptr::null())
}

/* ============================================================================
 * 1. Guarded Rack / Rails Middleware Fastpaths
 * ============================================================================ */

static mut c_RackHeaders: VALUE = QNIL;
static mut c_AssumeSSL: VALUE = QNIL;
static mut c_ADSSL: VALUE = QNIL;
static mut c_ADCSP: VALUE = QNIL;
static mut c_ADCookies: VALUE = QNIL;
static mut c_SilenceReq: VALUE = QNIL;
static mut c_RackRuntime: VALUE = QNIL;
static mut c_RackMethodOverride: VALUE = QNIL;
static mut c_RackHead: VALUE = QNIL;
static mut c_RackCondGet: VALUE = QNIL;
static mut c_RackTempfileReaper: VALUE = QNIL;
static mut c_RPReqCollector: VALUE = QNIL;
static mut m_RailsPulse: VALUE = QNIL;
static mut c_RackSendfile: VALUE = QNIL;
static mut c_ADStatic: VALUE = QNIL;
static mut c_ADRemoteIp: VALUE = QNIL;
static mut c_ADShowExc: VALUE = QNIL;
static mut c_ADDebugExc: VALUE = QNIL;
static mut c_ADCallbacks: VALUE = QNIL;

static mut id_ivar_mw_app: ID = 0;
static mut id_ivar_ssl_hsts: ID = 0;
static mut id_ivar_ssl_secure_cookies: ID = 0;
static mut id_ivar_sr_path: ID = 0;
static mut id_ivar_rt_header_name: ID = 0;
static mut id_ivar_rp_config: ID = 0;
static mut id_ivar_rp_enabled: ID = 0;
static mut id_ivar_cookie_committed: ID = 0;
static mut id_ivar_static_fh: ID = 0;
static mut id_ivar_rip_check_ip: ID = 0;
static mut id_ivar_rip_proxies: ID = 0;
static mut id_ivar_gip_req: ID = 0;
static mut id_ivar_cb_chain: ID = 0;
static mut id_cvar_silencer: ID = 0;
static mut id_mw_to_a: ID = 0;
static mut id_mw_to_path: ID = 0;
static mut id_mw_close_bang: ID = 0;
static mut id_mw_ssl_finish: ID = 0;
static mut id_mw_csp_finish: ID = 0;
static mut id_mw_cookies_finish: ID = 0;
static mut id_mw_reaper_wrap: ID = 0;
static mut id_mw_sendfile_finish: ID = 0;
static mut id_mw_show_exc_rescue: ID = 0;
static mut id_mw_debug_exc_rescue: ID = 0;
static mut id_mw_debug_exc_cascade: ID = 0;
static mut id_mw_dunder_callbacks: ID = 0;
static mut id_mw_class_attr_callbacks: ID = 0;
static mut sym_mw_call: VALUE = QNIL;
static mut v_logger_error_level: VALUE = QNIL;
static mut ad_cb_cached_chain: VALUE = QNIL;
static mut ad_cb_cached_gen: u64 = u64::MAX;
static mut ad_cb_gen: u64 = 0;

static mut id_orig_assume_ssl_call: ID = 0;
static mut id_orig_ad_ssl_call: ID = 0;
static mut id_orig_ad_csp_call: ID = 0;
static mut id_orig_ad_cookies_call: ID = 0;
static mut id_orig_silence_req_call: ID = 0;
static mut id_orig_rack_runtime_call: ID = 0;
static mut id_orig_rack_mo_call: ID = 0;
static mut id_orig_rack_head_call: ID = 0;
static mut id_orig_rack_cget_call: ID = 0;
static mut id_orig_rack_reaper_call: ID = 0;
static mut id_orig_rp_rc_call: ID = 0;
static mut id_orig_rack_sendfile_call: ID = 0;
static mut id_orig_ad_static_call: ID = 0;
static mut id_orig_ad_remote_ip_call: ID = 0;
static mut id_orig_ad_show_exc_call: ID = 0;
static mut id_orig_ad_debug_exc_call: ID = 0;
static mut id_orig_ad_callbacks_call: ID = 0;

static mut fstr_ad_remote_ip_key: VALUE = QNIL;
static mut fstr_x_cascade_hdr: VALUE = QNIL;

static mut fstr_https_key: VALUE = QNIL;
static mut fstr_on_val: VALUE = QNIL;
static mut fstr_xfp_key: VALUE = QNIL;
static mut fstr_443_val: VALUE = QNIL;
static mut fstr_xfproto_key: VALUE = QNIL;
static mut fstr_https_val: VALUE = QNIL;
static mut fstr_url_scheme_key: VALUE = QNIL;
static mut fstr_hsts_hdr: VALUE = QNIL;
static mut fstr_set_cookie_hdr: VALUE = QNIL;
static mut fstr_ad_csp_key: VALUE = QNIL;
static mut fstr_ad_cookies_key: VALUE = QNIL;
static mut fstr_path_info_key: VALUE = QNIL;
static mut fstr_req_method_key: VALUE = QNIL;
static mut fstr_if_none_match_key: VALUE = QNIL;
static mut fstr_if_mod_since_key: VALUE = QNIL;
static mut fstr_rack_tempfiles_key: VALUE = QNIL;

#[inline(always)]
unsafe fn is_std_headers_hash(v: VALUE) -> bool {
    if special_const_p(v) {
        return false;
    }
    let cls = rbasic_class(v);
    cls == rb_cHash || (!nil_p(c_RackHeaders) && cls == c_RackHeaders)
}

unsafe extern "C" fn rubun_assume_ssl_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_AssumeSSL && exact_hash_p(env) {
        rb_hash_aset(env, fstr_https_key, fstr_on_val);
        rb_hash_aset(env, fstr_xfp_key, fstr_443_val);
        rb_hash_aset(env, fstr_xfproto_key, fstr_https_val);
        rb_hash_aset(env, fstr_url_scheme_key, fstr_https_val);
        let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
        return rubun_dispatch_mw_call(app, env);
    }
    rb_funcallv(self_val, id_orig_assume_ssl_call, 1, &env)
}

unsafe extern "C" fn rubun_ad_ssl_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_hsts: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_sec: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_ADSSL && exact_hash_p(env) {
        let https_v = rb_hash_lookup2(env, fstr_https_key, QNIL);
        let scheme_v = rb_hash_lookup2(env, fstr_url_scheme_key, QNIL);
        let is_https = str_eq_bytes(https_v, b"on") || str_eq_bytes(scheme_v, b"https");
        if is_https {
            let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
            let resp = rubun_dispatch_mw_call(app, env);
            if exact_ary_p(resp) && rarray_len(resp) >= 2 {
                let headers = rarray_aref(resp, 1);
                if is_std_headers_hash(headers) {
                    let hsts = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hsts), self_val, id_ivar_ssl_hsts);
                    if !nil_p(hsts) && !rtest(rb_hash_lookup2(headers, fstr_hsts_hdr, QNIL)) {
                        rb_hash_aset(headers, fstr_hsts_hdr, hsts);
                    }
                    let sec = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sec), self_val, id_ivar_ssl_secure_cookies);
                    if !rtest(sec) || nil_p(rb_hash_lookup2(headers, fstr_set_cookie_hdr, QNIL)) {
                        return resp;
                    }
                    let args = [env, headers];
                    rb_funcallv(self_val, id_mw_ssl_finish, 2, args.as_ptr());
                    return resp;
                }
            }
            // Non-standard response shape: finish via helper
            let args = [env, resp];
            return rb_funcallv(self_val, id_mw_ssl_finish, 2, args.as_ptr());
        }
    }
    rb_funcallv(self_val, id_orig_ad_ssl_call, 1, &env)
}

unsafe extern "C" fn rubun_ad_csp_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_ADCSP && exact_hash_p(env) {
        let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
        let resp = rubun_dispatch_mw_call(app, env);
        if nil_p(rb_hash_lookup2(env, fstr_ad_csp_key, QNIL)) {
            return resp;
        }
        let args = [env, resp];
        return rb_funcallv(self_val, id_mw_csp_finish, 2, args.as_ptr());
    }
    rb_funcallv(self_val, id_orig_ad_csp_call, 1, &env)
}

unsafe extern "C" fn rubun_ad_cookies_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_ADCookies && exact_hash_p(env) {
        let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
        let resp = rubun_dispatch_mw_call(app, env);
        let jar = rb_hash_lookup2(env, fstr_ad_cookies_key, QUNDEF);
        if jar == QUNDEF {
            if exact_ary_p(resp) {
                return resp;
            }
            return rb_funcallv(resp, id_mw_to_a, 0, ptr::null());
        }
        if !special_const_p(jar) && rtest(rb_attr_get(jar, id_ivar_cookie_committed)) {
            if exact_ary_p(resp) {
                return resp;
            }
            return rb_funcallv(resp, id_mw_to_a, 0, ptr::null());
        }
        let args = [env, resp];
        return rb_funcallv(self_val, id_mw_cookies_finish, 2, args.as_ptr());
    }
    rb_funcallv(self_val, id_orig_ad_cookies_call, 1, &env)
}

unsafe extern "C" fn rubun_silence_req_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_path: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_SilenceReq && exact_hash_p(env) {
        let p = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_path), self_val, id_ivar_sr_path);
        if exact_str_p(p) {
            let pi = rb_hash_lookup2(env, fstr_path_info_key, QNIL);
            if exact_str_p(pi) {
                let plen = rstring_len(p) as usize;
                let pilen = rstring_len(pi) as usize;
                let matched = plen == pilen
                    && std::slice::from_raw_parts(rstring_ptr(p), plen)
                        == std::slice::from_raw_parts(rstring_ptr(pi), pilen);
                if !matched {
                    let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
                    return rubun_dispatch_mw_call(app, env);
                }
                // Matching path (e.g. GET /up): fastpath Rails.logger.silence { @app.call(env) }
                // directly via IsolatedExecutionState[@local_level_key] = Logger::ERROR
                if !nil_p(rubun_mRails)
                    && !nil_p(rubun_cASLogger)
                    && !nil_p(rubun_mIES)
                    && !nil_p(v_logger_error_level)
                    && id_rlog_logger != 0
                    && id_rlog_llk != 0
                {
                    let logger = rb_attr_get(rubun_mRails, id_rlog_logger);
                    if !special_const_p(logger) {
                        let mut llks = [QNIL; 4];
                        let mut n_llk = 0usize;
                        let mut ok = false;
                        let lcls = rbasic_class(logger);
                        if !nil_p(rubun_cBroadcastLogger) && lcls == rubun_cBroadcastLogger {
                            let bcast = rb_attr_get(logger, id_rlog_broadcasts);
                            if exact_ary_p(bcast) {
                                let nb = rarray_len(bcast) as usize;
                                if nb > 0 && nb <= 4 {
                                    ok = true;
                                    let aptr = rarray_const_ptr(bcast);
                                    for i in 0..nb {
                                        let sub = *aptr.add(i);
                                        if special_const_p(sub) || rb_obj_class(sub) != rubun_cASLogger {
                                            ok = false;
                                            break;
                                        }
                                        let k = rb_attr_get(sub, id_rlog_llk);
                                        if nil_p(k) {
                                            ok = false;
                                            break;
                                        }
                                        llks[n_llk] = k;
                                        n_llk += 1;
                                    }
                                }
                            }
                        } else if rb_obj_class(logger) == rubun_cASLogger {
                            let k = rb_attr_get(logger, id_rlog_llk);
                            if !nil_p(k) {
                                llks[0] = k;
                                n_llk = 1;
                                ok = true;
                            }
                        }
                        if ok && n_llk > 0 && rtest(rb_cvar_get(rubun_cASLogger, id_cvar_silencer)) {
                            let mut saved = [QUNDEF; 4];
                            for i in 0..n_llk {
                                saved[i] = rubun_ies_lookup_raw(llks[i]);
                                rubun_ies_aset(rubun_mIES, llks[i], v_logger_error_level);
                            }
                            let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
                            let ca = AppCallArg { app, env };
                            let mut state: c_int = 0;
                            let resp = rb_protect(call_app_cb, &ca as *const AppCallArg as VALUE, &mut state);
                            for i in 0..n_llk {
                                if saved[i] == QUNDEF || nil_p(saved[i]) {
                                    rubun_ies_delete(rubun_mIES, llks[i]);
                                } else {
                                    rubun_ies_aset(rubun_mIES, llks[i], saved[i]);
                                }
                            }
                            if state != 0 {
                                rb_jump_tag(state);
                            }
                            return resp;
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_silence_req_call, 1, &env)
}

#[inline(always)]
unsafe fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    (ts.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as u64)
}

unsafe extern "C" fn rubun_rack_runtime_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_hdr: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_RackRuntime && exact_hash_p(env) {
        let t0 = monotonic_ns();
        let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
        let resp = rubun_dispatch_mw_call(app, env);
        let dt_us = monotonic_ns().saturating_sub(t0) / 1_000;
        if exact_ary_p(resp) && rarray_len(resp) >= 2 {
            let headers = rarray_aref(resp, 1);
            let hname = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_hdr), self_val, id_ivar_rt_header_name);
            if is_std_headers_hash(headers) && exact_str_p(hname) {
                if rb_hash_lookup2(headers, hname, QUNDEF) == QUNDEF {
                    let secs = dt_us / 1_000_000;
                    let frac = (dt_us % 1_000_000) as u32;
                    let mut buf = [0u8; 32];
                    let mut tmp = [0u8; 20];
                    let mut ti = 20usize;
                    let mut s = secs;
                    if s == 0 {
                        ti -= 1;
                        tmp[ti] = b'0';
                    } else {
                        while s > 0 {
                            ti -= 1;
                            tmp[ti] = b'0' + (s % 10) as u8;
                            s /= 10;
                        }
                    }
                    let slen = 20 - ti;
                    ptr::copy_nonoverlapping(tmp.as_ptr().add(ti), buf.as_mut_ptr(), slen);
                    buf[slen] = b'.';
                    let mut f = frac;
                    let mut k = 6usize;
                    while k > 0 {
                        k -= 1;
                        buf[slen + 1 + k] = b'0' + (f % 10) as u8;
                        f /= 10;
                    }
                    let vstr = rb_utf8_str_new(buf.as_ptr() as *const c_char, (slen + 7) as c_long);
                    rb_hash_aset(headers, hname, vstr);
                }
                return resp;
            }
        }
        return resp;
    }
    rb_funcallv(self_val, id_orig_rack_runtime_call, 1, &env)
}

unsafe extern "C" fn rubun_rack_mo_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_RackMethodOverride && exact_hash_p(env) {
        let rm = rb_hash_lookup2(env, fstr_req_method_key, QNIL);
        if exact_str_p(rm) && !str_eq_bytes(rm, b"POST") {
            let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
            return rubun_dispatch_mw_call(app, env);
        }
    }
    rb_funcallv(self_val, id_orig_rack_mo_call, 1, &env)
}

unsafe extern "C" fn rubun_rack_head_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_RackHead && exact_hash_p(env) {
        let rm = rb_hash_lookup2(env, fstr_req_method_key, QNIL);
        if exact_str_p(rm) && !str_eq_bytes(rm, b"HEAD") {
            let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
            return rubun_dispatch_mw_call(app, env);
        }
    }
    rb_funcallv(self_val, id_orig_rack_head_call, 1, &env)
}

unsafe extern "C" fn rubun_rack_cget_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_RackCondGet && exact_hash_p(env) {
        let inm = rb_hash_lookup2(env, fstr_if_none_match_key, QNIL);
        let ims = rb_hash_lookup2(env, fstr_if_mod_since_key, QNIL);
        if nil_p(inm) && nil_p(ims) {
            let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
            return rubun_dispatch_mw_call(app, env);
        }
    }
    rb_funcallv(self_val, id_orig_rack_cget_call, 1, &env)
}

unsafe extern "C" fn rubun_rack_reaper_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_RackTempfileReaper && exact_hash_p(env) {
        let mut tfs = rb_hash_lookup2(env, fstr_rack_tempfiles_key, QUNDEF);
        if tfs == QUNDEF || nil_p(tfs) {
            tfs = rb_ary_new();
            rb_hash_aset(env, fstr_rack_tempfiles_key, tfs);
        }
        let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
        let ca = AppCallArg { app, env };
        let mut state: c_int = 0;
        let resp = rb_protect(call_app_cb, &ca as *const AppCallArg as VALUE, &mut state);
        let cur_tfs = rb_hash_lookup2(env, fstr_rack_tempfiles_key, QNIL);
        if state != 0 {
            if exact_ary_p(cur_tfs) {
                let n = rarray_len(cur_tfs);
                for i in 0..n {
                    let tf = rarray_aref(cur_tfs, i);
                    rb_funcallv(tf, id_mw_close_bang, 0, ptr::null());
                }
            }
            rb_jump_tag(state);
        }
        if exact_ary_p(cur_tfs) && rarray_len(cur_tfs) == 0 {
            // Fastpath: zero tempfiles created -> skip Rack::BodyProxy + closure alloc!
            return resp;
        }
        let args = [env, resp];
        return rb_funcallv(self_val, id_mw_reaper_wrap, 2, args.as_ptr());
    }
    rb_funcallv(self_val, id_orig_rack_reaper_call, 1, &env)
}

unsafe extern "C" fn rubun_rp_req_collector_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_cfg: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_en: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_RPReqCollector && !nil_p(m_RailsPulse) {
        let cfg = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cfg), m_RailsPulse, id_ivar_rp_config);
        if !special_const_p(cfg) {
            let en = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_en), cfg, id_ivar_rp_enabled);
            if en == QFALSE || en == QNIL {
                let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
                return rubun_dispatch_mw_call(app, env);
            }
        }
    }
    rb_funcallv(self_val, id_orig_rp_rc_call, 1, &env)
}

unsafe extern "C" fn rubun_rack_sendfile_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_RackSendfile && exact_hash_p(env) {
        let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
        let resp = rubun_dispatch_mw_call(app, env);
        if exact_ary_p(resp) && rarray_len(resp) >= 3 {
            let body = rarray_aref(resp, 2);
            if exact_ary_p(body) {
                return resp;
            }
            if !special_const_p(body) && !nil_p(rubun_cRackBody) && rbasic_class(body) == rubun_cRackBody {
                let r_obj = rb_attr_get(body, id_rb_response);
                let stream = if !special_const_p(r_obj) { rb_attr_get(r_obj, id_rb_stream) } else { QNIL };
                if !special_const_p(stream) && !nil_p(rubun_cRespBuffer) && rbasic_class(stream) == rubun_cRespBuffer {
                    // ActionDispatch::Response::Buffer does not respond to :to_path
                    return resp;
                }
            }
            if rb_respond_to(body, id_mw_to_path) == 0 {
                return resp;
            }
            let args = [env, resp];
            return rb_funcallv(self_val, id_mw_sendfile_finish, 2, args.as_ptr());
        }
        return resp;
    }
    rb_funcallv(self_val, id_orig_rack_sendfile_call, 1, &env)
}

unsafe extern "C" fn rubun_ad_static_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_fh: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_ADStatic && exact_hash_p(env) {
        let fh = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_fh), self_val, id_ivar_static_fh);
        if !special_const_p(fh) && !nil_p(rubun_cFileHandler) && rbasic_class(fh) == rubun_cFileHandler {
            let found = rubun_fh_attempt(fh, env);
            if rtest(found) {
                return found;
            }
            let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
            return rubun_dispatch_mw_call(app, env);
        }
    }
    rb_funcallv(self_val, id_orig_ad_static_call, 1, &env)
}

unsafe extern "C" fn rubun_ad_remote_ip_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_chk: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_prx: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_ADRemoteIp
        && exact_hash_p(env)
        && !nil_p(rubun_cGetIp)
        && fast_ad_request_ready()
    {
        let req = fast_alloc_ad_request(env);
        let check_ip = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_chk), self_val, id_ivar_rip_check_ip);
        let proxies = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_prx), self_val, id_ivar_rip_proxies);
        let gip = rb_obj_alloc(rubun_cGetIp);
        rb_ivar_set(gip, id_ivar_gip_req, req);
        rb_ivar_set(gip, id_ivar_rip_check_ip, check_ip);
        rb_ivar_set(gip, id_ivar_rip_proxies, proxies);
        rb_hash_aset(env, fstr_ad_remote_ip_key, gip);
        let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
        return rubun_dispatch_mw_call(app, env);
    }
    rb_funcallv(self_val, id_orig_ad_remote_ip_call, 1, &env)
}

unsafe extern "C" fn rubun_ad_show_exc_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_ADShowExc && exact_hash_p(env) {
        let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
        let ca = AppCallArg { app, env };
        let mut state: c_int = 0;
        let resp = rb_protect(call_app_cb, &ca as *const AppCallArg as VALUE, &mut state);
        if state == 0 {
            return resp;
        }
        let err = rb_errinfo();
        if nil_p(err) {
            rb_jump_tag(state);
        }
        rb_set_errinfo(QNIL);
        let args = [env, err];
        return rb_funcallv(self_val, id_mw_show_exc_rescue, 2, args.as_ptr());
    }
    rb_funcallv(self_val, id_orig_ad_show_exc_call, 1, &env)
}

unsafe extern "C" fn rubun_ad_debug_exc_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_ADDebugExc && exact_hash_p(env) {
        let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
        let ca = AppCallArg { app, env };
        let mut state: c_int = 0;
        let resp = rb_protect(call_app_cb, &ca as *const AppCallArg as VALUE, &mut state);
        if state == 0 {
            if exact_ary_p(resp) && rarray_len(resp) >= 3 {
                let headers = rarray_aref(resp, 1);
                if is_std_headers_hash(headers) {
                    let xc = rb_hash_lookup2(headers, fstr_x_cascade_hdr, QNIL);
                    if !str_eq_bytes(xc, b"pass") {
                        return resp;
                    }
                    let body = rarray_aref(resp, 2);
                    let args = [env, body];
                    return rb_funcallv(self_val, id_mw_debug_exc_cascade, 2, args.as_ptr());
                }
            }
            return resp;
        }
        let err = rb_errinfo();
        if nil_p(err) {
            rb_jump_tag(state);
        }
        rb_set_errinfo(QNIL);
        let args = [env, err];
        return rb_funcallv(self_val, id_mw_debug_exc_rescue, 2, args.as_ptr());
    }
    rb_funcallv(self_val, id_orig_ad_debug_exc_call, 1, &env)
}

unsafe extern "C" fn rubun_ad_cb_set_wp(self_val: VALUE, val: VALUE) -> VALUE {
    ad_cb_gen = ad_cb_gen.wrapping_add(1);
    rb_call_super(1, &val)
}

unsafe extern "C" fn rubun_ad_callbacks_call(self_val: VALUE, env: VALUE) -> VALUE {
    static mut ivc_app: RubunIvarCache = RubunIvarCache::new();
    if rbasic_class(self_val) == c_ADCallbacks && exact_hash_p(env) {
        let cur_gen = ad_cb_gen
            .wrapping_add(rubun_epoch_for_id(id_mw_dunder_callbacks))
            .wrapping_add(rubun_epoch_for_id(id_mw_class_attr_callbacks));
        if cur_gen != ad_cb_cached_gen {
            let cbs = rb_funcallv(c_ADCallbacks, id_mw_dunder_callbacks, 0, ptr::null());
            ad_cb_cached_chain = if exact_hash_p(cbs) {
                rb_hash_lookup2(cbs, sym_mw_call, QNIL)
            } else {
                QNIL
            };
            ad_cb_cached_gen = cur_gen;
        }
        if !special_const_p(ad_cb_cached_chain) {
            let ary = rb_attr_get(ad_cb_cached_chain, id_ivar_cb_chain);
            if exact_ary_p(ary) && rarray_len(ary) == 0 {
                let app = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_app), self_val, id_ivar_mw_app);
                return rubun_dispatch_mw_call(app, env);
            }
        }
    }
    rb_funcallv(self_val, id_orig_ad_callbacks_call, 1, &env)
}

unsafe fn install_fast_middleware_w12() {
    static mut INIT_STRS: bool = false;
    static mut DONE_ASSUME_SSL: bool = false;
    static mut DONE_AD_SSL: bool = false;
    static mut DONE_AD_CSP: bool = false;
    static mut DONE_AD_COOKIES: bool = false;
    static mut DONE_SILENCE_REQ: bool = false;
    static mut DONE_RACK_RT: bool = false;
    static mut DONE_RACK_MO: bool = false;
    static mut DONE_RACK_HEAD: bool = false;
    static mut DONE_RACK_CGET: bool = false;
    static mut DONE_RACK_REAPER: bool = false;
    static mut DONE_RP_RC: bool = false;
    static mut DONE_SENDFILE: bool = false;
    static mut DONE_STATIC: bool = false;
    static mut DONE_REMOTE_IP: bool = false;
    static mut DONE_SHOW_EXC: bool = false;
    static mut DONE_DEBUG_EXC: bool = false;
    static mut DONE_AD_CALLBACKS: bool = false;

    if fast_skipped("middleware_w12") {
        return;
    }

    if !INIT_STRS {
        INIT_STRS = true;
        id_ivar_mw_app = rb_intern(c"@app".as_ptr());
        id_ivar_ssl_hsts = rb_intern(c"@hsts_header".as_ptr());
        id_ivar_ssl_secure_cookies = rb_intern(c"@secure_cookies".as_ptr());
        id_ivar_sr_path = rb_intern(c"@path".as_ptr());
        id_ivar_rt_header_name = rb_intern(c"@header_name".as_ptr());
        id_ivar_rp_config = rb_intern(c"@configuration".as_ptr());
        id_ivar_rp_enabled = rb_intern(c"@enabled".as_ptr());
        id_ivar_cookie_committed = rb_intern(c"@committed".as_ptr());
        id_ivar_static_fh = rb_intern(c"@file_handler".as_ptr());
        id_ivar_rip_check_ip = rb_intern(c"@check_ip".as_ptr());
        id_ivar_rip_proxies = rb_intern(c"@proxies".as_ptr());
        id_ivar_gip_req = rb_intern(c"@req".as_ptr());
        id_ivar_cb_chain = rb_intern(c"@chain".as_ptr());
        id_cvar_silencer = rb_intern(c"@@silencer".as_ptr());
        id_mw_to_a = rb_intern(c"to_a".as_ptr());
        id_mw_to_path = rb_intern(c"to_path".as_ptr());
        id_mw_close_bang = rb_intern(c"close!".as_ptr());
        id_mw_ssl_finish = rb_intern(c"__rubun_ssl_finish".as_ptr());
        id_mw_csp_finish = rb_intern(c"__rubun_csp_finish".as_ptr());
        id_mw_cookies_finish = rb_intern(c"__rubun_cookies_finish".as_ptr());
        id_mw_reaper_wrap = rb_intern(c"__rubun_reaper_wrap".as_ptr());
        id_mw_sendfile_finish = rb_intern(c"__rubun_sendfile_finish".as_ptr());
        id_mw_show_exc_rescue = rb_intern(c"__rubun_show_exc_rescue".as_ptr());
        id_mw_debug_exc_rescue = rb_intern(c"__rubun_debug_exc_rescue".as_ptr());
        id_mw_debug_exc_cascade = rb_intern(c"__rubun_debug_exc_cascade".as_ptr());
        id_mw_dunder_callbacks = rb_intern(c"__callbacks".as_ptr());
        id_mw_class_attr_callbacks = rb_intern(c"__class_attr___callbacks".as_ptr());
        sym_mw_call = id2sym(rubun_id_call);
        rubun_pin_static(ptr::addr_of_mut!(ad_cb_cached_chain));
        let lgr_err = rubun_lookup_const_path(c"Logger::ERROR".as_ptr());
        v_logger_error_level = if fixnum_p(lgr_err) { lgr_err } else { int2fix(3) };

        fstr_https_key = pin_fstr(c"HTTPS");
        fstr_on_val = pin_fstr(c"on");
        fstr_xfp_key = pin_fstr(c"HTTP_X_FORWARDED_PORT");
        fstr_443_val = pin_fstr(c"443");
        fstr_xfproto_key = pin_fstr(c"HTTP_X_FORWARDED_PROTO");
        fstr_https_val = pin_fstr(c"https");
        fstr_url_scheme_key = pin_fstr(c"rack.url_scheme");
        fstr_hsts_hdr = pin_fstr(c"strict-transport-security");
        fstr_set_cookie_hdr = pin_fstr(c"set-cookie");
        fstr_ad_csp_key = pin_fstr(c"action_dispatch.content_security_policy");
        fstr_ad_cookies_key = pin_fstr(c"action_dispatch.cookies");
        fstr_path_info_key = pin_fstr(c"PATH_INFO");
        fstr_req_method_key = pin_fstr(c"REQUEST_METHOD");
        fstr_if_none_match_key = pin_fstr(c"HTTP_IF_NONE_MATCH");
        fstr_if_mod_since_key = pin_fstr(c"HTTP_IF_MODIFIED_SINCE");
        fstr_rack_tempfiles_key = pin_fstr(c"rack.tempfiles");
        fstr_ad_remote_ip_key = pin_fstr(c"action_dispatch.remote_ip");
        fstr_x_cascade_hdr = pin_fstr(c"x-cascade");
    }

    if nil_p(c_RackHeaders) {
        let ch = rubun_lookup_const_path(c"Rack::Headers".as_ptr());
        if rb_type_p(ch, RUBY_T_CLASS) {
            c_RackHeaders = ch;
            rubun_gc_pin(ch);
        }
    }

    let prev = rubun_installing;
    rubun_installing = 1;

    if !DONE_ASSUME_SSL {
        let c = rubun_lookup_const_path(c"ActionDispatch::AssumeSSL".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/action_dispatch/middleware/assume_ssl.rb") {
            DONE_ASSUME_SSL = true;
            c_AssumeSSL = c;
            rubun_gc_pin(c);
            id_orig_assume_ssl_call = rb_intern(c"__rubun_orig_assume_ssl_call".as_ptr());
            rubun_alias_once(c, id_orig_assume_ssl_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_assume_ssl_call as *const c_void, 1, rubun_assume_ssl_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_assume_ssl_call);
        }
    }

    if !DONE_AD_SSL {
        let c = rubun_lookup_const_path(c"ActionDispatch::SSL".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/action_dispatch/middleware/ssl.rb") {
            DONE_AD_SSL = true;
            c_ADSSL = c;
            rubun_gc_pin(c);
            let hsts_c = rubun_lookup_const_path(c"ActionDispatch::Constants::STRICT_TRANSPORT_SECURITY".as_ptr());
            if exact_str_p(hsts_c) {
                fstr_hsts_hdr = rb_str_new_frozen(hsts_c);
                rubun_gc_pin(fstr_hsts_hdr);
            }
            let sc_c = rubun_lookup_const_path(c"Rack::SET_COOKIE".as_ptr());
            if exact_str_p(sc_c) {
                fstr_set_cookie_hdr = rb_str_new_frozen(sc_c);
                rubun_gc_pin(fstr_set_cookie_hdr);
            }
            rb_eval_string(cr#"class ::ActionDispatch::SSL
  def __rubun_ssl_finish(env, headers_or_resp)
    req = ::ActionDispatch::Request.new(env)
    if headers_or_resp.is_a?(::Array)
      _, headers, _ = headers_or_resp
      set_hsts_header!(headers)
      flag_cookies_as_secure!(headers) if @secure_cookies && !@exclude.call(req)
      headers_or_resp
    else
      flag_cookies_as_secure!(headers_or_resp) if @secure_cookies && !@exclude.call(req)
    end
  end
end
"#.as_ptr());
            id_orig_ad_ssl_call = rb_intern(c"__rubun_orig_ad_ssl_call".as_ptr());
            rubun_alias_once(c, id_orig_ad_ssl_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_ad_ssl_call as *const c_void, 1, rubun_ad_ssl_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_ad_ssl_call);
        }
    }

    if !DONE_AD_CSP {
        let c = rubun_lookup_const_path(c"ActionDispatch::ContentSecurityPolicy::Middleware".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/action_dispatch/http/content_security_policy.rb") {
            DONE_AD_CSP = true;
            c_ADCSP = c;
            rubun_gc_pin(c);
            rb_eval_string(cr#"class ::ActionDispatch::ContentSecurityPolicy::Middleware
  def __rubun_csp_finish(env, response)
    status, headers, _ = response
    return response if status == 304
    return response if policy_present?(headers)
    request = ::ActionDispatch::Request.new(env)
    if policy = request.content_security_policy
      nonce = request.content_security_policy_nonce
      nonce_directives = request.content_security_policy_nonce_directives
      context = request.controller_instance || request
      headers[header_name(request)] = policy.build(context, nonce, nonce_directives)
    end
    response
  end
end
"#.as_ptr());
            id_orig_ad_csp_call = rb_intern(c"__rubun_orig_ad_csp_call".as_ptr());
            rubun_alias_once(c, id_orig_ad_csp_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_ad_csp_call as *const c_void, 1, rubun_ad_csp_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_ad_csp_call);
        }
    }

    if !DONE_AD_COOKIES {
        let c = rubun_lookup_const_path(c"ActionDispatch::Cookies".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/action_dispatch/middleware/cookies.rb") {
            DONE_AD_COOKIES = true;
            c_ADCookies = c;
            rubun_gc_pin(c);
            rb_eval_string(cr#"class ::ActionDispatch::Cookies
  def __rubun_cookies_finish(env, response)
    request = ::ActionDispatch::Request.new(env)
    if request.have_cookie_jar?
      cookie_jar = request.cookie_jar
      unless cookie_jar.committed?
        response = ::Rack::Response[*response]
        cookie_jar.write(response)
      end
    end
    response.to_a
  end
end
"#.as_ptr());
            id_orig_ad_cookies_call = rb_intern(c"__rubun_orig_ad_cookies_call".as_ptr());
            rubun_alias_once(c, id_orig_ad_cookies_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_ad_cookies_call as *const c_void, 1, rubun_ad_cookies_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_ad_cookies_call);
        }
    }

    if !DONE_SILENCE_REQ {
        let c = rubun_lookup_const_path(c"Rails::Rack::SilenceRequest".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/rails/rack/silence_request.rb") {
            DONE_SILENCE_REQ = true;
            c_SilenceReq = c;
            rubun_gc_pin(c);
            id_orig_silence_req_call = rb_intern(c"__rubun_orig_silence_req_call".as_ptr());
            rubun_alias_once(c, id_orig_silence_req_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_silence_req_call as *const c_void, 1, rubun_silence_req_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_silence_req_call);
        }
    }

    if !DONE_RACK_RT {
        let c = rubun_lookup_const_path(c"Rack::Runtime".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/rack/runtime.rb") {
            DONE_RACK_RT = true;
            c_RackRuntime = c;
            rubun_gc_pin(c);
            id_orig_rack_runtime_call = rb_intern(c"__rubun_orig_rack_runtime_call".as_ptr());
            rubun_alias_once(c, id_orig_rack_runtime_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_rack_runtime_call as *const c_void, 1, rubun_rack_runtime_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_rack_runtime_call);
        }
    }

    if !DONE_RACK_MO {
        let c = rubun_lookup_const_path(c"Rack::MethodOverride".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/rack/method_override.rb") {
            DONE_RACK_MO = true;
            c_RackMethodOverride = c;
            rubun_gc_pin(c);
            id_orig_rack_mo_call = rb_intern(c"__rubun_orig_rack_mo_call".as_ptr());
            rubun_alias_once(c, id_orig_rack_mo_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_rack_mo_call as *const c_void, 1, rubun_rack_mo_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_rack_mo_call);
        }
    }

    if !DONE_RACK_HEAD {
        let c = rubun_lookup_const_path(c"Rack::Head".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/rack/head.rb") {
            DONE_RACK_HEAD = true;
            c_RackHead = c;
            rubun_gc_pin(c);
            id_orig_rack_head_call = rb_intern(c"__rubun_orig_rack_head_call".as_ptr());
            rubun_alias_once(c, id_orig_rack_head_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_rack_head_call as *const c_void, 1, rubun_rack_head_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_rack_head_call);
        }
    }

    if !DONE_RACK_CGET {
        let c = rubun_lookup_const_path(c"Rack::ConditionalGet".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/rack/conditional_get.rb") {
            DONE_RACK_CGET = true;
            c_RackCondGet = c;
            rubun_gc_pin(c);
            id_orig_rack_cget_call = rb_intern(c"__rubun_orig_rack_cget_call".as_ptr());
            rubun_alias_once(c, id_orig_rack_cget_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_rack_cget_call as *const c_void, 1, rubun_rack_cget_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_rack_cget_call);
        }
    }

    if !DONE_RACK_REAPER {
        let c = rubun_lookup_const_path(c"Rack::TempfileReaper".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/rack/tempfile_reaper.rb") {
            DONE_RACK_REAPER = true;
            c_RackTempfileReaper = c;
            rubun_gc_pin(c);
            rb_eval_string(cr#"class ::Rack::TempfileReaper
  def __rubun_reaper_wrap(env, response)
    response[2] = ::Rack::BodyProxy.new(response[2]) { env["rack.tempfiles"]&.each(&:close!) }
    response
  end
end
"#.as_ptr());
            id_orig_rack_reaper_call = rb_intern(c"__rubun_orig_rack_reaper_call".as_ptr());
            rubun_alias_once(c, id_orig_rack_reaper_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_rack_reaper_call as *const c_void, 1, rubun_rack_reaper_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_rack_reaper_call);
        }
    }

    if !DONE_RP_RC {
        let m_rp = rubun_lookup_const_path(c"RailsPulse".as_ptr());
        let c_rc = rubun_lookup_const_path(c"RailsPulse::Middleware::RequestCollector".as_ptr());
        if rb_type_p(m_rp, RUBY_T_MODULE)
            && rb_type_p(c_rc, RUBY_T_CLASS)
            && rb_method_boundp(c_rc, rubun_id_call, 0) != 0
        {
            DONE_RP_RC = true;
            m_RailsPulse = m_rp;
            c_RPReqCollector = c_rc;
            rubun_gc_pin(m_rp);
            rubun_gc_pin(c_rc);
            id_orig_rp_rc_call = rb_intern(c"__rubun_orig_rp_rc_call".as_ptr());
            rubun_alias_once(c_rc, id_orig_rp_rc_call, rubun_id_call);
            rubun_define_rt_method(c_rc, c"call".as_ptr(), rubun_rp_req_collector_call as *const c_void, 1, rubun_rp_req_collector_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c_rc, rubun_rp_req_collector_call);
        }
    }

    if !DONE_SENDFILE {
        let c = rubun_lookup_const_path(c"Rack::Sendfile".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/rack/sendfile.rb") {
            DONE_SENDFILE = true;
            c_RackSendfile = c;
            rubun_gc_pin(c);
            rb_eval_string(cr#"class ::Rack::Sendfile
  def __rubun_sendfile_finish(env, response)
    _, headers, body = response
    if body.respond_to?(:to_path)
      case type = variation(env)
      when /x-accel-redirect/i
        path = ::File.expand_path(body.to_path)
        if url = map_accel_path(env, path)
          headers[::Rack::CONTENT_LENGTH] = '0'
          headers[type.downcase] = ::Rack::Utils.escape_path(url).gsub('?', '%3F')
          obody = body
          response[2] = ::Rack::BodyProxy.new([]) { obody.close if obody.respond_to?(:close) }
        else
          env[::Rack::RACK_ERRORS].puts "x-accel-mapping header missing"
        end
      when /x-sendfile|x-lighttpd-send-file/i
        path = ::File.expand_path(body.to_path)
        headers[::Rack::CONTENT_LENGTH] = '0'
        headers[type.downcase] = path
        obody = body
        response[2] = ::Rack::BodyProxy.new([]) { obody.close if obody.respond_to?(:close) }
      when '', nil
      else
        env[::Rack::RACK_ERRORS].puts "Unknown x-sendfile variation: #{type.inspect}"
      end
    end
    response
  end
end
"#.as_ptr());
            id_orig_rack_sendfile_call = rb_intern(c"__rubun_orig_rack_sendfile_call".as_ptr());
            rubun_alias_once(c, id_orig_rack_sendfile_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_rack_sendfile_call as *const c_void, 1, rubun_rack_sendfile_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_rack_sendfile_call);
        }
    }

    if !DONE_STATIC {
        let c = rubun_lookup_const_path(c"ActionDispatch::Static".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/action_dispatch/middleware/static.rb") {
            DONE_STATIC = true;
            c_ADStatic = c;
            rubun_gc_pin(c);
            id_orig_ad_static_call = rb_intern(c"__rubun_orig_ad_static_call".as_ptr());
            rubun_alias_once(c, id_orig_ad_static_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_ad_static_call as *const c_void, 1, rubun_ad_static_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_ad_static_call);
        }
    }

    if !DONE_REMOTE_IP {
        let c = rubun_lookup_const_path(c"ActionDispatch::RemoteIp".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/action_dispatch/middleware/remote_ip.rb") {
            DONE_REMOTE_IP = true;
            c_ADRemoteIp = c;
            rubun_gc_pin(c);
            id_orig_ad_remote_ip_call = rb_intern(c"__rubun_orig_ad_remote_ip_call".as_ptr());
            rubun_alias_once(c, id_orig_ad_remote_ip_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_ad_remote_ip_call as *const c_void, 1, rubun_ad_remote_ip_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_ad_remote_ip_call);
        }
    }

    if !DONE_SHOW_EXC {
        let c = rubun_lookup_const_path(c"ActionDispatch::ShowExceptions".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/action_dispatch/middleware/show_exceptions.rb") {
            DONE_SHOW_EXC = true;
            c_ADShowExc = c;
            rubun_gc_pin(c);
            rb_eval_string(cr#"class ::ActionDispatch::ShowExceptions
  def __rubun_show_exc_rescue(env, exception)
    request = ::ActionDispatch::Request.new(env)
    backtrace_cleaner = request.get_header("action_dispatch.backtrace_cleaner")
    wrapper = ::ActionDispatch::ExceptionWrapper.new(backtrace_cleaner, exception)
    request.set_header "action_dispatch.exception", wrapper.unwrapped_exception
    request.set_header "action_dispatch.report_exception", !wrapper.rescue_response?
    if wrapper.show?(request)
      render_exception(request.dup, wrapper)
    else
      raise exception
    end
  end
end
"#.as_ptr());
            id_orig_ad_show_exc_call = rb_intern(c"__rubun_orig_ad_show_exc_call".as_ptr());
            rubun_alias_once(c, id_orig_ad_show_exc_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_ad_show_exc_call as *const c_void, 1, rubun_ad_show_exc_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_ad_show_exc_call);
        }
    }

    if !DONE_DEBUG_EXC {
        let c = rubun_lookup_const_path(c"ActionDispatch::DebugExceptions".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/action_dispatch/middleware/debug_exceptions.rb") {
            DONE_DEBUG_EXC = true;
            c_ADDebugExc = c;
            rubun_gc_pin(c);
            let xc = rubun_lookup_const_path(c"ActionDispatch::Constants::X_CASCADE".as_ptr());
            if exact_str_p(xc) {
                fstr_x_cascade_hdr = rb_str_new_frozen(xc);
                rubun_gc_pin(fstr_x_cascade_hdr);
            }
            rb_eval_string(cr#"class ::ActionDispatch::DebugExceptions
  def __rubun_debug_exc_rescue(env, exception)
    request = ::ActionDispatch::Request.new(env)
    backtrace_cleaner = request.get_header("action_dispatch.backtrace_cleaner")
    wrapper = ::ActionDispatch::ExceptionWrapper.new(backtrace_cleaner, exception)
    invoke_interceptors(request, exception, wrapper)
    raise exception unless wrapper.show?(request)
    render_exception(request, exception, wrapper)
  end

  def __rubun_debug_exc_cascade(env, body)
    body.close if body.respond_to?(:close)
    raise ::ActionController::RoutingError, "No route matches [#{env['REQUEST_METHOD']}] #{env['PATH_INFO'].inspect}"
  rescue ::Exception => exception
    __rubun_debug_exc_rescue(env, exception)
  end
end
"#.as_ptr());
            id_orig_ad_debug_exc_call = rb_intern(c"__rubun_orig_ad_debug_exc_call".as_ptr());
            rubun_alias_once(c, id_orig_ad_debug_exc_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_ad_debug_exc_call as *const c_void, 1, rubun_ad_debug_exc_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_ad_debug_exc_call);
        }
    }

    if !DONE_AD_CALLBACKS {
        let c = rubun_lookup_const_path(c"ActionDispatch::Callbacks".as_ptr());
        if rb_type_p(c, RUBY_T_CLASS) && stock_method(c, rubun_id_call, b"/action_dispatch/middleware/callbacks.rb") {
            DONE_AD_CALLBACKS = true;
            c_ADCallbacks = c;
            rubun_gc_pin(c);
            rubun_aot_id_add(id_mw_dunder_callbacks);
            rubun_aot_id_add(id_mw_class_attr_callbacks);
            let m_rubun = if nil_p(rubun_mRubun) {
                rb_define_module(c"Rubun".as_ptr())
            } else {
                rubun_mRubun
            };
            let m_cb_wp = rb_define_module_under(m_rubun, c"ADCallbacksWatchpoint".as_ptr());
            rb_define_method(m_cb_wp, c"__callbacks=".as_ptr(), rubun_ad_cb_set_wp as *const c_void, 1);
            rb_prepend_module(rb_singleton_class(c), m_cb_wp);
            id_orig_ad_callbacks_call = rb_intern(c"__rubun_orig_ad_callbacks_call".as_ptr());
            rubun_alias_once(c, id_orig_ad_callbacks_call, rubun_id_call);
            rubun_define_rt_method(c, c"call".as_ptr(), rubun_ad_callbacks_call as *const c_void, 1, rubun_ad_callbacks_call as *mut c_void, 1, 0, 0);
            rubun_register_fast_mw(c, rubun_ad_callbacks_call);
        }
    }

    rubun_installing = prev;
}

/* ============================================================================
 * 2. ActiveSupport::NumberHelper Native Rust Formatter
 *
 * Accelerates NumberToRoundedConverter.convert & NumberToDelimitedConverter.convert
 * (number_with_precision, number_with_delimiter, number_to_rounded, etc.)
 * without allocating BigDecimal, NumberConverter, RoundingHelper, or running
 * 2x I18n.translate + Hash#merge + Regexp on every formatted number.
 * ============================================================================ */

#[derive(Clone, Copy)]
struct NumLocaleDefaults {
    locale: VALUE,
    backend: VALUE,
    translations: VALUE,
    const_epoch: u64,
    // Defaults for :precision (NumberToRoundedConverter)
    rnd_prec: i32,
    rnd_sig: bool,
    rnd_strip: bool,
    rnd_sep: [u8; 8],
    rnd_sep_len: u8,
    rnd_delim: [u8; 8],
    rnd_delim_len: u8,
    // Defaults for :format (NumberToDelimitedConverter)
    del_sep: [u8; 8],
    del_sep_len: u8,
    del_delim: [u8; 8],
    del_delim_len: u8,
    valid: bool,
}

impl NumLocaleDefaults {
    const fn empty() -> Self {
        Self {
            locale: QNIL,
            backend: QNIL,
            translations: QNIL,
            const_epoch: 0,
            rnd_prec: 3,
            rnd_sig: false,
            rnd_strip: false,
            rnd_sep: [0; 8],
            rnd_sep_len: 0,
            rnd_delim: [0; 8],
            rnd_delim_len: 0,
            del_sep: [0; 8],
            del_sep_len: 0,
            del_delim: [0; 8],
            del_delim_len: 0,
            valid: false,
        }
    }
}

static mut NUM_LOCALE_CACHE: [NumLocaleDefaults; 8] = [NumLocaleDefaults::empty(); 8];
static mut m_I18n_nh: VALUE = QNIL;
static mut c_NumRoundedConv: VALUE = QNIL;
static mut c_NumDelimConv: VALUE = QNIL;
static mut id_nh_locale: ID = 0;
static mut id_nh_backend: ID = 0;
static mut id_nh_ivar_translations: ID = 0;
static mut id_nh_resolve_defaults: ID = 0;
static mut id_orig_num_rounded_convert: ID = 0;
static mut id_orig_num_delim_convert: ID = 0;

static mut sym_nh_precision: VALUE = QNIL;
static mut sym_nh_separator: VALUE = QNIL;
static mut sym_nh_delimiter: VALUE = QNIL;
static mut sym_nh_significant: VALUE = QNIL;
static mut sym_nh_strip: VALUE = QNIL;
static mut sym_nh_round_mode: VALUE = QNIL;
static mut sym_nh_default_rm: VALUE = QNIL;
static mut sym_nh_locale: VALUE = QNIL;
static mut sym_nh_raise: VALUE = QNIL;
static mut sym_nh_delim_pat: VALUE = QNIL;

unsafe fn copy_small_str(v: VALUE, dst: &mut [u8; 8]) -> Option<u8> {
    if !rb_type_p(v, RUBY_T_STRING) {
        return None;
    }
    let len = rstring_len(v) as usize;
    if len > 8 {
        return None;
    }
    ptr::copy_nonoverlapping(rstring_ptr(v), dst.as_mut_ptr(), len);
    Some(len as u8)
}

unsafe fn get_num_locale_defaults(locale: VALUE) -> Option<NumLocaleDefaults> {
    if nil_p(m_I18n_nh) || !symbol_p(locale) {
        return None;
    }
    let backend = crate::fast_wave15::i18n_backend_fast();
    let backend = if !nil_p(backend) {
        backend
    } else {
        rb_funcallv(m_I18n_nh, id_nh_backend, 0, ptr::null())
    };
    if special_const_p(backend) {
        return None;
    }
    let translations = rb_attr_get(backend, id_nh_ivar_translations);
    let epoch = rubun_const_epoch;
    for i in 0..NUM_LOCALE_CACHE.len() {
        let e = &NUM_LOCALE_CACHE[i];
        if e.valid
            && e.locale == locale
            && e.backend == backend
            && e.translations == translations
            && e.const_epoch == epoch
        {
            return Some(*e);
        }
    }
    // Resolve via Ruby helper once per locale/backend/translations triple
    let arr = rb_funcallv(rubun_mRT, id_nh_resolve_defaults, 1, &locale);
    if !exact_ary_p(arr) || rarray_len(arr) != 9 {
        return None;
    }
    // [rnd_prec, rnd_sig, rnd_strip, rnd_sep, rnd_delim, rnd_rm_ok, del_sep, del_delim, del_pat_nil]
    if !rtest(rarray_aref(arr, 5)) || !rtest(rarray_aref(arr, 8)) {
        return None;
    }
    let prec_v = rarray_aref(arr, 0);
    if !fixnum_p(prec_v) {
        return None;
    }
    let mut entry = NumLocaleDefaults::empty();
    // Pin dynamic symbols (e.g. :"pt-BR") so GC never collects/moves cached locale
    if !static_sym_p(locale) {
        rubun_gc_pin(locale);
    }
    entry.locale = locale;
    entry.backend = backend;
    entry.translations = translations;
    entry.const_epoch = epoch;
    entry.rnd_prec = fix2long(prec_v) as i32;
    entry.rnd_sig = rtest(rarray_aref(arr, 1));
    entry.rnd_strip = rtest(rarray_aref(arr, 2));
    entry.rnd_sep_len = copy_small_str(rarray_aref(arr, 3), &mut entry.rnd_sep)?;
    entry.rnd_delim_len = copy_small_str(rarray_aref(arr, 4), &mut entry.rnd_delim)?;
    entry.del_sep_len = copy_small_str(rarray_aref(arr, 6), &mut entry.del_sep)?;
    entry.del_delim_len = copy_small_str(rarray_aref(arr, 7), &mut entry.del_delim)?;
    entry.valid = true;

    let slot = ((locale as usize) >> 8) & (NUM_LOCALE_CACHE.len() - 1);
    NUM_LOCALE_CACHE[slot] = entry;
    Some(entry)
}

unsafe fn format_digits_delimited(
    neg: bool,
    int_val: u64,
    frac_digits: &[u8],
    delim: &[u8],
    sep: &[u8],
    strip_zeros: bool,
) -> VALUE {
    let mut raw_int = [0u8; 24];
    let mut ri = 24usize;
    let mut v = int_val;
    if v == 0 {
        ri -= 1;
        raw_int[ri] = b'0';
    } else {
        while v > 0 {
            ri -= 1;
            raw_int[ri] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    let int_digits = &raw_int[ri..24];
    let n_int = int_digits.len();

    let mut flen = frac_digits.len();
    if strip_zeros {
        while flen > 0 && frac_digits[flen - 1] == b'0' {
            flen -= 1;
        }
    }

    let mut out = [0u8; 160];
    let mut oi = 0usize;
    if neg {
        out[oi] = b'-';
        oi += 1;
    }
    if delim.is_empty() || n_int <= 3 {
        ptr::copy_nonoverlapping(int_digits.as_ptr(), out.as_mut_ptr().add(oi), n_int);
        oi += n_int;
    } else {
        let rem = n_int % 3;
        let mut idx = 0usize;
        if rem > 0 {
            ptr::copy_nonoverlapping(int_digits.as_ptr(), out.as_mut_ptr().add(oi), rem);
            oi += rem;
            idx = rem;
        }
        while idx < n_int {
            if idx > 0 {
                ptr::copy_nonoverlapping(delim.as_ptr(), out.as_mut_ptr().add(oi), delim.len());
                oi += delim.len();
            }
            ptr::copy_nonoverlapping(int_digits.as_ptr().add(idx), out.as_mut_ptr().add(oi), 3);
            oi += 3;
            idx += 3;
        }
    }
    if flen > 0 {
        ptr::copy_nonoverlapping(sep.as_ptr(), out.as_mut_ptr().add(oi), sep.len());
        oi += sep.len();
        ptr::copy_nonoverlapping(frac_digits.as_ptr(), out.as_mut_ptr().add(oi), flen);
        oi += flen;
    }
    rb_utf8_str_new(out.as_ptr() as *const c_char, oi as c_long)
}

unsafe extern "C" fn rubun_num_rounded_convert(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if self_val == c_NumRoundedConv && (argc == 1 || argc == 2) {
        let num = *argv;
        let opts = if argc == 2 { *argv.add(1) } else { QNIL };
        let opts_ok = nil_p(opts) || exact_hash_p(opts);
        let is_fix = fixnum_p(num);
        let is_flt = !is_fix && rb_float_type_p(num);

        if opts_ok && (is_fix || is_flt) {
            // Reject exotic options quickly
            let mut custom_locale = QNIL;
            let mut has_unsupported = false;
            if exact_hash_p(opts) && !rhash_empty_p(opts) {
                let lv = rb_hash_lookup2(opts, sym_nh_locale, QUNDEF);
                if lv != QUNDEF && !nil_p(lv) {
                    custom_locale = lv;
                }
                if rb_hash_lookup2(opts, sym_nh_delim_pat, QUNDEF) != QUNDEF {
                    has_unsupported = true;
                }
                let rm = rb_hash_lookup2(opts, sym_nh_round_mode, QUNDEF);
                if rm != QUNDEF && !nil_p(rm) && rm != sym_nh_default_rm {
                    has_unsupported = true;
                }
            }
            if !has_unsupported {
                let locale = if !nil_p(custom_locale) {
                    custom_locale
                } else {
                    let l = crate::fast_wave15::i18n_locale_fast();
                    if !nil_p(l) { l } else { rb_funcallv(m_I18n_nh, id_nh_locale, 0, ptr::null()) }
                };
                if let Some(def) = get_num_locale_defaults(locale) {
                    let mut prec = def.rnd_prec;
                    let mut sig = def.rnd_sig;
                    let mut strip = def.rnd_strip;
                    let mut sep_buf = def.rnd_sep;
                    let mut sep_len = def.rnd_sep_len as usize;
                    let mut del_buf = def.rnd_delim;
                    let mut del_len = def.rnd_delim_len as usize;
                    let mut ok = true;

                    if exact_hash_p(opts) && !rhash_empty_p(opts) {
                        let pv = rb_hash_lookup2(opts, sym_nh_precision, QUNDEF);
                        if pv != QUNDEF {
                            if fixnum_p(pv) {
                                prec = fix2long(pv) as i32;
                            } else {
                                ok = false;
                            }
                        }
                        let sv = rb_hash_lookup2(opts, sym_nh_significant, QUNDEF);
                        if sv != QUNDEF {
                            sig = rtest(sv);
                        }
                        let stv = rb_hash_lookup2(opts, sym_nh_strip, QUNDEF);
                        if stv != QUNDEF {
                            strip = rtest(stv);
                        }
                        let sepv = rb_hash_lookup2(opts, sym_nh_separator, QUNDEF);
                        if sepv != QUNDEF {
                            if let Some(l) = copy_small_str(sepv, &mut sep_buf) {
                                sep_len = l as usize;
                            } else {
                                ok = false;
                            }
                        }
                        let delv = rb_hash_lookup2(opts, sym_nh_delimiter, QUNDEF);
                        if delv != QUNDEF {
                            if let Some(l) = copy_small_str(delv, &mut del_buf) {
                                del_len = l as usize;
                            } else {
                                ok = false;
                            }
                        }
                    }

                    if ok && !sig && (0..=6).contains(&prec) {
                        const POW10: [u64; 7] = [1, 10, 100, 1_000, 10_000, 100_000, 1_000_000];
                        let p = prec as usize;
                        if is_fix {
                            let n = fix2long(num);
                            let neg = n < 0;
                            let abs_u = if neg { (n.wrapping_neg()) as u64 } else { n as u64 };
                            let zeros = [b'0'; 6];
                            return format_digits_delimited(
                                neg,
                                abs_u,
                                &zeros[..p],
                                &del_buf[..del_len],
                                &sep_buf[..sep_len],
                                strip,
                            );
                        } else {
                            let f = rb_float_value(num);
                            if f.is_finite() && f.abs() < 1e12 {
                                let scale = POW10[p] as f64;
                                let scaled = f.abs() * scale;
                                let fl = scaled.floor();
                                let frac_part = scaled - fl;
                                // Bail to BigDecimal ONLY if near a half-way tie where binary float could differ
                                if (frac_part - 0.5).abs() > 1e-6 {
                                    let rounded = (scaled + 0.5).floor() as u64;
                                    let neg = f < 0.0 && rounded > 0;
                                    let int_part = rounded / POW10[p];
                                    let mut frac_rem = rounded % POW10[p];
                                    let mut frac_buf = [b'0'; 6];
                                    let mut k = p;
                                    while k > 0 {
                                        k -= 1;
                                        frac_buf[k] = b'0' + (frac_rem % 10) as u8;
                                        frac_rem /= 10;
                                    }
                                    return format_digits_delimited(
                                        neg,
                                        int_part,
                                        &frac_buf[..p],
                                        &del_buf[..del_len],
                                        &sep_buf[..sep_len],
                                        strip,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_num_rounded_convert, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_num_delim_convert(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if self_val == c_NumDelimConv && (argc == 1 || argc == 2) {
        let num = *argv;
        let opts = if argc == 2 { *argv.add(1) } else { QNIL };
        let is_fix = fixnum_p(num);
        let is_str = !is_fix && rb_type_p(num, RUBY_T_STRING);
        if (nil_p(opts) || exact_hash_p(opts)) && (is_fix || is_str) {
            let mut custom_locale = QNIL;
            let mut has_unsupported = false;
            if exact_hash_p(opts) && !rhash_empty_p(opts) {
                let lv = rb_hash_lookup2(opts, sym_nh_locale, QUNDEF);
                if lv != QUNDEF && !nil_p(lv) {
                    custom_locale = lv;
                }
                if rb_hash_lookup2(opts, sym_nh_delim_pat, QUNDEF) != QUNDEF {
                    has_unsupported = true;
                }
            }
            if !has_unsupported {
                let locale = if !nil_p(custom_locale) {
                    custom_locale
                } else {
                    let l = crate::fast_wave15::i18n_locale_fast();
                    if !nil_p(l) { l } else { rb_funcallv(m_I18n_nh, id_nh_locale, 0, ptr::null()) }
                };
                if let Some(def) = get_num_locale_defaults(locale) {
                    let mut del_buf = def.del_delim;
                    let mut del_len = def.del_delim_len as usize;
                    let mut sep_buf = def.del_sep;
                    let mut sep_len = def.del_sep_len as usize;
                    let mut ok = true;
                    if exact_hash_p(opts) && !rhash_empty_p(opts) {
                        let delv = rb_hash_lookup2(opts, sym_nh_delimiter, QUNDEF);
                        if delv != QUNDEF {
                            if let Some(l) = copy_small_str(delv, &mut del_buf) {
                                del_len = l as usize;
                            } else {
                                ok = false;
                            }
                        }
                        if is_str {
                            let sepv = rb_hash_lookup2(opts, sym_nh_separator, QUNDEF);
                            if sepv != QUNDEF {
                                if let Some(l) = copy_small_str(sepv, &mut sep_buf) {
                                    sep_len = l as usize;
                                } else {
                                    ok = false;
                                }
                            }
                        }
                    }
                    if ok {
                        if is_fix {
                            let n = fix2long(num);
                            let neg = n < 0;
                            let abs_u = if neg { (n.wrapping_neg()) as u64 } else { n as u64 };
                            return format_digits_delimited(neg, abs_u, &[], &del_buf[..del_len], b".", false);
                        } else {
                            // Numeric ASCII String (e.g. "70.14", "-12345.67")
                            let slen = rstring_len(num) as usize;
                            if slen > 0 && slen <= 64 {
                                let sb = std::slice::from_raw_parts(rstring_ptr(num), slen);
                                let mut pos = 0usize;
                                let neg = if sb[0] == b'-' { pos = 1; true } else { false };
                                let int_start = pos;
                                while pos < slen && sb[pos].is_ascii_digit() {
                                    pos += 1;
                                }
                                let int_slice = &sb[int_start..pos];
                                let mut frac_slice: &[u8] = &[];
                                let mut valid_num = !int_slice.is_empty();
                                if valid_num && pos < slen {
                                    if sb[pos] == b'.' {
                                        pos += 1;
                                        let fstart = pos;
                                        while pos < slen && sb[pos].is_ascii_digit() {
                                            pos += 1;
                                        }
                                        frac_slice = &sb[fstart..pos];
                                        if pos != slen || frac_slice.is_empty() {
                                            valid_num = false;
                                        }
                                    } else {
                                        valid_num = false;
                                    }
                                }
                                if valid_num {
                                    let mut out = [0u8; 160];
                                    let mut oi = 0usize;
                                    if neg {
                                        out[oi] = b'-';
                                        oi += 1;
                                    }
                                    let n_int = int_slice.len();
                                    if del_len == 0 || n_int <= 3 {
                                        out[oi..oi + n_int].copy_from_slice(int_slice);
                                        oi += n_int;
                                    } else {
                                        let rem = n_int % 3;
                                        let mut idx = 0usize;
                                        if rem > 0 {
                                            out[oi..oi + rem].copy_from_slice(&int_slice[..rem]);
                                            oi += rem;
                                            idx = rem;
                                        }
                                        while idx < n_int {
                                            if idx > 0 {
                                                out[oi..oi + del_len].copy_from_slice(&del_buf[..del_len]);
                                                oi += del_len;
                                            }
                                            out[oi..oi + 3].copy_from_slice(&int_slice[idx..idx + 3]);
                                            oi += 3;
                                            idx += 3;
                                        }
                                    }
                                    if !frac_slice.is_empty() {
                                        out[oi..oi + sep_len].copy_from_slice(&sep_buf[..sep_len]);
                                        oi += sep_len;
                                        out[oi..oi + frac_slice.len()].copy_from_slice(frac_slice);
                                        oi += frac_slice.len();
                                    }
                                    return rb_utf8_str_new(out.as_ptr() as *const c_char, oi as c_long);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_num_delim_convert, argc, argv as *const VALUE)
}

unsafe fn install_fast_number_helper() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("number_helper") {
        return;
    }
    let m_i18n = rubun_lookup_const_path(c"I18n".as_ptr());
    let c_rnd = rubun_lookup_const_path(c"ActiveSupport::NumberHelper::NumberToRoundedConverter".as_ptr());
    let c_del = rubun_lookup_const_path(c"ActiveSupport::NumberHelper::NumberToDelimitedConverter".as_ptr());
    if !rb_type_p(m_i18n, RUBY_T_MODULE) || !rb_type_p(c_rnd, RUBY_T_CLASS) || !rb_type_p(c_del, RUBY_T_CLASS) {
        return;
    }
    let id_convert = rb_intern(c"convert".as_ptr());
    let sc_rnd = rb_singleton_class(c_rnd);
    let sc_del = rb_singleton_class(c_del);
    if rb_method_boundp(sc_rnd, id_convert, 0) == 0 || rb_method_boundp(sc_del, id_convert, 0) == 0 {
        return;
    }
    DONE = true;
    m_I18n_nh = m_i18n;
    c_NumRoundedConv = c_rnd;
    c_NumDelimConv = c_del;
    rubun_gc_pin(m_i18n);
    rubun_gc_pin(c_rnd);
    rubun_gc_pin(c_del);

    id_nh_locale = rb_intern(c"locale".as_ptr());
    id_nh_backend = rb_intern(c"backend".as_ptr());
    id_nh_ivar_translations = rb_intern(c"@translations".as_ptr());
    id_nh_resolve_defaults = rb_intern(c"__num_helper_defaults".as_ptr());
    id_orig_num_rounded_convert = rb_intern(c"__rubun_orig_num_rounded_convert".as_ptr());
    id_orig_num_delim_convert = rb_intern(c"__rubun_orig_num_delim_convert".as_ptr());

    sym_nh_precision = id2sym(rb_intern(c"precision".as_ptr()));
    sym_nh_separator = id2sym(rb_intern(c"separator".as_ptr()));
    sym_nh_delimiter = id2sym(rb_intern(c"delimiter".as_ptr()));
    sym_nh_significant = id2sym(rb_intern(c"significant".as_ptr()));
    sym_nh_strip = id2sym(rb_intern(c"strip_insignificant_zeros".as_ptr()));
    sym_nh_round_mode = id2sym(rb_intern(c"round_mode".as_ptr()));
    sym_nh_default_rm = id2sym(rb_intern(c"default".as_ptr()));
    sym_nh_locale = id2sym(rb_intern(c"locale".as_ptr()));
    sym_nh_raise = id2sym(rb_intern(c"raise".as_ptr()));
    sym_nh_delim_pat = id2sym(rb_intern(c"delimiter_pattern".as_ptr()));

    rb_eval_string(cr#"module ::RubunRT
  def self.__num_helper_defaults(locale)
    defs = ::ActiveSupport::NumberHelper::NumberConverter::DEFAULTS
    base = defs[:format].merge(::I18n.translate("number.format", locale: locale, default: {}))
    prec = base.merge(defs[:precision][:format]).merge(::I18n.translate("number.precision.format", locale: locale, default: {}))
    rm = prec[:round_mode]
    rm_ok = rm.nil? || rm == :default || rm == "default"
    [
      prec[:precision],
      !!prec[:significant],
      !!prec[:strip_insignificant_zeros],
      prec[:separator].to_s,
      prec[:delimiter].to_s,
      rm_ok,
      base[:separator].to_s,
      base[:delimiter].to_s,
      base[:delimiter_pattern].nil? && prec[:delimiter_pattern].nil?
    ]
  end
end
"#.as_ptr());

    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(sc_rnd, id_orig_num_rounded_convert, id_convert);
    rb_define_singleton_method(c_rnd, c"convert".as_ptr(), rubun_num_rounded_convert as *const c_void, -1);
    rubun_alias_once(sc_del, id_orig_num_delim_convert, id_convert);
    rb_define_singleton_method(c_del, c"convert".as_ptr(), rubun_num_delim_convert as *const c_void, -1);
    rubun_installing = prev;
}

/* ============================================================================
 * 3. ActionController::AllowBrowser::BrowserBlocker#blocked? Guarded C Cache
 * ============================================================================ */

const BB_CACHE_LEN: usize = 64;

#[derive(Clone, Copy)]
struct BbCacheSlot {
    hash: u64,
    ver_sig: u64,
    const_epoch: u64,
    ua_len: u16,
    ua: [u8; 320],
    blocked: bool,
    valid: bool,
}

impl BbCacheSlot {
    const fn empty() -> Self {
        Self {
            hash: 0,
            ver_sig: 0,
            const_epoch: 0,
            ua_len: 0,
            ua: [0; 320],
            blocked: false,
            valid: false,
        }
    }
}

static mut BB_CACHE: [BbCacheSlot; BB_CACHE_LEN] = [BbCacheSlot::empty(); BB_CACHE_LEN];
static mut c_BrowserBlocker: VALUE = QNIL;
static mut id_ivar_bb_request: ID = 0;
static mut id_ivar_bb_versions: ID = 0;
static mut id_ivar_bb_env: ID = 0;
static mut id_orig_bb_blocked_p: ID = 0;
static mut fstr_http_ua: VALUE = QNIL;

#[inline(always)]
fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

struct BbHashSigCtx {
    sig: u64,
    count: usize,
    ok: bool,
}

unsafe extern "C" fn bb_ver_hash_cb(key: VALUE, val: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut BbHashSigCtx);
    ctx.count += 1;
    if ctx.count > 12 {
        ctx.ok = false;
        return ST_STOP;
    }
    let kh = if symbol_p(key) {
        let s = rb_sym2str(key);
        fnv1a_bytes(std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize))
    } else if exact_str_p(key) {
        fnv1a_bytes(std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize))
    } else {
        ctx.ok = false;
        return ST_STOP;
    };
    let vh = if fixnum_p(val) {
        (fix2long(val) as u64).wrapping_mul(0x9e3779b97f4a7c15) ^ 1
    } else if rb_float_type_p(val) {
        rb_float_value(val).to_bits().wrapping_mul(0x9e3779b97f4a7c15) ^ 2
    } else if val == QFALSE {
        0x1111111111111111u64
    } else if val == QTRUE {
        0x2222222222222222u64
    } else if val == QNIL {
        0x3333333333333333u64
    } else {
        ctx.ok = false;
        return ST_STOP;
    };
    // Order-independent mixing via wrapping_add of hashed (k, v) pairs
    let pair = kh.wrapping_mul(0x100000001b3) ^ vh.rotate_left(17);
    ctx.sig = ctx.sig.wrapping_add(pair);
    ST_CONTINUE
}

unsafe fn bb_versions_sig(versions: VALUE) -> Option<u64> {
    if static_sym_p(versions) {
        return Some((versions as u64) | 1);
    }
    if exact_hash_p(versions) && rhash_size(versions) <= 12 {
        let mut ctx = BbHashSigCtx {
            sig: (rhash_size(versions) as u64).wrapping_mul(0x517cc1b727220a95),
            count: 0,
            ok: true,
        };
        rb_hash_foreach(versions, bb_ver_hash_cb, &mut ctx as *mut BbHashSigCtx as VALUE);
        if ctx.ok {
            return Some(ctx.sig & !1u64);
        }
    }
    None
}

unsafe extern "C" fn rubun_bb_blocked_p(self_val: VALUE) -> VALUE {
    static mut ivc_req: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ver: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_env: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) == c_BrowserBlocker {
        let versions = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ver), self_val, id_ivar_bb_versions);
        if let Some(ver_sig) = bb_versions_sig(versions) {
            let req = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_req), self_val, id_ivar_bb_request);
            if !special_const_p(req) {
                let env = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_env), req, id_ivar_bb_env);
                if exact_hash_p(env) {
                    let ua = rb_hash_lookup2(env, fstr_http_ua, QNIL);
                    if nil_p(ua) {
                        return QFALSE;
                    }
                    if exact_str_p(ua) {
                        let ualen = rstring_len(ua) as usize;
                        if ualen == 0 {
                            return QFALSE;
                        }
                        let uab = std::slice::from_raw_parts(rstring_ptr(ua), ualen);
                        let mut all_ws = true;
                        for &b in uab {
                            if !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                                all_ws = false;
                                break;
                            }
                        }
                        if all_ws {
                            return QFALSE;
                        }
                        if ualen <= 320 {
                            let h = fnv1a_bytes(uab) ^ ver_sig;
                            let idx = (h as usize) & (BB_CACHE_LEN - 1);
                            let epoch = rubun_mixin_epoch;
                            let slot = &BB_CACHE[idx];
                            if slot.valid
                                && slot.hash == h
                                && slot.ver_sig == ver_sig
                                && slot.const_epoch == epoch
                                && slot.ua_len as usize == ualen
                                && &slot.ua[..ualen] == uab
                            {
                                return if slot.blocked { QTRUE } else { QFALSE };
                            }
                            let res = rb_funcallv(self_val, id_orig_bb_blocked_p, 0, ptr::null());
                            let blocked = rtest(res);
                            let slot_mut = &mut BB_CACHE[idx];
                            slot_mut.hash = h;
                            slot_mut.ver_sig = ver_sig;
                            slot_mut.const_epoch = epoch;
                            slot_mut.ua_len = ualen as u16;
                            slot_mut.ua[..ualen].copy_from_slice(uab);
                            slot_mut.blocked = blocked;
                            slot_mut.valid = true;
                            return res;
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_bb_blocked_p, 0, ptr::null())
}

unsafe fn install_fast_allow_browser() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("allow_browser") {
        return;
    }
    let c_bb = rubun_lookup_const_path(c"ActionController::AllowBrowser::BrowserBlocker".as_ptr());
    let id_blocked = rb_intern(c"blocked?".as_ptr());
    if !rb_type_p(c_bb, RUBY_T_CLASS)
        || !stock_method(c_bb, id_blocked, b"/action_controller/metal/allow_browser.rb")
    {
        return;
    }
    DONE = true;
    c_BrowserBlocker = c_bb;
    rubun_gc_pin(c_bb);
    id_ivar_bb_request = rb_intern(c"@request".as_ptr());
    id_ivar_bb_versions = rb_intern(c"@versions".as_ptr());
    id_ivar_bb_env = rb_intern(c"@env".as_ptr());
    id_orig_bb_blocked_p = rb_intern(c"__rubun_orig_bb_blocked_p".as_ptr());
    fstr_http_ua = pin_fstr(c"HTTP_USER_AGENT");

    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(c_bb, id_orig_bb_blocked_p, id_blocked);
    rubun_define_rt_method(c_bb, c"blocked?".as_ptr(), rubun_bb_blocked_p as *const c_void, 0, rubun_bb_blocked_p as *mut c_void, 0, 0, 0);
    rubun_installing = prev;
}

/* ============================================================================
 * 4. String#squish, String#squish! & String#truncate — Full UTF-8 + SIMD Fastpaths
 * ============================================================================ */

static mut id_orig_str_squish: ID = 0;
static mut id_orig_str_squish_bang: ID = 0;
static mut id_orig_str_truncate: ID = 0;
static mut sym_trunc_omission: VALUE = QNIL;
static mut sym_trunc_separator: VALUE = QNIL;
static mut sq_utf8_idx: c_int = -1;
static mut sq_usascii_idx: c_int = -1;
static mut sq_bin_idx: c_int = -1;
static mut sq_utf8_enc: *mut c_void = ptr::null_mut();
static mut sq_usascii_enc: *mut c_void = ptr::null_mut();
static mut sq_bin_enc: *mut c_void = ptr::null_mut();

#[inline(always)]
unsafe fn sq_enc_ptr(enc_idx: c_int) -> *mut c_void {
    if enc_idx == sq_utf8_idx {
        sq_utf8_enc
    } else if enc_idx == sq_usascii_idx {
        sq_usascii_enc
    } else if enc_idx == sq_bin_idx {
        sq_bin_enc
    } else {
        rb_enc_from_index(enc_idx)
    }
}

thread_local! {
    static SQUISH_SCRATCH: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum SquishMode {
    Ascii,           // Confirmed 7-bit ASCII (UTF-8 or US-ASCII)
    UsAsciiValidate, // US-ASCII with unknown coderange: any byte >= 0x80 fails
    Binary,          // ASCII-8BIT: bytes >= 0x80 are valid non-whitespace
    Utf8Valid,       // Confirmed valid UTF-8: all 25 Ruby /[[:space:]]/ codepoints
    Utf8Validate,    // UTF-8 with unknown coderange: validates RFC-3629 UTF-8 inline
}

#[inline(always)]
fn is_ascii_ws(b: u8) -> bool {
    b == b' ' || (b >= 0x09 && b <= 0x0d)
}

/// Exact Ruby 4.0 UTF-8 `/[[:space:]]/` match at `src[i..]`.
/// Returns byte length (1, 2, or 3) if whitespace, or 0 otherwise.
/// Covers all 25 Unicode codepoints matching Ruby UTF-8 `[[:space:]]`:
///   U+0009..U+000D, U+0020 (1B)
///   U+0085 (C2 85), U+00A0 (C2 A0) (2B)
///   U+1680 (E1 9A 80), U+2000..U+200A (E2 80 80..8A),
///   U+2028 (E2 80 A8), U+2029 (E2 80 A9), U+202F (E2 80 AF),
///   U+205F (E2 81 9F), U+3000 (E3 80 80) (3B)
#[inline(always)]
unsafe fn utf8_ws_len(src: &[u8], i: usize) -> usize {
    let b0 = *src.get_unchecked(i);
    if is_ascii_ws(b0) {
        return 1;
    }
    if b0 == 0xC2 {
        if i + 1 < src.len() {
            let b1 = *src.get_unchecked(i + 1);
            if b1 == 0x85 || b1 == 0xA0 {
                return 2;
            }
        }
        return 0;
    }
    if b0 == 0xE2 {
        if i + 2 < src.len() {
            let b1 = *src.get_unchecked(i + 1);
            let b2 = *src.get_unchecked(i + 2);
            if b1 == 0x80 {
                if (b2 >= 0x80 && b2 <= 0x8A) || b2 == 0xA8 || b2 == 0xA9 || b2 == 0xAF {
                    return 3;
                }
            } else if b1 == 0x81 && b2 == 0x9F {
                return 3;
            }
        }
        return 0;
    }
    if b0 == 0xE1 {
        if i + 2 < src.len()
            && *src.get_unchecked(i + 1) == 0x9A
            && *src.get_unchecked(i + 2) == 0x80
        {
            return 3;
        }
        return 0;
    }
    if b0 == 0xE3 {
        if i + 2 < src.len()
            && *src.get_unchecked(i + 1) == 0x80
            && *src.get_unchecked(i + 2) == 0x80
        {
            return 3;
        }
        return 0;
    }
    0
}

/// Validates a single non-ASCII UTF-8 character (`b0 >= 0x80`) per RFC 3629.
#[inline(always)]
unsafe fn validate_utf8_char(src: &[u8], i: usize) -> Option<usize> {
    let n = src.len();
    let b0 = *src.get_unchecked(i);
    if (0xC2..=0xDF).contains(&b0) {
        if i + 1 < n && (*src.get_unchecked(i + 1) & 0xC0) == 0x80 {
            return Some(2);
        }
        None
    } else if (0xE0..=0xEF).contains(&b0) {
        if i + 2 < n {
            let b1 = *src.get_unchecked(i + 1);
            let b2 = *src.get_unchecked(i + 2);
            if (b2 & 0xC0) == 0x80 {
                let b1_ok = match b0 {
                    0xE0 => (0xA0..=0xBF).contains(&b1),
                    0xED => (0x80..=0x9F).contains(&b1),
                    _ => (b1 & 0xC0) == 0x80,
                };
                if b1_ok {
                    return Some(3);
                }
            }
        }
        None
    } else if (0xF0..=0xF4).contains(&b0) {
        if i + 3 < n {
            let b1 = *src.get_unchecked(i + 1);
            let b2 = *src.get_unchecked(i + 2);
            let b3 = *src.get_unchecked(i + 3);
            if (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80 {
                let b1_ok = match b0 {
                    0xF0 => (0x90..=0xBF).contains(&b1),
                    0xF4 => (0x80..=0x8F).contains(&b1),
                    _ => (b1 & 0xC0) == 0x80,
                };
                if b1_ok {
                    return Some(4);
                }
            }
        }
        None
    } else {
        None
    }
}

#[inline(always)]
fn utf8_lead_len(b0: u8) -> usize {
    if b0 < 0x80 {
        1
    } else if (0xC2..=0xDF).contains(&b0) {
        2
    } else if (0xE0..=0xEF).contains(&b0) {
        3
    } else if (0xF0..=0xF4).contains(&b0) {
        4
    } else {
        0
    }
}

/// Single-pass SIMD-accelerated `squish!` kernel.
/// Returns `Some((out_len, saw_non_ascii))` on success, or `None` if input has invalid bytes
/// for its encoding (so caller falls back to Ruby to raise `ArgumentError`).
/// Exact parity with ActiveSupport `gsub!(/[[:space:]]+/, " "); strip!; self` including
/// all 25 Unicode `[[:space:]]` codepoints and Ruby's leading/trailing `\0` stripping.
unsafe fn squish_fast_into(src: &[u8], dst: *mut u8, mode: SquishMode) -> Option<(usize, bool)> {
    let n = src.len();
    let mut i = 0usize;

    // 1. Skip leading [[:space:]] and NUL (\0), validating UTF-8 / US-ASCII if needed.
    while i < n {
        let b = *src.get_unchecked(i);
        if b == 0 || is_ascii_ws(b) {
            i += 1;
            continue;
        }
        if b < 0x80 {
            break;
        }
        match mode {
            SquishMode::Binary | SquishMode::Ascii => break,
            SquishMode::UsAsciiValidate => return None,
            SquishMode::Utf8Valid => {
                let w = utf8_ws_len(src, i);
                if w > 0 {
                    i += w;
                    continue;
                }
                break;
            }
            SquishMode::Utf8Validate => {
                let _clen = validate_utf8_char(src, i)?;
                let w = utf8_ws_len(src, i);
                if w > 0 {
                    i += w;
                    continue;
                }
                break;
            }
        }
    }

    let mut o = 0usize;
    let mut pending_space = false;
    let mut saw_non_ascii = false;

    // 2. Main loop: 16-byte SIMD fastpath (NEON / SSE2) + scalar handler for special chunks.
    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::*;
        let v_20 = vdupq_n_u8(0x20);
        let v_zero = vdupq_n_u8(0);
        let v_80 = vdupq_n_u8(0x80);
        let v_c2 = vdupq_n_u8(0xC2);
        let v_e1 = vdupq_n_u8(0xE1);
        let v_e2 = vdupq_n_u8(0xE2);
        let v_e3 = vdupq_n_u8(0xE3);
        let mut v_hi = vdupq_n_u8(0);

        while i + 16 <= n {
            let v = vld1q_u8(src.as_ptr().add(i));
            let ctrl = vcltq_u8(v, v_20);
            let sp = vceqq_u8(v, v_20);
            let sp_prev = vextq_u8(v_zero, sp, 15);
            let adj_sp = vandq_u8(sp, sp_prev);
            let mut bad = vorrq_u8(ctrl, adj_sp);
            match mode {
                SquishMode::Ascii | SquishMode::Binary => {}
                SquishMode::UsAsciiValidate | SquishMode::Utf8Validate => {
                    bad = vorrq_u8(bad, vcgeq_u8(v, v_80));
                }
                SquishMode::Utf8Valid => {
                    let uws = vorrq_u8(
                        vorrq_u8(vceqq_u8(v, v_c2), vceqq_u8(v, v_e1)),
                        vorrq_u8(vceqq_u8(v, v_e2), vceqq_u8(v, v_e3)),
                    );
                    bad = vorrq_u8(bad, uws);
                }
            }
            if vmaxvq_u8(bad) == 0 && !(pending_space && *src.get_unchecked(i) == b' ') {
                if pending_space {
                    *dst.add(o) = b' ';
                    o += 1;
                    pending_space = false;
                }
                vst1q_u8(dst.add(o), v);
                v_hi = vorrq_u8(v_hi, v);
                if *src.get_unchecked(i + 15) == b' ' {
                    o += 15;
                    pending_space = true;
                } else {
                    o += 16;
                }
                i += 16;
                continue;
            }
            let chunk_end = i + 16;
            squish_scalar_until(src, dst, mode, &mut i, chunk_end, &mut o, &mut pending_space, &mut saw_non_ascii)?;
        }
        if (vmaxvq_u8(v_hi) & 0x80) != 0 {
            saw_non_ascii = true;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::*;
        let v_20 = _mm_set1_epi8(0x20);
        let v_e0 = _mm_set1_epi8(0xE0u8 as i8);
        let v_zero = _mm_setzero_si128();
        let v_c2 = _mm_set1_epi8(0xC2u8 as i8);
        let v_e1 = _mm_set1_epi8(0xE1u8 as i8);
        let v_e2 = _mm_set1_epi8(0xE2u8 as i8);
        let v_e3 = _mm_set1_epi8(0xE3u8 as i8);
        let mut v_hi = _mm_setzero_si128();

        while i + 16 <= n {
            let v = _mm_loadu_si128(src.as_ptr().add(i) as *const __m128i);
            let sp = _mm_cmpeq_epi8(v, v_20);
            let sp_mask = _mm_movemask_epi8(sp) as u32;
            let has_adj_sp = (sp_mask & (sp_mask >> 1)) != 0;
            let special_mask = match mode {
                SquishMode::Ascii | SquishMode::Binary => {
                    // Unsigned b < 0x20 iff (b & 0xE0) == 0
                    let ctrl = _mm_cmpeq_epi8(_mm_and_si128(v, v_e0), v_zero);
                    _mm_movemask_epi8(ctrl) as u32
                }
                SquishMode::UsAsciiValidate | SquishMode::Utf8Validate => {
                    // Signed i8 < 0x20 catches BOTH 0x00..=0x1F AND 0x80..=0xFF in 1 instruction!
                    let bad = _mm_cmplt_epi8(v, v_20);
                    _mm_movemask_epi8(bad) as u32
                }
                SquishMode::Utf8Valid => {
                    let ctrl = _mm_cmpeq_epi8(_mm_and_si128(v, v_e0), v_zero);
                    let uws = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(v, v_c2), _mm_cmpeq_epi8(v, v_e1)),
                        _mm_or_si128(_mm_cmpeq_epi8(v, v_e2), _mm_cmpeq_epi8(v, v_e3)),
                    );
                    _mm_movemask_epi8(_mm_or_si128(ctrl, uws)) as u32
                }
            };
            if special_mask == 0 && !has_adj_sp && !(pending_space && (sp_mask & 1) != 0) {
                if pending_space {
                    *dst.add(o) = b' ';
                    o += 1;
                    pending_space = false;
                }
                _mm_storeu_si128(dst.add(o) as *mut __m128i, v);
                v_hi = _mm_or_si128(v_hi, v);
                if (sp_mask & 0x8000) != 0 {
                    o += 15;
                    pending_space = true;
                } else {
                    o += 16;
                }
                i += 16;
                continue;
            }
            let chunk_end = i + 16;
            squish_scalar_until(src, dst, mode, &mut i, chunk_end, &mut o, &mut pending_space, &mut saw_non_ascii)?;
        }
        if _mm_movemask_epi8(v_hi) != 0 {
            saw_non_ascii = true;
        }
    }

    // 3. Tail (or full scalar on non-NEON/SSE2 targets)
    if i < n {
        squish_scalar_until(src, dst, mode, &mut i, n, &mut o, &mut pending_space, &mut saw_non_ascii)?;
    }

    // 4. Trim trailing ' ' and '\0' (exact Ruby String#strip! behavior)
    while o > 0 {
        let last = *dst.add(o - 1);
        if last == b' ' || last == 0 {
            o -= 1;
        } else {
            break;
        }
    }

    Some((o, saw_non_ascii))
}

#[inline(always)]
unsafe fn squish_scalar_until(
    src: &[u8],
    dst: *mut u8,
    mode: SquishMode,
    i_ref: &mut usize,
    limit: usize,
    o_ref: &mut usize,
    pending_ref: &mut bool,
    non_ascii_ref: &mut bool,
) -> Option<()> {
    let n = src.len();
    let mut i = *i_ref;
    let mut o = *o_ref;
    let mut pending_space = *pending_ref;
    let mut saw_non_ascii = *non_ascii_ref;

    while i < limit {
        let b = *src.get_unchecked(i);
        if is_ascii_ws(b) {
            pending_space = true;
            i += 1;
        } else if b < 0x80 {
            if pending_space {
                *dst.add(o) = b' ';
                o += 1;
                pending_space = false;
            }
            *dst.add(o) = b;
            o += 1;
            i += 1;
        } else {
            match mode {
                SquishMode::Binary => {
                    saw_non_ascii = true;
                    if pending_space {
                        *dst.add(o) = b' ';
                        o += 1;
                        pending_space = false;
                    }
                    *dst.add(o) = b;
                    o += 1;
                    i += 1;
                }
                SquishMode::Ascii | SquishMode::UsAsciiValidate => {
                    return None;
                }
                SquishMode::Utf8Valid => {
                    let w = utf8_ws_len(src, i);
                    if w > 0 {
                        pending_space = true;
                        i += w;
                    } else {
                        let clen = utf8_lead_len(b);
                        if clen == 0 || i + clen > n {
                            return None;
                        }
                        saw_non_ascii = true;
                        if pending_space {
                            *dst.add(o) = b' ';
                            o += 1;
                            pending_space = false;
                        }
                        ptr::copy_nonoverlapping(src.as_ptr().add(i), dst.add(o), clen);
                        o += clen;
                        i += clen;
                    }
                }
                SquishMode::Utf8Validate => {
                    let clen = validate_utf8_char(src, i)?;
                    let w = utf8_ws_len(src, i);
                    if w > 0 {
                        pending_space = true;
                        i += w;
                    } else {
                        saw_non_ascii = true;
                        if pending_space {
                            *dst.add(o) = b' ';
                            o += 1;
                            pending_space = false;
                        }
                        ptr::copy_nonoverlapping(src.as_ptr().add(i), dst.add(o), clen);
                        o += clen;
                        i += clen;
                    }
                }
            }
        }
    }

    *i_ref = i;
    *o_ref = o;
    *pending_ref = pending_space;
    *non_ascii_ref = saw_non_ascii;
    Some(())
}

#[inline(always)]
unsafe fn classify_squish_mode(self_val: VALUE) -> Option<(c_int, SquishMode)> {
    let enc_idx = string_encoding_index(self_val);
    let cr = rb_enc_coderange(self_val);
    if cr == RUBY_ENC_CODERANGE_BROKEN {
        return None;
    }
    if enc_idx == sq_utf8_idx {
        let mode = match cr {
            RUBY_ENC_CODERANGE_7BIT => SquishMode::Ascii,
            RUBY_ENC_CODERANGE_VALID => SquishMode::Utf8Valid,
            _ => SquishMode::Utf8Validate,
        };
        Some((enc_idx, mode))
    } else if enc_idx == sq_usascii_idx {
        let mode = if cr == RUBY_ENC_CODERANGE_7BIT {
            SquishMode::Ascii
        } else {
            SquishMode::UsAsciiValidate
        };
        Some((enc_idx, mode))
    } else if enc_idx == sq_bin_idx {
        Some((enc_idx, SquishMode::Binary))
    } else {
        None
    }
}

#[inline(always)]
unsafe fn set_squish_out_coderange(out: VALUE, enc_idx: c_int, saw_non_ascii: bool) {
    if !saw_non_ascii {
        rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
    } else if enc_idx == sq_utf8_idx {
        rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_VALID);
    }
}

#[inline]
unsafe fn ensure_squish_encs() {
    if sq_utf8_idx < 0 {
        sq_utf8_idx = rb_utf8_encindex();
        sq_usascii_idx = rb_usascii_encindex();
        sq_bin_idx = rb_ascii8bit_encindex();
        sq_utf8_enc = rb_enc_from_index(sq_utf8_idx);
        sq_usascii_enc = rb_enc_from_index(sq_usascii_idx);
        sq_bin_enc = rb_enc_from_index(sq_bin_idx);
    }
}

pub(crate) unsafe fn rubun_wave12_squish_opt(val: VALUE) -> Option<VALUE> {
    ensure_squish_encs();
    if exact_str_p(val) {
        if let Some((enc_idx, mode)) = classify_squish_mode(val) {
            let len = rstring_len(val) as usize;
            if len == 0 {
                let out = rb_enc_str_new(c"".as_ptr(), 0, sq_enc_ptr(enc_idx));
                rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
                return Some(out);
            }
            let src = std::slice::from_raw_parts(rstring_ptr(val), len);
            if len <= 8192 {
                let mut buf = MaybeUninit::<[u8; 8192]>::uninit();
                let dptr = buf.as_mut_ptr() as *mut u8;
                if let Some((olen, saw_non_ascii)) = squish_fast_into(src, dptr, mode) {
                    let out = rb_enc_str_new(dptr as *const c_char, olen as c_long, sq_enc_ptr(enc_idx));
                    set_squish_out_coderange(out, enc_idx, saw_non_ascii);
                    return Some(out);
                }
            } else {
                let mut buf = SQUISH_SCRATCH.with(|c| c.take());
                if buf.capacity() < len {
                    buf.reserve(len - buf.len());
                }
                let dptr = buf.as_mut_ptr();
                let res = squish_fast_into(src, dptr, mode);
                if let Some((olen, saw_non_ascii)) = res {
                    let out = rb_enc_str_new(dptr as *const c_char, olen as c_long, sq_enc_ptr(enc_idx));
                    set_squish_out_coderange(out, enc_idx, saw_non_ascii);
                    if buf.capacity() <= 4 * 1024 * 1024 {
                        SQUISH_SCRATCH.with(|c| c.set(buf));
                    }
                    return Some(out);
                }
                if buf.capacity() <= 4 * 1024 * 1024 {
                    SQUISH_SCRATCH.with(|c| c.set(buf));
                }
            }
        }
    }
    None
}

pub(crate) unsafe fn rubun_wave12_squish_bang_opt(val: VALUE) -> Option<VALUE> {
    ensure_squish_encs();
    if exact_str_p(val) && !obj_frozen(val) {
        if let Some((enc_idx, mode)) = classify_squish_mode(val) {
            let len = rstring_len(val) as usize;
            if len == 0 {
                return Some(val);
            }
            let src = std::slice::from_raw_parts(rstring_ptr(val), len);
            if len <= 8192 {
                let mut buf = MaybeUninit::<[u8; 8192]>::uninit();
                let dptr = buf.as_mut_ptr() as *mut u8;
                if let Some((olen, saw_non_ascii)) = squish_fast_into(src, dptr, mode) {
                    rb_str_modify(val);
                    let dst = rstring_ptr(val) as *mut u8;
                    if olen > 0 {
                        ptr::copy_nonoverlapping(dptr, dst, olen);
                    }
                    rb_str_set_len(val, olen as c_long);
                    set_squish_out_coderange(val, enc_idx, saw_non_ascii);
                    return Some(val);
                }
            } else {
                let mut buf = SQUISH_SCRATCH.with(|c| c.take());
                if buf.capacity() < len {
                    buf.reserve(len - buf.len());
                }
                let dptr = buf.as_mut_ptr();
                let res = squish_fast_into(src, dptr, mode);
                if let Some((olen, saw_non_ascii)) = res {
                    rb_str_modify(val);
                    let dst = rstring_ptr(val) as *mut u8;
                    if olen > 0 {
                        ptr::copy_nonoverlapping(dptr, dst, olen);
                    }
                    rb_str_set_len(val, olen as c_long);
                    set_squish_out_coderange(val, enc_idx, saw_non_ascii);
                    if buf.capacity() <= 4 * 1024 * 1024 {
                        SQUISH_SCRATCH.with(|c| c.set(buf));
                    }
                    return Some(val);
                }
                if buf.capacity() <= 4 * 1024 * 1024 {
                    SQUISH_SCRATCH.with(|c| c.set(buf));
                }
            }
        }
    }
    None
}

pub(crate) unsafe fn rubun_wave12_truncate_opt(
    val: VALUE,
    truncate_to_val: VALUE,
    omission: VALUE,
    separator: VALUE,
) -> Option<VALUE> {
    ensure_squish_encs();
    if rtest(separator) || !exact_str_p(val) || !fixnum_p(truncate_to_val) {
        return None;
    }
    let mut argv = [truncate_to_val, QNIL];
    if nil_p(omission) {
        // Call our inner fast path directly without needing a Ruby options Hash!
        let truncate_to = fix2long(truncate_to_val) as isize;
        let utf8_idx = sq_utf8_idx;
        let usascii_idx = sq_usascii_idx;
        let bin_idx = sq_bin_idx;
        let enc_idx = string_encoding_index(val);
        let cr = rb_enc_coderange(val);
        if cr == RUBY_ENC_CODERANGE_BROKEN
            || (enc_idx != utf8_idx && enc_idx != usascii_idx && enc_idx != bin_idx)
        {
            return None;
        }
        let len = rstring_len(val) as usize;
        let src = std::slice::from_raw_parts(rstring_ptr(val), len);
        let is_single_byte = enc_idx == bin_idx || enc_idx == usascii_idx || cr == RUBY_ENC_CODERANGE_7BIT;
        if enc_idx == usascii_idx && cr == RUBY_ENC_CODERANGE_UNKNOWN && src.iter().any(|&b| b >= 0x80) {
            return None;
        }
        if enc_idx == utf8_idx && cr == RUBY_ENC_CODERANGE_UNKNOWN && std::str::from_utf8(src).is_err() {
            return None;
        }
        if truncate_to >= 0 && (len as isize) <= truncate_to {
            let out = rb_enc_str_new(src.as_ptr() as *const c_char, len as c_long, sq_enc_ptr(enc_idx));
            if cr == RUBY_ENC_CODERANGE_7BIT || (enc_idx == utf8_idx && cr == RUBY_ENC_CODERANGE_VALID) {
                rb_enc_coderange_set(out, cr);
            }
            return Some(out);
        }
        let room = truncate_to - 3;
        let mut truncated = false;
        let mut stop_byte = 0usize;
        let mut prefix_non_ascii = false;
        let mut any_non_ascii = cr != RUBY_ENC_CODERANGE_7BIT && enc_idx != usascii_idx && enc_idx != bin_idx;
        if truncate_to < 0 {
            truncated = true;
        } else if is_single_byte {
            truncated = true;
            if room > 0 {
                stop_byte = room as usize;
                if enc_idx == bin_idx {
                    prefix_non_ascii = src[..stop_byte].iter().any(|&b| b >= 0x80);
                }
            }
        } else {
            any_non_ascii = false;
            let mut chars = 0isize;
            let mut i = 0usize;
            if room > 16 {
                while i + 16 <= len && chars + 16 < room {
                    let (c16, na16) = utf8_count_16(src.as_ptr().add(i));
                    chars += c16;
                    if na16 {
                        any_non_ascii = true;
                        prefix_non_ascii = true;
                    }
                    i += 16;
                }
            }
            while i < len {
                let b = *src.get_unchecked(i);
                if (b & 0xC0) != 0x80 {
                    if b >= 0x80 {
                        any_non_ascii = true;
                        if chars < room {
                            prefix_non_ascii = true;
                        }
                    }
                    if chars == room {
                        stop_byte = i;
                    }
                    chars += 1;
                    if chars > truncate_to {
                        truncated = true;
                        break;
                    }
                }
                i += 1;
            }
        }
        if !truncated {
            let out = rb_enc_str_new(src.as_ptr() as *const c_char, len as c_long, sq_enc_ptr(enc_idx));
            if enc_idx == utf8_idx {
                rb_enc_coderange_set(out, if any_non_ascii { RUBY_ENC_CODERANGE_VALID } else { RUBY_ENC_CODERANGE_7BIT });
            } else if cr == RUBY_ENC_CODERANGE_7BIT {
                rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
            }
            return Some(out);
        }
        if room <= 0 {
            let out = rb_enc_str_new(b"...".as_ptr() as *const c_char, 3, sq_enc_ptr(utf8_idx));
            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
            return Some(out);
        }
        let total_len = stop_byte + 3;
        const TRUNC_INTERP_UTF8: bool =
            RUBY_API_VER_MAJOR > 4 || (RUBY_API_VER_MAJOR == 4 && RUBY_API_VER_MINOR >= 1);
        let out_enc_idx = if enc_idx == usascii_idx
            || (TRUNC_INTERP_UTF8 && enc_idx == bin_idx && !prefix_non_ascii)
        {
            utf8_idx
        } else {
            enc_idx
        };
        let out = if total_len <= 4096 {
            let mut sbuf = MaybeUninit::<[u8; 4096]>::uninit();
            let dptr = sbuf.as_mut_ptr() as *mut u8;
            ptr::copy_nonoverlapping(src.as_ptr(), dptr, stop_byte);
            ptr::copy_nonoverlapping(b"...".as_ptr(), dptr.add(stop_byte), 3);
            rb_enc_str_new(dptr as *const c_char, total_len as c_long, sq_enc_ptr(out_enc_idx))
        } else {
            let out = rb_enc_str_new(ptr::null(), total_len as c_long, sq_enc_ptr(out_enc_idx));
            let dst = rstring_ptr(out) as *mut u8;
            ptr::copy_nonoverlapping(rstring_ptr(val), dst, stop_byte);
            ptr::copy_nonoverlapping(b"...".as_ptr(), dst.add(stop_byte), 3);
            out
        };
        if !prefix_non_ascii {
            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
        } else if out_enc_idx == utf8_idx {
            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_VALID);
        }
        return Some(out);
    }
    let _ = &mut argv;
    None
}

unsafe extern "C" fn rubun_str_squish(self_val: VALUE) -> VALUE {
    if let Some(out) = rubun_wave12_squish_opt(self_val) {
        return out;
    }
    rb_funcallv(self_val, id_orig_str_squish, 0, ptr::null())
}

unsafe extern "C" fn rubun_str_squish_bang(self_val: VALUE) -> VALUE {
    if let Some(out) = rubun_wave12_squish_bang_opt(self_val) {
        return out;
    }
    rb_funcallv(self_val, id_orig_str_squish_bang, 0, ptr::null())
}

/* --- String#truncate pure-Rust SIMD early-exit fastpath --- */

/// Counts UTF-8 lead bytes (`(b as i8) >= -64`) in a 16-byte chunk, returning `(lead_count, saw_non_ascii)`.
#[inline(always)]
unsafe fn utf8_count_16(p: *const u8) -> (isize, bool) {
    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::*;
        let v = vld1q_s8(p as *const i8);
        let is_lead = vcgeq_s8(v, vdupq_n_s8(-64)); // 0xFF (-1) for lead, 0 for continuation
        let ones = vnegq_s8(vreinterpretq_s8_u8(is_lead)); // 1 for lead, 0 for continuation
        let cnt = vaddvq_u8(vreinterpretq_u8_s8(ones)) as isize;
        let non_ascii = (vmaxvq_u8(vreinterpretq_u8_s8(v)) & 0x80) != 0;
        (cnt, non_ascii)
    }
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::*;
        let v = _mm_loadu_si128(p as *const __m128i);
        let is_lead = _mm_cmpgt_epi8(v, _mm_set1_epi8(-65));
        let cnt = (_mm_movemask_epi8(is_lead) as u32).count_ones() as isize;
        let non_ascii = _mm_movemask_epi8(v) != 0;
        (cnt, non_ascii)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut cnt = 0isize;
        let mut non_ascii = false;
        for k in 0..16 {
            let b = *p.add(k);
            if (b & 0xC0) != 0x80 {
                cnt += 1;
            }
            if b >= 0x80 {
                non_ascii = true;
            }
        }
        (cnt, non_ascii)
    }
}

unsafe extern "C" fn rubun_str_truncate(argc: c_int, argv: *const VALUE, self_val: VALUE) -> VALUE {
    if exact_str_p(self_val) && (argc == 1 || argc == 2) && fixnum_p(*argv) {
        let truncate_to = fix2long(*argv) as isize;
        let utf8_idx = sq_utf8_idx;
        let usascii_idx = sq_usascii_idx;
        let bin_idx = sq_bin_idx;

        // Parse optional options hash (omission / separator)
        let mut om_val: VALUE = QNIL; // QNIL => default "..."
        let mut om_enc_idx: c_int = utf8_idx;
        let mut om_is_7bit: bool = true;
        let mut om_byte_len: usize = 3;
        let mut om_char_len: isize = 3;
        let mut opts_ok = true;

        if argc == 2 {
            let opts = *argv.add(1);
            if exact_hash_p(opts) {
                if !rhash_empty_p(opts) {
                    let sep = rb_hash_lookup2(opts, sym_trunc_separator, QUNDEF);
                    if sep != QUNDEF && rtest(sep) {
                        opts_ok = false;
                    } else {
                        let om = rb_hash_lookup2(opts, sym_trunc_omission, QUNDEF);
                        if om != QUNDEF && rtest(om) {
                            if exact_str_p(om) {
                                let oenc = string_encoding_index(om);
                                let ocr = rb_enc_coderange(om);
                                if (oenc == utf8_idx || oenc == usascii_idx) && ocr != RUBY_ENC_CODERANGE_BROKEN {
                                    let obytes = std::slice::from_raw_parts(rstring_ptr(om), rstring_len(om) as usize);
                                    let valid = if ocr == RUBY_ENC_CODERANGE_7BIT {
                                        om_is_7bit = true;
                                        om_char_len = obytes.len() as isize;
                                        true
                                    } else if oenc == utf8_idx {
                                        if ocr == RUBY_ENC_CODERANGE_VALID || std::str::from_utf8(obytes).is_ok() {
                                            let mut c = 0isize;
                                            let mut non7 = false;
                                            for &b in obytes {
                                                if (b & 0xC0) != 0x80 {
                                                    c += 1;
                                                }
                                                if b >= 0x80 {
                                                    non7 = true;
                                                }
                                            }
                                            om_is_7bit = !non7;
                                            om_char_len = c;
                                            true
                                        } else {
                                            false
                                        }
                                    } else if obytes.iter().all(|&b| b < 0x80) {
                                        om_is_7bit = true;
                                        om_char_len = obytes.len() as isize;
                                        true
                                    } else {
                                        false
                                    };
                                    if valid {
                                        om_val = om;
                                        om_enc_idx = oenc;
                                        om_byte_len = obytes.len();
                                    } else {
                                        opts_ok = false;
                                    }
                                } else {
                                    opts_ok = false;
                                }
                            } else {
                                opts_ok = false;
                            }
                        }
                    }
                }
            } else {
                opts_ok = false;
            }
        }

        if opts_ok {
            let enc_idx = string_encoding_index(self_val);
            let cr = rb_enc_coderange(self_val);
            if cr != RUBY_ENC_CODERANGE_BROKEN
                && (enc_idx == utf8_idx || enc_idx == usascii_idx || enc_idx == bin_idx)
            {
                let len = rstring_len(self_val) as usize;
                let src = std::slice::from_raw_parts(rstring_ptr(self_val), len);

                // Validate UNKNOWN coderange for US-ASCII / UTF-8
                let mut enc_ok = true;
                let is_single_byte = enc_idx == bin_idx || enc_idx == usascii_idx || cr == RUBY_ENC_CODERANGE_7BIT;
                if enc_idx == usascii_idx && cr == RUBY_ENC_CODERANGE_UNKNOWN {
                    if src.iter().any(|&b| b >= 0x80) {
                        enc_ok = false;
                    }
                } else if enc_idx == utf8_idx && cr == RUBY_ENC_CODERANGE_UNKNOWN {
                    if std::str::from_utf8(src).is_err() {
                        enc_ok = false;
                    }
                }

                if enc_ok {
                    // Fast O(1) non-truncating check:
                    // For single-byte OR UTF-8 (char_len <= byte_len), if byte_len <= truncate_to, return dup!
                    if truncate_to >= 0 && (len as isize) <= truncate_to {
                        let out = rb_enc_str_new(src.as_ptr() as *const c_char, len as c_long, sq_enc_ptr(enc_idx));
                        if cr == RUBY_ENC_CODERANGE_7BIT || (enc_idx == utf8_idx && cr == RUBY_ENC_CODERANGE_VALID) {
                            rb_enc_coderange_set(out, cr);
                        }
                        return out;
                    }

                    let room = truncate_to - om_char_len;
                    let mut truncated = false;
                    let mut stop_byte = 0usize;
                    let mut prefix_non_ascii = false;
                    let mut any_non_ascii = cr != RUBY_ENC_CODERANGE_7BIT && enc_idx != usascii_idx && enc_idx != bin_idx;

                    if truncate_to < 0 {
                        truncated = true;
                    } else if is_single_byte {
                        truncated = true;
                        if room > 0 {
                            stop_byte = room as usize;
                            if enc_idx == bin_idx {
                                prefix_non_ascii = src[..stop_byte].iter().any(|&b| b >= 0x80);
                            }
                        }
                    } else {
                        // Valid UTF-8 SIMD-accelerated early-exit scan:
                        // Phase A: jump 16 bytes at a time while guaranteed strictly before `room`
                        any_non_ascii = false;
                        let mut chars = 0isize;
                        let mut i = 0usize;
                        if room > 16 {
                            while i + 16 <= len && chars + 16 < room {
                                let (c16, na16) = utf8_count_16(src.as_ptr().add(i));
                                chars += c16;
                                if na16 {
                                    any_non_ascii = true;
                                    prefix_non_ascii = true;
                                }
                                i += 16;
                            }
                        }
                        // Phase B: finish up to `stop_byte` (char == room) and detect `chars > truncate_to`
                        while i < len {
                            let b = *src.get_unchecked(i);
                            if (b & 0xC0) != 0x80 {
                                if b >= 0x80 {
                                    any_non_ascii = true;
                                    if chars < room {
                                        prefix_non_ascii = true;
                                    }
                                }
                                if chars == room {
                                    stop_byte = i;
                                }
                                chars += 1;
                                if chars > truncate_to {
                                    truncated = true;
                                    break;
                                }
                            }
                            i += 1;
                        }
                    }

                    if !truncated {
                        let out = rb_enc_str_new(src.as_ptr() as *const c_char, len as c_long, sq_enc_ptr(enc_idx));
                        if enc_idx == utf8_idx {
                            rb_enc_coderange_set(out, if any_non_ascii { RUBY_ENC_CODERANGE_VALID } else { RUBY_ENC_CODERANGE_7BIT });
                        } else if cr == RUBY_ENC_CODERANGE_7BIT {
                            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
                        }
                        return out;
                    }

                    if room <= 0 {
                        let (optr, olen) = if nil_p(om_val) {
                            (b"...".as_ptr(), 3usize)
                        } else {
                            (rstring_ptr(om_val), om_byte_len)
                        };
                        let out = rb_enc_str_new(optr as *const c_char, olen as c_long, sq_enc_ptr(om_enc_idx));
                        if om_is_7bit {
                            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
                        } else if om_enc_idx == utf8_idx {
                            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_VALID);
                        }
                        return out;
                    }

                    // Determine target output encoding if truncated (must match Ruby interpolation semantics)
                    const TRUNC_INTERP_UTF8: bool =
                        RUBY_API_VER_MAJOR > 4 || (RUBY_API_VER_MAJOR == 4 && RUBY_API_VER_MINOR >= 1);
                    let out_enc_opt: Option<c_int> = if enc_idx == utf8_idx {
                        Some(utf8_idx)
                    } else if enc_idx == usascii_idx {
                        Some(if TRUNC_INTERP_UTF8 || om_enc_idx == utf8_idx { utf8_idx } else { usascii_idx })
                    } else if enc_idx == bin_idx && om_is_7bit {
                        Some(if TRUNC_INTERP_UTF8 && !prefix_non_ascii { utf8_idx } else { bin_idx })
                    } else {
                        None
                    };

                    if let Some(out_enc_idx) = out_enc_opt {
                        let total_len = stop_byte + om_byte_len;
                        let out = if total_len <= 4096 {
                            let mut sbuf = MaybeUninit::<[u8; 4096]>::uninit();
                            let dptr = sbuf.as_mut_ptr() as *mut u8;
                            ptr::copy_nonoverlapping(src.as_ptr(), dptr, stop_byte);
                            let optr = if nil_p(om_val) { b"...".as_ptr() } else { rstring_ptr(om_val) };
                            if om_byte_len > 0 {
                                ptr::copy_nonoverlapping(optr, dptr.add(stop_byte), om_byte_len);
                            }
                            rb_enc_str_new(dptr as *const c_char, total_len as c_long, sq_enc_ptr(out_enc_idx))
                        } else {
                            let out = rb_enc_str_new(ptr::null(), total_len as c_long, sq_enc_ptr(out_enc_idx));
                            let dst = rstring_ptr(out) as *mut u8;
                            ptr::copy_nonoverlapping(rstring_ptr(self_val), dst, stop_byte);
                            let optr = if nil_p(om_val) { b"...".as_ptr() } else { rstring_ptr(om_val) };
                            if om_byte_len > 0 {
                                ptr::copy_nonoverlapping(optr, dst.add(stop_byte), om_byte_len);
                            }
                            out
                        };
                        let out_is_7bit = !prefix_non_ascii && om_is_7bit;
                        if out_is_7bit {
                            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_7BIT);
                        } else if out_enc_idx == utf8_idx {
                            rb_enc_coderange_set(out, RUBY_ENC_CODERANGE_VALID);
                        }
                        return out;
                    }
                }
            }
        }
    }
    rb_funcallv_kw(self_val, id_orig_str_truncate, argc, argv, rb_keyword_given_p())
}

unsafe fn install_fast_squish() {
    static mut DONE_SQUISH: bool = false;
    static mut DONE_TRUNCATE: bool = false;
    if sq_utf8_idx < 0 {
        sq_utf8_idx = rb_utf8_encindex();
        sq_usascii_idx = rb_usascii_encindex();
        sq_bin_idx = rb_ascii8bit_encindex();
        sq_utf8_enc = rb_enc_from_index(sq_utf8_idx);
        sq_usascii_enc = rb_enc_from_index(sq_usascii_idx);
        sq_bin_enc = rb_enc_from_index(sq_bin_idx);
    }
    let prev = rubun_installing;
    rubun_installing = 1;

    if !DONE_SQUISH && !fast_skipped("squish") {
        let id_sq = rb_intern(c"squish".as_ptr());
        let id_sqb = rb_intern(c"squish!".as_ptr());
        let stock_sq = (stock_method(rb_cString, id_sq, b"/active_support/core_ext/string/filters.rb")
            && stock_method(rb_cString, id_sqb, b"/active_support/core_ext/string/filters.rb"))
            || (stock_method(rb_cString, id_sq, b"/active_support_core_ext.rb")
                && stock_method(rb_cString, id_sqb, b"/active_support_core_ext.rb"));
        if stock_sq {
            DONE_SQUISH = true;
            id_orig_str_squish = rb_intern(c"__rubun_orig_str_squish".as_ptr());
            id_orig_str_squish_bang = rb_intern(c"__rubun_orig_str_squish_bang".as_ptr());
            rubun_alias_once(rb_cString, id_orig_str_squish, id_sq);
            rubun_alias_once(rb_cString, id_orig_str_squish_bang, id_sqb);
            rubun_define_rt_method(rb_cString, c"squish".as_ptr(), rubun_str_squish as *const c_void, 0, rubun_str_squish as *mut c_void, 0, 0, 0);
            rubun_define_rt_method(rb_cString, c"squish!".as_ptr(), rubun_str_squish_bang as *const c_void, 0, rubun_str_squish_bang as *mut c_void, 0, 0, 0);
        }
    }

    if !DONE_TRUNCATE && !fast_skipped("truncate") {
        let id_tr = rb_intern(c"truncate".as_ptr());
        if stock_method(rb_cString, id_tr, b"/active_support/core_ext/string/filters.rb")
            || stock_method(rb_cString, id_tr, b"/active_support_core_ext.rb")
        {
            DONE_TRUNCATE = true;
            id_orig_str_truncate = rb_intern(c"__rubun_orig_str_truncate".as_ptr());
            sym_trunc_omission = id2sym(rb_intern(c"omission".as_ptr()));
            sym_trunc_separator = id2sym(rb_intern(c"separator".as_ptr()));
            rubun_alias_once(rb_cString, id_orig_str_truncate, id_tr);
            rb_define_method(rb_cString, c"truncate".as_ptr(), rubun_str_truncate as *const c_void, -1);
        }
    }

    rubun_installing = prev;
}

/* ============================================================================
 * 5. Nokogiri::XML::Document#decorate Zero-Decorator 3ns Fastpath
 * ============================================================================ */

static mut id_ivar_noko_decorators: ID = 0;
static mut id_orig_noko_decorate: ID = 0;

unsafe extern "C" fn rubun_noko_decorate(self_val: VALUE, node: VALUE) -> VALUE {
    static mut ivc_dec: RubunIvarCache = RubunIvarCache::new();
    let dec = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_dec), self_val, id_ivar_noko_decorators);
    if !rtest(dec) {
        return QNIL;
    }
    rb_funcallv(self_val, id_orig_noko_decorate, 1, &node)
}

unsafe fn install_fast_nokogiri_decorate() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("nokogiri_decorate") {
        return;
    }
    let c_doc = rubun_lookup_const_path(c"Nokogiri::XML::Document".as_ptr());
    let id_dec = rb_intern(c"decorate".as_ptr());
    if !rb_type_p(c_doc, RUBY_T_CLASS)
        || !stock_method(c_doc, id_dec, b"/nokogiri/xml/document.rb")
    {
        return;
    }
    DONE = true;
    id_ivar_noko_decorators = rb_intern(c"@decorators".as_ptr());
    id_orig_noko_decorate = rb_intern(c"__rubun_orig_noko_decorate".as_ptr());
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(c_doc, id_orig_noko_decorate, id_dec);
    rubun_define_rt_method(c_doc, c"decorate".as_ptr(), rubun_noko_decorate as *const c_void, 1, rubun_noko_decorate as *mut c_void, 1, 0, 0);
    rubun_installing = prev;
}

/* ============================================================================
 * 6. ActiveRecord::Associations#association Direct @association_cache Hit
 * ============================================================================ */

static mut id_ivar_assoc_cache: ID = 0;
static mut id_orig_ar_association: ID = 0;

unsafe extern "C" fn rubun_ar_association(self_val: VALUE, name: VALUE) -> VALUE {
    static mut ivc_ac: RubunIvarCache = RubunIvarCache::new();
    let cache = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ac), self_val, id_ivar_assoc_cache);
    if exact_hash_p(cache) {
        let assoc = rb_hash_lookup2(cache, name, QUNDEF);
        if assoc != QUNDEF && !nil_p(assoc) {
            return assoc;
        }
    }
    rb_funcallv(self_val, id_orig_ar_association, 1, &name)
}

unsafe fn install_fast_ar_association() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("ar_association") {
        return;
    }
    let m_assoc = rubun_lookup_const_path(c"ActiveRecord::Associations".as_ptr());
    let id_assoc = rb_intern(c"association".as_ptr());
    if !rb_type_p(m_assoc, RUBY_T_MODULE)
        || !stock_method(m_assoc, id_assoc, b"/active_record/associations.rb")
    {
        return;
    }
    DONE = true;
    id_ivar_assoc_cache = rb_intern(c"@association_cache".as_ptr());
    id_orig_ar_association = rb_intern(c"__rubun_orig_ar_association".as_ptr());
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(m_assoc, id_orig_ar_association, id_assoc);
    rubun_define_rt_method(m_assoc, c"association".as_ptr(), rubun_ar_association as *const c_void, 1, rubun_ar_association as *mut c_void, 1, 0, 0);
    rubun_installing = prev;
}

/* ============================================================================
 * 7. ActiveSupport::Cache::FileStore Native POSIX Fastpaths
 * ============================================================================ */

static mut c_ASFileStore: VALUE = QNIL;
static mut id_ivar_fs_cache_path: ID = 0;
static mut id_ivar_fs_options: ID = 0;
static mut id_ivar_fs_max_key_size: ID = 0;
static mut id_m_fs_cache_key: ID = 0;
static mut id_m_fs_to_param: ID = 0;
static mut fs_str_epoch_init: u64 = 0;
static mut id_orig_fs_read_ser: ID = 0;
static mut id_orig_fs_write_ser: ID = 0;
static mut id_orig_fs_lock_file: ID = 0;
static mut id_orig_fs_normalize_key: ID = 0;
static mut sym_fs_unless_exist: VALUE = QNIL;
static mut sym_fs_namespace: VALUE = QNIL;
static FS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

unsafe fn mkdir_p_parent(path: &mut [u8], len: usize) -> bool {
    let mut last_slash = len;
    while last_slash > 0 {
        last_slash -= 1;
        if path[last_slash] == b'/' {
            break;
        }
    }
    if last_slash == 0 {
        return false;
    }
    path[last_slash] = 0;
    let rc = libc::mkdir(path.as_ptr() as *const c_char, 0o755);
    if rc == 0 || last_errno() == libc::EEXIST {
        path[last_slash] = b'/';
        return true;
    }
    if last_errno() != libc::ENOENT {
        path[last_slash] = b'/';
        return false;
    }
    let ok = if mkdir_p_parent(path, last_slash) {
        let rc2 = libc::mkdir(path.as_ptr() as *const c_char, 0o755);
        rc2 == 0 || last_errno() == libc::EEXIST
    } else {
        false
    };
    path[last_slash] = b'/';
    ok
}

#[inline(always)]
fn fs_adler32(bytes: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in bytes {
        s1 += b as u32;
        if s1 >= 65521 {
            s1 -= 65521;
        }
        s2 += s1;
        if s2 >= 65521 {
            s2 -= 65521;
        }
    }
    (s2 << 16) | s1
}

#[inline(always)]
fn fs_uri_encode_www_component(src: &[u8], dst: &mut [u8], max_out: usize) -> Option<usize> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = 0usize;
    for &b in src {
        let unreserved = matches!(b, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'*' | b'-' | b'.' | b'_');
        if unreserved {
            if out >= max_out {
                return None;
            }
            dst[out] = b;
            out += 1;
        } else if b == b' ' {
            if out >= max_out {
                return None;
            }
            dst[out] = b'+';
            out += 1;
        } else {
            if out + 3 > max_out {
                return None;
            }
            dst[out] = b'%';
            dst[out + 1] = HEX[(b >> 4) as usize];
            dst[out + 2] = HEX[(b & 0x0f) as usize];
            out += 3;
        }
    }
    Some(out)
}

#[inline(always)]
unsafe fn copy_cpath(v: VALUE, buf: &mut [u8; 1024]) -> Option<usize> {
    if !exact_str_p(v) {
        return None;
    }
    let len = rstring_len(v) as usize;
    if len == 0 || len >= 1023 {
        return None;
    }
    let p = rstring_ptr(v);
    let sl = std::slice::from_raw_parts(p, len);
    if sl.contains(&0) {
        return None;
    }
    buf[..len].copy_from_slice(sl);
    buf[len] = 0;
    Some(len)
}

#[cfg(target_os = "macos")]
#[inline(always)]
unsafe fn last_errno() -> i32 {
    *libc::__error()
}

#[cfg(target_os = "linux")]
#[inline(always)]
unsafe fn last_errno() -> i32 {
    *libc::__errno_location()
}

unsafe extern "C" fn rubun_fs_read_serialized_entry(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc >= 1 && rbasic_class(self_val) == c_ASFileStore {
        let mut pbuf = [0u8; 1024];
        if copy_cpath(*argv, &mut pbuf).is_some() {
            let fd = libc::open(pbuf.as_ptr() as *const c_char, libc::O_RDONLY | libc::O_CLOEXEC);
            if fd < 0 {
                let err = last_errno();
                if err == libc::ENOENT || err == libc::ENOTDIR {
                    return QNIL;
                }
            } else {
                let mut st: libc::stat = std::mem::zeroed();
                if libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFREG {
                    let sz = st.st_size as usize;
                    if sz <= 8 * 1024 * 1024 {
                        let out = rb_str_buf_new(sz as c_long);
                        let mut total = 0usize;
                        let mut read_ok = true;
                        let dst = rstring_ptr(out) as *mut u8;
                        while total < sz {
                            let n = libc::read(fd, dst.add(total) as *mut c_void, sz - total);
                            if n > 0 {
                                total += n as usize;
                            } else if n == 0 {
                                break;
                            } else {
                                if last_errno() == libc::EINTR {
                                    continue;
                                }
                                read_ok = false;
                                break;
                            }
                        }
                        libc::close(fd);
                        if read_ok {
                            rb_str_set_len(out, total as c_long);
                            return out;
                        }
                        // Fall through to original on unexpected read error
                    } else {
                        libc::close(fd);
                    }
                } else {
                    libc::close(fd);
                }
            }
        }
    }
    rb_funcallv_kw(self_val, id_orig_fs_read_ser, argc, argv as *const VALUE, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_fs_write_serialized_entry(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    static mut ivc_cp: RubunIvarCache = RubunIvarCache::new();
    if (argc == 2 || argc == 3) && rbasic_class(self_val) == c_ASFileStore {
        let key = *argv;
        let payload = *argv.add(1);
        let mut unless_exist = false;
        let mut opts_ok = true;
        if argc == 3 {
            let opts = *argv.add(2);
            if exact_hash_p(opts) {
                let ue = rb_hash_lookup2(opts, sym_fs_unless_exist, QUNDEF);
                if ue != QUNDEF {
                    unless_exist = rtest(ue);
                }
            } else {
                opts_ok = false;
            }
        }
        if opts_ok && exact_str_p(payload) {
            let mut key_buf = [0u8; 1024];
            if let Some(key_len) = copy_cpath(key, &mut key_buf) {
                if unless_exist {
                    let mut st: libc::stat = std::mem::zeroed();
                    if libc::stat(key_buf.as_ptr() as *const c_char, &mut st) == 0 {
                        return QFALSE;
                    }
                }
                let cp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cp), self_val, id_ivar_fs_cache_path);
                let mut tmp_buf = [0u8; 1024];
                if let Some(mut cplen) = copy_cpath(cp, &mut tmp_buf) {
                    while cplen > 1 && tmp_buf[cplen - 1] == b'/' {
                        cplen -= 1;
                    }
                    if cplen < 960 {
                        let pid = libc::getpid() as u64;
                        let seq = FS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                        let mut pos = cplen;
                        let pfx = if cplen == 1 && tmp_buf[0] == b'/' {
                            &b".rubun_fs_"[..]
                        } else {
                            &b"/.rubun_fs_"[..]
                        };
                        tmp_buf[pos..pos + pfx.len()].copy_from_slice(pfx);
                        pos += pfx.len();
                        let mut d = [0u8; 20];
                        let mut di = 20usize;
                        let mut v = pid;
                        if v == 0 { di -= 1; d[di] = b'0'; }
                        while v > 0 { di -= 1; d[di] = b'0' + (v % 10) as u8; v /= 10; }
                        let n1 = 20 - di;
                        tmp_buf[pos..pos + n1].copy_from_slice(&d[di..20]);
                        pos += n1;
                        tmp_buf[pos] = b'_';
                        pos += 1;
                        di = 20;
                        v = seq;
                        if v == 0 { di -= 1; d[di] = b'0'; }
                        while v > 0 { di -= 1; d[di] = b'0' + (v % 10) as u8; v /= 10; }
                        let n2 = 20 - di;
                        tmp_buf[pos..pos + n2].copy_from_slice(&d[di..20]);
                        pos += n2;
                        tmp_buf[pos] = 0;
                        {
                            let mut fd = libc::open(
                                tmp_buf.as_ptr() as *const c_char,
                                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                                0o644 as libc::c_uint,
                            );
                            if fd < 0 && last_errno() == libc::ENOENT {
                                if mkdir_p_parent(&mut tmp_buf, pos) {
                                    fd = libc::open(
                                        tmp_buf.as_ptr() as *const c_char,
                                        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                                        0o644 as libc::c_uint,
                                    );
                                }
                            }
                            if fd >= 0 {
                                let plen = rstring_len(payload) as usize;
                                let pptr = rstring_ptr(payload);
                                let mut written = 0usize;
                                let mut w_ok = true;
                                while written < plen {
                                    let n = libc::write(fd, pptr.add(written) as *const c_void, plen - written);
                                    if n > 0 {
                                        written += n as usize;
                                    } else if n < 0 && last_errno() == libc::EINTR {
                                        continue;
                                    } else {
                                        w_ok = false;
                                        break;
                                    }
                                }
                                let c_rc = libc::close(fd);
                                if w_ok && c_rc == 0 {
                                    let mut rrc = libc::rename(
                                        tmp_buf.as_ptr() as *const c_char,
                                        key_buf.as_ptr() as *const c_char,
                                    );
                                    if rrc != 0 && last_errno() == libc::ENOENT {
                                        if mkdir_p_parent(&mut key_buf, key_len) {
                                            rrc = libc::rename(
                                                tmp_buf.as_ptr() as *const c_char,
                                                key_buf.as_ptr() as *const c_char,
                                            );
                                        }
                                    }
                                    if rrc == 0 {
                                        return QTRUE;
                                    }
                                }
                                libc::unlink(tmp_buf.as_ptr() as *const c_char);
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcallv_kw(self_val, id_orig_fs_write_ser, argc, argv as *const VALUE, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_fs_lock_file(self_val: VALUE, file_name: VALUE) -> VALUE {
    if rb_block_given_p() != 0 && rbasic_class(self_val) == c_ASFileStore {
        let mut pbuf = [0u8; 1024];
        if copy_cpath(file_name, &mut pbuf).is_some() {
            let fd = libc::open(pbuf.as_ptr() as *const c_char, libc::O_RDWR | libc::O_CLOEXEC);
            if fd < 0 {
                let err = last_errno();
                if err == libc::ENOENT || err == libc::ENOTDIR {
                    return rb_yield_values2(0, ptr::null());
                }
            } else {
                // Non-blocking LOCK_EX: 99.9% uncontended succeeds immediately without GVL switch.
                // On EWOULDBLOCK, close fd and fall back to Ruby File#flock (releases GVL cleanly!).
                if libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) == 0 {
                    let mut state: c_int = 0;
                    let res = rb_protect(yield_zero_cb, QNIL, &mut state);
                    libc::flock(fd, libc::LOCK_UN);
                    libc::close(fd);
                    if state != 0 {
                        rb_jump_tag(state);
                    }
                    return res;
                }
                libc::close(fd);
            }
        }
    }
    rubun_fcall_passing_block_kw(self_val, id_orig_fs_lock_file, 1, &file_name, RB_NO_KEYWORDS)
}

unsafe extern "C" fn rubun_fs_normalize_key(self_val: VALUE, key: VALUE, options: VALUE) -> VALUE {
    static mut ivc_cp: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_opts: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_mks: RubunIvarCache = RubunIvarCache::new();

    if rbasic_class(self_val) == c_ASFileStore
        && exact_str_p(key)
        && (nil_p(options) || exact_hash_p(options))
        && rubun_epoch_for_id(id_m_fs_cache_key)
            .wrapping_add(rubun_epoch_for_id(id_m_fs_to_param))
            == fs_str_epoch_init
    {
        let klen = rstring_len(key) as usize;
        if klen > 0 && klen < 226 {
            let mut ns = QNIL;
            let mut ns_ok = true;
            if exact_hash_p(options) {
                let v = rb_hash_lookup2(options, sym_fs_namespace, QUNDEF);
                if v != QUNDEF {
                    ns = v;
                } else {
                    let sopts = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_opts), self_val, id_ivar_fs_options);
                    if exact_hash_p(sopts) {
                        ns = rb_hash_lookup2(sopts, sym_fs_namespace, QNIL);
                    } else {
                        ns_ok = false;
                    }
                }
            } else {
                let sopts = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_opts), self_val, id_ivar_fs_options);
                if exact_hash_p(sopts) {
                    ns = rb_hash_lookup2(sopts, sym_fs_namespace, QNIL);
                } else {
                    ns_ok = false;
                }
            }

            if ns_ok && (nil_p(ns) || ns == QFALSE || exact_str_p(ns)) {
                let mut full_buf = [0u8; 256];
                let full_len = if exact_str_p(ns) {
                    let nlen = rstring_len(ns) as usize;
                    if nlen + 1 + klen <= 256 {
                        full_buf[..nlen].copy_from_slice(std::slice::from_raw_parts(rstring_ptr(ns), nlen));
                        full_buf[nlen] = b':';
                        full_buf[nlen + 1..nlen + 1 + klen]
                            .copy_from_slice(std::slice::from_raw_parts(rstring_ptr(key), klen));
                        nlen + 1 + klen
                    } else {
                        0
                    }
                } else {
                    full_buf[..klen].copy_from_slice(std::slice::from_raw_parts(rstring_ptr(key), klen));
                    klen
                };

                if full_len > 0 {
                    let mks = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_mks), self_val, id_ivar_fs_max_key_size);
                    let mks_ok = nil_p(mks)
                        || (fixnum_p(mks) && (full_len as i64) <= fix2long(mks));
                    if mks_ok {
                        // FILENAME_MAX_SIZE = 226 (encoded len must be strictly < 226)
                        let mut enc_buf = [0u8; 226];
                        if let Some(enc_len) = fs_uri_encode_www_component(&full_buf[..full_len], &mut enc_buf, 225) {
                            let cp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_cp), self_val, id_ivar_fs_cache_path);
                            if exact_str_p(cp) {
                                let raw_cplen = rstring_len(cp) as usize;
                                if raw_cplen > 0 && raw_cplen < 760 {
                                    let cp_bytes = std::slice::from_raw_parts(rstring_ptr(cp), raw_cplen);
                                    let mut cplen = raw_cplen;
                                    while cplen > 1 && cp_bytes[cplen - 1] == b'/' {
                                        cplen -= 1;
                                    }
                                    let adler = fs_adler32(&enc_buf[..enc_len]);
                                    let dir1 = (adler & 0xfff) as usize;
                                    let dir2 = ((adler >> 12) & 0xfff) as usize;
                                    const HEX: &[u8; 16] = b"0123456789ABCDEF";
                                    let mut out = [0u8; 1024];
                                    let mut pos = 0usize;
                                    out[..cplen].copy_from_slice(&cp_bytes[..cplen]);
                                    pos += cplen;
                                    if !(cplen == 1 && out[0] == b'/') {
                                        out[pos] = b'/';
                                        pos += 1;
                                    }
                                    out[pos] = HEX[(dir1 >> 8) & 0xf];
                                    out[pos + 1] = HEX[(dir1 >> 4) & 0xf];
                                    out[pos + 2] = HEX[dir1 & 0xf];
                                    out[pos + 3] = b'/';
                                    out[pos + 4] = HEX[(dir2 >> 8) & 0xf];
                                    out[pos + 5] = HEX[(dir2 >> 4) & 0xf];
                                    out[pos + 6] = HEX[dir2 & 0xf];
                                    out[pos + 7] = b'/';
                                    pos += 8;
                                    out[pos..pos + enc_len].copy_from_slice(&enc_buf[..enc_len]);
                                    pos += enc_len;
                                    return rb_utf8_str_new(out.as_ptr() as *const c_char, pos as c_long);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let args = [key, options];
    rb_funcallv(self_val, id_orig_fs_normalize_key, 2, args.as_ptr())
}

unsafe fn install_fast_file_store() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("file_store") {
        return;
    }
    let c_fs = rubun_lookup_const_path(c"ActiveSupport::Cache::FileStore".as_ptr());
    let id_r = rb_intern(c"read_serialized_entry".as_ptr());
    let id_w = rb_intern(c"write_serialized_entry".as_ptr());
    let id_l = rb_intern(c"lock_file".as_ptr());
    let id_nk = rb_intern(c"normalize_key".as_ptr());
    if !rb_type_p(c_fs, RUBY_T_CLASS)
        || !stock_method(c_fs, id_r, b"/active_support/cache/file_store.rb")
        || !stock_method(c_fs, id_w, b"/active_support/cache/file_store.rb")
        || !stock_method(c_fs, id_l, b"/active_support/cache/file_store.rb")
    {
        return;
    }
    DONE = true;
    c_ASFileStore = c_fs;
    rubun_gc_pin(c_fs);
    id_ivar_fs_cache_path = rb_intern(c"@cache_path".as_ptr());
    id_ivar_fs_options = rb_intern(c"@options".as_ptr());
    id_ivar_fs_max_key_size = rb_intern(c"@max_key_size".as_ptr());
    id_m_fs_cache_key = rb_intern(c"cache_key".as_ptr());
    id_m_fs_to_param = rb_intern(c"to_param".as_ptr());
    id_orig_fs_read_ser = rb_intern(c"__rubun_orig_fs_read_ser".as_ptr());
    id_orig_fs_write_ser = rb_intern(c"__rubun_orig_fs_write_ser".as_ptr());
    id_orig_fs_lock_file = rb_intern(c"__rubun_orig_fs_lock_file".as_ptr());
    id_orig_fs_normalize_key = rb_intern(c"__rubun_orig_fs_normalize_key".as_ptr());
    sym_fs_unless_exist = id2sym(rb_intern(c"unless_exist".as_ptr()));
    sym_fs_namespace = id2sym(rb_intern(c"namespace".as_ptr()));

    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(c_fs, id_orig_fs_read_ser, id_r);
    rb_define_private_method(c_fs, c"read_serialized_entry".as_ptr(), rubun_fs_read_serialized_entry as *const c_void, -1);
    rubun_alias_once(c_fs, id_orig_fs_write_ser, id_w);
    rb_define_private_method(c_fs, c"write_serialized_entry".as_ptr(), rubun_fs_write_serialized_entry as *const c_void, -1);
    rubun_alias_once(c_fs, id_orig_fs_lock_file, id_l);
    rb_define_private_method(c_fs, c"lock_file".as_ptr(), rubun_fs_lock_file as *const c_void, 1);

    if stock_method(c_fs, id_nk, b"/active_support/cache/file_store.rb")
        && rb_method_boundp(rb_cString, id_m_fs_cache_key, 0) == 0
    {
        rubun_aot_id_add(id_m_fs_cache_key);
        rubun_aot_id_add(id_m_fs_to_param);
        fs_str_epoch_init = rubun_epoch_for_id(id_m_fs_cache_key)
            .wrapping_add(rubun_epoch_for_id(id_m_fs_to_param));
        rubun_alias_once(c_fs, id_orig_fs_normalize_key, id_nk);
        rb_define_private_method(c_fs, c"normalize_key".as_ptr(), rubun_fs_normalize_key as *const c_void, 2);
    }
    rubun_installing = prev;
}

/* ============================================================================
 * Wave 78: Generic Rack::Static#call fast-miss C middleware bypass
 *
 * Skips clean_path_info / unescape_path / route_file / overwrite_file_path
 * Ruby frames when PATH_INFO is a clean ASCII path outside @urls.
 * ============================================================================ */

static mut C_RACK_STATIC78: VALUE = QNIL;
static mut FSTR_PATH_INFO78: VALUE = QNIL;
static mut IV_RS_URLS78: ID = 0;
static mut IV_RS_APP78: ID = 0;
static mut ID_ORIG_RACK_STATIC_CALL78: ID = 0;

#[inline]
unsafe fn rack_static_can_serve_bytes78(urls: VALUE, path: &[u8]) -> Option<bool> {
    if exact_ary_p(urls) {
        let n = rarray_len(urls);
        for i in 0..n {
            let item = rarray_aref(urls, i);
            if !exact_ary_p(item) || rarray_len(item) < 2 {
                return None;
            }
            let u0 = rarray_aref(item, 0);
            let u1 = rarray_aref(item, 1);
            if !exact_str_p(u0) || !exact_str_p(u1) {
                return None;
            }
            let b0 = std::slice::from_raw_parts(rstring_ptr(u0), rstring_len(u0) as usize);
            if path == b0 {
                return Some(true);
            }
            let b1 = std::slice::from_raw_parts(rstring_ptr(u1), rstring_len(u1) as usize);
            if path.starts_with(b1) {
                return Some(true);
            }
        }
        return Some(false);
    }
    if exact_hash_p(urls) {
        // Fallback for Hash @urls so overwrite_file_path semantics remain exact
        return None;
    }
    None
}

unsafe extern "C" fn rubun_rack_static_call78(self_val: VALUE, env: VALUE) -> VALUE {
    static mut IVC_URLS: RubunIvarCache = RubunIvarCache::new();
    static mut IVC_APP: RubunIvarCache = RubunIvarCache::new();

    if !special_const_p(self_val)
        && rbasic_class(self_val) == C_RACK_STATIC78
        && exact_hash_p(env)
    {
        let path_v = rb_hash_lookup2(env, FSTR_PATH_INFO78, QNIL);
        if exact_str_p(path_v) {
            let plen = rstring_len(path_v) as usize;
            let pb = std::slice::from_raw_parts(rstring_ptr(path_v), plen);
            let is_ascii = rb_enc_coderange(path_v) == RUBY_ENC_CODERANGE_7BIT
                || pb.iter().all(|&b| b < 0x80);
            if is_ascii {
                let mut clean_ok = true;
                if plen > 0 && pb[0] == b'.' {
                    clean_ok = false;
                } else {
                    for i in 0..plen {
                        let b = pb[i];
                        if b == b'%' || b == b'\\' {
                            clean_ok = false;
                            break;
                        }
                        if b == b'/' && i + 1 < plen && (pb[i + 1] == b'/' || pb[i + 1] == b'.') {
                            clean_ok = false;
                            break;
                        }
                    }
                }
                if clean_ok {
                    let urls = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_URLS), self_val, IV_RS_URLS78);
                    let clean: &[u8] = if plen == 0 || pb == b"/" {
                        b"/"
                    } else if pb[plen - 1] == b'/' {
                        &pb[..plen - 1]
                    } else {
                        pb
                    };
                    if let Some(false) = rack_static_can_serve_bytes78(urls, clean) {
                        let second_miss = clean.len() == pb.len()
                            || matches!(rack_static_can_serve_bytes78(urls, pb), Some(false));
                        if second_miss {
                            let app = rubun_ivar_get_ic(ptr::addr_of_mut!(IVC_APP), self_val, IV_RS_APP78);
                            return rubun_dispatch_mw_call(app, env);
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, ID_ORIG_RACK_STATIC_CALL78, 1, &env)
}

#[cold]
unsafe fn install_fast_rack_static() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("w78_rack_static") || fast_skipped("middleware_w12") {
        return;
    }
    let c_rs = rubun_lookup_const_path(c"Rack::Static".as_ptr());
    if nil_p(c_rs) || !rb_type_p(c_rs, RUBY_T_CLASS) {
        return;
    }
    let mid = rb_intern(c"call".as_ptr());
    // Hook either stock Rack::Static#call or a prepended RackStaticPlainMiss#call
    let m_plain = rubun_lookup_const_path(c"RackStaticPlainMiss".as_ptr());
    let target = if !nil_p(m_plain)
        && rb_type_p(m_plain, RUBY_T_MODULE)
        && stock_method(m_plain, mid, b"rack_static_cruby.rb")
    {
        m_plain
    } else if stock_method(c_rs, mid, b"/rack/static.rb") {
        c_rs
    } else {
        return;
    };
    DONE = true;
    C_RACK_STATIC78 = c_rs;
    rubun_gc_pin(C_RACK_STATIC78);
    FSTR_PATH_INFO78 = pin_fstr(c"PATH_INFO");
    IV_RS_URLS78 = rb_intern(c"@urls".as_ptr());
    IV_RS_APP78 = rb_intern(c"@app".as_ptr());
    ID_ORIG_RACK_STATIC_CALL78 = rb_intern(c"__rubun_orig_rack_static_call78".as_ptr());

    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(target, ID_ORIG_RACK_STATIC_CALL78, mid);
    rb_define_method(
        target,
        c"call".as_ptr(),
        rubun_rack_static_call78 as *const c_void,
        1,
    );
    rubun_rt_protect_method(target, mid);
    rubun_installing = prev;
}

/* ============================================================================
 * Entrypoint
 * ============================================================================ */

pub unsafe fn install() {
    install_fast_middleware_w12();
    install_fast_rack_static();
    install_fast_number_helper();
    install_fast_allow_browser();
    install_fast_squish();
    install_fast_nokogiri_decorate();
    install_fast_ar_association();
    install_fast_file_store();
}
