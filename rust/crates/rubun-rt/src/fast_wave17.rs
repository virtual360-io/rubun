#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_wave17.rs — Wave 17 Generic Stdlib, Crypto, JSON, NumberHelper,
 *                  HeaderStore, ConditionalGet, ActiveRecord & Rack Cache Fastpaths
 *
 * 100% general Ruby / Rails / Rack runtime accelerations guarded by CRuby
 * method/const watchpoints and strict type/option checks:
 *
 *   1. Direct OpenSSL `libcrypto` dynamic C API (`dlsym` + pooled thread-local
 *      `EVP_CIPHER_CTX`): SHA-256, HMAC-SHA256/SHA1, AES-256-GCM encrypt/decrypt,
 *      lookup-table Base64, CSPRNG hex SID generation, and constant-time compare.
 *   2. Exact `u128` 3-significant-digit `number_to_human_size` (0 intermediate
 *      decimal strings, works on ActiveSupport::NumberHelper, ActionView::Helpers,
 *      and ActionView::ViewHelpers).
 *   3. `JSON.parse` empty-collection/scalar fastpath (`[]`, `{}`, `null`, `true`,
 *      `false`) + single-pass Rust JSON serializer (`ActiveSupport::JSON.encode` /
 *      `encode_without_escape` and `ActionController::JsonRender.encode` / `emit_json`).
 *   4. `ActiveRecord::Encryption.decrypt_column` 256-slot native LRU + instant `nil`
 *      bypass + `libcrypto` AES-256-GCM decrypt on miss.
 *   5. `ActionController::HeaderStore` ASCII case-insensitive `index_of`,
 *      `ActionController.rack_header_name`, and `ActionController::Base#commit_conditional_get!`.
 *   6. `ActiveRecord::Base.find_by` (single-column equality) & `.sum` (integer
 *      column) prepared-statement bypass when `_read_through_relation?` is false.
 *   7. Native Rust concurrent LRU for `ThrusterCache.call` & no-gzip bypass for
 *      `GzipCache.call`.
 */

use crate::core_rt::*;
use crate::fast_rails::fast_skipped;
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_uchar, c_uint, c_void, size_t};
use std::cell::RefCell;
use std::collections::HashMap;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

#[inline(always)]
unsafe fn const_ready(parent: VALUE, id: ID) -> bool {
    rb_const_defined_at(parent, id) != 0 && nil_p(rb_autoload_p(parent, id))
}

#[inline(always)]
unsafe fn rt_alias(klass: VALUE, new_id: ID, old_id: ID) {
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(klass, new_id, old_id);
    rubun_installing = prev;
}

/* ============================================================================
 * 1. Dynamic libcrypto Loader (macOS & Linux, Zero Extra Build/Link Deps)
 * ============================================================================ */

type FnSha256 = unsafe extern "C" fn(*const c_uchar, size_t, *mut c_uchar) -> *mut c_uchar;
type FnEvpMd = unsafe extern "C" fn() -> *const c_void;
type FnHmac = unsafe extern "C" fn(
    *const c_void,
    *const c_void,
    c_int,
    *const c_uchar,
    size_t,
    *mut c_uchar,
    *mut c_uint,
) -> *mut c_uchar;
type FnEvpCipher = unsafe extern "C" fn() -> *const c_void;
type FnCtxNew = unsafe extern "C" fn() -> *mut c_void;
type FnCtxReset = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnCtxFree = unsafe extern "C" fn(*mut c_void);
type FnCipherInit = unsafe extern "C" fn(
    *mut c_void,
    *const c_void,
    *const c_void,
    *const c_uchar,
    *const c_uchar,
) -> c_int;
type FnCipherUpdate =
    unsafe extern "C" fn(*mut c_void, *mut c_uchar, *mut c_int, *const c_uchar, c_int) -> c_int;
type FnCipherFinal = unsafe extern "C" fn(*mut c_void, *mut c_uchar, *mut c_int) -> c_int;
type FnCipherCtrl = unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut c_void) -> c_int;

const EVP_CTRL_GCM_SET_IVLEN: c_int = 0x9;
const EVP_CTRL_GCM_GET_TAG: c_int = 0x10;
const EVP_CTRL_GCM_SET_TAG: c_int = 0x11;

struct LibCrypto {
    sha256: Option<FnSha256>,
    evp_sha256: Option<FnEvpMd>,
    evp_sha1: Option<FnEvpMd>,
    hmac: Option<FnHmac>,
    evp_aes_256_gcm: Option<FnEvpCipher>,
    ctx_new: Option<FnCtxNew>,
    ctx_reset: Option<FnCtxReset>,
    ctx_free: Option<FnCtxFree>,
    enc_init: Option<FnCipherInit>,
    enc_update: Option<FnCipherUpdate>,
    enc_final: Option<FnCipherFinal>,
    dec_init: Option<FnCipherInit>,
    dec_update: Option<FnCipherUpdate>,
    dec_final: Option<FnCipherFinal>,
    ctx_ctrl: Option<FnCipherCtrl>,
}

unsafe impl Sync for LibCrypto {}
unsafe impl Send for LibCrypto {}

static LIBCRYPTO: OnceLock<LibCrypto> = OnceLock::new();

unsafe fn resolve_sym(handle: *mut c_void, name: &[u8]) -> *mut c_void {
    if !handle.is_null() {
        return libc::dlsym(handle, name.as_ptr() as *const c_char);
    }
    libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr() as *const c_char)
}

unsafe fn load_libcrypto_from_handle(handle: *mut c_void) -> LibCrypto {
    macro_rules! sym {
        ($name:literal, $ty:ty) => {{
            let p = resolve_sym(handle, $name);
            if p.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, $ty>(p))
            }
        }};
    }
    LibCrypto {
        sha256: sym!(b"SHA256\0", FnSha256),
        evp_sha256: sym!(b"EVP_sha256\0", FnEvpMd),
        evp_sha1: sym!(b"EVP_sha1\0", FnEvpMd),
        hmac: sym!(b"HMAC\0", FnHmac),
        evp_aes_256_gcm: sym!(b"EVP_aes_256_gcm\0", FnEvpCipher),
        ctx_new: sym!(b"EVP_CIPHER_CTX_new\0", FnCtxNew),
        ctx_reset: sym!(b"EVP_CIPHER_CTX_reset\0", FnCtxReset),
        ctx_free: sym!(b"EVP_CIPHER_CTX_free\0", FnCtxFree),
        enc_init: sym!(b"EVP_EncryptInit_ex\0", FnCipherInit),
        enc_update: sym!(b"EVP_EncryptUpdate\0", FnCipherUpdate),
        enc_final: sym!(b"EVP_EncryptFinal_ex\0", FnCipherFinal),
        dec_init: sym!(b"EVP_DecryptInit_ex\0", FnCipherInit),
        dec_update: sym!(b"EVP_DecryptUpdate\0", FnCipherUpdate),
        dec_final: sym!(b"EVP_DecryptFinal_ex\0", FnCipherFinal),
        ctx_ctrl: sym!(b"EVP_CIPHER_CTX_ctrl\0", FnCipherCtrl),
    }
}

/// 1-time NIST AES-256-GCM round-trip self-test so a stubbed/incompatible
/// system libcrypto (e.g. macOS dyld-cache LibreSSL) is NEVER accepted.
unsafe fn aes_256_gcm_selftest(lc: &LibCrypto) -> bool {
    let (
        Some(c_fn),
        Some(c_new),
        Some(c_reset),
        Some(c_free),
        Some(e_init),
        Some(e_upd),
        Some(e_fin),
        Some(d_init),
        Some(d_upd),
        Some(d_fin),
        Some(c_ctrl),
    ) = (
        lc.evp_aes_256_gcm,
        lc.ctx_new,
        lc.ctx_reset,
        lc.ctx_free,
        lc.enc_init,
        lc.enc_update,
        lc.enc_final,
        lc.dec_init,
        lc.dec_update,
        lc.dec_final,
        lc.ctx_ctrl,
    )
    else {
        return false;
    };
    let cipher = c_fn();
    if cipher.is_null() {
        return false;
    }
    let ctx = c_new();
    if ctx.is_null() {
        return false;
    }
    let key = [b'K'; 32];
    let iv = [b'I'; 12];
    let msg = b"hello world";
    const EXPECTED_TAG: [u8; 16] = [
        0xa9, 0x88, 0x8b, 0xe6, 0xed, 0x18, 0xdd, 0x54,
        0xb5, 0x7b, 0x80, 0x63, 0x89, 0x94, 0x68, 0x6f,
    ];
    let mut ct = [0u8; 32];
    let mut dec = [0u8; 32];
    let mut tag = [0u8; 16];
    let mut l1: c_int = 0;
    let mut l2: c_int = 0;
    let mut dl1: c_int = 0;
    let mut dl2: c_int = 0;
    let ok = e_init(ctx, cipher, ptr::null(), ptr::null(), ptr::null()) == 1
        && c_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, ptr::null_mut()) == 1
        && e_init(ctx, ptr::null(), ptr::null(), key.as_ptr(), iv.as_ptr()) == 1
        && e_upd(ctx, ct.as_mut_ptr(), &mut l1, msg.as_ptr(), msg.len() as c_int) == 1
        && e_fin(ctx, ct.as_mut_ptr().add(l1 as usize), &mut l2) == 1
        && (l1 + l2) as usize == msg.len()
        && c_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag.as_mut_ptr() as *mut c_void) == 1
        && tag == EXPECTED_TAG
        && c_reset(ctx) == 1
        && d_init(ctx, cipher, ptr::null(), ptr::null(), ptr::null()) == 1
        && c_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, ptr::null_mut()) == 1
        && d_init(ctx, ptr::null(), ptr::null(), key.as_ptr(), iv.as_ptr()) == 1
        && d_upd(ctx, dec.as_mut_ptr(), &mut dl1, ct.as_ptr(), msg.len() as c_int) == 1
        && c_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag.as_mut_ptr() as *mut c_void) == 1
        && d_fin(ctx, dec.as_mut_ptr().add(dl1 as usize), &mut dl2) == 1
        && (dl1 + dl2) as usize == msg.len()
        && &dec[..msg.len()] == msg;
    c_free(ctx);
    ok
}

fn libcrypto() -> &'static LibCrypto {
    LIBCRYPTO.get_or_init(|| unsafe {
        // Resolve ALL symbols from ONE single self-tested libcrypto image so macOS
        // never mixes dyld-cache LibreSSL with Ruby's OpenSSL libcrypto.3/4.dylib.
        let mut best_partial: Option<LibCrypto> = None;

        let probe = libc::dlsym(libc::RTLD_DEFAULT, b"EVP_CIPHER_CTX_new\0".as_ptr() as *const c_char);
        if !probe.is_null() {
            let mut info: libc::Dl_info = std::mem::zeroed();
            if libc::dladdr(probe, &mut info) != 0 && !info.dli_fname.is_null() {
                let h = libc::dlopen(info.dli_fname, libc::RTLD_LAZY | libc::RTLD_NOLOAD);
                if !h.is_null() {
                    let mut lc = load_libcrypto_from_handle(h);
                    if aes_256_gcm_selftest(&lc) {
                        return lc;
                    }
                    lc.evp_aes_256_gcm = None;
                    best_partial = Some(lc);
                }
            }
        }

        #[cfg(target_os = "macos")]
        let candidates: &[&[u8]] = &[
            b"libcrypto.4.dylib\0",
            b"libcrypto.3.dylib\0",
            b"/opt/homebrew/opt/openssl@4/lib/libcrypto.4.dylib\0",
            b"/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib\0",
            b"/opt/homebrew/lib/libcrypto.dylib\0",
            b"/usr/local/opt/openssl@4/lib/libcrypto.4.dylib\0",
            b"/usr/local/opt/openssl@3/lib/libcrypto.3.dylib\0",
            b"/usr/local/lib/libcrypto.dylib\0",
            b"libcrypto.dylib\0",
        ];
        #[cfg(not(target_os = "macos"))]
        let candidates: &[&[u8]] = &[
            b"libcrypto.so.3\0",
            b"libcrypto.so.1.1\0",
            b"libcrypto.so\0",
        ];
        for &c in candidates {
            let h = libc::dlopen(c.as_ptr() as *const c_char, libc::RTLD_LAZY | libc::RTLD_LOCAL);
            if !h.is_null() {
                let mut lc = load_libcrypto_from_handle(h);
                if aes_256_gcm_selftest(&lc) {
                    return lc;
                }
                if best_partial.is_none() {
                    lc.evp_aes_256_gcm = None;
                    best_partial = Some(lc);
                }
            }
        }

        best_partial.unwrap_or(LibCrypto {
            sha256: None,
            evp_sha256: None,
            evp_sha1: None,
            hmac: None,
            evp_aes_256_gcm: None,
            ctx_new: None,
            ctx_reset: None,
            ctx_free: None,
            enc_init: None,
            enc_update: None,
            enc_final: None,
            dec_init: None,
            dec_update: None,
            dec_final: None,
            ctx_ctrl: None,
        })
    })
}

struct PooledCipherCtx(*mut c_void);
impl Drop for PooledCipherCtx {
    fn drop(&mut self) {
        if !self.0.is_null() {
            if let Some(f) = libcrypto().ctx_free {
                unsafe { f(self.0) };
            }
        }
    }
}

struct HmacKey32Cache57 {
    valid: bool,
    key: [u8; 32],
    ipad_state: [u32; 8],
    opad_state: [u32; 8],
}

struct CsrfSecretCache57 {
    valid: bool,
    encoded_len: usize,
    encoded: [u8; 64],
    raw: [u8; 32],
}

thread_local! {
    static TL_CIPHER_CTX: RefCell<PooledCipherCtx> = RefCell::new(PooledCipherCtx(ptr::null_mut()));
    static TL_SCRATCH_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4096));
    static TL_SCRATCH_BUF2: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4096));
    static TL_CACHE_KEY_BUF: RefCell<String> = RefCell::new(String::with_capacity(256));
    static TL_HMAC_KEY32: RefCell<HmacKey32Cache57> = const {
        RefCell::new(HmacKey32Cache57 {
            valid: false,
            key: [0u8; 32],
            ipad_state: [0u32; 8],
            opad_state: [0u32; 8],
        })
    };
    static TL_CSRF_SECRET: RefCell<CsrfSecretCache57> = const {
        RefCell::new(CsrfSecretCache57 {
            valid: false,
            encoded_len: 0,
            encoded: [0u8; 64],
            raw: [0u8; 32],
        })
    };
}

pub(crate) const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[inline]
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        let j = i * 4;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[inline]
pub(crate) fn sha256_finish_from(mut state: [u32; 8], prefix_bytes: u64, msg: &[u8]) -> [u8; 32] {
    let mut off = 0usize;
    let len = msg.len();
    while off + 64 <= len {
        let blk: &[u8; 64] = msg[off..off + 64].try_into().unwrap();
        sha256_compress(&mut state, blk);
        off += 64;
    }
    let rem = len - off;
    let mut last = [0u8; 64];
    last[..rem].copy_from_slice(&msg[off..]);
    last[rem] = 0x80;
    if rem >= 56 {
        sha256_compress(&mut state, &last);
        last = [0u8; 64];
    }
    let bit_len = (prefix_bytes + (len as u64)).wrapping_mul(8);
    last[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &last);
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
    }
    out
}

/// Precomputed-key pure-Rust HMAC-SHA256 for 32-byte keys (zero mallocs, zero FFI,
/// and 2x fewer SHA-256 compressions when the same session secret signs many forms).
#[inline]
fn hmac_sha256_key32_cached(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let (ipad_state, opad_state) = TL_HMAC_KEY32.with(|cell| {
        let mut c = cell.borrow_mut();
        if !c.valid || c.key != *key {
            let mut ipad = [0x36u8; 64];
            let mut opad = [0x5cu8; 64];
            for i in 0..32 {
                ipad[i] ^= key[i];
                opad[i] ^= key[i];
            }
            let mut ist = SHA256_H0;
            let mut ost = SHA256_H0;
            sha256_compress(&mut ist, &ipad);
            sha256_compress(&mut ost, &opad);
            c.key = *key;
            c.ipad_state = ist;
            c.opad_state = ost;
            c.valid = true;
        }
        (c.ipad_state, c.opad_state)
    });
    let inner = sha256_finish_from(ipad_state, 64, msg);
    sha256_finish_from(opad_state, 64, &inner)
}

#[inline]
unsafe fn sha256_raw(data: &[u8]) -> Option<[u8; 32]> {
    let f = libcrypto().sha256?;
    let mut out = [0u8; 32];
    let p = f(data.as_ptr(), data.len(), out.as_mut_ptr());
    if p.is_null() { None } else { Some(out) }
}

#[inline]
pub(crate) fn bytes_to_hex(src: &[u8], dst: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = HEX[(b >> 4) as usize];
        dst[i * 2 + 1] = HEX[(b & 0xf) as usize];
    }
}

#[inline]
unsafe fn hmac_raw(sha256: bool, key: &[u8], data: &[u8]) -> Option<(usize, [u8; 32])> {
    let lc = libcrypto();
    let hmac_fn = lc.hmac?;
    let md_fn = if sha256 { lc.evp_sha256? } else { lc.evp_sha1? };
    let md = md_fn();
    if md.is_null() {
        return None;
    }
    let mut out = [0u8; 32];
    let mut out_len: c_uint = 0;
    let p = hmac_fn(
        md,
        key.as_ptr() as *const c_void,
        key.len() as c_int,
        data.as_ptr(),
        data.len(),
        out.as_mut_ptr(),
        &mut out_len,
    );
    if p.is_null() { None } else { Some((out_len as usize, out)) }
}

unsafe fn aes_256_gcm_encrypt_into(key: &[u8], iv: &[u8], plain: &[u8], out: &mut Vec<u8>) -> bool {
    if key.len() != 32 || iv.len() != 12 {
        return false;
    }
    let lc = libcrypto();
    let (Some(c_fn), Some(c_new), Some(c_reset), Some(c_init), Some(c_upd), Some(c_fin), Some(c_ctrl)) = (
        lc.evp_aes_256_gcm,
        lc.ctx_new,
        lc.ctx_reset,
        lc.enc_init,
        lc.enc_update,
        lc.enc_final,
        lc.ctx_ctrl,
    ) else {
        return false;
    };
    let cipher = c_fn();
    if cipher.is_null() {
        return false;
    }
    TL_CIPHER_CTX.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.0.is_null() {
            guard.0 = c_new();
            if guard.0.is_null() {
                return false;
            }
        } else if c_reset(guard.0) != 1 {
            return false;
        }
        let ctx = guard.0;
        if c_init(ctx, cipher, ptr::null(), ptr::null(), ptr::null()) != 1 {
            return false;
        }
        if c_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv.len() as c_int, ptr::null_mut()) != 1 {
            return false;
        }
        if c_init(ctx, ptr::null(), ptr::null(), key.as_ptr(), iv.as_ptr()) != 1 {
            return false;
        }
        out.clear();
        out.resize(plain.len() + 32, 0);
        let mut len1: c_int = 0;
        if !plain.is_empty() {
            if c_upd(ctx, out.as_mut_ptr(), &mut len1, plain.as_ptr(), plain.len() as c_int) != 1 {
                return false;
            }
        }
        let mut len2: c_int = 0;
        if c_fin(ctx, out.as_mut_ptr().add(len1 as usize), &mut len2) != 1 {
            return false;
        }
        let ct_len = (len1 + len2) as usize;
        let mut tag = [0u8; 16];
        if c_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag.as_mut_ptr() as *mut c_void) != 1 {
            return false;
        }
        out.truncate(ct_len);
        out.extend_from_slice(&tag);
        true
    })
}

// Returns Some(Ok(plain)) on success, Some(Err(())) on auth failure, None if libcrypto unavailable
unsafe fn aes_256_gcm_decrypt_bytes(key: &[u8], iv: &[u8], ct: &[u8], tag: &[u8]) -> Option<Result<Vec<u8>, ()>> {
    if key.len() != 32 || iv.len() != 12 || tag.len() != 16 {
        return Some(Err(()));
    }
    let lc = libcrypto();
    let (Some(c_fn), Some(c_new), Some(c_reset), Some(c_init), Some(c_upd), Some(c_fin), Some(c_ctrl)) = (
        lc.evp_aes_256_gcm,
        lc.ctx_new,
        lc.ctx_reset,
        lc.dec_init,
        lc.dec_update,
        lc.dec_final,
        lc.ctx_ctrl,
    ) else {
        return None;
    };
    let cipher = c_fn();
    if cipher.is_null() {
        return None;
    }
    TL_CIPHER_CTX.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.0.is_null() {
            guard.0 = c_new();
            if guard.0.is_null() {
                return None;
            }
        } else if c_reset(guard.0) != 1 {
            return None;
        }
        let ctx = guard.0;
        if c_init(ctx, cipher, ptr::null(), ptr::null(), ptr::null()) != 1 {
            return None;
        }
        if c_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv.len() as c_int, ptr::null_mut()) != 1 {
            return None;
        }
        if c_init(ctx, ptr::null(), ptr::null(), key.as_ptr(), iv.as_ptr()) != 1 {
            return None;
        }
        let mut out = vec![0u8; ct.len() + 16];
        let mut len1: c_int = 0;
        if !ct.is_empty() {
            if c_upd(ctx, out.as_mut_ptr(), &mut len1, ct.as_ptr(), ct.len() as c_int) != 1 {
                return Some(Err(()));
            }
        }
        let mut tag_copy = [0u8; 16];
        tag_copy.copy_from_slice(tag);
        if c_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_copy.as_mut_ptr() as *mut c_void) != 1 {
            return Some(Err(()));
        }
        let mut len2: c_int = 0;
        if c_fin(ctx, out.as_mut_ptr().add(len1 as usize), &mut len2) != 1 {
            return Some(Err(()));
        }
        out.truncate((len1 + len2) as usize);
        Some(Ok(out))
    })
}

/* ── Base64 Lookup Tables ────────────────────────────────────────────────── */

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_encode_into(src: &[u8], tbl: &[u8; 64], pad: bool, out: &mut Vec<u8>) {
    let n = src.len();
    out.reserve(((n + 2) / 3) * 4);
    let mut i = 0usize;
    while i + 3 <= n {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | (src[i + 2] as u32);
        out.push(tbl[((v >> 18) & 0x3f) as usize]);
        out.push(tbl[((v >> 12) & 0x3f) as usize]);
        out.push(tbl[((v >> 6) & 0x3f) as usize]);
        out.push(tbl[(v & 0x3f) as usize]);
        i += 3;
    }
    let rem = n - i;
    if rem == 1 {
        let v = (src[i] as u32) << 16;
        out.push(tbl[((v >> 18) & 0x3f) as usize]);
        out.push(tbl[((v >> 12) & 0x3f) as usize]);
        if pad {
            out.push(b'=');
            out.push(b'=');
        }
    } else if rem == 2 {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8);
        out.push(tbl[((v >> 18) & 0x3f) as usize]);
        out.push(tbl[((v >> 12) & 0x3f) as usize]);
        out.push(tbl[((v >> 6) & 0x3f) as usize]);
        if pad {
            out.push(b'=');
        }
    }
}

#[inline(always)]
fn b64_dec_byte(c: u8, urlsafe: bool) -> u8 {
    match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' if !urlsafe => 62,
        b'/' if !urlsafe => 63,
        b'-' if urlsafe => 62,
        b'_' if urlsafe => 63,
        _ => 0xff,
    }
}

fn b64_decode_strict_into(src: &[u8], urlsafe: bool, allow_unpadded: bool, out: &mut Vec<u8>) -> bool {
    let mut n = src.len();
    if n == 0 {
        return true;
    }
    if !allow_unpadded && (n & 3) != 0 {
        return false;
    }
    let mut pad = 0usize;
    if src[n - 1] == b'=' {
        pad += 1;
        n -= 1;
        if n > 0 && src[n - 1] == b'=' {
            pad += 1;
            n -= 1;
        }
        if (n + pad) & 3 != 0 {
            return false;
        }
    } else if (n & 3) == 1 {
        return false;
    }
    out.reserve((n * 3) / 4 + 3);
    let mut i = 0usize;
    while i + 4 <= n {
        let a = b64_dec_byte(src[i], urlsafe);
        let b = b64_dec_byte(src[i + 1], urlsafe);
        let c = b64_dec_byte(src[i + 2], urlsafe);
        let d = b64_dec_byte(src[i + 3], urlsafe);
        if (a | b | c | d) == 0xff {
            return false;
        }
        let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((v >> 16) & 0xff) as u8);
        out.push(((v >> 8) & 0xff) as u8);
        out.push((v & 0xff) as u8);
        i += 4;
    }
    let rem = n - i;
    if rem == 2 {
        let a = b64_dec_byte(src[i], urlsafe);
        let b = b64_dec_byte(src[i + 1], urlsafe);
        if (a | b) == 0xff || (b & 0x0f) != 0 {
            return false;
        }
        out.push((a << 2) | (b >> 4));
    } else if rem == 3 {
        let a = b64_dec_byte(src[i], urlsafe);
        let b = b64_dec_byte(src[i + 1], urlsafe);
        let c = b64_dec_byte(src[i + 2], urlsafe);
        if (a | b | c) == 0xff || (c & 0x03) != 0 {
            return false;
        }
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
    }
    true
}

/* ── SHA-256 / Base64 / MessageDigest / CookieStore / MessageEncryptor Hooks ─ */

static mut ID_ORIG_BODY_SHA256: ID = 0;
static mut ID_ORIG_DIGEST_SHA256_HEX: ID = 0;
static mut ID_ORIG_DIGEST_SHA256_RAW: ID = 0;
static mut ID_ORIG_B64_STRICT_ENC: ID = 0;
static mut ID_ORIG_B64_URL_ENC: ID = 0;
static mut ID_ORIG_B64_URL_NOPAD: ID = 0;
static mut ID_ORIG_B64_STRICT_DEC: ID = 0;
static mut ID_ORIG_B64_URL_DEC: ID = 0;
static mut ID_ORIG_MD_HMAC_256: ID = 0;
static mut ID_ORIG_MD_HMAC_256_HEX: ID = 0;
static mut ID_ORIG_MD_HMAC_1_HEX: ID = 0;
static mut ID_ORIG_MD_GCM_ENC: ID = 0;
static mut ID_ORIG_MD_GCM_DEC: ID = 0;
static mut ID_ORIG_MD_RAND: ID = 0;
static mut ID_ORIG_MD_SEC_CMP: ID = 0;
static mut ID_ORIG_CS_GEN_SID: ID = 0;

unsafe extern "C" fn rubun_body_sha256_hex(self_val: VALUE, body: VALUE) -> VALUE {
    if !special_const_p(body) && rb_type_p(body, RUBY_T_STRING) {
        let slice = std::slice::from_raw_parts(rstring_ptr(body), rstring_len(body) as usize);
        if let Some(dig) = sha256_raw(slice) {
            let mut hex = [0u8; 64];
            bytes_to_hex(&dig, &mut hex);
            return rb_usascii_str_new(hex.as_ptr() as *const c_char, 64);
        }
    }
    rb_funcallv(self_val, ID_ORIG_BODY_SHA256, 1, &body)
}

unsafe extern "C" fn rubun_digest_sha256_hexdigest(argc: c_int, argv: *mut VALUE, _self_val: VALUE) -> VALUE {
    if argc == 1 && rb_keyword_given_p() == 0 && exact_str_p(*argv) {
        let s = *argv;
        let slice = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        if let Some(dig) = sha256_raw(slice) {
            let mut hex = [0u8; 64];
            bytes_to_hex(&dig, &mut hex);
            return rb_usascii_str_new(hex.as_ptr() as *const c_char, 64);
        }
    }
    rb_call_super_kw(argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_digest_sha256_digest(argc: c_int, argv: *mut VALUE, _self_val: VALUE) -> VALUE {
    if argc == 1 && rb_keyword_given_p() == 0 && exact_str_p(*argv) {
        let s = *argv;
        let slice = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        if let Some(dig) = sha256_raw(slice) {
            return rb_str_new(dig.as_ptr() as *const c_char, 32);
        }
    }
    rb_call_super_kw(argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_b64_strict_encode64(self_val: VALUE, bin: VALUE) -> VALUE {
    if exact_str_p(bin) {
        let slice = std::slice::from_raw_parts(rstring_ptr(bin), rstring_len(bin) as usize);
        return TL_SCRATCH_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            b64_encode_into(slice, B64_STD, true, &mut buf);
            rb_usascii_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long)
        });
    }
    rb_funcallv(self_val, ID_ORIG_B64_STRICT_ENC, 1, &bin)
}

unsafe extern "C" fn rubun_b64_urlsafe_encode64_nopad(self_val: VALUE, bin: VALUE) -> VALUE {
    if exact_str_p(bin) {
        let slice = std::slice::from_raw_parts(rstring_ptr(bin), rstring_len(bin) as usize);
        return TL_SCRATCH_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            b64_encode_into(slice, B64_URL, false, &mut buf);
            rb_usascii_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long)
        });
    }
    rb_funcallv(self_val, ID_ORIG_B64_URL_NOPAD, 1, &bin)
}

static mut SYM_PADDING: VALUE = QNIL;

unsafe extern "C" fn rubun_b64_urlsafe_encode64(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 && rb_keyword_given_p() == 0 && exact_str_p(*argv) {
        let s = *argv;
        let slice = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        return TL_SCRATCH_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            b64_encode_into(slice, B64_URL, true, &mut buf);
            rb_usascii_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long)
        });
    }
    if argc == 2 && rb_keyword_given_p() != 0 && exact_str_p(*argv) {
        let kw = *argv.add(1);
        if exact_hash_p(kw) && rhash_size(kw) == 1 && !nil_p(SYM_PADDING) {
            let pv = rb_hash_lookup2(kw, SYM_PADDING, QUNDEF);
            if pv != QUNDEF {
                let s = *argv;
                let slice = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
                let pad = rtest(pv);
                return TL_SCRATCH_BUF.with(|cell| {
                    let mut buf = cell.borrow_mut();
                    buf.clear();
                    b64_encode_into(slice, B64_URL, pad, &mut buf);
                    rb_usascii_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long)
                });
            }
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_B64_URL_ENC, argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_b64_strict_decode64(self_val: VALUE, str_v: VALUE) -> VALUE {
    if exact_str_p(str_v) {
        let slice = std::slice::from_raw_parts(rstring_ptr(str_v), rstring_len(str_v) as usize);
        let decoded = TL_SCRATCH_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            if b64_decode_strict_into(slice, false, false, &mut buf) {
                Some(rb_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long))
            } else {
                None
            }
        });
        if let Some(res) = decoded {
            return res;
        }
    }
    rb_funcallv(self_val, ID_ORIG_B64_STRICT_DEC, 1, &str_v)
}

unsafe extern "C" fn rubun_b64_urlsafe_decode64(self_val: VALUE, str_v: VALUE) -> VALUE {
    if exact_str_p(str_v) {
        let slice = std::slice::from_raw_parts(rstring_ptr(str_v), rstring_len(str_v) as usize);
        let decoded = TL_SCRATCH_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            if b64_decode_strict_into(slice, true, true, &mut buf) {
                Some(rb_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long))
            } else {
                None
            }
        });
        if let Some(res) = decoded {
            return res;
        }
    }
    rb_funcallv(self_val, ID_ORIG_B64_URL_DEC, 1, &str_v)
}

unsafe extern "C" fn rubun_md_hmac_sha256(self_val: VALUE, key: VALUE, msg: VALUE) -> VALUE {
    if exact_str_p(key) && exact_str_p(msg) {
        let kb = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        let mb = std::slice::from_raw_parts(rstring_ptr(msg), rstring_len(msg) as usize);
        if let Some((len, dig)) = hmac_raw(true, kb, mb) {
            return rb_str_new(dig.as_ptr() as *const c_char, len as c_long);
        }
    }
    let av = [key, msg];
    rb_funcallv(self_val, ID_ORIG_MD_HMAC_256, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_md_hmac_sha256_hex(self_val: VALUE, key: VALUE, msg: VALUE) -> VALUE {
    if exact_str_p(key) && exact_str_p(msg) {
        let kb = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        let mb = std::slice::from_raw_parts(rstring_ptr(msg), rstring_len(msg) as usize);
        if let Some((len, dig)) = hmac_raw(true, kb, mb) {
            let mut hex = [0u8; 64];
            bytes_to_hex(&dig[..len], &mut hex[..len * 2]);
            return rb_str_new(hex.as_ptr() as *const c_char, (len * 2) as c_long);
        }
    }
    let av = [key, msg];
    rb_funcallv(self_val, ID_ORIG_MD_HMAC_256_HEX, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_md_hmac_sha1_hex(self_val: VALUE, key: VALUE, msg: VALUE) -> VALUE {
    if exact_str_p(key) && exact_str_p(msg) {
        let kb = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        let mb = std::slice::from_raw_parts(rstring_ptr(msg), rstring_len(msg) as usize);
        if let Some((len, dig)) = hmac_raw(false, kb, mb) {
            let mut hex = [0u8; 64];
            bytes_to_hex(&dig[..len], &mut hex[..len * 2]);
            return rb_str_new(hex.as_ptr() as *const c_char, (len * 2) as c_long);
        }
    }
    let av = [key, msg];
    rb_funcallv(self_val, ID_ORIG_MD_HMAC_1_HEX, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_md_gcm_encrypt(self_val: VALUE, key: VALUE, iv: VALUE, plain: VALUE) -> VALUE {
    if exact_str_p(key) && exact_str_p(iv) && exact_str_p(plain) {
        let kb = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        let ib = std::slice::from_raw_parts(rstring_ptr(iv), rstring_len(iv) as usize);
        let pb = std::slice::from_raw_parts(rstring_ptr(plain), rstring_len(plain) as usize);
        let res = TL_SCRATCH_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            if aes_256_gcm_encrypt_into(kb, ib, pb, &mut buf) {
                Some(rb_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long))
            } else {
                None
            }
        });
        if let Some(r) = res {
            return r;
        }
    }
    let av = [key, iv, plain];
    rb_funcallv(self_val, ID_ORIG_MD_GCM_ENC, 3, av.as_ptr())
}

unsafe extern "C" fn rubun_md_gcm_decrypt(
    self_val: VALUE,
    key: VALUE,
    iv: VALUE,
    ct: VALUE,
    tag: VALUE,
) -> VALUE {
    if exact_str_p(key) && exact_str_p(iv) && exact_str_p(ct) && exact_str_p(tag) {
        let kb = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        let ib = std::slice::from_raw_parts(rstring_ptr(iv), rstring_len(iv) as usize);
        let cb = std::slice::from_raw_parts(rstring_ptr(ct), rstring_len(ct) as usize);
        let tb = std::slice::from_raw_parts(rstring_ptr(tag), rstring_len(tag) as usize);
        if let Some(dec) = aes_256_gcm_decrypt_bytes(kb, ib, cb, tb) {
            return match dec {
                Ok(plain) => rb_str_new(plain.as_ptr() as *const c_char, plain.len() as c_long),
                Err(()) => rb_utf8_str_new(c"".as_ptr(), 0),
            };
        }
    }
    let av = [key, iv, ct, tag];
    rb_funcallv(self_val, ID_ORIG_MD_GCM_DEC, 4, av.as_ptr())
}

unsafe extern "C" fn rubun_md_secure_random_bytes(self_val: VALUE, n_v: VALUE) -> VALUE {
    if fixnum_p(n_v) {
        let n = fix2long(n_v);
        if n >= 0 && n <= 256 {
            let mut buf = [0u8; 256];
            if n == 0 || rubun_shim_csprng_pooled(buf.as_mut_ptr(), n as usize) == 0 {
                return rb_str_new(buf.as_ptr() as *const c_char, n as c_long);
            }
        }
    }
    rb_funcallv(self_val, ID_ORIG_MD_RAND, 1, &n_v)
}

unsafe extern "C" fn rubun_md_secure_compare(self_val: VALUE, a: VALUE, b: VALUE) -> VALUE {
    if exact_str_p(a) && exact_str_p(b) {
        let la = rstring_len(a) as usize;
        let lb = rstring_len(b) as usize;
        if la != lb {
            return QFALSE;
        }
        let pa = rstring_ptr(a);
        let pb = rstring_ptr(b);
        let mut diff: u8 = 0;
        for i in 0..la {
            // Volatile loads + black_box prevent LLVM from transforming constant-time XOR loop into early-exit memcmp.
            let ba = ptr::read_volatile(pa.add(i));
            let bb = ptr::read_volatile(pb.add(i));
            diff |= ba ^ bb;
        }
        return if std::hint::black_box(diff) == 0 { QTRUE } else { QFALSE };
    }
    let av = [a, b];
    rb_funcallv(self_val, ID_ORIG_MD_SEC_CMP, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_cookiestore_generate_sid(self_val: VALUE) -> VALUE {
    let mut raw = [0u8; 16];
    if rubun_shim_csprng_pooled(raw.as_mut_ptr(), 16) == 0 {
        let mut hex = [0u8; 32];
        bytes_to_hex(&raw, &mut hex);
        return rb_utf8_str_new(hex.as_ptr() as *const c_char, 32);
    }
    rb_funcallv(self_val, ID_ORIG_CS_GEN_SID, 0, ptr::null())
}

/* ============================================================================
 * 2. Exact u128 3-Significant-Digit `number_to_human_size`
 * ============================================================================ */

static mut ID_ORIG_AS_NH_SIZE: ID = 0;
static mut ID_ORIG_AV_VH_SIZE: ID = 0;
static mut ID_ORIG_AV_NH_SIZE: ID = 0;
static mut ID_ORIG_AV_NH_INST_SIZE: ID = 0;
static mut M_I18N: VALUE = QNIL;
static mut ID_I18N_LOCALE: ID = 0;
static mut SYM_EN: VALUE = QNIL;

#[inline]
unsafe fn is_default_en_locale() -> bool {
    if !nil_p(M_I18N) {
        let loc = rb_funcallv(M_I18N, ID_I18N_LOCALE, 0, ptr::null());
        if loc != SYM_EN {
            return false;
        }
    }
    true
}

// Formats non-negative u64 `n` with exact Rails default storage units
// (precision: 3, significant: true, strip_insignificant_zeros: true, half-up rounding).
fn format_human_size_default(n: u64, out: &mut [u8; 48]) -> usize {
    use std::io::Write;
    let mut cur = std::io::Cursor::new(&mut out[..]);
    if n == 1 {
        let _ = cur.write_all(b"1 Byte");
        return cur.position() as usize;
    }
    if n < 1024 {
        let _ = write!(cur, "{} Bytes", n);
        return cur.position() as usize;
    }
    const UNITS: [&str; 8] = ["Bytes", "KB", "MB", "GB", "TB", "PB", "EB", "ZB"];
    // Find largest exp in 1..=6 (u64::MAX < 1024^7 = 16 EB) where n >= 1024^exp
    let mut exp: usize = 1;
    let mut div: u128 = 1024;
    while exp < 6 && (n as u128) >= div * 1024 {
        div *= 1024;
        exp += 1;
    }
    // Value is v = n / div, with 1 <= v < 1024 (for exp < 6) or < 16384 (for exp == 6).
    let nv = n as u128;
    let int_part = nv / div;
    if int_part < 10 {
        // 1 integer digit -> 2 fractional digits (3 significant digits total)
        let scaled = (nv * 200 + div) / (2 * div); // exact half-up rounding of (n / div) * 100
        let ip = scaled / 100;
        let fp = scaled % 100;
        if fp == 0 {
            let _ = write!(cur, "{} {}", ip, UNITS[exp]);
        } else if fp % 10 == 0 {
            let _ = write!(cur, "{}.{} {}", ip, fp / 10, UNITS[exp]);
        } else {
            let _ = write!(cur, "{}.{:02} {}", ip, fp, UNITS[exp]);
        }
    } else if int_part < 100 {
        // 2 integer digits -> 1 fractional digit (3 significant digits total)
        let scaled = (nv * 20 + div) / (2 * div); // exact half-up rounding of (n / div) * 10
        let ip = scaled / 10;
        let fp = scaled % 10;
        if fp == 0 {
            let _ = write!(cur, "{} {}", ip, UNITS[exp]);
        } else {
            let _ = write!(cur, "{}.{} {}", ip, fp, UNITS[exp]);
        }
    } else if int_part < 1000 {
        // 3 integer digits -> 0 fractional digits
        let rounded = (nv * 2 + div) / (2 * div);
        let _ = write!(cur, "{} {}", rounded, UNITS[exp]);
    } else {
        // 4 integer digits (1000..=1023, e.g. 1048575 -> 1023.999 -> 1020 KB) -> round to nearest 10
        let rounded_tens = (nv * 2 + div * 10) / (2 * div * 10);
        let _ = write!(cur, "{} {}", rounded_tens * 10, UNITS[exp]);
    }
    cur.position() as usize
}

#[inline]
unsafe fn try_fast_human_size(argc: c_int, argv: *mut VALUE) -> Option<VALUE> {
    if argc < 1 || argc > 2 {
        return None;
    }
    let num = *argv;
    if !fixnum_p(num) {
        return None;
    }
    let val = fix2long(num);
    if val < 0 {
        return None;
    }
    if argc == 2 {
        let opts = *argv.add(1);
        if !exact_hash_p(opts) || rhash_size(opts) != 0 {
            return None;
        }
    }
    if !is_default_en_locale() {
        return None;
    }
    let mut buf = [0u8; 48];
    let len = format_human_size_default(val as u64, &mut buf);
    Some(rb_utf8_str_new(buf.as_ptr() as *const c_char, len as c_long))
}

unsafe extern "C" fn rubun_as_nh_size(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rb_keyword_given_p() == 0 {
        if let Some(v) = try_fast_human_size(argc, argv) {
            return v;
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_AS_NH_SIZE, argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_av_vh_size(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rb_keyword_given_p() == 0 {
        if let Some(v) = try_fast_human_size(argc, argv) {
            return v;
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_AV_VH_SIZE, argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_av_nh_size(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rb_keyword_given_p() == 0 {
        if let Some(v) = try_fast_human_size(argc, argv) {
            return v;
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_AV_NH_SIZE, argc, argv, rb_pass_called_keywords())
}

/* ============================================================================
 * 3. JSON.parse Empty Fastpath + Single-Pass Rust JSON Serializer
 * ============================================================================ */

static mut ID_ORIG_JSON_PARSE: ID = 0;
static mut ID_ORIG_AS_JSON_ENCODE: ID = 0;
static mut ID_ORIG_AS_JSON_ENCODE_NOESC: ID = 0;
static mut ID_ORIG_AC_JR_ENCODE: ID = 0;
static mut ID_ORIG_AC_JR_ENCODE_ESC: ID = 0;
static mut ID_ORIG_AC_JR_ENCODE_RAW: ID = 0;
static mut ID_ORIG_AC_JR_EMIT: ID = 0;
static mut SYM_ESCAPE_OPT: VALUE = QNIL;
static mut M_RAILS_JR: VALUE = QNIL;
static mut ID_RAILS_APP_JR: ID = 0;
static mut ID_AC_ESC_JSON_RESP: ID = 0;
static mut ID_AS_ESC_HTML_JSON: ID = 0;
static mut ID_AS_ESC_JS_JSON: ID = 0;

unsafe extern "C" fn rubun_json_parse_fast(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 && rb_keyword_given_p() == 0 && exact_str_p(*argv) {
        let s = *argv;
        let len = rstring_len(s) as usize;
        if len <= 5 {
            let b = std::slice::from_raw_parts(rstring_ptr(s), len);
            match b {
                b"[]" => return rb_ary_new(),
                b"{}" => return rb_hash_new(),
                b"null" => return QNIL,
                b"true" => return QTRUE,
                b"false" => return QFALSE,
                _ => {}
            }
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_JSON_PARSE, argc, argv, rb_pass_called_keywords())
}

#[inline]
unsafe fn jr_rails_app() -> VALUE {
    if nil_p(M_RAILS_JR) {
        let id_r = rb_intern(c"Rails".as_ptr());
        if const_ready(rb_cObject, id_r) {
            let m = rb_const_get_at(rb_cObject, id_r);
            if rb_type_p(m, RUBY_T_MODULE) {
                M_RAILS_JR = m;
                rubun_gc_pin(m);
            }
        }
    }
    if !nil_p(M_RAILS_JR) && rb_respond_to(M_RAILS_JR, ID_RAILS_APP_JR) != 0 {
        return rb_funcallv(M_RAILS_JR, ID_RAILS_APP_JR, 0, ptr::null());
    }
    QNIL
}

#[inline]
unsafe fn jr_escape_flags(escape: bool) -> (bool, bool) {
    if !escape {
        return (false, false);
    }
    let app = jr_rails_app();
    if nil_p(app) {
        return (true, true);
    }
    let esc_html = if rb_respond_to(app, ID_AS_ESC_HTML_JSON) != 0 {
        rtest(rb_funcallv(app, ID_AS_ESC_HTML_JSON, 0, ptr::null()))
    } else {
        true
    };
    let esc_js = if rb_respond_to(app, ID_AS_ESC_JS_JSON) != 0 {
        rtest(rb_funcallv(app, ID_AS_ESC_JS_JSON, 0, ptr::null()))
    } else {
        true
    };
    (esc_html, esc_js)
}

unsafe extern "C" fn rubun_as_json_encode(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rb_keyword_given_p() == 0 && (argc == 1 || argc == 2) {
        let val = *argv;
        let esc_opt = if argc == 1 {
            Some(true)
        } else {
            let opts = *argv.add(1);
            if nil_p(opts) || (exact_hash_p(opts) && rhash_size(opts) == 0) {
                Some(true)
            } else if exact_hash_p(opts) && rhash_size(opts) == 1 && !nil_p(SYM_ESCAPE_OPT) {
                let ev = rb_hash_lookup2(opts, SYM_ESCAPE_OPT, QUNDEF);
                if ev == QFALSE {
                    Some(false)
                } else if ev != QUNDEF {
                    Some(true)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(esc_html) = esc_opt {
            // Standalone ActiveSupport::JSON.encode escapes <, >, & only (not \u2028/\u2029),
            // turns non-finite Floats to null, and defers custom to_json objects to Ruby.
            let r = crate::fast_rails::rubun_simd_json_encode_generic(
                val, esc_html, false, 3, true, false, true,
            );
            if r != QUNDEF {
                return r;
            }
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_AS_JSON_ENCODE, argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_as_json_encode_noesc(self_val: VALUE, val: VALUE) -> VALUE {
    let r = crate::fast_rails::rubun_simd_json_encode_generic(
        val, false, false, 3, true, false, true,
    );
    if r != QUNDEF {
        return r;
    }
    rb_funcallv(self_val, ID_ORIG_AS_JSON_ENCODE_NOESC, 1, &val)
}

unsafe extern "C" fn rubun_ac_jr_encode(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rb_keyword_given_p() == 0 && (argc == 1 || argc == 2) {
        let val = *argv;
        let esc = if argc == 2 {
            rtest(*argv.add(1))
        } else {
            let app = jr_rails_app();
            if !nil_p(app) && rb_respond_to(app, ID_AC_ESC_JSON_RESP) != 0 {
                rtest(rb_funcallv(app, ID_AC_ESC_JSON_RESP, 0, ptr::null()))
            } else {
                true
            }
        };
        let (esc_html, esc_js) = jr_escape_flags(esc);
        let r = crate::fast_rails::rubun_simd_json_encode_generic(
            val, esc_html, esc_js, 3, true, true, true,
        );
        if r != QUNDEF {
            return r;
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_AC_JR_ENCODE, argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn rubun_ac_jr_encode_esc(self_val: VALUE, val: VALUE) -> VALUE {
    let (esc_html, esc_js) = jr_escape_flags(true);
    let r = crate::fast_rails::rubun_simd_json_encode_generic(
        val, esc_html, esc_js, 3, true, true, true,
    );
    if r != QUNDEF {
        return r;
    }
    rb_funcallv(self_val, ID_ORIG_AC_JR_ENCODE_ESC, 1, &val)
}

unsafe extern "C" fn rubun_ac_jr_encode_raw(self_val: VALUE, val: VALUE) -> VALUE {
    let r = crate::fast_rails::rubun_simd_json_encode_generic(
        val, false, false, 3, true, true, true,
    );
    if r != QUNDEF {
        return r;
    }
    rb_funcallv(self_val, ID_ORIG_AC_JR_ENCODE_RAW, 1, &val)
}

unsafe extern "C" fn rubun_ac_jr_emit(self_val: VALUE, val: VALUE) -> VALUE {
    let r = crate::fast_rails::rubun_simd_json_encode_generic(
        val, false, false, 3, false, false, true,
    );
    if r != QUNDEF {
        return r;
    }
    rb_funcallv(self_val, ID_ORIG_AC_JR_EMIT, 1, &val)
}

static mut ID_ORIG_AC_JR_BODY57: ID = 0;

unsafe extern "C" fn rubun_ac_jr_body57(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rb_keyword_given_p() == 0 && (argc == 1 || argc == 2) {
        let val = *argv;
        if !special_const_p(val) && rb_type_p(val, RUBY_T_STRING) {
            return val;
        }
        return rubun_ac_jr_encode(argc, argv, self_val);
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_AC_JR_BODY57, argc, argv, rb_pass_called_keywords())
}

/* ============================================================================
 * 4. ActiveRecord::Encryption.decrypt_column — Instant nil + 256-Slot LRU Cache
 * ============================================================================ */

static mut ID_ORIG_ARE_DECRYPT_COL: ID = 0;

struct EncLruSlot {
    hash: u64,
    key_fp: u64,
    det: bool,
    allow_plain: bool,
    const_ep: u64,
    enc_idx: c_int,
    raw: Vec<u8>,
    plain: Vec<u8>,
}

impl Drop for EncLruSlot {
    fn drop(&mut self) {
        // Zeroize cached plaintext bytes on eviction/drop.
        for b in &mut self.plain {
            unsafe { ptr::write_volatile(b as *mut u8, 0) };
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

const ENC_LRU_CAP: usize = 256;
// CRuby holds the GVL on every C-ext entry; no Mutex needed.
static mut ENC_LRU: Vec<Option<EncLruSlot>> = Vec::new();
static mut IV_ARE_CONFIG59: ID = 0;
static mut IV_ARE_DERIVED59: ID = 0;
static mut IV_ARE_PKEY59: ID = 0;
static mut IV_ARE_DKEY59: ID = 0;
static mut IV_ARE_SALT59: ID = 0;
static mut IV_ARE_SUP_UNENC59: ID = 0;
static mut ID_ARE_CONTEXT59: ID = 0;

#[inline]
fn fnv64_update(mut h: u64, b: &[u8]) -> u64 {
    for &c in b {
        h ^= c as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[inline]
fn fnv64(b: &[u8]) -> u64 {
    fnv64_update(0xcbf29ce484222325, b)
}

/// Computes a key-material & config fingerprint for `ActiveRecord::Encryption` so key rotation,
/// per-tenant keys, or `support_unencrypted_data` toggles never return stale plaintext.
/// Returns `None` if an unrecognized/custom encryption context or non-String/Array key is active.
unsafe fn are_key_fingerprint59(self_val: VALUE, det: bool, arg_allow_plain: Option<VALUE>) -> Option<(u64, bool)> {
    if IV_ARE_CONFIG59 == 0 {
        IV_ARE_CONFIG59 = rb_intern(c"@config".as_ptr());
        IV_ARE_DERIVED59 = rb_intern(c"@derived_cache".as_ptr());
        IV_ARE_PKEY59 = rb_intern(c"@primary_key".as_ptr());
        IV_ARE_DKEY59 = rb_intern(c"@deterministic_key".as_ptr());
        IV_ARE_SALT59 = rb_intern(c"@key_derivation_salt".as_ptr());
        IV_ARE_SUP_UNENC59 = rb_intern(c"@support_unencrypted_data".as_ptr());
        ID_ARE_CONTEXT59 = rb_intern(c"context".as_ptr());
    }
    // Bail out on Rails ActiveRecord::Encryption with per-thread `context` / `with_encryption_context`.
    if rb_respond_to(self_val, ID_ARE_CONTEXT59) != 0 {
        return None;
    }
    let cfg = rb_attr_get(self_val, IV_ARE_CONFIG59);
    if special_const_p(cfg) || !rb_type_p(cfg, RUBY_T_OBJECT) {
        return None;
    }
    let derived = rb_attr_get(self_val, IV_ARE_DERIVED59);
    if !exact_hash_p(derived) {
        return None;
    }
    let key_v = rb_attr_get(cfg, if det { IV_ARE_DKEY59 } else { IV_ARE_PKEY59 });
    let salt_v = rb_attr_get(cfg, IV_ARE_SALT59);
    let cfg_sup = rtest(rb_attr_get(cfg, IV_ARE_SUP_UNENC59));
    let eff_allow_plain = match arg_allow_plain {
        Some(v) if !nil_p(v) => rtest(v),
        _ => cfg_sup,
    };

    let mut fp: u64 = 0xcbf29ce484222325;
    fp = fnv64_update(fp, &(cfg as u64).to_le_bytes());
    fp = fnv64_update(fp, &(derived as u64).to_le_bytes());
    fp = fnv64_update(fp, &[det as u8, eff_allow_plain as u8]);

    let hash_key_val = |mut acc: u64, kv: VALUE| -> Option<u64> {
        if nil_p(kv) {
            return Some(fnv64_update(acc, b"\x00"));
        }
        if exact_str_p(kv) {
            let kb = std::slice::from_raw_parts(rstring_ptr(kv), rstring_len(kv) as usize);
            acc = fnv64_update(acc, b"\x01");
            acc = fnv64_update(acc, &(kb.len() as u64).to_le_bytes());
            return Some(fnv64_update(acc, kb));
        }
        if exact_ary_p(kv) {
            let n = rarray_len(kv);
            if n > 16 {
                return None;
            }
            acc = fnv64_update(acc, b"\x02");
            acc = fnv64_update(acc, &(n as u64).to_le_bytes());
            for i in 0..n {
                let elem = rarray_aref(kv, i);
                if !exact_str_p(elem) {
                    return None;
                }
                let eb = std::slice::from_raw_parts(rstring_ptr(elem), rstring_len(elem) as usize);
                acc = fnv64_update(acc, &(eb.len() as u64).to_le_bytes());
                acc = fnv64_update(acc, eb);
            }
            return Some(acc);
        }
        None
    };

    fp = hash_key_val(fp, key_v)?;
    fp = hash_key_val(fp, salt_v)?;
    Some((fp, eff_allow_plain))
}

unsafe extern "C" fn rubun_are_decrypt_column(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc >= 1 && rb_keyword_given_p() == 0 && nil_p(*argv) {
        return QNIL;
    }
    if argc >= 1 && argc <= 3 && rb_keyword_given_p() == 0 && exact_str_p(*argv) {
        let raw_v = *argv;
        let det = argc >= 2 && rtest(*argv.add(1));
        let arg_allow = if argc >= 3 { Some(*argv.add(2)) } else { None };
        let rlen = rstring_len(raw_v) as usize;
        if rlen <= 2048 {
            if let Some((key_fp, allow_plain)) = are_key_fingerprint59(self_val, det, arg_allow) {
                let raw_b = std::slice::from_raw_parts(rstring_ptr(raw_v), rlen);
                let h = fnv64(raw_b);
                let slot_idx = ((h ^ key_fp) as usize) & (ENC_LRU_CAP - 1);
                let ep = rubun_const_epoch;
                if ENC_LRU.len() == ENC_LRU_CAP {
                    if let Some(ref e) = ENC_LRU[slot_idx] {
                        if e.hash == h
                            && e.key_fp == key_fp
                            && e.det == det
                            && e.allow_plain == allow_plain
                            && e.const_ep == ep
                            && e.raw.as_slice() == raw_b
                        {
                            let enc = rb_enc_from_index(e.enc_idx);
                            return rb_enc_str_new(e.plain.as_ptr() as *const c_char, e.plain.len() as c_long, enc);
                        }
                    }
                }
                let res = rb_funcall_passing_block_kw(self_val, ID_ORIG_ARE_DECRYPT_COL, argc, argv, rb_pass_called_keywords());
                // Re-read raw_v bytes & key fingerprint AFTER Ruby call (prevents UAF on GC.compact/mutation or mid-call key change).
                if exact_str_p(res)
                    && rstring_len(res) <= 2048
                    && exact_str_p(raw_v)
                    && rstring_len(raw_v) as usize == rlen
                {
                    if let Some((key_fp2, allow_plain2)) = are_key_fingerprint59(self_val, det, arg_allow) {
                        let raw_now = std::slice::from_raw_parts(rstring_ptr(raw_v), rlen);
                        if key_fp2 == key_fp && allow_plain2 == allow_plain && fnv64(raw_now) == h {
                            let pb = std::slice::from_raw_parts(rstring_ptr(res), rstring_len(res) as usize);
                            let enc_idx = string_encoding_index(res);
                            if ENC_LRU.len() != ENC_LRU_CAP {
                                ENC_LRU.resize_with(ENC_LRU_CAP, || None);
                            }
                            ENC_LRU[slot_idx] = Some(EncLruSlot {
                                hash: h,
                                key_fp,
                                det,
                                allow_plain,
                                const_ep: ep,
                                enc_idx,
                                raw: raw_now.to_vec(),
                                plain: pb.to_vec(),
                            });
                        }
                    }
                }
                std::hint::black_box(raw_v);
                return res;
            }
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_ORIG_ARE_DECRYPT_COL, argc, argv, rb_pass_called_keywords())
}

/* ============================================================================
 * 5. ActionController::HeaderStore#index_of, rack_header_name & commit_conditional_get!
 * ============================================================================ */

static mut ID_ORIG_HS_INDEX_OF: ID = 0;
static mut ID_ORIG_HS_GET: ID = 0;
static mut ID_ORIG_HS_SET: ID = 0;
static mut ID_ORIG_COMMIT_DEF_HDRS: ID = 0;
pub(crate) static mut IV_HS_KEYS: ID = 0;
pub(crate) static mut IV_HS_LOWER: ID = 0;
pub(crate) static mut IV_HS_VALS: ID = 0;
pub(crate) static mut C_HEADER_STORE: VALUE = QNIL;
static mut FSTR_DH_PAIRS: [(VALUE, VALUE, VALUE); 5] = [(QNIL, QNIL, QNIL); 5];
static mut ID_ORIG_RACK_HEADER_NAME: ID = 0;
static mut ID_ORIG_COMMIT_COND_GET: ID = 0;
static mut ID_ORIG_COMMIT_CACHE_CTRL67: ID = 0;
pub(crate) static mut C_CACHE_CONTROL_STORE67: VALUE = QNIL;
pub(crate) static mut IV_AC_CACHE_CONTROL67: ID = 0;
static mut IV_AC_VARY_TURBO_FRAME67: ID = 0;
pub(crate) static mut IV_CC_BOOLS67: [ID; 10] = [0; 10];
pub(crate) static mut IV_CC_EXTRAS67: ID = 0;
pub(crate) static mut IV_CC_MAX_AGE83: ID = 0;
pub(crate) static mut IV_CC_SWR83: ID = 0;
pub(crate) static mut IV_CC_SIE83: ID = 0;
static mut ID_ORIG_MAIN_RACK_RESP67: ID = 0;
static mut FSTR_LOCATION_LOWER67: VALUE = QNIL;
static mut ID_RACK_HEADER_NAME67: ID = 0;
static mut RACK_HEADER_NAME_EP67: u64 = 0;
static mut RACK_HEADER_NAME_OK67: bool = false;
static mut SC_AC_W17: VALUE = QNIL;
static mut ID_INST_METHOD_W17: ID = 0;
static mut ID_OWNER_W17: ID = 0;
static mut M_TC79: VALUE = QNIL;
static mut SC_TC79: VALUE = QNIL;
static mut C_TC_MW79: VALUE = QNIL;
static mut IV_TC_MW_APP79: ID = 0;
static mut ID_TC_CALL79: ID = 0;
static mut ID_ORIG_TC_MW_CALL79: ID = 0;
static mut TC_CALL_EP79: u64 = u64::MAX;
static mut TC_CALL_OK79: bool = false;

#[inline]
unsafe fn c_hook_still_active_w17(
    cls: VALUE,
    id: ID,
    last_ep: *mut u64,
    cached_ok: *mut bool,
) -> bool {
    let ep = rubun_epoch_for_id(id);
    if *last_ep == ep {
        return *cached_ok;
    }
    if nil_p(cls) || ID_INST_METHOD_W17 == 0 {
        *last_ep = ep;
        *cached_ok = false;
        return false;
    }
    let sym = id2sym(id);
    let um = rb_funcallv(cls, ID_INST_METHOD_W17, 1, &sym);
    let ok = rb_funcallv(um, ID_OWNER_W17, 0, ptr::null()) == cls
        && nil_p(crate::patch_rt::rubun_raw_source_location(um));
    *last_ep = ep;
    *cached_ok = ok;
    ok
}

#[inline]
unsafe fn stock_ruby_or_aot_active_w17(
    cls: VALUE,
    id: ID,
    suffix: &[u8],
    last_ep: *mut u64,
    cached_ok: *mut bool,
) -> bool {
    let ep = rubun_epoch_for_id(id);
    if *last_ep == ep {
        return *cached_ok;
    }
    if nil_p(cls) || ID_INST_METHOD_W17 == 0 {
        *last_ep = ep;
        *cached_ok = false;
        return false;
    }
    let ok = crate::fast_rails::stock_method(cls, id, suffix) || {
        let sym = id2sym(id);
        let um = rb_funcallv(cls, ID_INST_METHOD_W17, 1, &sym);
        rb_funcallv(um, ID_OWNER_W17, 0, ptr::null()) == cls
            && nil_p(crate::patch_rt::rubun_raw_source_location(um))
    };
    *last_ep = ep;
    *cached_ok = ok;
    ok
}
pub(crate) static mut IV_AC_HEADERS: ID = 0;
pub(crate) static mut IV_AC_STATUS: ID = 0;
pub(crate) static mut IV_AC_BODY: ID = 0;
pub(crate) static mut IV_AC_CONTENT_TYPE: ID = 0;
pub(crate) static mut FSTR_ETAG: VALUE = QNIL;
pub(crate) static mut FSTR_ETAG_LOWER: VALUE = QNIL;
pub(crate) static mut FSTR_LAST_MODIFIED: VALUE = QNIL;
pub(crate) static mut FSTR_CACHE_CONTROL: VALUE = QNIL;
static mut FSTR_DEFAULT_CC: VALUE = QNIL;
pub(crate) static mut FSTR_NO_CACHE: VALUE = QNIL;
static mut FSTR_EMPTY: VALUE = QNIL;
static mut ID_HS_GET: ID = 0;
static mut ID_HS_SET: ID = 0;

#[inline]
pub(crate) unsafe fn hs_find_ascii_index(lower: VALUE, kbytes: &[u8]) -> Option<isize> {
    if !exact_ary_p(lower) {
        return None;
    }
    let klen = kbytes.len();
    let n = rarray_len(lower) as usize;
    let ptr = rarray_const_ptr(lower);
    for i in 0..n {
        let name = *ptr.add(i);
        if exact_str_p(name) {
            if rstring_len(name) as usize == klen {
                let nb = std::slice::from_raw_parts(rstring_ptr(name), klen);
                if nb.eq_ignore_ascii_case(kbytes) {
                    return Some(i as isize);
                }
            }
        } else {
            return None;
        }
    }
    Some(-1)
}

#[inline]
fn is_valid_header_key_ascii(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    for &c in b {
        // RFC 7230 token chars (visible ASCII excluding separators/delimiters/controls)
        let ok = c.is_ascii_alphanumeric()
            || matches!(c, b'-' | b'_' | b'.' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'^' | b'`' | b'|' | b'~');
        if !ok {
            return false;
        }
    }
    true
}

#[inline]
fn is_valid_header_val_ascii(b: &[u8]) -> bool {
    for &c in b {
        if c == 0 || c == b'\r' || c == b'\n' {
            return false;
        }
    }
    true
}

unsafe extern "C" fn rubun_hs_get(self_val: VALUE, key: VALUE) -> VALUE {
    if exact_str_p(key) {
        let kbytes = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        if rb_enc_coderange(key) == RUBY_ENC_CODERANGE_7BIT || kbytes.iter().all(|&b| b < 0x80) {
            let lower = rb_ivar_get(self_val, IV_HS_LOWER);
            if let Some(idx) = hs_find_ascii_index(lower, kbytes) {
                if idx < 0 {
                    return QNIL;
                }
                let vals = rb_ivar_get(self_val, IV_HS_VALS);
                if exact_ary_p(vals) && (idx as isize) < rarray_len(vals) {
                    return rarray_aref(vals, idx);
                }
            }
        }
    }
    rb_funcallv(self_val, ID_ORIG_HS_GET, 1, &key)
}

unsafe extern "C" fn rubun_hs_set(self_val: VALUE, key: VALUE, value: VALUE) -> VALUE {
    if exact_str_p(key) && exact_str_p(value) {
        let kbytes = std::slice::from_raw_parts(rstring_ptr(key), rstring_len(key) as usize);
        let vbytes = std::slice::from_raw_parts(rstring_ptr(value), rstring_len(value) as usize);
        if is_valid_header_key_ascii(kbytes) && is_valid_header_val_ascii(vbytes) {
            let lower = rb_ivar_get(self_val, IV_HS_LOWER);
            let vals = rb_ivar_get(self_val, IV_HS_VALS);
            let keys = rb_ivar_get(self_val, IV_HS_KEYS);
            if exact_ary_p(lower) && exact_ary_p(vals) && exact_ary_p(keys) {
                if let Some(idx) = hs_find_ascii_index(lower, kbytes) {
                    if idx >= 0 {
                        rb_ary_store(vals, idx as c_long, value);
                        return value;
                    }
                    let lk = if kbytes.iter().all(|&b| !b.is_ascii_uppercase()) {
                        key
                    } else if kbytes.len() <= 128 {
                        let mut buf = [0u8; 128];
                        for i in 0..kbytes.len() {
                            buf[i] = kbytes[i].to_ascii_lowercase();
                        }
                        rb_utf8_str_new(buf.as_ptr() as *const c_char, kbytes.len() as c_long)
                    } else {
                        let lv: Vec<u8> = kbytes.iter().map(|b| b.to_ascii_lowercase()).collect();
                        rb_utf8_str_new(lv.as_ptr() as *const c_char, lv.len() as c_long)
                    };
                    rb_ary_push(keys, key);
                    rb_ary_push(lower, lk);
                    rb_ary_push(vals, value);
                    return value;
                }
            }
        }
    }
    let av = [key, value];
    rb_funcallv(self_val, ID_ORIG_HS_SET, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_commit_cache_control67(self_val: VALUE) -> VALUE {
    let store = rb_ivar_get(self_val, IV_AC_HEADERS);
    if !special_const_p(store) && rbasic_class(store) == C_HEADER_STORE {
        let lower = rb_ivar_get(store, IV_HS_LOWER);
        let vals = rb_ivar_get(store, IV_HS_VALS);
        let cc_idx_opt = hs_find_ascii_index(lower, b"cache-control");
        if let Some(cc_idx) = cc_idx_opt {
            let vary_tf = rtest(rb_ivar_get(self_val, IV_AC_VARY_TURBO_FRAME67));
            let cc = rb_ivar_get(self_val, IV_AC_CACHE_CONTROL67);
            if cc_idx < 0 && nil_p(cc) {
                if !vary_tf {
                    return QNIL;
                }
            } else if !special_const_p(cc) && rbasic_class(cc) == C_CACHE_CONTROL_STORE67 && !vary_tf {
                let b_pub = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[0]));
                let b_priv = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[1]));
                let b_no_store = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[2]));
                let b_no_cache = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[3]));
                let b_must_rev = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[4]));
                let b_must_und = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[5]));
                let b_immut = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[6]));
                let b_has_ma = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[7]));
                let b_has_swr = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[8]));
                let b_has_sie = rtest(rb_ivar_get(cc, IV_CC_BOOLS67[9]));
                let ex = rb_ivar_get(cc, IV_CC_EXTRAS67);
                let ex_empty = nil_p(ex) || (exact_ary_p(ex) && rarray_len(ex) == 0);
                let cc_empty = !(b_pub || b_priv || b_no_store || b_no_cache || b_must_rev || b_must_und || b_immut || b_has_ma || b_has_swr || b_has_sie) && ex_empty;
                if cc_idx < 0 && cc_empty {
                    return QNIL;
                }
                // Existing header is either absent or simple `"no-cache"`/`"no-store"` (which
                // non-empty `CacheControlStore` unconditionally deletes before merging!).
                let existing_ignorable = if cc_idx < 0 {
                    true
                } else if !cc_empty && exact_ary_p(vals) && cc_idx < rarray_len(vals) {
                    let ev = rarray_aref(vals, cc_idx);
                    if exact_str_p(ev) {
                        let eb = std::slice::from_raw_parts(rstring_ptr(ev), rstring_len(ev) as usize);
                        eb == b"no-cache" || eb == b"no-store" || eb.is_empty()
                    } else {
                        false
                    }
                } else {
                    false
                };
                // Wave 83: Format non-empty CacheControlStore directly in Rust when extras is empty
                // (mirrors cache_control.rb:212-235 byte for byte).
                if !cc_empty && existing_ignorable && ex_empty && IV_CC_MAX_AGE83 != 0 {
                    let keys = rb_ivar_get(store, IV_HS_KEYS);
                    if exact_ary_p(keys) && exact_ary_p(vals) {
                        let mut buf = [0u8; 256];
                        let mut w = 0usize;
                        let push = |buf: &mut [u8; 256], w: &mut usize, s: &[u8]| -> bool {
                            if *w + s.len() > buf.len() {
                                return false;
                            }
                            buf[*w..*w + s.len()].copy_from_slice(s);
                            *w += s.len();
                            true
                        };
                        let push_sep = |buf: &mut [u8; 256], w: &mut usize| -> bool {
                            if *w > 0 { push(buf, w, b", ") } else { true }
                        };
                        let mut ok = true;
                        let mut nbuf = [0u8; 24];
                        if b_no_store {
                            if b_priv { ok = ok && push(&mut buf, &mut w, b"private"); }
                            if b_must_und { ok = ok && push_sep(&mut buf, &mut w) && push(&mut buf, &mut w, b"must-understand"); }
                            ok = ok && push_sep(&mut buf, &mut w) && push(&mut buf, &mut w, b"no-store");
                        } else if b_no_cache {
                            if b_pub { ok = ok && push(&mut buf, &mut w, b"public"); }
                            ok = ok && push_sep(&mut buf, &mut w) && push(&mut buf, &mut w, b"no-cache");
                        } else {
                            if b_has_ma {
                                let ma_v = rb_ivar_get(cc, IV_CC_MAX_AGE83);
                                if fixnum_p(ma_v) {
                                    ok = ok && push(&mut buf, &mut w, b"max-age=")
                                        && push(&mut buf, &mut w, fmt_i64_bytes(fix2long(ma_v), &mut nbuf));
                                } else {
                                    ok = false;
                                }
                            }
                            ok = ok && push_sep(&mut buf, &mut w)
                                && push(&mut buf, &mut w, if b_pub { b"public" } else { b"private" });
                            if b_must_rev {
                                ok = ok && push(&mut buf, &mut w, b", must-revalidate");
                            }
                            if b_has_swr {
                                let swr_v = rb_ivar_get(cc, IV_CC_SWR83);
                                if fixnum_p(swr_v) {
                                    ok = ok && push(&mut buf, &mut w, b", stale-while-revalidate=")
                                        && push(&mut buf, &mut w, fmt_i64_bytes(fix2long(swr_v), &mut nbuf));
                                } else {
                                    ok = false;
                                }
                            }
                            if b_has_sie {
                                let sie_v = rb_ivar_get(cc, IV_CC_SIE83);
                                if fixnum_p(sie_v) {
                                    ok = ok && push(&mut buf, &mut w, b", stale-if-error=")
                                        && push(&mut buf, &mut w, fmt_i64_bytes(fix2long(sie_v), &mut nbuf));
                                } else {
                                    ok = false;
                                }
                            }
                            if b_immut {
                                ok = ok && push(&mut buf, &mut w, b", immutable");
                            }
                        }
                        if ok && w > 0 {
                            let cc_str = rb_utf8_str_new(buf.as_ptr() as *const c_char, w as c_long);
                            if cc_idx >= 0 && cc_idx < rarray_len(vals) {
                                rarray_aset(vals, cc_idx, cc_str);
                            } else {
                                rb_ary_push(keys, FSTR_CACHE_CONTROL);
                                rb_ary_push(lower, FSTR_CC_LOWER);
                                rb_ary_push(vals, cc_str);
                            }
                            return QNIL;
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, ID_ORIG_COMMIT_CACHE_CTRL67, 0, ptr::null())
}

#[inline]
unsafe fn rack_header_name_inline67(name: VALUE) -> Option<VALUE> {
    if !exact_str_p(name) {
        return None;
    }
    let len = rstring_len(name) as usize;
    if len > 128 {
        return None;
    }
    let b = std::slice::from_raw_parts(rstring_ptr(name), len);
    let mut has_upper = false;
    for &c in b {
        if c >= 0x80 {
            return None;
        }
        if c >= b'A' && c <= b'Z' {
            has_upper = true;
        }
    }
    if !has_upper {
        return Some(name);
    }
    let mut buf = [0u8; 128];
    for i in 0..len {
        let c = b[i];
        buf[i] = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
    }
    Some(rb_utf8_str_new(buf.as_ptr() as *const c_char, len as c_long))
}

unsafe extern "C" fn rubun_main_rack_response67(
    self_val: VALUE,
    env: VALUE,
    answer: VALUE,
) -> VALUE {
    if exact_ary_p(answer)
        && rarray_len(answer) >= 6
        && c_hook_still_active_w17(
            SC_AC_W17,
            ID_RACK_HEADER_NAME67,
            ptr::addr_of_mut!(RACK_HEADER_NAME_EP67),
            ptr::addr_of_mut!(RACK_HEADER_NAME_OK67),
        )
    {
        let status = rarray_aref(answer, 0);
        let body = rarray_aref(answer, 1);
        let content_type = rarray_aref(answer, 2);
        let location = rarray_aref(answer, 3);
        let set_cookies = rarray_aref(answer, 4);
        let extra_headers = rarray_aref(answer, 5);
        let cookie_lines_empty = if rarray_len(answer) >= 7 {
            let cl = rarray_aref(answer, 6);
            nil_p(cl) || (exact_ary_p(cl) && rarray_len(cl) == 0)
        } else {
            true
        };
        if exact_str_p(content_type)
            && exact_hash_p(set_cookies)
            && rhash_size(set_cookies) == 0
            && cookie_lines_empty
            && !special_const_p(extra_headers)
            && rbasic_class(extra_headers) == C_HEADER_STORE
        {
            let keys = rb_ivar_get(extra_headers, IV_HS_KEYS);
            let lower = rb_ivar_get(extra_headers, IV_HS_LOWER);
            let vals = rb_ivar_get(extra_headers, IV_HS_VALS);
            if exact_ary_p(keys) && exact_ary_p(lower) && exact_ary_p(vals) {
                let n = rarray_len(keys);
                if rarray_len(lower) == n && rarray_len(vals) == n {
                    let mut all_ok = true;
                    let headers = rb_hash_new_capa((n + 2) as c_long);
                    if rstring_len(content_type) > 0 {
                        rb_hash_aset(headers, FSTR_CONTENT_TYPE_LOWER, content_type);
                    }
                    if !nil_p(location) {
                        rb_hash_aset(headers, FSTR_LOCATION_LOWER67, location);
                    }
                    for i in 0..n {
                        let v = rarray_aref(vals, i);
                        if nil_p(v) {
                            continue;
                        }
                        let k = rarray_aref(keys, i);
                        let lk = rarray_aref(lower, i);
                        let hdr_key = if exact_str_p(k)
                            && rb_enc_coderange(k) == RUBY_ENC_CODERANGE_7BIT
                            && exact_str_p(lk)
                        {
                            lk
                        } else if let Some(s) = rack_header_name_inline67(k) {
                            s
                        } else {
                            all_ok = false;
                            break;
                        };
                        rb_hash_aset(headers, hdr_key, v);
                    }
                    if all_ok {
                        let body_ary = rb_ary_new_from_values(1, &body);
                        let out = [status, headers, body_ary];
                        return rb_ary_new_from_values(3, out.as_ptr());
                    }
                }
            }
        }
    }
    let av = [env, answer];
    rb_funcallv(self_val, ID_ORIG_MAIN_RACK_RESP67, 2, av.as_ptr())
}

unsafe extern "C" fn rubun_commit_default_headers(self_val: VALUE) -> VALUE {
    let store = rb_ivar_get(self_val, IV_AC_HEADERS);
    if !special_const_p(store) && rbasic_class(store) == C_HEADER_STORE {
        let keys = rb_ivar_get(store, IV_HS_KEYS);
        let lower = rb_ivar_get(store, IV_HS_LOWER);
        let vals = rb_ivar_get(store, IV_HS_VALS);
        if exact_ary_p(keys) && exact_ary_p(lower) && exact_ary_p(vals) {
            for (k_v, l_v, v_v) in FSTR_DH_PAIRS {
                let lb = std::slice::from_raw_parts(rstring_ptr(l_v), rstring_len(l_v) as usize);
                if let Some(idx) = hs_find_ascii_index(lower, lb) {
                    if idx < 0 {
                        rb_ary_push(keys, k_v);
                        rb_ary_push(lower, l_v);
                        rb_ary_push(vals, v_v);
                    }
                } else {
                    return rb_funcallv(self_val, ID_ORIG_COMMIT_DEF_HDRS, 0, ptr::null());
                }
            }
            return QNIL;
        }
    }
    rb_funcallv(self_val, ID_ORIG_COMMIT_DEF_HDRS, 0, ptr::null())
}

unsafe extern "C" fn rubun_hs_index_of(self_val: VALUE, key: VALUE) -> VALUE {
    if exact_str_p(key) {
        let klen = rstring_len(key) as usize;
        let kptr = rstring_ptr(key);
        let kbytes = std::slice::from_raw_parts(kptr, klen);
        let is_ascii = rb_enc_coderange(key) == RUBY_ENC_CODERANGE_7BIT
            || kbytes.iter().all(|&b| b < 0x80);
        if is_ascii {
            let lower = rb_ivar_get(self_val, IV_HS_LOWER);
            if exact_ary_p(lower) {
                let n = rarray_len(lower) as usize;
                let ptr = rarray_const_ptr(lower);
                for i in 0..n {
                    let name = *ptr.add(i);
                    if exact_str_p(name) {
                        if rstring_len(name) as usize == klen {
                            let nb = std::slice::from_raw_parts(rstring_ptr(name), klen);
                            if nb.eq_ignore_ascii_case(kbytes) {
                                return long2fix(i as i64);
                            }
                        }
                    } else {
                        return rb_funcallv(self_val, ID_ORIG_HS_INDEX_OF, 1, &key);
                    }
                }
                return long2fix(-1);
            }
        }
    }
    rb_funcallv(self_val, ID_ORIG_HS_INDEX_OF, 1, &key)
}

unsafe extern "C" fn rubun_rack_header_name(self_val: VALUE, name: VALUE) -> VALUE {
    if exact_str_p(name) {
        let len = rstring_len(name) as usize;
        if len <= 128 {
            let b = std::slice::from_raw_parts(rstring_ptr(name), len);
            let mut has_upper = false;
            let mut non_ascii = false;
            for &c in b {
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
                    return name;
                }
                let mut buf = [0u8; 128];
                for i in 0..len {
                    let c = b[i];
                    buf[i] = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
                }
                return rb_utf8_str_new(buf.as_ptr() as *const c_char, len as c_long);
            }
        }
    }
    rb_funcallv(self_val, ID_ORIG_RACK_HEADER_NAME, 1, &name)
}

unsafe extern "C" fn rubun_commit_conditional_get(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if rb_keyword_given_p() != 0 || argc < 2 || argc > 3 {
        return rb_funcall_passing_block_kw(self_val, ID_ORIG_COMMIT_COND_GET, argc, argv, rb_pass_called_keywords());
    }
    let req_method = *argv;
    let if_none_match = *argv.add(1);
    let if_mod_since = if argc == 3 { *argv.add(2) } else { FSTR_EMPTY };
    // Fall back only when If-Modified-Since is present (uses Time.rfc2822)
    if !exact_str_p(req_method)
        || !exact_str_p(if_none_match)
        || !exact_str_p(if_mod_since)
        || rstring_len(if_mod_since) != 0
    {
        return rb_funcall_passing_block_kw(self_val, ID_ORIG_COMMIT_COND_GET, argc, argv, rb_pass_called_keywords());
    }
    let headers = rb_ivar_get(self_val, IV_AC_HEADERS);
    let status_v = rb_ivar_get(self_val, IV_AC_STATUS);
    let body = rb_ivar_get(self_val, IV_AC_BODY);
    if nil_p(headers) || !fixnum_p(status_v) || special_const_p(body) || !rb_type_p(body, RUBY_T_STRING) {
        return rb_funcall_passing_block_kw(self_val, ID_ORIG_COMMIT_COND_GET, argc, argv, rb_pass_called_keywords());
    }
    let status = fix2long(status_v);
    let direct_hs = !special_const_p(headers) && rbasic_class(headers) == C_HEADER_STORE;
    let (hs_keys, hs_lower, hs_vals) = if direct_hs {
        let k = rb_ivar_get(headers, IV_HS_KEYS);
        let l = rb_ivar_get(headers, IV_HS_LOWER);
        let v = rb_ivar_get(headers, IV_HS_VALS);
        if exact_ary_p(k) && exact_ary_p(l) && exact_ary_p(v) && rarray_len(l) == rarray_len(v) && rarray_len(k) == rarray_len(v) {
            (k, l, v)
        } else {
            (QNIL, QNIL, QNIL)
        }
    } else {
        (QNIL, QNIL, QNIL)
    };
    let use_direct = !nil_p(hs_lower);

    let (mut etag, last_mod, mut has_cc) = if use_direct {
        let e_idx = match hs_find_ascii_index(hs_lower, b"etag") {
            Some(i) => i,
            None => return rb_funcall_passing_block_kw(self_val, ID_ORIG_COMMIT_COND_GET, argc, argv, rb_pass_called_keywords()),
        };
        let lm_idx = match hs_find_ascii_index(hs_lower, b"last-modified") {
            Some(i) => i,
            None => return rb_funcall_passing_block_kw(self_val, ID_ORIG_COMMIT_COND_GET, argc, argv, rb_pass_called_keywords()),
        };
        let cc_idx = match hs_find_ascii_index(hs_lower, b"cache-control") {
            Some(i) => i,
            None => return rb_funcall_passing_block_kw(self_val, ID_ORIG_COMMIT_COND_GET, argc, argv, rb_pass_called_keywords()),
        };
        let e = if e_idx >= 0 { rarray_aref(hs_vals, e_idx) } else { QNIL };
        let lm = if lm_idx >= 0 { rarray_aref(hs_vals, lm_idx) } else { QNIL };
        let cc = if cc_idx >= 0 { rarray_aref(hs_vals, cc_idx) } else { QNIL };
        (e, lm, !nil_p(cc))
    } else {
        let e = rb_funcallv(headers, ID_HS_GET, 1, &FSTR_ETAG);
        let lm = rb_funcallv(headers, ID_HS_GET, 1, &FSTR_LAST_MODIFIED);
        let cc = rb_funcallv(headers, ID_HS_GET, 1, &FSTR_CACHE_CONTROL);
        (e, lm, !nil_p(cc))
    };

    if (!nil_p(etag) || !nil_p(last_mod)) && !has_cc {
        if use_direct {
            rb_ary_push(hs_keys, FSTR_CACHE_CONTROL);
            rb_ary_push(hs_lower, FSTR_CC_LOWER);
            rb_ary_push(hs_vals, FSTR_DEFAULT_CC);
        } else {
            let av = [FSTR_CACHE_CONTROL, FSTR_DEFAULT_CC];
            rb_funcallv(headers, ID_HS_SET, 2, av.as_ptr());
        }
        has_cc = true;
    }

    let mut digested = false;
    if (status == 200 || status == 201) && nil_p(etag) && nil_p(last_mod) && rstring_len(body) > 0 {
        let bslice = std::slice::from_raw_parts(rstring_ptr(body), rstring_len(body) as usize);
        if let Some(dig) = sha256_raw(bslice) {
            let mut out = [0u8; 36];
            out[0] = b'W';
            out[1] = b'/';
            out[2] = b'"';
            bytes_to_hex(&dig[..16], &mut out[3..35]);
            out[35] = b'"';
            etag = rb_utf8_str_new(out.as_ptr() as *const c_char, 36);
            if use_direct {
                rb_ary_push(hs_keys, FSTR_ETAG);
                rb_ary_push(hs_lower, FSTR_ETAG_LOWER);
                rb_ary_push(hs_vals, etag);
            } else {
                let av = [FSTR_ETAG, etag];
                rb_funcallv(headers, ID_HS_SET, 2, av.as_ptr());
            }
            digested = true;
        } else {
            return rb_funcall_passing_block_kw(self_val, ID_ORIG_COMMIT_COND_GET, argc, argv, rb_pass_called_keywords());
        }
    }

    if !has_cc {
        let cc = if digested { FSTR_DEFAULT_CC } else { FSTR_NO_CACHE };
        if use_direct {
            rb_ary_push(hs_keys, FSTR_CACHE_CONTROL);
            rb_ary_push(hs_lower, FSTR_CC_LOWER);
            rb_ary_push(hs_vals, cc);
        } else {
            let av = [FSTR_CACHE_CONTROL, cc];
            rb_funcallv(headers, ID_HS_SET, 2, av.as_ptr());
        }
    }

    if status == 200 && rstring_len(if_none_match) > 0 && exact_str_p(etag) {
        let mb = std::slice::from_raw_parts(rstring_ptr(req_method), rstring_len(req_method) as usize);
        if mb == b"GET" || mb == b"HEAD" {
            let eb = std::slice::from_raw_parts(rstring_ptr(etag), rstring_len(etag) as usize);
            let ib = std::slice::from_raw_parts(rstring_ptr(if_none_match), rstring_len(if_none_match) as usize);
            if eb == ib {
                rb_ivar_set(self_val, IV_AC_STATUS, long2fix(304));
                rb_ivar_set(self_val, IV_AC_BODY, rb_utf8_str_new(c"".as_ptr(), 0));
                rb_ivar_set(self_val, IV_AC_CONTENT_TYPE, FSTR_EMPTY);
            }
        }
    }
    QNIL
}

/* ============================================================================
 * 6. Generic ActiveRecord::Base.find_by & .sum Prepared-Statement Bypass
 * ============================================================================ */

static mut M_DB: VALUE = QNIL;
static mut M_AS_NOTIF_W17: VALUE = QNIL;
static mut IV_DB_QUERY_LOG: ID = 0;
static mut ID_DB_PREPARE_PLAIN: ID = 0;
static mut ID_DB_OWN_QCACHE: ID = 0;
static mut ID_DB_QC_GEN: ID = 0;
static mut ID_DB_SQL_INSTR: ID = 0;
static mut ID_NOTIF_SQL_CACHED: ID = 0;
static mut ID_STMT_COLUMNS: ID = 0;
static mut ID_STMT_TYPES: ID = 0;
static mut ID_DB_BIND_TEXT: ID = 0;
static mut ID_DB_BIND_INT: ID = 0;
static mut ID_DB_STEP_P: ID = 0;
static mut ID_DB_COLUMN_INT: ID = 0;
static mut ID_DB_FINALIZE: ID = 0;
static mut ID_AR_READ_THROUGH: ID = 0;
static mut ID_AR_FROM_STMT: ID = 0;
static mut ID_AR_COLUMNS_SQL: ID = 0;
static mut ID_AR_TABLE_SQL: ID = 0;
static mut ID_AR_SCHEMA_TYPES: ID = 0;
static mut ID_AR_ORIG_FIND_BY: ID = 0;
static mut ID_AR_ORIG_SUM: ID = 0;
static mut SYM_STRING: VALUE = QNIL;
static mut SYM_TEXT: VALUE = QNIL;
static mut SYM_INTEGER: VALUE = QNIL;
static mut SYM_QC_ROW: VALUE = QNIL;
static mut SYM_QC_ROWS: VALUE = QNIL;
static mut SYM_QC_NAMES: VALUE = QNIL;
static mut SYM_QC_TYPES: VALUE = QNIL;
static mut SYM_QC_EOF: VALUE = QNIL;
static mut SYM_QC_SQL: VALUE = QNIL;
static mut SYM_QC_GEN: VALUE = QNIL;
static mut SYM_QC_STMT: VALUE = QNIL;
static mut SYM_QC_CAPTURE: VALUE = QNIL;

#[derive(Clone, Copy)]
enum ColKind {
    Text,
    Int,
}

struct FindByPlan {
    eligible: bool,
    kind: ColKind,
    sql_val: VALUE,
    sql_prefix: String,
    qc_names: AtomicUsize,
    qc_types: AtomicUsize,
}

impl FindByPlan {
    fn new(eligible: bool, kind: ColKind, sql_val: VALUE, sql_prefix: String) -> Self {
        Self {
            eligible,
            kind,
            sql_val,
            sql_prefix,
            qc_names: AtomicUsize::new(QUNDEF as usize),
            qc_types: AtomicUsize::new(QUNDEF as usize),
        }
    }
}

unsafe fn deep_freeze_and_pin_str_ary73(ary: VALUE) -> VALUE {
    if !exact_ary_p(ary) {
        return QNIL;
    }
    let n = rarray_len(ary);
    let out = rb_ary_new_capa(n as c_long);
    for i in 0..n {
        let e = rarray_aref(ary, i);
        let fe = if exact_str_p(e) {
            rb_str_new_frozen(e)
        } else {
            e
        };
        rb_ary_push(out, fe);
    }
    rb_obj_freeze(out);
    rubun_gc_pin(out);
    out
}

// CRuby holds the GVL on every C-ext entry; Arc prevents UAF across rb_funcallv/GVL switches.
static mut AR_FIND_BY_PLANS: Option<HashMap<(VALUE, ID), std::sync::Arc<FindByPlan>>> = None;
static mut AR_SUM_PLANS: Option<HashMap<(VALUE, ID), Option<VALUE>>> = None;
static mut ID_DB_REPLAY_HANDLE_W17: ID = 0;

struct SingleHashEntry {
    key: VALUE,
    val: VALUE,
    count: usize,
}

unsafe extern "C" fn single_hash_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let e = &mut *(arg as *mut SingleHashEntry);
    e.key = k;
    e.val = v;
    e.count += 1;
    1 // ST_STOP after first
}

unsafe fn compute_find_by_plan(model: VALUE, col_name: &str) -> FindByPlan {
    let nope = FindByPlan::new(false, ColKind::Text, QNIL, String::new());
    if !col_name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || col_name.is_empty() {
        return nope;
    }
    if rb_respond_to(model, ID_AR_FROM_STMT) == 0
        || rb_respond_to(model, ID_AR_COLUMNS_SQL) == 0
        || rb_respond_to(model, ID_AR_TABLE_SQL) == 0
        || rb_respond_to(model, ID_AR_SCHEMA_TYPES) == 0
    {
        return nope;
    }
    // Reject encrypted or normalized columns
    let enc_m = format!("_write_{}_encrypted_raw\0", col_name);
    if rb_method_boundp(model, rb_intern(enc_m.as_ptr() as *const c_char), 0) != 0 {
        return nope;
    }
    let norm_m = format!("_normalize_{}\0", col_name);
    if rb_respond_to(model, rb_intern(norm_m.as_ptr() as *const c_char)) != 0 {
        return nope;
    }
    let types = rb_funcallv(model, ID_AR_SCHEMA_TYPES, 0, ptr::null());
    if !exact_hash_p(types) {
        return nope;
    }
    let col_sym = id2sym(rb_intern2(col_name.as_ptr() as *const c_char, col_name.len() as c_long));
    let ty = rb_hash_lookup2(types, col_sym, QNIL);
    let kind = if ty == SYM_STRING || ty == SYM_TEXT {
        ColKind::Text
    } else if ty == SYM_INTEGER {
        ColKind::Int
    } else {
        return nope;
    };
    let cols_v = rb_funcallv(model, ID_AR_COLUMNS_SQL, 0, ptr::null());
    let tbl_v = rb_funcallv(model, ID_AR_TABLE_SQL, 0, ptr::null());
    if !exact_str_p(cols_v) || !exact_str_p(tbl_v) {
        return nope;
    }
    let cols_s = std::str::from_utf8(std::slice::from_raw_parts(rstring_ptr(cols_v), rstring_len(cols_v) as usize));
    let tbl_s = std::str::from_utf8(std::slice::from_raw_parts(rstring_ptr(tbl_v), rstring_len(tbl_v) as usize));
    let (Ok(cols), Ok(tbl)) = (cols_s, tbl_s) else {
        return nope;
    };
    let tbl_clean = tbl.trim_matches('"');
    // Match exact quoted SQL shape so @rh_stmt_cache & Db.own_qcache share entries with Relation#where!
    let sql_prefix = format!("SELECT {} FROM \"{}\" WHERE \"{}\".\"{}\" = ", cols, tbl_clean, tbl_clean, col_name);
    let sql = format!("{}? LIMIT 1", sql_prefix);
    let sql_val = rb_str_new_frozen(rb_utf8_str_new(sql.as_ptr() as *const c_char, sql.len() as c_long));
    rubun_gc_pin(sql_val);
    rubun_gc_pin(model);
    FindByPlan::new(true, kind, sql_val, sql_prefix)
}

unsafe fn build_find_by_qcache_key(prefix: &str, kind: ColKind, val: VALUE) -> Option<VALUE> {
    let pbytes = prefix.as_bytes();
    match kind {
        ColKind::Int => {
            let n = fix2long(val);
            let mut tmp = [0u8; 24];
            let num_slice: &[u8] = if n == 0 {
                b"0"
            } else {
                let mut i = 24usize;
                let neg = n < 0;
                let mut u = if neg { n.wrapping_neg() as u64 } else { n as u64 };
                while u > 0 {
                    i -= 1;
                    tmp[i] = b'0' + (u % 10) as u8;
                    u /= 10;
                }
                if neg {
                    i -= 1;
                    tmp[i] = b'-';
                }
                &tmp[i..24]
            };
            let total = pbytes.len() + num_slice.len() + 8;
            if total <= 512 {
                let mut sbuf = [0u8; 512];
                let mut w = 0usize;
                sbuf[w..w + pbytes.len()].copy_from_slice(pbytes);
                w += pbytes.len();
                sbuf[w..w + num_slice.len()].copy_from_slice(num_slice);
                w += num_slice.len();
                sbuf[w..w + 8].copy_from_slice(b" LIMIT 1");
                w += 8;
                return Some(rb_utf8_str_new(sbuf.as_ptr() as *const c_char, w as c_long));
            }
            TL_SCRATCH_BUF.with(|cell| {
                let mut buf = cell.borrow_mut();
                buf.clear();
                buf.extend_from_slice(pbytes);
                buf.extend_from_slice(num_slice);
                buf.extend_from_slice(b" LIMIT 1");
                Some(rb_utf8_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long))
            })
        }
        ColKind::Text => {
            let b = std::slice::from_raw_parts(rstring_ptr(val), rstring_len(val) as usize);
            // Match Db.escape_string: bail on NUL or non-ASCII BINARY blobs
            if b.contains(&0) {
                return None;
            }
            if string_encoding_index(val) == rb_ascii8bit_encindex()
                && rb_enc_coderange(val) != RUBY_ENC_CODERANGE_7BIT
                && b.iter().any(|&c| c >= 0x80)
            {
                return None;
            }
            let max_len = pbytes.len() + b.len() * 2 + 10;
            if max_len <= 512 {
                let mut sbuf = [0u8; 512];
                let mut w = 0usize;
                sbuf[w..w + pbytes.len()].copy_from_slice(pbytes);
                w += pbytes.len();
                sbuf[w] = b'\'';
                w += 1;
                for &c in b {
                    if c == b'\'' {
                        sbuf[w] = b'\'';
                        w += 1;
                    }
                    sbuf[w] = c;
                    w += 1;
                }
                sbuf[w] = b'\'';
                w += 1;
                sbuf[w..w + 8].copy_from_slice(b" LIMIT 1");
                w += 8;
                return Some(rb_utf8_str_new(sbuf.as_ptr() as *const c_char, w as c_long));
            }
            TL_SCRATCH_BUF.with(|cell| {
                let mut buf = cell.borrow_mut();
                buf.clear();
                buf.extend_from_slice(pbytes);
                buf.push(b'\'');
                for &c in b {
                    if c == b'\'' {
                        buf.push(b'\'');
                    }
                    buf.push(c);
                }
                buf.push(b'\'');
                buf.extend_from_slice(b" LIMIT 1");
                Some(rb_utf8_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long))
            })
        }
    }
}

struct FindByExec<'a> {
    model: VALUE,
    stmt: VALUE,
    val: VALUE,
    kind: ColKind,
    qcache_key: VALUE,
    plan: &'a FindByPlan,
    captured_raw_row: *mut VALUE,
}

#[derive(Hash, PartialEq, Eq, Clone)]
enum FbKeyVal83 {
    Int(i64),
    Text(Box<[u8]>),
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct FbRowCacheKey83 {
    model: VALUE,
    col_id: ID,
    val: FbKeyVal83,
}

struct FbRowCacheItem83 {
    conn: VALUE,
    dv: VALUE,
    wgen: VALUE,
    lwgen: VALUE,
    is_nil: bool,
    rb_slot: u32,
}

struct FbRowCache83 {
    pid: i32,
    entries: HashMap<FbRowCacheKey83, FbRowCacheItem83>,
    free_slots: Vec<u32>,
    next_slot: u32,
}

static FB_ROW_CACHE83: RwLock<Option<FbRowCache83>> = RwLock::new(None);
static mut FB_RB_POOL83: VALUE = QNIL;

#[inline]
unsafe fn fb_ensure_rb_pool83() {
    if nil_p(FB_RB_POOL83) {
        FB_RB_POOL83 = rb_ary_new();
        rubun_gc_pin(FB_RB_POOL83);
    }
}

#[inline]
unsafe fn fb_freeze_raw_row83(raw: VALUE) -> Option<VALUE> {
    if !exact_ary_p(raw) {
        return None;
    }
    let n = rarray_len(raw);
    let out = rb_ary_new_capa(n as c_long);
    let ptr = rarray_const_ptr(raw);
    for i in 0..n {
        let v = *ptr.offset(i);
        if special_const_p(v) || rb_float_type_p(v) || rb_type_p(v, RUBY_T_BIGNUM) {
            rb_ary_push(out, v);
        } else if exact_str_p(v) {
            let enc = rb_enc_from_index(string_encoding_index(v));
            let s = rb_enc_str_new(rstring_ptr(v) as *const c_char, rstring_len(v) as c_long, enc);
            rb_obj_freeze(s);
            rb_ary_push(out, s);
        } else {
            return None;
        }
    }
    rb_obj_freeze(out);
    Some(out)
}

unsafe extern "C" fn find_by_body_cb(arg: VALUE) -> VALUE {
    let ex = &*(arg as *const FindByExec<'_>);
    let bind_id = match ex.kind {
        ColKind::Text => ID_DB_BIND_TEXT,
        ColKind::Int => ID_DB_BIND_INT,
    };
    let bav = [ex.stmt, long2fix(1), ex.val];
    rb_funcallv(M_DB, bind_id, 3, bav.as_ptr());
    // Attach query-cache capture matching Db.prepare_marked so Db.finalize populates qcache!
    // Wave 83: Support both Db::StmtHandle and legacy Hash handles.
    if !nil_p(ex.qcache_key) && crate::fast_wave30::db_handle_is_valid49(ex.stmt) {
        let raw_stmt = crate::fast_wave30::db_handle_get49(
            ex.stmt,
            SYM_QC_STMT,
            crate::fast_wave30::IV_DB_STMT,
        );
        if !nil_p(raw_stmt) {
            let mut names = ex.plan.qc_names.load(Ordering::Relaxed) as VALUE;
            let mut types = ex.plan.qc_types.load(Ordering::Relaxed) as VALUE;
            if names == QUNDEF {
                let raw_names = rb_funcallv(raw_stmt, ID_STMT_COLUMNS, 0, ptr::null());
                names = deep_freeze_and_pin_str_ary73(raw_names);
                if nil_p(names) {
                    names = raw_names;
                } else {
                    ex.plan.qc_names.store(names as usize, Ordering::Relaxed);
                }
                types = if rb_respond_to(raw_stmt, ID_STMT_TYPES) != 0 {
                    let raw_types = rb_funcallv(raw_stmt, ID_STMT_TYPES, 0, ptr::null());
                    let pinned = deep_freeze_and_pin_str_ary73(raw_types);
                    if nil_p(pinned) { raw_types } else { pinned }
                } else {
                    QNIL
                };
                if exact_ary_p(names) {
                    ex.plan.qc_types.store(types as usize, Ordering::Relaxed);
                }
            }
            let gen = if ID_DB_QC_GEN != 0 {
                rb_funcallv(M_DB, ID_DB_QC_GEN, 0, ptr::null())
            } else {
                long2fix(0)
            };
            let cap = rb_hash_new_capa(6);
            rb_hash_aset(cap, SYM_QC_ROWS, rb_ary_new_capa(1));
            rb_hash_aset(cap, SYM_QC_NAMES, names);
            rb_hash_aset(cap, SYM_QC_TYPES, types);
            rb_hash_aset(cap, SYM_QC_EOF, QFALSE);
            rb_hash_aset(cap, SYM_QC_SQL, ex.qcache_key);
            rb_hash_aset(cap, SYM_QC_GEN, gen);
            crate::fast_wave30::db_handle_set49(
                ex.stmt,
                SYM_QC_CAPTURE,
                crate::fast_wave30::IV_DB_CAPTURE,
                cap,
            );
        }
    }
    if rtest(rb_funcallv(M_DB, ID_DB_STEP_P, 1, &ex.stmt)) {
        if !ex.captured_raw_row.is_null() && crate::fast_wave30::db_handle_is_valid49(ex.stmt) {
            let raw = crate::fast_wave30::db_handle_get49(
                ex.stmt,
                crate::fast_wave30::SYM_DB_ROW,
                crate::fast_wave30::IV_DB_ROW,
            );
            if exact_ary_p(raw) {
                *ex.captured_raw_row = raw;
            }
        }
        rb_funcallv(ex.model, ID_AR_FROM_STMT, 1, &ex.stmt)
    } else {
        QNIL
    }
}

unsafe extern "C" fn db_finalize_ensure_cb(stmt: VALUE) -> VALUE {
    rb_funcallv(M_DB, ID_DB_FINALIZE, 1, &stmt);
    QNIL
}

unsafe extern "C" fn rubun_ar_find_by(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 1 && exact_hash_p(*argv)
        && rhash_size(*argv) == 1
        && nil_p(rb_ivar_get(M_DB, IV_DB_QUERY_LOG))
        && !rtest(rb_funcallv(self_val, ID_AR_READ_THROUGH, 0, ptr::null()))
    {
        let conds = *argv;
        let mut entry = SingleHashEntry {
            key: QNIL,
            val: QNIL,
            count: 0,
        };
        rb_hash_foreach(conds, single_hash_cb, &mut entry as *mut SingleHashEntry as VALUE);
        if entry.count == 1 && (exact_str_p(entry.val) || fixnum_p(entry.val)) && rubun_is_permanent_class(self_val) {
            let col_id: ID = if symbol_p(entry.key) {
                sym2id(entry.key)
            } else if exact_str_p(entry.key) {
                let mut tmp_k = entry.key;
                rb_check_id(&mut tmp_k)
            } else {
                0
            };
            if col_id != 0 {
                // Scope lookup borrow before any Ruby calls (eliminates &mut HashMap aliasing UB / UAF).
                let cached_plan = AR_FIND_BY_PLANS
                    .as_ref()
                    .and_then(|m| m.get(&(self_val, col_id)).map(std::sync::Arc::clone));
                let plan_opt: Option<std::sync::Arc<FindByPlan>> = match cached_plan {
                    Some(arc) => Some(arc),
                    None => {
                        let kstr_v = if symbol_p(entry.key) {
                            rb_sym2str(entry.key)
                        } else {
                            entry.key
                        };
                        let kb = std::slice::from_raw_parts(rstring_ptr(kstr_v), rstring_len(kstr_v) as usize);
                        let p = match std::str::from_utf8(kb) {
                            Ok(col_name) => compute_find_by_plan(self_val, col_name),
                            Err(_) => FindByPlan::new(false, ColKind::Text, QNIL, String::new()),
                        };
                        let arc = std::sync::Arc::new(p);
                        let map2 = AR_FIND_BY_PLANS.get_or_insert_with(HashMap::new);
                        if map2.len() < 512 {
                            rubun_gc_pin_class(self_val);
                            map2.insert((self_val, col_id), std::sync::Arc::clone(&arc));
                        }
                        Some(arc)
                    }
                };
                if let Some(plan) = plan_opt {
                    let val_ok = match plan.kind {
                        ColKind::Text => exact_str_p(entry.val),
                        ColKind::Int => fixnum_p(entry.val),
                    };
                    if plan.eligible && val_ok {
                        let sql_val = plan.sql_val;
                        let kind = plan.kind;

                        // Wave 83: Direct 40ns PRAGMA data_version cross-request row cache.
                        // Avoids opening BEGIN/SELECT 1/ROLLBACK snapshot or running SQLite when
                        // the DB has not changed (either locally or from any other process).
                        let mut xreq_ver83: Option<(VALUE, VALUE, VALUE, VALUE)> = None;
                        let mut fb_cache_key83: Option<FbRowCacheKey83> = None;
                        if !fast_skipped("w83_find_by_xreq") {
                            let val_key_opt = match kind {
                                ColKind::Int => Some(FbKeyVal83::Int(fix2long(entry.val))),
                                ColKind::Text => {
                                    let blen = rstring_len(entry.val) as usize;
                                    if blen <= 256 {
                                        let vb = std::slice::from_raw_parts(rstring_ptr(entry.val), blen);
                                        Some(FbKeyVal83::Text(vb.into()))
                                    } else {
                                        None
                                    }
                                }
                            };
                            if let Some(vk) = val_key_opt {
                                if let Some((conn, dv, wgen, lwgen)) =
                                    crate::fast_wave32::db_xreq_find_by_check83(M_DB)
                                {
                                    let pid = libc::getpid();
                                    let ckey = FbRowCacheKey83 {
                                        model: self_val,
                                        col_id,
                                        val: vk,
                                    };
                                    let hit_opt: Option<(bool, VALUE)> = {
                                        let guard = FB_ROW_CACHE83.read().unwrap();
                                        guard.as_ref().and_then(|c| {
                                            if c.pid != pid {
                                                return None;
                                            }
                                            c.entries.get(&ckey).and_then(|it| {
                                                if it.conn == conn
                                                    && it.dv == dv
                                                    && it.wgen == wgen
                                                    && it.lwgen == lwgen
                                                {
                                                    if it.is_nil {
                                                        Some((true, QNIL))
                                                    } else if !nil_p(FB_RB_POOL83)
                                                        && exact_ary_p(FB_RB_POOL83)
                                                        && (it.rb_slot as isize)
                                                            < rarray_len(FB_RB_POOL83)
                                                    {
                                                        Some((
                                                            false,
                                                            rarray_aref(
                                                                FB_RB_POOL83,
                                                                it.rb_slot as isize,
                                                            ),
                                                        ))
                                                    } else {
                                                        None
                                                    }
                                                } else {
                                                    None
                                                }
                                            })
                                        })
                                    };
                                    if let Some((is_nil, raw_row)) = hit_opt {
                                        if is_nil {
                                            return QNIL;
                                        }
                                        if let Some(rec) =
                                            crate::fast_wave32::hydrate_single_row_for_model83(
                                                self_val, raw_row,
                                            )
                                        {
                                            return rec;
                                        }
                                    }
                                    xreq_ver83 = Some((conn, dv, wgen, lwgen));
                                    fb_cache_key83 = Some(ckey);
                                }
                            }
                        }

                        let mut qcache_key = QNIL;
                        if ID_DB_OWN_QCACHE != 0 {
                            let qcache = rb_funcallv(M_DB, ID_DB_OWN_QCACHE, 0, ptr::null());
                            if exact_hash_p(qcache) {
                                let Some(kv) = build_find_by_qcache_key(&plan.sql_prefix, kind, entry.val) else {
                                    return rb_funcall_passing_block_kw(self_val, ID_AR_ORIG_FIND_BY, argc, argv, rb_pass_called_keywords());
                                };
                                let hit = rb_hash_lookup2(qcache, kv, QNIL);
                                if exact_hash_p(hit) {
                                    let rows = rb_hash_lookup2(hit, SYM_QC_ROWS, QNIL);
                                    if exact_ary_p(rows) {
                                        if ID_DB_SQL_INSTR != 0
                                            && !nil_p(M_AS_NOTIF_W17)
                                            && ID_NOTIF_SQL_CACHED != 0
                                            && rtest(rb_funcallv(M_DB, ID_DB_SQL_INSTR, 0, ptr::null()))
                                        {
                                            rb_funcallv(M_AS_NOTIF_W17, ID_NOTIF_SQL_CACHED, 1, &kv);
                                        }
                                        if rarray_len(rows) == 0 {
                                            return QNIL;
                                        }
                                        if ID_DB_REPLAY_HANDLE_W17 == 0 {
                                            ID_DB_REPLAY_HANDLE_W17 = rb_intern(c"replay_handle".as_ptr());
                                        }
                                        if rb_respond_to(M_DB, ID_DB_REPLAY_HANDLE_W17) != 0 {
                                            let rav = [hit, kv];
                                            let rh = rb_funcallv(M_DB, ID_DB_REPLAY_HANDLE_W17, 2, rav.as_ptr());
                                            struct ReplayBodyCtx { model: VALUE, stmt: VALUE }
                                            unsafe extern "C" fn replay_body_cb(a: VALUE) -> VALUE {
                                                let c = &*(a as *const ReplayBodyCtx);
                                                if rtest(rb_funcallv(M_DB, ID_DB_STEP_P, 1, &c.stmt)) {
                                                    rb_funcallv(c.model, ID_AR_FROM_STMT, 1, &c.stmt)
                                                } else {
                                                    QNIL
                                                }
                                            }
                                            let rctx = ReplayBodyCtx { model: self_val, stmt: rh };
                                            return rb_ensure(
                                                replay_body_cb,
                                                &rctx as *const ReplayBodyCtx as VALUE,
                                                db_finalize_ensure_cb,
                                                rh,
                                            );
                                        }
                                        return rb_funcall_passing_block_kw(self_val, ID_AR_ORIG_FIND_BY, argc, argv, rb_pass_called_keywords());
                                    }
                                }
                                qcache_key = kv;
                            }
                        }
                        let stmt = rb_funcallv(M_DB, ID_DB_PREPARE_PLAIN, 1, &sql_val);
                        let mut captured_raw: VALUE = QUNDEF;
                        let ex = FindByExec {
                            model: self_val,
                            stmt,
                            val: entry.val,
                            kind,
                            qcache_key,
                            plan: plan.as_ref(),
                            captured_raw_row: if xreq_ver83.is_some() {
                                &mut captured_raw as *mut VALUE
                            } else {
                                ptr::null_mut()
                            },
                        };
                        let res = rb_ensure(
                            find_by_body_cb,
                            &ex as *const FindByExec<'_> as VALUE,
                            db_finalize_ensure_cb,
                            stmt,
                        );
                        if let (Some((conn, dv, wgen, lwgen)), Some(ckey)) =
                            (xreq_ver83, fb_cache_key83)
                        {
                            // Store into FB_ROW_CACHE83 only if the version is still clean after the query
                            let is_nil = nil_p(res);
                            let frozen_row = if is_nil {
                                Some(QNIL)
                            } else if captured_raw != QUNDEF {
                                fb_freeze_raw_row83(captured_raw)
                            } else {
                                None
                            };
                            if let Some(frow) = frozen_row {
                                fb_ensure_rb_pool83();
                                let pid = libc::getpid();
                                let mut clear_slots: Vec<u32> = Vec::new();
                                let slot: u32 = {
                                    let mut guard = FB_ROW_CACHE83.write().unwrap();
                                    let cache = guard.get_or_insert_with(|| FbRowCache83 {
                                        pid,
                                        entries: HashMap::new(),
                                        free_slots: Vec::new(),
                                        next_slot: 0,
                                    });
                                    if cache.pid != pid || cache.entries.len() >= 512 {
                                        for (_, old) in cache.entries.drain() {
                                            if !old.is_nil {
                                                clear_slots.push(old.rb_slot);
                                            }
                                        }
                                        cache.pid = pid;
                                    }
                                    if is_nil {
                                        0
                                    } else if let Some(s) = cache.free_slots.pop() {
                                        s
                                    } else {
                                        let s = cache.next_slot;
                                        cache.next_slot = cache.next_slot.wrapping_add(1);
                                        s
                                    }
                                };
                                if !clear_slots.is_empty() {
                                    for &s in &clear_slots {
                                        rb_ary_store(FB_RB_POOL83, s as c_long, QNIL);
                                    }
                                }
                                if !is_nil {
                                    rb_ary_store(FB_RB_POOL83, slot as c_long, frow);
                                }
                                let mut overwritten: Option<u32> = None;
                                {
                                    let mut guard = FB_ROW_CACHE83.write().unwrap();
                                    if let Some(cache) = guard.as_mut() {
                                        if !clear_slots.is_empty() {
                                            cache.free_slots.extend_from_slice(&clear_slots);
                                        }
                                        if let Some(old) = cache.entries.insert(
                                            ckey,
                                            FbRowCacheItem83 {
                                                conn,
                                                dv,
                                                wgen,
                                                lwgen,
                                                is_nil,
                                                rb_slot: slot,
                                            },
                                        ) {
                                            if !old.is_nil {
                                                overwritten = Some(old.rb_slot);
                                            }
                                        }
                                    }
                                }
                                if let Some(os) = overwritten {
                                    rb_ary_store(FB_RB_POOL83, os as c_long, QNIL);
                                    let mut guard = FB_ROW_CACHE83.write().unwrap();
                                    if let Some(cache) = guard.as_mut() {
                                        cache.free_slots.push(os);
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
    rb_funcall_passing_block_kw(self_val, ID_AR_ORIG_FIND_BY, argc, argv, rb_pass_called_keywords())
}

unsafe extern "C" fn sum_body_cb(stmt: VALUE) -> VALUE {
    if rtest(rb_funcallv(M_DB, ID_DB_STEP_P, 1, &stmt)) {
        let av = [stmt, long2fix(0)];
        rb_funcallv(M_DB, ID_DB_COLUMN_INT, 2, av.as_ptr())
    } else {
        long2fix(0)
    }
}

unsafe extern "C" fn rubun_ar_sum(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if argc == 1
        && rb_keyword_given_p() == 0
        && rb_block_given_p() == 0
        && symbol_p(*argv)
        && nil_p(rb_ivar_get(M_DB, IV_DB_QUERY_LOG))
        && !rtest(rb_funcallv(self_val, ID_AR_READ_THROUGH, 0, ptr::null()))
    {
        let expr = *argv;
        let col_id = sym2id(expr);
        let cached = AR_SUM_PLANS.as_ref().and_then(|m| m.get(&(self_val, col_id)).copied());
        let sql_opt = match cached {
            Some(opt) => opt,
            None => {
                let s = rb_sym2str(expr);
                let sb = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
                let opt = if let Ok(col_name) = std::str::from_utf8(sb) {
                    if col_name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && rb_respond_to(self_val, ID_AR_TABLE_SQL) != 0
                        && rb_respond_to(self_val, ID_AR_SCHEMA_TYPES) != 0
                    {
                        let types = rb_funcallv(self_val, ID_AR_SCHEMA_TYPES, 0, ptr::null());
                        if exact_hash_p(types) && rb_hash_lookup2(types, expr, QNIL) == SYM_INTEGER {
                            let tbl_v = rb_funcallv(self_val, ID_AR_TABLE_SQL, 0, ptr::null());
                            if exact_str_p(tbl_v) {
                                let tbl_b = std::slice::from_raw_parts(rstring_ptr(tbl_v), rstring_len(tbl_v) as usize);
                                std::str::from_utf8(tbl_b).ok().map(|tbl| {
                                    let sql = format!("SELECT COALESCE(SUM({}), 0) FROM {}", col_name, tbl);
                                    let v = rb_str_new_frozen(rb_utf8_str_new(
                                        sql.as_ptr() as *const c_char,
                                        sql.len() as c_long,
                                    ));
                                    rubun_gc_pin(v);
                                    rubun_gc_pin(self_val);
                                    v
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                let map = AR_SUM_PLANS.get_or_insert_with(HashMap::new);
                if map.len() < 256 {
                    map.insert((self_val, col_id), opt);
                }
                opt
            }
        };
        if let Some(sql_val) = sql_opt {
            let stmt = rb_funcallv(M_DB, ID_DB_PREPARE_PLAIN, 1, &sql_val);
            return rb_ensure(sum_body_cb, stmt, db_finalize_ensure_cb, stmt);
        }
    }
    rb_funcall_passing_block_kw(self_val, ID_AR_ORIG_SUM, argc, argv, rb_pass_called_keywords())
}

/* ============================================================================
 * 7. Native Rust `ThrusterCache.call` & `GzipCache.call` Fastpaths
 * ============================================================================ */

static mut ID_ORIG_GZIP_CALL: ID = 0;
static mut ID_ORIG_TC_CALL: ID = 0;
static mut ID_ORIG_TC_CLEAR: ID = 0;
static mut ID_TC_ENABLED_P: ID = 0;
static mut FSTR_HTTP_ACCEPT_ENCODING: VALUE = QNIL;
static mut FSTR_REQUEST_METHOD: VALUE = QNIL;
static mut FSTR_PATH_INFO: VALUE = QNIL;
static mut FSTR_QUERY_STRING: VALUE = QNIL;
static mut FSTR_HTTP_HOST: VALUE = QNIL;
static mut FSTR_HTTP_UPGRADE: VALUE = QNIL;
static mut FSTR_HTTP_CONNECTION: VALUE = QNIL;
static mut FSTR_HTTP_RANGE: VALUE = QNIL;
static mut FSTR_HTTP_IF_NONE_MATCH: VALUE = QNIL;
static mut FSTR_X_CACHE: VALUE = QNIL;
static mut FSTR_HIT: VALUE = QNIL;
static mut FSTR_MISS: VALUE = QNIL;
static mut FSTR_BYPASS: VALUE = QNIL;
static mut FSTR_VARY: VALUE = QNIL;
static mut FSTR_VARY_CAP: VALUE = QNIL;
pub(crate) static mut FSTR_CC_LOWER: VALUE = QNIL;
static mut FSTR_CC_CAP: VALUE = QNIL;
static mut FSTR_CONTENT_TYPE_LOWER: VALUE = QNIL;
static mut FSTR_CONTENT_LENGTH_LOWER: VALUE = QNIL;
static mut FSTR_SET_COOKIE_LOWER: VALUE = QNIL;
static mut FSTR_ACCEPT_ENCODING: VALUE = QNIL;
static mut FSTR_HDR_LAST_MODIFIED73: VALUE = QNIL;
static mut FSTR_HDR_CONTENT_ENC73: VALUE = QNIL;
static mut FSTR_HDR_CSP73: VALUE = QNIL;
static mut FSTR_HDR_X_DOWNLOAD_OPTS73: VALUE = QNIL;
static mut FSTR_HDR_X_REQUEST_ID73: VALUE = QNIL;
static mut FSTR_HDR_DATE73: VALUE = QNIL;
static mut FSTR_HDR_EXPIRES73: VALUE = QNIL;
static mut FSTR_HDR_AGE73: VALUE = QNIL;
static mut FSTR_HDR_ACCEPT_RANGES73: VALUE = QNIL;
static mut FSTR_HDR_LINK73: VALUE = QNIL;
static mut FSTR_VAL_HTML_UTF8_74: VALUE = QNIL;
static mut FSTR_VAL_TEXT_UTF8_74: VALUE = QNIL;
static mut FSTR_VAL_JSON_UTF8_74: VALUE = QNIL;
static mut FSTR_VAL_CSS_UTF8_74: VALUE = QNIL;
static mut FSTR_VAL_JS_UTF8_74: VALUE = QNIL;
static mut FSTR_VAL_GZIP_74: VALUE = QNIL;
static mut FSTR_VAL_BYTES_74: VALUE = QNIL;
static mut FSTR_VAL_CC_60_74: VALUE = QNIL;
static mut FSTR_VAL_CC_300_74: VALUE = QNIL;
static mut FSTR_VAL_CC_3600_74: VALUE = QNIL;
static mut FSTR_VAL_CC_86400_74: VALUE = QNIL;
static mut FSTR_VAL_CC_1Y_74: VALUE = QNIL;

#[inline]
unsafe fn tc_cached_hdr_val74(v: &[u8]) -> VALUE {
    match v {
        b"SAMEORIGIN" => FSTR_DH_PAIRS[0].2,
        b"0" => FSTR_DH_PAIRS[1].2,
        b"nosniff" => FSTR_DH_PAIRS[2].2,
        b"none" => FSTR_DH_PAIRS[3].2,
        b"strict-origin-when-cross-origin" => FSTR_DH_PAIRS[4].2,
        b"Accept-Encoding" => FSTR_ACCEPT_ENCODING,
        b"text/html; charset=utf-8" => FSTR_VAL_HTML_UTF8_74,
        b"text/plain; charset=utf-8" => FSTR_VAL_TEXT_UTF8_74,
        b"application/json; charset=utf-8" => FSTR_VAL_JSON_UTF8_74,
        b"text/css; charset=utf-8" => FSTR_VAL_CSS_UTF8_74,
        b"application/javascript; charset=utf-8" => FSTR_VAL_JS_UTF8_74,
        b"gzip" => FSTR_VAL_GZIP_74,
        b"bytes" => FSTR_VAL_BYTES_74,
        b"public, max-age=60" => FSTR_VAL_CC_60_74,
        b"public, max-age=300" => FSTR_VAL_CC_300_74,
        b"public, max-age=3600" => FSTR_VAL_CC_3600_74,
        b"public, max-age=86400" => FSTR_VAL_CC_86400_74,
        b"public, max-age=31536000" => FSTR_VAL_CC_1Y_74,
        _ => rb_utf8_str_new(v.as_ptr() as *const c_char, v.len() as c_long),
    }
}

#[inline]
unsafe fn tc_cached_hdr_key_val73(k: &[u8]) -> VALUE {
    match k {
        b"content-type" => FSTR_CONTENT_TYPE_LOWER,
        b"content-length" => FSTR_CONTENT_LENGTH_LOWER,
        b"cache-control" => FSTR_CC_LOWER,
        b"etag" => FSTR_ETAG_LOWER,
        b"vary" => FSTR_VARY,
        b"location" => FSTR_LOCATION_LOWER67,
        b"last-modified" => FSTR_HDR_LAST_MODIFIED73,
        b"content-encoding" => FSTR_HDR_CONTENT_ENC73,
        b"x-frame-options" => FSTR_DH_PAIRS[0].1,
        b"x-xss-protection" => FSTR_DH_PAIRS[1].1,
        b"x-content-type-options" => FSTR_DH_PAIRS[2].1,
        b"x-permitted-cross-domain-policies" => FSTR_DH_PAIRS[3].1,
        b"referrer-policy" => FSTR_DH_PAIRS[4].1,
        b"content-security-policy" => FSTR_HDR_CSP73,
        b"x-download-options" => FSTR_HDR_X_DOWNLOAD_OPTS73,
        b"x-request-id" => FSTR_HDR_X_REQUEST_ID73,
        b"date" => FSTR_HDR_DATE73,
        b"expires" => FSTR_HDR_EXPIRES73,
        b"age" => FSTR_HDR_AGE73,
        b"accept-ranges" => FSTR_HDR_ACCEPT_RANGES73,
        b"link" => FSTR_HDR_LINK73,
        _ => rb_utf8_str_new(k.as_ptr() as *const c_char, k.len() as c_long),
    }
}

enum TcKeyBuf73 {
    Stack(core::mem::MaybeUninit<[u8; 384]>, usize),
    Heap(Vec<u8>),
}

impl TcKeyBuf73 {
    #[inline]
    fn new() -> Self {
        Self::Stack(core::mem::MaybeUninit::uninit(), 0)
    }

    #[inline]
    fn push_slice(&mut self, bytes: &[u8]) {
        match self {
            Self::Stack(arr, len) => {
                if *len + bytes.len() <= 384 {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            (arr.as_mut_ptr() as *mut u8).add(*len),
                            bytes.len(),
                        );
                    }
                    *len += bytes.len();
                } else {
                    let mut v = Vec::with_capacity((*len + bytes.len()).max(512));
                    unsafe {
                        v.extend_from_slice(std::slice::from_raw_parts(arr.as_ptr() as *const u8, *len));
                    }
                    v.extend_from_slice(bytes);
                    *self = Self::Heap(v);
                }
            }
            Self::Heap(v) => v.extend_from_slice(bytes),
        }
    }

    #[inline]
    fn push_len_prefixed(&mut self, bytes: &[u8]) {
        self.push_slice(&(bytes.len() as u32).to_le_bytes());
        self.push_slice(bytes);
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack(arr, len) => unsafe {
                std::slice::from_raw_parts(arr.as_ptr() as *const u8, *len)
            },
            Self::Heap(v) => v.as_slice(),
        }
    }

    #[inline]
    fn to_boxed(&self) -> Box<[u8]> {
        self.as_slice().into()
    }
}

#[inline]
fn contains_ascii_ci(hay: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if hay.len() < needle_lower.len() {
        return false;
    }
    hay.windows(needle_lower.len())
        .any(|w| w.iter().zip(needle_lower).all(|(&a, &b)| a.to_ascii_lowercase() == b))
}

unsafe extern "C" fn rubun_gzip_cache_call(self_val: VALUE, app: VALUE, env: VALUE) -> VALUE {
    if exact_hash_p(env) {
        let ae = rb_hash_lookup2(env, FSTR_HTTP_ACCEPT_ENCODING, QNIL);
        let wants_gzip = if exact_str_p(ae) {
            let b = std::slice::from_raw_parts(rstring_ptr(ae), rstring_len(ae) as usize);
            contains_ascii_ci(b, b"gzip")
        } else {
            false
        };
        if !wants_gzip {
            return rb_funcallv(app, rubun_id_call, 1, &env);
        }
    }
    let av = [app, env];
    rb_funcallv(self_val, ID_ORIG_GZIP_CALL, 2, av.as_ptr())
}

// Native concurrent HTTP public cache for ThrusterCache.call.
// Wave 75: Bounded GC-rooted Ruby Array slot pool (TC_RB_POOL, pinned ONCE at boot —
// zero per-entry immortal GC pins, 100% GC.compact safe, zero locks across Ruby allocs,
// and 1 rb_hash_dup + zero body memcpy on normal GET hits!).
struct CachedHttpItem {
    status: i64,
    headers: Arc<[(Box<[u8]>, Box<[u8]>)]>, // normalized lowercase header pairs (used on cold 304)
    etag: Option<Box<str>>,
    rb_slot: u32, // TC_RB_POOL[2*rb_slot] = frozen hdrs Hash (incl. x-cache=hit), [2*rb_slot+1] = frozen body String or QNIL
    variant: Box<[(Box<str>, Box<[u8]>, bool)]>, // (Rack HTTP_* env key name, expected value bytes, is_accept_encoding)
    expires_at: f64,
    size: usize,
    // Wave 83: Pre-formatted HTTP/1.1 wire header prefix (status line + validated lowercase
    // headers + "x-cache: hit\r\n", excluding content-length/connection/date) for zero-alloc
    // direct socket writes from Puma::Response#handle_request.
    wire_hdrs_11: Box<[u8]>,
    wire_has_date: bool,
    wire_ok: bool,
}

struct NativeHttpCache {
    entries: HashMap<Box<[u8]>, CachedHttpItem>,
    free_slots: Vec<u32>,
    next_slot: u32,
    total_size: usize,
    max_bytes: usize,
}

static NATIVE_HTTP_CACHE: RwLock<Option<NativeHttpCache>> = RwLock::new(None);
static NATIVE_HTTP_CACHE_NONEMPTY: AtomicBool = AtomicBool::new(false);
static mut TC_RB_POOL: VALUE = QNIL;

#[inline]
unsafe fn tc_ensure_rb_pool() {
    if nil_p(TC_RB_POOL) {
        TC_RB_POOL = rb_ary_new();
        rubun_gc_pin(TC_RB_POOL);
    }
}

#[inline]
unsafe fn tc_rb_pool_read(slot: u32) -> (VALUE, VALUE) {
    if !nil_p(TC_RB_POOL) && exact_ary_p(TC_RB_POOL) {
        let base = (slot as isize) * 2;
        if base + 1 < rarray_len(TC_RB_POOL) {
            return (rarray_aref(TC_RB_POOL, base), rarray_aref(TC_RB_POOL, base + 1));
        }
    }
    (QNIL, QNIL)
}

#[inline]
unsafe fn tc_rb_pool_clear_slots(slots: &[u32]) {
    if slots.is_empty() || nil_p(TC_RB_POOL) {
        return;
    }
    for &s in slots {
        let base = (s as c_long) * 2;
        rb_ary_store(TC_RB_POOL, base, QNIL);
        rb_ary_store(TC_RB_POOL, base + 1, QNIL);
    }
}

#[inline]
unsafe fn thruster_cache_enabled_fast() -> bool {
    let p = libc::getenv(c"ROUNDHOUSE_RESPONSE_CACHE".as_ptr());
    if p.is_null() {
        return true;
    }
    !(*p == b'0' as c_char && *p.add(1) == 0)
}

#[inline]
fn monotonic_secs() -> f64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as f64) + (ts.tv_nsec as f64) * 1e-9
}

fn parse_public_cc_lifetime(cc: &str) -> Option<u64> {
    let mut is_public = false;
    let mut s_maxage: Option<u64> = None;
    let mut maxage: Option<u64> = None;
    for part in cc.split(',') {
        let t = part.trim();
        let dir_name = t.split('=').next().unwrap_or(t).trim();
        if dir_name.eq_ignore_ascii_case("no-cache")
            || dir_name.eq_ignore_ascii_case("no-store")
            || dir_name.eq_ignore_ascii_case("private")
        {
            return None;
        }
        if t.eq_ignore_ascii_case("public") {
            is_public = true;
        } else if let Some(rest) = t.strip_prefix("s-max-age=").or_else(|| t.strip_prefix("s-maxage=")) {
            if let Ok(v) = rest.trim().parse::<u64>() {
                s_maxage = Some(v);
            }
        } else if let Some(rest) = t.strip_prefix("max-age=") {
            if let Ok(v) = rest.trim().parse::<u64>() {
                maxage = Some(v);
            }
        }
    }
    if !is_public {
        return None;
    }
    let secs = s_maxage.or(maxage)?;
    if secs > 0 { Some(secs) } else { None }
}

/// Length-prefixed binary key framing — immune to `\n` / `?` / `%0a` cross-host/Vary key collisions.
#[inline]
fn tc_push_len_prefixed(dst: &mut Vec<u8>, bytes: &[u8]) {
    dst.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    dst.extend_from_slice(bytes);
}

unsafe fn set_x_cache(resp: VALUE, val: VALUE) -> VALUE {
    if exact_ary_p(resp) && rarray_len(resp) >= 3 {
        let st = rarray_aref(resp, 0);
        if fixnum_p(st) && fix2long(st) < 0 {
            return resp;
        }
        let hdrs = rarray_aref(resp, 1);
        if exact_hash_p(hdrs) && !obj_frozen(hdrs) {
            rb_hash_aset(hdrs, FSTR_X_CACHE, val);
            return resp;
        }
        if exact_hash_p(hdrs) {
            let dup = rb_hash_dup(hdrs);
            rb_hash_aset(dup, FSTR_X_CACHE, val);
            let elts = [st, dup, rarray_aref(resp, 2)];
            return rb_ary_new_from_values(3, elts.as_ptr());
        }
    }
    resp
}

struct CopyHeadersCtx {
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
    vary_val: Option<String>,
    etag: Option<String>,
    size_acc: usize,
    ok: bool,
}

unsafe extern "C" fn copy_lower_headers_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let ctx = &mut *(arg as *mut CopyHeadersCtx);
    if !exact_str_p(k) || !exact_str_p(v) {
        ctx.ok = false;
        return 1;
    }
    let kb = std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize);
    // Never cache responses carrying Set-Cookie!
    if kb.eq_ignore_ascii_case(b"set-cookie") {
        ctx.ok = false;
        return 1;
    }
    if kb.eq_ignore_ascii_case(b"x-cache") {
        return 0;
    }
    let vb = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
    let lk: Vec<u8> = kb.iter().map(|b| b.to_ascii_lowercase()).collect();
    if lk.as_slice() == b"etag" {
        if let Ok(s) = std::str::from_utf8(vb) {
            ctx.etag = Some(s.to_string());
        }
    } else if lk.as_slice() == b"vary" {
        if let Ok(s) = std::str::from_utf8(vb) {
            ctx.vary_val = Some(s.to_string());
        }
    }
    ctx.size_acc += lk.len() + vb.len() + 32;
    ctx.pairs.push((lk, vb.to_vec()));
    0
}

#[inline]
fn rack_env_key_name_for_header(name_lower: &str) -> String {
    let mut s = String::with_capacity(5 + name_lower.len());
    s.push_str("HTTP_");
    for b in name_lower.bytes() {
        s.push(if b == b'-' { '_' } else { (b as char).to_ascii_uppercase() });
    }
    s
}

#[inline]
unsafe fn lookup_env_str_by_name(env: VALUE, env_key: &str) -> VALUE {
    let k = rb_utf8_str_new(env_key.as_ptr() as *const c_char, env_key.len() as c_long);
    rb_hash_lookup2(env, k, QNIL)
}

unsafe extern "C" fn rubun_tc_mw_call79(self_val: VALUE, env: VALUE) -> VALUE {
    if !special_const_p(self_val)
        && rbasic_class(self_val) == C_TC_MW79
        && !nil_p(M_TC79)
        && c_hook_still_active_w17(
            SC_TC79,
            ID_TC_CALL79,
            ptr::addr_of_mut!(TC_CALL_EP79),
            ptr::addr_of_mut!(TC_CALL_OK79),
        )
    {
        let app = rb_ivar_get(self_val, IV_TC_MW_APP79);
        return rubun_thruster_cache_call(M_TC79, app, env);
    }
    rb_funcallv(self_val, ID_ORIG_TC_MW_CALL79, 1, &env)
}

unsafe extern "C" fn rubun_thruster_cache_call(self_val: VALUE, app: VALUE, env: VALUE) -> VALUE {
    if !exact_hash_p(env) {
        let av = [app, env];
        return rb_funcallv(self_val, ID_ORIG_TC_CALL, 2, av.as_ptr());
    }
    // 1. Check enabled? first (1 atomic/cached check; avoids env lookup when cache is disabled), then GET/HEAD.
    if !thruster_cache_enabled_fast() {
        let resp = crate::fast_rails::rubun_dispatch_mw_call(app, env);
        return set_x_cache(resp, FSTR_BYPASS);
    }
    let method_v = rb_hash_lookup2(env, FSTR_REQUEST_METHOD, QNIL);
    let is_get_or_head = if exact_str_p(method_v) {
        let mb = std::slice::from_raw_parts(rstring_ptr(method_v), rstring_len(method_v) as usize);
        mb == b"GET" || mb == b"HEAD"
    } else {
        false
    };
    if !is_get_or_head {
        let resp = crate::fast_rails::rubun_dispatch_mw_call(app, env);
        return set_x_cache(resp, FSTR_BYPASS);
    }
    // Bypass WebSocket upgrade or Range requests
    let upg = rb_hash_lookup2(env, FSTR_HTTP_UPGRADE, QNIL);
    if exact_str_p(upg) {
        let b = std::slice::from_raw_parts(rstring_ptr(upg), rstring_len(upg) as usize);
        if b.eq_ignore_ascii_case(b"websocket") {
            let resp = crate::fast_rails::rubun_dispatch_mw_call(app, env);
            return set_x_cache(resp, FSTR_BYPASS);
        }
    }
    let conn = rb_hash_lookup2(env, FSTR_HTTP_CONNECTION, QNIL);
    if exact_str_p(conn) {
        let b = std::slice::from_raw_parts(rstring_ptr(conn), rstring_len(conn) as usize);
        if b == b"Upgrade" {
            let resp = crate::fast_rails::rubun_dispatch_mw_call(app, env);
            return set_x_cache(resp, FSTR_BYPASS);
        }
    }
    let rng = rb_hash_lookup2(env, FSTR_HTTP_RANGE, QNIL);
    if exact_str_p(rng) && rstring_len(rng) > 0 {
        let resp = rb_funcallv(app, rubun_id_call, 1, &env);
        return set_x_cache(resp, FSTR_BYPASS);
    }

    let path_v = rb_hash_lookup2(env, FSTR_PATH_INFO, FSTR_EMPTY);
    let qs_v = rb_hash_lookup2(env, FSTR_QUERY_STRING, FSTR_EMPTY);
    let host_v = rb_hash_lookup2(env, FSTR_HTTP_HOST, FSTR_EMPTY);
    if !exact_str_p(path_v) || (!nil_p(qs_v) && !exact_str_p(qs_v)) || (!nil_p(host_v) && !exact_str_p(host_v)) {
        let av = [app, env];
        return rb_funcallv(self_val, ID_ORIG_TC_CALL, 2, av.as_ptr());
    }
    let mb = std::slice::from_raw_parts(rstring_ptr(method_v), rstring_len(method_v) as usize);
    let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
    let qb = if exact_str_p(qs_v) {
        std::slice::from_raw_parts(rstring_ptr(qs_v), rstring_len(qs_v) as usize)
    } else {
        b""
    };
    let hb = if exact_str_p(host_v) {
        std::slice::from_raw_parts(rstring_ptr(host_v), rstring_len(host_v) as usize)
    } else {
        b""
    };
    let uri_len = pb.len() + if qb.is_empty() { 0 } else { 1 + qb.len() };
    if uri_len >= 2048 || hb.len() > 512 {
        let resp = rb_funcallv(app, rubun_id_call, 1, &env);
        return set_x_cache(resp, FSTR_BYPASS);
    }

    let is_head = mb == b"HEAD";
    let cache_nonempty = NATIVE_HTTP_CACHE_NONEMPTY.load(Ordering::Relaxed);

    // Wave 76: Avoid constructing base_key before app.call(env) when the cache is completely empty
    // (zero-overhead fast miss for dynamic/uncached apps). Only materialize it on lookup or cacheable store.
    let mut base_key = TcKeyBuf73::new();
    let mut base_key_built = false;

    // 2. Fast concurrent read-lock cache lookup (zero heap mallocs & zero body memcpy under read lock!)
    if cache_nonempty {
        base_key.push_len_prefixed(mb);
        base_key.push_len_prefixed(pb);
        base_key.push_len_prefixed(qb);
        base_key.push_len_prefixed(hb);
        base_key_built = true;
        let now = monotonic_secs();
        let inm = rb_hash_lookup2(env, FSTR_HTTP_IF_NONE_MATCH, QNIL);
        let inm_owned: Option<String> = if exact_str_p(inm) && rstring_len(inm) > 0 {
            let ib = std::slice::from_raw_parts(rstring_ptr(inm), rstring_len(inm) as usize);
            std::str::from_utf8(ib).ok().map(|s| s.to_string())
        } else {
            None
        };

        let mut expired_key: Option<Box<[u8]>> = None;
        enum TcHit75 {
            Normal(i64, VALUE, VALUE),
            NotModified(Arc<[(Box<[u8]>, Box<[u8]>)]>),
        }
        let hit_data: Option<TcHit75> = {
            let guard = NATIVE_HTTP_CACHE.read().unwrap();
            if let Some(cache) = guard.as_ref() {
                if let Some(item) = cache.entries.get(base_key.as_slice()) {
                    if item.expires_at < now {
                        expired_key = Some(base_key.to_boxed());
                        None
                    } else {
                        let mut var_ok = true;
                        for (ekey, expected, is_ae) in item.variant.iter() {
                            let actual_v = if *is_ae {
                                rb_hash_lookup2(env, FSTR_HTTP_ACCEPT_ENCODING, QNIL)
                            } else {
                                lookup_env_str_by_name(env, ekey)
                            };
                            let actual_b = if exact_str_p(actual_v) {
                                std::slice::from_raw_parts(rstring_ptr(actual_v), rstring_len(actual_v) as usize)
                            } else {
                                b""
                            };
                            if actual_b != expected.as_ref() {
                                var_ok = false;
                                break;
                            }
                        }
                        if var_ok {
                            let is_304 = match (inm_owned.as_deref(), item.etag.as_deref()) {
                                (Some(is), Some(et)) => is.split(',').any(|c| c.trim() == et),
                                _ => false,
                            };
                            if is_304 {
                                Some(TcHit75::NotModified(Arc::clone(&item.headers)))
                            } else {
                                let (hdr_tpl, body_s) = tc_rb_pool_read(item.rb_slot);
                                if exact_hash_p(hdr_tpl) {
                                    Some(TcHit75::Normal(item.status, hdr_tpl, body_s))
                                } else {
                                    None
                                }
                            }
                        } else {
                            let mut vkey = TcKeyBuf73::new();
                            vkey.push_slice(base_key.as_slice());
                            for (ekey, _, is_ae) in item.variant.iter() {
                                let actual_v = if *is_ae {
                                    rb_hash_lookup2(env, FSTR_HTTP_ACCEPT_ENCODING, QNIL)
                                } else {
                                    lookup_env_str_by_name(env, ekey)
                                };
                                let actual_b = if exact_str_p(actual_v) {
                                    std::slice::from_raw_parts(rstring_ptr(actual_v), rstring_len(actual_v) as usize)
                                } else {
                                    b""
                                };
                                vkey.push_len_prefixed(actual_b);
                            }
                            if let Some(vitem) = cache.entries.get(vkey.as_slice()) {
                                if vitem.expires_at >= now {
                                    let is_304 = match (inm_owned.as_deref(), vitem.etag.as_deref()) {
                                        (Some(is), Some(et)) => is.split(',').any(|c| c.trim() == et),
                                        _ => false,
                                    };
                                    if is_304 {
                                        Some(TcHit75::NotModified(Arc::clone(&vitem.headers)))
                                    } else {
                                        let (hdr_tpl, body_s) = tc_rb_pool_read(vitem.rb_slot);
                                        if exact_hash_p(hdr_tpl) {
                                            Some(TcHit75::Normal(vitem.status, hdr_tpl, body_s))
                                        } else {
                                            None
                                        }
                                    }
                                } else {
                                    expired_key = Some(vkey.to_boxed());
                                    None
                                }
                            } else {
                                None
                            }
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(ek) = expired_key {
            let mut freed_slot: Option<u32> = None;
            {
                let mut guard = NATIVE_HTTP_CACHE.write().unwrap();
                if let Some(cache) = guard.as_mut() {
                    if let Some(old) = cache.entries.remove(ek.as_ref()) {
                        cache.total_size = cache.total_size.saturating_sub(old.size);
                        freed_slot = Some(old.rb_slot);
                    }
                    if cache.entries.is_empty() {
                        NATIVE_HTTP_CACHE_NONEMPTY.store(false, Ordering::Relaxed);
                    }
                }
            }
            if let Some(fs) = freed_slot {
                tc_rb_pool_clear_slots(&[fs]);
                let mut guard = NATIVE_HTTP_CACHE.write().unwrap();
                if let Some(cache) = guard.as_mut() {
                    cache.free_slots.push(fs);
                }
            }
        }

        if let Some(hit) = hit_data {
            match hit {
                TcHit75::Normal(status, hdr_tpl, body_s) => {
                    let out_hdrs = rb_hash_dup(hdr_tpl);
                    let out_body = if is_head || nil_p(body_s) {
                        rb_ary_new()
                    } else {
                        rb_ary_new_from_values(1, &body_s)
                    };
                    let elts = [long2fix(status), out_hdrs, out_body];
                    return rb_ary_new_from_values(3, elts.as_ptr());
                }
                TcHit75::NotModified(hdr_pairs) => {
                    let out_hdrs = rb_hash_new_capa((hdr_pairs.len() + 1) as c_long);
                    for (k, v) in hdr_pairs.iter() {
                        if k.as_ref() == b"content-type" || k.as_ref() == b"content-length" {
                            continue;
                        }
                        let ks = tc_cached_hdr_key_val73(k.as_ref());
                        let vs = tc_cached_hdr_val74(v.as_ref());
                        rb_hash_aset(out_hdrs, ks, vs);
                    }
                    rb_hash_aset(out_hdrs, FSTR_X_CACHE, FSTR_HIT);
                    let out_body = rb_ary_new();
                    let elts = [long2fix(304), out_hdrs, out_body];
                    return rb_ary_new_from_values(3, elts.as_ptr());
                }
            }
        }
    }

    // 3. Cache miss -> invoke app
    let resp = rb_funcallv(app, rubun_id_call, 1, &env);
    if !exact_ary_p(resp) || rarray_len(resp) < 3 {
        return resp;
    }
    let st_v = rarray_aref(resp, 0);
    let hdrs_v = rarray_aref(resp, 1);
    let body_v = rarray_aref(resp, 2);
    if !fixnum_p(st_v) || !exact_hash_p(hdrs_v) {
        return set_x_cache(resp, FSTR_MISS);
    }
    let status = fix2long(st_v);
    if status < 0 {
        return resp;
    }
    if status < 200 || status > 399 || status == 304 {
        return set_x_cache(resp, FSTR_MISS);
    }
    let vary_v = {
        let v = rb_hash_lookup2(hdrs_v, FSTR_VARY, QNIL);
        if nil_p(v) { rb_hash_lookup2(hdrs_v, FSTR_VARY_CAP, QNIL) } else { v }
    };
    if exact_str_p(vary_v) {
        let vb = std::slice::from_raw_parts(rstring_ptr(vary_v), rstring_len(vary_v) as usize);
        if vb.contains(&b'*') {
            return set_x_cache(resp, FSTR_MISS);
        }
    }
    let cc_v = {
        let v = rb_hash_lookup2(hdrs_v, FSTR_CC_LOWER, QNIL);
        if nil_p(v) { rb_hash_lookup2(hdrs_v, FSTR_CC_CAP, QNIL) } else { v }
    };
    if !exact_str_p(cc_v) {
        return set_x_cache(resp, FSTR_MISS);
    }
    let cc_b = std::slice::from_raw_parts(rstring_ptr(cc_v), rstring_len(cc_v) as usize);
    let Some(lifetime) = std::str::from_utf8(cc_b).ok().and_then(parse_public_cc_lifetime) else {
        return set_x_cache(resp, FSTR_MISS);
    };
    // Only cache simple single-chunk Array bodies (standard Rack response)
    if !exact_ary_p(body_v) || rarray_len(body_v) != 1 {
        return set_x_cache(resp, FSTR_MISS);
    }
    let chunk = rarray_aref(body_v, 0);
    if special_const_p(chunk) || !rb_type_p(chunk, RUBY_T_STRING) {
        return set_x_cache(resp, FSTR_MISS);
    }
    let blen = rstring_len(chunk) as usize;
    if blen > (1 << 20) {
        return set_x_cache(resp, FSTR_MISS);
    }

    if !base_key_built {
        let mb2 = std::slice::from_raw_parts(rstring_ptr(method_v), rstring_len(method_v) as usize);
        let pb2 = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
        let qb2 = if exact_str_p(qs_v) {
            std::slice::from_raw_parts(rstring_ptr(qs_v), rstring_len(qs_v) as usize)
        } else {
            b""
        };
        let hb2 = if exact_str_p(host_v) {
            std::slice::from_raw_parts(rstring_ptr(host_v), rstring_len(host_v) as usize)
        } else {
            b""
        };
        base_key.push_len_prefixed(mb2);
        base_key.push_len_prefixed(pb2);
        base_key.push_len_prefixed(qb2);
        base_key.push_len_prefixed(hb2);
    }

    let now = monotonic_secs();
    let mut cctx = CopyHeadersCtx {
        pairs: Vec::with_capacity(rhash_size(hdrs_v) + 2),
        vary_val: None,
        etag: None,
        size_acc: blen + base_key.as_slice().len() + 256,
        ok: true,
    };
    rb_hash_foreach(hdrs_v, copy_lower_headers_cb, &mut cctx as *mut CopyHeadersCtx as VALUE);
    if !cctx.ok {
        return set_x_cache(resp, FSTR_MISS);
    }
    if cctx.vary_val.is_none() {
        cctx.pairs.push((b"vary".to_vec(), b"Accept-Encoding".to_vec()));
        cctx.vary_val = Some("Accept-Encoding".to_string());
    }
    let mut variant_vec: Vec<(Box<str>, Box<[u8]>, bool)> = Vec::new();
    if let Some(ref svs) = cctx.vary_val {
        let mut names: Vec<String> = svs
            .split(',')
            .map(|x| x.trim().to_ascii_lowercase())
            .filter(|x| !x.is_empty() && x.len() <= 64)
            .collect();
        names.sort();
        names.dedup();
        if names.len() > 8 {
            return set_x_cache(resp, FSTR_MISS);
        }
        for nm in names {
            let ekey = rack_env_key_name_for_header(&nm);
            let is_ae = ekey == "HTTP_ACCEPT_ENCODING";
            let val_v = if is_ae {
                rb_hash_lookup2(env, FSTR_HTTP_ACCEPT_ENCODING, QNIL)
            } else {
                lookup_env_str_by_name(env, &ekey)
            };
            let val_b: Box<[u8]> = if exact_str_p(val_v) {
                std::slice::from_raw_parts(rstring_ptr(val_v), rstring_len(val_v) as usize).into()
            } else {
                Box::new([])
            };
            variant_vec.push((ekey.into_boxed_str(), val_b, is_ae));
        }
    }
    let variant: Box<[(Box<str>, Box<[u8]>, bool)]> = variant_vec.into_boxed_slice();

    // Wave 75: Build isolated frozen Ruby body & frozen hit-header template outside any lock!
    tc_ensure_rb_pool();
    let body_enc_idx = string_encoding_index(chunk);
    let cached_body_str = if blen == 0 {
        QNIL
    } else {
        let enc = rb_enc_from_index(body_enc_idx);
        let bs = rb_enc_str_new(rstring_ptr(chunk) as *const c_char, blen as c_long, enc);
        rb_obj_freeze(bs);
        bs
    };

    // Build response headers for THIS miss ("x-cache" => "miss") and frozen hit template ("x-cache" => "hit")
    let resp_hdrs = rb_hash_new_capa((cctx.pairs.len() + 1) as c_long);
    let hit_hdrs_tpl = rb_hash_new_capa((cctx.pairs.len() + 1) as c_long);
    for (k, v) in &cctx.pairs {
        let ks = tc_cached_hdr_key_val73(k.as_slice());
        let vs_miss = rb_utf8_str_new(v.as_ptr() as *const c_char, v.len() as c_long);
        let vs_hit = tc_cached_hdr_val74(v.as_slice());
        if !obj_frozen(vs_hit) {
            rb_obj_freeze(vs_hit);
        }
        rb_hash_aset(resp_hdrs, ks, vs_miss);
        rb_hash_aset(hit_hdrs_tpl, ks, vs_hit);
    }
    rb_hash_aset(resp_hdrs, FSTR_X_CACHE, FSTR_MISS);
    rb_hash_aset(hit_hdrs_tpl, FSTR_X_CACHE, FSTR_HIT);
    rb_obj_freeze(hit_hdrs_tpl);

    let cached_headers: Arc<[(Box<[u8]>, Box<[u8]>)]> = cctx
        .pairs
        .into_iter()
        .map(|(k, v)| (k.into_boxed_slice(), v.into_boxed_slice()))
        .collect::<Vec<_>>()
        .into();

    // Wave 83: Pre-format HTTP/1.1 wire header prefix for direct Puma socket write fastpath.
    let mut wire_ok = status >= 200 && status <= 399 && status != 204 && status != 205 && status != 304;
    let mut wire_has_date = false;
    let mut wire_hdrs_vec: Vec<u8> = Vec::new();
    if wire_ok {
        wire_hdrs_vec.reserve(512);
        if status == 200 {
            wire_hdrs_vec.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        } else if let Some(phrase) = crate::fast_wave30::puma_status_phrase(status) {
            wire_hdrs_vec.extend_from_slice(b"HTTP/1.1 ");
            let mut nbuf = [0u8; 24];
            wire_hdrs_vec.extend_from_slice(fmt_i64_bytes(status, &mut nbuf));
            wire_hdrs_vec.push(b' ');
            wire_hdrs_vec.extend_from_slice(phrase);
            wire_hdrs_vec.extend_from_slice(b"\r\n");
        } else {
            wire_ok = false;
        }
    }
    if wire_ok {
        for (k, v) in cached_headers.iter() {
            let kb = k.as_ref();
            let vb = v.as_ref();
            if !kb.is_ascii() || crate::fast_wave30::illegal_header_key_bytes(kb) {
                if !kb.is_ascii() {
                    wire_ok = false;
                    break;
                }
                continue;
            }
            if kb == b"content-length" || kb == b"status" || kb.starts_with(b"rack.") {
                continue;
            }
            if kb == b"transfer-encoding" {
                wire_ok = false;
                break;
            }
            if kb == b"date" {
                wire_has_date = true;
            }
            if crate::fast_wave30::illegal_header_value_bytes(vb) {
                if vb.contains(&b'\n') {
                    wire_ok = false;
                    break;
                }
                continue;
            }
            wire_hdrs_vec.extend_from_slice(kb);
            wire_hdrs_vec.extend_from_slice(b": ");
            wire_hdrs_vec.extend_from_slice(vb);
            wire_hdrs_vec.extend_from_slice(b"\r\n");
        }
        if wire_ok {
            wire_hdrs_vec.extend_from_slice(b"x-cache: hit\r\n");
        } else {
            wire_hdrs_vec.clear();
        }
    }
    let wire_hdrs_11: Box<[u8]> = wire_hdrs_vec.into_boxed_slice();

    // Step A (write lock): reserve a free slot in TC_RB_POOL
    let slot: u32 = {
        let mut guard = NATIVE_HTTP_CACHE.write().unwrap();
        let cache = guard.get_or_insert_with(|| NativeHttpCache {
            entries: HashMap::new(),
            free_slots: Vec::new(),
            next_slot: 0,
            total_size: 0,
            max_bytes: 64 << 20,
        });
        if let Some(s) = cache.free_slots.pop() {
            s
        } else {
            let s = cache.next_slot;
            cache.next_slot = cache.next_slot.wrapping_add(1);
            s
        }
    };

    // Step B (NO lock held): publish frozen Ruby values into reserved TC_RB_POOL slot
    rb_ary_store(TC_RB_POOL, (slot as c_long) * 2, hit_hdrs_tpl);
    rb_ary_store(TC_RB_POOL, (slot as c_long) * 2 + 1, cached_body_str);

    // Step C (write lock): insert cache item and collect any evicted/overwritten slots
    let mut evicted_slots: Vec<u32> = Vec::new();
    {
        let mut guard = NATIVE_HTTP_CACHE.write().unwrap();
        let cache = guard.get_or_insert_with(|| NativeHttpCache {
            entries: HashMap::new(),
            free_slots: Vec::new(),
            next_slot: 0,
            total_size: 0,
            max_bytes: 64 << 20,
        });
        if cache.total_size + cctx.size_acc > cache.max_bytes {
            evicted_slots.reserve(cache.entries.len());
            for (_, old_item) in cache.entries.drain() {
                evicted_slots.push(old_item.rb_slot);
            }
            cache.total_size = 0;
        }
        let store_key: Box<[u8]> = if let Some(existing) = cache.entries.get(base_key.as_slice()) {
            if existing.variant != variant {
                let mut vk = TcKeyBuf73::new();
                vk.push_slice(base_key.as_slice());
                for (_, val_b, _) in variant.iter() {
                    vk.push_len_prefixed(val_b.as_ref());
                }
                vk.to_boxed()
            } else {
                base_key.to_boxed()
            }
        } else {
            base_key.to_boxed()
        };
        if let Some(old) = cache.entries.remove(store_key.as_ref()) {
            cache.total_size = cache.total_size.saturating_sub(old.size);
            evicted_slots.push(old.rb_slot);
        }
        cache.total_size += cctx.size_acc;
        cache.entries.insert(
            store_key,
            CachedHttpItem {
                status,
                headers: cached_headers,
                etag: cctx.etag.map(|s| s.into_boxed_str()),
                rb_slot: slot,
                variant,
                expires_at: now + (lifetime as f64),
                size: cctx.size_acc,
                wire_hdrs_11,
                wire_has_date,
                wire_ok,
            },
        );
        NATIVE_HTTP_CACHE_NONEMPTY.store(true, Ordering::Relaxed);
    }

    // Step D (NO lock held): nil out evicted TC_RB_POOL slots so CRuby GC reclaims them immediately, then recycle slots
    if !evicted_slots.is_empty() {
        tc_rb_pool_clear_slots(&evicted_slots);
        let mut guard = NATIVE_HTTP_CACHE.write().unwrap();
        if let Some(cache) = guard.as_mut() {
            cache.free_slots.extend_from_slice(&evicted_slots);
        }
    }

    let out_elts = [st_v, resp_hdrs, body_v];
    rb_ary_new_from_values(3, out_elts.as_ptr())
}

unsafe extern "C" fn rubun_thruster_cache_clear(self_val: VALUE) -> VALUE {
    let mut freed: Vec<u32> = Vec::new();
    {
        let mut guard = NATIVE_HTTP_CACHE.write().unwrap();
        if let Some(cache) = guard.as_mut() {
            freed.reserve(cache.entries.len());
            for item in cache.entries.values() {
                freed.push(item.rb_slot);
            }
            cache.entries.clear();
            cache.total_size = 0;
        }
        NATIVE_HTTP_CACHE_NONEMPTY.store(false, Ordering::Relaxed);
    }
    if !freed.is_empty() {
        tc_rb_pool_clear_slots(&freed);
        let mut guard = NATIVE_HTTP_CACHE.write().unwrap();
        if let Some(cache) = guard.as_mut() {
            cache.free_slots.extend_from_slice(&freed);
        }
    }
    rb_funcallv(self_val, ID_ORIG_TC_CLEAR, 0, ptr::null())
}

/// Wave 83: Returns true if `app` is the stock `ThrusterCache::Middleware` and
/// `NATIVE_HTTP_CACHE` is enabled and non-empty.
#[inline]
pub(crate) unsafe fn tc_is_stock_middleware_nonempty83(app: VALUE) -> bool {
    !special_const_p(app)
        && !nil_p(C_TC_MW79)
        && rbasic_class(app) == C_TC_MW79
        && !nil_p(M_TC79)
        && NATIVE_HTTP_CACHE_NONEMPTY.load(Ordering::Relaxed)
        && thruster_cache_enabled_fast()
        && c_hook_still_active_w17(
            SC_TC79,
            ID_TC_CALL79,
            ptr::addr_of_mut!(TC_CALL_EP79),
            ptr::addr_of_mut!(TC_CALL_OK79),
        )
}

/// Wave 84: Pure byte-slice zero-Ruby-allocation HTTP/1.1 wire lookup into `NATIVE_HTTP_CACHE`.
/// Used both by `Puma::Server#reactor_wakeup` (directly from raw `recv` bytes!) and by
/// `tc_try_puma_wire_hit83` (from Rack `env`).
pub(crate) unsafe fn tc_try_raw_wire_hit84(
    mb: &[u8],
    pb: &[u8],
    qb: &[u8],
    hb: &[u8],
    inm_b: &[u8],
    ae_b: &[u8],
    date_header_on: bool,
    keep_alive: bool,
    out_buf: &mut Vec<u8>,
) -> bool {
    let is_head = mb == b"HEAD";
    if mb != b"GET" && !is_head {
        return false;
    }
    let uri_len = pb.len() + if qb.is_empty() { 0 } else { 1 + qb.len() };
    if uri_len >= 2048 || hb.len() > 512 {
        return false;
    }

    let mut base_key = TcKeyBuf73::new();
    base_key.push_len_prefixed(mb);
    base_key.push_len_prefixed(pb);
    base_key.push_len_prefixed(qb);
    base_key.push_len_prefixed(hb);

    let now = monotonic_secs();
    let inm_str: Option<&str> = if !inm_b.is_empty() {
        std::str::from_utf8(inm_b).ok()
    } else {
        None
    };

    let guard = NATIVE_HTTP_CACHE.read().unwrap();
    let Some(cache) = guard.as_ref() else {
        return false;
    };
    let Some(primary) = cache.entries.get(base_key.as_slice()) else {
        return false;
    };
    if primary.expires_at < now {
        return false;
    }
    let mut var_ok = true;
    for (_ekey, expected, is_ae) in primary.variant.iter() {
        if !*is_ae {
            // Avoid Ruby alloc under read lock: bail on non-Accept-Encoding Vary headers
            return false;
        }
        if ae_b != expected.as_ref() {
            var_ok = false;
            break;
        }
    }
    let item = if var_ok {
        primary
    } else {
        let mut vkey = TcKeyBuf73::new();
        vkey.push_slice(base_key.as_slice());
        for (_, _, is_ae) in primary.variant.iter() {
            if !*is_ae {
                return false;
            }
            vkey.push_len_prefixed(ae_b);
        }
        let Some(vitem) = cache.entries.get(vkey.as_slice()) else {
            return false;
        };
        if vitem.expires_at < now {
            return false;
        }
        vitem
    };

    if !item.wire_ok {
        return false;
    }
    let is_304 = match (inm_str, item.etag.as_deref()) {
        (Some(is), Some(et)) => is.split(',').any(|c| c.trim() == et),
        _ => false,
    };

    out_buf.clear();
    if is_304 {
        out_buf.extend_from_slice(b"HTTP/1.1 304 Not Modified\r\n");
        let mut has_date = false;
        for (k, v) in item.headers.iter() {
            let kb = k.as_ref();
            let vb = v.as_ref();
            if kb == b"content-type"
                || kb == b"content-length"
                || kb == b"status"
                || kb.starts_with(b"rack.")
            {
                continue;
            }
            if kb == b"date" {
                has_date = true;
            }
            if crate::fast_wave30::illegal_header_key_bytes(kb)
                || crate::fast_wave30::illegal_header_value_bytes(vb)
            {
                continue;
            }
            out_buf.extend_from_slice(kb);
            out_buf.extend_from_slice(b": ");
            out_buf.extend_from_slice(vb);
            out_buf.extend_from_slice(b"\r\n");
        }
        out_buf.extend_from_slice(b"x-cache: hit\r\n");
        if date_header_on && !has_date {
            let d = crate::fast_wave30::cached_http_date_header_bytes();
            out_buf.extend_from_slice(&d);
        }
        if !keep_alive {
            out_buf.extend_from_slice(b"connection: close\r\n");
        }
        out_buf.extend_from_slice(b"\r\n");
        return true;
    }

    let (_, body_s) = tc_rb_pool_read(item.rb_slot);
    let body_b: &[u8] = if nil_p(body_s) {
        b""
    } else if !special_const_p(body_s) && rb_type_p(body_s, RUBY_T_STRING) {
        std::slice::from_raw_parts(rstring_ptr(body_s), rstring_len(body_s) as usize)
    } else {
        return false;
    };

    out_buf.reserve(item.wire_hdrs_11.len() + 96 + if is_head { 0 } else { body_b.len() });
    out_buf.extend_from_slice(&item.wire_hdrs_11);
    if date_header_on && !item.wire_has_date {
        let d = crate::fast_wave30::cached_http_date_header_bytes();
        out_buf.extend_from_slice(&d);
    }
    if !keep_alive {
        out_buf.extend_from_slice(b"connection: close\r\n");
    }
    out_buf.extend_from_slice(b"content-length: ");
    let mut nbuf = [0u8; 24];
    out_buf.extend_from_slice(fmt_i64_bytes(body_b.len() as i64, &mut nbuf));
    out_buf.extend_from_slice(b"\r\n\r\n");
    if !is_head && !body_b.is_empty() {
        out_buf.extend_from_slice(body_b);
    }
    true
}

/// Wave 83: Fast zero-Ruby-allocation HTTP/1.1 wire lookup into `NATIVE_HTTP_CACHE`
/// for `Puma::Response#handle_request`. Writes the complete HTTP/1.1 wire bytes
/// (status line + headers + date + connection + content-length + CRLF + body)
/// into `out_buf` and returns `true` on hit; returns `false` on miss, bypass,
/// expiry, or non-wire-eligible entry so caller falls back cleanly to standard Puma.
pub(crate) unsafe fn tc_try_puma_wire_hit83(
    env: VALUE,
    date_header_on: bool,
    keep_alive: bool,
    out_buf: &mut Vec<u8>,
) -> bool {
    let method_v = rb_hash_lookup2(env, FSTR_REQUEST_METHOD, QNIL);
    if !exact_str_p(method_v) {
        return false;
    }
    let mb = std::slice::from_raw_parts(rstring_ptr(method_v), rstring_len(method_v) as usize);
    if mb != b"GET" && mb != b"HEAD" {
        return false;
    }
    let upg = rb_hash_lookup2(env, FSTR_HTTP_UPGRADE, QNIL);
    if exact_str_p(upg) {
        let b = std::slice::from_raw_parts(rstring_ptr(upg), rstring_len(upg) as usize);
        if b.eq_ignore_ascii_case(b"websocket") {
            return false;
        }
    }
    let conn = rb_hash_lookup2(env, FSTR_HTTP_CONNECTION, QNIL);
    if exact_str_p(conn) {
        let b = std::slice::from_raw_parts(rstring_ptr(conn), rstring_len(conn) as usize);
        if b == b"Upgrade" {
            return false;
        }
    }
    let rng = rb_hash_lookup2(env, FSTR_HTTP_RANGE, QNIL);
    if exact_str_p(rng) && rstring_len(rng) > 0 {
        return false;
    }

    let path_v = rb_hash_lookup2(env, FSTR_PATH_INFO, FSTR_EMPTY);
    let qs_v = rb_hash_lookup2(env, FSTR_QUERY_STRING, FSTR_EMPTY);
    let host_v = rb_hash_lookup2(env, FSTR_HTTP_HOST, FSTR_EMPTY);
    if !exact_str_p(path_v)
        || (!nil_p(qs_v) && !exact_str_p(qs_v))
        || (!nil_p(host_v) && !exact_str_p(host_v))
    {
        return false;
    }
    let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
    let qb = if exact_str_p(qs_v) {
        std::slice::from_raw_parts(rstring_ptr(qs_v), rstring_len(qs_v) as usize)
    } else {
        b""
    };
    let hb = if exact_str_p(host_v) {
        std::slice::from_raw_parts(rstring_ptr(host_v), rstring_len(host_v) as usize)
    } else {
        b""
    };
    let inm_v = rb_hash_lookup2(env, FSTR_HTTP_IF_NONE_MATCH, QNIL);
    let inm_b = if exact_str_p(inm_v) {
        std::slice::from_raw_parts(rstring_ptr(inm_v), rstring_len(inm_v) as usize)
    } else {
        b""
    };
    let ae_v = rb_hash_lookup2(env, FSTR_HTTP_ACCEPT_ENCODING, QNIL);
    let ae_b = if exact_str_p(ae_v) {
        std::slice::from_raw_parts(rstring_ptr(ae_v), rstring_len(ae_v) as usize)
    } else {
        b""
    };
    tc_try_raw_wire_hit84(mb, pb, qb, hb, inm_b, ae_b, date_header_on, keep_alive, out_buf)
}

/* ============================================================================
 * 8. Wave 19: PublicFiles.lookup, Rack::Static Plain-Miss, RequestId.make,
 *             MessageEncryptor.encrypt & AuthenticityToken.masked/masked_for
 * ============================================================================ */

static mut ID_ORIG_PF_LOOKUP: ID = 0;
static mut IV_PF_FILES: ID = 0;
static mut IV_PF_WATCH_DISK: ID = 0;
static mut ID_ORIG_RS_PLAIN_CALL: ID = 0;
static mut IV_RS_APP: ID = 0;
static mut IV_RS_URLS: ID = 0;
static mut IV_RS_INDEX: ID = 0;
static mut ID_ORIG_REQID_MAKE: ID = 0;
static mut ID_ORIG_ME_ENCRYPT: ID = 0;
static mut ID_ORIG_ME_DEC_JSON: ID = 0;
static mut ID_ME_DERIVE_KEY: ID = 0;
static mut UM_ORIG_AT_MASKED: VALUE = QNIL;
static mut UM_ORIG_AT_MASKED_FOR: VALUE = QNIL;
static mut ID_AT_ENSURE_TOK: ID = 0;
static mut ID_AT_SECRET_BYTES: ID = 0;
static mut ID_AT_ACTION_PATH: ID = 0;
static mut ID_INSTANCE_METHOD: ID = 0;
static mut ID_OWNER: ID = 0;
static mut ID_SUPER_METHOD: ID = 0;
static mut ID_BIND_CALL: ID = 0;

/// Walks `target.instance_method(mid)` down `.super_method` until finding the
/// `UnboundMethod` whose `owner == target`, skipping any prepended modules so a
/// below-prepend wrapper can call the original method via `bind_call` without
/// re-entering prepended wrappers (avoiding `rb_alias` infinite recursion while
/// keeping prepended side-effect wrappers like token recorders active above it).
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

struct PublicFilesSnapshot {
    hash_len: usize,
    paths: std::collections::HashSet<String>,
}

// GC-rooted static slot holding the exact @files Hash corresponding to PF_SNAPSHOT,
// preventing address-reuse false cache hits after GC sweep/compaction.
static mut PF_SNAPSHOT_HASH: VALUE = QNIL;
static mut PF_SNAPSHOT_HASH_PINNED: bool = false;
static PF_SNAPSHOT: RwLock<Option<PublicFilesSnapshot>> = RwLock::new(None);

unsafe extern "C" fn collect_pf_key_cb(k: VALUE, _v: VALUE, arg: VALUE) -> c_int {
    let set = &mut *(arg as *mut std::collections::HashSet<String>);
    if exact_str_p(k) {
        let kb = std::slice::from_raw_parts(rstring_ptr(k), rstring_len(k) as usize);
        if let Ok(ks) = std::str::from_utf8(kb) {
            set.insert(ks.to_string());
        }
    }
    0
}

#[inline]
fn pf_set_contains(set: &std::collections::HashSet<String>, ps: &str) -> bool {
    if set.contains(ps) {
        return true;
    }
    let stem = ps.strip_suffix('/').unwrap_or(ps);
    if !stem.is_empty() {
        TL_CACHE_KEY_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            buf.push_str(stem);
            buf.push_str(".html");
            if set.contains(buf.as_str()) {
                return true;
            }
            buf.clear();
            buf.push_str(stem);
            buf.push_str("/index.html");
            set.contains(buf.as_str())
        })
    } else {
        set.contains("/index.html")
    }
}

#[inline]
unsafe fn pf_disk_is_regular_file67(stem: &[u8], suffix: &[u8]) -> bool {
    const PREFIX: &[u8] = b"public";
    let total = PREFIX.len() + stem.len() + suffix.len();
    if total >= 512 {
        return true; // fall back to Ruby on huge paths
    }
    let mut buf = [0u8; 512];
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    buf[PREFIX.len()..PREFIX.len() + stem.len()].copy_from_slice(stem);
    buf[PREFIX.len() + stem.len()..total].copy_from_slice(suffix);
    buf[total] = 0;
    let mut st: libc::stat = std::mem::zeroed();
    libc::stat(buf.as_ptr() as *const c_char, &mut st) == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

unsafe extern "C" fn rubun_public_files_lookup(self_val: VALUE, path_v: VALUE) -> VALUE {
    if exact_str_p(path_v) {
        let wd = rb_ivar_get(self_val, IV_PF_WATCH_DISK);
        let files = rb_ivar_get(self_val, IV_PF_FILES);
        if (wd == QFALSE || wd == QTRUE) && exact_hash_p(files) {
            let flen = rhash_size(files);
            if wd == QFALSE && flen == 0 {
                return FSTR_EMPTY;
            }
            let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
            // Fast path: plain ASCII/UTF-8 path with no '%'
            if !pb.contains(&b'%') && pb.len() <= 384 {
                if let Ok(ps) = std::str::from_utf8(pb) {
                    if ps.contains("..") || pb.contains(&0) {
                        return FSTR_EMPTY;
                    }
                    let in_set = if flen == 0 {
                        false
                    } else {
                        let hit_opt = {
                            let guard = PF_SNAPSHOT.read().unwrap();
                            match guard.as_ref() {
                                Some(s) if PF_SNAPSHOT_HASH == files && s.hash_len == flen => {
                                    Some(pf_set_contains(&s.paths, ps))
                                }
                                _ => None,
                            }
                        };
                        match hit_opt {
                            Some(h) => h,
                            None => {
                                let mut guard = PF_SNAPSHOT.write().unwrap();
                                let need_rebuild = match guard.as_ref() {
                                    Some(s) => PF_SNAPSHOT_HASH != files || s.hash_len != flen,
                                    None => true,
                                };
                                if need_rebuild {
                                    if !PF_SNAPSHOT_HASH_PINNED {
                                        rb_gc_register_address(ptr::addr_of_mut!(PF_SNAPSHOT_HASH));
                                        PF_SNAPSHOT_HASH_PINNED = true;
                                    }
                                    let mut paths = std::collections::HashSet::with_capacity(flen);
                                    rb_hash_foreach(files, collect_pf_key_cb, &mut paths as *mut std::collections::HashSet<String> as VALUE);
                                    PF_SNAPSHOT_HASH = files;
                                    *guard = Some(PublicFilesSnapshot {
                                        hash_len: flen,
                                        paths,
                                    });
                                }
                                pf_set_contains(&guard.as_ref().unwrap().paths, ps)
                            }
                        }
                    };
                    if !in_set {
                        if wd == QFALSE {
                            return FSTR_EMPTY;
                        }
                        // wd == QTRUE: stack-buffer stat(2) check with 0 Ruby allocations on miss
                        let stem = pb.strip_suffix(b"/").unwrap_or(pb);
                        let on_disk = pf_disk_is_regular_file67(pb, b"")
                            || (!stem.is_empty() && pf_disk_is_regular_file67(stem, b".html"))
                            || pf_disk_is_regular_file67(stem, b"/index.html");
                        if !on_disk {
                            return FSTR_EMPTY;
                        }
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, ID_ORIG_PF_LOOKUP, 1, &path_v)
}

unsafe extern "C" fn rubun_rack_static_plain_call(self_val: VALUE, env: VALUE) -> VALUE {
    if exact_hash_p(env) {
        let path_v = rb_hash_lookup2(env, FSTR_PATH_INFO, QNIL);
        if exact_str_p(path_v) {
            let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
            let is_clean_ascii = !pb.is_empty()
                && pb[0] != b'.'
                && (rb_enc_coderange(path_v) == RUBY_ENC_CODERANGE_7BIT || pb.iter().all(|&b| b < 0x80))
                && !pb.contains(&b'%')
                && !pb.contains(&b'\\')
                && !pb.windows(2).any(|w| w == b"//" || w == b"/.");
            if is_clean_ascii && nil_p(rb_ivar_get(self_val, IV_RS_INDEX)) {
                let urls = rb_ivar_get(self_val, IV_RS_URLS);
                if exact_ary_p(urls) {
                    let n = rarray_len(urls) as usize;
                    let uptr = rarray_const_ptr(urls);
                    let mut all_str = true;
                    let mut matched = false;
                    for i in 0..n {
                        let u = *uptr.add(i);
                        if !exact_str_p(u) {
                            all_str = false;
                            break;
                        }
                        let ub = std::slice::from_raw_parts(rstring_ptr(u), rstring_len(u) as usize);
                        if pb.starts_with(ub) {
                            matched = true;
                            break;
                        }
                    }
                    if all_str && !matched {
                        let app = rb_ivar_get(self_val, IV_RS_APP);
                        return rb_funcallv(app, rubun_id_call, 1, &env);
                    }
                }
            }
        }
    }
    rb_funcallv(self_val, ID_ORIG_RS_PLAIN_CALL, 1, &env)
}

static mut REQID_STUB_UUID_ON: VALUE = QNIL;

pub(crate) unsafe fn rubun_request_id_make_opt(value: VALUE) -> Option<VALUE> {
    if !nil_p(REQID_STUB_UUID_ON)
        && exact_ary_p(REQID_STUB_UUID_ON)
        && rarray_len(REQID_STUB_UUID_ON) > 0
        && rtest(*rarray_const_ptr(REQID_STUB_UUID_ON))
    {
        return None;
    }
    if nil_p(value) {
        let mut raw = [0u8; 16];
        if rubun_shim_csprng_pooled(raw.as_mut_ptr(), 16) == 0 {
            raw[6] = (raw[6] & 0x0f) | 0x40;
            raw[8] = (raw[8] & 0x3f) | 0x80;
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = [0u8; 36];
            let mut oi = 0usize;
            for i in 0..16 {
                if i == 4 || i == 6 || i == 8 || i == 10 {
                    out[oi] = b'-';
                    oi += 1;
                }
                out[oi] = HEX[(raw[i] >> 4) as usize];
                out[oi + 1] = HEX[(raw[i] & 0xf) as usize];
                oi += 2;
            }
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, 36));
        }
    } else if exact_str_p(value) {
        let b = std::slice::from_raw_parts(rstring_ptr(value), rstring_len(value) as usize);
        if b.is_empty() || b.iter().all(|&c| matches!(c, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)) {
            let mut raw = [0u8; 16];
            if rubun_shim_csprng_pooled(raw.as_mut_ptr(), 16) == 0 {
                raw[6] = (raw[6] & 0x0f) | 0x40;
                raw[8] = (raw[8] & 0x3f) | 0x80;
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let mut out = [0u8; 36];
                let mut oi = 0usize;
                for i in 0..16 {
                    if i == 4 || i == 6 || i == 8 || i == 10 {
                        out[oi] = b'-';
                        oi += 1;
                    }
                    out[oi] = HEX[(raw[i] >> 4) as usize];
                    out[oi + 1] = HEX[(raw[i] & 0xf) as usize];
                    oi += 2;
                }
                return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, 36));
            }
        } else {
            let mut out = [0u8; 255];
            let mut oi = 0usize;
            for &c in b {
                if oi >= 255 {
                    break;
                }
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'@' {
                    out[oi] = c;
                    oi += 1;
                }
            }
            return Some(rb_utf8_str_new(out.as_ptr() as *const c_char, oi as c_long));
        }
    }
    None
}

unsafe extern "C" fn rubun_request_id_make(_self_val: VALUE, value: VALUE) -> VALUE {
    if let Some(res) = rubun_request_id_make_opt(value) {
        return res;
    }
    rb_call_super(1, &value)
}

unsafe extern "C" fn rubun_me_encrypt(
    self_val: VALUE,
    secret_v: VALUE,
    msg_json_v: VALUE,
    purpose_v: VALUE,
    exp_v: VALUE,
) -> VALUE {
    if exact_str_p(secret_v) && exact_str_p(msg_json_v) && exact_str_p(purpose_v) && exact_str_p(exp_v) {
        let key_v = rb_funcallv(self_val, ID_ME_DERIVE_KEY, 1, &secret_v);
        if exact_str_p(key_v) && rstring_len(key_v) == 32 {
            let kb = std::slice::from_raw_parts(rstring_ptr(key_v), 32);
            let mb = std::slice::from_raw_parts(rstring_ptr(msg_json_v), rstring_len(msg_json_v) as usize);
            let pb = std::slice::from_raw_parts(rstring_ptr(purpose_v), rstring_len(purpose_v) as usize);
            let eb = std::slice::from_raw_parts(rstring_ptr(exp_v), rstring_len(exp_v) as usize);
            // Reject unescaped JSON delimiters/control bytes in `purpose` (prevents JSON envelope injection).
            let purpose_safe = pb.iter().all(|&b| b >= 0x20 && b != b'"' && b != b'\\');
            let exp_safe = eb == b"null"
                || (!eb.is_empty()
                    && eb.iter().all(|&b| b.is_ascii_digit() || matches!(b, b'"' | b'-' | b':' | b'T' | b'Z' | b'.' | b'+')));
            let mut iv = [0u8; 12];
            if purpose_safe && exp_safe && rubun_shim_csprng_pooled(iv.as_mut_ptr(), 12) == 0 {
                let res = TL_SCRATCH_BUF.with(|cell1| {
                    TL_SCRATCH_BUF2.with(|cell2| {
                        let mut plain = cell1.borrow_mut();
                        let mut sealed = cell2.borrow_mut();
                        plain.clear();
                        plain.extend_from_slice(b"{\"_rails\":{\"message\":\"");
                        b64_encode_into(mb, B64_STD, true, &mut plain);
                        plain.extend_from_slice(b"\",\"exp\":");
                        plain.extend_from_slice(eb);
                        plain.extend_from_slice(b",\"pur\":\"");
                        plain.extend_from_slice(pb);
                        plain.extend_from_slice(b"\"}}");
                        if aes_256_gcm_encrypt_into(kb, &iv, &plain, &mut sealed) && sealed.len() >= 16 {
                            let n = sealed.len() - 16;
                            plain.clear();
                            b64_encode_into(&sealed[..n], B64_STD, true, &mut plain);
                            plain.extend_from_slice(b"--");
                            b64_encode_into(&iv, B64_STD, true, &mut plain);
                            plain.extend_from_slice(b"--");
                            b64_encode_into(&sealed[n..], B64_STD, true, &mut plain);
                            Some(rb_usascii_str_new(plain.as_ptr() as *const c_char, plain.len() as c_long))
                        } else {
                            None
                        }
                    })
                });
                if let Some(r) = res {
                    return r;
                }
            }
        }
    }
    let av = [secret_v, msg_json_v, purpose_v, exp_v];
    rb_funcallv(self_val, ID_ORIG_ME_ENCRYPT, 4, av.as_ptr())
}

struct MeDecCacheEntry84 {
    json: Box<[u8]>,
    exp_iso: Option<Box<[u8]>>,
    seq: u64,
}

struct MeDecCache84 {
    entries: HashMap<Box<[u8]>, MeDecCacheEntry84>,
    seq: u64,
}

static ME_DEC_CACHE84: RwLock<Option<MeDecCache84>> = RwLock::new(None);

#[inline]
fn utc_iso8601_ms_now84() -> [u8; 24] {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t = ts.tv_sec as libc::time_t;
    unsafe { libc::gmtime_r(&t, &mut tm) };
    let year = tm.tm_year + 1900;
    let mon = tm.tm_mon + 1;
    let mday = tm.tm_mday;
    let hour = tm.tm_hour;
    let min = tm.tm_min;
    let sec = tm.tm_sec;
    let ms = (ts.tv_nsec / 1_000_000).clamp(0, 999);
    let mut out = [0u8; 24];
    out[0] = b'0' + (((year / 1000) % 10) as u8);
    out[1] = b'0' + (((year / 100) % 10) as u8);
    out[2] = b'0' + (((year / 10) % 10) as u8);
    out[3] = b'0' + ((year % 10) as u8);
    out[4] = b'-';
    out[5] = b'0' + ((mon / 10) as u8);
    out[6] = b'0' + ((mon % 10) as u8);
    out[7] = b'-';
    out[8] = b'0' + ((mday / 10) as u8);
    out[9] = b'0' + ((mday % 10) as u8);
    out[10] = b'T';
    out[11] = b'0' + ((hour / 10) as u8);
    out[12] = b'0' + ((hour % 10) as u8);
    out[13] = b':';
    out[14] = b'0' + ((min / 10) as u8);
    out[15] = b'0' + ((min % 10) as u8);
    out[16] = b':';
    out[17] = b'0' + ((sec / 10) as u8);
    out[18] = b'0' + ((sec % 10) as u8);
    out[19] = b'.';
    out[20] = b'0' + (((ms / 100) % 10) as u8);
    out[21] = b'0' + (((ms / 10) % 10) as u8);
    out[22] = b'0' + ((ms % 10) as u8);
    out[23] = b'Z';
    out
}

#[inline]
fn me_extract_quoted84<'a>(env: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let at = env.windows(prefix.len()).position(|w| w == prefix)?;
    let start = at + prefix.len();
    let end = env[start..].iter().position(|&b| b == b'"')?;
    Some(&env[start..start + end])
}

fn me_try_envelope84(plain: &[u8], expected_purpose: &[u8]) -> Option<(Vec<u8>, Option<Box<[u8]>>)> {
    let pur = me_extract_quoted84(plain, b"\"pur\":\"").unwrap_or(b"");
    if pur != expected_purpose {
        return None;
    }
    let exp_opt = me_extract_quoted84(plain, b"\"exp\":\"").filter(|e| !e.is_empty());
    if let Some(exp) = exp_opt {
        let now_iso = utc_iso8601_ms_now84();
        if exp <= &now_iso[..] {
            return None;
        }
    }
    let msg_b64 = me_extract_quoted84(plain, b"\"message\":\"")?;
    if msg_b64.is_empty() {
        return None;
    }
    let mut decoded = Vec::with_capacity((msg_b64.len() / 4) * 3 + 3);
    if !b64_decode_strict_into(msg_b64, false, false, &mut decoded) {
        return None;
    }
    Some((decoded, exp_opt.map(|e| e.to_vec().into_boxed_slice())))
}

unsafe extern "C" fn rubun_me_decrypted_json84(
    self_val: VALUE,
    secret_v: VALUE,
    value_v: VALUE,
    purpose_v: VALUE,
) -> VALUE {
    if exact_str_p(secret_v) && exact_str_p(value_v) && exact_str_p(purpose_v) {
        let sb = std::slice::from_raw_parts(rstring_ptr(secret_v), rstring_len(secret_v) as usize);
        let vb = std::slice::from_raw_parts(rstring_ptr(value_v), rstring_len(value_v) as usize);
        let pb = std::slice::from_raw_parts(rstring_ptr(purpose_v), rstring_len(purpose_v) as usize);
        if sb.len() <= 512 && pb.len() <= 256 && vb.len() <= 8192 {
            // Fast structural check before cache/crypto (matches MessageEncryptor.decrypt)
            let n = vb.len();
            if n < 44 {
                return rb_utf8_str_new(c"".as_ptr(), 0);
            }
            let tag_at = n - 24;
            if &vb[tag_at - 2..tag_at] != b"--" {
                return rb_utf8_str_new(c"".as_ptr(), 0);
            }
            let iv_at = tag_at - 2 - 16;
            if &vb[iv_at - 2..iv_at] != b"--" {
                return rb_utf8_str_new(c"".as_ptr(), 0);
            }

            // Build bounded cache key: len-prefixed (secret, purpose, value)
            let mut kbuf = Vec::with_capacity(sb.len() + pb.len() + vb.len() + 12);
            kbuf.extend_from_slice(&(sb.len() as u32).to_le_bytes());
            kbuf.extend_from_slice(sb);
            kbuf.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            kbuf.extend_from_slice(pb);
            kbuf.extend_from_slice(&(vb.len() as u32).to_le_bytes());
            kbuf.extend_from_slice(vb);

            // 1. Fast read-lock cache lookup (zero Ruby alloc under lock!)
            enum CacheHit84 {
                Valid(Vec<u8>),
                Expired,
                Miss,
            }
            let hit_res = {
                let guard = ME_DEC_CACHE84.read().unwrap();
                if let Some(cache) = guard.as_ref() {
                    if let Some(entry) = cache.entries.get(kbuf.as_slice()) {
                        if let Some(ref exp_iso) = entry.exp_iso {
                            let now_iso = utc_iso8601_ms_now84();
                            if exp_iso.as_ref() <= &now_iso[..] {
                                CacheHit84::Expired
                            } else {
                                CacheHit84::Valid(entry.json.to_vec())
                            }
                        } else {
                            CacheHit84::Valid(entry.json.to_vec())
                        }
                    } else {
                        CacheHit84::Miss
                    }
                } else {
                    CacheHit84::Miss
                }
            };
            match hit_res {
                CacheHit84::Valid(json) => {
                    return rb_str_new(json.as_ptr() as *const c_char, json.len() as c_long);
                }
                CacheHit84::Expired => {
                    let mut guard = ME_DEC_CACHE84.write().unwrap();
                    if let Some(cache) = guard.as_mut() {
                        cache.entries.remove(kbuf.as_slice());
                    }
                    return rb_utf8_str_new(c"".as_ptr(), 0);
                }
                CacheHit84::Miss => {}
            }

            // 2. Cache miss: derive key (cached in Ruby) + native AES-256-GCM decrypt + envelope parse
            let key_v = rb_funcallv(self_val, ID_ME_DERIVE_KEY, 1, &secret_v);
            if exact_str_p(key_v) && rstring_len(key_v) == 32 && exact_str_p(value_v) && exact_str_p(purpose_v) {
                // Re-fetch slices after rb_funcallv for strict GC.compact safety.
                let vb = std::slice::from_raw_parts(rstring_ptr(value_v), rstring_len(value_v) as usize);
                let pb = std::slice::from_raw_parts(rstring_ptr(purpose_v), rstring_len(purpose_v) as usize);
                if vb.len() != n {
                    let av = [secret_v, value_v, purpose_v];
                    return rb_funcallv(self_val, ID_ORIG_ME_DEC_JSON, 3, av.as_ptr());
                }
                let kb = std::slice::from_raw_parts(rstring_ptr(key_v), 32);
                let ct_b64 = &vb[..iv_at - 2];
                let iv_b64 = &vb[iv_at..iv_at + 16];
                let tag_b64 = &vb[tag_at..tag_at + 24];

                let mut ct = Vec::with_capacity((ct_b64.len() / 4) * 3 + 3);
                let mut iv = Vec::with_capacity(16);
                let mut tag = Vec::with_capacity(20);
                if !b64_decode_strict_into(ct_b64, false, false, &mut ct)
                    || ct.is_empty()
                    || !b64_decode_strict_into(iv_b64, false, false, &mut iv)
                    || iv.len() != 12
                    || !b64_decode_strict_into(tag_b64, false, false, &mut tag)
                    || tag.len() != 16
                {
                    return rb_utf8_str_new(c"".as_ptr(), 0);
                }
                if let Some(dec_res) = aes_256_gcm_decrypt_bytes(kb, &iv, &ct, &tag) {
                    let Ok(plain) = dec_res else {
                        // Auth failure / tampered cookie -> reject without caching!
                        return rb_utf8_str_new(c"".as_ptr(), 0);
                    };
                    if plain.is_empty() {
                        return rb_utf8_str_new(c"".as_ptr(), 0);
                    }
                    let parsed: Option<(Vec<u8>, Option<Box<[u8]>>)> =
                        if plain.starts_with(b"{\"_rails\":{\"message\":") {
                            me_try_envelope84(&plain, pb).or_else(|| {
                                if !pb.is_empty() {
                                    me_try_envelope84(&plain, b"")
                                } else {
                                    None
                                }
                            })
                        } else if plain.starts_with(b"{\"_rails\":") {
                            None
                        } else {
                            Some((plain, None))
                        };
                    let Some((json, exp_iso)) = parsed else {
                        return rb_utf8_str_new(c"".as_ptr(), 0);
                    };
                    if json.is_empty() {
                        return rb_utf8_str_new(c"".as_ptr(), 0);
                    }
                    // Store only valid non-empty decrypted messages in bounded 256-entry LRU
                    if json.len() <= 8192 {
                        let mut guard = ME_DEC_CACHE84.write().unwrap();
                        let cache = guard.get_or_insert_with(|| MeDecCache84 {
                            entries: HashMap::with_capacity(64),
                            seq: 0,
                        });
                        if cache.entries.len() >= 256 && !cache.entries.contains_key(kbuf.as_slice())
                        {
                            if let Some(oldest_k) = cache
                                .entries
                                .iter()
                                .min_by_key(|(_, v)| v.seq)
                                .map(|(k, _)| k.clone())
                            {
                                cache.entries.remove(&oldest_k);
                            }
                        }
                        cache.seq = cache.seq.wrapping_add(1);
                        let seq = cache.seq;
                        cache.entries.insert(
                            kbuf.into_boxed_slice(),
                            MeDecCacheEntry84 {
                                json: json.clone().into_boxed_slice(),
                                exp_iso,
                                seq,
                            },
                        );
                    }
                    return rb_str_new(json.as_ptr() as *const c_char, json.len() as c_long);
                }
            }
        }
    }
    let av = [secret_v, value_v, purpose_v];
    rb_funcallv(self_val, ID_ORIG_ME_DEC_JSON, 3, av.as_ptr())
}

static mut M_AT_W17: VALUE = QNIL;
static mut SC_AT_W17: VALUE = QNIL;
static mut AT_MASKED_FOR_EP57: u64 = u64::MAX;
static mut AT_MASKED_FOR_OK57: bool = false;
static mut AT_MASKED_EP57: u64 = u64::MAX;
static mut AT_MASKED_OK57: bool = false;
static mut AT_SECRET_BYTES_EP57: u64 = u64::MAX;
static mut AT_SECRET_BYTES_OK57: bool = false;
static mut AT_ACTION_PATH_EP57: u64 = u64::MAX;
static mut AT_ACTION_PATH_OK57: bool = false;
static mut ID_AT_MASKED57: ID = 0;
static mut ID_AT_MASKED_FOR57: ID = 0;

#[inline]
fn b64url_encode_64_nopad57(src: &[u8; 64], dst: &mut [u8; 86]) {
    let mut o = 0usize;
    let mut i = 0usize;
    while i < 63 {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | (src[i + 2] as u32);
        dst[o] = B64_URL[((v >> 18) & 0x3f) as usize];
        dst[o + 1] = B64_URL[((v >> 12) & 0x3f) as usize];
        dst[o + 2] = B64_URL[((v >> 6) & 0x3f) as usize];
        dst[o + 3] = B64_URL[(v & 0x3f) as usize];
        o += 4;
        i += 3;
    }
    let v = (src[63] as u32) << 16;
    dst[84] = B64_URL[((v >> 18) & 0x3f) as usize];
    dst[85] = B64_URL[((v >> 12) & 0x3f) as usize];
}

#[inline]
unsafe fn mask_raw_32_token(raw_bytes: &[u8]) -> Option<VALUE> {
    if raw_bytes.len() != 32 {
        return None;
    }
    let mut masked = [0u8; 64];
    if rubun_shim_csprng_pooled(masked.as_mut_ptr(), 32) != 0 {
        return None;
    }
    for w in 0..4 {
        let a = ptr::read_unaligned(masked.as_ptr().add(w * 8) as *const u64);
        let b = ptr::read_unaligned(raw_bytes.as_ptr().add(w * 8) as *const u64);
        ptr::write_unaligned(masked.as_mut_ptr().add(32 + w * 8) as *mut u64, a ^ b);
    }
    let mut out = [0u8; 86];
    b64url_encode_64_nopad57(&masked, &mut out);
    Some(rb_usascii_str_new(out.as_ptr() as *const c_char, 86))
}

#[inline]
unsafe fn at_secret_bytes_32_fast57(self_val: VALUE, raw_b64: VALUE) -> Option<[u8; 32]> {
    let blen = rstring_len(raw_b64) as usize;
    let sb_stock = !nil_p(SC_AT_W17)
        && AT_SECRET_BYTES_EP57 != u64::MAX
        && stock_ruby_or_aot_active_w17(
            SC_AT_W17,
            ID_AT_SECRET_BYTES,
            b"authenticity_token.rb",
            ptr::addr_of_mut!(AT_SECRET_BYTES_EP57),
            ptr::addr_of_mut!(AT_SECRET_BYTES_OK57),
        );
    if sb_stock && blen > 0 && blen <= 64 {
        let b = std::slice::from_raw_parts(rstring_ptr(raw_b64), blen);
        let hit = TL_CSRF_SECRET.with(|cell| {
            let c = cell.borrow();
            if c.valid && c.encoded_len == blen && &c.encoded[..blen] == b {
                Some(c.raw)
            } else {
                None
            }
        });
        if let Some(k) = hit {
            return Some(k);
        }
    }
    let raw = rb_funcallv(self_val, ID_AT_SECRET_BYTES, 1, &raw_b64);
    if !exact_str_p(raw) || rstring_len(raw) != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    ptr::copy_nonoverlapping(rstring_ptr(raw), key.as_mut_ptr(), 32);
    if sb_stock && blen > 0 && blen <= 64 {
        let b = std::slice::from_raw_parts(rstring_ptr(raw_b64), blen);
        TL_CSRF_SECRET.with(|cell| {
            let mut c = cell.borrow_mut();
            c.encoded[..blen].copy_from_slice(b);
            c.encoded_len = blen;
            c.raw = key;
            c.valid = true;
        });
    }
    Some(key)
}

#[inline]
unsafe fn at_action_path_slice_fast57<'a>(action_bytes: &'a [u8]) -> Option<&'a [u8]> {
    if nil_p(SC_AT_W17)
        || AT_ACTION_PATH_EP57 == u64::MAX
        || !stock_ruby_or_aot_active_w17(
            SC_AT_W17,
            ID_AT_ACTION_PATH,
            b"authenticity_token.rb",
            ptr::addr_of_mut!(AT_ACTION_PATH_EP57),
            ptr::addr_of_mut!(AT_ACTION_PATH_OK57),
        )
    {
        return None;
    }
    if action_bytes.is_empty() {
        return Some(b"");
    }
    // Fast path for absolute paths starting with '/' (not protocol-relative "//")
    if action_bytes[0] == b'/' && !(action_bytes.len() >= 2 && action_bytes[1] == b'/') {
        let mut end = action_bytes.len();
        for (i, &c) in action_bytes.iter().enumerate() {
            if c == b'?' || c == b'#' {
                end = i;
                break;
            }
        }
        if end > 0 && action_bytes[end - 1] == b'/' {
            end -= 1;
        }
        return Some(&action_bytes[..end]);
    }
    None
}

unsafe extern "C" fn rubun_at_masked(self_val: VALUE) -> VALUE {
    let raw_b64 = rb_funcallv(self_val, ID_AT_ENSURE_TOK, 0, ptr::null());
    if exact_str_p(raw_b64) {
        if rstring_len(raw_b64) == 0 {
            return FSTR_EMPTY;
        }
        if let Some(key) = at_secret_bytes_32_fast57(self_val, raw_b64) {
            if let Some(tok) = mask_raw_32_token(&key) {
                return tok;
            }
        } else {
            return FSTR_EMPTY;
        }
    }
    rb_funcallv(UM_ORIG_AT_MASKED, ID_BIND_CALL, 1, &self_val)
}

unsafe extern "C" fn rubun_at_masked_for(self_val: VALUE, action_v: VALUE, method_v: VALUE) -> VALUE {
    if exact_str_p(action_v) && exact_str_p(method_v) {
        let raw_b64 = rb_funcallv(self_val, ID_AT_ENSURE_TOK, 0, ptr::null());
        if exact_str_p(raw_b64) {
            if rstring_len(raw_b64) == 0 {
                return FSTR_EMPTY;
            }
            let Some(key) = at_secret_bytes_32_fast57(self_val, raw_b64) else {
                return FSTR_EMPTY;
            };
            let act_b = std::slice::from_raw_parts(rstring_ptr(action_v), rstring_len(action_v) as usize);
            let mb = std::slice::from_raw_parts(rstring_ptr(method_v), rstring_len(method_v) as usize);
            let dig_opt = if let Some(apb) = at_action_path_slice_fast57(act_b) {
                if apb.len() + 1 + mb.len() <= 256 {
                    let mut mstack = [0u8; 256];
                    mstack[..apb.len()].copy_from_slice(apb);
                    mstack[apb.len()] = b'#';
                    for (i, &c) in mb.iter().enumerate() {
                        mstack[apb.len() + 1 + i] = c.to_ascii_lowercase();
                    }
                    Some(hmac_sha256_key32_cached(&key, &mstack[..apb.len() + 1 + mb.len()]))
                } else {
                    TL_SCRATCH_BUF.with(|cell| {
                        let mut msg = cell.borrow_mut();
                        msg.clear();
                        msg.extend_from_slice(apb);
                        msg.push(b'#');
                        for &c in mb {
                            msg.push(c.to_ascii_lowercase());
                        }
                        Some(hmac_sha256_key32_cached(&key, &msg))
                    })
                }
            } else {
                let ap_v = rb_funcallv(self_val, ID_AT_ACTION_PATH, 1, &action_v);
                if exact_str_p(ap_v) {
                    let apb = std::slice::from_raw_parts(rstring_ptr(ap_v), rstring_len(ap_v) as usize);
                    let mb2 = std::slice::from_raw_parts(rstring_ptr(method_v), rstring_len(method_v) as usize);
                    TL_SCRATCH_BUF.with(|cell| {
                        let mut msg = cell.borrow_mut();
                        msg.clear();
                        msg.extend_from_slice(apb);
                        msg.push(b'#');
                        for &c in mb2 {
                            msg.push(c.to_ascii_lowercase());
                        }
                        Some(hmac_sha256_key32_cached(&key, &msg))
                    })
                } else {
                    None
                }
            };
            if let Some(dig) = dig_opt {
                if let Some(tok) = mask_raw_32_token(&dig) {
                    return tok;
                }
            }
        }
    }
    let av = [self_val, action_v, method_v];
    rb_funcallv(UM_ORIG_AT_MASKED_FOR, ID_BIND_CALL, 3, av.as_ptr())
}

#[inline]
pub(crate) unsafe fn rubun_at_masked_for_direct57(action_v: VALUE, method_v: VALUE) -> Option<VALUE> {
    if !nil_p(M_AT_W17)
        && AT_MASKED_FOR_EP57 != u64::MAX
        && c_hook_still_active_w17(
            SC_AT_W17,
            ID_AT_MASKED_FOR57,
            ptr::addr_of_mut!(AT_MASKED_FOR_EP57),
            ptr::addr_of_mut!(AT_MASKED_FOR_OK57),
        )
    {
        return Some(rubun_at_masked_for(M_AT_W17, action_v, method_v));
    }
    None
}

#[inline]
pub(crate) unsafe fn refresh_at_action_path_epoch57() {
    if AT_ACTION_PATH_EP57 != u64::MAX && ID_AT_ACTION_PATH != 0 {
        AT_ACTION_PATH_EP57 = rubun_epoch_for_id(ID_AT_ACTION_PATH);
        AT_ACTION_PATH_OK57 = true;
    }
}

#[inline]
pub(crate) unsafe fn rubun_at_masked_direct57() -> Option<VALUE> {
    if !nil_p(M_AT_W17)
        && AT_MASKED_EP57 != u64::MAX
        && c_hook_still_active_w17(
            SC_AT_W17,
            ID_AT_MASKED57,
            ptr::addr_of_mut!(AT_MASKED_EP57),
            ptr::addr_of_mut!(AT_MASKED_OK57),
        )
    {
        return Some(rubun_at_masked(M_AT_W17));
    }
    None
}

/* ============================================================================
 * Installer
 * ============================================================================ */

unsafe fn pin_fstr(s: &[u8]) -> VALUE {
    let v = rb_str_new_frozen(rb_utf8_str_new(s.as_ptr() as *const c_char, s.len() as c_long));
    rubun_gc_pin(v);
    v
}

pub unsafe fn install() {
    if fast_skipped("wave17") {
        return;
    }

    // Eagerly resolve libcrypto symbols once
    let _ = libcrypto();

    // Pin common frozen keys once
    if nil_p(FSTR_ETAG) {
        FSTR_ETAG = pin_fstr(b"ETag");
        FSTR_ETAG_LOWER = pin_fstr(b"etag");
        FSTR_LAST_MODIFIED = pin_fstr(b"Last-Modified");
        FSTR_CACHE_CONTROL = pin_fstr(b"Cache-Control");
        FSTR_DEFAULT_CC = pin_fstr(b"max-age=0, private, must-revalidate");
        FSTR_NO_CACHE = pin_fstr(b"no-cache");
        FSTR_EMPTY = pin_fstr(b"");
        FSTR_HTTP_ACCEPT_ENCODING = pin_fstr(b"HTTP_ACCEPT_ENCODING");
        FSTR_REQUEST_METHOD = pin_fstr(b"REQUEST_METHOD");
        FSTR_PATH_INFO = pin_fstr(b"PATH_INFO");
        FSTR_QUERY_STRING = pin_fstr(b"QUERY_STRING");
        FSTR_HTTP_HOST = pin_fstr(b"HTTP_HOST");
        FSTR_HTTP_UPGRADE = pin_fstr(b"HTTP_UPGRADE");
        FSTR_HTTP_CONNECTION = pin_fstr(b"HTTP_CONNECTION");
        FSTR_HTTP_RANGE = pin_fstr(b"HTTP_RANGE");
        FSTR_HTTP_IF_NONE_MATCH = pin_fstr(b"HTTP_IF_NONE_MATCH");
        FSTR_X_CACHE = pin_fstr(b"x-cache");
        FSTR_HIT = pin_fstr(b"hit");
        FSTR_MISS = pin_fstr(b"miss");
        FSTR_BYPASS = pin_fstr(b"bypass");
        FSTR_VARY = pin_fstr(b"vary");
        FSTR_VARY_CAP = pin_fstr(b"Vary");
        FSTR_CC_LOWER = pin_fstr(b"cache-control");
        FSTR_CC_CAP = pin_fstr(b"Cache-Control");
        FSTR_CONTENT_TYPE_LOWER = pin_fstr(b"content-type");
        FSTR_LOCATION_LOWER67 = pin_fstr(b"location");
        FSTR_CONTENT_LENGTH_LOWER = pin_fstr(b"content-length");
        FSTR_SET_COOKIE_LOWER = pin_fstr(b"set-cookie");
        FSTR_ACCEPT_ENCODING = pin_fstr(b"Accept-Encoding");
        FSTR_HDR_LAST_MODIFIED73 = pin_fstr(b"last-modified");
        FSTR_HDR_CONTENT_ENC73 = pin_fstr(b"content-encoding");
        FSTR_HDR_CSP73 = pin_fstr(b"content-security-policy");
        FSTR_HDR_X_DOWNLOAD_OPTS73 = pin_fstr(b"x-download-options");
        FSTR_HDR_X_REQUEST_ID73 = pin_fstr(b"x-request-id");
        FSTR_HDR_DATE73 = pin_fstr(b"date");
        FSTR_HDR_EXPIRES73 = pin_fstr(b"expires");
        FSTR_HDR_AGE73 = pin_fstr(b"age");
        FSTR_HDR_ACCEPT_RANGES73 = pin_fstr(b"accept-ranges");
        FSTR_HDR_LINK73 = pin_fstr(b"link");
        FSTR_VAL_HTML_UTF8_74 = pin_fstr(b"text/html; charset=utf-8");
        FSTR_VAL_TEXT_UTF8_74 = pin_fstr(b"text/plain; charset=utf-8");
        FSTR_VAL_JSON_UTF8_74 = pin_fstr(b"application/json; charset=utf-8");
        FSTR_VAL_CSS_UTF8_74 = pin_fstr(b"text/css; charset=utf-8");
        FSTR_VAL_JS_UTF8_74 = pin_fstr(b"application/javascript; charset=utf-8");
        FSTR_VAL_GZIP_74 = pin_fstr(b"gzip");
        FSTR_VAL_BYTES_74 = pin_fstr(b"bytes");
        FSTR_VAL_CC_60_74 = pin_fstr(b"public, max-age=60");
        FSTR_VAL_CC_300_74 = pin_fstr(b"public, max-age=300");
        FSTR_VAL_CC_3600_74 = pin_fstr(b"public, max-age=3600");
        FSTR_VAL_CC_86400_74 = pin_fstr(b"public, max-age=86400");
        FSTR_VAL_CC_1Y_74 = pin_fstr(b"public, max-age=31536000");
        FSTR_DH_PAIRS = [
            (pin_fstr(b"X-Frame-Options"), pin_fstr(b"x-frame-options"), pin_fstr(b"SAMEORIGIN")),
            (pin_fstr(b"X-XSS-Protection"), pin_fstr(b"x-xss-protection"), pin_fstr(b"0")),
            (pin_fstr(b"X-Content-Type-Options"), pin_fstr(b"x-content-type-options"), pin_fstr(b"nosniff")),
            (pin_fstr(b"X-Permitted-Cross-Domain-Policies"), pin_fstr(b"x-permitted-cross-domain-policies"), pin_fstr(b"none")),
            (pin_fstr(b"Referrer-Policy"), pin_fstr(b"referrer-policy"), pin_fstr(b"strict-origin-when-cross-origin")),
        ];
        SYM_EN = id2sym(rb_intern(c"en".as_ptr()));
        SYM_STRING = id2sym(rb_intern(c"string".as_ptr()));
        SYM_TEXT = id2sym(rb_intern(c"text".as_ptr()));
        SYM_INTEGER = id2sym(rb_intern(c"integer".as_ptr()));
        SYM_ESCAPE_OPT = id2sym(rb_intern(c"escape".as_ptr()));
        SYM_QC_ROW = id2sym(rb_intern(c"row".as_ptr()));
        SYM_QC_ROWS = id2sym(rb_intern(c"rows".as_ptr()));
        SYM_QC_NAMES = id2sym(rb_intern(c"names".as_ptr()));
        SYM_QC_TYPES = id2sym(rb_intern(c"types".as_ptr()));
        SYM_QC_EOF = id2sym(rb_intern(c"eof".as_ptr()));
        SYM_QC_SQL = id2sym(rb_intern(c"sql".as_ptr()));
        SYM_QC_GEN = id2sym(rb_intern(c"gen".as_ptr()));
        SYM_QC_STMT = id2sym(rb_intern(c"stmt".as_ptr()));
        SYM_QC_CAPTURE = id2sym(rb_intern(c"capture".as_ptr()));
        ID_RAILS_APP_JR = rb_intern(c"application".as_ptr());
        ID_AC_ESC_JSON_RESP = rb_intern(c"action_controller_escape_json_responses".as_ptr());
        ID_AS_ESC_HTML_JSON = rb_intern(c"active_support_escape_html_entities_in_json".as_ptr());
        ID_AS_ESC_JS_JSON = rb_intern(c"active_support_escape_js_separators_in_json".as_ptr());
    }

    // Track I18n if present
    let id_i18n = rb_intern(c"I18n".as_ptr());
    if const_ready(rb_cObject, id_i18n) {
        let m = rb_const_get_at(rb_cObject, id_i18n);
        let id_loc = rb_intern(c"locale".as_ptr());
        if rb_respond_to(m, id_loc) != 0 {
            M_I18N = m;
            ID_I18N_LOCALE = id_loc;
            rubun_gc_pin(M_I18N);
        }
    }

    let prev = rubun_installing;
    rubun_installing = 1;

    // 1a. Digest::SHA256.hexdigest / .digest (prepend so previously prepended modules don't shadow it)
    let id_digest = rb_intern(c"Digest".as_ptr());
    if const_ready(rb_cObject, id_digest) {
        let m_dig = rb_const_get_at(rb_cObject, id_digest);
        let id_sha256 = rb_intern(c"SHA256".as_ptr());
        if const_ready(m_dig, id_sha256) {
            let c_sha = rb_const_get_at(m_dig, id_sha256);
            let sc = rb_singleton_class(c_sha);
            let id_hd = rb_intern(c"hexdigest".as_ptr());
            let id_d = rb_intern(c"digest".as_ptr());
            let m_rubun = rb_define_module(c"Rubun".as_ptr());
            let id_fast = rb_intern(c"FastDigestSHA256".as_ptr());
            if rb_const_defined_at(m_rubun, id_fast) == 0
                && (rb_method_boundp(sc, id_hd, 0) != 0 || rb_method_boundp(sc, id_d, 0) != 0)
            {
                let m_fast = rb_define_module_under(m_rubun, c"FastDigestSHA256".as_ptr());
                if rb_method_boundp(sc, id_hd, 0) != 0 {
                    rb_define_method(m_fast, c"hexdigest".as_ptr(), rubun_digest_sha256_hexdigest as *const c_void, -1);
                }
                if rb_method_boundp(sc, id_d, 0) != 0 {
                    rb_define_method(m_fast, c"digest".as_ptr(), rubun_digest_sha256_digest as *const c_void, -1);
                }
                rb_prepend_module(sc, m_fast);
            }
        }
    }

    // 1b. Base64
    SYM_PADDING = id2sym(rb_intern(c"padding".as_ptr()));
    let id_b64 = rb_intern(c"Base64".as_ptr());
    if const_ready(rb_cObject, id_b64) {
        let m_b64 = rb_const_get_at(rb_cObject, id_b64);
        let sc = rb_singleton_class(m_b64);
        let pairs: [(&[u8], &[u8], *const c_void, c_int, *mut ID); 5] = [
            (b"strict_encode64\0", b"_rubun_orig_b64_se\0", rubun_b64_strict_encode64 as *const c_void, 1, ptr::addr_of_mut!(ID_ORIG_B64_STRICT_ENC)),
            (b"urlsafe_encode64\0", b"_rubun_orig_b64_ue\0", rubun_b64_urlsafe_encode64 as *const c_void, -1, ptr::addr_of_mut!(ID_ORIG_B64_URL_ENC)),
            (b"urlsafe_encode64_nopad\0", b"_rubun_orig_b64_uen\0", rubun_b64_urlsafe_encode64_nopad as *const c_void, 1, ptr::addr_of_mut!(ID_ORIG_B64_URL_NOPAD)),
            (b"strict_decode64\0", b"_rubun_orig_b64_sd\0", rubun_b64_strict_decode64 as *const c_void, 1, ptr::addr_of_mut!(ID_ORIG_B64_STRICT_DEC)),
            (b"urlsafe_decode64\0", b"_rubun_orig_b64_ud\0", rubun_b64_urlsafe_decode64 as *const c_void, 1, ptr::addr_of_mut!(ID_ORIG_B64_URL_DEC)),
        ];
        for (nm, onm, fptr, arity, slot) in pairs {
            let mid = rb_intern(nm.as_ptr() as *const c_char);
            let oid = rb_intern(onm.as_ptr() as *const c_char);
            *slot = oid;
            if rb_method_boundp(sc, mid, 0) != 0 && rb_method_boundp(sc, oid, 0) == 0 {
                rubun_alias_once(sc, oid, mid);
                rb_define_singleton_method(m_b64, nm.as_ptr() as *const c_char, fptr, arity);
                rubun_rt_protect_method(sc, mid);
            }
        }
    }

    // 1c. MessageDigest
    let id_md = rb_intern(c"MessageDigest".as_ptr());
    if const_ready(rb_cObject, id_md) {
        let m_md = rb_const_get_at(rb_cObject, id_md);
        let sc = rb_singleton_class(m_md);
        let pairs: [(&[u8], &[u8], *const c_void, c_int, *mut ID); 7] = [
            (b"hmac_sha256\0", b"_rubun_orig_md_h256\0", rubun_md_hmac_sha256 as *const c_void, 2, ptr::addr_of_mut!(ID_ORIG_MD_HMAC_256)),
            (b"hmac_sha256_hex\0", b"_rubun_orig_md_h256x\0", rubun_md_hmac_sha256_hex as *const c_void, 2, ptr::addr_of_mut!(ID_ORIG_MD_HMAC_256_HEX)),
            (b"hmac_sha1_hex\0", b"_rubun_orig_md_h1x\0", rubun_md_hmac_sha1_hex as *const c_void, 2, ptr::addr_of_mut!(ID_ORIG_MD_HMAC_1_HEX)),
            (b"aes_256_gcm_encrypt\0", b"_rubun_orig_md_gcme\0", rubun_md_gcm_encrypt as *const c_void, 3, ptr::addr_of_mut!(ID_ORIG_MD_GCM_ENC)),
            (b"aes_256_gcm_decrypt\0", b"_rubun_orig_md_gcmd\0", rubun_md_gcm_decrypt as *const c_void, 4, ptr::addr_of_mut!(ID_ORIG_MD_GCM_DEC)),
            (b"secure_random_bytes\0", b"_rubun_orig_md_rand\0", rubun_md_secure_random_bytes as *const c_void, 1, ptr::addr_of_mut!(ID_ORIG_MD_RAND)),
            (b"secure_compare\0", b"_rubun_orig_md_scmp\0", rubun_md_secure_compare as *const c_void, 2, ptr::addr_of_mut!(ID_ORIG_MD_SEC_CMP)),
        ];
        for (nm, onm, fptr, arity, slot) in pairs {
            let mid = rb_intern(nm.as_ptr() as *const c_char);
            let oid = rb_intern(onm.as_ptr() as *const c_char);
            *slot = oid;
            if rb_method_boundp(sc, mid, 0) != 0 && rb_method_boundp(sc, oid, 0) == 0 {
                rubun_alias_once(sc, oid, mid);
                rb_define_singleton_method(m_md, nm.as_ptr() as *const c_char, fptr, arity);
                rubun_rt_protect_method(sc, mid);
            }
        }
    }

    // 1d. ActionDispatch::CookieStore.generate_sid
    let id_ad = rb_intern(c"ActionDispatch".as_ptr());
    if const_ready(rb_cObject, id_ad) {
        let m_ad = rb_const_get_at(rb_cObject, id_ad);
        let id_cs = rb_intern(c"CookieStore".as_ptr());
        if const_ready(m_ad, id_cs) {
            let m_cs = rb_const_get_at(m_ad, id_cs);
            let sc = rb_singleton_class(m_cs);
            let id_gs = rb_intern(c"generate_sid".as_ptr());
            ID_ORIG_CS_GEN_SID = rb_intern(c"_rubun_orig_cs_gen_sid".as_ptr());
            if rb_method_boundp(sc, id_gs, 0) != 0 && rb_method_boundp(sc, ID_ORIG_CS_GEN_SID, 0) == 0 {
                rubun_alias_once(sc, ID_ORIG_CS_GEN_SID, id_gs);
                rb_define_singleton_method(m_cs, c"generate_sid".as_ptr(), rubun_cookiestore_generate_sid as *const c_void, 0);
                rubun_rt_protect_method(sc, id_gs);
            }
        }
        // ActionDispatch::RequestId.make (prepend so previously prepended modules don't shadow it)
        let id_rid = rb_intern(c"RequestId".as_ptr());
        if const_ready(m_ad, id_rid) {
            let m_rid = rb_const_get_at(m_ad, id_rid);
            let sc_r = rb_singleton_class(m_rid);
            let id_mk = rb_intern(c"make".as_ptr());
            let m_rubun = rb_define_module(c"Rubun".as_ptr());
            let id_fast = rb_intern(c"FastRequestId".as_ptr());
            if rb_const_defined_at(m_rubun, id_fast) == 0 && rb_method_boundp(sc_r, id_mk, 0) != 0 {
                let id_sr = rb_intern(c"SecureRandom".as_ptr());
                if const_ready(rb_cObject, id_sr) {
                    let m_sr = rb_const_get_at(rb_cObject, id_sr);
                    let id_stub = rb_intern(c"STUB_UUID_ON".as_ptr());
                    if const_ready(m_sr, id_stub) {
                        REQID_STUB_UUID_ON = rb_const_get_at(m_sr, id_stub);
                        rubun_gc_pin(REQID_STUB_UUID_ON);
                    }
                }
                let m_fast = rb_define_module_under(m_rubun, c"FastRequestId".as_ptr());
                rb_define_method(m_fast, c"make".as_ptr(), rubun_request_id_make as *const c_void, 1);
                rb_prepend_module(sc_r, m_fast);
            }
        }
    }

    // RackStaticPlainMiss#call (prepended on Rack::Static)
    let id_rspm = rb_intern(c"RackStaticPlainMiss".as_ptr());
    if const_ready(rb_cObject, id_rspm) {
        let m_rspm = rb_const_get_at(rb_cObject, id_rspm);
        let id_call = rb_intern(c"call".as_ptr());
        ID_ORIG_RS_PLAIN_CALL = rb_intern(c"_rubun_orig_rs_plain_call".as_ptr());
        IV_RS_APP = rb_intern(c"@app".as_ptr());
        IV_RS_URLS = rb_intern(c"@urls".as_ptr());
        IV_RS_INDEX = rb_intern(c"@index".as_ptr());
        if rb_method_boundp(m_rspm, id_call, 0) != 0 && rb_method_boundp(m_rspm, ID_ORIG_RS_PLAIN_CALL, 0) == 0 {
            rubun_alias_once(m_rspm, ID_ORIG_RS_PLAIN_CALL, id_call);
            rb_define_method(m_rspm, c"call".as_ptr(), rubun_rack_static_plain_call as *const c_void, 1);
            rubun_rt_protect_method(m_rspm, id_call);
        }
    }

    // 2. NumberHelper.number_to_human_size
    let id_as = rb_intern(c"ActiveSupport".as_ptr());
    if const_ready(rb_cObject, id_as) {
        let m_as = rb_const_get_at(rb_cObject, id_as);
        let id_nh = rb_intern(c"NumberHelper".as_ptr());
        if const_ready(m_as, id_nh) {
            let m_nh = rb_const_get_at(m_as, id_nh);
            let sc = rb_singleton_class(m_nh);
            let id_m = rb_intern(c"number_to_human_size".as_ptr());
            ID_ORIG_AS_NH_SIZE = rb_intern(c"_rubun_orig_as_nh_size".as_ptr());
            if rb_method_boundp(sc, id_m, 0) != 0 && rb_method_boundp(sc, ID_ORIG_AS_NH_SIZE, 0) == 0 {
                rubun_alias_once(sc, ID_ORIG_AS_NH_SIZE, id_m);
                rb_define_singleton_method(m_nh, c"number_to_human_size".as_ptr(), rubun_as_nh_size as *const c_void, -1);
                rubun_rt_protect_method(sc, id_m);
            }
        }
        // 3b. ActiveSupport::JSON.encode / encode_without_escape
        let id_json = rb_intern(c"JSON".as_ptr());
        if const_ready(m_as, id_json) {
            let m_json = rb_const_get_at(m_as, id_json);
            let sc = rb_singleton_class(m_json);
            let id_enc = rb_intern(c"encode".as_ptr());
            let id_enc_ne = rb_intern(c"encode_without_escape".as_ptr());
            ID_ORIG_AS_JSON_ENCODE = rb_intern(c"_rubun_orig_as_json_enc".as_ptr());
            ID_ORIG_AS_JSON_ENCODE_NOESC = rb_intern(c"_rubun_orig_as_json_enc_ne".as_ptr());
            // Hook standalone ActiveSupport::JSON.encode (arity -1 for optional options Hash) / encode_without_escape.
            // Rails ActiveSupport::JSON has ::Encoding (handled by fast_rails.rs) and lacks encode_without_escape directly on ::JSON.
            if rb_method_boundp(sc, id_enc_ne, 0) != 0 && rb_method_boundp(sc, ID_ORIG_AS_JSON_ENCODE_NOESC, 0) == 0 {
                rubun_alias_once(sc, ID_ORIG_AS_JSON_ENCODE_NOESC, id_enc_ne);
                rb_define_singleton_method(m_json, c"encode_without_escape".as_ptr(), rubun_as_json_encode_noesc as *const c_void, 1);
                rubun_rt_protect_method(sc, id_enc_ne);
                if rb_method_boundp(sc, id_enc, 0) != 0 && rb_method_boundp(sc, ID_ORIG_AS_JSON_ENCODE, 0) == 0 {
                    rubun_alias_once(sc, ID_ORIG_AS_JSON_ENCODE, id_enc);
                    rb_define_singleton_method(m_json, c"encode".as_ptr(), rubun_as_json_encode as *const c_void, -1);
                    rubun_rt_protect_method(sc, id_enc);
                }
            }
        }
    }

    let id_av = rb_intern(c"ActionView".as_ptr());
    if const_ready(rb_cObject, id_av) {
        let m_av = rb_const_get_at(rb_cObject, id_av);
        let id_vh = rb_intern(c"ViewHelpers".as_ptr());
        if const_ready(m_av, id_vh) {
            let m_vh = rb_const_get_at(m_av, id_vh);
            let sc = rb_singleton_class(m_vh);
            let id_m = rb_intern(c"number_to_human_size".as_ptr());
            ID_ORIG_AV_VH_SIZE = rb_intern(c"_rubun_orig_av_vh_size".as_ptr());
            if rb_method_boundp(sc, id_m, 0) != 0 && rb_method_boundp(sc, ID_ORIG_AV_VH_SIZE, 0) == 0 {
                rubun_alias_once(sc, ID_ORIG_AV_VH_SIZE, id_m);
                rb_define_singleton_method(m_vh, c"number_to_human_size".as_ptr(), rubun_av_vh_size as *const c_void, -1);
                rubun_rt_protect_method(sc, id_m);
            }
        }
        let id_helpers = rb_intern(c"Helpers".as_ptr());
        if const_ready(m_av, id_helpers) {
            let m_h = rb_const_get_at(m_av, id_helpers);
            let id_nh = rb_intern(c"NumberHelper".as_ptr());
            if const_ready(m_h, id_nh) {
                let m_nh = rb_const_get_at(m_h, id_nh);
                let sc = rb_singleton_class(m_nh);
                let id_m = rb_intern(c"number_to_human_size".as_ptr());
                ID_ORIG_AV_NH_SIZE = rb_intern(c"_rubun_orig_av_nh_size".as_ptr());
                if rb_method_boundp(sc, id_m, 0) != 0 && rb_method_boundp(sc, ID_ORIG_AV_NH_SIZE, 0) == 0 {
                    rubun_alias_once(sc, ID_ORIG_AV_NH_SIZE, id_m);
                    rb_define_singleton_method(m_nh, c"number_to_human_size".as_ptr(), rubun_av_nh_size as *const c_void, -1);
                    rubun_rt_protect_method(sc, id_m);
                }
                if rb_method_boundp(m_nh, id_m, 0) != 0 && rb_method_boundp(m_nh, ID_ORIG_AV_NH_SIZE, 0) == 0 {
                    rubun_alias_once(m_nh, ID_ORIG_AV_NH_SIZE, id_m);
                    rb_define_method(m_nh, c"number_to_human_size".as_ptr(), rubun_av_nh_size as *const c_void, -1);
                    rubun_rt_protect_method(m_nh, id_m);
                }
            }
        }
    }

    // 3a. ::JSON.parse fastpath — only install on pure-Ruby JSON shims; CRuby's C JSON::Ext::Parser
    // is already native and wrapping it adds varargs trampoline overhead on every real payload.
    let id_json_top = rb_intern(c"JSON".as_ptr());
    if const_ready(rb_cObject, id_json_top) {
        let m_j = rb_const_get_at(rb_cObject, id_json_top);
        let id_ext = rb_intern(c"Ext".as_ptr());
        let has_c_ext = const_ready(m_j, id_ext);
        if !has_c_ext {
            let sc = rb_singleton_class(m_j);
            let id_parse = rb_intern(c"parse".as_ptr());
            ID_ORIG_JSON_PARSE = rb_intern(c"_rubun_orig_json_parse".as_ptr());
            if rb_method_boundp(sc, id_parse, 0) != 0 && rb_method_boundp(sc, ID_ORIG_JSON_PARSE, 0) == 0 {
                rubun_alias_once(sc, ID_ORIG_JSON_PARSE, id_parse);
                rb_define_singleton_method(m_j, c"parse".as_ptr(), rubun_json_parse_fast as *const c_void, -1);
                rubun_rt_protect_method(sc, id_parse);
            }
        }
    }

    if ID_INST_METHOD_W17 == 0 {
        ID_INST_METHOD_W17 = rb_intern(c"instance_method".as_ptr());
        ID_OWNER_W17 = rb_intern(c"owner".as_ptr());
    }

    // 3c & 5. ActionController::Base, HeaderStore, JsonRender, rack_header_name
    let id_ac = rb_intern(c"ActionController".as_ptr());
    if const_ready(rb_cObject, id_ac) {
        let m_ac = rb_const_get_at(rb_cObject, id_ac);
        let sc_ac = rb_singleton_class(m_ac);
        if nil_p(SC_AC_W17) {
            SC_AC_W17 = sc_ac;
            rubun_gc_pin(SC_AC_W17);
        }
        let id_rhn = rb_intern(c"rack_header_name".as_ptr());
        ID_RACK_HEADER_NAME67 = id_rhn;
        ID_ORIG_RACK_HEADER_NAME = rb_intern(c"_rubun_orig_rack_header_name".as_ptr());
        if rb_method_boundp(sc_ac, id_rhn, 0) != 0 && rb_method_boundp(sc_ac, ID_ORIG_RACK_HEADER_NAME, 0) == 0 {
            rubun_alias_once(sc_ac, ID_ORIG_RACK_HEADER_NAME, id_rhn);
            rb_define_singleton_method(m_ac, c"rack_header_name".as_ptr(), rubun_rack_header_name as *const c_void, 1);
            rubun_rt_protect_method(sc_ac, id_rhn);
            RACK_HEADER_NAME_EP67 = rubun_epoch_for_id(id_rhn);
            RACK_HEADER_NAME_OK67 = true;
        }

        let id_jr = rb_intern(c"JsonRender".as_ptr());
        if const_ready(m_ac, id_jr) {
            let m_jr = rb_const_get_at(m_ac, id_jr);
            let sc_jr = rb_singleton_class(m_jr);
            let id_enc = rb_intern(c"encode".as_ptr());
            let id_enc_e = rb_intern(c"encode_escaped".as_ptr());
            let id_enc_r = rb_intern(c"encode_raw_json".as_ptr());
            let id_emit = rb_intern(c"emit_json".as_ptr());
            ID_ORIG_AC_JR_ENCODE = rb_intern(c"_rubun_orig_jr_enc".as_ptr());
            ID_ORIG_AC_JR_ENCODE_ESC = rb_intern(c"_rubun_orig_jr_ence".as_ptr());
            ID_ORIG_AC_JR_ENCODE_RAW = rb_intern(c"_rubun_orig_jr_encr".as_ptr());
            ID_ORIG_AC_JR_EMIT = rb_intern(c"_rubun_orig_jr_emit".as_ptr());
            if rb_method_boundp(sc_jr, id_enc, 0) != 0 && rb_method_boundp(sc_jr, ID_ORIG_AC_JR_ENCODE, 0) == 0 {
                rubun_alias_once(sc_jr, ID_ORIG_AC_JR_ENCODE, id_enc);
                rb_define_singleton_method(m_jr, c"encode".as_ptr(), rubun_ac_jr_encode as *const c_void, -1);
                rubun_rt_protect_method(sc_jr, id_enc);
            }
            if rb_method_boundp(sc_jr, id_enc_e, 0) != 0 && rb_method_boundp(sc_jr, ID_ORIG_AC_JR_ENCODE_ESC, 0) == 0 {
                rubun_alias_once(sc_jr, ID_ORIG_AC_JR_ENCODE_ESC, id_enc_e);
                rb_define_singleton_method(m_jr, c"encode_escaped".as_ptr(), rubun_ac_jr_encode_esc as *const c_void, 1);
                rubun_rt_protect_method(sc_jr, id_enc_e);
            }
            if rb_method_boundp(sc_jr, id_enc_r, 0) != 0 && rb_method_boundp(sc_jr, ID_ORIG_AC_JR_ENCODE_RAW, 0) == 0 {
                rubun_alias_once(sc_jr, ID_ORIG_AC_JR_ENCODE_RAW, id_enc_r);
                rb_define_singleton_method(m_jr, c"encode_raw_json".as_ptr(), rubun_ac_jr_encode_raw as *const c_void, 1);
                rubun_rt_protect_method(sc_jr, id_enc_r);
            }
            if rb_method_boundp(sc_jr, id_emit, 0) != 0 && rb_method_boundp(sc_jr, ID_ORIG_AC_JR_EMIT, 0) == 0 {
                rubun_alias_once(sc_jr, ID_ORIG_AC_JR_EMIT, id_emit);
                rb_define_singleton_method(m_jr, c"emit_json".as_ptr(), rubun_ac_jr_emit as *const c_void, 1);
                rubun_rt_protect_method(sc_jr, id_emit);
            }
            let id_body = rb_intern(c"body".as_ptr());
            ID_ORIG_AC_JR_BODY57 = rb_intern(c"_rubun_orig_jr_body".as_ptr());
            if rb_method_boundp(sc_jr, id_body, 0) != 0 && rb_method_boundp(sc_jr, ID_ORIG_AC_JR_BODY57, 0) == 0 {
                rubun_alias_once(sc_jr, ID_ORIG_AC_JR_BODY57, id_body);
                rb_define_singleton_method(m_jr, c"body".as_ptr(), rubun_ac_jr_body57 as *const c_void, -1);
                rubun_rt_protect_method(sc_jr, id_body);
            }
        }

        // HeaderStoreLookup (prepended on HeaderStore) + HeaderStore#[]/#[]=
        let id_hsl = rb_intern(c"HeaderStoreLookup".as_ptr());
        let id_hs = rb_intern(c"HeaderStore".as_ptr());
        IV_HS_KEYS = rb_intern(c"@keys".as_ptr());
        IV_HS_LOWER = rb_intern(c"@lower".as_ptr());
        IV_HS_VALS = rb_intern(c"@vals".as_ptr());
        if const_ready(m_ac, id_hs) {
            let c_hs = rb_const_get_at(m_ac, id_hs);
            C_HEADER_STORE = c_hs;
            rubun_gc_pin(C_HEADER_STORE);
            let id_g = rb_intern(c"[]".as_ptr());
            let id_s = rb_intern(c"[]=".as_ptr());
            ID_ORIG_HS_GET = rb_intern(c"_rubun_orig_hs_get".as_ptr());
            ID_ORIG_HS_SET = rb_intern(c"_rubun_orig_hs_set".as_ptr());
            if rb_method_boundp(c_hs, id_g, 0) != 0 && rb_method_boundp(c_hs, ID_ORIG_HS_GET, 0) == 0 {
                rubun_alias_once(c_hs, ID_ORIG_HS_GET, id_g);
                rb_define_method(c_hs, c"[]".as_ptr(), rubun_hs_get as *const c_void, 1);
                rubun_rt_protect_method(c_hs, id_g);
            }
            if rb_method_boundp(c_hs, id_s, 0) != 0 && rb_method_boundp(c_hs, ID_ORIG_HS_SET, 0) == 0 {
                rubun_alias_once(c_hs, ID_ORIG_HS_SET, id_s);
                rb_define_method(c_hs, c"[]=".as_ptr(), rubun_hs_set as *const c_void, 2);
                rubun_rt_protect_method(c_hs, id_s);
            }
        }
        let target_hs = if const_ready(m_ac, id_hsl) {
            rb_const_get_at(m_ac, id_hsl)
        } else if const_ready(m_ac, id_hs) {
            rb_const_get_at(m_ac, id_hs)
        } else {
            QNIL
        };
        if !nil_p(target_hs) {
            let id_io = rb_intern(c"index_of".as_ptr());
            ID_ORIG_HS_INDEX_OF = rb_intern(c"_rubun_orig_hs_index_of".as_ptr());
            if rb_method_boundp(target_hs, id_io, 0) != 0 && rb_method_boundp(target_hs, ID_ORIG_HS_INDEX_OF, 0) == 0 {
                rubun_alias_once(target_hs, ID_ORIG_HS_INDEX_OF, id_io);
                rb_define_method(target_hs, c"index_of".as_ptr(), rubun_hs_index_of as *const c_void, 1);
                rubun_rt_protect_method(target_hs, id_io);
            }
        }
        let id_dhop = rb_intern(c"DefaultHeadersOnePass".as_ptr());
        if const_ready(m_ac, id_dhop) && !nil_p(C_HEADER_STORE) {
            let m_dh = rb_const_get_at(m_ac, id_dhop);
            let id_cdh = rb_intern(c"commit_default_headers!".as_ptr());
            ID_ORIG_COMMIT_DEF_HDRS = rb_intern(c"_rubun_orig_commit_def_hdrs".as_ptr());
            if rb_method_boundp(m_dh, id_cdh, 0) != 0 && rb_method_boundp(m_dh, ID_ORIG_COMMIT_DEF_HDRS, 0) == 0 {
                rubun_alias_once(m_dh, ID_ORIG_COMMIT_DEF_HDRS, id_cdh);
                rb_define_method(m_dh, c"commit_default_headers!".as_ptr(), rubun_commit_default_headers as *const c_void, 0);
                rubun_rt_protect_method(m_dh, id_cdh);
            }
        }
        // PublicFiles.lookup
        let id_pf = rb_intern(c"PublicFiles".as_ptr());
        if const_ready(m_ac, id_pf) {
            let m_pf = rb_const_get_at(m_ac, id_pf);
            let sc_pf = rb_singleton_class(m_pf);
            let id_lk = rb_intern(c"lookup".as_ptr());
            ID_ORIG_PF_LOOKUP = rb_intern(c"_rubun_orig_pf_lookup".as_ptr());
            IV_PF_FILES = rb_intern(c"@files".as_ptr());
            IV_PF_WATCH_DISK = rb_intern(c"@watch_disk".as_ptr());
            if rb_method_boundp(sc_pf, id_lk, 0) != 0 && rb_method_boundp(sc_pf, ID_ORIG_PF_LOOKUP, 0) == 0 {
                rubun_alias_once(sc_pf, ID_ORIG_PF_LOOKUP, id_lk);
                rb_define_singleton_method(m_pf, c"lookup".as_ptr(), rubun_public_files_lookup as *const c_void, 1);
                rubun_rt_protect_method(sc_pf, id_lk);
            }
        }
        // MessageEncryptor.encrypt
        let id_me = rb_intern(c"MessageEncryptor".as_ptr());
        if const_ready(m_ac, id_me) {
            let m_me = rb_const_get_at(m_ac, id_me);
            let sc_me = rb_singleton_class(m_me);
            let id_enc = rb_intern(c"encrypt".as_ptr());
            ID_ME_DERIVE_KEY = rb_intern(c"derive_key".as_ptr());
            ID_ORIG_ME_ENCRYPT = rb_intern(c"_rubun_orig_me_encrypt".as_ptr());
            if rb_method_boundp(sc_me, id_enc, 0) != 0
                && rb_method_boundp(sc_me, ID_ME_DERIVE_KEY, 0) != 0
                && rb_method_boundp(sc_me, ID_ORIG_ME_ENCRYPT, 0) == 0
            {
                rubun_alias_once(sc_me, ID_ORIG_ME_ENCRYPT, id_enc);
                rb_define_singleton_method(m_me, c"encrypt".as_ptr(), rubun_me_encrypt as *const c_void, 4);
                rubun_rt_protect_method(sc_me, id_enc);
            }
            let id_dec_json = rb_intern(c"decrypted_json".as_ptr());
            ID_ORIG_ME_DEC_JSON = rb_intern(c"_rubun_orig_me_decrypted_json".as_ptr());
            if !fast_skipped("w84_me_decrypted_json")
                && rb_method_boundp(sc_me, id_dec_json, 0) != 0
                && rb_method_boundp(sc_me, ID_ME_DERIVE_KEY, 0) != 0
                && rb_method_boundp(sc_me, ID_ORIG_ME_DEC_JSON, 0) == 0
                && crate::fast_rails::stock_method(sc_me, id_dec_json, b"message_encryptor.rb")
            {
                rubun_alias_once(sc_me, ID_ORIG_ME_DEC_JSON, id_dec_json);
                rb_define_singleton_method(
                    m_me,
                    c"decrypted_json".as_ptr(),
                    rubun_me_decrypted_json84 as *const c_void,
                    3,
                );
                rubun_rt_protect_method(sc_me, id_dec_json);
            }
        }
        // AuthenticityToken.masked & .masked_for
        let id_at = rb_intern(c"AuthenticityToken".as_ptr());
        if const_ready(m_ac, id_at) {
            let m_at = rb_const_get_at(m_ac, id_at);
            let sc_at = rb_singleton_class(m_at);
            if nil_p(M_AT_W17) {
                M_AT_W17 = m_at;
                rubun_gc_pin(M_AT_W17);
                SC_AT_W17 = sc_at;
                rubun_gc_pin(SC_AT_W17);
            }
            let id_m = rb_intern(c"masked".as_ptr());
            let id_mf = rb_intern(c"masked_for".as_ptr());
            ID_AT_MASKED57 = id_m;
            ID_AT_MASKED_FOR57 = id_mf;
            ID_AT_ENSURE_TOK = rb_intern(c"ensure_session_token".as_ptr());
            ID_AT_SECRET_BYTES = rb_intern(c"secret_bytes".as_ptr());
            ID_AT_ACTION_PATH = rb_intern(c"action_path".as_ptr());
            let id_im = rb_intern(c"instance_method".as_ptr());
            let at_method_from_auth_rb = |mid: ID| -> bool {
                if rb_method_boundp(sc_at, mid, 0) == 0 {
                    return false;
                }
                let sym = id2sym(mid);
                let um = rb_funcallv(sc_at, id_im, 1, &sym);
                let loc = crate::patch_rt::rubun_raw_source_location(um);
                if exact_ary_p(loc) && rarray_len(loc) >= 1 {
                    let pv = rarray_aref(loc, 0);
                    if exact_str_p(pv) {
                        let pb = std::slice::from_raw_parts(rstring_ptr(pv), rstring_len(pv) as usize);
                        return pb.ends_with(b"authenticity_token.rb");
                    }
                }
                false
            };
            if at_method_from_auth_rb(ID_AT_SECRET_BYTES) {
                AT_SECRET_BYTES_EP57 = rubun_epoch_for_id(ID_AT_SECRET_BYTES);
                AT_SECRET_BYTES_OK57 = true;
            }
            if at_method_from_auth_rb(ID_AT_ACTION_PATH) {
                AT_ACTION_PATH_EP57 = rubun_epoch_for_id(ID_AT_ACTION_PATH);
                AT_ACTION_PATH_OK57 = true;
            }
            if nil_p(UM_ORIG_AT_MASKED)
                && rb_method_boundp(sc_at, id_m, 0) != 0
                && rb_method_boundp(sc_at, ID_AT_ENSURE_TOK, 0) != 0
            {
                let orig_um = find_own_instance_method(sc_at, id_m);
                if !nil_p(orig_um) {
                    UM_ORIG_AT_MASKED = orig_um;
                    rubun_gc_pin(UM_ORIG_AT_MASKED);
                    rb_define_singleton_method(m_at, c"masked".as_ptr(), rubun_at_masked as *const c_void, 0);
                    rubun_rt_protect_method(sc_at, id_m);
                    AT_MASKED_EP57 = rubun_epoch_for_id(id_m);
                    AT_MASKED_OK57 = true;
                }
            }
            if nil_p(UM_ORIG_AT_MASKED_FOR)
                && rb_method_boundp(sc_at, id_mf, 0) != 0
                && rb_method_boundp(sc_at, ID_AT_ACTION_PATH, 0) != 0
            {
                let orig_um = find_own_instance_method(sc_at, id_mf);
                if !nil_p(orig_um) {
                    UM_ORIG_AT_MASKED_FOR = orig_um;
                    rubun_gc_pin(UM_ORIG_AT_MASKED_FOR);
                    rb_define_singleton_method(m_at, c"masked_for".as_ptr(), rubun_at_masked_for as *const c_void, 2);
                    rubun_rt_protect_method(sc_at, id_mf);
                    AT_MASKED_FOR_EP57 = rubun_epoch_for_id(id_mf);
                    AT_MASKED_FOR_OK57 = true;
                }
            }
        }

        let id_base = rb_intern(c"Base".as_ptr());
        if const_ready(m_ac, id_base) {
            let c_base = rb_const_get_at(m_ac, id_base);
            let sc_b = rb_singleton_class(c_base);
            let id_bsha = rb_intern(c"body_sha256_hex".as_ptr());
            ID_ORIG_BODY_SHA256 = rb_intern(c"_rubun_orig_body_sha256".as_ptr());
            if rb_method_boundp(sc_b, id_bsha, 0) != 0 && rb_method_boundp(sc_b, ID_ORIG_BODY_SHA256, 0) == 0 {
                rubun_alias_once(sc_b, ID_ORIG_BODY_SHA256, id_bsha);
                rb_define_singleton_method(c_base, c"body_sha256_hex".as_ptr(), rubun_body_sha256_hex as *const c_void, 1);
                rubun_rt_protect_method(sc_b, id_bsha);
            }
            let id_ccg = rb_intern(c"commit_conditional_get!".as_ptr());
            ID_ORIG_COMMIT_COND_GET = rb_intern(c"_rubun_orig_commit_cond_get".as_ptr());
            IV_AC_HEADERS = rb_intern(c"@_headers".as_ptr());
            IV_AC_STATUS = rb_intern(c"@_status".as_ptr());
            IV_AC_BODY = rb_intern(c"@_body".as_ptr());
            IV_AC_CONTENT_TYPE = rb_intern(c"@_content_type".as_ptr());
            ID_HS_GET = rb_intern(c"[]".as_ptr());
            ID_HS_SET = rb_intern(c"[]=".as_ptr());
            if rb_method_boundp(c_base, id_ccg, 0) != 0 && rb_method_boundp(c_base, ID_ORIG_COMMIT_COND_GET, 0) == 0 {
                rubun_alias_once(c_base, ID_ORIG_COMMIT_COND_GET, id_ccg);
                rb_define_method(c_base, c"commit_conditional_get!".as_ptr(), rubun_commit_conditional_get as *const c_void, -1);
                rubun_rt_protect_method(c_base, id_ccg);
            }
            // W67-2: ActionController::Base#commit_cache_control! empty-store fastpath
            let id_ccs = rb_intern(c"CacheControlStore".as_ptr());
            if !fast_skipped("w67_cache_control")
                && !nil_p(C_HEADER_STORE)
                && const_ready(m_ac, id_ccs)
            {
                let c_ccs = rb_const_get_at(m_ac, id_ccs);
                if rb_type_p(c_ccs, RUBY_T_CLASS) {
                    if nil_p(C_CACHE_CONTROL_STORE67) {
                        C_CACHE_CONTROL_STORE67 = c_ccs;
                        rubun_gc_pin(C_CACHE_CONTROL_STORE67);
                        IV_AC_CACHE_CONTROL67 = rb_intern(c"@cache_control".as_ptr());
                        IV_AC_VARY_TURBO_FRAME67 = rb_intern(c"@vary_on_turbo_frame".as_ptr());
                        IV_CC_BOOLS67 = [
                            rb_intern(c"@public".as_ptr()),
                            rb_intern(c"@private".as_ptr()),
                            rb_intern(c"@no_store".as_ptr()),
                            rb_intern(c"@no_cache".as_ptr()),
                            rb_intern(c"@must_revalidate".as_ptr()),
                            rb_intern(c"@must_understand".as_ptr()),
                            rb_intern(c"@immutable".as_ptr()),
                            rb_intern(c"@has_max_age".as_ptr()),
                            rb_intern(c"@has_stale_while_revalidate".as_ptr()),
                            rb_intern(c"@has_stale_if_error".as_ptr()),
                        ];
                        IV_CC_EXTRAS67 = rb_intern(c"@extras".as_ptr());
                        IV_CC_MAX_AGE83 = rb_intern(c"@max_age".as_ptr());
                        IV_CC_SWR83 = rb_intern(c"@stale_while_revalidate".as_ptr());
                        IV_CC_SIE83 = rb_intern(c"@stale_if_error".as_ptr());
                    }
                    let id_ccc = rb_intern(c"commit_cache_control!".as_ptr());
                    ID_ORIG_COMMIT_CACHE_CTRL67 = rb_intern(c"_rubun_orig_commit_cache_ctrl67".as_ptr());
                    if rb_method_boundp(c_base, id_ccc, 0) != 0
                        && rb_method_boundp(c_base, ID_ORIG_COMMIT_CACHE_CTRL67, 0) == 0
                        && crate::fast_rails::stock_method(c_base, id_ccc, b"cache_control.rb")
                    {
                        rubun_alias_once(c_base, ID_ORIG_COMMIT_CACHE_CTRL67, id_ccc);
                        rb_define_method(
                            c_base,
                            c"commit_cache_control!".as_ptr(),
                            rubun_commit_cache_control67 as *const c_void,
                            0,
                        );
                        rubun_rt_protect_method(c_base, id_ccc);
                    }
                }
            }
        }
    }

    // W67-3: Main.rack_response native C fastpath (empty set_cookies + HeaderStore)
    if !fast_skipped("w67_rack_response") && !nil_p(C_HEADER_STORE) && ID_RACK_HEADER_NAME67 != 0 {
        let id_main = rb_intern(c"Main".as_ptr());
        if const_ready(rb_cObject, id_main) {
            let m_main = rb_const_get_at(rb_cObject, id_main);
            if rb_type_p(m_main, RUBY_T_MODULE) {
                let sc_m = rb_singleton_class(m_main);
                let id_rr = rb_intern(c"rack_response".as_ptr());
                ID_ORIG_MAIN_RACK_RESP67 = rb_intern(c"_rubun_orig_main_rack_resp67".as_ptr());
                if rb_method_boundp(sc_m, id_rr, 0) != 0
                    && rb_method_boundp(sc_m, ID_ORIG_MAIN_RACK_RESP67, 0) == 0
                    && crate::fast_rails::stock_method(sc_m, id_rr, b"main.rb")
                {
                    if RACK_HEADER_NAME_EP67 == 0 {
                        RACK_HEADER_NAME_EP67 = rubun_epoch_for_id(ID_RACK_HEADER_NAME67);
                    }
                    rubun_alias_once(sc_m, ID_ORIG_MAIN_RACK_RESP67, id_rr);
                    rb_define_singleton_method(
                        m_main,
                        c"rack_response".as_ptr(),
                        rubun_main_rack_response67 as *const c_void,
                        2,
                    );
                    rubun_rt_protect_method(sc_m, id_rr);
                }
            }
        }
    }

    // 4. ActiveRecord::Encryption.decrypt_column & 6. ActiveRecord::Base.find_by / .sum
    let id_ar = rb_intern(c"ActiveRecord".as_ptr());
    if const_ready(rb_cObject, id_ar) {
        let m_ar = rb_const_get_at(rb_cObject, id_ar);
        let id_enc = rb_intern(c"Encryption".as_ptr());
        if const_ready(m_ar, id_enc) {
            let m_enc = rb_const_get_at(m_ar, id_enc);
            let sc = rb_singleton_class(m_enc);
            let id_dc = rb_intern(c"decrypt_column".as_ptr());
            ID_ORIG_ARE_DECRYPT_COL = rb_intern(c"_rubun_orig_are_decrypt_col".as_ptr());
            if rb_method_boundp(sc, id_dc, 0) != 0 && rb_method_boundp(sc, ID_ORIG_ARE_DECRYPT_COL, 0) == 0 {
                rubun_alias_once(sc, ID_ORIG_ARE_DECRYPT_COL, id_dc);
                rb_define_singleton_method(m_enc, c"decrypt_column".as_ptr(), rubun_are_decrypt_column as *const c_void, -1);
                rubun_rt_protect_method(sc, id_dc);
            }
        }
        let id_db = rb_intern(c"Db".as_ptr());
        let id_base = rb_intern(c"Base".as_ptr());
        if const_ready(rb_cObject, id_db) && const_ready(m_ar, id_base) {
            let m_db = rb_const_get_at(rb_cObject, id_db);
            let c_base = rb_const_get_at(m_ar, id_base);
            let sc_b = rb_singleton_class(c_base);
            let id_pp = rb_intern(c"prepare_plain".as_ptr());
            let id_rtr = rb_intern(c"_read_through_relation?".as_ptr());
            if rb_respond_to(m_db, id_pp) != 0 && rb_method_boundp(sc_b, id_rtr, 0) != 0 {
                M_DB = m_db;
                rubun_gc_pin(M_DB);
                IV_DB_QUERY_LOG = rb_intern(c"@query_log".as_ptr());
                ID_DB_PREPARE_PLAIN = id_pp;
                let id_oqc = rb_intern(c"own_qcache".as_ptr());
                if rb_respond_to(m_db, id_oqc) != 0 {
                    ID_DB_OWN_QCACHE = id_oqc;
                }
                let id_qcg = rb_intern(c"qc_generation".as_ptr());
                if rb_respond_to(m_db, id_qcg) != 0 {
                    ID_DB_QC_GEN = id_qcg;
                }
                let id_si = rb_intern(c"sql_instrumenting?".as_ptr());
                if rb_respond_to(m_db, id_si) != 0 {
                    ID_DB_SQL_INSTR = id_si;
                }
                ID_STMT_COLUMNS = rb_intern(c"columns".as_ptr());
                ID_STMT_TYPES = rb_intern(c"types".as_ptr());
                let id_as_n = rb_intern(c"ActiveSupport".as_ptr());
                if const_ready(rb_cObject, id_as_n) {
                    let m_as_n = rb_const_get_at(rb_cObject, id_as_n);
                    let id_nf = rb_intern(c"Notifications".as_ptr());
                    if const_ready(m_as_n, id_nf) {
                        let m_nf = rb_const_get_at(m_as_n, id_nf);
                        let id_sc = rb_intern(c"sql_cached".as_ptr());
                        if rb_respond_to(m_nf, id_sc) != 0 {
                            M_AS_NOTIF_W17 = m_nf;
                            rubun_gc_pin(M_AS_NOTIF_W17);
                            ID_NOTIF_SQL_CACHED = id_sc;
                        }
                    }
                }
                ID_DB_BIND_TEXT = rb_intern(c"bind_text".as_ptr());
                ID_DB_BIND_INT = rb_intern(c"bind_int".as_ptr());
                ID_DB_STEP_P = rb_intern(c"step?".as_ptr());
                ID_DB_COLUMN_INT = rb_intern(c"column_int".as_ptr());
                ID_DB_FINALIZE = rb_intern(c"finalize".as_ptr());
                ID_AR_READ_THROUGH = id_rtr;
                ID_AR_FROM_STMT = rb_intern(c"from_stmt".as_ptr());
                ID_AR_COLUMNS_SQL = rb_intern(c"_columns_sql".as_ptr());
                ID_AR_TABLE_SQL = rb_intern(c"_table_sql".as_ptr());
                ID_AR_SCHEMA_TYPES = rb_intern(c"schema_column_types".as_ptr());

                let id_fb = rb_intern(c"find_by".as_ptr());
                ID_AR_ORIG_FIND_BY = rb_intern(c"_rubun_orig_ar_find_by".as_ptr());
                if rb_method_boundp(sc_b, id_fb, 0) != 0 && rb_method_boundp(sc_b, ID_AR_ORIG_FIND_BY, 0) == 0 {
                    rubun_alias_once(sc_b, ID_AR_ORIG_FIND_BY, id_fb);
                    rb_define_singleton_method(c_base, c"find_by".as_ptr(), rubun_ar_find_by as *const c_void, -1);
                    rubun_rt_protect_method(sc_b, id_fb);
                }

                let id_sum = rb_intern(c"sum".as_ptr());
                ID_AR_ORIG_SUM = rb_intern(c"_rubun_orig_ar_sum".as_ptr());
                if rb_method_boundp(sc_b, id_sum, 0) != 0 && rb_method_boundp(sc_b, ID_AR_ORIG_SUM, 0) == 0 {
                    rubun_alias_once(sc_b, ID_AR_ORIG_SUM, id_sum);
                    rb_define_singleton_method(c_base, c"sum".as_ptr(), rubun_ar_sum as *const c_void, -1);
                    rubun_rt_protect_method(sc_b, id_sum);
                }
            }
        }
    }

    // 7a. GzipCache.call
    let id_gc = rb_intern(c"GzipCache".as_ptr());
    if const_ready(rb_cObject, id_gc) {
        let m_gc = rb_const_get_at(rb_cObject, id_gc);
        let sc = rb_singleton_class(m_gc);
        let id_call = rb_intern(c"call".as_ptr());
        ID_ORIG_GZIP_CALL = rb_intern(c"_rubun_orig_gzip_call".as_ptr());
        if rb_method_boundp(sc, id_call, 0) != 0 && rb_method_boundp(sc, ID_ORIG_GZIP_CALL, 0) == 0 {
            rubun_alias_once(sc, ID_ORIG_GZIP_CALL, id_call);
            rb_define_singleton_method(m_gc, c"call".as_ptr(), rubun_gzip_cache_call as *const c_void, 2);
            rubun_rt_protect_method(sc, id_call);
        }
    }

    // 7b. ThrusterCache.call & ThrusterCache::Middleware#call
    let id_tc = rb_intern(c"ThrusterCache".as_ptr());
    if const_ready(rb_cObject, id_tc) {
        let m_tc = rb_const_get_at(rb_cObject, id_tc);
        let sc = rb_singleton_class(m_tc);
        let id_call = rb_intern(c"call".as_ptr());
        let id_en = rb_intern(c"enabled?".as_ptr());
        ID_ORIG_TC_CALL = rb_intern(c"_rubun_orig_tc_call".as_ptr());
        ID_TC_ENABLED_P = id_en;
        if rb_method_boundp(sc, id_call, 0) != 0
            && rb_method_boundp(sc, id_en, 0) != 0
            && rb_method_boundp(sc, ID_ORIG_TC_CALL, 0) == 0
        {
            rubun_alias_once(sc, ID_ORIG_TC_CALL, id_call);
            rb_define_singleton_method(m_tc, c"call".as_ptr(), rubun_thruster_cache_call as *const c_void, 2);
            rubun_rt_protect_method(sc, id_call);
            M_TC79 = m_tc;
            SC_TC79 = sc;
            rubun_gc_pin(M_TC79);
            rubun_gc_pin(SC_TC79);
            ID_TC_CALL79 = id_call;
            TC_CALL_EP79 = rubun_epoch_for_id(id_call);
            TC_CALL_OK79 = true;
            let id_clear = rb_intern(c"clear!".as_ptr());
            ID_ORIG_TC_CLEAR = rb_intern(c"_rubun_orig_tc_clear".as_ptr());
            if rb_method_boundp(sc, id_clear, 0) != 0
                && rb_method_boundp(sc, ID_ORIG_TC_CLEAR, 0) == 0
            {
                rubun_alias_once(sc, ID_ORIG_TC_CLEAR, id_clear);
                rb_define_singleton_method(
                    m_tc,
                    c"clear!".as_ptr(),
                    rubun_thruster_cache_clear as *const c_void,
                    0,
                );
                rubun_rt_protect_method(sc, id_clear);
            }
        }
        let id_mw = rb_intern(c"Middleware".as_ptr());
        if !fast_skipped("w79_tc_mw")
            && !nil_p(M_TC79)
            && nil_p(C_TC_MW79)
            && const_ready(m_tc, id_mw)
        {
            let c_mw = rb_const_get_at(m_tc, id_mw);
            if rb_type_p(c_mw, RUBY_T_CLASS)
                && crate::fast_rails::stock_method(c_mw, id_call, b"thruster_cache.rb")
            {
                C_TC_MW79 = c_mw;
                rubun_gc_pin(C_TC_MW79);
                IV_TC_MW_APP79 = rb_intern(c"@app".as_ptr());
                ID_ORIG_TC_MW_CALL79 = rb_intern(c"_rubun_orig_tc_mw_call79".as_ptr());
                rubun_alias_once(c_mw, ID_ORIG_TC_MW_CALL79, id_call);
                rb_define_method(c_mw, c"call".as_ptr(), rubun_tc_mw_call79 as *const c_void, 1);
                rubun_rt_protect_method(c_mw, id_call);
            }
        }
    }

    rubun_installing = prev;
}

#[cfg(test)]
mod tests_w57_hmac {
    use super::*;

    #[test]
    fn test_hmac_sha256_key32_rfc4231_and_cache() {
        // Test key = 32 bytes (0x00..0x1f), verify against standard SHA-256 HMAC.
        let key1: [u8; 32] = core::array::from_fn(|i| i as u8);
        let msg1 = b"/boards/demo/cards#post";
        // Reference HMAC-SHA256 computed via two-pass sha256_finish_from without cache
        let ref_hmac = |k: &[u8; 32], m: &[u8]| -> [u8; 32] {
            let mut ipad = [0x36u8; 64];
            let mut opad = [0x5cu8; 64];
            for i in 0..32 {
                ipad[i] ^= k[i];
                opad[i] ^= k[i];
            }
            let mut im = Vec::with_capacity(64 + m.len());
            im.extend_from_slice(&ipad);
            im.extend_from_slice(m);
            let inner = sha256_finish_from(SHA256_H0, 0, &im);
            let mut om = [0u8; 96];
            om[..64].copy_from_slice(&opad);
            om[64..].copy_from_slice(&inner);
            sha256_finish_from(SHA256_H0, 0, &om)
        };
        // NIST SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        let abc = sha256_finish_from(SHA256_H0, 0, b"abc");
        let mut hex = [0u8; 64];
        bytes_to_hex(&abc, &mut hex);
        assert_eq!(&hex, b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        // Verify cached HMAC on short, exact-56-byte boundary, and >64-byte messages
        assert_eq!(hmac_sha256_key32_cached(&key1, msg1), ref_hmac(&key1, msg1));
        let msg56 = [b'a'; 56];
        assert_eq!(hmac_sha256_key32_cached(&key1, &msg56), ref_hmac(&key1, &msg56));
        let msg130 = [b'z'; 130];
        assert_eq!(hmac_sha256_key32_cached(&key1, &msg130), ref_hmac(&key1, &msg130));
        // Switch key -> cache invalidates cleanly
        let key2 = [0xabu8; 32];
        assert_eq!(hmac_sha256_key32_cached(&key2, msg1), ref_hmac(&key2, msg1));
        assert_eq!(hmac_sha256_key32_cached(&key1, msg1), ref_hmac(&key1, msg1));
    }

    #[test]
    fn test_w84_libcrypto_aes256_gcm_and_envelope() {
        let key = [0x42u8; 32];
        let iv = [0x24u8; 12];
        let msg = b"{\"session_id\":\"abc123\",\"sso_email\":\"u@example.com\"}";
        let mut plain = Vec::new();
        plain.extend_from_slice(b"{\"_rails\":{\"message\":\"");
        b64_encode_into(msg, B64_STD, true, &mut plain);
        plain.extend_from_slice(b"\",\"exp\":null,\"pur\":\"cookie._app_session\"}}");

        let mut sealed = Vec::new();
        assert!(unsafe { aes_256_gcm_encrypt_into(&key, &iv, &plain, &mut sealed) });
        assert_eq!(sealed.len(), plain.len() + 16);
        let n = sealed.len() - 16;
        let dec = unsafe { aes_256_gcm_decrypt_bytes(&key, &iv, &sealed[..n], &sealed[n..]) }
            .expect("libcrypto must be available")
            .expect("valid ciphertext must decrypt");
        assert_eq!(dec, plain);

        // Tampered tag must fail authentication
        let mut bad_tag = sealed[n..].to_vec();
        bad_tag[0] ^= 0x01;
        assert!(unsafe { aes_256_gcm_decrypt_bytes(&key, &iv, &sealed[..n], &bad_tag) }
            .expect("libcrypto available")
            .is_err());

        // Envelope purpose & expiry verification
        let (decoded, exp) = me_try_envelope84(&dec, b"cookie._app_session").expect("purpose match");
        assert_eq!(decoded, msg);
        assert!(exp.is_none());
        assert!(me_try_envelope84(&dec, b"cookie._other").is_none());

        // Unpurposed ("pur":null) matches empty purpose ""
        let mut unpur = Vec::new();
        unpur.extend_from_slice(b"{\"_rails\":{\"message\":\"");
        b64_encode_into(msg, B64_STD, true, &mut unpur);
        unpur.extend_from_slice(b"\",\"exp\":null,\"pur\":null}}");
        let (u_dec, _) = me_try_envelope84(&unpur, b"").expect("unpurposed match");
        assert_eq!(u_dec, msg);
    }
}
