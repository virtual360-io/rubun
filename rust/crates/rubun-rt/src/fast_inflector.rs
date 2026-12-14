#![allow(static_mut_refs)]
use crate::core_rt::*;
use crate::fast_rails::{rails_version_814, stock_method};
use crate::ruby_ffi::*;
use libc::c_void;
use std::ptr;

struct Inflector {
    original: ID,
    inflections: ID,
    regex: ID,
    matches: ID,
    call: ID,
    string_methods: [ID; 5],
    tail: VALUE,
}

static mut METHODS: Option<Inflector> = None;

// Keep Rails' implementation for rules that match, custom objects and method overrides.
// Pass the already normalized word and rule so application inflection hooks run once.
const TAIL: &std::ffi::CStr = c"# frozen_string_literal: true
->(word, re) {
  word.gsub!(re) { \"#{$1 && '_'}#{$2.downcase}\" }
  word.gsub!(/(?<=[A-Z])(?=[A-Z][a-z])|(?<=[a-z\\d])(?=[A-Z])/, '_')
  word.tr!('-', '_')
  word.downcase!
  word
}";

unsafe extern "C" fn underscore(inflector: VALUE, word: VALUE) -> VALUE {
    let ids = METHODS.as_ref().unwrap();
    let original = || rb_funcallv(inflector, ids.original, 1, &word);
    if !exact_str_p(word) || rstring_len(word) > 256 {
        return original();
    }
    let encoding = string_encoding_index(word);
    if encoding != rb_utf8_encindex()
        && encoding != rb_usascii_encindex()
        && encoding != rb_ascii8bit_encindex()
    {
        return original();
    }
    if rb_method_basic_definition_p(rb_cRegexp, ids.matches) == 0
        || ids
            .string_methods
            .iter()
            .any(|&mid| rb_method_basic_definition_p(rb_cString, mid) == 0)
    {
        return original();
    }
    let src = std::slice::from_raw_parts(rstring_ptr(word), rstring_len(word) as usize);
    if !src.is_ascii() {
        return original();
    }
    if !src.iter().any(|b| b.is_ascii_uppercase() || *b == b'-')
        && !src.windows(2).any(|s| s == b"::")
    {
        return rb_funcallv_public(word, rubun_id_dup, 0, ptr::null());
    }
    // Take a snapshot before consulting the configurable inflection rules.
    let mut namespaced = [0; 256];
    let mut i = 0;
    let mut len = 0;
    while i < src.len() {
        if src[i..].starts_with(b"::") {
            namespaced[len] = b'/';
            i += 2;
        } else {
            namespaced[len] = src[i];
            i += 1;
        }
        len += 1;
    }
    let enc = rb_enc_from_index(encoding);
    let normalized = rb_enc_str_new(namespaced.as_ptr().cast(), len as _, enc);
    let config = rb_funcallv(inflector, ids.inflections, 0, ptr::null());
    let re = rb_funcallv_public(config, ids.regex, 0, ptr::null());
    if special_const_p(re)
        || rbasic_class(re) != rb_cRegexp
        || ids.string_methods[2..]
            .iter()
            .any(|&mid| rb_method_basic_definition_p(rb_cString, mid) == 0)
        || rb_method_basic_definition_p(rb_cRegexp, ids.matches) == 0
        || rtest(rb_funcallv(re, ids.matches, 1, &normalized))
    {
        let args = [normalized, re];
        return rb_funcallv(ids.tail, ids.call, 2, args.as_ptr());
    }
    let bytes = &namespaced[..len];
    let mut output = [0; 512];
    let mut end = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && b.is_ascii_uppercase() {
            let prev = bytes[i - 1];
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase()
                    && bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase))
            {
                output[end] = b'_';
                end += 1;
            }
        }
        output[end] = if b == b'-' {
            b'_'
        } else {
            b.to_ascii_lowercase()
        };
        end += 1;
    }
    rb_enc_str_new(output.as_ptr().cast(), end as _, enc)
}

#[cold]
pub(crate) unsafe fn install() {
    if METHODS.is_some() {
        return;
    }
    let get = crate::patch_rt::rubun_lookup_const_path;
    let support = get(c"ActiveSupport".as_ptr());
    let owner = get(c"ActiveSupport::Inflector".as_ptr());
    let mid = rb_intern(c"underscore".as_ptr());
    if nil_p(support)
        || nil_p(owner)
        || !rails_version_814(support)
        || !stock_method(owner, mid, b"/active_support/inflector/methods.rb")
    {
        return;
    }
    let original = rb_intern(c"_rubun_original_underscore".as_ptr());
    METHODS = Some(Inflector {
        original,
        inflections: rb_intern(c"inflections".as_ptr()),
        regex: rb_intern(c"acronyms_underscore_regex".as_ptr()),
        matches: rb_intern(c"match?".as_ptr()),
        call: rb_intern(c"call".as_ptr()),
        string_methods: [c"to_s", c"gsub", c"gsub!", c"tr!", c"downcase!"]
            .map(|s| rb_intern(s.as_ptr())),
        tail: rb_eval_string(TAIL.as_ptr()),
    });
    rubun_pin_static(&mut METHODS.as_mut().unwrap().tail);
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(owner, original, mid);
    rb_define_method(
        owner,
        c"underscore".as_ptr(),
        underscore as *const c_void,
        1,
    );
    rubun_installing = prev;
}
