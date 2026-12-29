#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_router.rs — Generic Compiled Table-Driven Route Matcher
 *
 * Accelerates `ActionDispatch::Router.match_from(method, path, table, start)`
 * whenever a table-driven router exposing `Route` + `MatchResult` is loaded.
 *
 * Key design properties:
 *   - 100% generic: inspects the live `table` Array at runtime (keyed by
 *     `(table_value, table_len, const_epoch)`); contains zero app-specific
 *     routes or domain assumptions.
 *   - Mathematically preserves exact declaration order: static O(1) hits are
 *     only admitted after verifying at table compile time that no earlier
 *     route in `table[0..idx]` matches that literal `(verb, path)`.
 *   - Pre-parses self-delimiting segment-constraint bytecode into 256-bit
 *     ASCII char-class bitmaps with per-sequence `(min_len, max_len)` bounds
 *     so bounded-repeat alternations execute in nanoseconds with zero Ruby
 *     String allocations.
 *   - Preserves `(.:format)` stripping/unpeeling, `HEAD -> GET`, `ANY`,
 *     root `"/"` catch-all retry, `int_params`, prefixed `:param`, `*glob`,
 *     percent-decoding with strict UTF-8 validation (`ArgumentError`), and
 *     `start > 0` resume for guarded routes.
 */

use crate::core_rt::*;
use crate::fast_rails::fast_skipped;
use crate::ruby_ffi::*;
use libc::{c_char, c_long, c_void};
use std::collections::HashMap;
use std::ptr;
use std::sync::{Arc, RwLock};

const FORMAT_EXTENSIONS: &[&str] = &[
    "html", "text", "js", "css", "ics", "csv", "vcf", "vtt", "png", "jpeg", "jpg", "gif", "bmp",
    "tiff", "svg", "webp", "mpeg", "mp3", "mp4", "ogg", "webm", "otf", "ttf", "woff", "woff2",
    "pdf", "zip", "gzip", "xml", "rss", "atom", "yaml", "json", "turbo_stream",
];

#[inline]
fn is_format_extension(ext: &str) -> bool {
    if ext.len() < 2 || ext.len() > 12 {
        return false;
    }
    FORMAT_EXTENSIONS.contains(&ext)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum VerbKind {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Any,
    Other,
}

impl VerbKind {
    fn from_bytes(b: &[u8]) -> Self {
        match b {
            b"GET" => VerbKind::Get,
            b"POST" => VerbKind::Post,
            b"PUT" => VerbKind::Put,
            b"PATCH" => VerbKind::Patch,
            b"DELETE" => VerbKind::Delete,
            b"HEAD" => VerbKind::Head,
            b"OPTIONS" => VerbKind::Options,
            b"ANY" => VerbKind::Any,
            _ => VerbKind::Other,
        }
    }

    fn tag(self) -> u8 {
        match self {
            VerbKind::Get => 1,
            VerbKind::Post => 2,
            VerbKind::Put => 3,
            VerbKind::Patch => 4,
            VerbKind::Delete => 5,
            VerbKind::Head => 6,
            VerbKind::Options => 7,
            VerbKind::Any => 8,
            VerbKind::Other => 9,
        }
    }
}

#[derive(Clone)]
enum SegItem {
    Literal {
        quant: u8, // b'1', b'?', b'+', b'*'
        text: Vec<u8>,
    },
    CharClass {
        quant: u8,
        neg: bool,
        any: bool,
        ascii_map: [u64; 4],
        non_ascii: Vec<char>,
    },
}

#[derive(Clone)]
struct SegSeq {
    items: Vec<SegItem>,
    min_chars: usize,
    max_chars: Option<usize>,
    ascii_only_match: bool,
}

#[derive(Clone)]
enum SegPat {
    Seq(SegSeq),
    Alt {
        alts: Vec<SegSeq>,
        by_exact_len: Vec<Vec<usize>>,
        var_len: Vec<usize>,
    },
}

impl SegPat {
    fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() {
            return None;
        }
        let b = raw.as_bytes();
        if b[0] == b'A' {
            let mut alts = Vec::new();
            let mut i = 1usize;
            while i < b.len() {
                let (after, len) = parse_len_prefix(raw, i)?;
                let end = byte_offset_after_chars(raw, after, len)?;
                let alt_str = &raw[after..end];
                alts.push(parse_seg_seq(alt_str)?);
                i = end;
            }
            let mut max_exact = 0usize;
            for s in &alts {
                if s.max_chars == Some(s.min_chars) && s.min_chars <= 128 {
                    if s.min_chars > max_exact {
                        max_exact = s.min_chars;
                    }
                }
            }
            let mut by_exact_len: Vec<Vec<usize>> = if max_exact > 0 {
                vec![Vec::new(); max_exact + 1]
            } else {
                Vec::new()
            };
            let mut var_len = Vec::new();
            for (idx, s) in alts.iter().enumerate() {
                if s.max_chars == Some(s.min_chars) && s.min_chars <= 128 && !by_exact_len.is_empty() {
                    by_exact_len[s.min_chars].push(idx);
                } else {
                    var_len.push(idx);
                }
            }
            Some(SegPat::Alt {
                alts,
                by_exact_len,
                var_len,
            })
        } else {
            Some(SegPat::Seq(parse_seg_seq(raw)?))
        }
    }

    fn matches(&self, value: &str) -> bool {
        match self {
            SegPat::Seq(s) => s.matches(value),
            SegPat::Alt {
                alts,
                by_exact_len,
                var_len,
            } => {
                let is_ascii = value.is_ascii();
                let vlen = if is_ascii { value.len() } else { value.chars().count() };
                if vlen < by_exact_len.len() {
                    for &idx in &by_exact_len[vlen] {
                        if alts[idx].matches_with_len(value, is_ascii) {
                            return true;
                        }
                    }
                }
                for &idx in var_len {
                    let s = &alts[idx];
                    if vlen < s.min_chars {
                        continue;
                    }
                    if let Some(mx) = s.max_chars {
                        if vlen > mx {
                            continue;
                        }
                    }
                    if s.matches_with_len(value, is_ascii) {
                        return true;
                    }
                }
                false
            }
        }
    }
}

fn parse_len_prefix(s: &str, at: usize) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    let mut j = at;
    while j < b.len() && b[j] != b'.' {
        if !b[j].is_ascii_digit() {
            return None;
        }
        j += 1;
    }
    if j >= b.len() || j == at {
        return None;
    }
    let len = s[at..j].parse::<usize>().ok()?;
    Some((j + 1, len))
}

fn byte_offset_after_chars(s: &str, start_byte: usize, char_count: usize) -> Option<usize> {
    if s.is_ascii() {
        let end = start_byte.checked_add(char_count)?;
        return if end <= s.len() { Some(end) } else { None };
    }
    let tail = s.get(start_byte..)?;
    if char_count == 0 {
        return Some(start_byte);
    }
    let mut iter = tail.char_indices();
    let mut count = 0usize;
    while let Some((off, ch)) = iter.next() {
        count += 1;
        if count == char_count {
            return Some(start_byte + off + ch.len_utf8());
        }
    }
    None
}

fn parse_seg_seq(raw: &str) -> Option<SegSeq> {
    let b = raw.as_bytes();
    let mut items = Vec::new();
    let mut min_chars = 0usize;
    let mut max_chars: Option<usize> = Some(0);
    let mut i = 0usize;
    while i < b.len() {
        if i + 4 >= b.len() {
            return None;
        }
        let tag = b[i];
        let quant = b[i + 1];
        let neg = b[i + 2] == b'1';
        let any = b[i + 3] == b'1';
        let (after, char_len) = parse_len_prefix(raw, i + 4)?;
        let end = byte_offset_after_chars(raw, after, char_len)?;
        let text = &raw[after..end];
        match tag {
            b'L' => {
                let clen = text.chars().count();
                match quant {
                    b'1' => {
                        min_chars += clen;
                        max_chars = max_chars.map(|m| m + clen);
                    }
                    b'?' => {
                        max_chars = max_chars.map(|m| m + 1);
                    }
                    b'+' => {
                        min_chars += 1;
                        max_chars = None;
                    }
                    b'*' => {
                        max_chars = None;
                    }
                    _ => return None,
                }
                items.push(SegItem::Literal {
                    quant,
                    text: text.as_bytes().to_vec(),
                });
            }
            b'C' => {
                let mut ascii_map = [0u64; 4];
                let mut non_ascii = Vec::new();
                for ch in text.chars() {
                    let cp = ch as u32;
                    if cp < 128 {
                        ascii_map[(cp >> 6) as usize] |= 1u64 << (cp & 63);
                    } else {
                        non_ascii.push(ch);
                    }
                }
                match quant {
                    b'1' => {
                        min_chars += 1;
                        max_chars = max_chars.map(|m| m + 1);
                    }
                    b'?' => {
                        max_chars = max_chars.map(|m| m + 1);
                    }
                    b'+' => {
                        min_chars += 1;
                        max_chars = None;
                    }
                    b'*' => {
                        max_chars = None;
                    }
                    _ => return None,
                }
                items.push(SegItem::CharClass {
                    quant,
                    neg,
                    any,
                    ascii_map,
                    non_ascii,
                });
            }
            _ => return None,
        }
        i = end;
    }
    Some(SegSeq {
        items,
        min_chars,
        max_chars,
        ascii_only_match: true,
    })
}

impl SegSeq {
    #[inline]
    fn matches(&self, value: &str) -> bool {
        self.matches_with_len(value, value.is_ascii())
    }

    #[inline]
    fn matches_with_len(&self, value: &str, is_ascii: bool) -> bool {
        if is_ascii {
            let vb = value.as_bytes();
            let mut vi = 0usize;
            let n = vb.len();
            for item in &self.items {
                match item {
                    SegItem::Literal { quant, text } => match *quant {
                        b'1' => {
                            let tl = text.len();
                            if vi + tl > n || &vb[vi..vi + tl] != text.as_slice() {
                                return false;
                            }
                            vi += tl;
                        }
                        b'?' => {
                            if text.len() == 1 && vi < n && vb[vi] == text[0] {
                                vi += 1;
                            }
                        }
                        b'+' => {
                            if text.len() != 1 || vi >= n || vb[vi] != text[0] {
                                return false;
                            }
                            let c = text[0];
                            vi += 1;
                            while vi < n && vb[vi] == c {
                                vi += 1;
                            }
                        }
                        b'*' => {
                            if text.len() == 1 {
                                let c = text[0];
                                while vi < n && vb[vi] == c {
                                    vi += 1;
                                }
                            }
                        }
                        _ => return false,
                    },
                    SegItem::CharClass {
                        quant,
                        neg,
                        any,
                        ascii_map,
                        ..
                    } => {
                        let check = |c: u8| -> bool {
                            if *any {
                                return true;
                            }
                            let in_set = (ascii_map[(c >> 6) as usize] & (1u64 << (c & 63))) != 0;
                            if *neg { !in_set } else { in_set }
                        };
                        match *quant {
                            b'1' => {
                                if vi >= n || !check(vb[vi]) {
                                    return false;
                                }
                                vi += 1;
                            }
                            b'?' => {
                                if vi < n && check(vb[vi]) {
                                    vi += 1;
                                }
                            }
                            b'+' => {
                                if vi >= n || !check(vb[vi]) {
                                    return false;
                                }
                                vi += 1;
                                while vi < n && check(vb[vi]) {
                                    vi += 1;
                                }
                            }
                            b'*' => {
                                while vi < n && check(vb[vi]) {
                                    vi += 1;
                                }
                            }
                            _ => return false,
                        }
                    }
                }
            }
            vi == n
        } else {
            // General UTF-8 char path
            let chars: Vec<char> = value.chars().collect();
            let mut vi = 0usize;
            let n = chars.len();
            for item in &self.items {
                match item {
                    SegItem::Literal { quant, text } => {
                        let tstr = match std::str::from_utf8(text) {
                            Ok(s) => s,
                            Err(_) => return false,
                        };
                        let tchars: Vec<char> = tstr.chars().collect();
                        match *quant {
                            b'1' => {
                                if vi + tchars.len() > n || chars[vi..vi + tchars.len()] != tchars[..] {
                                    return false;
                                }
                                vi += tchars.len();
                            }
                            b'?' => {
                                if tchars.len() == 1 && vi < n && chars[vi] == tchars[0] {
                                    vi += 1;
                                }
                            }
                            b'+' => {
                                if tchars.len() != 1 || vi >= n || chars[vi] != tchars[0] {
                                    return false;
                                }
                                let c = tchars[0];
                                vi += 1;
                                while vi < n && chars[vi] == c {
                                    vi += 1;
                                }
                            }
                            b'*' => {
                                if tchars.len() == 1 {
                                    let c = tchars[0];
                                    while vi < n && chars[vi] == c {
                                        vi += 1;
                                    }
                                }
                            }
                            _ => return false,
                        }
                    }
                    SegItem::CharClass {
                        quant,
                        neg,
                        any,
                        ascii_map,
                        non_ascii,
                    } => {
                        let check = |ch: char| -> bool {
                            if *any {
                                return true;
                            }
                            let cp = ch as u32;
                            let in_set = if cp < 128 {
                                (ascii_map[(cp >> 6) as usize] & (1u64 << (cp & 63))) != 0
                            } else {
                                non_ascii.contains(&ch)
                            };
                            if *neg { !in_set } else { in_set }
                        };
                        match *quant {
                            b'1' => {
                                if vi >= n || !check(chars[vi]) {
                                    return false;
                                }
                                vi += 1;
                            }
                            b'?' => {
                                if vi < n && check(chars[vi]) {
                                    vi += 1;
                                }
                            }
                            b'+' => {
                                if vi >= n || !check(chars[vi]) {
                                    return false;
                                }
                                vi += 1;
                                while vi < n && check(chars[vi]) {
                                    vi += 1;
                                }
                            }
                            b'*' => {
                                while vi < n && check(chars[vi]) {
                                    vi += 1;
                                }
                            }
                            _ => return false,
                        }
                    }
                }
            }
            vi == n
        }
    }
}

fn parse_seg_constraints_map(raw: &str) -> Option<HashMap<String, String>> {
    let mut out = HashMap::new();
    let b = raw.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let (after_name, namelen) = parse_len_prefix(raw, i)?;
        let name_end = byte_offset_after_chars(raw, after_name, namelen)?;
        let name = raw[after_name..name_end].to_string();
        let (after_pat, patlen) = parse_len_prefix(raw, name_end)?;
        let pat_end = byte_offset_after_chars(raw, after_pat, patlen)?;
        let pat = raw[after_pat..pat_end].to_string();
        out.entry(name).or_insert(pat);
        i = pat_end;
    }
    Some(out)
}

#[derive(Clone)]
enum PatternPart {
    Literal(String),
    Param {
        name: String,
        name_val: VALUE,
        int_only: bool,
        seg_pat: Option<Arc<SegPat>>,
    },
    PrefixedParam {
        prefix: String,
        name: String,
        name_val: VALUE,
        int_only: bool,
        seg_pat: Option<Arc<SegPat>>,
    },
    Glob {
        name: String,
        name_val: VALUE,
        seg_pat: Option<Arc<SegPat>>,
    },
}

struct CompiledRoute {
    index: usize,
    verb: VerbKind,
    verb_str: String,
    pattern: String,
    parts: Vec<PatternPart>,
    part_count: usize,
    glob_idx: Option<usize>,
    lead: String,
    controller: VALUE,
    action: VALUE,
    req_format: VALUE,
    guard: i64,
    defaults: i64,
    format_pat: Option<Arc<SegPat>>,
    format_suffix_pat: Option<Arc<SegPat>>,
    format_held_param_tail: bool,
    tail_accepts_dot: bool,
    is_pure_static: bool,
}

struct CompiledRouteTable {
    table_val: VALUE,
    table_len: usize,
    const_epoch: u64,
    routes: Vec<CompiledRoute>,
    // Exact static lookup for `start == 0` with no dot in path (verified declaration-order safe!)
    static_exact: HashMap<u8, HashMap<String, usize>>,
    // Bucket by lead literal segment (sorted ascending index)
    by_lead: HashMap<String, Vec<usize>>,
    // Wildcard-lead routes (sorted ascending index)
    wildcard_lead: Vec<usize>,
}

// Ruby split("/") semantics (drops trailing empty strings, `"/" -> []`, `"" -> []`)
fn ruby_split_slash<'a>(path: &'a str) -> Vec<&'a str> {
    if path.is_empty() {
        return Vec::new();
    }
    let mut parts: Vec<&'a str> = path.split('/').collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

#[inline]
fn digits_only_str(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// Exact port of Router.decode_capture (percent decode + strict UTF-8 validation; invalid escapes stay literal).
fn decode_capture_bytes(raw: &str) -> Result<String, ()> {
    let b = raw.as_bytes();
    // Ultra-fast path: no '%' and valid UTF-8 (always true for Rust &str without '%')
    if !b.contains(&b'%') {
        return Ok(raw.to_string());
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| ())
}

impl CompiledRoute {
    #[inline]
    fn admits(&self, count: usize, lead: &str) -> bool {
        if self.glob_idx.is_some() {
            if count < self.part_count {
                return false;
            }
        } else if count != self.part_count {
            return false;
        }
        self.lead.is_empty() || self.lead == lead
    }

    #[inline]
    fn verb_matches(&self, req_verb: VerbKind, req_verb_str: &str) -> bool {
        if self.verb == VerbKind::Any {
            return req_verb != VerbKind::Head;
        }
        if self.verb != VerbKind::Other && req_verb != VerbKind::Other {
            return self.verb == req_verb;
        }
        self.verb_str == req_verb_str
    }

    fn match_parts(
        &self,
        path_parts: &[&str],
        format: &str,
    ) -> Result<Option<Vec<(VALUE, String)>>, ()> {
        let glob = self.glob_idx;
        let extra = match path_parts.len().checked_sub(self.part_count) {
            Some(e) => {
                if glob.is_none() && e != 0 {
                    return Ok(None);
                }
                e
            }
            None => return Ok(None),
        };

        // 1. Check all plain literal segments first (zero allocs)
        for (i, part) in self.parts.iter().enumerate() {
            if let PatternPart::Literal(lit) = part {
                let at = match glob {
                    Some(g) if i > g => i + extra,
                    _ => i,
                };
                if path_parts.get(at).copied().unwrap_or("") != lit.as_str() {
                    return Ok(None);
                }
            }
        }

        // 2. Format constraint check (exact port of router.rb:393-422)
        if !format.is_empty() {
            let format_ok = match &self.format_pat {
                Some(p) => p.matches(format),
                None => true,
            };
            if let Some(sp) = &self.format_suffix_pat {
                if !(format_ok && sp.matches(format)) {
                    let mut unpeeled = path_parts.join("/");
                    unpeeled.push('.');
                    unpeeled.push_str(format);
                    let uparts = ruby_split_slash(&unpeeled);
                    return self.match_parts(&uparts, "");
                }
            }
            if !format_ok {
                if self.tail_accepts_dot {
                    let mut unpeeled = path_parts.join("/");
                    unpeeled.push('.');
                    unpeeled.push_str(format);
                    let uparts = ruby_split_slash(&unpeeled);
                    return self.match_parts(&uparts, "");
                }
                return Ok(None);
            }
        }

        // 3. Match dynamic/prefixed/glob segments and collect raw captures
        let mut captures: Vec<(VALUE, String)> = Vec::new();
        if !format.is_empty() {
            captures.push((unsafe { FSTR_FORMAT }, decode_capture_bytes(format)?));
        }

        for (i, part) in self.parts.iter().enumerate() {
            let at = match glob {
                Some(g) if i > g => i + extra,
                _ => i,
            };
            match part {
                PatternPart::Literal(_) => {}
                PatternPart::Glob { name_val, seg_pat, .. } => {
                    let span = path_parts[i..=(i + extra)].join("/");
                    if let Some(p) = seg_pat {
                        if !p.matches(&span) {
                            return Ok(None);
                        }
                    } else if span.is_empty() {
                        return Ok(None);
                    }
                    captures.push((*name_val, decode_capture_bytes(&span)?));
                }
                PatternPart::Param {
                    name_val,
                    int_only,
                    seg_pat,
                    ..
                } => {
                    let seg = path_parts.get(at).copied().unwrap_or("");
                    if *int_only && !digits_only_str(seg) {
                        return Ok(None);
                    }
                    if let Some(p) = seg_pat {
                        if !p.matches(seg) {
                            return Ok(None);
                        }
                    } else if seg.is_empty() {
                        return Ok(None);
                    }
                    captures.push((*name_val, decode_capture_bytes(seg)?));
                }
                PatternPart::PrefixedParam {
                    prefix,
                    name_val,
                    int_only,
                    seg_pat,
                    ..
                } => {
                    let ap = path_parts.get(at).copied().unwrap_or("");
                    if ap.len() <= prefix.len() || !ap.starts_with(prefix.as_str()) {
                        return Ok(None);
                    }
                    let seg = &ap[prefix.len()..];
                    if *int_only && !digits_only_str(seg) {
                        return Ok(None);
                    }
                    if let Some(p) = seg_pat {
                        if !p.matches(seg) {
                            return Ok(None);
                        }
                    }
                    captures.push((*name_val, decode_capture_bytes(seg)?));
                }
            }
        }
        Ok(Some(captures))
    }
}

static mut ID_ORIG_MATCH_FROM: ID = 0;
static mut ID_ORIG_DECODE_CAPTURE: ID = 0;
static mut ID_VERB: ID = 0;
static mut ID_PATTERN: ID = 0;
static mut ID_PATTERN_PARTS: ID = 0;
static mut ID_CONTROLLER: ID = 0;
static mut ID_ACTION: ID = 0;
static mut ID_REQ_FORMAT: ID = 0;
static mut ID_INT_PARAMS: ID = 0;
static mut ID_SEG_CONSTRAINTS: ID = 0;
static mut ID_GUARD: ID = 0;
static mut ID_DEFAULTS: ID = 0;
static mut ID_LEAD: ID = 0;
static mut C_MATCH_RESULT: VALUE = QNIL;
static mut C_ROUTE: VALUE = QNIL;
static mut FSTR_FORMAT: VALUE = QNIL;

static mut IV_MR_CONTROLLER: ID = 0;
static mut IV_MR_ACTION: ID = 0;
static mut IV_MR_PATH_PARAMS: ID = 0;
static mut IV_MR_REQ_FORMAT: ID = 0;
static mut IV_MR_INDEX: ID = 0;
static mut IV_MR_GUARD: ID = 0;
static mut IV_MR_DEFAULTS: ID = 0;

static ROUTE_TABLES: RwLock<Vec<CompiledRouteTable>> = RwLock::new(Vec::new());
static FAILED_ROUTE_TABLES: RwLock<Vec<(VALUE, usize, u64)>> = RwLock::new(Vec::new());

fn parse_seg_pat_cached(
    cache: &mut HashMap<String, Arc<SegPat>>,
    raw_p: &str,
) -> Option<Arc<SegPat>> {
    if let Some(arc) = cache.get(raw_p) {
        return Some(Arc::clone(arc));
    }
    let parsed = Arc::new(SegPat::parse(raw_p)?);
    cache.insert(raw_p.to_string(), Arc::clone(&parsed));
    Some(parsed)
}

unsafe fn ruby_str_to_string(v: VALUE) -> Option<String> {
    if !exact_str_p(v) {
        return None;
    }
    let slice = std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize);
    std::str::from_utf8(slice).ok().map(|s| s.to_string())
}

unsafe fn compile_route_table(table: VALUE) -> Option<CompiledRouteTable> {
    let n = rarray_len(table) as usize;
    let ptr = rarray_const_ptr(table);
    let mut routes = Vec::with_capacity(n);
    let mut by_lead: HashMap<String, Vec<usize>> = HashMap::new();
    let mut wildcard_lead: Vec<usize> = Vec::new();
    let mut pat_cache: HashMap<String, Arc<SegPat>> = HashMap::new();

    for idx in 0..n {
        let r = *ptr.add(idx);
        if special_const_p(r) || rbasic_class(r) != C_ROUTE {
            return None;
        }
        let verb_v = rb_funcallv(r, ID_VERB, 0, ptr::null());
        let pat_v = rb_funcallv(r, ID_PATTERN, 0, ptr::null());
        let pparts_v = rb_funcallv(r, ID_PATTERN_PARTS, 0, ptr::null());
        let ctrl_v = rb_funcallv(r, ID_CONTROLLER, 0, ptr::null());
        let act_v = rb_funcallv(r, ID_ACTION, 0, ptr::null());
        let rfmt_v = rb_funcallv(r, ID_REQ_FORMAT, 0, ptr::null());
        let ip_v = rb_funcallv(r, ID_INT_PARAMS, 0, ptr::null());
        let sc_v = rb_funcallv(r, ID_SEG_CONSTRAINTS, 0, ptr::null());
        let guard_v = rb_funcallv(r, ID_GUARD, 0, ptr::null());
        let def_v = rb_funcallv(r, ID_DEFAULTS, 0, ptr::null());
        let lead_v = rb_funcallv(r, ID_LEAD, 0, ptr::null());

        if !exact_ary_p(pparts_v) || !fixnum_p(guard_v) || !fixnum_p(def_v) {
            return None;
        }
        let verb_str = ruby_str_to_string(verb_v)?;
        let pattern = ruby_str_to_string(pat_v)?;
        let ip_str = ruby_str_to_string(ip_v)?;
        let sc_str = ruby_str_to_string(sc_v)?;
        let lead = ruby_str_to_string(lead_v)?;
        let sc_map = parse_seg_constraints_map(&sc_str)?;
        let int_set: Vec<&str> = if ip_str.is_empty() {
            Vec::new()
        } else {
            ip_str.split(' ').collect()
        };

        let plen = rarray_len(pparts_v) as usize;
        let pptr = rarray_const_ptr(pparts_v);
        let mut parts = Vec::with_capacity(plen);
        let mut glob_idx = None;
        let mut has_dynamic = false;
        let mut tail_str = String::new();

        for pi in 0..plen {
            let p_str = ruby_str_to_string(*pptr.add(pi))?;
            if pi + 1 == plen {
                tail_str = p_str.clone();
            }
            if p_str.starts_with('*') {
                has_dynamic = true;
                if glob_idx.is_none() {
                    glob_idx = Some(pi);
                }
                let name = p_str[1..].to_string();
                let name_val = rb_str_new_frozen(rb_utf8_str_new(
                    name.as_ptr() as *const c_char,
                    name.len() as c_long,
                ));
                rubun_gc_pin(name_val);
                let seg_pat = match sc_map.get(&p_str) {
                    Some(raw_p) => Some(parse_seg_pat_cached(&mut pat_cache, raw_p)?),
                    None => None,
                };
                parts.push(PatternPart::Glob {
                    name,
                    name_val,
                    seg_pat,
                });
            } else if p_str.starts_with(':') {
                has_dynamic = true;
                let name = p_str[1..].to_string();
                let int_only = int_set.contains(&name.as_str());
                let name_val = rb_str_new_frozen(rb_utf8_str_new(
                    name.as_ptr() as *const c_char,
                    name.len() as c_long,
                ));
                rubun_gc_pin(name_val);
                let seg_pat = match sc_map.get(&name) {
                    Some(raw_p) => Some(parse_seg_pat_cached(&mut pat_cache, raw_p)?),
                    None => None,
                };
                parts.push(PatternPart::Param {
                    name,
                    name_val,
                    int_only,
                    seg_pat,
                });
            } else if let Some(colon) = p_str.find(':') {
                has_dynamic = true;
                let prefix = p_str[..colon].to_string();
                let name = p_str[colon + 1..].to_string();
                let int_only = int_set.contains(&name.as_str());
                let name_val = rb_str_new_frozen(rb_utf8_str_new(
                    name.as_ptr() as *const c_char,
                    name.len() as c_long,
                ));
                rubun_gc_pin(name_val);
                let seg_pat = match sc_map.get(&name) {
                    Some(raw_p) => Some(parse_seg_pat_cached(&mut pat_cache, raw_p)?),
                    None => None,
                };
                parts.push(PatternPart::PrefixedParam {
                    prefix,
                    name,
                    name_val,
                    int_only,
                    seg_pat,
                });
            } else {
                parts.push(PatternPart::Literal(p_str));
            }
        }

        let fmt_raw = sc_map.get("format");
        let format_pat = match fmt_raw {
            Some(r) => Some(parse_seg_pat_cached(&mut pat_cache, r)?),
            None => None,
        };
        let format_suffix_pat = match sc_map.get("format_suffix") {
            Some(r) => Some(parse_seg_pat_cached(&mut pat_cache, r)?),
            None => None,
        };
        let format_held_param_tail = if tail_str.starts_with(':') {
            match fmt_raw {
                None => false,
                Some(r) if r == "A" => !sc_map.contains_key(&tail_str[1..]),
                Some(_) => true,
            }
        } else {
            false
        };
        let tail_accepts_dot = tail_str.starts_with('*')
            || (fmt_raw.map(|s| s.as_str()) == Some("A")
                && tail_str.starts_with(':')
                && sc_map.contains_key(&tail_str[1..]));

        let is_pure_static = !has_dynamic
            && format_pat.is_none()
            && format_suffix_pat.is_none()
            && !pattern.contains('.');

        rubun_gc_pin(ctrl_v);
        rubun_gc_pin(act_v);
        rubun_gc_pin(rfmt_v);

        if lead.is_empty() {
            wildcard_lead.push(idx);
        } else {
            by_lead.entry(lead.clone()).or_default().push(idx);
        }

        let verb = VerbKind::from_bytes(verb_str.as_bytes());
        routes.push(CompiledRoute {
            index: idx,
            verb,
            verb_str,
            pattern,
            parts,
            part_count: plen,
            glob_idx,
            lead,
            controller: ctrl_v,
            action: act_v,
            req_format: rfmt_v,
            guard: fix2long(guard_v),
            defaults: fix2long(def_v),
            format_pat,
            format_suffix_pat,
            format_held_param_tail,
            tail_accepts_dot,
            is_pure_static,
        });
    }

    // Build exact O(1) static map ONLY for static routes where no earlier route matches that (verb, path)
    let mut static_exact: HashMap<u8, HashMap<String, usize>> = HashMap::new();
    for idx in 0..routes.len() {
        let rt = &routes[idx];
        if !rt.is_pure_static || rt.verb == VerbKind::Any || rt.verb == VerbKind::Other {
            continue;
        }
        let path_parts = ruby_split_slash(&rt.pattern);
        let count = path_parts.len();
        let lead = if count > 1 { path_parts[1] } else { "" };
        let mut shadowed = false;
        for prev in 0..idx {
            let pr = &routes[prev];
            if !pr.admits(count, lead) {
                continue;
            }
            if !pr.verb_matches(rt.verb, &rt.verb_str) {
                continue;
            }
            if matches!(pr.match_parts(&path_parts, ""), Ok(Some(_))) {
                shadowed = true;
                break;
            }
        }
        if !shadowed {
            static_exact
                .entry(rt.verb.tag())
                .or_default()
                .entry(rt.pattern.clone())
                .or_insert(idx);
        }
    }

    rubun_gc_pin(table);
    Some(CompiledRouteTable {
        table_val: table,
        table_len: n,
        const_epoch: rubun_const_epoch,
        routes,
        static_exact,
        by_lead,
        wildcard_lead,
    })
}

impl CompiledRouteTable {
    fn scan_routes(
        &self,
        req_verb: VerbKind,
        req_verb_str: &str,
        path_parts: &[&str],
        format: &str,
        unpeeled: bool,
        start: usize,
    ) -> Result<Option<(usize, Vec<(VALUE, String)>)>, ()> {
        let count = path_parts.len();
        let lead = if count > 1 { path_parts[1] } else { "" };

        // Walk the merged ascending order of `by_lead[lead]` and `wildcard_lead`
        let lead_list: &[usize] = self.by_lead.get(lead).map(|v| v.as_slice()).unwrap_or(&[]);
        let wild_list: &[usize] = &self.wildcard_lead;
        let mut li = 0usize;
        let mut wi = 0usize;

        // Skip entries < start (binary search when start > 0)
        if start > 0 {
            li = lead_list.partition_point(|&x| x < start);
            wi = wild_list.partition_point(|&x| x < start);
        }

        loop {
            let idx = match (lead_list.get(li), wild_list.get(wi)) {
                (Some(&a), Some(&b)) => {
                    if a < b {
                        li += 1;
                        a
                    } else {
                        wi += 1;
                        b
                    }
                }
                (Some(&a), None) => {
                    li += 1;
                    a
                }
                (None, Some(&b)) => {
                    wi += 1;
                    b
                }
                (None, None) => break,
            };
            let rt = &self.routes[idx];
            if !rt.admits(count, lead) {
                continue;
            }
            if !rt.verb_matches(req_verb, req_verb_str) {
                continue;
            }
            if unpeeled && rt.format_held_param_tail {
                continue;
            }
            if let Some(captures) = rt.match_parts(path_parts, format)? {
                return Ok(Some((idx, captures)));
            }
        }
        Ok(None)
    }

    fn scan_root_aware(
        &self,
        req_verb: VerbKind,
        req_verb_str: &str,
        path_parts: &[&str],
        format: &str,
        unpeeled: bool,
        start: usize,
    ) -> Result<Option<(usize, Vec<(VALUE, String)>)>, ()> {
        if let Some(hit) = self.scan_routes(req_verb, req_verb_str, path_parts, format, unpeeled, start)? {
            return Ok(Some(hit));
        }
        if path_parts.is_empty() {
            return self.scan_routes(req_verb, req_verb_str, &["", ""], format, unpeeled, start);
        }
        Ok(None)
    }

    fn match_path(
        &self,
        req_verb: VerbKind,
        req_verb_str: &str,
        path: &str,
        format: &str,
        unpeeled: bool,
        start: usize,
    ) -> Result<Option<(usize, Vec<(VALUE, String)>)>, ()> {
        let path_parts = ruby_split_slash(path);
        if let Some(hit) = self.scan_root_aware(req_verb, req_verb_str, &path_parts, format, unpeeled, start)? {
            return Ok(Some(hit));
        }
        if req_verb == VerbKind::Head {
            return self.scan_root_aware(VerbKind::Get, "GET", &path_parts, format, unpeeled, start);
        }
        Ok(None)
    }

    fn match_from(
        &self,
        req_verb: VerbKind,
        req_verb_str: &str,
        path: &str,
        start: usize,
    ) -> Result<Option<(usize, Vec<(VALUE, String)>)>, ()> {
        // Ultra-fast O(1) path for start == 0, common verb, no '.' in path (zero heap allocs!)
        if start == 0 && req_verb != VerbKind::Other && req_verb != VerbKind::Head && !path.contains('.') {
            if let Some(m) = self.static_exact.get(&req_verb.tag()) {
                if let Some(&idx) = m.get(path) {
                    return Ok(Some((idx, Vec::new())));
                }
            }
        }
        // Check `(.:format)` extension (exact port of router.rb:172-196)
        if let Some(dot_pos) = path.rfind('.') {
            let ext = &path[dot_pos + 1..];
            if !ext.contains('/') && is_format_extension(ext) {
                let base_path = &path[..dot_pos];
                if !base_path.ends_with('/') {
                    if let Some(hit) = self.match_path(req_verb, req_verb_str, base_path, ext, false, start)? {
                        return Ok(Some(hit));
                    }
                    return self.match_path(req_verb, req_verb_str, path, "", true, start);
                }
            }
        }
        self.match_path(req_verb, req_verb_str, path, "", false, start)
    }
}

unsafe fn build_match_result(rt: &CompiledRoute, captures: &[(VALUE, String)]) -> VALUE {
    let params = rb_hash_new_capa(captures.len() as c_long);
    for (k, v) in captures {
        let vstr = rb_utf8_str_new(v.as_ptr() as *const c_char, v.len() as c_long);
        rb_hash_aset(params, *k, vstr);
    }
    let mr = rb_obj_alloc(C_MATCH_RESULT);
    rb_ivar_set(mr, IV_MR_CONTROLLER, rt.controller);
    rb_ivar_set(mr, IV_MR_ACTION, rt.action);
    rb_ivar_set(mr, IV_MR_PATH_PARAMS, params);
    rb_ivar_set(mr, IV_MR_REQ_FORMAT, rt.req_format);
    rb_ivar_set(mr, IV_MR_INDEX, long2fix(rt.index as i64));
    rb_ivar_set(mr, IV_MR_GUARD, long2fix(rt.guard));
    rb_ivar_set(mr, IV_MR_DEFAULTS, long2fix(rt.defaults));
    mr
}

unsafe extern "C" fn rubun_router_decode_capture(_self_val: VALUE, val: VALUE) -> VALUE {
    if exact_str_p(val) {
        let b = std::slice::from_raw_parts(rstring_ptr(val), rstring_len(val) as usize);
        if !b.contains(&b'%') {
            if rb_enc_coderange(val) == RUBY_ENC_CODERANGE_7BIT
                || (string_encoding_index(val) == rb_utf8_encindex()
                    && rb_enc_coderange(val) == RUBY_ENC_CODERANGE_VALID)
                || std::str::from_utf8(b).is_ok()
            {
                return rb_utf8_str_new(b.as_ptr() as *const c_char, b.len() as c_long);
            }
            rb_raise(rb_eArgError, c"Invalid encoding for path parameter".as_ptr());
        }
        if let Ok(s) = std::str::from_utf8(b) {
            match decode_capture_bytes(s) {
                Ok(out) => return rb_utf8_str_new(out.as_ptr() as *const c_char, out.len() as c_long),
                Err(()) => rb_raise(rb_eArgError, c"Invalid encoding for path parameter".as_ptr()),
            }
        }
    }
    rb_call_super(1, &val)
}

#[inline]
unsafe fn router_match_from_fallback(
    self_val: VALUE,
    method_v: VALUE,
    path_v: VALUE,
    table_v: VALUE,
    start_v: VALUE,
) -> VALUE {
    let av = [method_v, path_v, table_v, start_v];
    rb_funcallv(self_val, ID_ORIG_MATCH_FROM, 4, av.as_ptr())
}

/// Core fast-router match helper shared by `ActionDispatch::Router.match_from` and
/// Wave 68's `RouterDecodeCopy#match_from` fallback (for routes with segment regex
/// constraints such as length-bucketed alternations).
/// When `cached_only` is true, only consults tables already compiled in `ROUTE_TABLES`.
pub(crate) unsafe fn try_match_from_fast83(
    method_v: VALUE,
    path_v: VALUE,
    table_v: VALUE,
    start_v: VALUE,
    cached_only: bool,
) -> Option<VALUE> {
    if nil_p(C_MATCH_RESULT) || nil_p(C_ROUTE) {
        return None;
    }
    if !(exact_str_p(method_v) && exact_str_p(path_v) && exact_ary_p(table_v) && fixnum_p(start_v)) {
        return None;
    }
    let start_i = fix2long(start_v);
    if start_i < 0 {
        return None;
    }
    let mbytes = std::slice::from_raw_parts(rstring_ptr(method_v), rstring_len(method_v) as usize);
    let pbytes = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
    let path_str = std::str::from_utf8(pbytes).ok()?;

    let mut mbuf = [0u8; 16];
    let req_verb_owned: String;
    let req_verb: VerbKind;
    let req_verb_str: &str = if mbytes.len() <= 16 && mbytes.is_ascii() {
        for (i, &c) in mbytes.iter().enumerate() {
            mbuf[i] = c.to_ascii_uppercase();
        }
        req_verb = VerbKind::from_bytes(&mbuf[..mbytes.len()]);
        std::str::from_utf8_unchecked(&mbuf[..mbytes.len()])
    } else if let Ok(ms) = std::str::from_utf8(mbytes) {
        req_verb_owned = ms.to_ascii_uppercase();
        req_verb = VerbKind::from_bytes(req_verb_owned.as_bytes());
        req_verb_owned.as_str()
    } else {
        return None;
    };

    let tlen = rarray_len(table_v) as usize;
    let ep = rubun_const_epoch;
    let mut tables_read = ROUTE_TABLES.read().unwrap();
    let mut pos = tables_read
        .iter()
        .position(|t| t.table_val == table_v && t.table_len == tlen && t.const_epoch == ep);
    if pos.is_none() {
        if cached_only {
            return None;
        }
        drop(tables_read);
        {
            let failed = FAILED_ROUTE_TABLES.read().unwrap();
            if failed.iter().any(|&(tv, tl, te)| tv == table_v && tl == tlen && te == ep) {
                return None;
            }
        }
        if let Some(compiled) = compile_route_table(table_v) {
            {
                let mut w = ROUTE_TABLES.write().unwrap();
                if !w.iter().any(|t| t.table_val == table_v && t.table_len == tlen && t.const_epoch == ep) {
                    if w.len() >= 16 {
                        w.remove(0);
                    }
                    w.push(compiled);
                }
            }
            tables_read = ROUTE_TABLES.read().unwrap();
            pos = tables_read
                .iter()
                .position(|t| t.table_val == table_v && t.table_len == tlen && t.const_epoch == ep);
        } else {
            let mut fw = FAILED_ROUTE_TABLES.write().unwrap();
            if fw.len() >= 16 {
                fw.remove(0);
            }
            fw.push((table_v, tlen, ep));
            return None;
        }
    }
    let tidx = pos?;
    let match_res = tables_read[tidx].match_from(req_verb, req_verb_str, path_str, start_i as usize);
    match match_res {
        Ok(Some((ridx, captures))) => {
            let rt = &tables_read[tidx].routes[ridx];
            let ctrl = rt.controller;
            let act = rt.action;
            let rfmt = rt.req_format;
            let idx_i = rt.index;
            let guard = rt.guard;
            let defaults = rt.defaults;
            drop(tables_read);
            let params = rb_hash_new_capa(captures.len() as c_long);
            for (k, v) in &captures {
                let vstr = rb_utf8_str_new(v.as_ptr() as *const c_char, v.len() as c_long);
                rb_hash_aset(params, *k, vstr);
            }
            let mr = rb_obj_alloc(C_MATCH_RESULT);
            rb_ivar_set(mr, IV_MR_CONTROLLER, ctrl);
            rb_ivar_set(mr, IV_MR_ACTION, act);
            rb_ivar_set(mr, IV_MR_PATH_PARAMS, params);
            rb_ivar_set(mr, IV_MR_REQ_FORMAT, rfmt);
            rb_ivar_set(mr, IV_MR_INDEX, long2fix(idx_i as i64));
            rb_ivar_set(mr, IV_MR_GUARD, long2fix(guard));
            rb_ivar_set(mr, IV_MR_DEFAULTS, long2fix(defaults));
            Some(mr)
        }
        Ok(None) => Some(QNIL),
        Err(()) => {
            drop(tables_read);
            rb_raise(rb_eArgError, c"Invalid encoding for path parameter".as_ptr());
        }
    }
}

unsafe extern "C" fn rubun_router_match_from(
    self_val: VALUE,
    method_v: VALUE,
    path_v: VALUE,
    table_v: VALUE,
    start_v: VALUE,
) -> VALUE {
    if let Some(res) = try_match_from_fast83(method_v, path_v, table_v, start_v, false) {
        return res;
    }
    router_match_from_fallback(self_val, method_v, path_v, table_v, start_v)
}

#[inline(always)]
unsafe fn const_ready(parent: VALUE, id: ID) -> bool {
    rb_const_defined_at(parent, id) != 0 && nil_p(rb_autoload_p(parent, id))
}

pub unsafe fn install() {
    static mut DONE: bool = false;
    if fast_skipped("router_table") {
        return;
    }
    let id_ad = rb_intern(c"ActionDispatch".as_ptr());
    if !const_ready(rb_cObject, id_ad) {
        return;
    }
    let m_ad = rb_const_get_at(rb_cObject, id_ad);
    let id_rtr = rb_intern(c"Router".as_ptr());
    if !rb_type_p(m_ad, RUBY_T_MODULE) || !const_ready(m_ad, id_rtr) {
        return;
    }
    let m_rtr = rb_const_get_at(m_ad, id_rtr);
    let id_route = rb_intern(c"Route".as_ptr());
    let id_mr = rb_intern(c"MatchResult".as_ptr());
    if !const_ready(m_rtr, id_route) || !const_ready(m_rtr, id_mr) {
        return;
    }
    let id_mf = rb_intern(c"match_from".as_ptr());
    let sc = rb_singleton_class(m_rtr);
    if rb_method_boundp(sc, id_mf, 0) == 0 {
        return;
    }
    if !DONE {
        ID_ORIG_MATCH_FROM = rb_intern(c"_rubun_orig_router_match_from".as_ptr());
        C_ROUTE = rb_const_get_at(m_rtr, id_route);
        C_MATCH_RESULT = rb_const_get_at(m_rtr, id_mr);
        rubun_gc_pin(C_ROUTE);
        rubun_gc_pin(C_MATCH_RESULT);

        FSTR_FORMAT = rb_str_new_frozen(rb_utf8_str_new(c"format".as_ptr(), 6));
        rubun_gc_pin(FSTR_FORMAT);

        ID_VERB = rb_intern(c"verb".as_ptr());
        ID_PATTERN = rb_intern(c"pattern".as_ptr());
        ID_PATTERN_PARTS = rb_intern(c"pattern_parts".as_ptr());
        ID_CONTROLLER = rb_intern(c"controller".as_ptr());
        ID_ACTION = rb_intern(c"action".as_ptr());
        ID_REQ_FORMAT = rb_intern(c"req_format".as_ptr());
        ID_INT_PARAMS = rb_intern(c"int_params".as_ptr());
        ID_SEG_CONSTRAINTS = rb_intern(c"seg_constraints".as_ptr());
        ID_GUARD = rb_intern(c"guard".as_ptr());
        ID_DEFAULTS = rb_intern(c"defaults".as_ptr());
        ID_LEAD = rb_intern(c"lead".as_ptr());

        IV_MR_CONTROLLER = rb_intern(c"@controller".as_ptr());
        IV_MR_ACTION = rb_intern(c"@action".as_ptr());
        IV_MR_PATH_PARAMS = rb_intern(c"@path_params".as_ptr());
        IV_MR_REQ_FORMAT = rb_intern(c"@req_format".as_ptr());
        IV_MR_INDEX = rb_intern(c"@index".as_ptr());
        IV_MR_GUARD = rb_intern(c"@guard".as_ptr());
        IV_MR_DEFAULTS = rb_intern(c"@defaults".as_ptr());

        let id_dc = rb_intern(c"decode_capture".as_ptr());
        let prev = rubun_installing;
        rubun_installing = 1;
        if rb_method_boundp(sc, ID_ORIG_MATCH_FROM, 0) == 0 {
            rubun_alias_once(sc, ID_ORIG_MATCH_FROM, id_mf);
            rb_define_singleton_method(m_rtr, c"match_from".as_ptr(), rubun_router_match_from as *const c_void, 4);
        }
        let m_rubun = rb_define_module(c"Rubun".as_ptr());
        let id_fast_dc = rb_intern(c"FastRouterDecode".as_ptr());
        if rb_const_defined_at(m_rubun, id_fast_dc) == 0 && rb_method_boundp(sc, id_dc, 0) != 0 {
            let m_fast = rb_define_module_under(m_rubun, c"FastRouterDecode".as_ptr());
            rb_define_method(m_fast, c"decode_capture".as_ptr(), rubun_router_decode_capture as *const c_void, 1);
            rb_prepend_module(sc, m_fast);
        }
        rubun_installing = prev;
        rubun_rt_protect_method(sc, id_mf);
        DONE = true;
    }
}
