#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

// fast_journey.rs — Native Rust Compressed Segment Trie for ActionDispatch::Journey::Router
//
// Replaces Ruby's `Journey::GTG::Simulator#memos` + `TransitionTable#move` NFA traversal
// and redundant Onigmo regex matching on 95%+ of Rails routes with an O(path_len)
// Rust segment trie, preserving 100% Rails routing semantics:
//   - Exact route precedence ordering
//   - Exact HTTP verb matching (including HEAD -> GET fallback when no explicit HEAD route)
//   - Exact optional `(.:format)` splitting and `:param` `[^/.?]+` rules
//   - Exact `%XX` URI decoding + UTF-8 encoding on captured params
//   - Tier 1 (zero-regex): anchored routes with no custom regex requirements & no constraints
//   - Tier 2 (trie-filtered): anchored routes with per-param regexes or trailing `/*glob`
//     (trie narrows N routes down to 1-2 candidates, then verifies with `r.path.match`)
//   - Un-indexable routes (mounted engines `anchored == false`, custom `constraints`,
//     `custom_routes`, complex optional groups): tracked by static literal prefix; any
//     request matching a complex prefix falls back cleanly to original Journey `recognize`.
//   - Zero Rust `Drop` values live across any `rb_*` / `rb_yield_values` call!

use crate::core_rt::*;
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::ptr;

const VERB_GET: u8 = 1 << 0;
const VERB_HEAD: u8 = 1 << 1;
const VERB_POST: u8 = 1 << 2;
const VERB_PUT: u8 = 1 << 3;
const VERB_PATCH: u8 = 1 << 4;
const VERB_DELETE: u8 = 1 << 5;
const VERB_OPTIONS: u8 = 1 << 6;
const VERB_ANY: u8 = 0xFF;

static mut rubun_cJourneyRouter: VALUE = QNIL;
static mut id_orig_journey_recognize: ID = 0;
static mut id_ivar_routes: ID = 0;
static mut id_ivar_path: ID = 0;
static mut id_ivar_defaults: ID = 0;
static mut id_ivar_precedence: ID = 0;
static mut id_ivar_constraints: ID = 0;
static mut id_ivar_anchored: ID = 0;
static mut id_ivar_requirements: ID = 0;
static mut id_ivar_spec: ID = 0;
static mut id_routes_m: ID = 0;
static mut id_custom_routes_m: ID = 0;
static mut id_verb_m: ID = 0;
static mut id_path_parameters_m: ID = 0;
static mut id_path_parameters_eq: ID = 0;
static mut id_path_info_m: ID = 0;
static mut id_request_method_m: ID = 0;
static mut id_requires_matching_verb_p: ID = 0;
static mut id_match_m: ID = 0;
static mut id_names_m: ID = 0;
static mut id_post_match_m: ID = 0;
static mut id_format_sym: VALUE = QNIL;

#[derive(Clone)]
struct CompiledRoute {
    ref_base: usize, // index in JOURNEY_GC_REFS holding [route_val, path_val, defaults_val]
    precedence: i64,
    verb_mask: u8,
    requires_verb: bool,
    has_opt_format: bool,
    is_tier2: bool, // true if needs `path.match(path_info)` verification (per-param regex or glob)
    param_syms: Vec<VALUE>, // Symbol VALUEs for Tier-1 captures in segment order
}

#[derive(Default)]
struct TrieNode {
    // Sorted small list of (literal_bytes, child_node_idx) for cache-friendly lookup
    literals: Vec<(Vec<u8>, usize)>,
    // Single dynamic `:param` child (standard segment wildcard)
    param_child: Option<usize>,
    // Route indices ending at this exact node
    exact_routes: Vec<usize>,
    // Route indices with trailing `/*glob` or `(/*glob)` starting at this node
    glob_routes: Vec<usize>,
}

struct ComplexPrefix {
    prefix: Vec<u8>, // empty means catch-all (matches every path)
}

struct RouteTableCache {
    routes_obj_ref: usize, // index in JOURNEY_GC_REFS holding routes_obj (GC.compact-safe!)
    routes_size: isize,
    custom_size: isize,
    nodes: Vec<TrieNode>,
    routes: Vec<CompiledRoute>,
    complex_prefixes: Vec<ComplexPrefix>,
    has_unfiltered_complex: bool,
}

/* Small fixed-size cache of compiled RouteSets (handles main app + mounted engines).
 * GC-rooted via `JOURNEY_GC_REFS` Ruby Array holding `[routes_obj, routes_ary]` per slot! */
const MAX_CACHED_TABLES: usize = 64;
static mut ROUTE_TABLES: Vec<RouteTableCache> = Vec::new();
static mut JOURNEY_GC_REFS: VALUE = QNIL;

unsafe extern "C" fn hash_copy_cb(key: VALUE, val: VALUE, dst: VALUE) -> c_int {
    rb_hash_aset(dst, key, val);
    ST_CONTINUE
}

#[inline]
unsafe fn hash_merge_into(dst: VALUE, src: VALUE) {
    if rb_type_p(src, RUBY_T_HASH) && !rhash_empty_p(src) {
        rb_hash_foreach(src, hash_copy_cb, dst);
    }
}

/* Reusable match scratch constants */
const MAX_SEGS: usize = 32;
const MAX_MATCHES: usize = 64;

#[derive(Clone, Copy)]
struct MatchHit {
    route_idx: usize,
    precedence: i64,
    verb_mask: u8,
    requires_verb: bool,
    is_tier2: bool,
    // Captured segment byte ranges into path_info
    cap_count: u8,
    cap_starts: [u16; 8],
    cap_lens: [u16; 8],
    has_format: bool,
    fmt_start: u16,
    fmt_len: u16,
}

impl MatchHit {
    const fn empty() -> Self {
        Self {
            route_idx: 0,
            precedence: 0,
            verb_mask: 0,
            requires_verb: false,
            is_tier2: false,
            cap_count: 0,
            cap_starts: [0; 8],
            cap_lens: [0; 8],
            has_format: false,
            fmt_start: 0,
            fmt_len: 0,
        }
    }
}

#[inline]
fn parse_verb_mask(s: &[u8]) -> Option<u8> {
    if s.is_empty() {
        return Some(VERB_ANY);
    }
    let mut mask = 0u8;
    for part in s.split(|&b| b == b'|') {
        match part {
            b"GET" => mask |= VERB_GET,
            b"HEAD" => mask |= VERB_HEAD,
            b"POST" => mask |= VERB_POST,
            b"PUT" => mask |= VERB_PUT,
            b"PATCH" => mask |= VERB_PATCH,
            b"DELETE" => mask |= VERB_DELETE,
            b"OPTIONS" => mask |= VERB_OPTIONS,
            _ => return None,
        }
    }
    if mask == 0 { None } else { Some(mask) }
}

#[inline]
fn req_method_bit(m: &[u8]) -> u8 {
    match m {
        b"GET" => VERB_GET,
        b"HEAD" => VERB_HEAD,
        b"POST" => VERB_POST,
        b"PUT" => VERB_PUT,
        b"PATCH" => VERB_PATCH,
        b"DELETE" => VERB_DELETE,
        b"OPTIONS" => VERB_OPTIONS,
        _ => 0,
    }
}

/* Extract the longest leading literal path prefix (up to first ':', '*', '(', or end). */
fn extract_literal_prefix(spec: &[u8]) -> Vec<u8> {
    let mut end = 0;
    while end < spec.len() {
        let b = spec[end];
        if b == b':' || b == b'*' || b == b'(' {
            break;
        }
        end += 1;
    }
    // Trim back to last '/' unless we matched the whole spec
    if end < spec.len() {
        while end > 0 && spec[end - 1] != b'/' {
            end -= 1;
        }
    }
    if end <= 1 {
        // Just "/" matches everything -> empty prefix
        Vec::new()
    } else {
        // Drop trailing '/' so "/rails/active_storage" matches "/rails/active_storage/..."
        let mut p = spec[..end].to_vec();
        while p.len() > 1 && p.ends_with(b"/") {
            p.pop();
        }
        p
    }
}

enum ParsedSeg {
    Literal(Vec<u8>),
    Param(Vec<u8>),
}

struct ParsedSpec {
    segs: Vec<ParsedSeg>,
    has_opt_format: bool,
    has_trailing_glob: bool,
    glob_optional: bool, // true for `(/*path)` vs `/*path`
    glob_name: Option<Vec<u8>>,
}

// Parse Journey route spec string like:
//   "/"
//   "/up"
//   "/api/v1/boards/:slug(.:format)"
//   "/api/docs.md"
//   "/:slug(/*path)"
//   "/rails/active_storage/blobs/:signed_id/*filename(.:format)"
// Returns None for unsupported specs (mid-path optional groups, inline regexes, etc.).
fn parse_route_spec(spec: &[u8]) -> Option<ParsedSpec> {
    if spec.is_empty() || spec[0] != b'/' {
        return None;
    }
    if spec == b"/" {
        return Some(ParsedSpec {
            segs: Vec::new(),
            has_opt_format: false,
            has_trailing_glob: false,
            glob_optional: false,
            glob_name: None,
        });
    }

    let mut body = spec;
    let mut has_opt_format = false;
    if body.ends_with(b"(.:format)") {
        has_opt_format = true;
        body = &body[..body.len() - 10];
    }

    let mut has_trailing_glob = false;
    let mut glob_optional = false;
    let mut glob_name: Option<Vec<u8>> = None;
    if let Some(pos) = body.windows(3).position(|w| w == b"(/*") {
        // Must end with ')' and have no nested parens or slashes inside
        if !body.ends_with(b")") {
            return None;
        }
        let inner = &body[pos + 3..body.len() - 1];
        if inner.is_empty() || !inner.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        has_trailing_glob = true;
        glob_optional = true;
        glob_name = Some(inner.to_vec());
        body = &body[..pos];
    }

    // Reject remaining parens (mid-path optional segments)
    if body.contains(&b'(') || body.contains(&b')') {
        return None;
    }

    if body.is_empty() || body == b"/" {
        return Some(ParsedSpec {
            segs: Vec::new(),
            has_opt_format,
            has_trailing_glob,
            glob_optional,
            glob_name,
        });
    }

    if !body.starts_with(b"/") || body.ends_with(b"/") {
        return None;
    }

    let mut segs = Vec::new();
    let parts: Vec<&[u8]> = body[1..].split(|&b| b == b'/').collect();
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return None;
        }
        if part[0] == b'*' {
            // Only support trailing glob at final segment
            if idx + 1 != parts.len() || has_trailing_glob {
                return None;
            }
            let gname = &part[1..];
            if gname.is_empty() || !gname.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_') {
                return None;
            }
            has_trailing_glob = true;
            glob_optional = false;
            glob_name = Some(gname.to_vec());
            continue;
        }
        if part[0] == b':' {
            let pname = &part[1..];
            if pname.is_empty() || !pname.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_') {
                return None;
            }
            segs.push(ParsedSeg::Param(pname.to_vec()));
        } else {
            if part.contains(&b':') || part.contains(&b'*') {
                return None;
            }
            segs.push(ParsedSeg::Literal(part.to_vec()));
        }
    }

    Some(ParsedSpec {
        segs,
        has_opt_format,
        has_trailing_glob,
        glob_optional,
        glob_name,
    })
}

fn trie_get_or_create_literal(nodes: &mut Vec<TrieNode>, cur: usize, lit: &[u8]) -> usize {
    if let Some((_, child)) = nodes[cur].literals.iter().find(|(k, _)| k.as_slice() == lit) {
        return *child;
    }
    let next = nodes.len();
    nodes.push(TrieNode::default());
    nodes[cur].literals.push((lit.to_vec(), next));
    next
}

fn trie_get_or_create_param(nodes: &mut Vec<TrieNode>, cur: usize) -> usize {
    if let Some(child) = nodes[cur].param_child {
        return child;
    }
    let next = nodes.len();
    nodes.push(TrieNode::default());
    nodes[cur].param_child = Some(next);
    next
}

unsafe fn compile_route_table(
    routes_obj: VALUE,
    routes_ary: VALUE,
    custom_ary: VALUE,
    gc_refs: VALUE,
) -> RouteTableCache {
    let n = rarray_len(routes_ary);
    let custom_n = if exact_ary_p(custom_ary) {
        rarray_len(custom_ary)
    } else {
        0
    };
    let routes_obj_ref = rarray_len(gc_refs) as usize;
    rb_ary_push(gc_refs, routes_obj);
    rb_ary_push(gc_refs, routes_ary);
    let mut cache = RouteTableCache {
        routes_obj_ref,
        routes_size: n,
        custom_size: custom_n,
        nodes: vec![TrieNode::default()],
        routes: Vec::with_capacity(n as usize),
        complex_prefixes: Vec::new(),
        has_unfiltered_complex: custom_n > 0,
    };

    if custom_n > 0 {
        return cache;
    }

    let rptr = rarray_const_ptr(routes_ary);
    for i in 0..n {
        let r = *rptr.offset(i);
        let path_val = rb_attr_get(r, id_ivar_path);
        let defaults_val = rb_attr_get(r, id_ivar_defaults);
        let prec_val = rb_attr_get(r, id_ivar_precedence);
        let constraints_val = rb_attr_get(r, id_ivar_constraints);
        let anchored_val = rb_attr_get(path_val, id_ivar_anchored);
        let reqs_val = rb_attr_get(path_val, id_ivar_requirements);
        let spec_obj = rb_attr_get(path_val, id_ivar_spec);
        let spec_str = rb_funcallv(spec_obj, rubun_id_to_s, 0, ptr::null());
        if !rb_type_p(spec_str, RUBY_T_STRING) {
            cache.has_unfiltered_complex = true;
            continue;
        }
        let spec_bytes =
            std::slice::from_raw_parts(rstring_ptr(spec_str), rstring_len(spec_str) as usize);

        let anchored = rtest(anchored_val);
        let constraints_empty = nil_p(constraints_val)
            || (rb_type_p(constraints_val, RUBY_T_HASH) && rhash_empty_p(constraints_val));
        let reqs_empty =
            nil_p(reqs_val) || (rb_type_p(reqs_val, RUBY_T_HASH) && rhash_empty_p(reqs_val));

        let verb_str = rb_funcallv(r, id_verb_m, 0, ptr::null());
        let verb_mask_opt = if rb_type_p(verb_str, RUBY_T_STRING) {
            let vb =
                std::slice::from_raw_parts(rstring_ptr(verb_str), rstring_len(verb_str) as usize);
            parse_verb_mask(vb)
        } else {
            None
        };

        let parsed_opt = if anchored && constraints_empty && verb_mask_opt.is_some() {
            parse_route_spec(spec_bytes)
        } else {
            None
        };

        let parsed = match parsed_opt {
            Some(p) => p,
            None => {
                let pref = extract_literal_prefix(spec_bytes);
                if pref.is_empty() {
                    cache.has_unfiltered_complex = true;
                } else {
                    cache.complex_prefixes.push(ComplexPrefix { prefix: pref });
                }
                continue;
            }
        };

        // Count params (Tier 1 supports up to 8 params)
        let mut param_syms = Vec::new();
        for seg in &parsed.segs {
            if let ParsedSeg::Param(name) = seg {
                let id = rb_intern2(name.as_ptr() as *const c_char, name.len() as c_long);
                param_syms.push(id2sym(id));
            }
        }
        if param_syms.len() > 8 {
            let pref = extract_literal_prefix(spec_bytes);
            if pref.is_empty() {
                cache.has_unfiltered_complex = true;
            } else {
                cache.complex_prefixes.push(ComplexPrefix { prefix: pref });
            }
            continue;
        }

        // Promote simple non-optional trailing globs (`/*name`, format: false, no custom reqs)
        // to Tier-1 zero-regex matching, eliminating Ruby MatchData allocation on every request.
        let is_tier1_glob = reqs_empty
            && !parsed.has_opt_format
            && parsed.has_trailing_glob
            && !parsed.glob_optional
            && parsed.glob_name.is_some()
            && param_syms.len() < 8;
        if is_tier1_glob {
            let gname = parsed.glob_name.as_ref().unwrap();
            let gid = rb_intern2(gname.as_ptr() as *const c_char, gname.len() as c_long);
            param_syms.push(id2sym(gid));
        }

        let is_tier2 = !reqs_empty || (parsed.has_trailing_glob && !is_tier1_glob);
        let req_verb = rtest(rb_funcallv(r, id_requires_matching_verb_p, 0, ptr::null()));
        let prec = if fixnum_p(prec_val) {
            fix2long(prec_val)
        } else {
            i as i64
        };

        let ref_base = rarray_len(gc_refs) as usize;
        rb_ary_push(gc_refs, r);
        rb_ary_push(gc_refs, path_val);
        rb_ary_push(gc_refs, defaults_val);

        let ridx = cache.routes.len();
        cache.routes.push(CompiledRoute {
            ref_base,
            precedence: prec,
            verb_mask: verb_mask_opt.unwrap(),
            requires_verb: req_verb,
            has_opt_format: parsed.has_opt_format,
            is_tier2,
            param_syms,
        });

        // Insert into Trie
        let mut cur = 0usize;
        for seg in &parsed.segs {
            cur = match seg {
                ParsedSeg::Literal(lit) => trie_get_or_create_literal(&mut cache.nodes, cur, lit),
                ParsedSeg::Param(_) => trie_get_or_create_param(&mut cache.nodes, cur),
            };
        }
        if parsed.has_trailing_glob {
            cache.nodes[cur].glob_routes.push(ridx);
            if parsed.glob_optional {
                cache.nodes[cur].exact_routes.push(ridx);
            }
        } else {
            cache.nodes[cur].exact_routes.push(ridx);
        }
    }

    cache
}

#[inline]
fn record_hit(
    hits: &mut [MatchHit; MAX_MATCHES],
    hit_count: &mut usize,
    route: &CompiledRoute,
    ridx: usize,
    caps: &[(u16, u16)],
    cap_len: usize,
    fmt: Option<(u16, u16)>,
) -> bool {
    // Deduplicate same route_idx (can happen if glob_optional matches both exact & glob)
    for k in 0..*hit_count {
        if hits[k].route_idx == ridx {
            return true;
        }
    }
    if *hit_count >= MAX_MATCHES {
        return false;
    }
    let mut h = MatchHit::empty();
    h.route_idx = ridx;
    h.precedence = route.precedence;
    h.verb_mask = route.verb_mask;
    h.requires_verb = route.requires_verb;
    h.is_tier2 = route.is_tier2;
    h.cap_count = cap_len as u8;
    for k in 0..cap_len {
        h.cap_starts[k] = caps[k].0;
        h.cap_lens[k] = caps[k].1;
    }
    if let Some((fs, fl)) = fmt {
        h.has_format = true;
        h.fmt_start = fs;
        h.fmt_len = fl;
    }
    hits[*hit_count] = h;
    *hit_count += 1;
    true
}

/* Recursively walk the compressed segment trie collecting ALL matching routes. */
fn trie_search(
    cache: &RouteTableCache,
    node_idx: usize,
    path: &[u8],
    segs: &[(u16, u16)],
    seg_i: usize,
    has_trailing_slash: bool,
    caps: &mut [(u16, u16); 8],
    cap_len: usize,
    hits: &mut [MatchHit; MAX_MATCHES],
    hit_count: &mut usize,
) -> bool {
    let node = &cache.nodes[node_idx];

    // Any trailing glob route at this node matches if there are >=1 remaining segments (or trailing slash for Tier-2)
    if !node.glob_routes.is_empty() && (seg_i < segs.len() || has_trailing_slash) {
        for &ridx in &node.glob_routes {
            let route = &cache.routes[ridx];
            if !route.is_tier2 {
                if seg_i < segs.len() && cap_len < 8 {
                    let g_start = segs[seg_i].0;
                    let g_len = (path.len() - g_start as usize) as u16;
                    caps[cap_len] = (g_start, g_len);
                    if !record_hit(hits, hit_count, route, ridx, caps, cap_len + 1, None) {
                        return false;
                    }
                }
            } else if !record_hit(hits, hit_count, route, ridx, caps, cap_len, None) {
                return false;
            }
        }
    }

    if seg_i == segs.len() {
        if !has_trailing_slash {
            for &ridx in &node.exact_routes {
                let route = &cache.routes[ridx];
                if !record_hit(hits, hit_count, route, ridx, caps, cap_len, None) {
                    return false;
                }
            }
        }
        return true;
    }

    let (s_start, s_len) = segs[seg_i];
    let seg_bytes = &path[s_start as usize..(s_start as usize + s_len as usize)];
    let is_last = seg_i + 1 == segs.len();

    // 1. Exact literal child match
    for (lit, child) in &node.literals {
        if lit.as_slice() == seg_bytes {
            if !trie_search(
                cache,
                *child,
                path,
                segs,
                seg_i + 1,
                has_trailing_slash,
                caps,
                cap_len,
                hits,
                hit_count,
            ) {
                return false;
            }
            break;
        }
    }

    // 2. Dynamic `:param` child match
    if let Some(pchild) = node.param_child {
        if cap_len < 8 {
            // Tier-1 `:param` forbids '.' and '?', but Tier-2 custom regexes (like `file: /asset-[\w.-]+/`)
            // CAN match segments with '.'. So traverse pchild with full seg_bytes and filter Tier-1 hits!
            let seg_has_dot_or_q = seg_bytes.contains(&b'.') || seg_bytes.contains(&b'?');
            caps[cap_len] = (s_start, s_len);
            if !seg_has_dot_or_q {
                if !trie_search(
                    cache,
                    pchild,
                    path,
                    segs,
                    seg_i + 1,
                    has_trailing_slash,
                    caps,
                    cap_len + 1,
                    hits,
                    hit_count,
                ) {
                    return false;
                }
            } else {
                // Only Tier-2 routes can accept a '.' inside a `:param` without splitting format
                let prev = *hit_count;
                if !trie_search(
                    cache,
                    pchild,
                    path,
                    segs,
                    seg_i + 1,
                    has_trailing_slash,
                    caps,
                    cap_len + 1,
                    hits,
                    hit_count,
                ) {
                    return false;
                }
                // Compact out any Tier-1 hits that consumed a '.' in a `:param`
                let mut write = prev;
                for read in prev..*hit_count {
                    if hits[read].is_tier2 {
                        hits[write] = hits[read];
                        write += 1;
                    }
                }
                *hit_count = write;
            }
        }
    }

    // 3. Last segment with `.format` split (e.g. `/api/v1/boards.json` or `/api/v1/boards/foo.json`)
    if is_last && !has_trailing_slash {
        if let Some(dot_pos) = seg_bytes.iter().rposition(|&b| b == b'.') {
            if dot_pos > 0 && dot_pos + 1 < seg_bytes.len() {
                let stem = &seg_bytes[..dot_pos];
                let ext = &seg_bytes[dot_pos + 1..];
                if !ext.contains(&b'?') {
                    let fmt_pair = Some((s_start + dot_pos as u16 + 1, ext.len() as u16));
                    // 3a. Literal stem + optional format
                    for (lit, child) in &node.literals {
                        if lit.as_slice() == stem {
                            for &ridx in &cache.nodes[*child].exact_routes {
                                let route = &cache.routes[ridx];
                                if route.has_opt_format {
                                    if !record_hit(hits, hit_count, route, ridx, caps, cap_len, fmt_pair) {
                                        return false;
                                    }
                                }
                            }
                            break;
                        }
                    }
                    // 3b. `:param` stem + optional format
                    if let Some(pchild) = node.param_child {
                        if cap_len < 8 && !stem.contains(&b'?') {
                            let stem_has_dot = stem.contains(&b'.');
                            caps[cap_len] = (s_start, dot_pos as u16);
                            for &ridx in &cache.nodes[pchild].exact_routes {
                                let route = &cache.routes[ridx];
                                if route.has_opt_format && (!stem_has_dot || route.is_tier2) {
                                    if !record_hit(
                                        hits,
                                        hit_count,
                                        route,
                                        ridx,
                                        caps,
                                        cap_len + 1,
                                        fmt_pair,
                                    ) {
                                        return false;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    true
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

/* Decode `%XX` URI component into a fresh UTF-8 Ruby String (exact CGI.unescapeURIComponent). */
unsafe fn decode_uri_param_to_rb_str(bytes: &[u8]) -> VALUE {
    if !bytes.contains(&b'%') {
        return rb_utf8_str_new(bytes.as_ptr() as *const c_char, bytes.len() as c_long);
    }
    let mut buf = [0u8; 256];
    if bytes.len() <= buf.len() {
        let mut out_len = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    buf[out_len] = (hi << 4) | lo;
                    out_len += 1;
                    i += 3;
                    continue;
                }
            }
            buf[out_len] = bytes[i];
            out_len += 1;
            i += 1;
        }
        return rb_utf8_str_new(buf.as_ptr() as *const c_char, out_len as c_long);
    }
    // Rare >256-byte percent-encoded param: decode via temporary stack-free static Vec
    static mut DEC_TMP: Vec<u8> = Vec::new();
    DEC_TMP.clear();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                DEC_TMP.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        DEC_TMP.push(bytes[i]);
        i += 1;
    }
    rb_utf8_str_new(DEC_TMP.as_ptr() as *const c_char, DEC_TMP.len() as c_long)
}

unsafe fn find_or_build_table(routes_obj: VALUE) -> Option<usize> {
    let routes_ary = rb_funcallv(routes_obj, id_routes_m, 0, ptr::null());
    let custom_ary = rb_funcallv(routes_obj, id_custom_routes_m, 0, ptr::null());
    if !exact_ary_p(routes_ary) {
        return None;
    }
    let rsize = rarray_len(routes_ary);
    let csize = if exact_ary_p(custom_ary) {
        rarray_len(custom_ary)
    } else {
        0
    };
    if !nil_p(JOURNEY_GC_REFS) {
        let refs_len = rarray_len(JOURNEY_GC_REFS) as usize;
        let refs_ptr = rarray_const_ptr(JOURNEY_GC_REFS);
        for (idx, t) in ROUTE_TABLES.iter().enumerate() {
            if t.routes_obj_ref < refs_len
                && *refs_ptr.add(t.routes_obj_ref) == routes_obj
                && t.routes_size == rsize
                && t.custom_size == csize
            {
                return Some(idx);
            }
        }
    }
    if nil_p(JOURNEY_GC_REFS) {
        JOURNEY_GC_REFS = rb_ary_new();
        rubun_pin_static(ptr::addr_of_mut!(JOURNEY_GC_REFS));
    }
    if ROUTE_TABLES.len() >= MAX_CACHED_TABLES {
        ROUTE_TABLES.clear();
        rb_ary_clear(JOURNEY_GC_REFS);
    }
    let compiled = compile_route_table(routes_obj, routes_ary, custom_ary, JOURNEY_GC_REFS);
    let idx = ROUTE_TABLES.len();
    ROUTE_TABLES.push(compiled);
    Some(idx)
}

/* Zero-Drop yield loop: safe across Router#serve `return response` (TAG_RETURN) AND exceptions! */
unsafe fn yield_matched_routes(
    table_idx: usize,
    req: VALUE,
    req_params: VALUE,
    path_info: VALUE,
    hits: &[MatchHit],
) -> VALUE {
    for h in hits {
        let p_ptr = rstring_ptr(path_info);
        let ref_base = ROUTE_TABLES[table_idx].routes[h.route_idx].ref_base;
        let refs_ptr = rarray_const_ptr(JOURNEY_GC_REFS);
        let route_val = *refs_ptr.add(ref_base);
        let path_val = *refs_ptr.add(ref_base + 1);
        let defaults_val = *refs_ptr.add(ref_base + 2);

        if h.is_tier2 {
            let md = rb_funcallv(path_val, id_match_m, 1, &path_info);
            if nil_p(md) {
                continue;
            }
            let path_params = rb_hash_dup(req_params);
            hash_merge_into(path_params, defaults_val);
            let names = rb_funcallv(md, id_names_m, 0, ptr::null());
            if exact_ary_p(names) {
                let nn = rarray_len(names);
                for ni in 0..nn {
                    let idx_v = int2fix((ni + 1) as i64);
                    let val = rb_funcallv(md, rubun_id_aref, 1, &idx_v);
                    if !nil_p(val) && rb_type_p(val, RUBY_T_STRING) {
                        let vbytes = std::slice::from_raw_parts(
                            rstring_ptr(val),
                            rstring_len(val) as usize,
                        );
                        let decoded = decode_uri_param_to_rb_str(vbytes);
                        let nstr = rarray_aref(names, ni);
                        let nsym = id2sym(rb_intern2(
                            rstring_ptr(nstr) as *const c_char,
                            rstring_len(nstr) as c_long,
                        ));
                        rb_hash_aset(path_params, nsym, decoded);
                    }
                }
            }
            rb_yield_values2(2, [route_val, path_params].as_ptr());
            rb_funcallv(req, id_path_parameters_eq, 1, &req_params);
            continue;
        }

        // Tier-1 ultra-fast path: ZERO regex, ZERO MatchData!
        let path_params = rb_hash_dup(req_params);
        hash_merge_into(path_params, defaults_val);
        let ncaps = h.cap_count as usize;
        for ci in 0..ncaps {
            let sym = ROUTE_TABLES[table_idx].routes[h.route_idx].param_syms[ci];
            let sbytes = std::slice::from_raw_parts(
                p_ptr.add(h.cap_starts[ci] as usize),
                h.cap_lens[ci] as usize,
            );
            let decoded = decode_uri_param_to_rb_str(sbytes);
            rb_hash_aset(path_params, sym, decoded);
        }
        if h.has_format {
            let fbytes = std::slice::from_raw_parts(
                p_ptr.add(h.fmt_start as usize),
                h.fmt_len as usize,
            );
            let decoded = decode_uri_param_to_rb_str(fbytes);
            rb_hash_aset(path_params, id_format_sym, decoded);
        }
        rb_yield_values2(2, [route_val, path_params].as_ptr());
        rb_funcallv(req, id_path_parameters_eq, 1, &req_params);
    }

    QNIL
}

/* Re-usable clean recognize entry (without the dead loop above) */
unsafe extern "C" fn rubun_journey_recognize_entry(self_val: VALUE, req: VALUE) -> VALUE {
    if rbasic_class(self_val) != rubun_cJourneyRouter || rb_block_given_p() == 0 {
        return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
    }

    let routes_obj = rb_attr_get(self_val, id_ivar_routes);
    let table_idx = match find_or_build_table(routes_obj) {
        Some(i) => i,
        None => return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req),
    };

    if ROUTE_TABLES[table_idx].has_unfiltered_complex {
        return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
    }

    let path_info = rb_funcallv(req, id_path_info_m, 0, ptr::null());
    if !rb_type_p(path_info, RUBY_T_STRING) {
        return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
    }
    let plen = rstring_len(path_info) as usize;
    if plen == 0 || plen > 65000 {
        return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
    }
    let pbytes = std::slice::from_raw_parts(rstring_ptr(path_info), plen);
    if pbytes[0] != b'/' {
        return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
    }

    for cp in &ROUTE_TABLES[table_idx].complex_prefixes {
        if pbytes.starts_with(&cp.prefix) {
            return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
        }
    }

    let mut segs = [(0u16, 0u16); MAX_SEGS];
    let mut seg_count = 0usize;
    let has_trailing_slash = plen > 1 && pbytes[plen - 1] == b'/';
    let scan_end = if has_trailing_slash { plen - 1 } else { plen };

    if scan_end > 1 {
        let mut pos = 1usize;
        while pos < scan_end {
            let start = pos;
            while pos < scan_end && pbytes[pos] != b'/' {
                pos += 1;
            }
            if pos == start || seg_count >= MAX_SEGS {
                return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
            }
            segs[seg_count] = (start as u16, (pos - start) as u16);
            seg_count += 1;
            if pos < scan_end && pbytes[pos] == b'/' {
                pos += 1;
            }
        }
    }

    let req_method_val = rb_funcallv(req, id_request_method_m, 0, ptr::null());
    if !rb_type_p(req_method_val, RUBY_T_STRING) {
        return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
    }
    let mbytes = std::slice::from_raw_parts(
        rstring_ptr(req_method_val),
        rstring_len(req_method_val) as usize,
    );
    let mbit = req_method_bit(mbytes);
    if mbit == 0 {
        return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
    }

    // Stack-allocated hits buffer (Copy, zero Drop across yield!)
    let mut all_hits = [MatchHit::empty(); MAX_MATCHES];
    let mut hit_count = 0usize;
    let mut caps = [(0u16, 0u16); 8];

    if !trie_search(
        &ROUTE_TABLES[table_idx],
        0,
        pbytes,
        &segs[..seg_count],
        0,
        has_trailing_slash,
        &mut caps,
        0,
        &mut all_hits,
        &mut hit_count,
    ) {
        return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
    }

    let mut filtered_count = 0usize;
    if mbit == VERB_HEAD {
        for k in 0..hit_count {
            let h = all_hits[k];
            if h.requires_verb && (h.verb_mask & VERB_HEAD) != 0 {
                all_hits[filtered_count] = h;
                filtered_count += 1;
            }
        }
        if filtered_count == 0 {
            for k in 0..hit_count {
                let h = all_hits[k];
                if (h.verb_mask & VERB_GET) != 0 {
                    all_hits[filtered_count] = h;
                    filtered_count += 1;
                }
            }
        }
    } else {
        for k in 0..hit_count {
            let h = all_hits[k];
            if (h.verb_mask & mbit) != 0 {
                all_hits[filtered_count] = h;
                filtered_count += 1;
            }
        }
    }

    if filtered_count == 0 {
        return QNIL;
    }

    for a in 1..filtered_count {
        let key = all_hits[a];
        let mut b = a;
        while b > 0 && all_hits[b - 1].precedence > key.precedence {
            all_hits[b] = all_hits[b - 1];
            b -= 1;
        }
        all_hits[b] = key;
    }

    let req_params = rb_funcallv(req, id_path_parameters_m, 0, ptr::null());
    if !rb_type_p(req_params, RUBY_T_HASH) {
        return rb_funcall_passing_block(self_val, id_orig_journey_recognize, 1, &req);
    }

    yield_matched_routes(
        table_idx,
        req,
        req_params,
        path_info,
        &all_hits[..filtered_count],
    )
}

pub unsafe fn rubun_install_fast_journey() {
    static mut IDS_INITED: bool = false;
    if std::env::var_os("RUBUN_DISABLE_FAST_JOURNEY").is_some() {
        return;
    }
    if !IDS_INITED {
        IDS_INITED = true;
        id_orig_journey_recognize = rb_intern(c"_rubun_orig_journey_recognize".as_ptr());
        id_ivar_routes = rb_intern(c"@routes".as_ptr());
        id_ivar_path = rb_intern(c"@path".as_ptr());
        id_ivar_defaults = rb_intern(c"@defaults".as_ptr());
        id_ivar_precedence = rb_intern(c"@precedence".as_ptr());
        id_ivar_constraints = rb_intern(c"@constraints".as_ptr());
        id_ivar_anchored = rb_intern(c"@anchored".as_ptr());
        id_ivar_requirements = rb_intern(c"@requirements".as_ptr());
        id_ivar_spec = rb_intern(c"@spec".as_ptr());
        id_routes_m = rb_intern(c"routes".as_ptr());
        id_custom_routes_m = rb_intern(c"custom_routes".as_ptr());
        id_verb_m = rb_intern(c"verb".as_ptr());
        id_path_parameters_m = rb_intern(c"path_parameters".as_ptr());
        id_path_parameters_eq = rb_intern(c"path_parameters=".as_ptr());
        id_path_info_m = rb_intern(c"path_info".as_ptr());
        id_request_method_m = rb_intern(c"request_method".as_ptr());
        id_requires_matching_verb_p = rb_intern(c"requires_matching_verb?".as_ptr());
        id_match_m = rb_intern(c"match".as_ptr());
        id_names_m = rb_intern(c"names".as_ptr());
        id_post_match_m = rb_intern(c"post_match".as_ptr());
        id_format_sym = id2sym(rb_intern(c"format".as_ptr()));
        rubun_pin_static(ptr::addr_of_mut!(rubun_cJourneyRouter));
        rubun_pin_static(ptr::addr_of_mut!(JOURNEY_GC_REFS));
    }

    let id_ad = rb_intern(c"ActionDispatch".as_ptr());
    if rb_const_defined_at(rb_cObject, id_ad) == 0 || !nil_p(rb_autoload_p(rb_cObject, id_ad)) {
        return;
    }
    let m_ad = rb_const_get_at(rb_cObject, id_ad);
    let id_j = rb_intern(c"Journey".as_ptr());
    if !rb_type_p(m_ad, RUBY_T_MODULE)
        || rb_const_defined_at(m_ad, id_j) == 0
        || !nil_p(rb_autoload_p(m_ad, id_j))
    {
        return;
    }
    let m_j = rb_const_get_at(m_ad, id_j);
    let id_r = rb_intern(c"Router".as_ptr());
    if !rb_type_p(m_j, RUBY_T_MODULE)
        || rb_const_defined_at(m_j, id_r) == 0
        || !nil_p(rb_autoload_p(m_j, id_r))
    {
        return;
    }
    let c_router = rb_const_get_at(m_j, id_r);
    let id_recog = rb_intern(c"recognize".as_ptr());
    if rb_type_p(c_router, RUBY_T_CLASS)
        && !rubun_orig_installed(c_router, id_orig_journey_recognize)
        && rb_method_boundp(c_router, id_recog, 0) != 0
    {
        rubun_cJourneyRouter = c_router;
        rubun_alias_once(c_router, id_orig_journey_recognize, id_recog);
        rb_define_method(
            c_router,
            c"recognize".as_ptr(),
            rubun_journey_recognize_entry as *const c_void,
            1,
        );
    }
}
