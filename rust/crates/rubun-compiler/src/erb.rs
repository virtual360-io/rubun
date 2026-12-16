use crate::ast_util::{
    bytes_string, cid_str, cid_string, extract_block_own_locals, extract_lambda_own_locals,
    fixed_block_args, fnv1a_hex, is_supported_node,
};
use crate::sema::is_inline_block_method;
use rayon::prelude::*;
use ruby_prism::{
    BlockNode, CallNode, KeywordHashNode, Node, Options, ParseOptions, ParseResult, Version, Visit,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub fn is_streamable_element(name: &str) -> bool {
    matches!(
        name,
        "a" | "abbr" | "address" | "article" | "aside" | "audio" | "b" | "bdi" | "bdo"
            | "blockquote" | "body" | "button" | "canvas" | "caption" | "cite" | "code"
            | "colgroup" | "data" | "datalist" | "dd" | "del" | "details" | "dfn" | "dialog"
            | "div" | "dl" | "dt" | "em" | "fieldset" | "figcaption" | "figure" | "footer"
            | "form" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "head" | "header" | "hgroup"
            | "html" | "i" | "iframe" | "ins" | "kbd" | "label" | "legend" | "li" | "main"
            | "map" | "mark" | "menu" | "meter" | "nav" | "noscript" | "object" | "ol"
            | "optgroup" | "option" | "output" | "p" | "picture" | "pre" | "progress" | "q"
            | "rp" | "rt" | "ruby" | "s" | "samp" | "script" | "search" | "section" | "select"
            | "slot" | "small" | "span" | "strong" | "style" | "sub" | "summary" | "sup"
            | "table" | "tbody" | "td" | "template" | "tfoot" | "th" | "thead" | "time" | "title"
            | "tr" | "u" | "ul" | "var" | "video"
    )
}

pub fn is_void_element(name: &str) -> bool {
    matches!(
        name,
        "area" | "base" | "br" | "col" | "embed" | "hr" | "img" | "input" | "keygen" | "link"
            | "meta" | "source" | "track" | "wbr"
    )
}

pub fn is_boolean_attr(name: &str) -> bool {
    matches!(
        name,
        "allowfullscreen" | "allowpaymentrequest" | "async" | "autofocus" | "autoplay" | "checked"
            | "compact" | "controls" | "declare" | "default" | "defaultchecked" | "defaultmuted"
            | "defaultselected" | "defer" | "disabled" | "enabled" | "formnovalidate" | "hidden"
            | "indeterminate" | "inert" | "ismap" | "itemscope" | "loop" | "multiple" | "muted"
            | "nohref" | "nomodule" | "noresize" | "noshade" | "novalidate" | "nowrap" | "open"
            | "pauseonexit" | "playsinline" | "readonly" | "required" | "reversed" | "scoped"
            | "seamless" | "selected" | "sortable" | "truespeed" | "typemustmatch" | "visible"
    )
}

pub struct ErbSource {
    pub rel_path: String,
    pub abs_path: String,
    pub mtime: i64,
    pub strict_raw: Option<String>,
    pub strict_parse_src: Option<Vec<u8>>,
    pub wrapped_src: Vec<u8>,
    pub options: ParseOptions,
}

unsafe impl Send for ErbSource {}
unsafe impl Sync for ErbSource {}

pub struct ErbTemplateUnit<'a> {
    pub id: usize,
    pub c_name: String,
    pub rel_path: &'a str,
    pub abs_path: &'a str,
    pub mtime: i64,
    pub result: ParseResult<'a>,
    pub strict_result: Option<ParseResult<'a>>,
    pub line_offsets: Vec<u32>,
    pub has_strict_locals: bool,
    pub strict_req_keys: Vec<String>,
    pub strict_opt_keys: Vec<String>,
    pub strict_nokey: bool,
    pub strict_keys_csv: Option<String>,
    pub all_locals: Vec<String>,
    pub assigned_locals: Vec<String>,
    pub bare_call_names: Vec<String>,
    pub captured_locals: HashSet<String>,
    pub uses_tag_fusion: bool,
    pub uses_yield: bool,
    pub direct_layout_yield: bool,
    pub uses_local_assigns: bool,
    pub static_bytes: usize,
}

unsafe impl<'a> Send for ErbTemplateUnit<'a> {}

pub struct FusedTag<'pr> {
    pub elem: String,
    pub is_void: bool,
    pub content_node: Option<Node<'pr>>,
    pub kw_node: Option<KeywordHashNode<'pr>>,
    pub block_node: Option<BlockNode<'pr>>,
    pub escape: bool,
}

pub fn discover_and_tokenize(app_dir: &str) -> Vec<ErbSource> {
    discover_and_tokenize_ex(app_dir, &[], false)
}

pub fn discover_and_tokenize_ex(
    app_dir: &str,
    extra_erb_dirs: &[String],
    all_engine_views: bool,
) -> Vec<ErbSource> {
    let app_canon = fs::canonicalize(app_dir)
        .unwrap_or_else(|_| PathBuf::from(app_dir))
        .to_string_lossy()
        .into_owned();
    let app_root = Path::new(&app_canon);

    let mut scan_dirs: Vec<PathBuf> = Vec::new();
    let default_views = app_root.join("app/views");
    if default_views.is_dir() {
        scan_dirs.push(default_views);
    }
    if all_engine_views {
        let app_components = app_root.join("app/components");
        if app_components.is_dir() {
            scan_dirs.push(app_components);
        }
        for parent_name in ["vendor", "engines"] {
            let parent = app_root.join(parent_name);
            if let Ok(rd) = fs::read_dir(&parent) {
                let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                entries.sort();
                for eng in entries {
                    if eng.is_dir() {
                        for sub in ["app/views", "app/components"] {
                            let d = eng.join(sub);
                            if d.is_dir() {
                                scan_dirs.push(d);
                            }
                        }
                    }
                }
            }
        }
    }
    for ed in extra_erb_dirs {
        let p = Path::new(ed);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            app_root.join(p)
        };
        if full.is_dir() {
            scan_dirs.push(full);
        }
    }

    if scan_dirs.is_empty() {
        return Vec::new();
    }

    let mut erb_paths: Vec<PathBuf> = Vec::new();
    for d in &scan_dirs {
        collect_erb_files(d, &mut erb_paths);
    }
    erb_paths.sort();
    erb_paths.dedup();

    let prefix = format!("{}/", app_canon.trim_end_matches('/'));

    erb_paths
        .par_iter()
        .filter_map(|p| {
            let abs = p.to_string_lossy().into_owned();
            let raw_bytes = fs::read(p).ok()?;
            let raw_str = std::str::from_utf8(&raw_bytes).ok()?;
            let mut raw = strip_encoding_comment(raw_str);
            let strict_raw = extract_strict_locals(&mut raw);
            let ruby_src = erubi_tokenize(&raw);
            let mtime = fs::metadata(p)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let rel = abs.strip_prefix(&prefix).unwrap_or(&abs).to_string();

            let (sig, strict_parse_src) = match &strict_raw {
                Some(sr) => {
                    if sr.contains('&') {
                        return None;
                    }
                    (
                        format!("local_assigns, output_buffer, {}", sr),
                        Some(format!("def __sl__({})\nend\n", sr).into_bytes()),
                    )
                }
                None => ("local_assigns, output_buffer".to_string(), None),
            };
            let wrapped = format!(
                "def __rubun_erb__({})\n{}\nend\n",
                sig, ruby_src
            )
            .into_bytes();
            let options = Options::default()
                .filepath(&abs)
                .version(Version::CRuby3_5)
                .build();
            Some(ErbSource {
                rel_path: rel,
                abs_path: abs,
                mtime,
                strict_raw,
                strict_parse_src,
                wrapped_src: wrapped,
                options,
            })
        })
        .collect()
}

pub fn analyze_all<'a>(sources: &'a [ErbSource]) -> Vec<ErbTemplateUnit<'a>> {
    let mut parsed: Vec<ErbTemplateUnit<'a>> = sources
        .par_iter()
        .filter_map(|src| build_template_unit(src))
        .collect();
    // Deterministic ordering by rel_path, then assign stable hash-based c_names
    parsed.sort_by(|a, b| a.rel_path.cmp(b.rel_path));
    for (idx, u) in parsed.iter_mut().enumerate() {
        u.id = idx;
        u.c_name = format!("rubun_erb_{}", fnv1a_hex(&[b"erb", u.rel_path.as_bytes()]));
    }
    parsed
}

fn collect_erb_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            collect_erb_files(&p, out);
        } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if name.ends_with(".html.erb")
                || name.ends_with(".turbo_stream.erb")
                || (name.ends_with(".erb") && name.contains(".html+"))
            {
                out.push(p);
            }
        }
    }
}

fn strip_encoding_comment(input: &str) -> String {
    // Matches /\A(?:<%#\s*)?(?:#\s*)?(?:-\*-\s*)?(?:en)?coding\s*[:=]\s*[\w.-]+.*?(?:%>|\r?\n)/i
    let bytes = input.as_bytes();
    let mut i = 0;
    let is_erb_comment = input.starts_with("<%#");
    if is_erb_comment {
        i += 3;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
    }
    if i < bytes.len() && bytes[i] == b'#' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
    }
    if input[i..].starts_with("-*-") {
        i += 3;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
    }
    let rem = &bytes[i..];
    let kw_len = if rem.len() >= 8 && rem[..8].eq_ignore_ascii_case(b"encoding") {
        8
    } else if rem.len() >= 6 && rem[..6].eq_ignore_ascii_case(b"coding") {
        6
    } else {
        return input.to_string();
    };
    i += kw_len;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || (bytes[i] != b':' && bytes[i] != b'=') {
        return input.to_string();
    }
    i += 1;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let enc_start = i;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'-'))
    {
        i += 1;
    }
    if i == enc_start {
        return input.to_string();
    }
    // Find first `%>` or `\r?\n`
    while i < bytes.len() {
        if bytes[i..].starts_with(b"%>") {
            return input[i + 2..].to_string();
        }
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            return input[i + 2..].to_string();
        }
        if bytes[i] == b'\n' {
            return input[i + 1..].to_string();
        }
        i += 1;
    }
    input.to_string()
}

fn extract_strict_locals(raw: &mut String) -> Option<String> {
    // Matches ActionView::Template::STRICT_LOCALS_REGEX = /\#\s+locals:\s+\((.*?)\)(?=\s*-?%>|\s*$)/m
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i] == b'#' {
            let start = i;
            let mut j = i + 1;
            let ws1 = j;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j > ws1 && raw[j..].starts_with("locals:") {
                j += 7;
                let ws2 = j;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j > ws2 && j < len && bytes[j] == b'(' {
                    let inner_start = j + 1;
                    // Find minimal `)` followed by `\s*-?%>` or `[ \t]*(\r?\n|$)`
                    let mut k = inner_start;
                    while k < len {
                        if bytes[k] == b')' {
                            let after = &raw[k + 1..];
                            let after_ws = after.trim_start_matches(|c: char| c.is_ascii_whitespace());
                            let ok_erb = after_ws.starts_with("%>") || after_ws.starts_with("-%>");
                            let after_hws = after.trim_start_matches(|c: char| c == ' ' || c == '\t');
                            let ok_eol = after_hws.is_empty()
                                || after_hws.starts_with('\n')
                                || after_hws.starts_with("\r\n");
                            if ok_erb || ok_eol {
                                let inner = raw[inner_start..k].trim_end().to_string();
                                raw.replace_range(start..=k, "");
                                if inner.trim().is_empty() {
                                    return Some("**nil".to_string());
                                }
                                return Some(inner);
                            }
                        }
                        k += 1;
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// 100% Rails 8.1 ActionView::Template::Handlers::ERB::Erubi-compatible tokenizer in pure Rust!
pub fn erubi_tokenize(input: &str) -> String {
    let mut src = String::with_capacity(input.len() * 2 + 64);
    let mut newline_pending: usize = 0;

    let flush_nl = |src: &mut String, nl: &mut usize| {
        if *nl > 0 {
            src.push_str(" @output_buffer.safe_append='");
            for _ in 0..*nl {
                src.push('\n');
            }
            src.push_str("';");
            *nl = 0;
        }
    };

    let add_text = |src: &mut String, nl: &mut usize, text: &str| {
        if text.is_empty() {
            return;
        }
        if text == "\n" {
            *nl += 1;
            return;
        }
        src.push_str(" @output_buffer.safe_append='");
        for _ in 0..*nl {
            src.push('\n');
        }
        *nl = 0;
        for ch in text.chars() {
            if ch == '\'' || ch == '\\' {
                src.push('\\');
            }
            src.push(ch);
        }
        src.push_str("';");
    };

    let add_code = |src: &mut String, nl: &mut usize, code: &str| {
        flush_nl(src, nl);
        src.push_str(code);
        if !code.ends_with('\n') {
            src.push(';');
        }
    };

    let add_expression = |src: &mut String, nl: &mut usize, indicator: &str, code: &str| {
        flush_nl(src, nl);
        src.push_str(" @output_buffer");
        if indicator == "==" {
            src.push_str(".safe_expr_append=");
        } else {
            src.push_str(".append=");
        }
        if is_block_expr(code) {
            src.push(' ');
            src.push_str(code);
        } else {
            src.push('(');
            src.push_str(code);
            src.push(')');
        }
        src.push(';');
    };

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos: usize = 0;
    let mut is_bol = true;

    while pos < len {
        let Some(rel_open) = input[pos..].find("<%") else {
            break;
        };
        let open_pos = pos + rel_open;
        let mut idx = open_pos + 2;

        // Match indicator: (={1,2}|-|#|%)?
        let indicator = if idx + 1 < len && bytes[idx] == b'=' && bytes[idx + 1] == b'=' {
            idx += 2;
            "=="
        } else if idx < len && matches!(bytes[idx], b'=' | b'-' | b'#' | b'%') {
            let s = &input[idx..idx + 1];
            idx += 1;
            s
        } else {
            ""
        };

        // Find minimal `%>`
        let Some(rel_close) = input[idx..].find("%>") else {
            break;
        };
        let close_pos = idx + rel_close;
        let (code, tailch) = if close_pos > idx
            && matches!(bytes[close_pos - 1], b'-' | b'=')
        {
            (&input[idx..close_pos - 1], &input[close_pos - 1..close_pos])
        } else {
            (&input[idx..close_pos], "")
        };

        let after_close = close_pos + 2;
        // Optional rspace: ([ \t]*\r?\n)?
        let mut rs_end = after_close;
        while rs_end < len && matches!(bytes[rs_end], b' ' | b'\t') {
            rs_end += 1;
        }
        let rspace = if rs_end < len && bytes[rs_end] == b'\r' && rs_end + 1 < len && bytes[rs_end + 1] == b'\n' {
            rs_end += 2;
            Some(&input[after_close..rs_end])
        } else if rs_end < len && bytes[rs_end] == b'\n' {
            rs_end += 1;
            Some(&input[after_close..rs_end])
        } else {
            rs_end = after_close;
            None
        };

        let mut text = &input[pos..open_pos];
        pos = rs_end;

        let ch = indicator.as_bytes().first().copied();
        let mut lspace: Option<&str> = None;

        if ch != Some(b'=') {
            if text.is_empty() {
                if is_bol {
                    lspace = Some("");
                }
            } else if text.ends_with('\n') {
                lspace = Some("");
            } else if let Some(ridx) = text.rfind('\n') {
                let tail = &text[ridx + 1..];
                if tail.bytes().all(|b| b == b' ' || b == b'\t') {
                    lspace = Some(tail);
                    text = &text[..ridx + 1];
                }
            } else if is_bol && text.bytes().all(|b| b == b' ' || b == b'\t') {
                lspace = Some(text);
                text = "";
            }
        }

        is_bol = rspace.is_some();
        add_text(&mut src, &mut newline_pending, text);

        match ch {
            Some(b'=') => {
                let rs = if !tailch.is_empty() { None } else { rspace };
                add_expression(&mut src, &mut newline_pending, indicator, code);
                if let Some(r) = rs {
                    add_text(&mut src, &mut newline_pending, r);
                }
            }
            None | Some(b'-') => {
                if let (Some(ls), Some(rs)) = (lspace, rspace) {
                    let combined = format!("{}{}{}", ls, code, rs);
                    add_code(&mut src, &mut newline_pending, &combined);
                } else {
                    if let Some(ls) = lspace {
                        add_text(&mut src, &mut newline_pending, ls);
                    }
                    add_code(&mut src, &mut newline_pending, code);
                    if let Some(rs) = rspace {
                        add_text(&mut src, &mut newline_pending, rs);
                    }
                }
            }
            Some(b'#') => {
                let n = code.bytes().filter(|&b| b == b'\n').count()
                    + if rspace.is_some() { 1 } else { 0 };
                let nls = "\n".repeat(n);
                if lspace.is_some() && rspace.is_some() {
                    add_code(&mut src, &mut newline_pending, &nls);
                } else {
                    if let Some(ls) = lspace {
                        add_text(&mut src, &mut newline_pending, ls);
                    }
                    add_code(&mut src, &mut newline_pending, &nls);
                    if let Some(rs) = rspace {
                        add_text(&mut src, &mut newline_pending, rs);
                    }
                }
            }
            Some(b'%') => {
                let lit = format!(
                    "{}<%{}{}%>{}",
                    lspace.unwrap_or(""),
                    code,
                    tailch,
                    rspace.unwrap_or("")
                );
                add_text(&mut src, &mut newline_pending, &lit);
            }
            _ => {}
        }
    }

    if pos < len {
        add_text(&mut src, &mut newline_pending, &input[pos..]);
    }
    if !src.ends_with('\n') {
        src.push('\n');
    }
    flush_nl(&mut src, &mut newline_pending);
    src.push_str("@output_buffer");
    src
}

fn is_block_expr(code: &str) -> bool {
    // Matches ActionView BLOCK_EXPR = /((\s|\))do|\{)(\s*\|[^|]*\|)?\s*\Z/
    let mut s = code.trim_end();
    if let Some(stripped) = s.strip_suffix('|') {
        if let Some(open) = stripped.rfind('|') {
            s = stripped[..open].trim_end();
        }
    }
    if s.ends_with('{') {
        return true;
    }
    if let Some(before_do) = s.strip_suffix("do") {
        if let Some(last_b) = before_do.bytes().last() {
            return last_b.is_ascii_whitespace() || last_b == b')';
        }
    }
    false
}

fn build_template_unit<'a>(src: &'a ErbSource) -> Option<ErbTemplateUnit<'a>> {
    let has_strict = src.strict_raw.is_some();
    let mut strict_req_keys: Vec<String> = Vec::new();
    let mut strict_opt_keys: Vec<String> = Vec::new();
    let mut strict_nokey = false;
    let mut strict_keys_csv: Option<String> = None;
    let mut strict_result: Option<ParseResult<'a>> = None;

    if let Some(ref sl_bytes) = src.strict_parse_src {
        let sl_parse = ruby_prism::parse(sl_bytes);
        if sl_parse.errors().next().is_some() {
            return None;
        }
        {
            let prog = sl_parse.node().as_program_node()?;
            let first = prog.statements().body().first()?;
            let sl_def = first.as_def_node()?;
            let params = sl_def.parameters()?;
            if !params.requireds().is_empty()
                || !params.optionals().is_empty()
                || params.rest().is_some()
                || !params.posts().is_empty()
                || params.block().is_some()
            {
                return None;
            }
            if let Some(kwr) = params.keyword_rest() {
                if kwr.as_no_keywords_parameter_node().is_some() {
                    strict_nokey = true;
                } else {
                    return None;
                }
            }
            for kw in params.keywords().iter() {
                if let Some(rk) = kw.as_required_keyword_parameter_node() {
                    strict_req_keys.push(cid_string(rk.name()));
                } else if let Some(ok) = kw.as_optional_keyword_parameter_node() {
                    if !supported_subtree(&ok.value()) {
                        return None;
                    }
                    strict_opt_keys.push(cid_string(ok.name()));
                } else {
                    return None;
                }
            }
            let mut all_sk: Vec<String> = strict_req_keys
                .iter()
                .chain(strict_opt_keys.iter())
                .cloned()
                .collect();
            all_sk.sort();
            strict_keys_csv = Some(all_sk.join(","));
        }
        strict_result = Some(sl_parse);
    }

    let parsed = ruby_prism::parse_with_options(&src.wrapped_src, &src.options);
    if parsed.errors().next().is_some() {
        return None;
    }
    let line_offsets = parsed.line_offsets().to_vec();

    let (
        all_locals,
        assigned_locals,
        bare_call_names,
        captured_locals,
        uses_tag_fusion,
        uses_yield,
        direct_layout_yield,
        uses_local_assigns,
        static_bytes,
    ) = {
        let prog = parsed.node().as_program_node()?;
        let first = prog.statements().body().first()?;
        let def_node = first.as_def_node()?;
        let body = def_node.body()?;
        if !supported_subtree(&body) || uses_unsupported_erb_feature(&body) {
            return None;
        }

        let mut all_locals: Vec<String> = def_node.locals().iter().map(cid_string).collect();
        let mut fused_locals: Vec<String> = Vec::new();
        collect_fused_block_locals(&body, &mut fused_locals, false);
        for lv in fused_locals {
            if !all_locals.contains(&lv) {
                all_locals.push(lv);
            }
        }

        let mut promoted_locals: HashSet<String> = HashSet::new();
        let outer_base_set: HashSet<String> = all_locals.iter().cloned().collect();
        if !analyze_nested_block_promotions(
            &body,
            &outer_base_set,
            &mut promoted_locals,
            &HashSet::new(),
            false,
        ) {
            return None;
        }
        let mut promoted_sorted: Vec<String> = promoted_locals.iter().cloned().collect();
        promoted_sorted.sort();
        for lv in &promoted_sorted {
            if !all_locals.contains(lv) {
                all_locals.push(lv.clone());
            }
        }

        let mut param_names: HashSet<String> = HashSet::new();
        param_names.insert("local_assigns".to_string());
        param_names.insert("output_buffer".to_string());
        for k in &strict_req_keys {
            param_names.insert(k.clone());
        }
        for k in &strict_opt_keys {
            param_names.insert(k.clone());
        }
        let assigned_locals: Vec<String> = all_locals
            .iter()
            .filter(|l| !param_names.contains(*l) && !promoted_locals.contains(*l))
            .cloned()
            .collect();

        let mut bare_set: HashSet<String> = HashSet::new();
        if !has_strict {
            // Prism already converts every lexically in-scope local read to LocalVariableReadNode.
            // Any remaining bare CallNode (even if a later assignment creates a local of the same
            // name, e.g. `foo(x); a, x = x.partition ...`) must check `local_assigns[:x]` first,
            // matching ActionView's pre-binding of all `local_assigns` keys at line 0.
            collect_bare_call_names(&body, &param_names, &mut bare_set);
        }
        let mut bare_call_names: Vec<String> = bare_set.iter().cloned().collect();
        bare_call_names.sort();

        let uses_tag_fusion = has_fusable_tag(&body, false);

        let mut captured_locals = promoted_locals;
        let mut outer_set: HashSet<String> = all_locals.iter().cloned().collect();
        for nm in &bare_call_names {
            outer_set.insert(nm.clone());
        }
        collect_erb_captures(&body, &outer_set, &mut captured_locals, false);

        let static_bytes = count_static_bytes(&body);
        let (uses_yield, direct_layout_yield) = analyze_yield(&body);
        let uses_local_assigns = uses_local_assigns_var(&body);

        (
            all_locals,
            assigned_locals,
            bare_call_names,
            captured_locals,
            uses_tag_fusion,
            uses_yield,
            direct_layout_yield,
            uses_local_assigns,
            static_bytes,
        )
    };

    Some(ErbTemplateUnit {
        id: 0,
        c_name: String::new(),
        rel_path: &src.rel_path,
        abs_path: &src.abs_path,
        mtime: src.mtime,
        result: parsed,
        strict_result,
        line_offsets,
        has_strict_locals: has_strict,
        strict_req_keys,
        strict_opt_keys,
        strict_nokey,
        strict_keys_csv,
        all_locals,
        assigned_locals,
        bare_call_names,
        captured_locals,
        uses_tag_fusion,
        uses_yield,
        direct_layout_yield,
        uses_local_assigns,
        static_bytes,
    })
}

/// Matches top-level non-escaping `local_assigns` reads that can read directly from
/// `_sl_ptr: *const RubunErbStackLocals` without allocating a Ruby `Hash`:
/// - `local_assigns[:sym]`
/// - `local_assigns.key?(:sym)` / `.has_key?` / `.include?` / `.member?`
/// - `local_assigns.fetch(:sym, default_expr)`
pub fn is_non_escaping_local_assigns_call(call: &ruby_prism::CallNode<'_>) -> bool {
    if call.is_safe_navigation() || call.block().is_some() {
        return false;
    }
    let Some(recv) = call.receiver() else { return false };
    let Some(lv) = recv.as_local_variable_read_node() else { return false };
    if lv.name().as_slice() != b"local_assigns" {
        return false;
    }
    let Some(arg_list) = call.arguments() else { return false };
    let args: Vec<Node<'_>> = arg_list.arguments().iter().collect();
    if args.iter().any(|a| a.as_splat_node().is_some() || a.as_keyword_hash_node().is_some()) {
        return false;
    }
    let nm = cid_str(&call.name());
    match nm {
        "[]" | "key?" | "has_key?" | "include?" | "member?" => {
            args.len() == 1 && args[0].as_symbol_node().is_some()
        }
        "fetch" => args.len() == 2 && args[0].as_symbol_node().is_some(),
        _ => false,
    }
}

fn uses_local_assigns_var(node: &Node<'_>) -> bool {
    struct V {
        found: bool,
        block_depth: usize,
    }
    impl<'pr> Visit<'pr> for V {
        fn visit_block_node(&mut self, n: &ruby_prism::BlockNode<'pr>) {
            self.block_depth += 1;
            ruby_prism::visit_block_node(self, n);
            self.block_depth -= 1;
        }
        fn visit_lambda_node(&mut self, n: &ruby_prism::LambdaNode<'pr>) {
            self.block_depth += 1;
            ruby_prism::visit_lambda_node(self, n);
            self.block_depth -= 1;
        }
        fn visit_def_node(&mut self, n: &ruby_prism::DefNode<'pr>) {
            self.block_depth += 1;
            ruby_prism::visit_def_node(self, n);
            self.block_depth -= 1;
        }
        fn visit_call_node(&mut self, n: &ruby_prism::CallNode<'pr>) {
            if self.block_depth == 0 && is_non_escaping_local_assigns_call(n) {
                // Skip visiting receiver (`local_assigns`), but still inspect arguments
                // (e.g. `local_assigns.fetch(:k, local_assigns)`).
                if let Some(args) = n.arguments() {
                    self.visit(&args.as_node());
                }
                return;
            }
            ruby_prism::visit_call_node(self, n);
        }
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
            if n.name().as_slice() == b"local_assigns" {
                self.found = true;
            }
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
            if n.name().as_slice() == b"local_assigns" {
                self.found = true;
            }
            ruby_prism::visit_local_variable_write_node(self, n);
        }
        fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
            if n.name().as_slice() == b"local_assigns" {
                self.found = true;
            }
        }
        fn visit_local_variable_operator_write_node(
            &mut self,
            n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>,
        ) {
            if n.name().as_slice() == b"local_assigns" {
                self.found = true;
            }
            ruby_prism::visit_local_variable_operator_write_node(self, n);
        }
        fn visit_local_variable_or_write_node(
            &mut self,
            n: &ruby_prism::LocalVariableOrWriteNode<'pr>,
        ) {
            if n.name().as_slice() == b"local_assigns" {
                self.found = true;
            }
            ruby_prism::visit_local_variable_or_write_node(self, n);
        }
        fn visit_local_variable_and_write_node(
            &mut self,
            n: &ruby_prism::LocalVariableAndWriteNode<'pr>,
        ) {
            if n.name().as_slice() == b"local_assigns" {
                self.found = true;
            }
            ruby_prism::visit_local_variable_and_write_node(self, n);
        }
    }
    let mut v = V { found: false, block_depth: 0 };
    v.visit(node);
    v.found
}

pub fn fusable_tag_call<'pr>(node: &Node<'pr>) -> Option<FusedTag<'pr>> {
    let append_call = node.as_call_node()?;
    if cid_str(&append_call.name()) != "append=" {
        return None;
    }
    let recv = append_call.receiver()?;
    let iv = recv.as_instance_variable_read_node()?;
    if cid_str(&iv.name()) != "@output_buffer" {
        return None;
    }
    let args = append_call.arguments()?.arguments();
    if args.len() != 1 {
        return None;
    }
    let arg0 = unwrap_single_paren(args.first()?);
    let tag_call = arg0.as_call_node()?;
    if tag_call.is_safe_navigation() {
        return None;
    }
    let tag_recv = tag_call.receiver()?.as_call_node()?;
    if tag_recv.receiver().is_some()
        || cid_str(&tag_recv.name()) != "tag"
        || tag_recv.arguments().is_some()
        || tag_recv.block().is_some()
    {
        return None;
    }

    let elem = cid_str(&tag_call.name()).to_string();
    let is_void = is_void_element(&elem);
    let is_std = is_streamable_element(&elem);
    if !is_void && !is_std {
        return None;
    }

    let blk = match tag_call.block() {
        Some(b) => {
            if is_void {
                return None;
            }
            let bn = b.as_block_node()?;
            if bn.parameters().is_some() {
                return None;
            }
            // Rails capture uses the block's return value when it did not
            // write into the output buffer. Only stream blocks whose final
            // operation is an ERB output write.
            let body = bn.body()?;
            if contains_nonlocal_jump(&body) { return None; }
            let tail = body.as_statements_node()?.body().iter().last()?.as_call_node()?;
            let output = tail.receiver()?.as_instance_variable_read_node()?;
            if cid_str(&output.name()) != "@output_buffer" ||
                !matches!(cid_str(&tail.name()), "safe_append=" | "append=" | "safe_expr_append=") {
                return None;
            }
            Some(bn)
        }
        None => None,
    };

    let mut kw_node: Option<KeywordHashNode<'pr>> = None;
    let mut pos_args: Vec<Node<'pr>> = Vec::new();
    if let Some(targs) = tag_call.arguments() {
        for a in targs.arguments().iter() {
            if a.as_splat_node().is_some() {
                return None;
            }
            if let Some(kh) = a.as_keyword_hash_node() {
                kw_node = Some(kh);
            } else {
                pos_args.push(a);
            }
        }
    }

    if pos_args.len() > 1 {
        return None;
    }
    if pos_args.len() == 1 && (blk.is_some() || is_void) {
        return None;
    }
    if pos_args.len() == 1
        && (pos_args[0].as_hash_node().is_some() || pos_args[0].as_keyword_hash_node().is_some())
    {
        return None;
    }

    let mut escape = true;
    if let Some(ref kh) = kw_node {
        for el in kh.elements().iter() {
            if el.as_assoc_splat_node().is_some() {
                continue;
            }
            let assoc = el.as_assoc_node()?;
            let kname = static_key_name(&assoc.key())?;
            if kname == "escape" {
                let v = assoc.value();
                if v.as_true_node().is_some() {
                    escape = true;
                } else if v.as_false_node().is_some() {
                    escape = false;
                } else {
                    return None;
                }
            } else if !kname.trim().is_empty() && !valid_ascii_xml_name(&kname) {
                return None;
            }
            if kname == "data" || kname == "aria" {
                let Some(subh) = assoc.value().as_hash_node() else {
                    return None;
                };
                for sub in subh.elements().iter() {
                    let sub_a = sub.as_assoc_node()?;
                    let sk = static_key_name(&sub_a.key())?;
                    if !sk.trim().is_empty() && !valid_ascii_xml_name(&sk.replace('_', "-")) {
                        return None;
                    }
                }
            }
        }
    }

    Some(FusedTag {
        elem,
        is_void,
        content_node: pos_args.into_iter().next(),
        kw_node,
        block_node: blk,
        escape,
    })
}

pub fn unwrap_single_paren<'pr>(mut node: Node<'pr>) -> Node<'pr> {
    while let Some(p) = node.as_parentheses_node() {
        let Some(body) = p.body() else { break };
        let Some(stmts) = body.as_statements_node() else { break };
        if stmts.body().len() != 1 {
            break;
        }
        let Some(first) = stmts.body().first() else { break };
        node = first;
    }
    node
}

pub fn static_key_name(node: &Node<'_>) -> Option<String> {
    if let Some(sym) = node.as_symbol_node() {
        Some(bytes_string(sym.unescaped()))
    } else if let Some(s) = node.as_string_node() {
        Some(bytes_string(s.unescaped()))
    } else {
        None
    }
}

pub fn escape_html_static(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn valid_ascii_xml_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return false;
    }
    let first = b[0];
    if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b':' | b'@')) {
        return false;
    }
    b[1..].iter().all(|&c| {
        c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':' | b'@')
    })
}

pub fn supported_subtree(node: &Node<'_>) -> bool {
    struct V {
        ok: bool,
    }
    impl<'pr> Visit<'pr> for V {
        fn visit_branch_node_enter(&mut self, node: Node<'pr>) {
            if !self.ok {
                return;
            }
            if !is_supported_node(&node)
                || matches!(
                    node,
                    Node::DefNode { .. }
                        | Node::ClassNode { .. }
                        | Node::ModuleNode { .. }
                        | Node::SingletonClassNode { .. }
                )
            {
                self.ok = false;
                return;
            }
            if let Some(ba) = node.as_block_argument_node() {
                if ba.expression().is_none() {
                    self.ok = false;
                }
            }
        }
        fn visit_leaf_node_enter(&mut self, node: Node<'pr>) {
            if !self.ok {
                return;
            }
            if !is_supported_node(&node) {
                self.ok = false;
                return;
            }
            if let Some(ba) = node.as_block_argument_node() {
                if ba.expression().is_none() {
                    self.ok = false;
                }
            }
        }
    }
    let mut v = V { ok: true };
    v.visit(node);
    v.ok
}

fn uses_unsupported_erb_feature(node: &Node<'_>) -> bool {
    struct V {
        bad: bool,
    }
    impl<'pr> Visit<'pr> for V {
        fn visit_branch_node_enter(&mut self, node: Node<'pr>) {
            if self.bad {
                return;
            }
            match node {
                Node::SuperNode { .. }
                | Node::ForwardingSuperNode { .. }
                | Node::ReturnNode { .. }
                | Node::RescueModifierNode { .. }
                | Node::ClassNode { .. }
                | Node::ModuleNode { .. }
                | Node::SingletonClassNode { .. }
                | Node::DefNode { .. } => {
                    self.bad = true;
                }
                // View locals are supplied at render time. CRuby must evaluate defined?
                // in the generated template method with exactly those locals and helpers.
                Node::DefinedNode { .. } => self.bad = true,
                Node::BeginNode { .. } => {
                    if let Some(bn) = node.as_begin_node() {
                        if bn.rescue_clause().is_some() || bn.ensure_clause().is_some() {
                            self.bad = true;
                        }
                    }
                }
                Node::MultiTargetNode { .. } => {
                    let target = node.as_multi_target_node().unwrap();
                    // The native block binder supports a single list of positional targets.
                    if target.rest().is_some() || !target.rights().is_empty() || target.lefts().iter().any(|item|
                        item.as_required_parameter_node().is_none() && item.as_local_variable_target_node().is_none()
                    ) {
                        self.bad = true;
                    }
                }
                Node::BlockParametersNode { .. } => {
                    if let Some(bp) = node.as_block_parameters_node() {
                        if let Some(p) = bp.parameters() {
                            if !p.posts().is_empty()
                                || !p.keywords().is_empty()
                                || p.keyword_rest().is_some()
                                || p.block().is_some()
                                || p.requireds().iter().any(|r| {
                                    r.as_required_parameter_node().is_none()
                                        && r.as_multi_target_node().is_none()
                                })
                            {
                                self.bad = true;
                            }
                        }
                    }
                }
                _ => {
                    if let Some(c) = node.as_call_node() {
                        // Form builders and other helpers can inspect the arity of a
                        // supplied block. rb_block_call exposes a variadic C callback.
                        if let Some(block) = c.block().and_then(|b| b.as_block_node()) {
                            if block.parameters().is_some() && !fixed_block_args(&block, 1)
                                && !is_inline_block_method(cid_str(&c.name())) {
                                self.bad = true;
                                return;
                            }
                        }
                        if c.receiver().is_none()
                            && matches!(
                                cid_str(&c.name()),
                                "eval"
                                    | "binding"
                                    | "local_variables"
                                    | "instance_eval"
                                    | "class_eval"
                                    | "module_eval"
                            )
                        {
                            self.bad = true;
                        }
                    }
                }
            }
        }
        fn visit_leaf_node_enter(&mut self, node: Node<'pr>) {
            if self.bad {
                return;
            }
            if matches!(
                node,
                Node::SuperNode { .. }
                    | Node::ForwardingSuperNode { .. }
                    | Node::ReturnNode { .. }
            ) {
                self.bad = true;
            }
        }
    }
    let mut v = V { bad: false };
    v.visit(node);
    v.bad
}

fn contains_nonlocal_jump(node: &Node<'_>) -> bool {
    struct V {
        found: bool,
    }
    impl<'pr> Visit<'pr> for V {
        fn visit_return_node(&mut self, _node: &ruby_prism::ReturnNode<'pr>) {
            self.found = true;
        }
        fn visit_break_node(&mut self, _node: &ruby_prism::BreakNode<'pr>) {
            self.found = true;
        }
        fn visit_next_node(&mut self, _node: &ruby_prism::NextNode<'pr>) {
            self.found = true;
        }
        fn visit_while_node(&mut self, _node: &ruby_prism::WhileNode<'pr>) {}
        fn visit_until_node(&mut self, _node: &ruby_prism::UntilNode<'pr>) {}
        fn visit_block_node(&mut self, _node: &ruby_prism::BlockNode<'pr>) {}
        fn visit_lambda_node(&mut self, _node: &ruby_prism::LambdaNode<'pr>) {}
    }
    let mut v = V { found: false };
    v.visit(node);
    v.found
}

pub fn can_inline_erb_block(call_node: &CallNode<'_>) -> bool {
    let Some(blk) = call_node.block().and_then(|b| b.as_block_node()) else {
        return false;
    };
    let name = cid_str(&call_node.name());
    if !is_inline_block_method(name) || call_node.is_safe_navigation() {
        return false;
    }
    let mut argc = 0usize;
    if let Some(args) = call_node.arguments() {
        for a in args.arguments().iter() {
            if a.as_splat_node().is_some() || a.as_keyword_hash_node().is_some() {
                return false;
            }
            argc += 1;
        }
    }
    if matches!(name, "upto" | "downto") {
        if argc != 1 {
            return false;
        }
    } else if argc != 0 {
        return false;
    }
    match blk.parameters() {
        None => true,
        Some(bp) => {
            if bp.as_it_parameters_node().is_some() || bp.as_numbered_parameters_node().is_some() {
                return true;
            }
            let Some(bparams) = bp.as_block_parameters_node() else {
                return false;
            };
            let Some(ps) = bparams.parameters() else {
                return true;
            };
            if !ps.optionals().is_empty()
                || ps.rest().is_some()
                || !ps.posts().is_empty()
                || !ps.keywords().is_empty()
                || ps.keyword_rest().is_some()
                || ps.block().is_some()
            {
                return false;
            }
            ps.requireds()
                .iter()
                .all(|r| r.as_required_parameter_node().is_some())
        }
    }
}

fn collect_fused_block_locals(node: &Node<'_>, out_locals: &mut Vec<String>, in_c_block: bool) {
    struct V<'a> {
        out_locals: &'a mut Vec<String>,
        in_c_block: bool,
    }
    impl<'pr, 'a> Visit<'pr> for V<'a> {
        fn visit_call_node(&mut self, node: &CallNode<'pr>) {
            let as_n = node.as_node();
            if !self.in_c_block {
                if let Some(fused) = fusable_tag_call(&as_n) {
                    if let Some(blk) = fused.block_node {
                        for lv in blk.locals().iter() {
                            self.out_locals.push(cid_string(lv));
                        }
                        if let Some(kw) = fused.kw_node {
                            self.visit(&kw.as_node());
                        }
                        if let Some(b) = blk.body() {
                            self.visit(&b);
                        }
                        return;
                    }
                }
            }
            if let Some(blk) = node.block().and_then(|b| b.as_block_node()) {
                if let Some(r) = node.receiver() {
                    self.visit(&r);
                }
                if let Some(a) = node.arguments() {
                    self.visit(&a.as_node());
                }
                if can_inline_erb_block(node) {
                    if let Some(b) = blk.body() {
                        self.visit(&b);
                    }
                }
                return;
            }
            ruby_prism::visit_call_node(self, node);
        }
        fn visit_lambda_node(&mut self, _node: &ruby_prism::LambdaNode<'pr>) {}
    }
    let mut v = V { out_locals, in_c_block };
    v.visit(node);
}

fn analyze_nested_block_promotions(
    node: &Node<'_>,
    outer_base: &HashSet<String>,
    promoted: &mut HashSet<String>,
    enclosing_block_locals: &HashSet<String>,
    in_c_block: bool,
) -> bool {
    struct V<'a> {
        outer_base: &'a HashSet<String>,
        promoted: &'a mut HashSet<String>,
        enclosing: &'a HashSet<String>,
        in_c_block: bool,
        ok: bool,
    }
    impl<'pr, 'a> Visit<'pr> for V<'a> {
        fn visit_call_node(&mut self, node: &CallNode<'pr>) {
            if !self.ok {
                return;
            }
            let as_n = node.as_node();
            if !self.in_c_block {
                if let Some(fused) = fusable_tag_call(&as_n) {
                    if let Some(blk) = fused.block_node {
                        if let Some(kw) = fused.kw_node {
                            if !analyze_nested_block_promotions(
                                &kw.as_node(),
                                self.outer_base,
                                self.promoted,
                                self.enclosing,
                                false,
                            ) {
                                self.ok = false;
                                return;
                            }
                        }
                        if let Some(b) = blk.body() {
                            if !analyze_nested_block_promotions(
                                &b,
                                self.outer_base,
                                self.promoted,
                                self.enclosing,
                                false,
                            ) {
                                self.ok = false;
                            }
                        }
                        return;
                    }
                }
            }
            if let Some(blk) = node.block().and_then(|b| b.as_block_node()) {
                if let Some(r) = node.receiver() {
                    if !analyze_nested_block_promotions(
                        &r,
                        self.outer_base,
                        self.promoted,
                        self.enclosing,
                        self.in_c_block,
                    ) {
                        self.ok = false;
                        return;
                    }
                }
                if let Some(a) = node.arguments() {
                    if !analyze_nested_block_promotions(
                        &a.as_node(),
                        self.outer_base,
                        self.promoted,
                        self.enclosing,
                        self.in_c_block,
                    ) {
                        self.ok = false;
                        return;
                    }
                }
                let b_own = extract_block_own_locals(&blk, self.outer_base);
                let is_escaping =
                    node.receiver().is_none() && matches!(cid_str(&node.name()), "lambda" | "proc");
                let mut next_enc = self.enclosing.clone();
                next_enc.extend(b_own.iter().cloned());
                if is_escaping {
                    if let Some(b) = blk.body() {
                        if references_any_local(&b, self.enclosing, &b_own) {
                            self.ok = false;
                            return;
                        }
                        if !analyze_nested_block_promotions(
                            &b,
                            self.outer_base,
                            self.promoted,
                            &next_enc,
                            true,
                        ) {
                            self.ok = false;
                        }
                    }
                    return;
                }
                if let Some(b) = blk.body() {
                    let mut refs = HashSet::new();
                    collect_referenced_locals(&b, self.enclosing, &b_own, &mut refs);
                    for lv in refs {
                        if self.outer_base.contains(&lv) {
                            self.ok = false;
                            return;
                        }
                        self.promoted.insert(lv);
                    }
                    if !analyze_nested_block_promotions(
                        &b,
                        self.outer_base,
                        self.promoted,
                        &next_enc,
                        true,
                    ) {
                        self.ok = false;
                    }
                }
                return;
            }
            ruby_prism::visit_call_node(self, node);
        }
        fn visit_lambda_node(&mut self, node: &ruby_prism::LambdaNode<'pr>) {
            if !self.ok {
                return;
            }
            let b_own = extract_lambda_own_locals(node, self.outer_base);
            if let Some(b) = node.body() {
                if references_any_local(&b, self.enclosing, &b_own) {
                    self.ok = false;
                    return;
                }
                let mut next_enc = self.enclosing.clone();
                next_enc.extend(b_own.iter().cloned());
                if !analyze_nested_block_promotions(
                    &b,
                    self.outer_base,
                    self.promoted,
                    &next_enc,
                    true,
                ) {
                    self.ok = false;
                }
            }
        }
    }
    let mut v = V {
        outer_base,
        promoted,
        enclosing: enclosing_block_locals,
        in_c_block,
        ok: true,
    };
    v.visit(node);
    v.ok
}

fn collect_referenced_locals(
    node: &Node<'_>,
    targets: &HashSet<String>,
    shadowed: &HashSet<String>,
    out: &mut HashSet<String>,
) {
    if targets.is_empty() {
        return;
    }
    struct V<'a> {
        targets: &'a HashSet<String>,
        shadowed: &'a HashSet<String>,
        out: &'a mut HashSet<String>,
    }
    impl<'pr, 'a> Visit<'pr> for V<'a> {
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.targets.contains(nm) && !self.shadowed.contains(nm) {
                self.out.insert(nm.to_string());
            }
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.targets.contains(nm) && !self.shadowed.contains(nm) {
                self.out.insert(nm.to_string());
            }
            ruby_prism::visit_local_variable_write_node(self, n);
        }
        fn visit_local_variable_or_write_node(&mut self, n: &ruby_prism::LocalVariableOrWriteNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.targets.contains(nm) && !self.shadowed.contains(nm) {
                self.out.insert(nm.to_string());
            }
            ruby_prism::visit_local_variable_or_write_node(self, n);
        }
        fn visit_local_variable_and_write_node(&mut self, n: &ruby_prism::LocalVariableAndWriteNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.targets.contains(nm) && !self.shadowed.contains(nm) {
                self.out.insert(nm.to_string());
            }
            ruby_prism::visit_local_variable_and_write_node(self, n);
        }
        fn visit_local_variable_operator_write_node(
            &mut self,
            n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>,
        ) {
            let nm = cid_str(&n.name());
            if self.targets.contains(nm) && !self.shadowed.contains(nm) {
                self.out.insert(nm.to_string());
            }
            ruby_prism::visit_local_variable_operator_write_node(self, n);
        }
        fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.targets.contains(nm) && !self.shadowed.contains(nm) {
                self.out.insert(nm.to_string());
            }
        }
        fn visit_block_node(&mut self, n: &BlockNode<'pr>) {
            let mut inner_s = self.shadowed.clone();
            inner_s.extend(extract_block_own_locals(n, &HashSet::new()));
            if let Some(b) = n.body() {
                collect_referenced_locals(&b, self.targets, &inner_s, self.out);
            }
        }
        fn visit_lambda_node(&mut self, n: &ruby_prism::LambdaNode<'pr>) {
            let mut inner_s = self.shadowed.clone();
            inner_s.extend(extract_lambda_own_locals(n, &HashSet::new()));
            if let Some(b) = n.body() {
                collect_referenced_locals(&b, self.targets, &inner_s, self.out);
            }
        }
    }
    let mut v = V { targets, shadowed, out };
    v.visit(node);
}

fn references_any_local(
    node: &Node<'_>,
    targets: &HashSet<String>,
    shadowed: &HashSet<String>,
) -> bool {
    let mut out = HashSet::new();
    collect_referenced_locals(node, targets, shadowed, &mut out);
    !out.is_empty()
}

fn collect_bare_call_names(
    node: &Node<'_>,
    local_set: &HashSet<String>,
    out: &mut HashSet<String>,
) {
    struct V<'a> {
        local_set: &'a HashSet<String>,
        out: &'a mut HashSet<String>,
    }
    impl<'pr, 'a> Visit<'pr> for V<'a> {
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            if n.receiver().is_none()
                && n.arguments().is_none()
                && n.block().is_none()
                && !n.is_safe_navigation()
            {
                let nm = cid_str(&n.name());
                if !self.local_set.contains(nm)
                    && !matches!(nm, "local_assigns" | "output_buffer" | "block_given?" | "iterator?")
                {
                    self.out.insert(nm.to_string());
                }
            }
            ruby_prism::visit_call_node(self, n);
        }
        fn visit_block_node(&mut self, n: &BlockNode<'pr>) {
            if let Some(b) = n.body() {
                collect_bare_call_names(&b, self.local_set, self.out);
            }
        }
        fn visit_lambda_node(&mut self, n: &ruby_prism::LambdaNode<'pr>) {
            if let Some(b) = n.body() {
                collect_bare_call_names(&b, self.local_set, self.out);
            }
        }
    }
    let mut v = V { local_set, out };
    v.visit(node);
}

fn has_fusable_tag(node: &Node<'_>, in_c_block: bool) -> bool {
    struct V {
        in_c_block: bool,
        found: bool,
    }
    impl<'pr> Visit<'pr> for V {
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            if self.found {
                return;
            }
            if !self.in_c_block && fusable_tag_call(&n.as_node()).is_some() {
                self.found = true;
                return;
            }
            if let Some(blk) = n.block().and_then(|b| b.as_block_node()) {
                if let Some(r) = n.receiver() {
                    self.visit(&r);
                }
                if can_inline_erb_block(n) {
                    if let Some(b) = blk.body() {
                        self.visit(&b);
                    }
                } else if let Some(a) = n.arguments() {
                    self.visit(&a.as_node());
                }
                return;
            }
            ruby_prism::visit_call_node(self, n);
        }
        fn visit_lambda_node(&mut self, _n: &ruby_prism::LambdaNode<'pr>) {}
    }
    let mut v = V { in_c_block, found: false };
    v.visit(node);
    v.found
}

fn collect_erb_captures(
    node: &Node<'_>,
    outer_set: &HashSet<String>,
    captured: &mut HashSet<String>,
    in_c_block: bool,
) {
    struct V<'a> {
        outer_set: &'a HashSet<String>,
        captured: &'a mut HashSet<String>,
        in_c_block: bool,
    }
    impl<'pr, 'a> Visit<'pr> for V<'a> {
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            if !self.in_c_block {
                if let Some(fused) = fusable_tag_call(&n.as_node()) {
                    if let Some(blk) = fused.block_node {
                        if let Some(kw) = fused.kw_node {
                            self.visit(&kw.as_node());
                        }
                        if let Some(b) = blk.body() {
                            self.visit(&b);
                        }
                        return;
                    }
                }
            }
            if let Some(blk) = n.block().and_then(|b| b.as_block_node()) {
                if let Some(r) = n.receiver() {
                    self.visit(&r);
                }
                if let Some(a) = n.arguments() {
                    self.visit(&a.as_node());
                }
                mark_referenced_outer(&blk.as_node(), self.outer_set, self.captured, &HashSet::new());
                return;
            }
            ruby_prism::visit_call_node(self, n);
        }
        fn visit_lambda_node(&mut self, n: &ruby_prism::LambdaNode<'pr>) {
            mark_referenced_outer(&n.as_node(), self.outer_set, self.captured, &HashSet::new());
        }
    }
    let mut v = V { outer_set, captured, in_c_block };
    v.visit(node);
}

fn mark_referenced_outer(
    node: &Node<'_>,
    outer_set: &HashSet<String>,
    captured: &mut HashSet<String>,
    shadowed: &HashSet<String>,
) {
    struct V<'a> {
        outer_set: &'a HashSet<String>,
        captured: &'a mut HashSet<String>,
        shadowed: &'a HashSet<String>,
    }
    impl<'pr, 'a> Visit<'pr> for V<'a> {
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.outer_set.contains(nm) && !self.shadowed.contains(nm) {
                self.captured.insert(nm.to_string());
            }
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.outer_set.contains(nm) && !self.shadowed.contains(nm) {
                self.captured.insert(nm.to_string());
            }
            ruby_prism::visit_local_variable_write_node(self, n);
        }
        fn visit_local_variable_or_write_node(&mut self, n: &ruby_prism::LocalVariableOrWriteNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.outer_set.contains(nm) && !self.shadowed.contains(nm) {
                self.captured.insert(nm.to_string());
            }
            ruby_prism::visit_local_variable_or_write_node(self, n);
        }
        fn visit_local_variable_and_write_node(&mut self, n: &ruby_prism::LocalVariableAndWriteNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.outer_set.contains(nm) && !self.shadowed.contains(nm) {
                self.captured.insert(nm.to_string());
            }
            ruby_prism::visit_local_variable_and_write_node(self, n);
        }
        fn visit_local_variable_operator_write_node(
            &mut self,
            n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>,
        ) {
            let nm = cid_str(&n.name());
            if self.outer_set.contains(nm) && !self.shadowed.contains(nm) {
                self.captured.insert(nm.to_string());
            }
            ruby_prism::visit_local_variable_operator_write_node(self, n);
        }
        fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.outer_set.contains(nm) && !self.shadowed.contains(nm) {
                self.captured.insert(nm.to_string());
            }
        }
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            if n.receiver().is_none()
                && n.arguments().is_none()
                && n.block().is_none()
                && !n.is_safe_navigation()
            {
                let nm = cid_str(&n.name());
                if self.outer_set.contains(nm) && !self.shadowed.contains(nm) {
                    self.captured.insert(nm.to_string());
                }
            }
            ruby_prism::visit_call_node(self, n);
        }
        fn visit_block_node(&mut self, n: &BlockNode<'pr>) {
            let mut inner_s = self.shadowed.clone();
            if let Some(bp) = n.parameters().and_then(|p| p.as_block_parameters_node()) {
                if let Some(ps) = bp.parameters() {
                    for p in ps.requireds().iter() {
                        if let Some(rp) = p.as_required_parameter_node() {
                            inner_s.insert(cid_string(rp.name()));
                        }
                    }
                    for p in ps.optionals().iter() {
                        if let Some(op) = p.as_optional_parameter_node() {
                            inner_s.insert(cid_string(op.name()));
                        }
                    }
                    if let Some(rest) = ps.rest().and_then(|r| r.as_rest_parameter_node()) {
                        if let Some(nm) = rest.name() {
                            inner_s.insert(cid_string(nm));
                        }
                    }
                }
                for bl in bp.locals().iter() {
                    if let Some(blv) = bl.as_block_local_variable_node() {
                        inner_s.insert(cid_string(blv.name()));
                    }
                }
            }
            if let Some(b) = n.body() {
                mark_referenced_outer(&b, self.outer_set, self.captured, &inner_s);
            }
        }
        fn visit_lambda_node(&mut self, n: &ruby_prism::LambdaNode<'pr>) {
            let mut inner_s = self.shadowed.clone();
            if let Some(bp) = n.parameters().and_then(|p| p.as_block_parameters_node()) {
                if let Some(ps) = bp.parameters() {
                    for p in ps.requireds().iter() {
                        if let Some(rp) = p.as_required_parameter_node() {
                            inner_s.insert(cid_string(rp.name()));
                        }
                    }
                    for p in ps.optionals().iter() {
                        if let Some(op) = p.as_optional_parameter_node() {
                            inner_s.insert(cid_string(op.name()));
                        }
                    }
                    if let Some(rest) = ps.rest().and_then(|r| r.as_rest_parameter_node()) {
                        if let Some(nm) = rest.name() {
                            inner_s.insert(cid_string(nm));
                        }
                    }
                }
                for bl in bp.locals().iter() {
                    if let Some(blv) = bl.as_block_local_variable_node() {
                        inner_s.insert(cid_string(blv.name()));
                    }
                }
            }
            if let Some(b) = n.body() {
                mark_referenced_outer(&b, self.outer_set, self.captured, &inner_s);
            }
        }
    }
    let mut v = V { outer_set, captured, shadowed };
    v.visit(node);
}

fn analyze_yield(node: &Node<'_>) -> (bool, bool) {
    struct V {
        has_any_yield: bool,
        has_yield0_direct: bool,
        has_unsafe_yield0: bool,
        has_layout_sym: bool,
        block_depth: usize,
    }
    impl<'pr> Visit<'pr> for V {
        fn visit_yield_node(&mut self, n: &ruby_prism::YieldNode<'pr>) {
            self.has_any_yield = true;
            if n.arguments().is_none() {
                self.has_unsafe_yield0 = true;
            }
            ruby_prism::visit_yield_node(self, n);
        }
        fn visit_symbol_node(&mut self, n: &ruby_prism::SymbolNode<'pr>) {
            if n.unescaped() == b"layout" {
                self.has_layout_sym = true;
            }
        }
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            if n.receiver().is_none()
                && n.arguments().is_none()
                && matches!(cid_str(&n.name()), "block_given?" | "iterator?")
            {
                self.has_any_yield = true;
                self.has_unsafe_yield0 = true;
                return;
            }
            // Detect top-level `@output_buffer.append=( yield )` (direct 0-arg layout yield!)
            if self.block_depth == 0
                && n.block().is_none()
                && cid_str(&n.name()) == "append="
            {
                if let Some(iv) = n.receiver().and_then(|r| r.as_instance_variable_read_node()) {
                    if cid_str(&iv.name()) == "@output_buffer" {
                        if let Some(args) = n.arguments() {
                            if args.arguments().len() == 1 {
                                let arg0 = args.arguments().first().unwrap();
                                let unwrapped = if let Some(pn) = arg0.as_parentheses_node() {
                                    pn.body()
                                        .and_then(|b| b.as_statements_node())
                                        .and_then(|st| {
                                            if st.body().len() == 1 {
                                                st.body().first()
                                            } else {
                                                None
                                            }
                                        })
                                } else {
                                    None
                                };
                                let target = unwrapped.as_ref().unwrap_or(&arg0);
                                if let Some(yn) = target.as_yield_node() {
                                    if yn.arguments().is_none() {
                                        self.has_any_yield = true;
                                        self.has_yield0_direct = true;
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(recv) = n.receiver() {
                self.visit(&recv);
            }
            if let Some(args) = n.arguments() {
                self.visit_arguments_node(&args);
            }
            if let Some(blk) = n.block() {
                self.block_depth += 1;
                self.visit(&blk);
                self.block_depth -= 1;
            }
        }
    }
    let mut v = V {
        has_any_yield: false,
        has_yield0_direct: false,
        has_unsafe_yield0: false,
        has_layout_sym: false,
        block_depth: 0,
    };
    v.visit(node);
    let direct_layout_yield = v.has_yield0_direct && !v.has_unsafe_yield0 && !v.has_layout_sym;
    (v.has_any_yield, direct_layout_yield)
}

pub fn extract_safe_append_literal(node: &Node<'_>) -> Option<Vec<u8>> {
    let call = node.as_call_node()?;
    if cid_str(&call.name()) != "safe_append=" {
        return None;
    }
    let iv = call.receiver()?.as_instance_variable_read_node()?;
    if cid_str(&iv.name()) != "@output_buffer" {
        return None;
    }
    let args = call.arguments()?.arguments();
    if args.len() != 1 {
        return None;
    }
    let arg = args.first()?;
    if let Some(s) = arg.as_string_node() {
        return Some(s.unescaped().to_vec());
    }
    if let Some(fc) = arg.as_call_node() {
        if cid_str(&fc.name()) == "freeze"
            && fc.arguments().is_none()
            && fc.block().is_none()
        {
            if let Some(s) = fc.receiver().and_then(|r| r.as_string_node()) {
                return Some(s.unescaped().to_vec());
            }
        }
    }
    None
}

fn count_static_bytes(node: &Node<'_>) -> usize {
    struct V {
        total: usize,
    }
    impl<'pr> Visit<'pr> for V {
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            if let Some(lit) = extract_safe_append_literal(&n.as_node()) {
                self.total += lit.len();
                return;
            }
            ruby_prism::visit_call_node(self, n);
        }
    }
    let mut v = V { total: 0 };
    v.visit(node);
    v.total
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn regression_strip_encoding_comment_multibyte_utf8() {
        // Regression for erb.rs:219 UTF-8 char-boundary panic on `»` / multibyte chars
        // near the start of an ERB template (previously sliced &input[i..i+8] inside a UTF-8 char).
        let samples = [
            "»<span>Ação 🚀</span>",
            "<%# » comentário %><div>ok</div>",
            "# » not encoding\n<p>hi</p>",
            "a»b»c»d»e",
            "<%# encoding: utf-8 %><div>» Ação — 🚀</div>",
            "# -*- coding: utf-8 -*-\n<p>» ok</p>",
            "<%# -*- encoding: utf-8 -*- %>ok",
            "🚀",
            "",
        ];
        for s in samples {
            let out = strip_encoding_comment(s);
            assert!(!s.contains("encoding") || !out.starts_with("<%# encoding"));
        }
        assert_eq!(strip_encoding_comment("»<span>Ação 🚀</span>"), "»<span>Ação 🚀</span>");
        assert_eq!(strip_encoding_comment("<%# encoding: utf-8 %><div>»</div>"), "<div>»</div>");
        assert_eq!(strip_encoding_comment("# -*- coding: utf-8 -*-\n<p>»</p>"), "<p>»</p>");
    }

    #[test]
    fn regression_erb_eval_falls_back_while_clean_template_compiles() {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("rubun_erb_unit_{}", stamp));
        let views = dir.join("app/views/demo");
        fs::create_dir_all(&views).unwrap();

        fs::write(
            views.join("clean.html.erb"),
            "<%# encoding: utf-8 %>\n<div class=\"card\">» <%= @title %> &amp; <%= 1 + 2 %></div>\n",
        )
        .unwrap();
        fs::write(
            views.join("with_eval.html.erb"),
            "<div><%= eval('1 + 2') %></div>\n",
        )
        .unwrap();

        let srcs = discover_and_tokenize(dir.to_str().unwrap());
        assert_eq!(srcs.len(), 2, "expected both ERB templates to be discovered");
        let analyzed = analyze_all(&srcs);

        let clean = analyzed.iter().find(|t| t.rel_path.ends_with("clean.html.erb"));
        let with_eval = analyzed.iter().find(|t| t.rel_path.ends_with("with_eval.html.erb"));
        assert!(clean.is_some(), "clean multibyte ERB template must compile AOT");
        assert!(with_eval.is_none(), "ERB template with eval() must cleanly fall back to YARV");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_erb_rescue_and_multi_engine_discovery() {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("rubun_erb_monolith_{}", stamp));
        let views = dir.join("app/views/pages");
        let eng_views = dir.join("vendor/sample_engine/app/views/home");
        fs::create_dir_all(&views).unwrap();
        fs::create_dir_all(&eng_views).unwrap();

        fs::write(
            views.join("with_rescue.html.erb"),
            "<% begin %><%= risky %><% rescue %><%= fallback %><% end %>\n",
        )
        .unwrap();
        fs::write(
            views.join("with_inline_rescue.html.erb"),
            "<div><%= risky rescue 'ok' %></div>\n",
        )
        .unwrap();
        fs::write(views.join("clean.html.erb"), "<div><%= name %></div>\n").unwrap();
        fs::write(
            eng_views.join("widget.html+home_widget.erb"),
            "<section><%= title %></section>\n",
        )
        .unwrap();

        let srcs = discover_and_tokenize_ex(dir.to_str().unwrap(), &[], true);
        assert_eq!(srcs.len(), 4, "expected app + vendor engine + .html+variant ERBs to be discovered");
        let analyzed = analyze_all(&srcs);
        assert_eq!(analyzed.len(), 2, "only clean + variant engine templates should compile AOT (rescue templates must fall back cleanly)");
        assert!(analyzed.iter().any(|t| t.rel_path.ends_with("clean.html.erb")));
        assert!(analyzed.iter().any(|t| t.rel_path.ends_with("vendor/sample_engine/app/views/home/widget.html+home_widget.erb")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_erb_data_dynamic_and_kwrest_block_params() {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("rubun_erb_data_{}", stamp));
        let views = dir.join("app/views/cards");
        fs::create_dir_all(&views).unwrap();

        // Bug (1): data:/aria: non-HashNode (.compact / ternary / helper) MUST NOT be fused!
        fs::write(
            views.join("dyn_data.html.erb"),
            "<%= tag.div('hi', data: { controller: 'x', id: maybe_id }.compact) %>\n<%= tag.span('ok', aria: cond ? { label: 'a' } : nil) %>\n",
        )
        .unwrap();
        // Literal HashNode data:/aria: MUST STILL fuse!
        fs::write(
            views.join("lit_data.html.erb"),
            "<%= tag.div('hi', data: { controller: 'x' }, aria: { label: 'a' }) %>\n",
        )
        .unwrap();
        // Bug (3): ->(**given) / keyword / post / block-param inside ERB MUST fall back cleanly to YARV!
        fs::write(
            views.join("kwrest_lambda.html.erb"),
            "<% f = ->(**given) { given[:a] } %><%= f.call(a: 1) %>\n",
        )
        .unwrap();
        fs::write(
            views.join("kw_block.html.erb"),
            "<% items.each { |x, label: 'z'| %><%= x %><% } %>\n",
        )
        .unwrap();

        let srcs = discover_and_tokenize(dir.to_str().unwrap());
        assert_eq!(srcs.len(), 4);
        let analyzed = analyze_all(&srcs);

        let dyn_t = analyzed.iter().find(|t| t.rel_path.ends_with("dyn_data.html.erb")).expect("dyn_data should compile AOT (without tag fusion)");
        assert!(!dyn_t.uses_tag_fusion, "non-HashNode data:/aria: MUST NOT use tag fusion");

        let lit_t = analyzed.iter().find(|t| t.rel_path.ends_with("lit_data.html.erb")).expect("lit_data should compile AOT");
        assert!(lit_t.uses_tag_fusion, "literal HashNode data:/aria: should still fuse");

        assert!(
            !analyzed.iter().any(|t| t.rel_path.ends_with("kwrest_lambda.html.erb")),
            "ERB with ->(**given) must fall back to YARV"
        );
        assert!(
            !analyzed.iter().any(|t| t.rel_path.ends_with("kw_block.html.erb")),
            "ERB with keyword block params must fall back to YARV"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
