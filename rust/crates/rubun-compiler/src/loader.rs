use crate::ast_util::cid_str;
use rayon::prelude::*;
use ruby_prism::{Options, ParseOptions, ParseResult, Version, Visit};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub struct FileSource {
    pub id: usize,
    pub path: String,
    pub rel_path: String,
    pub source: Vec<u8>,
    pub valid_utf8: bool,
    pub options: ParseOptions,
    pub frozen_string_literal: bool,
    pub require_relatives: HashMap<String, usize>,
}

// ParseOptions is strictly read-only after creation and safe to share across Prism parses.
unsafe impl Send for FileSource {}
unsafe impl Sync for FileSource {}

pub struct ParsedFile<'a> {
    pub id: usize,
    pub path: &'a str,
    pub rel_path: &'a str,
    pub source: &'a [u8],
    pub result: ParseResult<'a>,
    pub line_offsets: Vec<u32>,
    pub frozen_string_literal: bool,
    pub require_relatives: &'a HashMap<String, usize>,
}

unsafe impl<'a> Send for ParsedFile<'a> {}

pub fn load_entry(entry_path: &str, root_dir: Option<&str>) -> Result<Vec<FileSource>, String> {
    let abs = canonicalize_str(entry_path)?;
    let root = match root_dir {
        Some(r) => canonicalize_str(r)?,
        None => Path::new(&abs)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| ".".to_string()),
    };

    let mut files: Vec<FileSource> = Vec::new();
    let mut path_to_id: HashMap<String, usize> = HashMap::new();
    visit_file(&abs, &root, true, &mut files, &mut path_to_id)?;
    Ok(files)
}

/// Direct CLI groups use the conventional gem layout. Bundler manifests supply
/// explicit files for nonstandard require paths and shared default-gem trees.
pub fn gem_ruby_files(root: &Path) -> Result<Vec<String>, String> {
    let mut dirs: Vec<_> = ["lib", "app"]
        .iter()
        .map(|dir| root.join(dir))
        .filter(|d| d.is_dir())
        .collect();
    let mut files = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rb") && path.is_file() {
                files.push(path.to_string_lossy().into_owned());
            }
        }
    }
    files.sort();
    Ok(files)
}

pub fn load_files(
    paths: &[String],
    root_dir: Option<&str>,
    preserve_path: impl Fn(&str) -> bool,
) -> Result<Vec<FileSource>, String> {
    let root = match root_dir {
        Some(r) => canonicalize_str(r)?,
        None => std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| ".".to_string()),
    };

    let mut seen: HashSet<String> = HashSet::new();
    let mut abs_paths: Vec<String> = Vec::new();
    for p in paths {
        let absolute = std::path::absolute(p).map_err(|e| e.to_string())?;
        let path = absolute.to_string_lossy();
        let abs = if preserve_path(&path) {
            path.into_owned()
        } else {
            canonicalize_str(p)?
        };
        if Path::new(&abs).is_file() && seen.insert(abs.clone()) {
            abs_paths.push(abs);
        }
    }

    // Read files in parallel via rayon!
    let loaded: Result<Vec<FileSource>, String> = abs_paths
        .par_iter()
        .enumerate()
        .map(|(idx, abs)| read_file_source(idx, abs, &root))
        .collect();
    loaded
}

pub fn parse_all<'a>(sources: &'a [FileSource]) -> Result<Vec<ParsedFile<'a>>, String> {
    sources.par_iter().map(parse_file).collect()
}

fn parse_file(src: &FileSource) -> Result<ParsedFile<'_>, String> {
    let result = ruby_prism::parse_with_options(&src.source, &src.options);
    let errors: Vec<_> = result
        .errors()
        .map(|e| String::from_utf8_lossy(e.message()).into_owned())
        .collect();
    if !errors.is_empty() {
        return Err(format!(
            "Rubun parse error in {}: {}",
            src.path,
            errors.join("; ")
        ));
    }
    let line_offsets = result.line_offsets().to_vec();
    Ok(ParsedFile {
        id: src.id,
        path: &src.path,
        rel_path: &src.rel_path,
        source: &src.source,
        result,
        line_offsets,
        frozen_string_literal: src.frozen_string_literal,
        require_relatives: &src.require_relatives,
    })
}

fn uses_refinements(node: &ruby_prism::Node<'_>) -> bool {
    struct Refinements(bool);
    impl<'a> Visit<'a> for Refinements {
        fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'a>) {
            // Module#using and Module#refine both require an argument. Gems
            // may expose unrelated readers with these same names.
            if node.arguments().is_some() && matches!(cid_str(&node.name()), "using" | "refine") {
                self.0 = true;
            }
            ruby_prism::visit_call_node(self, node);
        }
    }
    let mut visitor = Refinements(false);
    visitor.visit(node);
    visitor.0
}

// A gem may ship code for a different Ruby/platform. Leave those files, and
// lexical refinements (which native send sites cannot reproduce), to CRuby.
pub fn parse_gem(sources: &[FileSource]) -> (Vec<ParsedFile<'_>>, Vec<String>) {
    let results: Vec<_> = sources
        .par_iter()
        .map(|src| {
            if !src.valid_utf8 {
                return Err(format!("{}: non-UTF-8 source", src.path));
            }
            let file = parse_file(src)?;
            // MRI recognizes an encoding declaration on the first line (or
            // after a shebang). Later comments may just be documentation.
            let mut lines = src.source.split(|&b| b == b'\n');
            let first = lines.next().unwrap_or_default();
            let header = if first.starts_with(b"#!") { lines.next().unwrap_or_default() } else { first };
            if header.windows(6).any(|w| w.eq_ignore_ascii_case(b"coding"))
                && ruby_prism::parse(header).magic_comments().any(|c| {
                    (c.key().eq_ignore_ascii_case(b"encoding") || c.key().eq_ignore_ascii_case(b"coding"))
                        && !c.value().eq_ignore_ascii_case(b"utf-8")
                        && !c.value().eq_ignore_ascii_case(b"utf8")
                })
            {
                return Err(format!("{}: non-UTF-8 source encoding", src.path));
            }
            if uses_refinements(&file.result.node()) {
                return Err(format!("{}: lexical refinements", src.path));
            }
            Ok(file)
        })
        .collect();
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    for result in results {
        match result {
            Ok(mut f) => {
                f.id = files.len();
                files.push(f);
            }
            Err(reason) => skipped.push(reason),
        }
    }
    (files, skipped)
}

fn canonicalize_str(p: &str) -> Result<String, String> {
    let pb = PathBuf::from(p);
    let abs = if pb.is_absolute() {
        pb
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(pb)
    };
    let canon = fs::canonicalize(&abs).unwrap_or(abs);
    Ok(canon.to_string_lossy().into_owned())
}

fn read_file_source(id: usize, abs_path: &str, root_dir: &str) -> Result<FileSource, String> {
    let raw = fs::read(abs_path).map_err(|e| format!("Failed reading {}: {}", abs_path, e))?;
    let valid_utf8 = std::str::from_utf8(&raw).is_ok();
    let source = if valid_utf8 {
        raw
    } else {
        String::from_utf8_lossy(&raw).into_owned().into_bytes()
    };
    let frozen = detect_frozen_string_literal(&source);
    let rel_prefix = format!("{}/", root_dir.trim_end_matches('/'));
    let rel_path = abs_path
        .strip_prefix(&rel_prefix)
        .unwrap_or(abs_path)
        .to_string();
    let options = Options::default()
        .filepath(abs_path)
        .version(Version::CRuby3_5)
        .build();
    Ok(FileSource {
        id,
        path: abs_path.to_string(),
        rel_path,
        source,
        valid_utf8,
        options,
        frozen_string_literal: frozen,
        require_relatives: HashMap::new(),
    })
}

fn visit_file(
    abs_path: &str,
    root_dir: &str,
    follow_requires: bool,
    files: &mut Vec<FileSource>,
    path_to_id: &mut HashMap<String, usize>,
) -> Result<usize, String> {
    if let Some(&fid) = path_to_id.get(abs_path) {
        return Ok(fid);
    }
    let fid = files.len();
    path_to_id.insert(abs_path.to_string(), fid);
    let fs_unit = read_file_source(fid, abs_path, root_dir)?;

    let reqs = if follow_requires {
        let parsed = ruby_prism::parse_with_options(&fs_unit.source, &fs_unit.options);
        let mut errs = Vec::new();
        for e in parsed.errors() {
            errs.push(String::from_utf8_lossy(e.message()).into_owned());
        }
        if !errs.is_empty() {
            return Err(format!(
                "Rubun parse error in {}: {}",
                abs_path,
                errs.join("; ")
            ));
        }
        let mut v = ReqCollector { out: Vec::new() };
        v.visit(&parsed.node());
        v.out
    } else {
        Vec::new()
    };

    files.push(fs_unit);

    if follow_requires && !reqs.is_empty() {
        let mut req_map = HashMap::new();
        for rel_arg in reqs {
            if let Some(target) = resolve_require_relative(abs_path, &rel_arg) {
                let target_id = visit_file(&target, root_dir, true, files, path_to_id)?;
                req_map.insert(rel_arg, target_id);
            }
        }
        files[fid].require_relatives = req_map;
    }

    Ok(fid)
}

fn resolve_require_relative(from_path: &str, rel: &str) -> Option<String> {
    let dir = Path::new(from_path).parent()?;
    let base = dir.join(rel);
    if base.is_file() {
        return Some(fs::canonicalize(&base).unwrap_or(base).to_string_lossy().into_owned());
    }
    let rb = PathBuf::from(format!("{}.rb", base.to_string_lossy()));
    if rb.is_file() {
        return Some(fs::canonicalize(&rb).unwrap_or(rb).to_string_lossy().into_owned());
    }
    None
}

fn detect_frozen_string_literal(source: &[u8]) -> bool {
    let s = std::str::from_utf8(source).unwrap_or("");
    for line in s.lines().take(5) {
        let stripped = line.trim();
        if !stripped.is_empty() && !stripped.starts_with('#') {
            break;
        }
        let lower = stripped.to_ascii_lowercase();
        if let Some(pos) = lower.find("frozen_string_literal") {
            let rest = lower[pos + "frozen_string_literal".len()..].trim_start();
            if let Some(after_colon) = rest.strip_prefix(':') {
                let val = after_colon.trim_start();
                if val.starts_with("true") {
                    return true;
                }
                if val.starts_with("false") {
                    return false;
                }
            }
        }
    }
    false
}

struct ReqCollector {
    out: Vec<String>,
}

impl<'pr> Visit<'pr> for ReqCollector {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if node.receiver().is_none() && cid_str(&node.name()) == "require_relative" {
            if let Some(args) = node.arguments() {
                let list = args.arguments();
                if list.len() == 1 {
                    if let Some(first) = list.first() {
                        if let Some(s) = first.as_string_node() {
                            self.out.push(String::from_utf8_lossy(s.unescaped()).into_owned());
                        }
                    }
                }
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::uses_refinements;

    #[test]
    fn distinguish_refinement_calls_from_attribute_readers() {
        for src in ["index.using.nil?", "op.refine()", "list.each { it.using }"] {
            assert!(!uses_refinements(&ruby_prism::parse(src.as_bytes()).node()), "{src}");
        }
        for src in ["using Conversions", "self.using(*mods)", "refine(String) { def f = 1 }"] {
            assert!(uses_refinements(&ruby_prism::parse(src.as_bytes()).node()), "{src}");
        }
    }
}
