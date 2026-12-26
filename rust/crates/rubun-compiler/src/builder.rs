use crate::codegen::{BuildMode, Codegen, CodegenOptions};
use crate::erb;
use crate::loader;
use crate::sema::{ArityKind, Sema, SemaStats};
use crate::type_hints::{parse_schema_columns_from_rails_app, TypeHints};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub struct BuildConfig {
    pub output: String,
    pub mode: BuildMode,
    pub split_parts: usize,
    pub jobs: usize,
    pub opt_level: String,
    pub target_cpu: String,
    pub linker: String,
    pub cache_dir: Option<String>,
    pub disallow_eval: bool,
    pub sealed_builtins: bool,
    pub jemalloc: bool,
    pub keep_rs: Option<String>,
    pub bundle_name: String,
    pub rails_app_dir: Option<String>,
    pub erb_dirs: Vec<String>,
    pub all_engine_views: bool,
    pub type_hints_path: Option<String>,
    pub gem_dirs: BTreeMap<String, String>,
    pub gem_files: BTreeMap<String, String>,
    pub excluded_roots: Vec<PathBuf>,
    pub root_dir: Option<String>,
    pub yjit_only: bool,
    pub verbose: bool,
}

pub struct BuildStats {
    pub output: String,
    pub files: usize,
    pub erb_templates: usize,
    pub total_methods: usize,
    pub aot_methods: usize,
    pub aot_pct: f64,
    pub aot_fixed: usize,
    pub aot_vararg: usize,
    pub aot_cruby_frame: usize,
    pub aot_dual_entry: usize,
    pub aot_memo_ivar: usize,
    pub unboxed_int_fns: usize,
    pub yarv_fallback: usize,
    pub fallback_reasons: HashMap<String, usize>,
    pub cache_enabled: bool,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub gem_hits: usize,
    pub gem_parts: usize,
    pub parts_total: usize,
    pub sema_ms: f64,
    pub codegen_ms: f64,
    pub rustc_ms: f64,
    pub link_ms: f64,
    pub total_ms: f64,
    pub size_kb: f64,
}

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn finish_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let pad_zeros = if self.buf_len <= 56 { 56 - self.buf_len } else { 120 - self.buf_len };
        let zeros = [0u8; 64];
        let mut rem = pad_zeros;
        while rem > 0 {
            let chunk = rem.min(64);
            self.update(&zeros[..chunk]);
            rem -= chunk;
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = String::with_capacity(64);
        for word in &self.state {
            use std::fmt::Write;
            let _ = write!(out, "{:08x}", word);
        }
        out
    }
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("Failed reading {}: {}", path.display(), e))?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(h.finish_hex())
}

fn file_stat_sig(path: &Path) -> Option<(u64, u128)> {
    let md = fs::metadata(path).ok()?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((md.len(), mtime))
}

fn which_in_path(exe: &str) -> Option<PathBuf> {
    let p = Path::new(exe);
    if p.components().count() > 1 {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(exe);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

struct CachedToolchainMeta {
    tc_key: String,
    sysroot: String,
    host_triple: String,
    ruby_info: RubyLinkInfo,
}

fn load_or_compute_toolchain_meta(
    cache_dir: Option<&Path>,
    rustc: &str,
    opt_level: &str,
    target_cpu: &str,
    rt_rlib: &Path,
) -> Result<CachedToolchainMeta, String> {
    let ruby_bin = std::env::var("RUBY").unwrap_or_else(|_| "ruby".to_string());
    let rbenv_ver = std::env::var("RBENV_VERSION").unwrap_or_default();
    let rustc_path = which_in_path(rustc).unwrap_or_else(|| PathBuf::from(rustc));
    let ruby_path = which_in_path(&ruby_bin).unwrap_or_else(|| PathBuf::from(&ruby_bin));

    let rustc_sig = file_stat_sig(&rustc_path).unwrap_or((0, 0));
    let rt_sig = file_stat_sig(rt_rlib).unwrap_or((0, 0));
    let ruby_sig = file_stat_sig(&ruby_path).unwrap_or((0, 0));

    let mut sig_h = Sha256::new();
    sig_h.update(b"rubun-meta-v2\n");
    sig_h.update(rustc_path.to_string_lossy().as_bytes());
    sig_h.update(format!("|{}|{}|", rustc_sig.0, rustc_sig.1).as_bytes());
    sig_h.update(rt_rlib.to_string_lossy().as_bytes());
    sig_h.update(format!("|{}|{}|", rt_sig.0, rt_sig.1).as_bytes());
    sig_h.update(ruby_path.to_string_lossy().as_bytes());
    sig_h.update(format!("|{}|{}|{}|{}|{}", ruby_sig.0, ruby_sig.1, rbenv_ver, opt_level, target_cpu).as_bytes());
    let meta_key = sig_h.finish_hex();

    let meta_file = cache_dir.map(|d| d.join(format!("meta_{}.txt", &meta_key[..16])));
    if let Some(ref mf) = meta_file {
        if let Ok(text) = fs::read_to_string(mf) {
            let lines: Vec<&str> = text.lines().collect();
            if lines.len() >= 8 && lines[0] == meta_key {
                return Ok(CachedToolchainMeta {
                    tc_key: lines[1].to_string(),
                    sysroot: lines[2].to_string(),
                    host_triple: lines[3].to_string(),
                    ruby_info: RubyLinkInfo {
                        libdir: lines[4].to_string(),
                        ruby_so: lines[5].to_string(),
                        host_os: lines[6].to_string(),
                        enable_shared: lines[7] == "1",
                    },
                });
            }
        }
    }

    let ver_out = Command::new(rustc)
        .arg("-vV")
        .output()
        .map_err(|e| format!("Failed invoking {} -vV: {}", rustc, e))?;
    let ver_str = String::from_utf8_lossy(&ver_out.stdout);
    let host_triple = ver_str
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap_or("")
        .trim()
        .to_string();
    let sysroot_out = Command::new(rustc)
        .args(["--print", "sysroot"])
        .output()
        .map_err(|e| format!("Failed invoking {} --print sysroot: {}", rustc, e))?;
    let sysroot = String::from_utf8_lossy(&sysroot_out.stdout).trim().to_string();

    let rt_hash = sha256_file_hex(rt_rlib)?;
    let mut h = Sha256::new();
    h.update(b"rubun-cache-v1\n");
    h.update(&ver_out.stdout);
    h.update(b"\nopt=");
    h.update(opt_level.as_bytes());
    h.update(b"\ncpu=");
    h.update(target_cpu.as_bytes());
    h.update(b"\ncgu=1\nrt=");
    h.update(rt_hash.as_bytes());
    let tc_key = h.finish_hex();

    let ruby_info = query_ruby_link_info()?;

    if let Some(ref mf) = meta_file {
        if let Some(p) = mf.parent() {
            let _ = fs::create_dir_all(p);
        }
        let body = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            meta_key,
            tc_key,
            sysroot,
            host_triple,
            ruby_info.libdir,
            ruby_info.ruby_so,
            ruby_info.host_os,
            if ruby_info.enable_shared { "1" } else { "0" }
        );
        let tmp = mf.with_extension(format!("tmp.{}", std::process::id()));
        if fs::write(&tmp, body).is_ok() {
            let _ = fs::rename(&tmp, mf);
        }
    }

    Ok(CachedToolchainMeta {
        tc_key,
        sysroot,
        host_triple,
        ruby_info,
    })
}

fn detect_fast_linux_linker(cfg_linker: &str, sysroot: &str, host_triple: &str) -> Vec<String> {
    if !cfg_linker.is_empty() && cfg_linker != "default" && cfg_linker != "auto" {
        if cfg_linker == "bfd" {
            return vec!["-Clink-arg=-fuse-ld=bfd".to_string()];
        }
        return vec![format!("-Clink-arg=-fuse-ld={}", cfg_linker)];
    }
    // Auto-use rustc's bundled rust-lld on Linux (5-8x faster ELF link, zero apt deps!)
    if !sysroot.is_empty() && !host_triple.is_empty() {
        let gcc_ld = Path::new(sysroot)
            .join("lib")
            .join("rustlib")
            .join(host_triple)
            .join("bin")
            .join("gcc-ld");
        if gcc_ld.join("ld.lld").is_file() {
            return vec![
                format!("-Clink-arg=-B{}", gcc_ld.display()),
                "-Clink-arg=-fuse-ld=lld".to_string(),
            ];
        }
    }
    if Path::new("/usr/bin/ld.lld").is_file() || Path::new("/usr/local/bin/ld.lld").is_file() {
        return vec!["-Clink-arg=-fuse-ld=lld".to_string()];
    }
    Vec::new()
}

struct RubyLinkInfo {
    libdir: String,
    ruby_so: String,
    host_os: String,
    enable_shared: bool,
}

fn query_ruby_link_info() -> Result<RubyLinkInfo, String> {
    let ruby_bin = std::env::var("RUBY").unwrap_or_else(|_| "ruby".to_string());
    let mut cmd = Command::new(&ruby_bin);
    if let Ok(ver) = std::env::var("RBENV_VERSION") {
        cmd.env("RBENV_VERSION", ver);
    }
    let out = cmd
        .args([
            "-rrbconfig",
            "-e",
            r#"puts [
                RbConfig::CONFIG['libdir'],
                RbConfig::CONFIG['RUBY_SO_NAME'],
                RbConfig::CONFIG['host_os'],
                RbConfig::CONFIG['ENABLE_SHARED'] || 'yes'
            ].join("\n")"#,
        ])
        .output()
        .map_err(|e| format!("Failed invoking {} for RbConfig: {}", ruby_bin, e))?;
    if !out.status.success() {
        return Err(format!(
            "ruby RbConfig failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let libdir = lines
        .next()
        .ok_or_else(|| "missing libdir".to_string())?
        .trim()
        .to_string();
    let ruby_so = lines
        .next()
        .ok_or_else(|| "missing RUBY_SO_NAME".to_string())?
        .trim()
        .to_string();
    let host_os = lines
        .next()
        .unwrap_or(std::env::consts::OS)
        .trim()
        .to_ascii_lowercase();
    let enable_shared = lines.next().unwrap_or("yes").trim() == "yes";
    Ok(RubyLinkInfo {
        libdir,
        ruby_so,
        host_os,
        enable_shared,
    })
}

fn find_rubun_rt_paths() -> Result<(PathBuf, PathBuf), String> {
    if let Ok(custom) = std::env::var("RUBUN_RT_DIR") {
        let dir = PathBuf::from(custom);
        let rlib = dir.join("librubun_rt.rlib");
        if rlib.is_file() {
            return Ok((rlib, dir.join("deps")));
        }
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| "cannot determine executable directory".to_string())?;
    let candidates = [
        exe_dir.to_path_buf(),
        exe_dir.join("..").join("lib"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("release"),
    ];
    for dir in &candidates {
        let rlib = dir.join("librubun_rt.rlib");
        if rlib.is_file() {
            let deps = dir.join("deps");
            return Ok((rlib, if deps.is_dir() { deps } else { dir.clone() }));
        }
    }
    Err(format!(
        "Cannot locate librubun_rt.rlib (checked exe dir {} and RUBUN_RT_DIR)",
        exe_dir.display()
    ))
}

fn find_jemalloc_libdir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("JEMALLOC_LIB_DIR") {
        let p = PathBuf::from(dir);
        if p.is_dir() {
            return Some(p);
        }
    }
    let candidates = [
        "/opt/homebrew/opt/jemalloc/lib",
        "/usr/local/opt/jemalloc/lib",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib64",
        "/usr/lib",
    ];
    for dir in candidates {
        let p = Path::new(dir);
        if p.join("libjemalloc.dylib").is_file()
            || p.join("libjemalloc.so").is_file()
            || p.join("libjemalloc.so.2").is_file()
            || p.join("libjemalloc.a").is_file()
        {
            return Some(p.to_path_buf());
        }
    }
    None
}

pub fn analyze_gem(inputs: &[String]) -> Result<serde_json::Value, String> {
    let sources = loader::load_files(inputs, None, |_| true)?;
    let (files, skipped) = loader::parse_gem(&sources);
    let sema = Sema::new(&files, true).analyze();
    let mut reasons = BTreeMap::new();
    let mut eligible = 0usize;
    let mut hot_loop_methods = 0usize;
    let mut dual_entry_methods = 0usize;
    for method in &sema.methods {
        let reason = if method.arity_kind == ArityKind::YarvFallback {
            method.fallback_reason.as_deref().or(Some("unsupported"))
        } else if method.owner_path.is_empty() || method.ambiguous || method.conditional {
            Some("dynamic owner or definition")
        } else {
            None
        };
        if let Some(reason) = reason {
            *reasons.entry(reason).or_insert(0) += 1;
        } else {
            eligible += 1;
            if sema.is_hot_loop_method(method) {
                hot_loop_methods += 1;
            }
            if method.dual_entry != crate::sema::DualEntry::None {
                dual_entry_methods += 1;
            }
        }
    }
    let keyword_fallback = reasons.get("abi_cost:keywords").copied().unwrap_or(0);
    Ok(serde_json::json!({
        "methods": sema.methods.len(),
        "aot": eligible,
        "hot_loop_methods": hot_loop_methods,
        "dual_entry_methods": dual_entry_methods,
        "keyword_fallback": keyword_fallback,
        "fallback": reasons,
        "skipped_files": skipped
    }))
}

#[derive(Default)]
struct SourceGroup {
    files: Vec<loader::FileSource>,
    views: Vec<erb::ErbSource>,
}

pub fn build_project(cfg: &BuildConfig, inputs: &[String]) -> Result<BuildStats, String> {
    let t0 = Instant::now();

    let group_key = |path: &str| {
        cfg.gem_files.get(path).map(String::as_str).or_else(|| {
            cfg.gem_dirs
                .iter()
                .filter(|(_, root)| Path::new(path).starts_with(root))
                .max_by_key(|(_, root)| root.len())
                .map(|(key, _)| key.as_str())
        })
    };

    let file_sources = match cfg.mode {
        BuildMode::PatchBundle | BuildMode::RailsTest | BuildMode::RailsServer => {
            loader::load_files(inputs, cfg.root_dir.as_deref(), |path| {
                group_key(path).is_some()
            })?
        }
        BuildMode::Standalone | BuildMode::Bundle => {
            let root = cfg
                .root_dir
                .as_deref()
                .or_else(|| Path::new(&inputs[0]).parent().and_then(|p| p.to_str()));
            loader::load_entry(&inputs[0], root)?
        }
    };

    let erb_sources = if matches!(
        cfg.mode,
        BuildMode::RailsTest | BuildMode::RailsServer | BuildMode::PatchBundle
    ) {
        match &cfg.rails_app_dir {
            Some(dir) => erb::discover_and_tokenize_ex(dir, &cfg.erb_dirs, cfg.all_engine_views),
            None if !cfg.erb_dirs.is_empty() => erb::discover_and_tokenize_ex(
                cfg.root_dir.as_deref().unwrap_or("."),
                &cfg.erb_dirs,
                false,
            ),
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };
    // Resolve nested path gems by longest directory-component prefix. Analyze
    // each gem independently: app method-name/ROI tables and direct-call
    // candidates must never become inputs to a cached gem crate.
    let mut groups = BTreeMap::<Option<&str>, SourceGroup>::new();
    groups.entry(None).or_default();
    let excluded = |p: &str| cfg.excluded_roots.iter().any(|root| Path::new(p).starts_with(root));
    for mut file in file_sources {
        if excluded(&file.path) { continue; }
        let group = groups.entry(group_key(&file.path)).or_default();
        file.id = group.files.len();
        group.files.push(file);
    }
    for view in erb_sources {
        if excluded(&view.abs_path) { continue; }
        groups
            .entry(group_key(&view.abs_path))
            .or_default()
            .views
            .push(view);
    }

    let work_dir = match &cfg.keep_rs {
        Some(dir) => PathBuf::from(dir),
        None => {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            std::env::temp_dir().join(format!("rubun_rs_build_{}_{}", std::process::id(), stamp))
        }
    };
    fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;

    let type_hints: Option<TypeHints> = match &cfg.type_hints_path {
        Some(p) => {
            let (hints, _raw) = TypeHints::load_file(Path::new(p))?;
            if hints.is_empty() { None } else { Some(hints) }
        }
        None => {
            // Wave 48-2: Automatically ingest `sig/**/*.rbs` when present in the project root
            // (either `--rails-app <dir>/sig`, `--root <dir>/sig`, or a sibling `sig/` directory above the input files).
            let mut found_sig: Option<PathBuf> = cfg
                .rails_app_dir
                .as_ref()
                .or(cfg.root_dir.as_ref())
                .map(|d| Path::new(d).join("sig"))
                .filter(|p| p.is_dir());
            if found_sig.is_none() {
                let first_path = groups
                    .get(&None)
                    .and_then(|g| g.files.first())
                    .map(|f| f.path.as_str())
                    .or_else(|| {
                        groups
                            .values()
                            .next()
                            .and_then(|g| g.files.first())
                            .map(|f| f.path.as_str())
                    });
                if let Some(first_src) = first_path {
                    let canon = fs::canonicalize(first_src).unwrap_or_else(|_| PathBuf::from(first_src));
                    let mut cur = canon.parent();
                    for _ in 0..6 {
                        let Some(dir) = cur else { break };
                        let cand = dir.join("sig");
                        if cand.is_dir() {
                            found_sig = Some(cand);
                            break;
                        }
                        cur = dir.parent();
                    }
                }
            }
            if let Some(sig_dir) = found_sig {
                let hints = TypeHints::load_rbs_dir(&sig_dir);
                if cfg.verbose && !hints.is_empty() {
                    eprintln!(
                        "[rubun] auto-loaded {} RBS classes from {}",
                        hints.classes.len(),
                        sig_dir.display()
                    );
                }
                if hints.is_empty() { None } else { Some(hints) }
            } else {
                None
            }
        }
    };
    let schema_columns: HashSet<String> = match &cfg.rails_app_dir {
        Some(app_dir) => parse_schema_columns_from_rails_app(Path::new(app_dir)),
        None => HashSet::new(),
    };
    let empty_schema_columns: HashSet<String> = HashSet::new();

    let result = (|| -> Result<BuildStats, String> {
        let mut st = SemaStats::default();
        let mut parts = Vec::new();
        let mut main = String::new();
        let mut files_count = 0;
        let mut views_count = 0;
        let mut codegen_time = std::time::Duration::ZERO;
        // Generate the app last so its link crate can reference every gem.
        let is_multi_group = groups.len() > 1;
        for (key, group) in groups.into_iter().rev() {
            let files = if key.is_some() {
                let (files, skipped) = loader::parse_gem(&group.files);
                for reason in skipped {
                    eprintln!("  gem file fallback: {reason}");
                }
                files
            } else {
                loader::parse_all(&group.files)?
            };
            let views = erb::analyze_all(&group.views);
            files_count += files.len();
            views_count += views.len();
            let patch = matches!(
                cfg.mode,
                BuildMode::PatchBundle | BuildMode::RailsTest | BuildMode::RailsServer
            );
            let app_hints = if key.is_none() { type_hints.as_ref() } else { None };
            let app_schema_cols = if key.is_none() {
                &schema_columns
            } else {
                &empty_schema_columns
            };
            let mut erb_names: Vec<String> = Vec::new();
            if patch && !views.is_empty() {
                for v in &views {
                    struct ErbCallCollector<'s>(&'s mut Vec<String>);
                    impl<'pr, 's> ruby_prism::Visit<'pr> for ErbCallCollector<'s> {
                        fn visit_call_node(&mut self, n: &ruby_prism::CallNode<'pr>) {
                            let nm = crate::ast_util::cid_str(&n.name());
                            if !nm.is_empty() {
                                self.0.push(nm.to_string());
                                if nm == "new" {
                                    self.0.push("initialize".to_string());
                                }
                            }
                            ruby_prism::visit_call_node(self, n);
                        }
                    }
                    let mut c = ErbCallCollector(&mut erb_names);
                    ruby_prism::Visit::visit(&mut c, &v.result.node());
                }
            }
            let mut sema = Sema::new_with_hints(&files, patch, app_hints)
                .analyze_with_yjit(&erb_names, patch && cfg.yjit_only);
            if is_multi_group && patch && !cfg.yjit_only {
                sema.mark_all_yjit_reachable();
            }
            let codegen_start = Instant::now();
            let prefix =
                key.map(|key| format!("gem_{}", crate::ast_util::fnv1a_hex(&[key.as_bytes()])));
            let split_parts = if key.is_some() {
                (files.len() + views.len()).div_ceil(32).max(1)
            } else {
                cfg.split_parts
            };
            let mut cg = Codegen::new(
                &sema,
                &views,
                CodegenOptions {
                    split_parts,
                    mode: cfg.mode,
                    disallow_eval: cfg.disallow_eval,
                    sealed_builtins: cfg.sealed_builtins,
                    bundle_name: cfg.bundle_name.clone(),
                    rails_app_dir: cfg.rails_app_dir.clone(),
                    entry_file_id: 0,
                    type_hints: app_hints,
                    schema_columns: app_schema_cols,
                },
            );
            let group_parts = cg.generate_parts(&work_dir, prefix.as_deref())?;
            if key.is_none() {
                cg.active_parts.extend(
                    parts
                        .iter()
                        .map(|p: &crate::codegen::CodegenPart| p.bucket.clone()),
                );
                main = cg.write_main_crate(&work_dir)?;
            }
            parts.extend(group_parts);
            codegen_time += codegen_start.elapsed();
            st.merge(sema.stats);
        }
        let t_gen = Instant::now();

        let (rt_rlib, rt_deps) = find_rubun_rt_paths()?;
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
        let cache_root_path = cfg.cache_dir.as_ref().map(PathBuf::from);
        let tc_meta = load_or_compute_toolchain_meta(
            cache_root_path.as_deref(),
            &rustc,
            &cfg.opt_level,
            &cfg.target_cpu,
            &rt_rlib,
        )?;
        let ruby_info = tc_meta.ruby_info;

        let cpu_flag = if cfg.target_cpu.is_empty() || cfg.target_cpu == "generic" {
            None
        } else {
            Some(format!("-Ctarget-cpu={}", cfg.target_cpu))
        };

        // 1. Optional content-addressed cache setup (same full -O 3 production output!)
        let cache_parts_dir: Option<(PathBuf, String)> = if let Some(ref cdir) = cache_root_path {
            let parts_dir = cdir.join("parts");
            fs::create_dir_all(&parts_dir).map_err(|e| e.to_string())?;
            Some((parts_dir, tc_meta.tc_key.clone()))
        } else {
            None
        };

        let cache_hits = AtomicUsize::new(0);
        let cache_misses = AtomicUsize::new(0);
        let parts_total = parts.len();
        let gem_parts = parts.iter().filter(|p| p.is_gem).count();
        let gem_hits = AtomicUsize::new(0);

        // 2. Compile part_*.rs in PARALLEL using rayon (skipping cache hits!)
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(cfg.jobs.max(1))
            .build()
            .map_err(|e| e.to_string())?;

        let part_rlibs: Result<Vec<(String, PathBuf, String)>, String> = pool.install(|| {
            parts
                .par_iter()
                .map(|part| {
                    let crate_name = part.crate_name.clone();
                    if let Some((ref parts_dir, ref tc_key)) = cache_parts_dir {
                        let mut h = Sha256::new();
                        h.update(tc_key.as_bytes());
                        h.update(b"\ncrate=");
                        h.update(crate_name.as_bytes());
                        h.update(b"\n");
                        h.update(part.source.as_bytes());
                        let digest = h.finish_hex();
                        let cached_rlib = parts_dir.join(format!("lib{}.rlib", digest));
                        if cached_rlib.is_file() {
                            if part.is_gem {
                                gem_hits.fetch_add(1, Ordering::Relaxed);
                            }
                            cache_hits.fetch_add(1, Ordering::Relaxed);
                            if cfg.verbose {
                                eprintln!("  CACHE HIT part_{}.rs ({})", part.bucket, &digest[..12]);
                            }
                            return Ok((crate_name, cached_rlib, digest));
                        }
                        cache_misses.fetch_add(1, Ordering::Relaxed);
                        if cfg.verbose {
                            eprintln!("  RUSTC part_{}.rs (miss {})", part.bucket, &digest[..12]);
                        }
                        let tmp_rlib = parts_dir.join(format!(
                            "lib{}.tmp.{}.{}.rlib",
                            digest,
                            std::process::id(),
                            part.bucket
                        ));
                        let mut pargs: Vec<String> = vec![
                            "--edition=2021".to_string(),
                            "--crate-type=rlib".to_string(),
                            format!("--crate-name={}", crate_name),
                            "-Awarnings".to_string(),
                            format!("-Copt-level={}", cfg.opt_level),
                            "-Cpanic=abort".to_string(),
                            "-Ccodegen-units=1".to_string(),
                        ];
                        if let Some(ref cf) = cpu_flag {
                            pargs.push(cf.clone());
                        }
                        pargs.extend([
                            "-L".to_string(),
                            format!("dependency={}", rt_deps.display()),
                            "-L".to_string(),
                            format!("dependency={}", rt_rlib.parent().unwrap_or(&rt_deps).display()),
                            "--extern".to_string(),
                            format!("rubun_rt={}", rt_rlib.display()),
                            part.path.clone(),
                            "-o".to_string(),
                            tmp_rlib.to_string_lossy().into_owned(),
                        ]);
                        let prefs: Vec<&str> = pargs.iter().map(|s| s.as_str()).collect();
                        if let Err(e) = run_rustc(&rustc, &prefs) {
                            let _ = fs::remove_file(&tmp_rlib);
                            return Err(e);
                        }
                        if let Err(e) = fs::rename(&tmp_rlib, &cached_rlib) {
                            let _ = fs::remove_file(&tmp_rlib);
                            if !cached_rlib.is_file() {
                                return Err(format!("Failed storing cache entry {}: {}", cached_rlib.display(), e));
                            }
                        }
                        return Ok((crate_name, cached_rlib, digest));
                    }

                    let out_rlib = work_dir.join(format!("lib{}.rlib", crate_name));
                    if cfg.verbose {
                        eprintln!("  RUSTC part_{}.rs", part.bucket);
                    }
                    let mut pargs: Vec<String> = vec![
                        "--edition=2021".to_string(),
                        "--crate-type=rlib".to_string(),
                        format!("--crate-name={}", crate_name),
                        "-Awarnings".to_string(),
                        format!("-Copt-level={}", cfg.opt_level),
                        "-Cpanic=abort".to_string(),
                        "-Ccodegen-units=1".to_string(),
                    ];
                    if let Some(ref cf) = cpu_flag {
                        pargs.push(cf.clone());
                    }
                    pargs.extend([
                        "-L".to_string(),
                        format!("dependency={}", rt_deps.display()),
                        "-L".to_string(),
                        format!("dependency={}", rt_rlib.parent().unwrap_or(&rt_deps).display()),
                        "--extern".to_string(),
                        format!("rubun_rt={}", rt_rlib.display()),
                        part.path.clone(),
                        "-o".to_string(),
                        out_rlib.to_string_lossy().into_owned(),
                    ]);
                    let prefs: Vec<&str> = pargs.iter().map(|s| s.as_str()).collect();
                    run_rustc(&rustc, &prefs)?;
                    Ok((crate_name, out_rlib, String::new()))
                })
                .collect()
        });
        let part_rlibs = part_rlibs?;
        let t_rustc = Instant::now();

        // 3. Compile & Link rubun_main.rs -> final native Mach-O/ELF binary or .bundle/.so!
        let out_path = PathBuf::from(&cfg.output);
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        if cfg.verbose {
            eprintln!("  LINK {}", cfg.output);
        }

        let is_macos = ruby_info.host_os.contains("darwin");
        let is_linux = ruby_info.host_os.contains("linux");
        let mut linker_args: Vec<String> = if is_linux {
            detect_fast_linux_linker(&cfg.linker, &tc_meta.sysroot, &tc_meta.host_triple)
        } else if !cfg.linker.is_empty() && cfg.linker != "default" && cfg.linker != "auto" {
            vec![format!("-Clink-arg=-fuse-ld={}", cfg.linker)]
        } else {
            Vec::new()
        };

        if is_linux && cfg.mode == BuildMode::PatchBundle {
            // Cross-part symbols have been resolved at link time. Ruby only
            // looks up the extension entry point from the dynamic symbol table.
            linker_args.push("-Clink-arg=-Wl,--exclude-libs,ALL".to_owned());
        } else if is_macos && matches!(cfg.mode, BuildMode::Bundle | BuildMode::PatchBundle) {
            // Export only the Ruby extension init symbol on macOS, hiding
            // thousands of internal compiled-method symbols from dyld.
            linker_args.push(format!("-Clink-arg=-Wl,-exported_symbol,_Init_{}", cfg.bundle_name));
        }

        // 3a. Optional final-bundle cache hit inside --cache-dir (0ms link when unchanged!)
        let cached_bundle_path: Option<PathBuf> = if let Some(ref cdir) = cache_root_path {
            let main_bytes = fs::read(&main).map_err(|e| e.to_string())?;
            let mut bh = Sha256::new();
            bh.update(b"rubun-bundle-v3\n");
            bh.update(tc_meta.tc_key.as_bytes());
            bh.update(format!("\nmode={:?}\njemalloc={}\n", cfg.mode, cfg.jemalloc).as_bytes());
            bh.update(format!("ruby={}|{}|{}\n", ruby_info.libdir, ruby_info.ruby_so, ruby_info.enable_shared).as_bytes());
            for la in &linker_args {
                bh.update(la.as_bytes());
                bh.update(b"\n");
            }
            for (cname, _, dig) in &part_rlibs {
                bh.update(cname.as_bytes());
                bh.update(b"=");
                bh.update(dig.as_bytes());
                bh.update(b"\n");
            }
            bh.update(&main_bytes);
            let bdig = bh.finish_hex();
            let bdir = cdir.join("bundles");
            let _ = fs::create_dir_all(&bdir);
            let ext = out_path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or(if is_macos { "bundle" } else { "so" });
            Some(bdir.join(format!("b_{}.{}", bdig, ext)))
        } else {
            None
        };

        let mut bundle_cache_hit = false;
        if let Some(ref cbp) = cached_bundle_path {
            if cbp.is_file() {
                if fs::copy(cbp, &out_path).is_ok() {
                    bundle_cache_hit = true;
                }
            }
        }

        if !bundle_cache_hit {
            let mut args: Vec<String> = vec![
                "--edition=2021".to_string(),
                "-Awarnings".to_string(),
                format!("-Copt-level={}", cfg.opt_level),
                "-Cpanic=abort".to_string(),
                "-Ccodegen-units=1".to_string(),
                if is_linux && matches!(cfg.mode, BuildMode::Bundle | BuildMode::PatchBundle) {
                    "-Cstrip=symbols".to_string()
                } else {
                    "-Cstrip=debuginfo".to_string()
                },
            ];
            if let Some(ref cf) = cpu_flag {
                args.push(cf.clone());
            }
            args.extend([
                "-L".to_string(),
                format!("dependency={}", rt_deps.display()),
                "-L".to_string(),
                format!("dependency={}", rt_rlib.parent().unwrap_or(&rt_deps).display()),
                "-L".to_string(),
                format!("dependency={}", work_dir.display()),
                "-L".to_string(),
                format!("native={}", ruby_info.libdir),
                "--extern".to_string(),
                format!("rubun_rt={}", rt_rlib.display()),
            ]);
            args.extend(linker_args);

            for (cname, rlib, _) in &part_rlibs {
                args.push("--extern".to_string());
                args.push(format!("{}={}", cname, rlib.display()));
            }

            let ruby_link_flag = if ruby_info.enable_shared {
                format!("-l{}", ruby_info.ruby_so)
            } else {
                format!("-lstatic={}-static", ruby_info.ruby_so)
            };

            match cfg.mode {
                BuildMode::Standalone | BuildMode::RailsTest | BuildMode::RailsServer => {
                    args.push("--crate-type=bin".to_string());
                    args.push(ruby_link_flag);
                    args.push(format!("-Clink-arg=-Wl,-rpath,{}", ruby_info.libdir));
                    if is_linux {
                        args.push("-Clink-arg=-Wl,--export-dynamic".to_string());
                    }
                }
                BuildMode::Bundle | BuildMode::PatchBundle => {
                    args.push("--crate-type=cdylib".to_string());
                    if ruby_info.enable_shared {
                        args.push(ruby_link_flag);
                        args.push(format!("-Clink-arg=-Wl,-rpath,{}", ruby_info.libdir));
                    }
                    if is_macos {
                        args.push("-Clink-arg=-Wl,-undefined,dynamic_lookup".to_string());
                    }
                }
            }

            if cfg.jemalloc {
                if let Some(jm) = find_jemalloc_libdir() {
                    args.push(format!("-Lnative={}", jm.display()));
                    args.push("-ljemalloc".to_string());
                    args.push(format!("-Clink-arg=-Wl,-rpath,{}", jm.display()));
                }
            }

            args.push(main);
            args.push("-o".to_string());
            args.push(cfg.output.clone());

            let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            run_rustc(&rustc, &arg_refs)?;

            if let Some(ref cbp) = cached_bundle_path {
                let tmp = cbp.with_extension(format!("tmp.{}", std::process::id()));
                if fs::copy(&out_path, &tmp).is_ok() {
                    if fs::rename(&tmp, cbp).is_err() {
                        let _ = fs::remove_file(&tmp);
                    }
                }
            }
        }
        let t_link = Instant::now();

        let aot = st.aot_fixed + st.aot_vararg + st.aot_cruby_frame + st.aot_memo_ivar;
        let pct = if st.total_methods > 0 {
            100.0 * (aot as f64) / (st.total_methods as f64)
        } else {
            100.0
        };
        let size_kb = fs::metadata(&cfg.output)
            .map(|m| m.len() as f64 / 1024.0)
            .unwrap_or(0.0);

        Ok(BuildStats {
            output: cfg.output.clone(),
            files: files_count,
            erb_templates: views_count,
            total_methods: st.total_methods,
            aot_methods: aot,
            aot_pct: pct,
            aot_fixed: st.aot_fixed,
            aot_vararg: st.aot_vararg,
            aot_cruby_frame: st.aot_cruby_frame,
            aot_dual_entry: st.aot_dual_entry,
            aot_memo_ivar: st.aot_memo_ivar,
            unboxed_int_fns: st.unboxed_int_fns,
            yarv_fallback: st.yarv_fallback,
            fallback_reasons: st.fallback_reasons.clone(),
            cache_enabled: cache_parts_dir.is_some(),
            cache_hits: cache_hits.load(Ordering::Relaxed),
            cache_misses: cache_misses.load(Ordering::Relaxed),
            parts_total,
            gem_parts,
            gem_hits: gem_hits.load(Ordering::Relaxed),
            sema_ms: (t_gen - t0 - codegen_time).as_secs_f64() * 1000.0,
            codegen_ms: codegen_time.as_secs_f64() * 1000.0,
            rustc_ms: (t_rustc - t_gen).as_secs_f64() * 1000.0,
            link_ms: (t_link - t_rustc).as_secs_f64() * 1000.0,
            total_ms: (t_link - t0).as_secs_f64() * 1000.0,
            size_kb,
        })
    })();

    if cfg.keep_rs.is_none() {
        let _ = fs::remove_dir_all(&work_dir);
    }
    result
}

fn run_rustc(rustc: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(rustc)
        .args(args)
        .output()
        .map_err(|e| format!("Failed spawning {}: {}", rustc, e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "rustc failed (exit {:?}):\n{}\n{}",
            out.status.code(),
            stderr,
            stdout
        ));
    }
    Ok(())
}
