mod ast_util;
mod builder;
mod codegen;
mod codegen_expr;
mod codegen_main;
mod erb;
mod loader;
mod sema;
mod type_hints;

use builder::{build_project, BuildConfig};
use codegen::BuildMode;
use std::collections::BTreeMap;
use std::env;
use std::path::Path;
use std::process;

fn print_help() {
    println!(
        r#"rubun-rs 0.2.0 — Rust + C-Shim Bun-style Ahead-of-Time Compiler for Ruby
Compiles Ruby + Rails ERB via ruby-prism -> Sema -> Rust -> rustc native machine code
against target <ruby.h> ABI (macOS/Linux, ARM64/x86_64, full YARV fallback for eval).

Usage:
  rubun-rs compile <entry.rb> -o <output> [options]
  rubun-rs compile --bundle <entry.rb> -o <out.bundle|.so> [options]
  rubun-rs compile --patch-bundle <file1.rb> [file2.rb ...] -o <out.bundle|.so> [options]
  rubun-rs compile --rails-test <app_dir> <file1.rb> [...] -o <out_bin> [options]
  rubun-rs compile --rails-server <app_dir> <file1.rb> [...] -o <out_bin> [options]

  rubun-rs analyze <gem file.rb> [...]     Print patch-method coverage as JSON without invoking rustc

Options:
  --gem-manifest FILE                    Read gem source lists and ERB directories from JSON
  --gem-group NAME@VERSION=DIR             Compile a gem's lib/app sources and engine views in dedicated crates (repeatable)
  -o, --output PATH                      Output executable or .bundle/.so path
  --bundle                               Build a CRuby .bundle/.so library
  --patch-bundle                         Build a Rails/app AOT method-patching library
  --rails-test DIR                       Build a standalone native test runner for Rails app DIR
  --rails-server DIR                     Build a standalone native HTTP server for Rails app DIR
  --rails-app-dir DIR                    Rails app root for ERB discovery in --patch-bundle mode
  --erb-dir DIR                          Extra ERB view directory to compile AOT (repeatable)
  --all-engine-views                     Auto-discover ERBs in vendor/*/app/{{views,components}} and engines/*
  --type-hints FILE                      Optional tool-agnostic JSON static type hints (RBS / roundhouse --check)
  --bundle-name NAME                     Init_<NAME> symbol for bundle modes
  --disallow-code-generation-from-strings  Raise Rubun::EvalError on runtime eval
  --no-sealed-builtins                   Disable inline sealed built-in fast paths
  --split-parts N                        Split Rust codegen into N parallel crates (default: 8)
  -j, --jobs N                           Parallel rustc jobs (default: CPU/RAM-capped; override with RUBUN_JOBS)
  -O LEVEL                               rustc opt-level (default: 3)
  --target-cpu CPU                       rustc target-cpu (default: native; use 'generic' for portable Docker builds)
  --cache-dir DIR                        Content-addressed incremental .rlib cache directory (exact -O 3 parity)
  --linker LINKER                        Linker override: default, lld, or mold
  --jemalloc                             Link jemalloc allocator
  --keep-rs, --keep-c DIR                Keep generated .rs files in DIR
  --root DIR                             Root directory for relative paths
  --no-stats                             Suppress stats output
  -v, --verbose                          Verbose build output"#
    );
}

fn main() {
    let mut raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() {
        print_help();
        return;
    }

    match raw_args[0].as_str() {
        "-v" | "--version" | "version" => {
            println!(
                "rubun-rs 0.2.0 (100% Rust AOT Ruby + ERB Compiler on CRuby 4.0 + ruby-prism)"
            );
            return;
        }
        "-h" | "--help" | "help" => {
            print_help();
            return;
        }
        "analyze" | "--analyze" => {
            let inputs = if raw_args.get(1).map(String::as_str) == Some("--stdin") {
                serde_json::from_reader(std::io::stdin().lock()).unwrap_or_else(|e| {
                    eprintln!("Invalid JSON source list: {e}");
                    process::exit(1)
                })
            } else {
                raw_args[1..].to_vec()
            };
            match builder::analyze_gem(&inputs) {
                Ok(report) => println!("{report}"),
                Err(error) => {
                    eprintln!("{error}");
                    process::exit(1);
                }
            }
            return;
        }
        "compile" | "build" => {
            raw_args.remove(0);
        }
        _ => {}
    }

    let mut output: Option<String> = None;
    let mut mode = BuildMode::Standalone;
    let mut split_parts: usize = 8;
    let mut jobs: usize = default_jobs();
    let mut opt_level = "3".to_string();
    let mut target_cpu = "native".to_string();
    let mut linker = "default".to_string();
    let mut cache_dir: Option<String> = None;
    let mut disallow_eval = false;
    let mut sealed_builtins = true;
    let mut jemalloc = false;
    let mut keep_rs: Option<String> = None;
    let mut root_dir: Option<String> = None;
    let mut rails_app_dir: Option<String> = None;
    let mut erb_dirs: Vec<String> = Vec::new();
    let mut gem_dirs = BTreeMap::new();
    let mut gem_files = BTreeMap::new();
    let mut excluded_roots = Vec::new();
    let mut all_engine_views = false;
    let mut type_hints_path: Option<String> = None;
    let mut bundle_name: Option<String> = None;
    let mut stats = true;
    let mut verbose = false;
    let mut inputs: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < raw_args.len() {
        let a = &raw_args[i];
        match a.as_str() {
            "-o" | "--output" => {
                i += 1;
                output = raw_args.get(i).cloned();
            }
            "--bundle" => mode = BuildMode::Bundle,
            "--patch-bundle" => mode = BuildMode::PatchBundle,
            "--rails-test" => {
                i += 1;
                mode = BuildMode::RailsTest;
                rails_app_dir = raw_args.get(i).map(|s| expand_path(s));
            }
            "--rails-server" => {
                i += 1;
                mode = BuildMode::RailsServer;
                rails_app_dir = raw_args.get(i).map(|s| expand_path(s));
            }
            "--rails-app" | "--rails-app-dir" => {
                i += 1;
                rails_app_dir = raw_args.get(i).map(|s| expand_path(s));
            }
            "--erb-dir" => {
                i += 1;
                if let Some(d) = raw_args.get(i) {
                    erb_dirs.push(d.clone());
                }
            }
            "--exclude-root" => {
                i += 1;
                let path = raw_args.get(i).unwrap_or_else(|| {
                    eprintln!("Expected --exclude-root DIR");
                    process::exit(1)
                });
                excluded_roots.push(std::path::PathBuf::from(path));
            }
            "--gem-manifest" => {
                #[derive(serde::Deserialize)]
                struct Gem {
                    name: String,
                    version: String,
                    root: String,
                    files: Vec<String>,
                    erb_dirs: Vec<String>,
                }
                i += 1;
                let manifest = raw_args
                    .get(i)
                    .and_then(|p| std::fs::File::open(p).ok())
                    .unwrap_or_else(|| {
                        eprintln!("Expected --gem-manifest FILE");
                        process::exit(1)
                    });
                let gems: Vec<Gem> = serde_json::from_reader(manifest).unwrap_or_else(|e| {
                    eprintln!("Invalid gem manifest: {e}");
                    process::exit(1)
                });
                for gem in gems {
                    let key = format!("{}@{}", gem.name, gem.version);
                    gem_dirs.insert(key.clone(), gem.root);
                    for file in gem.files {
                        gem_files.insert(file.clone(), key.clone());
                        inputs.push(file);
                    }
                    erb_dirs.extend(gem.erb_dirs);
                }
            }
            "--gem-group" => {
                i += 1;
                let (key, dir) = raw_args
                    .get(i)
                    .and_then(|s| s.split_once('='))
                    .filter(|(key, dir)| {
                        key.split_once('@')
                            .is_some_and(|(n, v)| !n.is_empty() && !v.is_empty())
                            && Path::new(dir).is_dir()
                    })
                    .unwrap_or_else(|| {
                        eprintln!("Expected --gem-group NAME@VERSION=existing-directory");
                        process::exit(1)
                    });
                let root = std::path::absolute(dir)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                inputs.extend(
                    loader::gem_ruby_files(Path::new(&root)).unwrap_or_else(|e| {
                        eprintln!("{e}");
                        process::exit(1)
                    }),
                );
                for subdir in ["app/views", "app/components", "views"] {
                    let view_dir = Path::new(&root).join(subdir);
                    if view_dir.is_dir() {
                        erb_dirs.push(view_dir.to_string_lossy().into_owned());
                    }
                }
                if gem_dirs.values().any(|v| v == &root)
                    || gem_dirs.insert(key.to_owned(), root).is_some()
                {
                    eprintln!("Duplicate --gem-group identity or path: {key}");
                    process::exit(1);
                }
            }
            "--all-engine-views" => all_engine_views = true,
            "--type-hints" => {
                i += 1;
                type_hints_path = raw_args.get(i).map(|s| expand_path(s));
            }
            "--bundle-name" => {
                i += 1;
                bundle_name = raw_args.get(i).cloned();
            }
            "--disallow-code-generation-from-strings" => disallow_eval = true,
            "--no-sealed-builtins" => sealed_builtins = false,
            "--split-parts" => {
                i += 1;
                if let Some(v) = raw_args.get(i).and_then(|s| s.parse().ok()) {
                    split_parts = v;
                }
            }
            "-j" | "--jobs" => {
                i += 1;
                if let Some(v) = raw_args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    jobs = v.max(1);
                }
            }
            "-O" => {
                i += 1;
                if let Some(v) = raw_args.get(i) {
                    opt_level = v.clone();
                }
            }
            "--target-cpu" => {
                i += 1;
                if let Some(v) = raw_args.get(i) {
                    target_cpu = v.clone();
                }
            }
            "--cache-dir" => {
                i += 1;
                cache_dir = raw_args.get(i).map(|s| expand_path(s));
            }
            "--linker" => {
                i += 1;
                if let Some(v) = raw_args.get(i) {
                    linker = v.clone();
                }
            }
            "--jemalloc" => jemalloc = true,
            "--keep-rs" | "--keep-c" => {
                i += 1;
                keep_rs = raw_args.get(i).cloned();
            }
            "--root" => {
                i += 1;
                root_dir = raw_args.get(i).cloned();
            }
            "--stats" => stats = true,
            "--no-stats" => stats = false,
            "-v" | "--verbose" => verbose = true,
            s if s.starts_with("-O") && s.len() > 2 => {
                opt_level = s[2..].to_string();
            }
            s if s.starts_with("-j") && s.len() > 2 => {
                if let Ok(v) = s[2..].parse() {
                    jobs = v;
                }
            }
            _ => inputs.push(a.clone()),
        }
        i += 1;
    }

    if !gem_dirs.is_empty()
        && !matches!(
            mode,
            BuildMode::PatchBundle | BuildMode::RailsTest | BuildMode::RailsServer
        )
    {
        eprintln!("--gem-group requires a patch build");
        process::exit(1);
    }
    if inputs.is_empty() && gem_dirs.is_empty() {
        eprintln!("Error: no input Ruby file(s) given.");
        process::exit(1);
    }

    let out_path = output.unwrap_or_else(|| {
        let stem = Path::new(inputs.first().map(String::as_str).unwrap_or("out"))
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("out");
        match mode {
            BuildMode::Standalone | BuildMode::RailsTest | BuildMode::RailsServer => {
                format!("./{}", stem)
            }
            BuildMode::Bundle | BuildMode::PatchBundle => {
                let ext = if cfg!(target_os = "macos") { "bundle" } else { "so" };
                format!("./{}.{}", stem, ext)
            }
        }
    });
    let out_abs = expand_path(&out_path);
    let bname = bundle_name.unwrap_or_else(|| {
        let stem = Path::new(&out_abs)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rubun_aot");
        stem.chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
            .collect()
    });

    let cfg = BuildConfig {
        output: out_abs,
        mode,
        split_parts,
        jobs,
        opt_level,
        target_cpu,
        linker,
        cache_dir,
        disallow_eval,
        sealed_builtins,
        jemalloc,
        keep_rs,
        bundle_name: bname,
        rails_app_dir,
        erb_dirs,
        all_engine_views,
        type_hints_path,
        gem_dirs,
        gem_files,
        excluded_roots,
        root_dir,
        verbose,
    };

    match build_project(&cfg, &inputs) {
        Ok(res) => {
            if stats {
                let erb_note = if res.erb_templates > 0 {
                    format!(" + {} ERB views", res.erb_templates)
                } else {
                    String::new()
                };
                println!(
                    "rubun-rs compiled {} file(s){} -> {} ({:.1} KB) in {:.1} ms",
                    res.files, erb_note, res.output, res.size_kb, res.total_ms
                );
                println!(
                    "  phases: sema={:.1}ms codegen={:.1}ms rustc={:.1}ms link={:.1}ms",
                    res.sema_ms, res.codegen_ms, res.rustc_ms, res.link_ms
                );
                if res.cache_enabled {
                    println!(
                        "  cache: hits={}/{} misses={}",
                        res.cache_hits, res.parts_total, res.cache_misses
                    );
                }
                if res.cache_enabled && res.gem_parts > 0 {
                    println!(
                        "  cache: app hits={}/{} | gem hits={}/{}",
                        res.cache_hits - res.gem_hits,
                        res.parts_total - res.gem_parts,
                        res.gem_hits,
                        res.gem_parts
                    );
                }
                println!(
                    "  methods: {} total | AOT: {} ({:.1}%) [fixed={}, vararg={}, cruby_frame={}, memo_ivar={}, dual_entry={}, unboxed_int={}] | YARV fallback: {}",
                    res.total_methods,
                    res.aot_methods,
                    res.aot_pct,
                    res.aot_fixed,
                    res.aot_vararg,
                    res.aot_cruby_frame,
                    res.aot_memo_ivar,
                    res.aot_dual_entry,
                    res.unboxed_int_fns,
                    res.yarv_fallback
                );
                if res.yarv_fallback > 0 && !res.fallback_reasons.is_empty() {
                    let mut reasons: Vec<(&String, &usize)> = res.fallback_reasons.iter().collect();
                    reasons.sort_by(|a, b| b.1.cmp(a.1));
                    let joined: Vec<String> =
                        reasons.into_iter().map(|(k, v)| format!("{}={}", k, v)).collect();
                    println!("  fallback reasons: {}", joined.join(", "));
                }
            }
        }
        Err(e) => {
            eprintln!("rubun-rs error:\n{}", e);
            process::exit(1);
        }
    }
}

fn expand_path(p: &str) -> String {
    let pb = Path::new(p);
    let abs = if pb.is_absolute() {
        pb.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| Path::new(".").to_path_buf())
            .join(pb)
    };
    std::fs::canonicalize(&abs)
        .unwrap_or(abs)
        .to_string_lossy()
        .into_owned()
}

fn default_jobs() -> usize {
    let env_jobs = env::var("RUBUN_JOBS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok());
    let cpu_cap = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let ram_bytes = detect_host_ram_bytes();
    compute_default_jobs(env_jobs, cpu_cap, ram_bytes)
}

fn compute_default_jobs(
    env_jobs: Option<usize>,
    cpu_cores: usize,
    ram_bytes: Option<u64>,
) -> usize {
    if let Some(j) = env_jobs {
        return j.max(1);
    }
    let cpu_cap = cpu_cores.clamp(1, 8);
    match ram_bytes {
        Some(bytes) => {
            // Large AOT bundles can peak ~2.5-3.5 GB per parallel rustc -O 3 worker;
            // budget ~6 GiB per worker so 16 GiB hosts default to 2 jobs instead of 8.
            let gib = bytes / (1024 * 1024 * 1024);
            let ram_cap = (gib / 6).clamp(1, 8) as usize;
            cpu_cap.min(ram_cap)
        }
        None => cpu_cap,
    }
}

fn detect_host_ram_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        return String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().ok();
    }
    #[cfg(target_os = "linux")]
    {
        let mut limit = None::<u64>;
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                        limit = Some(kb.saturating_mul(1024));
                        break;
                    }
                }
            }
        }
        if let Ok(cg) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
            if let Ok(cg_bytes) = cg.trim().parse::<u64>() {
                limit = Some(match limit {
                    Some(host) => host.min(cg_bytes),
                    None => cg_bytes,
                });
            }
        }
        return limit;
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn default_jobs_caps_by_host_ram() {
        assert_eq!(compute_default_jobs(None, 10, Some(8 * GIB)), 1);
        assert_eq!(compute_default_jobs(None, 10, Some(16 * GIB)), 2);
        assert_eq!(compute_default_jobs(None, 10, Some(24 * GIB)), 4);
        assert_eq!(compute_default_jobs(None, 10, Some(32 * GIB)), 5);
        assert_eq!(compute_default_jobs(None, 16, Some(64 * GIB)), 8);
        assert_eq!(compute_default_jobs(None, 2, Some(64 * GIB)), 2);
        assert_eq!(compute_default_jobs(None, 10, None), 8);
    }

    #[test]
    fn rubun_jobs_env_overrides_ram_cap() {
        assert_eq!(compute_default_jobs(Some(4), 10, Some(16 * GIB)), 4);
        assert_eq!(compute_default_jobs(Some(0), 10, Some(16 * GIB)), 1);
    }

    #[test]
    fn host_ram_detection_succeeds_on_supported_os() {
        let ram = detect_host_ram_bytes();
        assert!(ram.unwrap_or(0) >= GIB, "expected >= 1 GiB host RAM, got {ram:?}");
    }
}
