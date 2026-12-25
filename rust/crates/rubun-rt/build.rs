use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=csrc/rubun_abi_probe.c");
    println!("cargo:rerun-if-changed=csrc/rubun_ruby_shim.c");
    println!("cargo:rerun-if-changed=csrc/rubun_sqlite_ext.c");
    println!("cargo:rerun-if-env-changed=RUBY");
    println!("cargo:rerun-if-env-changed=RBENV_VERSION");
    println!("cargo:rerun-if-env-changed=CC");

    let ruby_bin = env::var("RUBY").unwrap_or_else(|_| "ruby".to_string());
    let mut cmd = Command::new(&ruby_bin);
    if let Ok(ver) = env::var("RBENV_VERSION") {
        cmd.env("RBENV_VERSION", ver);
    }
    let out = cmd
        .args([
            "-rrbconfig",
            "-e",
            r#"puts [
                RbConfig::CONFIG["libdir"],
                RbConfig::CONFIG["RUBY_SO_NAME"],
                RbConfig::CONFIG["rubyhdrdir"],
                RbConfig::CONFIG["rubyarchhdrdir"],
                RbConfig::CONFIG["CC"] || "cc",
                RbConfig::CONFIG["ENABLE_SHARED"] || "yes",
            ].join("|")"#,
        ])
        .output()
        .expect("failed to query ruby RbConfig");
    assert!(
        out.status.success(),
        "ruby RbConfig query failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8(out.stdout).expect("invalid utf8 from ruby");
    let parts: Vec<&str> = s.trim().split('|').collect();
    assert!(parts.len() >= 6, "unexpected RbConfig output: {}", s);
    let libdir = parts[0];
    let so_name = parts[1];
    let rubyhdrdir = parts[2];
    let rubyarchhdrdir = parts[3];
    let ruby_cc = parts[4].split_whitespace().next().unwrap_or("cc");
    let enable_shared = parts[5];

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // 1. Compile and run C ABI probe against target <ruby.h> -> OUT_DIR/ruby_abi.rs
    let probe_bin = out_dir.join("rubun_abi_probe");
    let cc_bin = env::var("CC").unwrap_or_else(|_| ruby_cc.to_string());
    let probe_compile = Command::new(&cc_bin)
        .args([
            "-O2",
            "-I",
            rubyhdrdir,
            "-I",
            rubyarchhdrdir,
            "csrc/rubun_abi_probe.c",
            "-o",
            probe_bin.to_str().unwrap(),
        ])
        .output()
        .expect("failed to invoke C compiler for rubun_abi_probe.c");
    assert!(
        probe_compile.status.success(),
        "rubun_abi_probe.c compile failed (CC={}):\n{}",
        cc_bin,
        String::from_utf8_lossy(&probe_compile.stderr)
    );

    let probe_run = Command::new(&probe_bin)
        .output()
        .expect("failed to execute rubun_abi_probe");
    assert!(
        probe_run.status.success(),
        "rubun_abi_probe failed:\n{}",
        String::from_utf8_lossy(&probe_run.stderr)
    );
    let abi_rs = out_dir.join("ruby_abi.rs");
    fs::write(&abi_rs, &probe_run.stdout).expect("failed writing ruby_abi.rs");

    // 2. Compile portable C shim against target <ruby.h> -> librubun_ruby_shim.a
    let mut build = cc::Build::new();
    build
        .file("csrc/rubun_ruby_shim.c")
        .include(rubyhdrdir)
        .include(rubyarchhdrdir)
        .opt_level(3)
        .warnings(false);
    build.compile("rubun_ruby_shim");

    // 2b. Compile portable SQLite3 loadable extension (SIMD LIKE) -> OUT_DIR/librubun_sqlite_ext.bin
    let sqlite_ext_out = out_dir.join("librubun_sqlite_ext.bin");
    let mut sq_cmd = Command::new(&cc_bin);
    sq_cmd.args(["-O3", "-fPIC"]);
    if cfg!(target_os = "macos") {
        sq_cmd.arg("-dynamiclib");
    } else {
        sq_cmd.arg("-shared");
    }
    sq_cmd
        .args(["csrc/rubun_sqlite_ext.c", "-o"])
        .arg(&sqlite_ext_out);
    let sq_res = sq_cmd.output();
    match sq_res {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            panic!(
                "csrc/rubun_sqlite_ext.c compile failed (CC={}):\n{}",
                cc_bin,
                String::from_utf8_lossy(&o.stderr)
            );
        }
        Err(e) => {
            panic!("failed to invoke C compiler ({}) for csrc/rubun_sqlite_ext.c: {}", cc_bin, e);
        }
    }

    // 3. Link libruby (works across macOS dylib and Linux .so)
    println!("cargo:rustc-link-search=native={}", libdir);
    if enable_shared == "yes" {
        println!("cargo:rustc-link-lib=dylib={}", so_name);
    } else {
        println!("cargo:rustc-link-lib=static={}-static", so_name);
    }
    if cfg!(target_os = "linux") {
        println!("cargo:rustc-link-lib=dl");
    }
}
