#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_sqlite.rs — Sanctioned SQLite3 Loadable Extension Installer (SIMD `LIKE`)
 *
 * Embeds the compiled `librubun_sqlite_ext.{dylib,so}` (NEON/SSE2/SWAR ASCII
 * case-insensitive `like` function), extracts it once per binary build into
 * TMPDIR (atomic write + rename), and loads it ONCE at boot via SQLite3's
 * official `enable_load_extension` + `load_extension` API on a probe `:memory:`
 * database. The extension registers `sqlite3_auto_extension` and returns
 * `SQLITE_OK_LOAD_PERMANENTLY`, so every subsequent `SQLite3::Database.new`
 * (including across forked test workers) gets SIMD `LIKE` inside C with zero
 * per-connection `dlopen()` or Ruby wrapper overhead.
 *
 * Automatically no-ops if SQLite3 is not loaded (e.g. PostgreSQL-only apps
 * like PostgreSQL-only apps) or if `RUBUN_DISABLE_SQLITE_LIKE=1` is set.
 * If `PRAGMA case_sensitive_like = ON/1/true` is executed on a connection,
 * falls back cleanly by not interfering or letting SQLite handle it.
 */

use crate::ruby_ffi::*;
use libc::c_void;
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::sync::OnceLock;

static SQLITE_EXT_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/librubun_sqlite_ext.bin"));
static SQLITE_EXT_PATH: OnceLock<Option<String>> = OnceLock::new();

fn materialize_sqlite_ext() -> Option<&'static str> {
    SQLITE_EXT_PATH
        .get_or_init(|| {
            if std::env::var_os("RUBUN_DISABLE_SQLITE_LIKE").is_some() {
                return None;
            }
            if SQLITE_EXT_BYTES.is_empty() {
                return None;
            }
            // Compute fast FNV-1a 64-bit hash of extension bytes so path is content-addressed
            let mut h: u64 = 0xcbf29ce484222325;
            for &b in SQLITE_EXT_BYTES {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
            let tmp = std::env::temp_dir();
            let final_path: PathBuf = tmp.join(format!("rubun_sqlite_ext_{:016x}.{}", h, ext));
            if !final_path.is_file() {
                let stage_path = tmp.join(format!(
                    "rubun_sqlite_ext_{:016x}_{}.tmp",
                    h,
                    std::process::id()
                ));
                if fs::write(&stage_path, SQLITE_EXT_BYTES).is_err() {
                    return None;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&stage_path, fs::Permissions::from_mode(0o755));
                }
                if fs::rename(&stage_path, &final_path).is_err() {
                    let _ = fs::remove_file(&stage_path);
                    if !final_path.is_file() {
                        return None;
                    }
                }
            }
            final_path.to_str().map(|s| s.to_string())
        })
        .as_deref()
}

unsafe extern "C" fn rubun_rb_sqlite_ext_path(_self: VALUE) -> VALUE {
    match materialize_sqlite_ext() {
        Some(p) => rb_utf8_str_new(p.as_ptr() as *const libc::c_char, p.len() as libc::c_long),
        None => QNIL,
    }
}

pub unsafe fn rubun_install_fast_sqlite() {
    static mut INSTALLED: bool = false;
    if INSTALLED {
        return;
    }
    if std::env::var_os("RUBUN_DISABLE_SQLITE_LIKE").is_some() {
        INSTALLED = true;
        return;
    }
    let id_sq3 = rb_intern(c"SQLite3".as_ptr());
    if rb_const_defined_at(rb_cObject, id_sq3) == 0 || !nil_p(rb_autoload_p(rb_cObject, id_sq3)) {
        return;
    }
    let m_sq3 = rb_const_get_at(rb_cObject, id_sq3);
    let id_db = rb_intern(c"Database".as_ptr());
    if !rb_type_p(m_sq3, RUBY_T_MODULE)
        || rb_const_defined_at(m_sq3, id_db) == 0
        || !nil_p(rb_autoload_p(m_sq3, id_db))
    {
        return;
    }
    if materialize_sqlite_ext().is_none() {
        INSTALLED = true;
        return;
    }
    INSTALLED = true;

    let m_rubun = rb_define_module(c"Rubun".as_ptr());
    rb_define_singleton_method(
        m_rubun,
        c"__sqlite_ext_path".as_ptr(),
        rubun_rb_sqlite_ext_path as *const c_void,
        0,
    );

    let _ = ptr::null::<c_void>();
    rb_eval_string(
        cr#"if defined?(::SQLite3::Database) && !defined?(::Rubun::SqliteLikeInstalled)
  ::Rubun.const_set(:SqliteLikeInstalled, true)
  begin
    path = ::Rubun.__sqlite_ext_path
    if path
      # Load ONCE on a throwaway :memory: DB: rubun_sqlite3_like_init registers
      # sqlite3_auto_extension() and returns SQLITE_OK_LOAD_PERMANENTLY so every
      # future SQLite3::Database.new (including across forked workers) gets SIMD
      # LIKE in <1us inside C with zero per-connection dlopen() or Ruby wrapper!
      probe = ::SQLite3::Database.new(":memory:")
      begin
        if probe.respond_to?(:enable_load_extension) && probe.respond_to?(:load_extension)
          probe.enable_load_extension(true)
          probe.load_extension(path, "rubun_sqlite3_like_init")
          probe.enable_load_extension(false)
        end
      ensure
        probe.close rescue nil
      end
      # Also attach to any already-open ActiveRecord SQLite3 pool connections (no ObjectSpace heap scan!)
      if defined?(::ActiveRecord::Base) && ::ActiveRecord::Base.respond_to?(:connection_handler)
        ::ActiveRecord::Base.connection_handler.all_connection_pools.each do |pool|
          conns = pool.instance_variable_get(:@connections) rescue nil
          next unless conns.is_a?(Array)
          conns.each do |ar_conn|
            raw = ar_conn.instance_variable_get(:@raw_connection) rescue nil
            next unless raw.is_a?(::SQLite3::Database) && !(raw.closed? rescue true)
            begin
              raw.enable_load_extension(true)
              raw.load_extension(path, "rubun_sqlite3_like_init")
            rescue StandardError
            ensure
              raw.enable_load_extension(false) rescue nil
            end
          end
        end
      end
    end
  rescue StandardError
  end
end
"#
        .as_ptr(),
    );
}
