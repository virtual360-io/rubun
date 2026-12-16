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
use libc::{c_char, c_int, c_void};
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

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
    install_sqlite_conn_pool(m_rubun);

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

/* ============================================================================
 * POSIX-Inode-Verified, Fork-Safe SQLite3::Database Connection Recycler
 *
 * Avoids repeating SQLite file-open + WAL -shm mmap initialization (~350us) on
 * short-lived filesystem SQLite3::Database handles while preserving strict
 * semantic safety:
 *   - Verifies POSIX (st_dev, st_ino) on every checkout so deleted/replaced DB
 *     files never reuse stale handles.
 *   - Discards inherited handles across fork() (checks libc::getpid()).
 *   - Refuses pooling on :memory:, file: URIs, custom functions/collations/
 *     aggregators/traces/busy_handlers/extensions, open transactions, or
 *     TEMP/ATTACH/DETACH SQL statements.
 *   - Resets authorizer, results_as_hash, and busy_timeout on checkin, reports
 *     `closed? == true` while parked, drains matching paths on FileUtils.rm_rf,
 *     and closes all parked handles at process exit.
 * Opt-out: RUBUN_DISABLE_SQLITE_POOL=1.
 * ============================================================================ */

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: i64,
    mode: u32,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

struct ParkedSqlite {
    path: String,
    readonly: bool,
    ident: FileIdentity,
    pid: i32,
    db: VALUE,
    pin_slot: usize,
}

const SQ3_POOL_MAX: usize = 8;
const SQ3_POOL_PER_KEY: usize = 2;
static SQ3_POOL: Mutex<Vec<ParkedSqlite>> = Mutex::new(Vec::new());
static SQ3_POOL_LEN: AtomicUsize = AtomicUsize::new(0);
static mut SQ3_PIN_ARY: VALUE = QNIL;
static mut SQ3_PIN_USED: u8 = 0;
static mut ID_SQ3_ORIG_CLOSE: ID = 0;

unsafe fn sq3_pin_alloc(db: VALUE) -> Option<usize> {
    if nil_p(SQ3_PIN_ARY) {
        SQ3_PIN_ARY = rb_ary_new_capa(SQ3_POOL_MAX as libc::c_long);
        for _ in 0..SQ3_POOL_MAX {
            rb_ary_push(SQ3_PIN_ARY, QNIL);
        }
        rb_gc_register_mark_object(SQ3_PIN_ARY);
    }
    for slot in 0..SQ3_POOL_MAX {
        if (SQ3_PIN_USED & (1u8 << slot)) == 0 {
            SQ3_PIN_USED |= 1u8 << slot;
            rb_ary_store(SQ3_PIN_ARY, slot as libc::c_long, db);
            return Some(slot);
        }
    }
    None
}

unsafe fn sq3_pin_free(slot: usize) {
    if slot < SQ3_POOL_MAX {
        SQ3_PIN_USED &= !(1u8 << slot);
        if !nil_p(SQ3_PIN_ARY) {
            rb_ary_store(SQ3_PIN_ARY, slot as libc::c_long, QNIL);
        }
    }
}

#[inline]
unsafe fn stat_file_ident(path_bytes: &[u8]) -> Option<FileIdentity> {
    if path_bytes.is_empty() || path_bytes.contains(&0) {
        return None;
    }
    let mut cbuf = Vec::with_capacity(path_bytes.len() + 1);
    cbuf.extend_from_slice(path_bytes);
    cbuf.push(0);
    let mut st: libc::stat = std::mem::zeroed();
    if libc::stat(cbuf.as_ptr() as *const c_char, &mut st) != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    Some(FileIdentity {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        size: st.st_size as i64,
        mode: st.st_mode as u32,
        mtime_sec: st.st_mtime as i64,
        mtime_nsec: st.st_mtime_nsec as i64,
        ctime_sec: st.st_ctime as i64,
        ctime_nsec: st.st_ctime_nsec as i64,
    })
}

unsafe fn real_close_db(db: VALUE) {
    if !nil_p(db) && ID_SQ3_ORIG_CLOSE != 0 {
        let mut state: c_int = 0;
        unsafe extern "C" fn cb(v: VALUE) -> VALUE {
            rb_funcallv(v, ID_SQ3_ORIG_CLOSE, 0, ptr::null())
        }
        rb_protect(cb, db, &mut state);
        if state != 0 {
            rb_set_errinfo(QNIL);
        }
    }
}

pub unsafe fn drain_pool_for_prefix(prefix_bytes: &[u8]) {
    if SQ3_POOL_LEN.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Ok(prefix) = std::str::from_utf8(prefix_bytes) else {
        return;
    };
    if prefix.is_empty() {
        return;
    }
    let pid = libc::getpid();
    let mut to_close = Vec::new();
    {
        let mut pool = SQ3_POOL.lock().unwrap();
        let mut i = 0;
        while i < pool.len() {
            let matches = pool[i].pid != pid
                || pool[i].path == prefix
                || pool[i].path.starts_with(prefix);
            if matches {
                let item = pool.remove(i);
                sq3_pin_free(item.pin_slot);
                if item.pid == pid {
                    to_close.push(item.db);
                }
            } else {
                i += 1;
            }
        }
        SQ3_POOL_LEN.store(pool.len(), Ordering::Relaxed);
    }
    for db in to_close {
        real_close_db(db);
    }
}

unsafe extern "C" fn rubun_sq3_checkout(_self: VALUE, path_v: VALUE, ro_v: VALUE) -> VALUE {
    if SQ3_POOL_LEN.load(Ordering::Relaxed) == 0 || !exact_str_p(path_v) {
        return QNIL;
    }
    let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
    let Ok(path_s) = std::str::from_utf8(pb) else {
        return QNIL;
    };
    let ro = rtest(ro_v);
    let cur_ident = stat_file_ident(pb);
    let pid = libc::getpid();
    let mut stale_to_close = Vec::new();
    let mut hit: VALUE = QNIL;
    {
        let mut pool = SQ3_POOL.lock().unwrap();
        let mut i = 0;
        while i < pool.len() {
            if pool[i].pid != pid {
                let old = pool.remove(i);
                sq3_pin_free(old.pin_slot);
                continue;
            }
            if pool[i].path == path_s {
                let valid = cur_ident.is_some_and(|ci| pool[i].ident == ci);
                if !valid {
                    let old = pool.remove(i);
                    sq3_pin_free(old.pin_slot);
                    stale_to_close.push(old.db);
                    continue;
                }
                if nil_p(hit) && pool[i].readonly == ro {
                    let item = pool.remove(i);
                    sq3_pin_free(item.pin_slot);
                    hit = item.db;
                    continue;
                }
            }
            i += 1;
        }
        SQ3_POOL_LEN.store(pool.len(), Ordering::Relaxed);
    }
    for db in stale_to_close {
        real_close_db(db);
    }
    hit
}

unsafe extern "C" fn rubun_sq3_checkin(_self: VALUE, db: VALUE, path_v: VALUE, ro_v: VALUE) -> VALUE {
    if !exact_str_p(path_v) || nil_p(db) {
        return QFALSE;
    }
    let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
    let Ok(path_s) = std::str::from_utf8(pb) else {
        return QFALSE;
    };
    let Some(ident) = stat_file_ident(pb) else {
        return QFALSE;
    };
    let ro = rtest(ro_v);
    let pid = libc::getpid();
    let mut evicted = Vec::new();
    {
        let mut pool = SQ3_POOL.lock().unwrap();
        // Drop any forked parent entries first
        let mut idx = 0;
        while idx < pool.len() {
            if pool[idx].pid != pid {
                let old = pool.remove(idx);
                sq3_pin_free(old.pin_slot);
            } else {
                idx += 1;
            }
        }
        let same_key = pool
            .iter()
            .filter(|e| e.ident.dev == ident.dev && e.ident.ino == ident.ino && e.readonly == ro)
            .count();
        if same_key >= SQ3_POOL_PER_KEY {
            return QFALSE;
        }
        while pool.len() >= SQ3_POOL_MAX {
            let old = pool.remove(0);
            sq3_pin_free(old.pin_slot);
            evicted.push(old.db);
        }
        let Some(pin_slot) = sq3_pin_alloc(db) else {
            return QFALSE;
        };
        pool.push(ParkedSqlite {
            path: path_s.to_string(),
            readonly: ro,
            ident,
            pid,
            db,
            pin_slot,
        });
        SQ3_POOL_LEN.store(pool.len(), Ordering::Relaxed);
    }
    for old in evicted {
        real_close_db(old);
    }
    QTRUE
}

unsafe extern "C" fn rubun_sq3_drain_all(_self: VALUE) -> VALUE {
    let pid = libc::getpid();
    let mut to_close = Vec::new();
    {
        let mut pool = SQ3_POOL.lock().unwrap();
        for item in pool.drain(..) {
            sq3_pin_free(item.pin_slot);
            if item.pid == pid {
                to_close.push(item.db);
            }
        }
        SQ3_POOL_LEN.store(0, Ordering::Relaxed);
    }
    for db in to_close {
        real_close_db(db);
    }
    QNIL
}

unsafe extern "C" fn rubun_sq3_drain_path(_self: VALUE, path_v: VALUE) -> VALUE {
    if exact_str_p(path_v) {
        let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
        drain_pool_for_prefix(pb);
    }
    QNIL
}

unsafe extern "C" fn rubun_sq3_sql_is_dirty(_self: VALUE, sql_v: VALUE) -> VALUE {
    if !exact_str_p(sql_v) {
        return QFALSE;
    }
    let bytes = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
    let len = bytes.len();
    if len < 4 {
        return QFALSE;
    }
    // Scan ASCII words case-insensitively. Any DDL/DML/transaction/TEMP/ATTACH/DETACH
    // or connection-scoped PRAGMA assignment marks the connection dirty so write/DDL
    // connections close immediately (flushing/checkpointing WAL) and only clean read
    // connections are recycled.
    let mut i = 0usize;
    let mut has_pragma = false;
    let mut has_eq = false;
    let mut pragma_safe = false;
    while i < len {
        let b = bytes[i];
        if b == b'=' {
            has_eq = true;
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let w = &bytes[start..i];
            match w.len() {
                4 if w.eq_ignore_ascii_case(b"temp") || w.eq_ignore_ascii_case(b"drop") => {
                    return QTRUE;
                }
                5 if w.eq_ignore_ascii_case(b"alter") || w.eq_ignore_ascii_case(b"begin") => {
                    return QTRUE;
                }
                6 if w.eq_ignore_ascii_case(b"insert")
                    || w.eq_ignore_ascii_case(b"update")
                    || w.eq_ignore_ascii_case(b"delete")
                    || w.eq_ignore_ascii_case(b"create")
                    || w.eq_ignore_ascii_case(b"vacuum")
                    || w.eq_ignore_ascii_case(b"commit")
                    || w.eq_ignore_ascii_case(b"attach")
                    || w.eq_ignore_ascii_case(b"detach") =>
                {
                    return QTRUE;
                }
                6 if w.eq_ignore_ascii_case(b"pragma") => {
                    has_pragma = true;
                }
                7 if w.eq_ignore_ascii_case(b"replace")
                    || w.eq_ignore_ascii_case(b"reindex")
                    || w.eq_ignore_ascii_case(b"analyze")
                    || w.eq_ignore_ascii_case(b"release") =>
                {
                    return QTRUE;
                }
                8 if w.eq_ignore_ascii_case(b"rollback") => return QTRUE,
                9 if w.eq_ignore_ascii_case(b"temporary")
                    || w.eq_ignore_ascii_case(b"savepoint") =>
                {
                    return QTRUE;
                }
                12 if has_pragma
                    && (w.eq_ignore_ascii_case(b"journal_mode")
                        || w.eq_ignore_ascii_case(b"busy_timeout")) =>
                {
                    pragma_safe = true;
                }
                _ => {}
            }
        } else {
            i += 1;
        }
    }
    if has_pragma && has_eq && !pragma_safe {
        return QTRUE;
    }
    QFALSE
}

unsafe fn install_sqlite_conn_pool(m_rubun: VALUE) {
    if std::env::var_os("RUBUN_DISABLE_SQLITE_POOL").is_some() {
        return;
    }
    ID_SQ3_ORIG_CLOSE = rb_intern(c"_rubun_sq3_real_close!".as_ptr());
    rb_define_singleton_method(m_rubun, c"__sq3_checkout".as_ptr(), rubun_sq3_checkout as *const c_void, 2);
    rb_define_singleton_method(m_rubun, c"__sq3_checkin".as_ptr(), rubun_sq3_checkin as *const c_void, 3);
    rb_define_singleton_method(m_rubun, c"__sq3_drain_all".as_ptr(), rubun_sq3_drain_all as *const c_void, 0);
    rb_define_singleton_method(m_rubun, c"__sq3_drain_path".as_ptr(), rubun_sq3_drain_path as *const c_void, 1);
    rb_define_singleton_method(m_rubun, c"__sq3_sql_is_dirty".as_ptr(), rubun_sq3_sql_is_dirty as *const c_void, 1);

    rb_eval_string(
        cr#"if defined?(::SQLite3::Database) && !defined?(::Rubun::SqlitePoolInstalled)
  ::Rubun.const_set(:SqlitePoolInstalled, true)

  # Extended ONLY onto short-lived poolable SQLite3::Database instances created via
  # SQLite3::Database.new(path[, readonly:, results_as_hash:]).
  # Long-lived connections (e.g. ActiveRecord pool connections opened with flags:)
  # are never extended and incur zero wrapper overhead.
  module ::Rubun::SqlitePooledInstance
    def closed?
      return true if @__rubun_sq3_pooled
      super
    end

    def authorizer=(val)
      @__rubun_sq3_auth_set = !val.nil?
      super
    end

    def _rubun_sq3_real_close!
      @__rubun_sq3_pooled = false
      @__rubun_sq3_dirty = true
      close
    end

    ruby2_keywords def execute(sql, *args, &block)
      raise ::ArgumentError, "prepare called on a closed database" if @__rubun_sq3_pooled
      if !@__rubun_sq3_dirty && sql.is_a?(String) && ::Rubun.__sq3_sql_is_dirty(sql)
        @__rubun_sq3_dirty = true
      end
      super
    end

    def prepare(sql, &block)
      raise ::ArgumentError, "prepare called on a closed database" if @__rubun_sq3_pooled
      if !@__rubun_sq3_dirty && sql.is_a?(String) && ::Rubun.__sq3_sql_is_dirty(sql)
        @__rubun_sq3_dirty = true
      end
      super
    end

    ruby2_keywords def execute_batch(sql, *args, &block)
      raise ::ArgumentError, "prepare called on a closed database" if @__rubun_sq3_pooled
      @__rubun_sq3_dirty = true
      super
    end

    ruby2_keywords def execute_batch2(sql, *args, &block)
      raise ::ArgumentError, "prepare called on a closed database" if @__rubun_sq3_pooled
      @__rubun_sq3_dirty = true
      super
    end

    %i[define_function define_function_with_flags define_aggregator define_aggregator2
       collation trace busy_handler progress_handler statement_timeout=
       extended_result_codes= load_extension enable_load_extension serialize deserialize
       wal_hook update_hook commit_hook rollback_hook].each do |m|
      next unless ::SQLite3::Database.method_defined?(m)
      define_method(m) do |*a, **kw, &b|
        @__rubun_sq3_dirty = true
        kw.empty? ? super(*a, &b) : super(*a, **kw, &b)
      end
    end

    def close
      return nil if @__rubun_sq3_pooled
      if @__rubun_sq3_path && !@__rubun_sq3_dirty && !super_closed_check? && !transaction_active? && total_changes == 0
        begin
          if @__rubun_sq3_auth_set
            self.authorizer = nil
          end
          self.results_as_hash = false if @results_as_hash
          self.busy_timeout = 0
          @__rubun_sq3_pooled = true
          if ::Rubun.__sq3_checkin(self, @__rubun_sq3_path, @__rubun_sq3_ro)
            ::Rubun.__sq3_ensure_unlink_drain!
            return nil
          end
          @__rubun_sq3_pooled = false
        rescue StandardError
          @__rubun_sq3_pooled = false
        end
      end
      super
    end

    private

    def super_closed_check?
      # Temporarily bypass our own closed? override by checking pooled flag is false here
      closed?
    end
  end

  module ::Rubun::SqliteNewPool
    def new(file, *args, **kwargs, &blk)
      if self.equal?(::SQLite3::Database) && args.empty? && file.is_a?(String) &&
         !file.empty? && file != ":memory:" && !file.start_with?("file:")
        poolable_kw = kwargs.empty? ||
          kwargs.keys.all? { |k| k == :readonly || k == :results_as_hash }
        if poolable_kw
          ro = !!kwargs[:readonly]
          db = ::Rubun.__sq3_checkout(file, ro)
          if db
            db.results_as_hash = !!kwargs[:results_as_hash]
            db.instance_variable_set(:@__rubun_sq3_pooled, false)
            db.instance_variable_set(:@__rubun_sq3_dirty, false)
            if blk
              begin
                return yield(db)
              ensure
                db.close
              end
            end
            return db
          end
          db = kwargs.empty? ? super(file) : super(file, **kwargs)
          db.extend(::Rubun::SqlitePooledInstance)
          db.instance_variable_set(:@__rubun_sq3_path, file.dup.freeze)
          db.instance_variable_set(:@__rubun_sq3_ro, ro)
          db.instance_variable_set(:@__rubun_sq3_dirty, false)
          db.instance_variable_set(:@__rubun_sq3_pooled, false)
          if blk
            begin
              return yield(db)
            ensure
              db.close
            end
          end
          return db
        end
      end
      if kwargs.empty?
        super(file, *args, &blk)
      else
        super(file, *args, **kwargs, &blk)
      end
    end
  end
  ::SQLite3::Database.singleton_class.prepend(::Rubun::SqliteNewPool)

  module ::Rubun::FileUnlinkDrain
    def unlink(*paths)
      paths.each { |p| ::Rubun.__sq3_drain_path(p.to_s) if p }
      super
    end
    def delete(*paths)
      paths.each { |p| ::Rubun.__sq3_drain_path(p.to_s) if p }
      super
    end
  end
  ::Rubun.define_singleton_method(:__sq3_ensure_unlink_drain!) do
    return if @__rubun_sq3_unlink_installed
    @__rubun_sq3_unlink_installed = true
    ::File.singleton_class.prepend(::Rubun::FileUnlinkDrain)
  end

  at_exit { ::Rubun.__sq3_drain_all }
end
"#
        .as_ptr(),
    );
}
