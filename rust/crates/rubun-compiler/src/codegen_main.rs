use crate::codegen::{BuildMode, Codegen, PatchEntry};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs;
use std::path::Path;

impl<'a> Codegen<'a> {
    pub fn write_main_crate(&self, out_dir: &Path) -> Result<String, String> {
        let mut m = String::with_capacity(65536);
        let is_bin = matches!(
            self.mode,
            BuildMode::Standalone | BuildMode::RailsTest | BuildMode::RailsServer
        );
        if is_bin {
            m.push_str("#![no_main]\n");
        }
        m.push_str("#![allow(warnings)]\n");
        m.push_str("use rubun_rt::libc::{self, c_char, c_int, c_long, c_void};\n");
        m.push_str("use rubun_rt::*;\n\n");

        for p in &self.active_parts {
            let _ = writeln!(m, "extern crate rubun_part_{};", p);
        }
        m.push('\n');

        if !self.main_externs.is_empty() {
            m.push_str("extern \"C\" {\n");
            for proto in &self.main_externs {
                m.push_str("    ");
                m.push_str(proto);
                m.push('\n');
            }
            m.push_str("}\n\n");
        }

        self.emit_literal_pool_items(&mut m);

        m.push_str("fn rubun_touch_all_parts() {\n");
        for p in &self.active_parts {
            let _ = writeln!(m, "    rubun_part_{}::rubun_touch_part_{}();", p, p);
        }
        m.push_str("}\n\n");
        m.push_str("unsafe fn rubun_eprint_bytes(b: &[u8]) {\n");
        m.push_str("    let _ = libc::write(2, b.as_ptr() as *const c_void, b.len());\n");
        m.push_str("}\n");
        m.push_str("unsafe fn rubun_eprint_cstr(s: *const c_char) {\n");
        m.push_str("    if !s.is_null() {\n");
        m.push_str("        let _ = libc::write(2, s as *const c_void, libc::strlen(s));\n");
        m.push_str("    }\n");
        m.push_str("}\n\n");

        match self.mode {
            BuildMode::Standalone => self.write_standalone_main(&mut m),
            BuildMode::Bundle => self.write_bundle_init(&mut m),
            BuildMode::PatchBundle => self.write_patch_bundle_init(&mut m),
            BuildMode::RailsTest => self.write_rails_test_main(&mut m),
            BuildMode::RailsServer => self.write_rails_server_main(&mut m),
        }

        let path = out_dir.join("rubun_main.rs");
        fs::write(&path, m).map_err(|e| e.to_string())?;
        Ok(path.to_string_lossy().into_owned())
    }

    fn write_standalone_main(&self, m: &mut String) {
        let entry_sym = self.file_sym(self.entry_file_id);
        let _ = writeln!(
            m,
            r#"unsafe extern "C" fn rubun_boot_body(_arg: VALUE) -> VALUE {{
    rubun_file_{entry}_init();
    QNIL
}}

#[no_mangle]
pub unsafe extern "C" fn main(mut argc: c_int, mut argv: *mut *mut c_char) -> c_int {{
    rubun_touch_all_parts();
    ruby_sysinit(&mut argc, &mut argv);
    let mut stack_anchor: VALUE = 0;
    ruby_init_stack(&mut stack_anchor);
    ruby_init();

    let mut opts: [*mut c_char; 64] = [core::ptr::null_mut(); 64];
    let mut nopts: usize = 0;
    opts[nopts] = *argv; nopts += 1;
    opts[nopts] = b"--disable-yjit\0".as_ptr() as *mut c_char; nopts += 1;
    opts[nopts] = b"-e\0".as_ptr() as *mut c_char; nopts += 1;
    opts[nopts] = b"\0".as_ptr() as *mut c_char; nopts += 1;
    if argc > 1 {{
        opts[nopts] = b"--\0".as_ptr() as *mut c_char; nopts += 1;
        let mut i: c_int = 1;
        while i < argc && nopts < 63 {{
            opts[nopts] = *argv.offset(i as isize);
            nopts += 1;
            i += 1;
        }}
    }}
    let node = ruby_options(nopts as c_int, opts.as_mut_ptr());
    let mut state: c_int = 0;
    if ruby_executable_node(node, &mut state) != 0 {{
        state = ruby_exec_node(node);
    }}
    if state != 0 {{ return ruby_cleanup(state); }}

    rubun_rt_init({disallow}, {sealed});

    state = 0;
    rb_protect(rubun_boot_body, QNIL, &mut state);
    if state != 0 {{
        let exc = rb_errinfo();
        if !nil_p(exc) && !rtest(rb_obj_is_kind_of(exc, rb_eSystemExit)) {{
            let mut cname = rb_class_name(rb_class_of(exc));
            let mut msg = rb_funcallv(exc, rb_intern(b"message\0".as_ptr() as *const c_char), 0, core::ptr::null());
            let cn = rb_string_value_cstr(&mut cname);
            let ms = rb_string_value_cstr(&mut msg);
            rubun_eprint_cstr(cn); rubun_eprint_bytes(b": "); rubun_eprint_cstr(ms); rubun_eprint_bytes(b"\n");
        }}
        return ruby_cleanup(state);
    }}
    ruby_cleanup(0)
}}"#,
            entry = entry_sym,
            disallow = if self.disallow_eval { 1 } else { 0 },
            sealed = if self.sealed_builtins { 1 } else { 0 },
        );
    }

    fn write_bundle_init(&self, m: &mut String) {
        let entry_sym = self.file_sym(self.entry_file_id);
        let _ = writeln!(
            m,
            r#"unsafe extern "C" fn rubun_bundle_boot(_self: VALUE) -> VALUE {{
    rubun_file_{entry}_init();
    QTRUE
}}

#[no_mangle]
pub unsafe extern "C" fn Init_{bname}() {{
    rubun_touch_all_parts();
    rubun_rt_init({disallow}, {sealed});
    let m_rubun = rb_define_module(b"Rubun\0".as_ptr() as *const c_char);
    rb_define_singleton_method(m_rubun, b"boot_aot!\0".as_ptr() as *const c_char, rubun_bundle_boot as *const c_void, 0);
}}"#,
            entry = entry_sym,
            bname = self.bundle_name,
            disallow = if self.disallow_eval { 1 } else { 0 },
            sealed = if self.sealed_builtins { 1 } else { 0 },
        );
    }

    pub fn emit_part_patch_registration(&self, out: &mut String, part: &str, erb_ids: &[usize], is_gem: bool) {
        let mut by_file: BTreeMap<&str, Vec<&PatchEntry>> = BTreeMap::new();
        for e in &self.patch_entries {
            by_file.entry(e.file_path.as_str()).or_default().push(e);
        }

        let mut file_records: Vec<(&str, usize, usize)> = Vec::new();
        let mut group_records: Vec<(&str, &str, String, usize)> = Vec::new();
        let mut grp_idx = 0usize;

        for (file_path, f_entries) in &by_file {
            let start_g = grp_idx;
            let mut by_owner: BTreeMap<&str, Vec<&PatchEntry>> = BTreeMap::new();
            for e in f_entries {
                by_owner.entry(e.owner_path.as_str()).or_default().push(e);
            }
            for (owner_path, g_entries) in by_owner {
                let arr_name = format!("rubun_pe_g_{}", grp_idx);
                let _ = writeln!(
                    out,
                    "static {}: [RubunPatchEntry; {}] = [",
                    arr_name,
                    g_entries.len()
                );
                for e in &g_entries {
                    let kind_i = e.kind as u8;
                    let sing_i = (if e.is_singleton { 1u8 } else { 0u8 })
                        | (if e.yjit_reachable { 2u8 } else { 0u8 });
                    let mid_index = self.id_pool[&e.name];
                    let iv_index = match &e.ivar_name {
                        Some(iv) => self.id_pool[iv].to_string(),
                        None => "u32::MAX".to_string(),
                    };
                    let wrap_v = match &e.wrapper {
                        Some(w) => format!("{} as *const c_void", w),
                        None => "core::ptr::null()".to_string(),
                    };
                    let ffn_v = match &e.fast_fn {
                        Some(f) => format!("{} as *mut c_void", f),
                        None => "core::ptr::null_mut()".to_string(),
                    };
                    let ov_v = match &e.ov_sym {
                        Some(o) => format!("core::ptr::addr_of_mut!({})", o),
                        None => "core::ptr::null_mut()".to_string(),
                    };
                    let _ = writeln!(
                        out,
                        "    RubunPatchEntry {{ kind: {}, is_singleton: {}, cruby_arity: {}, fast_arity: {}, mid_index: {}, ivar_index: {}, wrapper: {}, fast_fn: {}, ov_ptr: {}, line: {} }},",
                        kind_i, sing_i, e.cruby_arity, e.fast_arity, mid_index, iv_index, wrap_v, ffn_v, ov_v, e.line
                    );
                }
                out.push_str("];\n");
                group_records.push((owner_path, file_path, arr_name, g_entries.len()));
                grp_idx += 1;
            }
            file_records.push((file_path, start_g, grp_idx - start_g));
        }

        let num_groups = group_records.len();
        let num_files = file_records.len();
        if num_groups > 0 {
            let _ = writeln!(
                out,
                "\nstatic mut rubun_part_patch_groups: [RubunPatchGroup; {}] = [",
                num_groups
            );
            for (op, fp, an, cnt) in &group_records {
                let _ = writeln!(
                    out,
                    "    RubunPatchGroup {{ owner_path: {}, file_path: {}, entries: {}.as_ptr(), count: {}, patched: 0 }},",
                    Self::rs_cstr(op.as_bytes()),
                    Self::rs_cstr(fp.as_bytes()),
                    an,
                    cnt
                );
            }
            out.push_str("];\n");
        }
        if num_files > 0 {
            let _ = writeln!(
                out,
                "\nstatic mut rubun_part_patch_files: [RubunPatchFile; {}] = [",
                num_files
            );
            for (fp, sg, gc) in &file_records {
                let _ = writeln!(
                    out,
                    "    RubunPatchFile {{ file_path: {}, start_grp: {}, grp_count: {}, done: 0 }},",
                    Self::rs_cstr(fp.as_bytes()),
                    sg,
                    gc
                );
            }
            out.push_str("];\n");
        }

        // Keep the startup code together in the link crate. Calling a registration
        // routine in each part faults in pages of unrelated cold gem code.
        let _ = writeln!(out, "\n#[inline(always)]\npub unsafe fn rubun_register_part_{}_patch() {{", part);
        if num_groups > 0 || num_files > 0 {
            let g_ptr = if num_groups > 0 {
                "rubun_part_patch_groups.as_mut_ptr()"
            } else {
                "core::ptr::null_mut()"
            };
            let f_ptr = if num_files > 0 {
                "rubun_part_patch_files.as_mut_ptr()"
            } else {
                "core::ptr::null_mut()"
            };
            let _ = writeln!(
                out,
                "    rubun_rt_register_patch_part_ex({}, {}, {}, {}, &RUBUN_ID_POOL, {});",
                g_ptr, num_groups, f_ptr, num_files, is_gem
            );
        }
        for &eidx in erb_ids {
            let t = &self.erb_templates[eidx];
            let sk = match &t.strict_keys_csv {
                Some(csv) => Self::rs_cstr(csv.as_bytes()),
                None => "core::ptr::null()".to_string(),
            };
            let _ = writeln!(
                out,
                "    rubun_erb_register_template({}, {}, {}, {}, {} as c_long, {} as c_long, {});",
                Self::rs_cstr(t.rel_path.as_bytes()),
                t.c_name,
                if t.has_strict_locals { 1 } else { 0 },
                sk,
                t.static_bytes,
                t.mtime,
                (if t.uses_yield { 1 } else { 0 }) | (if t.direct_layout_yield { 2 } else { 0 })
            );
        }
        out.push_str("}\n");
    }

    fn write_patch_bundle_init(&self, m: &mut String) {
        m.push_str("unsafe fn rubun_register_all_parts() {\n");
        for p in &self.active_parts {
            let _ = writeln!(m, "    rubun_part_{}::rubun_register_part_{}_patch();", p, p);
        }
        m.push_str("}\n\n");

        m.push_str(
            r#"unsafe extern "C" fn rubun_activate_patch(_self: VALUE) -> VALUE {
    static mut PARTS_READY: bool = false;
    if !PARTS_READY {
        rubun_register_all_parts();
        PARTS_READY = true;
    }
    rubun_rt_activate_patch()
}
"#,
        );

        if self.mode == BuildMode::PatchBundle {
            let app_dir_define = match &self.rails_app_dir {
                Some(ad) => format!(
                    "\n    let id_app_dir = rb_intern(b\"APP_DIR\\0\".as_ptr() as *const c_char);\n    if rb_const_defined_at(m_rubun, id_app_dir) == 0 {{\n        rb_define_const(m_rubun, b\"APP_DIR\\0\".as_ptr() as *const c_char, rb_utf8_str_new_cstr({}));\n    }}",
                    Self::rs_cstr(ad.as_bytes())
                ),
                None => String::new(),
            };
            let _ = writeln!(
                m,
                r#"#[no_mangle]
pub unsafe extern "C" fn Init_{bname}() {{
    rubun_rt_init_deferred({disallow}, {sealed});
    let m_rubun = rb_define_module(b"Rubun\0".as_ptr() as *const c_char);{app_dir_define}
    rb_define_singleton_method(m_rubun, b"activate_aot!\0".as_ptr() as *const c_char, rubun_activate_patch as *const c_void, 0);
}}"#,
                bname = self.bundle_name,
                disallow = if self.disallow_eval { 1 } else { 0 },
                sealed = if self.sealed_builtins { 1 } else { 0 },
                app_dir_define = app_dir_define,
            );
        }
    }

    fn write_rails_test_main(&self, m: &mut String) {
        self.write_patch_bundle_init(m);
        let app_dir = self
            .rails_app_dir
            .clone()
            .unwrap_or_else(|| ".".to_string());
        let boot_rb = r#"ENV['RAILS_ENV'] ||= 'test'
ENV['BUNDLE_GEMFILE'] ||= File.join(::Rubun::APP_DIR, 'Gemfile')
require File.join(::Rubun::APP_DIR, 'test/test_helper')
test_files = []
remaining = []
ARGV.each do |a|
  if !a.start_with?('-') && a.end_with?('.rb') && File.file?(a)
    test_files << File.expand_path(a)
  else
    remaining << a
  end
end
ARGV.replace(remaining)
if test_files.empty?
  test_files = Dir.glob(File.join(::Rubun::APP_DIR, 'test/**/*_test.rb')).sort
end
test_files.each { |f| require f }
ActionController::Base if defined?(ActionController::Base)
ActionController::API  if defined?(ActionController::API)
ActionView::Base       if defined?(ActionView::Base)
ActiveRecord::Base     if defined?(ActiveRecord::Base)
::Rubun.activate_aot!

if defined?(Rails) && Rails.respond_to?(:logger) && Rails.logger
  loggers = Rails.logger.respond_to?(:broadcasts) ? Rails.logger.broadcasts : [Rails.logger]
  loggers.each do |lg|
    dev = lg.instance_variable_get(:@logdev)&.dev
    dev.sync = false if dev.is_a?(File)
  end
end

def Rubun.tune_sqlite_test_conn!
  return unless defined?(ActiveRecord::Base)
  conn = ActiveRecord::Base.connection
  return unless conn.adapter_name.to_s.downcase.include?('sqlite')
  conn.execute('PRAGMA synchronous = OFF')
  conn.execute('PRAGMA temp_store = MEMORY')
  conn.execute('PRAGMA cache_size = -16000')
rescue StandardError
  nil
end

::Rubun.tune_sqlite_test_conn!
"#;

        let test_dir = format!("{}/test", app_dir);
        let lib_dir = format!("{}/lib", app_dir);
        let _ = writeln!(
            m,
            r#"unsafe extern "C" fn rubun_rails_test_boot(_arg: VALUE) -> VALUE {{
    let lp = rb_gv_get(b"$LOAD_PATH\0".as_ptr() as *const c_char);
    rb_ary_unshift(lp, rb_utf8_str_new_cstr({test_dir}));
    rb_ary_unshift(lp, rb_utf8_str_new_cstr({lib_dir}));

    let m_rubun = rb_define_module(b"Rubun\0".as_ptr() as *const c_char);
    rb_define_const(m_rubun, b"APP_DIR\0".as_ptr() as *const c_char, rb_utf8_str_new_cstr({app_dir}));
    rb_define_singleton_method(m_rubun, b"activate_aot!\0".as_ptr() as *const c_char, rubun_activate_patch as *const c_void, 0);

    rb_eval_string({boot_rb});
    QNIL
}}

#[no_mangle]
pub unsafe extern "C" fn main(mut argc: c_int, mut argv: *mut *mut c_char) -> c_int {{
    rubun_touch_all_parts();
    if libc::chdir({app_dir}) != 0 {{
        libc::perror(b"chdir\0".as_ptr() as *const c_char);
        return 1;
    }}
    libc::setenv(b"RUBY_GC_HEAP_INIT_SLOTS\0".as_ptr() as *const c_char, b"500000\0".as_ptr() as *const c_char, 0);
    libc::setenv(b"RUBY_GC_HEAP_FREE_SLOTS\0".as_ptr() as *const c_char, b"150000\0".as_ptr() as *const c_char, 0);
    libc::setenv(b"RUBY_GC_MALLOC_LIMIT\0".as_ptr() as *const c_char, b"67108864\0".as_ptr() as *const c_char, 0);
    libc::setenv(b"RUBY_GC_OLDMALLOC_LIMIT\0".as_ptr() as *const c_char, b"67108864\0".as_ptr() as *const c_char, 0);
    libc::setenv(b"RUBUN_ASYNC_RM_RF\0".as_ptr() as *const c_char, b"1\0".as_ptr() as *const c_char, 0);

    ruby_sysinit(&mut argc, &mut argv);
    let mut stack_anchor: VALUE = 0;
    ruby_init_stack(&mut stack_anchor);
    ruby_init();

    let mut opts: [*mut c_char; 128] = [core::ptr::null_mut(); 128];
    let mut nopts: usize = 0;
    opts[nopts] = *argv; nopts += 1;
    opts[nopts] = b"--disable-yjit\0".as_ptr() as *mut c_char; nopts += 1;
    opts[nopts] = b"-e\0".as_ptr() as *mut c_char; nopts += 1;
    opts[nopts] = b"\0".as_ptr() as *mut c_char; nopts += 1;
    if argc > 1 {{
        opts[nopts] = b"--\0".as_ptr() as *mut c_char; nopts += 1;
        let mut i: c_int = 1;
        while i < argc && nopts < 127 {{
            opts[nopts] = *argv.offset(i as isize);
            nopts += 1;
            i += 1;
        }}
    }}
    let node = ruby_options(nopts as c_int, opts.as_mut_ptr());
    let mut state: c_int = 0;
    if ruby_executable_node(node, &mut state) != 0 {{
        state = ruby_exec_node(node);
    }}
    if state != 0 {{ return ruby_cleanup(state); }}

    rubun_rt_init_deferred({disallow}, {sealed});

    state = 0;
    rb_protect(rubun_rails_test_boot, QNIL, &mut state);
    if state != 0 {{
        let exc = rb_errinfo();
        if !nil_p(exc) && !rtest(rb_obj_is_kind_of(exc, rb_eSystemExit)) {{
            let mut cname = rb_class_name(rb_class_of(exc));
            let mut msg = rb_funcallv(exc, rb_intern(b"message\0".as_ptr() as *const c_char), 0, core::ptr::null());
            let cn = rb_string_value_cstr(&mut cname);
            let ms = rb_string_value_cstr(&mut msg);
            rubun_eprint_cstr(cn); rubun_eprint_bytes(b": "); rubun_eprint_cstr(ms); rubun_eprint_bytes(b"\n");
            let bt = rb_funcallv(exc, rb_intern(b"backtrace\0".as_ptr() as *const c_char), 0, core::ptr::null());
            if rb_type_p(bt, RUBY_T_ARRAY) {{
                let n = rarray_len(bt).min(15);
                for i in 0..n {{
                    let mut line = rarray_aref(bt, i);
                    if rb_type_p(line, RUBY_T_STRING) {{
                        let ls = rb_string_value_cstr(&mut line);
                        rubun_eprint_bytes(b"  "); rubun_eprint_cstr(ls); rubun_eprint_bytes(b"\n");
                    }}
                }}
            }}
        }}
        return ruby_cleanup(state);
    }}
    ruby_cleanup(0)
}}"#,
            test_dir = Self::rs_cstr(test_dir.as_bytes()),
            lib_dir = Self::rs_cstr(lib_dir.as_bytes()),
            app_dir = Self::rs_cstr(app_dir.as_bytes()),
            boot_rb = Self::rs_cstr(boot_rb.as_bytes()),
            disallow = if self.disallow_eval { 1 } else { 0 },
            sealed = if self.sealed_builtins { 1 } else { 0 },
        );
    }

    fn write_rails_server_main(&self, m: &mut String) {
        self.write_patch_bundle_init(m);
        let app_dir = self
            .rails_app_dir
            .clone()
            .unwrap_or_else(|| ".".to_string());
        let boot_rb = r#"port = (ENV['PORT'] || '3000').to_i
host = ENV['BINDING'] || '127.0.0.1'
threads = (ENV['RAILS_MAX_THREADS'] || '3').to_i
i = 0
while i < ARGV.length
  case ARGV[i]
  when '-p', '--port'
    port = ARGV[i + 1].to_i; i += 2
  when '-b', '--binding'
    host = ARGV[i + 1]; i += 2
  when '-e', '--environment'
    ENV['RAILS_ENV'] = ARGV[i + 1]; i += 2
  when '-t', '--threads'
    threads = ARGV[i + 1].to_i; i += 2
  else
    i += 1
  end
end

ENV['RAILS_ENV'] ||= 'development'
ENV['BUNDLE_GEMFILE'] ||= File.join(::Rubun::APP_DIR, 'Gemfile')

require File.join(::Rubun::APP_DIR, 'config/environment')
ActionController::Base if defined?(ActionController::Base)
ActionController::API  if defined?(ActionController::API)
ActionView::Base       if defined?(ActionView::Base)
ActiveRecord::Base     if defined?(ActiveRecord::Base)
patched = ::Rubun.activate_aot!

require 'puma'
require 'puma/configuration'
require 'puma/launcher'

conf = Puma::Configuration.new do |c|
  c.bind "tcp://#{host}:#{port}"
  c.threads threads, threads
  c.workers 0
  c.app Rails.application
  c.environment ENV['RAILS_ENV']
end

puts "=> rubun-rs AOT Rails server (Rust, Ruby #{RUBY_VERSION}, YJIT=#{defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?}, AOT=#{patched} patched + on-require) on http://#{host}:#{port} (env=#{ENV['RAILS_ENV']})"
$stdout.flush
Puma::Launcher.new(conf).run
"#;

        let lib_dir = format!("{}/lib", app_dir);
        let _ = writeln!(
            m,
            r#"unsafe extern "C" fn rubun_rails_server_boot(_arg: VALUE) -> VALUE {{
    let lp = rb_gv_get(b"$LOAD_PATH\0".as_ptr() as *const c_char);
    rb_ary_unshift(lp, rb_utf8_str_new_cstr({lib_dir}));

    let m_rubun = rb_define_module(b"Rubun\0".as_ptr() as *const c_char);
    rb_define_const(m_rubun, b"APP_DIR\0".as_ptr() as *const c_char, rb_utf8_str_new_cstr({app_dir}));
    rb_define_singleton_method(m_rubun, b"activate_aot!\0".as_ptr() as *const c_char, rubun_activate_patch as *const c_void, 0);

    rb_eval_string({boot_rb});
    QNIL
}}

#[no_mangle]
pub unsafe extern "C" fn main(mut argc: c_int, mut argv: *mut *mut c_char) -> c_int {{
    rubun_touch_all_parts();
    if libc::chdir({app_dir}) != 0 {{
        libc::perror(b"chdir\0".as_ptr() as *const c_char);
        return 1;
    }}

    let mut use_yjit = false;
    let yjit_env = libc::getenv(b"RUBUN_YJIT\0".as_ptr() as *const c_char);
    if !yjit_env.is_null() && *yjit_env as u8 == b'1' {{
        use_yjit = true;
    }}
    for i in 1..argc {{
        if libc::strcmp(*argv.offset(i as isize), b"--yjit\0".as_ptr() as *const c_char) == 0 {{
            use_yjit = true;
        }}
    }}
    rubun_yjit_dual = use_yjit;
    rubun_yjit_active = use_yjit;
    let dual_env = libc::getenv(b"RUBUN_YJIT_DUAL\0".as_ptr() as *const c_char);
    if !dual_env.is_null() {{
        rubun_yjit_dual = *dual_env as u8 != b'0';
    }}

    ruby_sysinit(&mut argc, &mut argv);
    let mut stack_anchor: VALUE = 0;
    ruby_init_stack(&mut stack_anchor);
    ruby_init();

    let mut opts: [*mut c_char; 128] = [core::ptr::null_mut(); 128];
    let mut nopts: usize = 0;
    opts[nopts] = *argv; nopts += 1;
    opts[nopts] = if use_yjit {{
        b"--yjit\0".as_ptr() as *mut c_char
    }} else {{
        b"--disable-yjit\0".as_ptr() as *mut c_char
    }};
    nopts += 1;
    opts[nopts] = b"-e\0".as_ptr() as *mut c_char; nopts += 1;
    opts[nopts] = b"\0".as_ptr() as *mut c_char; nopts += 1;
    if argc > 1 {{
        opts[nopts] = b"--\0".as_ptr() as *mut c_char; nopts += 1;
        let mut i: c_int = 1;
        while i < argc && nopts < 127 {{
            let a = *argv.offset(i as isize);
            if libc::strcmp(a, b"--yjit\0".as_ptr() as *const c_char) != 0
                && libc::strcmp(a, b"--disable-yjit\0".as_ptr() as *const c_char) != 0
            {{
                opts[nopts] = a;
                nopts += 1;
            }}
            i += 1;
        }}
    }}
    let node = ruby_options(nopts as c_int, opts.as_mut_ptr());
    let mut state: c_int = 0;
    if ruby_executable_node(node, &mut state) != 0 {{
        state = ruby_exec_node(node);
    }}
    if state != 0 {{ return ruby_cleanup(state); }}

    rubun_rt_init_deferred({disallow}, {sealed});

    state = 0;
    rb_protect(rubun_rails_server_boot, QNIL, &mut state);
    if state != 0 {{
        let exc = rb_errinfo();
        if !nil_p(exc) && !rtest(rb_obj_is_kind_of(exc, rb_eSystemExit)) {{
            let mut cname = rb_class_name(rb_class_of(exc));
            let mut msg = rb_funcallv(exc, rb_intern(b"message\0".as_ptr() as *const c_char), 0, core::ptr::null());
            let cn = rb_string_value_cstr(&mut cname);
            let ms = rb_string_value_cstr(&mut msg);
            rubun_eprint_cstr(cn); rubun_eprint_bytes(b": "); rubun_eprint_cstr(ms); rubun_eprint_bytes(b"\n");
            let bt = rb_funcallv(exc, rb_intern(b"backtrace\0".as_ptr() as *const c_char), 0, core::ptr::null());
            if rb_type_p(bt, RUBY_T_ARRAY) {{
                let n = rarray_len(bt).min(15);
                for i in 0..n {{
                    let mut line = rarray_aref(bt, i);
                    if rb_type_p(line, RUBY_T_STRING) {{
                        let ls = rb_string_value_cstr(&mut line);
                        rubun_eprint_bytes(b"  "); rubun_eprint_cstr(ls); rubun_eprint_bytes(b"\n");
                    }}
                }}
            }}
        }}
        return ruby_cleanup(state);
    }}
    ruby_cleanup(0)
}}"#,
            lib_dir = Self::rs_cstr(lib_dir.as_bytes()),
            app_dir = Self::rs_cstr(app_dir.as_bytes()),
            boot_rb = Self::rs_cstr(boot_rb.as_bytes()),
            disallow = if self.disallow_eval { 1 } else { 0 },
            sealed = if self.sealed_builtins { 1 } else { 0 },
        );
    }
}
