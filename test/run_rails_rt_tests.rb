#!/usr/bin/env ruby
# frozen_string_literal: true

# Permanent regression suite for rubun Rust+C Rails Runtime Accelerators & Bugfixes:
#   1. Dir.mktmpdir block forwarding & cleanup (regression: rails_rt.rs dropped blocks!)
#   2. FileUtils fastpath & portable rubun_shim_errno error propagation
#   3. ActiveSupport::FileUpdateChecker real-time POSIX + kqueue/inotify watcher (12 cases)
#   4. ActiveSupport::JSON single-pass NEON/SSE2 SIMD encoder parity (20+ edge cases)
#   5. ERB::Util.html_escape / SafeBuffer SIMD parity across 16-byte boundaries
#   6. Rack::Headers & ActiveSupport::HashWithIndifferentAccess parity
#   7. ActiveSupport::Callbacks (before/after/around/abort) & Notifications.instrument parity
#   8. Runs cleanly under BOTH --disable-yjit AND --yjit!

require "open3"
require "tmpdir"
require "fileutils"

RUBUN_RS_BIN = File.expand_path("../rust/target/release/rubun-rs", __dir__)
RAILS_APP    = File.expand_path("../bench/ci_rails_app", __dir__)
RUBY_BIN     = ENV["RUBY"] || "ruby"
ENV["RBENV_VERSION"] ||= "4.0.6"

abort "rubun-rs not found at #{RUBUN_RS_BIN}. Build with cargo build --release first." unless File.executable?(RUBUN_RS_BIN)

INNER_TEST_SCRIPT = <<~'RUBY'
  require "fileutils"
  require "tmpdir"
  require "active_support"
  require "active_support/all"
  require "rack"
  require "erb"
  begin
    require "sprockets"
  rescue LoadError
    # Sprockets is optional for API-only Rails installations.
  end

  # Capture pure-Ruby reference ActiveSupport::JSON encoder BEFORE activating rubun!
  # We compare byte-for-byte against original Rails encoder on every JSON test vector.
  $passed = 0
  $failed = 0

  def check(name, cond, detail = nil)
    if cond
      puts "  [PASS] #{name}"
      $passed += 1
    else
      warn "  [FAIL] #{name}#{detail ? " — #{detail}" : ""}"
      $failed += 1
    end
  end

  # Pre-compute reference JSON outputs BEFORE rubun activates
  tz_utc = ActiveSupport::TimeZone["UTC"]
  tz_sp  = ActiveSupport::TimeZone["America/Sao_Paulo"]
  tz_tyo = ActiveSupport::TimeZone["Asia/Tokyo"]

  class CustomAsJsonObj
    def as_json(_opts = nil)
      { "custom" => "ok<tag>&val", "n" => 7 }
    end
  end

  JSON_VECTORS = {
    "empty_and_primitives" => { "a" => "", "b" => nil, "c" => true, "d" => false, "e" => 0, "f" => -42, "g" => 4611686018427387903 },
    "simd_len_boundaries"  => (0..35).map { |n| "a" * n },
    "json_escapes_offsets" => (0..18).map { |n| ("x" * n) + "\"\\\b\f\n\r\t\x00\x01\x1f" + ("y" * n) },
    "html_entities_offsets"=> (0..18).map { |n| ("a" * n) + "<script>&\"'</script>" },
    "js_u2028_u2029_simd"  => (12..18).map { |n| ("a" * n) + "\u2028mid\u2029end" },
    "multibyte_utf8_emoji" => { "pt" => "Ação » Rápida — 🚀", "jp" => "日本語テスト", "sym" => :hello_sym },
    "nested_deep"          => { "boards" => [{ "id" => 1, "tags" => ["a", "b<c>", nil], "meta" => { "ok" => true } }] },
    "twz_utc_prec3"        => { "t" => tz_utc.parse("2026-12-10 15:30:45.123456"), "t2" => tz_utc.parse("1970-01-01 00:00:00.000"), "t3" => tz_utc.parse("2000-02-29 23:59:59.999") },
    "twz_non_utc"          => { "sp" => tz_sp.parse("2026-12-10 15:30:45.456"), "tyo" => tz_tyo.parse("2026-12-10 15:30:45.789") },
    "bignum_float_date"    => { "big" => (1 << 80), "flt" => 3.14159, "z" => 0.0, "d" => Date.new(2026, 12, 10) },
    "custom_as_json"       => { "obj" => CustomAsJsonObj.new, "arr" => [CustomAsJsonObj.new] },
    "large_scratch_600kb"  => { "blob" => ("hello <world> & \"json\" \u2028\n" * 26_000) },
  }

  ref_json_default  = {}
  ref_json_no_esc   = {}
  ref_json_prec0    = {}
  JSON_VECTORS.each do |k, v|
    ref_json_default[k] = ActiveSupport::JSON.encode(v)
    ref_json_no_esc[k]  = ActiveSupport::JSON::Encoding.encode_without_escape(v)
  end
  ActiveSupport::JSON::Encoding.time_precision = 0
  ref_json_prec0["twz_utc_prec0"] = ActiveSupport::JSON.encode(JSON_VECTORS["twz_utc_prec3"])
  ActiveSupport::JSON::Encoding.time_precision = 3

  # Pre-compute reference ActiveSupport::Callbacks outputs BEFORE rubun activates
  class CbModel
    include ActiveSupport::Callbacks
    define_callbacks :save
    define_callbacks :save_skip, skip_after_callbacks_if_terminated: true
    attr_reader :trace
    def initialize(abort_it: false)
      @abort_it = abort_it
      @trace = []
    end
    [:save, :save_skip].each do |cb|
      set_callback cb, :before do
        @trace << :before1
        throw(:abort) if @abort_it
      end
      set_callback cb, :around do |_obj, blk|
        @trace << :around_in
        blk.call
        @trace << :around_out
      end
      set_callback cb, :after do
        @trace << :after1
      end
    end
    def save
      run_callbacks(:save) { @trace << :body; :saved }
    end
    def save_skip
      run_callbacks(:save_skip) { @trace << :body; :saved }
    end
  end
  ref_cb_full = begin; m = CbModel.new; [m.save, m.trace]; end
  ref_cb_abort = begin; m = CbModel.new(abort_it: true); [m.save, m.trace]; end
  ref_cb_abort_skip = begin; m = CbModel.new(abort_it: true); [m.save_skip, m.trace]; end

  # Now load & activate rubun-rs patch bundle (installs ALL rails_rt + erb_rt + fast_rails accelerators!)
  require ENV.fetch("RUBUN_TEST_BUNDLE")
  Rubun.activate_aot!

  # ── 1. Dir.mktmpdir block forwarding regression (rails_rt.rs:759 bug) ───────
  puts "\n[Group 1] Dir.mktmpdir block forwarding & cleanup"
  captured_dir = nil
  block_ret = Dir.mktmpdir("rubun_reg_") do |d|
    captured_dir = d
    File.write(File.join(d, "probe.txt"), "ok")
    [:block_ran, File.exist?(File.join(d, "probe.txt"))]
  end
  check("mktmpdir_block_executes_and_returns_value", block_ret == [:block_ran, true], "got=#{block_ret.inspect}")
  check("mktmpdir_block_cleans_up_dir", captured_dir && !Dir.exist?(captured_dir), "dir=#{captured_dir}")

  no_blk_dir = Dir.mktmpdir("rubun_noblk_")
  check("mktmpdir_no_block_returns_existing_dir", no_blk_dir.is_a?(String) && Dir.exist?(no_blk_dir))
  FileUtils.rm_rf(no_blk_dir)

  exc_dir = nil
  begin
    Dir.mktmpdir("rubun_exc_") do |d|
      exc_dir = d
      raise "boom"
    end
  rescue RuntimeError
  end
  check("mktmpdir_cleans_up_after_exception", exc_dir && !Dir.exist?(exc_dir))

  # ── 2. FileUtils & portable rubun_shim_errno propagation ────────────────────
  puts "\n[Group 2] FileUtils & portable errno shim"
  Dir.mktmpdir("rubun_fu_") do |base|
    nested = File.join(base, "a", "b", "c")
    FileUtils.mkdir_p(nested)
    check("fileutils_mkdir_p_nested", Dir.exist?(nested))

    # Creating mkdir_p over an existing regular file must raise Errno::EEXIST via rubun_shim_errno!
    reg_file = File.join(base, "regular.txt")
    File.write(reg_file, "x")
    raised_eexist = false
    begin
      FileUtils.mkdir_p(reg_file)
    rescue Errno::EEXIST
      raised_eexist = true
    end
    check("fileutils_errno_eexist_propagated", raised_eexist)

    FileUtils.rm_rf(File.join(base, "a"))
    check("fileutils_rm_rf_removes_tree", !Dir.exist?(File.join(base, "a")))
  end

  if defined?(Sprockets::PathUtils)
    Dir.mktmpdir("rubun_asset_stat") do |dir|
      file = File.join(dir, "asset.js")
      link = File.join(dir, "linked.js")
      File.write(file, "body")
      File.symlink(file, link)
      got = Sprockets::PathUtils.stat(link)
      ref = File.stat(file)
      check("asset_stat_metadata", %i[dev ino size mode mtime ctime].all? { |m| got.public_send(m) == ref.public_send(m) })
      check("asset_stat_missing", Sprockets::PathUtils.stat(File.join(file, "missing")).nil?)
      File.unlink(file)
      check("asset_stat_broken_symlink", Sprockets::PathUtils.stat(link).nil?)
      original = File.method(:exist?)
      begin
        File.define_singleton_method(:exist?) { |_| false }
        check("asset_stat_respects_overrides", Sprockets::PathUtils.stat(dir).nil?)
      ensure
        File.define_singleton_method(:exist?, original)
      end
    end
  end

  # ── 3. ActiveSupport::FileUpdateChecker real-time kqueue/inotify (12 cases) ─
  puts "\n[Group 3] ActiveSupport::FileUpdateChecker real-time fswatch"
  Dir.mktmpdir("rubun_fuc_") do |root|
    sub = File.join(root, "sub")
    FileUtils.mkdir_p(sub)
    f_root = File.join(root, "a.rb")
    f_sub  = File.join(sub, "b.rb")
    f_std  = File.join(root, "standalone.yml")
    f_miss = File.join(root, "missing_later.yml")
    File.write(f_root, "1")
    File.write(f_sub, "2")
    File.write(f_std, "3")
    past = Time.now - 10
    File.utime(past, past, f_root, f_sub, f_std)

    runs = 0
    checker = ActiveSupport::FileUpdateChecker.new([f_std, f_miss], { root => ["rb"] }) { runs += 1 }
    # Prime and arm kernel watcher (multiple calls to verify steady-state poll)
    check("fuc_01_unchanged_initial", checker.updated? == false)
    check("fuc_02_unchanged_armed_poll", checker.execute_if_updated == false && checker.updated? == false)

    # Modify root file
    File.write(f_root, "1_mod")
    check("fuc_03_edit_root_file_detected", checker.updated? == true)
    check("fuc_04_execute_if_updated_runs_and_rearms", checker.execute_if_updated == true && runs == 1 && checker.updated? == false)

    # Modify nested subdir file
    File.write(f_sub, "2_mod")
    check("fuc_05_edit_subdir_file_detected", checker.updated? == true)
    checker.execute

    # Create non-matching extension file -> must NOT trigger
    File.write(File.join(root, "ignored.txt"), "nope")
    check("fuc_06_non_matching_ext_ignored", checker.updated? == false)

    # Create new matching file -> MUST trigger
    f_new = File.join(sub, "c.rb")
    File.write(f_new, "3")
    check("fuc_07_create_matching_file_detected", checker.updated? == true)
    checker.execute

    # Delete matching file -> MUST trigger
    File.delete(f_new)
    check("fuc_08_delete_matching_file_detected", checker.updated? == true)
    checker.execute

    # Create new nested subdir + matching file -> MUST trigger
    sub2 = File.join(sub, "deep")
    FileUtils.mkdir_p(sub2)
    File.write(File.join(sub2, "d.rb"), "4")
    check("fuc_09_new_subdir_and_file_detected", checker.updated? == true)
    checker.execute

    # Modify standalone @files entry -> MUST trigger
    File.write(f_std, "3_mod")
    check("fuc_10_edit_standalone_file_detected", checker.updated? == true)
    checker.execute

    # Missing @files entry created -> MUST trigger
    File.write(f_miss, "appeared")
    check("fuc_11_missing_file_created_detected", checker.updated? == true)
    checker.execute

    # Future mtime must be ignored (exact Rails max_mtime semantics!)
    future = Time.now + 3600
    File.utime(future, future, f_root)
    check("fuc_12_future_mtime_ignored", checker.updated? == false)
  end

  # ── 4. ActiveSupport::JSON single-pass SIMD parity (25+ checks) ─────────────
  puts "\n[Group 4] ActiveSupport::JSON SIMD encoder parity"
  JSON_VECTORS.each do |k, v|
    got = ActiveSupport::JSON.encode(v)
    check("json_encode_#{k}", got == ref_json_default[k], "len got=#{got.bytesize} exp=#{ref_json_default[k].bytesize}")
    got_ne = ActiveSupport::JSON::Encoding.encode_without_escape(v)
    check("json_no_escape_#{k}", got_ne == ref_json_no_esc[k], "len got=#{got_ne.bytesize} exp=#{ref_json_no_esc[k].bytesize}")
  end
  # Verify post-large-buffer reuse did NOT corrupt scratch buffer!
  check("json_post_large_reuse", ActiveSupport::JSON.encode(JSON_VECTORS["empty_and_primitives"]) == ref_json_default["empty_and_primitives"])
  ActiveSupport::JSON::Encoding.time_precision = 0
  got_p0 = ActiveSupport::JSON.encode(JSON_VECTORS["twz_utc_prec3"])
  ActiveSupport::JSON::Encoding.time_precision = 3
  check("json_time_precision_0", got_p0 == ref_json_prec0["twz_utc_prec0"], "got=#{got_p0} exp=#{ref_json_prec0['twz_utc_prec0']}")
  check("json_dump_alias", ActiveSupport::JSON.dump(JSON_VECTORS["nested_deep"]) == ref_json_default["nested_deep"])

  # ── 5. ERB HTML Escape & SafeBuffer SIMD boundary parity ────────────────────
  puts "\n[Group 5] ERB::Util.html_escape & SafeBuffer SIMD parity"
  esc_ok = true
  (0..35).each do |n|
    s = ("a" * n) + "&<>\"'»🚀" + ("b" * (35 - n))
    expected = ("a" * n) + "&amp;&lt;&gt;&quot;&#39;»🚀" + ("b" * (35 - n))
    got = ERB::Util.html_escape(s)
    if got != expected
      esc_ok = false
      warn "    mismatch at offset #{n}: got=#{got.inspect} exp=#{expected.inspect}"
      break
    end
  end
  check("erb_html_escape_simd_all_offsets_0_35", esc_ok)
  sb = ActiveSupport::SafeBuffer.new
  sb << "<b>raw</b>"
  sb << "<i>safe</i>".html_safe
  check("safebuffer_concat_escape_vs_safe", sb == "&lt;b&gt;raw&lt;/b&gt;<i>safe</i>", "got=#{sb.inspect}")

  # ── 6. Rack::Headers & HashWithIndifferentAccess parity ─────────────────────
  puts "\n[Group 6] Rack::Headers & HashWithIndifferentAccess"
  hdr = Rack::Headers.new
  hdr["Content-Type"] = "application/json"
  check("rack_headers_case_insensitive", hdr["content-type"] == "application/json" && hdr.key?("CONTENT-TYPE") && !hdr.key?("X-Missing"))

  hw = ActiveSupport::HashWithIndifferentAccess.new(foo: "bar", "nested" => { a: 1 })
  check("hwia_string_symbol_lookup", hw["foo"] == "bar" && hw[:foo] == "bar" && hw[:nested][:a] == 1)
  hw[:added] = 99
  check("hwia_aset_and_fetch", hw["added"] == 99 && hw.fetch(:missing, 7) == 7 && hw.fetch(:missing) { |k| "blk:#{k}" } == "blk:missing")

  # ── 7. ActiveSupport::Callbacks & Notifications parity (vs pure Rails oracle) ──
  puts "\n[Group 7] ActiveSupport::Callbacks & Notifications"
  m1 = CbModel.new
  got_cb_full = [m1.save, m1.trace]
  check("callbacks_full_chain", got_cb_full == ref_cb_full, "got=#{got_cb_full.inspect} exp=#{ref_cb_full.inspect}")
  m2 = CbModel.new(abort_it: true)
  got_cb_abort = [m2.save, m2.trace]
  check("callbacks_throw_abort", got_cb_abort == ref_cb_abort, "got=#{got_cb_abort.inspect} exp=#{ref_cb_abort.inspect}")
  m3 = CbModel.new(abort_it: true)
  got_cb_abort_skip = [m3.save_skip, m3.trace]
  check("callbacks_throw_abort_skip_after", got_cb_abort_skip == ref_cb_abort_skip, "got=#{got_cb_abort_skip.inspect} exp=#{ref_cb_abort_skip.inspect}")

  events = []
  sub = ActiveSupport::Notifications.subscribe("rubun.test") { |*args| events << args.first }
  nret = ActiveSupport::Notifications.instrument("rubun.test", id: 1) { :inst_ok }
  ActiveSupport::Notifications.unsubscribe(sub)
  check("notifications_instrument", nret == :inst_ok && events == ["rubun.test"])

  puts "\nRails-RT Summary (YJIT=#{defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?}): #{$passed} passed, #{$failed} failed"
  exit($failed == 0 ? 0 : 1)
RUBY

Dir.mktmpdir("rubun_rails_rt_test_") do |dir|
  dummy_rb = File.join(dir, "dummy_patch.rb")
  File.write(dummy_rb, "class RubunRailsRtProbe; def ok; 1; end; end\n")
  ext = RUBY_PLATFORM.include?("darwin") ? "bundle" : "so"
  bundle = File.join(dir, "rails_rt_probe.#{ext}")

  puts "=== Building rubun-rs patch bundle for Rails runtime regression suite ==="
  out, err, st = Open3.capture3(RUBUN_RS_BIN, "compile", "--patch-bundle", dummy_rb, "-o", bundle, "--split-parts", "1", "-O", "2")
  unless st.success?
    warn "Failed building patch bundle:\n#{out}\n#{err}"
    exit 1
  end

  script_path = File.join(dir, "rails_rt_checks.rb")
  File.write(script_path, INNER_TEST_SCRIPT)

  env = {
    "BUNDLE_GEMFILE" => File.join(RAILS_APP, "Gemfile"),
    "RUBUN_TEST_BUNDLE" => bundle,
    "RBENV_VERSION" => ENV["RBENV_VERSION"],
  }

  overall_ok = true
  [["--disable-yjit", "YJIT=off"], ["--yjit", "YJIT=on"]].each do |flag, label|
    puts "\n=== Running Rails runtime regression suite (#{label}) ==="
    o, e, s = Open3.capture3(env, RUBY_BIN, flag, "-rbundler/setup", script_path)
    puts o
    warn e unless e.empty?
    overall_ok &&= s.success?
  end

  exit(overall_ok ? 0 : 1)
end
