#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "open3"
require "rbconfig"
require "tmpdir"

REPO_ROOT = File.expand_path("..", __dir__)
GEM_LIB = File.join(REPO_ROOT, "gem", "lib")
GEM_EXE = File.join(REPO_ROOT, "gem", "exe", "rubun")
RUBUN_RS_BIN = File.join(REPO_ROOT, "rust", "target", "release", "rubun-rs")
RUBY_BIN = RbConfig.ruby

$passed = 0
$failed = 0

def check(name, cond, msg = "")
  if cond
    puts "  [PASS] #{name}"
    $passed += 1
  else
    puts "  [FAIL] #{name} — #{msg}"
    $failed += 1
  end
end

puts "=== rubun Gem Regression & Integration Suite ==="

# 1. gemspec builds cleanly into a small gem (< 100 KB)
Dir.mktmpdir("rubun_gem_pkg_") do |tmp|
  out_gem = File.join(tmp, "rubun.gem")
  out, st = Open3.capture2e("gem", "build", "rubun.gemspec", "-o", out_gem, chdir: REPO_ROOT)
  check("gemspec_builds_cleanly", st.success? && File.file?(out_gem) && File.size(out_gem) < 100_000, "st=#{st.exitstatus} out=#{out}")
end

# 2. Load gem library directly and test Configuration defaults & aliases
$LOAD_PATH.unshift(GEM_LIB)
require "rubun"

cfg = Rubun.configuration
check("defaults_tests_true", cfg.tests? == true, "tests=#{cfg.tests.inspect}")
check("defaults_server_false", cfg.server? == false, "server=#{cfg.server.inspect}")
check("defaults_yjit_in_tests_false", cfg.yjit_in_tests? == false, "yjit_in_tests=#{cfg.yjit_in_tests.inspect}")
check("defaults_opt_level_3", cfg.opt_level.to_s == "3", "opt_level=#{cfg.opt_level.inspect}")
tc_40 = Rubun.default_toolchain_for("4.0.10")
tc_41 = Rubun.default_toolchain_for("4.1.0")
check("toolchain_defaults_multi_ruby",
      tc_40[:tag] == "v#{Rubun::VERSION}-ruby4.0.10" &&
      tc_40[:asset] == "rubun-linux-amd64-ruby4.0.10.tar.gz" &&
      tc_41[:tag] == "v#{Rubun::VERSION}-ruby4.1.0" &&
      tc_41[:asset] == "rubun-linux-amd64-ruby4.1.0.tar.gz" &&
      cfg.toolchain_tag == "v#{Rubun::VERSION}-ruby#{RUBY_VERSION}",
      "4.0=#{tc_40.inspect} 4.1=#{tc_41.inspect} active=#{cfg.toolchain_tag.inspect}")

Rubun.configure do |c|
  c.enable_in_server = true
  c.enable_in_tests = false
  c.yjit_in_tests = true
end
check("configure_aliases_work",
      Rubun.configuration.server? == true &&
      Rubun.configuration.run_in_server == true &&
      Rubun.configuration.tests? == false &&
      Rubun.configuration.yjit_in_tests? == true)
Rubun.reset_configuration!

check("gem_build_default_auto", cfg.compile_gems == :auto && cfg.exclude_gems == [])
Dir.mktmpdir("rubun_gem_selection") do |tmp|
  # Resolve real path gems with Bundler, including a nonstandard require path
  # and a view-only engine outside the host project.
  host = File.join(tmp, "host")
  FileUtils.mkdir_p(host)
  gems = %w[example_lib view_engine native_empty]
  gems.each do |name|
    root = File.join(tmp, name)
    FileUtils.mkdir_p(root)
    File.write(File.join(root, "#{name}.gemspec"), <<~SPEC)
      Gem::Specification.new do |s|
        s.name = #{name.inspect}
        s.version = "1.2.3"
        s.summary = "fixture"
        s.authors = ["fixture"]
        s.require_paths = ["src"]
      end
    SPEC
  end
  lib = File.join(tmp, "example_lib", "src")
  views = File.join(tmp, "view_engine", "app", "components")
  FileUtils.mkdir_p([lib, views])
  File.write(File.join(lib, "example.rb"), "class GemExample; def double(x); i = 0; s = 0; while i < x; s += 2; i += 1; end; s; end; end\n")
  File.write(File.join(views, "sample.html.erb"), "<p>Example</p>")
  File.write(File.join(host, "Gemfile"), gems.map { |n| "gem #{n.inspect}, path: '../#{n}'" }.join("\n") +
             "\ngem 'rubun', path: #{REPO_ROOT.inspect}\n")
  env = { "BUNDLE_GEMFILE" => File.join(host, "Gemfile"), "RUBUN_BIN" => RUBUN_RS_BIN, "RUBUN_COMPILE_GEMS" => nil }
  selection = <<~RUBY
    require "rubun"
    auto = Rubun::GemSources.discover(Rubun.configuration.compile_gems)
    names = auto.map { |g| g[:name] }
    abort "auto=\#{names.inspect}" unless names == %w[example_lib view_engine]
    abort unless Rubun::GemSources.discover(:auto) == auto
    abort unless Rubun::GemSources.discover(nil).empty?
    abort unless Rubun::GemSources.discover(%w[view_engine example_lib], exclude: %w[view_engine]).map { |g| g[:name] } == ["example_lib"]
    # Verify FRAMEWORK_GEMS and default gems are skipped under :auto
    fake_fw = Struct.new(:name, :version, :full_gem_path, :require_paths, :extensions, :source).new(
      "activesupport", "8.1.4", "/tmp", ["lib"], [], nil
    )
    meta_fw = Rubun::GemSources.classify(fake_fw)
    abort "framework should be skipped" unless meta_fw[:auto_eligible] == false && meta_fw[:skip_reason] == "framework_covered_by_rt_and_yjit"
  RUBY
  out, st = Open3.capture2e(env, RUBY_BIN, "-rbundler/setup", "-e", selection, chdir: host)
  check("bundler_gem_selection", st.success?, out)
  FileUtils.mkdir_p(File.join(host, "app/models"))
  File.write(File.join(host, "app/models/host.rb"), "class Host; def value; 1; end; end\n")
  out, st = Open3.capture2e(env, RUBY_BIN, GEM_EXE, "build", "--no-compile-gems", chdir: host)
  check("cli_app_only", st.success? && !out.include?("files in") && out.include?("compiling 1 Ruby files"), out)
  env_off = env.merge("RUBUN_COMPILE_GEMS" => "0")
  out, st = Open3.capture2e(env_off, RUBY_BIN, GEM_EXE, "build", chdir: host)
  check("env_app_only", st.success? && !out.include?("files in") && out.include?("compiling 1 Ruby files"), out)
  out, st = Open3.capture2e(env_off, RUBY_BIN, "-rbundler/setup", GEM_EXE, "build", "--compile-gems", chdir: host)
  check("compile_puma_config_default_false", cfg.compile_puma? == false, "compile_puma=#{cfg.compile_puma.inspect}")
  env_puma = env_off.merge("RUBUN_COMPILE_PUMA" => "1")
  out_puma_cfg, st_puma_cfg = Open3.capture2e(env_puma, RUBY_BIN, "-I#{GEM_LIB}", "-rrubun", "-e", "print Rubun.configuration.compile_puma?")
  check("compile_puma_env_flag", st_puma_cfg.success? && out_puma_cfg == "true", "out=#{out_puma_cfg.inspect}")
  check("cli_enables_gems_over_env", st.success? && out.match?(/Ruby files in [1-9]\d* gems/), out)
  out, st = Open3.capture2e(env, RUBY_BIN, GEM_EXE, "analyze", chdir: host)
  rows = st.success? ? JSON.parse(out).to_h { |g| [g["name"], g] } : {}
  check("gem_analyzer_coverage_and_engine_views",
        rows.dig("example_lib", "aot") == 1 &&
        rows.dig("example_lib", "hot_loop_methods") == 1 &&
        rows.dig("example_lib", "auto_eligible") == true &&
        rows.dig("example_lib", "source_kind") == "path" &&
        rows.dig("view_engine", "erb_files") == 1 &&
        rows.dig("view_engine", "auto_eligible") == true &&
        rows.dig("native_empty", "ruby_files") == 0 &&
        rows.dig("native_empty", "auto_eligible") == false &&
        !rows.key?("rubun"), out)
end

# 3. Activation matrix (tests vs server vs RUBUN_DISABLE vs skipped rake tasks)
with_env = lambda do |h, &blk|
  saved = h.keys.to_h { |k| [k, ENV[k]] }
  h.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
  blk.call
ensure
  saved.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
end

with_env.call("RAILS_ENV" => "test", "RUBUN_DISABLE" => nil) do
  check("activate_matrix_test_default_true", Rubun::Activator.should_activate? == true)
  Rubun.configuration.tests = false
  check("activate_matrix_test_opt_out_false", Rubun::Activator.should_activate? == false)
  Rubun.reset_configuration!
end

with_env.call("RAILS_ENV" => "production", "RUBUN_DISABLE" => nil) do
  check("activate_matrix_server_default_false", Rubun::Activator.should_activate? == false)
  Rubun.configuration.server = true
  check("activate_matrix_server_opt_in_true", Rubun::Activator.should_activate? == true)
  Rubun.reset_configuration!
end

with_env.call("RAILS_ENV" => "test", "RUBUN_DISABLE" => "1") do
  check("activate_matrix_env_disable_overrides", Rubun::Activator.should_activate? == false)
end

# Skipped rake tasks detection
fake_rake = Module.new do
  class << self
    attr_accessor :application
  end
end
FakeRakeApp = Struct.new(:top_level_tasks)
Object.const_set(:Rake, fake_rake) unless defined?(Rake)
orig_rake_app = Rake.respond_to?(:application) ? Rake.application : nil
begin
  Rake.application = FakeRakeApp.new(["db:create", "db:schema:load", "assets:precompile"])
  check("skip_setup_rake_tasks", Rubun::Activator.skipped_rake_task? == true)
  Rake.application = FakeRakeApp.new(["rubun:build"])
  check("skip_rubun_rake_tasks", Rubun::Activator.skipped_rake_task? == true)
  Rake.application = FakeRakeApp.new(["test"])
  check("do_not_skip_test_rake_task", Rubun::Activator.skipped_rake_task? == false)
  Rake.application = FakeRakeApp.new(["db:prepare", "test"])
  check("do_not_skip_mixed_setup_and_test_tasks", Rubun::Activator.skipped_rake_task? == false)
ensure
  Rake.application = orig_rake_app if Rake.respond_to?(:application=)
end

# 4. YJIT control in tests (subprocess checks with YJIT off at boot!)
yjit_off_script = <<~RUBY
  $LOAD_PATH.unshift(#{GEM_LIB.inspect})
  require "rubun"
  FakeApp = Struct.new(:config)
  FakeCfg = Struct.new(:yjit)
  app = FakeApp.new(FakeCfg.new(true))
  Rubun::Activator.configure_yjit!(app)
  puts [app.config.yjit, ENV["RUBY_YJIT_ENABLE"], RubyVM::YJIT.enabled?].inspect
RUBY
out, st = Open3.capture2e({ "RAILS_ENV" => "test", "RUBY_YJIT_ENABLE" => "0" }, RUBY_BIN, "--disable-yjit", "-e", yjit_off_script)
check("yjit_in_tests_default_false_disables_rails_yjit",
      st.success? && out.strip == '[false, "0", false]',
      "out=#{out.inspect}")

yjit_on_script = <<~RUBY
  $LOAD_PATH.unshift(#{GEM_LIB.inspect})
  require "rubun"
  Rubun.configure { |c| c.yjit_in_tests = true }
  FakeApp = Struct.new(:config)
  FakeCfg = Struct.new(:yjit)
  app = FakeApp.new(FakeCfg.new(false))
  Rubun::Activator.configure_yjit!(app)
  puts [app.config.yjit, ENV["RUBY_YJIT_ENABLE"], RubyVM::YJIT.enabled?].inspect
RUBY
out, st = Open3.capture2e({ "RAILS_ENV" => "test", "RUBY_YJIT_ENABLE" => "0" }, RUBY_BIN, "--disable-yjit", "-e", yjit_on_script)
check("yjit_in_tests_true_enables_yjit_at_runtime",
      st.success? && out.strip == '[true, "1", true]',
      "out=#{out.inspect}")

# 5. End-to-end compile via Rubun::Builder + activation in test vs server + CLI `rubun test`
Dir.mktmpdir("rubun_gem_e2e_") do |raw_app_dir|
  app_dir = File.realpath(raw_app_dir)
  FileUtils.mkdir_p(File.join(app_dir, "app", "models"))
  FileUtils.mkdir_p(File.join(app_dir, "config", "initializers"))
  FileUtils.mkdir_p(File.join(app_dir, "bin"))

  File.write(File.join(app_dir, "app", "models", "calculator.rb"), <<~'RUBY')
    class Calculator
      def sum_to(n)
        i = 0
        s = 0
        while i < n
          i += 1
          s += i
        end
        s
      end
    end
  RUBY

  # Test Builder compiles cleanly with real rubun-rs
  builder_cfg = Rubun::Configuration.new
  builder_cfg.rubun_bin = RUBUN_RS_BIN if File.executable?(RUBUN_RS_BIN)
  builder_cfg.include_engine_views = false
  out_lib = Rubun::Builder.new(root_dir: app_dir, config: builder_cfg).build!(install_if_missing: false)
  check("e2e_builder_compiles_library", File.file?(out_lib), "out_lib=#{out_lib}")

  # Test activation in test env (default: active=true, yjit=false, AOT method executes!)
  e2e_test_script = <<~RUBY
    $LOAD_PATH.unshift(#{GEM_LIB.inspect})
    require "rubun"
    require #{File.join(app_dir, "app", "models", "calculator.rb").inspect}
    FakeApp = Struct.new(:root, :config)
    FakeCfg = Struct.new(:eager_load, :yjit)
    app = FakeApp.new(#{app_dir.inspect}, FakeCfg.new(true, true))
    Rubun::Activator.configure_yjit!(app)
    res = Rubun.activate!(app)
    calc_ok = Calculator.new.sum_to(100) == 5050
    is_cfunc = RubyVM::InstructionSequence.of(Calculator.instance_method(:sum_to)).nil?
    src_loc = Calculator.instance_method(:sum_to).source_location
    puts [res[:active], res[:mode], res[:patched] > 0, res[:yjit], calc_ok, is_cfunc, src_loc&.first&.end_with?("calculator.rb") && src_loc[1] == 2].inspect
  RUBY
  out, st = Open3.capture2e({ "RAILS_ENV" => "test", "RUBY_YJIT_ENABLE" => "0" }, RUBY_BIN, "--disable-yjit", "-e", e2e_test_script)
  check("e2e_test_env_activates_aot_with_yjit_off",
        st.success? && out.strip == "[true, :test, true, false, true, true, true]",
        "out=#{out.inspect}")

  # Test production/server env with default server=false -> does NOT activate!
  e2e_server_off_script = <<~RUBY
    $LOAD_PATH.unshift(#{GEM_LIB.inspect})
    require "rubun"
    require #{File.join(app_dir, "app", "models", "calculator.rb").inspect}
    FakeApp = Struct.new(:root, :config)
    FakeCfg = Struct.new(:eager_load, :yjit)
    app = FakeApp.new(#{app_dir.inspect}, FakeCfg.new(true, true))
    res = Rubun.activate!(app)
    src_loc = Calculator.instance_method(:sum_to).source_location
    puts [res[:active], res[:reason], !src_loc.nil?].inspect
  RUBY
  out, st = Open3.capture2e({ "RAILS_ENV" => "production", "RUBY_YJIT_ENABLE" => "0" }, RUBY_BIN, "--disable-yjit", "-e", e2e_server_off_script)
  check("e2e_server_env_default_disabled",
        st.success? && out.strip == "[false, :disabled, true]",
        "out=#{out.inspect}")

  # Test production/server env with config.server = true -> DOES activate!
  e2e_server_on_script = <<~RUBY
    $LOAD_PATH.unshift(#{GEM_LIB.inspect})
    require "rubun"
    Rubun.configure { |c| c.server = true }
    require #{File.join(app_dir, "app", "models", "calculator.rb").inspect}
    FakeApp = Struct.new(:root, :config)
    FakeCfg = Struct.new(:eager_load, :yjit)
    app = FakeApp.new(#{app_dir.inspect}, FakeCfg.new(true, true))
    res = Rubun.activate!(app)
    puts [res[:active], res[:mode], res[:patched] > 0, Calculator.new.sum_to(10) == 55].inspect
  RUBY
  out, st = Open3.capture2e({ "RAILS_ENV" => "production", "RUBY_YJIT_ENABLE" => "0" }, RUBY_BIN, "--disable-yjit", "-e", e2e_server_on_script)
  check("e2e_server_env_opt_in_activates",
        st.success? && out.strip == "[true, :server, true, true]",
        "out=#{out.inspect}")

  # Test `required: true` raises when library is missing
  FileUtils.rm_f(out_lib)
  req_script = <<~RUBY
    $LOAD_PATH.unshift(#{GEM_LIB.inspect})
    require "rubun"
    Rubun.configure { |c| c.required = true }
    FakeApp = Struct.new(:root, :config)
    FakeCfg = Struct.new(:eager_load, :yjit)
    begin
      Rubun.activate!(FakeApp.new(#{app_dir.inspect}, FakeCfg.new(true, false)))
      puts "NO_RAISE"
    rescue RuntimeError => e
      puts e.message.include?("Rubun AOT library not found") ? "RAISED_OK" : e.message
    end
  RUBY
  out, st = Open3.capture2e({ "RAILS_ENV" => "test" }, RUBY_BIN, "--disable-yjit", "-e", req_script)
  check("e2e_required_raises_when_missing", st.success? && out.strip == "RAISED_OK", "out=#{out.inspect}")

  # Test CLI `rubun test` enforces yjit_in_tests=false even when parent env has RUBY_YJIT_ENABLE=1 + RUBYOPT=--yjit
  fake_rails = File.join(app_dir, "bin", "rails")
  File.write(fake_rails, <<~'SH')
    #!/usr/bin/env ruby
    puts "ARGS=#{ARGV.inspect} ENV_YJIT=#{ENV['RUBY_YJIT_ENABLE'].inspect} YJIT_ON=#{RubyVM::YJIT.enabled?}"
  SH
  FileUtils.chmod(0o755, fake_rails)

  File.write(File.join(app_dir, "config", "initializers", "rubun.rb"), <<~'RUBY')
    Rubun.configure do |config|
      config.server = false
      config.yjit_in_tests = false
    end
  RUBY
  out, st = Open3.capture2e(
    { "RUBY_YJIT_ENABLE" => "1", "RUBYOPT" => "--yjit" },
    RUBY_BIN, GEM_EXE, "test", "test/models/foo_test.rb",
    chdir: app_dir
  )
  check("cli_rubun_test_enforces_yjit_off",
        st.success? && out.include?('ENV_YJIT="0"') && out.include?("YJIT_ON=false") && out.include?('["test", "test/models/foo_test.rb"]'),
        "out=#{out.inspect}")

  # Flip initializer to yjit_in_tests = true -> CLI enables YJIT!
  File.write(File.join(app_dir, "config", "initializers", "rubun.rb"), <<~'RUBY')
    Rubun.configure do |config|
      config.server = false
      config.yjit_in_tests = true
    end
  RUBY
  out, st = Open3.capture2e(
    { "RUBY_YJIT_ENABLE" => "0", "RUBYOPT" => "" },
    RUBY_BIN, GEM_EXE, "test",
    chdir: app_dir
  )
  check("cli_rubun_test_respects_yjit_on_config",
        st.success? && out.include?('ENV_YJIT="1"') && out.include?("YJIT_ON=true"),
        "out=#{out.inspect}")
end

# 6. Generator smoke test using Rails::Generators (loaded via bench/ci_rails_app bundle if available)
fixture_dir = File.join(REPO_ROOT, "bench/ci_rails_app")
if Dir.exist?(fixture_dir) && File.file?(File.join(fixture_dir, "Gemfile.lock"))
  gen_script = <<~RUBY
    $LOAD_PATH.unshift(#{GEM_LIB.inspect})
    require "rubun"
    require "generators/rubun/install/install_generator"
    require "tmpdir"
    Dir.mktmpdir("rubun_gen_") do |d|
      File.write(File.join(d, ".gitignore"), "log/*.log\\n")
      Rubun::Generators::InstallGenerator.start([], destination_root: d, behavior: :invoke)
      init1 = File.read(File.join(d, "config", "initializers", "rubun.rb"))
      gi1 = File.read(File.join(d, ".gitignore"))
      # Idempotent second run must not duplicate .gitignore lines
      Rubun::Generators::InstallGenerator.start(["--force", "--server", "--yjit-in-tests"], destination_root: d, behavior: :invoke)
      init2 = File.read(File.join(d, "config", "initializers", "rubun.rb"))
      gi2 = File.read(File.join(d, ".gitignore"))
      ok = init1.include?("config.server = false") &&
           init1.include?("config.yjit_in_tests = false") &&
           init2.include?("config.server = true") &&
           init2.include?("config.yjit_in_tests = true") &&
           gi1.include?("/rubun/*.so") &&
           gi2.scan("/rubun/*.so").size == 1
      puts ok ? "GEN_OK" : "GEN_FAIL:\n\#{init1}\n---\n\#{init2}\n---\n\#{gi2}"
    end
  RUBY
  out, st = Open3.capture2e(
    { "BUNDLE_GEMFILE" => File.join(fixture_dir, "Gemfile"), "RUBY_YJIT_ENABLE" => "0" },
    RUBY_BIN, "-rbundler/setup", "-e", gen_script,
    chdir: fixture_dir
  )
  check("rails_install_generator_defaults_flags_and_gitignore",
        st.success? && out.include?("GEN_OK"),
        "out=#{out.inspect}")

  # 7. Live Rails::Application + Rubun::Railtie tests (YJIT off default vs YJIT on opt-in)
  railtie_off = <<~RUBY
    $LOAD_PATH.unshift(#{GEM_LIB.inspect})
    require "tmpdir"; require "rails"; require "rubun"
    class RubunSmokeOffApp < Rails::Application
      config.root = Dir.mktmpdir
      config.eager_load = false
      config.secret_key_base = "x" * 64
      config.yjit = true
    end
    RubunSmokeOffApp.initialize!
    puts [RubyVM::YJIT.enabled?, RubunSmokeOffApp.config.yjit, RubunSmokeOffApp.config.rubun.server?, RubunSmokeOffApp.config.rubun.yjit_in_tests?].inspect
  RUBY
  out, st = Open3.capture2e(
    { "BUNDLE_GEMFILE" => File.join(fixture_dir, "Gemfile"), "RAILS_ENV" => "test", "RUBY_YJIT_ENABLE" => "0" },
    RUBY_BIN, "--disable-yjit", "-rbundler/setup", "-e", railtie_off,
    chdir: fixture_dir
  )
  check("railtie_live_rails_app_disables_yjit_in_tests_by_default",
        st.success? && out.strip == "[false, false, false, false]",
        "out=#{out.inspect}")

  railtie_on = <<~RUBY
    $LOAD_PATH.unshift(#{GEM_LIB.inspect})
    require "tmpdir"; require "rails"; require "rubun"
    class RubunSmokeOnApp < Rails::Application
      config.root = Dir.mktmpdir
      config.eager_load = false
      config.secret_key_base = "x" * 64
      config.yjit = false
      config.rubun.yjit_in_tests = true
    end
    RubunSmokeOnApp.initialize!
    puts [RubyVM::YJIT.enabled?, RubunSmokeOnApp.config.yjit, RubunSmokeOnApp.config.rubun.yjit_in_tests?].inspect
  RUBY
  out, st = Open3.capture2e(
    { "BUNDLE_GEMFILE" => File.join(fixture_dir, "Gemfile"), "RAILS_ENV" => "test", "RUBY_YJIT_ENABLE" => "0" },
    RUBY_BIN, "--disable-yjit", "-rbundler/setup", "-e", railtie_on,
    chdir: fixture_dir
  )
  check("railtie_live_rails_app_enables_yjit_in_tests_when_configured",
        st.success? && out.strip == "[true, true, true]",
        "out=#{out.inspect}")
end

# Opt-in integration with the installed Rails fixture bundle. This exercises the
# same CLI entry point used in CI/Docker and runs Rails itself after compaction.
if ENV["RUBUN_TEST_ALL_GEMS"] == "1"
  fixture = File.join(REPO_ROOT, "bench/ci_rails_app")
  Dir.mktmpdir("rubun_all_gems") do |dir|
    app = File.join(dir, "app")
    FileUtils.mkdir_p(app)
    %w[app bin config db lib public test Gemfile Gemfile.lock Rakefile config.ru].each do |entry|
      FileUtils.cp_r(File.join(fixture, entry), app)
    end
    FileUtils.mkdir_p(File.join(app, "storage"))
    env = { "BUNDLE_GEMFILE" => File.join(app, "Gemfile"), "RUBUN_BIN" => RUBUN_RS_BIN,
            "RUBUN_AOT_PATH" => File.join(dir, "fixture.#{RbConfig::CONFIG['DLEXT']}"), "RUBUN_BUNDLE_NAME" => "fixture",
            "RAILS_ENV" => "test", "CI" => "true" }
    build = -> { Open3.capture2e(env, RUBY_BIN, "-rbundler/setup", GEM_EXE, "build", "--compile-gems=all", chdir: app) }
    cold, st = build.call
    check("all_gems_cold_build", st.success? && cold.match?(%r{gem hits=0/[1-9]}), cold)
    if st.success?
      File.open(File.join(app, "app/models/column.rb"), "a") do |file|
        file.puts "class Column; def cache_probe(n); n * 7; end; end"
      end
      warm, st = build.call
      check("all_gems_app_edit_isolated", st.success? && warm.match?(%r{app hits=3/4 \| gem hits=([1-9]\d*)/\1\b}), warm)
      _, st = Open3.capture2e(env.merge("RUBUN_DISABLE" => "1"), RUBY_BIN, "bin/rails", "db:prepare", chdir: app)
      check("all_gems_test_database", st.success?)
      runner = <<~'SCRIPT'
        require_relative "config/environment"
        table = Arel::Table.new(:widgets)
        abort "Arel C fastpath lost" unless table["id"].equal?(table["id"])
        original = Arel::Table.instance_method(:_rubun_orig_arel_table_aref)
        abort "Arel aliased an AOT wrapper" unless RubyVM::InstructionSequence.of(original)
        root = Bundler.load.specs["actiontext"].first.full_gem_path
        abort "missing engine view" unless Dir.glob("#{root}/app/views/**/*.html.erb").any? { |f| Rubun.__erb_lookup_index(f) }
        GC.verify_compaction_references(double_heap: true, toward: :empty)
        load "bin/rails"
      SCRIPT
      %w[--disable-yjit --yjit].each do |flag|
        out, st = Open3.capture2e(env.merge("RUBUN_REQUIRED" => "1"), RUBY_BIN, flag, "-e", runner, "test", chdir: app)
        check("all_gems_rails_suite_#{flag}", st.success? && out.include?("0 failures, 0 errors"), out)
      end
    end
  end
end

puts "Gem Test Summary: #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
