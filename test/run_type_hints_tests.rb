#!/usr/bin/env ruby
# frozen_string_literal: true

# Issue #16: Static Type Hints (--type-hints), ActiveRecord RubunIC (-12),
# and Zero-Hash ERB Stack Locals Regression Suite.
#
# Verifies 100% CRuby/Rails behavioral parity, XSS safety, and runtime
# invalidation/deopt across:
#   1. scripts/extract_type_hints.rb (schema.rb + models + controllers + views + RBS)
#   2. --type-hints per-(Class, method) Sema ROI, guarded receiver-typed devirt
#      (RubunDirectCache + mock / subclass / define_method / nil / duck-type deopt)
#   3. Fused ERB::Escape.html_escape(x.to_s) & CGI.escapeHTML(x.to_s)
#      (Fixnum, nil, UTF-8, US-ASCII, BINARY fallback, custom #to_s, shadowed const)
#   4. ActiveRecord RubunIC (-12) column reads & Zero-Hash ERB stack locals
#      & typed ERB <%= %> (SafeBuffer XSS guard, strict_locals, local_assigns,
#      nested partials, exception TLS cleanup, MissingAttributeError, dirty writes,
#      singleton mocks, define_method invalidation) under BOTH YJIT=off and YJIT=on.

require "json"
require "tmpdir"
require "fileutils"
require "open3"
require "rbconfig"
require "erb/escape"
require "cgi/escape"

ROOT = File.expand_path("..", __dir__)
COMPILER = ENV["RUBUN_RS"] || File.join(ROOT, "rust", "target", "release", "rubun-rs")
EXTRACTOR = File.join(ROOT, "scripts", "extract_type_hints.rb")
CI_APP = File.join(ROOT, "bench", "ci_rails_app")
DLEXT = RbConfig::CONFIG["DLEXT"]

$passed = 0
$failed = 0

def assert_eq(expected, actual, msg = "")
  if expected == actual
    $passed += 1
  else
    $failed += 1
    warn "FAIL: #{msg}\n  expected: #{expected.inspect} (#{expected.class})\n  actual:   #{actual.inspect} (#{actual.class})"
  end
end

def assert_true(cond, msg = "")
  if cond
    $passed += 1
  else
    $failed += 1
    warn "FAIL: #{msg} (expected truthy)"
  end
end

def run_cmd(*cmd, env: {}, chdir: nil)
  opts = chdir ? { chdir: chdir } : {}
  stdout, stderr, status = Open3.capture3(env, *cmd, **opts)
  unless status.success?
    raise "Command failed (#{status.exitstatus}): #{cmd.join(' ')}\nSTDOUT:\n#{stdout}\nSTDERR:\n#{stderr}"
  end
  stdout
end

# ── 1. Extractor unit checks (ci_rails_app + synthetic RBS) ──────────────────
puts "=== [1/4] scripts/extract_type_hints.rb (schema.rb + RBS + ERB propagation) ==="
Dir.mktmpdir("rubun_th_extract_") do |dir|
  rbs_dir = File.join(dir, "sig")
  FileUtils.mkdir_p(rbs_dir)
  File.write(File.join(rbs_dir, "item_extra.rbs"), <<~RBS)
    class Item
      @cached_score: Integer?
      def excerpt: () -> String
      def tag_list: () -> Array[String]
      def priority_rank: () -> Integer
      def self.default_priority: () -> String
    end
  RBS

  out_json = File.join(dir, "hints.json")
  run_cmd(RbConfig.ruby, EXTRACTOR, "--app", CI_APP, "--rbs-dir", rbs_dir, "-o", out_json)
  doc = JSON.parse(File.read(out_json))

  assert_eq(1, doc["schema_version"], "schema_version == 1")
  assert_eq("integer", doc.dig("classes", "Item", "ar_columns", "id", "type"), "Item#id column type")
  assert_eq(false, doc.dig("classes", "Item", "ar_columns", "id", "nullable"), "Item#id non-nullable")
  assert_eq("string", doc.dig("classes", "Item", "ar_columns", "title", "type"), "Item#title column type")
  assert_eq(true, doc.dig("classes", "Column", "ar_columns", "wip_limit", "nullable"), "Column#wip_limit nullable")
  assert_eq({ "class" => "Board" }, doc.dig("classes", "Item", "methods", "instance", "board", "return"), "Item#board belongs_to")
  assert_eq({ "relation" => "Comment" }, doc.dig("classes", "Item", "methods", "instance", "comments", "return"), "Item#comments has_many")
  assert_eq("string", doc.dig("classes", "Item", "methods", "instance", "excerpt", "return"), "RBS Item#excerpt return")
  assert_eq({ "array" => "string" }, doc.dig("classes", "Item", "methods", "instance", "tag_list", "return"), "RBS Item#tag_list return")
  assert_eq("string", doc.dig("classes", "Item", "methods", "singleton", "default_priority", "return"), "RBS Item.default_priority")
  assert_eq({ "union" => %w[integer nil] }, doc.dig("classes", "Item", "ivars", "@cached_score"), "RBS @cached_score nullable ivar")
  assert_eq({ "class" => "Item" }, doc.dig("erb_templates", "app/views/boards/_item_tile.html.erb", "locals", "item"), "ERB partial local propagation: _item_tile item")
  assert_eq({ "class" => "Comment" }, doc.dig("erb_templates", "app/views/items/_comment.html.erb", "locals", "comment"), "ERB partial local propagation: _comment comment")
end

# ── 2. Guarded receiver-typed devirt + per-(Class, method) Sema + html_escape ─
puts "=== [2/4] Guarded receiver-typed devirt, Sema ROI, and fused html_escape ==="
Dir.mktmpdir("rubun_th_core_") do |dir|
  rb_file = File.join(dir, "typed_demo.rb")
  hints_file = File.join(dir, "hints.json")
  keep_rs = File.join(dir, "rs")
  so_file = File.join(dir, "typed_demo.#{DLEXT}")

  File.write(rb_file, <<~RUBY)
    # frozen_string_literal: true
    require "erb/escape"
    require "cgi/escape"

    class ScoreCard
      attr_reader :base
      def initialize(base)
        @base = base
      end

      def call(mult)
        @base * mult + 1
      end

      def bonus
        @base + 10
      end
    end

    class SubScoreCard < ScoreCard
      def call(mult)
        @base * mult + 100
      end
    end

    class DuckCard
      def call(mult)
        -mult
      end
    end

    class ScoreRunner
      def run_typed(card, mult)
        # 'call' is in POLY_YARV_NAMES; typed receiver keeps ROI high and emits guarded devirt
        a = card.call(mult)
        b = card.bonus
        a + b
      end

      def run_escape_erb(str_val, int_val)
        [
          ERB::Escape.html_escape(str_val.to_s),
          ERB::Escape.html_escape(int_val.to_s)
        ]
      end

      def run_escape_append(out, str_val, int_val)
        out << ERB::Escape.html_escape(str_val.to_s)
        out << ":"
        out << CGI.escapeHTML(int_val.to_s)
        out
      end

      def run_escape_cgi(str_val, int_val)
        [
          CGI.escapeHTML(str_val.to_s),
          CGI.escapeHTML(int_val.to_s)
        ]
      end
    end

    module ShadowedEsc
      module CGI
        def self.escapeHTML(s)
          "SHADOWED:" + s
        end
      end

      def self.run(s)
        CGI.escapeHTML(s.to_s)
      end
    end
  RUBY

  File.write(hints_file, JSON.pretty_generate({
    "schema_version" => 1,
    "generator" => "test",
    "classes" => {
      "ScoreCard" => {
        "kind" => "class",
        "methods" => {
          "instance" => {
            "call" => { "params" => [{ "name" => "mult", "type" => "integer" }], "return" => "integer" },
            "bonus" => { "params" => [], "return" => "integer" }
          }
        }
      },
      "ScoreRunner" => {
        "kind" => "class",
        "methods" => {
          "instance" => {
            "run_typed" => {
              "params" => [
                { "name" => "card", "type" => { "class" => "ScoreCard" } },
                { "name" => "mult", "type" => "integer" }
              ],
              "return" => "integer"
            },
            "run_escape_erb" => {
              "params" => [
                { "name" => "str_val", "type" => "string?" },
                { "name" => "int_val", "type" => "integer?" }
              ],
              "return" => { "array" => "string" }
            },
            "run_escape_append" => {
              "params" => [
                { "name" => "out", "type" => "string" },
                { "name" => "str_val", "type" => "string?" },
                { "name" => "int_val", "type" => "integer?" }
              ],
              "return" => "string"
            },
            "run_escape_cgi" => {
              "params" => [
                { "name" => "str_val", "type" => "string?" },
                { "name" => "int_val", "type" => "integer?" }
              ],
              "return" => { "array" => "string" }
            }
          }
        }
      },
      "ShadowedEsc" => {
        "kind" => "class",
        "methods" => {
          "singleton" => {
            "run" => {
              "params" => [{ "name" => "s", "type" => "string" }],
              "return" => "string"
            }
          }
        }
      }
    }
  }))

  run_cmd(COMPILER, "compile", "--patch-bundle", "--bundle-name", "typed_demo",
          "--type-hints", hints_file, "--keep-rs", keep_rs,
          rb_file, "-o", so_file)

  gen_rs = Dir.glob(File.join(keep_rs, "part_*.rs")).map { |f| File.read(f) }.join("\n")
  assert_true(gen_rs.include?("rubun_direct_matches"), "typed receiver devirt emits RubunDirectCache guard")
  assert_true(gen_rs.include?("rubun_erb_html_escape_checked"), "fused html_escape emits rubun_erb_html_escape_checked")
  assert_true(gen_rs.include?("rubun_erb_html_escape_append_checked"), "zero-alloc << html_escape emits rubun_erb_html_escape_append_checked")

  script = <<~RUBY
    require #{rb_file.inspect}
    require #{so_file.inspect}
    Rubun.activate_aot!

    runner = ScoreRunner.new
    card = ScoreCard.new(5)

    # 1. Normal typed call
    raise "normal" unless runner.run_typed(card, 3) == (5 * 3 + 1) + (5 + 10)

    # 2. Subclass override deopt
    sub = SubScoreCard.new(5)
    raise "subclass" unless runner.run_typed(sub, 3) == (5 * 3 + 100) + (5 + 10)

    # 3. Singleton mock deopt
    mocked = ScoreCard.new(5)
    def mocked.call(mult)
      777 + mult
    end
    raise "singleton mock" unless runner.run_typed(mocked, 3) == (777 + 3) + (5 + 10)
    # Original card still works after mock
    raise "after mock" unless runner.run_typed(card, 4) == (5 * 4 + 1) + (5 + 10)

    # 4. Duck-typed unrelated receiver deopt
    duck = DuckCard.new
    def duck.bonus; 50; end
    raise "duck" unless runner.run_typed(duck, 3) == -3 + 50

    # 5. Runtime define_method invalidation on ScoreCard
    ScoreCard.define_method(:bonus) { 999 }
    raise "define_method" unless runner.run_typed(card, 3) == (5 * 3 + 1) + 999

    # 6. Fused ERB::Escape.html_escape & CGI.escapeHTML
    raw = %q{a&b<c>d"e'f}
    exp = "a&amp;b&lt;c&gt;d&quot;e&#39;f"
    r1 = runner.run_escape_erb(raw, -42)
    raise "erb utf8+int: \#{r1.inspect}" unless r1 == [exp, "-42"]
    raise "erb enc utf8" unless r1[0].encoding == Encoding::UTF_8
    raise "erb enc int" unless r1[1].encoding == Encoding::US_ASCII

    us = "hi <world>".encode(Encoding::US_ASCII)
    r2 = runner.run_escape_cgi(us, 0)
    raise "cgi usascii+0: \#{r2.inspect}" unless r2 == ["hi &lt;world&gt;", "0"]
    raise "cgi enc usascii" unless r2[0].encoding == Encoding::US_ASCII

    r3 = runner.run_escape_erb(nil, nil)
    raise "erb nil: \#{r3.inspect}" unless r3 == ["", ""]
    raise "erb nil enc" unless r3[0].encoding == Encoding::US_ASCII

    # Non-UTF8 / ASCII-8BIT fallback
    bin = "a<b".dup.force_encoding(Encoding::ASCII_8BIT)
    r4 = runner.run_escape_erb(bin, 7)
    raise "bin fallback" unless r4[0] == "a&lt;b" && r4[0].encoding == Encoding::ASCII_8BIT

    # Custom #to_s object passed into typed slot -> must fall back and invoke #to_s!
    custom = Object.new
    def custom.to_s; "<custom>"; end
    r5 = runner.run_escape_cgi(custom, custom)
    raise "custom to_s: \#{r5.inspect}" unless r5 == ["&lt;custom&gt;", "&lt;custom&gt;"]

    # Zero-alloc out << html_escape(x.to_s) fastpath + Array fallback
    buf = +""
    runner.run_escape_append(buf, "a<b", -99)
    raise "append fastpath: \#{buf.inspect}" unless buf == "a&lt;b:-99"
    arr = []
    runner.run_escape_append(arr, "x&y", 42)
    raise "append array fallback: \#{arr.inspect}" unless arr == ["x&amp;y", ":", "42"]

    # Shadowed CGI constant must NOT trigger stdlib fastpath!
    raise "shadowed cgi" unless ShadowedEsc.run("<b>") == "SHADOWED:<b>"

    puts "CORE_OK"
  RUBY

  clean_env = { "RUBY_YJIT_ENABLE" => nil }
  out = run_cmd(RbConfig.ruby, "--disable-yjit", "-e", script, env: clean_env)
  assert_true(out.include?("CORE_OK"), "core typed devirt + deopt + html_escape runtime checks")
end

# ── 3 & 4. Full Rails ActiveRecord IC (-12) + Zero-Hash ERB + Typed ERB XSS ──
# Run against bench/ci_rails_app under BOTH YJIT=off AND YJIT=on!
Dir.mktmpdir("rubun_th_rails_") do |dir|
  hints_file = File.join(dir, "ci_hints.json")
  so_file = File.join(dir, "ci_rails_th.#{DLEXT}")

  run_cmd(RbConfig.ruby, EXTRACTOR, "--app", CI_APP, "-o", hints_file)
  rb_files = Dir.glob(File.join(CI_APP, "{app,lib}", "**", "*.rb")).sort
  run_cmd(COMPILER, "compile", "--patch-bundle", "--rails-app-dir", CI_APP,
          "--bundle-name", "ci_rails_th", "--type-hints", hints_file,
          "--split-parts", "4", *rb_files, "-o", so_file)

  rails_env = {
    "RAILS_ENV" => "production",
    "SECRET_KEY_BASE" => "test-secret-key-base-for-rubun-issue16-suite-0123456789abcdef",
    "BUNDLE_GEMFILE" => File.join(CI_APP, "Gemfile")
  }

  # Ensure DB is prepared and seeded
  run_cmd("bundle", "exec", "bin/rails", "db:prepare", "db:seed", env: rails_env, chdir: CI_APP)

  # Capture exact CRuby baseline HTML for all 4 routes
  baseline_script = <<~RUBY
    require File.join(#{CI_APP.inspect}, "config/environment")
    require "rack/mock"
    app = Rails.application
    out = {}
    ["/", "/boards/bench-board", "/boards/bench-board/items/1", "/docs"].each do |path|
      env = Rack::MockRequest.env_for("http://example.org" + path)
      status, _hdrs, body = app.call(env)
      html = +""
      body.each { |c| html << c }
      body.close if body.respond_to?(:close)
      raise "baseline \#{path} status=\#{status}" unless status == 200
      out[path] = html
        .gsub(/name="csrf-token" content="[^"]+"/, 'name="csrf-token" content="CSRF"')
        .gsub(/\\d{4}-\\d{2}-\\d{2}[ T]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2}| UTC)?/, "TIMESTAMP")
    end
    File.write(#{File.join(dir, "baseline.json").inspect}, JSON.generate(out))
    puts "BASELINE_OK"
  RUBY
  run_cmd("bundle", "exec", RbConfig.ruby, "-e", baseline_script, env: rails_env)

  %w[off on].each_with_index do |yjit_mode, idx|
    puts "=== [#{idx + 3}/4] Rails AR IC (-12) + Zero-Hash ERB + Typed ERB XSS (YJIT=#{yjit_mode}) ==="
    yjit_flag = yjit_mode == "on" ? ["--yjit"] : ["--disable-yjit"]
    mode_env = rails_env.merge("RUBY_YJIT_ENABLE" => (yjit_mode == "on" ? "1" : nil))

    verify_script = <<~RUBY
      #{"RubyVM::YJIT.define_singleton_method(:enable) { false } if defined?(RubyVM::YJIT)" if yjit_mode == "off"}
      require File.join(#{CI_APP.inspect}, "config/environment")
      #{"raise 'YJIT unexpectedly enabled!' if defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?" if yjit_mode == "off"}
      require "rack/mock"
      require #{so_file.inspect}
      Rubun.activate_aot!

      baseline = JSON.parse(File.read(#{File.join(dir, "baseline.json").inspect}))
      app = Rails.application

      # 1. Exact HTML byte-for-byte parity across all routes (warmup + check)
      2.times do
        baseline.each do |path, expected_html|
          env = Rack::MockRequest.env_for("http://example.org" + path)
          status, _hdrs, body = app.call(env)
          html = +""
          body.each { |c| html << c }
          body.close if body.respond_to?(:close)
          raise "status mismatch on \#{path}: \#{status}" unless status == 200
          norm = html
            .gsub(/name="csrf-token" content="[^"]+"/, 'name="csrf-token" content="CSRF"')
            .gsub(/\\d{4}-\\d{2}-\\d{2}[ T]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2}| UTC)?/, "TIMESTAMP")
          unless norm == expected_html
            raise "HTML mismatch on \#{path} (YJIT=#{yjit_mode}): got \#{norm.bytesize}B vs expected \#{expected_html.bytesize}B"
          end
        end
      end

      # 2. Direct ERB partial rendering: SafeBuffer XSS guard, nil, dirty write,
      #    singleton mock, MissingAttributeError, define_method invalidation!
      controller = BoardsController.new
      controller.request = ActionDispatch::TestRequest.create
      view = controller.view_context
      board = Board.find_by!(slug: "bench-board")
      item = board.items.first!

      # 2a. Dirty attribute mutation reflected immediately in AR IC (-12)
      orig_title = item.title
      item.title = "<script>alert(1)</script>"
      rendered_xss = view.render(partial: "boards/item_tile", locals: { board: board, item: item })
      raise "XSS not escaped!" unless rendered_xss.include?("&lt;script&gt;alert(1)&lt;/script&gt;")
      raise "raw script leaked!" if rendered_xss.include?("<script>alert(1)</script>")

      # 2b. SafeBuffer in a "string"-hinted <%= item.priority %> slot must NOT be double-escaped!
      def item.priority
        "<b>SAFE_PRIO</b>".html_safe
      end
      rendered_safe = view.render(partial: "boards/item_tile", locals: { board: board, item: item })
      raise "SafeBuffer double-escaped or missing: \#{rendered_safe}" unless rendered_safe.include?("><b>SAFE_PRIO</b></span>")
      # Restore item singleton
      item = board.items.first!

      # 2c. Nullable column nil in typed slot + integer column
      col = board.columns.first!
      col.wip_limit = nil
      col_html = view.render(partial: "boards/column", locals: { board: board, column: col, items: [item] })
      raise "column nil wip_limit failed" unless col_html.include?(item.title)

      # 2d. Singleton mock on AR column reader deopts AR IC (-12)
      mocked_item = board.items.first!
      def mocked_item.author_email
        "mocked-singleton@example.com"
      end
      html_mock = view.render(partial: "boards/item_tile", locals: { board: board, item: mocked_item })
      raise "AR singleton mock failed" unless html_mock.include?("mocked-singleton@example.com")
      # Non-mocked item still works on same IC site!
      html_real = view.render(partial: "boards/item_tile", locals: { board: board, item: item })
      raise "AR post-mock failed" unless html_real.include?(item.author_email)

      # 2e. select(:id) missing attribute MUST still raise ActiveModel::MissingAttributeError!
      partial_item = Item.select(:id, :board_id, :column_id).find(item.id)
      raised_missing = false
      begin
        view.render(partial: "boards/item_tile", locals: { board: board, item: partial_item })
      rescue ActionView::Template::Error => e
        raised_missing = e.cause.is_a?(ActiveModel::MissingAttributeError)
      rescue ActiveModel::MissingAttributeError
        raised_missing = true
      end
      raise "MissingAttributeError was not raised!" unless raised_missing

      # 2f. TLS stack-locals cleanup after exception inside partial!
      # After the exception in 2e, rendering a normal partial must see clean locals!
      html_after_exc = view.render(partial: "boards/tag_badge", locals: { tag_name: "post-exc", count: 7 })
      raise "post-exception stack locals broken: \#{html_after_exc}" unless html_after_exc.include?("post-exc") && html_after_exc.include?("7")

      # 2g. Runtime define_method override on Item#author_email invalidates AR IC (-12) epoch!
      Item.define_method(:author_email) { "override-epoch@example.com" }
      begin
        html_ov = view.render(partial: "boards/item_tile", locals: { board: board, item: item })
        raise "AR define_method override failed" unless html_ov.include?("override-epoch@example.com")
      ensure
        Item.remove_method(:author_email)
      end
      # After remove_method, stock AR column reader works again!
      html_restored = view.render(partial: "boards/item_tile", locals: { board: board, item: item })
      raise "AR post-remove_method failed" unless html_restored.include?(item.author_email)

      # 2h. Typed AR IC inside AOT Ruby method (Item#to_summary_hash)
      summary = item.to_summary_hash
      raise "to_summary_hash id" unless summary[:id] == item.id
      raise "to_summary_hash title" unless summary[:title] == item.title
      raise "to_summary_hash priority" unless summary[:priority] == item.priority

      # 2i. Wave 29: Direct AOT partial render (including nested Zero-Hash stack-locals!) with
      #     BOTH 5-arg Timed and 1-arg EventObject render_partial.action_view subscribers!
      w29_p_timed = []
      w29_p_ev = []
      w29_psub_t = ActiveSupport::Notifications.subscribe("render_partial.action_view") { |n, s, f, id, p| w29_p_timed << [n, s, f, id, p] }
      w29_psub_e = ActiveSupport::Notifications.subscribe("render_partial.action_view") { |ev| w29_p_ev << ev }
      w29_pr_calls = 0
      w29_ptp = TracePoint.new(:call) do |t|
        w29_pr_calls += 1 if "\#{t.defined_class}#\#{t.method_id}" == "ActionView::PartialRenderer#render"
      end
      begin
        # Warm cache once, then trace a nested partial render (column -> item_tile via stack locals!)
        view.render(partial: "boards/column", locals: { board: board, column: col, items: [item] })
        w29_p_timed.clear
        w29_p_ev.clear
        w29_ptp.enable do
          html_sub = view.render(partial: "boards/column", locals: { board: board, column: col, items: [item] })
          raise "W29 partial html missing title" unless html_sub.include?(item.title)
        end
        raise "W29 PartialRenderer#render leaked (\#{w29_pr_calls} calls)" unless w29_pr_calls == 0
        raise "W29 timed partial events: expected >=2, got \#{w29_p_timed.size}" unless w29_p_timed.size >= 2
        raise "W29 ev partial events: expected == timed" unless w29_p_ev.size == w29_p_timed.size
        first_t = w29_p_timed.first
        first_e = w29_p_ev.first
        raise "W29 timed Time check" unless first_t[1].is_a?(Time) && first_t[2].is_a?(Time) && first_t[2] >= first_t[1]
        raise "W29 shared payload Hash" unless first_e.payload.equal?(first_t[4])
        idents = w29_p_timed.map { |e| File.basename(e[4][:identifier].to_s) }
        raise "W29 identifier missing: \#{idents.inspect}" unless idents.include?("_item_tile.html.erb") && idents.include?("_column.html.erb")
        raise "W29 layout expected nil" unless first_t[4][:layout].nil?
        raise "W29 locals missing" unless first_t[4][:locals].is_a?(Hash) && !first_t[4][:locals].empty?

        # Exception inside AOT partial must still deliver payload[:exception] & [:exception_object]!
        w29_p_timed.clear
        exc_caught = false
        begin
          view.render(partial: "boards/item_tile", locals: { board: board, item: partial_item })
        rescue ActionView::Template::Error, ActiveModel::MissingAttributeError
          exc_caught = true
        end
        raise "W29 partial exc not raised" unless exc_caught
        raise "W29 partial exc notif missing" unless w29_p_timed.size == 1 && w29_p_timed[0][4][:exception].is_a?(Array) && w29_p_timed[0][4][:exception_object].is_a?(Exception)
      ensure
        ActiveSupport::Notifications.unsubscribe(w29_psub_t)
        ActiveSupport::Notifications.unsubscribe(w29_psub_e)
      end

      puts "RAILS_#{yjit_mode.upcase}_OK"
    RUBY

    out = run_cmd("bundle", "exec", RbConfig.ruby, *yjit_flag, "-e", verify_script, env: mode_env)
    assert_true(out.include?("RAILS_#{yjit_mode.upcase}_OK"), "Rails AR IC + Zero-Hash ERB + XSS parity (YJIT=#{yjit_mode})")
  end
end

# ── 5. Synthetic ERB strict_locals + local_assigns + exception TLS test ──────
puts "=== [Bonus] ERB strict_locals + local_assigns + nested exception TLS ==="
Dir.mktmpdir("rubun_th_erb_edge_") do |dir|
  views = File.join(dir, "app", "views", "edge")
  FileUtils.mkdir_p(views)
  File.write(File.join(views, "host.html.erb"), <<~ERB)
    <div class="host">
      <%= render "edge/strict_box", label: @label %>
      <%= render partial: "edge/strict_box", locals: { label: @label, count: 9 } %>
      <%= render "edge/uses_la", alpha: "A", beta: 2 %>
      <%= render "edge/static_la", flag: false, actions: nil %>
      <%= render "edge/static_la", flag: true %>
      <%= render "edge/outer", outer_label: "OUT", inner_label: "IN" %>
    </div>
  ERB
  File.write(File.join(views, "boom_host.html.erb"), <<~ERB)
    <div class="boom">
      <%= render "edge/boom", msg: "explode" %>
    </div>
  ERB
  File.write(File.join(views, "_outer.html.erb"), <<~ERB)
    <section><%= outer_label %>:<%= render "edge/strict_box", label: inner_label, count: 4 %>:<%= outer_label %></section>
  ERB
  File.write(File.join(views, "_strict_box.html.erb"), <<~ERB)
    <%# locals: (label:, count: 1) -%>
    <p><%= label %>:<%= count %></p>
  ERB
  File.write(File.join(views, "_uses_la.html.erb"), <<~ERB)
    <p><%= local_assigns[:alpha] %>-<%= local_assigns[:beta] %>-<%= local_assigns.keys.sort.join(",") %></p>
  ERB
  File.write(File.join(views, "_static_la.html.erb"), <<~ERB)
    <div class="sla"><%= local_assigns[:flag].inspect %>|<%= local_assigns.key?(:flag) %>|<%= local_assigns.key?(:nope) %>|<%= local_assigns.fetch(:actions, true).inspect %>|<%= local_assigns.fetch(:missing_k, "D") %></div>
  ERB
  File.write(File.join(views, "_boom.html.erb"), <<~ERB)
    <% raise RuntimeError, "BOOM:\#{msg}" %>
  ERB

  dummy_rb = File.join(dir, "app", "dummy.rb")
  File.write(dummy_rb, "module EdgeDummy; def self.ok; 1; end; end\n")
  keep_rs = File.join(dir, "rs")
  so_file = File.join(dir, "erb_edge.#{DLEXT}")

  run_cmd(COMPILER, "compile", "--patch-bundle", "--rails-app-dir", dir,
          "--bundle-name", "erb_edge", "--keep-rs", keep_rs, dummy_rb, "-o", so_file)

  gen_rs = Dir.glob(File.join(keep_rs, "part_*.rs")).map { |f| File.read(f) }.join("\n")
  assert_true(gen_rs.include?("rubun_erb_render_static_locals_or_call"), "ERB host emits zero-Hash static partial call")
  assert_true(gen_rs.include?("_sl_ptr: *const RubunErbStackLocals"), "ERB partial emits direct-arg stack-locals ABI (zero TLS)")
  assert_true(gen_rs.include?("rubun_erb_stack_locals_to_hash_from"), "ERB partial escaping local_assigns emits lazy Hash materializer")
  assert_true(gen_rs.scan("rubun_erb_stack_locals_to_hash_from").size == 1, "ERB partial with static local_assigns[:sym]/key?/fetch skips Hash materialization")

  rails_env = { "BUNDLE_GEMFILE" => File.join(CI_APP, "Gemfile") }
  edge_script = <<~RUBY
    require "action_view"
    require #{so_file.inspect}
    Rubun.activate_aot!

    lookup = ActionView::LookupContext.new([#{File.join(dir, "app", "views").inspect}])
    view = ActionView::Base.with_empty_template_cache.new(lookup, { label: "hello" }, nil)

    # First trigger an exception inside an AOT stack-locals partial and verify TLS restoration!
    caught = nil
    begin
      view.render(template: "edge/boom_host")
    rescue StandardError => e
      caught = e.message
    end
    raise "expected BOOM exception, got \#{caught.inspect}" unless caught&.include?("BOOM:explode")

    # Now render host template with strict_locals, local_assigns, and 2-level nested stack locals!
    html = view.render(template: "edge/host")
    raise "strict default missing: \#{html}" unless html.include?("<p>hello:1</p>")
    raise "strict override missing: \#{html}" unless html.include?("<p>hello:9</p>")
    raise "local_assigns missing: \#{html}" unless html.include?("<p>A-2-alpha,beta</p>")
    raise "static_la false/nil failed: \#{html}" unless html.include?('<div class="sla">false|true|false|nil|D</div>')
    raise "static_la default failed: \#{html}" unless html.include?('<div class="sla">true|true|false|true|D</div>')
    raise "nested outer/inner stack locals corrupted: \#{html}" unless html.include?("<section>OUT:<p>IN:4</p>\\n:OUT</section>") || html.include?("<section>OUT:<p>IN:4</p>:OUT</section>")
    puts "ERB_EDGE_OK"
  RUBY
  out = run_cmd("bundle", "exec", RbConfig.ruby, "-e", edge_script, env: rails_env)
  assert_true(out.include?("ERB_EDGE_OK"), "ERB strict_locals + local_assigns + nested + exception TLS cleanup")
end

# ── 6. Zero-config db/schema.rb RubunArIC + GC.compact + primary_key= + non-AR + interp ──
puts "=== [Bonus 2] Zero-config db/schema.rb RubunArIC + GC.compact + non-AR + long interpolation ==="
Dir.mktmpdir("rubun_schema_aric_") do |dir|
  app_files = Dir.glob(File.join(CI_APP, "app", "**", "*.rb")).sort
  probe_rb = File.join(dir, "aric_probe.rb")
  File.write(probe_rb, <<~'RUBY')
    class PoroTitleHolder
      attr_reader :title

      def initialize(title)
        @title = title
      end
    end

    module AricProbe
      def self.read_cols(obj)
        [obj.id, obj.title, obj.priority]
      end

      def self.read_title(obj)
        obj.title
      end

      def self.read_name(obj)
        obj.name
      end

      def self.read_id_and_ts(obj)
        [obj.id, obj.created_at, obj.updated_at]
      end

      def self.long_mixed_interp(obj, ts, tail)
        "#{obj.id}:#{ts}:#{tail}"
      end
    end
  RUBY
  keep_rs = File.join(dir, "rs")
  so_file = File.join(dir, "ci_zero_cfg.#{DLEXT}")

  # Compile WITHOUT --type-hints so db/schema.rb auto-discovery drives RubunArIC!
  run_cmd(COMPILER, "compile", "--patch-bundle", "--rails-app-dir", CI_APP,
          "--bundle-name", "ci_zero_cfg", "--keep-rs", keep_rs, *app_files, probe_rb, "-o", so_file)

  gen_rs = Dir.glob(File.join(keep_rs, "part_*.rs")).map { |f| File.read(f) }.join("\n")
  assert_true(gen_rs.include?("RubunArIC::new()"), "Zero-config build emits compact 64B RubunArIC from db/schema.rb")
  assert_true(gen_rs.include?("rubun_ar_ic_call("), "Zero-config build routes schema columns via rubun_ar_ic_call")

  rails_env = {
    "BUNDLE_GEMFILE" => File.join(CI_APP, "Gemfile"),
    "RAILS_ENV" => "test",
    "SECRET_KEY_BASE" => "test-secret-key-base-for-rubun-schema-aric-0123456789abcdef"
  }
  run_cmd("bundle", "exec", "bin/rails", "db:prepare", env: rails_env, chdir: CI_APP)

  verify_zero_cfg = <<~RUBY
    require File.expand_path("config/environment", #{CI_APP.inspect})
    require #{probe_rb.inspect}
    require #{so_file.inspect}
    Rubun.activate_aot!

    # Populate multiple rows so IndexedRow + AR_CIDX_RING O(1) path executes across rows & GC.compact!
    ws = Workspace.first || Workspace.create!(name: "SchemaWS", slug: "schema-ws-\#{Process.pid}")
    board = ws.boards.first || ws.boards.create!(name: "DemoBoard", slug: "demo-board-\#{Process.pid}")
    col = board.columns.first || board.columns.create!(name: "Todo", position: 1)
    5.times do |i|
      Item.find_or_create_by!(title: "SchemaIC-\#{i}", board: board, column: col) do |it|
        it.priority = "high"
        it.position = i + 1
        it.author_email = "user\#{i}@example.com"
        it.moved_at = Time.current
      end
    end

    items = Item.where(board: board).order(:id).to_a
    raise "expected >= 5 items" unless items.size >= 5

    # Read across rows twice via AOT RubunArIC (1st fills ring + tests string equal? parity, 2nd hits casted + O(1) Fixnum)
    first_cols = items.map { |it| AricProbe.read_cols(it) }
    second_cols = items.map { |it| AricProbe.read_cols(it) }
    raise "cols mismatch" unless first_cols == second_cols
    raise "summary mismatch" unless items.map(&:to_summary_hash) == items.map(&:to_summary_hash)
    # String memoization identity parity (ActiveRecord returns same String object on repeated reads)
    s1 = AricProbe.read_title(items.first)
    s2 = AricProbe.read_title(items.first)
    raise "string equal? parity failed" unless s1.equal?(s2)

    # GC.compact safety on canonical schema pools & 2-slot RubunArIC pinned classes!
    GC.compact if GC.respond_to?(:compact)
    items2 = Item.where(board: board).order(:id).to_a
    raise "post-GC.compact mismatch" unless items2.map { |it| AricProbe.read_cols(it) } == first_cols

    # Unprepared IN (...) query canonical cidx + 2-model polymorphic AR callsites (.name, .id, .created_at)!
    in_items = Item.where(id: items2.map(&:id)).order(:id).to_a
    raise "IN query mismatch" unless in_items.map { |it| AricProbe.read_cols(it) } == first_cols
    raise "Symbol#name failed" unless AricProbe.read_name(:hello) == "hello"
    b_reloaded = Board.find(board.id)
    c_reloaded = Column.find(col.id)
    3.times do
      raise "poly AR .name Board failed" unless AricProbe.read_name(b_reloaded) == board.name
      raise "poly AR .name Column failed" unless AricProbe.read_name(c_reloaded) == col.name
      id_b, ca_b, ua_b = AricProbe.read_id_and_ts(b_reloaded)
      id_i, ca_i, ua_i = AricProbe.read_id_and_ts(in_items.first)
      raise "poly AR id/ts Board failed" unless id_b == board.id && ca_b == board.created_at && ua_b == board.updated_at
      raise "poly AR id/ts Item failed" unless id_i == in_items.first.id && ca_i == in_items.first.created_at && ua_i == in_items.first.updated_at
    end

    # Non-AR object sharing column names (:id, :title, :priority) AND AOT PORO sharing :title
    # (Wave 20: schema columns sharing a user AOT method name still get 2-slot RubunArIC!)
    FakeItem = Struct.new(:id, :title, :priority)
    fake = FakeItem.new(999, "NonAR", "high")
    poro = PoroTitleHolder.new("AotPoroTitle")
    raise "non-AR RubunArIC failed" unless AricProbe.read_cols(fake) == [999, "NonAR", "high"]
    raise "AOT PORO RubunArIC .title failed" unless AricProbe.read_title(poro) == "AotPoroTitle"
    raise "AR post-PORO .title failed" unless AricProbe.read_title(items2.first) == items2.first.title
    # Real AR object still works at the exact same callsite after non-AR polymorphic hit!
    raise "AR post-non-AR failed" unless AricProbe.read_cols(items2.first) == first_cols.first

    # primary_key= mutation must invalidate RubunArIC immediately
    orig_pk = Item.primary_key
    begin
      Item.primary_key = "title"
      it_pk = Item.where(board: board).first
      got_pk = AricProbe.read_cols(it_pk).first
      raise "primary_key= invalidation failed: got \#{got_pk.inspect}" unless got_pk == it_pk.title
    ensure
      Item.primary_key = orig_pk
    end
    it_pk_back = Item.where(board: board).first
    raise "primary_key restore failed" unless AricProbe.read_cols(it_pk_back).first.is_a?(Integer)

    # Long (>512B) & mixed UTF-8 + US-ASCII (iso8601) string interpolation parity inside AOT method
    ts = Time.utc(2026, 12, 15, 19, 0, 0).iso8601
    long_utf8 = "café-" * 140
    interp = AricProbe.long_mixed_interp(it_pk_back, ts, long_utf8)
    raise "long mixed interp encoding" unless interp.encoding == Encoding::UTF_8
    raise "long mixed interp content" unless interp.start_with?("\#{it_pk_back.id}:2026-12-15T19:00:00Z:café-") && interp.bytesize > 600

    puts "ZERO_CFG_ARIC_OK"
  RUBY
  out = run_cmd("bundle", "exec", RbConfig.ruby, "--yjit", "-e", verify_zero_cfg, env: rails_env)
  assert_true(out.include?("ZERO_CFG_ARIC_OK"), "Zero-config db/schema.rb RubunArIC + GC.compact + primary_key= + non-AR + interp")
end

puts ""
puts "Type-hints / AR IC / Zero-Hash ERB tests: #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
