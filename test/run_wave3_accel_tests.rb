#!/usr/bin/env ruby
# frozen_string_literal: true

# Permanent regression suite for rubun Wave 3+ Rails & Multi-DB Accelerators
# (runs cleanly under BOTH --disable-yjit AND --yjit):
#   1. SQLite3 SIMD/NEON/SSE2 LIKE extension (ASCII CI, UTF-8 _, ESCAPE, NULL, PRAGMA case_sensitive_like)
#   2. Zero-DOM Streaming SIMD HTML5 SafeList & Full Sanitizer (XSS + Loofah byte-for-byte parity)
#   3. Native Rust ActionDispatch::Journey Compressed Segment Trie Router (static/param/format/HEAD/regex/glob)
#   4. Batched CSPRNG + Word XOR + CCHmac CSRF (mask_token / xor_byte_strings / csrf_token_hmac)
#   5. Rack::ETag ActiveSupport::SafeBuffer native SHA256 fast path
#   6. Arel::Table#[] flyweight cache + alias_attribute safety
#   7. ActiveRecord::Base.current_role / current_shard / current_preventing_writes C fast path
#   8. I18n::Backend::Simple#lookup zero-alloc dotted ASCII path + Symbol alias fallback
#   9. Importmap::ImportmapTagsHelper frozen SafeBuffer cache + clear_cache invalidation
#  10. Non-UTC TimeWithZone ISO8601 JSON encoding (Brasilia -03:00!)
#  11. Fork-safe Rename-Deferred FileUtils.rm_rf (RUBUN_ASYNC_RM_RF=1)

require "open3"
require "tmpdir"
require "fileutils"

RUBUN_RS_BIN = File.expand_path("../rust/target/release/rubun-rs", __dir__)
RAILS_APP    = File.expand_path("../bench/ci_rails_app", __dir__)
RUBY_BIN     = ENV["RUBY"] || "ruby"
ENV["RBENV_VERSION"] ||= "4.0.6"

abort "rubun-rs not found at #{RUBUN_RS_BIN}." unless File.executable?(RUBUN_RS_BIN)

SCRIPT = <<~'RUBY'
  require "tmpdir"
  require "fileutils"
  require "digest"
  require "openssl"
  require "sqlite3"
  require "rails-html-sanitizer"
  require File.expand_path("config/environment", ENV.fetch("RUBUN_RAILS_APP"))

  # Capture unpatched reference outputs BEFORE rubun activates
  sl5_ref = Rails::HTML5::SafeListSanitizer.new
  fl5_ref = Rails::HTML5::FullSanitizer.new
  SAN_CASES = [
    "<p>Hello <strong>world</strong> &amp; <a href=\"https://example.com\" title=\"a &quot;b&quot;\">link</a></p>",
    "<p>a &quot;b&quot; &#39;c&#39; &amp; &lt;x&gt;</p>",
    "<p class=\"a\" onclick=\"evil()\" data-foo=\"1\">hi<br/>there</p>",
    "<a href=\"javascript:alert(1)\">click</a>",
    "<a href=\"vbscript:msgbox(1)\">vb</a>",
    "<a href=\"data:text/html,<script>alert(1)</script>\">data</a>",
    "<a href=\"/boards/1#top\">rel</a> <a href=\"mailto:x@y.com\">mail</a>",
    "<p>Bad <script>alert(1)</script> text</p>",
    "<p>Comment <!-- hidden --> text</p>",
    "<p><br/><hr/></p>",
    "<table><tr><td>cell</td></tr></table>",
    "<img src=\"/img.png\" alt=\"pic\" />",
    "<div><span><b>unclosed",
    "<p style=\"color:red\">styled</p>",
    "Plain text & < > \"quotes\"",
    ""
  ].freeze
  ref_sl5_default = SAN_CASES.map { |h| sl5_ref.sanitize(h) }
  ref_sl5_custom  = SAN_CASES.map { |h| sl5_ref.sanitize(h, tags: %w[p strong a br], attributes: %w[href]) }
  ref_sl5_style   = sl5_ref.sanitize("<p style=\"color:red; background:url(javascript:alert(1))\">x</p>", tags: %w[p], attributes: %w[style])
  ref_fl5         = SAN_CASES.map { |h| fl5_ref.sanitize(h) }

  # Reference Brasilia JSON BEFORE rubun activates
  br_time = Time.utc(2026, 6, 15, 18, 30, 45).in_time_zone("Brasilia")
  ref_br_json = ActiveSupport::JSON.encode({ t: br_time, label: "br_tz" })

  # Force the same set of Rails methods to exist for both sides of the comparison.
  ActionController::Parameters
  ActiveModel::Errors
  ActiveSupport::StringInquirer
  I18n.available_locales = (I18n.available_locales + [:en, :de]).uniq
  I18n.backend.store_translations(:en, wave10: { title: "Title", hello: "Hi %{name} %{n}", reserved: "%{scope}", cats: { one: "cat", other: "cats" } })
  I18n.backend.store_translations(:de, wave10: { title: "Titel" })
  wave10_results = lambda do
    query = lambda do |&block|
      begin
        block.call
      rescue StandardError => e
        [e.class.name, e.message]
      end
    end
    hash = { "title" => [{ id: 2 }], -42 => "index" }
    sub = Class.new(Hash)[hash]
    errors = ActiveModel::Errors.new(Object.new)
    params = ActionController::Parameters.new(id: nil)
    inquirer = ActiveSupport::StringInquirer.new("café")
    {
      translation: I18n.translate("wave10.title", locale: :en),
      interpolation: I18n.t("wave10.hello", locale: :en, name: "Jo", n: -42),
      missing: I18n.t("wave10.missing", locale: :en),
      default: I18n.t("wave10.missing", locale: :en, default: "fallback"),
      default_hit: I18n.t("wave10.title", locale: :en, default: -> { raise "unused default" }),
      plural: I18n.t("wave10.cats", locale: :en, count: 2),
      scope: I18n.t(:title, scope: :wave10, locale: :en),
      reserved: query.call { I18n.t("wave10.reserved", name: "X", locale: :en) },
      locale: I18n.with_locale(:de) { I18n.t("wave10.title") },
      keys: [hash, sub].map { |h| %i[symbolize_keys stringify_keys deep_symbolize_keys deep_stringify_keys].map { |m| h.public_send(m) } },
      errors: [errors.empty?, (errors.add(:base, "bad") && errors.size), errors.empty?, errors.clear, errors.size],
      params: [params.empty?, params.include?("id"), params.key?(:id), params.key?(:missing)],
      inquirer: [inquirer.café?, inquirer.test?, "test".inquiry.test?, query.call { inquirer.public_send(:absent_method) }.first]
    }
  end
  yaml_parity = lambda do
    shared = { item: "shared" }
    cycle = []
    cycle << cycle
    objects = [{ widget: { kinds: [:blue, "red"], empty: {} }, enabled: true },
               [[{ one: 1, two: [false, nil] }], ["", {}]], [shared, shared], cycle,
               { ("k" * 1500) => "longkey" },
               { "quoted: key" => "text with spaces", "blank" => "", "choice" => "ON" }]
    objects.concat([{ "the key" => ["New York", "São Paulo", "日付", "true", "129", "A@host", "A: B", "👾"] },
                    { "longword" * 10 => "a plain value which needs wrapping" },
                    { "deep" => [{ "plain key" => "A/B?c=x" }] }])
    objects << { "url" => "https://example.com/a#b", "rate" => -12.75, "zero" => -0.0,
                 "price" => "001.25", "id" => "001234567890123456789", "sign" => "-041.0",
                 "uuid" => "3c19ec63-f02c-4111-990f-bc43301d54cf", "notes" => "O'Neal, A&B",
                 "string" => "A: punctuation, B # literal" }
    options = [{}, { permitted_classes: [Symbol], aliases: true }, { permitted_symbols: [:widget] },
               { line_width: 20, aliases: true, permitted_classes: [Symbol] }]
    capture = ->(&op) { begin; [:ok, op.call]; rescue StandardError => e; [e.class.name, e.message]; end }
    dumps = objects.flat_map { |object| [Psych.dump(object), object.to_yaml, Psych.dump(object, nil), *options.map { |o| capture.call { Psych.safe_dump(object, **o) } }] }
    docs = [Psych.dump(objects[0]), Psych.dump(objects[1]), Psych.dump([shared, shared]),
            "---\nouter:\n  items:\n  - one\n  - two\n  tail: []\nlast: value\n",
            "---\n'<<':\n  merged: value\n", *["\u0085", "\u2028", "\u2029"].map { |sep| "---\nname: 'Linha#{sep}  Sul'\n" },
            "---\na: title\n  broken: indent\n", "---\nfirst: &ref [a]\nsecond: *ref\n"]
    strings = ["São Paulo", "Alpha 21 (unit)", " a ", "a: b", "hello # foo", "O'Neal", "one\ntwo",
               "root", "NULL", "2025-12-01", "\u0085x", "one\u2028two", "日付"]
    docs.concat(strings.flat_map { |v| [Psych.dump(v), Psych.dump({ "the key" => v }), Psych.dump([v])] })
    docs.concat([%q(--- "quoted\\path"), %q(--- "joined\nline"), %q(--- 'O''Neal'),
                 "---\n\"quoted:key\": value\n", "---\n- \"a: b\"\n", "---\n'<<': mapped\n"])
    reads = docs.flat_map do |doc|
      [{}, { permitted_classes: [Symbol], aliases: true }, { permitted_classes: [Symbol], permitted_symbols: [:widget] },
       { symbolize_names: true, freeze: true }].map { |o| capture.call { Psych.safe_load(doc, **o) } }
    end
    [dumps, reads]
  end
  require "rails/dom/testing/assertions/selector_assertions/html_selector"
  dom_classes = Rails::Dom::Testing::Assertions::SelectorAssertions
  dom_parity = lambda do
    html = dom_classes::HTMLSelector.allocate
    context = dom_classes::SubstitutionContext.new
    captures = ->(&blk) { begin; blk.call; rescue StandardError => e; e.class; end }
    collapse = ["", "simple", "one two", "  one\n  two\r\t", "\v\f", " a\u00A0 日 ", "a".freeze,
                "bad\xff".b.force_encoding("UTF-8"), "z".encode("UTF-16LE")].map do |input|
      text = input.frozen? ? input : input.dup
      [captures.call { v = html.send(:collapse_html_whitespace!, text); [v.nil?, v.equal?(text)] }, text]
    end
    sub = [["#plain", [], false], ["#日", [3], false], ["td[?]", [:name], false], ["th[?]", [/a/], true],
           ["? ?", [Object.new], false]].map do |str, args, present|
      values = args.dup
      result = context.substitute!(str, values, present)
      [result, result.equal?(str), values.size]
    end
    context.instance_variable_set(:@substitute, "@")
    [collapse, sub, context.substitute!("a@b", ["x"])]
  end
  blank_parity = lambda do
    samples = ["", "  \n", "x", "\u00a0", " ".encode("UTF-16LE"), "x".encode("UTF-16BE"),
               *%w[UTF-8 US-ASCII ASCII-8BIT].map { |enc| ("prefix".b + [255].pack("C")).force_encoding(enc) }]
    samples.product(%i[blank? present? presence]).map do |value, method|
      begin
        [:ok, value.public_send(method)]
      rescue ArgumentError, EncodingError => e
        [e.class, e.message]
      end
    end
  end
  json_parity = lambda do
    previous = ActiveSupport.parse_json_times
    ActiveSupport.parse_json_times = true
    texts = [['"ordinary"', '"2025-01-02"', '"2025-1-3T1:00:00Z"', '"2025-19-40"', '"0000-xx"'],
             ['{"v":["ordinary",1,false,null,{"date":"2025-02-01"}]}', '[{},[],1234,"non date"]']].flatten
    converted = texts.map { |text| ActiveSupport::JSON.decode(text) }
    invalid = [Encoding::UTF_8, Encoding::US_ASCII].map do |encoding|
      begin
        ActiveSupport::JSON.encode({ "nested" => [[0xe9].pack("C").force_encoding(encoding)] })
      rescue StandardError => error
        error.class
      end
    end
    frozen = [[], {}].map do |value|
      begin
        ActiveSupport::JSON.send(:convert_dates_from, value.freeze)
      rescue FrozenError => e
        e.class
      end
    end
    [converted, frozen, invalid]
  ensure
    ActiveSupport.parse_json_times = previous
  end
  indifferent = lambda do
    simple = { id: 1, "label" => "hi", nested: [{ id: 2 }] }
    exotic = Class.new(Hash) { def nested_under_indifferent_access; :custom; end }.new
    with_default = { array: [exotic], exotic: exotic }
    with_default.default_proc = ->(h, k) { k }
    converted = with_default.with_indifferent_access
    updated = simple.with_indifferent_access
    updated.update({ id: 2 }) { |key, old, new_val| [key, old, new_val] }
    left = { a: { b: 1 }, c: [], only: 4 }
    right = { a: { d: 3 }, c: 7 }
    plain = left.deep_merge(right)
    blocked = left.deep_merge(right) { |key, _, rhs| [key, rhs] }
    special = Class.new(Hash) { def deep_merge?(_); false; end }.new
    frozen = begin; {}.freeze.deep_merge!({}); nil; rescue FrozenError => e; e.class; end
    [plain, blocked, { k: special }.deep_merge({ k: 2 }), frozen, left, right,
     updated.to_hash, converted[:array], converted[:exotic], converted[:missing], converted[:array].equal?(with_default[:array])]
  end
  class WaveFindRecord < ActiveRecord::Base
    self.abstract_class = true
    establish_connection(adapter: "sqlite3", database: ":memory:")
  end
  WaveFindRecord.with_connection do |db|
    db.create_table(:wave_shelves) { |t| t.string :title }
    db.create_table(:wave_books) { |t| t.string :name; t.integer :shelf_id }
  end
  class WaveShelf < WaveFindRecord; end
  class WaveBook < WaveFindRecord
    belongs_to :shelf, class_name: "WaveShelf", optional: true
    alias_attribute :title, :name
    after_find { @found = true }
    after_initialize { @initialized = true }
    attr_reader :found, :initialized
  end
  shelf = WaveShelf.create!(title: "box")
  book = WaveBook.create!(name: "read", shelf: shelf)
  find_parity = lambda do
    capture = lambda do |&lookup|
      result = lookup.call
      result.is_a?(WaveBook) ? [result.id, result.found, result.initialized] : result
    rescue StandardError => error
      [error.class.name, error.message]
    end
    identity = Object.new
    identity.define_singleton_method(:id) { shelf.id }
    mutated = {}
    mutating_key = Object.new
    mutating_key.define_singleton_method(:to_s) { mutated[:second] = 2; "name" }
    mutated[mutating_key] = "read"
    conditions = [{ id: book.id }.freeze, { "name" => "read" }, { title: "read" }, { name: nil },
                  { name: ["read"] }, { id: 0..3 }, { shelf: shelf }, { shelf: identity },
                  { id: identity }, { name: "read", id: book.id }, { bogus: 1 }, {}, mutated]
    conditions.map { |h| capture.call { WaveBook.find_by(h) } } +
      [capture.call { WaveBook.where(name: "other").scoping { WaveBook.find_by(id: book.id) } },
       capture.call { WaveBook.find_by("name = ?", "read") }]
  end
  find_reference = find_parity.call
  attribute_copy_probe = lambda do
    immutable = ActiveModel::Type::Integer.new
    mutable = ActiveModel::Type::String.new
    toggled = ActiveModel::Type::Value.new
    toggles = [true, false]
    toggled.define_singleton_method(:mutable?) { toggles.shift }
    make = ->(ty) { ActiveModel::Attribute.from_database("name", +"value", ty) }
    num, text, custom = [immutable, mutable, toggled].map(&make)
    # Materialize a mutable cast value before copying it.
    text.value
    duplicate = text.dup_or_share
    duplicate.value << "!"
    overridden = make.call(mutable)
    overridden.define_singleton_method(:dup) { :changed }
    [num.dup_or_share.equal?(num), text.value, duplicate.value, duplicate.equal?(text),
     custom.dup_or_share.equal?(custom), custom.dup_or_share.equal?(custom), overridden.dup_or_share]
  end
  attribute_copy_reference = attribute_copy_probe.call
  reflection_probe = lambda do
    parent = Class.new { def inherited_attr; end }
    child = Class.new(parent) do
      def visible_attr; end
      protected def protected_attr; end
      private def private_attr; end
    end
    look = ->(key) { ActiveRecord::Base.method_defined_within?(key, child, parent) }
    values = [:visible_attr, "protected_attr", :private_attr, :inherited_attr, :absent_attr].map(&look)
    child.define_method(:absent_attr) {}
    values << look.call(:absent_attr)
    child.send(:remove_method, :absent_attr)
    values << look.call(:absent_attr)
    child.define_singleton_method(:method_defined?) { |_| true }
    values << look.call(:custom_reflection)
    values
  end
  reflection_reference = reflection_probe.call

  require "arel/collectors/composite"
  require "arel/collectors/bind"
  require "arel/collectors/sql_string"
  collector_probe = lambda do
    sql = Arel::Collectors::SQLString.new
    binds = Arel::Collectors::Bind.new
    c = Arel::Collectors::Composite.new(sql, binds)
    returned = c << "a" << "日本"
    c.add_bind(7) { |index| "?" }
    coercion = Object.new
    coercion.define_singleton_method(:to_str) { "z" }
    c << coercion
    vals = c.value
    custom = []
    right = Object.new
    right.define_singleton_method(:<<) { |str| custom << str }
    odd = Arel::Collectors::Composite.new(sql, right)
    odd << "x"
    c.singleton_class.send(:define_method, :right) { right }
    c << "y"
    [returned.equal?(c), vals.first.dup, vals.last, custom]
  end
  collector_reference = collector_probe.call

  hwia_reference = indifferent.call
  dom_reference = dom_parity.call
  blank_reference = blank_parity.call
  json_reference = json_parity.call
  inflector_parity = lambda do
    ["HTTP::API2Handler", "foo-42BAR", "A::B::::C", "camelCase".b, "x".encode("UTF-16LE"),
     :SymbolField, nil, "Straße::Ünicode", "unchanged", "A" * 300].map do |term|
      value = ActiveSupport::Inflector.underscore(term)
      [value, value.encoding, value.frozen?, term.equal?(value)]
    rescue StandardError => e
      [e.class, e.message]
    end
  end
  attr_pattern = ActiveModel::AttributeMethods::ClassMethods.const_get(:AttributeMethodPattern)
  pattern_parity = lambda do
    ["%s", "saved_%s?", "%s%s", "%-5s", "é_%s", "%s".b].product([:id, "date", "café", 10, ["x", "y"]]).map do |fmt, name|
      pattern = attr_pattern.new
      pattern.instance_variable_set(:@method_name, fmt)
      begin
        value = pattern.method_name(name)
        [value, value.encoding, value.frozen?]
      rescue StandardError => e
        [e.class, e.message]
      end
    end
  end
  inflector_stub = Class.new do
    include ActiveSupport::Inflector
    attr_reader :calls
    def inflections
      @calls = (@calls || 0) + 1
      Struct.new(:acronyms_underscore_regex).new(/(?:(?<=([A-Za-z]))|\b)(iOS)(?=\b|[^a-z])/)
    end
  end
  custom_underscore = -> {
    inf = inflector_stub.new
    [inf.underscore("User::iOSDevice"), inf.underscore("unchanged"), inf.calls]
  }
  custom_inflector_ref = custom_underscore.call
  pattern_ref = pattern_parity.call
  inflector_ref = inflector_parity.call
  yaml_reference = yaml_parity.call
  wave10_reference = wave10_results.call

  # Activate rubun Wave 3 accelerations
  require ENV.fetch("RUBUN_TEST_BUNDLE")
  Rubun.activate_aot!

  passed = 0
  failed = 0
  check = ->(name, cond, detail = nil) do
    if cond
      puts "  [PASS] #{name}"
      passed += 1
    else
      warn "  [FAIL] #{name}#{detail ? " — #{detail}" : ""}"
      failed += 1
    end
  end

  # 1. SQLite3 SIMD LIKE extension
  db = SQLite3::Database.new(":memory:")
  db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT)")
  long_prefix = "x" * 96
  db.execute("INSERT INTO items (body) VALUES (?)", ["#{long_prefix}Hello World 100% café"])
  db.execute("INSERT INTO items (body) VALUES (?)", ["#{long_prefix}another row"])
  db.execute("INSERT INTO items (body) VALUES (?)", [nil])

  check.call("sqlite_like_ci_substr", db.get_first_value("SELECT count(*) FROM items WHERE body LIKE '%hello WORLD%'") == 1)
  check.call("sqlite_like_ci_miss", db.get_first_value("SELECT count(*) FROM items WHERE body LIKE '%nomatch%'") == 0)
  check.call("sqlite_like_prefix", db.get_first_value("SELECT 'AbCdEf' LIKE 'abc%'") == 1)
  check.call("sqlite_like_suffix", db.get_first_value("SELECT 'AbCdEf' LIKE '%DEF'") == 1)
  check.call("sqlite_like_utf8_underscore_1", db.get_first_value("SELECT 'café' LIKE 'caf_'") == 1)
  check.call("sqlite_like_utf8_underscore_2", db.get_first_value("SELECT 'café' LIKE 'caf__'") == 0)
  check.call("sqlite_like_non_ascii_exact", db.get_first_value("SELECT 'É' LIKE 'é'") == 0)
  check.call("sqlite_like_escape_hit", db.get_first_value("SELECT '100%' LIKE '100\\%' ESCAPE '\\'") == 1)
  check.call("sqlite_like_escape_miss", db.get_first_value("SELECT '100x' LIKE '100\\%' ESCAPE '\\'") == 0)
  check.call("sqlite_like_null_prop", db.get_first_value("SELECT NULL LIKE '%a%'").nil? && db.get_first_value("SELECT 'a' LIKE NULL").nil?)
  esc_err = begin
    db.get_first_value("SELECT 'a' LIKE 'a' ESCAPE 'ab'")
    false
  rescue SQLite3::SQLException => e
    e.message.include?("ESCAPE")
  end
  check.call("sqlite_like_bad_escape_raises", esc_err)
  db.execute("PRAGMA case_sensitive_like = ON")
  check.call("sqlite_like_pragma_case_sensitive", db.get_first_value("SELECT 'Hello' LIKE '%hello%'") == 0 && db.get_first_value("SELECT 'Hello' LIKE '%Hello%'") == 1)
  db.close

  # 2. Zero-DOM Streaming SIMD HTML5 SafeList & Full Sanitizer
  sl5 = Rails::HTML5::SafeListSanitizer.new
  fl5 = Rails::HTML5::FullSanitizer.new
  got_sl5_default = SAN_CASES.map { |h| sl5.sanitize(h) }
  got_sl5_custom  = SAN_CASES.map { |h| sl5.sanitize(h, tags: %w[p strong a br], attributes: %w[href]) }
  got_sl5_style   = sl5.sanitize("<p style=\"color:red; background:url(javascript:alert(1))\">x</p>", tags: %w[p], attributes: %w[style])
  got_fl5         = SAN_CASES.map { |h| fl5.sanitize(h) }
  check.call("sanitizer_sl5_default_16cases_exact", got_sl5_default == ref_sl5_default, "diff=#{got_sl5_default.zip(ref_sl5_default).reject { |a, b| a == b }.inspect}")
  check.call("sanitizer_sl5_custom_16cases_exact", got_sl5_custom == ref_sl5_custom, "diff=#{got_sl5_custom.zip(ref_sl5_custom).reject { |a, b| a == b }.inspect}")
  check.call("sanitizer_sl5_style_css_fallback", got_sl5_style == ref_sl5_style, "got=#{got_sl5_style.inspect} exp=#{ref_sl5_style.inspect}")
  check.call("sanitizer_fl5_16cases_exact", got_fl5 == ref_fl5, "diff=#{got_fl5.zip(ref_fl5).reject { |a, b| a == b }.inspect}")
  check.call("sanitizer_nil_returns_nil", sl5.sanitize(nil).nil? && fl5.sanitize(nil).nil?)
  check.call("sanitizer_prune_fallback", Rails::HTML5::SafeListSanitizer.new(prune: true).sanitize("<p>ok<bad>gone</bad></p>") == "<p>ok</p>")

  # 3. Native Rust ActionDispatch::Journey Compressed Segment Trie Router
  rs = ActionDispatch::Routing::RouteSet.new
  rs.draw do
    get "/up", to: proc { [200, {}, ["up"]] }
    get "/api/docs.md", to: proc { [200, {}, ["docs.md"]] }
    get "/api/v1/boards", to: proc { [200, {}, ["boards"]] }
    get "/api/v1/boards/:slug", to: proc { |env| [200, {}, [env["action_dispatch.request.path_parameters"][:slug]]] }
    post "/api/v1/boards/:slug/cards", to: proc { |env| [201, {}, [env["action_dispatch.request.path_parameters"][:slug]]] }
    get "/items/:id", to: proc { |env| [200, {}, ["num:#{env["action_dispatch.request.path_parameters"][:id]}"]] }, constraints: { id: /\d+/ }
    get "/:slug(/*path)", to: proc { |env| p = env["action_dispatch.request.path_parameters"]; [200, {}, ["glob:#{p[:slug]}:#{p[:path]}"]] }
  end
  call_rs = ->(method, path) do
    env = Rack::MockRequest.env_for("http://example.com#{path}", method: method)
    rs.call(env)
  end
  check.call("journey_static_up", call_rs.call("GET", "/up")[2] == ["up"])
  check.call("journey_head_fallback_get", call_rs.call("HEAD", "/up")[0] == 200)
  check.call("journey_literal_dot", call_rs.call("GET", "/api/docs.md")[2] == ["docs.md"])
  check.call("journey_opt_format", begin
    r = rs.router
    req = ActionDispatch::Request.new(Rack::MockRequest.env_for("http://example.com/api/v1/boards/demo.json"))
    got_p = nil
    r.recognize(req) { |_rt, params| got_p = params; break }
    got_p[:slug] == "demo" && got_p[:format] == "json"
  end)
  check.call("journey_percent_decode_utf8", call_rs.call("GET", "/api/v1/boards/hello%20caf%C3%A9")[2] == ["hello café"])
  check.call("journey_verb_dispatch", call_rs.call("POST", "/api/v1/boards/my-b/cards")[0] == 201)
  check.call("journey_tier2_regex_num", call_rs.call("GET", "/items/42")[2] == ["num:42"])
  check.call("journey_tier2_regex_miss_to_glob", call_rs.call("GET", "/items/abc")[2] == ["glob:items:abc"])
  check.call("journey_trailing_slash_glob", call_rs.call("GET", "/my-site/")[2] == ["glob:my-site:"])

  # 4. Batched CSPRNG + Word XOR + CCHmac CSRF
  ctrl_cls = Class.new(ActionController::Base) do
    self.allow_forgery_protection = true
    public :form_authenticity_token, :valid_authenticity_token?, :xor_byte_strings, :csrf_token_hmac
    def initialize
      super
      @_test_session = {}
    end
    def session; @_test_session; end
  end
  c = ctrl_cls.new
  c.request = ActionDispatch::Request.new("REQUEST_METHOD" => "POST", "PATH_INFO" => "/items")
  t1 = c.form_authenticity_token
  t2 = c.form_authenticity_token
  check.call("csrf_tokens_distinct_and_valid", t1 != t2 && c.valid_authenticity_token?(c.session, t1) && c.valid_authenticity_token?(c.session, t2))
  check.call("csrf_tampered_rejected", !c.valid_authenticity_token?(c.session, t1.reverse))
  x1 = "a" * 32
  x2 = "B" * 32
  check.call("csrf_xor_byte_strings_exact", c.xor_byte_strings(x1, x2) == (0...32).map { |i| (x1.getbyte(i) ^ x2.getbyte(i)).chr }.join)
  real_tok = c.send(:real_csrf_token, c.session)
  exp_hmac = OpenSSL::HMAC.digest(OpenSSL::Digest::SHA256.new, real_tok, "test#post")
  check.call("csrf_hmac_sha256_exact", c.csrf_token_hmac(c.session, "test#post") == exp_hmac)

  # 5. Rack::ETag SafeBuffer native SHA256
  sb_body = ActiveSupport::SafeBuffer.new("<h1>hello rubun</h1>")
  etag_mw = Rack::ETag.new(->(_env) { [200, { "content-type" => "text/html" }, [sb_body]] })
  _, hdrs, _ = etag_mw.call({ "REQUEST_METHOD" => "GET" })
  exp_etag = %(W/"#{Digest::SHA256.hexdigest(sb_body)[0, 32]}")
  check.call("etag_safebuffer_exact", hdrs["etag"] == exp_etag, "got=#{hdrs["etag"].inspect} exp=#{exp_etag.inspect}")

  # 6. Arel::Table#[] flyweight cache + alias_attribute
  t_board = Board.arel_table
  a1 = t_board[:slug]
  a2 = t_board[:slug]
  a3 = t_board["slug"]
  check.call("arel_table_flyweight_identity", a1.equal?(a2) && a1.equal?(a3) && a1.relation.equal?(t_board) && a1.name == "slug")

  # 7. ActiveRecord::Base.current_role / current_shard / current_preventing_writes
  check.call("ar_current_defaults", ActiveRecord::Base.current_role == :writing && ActiveRecord::Base.current_shard == :default && ActiveRecord::Base.current_preventing_writes == false)
  pw_inside = ActiveRecord::Base.while_preventing_writes { ActiveRecord::Base.current_preventing_writes }
  check.call("ar_while_preventing_writes_respected", pw_inside == true && ActiveRecord::Base.current_preventing_writes == false)

  # 8. I18n::Backend::Simple#lookup fast path + Symbol alias fallback
  I18n.backend.store_translations(:en, { rubun_test_vp: { home: { title: "Home", alias_title: :"rubun_test_vp.home.title" } } })
  check.call("i18n_dotted_ascii_hit", I18n.t("rubun_test_vp.home.title", locale: :en) == "Home")
  check.call("i18n_symbol_alias_fallback", I18n.t("rubun_test_vp.home.alias_title", locale: :en) == "Home")
  check.call("i18n_missing_nil", I18n.backend.send(:lookup, :en, "rubun_test_vp.home.nope").nil?)
  path = +"rubun_test_vp.home.title"
  I18n.backend.store_translations(:en, rubun_test_vp: { home: { title: "Changed", other: "Other" } })
  check.call("i18n_cached_paths_read_updated_values", I18n.t(path, locale: :en) == "Changed")
  path.replace("rubun_test_vp.home.other")
  check.call("i18n_mutable_path_key", I18n.t(path, locale: :en) == "Other")
  check.call("i18n_empty_segments", I18n.t("rubun_test_vp..home.other.", locale: :en) == "Other")
  path.replace("rubun_test_vp.home.created_later")
  missing = I18n.t(path, locale: :en, default: "Missing")
  I18n.backend.store_translations(:en, rubun_test_vp: { home: { created_later: "Created" } })
  check.call("i18n_path_appearing_after_miss", [missing, I18n.t(path, locale: :en)] == ["Missing", "Created"])
  parent_config = I18n.config
  parent_locale = I18n.locale
  child = Fiber.new do
    I18n.with_locale(:de) { [I18n.config.equal?(parent_config), I18n.t("wave10.title")] }
  end
  check.call("i18n_fiber_owns_its_locale", child.resume == [false, "Titel"] &&
    I18n.config.equal?(parent_config) && I18n.locale == parent_locale)
  begin
    original_owner_check = I18n::Config.instance_method(:owned_by?)
    calls = []
    I18n::Config.define_method(:owned_by?) { |fiber| calls << fiber; original_owner_check.bind_call(self, fiber) }
    I18n.config
    check.call("i18n_redefined_fiber_ownership", calls == [Fiber.current])
  ensure
    I18n::Config.define_method(:owned_by?, original_owner_check)
  end
  GC.verify_compaction_references(expand_heap: true, toward: :empty)
  check.call("i18n_normalized_paths_survive_compaction", I18n.t(path, locale: :en) == "Created")

  # 9. Importmap::ImportmapTagsHelper cache + clear_cache invalidation
  if defined?(Importmap::ImportmapTagsHelper)
    im = Importmap::Map.new
    im.pin "application", to: "/assets/application-1.js"
    hlp_cls = Class.new do
      include ActionView::Helpers::TagHelper
      include ActionView::Helpers::OutputSafetyHelper
      include Importmap::ImportmapTagsHelper
      def path_to_asset(p); p; end
      def request; nil; end
    end
    hlp = hlp_cls.new
    r1 = hlp.javascript_importmap_tags("application", importmap: im)
    r2 = hlp.javascript_importmap_tags("application", importmap: im)
    check.call("importmap_cache_hit_identical", r1.equal?(r2) && r1.html_safe? && r1.include?("/assets/application-1.js"))
    im.pin "application", to: "/assets/application-2.js"
    r3 = hlp.javascript_importmap_tags("application", importmap: im)
    check.call("importmap_cache_invalidated_on_pin", !r3.equal?(r1) && r3.include?("/assets/application-2.js"))
  end

  # 10. Non-UTC TimeWithZone ISO8601 JSON (Brasilia -03:00!)
  got_br_json = ActiveSupport::JSON.encode({ t: br_time, label: "br_tz" })
  check.call("json_non_utc_brasilia_exact", got_br_json == ref_br_json && got_br_json.include?("-03:00"), "got=#{got_br_json} exp=#{ref_br_json}")

  # 11. Rename-Deferred FileUtils.rm_rf (RUBUN_ASYNC_RM_RF=1)
  ENV["RUBUN_ASYNC_RM_RF"] = "1"
  d_async = Dir.mktmpdir("rubun_async_rm_")
  File.write(File.join(d_async, "a.txt"), "hello")
  FileUtils.rm_rf(d_async)
  check.call("async_rm_rf_immediately_gone", !File.exist?(d_async))

  # 12. Wave 4: BroadcastLogger (1-sink + multi-sink + block yield-once + level silencing)
  io1 = StringIO.new
  lg1 = ActiveSupport::Logger.new(io1)
  lg1.level = Logger::INFO
  bl1 = ActiveSupport::BroadcastLogger.new(lg1)
  yielded_silenced = false
  bl1.debug { yielded_silenced = true; "should not log" }
  bl1.info("hello-single")
  bl1.warn { "block-warn" }
  check.call("bl_single_sink_level_and_write",
    !bl1.debug? && bl1.info? && bl1.level == Logger::INFO && !yielded_silenced &&
    io1.string == "hello-single\nblock-warn\n",
    "got=#{io1.string.inspect}")
  io2a = StringIO.new
  io2b = StringIO.new
  bl2 = ActiveSupport::BroadcastLogger.new(ActiveSupport::Logger.new(io2a), ActiveSupport::Logger.new(io2b))
  yield_cnt = 0
  bl2.info { yield_cnt += 1; "multi-once" }
  check.call("bl_multi_sink_block_yields_once",
    yield_cnt == 1 && io2a.string == "multi-once\n" && io2b.string == "multi-once\n",
    "cnt=#{yield_cnt} a=#{io2a.string.inspect} b=#{io2b.string.inspect}")

  # 13. Wave 4: ActiveRecord::LogSubscriber#sql exact byte-for-byte parity vs original Ruby
  ls_inst = ActiveRecord::LogSubscriber.new
  orig_logger = ActiveRecord::Base.logger
  orig_color = ActiveSupport::LogSubscriber.colorize_logging
  begin
    sql_cases = [
      { name: "Card Load", sql: "SELECT * FROM cards WHERE id = ? AND title = ?", cached: false,
        binds: [ActiveModel::Attribute.with_cast_value("id", 42, ActiveModel::Type::Integer.new),
                ActiveModel::Attribute.with_cast_value("title", "hello", ActiveModel::Type::String.new)],
        type_casted_binds: [42, "hello"] },
      { name: "Card Create", sql: "INSERT INTO cards (name) VALUES (?)", cached: false,
        binds: [ActiveModel::Attribute.with_cast_value("password", "secret123", ActiveModel::Type::String.new)],
        type_casted_binds: -> { ["secret123"] } },
      { name: "Card Update", sql: "UPDATE cards SET pos = 1", cached: false, binds: [] },
      { name: "Card Destroy", sql: "DELETE FROM cards WHERE id = 1", cached: false, binds: [] },
      { name: "SQL", sql: "SELECT * FROM cards FOR UPDATE", cached: true, binds: [] },
      { name: "TRANSACTION", sql: "BEGIN TRANSACTION", cached: false, binds: [] },
      { name: "TRANSACTION", sql: "ROLLBACK", cached: false, binds: [] },
      { name: "SCHEMA", sql: "SELECT name FROM sqlite_master", cached: false, binds: [] },
      { name: "Blob", sql: "INSERT INTO blobs VALUES (?)", cached: false,
        binds: [ActiveModel::Attribute.with_cast_value("data", "abcde", ActiveModel::Type::Binary.new)],
        type_casted_binds: ["abcde"] },
    ]
    all_sql_exact = true
    sql_diff = ""
    [true, false].each do |color_flag|
      ActiveSupport::LogSubscriber.colorize_logging = color_flag
      sql_cases.each do |pl|
        ev = ActiveSupport::Notifications::Event.new("sql.active_record", 10.0, 10.00234, "tx1", pl)
        io_fast = StringIO.new
        ActiveRecord::Base.logger = ActiveSupport::BroadcastLogger.new(ActiveSupport::Logger.new(io_fast))
        ls_inst.sql(ev)
        io_ref = StringIO.new
        ActiveRecord::Base.logger = ActiveSupport::BroadcastLogger.new(ActiveSupport::Logger.new(io_ref))
        ls_inst.send(:_rubun_orig_ar_ls_sql, ev)
        if io_fast.string != io_ref.string
          all_sql_exact = false
          sql_diff = "color=#{color_flag} case=#{pl[:name]} got=#{io_fast.string.inspect} exp=#{io_ref.string.inspect}"
          break
        end
      end
      break unless all_sql_exact
    end
    check.call("ar_log_subscriber_sql_exact_parity", all_sql_exact, sql_diff)
  ensure
    ActiveRecord::Base.logger = orig_logger
    ActiveSupport::LogSubscriber.colorize_logging = orig_color
  end

  # 14. Wave 4: ActiveRecord::RuntimeRegistry.call exact parity
  ActiveRecord::RuntimeRegistry.reset
  ActiveRecord::RuntimeRegistry.call("sql.active_record", 1.0, 1.005, "tx", { name: "Card Load", cached: false })
  ActiveRecord::RuntimeRegistry.call("sql.active_record", 2.0, 2.002, "tx", { name: "Card Load", cached: true })
  ActiveRecord::RuntimeRegistry.call("sql.active_record", 3.0, 3.001, "tx", { name: "TRANSACTION" })
  st_rr = ActiveRecord::RuntimeRegistry.stats
  check.call("ar_runtime_registry_exact",
    st_rr.queries_count == 2 && st_rr.cached_queries_count == 1 && (st_rr.sql_runtime - 8.0).abs < 0.001,
    "qc=#{st_rr.queries_count} cqc=#{st_rr.cached_queries_count} rt=#{st_rr.sql_runtime}")

  # 15. Wave 4: ActiveSupport::Notifications::Event#start! & #finish!
  ev_sf = ActiveSupport::Notifications::Event.new("test.wave4", nil, nil, "tx", {})
  ev_sf.start!
  _tmp_arr = Array.new(10) { |i| "s#{i}" }
  ev_sf.finish!
  check.call("notifications_event_start_finish",
    ev_sf.duration >= 0.0 && ev_sf.cpu_time >= 0.0 && ev_sf.allocations >= 10 && ev_sf.gc_time >= 0.0,
    "dur=#{ev_sf.duration} cpu=#{ev_sf.cpu_time} alloc=#{ev_sf.allocations}")

  # 16. Wave 5: OrderedOptions & InheritableOptions method_missing (getter, setter, bang)
  oo = ActiveSupport::OrderedOptions.new
  oo.foo = 123
  oo.bar = "hi"
  io_child = ActiveSupport::InheritableOptions.new(oo)
  io_child.baz = true
  bang_raised = false
  begin
    oo.missing!
  rescue KeyError
    bang_raised = true
  end
  check.call("ordered_options_method_missing",
    oo.foo == 123 && oo.bar == "hi" && oo.nope.nil? &&
    io_child.foo == 123 && io_child.baz == true && oo.foo! == 123 && bang_raised,
    "foo=#{oo.foo.inspect} child=#{io_child.foo.inspect} bang=#{bang_raised}")

  # 17. Wave 5: IsolatedExecutionState.context
  check.call("ies_context_exact",
    ActiveSupport::IsolatedExecutionState.context == Thread.current)

  # 18. Wave 5: Concurrent::Map#[] and #compute_if_absent
  cm = Concurrent::Map.new
  cm[:a] = 10
  v1 = cm.compute_if_absent(:a) { 99 }
  v2 = cm.compute_if_absent(:b) { 20 }
  check.call("concurrent_map_aref_and_cia",
    cm[:a] == 10 && cm[:missing].nil? && v1 == 10 && v2 == 20 && cm[:b] == 20,
    "a=#{cm[:a]} v1=#{v1} v2=#{v2}")

  # 19. Wave 5: Subscriber#call, LogSubscriber#call (rescue parity) & Fanout::Handle / Groups
  w5_events = []
  w5_sub_class = Class.new(ActiveSupport::LogSubscriber) do
    define_method(:ping) { |ev| w5_events << [ev.name, ev.payload[:x], ev.duration >= 0.0] }
    define_method(:boom) { |_ev| raise RuntimeError, "expected boom" }
  end
  w5_io = StringIO.new
  orig_as_ls_logger = ActiveSupport::LogSubscriber.logger
  begin
    ActiveSupport::LogSubscriber.logger = ActiveSupport::Logger.new(w5_io)
    w5_sub = w5_sub_class.new
    sub_tok1 = ActiveSupport::Notifications.subscribe("ping.w5", w5_sub)
    sub_tok2 = ActiveSupport::Notifications.subscribe("boom.w5", w5_sub)
    mono_seen = nil
    sub_tok3 = ActiveSupport::Notifications.monotonic_subscribe("ping.w5") { |n, s, f, _id, pl| mono_seen = [n, f >= s, pl[:x]] }
    ActiveSupport::Notifications.instrument("ping.w5", x: 7) { 1 + 1 }
    ActiveSupport::Notifications.instrument("boom.w5", {}) { 2 + 2 }
    ActiveSupport::Notifications.unsubscribe(sub_tok1)
    ActiveSupport::Notifications.unsubscribe(sub_tok2)
    ActiveSupport::Notifications.unsubscribe(sub_tok3)
    check.call("wave5_notifications_subscriber_and_groups",
      w5_events == [["ping.w5", 7, true]] && mono_seen == ["ping.w5", true, 7] &&
      w5_io.string.include?("Could not log \"boom.w5\" event"),
      "ev=#{w5_events.inspect} mono=#{mono_seen.inspect} log=#{w5_io.string.inspect}")
  ensure
    ActiveSupport::LogSubscriber.logger = orig_as_ls_logger
  end

  # 20. Wave 5: ActiveRecord::ConnectionHandling#connection_specification_name & TransactionManager
  ar_sub = Class.new(ActiveRecord::Base)
  tm = ActiveRecord::ConnectionAdapters::TransactionManager.new(nil)
  check.call("wave5_ar_conn_spec_and_tx_manager",
    ar_sub.connection_specification_name == "ActiveRecord::Base" &&
    tm.open_transactions == 0 && tm.current_transaction.equal?(ActiveRecord::ConnectionAdapters::TransactionManager::NULL_TRANSACTION),
    "spec=#{ar_sub.connection_specification_name.inspect} open=#{tm.open_transactions}")

  # 21. Wave 6: ErrorHighlight O(1) Prism AST index + spot cache parity
  def eh_probe_caller; eh_recv = nil; eh_recv.rubun_nonexistent_eh_probe_method; end
  eh_exc = nil
  begin
    eh_probe_caller
  rescue NoMethodError => e
    eh_exc = e
  end
  spot1 = ErrorHighlight.spot(eh_exc)
  spot2 = ErrorHighlight.spot(eh_exc)
  spot_bt = ErrorHighlight.spot(eh_exc, backtrace_location: eh_exc.backtrace_locations.first)
  check.call("wave6_error_highlight_spot_exact",
    spot1.is_a?(Hash) && spot1 == spot2 && spot1[:snippet].include?("rubun_nonexistent_eh_probe_method") &&
    spot_bt.is_a?(Hash) && spot_bt[:first_lineno] == spot1[:first_lineno],
    "spot1=#{spot1.inspect} spot_bt=#{spot_bt.inspect}")

  # 22. Wave 6: ActiveRecord::Result#column_indexes exact parity + frozen hash
  ar_res = ActiveRecord::Result.new(["id", "slug", "owner_email"], [[1, "demo", "a@b.c"]])
  ci1 = ar_res.column_indexes
  ci2 = ar_res.column_indexes
  check.call("wave6_ar_result_column_indexes_exact",
    ci1 == {"id" => 0, "slug" => 1, "owner_email" => 2} && ci1.frozen? && ci1.equal?(ci2),
    "ci1=#{ci1.inspect} frozen=#{ci1.frozen?}")

  columns = [-(+"id"), -(+"status")]
  rows = [[1, "open"]]
  types = [nil, nil]
  result = ActiveRecord::Result.new(columns, rows, types, affected_rows: 4)
  check.call("result_preserves_column_identity_and_row_metadata",
    result.columns.equal?(columns) && columns.frozen? && result.rows.equal?(rows) &&
    types.frozen? && result.affected_rows == 4)
  mutable = +"status"
  unary_calls = []
  mutable.define_singleton_method(:-@) { unary_calls << :called; "other" }
  result = ActiveRecord::Result.new([mutable], [])
  check.call("result_invokes_custom_unary_minus", unary_calls == [:called] &&
    result.columns.first.equal?(mutable) && !mutable.frozen?)
  custom_columns = Class.new(Array) do
    def each(&block)
      super(&block)
      [:custom]
    end
  end.new([-"id"])
  check.call("result_preserves_column_enumerator_return",
    ActiveRecord::Result.new(custom_columns, []).columns == [:custom])

  # 23. Wave 6: AbstractController::Base#_valid_action_name? & #action_method?
  ac_cls = Class.new(AbstractController::Base) do
    def show; end
    def index; end
  end
  ac_inst = ac_cls.new
  check.call("wave6_abstract_controller_action_checks",
    ac_inst.send(:_valid_action_name?, "show") == true &&
    ac_inst.send(:_valid_action_name?, :index) == true &&
    ac_inst.send(:_valid_action_name?, "bad/name") == false &&
    ac_inst.send(:action_method?, "show") == true &&
    ac_inst.send(:action_method?, "missing") == false &&
    ac_cls.private_method_defined?(:_valid_action_name?) &&
    ac_cls.private_method_defined?(:action_method?),
    "am=#{ac_cls.action_methods.to_a.inspect}")

  # 24. Wave 7 (large monolith): ClassAttribute >4,000 slots never panics & falls back cleanly
  ca_holder = Class.new
  ca_overflow_hit = false
  4100.times do |i|
    sym = :"rubun_ca_overflow_#{i}"
    ns = :"__class_attr_rubun_ca_overflow_#{i}"
    unless RubunRT._install_fast_class_attr(ca_holder, sym, ns, i, -1)
      ca_overflow_hit = true
      break
    end
  end
  ca_fallback_cls = Class.new do
    class_attribute :after_cap_attr, default: :ok_fallback
  end
  ca_fallback_sub = Class.new(ca_fallback_cls)
  ca_fallback_sub.after_cap_attr = :sub_val
  # Exact monolith regression: lazy subclass mutating an ALREADY-accelerated ancestor class_attribute
  # (e.g. ActiveRecord::Base._reflections) AFTER all 4,000 fast slots are exhausted!
  lazy_ar_sub = Class.new(ActiveRecord::Base)
  orig_base_refl = ActiveRecord::Base._reflections
  lazy_ar_sub._reflections = orig_base_refl.merge("rubun_lazy_ext" => :ok_lazy)
  check.call("wave7_class_attr_cap_4000_no_panic_and_fallback",
    ca_overflow_hit &&
    ca_fallback_cls.after_cap_attr == :ok_fallback &&
    ca_fallback_sub.after_cap_attr == :sub_val &&
    lazy_ar_sub._reflections["rubun_lazy_ext"] == :ok_lazy &&
    !ActiveRecord::Base._reflections.key?("rubun_lazy_ext"),
    "overflow=#{ca_overflow_hit} lazy=#{lazy_ar_sub._reflections.key?('rubun_lazy_ext')} base=#{ActiveRecord::Base._reflections.key?('rubun_lazy_ext')}")

  # 25. Wave 7 (large monolith): FastJourney fallback MUST forward the caller's block (never LocalJumpError)
  rs_complex = ActionDispatch::Routing::RouteSet.new
  rs_complex.draw do
    get "/guarded/:code", to: proc { |env| [200, {}, ["ok:#{env['action_dispatch.request.path_parameters'][:code]}"]] },
                          constraints: lambda { |req| req.params["allow"] != "no" }
  end
  complex_res = rs_complex.call(Rack::MockRequest.env_for("http://example.com/guarded/sample?allow=yes", method: "GET"))
  check.call("wave7_journey_fallback_preserves_block",
    complex_res[0] == 200 && complex_res[2] == ["ok:sample"],
    "res=#{complex_res.inspect}")

  # 26. Wave 7 (large monolith): ActiveSupport::Concern `class_methods do` AOT method lexical @@cvar & Const
  require ENV.fetch("RUBUN_CONCERN_TEST_FILE")
  Rubun.activate_aot!
  c_host = Class.new { include RubunConcernCvarTest }
  c_host.register_cvar_item("ok_item")
  check.call("wave7_concern_class_methods_lexical_cvar_and_const",
    c_host.read_cvar_items == ["ok_item"] && c_host.read_lexical_tag == :from_outer_concern,
    "items=#{c_host.read_cvar_items.inspect} tag=#{c_host.read_lexical_tag.inspect}")

  # 27. Wave 7: SecureRandom batched CSPRNG parity (bytes, random_bytes, hex, uuid, urlsafe_base64, base64)
  sr_b = SecureRandom.bytes(24)
  sr_rb = SecureRandom.random_bytes
  sr_h1 = SecureRandom.hex(16)
  sr_h2 = SecureRandom.hex(16)
  sr_u1 = SecureRandom.uuid
  sr_u2 = SecureRandom.uuid
  sr_ub1 = SecureRandom.urlsafe_base64(16, false)
  sr_ub2 = SecureRandom.urlsafe_base64(16, true)
  sr_b64 = SecureRandom.base64(16)
  uuid_re = /\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/
  check.call("wave7_securerandom_csprng_exact",
    sr_b.bytesize == 24 && sr_b.encoding == Encoding::ASCII_8BIT &&
    sr_rb.bytesize == 16 && sr_rb.encoding == Encoding::ASCII_8BIT &&
    sr_h1.bytesize == 32 && sr_h1.match?(/\A[0-9a-f]{32}\z/) && sr_h1 != sr_h2 && sr_h1.encoding == Encoding::US_ASCII &&
    sr_u1.match?(uuid_re) && sr_u2.match?(uuid_re) && sr_u1 != sr_u2 && sr_u1.encoding == Encoding::US_ASCII &&
    !sr_ub1.include?("=") && sr_ub1.match?(/\A[A-Za-z0-9_-]+\z/) &&
    sr_ub2.end_with?("==") && sr_b64.end_with?("==") && !sr_b64.include?("\n"),
    "u1=#{sr_u1} h1=#{sr_h1} ub1=#{sr_ub1} ub2=#{sr_ub2} b64=#{sr_b64}")

  event = "wave10.partial.action_view"
  previous_fanout = ActiveSupport::Notifications.notifier
  begin
    ActiveSupport::Notifications.notifier = ActiveSupport::Notifications::Fanout.new
    quiet_before = Rubun.__erb_notif_quiet?(event)
    subscriber = ActiveSupport::Notifications.subscribe(event) { |_| }
    quiet_during = Rubun.__erb_notif_quiet?(event)
    ActiveSupport::Notifications.unsubscribe(subscriber)
    states = [quiet_before, quiet_during, Rubun.__erb_notif_quiet?(event)]
    check.call("wave10_action_view_live_subscriptions", states == [true, false, true], states.inspect)
  ensure
    ActiveSupport::Notifications.notifier = previous_fanout
  end

  # 28. Wave 7: Instrumenter#instrument (0-subscriber fast path, MonotonicTimed + RuntimeRegistry, exception payload)
  inst = ActiveSupport::Notifications.instrumenter
  # 0-subscriber event (warm cache once, then hit fast path)
  z1 = inst.instrument("rubun.w7.zero_subs", { a: 1 }) { |pl| pl[:a] + 41 }
  z2 = inst.instrument("rubun.w7.zero_subs", { a: 2 }) { |pl| pl[:a] + 40 }
  # MonotonicTimed subscriber + exception capture
  mt_seen = []
  mt_tok = ActiveSupport::Notifications.monotonic_subscribe("rubun.w7.mono") { |n, s, f, _id, pl| mt_seen << [n, f >= s, pl[:ok], pl[:exception]&.first] }
  inst.instrument("rubun.w7.mono", { ok: 1 }) { :done } # populate @groups_for
  inst.instrument("rubun.w7.mono", { ok: 2 }) { :done } # hit fast path (positional Hash)
  kw_ret = inst.instrument("rubun.w7.mono", ok: 4) { |pl| pl[:ok] + 10 } # hit fast path (kwargs payload like AR#log!)
  exc_payload = { ok: 3 }
  raised_ok = false
  begin
    inst.instrument("rubun.w7.mono", exc_payload) { raise RuntimeError, "w7_boom" }
  rescue RuntimeError => e
    raised_ok = (e.message == "w7_boom")
  end
  ActiveSupport::Notifications.unsubscribe(mt_tok)
  check.call("wave7_instrumenter_instrument_exact",
    z1 == 42 && z2 == 42 && kw_ret == 14 && raised_ok &&
    mt_seen == [["rubun.w7.mono", true, 1, nil], ["rubun.w7.mono", true, 2, nil], ["rubun.w7.mono", true, 4, nil], ["rubun.w7.mono", true, 3, "RuntimeError"]] &&
    exc_payload[:exception] == ["RuntimeError", "w7_boom"] && exc_payload[:exception_object].is_a?(RuntimeError),
    "mt_seen=#{mt_seen.inspect} exc_payload=#{exc_payload.inspect}")

  # 29. Wave 7: ConnectionPool#with_connection, #with_pool_transaction_isolation_level, AR::Result#column_types, AR::Associations
  got_conn_1 = ActiveRecord::Base.with_connection { |c| c.class }
  got_conn_2 = ActiveRecord::Base.connection_pool.with_connection { |c| c.class }
  iso_val = ActiveRecord::Base.connection_pool.with_pool_transaction_isolation_level(nil, false) { :iso_ok }
  int_ty = ActiveRecord::Type::Integer.new
  ar_res_ct = ActiveRecord::Result.new(["id", "raw"], [[1, "x"]], [int_ty, nil])
  ct1 = ar_res_ct.column_types
  ct2 = ar_res_ct.column_types
  b_inst = Board.new
  b_inst.send(:association_instance_set, :w7_probe, :cached_assoc)
  check.call("wave7_ar_pool_result_types_and_assoc_exact",
    got_conn_1 == got_conn_2 && iso_val == :iso_ok &&
    ct1.frozen? && ct1.equal?(ct2) && ct1["id"].equal?(int_ty) && ct1[0].equal?(int_ty) &&
    ct1["raw"].equal?(ActiveRecord::Type.default_value) && ct1[1].equal?(ActiveRecord::Type.default_value) &&
    b_inst.send(:association_instance_get, :w7_probe) == :cached_assoc &&
    Board.private_method_defined?(:association_instance_get) &&
    Board.private_method_defined?(:association_instance_set),
    "ct1=#{ct1.inspect} iso=#{iso_val.inspect}")

  # 30. Wave 7 (CRuby 4.0 T_MODULE alias-once): repeated `require` must NEVER re-alias orig to CFUNC
  require ENV.fetch("RUBUN_SECOND_REQ_FILE")
  am_orig_loc = ActiveModel::AttributeRegistration::ClassMethods.instance_method(:_rubun_orig_am_attr_types).source_location
  check.call("wave7_module_alias_once_across_requires",
    am_orig_loc.is_a?(Array) && am_orig_loc[0].end_with?("attribute_registration.rb") && Board.new.is_a?(Board),
    "am_orig_loc=#{am_orig_loc.inspect}")

  # 31. Wave 7 (ERB _sidebar.html.erb): bare local read BEFORE later multi-assignment to same local
  erb_rel = "app/views/w7/_sidebar_repro.html.erb"
  erb_idx = Rubun.__erb_lookup_index(erb_rel)
  av_view = ActionView::Base.with_empty_template_cache.new(ActionView::LookupContext.new([]), {}, nil)
  av_tpl = ActionView::Template.new("", erb_rel, ActionView::Template::Handlers::ERB.new, locals: [:filter_entries])
  erb_out = erb_idx ? Rubun.__erb_render_aot(erb_idx, av_view, av_tpl, { filter_entries: [1, 2, 3, 4, 5] }, nil, true).to_s.strip : nil
  check.call("wave7_erb_pre_assignment_local_assigns_shadowing",
    erb_idx.is_a?(Integer) && erb_out == "before=5;pinned=2;rest=3",
    "erb_idx=#{erb_idx.inspect} erb_out=#{erb_out.inspect}")

  %w[defined mutable helper_arity tag_return nested_block tag_fallback].each do |feature|
    rel = "app/views/w7/_#{feature}.html.erb"
    source = File.read(File.join(ENV.fetch("RUBUN_ERB_VIEW_DIR"), "w7", "_#{feature}.html.erb"))
    tpl = ActionView::Template.new(source, rel, ActionView::Template::Handlers::ERB.new, locals: [:provided])
    av_view.define_singleton_method(:arity_helper) { |&block| block.arity }
    body = tpl.render(av_view, { provided: { key: 42 } }).to_s.strip
    expected = { "defined" => "local-variable:method", "mutable" => "ok!", "helper_arity" => "1", "tag_return" => "<div>&amp;x</div>", "nested_block" => "1:q=a", "tag_fallback" => 'prefix<div id="once" data-label="a&amp;b">x</div>' }.fetch(feature)
    check.call("wave10_erb_#{feature}", body == expected, body)
  end

  nested_rel = "app/views/w7/_nested_helper_capture.html.erb"
  nested_source = File.read(File.join(ENV.fetch("RUBUN_ERB_VIEW_DIR"), "w7", "_nested_helper_capture.html.erb"))
  nested_tpl = ActionView::Template.new(nested_source, nested_rel, ActionView::Template::Handlers::ERB.new, locals: [])
  av_view.singleton_class.class_eval do
    def yield_outer
      yield
      nil
    end
    def keep_helper_block(&block)
      @saved_helper_block = block
      nil
    end
    attr_reader :saved_helper_block
  end
  nested_tpl.render(av_view, {})
  stored = av_view.saved_helper_block
  GC.verify_compaction_references(expand_heap: true, toward: :empty)
  check.call("nested_erb_helpers_can_retain_their_block",
    Rubun.__erb_lookup_index(nested_rel).is_a?(Integer) && stored.arity == 0 && av_view.capture(&stored).to_s == "saved")

  # 32. Wave 7 (PostgreSQLAdapter#get_oid_type + private HashLookupTypeMap#initialize)
  unless ActiveRecord::ConnectionAdapters.const_defined?(:PostgreSQLAdapter, false)
    class ActiveRecord::ConnectionAdapters::PostgreSQLAdapter
      attr_reader :type_map
      def initialize
        @type_map = ActiveRecord::Type::HashLookupTypeMap.new
      end
      def lookup_oid(oid, fmod, col)
        get_oid_type(oid, fmod, col)
      end
      private
      def get_oid_type(oid, fmod, _col, sql_type = "")
        @type_map.fetch(oid, fmod, sql_type)
      end
    end
  end
  require ENV.fetch("RUBUN_THIRD_REQ_FILE")
  pga = ActiveRecord::ConnectionAdapters::PostgreSQLAdapter.new
  pga.type_map.register_type(23, ActiveModel::Type::Integer.new)
  t1 = pga.lookup_oid(23, -1, "id")
  t2 = pga.lookup_oid(23, -1, "id")
  pga.type_map.register_type(23, ActiveModel::Type::String.new)
  t3 = pga.lookup_oid(23, -1, "id")
  pga.type_map.clear
  pga.type_map.register_type(23, ActiveModel::Type::Boolean.new)
  t4 = pga.lookup_oid(23, -1, "id")
  check.call("wave7_pg_oid_cache_and_hlm_init_private",
    t1.is_a?(ActiveModel::Type::Integer) && t2.equal?(t1) &&
    t3.is_a?(ActiveModel::Type::String) && t4.is_a?(ActiveModel::Type::Boolean),
    "t1=#{t1.class} t2=#{t2.class} t3=#{t3.class} t4=#{t4.class}")

  # 33. Wave 7: Instrumenter#instrument with silenced vs active LogSubscriber on sql.active_record
  orig_ar_logger = ActiveRecord::Base.logger
  buf_io = StringIO.new
  test_logger = ActiveSupport::BroadcastLogger.new(Logger.new(buf_io))
  test_logger.level = Logger::FATAL
  ActiveRecord::Base.logger = test_logger
  ActiveRecord::RuntimeRegistry.reset
  inst.instrument("sql.active_record", sql: "SELECT 1", name: "Wave7Silenced") { :ok }
  sil_logged = buf_io.string.dup
  sil_qcount = ActiveRecord::RuntimeRegistry.stats.queries_count
  test_logger.level = Logger::DEBUG
  inst.instrument("sql.active_record", sql: "SELECT 2", name: "Wave7Active") { :ok }
  act_logged = buf_io.string.dup
  act_qcount = ActiveRecord::RuntimeRegistry.stats.queries_count
  ActiveRecord::Base.logger = orig_ar_logger
  check.call("wave7_instrumenter_silenced_vs_active_sql",
    sil_logged.empty? && sil_qcount == 1 && act_logged.include?("SELECT 2") && act_qcount == 2,
    "sil_logged=#{sil_logged.inspect} sil_q=#{sil_qcount} act_logged=#{act_logged.inspect} act_q=#{act_qcount}")

  # 34. Wave 8: GC.compact / Process.warmup + verify_compaction_references with ALL accelerators active
  Process.warmup
  2.times { GC.verify_compaction_references(expand_heap: true, toward: :empty) }
  post_compact_ok = (RubunWave3Dummy.new.ping == 1) && ("  ".blank? == true) && ("x".present? == true)
  check.call("wave8_gc_compact_process_warmup_rails_accelerators", post_compact_ok)

  # 35. Wave 8: ActiveSupport::Callbacks MethodCall/ObjectCall + around (nested, skipped, halted, exception, non-local return)
  cb_klass = Class.new do
    include ActiveSupport::Callbacks
    define_callbacks :work

    attr_accessor :trace, :allow_before, :allow_around, :halt_now, :raise_inner, :double_yield
    def initialize
      @trace = []
      @allow_before = true
      @allow_around = true
      @halt_now = false
      @raise_inner = false
      @double_yield = false
    end

    set_callback :work, :before, :before_step, if: :allow_before?, unless: :skip_before?
    set_callback :work, :around, :around_outer, if: :allow_around?
    set_callback :work, :around, :around_inner
    set_callback :work, :after, :after_step

    def allow_before?; @allow_before; end
    def skip_before?; false; end
    def allow_around?; @allow_around; end
    def before_step; @trace << :before; throw(:abort) if @halt_now; end
    def around_outer
      @trace << :around_outer_in
      r = yield
      @trace << :around_outer_out
      r
    end
    def around_inner
      @trace << :around_inner_in
      if @double_yield
        yield
        yield
      else
        yield
      end
      @trace << :around_inner_out
    end
    def after_step; @trace << :after; end
    def run_with_early_return
      run_callbacks(:work) { @trace << :body; return :early }
      :unreachable
    end
  end

  c1 = cb_klass.new
  r1 = c1.run_callbacks(:work) { c1.trace << :body; :done }
  c2 = cb_klass.new; c2.allow_around = false
  r2 = c2.run_callbacks(:work) { c2.trace << :body; :skipped_around }
  c3 = cb_klass.new; c3.halt_now = true
  r3 = c3.run_callbacks(:work) { c3.trace << :body; :never }
  c4 = cb_klass.new
  r4 = c4.run_with_early_return
  c5 = cb_klass.new
  raised = nil
  begin
    c5.run_callbacks(:work) { c5.trace << :body; raise "boom_w8" }
  rescue => e
    raised = e.message
  end
  c6 = cb_klass.new; c6.double_yield = true
  c6.run_callbacks(:work) { c6.trace << :body }
  check.call("wave8_callbacks_methodcall_and_around",
    r1 == :done && c1.trace == [:before, :around_outer_in, :around_inner_in, :body, :after, :around_inner_out, :around_outer_out] &&
    r2 == :skipped_around && c2.trace == [:before, :around_inner_in, :body, :after, :around_inner_out] &&
    r3 == false && c3.trace == [:before, :after] &&
    r4 == :early && c4.trace == [:before, :around_outer_in, :around_inner_in, :body] &&
    raised == "boom_w8" && c5.trace == [:before, :around_outer_in, :around_inner_in, :body] &&
    c6.trace == [:before, :around_outer_in, :around_inner_in, :body, :after, :body, :after, :around_inner_out, :around_outer_out],
    "r1=#{r1} t1=#{c1.trace} r2=#{r2} t2=#{c2.trace} r3=#{r3} t3=#{c3.trace} r4=#{r4} t4=#{c4.trace} raised=#{raised} t5=#{c5.trace} t6=#{c6.trace}")

  # 36. Wave 8: Notifications::Instrumenter TimedGroup + 2-group (MTG + TG) fast path
  tg_events = []
  mtg_events = []
  s1 = ActiveSupport::Notifications.subscribe("wave8.dual.event") { |*a| tg_events << a }
  s2 = ActiveSupport::Notifications.monotonic_subscribe("wave8.dual.event") { |*a| mtg_events << a }
  dual_ret = ActiveSupport::Notifications.instrument("wave8.dual.event", k: 1) { :dual_ok }
  tg_only = []
  s3 = ActiveSupport::Notifications.subscribe("wave8.tg_only.event") { |*a| tg_only << a }
  tg_ret = ActiveSupport::Notifications.instrument("wave8.tg_only.event", k: 2) { :tg_ok }
  ActiveSupport::Notifications.unsubscribe(s1)
  ActiveSupport::Notifications.unsubscribe(s2)
  ActiveSupport::Notifications.unsubscribe(s3)
  check.call("wave8_instrumenter_timed_and_dual_groups",
    dual_ret == :dual_ok && tg_events.size == 1 && tg_events[0][1].is_a?(Time) && tg_events[0][2].is_a?(Time) &&
    mtg_events.size == 1 && mtg_events[0][1].is_a?(Float) && mtg_events[0][2].is_a?(Float) &&
    tg_ret == :tg_ok && tg_only.size == 1 && tg_only[0][1].is_a?(Time),
    "tg=#{tg_events.inspect} mtg=#{mtg_events.inspect} tg_only=#{tg_only.inspect}")

  # 37. Wave 8: Psych / YAMLColumn::SafeCoder flat YAML fast path + YAML 1.1 parity
  sc = ActiveRecord::Coders::YAMLColumn::SafeCoder.new
  y_samples = [
    ["", nil, false],
    ["---\n", nil, nil],
    ["--- {}\n", {}, {}],
    ["--- []\n", [], []],
    ["---\nfoo: bar\ncount: 42\nneg: -7\nflag: true\nno_flag: false\nempty:\nnull_v: null\n",
     {"foo" => "bar", "count" => 42, "neg" => -7, "flag" => true, "no_flag" => false, "empty" => nil, "null_v" => nil},
     {"foo" => "bar", "count" => 42, "neg" => -7, "flag" => true, "no_flag" => false, "empty" => nil, "null_v" => nil}],
    ["---\noff: false\nyes: 012\n", {false => false, true => 10}, {false => false, true => 10}],
    ["---\n- alpha\n- 'off'\n- 123\n- true\n- null\n", ["alpha", "off", 123, true, nil], ["alpha", "off", 123, true, nil]],
  ]
  yaml_ok = y_samples.all? { |src, exp_safe, exp_unsafe|
    YAML.safe_load(src) == exp_safe && YAML.unsafe_load(src) == exp_unsafe && sc.load(src) == exp_safe
  } &&
    YAML.safe_load("---\nfoo: bar\n", symbolize_names: true) == { foo: "bar" } &&
    YAML.safe_load("---\nfoo: bar\n", freeze: true).frozen? &&
    sc.dump({}) == "--- {}\n" && sc.dump([]) == "--- []\n"
  check.call("wave8_psych_and_yaml_safe_coder", yaml_ok)

  # 38. Wave 8: ActiveRecord::Result#cast_values & #indexed_rows + PG string Integer/Boolean deserialize
  ar_res = ActiveRecord::Result.new(
    ["id", "name", "active", "empty_i", "empty_b"],
    [["42", "alice", "t", "", ""], ["-7", "bob", "false", "0", "1"]],
    [ActiveRecord::Type::Integer.new, ActiveModel::Type::String.new, ActiveModel::Type::Boolean.new,
     ActiveRecord::Type::Integer.new, ActiveModel::Type::Boolean.new]
  )
  casted = ar_res.cast_values
  ar_res_1 = ActiveRecord::Result.new(["id"], [["10"], ["20"]], [ActiveRecord::Type::Integer.new])
  casted_1 = ar_res_1.cast_values
  irows = ar_res.indexed_rows
  check.call("wave8_ar_result_cast_values_and_indexed_rows",
    casted == [[42, "alice", true, nil, nil], [-7, "bob", false, 0, true]] &&
    casted_1 == [10, 20] &&
    irows.frozen? && irows.size == 2 && irows[0]["name"] == "alice" && irows[1]["id"] == "-7",
    "casted=#{casted.inspect} casted_1=#{casted_1.inspect} irows=#{irows.inspect}")

  # 39. Wave 9: Multi-tenant ActiveRecord::Base connected_to_stack (Concurrent::Array, non-empty stack!)
  orig_role = ActiveRecord::Base.current_role
  orig_shard = ActiveRecord::Base.current_shard
  orig_pw = ActiveRecord::Base.current_preventing_writes
  orig_pwp = ActiveRecord::Base.preventing_writes?("ActiveRecord::Base")
  st = ActiveRecord::Base.connected_to_stack
  st.push({ role: :reading, shard: :tenant_alpha, prevent_writes: true, klasses: [ActiveRecord::Base] })
  begin
    r1 = ActiveRecord::Base.current_role
    s1 = ActiveRecord::Base.current_shard
    pw1 = ActiveRecord::Base.current_preventing_writes
    pwp1 = ActiveRecord::Base.preventing_writes?("ActiveRecord::Base")
    st.push({ role: :writing, shard: :tenant_beta, prevent_writes: false, klasses: [ActiveRecord::Base] })
    begin
      r2 = ActiveRecord::Base.current_role
      s2 = ActiveRecord::Base.current_shard
      pw2 = ActiveRecord::Base.current_preventing_writes
      pwp2 = ActiveRecord::Base.preventing_writes?("ActiveRecord::Base")
    ensure
      st.pop
    end
    r3 = ActiveRecord::Base.current_role
    s3 = ActiveRecord::Base.current_shard
    pw3 = ActiveRecord::Base.current_preventing_writes
  ensure
    st.pop
  end
  check.call("wave9_ar_multitenant_connected_to_stack",
    orig_role == :writing && orig_shard == :default && orig_pw == false && orig_pwp == false &&
    r1 == :reading && s1 == :tenant_alpha && pw1 == true && pwp1 == true &&
    r2 == :writing && s2 == :tenant_beta && pw2 == false && pwp2 == false &&
    r3 == :reading && s3 == :tenant_alpha && pw3 == true &&
    ActiveRecord::Base.current_shard == :default && ActiveRecord::Base.current_preventing_writes == false,
    "r1=#{r1.inspect} s1=#{s1.inspect} pw1=#{pw1.inspect} r2=#{r2.inspect} s2=#{s2.inspect} pw2=#{pw2.inspect}")

  # 40. Wave 9: ActiveSupport::CurrentAttributes.instance fast path + ExecutionContext.push/pop + GC.compact
  class Wave9Current < ActiveSupport::CurrentAttributes
    attribute :tenant_id, :actor
  end
  Wave9Current.reset
  Wave9Current.tenant_id = 101
  Wave9Current.actor = "victor"
  i_first = Wave9Current.instance
  i_second = Wave9Current.instance
  nested_tid = nil
  nested_after = nil
  old_nestable = ActiveSupport::ExecutionContext.nestable
  ActiveSupport::ExecutionContext.nestable = true
  ActiveSupport::ExecutionContext.push
  begin
    nested_tid = Wave9Current.tenant_id
    Wave9Current.tenant_id = 202
    nested_after = Wave9Current.tenant_id
  ensure
    ActiveSupport::ExecutionContext.pop
    ActiveSupport::ExecutionContext.nestable = old_nestable
  end
  restored_tid = Wave9Current.tenant_id
  set_inner = nil
  Wave9Current.set(tenant_id: 303) { set_inner = Wave9Current.tenant_id }
  check.call("wave9_current_attributes_instance_fastpath",
    i_first.equal?(i_second) && nested_tid.nil? && nested_after == 202 &&
    restored_tid == 101 && set_inner == 303 && Wave9Current.tenant_id == 101 && Wave9Current.actor == "victor",
    "same=#{i_first.equal?(i_second)} nested=#{nested_tid.inspect}/#{nested_after.inspect} restored=#{restored_tid.inspect} set=#{set_inner.inspect}")

  # 41. Wave 9: ConnectionHandler#retrieve_connection_pool + PoolConfig#pool fast path
  ch = ActiveRecord::Base.connection_handler
  p_default = ch.retrieve_connection_pool("ActiveRecord::Base")
  p_kw = ch.retrieve_connection_pool("ActiveRecord::Base", role: :writing, shard: :default)
  p_miss = ch.retrieve_connection_pool("NonExistentModel")
  p_miss_shard = ch.retrieve_connection_pool("ActiveRecord::Base", role: :writing, shard: :no_such_shard)
  strict_raised = false
  begin
    ch.retrieve_connection_pool("ActiveRecord::Base", role: :writing, shard: :no_such_shard, strict: true)
  rescue ActiveRecord::ConnectionNotDefined
    strict_raised = true
  end
  check.call("wave9_connection_handler_retrieve_pool",
    !p_default.nil? && p_default.equal?(p_kw) && p_miss.nil? && p_miss_shard.nil? && strict_raised,
    "default=#{p_default.class} same=#{p_default.equal?(p_kw)} miss=#{p_miss.inspect} strict=#{strict_raised}")

  # 42. Wave 9: Compaction check after exercising all Wave 9 caches/statics
  2.times { GC.verify_compaction_references(expand_heap: true, toward: :empty) }
  check.call("wave9_gc_compact_after_all_fastpaths",
    Wave9Current.tenant_id == 101 &&
    ActiveRecord::Base.connection_handler.retrieve_connection_pool("ActiveRecord::Base").equal?(p_default) &&
    ActiveRecord::Base.current_role == :writing,
    "post-compact check failed")

  # 43. Wave 9 / engine #1: Method#source_location & UnboundMethod#source_location on AOT CFUNCs + aliases
  dummy_file = ENV["RUBUN_CONCERN_TEST_FILE"]
  sl_um = RubunConcernCvarTest::ClassMethods.instance_method(:read_cvar_items).source_location
  sl_m  = RubunWave3Dummy.new.method(:ping).source_location
  RubunWave3Dummy.alias_method(:ping_alias, :ping)
  sl_al = RubunWave3Dummy.instance_method(:ping_alias).source_location
  check.call("wave9_aot_method_source_location",
    sl_um.is_a?(Array) && sl_um[0] == dummy_file && sl_um[1].is_a?(Integer) && sl_um[1] > 0 &&
    sl_m.is_a?(Array) && sl_m[0] == dummy_file && sl_m[1] == 2 &&
    sl_al.is_a?(Array) && sl_al[0] == dummy_file && sl_al[1] == 2,
    "sl_um=#{sl_um.inspect} sl_m=#{sl_m.inspect} sl_al=#{sl_al.inspect}")

  # 44. Wave 9 / engine #2: BasicObject#singleton_method_* private (Minitest::Mock compatibility)
  mock_klass = Class.new(BasicObject) do
    instance_methods.each do |m|
      undef_method m unless m.to_s.start_with?("__") || m == :object_id || m == :equal?
    end
    def method_missing(sym, *args)
      ::Kernel.raise ::NoMethodError, "unmocked #{sym}"
    end
  end
  mk_inst = mock_klass.new
  def mk_inst.call; :mocked_ok; end
  check.call("wave9_singleton_watchpoint_private_minitest_mock",
    !BasicObject.public_method_defined?(:singleton_method_added) &&
    BasicObject.private_method_defined?(:singleton_method_added) &&
    mk_inst.call == :mocked_ok)

  # 45. Wave 9 / engine #3: ERB inlined .each with deferred inner block capturing loop variable
  w9_view = ActionView::Base.with_empty_template_cache.new(ActionView::LookupContext.new([ENV.fetch("RUBUN_ERB_VIEW_DIR")]), {}, nil)
  tabs_idx = Rubun.__erb_lookup_index("app/views/w7/_deferred_tabs.html.erb")
  tabs_collector = Class.new do
    def initialize; @tabs = []; end
    def with_tab(key, &blk); @tabs << [key, blk]; ""; end
    def render_all(view); @tabs.map { |k, b| "#{k}=#{view.capture(&b).strip}" }.join("|"); end
  end.new
  tabs_html = w9_view.render(partial: "w7/deferred_tabs", locals: {
    sections: %w[general monitoring alerts history],
    prefix: "TAB",
    tab_nav: tabs_collector
  })
  rendered_tabs = tabs_collector.render_all(w9_view)
  check.call("wave9_erb_per_iteration_deferred_closure",
    tabs_idx.is_a?(Integer) &&
    rendered_tabs == "general=TAB:general|monitoring=TAB:monitoring|alerts=TAB:alerts|history=TAB:history",
    "idx=#{tabs_idx.inspect} got=#{rendered_tabs.inspect} html=#{tabs_html.inspect}")

  # 46. Wave 9 / engine #4: ERB block invoked via instance_eval(&block) (Kaminari Paginator pattern)
  pag_idx = Rubun.__erb_lookup_index("app/views/w7/_kaminari_paginator.html.erb")
  fake_paginator = Class.new do
    def initialize(pages)
      @pages = pages
      @output_buffer = ActionView::OutputBuffer.new
    end
    def render(&block)
      instance_eval(&block)
      @output_buffer.to_s
    end
    def first_page_tag; "[FIRST]"; end
    def each_page(&blk); @pages.each(&blk); end
    def page_tag(p); "(#{p})"; end
    def last_page_tag; "[LAST]"; end
  end.new([1, 2, 3])
  pag_html = w9_view.render(partial: "w7/kaminari_paginator", locals: { paginator: fake_paginator })
  check.call("wave9_erb_instance_eval_block_self",
    pag_idx.is_a?(Integer) &&
    pag_html.include?("[FIRST]") && pag_html.include?("(1)") && pag_html.include?("(2)") &&
    pag_html.include?("(3)") && pag_html.include?("[LAST]"),
    "idx=#{pag_idx.inspect} pag_html=#{pag_html.inspect}")

  # 47. Wave 9 / engine #5: OptimizedUrlHelper respects mounted engine RouteSet#find_script_name
  eng_routes = ActionDispatch::Routing::RouteSet.new
  eng_routes.draw { get "/summaries" => "summaries#index", as: :summaries }
  eng_routes.extend(Module.new do
    def optimize_routes_generation?; false; end
    def find_script_name(options); "/bus"; end
  end)
  eng_view = Class.new do
    include eng_routes.url_helpers
    def optimize_routes_generation?; true; end
    def url_options; {}; end
  end.new
  eng_path = eng_view.summaries_path
  check.call("wave9_mounted_engine_opt_url_script_name",
    eng_path == "/bus/summaries",
    "got=#{eng_path.inspect}")

  # 48. Wave 9 / engine #6: Rack::ETag preserves mixed-case Cache-Control: no-store on plain Hash + matches SHA-256
  require "digest/sha2"
  etag_body = "secret-payload-sample"
  etag_app_nostore = Rack::ETag.new(->(_env) { [201, { "Cache-Control" => "no-store", "Content-Type" => "text/html" }, [etag_body]] }, "no-cache")
  _es1, eh1, _eb1 = etag_app_nostore.call({})
  etag_app_default = Rack::ETag.new(->(_env) { [200, { "Content-Type" => "text/html" }, [etag_body]] }, "no-cache")
  _es2, eh2, _eb2 = etag_app_default.call({})
  exp_etag = %(W/"#{Digest::SHA256.hexdigest(etag_body).byteslice(0, 32)}")
  cc1 = eh1["Cache-Control"] || eh1["cache-control"]
  cc2 = eh2["Cache-Control"] || eh2["cache-control"]
  et2 = eh2["ETag"] || eh2["etag"]
  check.call("wave9_rack_etag_mixed_case_cache_control_and_sha256",
    cc1 == "no-store" && eh1["cache-control"] != "no-cache" &&
    et2 == exp_etag && cc2 == "max-age=0, private, must-revalidate",
    "eh1=#{eh1.inspect} eh2=#{eh2.inspect} exp_etag=#{exp_etag.inspect}")

  # 49. Wave 9: Non-UTC TimeZoneConverter + ActiveRecord::Type::Text + ActiveJob::TestHelper O(1) tracker
  br_tz = ActiveSupport::TimeZone["America/Sao_Paulo"]
  orig_tz = Time.zone
  Time.zone = br_tz
  begin
    tzc = ActiveRecord::AttributeMethods::TimeZoneConversion::TimeZoneConverter.new(ActiveRecord::Type::DateTime.new)
    twz = tzc.deserialize("2026-06-15 14:30:45.123456")
    txt = ActiveRecord::Type::Text.new.deserialize("hello_text")
    tz_ok = twz.is_a?(ActiveSupport::TimeWithZone) && twz.time_zone.name == "America/Sao_Paulo" &&
            twz.utc.hour == 14 && twz.utc.min == 30 && twz.utc.sec == 45 && txt == "hello_text"
  ensure
    Time.zone = orig_tz
  end
  require "active_job"
  require "active_job/test_helper"
  aj_th_ok = begin
    w9_job = Class.new(ActiveJob::Base)
    tester = Class.new { include ActiveJob::TestHelper; def test_changed; queue_adapter_changed_jobs; end }.new
    before_list = tester.test_changed
    w9_job.queue_adapter = :inline
    after_list = tester.test_changed
    !before_list.include?(w9_job) && after_list.include?(w9_job)
  end
  check.call("wave9_pg_tz_non_utc_text_and_active_job_tracker",
    tz_ok && aj_th_ok,
    "tz_ok=#{tz_ok} aj_th_ok=#{aj_th_ok}")

  2.times do |iteration|
    check.call("wave10_attribute_copy_#{iteration}", attribute_copy_probe.call == attribute_copy_reference)
    check.call("attribute_reflection_#{iteration}", reflection_probe.call == reflection_reference)
    check.call("wave10_arel_collectors_#{iteration}", collector_probe.call == collector_reference)
    check.call("wave10_single_column_find_by_#{iteration}", find_parity.call == find_reference)
    check.call("wave10_hwia_#{iteration}", indifferent.call == hwia_reference)
    check.call("wave10_dom_#{iteration}", dom_parity.call == dom_reference)
    check.call("wave10_string_blank_encoding_#{iteration}", blank_parity.call == blank_reference)
    check.call("wave10_json_dates_#{iteration}", json_parity.call == json_reference)
    check.call("inflector_ascii_and_fallback_#{iteration}", inflector_parity.call == inflector_ref)
    check.call("inflector_custom_acronyms_#{iteration}", custom_underscore.call == custom_inflector_ref)
    check.call("attribute_pattern_format_#{iteration}", pattern_parity.call == pattern_ref)
    begin
      Symbol.define_method(:to_ary) { ["coerced"] }
      formatted = attr_pattern.new(prefix: "old_").method_name(:x)
    ensure
      Symbol.send(:remove_method, :to_ary)
    end
    check.call("attribute_pattern_coercion_#{iteration}", formatted == "old_coerced")
    check.call("wave10_nested_yaml_#{iteration}", yaml_parity.call == yaml_reference)
    wave10_results.call.each do |name, value|
      check.call("wave10_#{name}_#{iteration}", value == wave10_reference.fetch(name),
        "actual=#{value.inspect} expected=#{wave10_reference[name].inspect}")
    end
    GC.verify_compaction_references(expand_heap: true, toward: :empty)
  end

  # Wave 11A regression tests: EventedGroup, AbstractController::Callbacks terminator,
  # ActionView::Helpers::CacheHelper#cache, REXML::Text.check, and compaction safety.
  begin
    eg_events = []
    eg_sub = Class.new do
      def initialize(log) = (@log = log)
      def start(name, _id, payload) = (@log << [:start, name, payload[:k]])
      def finish(name, _id, payload) = (@log << [:finish, name, payload[:k], payload[:exception]&.first])
    end.new(eg_events)
    as_sub = ActiveSupport::Notifications.subscribe("wave11.eg", eg_sub)
    res_eg = ActiveSupport::Notifications.instrument("wave11.eg", k: 1) { :ok }
    raised_eg = false
    begin
      ActiveSupport::Notifications.instrument("wave11.eg", k: 2) { raise "boom" }
    rescue RuntimeError
      raised_eg = true
    end
    ActiveSupport::Notifications.unsubscribe(as_sub)
    check.call("wave11_evented_group_parity",
      res_eg == :ok && raised_eg && eg_events == [
        [:start, "wave11.eg", 1], [:finish, "wave11.eg", 1, nil],
        [:start, "wave11.eg", 2], [:finish, "wave11.eg", 2, "RuntimeError"]
      ],
      "got=#{eg_events.inspect}")

    ac_cls = Class.new(AbstractController::Base) do
      include AbstractController::Callbacks
      attr_reader :trace
      before_action :step_one
      before_action :step_two
      def initialize
        @trace = []
        @response_body = nil
      end
      def step_one
        @trace << :one
        self.response_body = "halted" if @halt_early
      end
      def step_two
        @trace << :two
      end
      def run_it(halt_early)
        @halt_early = halt_early
        run_callbacks(:process_action) { @trace << :action }
        @trace
      end
    end
    check.call("wave11_ac_terminator_pass", ac_cls.new.run_it(false) == [:one, :two, :action])
    check.call("wave11_ac_terminator_halt", ac_cls.new.run_it(true) == [:one])

    cache_view_cls = Class.new do
      include ActionView::Helpers::CacheHelper
      attr_accessor :controller
    end
    cv = cache_view_cls.new
    cv.controller = Struct.new(:perform_caching).new(false)
    yielded = 0
    cv_ret = cv.cache("k") { yielded += 1 }
    check.call("wave11_cache_helper_disabled", cv_ret.nil? && yielded == 1)

    has_rexml = begin
      require "rexml/document"
      true
    rescue LoadError
      false
    end
    if has_rexml
      rexml_ok = begin
        REXML::Text.check("hello world \t\n\r café 日本語 😀", REXML::Text::VALID_XML_CHARS)
        REXML::Text.check("a &amp; b", REXML::Text::VALID_XML_CHARS)
        true
      rescue => e
        e
      end
      rexml_bad_lt = begin
        REXML::Text.check("a < b", REXML::Text::VALID_XML_CHARS)
        false
      rescue RuntimeError
        true
      end
      rexml_bad_ctrl = begin
        REXML::Text.check("a\x00b", REXML::Text::VALID_XML_CHARS)
        false
      rescue RuntimeError
        true
      end
      check.call("wave11_rexml_text_check_parity", rexml_ok == true && rexml_bad_lt && rexml_bad_ctrl)
    end

    # Wave 11B regression tests: zero-CodeGenerator AttributeMethods, Dir.glob fswatch,
    # ThreadMonitor#synchronize, ScopeRegistry, Reflection#_reflect_on_association.
    class ::Wave11bBoard < Board
      self.table_name = "boards"
      alias_attribute :display_title, :name
    end
    Wave11bBoard.define_attribute_methods
    class ::Wave11bBoard
      alias_method :legacy_name_reader, :name
    end
    w11b_ws = Workspace.first || Workspace.create!(name: "W11b", slug: "w11b-ws-#{Process.pid}")
    w11b_rec = Wave11bBoard.create!(workspace: w11b_ws, name: "alpha", slug: "w11b-alpha-#{Process.pid}")
    w11b_rec.name = "beta"
    w11b_kw_err = begin
      w11b_rec.name_changed?(123)
      false
    rescue ArgumentError
      true
    end
    w11b_partial = Wave11bBoard.select(:id).find(w11b_rec.id)
    w11b_missing_err = begin
      w11b_partial.name
      false
    rescue ActiveModel::MissingAttributeError
      true
    end
    class ::Wave11bCustomReadBoard < Board
      self.table_name = "boards"
      def _read_attribute(attr_name, &block)
        v = super
        attr_name == "name" ? "custom:#{v}" : v
      end
    end
    Wave11bCustomReadBoard.define_attribute_methods
    w11b_custom = Wave11bCustomReadBoard.find(w11b_rec.id)
    class ::Wave11bForm
      include ActiveModel::Model
      include ActiveModel::Attributes
      include ActiveModel::Dirty
      attribute :label, :string
      define_attribute_methods :label
    end
    w11b_form = Wave11bForm.new
    w11b_form.label = "hello"
    w11b_anon = Class.new do
      include ActiveModel::Model
      include ActiveModel::Attributes
      include ActiveModel::Dirty
      attribute :anon_col, :string
      define_attribute_methods :anon_col
    end.new
    w11b_anon.anon_col = "anon_ok"
    GC.verify_compaction_references(expand_heap: true, toward: :empty)
    check.call("wave11b_zero_codegen_attribute_methods",
      w11b_rec.name == "beta" &&
      w11b_rec.display_title == "beta" &&
      w11b_rec.legacy_name_reader == "beta" &&
      w11b_rec.name_was == "alpha" &&
      w11b_rec.name_changed? &&
      w11b_rec.name_changed?(from: "alpha", to: "beta") &&
      !w11b_rec.name_changed?(from: "nope") &&
      w11b_kw_err &&
      w11b_missing_err &&
      w11b_custom.name == "custom:alpha" &&
      w11b_form.label == "hello" &&
      w11b_anon.anon_col == "anon_ok",
      "name=#{w11b_rec.name.inspect} disp=#{w11b_rec.display_title.inspect} leg=#{w11b_rec.legacy_name_reader.inspect} was=#{w11b_rec.name_was.inspect} kw_err=#{w11b_kw_err} miss=#{w11b_missing_err} custom=#{w11b_custom.name.inspect} form=#{w11b_form.label.inspect}")
    w11b_rec.destroy!

    # ThreadMonitor#synchronize: re-entrant, exception unwind, and multi-thread mutex safety
    tm = ActiveSupport::Concurrency::ThreadMonitor.new
    tm_nested = tm.synchronize { tm.synchronize { :deep_ok } }
    tm_exc = begin
      tm.synchronize { raise "tm_boom" }
    rescue RuntimeError => e
      e.message
    end
    tm_order = []
    tm_t2 = nil
    tm.synchronize do
      tm_order << :t1_in
      tm_t2 = Thread.new do
        tm.synchronize { tm_order << :t2_in }
      end
      sleep 0.03
      tm_order << :t1_out
    end
    tm_t2.join
    check.call("wave11b_thread_monitor_synchronize",
      tm_nested == :deep_ok && tm_exc == "tm_boom" && tm_order == [:t1_in, :t1_out, :t2_in],
      "nested=#{tm_nested.inspect} exc=#{tm_exc.inspect} order=#{tm_order.inspect}")

    # ScopeRegistry empty + non-empty + Reflection#_reflect_on_association
    sr = ActiveRecord::Scoping::ScopeRegistry.new
    sr_empty = sr.current_scope(Board).nil? && sr.ignore_default_scope(Board).nil? && sr.global_current_scope(Board).nil?
    sr.set_current_scope(Board, :active_scope)
    sr_set = sr.current_scope(Board) == :active_scope
    sr.set_current_scope(Board, nil)
    assoc_key = Board._reflections.keys.first
    ref_ok = assoc_key &&
             Board._reflect_on_association(assoc_key).is_a?(ActiveRecord::Reflection::AssociationReflection) &&
             Board._reflect_on_association(assoc_key.to_s).is_a?(ActiveRecord::Reflection::AssociationReflection) &&
             Board._reflect_on_association("nonexistent_assoc_xyz_w11b").nil?
    check.call("wave11b_scope_registry_and_reflection",
      sr_empty && sr_set && ref_ok,
      "empty=#{sr_empty} set=#{sr_set} ref=#{ref_ok}")

    # Dir.glob cache + real-time fswatch invalidation (non-volatile dir inside RAILS_APP)
    glob_probe_dir = File.join(ENV.fetch("RUBUN_RAILS_APP"), "storage", "w11b_glob_probe_#{Process.pid}")
    FileUtils.mkdir_p(glob_probe_dir)
    begin
      File.write(File.join(glob_probe_dir, "a.txt"), "1")
      g1 = Dir.glob(File.join(glob_probe_dir, "*.txt")).sort
      g2 = Dir.glob(File.join(glob_probe_dir, "*.txt")).sort
      File.write(File.join(glob_probe_dir, "b.txt"), "2")
      g3 = Dir.glob(File.join(glob_probe_dir, "*.txt")).sort
      File.delete(File.join(glob_probe_dir, "a.txt"))
      g4 = Dir.glob(File.join(glob_probe_dir, "*.txt")).sort
      check.call("wave11b_dir_glob_fswatch_invalidation",
        g1.map { |p| File.basename(p) } == ["a.txt"] &&
        g2 == g1 &&
        g3.map { |p| File.basename(p) } == ["a.txt", "b.txt"] &&
        g4.map { |p| File.basename(p) } == ["b.txt"],
        "g1=#{g1} g3=#{g3} g4=#{g4}")
    ensure
      FileUtils.rm_rf(glob_probe_dir)
    end

    GC.verify_compaction_references(expand_heap: true, toward: :empty)
  end

  puts "Wave3-Accel Summary (YJIT=#{defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?}): #{passed} passed, #{failed} failed"
  exit(failed == 0 ? 0 : 1)
RUBY

Dir.mktmpdir("rubun_wave3_test_") do |tmp|
  src = File.join(tmp, "dummy.rb")
  File.write(src, <<~'RUBY')
    class RubunWave3Dummy
      def ping; 1; end
    end

    module RubunConcernCvarTest
      extend ActiveSupport::Concern
      LEX_TAG = :from_outer_concern

      included do
        @@concern_items ||= []
      end

      class_methods do
        def register_cvar_item(x)
          arr = @@concern_items
          arr << x
          arr
        end

        def read_cvar_items
          res = []
          @@concern_items.each { |v| res << v }
          res
        end

        def read_lexical_tag
          t = LEX_TAG
          t
        end
      end
    end
  RUBY
  src2 = File.join(tmp, "second_req.rb")
  File.write(src2, "RUBUN_W7_SECOND_REQ_LOADED = true\n")
  src3 = File.join(tmp, "third_req.rb")
  File.write(src3, "RUBUN_W7_THIRD_REQ_LOADED = true\n")
  erb_app_dir = File.join(tmp, "erb_app")
  erb_views_dir = File.join(erb_app_dir, "app", "views")
  FileUtils.mkdir_p(File.join(erb_views_dir, "w7"))
  File.write(File.join(erb_views_dir, "w7", "_defined.html.erb"), '<%= defined?(provided) %>:<%= defined?(provided[:key]) %>')
  File.write(File.join(erb_views_dir, "w7", "_mutable.html.erb"), '<% s = "ok"; s << "!" %><%= s %>')
  File.write(File.join(erb_views_dir, "w7", "_tag_return.html.erb"), '<%= tag.div { "&x" if provided } %>')
  File.write(File.join(erb_views_dir, "w7", "_tag_fallback.html.erb"), 'prefix<% opts = { id: "once", data: { label: "a&b".b } } %><%= tag.div(**opts) do %>x<% end %>')
  File.write(File.join(erb_views_dir, "w7", "_nested_block.html.erb"), '<% { 1 => ["q", "a"] }.each_with_index do |(id, (q, a)), i| %><%= id %>:<%= q %>=<%= a %><% end %>')
  File.write(File.join(erb_views_dir, "w7", "_helper_arity.html.erb"), '<%= arity_helper { |n| n } %>')
  File.write(File.join(erb_views_dir, "w7", "_nested_helper_capture.html.erb"),
    '<% yield_outer do %><% yield_outer do %><% keep_helper_block do %>saved<% end %><% end %><% end %>')
  File.write(File.join(erb_views_dir, "w7", "_sidebar_repro.html.erb"), <<~'ERB')
    <% before_cnt = filter_entries.size %>
    <% pinned_entries, filter_entries = filter_entries.partition { |x| x >= 4 } %>
    before=<%= before_cnt %>;pinned=<%= pinned_entries.size %>;rest=<%= filter_entries.size %>
  ERB
  File.write(File.join(erb_views_dir, "w7", "_deferred_tabs.html.erb"), <<~'ERB')
    <% sections.each do |section| %>
      <%= tab_nav.with_tab(section) do %>
        <%= "#{prefix}:#{section}" %>
      <% end %>
    <% end %>
  ERB
  File.write(File.join(erb_views_dir, "w7", "_kaminari_paginator.html.erb"), <<~'ERB')
    <%= paginator.render do %>
      <%= first_page_tag %>
      <% each_page do |page| %>
        <%= page_tag(page) %>
      <% end %>
      <%= last_page_tag %>
    <% end %>
  ERB
  bundle = File.join(tmp, "rubun_wave3_test.bundle")

  puts "=== Building rubun-rs patch bundle for Wave 3 accelerator regression suite ==="
  out, st = Open3.capture2e(
    { "RBENV_VERSION" => ENV["RBENV_VERSION"] },
    RUBUN_RS_BIN, "compile", "--patch-bundle", "--rails-app", erb_app_dir, src, "-o", bundle
  )
  abort "Build failed:\n#{out}" unless st.success?

  # Rack 2 cannot be loaded in the Rack 3 Rails benchmark bundle.
  # Exercise the real gems in a separate process when their optional versions are installed.
  rack_webmock = <<~'RUBY'
    begin
      gem "rack", "~> 2.2"
      require "rack/utils"
      require "webmock"
    rescue Gem::LoadError, LoadError => e
      warn "Optional Rack 2 / WebMock checks skipped: #{e.message}"
      exit
    end
    probe = lambda do
      h = Rack::Utils::HeaderHash.new
      h["X-Code"] = "first"
      h["x-code"] = "second"
      rack = [h["X-Code"], h.keys.dup, h.key?("X-CODE"), h.include?("x-Code"), h.delete("X-CoDe"), h.empty?]
      registry = WebMock::StubRegistry.instance
      registry.reset!
      registry.global_stubs.clear
      addr = "https://example.test/lookup"
      sig = WebMock::RequestSignature.new(:get, addr)
      wrong, any, before, after = [:post, :any, :get, :get].map { |method| WebMock::RequestStub.new(method, addr) }
      registry.request_stubs.concat([wrong, any])
      registry.global_stubs[:before_local_stubs] << before
      registry.global_stubs[:after_local_stubs] << after
      results = [registry.registered_request?(sig).equal?(before)]
      registry.global_stubs[:before_local_stubs].clear
      results << registry.registered_request?(sig).equal?(any)
      registry.request_stubs.delete(any)
      results << registry.registered_request?(sig).equal?(after)
      registry.reset!
      registry.global_stubs.clear
      mutator = WebMock::RequestStub.new(:get, addr).with do
        registry.request_stubs.delete(any)
        false
      end
      registry.request_stubs.concat([mutator, any])
      results << registry.registered_request?(sig).equal?(any)
      [rack, results, registry.private_methods.include?(:request_stub_for)]
    end
    reference = probe.call
    require ENV.fetch("RUBUN_TEST_BUNDLE")
    Rubun.activate_aot!
    raise "Rack 2 / WebMock parity" unless probe.call == reference
    GC.verify_compaction_references(expand_heap: true, toward: :empty)
    raise "Rack 2 / WebMock compaction parity" unless probe.call == reference
    puts "[PASS] Rack 2 and WebMock registry order, visibility and compaction"
  RUBY
  abort "Rack 2 / WebMock checks failed" unless system({ "RUBUN_TEST_BUNDLE" => bundle }, RUBY_BIN, "--disable-yjit", "-e", rack_webmock)

  # json_schema is optional in the benchmark Rails application.
  schema_check = <<~'RUBY'
    begin
      require "json_schema"
    rescue LoadError
      warn "Optional json_schema checks skipped"
      exit
    end
    schema = JsonSchema::Schema
    doc = { "type" => "object", "properties" => { "items" => { "type" => "array", "items" => { "type" => "string" } } } }
    probe = lambda do
      source = schema.new
      source.fragment = +"#"
      child = schema.new
      child.parent = source
      child.fragment = "日本"
      old = child.pointer
      source.fragment << "m"
      root_identity = source.pointer.equal?(source.fragment)
      after = child.pointer
      child.fragment = "hex".encode("UTF-16LE")
      encoding = begin; child.pointer.encoding; rescue EncodingError => e; e.class; end
      wrapped = Object.new
      wrapped.define_singleton_method(:pointer) { "custom" }
      child.parent = wrapped
      child.fragment = "x"
      custom = child.pointer
      child.define_singleton_method(:fragment) { "overridden" }
      overridden = child.pointer
      copy = schema.new
      child.uri = "https://example.test/schema"
      returned = copy.copy_from(child)
      frozen = begin; source.dup.freeze.initialize_attrs; rescue FrozenError => e; e.class; end
      parsed = JsonSchema.parse!(doc)
      expanded = JsonSchema::ReferenceExpander.new.expand!(parsed)
      [old, old.frozen?, after, after.frozen?, root_identity, encoding, custom, overridden,
       returned.equal?(schema.copyable_attrs), copy.uri, frozen, expanded, parsed.properties["items"].items.pointer]
    end
    reference = probe.call
    require ENV.fetch("RUBUN_TEST_BUNDLE")
    Rubun.activate_aot!
    2.times do
      raise "JSON schema pointer, attributes, copies or expansion changed" unless probe.call == reference
      GC.verify_compaction_references(expand_heap: true, toward: :empty)
    end
    original = schema.instance_method(:fragment)
    begin
      schema.define_method(:fragment) { "custom" }
      root, leaf = schema.new, schema.new
      leaf.parent = root
      raise "JSON schema accessor invalidation" unless leaf.pointer == "custom/custom"
    ensure
      schema.define_method(:fragment, original)
    end
    puts "[PASS] JSON schema pointer, copyable attributes, redefinition and compaction"
  RUBY
  abort "JSON schema checks failed" unless system({ "RUBUN_TEST_BUNDLE" => bundle }, RUBY_BIN, "--disable-yjit", "-e", schema_check)

  script_path = File.join(tmp, "test_wave3.rb")
  File.write(script_path, SCRIPT)

  %w[--disable-yjit --yjit].each do |mode|
    puts "\n=== Running Wave 3 accelerator regression suite (YJIT=#{mode == '--yjit' ? 'on' : 'off'}) ==="
    env = {
      "RBENV_VERSION" => ENV["RBENV_VERSION"],
      "RAILS_ENV" => "development",
      "BUNDLE_GEMFILE" => File.join(RAILS_APP, "Gemfile"),
      "RUBUN_RAILS_APP" => RAILS_APP,
      "RUBUN_TEST_BUNDLE" => bundle,
      "RUBUN_CONCERN_TEST_FILE" => src,
      "RUBUN_SECOND_REQ_FILE" => src2,
      "RUBUN_THIRD_REQ_FILE" => src3,
      "RUBUN_ERB_VIEW_DIR" => erb_views_dir
    }
    cmd = [RUBY_BIN, mode, "-rbundler/setup", script_path]
    ok = system(env, *cmd, chdir: RAILS_APP)
    abort "Wave 3 regression suite failed under #{mode}!" unless ok
  end
end
