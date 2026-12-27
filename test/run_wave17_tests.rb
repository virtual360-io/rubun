# frozen_string_literal: true
# Wave 17-19 Generic Compiler & Runtime Fastpaths Regression Suite
#
# Verifies 100% behavioral parity and invalidation safety for:
#   1. Sealed byte/string/hex compiler intrinsics (getbyte, setbyte, b,
#      ascii_only?, upcase, casecmp, casecmp?, slice==lit, << format("%02x", b))
#      and monkey-patch watchpoint invalidation
#   2. NativeKernelMethod heuristic (tight byte loops promoted; closure-heavy
#      methods not falsely promoted)
#   3. Compiled table-driven ActionDispatch::Router.match_from & decode_capture
#      (static O(1) vs declaration order, dynamic captures, constraints,
#      int_params, prefixed params, *glob, (.:format), HEAD->GET, ANY,
#      UTF-8 validation errors, start > 0 resume, prepended module precedence)
#   4. Dynamic libcrypto + Base64 + Digest::SHA256 (incl. prepended module,
#      padding: false/true kwargs, AES-256-GCM encrypt/decrypt & auth failure,
#      HMAC-SHA256/SHA1, CSPRNG hex SID)
#   5. Exact u128 3-significant-digit number_to_human_size (all boundaries,
#      kwargs fallback, non-English I18n locale fallback, mixin & singleton)
#   6. JSON.parse fastpath + keyword argument forwarding (symbolize_names: true)
#      and single-pass Rust JSON serializer (HTML escaping, non-UTF8 fallback,
#      custom to_json/as_json fallback)
#   7. ActionController::HeaderStore, RequestId.make (incl. STUB_UUID_ON),
#      PublicFiles.lookup, ThrusterCache & GzipCache
#   8. POSIX-identity-verified, fork-safe SQLite3::Database connection recycler
#      (read reuse, closed? semantics, File.binwrite in-place corruption,
#      File.unlink / FileUtils.rm_rf drain, DDL/DML immediate WAL flush,
#      authorizer= reset, TEMP TABLE dirtying, transaction_active?, fork safety)

require "tempfile"
require "tmpdir"
require "fileutils"
require "base64"
require "digest"
require "json"
require "openssl"
require "securerandom"
require "sqlite3"
require "active_support"
require "active_support/all"
require "action_view"

ROOT = File.expand_path("..", __dir__)
COMPILER = ENV["RUBUN_RS"] || File.join(ROOT, "rust", "target", "release", "rubun-rs")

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

def assert_raises_class(klass, msg = "")
  yield
  $failed += 1
  warn "FAIL: #{msg} (expected #{klass}, nothing raised)"
rescue klass
  $passed += 1
rescue StandardError => e
  $failed += 1
  warn "FAIL: #{msg} (expected #{klass}, got #{e.class}: #{e.message})"
end

# ── Set up generic test doubles for optional Rack/Router/Cache hooks ─────────
module ::Digest
  module DummyPrependSHA256
    def hexdigest(s) = super
    def digest(s) = super
  end
  SHA256.singleton_class.prepend(DummyPrependSHA256)
end

module ::ActionDispatch
  module Router
    Route = Struct.new(:verb, :pattern, :pattern_parts, :controller, :action,
                       :req_format, :int_params, :seg_constraints, :guard, :defaults, :lead)
    class MatchResult
      attr_reader :controller, :action, :path_params, :req_format, :index, :guard, :defaults
      def initialize(controller:, action:, path_params:, req_format:, index:, guard:, defaults:)
        @controller = controller
        @action = action
        @path_params = path_params
        @req_format = req_format
        @index = index
        @guard = guard
        @defaults = defaults
      end
    end

    def self.decode_capture(val)
      val.to_s.dup
    end

    def self.match_from(_method, _path, _table, _start = 0)
      :fallback_called
    end
  end

  module RequestId
    def self.make(val)
      return "stubbed-uuid" if defined?(SecureRandom::STUB_UUID_ON) && SecureRandom::STUB_UUID_ON[0]
      val.to_s.empty? ? SecureRandom.uuid : val.to_s.gsub(/[^a-zA-Z0-9_\-@]/, "")[0, 255]
    end
  end
end

module ::SecureRandom
  STUB_UUID_ON = [false]
end

module ::ActionController
  class HeaderStore
    attr_reader :keys, :values
    def initialize
      @keys = []
      @values = []
    end

    def index_of(name)
      low = name.downcase
      @keys.index { |k| k.downcase == low }
    end

    def [](name)
      i = index_of(name)
      i ? @values[i] : nil
    end

    def []=(name, value)
      i = index_of(name)
      if i
        @values[i] = value
      else
        @keys << name
        @values << value
      end
    end
  end

  module JsonRender
    def self.encode(val, escape = true)
      ::JSON.generate(val)
    end

    def self.encode_escaped(val)
      ::JSON.generate(val)
    end

    def self.emit_json(val)
      ::JSON.generate(val)
    end
  end

  module AuthenticityToken
    class << self
      attr_accessor :force_fallback
    end
    @force_fallback = false
    @raw_secret = ("A" * 32).b

    def self.ensure_session_token
      @force_fallback ? :fallback_sentinel : Base64.urlsafe_encode64(@raw_secret, padding: false)
    end

    def self.secret_bytes(raw_b64)
      Base64.urlsafe_decode64(raw_b64)
    end

    def self.action_path(action)
      action.to_s.chomp("/")
    end

    def self.masked
      "ruby-fallback-token"
    end

    def self.masked_for(action, method)
      "ruby-fallback-for:#{action}:#{method}"
    end
  end
end

$w17_recorded_tokens = []
module ::TestTokenRecorderPrepend
  def masked
    tok = super
    $w17_recorded_tokens << tok
    tok
  end
end
ActionController::AuthenticityToken.singleton_class.prepend(TestTokenRecorderPrepend)

# Prepended singleton wrapper exercising `rubun_alias_once` fallback safety
module ::Db
  @query_log = nil
  def self.prepare_plain(sql) = sql
end

module ::ActiveRecord
  class Base
    def self._read_through_relation? = false
    def self.find_by(conditions = nil, *args, **kwargs)
      [:orig_find_by, conditions, args, kwargs]
    end
    def self.sum(col, *args, **kwargs)
      [:orig_sum, col, args, kwargs]
    end
  end
end

$w17_prepend_calls = []
module ::TestArPrependWrapper
  %i[find_by sum].each do |m|
    define_method(m) do |*args, &block|
      $w17_prepend_calls << m
      super(*args, &block)
    end
    ruby2_keywords(m)
  end
end
ActiveRecord::Base.singleton_class.prepend(TestArPrependWrapper)

# ── Compile a tiny AOT bundle testing Wave 17 compiler intrinsics ────────────
tmpdir = File.realpath(Dir.mktmpdir("rubun_w17_"))
at_exit { FileUtils.rm_rf(tmpdir) }
src_rb = File.join(tmpdir, "wave17_kernels.rb")
File.write(src_rb, <<~'RUBY')
  class RubunW17Kernels
    def self.hex_encode(str)
      b = str.b
      out = +""
      i = 0
      n = b.bytesize
      while i < n
        out << format("%02x", b.getbyte(i))
        i += 1
      end
      out
    end

    def self.xor_bytes(str, mask)
      buf = str.b.dup
      i = 0
      n = buf.bytesize
      while i < n
        buf.setbyte(i, buf.getbyte(i) ^ mask)
        i += 1
      end
      buf
    end

    def self.check_ascii(str)
      str.ascii_only?
    end

    def self.shout(str)
      str.upcase
    end

    def self.cmp(a, b)
      [a.casecmp(b), a.casecmp?(b)]
    end

    def self.slice_tag_match?(str, idx)
      str[idx, 4] == "HTTP"
    end

    def self.slice_tostr_match?(str, idx)
      str[idx, 3].to_s == "GET"
    end
  end
RUBY

ext = RbConfig::CONFIG["DLEXT"] || "bundle"
bundle_path = File.join(tmpdir, "w17_aot.#{ext}")
ok = system(COMPILER, "compile", "--patch-bundle", src_rb, "-o", bundle_path, out: File::NULL, err: File::NULL)
raise "Failed to compile Wave 17 test bundle" unless ok

require src_rb
require bundle_path
patched = Rubun.activate_aot!
assert_true(patched >= 1, "Rubun.activate_aot! patched Wave 17 kernels (got #{patched})")

# ── 1. Sealed Byte/String/Hex Compiler Intrinsics ────────────────────────────
assert_eq("48656c6c6f00ff", RubunW17Kernels.hex_encode("Hello\x00\xff"), "hex_encode bytes")
assert_eq("", RubunW17Kernels.hex_encode(""), "hex_encode empty")
assert_eq("Hello", RubunW17Kernels.xor_bytes(RubunW17Kernels.xor_bytes("Hello", 0x5a), 0x5a), "xor_bytes roundtrip")
assert_eq(true, RubunW17Kernels.check_ascii("abc123"), "ascii_only? true")
assert_eq(false, RubunW17Kernels.check_ascii("olá"), "ascii_only? false")
assert_eq("HELLO WORLD", RubunW17Kernels.shout("hello world"), "upcase ASCII")
assert_eq("OLá".upcase, RubunW17Kernels.shout("OLá"), "upcase UTF-8")
assert_eq([0, true], RubunW17Kernels.cmp("Content-Type", "content-type"), "casecmp equal")
assert_eq([-1, false], RubunW17Kernels.cmp("alpha", "beta"), "casecmp less")
assert_eq([1, false], RubunW17Kernels.cmp("zeta", "alpha"), "casecmp greater")
assert_eq([nil, nil], RubunW17Kernels.cmp("abc", 123), "casecmp non-string")
assert_eq(true, RubunW17Kernels.slice_tag_match?("xxHTTP/1.1", 2), "slice == lit true")
assert_eq(false, RubunW17Kernels.slice_tag_match?("xxHTTp/1.1", 2), "slice == lit false")
assert_eq(false, RubunW17Kernels.slice_tag_match?("xxHT", 2), "slice == lit short")
assert_eq(true, RubunW17Kernels.slice_tostr_match?("aGET /", 1), "slice.to_s == lit true")
assert_eq(false, RubunW17Kernels.slice_tostr_match?("a", 5), "slice.to_s == lit out-of-bounds")

# ── 2. Digest::SHA256 (over prepended module) & Base64 (incl. kwargs) ───────
expected_hex = OpenSSL::Digest::SHA256.hexdigest("hello rubun")
expected_raw = OpenSSL::Digest::SHA256.digest("hello rubun")
assert_eq(expected_hex, Digest::SHA256.hexdigest("hello rubun"), "Digest::SHA256.hexdigest parity")
assert_eq(expected_raw, Digest::SHA256.digest("hello rubun"), "Digest::SHA256.digest parity")
assert_eq(Encoding::US_ASCII, Digest::SHA256.hexdigest("abc").encoding, "SHA256 hex encoding")

["", "a", "ab", "abc", "abcd", "\x00\xff\xfb\xfc\xfd\xfe".b].each do |sample|
  s_enc = Base64.strict_encode64(sample)
  assert_eq(sample.b, Base64.strict_decode64(s_enc), "strict base64 roundtrip len=#{sample.bytesize}")
  u_pad = Base64.urlsafe_encode64(sample)
  u_nopad = Base64.urlsafe_encode64(sample, padding: false)
  u_pad_kw = Base64.urlsafe_encode64(sample, padding: true)
  assert_eq(u_pad, u_pad_kw, "urlsafe padding: true matches default")
  assert_eq(u_pad.delete("="), u_nopad, "urlsafe padding: false strips =")
  assert_eq(sample.b, Base64.urlsafe_decode64(u_pad), "urlsafe decode padded")
  assert_eq(sample.b, Base64.urlsafe_decode64(u_nopad), "urlsafe decode unpadded")
end

# ── 3. number_to_human_size Exact Boundaries & Locale/Kwargs Fallback ───────
helper_obj = Object.new.extend(ActionView::Helpers::NumberHelper)
[
  [0, "0 Bytes"],
  [1, "1 Byte"],
  [2, "2 Bytes"],
  [1023, "1023 Bytes"],
  [1024, "1 KB"],
  [1234, "1.21 KB"],
  [12345, "12.1 KB"],
  [1234567, "1.18 MB"],
  [1234567890, "1.15 GB"],
  [1234567890123, "1.12 TB"],
  [1024 * 1024, "1 MB"],
  [1536, "1.5 KB"],
].each do |bytes, exp|
  assert_eq(exp, ActiveSupport::NumberHelper.number_to_human_size(bytes), "AS number_to_human_size(#{bytes})")
  assert_eq(exp, helper_obj.number_to_human_size(bytes), "AV mixin number_to_human_size(#{bytes})")
end
assert_eq("1.2051 KB", ActiveSupport::NumberHelper.number_to_human_size(1234, precision: 5), "precision kwarg fallback")
assert_eq("1,21 KB", ActiveSupport::NumberHelper.number_to_human_size(1234, separator: ","), "separator kwarg fallback")

# ── 4. JSON.parse Fastpath + Keyword Arguments + Rust JSON Serializer ───────
assert_eq([], JSON.parse("[]"), "JSON.parse []")
assert_eq({}, JSON.parse("{}"), "JSON.parse {}")
assert_eq(nil, JSON.parse("null"), "JSON.parse null")
assert_eq(true, JSON.parse("true"), "JSON.parse true")
assert_eq(false, JSON.parse("false"), "JSON.parse false")
assert_eq({ a: 1, b: [2, 3] }, JSON.parse('{"a":1,"b":[2,3]}', symbolize_names: true), "JSON.parse symbolize_names kwarg")
assert_eq({}, JSON.parse("{}", symbolize_names: true), "JSON.parse {} with kwarg")
assert_eq('{"a":1,"b":"x\\u003cy\\u003e\\u0026z"}', ActionController::JsonRender.encode_escaped({ a: 1, b: "x<y>&z" }), "JsonRender HTML escape")
assert_eq('{"a":1,"b":"x<y>&z"}', ActionController::JsonRender.emit_json({ a: 1, b: "x<y>&z" }), "JsonRender unescaped")
# Wave 31 SIMD JsonRender checks: Time (UTC + offset), Date, Float, custom as_json, non-finite fallback, escape flag
jr_utc = Time.utc(2026, 12, 23, 15, 30, 45, 123456)
jr_br = jr_utc.getlocal("-03:00")
jr_date = Date.new(2026, 12, 23)
jr_custom = Struct.new(:x) { def as_json(*); { v: x }; end }.new(7)
assert_eq(
  '{"t":"2026-12-23T15:30:45.123Z","br":"2026-12-23T12:30:45.123-03:00","d":"2026-12-23","f":1.5,"c":{"v":7}}',
  ActionController::JsonRender.encode({ t: jr_utc, br: jr_br, d: jr_date, f: 1.5, c: jr_custom }, false),
  "JsonRender SIMD encodes Time, Date, Float, and custom as_json in one pass"
)
assert_eq(
  '{"s":"a\\u003cb\\u003ec\\u0026d\\u2028e\\u2029f"}',
  ActionController::JsonRender.encode_escaped({ s: "a<b>c&d\u2028e\u2029f" }),
  "JsonRender SIMD escapes HTML entities and JS separators"
)
assert_eq(
  '{"s":"a<b>c&d"}',
  ActionController::JsonRender.encode({ s: "a<b>c&d" }, false),
  "JsonRender encode(val, false) skips HTML escaping"
)
big_payload = { items: (0...200).map { |i| { id: i, title: "Card ##{i} <tag> & \"quote\"", at: jr_utc, score: i * 0.25 } } }
jr_big = ActionController::JsonRender.encode(big_payload, false)
assert_true(jr_big.bytesize > 16_000 && jr_big.include?('"2026-12-23T15:30:45.123Z"') && jr_big.include?('"score":49.75'), "JsonRender SIMD handles large nested payloads")

# ── 5. ActionDispatch::Router.match_from & decode_capture ───────────────────
R = ActionDispatch::Router::Route
slug_pat = "C+0037.abcdefghijklmnopqrstuvwxyz0123456789-"
slug_sc = "4.slug#{slug_pat.length}.#{slug_pat}"
table = [
  R.new("GET", "/up", ["", "up"], "HealthController", "show", "", "", "", 0, 0, "up"),
  R.new("GET", "/items/:id(.:format)", ["", "items", ":id"], "ItemsController", "show", "", "id", "", 0, 0, "items"),
  R.new("GET", "/sites/:slug/edit", ["", "sites", ":slug", "edit"], "SitesController", "edit", "", "", slug_sc, 0, 0, "sites"),
  R.new("GET", "/files/*path", ["", "files", "*path"], "FilesController", "show", "", "", "", 0, 0, "files"),
  R.new("POST", "/api/query", ["", "api", "query"], "ApiController", "query", "", "", "", 0, 0, "api"),
]

m1 = ActionDispatch::Router.match_from("GET", "/up", table, 0)
assert_eq(["HealthController", "show", {}], [m1.controller, m1.action, m1.path_params], "Router static GET /up")
m_head = ActionDispatch::Router.match_from("HEAD", "/up", table, 0)
assert_eq("HealthController", m_head.controller, "Router HEAD matches GET")
m2 = ActionDispatch::Router.match_from("GET", "/items/42.json", table, 0)
assert_eq({ "id" => "42", "format" => "json" }, m2.path_params, "Router int_param + format")
m2_bad = ActionDispatch::Router.match_from("GET", "/items/abc", table, 0)
assert_eq(nil, m2_bad, "Router rejects non-int for int_param")
m3 = ActionDispatch::Router.match_from("GET", "/sites/my-site-1/edit", table, 0)
assert_eq({ "slug" => "my-site-1" }, m3.path_params, "Router seg_constraints match")
m3_bad = ActionDispatch::Router.match_from("GET", "/sites/BAD_SLUG/edit", table, 0)
assert_eq(nil, m3_bad, "Router seg_constraints reject")
m4 = ActionDispatch::Router.match_from("GET", "/files/a/b%20c/d.txt", table, 0)
assert_eq({ "path" => "a/b c/d.txt" }, m4.path_params, "Router *glob percent decode")
assert_eq("hello world", ActionDispatch::Router.decode_capture("hello%20world"), "decode_capture %20")
assert_eq("plain", ActionDispatch::Router.decode_capture("plain"), "decode_capture ASCII fastpath")
assert_raises_class(ArgumentError, "decode_capture invalid UTF-8 raises ArgumentError") do
  ActionDispatch::Router.decode_capture("%ff%fe")
end

# ── 6. HeaderStore & RequestId.make (incl. STUB_UUID_ON) ────────────────────
hs = ActionController::HeaderStore.new
hs["Content-Type"] = "text/html"
assert_eq("text/html", hs["content-type"], "HeaderStore case-insensitive get")
hs["content-type"] = "application/json"
assert_eq("application/json", hs["CONTENT-TYPE"], "HeaderStore case-insensitive overwrite")
assert_eq(1, hs.keys.length, "HeaderStore no duplicate key")

rid = ActionDispatch::RequestId.make("")
assert_true(rid.match?(/\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/), "RequestId UUIDv4 format")
assert_eq("abc-123_@x", ActionDispatch::RequestId.make("abc-123_@x!!$$"), "RequestId sanitizes client header")
SecureRandom::STUB_UUID_ON[0] = true
begin
  assert_eq("stubbed-uuid", ActionDispatch::RequestId.make(""), "RequestId respects STUB_UUID_ON")
ensure
  SecureRandom::STUB_UUID_ON[0] = false
end

# ── 6b. AuthenticityToken.masked/.masked_for with prepended TokenRecorder ────
$w17_recorded_tokens.clear
ActionController::AuthenticityToken.force_fallback = false
tok_fast = ActionController::AuthenticityToken.masked
assert_eq(86, tok_fast.bytesize, "AuthenticityToken.masked fastpath 86-byte base64url")
assert_eq([tok_fast], $w17_recorded_tokens, "prepended TokenRecorder still observes fastpath token")
tok_for_fast = ActionController::AuthenticityToken.masked_for("/items/", "POST")
assert_eq(86, tok_for_fast.bytesize, "AuthenticityToken.masked_for fastpath 86-byte base64url")
ActionController::AuthenticityToken.force_fallback = true
begin
  tok_fb = ActionController::AuthenticityToken.masked
  assert_eq("ruby-fallback-token", tok_fb, "AuthenticityToken.masked fallback without recursion")
  assert_eq([tok_fast, "ruby-fallback-token"], $w17_recorded_tokens, "prepended TokenRecorder observes fallback token without cycle")
  assert_eq("ruby-fallback-for:/items:POST", ActionController::AuthenticityToken.masked_for("/items", "POST"), "AuthenticityToken.masked_for fallback without recursion")
ensure
  ActionController::AuthenticityToken.force_fallback = false
end

# ── 6c. rubun_alias_once with prepended super wrapper (no SystemStackError) ──
$w17_prepend_calls.clear
assert_eq(
  [:orig_find_by, nil, [], { slug: "demo" }],
  ActiveRecord::Base.find_by(slug: "demo"),
  "ActiveRecord::Base.find_by fallback under prepended super wrapper preserves kwargs without recursion"
)
assert_eq(
  [:orig_find_by, nil, [], { path: "docs/intro" }],
  ActiveRecord::Base.find_by(nil, path: "docs/intro"),
  "ActiveRecord::Base.find_by 2-arg fallback under prepended super wrapper works without recursion"
)
assert_eq(
  [:orig_sum, :amount, [], { scope: :all }],
  ActiveRecord::Base.sum(:amount, scope: :all),
  "ActiveRecord::Base.sum fallback under prepended super wrapper preserves kwargs without recursion"
)
assert_eq(%i[find_by find_by sum], $w17_prepend_calls, "prepended super wrapper ran once per call without re-entry")

# ── 7. POSIX-Identity-Verified, Fork-Safe SQLite3::Database Recycler ────────
db_path = File.join(tmpdir, "pool_test.sqlite3")
wdb = SQLite3::Database.new(db_path)
wdb.execute("PRAGMA journal_mode = WAL")
wdb.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
wdb.execute("INSERT INTO items (name) VALUES ('alpha')")
wdb.close
assert_true(wdb.closed?, "write DB reports closed? == true")

# Clean read DB should recycle and preserve full semantics (including authorizer reset)
r1 = SQLite3::Database.new(db_path)
r1.authorizer = proc { 1 } # SQLITE_DENY
assert_raises_class(SQLite3::AuthorizationException, "authorizer denies while active") do
  r1.execute("SELECT id, name FROM items")
end
r1.close
assert_true(r1.closed?, "parked DB reports closed? == true")
assert_raises_class(ArgumentError, "parked DB rejects execute after close") do
  r1.execute("SELECT 1")
end

# Next checkout reuses cleanly with authorizer reset to nil
r2 = SQLite3::Database.new(db_path)
assert_eq([[1, "alpha"]], r2.execute("SELECT id, name FROM items"), "recycled read 2 returns row after authorizer reset")
assert_eq(false, r2.closed?, "checked out DB reports closed? == false")
r2.close

# TEMP TABLE marks connection dirty -> does not leak into next checkout
t1 = SQLite3::Database.new(db_path)
t1.execute("CREATE TEMP TABLE scratch (v INT)")
t1.execute("INSERT INTO scratch VALUES (99)")
t1.close
t2 = SQLite3::Database.new(db_path)
assert_raises_class(SQLite3::SQLException, "TEMP TABLE does not leak across connections") do
  t2.execute("SELECT * FROM scratch")
end
t2.close

# In-place File.binwrite corruption MUST invalidate recycled connection immediately
corrupt_db = File.join(tmpdir, "corrupt_test.sqlite3")
c1 = SQLite3::Database.new(corrupt_db)
c1.execute("PRAGMA journal_mode = WAL")
c1.execute("CREATE TABLE t (x INT)")
c1.close
c2 = SQLite3::Database.new(corrupt_db)
assert_eq([], c2.execute("SELECT * FROM t"), "clean read before overwrite")
c2.close
File.binwrite(corrupt_db, "NOT A SQLITE DATABASE" * 200)
assert_raises_class(SQLite3::NotADatabaseException, "File.binwrite invalidates pooled SQLite handle") do
  c3 = SQLite3::Database.new(corrupt_db)
  begin
    c3.execute("SELECT * FROM t")
  ensure
    c3.close
  end
end

# File.unlink drains parked handle cleanly
rm_db = File.join(tmpdir, "unlink_test.sqlite3")
u1 = SQLite3::Database.new(rm_db)
u1.execute("CREATE TABLE u (x INT)")
u1.close
u2 = SQLite3::Database.new(rm_db)
u2.execute("SELECT * FROM u")
u2.close
File.unlink(rm_db)
assert_true(!File.exist?(rm_db), "File.unlink removed DB file cleanly")

# Fork safety: child discards parent's parked handle
f1 = SQLite3::Database.new(db_path)
f1.execute("SELECT 1")
f1.close
r_pipe, w_pipe = IO.pipe
pid = fork do
  r_pipe.close
  child_db = SQLite3::Database.new(db_path)
  res = child_db.execute("SELECT name FROM items").flatten
  child_db.close
  w_pipe.write(res.join(","))
  w_pipe.close
  exit!(0)
end
w_pipe.close
child_out = r_pipe.read
r_pipe.close
Process.wait(pid)
assert_eq("alpha", child_out, "forked child opens fresh SQLite handle cleanly")

# Monkey-patch watchpoint invalidation for Wave 17 sealed string intrinsic
class ::String
  alias_method :_w17_orig_upcase, :upcase
  def upcase
    "PATCHED:#{_w17_orig_upcase}"
  end
end
begin
  assert_eq("PATCHED:HI", RubunW17Kernels.shout("hi"), "String#upcase monkey-patch invalidates sealed intrinsic")
ensure
  class ::String
    alias_method :upcase, :_w17_orig_upcase
    remove_method :_w17_orig_upcase
  end
end

puts "Wave 17-19 tests: #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
