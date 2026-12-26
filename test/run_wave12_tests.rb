#!/usr/bin/env ruby
# frozen_string_literal: true

# Regression & Parity Tests for Wave 12 Production +YJIT Guarded Accelerators.
# Run with both YJIT off and RUBYOPT="--yjit".

require "fileutils"
require "tmpdir"
require "json"
require "date"
require "tempfile"

ROOT = File.expand_path("..", __dir__)
RUBUN_RS = File.join(ROOT, "rust/target/release/rubun-rs")
abort "Missing #{RUBUN_RS} — build with cargo build --release" unless File.exist?(RUBUN_RS)

# Load Rails components via Bundler or installed gems
require "active_support/all"
require "action_dispatch"
require "action_controller"
require "active_record"
require "nokogiri"

# Build a tiny patch bundle to load rubun-rt and activate Wave 12 fastpaths
TMP_DIR = Dir.mktmpdir("rubun-w12-test-")
at_exit { FileUtils.rm_rf(TMP_DIR) }

dummy_rb = File.join(TMP_DIR, "w12_dummy.rb")
File.write(dummy_rb, "module W12Dummy; def self.ping; 42; end; end\n")
bundle_ext = RbConfig::CONFIG["DLEXT"]
bundle_path = File.join(TMP_DIR, "w12_rt_test.#{bundle_ext}")

unless system(RUBUN_RS, "--patch-bundle", "--no-erb", dummy_rb, "-o", bundle_path, out: File::NULL, err: File::NULL)
  abort "Failed to compile dummy patch bundle"
end

$pass = 0
$fail = 0

def assert_eq(name, expected, actual)
  if expected == actual && expected.class == actual.class
    $pass += 1
  else
    $fail += 1
    warn "FAIL [#{name}]: expected #{expected.inspect} (#{expected.class}), got #{actual.inspect} (#{actual.class})"
  end
end

def assert_true(name, cond)
  if cond
    $pass += 1
  else
    $fail += 1
    warn "FAIL [#{name}]: expected truthy, got #{cond.inspect}"
  end
end

# ── Capture CRuby baselines BEFORE activating Rubun ──────────────────────────
class CustomJsonLeaf
  def initialize(v) = @v = v
  def as_json(_opts = nil) = { "custom" => @v, "reentrant" => ActiveSupport::JSON.encode({ inner: @v }) }
end

class RaisingJsonLeaf
  def as_json(_opts = nil) = raise(ArgumentError, "boom_in_as_json")
end

json_cases = [
  ["simple_floats", { a: 0.0, b: -0.0, c: 1.5, d: 42.0, e: -12345.0, f: 1.23456789e-5, g: 1e20 }],
  ["nan_inf", { a: Float::NAN, b: Float::INFINITY, c: -Float::INFINITY }],
  ["bignum", { big: 10**40, neg_big: -(10**40) }],
  ["times", {
    utc: Time.utc(2026, 12, 14, 10, 20, 30.123456),
    off0: Time.new(2026, 12, 14, 10, 20, 30.123456, "+00:00"),
    brt: Time.new(2026, 12, 14, 10, 20, 30.123456, "-03:00"),
    twz_utc: Time.utc(2026, 12, 14, 10, 20, 30.123456).in_time_zone("UTC"),
    twz_sp: Time.utc(2026, 12, 14, 10, 20, 30.123456).in_time_zone("America/Sao_Paulo"),
  }],
  ["date", { d: Date.new(2026, 12, 14), d0: Date.new(1970, 1, 1) }],
  ["hwia_and_int_keys", ActiveSupport::HashWithIndifferentAccess.new("a" => 1, "b" => { 10 => "ten", 20 => 2.5 })],
  ["custom_leaf_and_reentrant", { items: [1, CustomJsonLeaf.new("ok"), "tail"] }],
  ["html_escape", { html: "<script>&\u2028\u2029</script>" }],
  ["ascii_8bit_digest", { digest: "abcdef0123456789".b, ok: true }],
]
json_baselines = json_cases.to_h { |name, obj| [name, ActiveSupport::JSON.encode(obj)] }

num_cases = []
[-0.0, -0.0001, -0.04, -0.06, 0.0, 0, 1, 12.345, 1.005, 1234567.89, -1234567, 999_999.999].each do |n|
  [0, 1, 2, 3].each do |p|
    num_cases << ["rnd(#{n},p=#{p})", -> { ActiveSupport::NumberHelper.number_to_rounded(n, precision: p) }]
    num_cases << ["rnd_strip(#{n},p=#{p})", -> { ActiveSupport::NumberHelper.number_to_rounded(n, precision: p, strip_insignificant_zeros: true) }]
    num_cases << ["rnd_delim(#{n},p=#{p})", -> { ActiveSupport::NumberHelper.number_to_rounded(n, precision: p, delimiter: ".", separator: ",") }]
  end
  num_cases << ["delim(#{n})", -> { ActiveSupport::NumberHelper.number_to_delimited(n) }]
end
num_cases << ["rnd_sig", -> { ActiveSupport::NumberHelper.number_to_rounded(12345.6789, precision: 2, significant: true) }]
num_cases << ["rnd_up", -> { ActiveSupport::NumberHelper.number_to_rounded(12.34, precision: 0, round_mode: :up) }]
num_baselines = num_cases.to_h { |name, fn| [name, fn.call] }

squish_cases = [
  "",
  "   ",
  "hello",
  "  hello   world\t\n  foo \r\n ",
  "  revisão   ação   café\t\n ",
  "  café \u00A0 world  ",
  "a\u2028b",
  # All 25 Unicode /[[:space:]]/ codepoints
  "\u0009\u000A\u000B\u000C\u000D\u0020\u0085\u00A0foo\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000bar\u00A0\u3000",
  # Rich UTF-8 punctuation & emojis (0xC2, 0xE2, 0xF0 lead bytes) across SIMD boundaries
  "  «card #1234» — análise → resultado · com   espaços\n\t“aspas” ✅ ⚠️ …  ",
  ("x" * 15) + "  " + ("y" * 16) + " ",
  ("x" * 16) + " \u00A0 " + ("z" * 17) + "\t",
  # NUL byte edge cases (Ruby strip! strips leading/trailing \0, keeps internal \0)
  "\0",
  "\0foo",
  "foo\0",
  "foo\0 ",
  "foo \0",
  " \0foo\0 ",
  "foo \0 bar",
  "foo\0\0\0",
  "\u00A0\0\u00A0foo\u00A0\0\u00A0",
  "foo\u0000\u0009bar",
  "\u0000\u0001foo",
  # >4096 and >8192 byte strings (stack & TLS scratch buffer paths)
  ("Texto «card» — análise → validação · ✅ com   espaços\n\t extras. " * 90),
  ("plain ascii words with occasional   double  spaces\tand\nnewlines " * 200),
  # Non-UTF-8 encodings
  "  foo\xC2bar\x00 ".b,
  "  foo   bar  ".encode("US-ASCII"),
  "  hello   world  ".encode("ISO-8859-1"),
]
squish_baselines = squish_cases.map { |s| [s.squish, s.squish.encoding, s.squish.ascii_only?] }

truncate_cases = [
  ["abcdef", 6],
  ["abcdef", 5],
  ["abcdef", 3],
  ["abcdef", 2],
  ["abcdef", 0],
  ["abcdef", -1],
  ["", 0],
  ["", -1],
  ["abcdef".freeze, 10],
  ["abcdef".freeze, 5],
  ["abcdef".b, 10],
  ["abcdef".b, 5],
  ["abcdef".b, 2],
  ["abcdef".encode("US-ASCII"), 10],
  ["abcdef".encode("US-ASCII"), 5],
  ["abcdef".encode("US-ASCII"), 2],
  ["ação — teste → fim", 10],
  ["ação — teste → fim", 18],
  ["ação — teste → fim", 3],
  ["hello world — café", 10],
  ["✅🔥🚀🎉👍", 4],
  ["✅🔥🚀🎉👍", 5],
  [("long UTF-8 string «#1» — texto → " * 200), 300],
  [("long ascii string " * 300), 4200],
  ["abcdef", 5, { omission: "…" }],
  ["abcdef", 5, { omission: "" }],
  ["abcdef", 5, { omission: nil }],
  ["abcdef", 5, { omission: false }],
  ["abcdef", 2, { omission: "…" }],
  ["Once upon a time in a world far far away", 17, { separator: " " }],
  ["Once upon a time in a world far far away", 17, { separator: /\s/ }],
  ["abcdef\xFF\xFE".dup.force_encoding("UTF-8"), 5],
]
truncate_baselines = truncate_cases.map do |args|
  r = args.size == 3 ? args[0].truncate(args[1], args[2]) : args[0].truncate(args[1])
  [r, r.encoding, r.ascii_only?, r.frozen?]
end

# ── Activate Rubun Wave 12 ───────────────────────────────────────────────────
require dummy_rb
require bundle_path
Rubun.activate_aot!

# 1. SIMD JSON Encoder v2 parity + exception safety + multithread safety
json_cases.each do |name, obj|
  assert_eq("json:#{name}", json_baselines[name], ActiveSupport::JSON.encode(obj))
end

raised_ok = false
begin
  ActiveSupport::JSON.encode({ a: 1, bad: RaisingJsonLeaf.new })
rescue ArgumentError => e
  raised_ok = (e.message == "boom_in_as_json")
end
assert_true("json:exception_in_as_json_leaf", raised_ok)

# Multithreaded stress (3 threads encoding concurrently!)
mt_errors = []
threads = 3.times.map do |ti|
  Thread.new do
    50.times do |i|
      payload = { t: ti, i: i, f: i + 0.25, time: Time.utc(2026, 12, 14, 10, 0, i % 60), leaf: CustomJsonLeaf.new("#{ti}-#{i}") }
      got = ActiveSupport::JSON.encode(payload)
      parsed = JSON.parse(got)
      if parsed["t"] != ti || parsed["i"] != i || parsed["leaf"]["custom"] != "#{ti}-#{i}"
        mt_errors << "mismatch #{ti}/#{i}"
      end
    end
  end
end
threads.each(&:join)
assert_eq("json:multithreaded_3t", [], mt_errors)

# 2. ActiveSupport::NumberHelper parity
num_cases.each do |name, fn|
  assert_eq("num:#{name}", num_baselines[name], fn.call)
end

# Locale change invalidation test (including dynamic hyphenated symbol :"pt-BR")
I18n.available_locales = [:en, :de, :"pt-BR"]
I18n.backend.store_translations(:de, number: { format: { separator: ",", delimiter: "." }, precision: { delimiter: "" } })
I18n.backend.store_translations(:"pt-BR", number: { format: { separator: ",", delimiter: "." }, precision: { delimiter: "" } })
I18n.with_locale(:de) do
  assert_eq("num:locale_de_rnd", "12,35", ActiveSupport::NumberHelper.number_to_rounded(12.346, precision: 2))
  assert_eq("num:locale_de_delim", "1.234.567", ActiveSupport::NumberHelper.number_to_delimited(1234567))
end
I18n.with_locale(:"pt-BR") do
  assert_eq("num:locale_ptbr_rnd", "12,35", ActiveSupport::NumberHelper.number_to_rounded(12.346, precision: 2))
  assert_eq("num:locale_ptbr_delim", "1.234.567", ActiveSupport::NumberHelper.number_to_delimited(1234567))
end
assert_eq("num:locale_back_en", "12.35", ActiveSupport::NumberHelper.number_to_rounded(12.346, precision: 2))

# 3. String#squish, #squish! & #truncate (Full UTF-8 + SIMD + Arbitrary Length)
assert_eq("squish:source_location_nil", nil, String.instance_method(:squish).source_location)
assert_eq("squish!:source_location_nil", nil, String.instance_method(:squish!).source_location)
assert_eq("truncate:source_location_nil", nil, String.instance_method(:truncate).source_location)

squish_cases.each_with_index do |s, idx|
  exp_val, exp_enc, exp_ascii = squish_baselines[idx]
  got = s.squish
  assert_eq("squish:#{idx}", exp_val, got)
  assert_eq("squish_enc:#{idx}", exp_enc, got.encoding)
  assert_eq("squish_ascii:#{idx}", exp_ascii, got.ascii_only?)
  assert_eq("squish_unfrozen:#{idx}", false, got.frozen?)
  mut = s.dup
  ret = mut.squish!
  assert_true("squish!_returns_self:#{idx}", ret.equal?(mut))
  assert_eq("squish!_val:#{idx}", exp_val, mut)
  assert_eq("squish!_enc:#{idx}", exp_enc, mut.encoding)
  assert_eq("squish!_ascii:#{idx}", exp_ascii, mut.ascii_only?)
end

# Invalid UTF-8 / US-ASCII must still raise ArgumentError
[
  "\xFFfoo".dup.force_encoding("UTF-8"),
  "foo\xC3\x28bar".dup.force_encoding("UTF-8"),
  "\xED\xA0\x80foo".dup.force_encoding("UTF-8"),
  "\xE0\x80\xAFfoo".dup.force_encoding("UTF-8"),
  "\xF0\x80\x80\xAFfoo".dup.force_encoding("UTF-8"),
  "foo\xF4\x90\x80\x80".dup.force_encoding("UTF-8"),
  "foo\xE2\x80".dup.force_encoding("UTF-8"),
  "foo\x80bar".dup.force_encoding("US-ASCII"),
].each_with_index do |bad_s, idx|
  err = false
  begin
    bad_s.squish
  rescue ArgumentError
    err = true
  end
  assert_true("squish:invalid_raises:#{idx}", err)
end

utf16_err = false
begin
  "  hello  ".encode("UTF-16LE").squish
rescue Encoding::CompatibilityError
  utf16_err = true
end
assert_true("squish:utf16_compat_error", utf16_err)

frozen_err = false
begin
  "  abc  ".freeze.squish!
rescue FrozenError
  frozen_err = true
end
assert_true("squish!_frozen_raises", frozen_err)

# String subclass falls back cleanly
class W12StrSub < String; end
sub_sq = W12StrSub.new("  a   b  ").squish
assert_eq("squish:subclass_val", W12StrSub.new("a b"), sub_sq)
assert_eq("squish:subclass_cls", W12StrSub, sub_sq.class)
assert_eq("truncate:subclass", "ab...", W12StrSub.new("abcdef").truncate(5))

# String#truncate exhaustive parity (incl. encoding, ascii_only?, frozen?, kwargs)
truncate_cases.each_with_index do |args, idx|
  exp_val, exp_enc, exp_ascii, exp_frozen = truncate_baselines[idx]
  got = args.size == 3 ? args[0].truncate(args[1], **args[2]) : args[0].truncate(args[1])
  assert_eq("truncate:#{idx}", exp_val, got)
  assert_eq("truncate_enc:#{idx}", exp_enc, got.encoding)
  assert_eq("truncate_ascii:#{idx}", exp_ascii, got.ascii_only?)
  assert_eq("truncate_frozen:#{idx}", exp_frozen, got.frozen?)
end

# Multithreaded stress on >10KB UTF-8 squish + truncate
sq_mt_errors = []
sq_threads = 3.times.map do |ti|
  Thread.new do
    big = ("«t#{ti}» — análise → resultado · ✅   com\tespaços\n" * 250).freeze
    expected = big.gsub(/[[:space:]]+/, " ").strip
    30.times do
      got = big.squish
      sq_mt_errors << "squish_mismatch:#{ti}" unless got == expected
      tr = got.truncate(300)
      sq_mt_errors << "trunc_len:#{ti}:#{tr.length}" unless tr.length == 300 && tr.end_with?("...")
    end
  end
end
sq_threads.each(&:join)
assert_eq("squish_truncate:multithreaded_3t", [], sq_mt_errors)

# 4. ActionController::AllowBrowser::BrowserBlocker#blocked?
require "useragent"
chrome_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
old_chrome_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/90.0.0.0 Safari/537.36"
ie_ua = "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko"
[
  ["chrome131", chrome_ua, false],
  ["chrome90", old_chrome_ua, true],
  ["ie11", ie_ua, true],
  ["empty_ua", "", false],
  ["nil_ua", nil, false],
].each do |label, ua, expected|
  env = ua ? { "HTTP_USER_AGENT" => ua } : {}
  req = ActionDispatch::Request.new(env)
  # Hit twice to exercise miss + cache hit
  2.times do |k|
    bb = ActionController::AllowBrowser::BrowserBlocker.new(req, versions: :modern)
    assert_eq("allow_browser:#{label}:#{k}", expected, bb.blocked?)
  end
end
# Hash versions (e.g. { chrome: 123, safari: 17.5, opera: 109, firefox: 125 }) + mutation check
req_c131 = ActionDispatch::Request.new("HTTP_USER_AGENT" => chrome_ua)
2.times do |k|
  bb_h = ActionController::AllowBrowser::BrowserBlocker.new(req_c131, versions: { chrome: 123, safari: 17.5, opera: 109, firefox: 125 })
  assert_eq("allow_browser:hash_ok:#{k}", false, bb_h.blocked?)
  bb_hi = ActionController::AllowBrowser::BrowserBlocker.new(req_c131, versions: { chrome: 140, safari: 17.5 })
  assert_eq("allow_browser:hash_blocked:#{k}", true, bb_hi.blocked?)
end

# 5. Nokogiri::XML::Document#decorate
frag = Nokogiri::HTML5::DocumentFragment.parse("<p>Hello <b>world</b></p>")
assert_eq("nokogiri:decorate_nil", nil, frag.document.decorate(frag.children.first))

mod_dec = Module.new { def rubun_decorated_mark?; true; end }
doc_dec = Nokogiri::HTML4::Document.new
doc_dec.decorators(Nokogiri::XML::Node) << mod_dec
node_dec = Nokogiri::XML::Node.new("div", doc_dec)
doc_dec.decorate(node_dec)
assert_true("nokogiri:decorate_custom_mod", node_dec.respond_to?(:rubun_decorated_mark?) && node_dec.rubun_decorated_mark?)

# 6. Guarded Rack & Rails Middleware fastpaths
inner_ok = ->(env) { [200, { "content-type" => "text/plain" }, ["ok"]] }
inner_cookie = ->(env) { [200, { "content-type" => "text/plain", "set-cookie" => "sid=123; path=/" }, ["ok"]] }

# AssumeSSL
st, _h, _b = ActionDispatch::AssumeSSL.new(->(e) {
  assert_eq("mw:assume_ssl_https", "on", e["HTTPS"])
  assert_eq("mw:assume_ssl_scheme", "https", e["rack.url_scheme"])
  [200, {}, ["ok"]]
}).call({})
assert_eq("mw:assume_ssl_status", 200, st)

# SSL (no set-cookie + with set-cookie + HTTP redirect)
ssl_mw = ActionDispatch::SSL.new(inner_ok, hsts: { subdomains: true })
_st, h, _b = ssl_mw.call({ "HTTPS" => "on", "REQUEST_METHOD" => "GET", "PATH_INFO" => "/" })
assert_true("mw:ssl_hsts_set", h["strict-transport-security"].to_s.include?("includeSubDomains"))

ssl_mw_c = ActionDispatch::SSL.new(inner_cookie, hsts: { subdomains: true })
_st, hc, _b = ssl_mw_c.call({ "HTTPS" => "on", "REQUEST_METHOD" => "GET", "PATH_INFO" => "/" })
assert_true("mw:ssl_secure_cookie", hc["set-cookie"].to_s.include?("secure"))

# CSP no-op + with policy
csp_mw = ActionDispatch::ContentSecurityPolicy::Middleware.new(inner_ok)
st, h, _b = csp_mw.call({ "REQUEST_METHOD" => "GET" })
assert_eq("mw:csp_noop_status", 200, st)
assert_eq("mw:csp_noop_hdr", nil, h["content-security-policy"])

pol = ActionDispatch::ContentSecurityPolicy.new { |p| p.default_src :self }
st, h2, _b = csp_mw.call({ "REQUEST_METHOD" => "GET", "action_dispatch.content_security_policy" => pol })
assert_true("mw:csp_policy_applied", h2["content-security-policy"].to_s.include?("default-src 'self'"))

# Cookies unused
cookies_mw = ActionDispatch::Cookies.new(inner_ok)
st, _h, _b = cookies_mw.call({ "REQUEST_METHOD" => "GET" })
assert_eq("mw:cookies_unused", 200, st)

# Rack::Runtime
rt_mw = Rack::Runtime.new(inner_ok)
_st, hrt, _b = rt_mw.call({ "REQUEST_METHOD" => "GET" })
assert_true("mw:rack_runtime_fmt", /\A\d+\.\d{6}\z/.match?(hrt["x-runtime"].to_s))

# Rack::Head (GET vs HEAD)
head_mw = Rack::Head.new(inner_ok)
_st, _h, b_get = head_mw.call({ "REQUEST_METHOD" => "GET" })
assert_eq("mw:head_get", ["ok"], b_get)
_st, _h, b_head = head_mw.call({ "REQUEST_METHOD" => "HEAD" })
assert_eq("mw:head_head", [], b_head)

# Rack::TempfileReaper (empty vs with Tempfile)
reaper_mw = Rack::TempfileReaper.new(inner_ok)
_st, _h, b_empty = reaper_mw.call({ "REQUEST_METHOD" => "GET" })
assert_eq("mw:reaper_empty_no_proxy", Array, b_empty.class)

tf_path = nil
reaper_tf = Rack::TempfileReaper.new(->(env) {
  tf = Tempfile.new("w12reap")
  tf_path = tf.path
  env["rack.tempfiles"] << tf
  [200, {}, ["ok"]]
})
_st, _h, b_tf = reaper_tf.call({ "REQUEST_METHOD" => "POST" })
assert_true("mw:reaper_tf_exists_before_close", File.exist?(tf_path))
b_tf.close
assert_true("mw:reaper_tf_unlinked_after_close", !File.exist?(tf_path))

# 6b. Fused Direct Rust Middleware Chain Dispatch + 6 bridge middlewares
gem "rack-session", ">= 2.0" rescue nil
require "rails"
require "active_support/notifications"
ActiveSupport::Notifications.notifier # trigger Fanout autoload before Logger install
require "action_dispatch/middleware/static"
require "action_dispatch/middleware/remote_ip"
require "action_dispatch/middleware/show_exceptions"
require "action_dispatch/middleware/debug_exceptions"
require "action_dispatch/middleware/callbacks"
require "action_dispatch/middleware/request_id"
require "action_dispatch/middleware/session/cookie_store"
require "rack/sendfile"
require "rack/etag"
require "rails/rack/silence_request"
require "rails/rack/logger"

# Re-run Rubun rails fastpath installer so newly required classes are registered
Rubun.install_rails_fastpaths if defined?(Rubun) && Rubun.respond_to?(:install_rails_fastpaths)

# SilenceRequest matching path sets logger local_level = ERROR and restores on return & raise
orig_rails_logger = Rails.logger
sil_io = StringIO.new
sil_logger = ActiveSupport::TaggedLogging.new(ActiveSupport::Logger.new(sil_io, level: Logger::INFO))
Rails.logger = ActiveSupport::BroadcastLogger.new(sil_logger)
begin
  seen_level = nil
  sr_mw = Rails::Rack::SilenceRequest.new(->(env) {
    seen_level = sil_logger.local_level
    [200, {}, ["up"]]
  }, path: "/up")
  st, _, _ = sr_mw.call({ "PATH_INFO" => "/up", "REQUEST_METHOD" => "GET" })
  assert_eq("mw:silence_match_status", 200, st)
  assert_eq("mw:silence_match_level", Logger::ERROR, seen_level)
  assert_eq("mw:silence_match_restored", nil, sil_logger.local_level)

  sr_raise = Rails::Rack::SilenceRequest.new(->(_env) { raise "boom" }, path: "/up")
  raised = false
  begin
    sr_raise.call({ "PATH_INFO" => "/up", "REQUEST_METHOD" => "GET" })
  rescue RuntimeError
    raised = true
  end
  assert_true("mw:silence_match_raise", raised)
  assert_eq("mw:silence_match_raise_restored", nil, sil_logger.local_level)

  # Full chained middleware pipeline (exercises direct Rust-to-Rust dispatch across 14+ middlewares!)
  resp_builder = ->(env) {
    r = ActionDispatch::Response.new(200, { "content-type" => "text/plain" }, ["hello-chain"])
    [r.status, r.headers, ActionDispatch::Response::RackBody.new(r)]
  }
  chain = resp_builder
  chain = Rack::TempfileReaper.new(chain)
  chain = Rack::ETag.new(chain)
  chain = Rack::ConditionalGet.new(chain)
  chain = Rack::Head.new(chain)
  chain = ActionDispatch::ContentSecurityPolicy::Middleware.new(chain)
  chain = ActionDispatch::Session::CookieStore.new(chain, key: "_w12_test")
  chain = ActionDispatch::Cookies.new(chain)
  chain = ActionDispatch::Callbacks.new(chain)
  chain = ActionDispatch::DebugExceptions.new(chain)
  chain = ActionDispatch::ShowExceptions.new(chain, ->(_e) { [500, { "content-type" => "text/plain" }, ["err500"]] })
  chain = Rails::Rack::Logger.new(chain, [:request_id])
  chain = Rails::Rack::SilenceRequest.new(chain, path: "/up")
  chain = ActionDispatch::RemoteIp.new(chain)
  chain = ActionDispatch::RequestId.new(chain, header: "x-request-id")
  chain = Rack::MethodOverride.new(chain)
  chain = Rack::Runtime.new(chain)
  chain = ActionDispatch::Static.new(chain, TMP_DIR)
  chain = Rack::Sendfile.new(chain)
  chain = ActionDispatch::SSL.new(chain)
  chain = ActionDispatch::AssumeSSL.new(chain)

  # Warmup 1st call (initializes TaggedLogging tag stack & Fanout cache), then verify warm steady-state
  c_env1 = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/up", "HTTP_HOST" => "example.com", "REMOTE_ADDR" => "127.0.0.1" }
  _s1, _h1, b1 = chain.call(c_env1)
  b1.close if b1.respond_to?(:close)

  c_env = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/up", "HTTP_HOST" => "example.com", "REMOTE_ADDR" => "127.0.0.1" }
  c_st, c_hdr, c_body = chain.call(c_env)
  assert_eq("mw:chain_status", 200, c_st)
  assert_true("mw:chain_request_id", /\A[0-9a-f-]{36}\z/.match?(c_hdr["x-request-id"].to_s))
  assert_true("mw:chain_etag", c_hdr["etag"].to_s.start_with?('W/"'))
  assert_true("mw:chain_hsts", c_hdr["strict-transport-security"].to_s.include?("max-age="))
  assert_true("mw:chain_runtime", /\A\d+\.\d{6}\z/.match?(c_hdr["x-runtime"].to_s))
  assert_eq("mw:chain_remote_ip", "127.0.0.1", c_env["action_dispatch.remote_ip"].to_s)
  assert_eq("mw:chain_body", ["hello-chain"], c_body)

  # ShowExceptions & DebugExceptions rescue path + x-cascade pass
  exc_app = ->(_e) { raise RuntimeError, "kaboom" }
  exc_chain = ActionDispatch::ShowExceptions.new(
    ActionDispatch::DebugExceptions.new(exc_app),
    ->(e) { [500, { "content-type" => "text/plain" }, ["rescued:#{e['action_dispatch.exception'].message}"]] }
  )
  e_st, _, e_body = exc_chain.call({
    "REQUEST_METHOD" => "GET", "PATH_INFO" => "/boom",
    "action_dispatch.show_exceptions" => :all, "action_dispatch.show_detailed_exceptions" => false
  })
  assert_eq("mw:show_exc_rescue_status", 500, e_st)
  assert_eq("mw:show_exc_rescue_body", ["rescued:kaboom"], e_body)

  cascade_app = ->(_e) { [404, { "x-cascade" => "pass" }, []] }
  casc_chain = ActionDispatch::ShowExceptions.new(
    ActionDispatch::DebugExceptions.new(cascade_app),
    ->(e) { [404, { "content-type" => "text/plain" }, ["not_found:#{e['action_dispatch.exception'].class}"]] }
  )
  k_st, _, k_body = casc_chain.call({
    "REQUEST_METHOD" => "GET", "PATH_INFO" => "/missing",
    "action_dispatch.show_exceptions" => :all, "action_dispatch.show_detailed_exceptions" => false
  })
  assert_eq("mw:debug_exc_cascade_status", 404, k_st)
  assert_eq("mw:debug_exc_cascade_body", ["not_found:ActionController::RoutingError"], k_body)

  # ActionDispatch::Callbacks dynamically added callback fires immediately (no stale cache!)
  cb_ran = false
  ActionDispatch::Callbacks.before { cb_ran = true }
  cb_mw = ActionDispatch::Callbacks.new(inner_ok)
  cb_mw.call({ "REQUEST_METHOD" => "GET" })
  assert_true("mw:callbacks_dynamic_before", cb_ran)
  ActionDispatch::Callbacks.reset_callbacks(:call)

  # Singleton method on middleware bypasses direct Rust chain dispatch!
  spied = false
  spy_head = Rack::Head.new(inner_ok)
  spy_head.define_singleton_method(:call) { |e| spied = true; super(e) }
  outer_rt = Rack::Runtime.new(spy_head)
  outer_rt.call({ "REQUEST_METHOD" => "GET" })
  assert_true("mw:singleton_bypass_direct_dispatch", spied)
ensure
  Rails.logger = orig_rails_logger
end

# 7. ActiveSupport::Cache::FileStore native POSIX fastpaths
cache_dir = File.join(TMP_DIR, "fs_cache")
fs = ActiveSupport::Cache::FileStore.new(cache_dir)
assert_eq("fs:miss", nil, fs.read("missing_key"))
assert_eq("fs:write", true, fs.write("k1", "hello-world"))
assert_eq("fs:read", "hello-world", fs.read("k1"))
assert_eq("fs:write_unless_exist", false, fs.write("k1", "other", unless_exist: true))
assert_eq("fs:read_unchanged", "hello-world", fs.read("k1"))
assert_eq("fs:inc1", 1, fs.increment("counter", 1))
assert_eq("fs:inc2", 2, fs.increment("counter", 1))
assert_eq("fs:inc3", 5, fs.increment("counter", 3))
assert_eq("fs:dec1", 3, fs.decrement("counter", 2))

# 8. ActiveRecord::Associations#association fastpath
ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: ":memory:")
ActiveRecord::Schema.define do
  self.verbose = false
  create_table(:w12_authors) { |t| t.string :name }
  create_table(:w12_books) { |t| t.integer :w12_author_id; t.string :title }
end
class W12Author < ActiveRecord::Base; has_many :w12_books; end
class W12Book < ActiveRecord::Base; belongs_to :w12_author; end

a = W12Author.create!(name: "Matz")
b = W12Book.create!(w12_author: a, title: "Ruby")
loaded = W12Book.includes(:w12_author).find(b.id)
assert_eq("ar_assoc:cached_hit", "Matz", loaded.w12_author.name)
assert_eq("ar_assoc:cached_hit_2", "Matz", loaded.w12_author.name)
missing_err = false
begin
  loaded.association(:nonexistent)
rescue ActiveRecord::AssociationNotFoundError
  missing_err = true
end
assert_true("ar_assoc:missing_raises", missing_err)

# 9. GC compaction safety!
GC.verify_compaction_references(expand_heap: true, toward: :empty) if GC.respond_to?(:verify_compaction_references)
assert_eq("post_gc:json", json_baselines["times"], ActiveSupport::JSON.encode(json_cases.assoc("times")[1]))
assert_eq("post_gc:num", "12.35", ActiveSupport::NumberHelper.number_to_rounded(12.346, precision: 2))
assert_eq("post_gc:fs", "hello-world", fs.read("k1"))

# 10. Wave 74: FileStore#lock_file EWOULDBLOCK contention fallback (private alias) + concurrent increment stress
fs.write("w74_cnt", 1, raw: true)
w74_path = fs.send(:normalize_key, "w74_cnt", {})
w74_err = nil
w74_res = nil
File.open(w74_path, "r+") do |lf|
  lf.flock(File::LOCK_EX)
  t_wait = Thread.new do
    begin
      w74_res = fs.increment("w74_cnt", 1)
    rescue => e
      w74_err = e
    end
  end
  sleep 0.03
  lf.flock(File::LOCK_UN)
  t_wait.join
end
assert_eq("fs:lock_file_ewouldblock_no_err", nil, w74_err)
assert_eq("fs:lock_file_ewouldblock_val", 2, w74_res)

w74_mt_keys = (1..4).map { |i| "w74_mt_#{i}" }
w74_mt_keys.each { |k| fs.write(k, 1, raw: true) }
w74_mt_errs = []
w74_mu = Mutex.new
6.times.map do
  Thread.new do
    80.times do |i|
      begin
        v = fs.increment(w74_mt_keys[i % w74_mt_keys.size], 1)
        raise "bad inc #{v.inspect}" unless v.is_a?(Integer) && v >= 1
      rescue => e
        w74_mu.synchronize { w74_mt_errs << "#{e.class}: #{e.message}" }
      end
    end
  end
end.each(&:join)
assert_eq("fs:concurrent_increment_errs", [], w74_mt_errs)

# 11. Wave 74: StringInquirer#method_missing private alias fallback (must not fail with private __rubun_orig_si_mm)
si = ActiveSupport::StringInquirer.new("production")
assert_eq("si:prod?", true, si.production?)
assert_eq("si:dev?", false, si.development?)
si_err_msg = nil
begin
  si.not_a_predicate_w74
rescue NoMethodError => e
  si_err_msg = e.message
end
assert_true("si:fallback_no_private_orig", si_err_msg && !si_err_msg.include?("__rubun_orig_si_mm"))

puts "Wave 12 tests (yjit=#{defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?}): #{$pass} passed, #{$fail} failed"
exit($fail == 0 ? 0 : 1)
