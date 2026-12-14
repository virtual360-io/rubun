# frozen_string_literal: true
# Wave 15 Guarded Runtime Fastpaths Test Suite
# Verifies 100% parity for:
#   1. I18n::Base#config, #locale, #translate/#t + invalidation on store_translations/reload!
#   2. NumberHelper SafeBuffer separator/delimiter + String NumberToDelimitedConverter
#   3. ActiveRecord::Result#hash_rows & JoinDependency::JoinPart#extract_record (Hash & IndexedRow)
#   4. ActiveSupport::TimeWithZone#xmlschema/#iso8601/#utc & Time#xmlschema/#iso8601
#   5. ActionDispatch::RemoteIp::GetIp#calculate_ip & #to_s (XFF IPv4, proxies, IPv6, spoofing)
#   6. Rails::Rack::Logger#call INFO-level fastpath (tags, Started line, query string fallback)

require "tempfile"
require "tmpdir"
require "rbconfig"
require "fileutils"
require "stringio"
require "time"
require "active_support"
require "active_support/all"
require "active_record"
require "action_dispatch"
require "action_view"
require "rails/rack/logger"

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

# Load rubun runtime via a tiny patch-bundle
tmpdir = File.realpath(Dir.mktmpdir("rubun_w15_"))
at_exit { FileUtils.rm_rf(tmpdir) }
dummy_rb = File.join(tmpdir, "dummy.rb")
File.write(dummy_rb, <<~'RUBY')
  class RubunW15Dummy
    def ping
      :pong
    end

    def self.first_line_of(text)
      line = text.to_s.each_line.map(&:strip).find(&:present?) || "(empty)"
      line.sub(/\A#+\s*/, "")
    end

    def self.first_raw_line(text)
      text.each_line.find { it.strip.present? }
    end

    def self.first_raw_line_named(text)
      text.each_line.find { |l| l.strip.present? }
    end

    def self.sub_reading_backref(text)
      out = text.sub(/\A#+\s*/, "")
      [out, $&]
    end

    def self.normalize_tag(tag)
      return "" unless tag.is_a?(String)
      tag.strip.downcase
    end

    def self.shout_tag(tag)
      tag.strip.upcase
    end

    def self.tag_list(tags)
      tags.to_s.split(",").map { |t| normalize_tag(t) }.reject(&:blank?).uniq
    end

    def self.select_present_ary(ary)
      ary.select(&:present?)
    end

    def self.map_strip_ary(ary)
      ary.map(&:strip)
    end

    def self.find_caller_matching(needle)
      loc = caller_locations.find { it.path.include?(needle) && it.path != __FILE__ }
      loc && [loc.path, loc.lineno, loc.label]
    end

    def self.find_caller_named(needle)
      loc = caller_locations.find { |l| l.path.include?(needle) && l.path != __FILE__ }
      loc && [loc.path, loc.lineno, loc.label]
    end

    def self.find_caller_offset(start, needle)
      loc = caller_locations(start).find { |l| l.path.include?(needle) }
      loc && [loc.path, loc.lineno, loc.label]
    end

    def self.call_find_caller_from_aot(needle)
      find_caller_matching(needle)
    end
  end
RUBY
bundle_ext = RbConfig::CONFIG["DLEXT"]
bundle_path = File.join(tmpdir, "rubun_w15_test.#{bundle_ext}")
ok = system(COMPILER, "compile", "--patch-bundle", "--split-parts", "1", "-o", bundle_path, dummy_rb)
raise "failed to compile dummy bundle" unless ok

require dummy_rb
require bundle_path
Rubun.activate_aot!

# Trigger autoloads so fastpaths install
ActiveSupport::NumberHelper::NumberToRoundedConverter
ActiveSupport::NumberHelper::NumberToDelimitedConverter
ActiveRecord::Associations::JoinDependency::JoinBase
ActiveRecord::Associations::JoinDependency::JoinPart
ActiveRecord::Associations::JoinDependency::Aliases::Column
ActionDispatch::RemoteIp::GetIp
Rubun.activate_aot!

# ── 1. I18n::Base#config, #locale, #translate/#t ─────────────────────────────
I18n.available_locales = [:en, :"pt-BR"]
I18n.default_locale = :"pt-BR"
I18n.backend.store_translations(:en, {
  hello: "Hello",
  nested: { greet: "Hi %{name}" },
  number: { format: { separator: ".", delimiter: "," } }
})
I18n.backend.store_translations(:"pt-BR", {
  hello: "Olá",
  number: { format: { separator: ",", delimiter: "." } }
})

assert_eq(:"pt-BR", I18n.locale, "i18n default locale")
assert_true(I18n.config.is_a?(I18n::Config), "i18n config class")
assert_eq("Olá", I18n.t(:hello), "i18n t hit pt-BR")
assert_eq("Olá", I18n.t(:hello), "i18n t cached hit pt-BR")
assert_eq("Hello", I18n.t(:hello, locale: :en), "i18n t explicit locale en")
assert_eq("Hello", I18n.t(:hello, locale: :en), "i18n t cached en")
assert_eq({ separator: ",", delimiter: "." }, I18n.t(:"number.format", locale: nil, default: {}), "i18n flat hash")
assert_eq({ separator: ",", delimiter: "." }, I18n.t(:"number.format", locale: nil, default: {}), "i18n flat hash cached")
assert_eq({}, I18n.t(:"number.precision.format", locale: nil, default: {}), "i18n empty hash default")
assert_eq({}, I18n.t(:"number.precision.format", locale: nil, default: {}), "i18n empty hash default cached")
# Mutating returned hash/string must not corrupt cache!
h1 = I18n.t(:"number.format", default: {})
h1[:mutated] = true
assert_eq({ separator: ",", delimiter: "." }, I18n.t(:"number.format", default: {}), "i18n hash mutation safety")
s1 = I18n.t(:hello)
s1 << "!!!"
assert_eq("Olá", I18n.t(:hello), "i18n string mutation safety")
# Interpolation must fall back and work properly
assert_eq("Hi Victor", I18n.t(:"nested.greet", locale: :en, name: "Victor"), "i18n interpolation fallback")
# Invalidation on store_translations
I18n.backend.store_translations(:"pt-BR", { hello: "Oi!" })
assert_eq("Oi!", I18n.t(:hello), "i18n invalidated after store_translations")
# Fiber isolation with I18n.with_locale
I18n.with_locale(:en) do
  assert_eq(:en, I18n.locale, "i18n with_locale inside")
  assert_eq("Hello", I18n.t(:hello), "i18n t inside with_locale")
end
assert_eq(:"pt-BR", I18n.locale, "i18n locale restored after with_locale")
# raise: true must still raise MissingTranslationData
raised = false
begin
  I18n.t(:definitely_missing_key_xyz, raise: true)
rescue I18n::MissingTranslationData
  raised = true
end
assert_true(raised, "i18n raise: true raises MissingTranslationData")

# ── 2. NumberHelper SafeBuffer + String Delimited ────────────────────────────
sep_sb = ActiveSupport::SafeBuffer.new(",")
del_sb = ActiveSupport::SafeBuffer.new(".")
assert_eq("70,14", ActiveSupport::NumberHelper::NumberToRoundedConverter.convert(70.14, precision: 2, separator: sep_sb, delimiter: del_sb), "rounded SafeBuffer opts")
assert_eq("1.234,5", ActiveSupport::NumberHelper::NumberToRoundedConverter.convert(1234.50, precision: 2, separator: sep_sb, delimiter: del_sb, strip_insignificant_zeros: true), "rounded strip zeros")
assert_eq("28", ActiveSupport::NumberHelper::NumberToRoundedConverter.convert(28.0, precision: 0, separator: sep_sb, delimiter: del_sb, strip_insignificant_zeros: true), "rounded prec 0")
assert_eq("1.234.567", ActiveSupport::NumberHelper::NumberToDelimitedConverter.convert(1234567, delimiter: del_sb), "delim fixnum SafeBuffer")
assert_eq("12.345,67", ActiveSupport::NumberHelper::NumberToDelimitedConverter.convert("12345.67", delimiter: del_sb, separator: sep_sb), "delim numeric string SafeBuffer")
assert_eq("-70,14", ActiveSupport::NumberHelper::NumberToDelimitedConverter.convert("-70.14", delimiter: del_sb, separator: sep_sb), "delim negative string")

# ── 3. ActiveRecord::Result#hash_rows & JoinPart#extract_record ──────────────
res = ActiveRecord::Result.new(["id", "name", "count"], [[1, "alpha", 10], [2, "beta", 20]])
assert_eq([{ "id" => 1, "name" => "alpha", "count" => 10 }, { "id" => 2, "name" => "beta", "count" => 20 }], res.to_a, "Result#hash_rows basic")
# Duplicate column names: last wins (matching Rails Result#column_indexes)
res_dup = ActiveRecord::Result.new(["id", "name", "id"], [[1, "x", 99]])
assert_eq([{ "id" => 99, "name" => "x" }], res_dup.to_a, "Result#hash_rows duplicate col last wins")

# JoinPart#extract_record with both Hash and IndexedRow
col_struct = ActiveRecord::Associations::JoinDependency::Aliases::Column
cols_alias = [col_struct.new("id", "t0_r0"), col_struct.new("title", "t0_r1"), col_struct.new("missing", "t0_r9")]
jp = ActiveRecord::Associations::JoinDependency::JoinPart.allocate
row_hash = { "t0_r0" => 42, "t0_r1" => "Card A", "t1_r0" => 7 }
assert_eq({ "id" => 42, "title" => "Card A", "missing" => nil }, jp.extract_record(row_hash, cols_alias), "JoinPart#extract_record Hash")

res_join = ActiveRecord::Result.new(["t0_r0", "t0_r1", "t1_r0"], [[42, "Card A", 7], [43, "Card B", 8]])
irows = res_join.indexed_rows
assert_eq({ "id" => 42, "title" => "Card A", "missing" => nil }, jp.extract_record(irows[0], cols_alias), "JoinPart#extract_record IndexedRow 1 (plan build)")
assert_eq({ "id" => 43, "title" => "Card B", "missing" => nil }, jp.extract_record(irows[1], cols_alias), "JoinPart#extract_record IndexedRow 2 (plan cache hit)")

# ── 4. TimeWithZone#iso8601/#xmlschema/#utc & Time#iso8601 ───────────────────
t_utc = Time.utc(2026, 12, 14, 15, 30, 45, 123456)
assert_eq("2026-12-14T15:30:45Z", t_utc.iso8601, "Time UTC iso8601(0)")
assert_eq("2026-12-14T15:30:45.123Z", t_utc.iso8601(3), "Time UTC iso8601(3)")
assert_eq("2026-12-14T15:30:45.123456Z", t_utc.xmlschema(6), "Time UTC xmlschema(6)")
t_off = Time.new(2026, 12, 14, 12, 30, 45.5, "-03:00")
assert_eq("2026-12-14T12:30:45-03:00", t_off.iso8601, "Time -03:00 iso8601(0)")
assert_eq("2026-12-14T12:30:45.500-03:00", t_off.iso8601(3), "Time -03:00 iso8601(3)")
t_zero_non_utc = Time.new(2026, 12, 14, 15, 30, 45, "+00:00")
assert_eq("2026-12-14T15:30:45+00:00", t_zero_non_utc.iso8601, "Time +00:00 non-UTC uses +00:00")

tz_utc = ActiveSupport::TimeZone["UTC"]
tz_br = ActiveSupport::TimeZone["Brasilia"]
twz_utc = t_utc.in_time_zone(tz_utc)
twz_br = t_utc.in_time_zone(tz_br)
assert_eq("2026-12-14T15:30:45Z", twz_utc.iso8601, "TWZ UTC iso8601(0)")
assert_eq("2026-12-14T15:30:45.123Z", twz_utc.iso8601(3), "TWZ UTC iso8601(3)")
assert_eq(t_utc, twz_utc.utc, "TWZ UTC #utc")
assert_eq("2026-12-14T12:30:45-03:00", twz_br.iso8601, "TWZ Brasilia iso8601(0)")
assert_eq("2026-12-14T12:30:45.123-03:00", twz_br.iso8601(3), "TWZ Brasilia iso8601(3)")
assert_eq(t_utc, twz_br.utc, "TWZ Brasilia #utc")
# Also test lazy @period == nil TWZ (as created by Wave 14 fast_deserialize_tz_converter!)
twz_lazy = ActiveSupport::TimeWithZone.allocate
twz_lazy.instance_variable_set(:@time_zone, tz_br)
twz_lazy.instance_variable_set(:@time, nil)
twz_lazy.instance_variable_set(:@utc, t_utc)
twz_lazy.instance_variable_set(:@period, nil)
twz_lazy.instance_variable_set(:@is_utc, false)
assert_eq("2026-12-14T12:30:45-03:00", twz_lazy.iso8601, "TWZ lazy @period nil iso8601")
assert_eq("\"2026-12-14T12:30:45.123-03:00\"", ActiveSupport::JSON.encode(twz_lazy), "TWZ lazy @period nil JSON.encode")

# ── 5. ActionDispatch::RemoteIp::GetIp Native IPv4 ───────────────────────────
proxies = ActionDispatch::RemoteIp::TRUSTED_PROXIES
mk_gip = ->(env) { ActionDispatch::RemoteIp::GetIp.new(ActionDispatch::Request.new(env), true, proxies) }
assert_eq("198.51.100.5", mk_gip.call({ "REMOTE_ADDR" => "127.0.0.1", "HTTP_X_FORWARDED_FOR" => "198.51.100.5" }).to_s, "RemoteIp XFF single public IPv4")
assert_eq("203.0.113.9", mk_gip.call({ "REMOTE_ADDR" => "127.0.0.1", "HTTP_X_FORWARDED_FOR" => "198.51.100.1, 203.0.113.9, 10.0.0.5" }).to_s, "RemoteIp XFF chain skips trusted proxy")
assert_eq("10.1.2.3", mk_gip.call({ "REMOTE_ADDR" => "127.0.0.1", "HTTP_X_FORWARDED_FOR" => "10.1.2.3, 192.168.1.1" }).to_s, "RemoteIp all trusted returns leftmost XFF")
assert_eq("127.0.0.1", mk_gip.call({ "REMOTE_ADDR" => "127.0.0.1" }).to_s, "RemoteIp no XFF")
assert_eq("2001:db8::1", mk_gip.call({ "REMOTE_ADDR" => "::1", "HTTP_X_FORWARDED_FOR" => "2001:db8::1" }).to_s, "RemoteIp IPv6 fallback parity")
# Spoofing check still raises when HTTP_CLIENT_IP conflicts with XFF!
spoof_raised = false
begin
  mk_gip.call({ "REMOTE_ADDR" => "127.0.0.1", "HTTP_CLIENT_IP" => "198.51.100.1", "HTTP_X_FORWARDED_FOR" => "203.0.113.9" }).to_s
rescue ActionDispatch::RemoteIp::IpSpoofAttackError
  spoof_raised = true
end
assert_true(spoof_raised, "RemoteIp still raises IpSpoofAttackError")

# ── 6. Rails::Rack::Logger INFO-level fastpath ───────────────────────────────
module ::Rails
  class << self
    attr_accessor :logger unless method_defined?(:logger)
  end
end unless defined?(::Rails) && ::Rails.respond_to?(:logger=)

log_io = StringIO.new
base_logger = ActiveSupport::Logger.new(log_io, level: :info)
tagged_logger = ActiveSupport::TaggedLogging.new(base_logger)
Rails.logger = tagged_logger
# Warm request.action_dispatch cache in Notifications Fanout
ActiveSupport::Notifications.instrument("request.action_dispatch", {}) {}

inner_app = ->(env) do
  Rails.logger.info("inside_app_log")
  [200, { "content-type" => "text/plain" }, ["ok"]]
end
mw = Rails::Rack::Logger.new(inner_app, [:request_id])
# Call 1 initializes tag stack, Call 2 hits INFO fastpath!
2.times do |i|
  env = {
    "REQUEST_METHOD" => "GET",
    "PATH_INFO" => "/api/v1/boards",
    "SCRIPT_NAME" => "",
    "QUERY_STRING" => "",
    "REMOTE_ADDR" => "127.0.0.1",
    "action_dispatch.request_id" => "req-#{i}",
    "action_dispatch.remote_ip" => "198.51.100.#{i + 1}",
  }
  st, _, body = mw.call(env)
  body.close if body.respond_to?(:close)
  assert_eq(200, st, "Rack::Logger INFO status ##{i}")
end
logged = log_io.string
assert_true(logged.include?('[req-1] Started GET "/api/v1/boards" for 198.51.100.2 at '), "Rack::Logger INFO exact Started line with request_id tag")
assert_true(logged.include?("[req-1] inside_app_log"), "Rack::Logger INFO inner log carries request_id tag")

# Verify tags were popped cleanly after request
log_io.truncate(0); log_io.rewind
Rails.logger.info("after_req")
assert_true(!log_io.string.include?("[req-1]"), "Rack::Logger INFO popped tag cleanly")

# ── 7. Wide ActiveRecord::Result#hash_rows (>64 columns) ─────────────────────
wide_cols = (0...120).map { |i| "c#{i}" }
wide_cols[100] = "c10" # duplicate column: last value wins!
wide_row = (0...120).to_a
wide_res = ActiveRecord::Result.new(wide_cols, [wide_row])
wide_h = wide_res.to_a
assert_eq(1, wide_h.length, "AR::Result wide 120-col row count")
assert_eq(119, wide_h[0].size, "AR::Result wide 120-col deduplicated key count")
assert_eq(100, wide_h[0]["c10"], "AR::Result wide 120-col duplicate last-wins")
assert_eq(119, wide_h[0]["c119"], "AR::Result wide 120-col tail column")

# ── 8. ActiveRecord::Relation::Merger#merge sparse-values fastpath ───────────
ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: ":memory:")
ActiveRecord::Schema.define do
  suppress_messages do
    create_table :w15_items, force: true do |t|
      t.string :name
      t.string :status
      t.integer :prio
    end
  end
end
class W15Item < ActiveRecord::Base
  self.table_name = "w15_items"
  scope :active, -> { where(status: "active") }
  scope :ordered, -> { order(prio: :desc) }
  scope :top2, -> { limit(2).offset(1) }
end
W15Item.create!(name: "a", status: "active", prio: 1)
W15Item.create!(name: "b", status: "active", prio: 3)
W15Item.create!(name: "c", status: "active", prio: 2)
W15Item.create!(name: "d", status: "archived", prio: 9)

assert_eq(["b", "c", "a"], W15Item.all.merge(W15Item.active).merge(W15Item.ordered).pluck(:name), "Merger where + order")
assert_eq(["c", "a"], W15Item.active.merge(W15Item.ordered).merge(W15Item.top2).pluck(:name), "Merger limit + offset")
assert_eq(["a", "b", "c"], W15Item.active.merge(W15Item.all).order(:id).pluck(:name), "Merger empty other relation")
assert_eq([], W15Item.active.merge(W15Item.none).to_a, "Merger null_relation? (none!)")
assert_eq(["a"], W15Item.active.order(prio: :desc).merge(W15Item.reorder(prio: :asc)).limit(1).pluck(:name), "Merger reorder overrides order")
assert_eq([true], [W15Item.all.merge(W15Item.readonly).readonly_value], "Merger NORMAL_VALUES boolean true")
assert_eq([false], [W15Item.readonly.merge(W15Item.readonly(false)).readonly_value], "Merger NORMAL_VALUES explicit false preserved!")
assert_eq(["active", "archived"], W15Item.all.merge(W15Item.select(:status).distinct).order(:status).pluck(:status), "Merger select + distinct")
assert_eq({ status: "active" }, W15Item.all.merge(W15Item.create_with(status: "active")).create_with_value, "Merger create_with")
assert_eq(nil, RubyVM::InstructionSequence.of(ActiveRecord::Relation::Merger.instance_method(:merge)), "Merger#merge installed as CFUNC")

# 8b. Arel SQLite QueryAttribute, In, NotIn, BoundSqlLiteral, and _load_from_sql(&block)
assert_eq(["b", "c"], W15Item.where(name: ["b", "c"]).order(:name).pluck(:name), "Arel In array")
assert_eq([], W15Item.where(name: []).pluck(:name), "Arel In empty array -> 1=0")
assert_eq(["a", "d"], W15Item.where.not(name: ["b", "c"]).order(:name).pluck(:name), "Arel NotIn array")
assert_eq(["a", "b", "c", "d"], W15Item.where.not(name: []).order(:name).pluck(:name), "Arel NotIn empty array -> 1=1")
assert_eq(["b"], W15Item.where("status = ? AND prio >= ?", "active", 3).pluck(:name), "Arel BoundSqlLiteral positional binds")
assert_eq(["a", "b"], W15Item.where("name IN (?)", ["a", "b"]).order(:name).pluck(:name), "Arel BoundSqlLiteral array bind")
assert_eq(["a", "b", "c"], W15Item.where(status: "active").order(:name).to_a.map(&:name), "Arel QueryAttribute equality + _load_from_sql")
assert_eq([], W15Item.where(status: nil).to_a, "Arel QueryAttribute nil -> IS NULL")
yielded_names = []
res_blk = W15Item.find_by_sql("SELECT * FROM w15_items WHERE status = 'active' ORDER BY name") { |r| yielded_names << r.name }
assert_eq(["a", "b", "c"], yielded_names, "_load_from_sql with &block yields each hydrated record")
assert_eq(["a", "b", "c"], res_blk.map(&:name), "_load_from_sql with &block returns records")

# 8c. TZInfo::Timezone#period_for_utc & #period_for_local 64-slot interval cache (incl. DST boundaries!)
tz_sp = TZInfo::Timezone.get("America/Sao_Paulo")
tz_ny = TZInfo::Timezone.get("America/New_York")
tz_utc = TZInfo::Timezone.get("Etc/UTC")
assert_eq(nil, RubyVM::InstructionSequence.of(TZInfo::Timezone.instance_method(:period_for_utc)), "TZInfo#period_for_utc installed as CFUNC")
assert_eq(nil, RubyVM::InstructionSequence.of(TZInfo::Timezone.instance_method(:period_for_local)), "TZInfo#period_for_local installed as CFUNC")
# Hit twice to exercise miss -> cache store -> cache hit
2.times do |i|
  assert_eq(-10800, tz_sp.period_for_utc(Time.utc(2026, 6, 15, 12, i, 0)).utc_total_offset, "TZInfo SP period_for_utc ##{i}")
  assert_eq(-10800, tz_sp.period_for_local(Time.new(2026, 6, 15, 9, i, 0)).utc_total_offset, "TZInfo SP period_for_local ##{i}")
  assert_eq(0, tz_utc.period_for_utc(Time.utc(2026, 6, 15, 12, i, 0)).utc_total_offset, "TZInfo UTC period_for_utc ##{i}")
  # NY winter (EST -18000) vs summer (EDT -14400)
  assert_eq(-18000, tz_ny.period_for_utc(Time.utc(2026, 1, 15, 12, i, 0)).utc_total_offset, "TZInfo NY winter UTC ##{i}")
  assert_eq(-14400, tz_ny.period_for_utc(Time.utc(2026, 7, 15, 12, i, 0)).utc_total_offset, "TZInfo NY summer UTC ##{i}")
  assert_eq(-18000, tz_ny.period_for_local(Time.new(2026, 1, 15, 12, i, 0)).utc_total_offset, "TZInfo NY winter local ##{i}")
  assert_eq(-14400, tz_ny.period_for_local(Time.new(2026, 7, 15, 12, i, 0)).utc_total_offset, "TZInfo NY summer local ##{i}")
end
# NY spring-forward invalid local time (2026-03-08 02:30 -> must STILL raise PeriodNotFound!)
dst_err = false
begin
  tz_ny.period_for_local(Time.utc(2026, 3, 8, 2, 30, 0))
rescue TZInfo::PeriodNotFound
  dst_err = true
end
assert_true(dst_err, "TZInfo DST spring-forward invalid local time still raises PeriodNotFound")
# NY fall-back ambiguous local time (2026-11-01 01:30 -> respects dst flag!)
assert_eq(-14400, tz_ny.period_for_local(Time.utc(2026, 11, 1, 1, 30, 0), true).utc_total_offset, "TZInfo DST fall-back dst=true -> EDT")
assert_eq(-18000, tz_ny.period_for_local(Time.utc(2026, 11, 1, 1, 30, 0), false).utc_total_offset, "TZInfo DST fall-back dst=false -> EST")

# 8d. GC.compact survival test across ALL Wave 14/15 caches (Arel binds, Merger, TZInfo, JoinPart, I18n)
GC.compact if GC.respond_to?(:compact)
assert_eq(["b", "c"], W15Item.where(name: ["b", "c"]).merge(W15Item.active).order(:name).pluck(:name), "Post-GC.compact Arel + Merger")
assert_eq(-10800, tz_sp.period_for_utc(Time.utc(2026, 6, 15, 12, 5, 0)).utc_total_offset, "Post-GC.compact TZInfo cache")
assert_eq(-18000, tz_ny.period_for_local(Time.new(2026, 1, 15, 12, 5, 0)).utc_total_offset, "Post-GC.compact TZInfo local cache")

# ── 9. Stage 2 Compiler Native Kernels (active even under +YJIT!) ────────────
# Verify NativeKernelMethod (pe.kind=6) installs CFUNC even when YJIT is enabled
# (RubyVM::InstructionSequence.of(m) is nil for CFUNCs, while Rubun still preserves source_location!)
assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:first_line_of)), "Stage2 first_line_of installed as CFUNC under YJIT")
assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:normalize_tag)), "Stage2 normalize_tag installed as CFUNC under YJIT")
assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:tag_list)), "Stage2 tag_list installed as CFUNC under YJIT")
assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:find_caller_matching)), "Stage2 find_caller_matching installed as CFUNC under YJIT")

# 9a. each_line.map(&:strip).find(&:present?) + sub(/\A#+\s*/, "")
assert_eq("Hello World", RubunW15Dummy.first_line_of("\n  \t \n  ###   Hello World  \nSecond"), "Stage2 first_line_of ASCII + ### prefix")
assert_eq("Título com ação", RubunW15Dummy.first_line_of("\n  \n  ## Título com ação \nOutro"), "Stage2 first_line_of UTF-8 accents")
assert_eq("real", RubunW15Dummy.first_line_of("\u00A0\n  real\n"), "Stage2 first_line_of NBSP fallback parity")
assert_eq("(empty)", RubunW15Dummy.first_line_of("   \n\t\n"), "Stage2 first_line_of all blank -> fallback")
assert_eq("(empty)", RubunW15Dummy.first_line_of(nil), "Stage2 first_line_of nil")
assert_eq("no hash", RubunW15Dummy.first_line_of("  no hash  "), "Stage2 first_line_of no hash prefix")
assert_eq(["Title", "###  "], RubunW15Dummy.sub_reading_backref("###  Title"), "Stage2 sub preserves $& when method reads backref")

# 9b. each_line.find { it.strip.present? } / { |l| l.strip.present? } (preserves raw line + \n)
assert_eq("  # Título\n", RubunW15Dummy.first_raw_line("\n  \n  # Título\nNext"), "Stage2 each_line.find it")
assert_eq("  # Título\n", RubunW15Dummy.first_raw_line_named("\n  \n  # Título\nNext"), "Stage2 each_line.find |l|")
assert_eq(nil, RubunW15Dummy.first_raw_line("  \n\t\n"), "Stage2 each_line.find all blank -> nil")

# Custom $/ parity check
old_rs = $/
begin
  $/ = "|"
  assert_eq("|", RubunW15Dummy.first_line_of("  |  second  |third"), "Stage2 first_line_of respects custom $/")
ensure
  $/ = old_rs
end

# 9c. strip.downcase / strip.upcase + split(",") + reject(&:blank?) + uniq
assert_eq("hello-world", RubunW15Dummy.normalize_tag("  HeLLo-WoRLD \t\n"), "Stage2 strip.downcase ASCII")
assert_eq("éclair", RubunW15Dummy.normalize_tag("  ÉCLAIR  "), "Stage2 strip.downcase UTF-8 fallback parity")
assert_eq("HELLO", RubunW15Dummy.shout_tag("  hello  "), "Stage2 strip.upcase ASCII")
assert_eq([], RubunW15Dummy.tag_list(nil), "Stage2 tag_list nil")
assert_eq([], RubunW15Dummy.tag_list(""), "Stage2 tag_list empty")
assert_eq([], RubunW15Dummy.tag_list(",,, , "), "Stage2 tag_list only commas/spaces")
assert_eq(["alpha", "beta", "gama"], RubunW15Dummy.tag_list(" Alpha , , BETA, alpha ,  gama ,"), "Stage2 tag_list full pipeline")
assert_eq(["a", "b"], RubunW15Dummy.select_present_ary(["", "  ", nil, "a", false, "b"]), "Stage2 select(&:present?)")
assert_eq(["a", "b"], RubunW15Dummy.map_strip_ary([" a ", "\tb\n"]), "Stage2 map(&:strip)")

# 9d. Chunked caller_locations.find exact frame parity (Ruby caller + AOT caller + deep stack!)
def ref_find_caller(needle)
  loc = caller_locations.find { |l| l.path.include?(needle) && l.path != __FILE__ }
  loc && [loc.path, loc.lineno, loc.label]
end

def depth_wrapper(depth, mode, needle)
  return depth_wrapper(depth - 1, mode, needle) if depth > 0
  case mode
  when :ref then ref_find_caller(needle)
  when :aot_it then RubunW15Dummy.find_caller_matching(needle)
  when :aot_named then RubunW15Dummy.find_caller_named(needle)
  when :aot_via_aot then RubunW15Dummy.call_find_caller_from_aot(needle)
  end
end

# Direct call from this test file: needle matches THIS file (different from dummy.rb!)
this_base = File.basename(__FILE__)
# Helper in a separate eval file so ref_find_caller's __FILE__ differs cleanly
eval(<<~RUBY, TOPLEVEL_BINDING, "/tmp/rubun_cl_ref_helper.rb", 1)
  def cl_ref_helper(needle)
    loc = caller_locations.find { |l| l.path.include?(needle) && l.path != __FILE__ }
    loc && [loc.path, loc.lineno, loc.label]
  end
RUBY

def invoke_cl_pair(needle)
  line_ref = __LINE__; r = cl_ref_helper(needle)
  line_it  = __LINE__; a = RubunW15Dummy.find_caller_matching(needle)
  line_nm  = __LINE__; b = RubunW15Dummy.find_caller_named(needle)
  line_aa  = __LINE__; c = RubunW15Dummy.call_find_caller_from_aot(needle)
  [r, a, b, c, line_ref, line_it, line_nm, line_aa]
end

r, a, b, c, lr, la, lb, lc = invoke_cl_pair(this_base)
assert_eq([__FILE__, lr, "Object#invoke_cl_pair"], r, "caller_locations ref baseline")
assert_eq([__FILE__, la, "Object#invoke_cl_pair"], a, "Stage2 caller_locations.find { it } exact frame parity")
assert_eq([__FILE__, lb, "Object#invoke_cl_pair"], b, "Stage2 caller_locations.find { |l| } exact frame parity")
assert_eq([__FILE__, lc, "Object#invoke_cl_pair"], c, "Stage2 caller_locations.find called from AOT exact frame parity")

# Deep stack (>20 frames, forces multi-chunk scan!)
def deep_stack_find(n, needle)
  return RubunW15Dummy.find_caller_matching(needle) if n == 0
  deep_stack_find(n - 1, needle)
end
deep_res = deep_stack_find(25, this_base)
assert_eq(__FILE__, deep_res[0], "Stage2 caller_locations.find deep multi-chunk path")
assert_eq("Object#deep_stack_find", deep_res[2], "Stage2 caller_locations.find deep multi-chunk label")

# Explicit start offset
def offset_outer(needle)
  offset_inner(needle)
end
def offset_inner(needle)
  RubunW15Dummy.find_caller_offset(2, needle)
end
off_res = offset_outer(this_base)
assert_eq("Object#offset_outer", off_res[2], "Stage2 caller_locations(2).find skips immediate caller")

# Not found -> returns nil cleanly
assert_eq(nil, RubunW15Dummy.find_caller_matching("__definitely_nonexistent_path_xyz__"), "Stage2 caller_locations.find miss -> nil")

# 9e. Wave 15.9 accelerators: Arel BoundSqlLiteral named binds, Loofah/PermitScrubber,
#     LazyAttributeSet#key?/#keys + BeforeTypeCast, Reflection/Association/Preloader,
#     Inflector cache, and GC.compact stress!

# 10a. Arel BoundSqlLiteral (named binds + :: lookalike + Time + Array + Attribute root)
begin
  conn = ActiveRecord::Base.connection
  visitor = Arel::Visitors::SQLite.new(conn)

  # Verify Rust fastpath actually handled BOTH Attribute root AND BoundSqlLiteral named binds (0 Ruby fallbacks!)
  fb_count = 0
  Arel::Visitors::SQLite.class_eval do
    alias_method :__w15_test_saved_accept, :__rubun_orig_arel_sqlite_accept
    define_method(:__rubun_orig_arel_sqlite_accept) do |*a|
      fb_count += 1
      __w15_test_saved_accept(*a)
    end
  end

  begin
    # Attribute root with SQLString collector
    t_tbl = Arel::Table.new("w15_items")
    c_attr = Arel::Collectors::SQLString.new
    assert_eq('"w15_items"."name"', visitor.accept(t_tbl[:name], c_attr).value, "Arel Attribute root SQLString")

    # Named binds with :: lookalike + Array + Time + scalar
    now_t = Time.utc(2026, 6, 15, 12, 0, 0)
    bsl = Arel::Nodes::BoundSqlLiteral.new(
      "id IN (:ids) AND note != 'a::b' AND created_at > :since AND active = :flag",
      nil,
      { ids: [10, 20, 30], since: now_t, flag: true }
    )
    sm = t_tbl.project(Arel.star).where(bsl)
    comp = Arel::Collectors::Composite.new(Arel::Collectors::SQLString.new, Arel::Collectors::Bind.new)
    sql_out, binds_out = visitor.accept(sm.ast, comp).value
    assert_eq(
      'SELECT * FROM "w15_items" WHERE id IN (?, ?, ?) AND note != \'a::b\' AND created_at > ? AND active = ?',
      sql_out,
      "Arel BoundSqlLiteral named binds SQL"
    )
    assert_eq([10, 20, 30, now_t, true], binds_out, "Arel BoundSqlLiteral named binds values")

    # Empty array bind -> NULL
    bsl_empty = Arel::Nodes::BoundSqlLiteral.new("id IN (:ids)", nil, { ids: [] })
    comp_e = Arel::Collectors::Composite.new(Arel::Collectors::SQLString.new, Arel::Collectors::Bind.new)
    sql_e, binds_e = visitor.accept(t_tbl.project(Arel.star).where(bsl_empty).ast, comp_e).value
    assert_eq('SELECT * FROM "w15_items" WHERE id IN (NULL)', sql_e, "Arel BoundSqlLiteral empty array -> NULL")
    assert_eq([], binds_e, "Arel BoundSqlLiteral empty array binds")
    assert_eq(0, fb_count, "Arel BoundSqlLiteral + Attribute root hit Rust fastpath with ZERO fallbacks!")
  ensure
    Arel::Visitors::SQLite.class_eval do
      alias_method :__rubun_orig_arel_sqlite_accept, :__w15_test_saved_accept
      remove_method :__w15_test_saved_accept
    end
  end
end

# 10b. Loofah + Rails::HTML::PermitScrubber + Nokogiri fastpaths
begin
  require "nokogiri"
  require "loofah"
  require "rails-html-sanitizer"

  assert_eq(nil, Nokogiri.jruby?, "Nokogiri.jruby? nil on CRuby")

  # CDATA / Element / Text / Comment escaping check
  xml_doc = Nokogiri::XML("<root><p>hi</p><!-- c --><![CDATA[<script>]]></root>")
  el_node = xml_doc.at_css("p")
  txt_node = el_node.child
  cmt_node = xml_doc.root.children.find(&:comment?)
  cd_node = xml_doc.root.children.find(&:cdata?)
  assert_eq(false, Loofah::HTML5::Scrub.cdata_needs_escaping?(el_node), "cdata_needs_escaping? false for Element")
  assert_eq(false, Loofah::HTML5::Scrub.cdata_needs_escaping?(txt_node), "cdata_needs_escaping? false for Text")
  assert_eq(false, Loofah::HTML5::Scrub.cdata_needs_escaping?(cmt_node), "cdata_needs_escaping? false for Comment")
  assert_eq(true, Loofah::HTML5::Scrub.cdata_needs_escaping?(cd_node), "cdata_needs_escaping? true for CDATA")

  # PermitScrubber full bottom-up parity (safe tags, unsafe tags unwrapped, comments removed, CSS scrubbed, href space escaped)
  html_in = '<div class="box"><p>Hello <b>world</b><!-- secret --><script>alert(1)</script><evil>kept-text</evil><a href="https://example.com/a b" style="color: red; background: url(javascript:x)">link</a></p></div>'
  scrubber = Rails::HTML::PermitScrubber.new
  scrubber.tags = %w[div p b a]
  scrubber.attributes = %w[class href style]

  frag_fast = Nokogiri::HTML4::DocumentFragment.parse(html_in)
  frag_fast.children.each { |n| scrubber.traverse(n) }

  frag_orig = Nokogiri::HTML4::DocumentFragment.parse(html_in)
  frag_orig.children.each { |n| scrubber.__rubun_orig_loofah_traverse(n) }
  assert_eq(frag_orig.to_html, frag_fast.to_html, "PermitScrubber bottom-up traversal exact HTML parity")

  # Custom PermitScrubber subclass overriding allowed_node? & skip_node?
  custom_cls = Class.new(Rails::HTML::PermitScrubber) do
    def allowed_node?(node)
      node.name == "p"
    end
  end
  cs = custom_cls.new
  cs.tags = %w[p b]
  f1 = Nokogiri::HTML4::DocumentFragment.parse("<p><b>hi</b></p>")
  f1.children.each { |n| cs.traverse(n) }
  assert_eq("<p>hi</p>", f1.to_html, "Custom PermitScrubber subclass allowed_node? honored")
end

# 10c. LazyAttributeSet#key?/#keys + BeforeTypeCast + Association#foreign_key_for? + Reflection/Association/Preloader
begin
  ActiveRecord::Base.connection.create_table :w15_parents, force: true do |t|
    t.string :title
    t.integer :rank
  end
  ActiveRecord::Base.connection.create_table :w15_children, force: true do |t|
    t.integer :w15_parent_id
    t.string :label
  end

  class W15Child < ActiveRecord::Base
    self.table_name = "w15_children"
    belongs_to :w15_parent, class_name: "W15Parent"
  end
  class W15Parent < ActiveRecord::Base
    self.table_name = "w15_parents"
    has_many :w15_children, class_name: "W15Child", foreign_key: :w15_parent_id
    alias_attribute :heading, :title
  end

  p1 = W15Parent.create!(title: "Alpha", rank: 7)
  p2 = W15Parent.create!(title: "Beta", rank: 9)
  W15Child.create!(w15_parent: p1, label: "c1")
  W15Child.create!(w15_parent: p1, label: "c2")
  W15Child.create!(w15_parent: p2, label: "c3")

  # Fresh DB load -> unmaterialized LazyAttributeSet
  loaded = W15Parent.find(p1.id)
  las = loaded.instance_variable_get(:@attributes)
  assert_eq(true, las.key?("title"), "LazyAttributeSet#key? present col")
  assert_eq(true, las.key?("rank"), "LazyAttributeSet#key? present int col")
  assert_eq(false, las.key?("nonexistent"), "LazyAttributeSet#key? missing col")
  assert_eq(["id", "title", "rank"], las.keys, "LazyAttributeSet#keys exact list")
  assert_eq({}, las.instance_variable_get(:@attributes), "LazyAttributeSet#key?/#keys zero FromDatabase materialization!")

  # BeforeTypeCast zero-materialization + alias fallback
  assert_eq("Alpha", loaded.read_attribute_before_type_cast(:title), "read_attribute_before_type_cast unmaterialized")
  assert_eq("Alpha", loaded.read_attribute_before_type_cast(:heading), "read_attribute_before_type_cast aliased attribute")
  assert_eq(7, loaded.rank_before_type_cast, "attribute_before_type_cast unmaterialized")
  assert_eq({}, las.instance_variable_get(:@attributes), "BeforeTypeCast zero FromDatabase materialization!")

  # After mutation -> materialized FromUser must return new value
  loaded.title = "Gamma"
  assert_eq("Gamma", loaded.read_attribute_before_type_cast(:title), "BeforeTypeCast reflects mutated FromUser")

  # Preloader + Reflection + Association + foreign_key_for?
  parents = W15Parent.includes(:w15_children).order(:id).to_a
  assert_eq(["c1", "c2"], parents[0].w15_children.map(&:label).sort, "Preloader has_many p1")
  assert_eq(["c3"], parents[1].w15_children.map(&:label), "Preloader has_many p2")
  children = W15Child.includes(:w15_parent).order(:id).to_a
  assert_eq(["Alpha", "Alpha", "Beta"], children.map { |c| c.w15_parent.title }, "Preloader belongs_to")
  assert_eq(true, children[0].association(:w15_parent).loaded?, "Association loaded? after preload")
  assert_eq(false, W15Child.find(children[0].id).association(:w15_parent).loaded?, "Fresh association loaded? false")

  # Dynamic reflection invalidation
  assert_eq(nil, W15Parent._reflect_on_association(:extra_kids), "_reflect_on_association miss")
  W15Parent.has_many :extra_kids, class_name: "W15Child", foreign_key: :w15_parent_id
  assert_eq(:extra_kids, W15Parent._reflect_on_association(:extra_kids)&.name, "_reflect_on_association invalidated on new has_many")

  # Wave 15.10 checks: read_attribute alias, Core#hash, WhereClause.empty, connection_specification_name, fast assoc reader stale invalidation
  assert_eq("Alpha", W15Parent.find(p1.id).read_attribute(:heading), "read_attribute resolves alias_attribute via hash cache")
  assert_eq(p1.id, W15Parent.find(p1.id).read_attribute(:id_value), "read_attribute resolves Rails 8.1 id_value alias")
  assert_eq(W15Parent.hash ^ p1.id.hash, W15Parent.find(p1.id).hash, "ActiveRecord::Core#hash exact parity")
  unsaved_p = W15Parent.new(title: "tmp")
  assert_eq(unsaved_p.__rubun_orig_ar_core_hash, unsaved_p.hash, "ActiveRecord::Core#hash unsaved record parity")
  assert_eq(true, ActiveRecord::Relation::WhereClause.empty.empty?, "WhereClause.empty fast singleton")
  assert_eq("ActiveRecord::Base", W15Parent.connection_specification_name, "connection_specification_name fast walk")
  # Fast assoc reader stale FK invalidation: mutating foreign key must reload target!
  c_loaded = W15Child.includes(:w15_parent).find_by!(label: "c1")
  assert_eq("Alpha", c_loaded.w15_parent.title, "fast assoc reader loaded hit")
  c_loaded.w15_parent_id = p2.id
  assert_eq("Beta", c_loaded.w15_parent.title, "fast assoc reader reloads when FK changes")
  # Verify hooks actually installed (catches Wave 12/14/15 install collisions!)
  assert_eq(nil, ActiveRecord::Associations::Builder::Association.method(:define_readers).source_location, "Builder::Association.define_readers installed as C")
  assert_eq(nil, W15Child.instance_method(:w15_parent).source_location, "GeneratedAssociationMethods belongs_to reader installed as C")
  assert_eq(nil, W15Parent.instance_method(:w15_children).source_location, "GeneratedAssociationMethods has_many reader installed as C")
  assert_eq(nil, ActiveRecord::Core.instance_method(:hash).source_location, "ActiveRecord::Core#hash installed as C")
  assert_eq(nil, ActiveModel::Type::Value.instance_method(:hash).source_location, "ActiveModel::Type::Value#hash installed as C")
  assert_eq(nil, ActiveRecord::AttributeMethods::Read.instance_method(:read_attribute).source_location, "ActiveRecord::AttributeMethods::Read#read_attribute installed as C")
end

# 10d. ActiveSupport::Inflector#apply_inflections cache + encoding + invalidation
begin
  assert_eq("cards", "card".pluralize, "Inflector pluralize miss")
  assert_eq("cards", "card".pluralize, "Inflector pluralize cache hit")
  assert_eq("card", "cards".singularize, "Inflector singularize cache hit")
  # Verify returned string is mutable (not shared!)
  s1 = "card".pluralize
  s1 << "!"
  assert_eq("cards", "card".pluralize, "Inflector returns fresh mutable string")
  # Verify encoding preservation
  us = "card".encode(Encoding::US_ASCII)
  assert_eq(Encoding::US_ASCII, us.pluralize.encoding, "Inflector preserves US-ASCII encoding")
  # Verify custom rule invalidates cache
  ActiveSupport::Inflector.inflections(:en) { |inf| inf.irregular "w15gizmo", "w15gizmoi" }
  assert_eq("w15gizmoi", "w15gizmo".pluralize, "Inflector invalidates on custom irregular rule")
end

# 10e. GC.compact stress across all Wave 15 / 15.9 caches!
if GC.respond_to?(:verify_compaction_references)
  GC.verify_compaction_references(expand_heap: true, toward: :empty)
  assert_eq("cards", "card".pluralize, "Inflector survives GC.compact")
  assert_eq(:w15_children, W15Parent._reflect_on_association(:w15_children)&.name, "Reflection cache survives GC.compact")
  p_after = W15Parent.includes(:w15_children).first
  assert_eq(true, p_after.w15_children.size >= 1, "Preloader & Association survive GC.compact")
end

# 9f. Watchpoint deopt tests (run LAST because they intentionally monkey-patch!)
# Monkey-patch caller_locations on singleton of RubunW15Dummy -> must deopt cleanly!
FakeLoc = Struct.new(:path, :lineno, :label)
RubunW15Dummy.define_singleton_method(:caller_locations) do |*|
  [FakeLoc.new("/mock/app/test.rb", 42, "mock")]
end
assert_eq(["/mock/app/test.rb", 42, "mock"], RubunW15Dummy.find_caller_matching("/mock/"), "Stage2 caller_locations watchpoint deopt")

yjit_on = defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?
puts "Wave 15 tests (yjit=#{yjit_on}): #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
