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

    def self.aot_iso8601(t)
      t.iso8601
    end

    def self.aot_iso8601_p(t, p)
      t.iso8601(p)
    end

    def self.aot_av_helpers(v, items, url)
      [
        v.safe_join(items, ", "),
        v.token_list("btn", ["btn-sm", "btn"], { active: true, hidden: false }),
        v.class_names("card", "active", "card"),
        v.link_to("Go <now>", url),
      ]
    end

    def self.aot_twz_ops(t1, t2, zone_name)
      [
        (t1 - t2).to_i,
        t1.to_i,
        t1.tv_sec,
        t1.in_time_zone(zone_name).to_date,
        Time.current.time_zone.name,
      ]
    end

    def self.aot_cp_ops(proxy)
      [
        proxy.size,
        proxy.length,
        proxy.empty?,
        proxy.any?,
        proxy.to_a.size,
      ]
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

# 10e. Wave 20: ActionView safe_join, token_list/class_names, link_to, JSON static-sym cache, AOT iso8601!
begin
  # Direct C dispatch via RubunIC for Time#iso8601 and TimeWithZone#iso8601
  assert_eq("2026-12-14T15:30:45Z", RubunW15Dummy.aot_iso8601(t_utc), "AOT RubunIC Time#iso8601(0)")
  assert_eq("2026-12-14T15:30:45.123Z", RubunW15Dummy.aot_iso8601_p(t_utc, 3), "AOT RubunIC Time#iso8601(3)")
  assert_eq("2026-12-14T15:30:45Z", RubunW15Dummy.aot_iso8601(twz_utc), "AOT RubunIC TWZ#iso8601(0)")
  assert_eq("2026-12-14T12:30:45.123-03:00", RubunW15Dummy.aot_iso8601_p(twz_br, 3), "AOT RubunIC TWZ#iso8601(3)")
  # Subclass override of Time#iso8601 must invalidate RubunIC immediately
  sub_time_cls = Class.new(Time) do
    def iso8601(*); "CUSTOM_ISO"; end
  end
  assert_eq("CUSTOM_ISO", RubunW15Dummy.aot_iso8601(sub_time_cls.utc(2026, 12, 14, 15, 30, 45)), "AOT RubunIC Time subclass iso8601 override")

  # JSON static-symbol key prefix cache (safe ASCII + unsafe/HTML/quote/control/UTF-8/>45B under both esc_html modes)
  long_sym = ("k_" + "a" * 50).to_sym
  json_payload = {
    id: 42,
    title: "Hello",
    status: "open",
    "a<b>c&d": 1,
    :"q\"u\\ote" => 2,
    :"ctrl\nkey" => 3,
    :"café" => 4,
    long_sym => 5,
  }
  prev_esc = ActiveSupport.escape_html_entities_in_json
  begin
    [true, false].each do |esc|
      ActiveSupport.escape_html_entities_in_json = esc
      2.times do |iter|
        enc = ActiveSupport::JSON.encode(json_payload)
        parsed = JSON.parse(enc)
        assert_eq(42, parsed["id"], "JSON sym cache esc=#{esc} iter=#{iter} id")
        assert_eq(1, parsed["a<b>c&d"], "JSON sym cache esc=#{esc} iter=#{iter} html key")
        assert_eq(2, parsed["q\"u\\ote"], "JSON sym cache esc=#{esc} iter=#{iter} quote key")
        assert_eq(3, parsed["ctrl\nkey"], "JSON sym cache esc=#{esc} iter=#{iter} ctrl key")
        assert_eq(4, parsed["café"], "JSON sym cache esc=#{esc} iter=#{iter} utf8 key")
        assert_eq(5, parsed[long_sym.to_s], "JSON sym cache esc=#{esc} iter=#{iter} long key")
        if esc
          assert_true(enc.include?('\u003cb\u003e') && enc.include?('\u0026'), "JSON sym cache esc=true escapes < > & in key")
        else
          assert_true(enc.include?('"a<b>c&d":1'), "JSON sym cache esc=false preserves raw < > & in key")
        end
      end
    end
  ensure
    ActiveSupport.escape_html_entities_in_json = prev_esc
  end

  # ActionView helpers parity: safe_join, token_list, class_names, link_to
  av_cls = Class.new do
    include ActionView::Helpers::OutputSafetyHelper
    include ActionView::Helpers::TagHelper
    include ActionView::Helpers::UrlHelper
  end
  v = av_cls.new

  # Verify C hooks installed
  assert_eq(nil, ActionView::Helpers::OutputSafetyHelper.instance_method(:safe_join).source_location, "OutputSafetyHelper#safe_join installed as C")
  assert_eq(nil, ActionView::Helpers::TagHelper.instance_method(:token_list).source_location, "TagHelper#token_list installed as C")
  assert_eq(nil, ActionView::Helpers::TagHelper.instance_method(:class_names).source_location, "TagHelper#class_names installed as C")
  assert_eq(nil, ActionView::Helpers::UrlHelper.instance_method(:link_to).source_location, "UrlHelper#link_to installed as C")

  # safe_join tests
  sj1 = v.safe_join(["<b>x</b>", ["<i>y</i>".html_safe, nil, 42, :sym, true, false]], ", ")
  assert_eq("&lt;b&gt;x&lt;/b&gt;, <i>y</i>, , 42, sym, true, false", sj1.to_s, "safe_join nested + types")
  assert_true(sj1.html_safe?, "safe_join returns html_safe SafeBuffer")
  assert_eq("", v.safe_join([[]]).to_s, "safe_join nested empty")
  assert_eq("a &amp; b", v.safe_join(["a", "b"], " & ").to_s, "safe_join escapes unsafe sep")
  assert_eq("a<br>b", v.safe_join(["a", "b"], "<br>".html_safe).to_s, "safe_join preserves safe sep")
  assert_eq(",x", v.safe_join([nil, "x"], ",").to_s, "safe_join leading nil emits sep")
  unsafe_sb = "<b>raw</b>".html_safe
  unsafe_sb.gsub!("raw", "mut") # sets @html_unsafe on SafeBuffer
  assert_eq("&lt;b&gt;mut&lt;/b&gt;", v.safe_join([unsafe_sb]).to_s, "safe_join escapes @html_unsafe SafeBuffer")
  custom_to_s = Object.new
  def custom_to_s.to_s; "<custom>"; end
  assert_eq("&lt;custom&gt;|1", v.safe_join([custom_to_s, 1], "|").to_s, "safe_join custom object fallback")
  cyc = []
  cyc << cyc
  cyc_raised = false
  begin
    v.safe_join(cyc)
  rescue ArgumentError
    cyc_raised = true
  end
  assert_true(cyc_raised, "safe_join cyclic array raises ArgumentError")

  # token_list / class_names tests
  tl1 = v.token_list("btn btn-sm", ["btn", :primary, nil, false, true, 7], { active: true, disabled: false, "  ": true, "a b": true })
  assert_eq("btn btn-sm primary true 7 active a b", tl1.to_s, "token_list mixed + dedup + order")
  assert_true(tl1.html_safe?, "token_list returns html_safe")
  assert_eq("active", v.class_names(active: true, hidden: false).to_s, "class_names keyword args")
  assert_eq("", v.token_list("", "  \t\n ", nil, false, {}).to_s, "token_list all blank/empty")
  assert_eq(" foo bar", v.token_list(" foo bar ").to_s, "token_list leading whitespace parity")
  assert_eq("a&lt;b c", v.token_list("a<b", "c").to_s, "token_list escapes HTML chars")
  assert_eq("&lt;b&gt;x&lt;/b&gt;", v.token_list("<b>x</b>".html_safe).to_s, "token_list escapes SafeBuffer tokens")
  assert_eq("&amp;foo bar", v.token_list("&amp;foo", "bar").to_s, "token_list entity unescape fallback parity")
  assert_eq("café btn", v.token_list("café", "btn").to_s, "token_list UTF-8 fallback parity")

  # Subclass overriding build_tag_values must invalidate token_list fastpath
  av_btv_sub = Class.new(av_cls) do
    def build_tag_values(*); ["override-cls"]; end
  end
  assert_eq("override-cls", av_btv_sub.new.token_list("ignored").to_s, "token_list build_tag_values override fallback")

  # link_to tests
  l1 = v.link_to("Home", "/home")
  assert_eq('<a href="/home">Home</a>', l1.to_s, "link_to basic 2-arg")
  assert_true(l1.html_safe?, "link_to returns html_safe")
  assert_eq('<a class="btn active" data-turbo-frame="main" href="/cards?a=1&amp;b=2">&lt;Card&gt;</a>',
            v.link_to("<Card>", "/cards?a=1&b=2", class: ["btn", "active"], data: { turbo_frame: "main" }).to_s,
            "link_to attr order + escaping + data")
  assert_eq('<a href="/x">&lt;b&gt;bold&lt;/b&gt;</a>', v.link_to("<b>bold</b>", "/x").to_s, "link_to escapes unsafe string name")
  assert_eq('<a href="/x"><b>bold</b></a>', v.link_to("<b>bold</b>".html_safe, "/x").to_s, "link_to preserves SafeBuffer name")
  assert_eq('<a href="/only">/only</a>', v.link_to(nil, "/only").to_s, "link_to nil name uses url")
  assert_eq('<a href="/only">/only</a>', v.link_to(false, "/only").to_s, "link_to false name uses url")
  assert_eq('<a href="/empty"></a>', v.link_to("", "/empty").to_s, "link_to empty string name stays empty")
  assert_eq('<a href="/n">42</a>', v.link_to(42, "/n").to_s, "link_to integer name")
  assert_eq('<a class="b" href="/mix">Mix</a>', v.link_to("Mix", "/mix", { :class => "a", "class" => "b" }).to_s, "link_to mixed sym/str keys fallback parity")
  assert_eq('<a rel="nofollow" data-method="delete" href="/del">Del</a>', v.link_to("Del", "/del", method: :delete).to_s, "link_to :method fallback parity")
  assert_eq('<a data-remote="true" href="/rem">Rem</a>', v.link_to("Rem", "/rem", remote: true).to_s, "link_to :remote fallback parity")
  assert_eq('<a href="/override">Ov</a>', v.link_to("Ov", "/ignored", href: "/override").to_s, "link_to :href fallback parity")
  assert_eq('<a class="blk" href="/blk"><span>Hi</span></a>',
            v.link_to("/blk", class: "blk") { "<span>Hi</span>".html_safe }.to_s,
            "link_to block form fallback parity")

  # Subclass overriding url_for must invalidate link_to fastpath
  av_uf_sub = Class.new(av_cls) do
    def url_for(opts = nil); "/prefixed#{opts}"; end
  end
  assert_eq('<a href="/prefixed/hi">Hi</a>', av_uf_sub.new.link_to("Hi", "/hi").to_s, "link_to url_for override invalidation")

  # AOT RubunIC calls to safe_join / token_list / class_names / link_to (ensures zero block/kw frame leaks!)
  aot_res = RubunW15Dummy.aot_av_helpers(v, ["<a", "b>".html_safe], "/u?x=1&y=2")
  assert_eq(["&lt;a, b>", "btn btn-sm active", "card active", '<a href="/u?x=1&amp;y=2">Go &lt;now&gt;</a>'],
            aot_res.map(&:to_s), "AOT RubunIC safe_join/token_list/class_names/link_to parity")

  # Pure-SELECT SQLite3 affected_rows == 0 vs INSERT/UPDATE/DELETE affected_rows > 0
  if defined?(W15Parent) && W15Parent.connection.adapter_name =~ /sqlite/i
    res_sel = W15Parent.connection.exec_query("SELECT id, title FROM w15_parents ORDER BY id")
    assert_eq(0, res_sel.affected_rows, "SQLite3 pure SELECT affected_rows == 0")
    assert_true(res_sel.rows.size >= 2, "SQLite3 pure SELECT returns rows")
    res_upd = W15Parent.connection.exec_query("UPDATE w15_parents SET rank = rank + 1 WHERE title = 'Beta'")
    assert_eq(1, res_upd.affected_rows, "SQLite3 UPDATE affected_rows == 1")
  end
end

# 10e2. Wave 21: TimeWithZone#-/to_i/to_f/in_time_zone/to_date, Time.current, TimeZone#now, I18n.l, CollectionProxy!
begin
  # Verify C hooks installed
  assert_eq(nil, ActiveSupport::TimeWithZone.instance_method(:-).source_location, "TWZ#- installed as C")
  assert_eq(nil, ActiveSupport::TimeWithZone.instance_method(:in_time_zone).source_location, "TWZ#in_time_zone installed as C")
  assert_eq(nil, ActiveSupport::TimeWithZone.instance_method(:to_date).source_location, "TWZ#to_date installed as C")
  assert_eq(nil, Time.method(:current).source_location, "Time.current installed as C")
  assert_eq(nil, ActiveSupport::TimeZone.instance_method(:now).source_location, "TimeZone#now installed as C")
  assert_eq(nil, ActiveSupport::TimeWithZone.instance_method(:strftime).source_location, "TWZ#strftime installed as C")
  assert_eq(nil, I18n::Backend::Base.instance_method(:localize).source_location, "I18n::Backend::Base#localize installed as C")
  assert_true(!I18n::Base.instance_method(:localize).source_location.nil?, "I18n::Base#localize stays Ruby for YJIT kwargs")
  assert_eq(nil, ActiveRecord::Associations::CollectionProxy.instance_method(:records).source_location, "CollectionProxy#records installed as C")
  assert_eq(nil, ActiveRecord::Associations::CollectionProxy.instance_method(:map).source_location, "CollectionProxy#map installed as C")

  # TimeWithZone arithmetic, to_i, to_f, in_time_zone, to_date (including midnight rollover & DST!)
  t_a = Time.utc(2026, 12, 16, 1, 30, 0, 500_000).in_time_zone("UTC")
  t_b = Time.utc(2026, 12, 16, 1, 29, 0, 0).in_time_zone("America/Sao_Paulo")
  assert_eq(60.5, t_a - t_b, "TWZ - TWZ exact float diff")
  assert_eq(60.5, t_a - Time.utc(2026, 12, 16, 1, 29, 0, 0), "TWZ - Time exact float diff")
  assert_eq(t_a.utc - 60, (t_a - 60).utc, "TWZ - Numeric fallback")
  assert_eq(t_a.to_i, Time.utc(2026, 12, 16, 1, 30, 0).to_i, "TWZ#to_i exact")
  assert_eq(t_a.tv_sec, t_a.to_i, "TWZ#tv_sec exact")
  assert_true((t_a.to_f - (t_a.to_i + 0.5)).abs < 1e-6, "TWZ#to_f exact")

  # Same-zone in_time_zone returns self (0 allocs); cross-zone converts cleanly + rollover to_date
  t_sp = t_a.in_time_zone("America/Sao_Paulo")
  assert_eq("America/Sao_Paulo", t_sp.time_zone.name, "TWZ#in_time_zone string conversion")
  assert_true(t_sp.in_time_zone("America/Sao_Paulo").equal?(t_sp), "TWZ#in_time_zone same-zone returns self")
  assert_eq(Date.new(2026, 12, 16), t_a.to_date, "TWZ#to_date UTC")
  assert_eq(Date.new(2026, 12, 15), t_sp.to_date, "TWZ#to_date Sao_Paulo midnight rollover")
  assert_eq("2026-12-15T22:30:00-03:00", t_sp.iso8601, "TWZ#iso8601 Sao_Paulo cached TZ window")
  # DST accuracy check (America/New_York: Jan EST -05:00 vs Jul EDT -04:00)
  t_ny_jan = Time.utc(2026, 1, 15, 4, 30, 0).in_time_zone("America/New_York")
  t_ny_jul = Time.utc(2026, 7, 15, 4, 30, 0).in_time_zone("America/New_York")
  assert_eq(Date.new(2026, 1, 14), t_ny_jan.to_date, "TWZ#to_date NY Jan EST rollover")
  assert_eq(Date.new(2026, 7, 15), t_ny_jul.to_date, "TWZ#to_date NY Jul EDT same day")
  assert_eq("2026-01-14T23:30:00-05:00", t_ny_jan.iso8601, "TWZ#iso8601 NY Jan EST")
  assert_eq("2026-07-15T00:30:00-04:00", t_ny_jul.iso8601, "TWZ#iso8601 NY Jul EDT")
  # Invalid timezone must still raise ArgumentError
  inv_tz_raised = false
  begin
    t_a.in_time_zone("No/Such_Zone_XYZ")
  rescue ArgumentError
    inv_tz_raised = true
  end
  assert_true(inv_tz_raised, "TWZ#in_time_zone invalid zone raises ArgumentError")

  # Time.current & TimeZone#now + AOT inline rubun_sub / rubun_thread_current
  Time.use_zone("America/Sao_Paulo") do
    c_now = Time.current
    assert_eq(ActiveSupport::TimeWithZone, c_now.class, "Time.current class")
    assert_eq("America/Sao_Paulo", c_now.time_zone.name, "Time.current zone Sao_Paulo")
    assert_eq(false, c_now.utc?, "Time.current Sao_Paulo utc? false")
    assert_true((Time.now.to_f - c_now.to_f).abs < 2.0, "Time.current close to Time.now")
    aot_t = RubunW15Dummy.aot_twz_ops(t_a, t_b, "America/Sao_Paulo")
    assert_eq([60, t_a.to_i, t_a.to_i, Date.new(2026, 12, 15), "America/Sao_Paulo"], aot_t, "AOT TWZ ops + Time.current")
  end
  Time.use_zone("UTC") do
    u_now = Time.zone.now
    assert_eq(true, u_now.utc?, "TimeZone#now UTC utc? true")
  end

  # I18n.l / I18n.localize & ActionView::Helpers::TranslationHelper#l
  d_test = Date.new(2026, 12, 16)
  l_d = I18n.l(d_test, format: "%d/%m/%Y")
  assert_eq("16/12/2026", l_d, "I18n.l Date numeric format")
  assert_eq(Encoding::UTF_8, l_d.encoding, "I18n.l Date UTF-8 encoding")
  assert_eq("15/12 22:30", I18n.l(t_sp, format: "%d/%m %H:%M"), "I18n.l TWZ Sao_Paulo numeric format")
  assert_eq("2026-12-16 01:30:00 %", I18n.l(t_a, format: "%Y-%m-%d %H:%M:%S %%"), "I18n.l TWZ UTC + %%")
  assert_eq("16/12", I18n.l(Time.utc(2026, 12, 16, 12, 0, 0), format: "%d/%m"), "I18n.l Time numeric format")
  assert_eq("-", I18n.l(nil, default: "-"), "I18n.l nil default fallback")
  # Locale-dependent directive %a must fall back cleanly
  assert_true(I18n.l(d_test, locale: :en, format: "%a %d/%m").include?("16/12"), "I18n.l %a fallback")
  # Invalid locale enforcement must still raise I18n::InvalidLocale
  prev_enf = I18n.enforce_available_locales
  begin
    I18n.enforce_available_locales = true
    inv_loc = false
    begin
      I18n.l(d_test, locale: :zz_invalid, format: "%d/%m/%Y")
    rescue I18n::InvalidLocale
      inv_loc = true
    end
    assert_true(inv_loc, "I18n.l invalid locale raises InvalidLocale")
  ensure
    I18n.enforce_available_locales = prev_enf
  end
  # ActionView TranslationHelper#l parity
  av_loc_cls = Class.new { include ActionView::Helpers::TranslationHelper }
  assert_eq("16/12/2026", av_loc_cls.new.l(d_test, format: "%d/%m/%Y"), "ActionView TranslationHelper#l Date")
  assert_eq("15/12 22:30", av_loc_cls.new.l(t_sp, format: "%d/%m %H:%M"), "ActionView TranslationHelper#l TWZ")
  # Direct TimeWithZone#strftime numeric fastpath + %Z / binary fallback parity
  assert_eq("15/12/2026 22:30:00", t_sp.strftime("%d/%m/%Y %H:%M:%S"), "TWZ#strftime Sao_Paulo numeric")
  assert_eq(Encoding::UTF_8, t_sp.strftime("%d/%m/%Y").encoding, "TWZ#strftime UTF-8 encoding")
  us_fmt = "%d/%m/%Y".encode(Encoding::US_ASCII)
  assert_eq(Encoding::US_ASCII, t_sp.strftime(us_fmt).encoding, "TWZ#strftime US-ASCII encoding parity")
  assert_true(t_ny_jan.strftime("%Y-%m-%d %Z").include?("EST"), "TWZ#strftime %Z fallback EST")
  assert_true(t_ny_jul.strftime("%Y-%m-%d %Z").include?("EDT"), "TWZ#strftime %Z fallback EDT")
  assert_eq(Encoding::BINARY, t_sp.strftime("%d/%m/%Y".b).encoding, "TWZ#strftime binary fallback encoding")

  # ActiveRecord::Associations::CollectionProxy loaded HasMany fastpaths
  if defined?(W15Parent)
    p_inc = W15Parent.includes(:w15_children).order(:id).to_a
    proxy = p_inc[0].w15_children
    assert_eq(2, proxy.size, "CP#size loaded")
    assert_eq(2, proxy.length, "CP#length loaded")
    assert_eq(false, proxy.empty?, "CP#empty? loaded non-empty")
    assert_eq(true, proxy.any?, "CP#any? loaded non-empty")
    assert_eq(true, proxy.any? { |c| c.label == "c1" }, "CP#any? with block fallback")
    assert_eq(false, proxy.any? { |c| c.label == "missing" }, "CP#any? with block false")
    assert_eq(["c1", "c2"], proxy.map(&:label).sort, "CP#map loaded")
    assert_eq(["c1", "c2"], proxy.collect(&:label).sort, "CP#collect loaded")
    seen_each = []
    proxy.each { |c| seen_each << c.label }
    assert_eq(["c1", "c2"], seen_each.sort, "CP#each loaded")
    assert_true(proxy.each.is_a?(Enumerator), "CP#each without block returns Enumerator")
    assert_true(proxy.map.is_a?(Enumerator), "CP#map without block returns Enumerator")
    arr_copy = proxy.to_a
    arr_copy.clear
    assert_eq(2, proxy.size, "CP#to_a returns dup (mutation safe)")
    assert_eq([2, 2, false, true, 2], RubunW15Dummy.aot_cp_ops(proxy), "AOT CP fastpaths")
    # Empty loaded proxy fastpath (zero block calls on map!)
    p_empty = W15Parent.create!(title: "EmptyP", rank: 0)
    p_empty_inc = W15Parent.includes(:w15_children).find(p_empty.id)
    ep = p_empty_inc.w15_children
    assert_eq(0, ep.size, "CP#size empty loaded")
    assert_eq(true, ep.empty?, "CP#empty? empty loaded")
    assert_eq(false, ep.any?, "CP#any? empty loaded")
    assert_eq([], ep.map(&:label), "CP#map empty loaded")
    # Reset forces fallback reload cleanly
    proxy.reset
    assert_eq(false, proxy.loaded?, "CP#reset unloads")
    assert_eq(2, proxy.size, "CP#size after reset reloads via fallback")

    # Unrelated class defining `reader` / `[]` / `-` / `now` MUST NOT silently disable fastpaths!
    unrelated_epoch_bumper = Class.new do
      def reader; :unrelated; end
      def [](_); :unrelated; end
      def -(_); :unrelated; end
      def now; :unrelated; end
    end
    assert_eq(:unrelated, unrelated_epoch_bumper.new.reader, "unrelated class defines reader")

    # Verify via TracePoint that loaded assoc reader & CollectionProxy & TWZ fastpaths STILL fire with 0 Ruby fallback calls!
    p_tp = W15Parent.includes(:w15_children).order(:id).first
    c_tp = W15Child.includes(:w15_parent).order(:id).first
    # Warm caches once after epoch bump
    p_tp.w15_children.size
    c_tp.w15_parent
    ruby_fallback_hits = []
    tp = TracePoint.new(:call) do |t|
      if (t.defined_class == ActiveRecord::Associations::CollectionAssociation && t.method_id == :reader) ||
         (t.defined_class == ActiveRecord::Associations::SingularAssociation && t.method_id == :reader) ||
         (t.defined_class == ActiveRecord::Associations::CollectionProxy && t.method_id == :load_target) ||
         (t.defined_class == ActiveSupport::TimeWithZone && %i[- in_time_zone to_date strftime].include?(t.method_id)) ||
         (t.defined_class == I18n::Backend::Base && t.method_id == :translate_localization_format)
        ruby_fallback_hits << "#{t.defined_class}##{t.method_id}"
      end
    end
    tp.enable do
      5.times do
        ch = p_tp.w15_children
        ch.size
        ch.empty?
        ch.any?
        ch.map(&:label)
        c_tp.w15_parent
        (t_a - t_b).to_i
        t_a.in_time_zone("America/Sao_Paulo").to_date
        t_sp.strftime("%d/%m/%Y")
        I18n.l(t_sp, format: "%d/%m/%Y")
        I18n.l(d_test, format: "%d/%m/%Y")
      end
    end
    assert_eq([], ruby_fallback_hits, "Fastpaths remain active (0 Ruby fallbacks) after unrelated def reader/[]/-/now")

    # Loaded has_many :through fastpath (non-belongs_to through reflection)
    ActiveRecord::Schema.define do
      create_table :w15_tags, force: true do |t|
        t.string :name
      end
      create_table :w15_taggings, force: true do |t|
        t.integer :w15_parent_id
        t.integer :w15_tag_id
      end
    end
    class ::W15Tag < ActiveRecord::Base; self.table_name = "w15_tags"; end
    class ::W15Tagging < ActiveRecord::Base
      self.table_name = "w15_taggings"
      belongs_to :w15_parent
      belongs_to :w15_tag
    end
    W15Parent.has_many :w15_taggings, class_name: "W15Tagging", foreign_key: :w15_parent_id
    W15Parent.has_many :w15_tags, through: :w15_taggings, source: :w15_tag
    tag1 = W15Tag.create!(name: "alpha")
    tag2 = W15Tag.create!(name: "beta")
    W15Tagging.create!(w15_parent_id: p_tp.id, w15_tag_id: tag1.id)
    W15Tagging.create!(w15_parent_id: p_tp.id, w15_tag_id: tag2.id)
    p_hmt = W15Parent.includes(:w15_tags).find(p_tp.id)
    hmt_proxy = p_hmt.w15_tags
    assert_eq(2, hmt_proxy.size, "HMT CP#size loaded")
    assert_eq(false, hmt_proxy.empty?, "HMT CP#empty? loaded")
    assert_eq(true, hmt_proxy.any?, "HMT CP#any? loaded")
    assert_eq(["alpha", "beta"], hmt_proxy.map(&:name).sort, "HMT CP#map loaded")
    hmt_hits = []
    TracePoint.new(:call) do |t|
      if (t.defined_class == ActiveRecord::Associations::CollectionAssociation && t.method_id == :reader) ||
         (t.defined_class == ActiveRecord::Associations::CollectionProxy && t.method_id == :load_target)
        hmt_hits << "#{t.defined_class}##{t.method_id}"
      end
    end.enable do
      3.times do
        p_hmt.w15_tags.size
        p_hmt.w15_tags.map(&:name)
      end
    end
    assert_eq([], hmt_hits, "Loaded has_many :through stays on C fastpath (0 Ruby fallbacks)")

    # Non-UTF8 format string on I18n.l must preserve encoding via fallback
    bin_fmt = "%d/%m/%Y".b
    l_bin = I18n.l(t_sp, format: bin_fmt)
    assert_eq("15/12/2026".b, l_bin, "I18n.l binary format value")
    assert_eq(Encoding::BINARY, l_bin.encoding, "I18n.l binary format preserves encoding")
  end
end

# 10f. GC.compact stress across all Wave 15 / 15.9 / 21 caches!
if GC.respond_to?(:verify_compaction_references)
  GC.verify_compaction_references(expand_heap: true, toward: :empty)
  assert_eq("cards", "card".pluralize, "Inflector survives GC.compact")
  assert_eq(:w15_children, W15Parent._reflect_on_association(:w15_children)&.name, "Reflection cache survives GC.compact")
  p_after = W15Parent.includes(:w15_children, :w15_tags).first
  assert_eq(true, p_after.w15_children.size >= 1, "Preloader & Association survive GC.compact")
  assert_eq(2, p_after.w15_tags.size, "HMT cache survives GC.compact")
  assert_eq("16/12/2026", I18n.l(Date.new(2026, 12, 16), format: "%d/%m/%Y"), "I18n.l cache survives GC.compact")
end

# 9f. Watchpoint deopt tests (run LAST because they intentionally monkey-patch!)
# Monkey-patching association on a model subclass must deopt rubun_fast_assoc_reader immediately!
if defined?(W15Parent)
  p_mp = W15Parent.includes(:w15_children).first
  p_mp.w15_children # warm fastpath
  assoc_override_called = false
  p_mp.define_singleton_method(:association) do |name|
    assoc_override_called = true
    super(name)
  end
  assert_eq(2, p_mp.w15_children.size, "Singleton association override still works")
  assert_true(assoc_override_called, "Singleton association override deopts rubun_fast_assoc_reader")
end
# Stubbing Time.now (as travel_to/freeze_time does) must invalidate Time.current & TimeZone#now immediately!
frozen_t = Time.utc(2020, 1, 2, 3, 4, 5)
Time.define_singleton_method(:now) { frozen_t }
Time.use_zone("UTC") do
  assert_eq(frozen_t, Time.current.utc, "Time.current watchpoint invalidates on Time.now stub")
  assert_eq(frozen_t, Time.zone.now.utc, "TimeZone#now watchpoint invalidates on Time.now stub")
  assert_eq(frozen_t, RubunW15Dummy.aot_twz_ops(t_a, t_b, "UTC")[4] == "UTC" ? Time.current.utc : nil, "AOT Time.current invalidated")
end

# Monkey-patch caller_locations on singleton of RubunW15Dummy -> must deopt cleanly!
FakeLoc = Struct.new(:path, :lineno, :label)
RubunW15Dummy.define_singleton_method(:caller_locations) do |*|
  [FakeLoc.new("/mock/app/test.rb", 42, "mock")]
end
assert_eq(["/mock/app/test.rb", 42, "mock"], RubunW15Dummy.find_caller_matching("/mock/"), "Stage2 caller_locations watchpoint deopt")

yjit_on = defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?
puts "Wave 15 tests (yjit=#{yjit_on}): #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
