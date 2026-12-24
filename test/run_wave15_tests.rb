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
require "active_record/log_subscriber"
require "action_dispatch"
require "action_controller"
require "action_view"
require "useragent"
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

    # Wave 23 AOT test helpers
    def self.w23_sym_to_proc_all(ary)
      {
        map: ary.map(&:val),
        filter_map: ary.filter_map(&:opt),
        select: ary.select(&:ok?).map(&:val),
        reject: ary.reject(&:ok?).map(&:val),
        any: ary.any?(&:ok?),
        all: ary.all?(&:ok?),
        none: ary.none?(&:ok?),
        find: ary.find(&:ok?)&.val,
        detect: ary.detect(&:ok?)&.val,
        count: ary.count(&:ok?),
        flat_map: ary.flat_map(&:items),
        collect_concat: ary.collect_concat(&:items),
        group_by: ary.group_by(&:grp).transform_values { |xs| xs.map(&:val) },
      }
    end

    def self.w23_sym_private(ary)
      ary.map(&:secret_val)
    end

    def self.w23_sym_protected(ary)
      ary.map(&:prot_val)
    end

    def self.w23_sym_ar_ids(records)
      records.map(&:id)
    end

    def self.w23_sym_ar_titles(records)
      records.map(&:title)
    end

    def self.w23_sym_ar_flat_children(parents)
      parents.flat_map(&:w15_children).map(&:label)
    end

    def self.w23_block_flat_map(ary)
      ary.flat_map { |x| x > 0 ? [x, x * 10] : [] }
    end

    def self.w23_block_flat_map_misc(ary)
      ary.flat_map { |x| x }
    end

    def self.w23_block_group_by(ary)
      ary.group_by { |x| x.even? ? :even : :odd }
    end

    def self.w23_block_group_by_next_break(ary)
      ary.group_by do |x|
        break :stopped if x == 99
        next :zero if x == 0
        x > 0 ? :pos : :neg
      end
    end

    def self.w47_plain_rails_blocks(pairs, nums, h)
      s_tuple = pairs.sort_by { |k, v| [-k, v] }
      s_fix = pairs.sort_by { |k, _| -k }
      s_str = pairs.sort_by { |_, v| v }
      idx = pairs.index_by { |_, v| v }
      sm = nums.sum { |x| x * 2 }
      rd = nums.reduce(10) { |acc, x| acc + x }
      tv = h.transform_values { |v| v + 1 }
      t = (+"x").tap { |s| s << "y" }.then { |s| s.upcase }
      [s_tuple, s_fix, s_str, idx, sm, rd, tv, t]
    end

    def self.w47_custom_tap(obj)
      obj.tap { |x| x }
    end

    def self.w48_kw_helper(base, step = 1, mult:, label: "v")
      "#{label}=#{(base + step) * mult}"
    end

    def self.w48_with_wrapper(tag)
      yield(tag)
    end

    def self.w48_plain_rails_kw_and_span(arr, tag)
      out = []
      w48_with_wrapper(tag) do |pfx|
        arr.each do |n|
          out << w48_kw_helper(n, mult: 2, label: pfx)
        end
      end
      out
    end

    def self.w23_in_tz_to_date(t, z)
      t.in_time_zone(z).to_date
    end

    def self.w23_in_tz0_to_date(t)
      t.in_time_zone.to_date
    end

    def self.w23_daily_group(items, z)
      items.group_by { it.ended_at.in_time_zone(z).to_date }
    end

    def self.w23_i18n_l_dmy(obj)
      I18n.l(obj, format: "%d/%m/%Y")
    end

    def self.w23_i18n_l_utf8(obj)
      ::I18n.localize(obj, format: "%d/%m às %H:%M:%S (%y%%)")
    end

    def self.w23_sub(a, b)
      a - b
    end

    # Wave 24 Data.define / Struct.new fast slot reader helpers
    W24DataEntry = Data.define(:w24_tag, :w24_sec, :w24_count)
    W24StructEntry = Struct.new(:w24_tag, :w24_sec, :w24_count)

    def self.w24_read_fields(obj)
      out = nil
      1.times { out = [obj.w24_tag, obj.w24_sec, obj.w24_count] }
      out
    end

    def self.w24_map_sec(ary)
      res = nil
      1.times { res = ary.map(&:w24_sec) }
      res
    end

    def self.w24_read_val_ic(ary)
      out = []
      i = 0
      while i < ary.length
        out << ary[i].val
        i += 1
      end
      out
    end

    def self.w24_map_val_ic(ary)
      res = nil
      1.times { res = ary.map(&:val) }
      res
    end

    def self.w24_sum_counts(ary)
      total = 0
      i = 0
      while i < ary.length
        total += ary[i].w24_count
        i += 1
      end
      total
    end

    def self.w25_time_current
      Time.current
    end

    def self.w25_twz_cmp_all(a, b)
      [a < b, a <= b, a > b, a >= b]
    end

    def self.w25_twz_dur_arith(t, d)
      [t - d, t + d]
    end

    def self.w25_float_to_i(x)
      x.to_i
    end
  end

  class RubunW23Item
    attr_reader :val, :opt, :grp, :items

    def initialize(val, opt, ok, grp, items)
      @val = val
      @opt = opt
      @ok = ok
      @grp = grp
      @items = items
    end

    def ok?
      @ok
    end

    private def secret_val
      999
    end

    protected def prot_val
      888
    end
  end

  class RubunW23ViewBase
    include ActionView::Helpers::TranslationHelper

    def render_dmy(obj)
      l(obj, format: "%d/%m/%Y")
    end

    def render_dm(obj)
      localize(obj, format: "%d/%m")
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
  # Wave 24: Upgraded Section 12a installs 1-call C loaded readers on GeneratedAssociationMethods!
  assert_eq(nil, W15Child.instance_method(:w15_parent).source_location, "GeneratedAssociationMethods belongs_to installed as C")
  assert_eq(nil, W15Parent.instance_method(:w15_children).source_location, "GeneratedAssociationMethods has_many installed as C")
  assert_eq(nil, ActiveRecord::Core.instance_method(:hash).source_location, "ActiveRecord::Core#hash installed as C")
  assert_eq(nil, ActiveModel::Type::Value.instance_method(:hash).source_location, "ActiveModel::Type::Value#hash installed as C")
  assert_eq(nil, ActiveRecord::AttributeMethods::Read.instance_method(:read_attribute).source_location, "ActiveRecord::AttributeMethods::Read#read_attribute installed as C")

  # Wave 24: HasManyThrough fast reader (preloaded has_many :through + belongs_to :through stale FK invalidation!)
  ActiveRecord::Base.connection.create_table :w24_tags, force: true do |t|
    t.string :name
  end
  ActiveRecord::Base.connection.create_table :w24_taggings, force: true do |t|
    t.integer :w15_parent_id
    t.integer :w24_tag_id
  end
  class W24Tag < ActiveRecord::Base
    self.table_name = "w24_tags"
  end
  class W24Tagging < ActiveRecord::Base
    self.table_name = "w24_taggings"
    belongs_to :w15_parent, class_name: "W15Parent"
    belongs_to :w24_tag, class_name: "W24Tag"
  end
  W15Parent.has_many :w24_taggings, class_name: "W24Tagging", foreign_key: :w15_parent_id
  W15Parent.has_many :w24_tags, through: :w24_taggings, source: :w24_tag
  W15Child.has_many :parent_tags, through: :w15_parent, source: :w24_tags
  t1 = W24Tag.create!(name: "red")
  t2 = W24Tag.create!(name: "blue")
  t3 = W24Tag.create!(name: "green")
  W24Tagging.create!(w15_parent: p1, w24_tag: t1)
  W24Tagging.create!(w15_parent: p1, w24_tag: t2)
  W24Tagging.create!(w15_parent: p2, w24_tag: t3)
  assert_eq(nil, W15Parent.instance_method(:w24_tags).source_location, "W24 has_many :through reader installed as C")
  p_inc = W15Parent.includes(:w24_tags).order(:id).to_a
  assert_eq(["blue", "red"], p_inc[0].w24_tags.map(&:name).sort, "W24 has_many :through first read (nil @proxy -> C create)")
  assert_eq(["blue", "red"], p_inc[0].w24_tags.map(&:name).sort, "W24 has_many :through repeat read (cached @proxy)")
  assert_eq(["green"], p_inc[1].w24_tags.map(&:name), "W24 has_many :through p2")
  # Through belongs_to must reload when owner's FK changes!
  c_th = W15Child.includes(:parent_tags).find_by!(label: "c1")
  assert_eq(["blue", "red"], c_th.parent_tags.map(&:name).sort, "W24 has_many through belongs_to initial")
  c_th.w15_parent_id = p2.id
  assert_eq(["green"], c_th.parent_tags.map(&:name), "W24 has_many through belongs_to reloads on FK change")

  # Pure-C first-read CollectionProxy edge cases: :extend module, scoped association, default_scope, and Model.scoping!
  W24ExtMod = Module.new { def w24_ext_marker; :extended_ok; end }
  W15Parent.has_many :w24_ext_kids, class_name: "W15Child", foreign_key: :w15_parent_id, extend: W24ExtMod
  p_ext = W15Parent.includes(:w24_ext_kids).find(p1.id)
  assert_eq(:extended_ok, p_ext.w24_ext_kids.w24_ext_marker, "W24 CollectionProxy :extend module preserved on 1st read")
  assert_eq(:extended_ok, p_ext.w24_ext_kids.w24_ext_marker, "W24 CollectionProxy :extend module preserved on repeat read")

  W15Parent.has_many :w24_scoped_kids, -> { where(label: "c2") }, class_name: "W15Child", foreign_key: :w15_parent_id
  p_sc = W15Parent.find(p1.id)
  assert_eq(["c2"], p_sc.w24_scoped_kids.map(&:label), "W24 scoped has_many honors scope lambda")

  W24DefScopeMod = Module.new { def w24_def_ext; :from_def_scope; end }
  class W24ScopedChild < ActiveRecord::Base
    self.table_name = "w15_children"
    default_scope { extending(W24DefScopeMod) }
  end
  W15Parent.has_many :w24_def_scoped_kids, class_name: "W24ScopedChild", foreign_key: :w15_parent_id
  p_ds = W15Parent.includes(:w24_def_scoped_kids).find(p1.id)
  assert_eq(:from_def_scope, p_ds.w24_def_scoped_kids.w24_def_ext, "W24 default_scope extending preserved on 1st read")

  p_cs = W15Parent.find(p1.id)
  W15Child.where(label: "c2").scoping(all_queries: true) do
    assert_eq(["c2"], p_cs.w15_children.map(&:label), "W24 active Model.scoping(all_queries: true) preserved on 1st read")
  end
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

# 10f. Wave 23 AOT tests: Array Symbol#to_proc, flat_map/group_by, in_time_zone.to_date, l(format:), Time/TWZ sub
begin
  # Array Symbol#to_proc (all 13 methods)
  w23_items = [
    RubunW23Item.new(1, nil, false, :a, [10, 11]),
    RubunW23Item.new(2, "x", true, :b, [20]),
    RubunW23Item.new(3, "y", true, :a, []),
  ]
  got = RubunW15Dummy.w23_sym_to_proc_all(w23_items)
  assert_eq([1, 2, 3], got[:map], "W23 sym_to_proc map")
  assert_eq(["x", "y"], got[:filter_map], "W23 sym_to_proc filter_map")
  assert_eq([2, 3], got[:select], "W23 sym_to_proc select")
  assert_eq([1], got[:reject], "W23 sym_to_proc reject")
  assert_eq(true, got[:any], "W23 sym_to_proc any?")
  assert_eq(false, got[:all], "W23 sym_to_proc all?")
  assert_eq(false, got[:none], "W23 sym_to_proc none?")
  assert_eq(2, got[:find], "W23 sym_to_proc find")
  assert_eq(2, got[:detect], "W23 sym_to_proc detect")
  assert_eq(2, got[:count], "W23 sym_to_proc count")
  assert_eq([10, 11, 20], got[:flat_map], "W23 sym_to_proc flat_map")
  assert_eq([10, 11, 20], got[:collect_concat], "W23 sym_to_proc collect_concat")
  assert_eq({ a: [1, 3], b: [2] }, got[:group_by], "W23 sym_to_proc group_by")

  # Public visibility enforcement on Symbol#to_proc (private & protected must raise NoMethodError!)
  priv_raised = false
  begin
    RubunW15Dummy.w23_sym_private(w23_items)
  rescue NoMethodError
    priv_raised = true
  end
  assert_true(priv_raised, "W23 sym_to_proc private method raises NoMethodError")
  prot_raised = false
  begin
    RubunW15Dummy.w23_sym_protected(w23_items)
  rescue NoMethodError
    prot_raised = true
  end
  assert_true(prot_raised, "W23 sym_to_proc protected method raises NoMethodError")

  # ActiveRecord Symbol#to_proc + CollectionProxy to_ary flattening
  if defined?(W15Parent)
    ps = W15Parent.includes(:w15_children).order(:id).to_a
    assert_eq(ps.map(&:id), RubunW15Dummy.w23_sym_ar_ids(ps), "W23 AR sym_to_proc ids")
    assert_eq(ps.map(&:title), RubunW15Dummy.w23_sym_ar_titles(ps), "W23 AR sym_to_proc titles")
    assert_eq(["c1", "c2", "c3"], RubunW15Dummy.w23_sym_ar_flat_children(ps).sort, "W23 AR flat_map CollectionProxy to_ary")
  end

  # Inlined block flat_map & group_by (including non-Array to_ary, Range, nil, next, break, Range receiver fallback)
  only_to_ary = Object.new
  def only_to_ary.to_ary; [:a, :b]; end
  assert_eq([1, 10, 2, 20], RubunW15Dummy.w23_block_flat_map([0, 1, -2, 2]), "W23 block flat_map")
  assert_eq([:a, :b, 1..3, nil, 7], RubunW15Dummy.w23_block_flat_map_misc([only_to_ary, 1..3, nil, [7]]), "W23 block flat_map conversion parity")
  assert_eq({ odd: [1, 3], even: [2, 4] }, RubunW15Dummy.w23_block_group_by([1, 2, 3, 4]), "W23 block group_by")
  assert_eq({ odd: [1, 3], even: [2] }, RubunW15Dummy.w23_block_group_by(1..3), "W23 block group_by Range fallback")
  assert_eq({ zero: [0], pos: [2], neg: [-1] }, RubunW15Dummy.w23_block_group_by_next_break([0, 2, -1]), "W23 block group_by next")
  assert_eq(:stopped, RubunW15Dummy.w23_block_group_by_next_break([1, 99, 2]), "W23 block group_by break")

  # Fused in_time_zone(z).to_date on Time & TimeWithZone (UTC, Sao_Paulo rollover, NY DST, 0-arg, invalid zone)
  t_roll = Time.utc(2026, 12, 16, 1, 30, 0) # Dec 15 22:30 in Sao_Paulo (-03:00), Dec 15 20:30 in NY (-05:00)
  t_jul  = Time.utc(2026, 7, 15, 3, 30, 0)  # Jul 14 23:30 in NY EDT (-04:00)
  t_jul2 = Time.utc(2026, 7, 15, 4, 30, 0)  # Jul 15 00:30 in NY EDT (-04:00)
  assert_eq(Date.new(2026, 12, 16), RubunW15Dummy.w23_in_tz_to_date(t_roll, "UTC"), "W23 Time in_time_zone(UTC).to_date")
  assert_eq(Date.new(2026, 12, 15), RubunW15Dummy.w23_in_tz_to_date(t_roll, "America/Sao_Paulo"), "W23 Time Sao_Paulo rollover")
  assert_eq(Date.new(2026, 12, 15), RubunW15Dummy.w23_in_tz_to_date(t_roll, ActiveSupport::TimeZone["America/New_York"]), "W23 Time NY EST TZ obj")
  assert_eq(Date.new(2026, 7, 14), RubunW15Dummy.w23_in_tz_to_date(t_jul, "America/New_York"), "W23 Time NY EDT rollover")
  assert_eq(Date.new(2026, 7, 15), RubunW15Dummy.w23_in_tz_to_date(t_jul2, "America/New_York"), "W23 Time NY EDT post-midnight")
  twz_roll = t_roll.in_time_zone("UTC")
  assert_eq(Date.new(2026, 12, 15), RubunW15Dummy.w23_in_tz_to_date(twz_roll, "America/Sao_Paulo"), "W23 TWZ Sao_Paulo rollover")
  Time.use_zone("America/Sao_Paulo") do
    assert_eq(Date.new(2026, 12, 15), RubunW15Dummy.w23_in_tz0_to_date(t_roll), "W23 0-arg in_time_zone.to_date")
  end
  Time.use_zone(nil) do
    assert_eq(t_roll.in_time_zone.to_date, RubunW15Dummy.w23_in_tz0_to_date(t_roll), "W23 0-arg in_time_zone.to_date with nil zone")
  end
  bad_tz_raised = false
  begin
    RubunW15Dummy.w23_in_tz_to_date(t_roll, "Not/A_Zone")
  rescue ArgumentError
    bad_tz_raised = true
  end
  assert_true(bad_tz_raised, "W23 invalid timezone raises ArgumentError")

  # Fused group_by + in_time_zone.to_date with Data.define
  w23_case = Data.define(:ended_at)
  grouped_days = RubunW15Dummy.w23_daily_group([w23_case.new(t_roll), w23_case.new(t_jul2)], "America/Sao_Paulo")
  assert_eq([Date.new(2026, 12, 15), Date.new(2026, 7, 15)], grouped_days.keys, "W23 daily group_by + in_time_zone.to_date")

  # AOT l(obj, format: "<numeric>") & I18n.l(obj, format: "<numeric>")
  d_sample = Date.new(2026, 12, 16)
  twz_ny_est = Time.utc(2026, 1, 15, 2, 5, 9).in_time_zone("America/New_York")  # 2026-01-14 21:05:09
  twz_ny_edt = Time.utc(2026, 7, 15, 2, 5, 9).in_time_zone("America/New_York")  # 2026-07-14 22:05:09
  view_w23 = RubunW23ViewBase.new
  assert_eq("16/12/2026", view_w23.render_dmy(d_sample), "W23 helper l(Date, %d/%m/%Y)")
  assert_eq("16/12", view_w23.render_dm(d_sample), "W23 helper localize(Date, %d/%m)")
  assert_eq("14/01/2026", view_w23.render_dmy(twz_ny_est), "W23 helper l(TWZ EST)")
  assert_eq("14/07/2026", view_w23.render_dmy(twz_ny_edt), "W23 helper l(TWZ EDT)")
  assert_eq("16/12/2026", RubunW15Dummy.w23_i18n_l_dmy(d_sample), "W23 I18n.l(Date)")
  assert_eq("14/01 às 21:05:09 (26%)", RubunW15Dummy.w23_i18n_l_utf8(twz_ny_est), "W23 I18n.localize UTF-8 + %y%% TWZ EST")
  assert_eq("14/07 às 22:05:09 (26%)", RubunW15Dummy.w23_i18n_l_utf8(twz_ny_edt), "W23 I18n.localize UTF-8 + %y%% TWZ EDT")
  assert_eq(Encoding::UTF_8, RubunW15Dummy.w23_i18n_l_utf8(twz_ny_est).encoding, "W23 I18n.localize preserves UTF-8 encoding")
  assert_eq(I18n.l(t_roll, format: "%d/%m/%Y"), RubunW15Dummy.w23_i18n_l_dmy(t_roll), "W23 I18n.l(Time)")
  # nil raises ArgumentError identically to I18n
  nil_l_raised = false
  begin
    RubunW15Dummy.w23_i18n_l_dmy(nil)
  rescue ArgumentError
    nil_l_raised = true
  end
  assert_true(nil_l_raised, "W23 I18n.l(nil) raises ArgumentError")
  # Subclass overriding `def l` must bypass fastpath cleanly!
  custom_view_cls = Class.new(RubunW23ViewBase) do
    def l(obj, **opts); "CUSTOM:#{opts[:format]}"; end
  end
  assert_eq("CUSTOM:%d/%m/%Y", custom_view_cls.new.render_dmy(d_sample), "W23 subclass overriding l deopts cleanly")

  # AOT Time - Time, TWZ - TWZ, TWZ - Time precision parity
  t_a = Time.utc(2026, 12, 16, 12, 0, 0, 500_000)
  t_b = Time.utc(2026, 12, 16, 11, 59, 0, 250_000)
  z_a = t_a.in_time_zone("UTC")
  z_b = t_b.in_time_zone("America/Sao_Paulo")
  assert_eq(60.25, RubunW15Dummy.w23_sub(t_a, t_b), "W23 AOT Time - Time")
  assert_eq(60.25, RubunW15Dummy.w23_sub(z_a, z_b), "W23 AOT TWZ - TWZ")
  assert_eq(60.25, RubunW15Dummy.w23_sub(z_a, t_b), "W23 AOT TWZ - Time")
  assert_eq(t_a - Time.utc(2025, 1, 1, 0, 0, 0, 123_456), RubunW15Dummy.w23_sub(t_a, Time.utc(2025, 1, 1, 0, 0, 0, 123_456)), "W23 AOT long-span Time - Time")
end

# 10h. Wave 24: Data.define & Struct.new direct slot readers (RubunArIC & RubunIC) + Tier-1 trailing-glob Journey parity
begin
  unless defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?
    assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:w24_read_fields)), "W24 w24_read_fields compiled to AOT")
    assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:w24_map_sec)), "W24 w24_map_sec compiled to AOT")
    assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:w24_read_val_ic)), "W24 w24_read_val_ic compiled to AOT")
    assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:w24_map_val_ic)), "W24 w24_map_val_ic compiled to AOT")
    assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:w24_sum_counts)), "W24 w24_sum_counts compiled to AOT")
  end
  assert_eq(nil, RubyVM::InstructionSequence.of(RubunW15Dummy.method(:w23_daily_group)), "W23/W24 NativeKernelMethod compiled to AOT even under YJIT")

  d1 = RubunW15Dummy::W24DataEntry.new(w24_tag: "alpha", w24_sec: 12.5, w24_count: 3)
  d2 = RubunW15Dummy::W24DataEntry.new(w24_tag: "beta", w24_sec: 7.25, w24_count: 5)
  s1 = RubunW15Dummy::W24StructEntry.new("gamma", 4.0, 9)
  s2 = RubunW15Dummy::W24StructEntry.new("delta", 2.0, 11)
  assert_eq(["alpha", 12.5, 3], RubunW15Dummy.w24_read_fields(d1), "W24 Data.define RubunArIC cold")
  assert_eq(["beta", 7.25, 5], RubunW15Dummy.w24_read_fields(d2), "W24 Data.define RubunArIC warm")
  assert_eq(["gamma", 4.0, 9], RubunW15Dummy.w24_read_fields(s1), "W24 Struct.new RubunArIC polymorphic")
  assert_eq([12.5, 7.25], RubunW15Dummy.w24_map_sec([d1, d2]), "W24 Data.define map(&:sym) RubunArIC")
  assert_eq([4.0, 2.0], RubunW15Dummy.w24_map_sec([s1, s2]), "W24 Struct.new map(&:sym) RubunArIC")
  assert_eq(28, RubunW15Dummy.w24_sum_counts([d1, d2, s1, s2]), "W24 polymorphic Data+Struct loop")

  # RubunIC (a == -5) path: `:val` is in aot_method_names (from RubunW23Item), NOT struct_member_names!
  W24ValData = Data.define(:val)
  W24ValStruct = Struct.new(:val)
  vd = W24ValData.new(val: 101)
  vs = W24ValStruct.new(202)
  assert_eq([101, 202], RubunW15Dummy.w24_read_val_ic([vd, vs]), "W24 RubunIC a=-5 polymorphic Data+Struct")
  assert_eq([101, 202], RubunW15Dummy.w24_map_val_ic([vd, vs]), "W24 RubunIC public a=-5 map(&:val)")
  W24ValData.define_method(:val) { 909 }
  assert_eq([909, 202], RubunW15Dummy.w24_read_val_ic([vd, vs]), "W24 RubunIC a=-5 define_method deopt")
  assert_eq([909, 202], RubunW15Dummy.w24_map_val_ic([vd, vs]), "W24 RubunIC public a=-5 define_method deopt")

  # Edge cases: alias_method, private, singleton method override, subclass override, dynamic monkey-patch & prepend deopt!
  w24_aliased = Data.define(:w24_tag, :w24_sec, :w24_count) { alias_method :w24_sec, :w24_tag }
  assert_eq(["x", "x", 1], RubunW15Dummy.w24_read_fields(w24_aliased.new(w24_tag: "x", w24_sec: 99, w24_count: 1)), "W24 Data alias_method honored")

  w24_priv = Data.define(:w24_tag, :w24_sec, :w24_count) { private :w24_sec }
  priv_raised = false
  begin
    RubunW15Dummy.w24_map_sec([w24_priv.new(w24_tag: "p", w24_sec: 1, w24_count: 2)])
  rescue NoMethodError
    priv_raised = true
  end
  assert_true(priv_raised, "W24 Data private member raises NoMethodError under public &:sym")

  s_sing = RubunW15Dummy::W24StructEntry.new("orig", 1.0, 2)
  def s_sing.w24_sec; 777.0; end
  assert_eq([777.0], RubunW15Dummy.w24_map_sec([s_sing]), "W24 Struct singleton override honored")

  # Dynamic monkey-patch on a warm Data class must invalidate RubunArIC via rubun_struct_method_epoch!
  W24Patchable = Data.define(:w24_tag, :w24_sec, :w24_count)
  dp = W24Patchable.new(w24_tag: "k", w24_sec: 10, w24_count: 1)
  assert_eq([10], RubunW15Dummy.w24_map_sec([dp]), "W24 patchable Data warm")
  W24Patchable.define_method(:w24_sec) { 999 }
  assert_eq([999], RubunW15Dummy.w24_map_sec([dp]), "W24 patchable Data define_method deopt")

  W24Prependable = Data.define(:w24_tag, :w24_sec, :w24_count)
  dpr = W24Prependable.new(w24_tag: "k", w24_sec: 11, w24_count: 2)
  assert_eq(["k", 11, 2], RubunW15Dummy.w24_read_fields(dpr), "W24 prependable Data warm")
  W24Prependable.prepend(Module.new { def w24_sec; 888; end })
  assert_eq(["k", 888, 2], RubunW15Dummy.w24_read_fields(dpr), "W24 prependable Data prepend deopt")

  # Tier-1 zero-regex trailing-glob Journey routing parity vs original Journey
  rs_glob = ActionDispatch::Routing::RouteSet.new
  rs_glob.draw do
    get "*legacy_path", to: proc { [302, {}, ["redir"]] }, format: false
    get "up", to: proc { [200, {}, ["ok"]] }
    get "pre/:id/*rest", to: proc { [200, {}, ["pre"]] }, format: false
    get "withfmt/*glob", to: proc { [200, {}, ["wf"]] }
  end
  [
    "/", "/up", "/a/b", "/a/b/", "/a.json", "/a%20b/c%2Fd",
    "/pre/42/x/y", "/pre/42/x/y/", "/pre/42/", "/pre/42",
    "/pre/4.2/x", "/pre/42/file.tar.gz", "/withfmt/a/b.json",
  ].each do |path|
    req_fast = ActionDispatch::Request.new(Rack::MockRequest.env_for(path, method: "GET"))
    req_orig = ActionDispatch::Request.new(Rack::MockRequest.env_for(path, method: "GET"))
    fast_m = []
    orig_m = []
    rs_glob.router.send(:recognize, req_fast) { |r, p| fast_m << [r.path.spec.to_s, p] }
    rs_glob.router.send(:_rubun_orig_journey_recognize, req_orig) { |r, p| orig_m << [r.path.spec.to_s, p] }
    assert_eq(orig_m.uniq, fast_m, "W24 Journey Tier-1 trailing-glob parity: #{path}")
  end
end

# 10h. Wave 25: Time.current, TimeZone#now, Numeric#seconds/#minutes/#hours, Duration#ago/#since,
#      TimeWithZone#+/#-, AOT TWZ comparisons + Float#to_i, AS::JSON.encode scratch reuse & UTF-8
begin
  require "active_support/testing/time_helpers"
  prev_tz = Time.zone
  prev_def = Time.zone_default

  # 1) Time.current & TimeZone#now in UTC and America/Sao_Paulo
  ["UTC", "America/Sao_Paulo", "Asia/Tokyo"].each do |zname|
    Time.zone = zname
    c1 = Time.current
    c2 = RubunW15Dummy.w25_time_current
    c3 = Time.zone.now
    c_orig = Time.send(:__rubun_orig_time_current)
    assert_eq(ActiveSupport::TimeWithZone, c1.class, "W25 Time.current class (#{zname})")
    assert_eq(ActiveSupport::TimeWithZone, c2.class, "W25 AOT Time.current class (#{zname})")
    assert_eq(ActiveSupport::TimeWithZone, c3.class, "W25 TimeZone#now class (#{zname})")
    assert_eq(c_orig.time_zone, c1.time_zone, "W25 Time.current zone (#{zname})")
    assert_eq(c_orig.utc?, c1.utc?, "W25 Time.current utc? (#{zname})")
    assert_eq(c_orig.utc_offset, c1.utc_offset, "W25 Time.current utc_offset (#{zname})")
    assert_eq(c_orig.zone, c1.zone, "W25 Time.current abbr (#{zname})")
    assert_eq(c_orig.instance_variables, c1.instance_variables, "W25 Time.current exact ivar shape (#{zname})")
    assert_eq(true, (c1.to_f - c_orig.to_f).abs < 2.0, "W25 Time.current timestamp close (#{zname})")
    assert_eq(true, (c2.to_f - c_orig.to_f).abs < 2.0, "W25 AOT Time.current timestamp close (#{zname})")
    assert_eq(true, (c3.to_f - c_orig.to_f).abs < 2.0, "W25 TimeZone#now timestamp close (#{zname})")
  end

  # 2) Time.zone = nil + Time.zone_default fallback
  Time.zone = nil
  Time.zone_default = nil
  c_nil = Time.current
  assert_eq(Time, c_nil.class, "W25 Time.current returns local Time when Time.zone & zone_default nil")
  Time.zone_default = ActiveSupport::TimeZone["UTC"]
  c_def = Time.current
  assert_eq(ActiveSupport::TimeWithZone, c_def.class, "W25 Time.current uses Time.zone_default")
  assert_eq("UTC", c_def.zone, "W25 Time.current zone_default is UTC")
  Time.zone_default = nil
  Time.zone = "America/Sao_Paulo"

  # 3) Numeric#seconds/#minutes/#hours exact parity (0, small cached, negative, large, float)
  [0, 1, 15, 75, 127, 128, -5, 500].each do |n|
    [:seconds, :second, :minutes, :minute, :hours, :hour].each do |m|
      orig_m = case m
               when :seconds, :second then :__rubun_orig_num_seconds
               when :minutes, :minute then :__rubun_orig_num_minutes
               else :__rubun_orig_num_hours
               end
      d_fast = n.public_send(m)
      d_orig = n.public_send(orig_m)
      assert_eq(d_orig, d_fast, "W25 #{n}.#{m} value parity")
      assert_eq(d_orig.parts, d_fast.parts, "W25 #{n}.#{m} parts parity")
      assert_eq(d_orig.send(:variable?), d_fast.send(:variable?), "W25 #{n}.#{m} variable? parity")
      assert_eq(true, d_fast.instance_variable_get(:@parts).frozen?, "W25 #{n}.#{m} @parts frozen")
      # Mutating .parts dup must NEVER corrupt cached @parts
      pdup = d_fast.parts
      pdup[:extra] = 99
      assert_eq(d_orig.parts, n.public_send(m).parts, "W25 #{n}.#{m} .parts dup isolation")
    end
  end
  assert_eq(1.5.send(:__rubun_orig_num_minutes), 1.5.minutes, "W25 Float#minutes fallback parity")

  # 4) Duration#ago/#until/#before & #since/#after/#from_now (0-arg, 1-arg TWZ, DST, calendar, float, error)
  ny_tz = ActiveSupport::TimeZone["America/New_York"]
  # Pre-spring-forward: 2024-03-10 01:30 EST (UTC-5) -> +2 hours = 04:30 EDT (UTC-4)!
  pre_dst = ny_tz.local(2024, 3, 10, 1, 30, 0)
  [
    75.minutes, 30.seconds, 2.hours, 0.seconds, (-10).minutes,
    1.day, 1.month, 1.5.seconds, (1.hour + 30.minutes),
    ActiveSupport::Duration.new(45, {})
  ].each do |d|
    [:ago, :until, :before].each do |m|
      got = d.public_send(m, pre_dst)
      exp = d.send(:__rubun_orig_dur_ago, pre_dst)
      assert_eq(exp, got, "W25 #{d.inspect}.#{m}(pre_dst) value parity")
      assert_eq(exp.utc_offset, got.utc_offset, "W25 #{d.inspect}.#{m}(pre_dst) DST offset parity")
      assert_eq(exp.zone, got.zone, "W25 #{d.inspect}.#{m}(pre_dst) DST zone abbr parity")
    end
    [:since, :after, :from_now].each do |m|
      got = d.public_send(m, pre_dst)
      exp = d.send(:__rubun_orig_dur_since, pre_dst)
      assert_eq(exp, got, "W25 #{d.inspect}.#{m}(pre_dst) value parity")
      assert_eq(exp.utc_offset, got.utc_offset, "W25 #{d.inspect}.#{m}(pre_dst) DST offset parity")
      assert_eq(exp.zone, got.zone, "W25 #{d.inspect}.#{m}(pre_dst) DST zone abbr parity")
    end
  end
  # 0-arg Duration#ago/#since close to original & right timezone
  a0 = 75.minutes.ago
  a0_orig = 75.minutes.send(:__rubun_orig_dur_ago)
  assert_eq(a0_orig.time_zone, a0.time_zone, "W25 0-arg 75.minutes.ago zone")
  assert_eq(true, (a0.to_f - a0_orig.to_f).abs < 2.0, "W25 0-arg 75.minutes.ago timestamp close")
  s0 = 2.hours.since
  s0_orig = 2.hours.send(:__rubun_orig_dur_since)
  assert_eq(s0_orig.time_zone, s0.time_zone, "W25 0-arg 2.hours.since zone")
  assert_eq(true, (s0.to_f - s0_orig.to_f).abs < 2.0, "W25 0-arg 2.hours.since timestamp close")
  # Date & nil fallback
  assert_eq(75.minutes.send(:__rubun_orig_dur_ago, Date.new(2026, 12, 16)), 75.minutes.ago(Date.new(2026, 12, 16)), "W25 Duration#ago(Date) fallback")
  arg_err = false
  begin
    75.minutes.ago(nil)
  rescue ArgumentError
    arg_err = true
  end
  assert_eq(true, arg_err, "W25 Duration#ago(nil) raises ArgumentError")

  # 5) TimeWithZone#- & #+ (TWZ - TWZ, TWZ - Time, TWZ +/- fixed Duration, TWZ +/- calendar Duration, TWZ +/- numeric)
  t_a = pre_dst
  t_b = 2.hours.since(pre_dst)
  assert_eq(t_b.send(:__rubun_orig_twz_minus, t_a), t_b - t_a, "W25 TWZ - TWZ parity")
  assert_eq(t_b.send(:__rubun_orig_twz_minus, t_a.utc), t_b - t_a.utc, "W25 TWZ - Time parity")
  [75.minutes, 2.hours, 1.day, 1.5.seconds, 120].each do |other|
    assert_eq(t_a.send(:__rubun_orig_twz_minus, other), t_a - other, "W25 TWZ - #{other.inspect} parity")
    assert_eq(t_a.send(:__rubun_orig_twz_plus, other), t_a + other, "W25 TWZ + #{other.inspect} parity")
  end
  aot_sub, aot_add = RubunW15Dummy.w25_twz_dur_arith(t_a, 2.hours)
  assert_eq(t_a.send(:__rubun_orig_twz_minus, 2.hours), aot_sub, "W25 AOT TWZ - 2.hours parity")
  assert_eq(t_a.send(:__rubun_orig_twz_plus, 2.hours), aot_add, "W25 AOT TWZ + 2.hours parity")
  assert_eq(-14400, aot_add.utc_offset, "W25 AOT TWZ + 2.hours DST offset (-04:00)")

  # 6) AOT TWZ/Time comparisons & Float#to_i
  t_eq = t_a.in_time_zone("UTC")
  assert_eq([true, true, false, false], RubunW15Dummy.w25_twz_cmp_all(t_a, t_b), "W25 AOT TWZ < TWZ")
  assert_eq([false, true, false, true], RubunW15Dummy.w25_twz_cmp_all(t_a, t_eq), "W25 AOT TWZ == TWZ across zones")
  assert_eq([false, false, true, true], RubunW15Dummy.w25_twz_cmp_all(t_b, t_a), "W25 AOT TWZ > TWZ")
  assert_eq([true, true, false, false], RubunW15Dummy.w25_twz_cmp_all(t_a, t_b.utc), "W25 AOT TWZ < Time")
  assert_eq([false, true, false, true], RubunW15Dummy.w25_twz_cmp_all(t_a.utc, t_a), "W25 AOT Time == TWZ")
  assert_eq(42, RubunW15Dummy.w25_float_to_i(42.9), "W25 AOT Float#to_i positive")
  assert_eq(-1, RubunW15Dummy.w25_float_to_i(-1.9), "W25 AOT Float#to_i negative")
  assert_eq(0, RubunW15Dummy.w25_float_to_i(-0.5), "W25 AOT Float#to_i neg zero")
  assert_eq((1e25).to_i, RubunW15Dummy.w25_float_to_i(1e25), "W25 AOT Float#to_i Bignum fallback")
  nan_err = false
  begin
    RubunW15Dummy.w25_float_to_i(Float::NAN)
  rescue FloatDomainError
    nan_err = true
  end
  assert_eq(true, nan_err, "W25 AOT Float::NAN.to_i raises FloatDomainError")

  # 7) ActiveSupport::Testing::TimeHelpers#travel_to deopt AND re-enable!
  th = Object.new
  th.extend(ActiveSupport::Testing::TimeHelpers)
  frozen_at = Time.utc(2020, 6, 15, 12, 0, 0)
  Time.zone = "America/Sao_Paulo"
  th.travel_to(frozen_at) do
    assert_eq(frozen_at.in_time_zone("America/Sao_Paulo"), Time.current, "W25 Time.current respects travel_to")
    assert_eq(frozen_at.in_time_zone("America/Sao_Paulo"), RubunW15Dummy.w25_time_current, "W25 AOT Time.current respects travel_to")
    assert_eq(frozen_at.in_time_zone("America/Sao_Paulo"), Time.zone.now, "W25 TimeZone#now respects travel_to")
    assert_eq((frozen_at - 4500).in_time_zone("America/Sao_Paulo"), 75.minutes.ago, "W25 75.minutes.ago respects travel_to")
    assert_eq((frozen_at + 7200).in_time_zone("America/Sao_Paulo"), 2.hours.since, "W25 2.hours.since respects travel_to")
  end
  assert_eq(true, Time.current.year >= 2026, "W25 Time.current re-enables cleanly after travel_to")

  # 8) ActiveSupport::JSON.encode scratch reuse, re-entrancy, exception safety, non-UTC TWZ, UTF-8 single-pass
  # Large >4KB payload repeated (exercises scratch reuse)
  large_obj = { items: Array.new(120) { |i| { id: i, slug: "slug-ascii-#{i}-#{'x' * 30}", ts: pre_dst } } }
  j1 = ActiveSupport::JSON.encode(large_obj)
  j2 = ActiveSupport::JSON.encode(large_obj)
  assert_eq(true, j1.bytesize > 8192, "W25 JSON large payload > 8KB")
  assert_eq(j1, j2, "W25 JSON scratch buffer reuse identical")
  assert_eq(JSON.parse(j1)["items"].first["ts"], pre_dst.as_json, "W25 JSON non-UTC TWZ cached offset parity")

  # Re-entrant nested ActiveSupport::JSON.encode inside as_json (>4KB outer + >4KB inner)
  reent = Object.new
  reent.define_singleton_method(:as_json) do |*_a|
    inner = ActiveSupport::JSON.encode({ pad: "y" * 6000 })
    { nested_len: inner.bytesize }
  end
  outer_reent = ActiveSupport::JSON.encode({ pad: "x" * 6000, sub: reent })
  assert_eq(6010, JSON.parse(outer_reent)["sub"]["nested_len"], "W25 JSON scratch re-entrancy safe")

  # Exception raised mid-encode on >4KB payload must release JSON_SCRATCH_IN_USE cleanly
  boom_obj = Object.new
  boom_obj.define_singleton_method(:as_json) { |*_a| raise RuntimeError, "w25_json_boom" }
  raised_boom = false
  begin
    ActiveSupport::JSON.encode({ pad: "z" * 6000, boom: boom_obj })
  rescue RuntimeError => e
    raised_boom = (e.message == "w25_json_boom")
  end
  assert_eq(true, raised_boom, "W25 JSON exception propagates cleanly")
  assert_eq(j1, ActiveSupport::JSON.encode(large_obj), "W25 JSON scratch reusable after exception")

  # Fresh CODERANGE_UNKNOWN strings: pure ASCII, multibyte UTF-8, broken UTF-8, ASCII-8BIT 7-bit & binary
  unk_ascii = String.new("hello_ascii_world_1234567890", encoding: "UTF-8")
  unk_utf8 = String.new("olá ação 🚀 café 1234567890", encoding: "UTF-8")
  unk_bin_ok = String.new("abcdef0123456789abcdef0123456789", encoding: "ASCII-8BIT")
  assert_eq('"hello_ascii_world_1234567890"', ActiveSupport::JSON.encode(unk_ascii), "W25 JSON single-pass UNKNOWN ASCII")
  assert_eq('"olá ação 🚀 café 1234567890"', ActiveSupport::JSON.encode(unk_utf8), "W25 JSON single-pass UNKNOWN UTF-8")
  assert_eq('"abcdef0123456789abcdef0123456789"', ActiveSupport::JSON.encode(unk_bin_ok), "W25 JSON single-pass UNKNOWN ASCII-8BIT 7-bit")

  unk_broken_short = (+"ab\xff").force_encoding("UTF-8")
  broken_raised = false
  begin
    ActiveSupport::JSON.encode(unk_broken_short)
  rescue StandardError
    broken_raised = true
  end
  assert_eq(true, broken_raised, "W25 JSON rejects broken short UTF-8 (UNKNOWN coderange)")

  unk_broken_long = (+("a" * 32 + "\xff" + "b" * 16)).force_encoding("UTF-8")
  broken_long_raised = false
  begin
    ActiveSupport::JSON.encode(unk_broken_long)
  rescue StandardError
    broken_long_raised = true
  end
  assert_eq(true, broken_long_raised, "W25 JSON rejects broken SIMD UTF-8 (UNKNOWN coderange)")
ensure
  Time.zone = prev_tz
  Time.zone_default = prev_def
end

# ── 11. Wave 26: URL Context Skip, Base UrlHelper (Constrained + Multi-Query/Anchor),
#        options_for_select, Zero-Array dom_id, and BrowserBlocker Cache ──────────────────

# 11a. Unconstrained + Constrained UrlHelper#call, Multi-Query + Anchor, SCRIPT_NAME & Deopts
w26_routes = ActionDispatch::Routing::RouteSet.new
w26_routes.draw do
  get "/items/:id", to: "items#show", as: :w26_item
  get "/slugs/:slug/items/:id",
      to: "items#show",
      as: :w26_constrained_item,
      constraints: { slug: /[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/, id: /\d+/ }
  get "/files/*path", to: "files#show", as: :w26_glob_file
end

class W26TestController < ActionController::Base
end
W26TestController.include(w26_routes.url_helpers)

class W26TrailingController < ActionController::Base
  self.default_url_options = { trailing_slash: true }
end
W26TrailingController.include(w26_routes.url_helpers)

class W26CustomUrlOptsController < ActionController::Base
  def url_options
    super.merge(trailing_slash: true)
  end
end
W26CustomUrlOptsController.include(w26_routes.url_helpers)

w26_make_vc = lambda do |ctrl_cls, env_extra = {}|
  env = Rack::MockRequest.env_for("http://example.com/", env_extra)
  req = ActionDispatch::Request.new(env)
  req.routes = w26_routes
  c = ctrl_cls.new
  c.set_request!(req)
  c.set_response!(ActionDispatch::Response.new)
  [c, c.view_context]
end

w26_ctrl, w26_vc = w26_make_vc.call(W26TestController)
w26_rec = W15Parent.first

# Warm up + repeat to test cache hits
3.times do
  assert_eq("/items/#{w26_rec.id}", w26_vc.w26_item_path(w26_rec), "W26 unconstrained item_path via view")
  assert_eq("/items/#{w26_rec.id}", w26_ctrl.w26_item_path(w26_rec), "W26 unconstrained item_path via ctrl")
  assert_eq("/slugs/alpha-1/items/42", w26_vc.w26_constrained_item_path("alpha-1", 42), "W26 constrained path (str, int)")
  assert_eq("/slugs/alpha-1/items/#{w26_rec.id}", w26_vc.w26_constrained_item_path("alpha-1", w26_rec), "W26 constrained path (str, AR)")
end

# Constraint violation MUST fall back and raise ActionController::UrlGenerationError
bad_slug_raised = false
begin
  w26_vc.w26_constrained_item_path("BAD_SLUG!!", 42)
rescue ActionController::UrlGenerationError
  bad_slug_raised = true
end
assert_eq(true, bad_slug_raised, "W26 constrained route rejects invalid slug with UrlGenerationError")

bad_id_raised = false
begin
  w26_vc.w26_constrained_item_path("alpha-1", "not-a-num")
rescue ActionController::UrlGenerationError
  bad_id_raised = true
end
assert_eq(true, bad_id_raised, "W26 constrained route rejects invalid id with UrlGenerationError")

# Multi-key sorted query params + anchor + nil/bool/tilde/special chars
assert_eq(
  "/slugs/alpha-1/items/42?a=hi+there&flag=true&off=false&tilde=a~b&z=2#sec%201/2?q",
  w26_vc.w26_constrained_item_path("alpha-1", 42, z: 2, a: "hi there", skip: nil, flag: true, off: false, tilde: "a~b", anchor: "sec 1/2?q"),
  "W26 constrained multi-query + anchor + tilde + nil skip"
)
assert_eq("/slugs/alpha-1/items/42#", w26_vc.w26_constrained_item_path("alpha-1", 42, anchor: ""), "W26 empty anchor emits #")
assert_eq("/slugs/alpha-1/items/42", w26_vc.w26_constrained_item_path("alpha-1", 42, anchor: nil, x: nil), "W26 nil anchor & nil query omitted")
assert_eq("/slugs/alpha-1/items/42?a-b=2&a=3&a_b=1", w26_vc.w26_constrained_item_path("alpha-1", 42, a_b: 1, "a-b" => 2, a: 3), "W26 exact Hash#to_query byte sort order (a-b < a= < a_b)")
assert_eq("/slugs/alpha-1/items/42?k=", w26_vc.w26_constrained_item_path("alpha-1", 42, k: ""), "W26 empty query value preserved")
assert_eq("/items/42.json", w26_vc.w26_item_path(42, format: :json), "W26 format option falls back cleanly")
assert_eq("/files/a/b/c.txt", w26_vc.w26_glob_file_path("a/b/c.txt"), "W26 glob route falls back cleanly")

# SCRIPT_NAME & ORIGINAL_SCRIPT_NAME must NOT be bypassed
_, w26_sub_vc = w26_make_vc.call(W26TestController, "SCRIPT_NAME" => "/mounted")
assert_eq("/mounted/slugs/alpha-1/items/42", w26_sub_vc.w26_constrained_item_path("alpha-1", 42), "W26 non-empty SCRIPT_NAME respected")
w26_osn_env = Rack::MockRequest.env_for("http://example.com/", "ORIGINAL_SCRIPT_NAME" => "/orig")
w26_osn_req = ActionDispatch::Request.new(w26_osn_env)
w26_osn_ctrl = W26TestController.new
w26_osn_ctrl.set_request!(w26_osn_req)
w26_osn_ctrl.set_response!(ActionDispatch::Response.new)
assert_eq("/orig/items/42", w26_osn_ctrl.view_context.w26_item_path(42), "W26 cross-origin ORIGINAL_SCRIPT_NAME respected")

# Custom default_url_options & custom url_options deopt
_, w26_tr_vc = w26_make_vc.call(W26TrailingController)
assert_eq("/items/42/", w26_tr_vc.w26_item_path(42), "W26 custom default_url_options trailing_slash respected")
_, w26_cuo_vc = w26_make_vc.call(W26CustomUrlOptsController)
assert_eq("/items/42/", w26_cuo_vc.w26_item_path(42), "W26 overridden url_options respected")

# In-place mutation of default_url_options must immediately take effect on cached controller class!
begin
  W26TestController.default_url_options[:trailing_slash] = true
  _, w26_mut_vc = w26_make_vc.call(W26TestController)
  assert_eq("/items/42/", w26_mut_vc.w26_item_path(42), "W26 in-place default_url_options mutation respected")
ensure
  W26TestController.default_url_options.delete(:trailing_slash)
end
_, w26_restored_vc = w26_make_vc.call(W26TestController)
assert_eq("/items/42", w26_restored_vc.w26_item_path(42), "W26 restored default_url_options fastpath")

# 11b. ActionView::RecordIdentifier#dom_id Zero-Array Fastpath + Deopt
w26_loaded = W15Parent.find(w26_rec.id)
w26_new = W15Parent.new
assert_eq("w15_parent_#{w26_loaded.id}", w26_vc.dom_id(w26_loaded), "W26 dom_id zero-Array persisted")
assert_eq("result_w15_parent_#{w26_loaded.id}", w26_vc.dom_id(w26_loaded, :result), "W26 dom_id zero-Array symbol prefix")
assert_eq("card_w15_parent_#{w26_loaded.id}", w26_vc.dom_id(w26_loaded, "card"), "W26 dom_id zero-Array string prefix")
assert_eq("new_w15_parent", w26_vc.dom_id(w26_new), "W26 dom_id zero-Array new record")
assert_eq("edit_w15_parent", w26_vc.dom_id(w26_new, :edit), "W26 dom_id zero-Array new record with prefix")

class W26CustomKeyParent < W15Parent
  self.table_name = "w15_parents"
  def to_key
    [999_001]
  end
end
w26_ck = W26CustomKeyParent.find(w26_rec.id)
assert_eq("w26_custom_key_parent_999001", w26_vc.dom_id(w26_ck), "W26 dom_id custom to_key respected")

class W26CustomModelParent < W15Parent
  self.table_name = "w15_parents"
  def to_model
    W15Parent.new
  end
end
w26_cm = W26CustomModelParent.find(w26_rec.id)
assert_eq("new_w15_parent", w26_vc.dom_id(w26_cm), "W26 dom_id custom to_model respected")

# 11c. ActionView::Helpers::FormOptionsHelper#options_for_select
s_pass = "<option value=\"x\">X</option>".html_safe
assert_true(w26_vc.options_for_select(s_pass).equal?(s_pass), "W26 options_for_select String passthrough identity")
empty_ofs = w26_vc.options_for_select([])
assert_eq("", empty_ofs, "W26 options_for_select empty array")
assert_true(empty_ofs.html_safe?, "W26 options_for_select returns SafeBuffer")
assert_eq(
  "<option selected=\"selected\" value=\"a\">a</option>\n<option value=\"b\">b</option>",
  w26_vc.options_for_select(["a", "b"], "a"),
  "W26 options_for_select scalar strings"
)
assert_eq(
  "<option value=\"v&amp;&lt;&quot;&#39;\">A &amp; &lt;B&gt; &#39;&quot;x&quot;</option>\n<option value=\"\">Safe &amp; <b>bold</b></option>\n<option value=\"\"></option>\n<option selected=\"selected\" value=\"42\">sym</option>",
  w26_vc.options_for_select([["A & <B> '\"x\"", "v&<\"'"], ["Safe &amp; <b>bold</b>".html_safe, ""], [nil, nil], [:sym, 42]], 42),
  "W26 options_for_select pairs + HTML escape + html_safe text + nil/sym/int"
)
assert_eq(
  "<option selected=\"selected\" value=\"1\">One</option>\n<option selected=\"selected\" value=\"2\">Two</option>",
  w26_vc.options_for_select([["One", 1], ["Two", 2]], [1, "2"]),
  "W26 options_for_select multi-selected array"
)
assert_eq("<option value=\"\">Foo</option>", w26_vc.options_for_select([["Foo", nil]], nil), "W26 options_for_select nil selected selects nothing")
assert_eq("<option selected=\"selected\" value=\"\">Foo</option>", w26_vc.options_for_select([["Foo", ""]], ""), "W26 options_for_select empty string selected matches empty")
assert_eq("<option selected=\"selected\" value=\"false\">No</option>\n<option value=\"true\">Yes</option>", w26_vc.options_for_select([["No", false], ["Yes", true]], false), "W26 options_for_select false selected matches false")
assert_eq("<option value=\"x&amp;&quot;y\">A&amp;B</option>", w26_vc.options_for_select([["A&B", "x&\"y"]]), "W26 options_for_select plain value escapes &")
assert_eq("<option value=\"x&&quot;y\">A&B</option>", w26_vc.options_for_select([["A&B".html_safe, "x&\"y".html_safe]]), "W26 options_for_select SafeBuffer value falls back to exact Rails behavior")
assert_eq(
  "<option selected=\"selected\" value=\"1\">One</option>\n<option disabled=\"disabled\" value=\"2\">Two</option>",
  w26_vc.options_for_select([["One", 1], ["Two", 2]], selected: 1, disabled: 2),
  "W26 options_for_select Hash selected:/disabled: fallback"
)
assert_eq(
  "<option class=\"hi\" value=\"1\">One</option>",
  w26_vc.options_for_select([["One", 1, { class: "hi" }]]),
  "W26 options_for_select 3-elem attr tuple fallback"
)
assert_eq(
  "<option data-x=\"1\" value=\"One\">One</option>",
  w26_vc.options_for_select([["One", { data: { x: 1 } }]]),
  "W26 options_for_select 2-elem with Hash attr fallback"
)

# 11d. ActionController::AllowBrowser::BrowserBlocker#blocked? 64-slot cache
ua_chrome130 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
ua_chrome100 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.0.0 Safari/537.36"
ua_bot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
make_bb_req = ->(ua) { ActionDispatch::Request.new(Rack::MockRequest.env_for("http://example.com/", ua ? { "HTTP_USER_AGENT" => ua } : {})) }

3.times do
  assert_eq(false, ActionController::AllowBrowser::BrowserBlocker.new(make_bb_req.call(ua_chrome130), versions: :modern).blocked?, "W26 BrowserBlocker Chrome 130 allowed (:modern)")
  assert_eq(true, ActionController::AllowBrowser::BrowserBlocker.new(make_bb_req.call(ua_chrome100), versions: :modern).blocked?, "W26 BrowserBlocker Chrome 100 blocked (:modern)")
  assert_eq(false, ActionController::AllowBrowser::BrowserBlocker.new(make_bb_req.call(nil), versions: :modern).blocked?, "W26 BrowserBlocker nil UA allowed")
  assert_eq(false, ActionController::AllowBrowser::BrowserBlocker.new(make_bb_req.call("   \t\n "), versions: :modern).blocked?, "W26 BrowserBlocker blank UA allowed")
  assert_eq(false, ActionController::AllowBrowser::BrowserBlocker.new(make_bb_req.call(ua_bot), versions: :modern).blocked?, "W26 BrowserBlocker bot allowed")
  assert_eq(true, ActionController::AllowBrowser::BrowserBlocker.new(make_bb_req.call(ua_chrome130), versions: { chrome: 135 }).blocked?, "W26 BrowserBlocker custom Hash blocks Chrome 130 < 135")
  assert_eq(false, ActionController::AllowBrowser::BrowserBlocker.new(make_bb_req.call(ua_chrome130), versions: { chrome: 120, safari: 17.2 }).blocked?, "W26 BrowserBlocker custom Hash allows Chrome 130 >= 120")
  assert_eq(false, ActionController::AllowBrowser::BrowserBlocker.new(make_bb_req.call(ua_chrome130), versions: { safari: 17.2, chrome: 120 }).blocked?, "W26 BrowserBlocker canonical key order hit")
end

# 12. Wave 27: Keyword-arg constrained routes, TagBuilder#tag_string, Fused SQLite3Adapter#select / QueryCache#cache_sql, AR_TK_DATE / AR_TK_JSON
# 12a. Keyword-arg constrained routes (C pure-C classifiers + kwarg fastpath + invalid constraint fallback)
assert_eq(
  "/slugs/alpha-1/items/42",
  w26_vc.w26_constrained_item_path(slug: "alpha-1", id: 42),
  "W27 kwarg constrained route path"
)
assert_eq(
  "/slugs/alpha-1/items/42?a=1&b=2#top",
  w26_vc.w26_constrained_item_path(slug: "alpha-1", id: 42, b: 2, a: 1, anchor: "top"),
  "W27 kwarg constrained route with query + anchor"
)
w27_bad_kw = false
begin
  w26_vc.w26_constrained_item_path(slug: "BAD_UPPER", id: 42)
rescue ActionController::UrlGenerationError
  w27_bad_kw = true
end
assert_true(w27_bad_kw, "W27 kwarg constrained route rejects invalid slug constraint")

w27_bad_id = false
begin
  w26_vc.w26_constrained_item_path(slug: "alpha-1", id: "not-digits")
rescue ActionController::UrlGenerationError
  w27_bad_id = true
end
assert_true(w27_bad_id, "W27 kwarg constrained route rejects invalid digits constraint")

# 12b. ActionView::Helpers::TagHelper::TagBuilder (YJIT-inlined tag_string -> C content_tag_string) + Wave 28 time_tag & truncate
assert_eq(%(<div class="card">hello</div>), w26_vc.tag.div("hello", class: "card"), "W27 tag.div content + class")
assert_eq(%(<span id="s1">&lt;b&gt;x&lt;/b&gt;</span>), w26_vc.tag.span("<b>x</b>", id: "s1"), "W27 tag.span escapes content")
assert_eq(%(<div><b>raw</b></div>), w26_vc.tag.div("<b>raw</b>", escape: false), "W27 tag.div escape: false")
assert_eq(%(<div class="box">inner</div>), w26_vc.tag.div(class: "box") { "inner" }, "W27 tag.div block fallback")
assert_eq(%(<div class="empty"></div>), w26_vc.tag.div(class: "empty"), "W27 tag.div nil content")

# 12b2. Wave 28: DateHelper#time_tag & TextHelper#truncate & dom_id negative cache
assert_eq(nil, ActionView::Helpers::DateHelper.instance_method(:time_tag).source_location, "W28 DateHelper#time_tag installed as C")
assert_eq(nil, ActionView::Helpers::TextHelper.instance_method(:truncate).source_location, "W28 TextHelper#truncate installed as C")
w28_utc = Time.utc(2026, 12, 16, 15, 30, 45)
w28_twz = ActiveSupport::TimeZone["America/Sao_Paulo"].local(2026, 12, 16, 12, 30, 45)
assert_eq(%(<time datetime="2026-12-16T15:30:45Z">now</time>), w26_vc.time_tag(w28_utc, "now"), "W28 time_tag UTC Time")
assert_eq(%(<time datetime="2026-12-16T12:30:45-03:00" title="ts">&lt;2m&gt;</time>), w26_vc.time_tag(w28_twz, "<2m>", title: "ts"), "W28 time_tag TWZ + attrs order + escape")
assert_eq(%(<time datetime="2026-12-16T15:30:45Z" class="t"><b>ok</b></time>), w26_vc.time_tag(w28_utc, "<b>ok</b>".html_safe, class: "t"), "W28 time_tag html_safe body")
assert_eq(%(<time datetime="custom">now</time>), w26_vc.time_tag(w28_utc, "now", datetime: "custom"), "W28 time_tag custom datetime fallback")
assert_eq(%(<time datetime="2026-12-16T15:30:45Z">blk</time>), I18n.with_locale(:en) { w26_vc.time_tag(w28_utc) { "blk" } }, "W28 time_tag block fallback")

assert_eq(nil, w26_vc.truncate(nil), "W28 truncate nil")
assert_eq("hello &lt;b&gt;", w26_vc.truncate("hello <b>", length: 20), "W28 truncate short ASCII escapes")
assert_eq("hello <b>", w26_vc.truncate("hello <b>", length: 20, escape: false), "W28 truncate short ASCII escape:false")
assert_eq("hello w...", w26_vc.truncate("hello world long text", length: 10), "W28 truncate long ASCII")
assert_eq("a&amp;b--", w26_vc.truncate("a&bdefgh", length: 5, omission: "--"), "W28 truncate custom omission + escape")
assert_eq("Ação...", w26_vc.truncate("Ação rápida de teste", length: 7), "W28 truncate UTF-8 multibyte")
assert_eq("Ação rápida", w26_vc.truncate("Ação rápida", length: 20), "W28 truncate short UTF-8")
assert_eq("hello...", w26_vc.truncate("hello world again", length: 10, separator: " "), "W28 truncate separator fallback")
assert_eq("hello w...more", w26_vc.truncate("hello world long", length: 10) { "more" }, "W28 truncate block fallback")
W28Poro = Struct.new(:id) do
  extend ActiveModel::Naming
  include ActiveModel::Conversion
  def persisted?; true; end
end
2.times { assert_eq("w28_poro_7", w26_vc.dom_id(W28Poro.new(7)), "W28 dom_id PORO negative cache parity") }

# 12c. Fused SQLite3Adapter#select / #internal_exec_query & QueryCache#cache_sql + AR_TK_DATE / AR_TK_JSON
ActiveRecord::Base.connection.create_table :w27_records, force: true do |t|
  t.string :name
  t.integer :score
  t.float :ratio
  t.boolean :active
  t.date :due_on
  t.json :tags
end
class W27Record < ActiveRecord::Base
  self.table_name = "w27_records"
end
w27_a = W27Record.create!(name: "alpha", score: 10, ratio: 1.5, active: true, due_on: Date.new(2024, 2, 29), tags: ["ruby", "fast"])
w27_b = W27Record.create!(name: "beta", score: 20, ratio: 2.5, active: false, due_on: Date.new(2025, 12, 31), tags: [])
w27_c = W27Record.create!(name: "gamma", score: 30, ratio: nil, active: nil, due_on: nil, tags: { "k" => 1 })
ActiveRecord::Base.connection.execute("INSERT INTO w27_records (name, due_on, tags) VALUES ('bad_date', '2025-02-30', '[\"a\\\"b\"]')")

assert_eq(nil, ActiveRecord::ConnectionAdapters::SQLite3Adapter.instance_method(:select).source_location, "W27 DatabaseStatements#select installed as C")
assert_eq(nil, ActiveRecord::ConnectionAdapters::SQLite3Adapter.instance_method(:internal_exec_query).source_location, "W27 DatabaseStatements#internal_exec_query installed as C")
assert_eq(nil, ActiveRecord::ConnectionAdapters::SQLite3Adapter.instance_method(:cache_sql).source_location, "W27 QueryCache#cache_sql installed as C")

# Warm prepared statements once
W27Record.where(name: "alpha", score: 10, active: true).to_a
W27Record.where(id: [w27_a.id, w27_b.id]).order(:id).to_a
W27Record.count

# Verify fused SELECT + QueryCache hit/miss + RuntimeRegistry stats exact parity
ActiveRecord::RuntimeRegistry.reset
w27_conn = ActiveRecord::Base.lease_connection
ActiveRecord::Base.cache do
  r1 = W27Record.where(name: "alpha", score: 10, active: true).to_a
  r2 = W27Record.where(name: "alpha", score: 10, active: true).to_a # cache HIT
  assert_eq([w27_a.id], r1.map(&:id), "W27 fused select QueryAttribute binds")
  assert_eq([w27_a.id], r2.map(&:id), "W27 QueryCache HIT parity")

  # AR_TK_DATE & AR_TK_JSON fast deserialization (via LazyAttributeSet + IC)
  all_recs = W27Record.order(:id).to_a
  assert_eq(Date.new(2024, 2, 29), all_recs[0].due_on, "W27 AR_TK_DATE leap year")
  assert_eq(["ruby", "fast"], all_recs[0].tags, "W27 AR_TK_JSON string array")
  assert_eq(Date.new(2025, 12, 31), all_recs[1].due_on, "W27 AR_TK_DATE standard date")
  assert_eq([], all_recs[1].tags, "W27 AR_TK_JSON empty array")
  assert_eq(nil, all_recs[2].due_on, "W27 AR_TK_DATE nil")
  assert_eq({ "k" => 1 }, all_recs[2].tags, "W27 AR_TK_JSON hash fallback")
  assert_eq(nil, all_recs[3].due_on, "W27 AR_TK_DATE invalid calendar date returns nil")
  assert_eq(['a"b'], all_recs[3].tags, "W27 AR_TK_JSON escaped string array fallback")

  # QueryCache invalidation on write!
  W27Record.create!(name: "delta", score: 40, active: true)
  c_after = W27Record.count
  assert_eq(5, c_after, "W27 QueryCache invalidated after INSERT")
end
w27_stats = ActiveRecord::RuntimeRegistry.stats
assert_true(w27_stats.queries_count >= 5, "W27 RuntimeRegistry queries_count incremented (#{w27_stats.queries_count})")
assert_true(w27_stats.cached_queries_count >= 1, "W27 RuntimeRegistry cached_queries_count incremented (#{w27_stats.cached_queries_count})")
assert_true(w27_stats.sql_runtime > 0.0, "W27 RuntimeRegistry sql_runtime positive")

# Verify 1-arg EventObject sql.active_record subscriber (Wave 28 SQL_NOTIF_EVENT_OBJ fastpath!)
w28_ev_list = []
w28_ev_sub = ActiveSupport::Notifications.subscribe("sql.active_record") { |ev| w28_ev_list << ev }
w28_tp_leaks = 0
w28_tp = TracePoint.new(:call) do |t|
  k = "#{t.defined_class}##{t.method_id}"
  w28_tp_leaks += 1 if k.include?("AbstractAdapter#log") || k.include?("with_raw_connection") || k.include?("QueryCache::Store#compute_if_absent")
end
begin
  W27Record.where(name: "alpha").to_a # ensure statement prepared
  w28_ev_list.clear
  w28_tp.enable do
    ActiveRecord::Base.cache do
      W27Record.where(name: "alpha").to_a
      W27Record.where(name: "alpha").to_a
    end
  end
ensure
  ActiveSupport::Notifications.unsubscribe(w28_ev_sub)
end
assert_eq(0, w28_tp_leaks, "W28 EventObject sql.active_record hits fused C path with 0 Rails log/QC Ruby calls")
assert_eq(2, w28_ev_list.size, "W28 EventObject subscriber receives miss + cached hit")
assert_eq("sql.active_record", w28_ev_list[0].name, "W28 EventObject event.name")
assert_true(w28_ev_list[0].duration >= 0.0 && w28_ev_list[0].cpu_time >= 0.0, "W28 EventObject duration & cpu_time")
assert_true(w28_ev_list[0].allocations >= 0 && w28_ev_list[0].gc_time >= 0.0, "W28 EventObject allocations & gc_time")
assert_eq(1, w28_ev_list[0].payload[:row_count], "W28 EventObject miss row_count")
assert_eq(true, w28_ev_list[1].payload[:cached], "W28 EventObject hit cached flag")
assert_eq(1, w28_ev_list[1].payload[:row_count], "W28 EventObject hit row_count")
assert_eq(["alpha"], w28_ev_list[1].payload[:type_casted_binds].call, "W28 EventObject hit lazy type_casted_binds proc")

# Verify Wave 29 combined EventObject + Timed + MonotonicTimed + unrelated regex subscriber on sql.active_record!
w29_ev_events = []
w29_timed_events = []
w29_mono_events = []
w29_re_hits = 0
w29_sub_re = ActiveSupport::Notifications.subscribe(/\Arender_(?:template|layout)\.action_view\z/) { |_ev| w29_re_hits += 1 }
w29_sub_ev = ActiveSupport::Notifications.subscribe("sql.active_record") { |ev| w29_ev_events << ev }
w29_sub_tm = ActiveSupport::Notifications.subscribe("sql.active_record") { |n, s, f, id, p| w29_timed_events << [n, s, f, id, p] }
w29_sub_mn = ActiveSupport::Notifications.monotonic_subscribe("sql.active_record") { |n, s, f, id, p| w29_mono_events << [n, s, f, id, p] }
w29_tp_leaks = 0
w29_tp = TracePoint.new(:call) do |t|
  k = "#{t.defined_class}##{t.method_id}"
  w29_tp_leaks += 1 if k.include?("AbstractAdapter#log") || k.include?("with_raw_connection") || k.include?("QueryCache::Store#compute_if_absent")
end
begin
  W27Record.where(name: "alpha").to_a # warm prepared stmt & @all_listeners_for
  w29_ev_events.clear
  w29_timed_events.clear
  w29_mono_events.clear
  w29_tp.enable do
    ActiveRecord::Base.cache do
      W27Record.where(name: "alpha").to_a
      W27Record.where(name: "alpha").to_a
    end
  end
ensure
  ActiveSupport::Notifications.unsubscribe(w29_sub_re)
  ActiveSupport::Notifications.unsubscribe(w29_sub_ev)
  ActiveSupport::Notifications.unsubscribe(w29_sub_tm)
  ActiveSupport::Notifications.unsubscribe(w29_sub_mn)
end
assert_eq(0, w29_re_hits, "W29 unrelated regex subscriber not triggered by sql.active_record")
assert_eq(0, w29_tp_leaks, "W29 combined regex+EventObject+Timed+MonotonicTimed hits fused C path with 0 Rails log/QC calls")
assert_eq(2, w29_ev_events.size, "W29 EventObject receives miss + cached hit")
assert_eq(2, w29_timed_events.size, "W29 Timed 5-arg receives miss + cached hit")
assert_eq(2, w29_mono_events.size, "W29 MonotonicTimed 5-arg receives miss + cached hit")
assert_true(w29_timed_events[0][1].is_a?(Time) && w29_timed_events[0][2].is_a?(Time) && w29_timed_events[0][2] >= w29_timed_events[0][1], "W29 Timed start/finish are Time objects with finish >= start")
assert_true(w29_mono_events[0][1].is_a?(Float) && w29_mono_events[0][2].is_a?(Float) && w29_mono_events[0][2] >= w29_mono_events[0][1], "W29 MonotonicTimed start/finish are Floats")
assert_true(w29_ev_events[0].payload.equal?(w29_timed_events[0][4]) && w29_ev_events[0].payload.equal?(w29_mono_events[0][4]), "W29 EventObject/Timed/MonotonicTimed share exact payload Hash on miss")
assert_true(w29_ev_events[1].payload.equal?(w29_timed_events[1][4]) && w29_ev_events[1].payload[:cached] == true, "W29 cached hit shares exact payload Hash with cached:true")
assert_eq(1, w29_timed_events[0][4][:row_count], "W29 Timed miss row_count == 1")
assert_eq(1, w29_timed_events[1][4][:row_count], "W29 Timed hit row_count == 1")

# Verify SQL syntax error raises ActiveRecord::StatementInvalid cleanly (falls back to Rails error translation)
w27_sql_err = false
begin
  w27_conn.select_all("SELECT * FROM nonexistent_w27_table_xyz")
rescue ActiveRecord::StatementInvalid => e
  w27_sql_err = e.message.include?("nonexistent_w27_table_xyz")
end
assert_true(w27_sql_err, "W27 fused select error translates cleanly to ActiveRecord::StatementInvalid")

# Verify ActiveSupport.parse_json_times = true falls back cleanly on AR_TK_JSON
prev_pjt = ActiveSupport.parse_json_times
prev_tz = Time.zone
begin
  Time.zone = "UTC"
  ActiveSupport.parse_json_times = true
  W27Record.create!(name: "iso_json", tags: ["2026-12-16T10:00:00Z"])
  rec_iso = W27Record.find_by!(name: "iso_json")
  assert_true(rec_iso.tags[0].is_a?(Time), "W27 AR_TK_JSON honors ActiveSupport.parse_json_times=true")
ensure
  ActiveSupport.parse_json_times = prev_pjt
  Time.zone = prev_tz
end

# 10g. GC.compact stress across all Wave 15 / 23 / 24 / 25 / 26 / 27 caches!
if GC.respond_to?(:verify_compaction_references)
  GC.verify_compaction_references(expand_heap: true, toward: :empty)
  assert_eq("cards", "card".pluralize, "Inflector survives GC.compact")
  assert_eq(:w15_children, W15Parent._reflect_on_association(:w15_children)&.name, "Reflection cache survives GC.compact")
  p_after = W15Parent.includes(:w15_children).first
  assert_eq(true, p_after.w15_children.size >= 1, "Preloader & Association survive GC.compact")
  assert_eq(Date.new(2026, 12, 15), RubunW15Dummy.w23_in_tz_to_date(Time.utc(2026, 12, 16, 1, 30, 0), "America/Sao_Paulo"), "W23 TZ cache survives GC.compact")
  assert_eq("16/12/2026", RubunW23ViewBase.new.render_dmy(Date.new(2026, 12, 16)), "W23 localize cache survives GC.compact")
  Time.zone = "America/Sao_Paulo"
  assert_eq(ActiveSupport::TimeWithZone, 75.minutes.ago.class, "W25 Duration/TWZ caches survive GC.compact")
  assert_eq({ minutes: 75 }, 75.minutes.parts, "W25 DUR_PARTS_CACHE15 survives GC.compact")
  assert_eq("/slugs/alpha-1/items/42?a=1&b=2#top", w26_vc.w26_constrained_item_path("alpha-1", 42, b: 2, a: 1, anchor: "top"), "W26 URL plan & ctx caches survive GC.compact")
  assert_eq("result_w15_parent_#{w26_loaded.id}", w26_vc.dom_id(w26_loaded, :result), "W26 dom_id cache survives GC.compact")
  assert_eq("<option selected=\"selected\" value=\"a\">a</option>", w26_vc.options_for_select(["a"], "a"), "W26 options_for_select survives GC.compact")
  assert_eq(true, ActionController::AllowBrowser::BrowserBlocker.new(make_bb_req.call(ua_chrome100), versions: :modern).blocked?, "W26 BrowserBlocker cache survives GC.compact")
  assert_eq("/slugs/alpha-1/items/42", w26_vc.w26_constrained_item_path(slug: "alpha-1", id: 42), "W27 kwarg route survives GC.compact")
  assert_eq(%(<div class="card">ok</div>), w26_vc.tag.div("ok", class: "card"), "W27 tag.div survives GC.compact")
  assert_eq(%(<time datetime="2026-12-16T15:30:45Z">ok</time>), w26_vc.time_tag(w28_utc, "ok"), "W28 time_tag survives GC.compact")
  assert_eq("Ação...", w26_vc.truncate("Ação rápida de teste", length: 7), "W28 truncate survives GC.compact")
  assert_eq(Date.new(2024, 2, 29), W27Record.find_by!(name: "alpha").due_on, "W27 fused select + AR_TK_DATE survive GC.compact")
end

# Wave 28 CACHED_AR_LOGGER watchpoint deopt:
# 1) INFO logger must hit fused C path (0 AbstractAdapter#log calls & 0 SQL log lines)
# 2) ActiveRecord::Base.logger= DEBUG must invalidate CACHED_AR_LOGGER and log SQL
# 3) Switching back to INFO must resume fused C path!
w28_prev_logger = ActiveRecord::Base.logger
w28_info_io = StringIO.new
w28_dbg_io = StringIO.new
begin
  w28_info = ActiveSupport::Logger.new(w28_info_io)
  w28_info.level = Logger::INFO
  ActiveRecord::Base.logger = w28_info
  W27Record.where(name: "alpha").to_a # warm CACHED_AR_LOGGER
  w28_log_calls = 0
  w28_tp2 = TracePoint.new(:call) do |t|
    k = "#{t.defined_class}##{t.method_id}"
    w28_log_calls += 1 if k.include?("AbstractAdapter#log") || k.include?("ActiveRecord::Base.logger")
  end
  w28_tp2.enable { W27Record.where(name: "alpha").to_a }
  assert_eq(0, w28_log_calls, "W28 INFO logger hits fused C path with 0 AbstractAdapter#log calls")
  assert_eq("", w28_info_io.string, "W28 INFO logger emits 0 SQL debug lines")

  w28_dbg = ActiveSupport::Logger.new(w28_dbg_io)
  w28_dbg.level = Logger::DEBUG
  ActiveRecord::Base.logger = w28_dbg
  W27Record.where(name: "alpha").to_a
  assert_true(w28_dbg_io.string.include?("w27_records"), "W28 ActiveRecord::Base.logger= DEBUG invalidates CACHED_AR_LOGGER and logs SQL")

  ActiveRecord::Base.logger = w28_info
  w28_log_calls2 = 0
  w28_tp3 = TracePoint.new(:call) do |t|
    w28_log_calls2 += 1 if "#{t.defined_class}##{t.method_id}".include?("AbstractAdapter#log")
  end
  w28_tp3.enable { W27Record.where(name: "alpha").to_a }
  assert_eq(0, w28_log_calls2, "W28 restoring INFO logger resumes fused C path")
ensure
  ActiveRecord::Base.logger = w28_prev_logger
end

# Wave 26 watchpoint deopt: monkey-patch option_value_selected? -> must deopt cleanly!
orig_ovs = ActionView::Helpers::FormOptionsHelper.instance_method(:option_value_selected?)
begin
  ActionView::Helpers::FormOptionsHelper.define_method(:option_value_selected?) { |val, _sel| val == "b" }
  assert_eq(
    "<option value=\"a\">a</option>\n<option selected=\"selected\" disabled=\"disabled\" value=\"b\">b</option>",
    w26_vc.options_for_select(["a", "b"], nil),
    "W26 options_for_select watchpoint deopt on option_value_selected?"
  )
ensure
  ActionView::Helpers::FormOptionsHelper.define_method(:option_value_selected?, orig_ovs)
end

# 9f. Watchpoint deopt tests (run LAST because they intentionally monkey-patch!)
# Monkey-patch DateAndTime::Zones#in_time_zone & I18n::Backend::Base#localize -> must deopt cleanly!
orig_itz = DateAndTime::Zones.instance_method(:in_time_zone)
begin
  DateAndTime::Zones.define_method(:in_time_zone) { |*_a| Struct.new(:to_date).new(Date.new(1999, 1, 1)) }
  assert_eq(Date.new(1999, 1, 1), RubunW15Dummy.w23_in_tz_to_date(Time.utc(2026, 12, 16), "UTC"), "W23 in_time_zone watchpoint deopt")
ensure
  DateAndTime::Zones.define_method(:in_time_zone, orig_itz)
end

orig_loc = I18n::Backend::Base.instance_method(:localize)
begin
  I18n::Backend::Base.define_method(:localize) { |*_a| "PATCHED_LOC" }
  assert_eq("PATCHED_LOC", RubunW15Dummy.w23_i18n_l_dmy(Date.new(2026, 12, 16)), "W23 I18n.l watchpoint deopt")
ensure
  I18n::Backend::Base.define_method(:localize, orig_loc)
end
# Monkey-patch caller_locations on singleton of RubunW15Dummy -> must deopt cleanly!
FakeLoc = Struct.new(:path, :lineno, :label)
RubunW15Dummy.define_singleton_method(:caller_locations) do |*|
  [FakeLoc.new("/mock/app/test.rb", 42, "mock")]
end
assert_eq(["/mock/app/test.rb", 42, "mock"], RubunW15Dummy.find_caller_matching("/mock/"), "Stage2 caller_locations watchpoint deopt")

# Wave 47 plain-Rails regression: sort_by (tuple/Array keys, Fixnum, String), index_by, tap override without Roundhouse stubs
w47_pairs = [[1, "b"], [2, "a"], [2, "c"], [1, "a"]]
w47_got = RubunW15Dummy.w47_plain_rails_blocks(w47_pairs, [1, 2, 3], { a: 10, b: 20 })
assert_eq([[2, "a"], [2, "c"], [1, "a"], [1, "b"]], w47_got[0], "W47 plain Rails sort_by tuple/Array keys")
assert_eq([2, 2, 1, 1], w47_got[1].map(&:first), "W47 plain Rails sort_by Fixnum keys")
assert_eq(["a", "a", "b", "c"], w47_got[2].map(&:last), "W47 plain Rails sort_by String keys")
assert_eq({ "b" => [1, "b"], "a" => [1, "a"], "c" => [2, "c"] }, w47_got[3], "W47 plain Rails index_by")
assert_eq(12, w47_got[4], "W47 plain Rails sum")
assert_eq(16, w47_got[5], "W47 plain Rails reduce")
assert_eq({ a: 11, b: 21 }, w47_got[6], "W47 plain Rails transform_values")
assert_eq("XY", w47_got[7], "W47 plain Rails tap + then")
w47_tap_cls = Class.new { def tap; :custom_tap; end }
assert_eq(:custom_tap, RubunW15Dummy.w47_custom_tap(w47_tap_cls.new), "W47 tap subclass override respected")

# Wave 48 plain-Rails regression: _kwfast + outer-span nested inlined block + Rank 0 IDs without Roundhouse stubs
assert_eq(["r=4", "r=6", "r=8"], RubunW15Dummy.w48_plain_rails_kw_and_span([1, 2, 3], "r"), "W48 plain Rails _kwfast + outer-span nested loop")
assert_eq("v=15", RubunW15Dummy.w48_kw_helper(2, 3, mult: 3), "W48 plain Rails _kwfast direct call with optional pos")

yjit_on = defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?
puts "Wave 15 tests (yjit=#{yjit_on}): #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
