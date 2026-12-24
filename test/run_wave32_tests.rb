# frozen_string_literal: true
# Waves 32-36 Generic Runtime, Direct C SQLite & AOT Compiler Regression Suite
#
# Verifies 100% behavioral parity, GC safety, and fallback correctness for:
#   1. Standalone ActiveSupport helpers & String#blank?/present?/squish/truncate
#   2. Dir.chdir-safe cached Rails.root / Rails.public_path
#   3. Rails::MemoryStore zero-Marshal cloner, O(1) immutable fastpath (Date/Data/frozen Hash),
#      mutation isolation, Time.now stub safety, and read_multi
#   4. ActionView::ViewHelpers & ActionController::AuthenticityToken fastpaths
#   5. ActiveSupport::Notifications.{listening?, publish}
#   6. Db.escape_int/escape_string, SqliteAdapter.escape_value, Relation#escape_list (1 & 2 args)
#   7. Wave 34 Direct C SQLite + SIMD LIKE + lock-free column_value + 80-col GC.stress test
#      + custom Ruby define_function fallback
#   8. Wave 35 AOT compiler: nested inlined blocks (with cold else fallback mutating outer
#      inlined block locals), fused Array#to_h, const-array .include?, zero-alloc view streaming
#   9. Wave 36 AOT & runtime: zero-alloc case String/Sym/Fixnum dispatch, Data.new(k: v)
#      positional rewrite, generic Array#sort_by fast comparator (zero double-yield on fallback),
#      and generic deterministic linear String#scan matcher + UTF-8 /i soundness

require "rbconfig"
require "date"
require "time"
require "tmpdir"
require "fileutils"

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

def assert_raises(exc_cls, msg = "")
  yield
  $failed += 1
  warn "FAIL: #{msg} (expected #{exc_cls}, raised nothing)"
rescue exc_cls
  $passed += 1
rescue Exception => e
  $failed += 1
  warn "FAIL: #{msg} (expected #{exc_cls}, got #{e.class}: #{e.message})"
end

# ── Generic standalone runtime test doubles ──────────────────────────────────
module ::Rails
  class AppPath
    def initialize(base)
      @base = base
    end

    def to_s = @base

    def join(*parts)
      AppPath.new(File.join(@base, *parts.map(&:to_s)))
    end
  end

  def self.root = AppPath.new(Dir.pwd)
  def self.public_path = root.join("public")

  class MemoryStore
    SHARD_COUNT = 4
    MAX_ENTRIES_PER_SHARD = 1024

    def initialize
      @shards = Array.new(SHARD_COUNT) { {} }
      @mutexes = Array.new(SHARD_COUNT) { Mutex.new }
    end

    def monotonic_now = Time.now.to_f
    def shard_of(k) = k.empty? ? 0 : (((k.getbyte(k.bytesize - 1) * 31) + k.getbyte(k.bytesize / 2)) % SHARD_COUNT)
    def expired?(entry) = !entry[1].nil? && monotonic_now >= entry[1]

    def live_encoded_after_expiry_recheck(s, k)
      @mutexes[s].synchronize do
        entry = @shards[s][k]
        return nil if entry.nil?
        if expired?(entry)
          @shards[s].delete(k)
          nil
        else
          entry[0]
        end
      end
    end

    def store_in_shard(bucket, key, entry)
      bucket[key] = entry
    end
    private :store_in_shard

    def decode(encoded)
      encoded.is_a?(String) ? encoded.dup : Marshal.load(encoded[0])
    end

    def read(key, opts = {})
      k = key.to_s
      s = shard_of(k)
      entry = @shards[s][k]
      return nil if entry.nil?
      encoded = expired?(entry) ? live_encoded_after_expiry_recheck(s, k) : entry[0]
      encoded.nil? ? nil : decode(encoded)
    end

    def write(key, value, opts = {})
      expires_at = opts[:expires_in] ? monotonic_now + opts[:expires_in].to_f : nil
      encoded = value.is_a?(String) ? value.dup.freeze : [Marshal.dump(value)]
      k = key.to_s
      s = shard_of(k)
      @mutexes[s].synchronize { store_in_shard(@shards[s], k, [encoded, expires_at]) }
      value
    end

    def read_multi(*names)
      out = {}
      names.each do |name|
        v = read(name)
        out[name] = v unless v.nil?
      end
      out
    end
  end
end

module ::ActiveSupport
  def self.blank?(v)
    return true if v.nil? || v == false
    return v.match?(/\A[[:space:]]*\z/) if v.is_a?(String)
    v.respond_to?(:empty?) ? !!v.empty? : false
  end

  def self.present?(v) = !blank?(v)
  def self.presence(v) = present?(v) ? v : nil
  def self.squish(s) = s.to_s.strip.gsub(/[[:space:]]+/, " ")

  def self.truncate(s, length, omission = "...", separator = nil)
    str = s.to_s
    return str if str.length <= length
    om = omission || "..."
    stop = [length - om.length, 0].max
    "#{str[0, stop]}#{om}"
  end

  class TimeZoneData
    attr_reader :name
    def initialize(name, transitions, offsets, initial_offset, rule, dsts)
      @name = name
      @transitions = transitions
      @offsets = offsets
      @initial_offset = initial_offset
      @rule = rule
      @dsts = dsts
    end

    def offset_at(epoch)
      return @initial_offset if @transitions.empty? || epoch < @transitions[0]
      return @offsets[-1] if epoch >= @transitions[-1]
      lo = 0; hi = @transitions.length - 1
      while lo < hi
        mid = (lo + hi + 1) / 2
        if @transitions[mid] <= epoch then lo = mid else hi = mid - 1 end
      end
      @offsets[lo]
    end
  end

  DEFAULT_ZONE = [TimeZoneData.new("UTC", [], [], 0, [], [])]

  def self.present_in_zone(t, data)
    off = data.offset_at(t.to_i)
    res = Time.at(t.to_i, t.nsec, :nsec).getlocal(off)
    res.instance_variable_set(:@__rh_zone, data)
    res
  end

  def self.resolve_zone_local(data, y, mo, d, h, mi, s, nsec)
    guess = Time.utc(y, mo, d, h, mi, s).to_i
    epoch = guess - data.offset_at(guess - data.offset_at(guess))
    present_in_zone(Time.at(epoch, nsec, :nsec), data)
  end

  class TimeZone
    attr_reader :name
    def initialize(name, data)
      @name = name
      @data = data
    end
    def local(*args)
      t = Time.utc(*args)
      ActiveSupport.resolve_zone_local(@data, t.year, t.month, t.day, t.hour, t.min, t.sec, t.nsec)
    end
  end

  module Notifications
    SUBSCRIBERS = []
    @__rubun_test_notif_stock = true

    class Subscriber
      attr_reader :pattern, :listener, :monotonic
      def initialize(pattern, listener, monotonic = false)
        @pattern = pattern; @listener = listener; @monotonic = monotonic
      end
      def matches?(name) = @pattern === name
      def notify(name, start, finish, wall, payload)
        if @monotonic
          @listener.call(name, start, finish, nil, payload)
        elsif @listener.arity == 1
          @listener.call(Event.new(name, Time.at(wall + start), Time.at(wall + finish), nil, payload, finish - start))
        else
          @listener.call(name, Time.at(wall + start), Time.at(wall + finish), nil, payload)
        end
        nil
      end
    end

    class Event
      attr_reader :name, :time, :end, :transaction_id, :payload, :span, :cpu_time, :gc_time
      def initialize(name, start, ending, transaction_id, payload, span = nil, cpu_time = 0.0, gc_time = 0.0)
        @name = name; @time = start; @end = ending; @transaction_id = transaction_id
        @payload = payload; @span = span.to_f; @cpu_time = cpu_time; @gc_time = gc_time
      end
      def duration = @span * 1000.0
    end

    class LazySqlPayload < Hash
      def initialize(raw_sql = nil)
        super()
        @__rh_raw_sql = raw_sql
        @__rh_binds_pending = true
      end
      def initialize_copy(orig)
        super
        @__rh_raw_sql = orig.instance_variable_get(:@__rh_raw_sql)
        @__rh_binds_pending = orig.instance_variable_get(:@__rh_binds_pending)
      end
      def __rh_materialize_hash
        return self unless @__rh_binds_pending
        @__rh_binds_pending = false
        Hash.instance_method(:[]=).bind_call(self, :binds, [])
        self
      end
      private :__rh_materialize_hash
      def [](k)
        if k == :binds && @__rh_binds_pending
          @__rh_binds_pending = false
          Hash.instance_method(:[]=).bind_call(self, :binds, [])
          return []
        end
        super
      end
      def []=(k, v)
        @__rh_binds_pending = false if k == :binds
        super
      end
      alias store []=
      def fetch(k, *a, &b) = (k == :binds && @__rh_binds_pending) ? self[:binds] : super
      def dig(k, *r) = (k == :binds && @__rh_binds_pending) ? (r.empty? ? self[:binds] : self[:binds].dig(*r)) : super
      def slice(*ks) = __rh_materialize_hash.slice(*ks)
      def except(*ks) = Hash.instance_method(:except).bind_call(self, *ks)
      def values_at(*ks) = __rh_materialize_hash.values_at(*ks)
      def fetch_values(*ks, &b) = __rh_materialize_hash.fetch_values(*ks, &b)
      def assoc(k) = super
      def delete(k, &b) = super
      def to_h = Hash.instance_method(:to_h).bind_call(__rh_materialize_hash)
    end

    def self.listening?(name) = SUBSCRIBERS.any? { |s| s.matches?(name) }
    def self.publish(name, started, finished, payload)
      wall = Time.now.to_f - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      SUBSCRIBERS.dup.each { |s| s.notify(name, started, finished, wall, payload) if s.matches?(name) }
      nil
    end
    def self.sql(statement, spent = 0.0) = nil
  end

  module IsolatedExecutionState
    def self.[](key)
      bucket_for(key)[key.to_s]
    end
    def self.[]=(key, value)
      bucket_for(key)[key.to_s] = value
    end
    def self.bucket_for(key)
      bucket(key.is_a?(Symbol) ? "sym" : "str")
    end
    def self.bucket(kind)
      buckets = state
      found = buckets[kind]
      return found unless found.nil?
      fresh = {}
      buckets[kind] = fresh
      fresh
    end
    def self.state
      current = Thread.current[:active_support_isolated_execution_state]
      return current unless current.nil?
      fresh = {}
      Thread.current[:active_support_isolated_execution_state] = fresh
      fresh
    end
  end
end

class ::String
  def blank? = ActiveSupport.blank?(self)
  def present? = !blank?
  def presence = present? ? self : nil
  def squish = ActiveSupport.squish(self)
  def squish!
    replace(squish)
  end
  def truncate(length, omission: "...") = ActiveSupport.truncate(self, length, omission)
end

class ::SafeString < ::String; end unless defined?(::SafeString)

module ::ActionView
  module ViewHelpers
    ESCAPE_MAP = { "&" => "&amp;", "<" => "&lt;", ">" => "&gt;", '"' => "&quot;", "'" => "&#39;" }.freeze
    def self.html_escape(s)
      return s if s.is_a?(::SafeString)
      s.to_s.gsub(/[&<>"']/, ESCAPE_MAP)
    end
    def self.attr_escape(s)
      escaped = html_escape(s)
      return escaped unless escaped.include?("\"")
      escaped.gsub("\"", "&quot;")
    end
    def self.h(s) = html_escape(s)
    def self.tag_attr(name, val)
      return "" if val.nil? || val == false
      return " #{name}=\"#{name}\"" if val == true
      " #{name}=\"#{html_escape(val)}\""
    end
  end
end

module ::ActionController
  module AuthenticityToken
    def self.action_path(action)
      s = action.to_s.split(/[?#]/, 2).first || ""
      s.sub(%r{\Ahttps?://[^/]+}i, "")
    end

    def self.xor(a, b)
      ab = a.bytes
      bb = b.bytes
      ab.each_with_index.map { |x, i| (x ^ bb[i]).chr }.join.b
    end
  end
end

module ::Db
  STMT_CACHE_CAP = 64
  def self.escape_int(v) = v.to_i.to_s
  def self.escape_string(s) = "'#{s.to_s.gsub("'", "''")}'"
  def self.escape_bool_opt(b) = b ? "1" : "0"
  def self.dbh=(conn)
    @dbh = conn
  end
  def self.current_dbh = @dbh
  def self.own_qcache = nil
  def self.sql_instrumenting? = false
  def self.begin_snapshot(_conn) = nil
  def self.open_statements(conn)
    h = conn.instance_variable_get(:@rh_open)
    return h unless h.nil?
    h = {}.compare_by_identity
    conn.instance_variable_set(:@rh_open, h)
    h
  end
  def self.prepare_plain(sql)
    conn = current_dbh
    cache = conn.instance_variable_get(:@rh_stmt_cache)
    stmt = cache[sql] || (cache[sql] = conn.prepare(sql))
    open = open_statements(conn)
    h = { stmt: stmt, row: nil, cached: true, capture: nil, open: open, sql: sql }
    open[stmt] = h
    h
  end
  def self.prepare_marked(marked)
    binds = ActiveRecord::Relation.lift_binds(marked)
    h = prepare_plain(binds[0])
    i = 2
    while i < binds.length
      if binds[i] == "i"
        bind_int(h, i / 2, binds[i + 1].to_i)
      else
        bind_text(h, i / 2, binds[i + 1])
      end
      i += 2
    end
    h
  end
  def self.bind_int(h, idx, val) = h[:stmt].bind_param(idx, val)
  def self.bind_text(h, idx, val) = h[:stmt].bind_param(idx, val)
  def self.release_handle(h)
    stmt = h[:stmt]
    h[:open].delete(stmt)
    stmt.reset!
    stmt.clear_bindings! if stmt.respond_to?(:clear_bindings!)
  end
end

module ::SqliteAdapter
  def self.quote_column_name(c) = "\"#{c.to_s.gsub('"', '""')}\""
  def self.escape_value(v)
    case v
    when nil then "NULL"
    when Integer then v.to_s
    when true then "1"
    when false then "0"
    when String then Db.escape_string(v)
    else v.to_s
    end
  end
end

module ::ActiveRecord
  def self.adapter = SqliteAdapter
  class Relation
    def self.lift_binds(marked)
      marked
    end
    def escape_list(vals, separator = ", ")
      vals.map { |v| ActiveRecord.adapter.escape_value(v) }.join(separator)
    end
  end
end

# ── Compile Wave 35 + Wave 36 AOT test fixture ───────────────────────────────
Dir.mktmpdir("rubun_w32_test_") do |tmp|
  src_file = File.join(tmp, "w35_fixture.rb")
  bundle_file = File.join(tmp, "w35_fixture.#{RbConfig::CONFIG["DLEXT"]}")

  # Deliberately omit frozen_string_literal to test Wave 36 zero-alloc `case` on mutable-string files!
  File.write(src_file, <<~'RUBY')
    module W35Fixture
      Point = Data.define(:x, :y, :label)
      CustomInitData = Data.define(:x, :y) do
        def initialize(x:, y:)
          super(x: x * 10, y: y * 10)
        end
      end

      class PlainKwClass
        attr_reader :a, :b
        def initialize(a:, b:)
          @a = a
          @b = b
        end
      end

      URL_RE = /https:\/\/example\.org\/(?<org>[\w.-]+)\/(?<proj>[\w.-]+)\/issues\/(?<num>\d+)(?!\d)/i.freeze

      # 1. Nested inlined blocks (2 & 3 levels) + outer block-local mutation in cold fallback
      def self.nested_sum(matrix)
        total = 0
        matrix.each do |row|
          row_acc = 0
          row.each do |cell|
            row_acc += cell
            total += cell
          end
          total += row_acc
        end
        total
      end

      class CustomEach
        def initialize(items)
          @items = items
        end
        def each(&blk)
          @items.each(&blk)
        end
      end

      def self.nested_with_fallback(outer_arr)
        out = []
        outer_arr.each do |pair|
          prefix = pair[0]
          inner = pair[1]
          seen = 0
          inner.each do |x|
            seen += 1
            out << "#{prefix}:#{x}:#{seen}"
          end
          out << "done:#{prefix}:#{seen}"
        end
        out
      end

      # 2. Fused Array#to_h
      def self.build_map(arr)
        arr.to_h { |x| [x.to_s, x * 2] }
      end

      def self.build_map_bad(arr)
        arr.to_h { |x| x }
      end

      # 3. Const-array .include?
      def self.is_stage?(s)
        %w[queue working human wait].include?(s)
      end

      def self.is_sym_stage?(s)
        %i[alpha beta gamma].include?(s)
      end

      def self.is_code?(n)
        [200, 201, 204, 304].include?(n)
      end

      # 4. Zero-alloc view streaming
      def self.render_items_into(io, items)
        io << "<ul>".freeze
        items.each do |item|
          io << "<li data-id=\"#{item[:id]}\">"
          io << ActionView::ViewHelpers.html_escape(item[:title].to_s)
          io << "</li>\n"
        end
        io << "</ul>".freeze
        io
      end

      def self.render_interp_order(io, a, b)
        io << "X:#{a}:#{b}:Y"
        io
      end

      # 5. Wave 36 zero-alloc `case` String/Symbol/Fixnum
      def self.dispatch_col(name)
        case name
        when "id" then 1
        when "title" then 2
        when "status" then 3
        when "owner" then 4
        else 0
        end
      end

      def self.dispatch_sym(k)
        case k
        when :open then "O"
        when :closed then "C"
        else "?"
        end
      end

      def self.dispatch_int(n)
        case n
        when 10 then :ten
        when 20 then :twenty
        else :other
        end
      end

      # 6. Wave 36 Data.new(k1: v1, ...) positional rewrite
      def self.make_point(l, y, x)
        Point.new(label: l, y: y, x: x)
      end

      def self.make_custom_data(x, y)
        CustomInitData.new(y: y, x: x)
      end

      def self.make_plain_kw(a, b)
        PlainKwClass.new(b: b, a: a)
      end

      def self.make_point_bad_kw(x, y)
        Point.new(x: x, y: y)
      end

      # 7. Wave 36 String#scan nobackref vs backref
      def self.scan_urls_no_backref(text)
        text.scan(URL_RE)
      end

      def self.scan_urls_with_backref(text)
        m = text.scan(URL_RE)
        [m, $~ ? $~[0] : nil]
      end

      # 8. Wave 37 ActiveSupport.blank? / present? / presence AOT direct inline
      def self.check_as_helpers(v)
        [ActiveSupport.blank?(v), ActiveSupport.present?(v), ActiveSupport.presence(v)]
      end

      # 9. Wave 41-6 String#encoding ==/!= Encoding::BINARY|UTF_8|US_ASCII inline
      def self.check_enc_fast(v)
        [
          v.encoding != ::Encoding::BINARY,
          v.encoding == ::Encoding::BINARY,
          v.encoding == ::Encoding::UTF_8,
          v.encoding != ::Encoding::US_ASCII
        ]
      end
    end
  RUBY

  require src_file
  ok = system(COMPILER, "compile", "--patch-bundle", "--bundle-name", "w35_fixture", "-o", bundle_file, src_file)
  raise "Failed compiling w35_fixture" unless ok

  # Optional sqlite3 gem check (for Wave 34 direct SQLite + SIMD LIKE tests)
  has_sqlite3 = begin
    require "sqlite3"
    true
  rescue LoadError
    false
  end

  require bundle_file
  patched = Rubun.activate_aot!
  assert_true(patched > 0, "Rubun.activate_aot! patched > 0 methods (got #{patched})")

  # ── 1. ActiveSupport & String standalone fastpaths ─────────────────────────
  assert_eq(true, "".blank?, "empty String#blank?")
  assert_eq(true, " \t\r\n\u00A0\u3000 ".blank?, "UTF-8 whitespace String#blank?")
  assert_eq(false, "  hi  ".blank?, "non-blank String#blank?")
  assert_eq("hi", "hi".presence, "String#presence")
  assert_eq(nil, "   ".presence, "blank String#presence")
  assert_eq("a b c", "  a \t\n b   c ".squish, "String#squish")
  s_mut = +"  foo   bar  "
  assert_eq("foo bar", s_mut.squish!, "String#squish!")
  assert_eq("foo bar", s_mut, "String#squish! mutated")
  assert_raises(FrozenError, "frozen String#squish!") { "  foo  ".freeze.squish! }
  assert_eq("hello...", "hello world".truncate(8), "String#truncate")
  assert_eq(true, ActiveSupport.blank?(nil), "AS.blank?(nil)")
  assert_eq(true, ActiveSupport.blank?([]), "AS.blank?([])")
  assert_eq(false, ActiveSupport.blank?([1]), "AS.blank?([1])")
  assert_eq("x", ActiveSupport.presence("x"), "AS.presence")

  # ── 2. Dir.chdir-safe Rails.root cache ─────────────────────────────────────
  orig_pwd = Dir.pwd
  assert_eq(orig_pwd, Rails.root.to_s, "Rails.root initial")
  assert_eq(File.join(orig_pwd, "app"), Rails.root.join("app").to_s, "Rails.root.join")
  Dir.chdir(tmp) do
    real_tmp = Dir.pwd
    assert_eq(real_tmp, Rails.root.to_s, "Rails.root updated after Dir.chdir")
    assert_eq(File.join(real_tmp, "public"), Rails.public_path.to_s, "Rails.public_path updated after Dir.chdir")
  end
  assert_eq(orig_pwd, Rails.root.to_s, "Rails.root restored after Dir.chdir block")

  # ── 3. Rails::MemoryStore zero-Marshal cloner & O(1) immutable fastpath ────
  ms = Rails::MemoryStore.new
  arr = [+"hello", { "k" => [1, 2] }]
  ms.write("mut", arr)
  arr[0] << "!"
  arr[1]["k"] << 3
  got = ms.read("mut")
  assert_eq(["hello", { "k" => [1, 2] }], got, "MemoryStore write isolation")
  got[0] << "mutated"
  got[1]["k"] << 99
  assert_eq(["hello", { "k" => [1, 2] }], ms.read("mut"), "MemoryStore read isolation")

  # Deeply immutable entry (Data + Date + frozen String + frozen Hash + frozen Array)
  imm_pt = W35Fixture::Point.new(x: 1, y: Date.new(2026, 12, 23), label: "ok".freeze)
  imm_val = { a: [imm_pt, "frozen".freeze].freeze }.freeze
  ms.write("imm", imm_val)
  r1 = ms.read("imm")
  r2 = ms.read("imm")
  assert_eq(imm_val, r1, "MemoryStore immutable value equality")
  assert_true(r1.equal?(r2), "MemoryStore O(1) immutable returns identical object")

  # Hash with default_proc / default / compare_by_identity fallback
  h_def = Hash.new(42)
  h_def[:a] = 1
  ms.write("hdef", h_def)
  got_hdef = ms.read("hdef")
  assert_eq(1, got_hdef[:a], "MemoryStore hash with default key")
  assert_eq(42, got_hdef[:missing], "MemoryStore hash with default fallback")

  # read_multi
  rm = ms.read_multi("mut", "imm", "missing_key")
  assert_eq(["mut", "imm"], rm.keys.sort.reverse, "MemoryStore read_multi keys")
  assert_eq(imm_val, rm["imm"], "MemoryStore read_multi imm val")

  # ── 4. ViewHelpers & AuthenticityToken ─────────────────────────────────────
  assert_eq("a &lt;b&gt; &amp; &quot;c&quot; &#39;d&#39;", ActionView::ViewHelpers.html_escape(%(a <b> & "c" 'd')), "VH.html_escape")
  assert_eq(' data-id="42"', ActionView::ViewHelpers.tag_attr("data-id", 42), "VH.tag_attr")
  assert_eq("", ActionView::ViewHelpers.tag_attr("disabled", false), "VH.tag_attr false")
  assert_eq("/cards/1", ActionController::AuthenticityToken.action_path("https://example.com/cards/1?x=1#top"), "AT.action_path")
  assert_eq("\x07\x07\x07".b, ActionController::AuthenticityToken.xor("\x05\x06\x04".b, "\x02\x01\x03".b), "AT.xor")

  # ── 5. Db / SqliteAdapter / Relation#escape_list (1 & 2 args) ──────────────
  rel = ActiveRecord::Relation.new
  assert_eq("1, 'a''b', NULL, 1, 0", rel.escape_list([1, "a'b", nil, true, false]), "Relation#escape_list 1-arg")
  assert_eq("1,2,3", rel.escape_list([1, 2, 3], ","), "Relation#escape_list 2-arg")
  assert_eq("", rel.escape_list([]), "Relation#escape_list empty")

  # ── 6. Wave 35 AOT Compiler Tests ──────────────────────────────────────────
  assert_eq(42, W35Fixture.nested_sum([[1, 2, 3], [4, 5, 6]]), "W35 nested inlined blocks")
  assert_eq(
    ["a:1:1", "a:2:2", "done:a:2", "b:9:1", "done:b:1"],
    W35Fixture.nested_with_fallback([["a", W35Fixture::CustomEach.new([1, 2])], ["b", [9]]]),
    "W35 nested inlined block with cold else fallback mutating outer inlined block local"
  )

  assert_eq({ "1" => 2, "3" => 6 }, W35Fixture.build_map([1, 3]), "W35 fused Array#to_h")
  assert_raises(TypeError, "W35 Array#to_h non-pair raises TypeError") { W35Fixture.build_map_bad([1]) }

  assert_eq(true, W35Fixture.is_stage?("working"), "W35 %w.include? hit")
  assert_eq(false, W35Fixture.is_stage?("other"), "W35 %w.include? miss")
  assert_eq(true, W35Fixture.is_stage?("queue".b), "W35 %w.include? ASCII-8BIT fallback")
  eq_obj = Object.new
  def eq_obj.to_str = "x"
  def eq_obj.==(other) = other == "human"
  assert_eq(true, W35Fixture.is_stage?(eq_obj), "W35 %w.include? custom == fallback")
  assert_eq(true, W35Fixture.is_sym_stage?(:beta), "W35 %i.include? hit")
  assert_eq(false, W35Fixture.is_sym_stage?(:nope), "W35 %i.include? miss")
  assert_eq(true, W35Fixture.is_code?(204), "W35 int[].include? hit")
  assert_eq(false, W35Fixture.is_code?(500), "W35 int[].include? miss")

  buf = +""
  W35Fixture.render_items_into(buf, [{ id: 7, title: "<script>&\"x\"" }, { id: 8, title: "ok" }])
  assert_eq(%(<ul><li data-id="7">&lt;script&gt;&amp;&quot;x&quot;</li>\n<li data-id="8">ok</li>\n</ul>), buf, "W35 streaming view")
  # Verify custom non-String IO fallback
  custom_io = []
  W35Fixture.render_items_into(custom_io, [{ id: 1, title: "hi" }])
  assert_eq(%(<ul><li data-id="1">hi</li>\n</ul>), custom_io.join, "W35 streaming view custom IO fallback")
  # Verify evaluation order of side-effecting `to_s` before a raising interpolation
  order_log = []
  a_obj = Object.new
  a_obj.define_singleton_method(:to_s) { order_log << :a_tos; "A" }
  b_obj = Object.new
  b_obj.define_singleton_method(:to_s) { order_log << :b_tos; raise "boom" }
  assert_raises(RuntimeError, "W35 interp exception") { W35Fixture.render_interp_order(+"", a_obj, b_obj) }
  assert_eq([:a_tos, :b_tos], order_log, "W35 interp exact left-to-right to_s order")

  # ── 7. Wave 36 AOT & Runtime Tests ─────────────────────────────────────────
  assert_eq(1, W35Fixture.dispatch_col("id"), "W36 case String hit 1")
  assert_eq(4, W35Fixture.dispatch_col("owner"), "W36 case String hit 4")
  assert_eq(0, W35Fixture.dispatch_col("missing"), "W36 case String miss")
  assert_eq(2, W35Fixture.dispatch_col("title".b), "W36 case String binary fallback")
  assert_eq("C", W35Fixture.dispatch_sym(:closed), "W36 case Symbol hit")
  assert_eq(:twenty, W35Fixture.dispatch_int(20), "W36 case Fixnum hit")
  # Verify zero per-call String allocations in dispatch_col loop (even without frozen_string_literal!)
  # Without W36-1, 1000 iterations would allocate 4,000 Strings for the 4 `when` literals.
  owner_key = "owner".freeze
  10.times { W35Fixture.dispatch_col(owner_key) }
  a0 = GC.stat(:total_allocated_objects)
  i = 0
  while i < 10
    W35Fixture.dispatch_col(owner_key)
    i += 1
  end
  a1 = GC.stat(:total_allocated_objects)
  i = 0
  while i < 1000
    W35Fixture.dispatch_col(owner_key)
    i += 1
  end
  a2 = GC.stat(:total_allocated_objects)
  assert_eq(a1 - a0, a2 - a1, "W36 case String allocates 0 objects/call (10 vs 1000 iters: #{a1 - a0} vs #{a2 - a1})")

  # Data.new(k1: v1, ...) positional rewrite
  pt = W35Fixture.make_point("hi", 2, 1)
  assert_eq(W35Fixture::Point.new(1, 2, "hi"), pt, "W36 Data.new kw reordered positional")
  cd = W35Fixture.make_custom_data(3, 4)
  assert_eq(W35Fixture::CustomInitData.new(x: 3, y: 4), cd, "W36 Data subclass custom initialize preserved")
  assert_eq([30, 40], [cd.x, cd.y], "W36 Data custom initialize logic ran")
  pk = W35Fixture.make_plain_kw("aa", "bb")
  assert_eq(["aa", "bb"], [pk.a, pk.b], "W36 non-Data kw class fallback")
  assert_raises(ArgumentError, "W36 Data.new missing kw raises ArgumentError") { W35Fixture.make_point_bad_kw(1, 2) }

  # Array#sort_by fast comparator
  assert_eq([1, 2, 3, 4], [3, 1, 4, 2].sort_by { |x| x }, "W36 sort_by Fixnum")
  assert_eq(["a", "b", "c"], ["c", "a", "b"].sort_by { |x| x }, "W36 sort_by String")
  t1 = Time.utc(2026, 1, 1); t2 = Time.utc(2026, 6, 1); t3 = Time.utc(2026, 3, 1)
  assert_eq([t1, t3, t2], [t2, t1, t3].sort_by { |x| x }, "W36 sort_by Time")
  tuples = [[2, "b", t1], [1, "z", t2], [2, "a", t3]]
  assert_eq([[1, "z", t2], [2, "a", t3], [2, "b", t1]], tuples.sort_by { |x| x }, "W36 sort_by Tuple")
  nested_tuples = [[[2, "b"], t2, 10], [[1, "z"], t3, 20], [[2, "a"], t1, 5], [[2, "a"], t1, 3]]
  assert_eq(
    [[[1, "z"], t3, 20], [[2, "a"], t1, 3], [[2, "a"], t1, 5], [[2, "b"], t2, 10]],
    nested_tuples.sort_by { |x| x },
    "W38 sort_by 2-level nested tuple with Time"
  )
  # Verify fallback on heterogeneous/nil keys NEVER double-yields the block!
  yield_cnt = 0
  custom_cmp = Class.new do
    include Comparable
    attr_reader :v
    def initialize(v) = @v = v
    def <=>(o) = @v <=> o.v
  end
  sorted_custom = [3, 1, 2].sort_by { |x| yield_cnt += 1; custom_cmp.new(x) }
  assert_eq([1, 2, 3], sorted_custom, "W36 sort_by custom Comparable fallback")
  assert_eq(3, yield_cnt, "W36 sort_by fallback yields block exactly once per element (no double-yield)")
  assert_raises(ArgumentError, "W36 sort_by mixed incomparable raises ArgumentError") { [1, "a"].sort_by { |x| x } }

  # Deterministic linear String#scan matcher + UTF-8 /i soundness
  sample_txt = "see https://example.org/acme/web-app/issues/42 and HTTPS://EXAMPLE.ORG/foo.bar/api_2/issues/999!"
  expected_scan = [["acme", "web-app", "42"], ["foo.bar", "api_2", "999"]]
  assert_eq(expected_scan, W35Fixture.scan_urls_no_backref(sample_txt), "W36 scan_urls_no_backref matches")
  assert_eq([], W35Fixture.scan_urls_no_backref("no links here"), "W36 scan_urls_no_backref miss")
  res_br, last_br = W35Fixture.scan_urls_with_backref(sample_txt)
  assert_eq(expected_scan, res_br, "W36 scan_urls_with_backref matches")
  assert_eq("HTTPS://EXAMPLE.ORG/foo.bar/api_2/issues/999", last_br, "W36 scan_urls_with_backref sets $~")
  # Unicode /i soundness: Kelvin sign U+212A matches 'k' and Long-S U+017F matches 's' under /i
  assert_eq(["http\u017F://example.org/a/b/issues/7"], "http\u017F://example.org/a/b/issues/7".scan(/https:\/\/example\.org\/\w+\/\w+\/issues\/\d+/i), "W36 UTF-8 long-s /i soundness")
  assert_eq(["\u212Aey"], "\u212Aey".scan(/key/i), "W36 UTF-8 Kelvin /i soundness")

  # Wave 37: /x extended regex block-form scan anchor prefilter + $~ reset + positive match
  ext_re = /
    https:\/\/example\.org\/   # host comment with ) inside
    (?<slug>[a-z0-9_-]+)
  /ix.freeze
  "abc" =~ /abc/
  seen_ext = []
  ret_miss = "nothing relevant here".scan(ext_re) { |m| seen_ext << m }
  assert_eq("nothing relevant here", ret_miss, "W37 /x block scan miss returns self")
  assert_eq([], seen_ext, "W37 /x block scan miss yields 0 times")
  assert_eq(nil, $~, "W37 /x block scan miss clears $~")
  assert_eq(["my-slug"], "visit https://example.org/my-slug now".to_enum(:scan, ext_re).map { Regexp.last_match[:slug] }, "W37 /x to_enum(:scan) hit")

  # Wave 37: ActiveSupport.blank? / present? / presence AOT inline
  assert_eq([true, false, nil], W35Fixture.check_as_helpers("   "), "W37 AS inline blank")
  assert_eq([false, true, "ok"], W35Fixture.check_as_helpers("ok"), "W37 AS inline present")
  assert_eq([true, false, nil], W35Fixture.check_as_helpers(nil), "W37 AS inline nil")

  # Wave 37: MemoryStore round-trip of Data containing unfrozen Time (direct Data alloc + fast Time dup)
  t_utc = Time.utc(2026, 12, 24, 3, 4, 5, 123456)
  t_off = Time.new(2026, 12, 24, 0, 4, 5, "-03:00")
  data_time = W35Fixture::Point.new(x: t_utc, y: t_off, label: "ts".freeze)
  ms.write("dt", data_time)
  got_dt = ms.read("dt")
  assert_eq(data_time, got_dt, "W37 MemoryStore Data+Time equality")
  assert_true(got_dt.frozen?, "W37 MemoryStore Data is frozen")
  assert_true(got_dt.x.utc?, "W37 MemoryStore Time preserves utc?")
  assert_eq(-10800, got_dt.y.utc_offset, "W37 MemoryStore Time preserves utc_offset")
  assert_true(!got_dt.x.equal?(t_utc), "W37 MemoryStore Time is mutation-isolated copy")

  # ── 8. Wave 34 Direct C SQLite + SIMD LIKE + 80-col GC.stress ──────────────
  if has_sqlite3
    db = SQLite3::Database.new(":memory:")
    # SIMD LIKE parity: case-insensitive ASCII, UTF-8, ESCAPE, NULL
    assert_eq([[1]], db.execute("SELECT 'Hello World' LIKE '%world'"), "W34 SIMD LIKE CI match")
    assert_eq([[0]], db.execute("SELECT 'Hello World' LIKE '%xyz'"), "W34 SIMD LIKE miss")
    assert_eq([[1]], db.execute("SELECT 'café' LIKE 'CAF_'"), "W34 SIMD LIKE UTF-8 _ wildcard")
    assert_eq([[1]], db.execute("SELECT '100%' LIKE '100!%' ESCAPE '!'"), "W34 SIMD LIKE ESCAPE")
    assert_eq([[nil]], db.execute("SELECT NULL LIKE '%a%'"), "W34 SIMD LIKE NULL")

    # 80-column query under GC.stress = true (tests full GC rooting across >64 columns!)
    cols_def = (1..80).map { |i| "c#{i} TEXT" }.join(", ")
    db.execute("CREATE TABLE wide80 (#{cols_def})")
    vals = (1..80).map { |i| "'val_#{i}_long_string_payload'" }.join(", ")
    db.execute("INSERT INTO wide80 VALUES (#{vals})")
    begin
      GC.stress = true
      rows = db.execute("SELECT * FROM wide80")
      assert_eq(1, rows.size, "W34 80-col GC.stress row count")
      assert_eq(80, rows[0].size, "W34 80-col GC.stress col count")
      assert_eq("val_80_long_string_payload", rows[0][79], "W34 80-col GC.stress col 80 value")
    ensure
      GC.stress = false
    end

    # Custom Ruby define_function fallback safety
    db.define_function("my_double") { |x| x.to_i * 2 }
    assert_eq([[84]], db.execute("SELECT my_double(42)"), "W34 custom Ruby define_function fallback")

    # Wave 41-1: SQLite timestamp literal lifting in Db.prepare_plain & Db.prepare_marked
    db.execute("CREATE TABLE ts_events (id INTEGER PRIMARY KEY, kind TEXT, at TEXT)")
    db.execute("INSERT INTO ts_events VALUES (1, 'a', '2026-12-20 10:00:00'), (2, 'a', '2026-12-22 10:00:00'), (3, 'b', '2026-12-24 10:00:00')")
    db.instance_variable_set(:@rh_stmt_cache, {})
    db.instance_variable_set(:@rh_stmt_recent, {}.compare_by_identity)
    db.instance_variable_set(:@rh_open, {}.compare_by_identity)
    Db.dbh = db
    begin
      assert_eq(nil, Db.method(:prepare_plain).source_location, "W41 Db.prepare_plain C fastpath active")
      assert_eq(nil, Db.method(:prepare_marked).source_location, "W41 Db.prepare_marked C fastpath active")
      q1 = "SELECT id FROM ts_events WHERE at <= '2026-12-21 00:00:00.000000' ORDER BY id"
      q2 = "SELECT id FROM ts_events WHERE at <= '2026-12-23 00:00:00.000000' ORDER BY id"
      h1 = Db.prepare_plain(q1)
      rows1 = []; while (r = h1[:stmt].step); rows1 << r[0]; end
      stmt1 = h1[:stmt]
      Db.release_handle(h1)
      h2 = Db.prepare_plain(q2)
      rows2 = []; while (r = h2[:stmt].step); rows2 << r[0]; end
      stmt2 = h2[:stmt]
      Db.release_handle(h2)
      assert_eq([1], rows1, "W41 prepare_plain lifted ts query 1 result")
      assert_eq([1, 2], rows2, "W41 prepare_plain lifted ts query 2 result")
      assert_true(stmt1.equal?(stmt2), "W41 prepare_plain reuses cached SQLite3::Statement across timestamps")
      assert_eq(q2, h2[:sql], "W41 prepare_plain preserves original SQL on handle[:sql]")

      # prepare_marked with mixed original ? binds + lifted timestamp literal
      orig_lift = ActiveRecord::Relation.method(:lift_binds)
      ActiveRecord::Relation.define_singleton_method(:lift_binds) do |m|
        m.is_a?(Array) ? m : orig_lift.call(m)
      end
      # Pass string so rubun_db_prepare_marked41 takes the fast path; encode payload via TLS
      m_payload = nil
      ActiveRecord::Relation.define_singleton_method(:lift_binds) { |_s| m_payload }
      m_payload = [
        "SELECT id FROM ts_events WHERE at <= '2026-12-22 12:00:00' AND kind = ? ORDER BY id",
        "SELECT id FROM ts_events WHERE at <= '2026-12-22 12:00:00' AND kind = 'a' ORDER BY id",
        "s", "a"
      ]
      hm1 = Db.prepare_marked("m1")
      mr1 = []; while (r = hm1[:stmt].step); mr1 << r[0]; end
      ms1 = hm1[:stmt]
      Db.release_handle(hm1)
      m_payload = [
        "SELECT id FROM ts_events WHERE at <= '2026-12-25 12:00:00' AND kind = ? ORDER BY id",
        "SELECT id FROM ts_events WHERE at <= '2026-12-25 12:00:00' AND kind = 'b' ORDER BY id",
        "s", "b"
      ]
      hm2 = Db.prepare_marked("m2")
      mr2 = []; while (r = hm2[:stmt].step); mr2 << r[0]; end
      ms2 = hm2[:stmt]
      Db.release_handle(hm2)
      assert_eq([1, 2], mr1, "W41 prepare_marked mixed ts + ? bind query 1")
      assert_eq([3], mr2, "W41 prepare_marked mixed ts + ? bind query 2")
      assert_true(ms1.equal?(ms2), "W41 prepare_marked reuses cached statement across ts + ? binds")

      # Safety: LIKE / AS / numbered ?1 must NOT lift timestamps!
      q_like = "SELECT id FROM ts_events WHERE at LIKE '2026-12-20 10:00:00'"
      hl = Db.prepare_plain(q_like)
      rl = []; while (r = hl[:stmt].step); rl << r[0]; end
      Db.release_handle(hl)
      assert_eq([1], rl, "W41 LIKE timestamp not corrupted")
      assert_true(db.instance_variable_get(:@rh_stmt_cache).key?(q_like), "W41 LIKE timestamp stays unlifted in cache")
    ensure
      db.instance_variable_get(:@rh_stmt_cache).each_value { |st| st.close unless st.closed? }
      Db.dbh = nil
    end
    db.close
  end

  # ── 9. Wave 37-39 Data.new + GC.compact + Array#sort_by + Notif SQL + TZ#local ──
  assert_eq(Array, Array.instance_method(:sort_by).owner, "W39 Array#sort_by actively installed on Array")
  assert_eq([], [].sort_by { |x| x }, "W39 sort_by empty")
  one_seen = 0
  assert_eq([42], [42].sort_by { |x| one_seen += 1; x }, "W39 sort_by single element")
  assert_eq(1, one_seen, "W39 sort_by single element yields once")
  assert_eq([1, 2], [2, 1].sort_by { |x| x }, "W39 sort_by 2 elements")
  assert_eq([1, 2, 3], [3, 1, 2].sort_by { |x| x }, "W39 sort_by 3 elements")
  sub_ary_cls = Class.new(Array)
  assert_eq([1, 2, 3], sub_ary_cls.new([3, 1, 2]).sort_by { |x| x }, "W39 sort_by Array subclass preserves block")
  assert_true([3, 1, 2].sort_by.is_a?(Enumerator), "W39 sort_by without block returns Enumerator")

  # Wave 39-1: ActiveSupport::Notifications.sql + LazySqlPayload lazy SQL normalization
  seen_events = []
  sub = ActiveSupport::Notifications::Subscriber.new("sql.active_record", ->(ev) { seen_events << ev })
  ActiveSupport::Notifications::SUBSCRIBERS << sub
  begin
    Thread.current[:__rh_sql_query_name] = "Widget Load"
    Thread.current[:__rh_sql_wildcard_cols] = '"widgets"."id", "widgets"."title"'
    Thread.current[:__rh_sql_wildcard_table] = "widgets"
    raw_q = 'SELECT "widgets"."id", "widgets"."title" FROM widgets WHERE "widgets"."id" IN (10, 20, -30) AND "widgets"."kind" = 7'
    ActiveSupport::Notifications.sql(raw_q, 0.0125)
    assert_eq(1, seen_events.size, "W39 Notifications.sql delivered event")
    ev = seen_events.last
    assert_eq("sql.active_record", ev.name, "W39 event name")
    assert_true((ev.duration - 12.5).abs < 0.01, "W39 event duration ms")
    assert_eq("Widget Load", ev.payload[:name], "W39 event payload :name from TLS")
    assert_eq(
      'SELECT "widgets".* FROM "widgets" WHERE "widgets"."id" IN (?, ?, ?) AND "widgets"."kind" = ?',
      ev.payload[:sql],
      "W39 LazySqlPayload normalized SQL on read"
    )
    # Test dup + COUNT(*) normalization + to_h materialization
    Thread.current[:__rh_sql_wildcard_cols] = nil
    Thread.current[:__rh_sql_wildcard_table] = nil
    ActiveSupport::Notifications.sql('SELECT COUNT(*) AS n FROM items WHERE "items"."board_id" = 99', 0.002)
    ev2 = seen_events.last
    dup_p = ev2.payload.dup
    assert_eq('SELECT COUNT(*) FROM "items" WHERE "items"."board_id" = ?', dup_p[:sql], "W39 dup preserves lazy SQL normalization")
    assert_eq('SELECT COUNT(*) FROM "items" WHERE "items"."board_id" = ?', ev2.payload.to_h[:sql], "W39 to_h normalizes SQL")
  ensure
    ActiveSupport::Notifications::SUBSCRIBERS.delete(sub)
    Thread.current[:__rh_sql_query_name] = nil
    Thread.current[:__rh_sql_wildcard_cols] = nil
    Thread.current[:__rh_sql_wildcard_table] = nil
  end

  # Wave 39-2: ActiveSupport::TimeZone#local & TimeZoneData#offset_at (fixed, UTC, DST gap, DST fold)
  tz_brt_data = ActiveSupport::TimeZoneData.new("America/Sao_Paulo", [0], [-10800], -10800, [], [false])
  tz_brt = ActiveSupport::TimeZone.new("America/Sao_Paulo", tz_brt_data)
  lt = tz_brt.local(2026, 12, 24)
  assert_eq(-10800, lt.utc_offset, "W39 TimeZone#local BRT utc_offset")
  assert_eq(Time.utc(2026, 12, 24, 3, 0, 0).to_i, lt.to_i, "W39 TimeZone#local BRT epoch")
  assert_eq(tz_brt_data, lt.instance_variable_get(:@__rh_zone), "W39 TimeZone#local sets @__rh_zone")
  # Synthetic DST transitions: spring forward at 2026-03-08 07:00 UTC (-5h -> -4h, 02:00..02:59 gap)
  # and fall back at 2026-11-01 06:00 UTC (-4h -> -5h, 01:00..01:59 repeated)
  t_spring = Time.utc(2026, 3, 8, 7, 0, 0).to_i
  t_fall   = Time.utc(2026, 11, 1, 6, 0, 0).to_i
  tz_dst_data = ActiveSupport::TimeZoneData.new("America/TestDST", [t_spring, t_fall], [-14400, -18000], -18000, [], [true, false])
  tz_dst = ActiveSupport::TimeZone.new("America/TestDST", tz_dst_data)
  gap_t = tz_dst.local(2026, 3, 8, 2, 30, 0)
  assert_eq(-14400, gap_t.utc_offset, "W39 TimeZone#local DST spring-forward gap offset")
  assert_eq(3, gap_t.hour, "W39 TimeZone#local DST spring-forward advances 02:30 -> 03:30")
  fold_t = tz_dst.local(2026, 11, 1, 1, 30, 0)
  assert_eq(-14400, fold_t.utc_offset, "W39 TimeZone#local DST fall-back prefers earlier (daylight) instant")

  if GC.respond_to?(:compact)
    pts = Array.new(200) { |i| W35Fixture.make_point("p#{i}", i + 1, i) }
    GC.compact
    assert_eq(200, pts.size, "W38 Data.new survives GC.compact")
    assert_eq(W35Fixture::Point.new(199, 200, "p199"), pts.last, "W38 Data.new fields intact after GC.compact")
  end

  # Wave 40-1: Snapshot-cached ActiveSupport::Notifications (Regexp subscriber + publish + dynamic subscribe/unsubscribe)
  re_hits = []
  inst_hits = []
  re_sub = ActiveSupport::Notifications::Subscriber.new(/\Arender_(?:template|layout)\.action_view\z/, ->(ev) { re_hits << ev.name }, false)
  ActiveSupport::Notifications::SUBSCRIBERS << re_sub
  begin
    assert_eq(true, ActiveSupport::Notifications.listening?("render_template.action_view"), "W40 Regexp subscriber matches render_template")
    assert_eq(false, ActiveSupport::Notifications.listening?("instantiation.active_record"), "W40 Regexp subscriber does not match instantiation")
    assert_eq(false, ActiveSupport::Notifications.listening?("instantiation.active_record"), "W40 cached negative lookup")
    ActiveSupport::Notifications.publish("render_template.action_view", 0.0, 0.01, { template: "ok" })
    ActiveSupport::Notifications.publish("instantiation.active_record", 0.0, 0.01, { record_count: 5 })
    assert_eq(["render_template.action_view"], re_hits, "W40 publish delivered to Regexp subscriber only")
    inst_sub = ActiveSupport::Notifications::Subscriber.new("instantiation.active_record", ->(ev) { inst_hits << ev.payload[:record_count] }, false)
    ActiveSupport::Notifications::SUBSCRIBERS << inst_sub
    assert_eq(true, ActiveSupport::Notifications.listening?("instantiation.active_record"), "W40 snapshot invalidates on dynamic subscribe")
    ActiveSupport::Notifications.publish("instantiation.active_record", 0.0, 0.01, { record_count: 42 })
    assert_eq([42], inst_hits, "W40 publish delivers after dynamic subscribe")
    ActiveSupport::Notifications::SUBSCRIBERS.delete(inst_sub)
    assert_eq(false, ActiveSupport::Notifications.listening?("instantiation.active_record"), "W40 snapshot invalidates on dynamic unsubscribe")
  ensure
    ActiveSupport::Notifications::SUBSCRIBERS.delete(re_sub)
  end

  # Wave 40-4: Zero-dispatch Time#utc? fast probe via MemoryStore & present_in_zone
  t_u = Time.utc(2026, 6, 15, 12, 0, 0)
  t_z0 = Time.new(2026, 6, 15, 12, 0, 0, "+00:00")
  t_m3 = Time.new(2026, 6, 15, 12, 0, 0, "-03:00")
  t_loc = Time.at(1781524800)
  ms40 = Rails::MemoryStore.new
  ms40.write("w40_times", [t_u, t_z0, t_m3, t_loc])
  rt_u, rt_z0, rt_m3, rt_loc = ms40.read("w40_times")
  assert_eq(true, rt_u.utc?, "W40 MemoryStore preserves Time.utc?")
  assert_eq(false, rt_z0.utc?, "W40 MemoryStore preserves +00:00 non-UTC")
  assert_eq(0, rt_z0.utc_offset, "W40 MemoryStore preserves +00:00 offset")
  assert_eq(false, rt_m3.utc?, "W40 MemoryStore preserves -03:00 non-UTC")
  assert_eq(-10800, rt_m3.utc_offset, "W40 MemoryStore preserves -03:00 offset")
  assert_eq(t_loc.utc?, rt_loc.utc?, "W40 MemoryStore preserves localtime utc?")

  # Wave 40-5: memchr rare-byte scan + non-ASCII ſ/K edge case
  re_url = /https:\/\/example\.com\/(?<org>[\w.-]+)\/(?<id>\d+)(?!\d)/i.freeze
  assert_eq([], ("sem links aqui — café " * 50).scan(re_url), "W40 memchr fast negative scan on non-ASCII")
  assert_eq([["acme", "42"], ["foo-bar", "99"]], "Veja HTTPS://Example.COM/acme/42 e https://example.com/foo-bar/99!".scan(re_url), "W40 memchr CI linear scan")
  assert_eq([["acme", "7"]], "http\u017f://example.com/acme/7".scan(re_url), "W40 U+017F case-fold falls back soundly to Onigmo")

  # Wave 40-6: Fast Array#uniq (empty, 1, small scalar, Fixnum > 8, encodings, block, subclass)
  assert_eq([], [].uniq, "W40 Array#uniq empty")
  assert_eq([99], [99].uniq, "W40 Array#uniq len 1")
  assert_eq(["alpha", "beta"], ["alpha", "beta"].uniq, "W40 Array#uniq len 2 distinct strings")
  assert_eq(["alpha"], ["alpha", "alpha"].uniq, "W40 Array#uniq len 2 dup strings")
  assert_eq(["a", "b", "c"], ["a", "b", "a", "c", "b"].uniq, "W40 Array#uniq len 5 strings")
  assert_eq([:x, nil, false, true, 1], [:x, nil, false, nil, true, 1, :x, false].uniq, "W40 Array#uniq mixed scalars len 8")
  big_ids = Array.new(500) { |i| (i * 17) % 31 }
  expected_ids = []
  big_ids.each { |x| expected_ids << x unless expected_ids.include?(x) }
  assert_eq(expected_ids, big_ids.uniq, "W40 Array#uniq pure Fixnum > 8")
  assert_eq(["a"], ["a".b, "a"].uniq, "W40 Array#uniq cross-encoding ASCII strings")
  assert_eq([1, 2], [1, 2, 3, 4].uniq { |x| x % 2 }, "W40 Array#uniq with block")
  sub_ary = Class.new(Array).new([1, 2, 1])
  assert_eq([1, 2], sub_ary.uniq, "W40 Array#uniq subclass")

  # Wave 40b: IsolatedExecutionState sym/str bucket separation + per-class Time#<=> epoch stability
  ActiveSupport::IsolatedExecutionState[:w40_k] = :sym_val
  ActiveSupport::IsolatedExecutionState["w40_k"] = "str_val"
  assert_eq(:sym_val, ActiveSupport::IsolatedExecutionState[:w40_k], "W40b IES symbol key")
  assert_eq("str_val", ActiveSupport::IsolatedExecutionState["w40_k"], "W40b IES string key isolated from symbol")
  ActiveSupport::IsolatedExecutionState[:w40_k] = nil
  assert_eq(nil, ActiveSupport::IsolatedExecutionState[:w40_k], "W40b IES clear symbol key")
  assert_eq("str_val", ActiveSupport::IsolatedExecutionState["w40_k"], "W40b IES string key untouched")
  # Defining <=> on an unrelated class must not break Time tuple sort_by
  Class.new { def <=>(o) = 0 }
  ts_a = Time.utc(2026, 1, 2, 0, 0, 0)
  ts_b = Time.utc(2026, 1, 1, 0, 0, 0)
  sorted_pairs = [[ts_a, 1], [ts_b, 2], [ts_b, 1]].sort_by { |x| x }
  assert_eq([[ts_b, 1], [ts_b, 2], [ts_a, 1]], sorted_pairs, "W40b Time tuple sort_by after unrelated <=>")
  # Wave 41: attr_escape + String#encoding inline comparison
  assert_eq("", ActionView::ViewHelpers.attr_escape(nil), "W41 attr_escape nil")
  assert_eq("42", ActionView::ViewHelpers.attr_escape(42), "W41 attr_escape Integer")
  clean_s = "hello-world"
  assert_true(ActionView::ViewHelpers.attr_escape(clean_s).equal?(clean_s), "W41 attr_escape clean String zero-alloc")
  assert_eq("a&quot;b&lt;c&gt;", ActionView::ViewHelpers.attr_escape('a"b<c>'), "W41 attr_escape plain String escapes quotes & HTML")
  safe_clean = SafeString.new("<b>ok</b>")
  assert_true(ActionView::ViewHelpers.attr_escape(safe_clean).equal?(safe_clean), "W41 attr_escape SafeString without quote zero-alloc")
  safe_q = SafeString.new('<a title="x">')
  assert_eq('<a title=&quot;x&quot;>', ActionView::ViewHelpers.attr_escape(safe_q), "W41 attr_escape SafeString escapes double quotes")

  assert_eq([true, false, true, true], W35Fixture.check_enc_fast("café".encode("UTF-8")), "W41 encoding inline UTF-8")
  assert_eq([false, true, false, true], W35Fixture.check_enc_fast("raw".b), "W41 encoding inline BINARY")
  assert_eq([true, false, false, false], W35Fixture.check_enc_fast("abc".encode("US-ASCII")), "W41 encoding inline US-ASCII")
  custom_enc_obj = Class.new { def encoding = Encoding::BINARY }.new
  assert_eq([false, true, false, true], W35Fixture.check_enc_fast(custom_enc_obj), "W41 encoding non-String fallback")
end

puts "Wave 32-36 suite: #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
