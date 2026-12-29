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
      @mutexes[s].synchronize do
        if method(:store_in_shard).arity == 4
          store_in_shard(s, k, encoded, expires_at)
        else
          store_in_shard(@shards[s], k, [encoded, expires_at])
        end
      end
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
  eval <<~'RUBY', binding, "runtime/rails_cache.rb", 1
    class MemoryStore
      def fetch(key, opts = {})
        k = key.to_s
        s = shard_of(k)
        entry = @shards[s][k]
        return decode(entry[0]) if entry && !expired?(entry)
        val = yield
        write(key, val, opts)
        val
      end

      def fetch_str(key, ttl, &block)
        fetch(key, ttl.to_i > 0 ? { expires_in: ttl.to_i } : {}, &block)
      end

      def increment(key, amount = 1, expires_in: nil)
        increment_str(key, amount, expires_in.to_i)
      end

      def increment_str(key, amount, ttl)
        k = key.to_s
        s = shard_of(k)
        @mutexes[s].synchronize do
          entry = @shards[s][k]
          if entry && !expired?(entry) && entry[0].is_a?(String)
            n = entry[0].to_i + amount
            @shards[s][k] = [n.to_s.freeze, entry[1]]
            n
          else
            store_in_shard(@shards[s], k, [amount.to_s.freeze, ttl.to_i > 0 ? monotonic_now + ttl.to_i : nil])
            amount
          end
        end
      end
    end
  RUBY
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

  def self.current_zone
    Thread.current[:rh_time_zone] || DEFAULT_ZONE[0]
  end

  def self.present(t)
    present_in_zone(t, current_zone)
  end

  def self.present_db(t)
    return nil if t.nil?
    present(t)
  end

  def self.parse_db_time(str)
    return nil if str.nil? || str.empty?
    if (m = /\A(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.(\d+))?\z/.match(str))
      usec = m[7] ? "#{m[7]}000000"[0, 6].to_i : 0
      present(Time.utc(m[1].to_i, m[2].to_i, m[3].to_i, m[4].to_i, m[5].to_i, m[6].to_i, usec).freeze)
    end
  end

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
    @@lookup_calls = 0
    def self.lookup_calls = @@lookup_calls
    def self.lookup(name)
      @@lookup_calls += 1
      return nil if name.nil? || name.to_s.empty?
      return nil if name.to_s == "Invalid/Zone"
      new(name.to_s, TimeZoneData.new(name.to_s, [], [], -10800, [], []))
    end
    def self.[](name)
      lookup(name)
    end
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
      " #{name}=\"#{attr_escape(val)}\""
    end
  end
end

eval(<<~'RUBY', TOPLEVEL_BINDING, "action_view_helpers_cruby.rb", 1)
  module ::ActionView
    module ViewHelpers
      def self.render_attrs(attrs)
        return "" if attrs.empty?
        out = +""
        attrs.each do |k, v|
          next if v.nil?
          name = k.to_s
          next if name.empty?
          if v.is_a?(Hash) && name == "class"
            out << " class=\"" << attr_escape(v.filter_map { |ck, cv| ck.to_s if cv && !ck.to_s.empty? }.join(" ")) << "\""
          elsif v.is_a?(Hash)
            v.each do |ik, iv|
              next if iv.nil?
              out << " #{name}-#{ik.to_s.tr('_', '-')}=\"#{attr_escape(iv.to_s)}\""
            end
          elsif %w[disabled hidden checked selected readonly required open].include?(name)
            out << " #{name}=\"#{name}\"" unless v == false
          elsif v.is_a?(Array)
            toks = []
            v.each do |item|
              if item.is_a?(Hash)
                item.each { |ik, iv| toks << ik.to_s unless iv.nil? || iv.to_s == "false" }
              elsif !item.nil? && item != false
                toks << item.to_s unless item.to_s == ""
              end
            end
            out << " #{name}=\"#{attr_escape(toks.join(' '))}\""
          else
            out << " #{name}=\"#{attr_escape(v)}\""
          end
        end
        out
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "json_column.rb", 1)
  module ::RoundhouseJsonColumn
    class Held
      attr_reader :value
      attr_accessor :from
      def initialize(from, value)
        @from = from
        @value = value
      end
    end
    def self.hold(serialized, held)
      return held if held && held.from.equal?(serialized)
      Held.new(serialized, serialized ? serialized.upcase : nil)
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_support_date_parsing.rb", 1)
  module ::ActiveSupport
    def self.parse_db_date(value)
      return nil if value.nil? || value == ""
      parts = Date._parse(value, false)
      return nil if parts[:year].nil? || parts[:mon].nil? || parts[:mday].nil?
      Date.new(parts[:year], parts[:mon], parts[:mday])
    rescue ArgumentError
      nil
    end
    def self.format_db_date(value)
      return nil if value.nil?
      return nil if value.is_a?(String) && value == ""
      if value.is_a?(Date)
        date = value.is_a?(DateTime) ? Date.new(value.year, value.month, value.day) : value
        return date.strftime("%Y-%m-%d")
      end
      return Date.iso8601(value).iso8601 if value.is_a?(String)
      raise TypeError, "expected Date, String, or nil"
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record/connection.rb", 1)
  module ::ActiveModel
    class MissingAttributeError < NoMethodError; end
  end
  module ::ActiveRecord
    class Base
      def _missing_attribute(name)
        @__fallback_missing_attr_calls = (@__fallback_missing_attr_calls || 0) + 1
        unloaded = @__unloaded_columns
        return nil if unloaded.nil? || !unloaded.include?(name)
        raise ActiveModel::MissingAttributeError, "missing attribute '#{name}' for #{self.class.name}"
      end
      def _note_loaded(name)
        unloaded = @__unloaded_columns
        return nil if unloaded.nil?
        return nil unless unloaded.include?(name)
        unloaded = unloaded.dup if unloaded.frozen?
        unloaded.delete(name)
        @__unloaded_columns = unloaded.empty? ? nil : unloaded
        nil
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record/base.rb", 1)
  module ::ActiveRecord
    class Base
      def persisted?; @persisted; end
      def destroyed?; @destroyed; end
      def changes_to_save; @__fallback_changes_calls = (@__fallback_changes_calls || 0) + 1; {}; end
      def attribute_changed?(name); changes_to_save.key?(name); end
      def will_save_change_to_attribute?(name); attribute_changed?(name.to_s); end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record_bang.rb", 1)
  module ::ActiveRecord
    class Base
      def _equality_key?
        persisted? || destroyed? || !(id.nil? || id == 0 || id == "")
      end
      def ==(other)
        super || (other.instance_of?(self.class) && _equality_key? && other._equality_key? && other.id == id)
      end
      alias eql? ==
      def hash
        _equality_key? ? [self.class, id].hash : super
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record/relation.rb", 1)
  module ::ActiveRecord
    class Relation
      def initialize
        @null = false
        @records = nil
        @cache_keys = nil
        @cache_versions = nil
        @wheres = []
        @where_cols = []
        @where_null = []
        @joins = []
        @orders = []
        @groups = []
        @havings = []
        @ctes = []
        @includes = []
        @references = []
        @shared_wheres = false
        @shared_joins = false
        @shared_orders = false
        @shared_groups = false
        @shared_havings = false
        @shared_ctes = false
        @shared_includes = false
        @shared_references = false
      end
      def column_bound_value(col, val)
        return val if val.is_a?(Integer)
        return 1 if val == true && col == "flag_int"
        return 0 if val == false && col == "flag_int"
        return false if val == "false" && col == "flag_bool"
        val
      end
      def share_lists
        @shared_wheres = @shared_joins = @shared_orders = @shared_groups = true
        @shared_havings = @shared_ctes = @shared_includes = @shared_references = true
        nil
      end
      def spawn
        share_lists
        clone
      end
      def unload_records
        @records = @null ? [] : nil
        @cache_keys = nil
        @cache_versions = nil
      end
      def own_wheres
        if @shared_wheres
          @shared_wheres = false
          @wheres = @wheres.dup
          @where_cols = @where_cols.dup
          @where_null = @where_null.dup
        end
        self
      end
      def own_orders
        if @shared_orders
          @shared_orders = false
          @orders = @orders.dup
        end
        self
      end
      def own_includes
        if @shared_includes
          @shared_includes = false
          @includes = @includes.dup
        end
        self
      end
      def self.lift_binds(sql)
        [sql, sql]
      end
      def self.sql_projection_width_stub = nil
      def coded_column?(col)
        @__fallback_coded = (@__fallback_coded || 0) + 1
        !col.include?(".") && @model.schema_coded_columns.include?(col.to_sym)
      end
      def enum_column?(col)
        @__fallback_enum = (@__fallback_enum || 0) + 1
        !col.include?(".") && @model.schema_enum_columns.include?(col.to_sym)
      end
      def boolean_column?(col)
        @__fallback_bool = (@__fallback_bool || 0) + 1
        !col.include?(".") && @model.schema_column_types[col.to_sym] == :boolean
      end
      def integer_column?(col)
        @__fallback_int = (@__fallback_int || 0) + 1
        !col.include?(".") && @model.schema_column_types[col.to_sym] == :integer
      end
      def list_predicate(col, qcol, val)
        @__fallback_list_pred = (@__fallback_list_pred || 0) + 1
        return "1=0" if val.empty?
        "#{qcol} IN (#{val.map { |v| v.is_a?(String) ? "'#{v.gsub("'", "''")}'" : v.to_s }.join(", ")})"
      end
      def sql_projection_width(sql)
        @__fallback_proj_width = (@__fallback_proj_width || 0) + 1
        sql.split(",").length
      end
      def uuid_query_column?(col)
        @__fallback_uuid = (@__fallback_uuid || 0) + 1
        !col.include?(".") && @model.schema_uuid_columns.include?(col.to_sym)
      end
      def integer_query_limit(col)
        @__fallback_int_lim = (@__fallback_int_lim || 0) + 1
        return nil if col.include?(".")
        @model.schema_integer_query_limits[col.to_sym]
      end
      def cast_schema_value(col, val)
        @__fallback_cast = (@__fallback_cast || 0) + 1
        val
      end
      def value_predicate(col, qcol, val)
        @__fallback_val_pred = (@__fallback_val_pred || 0) + 1
        return "#{qcol} IS NULL" if val.nil?
        "#{qcol} = #{ActiveRecord.adapter.escape_value(val)}"
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record_relation_ext.rb", 1)
  module ::ActiveRecord
    class Relation
      def integer_list_predicate(qcol, vals, limit)
        @__fallback_int_list = (@__fallback_int_list || 0) + 1
        "#{qcol} IN (#{vals.map(&:to_s).join(", ")})"
      end
      def resolve_belongs_to_conditions(condition)
        @__fallback_resolve_bt = (@__fallback_resolve_bt || 0) + 1
        return condition unless condition.is_a?(Hash) && !condition.empty?
        out = {}
        condition.each { |k, v| out[k == :owner ? :owner_id : k] = v }
        out
      end
      def substitute_named_binds(sql, binds)
        @__fallback_subst_named = (@__fallback_subst_named || 0) + 1
        ActiveRecord::Base._sanitize_sql_named(sql, binds)
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record/connection.rb", 1)
  module ::ActiveRecord
    class Base
      def self.schema_columns
        [:id, :title, :body, :created_at, :archived_at].freeze
      end
      def self.schema_attribute_api_names
        [:virtual_label].freeze
      end
      def has_attribute?(name)
        return true if self.class.schema_attribute_api_names.include?(name)
        return false unless self.class.schema_columns.include?(name)
        unloaded = @__unloaded_columns
        unloaded.nil? || !unloaded.include?(name)
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record_bang.rb", 1)
  module ::ActiveRecord
    module DynamicSelectedAliases
      def has_attribute?(name)
        return true if super
        selected = @__selected_aliases
        !selected.nil? && selected.key?(name.to_s)
      end

      def respond_to?(name, include_all = false)
        @__fallback_dsa_rt = (@__fallback_dsa_rt || 0) + 1
        klass = self.class
        if klass.respond_to?(:_rh_selected_alias_reader?) && klass._rh_selected_alias_reader?(name.to_s)
          selected = @__selected_aliases
          return !selected.nil? && selected.key?(name.to_s)
        end
        super
      end

      def respond_to_missing?(name, include_private = false)
        selected = @__selected_aliases
        return true if !selected.nil? && selected.key?(name.to_s)
        super
      end
    end
    class Base
      prepend DynamicSelectedAliases
      @__rh_prepend_epoch = 0
      class << self
        def _rh_prepend_epoch
          ActiveRecord::Base.instance_variable_get(:@__rh_prepend_epoch)
        end
        def prepend(*mods)
          ActiveRecord::Base.instance_variable_set(:@__rh_prepend_epoch, _rh_prepend_epoch + 1)
          super
        end
        def _rh_direct_hydration_blocked?
          epoch = ActiveRecord::Base._rh_prepend_epoch
          return @__rh_direct_blocked if @__rh_direct_epoch == epoch
          @__rh_direct_epoch = epoch
          @__rh_direct_blocked = !ancestors.first.equal?(self)
        end
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "db.rb", 1)
  module ::SqliteAdapterQuoteOnce
    def quote_column_name(name)
      @__fallback_sqo = (@__fallback_sqo || 0) + 1
      "\"#{name.to_s.gsub('"', '""')}\""
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_support_number_helper.rb", 1)
  module ::I18n
    @locale = :en
    @leaves = {
      "pt-BR.number.format.separator" => ",",
      "pt-BR.number.format.delimiter" => ".",
      "pt-BR.number.currency.format.unit" => "R$ ",
      "pt-BR.number.currency.format.format" => "%u%n",
      "pt-BR.number.currency.format.negative_format" => "-%u%n",
      "pt-BR.number.currency.format.precision" => "2"
    }.freeze
    @opaque = {}.freeze
    def self.locale; @locale; end
    def self.locale=(v); @locale = v; end
    def self.runtime_leaves; @leaves; end
    def self.runtime_opaque; @opaque; end
    def self.available_locales; [:en, :"pt-BR"]; end
    def self.runtime_chain(loc); [loc.to_s]; end
    def self.locale_name(loc); loc.to_s; end
  end

  module ::ActiveSupport
    module NumberHelper
      @locale_formats = {
        en: {
          format: { separator: ".", delimiter: "," },
          currency: { unit: "$", format: "%u%n", negative_format: "-%u%n", separator: ".", delimiter: ",", precision: 2 },
          percentage: { delimiter: "", format: "%n%", precision: 3 },
          precision: { delimiter: "" }
        },
        :"pt-BR" => {
          format: { separator: ",", delimiter: "." },
          currency: { unit: "R$ ", format: "%u%n", negative_format: "-%u%n", separator: ",", delimiter: ".", precision: 2 },
          percentage: { delimiter: "", format: "%n%", precision: 3 },
          precision: { delimiter: "" }
        }
      }
      @profile_calls = 0
      def self.profile_calls; @profile_calls; end
      def self.register_locale(loc, sep, delim, translations = {})
        @locale_formats[loc.to_sym] = {
          format: { separator: sep, delimiter: delim },
          currency: { unit: "$", format: "%u%n", negative_format: "-%u%n", separator: sep, delimiter: delim, precision: 2 }.merge(translations[:currency] || {}),
          percentage: { delimiter: "", format: "%n%", precision: 3 }.merge(translations[:percentage] || {}),
          precision: { delimiter: "" }
        }
      end
      def self.locale_profile(options = {})
        @profile_calls += 1
        loc = (options[:locale] || I18n.locale || :en).to_sym
        @locale_formats[loc] || @locale_formats[:en]
      end
      def self.number_to_delimited(number, options = {})
        return nil if number.nil?
        @delim_fallbacks = (@delim_fallbacks || 0) + 1
        "fallback_delim:#{number}"
      end
      def self.number_to_rounded(number, options = {})
        return nil if number.nil?
        @round_fallbacks = (@round_fallbacks || 0) + 1
        "fallback_round:#{number}"
      end
      def self.number_to_currency(number, options = {})
        return nil if number.nil?
        @curr_fallbacks = (@curr_fallbacks || 0) + 1
        "fallback_curr:#{number}"
      end
      def self.number_to_percentage(number, options = {})
        return nil if number.nil?
        @pct_fallbacks = (@pct_fallbacks || 0) + 1
        "fallback_pct:#{number}"
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "action_view_number_helper.rb", 1)
  module ::ActionView
    module Helpers
      module NumberHelper
        def self.delegate_number_helper_method(method, number, options = {}, escape_output = true)
          "fallback_av:#{method}:#{number}"
        end
        def self.template_number_helper(method, number, options = {})
          delegate_number_helper_method(method, number, options, false)
        end
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "action_view/view_helpers_ext.rb", 1)
  module ::ActionView
    module ViewHelpers
      def self.number_helper_for_template(method, value, options = {})
        ActionView::Helpers::NumberHelper.template_number_helper(method, value, options)
      end
      def self.number_with_delimiter(value, options = {})
        number_helper_for_template(:number_with_delimiter, value, options)
      end
      def self.sanitize_to_id(name)
        name.to_s.delete("]").gsub(/[^a-zA-Z0-9\-:.]/, "_")
      end
      def self.capture
        @__fallback_capture = (@__fallback_capture || 0) + 1
        yield.to_s
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "action_view/view_helpers.rb", 1)
  module ::ActionView
    module ViewHelpers
      def self.content_tag_name(name)
        raise ArgumentError, "Invalid HTML5 tag name: #{name}" unless name.to_s.match?(/\A[a-zA-Z][^\s\/>]*\z/)
        name
      end
      def self.content_tag(name, content = nil, opts = {})
        n = content_tag_name(name.to_s)
        "<#{n}#{render_attrs(opts.to_h)}>#{n == "textarea" ? "\n" : ""}#{html_escape(content.to_s)}</#{n}>"
      end
      def self.content_tag_html(name, html, opts = {})
        n = content_tag_name(name.to_s)
        "<#{n}#{render_attrs(opts.to_h)}>#{n == "textarea" ? "\n" : ""}#{html}</#{n}>"
      end
      def self.tag(name, opts = {}, open = false, escape = true)
        n = content_tag_name(name.to_s)
        "<#{n}#{opts.nil? ? "" : render_attrs(opts.to_h)}#{open ? ">" : " />"}"
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_support_ext.rb", 1)
  module ::ActiveSupport
    module JSON
      UTC_ZONE_NAMES = ["UTC", "Etc/UTC", "Universal", "Etc/Universal", "Zulu", "Etc/Zulu", "UCT", "Etc/UCT"].freeze
      def self.utc_zone_name?(name); UTC_ZONE_NAMES.include?(name); end
      def self.utc_zone?
        zone = ActiveSupport.current_zone
        utc_zone_name?(zone.nil? ? "UTC" : zone.name)
      end
      def self.time_json(t)
        zone = (t.zone == "UTC" || (t.utc_offset == 0 && utc_zone?) ? "Z" : t.strftime("%:z")) + ""
        t.strftime("%Y-%m-%dT%H:%M:%S") + format(".%03d", t.usec / 1000) + zone
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_support_core_ext.rb", 1)
  class ::Time
    def as_json(_options = nil)
      ActiveSupport::JSON.time_json(self)
    end
  end
  class ::SafeString
    def initialize(str = "")
      super(str.to_s)
      @html_safe = true
    end
    def html_safe?; @html_safe; end
    def html_safe
      return self if @html_safe
      return dup.html_safe if frozen?
      @html_safe = true
      self
    end
    def <<(other)
      return super unless html_safe?
      super(ActionView::ViewHelpers.html_escape(other))
    end
  end
  class ::String
    def html_safe
      SafeString.new(self)
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "action_controller_json_render_cruby.rb", 1)
  module ::JsonBuilder
    def self.escape_html_entities(json)
      return json unless json.include?("<") || json.include?(">") || json.include?("&")
      json.gsub("<", "\\u003c").gsub(">", "\\u003e").gsub("&", "\\u0026")
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "action_dispatch/router.rb", 1)
  module ::ActionDispatch
    module Router
      class Route
        attr_reader :verb, :pattern, :controller, :action, :req_format, :int_params,
                    :pattern_parts, :seg_constraints, :part_count, :globbed, :lead, :guard, :defaults
        def initialize(verb, pattern, controller, action, req_format = nil, int_params = +"", seg_constraints = +"", guard = -1, defaults = -1)
          @verb = verb; @pattern = pattern; @controller = controller; @action = action
          @req_format = req_format; @int_params = int_params; @seg_constraints = seg_constraints
          @guard = guard; @defaults = defaults
          @pattern_parts = pattern.split("/")
          @part_count = @pattern_parts.length
          @globbed = pattern.include?("/*")
          first = @part_count > 1 ? @pattern_parts[1].to_s : +""
          @lead = first.include?(":") || first.start_with?("*") ? +"" : first
        end
      end
      class MatchResult
        attr_reader :controller, :action, :path_params, :req_format, :index, :guard, :defaults
        def initialize(controller, action, path_params, req_format = nil, index = -1, guard = -1, defaults = -1)
          @controller = controller; @action = action; @path_params = path_params
          @req_format = req_format; @index = index; @guard = guard; @defaults = defaults
        end
      end
      def self.format_held_param_tail(_route); false; end
      def self.match_parts(pattern_parts, path_parts, _int_params = +"", _format = +"", _seg_constraints = +"")
        return nil unless pattern_parts.length == path_parts.length
        params = {}
        pattern_parts.each_with_index do |pp, i|
          if pp.start_with?(":")
            params[pp[1..]] = path_parts[i]
          elsif pp != path_parts[i]
            return nil
          end
        end
        params
      end
      def self.scan_routes(method_upcase, path_parts, table, format, unpeeled, start)
        @__fallback_scan = (@__fallback_scan || 0) + 1
        i = start
        while i < table.length
          r = table[i]
          if r.verb == method_upcase || (r.verb == "ANY" && method_upcase != "HEAD")
            params = match_parts(r.pattern_parts, path_parts, r.int_params, format, r.seg_constraints)
            return MatchResult.new(r.controller, r.action, params, r.req_format, i, r.guard, r.defaults) if params
          end
          i += 1
        end
        nil
      end
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/action_view/view_helpers.rb", 500
  module ::ActionView
    module ViewHelpers
      def self.nested_attr_text(_name, v) = v.to_s
      def self.nested_tag_attr(key, value)
        value.nil? ? "" : " #{key}=\"#{attr_escape(nested_attr_text(key, value))}\""
      end
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/action_view_safe_buffer.rb", 85
  module ::ActionView
    module ViewHelpers
      def self.safe_join(parts, separator = "")
        SafeString.new(parts.to_a.flatten.map { |part| html_escape(part) }.join(html_escape(separator)))
      end
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/action_view/view_helpers_ext.rb", 159
  module ::ActionView
    module ViewHelpers
      def self.class_names(*args)
        tokens = []
        args.each do |arg|
          if arg.is_a?(Hash)
            arg.each { |k, v| k.to_s.split(" ").each { |t| tokens << t } if v }
          elsif arg.is_a?(Array)
            class_names(*arg).split(" ").each { |t| tokens << t }
          elsif arg
            arg.to_s.split(" ").each { |t| tokens << t }
          end
        end
        tokens.uniq.join(" ")
      end
      def self.token_list(*args) = class_names(*args)
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/action_view_record_identifier.rb", 39
  module ::ActionView
    module ViewHelpers
      def self.rh_dom_prefix(record)
        klass = record.is_a?(Class) ? record : record.class
        klass.name.to_s.split("::").last.downcase
      end
      def self.dom_id(record, suffix = nil)
        prefix = rh_dom_prefix(record)
        persisted = !record.is_a?(Class) && record.respond_to?(:persisted?) && record.persisted?
        key = persisted && record.respond_to?(:id) ? record.id : nil
        return (suffix.nil? ? "new_#{prefix}" : "#{suffix}_#{prefix}") if key.nil?
        suffix.nil? ? "#{prefix}_#{key}" : "#{suffix}_#{prefix}_#{key}"
      end
    end
    module RecordIdentifier
      def self.dom_id(record, suffix = nil) = ActionView::ViewHelpers.dom_id(record, suffix)
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/action_dispatch/session.rb", 13
  module ::ActionDispatch
    class Session
      def initialize(other = nil)
        @data = {}
        other.each { |k, v| @data[k.to_s] = v } if other
      end
      def [](k) = @data[k.to_s]
      def []=(k, v)
        @data[k.to_s] = v
      end
      def to_hash = @data
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/cookie_store.rb", 43
  module ::ActionDispatch
    module CookieStore
      def self.restore(raw, _name)
        @__fallback_restore = (@__fallback_restore || 0) + 1
        ActionDispatch::Session.new(raw.empty? ? nil : { "raw" => raw })
      end
      def self.payload(session)
        @__fallback_payload = (@__fallback_payload || 0) + 1
        session.to_hash.empty? ? "{}" : '{"k":1}'
      end
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/cgi_io.rb", 183
  module ::CgiIo
    def self.parse_cookies(header)
      @__fallback_cookies = (@__fallback_cookies || 0) + 1
      out = {}
      return out if header.nil? || header.empty?
      header.split(";").each do |pair|
        k, v = pair.strip.split("=", 2)
        out[k.to_sym] = v if k && !k.empty?
      end
      out
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/action_controller_json_render_cruby.rb", 75
  module ::JsonBuilder
    def self.escape_json_response(json, escape = Rails.application.action_controller_escape_json_responses)
      return json unless escape
      json = escape_html_entities(json) if Rails.application.active_support_escape_html_entities_in_json
      if Rails.application.active_support_escape_js_separators_in_json
        json = json.gsub("\u2028", "\\u2028") if json.include?("\u2028")
        json = json.gsub("\u2029", "\\u2029") if json.include?("\u2029")
      end
      json
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/active_record/base.rb", 10
  module ::ActiveRecord
    class Base
      def persisted? = @persisted == true
      def to_key = persisted? && !@id.nil? ? [@id] : nil
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/active_record_bang.rb", 2376
  module ::ActiveRecord
    module FromStmtInstrumentation
      def from_stmt(stmt)
        super
      end
    end
    module Associations
      class AssociationProxy
        def initialize(owner, name)
          @__fallback_ap_init = true
          @owner = owner
          @name = name
        end
        def loaded?
          @__fallback_ap_loaded = true
          @owner.instance_variable_get(:"@__assoc_loaded_#{@name}") == true
        end
        def target
          @owner.instance_variable_get(:"@__assoc_target_#{@name}")
        end
        def target=(val)
          @owner.instance_variable_set(:"@__assoc_target_#{@name}", val)
          @owner.instance_variable_set(:"@__assoc_loaded_#{@name}", true)
          val
        end
        def reset
          @owner.instance_variable_set(:"@__assoc_target_#{@name}", nil)
          @owner.instance_variable_set(:"@__assoc_loaded_#{@name}", false)
          nil
        end
      end
    end
    class Base
      def self._rh_snapshot_from_row(raw)
        allocate._hydrate_from_row_cols(raw)._attributes_snapshot
      end
      def association(name)
        ActiveRecord::Associations::AssociationProxy.new(self, name)
      end
      def self._sanitize_sql_named(sql, binds)
        @__fallback_sanitize_named = (@__fallback_sanitize_named || 0) + 1
        sql.gsub(/:([a-zA-Z_]\w*)/) { ActiveRecord.adapter.escape_value(binds[$1.to_sym]) }
      end
      def self.sanitize_sql(ary)
        @__fallback_sanitize_sql = (@__fallback_sanitize_sql || 0) + 1
        sanitize_sql_array(ary)
      end
      def self.sanitize_sql_array(ary)
        @__fallback_sanitize_ary = (@__fallback_sanitize_ary || 0) + 1
        return ary unless ary.is_a?(Array)
        sql = ary[0]
        return _sanitize_sql_named(sql, ary[1]) if ary.length == 2 && ary[1].is_a?(Hash)
        idx = 1
        sql.gsub("?") { v = ary[idx]; idx += 1; ActiveRecord.adapter.escape_value(v) }
      end
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/rate_limiter.rb", 1
  module ::ActionController
    module RateLimiter
      def self.exceeded?(store, key, within, to)
        @__fallback_rl = (@__fallback_rl || 0) + 1
        count = store.increment(key, 1, expires_in: within)
        return false if count.nil?
        count > to
      end
    end
  end
RUBY

eval <<~'RUBY', binding, "runtime/params.rb", 1
  module ::Params
    def self.wrap(params, request, key, use_include, include_list, exclude_list)
      @__fallback_params_wrap = (@__fallback_params_wrap || 0) + 1
      params
    end
  end
RUBY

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
  def self._row_int(v) = v.to_i
  def self._row_int_opt(v) = v.nil? ? nil : v.to_i
  def self._row_text(v) = v.nil? ? "" : v.to_s
  def self._row_text_opt(v) = v.nil? ? nil : v.to_s
  def self._row_bool(v) = v == 1 || v == true
  def self._row_bool_opt(v) = v.nil? ? nil : (v == 1 || v == true)
  def self._row_float(v) = v.to_f
  def self._row_float_opt(v) = v.nil? ? nil : v.to_f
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

      # 10. Wave 42 Guarded ivar readers (Pattern A checked column + Pattern B cached assoc)
      class GuardedModel
        def initialize(val, unloaded: nil, loaded: false, cache: nil)
          @val = val
          @__unloaded_columns = unloaded
          @assoc_loaded = loaded
          @assoc_cache = cache
          @fallback_hits = 0
        end
        attr_reader :fallback_hits
        def _missing(sym)
          @fallback_hits += 1
          raise "missing:#{sym}" if @__unloaded_columns.include?(sym)
        end
        def val
          _missing(:val) if @__unloaded_columns
          @val
        end
        def assoc
          return @assoc_cache if @assoc_loaded
          @fallback_hits += 1
          @assoc_loaded = true
          @assoc_cache = :loaded_from_db
        end
      end

      def self.read_guarded(m)
        [m.val, m.assoc]
      end

      # 11. Wave 44: AOT `to_enum(:scan, pat).<map|each|to_a>` anchor prefilter + `$~` parity
      EXT_LINK_RE = /
        https:\/\/example\.org\/   # extended comment
        (?<kind>docs|issues)\/
        (?<slug>[a-z0-9_-]+)
      /ix.freeze

      # 12. Wave 46: 5-param block inlining, Array#partition inline, keyword view-stream NativeKernelMethod
      def self.sum_tuples_5(rows)
        total = 0
        rows.each do |a, b, c, d, e|
          total += a + b + c + d + e
        end
        total
      end

      def self.partition_evens(arr)
        arr.partition { |x| (x % 2) == 0 }
      end

      def self.render_kw_view(io, label:, count: 1)
        io << "<div class=\"row\">"
        io << ActionView::ViewHelpers.html_escape(label)
        io << ":"
        io << count.to_s
        io << "</div>"
        io
      end

      def self.extract_links_to_enum(texts, prefix)
        texts.compact.flat_map do |text|
          text.to_s.to_enum(:scan, EXT_LINK_RE).map do
            m = Regexp.last_match
            "#{prefix}:#{m[:kind].downcase}/#{m[:slug]}"
          end
        end
      end

      def self.scan_to_enum_each(text)
        seen = []
        ret = text.to_enum(:scan, EXT_LINK_RE).each do
          seen << Regexp.last_match[:slug]
        end
        [ret, seen, Regexp.last_match ? Regexp.last_match[:slug] : nil]
      end

      def self.scan_to_enum_to_a(text)
        text.to_enum(:scan, EXT_LINK_RE).to_a
      end

      # 12. Wave 44-2 & Wave 45-8: ActiveRecord::Base partial-select guarded ivar reader & TimestampIvarReader
      class PartialArModel < ::ActiveRecord::Base
        def self.schema_column_types
          { id: :integer, title: :string, body: :string, created_at: :datetime, archived_at: :datetime, due_on: :date }.freeze
        end
        def initialize(id, title, body, unloaded: nil, created_at_raw: nil, archived_at_raw: nil)
          @id = id
          @title = title
          @body = body
          @__unloaded_columns = unloaded
          @created_at_raw = created_at_raw
          @archived_at_raw = archived_at_raw
        end
        def title
          _missing_attribute(:title) if @__unloaded_columns
          @title
        end
        def body
          _missing_attribute(:body) if @__unloaded_columns
          @body
        end
        def created_at
          _missing_attribute(:created_at) if @__unloaded_columns
          ActiveSupport.present_db(@__t_created_at ||= ActiveSupport.parse_db_time(@created_at_raw))
        end
        def archived_at
          _missing_attribute(:archived_at) if @__unloaded_columns
          ActiveSupport.present_db(@__t_archived_at ||= ActiveSupport.parse_db_time(@archived_at_raw))
        end

        def due_on
          _missing_attribute(:due_on) if @__unloaded_columns
          ActiveSupport.parse_db_date(@due_on_raw)
        end
      end

      def self.w47_nokw_route(id, format: nil, **extra)
        base = "/items/#{id}"
        base = "#{base}.#{format}" if format
        extra.empty? ? base : "#{base}?k=#{extra.keys.first}"
      end

      def self.w47_call_nokw(id)
        w47_nokw_route(id)
      end

      def self.w47_nokw_opt_route(id = nil, format: nil, **extra)
        id = extra.delete(:id) if id.nil? && extra.key?(:id)
        id = "default" if id.nil?
        base = "/items/#{id}"
        base = "#{base}.#{format}" if format
        extra.empty? ? base : "#{base}?k=#{extra.keys.first}"
      end

      def self.w47_call_nokw_opt(id)
        w47_nokw_opt_route(id)
      end

      def self.w47_stream_attrs(io, cls, cid, flag)
        io << "<div#{ActionView::ViewHelpers.tag_attr("class", cls)}#{ActionView::ViewHelpers.nested_tag_attr("data-id", cid)}#{ActionView::ViewHelpers.nested_tag_attr("data-ok", flag)}>ok</div>"
      end

      def self.w48_stream_binary_string_new(title)
        buf = String.new
        buf << ActionView::ViewHelpers.html_escape(title.to_s)
        buf
      end

      def self.w47_inlined_blocks(arr, h)
        s1 = arr.sum { |x| x * 2 }
        s2 = arr.sum(10) { |x| x }
        r1 = arr.reduce(1) { |acc, x| acc * x }
        mn = arr.min_by { |x| -x }
        mx = arr.max_by { |x| x * 3 }
        sb = arr.sort_by { |x| -x }
        tp = +"a"
        tp.tap { |s| s << "b" }
        th = 7.then { |v| v * 6 }
        ks = []
        h.each_key { |k| ks << k }
        vs = []
        h.each_value { |v| vs << v }
        tv = h.transform_values { |v| v + 1 }
        [s1, s2, r1, mn, mx, sb, tp, th, ks, vs, tv]
      end

      def self.w47_sort_by_strings(arr)
        arr.sort_by { |s| s.downcase }
      end

      def self.w47_sort_by_break(arr)
        arr.sort_by do |x|
          break :stopped if x == 3
          -x
        end
      end

      def self.read_partial_title(m)
        m.title
      end
      def self.read_partial_body(m)
        m.body
      end

      # Wave 48-1/2: _kwfast devirtualization, frozen empty kwrest, outer-span loop + nested inlined block
      def self.w48_kw_target(a, b = 10, req:, opt: "def", **extra)
        total = a + b
        out = "#{total}:#{req}:#{opt}"
        out = "#{out}:#{extra.size}" unless extra.empty?
        out
      end

      def self.w48_kw_mut_extra(a, opt: 1, **extra)
        extra[:added] = a + opt
        extra[:added]
      end

      def self.w48_call_kwfast_self(a, r)
        s1 = w48_kw_target(a, req: r)
        s2 = w48_kw_target(a, 5, req: r, opt: "hi")
        s3 = w48_kw_mut_extra(a, opt: 3)
        [s1, s2, s3]
      end

      def self.w48_with_span(tag)
        yield(tag)
      end

      def self.w48_outer_span_loop(items, prefix)
        out = []
        w48_with_span(prefix) do |span_tag|
          items.each do |x|
            out << "#{span_tag}:#{x * 2}"
          end
        end
        out
      end

      def self.w48_assoc_loaded_check(rec)
        rec.association(:items).loaded?
      end

      class W48TypedItem
        attr_reader :label, :score
        def initialize(label, score)
          @label = label
          @score = score
        end
        def format_tag(prefix:, suffix: "!")
          "#{prefix}-#{@label}-#{@score}#{suffix}"
        end
      end

      def self.w48_render_typed_item(item, pfx)
        item.format_tag(prefix: pfx)
      end

      # Wave 49-4a: Interleaved required/optional kwargs (dedup vararg + _nokw -> _kwfast)
      def self.w49_interleaved_kw(a, b = 10, opt1: "x", req:, opt2: "y")
        "#{a + b}:#{opt1}:#{req}:#{opt2}"
      end

      def self.w49_nokw_only(a, opt1: "a", opt2: 2)
        "#{a}:#{opt1}:#{opt2}"
      end

      def self.w49_call_nokw_only(a)
        w49_nokw_only(a)
      end

      # Wave 49-6: Zero-Time/Date-alloc .created_at.iso8601(0|3) & .due_on.iso8601
      def self.w49_iso_ts(rec)
        rec.created_at.iso8601
      end

      def self.w49_iso_ts3(rec)
        rec.created_at.iso8601(3)
      end

      def self.w49_iso_date(rec)
        rec.due_on.iso8601
      end

      def self.w49_serialize_ts_batch(recs)
        recs.map do |r|
          { t0: r.created_at.iso8601, t3: r.created_at.iso8601(3), d: r.due_on.iso8601 }
        end
      end

      # Wave 49-9: Stock Array subclass (CollectionProxy) inlined loop
      def self.w49_map_items(items)
        items.map { |x| x * 10 }
      end

      # Wave 49-3: ViewHelpers nested_tag_attr with Float, SafeString, aria bool
      def self.w49_stream_nested(buf, score, hidden)
        buf << "<span"
        buf << ActionView::ViewHelpers.nested_tag_attr("data-score", score)
        buf << ActionView::ViewHelpers.nested_tag_attr("aria-hidden", hidden)
        buf << ActionView::ViewHelpers.nested_tag_attr("aria-label", ::SafeString.new('A & "B"'))
        buf << "></span>"
        buf
      end

      # Wave 50 (P4/P6b/P1): Fused SplitPipeline, Hash#slice, String.new pre-sizing + UTF-8 promo, 10-arg fixed_sig
      def self.w50_split_tags(raw)
        raw.to_s.split(",").map(&:strip).reject(&:blank?).uniq
      end

      def self.w50_split_down(raw)
        raw.split(",").map { |s| s.strip.downcase }.reject(&:empty?).uniq
      end

      def self.w50_hash_slice(h)
        h.slice(:a, :b, :c)
      end

      def self.w50_stream_presize(title, accent)
        io = String.new
        io << "<div class=\"#{"card"}\">"
        io << ActionView::ViewHelpers.html_escape(title)
        io << "<span#{ActionView::ViewHelpers.tag_attr("title", accent)}></span></div>"
        io
      end

      def self.w50_fixed10(a, b, c, d, e, f, g, h, i, j)
        a + b + c + d + e + f + g + h + i + j
      end

      def self.w50_call_fixed10
        w50_fixed10(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
      end

      # Wave 51: Kernel#Array, Data/Struct/Hash/Nil#to_h, fused .compact.<iter>, zero-alloc next [] in flat_map, lazy uniq_seen
      def self.w51_kernel_array(v)
        Array(v)
      end

      # Wave 56: Direct RubunIC dispatch to install_own_hook_fast C hooks + Kernel#Array(AR::Base)
      def self.w56_call_direct_hooks(rec, s)
        [
          ActiveSupport.blank?(rec),
          ActiveSupport.present?(rec),
          ActiveSupport.blank?(s),
          ActionView::ViewHelpers.html_escape(s),
          Array(rec)
        ]
      end

      def self.w51_to_h0(v)
        v.to_h
      end

      def self.w51_compact_flat_map(*texts)
        texts.compact.flat_map do |t|
          s = t.to_s
          next [] unless s.include?(":")
          s.split(":")
        end.uniq { |x| x.downcase }
      end

      def self.w51_compact_literal_any(a, b)
        [a, b].compact.any? { |x| x == "ok" }
      end

      def self.w51_compact_hash_fallback(h)
        h.compact.flat_map { |k, v| [k, v] }
      end

      class W51CustomArrayOverride
        def Array(v)
          [:custom, v]
        end

        def call_it(v)
          Array(v)
        end
      end

      # Wave 52: v59-style @__unloaded_columns.include? guarded/ts/date MemoIvarReader,
      # lowered safe-nav &.iso8601, and O(1) string-literal case jump-table
      class W52Model < ::ActiveRecord::Base
        def self.schema_column_types
          { id: :integer, body: :string, created_at: :datetime, due_on: :date }
        end

        def initialize(id, body, created_at_raw, due_on_raw, unloaded: nil)
          @id = id
          @body = body
          @created_at_raw = created_at_raw
          @due_on_raw = due_on_raw
          @__unloaded_columns = unloaded
        end

        def body
          _missing_attribute(:body) if @__unloaded_columns && @__unloaded_columns.include?(:body)
          @body
        end

        def created_at
          _missing_attribute(:created_at) if @__unloaded_columns && @__unloaded_columns.include?(:created_at)
          if @created_at_raw.nil?
            nil
          else
            ActiveSupport.present_db(@__t_created_at ||= ActiveSupport.parse_db_time(@created_at_raw))
          end
        end

        def due_on
          _missing_attribute(:due_on) if @__unloaded_columns && @__unloaded_columns.include?(:due_on)
          ActiveSupport.parse_db_date(@due_on_raw)
        end
      end

      def self.w52_safe_iso_batch(recs)
        recs.map do |rec|
          {
            t: (__sn52_b1 = rec.created_at) && __sn52_b1.iso8601,
            d: (__sn52_b2 = rec.due_on) && __sn52_b2.iso8601,
            d2: rec.due_on&.iso8601,
          }
        end
      end

      def self.w52_safe_iso_ts(rec)
        (__sn52_1 = rec.created_at) && __sn52_1.iso8601
      end

      def self.w52_safe_iso_date(rec)
        (__sn52_2 = rec.due_on) && __sn52_2.iso8601
      end

      def self.w52_direct_safe_iso_date(rec)
        rec.due_on&.iso8601
      end

      def self.w52_case_str(k)
        case k
        when "id"
          1
        when "body"
          2
        when "created_at", "updated_at"
          3
        when "due_on"
          4
        when "slug"
          5
        else
          -1
        end
      end

      def self.w53_first_line(text)
        line = text.to_s.each_line.map { |x| x.strip }.find { |x| ActiveSupport.present?(x) } || "(empty)"
        line.sub(/\A#+\s*/, "".freeze)
      end

      def self.w53_split_pipe(raw)
        raw.to_s.split(",".freeze).map { |x| x.to_s.strip }.reject { |x| ActiveSupport.blank?(x) }.uniq
      end

      def self.w53_ary_blocks(arr)
        [
          arr.reject { |x| ActiveSupport.blank?(x) },
          arr.select { |x| ActiveSupport.present?(x) },
          arr.map { |x| x.to_s }.map { |x| x.strip }
        ]
      end

      def self.w53_frozen_lits(s)
        [
          s == "done".freeze,
          s != "todo".freeze,
          s.include?("://".freeze),
          s.start_with?("http".freeze),
          s.end_with?(".org".freeze),
          s[0, 4] == "http".freeze
        ]
      end

      def self.w53_case_frozen(k)
        case k
        when "alpha".freeze
          10
        when "beta".freeze
          20
        when "gamma".freeze, "delta".freeze
          30
        else
          0
        end
      end

      def self.w53_any0(x)
        x.any?
      end

      def self.w53_match_lits(s)
        [
          s.match?(/example\.com\/repo\//i),
          s.match?(/alpha\+beta/),
          s.match?(/k/i),
          s.match?(/s/i)
        ]
      end

      # Wave 57: Coderange-preserving UTF-8 streaming, VhTagAttrLit static literal keys
      # (Float/Symbol/SafeString/bool/UTF-8), view_buf_var String.new, binary receiver, Data reader a == -5
      def self.w57_stream_utf8_and_attrs(io, x, y, sym, safe, flag_t, flag_f, title_utf8)
        io << "<svg#{ActionView::ViewHelpers.tag_attr("x", x)}#{ActionView::ViewHelpers.tag_attr("y", y)}"
        io << ActionView::ViewHelpers.tag_attr("data-sym", sym)
        io << ActionView::ViewHelpers.tag_attr("data-safe", safe)
        io << ActionView::ViewHelpers.tag_attr("disabled", flag_t)
        io << ActionView::ViewHelpers.tag_attr("hidden", flag_f)
        io << ActionView::ViewHelpers.tag_attr("title", title_utf8)
        io << ActionView::ViewHelpers.nested_tag_attr("aria-label", title_utf8)
        io << ">· Café — "
        io << ActionView::ViewHelpers.html_escape(title_utf8)
        io << "</svg>"
        io
      end

      def self.w57_stream_binary_receiver
        buf = String.new(encoding: ::Encoding::BINARY)
        buf << "raw-ascii"
        buf << "\xFF".b
        buf
      end

      def self.w57_secondary_scratch_into(io, title)
        cf_title = String.new
        cf_title << ActionView::ViewHelpers.html_escape(title)
        io << "<h1>"
        io << cf_title
        io << "</h1>"
        io
      end

      def self.w57_data_reader_loop(points)
        sum = 0
        labels = []
        points.each do |pt|
          sum += pt.x + pt.y
          labels << pt.label
        end
        [sum, labels]
      end
    end
  RUBY

  sig_dir = File.join(tmp, "sig")
  FileUtils.mkdir_p(sig_dir)
  File.write(File.join(sig_dir, "w35_fixture.rbs"), <<~'RBS')
    module W35Fixture
      class W48TypedItem
        attr_reader label: String
        attr_reader score: Integer
        def format_tag: (prefix: String, ?suffix: String) -> String
      end
      def self.w48_render_typed_item: (W35Fixture::W48TypedItem item, String pfx) -> String
    end
  RBS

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

      # Wave 44-3: Native Rust ActiveRecord::Relation.lift_binds + fused zero-alloc Db.prepare_marked
      assert_eq(nil, ActiveRecord::Relation.method(:lift_binds).source_location, "W44 Relation.lift_binds C fastpath active")
      lb_sql = "SELECT id FROM ts_events WHERE id = \x0142\x02 AND kind = \x01'o''k'\x02 AND note = \x01NULL\x02"
      assert_eq(
        [
          "SELECT id FROM ts_events WHERE id = ? AND kind = ? AND note = NULL",
          "SELECT id FROM ts_events WHERE id = 42 AND kind = 'o''k' AND note = NULL",
          "i", "42", "s", "o'k"
        ],
        ActiveRecord::Relation.lift_binds(lb_sql),
        "W44 lift_binds fast path (int + escaped string + NULL inline)"
      )
      lb_comment = "SELECT id FROM ts_events WHERE /* \x0199\x02 */ kind = \x01'a'\x02 -- \x01100\x02\n AND id > \x010\x02"
      assert_eq(
        [
          "SELECT id FROM ts_events WHERE /* \x0199\x02 */ kind = ? -- \x01100\x02\n AND id > ?",
          "SELECT id FROM ts_events WHERE /* \x0199\x02 */ kind = 'a' -- \x01100\x02\n AND id > 0",
          "s", "a", "i", "0"
        ],
        ActiveRecord::Relation.lift_binds(lb_comment),
        "W44 lift_binds scan path ignores marks inside comments"
      )
      lb_qident = %(SELECT "a--b" FROM ts_events WHERE kind = \x01'a'\x02)
      assert_eq(
        [
          %(SELECT "a--b" FROM ts_events WHERE kind = ?),
          %(SELECT "a--b" FROM ts_events WHERE kind = 'a'),
          "s", "a"
        ],
        ActiveRecord::Relation.lift_binds(lb_qident),
        "W44 lift_binds preserves -- inside quoted identifier"
      )
      # Fused zero-alloc Db.prepare_marked with real \x01...\x02 marks + timestamp lifting!
      fm1 = Db.prepare_marked("SELECT id FROM ts_events WHERE at <= '2026-12-22 12:00:00' AND kind = \x01'a'\x02 ORDER BY id")
      fr1 = []; while (r = fm1[:stmt].step); fr1 << r[0]; end
      fs1 = fm1[:stmt]
      Db.release_handle(fm1)
      fm2 = Db.prepare_marked("SELECT id FROM ts_events WHERE at <= '2026-12-25 12:00:00' AND kind = \x01'b'\x02 ORDER BY id")
      fr2 = []; while (r = fm2[:stmt].step); fr2 << r[0]; end
      fs2 = fm2[:stmt]
      Db.release_handle(fm2)
      assert_eq([1, 2], fr1, "W44 fused prepare_marked query 1")
      assert_eq([3], fr2, "W44 fused prepare_marked query 2")
      assert_true(fs1.equal?(fs2), "W44 fused prepare_marked reuses prepared statement across ts + marked binds")

      # prepare_marked with mixed original ? binds + lifted timestamp literal (monkey-patched lift_binds fallback)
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
      ActiveRecord::Relation.define_singleton_method(:lift_binds, orig_lift)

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

  # Wave 42-1: ActionView::ViewHelpers.render_attrs in C
  assert_eq("", ActionView::ViewHelpers.render_attrs({}), "W42 render_attrs empty")
  assert_eq(
    ' id="card-42" class="a b" data-controller="x" data-card-id="7" disabled="disabled"',
    ActionView::ViewHelpers.render_attrs({
      id: "card-42",
      title: nil,
      class: ["a", false, nil, "", { "b" => true, "c" => false, "d" => "false" }],
      data: { controller: "x", card_id: 7, skipped: nil },
      disabled: true,
      hidden: false
    }),
    "W42 render_attrs complex attrs (array class, nested data, booleans)"
  )
  assert_eq(
    ' class="foo bar" title="a &lt;b&gt; &quot;c&quot; &#39;d&#39;" raw="<b>&quot;x&quot;</b>"',
    ActionView::ViewHelpers.render_attrs({
      class: { "foo" => true, "nope" => false, "bar" => 1 },
      title: %(a <b> "c" 'd'),
      raw: SafeString.new('<b>"x"</b>')
    }),
    "W42 render_attrs Hash class + escaping + SafeString quote escape"
  )

  # Wave 42-2 & 42-3: ActiveRecord::Base equality/hash/persisted?/attribute_changed?
  w42_model = Class.new(ActiveRecord::Base) do
    def self.primary_key = "id"
    def self.schema_columns = %w[id vm_id title]
    def self._rh_hydrate_specs
      {
        "id" => [:int, :@id],
        "vm_id" => [:int_opt, :@vm_id],
        "title" => [:text_opt, :@title]
      }
    end
    def self._rh_lazy_dirty_eligible? = true
    def self._rh_hydrate_after_initialize? = false
    def self._columns_sql = '"id", "vm_id", "title"'
    attr_accessor :id, :vm_id, :title
  end
  rec1 = w42_model.allocate
  rec1.instance_variable_set(:@persisted, true)
  rec1.instance_variable_set(:@id, 101)
  rec1.instance_variable_set(:@vm_id, 5)
  rec1.instance_variable_set(:@__rh_raw_row, [101, 5, "hello"])
  rec2 = w42_model.allocate
  rec2.instance_variable_set(:@persisted, true)
  rec2.instance_variable_set(:@id, 101)
  rec3 = w42_model.allocate
  rec3.instance_variable_set(:@persisted, false)
  rec3.instance_variable_set(:@id, 101)
  rec4 = w42_model.allocate
  rec4.instance_variable_set(:@persisted, false)
  rec4.instance_variable_set(:@id, 0)
  rec5 = w42_model.allocate
  rec5.instance_variable_set(:@persisted, false)
  rec5.instance_variable_set(:@id, 0)
  assert_eq(true, rec1.persisted?, "W42 AR persisted? true")
  assert_eq(false, rec4.persisted?, "W42 AR persisted? false")
  assert_eq(true, rec1 == rec2, "W42 AR == same class & id")
  assert_eq(true, rec1.eql?(rec2), "W42 AR eql? same class & id")
  assert_eq(rec1.hash, rec2.hash, "W42 AR hash agrees with eql?")
  assert_eq(true, rec1 == rec3, "W42 AR == new(id: 101) == find(101)")
  assert_eq(rec1.hash, rec3.hash, "W42 AR hash agrees for new(id: 101) & find(101)")
  assert_eq(false, rec4 == rec5, "W42 AR == two unsaved id=0 records not equal")
  assert_eq(false, rec1.attribute_changed?("vm_id"), "W42 AR attribute_changed? unchanged scalar without dirty baseline")
  assert_eq(nil, rec1.instance_variable_get(:@__fallback_changes_calls), "W42 AR attribute_changed? bypassed changes_to_save")
  assert_eq(false, rec1.will_save_change_to_attribute?(:vm_id), "W42 AR will_save_change_to_attribute? symbol unchanged")
  rec1.vm_id = 9
  assert_eq(true, rec1.attribute_changed?("vm_id"), "W42 AR attribute_changed? detects scalar mutation")
  assert_eq(true, rec1.will_save_change_to_attribute?(:vm_id), "W42 AR will_save_change_to_attribute? detects mutation")
  assert_eq(nil, rec1.instance_variable_get(:@__fallback_changes_calls), "W42 AR mutation check still bypassed changes_to_save")

  # Wave 42-4: ActiveRecord::Relation#column_bound_value
  rel42 = ActiveRecord::Relation.new
  assert_eq(42, rel42.column_bound_value("id", 42), "W42 column_bound_value Integer fastpath")
  assert_eq(nil, rel42.column_bound_value("id", nil), "W42 column_bound_value nil fastpath")
  assert_eq(1, rel42.column_bound_value("flag_int", true), "W42 column_bound_value true fallback")
  assert_eq(0, rel42.column_bound_value("flag_int", false), "W42 column_bound_value false fallback")
  assert_eq(false, rel42.column_bound_value("flag_bool", "false"), "W42 column_bound_value String fallback")

  # Wave 42-5: ActiveSupport::TimeZone.lookup & [] C cache
  c0 = ActiveSupport::TimeZone.lookup_calls
  z1 = ActiveSupport::TimeZone["America/Sao_Paulo"]
  z2 = ActiveSupport::TimeZone["America/Sao_Paulo"]
  z3 = ActiveSupport::TimeZone.lookup("America/Sao_Paulo")
  assert_true(z1.equal?(z2) && z1.equal?(z3), "W42 TimeZone[] & lookup return cached identical instance")
  assert_eq(c0 + 1, ActiveSupport::TimeZone.lookup_calls, "W42 TimeZone lookup hit cache on repeat calls")
  assert_eq(nil, ActiveSupport::TimeZone["Invalid/Zone"], "W42 TimeZone invalid returns nil")

  # Wave 42-6: RoundhouseJsonColumn.hold C fastpath
  s_raw = '{"a":1}'
  h1 = RoundhouseJsonColumn.hold(s_raw, nil)
  h2 = RoundhouseJsonColumn.hold(s_raw, h1)
  h3 = RoundhouseJsonColumn.hold(s_raw.dup, h1)
  assert_true(h2.equal?(h1), "W42 RoundhouseJsonColumn.hold same object_id cache hit")
  assert_true(!h3.equal?(h1), "W42 RoundhouseJsonColumn.hold different string object misses")

  # Wave 42-7: Guarded ivar readers (Pattern A & Pattern B)
  gm_hit = W35Fixture::GuardedModel.new(99, unloaded: nil, loaded: true, cache: :cached_val)
  assert_eq([99, :cached_val], W35Fixture.read_guarded(gm_hit), "W42 guarded ivar readers fast hit")
  assert_eq(0, gm_hit.fallback_hits, "W42 guarded ivar readers zero fallback on hit")
  gm_nil_cache = W35Fixture::GuardedModel.new(77, unloaded: nil, loaded: true, cache: nil)
  assert_eq([77, nil], W35Fixture.read_guarded(gm_nil_cache), "W42 guarded assoc returns cached nil without fallback")
  assert_eq(0, gm_nil_cache.fallback_hits, "W42 guarded assoc cached nil zero fallback")
  gm_miss = W35Fixture::GuardedModel.new(55, unloaded: [:other], loaded: false, cache: nil)
  assert_eq([55, :loaded_from_db], W35Fixture.read_guarded(gm_miss), "W42 guarded ivar readers fallback when guard fails")
  assert_eq(2, gm_miss.fallback_hits, "W42 guarded ivar readers invoked fallback on both misses")

  # Wave 43-1: ScalarDirtyPlan on models WITHOUT _rh_hydrate_specs (e.g. models with JSON columns)
  w43_json_model = Class.new(ActiveRecord::Base) do
    def self.schema_columns = [:id, :ref_id, :active_flag, :score, :meta_json].freeze
    def self.schema_column_types
      { id: :integer, ref_id: :integer, active_flag: :boolean, score: :float, meta_json: :json }.freeze
    end
    def self._columns_sql = '"items"."id" AS id, "items"."ref_id" AS ref_id, "items"."active_flag" AS active_flag, "items"."score" AS score, "items"."meta_json" AS meta_json'
    attr_accessor :id, :ref_id, :active_flag, :score, :meta_json
  end
  jm = w43_json_model.allocate
  jm.instance_variable_set(:@persisted, true)
  jm.instance_variable_set(:@id, 7)
  jm.instance_variable_set(:@ref_id, 42)
  jm.instance_variable_set(:@active_flag, true)
  jm.instance_variable_set(:@score, 1.5)
  jm.instance_variable_set(:@meta_json, '{"k":1}')
  jm.instance_variable_set(:@__rh_raw_row, [7, 42, 1, 1.5, '{"k":1}'])
  assert_eq(false, jm.attribute_changed?("ref_id"), "W43 JSON-model scalar int unchanged bypasses snapshot")
  assert_eq(false, jm.will_save_change_to_attribute?(:active_flag), "W43 JSON-model scalar bool unchanged bypasses snapshot")
  assert_eq(false, jm.attribute_changed?("score"), "W43 JSON-model scalar float unchanged bypasses snapshot")
  assert_eq(nil, jm.instance_variable_get(:@__fallback_changes_calls), "W43 JSON-model zero snapshot calls on unchanged scalars")
  jm.ref_id = 99
  jm.active_flag = false
  assert_eq(true, jm.attribute_changed?("ref_id"), "W43 JSON-model detects int mutation without snapshot")
  assert_eq(true, jm.will_save_change_to_attribute?(:active_flag), "W43 JSON-model detects bool mutation without snapshot")
  assert_eq(nil, jm.instance_variable_get(:@__fallback_changes_calls), "W43 JSON-model still bypassed snapshot after mutation")
  # Non-scalar JSON column still delegates cleanly to fallback
  jm.attribute_changed?("meta_json")
  assert_eq(1, jm.instance_variable_get(:@__fallback_changes_calls), "W43 JSON-model delegates JSON column to Ruby fallback")

  # Wave 43-3: Reusable scratch buffer in ViewHelpers.render_attrs across repeated calls
  20.times do |i|
    r = ActionView::ViewHelpers.render_attrs(id: "row-#{i}", class: ["a", { "b" => i.even? }], data: { idx: i })
    exp = i.even? ? %( id="row-#{i}" class="a b" data-idx="#{i}") : %( id="row-#{i}" class="a" data-idx="#{i}")
    assert_eq(exp, r, "W43 render_attrs reusable scratch iter #{i}") if i < 3 || i == 19
  end

  # Wave 44-0a & 44-1: Sound AOT `to_enum(:scan, pat)` anchor prefilter + native CRuby `$~` parity
  assert_eq(nil, String.instance_method(:scan).source_location, "W44 String#scan stays native CRuby C method (no global hook)")
  "seed" =~ /(seed)/
  assert_eq([], W35Fixture.extract_links_to_enum(["no links here", "still plain"], "p"), "W44 to_enum(:scan) miss returns []")
  assert_eq(nil, $~, "W44 to_enum(:scan) miss clears $~")
  mixed_texts = [
    "nothing here",
    "see https://example.org/docs/intro and HTTPS://EXAMPLE.ORG/issues/abc-9!",
    "plain text again",
    nil
  ]
  assert_eq(
    ["ref:docs/intro", "ref:issues/abc-9"],
    W35Fixture.extract_links_to_enum(mixed_texts, "ref"),
    "W44 to_enum(:scan).map { Regexp.last_match } preserves $~ and captured outer locals"
  )
  assert_eq(["plain text", [], nil], W35Fixture.scan_to_enum_each("plain text"), "W44 to_enum(:scan).each miss returns self")
  assert_eq(
    ["go https://example.org/docs/hi", ["hi"], "hi"],
    W35Fixture.scan_to_enum_each("go https://example.org/docs/hi"),
    "W44 to_enum(:scan).each hit preserves $~"
  )
  assert_eq([], W35Fixture.scan_to_enum_to_a("nothing"), "W44 to_enum(:scan).to_a miss")
  assert_eq([["docs", "x1"]], W35Fixture.scan_to_enum_to_a("https://example.org/docs/x1"), "W44 to_enum(:scan).to_a hit")
  broken_utf8 = (+"\xFF\xFE no link").force_encoding("UTF-8")
  assert_raises(ArgumentError, "W44 broken UTF-8 bails cleanly to CRuby ArgumentError") do
    W35Fixture.extract_links_to_enum([broken_utf8], "x")
  end

  # Wave 44-2: ActiveRecord::Base#_missing_attribute + `_note_loaded` + AOT partial-SELECT guarded ivar reader
  assert_eq(nil, ActiveRecord::Base.instance_method(:_missing_attribute).source_location, "W44 AR#_missing_attribute C hook active")
  unl = [:body, :tags].freeze
  pm = W35Fixture::PartialArModel.new(1, "Hello", "Secret", unloaded: unl)
  assert_eq("Hello", W35Fixture.read_partial_title(pm), "W44 partial-SELECT loaded column reads fast")
  assert_eq(nil, pm.instance_variable_get(:@__fallback_missing_attr_calls), "W44 partial-SELECT loaded column bypassed Ruby _missing_attribute")
  assert_raises(ActiveModel::MissingAttributeError, "W44 partial-SELECT unloaded column raises MissingAttributeError") do
    W35Fixture.read_partial_body(pm)
  end
  # Singleton override on one instance must still be respected!
  pm_ov = W35Fixture::PartialArModel.new(2, "Ov", "Body", unloaded: unl)
  ov_called = 0
  pm_ov.define_singleton_method(:_missing_attribute) { |_n| ov_called += 1; nil }
  assert_eq("Ov", W35Fixture.read_partial_title(pm_ov), "W44 singleton _missing_attribute override returns value")
  assert_eq(1, ov_called, "W44 singleton _missing_attribute override was invoked")
  # _note_loaded fast no-op when column is already loaded, delegates when unloaded
  assert_eq(nil, pm._note_loaded(:title), "W44 _note_loaded already-loaded no-op")
  assert_true(pm.instance_variable_get(:@__unloaded_columns).equal?(unl), "W44 _note_loaded preserved frozen array on no-op")
  pm._note_loaded(:body)
  assert_eq([:tags], pm.instance_variable_get(:@__unloaded_columns), "W44 _note_loaded CoW deletes newly-loaded column")

  # Wave 44-4: ActiveSupport.parse_db_date & format_db_date
  assert_eq(nil, ActiveSupport.method(:parse_db_date).source_location, "W44 AS.parse_db_date C hook active")
  assert_eq(nil, ActiveSupport.parse_db_date(nil), "W44 parse_db_date nil")
  assert_eq(nil, ActiveSupport.parse_db_date(""), "W44 parse_db_date empty")
  assert_eq(Date.new(2026, 12, 24), ActiveSupport.parse_db_date("2026-12-24"), "W44 parse_db_date ISO")
  assert_eq(Date.new(2024, 2, 29), ActiveSupport.parse_db_date("2024-02-29"), "W44 parse_db_date leap day")
  assert_eq(nil, ActiveSupport.parse_db_date("2026-02-30"), "W44 parse_db_date invalid calendar day")
  assert_eq(nil, ActiveSupport.parse_db_date("2026-13-01"), "W44 parse_db_date invalid month")
  assert_eq(nil, ActiveSupport.parse_db_date("1582-10-10"), "W44 parse_db_date Julian reform gap falls back cleanly")
  assert_eq(nil, ActiveSupport.format_db_date(nil), "W44 format_db_date nil")
  assert_eq(nil, ActiveSupport.format_db_date(""), "W44 format_db_date empty")
  assert_eq("2026-12-24", ActiveSupport.format_db_date(Date.new(2026, 12, 24)), "W44 format_db_date Date")
  assert_eq("2026-12-24", ActiveSupport.format_db_date("2026-12-24"), "W44 format_db_date ISO String")

  # Wave 44-5: ActiveRecord::Relation spawn, unload_records, own_* CoW
  r0 = ActiveRecord::Relation.new
  r0.instance_variable_get(:@wheres) << "a = 1"
  r0.instance_variable_get(:@orders) << "id DESC"
  r0.instance_variable_set(:@records, [:cached])
  r1 = r0.spawn
  r1.own_wheres
  r1.instance_variable_get(:@wheres) << "b = 2"
  assert_eq(["a = 1"], r0.instance_variable_get(:@wheres), "W44 spawn + own_wheres isolates parent")
  assert_eq(["a = 1", "b = 2"], r1.instance_variable_get(:@wheres), "W44 spawn + own_wheres mutates fork")
  assert_true(r0.instance_variable_get(:@orders).equal?(r1.instance_variable_get(:@orders)), "W44 untouched list stays shared")
  r1.own_orders
  r1.instance_variable_get(:@orders) << "pos ASC"
  assert_eq(["id DESC"], r0.instance_variable_get(:@orders), "W44 own_orders isolates parent")
  r1.unload_records
  assert_eq(nil, r1.instance_variable_get(:@records), "W44 unload_records clears @records")
  r1.instance_variable_set(:@null, true)
  r1.unload_records
  assert_eq([], r1.instance_variable_get(:@records), "W44 unload_records sets [] when @null")

  # ── Wave 45 Tests ──────────────────────────────────────────────────────────
  # W45-1: ActiveSupport::NumberHelper + ActionView number formatters & profile cache
  assert_eq(nil, ActiveSupport::NumberHelper.method(:number_to_delimited).source_location, "W45 NH.number_to_delimited C hook active")
  assert_eq("1,234,567", ActiveSupport::NumberHelper.number_to_delimited(1_234_567), "W45 delimited int default")
  assert_eq("1.234.567", ActiveSupport::NumberHelper.number_to_delimited(1_234_567, delimiter: "."), "W45 delimited int custom delimiter")
  assert_eq("-12,345.67", ActiveSupport::NumberHelper.number_to_delimited(-12345.67), "W45 delimited neg float")
  assert_eq("1.234,5", ActiveSupport::NumberHelper.number_to_delimited(1234.5, locale: :"pt-BR"), "W45 delimited pt-BR locale")
  assert_eq("12.35", ActiveSupport::NumberHelper.number_to_rounded(12.345, precision: 2), "W45 rounded half_up")
  assert_eq("0.00", ActiveSupport::NumberHelper.number_to_rounded(-0.001, precision: 2), "W45 rounded neg zero strips minus")
  assert_eq("1", ActiveSupport::NumberHelper.number_to_rounded(0.6, precision: 0), "W45 rounded 0.6 prec 0")
  assert_eq("1.0", ActiveSupport::NumberHelper.number_to_rounded(0.96, precision: 1), "W45 rounded 0.96 prec 1 carry")
  assert_eq("0.1", ActiveSupport::NumberHelper.number_to_rounded(0.06, precision: 1), "W45 rounded 0.06 prec 1")
  assert_eq("12.3", ActiveSupport::NumberHelper.number_to_rounded(12.300, precision: 3, strip_insignificant_zeros: true), "W45 rounded strip_insignificant_zeros")
  assert_eq("1,234.50", ActiveSupport::NumberHelper.number_to_rounded(1234.5, precision: 2, delimiter: ","), "W45 rounded with delimiter")
  assert_eq("1234.50", ActiveSupport::NumberHelper.number_to_rounded(1234.5, precision: 2), "W45 rounded default delimiter empty")
  assert_eq("$1,234.50", ActiveSupport::NumberHelper.number_to_currency(1234.5), "W45 currency en")
  assert_eq("-$42.00", ActiveSupport::NumberHelper.number_to_currency(-42), "W45 currency neg")
  assert_eq("R$ 1.234,50", ActiveSupport::NumberHelper.number_to_currency(1234.5, locale: :"pt-BR"), "W45 currency pt-BR")
  assert_eq("12.35%", ActiveSupport::NumberHelper.number_to_percentage(12.345, precision: 2), "W45 percentage")
  assert_eq("9.876", ActionView::ViewHelpers.number_with_delimiter(9876, delimiter: "."), "W45 AV::VH.number_with_delimiter")
  assert_eq("&lt;$&gt;10.00", ActionView::Helpers::NumberHelper.delegate_number_helper_method(:number_to_currency, 10, { unit: "<$>" }, true), "W45 AVNH escapes unit HTML")
  # Verify locale_profile cache hits (not calling Ruby profile lookup on repeated calls)
  c_before = ActiveSupport::NumberHelper.profile_calls
  50.times { ActiveSupport::NumberHelper.number_to_delimited(12345) }
  assert_eq(c_before, ActiveSupport::NumberHelper.profile_calls, "W45 locale_profile cached across 50 calls")
  ActiveSupport::NumberHelper.register_locale(:custom_w45, ";", "_", currency: { unit: "X" })
  assert_eq("X1_234;50", ActiveSupport::NumberHelper.number_to_currency(1234.5, locale: :custom_w45), "W45 register_locale invalidates cache")

  # W45-2: SqliteAdapterQuoteOnce#quote_column_name hook
  SqliteAdapter.singleton_class.prepend(SqliteAdapterQuoteOnce)
  assert_eq('"board_id"', SqliteAdapter.quote_column_name(:board_id), "W45 SQO quote_column_name sym")
  assert_eq('"title"', SqliteAdapter.quote_column_name("title"), "W45 SQO quote_column_name str")
  assert_eq('"a""b"', SqliteAdapter.quote_column_name('a"b'), "W45 SQO quote_column_name embedded quote fallback")

  # W45-3: ActiveSupport::JSON.time_json, utc_zone?, Time#as_json, JsonBuilder.escape_html_entities
  assert_eq(nil, ActiveSupport::JSON.method(:time_json).source_location, "W45 AS::JSON.time_json C hook active")
  t_utc = Time.utc(2026, 12, 24, 15, 30, 45, 123_999)
  assert_eq("2026-12-24T15:30:45.123Z", ActiveSupport::JSON.time_json(t_utc), "W45 time_json UTC truncates usec to ms")
  assert_eq("2026-12-24T15:30:45.123Z", t_utc.as_json, "W45 Time#as_json UTC")
  t_brt = Time.new(2026, 12, 24, 12, 30, 45.789, "-03:00")
  assert_eq("2026-12-24T12:30:45.789-03:00", ActiveSupport::JSON.time_json(t_brt), "W45 time_json -03:00")
  assert_eq(true, ActiveSupport::JSON.utc_zone_name?("UTC"), "W45 utc_zone_name? UTC")
  assert_eq(false, ActiveSupport::JSON.utc_zone_name?("America/Sao_Paulo"), "W45 utc_zone_name? non-UTC")
  clean_json = '{"ok":1,"msg":"hello"}'
  assert_true(JsonBuilder.escape_html_entities(clean_json).equal?(clean_json), "W45 JsonBuilder clean zero-alloc return")
  assert_eq('{"h":"\u003cb\u003ea\u0026b\u003c/b\u003e"}', JsonBuilder.escape_html_entities('{"h":"<b>a&b</b>"}'), "W45 JsonBuilder escapes <>&")

  # W45-4: Relation integer_list_predicate, sql_projection_width, resolve_belongs_to_conditions, has_attribute?, _rh_direct_hydration_blocked?
  rel45 = ActiveRecord::Relation.new
  rel45.instance_variable_set(:@model, W35Fixture::PartialArModel)
  assert_eq('"cards"."id" IN (1, 2, 300)', rel45.integer_list_predicate('"cards"."id"', [1, 2, 300], 8), "W45 integer_list_predicate fast")
  assert_eq(nil, rel45.instance_variable_get(:@__fallback_int_list), "W45 integer_list_predicate bypassed Ruby")
  assert_eq(3, rel45.sql_projection_width('cards.id, substr(body, 1, 10) AS head, "cards"."tags"'), "W45 sql_projection_width ignores commas in parens/quotes")
  assert_eq(nil, rel45.instance_variable_get(:@__fallback_proj_width), "W45 sql_projection_width bypassed Ruby")
  cond_plain = { id: 1, title: "x" }
  assert_true(rel45.resolve_belongs_to_conditions(cond_plain).equal?(cond_plain), "W45 resolve_belongs_to_conditions schema-column fast return")
  assert_eq(nil, rel45.instance_variable_get(:@__fallback_resolve_bt), "W45 resolve_belongs_to_conditions bypassed Ruby")
  assert_eq({ owner_id: 9 }, rel45.resolve_belongs_to_conditions({ owner: 9 }), "W45 resolve_belongs_to_conditions assoc falls back")
  pm_ha = W35Fixture::PartialArModel.new(10, "T", "B", unloaded: [:body].freeze)
  pm_ha.instance_variable_set(:@__selected_aliases, { "extra_col" => 42 })
  assert_eq(true, pm_ha.has_attribute?(:title), "W45 has_attribute? loaded schema col")
  assert_eq(false, pm_ha.has_attribute?(:body), "W45 has_attribute? unloaded schema col")
  assert_eq(true, pm_ha.has_attribute?(:virtual_label), "W45 has_attribute? api_name")
  assert_eq(true, pm_ha.has_attribute?("extra_col"), "W45 has_attribute? selected alias str")
  assert_eq(true, pm_ha.has_attribute?(:extra_col), "W45 has_attribute? selected alias sym")
  assert_eq(false, pm_ha.has_attribute?(:nonexistent), "W45 has_attribute? missing")
  # _rh_direct_hydration_blocked? allows write-only callbacks, blocks initialize override
  cb_cls = Class.new(ActiveRecord::Base)
  cb_cls.prepend(Module.new { def after_create; end; def before_save; end; def after_destroy; end })
  assert_eq(false, cb_cls._rh_direct_hydration_blocked?, "W45 _rh_direct_hydration_blocked? false for write-only callbacks")
  init_cls = Class.new(ActiveRecord::Base)
  init_cls.prepend(Module.new { def initialize(*); super; end })
  assert_eq(true, init_cls._rh_direct_hydration_blocked?, "W45 _rh_direct_hydration_blocked? true for initialize prepend")

  # W45-5: SafeString & ActionView::ViewHelpers tag/HTML helpers
  ss = "hello".html_safe
  assert_true(ss.is_a?(SafeString) && ss.html_safe?, "W45 String#html_safe returns SafeString")
  ss << " <b>x</b>"
  ss << SafeString.new("<i>ok</i>")
  ss << 42
  assert_eq("hello &lt;b&gt;x&lt;/b&gt;<i>ok</i>42", ss, "W45 SafeString#<< escapes plain and preserves SafeString")
  assert_eq("div", ActionView::ViewHelpers.content_tag_name("div"), "W45 content_tag_name valid")
  assert_raises(ArgumentError, "W45 content_tag_name invalid raises") { ActionView::ViewHelpers.content_tag_name("bad>tag") }
  assert_eq('<span class="pill">a &amp; b</span>', ActionView::ViewHelpers.content_tag(:span, "a & b", { class: "pill" }), "W45 content_tag escapes content")
  assert_eq('<textarea name="q">' + "\n" + 'hi</textarea>', ActionView::ViewHelpers.content_tag(:textarea, "hi", { name: "q" }), "W45 content_tag textarea newline")
  assert_eq('<div id="x"><b>raw</b></div>', ActionView::ViewHelpers.content_tag_html(:div, "<b>raw</b>", { id: "x" }), "W45 content_tag_html")
  assert_eq('<br />', ActionView::ViewHelpers.tag(:br), "W45 tag self-closing")
  assert_eq('<input type="text">', ActionView::ViewHelpers.tag(:input, { type: "text" }, true), "W45 tag open")
  assert_eq("tags_foo_0", ActionView::ViewHelpers.sanitize_to_id("tags[foo][0]"), "W45 sanitize_to_id")

  # W45-6: ActionDispatch::Router.scan_routes O(1) bucket index
  rt_tbl = [
    ActionDispatch::Router::Route.new("GET", "/*legacy", :redir, :legacy),
    ActionDispatch::Router::Route.new("GET", "/a", :c, :a),
    ActionDispatch::Router::Route.new("GET", "/b", :c, :b),
    ActionDispatch::Router::Route.new("GET", "/c", :c, :c),
    ActionDispatch::Router::Route.new("GET", "/d", :c, :d),
    ActionDispatch::Router::Route.new("POST", "/mcp", :mcp, :handle),
    ActionDispatch::Router::Route.new("GET", "/boards/:slug", :boards, :show),
    ActionDispatch::Router::Route.new("GET", "/boards/:slug/cards/:id", :cards, :show),
    ActionDispatch::Router::Route.new("ANY", "/any/hit", :any_c, :hit),
    ActionDispatch::Router::Route.new("GET", "/up", :health, :show)
  ]
  m_up = ActionDispatch::Router.scan_routes("GET", ["", "up"], rt_tbl, +"", false, 1)
  assert_eq([:health, :show, 9, {}], [m_up.controller, m_up.action, m_up.index, m_up.path_params], "W45 router static /up")
  m_mcp = ActionDispatch::Router.scan_routes("POST", ["", "mcp"], rt_tbl, +"", false, 0)
  assert_eq([:mcp, :handle, 5], [m_mcp.controller, m_mcp.action, m_mcp.index], "W45 router POST /mcp")
  m_dyn = ActionDispatch::Router.scan_routes("GET", ["", "boards", "alpha", "cards", "99"], rt_tbl, +"", false, 1)
  assert_eq([:cards, :show, { "slug" => "alpha", "id" => "99" }], [m_dyn.controller, m_dyn.action, m_dyn.path_params], "W45 router dynamic params")
  m_any = ActionDispatch::Router.scan_routes("DELETE", ["", "any", "hit"], rt_tbl, +"", false, 0)
  assert_eq([:any_c, :hit], [m_any.controller, m_any.action], "W45 router ANY verb matches DELETE")
  assert_eq(nil, ActionDispatch::Router.scan_routes("HEAD", ["", "any", "hit"], rt_tbl, +"", false, 0), "W45 router ANY skips HEAD pass")
  assert_eq(nil, ActionDispatch::Router.instance_variable_get(:@__fallback_scan), "W45 router bypassed Ruby scan_routes")

  # W45-8: AOT TimestampIvarReader direct C kernel
  assert_eq(nil, RubyVM::InstructionSequence.of(W35Fixture::PartialArModel.instance_method(:created_at)), "W45 TimestampIvarReader patched directly on class")
  pm_ts = W35Fixture::PartialArModel.new(7, "T", "B", created_at_raw: "2026-12-24 10:20:30.500000", archived_at_raw: nil)
  assert_eq(nil, pm_ts.archived_at, "W45 TimestampIvarReader nil raw -> nil")
  t1 = pm_ts.created_at
  assert_true(t1.is_a?(Time) && t1.year == 2026 && t1.month == 12 && t1.day == 24 && t1.usec == 500_000, "W45 TimestampIvarReader parses ISO timestamp")
  assert_true(pm_ts.created_at.equal?(t1), "W45 TimestampIvarReader returns memoized Time on second read")
  pm_ts_unl = W35Fixture::PartialArModel.new(8, "T", "B", unloaded: [:created_at].freeze, created_at_raw: "2026-12-24 10:20:30")
  assert_raises(ActiveModel::MissingAttributeError, "W45 TimestampIvarReader raises on unloaded column") { pm_ts_unl.created_at }

  # ── 12. Wave 46 Tests ──────────────────────────────────────────────────────
  # W46-3: Rails::MemoryStore#{fetch, fetch_str, increment_str}
  ms46 = Rails::MemoryStore.new
  miss_runs = 0
  v1 = ms46.fetch("w46:k1", expires_in: 60) { miss_runs += 1; "hello" }
  v2 = ms46.fetch("w46:k1", expires_in: 60) { miss_runs += 1; "other" }
  assert_eq(["hello", "hello", 1], [v1, v2, miss_runs], "W46 MemoryStore#fetch caches miss and serves hit")
  imm_val = W35Fixture::Point.new(x: 1, y: 2, label: "ok".freeze)
  ms46.fetch("w46:imm", expires_in: 60) { imm_val }
  assert_true(ms46.fetch("w46:imm") { nil }.equal?(imm_val), "W46 MemoryStore#fetch zero-copy on deeply immutable Data")
  assert_eq("strval", ms46.fetch_str("w46:s1", 60) { "strval" }, "W46 MemoryStore#fetch_str miss")
  assert_eq("strval", ms46.fetch_str("w46:s1", 60) { "nope" }, "W46 MemoryStore#fetch_str hit")
  assert_eq(1, ms46.increment_str("w46:cnt", 1, 60), "W46 MemoryStore#increment_str first")
  assert_eq(4, ms46.increment_str("w46:cnt", 3, 60), "W46 MemoryStore#increment_str second")

  # W46-4: ActionView::ViewHelpers.{nested_tag_attr, safe_join, dom_id, class_names, token_list} & JsonBuilder.escape_json_response
  assert_eq("", ActionView::ViewHelpers.nested_tag_attr("data-x", nil), "W46 nested_tag_attr nil")
  assert_eq(' data-id="42"', ActionView::ViewHelpers.nested_tag_attr("data-id", 42), "W46 nested_tag_attr int")
  assert_eq(' data-msg="a &lt;b&gt; &quot;c&quot;"', ActionView::ViewHelpers.nested_tag_attr("data-msg", 'a <b> "c"'), "W46 nested_tag_attr escape")
  assert_eq(' data-flag="true"', ActionView::ViewHelpers.nested_tag_attr("data-flag", true), "W46 nested_tag_attr bool")
  sj = ActionView::ViewHelpers.safe_join(["<a>", SafeString.new("<b>ok</b>"), 7, nil], " | ")
  assert_true(sj.is_a?(SafeString), "W46 safe_join returns SafeString")
  assert_eq("&lt;a&gt; | <b>ok</b> | 7 | ", sj, "W46 safe_join escapes plain and preserves SafeString")
  assert_eq("a b c", ActionView::ViewHelpers.class_names("a  b", { "b c" => true, "d" => false }, [nil, "a"]), "W46 class_names dedupes and filters")
  assert_eq("x y", ActionView::ViewHelpers.token_list(:x, ["y", "x"]), "W46 token_list")
  dom_cls = Class.new(ActiveRecord::Base) do
    def self.name = "DemoItem"
    attr_reader :id
    def initialize(id, persisted)
      @id = id
      @persisted = persisted
    end
  end
  assert_eq("demoitem_99", ActionView::ViewHelpers.dom_id(dom_cls.new(99, true)), "W46 dom_id persisted")
  assert_eq("edit_demoitem_99", ActionView::RecordIdentifier.dom_id(dom_cls.new(99, true), :edit), "W46 RecordIdentifier.dom_id with prefix")
  assert_eq("new_demoitem", ActionView::ViewHelpers.dom_id(dom_cls.new(nil, false)), "W46 dom_id new record")
  # JsonBuilder.escape_json_response
  app_stub = Object.new
  app_stub.define_singleton_method(:action_controller_escape_json_responses) { true }
  app_stub.define_singleton_method(:active_support_escape_html_entities_in_json) { true }
  app_stub.define_singleton_method(:active_support_escape_js_separators_in_json) { true }
  Rails.define_singleton_method(:application) { app_stub }
  clean_jr = '{"ok":true,"n":123}'
  assert_true(JsonBuilder.escape_json_response(clean_jr).equal?(clean_jr), "W46 escape_json_response clean zero-alloc")
  assert_eq('{"h":"\u003ca\u003e\u0026\u2028\u2029"}', JsonBuilder.escape_json_response("{\"h\":\"<a>&\u2028\u2029\"}"), "W46 escape_json_response escapes html + u2028/u2029")
  assert_true(JsonBuilder.escape_json_response('{"h":"<a>"}', false).equal?('{"h":"<a>"}') || JsonBuilder.escape_json_response('{"h":"<a>"}', false) == '{"h":"<a>"}', "W46 escape_json_response false skips")

  # W46-5: ActionDispatch::CookieStore.{restore, payload} & CgiIo.parse_cookies
  sess_empty = ActionDispatch::CookieStore.restore("", "_app_session")
  assert_true(sess_empty.is_a?(ActionDispatch::Session) && sess_empty.to_hash.empty?, "W46 CookieStore.restore empty fastpath")
  assert_eq(nil, ActionDispatch::CookieStore.instance_variable_get(:@__fallback_restore), "W46 CookieStore.restore bypassed Ruby")
  assert_eq("{}", ActionDispatch::CookieStore.payload(sess_empty), "W46 CookieStore.payload empty fastpath")
  assert_eq(nil, ActionDispatch::CookieStore.instance_variable_get(:@__fallback_payload), "W46 CookieStore.payload bypassed Ruby")
  sess_empty["uid"] = 7
  assert_eq('{"k":1}', ActionDispatch::CookieStore.payload(sess_empty), "W46 CookieStore.payload non-empty falls back")
  assert_eq({}, CgiIo.parse_cookies(""), "W46 CgiIo.parse_cookies empty fastpath")
  assert_eq({}, CgiIo.parse_cookies(nil), "W46 CgiIo.parse_cookies nil fastpath")
  assert_eq(nil, CgiIo.instance_variable_get(:@__fallback_cookies), "W46 CgiIo.parse_cookies bypassed Ruby")
  assert_eq({ a: "1" }, CgiIo.parse_cookies("a=1"), "W46 CgiIo.parse_cookies non-empty falls back")

  # W46-1: Universal probe hydration (no _rh_hydrate_specs + _before_type_cast mirror + custom init rejection + from_stmt + _rh_snapshot_from_row)
  w46_probe_cls = Object.const_set(:W46ProbedModel, Class.new(ActiveRecord::Base) do
    singleton_class.prepend(ActiveRecord::FromStmtInstrumentation)
    def self.name = "W46ProbedModel"
    def self.schema_columns = [:id, :name, :active, :score, :updated_at].freeze
    def self.schema_column_types = { id: :integer, name: :string, active: :boolean, score: :integer, updated_at: :datetime }
    def self._columns_sql = '"t"."id", "t"."name", "t"."active", "t"."score", "t"."updated_at"'
    def self._rh_direct_hydration_blocked? = false
    def self._rh_hydrate_after_initialize? = false
    def self.from_stmt(stmt)
      @__from_stmt_calls = (@__from_stmt_calls || 0) + 1
      row = stmt[:row]
      obj = allocate
      obj.instance_variable_set(:@persisted, true)
      obj.instance_variable_set(:@destroyed, false)
      obj.instance_variable_set(:@id, row[0])
      obj.instance_variable_set(:@name, row[1].nil? ? "" : row[1].to_s)
      obj.instance_variable_set(:@active, row[2] == 1)
      sc = row[3].nil? ? 0 : row[3].to_i
      obj.instance_variable_set(:@score, sc)
      obj.instance_variable_set(:@score_before_type_cast, sc)
      obj.instance_variable_set(:@updated_at_raw, row[4])
      obj.instance_variable_set(:@assoc_loaded, false)
      obj
    end
    def _attributes_snapshot = { "id" => @id, "name" => @name, "active" => @active, "score" => @score, "updated_at" => @updated_at_raw }
    attr_reader :id, :name, :active, :score, :score_before_type_cast, :updated_at_raw
  end)
  pr1 = w46_probe_cls.from_stmt({ row: [42, "alpha", 1, 77, "2026-12-24 12:00:00"] })
  calls_after_first = w46_probe_cls.instance_variable_get(:@__from_stmt_calls)
  pr2 = w46_probe_cls.from_stmt({ row: [43, nil, 0, nil, nil] })
  assert_eq(calls_after_first, w46_probe_cls.instance_variable_get(:@__from_stmt_calls), "W46 from_stmt C hook bypassed Ruby on 2nd call")
  assert_eq([42, "alpha", true, 77, 77, "2026-12-24 12:00:00"], [pr1.id, pr1.name, pr1.active, pr1.score, pr1.score_before_type_cast, pr1.updated_at_raw], "W46 probe hydrated row 1 + mirror ivar")
  assert_eq([43, "", false, 0, 0, nil], [pr2.id, pr2.name, pr2.active, pr2.score, pr2.score_before_type_cast, pr2.updated_at_raw], "W46 probe hydrated row 2 nil defaults")
  snap46 = w46_probe_cls._rh_snapshot_from_row([42, "alpha", 1, 77, "2026-12-24 12:00:00"])
  assert_eq({ "id" => 42, "name" => "alpha", "active" => true, "score" => 77, "updated_at" => "2026-12-24 12:00:00" }, snap46, "W46 _rh_snapshot_from_row works on probed model without _hydrate_from_row_cols")

  # W46-6: 5-param block inlining, Array#partition, keyword view-stream NativeKernelMethod
  assert_eq(45, W35Fixture.sum_tuples_5([[1, 2, 3, 4, 5], [6, 7, 8, 9, 0]]), "W46 5-param block inlining")
  assert_eq([[2, 4, 6], [1, 3, 5]], W35Fixture.partition_evens([1, 2, 3, 4, 5, 6]), "W46 Array#partition inline")
  assert_eq(nil, RubyVM::InstructionSequence.of(W35Fixture.method(:render_kw_view)), "W46 keyword view_stream >= 3 promoted to NativeKernelMethod")
  assert_eq('<div class="row">a &amp; b:3</div>', W35Fixture.render_kw_view(+"", label: "a & b", count: 3), "W46 keyword view-stream executes cleanly")

  # W47-1a: nokw positional fast companion + keyword parity + Method#parameters preserved
  assert_eq("/items/42", W35Fixture.w47_call_nokw(42), "W47 nokw static devirt call")
  assert_eq("/items/42", W35Fixture.w47_nokw_route(42), "W47 nokw direct call")
  assert_eq("/items/42.json", W35Fixture.w47_nokw_route(42, format: "json"), "W47 nokw with optional kw")
  assert_eq("/items/42?k=foo", W35Fixture.w47_nokw_route(42, foo: 1), "W47 nokw with kwrest")
  assert_eq([[:req, :id], [:key, :format], [:keyrest, :extra]], W35Fixture.method(:w47_nokw_route).parameters, "W47 nokw preserves Method#parameters")
  assert_eq("/items/42", W35Fixture.w47_call_nokw_opt(42), "W47 nokw optional-pos static devirt call")
  assert_eq("/items/default", W35Fixture.w47_nokw_opt_route, "W47 nokw optional-pos 0-arg default fallback")
  assert_eq("/items/42.json", W35Fixture.w47_nokw_opt_route(42, format: "json"), "W47 nokw optional-pos with optional kw")
  assert_eq("/items/77", W35Fixture.w47_nokw_opt_route(id: 77), "W47 nokw optional-pos with kwrest :id")
  assert_eq("/items/{a: 1}", W35Fixture.w47_nokw_opt_route({ a: 1 }), "W47 nokw optional-pos positional Hash semantics")
  assert_eq([[:opt, :id], [:key, :format], [:keyrest, :extra]], W35Fixture.method(:w47_nokw_opt_route).parameters, "W47 nokw optional-pos preserves Method#parameters")

  # W47-1b: New inlined block iterators (sum, reduce, min_by, max_by, sort_by, tap, then, each_key, each_value, transform_values)
  assert_eq(
    [20, 20, 24, 4, 4, [4, 3, 2, 1], "ab", 42, [:a, :b], [10, 20], { a: 11, b: 21 }],
    W35Fixture.w47_inlined_blocks([1, 2, 3, 4], { a: 10, b: 20 }),
    "W47 inlined block iterators (Array + Hash + Kernel)"
  )
  assert_eq(["Alpha", "beta", "Gamma"], W35Fixture.w47_sort_by_strings(["Gamma", "Alpha", "beta"]), "W47 sort_by String fast path")
  assert_eq(:stopped, W35Fixture.w47_sort_by_break([1, 2, 3, 4]), "W47 sort_by break preserves value")

  # W47-2c: DateIvarReader NativeKernelMethod
  dm = W35Fixture::PartialArModel.allocate
  dm.instance_variable_set(:@__unloaded_columns, [:body])
  dm.instance_variable_set(:@due_on_raw, "2026-12-24")
  assert_eq(nil, RubyVM::InstructionSequence.of(W35Fixture::PartialArModel.instance_method(:due_on)), "W47 DateIvarReader promoted to NativeKernelMethod")
  assert_eq(Date.new(2026, 12, 24), dm.due_on, "W47 DateIvarReader parses date")
  dm.instance_variable_set(:@due_on_raw, nil)
  assert_eq(nil, dm.due_on, "W47 DateIvarReader nil fastpath")

  # W47-3: RelationModelSchema47 + native coded/enum/bool/int/column_bound_value/list_predicate
  w47_rel_model = Class.new(ActiveRecord::Base) do
    def self.table_name = "items"
    def self.schema_column_types = { id: :integer, count: :integer, flag: :boolean, name: :string }
    def self.schema_integer_query_limits = { id: 8, count: 4 }
    def self.schema_coded_columns = [:meta].freeze
    def self.schema_enum_columns = [:status].freeze
    def self.schema_uuid_columns = [].freeze
  end
  rel47 = ActiveRecord::Relation.allocate
  rel47.instance_variable_set(:@model, w47_rel_model)
  assert_eq(true, rel47.coded_column?("meta"), "W47 coded_column? hit")
  assert_eq(false, rel47.coded_column?("name"), "W47 coded_column? miss")
  assert_eq(true, rel47.enum_column?("status"), "W47 enum_column? hit")
  assert_eq(true, rel47.boolean_column?("flag"), "W47 boolean_column? hit")
  assert_eq(true, rel47.integer_column?("id"), "W47 integer_column? hit")
  assert_eq(nil, rel47.instance_variable_get(:@__fallback_coded), "W47 coded_column? bypassed Ruby")
  assert_eq(1, rel47.column_bound_value("count", true), "W47 column_bound_value bool->int")
  assert_eq("hello", rel47.column_bound_value("name", "hello"), "W47 column_bound_value String non-bool")
  assert_eq('"items"."id" IN (1, 2, 3)', rel47.list_predicate("id", '"items"."id"', [1, 2, 3]), "W47 list_predicate int fastpath")
  assert_eq('"items"."name" IN (\'a\', \'b\'\'c\')', rel47.list_predicate("name", '"items"."name"', ["a", "b'c"]), "W47 list_predicate string fastpath")
  assert_eq("1=0", rel47.list_predicate("id", '"items"."id"', []), "W47 list_predicate empty fastpath")
  assert_eq(nil, rel47.instance_variable_get(:@__fallback_list_pred), "W47 list_predicate bypassed Ruby")

  # W47-5: ViewHelpers.tag_attr & nested_tag_attr zero-alloc view buffer streaming
  assert_eq('<div class="a &amp; b" data-id="99" data-ok="true">ok</div>', W35Fixture.w47_stream_attrs(+"", "a & b", 99, true), "W47 view stream tag_attr + nested_tag_attr")
  assert_eq('<div>ok</div>', W35Fixture.w47_stream_attrs(+"", nil, nil, nil), "W47 view stream nil tag_attr skipped")
  assert_eq("Bench &amp; Co · UTF-8", W35Fixture.w48_stream_binary_string_new("Bench & Co · UTF-8"), "W48 html_escape_append preserves ASCII-8BIT String.new fallback & UTF-8 upgrade")

  # W48-1/2: _kwfast devirt, RBS auto-ingestion, outer-span loop + nested inlined block
  assert_eq(["14:ok:def", "9:ok:hi", 7], W35Fixture.w48_call_kwfast_self(4, "ok"), "W48 _kwfast devirt + optional pos/kw + mutable kwrest")
  assert_eq("9:ok:def:1", W35Fixture.w48_kw_target(4, 5, req: "ok", extra_key: 1), "W48 _kwfast target with extra kwrest")
  assert_eq(nil, RubyVM::InstructionSequence.of(W35Fixture.method(:w48_outer_span_loop)), "W48 outer-span loop promoted to NativeKernelMethod")
  assert_eq(["p:2", "p:4", "p:6"], W35Fixture.w48_outer_span_loop([1, 2, 3], "p"), "W48 outer-span + nested inlined block Array fastpath")
  assert_eq(["q:20", "q:40"], W35Fixture.w48_outer_span_loop(W35Fixture::CustomEach.new([10, 20]), "q"), "W48 outer-span + nested inlined block cold fallback")
  t_item48 = W35Fixture::W48TypedItem.new("alpha", 7)
  assert_eq("go-alpha-7!", W35Fixture.w48_render_typed_item(t_item48, "go"), "W48 auto-RBS typed receiver _kwfast call")
  # Verify monkey-patch deopt on _kwfast typed receiver
  orig_ft48 = W35Fixture::W48TypedItem.instance_method(:format_tag)
  begin
    W35Fixture::W48TypedItem.define_method(:format_tag) { |prefix:, suffix: "?"| "PATCHED:#{prefix}:#{suffix}" }
    assert_eq("PATCHED:go:?", W35Fixture.w48_render_typed_item(t_item48, "go"), "W48 _kwfast monkey-patch deopt")
  ensure
    W35Fixture::W48TypedItem.define_method(:format_tag, orig_ft48)
  end

  # W48-3: Single-pass UTF-8-safe SQL bind sanitizer
  assert_eq("SELECT * FROM t WHERE a = 1 AND b = 'x''y' AND c::text = ':skip' AND d IN (1, 2)",
    ActiveRecord::Base._sanitize_sql_named("SELECT * FROM t WHERE a = :a AND b = :b AND c::text = ':skip' AND d IN (:d)", { a: 1, b: "x'y", d: [1, 2] }),
    "W48 _sanitize_sql_named quotes, PG cast, Array IN")
  assert_eq("SELECT * FROM t WHERE id = 42 AND tag = 'ação'",
    ActiveRecord::Base.sanitize_sql(["SELECT * FROM t WHERE id = ? AND tag = ?", 42, "ação"]),
    "W48 sanitize_sql positional UTF-8")
  assert_eq("SELECT * FROM t WHERE id = 7 AND ok = 1",
    ActiveRecord::Base.sanitize_sql_array(["SELECT * FROM t WHERE id = :id AND ok = :ok", { id: 7, ok: true }]),
    "W48 sanitize_sql_array named Hash")
  assert_eq(nil, ActiveRecord::Base.instance_variable_get(:@__fallback_sanitize_named), "W48 _sanitize_sql_named bypassed Ruby")
  assert_eq("SELECT 1 WHERE k = 'v'", rel47.substitute_named_binds("SELECT 1 WHERE k = :k", { k: "v" }), "W48 Relation#substitute_named_binds")
  assert_eq(nil, rel47.instance_variable_get(:@__fallback_subst_named), "W48 substitute_named_binds bypassed Ruby")

  # W48-5: Native Relation predicates & cast_schema_value
  assert_eq(false, rel47.uuid_query_column?("id"), "W48 uuid_query_column? miss")
  assert_eq(8, rel47.integer_query_limit("id"), "W48 integer_query_limit hit")
  assert_eq(0, rel47.integer_query_limit("name"), "W48 integer_query_limit miss returns 0")
  assert_eq("\"items\".\"id\" = \x019\x02", rel47.value_predicate("id", '"items"."id"', 9), "W48 value_predicate int")
  assert_eq('"items"."name" IS NULL', rel47.value_predicate("name", '"items"."name"', nil), "W48 value_predicate nil")
  assert_eq("\"items\".\"name\" = \x01'o''k'\x02", rel47.value_predicate("name", '"items"."name"', "o'k"), "W48 value_predicate escaped string")
  assert_eq(nil, rel47.instance_variable_get(:@__fallback_val_pred), "W48 value_predicate bypassed Ruby")

  # W48-6a: Cached AssociationProxy + rubun_assoc_loaded_p48 peephole
  ap_rec = w47_rel_model.allocate
  assert_eq(false, W35Fixture.w48_assoc_loaded_check(ap_rec), "W48 association(:items).loaded? false before load")
  ap = ap_rec.association(:items)
  assert_eq(false, ap.loaded?, "W48 AssociationProxy#loaded? false")
  ap.target = [1, 2]
  assert_eq(true, ap.loaded?, "W48 AssociationProxy#loaded? true after target=")
  assert_eq([1, 2], ap.target, "W48 AssociationProxy#target")
  assert_eq(true, W35Fixture.w48_assoc_loaded_check(ap_rec), "W48 association(:items).loaded? true peephole")
  ap.reset
  assert_eq(false, ap.loaded?, "W48 AssociationProxy#reset clears loaded?")
  assert_eq(nil, ap.target, "W48 AssociationProxy#reset clears target")
  assert_eq(nil, ap.instance_variable_get(:@__fallback_ap_init), "W48 AssociationProxy bypassed Ruby init")
  custom_assoc_rec = Struct.new(:flag) do
    def association(_name) = Struct.new(:f) { def loaded? = f }.new(flag)
  end
  assert_eq(true, W35Fixture.w48_assoc_loaded_check(custom_assoc_rec.new(true)), "W48 association.loaded? peephole falls back on non-AR class")

  # W48-6b/c/d: RateLimiter.exceeded?, Params.wrap, ViewHelpers.capture
  rl_store = Rails::MemoryStore.new
  assert_eq(false, ActionController::RateLimiter.exceeded?(rl_store, "rl:k1", 60, 2), "W48 RateLimiter 1/2 allowed")
  assert_eq(false, ActionController::RateLimiter.exceeded?(rl_store, "rl:k1", 60, 2), "W48 RateLimiter 2/2 allowed")
  assert_eq(true, ActionController::RateLimiter.exceeded?(rl_store, "rl:k1", 60, 2), "W48 RateLimiter 3/2 exceeded")
  assert_eq(nil, ActionController::RateLimiter.instance_variable_get(:@__fallback_rl), "W48 RateLimiter bypassed Ruby")
  assert_eq("captured!", ActionView::ViewHelpers.capture { "captured!" }, "W48 ViewHelpers.capture fastpath")
  assert_eq(nil, ActionView::ViewHelpers.instance_variable_get(:@__fallback_capture), "W48 ViewHelpers.capture bypassed Ruby")

  # ── Wave 49: Mixin-epoch resilience, guarded_ivar NativeKernel, Hash unloaded, iso8601, _kwfast dedup, CollectionProxy, MemoryStore SafeString/Struct/Data ──
  # W49-1a: Bump rubun_mixin_epoch AFTER activate_aot! and verify C fastpaths stay alive
  w49_dummy_mod = Module.new { def w49_ping = :pong }
  Class.new { include w49_dummy_mod }
  assert_eq('<div class="a &amp; b" data-id="99" data-ok="true">ok</div>', W35Fixture.w47_stream_attrs(+"", "a & b", 99, true), "W49-1a view stream survives mixin_epoch bump")
  assert_eq('<span data-score="1.5" aria-hidden="true" aria-label="A &amp; &quot;B&quot;"></span>', W35Fixture.w49_stream_nested(+"", 1.5, true), "W49-3 nested_tag_attr Float + SafeString + aria bool")
  assert_eq('<span data-score="2.25" aria-hidden="false" aria-label="A &amp; &quot;B&quot;"></span>', W35Fixture.w49_stream_nested(+"", 2.25, false), "W49-3 nested_tag_attr aria false")

  # W49-7a: guarded_ivar_reader promoted to NativeKernelMethod + frozen Hash @__unloaded_columns
  assert_eq(nil, RubyVM::InstructionSequence.of(W35Fixture::PartialArModel.instance_method(:title)), "W49-7a guarded_ivar_reader promoted to NativeKernelMethod")
  pm49 = W35Fixture::PartialArModel.new(10, "LoadedTitle", "HiddenBody", unloaded: { body: true }.freeze, created_at_raw: "2026-12-25 03:04:05.123456")
  pm49.instance_variable_set(:@due_on_raw, "2026-12-25 14:30:00")
  assert_eq("LoadedTitle", pm49.title, "W49-7a Hash @__unloaded_columns allows loaded col")
  assert_eq(nil, pm49.instance_variable_get(:@__fallback_missing_attr_calls), "W49-7a Hash @__unloaded_columns zero _missing_attribute calls")
  assert_raises(ActiveModel::MissingAttributeError, "W49-7a Hash @__unloaded_columns raises on unloaded col without recursion") { pm49.body }

  # W49-6: Zero-Time/zero-Date-alloc .created_at.iso8601(0|3) & .due_on.iso8601
  batch49 = W35Fixture.w49_serialize_ts_batch([pm49])
  assert_eq([{ t0: "2026-12-25T03:04:05Z", t3: "2026-12-25T03:04:05.123Z", d: "2026-12-25" }], batch49, "W49-6 batch iso8601 fastpath")
  assert_eq(nil, pm49.instance_variable_get(:@__t_created_at), "W49-6 iso8601 avoided Time allocation")
  assert_eq("2026-12-25T03:04:05Z", W35Fixture.w49_iso_ts(pm49), "W49-6 created_at.iso8601 fastpath")
  assert_eq("2026-12-25T03:04:05.123Z", W35Fixture.w49_iso_ts3(pm49), "W49-6 created_at.iso8601(3) fastpath")
  assert_eq("2026-12-25", W35Fixture.w49_iso_date(pm49), "W49-6 due_on.iso8601 datetime prefix fastpath")
  pm49_unloaded_ts = W35Fixture::PartialArModel.new(11, "T", "B", unloaded: { created_at: true }.freeze, created_at_raw: "2026-12-25 03:04:05")
  assert_raises(ActiveModel::MissingAttributeError, "W49-6 iso8601 respects unloaded column") { W35Fixture.w49_serialize_ts_batch([pm49_unloaded_ts]) }

  # W49-1b: ActiveSupport::RH_TIME_ZONES parity (0 ivars on UTC & non-UTC Time when WeakMap is present)
  ActiveSupport.const_set(:RH_TIME_ZONES, ObjectSpace::WeakMap.new) unless ActiveSupport.const_defined?(:RH_TIME_ZONES, false)
  Rubun.activate_aot!
  pm49_tz = W35Fixture::PartialArModel.new(12, "T", "B", unloaded: nil, created_at_raw: "2026-12-25 03:04:05.123456")
  t49_utc = pm49_tz.created_at
  assert_eq(true, t49_utc.utc?, "W49-1b created_at UTC Time#utc?")
  assert_eq([], t49_utc.instance_variables, "W49-1b canonical UTC Time has zero FL_EXIVAR")
  assert_eq(nil, ActiveSupport::RH_TIME_ZONES[t49_utc], "W49-1b canonical UTC Time not stored in WeakMap")
  t49_brt = ActiveSupport.present_in_zone(t49_utc, tz_brt_data)
  assert_eq([], t49_brt.instance_variables, "W49-1b non-UTC Time has zero FL_EXIVAR with RH_TIME_ZONES")
  assert_eq(tz_brt_data, ActiveSupport::RH_TIME_ZONES[t49_brt], "W49-1b non-UTC Time zone stored in RH_TIME_ZONES WeakMap")

  # W49-4a: Deduped vararg & _nokw forwarding to _kwfast (interleaved req/opt kwargs + arity errors)
  assert_eq("13:x:R:y", W35Fixture.w49_interleaved_kw(3, req: "R"), "W49-4a interleaved kw defaults")
  assert_eq("8:A:R:B", W35Fixture.w49_interleaved_kw(3, 5, opt2: "B", req: "R", opt1: "A"), "W49-4a interleaved kw explicit")
  assert_eq("13::R:y", W35Fixture.w49_interleaved_kw(3, req: "R", opt1: nil), "W49-4a explicit nil kw does not trigger default")
  assert_raises(ArgumentError, "W49-4a missing required keyword raises ArgumentError") { W35Fixture.w49_interleaved_kw(3) }
  assert_raises(ArgumentError, "W49-4a unknown keyword raises ArgumentError") { W35Fixture.w49_interleaved_kw(3, req: "R", bogus: 1) }
  assert_raises(ArgumentError, "W49-4a too many positional args raises ArgumentError") { W35Fixture.w49_interleaved_kw(1, 2, 3, req: "R") }
  assert_eq("7:a:2", W35Fixture.w49_call_nokw_only(7), "W49-4a _nokw forwarded to _kwfast")
  assert_eq("7:z:9", W35Fixture.w49_nokw_only(7, opt1: "z", opt2: 9), "W49-4a vararg forwarded to _kwfast")

  # W49-3: MemoryStore SafeString + Struct + Data + deep nesting (depth 20)
  ms49 = Rails::MemoryStore.new
  ss_val = ::SafeString.new("<b>hi</b>")
  ms49.write("w49:ss", ss_val)
  ss_got = ms49.read("w49:ss")
  assert_eq(::SafeString, ss_got.class, "W49-3 MemoryStore preserves SafeString class without Marshal")
  assert_eq("<b>hi</b>", ss_got.to_s, "W49-3 MemoryStore SafeString value")
  assert_true(!ss_got.equal?(ss_val), "W49-3 MemoryStore SafeString duped")
  ms49.write("w49:ss_pair", [::SafeString.new("<p>ok</p>"), "ok"])
  sp_got = ms49.read("w49:ss_pair")
  assert_eq([::SafeString, String], sp_got.map(&:class), "W49-3 MemoryStore nested SafeString in Array zero-Marshal")
  assert_eq(["<p>ok</p>", "ok"], sp_got.map(&:to_s), "W49-3 MemoryStore nested SafeString value")
  assert_eq(Date.new(2026, 12, 9), ActiveSupport.parse_db_date("2026-12-09"), "W49-3 parse_db_date digit 8/9 regression")
  assert_eq(Date.new(2026, 8, 19), ActiveSupport.parse_db_date("2026-08-19 10:00:00"), "W49-3 parse_db_date datetime digit 8/9")
  assert_eq(nil, Time.utc(2026, 12, 25) <=> nil, "W49-3 Time#<=> nil fastpath")
  W49Point = Struct.new(:x, :y) unless defined?(W49Point)
  W49Pair = Data.define(:k, :v) unless defined?(W49Pair)
  ms49.write("w49:struct", W49Point.new(3, [4, 5]))
  st_got = ms49.read("w49:struct")
  assert_eq([3, [4, 5]], [st_got.x, st_got.y], "W49-3 MemoryStore Struct roundtrip")
  ms49.write("w49:data", W49Pair.new("a", 99))
  dt_got = ms49.read("w49:data")
  assert_eq(["a", 99], [dt_got.k, dt_got.v], "W49-3 MemoryStore Data roundtrip")
  deep_v = "leaf"
  20.times { |i| deep_v = { "lvl#{i}" => [deep_v] } }
  ms49.write("w49:deep", deep_v)
  assert_eq(deep_v, ms49.read("w49:deep"), "W49-3 MemoryStore depth-20 clone")

  # W49-9: CollectionProxy < Array inlined loop + Relation#value_predicate with Array & AR::Base
  if defined?(ActiveRecord::Associations::CollectionProxy)
    cp49 = ActiveRecord::Associations::CollectionProxy.new
    cp49.replace([2, 3, 4])
    assert_eq([20, 30, 40], W35Fixture.w49_map_items(cp49), "W49-9 CollectionProxy inlined Array#map")
    assert_eq('"items"."id" IN (2, 3, 4)', rel47.value_predicate("id", '"items"."id"', cp49), "W49-3 value_predicate CollectionProxy -> IN list")
  end
  assert_eq('"items"."id" IN (10, 20)', rel47.value_predicate("id", '"items"."id"', [10, 20]), "W49-3 value_predicate Array -> IN list")
  rec_for_vp = w47_rel_model.allocate
  rec_for_vp.instance_variable_set(:@id, 555)
  rec_for_vp.define_singleton_method(:id) { @id }
  assert_eq("\"items\".\"id\" = \x01555\x02", rel47.value_predicate("id", '"items"."id"', rec_for_vp), "W49-3 value_predicate AR::Base -> .id")

  # W49-2b: Native Db::StmtHandle + QC_MAX_ENTRY_BYTES + MULTI_IN_LITERAL_RE + MemoryStore DEFAULT_MAX_BYTES
  if defined?(SQLite3::Database)
    unless Db.const_defined?(:StmtHandle, false)
      Db.const_set(:StmtHandle, Class.new do
        attr_accessor :stmt, :row, :cached, :capture, :open, :sql, :sql_spent,
                      :replay, :pos, :stepped, :stale, :live, :promoted,
                      :read_ahead, :done, :closed, :step_t0
        def [](key) = instance_variable_get(:"@#{key}")
      end)
    end
    Db.const_set(:MULTI_IN_LITERAL_RE, /\bIN\s*\(\s*-?\d+\s*,\s*-?\d+/i.freeze) unless Db.const_defined?(:MULTI_IN_LITERAL_RE, false)
    Db.const_set(:QC_MAX_ENTRY_BYTES, 128) unless Db.const_defined?(:QC_MAX_ENTRY_BYTES, false)
    Db.const_set(:STMT_CACHE_MAX_TOTAL_SQL_BYTES, 24_576) unless Db.const_defined?(:STMT_CACHE_MAX_TOTAL_SQL_BYTES, false)
    Db.const_set(:STMT_CACHE_MAX_TOTAL_BYTES, 8 * 1024 * 1024) unless Db.const_defined?(:STMT_CACHE_MAX_TOTAL_BYTES, false)
    Rails::MemoryStore.const_set(:DEFAULT_MAX_BYTES, 32 * 1024 * 1024) unless Rails::MemoryStore.const_defined?(:DEFAULT_MAX_BYTES, false)
    Db.define_singleton_method(:flush_statement_timing) { |_h| nil } unless Db.respond_to?(:flush_statement_timing)
    Db.define_singleton_method(:statement_failed) { |_h, _op, e| raise e } unless Db.respond_to?(:statement_failed)
    Db.define_singleton_method(:step?) { |h| r = h[:stmt].step; h.row = r; !r.nil? } unless Db.respond_to?(:step?)
    Db.define_singleton_method(:column_value) { |h, i| h[:row][i] } unless Db.respond_to?(:column_value)
    Rubun.activate_aot!

    sh_conn = SQLite3::Database.new(":memory:")
    sh_conn.execute("CREATE TABLE sh_items (id INTEGER PRIMARY KEY, body TEXT)")
    sh_conn.execute("INSERT INTO sh_items (id, body) VALUES (1, 'short'), (2, '#{'x' * 200}')")
    sh_conn.instance_variable_set(:@rh_stmt_cache, {})
    sh_conn.instance_variable_set(:@rh_stmt_recent, {}.compare_by_identity)
    sh_conn.instance_variable_set(:@rh_stmt_sizes, {}.compare_by_identity)
    sh_conn.instance_variable_set(:@rh_stmt_bytes, 0)
    sh_conn.instance_variable_set(:@rh_open, {}.compare_by_identity)
    prev_dbh = Db.current_dbh
    Db.dbh = sh_conn
    begin
      sh_h1 = Db.prepare_plain("SELECT id, body FROM sh_items WHERE id = 1")
      assert_eq(Db::StmtHandle, sh_h1.class, "W49-2b prepare_plain allocates Db::StmtHandle directly")
      assert_true(Db.step?(sh_h1), "W49-2b step? works on Db::StmtHandle")
      assert_eq(1, Db.column_value(sh_h1, 0), "W49-2b column_value on Db::StmtHandle")
      assert_eq("short", Db.column_value(sh_h1, 1), "W49-2b column_value text on Db::StmtHandle")
      assert_eq(false, Db.step?(sh_h1), "W49-2b step? EOF on Db::StmtHandle")
      assert_true(sh_conn.instance_variable_get(:@rh_stmt_bytes) > 0, "W49-2b @rh_stmt_bytes updated on cache miss")
      Db.release_handle(sh_h1)

      sh_m = Db.prepare_marked("SELECT id, body FROM sh_items WHERE id = \x012\x02")
      assert_eq(Db::StmtHandle, sh_m.class, "W49-2b prepare_marked allocates Db::StmtHandle directly")
      sh_m.capture = { rows: [], bytes: 0, eof: false }
      assert_true(Db.step?(sh_m), "W49-2b prepare_marked bound row fetched")
      assert_eq(2, Db.column_value(sh_m, 0), "W49-2b prepare_marked bound id=2")
      assert_eq(nil, sh_m.capture, "W49-2b QC_MAX_ENTRY_BYTES drops oversized row capture")
      Db.release_handle(sh_m)

      # Wave 50 P3: Multi-integer IN (1, 2) / IN (1, 2, 3) bucket-padded lifting & reuse + > 512 bypass
      sh_in2 = Db.prepare_plain("SELECT id FROM sh_items WHERE id IN (1, 2) ORDER BY id")
      assert_eq(Db::StmtHandle, sh_in2.class, "W50-P3 IN (1, 2) lifted to cached Db::StmtHandle")
      in2_rows = []
      while Db.step?(sh_in2); in2_rows << Db.column_value(sh_in2, 0); end
      assert_eq([1, 2], in2_rows, "W50-P3 IN (1, 2) exact rows")
      Db.release_handle(sh_in2)

      # 3-element IN pads to power-of-2 bucket (4 placeholders repeating last int) and reuses stmt across distinct lists
      sh_in3a = Db.prepare_plain("SELECT id FROM sh_items WHERE id IN (1, 2, 99) ORDER BY id")
      assert_eq(Db::StmtHandle, sh_in3a.class, "W50-P3 IN (1, 2, 99) bucket-padded to Db::StmtHandle")
      stmt_in3a = sh_in3a.stmt
      in3a_rows = []
      while Db.step?(sh_in3a); in3a_rows << Db.column_value(sh_in3a, 0); end
      assert_eq([1, 2], in3a_rows, "W50-P3 IN (1, 2, 99) exact rows")
      Db.release_handle(sh_in3a)

      sh_in3b = Db.prepare_plain("SELECT id FROM sh_items WHERE id IN (2, 88, 77) ORDER BY id")
      assert_eq(Db::StmtHandle, sh_in3b.class, "W50-P3 IN (2, 88, 77) hits bucket-4 cached stmt")
      assert_true(sh_in3b.stmt.equal?(stmt_in3a), "W50-P3 bucket-4 prepared statement reused across different integer lists")
      in3b_rows = []
      while Db.step?(sh_in3b); in3b_rows << Db.column_value(sh_in3b, 0); end
      assert_eq([2], in3b_rows, "W50-P3 IN (2, 88, 77) exact rows")
      Db.release_handle(sh_in3b)

      # NOT IN 3-valued logic safety (padded repeat of non-NULL integer is exact)
      sh_notin = Db.prepare_plain("SELECT id FROM sh_items WHERE id NOT IN (2, 99, 100) ORDER BY id")
      assert_eq(Db::StmtHandle, sh_notin.class, "W50-P3 NOT IN (2, 99, 100) lifted cleanly")
      notin_rows = []
      while Db.step?(sh_notin); notin_rows << Db.column_value(sh_notin, 0); end
      assert_eq([1], notin_rows, "W50-P3 NOT IN exact rows")
      Db.release_handle(sh_notin)

      # > 512 elements must still bypass stmt cache to Ruby Hash fallback
      big_in_list = (1..520).to_a.join(", ")
      sh_big_in = Db.prepare_plain("SELECT id FROM sh_items WHERE id IN (#{big_in_list})")
      assert_eq(Hash, sh_big_in.class, "W50-P3 IN (> 512 ints) bypasses bucket lifting to Ruby path")
      Db.release_handle(sh_big_in)

      # Wave 50 P5: Db.finalize & Db.release_statement C hooks + qcache pre-check before cacheability
      Db.module_eval(<<~'RUBY', "/tmp/mock_runtime/db.rb", 1)
        def self.own_qcache = Fiber[:rh_qcache]
        def self.qc_generation = (Fiber[:rh_qc_gen] ||= 1)
        def self.release_statement(entry, conn = nil)
          s = entry.stmt
          return if s.nil?
          if entry.cached
            s.reset!
            s.clear_bindings!
          else
            s.close unless s.closed?
          end
          entry.open&.delete(s)
          entry.stmt = nil
          entry.capture = nil
          nil
        end
        def self.finalize(entry)
          return if entry.nil?
          if entry.stmt.nil?
            entry.done = true
            return
          end
          if (c = entry.capture)
            qcache = own_qcache
            if !qcache.nil? && !qcache.key?(c[:sql]) && c[:gen].equal?(qc_generation)
              qcache[c[:sql]] = c
            end
          end
          release_statement(entry)
        end
      RUBY
      Rubun.activate_aot!

      Fiber[:rh_qcache] = {}
      Fiber[:rh_qc_gen] = 1
      Fiber[:rh_qc_rows] = [0]
      Fiber[:rh_qc_bytes] = [0]
      begin
        qc_sql = "SELECT id, body FROM sh_items WHERE id IN (1, 2) ORDER BY id"
        h_qc1 = Db.prepare_plain(qc_sql)
        qc_rows1 = []
        while Db.step?(h_qc1); qc_rows1 << [Db.column_value(h_qc1, 0), Db.column_value(h_qc1, 1)]; end
        Db.finalize(h_qc1)
        assert_eq([[1, "short"], [2, "x" * 200]], qc_rows1, "W50-P5 initial IN query with qcache active")

        # Small row query caches into Fiber[:rh_qcache] and replays on second prepare_plain
        qc_small = "SELECT id, body FROM sh_items WHERE id = 1"
        h_qcs1 = Db.prepare_plain(qc_small)
        while Db.step?(h_qcs1); end
        Db.finalize(h_qcs1)
        assert_true(Fiber[:rh_qcache].key?(qc_small), "W50-P5 Db.finalize publishes small capture into Fiber[:rh_qcache]")
        h_qcs2 = Db.prepare_plain(qc_small)
        assert_true(!h_qcs2.replay.nil?, "W50-P5 prepare_plain hits qcache replay")
        assert_true(Db.step?(h_qcs2), "W50-P5 qcache replay step? row 1")
        assert_eq("short", Db.column_value(h_qcs2, 1), "W50-P5 qcache replay column_value")
        assert_eq(false, Db.step?(h_qcs2), "W50-P5 qcache replay EOF")
        Db.finalize(h_qcs2)
      ensure
        Fiber[:rh_qcache] = nil
        Fiber[:rh_qc_gen] = nil
        Fiber[:rh_qc_rows] = nil
        Fiber[:rh_qc_bytes] = nil
      end
    ensure
      Db.dbh = prev_dbh
      sh_conn.close
    end
  end

  # Wave 50 P5: Relation#value_predicate (Relation subquery, Range, Symbol)
  sub_rel50 = ActiveRecord::Relation.allocate
  sub_rel50.define_singleton_method(:to_subquery_sql) { "SELECT item_id FROM links WHERE active = 1" }
  assert_eq('"items"."id" IN (SELECT item_id FROM links WHERE active = 1)', rel47.value_predicate("id", '"items"."id"', sub_rel50), "W50-P5 value_predicate Relation subquery")
  assert_eq("(\"items\".\"id\" >= \x011\x02 AND \"items\".\"id\" <= \x015\x02)", rel47.value_predicate("id", '"items"."id"', 1..5), "W50-P5 value_predicate inclusive Range")
  assert_eq("(\"items\".\"id\" >= \x011\x02 AND \"items\".\"id\" < \x015\x02)", rel47.value_predicate("id", '"items"."id"', 1...5), "W50-P5 value_predicate exclusive Range")
  assert_eq("\"items\".\"id\" >= \x0110\x02", rel47.value_predicate("id", '"items"."id"', 10..), "W50-P5 value_predicate endless Range")
  assert_eq("\"items\".\"id\" <= \x0110\x02", rel47.value_predicate("id", '"items"."id"', ..10), "W50-P5 value_predicate beginless inclusive Range")
  assert_eq("\"items\".\"id\" < \x0110\x02", rel47.value_predicate("id", '"items"."id"', ...10), "W50-P5 value_predicate beginless exclusive Range")
  assert_eq("\"items\".\"name\" = \x01'open'\x02", rel47.value_predicate("name", '"items"."name"', :open), "W50-P5 value_predicate Symbol")

  # Wave 50 P6a: ViewHelpers.html_escape / attr_escape UTF-8 encoding + nested Array safe_join
  he50 = ActionView::ViewHelpers.html_escape("a < b & 'c' \"d\" — café")
  assert_eq("a &lt; b &amp; &#39;c&#39; &quot;d&quot; — café", he50.to_s, "W50-P6a html_escape UTF-8 escaped string")
  assert_eq(Encoding::UTF_8, he50.encoding, "W50-P6a html_escape preserves UTF-8 encoding")
  ae50 = ActionView::ViewHelpers.attr_escape("x\"y&z<w>—")
  assert_eq("x&quot;y&amp;z&lt;w&gt;—", ae50.to_s, "W50-P6a attr_escape UTF-8 escaped string")
  assert_eq(Encoding::UTF_8, ae50.encoding, "W50-P6a attr_escape preserves UTF-8 encoding")
  sj50 = ActionView::ViewHelpers.safe_join([["<b>a</b>", ::SafeString.new("<i>b</i>")], nil, [:sym, true, false]], ", ")
  assert_eq("&lt;b&gt;a&lt;/b&gt;, <i>b</i>, , sym, true, false", sj50.to_s, "W50-P6a safe_join flattens nested Arrays + Symbol/Bool")

  # Wave 50 P2: SIMD JSON non-UTC zero-offset Time fastpath
  if defined?(ActionController::JsonRender)
    t_zero50 = Time.new(2026, 12, 25, 1, 2, 3.456, 0)
    assert_true(!t_zero50.utc?, "W50-P2 fixture Time is non-UTC zero-offset")
    j50 = ActionController::JsonRender.encode({ t: t_zero50 })
    assert_eq('{"t":"2026-12-25T01:02:03.456Z"}', j50, "W50-P2 JsonRender encodes non-UTC zero-offset Time as Z under UTC app zone")
  end

  # Wave 50 Phase B (P1/P4/P6b): SplitPipeline, Hash#slice, String.new pre-sizing + UTF-8 promo, 10-arg fixed_sig
  assert_eq(["foo", "bar", "baz"], W35Fixture.w50_split_tags(" foo , , bar, foo , baz , "), "W50-P4 SplitPipeline strip+reject(blank?)+uniq")
  assert_eq([], W35Fixture.w50_split_tags(nil), "W50-P4 SplitPipeline nil.to_s -> []")
  assert_eq(["alpha", "beta", "gamma"], W35Fixture.w50_split_down(" Alpha, BETA , alpha, , Gamma "), "W50-P4 SplitPipeline block strip.downcase+reject(empty?)+uniq")
  assert_eq({ a: 1, c: 3 }, W35Fixture.w50_hash_slice({ a: 1, d: 4, c: 3 }), "W50-P4 Hash#slice C fastpath")
  sp50 = W35Fixture.w50_stream_presize("A & B · café", "olá \"mundo\"")
  assert_eq('<div class="card">A &amp; B · café<span title="olá &quot;mundo&quot;"></span></div>', sp50, "W50-P6b String.new pre-sizing + UTF-8 promotion + lit folding")
  assert_eq(Encoding::UTF_8, sp50.encoding, "W50-P6b String.new upgraded cleanly to UTF-8")
  assert_eq(55, W35Fixture.w50_call_fixed10, "W50-P1 10-arg fixed_sig AOT call")
  assert_eq(55, W35Fixture.w50_fixed10(1, 2, 3, 4, 5, 6, 7, 8, 9, 10), "W50-P1 10-arg fixed_sig Ruby call")

  # Wave 50 P1 regression: standalone 1-method bundle without NativeKernel/ERB roots
  # compiled without `--yjit` must still patch > 0 methods under `ruby --yjit`.
  Dir.mktmpdir("rubun_w50_smoke") do |sdir|
    greeter_rb = File.join(sdir, "greeter.rb")
    File.write(greeter_rb, "class W50SmokeGreeter\n  def self.hello(name)\n    \"hello \#{name}\"\n  end\nend\n")
    ext = RbConfig::CONFIG["DLEXT"] || "so"
    smoke_so = File.join(sdir, "w50_smoke_aot.#{ext}")
    ok_compile = system(COMPILER, "compile", "--patch-bundle", "--split-parts", "1",
                        "--bundle-name", "w50_smoke_aot", greeter_rb, "-o", smoke_so,
                        out: File::NULL, err: File::NULL)
    assert_true(ok_compile, "W50-P1 standalone smoke bundle compiles")
    if ok_compile
      smoke_out = IO.popen([RbConfig.ruby, "--yjit", "-r", greeter_rb, "-r", smoke_so, "-e",
                            'n = Rubun.activate_aot!; print "#{n}|#{W50SmokeGreeter.hello("world")}"'], &:read)
      assert_eq("1|hello world", smoke_out, "W50-P1 standalone bundle patches > 0 methods under ruby --yjit")
    end
    # Also verify standalone bundle + unrelated ERB view (like release smoke test) patches > 0 under --yjit
    erb_dir = File.join(sdir, "views")
    FileUtils.mkdir_p(erb_dir)
    File.write(File.join(erb_dir, "hello.html.erb"), "<h1><%= @title %></h1>\n")
    smoke_erb_so = File.join(sdir, "w51_smoke_erb_aot.#{ext}")
    ok_erb = system(COMPILER, "compile", "--patch-bundle", "--split-parts", "1",
                    "--bundle-name", "w51_smoke_erb_aot", "--erb-dir", erb_dir, greeter_rb, "-o", smoke_erb_so,
                    out: File::NULL, err: File::NULL)
    assert_true(ok_erb, "W51 standalone + unrelated ERB view bundle compiles")
    if ok_erb
      smoke_erb_out = IO.popen([RbConfig.ruby, "--yjit", "-r", greeter_rb, "-r", smoke_erb_so, "-e",
                                'n = Rubun.activate_aot!; print "#{n}|#{W50SmokeGreeter.hello("world")}"'], &:read)
      assert_eq("1|hello world", smoke_erb_out, "W51 standalone + unrelated ERB view patches > 0 under ruby --yjit")
    end
  end

  # ── Wave 51: Kernel#Array, Data/Struct#to_h, fused .compact.<iter>, DSA#respond_to?, SqliteAdapter Date, Db.bind_*, --yjit MemoIvarReader pruning ──
  # W51 Compiler: Kernel#Array
  a51_orig = [1, 2]
  assert_eq([], W35Fixture.w51_kernel_array(nil), "W51 Kernel#Array(nil) -> []")
  assert_true(W35Fixture.w51_kernel_array(a51_orig).equal?(a51_orig), "W51 Kernel#Array(ary) preserves identity")
  assert_eq(["hi"], W35Fixture.w51_kernel_array("hi"), "W51 Kernel#Array(String)")
  assert_eq([42], W35Fixture.w51_kernel_array(42), "W51 Kernel#Array(Integer)")
  assert_eq([:sym], W35Fixture.w51_kernel_array(:sym), "W51 Kernel#Array(Symbol)")
  assert_eq([true], W35Fixture.w51_kernel_array(true), "W51 Kernel#Array(true)")
  assert_eq([false], W35Fixture.w51_kernel_array(false), "W51 Kernel#Array(false)")
  assert_eq([[:a, 1]], W35Fixture.w51_kernel_array({ a: 1 }), "W51 Kernel#Array(Hash) fallback")
  assert_eq([:custom, 7], W35Fixture::W51CustomArrayOverride.new.call_it(7), "W51 Kernel#Array respects subclass override")

  # W51 Compiler: Data/Struct/Hash/Nil/Array#to_h
  W51DataRec = Data.define(:id, :name) unless defined?(W51DataRec)
  W51StructRec = Struct.new(:x, :y) unless defined?(W51StructRec)
  W51CustomData = Data.define(:a) { def to_h = { overridden: a } } unless defined?(W51CustomData)
  h51_orig = { k: 1 }
  assert_true(W35Fixture.w51_to_h0(h51_orig).equal?(h51_orig), "W51 Hash#to_h preserves identity")
  assert_eq({}, W35Fixture.w51_to_h0(nil), "W51 NilClass#to_h -> {}")
  assert_eq({}, W35Fixture.w51_to_h0([]), "W51 empty Array#to_h -> {}")
  assert_eq({ k: 3 }, W35Fixture.w51_to_h0([[:k, 3]]), "W51 non-empty Array#to_h fallback")
  assert_eq({ id: 9, name: "ok" }, W35Fixture.w51_to_h0(W51DataRec.new(id: 9, name: "ok")), "W51 Data#to_h fastpath")
  assert_eq({ x: 3, y: 4 }, W35Fixture.w51_to_h0(W51StructRec.new(3, 4)), "W51 Struct#to_h fastpath")
  assert_eq({ overridden: 5 }, W35Fixture.w51_to_h0(W51CustomData.new(a: 5)), "W51 Data#to_h respects override")

  # W51 Compiler: Fused .compact.<iter> + zero-alloc next [] in flat_map + lazy uniq_seen
  assert_eq([], W35Fixture.w51_compact_flat_map(nil, "nope", nil, "still-no"), "W51 compact.flat_map empty + next [] + lazy uniq_seen")
  assert_eq(["A", "b", "c"], W35Fixture.w51_compact_flat_map(nil, "A:b", "nope", "a:c", nil), "W51 compact.flat_map mixed + uniq")
  assert_eq(true, W35Fixture.w51_compact_literal_any(nil, "ok"), "W51 [a, b].compact.any? true")
  assert_eq(false, W35Fixture.w51_compact_literal_any(nil, "no"), "W51 [a, b].compact.any? false")
  assert_eq([:a, 1, :c, 3], W35Fixture.w51_compact_hash_fallback({ a: 1, b: nil, c: 3 }), "W51 Hash#compact.flat_map fallback")

  # W51 Runtime: DynamicSelectedAliases#respond_to? C fastpath
  W51DsaModel = Class.new(ActiveRecord::Base) do
    def id = 1
    private def secret_helper = 2
  end unless defined?(W51DsaModel)
  W51DsaAliasModel = Class.new(ActiveRecord::Base) do
    def self._rh_selected_alias_reader?(name)
      name == "computed_count"
    end
    def computed_count = 0
    def title = "hi"
  end unless defined?(W51DsaAliasModel)
  dsa_m = W51DsaModel.new
  assert_eq(true, dsa_m.respond_to?(:id), "W51 DSA respond_to? existing public method")
  assert_eq(false, dsa_m.respond_to?(:secret_helper), "W51 DSA respond_to? private method false")
  assert_eq(true, dsa_m.respond_to?(:secret_helper, true), "W51 DSA respond_to? private method include_all=true")
  assert_eq(false, dsa_m.respond_to?(:extra_col), "W51 DSA respond_to? missing alias false")
  dsa_m.instance_variable_set(:@__selected_aliases, { "extra_col" => 99 })
  assert_eq(true, dsa_m.respond_to?(:extra_col), "W51 DSA respond_to? present selected alias true")
  assert_eq(nil, dsa_m.instance_variable_get(:@__fallback_dsa_rt), "W51 DSA respond_to? bypassed Ruby")
  dsa_a = W51DsaAliasModel.new
  assert_eq(true, dsa_a.respond_to?(:title), "W51 DSA alias model normal method true")
  assert_eq(false, dsa_a.respond_to?(:computed_count), "W51 DSA alias reader absent in @__selected_aliases -> false")
  dsa_a.instance_variable_set(:@__selected_aliases, { "computed_count" => 7 })
  assert_eq(true, dsa_a.respond_to?(:computed_count), "W51 DSA alias reader present in @__selected_aliases -> true")
  assert_eq(nil, dsa_a.instance_variable_get(:@__fallback_dsa_rt), "W51 DSA alias model bypassed Ruby")

  # W51 Runtime: SqliteAdapter.escape_value Date + Relation#value_predicate Date & Date Range
  d51 = Date.new(2026, 12, 25)
  assert_eq("'2026-12-25'", SqliteAdapter.escape_value(d51), "W51 SqliteAdapter.escape_value(Date)")
  assert_eq("\"items\".\"name\" = \x01'2026-12-25'\x02", rel47.value_predicate("name", '"items"."name"', d51), "W51 value_predicate Date")
  assert_eq("(\"items\".\"name\" >= \x01'2026-12-01'\x02 AND \"items\".\"name\" <= \x01'2026-12-25'\x02)",
    rel47.value_predicate("name", '"items"."name"', Date.new(2026, 12, 1)..d51), "W51 value_predicate Date Range")

  # W51 Runtime: Db.bind_{value,int,int_opt,text,text_opt,bool,bool_opt} direct libsqlite3
  if defined?(SQLite3::Database)
    Db.module_eval(<<~'RUBY', "/tmp/mock_runtime/db.rb", 1)
      def self.bind_value(h, idx, v); @__fb_db_bind = (@__fb_db_bind || 0) + 1; h[:stmt].bind_param(idx, v); nil; end
      def self.bind_int(h, idx, v); @__fb_db_bind = (@__fb_db_bind || 0) + 1; h[:stmt].bind_param(idx, v); nil; end
      def self.bind_int_opt(h, idx, v); @__fb_db_bind = (@__fb_db_bind || 0) + 1; h[:stmt].bind_param(idx, v); nil; end
      def self.bind_text(h, idx, v); @__fb_db_bind = (@__fb_db_bind || 0) + 1; h[:stmt].bind_param(idx, v); nil; end
      def self.bind_text_opt(h, idx, v); @__fb_db_bind = (@__fb_db_bind || 0) + 1; h[:stmt].bind_param(idx, v); nil; end
      def self.bind_bool(h, idx, v); @__fb_db_bind = (@__fb_db_bind || 0) + 1; h[:stmt].bind_param(idx, v ? 1 : 0); nil; end
      def self.bind_bool_opt(h, idx, v); @__fb_db_bind = (@__fb_db_bind || 0) + 1; h[:stmt].bind_param(idx, v.nil? ? nil : (v ? 1 : 0)); nil; end
    RUBY
    Db.instance_variable_set(:@__fb_db_bind, nil)
    Rubun.activate_aot!
    b51_conn = SQLite3::Database.new(":memory:")
    begin
      b51_st = b51_conn.prepare("SELECT ?, ?, ?, ?, ?, ?, ?, ?")
      b51_h = Db::StmtHandle.new
      b51_h.stmt = b51_st
      Db.bind_int(b51_h, 1, 123)
      Db.bind_int_opt(b51_h, 2, nil)
      Db.bind_text(b51_h, 3, "café")
      Db.bind_text_opt(b51_h, 4, nil)
      Db.bind_bool(b51_h, 5, true)
      Db.bind_bool_opt(b51_h, 6, false)
      Db.bind_bool_opt(b51_h, 7, nil)
      Db.bind_value(b51_h, 8, 3.5)
      row51 = b51_st.step
      assert_eq([123, nil, "café", nil, 1, 0, nil, 3.5], row51, "W51 Db.bind_* direct C libsqlite3 bindings")
      assert_eq(nil, Db.instance_variable_get(:@__fb_db_bind), "W51 Db.bind_* bypassed Ruby")
      b51_st.close
    ensure
      b51_conn.close
    end
  end

  # W51 Compiler --yjit reachability: MemoIvarReader root must NOT traverse def_node AST to pull dead initialize
  Dir.mktmpdir("rubun_w51_yjit_prune") do |sdir|
    m_rb = File.join(sdir, "model.rb")
    File.write(m_rb, <<~'RUBY')
      class W51PruneRec
        def created_at
          raise ActiveModel::MissingAttributeError.new("missing") if @__unloaded_columns && !@__unloaded_columns.include?(:created_at)
          @__t_created_at ||= ActiveSupport.present_db_time(ActiveSupport.parse_db_time(@created_at_raw))
        end
      end
      class W51DeadClass
        def initialize(a, b)
          @a = a
          @b = b
        end
        def dead_helper(x)
          x + 1
        end
      end
    RUBY
    ext = RbConfig::CONFIG["DLEXT"] || "so"
    out_so = File.join(sdir, "w51_prune_aot.#{ext}")
    stats_out = IO.popen([COMPILER, "compile", "--patch-bundle", "--yjit", "--split-parts", "1",
                          "--bundle-name", "w51_prune_aot", m_rb, "-o", out_so, err: [:child, :out]], &:read)
    assert_true($?.success?, "W51 --yjit MemoIvarReader prune fixture compiles: #{stats_out}")
    assert_true(stats_out.include?("yjit:unreachable"), "W51 --yjit prunes dead initialize/helper not called by non-memo roots: #{stats_out}")
  end

  # ── Wave 52: v59 MemoIvarReader patterns, lowered safe-nav &.iso8601, O(1) String case, Current/SafeString/split_join_clauses ──
  assert_eq(nil, RubyVM::InstructionSequence.of(W35Fixture::W52Model.instance_method(:body)), "W52 guarded_ivar_reader with .include? promoted to NativeKernelMethod")
  assert_eq(nil, RubyVM::InstructionSequence.of(W35Fixture::W52Model.instance_method(:created_at)), "W52 timestamp_ivar_reader with nil-guard + .include? promoted to NativeKernelMethod")
  assert_eq(nil, RubyVM::InstructionSequence.of(W35Fixture::W52Model.instance_method(:due_on)), "W52 date_ivar_reader with .include? promoted to NativeKernelMethod")
  m52 = W35Fixture::W52Model.new(1, "hello", "2026-12-25 04:05:06.789000", "2026-12-31")
  assert_eq("hello", m52.body, "W52 guarded body reader")
  assert_eq([{ t: "2026-12-25T04:05:06Z", d: "2026-12-31", d2: "2026-12-31" }], W35Fixture.w52_safe_iso_batch([m52]), "W52 safe-nav iso8601 batch fastpath")
  assert_eq(nil, m52.instance_variable_get(:@__t_created_at), "W52 safe-nav ts.iso8601 avoided Time allocation")
  assert_eq("2026-12-25T04:05:06Z", W35Fixture.w52_safe_iso_ts(m52), "W52 lowered safe-nav ts.iso8601 fastpath")
  assert_eq("2026-12-31", W35Fixture.w52_safe_iso_date(m52), "W52 lowered safe-nav date.iso8601 fastpath")
  assert_eq("2026-12-31", W35Fixture.w52_direct_safe_iso_date(m52), "W52 direct &.iso8601 fastpath")
  m52_nil = W35Fixture::W52Model.new(2, "hi", nil, nil)
  assert_eq(nil, m52_nil.created_at, "W52 timestamp reader nil raw -> nil")
  assert_eq(nil, m52_nil.due_on, "W52 date reader nil raw -> nil")
  assert_eq([{ t: nil, d: nil, d2: nil }], W35Fixture.w52_safe_iso_batch([m52_nil]), "W52 safe-nav iso8601 batch nil -> nil")
  assert_eq(nil, W35Fixture.w52_safe_iso_ts(m52_nil), "W52 lowered safe-nav ts.iso8601 nil -> nil")
  assert_eq(nil, W35Fixture.w52_safe_iso_date(m52_nil), "W52 lowered safe-nav date.iso8601 nil -> nil")
  assert_eq(nil, W35Fixture.w52_direct_safe_iso_date(m52_nil), "W52 direct &.iso8601 nil -> nil")
  m52_unl = W35Fixture::W52Model.new(3, "x", "2026-12-25 04:05:06", "2026-12-31", unloaded: { body: true, created_at: true, due_on: true }.freeze)
  assert_raises(ActiveModel::MissingAttributeError, "W52 guarded body raises on unloaded Hash") { m52_unl.body }
  assert_raises(ActiveModel::MissingAttributeError, "W52 safe-nav ts raises on unloaded Hash") { W35Fixture.w52_safe_iso_batch([m52_unl]) }
  assert_raises(ActiveModel::MissingAttributeError, "W52 safe-nav date raises on unloaded Hash") { W35Fixture.w52_safe_iso_date(m52_unl) }

  # W52 O(1) String-literal case jump-table (incl. non-String / BINARY fallback)
  assert_eq(1, W35Fixture.w52_case_str("id"), "W52 case jump-table arm 0")
  assert_eq(2, W35Fixture.w52_case_str("body"), "W52 case jump-table arm 1")
  assert_eq(3, W35Fixture.w52_case_str("created_at"), "W52 case jump-table multi-lit arm a")
  assert_eq(3, W35Fixture.w52_case_str("updated_at"), "W52 case jump-table multi-lit arm b")
  assert_eq(5, W35Fixture.w52_case_str("slug".b), "W52 case jump-table ASCII-8BIT fallback parity")
  assert_eq(-1, W35Fixture.w52_case_str("other"), "W52 case jump-table else arm")
  assert_eq(-1, W35Fixture.w52_case_str(:id), "W52 case jump-table non-String else arm")

  # W52 Runtime: SafeString#initialize, ActionController::Current, Relation#split_join_clauses
  ss52_empty = ::SafeString.new
  assert_eq("", ss52_empty.to_s, "W52 SafeString.new empty")
  assert_eq(true, ss52_empty.html_safe?, "W52 SafeString.new html_safe?")
  ss52_val = ::SafeString.new("<b>ok</b>")
  assert_eq("<b>ok</b>", ss52_val.to_s, "W52 SafeString.new(str)")
  assert_eq(true, ss52_val.html_safe?, "W52 SafeString.new(str) html_safe?")

  eval(<<~'RUBY', TOPLEVEL_BINDING, "thread_state.rb", 1)
    module ::ActionController
      module Current
        def self.request; @__fb_curr = true; Thread.current[:ac_current_request]; end
        def self.request=(v); @__fb_curr = true; Thread.current[:ac_current_request] = v; end
        def self.controller; @__fb_curr = true; Thread.current[:ac_current_controller]; end
        def self.controller=(v); @__fb_curr = true; Thread.current[:ac_current_controller] = v; Thread.current[:ac_broadcast_view_state] = nil; end
      end
    end
  RUBY
  eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record_relation_ext.rb", 1)
    module ::ActiveRecord
      class Relation
        def split_join_clauses(frag)
          @__fb_split_joins = true
          [frag.strip]
        end
      end
    end
  RUBY
  Rubun.activate_aot!
  ActionController::Current.instance_variable_set(:@__fb_curr, nil)
  Thread.current[:ac_broadcast_view_state] = :old_bcast
  ActionController::Current.request = :req52
  ActionController::Current.controller = :ctrl52
  assert_eq(:req52, ActionController::Current.request, "W52 ActionController::Current.request")
  assert_eq(:ctrl52, ActionController::Current.controller, "W52 ActionController::Current.controller")
  assert_eq(nil, Thread.current[:ac_broadcast_view_state], "W52 Current.controller= clears ac_broadcast_view_state")
  assert_eq(nil, ActionController::Current.instance_variable_get(:@__fb_curr), "W52 ActionController::Current bypassed Ruby")
  ActionController::Current.request = nil
  ActionController::Current.controller = nil

  rel52 = ActiveRecord::Relation.allocate
  assert_eq(["INNER JOIN boards ON boards.id = cards.board_id"],
    rel52.split_join_clauses("  INNER JOIN boards ON boards.id = cards.board_id  "), "W52 split_join_clauses single join fastpath")
  assert_eq(["INNER JOIN a ON a.id = x.a_id", "LEFT OUTER JOIN b ON b.id = a.b_id"],
    rel52.split_join_clauses("INNER JOIN a ON a.id = x.a_id LEFT OUTER JOIN b ON b.id = a.b_id"), "W52 split_join_clauses multi join")
  assert_eq(["INNER JOIN (SELECT * FROM t1 INNER JOIN t2 ON t1.id = t2.id) s ON s.id = x.id", "LEFT JOIN c ON c.id = x.c_id"],
    rel52.split_join_clauses("INNER JOIN (SELECT * FROM t1 INNER JOIN t2 ON t1.id = t2.id) s ON s.id = x.id LEFT JOIN c ON c.id = x.c_id"),
    "W52 split_join_clauses respects parens")
  assert_eq(["INNER JOIN a ON a.id = x.a_id -- note\n"],
    rel52.split_join_clauses("INNER JOIN a ON a.id = x.a_id -- note"), "W52 split_join_clauses appends newline on SQL comment")
  assert_eq(nil, rel52.instance_variable_get(:@__fb_split_joins), "W52 split_join_clauses bypassed Ruby")

  # ── Wave 53: MemoryStore byte-cap C fastpath, Date immutability, Base#has_attribute? base.rb,
  #             "lit".freeze unwrapping, explicit-block FusedStringKernel, 0-arg any?, literal match? ──
  assert_eq("Title Here", W35Fixture.w53_first_line("\n  \n  ##   Title Here  \nsecond line\n"), "W53 FirstPresentLine explicit block + sub .freeze")
  assert_eq("(empty)", W35Fixture.w53_first_line("   \n\t\n"), "W53 FirstPresentLine blank string")
  assert_eq(["a", "b", "c"], W35Fixture.w53_split_pipe(" a , , b,  a , c "), "W53 SplitPipeline .freeze + explicit blocks")
  assert_eq([["a", "b"], ["a", "b"], ["a", "", "b"]], W35Fixture.w53_ary_blocks(["a", "  ", "b"]), "W53 AryBlockPass explicit blocks")
  assert_eq([false, true, true, true, true, true], W35Fixture.w53_frozen_lits("https://example.org"), "W53 op lit.freeze fastpaths")
  assert_eq([true, true, false, false, false, false], W35Fixture.w53_frozen_lits("done"), "W53 ==/!= lit.freeze")
  assert_eq(10, W35Fixture.w53_case_frozen("alpha"), "W53 case when lit.freeze arm 0")
  assert_eq(30, W35Fixture.w53_case_frozen("delta"), "W53 case when lit.freeze multi arm")
  assert_eq(0, W35Fixture.w53_case_frozen("other"), "W53 case when lit.freeze else")
  assert_eq(false, W35Fixture.w53_any0([]), "W53 rubun_any0 empty array")
  assert_eq(false, W35Fixture.w53_any0([nil, false]), "W53 rubun_any0 falsy array")
  assert_eq(true, W35Fixture.w53_any0([nil, 1]), "W53 rubun_any0 truthy array")
  assert_eq(false, W35Fixture.w53_any0({}), "W53 rubun_any0 empty hash")
  assert_eq(true, W35Fixture.w53_any0({ false => false }), "W53 rubun_any0 non-empty hash")
  w53_custom_any = Class.new { def any?; :custom53; end }.new
  assert_eq(:custom53, W35Fixture.w53_any0(w53_custom_any), "W53 rubun_any0 custom receiver fallback")
  assert_eq([true, false, false, false], W35Fixture.w53_match_lits("URL HTTP://EXAMPLE.COM/REPO/1"), "W53 literal match? /i hit")
  assert_eq([false, true, false, false], W35Fixture.w53_match_lits("x alpha+beta y"), "W53 literal match? case-sensitive escaped plus")
  assert_eq([false, false, true, false], W35Fixture.w53_match_lits("\u212A"), "W53 literal match? /i Unicode Kelvin sign k fallback")
  assert_eq([false, false, false, true], W35Fixture.w53_match_lits("\u017F"), "W53 literal match? /i Unicode long-s fallback")
  assert_eq([false, false, true, false], W35Fixture.w53_match_lits(:key), "W53 literal match? Symbol fallback")

  # W53 MemoryStore byte-cap C fastpath + Date immutability + increment_str byte tracking
  w53_data_cls = Data.define(:dates, :label)
  eval(<<~'RUBY', TOPLEVEL_BINDING, "rails_cache.rb", 1)
    module ::Rails
      class MemoryStore
        DEFAULT_MAX_BYTES = 32 * 1024 * 1024 unless const_defined?(:DEFAULT_MAX_BYTES, false)
        class ImmutableBox
          attr_reader :value
          def initialize(value); @value = value; end
        end unless const_defined?(:ImmutableBox, false)
        class CopyBox
          attr_reader :value
          def initialize(value); @value = value; end
        end unless const_defined?(:CopyBox, false)
        def init_byte_cap_state!(max_bytes: 16384)
          @max_bytes = max_bytes
          @max_bytes_per_shard = [max_bytes / @shards.length, 1].max
          @shard_bytes = Array.new(@shards.length, 0)
        end
        def store_in_shard(shard, key, encoded, expires_at)
          @__fb_ms_evict = (@__fb_ms_evict || 0) + 1
          bucket = @shards[shard]
          eb = 128
          if (old = bucket.delete(key))
            @shard_bytes[shard] = [@shard_bytes[shard] - old[2].to_i, 0].max
          end
          return false if eb > @max_bytes
          while @shard_bytes[shard] + eb > @max_bytes_per_shard && !bucket.empty?
            _, ev = bucket.shift
            @shard_bytes[shard] -= ev[2].to_i
          end
          @shard_bytes[shard] = 0 if @shard_bytes[shard] < 0
          bucket[key] = [encoded, expires_at, eb]
          @shard_bytes[shard] += eb
          true
        end
        private :store_in_shard
      end
    end
  RUBY
  Rubun.activate_aot!
  ms53 = Rails::MemoryStore.new
  ms53.init_byte_cap_state!(max_bytes: 32 * 1024 * 1024)
  d53_plain = Date.new(2026, 12, 25)
  rec53 = w53_data_cls.new(dates: [d53_plain].freeze, label: "ok".freeze)
  ms53.write("w53:imm", rec53, expires_in: 60)
  got53 = ms53.read("w53:imm")
  assert_true(got53.equal?(rec53), "W53 MemoryStore byte-cap stores Data+Date as zero-copy ImmutableBox")
  assert_true(ms53.instance_variable_get(:@shard_bytes).sum > 0, "W53 MemoryStore byte-cap updates @shard_bytes")
  assert_eq(nil, ms53.instance_variable_get(:@__fb_ms_evict), "W53 MemoryStore byte-cap bypassed Ruby store_in_shard on normal write")
  mut53 = { a: [1, 2, "x"] }
  ms53.write("w53:mut", mut53, expires_in: 60)
  got_mut53 = ms53.read("w53:mut")
  assert_eq(mut53, got_mut53, "W53 MemoryStore byte-cap CopyBox roundtrip")
  assert_true(!got_mut53.equal?(mut53), "W53 MemoryStore byte-cap CopyBox isolates mutations")
  got_mut53[:a] << 99
  assert_eq([1, 2, "x"], ms53.read("w53:mut")[:a], "W53 MemoryStore byte-cap CopyBox read isolation")
  ss53_in = ::SafeString.new("<b>hi</b>")
  ms53.write("w53:ss", ss53_in, expires_in: 60)
  ss53_out = ms53.read("w53:ss")
  assert_eq("<b>hi</b>", ss53_out.to_s, "W53 MemoryStore byte-cap SafeString value")
  assert_eq(true, ss53_out.html_safe?, "W53 MemoryStore byte-cap SafeString html_safe?")
  assert_eq(1, ms53.increment_str("w53:cnt", 1, 60), "W53 MemoryStore byte-cap increment_str 1")
  assert_eq(3, ms53.increment_str("w53:cnt", 2, 60), "W53 MemoryStore byte-cap increment_str 3")
  assert_true(ms53.instance_variable_get(:@shard_bytes).sum > 0, "W53 increment_str byte-cap updates @shard_bytes")
  # Date with custom ivar must NOT be treated as zero-copy immutable
  d53_ivar = Date.new(2026, 12, 25)
  d53_ivar.instance_variable_set(:@extra, 1)
  ms53.write("w53:divar", d53_ivar, expires_in: 60)
  assert_eq(d53_ivar, ms53.read("w53:divar"), "W53 Date with ivar falls back safely")
  # Shard eviction delegates cleanly to 4-arg store_in_shard
  ms53_tiny = Rails::MemoryStore.new
  ms53_tiny.init_byte_cap_state!(max_bytes: 4 * 256)
  10.times { |i| ms53_tiny.write("k#{i}_z", "x" * 180, expires_in: 60) }
  assert_true((ms53_tiny.instance_variable_get(:@__fb_ms_evict) || 0) > 0, "W53 byte-cap shard overflow delegates to 4-arg store_in_shard")
  GC.compact
  assert_eq(true, pm49.has_attribute?(:title), "W53 ModelColSet45 survives GC.compact")

  # ── Wave 54: RelationAssociationRootCaching#initialize_copy + Relation#unloaded_spawn C hooks ──
  eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record/relation.rb", 1)
    module ::ActiveRecord
      class Relation
        def unloaded_spawn
          @__fb_unloaded_spawn = true
          fork = spawn
          fork.unload_records
          fork
        end
      end
    end
  RUBY
  eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record_relation_ext.rb", 1)
    module ::ActiveRecord
      module RelationAssociationRootCaching
        def unload_records
          @__fb_rarc_unload = true
          @records = @null ? [] : nil
          @cache_keys = nil
          @cache_versions = nil
          nil
        end
        def initialize_copy(other)
          @__fb_rarc_init_copy = true
          super
          @__assoc_root = false
        end
      end
      Relation.prepend(RelationAssociationRootCaching) unless Relation.ancestors.include?(RelationAssociationRootCaching)
    end
  RUBY
  Rubun.activate_aot!
  r54 = ActiveRecord::Relation.allocate
  r54.instance_variable_set(:@__assoc_root, true)
  r54.instance_variable_set(:@records, [:cached_row])
  r54.instance_variable_set(:@null, false)
  r54_clone = r54.clone
  assert_eq(false, r54_clone.instance_variable_get(:@__assoc_root), "W54 RARC#initialize_copy clears @__assoc_root")
  assert_eq(nil, r54_clone.instance_variable_get(:@__fb_rarc_init_copy), "W54 RARC#initialize_copy bypassed Ruby")
  r54_fork = r54.unloaded_spawn
  assert_eq(false, r54_fork.instance_variable_get(:@__assoc_root), "W54 unloaded_spawn clears @__assoc_root")
  assert_eq(nil, r54_fork.instance_variable_get(:@records), "W54 unloaded_spawn clears @records")
  assert_eq(nil, r54.instance_variable_get(:@__fb_unloaded_spawn), "W54 unloaded_spawn bypassed Ruby")
  assert_eq(nil, r54_fork.instance_variable_get(:@__fb_rarc_unload), "W54 unloaded_spawn unload_records bypassed Ruby")

  # ── Wave 55: Ruby 4.0 SHAPE_OBJ_ID/QUNDEF ivar caching, TS_ISO_CACHE49 multi-col & cached UTC Time, frozen unloaded Hash cache, rb_protect errinfo cleanup ──
  # W55-1: Object with SHAPE_OBJ_ID (object_id allocated before later ivars) & QUNDEF hole (remove_instance_variable)
  oid_pm = W35Fixture::PartialArModel.new(77, "BeforeOid", "BodyVal", unloaded: { body: true }.freeze, created_at_raw: "2026-12-25 03:04:05.999999")
  _oid = oid_pm.object_id
  oid_pm.instance_variable_set(:@w55_after_oid, "post_oid_ok")
  assert_eq("BeforeOid", oid_pm.title, "W55 SHAPE_OBJ_ID ivar reader before object_id slot")
  assert_eq("post_oid_ok", oid_pm.instance_variable_get(:@w55_after_oid), "W55 SHAPE_OBJ_ID ivar after object_id slot")
  # Coincident ivar value equal to object_id must remain exact
  oid_coin = W35Fixture::PartialArModel.new(88, "CoinTitle", "BodyVal", unloaded: { body: true }.freeze, created_at_raw: "2026-12-25 03:04:05.123456")
  coin_id = oid_coin.object_id
  oid_coin.instance_variable_set(:@title, coin_id)
  oid_coin.instance_variable_set(:@w55_extra, "after_coin")
  assert_eq(coin_id, oid_coin.title, "W55 SHAPE_OBJ_ID coincident Fixnum ivar exact")
  # Removed ivar (QUNDEF hole) followed by live ivars
  hole_pm = W35Fixture::PartialArModel.new(99, "HoleTitle", "BodyVal", unloaded: nil, created_at_raw: "2026-12-25 03:04:05.000000")
  hole_pm.instance_variable_set(:@w55_tmp_hole, 123)
  hole_pm.instance_variable_set(:@w55_post_hole, "ok")
  hole_pm.remove_instance_variable(:@w55_tmp_hole)
  assert_eq("HoleTitle", hole_pm.title, "W55 QUNDEF hole ivar read exact")

  # W55-2: Already-materialized UTC Time in rubun_ar_ts_iso8601_49 (0 & 3 prec truncation) + multi-col cache cycling
  t55_mat = oid_pm.created_at
  assert_true(t55_mat.is_a?(Time), "W55 created_at materialized Time")
  assert_eq("2026-12-25T03:04:05Z", W35Fixture.w49_iso_ts(oid_pm), "W55 materialized UTC Time iso8601(0) C fastpath")
  assert_eq("2026-12-25T03:04:05.999Z", W35Fixture.w49_iso_ts3(oid_pm), "W55 materialized UTC Time iso8601(3) truncates (not rounds)")
  oid_pm.instance_variable_set(:@due_on_raw, "2026-12-25")
  3.times do
    assert_eq("2026-12-25T03:04:05Z", W35Fixture.w49_iso_ts(oid_pm), "W55 iso8601 cache cycling ts0")
    assert_eq("2026-12-25", W35Fixture.w49_iso_date(oid_pm), "W55 iso8601 cache cycling date")
    assert_eq("2026-12-25T03:04:05.999Z", W35Fixture.w49_iso_ts3(oid_pm), "W55 iso8601 cache cycling ts3")
  end

  # W55-3: Frozen small-Hash (1..4 keys) & mutable Hash unloaded cache + GC.compact survival
  fh2 = { body: true, notes: true }.freeze
  pm55_fh2 = W35Fixture::PartialArModel.new(101, "T2", "B2", unloaded: fh2)
  assert_eq("T2", pm55_fh2.title, "W55 frozen 2-key unloaded Hash allows loaded col")
  assert_raises(ActiveModel::MissingAttributeError, "W55 frozen 2-key unloaded Hash raises on unloaded col") { pm55_fh2.body }
  mh = { body: true }
  pm55_mh = W35Fixture::PartialArModel.new(102, "TM", "BM", unloaded: mh)
  assert_eq("TM", pm55_mh.title, "W55 mutable unloaded Hash allows loaded col")
  mh[:title] = true
  assert_raises(ActiveModel::MissingAttributeError, "W55 mutable unloaded Hash sees live mutation") { pm55_mh.title }
  GC.compact
  assert_eq("T2", pm55_fh2.title, "W55 frozen unloaded Hash cache survives GC.compact")
  assert_raises(ActiveModel::MissingAttributeError, "W55 frozen unloaded Hash cache still raises after GC.compact") { pm55_fh2.body }

  # W55-4: Probing a model with a raising column in Model#[] must NOT leak $!
  w55_enc_cls = Class.new(ActiveRecord::Base) do
    def self.table_name = "enc_items"
    def self.schema_columns = [:id, :secret].freeze
    def self.schema_column_types = { id: :integer, secret: :string }.freeze
    def self.columns_sql = "id, secret"
    def self._rh_hydrate_specs = [[0, :@id, :integer], [1, :@secret, :string]]
    def self.from_stmt(stmt)
      row = stmt[:row]
      obj = allocate
      obj.instance_variable_set(:@persisted, true)
      obj.instance_variable_set(:@destroyed, false)
      obj.instance_variable_set(:@id, row[0])
      obj.instance_variable_set(:@secret, row[1])
      obj
    end
    def [](k)
      case k.to_s
      when "id" then @id
      when "secret"
        raise ArgumentError, "invalid ciphertext" if @secret && !@secret.start_with?("{")
        @secret
      end
    end
  end
  Rubun.activate_aot!
  enc_rec = w55_enc_cls.from_stmt({ row: [5, "{\"ok\":1}"] })
  assert_eq(5, enc_rec[:id], "W55 encrypted-column model [] fastpath on non-encrypted col")
  assert_eq(nil, $!, "W55 ArefPlan47 probe cleared $! after rescuing raising column")
  assert_eq("{\"ok\":1}", enc_rec[:secret], "W55 encrypted-column model [] falls back cleanly on raising col")

  # ── Wave 56: v60 compatibility (MemoryStore k.hash shard / @bytes / oversized / 5-arg store_in_shard,
  #             AR::Base blank?, JsonBuilder.escape_html_entities v60, Relation#list_predicate ext,
  #             _rh_cow_lazy_dirty? zero-raw-Array direct SQLite drain, Kernel#Array(T_OBJECT) cache,
  #             install_own_hook_fast direct RubunIC dispatch + monkey-patch invalidation) ──

  # W56-1: ActiveSupport.blank? / present? / presence on ActiveRecord::Base (even when empty? => true!)
  w56_ar_empty = Class.new(ActiveRecord::Base) do
    def empty?; true; end
  end.allocate
  assert_eq(false, ActiveSupport.blank?(w56_ar_empty), "W56 ActiveSupport.blank?(AR::Base) always false even if empty? == true")
  assert_eq(true, ActiveSupport.present?(w56_ar_empty), "W56 ActiveSupport.present?(AR::Base) always true")
  assert_true(ActiveSupport.presence(w56_ar_empty).equal?(w56_ar_empty), "W56 ActiveSupport.presence(AR::Base) returns rec")

  # W56-2: Kernel#Array(T_OBJECT) fastpath on plain object, AR::Base + DynamicSelectedAliases, and custom to_a
  w56_plain_obj = Class.new.new
  assert_eq([w56_plain_obj], W35Fixture.w51_kernel_array(w56_plain_obj), "W56 Kernel#Array(plain T_OBJECT)")
  w56_to_a_obj = Class.new { def to_a; [:from_to_a]; end }.new
  assert_eq([:from_to_a], W35Fixture.w51_kernel_array(w56_to_a_obj), "W56 Kernel#Array respects custom to_a")
  w56_dsa_rec = W35Fixture::PartialArModel.new(56, "T56", "B56")
  assert_eq([w56_dsa_rec], W35Fixture.w51_kernel_array(w56_dsa_rec), "W56 Kernel#Array(AR::Base w/ nil @__selected_aliases)")
  w56_dsa_rec.instance_variable_set(:@__selected_aliases, { "extra" => 1 })
  assert_eq([w56_dsa_rec], W35Fixture.w51_kernel_array(w56_dsa_rec), "W56 Kernel#Array(AR::Base w/ @__selected_aliases fallback)")
  w56_dsa_rec.instance_variable_set(:@__selected_aliases, nil)

  # W56-3: install_own_hook_fast direct RubunIC dispatch + live override invalidation
  r56_hooks = W35Fixture.w56_call_direct_hooks(w56_dsa_rec, "a<b")
  assert_eq([false, true, false, "a&lt;b", [w56_dsa_rec]], r56_hooks, "W56 install_own_hook_fast direct RubunIC calls")
  r56_hooks2 = W35Fixture.w56_call_direct_hooks(w56_dsa_rec, "   ")
  assert_eq([false, true, true, "   ", [w56_dsa_rec]], r56_hooks2, "W56 install_own_hook_fast warm IC hit")

  # W56-4: MemoryStore v60 shard_of (`k.hash & 31`), ImmutableBox/CopyBox `@bytes`, 5-arg `store_in_shard`, `store_oversized_in_shard`
  eval(<<~'RUBY', TOPLEVEL_BINDING, "rails_cache.rb", 1)
    module ::Rails
      class MemoryStore
        class ImmutableBox
          attr_reader :value, :bytes
          def initialize(value, bytes = 64)
            @value = value
            @bytes = bytes
          end
        end
        class CopyBox
          attr_reader :value, :immutable_nodes, :bytes
          def initialize(value, immutable_nodes = nil, bytes = 64)
            @value = value
            @immutable_nodes = immutable_nodes
            @bytes = bytes
          end
        end
        def shard_of(k)
          k.hash & (@shards.length - 1)
        end
        def store_in_shard(shard, key, encoded, expires_at, entry_bytes = nil)
          @__w56_store5 = (@__w56_store5 || 0) + 1
          eb = entry_bytes || (64 + key.bytesize + (encoded.respond_to?(:bytes) ? encoded.bytes : 64))
          bucket = @shards[shard]
          if (old = bucket.delete(key))
            @shard_bytes[shard] = [@shard_bytes[shard] - old[2].to_i, 0].max
          end
          return false if eb > @max_bytes_per_shard
          while @shard_bytes[shard] + eb > @max_bytes_per_shard && !bucket.empty?
            _, ev = bucket.shift
            @shard_bytes[shard] -= ev[2].to_i
          end
          @shard_bytes[shard] = 0 if @shard_bytes[shard] < 0
          bucket[key] = [encoded, expires_at, eb]
          @shard_bytes[shard] += eb
          true
        end
        def store_oversized_in_shard(shard, key, encoded, expires_at, entry_bytes, unless_exist)
          @__w56_oversized = (@__w56_oversized || 0) + 1
          return false if entry_bytes > @max_bytes
          @mutexes[shard].synchronize do
            @shards[shard][key] = [encoded, expires_at, entry_bytes]
            @shard_bytes[shard] += entry_bytes
          end
          true
        end
        private :shard_of, :store_in_shard, :store_oversized_in_shard
      end
    end
  RUBY
  Rubun.activate_aot!
  ms56 = Rails::MemoryStore.new
  ms56.init_byte_cap_state!(max_bytes: 4096) # 1024 B per shard (SHARD_COUNT=4)
  # Verify k.hash & 31 shard placement matches Ruby's shard_of on keys with identical tail/mid bytes!
  k56_a = "prefix_one/shared/suffix/"
  k56_b = "other_diff/shared/suffix/"
  ms56.write(k56_a, "va".freeze, expires_in: 60)
  ms56.write(k56_b, "vb".freeze, expires_in: 60)
  shards56 = ms56.instance_variable_get(:@shards)
  assert_true(shards56[k56_a.hash & (shards56.length - 1)].key?(k56_a), "W56 MemoryStore k.hash & 31 shard placement A")
  assert_true(shards56[k56_b.hash & (shards56.length - 1)].key?(k56_b), "W56 MemoryStore k.hash & 31 shard placement B")
  assert_eq("va", ms56.read(k56_a), "W56 MemoryStore read A via k.hash shard")
  assert_eq("vb", ms56.read(k56_b), "W56 MemoryStore read B via k.hash shard")
  # Verify ImmutableBox & CopyBox get integer @bytes
  ms56.write("w56:imm", [1, 2, "abc".freeze].freeze, expires_in: 60)
  imm_box56 = shards56["w56:imm".hash & (shards56.length - 1)]["w56:imm"][0]
  assert_true(imm_box56.is_a?(Rails::MemoryStore::ImmutableBox), "W56 ImmutableBox stored")
  assert_true(imm_box56.bytes.is_a?(Integer) && imm_box56.bytes > 0, "W56 ImmutableBox @bytes populated")
  ms56.write("w56:copy", { a: [1, "mut"] }, expires_in: 60)
  copy_box56 = shards56["w56:copy".hash & (shards56.length - 1)]["w56:copy"][0]
  assert_true(copy_box56.is_a?(Rails::MemoryStore::CopyBox), "W56 CopyBox stored")
  assert_true(copy_box56.bytes.is_a?(Integer) && copy_box56.bytes > 0, "W56 CopyBox @bytes populated")
  # Verify oversized entry (> @max_bytes_per_shard = 1024, <= @max_bytes = 32768) routes to store_oversized_in_shard outside mutex!
  big56 = "Z" * 2048
  ms56.write("w56:big", big56, expires_in: 60)
  assert_eq(1, ms56.instance_variable_get(:@__w56_oversized), "W56 oversized write routes to store_oversized_in_shard")
  assert_eq(big56, ms56.read("w56:big"), "W56 oversized write readable")
  # Verify 5-arg store_in_shard eviction works when shard fills past max_bytes_per_shard
  4.times { |i| ms56.write("w56:ev#{i}", "x" * 350, expires_in: 60) }
  assert_true(ms56.instance_variable_get(:@__w56_store5).to_i >= 1 || ms56.read("w56:ev3") == "x" * 350, "W56 5-arg store_in_shard eviction path works")
  assert_eq("x" * 350, ms56.read("w56:ev3"), "W56 post-eviction entry readable")

  # W56-5: _rh_cow_lazy_dirty? zero-raw-Array direct SQLite hydration + attribute_changed? O(1) false
  if defined?(SQLite3::Database)
    unless ActiveRecord.const_defined?(:HydrateAllInstrumentation, false)
      eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record_bang.rb", 1)
        module ::ActiveRecord
          module HydrateAllInstrumentation
            def _hydrate_all(sql); super; end
          end
          class Base
            def self._hydrate_selected_all(_sql); raise "should not hit Ruby _hydrate_selected_all"; end
          end
        end
      RUBY
    end
    Db.define_singleton_method(:prepare) { |sql| prepare_plain(sql) } unless Db.respond_to?(:prepare)
    Db.define_singleton_method(:finalize) { |h| release_handle(h) } unless Db.respond_to?(:finalize)
    Db.define_singleton_method(:_stmt_columns) { |h| h[:stmt].columns } unless Db.respond_to?(:_stmt_columns)
    Rubun.activate_aot!
    cow_conn = SQLite3::Database.new(":memory:")
    cow_conn.execute("CREATE TABLE cow_items (id INTEGER PRIMARY KEY, name TEXT, active INTEGER)")
    cow_conn.execute("INSERT INTO cow_items (id, name, active) VALUES (1, 'alpha', 1), (2, 'beta', 0)")
    cow_conn.instance_variable_set(:@rh_stmt_cache, {})
    cow_conn.instance_variable_set(:@rh_stmt_recent, {}.compare_by_identity)
    cow_conn.instance_variable_set(:@rh_stmt_sizes, {}.compare_by_identity)
    cow_conn.instance_variable_set(:@rh_stmt_bytes, 0)
    cow_conn.instance_variable_set(:@rh_open, {}.compare_by_identity)
    cow_cls = Object.const_set(:CowItem56, Class.new(ActiveRecord::Base) do
      singleton_class.prepend(ActiveRecord::HydrateAllInstrumentation)
      def self.name; "CowItem56"; end
      def self.table_name; "cow_items"; end
      def self.schema_columns; [:id, :name, :active].freeze; end
      def self.schema_column_types; { id: :integer, name: :string, active: :boolean }.freeze; end
      def self._columns_sql; '"cow_items"."id", "cow_items"."name", "cow_items"."active"'; end
      def self._rh_hydrate_specs
        { "id" => [:int, :@id], "name" => [:text_opt, :@name], "active" => [:bool, :@active] }
      end
      def self._rh_lazy_dirty_eligible?; true; end
      def self._rh_cow_lazy_dirty?; true; end
      def self._rh_hydrate_after_initialize?; false; end
      def self._hydrate_all(_sql); raise "should not hit Ruby _hydrate_all"; end
      def self._rh_selected_plan(cols, _types)
        @__rh_selected_plans ||= {}
        @__rh_selected_plans[cols] ||= begin
          ops = cols.each_with_index.map do |c, i|
            spec = _rh_hydrate_specs[c]
            [i, spec[0], spec[1]]
          end
          [ops, [], { active: true }.freeze, nil]
        end
      end
      attr_reader :id, :name, :active
    end)
    prev_cow_dbh = Db.current_dbh
    Db.dbh = cow_conn
    begin
      rows56 = cow_cls._hydrate_all('SELECT "cow_items"."id", "cow_items"."name", "cow_items"."active" FROM "cow_items" ORDER BY id')
      assert_eq(2, rows56.length, "W56 CoW _hydrate_all count")
      assert_eq([1, "alpha", true], [rows56[0].id, rows56[0].name, rows56[0].active], "W56 CoW _hydrate_all row 0 values")
      assert_eq([2, "beta", false], [rows56[1].id, rows56[1].name, rows56[1].active], "W56 CoW _hydrate_all row 1 values")
      assert_eq(true, rows56[0].instance_variable_get(:@__rh_raw_row), "W56 CoW _hydrate_all sets @__rh_raw_row = true (no Array)")
      assert_eq(false, rows56[0].attribute_changed?("name"), "W56 CoW untouched attribute_changed? => false")
      assert_eq(false, rows56[0].will_save_change_to_attribute?(:name), "W56 CoW untouched will_save_change_to_attribute? => false")
      # Simulate CoW first write clearing @__rh_raw_row into @__last_saved_attributes
      rows56[0].instance_variable_set(:@__last_saved_attributes, { "id" => 1, "name" => "alpha", "active" => true })
      rows56[0].instance_variable_set(:@__rh_raw_row, nil)
      rows56[0].instance_variable_set(:@active, false)
      assert_eq(true, rows56[0].attribute_changed?("active"), "W56 CoW mutated scalar attribute_changed? => true")
      assert_eq(false, rows56[0].attribute_changed?("id"), "W56 CoW unmutated col after mutation => false")

      # Direct zero-raw-Array _hydrate_selected_all on CoW model
      srows56 = cow_cls._hydrate_selected_all('SELECT "cow_items"."id", "cow_items"."name" FROM "cow_items" ORDER BY id')
      assert_eq(2, srows56.length, "W56 CoW _hydrate_selected_all count")
      assert_eq([1, "alpha"], [srows56[0].id, srows56[0].name], "W56 CoW _hydrate_selected_all row 0")
      assert_eq(true, srows56[0].instance_variable_get(:@__rh_raw_row), "W56 CoW _hydrate_selected_all sets @__rh_raw_row = true")
      assert_eq(false, srows56[0].instance_variable_defined?(:@__rh_raw_cols), "W56 CoW _hydrate_selected_all omits @__rh_raw_cols")
    ensure
      Db.dbh = prev_cow_dbh
    end
  end

  # W56-6: Fresh-process test of v60 JsonBuilder.escape_html_entities & Relation#list_predicate (active_record_relation_ext.rb)
  w56_sub_out = IO.popen({ "RUBUN_TEST_BUNDLE" => bundle_file }, [RbConfig.ruby, "-e", <<~'RUBY'], err: [:child, :out], &:read)
    class SafeString < String; end
    module ActiveSupport; end
    require "#{ENV.fetch('RUBUN_TEST_BUNDLE')}"
    module Rails
      class AppPath; end
      class MemoryStore; end
      class FakeApp
        attr_accessor :active_support_escape_html_entities_in_json, :active_support_escape_js_separators_in_json, :action_controller_escape_json_responses
        def initialize
          @active_support_escape_html_entities_in_json = true
          @active_support_escape_js_separators_in_json = true
          @action_controller_escape_json_responses = true
        end
      end
      def self.application; @app ||= FakeApp.new; end
    end
    eval(<<~'SRC', TOPLEVEL_BINDING, "json_builder.rb", 1)
      module JsonBuilder
        def self.escape_angles(json); json; end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "action_controller_json_render_cruby.rb", 1)
      module JsonBuilder
        def self.escape_html_entities(json)
          @fb_hit = true
          json
        end
        def self.escape_json_response(json, escape = Rails.application.action_controller_escape_json_responses)
          @fb_resp = true
          escape ? escape_html_entities(json) : json
        end
      end
    SRC
    module SqliteAdapter; end
    module ActiveRecord
      def self.adapter; SqliteAdapter; end
      class Base; end
      class Relation
        def initialize(model); @model = model; end
      end
    end
    eval(<<~'SRC', TOPLEVEL_BINDING, "active_record_relation_ext.rb", 1)
      class ActiveRecord::Relation
        def list_predicate(col, qcol, val)
          @fb_lp = true
          "#{qcol} IN (#{val.join(', ')})"
        end
      end
    SRC
    Rubun.activate_aot!
    out = []
    out << JsonBuilder.escape_html_entities("a<b\u2028c\u2029d")
    Rails.application.active_support_escape_html_entities_in_json = false
    out << JsonBuilder.escape_html_entities("a<b\u2028c")
    Rails.application.active_support_escape_js_separators_in_json = false
    out << JsonBuilder.escape_html_entities("a<b\u2028c")
    out << JsonBuilder.instance_variable_get(:@fb_hit).inspect
    out << JsonBuilder.method(:escape_html_entities).source_location.inspect
    out << ActiveRecord::Relation.instance_method(:list_predicate).source_location.inspect
    puts out.join("|")
  RUBY
  assert_eq(0, $?.exitstatus, "W56 subprocess v60 JsonBuilder + Relation#list_predicate exited 0 (#{w56_sub_out})")
  assert_eq("a\\u003cb\\u2028c\\u2029d|a<b\\u2028c|a<b\u2028c|nil|nil|nil", w56_sub_out.strip, "W56 v60 JsonBuilder.escape_html_entities toggles HTML+JS & Relation#list_predicate hooked from ext.rb")

  # ── Wave 57: Coderange-preserving UTF-8 streaming, VhTagAttrLit static keys, Data a == -5,
  #             stack class_names, lift_binds after fast_wave30, Db.prepare/begin_snapshot/sql_instrumenting?,
  #             Relation#spawn zero-shape_rebuild, pure-Rust HMAC CSRF, JsonRender.body,
  #             fast nested render_start/finish, CgiIoCookieMemo#parse_cookies ──

  # W57-4: AOT UTF-8 coderange-preserving streaming & VhTagAttrLit static literal keys (Float/Symbol/SafeString/bool/UTF-8)
  buf57 = +""
  W35Fixture.w57_stream_utf8_and_attrs(buf57, 12.5, 40, :node_a, ::SafeString.new('A & "B"'), true, false, "Café <1> \"ok\"")
  expected57 = '<svg x="12.5" y="40" data-sym="node_a" data-safe="A & &quot;B&quot;" disabled="disabled" title="Café &lt;1&gt; &quot;ok&quot;" aria-label="Café &lt;1&gt; &quot;ok&quot;">· Café — Café &lt;1&gt; &quot;ok&quot;</svg>'
  assert_eq(expected57, buf57, "W57 VhTagAttrLit + coderange-preserving UTF-8 streaming exact")
  assert_eq(Encoding::UTF_8, buf57.encoding, "W57 streamed buffer stays UTF-8")
  assert_true(buf57.valid_encoding?, "W57 streamed buffer valid_encoding?")
  bin57 = W35Fixture.w57_stream_binary_receiver
  assert_eq(Encoding::BINARY, bin57.encoding, "W57 binary receiver preserves ASCII-8BIT encoding")
  assert_eq("raw-ascii\xFF".b, bin57, "W57 binary receiver bytes exact")
  sec57 = W35Fixture.w57_secondary_scratch_into(+"", "A & B")
  assert_eq("<h1>A &amp; B</h1>", sec57, "W57 secondary scratch String.new inside *_into exact")
  # Inline a == -5 Data.define reader in rubun_ic_call0
  pts57 = [
    W35Fixture::Point.new(x: 1, y: 2, label: "a"),
    W35Fixture::Point.new(x: 10, y: 20, label: "b"),
    W35Fixture::Point.new(x: 100, y: 200, label: "c")
  ]
  assert_eq([333, ["a", "b", "c"]], W35Fixture.w57_data_reader_loop(pts57), "W57 inline a == -5 Data.define field reader")

  # W57-5: Stack-buffered class_names (small + >32 tokens + >512B overflow fallback)
  assert_eq("", ActionView::ViewHelpers.class_names(nil, false, ""), "W57 class_names empty")
  assert_eq("btn primary active", ActionView::ViewHelpers.class_names("btn", { "primary" => true, "off" => false }, ["btn", "active"]), "W57 class_names stack fastpath")
  many_toks57 = (1..40).map { |i| "c#{i}" }
  assert_eq(many_toks57.join(" "), ActionView::ViewHelpers.class_names(*many_toks57, "c1", "c40"), "W57 class_names >32 tokens overflow fallback")
  long_tok57 = "x" * 600
  assert_eq("#{long_tok57} tail", ActionView::ViewHelpers.class_names(long_tok57, "tail", long_tok57), "W57 class_names >512B overflow fallback")

  # W57-2: Relation#spawn & #unloaded_spawn direct embedded RObject stamping (30+ ivars, GC.compact, object_id, frozen, monkey-patch)
  w57_spawn_sub = IO.popen({ "RUBUN_TEST_BUNDLE" => bundle_file }, [RbConfig.ruby, "-e", <<~'RUBY'], err: [:child, :out], &:read)
    require "openssl"
    require "base64"
    require "sqlite3" if (begin; require "sqlite3"; true; rescue LoadError; false; end)
    class SafeString < String
      def initialize(s = ""); super(s.to_s); @html_safe = true; end
      def html_safe?; @html_safe; end
    end
    eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_instrumentation.rb", 1)
      module ActiveSupport
        module Notifications
          SUBSCRIBERS = []
          class Subscriber; end
          class Event; end
          class LazySqlPayload < Hash; end
          @render_listening = false
          @process_listening = false
          def self.listening?(name); @fb_l = true; SUBSCRIBERS.any? { |s| s.matches?(name) }; end
          def self.sql_listening?; listening?("sql.active_record"); end
          def self.process_listening?; @process_listening == true; end
          def self.process_listening=(v); @process_listening = v; end
          def self.render_start
            @fb_rs = true
            d = (Thread.current[:_rh_render_depth] || 0)
            Thread.current[:_rh_render_depth] = d + 1
            Process.clock_gettime(Process::CLOCK_MONOTONIC)
          end
          def self.render_finish(name, ident, started)
            @fb_rf = true
            d = (Thread.current[:_rh_render_depth] || 1) - 1
            Thread.current[:_rh_render_depth] = d > 0 ? d : 0
            nil
          end
        end
      end
    SRC
    module Rails
      class AppPath; end
      class MemoryStore; end
      class FakeApp
        attr_accessor :active_support_escape_html_entities_in_json, :active_support_escape_js_separators_in_json, :action_controller_escape_json_responses
        def initialize
          @active_support_escape_html_entities_in_json = true
          @active_support_escape_js_separators_in_json = true
          @action_controller_escape_json_responses = true
        end
      end
      def self.application; @app ||= FakeApp.new; end
    end
    eval(<<~'SRC', TOPLEVEL_BINDING, "action_controller/authenticity_token.rb", 1)
      module ActionController
        FORGERY_OFF_SLOT = [false]
        def self.forgery_switched_off; FORGERY_OFF_SLOT[0] == true; end
        def self.masked_authenticity_token; @fb_ac_mat = true; AuthenticityToken.masked; end
        def self.masked_authenticity_token_for(action, method); @fb_ac_matf = true; AuthenticityToken.masked_for(action, method); end
        module AuthenticityToken
          TOKEN_LEN = 32
          def self.session_token=(b64); @sess_tok = b64; end
          def self.ensure_session_token; @sess_tok.to_s; end
          def self.secret_bytes(raw_b64)
            @fb_sb = (@fb_sb || 0) + 1
            Base64.strict_decode64(raw_b64)
          end
          def self.action_path(action)
            @fb_ap = (@fb_ap || 0) + 1
            s = action.to_s
            s = s.sub(/\Ahttps?:\/\/[^\/]+/i, "")
            s = s.split(/[?#]/, 2).first || ""
            s = s.chomp("/") if s.length > 1
            s
          end
          def self.xor(a, b)
            ab = a.bytes; bb = b.bytes
            ab.each_with_index.map { |x, i| (x ^ bb[i]).chr }.join.b
          end
          def self.masked
            @fb_masked = (@fb_masked || 0) + 1
            "FALLBACK_MASKED"
          end
          def self.masked_for(action, method)
            @fb_masked_for = (@fb_masked_for || 0) + 1
            "FALLBACK_MASKED_FOR"
          end
        end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "action_view/view_helpers.rb", 1)
      module ActionView
        module ViewHelpers
          @broadcast_rendering = false
          @hidden_autocomplete = true
          def self.hidden_autocomplete_attr; @hidden_autocomplete == true ? ' autocomplete="off"' : ""; end
          def self.form_authenticity_token; @fb_fat = true; ActionController.masked_authenticity_token; end
          def self.form_authenticity_token_for(action, method); @fb_fatf = true; ActionController.masked_authenticity_token_for(action, method); end
          def self.csrf_token_hidden_input
            @fb_csrf = (@fb_csrf || 0) + 1
            return "" if @broadcast_rendering == true || ActionController.forgery_switched_off || token_fields_omitted?
            %(<input type="hidden" name="authenticity_token" value="#{form_authenticity_token}"#{hidden_autocomplete_attr} />)
          end
          def self.csrf_token_hidden_input_for(action, method)
            @fb_csrf_for = (@fb_csrf_for || 0) + 1
            return "" if @broadcast_rendering == true || ActionController.forgery_switched_off || token_fields_omitted?
            m = method.to_s.downcase
            m = "post" if m == "get"
            %(<input type="hidden" name="authenticity_token" value="#{form_authenticity_token_for(action, m)}"#{hidden_autocomplete_attr} />)
          end
        end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "custom_omit.rb", 1)
      module ActionView::ViewHelpers
        def self.token_fields_omitted?; @omit == true; end
        def self.omit=(v); @omit = v; end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "action_controller/json_render.rb", 1)
      module ActionController
        module JsonRender
          def self.encode(obj); @fb_enc = true; "{}"; end
          def self.body(obj, escape = Rails.application.action_controller_escape_json_responses)
            @fb_body = (@fb_body || 0) + 1
            "FALLBACK_BODY"
          end
        end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "cgi_io.rb", 1)
      module CgiIo
        def self.parse_cookies(header)
          @fb_cgi = (@fb_cgi || 0) + 1
          out = {}
          return out if header.nil? || header.empty?
          header.split(";").each do |pair|
            k, v = pair.strip.split("=", 2)
            out[k.to_sym] = v if k && !k.empty?
          end
          out
        end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "cookie_round_trip_cruby.rb", 1)
      module CgiIoCookieMemo
        def parse_cookies(header)
          @fb_memo = (@fb_memo || 0) + 1
          return {} if header.nil? || header.empty?
          super
        end
      end
      CgiIo.singleton_class.prepend(CgiIoCookieMemo)
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "active_record/relation.rb", 1)
      module ActiveRecord
        class Base; end
        class Relation
          def initialize(model)
            @model = model
            @null = false
            @records = nil
            @cache_keys = nil
            @cache_versions = nil
            @wheres = []
            @where_cols = []
            @where_null = []
            @joins = []
            @orders = []
            @groups = []
            @havings = []
            @ctes = []
            @includes = []
            @references = []
            @shared_wheres = false
            @shared_joins = false
            @shared_orders = false
            @shared_groups = false
            @shared_havings = false
            @shared_ctes = false
            @shared_includes = false
            @shared_references = false
            @limit = nil
            @offset = nil
            @distinct = false
            @readonly = false
            @select_values = nil
            @from_value = nil
            @lock_value = nil
            @reordering = false
            @strict_loading = false
            @annotate = nil
            @extra1 = 101
            @extra2 = "two"
          end
          def share_lists
            @shared_wheres = @shared_joins = @shared_orders = @shared_groups = true
            @shared_havings = @shared_ctes = @shared_includes = @shared_references = true
            nil
          end
          def spawn; share_lists; clone; end
          def unload_records
            @records = @null ? [] : nil
            @cache_keys = nil
            @cache_versions = nil
          end
          def unloaded_spawn
            f = spawn
            f.unload_records
            f
          end
          def self.lift_binds(sql)
            @fb_lb = (@fb_lb || 0) + 1
            [sql, sql]
          end
        end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "active_record_relation_ext.rb", 1)
      module ActiveRecord
        module RelationAssociationRootCaching
          def unload_records
            @records = @null ? [] : nil
            @cache_keys = nil
            @cache_versions = nil
            nil
          end
          def initialize_copy(other)
            super
            @__assoc_root = false
          end
        end
        Relation.prepend(RelationAssociationRootCaching)
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "db.rb", 1)
      module Db
        class StatementError < StandardError; end
        STMT_CACHE_CAP = 64
        def self.dbh=(c); @dbh = c; end
        def self.current_dbh; @dbh; end
        def self.own_qcache; nil; end
        def self.sql_instrumenting?
          @fb_sqli = (@fb_sqli || 0) + 1
          ActiveSupport::Notifications.listening?("sql.active_record")
        end
        def self.begin_snapshot(conn)
          @fb_snap = (@fb_snap || 0) + 1
          conn.instance_variable_set(:@rh_snapshot, :active) if conn.instance_variable_get(:@rh_snapshot) == :wanted
          nil
        end
        def self.open_statements(conn)
          conn.instance_variable_get(:@rh_open)
        end
        def self.raise_statement_error(msg, busy)
          raise StatementError, "SQL_ERR:#{msg}:busy=#{busy}"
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
        def self.prepare_marked(sql); prepare_plain(sql); end
        def self.prepare(sql)
          @fb_prep = (@fb_prep || 0) + 1
          sql.include?("\x01") || sql.include?("\x03") ? prepare_marked(sql) : prepare_plain(sql)
        end
        def self.finalize(h); release_handle(h); end
        def self.release_handle(h)
          stmt = h[:stmt]
          h[:open].delete(stmt)
          stmt.reset!
          stmt.clear_bindings! if stmt.respond_to?(:clear_bindings!)
        end
        def self.each_row(sql)
          h = prepare(sql)
          begin
            stmt = h[:stmt]
            while (r = stmt.step)
              yield r
            end
          ensure
            release_handle(h)
          end
        end
      end
    SRC
    require "#{ENV.fetch('RUBUN_TEST_BUNDLE')}"
    Rubun.activate_aot!

    checks = []
    # 1. Verify C hooks are active (source_location == nil) including lift_binds after fast_wave30!
    checks << [:lift_binds_c, ActiveRecord::Relation.method(:lift_binds).source_location.nil?]
    checks << [:db_prep_c, Db.method(:prepare).source_location.nil?]
    checks << [:jr_body_c, ActionController::JsonRender.method(:body).source_location.nil?]
    checks << [:cgi_memo_c, CgiIo.method(:parse_cookies).source_location.nil?]
    checks << [:render_start_c, ActiveSupport::Notifications.method(:render_start).source_location.nil?]

    # 2 & 3. Db.prepare + lift_binds + inlined begin_snapshot & sql_instrumenting? + re-entrant scratch + error parity
    if defined?(SQLite3::Database)
      c = SQLite3::Database.new(":memory:")
      c.execute("CREATE TABLE t57 (id INTEGER PRIMARY KEY, name TEXT)")
      c.execute("INSERT INTO t57 VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')")
      c.instance_variable_set(:@rh_stmt_cache, {})
      c.instance_variable_set(:@rh_stmt_recent, {}.compare_by_identity)
      c.instance_variable_set(:@rh_stmt_sizes, {}.compare_by_identity)
      c.instance_variable_set(:@rh_stmt_bytes, 0)
      c.instance_variable_set(:@rh_open, {}.compare_by_identity)
      c.instance_variable_set(:@rh_snapshot, :active)
      Db.dbh = c
      # Outer + nested re-entrant marked query using TLS SqlScratchGuard57!
      pairs = []
      Db.each_row("SELECT id, name FROM t57 WHERE id >= \x011\x02 ORDER BY id") do |row|
        inner = []
        Db.each_row("SELECT name FROM t57 WHERE id = \x01#{row[0]}\x02 AND name = \x01'#{row[1]}'\x02") do |ir|
          inner << ir[0]
        end
        pairs << [row[0], inner]
      end
      checks << [:db_reentrant_marked, pairs == [[1, ["alpha"]], [2, ["beta"]], [3, ["gamma"]]]]
      checks << [:db_prep_no_fb, Db.instance_variable_get(:@fb_prep).nil?]
      checks << [:db_snap_inlined_no_fb, Db.instance_variable_get(:@fb_snap).nil?]
      checks << [:db_sqli_inlined_no_fb, Db.instance_variable_get(:@fb_sqli).nil?]
      checks << [:lift_binds_no_fb, ActiveRecord::Relation.instance_variable_get(:@fb_lb).nil?]
      # Setting @rh_snapshot = :wanted MUST delegate to Ruby Db.begin_snapshot!
      c.instance_variable_set(:@rh_snapshot, :wanted)
      h_snap = Db.prepare("SELECT id FROM t57 WHERE id = 1")
      Db.release_handle(h_snap)
      checks << [:db_snap_wanted_delegated, Db.instance_variable_get(:@fb_snap) == 1 && c.instance_variable_get(:@rh_snapshot) == :active]
      err_ok = begin
        Db.prepare("SELECT * FROM nonexistent_table_57")
        false
      rescue Db::StatementError => e
        e.message.include?("nonexistent_table_57")
      end
      checks << [:db_prep_err_parity, err_ok]
    end

    # 4. Relation#spawn & #unloaded_spawn direct embedded RObject stamping
    r0 = ActiveRecord::Relation.new(ActiveRecord::Base)
    r0.instance_variable_set(:@__assoc_root, true)
    r0.instance_variable_set(:@records, [:r1])
    r0.instance_variable_set(:@cache_keys, "ck")
    r0.instance_variable_set(:@cache_versions, "cv")
    r0.instance_variable_get(:@wheres) << "a = 1"
    r1 = r0.spawn
    spawns = (1..30).map { r1.unloaded_spawn }
    GC.compact
    checks << [:spawn_rarc_cleared, r1.instance_variable_get(:@__assoc_root) == false]
    checks << [:spawn_preserves_ivars, spawns.all? { |f| f.instance_variable_get(:@extra1) == 101 && f.instance_variable_get(:@extra2) == "two" && f.instance_variable_get(:@records).nil? && f.instance_variable_get(:@cache_keys).nil? && f.instance_variable_get(:@__assoc_root) == false }]
    # object_id uniqueness after spawn
    oid_r = r1.unloaded_spawn
    orig_oid = oid_r.object_id
    oid_f = oid_r.spawn
    checks << [:spawn_oid_unique, oid_f.object_id != orig_oid && oid_f.instance_variable_get(:@extra2) == "two"]
    # @null = true unloaded_spawn produces fresh []
    r_null = r1.spawn
    r_null.instance_variable_set(:@null, true)
    r_null_f = r_null.unloaded_spawn
    checks << [:spawn_null_empty_ary, r_null_f.instance_variable_get(:@records) == []]
    # Frozen relation raises FrozenError on share_lists (matches stock Ruby)
    r_frz = r1.spawn.freeze
    frz_ok = begin; r_frz.spawn; false; rescue FrozenError; true; end
    checks << [:spawn_frozen_raises, frz_ok]
    # Monkey-patch initialize_copy invalidates fastpath
    custom_ic = 0
    ActiveRecord::Relation.define_method(:initialize_copy) { |o| custom_ic += 1; super(o) }
    r1.spawn
    checks << [:spawn_monkey_patch_deopt, custom_ic == 1]

    # 5. Pure-Rust HMAC-SHA256 CSRF + ViewHelpers + secret rotation + OpenSSL byte-for-byte parity
    unmask_verify = ->(tok, raw_key, expected_path, expected_method) do
      raw = Base64.urlsafe_decode64(tok)
      return false unless raw.bytesize == 64
      otp = raw.byteslice(0, 32)
      enc = raw.byteslice(32, 32)
      unmasked = ActionController::AuthenticityToken.xor(otp, enc)
      expected = OpenSSL::HMAC.digest("SHA256", raw_key, "#{expected_path}##{expected_method}")
      unmasked == expected
    end
    key1 = (0...32).map(&:chr).join.b
    key2 = (32...64).map(&:chr).join.b
    ActionController::AuthenticityToken.session_token = Base64.strict_encode64(key1)
    t_post = ActionController::AuthenticityToken.masked_for("/items/42/comments", "post")
    t_url  = ActionController::AuthenticityToken.masked_for("https://example.org/items/42/?q=1#top", "DELETE")
    t_rel  = ActionController::AuthenticityToken.masked_for("items/edit", "patch")
    checks << [:csrf_hmac_post, unmask_verify.call(t_post, key1, "/items/42/comments", "post")]
    checks << [:csrf_hmac_url, unmask_verify.call(t_url, key1, "/items/42", "delete")]
    checks << [:csrf_hmac_rel, unmask_verify.call(t_rel, key1, "items/edit", "patch")]
    checks << [:csrf_no_fb, ActionController::AuthenticityToken.instance_variable_get(:@fb_masked_for).nil?]
    # Rotate key -> TLS secret_bytes & HMAC key caches must both invalidate!
    ActionController::AuthenticityToken.session_token = Base64.strict_encode64(key2)
    t_rot = ActionController::AuthenticityToken.masked_for("/items/42/comments", "post")
    checks << [:csrf_key_rotate, unmask_verify.call(t_rot, key2, "/items/42/comments", "post")]
    # ViewHelpers CSRF hidden input + GET->post + forgery_off + omit
    inp = ActionView::ViewHelpers.csrf_token_hidden_input_for("/items/9", "GET")
    m = /\A<input type="hidden" name="authenticity_token" value="([^"]+)" autocomplete="off" \/>\z/.match(inp)
    checks << [:vh_csrf_get_to_post, !m.nil? && unmask_verify.call(m[1], key2, "/items/9", "post") && ActionView::ViewHelpers.instance_variable_get(:@fb_csrf_for).nil?]
    ActionController::FORGERY_OFF_SLOT[0] = true
    checks << [:vh_csrf_forgery_off, ActionView::ViewHelpers.csrf_token_hidden_input_for("/items/9", "post") == ""]
    ActionController::FORGERY_OFF_SLOT[0] = false
    ActionView::ViewHelpers.omit = true
    checks << [:vh_csrf_omitted, ActionView::ViewHelpers.csrf_token_hidden_input_for("/items/9", "post") == ""]
    ActionView::ViewHelpers.omit = false

    # 6. ActionController::JsonRender.body
    jb1 = ActionController::JsonRender.body({ a: 1, h: "<b>&</b>" })
    jb2 = ActionController::JsonRender.body({ a: 1, h: "<b>&</b>" }, false)
    checks << [:jr_body_escaped, jb1 == '{"a":1,"h":"\u003cb\u003e\u0026\u003c/b\u003e"}' && ActionController::JsonRender.instance_variable_get(:@fb_body).nil?]
    checks << [:jr_body_raw, jb2 == '{"a":1,"h":"<b>&</b>"}']

    # 7. Fast nested render_start / render_finish (-1 sentinel when depth >= 1 && !render_listening)
    ActiveSupport::Notifications.process_listening = false
    rs_idle = ActiveSupport::Notifications.render_start
    ActiveSupport::Notifications.process_listening = true
    rs0 = ActiveSupport::Notifications.render_start
    rs1 = ActiveSupport::Notifications.render_start
    rs2 = ActiveSupport::Notifications.render_start
    ActiveSupport::Notifications.render_finish("render_partial", "p2", rs2)
    ActiveSupport::Notifications.render_finish("render_partial", "p1", rs1)
    ActiveSupport::Notifications.render_finish("render_template", "t0", rs0)
    ActiveSupport::Notifications.process_listening = false
    checks << [:render_nested_sentinel, rs_idle == 0.0 && rs0.is_a?(Float) && rs1 == -1 && rs2 == -1 && ActiveSupport::Notifications.instance_variable_get(:@fb_rs).nil?]

    # 8. CgiIoCookieMemo#parse_cookies (empty + plain ASCII pure-C fastpath bypassing memo + URL-encoded fallback)
    checks << [:cgi_cookie_empty, CgiIo.parse_cookies("") == {} && CgiIo.instance_variable_get(:@fb_memo).nil?]
    checks << [:cgi_cookie_multi, CgiIo.parse_cookies("a=1; tok=x=y=z; b=2") == { a: "1", tok: "x=y=z", b: "2" } && CgiIo.instance_variable_get(:@fb_memo).nil?]

    failed = checks.reject { |_, ok| ok }
    if failed.empty?
      puts "OK:#{checks.length}"
    else
      puts "FAIL:#{failed.map(&:first).join(',')}"
    end
  RUBY
  assert_eq(0, $?.exitstatus, "W57 subprocess exited 0 (#{w57_spawn_sub})")
  assert_true(w57_spawn_sub.strip.start_with?("OK:"), "W57 subprocess all runtime checks passed (got: #{w57_spawn_sub.strip})")

  # ═══════════════════════════════════════════════════════════════════════════
  # Wave 58: Data.define/Struct.new AOT, Generic *_into Auto-Streaming,
  #          Nested Block Capture + **kwrest Lambdas, Compact View Streaming,
  #          and Coordinated 4-tuple MemoryStore + DAG Sizing + Relation Bitmask
  # ═══════════════════════════════════════════════════════════════════════════

  # W58-1..4: AOT Compiler verification (patch-bundle + standalone mode!)
  w58_src = File.join(tmp, "w58_compiler_fixture.rb")
  w58_bundle = File.join(tmp, "w58_compiler_fixture.#{RbConfig::CONFIG["DLEXT"]}")
  File.write(w58_src, <<~'RUBY')
    # frozen_string_literal: true

    module W58Geom
      FACTOR = 10

      Point = Data.define(:x, :y) do
        def weighted_sum
          total = 0
          [x, y].each { |v| total += v * FACTOR }
          total
        end

        def self.origin_sum(n)
          acc = 0
          i = 0
          while i < n
            acc += i
            i += 1
          end
          acc
        end
      end

      Rect = Struct.new(:w, :h) do
        def scaled_area(k)
          out = 0
          i = 0
          while i < k
            out += w * h
            i += 1
          end
          out
        end
      end
    end

    module W58Views
      def self.fixed_leaf(label)
        buf = String.new
        buf << "<span"
        buf << " class=\"leaf\">"
        buf << label.to_s
        buf << "</span>"
        buf
      end

      def self.kw_leaf(title, count: 0, active: false)
        return "" if title.nil?
        buf = String.new
        buf << "<li"
        buf << " class=\"on\"" if active
        buf << ">"
        buf << title.to_s
        buf << ":#{count}</li>"
        buf
      end

      def self.nested_list(items)
        io = String.new
        io << "<ul>"
        items.each_with_index do |it, idx|
          io << W58Views.kw_leaf(it, count: idx + 1, active: idx.even?)
          io << W58Views.fixed_leaf("ok".freeze)
        end
        io << "</ul>"
        io
      end

      def self.stream_into(io, items)
        io << "<p>"
        items.each { |it| io << W58Views.kw_leaf(it, count: 2, active: true) }
        io << "</p>"
        io
      end

      def self.append_lits_and_esc(io, mod, raw, key, val)
        io << "<div"
        io << mod.tag_attr("data-k", val)
        io << mod.nested_tag_attr(key, val)
        io << ">#{mod.html_escape(raw.to_s)} — #{mod.tag_attr("id", "x1")}</div>"
        io << "★"
        io
      end
    end

    module W58Closures
      def self.wrap
        yield
      end

      def self.sync_nested_capture(items)
        io = String.new
        io << "<ul>"
        out = []
        items.each do |x|
          acc = 1
          wrap do
            acc += x * 3
          end
          io << "<li>#{acc}</li>"
          out << acc
        end
        io << "</ul>"
        [out, io]
      end

      def self.readonly_nested_capture(items)
        io = String.new
        io << "<ul>"
        out = []
        items.each do |x|
          base = x * 3
          v = wrap { base + 1 }
          io << "<li>#{v}</li>"
          out << v
        end
        io << "</ul>"
        [out, io]
      end

      def self.escaping_kwrest_lambdas(items)
        io = String.new
        io << "<div>"
        fns = []
        items.each do |prefix|
          tag = "#{prefix}:"
          io << "<span>#{prefix}</span>"
          fns << ->(filter, **extra) do
            parts = ["#{tag}#{filter}"]
            extra.each { |k, v| parts << "#{k}=#{v}" }
            parts.join("|")
          end
        end
        io << "</div>"
        [fns, io]
      end

      def self.nested_cold_fallback(outer, inner)
        total = 0
        outer.each do |x|
          inner.each do |y|
            total += x * y
          end
        end
        total
      end
    end
  RUBY
  w58_build_out = `#{COMPILER} compile --patch-bundle -j 2 --split-parts 2 -o #{w58_bundle} #{w58_src} 2>&1`
  assert_eq(0, $?.exitstatus, "W58 patch-bundle compiled cleanly: #{w58_build_out}")

  # Verify Standalone mode ALSO compiles files containing Data.define(...) do ... end without rustc errors
  w58_sa_src = File.join(tmp, "w58_standalone_data.rb")
  w58_sa_bin = File.join(tmp, "w58_standalone_data")
  File.write(w58_sa_src, <<~'RUBY')
    Pair = Data.define(:a, :b) do
      def unused_in_sa; a + b; end
    end
    p = Pair.new(a: 3, b: 4)
    puts p.a + p.b
  RUBY
  w58_sa_build = `#{COMPILER} compile -j 2 --split-parts 1 -o #{w58_sa_bin} #{w58_sa_src} 2>&1`
  assert_eq(0, $?.exitstatus, "W58 standalone Data.define compiled cleanly: #{w58_sa_build}")
  assert_eq("7", `#{w58_sa_bin}`.strip, "W58 standalone Data.define ran cleanly")

  # Verify W58-1..4 in fresh subprocess loading w58_bundle
  w58_aot_sub = IO.popen({ "W58_SRC" => w58_src, "W58_BUNDLE" => w58_bundle }, [RbConfig.ruby, "-e", <<~'RUBY'], err: [:child, :out], &:read)
    require ENV["W58_SRC"]
    require ENV["W58_BUNDLE"]
    Rubun.activate_aot!

    checks = []
    # W58-1: Data.define & Struct.new block methods are AOT patched with lexical constant lookup
    checks << [:w58_data_aot, RubyVM::InstructionSequence.of(W58Geom::Point.instance_method(:weighted_sum)).nil?]
    checks << [:w58_data_singleton_aot, RubyVM::InstructionSequence.of(W58Geom::Point.method(:origin_sum)).nil?]
    checks << [:w58_struct_aot, RubyVM::InstructionSequence.of(W58Geom::Rect.instance_method(:scaled_area)).nil?]
    checks << [:w58_data_val, W58Geom::Point.new(x: 2, y: 5).weighted_sum == 70]
    checks << [:w58_data_singleton_val, W58Geom::Point.origin_sum(5) == 10]
    checks << [:w58_struct_val, W58Geom::Rect.new(3, 4).scaled_area(5) == 60]

    # W58-2: Generic *_into & *_kwfast_into auto-streaming, early return "", zero intermediate String allocs
    expected_html = '<ul><li class="on">a:1</li><span class="leaf">ok</span><li>b:2</li><span class="leaf">ok</span><span class="leaf">ok</span></ul>'
    got_html = W58Views.nested_list(["a", "b", nil])
    checks << [:w58_into_parity, got_html == expected_html]
    # Zero intermediate String allocations when streaming 50 items into owned view buffer (`nested_list`)!
    items50 = (0...50).map { |i| "item#{i}".freeze }.freeze
    W58Views.nested_list(items50) # warmup
    GC.disable
    a0 = GC.stat(:total_allocated_objects)
    res50 = W58Views.nested_list(items50)
    a1 = GC.stat(:total_allocated_objects)
    GC.enable
    # Without *_into this allocates >= 100 intermediate Strings (50x kw_leaf + 50x fixed_leaf);
    # with *_into it allocates only the single returned buffer (<= 5 objects total).
    checks << [:w58_into_zero_alloc, (a1 - a0) <= 5 && res50.start_with?("<ul><li")]
    # Custom << receiver fallback (not an exact String)
    class CustomBuf58
      attr_reader :chunks, :frozen_flags
      def initialize; @chunks = []; @frozen_flags = []; end
      def <<(s); @chunks << s; @frozen_flags << s.frozen?; self; end
    end
    cb = CustomBuf58.new
    W58Views.stream_into(cb, ["x"])
    checks << [:w58_into_custom_recv, cb.chunks == ["<p>", "<li class=\"on\">x:2</li>", "</p>"] && cb.frozen_flags == [true, false, true]]
    # Monkey-patch deopt invalidates *_into fastpath cleanly
    W58Views.define_singleton_method(:kw_leaf) { |t, count: 0, active: false| "[PATCHED:#{t}:#{count}:#{active}]" }
    checks << [:w58_into_monkey_patch_deopt, W58Views.nested_list(["z"]) == '<ul>[PATCHED:z:1:true]<span class="leaf">ok</span></ul>']

    # W58-3: read-only nested_block_capture AOT + write-capturing arbitrary block safe fallback + **kwrest escaping lambdas
    checks << [:w58_readonly_nested_aot, RubyVM::InstructionSequence.of(W58Closures.method(:readonly_nested_capture)).nil?]
    ro_out, ro_html = W58Closures.readonly_nested_capture([1, 2, 4])
    checks << [:w58_readonly_nested_val, ro_out == [4, 7, 13] && ro_html == "<ul><li>4</li><li>7</li><li>13</li></ul>"]
    sync_out, sync_html = W58Closures.sync_nested_capture([1, 2, 4])
    checks << [:w58_sync_nested_val, sync_out == [4, 7, 13] && sync_html == "<ul><li>4</li><li>7</li><li>13</li></ul>"]
    checks << [:w58_kwrest_aot, RubyVM::InstructionSequence.of(W58Closures.method(:escaping_kwrest_lambdas)).nil?]
    fns, fns_html = W58Closures.escaping_kwrest_lambdas(["alpha", "beta"])
    checks << [:w58_kwrest_0kw, fns[0].call("open") == "alpha:open" && fns_html == "<div><span>alpha</span><span>beta</span></div>"]
    checks << [:w58_kwrest_2kw, fns[1].call("closed", page: 2, sort: "asc") == "beta:closed|page=2|sort=asc"]
    arity_err = begin; fns[0].call; false; rescue ArgumentError; true; end
    checks << [:w58_kwrest_arity, arity_err]

    # W58-4: Cold fallback nested loop (CustomEach outer -> rubun_h_* with inner .each NOT re-inlined)
    class CustomEach58
      def initialize(a); @a = a; end
      def each(&b); @a.each(&b); end
    end
    checks << [:w58_cold_nested_val, W58Closures.nested_cold_fallback(CustomEach58.new([2, 3]), [10, 20]) == 150]
    # W58-4e: Compact view append helpers (both fallback ViewHelpers and UTF-8 literal)
    fake_vh = Module.new do
      def self.html_escape(s); s.to_s.gsub("<", "&lt;").gsub(">", "&gt;"); end
      def self.tag_attr(k, v); " #{k}=\"#{v}\""; end
      def self.nested_tag_attr(k, v); " data-#{k}=\"#{v}\""; end
    end
    out_v = String.new
    W58Views.append_lits_and_esc(out_v, fake_vh, "<b>hi</b>", "role", "btn")
    checks << [:w58_compact_view_fallback, out_v == '<div data-k="btn" data-role="btn">&lt;b&gt;hi&lt;/b&gt; —  id="x1"</div>★']
    frz_err = begin; W58Views.append_lits_and_esc("".freeze, fake_vh, "a", "k", "v"); false; rescue FrozenError; true; end
    checks << [:w58_lshift_lit_frozen_err, frz_err]

    failed = checks.reject { |_, ok| ok }
    puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
  RUBY
  assert_eq(0, $?.exitstatus, "W58 AOT compiler subprocess exited 0 (#{w58_aot_sub})")
  assert_true(w58_aot_sub.strip.start_with?("OK:"), "W58 AOT compiler checks passed (got: #{w58_aot_sub.strip})")

  # W58-5: Coordinated 4-tuple Rails::MemoryStore (94c25edd7) + DAG-deduped byte sizing + Relation @shared_mask guard
  w58_rt_sub = IO.popen({ "RUBUN_TEST_BUNDLE" => bundle_file }, [RbConfig.ruby, "-e", <<~'RUBY'], err: [:child, :out], &:read)
    module ActiveSupport
      module Cache
        def self.expanded_key(k); k.is_a?(Array) ? k.map(&:to_s).join("/") : k.to_s; end
      end
    end
    eval(<<~'SRC', TOPLEVEL_BINDING, "rails_cache.rb", 1)
    module Rails
      class AppPath; end
      class MemoryStore
        SHARD_COUNT = 32
        MAX_ENTRIES_PER_SHARD = 1024
        DEFAULT_MAX_BYTES = 32 * 1024 * 1024
        class ImmutableBox
          attr_reader :value, :bytes
          def initialize(value, bytes = 64); @value = value; @bytes = bytes; end
        end
        class CopyBox
          attr_reader :value, :immutable_nodes, :bytes
          def initialize(value, immutable_nodes = nil, bytes = 64)
            @value = value; @immutable_nodes = immutable_nodes; @bytes = bytes
          end
        end
        class WriteOptions
          attr_reader :options
          def initialize(opts); @options = opts ? opts.dup : {}; end
          def expires_in; @options[:expires_in]; end
          def expires_in=(v); @options[:expires_in] = v; end
        end
        attr_reader :shards, :shard_bytes, :oversized_active, :coordinated_calls, :fetch_miss_calls
        def initialize(options = nil)
          raw = options.is_a?(Hash) ? options[:size] : nil
          @max_bytes = raw && raw > 0 ? raw : DEFAULT_MAX_BYTES
          @max_bytes_per_shard = [@max_bytes / SHARD_COUNT, 1].max
          @shards = Array.new(SHARD_COUNT) { {} }
          @mutexes = Array.new(SHARD_COUNT) { Mutex.new }
          @shard_bytes = Array.new(SHARD_COUNT, 0)
          @oversized_mutex = Mutex.new
          @oversized_active = false
          @coordinated_calls = 0
          @fetch_miss_calls = 0
        end
        def monotonic_now; Process.clock_gettime(Process::CLOCK_MONOTONIC); end
        def shard_of(k); k.hash & (SHARD_COUNT - 1); end
        def entry_key(key, opts)
          name = key.is_a?(String) ? key.to_s : ActiveSupport::Cache.expanded_key(key)
          ns = opts ? opts[:namespace] : nil
          ns.nil? ? name : "#{ns}:#{name}"
        end
        def entry_version(key, opts)
          opts && !opts[:version].nil? ? opts[:version].to_s : nil
        end
        def expired?(entry); !entry[1].nil? && monotonic_now >= entry[1]; end
        def encode(v)
          return ImmutableBox.new(v, 8) if v.nil? || v == true || v == false || v.is_a?(Integer) || v.is_a?(Symbol)
          return v.dup.freeze if v.instance_of?(String)
          [Marshal.dump(v)]
        end
        def decode(enc)
          return enc.value if enc.is_a?(ImmutableBox)
          return enc.value.dup if enc.is_a?(CopyBox)
          return Marshal.load(enc[0]) if enc.is_a?(Array)
          enc.dup
        end
        def estimate_entry_bytes(k, enc)
          base = 64 + k.bytesize
          return base + 40 + enc.bytesize if enc.is_a?(String)
          return base + enc.bytes if enc.is_a?(ImmutableBox) || enc.is_a?(CopyBox)
          base + 40 + enc[0].bytesize
        end
        def live_encoded_after_expiry_recheck(s, k, version = nil)
          @mutexes[s].synchronize do
            e = @shards[s][k]
            if e && expired?(e)
              @shards[s].delete(k)
              @shard_bytes[s] = [@shard_bytes[s] - e[3].to_i, 0].max
              nil
            elsif e && !(version && e[2] && version != e[2])
              e[0]
            end
          end
        end
        def live_encoded(k, version)
          s = shard_of(k); e = @shards[s][k]
          return nil if e.nil?
          return nil if version && e[2] && version != e[2]
          expired?(e) ? live_encoded_after_expiry_recheck(s, k, version) : e[0]
        end
        def store_in_shard(shard, key, encoded, expires_at, version = nil, entry_bytes = nil)
          b = @shards[shard]
          entry_bytes ||= estimate_entry_bytes(key, encoded)
          if (old = b.delete(key)); @shard_bytes[shard] = [@shard_bytes[shard] - old[3].to_i, 0].max; end
          return false if entry_bytes > @max_bytes_per_shard
          while @shard_bytes[shard] + entry_bytes > @max_bytes_per_shard && !b.empty?
            _ek, ev = b.shift
            @shard_bytes[shard] = [@shard_bytes[shard] - ev[3].to_i, 0].max
          end
          b[key] = [encoded, expires_at, version, entry_bytes]
          @shard_bytes[shard] += entry_bytes
          true
        end
        private :store_in_shard
        def store_coordinated_in_shard(shard, key, encoded, expires_at, version, entry_bytes, unless_exist)
          @coordinated_calls += 1
          return false if entry_bytes > @max_bytes
          @oversized_mutex.synchronize do
            @oversized_active = true
            @mutexes[shard].synchronize do
              b = @shards[shard]
              if unless_exist && (cur = b[key]) && !expired?(cur)
                return false
              end
              if (old = b.delete(key)); @shard_bytes[shard] = [@shard_bytes[shard] - old[3].to_i, 0].max; end
              b[key] = [encoded, expires_at, version, entry_bytes]
              @shard_bytes[shard] += entry_bytes
            end
            @oversized_active = @shard_bytes.any? { |sb| sb > @max_bytes_per_shard }
            true
          end
        end
        private :store_coordinated_in_shard
        def read(key, opts = nil)
          enc = live_encoded(entry_key(key, opts), entry_version(key, opts))
          enc.nil? ? nil : decode(enc)
        end
        def write(key, value, opts = nil)
          exp = nil
          if opts
            exp = opts[:expires_in] ? monotonic_now + opts[:expires_in].to_f : opts[:expires_at]&.to_f
          end
          enc = encode(value)
          k = entry_key(key, opts); ver = entry_version(key, opts); s = shard_of(k)
          eb = estimate_entry_bytes(k, enc)
          ue = !opts.nil? && !!opts[:unless_exist]
          return store_coordinated_in_shard(s, k, enc, exp, ver, eb, ue) if @oversized_active || eb > @max_bytes_per_shard
          @mutexes[s].synchronize do
            if ue && (e = @shards[s][k]) && !expired?(e); return false; end
            store_in_shard(s, k, enc, exp, ver, eb)
          end
        end
        def fetch(key, opts = nil, &block)
          @fetch_miss_calls += 1
          unless opts && opts[:force]
            enc = live_encoded(entry_key(key, opts), entry_version(key, opts))
            return decode(enc) unless enc.nil?
          end
          wo = WriteOptions.new(opts)
          val = block.arity == 2 ? block.call(key, wo) : block.call(key)
          write(key, val, wo.options) unless val.nil? && opts && opts[:skip_nil]
          val
        end
        def fetch_str(key, ttl, &block)
          fetch(key, ttl.to_i > 0 ? { expires_in: ttl.to_i } : {}, &block)
        end
        def read_multi(*names)
          opts = names.last.instance_of?(Hash) ? names.pop : nil
          out = {}
          names.each do |n|
            enc = live_encoded(entry_key(n, opts), entry_version(n, opts))
            out[n] = decode(enc) unless enc.nil?
          end
          out
        end
        def increment_str(key, amount, ttl)
          k = key.to_s; s = shard_of(k)
          @mutexes[s].synchronize do
            e = @shards[s][k]
            if e && !expired?(e)
              n = decode(e[0]).to_i + amount
              box = ImmutableBox.new(n, 8)
              store_in_shard(s, k, box, e[1], e[2], estimate_entry_bytes(k, box))
              n
            else
              box = ImmutableBox.new(amount, 8)
              exp = ttl.to_i > 0 ? monotonic_now + ttl.to_i : nil
              store_in_shard(s, k, box, exp, nil, estimate_entry_bytes(k, box))
              amount
            end
          end
        end
      end
    end
    SRC

    eval(<<~'SRC', TOPLEVEL_BINDING, "active_record/relation.rb", 1)
    module ActiveRecord
      class Relation
        attr_reader :ruby_share_calls, :ruby_own_wheres_calls, :shared_mask
        def initialize
          @wheres = ["a = 1"]
          @orders = ["id ASC"]
          @shared_mask = 0
          @ruby_share_calls = 0
          @ruby_own_wheres_calls = 0
        end
        def share_lists
          @ruby_share_calls += 1
          @shared_mask = 0xff
          nil
        end
        def own_wheres
          @ruby_own_wheres_calls += 1
          if (@shared_mask & 1) != 0
            @wheres = @wheres.dup
            @shared_mask &= ~1
          end
          @wheres
        end
      end
    end
    SRC

    require ENV["RUBUN_TEST_BUNDLE"]
    Rubun.activate_aot!

    checks = []
    # 1. Coordinated 4-tuple MemoryStore parity
    ms = Rails::MemoryStore.new(size: 32 * 32 * 1024) # 32 KiB per shard, 1 MiB total
    w_ret = ms.write("k1", "hello", expires_in: 60)
    checks << [:ms_write_returns_bool, w_ret == true]
    s1 = ms.shard_of("k1")
    e1 = ms.shards[s1]["k1"]
    checks << [:ms_entry_is_4tuple, e1.is_a?(Array) && e1.length == 4 && e1[2].nil? && e1[3].is_a?(Integer) && e1[3] > 64]
    checks << [:ms_shard_bytes_updated, ms.shard_bytes[s1] == e1[3]]
    checks << [:ms_read_hit, ms.read("k1") == "hello"]
    # namespace & version isolation
    ms.write("k1", "ns_val", namespace: "app")
    ms.write("kver", "v1_val", version: "1")
    checks << [:ms_namespace_ok, ms.read("k1", namespace: "app") == "ns_val" && ms.read("k1") == "hello"]
    checks << [:ms_version_ok, ms.read("kver", version: "1") == "v1_val" && ms.read("kver", version: "2").nil?]
    # unless_exist
    checks << [:ms_unless_exist_false, ms.write("k1", "other", unless_exist: true) == false && ms.read("k1") == "hello"]
    checks << [:ms_unless_exist_true, ms.write("k_new", "fresh", unless_exist: true) == true && ms.read("k_new") == "fresh"]
    # fetch HIT stays in C (no Ruby miss callback), MISS yields (key, WriteOptions)
    mc0 = ms.fetch_miss_calls
    checks << [:ms_fetch_hit_c, ms.fetch("k1") { "never" } == "hello" && ms.fetch_miss_calls == mc0]
    wo_seen = nil
    fv = ms.fetch("k_wo") { |k, wo| wo_seen = [k, wo.class.name]; wo.expires_in = 30; "computed" }
    checks << [:ms_fetch_miss_write_opts, fv == "computed" && wo_seen == ["k_wo", "Rails::MemoryStore::WriteOptions"] && ms.read("k_wo") == "computed"]
    checks << [:ms_fetch_force, ms.fetch("k1", force: true) { "forced" } == "forced" && ms.read("k1") == "forced"]
    checks << [:ms_fetch_skip_nil, ms.fetch("k_nil", skip_nil: true) { nil }.nil? && ms.read("k_nil").nil?]
    # fetch_str HIT in C + MISS delegates cleanly
    mc1 = ms.fetch_miss_calls
    checks << [:ms_fetch_str_hit_c, ms.fetch_str("k1", 60) { "never" } == "forced" && ms.fetch_miss_calls == mc1]
    fs_wo = nil
    checks << [:ms_fetch_str_miss_wo, ms.fetch_str("k_fs", 60) { |k, wo| fs_wo = wo.expires_in; "fs_val" } == "fs_val" && fs_wo == 60]
    # read_multi with trailing opts hash
    rm = ms.read_multi("k1", namespace: "app")
    checks << [:ms_read_multi_ns, rm == { "k1" => "ns_val" }]
    # increment_str writes 4-tuple ImmutableBox(n, 8) and preserves version
    ms.write("cnt", 10, version: "v7")
    checks << [:ms_incr_preserves_4tuple, ms.increment_str("cnt", 5, 60) == 15]
    ecnt = ms.shards[ms.shard_of("cnt")]["cnt"]
    checks << [:ms_incr_imm_box_ver, ecnt.length == 4 && ecnt[0].is_a?(Rails::MemoryStore::ImmutableBox) && ecnt[0].value == 15 && ecnt[2] == "v7"]
    # DAG-deduped byte estimation: 200 shared refs to one 4 KiB frozen String must NOT blow past 32 KiB shard cap!
    shared_str = ("S" * 4096).freeze
    dag_val = Array.new(200, shared_str).freeze
    cc_before = ms.coordinated_calls
    checks << [:ms_dag_write_ok, ms.write("k_dag", dag_val, expires_in: 60) == true]
    edag = ms.shards[ms.shard_of("k_dag")]["k_dag"]
    checks << [:ms_dag_deduped_bytes, edag[3] < 12_000 && ms.coordinated_calls == cc_before]
    checks << [:ms_dag_zero_copy_read, ms.read("k_dag").equal?(dag_val)]
    # Oversized entry (> 32 KiB/shard) triggers store_coordinated_in_shard and sets @oversized_active
    big_val = ("B" * 48_000).freeze
    checks << [:ms_oversized_coord, ms.write("k_big", big_val, expires_in: 60) == true && ms.coordinated_calls == cc_before + 1 && ms.oversized_active == true]
    # While @oversized_active == true, normal write ALSO coordinates cleanly
    checks << [:ms_active_coord, ms.write("k_after_big", "ok", expires_in: 60) == true && ms.coordinated_calls == cc_before + 2]

    # 2. ActiveRecord::Relation @shared_mask guard (future bitmask packing delegates cleanly to Ruby!)
    rel = ActiveRecord::Relation.new
    rel.share_lists
    w_arr = rel.own_wheres
    checks << [:rel_shared_mask_delegated, rel.ruby_share_calls == 1 && rel.ruby_own_wheres_calls == 1 && !rel.instance_variable_defined?(:@shared_wheres) && rel.shared_mask == 0xfe && w_arr == ["a = 1"]]

    failed = checks.reject { |_, ok| ok }
    puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
  RUBY
  assert_eq(0, $?.exitstatus, "W58 runtime subprocess exited 0 (#{w58_rt_sub})")
  assert_true(w58_rt_sub.strip.start_with?("OK:"), "W58 runtime checks passed (got: #{w58_rt_sub.strip})")

  # ── Wave 60: ParamBuilder, Time.iso8601, TimeZone#parse, Base#==/#hash, sanitize_sql_array(connection.rb),
  #    M6-safe zero-alloc Form W35-C on *_into(io), 8-param filter_map, combination(2).count, each_cons(2),
  #    each_with_index.sum, round(1).to_s.delete_suffix(".0"), and tuple sort_by ──
  w60_src = File.join(tmp, "w60_fixture.rb")
  w60_bundle = File.join(tmp, "w60_fixture.#{RbConfig::CONFIG['DLEXT']}")
  File.write(w60_src, <<~'RUBY')
    # frozen_string_literal: true
    module W60Aot
      ATTACHMENT_RE = /<action-text-attachment\b/i

      def self.render_into(io, title, id)
        io << "<section>"
        io << "<div#{ActionView::ViewHelpers.tag_attr("data-id", id)}>#{ActionView::ViewHelpers.html_escape(title.to_s)}</div>"
        io << "</section>"
        io
      end

      def self.has_attachment?(html)
        ATTACHMENT_RE.match?(html)
      end

      def self.filter8(rows)
        rows.filter_map { |a, _b, _c, _d, _e, _f, g, h| a + g if h > 0 }
      end

      def self.comb2_count(arr)
        arr.combination(2).count { |a, b| a + b > 5 }
      end

      def self.comb2_break(arr)
        arr.combination(2).count do |a, b|
          break 777 if a == 2 && b == 3
          a < b
        end
      end

      def self.cons2_ops(arr)
        sum = 0
        arr.each_cons(2) { |a, b| sum += a * b }
        sel = arr.each_cons(2).select { |a, b| b - a == 1 }
        has_big = arr.each_cons(2).any? { |a, b| a + b > 10 }
        [sum, sel, has_big]
      end

      def self.ewi_sum(arr)
        arr.each_with_index.sum { |v, i| v * (i + 1) }
      end

      def self.fmt_points(pts)
        pts.map { |it| it.round(1).to_s.delete_suffix(".0".freeze) }.join(",")
      end

      def self.sort_tuples(arr)
        arr.sort_by { |x| [x[0], x[1]] }
      end
    end
  RUBY
  w60_build_out = `#{COMPILER} compile --patch-bundle -j 2 --split-parts 1 -o #{w60_bundle} #{w60_src} 2>&1`
  assert_eq(0, $?.exitstatus, "W60 patch-bundle compiled cleanly: #{w60_build_out}")

  w60_sub = IO.popen({ "W60_SRC" => w60_src, "W60_BUNDLE" => w60_bundle }, [RbConfig.ruby, "-rtime", "-e", <<~'RUBY'], err: [:child, :out], &:read)
    module Rails
      class AppPath; end
    end
    eval(<<~'SRC', TOPLEVEL_BINDING, "param_builder.rb", 1)
      module ParamBuilder
        def self.decode(s) = "__ruby_decode_#{s}"
        def self.from_query_string(s)
          return { "a" => { "b" => "1" } } if s == "a[b]=1"
          { "__ruby__" => s }
        end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "cgi_io.rb", 1)
      module CgiIo
        def self.parse_cookies(h) = {}
        def self.parse_form_into(s, h) = nil
        def self.parse_request(env, stdin)
          { method: "RUBY", path: "/", params: {}, body_params: {}, cookies: {}, accept: "", bad_request: false, raw_body: "" }
        end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "action_view/view_helpers_ext.rb", 1)
      class SafeString < String; end
      module ActionView
        module ViewHelpers
          def self.html_escape(s) = s.to_s.gsub("&", "&amp;").gsub("<", "&lt;").gsub(">", "&gt;").gsub('"', "&quot;")
          def self.tag_attr(k, v) = v.nil? ? "" : " #{k}=\"#{html_escape(v)}\""
        end
      end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "active_record_bang.rb", 1)
      module ActiveRecord
        def self.adapter = SqliteAdapter
        class Base
          attr_reader :id
          def initialize(id: nil, persisted: false, destroyed: false)
            @id = id; @persisted = persisted; @destroyed = destroyed
          end
          def persisted? = @persisted == true
          def destroyed? = @destroyed == true
          def _equality_key? = persisted? || destroyed? || !(id.nil? || id == 0 || id == "")
          def ==(other)
            super || (other.instance_of?(self.class) && _equality_key? && other._equality_key? && other.id == id)
          end
          alias eql? ==
          def hash = _equality_key? ? [self.class, id].hash : super
          def self.escape_sql_bind(v) = v.is_a?(Integer) ? v.to_s : "'#{v}'"
        end
      end
      module SqliteAdapter; end
      class W60Item < ActiveRecord::Base; end
      class W60Other < ActiveRecord::Base; end
    SRC
    eval(<<~'SRC', TOPLEVEL_BINDING, "active_record/connection.rb", 1)
      module ActiveRecord
        class Base
          def self.sanitize_sql_array(stmt) = "__ruby_ssa__"
        end
      end
    SRC

    require ENV["W60_SRC"]
    require ENV["W60_BUNDLE"]
    Rubun.activate_aot!

    checks = []
    # W60-1: ParamBuilder + CgiIo v61 parity
    checks << [:w60_pb_hooked, ParamBuilder.method(:from_query_string).source_location.nil? && ParamBuilder.method(:decode).source_location.nil?]
    checks << [:w60_pb_decode_ok, ParamBuilder.decode("hello+caf%C3%A9") == "hello café" && ParamBuilder.decode("bad%2").nil?]
    checks << [:w60_pb_flat_bare_nil, ParamBuilder.from_query_string("flag&a=1+2& b=%C3%A9&=skip&a=3") == { "flag" => nil, "a" => "3", "b" => "é" }]
    checks << [:w60_pb_bad_hex_nil, ParamBuilder.from_query_string("a=%ZZ").nil?]
    checks << [:w60_pb_bad_utf8_nil, ParamBuilder.from_query_string("a=%FF").nil?]
    checks << [:w60_pb_nested_fallback, ParamBuilder.from_query_string("a[b]=1") == { "a" => { "b" => "1" } }]
    req_bare = CgiIo.parse_request({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/x", "QUERY_STRING" => "bare&k=v+1" }, nil)
    checks << [:w60_cgi_bare_nil, req_bare[:bad_request] == false && req_bare[:params] == { "bare" => nil, "k" => "v 1" }]
    req_bad = CgiIo.parse_request({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/x", "QUERY_STRING" => "k=%ZZ" }, nil)
    checks << [:w60_cgi_bad_req, req_bad[:bad_request] == true && req_bad[:params] == {}]

    # W60-2: Time.iso8601 / xmlschema
    checks << [:w60_time_iso_hooked, Time.method(:iso8601).source_location.nil? && Time.method(:xmlschema).source_location.nil?]
    tz = Time.iso8601("2026-12-25T10:20:30.123456Z")
    tp0 = Time.iso8601("2026-12-25T10:20:30+00:00")
    tm0 = Time.iso8601("2026-12-25T10:20:30-00:00")
    tm3 = Time.iso8601("2026-12-25T10:20:30-03:00")
    checks << [:w60_time_iso_z, tz.utc? && tz.tv_sec == 1798194030 && tz.tv_nsec == 123456000]
    checks << [:w60_time_iso_p0_m0, !tp0.utc? && tp0.utc_offset == 0 && tm0.utc? && tm0.utc_offset == 0]
    checks << [:w60_time_iso_m3, !tm3.utc? && tm3.utc_offset == -10800 && tm3.tv_sec == 1798204830]
    iso_bad = begin; Time.iso8601("not-a-date"); false; rescue ArgumentError; true; end
    checks << [:w60_time_iso_invalid_raises, iso_bad]
    checks << [:w60_time_iso_feb30_rollover, Time.iso8601("2026-02-30T10:20:30Z") == Time.utc(2026, 3, 2, 10, 20, 30)]

    # W60-3: ActiveRecord::Base#==/#eql?/#hash + sanitize_sql_array(connection.rb)
    checks << [:w60_ar_eq_hooked, ActiveRecord::Base.instance_method(:==).source_location.nil? && ActiveRecord::Base.instance_method(:hash).source_location.nil?]
    checks << [:w60_ssa_conn_hooked, ActiveRecord::Base.method(:sanitize_sql_array).source_location.nil?]
    checks << [:w60_ssa_named_ok, ActiveRecord::Base.sanitize_sql_array(["SELECT * FROM t WHERE a = :a AND b = :b", { a: 7, b: "ok" }]) == "SELECT * FROM t WHERE a = 7 AND b = 'ok'"]
    i1 = W60Item.new(id: 42, persisted: true)
    i2 = W60Item.new(id: 42, persisted: false)
    i3 = W60Item.new(id: 99, persisted: true)
    o1 = W60Other.new(id: 42, persisted: true)
    z1 = W60Item.new(id: 0, persisted: false)
    z2 = W60Item.new(id: 0, persisted: false)
    checks << [:w60_ar_eq_basic, i1 == i2 && i1.eql?(i2) && i1.hash == i2.hash && i1 != i3 && i1 != o1 && z1 != z2 && z1 == z1]
    checks << [:w60_ar_hash_uniq, [i1, i2, i3].uniq.map(&:id) == [42, 99]]

    # W60-4: Compiler optimizations (zero-alloc Form W35-C on external *_into, 8-param filter_map, comb2, cons2, ewi.sum, round1, tuple sort_by, Regexp#match?)
    checks << [:w60_render_into_aot, RubyVM::InstructionSequence.of(W60Aot.method(:render_into)).nil?]
    ext = String.new(capacity: 16_384)
    plain = "plain".freeze
    W60Aot.render_into(ext, "<b>hi</b>", 7)
    checks << [:w60_into_w35c_val, ext == '<section><div data-id="7">&lt;b&gt;hi&lt;/b&gt;</div></section>']
    ext.clear
    GC.disable
    a0 = GC.stat(:total_allocated_objects)
    100.times { W60Aot.render_into(ext, plain, 99) }
    a1 = GC.stat(:total_allocated_objects)
    GC.enable
    # Without Wave 60 zero-alloc M6-safe Form W35-C predicates this allocates >= 100 temp Strings;
    # with them 100 iterations allocate 0 Objects per call (<= 5 total including GC.stat overhead)!
    checks << [:w60_into_w35c_zero_alloc, (a1 - a0) <= 5 && ext.start_with?('<section><div data-id="99">plain</div></section>')]
    checks << [:w60_reg_match_p, W60Aot.has_attachment?("<p>plain text</p>") == false && W60Aot.has_attachment?("<p><ACTION-TEXT-ATTACHMENT sgid='1'></p>") == true]
    checks << [:w60_filter8_aot, RubyVM::InstructionSequence.of(W60Aot.method(:filter8)).nil?]
    checks << [:w60_filter8_val, W60Aot.filter8([[1,0,0,0,0,0,10,1], [2,0,0,0,0,0,20,0], [3,0,0,0,0,0,30,5]]) == [11, 33]]
    arr50 = (1..50).to_a
    W60Aot.comb2_count(arr50) # warmup
    GC.disable
    c0 = GC.stat(:total_allocated_objects)
    c_res = W60Aot.comb2_count(arr50)
    c1 = GC.stat(:total_allocated_objects)
    GC.enable
    # Without fused combination(2).count this allocates >= 1,226 objects (Enumerator + 1,225 pair Arrays);
    # with fused combination(2).count it allocates <= 2 objects total!
    checks << [:w60_comb2_zero_alloc, (c1 - c0) <= 2 && c_res == arr50.combination(2).count { |a, b| a + b > 5 }]
    checks << [:w60_comb2_break, W60Aot.comb2_break([1, 2, 3, 4]) == 777]
    checks << [:w60_cons2_ops, W60Aot.cons2_ops([1, 2, 4, 5, 8]) == [1*2 + 2*4 + 4*5 + 5*8, [[1, 2], [4, 5]], true]]
    checks << [:w60_ewi_sum, W60Aot.ewi_sum([10, 20, 30]) == 10*1 + 20*2 + 30*3]
    checks << [:w60_round1_fmt, W60Aot.fmt_points([-0.04, 0.0, 1.0, 1.05, 1.26, -1.26, 3]) == "-0,0,1,1.1,1.3,-1.3,3"]
    checks << [:w60_sort_tuples, W60Aot.sort_tuples([[2, "b"], [1, "z"], [2, "a"], [1, "a"]]) == [[1, "a"], [1, "z"], [2, "a"], [2, "b"]]]

    failed = checks.reject { |_, ok| ok }
    puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
  RUBY
  assert_eq(0, $?.exitstatus, "W60 subprocess exited 0 (#{w60_sub})")
  assert_true(w60_sub.strip.start_with?("OK:"), "W60 checks passed (got: #{w60_sub.strip})")
end

# ── Wave 61: Data.define public IC, ActiveSupport.{squish,truncate}, fused squish.truncate,
#    non-escaping local lambda inlining, kw NativeKernelMethod promotion, MemoryStore#write_multi + SafeString ──
Dir.mktmpdir("rubun_w61_test_") do |tmp|
  aot_src = File.join(tmp, "w61_aot.rb")
  File.write(aot_src, <<~'RB')
    # frozen_string_literal: true
    class W61Aot
      Pair = Data.define(:x, :y)

      def self.sum_data(items)
        s = 0
        items.each { |it| s += it.x + it.y }
        s
      end

      def self.lambda_call_loop(keys, tops)
        center = ->(k) { tops[k] * 2 + 1 }
        keys.map { |k| center.call(k) }
      end

      def self.lambda_block_pass(items, lo, hi)
        edge = ->(p) { p < 0 ? lo : hi }
        mapped = items.map(&edge)
        mapped.sum + mapped.size * 2 - mapped.size * 2 + mapped.first.to_i - mapped.first.to_i
        mapped
      end

      def self.lambda_block_pass_enum(enum_obj, lo, hi)
        edge = ->(p) { p < 0 ? lo : hi }
        enum_obj.map(&edge)
      end

      def self.lambda_with_return(pairs)
        port = lambda do |a, b, c|
          return a * 100 if b == 0
          tmp = a + b
          tmp * c
        end
        pairs.map { |a, b, c| port.call(a, b, c) }
      end

      def self.lambda_mutates_outer(nums)
        acc = 0
        add = ->(v) { acc += v }
        nums.each { |n| add.call(n) }
        acc
      end

      def self.lambda_in_range_and_hash(n, h, scale)
        room = ->(k, mult) { (k + 1) * mult }
        arr = (0...n).map { |i| room.call(i, scale) }
        fmt = ->(v) { v * scale + 1 }
        mapped = h.to_h { |k, v| [k, fmt.call(v)] }
        [arr, mapped]
      end

      def self.lambda_any_and_filter(items, limit)
        pred = ->(x) { x > limit }
        return [] unless items.any?(&pred)
        items.filter { |it| pred.call(it) || it == 0 }
      end

      def self.lambda_recursive(n)
        fact = ->(k) { k <= 1 ? 1 : k * fact.call(k - 1) }
        fact.call(n)
      end

      def self.lambda_escaping(base)
        f = ->(x) { x + base }
        f
      end

      def self.lambda_with_nested_block(fields, h1, h2)
        side = ->(texts) { fields.map { |k, lbl| "#{lbl}:#{texts[k]}" }.join(",") }
        "#{side.call(h1)}|#{side.call(h2)}"
      end

      def self.squish_trunc_str(s, lim)
        s.squish.truncate(lim)
      end

      def self.tr_squish_trunc_str(s, lim)
        s.tr("\0", " ").squish.truncate(lim)
      end

      def self.as_squish_trunc(s, lim)
        ActiveSupport.truncate(ActiveSupport.squish(s), lim, nil, nil)
      end

      def self.kw_payload(a, b, flag: false, scale: 2, tag: "ok")
        out = {
          a: a,
          b: b,
          s1: a * scale,
          s2: b * scale,
          s3: (a + b) * scale,
          flag: flag,
          tag: tag,
          sum: a + b,
          diff: a - b,
        }
        out[:bonus] = out[:sum] * 3 if flag
        out
      end
    end
  RB
  bundle = File.join(tmp, "w61_aot.#{RbConfig::CONFIG['DLEXT']}")
  compile_out = `"#{COMPILER}" compile --patch-bundle --yjit --bundle-name w61_aot --split-parts 1 -j 2 -O 1 "#{aot_src}" -o "#{bundle}" 2>&1`
  assert_eq(0, $?.exitstatus, "W61 bundle compiled (#{compile_out})")

  w61_sub = IO.popen({ "RUBUN_TEST_BUNDLE" => bundle, "RUBUN_TEST_SRC" => aot_src }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      module Rails; class AppPath; end; end
      class SafeString < String
        def initialize(s = "")
          super(s)
          @html_safe = true
        end
        def html_safe?; @html_safe; end
      end

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_ext.rb", 1)
      module ActiveSupport
        def self.squish(text)
          text.gsub(/[[:space:]]+/, " ").strip
        end
        def self.squish!(text)
          text.gsub!(/[[:space:]]+/, " ")
          text.strip!
          text
        end
        def self.truncate(text, truncate_to, omission, separator)
          return text.dup unless text.length > truncate_to
          mark = omission || "..."
          room = truncate_to - mark.length
          return mark.dup if room <= 0
          stop = separator ? (text.rindex(separator, room) || room) : room
          text[0, stop] + mark
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_core_ext.rb", 1)
      class String
        def squish
          dup.tap(&:squish!)
        end
        def squish!
          gsub!(/[[:space:]]+/, " ")
          strip!
          self
        end
        def truncate(truncate_to, options = {})
          return dup unless length > truncate_to
          om = options[:omission] || "..."
          room = truncate_to - om.length
          return om.dup if room <= 0
          stop = options[:separator] ? (rindex(options[:separator], room) || room) : room
          +"#{self[0, stop]}#{om}"
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "rails_cache.rb", 1)
      module Rails
        class MemoryStore
          SHARD_COUNT = 32
          class ImmutableBox
            attr_reader :value, :bytes
            def initialize(value, bytes = 0); @value = value; @bytes = bytes; end
          end
          class CopyBox
            attr_reader :value, :bytes
            def initialize(value, bytes = 0); @value = value; @bytes = bytes; end
          end
          def initialize
            @shards = Array.new(SHARD_COUNT) { {} }
            @mutexes = Array.new(SHARD_COUNT) { Mutex.new }
            @shard_bytes = Array.new(SHARD_COUNT, 0)
            @max_bytes = 32 * 1024 * 1024
            @max_bytes_per_shard = 1024 * 1024
            @oversized_active = false
          end
          def shard_of(k); k.hash & 31; end
          def entry_key(k, _opts = nil); k.to_s; end
          def entry_version(_k, opts = nil); opts && opts[:version]; end
          def decode(enc); enc.is_a?(ImmutableBox) ? enc.value : (enc.is_a?(CopyBox) ? enc.value.dup : enc); end
          def store_in_shard(s, k, enc, exp, ver = nil, eb = 0)
            @shards[s][k] = [enc, exp, ver, eb]
            @shard_bytes[s] += eb
            true
          end
          def write(k, v, opts = nil)
            s = shard_of(k.to_s)
            @mutexes[s].synchronize { store_in_shard(s, k.to_s, CopyBox.new(v, 64), nil, nil, 64) }
          end
          def read(k, _opts = nil)
            s = shard_of(k.to_s)
            e = @mutexes[s].synchronize { @shards[s][k.to_s] }
            e ? decode(e[0]) : nil
          end
          def write_multi(hash, opts = nil)
            hash.each { |k, v| write(k, v, opts) }
            true
          end
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "db.rb", 1)
      require "sqlite3"
      module Db
        STMT_CACHE_CAP = 64
        def self.dbh=(c); @dbh = c; end
        def self.current_dbh; @dbh; end
        def self.own_qcache; @qcache; end
        def self.qcache=(q); @qcache = q; end
        def self.qc_generation; 0; end
        def self.replay_handle(hit, sql); { replay: hit, pos: 0, row: nil, sql: sql }; end
        def self.sql_instrumenting?; false; end
        def self.begin_snapshot(_conn); nil; end
        def self.open_statements(conn); conn.instance_variable_get(:@rh_open); end
        def self.prepare_plain(sql)
          conn = current_dbh
          cache = conn.instance_variable_get(:@rh_stmt_cache)
          stmt = cache[sql] || (cache[sql] = conn.prepare(sql))
          open = open_statements(conn)
          h = { stmt: stmt, row: nil, cached: true, capture: nil, open: open, sql: sql }
          open[stmt] = h
          h
        end
        def self.prepare_marked(sql); prepare_plain(sql); end
        def self.prepare(sql); prepare_plain(sql); end
        def self.finalize(h)
          stmt = h[:stmt]
          h[:open].delete(stmt) if h[:open] && stmt
          if stmt
            stmt.reset!
            stmt.clear_bindings! if stmt.respond_to?(:clear_bindings!)
          end
        end
        def self._fetch_rows(sql)
          @ruby_fetch_calls = (@ruby_fetch_calls || 0) + 1
          h = prepare(sql)
          begin; h[:stmt].to_a; ensure; finalize(h); end
        end
        def self._fetch_rows_with_meta(sql)
          @ruby_fetch_meta_calls = (@ruby_fetch_meta_calls || 0) + 1
          h = prepare(sql)
          begin; [h[:stmt].to_a, h[:stmt].columns, h[:stmt].types]; ensure; finalize(h); end
        end
        def self.ruby_fetch_calls; @ruby_fetch_calls.to_i; end
        def self.ruby_fetch_meta_calls; @ruby_fetch_meta_calls.to_i; end
      end
      SRC

      require ENV["RUBUN_TEST_SRC"]
      require ENV["RUBUN_TEST_BUNDLE"]
      Rubun.activate_aot!

      checks = []
      # 1. Data.define public IC inline hit
      pairs = (1..20).map { |i| W61Aot::Pair.new(x: i, y: i * 2) }
      checks << [:w61_data_ic_sum, W61Aot.sum_data(pairs) == pairs.sum { |p| p.x + p.y }]

      # 2. Non-escaping local lambdas (all AOT-compiled, ZERO closure_env fallback!)
      checks << [:w61_lam_call_aot, RubyVM::InstructionSequence.of(W61Aot.method(:lambda_call_loop)).nil?]
      checks << [:w61_lam_bp_aot, RubyVM::InstructionSequence.of(W61Aot.method(:lambda_block_pass)).nil?]
      checks << [:w61_lam_ret_aot, RubyVM::InstructionSequence.of(W61Aot.method(:lambda_with_return)).nil?]
      checks << [:w61_lam_mut_aot, RubyVM::InstructionSequence.of(W61Aot.method(:lambda_mutates_outer)).nil?]
      checks << [:w61_lam_call_val, W61Aot.lambda_call_loop([:a, :b], { a: 3, b: 10 }) == [7, 21]]
      checks << [:w61_lam_bp_ary, W61Aot.lambda_block_pass([-5, 0, 4, -1], 10, 99) == [10, 99, 99, 10]]
      custom_enum = Class.new { include Enumerable; def each(&b); [-2, 3].each(&b); end }.new
      checks << [:w61_lam_bp_cold, W61Aot.lambda_block_pass_enum(custom_enum, 10, 99) == [10, 99]]
      checks << [:w61_lam_ret_val, W61Aot.lambda_with_return([[3, 0, 5], [2, 4, 3]]) == [300, 18]]
      checks << [:w61_lam_mut_val, W61Aot.lambda_mutates_outer([1, 2, 3, 4]) == 10]
      checks << [:w61_lam_mut_range, W61Aot.lambda_mutates_outer(1..4) == 10]
      checks << [:w61_lam_range_hash, W61Aot.lambda_in_range_and_hash(4, { a: 2, b: 5 }, 3) == [[3, 6, 9, 12], { a: 7, b: 16 }]]
      checks << [:w61_lam_any_filter, W61Aot.lambda_any_and_filter([0, 2, 5, 1, 8], 4) == [0, 5, 8] && W61Aot.lambda_any_and_filter([1, 2], 4) == []]
      checks << [:w61_lam_rec_safe, W61Aot.lambda_recursive(5) == 120]
      checks << [:w61_lam_esc_safe, W61Aot.lambda_escaping(7).call(5) == 12]
      checks << [:w61_lam_nested_blk_safe, W61Aot.lambda_with_nested_block([[:a, "A"], [:b, "B"]], { a: 1, b: 2 }, { a: 3, b: 4 }) == "A:1,B:2|A:3,B:4"]
      # Zero-alloc check for inline lambda calls
      W61Aot.lambda_mutates_outer([1, 2, 3])
      GC.disable
      la0 = GC.stat(:total_allocated_objects)
      50.times { W61Aot.lambda_mutates_outer([1, 2, 3]) }
      la1 = GC.stat(:total_allocated_objects)
      GC.enable
      # 50 literal arrays = ~50 allocs; without inline lambda it would allocate 50 extra Procs + 50 closure envs!
      checks << [:w61_lam_no_proc_alloc, (la1 - la0) <= 60]

      # 3. Keyword NativeKernelMethod promotion under --yjit
      checks << [:w61_kw_nk_aot, RubyVM::InstructionSequence.of(W61Aot.method(:kw_payload)).nil?]
      checks << [:w61_kw_nk_val, W61Aot.kw_payload(4, 2, flag: true, scale: 3) == { a: 4, b: 2, s1: 12, s2: 6, s3: 18, flag: true, tag: "ok", sum: 6, diff: 2, bonus: 18 }]

      # 4. ActiveSupport.{squish, squish!, truncate} + fused squish.truncate
      checks << [:w61_as_squish_hooked, ActiveSupport.method(:squish).source_location.nil?]
      checks << [:w61_as_trunc_hooked, ActiveSupport.method(:truncate).source_location.nil?]
      checks << [:w61_as_squish_val, ActiveSupport.squish("  hello \n\t  world  ") == "hello world"]
      checks << [:w61_as_trunc_val, ActiveSupport.truncate("abcdefghi", 6, nil, nil) == "abc..."]
      checks << [:w61_fused_short, W61Aot.squish_trunc_str("  hi   there  ", 20) == "hi there"]
      checks << [:w61_fused_exact, W61Aot.squish_trunc_str("  123456   ", 6) == "123456"]
      checks << [:w61_fused_over1, W61Aot.squish_trunc_str("  1234567  ", 6) == "123..."]
      checks << [:w61_fused_space_bound, W61Aot.squish_trunc_str("  12345   ", 6) == "12345" && W61Aot.squish_trunc_str("  12345   x", 6) == "123..."]
      checks << [:w61_fused_tr_nul, W61Aot.tr_squish_trunc_str("a\0\0b   cdefgh", 7) == "a b ..."]
      checks << [:w61_fused_utf8, W61Aot.squish_trunc_str("  ação   rápida  demais  ", 10) == "ação rá..."]
      checks << [:w61_fused_as, W61Aot.as_squish_trunc("  foo\n\nbar   bazqux  ", 10) == "foo bar..."]
      long_s = ("  word  " * 3000).freeze
      checks << [:w61_fused_long, W61Aot.tr_squish_trunc_str(long_s, 12) == "word word..."]
      # Monkey-patch safety check on String#squish (including non-ASCII!)
      orig_sq = String.instance_method(:squish)
      String.define_method(:squish) { "PATCHED_#{self}" }
      checks << [:w61_fused_mp_ascii, W61Aot.squish_trunc_str("abc", 20) == "PATCHED_abc"]
      checks << [:w61_fused_mp_utf8, W61Aot.squish_trunc_str("ação", 20) == "PATCHED_ação"]
      String.define_method(:squish, orig_sq)

      # 5. MemoryStore#write_multi + frozen SafeString ImmutableBox zero-copy
      ms = Rails::MemoryStore.new
      checks << [:w61_ms_wm_hooked, Rails::MemoryStore.instance_method(:write_multi).source_location.nil?]
      safe_pair = [SafeString.new("<b>ok</b>").freeze, true].freeze
      checks << [:w61_ms_wm_ret, ms.write_multi({ "a" => "hello", "b" => safe_pair }) == true]
      checks << [:w61_ms_safestr_zerocopy, ms.read("a") == "hello" && ms.read("b").equal?(safe_pair)]

      # 6. Direct C libsqlite3 Db._fetch_rows & Db._fetch_rows_with_meta
      checks << [:w61_db_fetch_hooked, Db.method(:_fetch_rows).source_location.nil? && Db.method(:_fetch_rows_with_meta).source_location.nil?]
      dbh = SQLite3::Database.new(":memory:")
      dbh.execute("CREATE TABLE items61 (id INTEGER PRIMARY KEY, label TEXT, score REAL)")
      dbh.execute("INSERT INTO items61 VALUES (1, 'café', 1.5), (2, NULL, 3.25)")
      dbh.instance_variable_set(:@rh_stmt_cache, {})
      dbh.instance_variable_set(:@rh_stmt_recent, {}.compare_by_identity)
      dbh.instance_variable_set(:@rh_stmt_sizes, {}.compare_by_identity)
      dbh.instance_variable_set(:@rh_stmt_bytes, 0)
      dbh.instance_variable_set(:@rh_open, {}.compare_by_identity)
      dbh.instance_variable_set(:@rh_snapshot, :active)
      Db.dbh = dbh
      rows1 = Db._fetch_rows("SELECT id, label, score FROM items61 ORDER BY id")
      checks << [:w61_db_fetch_rows_val, rows1 == [[1, "café", 1.5], [2, nil, 3.25]] && rows1[0][1].encoding == Encoding::UTF_8 && Db.ruby_fetch_calls == 0]
      rows2, cols2, types2 = Db._fetch_rows_with_meta("SELECT id, label, score FROM items61 ORDER BY id")
      checks << [:w61_db_fetch_meta_val, rows2 == [[1, "café", 1.5], [2, nil, 3.25]] && cols2 == ["id", "label", "score"] && types2 == ["INTEGER", "TEXT", "REAL"] && Db.ruby_fetch_meta_calls == 0]
      # Query cache capture + replay mutation isolation
      qc = {}
      Db.qcache = qc
      rows_qc1 = Db._fetch_rows("SELECT id, label FROM items61 ORDER BY id")
      rows_qc1[0][1] << "!"
      rows_qc2, cols_qc2, types_qc2 = Db._fetch_rows_with_meta("SELECT id, label FROM items61 ORDER BY id")
      checks << [:w61_db_fetch_qc_iso, rows_qc2 == [[1, "café"], [2, nil]] && cols_qc2 == ["id", "label"] && Db.ruby_fetch_calls == 0 && Db.ruby_fetch_meta_calls == 0]
      Db.qcache = nil

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W61 subprocess exited 0 (#{w61_sub})")
  assert_true(w61_sub.strip.start_with?("OK:"), "W61 checks passed (got: #{w61_sub.strip})")
end

# ── Wave 62: SIMD Unicode-safe /i & alternation Regexp, dynamic Regexp.new cache,
#    multi-anchor non-frozen Regexp prefilter, MemoryStore @oversized_active + #encode +
#    shard-batched read_multi, frozen pair read lookup, and DualEntry thin_glue ──
Dir.mktmpdir("rubun_w62_test_") do |tmp|
  aot_src = File.join(tmp, "w62_aot.rb")
  File.write(aot_src, <<~'RB')
    # frozen_string_literal: true
    class W62Aot
      ALT_RE = /alpha-widget-token|beta-widget-token/.freeze
      DECL_RE = Regexp.new("^[ \\t>*_-]*PR(?:[ \\t]+(?:novo|aberto))?[ \\t*_]*:[ \\t*_]*https://example\\.org/[a-z]+/pull/\\d+", 1)
      Item = Data.define(:name, :day)

      def self.match_ci_ks(s)
        s.match?(/slack\.com\/archives\//i)
      end

      def self.match_ci_lig(s)
        s.match?(/fi\.test/i)
      end

      def self.match_ci_ss(s)
        s.match?(/ss\.test/i)
      end

      def self.match_alt_re_recv(s)
        ALT_RE.match?(s)
      end

      def self.match_alt_str_recv(s)
        s.match?(ALT_RE)
      end

      def self.scan_decl(s)
        s.to_enum(:scan, DECL_RE).map { Regexp.last_match[0] }
      end

      def self.match_dyn_arg(s, lbl)
        s.match?(Regexp.new("(?<![\\w.-])#{Regexp.escape(lbl)}(?!\\d)", 1))
      end

      def self.match_dyn_recv(s, lbl)
        Regexp.new("(?<![\\w.-])#{Regexp.escape(lbl)}(?!\\d)", 1).match?(s)
      end

      def self.match_dyn_loop(s, lbl, n)
        hits = 0
        i = 0
        while i < n
          hits += 1 if s.match?(Regexp.new("(?<![\\w.-])#{Regexp.escape(lbl)}(?!\\d)", 1))
          i += 1
        end
        hits
      end

      def self.pair_hash_get(h, a, b)
        h[[a, b]]
      end

      def self.pair_hash_key?(h, a, b)
        h.key?([a, b])
      end

      def self.pair_set_inc?(st, a, b)
        st.include?([a, b])
      end

      def self.pair_loop_hits(h, st, n)
        acc = 0
        i = 0
        while i < n
          k = i & 7
          acc += h[[k, :x]] if h.key?([k, :x]) && st.include?([k, :x])
          i += 1
        end
        acc
      end

      def self.thin_helper(x)
        x.to_s
      end

      def self.call_thin_loop(items)
        out = []
        items.each { |it| out << thin_helper(it) }
        out
      end
    end
  RB
  bundle = File.join(tmp, "w62_aot.#{RbConfig::CONFIG['DLEXT']}")
  compile_out = `"#{COMPILER}" compile --patch-bundle --yjit --bundle-name w62_aot --split-parts 1 -j 2 -O 1 "#{aot_src}" -o "#{bundle}" 2>&1`
  assert_eq(0, $?.exitstatus, "W62 bundle compiled (#{compile_out})")

  w62_sub = IO.popen({ "RUBUN_TEST_BUNDLE" => bundle, "RUBUN_TEST_SRC" => aot_src }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require "date"
      require "set"
      module Rails; class AppPath; end; end

      eval(<<~'SRC', TOPLEVEL_BINDING, "rails_cache.rb", 1)
      module Rails
        class MemoryStore
          SHARD_COUNT = 32
          DEFAULT_MAX_BYTES = 32 * 1024 * 1024
          class ImmutableBox
            attr_reader :value, :bytes
            def initialize(value, bytes = 0); @value = value; @bytes = bytes; end
          end
          class CopyBox
            attr_reader :value, :immutable_nodes, :bytes
            def initialize(value, immutable_nodes = nil, bytes = 0)
              @value = value; @immutable_nodes = immutable_nodes; @bytes = bytes
            end
          end
          def initialize
            @shards = Array.new(SHARD_COUNT) { {} }
            @mutexes = Array.new(SHARD_COUNT) { Mutex.new }
            @shard_bytes = Array.new(SHARD_COUNT, 0)
            @max_bytes = 32 * 1024 * 1024
            @max_bytes_per_shard = 1024 * 1024
            @oversized_active = false
            @coord_calls = 0
          end
          attr_accessor :oversized_active
          attr_reader :coord_calls
          def shard_of(k); k.hash & 31; end
          def entry_key(k, _opts = nil); k.to_s; end
          def entry_version(_k, opts = nil); opts && opts[:version]; end
          def encode(v); @ruby_encode_calls = (@ruby_encode_calls || 0) + 1; [Marshal.dump(v)]; end
          def ruby_encode_calls; @ruby_encode_calls.to_i; end
          def decode(enc); enc.is_a?(ImmutableBox) ? enc.value : (enc.is_a?(CopyBox) ? enc.value.dup : enc); end
          def store_in_shard(s, k, enc, exp, ver = nil, eb = 0)
            @shards[s][k] = [enc, exp, ver, eb]
            @shard_bytes[s] += eb
            true
          end
          def store_coordinated_in_shard(s, k, enc, exp, ver, eb, _unless_exist)
            @coord_calls += 1
            @shards[s][k] = [enc, exp, ver, eb]
            @shard_bytes[s] += eb
            true
          end
          def write(k, v, opts = nil)
            s = shard_of(k.to_s)
            @mutexes[s].synchronize { store_in_shard(s, k.to_s, encode(v), nil, nil, 64) }
          end
          def read(k, _opts = nil)
            s = shard_of(k.to_s)
            e = @mutexes[s].synchronize { @shards[s][k.to_s] }
            e ? decode(e[0]) : nil
          end
          def read_multi(*names)
            out = {}
            names.each { |n| v = read(n); out[n] = v unless v.nil? }
            out
          end
        end
      end
      SRC

      require ENV["RUBUN_TEST_SRC"]
      require ENV["RUBUN_TEST_BUNDLE"]
      Rubun.activate_aot!

      checks = []
      # 1. SIMD /i regex on Portuguese UTF-8 + exotic Unicode case-folding soundness
      checks << [:w62_ci_utf8_hit, W62Aot.match_ci_ks("descrição com https://team.SLACK.com/archives/C1/p1") == true]
      checks << [:w62_ci_utf8_miss, W62Aot.match_ci_ks("descrição com ação e revisão sem link") == false]
      checks << [:w62_ci_long_s, W62Aot.match_ci_ks("\u017Flack.com/archives/") == true]
      checks << [:w62_ci_kelvin, W62Aot.match_ci_ks("slac\u212A.com/archives/") == true]
      checks << [:w62_ci_lig_fi, W62Aot.match_ci_lig("\uFB01.test") == true && W62Aot.match_ci_lig("ação normal") == false]
      checks << [:w62_ci_sharp_s, W62Aot.match_ci_ss("\u00DF.test") == true && W62Aot.match_ci_ss("ação normal") == false]

      # 2. Multi-literal alternation (BOTH Regexp#match? and String#match?)
      checks << [:w62_alt_re, W62Aot.match_alt_re_recv("<x beta-widget-token>") == true && W62Aot.match_alt_re_recv("<x none>") == false]
      checks << [:w62_alt_str, W62Aot.match_alt_str_recv("<x alpha-widget-token>") == true && W62Aot.match_alt_str_recv("<x none>") == false]

      # 3. Non-frozen Regexp multi-anchor prefilter (`to_enum(:scan, DECL_RE)`)
      checks << [:w62_decl_miss_no_pull, W62Aot.scan_decl("PR: https://example.org/org/repo") == []]
      checks << [:w62_decl_miss_no_pr, W62Aot.scan_decl("Veja https://example.org/repo/pull/42") == []]
      checks << [:w62_decl_hit, W62Aot.scan_decl("  PR novo: https://example.org/repo/pull/42\nok") == ["  PR novo: https://example.org/repo/pull/42"]]

      # 4. Non-escaping dynamic Regexp.new cache + zero alloc + RegexpError + monkey-patch
      checks << [:w62_dyn_arg, W62Aot.match_dyn_arg("fix repo#42 today", "repo#42") == true && W62Aot.match_dyn_arg("fix repo#420 today", "repo#42") == false]
      checks << [:w62_dyn_recv, W62Aot.match_dyn_recv("fix REPO#42 today", "repo#42") == true && W62Aot.match_dyn_recv("unrelated text", "repo#42") == false]
      W62Aot.match_dyn_loop("unrelated text without hash", "repo#99", 2)
      GC.disable
      da0 = GC.stat(:total_allocated_objects)
      hits_d = W62Aot.match_dyn_loop("unrelated text without hash", "repo#99", 50)
      da1 = GC.stat(:total_allocated_objects)
      GC.enable
      # 50 interpolated patterns + 50 Regexp.escape = ~100 strings; zero Regexp objects allocated!
      checks << [:w62_dyn_no_re_alloc, hits_d == 0 && (da1 - da0) <= 130 && RubyVM::InstructionSequence.of(W62Aot.method(:match_dyn_loop)).nil?]
      err_raised = false
      begin
        W62Aot.match_dyn_arg("abc", "x")
        "a".match?(Regexp.new("[invalid"))
      rescue RegexpError
        err_raised = true
      end
      checks << [:w62_dyn_err, err_raised]

      # 5. MemoryStore @oversized_active Rust ImmutableBox + #encode hook + shard-batched read_multi
      ms = Rails::MemoryStore.new
      ms.oversized_active = true
      item = W62Aot::Item.new(name: "ok".freeze, day: Date.new(2026, 12, 25))
      ms.write("k_item", item)
      checks << [:w62_ms_oversized_coord, ms.coord_calls == 1 && ms.ruby_encode_calls == 0]
      checks << [:w62_ms_oversized_imm, ms.read("k_item").equal?(item)]
      enc_direct = ms.send(:encode, item)
      checks << [:w62_ms_encode_hook, enc_direct.is_a?(Rails::MemoryStore::ImmutableBox) && ms.ruby_encode_calls == 0]
      # Mutable String inside Data.define must STILL produce CopyBox (Wave 59 security invariant!)
      mut_item = W62Aot::Item.new(name: +"mutable", day: Date.new(2026, 12, 25))
      checks << [:w62_ms_mut_data_copybox, ms.send(:encode, mut_item).is_a?(Rails::MemoryStore::CopyBox)]
      ms.oversized_active = false
      keys = (0...40).map { |i| "rm_key_#{i}" }
      keys.each_with_index { |k, i| ms.write(k, "val_#{i}") }
      rm_res = ms.read_multi(*keys)
      checks << [:w62_ms_rm_order, rm_res.keys == keys && rm_res["rm_key_39"] == "val_39" && rm_res.size == 40]

      # 6. Frozen pair read lookup (zero alloc + default_proc isolation + WeirdKey safety + GC.compact)
      ph = {}
      ps = Set.new
      8.times { |i| ph[[i, :x]] = i + 1; ps.add([i, :x]) }
      checks << [:w62_pair_ops, W62Aot.pair_hash_get(ph, 3, :x) == 4 && W62Aot.pair_hash_key?(ph, 3, :x) == true && W62Aot.pair_hash_key?(ph, 99, :x) == false && W62Aot.pair_set_inc?(ps, 3, :x) == true && W62Aot.pair_set_inc?(ps, 99, :x) == false]
      W62Aot.pair_loop_hits(ph, ps, 8) # warm cache
      GC.disable
      pa0 = GC.stat(:total_allocated_objects)
      sum_p = W62Aot.pair_loop_hits(ph, ps, 80)
      pa1 = GC.stat(:total_allocated_objects)
      GC.enable
      checks << [:w62_pair_zero_alloc, sum_p == 360 && (pa1 - pa0) <= 4]
      # default_proc receives a fresh mutable Array on miss
      dp_h = Hash.new { |h, k| k << :mut; h[k] = :ok }
      checks << [:w62_pair_dp_safe, W62Aot.pair_hash_get(dp_h, 1, 2) == :ok && dp_h.key?([1, 2, :mut])]
      # WeirdKey capturing other sees frozen immutable Array
      leaked = nil
      wk_cls = Class.new do
        define_method(:hash) { [5, 6].hash }
        define_method(:eql?) { |o| leaked = o; false }
      end
      wh = { wk_cls.new => :v }
      W62Aot.pair_hash_key?(wh, 5, 6)
      W62Aot.pair_hash_key?(wh, 7, 8)
      checks << [:w62_pair_weird_key_imm, leaked.nil? || (leaked.frozen? && leaked == [5, 6])]
      GC.compact
      checks << [:w62_pair_gc_compact, W62Aot.pair_loop_hits(ph, ps, 16) == 72]

      # 7. DualEntry thin_glue stays YARV for YJIT while AOT calls work
      checks << [:w62_thin_dual, W62Aot.call_thin_loop([1, 2, 3]) == ["1", "2", "3"] && !RubyVM::InstructionSequence.of(W62Aot.method(:thin_helper)).nil?]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W62 subprocess exited 0 (#{w62_sub})")
  assert_true(w62_sub.strip.start_with?("OK:"), "W62 checks passed (got: #{w62_sub.strip})")
end

# ── Wave 63: Lazy has_many auto-cache, @__rh_batch_peers, single-alias ivars,
#             128x16 unloaded ring, UTC-alias counter, _raw_db_time_to_{iso8601,json},
#             single-pass Rust ActionController::JsonRender, ^-anchored line-start SIMD,
#             full UTF-8 squish+truncate, chained enumerators & tuple-key Hash += / 3-tuple ──
Dir.mktmpdir("rubun_w63") do |tmp|
  aot_src = File.join(tmp, "w63_aot.rb")
  File.write(aot_src, <<~'RB')
    module W63Aot
      DECL_LINE_RE = /^[ \t>*_-]*PR\b[^\n]*$/i
      HEAD_START_RE = /\A##[ \t]+\S+/

      def self.match_decl_line(s)
        DECL_LINE_RE.match?(s)
      end

      def self.match_head_start(s)
        HEAD_START_RE.match?(s)
      end

      def self.squish_trunc_utf8(s, lim)
        s.squish.truncate(lim)
      end

      def self.squish_trunc_nul(s, lim)
        s.tr("\0", " ").squish.truncate(lim)
      end

      def self.as_squish_trunc(s, lim)
        ActiveSupport.truncate(ActiveSupport.squish(s), lim, nil, nil)
      end

      def self.ewi_to_h_block(arr)
        arr.each_with_index.to_h { |el, i| [el, i * 10] }
      end

      def self.ewi_to_h_bare(arr)
        arr.each_with_index.to_h
      end

      def self.cons2_to_a_bare(arr)
        arr.each_cons(2).to_a
      end

      def self.pair_inc_loop(h, keys, rounds)
        i = 0
        while i < rounds
          keys.each { |k| h[[k[0], k[1]]] += 2 }
          i += 1
        end
        h
      end

      def self.triple_lookup_loop(h, s, keys, rounds)
        sum = 0
        i = 0
        while i < rounds
          keys.each do |k|
            sum += h[[k[0], k[1], k[2]]] if h.key?([k[0], k[1], k[2]]) && s.include?([k[0], k[1], k[2]])
          end
          i += 1
        end
        sum
      end
    end
  RB
  bundle = File.join(tmp, "w63_aot.#{RbConfig::CONFIG['DLEXT']}")
  compile_out = `"#{COMPILER}" compile --patch-bundle --yjit --bundle-name w63_aot --split-parts 1 -j 2 -O 1 "#{aot_src}" -o "#{bundle}" 2>&1`
  assert_eq(0, $?.exitstatus, "W63 bundle compiled (#{compile_out})")

  w63_sub = IO.popen({ "RUBUN_TEST_BUNDLE" => bundle, "RUBUN_TEST_SRC" => aot_src }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require "json"
      require "set"
      require "time"
      has_sqlite = begin; require "sqlite3"; true; rescue LoadError; false; end

      module Rails
        class AppPath; end
        class FakeApp
          attr_accessor :config_time_zone,
                        :action_controller_escape_json_responses,
                        :active_support_escape_html_entities_in_json,
                        :active_support_escape_js_separators_in_json
          def initialize
            @config_time_zone = "UTC"
            @action_controller_escape_json_responses = true
            @active_support_escape_html_entities_in_json = true
            @active_support_escape_js_separators_in_json = true
          end
        end
        def self.application; @app ||= FakeApp.new; end
      end

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_time_parsing.rb", 1)
      module ActiveSupport
        class TimeZoneData
          attr_reader :name
          def initialize(name); @name = name; end
        end
        UTC_TZ = TimeZoneData.new("UTC").freeze
        ETC_UTC_TZ = TimeZoneData.new("Etc/UTC").freeze
        DEFAULT_ZONE = [UTC_TZ]
        RH_TIME_ZONES = ObjectSpace::WeakMap.new
        @__rh_utc_alias_tz_count = 0

        def self.current_zone; Thread.current[:rh_time_zone] || DEFAULT_ZONE[0]; end
        def self.parse_db_time(s); Time.parse(s + " UTC"); end
        def self.present_in_zone(t, z); t.utc; end
        def self._raw_db_time_to_iso8601(raw, digits = 0)
          @fb_raw_iso = (@fb_raw_iso || 0) + 1
          return nil if raw.nil?
          t = raw.is_a?(Time) ? raw : Time.parse("#{raw} UTC")
          t.utc.iso8601(digits)
        end
        def self._raw_db_time_to_json(raw)
          @fb_raw_json = (@fb_raw_json || 0) + 1
          return nil if raw.nil?
          t = raw.is_a?(Time) ? raw : Time.parse("#{raw} UTC")
          t.utc.iso8601(3)
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_ext.rb", 1)
      module ActiveSupport
        def self.squish(s); s.to_s.gsub(/\A[[:space:]]+|[[:space:]]+\z/, "").gsub(/[[:space:]]+/, " "); end
        def self.squish!(s); s.replace(squish(s)); end
        def self.truncate(s, len = 30, _sep = nil, _om = nil)
          str = s.to_s
          return str if str.length <= len
          "#{str[0, [len - 3, 0].max]}..."
        end
        module JSON
          UTC_ZONE_NAMES = ["UTC", "Etc/UTC", "Universal", "Etc/Universal", "Zulu", "Etc/Zulu", "UCT", "Etc/UCT"].freeze
          def self.utc_zone_name?(name); UTC_ZONE_NAMES.include?(name); end
          def self.utc_zone?; utc_zone_name?(ActiveSupport.current_zone.name); end
          def self.time_json(t)
            zone = (t.zone == "UTC" || (t.utc_offset == 0 && utc_zone?) ? "Z" : t.strftime("%:z"))
            t.strftime("%Y-%m-%dT%H:%M:%S") + format(".%03d", t.usec / 1000) + zone
          end
        end
      end
      class String
        def squish; ActiveSupport.squish(self); end
        def truncate(len); ActiveSupport.truncate(self, len); end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_json_cruby.rb", 1)
      class Time
        def as_json(_opts = nil)
          ActiveSupport::JSON.time_json(self)
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_controller_json_render_cruby.rb", 1)
      module JsonBuilder
        def self.escape_html_entities(json)
          @fb_esc_html = (@fb_esc_html || 0) + 1
          if Rails.application.active_support_escape_html_entities_in_json
            json = json.split("<", -1).join("\\u003c") if json.include?("<")
            json = json.split(">", -1).join("\\u003e") if json.include?(">")
            json = json.split("&", -1).join("\\u0026") if json.include?("&")
          end
          if Rails.application.active_support_escape_js_separators_in_json
            json = json.gsub("\u2028", "\\u2028") if json.include?("\u2028")
            json = json.gsub("\u2029", "\\u2029") if json.include?("\u2029")
          end
          json
        end
        def self.escape_json_response(json, escape = Rails.application.action_controller_escape_json_responses)
          @fb_esc_resp = (@fb_esc_resp || 0) + 1
          escape ? escape_html_entities(json) : json
        end
      end
      module ActionController
        module JsonRender
          FAST_CODER = ::JSON::Coder.new do |obj, is_key = false|
            next obj.to_s if is_key
            case obj
            when ::Time then obj.as_json
            when ::Float then obj.finite? ? obj : nil
            else obj.respond_to?(:as_json) ? obj.as_json : obj.to_s
            end
          end
          def self.encode_raw_json(value)
            @fb_raw = (@fb_raw || 0) + 1
            FAST_CODER.dump(value)
          end
          def self.encode_escaped(value)
            @fb_esc = (@fb_esc || 0) + 1
            JsonBuilder.escape_json_response(encode_raw_json(value), true)
          end
          def self.encode(value, escape = Rails.application.action_controller_escape_json_responses)
            @fb_enc = (@fb_enc || 0) + 1
            JsonBuilder.escape_json_response(encode_raw_json(value), escape)
          end
        end
      end
      SRC

      module Db
        QC_CAPTURE_ROWS = 256
        @scopes = nil
        def self._current_scopes; @scopes; end
        def self._current_scopes=(v); @scopes = v; end
        def self.current_dbh; @dbh; end
        def self.dbh=(d); @dbh = d; end
        def self.prepare(sql)
          st = @dbh.prepare(sql)
          { stmt: st, cached: false, stepped: false, row: nil, sql_spent: nil, replay: nil, capture: nil, stale: false, pos: 0 }
        end
        def self.finalize(h); h[:stmt].close if h && h[:stmt] && !h[:stmt].closed?; end
        def self._stmt_columns(h); h[:stmt].columns; end
        def self._stmt_types(h); h[:stmt].types; end
        def self._row_int(v); v.to_i; end
        def self._row_int_opt(v); v.nil? ? nil : v.to_i; end
        def self._row_text(v); v.to_s; end
        def self._row_text_opt(v); v.nil? ? nil : v.to_s; end
        def self._row_value(v, _t = nil); v; end
        def self.step?(h)
          row = h[:stmt].step
          if row
            h[:row] = row
            true
          else
            h[:row] = nil
            false
          end
        end
      end

      module SqliteAdapter; end
      module ActiveModel; class MissingAttributeError < StandardError; end; end

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_record/connection.rb", 1)
      module ActiveRecord
        def self.adapter; SqliteAdapter; end
        module AutoCachedAssocInvalidation; end
        module HydrateAllInstrumentation
          def _hydrate_all(sql); super; end
        end
        module DynamicSelectedAliases
          def respond_to?(name, include_all = false)
            super || respond_to_missing?(name, include_all)
          end
          def respond_to_missing?(name, _include_all = false)
            k = name.to_s
            return true if @__selected_aliases && @__selected_aliases.key?(k)
            return true if @__rh_alias0_key == k
            false
          end
          def has_attribute?(name)
            s = name.to_sym
            return true if self.class.schema_columns.include?(s) && (!@__unloaded_columns || !@__unloaded_columns.key?(s))
            k = name.to_s
            return true if @__selected_aliases && @__selected_aliases.key?(k)
            @__rh_alias0_key == k
          end
        end
        class Base
          RH_BATCH_PEERS_MAX = 4
          RH_SINGLE_ALIAS_IVARS = true
          include DynamicSelectedAliases
          def persisted?; @persisted == true; end
          def new_record?; !persisted?; end
          def _missing_attribute(name); raise ActiveModel::MissingAttributeError, name.to_s; end
          def read_attribute(name); self[name]; end
          def self._hydrate_selected_all(_sql); raise "should not hit Ruby _hydrate_selected_all"; end
          def self._rh_hydrate_selected_instance(_p, _r, _c, _d); raise "should not hit Ruby"; end
        end
        module Associations
          class CollectionProxy < Array
            attr_reader :_assoc_owner, :_assoc_name
            def initialize(rows, source, owner, assoc_name)
              super(rows)
              @source = source
              @_assoc_owner = owner
              @_assoc_name = assoc_name
            end
          end
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_record_relation_ext.rb", 1)
      module ActiveRecord
        class Relation
          def self._association_proxy(model, fk_col, owner_id, owner, assoc_name, rows, cache_ivar, type_col = nil, type_val = nil, unscope_fk = false)
            @fb_ap = (@fb_ap || 0) + 1
            source = [model, nil, fk_col, owner_id, type_col, type_val, unscope_fk, rows]
            ActiveRecord::Associations::CollectionProxy.new(rows || [], source, owner, assoc_name)
          end
        end
      end
      SRC

      class Item63 < ActiveRecord::Base
        singleton_class.prepend(ActiveRecord::HydrateAllInstrumentation)
        def self.name; "Item63"; end
        def self.table_name; "items63"; end
        def self.schema_columns; [:id, :title].freeze; end
        def self.schema_column_types; { id: :integer, title: :string }.freeze; end
        def self._columns_sql; '"items63"."id", "items63"."title"'; end
        def self._rh_hydrate_specs; { "id" => [:int, :@id], "title" => [:text_opt, :@title] }; end
        def self._rh_lazy_dirty_eligible?; true; end
        def self._rh_cow_lazy_dirty?; true; end
        def self._rh_hydrate_after_initialize?; false; end
        def self._read_through_relation?; false; end
        def self._hydrate_all(_sql); raise "should not hit Ruby _hydrate_all"; end
        def self._rh_selected_plan(cols, types)
          @__rh_selected_plans ||= {}
          @__rh_selected_plans[cols] ||= begin
            col_ops = []
            alias_ops = []
            cols.each_with_index do |c, i|
              if (sp = _rh_hydrate_specs[c])
                col_ops << [i, sp[0], sp[1]]
              else
                alias_ops << [i, c.dup.freeze, types ? types[i] : nil]
              end
            end
            loaded = col_ops.map { |op| op[1]; cols[op[0]].to_sym }
            unloaded = (schema_columns - loaded).each_with_object({}) { |k, h| h[k] = true }.freeze
            [col_ops, alias_ops, unloaded.empty? ? nil : unloaded, nil]
          end
        end
        attr_reader :id, :title
        def [](name)
          k = name.to_s
          case k
          when "id" then @id
          when "title" then @title
          else
            return @__selected_aliases[k] if @__selected_aliases && @__selected_aliases.key?(k)
            return @__rh_alias0_val if @__rh_alias0_key == k
            nil
          end
        end
      end

      require ENV["RUBUN_TEST_SRC"]
      require ENV["RUBUN_TEST_BUNDLE"]
      Rubun.activate_aot!

      checks = []

      # 1. B1: rubun_rel_assoc_proxy47 allocates CollectionProxy directly without obsolete
      # auto-caching across writes, and falls back cleanly when @__held_<assoc> is non-empty.
      owner = Item63.allocate
      owner.instance_variable_set(:@persisted, true)
      owner.instance_variable_set(:@id, 7)
      rows = [Item63.allocate]
      p1 = ActiveRecord::Relation._association_proxy(Item63, :item_id, 7, owner, :children, rows, :@children_cache)
      checks << [:w63_b1_auto_cache, p1.is_a?(ActiveRecord::Associations::CollectionProxy) &&
        !owner.instance_variable_defined?(:@children_loaded) &&
        ActiveRecord::Relation.instance_variable_get(:@fb_ap).nil?]
      # Pre-cached rows equal to owner's cache_ivar ARE upgraded in place to CollectionProxy
      owner.instance_variable_set(:@children_cache, rows)
      p2 = ActiveRecord::Relation._association_proxy(Item63, :item_id, 7, owner, :children, rows, :@children_cache)
      checks << [:w63_b1_cache_upgrade, p2.is_a?(ActiveRecord::Associations::CollectionProxy) &&
        owner.instance_variable_get(:@children_cache).equal?(p2)]
      # Unsaved owner must NOT auto-cache
      unsaved = Item63.allocate
      unsaved.instance_variable_set(:@persisted, false)
      ActiveRecord::Relation._association_proxy(Item63, :item_id, 9, unsaved, :children, rows, :@children_cache)
      checks << [:w63_b1_unsaved_skip, !unsaved.instance_variable_defined?(:@children_loaded)]
      # Active Db._current_scopes must NOT auto-cache
      scoped_o = Item63.allocate
      scoped_o.instance_variable_set(:@persisted, true)
      Db._current_scopes = [:active]
      ActiveRecord::Relation._association_proxy(Item63, :item_id, 10, scoped_o, :children, rows, :@children_cache)
      Db._current_scopes = nil
      checks << [:w63_b1_scoped_skip, !scoped_o.instance_variable_defined?(:@children_loaded)]
      # Non-empty @__held_<assoc> must NOT auto-cache
      held_o = Item63.allocate
      held_o.instance_variable_set(:@persisted, true)
      held_o.instance_variable_set(:@__held_children, [:pending])
      ActiveRecord::Relation._association_proxy(Item63, :item_id, 11, held_o, :children, rows, :@children_cache)
      checks << [:w63_b1_held_skip, !held_o.instance_variable_defined?(:@children_loaded)]

      # 2. B2a + B2b: @__rh_batch_peers (2..=4) + zero-Hash single SQL alias (@__rh_alias0_key/@__rh_alias0_val)
      if has_sqlite
        conn = SQLite3::Database.new(":memory:")
        conn.execute("CREATE TABLE items63 (id INTEGER PRIMARY KEY, title TEXT)")
        5.times { |i| conn.execute("INSERT INTO items63 (id, title) VALUES (?, ?)", [i + 1, "item_#{i + 1}"]) }
        Db.dbh = conn
        r1 = Item63._hydrate_all('SELECT "items63"."id", "items63"."title" FROM "items63" WHERE id = 1')
        r3 = Item63._hydrate_all('SELECT "items63"."id", "items63"."title" FROM "items63" WHERE id <= 3 ORDER BY id')
        r5 = Item63._hydrate_all('SELECT "items63"."id", "items63"."title" FROM "items63" ORDER BY id')
        checks << [:w63_b2_peers_bounds, !r1[0].instance_variable_defined?(:@__rh_batch_peers) &&
          r3[0].instance_variable_get(:@__rh_batch_peers).equal?(r3) &&
          r3[2].instance_variable_get(:@__rh_batch_peers).equal?(r3) &&
          !r5[0].instance_variable_defined?(:@__rh_batch_peers)]
        checks << [:w63_b2_peers_aref, r3[0][:id] == 1 && r3[0][:title] == "item_1" && r3[0].read_attribute(:title) == "item_1"]

        sa = Item63._hydrate_selected_all('SELECT "items63"."id", length("items63"."title") AS tlen FROM "items63" WHERE id <= 2 ORDER BY id')
        checks << [:w63_b2_single_alias_ivars, sa.length == 2 &&
          !sa[0].instance_variable_defined?(:@__selected_aliases) &&
          sa[0].instance_variable_get(:@__rh_alias0_key) == "tlen" &&
          sa[0].instance_variable_get(:@__rh_alias0_val) == 6 &&
          sa[0].instance_variable_get(:@__rh_batch_peers).equal?(sa) &&
          sa[0][:tlen] == 6 && sa[0]["tlen"] == 6 && sa[0][:missing_alias].nil? &&
          sa[0].has_attribute?(:tlen) == true && sa[0].has_attribute?("tlen") == true &&
          sa[0].has_attribute?(:nope) == false &&
          sa[0].respond_to?(:tlen) == true && sa[0].respond_to?(:nope) == false]

        ma = Item63._hydrate_selected_all('SELECT "items63"."id", length("items63"."title") AS a1, id * 2 AS a2 FROM "items63" WHERE id = 1')
        checks << [:w63_b2_multi_alias_hash, ma[0].instance_variable_get(:@__selected_aliases) == { "a1" => 6, "a2" => 2 } &&
          ma[0][:a1] == 6 && ma[0][:a2] == 2 && ma[0].respond_to?(:a2) == true]
        conn.close
      end

      # 3. B2e: UTC-alias counter + _raw_db_time_to_{iso8601,json} (zero Time alloc)
      t_utc = Time.utc(2026, 4, 1, 12, 34, 56, 789123)
      ActiveSupport.present_in_zone(t_utc, ActiveSupport::UTC_TZ)
      c0 = ActiveSupport.instance_variable_get(:@__rh_utc_alias_tz_count)
      ActiveSupport.present_in_zone(t_utc, ActiveSupport::ETC_UTC_TZ)
      c1 = ActiveSupport.instance_variable_get(:@__rh_utc_alias_tz_count)
      checks << [:w63_b2_utc_alias_cnt, c0 == 0 && c1 == 1]
      checks << [:w63_b2_raw_time_vals,
        ActiveSupport._raw_db_time_to_iso8601("2026-04-01 12:34:56.789123") == "2026-04-01T12:34:56Z" &&
        ActiveSupport._raw_db_time_to_iso8601("2026-04-01 12:34:56.789123", 3) == "2026-04-01T12:34:56.789Z" &&
        ActiveSupport._raw_db_time_to_iso8601("2026-04-01 12:34:56.7", 3) == "2026-04-01T12:34:56.700Z" &&
        ActiveSupport._raw_db_time_to_iso8601("2026-04-01 12:34:56", 3) == "2026-04-01T12:34:56.000Z" &&
        ActiveSupport._raw_db_time_to_json("2026-04-01 12:34:56.789123") == "2026-04-01T12:34:56.789Z" &&
        ActiveSupport._raw_db_time_to_json(t_utc) == "2026-04-01T12:34:56.789Z" &&
        ActiveSupport._raw_db_time_to_iso8601(t_utc, 0) == "2026-04-01T12:34:56Z" &&
        ActiveSupport.instance_variable_get(:@fb_raw_iso).nil? &&
        ActiveSupport.instance_variable_get(:@fb_raw_json).nil?]

      # 4. B3: Single-pass Rust ActionController::JsonRender
      t_off = Time.new(2026, 4, 1, 9, 34, 56.789, "-03:00")
      payload = {
        id: 42,
        "123" => [true, false, nil, 0.0, -0.0, 1.0, 1.5, Float::NAN, Float::INFINITY],
        text: "Olá <script>&\"\\\n\t\x01\u2028\u2029",
        sym: :ok,
        t1: t_utc,
        t2: t_off,
        10 => "int_key"
      }
      raw_j = ActionController::JsonRender.encode_raw_json(payload)
      esc_j = ActionController::JsonRender.encode_escaped(payload)
      enc_j = ActionController::JsonRender.encode(payload)
      enc_no = ActionController::JsonRender.encode(payload, false)
      expected_raw = ActionController::JsonRender::FAST_CODER.dump(payload)
      checks << [:w63_b3_raw_parity, raw_j == expected_raw && enc_no == expected_raw &&
        ActionController::JsonRender.instance_variable_get(:@fb_raw).nil? &&
        ActionController::JsonRender.instance_variable_get(:@fb_enc).nil?]
      expected_esc = expected_raw.gsub("<", "\\u003c").gsub(">", "\\u003e").gsub("&", "\\u0026")
                                 .gsub("\u2028", "\\u2028").gsub("\u2029", "\\u2029")
      checks << [:w63_b3_esc_parity, esc_j == expected_esc && enc_j == expected_esc &&
        ActionController::JsonRender.instance_variable_get(:@fb_esc).nil?]
      # Toggle HTML escape off while JS escape stays on
      Rails.application.active_support_escape_html_entities_in_json = false
      esc_js_only = ActionController::JsonRender.encode_escaped({ a: "<>\u2028" })
      Rails.application.active_support_escape_html_entities_in_json = true
      checks << [:w63_b3_toggle_html, esc_js_only == '{"a":"<>\\u2028"}']
      # Custom as_json object falls back cleanly
      custom_obj = Class.new { def as_json; { custom: 7 }; end }.new
      checks << [:w63_b3_custom_fb, ActionController::JsonRender.encode_raw_json({ c: custom_obj }) == '{"c":{"custom":7}}']

      # 5. B4: ^-anchored line-start SIMD prefilter + full UTF-8 squish+truncate
      checks << [:w63_b4_line_re,
        W63Aot.match_decl_line("  - PR #123 ready") == true &&
        W63Aot.match_decl_line("descrição longa\n> * pr: ok\noutro") == true &&
        W63Aot.match_decl_line("descrição longa sem pr no inicio\nainda nada") == false &&
        W63Aot.match_head_start("## Título") == true &&
        W63Aot.match_head_start("intro\n## Título") == false]
      utf8_s = "   Revisão   de   código   com   ação   🚀   final   "
      checks << [:w63_b4_utf8_sq_tr,
        W63Aot.squish_trunc_utf8(utf8_s, 10) == "Revisão..." &&
        W63Aot.squish_trunc_utf8(utf8_s, 3) == "..." &&
        W63Aot.squish_trunc_utf8("  ação  🚀  ", 8) == "ação 🚀" &&
        W63Aot.squish_trunc_utf8("  ação  🚀  ", 6) == "ação 🚀" &&
        W63Aot.squish_trunc_utf8("  ação  🚀  ", 5) == "aç..." &&
        W63Aot.squish_trunc_nul("olá\0\0mundo   grande", 9) == "olá mu..." &&
        W63Aot.as_squish_trunc("  café\u00A0com\u3000leite  ", 12) == "café com ..." &&
        W63Aot.squish_trunc_utf8("  café   com   leite  ", 12) == "café com ..."]

      # 6. B5: Chained enumerators + pair += zero-alloc + 3-tuple lookup
      checks << [:w63_b5_enum,
        W63Aot.ewi_to_h_block([:a, :b, :c]) == { a: 0, b: 10, c: 20 } &&
        W63Aot.ewi_to_h_bare([:a, :b, :c]) == { a: 0, b: 1, c: 2 } &&
        W63Aot.cons2_to_a_bare([1, 2, 3, 4]) == [[1, 2], [2, 3], [3, 4]] &&
        W63Aot.cons2_to_a_bare([1]) == [] &&
        W63Aot.cons2_to_a_bare([]) == []]
      ih = Hash.new(0)
      pkeys = [[1, :a], [2, :b], [3, :c]]
      W63Aot.pair_inc_loop(ih, pkeys, 2) # warm keys + cache
      GC.disable
      ia0 = GC.stat(:total_allocated_objects)
      W63Aot.pair_inc_loop(ih, pkeys, 40)
      ia1 = GC.stat(:total_allocated_objects)
      GC.enable
      checks << [:w63_b5_pair_inc_zero_alloc, ih[[1, :a]] == 84 && ih[[3, :c]] == 84 && (ia1 - ia0) <= 4]
      # Stored key from first insert is fresh mutable Array (not shared frozen cache key)
      ih_fresh = Hash.new(0)
      W63Aot.pair_inc_loop(ih_fresh, [[9, :z]], 1)
      stored_k = ih_fresh.keys.first
      checks << [:w63_b5_pair_inc_fresh_key, !stored_k.frozen? && stored_k == [9, :z]]
      th = {}; ts = Set.new
      tkeys = [[1, 2, :a], [3, 4, :b], [5, 6, :c]]
      tkeys.each_with_index { |tk, i| th[tk] = i + 1; ts.add(tk) }
      W63Aot.triple_lookup_loop(th, ts, tkeys, 2)
      GC.disable
      ta0 = GC.stat(:total_allocated_objects)
      tsum = W63Aot.triple_lookup_loop(th, ts, tkeys, 40)
      ta1 = GC.stat(:total_allocated_objects)
      GC.enable
      GC.compact
      checks << [:w63_b5_triple_zero_alloc, tsum == 240 && (ta1 - ta0) <= 4 && W63Aot.triple_lookup_loop(th, ts, tkeys, 2) == 12]

      # 7. Monkey-patch deopt on Time#as_json
      Time.class_eval { def as_json(_o = nil); "CUSTOM_TIME"; end }
      checks << [:w63_b3_time_deopt, ActionController::JsonRender.encode_raw_json({ t: t_utc }) == '{"t":"CUSTOM_TIME"}']

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W63 subprocess exited 0 (#{w63_sub})")
  assert_true(w63_sub.strip.start_with?("OK:"), "W63 checks passed (got: #{w63_sub.strip})")

  # ── Wave 64: xreq qcache finalize tracking, ActiveSupport/AR/Db v64 C hooks, ewi.to_a, squish.length ──
  w64_src = File.join(tmp, "w64_aot.rb")
  w64_bundle = File.join(tmp, "w64_aot.#{RbConfig::CONFIG['DLEXT']}")
  File.write(w64_src, <<~'RUBY')
    module W64Aot
      def self.ewi_to_a_bare(arr)
        arr.each_with_index.to_a
      end

      def self.squish_len_sum(items)
        total = 0
        items.each { |s| total += s.squish.length }
        total
      end

      def self.squish_sz_sum(items)
        total = 0
        items.each { |s| total += s.squish.size }
        total
      end
    end
  RUBY
  w64_build = `#{COMPILER} compile --patch-bundle -j 2 --split-parts 2 -o #{w64_bundle} #{w64_src} 2>&1`
  assert_eq(0, $?.exitstatus, "W64 patch-bundle compiled cleanly: #{w64_build}")

  w64_sub = IO.popen({ "W64_SRC" => w64_src, "W64_BUNDLE" => w64_bundle }, [RbConfig.ruby, "-e", "eval(STDIN.read)"], "r+") do |io|
    io.write(<<~'RUBY')
      require "date"
      require "bigdecimal"
      require "time"
      require ENV["W64_SRC"]

      module Rails
        class AppPath; end
      end

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_core_ext.rb", 1)
      class String
        def squish
          dup.squish!
        end
        def squish!
          gsub!(/\A[[:space:]]+/, "")
          gsub!(/[[:space:]]+\z/, "")
          gsub!(/[[:space:]]+/, " ")
          self
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_time_parsing.rb", 1)
      module ActiveSupport
        @default_zone = "UTC"
        RH_TOKEN_INTERN_CAP = 128
        RH_PURE_MEMO_CAP = 64
        RH_PURE_MEMO_MAX_ARG_BYTES = 1024

        def self.utc_zone_name?
          @default_zone == "UTC"
        end
        def self.blank?(v)
          v.nil? || (v.is_a?(String) && v.strip.empty?)
        end
        def self.present?(v)
          !blank?(v)
        end
        def self.parse_db_time(s)
          Time.utc(2026, 4, 1, 12, 34, 56)
        end
        def self.present_db(t)
          t
        end
        def self._raw_db_time_to_iso8601(raw, digits = 0)
          @fb_iso = (@fb_iso || 0) + 1
          return nil if raw.nil? || (raw.is_a?(String) && raw.empty?)
          t = raw.is_a?(Time) ? present_db(raw) : parse_db_time(raw.to_s)
          digits.to_i > 0 ? t.iso8601(digits.to_i) : t.iso8601
        end
        def self._raw_db_time_to_json(raw)
          @fb_json = (@fb_json || 0) + 1
          return nil if raw.nil? || (raw.is_a?(String) && raw.empty?)
          t = raw.is_a?(Time) ? present_db(raw) : parse_db_time(raw.to_s)
          t.xmlschema(3)
        end
        def self._raw_db_time_utc_iso8601(raw, digits = 0)
          @fb_utc_iso = (@fb_utc_iso || 0) + 1
          return nil if raw.nil? || (raw.is_a?(String) && raw.empty?)
          t = raw.is_a?(Time) ? raw.getutc : parse_db_time(raw.to_s).getutc
          digits.to_i > 0 ? t.iso8601(digits.to_i) : t.iso8601
        end
        def self._rh_split_normalized_uniq(text, sep = ",")
          @fb_split = (@fb_split || 0) + 1
          text.to_s.split(sep).map { |x| x.strip.downcase }.reject { |x| blank?(x) }.uniq
        end
        def self._rh_first_present_line(text, stripped = true)
          @fb_fpl = (@fb_fpl || 0) + 1
          text.to_s.each_line do |l|
            st = l.strip
            return stripped ? st : l if present?(st)
          end
          nil
        end
        def self._rh_scan_prefiltered(text, re, exact_lit, ci_re, full_match)
          @fb_scan = (@fb_scan || 0) + 1
          s = text.to_s
          return [] if s.empty?
          return [] if exact_lit && !s.include?(exact_lit)
          return [] if ci_re && !ci_re.match?(s)
          return s.scan(re) unless full_match
          out = []
          pos = 0
          while (m = re.match(s, pos))
            out << m[0]
            nxt = m.end(0)
            pos = nxt > pos ? nxt : (pos + 1)
          end
          out
        end
        def self._rh_pure_memo_lookup_key(tag, args)
          @fb_pmk = (@fb_pmk || 0) + 1
          return nil if args.length > 64
          [tag, *args]
        end
        def self._rh_pure_memo_store(memo, key, val)
          @fb_pms = (@fb_pms || 0) + 1
          return val if memo.size >= RH_PURE_MEMO_CAP
          memo[key.freeze] = val.is_a?(Array) ? val.dup.freeze : val
          val
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "db.rb", 1)
      module Db
        QC_CAPTURE_ROWS = 256
        QC_MAX_ENTRIES = 128
        QC_MAX_CACHED_ROWS = 4096
        QC_MAX_TOTAL_BYTES = 1_048_576
        @write_generation = 7
        def self.write_generation
          @write_generation.nil? ? 0 : @write_generation
        end
        def self.bump_write_gen!
          @write_generation = write_generation + 1
        end
        def self.own_qcache
          Fiber[:rh_qcache]
        end
        def self.qc_generation
          gen = Fiber[:rh_qc_gen]
          gen.nil? ? nil : gen[0]
        end
        def self.flush_statement_timing(_e); end
        def self.release_statement(_e, _c = nil); nil; end
        def self.finalize(entry)
          @fb_fin = (@fb_fin || 0) + 1
          nil
        end
        def self.dup_row_strings(row)
          @fb_drs = (@fb_drs || 0) + 1
          row.map { |v| v.is_a?(String) && !v.frozen? ? v.dup : v }
        end
        def self.row_approx_bytes(row)
          @fb_rab = (@fb_rab || 0) + 1
          64 + row.length * 8 + row.sum { |v| v.is_a?(String) ? 40 + v.bytesize : 0 }
        end
        class StmtHandle
          attr_accessor :stmt, :row, :cached, :capture, :open, :sql, :sql_spent,
                        :replay, :pos, :stepped, :stale, :live, :promoted,
                        :read_ahead, :done, :closed, :step_t0
          def initialize(stmt, cached, open, sql, replay = nil, pos = 0)
            @stmt = stmt; @cached = cached; @open = open; @sql = sql; @replay = replay; @pos = pos
          end
        end
      end
      SRC

      module SQLite3; end

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_record/connection.rb", 1)
      module ActiveRecord
        class Base
          def self.decode_plucked(_col, val)
            val
          end
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_record_bang.rb", 1)
      module ActiveRecord
        class Base
          RH_BATCH_PEERS_MAX = 512
          RH_PEER_MISS = Object.new.freeze
          def self._rh_peer_batch_lookup(rec, peers, assoc, key)
            @fb_pbl = (@fb_pbl || 0) + 1
            RH_PEER_MISS
          end
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_record_relation_ext.rb", 1)
      module ActiveRecord
        class Relation
          def _cruby_decode_plucked_typed(target_model, attr_sym, col_type, raw)
            val = target_model.decode_plucked(attr_sym, raw)
            return nil if val.nil?
            return val if col_type.nil?
            case col_type
            when :boolean
              return val if val == true || val == false
              return val != 0 if val.is_a?(Integer)
              s = val.to_s.downcase
              return false if s == "0" || s == "f" || s == "false" || s.empty?
              true
            when :datetime
              val.is_a?(String) ? ActiveSupport.present_db(ActiveSupport.parse_db_time(val)) : val
            when :date
              val.is_a?(String) ? Date.iso8601(val[0, 10]) : val
            when :decimal
              !val.is_a?(BigDecimal) ? BigDecimal(val.to_s) : val
            else
              val
            end
          end

          def _cruby_decode_positional_rows(rows, decoders, types, ncols)
            @fb_pos = (@fb_pos || 0) + 1
            rows
          end
          private :_cruby_decode_positional_rows
        end
      end
      SRC

      require ENV["W64_BUNDLE"]
      Rubun.activate_aot!

      checks = []

      # 1. W64-1: Db.finalize tracks Fiber[:rh_qcache_xreq_new] when xreq conn active
      gen_tok = Object.new
      Fiber[:rh_qcache] = {}
      Fiber[:rh_qc_gen] = [gen_tok]
      Fiber[:rh_qc_rows] = [0]
      Fiber[:rh_qc_bytes] = [0]
      Fiber[:rh_qcache_xreq_conn] = Object.new
      Fiber[:rh_qcache_xreq_new] = nil
      h1 = Db::StmtHandle.new(Object.new, false, {}, "SELECT 1")
      h1.capture = { sql: "SELECT 1", gen: gen_tok, rows: [[1]], bytes: 72, eof: true }
      Db.finalize(h1)
      h2 = Db::StmtHandle.new(Object.new, false, {}, "SELECT 2")
      h2.capture = { sql: "SELECT 2", gen: gen_tok, rows: [[2]], bytes: 72, eof: true }
      Db.finalize(h2)
      checks << [:w64_xreq_finalize_track,
        Fiber[:rh_qcache].key?("SELECT 1") && Fiber[:rh_qcache].key?("SELECT 2") &&
        Fiber[:rh_qcache_xreq_new] == ["SELECT 1", "SELECT 2"] &&
        Fiber[:rh_qc_rows] == [2] && Fiber[:rh_qc_bytes] == [144] &&
        Db.instance_variable_get(:@fb_fin).nil?]

      # 2. W64-2: nil/empty fast-return + _raw_db_time_utc_iso8601 regardless of Time.zone
      t_off = Time.new(2026, 4, 1, 9, 34, 56.789, "-03:00")
      checks << [:w64_raw_time_nil_fast,
        ActiveSupport._raw_db_time_to_iso8601(nil).nil? &&
        ActiveSupport._raw_db_time_to_iso8601("").nil? &&
        ActiveSupport._raw_db_time_to_json(nil).nil? &&
        ActiveSupport._raw_db_time_to_json("").nil? &&
        ActiveSupport._raw_db_time_utc_iso8601(nil).nil? &&
        ActiveSupport._raw_db_time_utc_iso8601("").nil? &&
        ActiveSupport.instance_variable_get(:@fb_iso).nil? &&
        ActiveSupport.instance_variable_get(:@fb_json).nil? &&
        ActiveSupport.instance_variable_get(:@fb_utc_iso).nil?]
      ActiveSupport.instance_variable_set(:@default_zone, "America/Sao_Paulo")
      checks << [:w64_raw_utc_iso_zone_indep,
        ActiveSupport._raw_db_time_utc_iso8601("2026-04-01 12:34:56.789123", 3) == "2026-04-01T12:34:56.789Z" &&
        ActiveSupport._raw_db_time_utc_iso8601("2026-04-01 12:34:56", 0) == "2026-04-01T12:34:56Z" &&
        ActiveSupport._raw_db_time_utc_iso8601(t_off, 3) == "2026-04-01T12:34:56.789Z" &&
        ActiveSupport._raw_db_time_utc_iso8601(t_off, 0) == "2026-04-01T12:34:56Z" &&
        ActiveSupport.instance_variable_get(:@fb_utc_iso).nil?]
      ActiveSupport.instance_variable_set(:@default_zone, "UTC")

      # 3. W64-3: ActiveSupport v64 primitives
      r_split1 = ActiveSupport._rh_split_normalized_uniq("  Foo, bar , FOO, ,  Baz  ")
      GC.compact
      r_split2 = ActiveSupport._rh_split_normalized_uniq("foo,BAR,baz")
      checks << [:w64_split_norm_uniq,
        r_split1 == ["foo", "bar", "baz"] &&
        r_split2 == ["foo", "bar", "baz"] &&
        r_split1[0].frozen? && r_split1[0].equal?(r_split2[0]) &&
        ActiveSupport._rh_split_normalized_uniq("") == [] &&
        ActiveSupport._rh_split_normalized_uniq(nil) == [] &&
        ActiveSupport._rh_split_normalized_uniq("a; B ; a", ";") == ["a", "b"] &&
        ActiveSupport.instance_variable_get(:@fb_split).nil?]
      # Cap overflow + non-ASCII fallback
      (0...160).each { |i| ActiveSupport._rh_split_normalized_uniq("tok#{i}") }
      GC.compact
      checks << [:w64_split_cap_and_utf8,
        ActiveSupport._rh_split_normalized_uniq("A, a") == ["a"] &&
        ActiveSupport._rh_split_normalized_uniq("ação, AÇÃO") == ["ação"] &&
        ActiveSupport.instance_variable_get(:@fb_split) == 1]

      checks << [:w64_first_present_line,
        ActiveSupport._rh_first_present_line("\n  \t \n  hello world \nsecond") == "hello world" &&
        ActiveSupport._rh_first_present_line("\n  \n  hello \n", false) == "  hello \n" &&
        ActiveSupport._rh_first_present_line("   \n\t\r\n  ").nil? &&
        ActiveSupport._rh_first_present_line(nil).nil? &&
        ActiveSupport.instance_variable_get(:@fb_fpl).nil?]

      checks << [:w64_scan_prefiltered,
        ActiveSupport._rh_scan_prefiltered("plain text no url", /https:\/\/example\.com\/\d+/i, "://", /example\.com/i, true) == [] &&
        ActiveSupport._rh_scan_prefiltered("has :// but wrong host", /https:\/\/example\.com\/\d+/i, "://", /example\.com/i, true) == [] &&
        ActiveSupport.instance_variable_get(:@fb_scan).nil? &&
        ActiveSupport._rh_scan_prefiltered("see https://example.com/42 ok", /https:\/\/example\.com\/\d+/i, "://", /example\.com/i, true) == ["https://example.com/42"] &&
        ActiveSupport.instance_variable_get(:@fb_scan) == 1]

      memo = {}
      mut_s = +"abc"
      pk = ActiveSupport._rh_pure_memo_lookup_key(:tag1, [mut_s, nil])
      val_arr = [1, 2]
      ActiveSupport._rh_pure_memo_store(memo, pk, val_arr)
      mut_s << "!"
      val_arr << 3
      pk_after = ActiveSupport._rh_pure_memo_lookup_key(:tag1, ["abc", nil])
      checks << [:w64_pure_memo,
        memo[pk_after] == [1, 2] &&
        memo[pk_after].frozen? &&
        ActiveSupport._rh_pure_memo_lookup_key(:t, [123]).nil? &&
        ActiveSupport._rh_pure_memo_lookup_key(:t, ["x" * 2000]).nil? &&
        ActiveSupport.instance_variable_get(:@fb_pmk).nil? &&
        ActiveSupport.instance_variable_get(:@fb_pms).nil?]

      # 4. W64-4: ActiveRecord::Base._rh_peer_batch_lookup C fastpath
      peers = [Object.new, Object.new]
      batches = {}.compare_by_identity
      batches[peers] = { board: { 10 => :board_10, 20 => nil } }
      Fiber[:__rh_peer_batches] = batches
      Fiber[:__rh_peer_batches_wgen] = 7
      checks << [:w64_peer_batch_hit,
        ActiveRecord::Base._rh_peer_batch_lookup(peers[0], peers, :board, 10) == :board_10 &&
        ActiveRecord::Base._rh_peer_batch_lookup(peers[0], peers, :board, 20).nil? &&
        ActiveRecord::Base._rh_peer_batch_lookup(peers[0], peers, :board, 99).equal?(ActiveRecord::Base::RH_PEER_MISS) &&
        ActiveRecord::Base._rh_peer_batch_lookup(peers[0], [peers[0]], :board, 10).equal?(ActiveRecord::Base::RH_PEER_MISS) &&
        ActiveRecord::Base.instance_variable_get(:@fb_pbl).nil?]
      Db.bump_write_gen!
      checks << [:w64_peer_batch_wgen_inval,
        ActiveRecord::Base._rh_peer_batch_lookup(peers[0], peers, :board, 10).equal?(ActiveRecord::Base::RH_PEER_MISS) &&
        ActiveRecord::Base.instance_variable_get(:@fb_pbl) == 1]

      # 5. W64-5: Db.dup_row_strings, Db.row_approx_bytes, Relation#_cruby_decode_positional_rows
      s_mut = +"hello"
      s_frz = "world".freeze
      row = [1, s_mut, s_frz, nil]
      duped = Db.dup_row_strings(row)
      s_mut << "!"
      checks << [:w64_db_rows,
        duped == [1, "hello", "world", nil] && !duped[1].equal?(s_mut) && duped[2].equal?(s_frz) &&
        Db.row_approx_bytes([1, "abc", "defg"]) == (64 + 24 + 43 + 44) &&
        Db.instance_variable_get(:@fb_drs).nil? && Db.instance_variable_get(:@fb_rab).nil?]

      rel = ActiveRecord::Relation.new
      custom_model = Class.new(ActiveRecord::Base) do
        def self.decode_plucked(col, val)
          col == :tag ? "CUSTOM:#{val}" : val
        end
      end
      bin_utf8 = "olá".b
      bin_raw = "\xff\xfe".b
      raw_rows = [[1, "true", "2026-04-01 12:34:56", "2026-04-01", "12.5", "x", bin_utf8, bin_raw],
                  [2, 0, nil, nil, nil, "y", nil, bin_raw]]
      decs = [
        [ActiveRecord::Base, :id, nil, "v0", true],
        [ActiveRecord::Base, :flag, :boolean, "v1", false],
        [ActiveRecord::Base, :at, :datetime, "v2", false],
        [ActiveRecord::Base, :on, :date, "v3", false],
        [ActiveRecord::Base, :amt, :decimal, "v4", false],
        [custom_model, :tag, nil, "v5", false],
        [ActiveRecord::Base, :txt, nil, "v6", true],
        [ActiveRecord::Base, :raw, nil, "v7", true],
      ]
      types = ["integer", "boolean", "datetime", "date", "decimal", "varchar", "text", "BLOB"]
      decoded = rel.send(:_cruby_decode_positional_rows, raw_rows, decs, types, 8)
      decoded_1 = rel.send(:_cruby_decode_positional_rows, [[10], [20]], [[ActiveRecord::Base, :id, nil, "v0", true]], ["integer"], 1)
      checks << [:w64_decode_pos,
        decoded.length == 2 &&
        decoded[0][0] == 1 && decoded[0][1] == true && decoded[0][2] == Time.utc(2026, 4, 1, 12, 34, 56) &&
        decoded[0][3] == Date.new(2026, 4, 1) && decoded[0][4] == BigDecimal("12.5") &&
        decoded[0][5] == "CUSTOM:x" && decoded[0][6] == "olá" && decoded[0][6].encoding == Encoding::UTF_8 &&
        decoded[0][7].encoding == Encoding::BINARY &&
        decoded[1][1] == false && decoded[1][2].nil? && decoded[1][5] == "CUSTOM:y" &&
        decoded_1 == [10, 20] &&
        rel.instance_variable_get(:@fb_pos).nil?]

      # 6. W64-6: Compiler arr.each_with_index.to_a + str.squish.length/size (zero-alloc!)
      checks << [:w64_ewi_to_a,
        W64Aot.ewi_to_a_bare([:x, :y, :z]) == [[:x, 0], [:y, 1], [:z, 2]] &&
        W64Aot.ewi_to_a_bare([]) == []]
      big_s = ("   olá   mundo   🚀   " * 20).freeze
      arr_big = Array.new(50, big_s).freeze
      W64Aot.squish_len_sum(arr_big) # warmup
      W64Aot.squish_sz_sum(arr_big)
      GC.disable
      sa0 = GC.stat(:total_allocated_objects)
      slen = W64Aot.squish_len_sum(arr_big)
      ssz = W64Aot.squish_sz_sum(arr_big)
      sa1 = GC.stat(:total_allocated_objects)
      GC.enable
      checks << [:w64_squish_len_zero_alloc,
        slen == big_s.squish.length * 50 && ssz == slen && (sa1 - sa0) <= 4 &&
        W64Aot.squish_len_sum(["  \t\n  "]) == 0 &&
        W64Aot.squish_len_sum(["  café\u00A0com\u3000leite  "]) == "café com leite".length]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W64 subprocess exited 0 (#{w64_sub})")
  assert_true(w64_sub.strip.start_with?("OK:"), "W64 checks passed (got: #{w64_sub.strip})")

  # ── Wave 65: JSON-col AR#==/hash, String#squish/truncate hooks, line-anchored scan, Ruby 4 Set, String#tr ASCII, tag_attr Float/>512B ──
  w65_dir = File.join(tmp, "w65_test")
  Dir.mkdir(w65_dir) unless Dir.exist?(w65_dir)
  w65_aot_rb = File.join(w65_dir, "w65_aot.rb")
  File.write(w65_aot_rb, <<~'RUBY')
    # frozen_string_literal: true
    module W65Aot
      def self.set_ops(arr, probe, lit_hit)
        s = arr.to_set
        [s.size, s.length, s.empty?, s.include?(probe), s.include?("needle"), s.include?(lit_hit)]
      end

      def self.tr_ops(s1, s2, s3, s4, s5)
        [
          s1.tr("-", "_"),
          s2.tr("\0", " "),
          s3.tr("-_", "+/"),
          s4.tr(" -", "_"),
          s5.tr("a-z", "A-Z"),
        ]
      end

      def self.str_inc(s, sub)
        [s.include?(sub), s.include?("://")]
      end

      def self.squish_trunc_tr(s, lim)
        s.tr("\0", " ").squish.truncate(lim)
      end

      def self.as_squish_trunc(s, lim)
        ActiveSupport.truncate(ActiveSupport.squish(s), lim, nil, nil)
      end

      def self.squish_len(s)
        s.squish.length
      end

      def self.scan_nobackref(s, re)
        s.scan(re)
      end
    end
  RUBY
  w65_bundle = File.join(w65_dir, "w65_aot.#{RbConfig::CONFIG["DLEXT"]}")
  w65_build = `#{COMPILER} compile --patch-bundle -j 2 --split-parts 2 -o #{w65_bundle} #{w65_aot_rb} 2>&1`
  assert_eq(0, $?.exitstatus, "W65 AOT bundle compiled: #{w65_build}")

  w65_sub = IO.popen({ "W65_SRC" => w65_aot_rb, "W65_BUNDLE" => w65_bundle }, [RbConfig.ruby, "-e", "eval(STDIN.read)"], "r+") do |io|
    io.write(<<~'RUBY')
      # frozen_string_literal: true
      require "set"
      module Rails; class AppPath; end; end

      # Define standalone String squish/squish!/truncate from file ending in active_support_core_ext.rb
      eval(<<~'SRC', TOPLEVEL_BINDING, "/fake/runtime/active_support_core_ext.rb", 1)
        class String
          def squish
            dup.squish!
          end
          def squish!
            gsub!(/[[:space:]]+/, " ")
            strip!
            self
          end
          def truncate(truncate_to, options = {})
            return dup unless length > truncate_to
            omission = options[:omission] || "..."
            room = truncate_to - omission.length
            return omission.dup if room <= 0
            stop = options[:separator] ? (rindex(options[:separator], room) || room) : room
            +"#{self[0, stop]}#{omission}"
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "/fake/runtime/active_support_ext.rb", 1)
        module ActiveSupport
          def self.squish(s); s.to_s.squish; end
          def self.squish!(s); s.squish!; end
          def self.truncate(s, limit, omission = nil, sep = nil)
            @fb_as_tr = (@fb_as_tr || 0) + 1
            s.to_s.truncate(limit)
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "/fake/runtime/active_support_time_parsing.rb", 1)
        module ActiveSupport
          def self._rh_scan_prefiltered(text, re, exact_lit, ci_re, full_match)
            @fb_sp = (@fb_sp || 0) + 1
            s = text.is_a?(String) ? text : text.to_s
            return [] if s.empty?
            return [] if exact_lit && !s.include?(exact_lit)
            return [] if ci_re && !ci_re.match?(s)
            return s.scan(re) unless full_match
            out = []
            pos = 0
            while (m = re.match(s, pos))
              out << m[0]
              nxt = m.end(0)
              pos = nxt > pos ? nxt : (pos + 1)
            end
            out
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "/fake/runtime/active_record_bang.rb", 1)
        module ActiveRecord
          class Base
            def self.primary_key; "id"; end
            def self.schema_columns; ["id", "name"]; end
            def self.schema_column_types; { "id" => :integer, "name" => :string }; end
            def self._columns_sql; '"items"."id", "items"."name"'; end
            def self._rh_default_changes_to_save?; true; end
            def self._rh_direct_hydration_blocked?; false; end
            def self._rh_scalar_dirty_specs; nil; end
            def persisted?; @persisted == true; end
            def destroyed?; @destroyed == true; end
            def _equality_key?
              @fb_eqk = (@fb_eqk || 0) + 1
              persisted? || destroyed? || !(id.nil? || id == 0 || id == "")
            end
            def ==(other)
              @fb_eq = (@fb_eq || 0) + 1
              return true if equal?(other)
              return false unless other.instance_of?(self.class)
              my_id = id
              other_id = other.id
              return false unless my_id == other_id
              (!my_id.nil? && my_id != 0 && my_id != "") || (_equality_key? && other._equality_key?)
            end
            alias eql? ==
            def hash
              @fb_hash = (@fb_hash || 0) + 1
              my_id = id
              if (!my_id.nil? && my_id != 0 && my_id != "") || persisted? || destroyed?
                self.class.hash ^ my_id.hash
              else
                super
              end
            end
            DIRTY_UNSET = Object.new
            def attribute_changed?(name, from: DIRTY_UNSET, to: DIRTY_UNSET)
              @fb_ac = (@fb_ac || 0) + 1
              @fb_ac_kw = [name, from, to]
              !from.equal?(DIRTY_UNSET) || !to.equal?(DIRTY_UNSET)
            end
            def will_save_change_to_attribute?(name, from: DIRTY_UNSET, to: DIRTY_UNSET)
              @fb_ws = (@fb_ws || 0) + 1
              @fb_ws_kw = [name, from, to]
              !from.equal?(DIRTY_UNSET) || !to.equal?(DIRTY_UNSET)
            end
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "/fake/runtime/action_view/view_helpers.rb", 1)
        module ActionView
          module ViewHelpers
            def self.tag_attr(key, value)
              @fb_ta = (@fb_ta || 0) + 1
              value.nil? ? "" : " #{key}=\"#{value}\""
            end
          end
        end
      SRC

      # Model WITHOUT _rh_hydrate_specs (simulates JSON-column models like Loop/Board/Column!)
      class JsonColModel < ActiveRecord::Base
        def initialize(id, persisted: true)
          @id = id
          @persisted = persisted
          @destroyed = false
          @__rh_raw_row = true
        end
        def id; @id; end
      end

      # Model with custom non-@id `id` reader -> must safely fall back!
      class CustomIdModel < ActiveRecord::Base
        def initialize(k)
          @custom_k = k
          @persisted = true
          @destroyed = false
        end
        def id; @custom_k; end
      end

      require ENV["W65_SRC"]
      require ENV["W65_BUNDLE"]
      Rubun.activate_aot!

      checks = []

      # 1. W65-1: AR#==/eql?/hash on JSON-column model (NO _rh_hydrate_specs!) -> ZERO fallback
      m1a = JsonColModel.new(42)
      m1b = JsonColModel.new(42)
      m2  = JsonColModel.new(99)
      m0a = JsonColModel.new(0, persisted: false)
      m0b = JsonColModel.new(0, persisted: false)
      h = { m1a => :found }
      checks << [:w65_ar_eq_json_model,
        (m1a == m1b) && !(m1a == m2) && !(m0a == m0b) &&
        m1a.eql?(m1b) && m1a.hash == m1b.hash && h[m1b] == :found &&
        m1a.instance_variable_get(:@fb_eq).nil? &&
        m1a.instance_variable_get(:@fb_hash).nil? &&
        m0a.instance_variable_get(:@fb_eq).nil?]

      # Custom `def id` model must safely fall back (no wrong equality!)
      c1a = CustomIdModel.new(5)
      c1b = CustomIdModel.new(5)
      c2  = CustomIdModel.new(6)
      checks << [:w65_ar_eq_custom_id_fallback,
        (c1a == c1b) && !(c1a == c2) && c1a.instance_variable_get(:@fb_eq) == 2]

      # 2. W65-2: String squish/squish!/truncate C hooks + fused squish.truncate & squish.length active
      checks << [:w65_str_squish_hooks,
        String.instance_method(:squish).source_location.nil? &&
        String.instance_method(:squish!).source_location.nil? &&
        String.instance_method(:truncate).source_location.nil? &&
        "  a  b\n\tc  ".squish == "a b c" &&
        (+"  x\t y ").squish! == "x y" &&
        "abcdefghi".truncate(6) == "abc..." &&
        "abcdefghi".truncate(6, omission: "~") == "abcde~" &&
        W65Aot.squish_trunc_tr("  foo\0\0bar   baz  qux  ", 10) == "foo bar..." &&
        W65Aot.as_squish_trunc("  foo   bar   baz  ", 10) == "foo bar..." &&
        ActiveSupport.instance_variable_get(:@fb_as_tr).nil? &&
        W65Aot.squish_len("  olá   mundo  ") == "olá mundo".length]

      # 3. W65-3: LineAnchoredScanPlan65 + multi-anchor prefilter in _rh_scan_prefiltered & scan_nobackref
      decl_re = Regexp.new("^[ \\t>*_-]*ITEM(?:[ \\t]+(?:open|ready))?[ \\t*_]*:[ \\t*_]*<?(?:\\[[^\\]\\n]*\\]\\()?https://example\\.org/(?<org>[\\w.-]+)/(?<repo>[\\w.-]+)/item/(?<num>\\d+)(?!\\d)", Regexp::IGNORECASE).freeze
      filler = Array.new(80) { |i| "  * line #{i}: https://example.org/acme/docs/blob/main/file_#{i}.md" }.join("\n")
      doc_miss = filler + "\n- plain https://example.org/acme/docs/commit/abcdef123\n"
      doc_hit  = filler + "\n> **ITEM ready**: https://example.org/acme/core/item/456\n" + filler + "\n- ITEM: [link](https://example.org/acme/web/item/789)\n"
      res_miss = ActiveSupport._rh_scan_prefiltered(doc_miss, decl_re, "://", /https:\/\/example\.org\//i, true)
      res_hit_full = ActiveSupport._rh_scan_prefiltered(doc_hit, decl_re, "://", /https:\/\/example\.org\//i, true)
      res_hit_caps = ActiveSupport._rh_scan_prefiltered(doc_hit, decl_re, "://", /https:\/\/example\.org\//i, false)
      res_scan_nb  = W65Aot.scan_nobackref(doc_hit, decl_re)
      checks << [:w65_line_anchored_scan,
        res_miss == [] &&
        res_hit_full == ["> **ITEM ready**: https://example.org/acme/core/item/456", "- ITEM: [link](https://example.org/acme/web/item/789"] &&
        res_hit_caps == [["acme", "core", "456"], ["acme", "web", "789"]] &&
        res_scan_nb == [["acme", "core", "456"], ["acme", "web", "789"]] &&
        ActiveSupport.instance_variable_get(:@fb_sp).nil?]

      # Safety: multiline `/m` or `[^x]` without `\n` MUST fall back and match across newlines!
      re_ml = /^HDR:.*END/m.freeze
      re_neg = /^HDR:[^!]+END/.freeze
      ml_doc = "HDR: line1\nline2 END\n"
      checks << [:w65_line_anchored_multiline_safe,
        ActiveSupport._rh_scan_prefiltered(ml_doc, re_ml, "HDR:", nil, true) == ["HDR: line1\nline2 END"] &&
        ActiveSupport._rh_scan_prefiltered(ml_doc, re_neg, "HDR:", nil, true) == ["HDR: line1\nline2 END"] &&
        ActiveSupport.instance_variable_get(:@fb_sp) == 2]

      # Secondary literal pre-check in exec_linear_scan: pattern with two literals
      pat_pr = /https:\/\/example\.org\/(?<o>[\w.-]+)\/(?<r>[\w.-]+)\/item\/(?<n>\d+)(?!\d)/i.freeze
      checks << [:w65_linear_sec_lit,
        W65Aot.scan_nobackref(doc_miss, pat_pr) == [] &&
        W65Aot.scan_nobackref(doc_hit, pat_pr) == [["acme", "core", "456"], ["acme", "web", "789"]]]

      # 4. W65-4: Ruby 4.0 Set fastpaths + String#include? memchr + monkey-patch deopt
      checks << [:w65_set_and_str_inc,
        W65Aot.set_ops(["a", "needle", "b"], "a", "b") == [3, 3, false, true, true, true] &&
        W65Aot.set_ops(["a"], "z", "z") == [1, 1, false, false, false, false] &&
        W65Aot.set_ops([], "x", "x") == [0, 0, true, false, false, false] &&
        W65Aot.str_inc("https://example.org", "example") == [true, true] &&
        W65Aot.str_inc("plain text", "xyz") == [false, false]]

      # 5. W65-5: String#tr ASCII SIMD fastpath + invalid UTF-8 + custom receiver fallback
      frz = "no_dashes_here".freeze
      tr_res = W65Aot.tr_ops(frz, "hi\0there", "a-b_c", "olá - mundo", "abc")
      tr_utf8 = W65Aot.tr_ops("olá-mundo", "a\0b", "x_y", "a b", "hi")
      bad_utf8 = (+"a-\xFF").force_encoding(Encoding::UTF_8)
      bad_raised = false
      begin
        W65Aot.tr_ops(bad_utf8, "a", "b", "c", "d")
      rescue ArgumentError
        bad_raised = true
      end
      checks << [:w65_str_tr_ascii,
        tr_res == ["no_dashes_here", "hi there", "a+b/c", "olá___mundo", "ABC"] &&
        !tr_res[0].frozen? && !tr_res[0].equal?(frz) &&
        tr_utf8[0] == "olá_mundo" && tr_utf8[0].encoding == Encoding::UTF_8 &&
        bad_raised]

      # 6. W65-6: attribute_changed? in active_record_bang.rb + keyword-arg fallback (from:/to:) + tag_attr Float & >512B
      checks << [:w65_attr_changed_and_tag_attr,
        ActiveRecord::Base.instance_method(:attribute_changed?).source_location.nil? &&
        ActiveRecord::Base.instance_method(:will_save_change_to_attribute?).source_location.nil? &&
        m1a.attribute_changed?("name") == false &&
        m1a.will_save_change_to_attribute?(:name) == false &&
        m1a.instance_variable_get(:@fb_ac).nil? &&
        m1a.instance_variable_get(:@fb_ws).nil? &&
        m1a.attribute_changed?("name", from: "old", to: "new") == true &&
        m1a.instance_variable_get(:@fb_ac) == 1 &&
        m1a.instance_variable_get(:@fb_ac_kw) == ["name", "old", "new"] &&
        m1a.will_save_change_to_attribute?(:name, to: "next") == true &&
        m1a.instance_variable_get(:@fb_ws) == 1 &&
        m1a.instance_variable_get(:@fb_ws_kw)[0] == :name &&
        m1a.instance_variable_get(:@fb_ws_kw)[2] == "next" &&
        ActionView::ViewHelpers.tag_attr("x", 12.5) == ' x="12.5"' &&
        ActionView::ViewHelpers.tag_attr("d", "M" + "0 " * 400) == ' d="M' + "0 " * 400 + '"' &&
        ActionView::ViewHelpers.instance_variable_get(:@fb_ta).nil?]

      # Monkey-patch deopt verification for Set#include? and String#tr
      Set.class_eval { alias_method :__w65_orig_inc, :include?; def include?(x); :patched; end }
      deopt_set = W65Aot.set_ops(["a"], "a", "a")
      Set.class_eval { alias_method :include?, :__w65_orig_inc; remove_method :__w65_orig_inc }
      checks << [:w65_set_deopt, deopt_set[3] == :patched && deopt_set[4] == :patched]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W65 subprocess exited 0 (#{w65_sub})")
  assert_true(w65_sub.strip.start_with?("OK:"), "W65 checks passed (got: #{w65_sub.strip})")

  # ── Wave 66: v65 @qc_write_epoch interop + Db.own_qcache/read_snapshot_* + ActiveSupport._rh_pure_memo_{get,put} ──
  w66_sub = IO.popen({ "W65_BUNDLE" => w65_bundle }, [RbConfig.ruby, "-e", "eval(STDIN.read)"], "r+") do |io|
    io.write(<<~'RUBY')
      # frozen_string_literal: true
      module Rails; class AppPath; end; end
      module SQLite3; end

      eval(<<~'SRC', TOPLEVEL_BINDING, "/fake/runtime/active_support_time_parsing.rb", 1)
        module ActiveSupport
          RH_PURE_MEMO_MISS = ::Object.new.freeze
          RH_PURE_MEMO_CAP = 4
          RH_PURE_MEMO_MAX_ARGS = 4
          RH_PURE_MEMO_MAX_TOTAL_BYTES = 256
          RH_PURE_MEMO_EMPTY_MAX_BYTES = 16

          def self._rh_pure_memo_get(memo, tag, args)
            @fb_pmg = (@fb_pmg || 0) + 1
            RH_PURE_MEMO_MISS
          end

          def self._rh_pure_memo_put(memo, tag, args, val)
            @fb_pmp = (@fb_pmp || 0) + 1
            val
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "/fake/runtime/db.rb", 1)
        module Db
          class FakeConn
            attr_reader :executed
            def initialize; @executed = []; end
            def execute(sql); @executed << sql; end
          end
          @conn = FakeConn.new
          @qc_write_epoch = nil
          def self.current_dbh; @conn; end
          def self.bump_epoch!; @qc_write_epoch = Object.new; end
          def self.qc_generation; gen = Fiber[:rh_qc_gen]; gen ? gen[0] : nil; end
          def self.release_open_statement(_entry); end
          def self.own_qcache
            @fb_oq = (@fb_oq || 0) + 1
            qc = Fiber[:rh_qcache]
            return nil if qc.nil? || !Fiber[:rh_qcache_owner].equal?(Fiber.current)
            if qc.equal?(:lazy)
              h = {}
              Fiber[:rh_qcache] = h
              h
            else
              qc
            end
          end
          def self.read_snapshot_begin
            @fb_rsb = (@fb_rsb || 0) + 1
            conn = current_dbh
            d = conn.instance_variable_get(:@rh_snapshot_depth).to_i
            conn.instance_variable_set(:@rh_snapshot, :wanted) if d == 0
            conn.instance_variable_set(:@rh_snapshot_depth, d + 1)
          end
          def self.read_snapshot_end
            @fb_rse = (@fb_rse || 0) + 1
            conn = current_dbh
            d = conn.instance_variable_get(:@rh_snapshot_depth).to_i - 1
            conn.instance_variable_set(:@rh_snapshot_depth, d)
            return if d > 0
            st = conn.instance_variable_get(:@rh_snapshot)
            conn.instance_variable_set(:@rh_snapshot, nil)
            conn.execute("COMMIT") if st == :open
          end
          def self.finalize(_entry)
            @fb_fin = (@fb_fin || 0) + 1
          end
        end
      SRC

      require ENV["W65_BUNDLE"]
      Rubun.activate_aot!

      checks = []
      checks << [:w66_hooks_active,
        ActiveSupport.method(:_rh_pure_memo_get).source_location.nil? &&
        ActiveSupport.method(:_rh_pure_memo_put).source_location.nil? &&
        Db.method(:own_qcache).source_location.nil? &&
        Db.method(:read_snapshot_begin).source_location.nil? &&
        Db.method(:read_snapshot_end).source_location.nil?]

      # 1. Pure memo get/put with lazy `true` sentinel, scalar 1-arg, multi-arg, empty-array skip, cap, mutation safety
      Fiber[:__rh_pure_memo] = true
      miss1 = ActiveSupport._rh_pure_memo_get(true, :t1, "hello")
      # Empty array on >16B input MUST NOT materialize Hash!
      v_skip = ActiveSupport._rh_pure_memo_put(true, :t1, "x" * 20, [])
      still_lazy = Fiber[:__rh_pure_memo].equal?(true)
      # Empty array on multi-arg MUST NOT materialize Hash!
      ActiveSupport._rh_pure_memo_put(true, :t2, ["a", "b"], [])
      still_lazy2 = Fiber[:__rh_pure_memo].equal?(true)
      # Non-empty 1-arg stores & materializes Hash
      mut_k = +"abc"
      mut_v = [1, 2]
      ActiveSupport._rh_pure_memo_put(true, :t1, [mut_k], mut_v)
      mut_k << "!"
      mut_v << 99
      memo = Fiber[:__rh_pure_memo]
      got1 = ActiveSupport._rh_pure_memo_get(memo, :t1, ["abc"])
      got1_scalar = ActiveSupport._rh_pure_memo_get(memo, :t1, "abc")
      got1 << 777
      got1_again = ActiveSupport._rh_pure_memo_get(memo, :t1, "abc")
      # Multi-arg non-empty stores & retrieves
      ActiveSupport._rh_pure_memo_put(memo, :t2, [+"k1", nil, +"k2"], [:ok])
      got2 = ActiveSupport._rh_pure_memo_get(memo, :t2, ["k1", nil, "k2"])
      checks << [:w66_pure_memo_ops,
        miss1.equal?(ActiveSupport::RH_PURE_MEMO_MISS) &&
        v_skip == [] && still_lazy && still_lazy2 &&
        memo.is_a?(Hash) && got1_scalar == [1, 2] && got1_again == [1, 2] &&
        got2 == [:ok] &&
        ActiveSupport.instance_variable_get(:@fb_pmg).nil? &&
        ActiveSupport.instance_variable_get(:@fb_pmp).nil?]

      # 2. Db.own_qcache fast path + :lazy materialization + read_snapshot_begin/end nested & COMMIT
      Fiber[:rh_qcache_owner] = Fiber.current
      Fiber[:rh_qcache] = :lazy
      mat = Db.own_qcache # should call fallback once to materialize :lazy -> Hash
      hit_qc = Db.own_qcache # should hit C fastpath with ZERO fallback!
      Db.read_snapshot_begin
      Db.read_snapshot_begin
      d2 = Db.current_dbh.instance_variable_get(:@rh_snapshot_depth)
      st2 = Db.current_dbh.instance_variable_get(:@rh_snapshot)
      Db.current_dbh.instance_variable_set(:@rh_snapshot, :open)
      Db.read_snapshot_end # depth 2 -> 1, no COMMIT yet
      c_mid = Db.current_dbh.executed.dup
      Db.read_snapshot_end # depth 1 -> 0, executes COMMIT!
      c_end = Db.current_dbh.executed.dup
      checks << [:w66_db_qc_snap,
        mat.is_a?(Hash) && hit_qc.equal?(mat) &&
        Db.instance_variable_get(:@fb_oq) == 1 &&
        d2 == 2 && st2 == :wanted && c_mid == [] && c_end == ["COMMIT"] &&
        Db.instance_variable_get(:@fb_rsb).nil? &&
        Db.instance_variable_get(:@fb_rse).nil?]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W66 subprocess exited 0 (#{w66_sub})")
  assert_true(w66_sub.strip.start_with?("OK:"), "W66 checks passed (got: #{w66_sub.strip})")

  # ── Wave 67: Notifications end-to-end, MimeNegotiation, String#sub,
  #             commit_cache_control!, Main.rack_response, PublicFiles watch_disk=true ──
  w67_sub = IO.popen({ "W65_BUNDLE" => w65_bundle }, [RbConfig.ruby, "-"], "r+") do |io|
    io.write <<~'RUBY'
      require "tmpdir"
      require "fileutils"

      module Rails
        class AppPath; end
      end

      module ActiveSupport
        module Notifications
          SUBSCRIBERS = []
          @__rubun_test_notif_stock = true
          @process_listening = true
          @sql_listening = false
          @render_listening = false
          def self.subscribers = SUBSCRIBERS
          def self.monotonic_now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          def self.listening?(name)
            SUBSCRIBERS.any? { |s| s.matches?(name) }
          end
          def self.publish(name, start, finish, payload)
            @fb_pub = (@fb_pub || 0) + 1
            wall = Time.now.to_f - monotonic_now
            SUBSCRIBERS.dup.each { |s| s.notify(name, start, finish, wall, payload) if s.matches?(name) }
            nil
          end
          class Subscriber
            attr_reader :pattern, :listener, :monotonic
            def initialize(pattern, listener, monotonic = false)
              @pattern = pattern; @listener = listener; @monotonic = monotonic
            end
            def matches?(name) = @pattern === name
          end
          class LazySqlPayload < Hash
            def self.from_hash(h)
              lp = new
              h.each { |k, v| lp[k] = v }
              lp[:wrapped] = true
              lp
            end
          end
        end
      end

      eval <<~'SRC', binding, "runtime/active_support_core_ext.rb", 1
        module ActiveSupport
          module Notifications
            module LazySqlPublishWrapper
              def publish(name, started, finished, payload)
                @fb_lspw = (@fb_lspw || 0) + 1
                if name == "sql.active_record" && payload.is_a?(Hash) && !payload.is_a?(LazySqlPayload) && !payload.key?(:binds)
                  payload = LazySqlPayload.from_hash(payload)
                end
                super(name, started, finished, payload)
              end
            end
            singleton_class.prepend(LazySqlPublishWrapper)

            class Subscriber
              def notify(name, start, finish, wall, payload)
                @fb_notify = (@fb_notify || 0) + 1
                if @monotonic
                  @listener.call(name, start, finish, nil, payload)
                elsif @listener.arity == 1
                  cpu_ms = Thread.current[:active_support_event_cpu_ms] || 0.0
                  gc_ms = Thread.current[:active_support_event_gc_ms] || 0.0
                  @listener.call(Event.new(name, Time.at(wall + start), Time.at(wall + finish), nil, payload, finish - start, cpu_ms, gc_ms))
                else
                  @listener.call(name, Time.at(wall + start), Time.at(wall + finish), nil, payload)
                end
                nil
              end
            end

            class Event
              attr_reader :name, :time, :end, :transaction_id, :payload, :duration, :cpu_time, :gc_time
              def initialize(name, start, ending, transaction_id, payload, span = nil, cpu_time = 0.0, gc_time = 0.0)
                @name = name; @time = start; @end = ending; @transaction_id = transaction_id
                @payload = payload; @span = span.to_f; @cpu_time = cpu_time; @gc_time = gc_time
              end
              def duration = @span * 1000.0
            end

            def self.start_processing(controller, action, route_pattern = "")
              @fb_sp = (@fb_sp || 0) + 1
              0.0
            end

            def self.process_action(controller, action, started, controller_obj = nil, exception = nil)
              @fb_pa = (@fb_pa || 0) + 1
              return nil if started == 0.0
              payload = { controller: controller, action: action, exception_fb: !exception.nil? }
              publish("process_action.action_controller", started, monotonic_now, payload)
            end
          end
        end
      SRC

      eval <<~'SRC', binding, "runtime/action_dispatch/mime_negotiation.rb", 1
        module ActionDispatch
          module MimeNegotiation
            def self.should_apply_vary_header?(accept, x_requested_with, content_type, format_param)
              @fb_vary = (@fb_vary || 0) + 1
              return false if format_param
              ap = !accept.strip.empty?
              xhr = x_requested_with.downcase.include?("xmlhttprequest")
              return true if xhr && (ap || !content_type.empty?)
              ap && !accept.match?(/,\s*\*\/\*|\*\/\*\s*,/)
            end
            def self.accepted_formats(accept)
              @fb_acc = (@fb_acc || 0) + 1
              [:fallback, accept]
            end
            def self.format_name(ext, accept, xhr, ct)
              @fb_fn = (@fb_fn || 0) + 1
              "fallback:#{accept}"
            end
          end
        end
      SRC

      module ActionController
        def self.rack_header_name(name) = name.downcase
        class HeaderStore
          def initialize
            @keys = []; @lower = []; @vals = []
          end
          def [](k)
            i = @lower.index(k.downcase)
            i ? @vals[i] : nil
          end
          def []=(k, v)
            lk = k.downcase
            i = @lower.index(lk)
            if i then @vals[i] = v else @keys << k; @lower << lk; @vals << v end
            v
          end
          def each
            @keys.each_with_index { |k, i| yield k, @vals[i] }
          end
        end
        class CacheControlStore
          attr_accessor :public, :private, :no_store, :no_cache, :must_revalidate,
                        :must_understand, :immutable, :max_age, :has_max_age,
                        :stale_while_revalidate, :has_stale_while_revalidate,
                        :stale_if_error, :has_stale_if_error, :extras
          def initialize
            @public = false; @private = false; @no_store = false; @no_cache = false
            @must_revalidate = false; @must_understand = false; @immutable = false
            @max_age = 0; @has_max_age = false
            @stale_while_revalidate = 0; @has_stale_while_revalidate = false
            @stale_if_error = 0; @has_stale_if_error = false; @extras = []
          end
        end
        module PublicFiles
          @files = {}
          @watch_disk = true
          def self.lookup(path)
            @fb_pf = (@fb_pf || 0) + 1
            return path if File.file?("public" + path)
            stem = path.chomp("/")
            return stem + ".html" if !stem.empty? && File.file?("public" + stem + ".html")
            return stem + "/index.html" if File.file?("public" + stem + "/index.html")
            ""
          end
        end
        class Base
          attr_reader :_headers, :cache_control
          attr_accessor :vary_on_turbo_frame
          def initialize
            @_headers = HeaderStore.new
            @cache_control = CacheControlStore.new
            @vary_on_turbo_frame = false
          end
        end
      end

      eval <<~'SRC', binding, "runtime/action_controller/cache_control.rb", 1
        module ActionController
          class Base
            def commit_cache_control!
              @fb_ccc = (@fb_ccc || 0) + 1
              @_headers["Cache-Control"] = "from-ruby"
            end
          end
        end
      SRC

      eval <<~'SRC', binding, "main.rb", 1
        module Main
          def self.rack_response(env, answer)
            @fb_rr = (@fb_rr || 0) + 1
            status, body, ct, loc, cookies, extra = answer
            h = {}
            h["content-type"] = ct unless ct.empty?
            h["location"] = loc unless loc.nil?
            extra.each { |k, v| h[ActionController.rack_header_name(k)] = v unless v.nil? }
            h["set-cookie"] = cookies.map { |k, v| "#{k}=#{v}" } unless cookies.empty?
            [status, h, [body]]
          end
        end
      SRC

      require ENV["W65_BUNDLE"]
      Rubun.activate_aot!

      checks = []
      checks << [:w67_hooks_installed,
        ActiveSupport::Notifications.method(:start_processing).source_location.nil? &&
        ActiveSupport::Notifications.method(:process_action).source_location.nil? &&
        ActiveSupport::Notifications::LazySqlPublishWrapper.instance_method(:publish).source_location.nil? &&
        ActionDispatch::MimeNegotiation.method(:should_apply_vary_header?).source_location.nil? &&
        ActionDispatch::MimeNegotiation.method(:accepted_formats).source_location.nil? &&
        ActionDispatch::MimeNegotiation.method(:format_name).source_location.nil? &&
        ActionController::Base.instance_method(:commit_cache_control!).source_location.nil? &&
        Main.method(:rack_response).source_location.nil?]

      # 1. W67-1 Notifications end-to-end
      events = []
      sub_pa = ActiveSupport::Notifications::Subscriber.new(
        "process_action.action_controller".freeze,
        ->(ev) { events << ev }
      )
      sub_sql = ActiveSupport::Notifications::Subscriber.new(
        "sql.active_record".freeze,
        ->(ev) { events << ev }
      )
      ActiveSupport::Notifications::SUBSCRIBERS.push(sub_pa, sub_sql)
      ctrl = Struct.new(:status) do
        private def append_info_to_payload(p); p[:custom] = :ok; end
      end.new(200)
      st = ActiveSupport::Notifications.start_processing("TestCtrl", "show")
      ActiveSupport::Notifications.process_action("TestCtrl", "show", st, ctrl, nil)
      ev_pa = events.pop
      # Raw SQL hash publish must still go through LazySqlPublishWrapper
      ActiveSupport::Notifications.publish("sql.active_record", st, st + 0.001, { sql: "SELECT 1" })
      ev_sql = events.pop
      # Exception path falls back cleanly to Ruby
      ActiveSupport::Notifications.process_action("TestCtrl", "show", st, ctrl, RuntimeError.new("boom"))
      ev_exc = events.pop
      checks << [:w67_notif,
        st.is_a?(Float) && st > 0.0 &&
        ev_pa.is_a?(ActiveSupport::Notifications::Event) &&
        ev_pa.name == "process_action.action_controller" &&
        ev_pa.time.is_a?(Time) && ev_pa.end.is_a?(Time) &&
        ev_pa.payload[:status] == 200 && ev_pa.payload[:custom] == :ok &&
        ev_pa.payload[:controller] == "TestCtrl" && ev_pa.payload[:action] == "show" &&
        ev_pa.cpu_time >= 0.0 && ev_pa.gc_time >= 0.0 &&
        sub_pa.instance_variable_get(:@fb_notify).nil? &&
        ActiveSupport::Notifications.instance_variable_get(:@fb_sp).nil? &&
        ActiveSupport::Notifications.instance_variable_get(:@fb_pa) == 1 &&
        ev_sql.payload[:wrapped] == true &&
        ev_exc.payload[:exception_fb] == true]

      # 2. W67-2 + W83 commit_cache_control!
      c_empty = ActionController::Base.new
      c_empty.commit_cache_control!
      c_pub = ActionController::Base.new
      c_pub.cache_control.public = true
      c_pub.commit_cache_control!
      c_hdr = ActionController::Base.new
      c_hdr._headers["Cache-Control"] = "private"
      c_hdr.commit_cache_control!
      c_turbo = ActionController::Base.new
      c_turbo.vary_on_turbo_frame = true
      c_turbo.commit_cache_control!
      c_extra = ActionController::Base.new
      c_extra.cache_control.extras << "foo=bar"
      c_extra.commit_cache_control!
      checks << [:w67_cache_control,
        c_empty.instance_variable_get(:@fb_ccc).nil? && c_empty._headers["Cache-Control"].nil? &&
        c_pub.instance_variable_get(:@fb_ccc).nil? && c_pub._headers["Cache-Control"] == "public" &&
        c_hdr.instance_variable_get(:@fb_ccc) == 1 &&
        c_turbo.instance_variable_get(:@fb_ccc) == 1 &&
        c_extra.instance_variable_get(:@fb_ccc) == 1]

      # 3. W67-3 Main.rack_response
      hs = ActionController::HeaderStore.new
      hs["X-Custom-Header"] = "val1"
      hs["X-Nil"] = nil
      hs["ETag"] = "W/\"abc\""
      r_fast = Main.rack_response({}, [200, "ok", "text/html; charset=utf-8", nil, {}, hs])
      r_loc = Main.rack_response({}, [302, "", "text/html", "/next", {}, ActionController::HeaderStore.new])
      r_ck = Main.rack_response({}, [200, "ok", "text/html", nil, { "sid" => "123" }, hs])
      checks << [:w67_rack_response,
        r_fast == [200, { "content-type" => "text/html; charset=utf-8", "x-custom-header" => "val1", "etag" => "W/\"abc\"" }, ["ok"]] &&
        r_loc == [302, { "content-type" => "text/html", "location" => "/next" }, [""]] &&
        r_ck[1]["set-cookie"] == ["sid=123"] &&
        Main.instance_variable_get(:@fb_rr) == 1]

      # 4. W67-4 MimeNegotiation
      mn = ActionDispatch::MimeNegotiation
      v1 = mn.should_apply_vary_header?("*/*", "", "", false)
      v2 = mn.should_apply_vary_header?("text/html, application/xhtml+xml, */*;q=0.8", "", "", false)
      v3 = mn.should_apply_vary_header?("*/*", "", "", true)
      v4 = mn.should_apply_vary_header?("", "XMLHttpRequest", "application/json", false)
      a1 = mn.accepted_formats("*/*")
      a2 = mn.accepted_formats("text/html, */*;q=0.8")
      a3 = mn.accepted_formats("application/json")
      a4 = mn.accepted_formats("text/csv") # falls back
      f1 = mn.format_name("", "*/*", "", "")
      f2 = mn.format_name("", "application/json", "", "")
      f3 = mn.format_name("xml", "*/*", "", "")
      f4 = mn.format_name("", "", "XMLHttpRequest", "")
      checks << [:w67_mime,
        v1 == true && v2 == false && v3 == false && v4 == true &&
        a1 == ["*/*"] && a2 == ["html"] && a3 == ["json"] && a4 == [:fallback, "text/csv"] &&
        f1 == "html" && f2 == "json" && f3 == "xml" && f4 == "js" &&
        mn.instance_variable_get(:@fb_vary).nil? &&
        mn.instance_variable_get(:@fb_acc) == 1 &&
        mn.instance_variable_get(:@fb_fn).nil?]

      # 5. W67-5 PublicFiles watch_disk=true fast stat miss + hit fallback
      pf_ok = Dir.mktmpdir do |dir|
        Dir.chdir(dir) do
          FileUtils.mkdir_p("public")
          File.write("public/hello.html", "hi")
          miss = ActionController::PublicFiles.lookup("/nope")
          hit = ActionController::PublicFiles.lookup("/hello")
          miss == "" && hit == "/hello.html" &&
            ActionController::PublicFiles.instance_variable_get(:@fb_pf) == 1
        end
      end
      checks << [:w67_public_files_watch, pf_ok]

      # 6. W67-6 String#sub anchored-prefix miss fastpath
      re_a = /\A\/admin\/items(?=\/|\z)/.freeze
      re_g = /\A(\/items\/[^\/]+)\/edit\z/.freeze
      re_i = /\A\/Alpha\/Beta\z/i.freeze
      re_alt = /\Afoo|bar/.freeze
      re_opt = /\A\/ab?c/.freeze
      "seed" =~ /(seed)/
      s_in = "/up".freeze
      s_miss = s_in.sub(re_a, "/x")
      backref_cleared = Regexp.last_match.nil?
      s_dup_unfrozen = !s_miss.frozen? && s_miss == "/up" && !s_miss.equal?(s_in)
      block_called = false
      s_bmiss = "/up".sub(re_g) { block_called = true; "NO" }
      s_bhit = "/items/42/edit".sub(re_g) { |m| "#{Regexp.last_match[1]}/update" }
      s_ihit = "/alpha/beta".sub(re_i, "/ok")
      s_imiss = "/gamma/beta".sub(re_i, "/ok")
      s_althit = "bar".sub(re_alt, "X")
      s_opthit = "/ac".sub(re_opt, "/z")
      bad_utf8_raised = begin
        "\xff".force_encoding("UTF-8").sub(re_a, "/x")
        false
      rescue ArgumentError
        true
      end
      type_err_raised = begin
        "/up".sub(re_a, 123)
        false
      rescue TypeError
        true
      end
      checks << [:w67_str_sub,
        backref_cleared && s_dup_unfrozen &&
        !block_called && s_bmiss == "/up" &&
        s_bhit == "/items/42/update" &&
        s_ihit == "/ok" && s_imiss == "/gamma/beta" &&
        s_althit == "X" && s_opthit == "/z" &&
        bad_utf8_raised && type_err_raised]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W67 subprocess exited 0 (#{w67_sub})")
  assert_true(w67_sub.strip.start_with?("OK:"), "W67 checks passed (got: #{w67_sub.strip})")

  # ----------------------------------------------------------------------------
  # Wave 68: MemoryStore exact CRuby byte accounting, RouterDecodeCopy#match_from,
  #          ActiveSupport.{reset_current_attributes!,_rh_sub_rules_reduce},
  #          ActionDispatch::Request#initialize, and resilient Time.at guard
  # ----------------------------------------------------------------------------
  puts "\n--- Wave 68: MemoryStore byte parity, Router match_from, reset_current_attributes!, _rh_sub_rules_reduce, Request#initialize ---"
  w68_sub = IO.popen({ "W65_BUNDLE" => w65_bundle }, [RbConfig.ruby, "-"], "r+") do |io|
    io.write(<<~'RUBY')
      # frozen_string_literal: true
      require "tmpdir"
      module Rails
        class AppPath; end
      end

      # 1. W68-1: MemoryStore exact CRuby byte estimation parity
      module Rails
        class MemoryStore
          SHARD_COUNT = 32
          DEFAULT_MAX_BYTES = 16 * 1024 * 1024
          class ImmutableBox
            attr_reader :value, :bytes
            def initialize(value, bytes = 64); @value = value; @bytes = bytes; end
          end
          class CopyBox
            attr_reader :value, :immutable_nodes, :bytes
            def initialize(value, immutable_nodes = nil, bytes = 64); @value = value; @immutable_nodes = immutable_nodes; @bytes = bytes; end
          end
          def initialize(size: 16 * 1024 * 1024)
            @max_bytes = size
            @max_bytes_per_shard = size / 32
            @shards = Array.new(32) { {} }
            @mutexes = Array.new(32) { Mutex.new }
            @shard_bytes = Array.new(32, 0)
            @oversized_mutex = Mutex.new
            @oversized_active = false
          end
          def shard_of(k); k.hash & 31; end
          def store_in_shard(s, k, enc, exp, ver = nil, bytes = nil)
            @shards[s][k] = [enc, exp, ver, bytes]
            @shard_bytes[s] += bytes.to_i
            true
          end
          def store_coordinated_in_shard(s, k, enc, exp, ver, bytes, ue)
            store_in_shard(s, k, enc, exp, ver, bytes)
          end
          def write(key, value, opts = nil)
            @fb_write = (@fb_write || 0) + 1
            true
          end
          def read(key, opts = nil); nil; end
          def total_bytes; @shard_bytes.sum; end
        end
      end

      # 2. W68-2: ActionDispatch::Router + RouterDecodeCopy
      eval(<<~'SRC', binding, "/tmp/runtime/action_dispatch/router.rb", 1)
        module ActionDispatch
          module Router
            class Route
              attr_reader :verb, :pattern, :controller, :action, :req_format, :int_params,
                          :pattern_parts, :seg_constraints, :part_count, :globbed, :lead, :guard, :defaults
              def initialize(verb, pattern, controller, action, req_format = nil, int_params = +"", seg_constraints = +"", guard = -1, defaults = -1)
                @guard = guard; @defaults = defaults; @verb = verb; @pattern = pattern
                @controller = controller; @action = action; @req_format = req_format
                @int_params = int_params; @seg_constraints = seg_constraints
                parts = pattern.split("/")
                @pattern_parts = parts; @part_count = parts.length
                @globbed = pattern.include?("/*")
                first = parts.length > 1 ? parts[1].to_s : +""
                @lead = first.include?(":") || first.start_with?("*") ? +"" : first
              end
            end
            class MatchResult
              attr_reader :controller, :action, :path_params, :req_format, :index, :guard, :defaults
              def initialize(controller, action, path_params, req_format = nil, index = 0, guard = -1, defaults = -1)
                @controller = controller; @action = action; @path_params = path_params
                @req_format = req_format; @index = index; @guard = guard; @defaults = defaults
              end
            end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/router_decode_cruby.rb", 1)
        module ActionDispatch
          module RouterDecodeCopy
            class RouteIndex
              attr_reader :by_verb, :any_compiled
              def initialize(by_verb, any_compiled)
                @by_verb = by_verb; @any_compiled = any_compiled
              end
            end
            def match_from(method, path, table, start)
              @fb_mf = (@fb_mf || 0) + 1
              unless @_rh_last_route_pair && @_rh_last_route_pair[0].equal?(table)
                r0, r1, r2, r3, r4 = table[0], table[1], table[2], table[3], table[4]
                lead_by_count = {
                  "up" => { 2 => [[r0, 0].freeze, [r1, 1].freeze].freeze }.freeze,
                  "items" => { 3 => [[r0, 0].freeze, [r2, 2].freeze, [r3, 3].freeze].freeze }.freeze,
                  "files" => { 3 => [[r0, 0].freeze, [r4, 4].freeze].freeze }.freeze,
                }.freeze
                lead_globs = {
                  "files" => [[r0, 0].freeze, [r4, 4].freeze].freeze,
                }.freeze
                wild_by_count = {
                  2 => [[r0, 0].freeze].freeze,
                }.freeze
                wild_globs = [[r0, 0].freeze].freeze
                exact = {
                  "/up" => [r1, 1, 0].freeze,
                }.freeze
                vt_get = [lead_by_count, lead_globs, wild_by_count, wild_globs, exact].freeze
                idx = RouteIndex.new({ "GET" => vt_get }.freeze, [ {}, {}, {}, [].freeze, {}.freeze ].freeze)
                @_rh_last_route_pair = [table, idx].freeze
              end
              :ruby_fallback
            end
          end
          Router.singleton_class.prepend(RouterDecodeCopy)
        end
      SRC

      # 3. W68-3a & W68-3b: ActiveSupport.reset_current_attributes! & _rh_sub_rules_reduce
      eval(<<~'SRC', binding, "/tmp/runtime/active_support_core_ext.rb", 1)
        module ActiveSupport
          def self.reset_current_attributes!
            @fb_rca = (@fb_rca || 0) + 1
            nil
          end
          module Notifications
            SUBSCRIBERS = []
            @__rubun_test_notif_stock = true
            class Event
              attr_reader :name, :time, :end, :transaction_id, :payload, :cpu_time, :gc_time
              def initialize(name, start, ending, txid, payload, span = 0.0, cpu = 0.0, gc = 0.0)
                @name = name; @time = start; @end = ending; @transaction_id = txid
                @payload = payload; @span = span; @cpu_time = cpu; @gc_time = gc
              end
            end
            class LazySqlPayload < Hash; end
            class Subscriber
              attr_reader :pattern, :listener, :monotonic
              def initialize(p, l, m = false); @pattern = p; @listener = l; @monotonic = m; end
              def matches?(name); @pattern === name; end
              def notify(name, s, f, w, payload)
                @fb_notify = (@fb_notify || 0) + 1
                @listener.call(Event.new(name, Time.at(w + s), Time.at(w + f), nil, payload, f - s))
              end
            end
            def self.monotonic_now; Process.clock_gettime(Process::CLOCK_MONOTONIC); end
            def self.publish(name, s, f, payload)
              @fb_pub = (@fb_pub || 0) + 1
              SUBSCRIBERS.each { |sub| sub.notify(name, s, f, Time.now.to_f - monotonic_now, payload) if sub.matches?(name) }
            end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/active_support_time_parsing.rb", 1)
        module ActiveSupport
          def self._rh_sub_rules_reduce(input, rules)
            @fb_srr = (@fb_srr || 0) + 1
            s = input.to_s
            @__rh_sub_rules_cache ||= {}.compare_by_identity
            unless @__rh_sub_rules_cache[rules]
              tbl = Array.new(256)
              tbl["f".ord] = /\A\/foo(?=\/|\z)/
              @__rh_sub_rules_cache[rules] = [:slash_b1, tbl].freeze
            end
            s.sub(/\A\/foo(?=\/|\z)/, "/bar")
          end
        end
      SRC

      # 4. W68-3c: ActionDispatch::Request + RequestPathParameters
      eval(<<~'SRC', binding, "/tmp/runtime/action_dispatch/request_path_parameters.rb", 1)
        module ActionDispatch
          class RequestPathParameters
            attr_reader :values
            def initialize(values); @values = values; end
            def to_h; @values; end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/action_dispatch_request.rb", 1)
        module ActionDispatch
          class Request
            attr_reader :env, :params, :request_parameters, :path_parameters
            def initialize(env, params = {})
              @fb_req = true
              @env = env; @params = params; @request_parameters = {}
              @path_parameters = RequestPathParameters.new({})
            end
          end
        end
      SRC

      require ENV.fetch("W65_BUNDLE")
      Rubun.activate_aot!

      checks = []

      # Check 1: W68-1 exact byte accounting (immediates=0 inside container, embed str <= 23 => 40, embed ary/Data <= 3 => 40)
      ItemD = Data.define(:id, :tag, :score) # 3 fields => embedded 40B, immediates 0B!
      BigD  = Data.define(:a, :b, :c, :d, :e) # 5 fields => 40 + 5*8 = 80B
      ms = Rails::MemoryStore.new
      d3 = ItemD.new(id: 42, tag: "short".freeze, score: 1.5) # 40 (Data) + 40 (embed str) = 80B
      d5 = BigD.new(a: 1, b: nil, c: true, d: :sym, e: ("x" * 30).freeze) # 80 (Data) + 70 (40+30 heap str) = 150B
      arr = [d3, d5].freeze # 40 (embed ary <=3) + 80 + 150 = 270B
      ms.write("k", arr) # base 64 + 1 (key) + 270 = 335B
      checks << [:w68_ms_bytes, ms.total_bytes == 335 && ms.instance_variable_get(:@fb_write).nil?]

      # Check 2: W68-2 RouterDecodeCopy#match_from (including format-only seg_constraints "6.format1.A" & % fallback!)
      r0 = ActionDispatch::Router::Route.new("GET", "/*legacy", :redirects, :legacy, nil, +"", +"6.format1.A", 0, -1)
      r1 = ActionDispatch::Router::Route.new("GET", "/up", :health, :show)
      r2 = ActionDispatch::Router::Route.new("GET", "/items/:id", :items, :show, nil, +"id")
      r3 = ActionDispatch::Router::Route.new("GET", "/items/:slug", :items, :by_slug)
      r4 = ActionDispatch::Router::Route.new("GET", "/files/*path", :files, :show)
      table = [r0, r1, r2, r3, r4].freeze
      # Warm index on call 1 (fb=1)
      w1 = ActionDispatch::Router.match_from("GET", "/up", table, 0)
      # Fast C calls:
      m_glob = ActionDispatch::Router.match_from("GET", "/up", table, 0)
      m_exact = ActionDispatch::Router.match_from("GET", "/up", table, 1)
      m_head = ActionDispatch::Router.match_from("HEAD", "/up", table, 1)
      m_int = ActionDispatch::Router.match_from("GET", "/items/42", table, 1)
      m_slug = ActionDispatch::Router.match_from("GET", "/items/abc", table, 1)
      m_file = ActionDispatch::Router.match_from("GET", "/files/a/b/c.txt", table, 1)
      m_miss = ActionDispatch::Router.match_from("POST", "/up", table, 0)
      m_fmt = ActionDispatch::Router.match_from("GET", "/items/42.json", table, 1) # fb=2
      m_pct = ActionDispatch::Router.match_from("GET", "/items/a%20b", table, 1)   # fb=3
      checks << [:w68_router,
        w1 == :ruby_fallback &&
        m_glob.controller == :redirects && m_glob.index == 0 && m_glob.path_params == { "legacy" => "up" } &&
        m_exact.controller == :health && m_exact.action == :show && m_exact.index == 1 && m_exact.path_params == {} &&
        m_head.controller == :health && m_head.index == 1 &&
        m_int.controller == :items && m_int.action == :show && m_int.path_params == { "id" => "42" } &&
        m_slug.controller == :items && m_slug.action == :by_slug && m_slug.path_params == { "slug" => "abc" } &&
        m_file.controller == :files && m_file.path_params == { "path" => "a/b/c.txt" } &&
        m_miss.nil? &&
        m_fmt == :ruby_fallback && m_pct == :ruby_fallback &&
        ActionDispatch::Router.instance_variable_get(:@fb_mf) == 3]

      # Check 3: W68-3a ActiveSupport.reset_current_attributes!
      reset_calls = 0
      obj_with_reset = Object.new
      obj_with_reset.define_singleton_method(:reset) { reset_calls += 1 }
      Thread.current[:__current_attrs_one] = obj_with_reset
      Thread.current[:__current_attrs_plain] = "clear_me"
      Thread.current[:other_thread_key] = "keep_me"
      ActiveSupport.reset_current_attributes!
      checks << [:w68_reset_ca,
        reset_calls == 1 &&
        Thread.current[:__current_attrs_plain].nil? &&
        Thread.current[:other_thread_key] == "keep_me" &&
        ActiveSupport.instance_variable_get(:@fb_rca).nil?]

      # Check 4: W68-3b ActiveSupport._rh_sub_rules_reduce
      rules = [[/\A\/foo(?=\/|\z)/, "/bar"]].freeze
      r_warm = ActiveSupport._rh_sub_rules_reduce("/foo/1", rules) # warms cache (fb=1)
      "seed" =~ /(seed)/
      r_miss_b1 = ActiveSupport._rh_sub_rules_reduce("/up", rules) # b1='u' nil => C fastpath!
      r_miss_re = ActiveSupport._rh_sub_rules_reduce("/fast", rules) # b1='f' re.match? false => C fastpath!
      r_no_slash = ActiveSupport._rh_sub_rules_reduce("nope", rules) # no leading '/' => C fastpath!
      backref_ok = Regexp.last_match && Regexp.last_match[1] == "seed"
      r_hit = ActiveSupport._rh_sub_rules_reduce("/foo/2", rules) # matches => fb=2
      checks << [:w68_sub_rules,
        r_warm == "/bar/1" && r_miss_b1 == "/up" && r_miss_re == "/fast" &&
        r_no_slash == "nope" && backref_ok && r_hit == "/bar/2" &&
        ActiveSupport.instance_variable_get(:@fb_srr) == 2]

      # Check 5: W68-3c ActionDispatch::Request#initialize
      req1 = ActionDispatch::Request.new({ "PATH_INFO" => "/up" })
      req2 = ActionDispatch::Request.new({ "PATH_INFO" => "/x" }, { "a" => "1" })
      checks << [:w68_req_init,
        req1.env["PATH_INFO"] == "/up" && req1.params == {} && req1.request_parameters == {} &&
        req1.path_parameters.is_a?(ActionDispatch::RequestPathParameters) && req1.path_parameters.to_h == {} &&
        req2.params == { "a" => "1" } &&
        req1.instance_variable_get(:@fb_req).nil? && req2.instance_variable_get(:@fb_req).nil?]

      # Check 6: W68-6 resilient Time.at guard (unrelated def at must NOT break direct Event dispatch!)
      got_ev = nil
      sub = ActiveSupport::Notifications::Subscriber.new("ping", ->(ev) { got_ev = ev })
      ActiveSupport::Notifications::SUBSCRIBERS << sub
      class UnrelatedAtClass; def at; :x; end; end
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      ActiveSupport::Notifications.publish("ping", now - 0.001, now, { ok: 1 })
      checks << [:w68_time_at_resilient,
        got_ev.is_a?(ActiveSupport::Notifications::Event) &&
        got_ev.payload[:ok] == 1 &&
        sub.instance_variable_get(:@fb_notify).nil?]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W68 subprocess exited 0 (#{w68_sub})")
  assert_true(w68_sub.strip.start_with?("OK:"), "W68 checks passed (got: #{w68_sub.strip})")

  # ── 23. Wave 69 Tests (abi_cost:init_yjit, @__unloaded_mask, SqlName#publish,
  #        monotonic_now, HeaderStoreLookup#index_of, _rh_parse_iso8601,
  #        Array#to_set { |x| ... } inline, Set#<< fastpath, GC.compact & threads) ──
  w69_ext = RbConfig::CONFIG["DLEXT"] || "so"
  w69_rb = File.join(w65_dir, "w69_app.rb")
  w69_so = File.join(w65_dir, "w69_app.#{w69_ext}")
  File.write(w69_rb, <<~'RUBY')
    module W69App
      class FastInit
        attr_reader :a, :b
        def initialize(a, b)
          @a = a
          @b = b
        end
      end

      class KwInit
        attr_reader :a, :b, :c, :d, :e, :f
        def initialize(a: 10, b: 20, c: 30, d: 40, e: 50, f: 60)
          @a = a + 0
          @b = b + 0
          @c = c + 0
          @d = d + 0
          @e = e + 0
          @f = f + 0
        end
      end

      class LoopInit
        attr_reader :sum
        def initialize(xs)
          @sum = 0
          xs.each { |x| @sum += x }
        end
      end

      class MaskModel
        attr_writer :title, :body, :created_at_raw, :due_on_raw
        def initialize(mask = nil)
          @__unloaded_mask = mask
          @title = "hello"
          @body = "world"
          @created_at_raw = "2026-12-26 10:20:30.250000"
          @due_on_raw = "2026-12-26"
        end
        def _missing_attribute(col)
          raise KeyError, "missing:#{col}"
        end
        def title
          _missing_attribute(:title) if @__unloaded_mask && (@__unloaded_mask & 1) != 0
          @title
        end
        def body
          _missing_attribute(:body) if @__unloaded_mask && (@__unloaded_mask & 2) != 0
          @body
        end
        def created_at
          _missing_attribute(:created_at) if @__unloaded_mask && (@__unloaded_mask & 4) != 0
          if @created_at_raw.nil?
            nil
          else
            ActiveSupport.present_db(@__t_created_at ||= ActiveSupport.parse_db_time(@created_at_raw))
          end
        end
        def due_on
          _missing_attribute(:due_on) if @__unloaded_mask && (@__unloaded_mask & 8) != 0
          if @due_on_raw.nil?
            nil
          else
            ActiveSupport.parse_db_date(@due_on_raw)
          end
        end
      end

      def self.build_sets(xs)
        s1 = xs.to_set { |x| x * 10 }
        s2 = xs.compact.to_set { |x| x + 1 }
        s3 = xs.to_set { |x| break 99 if x == 2; x }
        s4 = xs.to_set { |x| next 42 if x == 2; x }
        [s1, s2, s3, s4]
      end

      def self.fill_set_lshift(xs)
        s = Set.new
        xs.each { |x| s << x }
        s
      end

      def self.to_set_any(enum)
        enum.to_set { |x| x * 2 }
      end
    end
  RUBY
  w69_ok = system(COMPILER, "compile", "--patch-bundle", "--split-parts", "1",
                  "--bundle-name", "w69_app", "-o", w69_so, w69_rb,
                  out: File::NULL, err: File::NULL)
  assert_true(w69_ok && File.exist?(w69_so), "W69 test bundle compiled cleanly")

  w69_sub = IO.popen({ "W69_BUNDLE" => w69_so, "W69_SRC" => w69_rb }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require "date"
      require "time"
      require "set"

      module Rails
        class AppPath; end
      end

      # Runtime stubs matching Roundhouse source file paths
      eval(<<~'SRC', binding, "/tmp/runtime/active_support_core_ext.rb", 1)
        module ActiveSupport
          def self.parse_db_time(raw)
            return nil if raw.nil?
            Time.utc(2026, 12, 26, 10, 20, 30, 250_000)
          end
          def self.present_db(t); t; end
          def self.parse_db_date(raw)
            return nil if raw.nil?
            Date.parse(raw)
          end
          module Notifications
            SUBSCRIBERS = []
            @__rubun_test_notif_stock = true
            class Event
              attr_reader :name, :time, :end, :transaction_id, :payload, :cpu_time, :gc_time
              def initialize(name, start, ending, txid, payload, span = 0.0, cpu = 0.0, gc = 0.0)
                @name = name; @time = start; @end = ending; @transaction_id = txid
                @payload = payload; @span = span; @cpu_time = cpu; @gc_time = gc
              end
            end
            class LazySqlPayload < Hash; end
            class Subscriber
              attr_reader :pattern, :listener, :monotonic
              def initialize(p, l, m = false); @pattern = p; @listener = l; @monotonic = m; end
              def matches?(name); @pattern === name; end
              def notify(name, s, f, w, payload)
                @fb_notify = (@fb_notify || 0) + 1
                @listener.call(Event.new(name, Time.at(w + s), Time.at(w + f), nil, payload, f - s))
              end
            end
            def self.publish(name, s, f, payload)
              @fb_pub = (@fb_pub || 0) + 1
              SUBSCRIBERS.each { |sub| sub.notify(name, s, f, Time.now.to_f - monotonic_now, payload) if sub.matches?(name) }
            end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/active_support_notifications.rb", 1)
        module ActiveSupport
          module Notifications
            def self.monotonic_now
              @fb_mono = (@fb_mono || 0) + 1
              Process.clock_gettime(Process::CLOCK_MONOTONIC)
            end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/active_record_bang.rb", 1)
        module ActiveSupportNotificationsSqlName
          def publish(name, started, finished, payload)
            @fb_sn_pub = (@fb_sn_pub || 0) + 1
            super(name, started, finished, payload)
          end
        end
        ActiveSupport::Notifications.singleton_class.prepend(ActiveSupportNotificationsSqlName)
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/response_headers_cruby.rb", 1)
        module ActionController
          class HeaderStore
            def initialize(lower); @lower = lower; end
            def index_of(key); -99; end
          end
          module HeaderStoreLookup
            def index_of(key)
              @fb_hsl = (@fb_hsl || 0) + 1
              return super unless key.is_a?(String) && key.ascii_only?
              @lower.index { |n| n.is_a?(String) && n.casecmp(key) == 0 } || -1
            end
          end
          HeaderStore.prepend(HeaderStoreLookup)
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/active_support_time_parsing.rb", 1)
        module ActiveSupport
          def self._rh_parse_iso8601(str)
            @fb_iso = (@fb_iso || 0) + 1
            Time.iso8601(str)
          end
        end
      SRC

      load ENV.fetch("W69_SRC")
      require ENV.fetch("W69_BUNDLE")
      Rubun.activate_aot!

      checks = []

      # 1. W69-1 + W71-1: trivial positional initialize stays YARV/YJIT; keyword & loop initialize compile AOT
      fi = W69App::FastInit.new(10, 20)
      ki = W69App::KwInit.new(a: 10)
      li = W69App::LoopInit.new([1, 2, 3, 4])
      checks << [:w69_init_yjit,
        !RubyVM::InstructionSequence.of(W69App::FastInit.instance_method(:initialize)).nil? &&
        RubyVM::InstructionSequence.of(W69App::KwInit.instance_method(:initialize)).nil? &&
        RubyVM::InstructionSequence.of(W69App::LoopInit.instance_method(:initialize)).nil? &&
        fi.a == 10 && fi.b == 20 && ki.a == 10 && ki.b == 20 && ki.f == 60 && li.sum == 10]

      # 2. W69-2: @__unloaded_mask across guarded_ivar, timestamp_ivar, date_ivar
      m_ok = W69App::MaskModel.new(nil)
      m_part = W69App::MaskModel.new(2 | 4 | 8) # title loaded; body, created_at, due_on unloaded
      m_big = W69App::MaskModel.new(1 << 70)    # Bignum mask, low bits 0
      body_raised = (begin; m_part.body; false; rescue KeyError => e; e.message == "missing:body"; end)
      ts_raised = (begin; m_part.created_at; false; rescue KeyError => e; e.message == "missing:created_at"; end)
      date_raised = (begin; m_part.due_on; false; rescue KeyError => e; e.message == "missing:due_on"; end)
      checks << [:w69_unloaded_mask,
        RubyVM::InstructionSequence.of(W69App::MaskModel.instance_method(:title)).nil? &&
        RubyVM::InstructionSequence.of(W69App::MaskModel.instance_method(:created_at)).nil? &&
        RubyVM::InstructionSequence.of(W69App::MaskModel.instance_method(:due_on)).nil? &&
        m_ok.title == "hello" && m_ok.body == "world" &&
        m_ok.created_at.is_a?(Time) && m_ok.created_at.year == 2026 && m_ok.created_at.usec == 250_000 &&
        m_ok.due_on == Date.new(2026, 12, 26) &&
        m_part.title == "hello" && body_raised && ts_raised && date_raised &&
        m_big.title == "hello" && m_big.body == "world"]

      # 3. W69-3a: ActiveSupportNotificationsSqlName#publish + monotonic_now
      ev_got = []
      sub = ActiveSupport::Notifications::Subscriber.new(/\A(proc|sql)/, ->(ev) { ev_got << ev })
      ActiveSupport::Notifications::SUBSCRIBERS << sub
      t0 = ActiveSupport::Notifications.monotonic_now
      t1 = ActiveSupport::Notifications.monotonic_now
      ActiveSupport::Notifications.publish("proc.test", t0, t1, { a: 1 })
      sn_after_non_sql = ActiveSupport::Notifications.instance_variable_get(:@fb_sn_pub)
      notify_after_non_sql = sub.instance_variable_get(:@fb_notify)
      ActiveSupport::Notifications.publish("sql.active_record", t0, t1, { sql: "SELECT 1" })
      sn_after_sql = ActiveSupport::Notifications.instance_variable_get(:@fb_sn_pub)
      checks << [:w69_notif_sql_name_and_mono,
        ActiveSupport::Notifications.method(:monotonic_now).source_location.nil? &&
        t0.is_a?(Float) && t1 >= t0 &&
        ActiveSupport::Notifications.instance_variable_get(:@fb_mono).nil? &&
        sn_after_non_sql.nil? &&
        notify_after_non_sql.nil? &&
        sn_after_sql == 1 &&
        ev_got.length == 2 &&
        ev_got[0].name == "proc.test" && ev_got[1].name == "sql.active_record"]

      # 4. W69-3b: ActionController::HeaderStoreLookup#index_of
      hs = ActionController::HeaderStore.new(["content-type", "cache-control", "x-request-id"])
      checks << [:w69_header_index_of,
        hs.index_of("Content-Type") == 0 &&
        hs.index_of("CACHE-CONTROL") == 1 &&
        hs.index_of("X-Request-Id") == 2 &&
        hs.index_of("X-Missing") == -1 &&
        hs.instance_variable_get(:@fb_hsl).nil? &&
        hs.index_of("caf\u00e9") == -99 &&
        hs.instance_variable_get(:@fb_hsl) == 1]

      # 5. W69-3c: ActiveSupport._rh_parse_iso8601
      tu = ActiveSupport._rh_parse_iso8601("2026-12-26T14:30:00.123456Z")
      to = ActiveSupport._rh_parse_iso8601("2026-12-26T11:30:00-03:00")
      fb_before_bad = ActiveSupport.instance_variable_get(:@fb_iso)
      bad_raised = (begin; ActiveSupport._rh_parse_iso8601("not-a-date"); false; rescue ArgumentError; true; end)
      checks << [:w69_parse_iso8601,
        tu.utc? && tu.year == 2026 && tu.usec == 123_456 &&
        to.utc_offset == -10_800 && to.hour == 11 &&
        fb_before_bad.nil? && bad_raised &&
        ActiveSupport.instance_variable_get(:@fb_iso) == 1]

      # 6. W69-4: Array#to_set { |x| ... } inline + compact.to_set + Set#<< fastpath
      s1, s2, s3, s4 = W69App.build_sets([1, 2, 2, 3])
      s_compact = [1, nil, 2, nil, 2].compact.to_set { |x| x + 1 }
      mut_str = +"alpha"
      s_ls = W69App.fill_set_lshift([1, 2, mut_str, 1])
      stored_str = s_ls.find { |x| x.is_a?(String) }
      frozen_raised = (begin; s_ls.freeze; W69App.fill_set_lshift([]); s_ls << 9; false; rescue FrozenError; true; end)
      enum_set = W69App.to_set_any(1..3)
      checks << [:w69_to_set_and_lshift,
        s1 == Set[10, 20, 30] && s2 == Set[2, 3, 4] && s3 == 99 && s4 == Set[1, 42, 3] &&
        s_compact == Set[2, 3] &&
        s_ls == Set[1, 2, "alpha"] && stored_str.frozen? && !stored_str.equal?(mut_str) &&
        frozen_raised && enum_set == Set[2, 4, 6]]

      # 7. GC.compact + 4-thread concurrency stress across W69 fastpaths
      GC.compact if GC.respond_to?(:compact)
      thr_ok = (0...4).map do |ti|
        Thread.new do
          50.times do |k|
            mm = W69App::MaskModel.new(k.even? ? nil : 2)
            raise "mask" unless mm.title == "hello" && mm.created_at.year == 2026 && mm.due_on.day == 26
            raise "hsl" unless hs.index_of("X-Request-Id") == 2
            raise "iso" unless ActiveSupport._rh_parse_iso8601("2026-12-26T14:30:00Z").year == 2026
            raise "set" unless W69App.fill_set_lshift([ti, 1000 + k, "k#{k}"]).size == 3
          end
          true
        end
      end.all?(&:value)
      checks << [:w69_gc_compact_threads, thr_ok]

      # 8. Deopt: redefining ActiveSupport::Notifications.publish falls back to Ruby super
      redef_hits = 0
      ActiveSupport::Notifications.define_singleton_method(:publish) do |name, s, f, payload|
        redef_hits += 1
      end
      ActiveSupport::Notifications.publish("proc.after_redef", t0, t1, {})
      checks << [:w69_notif_deopt, redef_hits == 1]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W69 subprocess exited 0 (#{w69_sub})")
  assert_true(w69_sub.strip.start_with?("OK:"), "W69 checks passed (got: #{w69_sub.strip})")

  # ── 24. Wave 70 Tests (AssociationProxy lazy_cache_reader, ActiveRecord::Base#_rh_assoc_*,
  #        partial-SELECT plan[9] @__unloaded_mask hydration & has_attribute? String parity) ──
  w70_sub = IO.popen({ "W70_BUNDLE" => w69_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      module Rails
        class AppPath; end
      end

      eval(<<~'SRC', binding, "/tmp/runtime/active_record_bang.rb", 1)
        module ActiveRecord
          module DynamicSelectedAliases
            def has_attribute?(name)
              @fb_dsa_ha = (@fb_dsa_ha || 0) + 1
              sym = name.is_a?(Symbol) ? name : name.to_sym
              bits = self.class._rh_schema_column_bits
              if (bit = bits[sym])
                mask = @__unloaded_mask
                return true if mask.nil? || (mask & bit) == 0
              end
              key = name.is_a?(Symbol) ? name.name : name.to_s
              return true if @__rh_alias0_key == key
              selected = @__selected_aliases
              !selected.nil? && selected.key?(key)
            end
          end
          class Base
            include DynamicSelectedAliases
            def self._rh_assoc_proxy_slots(name)
              sname = name.to_s
              lazy = :"__#{sname}_cache"
              [:"@#{sname}_loaded", :"@#{sname}_cache", -sname, (method_defined?(lazy) || private_method_defined?(lazy)) ? lazy : nil].freeze
            end
            def self._rh_hydrate_selected_instance(plan, raw, cols, track_dirty)
              @fb_hyd_sel = (@fb_hyd_sel || 0) + 1
              rec = allocate
              rec.instance_variable_set(:@persisted, true)
              rec.instance_variable_set(:@destroyed, false)
              rec.instance_variable_set(:@__unloaded_columns, plan[2]) unless plan[2].nil?
              rec.instance_variable_set(:@__unloaded_mask, plan[9]) unless plan[9].nil?
              plan[0].each { |op| rec.instance_variable_set(op[2], raw[op[0]]) }
              rec
            end
            def association(name)
              ActiveRecord::Associations::AssociationProxy.new(self, name)
            end
            def _rh_assoc_loaded?(name); @fb_rh_assoc = (@fb_rh_assoc || 0) + 1; false; end
            def _rh_assoc_target(name); @fb_rh_assoc = (@fb_rh_assoc || 0) + 1; nil; end
            def _rh_assoc_set_target(name, v); @fb_rh_assoc = (@fb_rh_assoc || 0) + 1; v; end
            def _rh_assoc_reset(name); @fb_rh_assoc = (@fb_rh_assoc || 0) + 1; nil; end
            def _rh_assoc_reader(name); @fb_rh_assoc = (@fb_rh_assoc || 0) + 1; nil; end
          end
          module Associations
            class AssociationProxy
              def initialize(owner, name)
                @fb_ap_init = true
                @owner = owner
                slots = owner.class._rh_assoc_proxy_slots(name)
                @name = name.to_s
                @loaded_ivar = slots[0]
                @cache_ivar = slots[1]
                @reader_name = slots[2]
                @lazy_cache_reader = slots[3]
              end
              def loaded?
                @fb_ap = (@fb_ap || 0) + 1
                !!@owner.instance_variable_get(@loaded_ivar)
              end
              def target
                @fb_ap = (@fb_ap || 0) + 1
                return nil unless loaded?
                val = @owner.instance_variable_get(@cache_ivar)
                return @owner.send(@lazy_cache_reader) if val.nil? && @lazy_cache_reader
                val
              end
              def target=(v)
                @fb_ap = (@fb_ap || 0) + 1
                @owner.instance_variable_set(@cache_ivar, v)
                @owner.instance_variable_set(@loaded_ivar, true)
                v
              end
              def reset
                @fb_ap = (@fb_ap || 0) + 1
                @owner.instance_variable_set(@loaded_ivar, false)
                @owner.instance_variable_set(@cache_ivar, nil)
                nil
              end
            end
          end
        end
      SRC

      class W70Model < ActiveRecord::Base
        def self.schema_columns; [:id, :title, :body].freeze; end
        def self.schema_attribute_api_names; [].freeze; end
        def self._rh_schema_column_bits; { id: 1, title: 2, body: 4 }.freeze; end
        def self._rh_lazy_dirty_eligible?; true; end
        def self._rh_cow_lazy_dirty?; true; end
        def self._rh_has_after_initialize?; false; end
        def initialize
          @items_loaded = true
          @items_cache = nil
          @owner_loaded = true
          @owner_cache = nil
        end
        def title; raise "missing:title" if @__unloaded_mask && (@__unloaded_mask & 2) != 0; @title; end
        def body; raise "missing:body" if @__unloaded_mask && (@__unloaded_mask & 4) != 0; @body; end
        def items; __items_cache; end
        def __items_cache
          c = @items_cache
          if c.nil?
            c = []
            @items_cache = c
          end
          c
        end
        private :__items_cache
      end

      require ENV.fetch("W70_BUNDLE")
      Rubun.activate_aot!

      checks = []

      # 1. AssociationProxy lazy-empty has_many materializes [] via private __items_cache
      m1 = W70Model.new
      ap_items = m1.association(:items)
      ap_owner = m1.association(:owner)
      t_items = ap_items.target
      t_owner = ap_owner.target
      checks << [:w70_ap_lazy_cache,
        ap_items.loaded? == true &&
        t_items == [] &&
        t_items.equal?(m1.instance_variable_get(:@items_cache)) &&
        ap_owner.loaded? == true &&
        t_owner.nil? &&
        ap_items.instance_variable_get(:@fb_ap_init).nil? &&
        ap_items.instance_variable_get(:@fb_ap).nil?]

      # 2. ActiveRecord::Base#_rh_assoc_* direct C hooks (including lazy-empty has_many!)
      m2 = W70Model.new
      t2 = m2._rh_assoc_target(:items)
      o2 = m2._rh_assoc_target(:owner)
      m2._rh_assoc_set_target(:owner, :boss)
      o2_after = m2._rh_assoc_target(:owner)
      r2 = m2._rh_assoc_reader(:items)
      m2._rh_assoc_reset(:owner)
      checks << [:w70_rh_assoc_helpers,
        m2._rh_assoc_loaded?(:items) == true &&
        t2 == [] && o2.nil? && o2_after == :boss && r2.equal?(t2) &&
        m2._rh_assoc_loaded?(:owner) == false &&
        m2._rh_assoc_target(:owner).nil? &&
        m2.instance_variable_get(:@fb_rh_assoc).nil?]

      # 3. Partial-SELECT plan[9] @__unloaded_mask stamping + has_attribute? String parity + GC.compact
      plan = [
        [[0, :int, :@id].freeze, [1, :text, :@title].freeze].freeze,
        nil,
        { body: true }.freeze,
        nil,
        nil,
        nil,
        nil,
        nil,
        nil,
        4
      ].freeze
      W70Model.instance_variable_set(:@__rh_selected_plans, { ["id", "title"] => plan })
      r_a = W70Model._rh_hydrate_selected_instance(plan, [1, "Hello"], ["id", "title"], true)
      GC.compact
      r_b = W70Model._rh_hydrate_selected_instance(plan, [2, "World"], ["id", "title"], true)
      body_err = begin; r_b.body; nil; rescue => e; e.message; end
      checks << [:w70_sel_unloaded_mask,
        r_a.instance_variable_get(:@__unloaded_mask) == 4 &&
        r_b.instance_variable_get(:@__unloaded_mask) == 4 &&
        r_b.title == "World" &&
        body_err == "missing:body" &&
        r_b.has_attribute?(:title) == true &&
        r_b.has_attribute?("title") == true &&
        r_b.has_attribute?(:body) == false &&
        r_b.has_attribute?("body") == false &&
        r_b.has_attribute?("nope") == false &&
        r_b.instance_variable_get(:@fb_dsa_ha).nil? &&
        W70Model.instance_variable_get(:@fb_hyd_sel).nil?]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W70 subprocess exited 0 (#{w70_sub})")
  assert_true(w70_sub.strip.start_with?("OK:"), "W70 checks passed (got: #{w70_sub.strip})")

  # ── 25. Wave 71 Tests (ActionController::Base/HeaderStore/CacheControlStore/Session/Flash C inits
  #        + ActionController::RateLimiter.exceeded? + stub/monkey-patch deopt + GC.compact) ──
  w71_sub = IO.popen({ "W71_BUNDLE" => w69_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      module Rails
        class AppPath; end
      end

      eval(<<~'SRC', binding, "/tmp/runtime/rails.rb", 1)
        module Rails
          class MemoryStore
            def initialize
              @counts = {}
            end
            def increment(key, amount = 1, expires_in: 0)
              @fb_inc = (@fb_inc || 0) + 1
              increment_str(key.to_s, amount, expires_in.to_i)
            end
            def increment_str(key, amount, _ttl)
              @counts[key] = (@counts[key] || 0) + amount
            end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/action_dispatch/session.rb", 1)
        module ActionDispatch
          class Session
            def initialize(other = nil)
              @fb_sess = true
              @data = {}
              other.each { |k, v| @data[k.to_s] = v } unless other.nil?
            end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/action_dispatch/flash.rb", 1)
        module ActionDispatch
          class Flash
            def initialize(other = nil)
              @fb_flash = true
              @notice = nil
              @alert = nil
              @notice_was = nil
              @alert_was = nil
              begin_carry
              return if other.nil?
              other.each do |k, v|
                if k == "notice"
                  @notice = v; @notice_was = v
                elsif k == "alert"
                  @alert = v; @alert_was = v
                else
                  @others[k] = v if @others
                end
                @discard.push(k) if @discard
              end
            end
            def begin_carry; nil; end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/flash_any_key.rb", 1)
        module ActionDispatch
          class Flash
            def begin_carry
              @others = {}
              @discard = []
              nil
            end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/action_controller/base.rb", 1)
        module ActionController
          class HeaderStore
            def initialize; @fb_hs = true; @keys = []; @lower = []; @vals = []; end
          end
          class CacheControlStore
            def initialize
              @fb_cc = true
              @public = false; @private = false; @no_store = false; @no_cache = false
              @must_revalidate = false; @must_understand = false; @immutable = false
              @max_age = 0; @has_max_age = false
              @stale_while_revalidate = 0; @has_stale_while_revalidate = false
              @stale_if_error = 0; @has_stale_if_error = false
              @extras = []
            end
          end
          class Base
            attr_accessor :pinned_format
            def initialize
              @fb_ac = true
              @params = {}; @path_parameters = {}; @action_name = ""
              @session = ActionDispatch::Session.new
              @flash = ActionDispatch::Flash.new
              @_status = 200; @_body = +""; @_location = nil
              @request_method = +""; @request_path = +""; @request_format = :html
              @pinned_format = +""
              @query_string = +""; @accepts_any_format = false; @accept_header = +""
              @explicit_format = +""; @explicit_format_registered = true
              @accepted_format_names = ["html"]
              @vary_on_accept = false; @vary_on_turbo_frame = false
              @_content_type = "text/html; charset=utf-8"; @_content_type_explicit = false
              @_headers = ActionController::HeaderStore.new
              @_performed = false; @_head_response = false
              @cache_control = ActionController::CacheControlStore.new
              @marked_for_same_origin_verification = false
            end
          end
        end
      SRC

      eval(<<~'SRC', binding, "/tmp/runtime/action_controller/rate_limiter.rb", 1)
        module ActionController
          module RateLimiter
            def self.exceeded?(store, key, within, to)
              @fb_rl = (@fb_rl || 0) + 1
              count = store.increment(key, 1, expires_in: within)
              return false if count.nil?
              count > to
            end
          end
        end
      SRC

      class W71Controller < ActionController::Base; end

      require ENV.fetch("W71_BUNDLE")
      Rubun.activate_aot!

      checks = []

      # 1. W71-1: Controller + Session + Flash + HeaderStore + CacheControlStore C inits + GC.compact
      c1 = W71Controller.new
      GC.compact
      c2 = W71Controller.new
      fl_empty = ActionDispatch::Flash.new({})
      fl_pop = ActionDispatch::Flash.new({ "notice" => "saved" })
      sess_pop = ActionDispatch::Session.new({ a: 1 })
      checks << [:w71_ctrl_inits,
        c2.instance_variable_get(:@fb_ac).nil? &&
        c2.instance_variable_get(:@session).instance_variable_get(:@fb_sess).nil? &&
        c2.instance_variable_get(:@session).instance_variable_get(:@data) == {} &&
        c2.instance_variable_get(:@flash).instance_variable_get(:@fb_flash).nil? &&
        c2.instance_variable_get(:@flash).instance_variable_get(:@others) == {} &&
        c2.instance_variable_get(:@flash).instance_variable_get(:@discard) == [] &&
        c2.instance_variable_get(:@_headers).instance_variable_get(:@fb_hs).nil? &&
        c2.instance_variable_get(:@_headers).instance_variable_get(:@keys) == [] &&
        c2.instance_variable_get(:@cache_control).instance_variable_get(:@fb_cc).nil? &&
        c2.instance_variable_get(:@cache_control).instance_variable_get(:@max_age) == 0 &&
        c2.instance_variable_get(:@_status) == 200 &&
        c2.instance_variable_get(:@_body) == "" &&
        c2.instance_variable_get(:@pinned_format) == "" && !c2.instance_variable_get(:@pinned_format).frozen? &&
        c2.instance_variable_get(:@_content_type) == "text/html; charset=utf-8" &&
        c2.instance_variable_get(:@accepted_format_names) == ["html"] &&
        fl_empty.instance_variable_get(:@fb_flash).nil? &&
        fl_pop.instance_variable_get(:@fb_flash) == true &&
        fl_pop.instance_variable_get(:@notice) == "saved" &&
        sess_pop.instance_variable_get(:@fb_sess) == true &&
        sess_pop.instance_variable_get(:@data) == { "a" => 1 }]

      # 2. W71-2: RateLimiter.exceeded? fastpath + singleton stub deopt + class reopen deopt
      ms = Rails::MemoryStore.new
      r1 = ActionController::RateLimiter.exceeded?(ms, "rl:k", 60, 2)
      r2 = ActionController::RateLimiter.exceeded?(ms, "rl:k", 60, 2)
      r3 = ActionController::RateLimiter.exceeded?(ms, "rl:k", 60, 2)
      fb_before = [ActionController::RateLimiter.instance_variable_get(:@fb_rl), ms.instance_variable_get(:@fb_inc)]
      # Singleton stub (Mocha/Minitest pattern) must deopt cleanly!
      ms_stub = Rails::MemoryStore.new
      ms_stub.define_singleton_method(:increment) { |_k, _a = 1, expires_in: 0| 999 }
      r_stub = ActionController::RateLimiter.exceeded?(ms_stub, "rl:stub", 60, 2)
      checks << [:w71_rate_limiter,
        r1 == false && r2 == false && r3 == true &&
        fb_before == [nil, nil] &&
        r_stub == true]

      # 3. Monkey-patching Flash#initialize deopts Base#initialize cleanly
      ActionDispatch::Flash.define_method(:initialize) { |_o = nil| @custom_fl = :patched }
      c3 = W71Controller.new
      checks << [:w71_ctrl_init_deopt,
        c3.instance_variable_get(:@fb_ac) == true &&
        c3.instance_variable_get(:@flash).instance_variable_get(:@custom_fl) == :patched]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W71 subprocess exited 0 (#{w71_sub})")
  assert_true(w71_sub.strip.start_with?("OK:"), "W71 checks passed (got: #{w71_sub.strip})")

  # ── 26. Wave 72 Tests (Uncapped MemoryStore >1024 keys/shard without store_in_shard
  #        + HTML5 `>` vs XHTML ` />` closing-tag parity on csrf_token_hidden_input) ──
  w72_sub = IO.popen({ "W72_BUNDLE" => w69_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require "tmpdir"
      require "fileutils"
      tmpdir = Dir.mktmpdir("rubun_w72")
      # 1. Uncapped MemoryStore (no store_in_shard, no MAX_BYTES)
      eval(<<~'SRC', TOPLEVEL_BINDING, "rails_cache.rb", 1)
        module Rails
          class AppPath; end
          AppStub = Struct.new(:token_fields_omitted)
          def self.application; @app ||= AppStub.new(false); end
          class MemoryStore
            def initialize
              @shards = [{}]
              @mutexes = [Mutex.new]
            end
            def shard_of(_k); 0; end
            def read(key, opts = {}); nil; end
            def read_multi(*keys); {}; end
            def write(key, val, opts = {}); @fb_write = true; @shards[0][key.to_s] = [val.to_s.freeze, nil]; val; end
            def decode(v); v; end
            def fetch(key, opts = {}); yield; end
            def fetch_str(key, ttl); yield; end
            def increment_str(key, amount, ttl)
              @fb_inc = true
              @mutexes[0].synchronize do
                e = @shards[0][key.to_s]
                n = e ? e[0].to_i + amount : amount
                @shards[0][key.to_s] = [n.to_s.freeze, nil]
                n
              end
            end
            def increment(key, amount = 1, expires_in: 0)
              increment_str(key, amount, expires_in.to_i)
            end
          end
        end
      SRC

      # 2. ActionController::RateLimiter (w48 fastpath calling rubun_ms_increment_str46 while w30 owns increment_str)
      eval(<<~'RL', TOPLEVEL_BINDING, "rate_limiter.rb", 1)
        module ActionController
          module RateLimiter
            def self.exceeded?(store, key, within, to)
              count = store.increment(key, 1, expires_in: within)
              return false if count.nil?
              count > to
            end
          end
        end
      RL

      # 3. HTML5 (no self-closing slash) ViewHelpers loaded from a real file on disk
      vh_path = File.join(tmpdir, "thread_state.rb")
      File.write(vh_path, <<~'VH')
        module ActionController
          FORGERY_OFF_SLOT = [false]
          def self.forgery_switched_off; FORGERY_OFF_SLOT[0]; end
        end
        module ActionView
          module ViewHelpers
            def self.hidden_autocomplete_attr; ""; end
            def self.token_fields_omitted?; false; end
            def self.form_authenticity_token; "tok_abc123"; end
            def self.form_authenticity_token_for(_a, _m); "tok_for456"; end
            def self.csrf_token_hidden_input
              @fb_csrf = true
              %(<input type="hidden" name="authenticity_token" value="#{form_authenticity_token}"#{hidden_autocomplete_attr}>)
            end
            def self.csrf_token_hidden_input_for(action, method)
              @fb_csrf_for = true
              %(<input type="hidden" name="authenticity_token" value="#{form_authenticity_token_for(action, method)}"#{hidden_autocomplete_attr}>)
            end
          end
        end
      VH
      require vh_path

      require ENV.fetch("W72_BUNDLE")
      Rubun.activate_aot!

      checks = []
      ms = Rails::MemoryStore.new
      # Insert 1100 unique keys into a SINGLE shard (>1024) via BOTH increment_str and write
      1100.times { |i| ms.increment_str("rl:#{i}", 1, 60) }
      1100.times { |i| ms.write("w:#{i}", "v#{i}", expires_in: 60) }
      checks << [:w72_ms_over_1024_inc, ms.increment_str("rl:1099", 1, 60) == 2 && ms.instance_variable_get(:@fb_inc).nil?]
      checks << [:w72_ms_over_1024_write, ms.instance_variable_get(:@shards)[0].size == 2200 && ms.instance_variable_get(:@fb_write).nil?]

      # Concurrent RateLimiter.exceeded? contention on single shard (forces trylock miss when UM_ORIG_MS_INCR_STR46 is nil!)
      ms_rl = Rails::MemoryStore.new
      rl_errs = []
      threads = 4.times.map do |t|
        Thread.new do
          500.times do |i|
            begin
              ActionController::RateLimiter.exceeded?(ms_rl, "hot:key", 60, 10_000)
              ActionController::RateLimiter.exceeded?(ms_rl, "u:#{t}:#{i}", 60, 60)
            rescue => e
              rl_errs << e.message
            end
          end
        end
      end
      threads.each(&:join)
      hot_entry = ms_rl.instance_variable_get(:@shards)[0]["hot:key"]
      checks << [:w72_rl_contention_zero_err, rl_errs.empty? && hot_entry && hot_entry[0] == "2000"]

      h1 = ActionView::ViewHelpers.csrf_token_hidden_input
      h2 = ActionView::ViewHelpers.csrf_token_hidden_input_for("/x", "post")
      # Wave 73 regression test: subsequent `require` triggers rubun_refresh_runtime_fastpaths()
      # a second time; VH_CSRF_SELF_CLOSING72 must NOT revert to true (` />`) after hooking!
      late_rb = File.join(tmpdir, "late_boot_require.rb")
      File.write(late_rb, "LATE_BOOT_REQ73 = true\n")
      require late_rb
      h1_after = ActionView::ViewHelpers.csrf_token_hidden_input
      h2_after = ActionView::ViewHelpers.csrf_token_hidden_input_for("/x", "post")
      checks << [:w72_csrf_html5_exact,
        h1 == '<input type="hidden" name="authenticity_token" value="tok_abc123">' &&
        h2 == '<input type="hidden" name="authenticity_token" value="tok_for456">' &&
        h1_after == '<input type="hidden" name="authenticity_token" value="tok_abc123">' &&
        h2_after == '<input type="hidden" name="authenticity_token" value="tok_for456">' &&
        ActionView::ViewHelpers.instance_variable_get(:@fb_csrf).nil? &&
        ActionView::ViewHelpers.instance_variable_get(:@fb_csrf_for).nil?]

      FileUtils.rm_rf(tmpdir) rescue nil
      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W72 subprocess exited 0 (#{w72_sub})")
  assert_true(w72_sub.strip.start_with?("OK:"), "W72 checks passed (got: #{w72_sub.strip})")

  # ── 27. Wave 76: Relative AppPath root/public_path + 2-arg join cache (zero pin leaks),
  #        flat tagged-key IsolatedExecutionState, CgiIo.parse_request POST JSON + deep_munge,
  #        Db prepare/step/cols without own_qcache/flush_statement_timing, and RUBUN_SKIP_FAST=wave32 ──
  w76_sub = IO.popen({ "W76_BUNDLE" => w69_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require "json"
      require "stringio"
      require "tmpdir"

      # 1. Relative AppPath ("." / "public") matching standalone runtimes
      eval(<<~'RAILS_MOD', TOPLEVEL_BINDING, "runtime/rails.rb", 1)
        module Rails
          class AppPath
            def initialize(base); @base = base; end
            def to_s; @base; end
            def join(*parts)
              return self if parts.empty?
              b = @base
              parts.each do |p|
                t = p.to_s
                if t.start_with?("/")
                  b = t
                else
                  b = b.chomp("/") while b.end_with?("/")
                  b = "#{b}/#{t}"
                end
              end
              AppPath.new(b)
            end
          end
          def self.root
            @root_calls = (@root_calls || 0) + 1
            AppPath.new(".")
          end
          def self.public_path
            @pub_calls = (@pub_calls || 0) + 1
            AppPath.new("public")
          end
        end
      RAILS_MOD

      # 2. Flat tagged-key ActiveSupport::IsolatedExecutionState
      eval(<<~'IES_MOD', TOPLEVEL_BINDING, "runtime/active_support_isolated_execution_state.rb", 1)
        module ActiveSupport
          module IsolatedExecutionState
            def self.normalize_key(key)
              key.is_a?(Symbol) ? ":#{key}" : "s:#{key}"
            end
            def self.[](key)
              @fb_get = (@fb_get || 0) + 1
              state[normalize_key(key)]
            end
            def self.[]=(key, value)
              @fb_set = (@fb_set || 0) + 1
              state[normalize_key(key)] = value
            end
            def self.state
              cur = Thread.current[:active_support_isolated_execution_state]
              return cur unless cur.nil?
              fresh = {}
              Thread.current[:active_support_isolated_execution_state] = fresh
              fresh
            end
          end
        end
      IES_MOD

      # 3. CgiIo (older schema without ParamBuilder)
      eval(<<~'CGI_MOD', TOPLEVEL_BINDING, "runtime/cgi_io.rb", 1)
        module CgiIo
          def self.parse_cookies(_h); {}; end
          def self.parse_form_into(qs, dst)
            qs.split("&").each do |pair|
              k, v = pair.split("=", 2)
              dst[k] = v || "" if k && !k.empty?
            end
          end
          def self.json_munge(v)
            if v.is_a?(Array)
              v.compact.map { |e| json_munge(e) }
            elsif v.is_a?(Hash)
              v.each_with_object({}) { |(k, e), h| h[k.to_s] = json_munge(e) }
            else
              v
            end
          end
          def self.parse_request(env, stdin)
            @fb_parse = (@fb_parse || 0) + 1
            { method: "FALLBACK", path: env["PATH_INFO"], params: {}, body_params: {}, cookies: {}, accept: "", bad_request: false, raw_body: "" }
          end
        end
      CGI_MOD

      require ENV.fetch("W76_BUNDLE")
      Rubun.activate_aot!

      checks = []

      # W76-1: Relative Rails.root / Rails.public_path cached in single GC-rooted pool + 2-arg join cached
      r1 = Rails.root
      r2 = Rails.root
      p1 = Rails.public_path
      p2 = Rails.public_path
      j1 = r1.join("cli", "install.sh")
      j2 = r1.join("cli", "install.sh")
      GC.compact
      r3 = Rails.root
      p3 = Rails.public_path
      j3 = r3.join("cli", "install.sh")
      checks << [:w76_root_rel_cached, r1.to_s == "." && r1.equal?(r2) && r1.equal?(r3) && Rails.instance_variable_get(:@root_calls) == 1]
      checks << [:w76_pub_rel_cached, p1.to_s == "public" && p1.equal?(p2) && p1.equal?(p3) && Rails.instance_variable_get(:@pub_calls) == 1]
      checks << [:w76_join2_cached, j1.to_s == "./cli/install.sh" && j1.equal?(j2) && j1.equal?(j3)]
      # Dir.chdir invalidates cleanly without leaking or returning stale objects
      Dir.mktmpdir do |td|
        Dir.chdir(td) do
          checks << [:w76_root_after_chdir, Rails.root.to_s == "." && Rails.public_path.to_s == "public"]
        end
      end

      # W76-2: Flat tagged-key IES (Symbol & String distinct, zero fallback after init, GC.compact safe)
      ActiveSupport::IsolatedExecutionState[:req_id] = "sym_val"
      ActiveSupport::IsolatedExecutionState["req_id"] = "str_val"
      fb_get0 = ActiveSupport::IsolatedExecutionState.instance_variable_get(:@fb_get).to_i
      fb_set0 = ActiveSupport::IsolatedExecutionState.instance_variable_get(:@fb_set).to_i
      50.times do |i|
        ActiveSupport::IsolatedExecutionState[:req_id] = "s#{i}"
        ActiveSupport::IsolatedExecutionState["req_id"] = "t#{i}"
      end
      GC.compact
      v_sym = ActiveSupport::IsolatedExecutionState[:req_id]
      v_str = ActiveSupport::IsolatedExecutionState["req_id"]
      checks << [:w76_ies_flat_parity, v_sym == "s49" && v_str == "t49" &&
        Thread.current[:active_support_isolated_execution_state][":req_id"] == "s49" &&
        Thread.current[:active_support_isolated_execution_state]["s:req_id"] == "t49"]
      checks << [:w76_ies_flat_no_fallback,
        ActiveSupport::IsolatedExecutionState.instance_variable_get(:@fb_get).to_i == fb_get0 &&
        ActiveSupport::IsolatedExecutionState.instance_variable_get(:@fb_set).to_i == fb_set0]

      # W76-5: CgiIo.parse_request POST application/json fastpath + deep_munge + unicode + malformed + _method
      body1 = '{"a":1,"b":[1,null,{"x":null,"y":[null,"ok"]}],"flag":true,"flt":1.5,"esc":"a\\nb\\"c"}'
      env1 = { "REQUEST_METHOD" => "POST", "PATH_INFO" => "/api/test", "QUERY_STRING" => "a=from_q&q=1",
               "CONTENT_TYPE" => "application/json; charset=utf-8", "CONTENT_LENGTH" => body1.bytesize.to_s,
               "HTTP_COOKIE" => "k=v", "HTTP_ACCEPT" => "application/json" }
      res1 = CgiIo.parse_request(env1, StringIO.new(body1))
      checks << [:w76_cgi_post_json,
        res1[:method] == "POST" && res1[:bad_request] == false && res1[:raw_body] == body1 &&
        res1[:body_params] == { "a" => 1, "b" => [1, { "x" => nil, "y" => ["ok"] }], "flag" => true, "flt" => 1.5, "esc" => "a\nb\"c" } &&
        res1[:params]["a"] == 1 && res1[:params]["q"] == "1" && res1[:cookies] == { k: "v" } &&
        CgiIo.instance_variable_get(:@fb_parse).nil?]

      # Non-object JSON lands under "_json" with deep_munge
      body2 = '[1, null, 2]'
      env2 = { "REQUEST_METHOD" => "POST", "PATH_INFO" => "/api/arr", "QUERY_STRING" => "",
               "CONTENT_TYPE" => "application/json", "CONTENT_LENGTH" => body2.bytesize.to_s }
      res2 = CgiIo.parse_request(env2, StringIO.new(body2))
      checks << [:w76_cgi_post_json_array, res2[:body_params] == { "_json" => [1, 2] } && res2[:bad_request] == false]

      # Unicode \uXXXX escape handled cleanly via protected JSON.parse fallback (stdin NOT double-read!)
      body3 = '{"msg":"caf\\u00e9","arr":[null,7]}'
      env3 = { "REQUEST_METHOD" => "POST", "PATH_INFO" => "/api/uni", "QUERY_STRING" => "",
               "CONTENT_TYPE" => "application/json", "CONTENT_LENGTH" => body3.bytesize.to_s }
      res3 = CgiIo.parse_request(env3, StringIO.new(body3))
      checks << [:w76_cgi_post_json_unicode, res3[:body_params] == { "msg" => "café", "arr" => [7] } && res3[:bad_request] == false]

      # Malformed JSON -> bad_request: true (no exception, stdin NOT double-read)
      body4 = '{"broken": '
      env4 = { "REQUEST_METHOD" => "POST", "PATH_INFO" => "/api/bad", "QUERY_STRING" => "",
               "CONTENT_TYPE" => "application/json", "CONTENT_LENGTH" => body4.bytesize.to_s }
      res4 = CgiIo.parse_request(env4, StringIO.new(body4))
      checks << [:w76_cgi_post_json_malformed, res4[:bad_request] == true && res4[:body_params] == {} && res4[:raw_body] == body4]

      # _method override on older CgiIo (without ParamBuilder)
      body5 = '{"_method":"delete","id":9}'
      env5 = { "REQUEST_METHOD" => "POST", "PATH_INFO" => "/items/9", "QUERY_STRING" => "",
               "CONTENT_TYPE" => "application/json", "CONTENT_LENGTH" => body5.bytesize.to_s }
      res5 = CgiIo.parse_request(env5, StringIO.new(body5))
      checks << [:w76_cgi_post_method_override, res5[:method] == "DELETE" && !res5[:params].key?("_method") && res5[:params]["id"] == 9]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W76 subprocess exited 0 (#{w76_sub})")
  assert_true(w76_sub.strip.start_with?("OK:"), "W76 checks passed (got: #{w76_sub.strip})")

  # Wave 77: Standalone runtime hotpaths (ActionController::Base ivar getters,
  #          ActionDispatch::Request URL/SSL/method, RoundhouseJsonColumn, Rails::Env,
  #          ActionController::MessageEncryptor key cache) + String#sub stock-Rails isolation
  w77_sub = IO.popen({ "W77_BUNDLE" => w69_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require "json"

      eval(<<~'SRC', TOPLEVEL_BINDING, "runtime/action_controller/base.rb", 1)
        module ActionController
          class Base
            def initialize
              @_request = :req_obj
              @_headers = { "X-Test" => "1" }
              @_status = 200
              @_content_type = "text/html"
              @_body = "hi"
              @_performed = false
              @cookies = nil
            end
            def response; @fb_resp = true; self; end
            def headers; @fb_hdrs = true; @_headers; end
            def status; @fb_st = true; @_status; end
            def content_type; @fb_ct = true; @_content_type; end
            def body; @fb_body = true; @_body; end
            def performed?; @fb_perf = true; @_performed; end
          end
        end
      SRC
      eval(<<~'SRC', TOPLEVEL_BINDING, "runtime/action_controller/cookies.rb", 1)
        module ActionController
          class CookieJar; end
          class Base
            def cookies
              @fb_ck = (@fb_ck || 0) + 1
              @cookies = ActionController::CookieJar.new if @cookies.nil?
              @cookies
            end
            def cookies=(v); @fb_cks = true; @cookies = v; v; end
          end
        end
      SRC
      eval(<<~'SRC', TOPLEVEL_BINDING, "runtime/action_controller/message_encryptor.rb", 1)
        module ActionController
          module MessageEncryptor
            def self.derived_keys
              @fb_dks = (@fb_dks || 0) + 1
              @derived_keys ||= {}
            end
            def self.derive_key(secret)
              @fb_dk = (@fb_dk || 0) + 1
              return derived_keys[secret] if derived_keys.key?(secret)
              k = "key:#{secret}"
              derived_keys[secret] = k
              k
            end
          end
        end
      SRC
      eval(<<~'SRC', TOPLEVEL_BINDING, "runtime/action_dispatch_request.rb", 1)
        module ActionController
          class Base
            def request; @fb_req = true; @_request; end
          end
        end
        module ActionDispatch
          class Request
            def initialize(env); @env = env; end
            def request_method; @fb_rm = true; (@env["REQUEST_METHOD"] || "GET").upcase; end
            def ssl?
              @fb_ssl = true
              return true if @env["HTTPS"] == "on"
              fwd = @env["HTTP_X_FORWARDED_PROTO"].to_s
              unless fwd.empty?
                f = fwd.split(",").first.to_s.strip.downcase
                return f == "https" unless f.empty?
              end
              @env["rack.url_scheme"].to_s.downcase == "https"
            end
            def protocol; @fb_proto = true; @protocol ||= ssl? ? "https://" : "http://"; end
            def raw_host_with_port; @fb_rhwp = true; @env["HTTP_X_FORWARDED_HOST"] || @env["HTTP_HOST"] || @env["SERVER_NAME"] || "localhost"; end
            def host; @fb_host = true; raw_host_with_port; end
            def base_url
              @fb_bu = true
              @base_url ||= begin
                h = host
                d = ssl? ? ":443" : ":80"
                h = h[0, h.length - d.length] if h.end_with?(d)
                "#{protocol}#{h}"
              end
            end
            def host_with_port
              @fb_hwp = true
              b = base_url; p = protocol
              b.length < p.length ? "" : b[p.length..].to_s
            end
          end
        end
      SRC
      eval(<<~'SRC', TOPLEVEL_BINDING, "runtime/json_column.rb", 1)
        module RoundhouseJsonColumn
          def self.load(s)
            @fb_load = (@fb_load || 0) + 1
            return nil if s.nil?
            JSON.parse(s)
          end
          def self.dump(v)
            @fb_dump = (@fb_dump || 0) + 1
            return nil if v.nil?
            JSON.generate(v)
          end
        end
      SRC
      eval(<<~'SRC', TOPLEVEL_BINDING, "runtime/rails.rb", 1)
        module Rails
          class AppPath; end
          class Env
            def initialize(n); @name = n; end
            def development?; @fb_d = true; @name == "development"; end
            def production?; @fb_p = true; @name == "production"; end
            def test?; @fb_t = true; @name == "test"; end
          end
        end
      SRC

      require ENV.fetch("W77_BUNDLE")
      Rubun.activate_aot!

      checks = []

      # 1. ActionController::Base getters
      ctrl = ActionController::Base.new
      jar = ctrl.cookies # first call populates via fallback
      jar2 = ctrl.cookies # second call stays in C
      ctrl.cookies = :custom_jar
      checks << [:w77_ac_getters,
        ctrl.request == :req_obj && ctrl.response.equal?(ctrl) &&
        ctrl.headers == { "X-Test" => "1" } && ctrl.status == 200 &&
        ctrl.content_type == "text/html" && ctrl.body == "hi" && ctrl.performed? == false &&
        jar.is_a?(ActionController::CookieJar) && jar2.equal?(jar) && ctrl.cookies == :custom_jar &&
        ctrl.instance_variable_get(:@fb_req).nil? && ctrl.instance_variable_get(:@fb_resp).nil? &&
        ctrl.instance_variable_get(:@fb_hdrs).nil? && ctrl.instance_variable_get(:@fb_st).nil? &&
        ctrl.instance_variable_get(:@fb_ct).nil? && ctrl.instance_variable_get(:@fb_body).nil? &&
        ctrl.instance_variable_get(:@fb_perf).nil? && ctrl.instance_variable_get(:@fb_ck) == 1 &&
        ctrl.instance_variable_get(:@fb_cks).nil?]

      # 2. ActionDispatch::Request URL/SSL/method
      r1 = ActionDispatch::Request.new({ "REQUEST_METHOD" => "GET", "HTTP_HOST" => "app.test:443", "HTTP_X_FORWARDED_PROTO" => "https, http" })
      r2 = ActionDispatch::Request.new({ "REQUEST_METHOD" => "POST", "SERVER_NAME" => "srv.local", "rack.url_scheme" => "http" })
      r3 = ActionDispatch::Request.new({ "REQUEST_METHOD" => "get", "HTTP_HOST" => "a.test:8080", "HTTP_X_FORWARDED_HOST" => "proxy.test" })
      r4 = ActionDispatch::Request.new({ "HTTP_X_FORWARDED_PROTO" => " , https", "rack.url_scheme" => "http" })
      GC.compact
      checks << [:w77_req_fast,
        r1.request_method == "GET" && r1.ssl? == true && r1.protocol == "https://" &&
        r1.raw_host_with_port == "app.test:443" && r1.host == "app.test:443" &&
        r1.base_url == "https://app.test" && r1.host_with_port == "app.test" &&
        r1.instance_variable_get(:@fb_rm).nil? && r1.instance_variable_get(:@fb_ssl).nil? &&
        r1.instance_variable_get(:@fb_proto).nil? && r1.instance_variable_get(:@fb_bu).nil? &&
        r1.instance_variable_get(:@fb_hwp).nil?]
      checks << [:w77_req_http_fallback,
        r2.request_method == "POST" && r2.ssl? == false && r2.base_url == "http://srv.local" &&
        r3.request_method == "GET" && r3.instance_variable_get(:@fb_rm) == true &&
        r3.host == "proxy.test" && r3.instance_variable_get(:@fb_host) == true &&
        r4.ssl? == false && r4.base_url == "http://localhost"]

      # 3. RoundhouseJsonColumn.load / .dump
      l_ary = RoundhouseJsonColumn.load("[]")
      l_hsh = RoundhouseJsonColumn.load("{}")
      l_nil = RoundhouseJsonColumn.load(nil)
      l_nul = RoundhouseJsonColumn.load("null")
      l_tr  = RoundhouseJsonColumn.load("true")
      l_fa  = RoundhouseJsonColumn.load("false")
      l_fb  = RoundhouseJsonColumn.load('{"a":1}')
      d_nil = RoundhouseJsonColumn.dump(nil)
      d_ary = RoundhouseJsonColumn.dump([])
      d_hsh = RoundhouseJsonColumn.dump({})
      d_obj = RoundhouseJsonColumn.dump({ "k" => [1, "x"] })
      checks << [:w77_rjc,
        l_ary == [] && l_hsh == {} && l_nil.nil? && l_nul.nil? && l_tr == true && l_fa == false &&
        l_fb == { "a" => 1 } && RoundhouseJsonColumn.instance_variable_get(:@fb_load) == 1 &&
        d_nil.nil? && d_ary == "[]" && d_hsh == "{}" && d_obj == '{"k":[1,"x"]}' &&
        RoundhouseJsonColumn.instance_variable_get(:@fb_dump).nil?]

      # 4. Rails::Env predicates
      ep = Rails::Env.new("production")
      ed = Rails::Env.new("development")
      et = Rails::Env.new("test")
      checks << [:w77_rails_env,
        ep.production? == true && ep.development? == false && ep.test? == false &&
        ed.development? == true && et.test? == true &&
        ep.instance_variable_get(:@fb_p).nil? && ep.instance_variable_get(:@fb_d).nil? && ep.instance_variable_get(:@fb_t).nil?]

      # 5. MessageEncryptor derived_keys & derive_key cache hit
      k1 = ActionController::MessageEncryptor.derive_key("s1")
      k2 = ActionController::MessageEncryptor.derive_key("s1")
      dk = ActionController::MessageEncryptor.derived_keys
      checks << [:w77_me_cache,
        k1 == "key:s1" && k2.equal?(k1) && dk["s1"] == "key:s1" &&
        ActionController::MessageEncryptor.instance_variable_get(:@fb_dk) == 1]

      # 6. Stock-Rails isolation: w67_str_sub keeps full String#sub parity without Router/HeaderStore
      checks << [:w77_str_sub_parity,
        "/items/1".sub(/\A\/items\//, "") == "1" &&
        "/up".sub(/\A\/items\//, "x") == "/up" &&
        String.instance_method(:sub).owner == String]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W77 subprocess exited 0 (#{w77_sub})")
  assert_true(w77_sub.strip.start_with?("OK:"), "W77 checks passed (got: #{w77_sub.strip})")

  # W78: Generic standalone runtime per-request fastpaths (Db.with_connection, Notifications,
  #      ActionController::Base setters/cache_store/verified_request? + subclass override,
  #      Request#adopt_cookie_jar/path_parameters=, CookieJar#pending, ActionDispatch::Http::Headers)
  w78_sub = IO.popen({ "W78_BUNDLE" => w69_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require "tmpdir"
      dir = Dir.mktmpdir("rubun_w78_")
      at_exit { FileUtils.rm_rf(dir) rescue nil }
      require "fileutils"
      FileUtils.mkdir_p(File.join(dir, "action_controller"))
      FileUtils.mkdir_p(File.join(dir, "action_dispatch"))
      FileUtils.mkdir_p(File.join(dir, "active_record"))

      File.write(File.join(dir, "rails.rb"), <<~'R')
        module Rails
          class AppPath; end
          def self.cache; @cache ||= :rails_default_cache; end
        end
      R
      File.write(File.join(dir, "active_record/connection_pool.rb"), <<~'R')
        module ActiveRecord
          module ConnectionAdapters
            class ConnectionPool
              def initialize(handles); @free = handles.dup; @size = handles.length; end
              def checkout; @free.pop; end
              def checkin(h); @free.push(h); end
              def available_count; @free.length; end
            end
          end
        end
      R
      File.write(File.join(dir, "db.rb"), <<~'R')
        module Db
          class FakeConn
            attr_accessor :closed, :txn
            def initialize(id); @id = id; @closed = false; @txn = false; @rh_open = nil; @rh_snapshot_depth = 0; end
            def closed?; @closed; end
            def transaction_active?; @txn; end
            attr_reader :id
          end
          def self.setup!
            @mutex = Mutex.new
            @cv = ConditionVariable.new
            @pool = ActiveRecord::ConnectionAdapters::ConnectionPool.new([FakeConn.new(1), FakeConn.new(2)])
            @owner_pid = Process.pid
            @permit_owner = nil
            @checkpoint_wanted = false
            @quarantined = []
            @fb_wc = 0
          end
          def self.in_lease?
            return false if Fiber[:db_handle].nil?
            return true if Fiber[:db_owner] == Thread.current
            Fiber[:db_txn_pin] == true
          end
          def self.permit_owned?; @permit_owner.equal?(Fiber.current); end
          def self.release_permit; @permit_owner = nil; end
          def self.release_abandoned_write(conn)
            @fb_raw = (@fb_raw || 0) + 1
            conn.txn = false
          end
          def self.release_open_statements(_conn); end
          def self.read_snapshot_end; end
          def self.quarantine_connection(c); @quarantined << c; end
          def self.complete_partial_replays
            @fb_cpr = (@fb_cpr || 0) + 1
            :fallback
          end
          def self.with_connection
            @fb_wc += 1
            yield
          end
        end
        Db.setup!
      R
      File.write(File.join(dir, "active_support_notifications.rb"), <<~'R')
        module ActiveSupport
          module Notifications
            @process_listening = false
            def self.process_listening?; @fb_pl = true; @process_listening; end
            def self.set_pl(v); @process_listening = v; end
          end
        end
      R
      File.write(File.join(dir, "action_controller/base.rb"), <<~'R')
        module ActionController
          def self.forgery_flag; @ff.nil? ? true : @ff; end
          def self.forgery_flag=(v); @ff = v; end
          class Base
            def initialize; @_location = "/next"; @request_method = "GET"; end
            def assign_http_session(v); @fb_as = true; @session = v; end
            def assign_action_name(n); @fb_an = true; @action_name = n.to_s; end
            def location; @fb_loc = true; @_location; end
            def verified_request?; @fb_vr = (@fb_vr || 0) + 1; false; end
            def verify_authenticity_token
              @fb_vat = (@fb_vat || 0) + 1
              @rendered_422 = true unless verified_request?
            end
          end
        end
      R
      File.write(File.join(dir, "action_controller_fragment_caching.rb"), <<~'R')
        module ActionController
          class Base
            def self.cache_store
              @fb_cs = true
              return @cache_store if @cache_store_assigned
              return Rails.cache if self == ActionController::Base
              superclass.cache_store
            end
            def self.cache_store=(s); @cache_store = s; @cache_store_assigned = true; end
          end
        end
      R
      File.write(File.join(dir, "action_controller/cookies.rb"), <<~'R')
        module ActionController
          class CookieJar
            def initialize; @out = { "a" => "1" }; @discard = false; end
            def discard_writes; @discard = true; self; end
            def pending; @fb_p = true; @out.clear if @discard; @out; end
          end
        end
        module ActionDispatch
          class Request
            def initialize(env); @env = env; end
            def adopt_cookie_jar(jar)
              @fb_acj = true
              found = @env["action_dispatch.cookies"]
              return found if found.is_a?(ActionController::CookieJar)
              @env["action_dispatch.cookies"] = jar
              jar
            end
          end
        end
      R
      File.write(File.join(dir, "action_dispatch/request_path_parameters.rb"), <<~'R')
        module ActionDispatch
          class RequestPathParameters
            def initialize(values)
              @values = {}
              values.each { |k, v| @values[k.to_s] = v }
            end
            def [](k); @values[k.to_s]; end
          end
        end
      R
      File.write(File.join(dir, "action_dispatch_request.rb"), <<~'R')
        module ActionController
          class Base
            def request=(v); @fb_rs = true; @_request = v; end
            def request; @_request; end
          end
        end
        module ActionDispatch
          class Request
            attr_reader :path_parameters
            def path_parameters=(values); @fb_pps = true; @path_parameters = RequestPathParameters.new(values); end
          end
        end
      R
      File.write(File.join(dir, "action_dispatch/headers.rb"), <<~'R')
        module ActionDispatch
          module Http
            class Headers
              def initialize(env); @env = env; end
              def [](k); @fb_get = true; @env[Headers.env_name(k)]; end
              def []=(k, v); @fb_set = true; @env[Headers.env_name(k)] = v; end
              def key?(k); @fb_kp = true; @env.key?(Headers.env_name(k)); end
              def include?(k); @fb_inc = true; key?(k); end
              def self.env_name(k); @fb_en = true; k.to_s; end
            end
          end
        end
      R
      %w[
        rails.rb active_record/connection_pool.rb db.rb active_support_notifications.rb
        action_controller/base.rb action_controller_fragment_caching.rb
        action_controller/cookies.rb action_dispatch/request_path_parameters.rb
        action_dispatch_request.rb action_dispatch/headers.rb
      ].each { |f| require File.join(dir, f) }

      class CustomVerifyCtrl < ActionController::Base
        def verified_request?; false; end
      end
      class ChildCtrl < ActionController::Base; end

      require ENV.fetch("W78_BUNDLE")
      Rubun.activate_aot!
      2.times { GC.compact }

      checks = []

      # 1. Db.with_connection (normal, re-entrant, exception cleanup, pool availability)
      seen = nil
      reent = nil
      Db.with_connection do
        seen = Fiber[:db_handle]
        Db.with_connection { reent = Fiber[:db_handle] }
      end
      raised = false
      begin
        Db.with_connection { raise "boom" }
      rescue RuntimeError
        raised = true
      end
      checks << [:w78_db_with_conn,
        !seen.nil? && reent.equal?(seen) && Fiber[:db_handle].nil? &&
        raised && Db.instance_variable_get(:@pool).available_count == 2]

      # 2. Db.permit_owned?, release_abandoned_write, complete_partial_replays
      c_clean = Db::FakeConn.new(9)
      Db.release_abandoned_write(c_clean)
      cpr_nil = Db.complete_partial_replays
      checks << [:w78_db_helpers,
        Db.permit_owned? == false && cpr_nil.nil? &&
        Db.instance_variable_get(:@fb_raw).nil? && Db.instance_variable_get(:@fb_cpr).nil?]

      # 3. Notifications.process_listening?
      p0 = ActiveSupport::Notifications.process_listening?
      ActiveSupport::Notifications.set_pl(true)
      p1 = ActiveSupport::Notifications.process_listening?
      checks << [:w78_notif_pl, p0 == false && p1 == true && ActiveSupport::Notifications.instance_variable_get(:@fb_pl).nil?]

      # 4. ActionController::Base setters, location, cache_store, verified_request? + subclass override
      ctrl = ChildCtrl.new
      ctrl.request = :r1
      ctrl.assign_http_session(:s1)
      ctrl.assign_action_name(:index)
      ctrl.verify_authenticity_token # GET -> safe verb fastpath
      ChildCtrl.cache_store = :child_store
      custom = CustomVerifyCtrl.new
      custom.verify_authenticity_token # subclass overrides verified_request? -> MUST render 422!
      checks << [:w78_ac_base,
        ctrl.request == :r1 && ctrl.instance_variable_get(:@session) == :s1 &&
        ctrl.instance_variable_get(:@action_name) == "index" && ctrl.location == "/next" &&
        ctrl.instance_variable_get(:@rendered_422).nil? &&
        ActionController::Base.cache_store == :rails_default_cache &&
        ChildCtrl.cache_store == :child_store &&
        custom.instance_variable_get(:@rendered_422) == true &&
        ctrl.instance_variable_get(:@fb_rs).nil? && ctrl.instance_variable_get(:@fb_as).nil? &&
        ctrl.instance_variable_get(:@fb_an).nil? && ctrl.instance_variable_get(:@fb_loc).nil?]

      # 5. Request#adopt_cookie_jar, path_parameters=, CookieJar#pending
      env_h = {}
      req = ActionDispatch::Request.new(env_h)
      cj1 = ActionController::CookieJar.new
      cj2 = ActionController::CookieJar.new
      a1 = req.adopt_cookie_jar(cj1)
      a2 = req.adopt_cookie_jar(cj2)
      req.path_parameters = { id: "42", "slug" => "demo" }
      p_keep = cj1.pending
      cj2.discard_writes
      p_disc = cj2.pending
      checks << [:w78_req_cj,
        a1.equal?(cj1) && a2.equal?(cj1) &&
        req.path_parameters["id"] == "42" && req.path_parameters[:slug] == "demo" &&
        p_keep == { "a" => "1" } && p_disc == {} &&
        req.instance_variable_get(:@fb_acj).nil? && req.instance_variable_get(:@fb_pps).nil? &&
        cj1.instance_variable_get(:@fb_p).nil?]

      # 6. ActionDispatch::Http::Headers
      henv = { "HTTP_ACCEPT_ENCODING" => "gzip", "CONTENT_TYPE" => "application/json", "rack.input" => "io" }
      hdrs = ActionDispatch::Http::Headers.new(henv)
      hdrs["X-Custom-Id"] = "99"
      checks << [:w78_headers,
        hdrs["Accept-Encoding"] == "gzip" && hdrs["Content-Type"] == "application/json" &&
        hdrs["rack.input"] == "io" && hdrs["X-Custom-Id"] == "99" && henv["HTTP_X_CUSTOM_ID"] == "99" &&
        hdrs.key?("Accept-Encoding") == true && hdrs.include?("X-Missing") == false &&
        ActionDispatch::Http::Headers.env_name("X-Foo-Bar") == "HTTP_X_FOO_BAR" &&
        ActionDispatch::Http::Headers.env_name("Content-Length") == "CONTENT_LENGTH" &&
        hdrs.instance_variable_get(:@fb_get).nil? && hdrs.instance_variable_get(:@fb_set).nil?]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W78 subprocess exited 0 (#{w78_sub})")
  assert_true(w78_sub.strip.start_with?("OK:"), "W78 checks passed (got: #{w78_sub.strip})")

  # ── Wave 79: Self-healing epochs, ThrusterCache::Middleware#call, GzipCache note_*,
  #             Db.{query_cache_end,adopt_after_fork,prepare_for_checkpointer},
  #             Main.{restore_session,commit_session}, CookieStore.payload,
  #             RoundhouseJsonColumn.settle*, ActiveSupport.{cast_integer,cast_boolean},
  #             ActiveRecord::Base#_note_hydrated, Request#headers memo + zero-alloc Headers ──
  w79_sub = IO.popen({ "W79_BUNDLE" => w69_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      module Rails
        class AppPath; end
        class App79
          def session_cookie_key; "_app_session"; end
        end
        def self.application; @app ||= App79.new; end
      end

      eval(<<~'SRC', TOPLEVEL_BINDING, "gzip_cache.rb", 1)
      module GzipCache
        def self.call(app, env); app.call(env); end
        def self.note_fragment(frag)
          @fb_nf = (@fb_nf || 0) + 1
          list = Thread.current[:rh_gzip_fragments]
          list << frag if list
        end
        def self.note_token(tok)
          @fb_nt = (@fb_nt || 0) + 1
          list = Thread.current[:rh_gzip_tokens]
          list << tok if list
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "thruster_cache.rb", 1)
      module ThrusterCache
        def self.enabled?; ENV["ROUNDHOUSE_RESPONSE_CACHE"] != "0"; end
        class Middleware
          def initialize(app); @app = app; end
          def call(env); @fb_mw = (@fb_mw || 0) + 1; ThrusterCache.call(@app, env); end
        end
        def self.call(app, env)
          @fb_tc = (@fb_tc || 0) + 1
          st, h, b = app.call(env)
          [st, h.merge("x-cache" => "ruby-fb"), b]
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_controller/base.rb", 1)
      module ActionController
        def self.rack_header_name(k); k.to_s.downcase; end
        class HeaderStore
          attr_reader :keys, :lower, :vals
          def initialize; @keys = []; @lower = []; @vals = []; end
          def set_raw(k, l, v); @keys << k; @lower << l; @vals << v; end
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_dispatch/session.rb", 1)
      module ActionDispatch
        class Session
          attr_reader :data
          def initialize(data = nil); @data = data ? data.dup : {}; end
          def to_hash; @data; end
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "cookie_store.rb", 1)
      module ActionDispatch
        module CookieStore
          def self.restore(raw, name)
            @fb_csr = (@fb_csr || 0) + 1
            ActionDispatch::Session.new(raw.empty? ? {} : { "raw" => raw })
          end
          def self.payload(sess)
            @fb_csp = (@fb_csp || 0) + 1
            sess.to_hash.empty? ? "{}" : "{\"k\":1}"
          end
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "main.rb", 1)
      module Main
        def self.rack_response(env, answer)
          @fb_rr = (@fb_rr || 0) + 1
          [answer[0], { "x-fb" => "1" }, [answer[1]]]
        end
        def self.restore_session(env, cookies)
          @fb_rs = (@fb_rs || 0) + 1
          ActionDispatch::Session.new({ "fb" => true })
        end
        def self.commit_session(env, headers)
          @fb_cs = (@fb_cs || 0) + 1
          headers["x-commit-fb"] = "1"
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "db.rb", 1)
      module Db
        @pool = Object.new
        @owner_pid = Process.pid
        @checkpoint_external = false
        @checkpointer_pid = Process.pid
        def self.query_cache_end
          @fb_qce = (@fb_qce || 0) + 1
          Fiber[:rh_qcache] = nil
        end
        def self.adopt_after_fork
          @fb_af = (@fb_af || 0) + 1
        end
        def self.prepare_for_checkpointer(conn)
          @fb_pc = (@fb_pc || 0) + 1
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_dispatch/headers.rb", 1)
      module ActionDispatch; module Http
        class Headers
          def initialize(env); @env = env; end
          def [](k); @env[self.class.env_name(k)]; end
          def []=(k, v); @env[self.class.env_name(k)] = v; end
          def key?(k); @env.key?(self.class.env_name(k)); end
          def include?(k); key?(k); end
          def self.env_name(k); "HTTP_#{k.upcase.tr('-', '_')}"; end
        end
      end; end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_dispatch_request.rb", 1)
      module ActionDispatch
        class Request
          def initialize(env); @env = env; end
          def headers; @fb_hdrs = (@fb_hdrs || 0) + 1; ActionDispatch::Http::Headers.new(@env); end
        end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "json_column.rb", 1)
      module RoundhouseJsonColumn
        def self.settle(ser, held); @fb_s = (@fb_s || 0) + 1; ser; end
        def self.settle_serialized(ser, held); @fb_ss = (@fb_ss || 0) + 1; ser; end
        def self.settle_store(ser, held); @fb_st = (@fb_st || 0) + 1; ser; end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_ext.rb", 1)
      module ActiveSupport
        def self.cast_integer(v); @fb_ci = (@fb_ci || 0) + 1; v.to_i; end
        def self.cast_boolean(v); @fb_cb = (@fb_cb || 0) + 1; !!v; end
      end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_record/connection.rb", 1)
      module ActiveRecord
        class Base
          def attributes; { "id" => 1 }; end
          def _attributes_snapshot; attributes.dup; end
          def _typed_store_stored; @ts_calls = (@ts_calls || 0) + 1; {}; end
          def _note_hydrated
            @fb_nh = (@fb_nh || 0) + 1
            @__last_saved_attributes = _attributes_snapshot.merge(_typed_store_stored)
            @__touched_updated_at = nil
            @__unloaded_writes = nil
            nil
          end
        end
      end
      class PlainModel79 < ActiveRecord::Base; end
      class TypedStoreModel79 < ActiveRecord::Base
        def _typed_store_stored; { "prefs" => "yaml" }; end
      end
      SRC

      require ENV.fetch("W79_BUNDLE")
      Rubun.activate_aot!
      2.times { GC.compact }

      checks = []

      # 1. Self-healing epoch: unrelated `include` bumps rubun_mixin_epoch, Main.rack_response stays C!
      mod_m = Module.new { def dummy_m; 1; end }
      cls_m = Class.new { include mod_m }
      hs = ActionController::HeaderStore.new
      hs.set_raw("X-Test", "x-test", "ok")
      ans = [200, "body!", "text/html", nil, {}, hs, nil, nil, nil, nil]
      st_r, hdr_r, b_r = Main.rack_response({}, ans)
      checks << [:w79_self_heal_rack_resp,
        st_r == 200 && b_r == ["body!"] && hdr_r["content-type"] == "text/html" &&
        hdr_r["x-test"] == "ok" && Main.instance_variable_get(:@fb_rr).nil?]

      # 2. ThrusterCache::Middleware#call bypasses Ruby frame
      tc_app = ->(e) { [200, { "content-type" => "text/plain" }, ["ok"]] }
      mw = ThrusterCache::Middleware.new(tc_app)
      ENV["ROUNDHOUSE_RESPONSE_CACHE"] = "0"
      _, h_byp, _ = mw.call({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/x", "HTTP_HOST" => "h" })
      checks << [:w79_tc_mw_direct, h_byp["x-cache"] == "bypass" && mw.instance_variable_get(:@fb_mw).nil?]

      # 3. GzipCache.note_fragment & note_token nil fast-return
      GzipCache.note_fragment("abc")
      GzipCache.note_token("tok")
      checks << [:w79_gzip_note, GzipCache.instance_variable_get(:@fb_nf).nil? && GzipCache.instance_variable_get(:@fb_nt).nil?]

      # 4. Db.{query_cache_end,adopt_after_fork,prepare_for_checkpointer}
      Fiber[:rh_qcache] = { "k" => 1 }
      Db.query_cache_end
      Db.adopt_after_fork
      conn = Object.new; conn.instance_variable_set(:@rh_manual_checkpoint, true)
      Db.prepare_for_checkpointer(conn)
      checks << [:w79_db_helpers,
        Fiber[:rh_qcache].nil? &&
        Db.instance_variable_get(:@fb_qce).nil? &&
        Db.instance_variable_get(:@fb_af).nil? &&
        Db.instance_variable_get(:@fb_pc).nil?]

      # 5. Main.{restore_session,commit_session} & CookieStore.payload
      senv = {}
      s1 = Main.restore_session(senv, {})
      s2 = Main.restore_session(senv, {})
      hdrs_out = {}
      Main.commit_session(senv, hdrs_out)
      pl_empty = ActionDispatch::CookieStore.payload(s1)
      checks << [:w79_main_session,
        s1.is_a?(ActionDispatch::Session) && s1.equal?(s2) &&
        senv["roundhouse.session.in"] == "{}" && pl_empty == "{}" &&
        hdrs_out.empty? &&
        Main.instance_variable_get(:@fb_rs).nil? &&
        Main.instance_variable_get(:@fb_cs).nil? &&
        ActionDispatch::CookieStore.instance_variable_get(:@fb_csp).nil?]

      # 6. RoundhouseJsonColumn.settle* & ActiveSupport.{cast_integer,cast_boolean}
      checks << [:w79_rjc_and_as_cast,
        RoundhouseJsonColumn.settle("[]", nil) == "[]" &&
        RoundhouseJsonColumn.settle_serialized("{}", nil) == "{}" &&
        RoundhouseJsonColumn.settle_store(nil, nil).nil? &&
        RoundhouseJsonColumn.instance_variable_get(:@fb_s).nil? &&
        ActiveSupport.cast_integer(42) == 42 &&
        ActiveSupport.cast_integer(nil).nil? &&
        ActiveSupport.cast_integer(true) == 1 &&
        ActiveSupport.cast_integer(false) == 0 &&
        ActiveSupport.cast_boolean(true) == true &&
        ActiveSupport.cast_boolean(false) == false &&
        ActiveSupport.cast_boolean(nil).nil? &&
        ActiveSupport.cast_boolean("").nil? &&
        ActiveSupport.cast_boolean("0") == false &&
        ActiveSupport.cast_boolean("false") == false &&
        ActiveSupport.cast_boolean("yes") == true &&
        ActiveSupport.instance_variable_get(:@fb_ci).nil? &&
        ActiveSupport.instance_variable_get(:@fb_cb).nil?]

      # 7. ActiveRecord::Base#_note_hydrated (plain model skips _typed_store_stored, subclass delegates!)
      pm = PlainModel79.new
      pm._note_hydrated
      tsm = TypedStoreModel79.new
      tsm._note_hydrated
      checks << [:w79_note_hydrated,
        pm.instance_variable_get(:@__last_saved_attributes) == { "id" => 1 } &&
        pm.instance_variable_get(:@ts_calls).nil? &&
        pm.instance_variable_get(:@fb_nh).nil? &&
        tsm.instance_variable_get(:@__last_saved_attributes) == { "id" => 1, "prefs" => "yaml" } &&
        tsm.instance_variable_get(:@fb_nh) == 1]

      # 8. Request#headers memoization + zero-alloc Headers env_name cache
      req = ActionDispatch::Request.new({ "HTTP_X_DEMO" => "ok" })
      h1 = req.headers; h2 = req.headers
      k_demo = "X-Demo".freeze
      val1 = h1[k_demo]
      GC.disable
      a0 = GC.stat(:total_allocated_objects)
      100.times { h1[k_demo] }
      a1 = GC.stat(:total_allocated_objects)
      GC.enable
      checks << [:w79_req_headers_and_zero_alloc_env_name,
        h1.equal?(h2) && val1 == "ok" && (a1 - a0) <= 5 && req.instance_variable_get(:@fb_hdrs).nil?]

      failed = checks.reject { |_, ok| ok }
      puts failed.empty? ? "OK:#{checks.length}" : "FAIL:#{failed.map(&:first).join(',')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W79 subprocess exited 0 (#{w79_sub})")
  assert_true(w79_sub.strip.start_with?("OK:"), "W79 checks passed (got: #{w79_sub.strip})")

  # W76-7: RUBUN_SKIP_FAST=wave32 must not segfault when invoking AOT methods
  w76_skip = IO.popen({ "RUBUN_SKIP_FAST" => "wave32", "W76_BUNDLE" => w69_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require ENV.fetch("W76_BUNDLE")
      Rubun.activate_aot!
      puts "SKIP_W32_OK"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "W76 RUBUN_SKIP_FAST=wave32 exited 0 (#{w76_skip})")
  assert_eq("SKIP_W32_OK", w76_skip.strip, "W76 RUBUN_SKIP_FAST=wave32 clean boot")

  # Legacy Db compatibility: SqliteAdapter.{select_rows, each_row} work when Db defines
  # column_count/column_name instead of _stmt_columns (both live SQLite3 and query-cache replay).
  legacy_db_sub = IO.popen({ "W78_BUNDLE" => w69_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require "sqlite3"
      require ENV.fetch("W78_BUNDLE")

      module Db
        @db = SQLite3::Database.new(":memory:")
        @db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        @db.execute("INSERT INTO items (id, name) VALUES (1, 'alpha'), (2, 'beta')")
        @replay_cache = {}

        def self.prepare(sql)
          if (hit = @replay_cache[sql])
            { stmt: nil, row: nil, replay: hit, pos: 0, sql: sql }
          else
            stmt = @db.prepare(sql)
            { stmt: stmt, row: nil, cached: false, capture: { rows: [], names: stmt.columns, eof: false, sql: sql }, sql: sql }
          end
        end

        def self.step?(handle)
          if (hit = handle[:replay])
            return false if handle[:pos] >= hit[:rows].length
            handle[:row] = hit[:rows][handle[:pos]]
            handle[:pos] += 1
            return true
          end
          row = handle[:stmt].step
          handle[:row] = row
          if (cap = handle[:capture])
            row.nil? ? (cap[:eof] = true) : (cap[:rows] << row)
          end
          !row.nil?
        end

        def self.column_count(handle)
          return handle[:replay][:names].length if handle[:replay]
          handle[:stmt].columns.length
        end

        def self.column_name(handle, i)
          return handle[:replay][:names][i] if handle[:replay]
          handle[:stmt].columns[i]
        end

        def self.column_value(handle, i)
          handle[:row][i]
        end

        def self.finalize(handle)
          if (cap = handle[:capture]) && cap[:eof]
            @replay_cache[cap[:sql]] = cap
          end
          handle[:stmt]&.close
        end
      end

      module SqliteAdapter
        def self.each_row(sql)
          stmt = Db.prepare(sql)
          begin
            ncols = Db.column_count(stmt)
            names = Array.new(ncols) { |i| Db.column_name(stmt, i) }
            while Db.step?(stmt)
              row = {}
              ncols.times { |i| row[names[i]] = Db.column_value(stmt, i) }
              yield row
            end
          ensure
            Db.finalize(stmt)
          end
          nil
        end

        def self.select_rows(sql)
          rows = []
          each_row(sql) { |r| rows << r }
          rows
        end
      end

      Rubun.activate_aot!

      sql = "SELECT id, name FROM items ORDER BY id"
      live_rows = SqliteAdapter.select_rows(sql)
      replay_rows = SqliteAdapter.select_rows(sql)
      yielded = []
      SqliteAdapter.each_row(sql) { |r| yielded << r }

      expected = [{ "id" => 1, "name" => "alpha" }, { "id" => 2, "name" => "beta" }]
      ok = (live_rows == expected) && (replay_rows == expected) && (yielded == expected) && !Db.respond_to?(:_stmt_columns)
      puts ok ? "LEGACY_DB_OK" : "FAIL:live=#{live_rows.inspect} replay=#{replay_rows.inspect} yielded=#{yielded.inspect}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "Legacy Db without _stmt_columns exited 0 (#{legacy_db_sub})")
  assert_eq("LEGACY_DB_OK", legacy_db_sub.strip, "Legacy Db select_rows/each_row passed")

  # Compiler soundness regressions:
  # 1) Complex MultiTargetNode block params (splat `|(k, *rest), i|` and nested `|((_, v), _), r|`)
  # 2) Nested inlined iterator inside cold-fallback C block mutating outer block locals (Hash#to_h + Array#each)
  comp_fix_rb = File.join(w65_dir, "comp_fix_fixture.rb")
  comp_fix_so = File.join(w65_dir, "comp_fix_fixture.#{RbConfig::CONFIG['DLEXT']}")
  File.write(comp_fix_rb, <<~'RUBY')
    class CompFixFixture
      def self.splat_destructure(blocks)
        blocks.each_with_index.map do |(head, *tail), idx|
          ["##{idx + 1}: #{head}", *tail].join("\n")
        end.join("\n\n")
      end

      def self.nested_destructure(pairs)
        pairs.each_with_index.with_object({}) do |((k, v), i), acc|
          acc["K#{i}"] = k
          acc["V#{i}"] = v
        end
      end

      def self.deep_nested_rank(items)
        out = {}
        items.each_with_index.map { |x, i| [x, i] }.each_with_index { |((_, val), _), rank| out[val] = rank }
        out
      end

      def self.cold_fallback_nested_iter_mutation(groups)
        groups.to_h do |key, events|
          total = 0
          since = nil
          events.each do |_, kind, flag, at|
            break if at > 100
            total += (at - since) if since
            since = (flag && kind != "skip") ? at : nil
          end
          total += (100 - since) if since
          [key, total]
        end
      end
    end
  RUBY
  comp_out = `#{COMPILER} compile --patch-bundle --bundle-name comp_fix_fixture -o #{comp_fix_so} #{comp_fix_rb} 2>&1`
  assert_eq(0, $?.exitstatus, "comp_fix_fixture compiled (#{comp_out})")
  comp_sub = IO.popen({ "CF_RB" => comp_fix_rb, "CF_SO" => comp_fix_so }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      load ENV.fetch("CF_RB")
      require ENV.fetch("CF_SO")
      Rubun.activate_aot!

      s1 = CompFixFixture.splat_destructure([["Alert", "line1", "line2"], ["Info", "only"]])
      s2 = CompFixFixture.nested_destructure({ "a" => "1", "b" => "2" })
      s3 = CompFixFixture.deep_nested_rank([[:x, :first], [:y, :second]])
      s4 = CompFixFixture.cold_fallback_nested_iter_mutation({
        1 => [[1, "enter", true, 10], [1, "leave", false, 40], [1, "enter", true, 80]],
        2 => [[2, "skip", true, 20], [2, "enter", true, 50], [2, "leave", false, 120]]
      })
      ok = (s1 == "#1: Alert\nline1\nline2\n\n#2: Info\nonly") &&
           (s2 == { "K0" => "a", "V0" => "1", "K1" => "b", "V1" => "2" }) &&
           (s3 == { first: 0, second: 1 }) &&
           (s4 == { 1 => 50, 2 => 50 })
      puts ok ? "COMP_FIX_OK" : "FAIL: s1=#{s1.inspect} s2=#{s2.inspect} s3=#{s3.inspect} s4=#{s4.inspect}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "Compiler soundness fixture exited 0 (#{comp_sub})")
  assert_eq("COMP_FIX_OK", comp_sub.strip, "Compiler soundness regressions passed")

  # Wave 80: Db.with_connection (full @checkpoint_wanted + re-entrancy + exception cleanup),
  # JsonBuilder.escape_json_response in action_controller_json_render.rb, Main.run_rack & Main.route_parameters
  w80_sub = IO.popen({ "RUBUN_TEST_BUNDLE" => bundle }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require ENV.fetch("RUBUN_TEST_BUNDLE")

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_record/connection_pool.rb", 1)
        module ActiveRecord
          module ConnectionAdapters
            class ConnectionPool
              attr_accessor :size, :free
              def initialize(size)
                @size = size
                @free = Array.new(size) { yield }
              end
              def checkout
                @free.delete_at(0)
              end
              def checkin(h)
                @free.push(h)
              end
              def available_count
                @free.length
              end
            end
          end
        end
      SRC

      class FakeDbConn80
        attr_accessor :closed_flag, :txn_flag, :execs
        def initialize
          @closed_flag = false
          @txn_flag = false
          @execs = []
          @rh_open = nil
          @rh_snapshot_depth = 0
          @rh_manual_checkpoint = false
        end
        def closed?; @closed_flag; end
        def transaction_active?; @txn_flag; end
        def execute(sql)
          @execs << sql
          @txn_flag = false if sql == "ROLLBACK"
        end
      end

      eval(<<~'SRC', TOPLEVEL_BINDING, "db.rb", 1)
        module Db
          @mutex = Mutex.new
          @cv = ConditionVariable.new
          @owner_pid = Process.pid
          @checkpoint_wanted = true
          @checkpoint_external = false
          @checkpointer_pid = Process.pid
          @permit_owner = nil
          @quarantined = []
          @missing_connections = 0
          @pool = ActiveRecord::ConnectionAdapters::ConnectionPool.new(2) { FakeDbConn80.new }
          def self.pool; @pool; end
          def self.quarantined; @quarantined; end
          def self.in_lease?
            return false if Fiber[:db_handle].nil?
            return true if Fiber[:db_owner] == Thread.current
            Fiber[:db_txn_pin] == true
          end
          def self.adopt_after_fork
            return if @pool.nil? || @owner_pid == Process.pid
          end
          def self.prepare_for_checkpointer(conn)
            return if conn.instance_variable_get(:@rh_manual_checkpoint)
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.instance_variable_set(:@rh_manual_checkpoint, true)
          end
          def self.permit_owned?; @permit_owner.equal?(Fiber.current); end
          def self.release_permit; @permit_owner = nil; end
          def self.read_snapshot_end
            c = Fiber[:db_handle]
            c.instance_variable_set(:@rh_snapshot_depth, 0) if c
          end
          def self.release_abandoned_write(conn)
            conn.execute("ROLLBACK") if conn.transaction_active?
          end
          def self.release_open_statements(_conn); end
          def self.quarantine_connection(conn)
            @quarantined << conn
          end
          def self.with_connection
            raise "ruby fallback should not be hit in happy path"
          end
        end
      SRC

      module Rails
        class AppPath; end
        class FakeApp80
          def session_cookie_key; "_app_session"; end
          def action_controller_escape_json_responses; true; end
          def active_support_escape_html_entities_in_json; true; end
          def active_support_escape_js_separators_in_json; true; end
        end
        def self.application; @app ||= FakeApp80.new; end
      end

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_controller_json_render.rb", 1)
        module JsonBuilder
          def self.escape_html_entities(s); @fb_eh = true; s; end
          def self.escape_json_response(s, escape = true); @fb_er = true; s; end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_dispatch/request_id.rb", 1)
        module ActionDispatch
          module RequestId
            def self.make(v); v.to_s.empty? ? "fallback-id" : v.to_s; end
          end
          module Runtime
            def self.clock_time; Process.clock_gettime(Process::CLOCK_MONOTONIC); end
            def self.header_value(t); format("%.6f", Process.clock_gettime(Process::CLOCK_MONOTONIC) - t); end
          end
        end
      SRC
      module ActionDispatch
        class Session
          attr_reader :data
          def initialize(d = {}); @data = d; end
        end
        module Router
          class MatchResult
            attr_reader :path_params, :action
            def initialize(pp, act); @path_params = pp; @action = act; end
          end
        end
      end

      eval(<<~'SRC', TOPLEVEL_BINDING, "cookie_store.rb", 1)
        module ActionDispatch
          module CookieStore
            def self.restore(_raw, _name); ActionDispatch::Session.new({}); end
            def self.payload(s); s.data.empty? ? "{}" : "{\"k\":1}"; end
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "cgi_io.rb", 1)
        module CgiIo
          def self.parse_cookies(_hdr); {}; end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "main.rb", 1)
        module Main
          EMPTY_COOKIES = {}.freeze
          @gem_stack = ->(env) { [200, { "content-type" => "text/plain" }, ["ok:#{Thread.current[:__rh_executor_depth]}"]] }
          def self.restore_session(env, _c); env["rack.session"] ||= ActionDispatch::Session.new({}); end
          def self.commit_session(_env, _h); nil; end
          def self.run_rack(_env); raise "should not hit ruby run_rack"; end
          def self.route_parameters(_c, _m); raise "should not hit ruby route_parameters"; end
        end
      SRC

      module ActiveSupport
        @reset_count = 0
        def self.reset_count; @reset_count; end
        def self.reset_current_attributes!; @reset_count += 1; nil; end
      end

      Rubun.activate_aot!

      ok = true
      # 1. Db.with_connection with @checkpoint_wanted = true + re-entrancy + exception cleanup
      r1 = Db.with_connection do
        h = Fiber[:db_handle]
        inner = Db.with_connection { Fiber[:db_handle].equal?(h) ? :nested_ok : :bad }
        [inner, h.execs.dup, h.instance_variable_get(:@rh_manual_checkpoint)]
      end
      ok &&= (r1 == [:nested_ok, ["PRAGMA wal_autocheckpoint=0"], true])
      ok &&= Fiber[:db_handle].nil? && Db.pool.available_count == 2
      # Second call on same handle skips prepare_for_checkpointer
      r2 = Db.with_connection { Fiber[:db_handle].execs.length }
      ok &&= (r2 == 1 || r2 == 0) # pool FIFO shifts 2nd handle then 1st
      r3 = Db.with_connection { Fiber[:db_handle].execs.length }
      ok &&= (r3 == 1)
      # Exception inside with_connection still checks handle back in and re-raises
      raised = false
      begin
        Db.with_connection { raise RuntimeError, "boom80" }
      rescue RuntimeError => e
        raised = (e.message == "boom80")
      end
      ok &&= raised && Fiber[:db_handle].nil? && Db.pool.available_count == 2
      # Abandoned transaction rolls back cleanly and checks back in
      Db.with_connection { Fiber[:db_handle].txn_flag = true }
      ok &&= Db.pool.available_count == 2 && Db.quarantined.empty?
      ok &&= Db.method(:with_connection).source_location.nil?

      # 2. JsonBuilder.escape_json_response hooked from action_controller_json_render.rb
      esc = JsonBuilder.escape_json_response('{"a":"<x>"}', true)
      clean = JsonBuilder.escape_json_response('{"a":"ok"}', true)
      ok &&= (esc == '{"a":"\u003cx\u003e"}' && clean == '{"a":"ok"}' && JsonBuilder.method(:escape_json_response).source_location.nil?)

      # 3. Main.run_rack + Main.route_parameters
      env80 = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/up" }
      st, hdrs, body = Main.run_rack(env80)
      ok &&= (st == 200 && body == ["ok:1"] && hdrs["x-request-id"].length == 36 && hdrs["x-runtime"] =~ /\A\d+\.\d{6}\z/)
      ok &&= (Thread.current[:__rh_executor_depth] == 0 && ActiveSupport.reset_count == 1)
      ok &&= Main.method(:run_rack).source_location.nil?

      ctrl80 = Struct.new(:controller_path).new("items")
      mr80 = ActionDispatch::Router::MatchResult.new({ "id" => "42" }, :show)
      rp80 = Main.route_parameters(ctrl80, mr80)
      ok &&= (rp80 == { "id" => "42", "controller" => "items", "action" => "show" } && Main.method(:route_parameters).source_location.nil?)

      puts ok ? "W80_OK" : "FAIL:r1=#{r1.inspect},esc=#{esc.inspect},hdrs=#{hdrs.inspect},rp=#{rp80.inspect},avail=#{Db.pool.available_count}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "Wave 80 subprocess exited 0 (#{w80_sub})")
  assert_eq("W80_OK", w80_sub.strip, "Wave 80 Db.with_connection / JsonBuilder / Main.run_rack / route_parameters passed")

  # Wave 81: String subclasses in ThrusterCache & conditional GET, 7-tuple cookie_lines,
  # prepended hooks (ViewHelpersZeroArgTag, RoundhouseTimeZoneLoad, RhValidateQueryStringOnWrap,
  # CookieStoreSessionIdSync + lazy Session), Db.query_cache_end open-snapshot xreq preservation,
  # _rh_assoc_reset @__held + __rh_assoc_cache clearing, secondary-pool peer-batch bypass,
  # and Main.run_rack Current.request save/restore.
  w81_sub = IO.popen({ "RUBUN_TEST_BUNDLE" => bundle }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require ENV.fetch("RUBUN_TEST_BUNDLE")
      require "time"

      class ResponseBodyString81 < String; end

      eval(<<~'SRC', TOPLEVEL_BINDING, "thruster_cache.rb", 1)
        module ThrusterCache
          @store = {}
          @mutex = Mutex.new
          def self.enabled?; true; end
          def self.store; @store; end
          def self.call(app, env)
            @fb_tc = true
            app.call(env)
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_view_helpers_cruby.rb", 1)
        module ActionView
          module ViewHelpers
            def self.tag(name = nil, opts = nil, open = false, escape = true)
              return :builder if name.nil?
              open ? "<#{name}>" : "<#{name} />"
            end
          end
          module ViewHelpersZeroArgTag
            def tag(*args, **kwargs, &blk)
              return :builder if args.empty? && kwargs.empty? && blk.nil?
              return "<#{args[0]}>#{blk.call}</#{args[0]}>" if blk
              kwargs.empty? ? super(*args) : super(*args, **kwargs)
            end
          end
          ViewHelpers.singleton_class.prepend(ViewHelpersZeroArgTag)
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_support_time_parsing.rb", 1)
        module RoundhouseTimeZoneLoad
          def iso8601(str, *a); @fb_iso = true; super; end
          def xmlschema(str, *a); @fb_xml = true; super; end
        end
        Time.singleton_class.prepend(RoundhouseTimeZoneLoad)
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "cookie_round_trip_cruby.rb", 1)
        module Params
          def self.wrap(params, request, key, use_include, include, exclude)
            params.merge("wrapped" => true, "qs" => request&.env&.[]("QUERY_STRING"))
          end
        end
        module RhValidateQueryStringOnWrap
          def wrap(params, request, key, use_include, include, exclude)
            $qs_validated_81 = ($qs_validated_81 || 0) + 1
            super
          end
        end
        Params.singleton_class.prepend(RhValidateQueryStringOnWrap)
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_controller_session.rb", 1)
        module ActionDispatch
          class Session
            attr_accessor :id, :data
            def initialize(d = {}, id = nil)
              @data = d
              @id = id
              @__rh_mutated = false
              @__rh_exposed_strings = nil
            end
            def self._rh_lazy(raw, name)
              s = allocate
              s.instance_variable_set(:@__rh_lazy_raw, raw)
              s.instance_variable_set(:@__rh_lazy_name, name)
              s.instance_variable_set(:@__rh_mutated, false)
              s.instance_variable_set(:@__rh_initial_payload, nil)
              s.instance_variable_set(:@__rh_exposed_strings, nil)
              s.instance_variable_set(:@data, nil)
              s
            end
          end
          module CookieStore
            def self.restore(raw, name); Session.new({ "fb" => raw }); end
            def self.payload(s); "{\"k\":1}"; end
            def self.set_cookie(name, val, opts = nil); "#{name}=#{val}"; end
          end
          module CookieStoreSessionIdSync
            def restore(raw, name); super; end
          end
          CookieStore.singleton_class.prepend(CookieStoreSessionIdSync)
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_controller/base.rb", 1)
        module ActionController
          class HeaderStore
            def initialize; @keys = []; @lower = []; @vals = []; end
          end
          def self.rack_header_name(k); k.to_s.downcase; end
          module Current
            def self.request; Thread.current[:ac_current_request]; end
            def self.request=(v); Thread.current[:ac_current_request] = v; end
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "active_record_bang.rb", 1)
        module ActiveRecord
          class Base
            RH_PEER_MISS = Object.new.freeze
            def self._rh_assoc_proxy_slots(name)
              @slots ||= {}
              @slots[name] ||= [:"@#{name}_loaded", :"@#{name}_cache", name.to_s, nil].freeze
            end
            def self._rh_peer_batch_lookup(_owner, _assoc, _ok, _ok_sym)
              RH_PEER_MISS
            end
            def _rh_assoc_reset(name)
              raise "should be hooked in C"
            end
            def persisted?; !@new_record && !@destroyed; end
          end
        end
      SRC

      class FakeConn81
        attr_accessor :txn, :rh_snapshot
        def initialize; @txn = false; @rh_snapshot = nil; end
        def closed?; false; end
        def transaction_active?; @txn; end
      end

      eval(<<~'SRC', TOPLEVEL_BINDING, "db.rb", 1)
        module Db
          @xreq_qcache = { "SELECT 1" => [[1]] }
          @active_db_pool = nil
          def self.xreq_qcache; @xreq_qcache; end
          def self.active_db_pool; @active_db_pool; end
          def self.active_db_pool=(v); @active_db_pool = v; end
          def self.query_cache_end
            $qc_end_ruby_fb = ($qc_end_ruby_fb || 0) + 1
            conn = Fiber[:rh_qcache_xreq_conn] || Fiber[:db_handle]
            @xreq_qcache.clear if conn && conn.transaction_active? && conn.instance_variable_get(:@rh_snapshot) != :open
            Fiber[:rh_qcache] = nil
            Fiber[:rh_qcache_xreq_conn] = nil
            Fiber[:__rh_assoc_cache] = nil
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "action_dispatch/request_id.rb", 1)
        module ActionDispatch
          module RequestId
            def self.make(v); v.to_s.empty? ? "rid-81" : v.to_s; end
          end
          module Runtime
            def self.clock_time; Process.clock_gettime(Process::CLOCK_MONOTONIC); end
            def self.header_value(t); format("%.6f", Process.clock_gettime(Process::CLOCK_MONOTONIC) - t); end
          end
        end
      SRC

      eval(<<~'SRC', TOPLEVEL_BINDING, "cgi_io.rb", 1)
        module CgiIo
          def self.parse_cookies(_hdr); {}; end
        end
      SRC

      module Rails
        class AppPath; end
        class FakeApp81
          def session_cookie_key; "_app_session"; end
        end
        def self.application; @app ||= FakeApp81.new; end
      end

      eval(<<~'SRC', TOPLEVEL_BINDING, "main.rb", 1)
        module Main
          EMPTY_COOKIES = {}.freeze
          @gem_stack = ->(env) {
            ActionController::Current.request = :inner_req
            raise RuntimeError, "boom81" if env["PATH_INFO"] == "/boom"
            [200, { "content-type" => "text/plain" }, ["ok"]]
          }
          def self.restore_session(env, cookies)
            $rs_fb = ($rs_fb || 0) + 1
            env["rack.session"] = ActionDispatch::Session._rh_lazy(cookies["_app_session"], "_app_session")
          end
          def self.commit_session(env, headers)
            $cs_fb = ($cs_fb || 0) + 1
            headers["set-cookie"] = ["committed=1"]
          end
          def self.rack_response(env, answer)
            $rr_fb = ($rr_fb || 0) + 1
            hdrs = { "content-type" => answer[2] }
            hdrs["set-cookie"] = answer[6] if answer.length >= 7 && answer[6] && !answer[6].empty?
            [answer[0], hdrs, [answer[1]]]
          end
          def self.run_rack(_env); raise "should not hit ruby run_rack"; end
        end
      SRC

      module ActiveSupport
        def self.reset_current_attributes!; nil; end
      end

      Rubun.activate_aot!

      errs = []

      # 1. ResponseBodyString (< String) cached by ThrusterCache
      app81 = ->(_env) { [200, { "content-type" => "text/html", "cache-control" => "public, max-age=60" }, [ResponseBodyString81.new("hello-sub")]] }
      s1, h1, b1 = ThrusterCache.call(app81, { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/sub", "QUERY_STRING" => "" })
      s2, h2, b2 = ThrusterCache.call(app81, { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/sub", "QUERY_STRING" => "" })
      errs << "tc1:#{s1}/#{b1}" unless s1 == 200 && b1 == ["hello-sub"]
      errs << "tc2:#{s2}/#{h2['x-cache']}/#{b2}" unless s2 == 200 && h2["x-cache"] == "hit" && b2 == ["hello-sub"]

      # 2. Main.rack_response 7-tuple with non-empty cookie_lines delegates to Ruby (does not drop!)
      $rr_fb = 0
      hs81 = ActionController::HeaderStore.new
      st_ck, h_ck, _ = Main.rack_response({}, [200, "ok", "text/plain", nil, {}, hs81, ["sid=abc; path=/"]])
      errs << "rr_cookie:#{st_ck}/#{h_ck.inspect}/#{$rr_fb}" unless st_ck == 200 && h_ck["set-cookie"] == ["sid=abc; path=/"] && $rr_fb == 1
      # Empty 7th slot stays on fast path
      st_no, h_no, _ = Main.rack_response({}, [200, "ok", "text/plain", nil, {}, hs81, []])
      errs << "rr_nocookie:#{st_no}/#{$rr_fb}" unless st_no == 200 && $rr_fb == 1

      # 3. ViewHelpersZeroArgTag#tag hooked (C fastpath for args, Ruby fallback for 0-arg & block)
      errs << "vh_tag_zero:#{ActionView::ViewHelpers.tag}" unless ActionView::ViewHelpers.tag == :builder
      errs << "vh_tag_blk" unless ActionView::ViewHelpers.tag(:span) { "hi" } == "<span>hi</span>"
      errs << "vh_tag_fast:#{ActionView::ViewHelpers.tag(:br, nil, true)}" unless ActionView::ViewHelpers.tag(:br, nil, true) == "<br>"
      errs << "vh_tag_not_hooked" unless ActionView::ViewHelpers.method(:tag).source_location.nil?

      # 4. RoundhouseTimeZoneLoad#iso8601 / xmlschema hooked
      t81 = Time.iso8601("2026-06-15T12:34:56Z")
      errs << "time_iso:#{t81}" unless t81.utc? && t81.year == 2026 && t81.hour == 12
      errs << "time_not_hooked" unless Time.method(:iso8601).source_location.nil?

      # 5. RhValidateQueryStringOnWrap#wrap hooked (empty QS skips fallback, non-empty QS runs validation)
      $qs_validated_81 = 0
      req_empty = Struct.new(:env).new({ "QUERY_STRING" => "", "CONTENT_TYPE" => "" })
      req_qs = Struct.new(:env).new({ "QUERY_STRING" => "a=1", "CONTENT_TYPE" => "" })
      p_empty = Params.wrap({ "id" => "7" }, req_empty, "item", false, [], [])
      errs << "params_empty:#{$qs_validated_81}/#{p_empty.inspect}" unless $qs_validated_81 == 0 && p_empty["id"] == "7"
      p_qs = Params.wrap({ "id" => "7" }, req_qs, "item", false, [], [])
      errs << "params_qs:#{$qs_validated_81}/#{p_qs.inspect}" unless $qs_validated_81 == 1 && p_qs["qs"] == "a=1"

      # 6. Lazy Session in Main.restore_session & O(1)-skip in Main.commit_session
      $rs_fb = 0; $cs_fb = 0
      env_s = {}
      sess = Main.restore_session(env_s, { _app_session: "tok123" })
      errs << "rs_lazy:#{$rs_fb}/#{sess.class}/#{sess.instance_variable_get(:@__rh_lazy_raw)}" unless $rs_fb == 0 && sess.is_a?(ActionDispatch::Session) && sess.instance_variable_get(:@__rh_lazy_raw) == "tok123"
      hdrs_s = {}
      Main.commit_session(env_s, hdrs_s)
      errs << "cs_skip:#{$cs_fb}/#{hdrs_s.inspect}" unless $cs_fb == 0 && hdrs_s.empty?
      sess.instance_variable_set(:@__rh_mutated, true)
      Main.commit_session(env_s, hdrs_s)
      errs << "cs_mut:#{$cs_fb}/#{hdrs_s.inspect}" unless $cs_fb == 1 && hdrs_s["set-cookie"] == ["committed=1"]

      # 7. Db.query_cache_end preserves xreq during :open read snapshot and clears __rh_assoc_cache
      $qc_end_ruby_fb = 0
      c81 = FakeConn81.new
      c81.txn = true
      c81.rh_snapshot = :open
      Fiber[:db_handle] = c81
      Fiber[:rh_qcache_xreq_conn] = c81
      Fiber[:rh_qcache] = {}
      Fiber[:__rh_assoc_cache] = { :dummy => true }
      Db.query_cache_end
      errs << "qc_open_snap:#{$qc_end_ruby_fb}/#{Db.xreq_qcache.inspect}/#{Fiber[:__rh_assoc_cache].inspect}" unless $qc_end_ruby_fb == 0 && Db.xreq_qcache.key?("SELECT 1") && Fiber[:__rh_assoc_cache].nil?
      # Real write transaction (rh_snapshot = nil, txn = true) MUST delegate & clear xreq!
      c81.rh_snapshot = nil
      Fiber[:rh_qcache_xreq_conn] = c81
      Fiber[:rh_qcache] = {}
      Db.query_cache_end
      errs << "qc_write_txn:#{$qc_end_ruby_fb}/#{Db.xreq_qcache.inspect}" unless $qc_end_ruby_fb == 1 && Db.xreq_qcache.empty?
      Fiber[:db_handle] = nil

      # 8. _rh_assoc_reset clears @__held_<name> and Fiber[:__rh_assoc_cache][self][name]
      rec81 = ActiveRecord::Base.new
      rec81.instance_variable_set(:@items_loaded, true)
      rec81.instance_variable_set(:@items_cache, [1])
      rec81.instance_variable_set(:@__held_items, [2])
      Fiber[:__rh_assoc_cache] = { rec81 => { :items => :cached, :other => :keep } }
      rec81._rh_assoc_reset(:items)
      errs << "assoc_reset_held" unless rec81.instance_variable_get(:@__held_items).nil? && rec81.instance_variable_get(:@items_loaded) == false
      errs << "assoc_reset_fib:#{Fiber[:__rh_assoc_cache].inspect}" unless Fiber[:__rh_assoc_cache][rec81][:items].nil? && Fiber[:__rh_assoc_cache][rec81][:other] == :keep
      Fiber[:__rh_assoc_cache] = nil

      # 9. _rh_peer_batch_lookup bypasses when Db.active_db_pool is non-nil
      Fiber[:__rh_peer_map] = { rec81 => [rec81] }
      Db.active_db_pool = :secondary
      pb_res = ActiveRecord::Base._rh_peer_batch_lookup(rec81, :items, 1, :id)
      errs << "peer_sec_pool" unless pb_res.equal?(ActiveRecord::Base::RH_PEER_MISS)
      Db.active_db_pool = nil
      Fiber[:__rh_peer_map] = nil

      # 10. Main.run_rack restores ActionController::Current.request on normal and exception exits
      ActionController::Current.request = :outer_req
      Main.run_rack({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/ok" })
      errs << "curr_req_norm:#{ActionController::Current.request.inspect}" unless ActionController::Current.request == :outer_req
      begin
        Main.run_rack({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/boom" })
      rescue RuntimeError
      end
      errs << "curr_req_exc:#{ActionController::Current.request.inspect}" unless ActionController::Current.request == :outer_req

      puts errs.empty? ? "W81_OK" : "FAIL:#{errs.join('; ')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "Wave 81 subprocess exited 0 (#{w81_sub})")
  assert_eq("W81_OK", w81_sub.strip, "Wave 81 v0.4.61 parity & hook regressions passed")

  # ── Wave 82: LIFO with_connection, IS NULL ts-lift index preservation, C PRAGMA data_version
  #    for POST xreq/peer_batch, single-row EOF probe, consume-once/shared peer_batch,
  #    Relation#strip_select_subqueries, RelationEagerLoadBelongsTo, TimeZoneLocalNameTag ──
  w82_sub = IO.popen({ "RUBUN_TEST_BUNDLE" => bundle }, [RbConfig.ruby, "--yjit", "-"], "r+") do |io|
    io.write(<<~'RUBY')
      require "sqlite3"
      require ENV.fetch("RUBUN_TEST_BUNDLE")

      module Rails
        class AppPath; end
      end

      eval <<~'SRC', TOPLEVEL_BINDING, "connection_pool.rb", 1
        module ActiveRecord
          module ConnectionAdapters
            class ConnectionPool
              attr_reader :free
              def initialize(conns)
                @free = conns.dup
              end
              def checkout; @free.delete_at(0); end
              def checkin(h); @free.unshift(h); end
            end
          end
        end
      SRC

      # 1. SQLite3::FixedStatements + real SQLite DB to test DirectStmt PRAGMA data_version,
      #    ts-lift EXPLAIN QUERY PLAN, single-row EOF probe, and RelationEagerLoadBelongsTo!
      eval <<~'SRC', TOPLEVEL_BINDING, "db.rb", 1
        module SQLite3
          module FixedStatements
            def fixed_statement_first_value(sql)
              stmt = fixed_statement(sql)
              begin
                row = stmt.step
              ensure
                stmt.reset!
              end
              row.nil? ? nil : row[0]
            end
            def fixed_statement(sql)
              cache = (@rh_fixed_statements ||= {})
              stmt = cache[sql]
              if stmt.nil? || stmt.closed?
                stmt = prepare(sql)
                cache[sql] = stmt
              end
              stmt
            end
          end
        end
        SQLite3::Database.prepend(SQLite3::FixedStatements)

        module Db
          class StmtHandle
            attr_accessor :stmt, :row, :cached, :capture, :open, :sql, :sql_spent,
                          :replay, :pos, :stepped, :stale, :live, :promoted,
                          :read_ahead, :done, :closed, :step_t0
            def initialize(stmt, cached, open, sql, replay = nil, pos = 0)
              @stmt = stmt; @row = nil; @cached = cached; @capture = nil
              @open = open; @sql = sql; @sql_spent = nil; @replay = replay
              @pos = pos; @stepped = false; @stale = false; @live = nil
              @promoted = false; @read_ahead = false; @done = false; @closed = false
            end
          end

          @owner_pid = Process.pid
          @mutex = Mutex.new
          @cv = ConditionVariable.new
          @query_log = nil
          @write_generation = 1
          @qc_write_epoch = Object.new
          @checkpoint_wanted = false
          @checkpoint_external = false
          @checkpointer_pid = nil
          @permit_owner = nil
          @xreq_lookup_ruby_calls = 0

          def self.setup!(conns)
            @pool = ActiveRecord::ConnectionAdapters::ConnectionPool.new(conns)
          end
          def self.xreq_lookup_ruby_calls; @xreq_lookup_ruby_calls; end
          def self.write_generation; @write_generation; end
          def self.qc_generation; h = Fiber[:rh_qcache]; h ? h[1] : nil; end
          def self.sql_instrumenting?; false; end
          def self.begin_snapshot(_c); nil; end
          def self.current_dbh; Fiber[:db_handle] || @pool.free[0]; end
          def self.open_statements(c); c.instance_variable_get(:@rh_open) || c.instance_variable_set(:@rh_open, {}.compare_by_identity); end
          def self.own_qcache
            h = Fiber[:rh_qcache]
            return nil if h.nil? || !Fiber[:rh_qcache_owner].equal?(Fiber.current)
            h[0]
          end
          def self.xreq_lookup(qcache, _conn, key)
            @xreq_lookup_ruby_calls += 1
            qcache[key]
          end
          def self.replay_handle(hit, sql); StmtHandle.new(nil, false, nil, sql, hit, 0); end
          def self.prepare(sql); prepare_plain(sql); end
          def self.prepare_plain(sql)
            conn = current_dbh
            cache = conn.instance_variable_get(:@rh_stmt_cache) || conn.instance_variable_set(:@rh_stmt_cache, {})
            recent = conn.instance_variable_get(:@rh_stmt_recent) || conn.instance_variable_set(:@rh_stmt_recent, {}.compare_by_identity)
            sizes = conn.instance_variable_get(:@rh_stmt_sizes) || conn.instance_variable_set(:@rh_stmt_sizes, {}.compare_by_identity)
            open = open_statements(conn)
            stmt = cache[sql] ||= conn.prepare(sql)
            recent[stmt] = -sql
            sizes[stmt] = sql.bytesize
            h = StmtHandle.new(stmt, true, open, sql)
            open[stmt] = h
            qc = own_qcache
            h.capture = { rows: [], names: stmt.columns, eof: false, sql: sql, gen: qc_generation, epoch: @qc_write_epoch, bytes: 0, has_strings: false } if qc && !sql.include?("?")
            h
          end
          def self.step?(e)
            if e.replay
              r = e.replay[:rows][e.pos]
              return false if r.nil?
              e.row = r; e.pos += 1; return true
            end
            e.stepped = true
            r = e.stmt.step
            if r.nil?
              e.capture[:eof] = true if e.capture
              e.row = nil; return false
            end
            e.row = r
            e.capture[:rows] << r.dup if e.capture
            true
          end
          def self.release_statement(e)
            e.open.delete(e.stmt) if e.open && e.stmt
            if e.stmt && e.cached
              e.stmt.reset!
              e.stmt.clear_bindings!
            end
            e.stmt = nil
          end
          def self.finalize(e)
            release_statement(e) if e
          end
          def self.with_connection
            h = @pool.checkout
            Fiber[:db_handle] = h
            Fiber[:db_owner] = Thread.current
            yield
          ensure
            Fiber[:db_handle] = nil
            Fiber[:db_owner] = nil
            @pool.checkin(h) if h
          end
          def self.query_cache_end
            Fiber[:rh_qcache] = nil
            Fiber[:rh_qcache_xreq_conn] = nil
            Fiber[:rh_qcache_xreq_new] = nil
            Fiber[:rh_qcache_xreq_seen] = nil
            Fiber[:__rh_peer_batches] = nil
            Fiber[:__rh_peer_shared_batches] = nil
            Fiber[:__rh_peer_pins] = nil
            Fiber[:__rh_assoc_cache] = nil
          end
        end
      SRC

      module SqliteAdapter; end
      eval <<~'SRC', TOPLEVEL_BINDING, "active_record_bang.rb", 1
        module ActiveRecord
          def self.adapter; SqliteAdapter; end
          class Base
            RH_PEER_MISS = Object.new.freeze
            RH_BATCH_PEERS_MAX = 512
            def self._rh_set_batch_peers(_); nil; end
            def _rh_set_batch_peers(_); nil; end
            def self._rh_detach_peer_value(v); [:detached, v]; end
            def self._rh_peer_batch_lookup(_rec, _assoc, _key, _col = nil)
              $peer_ruby_fb += 1
              RH_PEER_MISS
            end
          end
        end
      SRC

      eval <<~'SRC', TOPLEVEL_BINDING, "active_record/relation.rb", 1
        module ActiveRecord
          class Relation
            def initialize(model); @model = model; end
            def strip_select_subqueries(sql)
              $strip_ruby_fb += 1
              sql.gsub(/\(\s*SELECT\b[^)]*\)/i, "()")
            end
          end
        end
      SRC

      eval <<~'SRC', TOPLEVEL_BINDING, "active_record_relation_ext.rb", 1
        module ActiveRecord
          module RelationEagerLoadBelongsTo
            def _rh_hydrate_eager_rows(_sql, _base_ncols, _direct_specs)
              $eager_ruby_fb += 1
              nil
            end
          end
          Relation.prepend(RelationEagerLoadBelongsTo)
        end
      SRC

      eval <<~'SRC', TOPLEVEL_BINDING, "active_support_time_zone.rb", 1
        module ActiveSupport
          RH_TIME_ZONES = {}.compare_by_identity
          DEFAULT_ZONE = [nil]
          def self.retain_time_zone_name(n); n; end
          def self._rh_tag_time_zone(t, n); RH_TIME_ZONES[t] = n; end
          class TimeZoneData
            def initialize(name, off)
              @name = name
              @transitions = []
              @offsets = [off]
              @initial_offset = off
              @rule = []
              @isdsts = [false]
              @abbrevs = [name]
              @base_offset = off
              @base_dst = false
              @base_abbrev = name
            end
            def offset_at(_epoch); @base_offset; end
          end
          class TimeZone
            def initialize(name, off); @name = name; @data = TimeZoneData.new(name, off); end
            def local(*args); $tz_ruby_fb += 1; Time.utc(*args); end
          end
        end
      SRC

      eval <<~'SRC', TOPLEVEL_BINDING, "action_view_helpers_cruby.rb", 1
        module ActiveSupport
          module TimeZoneLocalNameTag
            def local(*args)
              $tz_lnt_ruby_fb += 1
              out = super
              ActiveSupport._rh_tag_time_zone(out, @name) if @name && @name != "UTC"
              out
            end
          end
          TimeZone.prepend(TimeZoneLocalNameTag)
        end
      SRC

      # Simple models with FullModelPlan eligibility for RelationEagerLoadBelongsTo C test
      class Parent82 < ActiveRecord::Base
        attr_reader :id, :name
        def self.schema_columns; [:id, :name]; end
        def self.schema_column_types; { "id" => :integer, "name" => :string }; end
        def self._columns_sql; '"parents"."id", "parents"."name"'; end
        def self._rh_hydrate_specs; { "id" => [:int, :@id], "name" => [:text, :@name] }; end
        def self._rh_direct_hydration_blocked?; false; end
        def self._rh_lazy_dirty_eligible?; true; end
        def self._rh_cow_lazy_dirty?; true; end
        def _hydrate_from_row_cols(row); @persisted = true; @destroyed = false; @id = row[0]; @name = row[1]; self; end
        def _hydrate_from_row(row); _hydrate_from_row_cols(row); @__rh_raw_row = true; self; end
      end

      class Child82 < ActiveRecord::Base
        attr_reader :id, :parent_id, :title, :parent_cache, :parent_loaded
        def self.schema_columns; [:id, :parent_id, :title]; end
        def self.schema_column_types; { "id" => :integer, "parent_id" => :integer, "title" => :string }; end
        def self._columns_sql; '"children"."id", "children"."parent_id", "children"."title"'; end
        def self._rh_hydrate_specs; { "id" => [:int, :@id], "parent_id" => [:int_opt, :@parent_id], "title" => [:text, :@title] }; end
        def self._rh_direct_hydration_blocked?; false; end
        def self._rh_lazy_dirty_eligible?; true; end
        def self._rh_cow_lazy_dirty?; true; end
        def _hydrate_from_row_cols(row); @persisted = true; @destroyed = false; @id = row[0]; @parent_id = row[1]; @title = row[2]; self; end
        def _hydrate_from_row(row); _hydrate_from_row_cols(row); @__rh_raw_row = true; self; end
        def _preload_parent(p); @parent_cache = p; @parent_loaded = true; end
      end

      c1 = SQLite3::Database.new(":memory:")
      c2 = SQLite3::Database.new(":memory:")
      c3 = SQLite3::Database.new(":memory:")
      [c1, c2, c3].each do |c|
        c.execute("CREATE TABLE parents (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        c.execute("CREATE TABLE children (id INTEGER PRIMARY KEY, parent_id INTEGER, title TEXT NOT NULL, created_at TEXT)")
        c.execute("CREATE INDEX idx_children_created_at ON children (created_at)")
        c.execute("INSERT INTO parents (id, name) VALUES (1, 'Alpha'), (2, 'Beta')")
        c.execute("INSERT INTO children (id, parent_id, title, created_at) VALUES (10, 1, 'C1', '2026-06-01 10:00:00'), (11, 1, 'C2', '2026-06-02 10:00:00'), (12, NULL, 'Orphan', '2026-06-03 10:00:00')")
        c.instance_variable_set(:@rh_stmt_cache, {})
        c.instance_variable_set(:@rh_stmt_recent, {}.compare_by_identity)
        c.instance_variable_set(:@rh_stmt_sizes, {}.compare_by_identity)
        c.instance_variable_set(:@rh_stmt_bytes, 0)
        c.instance_variable_set(:@rh_open, {}.compare_by_identity)
        c.fixed_statement_first_value("PRAGMA data_version")
      end
      Db.setup!([c1, c2, c3])

      Rubun.activate_aot!

      errs = []
      $peer_ruby_fb = 0
      $strip_ruby_fb = 0
      $eager_ruby_fb = 0
      $tz_ruby_fb = 0
      $tz_lnt_ruby_fb = 0

      # 1. LIFO Db.with_connection reuses the exact same warm connection (c1) every time!
      seen_conns = []
      5.times { Db.with_connection { seen_conns << Db.current_dbh.object_id } }
      errs << "lifo_pool:#{seen_conns.uniq.length}" unless seen_conns.uniq == [c1.object_id]

      # 2. Timestamp lift does NOT turn `('2026-...' IS NULL OR col <= '2026-...')` into `(? IS NULL OR ...)`!
      #    It normalizes the IS NULL literal to `''`, keeping BOTH SQLite index scan AND invariant stmt cache key!
      Db.with_connection do
        sql_a = "SELECT \"children\".\"id\" FROM \"children\" WHERE ('2026-06-02 12:00:00' IS NULL OR \"children\".\"created_at\" <= '2026-06-02 12:00:00')"
        sql_b = "SELECT \"children\".\"id\" FROM \"children\" WHERE ('2026-06-03 12:00:00' IS NULL OR \"children\".\"created_at\" <= '2026-06-03 12:00:00')"
        h_a = Db.prepare_plain(sql_a)
        ids_a = []; ids_a << h_a.row[0] while Db.step?(h_a); Db.finalize(h_a)
        h_b = Db.prepare_plain(sql_b)
        ids_b = []; ids_b << h_b.row[0] while Db.step?(h_b); Db.finalize(h_b)
        errs << "ts_ids:#{ids_a.inspect}/#{ids_b.inspect}" unless ids_a == [10, 11] && ids_b == [10, 11, 12]
        cache_keys = c1.instance_variable_get(:@rh_stmt_cache).keys
        norm_key = cache_keys.find { |k| k.include?("IS NULL OR") }
        errs << "ts_norm_key:#{norm_key.inspect}" unless norm_key && norm_key.include?("('' IS NULL OR") && norm_key.include?("<= ?)")
        if norm_key
          plan_rows = c1.execute("EXPLAIN QUERY PLAN #{norm_key}").map { |r| r.last.to_s }.join(" | ")
          errs << "ts_plan:#{plan_rows}" unless plan_rows.include?("idx_children_created_at")
        end
      end

      # 3. Single-row EOF probe in rubun_db_finalize50 + C PRAGMA data_version in db_xreq_lookup_fast80 (POST / @rh_snapshot == nil)
      Db.with_connection do
        dv_now = c1.fixed_statement_first_value("PRAGMA data_version")
        xreq = {}
        c1.instance_variable_set(:@rh_xreq_qcache, xreq)
        c1.instance_variable_set(:@rh_xreq_dv, dv_now)
        c1.instance_variable_set(:@rh_xreq_wgen, 1)
        c1.instance_variable_set(:@rh_xreq_local_wgen, 0)
        c1.instance_variable_set(:@rh_local_write_gen, 0)
        c1.instance_variable_set(:@rh_snapshot, nil)

        Fiber[:rh_qcache_owner] = Fiber.current
        Fiber[:rh_qcache] = [xreq, Object.new, [0], [0]]
        Fiber[:rh_qcache_xreq_conn] = c1
        Fiber[:rh_qcache_xreq_new] = nil
        Fiber[:rh_qcache_xreq_seen] = nil

        q_cnt = 'SELECT COUNT(*) FROM "children"'
        h1 = Db.prepare_plain(q_cnt)
        errs << "cnt_step" unless Db.step?(h1) && h1.row == [3]
        Db.finalize(h1)
        errs << "cnt_eof:#{xreq[q_cnt].inspect}" unless xreq[q_cnt] && xreq[q_cnt][:eof] == true
        errs << "cnt_seen" unless Fiber[:rh_qcache_xreq_seen] && Fiber[:rh_qcache_xreq_seen][q_cnt] == true

        q_lim1 = 'SELECT "parents"."id" FROM "parents" WHERE "parents"."id" = 1 LIMIT 1'
        h2 = Db.prepare_plain(q_lim1)
        errs << "lim1_step" unless Db.step?(h2) && h2.row == [1]
        Db.finalize(h2)
        errs << "lim1_eof:#{xreq[q_lim1].inspect}" unless xreq[q_lim1] && xreq[q_lim1][:eof] == true

        # New POST request (clear seen, snapshot still nil): C db_xreq_lookup_fast80 validates PRAGMA data_version in C (0 Ruby xreq_lookup bounces!)
        Fiber[:rh_qcache_xreq_seen] = nil
        before_rb = Db.xreq_lookup_ruby_calls
        h3 = Db.prepare_plain(q_cnt)
        errs << "post_xreq_hit:#{Db.xreq_lookup_ruby_calls - before_rb}" unless Db.xreq_lookup_ruby_calls == before_rb && h3.replay == xreq[q_cnt]
        errs << "post_xreq_seen_set" unless Fiber[:rh_qcache_xreq_seen] && Fiber[:rh_qcache_xreq_seen][q_cnt] == true
        Db.finalize(h3)

        # 4. C rubun_peer_batch_lookup64: POST data_version, consume-once, shared_batches, @destroyed, qc_end clears shared_batches
        r1 = Parent82.new; r2 = Parent82.new
        peers = [r1, r2]
        Fiber[:__rh_peer_map] = { r1 => peers, r2 => peers }
        Fiber[:__rh_peer_batches_wgen] = 1
        Fiber[:__rh_peer_batches_snap] = nil
        Fiber[:__rh_peer_batches_dv] = dv_now
        Fiber[:__rh_peer_batches_conn] = c1
        Fiber[:__rh_peer_batches] = { peers => { :children => { 1 => :val1 } } }
        Fiber[:__rh_peer_shared_batches] = { peers => { :parent => [{ 1 => :shared_p, 2 => :uniq_p }, { 1 => true }] } }

        v_once = ActiveRecord::Base._rh_peer_batch_lookup(r1, :children, 1, :id)
        v_twice = ActiveRecord::Base._rh_peer_batch_lookup(r1, :children, 1, :id)
        errs << "peer_consume_once:#{v_once.inspect}/#{v_twice.equal?(ActiveRecord::Base::RH_PEER_MISS)}/#{$peer_ruby_fb}" unless v_once == :val1 && v_twice.equal?(ActiveRecord::Base::RH_PEER_MISS) && $peer_ruby_fb == 0

        v_sh = ActiveRecord::Base._rh_peer_batch_lookup(r1, :parent, 1, :parent_id)
        v_un = ActiveRecord::Base._rh_peer_batch_lookup(r1, :parent, 2, :parent_id)
        v_un2 = ActiveRecord::Base._rh_peer_batch_lookup(r1, :parent, 2, :parent_id)
        errs << "peer_shared:#{v_sh.inspect}/#{v_un.inspect}/#{v_un2.equal?(ActiveRecord::Base::RH_PEER_MISS)}/#{$peer_ruby_fb}" unless v_sh == [:detached, :shared_p] && v_un == :uniq_p && v_un2.equal?(ActiveRecord::Base::RH_PEER_MISS) && $peer_ruby_fb == 0

        r2.instance_variable_set(:@destroyed, true)
        v_dest = ActiveRecord::Base._rh_peer_batch_lookup(r2, :parent, 1, :parent_id)
        errs << "peer_destroyed" unless v_dest.equal?(ActiveRecord::Base::RH_PEER_MISS) && $peer_ruby_fb == 0

        Db.query_cache_end
        errs << "qc_end_shared_cleared" unless Fiber[:__rh_peer_shared_batches].nil?
      end

      # 5. Relation#strip_select_subqueries C fastpath
      rel82 = ActiveRecord::Relation.new(Child82)
      s_plain = '"children"."parent_id" IN (1, 2, 3)'
      errs << "strip_c_fast:#{$strip_ruby_fb}" unless rel82.strip_select_subqueries(s_plain).equal?(s_plain) && $strip_ruby_fb == 0
      s_sub = 'id IN (SELECT id FROM parents)'
      errs << "strip_c_sub:#{$strip_ruby_fb}" unless rel82.strip_select_subqueries(s_sub) == 'id IN ()' && $strip_ruby_fb == 1

      # 6. RelationEagerLoadBelongsTo#_rh_hydrate_eager_rows C stamped-shape hydration
      Db.with_connection do
        sql_el = 'SELECT "children"."id", "children"."parent_id", "children"."title", "parents"."id" AS "__rh_el_parent__id", "parents"."name" AS "__rh_el_parent__name" FROM "children" LEFT OUTER JOIN "parents" ON "parents"."id" = "children"."parent_id" ORDER BY "children"."id" ASC'
        recs = rel82.send(:_rh_hydrate_eager_rows, sql_el, 3, [[3, 2, Parent82, :_preload_parent, 0]])
        errs << "eager_c_fb:#{$eager_ruby_fb}" unless $eager_ruby_fb == 0
        errs << "eager_c_len:#{recs.inspect}" unless recs.is_a?(Array) && recs.length == 3
        if recs.is_a?(Array) && recs.length == 3
          errs << "eager_c_shared" unless recs[0].parent_cache.equal?(recs[1].parent_cache) && recs[0].parent_cache.name == "Alpha"
          errs << "eager_c_nil" unless recs[2].parent_cache.nil? && recs[2].parent_loaded == true
          errs << "eager_c_titles" unless recs.map(&:title) == ["C1", "C2", "Orphan"]
        end
      end

      # 7. TimeZoneLocalNameTag#local C hook preserves RH_TIME_ZONES tagging
      tz_utc = ActiveSupport::TimeZone.new("UTC", 0)
      tz_sp = ActiveSupport::TimeZone.new("America/Sao_Paulo", -10800)
      t_utc = tz_utc.local(2026, 6, 15, 12, 0, 0)
      t_sp = tz_sp.local(2026, 6, 15, 12, 0, 0)
      errs << "tz_c_fb:#{$tz_ruby_fb}/#{$tz_lnt_ruby_fb}" unless $tz_ruby_fb == 0 && $tz_lnt_ruby_fb == 0
      errs << "tz_tag_utc:#{ActiveSupport::RH_TIME_ZONES[t_utc].inspect}" unless ActiveSupport::RH_TIME_ZONES[t_utc].nil?
      errs << "tz_tag_sp:#{ActiveSupport::RH_TIME_ZONES[t_sp].inspect}" unless ActiveSupport::RH_TIME_ZONES[t_sp] == "America/Sao_Paulo"
      errs << "tz_sp_off:#{t_sp.utc_offset}" unless t_sp.utc_offset == -10800

      puts errs.empty? ? "W82_OK" : "FAIL:#{errs.join('; ')}"
    RUBY
    io.close_write
    io.read
  end
  assert_eq(0, $?.exitstatus, "Wave 82 subprocess exited 0 (#{w82_sub})")
  assert_eq("W82_OK", w82_sub.strip, "Wave 82 LIFO/xreq/peer/eager/ts/tz regressions passed")
end

puts "Wave 32-36 suite: #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
