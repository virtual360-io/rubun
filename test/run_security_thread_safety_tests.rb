# frozen_string_literal: true
# Wave 59 Security, Concurrency & GC.compact Regression Suite
#
# Verifies fixes for ALL adversarial security, thread-safety, and GC-safety findings,
# explicitly asserting `source_location == nil` on every Rubun C hook under test:
#   - C2: REL_SCHEMAS47 subquery re-entrancy + multi-thread safety + unknown key non-interning
#   - C3: FULL_MODEL_PLANS & SEL_PLANS Arc ownership + GC.compact pinning of alias_ops/plan_v
#   - C4: ThrusterCache no-store / private / Set-Cookie rejection, length-prefixed keys,
#         non-immortal Rust storage, and env mutation / GC.compact safety
#   - C5: Anonymous Data.define ABA safety + multi-thread Array()/to_h/Data.new stress
#   - C6: SafeString(@html_safe == false) XSS escaping in html_escape, attr_escape,
#         render_attrs, AOT html_escape streaming, and MemoryStore clone preservation
#   - C7: CgiIo.parse_cookies GC-collectible dynamic symbols (no immortal rb_intern2 leak)
#   - H1: SQLi prevention in subst_positional_binds51 ('?' literal, comments, arity mismatch,
#         \x01/\x02 marker bytes, backtick/bracket identifiers)
#   - H2: Attribute-name XSS rejection in tag_attr / nested_tag_attr (Ruby & AOT streaming)
#   - H3: Private 0700 sqlite extension dir owned by euid & mode-verified
#   - H4: Linear-time non-backtracking SQLite LIKE (ReDoS & pthread stack-overflow safe)
#   - H5: ActiveRecord::Encryption ENC_LRU key rotation, context bypass, binary encoding
#   - H7: Wave 58 static-const _kwfast & _into devirt guard under singleton_class.prepend
#   - M1: MemoryStore frozen object with mutable ivar MUST NOT share ImmutableBox
#   - M2: MemoryStore multi-threaded concurrent read/write/fetch/read_multi consistency
#   - M3: Puma::Response#str_headers exception safety (no RefCell panic) & illegal TE ordering
#   - M4: MessageEncryptor.encrypt JSON envelope injection via purpose
#   - M5: Wave 58 Thread.new / Proc.new outer inlined local capture & **kwrest Hash subclass
#   - M6: Wave 58 _into & _dst no partial mutation on external caller buffer on exception
#   - M8: DirectStmt::step Thread#kill / Timeout::Error propagation inside busy_handler_timeout=
#   - L1: ActionView::ViewHelpers @broadcast_rendering ivar suppresses CSRF hidden inputs
#   - L2: MessageDigest.secure_compare correctness

require "rbconfig"
require "date"
require "time"
require "json"
require "base64"
require "openssl"
require "stringio"
require "timeout"
require "tmpdir"
require "fileutils"
require "sqlite3"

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

# ── Generic standalone runtime test doubles (with stock filenames so Rubun installs hooks) ──
class SafeString < String
  def initialize(value = "")
    super(value)
    @html_safe = true
  end

  def html_safe? = @html_safe
  def html_safe
    return self if @html_safe
    @html_safe = true
    self
  end

  def mark_unsafe!
    @html_safe = false
    self
  end
end

module ::ActiveSupport; end

module ::MessageDigest
  def self.secure_compare(a, b)
    return false unless a.is_a?(String) && b.is_a?(String) && a.bytesize == b.bytesize
    diff = 0
    a.bytesize.times { |i| diff |= a.getbyte(i) ^ b.getbyte(i) }
    diff == 0
  end
end

module ::ActionController
  def self.forgery_switched_off = false

  module MessageEncryptor
    def self.derive_key(secret, salt = "encrypted cookie")
      OpenSSL::PKCS5.pbkdf2_hmac_sha1(secret.to_s, salt.to_s, 1000, 32)
    end

    def self.encrypt(secret, value, purpose, expires_in)
      key = derive_key(secret)
      payload = { "_rails" => { "message" => Base64.strict_encode64(value.to_s) } }
      payload["_rails"]["exp"] = (Time.now.utc + expires_in).iso8601(3) if expires_in
      payload["_rails"]["pur"] = purpose.to_s if purpose
      json = JSON.generate(payload)
      cipher = OpenSSL::Cipher.new("aes-256-gcm")
      cipher.encrypt
      cipher.key = key
      iv = cipher.random_iv
      ct = cipher.update(json) + cipher.final
      tag = cipher.auth_tag
      "#{Base64.strict_encode64(ct)}--#{Base64.strict_encode64(iv)}--#{Base64.strict_encode64(tag)}"
    end

    def self.decrypt_raw_json(secret, token)
      key = derive_key(secret)
      ct_b, iv_b, tag_b = token.split("--").map { |p| Base64.strict_decode64(p) }
      cipher = OpenSSL::Cipher.new("aes-256-gcm")
      cipher.decrypt
      cipher.key = key
      cipher.iv = iv_b
      cipher.auth_tag = tag_b
      JSON.parse(cipher.update(ct_b) + cipher.final)
    end
  end
end

eval(<<~'RUBY', TOPLEVEL_BINDING, "action_view/view_helpers.rb", 1)
  module ::ActionView
    module ViewHelpers
      def self.html_escape(s)
        return "" if s.nil?
        return s if s.is_a?(SafeString) && s.html_safe?
        s.to_s.gsub(/[&<>"']/, "&" => "&amp;", "<" => "&lt;", ">" => "&gt;", '"' => "&quot;", "'" => "&#39;")
      end

      def self.attr_escape(s)
        return "" if s.nil?
        return s.gsub('"', "&quot;") if s.is_a?(SafeString) && s.html_safe?
        html_escape(s)
      end

      def self.tag_attr(key, val)
        return "" if val.nil?
        k = key.to_s.gsub(/[^a-zA-Z0-9_:@.\-]/, "_")
        " #{k}=\"#{attr_escape(val)}\""
      end

      def self.nested_tag_attr(key, val)
        return "" if val.nil?
        k = key.to_s.gsub(/[^a-zA-Z0-9_:@.\-]/, "_")
        " #{k}=\"#{attr_escape(val)}\""
      end

      def self.token_fields_omitted? = false
      def self.form_authenticity_token = "tok_real_secret"
      def self.form_authenticity_token_for(_action, _method) = "tok_real_secret"
      def self.hidden_autocomplete_attr = ' autocomplete="off"'

      def self.csrf_token_hidden_input
        return "" if Thread.current[:view_broadcast_rendering] || @broadcast_rendering
        return "" if ActionController.forgery_switched_off || token_fields_omitted?
        "<input type=\"hidden\" name=\"authenticity_token\" value=\"#{form_authenticity_token}\"#{hidden_autocomplete_attr} />"
      end

      def self.csrf_token_hidden_input_for(action, method)
        return "" if Thread.current[:view_broadcast_rendering] || @broadcast_rendering
        return "" if ActionController.forgery_switched_off || token_fields_omitted?
        "<input type=\"hidden\" name=\"authenticity_token\" value=\"#{form_authenticity_token_for(action, method)}\"#{hidden_autocomplete_attr} />"
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "action_view_helpers_cruby.rb", 1)
  module ::ActionView
    module ViewHelpers
      def self.render_attrs(attrs)
        out = +""
        attrs.each do |k, v|
          next if v.nil?
          out << " #{k}=\"#{attr_escape(v)}\""
        end
        out
      end
    end
  end
RUBY

module ::Rails
  class AppPath
    def initialize(base = Dir.pwd) = (@base = base)
    def to_s = @base
  end
end

eval(<<~'RUBY', TOPLEVEL_BINDING, "runtime/rails_cache.rb", 1)
  module ::Rails
    class MemoryStore
      SHARD_COUNT = 4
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
        @mutexes[s].synchronize do
          entry = @shards[s][k]
          return nil if entry.nil?
          encoded = expired?(entry) ? live_encoded_after_expiry_recheck(s, k) : entry[0]
          encoded.nil? ? nil : decode(encoded)
        end
      end

      def write(key, val, opts = {})
        k = key.to_s
        s = shard_of(k)
        encoded = val.instance_of?(String) && val.instance_variables.empty? ? val.dup.freeze : [Marshal.dump(val)].freeze
        exp = opts && opts[:expires_in] ? monotonic_now + opts[:expires_in].to_f : nil
        @mutexes[s].synchronize { @shards[s][k] = [encoded, exp] }
        val
      end

      def read_multi(*names)
        out = {}
        names.each do |n|
          v = read(n)
          out[n] = v unless v.nil?
        end
        out
      end

      def fetch(key, opts = nil)
        v = read(key, opts)
        return v unless v.nil?
        v = yield
        write(key, v, opts || {})
        v
      end
    end
  end
RUBY

module ::ThrusterCache
  def self.enabled? = true
  def self.call(app, env)
    app.call(env)
  end
end

module ::CgiIo
  def self.parse_cookies(header)
    out = {}
    return out if header.nil? || header.empty?
    header.split(";").each do |pair|
      pair = pair.strip
      eq = pair.index("=")
      next if eq.nil?
      name = pair[0, eq].strip
      val = pair[(eq + 1)..].to_s.strip
      out[name.to_sym] = val unless name.empty?
    end
    out
  end
end

module ::Puma
  HTTP_STATUS_CODES = { 200 => "OK" }.freeze
  class IOBuffer < StringIO
    def initialize = super.binmode
    def read_and_reset
      rewind; s = read; truncate 0; rewind; s
    end
    alias_method :append, :write
  end

  module Response
    LINE_END = "\r\n"
    COLON = ": "
    NEWLINE = "\n"
    HTTP_10 = "HTTP/1.0"
    HTTP_11 = "HTTP/1.1"
    HTTP_11_200 = "HTTP/1.1 200 OK\r\n"
    HTTP_10_200 = "HTTP/1.0 200 OK\r\n"
    SERVER_PROTOCOL = "SERVER_PROTOCOL"
    REQUEST_METHOD = "REQUEST_METHOD"
    HEAD = "HEAD"
    HTTP_CONNECTION = "HTTP_CONNECTION"
    CLOSE = "close"
    KEEP_ALIVE = "keep-alive"
    CONNECTION_CLOSE = "connection: close\r\n"
    CONTENT_LENGTH2 = "content-length"
    TRANSFER_ENCODING = "transfer-encoding"
    HIJACK = "rack.hijack"
    DATE = "date"
    CUSTOM_STAT = "CUSTOM"
    STATUS_WITH_NO_ENTITY_BODY = { 204 => true, 304 => true }.freeze
    ILLEGAL_HEADER_KEY_REGEX = /[\x00-\x20"(),\/:;<=>?@\[\]{}\\]/.freeze
    ILLEGAL_HEADER_VALUE_REGEX = /[\x00-\x08\x0A-\x1F]/.freeze
    BANNED_HEADER_KEY = /\A(rack\.|status\z)/.freeze

    def illegal_header_key?(k) = ILLEGAL_HEADER_KEY_REGEX.match?(k.to_s)
    def illegal_header_value?(v) = ILLEGAL_HEADER_VALUE_REGEX.match?(v.to_s)
    def fetch_status_code(status) = HTTP_STATUS_CODES.fetch(status) { CUSTOM_STAT }
    def request_has_close?(_env) = false
    def cached_date_header = -"date: Fri, 25 Dec 2026 00:00:00 GMT\r\n"

    def str_headers(env, status, headers, io_buffer, force_keep_alive)
      res_info = { allow_chunked: true }
      io_buffer << HTTP_11_200
      headers.each do |k, vs|
        next if illegal_header_key?(k)
        k_lower = k.downcase
        next if BANNED_HEADER_KEY.match?(k_lower)
        Array(vs).each do |v|
          next if illegal_header_value?(v)
          if k_lower == CONTENT_LENGTH2
            res_info[:content_length] = v.to_i
          elsif k_lower == TRANSFER_ENCODING
            res_info[:allow_chunked] = false
          end
          io_buffer << "#{k}: #{v}\r\n"
        end
      end
      io_buffer << "\r\n"
      res_info
    end
  end

  class DummyResponder
    include Puma::Response
  end
end

eval(<<~'RUBY', TOPLEVEL_BINDING, "db.rb", 1)
  module ::Db
    @conn = nil
    def self.connect!(path)
      @conn = SQLite3::Database.new(path)
      @conn.busy_handler_timeout = 5000
      @conn
    end
    def self.conn = @conn
    def self.prepare_plain(sql)
      st = @conn.prepare(sql)
      { stmt: st, sql: sql, row: nil, stepped: false, cached: false, replay: nil, stale: false, sql_spent: nil, capture: nil }
    end
    def self.prepare(sql) = prepare_plain(sql)
    def self.flush_statement_timing(_h) = nil
    def self.statement_failed(_h, _op, err) = raise(err)
    def self.step?(h)
      r = h[:stmt].step
      h[:row] = r
      !r.nil?
    end
    def self.finalize(h)
      h[:stmt].close rescue nil
    end
    def self.stmt_columns(h) = h[:stmt].columns
    def self.stmt_types(h) = h[:stmt].types
    def self._stmt_columns(h) = h[:stmt].columns
    def self._stmt_types(h) = h[:stmt].types
    def self.flush_statement_timing(_h) = nil
    def self.statement_failed(_h, _op, e) = raise(e)
    def self._row_value(v, _t) = v
  end
RUBY

module ::SqliteAdapter
  def self.quote_column_name(c) = "\"#{c}\""
end

module ::ActiveRecord
  def self.adapter = ::SqliteAdapter

  module Encryption
    @config_key = "k1"
    @ctx = nil
    def self.set_key!(k) = (@config_key = k)
    def self.context = @ctx
    def self.set_context!(c) = (@ctx = c)
    def self.decrypt_column(raw, deterministic: false, allow_plaintext: false)
      return raw.b if raw.start_with?("BIN:")
      "dec:#{@config_key}:#{@ctx}:#{raw}"
    end
  end
end

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record_bang.rb", 1)
  module ::ActiveRecord
    class Base
      def self._escape_sql_bind(v)
        return "NULL" if v.nil?
        return v.to_s if v.is_a?(Integer)
        "'#{v.to_s.gsub("'", "''")}'"
      end
      def self.escape_sql_bind(v) = _escape_sql_bind(v)

      def self.sanitize_sql_array(ary)
        sql = ary[0].dup
        if ary.size == 2 && ary[1].is_a?(Hash)
          _sanitize_sql_named(sql, ary[1])
        else
          idx = 1
          out = sql.gsub("?") do
            raise ArgumentError, "wrong number of bind variables" if idx >= ary.size
            v = escape_sql_bind(ary[idx])
            idx += 1
            v
          end
          raise ArgumentError, "wrong number of bind variables" if idx != ary.size
          out
        end
      end

      def self._sanitize_sql_named(sql, values)
        sql.gsub(/:([a-zA-Z_]\w*)/) do
          k = Regexp.last_match(1)
          val = values.key?(k.to_sym) ? values[k.to_sym] : values[k]
          escape_sql_bind(val)
        end
      end

      def self._rh_lazy_dirty? = true
      def self._rh_lazy_dirty_eligible? = true
      def self._rh_cow_lazy_dirty? = false
      def self._rh_after_init? = false
      def self._rh_hydrate_after_initialize? = false
      def self._rh_selected_plan(cols, types)
        @__rh_selected_plans ||= {}
        key = [cols, types]
        @__rh_selected_plans[key] ||= begin
          col_ops = []
          alias_ops = []
          cols.each_with_index do |c, i|
            if c == "id"
              col_ops << [i, :int, :@id]
            else
              alias_ops << [i, c.dup, (types && types[i]).to_s]
            end
          end
          [col_ops, alias_ops, nil, nil]
        end
      end

      def self._rh_hydrate_selected_instance(plan, raw, _cols, _track)
        rec = allocate
        rec.instance_variable_set(:@persisted, true)
        rec.instance_variable_set(:@destroyed, false)
        plan[0].each { |idx, _, iv| rec.instance_variable_set(iv, raw[idx]) }
        if plan[1] && !plan[1].empty?
          ah = {}
          plan[1].each { |idx, nm, _| ah[nm] = raw[idx] }
          rec.instance_variable_set(:@__selected_aliases, ah)
        end
        rec
      end

      def self._hydrate_selected_all(sql)
        h = Db.prepare_plain(sql)
        out = []
        begin
          while Db.step?(h)
            plan = _rh_selected_plan(Db.stmt_columns(h), Db.stmt_types(h))
            out << _rh_hydrate_selected_instance(plan, h[:row], Db.stmt_columns(h), true)
          end
        ensure
          Db.finalize(h)
        end
        out
      end
    end
  end
RUBY

eval(<<~'RUBY', TOPLEVEL_BINDING, "active_record/relation.rb", 1)
  module ::ActiveRecord
    class Relation
      attr_reader :wheres
      def initialize(model)
        @model = model
        @table = model.table_name
        @wheres = []
        @where_cols = []
        @where_null = []
        @hash_cols = []
        @scope_attributes = {}
        @null_relation = false
        @records = nil
        @assoc_root = nil
      end

      def unload_records! = (@records = nil)
      def own_wheres! = nil

      def to_subquery_sql
        # Re-entrantly exercises REL_SCHEMAS47 on another model class!
        sub = SubModel.where(active: true)
        "SELECT id FROM sub_models WHERE #{sub.wheres.join(' AND ')}"
      end

      def list_predicate(col, qcol, vals)
        return "1=0" if vals.empty?
        "#{qcol} IN (#{vals.map { |v| Base.escape_sql_bind(v) }.join(', ')})"
      end

      def value_predicate(col, qcol, val)
        "#{qcol} = #{Base.escape_sql_bind(val)}"
      end

      def where_args!(cond, args)
        if cond.is_a?(String)
          add_condition(cond, args, false)
        elsif cond.is_a?(Hash)
          cond.each do |k, v|
            @wheres << "\"#{@table}\".\"#{k}\" = #{Base.escape_sql_bind(v)}"
          end
        end
        self
      end

      def add_condition(cond, args, negate)
        return false if cond.nil?
        if cond.is_a?(String)
          sql = if args.empty?
                  cond
                elsif args.size == 1 && args[0].is_a?(Hash)
                  Base._sanitize_sql_named(cond, args[0])
                else
                  Base.sanitize_sql_array([cond, *args])
                end
          @wheres << (negate ? "NOT (#{sql})" : "(#{sql})")
          return true
        end
        false
      end

      def where(cond, *args)
        r = dup
        r.instance_variable_set(:@wheres, @wheres.dup)
        r.instance_variable_set(:@where_cols, @where_cols.dup)
        r.instance_variable_set(:@where_null, @where_null.dup)
        r.instance_variable_set(:@scope_attributes, @scope_attributes.dup)
        r.where_args!(cond, args)
      end
    end
  end
RUBY

class MainModel < ActiveRecord::Base
  def self.table_name = "main_models"
  def self.schema_columns = %i[id b_id active name]
  def self.schema_column_types = { id: :integer, b_id: :integer, active: :boolean, name: :string }
  def self.schema_boolean_columns = %i[active]
  def self.where(cond, *args) = ActiveRecord::Relation.new(self).where(cond, *args)
end

class SubModel < ActiveRecord::Base
  def self.table_name = "sub_models"
  def self.schema_columns = %i[id active]
  def self.schema_column_types = { id: :integer, active: :boolean }
  def self.schema_boolean_columns = %i[active]
  def self.where(cond, *args) = ActiveRecord::Relation.new(self).where(cond, *args)
end

# ── Compile AOT fixture covering H7, M5, M6, C5, C6, H2 ──────────────────────
TMPDIR = Dir.mktmpdir("rubun_sec_test_")
at_exit { FileUtils.rm_rf(TMPDIR) }

FIXTURE_RB = File.join(TMPDIR, "sec_fixture.rb")
File.write(FIXTURE_RB, <<~'RUBY')
  # frozen_string_literal: true
  module SecAot
    module PartialMod
      def self.render_kw(label:, fail_now: false)
        buf = String.new
        buf << "<div>"
        buf << ActionView::ViewHelpers.html_escape(label.to_s)
        raise "boom_inside_into" if fail_now
        buf << "</div>"
        buf
      end

      def self.render_fixed(x)
        buf = String.new
        buf << "["
        buf << ActionView::ViewHelpers.html_escape(x.to_s)
        buf << "]"
        buf
      end

      def self.plain_fixed(x)
        "P:#{x}"
      end
    end

    module BoomPartialMod
      def self.render_boom(label:, fail_now: false)
        buf = String.new
        buf << "<div>"
        buf << ActionView::ViewHelpers.html_escape(label.to_s)
        raise "boom_inside_into" if fail_now
        buf << "</div>"
        buf
      end
    end

    def self.stream_kw_caller(label)
      out = String.new
      out << "<section>"
      out << PartialMod.render_kw(label: label)
      out << "</section>"
      out
    end

    def self.stream_fixed_caller(x)
      out = String.new
      out << "{"
      out << PartialMod.render_fixed(x)
      out << "}"
      out
    end

    def self.direct_fixed_caller(x)
      PartialMod.plain_fixed(x)
    end

    def self.direct_kw_caller(label)
      PartialMod.render_kw(label: label)
    end

    def self.stream_external_buf(buf, label, fail_now)
      buf << BoomPartialMod.render_boom(label: label, fail_now: fail_now)
      buf
    end

    def self.stream_external_interp(buf, obj)
      buf << "prefix-#{ActionView::ViewHelpers.html_escape(obj.to_s)}-suffix"
      buf
    end

    def self.stream_unsafe_ss(val)
      out = String.new
      out << ActionView::ViewHelpers.html_escape(val)
      out
    end

    def self.stream_tag_attr_bad(key, val)
      out = String.new
      out << ActionView::ViewHelpers.tag_attr(key, val)
      out
    end

    def self.thread_capture_in_each(items)
      results = []
      items.each do |item|
        t = Thread.new do
          item = item * 10
          item
        end
        results << [item, t.value]
      end
      results
    end

    def self.shared_procs_in_each(items)
      out = []
      items.each do |x|
        getter = Proc.new { x }
        setter = Proc.new { |v| x = v }
        setter.call(x + 100)
        out << [getter.call, x]
      end
      out
    end

    def self.make_kwrest_lambda
      acc = 0
      3.times { |i| acc += i }
      ->(x, **kw) { [x + acc - 3, kw.class, kw[:k], kw.size] }
    end

    def self.kwrest_lambda_call(a, h)
      acc = 0
      3.times { |i| acc += i }
      fn = ->(x, **kw) { [x + acc - 3, kw.class, kw[:k], kw.size] }
      fn.call(a, **h)
    end

    def self.data_new_kw_call(cls, x, y)
      s = 0
      3.times { |i| s += i }
      cls.new(a: x + s - 3, b: y)
    end

    def self.array_and_to_h_call(obj)
      a = Array(obj)
      h = obj.to_h
      [a, h]
    end

    def self.w75_defined_checks
      [
        defined?(W75Mod::Sub::PUB),
        defined?(::W75Mod::Sub::PUB),
        defined?(W75Mod::Sub::PRIV),
        defined?(W75Mod::Sub::DYN),
        defined?(W75Mod::AutoSub),
        defined?(W75Mod::AutoSub::Deep),
        defined?(W75Mod::NON_MOD::Deep),
        defined?(W75Mod::Sub::W75_TOP_ONLY),
        defined?(W75Child::INH),
      ]
    end
  end
RUBY

SO_OUT = File.join(TMPDIR, "sec_fixture.#{RbConfig::CONFIG['DLEXT']}")
ok = system(COMPILER, "compile", "--patch-bundle", "-j", "2", "--split-parts", "1", "-o", SO_OUT, FIXTURE_RB)
raise "Failed to compile security fixture!" unless ok

require FIXTURE_RB
require SO_OUT
patched = Rubun.activate_aot!
assert_true(patched >= 1, "Rubun.activate_aot! patched fixture methods (got #{patched})")

puts "=== Verifying Rubun C Hooks Active ==="
assert_eq(nil, ActionView::ViewHelpers.method(:html_escape).source_location, "hook active: ViewHelpers.html_escape")
assert_eq(nil, ActionView::ViewHelpers.method(:attr_escape).source_location, "hook active: ViewHelpers.attr_escape")
assert_eq(nil, ActionView::ViewHelpers.method(:render_attrs).source_location, "hook active: ViewHelpers.render_attrs")
assert_eq(nil, ActionView::ViewHelpers.method(:tag_attr).source_location, "hook active: ViewHelpers.tag_attr")
assert_eq(nil, ActionView::ViewHelpers.method(:nested_tag_attr).source_location, "hook active: ViewHelpers.nested_tag_attr")
assert_eq(nil, ActionView::ViewHelpers.method(:csrf_token_hidden_input).source_location, "hook active: ViewHelpers.csrf_token_hidden_input")
assert_eq(nil, Rails::MemoryStore.instance_method(:read).source_location, "hook active: MemoryStore#read")
assert_eq(nil, Rails::MemoryStore.instance_method(:write).source_location, "hook active: MemoryStore#write")
assert_eq(nil, ThrusterCache.method(:call).source_location, "hook active: ThrusterCache.call")
assert_eq(nil, CgiIo.method(:parse_cookies).source_location, "hook active: CgiIo.parse_cookies")
assert_eq(nil, Puma::Response.instance_method(:str_headers).source_location, "hook active: Puma::Response#str_headers")
assert_eq(nil, ActionController::MessageEncryptor.method(:encrypt).source_location, "hook active: MessageEncryptor.encrypt")
assert_eq(nil, MessageDigest.method(:secure_compare).source_location, "hook active: MessageDigest.secure_compare")
assert_eq(nil, ActiveRecord::Encryption.method(:decrypt_column).source_location, "hook active: ActiveRecord::Encryption.decrypt_column")
assert_eq(nil, ActiveRecord::Base.method(:_hydrate_selected_all).source_location, "hook active: ActiveRecord::Base._hydrate_selected_all")
assert_eq(nil, Db.method(:step?).source_location, "hook active: Db.step?")
assert_eq(nil, ActiveRecord::Base.method(:sanitize_sql_array).source_location, "hook active: ActiveRecord::Base.sanitize_sql_array")
assert_eq(nil, ActiveRecord::Relation.instance_method(:where_args!).source_location, "hook active: Relation#where_args!")
assert_eq(nil, ActiveRecord::Relation.instance_method(:add_condition).source_location, "hook active: Relation#add_condition")
assert_eq(nil, ActiveRecord::Relation.instance_method(:list_predicate).source_location, "hook active: Relation#list_predicate")
assert_true(patched >= 5, "AOT active: expected >= 5 patched fixture methods (got #{patched})")

puts "=== Running Wave 59 Security, Concurrency & GC.compact Regression Suite ==="

# 1. C6: SafeString(@html_safe == false) XSS protection
unsafe_ss = SafeString.new('<script>alert("xss")</script>').mark_unsafe!
assert_eq('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;', ActionView::ViewHelpers.html_escape(unsafe_ss), "C6 html_escape escapes unsafe SafeString")
assert_eq('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;', ActionView::ViewHelpers.attr_escape(unsafe_ss), "C6 attr_escape escapes unsafe SafeString")
assert_true(ActionView::ViewHelpers.render_attrs(title: unsafe_ss).include?("&lt;script&gt;"), "C6 render_attrs escapes unsafe SafeString")
assert_eq('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;', SecAot.stream_unsafe_ss(unsafe_ss), "C6 AOT html_escape_append escapes unsafe SafeString")
ms = Rails::MemoryStore.new
ms.write("unsafe_top", unsafe_ss)
r_top = ms.read("unsafe_top")
assert_eq(false, r_top.html_safe?, "C6 MemoryStore preserves @html_safe=false top-level")
ms.write("unsafe_nested", { s: unsafe_ss })
r_nested = ms.read("unsafe_nested")
assert_eq(false, r_nested[:s].html_safe?, "C6 MemoryStore ms_deep_clone preserves @html_safe=false nested")

# 2. H2: Unvalidated attribute key XSS rejection
bad_key = 'id" onload="alert(1)'
assert_true(!ActionView::ViewHelpers.tag_attr(bad_key, "1").include?('onload="'), "H2 tag_attr rejects unsafe attr key")
assert_true(!ActionView::ViewHelpers.nested_tag_attr(bad_key, "1").include?('onload="'), "H2 nested_tag_attr rejects unsafe attr key")
assert_true(!SecAot.stream_tag_attr_bad(bad_key, "1").include?('onload="'), "H2 AOT tag_attr_append rejects unsafe attr key")

# 3. H1: SQL injection in subst_positional_binds51 + bind arity + \x01/\x02 markers
rel_sqli = MainModel.where("name = '?' AND active = ?", "' OR 1=1 --")
assert_eq(["(name = '?' AND active = ''' OR 1=1 --')"], rel_sqli.wheres, "H1 '?' inside single-quoted literal MUST NOT be substituted")
rel_cmt = MainModel.where("name = ? /* ? */ -- ?\n AND id = ?", "ok", 7)
assert_eq(["(name = 'ok' /* ? */ -- ?\n AND id = 7)"], rel_cmt.wheres, "H1 '?' inside SQL comments MUST NOT be substituted")
arity_raised = false
begin
  MainModel.where("name = ? AND id = ?", "only_one")
rescue ArgumentError
  arity_raised = true
end
assert_true(arity_raised, "H1 bind arity mismatch falls back to raise ArgumentError")
marker_rel = MainModel.where(name: "x\x01'y'\x02z")
assert_true(marker_rel.wheres[0].include?("''y''"), "H1 string with \\x01/\\x02 markers safely escaped")
lp = ActiveRecord::Relation.new(MainModel).list_predicate("name", '"main_models"."name"', ["a\x01'b'\x02"])
assert_eq('"main_models"."name" IN (\'a' + "\x01''b''\x02" + '\')', lp, "H1 list_predicate with marker bytes falls back cleanly")

# 4. C2: REL_SCHEMAS47 subquery re-entrancy & non-interning of unknown string keys
rel_sub = MainModel.where(b_id: ActiveRecord::Relation.new(SubModel), active: true)
assert_true(rel_sub.wheres.any? { |w| w.include?("SELECT id FROM sub_models") }, "C2 single-threaded subquery re-entrancy safe")
GC.start
syms_before = Symbol.all_symbols.size
200.times { |i| MainModel.where("unknown_attacker_col_#{i}_#{Process.pid}" => 1) }
GC.start
syms_after = Symbol.all_symbols.size
assert_true((syms_after - syms_before) < 50, "C2 unknown string keys in where do not leak immortal symbols (delta=#{syms_after - syms_before})")

# 5. C4: ThrusterCache no-store / private / Set-Cookie / key collision / env mutation
hits = 0
tc_app = ->(env) do
  hits += 1
  path = env["PATH_INFO"].dup
  env["PATH_INFO"].replace("/mutated_by_middleware")
  GC.compact if (hits % 3).zero?
  case path
  when "/nostore"
    [200, { "cache-control" => "public, no-store, max-age=60" }, ["secret-#{hits}"]]
  when "/private"
    [200, { "cache-control" => "private, public, max-age=60" }, ["priv-#{hits}"]]
  when "/cookie"
    [200, { "cache-control" => "public, max-age=60", "set-cookie" => "sid=secret" }, ["ck-#{hits}"]]
  when "/pub"
    [200, { "cache-control" => "public, max-age=60" }, ["host=#{env['HTTP_HOST']}:hit=#{hits}"]]
  else
    [200, { "cache-control" => "public, max-age=60" }, ["other:#{path}:#{hits}"]]
  end
end
r1 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/nostore", "QUERY_STRING" => +"", "HTTP_HOST" => +"a.test" })
r2 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/nostore", "QUERY_STRING" => +"", "HTTP_HOST" => +"a.test" })
assert_true(r1[2] != r2[2], "C4 ThrusterCache MUST NOT cache public, no-store")
r1 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/private", "QUERY_STRING" => +"", "HTTP_HOST" => +"a.test" })
r2 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/private", "QUERY_STRING" => +"", "HTTP_HOST" => +"a.test" })
assert_true(r1[2] != r2[2], "C4 ThrusterCache MUST NOT cache private, public")
r1 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/cookie", "QUERY_STRING" => +"", "HTTP_HOST" => +"a.test" })
r2 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/cookie", "QUERY_STRING" => +"", "HTTP_HOST" => +"a.test" })
assert_true(r1[2] != r2[2], "C4 ThrusterCache MUST NOT cache responses with Set-Cookie")
k1 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/a\nb", "QUERY_STRING" => +"", "HTTP_HOST" => +"c" })
k2 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/a", "QUERY_STRING" => +"b", "HTTP_HOST" => +"c" })
assert_true(k1[2] != k2[2], "C4 ThrusterCache length-prefixed keys prevent newline collisions")
p1 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/pub", "QUERY_STRING" => +"", "HTTP_HOST" => +"a.test" })
p2 = ThrusterCache.call(tc_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => +"/pub", "QUERY_STRING" => +"", "HTTP_HOST" => +"a.test" })
assert_eq(p1[2], p2[2], "C4 ThrusterCache serves cached public response safely after env mutation")

# 6. C7: CgiIo.parse_cookies GC-collectible symbols
GC.start
before_ck = Symbol.all_symbols.size
400.times { |i| CgiIo.parse_cookies("dyn_ck_#{i}_#{Process.pid}=v#{i}") }
GC.start
GC.start
after_ck = Symbol.all_symbols.size
assert_true((after_ck - before_ck) < 100, "C7 CgiIo.parse_cookies creates GC-collectible symbols (delta=#{after_ck - before_ck})")

# 7. H3: Private 0700 SQLite extension directory owned by current euid
assert_true(Rubun.respond_to?(:__sqlite_ext_path), "H3 Rubun.__sqlite_ext_path registered (librubun_sqlite_ext.bin non-empty)")
ext_p = Rubun.__sqlite_ext_path
assert_true(ext_p.is_a?(String) && File.file?(ext_p), "H3 sqlite ext materialized at #{ext_p.inspect}")
st_dir = File.stat(File.dirname(ext_p))
st_file = File.stat(ext_p)
assert_eq(Process.euid, st_dir.uid, "H3 sqlite ext dir owned by euid")
assert_eq(0, st_dir.mode & 0o077, "H3 sqlite ext dir is 0700 (no group/other access)")
assert_eq(Process.euid, st_file.uid, "H3 sqlite ext file owned by euid")
assert_eq(0, st_file.mode & 0o022, "H3 sqlite ext file not group/world writable")

# 8. H4: Linear-time non-backtracking SIMD SQLite LIKE (ReDoS & pthread stack overflow)
mem_db = SQLite3::Database.new(":memory:")
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
redos_res = mem_db.get_first_value("SELECT ? LIKE ?", ["a" * 4000, "%a" * 16 + "%b"])
elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0
assert_eq(0, redos_res, "H4 LIKE ReDoS pattern returns 0")
assert_true(elapsed_ms < 250.0, "H4 LIKE ReDoS finishes in linear time (#{elapsed_ms.round(1)}ms)")
deep_res = Thread.new do
  mem_db.get_first_value("SELECT ? LIKE ?", ["a" * 4500, "%a" * 2000 + "%b"])
end.value
assert_eq(0, deep_res, "H4 LIKE 2000-segment pattern does not stack-overflow secondary pthread")
deep_match = Thread.new do
  mem_db.get_first_value("SELECT ? LIKE ?", ["a" * 300, "%a" * 100 + "%"])
end.value
assert_eq(1, deep_match, "H4 LIKE 100-segment matching pattern returns 1")
assert_eq(1, mem_db.get_first_value("SELECT 'Hello_World' LIKE 'h%w_rld'"), "H4 LIKE basic CI + _ wildcard")
# Innocuous LIKE must work inside table CHECK constraints, views, and triggers
mem_db.execute("CREATE TABLE safe_links (id INTEGER PRIMARY KEY, url TEXT NOT NULL CHECK (url LIKE 'http://%' OR url LIKE 'https://%'))")
mem_db.execute("CREATE VIEW https_links AS SELECT url FROM safe_links WHERE url LIKE 'https://%'")
mem_db.execute("CREATE TABLE link_audit (url TEXT)")
mem_db.execute("CREATE TRIGGER trg_https_link AFTER INSERT ON safe_links WHEN NEW.url LIKE 'https://%' BEGIN INSERT INTO link_audit VALUES (NEW.url); END")
mem_db.execute("INSERT INTO safe_links (url) VALUES (?)", ["https://example.com/docs"])
mem_db.execute("INSERT INTO safe_links (url) VALUES (?)", ["http://example.com/plain"])
assert_eq([["https://example.com/docs"]], mem_db.execute("SELECT url FROM https_links"), "H4 SQLITE_INNOCUOUS LIKE works in CHECK and VIEW")
assert_eq([["https://example.com/docs"]], mem_db.execute("SELECT url FROM link_audit"), "H4 SQLITE_INNOCUOUS LIKE works in TRIGGER")
check_rejected = false
begin
  mem_db.execute("INSERT INTO safe_links (url) VALUES (?)", ["ftp://example.com/bad"])
rescue SQLite3::ConstraintException
  check_rejected = true
end
assert_true(check_rejected, "H4 SQLITE_INNOCUOUS LIKE enforces CHECK constraint on invalid row")
mem_db.close

# 9. C3 + M8: SEL_PLANS GC.compact + DirectStmt::step Thread#kill/Timeout::Error
db_file = File.join(TMPDIR, "sec_test.sqlite3")
Db.connect!(db_file)
Db.conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)")
10.times { |i| Db.conn.execute("INSERT INTO items (id, label) VALUES (?, ?)", [i + 1, "row_#{i}"]) }
rows1 = ActiveRecord::Base._hydrate_selected_all("SELECT id, label AS custom_alias FROM items ORDER BY id")
assert_eq(10, rows1.size, "C3 SEL_PLANS hydrated 10 rows")
assert_eq("row_0", rows1[0].instance_variable_get(:@__selected_aliases)["custom_alias"], "C3 SEL_PLANS alias_ops match")
3.times { GC.compact }
rows2 = ActiveRecord::Base._hydrate_selected_all("SELECT id, label AS custom_alias FROM items ORDER BY id")
assert_eq("row_9", rows2[9].instance_variable_get(:@__selected_aliases)["custom_alias"], "C3 SEL_PLANS safe after GC.compact")

blocker = SQLite3::Database.new(db_file)
blocker.execute("BEGIN EXCLUSIVE")
t_kill_start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
victim = Thread.new do
  begin
    ActiveRecord::Base._hydrate_selected_all("SELECT id, label AS custom_alias FROM items")
    :completed
  rescue Timeout::Error
    :timed_out
  end
end
sleep 0.05
victim.raise(Timeout::Error.new("interrupt_direct_step"))
victim_res = victim.value
kill_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t_kill_start) * 1000.0
blocker.execute("ROLLBACK")
blocker.close
assert_eq(:timed_out, victim_res, "M8 DirectStmt::step propagates Timeout::Error from busy_handler_timeout=")
assert_true(kill_ms < 2000.0, "M8 DirectStmt::step interrupted promptly (#{kill_ms.round(1)}ms, not 5000ms)")

# 10. H5: ActiveRecord::Encryption ENC_LRU key rotation, context bypass, binary encoding
ActiveRecord::Encryption.set_key!("key_v1")
ActiveRecord::Encryption.set_context!(nil)
assert_eq("dec:key_v1::payload1", ActiveRecord::Encryption.decrypt_column("payload1"), "H5 decrypt v1")
ActiveRecord::Encryption.set_key!("key_v2")
assert_eq("dec:key_v2::payload1", ActiveRecord::Encryption.decrypt_column("payload1"), "H5 key rotation MUST NOT return stale cached plaintext")
ActiveRecord::Encryption.set_context!("tenant_B")
assert_eq("dec:key_v2:tenant_B:payload1", ActiveRecord::Encryption.decrypt_column("payload1"), "H5 encryption context bypasses cache")
bin_out = ActiveRecord::Encryption.decrypt_column("BIN:\xFF\x00".b)
assert_eq(Encoding::BINARY, bin_out.encoding, "H5 binary payload preserves ASCII-8BIT encoding")

# 11. M1 + M2: MemoryStore frozen mutable ivar & multi-thread concurrent stress
frozen_with_ivar = +"immutable_text"
frozen_with_ivar.instance_variable_set(:@meta, { count: 1 })
frozen_with_ivar.freeze
ms.write("ivar_key", frozen_with_ivar)
v_a = ms.read("ivar_key")
v_b = ms.read("ivar_key")
v_a.instance_variable_get(:@meta)[:count] = 999
assert_eq(1, v_b.instance_variable_get(:@meta)[:count], "M1 MemoryStore MUST NOT share frozen String carrying mutable ivars")

frozen_ary_ivar = [1, 2]
frozen_ary_ivar.instance_variable_set(:@meta, { count: 7 })
frozen_ary_ivar.freeze
ms.write("ivar_ary_key", frozen_ary_ivar)
a_a = ms.read("ivar_ary_key")
a_b = ms.read("ivar_ary_key")
a_a.instance_variable_get(:@meta)[:count] = 888
assert_eq(7, a_b.instance_variable_get(:@meta)[:count], "M1 MemoryStore MUST NOT share frozen Array carrying mutable ivars")

ms.write("hot_live", { val: 42 })
mt_errors = []
threads = 4.times.map do |tid|
  Thread.new do
    200.times do |j|
      ms.write("k_#{j % 8}", "v_#{tid}_#{j}")
      r = ms.read("hot_live")
      mt_errors << "nil_miss" if r.nil? || r[:val] != 42
      ms.fetch("f_#{j % 4}") { "fetched_#{tid}" }
      ms.read_multi("hot_live", "k_0")
    end
  rescue Exception => e
    mt_errors << e.message
  end
end
threads.each(&:join)
assert_eq([], mt_errors, "M2 MemoryStore concurrent 4-thread read/write/fetch/read_multi safe")

# 12. M3: Puma::Response#str_headers exception safety + illegal TE ordering
resp = Puma::DummyResponder.new
boom_cl = Object.new
def boom_cl.to_i = raise("cl_boom")
raised_cl = false
begin
  resp.send(:str_headers, { "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "content-length" => boom_cl }, Puma::IOBuffer.new, false)
rescue RuntimeError
  raised_cl = true
end
assert_true(raised_cl, "M3 content-length#to_i exception propagates")
buf_ok = Puma::IOBuffer.new
resp.send(:str_headers, { "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "x-ok" => "1" }, buf_ok, false)
assert_true(buf_ok.read_and_reset.include?("x-ok: 1\r\n"), "M3 str_headers safe after previous exception on same thread")
buf_te = Puma::IOBuffer.new
ri_te = resp.send(:str_headers, { "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "transfer-encoding" => "chunked\nEvil: 1" }, buf_te, false)
assert_eq(true, ri_te[:allow_chunked], "M3 illegal transfer-encoding value MUST NOT mutate allow_chunked")

# 13. M4: MessageEncryptor.encrypt JSON injection via purpose
secret = "0" * 32
evil_pur = 'foo","exp":"2099-01-01'
tok = ActionController::MessageEncryptor.encrypt(secret, "hello", evil_pur, nil)
parsed = ActionController::MessageEncryptor.decrypt_raw_json(secret, tok)
assert_eq(evil_pur, parsed["_rails"]["pur"], "M4 MessageEncryptor safely escapes quotes in purpose")
assert_eq(nil, parsed["_rails"]["exp"], "M4 purpose cannot inject exp field")

# 14. H7: Wave 58 static-const _kwfast, fixed, _kwfast_into & _into devirt guard under prepend
assert_eq("<section><div>ok</div></section>", SecAot.stream_kw_caller("ok"), "H7 warm _kwfast_into")
assert_eq("{[ok]}", SecAot.stream_fixed_caller("ok"), "H7 warm _into")
assert_eq("P:ok", SecAot.direct_fixed_caller("ok"), "H7 warm direct fixed devirt")
assert_eq("<div>ok</div>", SecAot.direct_kw_caller("ok"), "H7 warm direct _kwfast devirt")
prepend_mod = Module.new do
  def render_kw(label:, fail_now: false) = "WRAPPED_KW(#{label})"
  def render_fixed(x) = "WRAPPED_FIX(#{x})"
  def plain_fixed(x) = "WRAPPED_PLAIN(#{x})"
end
SecAot::PartialMod.singleton_class.prepend(prepend_mod)
assert_eq("<section>WRAPPED_KW(ok)</section>", SecAot.stream_kw_caller("ok"), "H7 singleton_class.prepend invalidates _kwfast_into")
assert_eq("{WRAPPED_FIX(ok)}", SecAot.stream_fixed_caller("ok"), "H7 singleton_class.prepend invalidates _into")
assert_eq("WRAPPED_PLAIN(ok)", SecAot.direct_fixed_caller("ok"), "H7 singleton_class.prepend invalidates direct fixed devirt")
assert_eq("WRAPPED_KW(ok)", SecAot.direct_kw_caller("ok"), "H7 singleton_class.prepend invalidates direct _kwfast devirt")

# 15. M6: No partial mutation on external caller buffer when callee or interp raises
ext_buf = +""
boom_caught = false
begin
  SecAot.stream_external_buf(ext_buf, "partial", true)
rescue RuntimeError => e
  boom_caught = (e.message == "boom_inside_into")
end
assert_true(boom_caught, "M6 BoomPartialMod raised inside external buffer append")
assert_eq("", ext_buf, "M6 external caller buffer untouched on _into callee exception")

ext_buf2 = +""
boom_obj = Object.new
def boom_obj.to_s = raise("interp_boom")
boom_caught2 = false
begin
  SecAot.stream_external_interp(ext_buf2, boom_obj)
rescue RuntimeError => e
  boom_caught2 = (e.message == "interp_boom")
end
assert_true(boom_caught2, "M6 interpolation to_s exception propagated")
assert_eq("", ext_buf2, "M6 external caller buffer untouched on mid-interpolation exception")

# 16. M5: Thread.new / Proc.new outer inlined local capture & **kwrest Hash subclass
assert_eq([[1, 10], [2, 20], [3, 30]], SecAot.thread_capture_in_each([1, 2, 3]), "M5 Thread.new in inlined each does not clobber parent local")
assert_eq([[101, 101], [102, 102]], SecAot.shared_procs_in_each([1, 2]), "M5 shared Proc.new closures share lexical local")
class SubHash59 < Hash; end
sh = SubHash59.new
sh[:k] = 42
# Calling the AOT-compiled lambda directly from Ruby passes `SubHash59` verbatim as argv[last]:
aot_fn = SecAot.make_kwrest_lambda
assert_eq([7, SubHash59, 42, 1], aot_fn.call(7, **sh), "M5 AOT lambda **kwrest accepts Hash subclass with Ruby parity")
# Calling from inside AOT method also succeeds without spurious ArgumentError:
assert_eq([7, 42, 1], SecAot.kwrest_lambda_call(7, sh).values_at(0, 2, 3), "M5 AOT->AOT **kwrest accepts Hash subclass without ArgumentError")

# 17. C5: Anonymous Data.define ABA & multi-thread Array()/to_h/Data.new stress
d1 = Data.define(:a, :b)
o1 = SecAot.data_new_kw_call(d1, 1, 2)
assert_eq([1, 2], [o1.a, o1.b], "C5 anon Data.define(:a, :b)")
d2 = Data.define(:b, :a)
o2 = SecAot.data_new_kw_call(d2, 10, 20)
assert_eq([10, 20], [o2.a, o2.b], "C5 anon Data.define(:b, :a) does not swap fields")
PermData59 = Data.define(:a, :b)
c5_errs = []
4.times.map do
  Thread.new do
    100.times do |i|
      d = SecAot.data_new_kw_call(PermData59, i, i + 1)
      c5_errs << "data" unless d.a == i && d.b == i + 1
      ary, h = SecAot.array_and_to_h_call(d)
      c5_errs << "to_h" unless ary == [d] && h == { a: i, b: i + 1 }
    end
  rescue Exception => e
    c5_errs << e.message
  end
end.each(&:join)
assert_eq([], c5_errs, "C5 multi-thread Data.new / Array() / to_h safe")

# 18. L1: @broadcast_rendering ivar suppresses CSRF hidden inputs
ActionView::ViewHelpers.instance_variable_set(:@broadcast_rendering, true)
assert_eq("", ActionView::ViewHelpers.csrf_token_hidden_input, "L1 @broadcast_rendering suppresses csrf_token_hidden_input")
assert_eq("", ActionView::ViewHelpers.csrf_token_hidden_input_for("/posts", "post"), "L1 @broadcast_rendering suppresses csrf_token_hidden_input_for")
ActionView::ViewHelpers.instance_variable_set(:@broadcast_rendering, false)
assert_true(ActionView::ViewHelpers.csrf_token_hidden_input.include?("tok_real_secret"), "L1 csrf_token_hidden_input emits token when @broadcast_rendering=false")

# 19. L2: MessageDigest.secure_compare
assert_eq(true, MessageDigest.secure_compare("secret_tok", "secret_tok"), "L2 secure_compare equal")
assert_eq(false, MessageDigest.secure_compare("secret_tok", "secret_toX"), "L2 secure_compare unequal")
assert_eq(false, MessageDigest.secure_compare("secret", "secret_longer"), "L2 secure_compare diff len")

# 20. Wave 74: ThrusterCache pre-pinned common header values parity & GC.compact safety
tc_hdr_app = ->(_env) do
  [200, {
    "content-type" => "text/html; charset=utf-8",
    "cache-control" => "public, max-age=60",
    "x-frame-options" => "SAMEORIGIN",
    "x-content-type-options" => "nosniff",
    "referrer-policy" => "strict-origin-when-cross-origin",
    "vary" => "Accept-Encoding",
  }, ["<h1>ok</h1>"]]
end
th1 = ThrusterCache.call(tc_hdr_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/w74_hdrs", "QUERY_STRING" => "", "HTTP_HOST" => "h.test" })
2.times { GC.compact }
th2 = ThrusterCache.call(tc_hdr_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/w74_hdrs", "QUERY_STRING" => "", "HTTP_HOST" => "h.test" })
assert_eq("hit", th2[1]["x-cache"], "W74 ThrusterCache hit after GC.compact")
assert_eq("text/html; charset=utf-8", th2[1]["content-type"], "W74 ThrusterCache content-type parity")
assert_eq("public, max-age=60", th2[1]["cache-control"], "W74 ThrusterCache cache-control parity")
assert_eq("SAMEORIGIN", th2[1]["x-frame-options"], "W74 ThrusterCache x-frame-options parity")
assert_eq("nosniff", th2[1]["x-content-type-options"], "W74 ThrusterCache x-content-type-options parity")
assert_eq("Accept-Encoding", th2[1]["vary"], "W74 ThrusterCache vary parity")
assert_eq(["<h1>ok</h1>"], th2[2], "W74 ThrusterCache body parity")

# 21. Wave 75: Native epoch-cached defined?(A::B::C) parity & dynamic constant invalidation
W75_TOP_ONLY = 123
module W75Mod
  NON_MOD = 42
  autoload :AutoSub, "/nonexistent_w75_autoload_must_never_load.rb"
  module Sub
    PUB = 1
    PRIV = 2
    private_constant :PRIV
  end
end
class W75Parent
  INH = 7
end
class W75Child < W75Parent
end

assert_eq(["constant", "constant", nil, nil, "constant", nil, nil, nil, "constant"], SecAot.w75_defined_checks, "W75 initial defined?(A::B::C) parity (cold)")
assert_eq(["constant", "constant", nil, nil, "constant", nil, nil, nil, "constant"], SecAot.w75_defined_checks, "W75 cached defined?(A::B::C) parity (warm)")
W75Mod::Sub.send(:public_constant, :PRIV)
W75Mod::Sub.const_set(:DYN, 99)
assert_eq(["constant", "constant", "constant", "constant", "constant", nil, nil, nil, "constant"], SecAot.w75_defined_checks, "W75 public_constant + const_set invalidates defined? cache")
W75Mod::Sub.send(:private_constant, :PRIV)
W75Mod::Sub.send(:remove_const, :DYN)
assert_eq(["constant", "constant", nil, nil, "constant", nil, nil, nil, "constant"], SecAot.w75_defined_checks, "W75 private_constant + remove_const invalidates defined? cache")

# 22. Wave 75: ThrusterCache TC_RB_POOL mutation isolation, HEAD, 304 & GC.compact
th2[1]["x-mutated"] = "evil"
th2[2] << "injected"
GC.compact
th3 = ThrusterCache.call(tc_hdr_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/w74_hdrs", "QUERY_STRING" => "", "HTTP_HOST" => "h.test" })
assert_eq(nil, th3[1]["x-mutated"], "W75 ThrusterCache hit header Hash is mutation-isolated from previous caller")
assert_eq(["<h1>ok</h1>"], th3[2], "W75 ThrusterCache hit body Array is mutation-isolated from previous caller")
assert_true(th3[2][0].frozen?, "W75 ThrusterCache cached body string is frozen")
th_head_miss = ThrusterCache.call(tc_hdr_app, { "REQUEST_METHOD" => "HEAD", "PATH_INFO" => "/w74_hdrs", "QUERY_STRING" => "", "HTTP_HOST" => "h.test" })
th_head = ThrusterCache.call(tc_hdr_app, { "REQUEST_METHOD" => "HEAD", "PATH_INFO" => "/w74_hdrs", "QUERY_STRING" => "", "HTTP_HOST" => "h.test" })
assert_eq(200, th_head_miss[0], "W75 ThrusterCache HEAD miss status")
assert_eq(200, th_head[0], "W75 ThrusterCache HEAD hit status")
assert_eq("hit", th_head[1]["x-cache"], "W75 ThrusterCache HEAD x-cache=hit")
assert_eq([], th_head[2], "W75 ThrusterCache HEAD hit empty body")
tc_etag_app = ->(_env) do
  [200, { "content-type" => "text/html; charset=utf-8", "content-length" => "11", "cache-control" => "public, max-age=60", "etag" => '"w75-v1"' }, ["<h1>ok</h1>"]]
end
ThrusterCache.call(tc_etag_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/w75_etag", "QUERY_STRING" => "", "HTTP_HOST" => "h.test" })
GC.compact
th304 = ThrusterCache.call(tc_etag_app, { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/w75_etag", "QUERY_STRING" => "", "HTTP_HOST" => "h.test", "HTTP_IF_NONE_MATCH" => '"w75-v1"' })
assert_eq(304, th304[0], "W75 ThrusterCache 304 status")
assert_eq("hit", th304[1]["x-cache"], "W75 ThrusterCache 304 x-cache=hit")
assert_eq(nil, th304[1]["content-type"], "W75 ThrusterCache 304 strips content-type")
assert_eq(nil, th304[1]["content-length"], "W75 ThrusterCache 304 strips content-length")
assert_eq([], th304[2], "W75 ThrusterCache 304 empty body")

puts ""
puts "Security & Thread-Safety Suite: #{$passed} passed, #{$failed} failed"
exit(1) if $failed > 0
