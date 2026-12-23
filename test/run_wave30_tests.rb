# frozen_string_literal: true
# Wave 30 Generic Puma / Rack / HTTP / Runtime Fastpaths Regression Suite
#
# Verifies 100% behavioral parity and fallback safety for:
#   1. Puma::Response#str_headers (both 5-arg Puma 8.2+ with Date header and
#      6-arg Puma 6/7/8.0 signatures, Rack::Headers, multi-line \n fallback,
#      Set-Cookie Array, empty Array, illegal keys/values, banned rack.*/status,
#      HTTP/1.0 keep-alive, Connection: close, 204/304/HEAD no_body semantics)
#   2. ActionController URL & location byte scanners (find_substr, find_last,
#      sanitize_location, location_host, url_port_of, url_host_without_port,
#      build_host_url — including non-ASCII UTF-8 fallback)
#   3. ActionController::Base#render_content_type_parts (common MIMEs, params,
#      quoted charset fallback)
#   4. ActionDispatch::CookieStore empty-session & empty-flash fastpaths
#      (restore, payload, inbound_flash, commit_flash + non-empty fallback)
#   5. Standalone Rails.application & Rails.env memoization (guarded on
#      Rails::AppPath, respecting live Rails.env_name switches & reserved "local")
#   6. ActionDispatch::Request IP & authority helpers (trusted_proxy_ip?,
#      strip_ip_port, resolve_remote_ip, host_authority?)
#   7. CgiIo fastpaths (parse_cookies, parse_form_into, parse_request GET/HEAD/POST)
#   8. ActionDispatch::Runtime.clock_time & .header_value
#   9. Rails::MemoryStore#increment_str (new key, increment, expiry reset, contention)

require "rbconfig"
require "stringio"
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

# ── Generic test doubles matching Puma 8.2+ / Rack / standalone runtime ──────
module ::Rack
  class Headers < Hash; end
end

module ::Puma
  HTTP_STATUS_CODES = {
    200 => "OK", 204 => "No Content", 302 => "Found", 304 => "Not Modified",
    404 => "Not Found", 405 => "Method Not Allowed", 418 => "I'm a Teapot",
    500 => "Internal Server Error"
  }.freeze

  class IOBuffer < StringIO
    def initialize
      super.binmode
    end

    def read_and_reset
      rewind
      str = read
      truncate 0
      rewind
      str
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
    STATUS_WITH_NO_ENTITY_BODY = { 204 => true, 205 => true, 304 => true }.freeze
    ILLEGAL_HEADER_KEY_REGEX = /[\x00-\x20"(),\/:;<=>?@\[\]{}\\]/.freeze
    ILLEGAL_HEADER_VALUE_REGEX = /[\x00-\x08\x0A-\x1F]/.freeze
    BANNED_HEADER_KEY = /\A(rack\.|status\z)/.freeze

    def illegal_header_key?(k) = ILLEGAL_HEADER_KEY_REGEX.match?(k.to_s)
    def illegal_header_value?(v) = ILLEGAL_HEADER_VALUE_REGEX.match?(v.to_s)
    def fetch_status_code(status) = HTTP_STATUS_CODES.fetch(status) { CUSTOM_STAT }

    def request_has_close?(env)
      return false unless (conn = env[HTTP_CONNECTION])
      conn = conn.downcase
      conn.include?(CLOSE) && conn.split(",").any? { |o| o.strip == CLOSE }
    end
    private :request_has_close?

    def cached_date_header
      sec = Process.clock_gettime(Process::CLOCK_REALTIME, :second)
      -"date: #{Time.at(sec).utc.httpdate}\r\n"
    end
    private :cached_date_header

    def str_headers(env, status, headers, io_buffer, force_keep_alive)
      line_ending = LINE_END
      colon = COLON
      resp_info = {}
      resp_info[:no_body] = env[REQUEST_METHOD] == HEAD
      proto = env[SERVER_PROTOCOL]
      http_11 = proto == HTTP_11 || status == 505 || (proto != HTTP_10 && proto&.start_with?("HTTP/1."))
      if http_11
        resp_info[:allow_chunked] = true
        resp_info[:keep_alive] = !request_has_close?(env)
        if status == 200
          io_buffer << HTTP_11_200
        else
          io_buffer.append "#{HTTP_11} #{status} ", fetch_status_code(status), line_ending
          resp_info[:no_body] ||= status < 200 || STATUS_WITH_NO_ENTITY_BODY[status]
        end
      else
        resp_info[:allow_chunked] = false
        conn = env[HTTP_CONNECTION]
        resp_info[:keep_alive] = conn ? conn.downcase == KEEP_ALIVE : false
        if status == 200
          io_buffer << HTTP_10_200
        else
          io_buffer.append "HTTP/1.0 #{status} ", fetch_status_code(status), line_ending
          resp_info[:no_body] ||= status < 200 || STATUS_WITH_NO_ENTITY_BODY[status]
        end
      end
      resp_info[:keep_alive] &&= @queue_requests
      resp_info[:keep_alive] &&= force_keep_alive
      resp_info[:response_hijack] = nil
      has_date = false
      headers.each do |k, vs|
        next if illegal_header_key?(k)
        key = k.downcase
        case key
        when CONTENT_LENGTH2
          next if illegal_header_value?(vs)
          resp_info[:content_length] = vs&.to_i
          next
        when TRANSFER_ENCODING
          resp_info[:allow_chunked] = false
          resp_info[:content_length] = nil
          resp_info[:transfer_encoding] = vs
        when HIJACK
          resp_info[:response_hijack] = vs
          next
        when DATE
          has_date = true
        when BANNED_HEADER_KEY
          next
        end
        if vs.is_a?(::String) && (vs.empty? || !illegal_header_value?(vs))
          io_buffer.append key, colon, vs, line_ending
          next
        end
        ary = if vs.is_a?(::Array) && !vs.empty?
          vs
        elsif vs.respond_to?(:to_s) && !vs.to_s.empty?
          vs.to_s.split NEWLINE
        else
          nil
        end
        if ary
          ary.each do |v|
            next if illegal_header_value?(v)
            io_buffer.append key, colon, v, line_ending
          end
        else
          io_buffer.append key, colon, line_ending
        end
      end
      io_buffer << cached_date_header if @date_header && !has_date && status >= 200
      io_buffer << CONNECTION_CLOSE if http_11 && !resp_info[:keep_alive]
      resp_info[:http_10_keep_alive] = !http_11 && resp_info[:keep_alive]
      resp_info
    end
    private :str_headers
  end
end

module ::ActionController
  REDIRECT_LINE_BREAKS = { "\r" => "", "\n" => "", "\0" => "", "\t" => "" }.freeze
  REDIRECT_LINE_BREAK_PATTERN = /[\r\n\0\t]/.freeze

  def self.header_control?(c)
    b = c.getbyte(0)
    b && (b <= 0x1f || b == 0x7f)
  end

  def self.sanitize_location(path)
    s = path.to_s.gsub(REDIRECT_LINE_BREAK_PATTERN, REDIRECT_LINE_BREAKS).tr("\\", "/")
    s.gsub(/\A[\x00-\x20\x7f]+|[\x00-\x20\x7f]+\z/, "")
  end

  def self.find_substr(hay, needle)
    hay.index(needle) || -1
  end

  def self.find_last(hay, needle)
    hay.rindex(needle) || -1
  end

  def self.location_host(url)
    s = url.to_s
    return "" if s.empty?
    if s.start_with?("//")
      rest = s[2..].to_s
      return "." if rest.empty? || rest.start_with?("/")
    else
      at = s.index("://")
      return "" unless at
      rest = s[(at + 3)..].to_s
    end
    hp = rest.split("/", 2)[0].to_s.split("?", 2)[0].to_s.split("#", 2)[0].to_s
    hp = hp.split("@").last.to_s if hp.include?("@")
    hp.downcase
  end

  def self.url_port_of(hp)
    return "" if hp.end_with?("]")
    sep = hp.rindex(":")
    return "" unless sep
    digits = hp[(sep + 1)..].to_s
    digits.match?(/\A\d+\z/) ? digits : ""
  end

  def self.url_host_without_port(hp)
    return hp[0..-2] if hp.end_with?(":")
    p = url_port_of(hp)
    p.empty? ? hp : hp[0, hp.length - p.length - 1]
  end

  def self.build_host_url(protocol, host, port, path)
    h = host
    proto = protocol
    if (at = h.index("://"))
      proto = h[0, at + 3] if proto == ""
      h = h[(at + 3)..].to_s
    end
    h = url_host_without_port(h)
    proto = if proto == ""
      "http://"
    elsif proto == "//"
      "//"
    else
      proto.sub(%r{//\z}, "").sub(/:\z/, "") + "://"
    end
    std = proto == "https://" ? "443" : "80"
    (port == "" || (proto != "//" && port == std)) ? "#{proto}#{h}#{path}" : "#{proto}#{h}:#{port}#{path}"
  end

  class Base
    def render_content_type_parts(value)
      m = value.match(/\A([^;\s]+\s*(?:;\s*(?:(?!charset)[^;\s])+)*)?(?:;\s*charset=("?)([^;\s]+)\2)?/)
      return ["", ""] if m.nil?
      [m[1].to_s, m[3].to_s]
    end
  end
end

module ::ActionDispatch
  class Session
    def initialize(other = nil)
      @data = {}
      other&.each { |k, v| @data[k.to_s] = v }
    end
    def [](k); @data[k.to_s]; end
    def []=(k, v); @data[k.to_s] = v; end
    def delete(k); @data.delete(k.to_s); end
    def to_hash; @data.reject { |_, v| v.nil? }; end
  end

  class Flash
    attr_accessor :notice, :alert
    def initialize
      @notice = nil
      @alert = nil
      @others = {}
      @discard = []
    end
    def []=(k, v); @others[k.to_s] = v; end
    def to_persisted
      res = {}
      res["notice"] = @notice unless @notice.nil?
      res["alert"] = @alert unless @alert.nil?
      @others.each { |k, v| res[k] = v }
      res
    end
  end

  module CookieStore
    def self.restore(raw, _name)
      s = ActionDispatch::Session.new
      s["restored"] = raw unless raw == ""
      s
    end
    def self.payload(session)
      h = session.to_hash
      h.empty? ? "{}" : "{\"k\":\"#{h.values.first}\"}"
    end
    def self.inbound_flash(session)
      v = session["flash"]
      v.is_a?(Hash) && v["flashes"].is_a?(Hash) ? v["flashes"].dup : {}
    end
    def self.commit_flash(session, flash)
      kept = flash.to_persisted
      if kept.empty?
        session.delete("flash")
      else
        session["flash"] = { "discard" => [], "flashes" => kept }
      end
      session
    end
  end

  class Request
    def self.trusted_proxy_ip?(value)
      ip = value.to_s.strip.downcase
      return false if ip.empty?
      ip = ip[7..] if ip.start_with?("::ffff:") && ip[7..].include?(".")
      return true if ip == "::1" || ip == "localhost"
      return true if ip.start_with?("127.", "10.", "192.168.", "169.254.")
      return true if ip.include?(":") && ip.start_with?("fc", "fd", "fe80:")
      return true if ip.start_with?("172.") && (16..31).include?(ip.split(".")[1].to_i)
      return true if ip.start_with?("100.") && (64..127).include?(ip.split(".")[1].to_i)
      false
    end

    def self.strip_ip_port(token)
      t = token.to_s.strip
      return "" if t.empty?
      if t.start_with?("[") && (c = t.index("]")) && c > 1
        return t[1, c - 1]
      end
      return t[0, t.index(":")] if t.count(":") == 1
      t
    end

    def self.resolve_remote_ip(remote_addr, xff = "")
      peer = remote_addr.to_s.strip
      return peer if peer.empty? || !trusted_proxy_ip?(peer)
      x = xff.to_s.strip
      return peer if x.empty?
      fallback = ""
      x.split(",").reverse_each do |c|
        ip = strip_ip_port(c)
        next if ip.empty?
        fallback = ip
        return ip unless trusted_proxy_ip?(ip)
      end
      fallback.empty? ? peer : fallback
    end

    def host_authority?(value)
      value.match?(/\A(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?\z/)
    end
  end

  module Runtime
    def self.clock_time = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    def self.header_value(started) = format("%0.6f", clock_time - started)
  end
end

module ::Rails
  class << self
    attr_accessor :env_name
  end
  class AppPath; end
  class Application; end
  class Env
    attr_reader :name
    def initialize(name)
      raise ArgumentError, "'local' is reserved" if name == "local"
      @name = name
    end
  end
  def self.application = Application.new
  def self.env = Env.new(@env_name.nil? || @env_name.empty? ? "development" : @env_name)

  class MemoryStore
    def initialize
      @shards = Array.new(32) { {} }
      @mutexes = Array.new(32) { Mutex.new }
    end
    def increment_str(key, amount, ttl)
      k = key.to_s
      s = k.bytesize == 0 ? 0 : ((k.getbyte(k.bytesize - 1) * 31) + k.getbyte(k.bytesize / 2)) % 32
      @mutexes[s].synchronize do
        e = @shards[s][k]
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if e && (e[1].nil? || now <= e[1]) && e[0].is_a?(String)
          n = e[0].to_i + amount
          @shards[s][k] = [n.to_s.freeze, e[1]]
          n
        else
          @shards[s][k] = [amount.to_s.freeze, ttl.to_i > 0 ? now + ttl.to_i : nil]
          amount
        end
      end
    end
  end
end

module ::SQLite3; end unless defined?(::SQLite3)

module ::Db
  QC_CAPTURE_ROWS = 16
  def self.flush_statement_timing(entry)
    return if entry[:sql_spent].nil?
    entry[:sql_spent] = nil
    $w31_step_flushes = ($w31_step_flushes || 0) + 1
  end
  def self.statement_failed(_entry, _op, err)
    $w31_step_err = "failed:#{err.message}"
    false
  end
  def self.step?(handle)
    $w31_write_fallback_called = true
    false
  end
  def self.write_sql?(sql)
    $w31_write_sql_fallback = true
    sql.to_s.match?(/\A\s*WITH\b.*\bINSERT\b/im)
  end
  def self.column_value(handle, i)
    $w31_col_fallback = ($w31_col_fallback || 0) + 1
    v = handle[:row][i]
    v.is_a?(String) && v.encoding == Encoding::BINARY ? v.dup.force_encoding(Encoding::UTF_8) : v
  end
  def self.column_int(handle, i)
    $w31_col_fallback = ($w31_col_fallback || 0) + 1
    handle[:row][i].to_i
  end
  def self.column_int_opt(handle, i)
    $w31_col_fallback = ($w31_col_fallback || 0) + 1
    v = handle[:row][i]
    v.nil? ? nil : v.to_i
  end
  def self.column_bool(handle, i)
    $w31_col_fallback = ($w31_col_fallback || 0) + 1
    handle[:row][i].to_i != 0
  end
  def self.column_bool_opt(handle, i)
    $w31_col_fallback = ($w31_col_fallback || 0) + 1
    v = handle[:row][i]
    v.nil? ? nil : v.to_i != 0
  end
  def self.column_text(handle, i)
    $w31_col_fallback = ($w31_col_fallback || 0) + 1
    v = handle[:row][i]
    v.nil? ? "" : v.to_s
  end
  def self.column_text_opt(handle, i)
    $w31_col_fallback = ($w31_col_fallback || 0) + 1
    v = handle[:row][i]
    v.nil? ? nil : v.to_s
  end
end

module ::ActiveRecord
  class Relation
    def self.bind_kind(text)
      return "" if text.empty?
      return "s" if text.start_with?("'") && text.end_with?("'") && text.length >= 2
      return "i" if text.match?(/\A-?\d{1,18}\z/)
      ""
    end
    def self.lift_binds(sql)
      $w31_lift_fallback = ($w31_lift_fallback || 0) + 1
      [sql, sql]
    end
  end
  class Base
    def _typed_store_stored = {}.freeze
    def attributes = @attrs || {}
    def _attributes_snapshot
      $w31_snap_fallback = ($w31_snap_fallback || 0) + 1
      attributes.transform_values { |v| v.is_a?(Array) ? v.dup : v }
    end
    def initialize(attrs = {}) = (@attrs = attrs)
  end
end

module ::ActiveSupport
  class TimeZoneData
    attr_reader :name
    def initialize(name, transitions, offsets, initial_offset, rule, dsts)
      @name = name; @transitions = transitions; @offsets = offsets
      @initial_offset = initial_offset; @rule = rule; @dsts = dsts
    end
    def offset_at(_epoch) = @initial_offset
  end
  DEFAULT_ZONE = [TimeZoneData.new("UTC", [], [], 0, [], [])]
  def self.parse_db_time(str)
    return nil if str.nil? || str.empty?
    if (m = /\A(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.(\d+))?\z/.match(str))
      usec = m[7] ? "#{m[7]}000000"[0, 6].to_i : 0
      return Time.utc(m[1].to_i, m[2].to_i, m[3].to_i, m[4].to_i, m[5].to_i, m[6].to_i, usec)
    end
    Time.parse(str)
  end
  def self.present_in_zone(t, zone)
    res = t.getlocal(zone.offset_at(t.to_i))
    res.instance_variable_set(:@__rh_zone, zone)
    res.instance_variable_set(:@__rh_time_zone_name, zone.name)
    res
  end
  class << self
    alias_method :_rh_shared_present_in_zone, :present_in_zone
  end
end

module ::ActiveSupportNotificationsSqlName
  def _rh_normalize_notification_sql(sql) = sql
end

module ::CgiIo
  def self.parse_cookies(header)
    out = {}
    return out if header.nil? || header.empty?
    header.split(";").each do |pair|
      pair = pair.strip
      eq = pair.index("=")
      next unless eq
      n = pair[0, eq].strip.tr("+", " ")
      v = pair[(eq + 1)..].to_s.strip.tr("+", " ")
      out[n.to_sym] = v unless n.empty?
    end
    out
  end

  def self.parse_form_into(input, into)
    return if input.empty?
    input.split("&").each do |pair|
      next if pair.empty?
      eq = pair.index("=")
      k = (eq ? pair[0, eq] : pair).tr("+", " ")
      v = (eq ? pair[(eq + 1)..] : "").tr("+", " ")
      into[k] = v
    end
    nil
  end

  def self.parse_request(env, _stdin)
    method = (env["REQUEST_METHOD"] || "GET").upcase
    path = env["PATH_INFO"] || "/"
    query = env["QUERY_STRING"] || ""
    params = {}
    parse_form_into(query, params) unless query.empty?
    {
      method: method, path: path, params: params, body_params: {},
      cookies: parse_cookies(env["HTTP_COOKIE"]), accept: env.fetch("HTTP_ACCEPT", "").to_s,
      bad_request: false, raw_body: ""
    }
  end
end

# Pre-existing classes/prepended modules BEFORE Rubun.activate_aot! to verify
# zero infinite recursion when Rubun hooks classes that already have prepended
# wrappers calling `super` (or modules already included by server classes).
class ::PumaServerBeforeActivate
  include Puma::Response
  def initialize(q = true, d = true)
    @queue_requests = q
    @date_header = d
  end
  def run_fast(*a) = str_headers(*a)
end

module ::TestSubstringSearchPrepend
  def find_substr(hay, needle)
    return super unless hay.instance_of?(String) && needle.instance_of?(String) && hay.ascii_only? && needle.ascii_only?
    hay.index(needle) || -1
  end

  def find_last(hay, needle)
    return super unless hay.instance_of?(String) && needle.instance_of?(String) && hay.ascii_only? && needle.ascii_only?
    hay.rindex(needle) || -1
  end
end
ActionController.singleton_class.prepend(TestSubstringSearchPrepend)

$cgi_cookie_memo_calls = 0
module ::TestCgiIoCookieMemo
  def parse_cookies(header)
    $cgi_cookie_memo_calls += 1
    return super unless header.is_a?(String) && !header.empty?
    memo = Thread.current[:test_cookie_memo]
    return memo[1].transform_values(&:dup) if !memo.nil? && memo[0] == header
    parsed = super
    Thread.current[:test_cookie_memo] = [header.dup.freeze, parsed.transform_values(&:dup).freeze].freeze
    parsed
  end
end
CgiIo.singleton_class.prepend(TestCgiIoCookieMemo)

# Capture original Ruby methods before Rubun hooks them for exact byte-for-byte parity checks
orig_str_headers = Puma::Response.instance_method(:str_headers)
orig_render_ct_parts = ActionController::Base.instance_method(:render_content_type_parts)

# Compile a tiny dummy AOT bundle to load librubun_rt and run Rubun.activate_aot!
tmpdir = Dir.mktmpdir("rubun_w30_test")
at_exit { FileUtils.rm_rf(tmpdir) }
src_rb = File.join(tmpdir, "w30_dummy.rb")
File.write(src_rb, "class RubunW30Dummy; def self.ping(x); x + 1; end; end\n")
ext = RbConfig::CONFIG["DLEXT"] || "bundle"
bundle_path = File.join(tmpdir, "w30_aot.#{ext}")
ok = system(COMPILER, "compile", "--patch-bundle", src_rb, "-o", bundle_path, out: File::NULL, err: File::NULL)
raise "Failed to compile Wave 30 test bundle" unless ok

require src_rb
require bundle_path
patched = Rubun.activate_aot!
assert_true(patched >= 1, "Rubun.activate_aot! patched dummy method (got #{patched})")
# Verify activate_aot! idempotency
Rubun.activate_aot!

# Verify all Wave 30 hooks installed directly as native C methods (no prepend shadowing
# Minitest Object#stub, and pre-existing prepends stay active above them without cycles!)
assert_eq(nil, Puma::Response.instance_method(:str_headers).source_location, "Puma::Response#str_headers hooked natively")
assert_eq(nil, PumaServerBeforeActivate.instance_method(:str_headers).source_location, "already-included Puma::Response intercepted")
assert_eq(TestSubstringSearchPrepend, ActionController.method(:find_substr).owner, "pre-existing ActionController prepend preserved")
assert_eq(nil, ActionController.method(:find_substr).super_method.source_location, "ActionController.find_substr hooked natively below prepend")
assert_eq(nil, ActionController::Base.instance_method(:render_content_type_parts).source_location, "render_content_type_parts hooked natively")
assert_eq(nil, ActionDispatch::CookieStore.method(:payload).source_location, "CookieStore.payload hooked natively")
assert_eq(nil, Rails.method(:application).source_location, "Rails.application hooked natively")
assert_eq(nil, Rails.method(:env).source_location, "Rails.env hooked natively")
assert_eq(nil, ActionDispatch::Request.method(:trusted_proxy_ip?).source_location, "Request.trusted_proxy_ip? hooked natively")
assert_eq(nil, ActionDispatch::Request.instance_method(:host_authority?).source_location, "Request#host_authority? hooked natively")
assert_eq(TestCgiIoCookieMemo, CgiIo.method(:parse_cookies).owner, "pre-existing CgiIo cookie memoizer preserved")
assert_eq(nil, CgiIo.method(:parse_cookies).super_method.source_location, "CgiIo.parse_cookies hooked natively below prepend")
assert_eq(nil, CgiIo.method(:parse_request).source_location, "CgiIo.parse_request hooked natively")
assert_eq(nil, ActionDispatch::Runtime.method(:header_value).source_location, "Runtime.header_value hooked natively")
assert_eq(nil, Rails::MemoryStore.instance_method(:increment_str).source_location, "MemoryStore#increment_str hooked natively")

# ── 1. Puma::Response#str_headers parity (17 edge cases + Rack::Headers) ─────
srv = PumaServerBeforeActivate.new(true, true)
rack_hdrs = Rack::Headers.new
rack_hdrs["content-type"] = "application/json"
rack_hdrs["x-custom"] = "ok"

[
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "content-type" => "text/html", "content-length" => "42", "x-test" => "ok" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, rack_hdrs, true],
  [{ "REQUEST_METHOD" => "HEAD", "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "content-type" => "text/html", "content-length" => "42" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 404, { "content-type" => "text/html", "x-cache" => "miss" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 418, { "x-tea" => "yes" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 302, { "location" => "http://x/y", "set-cookie" => ["a=1", "b=2"] }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 204, { "x-a" => "1" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 304, { "etag" => 'W/"123"' }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1", "HTTP_CONNECTION" => "close" }, 200, { "x-a" => "1" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1", "HTTP_CONNECTION" => "keep-alive, CLOSE" }, 200, { "x-a" => "1" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.0", "HTTP_CONNECTION" => "keep-alive" }, 200, { "x-a" => "1" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.0" }, 200, { "x-a" => "1" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "bad key" => "1", "x-ok" => "v", "x-bad" => "a\rb", "rack.hijack" => "h", "status" => "200", "Date" => "custom" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "transfer-encoding" => "chunked", "x-empty" => "", "x-nil" => nil, "x-arr" => [] }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "x-multi" => "a\nb" }, true],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "content-length" => nil, "X-Upper-Key" => "Val" }, false],
  [{ "REQUEST_METHOD" => "GET", "SERVER_PROTOCOL" => "HTTP/1.1" }, 200, { "X-Café" => "1" }, true],
].each_with_index do |(env, st, hdrs, fka), idx|
  b1 = Puma::IOBuffer.new
  b2 = Puma::IOBuffer.new
  r1 = orig_str_headers.bind_call(srv, env, st, hdrs, b1, fka)
  r2 = srv.run_fast(env, st, hdrs, b2, fka)
  s1 = b1.read_and_reset
  s2 = b2.read_and_reset
  assert_eq(r1, r2, "Puma str_headers resp_info case #{idx}")
  assert_eq(s1, s2, "Puma str_headers wire bytes case #{idx}")
end

# ── 2. ActionController URL / Location byte scanners ─────────────────────────
assert_eq(4, ActionController.find_substr("http://example.com", "://"), "find_substr hit")
assert_eq(-1, ActionController.find_substr("/relative/path", "://"), "find_substr miss")
assert_eq(3, ActionController.find_substr("olá://example.com", "://"), "find_substr non-ASCII fallback via prepended super")
assert_eq(6, ActionController.find_last("user@a@host.com", "@"), "find_last hit")
assert_eq(-1, ActionController.find_last("host.com", "@"), "find_last miss")
assert_eq(5, ActionController.find_last("olá@a@host.com", "@"), "find_last non-ASCII fallback via prepended super")
assert_eq("/a/b/c", ActionController.sanitize_location(" \t\\a\\b\r\n\\c\x00 "), "sanitize_location clean")
assert_eq("/ok", ActionController.sanitize_location("/ok"), "sanitize_location fastpath")
assert_eq("example.com:8080", ActionController.location_host("https://user@Example.COM:8080/path?a=1#h"), "location_host abs")
assert_eq("", ActionController.location_host("/local/path"), "location_host rel")
assert_eq(".", ActionController.location_host("///evil"), "location_host triple slash")
assert_eq("8080", ActionController.url_port_of("example.com:8080"), "url_port_of port")
assert_eq("", ActionController.url_port_of("[::1]"), "url_port_of ipv6 no port")
assert_eq("example.com", ActionController.url_host_without_port("example.com:8080"), "url_host_without_port")
assert_eq("https://example.com/edit", ActionController.build_host_url("https", "example.com:999", "443", "/edit"), "build_host_url std https")
assert_eq("http://example.com:3000/edit", ActionController.build_host_url("http:", "example.com", "3000", "/edit"), "build_host_url custom port")

# ── 3. ActionController::Base#render_content_type_parts ──────────────────────
ctl = ActionController::Base.new
[
  "", "text/html", "text/html; charset=utf-8", "application/json; charset=UTF-8",
  "text/plain; format=flowed; charset=iso-8859-1",
  'text/html; charset="utf-8"', "application/vnd.api+json; profile=v1"
].each do |ct|
  assert_eq(orig_render_ct_parts.bind_call(ctl, ct), ctl.render_content_type_parts(ct), "render_content_type_parts #{ct.inspect}")
end

# ── 4. ActionDispatch::CookieStore ───────────────────────────────────────────
empty_s = ActionDispatch::CookieStore.restore("", "_sess")
assert_eq(ActionDispatch::Session, empty_s.class, "CookieStore.restore empty class")
assert_eq("{}", ActionDispatch::CookieStore.payload(empty_s), "CookieStore.payload empty")
assert_eq({}, ActionDispatch::CookieStore.inbound_flash(empty_s), "CookieStore.inbound_flash empty")
f_empty = ActionDispatch::Flash.new
assert_eq(empty_s, ActionDispatch::CookieStore.commit_flash(empty_s, f_empty), "CookieStore.commit_flash empty")

nonempty_s = ActionDispatch::CookieStore.restore("abc", "_sess")
assert_eq("abc", nonempty_s["restored"], "CookieStore.restore non-empty fallback")
assert_eq('{"k":"abc"}', ActionDispatch::CookieStore.payload(nonempty_s), "CookieStore.payload non-empty fallback")
f_msg = ActionDispatch::Flash.new
f_msg.notice = "saved"
ActionDispatch::CookieStore.commit_flash(nonempty_s, f_msg)
assert_eq({ "notice" => "saved" }, ActionDispatch::CookieStore.inbound_flash(nonempty_s), "CookieStore flash roundtrip")
ActionDispatch::CookieStore.commit_flash(nonempty_s, ActionDispatch::Flash.new)
assert_eq({}, ActionDispatch::CookieStore.inbound_flash(nonempty_s), "CookieStore.commit_flash clears existing flash")

# ── 5. Standalone Rails.application & Rails.env memoization ──────────────────
app1 = Rails.application
app2 = Rails.application
assert_eq(app1.object_id, app2.object_id, "Rails.application memoized")
Rails.env_name = nil
assert_eq("development", Rails.env.name, "Rails.env default development")
Rails.env_name = "production"
e1 = Rails.env
e2 = Rails.env
assert_eq("production", e1.name, "Rails.env production")
assert_eq(e1.object_id, e2.object_id, "Rails.env production memoized")
Rails.env_name = "test"
assert_eq("test", Rails.env.name, "Rails.env test switch")
raised = false
begin
  Rails.env_name = "local"
  Rails.env
rescue ArgumentError
  raised = true
end
assert_true(raised, "Rails.env reserved 'local' raises ArgumentError")

# Minitest Object#stub compatibility regression test: alias_method + define_method + restore
# on Rails.singleton_class MUST both override Rails.env inside the block AND restore cleanly
# without SystemStackError afterwards (fails if Rubun prepends a module onto Rails.singleton_class).
Rails.env_name = "test"
sc_rails = Rails.singleton_class
sc_rails.alias_method(:__test_stub_env, :env)
sc_rails.define_method(:env) { Rails::Env.new("staging") }
begin
  assert_eq("staging", Rails.env.name, "Minitest-style stub overrides Rails.env")
ensure
  sc_rails.undef_method(:env)
  sc_rails.alias_method(:env, :__test_stub_env)
  sc_rails.undef_method(:__test_stub_env)
end
assert_eq("test", Rails.env.name, "Rails.env works cleanly after Minitest stub restore")
Rails.env_name = "staging_custom"
assert_eq("staging_custom", Rails.env.name, "Rails.env fallback works cleanly after Minitest stub restore")
Rails.env_name = "test"

# ── 6. ActionDispatch::Request IP & authority helpers ────────────────────────
assert_eq(true, ActionDispatch::Request.trusted_proxy_ip?("127.0.0.1"), "trusted 127.0.0.1")
assert_eq(true, ActionDispatch::Request.trusted_proxy_ip?("::ffff:10.0.0.5"), "trusted ::ffff:10.x")
assert_eq(true, ActionDispatch::Request.trusted_proxy_ip?("172.20.1.1"), "trusted 172.16-31")
assert_eq(false, ActionDispatch::Request.trusted_proxy_ip?("172.32.1.1"), "untrusted 172.32")
assert_eq(true, ActionDispatch::Request.trusted_proxy_ip?("100.64.0.1"), "trusted 100.64")
assert_eq(false, ActionDispatch::Request.trusted_proxy_ip?("8.8.8.8"), "untrusted 8.8.8.8")
assert_eq("11.2.3.4", ActionDispatch::Request.resolve_remote_ip("127.0.0.1", "1.2.3.4, 11.2.3.4:5555, 10.0.0.1"), "resolve_remote_ip skips trusted tail")
assert_eq("8.8.8.8", ActionDispatch::Request.resolve_remote_ip("8.8.8.8", "1.2.3.4"), "resolve_remote_ip untrusted peer")
req_obj = ActionDispatch::Request.new
assert_eq(true, req_obj.host_authority?("example.com:8080"), "host_authority? valid")
assert_eq(true, req_obj.host_authority?("[::1]:3000"), "host_authority? ipv6")
assert_eq(false, req_obj.host_authority?("bad host/path"), "host_authority? invalid")

# ── 7. CgiIo fastpaths (incl. prepended cookie memoizer fallback safety!) ────
$cgi_cookie_memo_calls = 0
assert_eq({}, CgiIo.parse_cookies(""), "parse_cookies empty")
assert_eq({}, CgiIo.parse_cookies(nil), "parse_cookies nil")
assert_eq({ a: "1", b: "two" }, CgiIo.parse_cookies("a=1; b=two"), "parse_cookies plain ASCII")
assert_eq({ k: "a b" }, CgiIo.parse_cookies("k=a+b"), "parse_cookies '+' fallback via prepended super")
assert_eq({ _app_sess: "abc def%3D%3D--iv--tag" }, CgiIo.parse_cookies("_app_sess=abc+def%3D%3D--iv--tag"), "parse_cookies encrypted session cookie fallback")
assert_eq({ _app_sess: "abc def%3D%3D--iv--tag" }, CgiIo.parse_cookies("_app_sess=abc+def%3D%3D--iv--tag"), "parse_cookies encrypted session cookie memo hit")
assert_true($cgi_cookie_memo_calls >= 4, "prepended cookie memoizer remains active on CgiIo.parse_cookies")
h = {}
CgiIo.parse_form_into("slug=demo&page=2", h)
assert_eq({ "slug" => "demo", "page" => "2" }, h, "parse_form_into plain ASCII")
memo_before_plain_req = $cgi_cookie_memo_calls
req = CgiIo.parse_request({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/edit", "QUERY_STRING" => "slug=demo", "HTTP_COOKIE" => "a=1", "HTTP_ACCEPT" => "text/html" }, nil)
assert_eq(memo_before_plain_req, $cgi_cookie_memo_calls, "CgiIo.parse_request handles plain ASCII cookies directly in Rust")
assert_eq("GET", req[:method], "parse_request method")
assert_eq("/edit", req[:path], "parse_request path")
assert_eq({ "slug" => "demo" }, req[:params], "parse_request params")
assert_eq({ a: "1" }, req[:cookies], "parse_request cookies")
assert_eq("text/html", req[:accept], "parse_request accept")
assert_eq(false, req[:bad_request], "parse_request bad_request")
req_enc = CgiIo.parse_request({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_COOKIE" => "_app_sess=abc+def%3D%3D--iv--tag", "HTTP_ACCEPT" => "text/html" }, nil)
assert_eq({ _app_sess: "abc def%3D%3D--iv--tag" }, req_enc[:cookies], "parse_request encrypted cookie fallback through prepended parse_cookies")

# ── 8. ActionDispatch::Runtime ───────────────────────────────────────────────
t0 = ActionDispatch::Runtime.clock_time
assert_true(t0.is_a?(Float) && t0 > 0, "Runtime.clock_time Float")
hv = ActionDispatch::Runtime.header_value(t0)
assert_true(/\A\d+\.\d{6}\z/.match?(hv), "Runtime.header_value format (got #{hv.inspect})")

# ── 9. Rails::MemoryStore#increment_str ──────────────────────────────────────
ms = Rails::MemoryStore.new
assert_eq(1, ms.increment_str("rl:11.0.0.1", 1, 60), "increment_str first")
assert_eq(2, ms.increment_str("rl:11.0.0.1", 1, 60), "increment_str second")
assert_eq(5, ms.increment_str("rl:11.0.0.1", 3, 60), "increment_str +3")
assert_eq(1, ms.increment_str("rl:short", 1, 0), "increment_str no-ttl")

# ── 10. Wave 31: Db.step?, ActiveSupport.parse_db_time/present_in_zone,
#        and ActiveSupportNotificationsSqlName#_rh_normalize_notification_sql ──
$w31_step_flushes = 0
$w31_write_fallback_called = false
$w31_step_err = nil
fake_stmt_cls = Class.new do
  def initialize(rows, boom: false) = (@rows = rows.dup; @boom = boom)
  def step = (@boom ? raise(RuntimeError, "boom") : @rows.shift)
end
cap = { rows: [], eof: false }
h_live = { stmt: fake_stmt_cls.new([[1, "alpha"], [2, "beta"]]), row: nil, sql: 'SELECT "t"."id" FROM "t"', sql_spent: 0.0, capture: cap }
$w31_step_rows = []
$w31_step_rows << h_live[:row] while Db.step?(h_live)
$w31_step_spent = h_live[:sql_spent]
assert_eq(true, cap[:eof], "Db.step? sets capture[:eof] = true on EOF")
assert_eq([[1, "alpha"], [2, "beta"]], cap[:rows], "Db.step? populates capture[:rows]")

h_rep = { replay: cap, pos: 0, row: nil }
$w31_replay_rows = []
$w31_replay_rows << h_rep[:row] while Db.step?(h_rep)

h_write = { stmt: fake_stmt_cls.new([]), row: nil, sql: 'INSERT INTO "t" VALUES (1)' }
Db.step?(h_write)

h_err = { stmt: fake_stmt_cls.new([], boom: true), row: nil, sql: 'SELECT 1', sql_spent: 0.0 }
Db.step?(h_err)

assert_eq(1, $w31_step_flushes, "Db.step? flushed statement timing on EOF")
assert_eq([[1, "alpha"], [2, "beta"]], $w31_step_rows, "Db.step? live SELECT read all rows")
assert_true($w31_step_spent.nil?, "Db.step? cleared sql_spent after flush")
assert_eq([[1, "alpha"], [2, "beta"]], $w31_replay_rows, "Db.step? replay read all cached rows")
assert_true($w31_write_fallback_called, "Db.step? delegated non-SELECT first step to Ruby")
assert_eq("failed:boom", $w31_step_err, "Db.step? delegated StandardError to statement_failed")

assert_eq(nil, ActiveSupport.parse_db_time(nil), "parse_db_time nil")
assert_eq(nil, ActiveSupport.parse_db_time(""), "parse_db_time empty")
t_db = ActiveSupport.parse_db_time("2026-12-23 15:30:45.123456")
assert_true(t_db.utc?, "parse_db_time UTC utc? == true")
assert_eq("2026-12-23T15:30:45.123Z", t_db.iso8601(3), "parse_db_time UTC iso8601(3)")
assert_eq(123456, t_db.usec, "parse_db_time preserves microseconds")
assert_eq(ActiveSupport::DEFAULT_ZONE[0], t_db.instance_variable_get(:@__rh_zone), "parse_db_time tags @__rh_zone")
assert_eq("UTC", t_db.instance_variable_get(:@__rh_time_zone_name), "parse_db_time tags @__rh_time_zone_name")
t_trunc = ActiveSupport.parse_db_time("2024-02-29T00:00:00.987654321")
assert_eq("2024-02-29T00:00:00.987Z", t_trunc.iso8601(3), "parse_db_time leap day & sub-usec truncation")
assert_eq(987654, t_trunc.usec, "parse_db_time truncates to 6 digits")
tz_br = ActiveSupport::TimeZoneData.new("America/Sao_Paulo", [1550372400], [-10800], -7200, [-10800], [false])
t_br = ActiveSupport.present_in_zone(t_db, tz_br)
assert_eq(false, t_br.utc?, "present_in_zone non-UTC utc? == false")
assert_eq(-10800, t_br.utc_offset, "present_in_zone non-UTC offset")
assert_eq("2026-12-23T12:30:45.123-03:00", t_br.iso8601(3), "present_in_zone non-UTC iso8601(3)")
assert_eq(tz_br, t_br.instance_variable_get(:@__rh_zone), "present_in_zone tags @__rh_zone")
assert_eq("America/Sao_Paulo", t_br.instance_variable_get(:@__rh_time_zone_name), "present_in_zone tags @__rh_time_zone_name")
t_zoned = ActiveSupport.parse_db_time("2026-12-23T15:30:45+02:00")
assert_eq(7200, t_zoned.utc_offset, "parse_db_time explicit offset falls back cleanly")
assert_eq(Time.utc(2025, 3, 1, 0, 0, 0), ActiveSupport.parse_db_time("2025-02-29 00:00:00"), "parse_db_time invalid day falls back to Ruby rollover semantics")
bad_raised = false
begin
  ActiveSupport.parse_db_time("2025-13-01 00:00:00")
rescue ArgumentError
  bad_raised = true
end
assert_true(bad_raised, "parse_db_time invalid month falls back and raises ArgumentError")

norm_host = Object.new.extend(ActiveSupportNotificationsSqlName)
plain_sql = 'SELECT "boards"."id" FROM "boards" WHERE "boards"."slug" = ?'
assert_true(norm_host._rh_normalize_notification_sql(plain_sql).equal?(plain_sql), "sql_norm returns identical object when unchanged")
assert_eq(
  'SELECT "cards".* FROM "cards" WHERE "cards"."board_id" = ? AND "cards"."id" IN (?, ?, ?)',
  norm_host._rh_normalize_notification_sql('SELECT "cards"."id" AS id, "cards"."body" AS body FROM cards WHERE cards.board_id = 42 AND "cards"."id" IN (1, -2, 300)'),
  "sql_norm collapses full projection, quotes table refs, and normalizes = and IN literals"
)
assert_eq(
  'SELECT COUNT(*) FROM "cards" WHERE "cards"."board_id" = ?',
  norm_host._rh_normalize_notification_sql('SELECT COUNT(*) AS n FROM "cards" WHERE "cards"."board_id" = 99'),
  "sql_norm rewrites SELECT COUNT(*) AS n"
)
begin
  Thread.current[:__rh_sql_wildcard_cols] = '"cards"."id", "cards"."body"'
  Thread.current[:__rh_sql_wildcard_table] = "cards"
  assert_eq(
    'SELECT "cards".* FROM "cards" WHERE "cards"."id" = ?',
    norm_host._rh_normalize_notification_sql('SELECT "cards"."id", "cards"."body" FROM cards WHERE "cards"."id" = 7'),
    "sql_norm rewrites thread-local wildcard cols"
  )
ensure
  Thread.current[:__rh_sql_wildcard_cols] = nil
  Thread.current[:__rh_sql_wildcard_table] = nil
end

# ── 11. Wave 31: Db.column_*, Db.write_sql?, Relation.lift_binds, AR#_attributes_snapshot ──
$w31_col_fallback = 0
bin_str = "ol\xC3\xA1".dup.force_encoding(Encoding::BINARY)
h_cols = { row: [42, nil, "hello", 0, 1, "99", bin_str] }
assert_eq(42, Db.column_int(h_cols, 0), "Db.column_int Fixnum")
assert_eq(0, Db.column_int(h_cols, 1), "Db.column_int nil -> 0")
assert_eq(42, Db.column_int_opt(h_cols, 0), "Db.column_int_opt Fixnum")
assert_eq(nil, Db.column_int_opt(h_cols, 1), "Db.column_int_opt nil")
assert_eq(false, Db.column_bool(h_cols, 3), "Db.column_bool 0 -> false")
assert_eq(true, Db.column_bool(h_cols, 4), "Db.column_bool 1 -> true")
assert_eq(false, Db.column_bool(h_cols, 1), "Db.column_bool nil -> false")
assert_eq(nil, Db.column_bool_opt(h_cols, 1), "Db.column_bool_opt nil")
assert_eq(true, Db.column_bool_opt(h_cols, 4), "Db.column_bool_opt 1 -> true")
assert_eq("hello", Db.column_text(h_cols, 2), "Db.column_text UTF-8")
assert_eq("", Db.column_text(h_cols, 1), "Db.column_text nil -> empty")
assert_eq("hello", Db.column_text_opt(h_cols, 2), "Db.column_text_opt UTF-8")
assert_eq(nil, Db.column_text_opt(h_cols, 1), "Db.column_text_opt nil")
assert_eq("hello", Db.column_value(h_cols, 2), "Db.column_value UTF-8")
assert_eq(42, Db.column_value(h_cols, 0), "Db.column_value Fixnum")
assert_eq(0, $w31_col_fallback, "Db.column_* fast paths never fell back")
assert_eq(99, Db.column_int(h_cols, 5), "Db.column_int string falls back")
assert_eq("olá", Db.column_value(h_cols, 6), "Db.column_value BINARY falls back")
assert_eq(2, $w31_col_fallback, "Db.column_* fell back exactly twice")

$w31_write_sql_fallback = false
assert_eq(false, Db.write_sql?('SELECT * FROM "cards"'), "Db.write_sql? SELECT false")
assert_eq(false, Db.write_sql?("  -- leading comment\n/* block */ SELECT 1"), "Db.write_sql? commented SELECT false")
assert_eq(true, Db.write_sql?('  /* c */ INSERT INTO "t" VALUES (1)'), "Db.write_sql? INSERT true")
assert_eq(true, Db.write_sql?('update "t" set a = 1'), "Db.write_sql? lowercase update true")
assert_eq(true, Db.write_sql?('ROLLBACK'), "Db.write_sql? ROLLBACK true")
assert_eq(false, Db.write_sql?('INSERTED_SOMETHING'), "Db.write_sql? word boundary check")
assert_eq(false, $w31_write_sql_fallback, "Db.write_sql? fast path skipped fallback")
assert_eq(true, Db.write_sql?('WITH cte AS (SELECT 1) INSERT INTO t SELECT * FROM cte'), "Db.write_sql? WITH delegates to Ruby")
assert_eq(true, $w31_write_sql_fallback, "Db.write_sql? WITH fallback ran")

$w31_lift_fallback = 0
marked = "SELECT * FROM \"cards\" WHERE \"id\" = \x0142\x02 AND \"slug\" = \x01'a''b'\x02 AND \"x\" = \x01NULL\x02 AND \"neg\" = \x01-7\x02"
assert_eq(
  [
    'SELECT * FROM "cards" WHERE "id" = ? AND "slug" = ? AND "x" = NULL AND "neg" = ?',
    'SELECT * FROM "cards" WHERE "id" = 42 AND "slug" = \'a\'\'b\' AND "x" = NULL AND "neg" = -7',
    "i", "42", "s", "a'b", "i", "-7"
  ],
  ActiveRecord::Relation.lift_binds(marked),
  "Relation.lift_binds lifts ints, escaped strings, negative ints, leaves NULL inline"
)
big_int_sql = "SELECT * FROM t WHERE id = \x011234567890123456789\x02"
assert_eq(
  ["SELECT * FROM t WHERE id = 1234567890123456789", "SELECT * FROM t WHERE id = 1234567890123456789"],
  ActiveRecord::Relation.lift_binds(big_int_sql),
  "Relation.lift_binds leaves >18 digit integers inline"
)
assert_eq(0, $w31_lift_fallback, "Relation.lift_binds fast path skipped fallback")
ActiveRecord::Relation.lift_binds("SELECT '--' FROM t WHERE id = \x011\x02")
ActiveRecord::Relation.lift_binds("SELECT 'odd \x011\x02'")
assert_eq(2, $w31_lift_fallback, "Relation.lift_binds falls back on comments and odd quotes")

$w31_snap_fallback = 0
arr = [1, 2]
rec = ActiveRecord::Base.new({ "id" => 10, "tags" => arr, "name" => "ok" })
snap = rec._attributes_snapshot
assert_eq({ "id" => 10, "tags" => [1, 2], "name" => "ok" }, snap, "AR#_attributes_snapshot values match")
assert_true(!snap["tags"].equal?(arr), "AR#_attributes_snapshot dups Array values")
assert_eq(false, snap.compare_by_identity?, "AR#_attributes_snapshot returns non-identity Hash")
assert_eq(0, $w31_snap_fallback, "AR#_attributes_snapshot fast path skipped fallback")

puts "Wave 30 tests: #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
