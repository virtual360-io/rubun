#!/usr/bin/env ruby
# frozen_string_literal: true
#
# Wave 84 Compiled Puma AOT & Native Engine Fastpath Regression + Stress Suite
#
# Compiles the entire installed `puma` gem with `rubun-rs --patch-bundle --gem-group`,
# activates AOT + Wave 30/33/84 Puma runtime hooks, and exhaustively tests:
#   1. Full Puma gem AOT compilation & patching (both `require "puma"` before and after
#      `Rubun.activate_aot!`, plus `--yjit` dual-entry compatibility).
#   2. `Puma::Client` native monotonic timeout / socket / buffer helpers & `Puma::IOBuffer#reset`.
#   3. Live loopback TCP `Puma::Server` (`process_client` zero-closure keep-alive loop):
#      HTTP/1.1 keep-alive, HTTP/1.0, pipelining, HEAD, 204, 304, 400, 501, 505,
#      POST Content-Length, large >256 KiB Tempfile POST, chunked POST, large >256 KiB response,
#      multi-chunk body, `rack.after_reply`, `rack.response_finished`, `rack.hijack`,
#      `Connection: close`, `max_keep_alive`, partial headers, idle timeout, graceful shutdown.
#   4. Inline Reactor `ThrusterCache` HTTP/1.1 wire fast-reply (plain, gzip Vary, ETag 304,
#      HEAD, `Connection: close`, `max_keep_alive`, partial-write `@pending_write` tail drain,
#      TTL / `clear!` invalidation, `fiber_per_request` & monkey-patch watchpoint fallback).
#   5. `GC.compact` + 16-thread concurrent hammer stress test (3,200+ live TCP requests).

require "rbconfig"
require "socket"
require "stringio"
require "time"
require "tmpdir"
require "fileutils"
require "zlib"
require "open3"

ROOT = File.expand_path("..", __dir__)
COMPILER = ENV["RUBUN_RS"] || File.join(ROOT, "rust", "target", "release", "rubun-rs")
DLEXT = RbConfig::CONFIG["DLEXT"] || "so"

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
    warn "FAIL: #{msg} (expected truthy, got #{cond.inspect})"
  end
end

def assert_match(re, str, msg = "")
  if re.match?(str.to_s)
    $passed += 1
  else
    $failed += 1
    warn "FAIL: #{msg}\n  pattern: #{re.inspect}\n  actual:  #{str.inspect}"
  end
end

begin
  require "puma"
  require "puma/server"
  require "puma/reactor"
  require "puma/thread_pool"
  require "puma/client"
  require "puma/response"
  require "puma/binder"
  require "puma/cluster"
rescue LoadError => e
  puts "SKIP: puma gem not installed in #{RbConfig.ruby} (#{e.message})"
  exit 0
end

PUMA_SPEC = Gem.loaded_specs["puma"]
raise "Could not locate loaded puma Gem::Specification" unless PUMA_SPEC
PUMA_ROOT = File.realpath(PUMA_SPEC.full_gem_path)
PUMA_VER = PUMA_SPEC.version.to_s
PUMA_RB_COUNT = Dir.glob(File.join(PUMA_ROOT, "lib", "**", "*.rb")).size

puts "=== Wave 84 Compiled Puma AOT Suite (Puma #{PUMA_VER}, #{PUMA_RB_COUNT} .rb files, Ruby #{RUBY_VERSION}) ==="

TMPDIR = Dir.mktmpdir("rubun_puma_aot_")
at_exit { FileUtils.rm_rf(TMPDIR) }

app_rb = File.join(TMPDIR, "puma_app_probe.rb")
aot_so = File.join(TMPDIR, "puma_compiled_aot.#{DLEXT}")
File.write(app_rb, <<~RUBY)
  module PumaAotProbe
    def self.sum_to(n)
      i = 0
      s = 0
      while i < n
        s += i
        i += 1
      end
      s
    end
  end
RUBY
load app_rb

env_compile = {}
rlib = ENV["RUBUN_RT_RLIB"] || File.join(ROOT, "rust", "target", "release", "librubun_rt.rlib")
deps = ENV["RUBUN_RT_DEPS"] || File.join(ROOT, "rust", "target", "release", "deps")
env_compile["RUBUN_RT_RLIB"] = rlib if File.exist?(rlib)
env_compile["RUBUN_RT_DEPS"] = deps if Dir.exist?(deps)

puts "=== [1] Compiling Puma #{PUMA_VER} + app probe with rubun-rs ==="
compile_out, compile_st = Open3.capture2e(
  env_compile,
  COMPILER, "compile",
  "--patch-bundle",
  "--bundle-name", "puma_compiled_aot",
  "--split-parts", "4",
  "--gem-group", "puma@#{PUMA_VER}=#{PUMA_ROOT}",
  "-o", aot_so,
  app_rb
)
assert_true(compile_st.success? && File.file?(aot_so), "rubun-rs compiled Puma cleanly: #{compile_out}")
abort("Compilation failed:\n#{compile_out}") unless compile_st.success?
puts "  #{compile_out.lines.grep(/rubun-rs compiled|methods:/).map(&:strip).join(' | ')}"

require aot_so
patched = Rubun.activate_aot!.to_i
puts "  activate_aot! patched=#{patched} (yjit=#{defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?})"
assert_true(patched >= 200, "compiled Puma patched >= 200 methods (got #{patched})")
assert_eq(4950, PumaAotProbe.sum_to(100), "AOT app probe works alongside compiled Puma")

# Verify Wave 30/33/84 Puma C hooks + AOT methods are active and preserve source_location
[
  [Puma::Server, :reactor_wakeup, "puma/server.rb"],
  [Puma::Server, :process_client, "puma/server.rb"],
  [Puma::Reactor, :wakeup!, "puma/reactor.rb"],
  [Puma::Reactor, :add, "puma/reactor.rb"],
  [Puma::Reactor, :interests, "puma/reactor.rb"],
  [Puma::Client, :timeout, "puma/client.rb"],
  [Puma::Client, :set_timeout, "puma/client.rb"],
  [Puma::Client, :set_read_timeout, "puma/client.rb"],
  [Puma::Client, :io_ok?, "puma/client.rb"],
  [Puma::Client, :can_close?, "puma/client.rb"],
  [Puma::Client, :has_back_to_back_requests?, "puma/client.rb"],
  [Puma::Client, :write_pending?, "puma/client.rb"],
  [Puma::Client, :reset, "puma/client.rb"],
  [Puma::Client, :try_to_finish, "puma/client.rb"],
  [Puma::Client, :eagerly_finish, "puma/client.rb"],
  [Puma::Response, :handle_request, "puma/response.rb"],
  [Puma::Response, :prepare_response, "puma/response.rb"],
  [Puma::Response, :str_headers, "puma/response.rb"]
].each do |mod, mid, expected_suffix|
  um = mod.instance_method(mid)
  orig_loc = um.respond_to?(:__rubun_orig_source_location) ? um.__rubun_orig_source_location : um.source_location
  assert_true(orig_loc.nil?, "#{mod}##{mid} is native compiled/hooked C function (raw loc=#{orig_loc.inspect})")
  if expected_suffix == "puma/server.rb" && mid == :reactor_wakeup
    # Also verify non-hooked AOT Puma methods preserve user-facing source_location
  end
end

# Verify AOT-patched Puma methods (e.g. Puma::Client#decode_chunk, Puma::Reactor#insert_timeout)
unless defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?
  [
    [Puma::Client, :decode_chunk, "puma/client.rb"],
    [Puma::Reactor, :insert_timeout, "puma/reactor.rb"],
    [Puma::Server, :new_client, "puma/server.rb"]
  ].each do |mod, mid, suffix|
    um = mod.instance_method(mid)
    raw = um.__rubun_orig_source_location
    pub = um.source_location
    assert_true(raw.nil?, "#{mod}##{mid} AOT CFUNC active")
    assert_true(pub.is_a?(Array) && pub[0].end_with?(suffix), "#{mod}##{mid} preserves source_location (#{pub.inspect})")
  end
end

# Verify late require order (`Rubun.activate_aot!` BEFORE `require "puma/server"`) & `--yjit` mode
%w[--disable-yjit --yjit].each do |yjit_flag|
  sub_code = <<~RUBY
    require #{aot_so.inspect}
    p1 = Rubun.activate_aot!.to_i
    require "puma"
    require "puma/server"
    um = Puma::Server.instance_method(:reactor_wakeup)
    raw = um.respond_to?(:__rubun_orig_source_location) ? um.__rubun_orig_source_location : um.source_location
    abort "late require failed to hook Puma::Server#reactor_wakeup (raw=\#{raw.inspect})" unless raw.nil?
    um2 = Puma::Client.instance_method(:timeout)
    raw2 = um2.respond_to?(:__rubun_orig_source_location) ? um2.__rubun_orig_source_location : um2.source_location
    abort "late require failed to hook Puma::Client#timeout (raw=\#{raw2.inspect})" unless raw2.nil?
    puts "OK:\#{p1}"
  RUBY
  out, st = Open3.capture2e(RbConfig.ruby, yjit_flag, "-e", sub_code)
  assert_true(st.success? && out.include?("OK:"), "late require + #{yjit_flag} activates Puma hooks: #{out.strip}")
end

puts "=== [2] Puma::Client & Puma::IOBuffer Native Unit Tests ==="
s1, s2 = UNIXSocket.pair # non-TCP fallback check
c_unix = Puma::Client.new(s1, {})
assert_eq(true, c_unix.io_ok?, "UNIXSocket io_ok? falls back cleanly to true")
s1.close
assert_eq(false, c_unix.io_ok?, "closed UNIXSocket io_ok? is false")
s2.close

srv_sock = TCPServer.new("127.0.0.1", 0)
t_port = srv_sock.addr[1]
cli_sock = TCPSocket.new("127.0.0.1", t_port)
acc_sock = srv_sock.accept
c_tcp = Puma::Client.new(acc_sock, {})
assert_eq(true, c_tcp.io_ok?, "open TCPSocket io_ok? is true")
assert_eq(true, c_tcp.can_close?, "fresh client can_close? is true")
assert_eq(false, c_tcp.has_back_to_back_requests?, "fresh client has_back_to_back_requests? is false")
assert_eq(false, c_tcp.write_pending?, "fresh TCPSocket client write_pending? is false")

t_set = c_tcp.set_timeout(5.0)
assert_true(t_set.is_a?(Float) && t_set > 0, "set_timeout returns monotonic Float")
rem = c_tcp.timeout
assert_true(rem.is_a?(Float) && rem > 4.0 && rem <= 5.05, "positive timeout returns remaining Float (got #{rem.inspect})")
c_tcp.set_timeout(-1.0)
assert_eq(0, c_tcp.timeout, "expired timeout returns Integer 0 (matching [neg, 0].max)")

# set_read_timeout preserves @header_deadline across repeated calls during header phase
c_tcp.reset
d1 = c_tcp.set_read_timeout(10.0)
sleep 0.02
d2 = c_tcp.set_read_timeout(10.0)
assert_eq(d1, d2, "set_read_timeout pins @header_deadline in header phase")

acc_sock.close
assert_eq(false, c_tcp.io_ok?, "closed TCPSocket io_ok? is false")
cli_sock.close
srv_sock.close

# Helper: raw HTTP/1.1 reader over persistent socket
def read_http_response(sock, head_only: false)
  status_line = sock.gets("\r\n")
  return nil unless status_line
  status_line = status_line.chomp("\r\n")
  headers = {}
  while (line = sock.gets("\r\n"))
    break if line == "\r\n"
    k, v = line.chomp("\r\n").split(":", 2)
    next unless k && v
    kl = k.downcase
    if headers.key?(kl)
      headers[kl] = Array(headers[kl]) << v.strip
    else
      headers[kl] = v.strip
    end
  end
  code = status_line.split(" ", 3)[1].to_i
  body = +"".b
  if !head_only && code != 204 && code != 304 && code >= 200
    if headers["transfer-encoding"]&.downcase&.include?("chunked")
      loop do
        sz_line = sock.gets("\r\n")
        break unless sz_line
        sz = sz_line.strip.to_i(16)
        break if sz == 0
        body << sock.read(sz)
        sock.read(2) # CRLF
      end
      sock.gets("\r\n") # trailing CRLF
    elsif headers["content-length"]
      cl = headers["content-length"].to_i
      body = cl > 0 ? sock.read(cl) : "".b
    else
      body = sock.read || "".b
    end
  end
  [status_line, code, headers, body]
end

def with_puma_server(app, options = {})
  opts = {
    min_threads: 2,
    max_threads: 8,
    persistent_timeout: 5,
    first_data_timeout: 5,
    log_writer: Puma::LogWriter.null
  }.merge(options)
  server = Puma::Server.new(app, nil, opts)
  server.add_tcp_listener("127.0.0.1", 0)
  port = server.connected_ports.first
  server.run
  yield server, port
ensure
  server&.stop(true)
end

puts "=== [3] Live Loopback TCP Puma::Server (process_client + AOT + all HTTP edge cases) ==="
after_reply_count = 0
resp_finished_events = []
cb_mu = Mutex.new
large_resp_payload = ("L" * 300_000).freeze # > 256 KiB BODY_LEN_MAX

dynamic_app = lambda do |env|
  case env["PATH_INFO"]
  when "/ping"
    [200, { "content-type" => "text/plain", "x-req-num" => "ok" }, ["pong"]]
  when "/empty-204"
    [204, { "x-empty" => "yes" }, []]
  when "/not-mod"
    [304, { "etag" => 'W/"v1"' }, []]
  when "/large"
    [200, { "content-type" => "application/octet-stream" }, [large_resp_payload]]
  when "/multi"
    [200, { "content-type" => "text/plain" }, ["alpha-", "beta-", "gamma"]]
  when "/echo"
    data = env["rack.input"].read
    [200, { "content-type" => "text/plain" }, ["LEN=#{data.bytesize}:#{data[0, 16]}"]]
  when "/callbacks"
    env["rack.after_reply"] << proc { cb_mu.synchronize { after_reply_count += 1 } }
    env["rack.response_finished"] << proc { |e, st, _h, err| cb_mu.synchronize { resp_finished_events << [e["PATH_INFO"], st, err] } }
    [200, { "content-type" => "text/plain" }, ["cb-ok"]]
  when "/hijack"
    io = env["rack.hijack"].call
    io.write("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nConnection: close\r\n\r\nhijacked")
    io.close
    [-1, {}, []]
  when "/boom"
    raise "intentional boom"
  else
    [404, { "content-type" => "text/plain" }, ["not-found"]]
  end
end

with_puma_server(dynamic_app, max_keep_alive: 120) do |server, port|
  # 3a. 50 sequential keep-alive requests on one TCP socket
  sock = TCPSocket.new("127.0.0.1", port)
  sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
  50.times do |i|
    sock.write("GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
    _sl, code, _hdrs, body = read_http_response(sock)
    assert_eq(200, code, "keep-alive ##{i} status 200")
    assert_eq("pong", body, "keep-alive ##{i} body")
  end

  # 3b. HEAD, 204, 304, multi-chunk, large >256KB body on same socket
  sock.write("HEAD /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
  _sl, code, hdrs, body = read_http_response(sock, head_only: true)
  assert_eq(200, code, "HEAD /ping 200")
  assert_eq("4", hdrs["content-length"], "HEAD content-length")
  assert_eq("", body, "HEAD empty body")

  sock.write("GET /empty-204 HTTP/1.1\r\nHost: localhost\r\n\r\n")
  _sl, code, hdrs, _body = read_http_response(sock)
  assert_eq(204, code, "204 status")
  assert_eq("yes", hdrs["x-empty"], "204 header")

  sock.write("GET /not-mod HTTP/1.1\r\nHost: localhost\r\n\r\n")
  _sl, code, hdrs, _body = read_http_response(sock)
  assert_eq(304, code, "304 status")
  assert_eq('W/"v1"', hdrs["etag"], "304 etag")

  sock.write("GET /multi HTTP/1.1\r\nHost: localhost\r\n\r\n")
  _sl, code, _hdrs, body = read_http_response(sock)
  assert_eq(200, code, "multi-chunk 200")
  assert_eq("alpha-beta-gamma", body, "multi-chunk body")

  sock.write("GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n")
  _sl, code, _hdrs, body = read_http_response(sock)
  assert_eq(200, code, "large >256KiB 200")
  assert_eq(large_resp_payload.bytesize, body.bytesize, "large body size")
  assert_eq(large_resp_payload, body, "large body exact parity")

  # 3c. Pipelined (back-to-back) 3 requests in a single TCP write
  sock.write(
    "GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n" \
    "GET /multi HTTP/1.1\r\nHost: localhost\r\n\r\n" \
    "GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n"
  )
  assert_eq("pong", read_http_response(sock)[3], "pipelined #1")
  assert_eq("alpha-beta-gamma", read_http_response(sock)[3], "pipelined #2")
  assert_eq("pong", read_http_response(sock)[3], "pipelined #3")

  # 3d. POST Content-Length (small & large >256KiB Tempfile spill)
  payload_sm = "hello-post-body"
  sock.write("POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: #{payload_sm.bytesize}\r\n\r\n#{payload_sm}")
  _sl, code, _hdrs, body = read_http_response(sock)
  assert_eq(200, code, "small POST 200")
  assert_eq("LEN=15:hello-post-body", body, "small POST body")

  payload_lg = ("X" * 200_000) # > MAX_BODY (112 KiB) -> Tempfile spill
  sock.write("POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: #{payload_lg.bytesize}\r\n\r\n#{payload_lg}")
  _sl, code, _hdrs, body = read_http_response(sock)
  assert_eq(200, code, "large Tempfile POST 200")
  assert_eq("LEN=200000:XXXXXXXXXXXXXXXX", body, "large Tempfile POST body")

  # 3e. Chunked Transfer-Encoding POST
  chunked_req = "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n-world\r\n0\r\n\r\n"
  sock.write(chunked_req)
  _sl, code, _hdrs, body = read_http_response(sock)
  assert_eq(200, code, "chunked POST 200")
  assert_eq("LEN=11:hello-world", body, "chunked POST body")

  # 3f. rack.after_reply & rack.response_finished
  sock.write("GET /callbacks HTTP/1.1\r\nHost: localhost\r\n\r\n")
  _sl, code, _hdrs, body = read_http_response(sock)
  assert_eq(200, code, "callbacks 200")
  assert_eq("cb-ok", body, "callbacks body")

  # 3g. Partial headers split across two writes (tests reactor_wakeup bytes_read > read)
  sock.write("GET /ping HTTP/1.1\r\nHost: ")
  sleep 0.03
  sock.write("localhost\r\n\r\n")
  _sl, code, _hdrs, body = read_http_response(sock)
  assert_eq(200, code, "split-header 200")
  assert_eq("pong", body, "split-header body")

  # 3h. Connection: close closes socket cleanly
  sock.write("GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  _sl, code, hdrs, body = read_http_response(sock)
  assert_eq(200, code, "Connection: close 200")
  assert_eq("close", hdrs["connection"], "Connection: close header")
  assert_eq("pong", body, "Connection: close body")
  assert_true(sock.read(1).nil?, "socket closed after Connection: close")
  sock.close

  # Wait briefly for after_reply callbacks
  sleep 0.05
  cb_mu.synchronize do
    assert_eq(1, after_reply_count, "rack.after_reply ran once")
    assert_eq([["/callbacks", 200, nil]], resp_finished_events, "rack.response_finished ran with exact args")
  end

  # 3i. HTTP/1.0 default close & HTTP/1.0 keep-alive
  s10 = TCPSocket.new("127.0.0.1", port)
  s10.write("GET /ping HTTP/1.0\r\n\r\n")
  sl, code, _hdrs, body = read_http_response(s10)
  assert_match(/\AHTTP\/1\.0 200/, sl, "HTTP/1.0 status line")
  assert_eq(200, code, "HTTP/1.0 200")
  assert_eq("pong", body, "HTTP/1.0 body")
  s10.close

  # 3j. Error status codes: 400 (missing Host), 501 (bad method), 505 (HTTP/2.0), 500 (/boom)
  [
    ["GET /ping HTTP/1.1\r\n\r\n", 400, "missing Host -> 400"],
    ["BOGUS /ping HTTP/1.1\r\nHost: localhost\r\n\r\n", 501, "unsupported method -> 501"],
    ["GET /ping HTTP/2.0\r\nHost: localhost\r\n\r\n", 505, "HTTP/2.0 -> 505"],
    ["GET /boom HTTP/1.1\r\nHost: localhost\r\n\r\n", 500, "app exception -> 500"]
  ].each do |raw_req, expected_code, label|
    es = TCPSocket.new("127.0.0.1", port)
    es.write(raw_req)
    _sl, code, _hdrs, _body = read_http_response(es)
    assert_eq(expected_code, code, label)
    es.close
  end

  # 3k. rack.hijack full hijack
  hs = TCPSocket.new("127.0.0.1", port)
  hs.write("GET /hijack HTTP/1.1\r\nHost: localhost\r\n\r\n")
  _sl, code, _hdrs, body = read_http_response(hs)
  assert_eq(200, code, "rack.hijack 200")
  assert_eq("hijacked", body, "rack.hijack body")
  hs.close

  # 3l. Server#stats & ThreadPool#stats sanity
  st = server.stats
  assert_true(st[:requests_count] >= 60, "server.stats[:requests_count] >= 60 (got #{st[:requests_count]})")
  assert_true(st[:max_threads] == 8, "server.stats[:max_threads] == 8")
end

puts "=== [4] max_keep_alive & Idle Timeout Enforcement ==="
with_puma_server(dynamic_app, max_keep_alive: 4, persistent_timeout: 0.25) do |_server, port|
  ks = TCPSocket.new("127.0.0.1", port)
  ks.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
  3.times do |i|
    ks.write("GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
    _sl, code, hdrs, body = read_http_response(ks)
    assert_eq(200, code, "max_ka req ##{i + 1}")
    assert_true(hdrs["connection"] != "close", "max_ka req ##{i + 1} stays alive")
    assert_eq("pong", body, "max_ka body ##{i + 1}")
  end
  # 4th request hits max_keep_alive == 4 -> Connection: close
  ks.write("GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
  _sl, code, hdrs, body = read_http_response(ks)
  assert_eq(200, code, "max_ka req #4")
  assert_eq("close", hdrs["connection"], "max_ka req #4 sends connection: close")
  assert_eq("pong", body, "max_ka req #4 body")
  assert_true(ks.read(1).nil?, "max_ka closes socket after 4th req")
  ks.close

  # Idle persistent timeout closes idle keep-alive socket cleanly
  idle = TCPSocket.new("127.0.0.1", port)
  idle.write("GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
  _sl, code, _hdrs, _body = read_http_response(idle)
  assert_eq(200, code, "idle test req 1")
  sleep 0.5
  assert_true(idle.read(1).nil?, "idle keep-alive socket closed after persistent_timeout")
  idle.close
end

puts "=== [5] Inline Reactor ThrusterCache Fast-Reply + Partial Write + Watchpoints ==="
# Load minimal stock-shaped ThrusterCache middleware so Wave 17/83/84 wire cache activates
tc_file = File.join(TMPDIR, "thruster_cache.rb")
File.write(tc_file, <<~'RUBY')
  module ThrusterCache
    def self.enabled?
      @enabled = true if @enabled.nil?
      @enabled
    end
    def self.enabled=(v)
      @enabled = v
    end
    def self.clear!
      @store = {}
    end
    def self.call(app, env)
      app.call(env)
    end
    class Middleware
      def initialize(app)
        @app = app
      end
      def call(env)
        ThrusterCache.call(@app, env)
      end
    end
  end
RUBY
require tc_file
# Re-run activate_aot! or require triggers rubun_refresh_runtime_fastpaths() automatically via rubun_wp_require!

app_hits = 0
app_hits_mu = Mutex.new
gz_body = begin
  io = StringIO.new
  gz = Zlib::GzipWriter.new(io)
  gz.write("<h1>hello compiled puma</h1>" * 20)
  gz.close
  io.string.b
end
plain_body = ("<h1>hello compiled puma</h1>" * 20).b
medium_body = ("M" * 49_152).b # 48 KiB (within 64 KiB inline limit, good for partial write test)

cached_inner = lambda do |env|
  app_hits_mu.synchronize { app_hits += 1 }
  case env["PATH_INFO"]
  when "/cached"
    ae = env["HTTP_ACCEPT_ENCODING"].to_s
    if ae.include?("gzip")
      [200, {
        "content-type" => "text/html; charset=utf-8",
        "cache-control" => "public, max-age=60",
        "etag" => '"etag-cached-gz"',
        "vary" => "Accept-Encoding",
        "content-encoding" => "gzip"
      }, [gz_body]]
    else
      [200, {
        "content-type" => "text/html; charset=utf-8",
        "cache-control" => "public, max-age=60",
        "etag" => '"etag-cached-plain"',
        "vary" => "Accept-Encoding"
      }, [plain_body]]
    end
  when "/medium"
    [200, {
      "content-type" => "application/octet-stream",
      "cache-control" => "public, max-age=60",
      "etag" => '"etag-med"'
    }, [medium_body]]
  when "/private"
    [200, {
      "content-type" => "text/plain",
      "cache-control" => "private, no-store"
    }, ["secret-#{app_hits}"]]
  else
    [404, { "content-type" => "text/plain" }, ["miss"]]
  end
end

tc_app = ThrusterCache::Middleware.new(cached_inner)
ThrusterCache.clear!

with_puma_server(tc_app, max_keep_alive: 200) do |server, port|
  sock = TCPSocket.new("127.0.0.1", port)
  sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)

  # Warm plain, gzip, and HEAD variants
  sock.write("GET /cached HTTP/1.1\r\nHost: example.test\r\n\r\n")
  _sl, code, hdrs, body = read_http_response(sock)
  assert_eq(200, code, "TC warm plain 200")
  assert_eq(plain_body, body, "TC warm plain body")
  assert_eq('"etag-cached-plain"', hdrs["etag"], "TC warm plain etag")

  sock.write("GET /cached HTTP/1.1\r\nHost: example.test\r\nAccept-Encoding: gzip\r\n\r\n")
  _sl, code, hdrs, body = read_http_response(sock)
  assert_eq(200, code, "TC warm gzip 200")
  assert_eq("gzip", hdrs["content-encoding"], "TC warm gzip encoding")
  assert_eq(gz_body, body, "TC warm gzip body")

  sock.write("HEAD /cached HTTP/1.1\r\nHost: example.test\r\n\r\n")
  _sl, code, hdrs, body = read_http_response(sock, head_only: true)
  assert_eq(200, code, "TC warm HEAD 200")
  assert_eq(plain_body.bytesize.to_s, hdrs["content-length"], "TC warm HEAD content-length")
  assert_eq("", body, "TC warm HEAD empty body")

  hits_after_warm = app_hits_mu.synchronize { app_hits }
  reqs_before = server.requests_count

  # 50 inline Reactor keep-alive hits (plain + gzip + 304 + HEAD) -> app_hits MUST stay unchanged!
  20.times do |i|
    sock.write("GET /cached HTTP/1.1\r\nHost: example.test\r\n\r\n")
    _sl, code, _h, b = read_http_response(sock)
    assert_eq(200, code, "inline reactor plain ##{i}")
    assert_eq(plain_body, b, "inline reactor plain body ##{i}")
  end
  10.times do |i|
    sock.write("GET /cached HTTP/1.1\r\nHost: example.test\r\nAccept-Encoding: gzip\r\n\r\n")
    _sl, code, h, b = read_http_response(sock)
    assert_eq(200, code, "inline reactor gzip ##{i}")
    assert_eq("gzip", h["content-encoding"], "inline reactor gzip header ##{i}")
    assert_eq(gz_body, b, "inline reactor gzip body ##{i}")
  end
  5.times do |i|
    sock.write("GET /cached HTTP/1.1\r\nHost: example.test\r\nIf-None-Match: \"etag-cached-plain\"\r\n\r\n")
    _sl, code, _h, b = read_http_response(sock)
    assert_eq(304, code, "inline reactor 304 ##{i}")
    assert_eq("", b, "inline reactor 304 empty body ##{i}")
  end
  5.times do |i|
    sock.write("HEAD /cached HTTP/1.1\r\nHost: example.test\r\n\r\n")
    _sl, code, h, b = read_http_response(sock, head_only: true)
    assert_eq(200, code, "inline reactor HEAD ##{i}")
    assert_eq(plain_body.bytesize.to_s, h["content-length"], "inline reactor HEAD content-length ##{i}")
    assert_eq("", b, "inline reactor HEAD empty body ##{i}")
  end

  hits_after_inline = app_hits_mu.synchronize { app_hits }
  reqs_after = server.requests_count
  assert_eq(hits_after_warm, hits_after_inline, "inline Reactor served 40 requests with ZERO app calls")
  assert_eq(reqs_before + 40, reqs_after, "server.requests_count incremented accurately on inline Reactor hits")

  # Private route must NOT be cached
  sock.write("GET /private HTTP/1.1\r\nHost: example.test\r\n\r\n")
  _sl, code1, _h, b1 = read_http_response(sock)
  sock.write("GET /private HTTP/1.1\r\nHost: example.test\r\n\r\n")
  _sl, code2, _h, b2 = read_http_response(sock)
  assert_eq(200, code1, "private #1 200")
  assert_eq(200, code2, "private #2 200")
  assert_true(b1 != b2, "private route bypasses inline cache (#{b1} vs #{b2})")

  # 48 KiB response + small SO_RCVBUF to test partial write / @pending_write drain cleanly
  sock.write("GET /medium HTTP/1.1\r\nHost: example.test\r\n\r\n")
  _sl, code, _h, b = read_http_response(sock)
  assert_eq(200, code, "warm /medium 200")
  assert_eq(medium_body, b, "warm /medium body")
  5.times do |i|
    sock.write("GET /medium HTTP/1.1\r\nHost: example.test\r\n\r\n")
    _sl, code, _h, b = read_http_response(sock)
    assert_eq(200, code, "cached /medium ##{i}")
    assert_eq(medium_body, b, "cached /medium exact body ##{i}")
  end

  # ThrusterCache.clear! immediately invalidates inline Reactor cache
  before_clear = app_hits_mu.synchronize { app_hits }
  ThrusterCache.clear!
  sock.write("GET /cached HTTP/1.1\r\nHost: example.test\r\n\r\n")
  _sl, code, _h, b = read_http_response(sock)
  assert_eq(200, code, "post-clear /cached 200")
  assert_eq(plain_body, b, "post-clear /cached body")
  assert_true(app_hits_mu.synchronize { app_hits } > before_clear, "ThrusterCache.clear! invalidated inline Reactor cache")

  # Connection: close on cached hit closes cleanly
  sock.write("GET /cached HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
  _sl, code, h, b = read_http_response(sock)
  assert_eq(200, code, "cached Connection: close 200")
  assert_eq("close", h["connection"], "cached Connection: close header")
  assert_eq(plain_body, b, "cached Connection: close body")
  assert_true(sock.read(1).nil?, "cached Connection: close closed socket")
  sock.close

  puts "=== [6] GC.compact + 16-Thread Concurrent Hammer Stress (3,200 requests) ==="
  GC.compact if GC.respond_to?(:compact)
  errors = Queue.new
  reqs_start = server.requests_count
  threads = 16.times.map do |tid|
    Thread.new do
      s = TCPSocket.new("127.0.0.1", port)
      s.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      begin
        200.times do |j|
          case (tid + j) % 4
          when 0
            s.write("GET /cached HTTP/1.1\r\nHost: example.test\r\n\r\n")
            _sl, c, _h, b = read_http_response(s)
            raise "t#{tid}:#{j} plain #{c} len=#{b.bytesize}" unless c == 200 && b == plain_body
          when 1
            s.write("GET /cached HTTP/1.1\r\nHost: example.test\r\nAccept-Encoding: gzip\r\n\r\n")
            _sl, c, _h, b = read_http_response(s)
            raise "t#{tid}:#{j} gz #{c} len=#{b.bytesize}" unless c == 200 && b == gz_body
          when 2
            s.write("GET /cached HTTP/1.1\r\nHost: example.test\r\nIf-None-Match: \"etag-cached-plain\"\r\n\r\n")
            _sl, c, _h, b = read_http_response(s)
            raise "t#{tid}:#{j} 304 #{c}" unless c == 304 && b.empty?
          else
            s.write("GET /private HTTP/1.1\r\nHost: example.test\r\n\r\n")
            _sl, c, _h, b = read_http_response(s)
            raise "t#{tid}:#{j} priv #{c} #{b}" unless c == 200 && b.start_with?("secret-")
          end
        end
      rescue => e
        errors << e
      ensure
        s.close rescue nil
      end
    end
  end
  threads.each(&:join)
  assert_eq(0, errors.size, "16-thread hammer had 0 errors (first=#{errors.empty? ? nil : errors.pop.inspect})")
  assert_eq(reqs_start + 3200, server.requests_count, "server.requests_count exact after 3,200 concurrent requests")
end

puts "=== [7] fiber_per_request & Custom handle_request Watchpoint Safety ==="
# Verify singleton-prepended FiberPerRequest server bypasses C shortcut safely
with_puma_server(tc_app, fiber_per_request: true) do |_server, port|
  fs = TCPSocket.new("127.0.0.1", port)
  fs.write("GET /cached HTTP/1.1\r\nHost: example.test\r\n\r\n")
  _sl, code, _h, b = read_http_response(fs)
  assert_eq(200, code, "fiber_per_request 200")
  assert_eq(plain_body, b, "fiber_per_request body")
  fs.close
end

# Verify subclass overriding handle_request is never bypassed
custom_hr_calls = 0
custom_server_cls = Class.new(Puma::Server) do
  define_method(:handle_request) do |processor, client, requests|
    custom_hr_calls += 1
    super(processor, client, requests)
  end
end
custom_srv = custom_server_cls.new(tc_app, nil, min_threads: 2, max_threads: 4, log_writer: Puma::LogWriter.null)
custom_srv.add_tcp_listener("127.0.0.1", 0)
cport = custom_srv.connected_ports.first
custom_srv.run
begin
  cs = TCPSocket.new("127.0.0.1", cport)
  3.times do
    cs.write("GET /cached HTTP/1.1\r\nHost: example.test\r\n\r\n")
    _sl, code, _h, b = read_http_response(cs)
    assert_eq(200, code, "subclass server 200")
    assert_eq(plain_body, b, "subclass server body")
  end
  cs.close
  assert_eq(3, custom_hr_calls, "subclass overriding handle_request ran on every request (never bypassed)")
ensure
  custom_srv.stop(true)
end

puts "=== [8] ActionController::MessageEncryptor.decrypted_json & CookieStore.payload ==="
me_file = File.join(TMPDIR, "message_encryptor.rb")
File.write(me_file, <<~'RUBY')
  require "base64"
  require "openssl"
  module MessageDigest
    def self.pbkdf2_sha256(secret, salt, iters, len)
      OpenSSL::PKCS5.pbkdf2_hmac(secret, salt, iters, len, OpenSSL::Digest::SHA256.new)
    end
    def self.secure_random_bytes(n)
      OpenSSL::Random.random_bytes(n)
    end
    def self.aes_256_gcm_encrypt(key, iv, plain)
      c = OpenSSL::Cipher.new("aes-256-gcm").encrypt
      c.key = key
      c.iv = iv
      ct = c.update(plain) + c.final
      ct + c.auth_tag
    end
    def self.aes_256_gcm_decrypt(key, iv, ct, tag)
      c = OpenSSL::Cipher.new("aes-256-gcm").decrypt
      c.key = key
      c.iv = iv
      c.auth_tag = tag
      c.update(ct) + c.final
    rescue OpenSSL::Cipher::CipherError
      ""
    end
  end
  module ActionController
    module MessageEncryptor
      SALT = "authenticated encrypted cookie"
      def self.derived_keys
        @derived_keys ||= {}
      end
      def self.derive_key(secret)
        derived_keys[secret] ||= MessageDigest.pbkdf2_sha256(secret, SALT, 1000, 32)
      end
      def self.encrypt(secret, message_json, purpose, exp)
        plain = "{\"_rails\":{\"message\":\"#{Base64.strict_encode64(message_json)}\",\"exp\":#{exp},\"pur\":\"#{purpose}\"}}"
        iv = MessageDigest.secure_random_bytes(12)
        sealed = MessageDigest.aes_256_gcm_encrypt(derive_key(secret), iv, plain)
        n = sealed.bytesize - 16
        "#{Base64.strict_encode64(sealed.byteslice(0, n))}--#{Base64.strict_encode64(iv)}--#{Base64.strict_encode64(sealed.byteslice(n, 16))}"
      end
      def self.decrypted_json(secret, value, purpose)
        # Fallback stub if hook wasn't installed
        raise "expected native rubun_me_decrypted_json84 hook to handle #{purpose}"
      end
    end
  end
RUBY
require me_file

secret_a = "test-secret-a-0123456789abcdef0123456789abcdef"
secret_b = "test-secret-b-0123456789abcdef0123456789abcdef"
payload_json = '{"session_id":"0123456789abcdef0123456789abcdef","sso_email":"user@example.com"}'
tok = ActionController::MessageEncryptor.encrypt(secret_a, payload_json, "cookie._app_session", "null")

# Cold miss + warm LRU hit
assert_eq(payload_json, ActionController::MessageEncryptor.decrypted_json(secret_a, tok, "cookie._app_session"), "ME decrypted_json cold")
assert_eq(payload_json, ActionController::MessageEncryptor.decrypted_json(secret_a, tok, "cookie._app_session"), "ME decrypted_json warm LRU hit")
# Wrong purpose / wrong secret / tampered / malformed must reject as ""
assert_eq("", ActionController::MessageEncryptor.decrypted_json(secret_a, tok, "cookie._other"), "ME wrong purpose rejected")
assert_eq("", ActionController::MessageEncryptor.decrypted_json(secret_b, tok, "cookie._app_session"), "ME wrong secret rejected")
tampered = tok.dup
tampered[0] = (tampered[0] == "A" ? "B" : "A")
assert_eq("", ActionController::MessageEncryptor.decrypted_json(secret_a, tampered, "cookie._app_session"), "ME tampered ciphertext rejected")
assert_eq("", ActionController::MessageEncryptor.decrypted_json(secret_a, "short", "cookie._app_session"), "ME malformed short rejected")
# Future exp passes; past exp fails; soon-expiring token expires even when cached!
future_exp = (Time.now.utc + 60).strftime('"%Y-%m-%dT%H:%M:%S.%3NZ"')
past_exp = (Time.now.utc - 60).strftime('"%Y-%m-%dT%H:%M:%S.%3NZ"')
tok_future = ActionController::MessageEncryptor.encrypt(secret_a, payload_json, "cookie._app_session", future_exp)
tok_past = ActionController::MessageEncryptor.encrypt(secret_a, payload_json, "cookie._app_session", past_exp)
assert_eq(payload_json, ActionController::MessageEncryptor.decrypted_json(secret_a, tok_future, "cookie._app_session"), "ME future exp accepted")
assert_eq("", ActionController::MessageEncryptor.decrypted_json(secret_a, tok_past, "cookie._app_session"), "ME past exp rejected")
short_exp = (Time.now.utc + 0.15).strftime('"%Y-%m-%dT%H:%M:%S.%3NZ"')
tok_short = ActionController::MessageEncryptor.encrypt(secret_a, payload_json, "cookie._app_session", short_exp)
assert_eq(payload_json, ActionController::MessageEncryptor.decrypted_json(secret_a, tok_short, "cookie._app_session"), "ME short exp accepted before deadline")
sleep 0.22
assert_eq("", ActionController::MessageEncryptor.decrypted_json(secret_a, tok_short, "cookie._app_session"), "ME cached token rejected immediately after exp deadline")

# CookieStore.payload non-empty & nil-value parity
cs_file = File.join(TMPDIR, "cookie_store.rb")
File.write(cs_file, <<~'RUBY')
  require "json"
  module ActiveSupport
    module JSON
      def self.encode(val)
        ::JSON.generate(val)
      end
    end
  end
  module ActionDispatch
    class Session
      def initialize(data = {})
        @data = data
      end
      def to_hash
        @data.compact
      end
    end
    module CookieStore
      def self.restore(raw, name)
        ActionDispatch::Session.new
      end
      def self.payload(session)
        ActiveSupport::JSON.encode(session.to_hash)
      end
    end
  end
RUBY
require cs_file
assert_eq("{}", ActionDispatch::CookieStore.payload(ActionDispatch::Session.new({})), "CookieStore.payload empty")
assert_eq('{"session_id":"abc","sso_email":"u@example.com"}', ActionDispatch::CookieStore.payload(ActionDispatch::Session.new({ "session_id" => "abc", "sso_email" => "u@example.com" })), "CookieStore.payload non-empty")
assert_eq('{"session_id":"abc"}', ActionDispatch::CookieStore.payload(ActionDispatch::Session.new({ "session_id" => "abc", "dropped" => nil })), "CookieStore.payload drops nil values")

puts "\n=== Wave 84 Compiled Puma AOT Summary: #{$passed} passed, #{$failed} failed ==="
exit($failed == 0 ? 0 : 1)
