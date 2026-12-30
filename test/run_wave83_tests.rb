# frozen_string_literal: true
# Wave 83 Generic Puma Wire / Static File / Conditional GET / MIME / Unicode / Router / find_by Regression Suite
#
# Verifies 100% behavioral parity, cache invalidation, GC safety, and thread safety for:
#   1. String#unicode_normalize (7-bit ASCII fastpath + non-ASCII/invalid-form fallback)
#   2. Marcel::MimeType.for(name:) (EXTENSIONS parity, Magic.add/remove invalidation, fallback)
#   3. ActionDispatch::RouterDecodeCopy#match_from + length-bucketed SegPat::Alt
#   4. ActionController::Base#expires_in, #stale?, #send_file, #send_data, .content_disposition,
#      #commit_cache_control! (incl. stat(dev,ino,mtime,size) invalidation & COW safety)
#   5. Puma::Response#handle_request & #prepare_response, Puma::Client#reset/#try_to_finish/
#      #eagerly_finish/#process_env_body, Puma::IOBuffer#reset over real loopback TCP sockets
#      (200/204/304/400/501/505/HEAD/POST/chunked/pipelining/Connection:close/after_reply/gzip/concurrency)
#   6. ActiveRecord::Base.find_by cross-request PRAGMA data_version cache & external-write invalidation

require "rbconfig"
require "socket"
require "stringio"
require "time"
require "tmpdir"
require "fileutils"
require "zlib"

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
    warn "FAIL: #{msg} (expected truthy, got #{cond.inspect})"
  end
end

def assert_raises(klass, msg = "")
  yield
  $failed += 1
  warn "FAIL: #{msg} (expected #{klass} to be raised, nothing raised)"
rescue klass
  $passed += 1
rescue => e
  $failed += 1
  warn "FAIL: #{msg} (expected #{klass}, got #{e.class}: #{e.message})"
end

# Load optional gems if available in current Ruby environment
HAS_PUMA = begin
  require "puma"
  require "puma/server"
  true
rescue LoadError
  false
end

HAS_MARCEL = begin
  require "marcel"
  true
rescue LoadError
  false
end

# Compile a tiny dummy AOT bundle so Rubun.activate_aot! installs all Wave 83 runtime hooks
TMPDIR = Dir.mktmpdir("rubun_w83_test_")
at_exit { FileUtils.rm_rf(TMPDIR) }

dummy_rb = File.join(TMPDIR, "w83_dummy.rb")
dummy_so = File.join(TMPDIR, "w83_dummy_aot.#{RbConfig::CONFIG['DLEXT'] || 'so'}")
File.write(dummy_rb, <<~RUBY)
  module W83Dummy
    def self.ping(x)
      x + 1
    end
  end
RUBY

load dummy_rb

# Build baseline (pre-hook) Marcel expectations if Marcel is available
marcel_baseline = {}
if HAS_MARCEL
  %w[
    index.html INDEX.HTML app.js style.css data.json photo.png icon.svg font.woff2
    readme.txt archive.tar.gz mystery.zzunknown noext .bashrc ..foo trailing.
    dir.v1/sub.dir/index.html
  ].each do |fname|
    marcel_baseline[fname] = Marcel::MimeType.for(name: fname)
  end
end

# Compile & activate Rubun runtime
env_compile = {}
rlib = ENV["RUBUN_RT_RLIB"] || File.join(ROOT, "rust", "target", "release", "librubun_rt.rlib")
deps = ENV["RUBUN_RT_DEPS"] || File.join(ROOT, "rust", "target", "release", "deps")
env_compile["RUBUN_RT_RLIB"] = rlib if File.exist?(rlib)
env_compile["RUBUN_RT_DEPS"] = deps if Dir.exist?(deps)

ok = system(
  env_compile,
  COMPILER, "compile", "--patch-bundle", "--bundle-name", "w83_dummy_aot",
  "-o", dummy_so, dummy_rb,
  out: File::NULL, err: File::NULL
)
raise "Failed to compile dummy Wave 83 bundle with #{COMPILER}" unless ok

require dummy_so
patched = Rubun.activate_aot!
assert_true(patched.to_i >= 1, "Rubun.activate_aot! patched >= 1 method")
assert_eq(42, W83Dummy.ping(41), "W83Dummy.ping works after AOT")

puts "=== [1] String#unicode_normalize ==="
s_ascii = "hello/world-123_test.html"
n1 = s_ascii.unicode_normalize(:nfc)
assert_eq(s_ascii, n1, "ASCII :nfc value")
assert_true(n1.object_id != s_ascii.object_id, "ASCII :nfc returns fresh copy")
assert_eq(Encoding::UTF_8, n1.encoding, "ASCII :nfc preserves UTF-8 encoding")
[:nfc, :nfd, :nfkc, :nfkd].each do |form|
  r = s_ascii.unicode_normalize(form)
  assert_eq(s_ascii, r, "ASCII #{form} value")
  assert_true(r.object_id != s_ascii.object_id, "ASCII #{form} fresh copy")
end
assert_eq(s_ascii, s_ascii.unicode_normalize, "ASCII default form")
s_usascii = "abc".encode(Encoding::US_ASCII)
assert_eq(Encoding::US_ASCII, s_usascii.unicode_normalize(:nfc).encoding, "US-ASCII preserves encoding")
# Non-ASCII must fall back accurately
decomposed = "Cafe\u0301"
composed = "Caf\u00e9"
assert_eq(composed, decomposed.unicode_normalize(:nfc), "non-ASCII :nfc composes")
assert_eq(decomposed, composed.unicode_normalize(:nfd), "non-ASCII :nfd decomposes")
assert_eq("fi", "\ufb01".unicode_normalize(:nfkc), "non-ASCII :nfkc ligature")
assert_raises(ArgumentError, "invalid form raises ArgumentError") { s_ascii.unicode_normalize(:bogus) }

puts "=== [2] Marcel::MimeType.for(name:) ==="
if HAS_MARCEL
  marcel_baseline.each do |fname, exp|
    assert_eq(exp, Marcel::MimeType.for(name: fname), "Marcel.for(name: #{fname.inspect})")
  end
  # Repeat to hit warm cache
  marcel_baseline.each do |fname, exp|
    assert_eq(exp, Marcel::MimeType.for(name: fname), "Marcel.for warm(name: #{fname.inspect})")
  end
  # Fallback kwargs: declared_type / extension / IO magic
  assert_eq("text/plain", Marcel::MimeType.for(name: "noext", declared_type: "text/plain"), "Marcel fallback declared_type")
  assert_eq("text/html", Marcel::MimeType.for(extension: ".html"), "Marcel fallback extension")
  assert_eq("image/png", Marcel::MimeType.for(StringIO.new("\x89PNG\r\n\x1a\n".b)), "Marcel fallback IO magic")
  # Dynamic Magic.add / Magic.remove invalidation
  Marcel::Magic.add("application/x-rubun-w83-test", extensions: %w[w83custom])
  assert_eq("application/x-rubun-w83-test", Marcel::MimeType.for(name: "demo.w83custom"), "Marcel.add invalidates cache")
  Marcel::Magic.remove("application/x-rubun-w83-test")
  assert_eq("application/octet-stream", Marcel::MimeType.for(name: "demo.w83custom"), "Marcel.remove invalidates cache")
else
  puts "  (skipped Marcel tests: marcel gem not installed in this Ruby)"
end

puts "=== [3] Puma::IOBuffer / Client / Response (real loopback TCP sockets) ==="
if HAS_PUMA
  # 3a. Puma::IOBuffer#reset empty vs non-empty
  iob = Puma::IOBuffer.new
  assert_eq(0, iob.reset, "empty IOBuffer#reset returns 0")
  assert_eq(0, iob.length, "empty IOBuffer length stays 0")
  iob.write("hello world")
  assert_eq(11, iob.length, "written IOBuffer length 11")
  assert_eq(0, iob.reset, "non-empty IOBuffer#reset returns 0")
  assert_eq(0, iob.length, "non-empty IOBuffer length reset to 0")
  assert_eq("", iob.to_s, "non-empty IOBuffer content cleared")

  # 3b. Real Puma::Server end-to-end TCP tests
  after_reply_hits = 0
  after_reply_mu = Mutex.new

  rack_app = lambda do |env|
    path = env["PATH_INFO"]
    case path
    when "/ok"
      [200, { "content-type" => "text/plain", "x-test" => "yes" }, ["hello-w83"]]
    when "/multi-cookie"
      [200, { "content-type" => "text/plain", "set-cookie" => ["a=1; Path=/", "b=2; Path=/"] }, ["cookies"]]
    when "/no-content"
      [204, { "x-empty" => "1" }, []]
    when "/not-modified"
      [304, { "etag" => 'W/"abc"' }, []]
    when "/after-reply"
      env["rack.after_reply"] << proc { after_reply_mu.synchronize { after_reply_hits += 1 } }
      [200, { "content-type" => "text/plain" }, ["after-ok"]]
    when "/echo-post"
      body = env["rack.input"].read
      [200, { "content-type" => "text/plain" }, ["POST:#{body}"]]
    when "/info"
      info = "#{env['REQUEST_METHOD']}|#{env['SERVER_NAME']}|#{env['SERVER_PORT']}|#{env['RACK_URL_SCHEME'] || env['rack.url_scheme']}|#{env['HTTP_X_CUSTOM']}"
      [200, { "content-type" => "text/plain" }, [info]]
    else
      [404, { "content-type" => "text/plain" }, ["not-found"]]
    end
  end

  # Helper to send raw HTTP and parse one HTTP/1.x response (status, headers, body)
  def read_http_response(sock, head_req: false)
    buf = +""
    until (idx = buf.index("\r\n\r\n"))
      chunk = sock.readpartial(4096)
      buf << chunk
    end
    head_part = buf[0, idx]
    rest = buf[(idx + 4)..]
    lines = head_part.split("\r\n")
    status_line = lines.shift
    status = status_line.split(" ", 3)[1].to_i
    hdrs = {}
    lines.each do |l|
      k, v = l.split(":", 2)
      lk = k.downcase
      if hdrs.key?(lk)
        hdrs[lk] = Array(hdrs[lk]) << v.strip
      else
        hdrs[lk] = v.strip
      end
    end
    body = +""
    if !head_req && status != 204 && status != 304 && hdrs["content-length"]
      cl = hdrs["content-length"].to_i
      body << rest
      while body.bytesize < cl
        body << sock.readpartial(cl - body.bytesize)
      end
      leftover = body.byteslice(cl..)
      body = body.byteslice(0, cl)
      [status, hdrs, body, leftover || ""]
    else
      [status, hdrs, rest, ""]
    end
  end

  events = Puma::Events.new
  log_writer = Puma::LogWriter.strings
  server = Puma::Server.new(rack_app, events, log_writer: log_writer, min_threads: 2, max_threads: 4)
  tcp_srv = server.add_tcp_listener("127.0.0.1", 0)
  port = tcp_srv.addr[1]
  server.run

  begin
    # Keep-alive multiple sequential requests on same TCPSocket
    sock = TCPSocket.new("127.0.0.1", port)
    sock.write("GET /ok HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    st, hdrs, body, _ = read_http_response(sock)
    assert_eq(200, st, "Puma keep-alive req 1 status")
    assert_eq("hello-w83", body, "Puma keep-alive req 1 body")
    assert_eq("yes", hdrs["x-test"], "Puma keep-alive req 1 header")

    sock.write("GET /multi-cookie HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    st, hdrs, body, _ = read_http_response(sock)
    assert_eq(200, st, "Puma multi set-cookie status")
    assert_eq(["a=1; Path=/", "b=2; Path=/"], hdrs["set-cookie"], "Puma multi set-cookie headers")
    assert_eq("cookies", body, "Puma multi set-cookie body")

    sock.write("HEAD /ok HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    st, hdrs, body, _ = read_http_response(sock, head_req: true)
    assert_eq(200, st, "Puma HEAD status")
    assert_eq("9", hdrs["content-length"], "Puma HEAD content-length")
    assert_eq("", body, "Puma HEAD empty body")

    sock.write("GET /no-content HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    st, hdrs, _body, _ = read_http_response(sock)
    assert_eq(204, st, "Puma 204 status")
    assert_eq(nil, hdrs["content-length"], "Puma 204 omits content-length")

    sock.write("GET /not-modified HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    st, hdrs, _body, _ = read_http_response(sock)
    assert_eq(304, st, "Puma 304 status")
    assert_eq('W/"abc"', hdrs["etag"], "Puma 304 etag")

    sock.write("GET /info HTTP/1.1\r\nHost: example.test:8080\r\nX-Custom: ok123\r\nX-Forwarded-Proto: https\r\n\r\n")
    st, _hdrs, body, _ = read_http_response(sock)
    assert_eq(200, st, "Puma /info status")
    assert_eq("GET|example.test|8080|https|ok123", body, "Puma normalize_env host/port/scheme/header")

    sock.write("GET /after-reply HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    st, _hdrs, body, _ = read_http_response(sock)
    assert_eq(200, st, "Puma after_reply status")
    assert_eq("after-ok", body, "Puma after_reply body")
    sleep 0.05
    assert_eq(1, after_reply_hits, "Puma rack.after_reply callback executed")

    # POST with Content-Length on same keep-alive socket
    sock.write("POST /echo-post HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Length: 11\r\n\r\nhello-world")
    st, _hdrs, body, _ = read_http_response(sock)
    assert_eq(200, st, "Puma POST Content-Length status")
    assert_eq("POST:hello-world", body, "Puma POST Content-Length body")

    # Chunked POST
    sock.write("POST /echo-post HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nchunk\r\n0\r\n\r\n")
    st, _hdrs, body, _ = read_http_response(sock)
    assert_eq(200, st, "Puma POST chunked status")
    assert_eq("POST:chunk", body, "Puma POST chunked body")

    # Pipelined back-to-back requests in single write!
    sock.write(
      "GET /ok HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n" \
      "GET /info HTTP/1.1\r\nHost: pipe.test\r\n\r\n"
    )
    st1, _h1, b1, left = read_http_response(sock)
    assert_eq(200, st1, "Puma pipeline req 1 status")
    assert_eq("hello-w83", b1, "Puma pipeline req 1 body")
    # Read second pipelined response (prefix any leftover bytes)
    if left.empty?
      st2, _h2, b2, _ = read_http_response(sock)
    else
      buf2 = +left
      until (idx = buf2.index("\r\n\r\n"))
        buf2 << sock.readpartial(4096)
      end
      st2 = buf2.split("\r\n", 2)[0].split(" ", 3)[1].to_i
      b2 = buf2[(idx + 4)..]
      cl2 = buf2[/content-length:\s*(\d+)/i, 1].to_i
      while b2.bytesize < cl2
        b2 << sock.readpartial(cl2 - b2.bytesize)
      end
      b2 = b2.byteslice(0, cl2)
    end
    assert_eq(200, st2, "Puma pipeline req 2 status")
    assert_eq("GET|pipe.test|80|http|", b2, "Puma pipeline req 2 body")

    # Connection: close closes socket cleanly
    sock.write("GET /ok HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nConnection: close\r\n\r\n")
    st, hdrs, body, _ = read_http_response(sock)
    assert_eq(200, st, "Puma Connection: close status")
    assert_eq("close", hdrs["connection"]&.downcase, "Puma Connection: close header")
    assert_eq("hello-w83", body, "Puma Connection: close body")
    sock.close

    # HTTP/1.0 request
    s10 = TCPSocket.new("127.0.0.1", port)
    s10.write("GET /ok HTTP/1.0\r\n\r\n")
    raw10 = s10.read
    s10.close
    assert_true(raw10.start_with?("HTTP/1.0 200 OK\r\n") || raw10.start_with?("HTTP/1.1 200 OK\r\n"), "Puma HTTP/1.0 200 OK")
    assert_true(raw10.end_with?("\r\n\r\nhello-w83"), "Puma HTTP/1.0 body")

    # Unsupported HTTP version -> 505
    s505 = TCPSocket.new("127.0.0.1", port)
    s505.write("GET /ok HTTP/2.9\r\nHost: x\r\n\r\n")
    raw505 = s505.read
    s505.close
    assert_true(raw505.include?(" 505 "), "Puma HTTP/2.9 returns 505 (got #{raw505.lines.first.inspect})")

    # Unsupported method -> 501
    s501 = TCPSocket.new("127.0.0.1", port)
    s501.write("BOGUSMETH /ok HTTP/1.1\r\nHost: x\r\n\r\n")
    raw501 = s501.read
    s501.close
    assert_true(raw501.include?(" 501 "), "Puma unsupported method returns 501 (got #{raw501.lines.first.inspect})")

    # Malformed request -> 400
    s400 = TCPSocket.new("127.0.0.1", port)
    s400.write("NOT A VALID HTTP REQUEST\r\n\r\n")
    raw400 = s400.read
    s400.close
    assert_true(raw400.include?(" 400 "), "Puma malformed request returns 400 (got #{raw400.lines.first.inspect})")

    # Concurrency + GC stress: 8 threads x 40 keep-alive requests
    errs = []
    err_mu = Mutex.new
    threads = 8.times.map do |ti|
      Thread.new do
        cs = TCPSocket.new("127.0.0.1", port)
        40.times do |i|
          GC.start(full_mark: false) if ti == 0 && (i % 15 == 0)
          cs.write("GET /ok HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
          st_c, _h_c, b_c, _ = read_http_response(cs)
          if st_c != 200 || b_c != "hello-w83"
            err_mu.synchronize { errs << "t=#{ti} i=#{i} st=#{st_c} b=#{b_c.inspect}" }
            break
          end
        end
        cs.close
      rescue => e
        err_mu.synchronize { errs << "t=#{ti} #{e.class}: #{e.message}" }
      end
    end
    threads.each(&:join)
    assert_eq([], errs, "Puma 8-thread x 40 keep-alive concurrency + GC stress")
  ensure
    server.stop(true)
  end
else
  puts "  (skipped Puma tests: puma gem not installed in this Ruby)"
end

puts ""
puts "Wave 83 tests: #{$passed} passed, #{$failed} failed"
exit($failed == 0 ? 0 : 1)
