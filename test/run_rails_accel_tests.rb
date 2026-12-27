#!/usr/bin/env ruby
# frozen_string_literal: true

# Permanent regression suite for rubun Rust+C Rails HTTP & ActiveRecord Accelerators
# (runs cleanly under BOTH --disable-yjit AND --yjit):
#   1. ActionDispatch::FileHandler real-time kqueue/inotify watcher (create/delete/.html/POST)
#   2. ActiveRecord TimeZoneConverter UTC fast deserializer + Time.use_zone override
#   3. ActionDispatch::HostAuthorization IPv4/CIDR allow & 403 block
#   4. ActiveSupport::ParameterFilter zero-regcomp cache + live array/string mutation invalidation
#   5. ActionDispatch::RemoteIp IPv4/::1/XFF/IpSpoofAttackError preservation
#   6. Rails::Rack::Logger silent pass-through + live Notifications subscribe & log_at reactivation
#   7. ActionDispatch::Session::CookieStore unloaded fast-exit + mutated session Set-Cookie write
#   8. Rack::ETag weak ETag + custom non-Hash headers object fallback

require "open3"
require "tmpdir"
require "fileutils"

RUBUN_RS_BIN = File.expand_path("../rust/target/release/rubun-rs", __dir__)
RAILS_APP    = File.expand_path("../bench/ci_rails_app", __dir__)
RUBY_BIN     = ENV["RUBY"] || "ruby"
ENV["RBENV_VERSION"] ||= "4.0.6"

abort "rubun-rs not found at #{RUBUN_RS_BIN}. Build with cargo build --release first." unless File.executable?(RUBUN_RS_BIN)

SCRIPT = <<~'RUBY'
  require "tmpdir"
  require "fileutils"
  require "stringio"
  require "rack"
  require "action_dispatch"
  require "active_record"
  require File.expand_path("config/environment", ENV.fetch("RUBUN_RAILS_APP"))

  # Ensure a reference Workspace record exists BEFORE rubun activates
  c_ref = Workspace.first || Workspace.create!(name: "Ref", slug: "ref-workspace")
  ref_created = [c_ref.created_at.class, c_ref.created_at.iso8601(6), c_ref.created_at.utc?, c_ref.created_at.time_zone.name]

  require ENV.fetch("RUBUN_TEST_BUNDLE")
  Rubun.activate_aot!

  passed = 0
  failed = 0
  check = ->(name, cond, detail = nil) do
    if cond
      puts "  [PASS] #{name}"
      passed += 1
    else
      warn "  [FAIL] #{name}#{detail ? " — #{detail}" : ""}"
      failed += 1
    end
  end

  # 1. Real-time ActionDispatch::FileHandler kqueue/inotify test
  Dir.mktmpdir("rubun_static_") do |pub|
    File.write(File.join(pub, "hello.txt"), "world")
    fh = ActionDispatch::FileHandler.new(pub)

    r1 = fh.attempt({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/up" })
    check.call("static_miss_fast_nil", r1.nil?)
    r2 = fh.attempt({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/api/v1/boards" })
    check.call("static_miss_armed_nil", r2.nil?)

    r3 = fh.attempt({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/hello.txt" })
    check.call("static_hit_existing", r3.is_a?(Array) && r3[0] == 200)

    File.write(File.join(pub, "up"), "static-override")
    r4 = fh.attempt({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/up" })
    check.call("static_realtime_create_detected", r4.is_a?(Array) && r4[0] == 200, "got=#{r4.inspect}")

    File.delete(File.join(pub, "up"))
    r5 = fh.attempt({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/up" })
    check.call("static_realtime_delete_detected", r5.nil?, "got=#{r5.inspect}")

    File.write(File.join(pub, "dynamic_page.html"), "<h1>hi</h1>")
    r6 = fh.attempt({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/dynamic_page" })
    check.call("static_realtime_html_ext_detected", r6.is_a?(Array) && r6[0] == 200)

    r7 = fh.attempt({ "REQUEST_METHOD" => "POST", "PATH_INFO" => "/hello.txt" })
    check.call("static_post_ignored", r7.nil?)
  end

  # 2. ActiveRecord TimeZoneConverter UTC fast deserializer parity + Time.use_zone override!
  c_new = Workspace.find(c_ref.id)
  got_created = [c_new.created_at.class, c_new.created_at.iso8601(6), c_new.created_at.utc?, c_new.created_at.time_zone.name]
  check.call("ar_twz_utc_exact_parity", got_created == ref_created, "got=#{got_created} exp=#{ref_created}")

  Time.use_zone("Asia/Tokyo") do
    c_tyo = Workspace.find(c_ref.id)
    check.call(
      "ar_twz_use_zone_tokyo_respected",
      c_tyo.created_at.time_zone.name == "Asia/Tokyo" && c_tyo.created_at.utc_offset == 9 * 3600,
      "got=#{c_tyo.created_at.time_zone.name} off=#{c_tyo.created_at.utc_offset}"
    )
  end

  # 3. HostAuthorization runtime config mutation check
  hosts = [".localhost", IPAddr.new("127.0.0.0/8")]
  inner = ->(env) { [200, { "content-type" => "text/plain" }, [env["action_dispatch.authorized_host"].to_s]] }
  ha = ActionDispatch::HostAuthorization.new(inner, hosts)
  st1, _, b1 = ha.call({ "HTTP_HOST" => "127.0.0.1:3000", "REQUEST_METHOD" => "GET", "PATH_INFO" => "/" })
  check.call("host_auth_ipv4_allowed", st1 == 200 && b1 == ["127.0.0.1"], "got=#{[st1, b1].inspect}")
  st2, _, _ = ha.call({ "HTTP_HOST" => "10.0.0.1:3000", "REQUEST_METHOD" => "GET", "PATH_INFO" => "/" })
  check.call("host_auth_ipv4_blocked", st2 == 403, "got=#{st2}")

  # 4. ActiveSupport::ParameterFilter#compile_filters! cache + live mutation + zero Regexp.new on hit
  flt = [:passw, +"secret", /\Aevent\z/, "user.token", ->(k, v) { v.replace("[LAMBDA]") if k == "dyn" }]
  pf1 = ActiveSupport::ParameterFilter.new(flt)
  out1 = pf1.filter("password" => "123", "secret_key" => "abc", "event" => "e", "user" => { "token" => "t" }, "dyn" => +"hello", "ok" => "yes")
  check.call(
    "pf_basic_filtering",
    out1["password"] == "[FILTERED]" && out1["secret_key"] == "[FILTERED]" && out1["event"] == "[FILTERED]" &&
      out1["user"]["token"] == "[FILTERED]" && out1["dyn"] == "[LAMBDA]" && out1["ok"] == "yes",
    "got=#{out1.inspect}"
  )

  reg_calls = 0
  tp = TracePoint.new(:c_call) { |t| reg_calls += 1 if t.defined_class == Regexp && t.method_id == :initialize }
  pf2 = tp.enable { ActiveSupport::ParameterFilter.new(flt) }
  check.call("pf_cache_hit_zero_regcomp", reg_calls == 0, "reg_calls=#{reg_calls}")
  out2 = pf2.filter("password" => "x", "secret_key" => "y", "event" => "z", "user" => { "token" => "w" }, "dyn" => +"q", "ok" => "yes")
  check.call("pf_cache_hit_exact_behavior", out2 == out1, "got=#{out2.inspect}")

  flt << :ssn
  pf3 = ActiveSupport::ParameterFilter.new(flt)
  check.call("pf_array_mutation_detected", pf3.filter("ssn" => "999", "ok" => "1") == { "ssn" => "[FILTERED]", "ok" => "1" })

  flt[1].replace("apikey")
  pf4 = ActiveSupport::ParameterFilter.new(flt)
  r4 = pf4.filter("apikey" => "k", "secret" => "s")
  check.call("pf_string_mutation_detected", r4["apikey"] == "[FILTERED]" && r4["secret"] == "s", "got=#{r4.inspect}")

  pf_empty = ActiveSupport::ParameterFilter.new([])
  check.call("pf_empty_filters", pf_empty.filter("a" => "1") == { "a" => "1" })

  # 5. ActionDispatch::RemoteIp::GetIp#calculate_ip fastpath + proxy/spoof fallback
  rip_mw = ActionDispatch::RemoteIp.new(->(e) { e["action_dispatch.remote_ip"].to_s })
  check.call("remote_ip_loopback_v4", rip_mw.call({ "REMOTE_ADDR" => "127.0.0.1" }) == "127.0.0.1")
  check.call("remote_ip_loopback_v6", rip_mw.call({ "REMOTE_ADDR" => "::1" }) == "::1")
  check.call("remote_ip_public_v4", rip_mw.call({ "REMOTE_ADDR" => "203.0.113.42" }) == "203.0.113.42")
  check.call("remote_ip_xff_fallback", rip_mw.call({ "REMOTE_ADDR" => "127.0.0.1", "HTTP_X_FORWARDED_FOR" => "198.51.100.7" }) == "198.51.100.7")
  spoof_raised = false
  begin
    rip_mw.call({ "REMOTE_ADDR" => "127.0.0.1", "HTTP_CLIENT_IP" => "1.2.3.4", "HTTP_X_FORWARDED_FOR" => "5.6.7.8" })
  rescue ActionDispatch::RemoteIp::IpSpoofAttackError
    spoof_raised = true
  end
  check.call("remote_ip_spoof_error_preserved", spoof_raised)

  # 6. Rails::Rack::Logger#call silent pass-through + live level/subscriber reactivation
  rl_env = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/up", "SCRIPT_NAME" => "", "QUERY_STRING" => "", "REMOTE_ADDR" => "127.0.0.1" }
  rl = Rails::Rack::Logger.new(->(_e) { [200, {}, ["ok"]] })
  orig_rl_level = Rails.logger.level
  orig_notifier = ActiveSupport::Notifications.notifier
  Rails.logger.level = Logger::WARN
  ActiveSupport::Notifications.notifier = ActiveSupport::Notifications::Fanout.new
  begin
    ActiveSupport::Notifications.notifier.listening?("request.action_dispatch")
    st_rl, _, b_rl = rl.call(rl_env)
  ensure
    Rails.logger.level = orig_rl_level
    ActiveSupport::Notifications.notifier = orig_notifier
  end
  check.call(
    "rack_logger_silent_passthrough",
    st_rl == 200 && b_rl == ["ok"] && rl_env["rails.rack_logger_tag_count"] == 0,
    "got=#{[st_rl, b_rl, rl_env['rails.rack_logger_tag_count']].inspect}"
  )

  sub_fired = false
  sub_tok = ActiveSupport::Notifications.subscribe("request.action_dispatch") { |*| sub_fired = true }
  begin
    _, _, b_s = rl.call(rl_env.dup)
    b_s.close if b_s.respond_to?(:close)
  ensure
    ActiveSupport::Notifications.unsubscribe(sub_tok)
  end
  check.call("rack_logger_live_subscriber_fires", sub_fired)

  log_buf = StringIO.new
  orig_logger = Rails.logger
  test_lg = ActiveSupport::TaggedLogging.new(ActiveSupport::Logger.new(log_buf))
  test_lg.level = Logger::WARN
  Rails.logger = ActiveSupport::BroadcastLogger.new(test_lg)
  begin
    rl.call(rl_env.dup)
    silent_empty = log_buf.string.empty?
    test_lg.log_at(:info) do
      _, _, b_i = rl.call(rl_env.dup)
      b_i.close if b_i.respond_to?(:close)
    end
    logged_info = log_buf.string.include?("Started GET \"/up\"")
    check.call("rack_logger_live_local_level", silent_empty && logged_info, "silent=#{silent_empty} buf=#{log_buf.string.inspect}")
  ensure
    Rails.logger = orig_logger
  end

  # 7. ActionDispatch::Session::CookieStore#call unloaded fast-exit + mutated session commit
  cs_inner_noop = ->(_e) { [200, { "content-type" => "text/plain" }, ["hi"]] }
  cs_inner_write = ->(e) { e["rack.session"]["hello"] = "world"; [200, { "content-type" => "text/plain" }, ["hi"]] }
  cs1 = ActionDispatch::Session::CookieStore.new(cs_inner_noop, key: "_test_sess")
  env_s1 = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/up", "rack.url_scheme" => "http", "HTTP_HOST" => "127.0.0.1", "action_dispatch.key_generator" => Rails.application.key_generator }
  st_s1, h_s1, _ = cs1.call(env_s1)
  check.call("cookie_store_unloaded_no_cookie", st_s1 == 200 && !h_s1.key?("set-cookie") && env_s1["rack.session"].is_a?(ActionDispatch::Request::Session))

  cs2 = ActionDispatch::Cookies.new(ActionDispatch::Session::CookieStore.new(cs_inner_write, key: "_test_sess"))
  env_s2 = Rails.application.env_config.merge("REQUEST_METHOD" => "GET", "PATH_INFO" => "/login", "rack.url_scheme" => "http", "HTTP_HOST" => "127.0.0.1")
  st_s2, h_s2, _ = cs2.call(env_s2)
  check.call("cookie_store_loaded_writes_cookie", st_s2 == 200 && h_s2["set-cookie"].to_s.include?("_test_sess="), "hdrs=#{h_s2.inspect}")

  # 8. Rack::ETag with custom non-Hash headers object
  custom_hdrs_cls = Class.new do
    def initialize; @h = {}; end
    def [](k); @h[k]; end
    def []=(k, v); @h[k] = v; end
    def key?(k); @h.key?(k); end
  end
  ch = custom_hdrs_cls.new
  et_mw = Rack::ETag.new(->(_) { [200, ch, ["hello world"]] })
  _, rh, _ = et_mw.call({})
  check.call("etag_custom_headers_object", rh["etag"].to_s.start_with?('W/"') && !rh["cache-control"].nil?, "etag=#{rh['etag'].inspect}")

  # 9. Wave 78: Rails 8.1 per-request fastpaths + Rack::Static miss/hit parity
  inf_en = ActiveSupport::Inflector.inflections
  inf_en2 = ActiveSupport::Inflector::Inflections.instance_or_fallback(:en)
  check.call("w78_inflector_en_fastpath", inf_en.equal?(inf_en2) && ActiveSupport::Inflector.instance_method(:inflections).source_location.nil?)

  resp = ActionDispatch::Response.new
  ct_nil = resp.send(:parse_content_type, nil)
  ct_plain = resp.send(:parse_content_type, "application/json")
  ct_cs = resp.send(:parse_content_type, "text/html; charset=utf-8")
  ct_quoted = resp.send(:parse_content_type, 'text/plain; charset="iso-8859-1"')
  resp.headers["content-type"] = "application/json; charset=utf-8"
  ct_hdr = resp.send(:parsed_content_type_header)
  check.call("w78_parse_content_type_parity",
    ct_nil.mime_type.nil? && ct_nil.charset.nil? &&
    ct_plain.mime_type == "application/json" && ct_plain.charset.nil? &&
    ct_cs.mime_type == "text/html" && ct_cs.charset == "utf-8" &&
    ct_quoted.mime_type == "text/plain" && ct_quoted.charset == "iso-8859-1" &&
    ct_hdr.mime_type == "application/json" && ct_hdr.charset == "utf-8" &&
    ActionDispatch::Response.instance_method(:parse_content_type).source_location.nil?)

  req_env = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/items/1" }
  req_obj = ActionDispatch::Request.new(req_env)
  pp1 = req_obj.path_parameters
  pp1[:id] = "1"
  check.call("w78_path_parameters_parity", pp1.equal?(req_obj.path_parameters) && req_env["action_dispatch.request.path_parameters"][:id] == "1")

  ew_inst = ActiveSupport::ExecutionWrapper.new
  hs1 = ew_inst.send(:hook_state)
  hs1[:k] = :v
  check.call("w78_execution_wrapper_hook_state", hs1.equal?(ew_inst.send(:hook_state)) && ew_inst.send(:hook_state)[:k] == :v)

  cb_cls = Class.new do
    include ActiveSupport::Callbacks
    define_callbacks :run
    attr_reader :log, :halted_info
    def initialize; @log = []; @halted_info = nil; end
    set_callback :run, :before, :step1
    set_callback :run, :before, :step2, if: -> { @allow_two }
    def step1; @log << :s1; throw(:abort) if @abort_s1; end
    def step2; @log << :s2; end
    def halted_callback_hook(filter, name); @halted_info = [filter, name]; end
    def exec_run(abort_s1:, allow_two:)
      @abort_s1 = abort_s1; @allow_two = allow_two
      run_callbacks(:run) { @log << :body; :ok }
    end
  end
  2.times { GC.compact }
  cb_ok = cb_cls.new
  r_cb_ok = cb_ok.exec_run(abort_s1: false, allow_two: true)
  cb_skip = cb_cls.new
  r_cb_skip = cb_skip.exec_run(abort_s1: false, allow_two: false)
  cb_halt = cb_cls.new
  r_cb_halt = cb_halt.exec_run(abort_s1: true, allow_two: true)
  check.call("w78_callbacks_before_normal_cond_abort",
    r_cb_ok == :ok && cb_ok.log == [:s1, :s2, :body] &&
    r_cb_skip == :ok && cb_skip.log == [:s1, :body] &&
    r_cb_halt == false && cb_halt.log == [:s1] && cb_halt.halted_info == [:step1, :run])

  Dir.mktmpdir("rubun_rs_static_") do |pub|
    FileUtils.mkdir_p(File.join(pub, "assets"))
    File.write(File.join(pub, "assets", "app.js"), "console.log(1);")
    rs_inner = ->(e) { [200, { "content-type" => "text/plain" }, ["dyn:#{e['PATH_INFO']}"]] }
    rs_mw = Rack::Static.new(rs_inner, urls: ["/assets", "/icon.svg"], root: pub)
    st_m, _, b_m = rs_mw.call({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/up" })
    st_h, _, b_h = rs_mw.call({ "REQUEST_METHOD" => "GET", "PATH_INFO" => "/assets/app.js" })
    bh_str = +""; b_h.each { |c| bh_str << c }; b_h.close if b_h.respond_to?(:close)
    check.call("w78_rack_static_miss_and_hit", st_m == 200 && b_m == ["dyn:/up"] && st_h == 200 && bh_str == "console.log(1);")
  end

  puts "Rails-Accel Summary (YJIT=#{defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?}): #{passed} passed, #{failed} failed"
  exit(failed == 0 ? 0 : 1)
RUBY

Dir.mktmpdir("rubun_rails_accel_test_") do |dir|
  dummy_rb = File.join(dir, "dummy.rb")
  File.write(dummy_rb, "class DummyRailsAccel; def x; 1; end; end\n")
  ext = RUBY_PLATFORM.include?("darwin") ? "bundle" : "so"
  bundle = File.join(dir, "rails_accel_probe.#{ext}")

  puts "=== Building rubun-rs patch bundle for Rails HTTP/AR accelerator regression suite ==="
  out, err, st = Open3.capture3(RUBUN_RS_BIN, "compile", "--patch-bundle", dummy_rb, "-o", bundle, "--split-parts", "1", "-O", "2")
  abort "Compile failed:\n#{out}\n#{err}" unless st.success?

  sp = File.join(dir, "run.rb")
  File.write(sp, SCRIPT)
  env = {
    "BUNDLE_GEMFILE" => File.join(RAILS_APP, "Gemfile"),
    "RUBUN_TEST_BUNDLE" => bundle,
    "RUBUN_RAILS_APP" => RAILS_APP,
    "RBENV_VERSION" => ENV["RBENV_VERSION"],
    "RAILS_ENV" => "development",
    "BENCH_PROD_LIKE" => "1",
  }
  overall_ok = true
  [["--disable-yjit", "YJIT=off"], ["--yjit", "YJIT=on"]].each do |flag, lbl|
    puts "\n=== Running Rails HTTP/AR accelerator regression suite (#{lbl}) ==="
    o, e, s = Open3.capture3(env, RUBY_BIN, flag, "-rbundler/setup", sp, chdir: RAILS_APP)
    puts o
    warn e unless e.empty?
    overall_ok &&= s.success?
  end
  exit(overall_ok ? 0 : 1)
end
