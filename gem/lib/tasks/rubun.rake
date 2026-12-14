# frozen_string_literal: true

namespace :rubun do
  desc "Install or locate the pinned rubun-rs AOT compiler toolchain"
  task :install do
    root = defined?(Rails) && Rails.root ? Rails.root.to_s : Dir.pwd
    tc = Rubun::Toolchain.new(root_dir: root, config: Rubun.configuration)
    bin = tc.install!(force: ENV["FORCE"] == "1")
    puts "rubun: toolchain ready at #{bin}"
  end

  desc "Compile app Ruby & ERB files into rubun/<app>_aot.{so,bundle} (-O 3 + incremental cache)"
  task build: :environment do
    root = defined?(Rails) && Rails.root ? Rails.root.to_s : Dir.pwd
    out = Rubun::Builder.new(root_dir: root, config: Rubun.configuration).build!
    size_mb = (File.size(out) / (1024.0 * 1024.0)).round(2)
    puts "rubun: built #{out} (#{size_mb} MB)"
  end

  desc "Remove compiled rubun AOT libraries and incremental build cache"
  task :clean do
    require "fileutils"
    root = defined?(Rails) && Rails.root ? Rails.root.to_s : Dir.pwd
    cfg = Rubun.configuration
    Dir.glob(File.join(root, "rubun", "*_aot.{so,bundle,dylib}")).each { |f| FileUtils.rm_f(f) }
    FileUtils.rm_rf(File.expand_path(cfg.cache_dir, root)) if cfg.cache_dir
    puts "rubun: cleaned compiled libraries and cache"
  end

  desc "Show rubun configuration, toolchain, and compiled AOT library status"
  task status: :environment do
    root = defined?(Rails) && Rails.root ? Rails.root.to_s : Dir.pwd
    cfg = Rubun.configuration
    tc = Rubun::Toolchain.new(root_dir: root, config: cfg)
    aot = cfg.resolved_aot_path(root)
    puts "Rubun gem:        v#{Rubun::VERSION}"
    puts "Tests enabled:    #{cfg.tests?}"
    puts "Server enabled:   #{cfg.server?}"
    puts "YJIT in tests:    #{cfg.yjit_in_tests?}"
    puts "Required (strict):#{cfg.required?}"
    puts "Opt level:        -O #{cfg.opt_level} (split_parts=#{cfg.split_parts})"
    puts "Toolchain bin:    #{tc.resolve_binary || '(not installed — run rake rubun:install)'}"
    puts "AOT library:      #{aot} (#{File.file?(aot) ? "#{(File.size(aot) / (1024.0 * 1024.0)).round(2)} MB" : 'not built'})"
    puts "Last activation:  #{Rubun.last_activation.inspect}"
  end
end
