# frozen_string_literal: true

require "fileutils"
require_relative "../rubun"

module Rubun
  class CLI
    def self.run(argv)
      new(argv).run
    end

    def initialize(argv)
      @argv = argv.dup
    end

    def run
      cmd = @argv.shift || "help"
      case cmd
      when "install"
        force = @argv.delete("--force")
        load_app_initializer_if_present
        tc = Toolchain.new(root_dir: Dir.pwd, config: Rubun.configuration)
        bin = tc.install!(force: !!force)
        puts "rubun: toolchain ready at #{bin}"
      when "build"
        load_app_initializer_if_present
        @argv.each do |flag|
          case flag
          when "--compile-gems" then Rubun.configuration.compile_gems = :auto
          when "--compile-gems=auto" then Rubun.configuration.compile_gems = :auto
          when "--compile-gems=all" then Rubun.configuration.compile_gems = :all
          when /\A--compile-gems=(.+)\z/ then Rubun.configuration.compile_gems = Regexp.last_match(1).split(",").map(&:strip).reject(&:empty?)
          when "--no-compile-gems" then Rubun.configuration.compile_gems = false
          when "--compile-puma" then Rubun.configuration.compile_puma = true
          when "--no-compile-puma" then Rubun.configuration.compile_puma = false
          end
        end
        out = Builder.new(root_dir: Dir.pwd, config: Rubun.configuration).build!
        size_mb = (File.size(out) / (1024.0 * 1024.0)).round(2)
        puts "rubun: built #{out} (#{size_mb} MB)"
      when "analyze"
        load_app_initializer_if_present
        puts JSON.pretty_generate(GemAnalyzer.new(root_dir: Dir.pwd).analyze)
      when "test"
        run_tests
      when "status"
        load_app_initializer_if_present
        print_status
      when "clean"
        load_app_initializer_if_present
        clean!
      when "-v", "--version", "version"
        puts "rubun #{Rubun::VERSION} (default toolchain #{Rubun::DEFAULT_TOOLCHAIN_TAG})"
      else
        print_help
        exit(cmd == "help" || cmd == "-h" || cmd == "--help" ? 0 : 1)
      end
    end

    private

    def load_app_initializer_if_present
      init = File.join(Dir.pwd, "config", "initializers", "rubun.rb")
      return unless File.file?(init)

      # Only load plain Rubun.configure initializers safely without booting Rails
      content = File.read(init)
      return unless content.include?("Rubun.configure")

      load init
    rescue StandardError
      # Ignore if initializer references Rails constants; rake tasks boot Rails.
    end

    def run_tests
      load_app_initializer_if_present
      cfg = Rubun.configuration
      yjit = cfg.yjit_in_tests?
      if @argv.delete("--yjit")
        yjit = true
      elsif @argv.delete("--no-yjit")
        yjit = false
      end

      env = {
        "RAILS_ENV" => "test",
        "RUBY_YJIT_ENABLE" => yjit ? "1" : "0"
      }
      # Strip --yjit from inherited RUBYOPT when yjit_in_tests is false
      if !yjit && ENV["RUBYOPT"]&.include?("yjit")
        env["RUBYOPT"] = ENV["RUBYOPT"].gsub(/(?:^|\s)--(?:enable-)?yjit\b/, "").strip
      end

      rails_bin = File.join(Dir.pwd, "bin", "rails")
      exec_cmd = File.executable?(rails_bin) ? [rails_bin, "test", *@argv] : ["bundle", "exec", "rails", "test", *@argv]
      exec(env, *exec_cmd)
    end

    def clean!
      cfg = Rubun.configuration
      Dir.glob(File.join(Dir.pwd, "rubun", "*_aot.{so,bundle,dylib}")).each { |f| FileUtils.rm_f(f) }
      FileUtils.rm_rf(File.expand_path(cfg.cache_dir, Dir.pwd)) if cfg.cache_dir
      puts "rubun: cleaned compiled libraries and cache"
    end

    def print_status
      cfg = Rubun.configuration
      tc = Toolchain.new(root_dir: Dir.pwd, config: cfg)
      aot = cfg.resolved_aot_path(Dir.pwd)
      puts "Rubun gem:        v#{Rubun::VERSION}"
      puts "Tests enabled:    #{cfg.tests?}"
      puts "Server enabled:   #{cfg.server?}"
      puts "YJIT in tests:    #{cfg.yjit_in_tests?}"
      puts "Toolchain bin:    #{tc.resolve_binary || '(not installed)'}"
      puts "AOT library:      #{aot} (#{File.file?(aot) ? "#{(File.size(aot) / (1024.0 * 1024.0)).round(2)} MB" : 'not built'})"
    end

    def print_help
      puts <<~HELP
        Usage: bundle exec rubun <command> [options]

        Commands:
          install [--force]            Install pinned rubun-rs AOT compiler toolchain
          analyze                      Report per-gem method coverage, source size and estimated cache parts as JSON
          build [--[no-]compile-gems] [--compile-puma]
                                       Compile app and bundled gems (default) into rubun/<app>_aot.{so,bundle}
          test [--yjit|--no-yjit] ...  Run `bin/rails test` enforcing `config.yjit_in_tests` (default: off)
          status                       Show configuration, toolchain, and AOT library status
          clean                        Remove compiled AOT libraries and build cache
          version                      Print gem version
      HELP
    end
  end
end
