# frozen_string_literal: true

require "rbconfig"
require_relative "version"

module Rubun
  # Configuration for the rubun Rails integration.
  #
  # Defaults:
  # - `tests` (`true`): activate AOT in `Rails.env.test?` (except setup rake tasks).
  # - `server` (`false`): do NOT activate in server/non-test environments unless opted in.
  # - `yjit_in_tests` (`false`): keep YJIT disabled in tests (AOT runs without JIT warmup).
  class Configuration
    DEFAULT_SKIP_RAKE_TASKS = %w[
      db:
      assets:
      tmp:
      log:
      rubun:
      routes
      about
      notes
      stats
      secret
      time:zones
      middleware
      initializers
      credentials:
      encrypted:
    ].freeze

    attr_accessor :tests,
                  :server,
                  :yjit_in_tests,
                  :required,
                  :verbose,
                  :aot_path,
                  :bundle_name,
                  :opt_level,
                  :split_parts,
                  :jobs,
                  :target_cpu,
                  :linker,
                  :cache_dir,
                  :toolchain_dir,
                  :toolchain_repo,
                  :toolchain_tag,
                  :toolchain_asset,
                  :toolchain_sha256,
                  :rubun_bin,
                  :compile_gems,
                  :compile_puma,
                  :exclude_gems,
                  :source_paths,
                  :exclude_paths,
                  :include_engine_views,
                  :skip_rake_tasks,
                  :auto_build

    alias enable_in_tests tests
    alias enable_in_tests= tests=
    alias enable_in_server server
    alias enable_in_server= server=
    alias run_in_server server
    alias run_in_server= server=

    def initialize
      @tests = env_bool("RUBUN_TESTS", default: true)
      @server = env_bool("RUBUN_SERVER", default: false)
      @yjit_in_tests = env_bool("RUBUN_YJIT_IN_TESTS", default: false)
      @required = env_bool("RUBUN_REQUIRED", default: false)
      @verbose = env_bool("RUBUN_VERBOSE", default: false)
      @aot_path = env_present("RUBUN_AOT_PATH")
      @bundle_name = env_present("RUBUN_BUNDLE_NAME")
      @opt_level = env_present("RUBUN_OPT_LEVEL") || "3"
      @split_parts = env_present("RUBUN_SPLIT_PARTS") || :auto
      @jobs = env_present("RUBUN_JOBS") || :auto
      @target_cpu = env_present("RUBUN_TARGET_CPU") || "generic"
      @linker = env_present("RUBUN_LINKER")
      @cache_dir = env_present("RUBUN_CACHE_DIR") || ".rubun/cache"
      @toolchain_dir = env_present("RUBUN_TOOLCHAIN_DIR") || ".rubun/toolchain"
      @toolchain_repo = env_present("RUBUN_REPO") || DEFAULT_TOOLCHAIN_REPO
      @toolchain_tag = env_present("RUBUN_TAG") || DEFAULT_TOOLCHAIN_TAG
      @toolchain_asset = env_present("RUBUN_ASSET") || DEFAULT_TOOLCHAIN_ASSET
      @toolchain_sha256 = env_present("RUBUN_SHA256") ||
                          ((@toolchain_tag == DEFAULT_TOOLCHAIN_TAG && @toolchain_asset == DEFAULT_TOOLCHAIN_ASSET) ? DEFAULT_TOOLCHAIN_SHA256 : "")
      @rubun_bin = env_present("RUBUN_BIN")
      @compile_gems = env_compile_gems("RUBUN_COMPILE_GEMS", default: :auto)
      @compile_puma = env_bool("RUBUN_COMPILE_PUMA", default: false)
      @exclude_gems = []
      @source_paths = nil
      @exclude_paths = []
      @include_engine_views = true
      @skip_rake_tasks = DEFAULT_SKIP_RAKE_TASKS.dup
      @auto_build = env_bool("RUBUN_AUTO_BUILD", default: false)
    end

    def tests?
      !!@tests
    end

    def server?
      !!@server
    end

    def yjit_in_tests?
      !!@yjit_in_tests
    end

    def required?
      !!@required
    end

    def verbose?
      !!@verbose
    end

    def include_engine_views?
      !!@include_engine_views
    end

    def auto_build?
      !!@auto_build
    end

    def compile_puma?
      !!@compile_puma
    end

    def resolved_bundle_name(root_dir)
      return @bundle_name if @bundle_name && !@bundle_name.empty?

      base = File.basename(File.expand_path(root_dir.to_s)).downcase.gsub(/[^a-z0-9_]+/, "_")
      base = "app" if base.empty? || base.match?(/\A[0-9]/)
      "#{base}_aot"
    end

    def resolved_aot_path(root_dir)
      if @aot_path && !@aot_path.empty?
        return File.expand_path(@aot_path, root_dir)
      end

      ext = RbConfig::CONFIG["DLEXT"] || "so"
      preferred = File.join(root_dir, "rubun", "#{resolved_bundle_name(root_dir)}.#{ext}")
      return preferred if File.file?(preferred)

      # Also auto-discover any compiled library in rubun/*_aot.{so,bundle}
      found = Dir.glob(File.join(root_dir, "rubun", "*_aot.{so,bundle,dylib}")).sort.first
      found || preferred
    end

    private

    def env_present(key)
      v = ENV[key]
      v && !v.empty? ? v : nil
    end

    def env_compile_gems(key, default:)
      v = ENV[key]
      return default if v.nil? || v.strip.empty?

      norm = v.strip.downcase
      return false if %w[0 false no off none].include?(norm)
      return :all if norm == "all"
      return :auto if %w[1 true yes on auto].include?(norm)

      v.split(",").map(&:strip).reject(&:empty?)
    end

    def env_bool(key, default:)
      v = ENV[key]
      return default if v.nil? || v.empty?

      !%w[0 false no off].include?(v.strip.downcase)
    end
  end
end
