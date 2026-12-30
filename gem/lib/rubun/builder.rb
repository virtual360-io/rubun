# frozen_string_literal: true

require "etc"
require "tempfile"
require_relative "gem_sources"
require "fileutils"
require "rbconfig"
require_relative "toolchain"

module Rubun
  class Builder
    class Error < StandardError; end

    def initialize(root_dir:, config: Rubun.configuration)
      d = root_dir.to_s
      @root_dir = Dir.exist?(d) ? File.realpath(d) : File.expand_path(d)
      @config = config
    end

    def discover_ruby_files
      roots = if @config.source_paths && !@config.source_paths.empty?
                Array(@config.source_paths)
              else
                auto_roots = %w[app lib].select { |d| Dir.exist?(File.join(@root_dir, d)) }
                Dir.glob(File.join(@root_dir, "vendor", "*", "{app,lib}")).each do |dir|
                  rel_dir = dir.delete_prefix("#{@root_dir}/")
                  next if rel_dir.start_with?("vendor/bundle/", "vendor/cache/")

                  auto_roots << rel_dir if Dir.exist?(dir)
                end
                auto_roots
              end

      excludes = Array(@config.exclude_paths).map { |p| p.to_s.sub(%r{\A/+}, "").sub(%r{/+\z}, "") }

      files = []
      roots.each do |rel_root|
        abs_root = File.expand_path(rel_root, @root_dir)
        next unless Dir.exist?(abs_root)

        Dir.glob(File.join(abs_root, "**", "*.rb")).each do |abs_file|
          next unless File.file?(abs_file)

          rel = abs_file.delete_prefix("#{@root_dir}/")
          next if excludes.any? { |ex| rel == ex || rel.start_with?("#{ex}/") }

          files << rel
        end
      end
      files.uniq.sort
    end

    def resolved_split_parts(file_count)
      sp = @config.split_parts
      return sp.to_i if sp.is_a?(Integer) || (sp.is_a?(String) && sp.match?(/\A\d+\z/))

      if file_count >= 2000
        128
      elsif file_count >= 250
        32
      else
        4
      end
    end

    def resolved_jobs
      j = @config.jobs
      return j.to_i if j.is_a?(Integer) || (j.is_a?(String) && j.match?(/\A\d+\z/))

      Etc.nprocessors
    rescue StandardError
      4
    end

    def build!(install_if_missing: true)
      toolchain = Toolchain.new(root_dir: @root_dir, config: @config)
      bin = toolchain.resolve_binary
      bin ||= toolchain.install! if install_if_missing
      raise Error, "rubun-rs binary not found (run `bundle exec rake rubun:install`)" unless bin

      files = discover_ruby_files
      has_bundle = File.file?(File.join(@root_dir, "Gemfile")) ||
                   (ENV["BUNDLE_GEMFILE"] && !ENV["BUNDLE_GEMFILE"].empty? && File.file?(ENV["BUNDLE_GEMFILE"]))
      specs = if !has_bundle || !@config.compile_gems
                []
              elsif @config.compile_gems == :auto
                GemSources.runtime_specs
              else
                GemSources.specs
              end
      gems = if !has_bundle || !@config.compile_gems
               []
             else
               GemSources.discover(@config.compile_gems, exclude: @config.exclude_gems,
                                   views: @config.include_engine_views?, project_specs: (@config.compile_gems == :auto ? nil : specs))
             end
      if has_bundle && @config.compile_puma? && !gems.any? { |g| g[:name] == "puma" }
        puma_gems = GemSources.discover(["puma"], exclude: @config.exclude_gems, views: false)
        gems.concat(puma_gems)
      end
      # Vendored path gems can also match the app's default source and view
      # globs. Honor the selection through both discovery paths.
      selected = gems.to_h { |gem| [gem[:name], true] }
      excluded_roots = specs.filter_map do |spec|
        root = File.expand_path(spec.full_gem_path)
        root if !selected[spec.name] && root.start_with?("#{@root_dir}/")
      end
      files.reject! { |file| excluded_roots.any? { |root| File.expand_path(file, @root_dir).start_with?("#{root}/") } }
      raise Error, "No Ruby source files found under #{@root_dir}" if files.empty? && gems.empty?

      unless gems.empty? && excluded_roots.empty?
        help, status = Open3.capture2(bin, "--help")
        unless status.success? && help.include?("--gem-manifest")
          raise Error, "This rubun-rs lacks gem compilation support. Set RUBUN_BIN to a compiler built with --gem-manifest support."
        end
      end

      out_path = @config.resolved_aot_path(@root_dir)
      FileUtils.mkdir_p(File.dirname(out_path))

      parts = resolved_split_parts(files.length)
      jobs = resolved_jobs
      bundle_name = @config.resolved_bundle_name(@root_dir)

      cmd = [
        bin,
        "compile",
        "--patch-bundle",
        "--rails-app", @root_dir,
        "--root", @root_dir,
        "--bundle-name", bundle_name,
        "--split-parts", parts.to_s,
        "-j", jobs.to_s,
        "-O", @config.opt_level.to_s,
        "--target-cpu", @config.target_cpu.to_s
      ]
      excluded_roots.each { |root| cmd.push("--exclude-root", root) }
      cmd << "--all-engine-views" if @config.include_engine_views?

      if @config.cache_dir && !@config.cache_dir.empty?
        cache_abs = File.expand_path(@config.cache_dir, @root_dir)
        FileUtils.mkdir_p(cache_abs)
        cmd.push("--cache-dir", cache_abs)
      end

      if @config.linker && !@config.linker.empty?
        cmd.push("--linker", @config.linker.to_s)
      end

      cmd.concat(files)
      cmd.push("-o", out_path)

      gem_note = gems.empty? ? "" : " + #{gems.sum { |g| g[:files].size }} Ruby files in #{gems.size} gems"
      puts "rubun: compiling #{files.length} Ruby files#{gem_note} (parts=#{parts}, jobs=#{jobs}, -O #{@config.opt_level}) -> #{out_path}"
      ok = if gems.empty?
             system(*cmd, chdir: @root_dir)
           else
             # Keep thousands of gem paths out of the OS argument limit.
             Tempfile.create(["rubun-gems", ".json"]) do |manifest|
               manifest.write(JSON.generate(gems))
               manifest.flush
               system(*cmd, "--gem-manifest", manifest.path, chdir: @root_dir)
             end
           end
      raise Error, "rubun-rs compilation failed (exit #{$?.exitstatus})" unless ok

      out_path
    end
  end
end
