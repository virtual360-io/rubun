# frozen_string_literal: true

require "json"
require "open3"
require_relative "gem_sources"
require_relative "toolchain"

module Rubun
  class GemAnalyzer
    def initialize(root_dir:, config: Rubun.configuration)
      @toolchain = Toolchain.new(root_dir: root_dir, config: config)
      @config = config
    end

    def analyze
      bin = @toolchain.resolve_binary || @toolchain.install!
      all_specs = GemSources.specs.sort_by(&:name).reject { |s| s.name == "rubun" }
      direct = GemSources.direct_dependencies
      excluded = Array(@config.exclude_gems).map(&:to_s)

      all_specs.map do |spec|
        meta = GemSources.classify(spec, direct_deps: direct, exclude: excluded)
        gem = GemSources.for_spec(spec, views: @config.include_engine_views?)
        out, err, status = Open3.capture3(bin, "analyze", "--stdin", stdin_data: JSON.generate(gem[:files]))
        raise "#{gem[:name]}: #{err}" unless status.success?

        views = gem[:erb_dirs].flat_map { |dir| Dir.glob("**/*.erb", base: dir).map { |f| File.join(dir, f) } }.uniq
        coverage = JSON.parse(out, symbolize_names: true)
        erb_bytes = views.sum { |file| File.size(file) }
        {
          name: gem[:name],
          version: gem[:version],
          source_kind: meta[:source_kind].to_s,
          rails_engine: meta[:rails_engine],
          native_extension: meta[:native_extension],
          framework: meta[:framework],
          auto_eligible: meta[:auto_eligible] && (!gem[:files].empty? || !views.empty?),
          skip_reason: meta[:skip_reason] || (gem[:files].empty? && views.empty? ? "no_ruby_or_erb_sources" : nil),
          ruby_files: gem[:files].size,
          erb_files: views.size,
          source_bytes: gem[:files].sum { |file| File.size(file) } + erb_bytes,
          estimated_native_bytes: coverage.fetch(:aot) * 1350 + erb_bytes,
          estimated_cache_parts: (gem[:files].size + views.size + 31).div(32)
        }.merge(coverage)
      end
    end
  end
end
