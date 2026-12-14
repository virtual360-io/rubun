# frozen_string_literal: true

require "rbconfig"
require "set"

module Rubun
  module GemSources
    # Framework, server, database, HTML/XML parser, and dev/test plumbing gems
    # that are already accelerated by rubun-rt native fastpaths + YJIT inlining.
    # Compiling thousands of thin Ruby glue methods from these gems into CFUNCs
    # increases .text/RSS footprint and blocks YJIT cross-call inlining.
    # Users can still opt in explicitly via `config.compile_gems = [...]` or `:all`.
    FRAMEWORK_GEMS = Set.new(%w[
      rails railties activesupport activemodel activerecord actionpack actionview
      actionmailer activejob actioncable actionmailbox actiontext activestorage
      rack rack-session rack-test rackup puma nio4r thruster
      rails-html-sanitizer rails-dom-testing loofah nokogiri nokogumbo cranky crass
      zeitwerk bootsnap sprockets sprockets-rails propshaft importmap-rails
      turbo-rails stimulus-rails jbuilder globalid marcel mail net-imap net-pop net-smtp
      sqlite3 pg mysql2 trilogy redis redis-client hiredis connection_pool
      minitest minitest-mock rspec rspec-core rspec-expectations rspec-mocks
      capybara selenium-webdriver web-console listen rb-fsevent rb-inotify
      irb reline rdoc psych rbs typeprof debug bundler rake thor concurrent-ruby
      i18n tzinfo tzinfo-data erubi builder tilt mini_mime websocket-driver websocket-extensions
      ffi prism rubocop rubocop-rails-omakase brakeman bundler-audit sorbet tapioca
      kamal sshkit net-ssh net-scp net-sftp airbrussh bcrypt_pbkdf ed25519
      racc mini_portile2 date base64 bigdecimal stringio strscan json logger
      benchmark drb uri timeout securerandom net-protocol rexml rss csv ostruct
      pp prettyprint io-console ruby2_keywords method_source bindex msgpack
      commonmarker
    ]).freeze

    module_function

    def discover(selection, exclude: [], views: true, include_empty: false, project_specs: nil)
      return [] unless selection
      unless [:all, :auto].include?(selection) || selection.is_a?(Array)
        raise ArgumentError, "compile_gems must be :all, :auto, an Array of names, false, or nil"
      end

      names = selection.map(&:to_s) if selection.is_a?(Array)
      excluded = ["rubun", *Array(exclude).map(&:to_s)]
      all_specs = if project_specs
                    project_specs
                  elsif selection == :auto
                    runtime_specs
                  else
                    specs
                  end
      direct = selection == :auto && project_specs.nil? ? direct_dependencies : nil

      all_specs.sort_by(&:name).filter_map do |spec|
        next if excluded.include?(spec.name)
        next if names && !names.include?(spec.name)

        if selection == :auto
          meta = classify(spec, direct_deps: direct)
          next unless meta[:auto_eligible]
        end

        group = for_spec(spec, views: views)
        group if include_empty || !group[:files].empty? || group[:erb_dirs].any? { |dir| !Dir.glob("**/*.erb", base: dir).empty? }
      end
    end

    def classify(spec, direct_deps: nil, exclude: [])
      root = File.expand_path(spec.full_gem_path)
      src_class = spec.respond_to?(:source) && spec.source ? spec.source.class.name.to_s : ""
      source_kind = if src_class.include?("Path")
                      :path
                    elsif src_class.include?("Git")
                      :git
                    else
                      :rubygems
                    end
      rails_engine = File.directory?(File.join(root, "app"))
      native_extension = spec.respond_to?(:extensions) && !Array(spec.extensions).empty?
      default_gem = spec.respond_to?(:default_gem?) && spec.default_gem?
      framework = FRAMEWORK_GEMS.include?(spec.name)
      dep_info = direct_deps ? direct_deps[spec.name] : nil
      direct = direct_deps.nil? ? true : !dep_info.nil?
      require_false = dep_info ? dep_info[:require_false] : false

      skip_reason = if spec.name == "rubun"
                      "self"
                    elsif Array(exclude).map(&:to_s).include?(spec.name)
                      "excluded"
                    elsif default_gem
                      "default_gem"
                    elsif framework
                      "framework_covered_by_rt_and_yjit"
                    elsif require_false
                      "require_false"
                    elsif native_extension && !rails_engine
                      "native_extension"
                    elsif source_kind != :path && source_kind != :git && !direct
                      "transitive_dep"
                    end

      {
        source_kind: source_kind,
        rails_engine: rails_engine,
        native_extension: native_extension,
        default_gem: default_gem,
        framework: framework,
        direct: direct,
        auto_eligible: skip_reason.nil?,
        skip_reason: skip_reason
      }
    end

    def for_spec(spec, views: true)
      root = File.expand_path(spec.full_gem_path)
      dirs = [*spec.require_paths, "lib", "app"].map { |dir| File.expand_path(dir, root) }.uniq
      files = dirs.flat_map { |dir| Dir.glob("**/*.rb", base: dir).map { |f| File.join(dir, f) } }
      if spec.respond_to?(:default_gem?) && spec.default_gem?
        # Bundler may expose a stub containing only executables. MRI installs
        # the default gem's require paths together in its shared rubylibdir.
        installed = Gem::Specification.load(spec.loaded_from) || spec
        installed.files.grep(/\.rb\z/).each do |file|
          prefix = installed.require_paths.find { |dir| file.start_with?("#{dir}/") }
          rel = prefix ? file.delete_prefix("#{prefix}/") : file
          path = File.join(RbConfig::CONFIG.fetch("rubylibdir"), rel)
          files << path if File.file?(path)
        end
      end
      files = files.select { |f| File.file?(f) && !f.include?("/generators/") && !f.include?("/templates/") }.uniq.sort
      erb_dirs = views ? %w[app/views app/components views].map { |d| File.join(root, d) }.select { |d| File.directory?(d) } : []

      { name: spec.name, version: spec.version.to_s, root: root, files: files, erb_dirs: erb_dirs }
    end

    def runtime_specs
      require "bundler"
      defn = Bundler.definition
      env_name = (ENV["RAILS_ENV"] || ENV["RACK_ENV"] || "production").strip
      groups = [:default]
      groups << env_name.to_sym if !env_name.empty? && defn.groups.include?(env_name.to_sym)
      defn.specs_for(groups).to_a
    rescue Bundler::GemfileNotFound, LoadError
      []
    rescue StandardError
      specs
    end

    def direct_dependencies
      require "bundler"
      defn = Bundler.definition
      env_name = (ENV["RAILS_ENV"] || ENV["RACK_ENV"] || "production").strip
      active_groups = [:default]
      active_groups << env_name.to_sym if !env_name.empty? && defn.groups.include?(env_name.to_sym)
      deps = {}
      defn.dependencies.each do |dep|
        next unless (dep.groups & active_groups).any?

        deps[dep.name] = {
          require_false: dep.autorequire == [],
          groups: dep.groups
        }
      end
      deps
    rescue Bundler::GemfileNotFound, LoadError
      {}
    rescue StandardError
      nil
    end

    def specs
      require "bundler"
      Bundler.load.specs.to_a
    rescue LoadError
      Gem.loaded_specs.values
    rescue Bundler::GemfileNotFound
      Gem.loaded_specs.values
    end
  end
end
