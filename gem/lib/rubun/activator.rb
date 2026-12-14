# frozen_string_literal: true

module Rubun
  module Activator
    module_function

    # Applies `config.yjit_in_tests` before Rails's `:enable_yjit` finisher runs.
    def configure_yjit!(app, config: Rubun.configuration)
      return unless test_env?(app)

      if config.yjit_in_tests?
        app.config.yjit = true if app.config.respond_to?(:yjit=)
        ENV["RUBY_YJIT_ENABLE"] = "1"
        if defined?(RubyVM::YJIT) && RubyVM::YJIT.respond_to?(:enable) && !RubyVM::YJIT.enabled?
          RubyVM::YJIT.enable
        end
      else
        app.config.yjit = false if app.config.respond_to?(:yjit=)
        ENV["RUBY_YJIT_ENABLE"] = "0"
        if defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?
          if RubyVM::YJIT.respond_to?(:disable)
            RubyVM::YJIT.disable
          elsif config.verbose?
            warn(
              "rubun.yjit warning: YJIT was already enabled before Ruby booted (e.g. RUBY_YJIT_ENABLE=1 or --yjit). " \
              "CRuby #{RUBY_VERSION} cannot disable YJIT mid-process; start tests with RUBY_YJIT_ENABLE=0 or `bundle exec rubun test`."
            )
          end
        end
      end
    end

    # Determines whether rubun AOT should activate for the current Rails process.
    def should_activate?(app = nil, config: Rubun.configuration)
      return false if ENV["RUBUN_DISABLE"] == "1"
      return false if skipped_rake_task?(config)

      if test_env?(app)
        config.tests?
      else
        config.server?
      end
    end

    def skipped_rake_task?(config = Rubun.configuration)
      return false unless defined?(Rake) && Rake.respond_to?(:application)

      rake_app = Rake.application
      return false unless rake_app.respond_to?(:top_level_tasks)

      tasks = Array(rake_app.top_level_tasks)
      return false if tasks.empty?

      patterns = Array(config.skip_rake_tasks)
      tasks.all? do |task|
        patterns.any? do |pat|
          pat.end_with?(":") ? task.start_with?(pat) : task == pat
        end
      end
    end

    # Loads the compiled AOT shared library and patches Ruby methods & ERB views.
    def activate!(app = nil, config: Rubun.configuration)
      return { active: false, reason: :disabled } unless should_activate?(app, config: config)

      root_dir = resolve_root_dir(app)
      aot_path = config.resolved_aot_path(root_dir)

      if !File.file?(aot_path) && config.auto_build?
        require_relative "builder"
        Rubun::Builder.new(root_dir: root_dir, config: config).build!
        aot_path = config.resolved_aot_path(root_dir)
      end

      if !File.file?(aot_path)
        if config.required?
          raise "Rubun AOT library not found at #{aot_path} " \
                "(run `bundle exec rake rubun:build` or set RUBUN_AOT_PATH)"
        end
        return { active: false, reason: :missing_library, path: aot_path }
      end

      ::Rubun.const_set(:APP_DIR, root_dir) unless ::Rubun.const_defined?(:APP_DIR, false)

      # Ensure core Rails base classes are autoloaded before AOT patching.
      preload_rails_bases!

      require aot_path
      patched = ::Rubun.activate_aot!.to_i

      eager_loaded = app&.config&.respond_to?(:eager_load) && app.config.eager_load
      if config.required? && eager_loaded && patched <= 0
        raise "Rubun AOT patched 0 methods from #{aot_path}"
      end

      yjit_on = defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?
      result = {
        active: true,
        patched: patched,
        yjit: yjit_on,
        mode: test_env?(app) ? :test : :server,
        path: aot_path
      }

      msg = "rubun.aot active=true mode=#{result[:mode]} patched=#{patched} yjit=#{yjit_on} path=#{aot_path}"
      Rails.logger.info(msg) if defined?(Rails) && Rails.respond_to?(:logger) && Rails.logger
      warn(msg) if config.verbose?

      result
    end

    def test_env?(app = nil)
      if defined?(Rails) && Rails.respond_to?(:env) && Rails.env
        return Rails.env.test?
      end
      env = ENV["RAILS_ENV"] || ENV["RACK_ENV"]
      env == "test"
    end

    def resolve_root_dir(app = nil)
      dir = if app && app.respond_to?(:root) && app.root
              app.root.to_s
            elsif defined?(Rails) && Rails.respond_to?(:root) && Rails.root
              Rails.root.to_s
            else
              Dir.pwd
            end
      Dir.exist?(dir) ? File.realpath(dir) : File.expand_path(dir)
    end

    def preload_rails_bases!
      ActionController::Base if defined?(ActionController::Base)
      ActionController::API if defined?(ActionController::API)
      ActionView::Base if defined?(ActionView::Base)
      ActiveRecord::Base if defined?(ActiveRecord::Base)
    end
  end
end
