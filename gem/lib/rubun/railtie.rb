# frozen_string_literal: true

require "rails/railtie"
require_relative "activator"

module Rubun
  class Railtie < ::Rails::Railtie
    config.rubun = Rubun.configuration

    # Apply `config.rubun.yjit_in_tests` (false by default) right before Rails's
    # built-in `:enable_yjit` finisher runs, so initializers (`config/initializers/rubun.rb`)
    # and `config/application.rb` settings are already loaded.
    initializer "rubun.configure_yjit", before: :enable_yjit do |app|
      Rubun::Activator.configure_yjit!(app, config: Rubun.configuration)
    end

    # Activate compiled AOT Ruby methods & ERB views after Rails finishes initializing.
    # Runs in tests by default (`config.tests = true`) and skips server processes unless
    # opted in (`config.server = true`).
    config.after_initialize do |app|
      Rubun.last_activation = Rubun::Activator.activate!(app, config: Rubun.configuration)
    end

    rake_tasks do
      load File.expand_path("../tasks/rubun.rake", __dir__)
    end
  end
end
