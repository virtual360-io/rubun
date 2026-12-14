# frozen_string_literal: true

require_relative "rubun/version"
require_relative "rubun/configuration"
require_relative "rubun/activator"
require_relative "rubun/toolchain"
require_relative "rubun/builder"

module Rubun
  autoload :GemAnalyzer, File.expand_path("rubun/gem_analyzer", __dir__)

  class << self
    attr_accessor :last_activation

    def configuration
      @configuration ||= Configuration.new
    end

    def configure
      yield(configuration) if block_given?
      configuration
    end

    def reset_configuration!
      @configuration = Configuration.new
      @last_activation = nil
    end

    def active?
      !!(last_activation && last_activation[:active])
    end

    def activate!(app = nil)
      self.last_activation = Activator.activate!(app, config: configuration)
    end
  end
end

require_relative "rubun/railtie" if defined?(Rails::Railtie)
