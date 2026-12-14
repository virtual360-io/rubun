# frozen_string_literal: true

require "rails/generators"

module Rubun
  module Generators
    class InstallGenerator < ::Rails::Generators::Base
      source_root File.expand_path("templates", __dir__)

      desc "Creates config/initializers/rubun.rb and updates .gitignore for rubun AOT builds."

      class_option :server,
                   type: :boolean,
                   default: false,
                   desc: "Enable rubun AOT in server environments as well (default: false — tests only)"

      class_option :yjit_in_tests,
                   type: :boolean,
                   default: false,
                   desc: "Enable YJIT while running tests (default: false)"

      def create_initializer
        template "initializer.rb.tt", "config/initializers/rubun.rb"
      end

      def update_gitignore
        gitignore = File.join(destination_root, ".gitignore")
        entries = [
          "# Rubun AOT compiled native libraries & local build cache",
          "/rubun/*.so",
          "/rubun/*.bundle",
          "/rubun/*.dylib",
          "/.rubun/"
        ].join("\n")

        if File.exist?(gitignore)
          content = File.read(gitignore)
          return if content.include?("/rubun/*.so")

          append_to_file ".gitignore", "\n#{entries}\n"
        else
          create_file ".gitignore", "#{entries}\n"
        end
      end

      def show_post_install_message
        say ""
        say "rubun installed!", :green
        say "  - Tests AOT:     enabled (default)"
        say "  - Server AOT:    #{options[:server] ? 'enabled' : 'disabled (default — set config.server = true to enable)'}"
        say "  - YJIT in tests: #{options[:yjit_in_tests] ? 'enabled' : 'disabled (default — set config.yjit_in_tests = true to enable)'}"
        say ""
        say "Next steps:"
        say "  1. bundle exec rake rubun:install   # download/locate rubun-rs toolchain"
        say "  2. bundle exec rake rubun:build     # compile AOT library (-O 3 + incremental cache)"
        say "  3. bundle exec rubun test           # run tests with rubun AOT"
      end
    end
  end
end
