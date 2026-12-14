# frozen_string_literal: true

require_relative "gem/lib/rubun/version"

Gem::Specification.new do |spec|
  spec.name = "rubun"
  spec.version = Rubun::VERSION
  spec.authors = ["V360 Engineering"]
  spec.email = ["engineering@v360.io"]

  spec.summary = "Drop-in Rails integration for the rubun AOT Ruby + ERB compiler"
  spec.description = <<~DESC
    Integrates the rubun AOT compiler (Rust + C runtime on CRuby 4.0) into Rails
    applications with a single Gemfile entry. Active in tests by default, opt-in
    for server processes, and configurable YJIT control in tests (disabled by default).
  DESC
  spec.homepage = "https://github.com/virtual360-io/rubun"
  spec.required_ruby_version = ">= 4.0.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage

  spec.files = Dir.glob(
    [
      "gem/lib/**/*",
      "gem/exe/*",
      "gem/README.md"
    ]
  ).select { |f| File.file?(f) }

  spec.require_paths = ["gem/lib"]
  spec.bindir = "gem/exe"
  spec.executables = ["rubun"]
end
