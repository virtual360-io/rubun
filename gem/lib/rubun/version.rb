# frozen_string_literal: true

module Rubun
  VERSION = "0.4.55"
  DEFAULT_TOOLCHAIN_REPO = "virtual360-io/rubun"
  TOOLCHAIN_SHA256_BY_RUBY = {
    "4.0.10" => "29f36dea9acf7d3aec9471f1cd9f559720e4aea6ba60722d1b6b75dee0f799e6",
    "4.1.0" => "5ca089a581165e9f1eb714ee8895ec417bfff964c66df0feeb5c8b6c05eb54d8"
  }.freeze

  def self.default_toolchain_for(ruby_version = RUBY_VERSION)
    {
      tag: "v#{VERSION}-ruby#{ruby_version}",
      asset: "rubun-linux-amd64-ruby#{ruby_version}.tar.gz",
      sha256: TOOLCHAIN_SHA256_BY_RUBY.fetch(ruby_version, "")
    }
  end

  _default_toolchain = default_toolchain_for(RUBY_VERSION)
  DEFAULT_TOOLCHAIN_TAG = _default_toolchain[:tag].freeze
  DEFAULT_TOOLCHAIN_ASSET = _default_toolchain[:asset].freeze
  DEFAULT_TOOLCHAIN_SHA256 = _default_toolchain[:sha256].freeze
end
