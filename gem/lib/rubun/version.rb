# frozen_string_literal: true

module Rubun
  VERSION = "0.4.53"
  DEFAULT_TOOLCHAIN_REPO = "virtual360-io/rubun"
  TOOLCHAIN_SHA256_BY_RUBY = {
    "4.0.10" => "014681936bb928ddb000397f5be1dac9c0ac511ada414d3fc3cd0a72b3ad17fe",
    "4.1.0" => "8a96cb998ed4cfd30ff4285942a6ff3ba5ddbb34a04b64099b6d61a59fbb0918"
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
