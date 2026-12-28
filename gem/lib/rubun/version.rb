# frozen_string_literal: true

module Rubun
  VERSION = "0.4.58"
  DEFAULT_TOOLCHAIN_REPO = "virtual360-io/rubun"
  TOOLCHAIN_SHA256_BY_RUBY = {
    "4.0.10" => "b18be20bfe062de45beef7e5d7713db812c366013824ffa34e098c566f4a7c8d",
    "4.1.0" => "02695f3c98a8d6b5a2d9622abfcc5213e7e281a2c27e7f01349d0195b4f78f58"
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
