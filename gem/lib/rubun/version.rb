# frozen_string_literal: true

module Rubun
  VERSION = "0.4.54"
  DEFAULT_TOOLCHAIN_REPO = "virtual360-io/rubun"
  TOOLCHAIN_SHA256_BY_RUBY = {
    "4.0.10" => "b6fd7b248f538784d5bea5b032146fd555ecb47c48a785b21d53726051752434",
    "4.1.0" => "79d0f34a8d5baacae09c495d4a3fb83d84c824adeb4f3fc084a1c1040952076f"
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
