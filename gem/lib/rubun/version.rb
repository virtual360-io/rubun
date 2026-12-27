# frozen_string_literal: true

module Rubun
  VERSION = "0.4.57"
  DEFAULT_TOOLCHAIN_REPO = "virtual360-io/rubun"
  TOOLCHAIN_SHA256_BY_RUBY = {
    "4.0.10" => "feb0af820726a9fdc77bba317f9b5a345fcb096bb45cae668d5721aa2cb12198",
    "4.1.0" => "17a09ab4a405eb40859a4ac3e13d08da178e7ce44fe0555374fa2e9cf25ced79"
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
