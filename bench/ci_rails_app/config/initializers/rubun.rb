# frozen_string_literal: true

Rails.application.config.after_initialize do
  next if ENV["RUBUN_DISABLE"] == "1"

  aot_path = ENV["RUBUN_AOT_PATH"].presence
  if aot_path.blank? || !File.file?(aot_path)
    raise "RUBUN_AOT_PATH missing or unreadable: #{aot_path.inspect}" if ENV["RUBUN_REQUIRED"] == "1"
    next
  end

  Object.const_set(:Rubun, Module.new) unless defined?(::Rubun)
  ::Rubun.const_set(:APP_DIR, Rails.root.to_s) unless ::Rubun.const_defined?(:APP_DIR, false)

  ActionController::Base if defined?(ActionController::Base)
  ActionController::API if defined?(ActionController::API)
  ActionView::Base if defined?(ActionView::Base)
  ActiveRecord::Base if defined?(ActiveRecord::Base)

  require aot_path
  patched = ::Rubun.activate_aot!

  if ENV["RUBUN_REQUIRED"] == "1" && Rails.application.config.eager_load && patched.to_i <= 0
    raise "Rubun AOT patched 0 methods from #{aot_path}"
  end

  yjit_on = defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?
  $stderr.puts "rubun.aot active=true patched=#{patched} yjit=#{yjit_on} path=#{aot_path}"
end
