# frozen_string_literal: true

require "digest"

class ApiKey < ApplicationRecord
  validates :name, presence: true
  validates :token_digest, presence: true, uniqueness: true
  validates :owner_email, presence: true

  def self.digest(raw_token)
    Digest::SHA256.hexdigest(raw_token.to_s)
  end

  def self.issue!(name:, owner_email:, raw_token: nil)
    token = raw_token.presence || "tp_#{SecureRandom.urlsafe_base64(24)}"
    rec = create!(name: name, owner_email: owner_email, token_digest: digest(token))
    [ rec, token ]
  end

  def self.authenticate(raw_token)
    return nil if raw_token.blank?

    expected = digest(raw_token)
    record = find_by(token_digest: expected)
    return nil unless record && ActiveSupport::SecurityUtils.secure_compare(record.token_digest, expected)

    record
  end
end
