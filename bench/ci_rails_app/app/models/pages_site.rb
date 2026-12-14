# frozen_string_literal: true

class PagesSite < ApplicationRecord
  validates :slug, presence: true, uniqueness: true, format: { with: /\A[a-z0-9-]+\z/ }
  validates :title, presence: true
  validates :token, presence: true

  def public_access?
    allowed_emails.blank?
  end

  def resolve_file(root_dir, raw_path)
    rel = raw_path.to_s.sub(%r{\A/+}, "").sub(%r{/+\z}, "")
    rel = "index.html" if rel.empty?
    rel = "#{rel}/index.html" unless rel.include?(".")
    return nil if rel.include?("..") || rel.include?("\0")

    base = File.expand_path(File.join(root_dir, slug))
    candidate = File.expand_path(File.join(base, rel))
    return nil unless candidate.start_with?("#{base}/") && File.file?(candidate)

    candidate
  end
end
