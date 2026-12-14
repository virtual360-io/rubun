# frozen_string_literal: true

require_relative "../../lib/text_formatter"

class Comment < ApplicationRecord
  belongs_to :item, counter_cache: true

  validates :author_email, presence: true
  validates :body, presence: true

  def body_html
    TextFormatter.to_html(body)
  end

  def to_api_hash
    {
      id: id,
      author_email: author_email,
      body: body,
      pinned: pinned,
      created_at: created_at&.iso8601
    }
  end
end
