# frozen_string_literal: true

require_relative "../../lib/text_formatter"

class Item < ApplicationRecord
  PRIORITIES = %w[low normal high urgent].freeze
  DEFAULT_EXCERPT_LEN = 120

  belongs_to :board, counter_cache: true
  belongs_to :column
  has_many :comments, -> { order(:created_at) }, dependent: :destroy

  before_validation :ensure_moved_at
  validates :title, presence: true, length: { maximum: 180 }
  validates :priority, inclusion: { in: PRIORITIES }
  validates :author_email, presence: true

  scope :high_priority, -> { where(priority: %w[high urgent]) }
  scope :recent_first, -> { order(updated_at: :desc, id: :desc) }

  def tag_list
    TextFormatter.parse_tags(tags)
  end

  def excerpt
    TextFormatter.excerpt(body, limit: DEFAULT_EXCERPT_LEN)
  end

  def body_html
    TextFormatter.to_html(body)
  end

  def priority_rank
    PRIORITIES.index(priority) || 1
  end

  def to_summary_hash
    {
      id: id,
      column_id: column_id,
      title: title,
      priority: priority,
      tags: tag_list,
      author_email: author_email,
      comments_count: comments_count,
      excerpt: excerpt,
      moved_at: moved_at&.iso8601,
      updated_at: updated_at&.iso8601
    }
  end

  def to_detail_hash
    to_summary_hash.merge(
      board_slug: board.slug,
      body: body,
      metadata: metadata,
      comments: comments.map(&:to_api_hash)
    )
  end

  private

  def ensure_moved_at
    self.moved_at ||= Time.current
  end
end
