# frozen_string_literal: true

class Board < ApplicationRecord
  belongs_to :workspace
  has_many :columns, -> { order(:position) }, dependent: :destroy
  has_many :items, dependent: :destroy

  validates :name, presence: true
  validates :slug, presence: true, uniqueness: true, format: { with: /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/ }

  def to_param
    slug
  end

  def to_api_hash(include_items: true)
    cols = columns.to_a
    payload = {
      id: id,
      name: name,
      slug: slug,
      description: description,
      items_count: items_count,
      columns: cols.map { |c| { id: c.id, name: c.name, position: c.position, wip_limit: c.wip_limit } },
      updated_at: updated_at&.iso8601
    }
    if include_items
      all_items = items.includes(:column).order(:position).to_a
      grouped = all_items.group_by(&:column_id)
      payload[:metrics] = BoardMetrics.new(cols, all_items).summary
      payload[:columns].each do |col_h|
        col_items = grouped[col_h[:id]] || []
        col_h[:items] = col_items.map(&:to_summary_hash)
      end
    end
    payload
  end
end
