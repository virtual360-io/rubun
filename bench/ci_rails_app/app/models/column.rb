# frozen_string_literal: true

class Column < ApplicationRecord
  belongs_to :board
  has_many :items, -> { order(:position) }, dependent: :destroy

  validates :name, presence: true
  validates :position, numericality: { only_integer: true, greater_than_or_equal_to: 0 }

  def over_wip?(count)
    wip_limit.present? && count > wip_limit
  end
end
