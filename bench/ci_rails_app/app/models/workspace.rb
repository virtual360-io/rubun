# frozen_string_literal: true

class Workspace < ApplicationRecord
  has_many :boards, dependent: :destroy

  validates :name, presence: true
  validates :slug, presence: true, uniqueness: true, format: { with: /\A[a-z0-9-]+\z/ }

  scope :active, -> { where(active: true) }
end
