# frozen_string_literal: true

class HomeController < ApplicationController
  def index
    @workspaces = Workspace.active.includes(:boards).order(:id)
    @boards = Board.includes(:columns).order(:position, :id)
    @recent_items = Item.includes(:board, :column).recent_first.limit(12)
    @total_items = Item.count
    @total_comments = Comment.count
    @sites = PagesSite.order(:slug)
  end
end
