# frozen_string_literal: true

class BoardsController < ApplicationController
  def show
    @board = Board.includes(:workspace).find_by!(slug: params[:slug])
    @columns = @board.columns.order(:position).to_a
    all_items = @board.items.order(:position, :id).to_a
    @metrics = BoardMetrics.new(@columns, all_items).summary
    @items_by_column = all_items.group_by(&:column_id)
    @tag_counts = @metrics[:top_tags].to_h
  end
end
