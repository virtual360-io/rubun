# frozen_string_literal: true

class ItemsController < ApplicationController
  def show
    @board = Board.find_by!(slug: params[:slug])
    @item = @board.items.includes(:column, :comments).find(params[:id])
    @comments = @item.comments.order(:created_at, :id).to_a
    @sibling_items = @board.items.where(column_id: @item.column_id).order(:position).limit(8)
  end
end
