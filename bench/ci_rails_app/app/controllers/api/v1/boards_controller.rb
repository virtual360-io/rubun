# frozen_string_literal: true

module Api
  module V1
    class BoardsController < BaseController
      def show
        board = Board.includes(:columns).find_by!(slug: params[:slug])
        render json: board.to_api_hash(include_items: true)
      end
    end
  end
end
