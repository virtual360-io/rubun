# frozen_string_literal: true

module Api
  module V1
    class ItemsController < BaseController
      def show
        item = Item.includes(:board, :comments).find(params[:id])
        render json: item.to_detail_hash
      end

      def update
        item = Item.find(params[:id])
        permitted = params.expect(item: [ :title, :body, :priority, :tags ])
        if item.update(permitted)
          render json: item.to_summary_hash
        else
          render json: { errors: item.errors.full_messages }, status: :unprocessable_entity
        end
      end
    end
  end
end
