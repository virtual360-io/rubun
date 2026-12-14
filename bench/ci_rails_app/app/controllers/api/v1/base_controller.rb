# frozen_string_literal: true

module Api
  module V1
    class BaseController < ActionController::API
      before_action :authenticate_api_key!

      private

      def authenticate_api_key!
        header = request.headers["Authorization"].to_s
        token = header.delete_prefix("Bearer ").strip if header.start_with?("Bearer ")
        @current_api_key = ApiKey.authenticate(token)
        render json: { error: "unauthorized" }, status: :unauthorized unless @current_api_key
      end
    end
  end
end
