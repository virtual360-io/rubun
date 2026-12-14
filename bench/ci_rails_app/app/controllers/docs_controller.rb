# frozen_string_literal: true

class DocsController < ApplicationController
  SECTIONS = (1..120).map do |idx|
    {
      id: "endpoint-#{idx}",
      method: %w[GET POST PATCH DELETE][idx % 4],
      path: "/api/v1/resources/#{idx}/entries/:id",
      summary: "Synthetic API endpoint ##{idx} for ERB output buffer & escaping stress benchmark",
      description: "Returns structured JSON payloads with pagination, filtering, etag validation, and deterministic timestamps for resource group #{idx}.",
      params: [
        { name: "page", type: "integer", required: false, desc: "Page index starting at 1 (default: 1)." },
        { name: "per_page", type: "integer", required: false, desc: "Items per page between 1 and 100 (default: 20)." },
        { name: "q", type: "string", required: false, desc: "Case-insensitive search query across title, tags & body." },
        { name: "status", type: "string", required: true, desc: "Workflow state filter (<open|in_progress|done>)." }
      ],
      example_json: %({"id":#{idx},"status":"ok","items":[{"key":"res-#{idx}","tags":["perf","ci","aot"],"score":#{idx * 7}}]})
    }.freeze
  end.freeze

  def show
    @sections = SECTIONS
    @generated_at = Time.current
  end
end
