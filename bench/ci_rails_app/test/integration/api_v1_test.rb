# frozen_string_literal: true

require "test_helper"

class ApiV1Test < ActionDispatch::IntegrationTest
  setup do
    @ws = Workspace.create!(name: "API WS", slug: "api-ws-#{SecureRandom.hex(4)}")
    @board = Board.create!(workspace: @ws, name: "API Board", slug: "api-#{SecureRandom.hex(4)}")
    @col = @board.columns.create!(name: "Backlog", position: 0)
    @item = @board.items.create!(
      column: @col,
      title: "API Item",
      body: "Initial body",
      priority: "normal",
      tags: "api, json",
      metadata: { "version" => 1 },
      author_email: "api@example.test"
    )
    @item.comments.create!(author_email: "rev@example.test", body: "Looks good")
    _, @raw_token = ApiKey.issue!(name: "test-key", owner_email: "api@example.test")
    @auth = { "Authorization" => "Bearer #{@raw_token}", "Accept" => "application/json" }
  end

  test "rejects missing or invalid bearer token with 401" do
    get "/api/v1/boards/#{@board.slug}"
    assert_response :unauthorized

    get "/api/v1/boards/#{@board.slug}", headers: { "Authorization" => "Bearer wrong" }
    assert_response :unauthorized
  end

  test "GET /api/v1/boards/:slug returns board JSON with nested columns and items" do
    get "/api/v1/boards/#{@board.slug}", headers: @auth
    assert_response :success
    json = JSON.parse(response.body)
    assert_equal @board.slug, json["slug"]
    assert_equal 1, json["columns"].size
    assert_equal "API Item", json["columns"].first["items"].first["title"]
  end

  test "GET /api/v1/items/:id returns item details and comments" do
    get "/api/v1/items/#{@item.id}", headers: @auth
    assert_response :success
    json = JSON.parse(response.body)
    assert_equal @item.id, json["id"]
    assert_equal 1, json["comments"].size
    assert_equal "Looks good", json["comments"].first["body"]
  end

  test "PATCH /api/v1/items/:id updates item and persists changes" do
    patch "/api/v1/items/#{@item.id}",
          params: { item: { title: "Updated API Item", priority: "urgent", tags: "api, fast" } },
          headers: @auth,
          as: :json
    assert_response :success
    json = JSON.parse(response.body)
    assert_equal "Updated API Item", json["title"]
    assert_equal "urgent", json["priority"]
    assert_equal %w[api fast], json["tags"]
    assert_equal "Updated API Item", @item.reload.title
  end
end
