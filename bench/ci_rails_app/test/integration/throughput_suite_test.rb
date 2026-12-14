# frozen_string_literal: true

require "test_helper"

class ThroughputSuiteTest < ActionDispatch::IntegrationTest
  setup do
    @ws = Workspace.create!(name: "Perf WS", slug: "perf-ws-#{SecureRandom.hex(4)}")
    @board = Board.create!(workspace: @ws, name: "Perf Board", slug: "perf-#{SecureRandom.hex(4)}")
    @cols = %w[Todo Doing Review Done].each_with_index.map { |n, i| @board.columns.create!(name: n, position: i) }
    @items = 20.times.map do |i|
      it = @board.items.create!(
        column: @cols[i % 4],
        title: "Perf Item #{i}",
        body: "# Title #{i}\n\nParagraph **#{i}** with `code_#{i}`.\n\n- a\n- b",
        priority: Item::PRIORITIES[i % 4],
        tags: "perf, tag-#{i % 5}",
        author_email: "perf@example.test",
        position: i
      )
      it.comments.create!(author_email: "rev@example.test", body: "Comment on #{i}") if i < 6
      it
    end
    _, @raw_token = ApiKey.issue!(name: "perf-key", owner_email: "perf@example.test")
    @auth = { "Authorization" => "Bearer #{@raw_token}", "Accept" => "application/json" }
  end

  10.times do |round|
    test "repeated board and item HTML+JSON flow round #{round}" do
      get root_path
      assert_response :success
      get board_path(@board)
      assert_response :success
      item = @items[round % @items.size]
      get board_item_path(slug: @board.slug, id: item.id)
      assert_response :success
      get "/api/v1/boards/#{@board.slug}", headers: @auth
      assert_response :success
      get "/api/v1/items/#{item.id}", headers: @auth
      assert_response :success
      patch "/api/v1/items/#{item.id}",
            params: { item: { title: "Perf Item #{round} updated" } },
            headers: @auth,
            as: :json
      assert_response :success
    end
  end
end
