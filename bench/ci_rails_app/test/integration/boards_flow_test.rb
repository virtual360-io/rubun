# frozen_string_literal: true

require "test_helper"

class BoardsFlowTest < ActionDispatch::IntegrationTest
  setup do
    @ws = Workspace.create!(name: "Flow WS", slug: "flow-ws-#{SecureRandom.hex(4)}")
    @board = Board.create!(workspace: @ws, name: "Flow Board", slug: "flow-#{SecureRandom.hex(4)}", description: "Kanban flow")
    @cols = %w[Backlog Doing Done].each_with_index.map { |n, i| @board.columns.create!(name: n, position: i, wip_limit: 4) }
    @items = 18.times.map do |i|
      it = @board.items.create!(
        column: @cols[i % 3],
        title: "Flow Card #{i}",
        body: "# Card #{i}\n\nDetails with **emphasis** and `snippet_#{i}`.",
        priority: Item::PRIORITIES[i % 4],
        tags: "alpha, beta-#{i % 3}",
        metadata: { "env" => "ci", "rank" => i },
        author_email: "alice@example.test",
        position: i
      )
      3.times { |j| it.comments.create!(author_email: "bob@example.test", body: "Note #{j} on #{i}", pinned: j == 0) } if i < 4
      it
    end
  end

  test "GET /up returns 200" do
    get "/up"
    assert_response :success
  end

  test "GET / renders dashboard with board summary and recent items" do
    get root_path
    assert_response :success
    assert_includes response.body, @board.name
    assert_includes response.body, "Flow Card 17"
  end

  test "GET /boards/:slug renders all columns, dynamic tag.article data attributes, and badges" do
    get board_path(@board)
    assert_response :success
    assert_includes response.body, @board.name
    assert_includes response.body, %(data-item-id="#{@items.first.id}")
    assert_includes response.body, %(data-priority="#{@items.first.priority}")
    assert_includes response.body, "Flow Card 17"
  end

  test "GET /boards/:slug/items/:id renders sanitized markdown, metadata, and comments" do
    item = @items.first
    get board_item_path(slug: @board.slug, id: item.id)
    assert_response :success
    assert_includes response.body, "<h2>Card 0</h2>"
    assert_includes response.body, "<strong>emphasis</strong>"
    assert_includes response.body, "Note 0 on 0"
    assert_includes response.body, "pinned"
  end

  test "GET /docs renders full synthetic API reference" do
    get docs_path
    assert_response :success
    assert_includes response.body, "Endpoints documented: 120"
    assert_includes response.body, "/api/v1/resources/120/entries/:id"
  end
end
