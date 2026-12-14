# frozen_string_literal: true

require "test_helper"

class ItemTest < ActiveSupport::TestCase
  setup do
    @ws = Workspace.create!(name: "Test WS", slug: "ws-#{SecureRandom.hex(4)}")
    @board = Board.create!(workspace: @ws, name: "Board", slug: "b-#{SecureRandom.hex(4)}")
    @col = @board.columns.create!(name: "Todo", position: 0, wip_limit: 5)
  end

  test "validates title, priority, and author_email" do
    item = @board.items.new(column: @col, title: "", priority: "invalid", author_email: "")
    assert_not item.valid?
    assert_includes item.errors[:title], "can't be blank"
    assert_includes item.errors[:priority], "is not included in the list"
    assert_includes item.errors[:author_email], "can't be blank"
  end

  test "formats markdown body, excerpt, and tag_list deterministically" do
    item = @board.items.create!(
      column: @col,
      title: "Format test",
      body: "# Heading\n\nParagraph with **bold** and `code` and [link](https://example.com).\n\n- bullet one\n- bullet two",
      priority: "high",
      tags: " Perf, Backend , perf, API ",
      author_email: "dev@example.test"
    )
    assert_equal %w[perf backend api], item.tag_list
    assert_includes item.body_html, "<h2>Heading</h2>"
    assert_includes item.body_html, "<strong>bold</strong>"
    assert_includes item.body_html, "<code>code</code>"
    assert_includes item.body_html, "<li>bullet one</li>"
    assert_operator item.excerpt.length, :<=, Item::DEFAULT_EXCERPT_LEN
  end

  test "stub_const invalidates RubunConstCache on Item::DEFAULT_EXCERPT_LEN" do
    item = @board.items.create!(
      column: @col,
      title: "Stub const test",
      body: "A" * 200,
      priority: "normal",
      author_email: "dev@example.test"
    )
    assert_equal 120, item.excerpt.length
    stub_const(Item, :DEFAULT_EXCERPT_LEN, 25) do
      assert_equal 25, item.excerpt.length
    end
    assert_equal 120, item.excerpt.length
  end

  test "callsite_marker uses canonical __FILE__ matching caller_locations" do
    helper = Object.new.extend(BoardHelper)
    # Called from test/, not app/, so callsite_marker should not match app/helpers/board_helper.rb itself
    assert_nil helper.callsite_marker
  end

  test "high_priority scope and counter_cache on comments" do
    10.times do |i|
      it = @board.items.create!(
        column: @col,
        title: "Item #{i}",
        body: "Body #{i}",
        priority: Item::PRIORITIES[i % 4],
        author_email: "dev@example.test",
        position: i
      )
      2.times { |j| it.comments.create!(author_email: "c@example.test", body: "Comment #{j}") }
      assert_equal 2, it.reload.comments_count
    end
    assert_equal 4, @board.items.high_priority.count
    assert_equal 10, @board.reload.items_count
  end
end
