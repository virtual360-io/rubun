# frozen_string_literal: true

require "test_helper"
require "fileutils"

class StaticPagesTest < ActionDispatch::IntegrationTest
  setup do
    @slug = "site-#{SecureRandom.hex(4)}"
    @site_dir = Rails.root.join("storage", "sites", @slug)
    FileUtils.mkdir_p(@site_dir.join("docs"))
    File.write(@site_dir.join("index.html"), "<h1>Hello Static</h1>")
    File.write(@site_dir.join("docs", "index.html"), "<h1>Nested Docs</h1>")
    @site = PagesSite.create!(slug: @slug, title: "Test Site", token: "tok123", files_count: 2, total_bytes: 41, allowed_emails: [])
  end

  teardown do
    FileUtils.rm_rf(@site_dir)
  end

  test "serves root and nested static HTML pages" do
    get "/sites/#{@slug}"
    assert_response :success
    assert_includes response.body, "Hello Static"

    get "/sites/#{@slug}/docs"
    assert_response :success
    assert_includes response.body, "Nested Docs"
  end

  test "rejects path traversal and private sites with 404" do
    get "/sites/#{@slug}/../../Gemfile"
    assert_response :not_found

    @site.update!(allowed_emails: [ "only@example.test" ])
    get "/sites/#{@slug}"
    assert_response :not_found
  end
end
