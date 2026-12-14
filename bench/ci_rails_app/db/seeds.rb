# frozen_string_literal: true

require "fileutils"

BENCH_RAW_TOKEN = "tp_bench_token_0123456789abcdef"

ws = Workspace.find_or_create_by!(slug: "core-eng") do |w|
  w.name = "Core Engineering"
  w.settings = { timezone: "UTC", default_wip: 12 }
end

boards_spec = [
  [ "bench-board", "Benchmark Board", "Primary 50-item synthetic board for CI regression gating." ],
  [ "platform-ops", "Platform Operations", "Infrastructure tracking board." ],
  [ "release-train", "Release Train", "Weekly delivery milestones." ]
]

boards = boards_spec.each_with_index.map do |(slug, name, desc), idx|
  Board.find_or_create_by!(slug: slug) do |b|
    b.workspace = ws
    b.name = name
    b.description = desc
    b.position = idx
  end
end

bench_board = boards.first
col_names = [ [ "Backlog", nil ], [ "Ready", 15 ], [ "In Progress", 8 ], [ "Review", 6 ], [ "Done", nil ] ]
cols = col_names.each_with_index.map do |(nm, wip), idx|
  bench_board.columns.find_or_create_by!(name: nm) do |c|
    c.position = idx
    c.wip_limit = wip
  end
end

priorities = Item::PRIORITIES
tag_sets = [ "backend, perf", "frontend, ui", "infra, sqlite", "api, security, perf", "compiler, aot" ]

base_time = Time.utc(2026, 12, 1, 12, 0, 0)

if bench_board.items.count < 50
  (50 - bench_board.items.count).times do |i|
    col = cols[i % cols.size]
    item_ts = base_time - (i * 3600)
    item = bench_board.items.create!(
      column: col,
      title: "Synthetic Task ##{i + 1}: Optimize pipeline stage #{(i % 7) + 1}",
      body: <<~MD,
        # Overview for Task #{i + 1}

        Benchmark payload with **bold text**, `inline_code_#{i}`, and a [reference link](https://example.com/tasks/#{i + 1}).

        ## Acceptance Criteria
        - Preserve exact HTTP status & byte parity across all routes
        - Keep median CPU time per request within budget
        - Verify `SQLite` query counts stay bounded
      MD
      priority: priorities[i % priorities.size],
      tags: tag_sets[i % tag_sets.size],
      metadata: { "sprint" => "2026-W#{(i % 10) + 40}", "estimate" => (i % 5) + 1, "component" => "stage-#{i % 4}" },
      author_email: "dev#{(i % 6) + 1}@example.test",
      position: i,
      moved_at: item_ts,
      created_at: item_ts,
      updated_at: item_ts
    )
    comment_n = i == 0 ? 15 : (i < 10 ? 4 : 0)
    comment_n.times do |j|
      cts = base_time - ((j + 1) * 7200)
      item.comments.create!(
        author_email: "reviewer#{(j % 4) + 1}@example.test",
        body: "Review note ##{j + 1} for task #{i + 1}: checked **benchmarks**, `p50`/`p95`, and memory footprint.",
        pinned: j == 0,
        created_at: cts,
        updated_at: cts
      )
    end
  end
end

# Static demo site
sites_root = Rails.root.join("storage", "sites", "demo")
FileUtils.mkdir_p(sites_root.join("docs"))
index_html = "<!doctype html><html><head><title>Demo</title></head><body><h1>Demo Static Page</h1><p>Synthetic static page for benchmark parity.</p></body></html>\n"
docs_html = "<!doctype html><html><head><title>Demo Docs</title></head><body><h1>Demo Docs</h1>" +
            ("<p>Documentation paragraph line for static streaming benchmark testing.</p>\n" * 40) +
            "</body></html>\n"
File.write(sites_root.join("index.html"), index_html)
File.write(sites_root.join("docs", "index.html"), docs_html)

PagesSite.find_or_create_by!(slug: "demo") do |s|
  s.title = "Demo Static Site"
  s.token = "site_demo_token_0123456789"
  s.files_count = 2
  s.total_bytes = index_html.bytesize + docs_html.bytesize
  s.allowed_emails = []
  s.deployed_at = Time.current
end

unless ApiKey.authenticate(BENCH_RAW_TOKEN)
  ApiKey.issue!(name: "ci-bench-key", owner_email: "ci@example.test", raw_token: BENCH_RAW_TOKEN)
end
