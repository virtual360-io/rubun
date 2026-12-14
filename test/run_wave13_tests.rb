#!/usr/bin/env ruby
# frozen_string_literal: true

# Regression suite for Wave 13 accelerators:
#   1. SQLite3Adapter#perform_query prepared SELECT metadata & Result cache
#   2. ActiveRecord::Querying#_load_from_sql single-loop C batch hydrator
#   3. ActiveModel::LazyAttributeSet#fetch_value C attribute reader + String dup safety
#   4. ActiveRecord::Encryption::Encryptor#decrypt bounded C LRU cache
#   5. Commonmarker.to_html bounded C LRU cache
#   6. ActionView::Helpers::RenderingHelper#render direct AOT partial fastpath
#   7. SafeListSanitizer bounded C LRU cache + GC compaction safety

require "fileutils"
require "tmpdir"
require "stringio"
require "json"

ROOT = File.expand_path("..", __dir__)
RUBUN_RS = File.join(ROOT, "rust", "target", "release", "rubun-rs")
abort "Missing #{RUBUN_RS}" unless File.executable?(RUBUN_RS)

TMP_DIR = File.realpath(Dir.mktmpdir("rubun_w13_test"))
at_exit { FileUtils.rm_rf(TMP_DIR) }

# Create tiny dummy Rails view dir with 3 ERB partials (plain, strict_locals, yield)
VIEWS_DIR = File.join(TMP_DIR, "app", "views", "w13")
FileUtils.mkdir_p(VIEWS_DIR)
File.write(File.join(VIEWS_DIR, "_badge.html.erb"), "<span class=\"badge\"><%= label %></span>")
File.write(File.join(VIEWS_DIR, "_strict_badge.html.erb"), "<%# locals: (label:, count: 1) %><b class=\"sb\"><%= label %>:<%= count %></b>")
File.write(File.join(VIEWS_DIR, "_box.html.erb"), "<div class=\"box\"><%= yield %></div>")
File.write(File.join(VIEWS_DIR, "page.html.erb"), "<main><% labels.each do |l| %><%= render \"badge\", label: l %><% end %><% cap = capture do %><%= render \"badge\", label: \"CAP\" %><% end %><aside><%= cap %></aside></main>")
File.write(File.join(VIEWS_DIR, "with_cf.html.erb"), "<% content_for :title, title %><% content_for :head do %><meta name=\"k\" content=\"<%= meta %>\"><% end %><article><%= render \"badge\", label: body %></article>")
File.write(File.join(VIEWS_DIR, "boom.html.erb"), "<p><%= raise RuntimeError, 'inner_boom' %></p>")

LAYOUTS_DIR = File.join(TMP_DIR, "app", "views", "layouts")
FileUtils.mkdir_p(LAYOUTS_DIR)
File.write(File.join(LAYOUTS_DIR, "w13_direct.html.erb"), "<!DOCTYPE html><html><head><title><%= content_for(:title) || 'Def' %></title><%= yield :head %></head><body><%= yield %></body></html>")
File.write(File.join(LAYOUTS_DIR, "w13_var_yield.html.erb"), "<div class=\"vy\"><% saved = yield %><%= saved %>|<%= saved.bytesize %></div>")
File.write(File.join(LAYOUTS_DIR, "w13_cf_layout.html.erb"), "<div class=\"cfl\"><%= content_for?(:layout) ? 'YES' : 'NO' %>:<%= yield %></div>")
File.write(File.join(LAYOUTS_DIR, "w13_boom.html.erb"), "<div><%= raise RuntimeError, 'layout_boom' %><%= yield %></div>")

DUMMY_RB = File.join(TMP_DIR, "app", "w13_dummy.rb")
File.write(DUMMY_RB, "module W13Dummy; def self.ping; :pong; end; end\n")

BUNDLE_PATH = File.join(TMP_DIR, "w13_test_aot.bundle")
ok = system(
  RUBUN_RS, "compile", "--patch-bundle",
  "--rails-app-dir", TMP_DIR,
  "--bundle-name", "w13_test_aot",
  DUMMY_RB, "-o", BUNDLE_PATH,
  out: File::NULL, err: File::NULL
)
abort "Failed to compile Wave 13 test bundle" unless ok

require BUNDLE_PATH
Rubun.activate_aot!

require "rails"
require "active_support/all"
require "active_record"
require "action_view"
require "rails-html-sanitizer"
require "commonmarker"

$pass = 0
$fail = 0

def assert_eq(name, expected, actual)
  if expected == actual
    $pass += 1
  else
    $fail += 1
    warn "FAIL [#{name}]: expected #{expected.inspect} (#{expected.class}), got #{actual.inspect} (#{actual.class})"
  end
end

def assert_true(name, cond)
  if cond
    $pass += 1
  else
    $fail += 1
    warn "FAIL [#{name}]: expected truthy, got #{cond.inspect}"
  end
end

# ----------------------------------------------------------------------------
# 1, 2, 3. SQLite3Adapter#perform_query + _load_from_sql + LazyAttributeSet
# ----------------------------------------------------------------------------
ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: ":memory:")
ActiveRecord::Encryption.configure(
  primary_key: "0" * 32,
  deterministic_key: "1" * 32,
  key_derivation_salt: "2" * 32
)

ActiveRecord::Schema.define do
  self.verbose = false
  create_table :w13_items do |t|
    t.string :title
    t.text :body
    t.integer :position
    t.float :score
    t.boolean :active
    t.date :due_on
    t.json :meta
    t.string :norm_code
    t.string :secret_note
    t.timestamps
  end

  create_table :w13_animals do |t|
    t.string :type
    t.string :name
  end

  create_table :w13_cb_records do |t|
    t.string :name
  end
end

class W13Item < ActiveRecord::Base
  normalizes :norm_code, with: ->(v) { v.strip.upcase }
  encrypts :secret_note
end

class W13Animal < ActiveRecord::Base; end
class W13Dog < W13Animal; end
class W13Cat < W13Animal; end

class W13CbRecord < ActiveRecord::Base
  cattr_accessor :events, default: []
  after_find { W13CbRecord.events << [:find, id] }
  after_initialize { W13CbRecord.events << [:init, id] }
end

class W13DynamicCb < ActiveRecord::Base
  self.table_name = "w13_cb_records"
end

50.times do |i|
  W13Item.create!(
    title: "Item #{i}",
    body: "Body text #{i}",
    position: i * 10,
    score: i + 0.5,
    active: i.even?,
    due_on: Date.new(2026, 12, 1) + i,
    meta: { "k" => i, "nested" => [1, 2] },
    norm_code: "  ab#{i}  ",
    secret_note: "secret-#{i}"
  )
end
W13Dog.create!(name: "Rex")
W13Cat.create!(name: "Mimi")
W13CbRecord.create!(name: "cb1")

# Verify 1st & repeated queries (prepared SELECT cold -> warm cache + batch hydration)
3.times do |iter|
  items = W13Item.where("position >= ?", 0).order(:id).to_a
  assert_eq("ar:count_#{iter}", 50, items.size)
  first = items.first
  last = items.last
  assert_eq("ar:title_#{iter}", "Item 0", first.title)
  assert_eq("ar:body_#{iter}", "Body text 49", last.body)
  assert_eq("ar:position_#{iter}", 490, last.position)
  assert_eq("ar:score_#{iter}", 49.5, last.score)
  assert_eq("ar:active_true_#{iter}", true, first.active)
  assert_eq("ar:active_false_#{iter}", false, items[1].active)
  assert_eq("ar:due_on_#{iter}", Date.new(2026, 12, 1), first.due_on)
  assert_eq("ar:meta_#{iter}", { "k" => 0, "nested" => [1, 2] }, first.meta)
  assert_eq("ar:norm_#{iter}", "AB0", first.norm_code)
  assert_eq("ar:secret_#{iter}", "secret-0", first.secret_note)
  assert_eq("ar:new_record_#{iter}", false, first.new_record?)
  assert_eq("ar:persisted_#{iter}", true, first.persisted?)
  assert_eq("ar:changed_#{iter}", false, first.changed?)
  assert_true("ar:created_at_#{iter}", first.created_at.is_a?(Time))
end

# Empty result set
assert_eq("ar:empty", [], W13Item.where(position: -999).to_a)

# String dup safety for Dirty tracking (mutating fetched String must NOT mutate raw DB value!)
rec = W13Item.first
orig_title = rec.title
rec.title << " MUTATED"
assert_eq("las:dirty_after_mut", "Item 0", rec.title_in_database)
rec.title = "Fresh Title"
assert_eq("las:write_override", "Fresh Title", rec.title)
assert_true("las:changed_after_write", rec.title_changed?)

# Nil attributes across all types
nil_item = W13Item.create!(title: nil, body: nil, position: nil, score: nil, active: nil, due_on: nil, meta: nil, norm_code: nil, secret_note: nil)
reloaded_nil = W13Item.find(nil_item.id)
assert_eq("las:nil_title", nil, reloaded_nil.title)
assert_eq("las:nil_body", nil, reloaded_nil.body)
assert_eq("las:nil_pos", nil, reloaded_nil.position)
assert_eq("las:nil_score", nil, reloaded_nil.score)
assert_eq("las:nil_active", nil, reloaded_nil.active)
assert_eq("las:nil_due", nil, reloaded_nil.due_on)
assert_eq("las:nil_meta", nil, reloaded_nil.meta)
assert_eq("las:nil_secret", nil, reloaded_nil.secret_note)

# Extra aliased SQL column (additional_types)
extra = W13Item.select("w13_items.*, (position * 2) AS doubled_pos").where(id: W13Item.first.id).first
assert_eq("ar:extra_col", 0, extra.doubled_pos)
extra2 = W13Item.select("w13_items.*, (position * 2) AS doubled_pos").where(position: 30).first
assert_eq("ar:extra_col_2", 60, extra2.doubled_pos)

# STI model instantiates exact subclasses
animals = W13Animal.order(:id).to_a
assert_eq("ar:sti_classes", [W13Dog, W13Cat], animals.map(&:class))
assert_eq("ar:sti_names", ["Rex", "Mimi"], animals.map(&:name))

# Model with after_find / after_initialize callbacks
W13CbRecord.events = []
W13CbRecord.all.to_a
assert_true("ar:cb_find_ran", W13CbRecord.events.any? { |k, _| k == :find })
assert_true("ar:cb_init_ran", W13CbRecord.events.any? { |k, _| k == :init })

# Dynamically added after_initialize fires immediately after warm load!
W13DynamicCb.all.to_a
W13DynamicCb.all.to_a # warm fastpath
dyn_fired = 0
W13DynamicCb.after_initialize { dyn_fired += 1 }
W13DynamicCb.all.to_a
assert_true("ar:dynamic_cb_fired", dyn_fired >= 1)

# strict_loading_by_default dynamic toggle
W13Item.strict_loading_by_default = true
assert_eq("ar:strict_loading_on", true, W13Item.first.strict_loading?)
W13Item.strict_loading_by_default = false
assert_eq("ar:strict_loading_off", false, W13Item.first.strict_loading?)

# instantiation.active_record subscriber still receives notifications!
inst_events = []
sub = ActiveSupport::Notifications.subscribe("instantiation.active_record") { |*args| inst_events << ActiveSupport::Notifications::Event.new(*args) }
begin
  W13Item.limit(5).to_a
ensure
  ActiveSupport::Notifications.unsubscribe(sub)
end
assert_eq("ar:notif_inst_count", 1, inst_events.size)
assert_eq("ar:notif_inst_records", 5, inst_events.first.payload[:record_count])

# SQLite3 DML & INSERT RETURNING affected_rows
res_ins = ActiveRecord::Base.connection.exec_query("INSERT INTO w13_animals (type, name) VALUES ('W13Dog', 'Buddy') RETURNING id", "SQL", [], prepare: true)
assert_eq("sql:insert_returning_rows", 1, res_ins.rows.size)
assert_eq("sql:insert_returning_affected", 1, res_ins.affected_rows)
res_upd = ActiveRecord::Base.connection.exec_update("UPDATE w13_animals SET name = 'Buddy2' WHERE name = 'Buddy'", "SQL", [])
assert_eq("sql:update_affected", 1, res_upd)

# Schema change invalidates prepared & unprepared statement caches cleanly
in_ids = W13Item.limit(3).pluck(:id)
2.times do |i|
  rows_in = W13Item.where(id: in_ids).order(:id).to_a
  assert_eq("sql:unprep_in_#{i}", 3, rows_in.size)
end
unprep_res = ActiveRecord::Base.connection.exec_query("SELECT id, title FROM w13_items WHERE position >= ? ORDER BY id LIMIT 2", "SQL", [0], prepare: false)
assert_eq("sql:unprep_exec_query", 2, unprep_res.rows.size)
unprep_res2 = ActiveRecord::Base.connection.exec_query("SELECT id, title FROM w13_items WHERE position >= ? ORDER BY id LIMIT 2", "SQL", [0], prepare: false)
assert_eq("sql:unprep_exec_query_hit", unprep_res.rows, unprep_res2.rows)

ActiveRecord::Base.connection.add_column(:w13_animals, :age, :integer, default: 3)
W13Animal.reset_column_information
assert_eq("sql:schema_change_age", 3, W13Animal.first.age)
assert_eq("sql:schema_change_unprep_in", 3, W13Animal.where(id: W13Animal.pluck(:id)).first.age)

# ----------------------------------------------------------------------------
# 4. ActiveRecord::Encryption::Encryptor#decrypt bounded C LRU cache
# ----------------------------------------------------------------------------
enc = ActiveRecord::Encryption::Encryptor.new
ct1 = enc.encrypt("top-secret-payload-1")
ct2 = enc.encrypt("top-secret-payload-2")
pt1_a = enc.decrypt(ct1)
pt1_b = enc.decrypt(ct1) # cache hit!
assert_eq("enc:pt1_a", "top-secret-payload-1", pt1_a)
assert_eq("enc:pt1_b", "top-secret-payload-1", pt1_b)
pt1_b << "-MUT"
assert_eq("enc:fresh_mutable_copy", "top-secret-payload-1", enc.decrypt(ct1))
assert_eq("enc:pt2", "top-secret-payload-2", enc.decrypt(ct2))

bad_raised = false
begin
  enc.decrypt("not-valid-ciphertext")
rescue ActiveRecord::Encryption::Errors::Decryption
  bad_raised = true
end
assert_true("enc:bad_raises", bad_raised)

# ----------------------------------------------------------------------------
# 5. Commonmarker.to_html bounded C LRU cache
# ----------------------------------------------------------------------------
md = "# Hello\n\nThis is **bold** and `code` with [link](https://example.com)."
h1 = Commonmarker.to_html(md)
h2 = Commonmarker.to_html(md) # cache hit!
assert_eq("cm:basic", h1, h2)
assert_true("cm:has_strong", h2.include?("<strong>bold</strong>"))
h2 << "MUT"
assert_eq("cm:fresh_mutable_copy", h1, Commonmarker.to_html(md))

h_opts1 = Commonmarker.to_html("line1\nline2", options: { render: { hardbreaks: true } })
h_opts2 = Commonmarker.to_html("line1\nline2", options: { render: { hardbreaks: false } })
assert_true("cm:opts_distinct", h_opts1 != h_opts2)
assert_eq("cm:opts_hit", h_opts1, Commonmarker.to_html("line1\nline2", options: { render: { hardbreaks: true } }))

# ----------------------------------------------------------------------------
# 6. ActionView::Helpers::RenderingHelper#render direct AOT partial fastpath
# ----------------------------------------------------------------------------
lc = ActionView::LookupContext.new([File.join(TMP_DIR, "app", "views")])
lc.prefixes = ["w13"]
view = ActionView::Base.with_empty_template_cache.new(lc, {}, nil)

r1 = view.render("badge", label: "Alpha")
r2 = view.render("badge", label: "Beta")
r3 = view.render(partial: "w13/badge", locals: { label: "Gamma" })
assert_eq("av:partial_1", '<span class="badge">Alpha</span>', r1.to_s)
assert_eq("av:partial_2", '<span class="badge">Beta</span>', r2.to_s)
assert_eq("av:partial_3", '<span class="badge">Gamma</span>', r3.to_s)
assert_true("av:partial_html_safe", r2.html_safe?)

# Strict locals partial: valid + default + missing required raises ArgumentError
assert_eq("av:strict_default", '<b class="sb">Hi:1</b>', view.render("strict_badge", label: "Hi").to_s)
assert_eq("av:strict_override", '<b class="sb">Hi:7</b>', view.render("strict_badge", label: "Hi", count: 7).to_s)
strict_err = false
begin
  view.render("strict_badge")
rescue ActionView::Template::Error, ArgumentError
  strict_err = true
end
assert_true("av:strict_missing_raises", strict_err)

# Yield partial (uses_yield -> falls back cleanly!)
assert_eq("av:yield_partial", '<div class="box">INSIDE</div>', view.render(layout: "box") { "INSIDE" }.to_s)

# Zero-copy nested AOT partial streaming + capture { render(...) } + overridden render watchpoint
page_out = view.render(template: "w13/page", locals: { labels: ["X", "Y"] }).to_s
assert_eq("av:direct_stream_page", '<main><span class="badge">X</span><span class="badge">Y</span><aside><span class="badge">CAP</span></aside></main>', page_out)

cview = view.class.new(lc, {}, nil)
cview.define_singleton_method(:render) do |*a, **kw, &b|
  out = kw.empty? ? super(*a, &b) : super(*a, **kw, &b)
  a[0] == "badge" ? "[#{out}]".html_safe : out
end
assert_eq("av:overridden_render_watchpoint", '<main>[<span class="badge">Z</span>]<aside>[<span class="badge">CAP</span>]</aside></main>', cview.render(template: "w13/page", locals: { labels: ["Z"] }).to_s)

# Active render_partial subscriber still receives notifications!
rp_events = []
rp_sub = ActiveSupport::Notifications.subscribe("render_partial.action_view") { |*args| rp_events << args[0] }
begin
  view.render("badge", label: "Watched")
ensure
  ActiveSupport::Notifications.unsubscribe(rp_sub)
end
assert_eq("av:render_partial_sub_fired", 1, rp_events.size)

# ----------------------------------------------------------------------------
# 7. SafeListSanitizer bounded C LRU cache (HTML with <table>/<details>)
# ----------------------------------------------------------------------------
san = Rails::HTML5::SafeListSanitizer.new
tbl = '<table><thead><tr><th>A</th></tr></thead><tbody><tr><td>1<script>alert(1)</script></td></tr></tbody></table>'
tbl_tags = %w[table thead tbody tr th td]
s1 = san.sanitize(tbl, tags: tbl_tags)
s2 = san.sanitize(tbl, tags: tbl_tags) # cache hit!
assert_eq("san:table_eq", s1, s2)
assert_true("san:table_stripped_script", !s2.include?("<script>"))
assert_true("san:table_kept_td", s2.include?("<td>1"))
s2 << "MUT"
assert_eq("san:fresh_copy", s1, san.sanitize(tbl, tags: tbl_tags))
s_empty_tags = san.sanitize(tbl, tags: [])
assert_true("san:custom_tags_distinct", s_empty_tags != s1 && !s_empty_tags.include?("<td>"))

# ----------------------------------------------------------------------------
# 8. ActiveSupport::Cache::FileStore normalize_key + cold mkdir_p_parent
# ----------------------------------------------------------------------------
fs_dir = File.join(TMP_DIR, "fs_cold_root", "nested_cache")
fs = ActiveSupport::Cache::FileStore.new("#{fs_dir}/")
fs_ns = ActiveSupport::Cache::FileStore.new(fs_dir, namespace: "app_v1")

[
  "simple-key",
  "rate-limit:mcp::198.51.100.42",
  "key with spaces/and:colons*._-~!@#",
  "utf8-chave-ação-🚀",
  "x" * 240,
].each_with_index do |k, i|
  actual = fs.send(:normalize_key, k, nil)
  expected = fs.send(:__rubun_orig_fs_normalize_key, k, nil)
  assert_eq("fs:norm_#{i}", expected, actual)

  actual_ns = fs_ns.send(:normalize_key, k, nil)
  expected_ns = fs_ns.send(:__rubun_orig_fs_normalize_key, k, nil)
  assert_eq("fs:norm_ns_#{i}", expected_ns, actual_ns)

  actual_opt = fs.send(:normalize_key, k, { namespace: "ov" })
  expected_opt = fs.send(:__rubun_orig_fs_normalize_key, k, { namespace: "ov" })
  assert_eq("fs:norm_opt_#{i}", expected_opt, actual_opt)
end

# Dynamic proc namespace falls back cleanly
assert_eq(
  "fs:norm_proc_ns",
  fs.send(:__rubun_orig_fs_normalize_key, "k1", { namespace: -> { "dyn" } }),
  fs.send(:normalize_key, "k1", { namespace: -> { "dyn" } })
)

# Empty key still raises ArgumentError
empty_err = false
begin
  fs.send(:normalize_key, "", nil)
rescue ArgumentError
  empty_err = true
end
assert_true("fs:norm_empty_raises", empty_err)

# Cold write & increment on brand-new directory tree (root + 2-level subdirs do NOT exist yet!)
assert_true("fs:cold_root_absent", !Dir.exist?(fs_dir))
assert_eq("fs:cold_inc_1", 1, fs.increment("rate-limit:mcp::198.51.100.1", 1, expires_in: 60))
assert_eq("fs:cold_inc_2", 2, fs.increment("rate-limit:mcp::198.51.100.1", 1, expires_in: 60))
assert_eq("fs:cold_inc_new_ip", 1, fs.increment("rate-limit:mcp::198.51.100.2", 1, expires_in: 60))
assert_eq("fs:cold_write_read", "hello", (fs.write("cold_key_1", "hello"); fs.read("cold_key_1")))
assert_eq("fs:unless_exist_false", false, fs.write("cold_key_1", "other", unless_exist: true))
assert_eq("fs:unless_exist_kept", "hello", fs.read("cold_key_1"))

# ----------------------------------------------------------------------------
# 8b. Fused zero-copy render_with_layout AOT fastpath
# ----------------------------------------------------------------------------
direct_idx = Rubun.__erb_lookup_index(File.join(LAYOUTS_DIR, "w13_direct.html.erb"))
vy_idx = Rubun.__erb_lookup_index(File.join(LAYOUTS_DIR, "w13_var_yield.html.erb"))
cfl_idx = Rubun.__erb_lookup_index(File.join(LAYOUTS_DIR, "w13_cf_layout.html.erb"))
assert_true("layout:direct_detected", direct_idx && Rubun.__erb_direct_layout_yield?(direct_idx))
assert_true("layout:var_yield_rejected", vy_idx && !Rubun.__erb_direct_layout_yield?(vy_idx))
assert_true("layout:cf_layout_rejected", cfl_idx && !Rubun.__erb_direct_layout_yield?(cfl_idx))

# Render with content_for(:title), yield(:head), and nested zero-copy partial
lc_l = ActionView::LookupContext.new([File.join(TMP_DIR, "app", "views")], {}, ["w13"])
v_cls = ActionView::Base.with_empty_template_cache
v1 = v_cls.new(lc_l, {}, nil)
out_big = v1.render(template: "w13/with_cf", layout: "layouts/w13_direct", locals: { title: "Big", meta: "m1", body: "X" * 500 })
assert_eq(
  "layout:fused_big",
  "<!DOCTYPE html><html><head><title>Big</title><meta name=\"k\" content=\"m1\"></head><body><article><span class=\"badge\">#{'X' * 500}</span></article></body></html>",
  out_big.to_s
)
# Second smaller render reuses TLS buffer with zero leftover tail bytes!
v2 = v_cls.new(lc_l, {}, nil)
out_small = v2.render(template: "w13/with_cf", layout: "layouts/w13_direct", locals: { title: "Sm", meta: "m2", body: "hi" })
assert_eq(
  "layout:fused_reuse_no_tail",
  "<!DOCTYPE html><html><head><title>Sm</title><meta name=\"k\" content=\"m2\"></head><body><article><span class=\"badge\">hi</span></article></body></html>",
  out_small.to_s
)
# Non-direct layouts fall back cleanly and preserve exact Rails semantics
v3 = v_cls.new(lc_l, {}, nil)
out_vy = v3.render(template: "w13/with_cf", layout: "layouts/w13_var_yield", locals: { title: "V", meta: "m", body: "abc" })
assert_eq("layout:var_yield_fallback", '<div class="vy"><article><span class="badge">abc</span></article>|49</div>', out_vy.to_s)

v4 = v_cls.new(lc_l, {}, nil)
out_cfl = v4.render(template: "w13/with_cf", layout: "layouts/w13_cf_layout", locals: { title: "C", meta: "m", body: "ok" })
assert_eq("layout:cf_layout_fallback", '<div class="cfl">YES:<article><span class="badge">ok</span></article></div>', out_cfl.to_s)

# Active Notifications subscribers on render_template & render_layout STILL fire!
ev_seen = []
v5 = v_cls.new(lc_l, {}, nil)
ActiveSupport::Notifications.subscribed(
  ->(ev, _s, _f, _id, payload) { ev_seen << [ev, File.basename(payload[:identifier].to_s)] },
  /\Arender_(template|layout)\.action_view\z/
) do
  out_ev = v5.render(template: "w13/with_cf", layout: "layouts/w13_direct", locals: { title: "Ev", meta: "m3", body: "yo" })
  assert_true("layout:subscribed_html", out_ev.include?("<title>Ev</title>") && out_ev.include?(">yo<"))
end
assert_true("layout:subscribed_template_ev", ev_seen.include?(["render_template.action_view", "with_cf.html.erb"]))
assert_true("layout:subscribed_layout_ev", ev_seen.include?(["render_layout.action_view", "w13_direct.html.erb"]))

# Exception attribution (template vs layout) and TLS buffer cleanup on exception
inner_err = nil
begin
  v_cls.new(lc_l, {}, nil).render(template: "w13/boom", layout: "layouts/w13_direct")
rescue ActionView::Template::Error => e
  inner_err = e
end
assert_true("layout:inner_boom_cls", inner_err.is_a?(ActionView::Template::Error))
assert_true("layout:inner_boom_msg", inner_err&.message&.include?("inner_boom"))
assert_true("layout:inner_boom_file", inner_err&.file_name&.end_with?("boom.html.erb"))

outer_err = nil
begin
  v_cls.new(lc_l, {}, nil).render(template: "w13/with_cf", layout: "layouts/w13_boom", locals: { title: "B", meta: "m", body: "z" })
rescue ActionView::Template::Error => e
  outer_err = e
end
assert_true("layout:outer_boom_cls", outer_err.is_a?(ActionView::Template::Error))
assert_true("layout:outer_boom_msg", outer_err&.message&.include?("layout_boom"))
assert_true("layout:outer_boom_file", outer_err&.file_name&.end_with?("w13_boom.html.erb"))

# TLS buffer still healthy after exceptions!
v6 = v_cls.new(lc_l, {}, nil)
out_after_err = v6.render(template: "w13/with_cf", layout: "layouts/w13_direct", locals: { title: "Ok", meta: "m4", body: "clean" })
assert_true("layout:after_err_ok", out_after_err.include?("<title>Ok</title>") && out_after_err.include?(">clean<"))

# ----------------------------------------------------------------------------
# 9. GC compaction safety!
# ----------------------------------------------------------------------------
GC.verify_compaction_references(expand_heap: true, toward: :empty) if GC.respond_to?(:verify_compaction_references)
assert_eq("post_gc:ar", 50, W13Item.where("position >= ?", 0).to_a.size)
assert_eq("post_gc:enc", "top-secret-payload-1", enc.decrypt(ct1))
assert_eq("post_gc:cm", h1, Commonmarker.to_html(md))
assert_eq("post_gc:av", '<span class="badge">PostGC</span>', view.render("badge", label: "PostGC").to_s)
assert_eq("post_gc:layout", out_after_err.to_s, v_cls.new(lc_l, {}, nil).render(template: "w13/with_cf", layout: "layouts/w13_direct", locals: { title: "Ok", meta: "m4", body: "clean" }).to_s)
assert_eq("post_gc:san", s1, san.sanitize(tbl, tags: tbl_tags))
assert_eq("post_gc:fs", 3, fs.increment("rate-limit:mcp::198.51.100.1", 1, expires_in: 60))

puts "Wave 13 tests (yjit=#{defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?}): #{$pass} passed, #{$fail} failed"
exit($fail == 0 ? 0 : 1)
