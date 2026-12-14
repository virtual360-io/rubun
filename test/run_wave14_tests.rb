#!/usr/bin/env ruby
# frozen_string_literal: true

# Regression suite for Wave 14 accelerators:
#   1. Inline ISO-8601 DateTime & TimeZoneConverter deserialization in LazyAttributeSet
#   2. ActiveModel::Type::Value#hash & ActiveModel::Attribute#hash zero-alloc C hash
#   3. Whole-Tree Rust Arel::Visitors::SQLite#accept (exact SQL + binds + preparable/retryable parity)
#   4. ActiveRecord Loaded Readers (_read_attribute, read_attribute, BelongsTo/HasOne/HasMany#reader)
#   5. ActiveSupport::Cache::FileStore#read_entry stat()-validated Entry cache + alias safety
#   6. Nokogiri::CSS.xpath_for LRU + ActionText canonicalization & Fragment#to_plain_text LRU
#   7. File.exist? kernel-watched (kqueue/inotify) zero-syscall cache + instant invalidation
#   8. GC compaction safety

require "fileutils"
require "tmpdir"
require "pathname"

ROOT = File.expand_path("..", __dir__)
RUBUN_RS = File.join(ROOT, "rust", "target", "release", "rubun-rs")
abort "Missing #{RUBUN_RS}" unless File.executable?(RUBUN_RS)

TMP_DIR = File.realpath(Dir.mktmpdir("rubun_w14_test"))
at_exit { FileUtils.rm_rf(TMP_DIR) }

DUMMY_RB = File.join(TMP_DIR, "app", "w14_dummy.rb")
FileUtils.mkdir_p(File.dirname(DUMMY_RB))
File.write(DUMMY_RB, "module W14Dummy; def self.ok; 42; end; end\n")

BUNDLE_PATH = File.join(TMP_DIR, "w14_test_aot.bundle")
ok = system(
  RUBUN_RS, "compile", "--patch-bundle",
  "--rails-app-dir", TMP_DIR,
  "--bundle-name", "w14_test_aot",
  DUMMY_RB, "-o", BUNDLE_PATH,
  out: File::NULL, err: File::NULL
)
abort "Failed to compile Wave 14 test bundle" unless ok

require BUNDLE_PATH
Rubun.activate_aot!

require "rails"
require "active_support/all"
require "active_record"
require "nokogiri"
require "action_view"
require "action_text/engine"
require "action_text/content_helper" if File.exist?("action_text/content_helper")
module ActionText
  module ContentHelper
    mattr_accessor :sanitizer_allowed_tags, :sanitizer_allowed_attributes
  end unless defined?(ContentHelper)
end
ActionText::Content
ActionText::Fragment
ActionText::Attachment
Rubun.activate_aot!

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

ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: ":memory:")
ActiveRecord::Base.time_zone_aware_attributes = true

ActiveRecord::Schema.define do
  self.verbose = false
  create_table :w14_parents do |t|
    t.string :title
    t.integer :rank
    t.datetime :published_at
    t.timestamps
  end
  create_table :w14_children do |t|
    t.integer :parent_id
    t.string :label
    t.integer :score
    t.timestamps
  end
end

class W14Parent < ActiveRecord::Base
  self.table_name = "w14_parents"
  has_many :children, class_name: "W14Child", foreign_key: :parent_id
  has_one :first_child, -> { order(:id) }, class_name: "W14Child", foreign_key: :parent_id
end

class W14AliasedParent < ActiveRecord::Base
  self.table_name = "w14_parents"
  alias_attribute :heading, :title
end

class W14Child < ActiveRecord::Base
  self.table_name = "w14_children"
  belongs_to :parent, class_name: "W14Parent", foreign_key: :parent_id, optional: true
end

# ----------------------------------------------------------------------------
# 1. Inline ISO-8601 DateTime & TimeZoneConverter deserialization
# ----------------------------------------------------------------------------
Time.zone = "UTC"
p1 = W14Parent.create!(title: "Alpha", rank: 10, published_at: Time.utc(2024, 2, 29, 23, 59, 59, 123456))
p2 = W14Parent.create!(title: "Beta", rank: 20, published_at: nil)
c1 = W14Child.create!(parent: p1, label: "c1", score: 5)
c2 = W14Child.create!(parent: p1, label: "c2", score: 15)
c3 = W14Child.create!(parent: p2, label: "c3", score: 25)

loaded_utc = W14Parent.find(p1.id)
assert_true("tz:utc_is_twz", loaded_utc.published_at.is_a?(ActiveSupport::TimeWithZone))
assert_eq("tz:utc_iso", "2024-02-29T23:59:59.123456Z", loaded_utc.published_at.iso8601(6))
assert_eq("tz:utc_flag", true, loaded_utc.published_at.utc?)
assert_eq("tz:utc_nil", nil, W14Parent.find(p2.id).published_at)

Time.use_zone("Brasilia") do
  loaded_br = W14Parent.find(p1.id)
  assert_true("tz:br_is_twz", loaded_br.published_at.is_a?(ActiveSupport::TimeWithZone))
  assert_eq("tz:br_zone", "Brasilia", loaded_br.published_at.time_zone.name)
  assert_eq("tz:br_utc_flag", false, loaded_br.published_at.utc?)
  assert_eq("tz:br_utc_eq", Time.utc(2024, 2, 29, 23, 59, 59, 123456), loaded_br.published_at.utc)
  assert_eq("tz:br_hour", 20, loaded_br.published_at.hour)
end

Time.use_zone(nil) do
  loaded_nil = W14Parent.find(p1.id)
  assert_eq("tz:nil_zone_time", Time, loaded_nil.published_at.class)
  assert_eq("tz:nil_zone_eq", Time.utc(2024, 2, 29, 23, 59, 59, 123456), loaded_nil.published_at)
end

# ----------------------------------------------------------------------------
# 2. ActiveModel::Type::Value#hash & ActiveModel::Attribute#hash
# ----------------------------------------------------------------------------
t_a = ActiveModel::Type::Integer.new(limit: 8)
t_b = ActiveModel::Type::Integer.new(limit: 8)
t_c = ActiveModel::Type::Integer.new(limit: 4)
assert_eq("hash:type_eq", t_a.hash, t_b.hash)
assert_true("hash:type_diff", t_a.hash != t_c.hash)
assert_eq("hash:type_in_hash", :ok, { t_a => :ok }[t_b])

a_1 = ActiveModel::Attribute.from_user("id", 42, t_a)
a_2 = ActiveModel::Attribute.from_user("id", 42, t_b)
a_3 = ActiveModel::Attribute.from_user("id", 99, t_a)
assert_eq("hash:attr_eq", a_1.hash, a_2.hash)
assert_true("hash:attr_diff", a_1.hash != a_3.hash)
assert_eq("hash:attr_in_hash", :hit, { a_1 => :hit }[a_2])

# Subclass overriding #limit falls back cleanly
sub_tv = Class.new(ActiveModel::Type::Value) { def limit; 77; end }.new
assert_true("hash:sub_tv_ok", sub_tv.hash.is_a?(Integer))

# ----------------------------------------------------------------------------
# 3. Whole-Tree Rust Arel::Visitors::SQLite#accept — exact SQL/binds/flags parity
# ----------------------------------------------------------------------------
conn = ActiveRecord::Base.connection
visitor = conn.visitor

def check_arel_parity(label, visitor, rel)
  ast = rel.arel.ast
  # Fast path
  c_fast = Arel::Collectors::Composite.new(Arel::Collectors::SQLString.new, Arel::Collectors::Bind.new)
  c_fast.preparable = true
  c_fast.retryable = true
  visitor.accept(ast, c_fast)

  if visitor.respond_to?(:__rubun_orig_arel_sqlite_accept, true)
    # Original Ruby path (when Arel fastpath is installed, i.e., non-YJIT)
    c_orig = Arel::Collectors::Composite.new(Arel::Collectors::SQLString.new, Arel::Collectors::Bind.new)
    c_orig.preparable = true
    c_orig.retryable = true
    visitor.send(:__rubun_orig_arel_sqlite_accept, ast, c_orig)

    assert_eq("arel:#{label}:sql", c_orig.value[0], c_fast.value[0])
    unwrap = ->(bs) { bs.map { |b| b.respond_to?(:value_before_type_cast) ? b.value_before_type_cast : b } }
    assert_eq("arel:#{label}:binds", unwrap.call(c_orig.value[1]), unwrap.call(c_fast.value[1]))
    assert_eq("arel:#{label}:prep", c_orig.preparable, c_fast.preparable)
    assert_eq("arel:#{label}:retry", c_orig.retryable, c_fast.retryable)
  else
    assert_true("arel:#{label}:sql_ok", c_fast.value[0].is_a?(String) && !c_fast.value[0].empty?)
  end
end

check_arel_parity("simple_where", visitor, W14Parent.where(id: p1.id).limit(1))
check_arel_parity("null_checks", visitor, W14Parent.where(published_at: nil).where.not(title: nil))
check_arel_parity("in_ints", visitor, W14Parent.where(id: [p1.id, p2.id]))
check_arel_parity("in_empty", visitor, W14Parent.where(id: []))
check_arel_parity("not_in_strs", visitor, W14Parent.where.not(title: ["Alpha", "Gamma"]))
check_arel_parity("order_limit_off", visitor, W14Parent.order(rank: :desc, id: :asc).limit(5).offset(2))
check_arel_parity("offset_only", visitor, W14Parent.offset(1))
check_arel_parity("join_group_having", visitor, W14Parent.joins(:children).group("w14_parents.id").having("COUNT(*) > 0").select("w14_parents.id, COUNT(w14_children.id) AS cnt"))
check_arel_parity("left_join_distinct", visitor, W14Parent.left_outer_joins(:children).distinct.where("w14_children.score >= ?", 5))
check_arel_parity("range_between", visitor, W14Parent.where(rank: 5..25))
check_arel_parity("or_query", visitor, W14Parent.where(rank: 10).or(W14Parent.where(title: "Beta")))
check_arel_parity("cte_with", visitor, W14Parent.with(top_p: W14Parent.where("rank >= 10")).from("top_p AS w14_parents"))
check_arel_parity("subquery_in", visitor, W14Parent.where(id: W14Child.select(:parent_id)))
check_arel_parity("count_agg", visitor, W14Parent.select(W14Parent.arel_table[:id].count(true)))
check_arel_parity("case_when", visitor, W14Parent.select(Arel::Nodes::Case.new.when(W14Parent.arel_table[:rank].gt(15)).then(1).else(0)))

# Execute real queries to ensure end-to-end DB results match!
assert_eq("arel:exec_in", [p1.id, p2.id], W14Parent.where(id: [p1.id, p2.id]).order(:id).pluck(:id))
assert_eq("arel:exec_empty_in", [], W14Parent.where(id: []).to_a)
assert_eq("arel:exec_join", [p1.id], W14Parent.joins(:children).where(w14_children: { score: 15 }).pluck(:id))

# ----------------------------------------------------------------------------
# 4. ActiveRecord Loaded Readers (_read_attribute, read_attribute, Associations)
# ----------------------------------------------------------------------------
lp = W14Parent.includes(:children, :first_child).find(p1.id)
assert_eq("read:attr_method", "Alpha", lp.title)
assert_eq("read:pub_str", "Alpha", lp.read_attribute("title"))
assert_eq("read:pub_sym", 10, lp.read_attribute(:rank))

# Missing attribute still invokes block -> ActiveModel::MissingAttributeError
missing_raised = false
begin
  W14Parent.select(:id).find(p1.id).title
rescue ActiveModel::MissingAttributeError
  missing_raised = true
end
assert_true("read:missing_attr_raises", missing_raised)

# Aliased attribute still works!
ap = W14AliasedParent.find(p1.id)
assert_eq("read:alias_attr", "Alpha", ap.read_attribute(:heading))
assert_eq("read:alias_method", "Alpha", ap.heading)

# Loaded BelongsToAssociation#reader: fast hit + stale reload when FK mutates!
lc = W14Child.includes(:parent).find(c1.id)
assert_eq("assoc:bt_hit", p1.id, lc.parent.id)
assert_eq("assoc:bt_hit2", "Alpha", lc.parent.title)
lc.parent_id = p2.id
assert_eq("assoc:bt_stale_reload", p2.id, lc.parent.id)
assert_eq("assoc:bt_stale_title", "Beta", lc.parent.title)

# Loaded HasOneAssociation#reader
assert_eq("assoc:ho_hit", c1.id, lp.first_child.id)

# Loaded HasManyAssociation#reader + CollectionProxy#reset_scope
assert_eq("assoc:hm_hit1", [c1.id, c2.id], lp.children.map(&:id))
assert_eq("assoc:hm_hit2", [c1.id, c2.id], lp.children.to_a.map(&:id))
assert_eq("assoc:hm_scoped", [c1.id], lp.children.limit(1).map(&:id))
assert_eq("assoc:hm_reset", 2, lp.children.size)

# ----------------------------------------------------------------------------
# 5. FileStore#read_entry stat()-validated Entry cache + alias safety
# ----------------------------------------------------------------------------
fs_dir = File.join(TMP_DIR, "fs_read_cache")
fs = ActiveSupport::Cache::FileStore.new(fs_dir)

W14Computed = Data.define(:cases, :incomplete, :requests)
fs.write("k_str", "hello world")
s1 = fs.read("k_str")
s2 = fs.read("k_str") # cache hit
assert_eq("fsr:str", "hello world", s2)
s2 << " MUTATED"
assert_eq("fsr:str_alias_safe", "hello world", fs.read("k_str"))

fs.write("k_nested", { a: [1, 2, "x"], b: { nested: true } })
n1 = fs.read("k_nested")
n2 = fs.read("k_nested") # cache hit
assert_eq("fsr:nested", { a: [1, 2, "x"], b: { nested: true } }, n2)
n2[:a] << 999
n2[:b][:nested] = false
assert_eq("fsr:nested_alias_safe", { a: [1, 2, "x"], b: { nested: true } }, fs.read("k_nested"))

# Data.define with mutable Array field -> alias-safe!
fs.write("k_data", W14Computed.new(cases: [10, 20], incomplete: 3, requests: { ok: 1 }))
d1 = fs.read("k_data")
d2 = fs.read("k_data") # cache hit
assert_eq("fsr:data_cases", [10, 20], d2.cases)
assert_eq("fsr:data_inc", 3, d2.incomplete)
d2.cases << 99
d2.requests[:ok] = 999
d3 = fs.read("k_data")
assert_eq("fsr:data_alias_safe", [10, 20], d3.cases)
assert_eq("fsr:data_req_safe", { ok: 1 }, d3.requests)

# Overwrite invalidates via new inode/mtime immediately!
fs.write("k_str", "updated_v2")
assert_eq("fsr:overwrite", "updated_v2", fs.read("k_str"))

# Delete invalidates immediately!
fs.delete("k_str")
assert_eq("fsr:delete", nil, fs.read("k_str"))

# Compressed entry round-trip
big_str = "hello compressed world! " * 100
fs.write("k_comp", big_str, compress: true, compress_threshold: 64)
assert_eq("fsr:comp1", big_str, fs.read("k_comp"))
assert_eq("fsr:comp2", big_str, fs.read("k_comp"))

# Custom mutable PORO falls back without aliasing
W14MutablePoro = Struct.new(:x)
fs.write("k_poro", W14MutablePoro.new([1]))
pr1 = fs.read("k_poro")
pr1.x << 2
assert_eq("fsr:poro_safe", [1], fs.read("k_poro").x)

# ----------------------------------------------------------------------------
# 6. Nokogiri::CSS.xpath_for LRU + ActionText canonicalization & to_plain_text
# ----------------------------------------------------------------------------
xp1 = Nokogiri::CSS.xpath_for("div.card > p, table, pre")
xp2 = Nokogiri::CSS.xpath_for("div.card > p, table, pre") # hit
assert_eq("noko:css_eq", xp1, xp2)
xp2 << "//injected"
assert_eq("noko:css_fresh_ary", xp1, Nokogiri::CSS.xpath_for("div.card > p, table, pre"))
xp_pfx = Nokogiri::CSS.xpath_for("a[href]", prefix: ".//")
assert_eq("noko:css_prefix", [".//a[@href]"], xp_pfx)

frag_doc = Nokogiri::HTML4::DocumentFragment.parse("<div><p>hi</p><table><tr><td>1</td></tr></table></div>")
assert_eq("noko:frag_css", 1, frag_doc.css("table, pre").size)

# ActionText canonicalize fastpath & fallback
plain_html = "<div><p>Hello <b>world</b></p><ul><li>One</li><li>Two</li></ul></div>"
at1 = ActionText::Content.new(plain_html)
at2 = ActionText::Content.new(plain_html)
assert_eq("at:plain_text1", at1.to_plain_text, at2.to_plain_text)
assert_true("at:plain_text_val", at2.to_plain_text.include?("Hello world") && at2.to_plain_text.include?("• One"))
pt = at2.to_plain_text
pt << " MUT"
assert_true("at:plain_fresh", !ActionText::Content.new(plain_html).to_plain_text.include?("MUT"))

# ActionText with attachment tag falls back to canonicalization!
att_html = '<div><action-text-attachment sgid="abc" content-type="image/png"><span>inner</span></action-text-attachment></div>'
at_att = ActionText::Content.new(att_html)
assert_eq("at:att_minified", "", at_att.fragment.find_all("action-text-attachment").first.inner_html)

# Fragment#update clears @_rubun_src_html so mutated fragment never hits stale plain_text cache
f_mut = ActionText::Fragment.from_html("<p>Old</p>").update { |s| s.at_css("p").content = "New" }
assert_eq("at:mut_frag_plain", "New", f_mut.to_plain_text)

# ----------------------------------------------------------------------------
# 7. File.exist? direct synchronous stat() fastpath (zero-stale, zero-sleep)
# ----------------------------------------------------------------------------
watch_dir = File.join(TMP_DIR, "fsw_test")
FileUtils.mkdir_p(watch_dir)
f_path = File.join(watch_dir, "flag.txt")
f_pn = Pathname.new(f_path)

assert_eq("fsw:miss_str", false, File.exist?(f_path))
assert_eq("fsw:hit_str_false", false, File.exist?(f_path))
assert_eq("fsw:hit_pn_false", false, File.exist?(f_pn))

# Immediate visibility without sleep after create/move/delete
File.write(f_path, "ok")
assert_eq("fsw:created_str", true, File.exist?(f_path))
assert_eq("fsw:created_pn", true, File.exist?(f_pn))

moved_path = File.join(watch_dir, "moved.txt")
FileUtils.mv(f_path, moved_path)
assert_eq("fsw:moved_src_false", false, File.exist?(f_path))
assert_eq("fsw:moved_dst_true", true, File.exist?(moved_path))
File.delete(moved_path)
assert_eq("fsw:deleted_str", false, File.exist?(moved_path))
assert_eq("fsw:deleted_pn", false, File.exist?(Pathname.new(moved_path)))

# Repeated rapid mutations (> 12) in the same directory must never fall back to stale cache
15.times do |i|
  p = File.join(watch_dir, "churn_#{i}.tmp")
  File.write(p, "x")
  assert_eq("fsw:churn_create_#{i}", true, File.exist?(p))
  File.delete(p)
  assert_eq("fsw:churn_delete_#{i}", false, File.exist?(p))
end
File.write(f_path, "after_churn")
assert_eq("fsw:after_churn_true", true, File.exist?(f_path))
File.delete(f_path)
assert_eq("fsw:after_churn_false", false, File.exist?(f_path))

# Symlink target deletion in ANOTHER directory must never return stale true!
other_dir = File.join(TMP_DIR, "fsw_other")
FileUtils.mkdir_p(other_dir)
target_file = File.join(other_dir, "real.txt")
link_file = File.join(watch_dir, "sym.txt")
File.write(target_file, "real")
File.symlink(target_file, link_file)
assert_eq("fsw:sym_true", true, File.exist?(link_file))
File.delete(target_file)
assert_eq("fsw:sym_broken_false", false, File.exist?(link_file))

# ----------------------------------------------------------------------------
# 7b. ActiveModel/ActiveRecord am_codegen batch semantics: column colliding
#     with Dirty proxy method name (e.g. :wip + :wip_change) must resolve to
#     the column reader/writer in CodeGenerator namespace order, not Dirty proxy!
# ----------------------------------------------------------------------------
ActiveRecord::Schema.define do
  self.verbose = false
  create_table :w14_wip_models do |t|
    t.integer :wip
    t.json :wip_change
  end
  create_table :w14_wip_rev_models do |t|
    t.json :wip_change
    t.integer :wip
  end
end

class W14WipModel < ActiveRecord::Base
  self.table_name = "w14_wip_models"
end

class W14WipRevModel < ActiveRecord::Base
  self.table_name = "w14_wip_rev_models"
end

wm = W14WipModel.create!(wip: 10, wip_change: { "applied" => 10, "was" => 8 })
wm_reloaded = W14WipModel.find(wm.id)
assert_eq("am_codegen:wip_change_col_reader", { "applied" => 10, "was" => 8 }, wm_reloaded.wip_change)
wm_reloaded.wip = 15
assert_eq("am_codegen:wip_dirty_still_works", true, wm_reloaded.will_save_change_to_wip?)
assert_eq("am_codegen:wip_was_still_works", 10, wm_reloaded.wip_was)
assert_eq("am_codegen:wip_change_stays_col", { "applied" => 10, "was" => 8 }, wm_reloaded.wip_change)

wmr = W14WipRevModel.create!(wip: 20, wip_change: { "applied" => 15 })
assert_eq("am_codegen:wip_change_rev_col_reader", { "applied" => 15 }, W14WipRevModel.find(wmr.id).wip_change)

# ----------------------------------------------------------------------------
# 8. GC compaction safety!
# ----------------------------------------------------------------------------
GC.verify_compaction_references(expand_heap: true, toward: :empty) if GC.respond_to?(:verify_compaction_references)
assert_eq("post_gc:arel", [p1.id, p2.id], W14Parent.where(id: [p1.id, p2.id]).order(:id).pluck(:id))
assert_eq("post_gc:tz", "2024-02-29T23:59:59.123456Z", W14Parent.find(p1.id).published_at.iso8601(6))
assert_eq("post_gc:assoc", p1.id, W14Child.includes(:parent).find(c1.id).parent.id)
assert_eq("post_gc:fsr", [10, 20], fs.read("k_data").cases)
assert_eq("post_gc:noko", xp1, Nokogiri::CSS.xpath_for("div.card > p, table, pre"))
assert_eq("post_gc:at", at1.to_plain_text, ActionText::Content.new(plain_html).to_plain_text)

puts "Wave 14 tests (yjit=#{defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?}): #{$pass} passed, #{$fail} failed"
exit($fail == 0 ? 0 : 1)
