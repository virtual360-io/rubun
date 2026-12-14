# This file is auto-generated from the current state of the database. Instead
# of editing this file, please use the migrations feature of Active Record to
# incrementally modify your database, and then regenerate this schema definition.
#
# This file is the source Rails uses to define your schema when running `bin/rails
# db:schema:load`. When creating a new database, `bin/rails db:schema:load` tends to
# be faster and is potentially less error prone than running all of your
# migrations from scratch. Old migrations may fail to apply correctly if those
# migrations use external dependencies or application code.
#
# It's strongly recommended that you check this file into your version control system.

ActiveRecord::Schema[8.1].define(version: 2026_12_11_000001) do
  create_table "api_keys", force: :cascade do |t|
    t.string "name", null: false
    t.string "token_digest", null: false
    t.string "owner_email", null: false
    t.datetime "last_used_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["token_digest"], name: "index_api_keys_on_token_digest", unique: true
  end

  create_table "boards", force: :cascade do |t|
    t.integer "workspace_id", null: false
    t.string "name", null: false
    t.string "slug", null: false
    t.text "description", default: "", null: false
    t.integer "position", default: 0, null: false
    t.integer "items_count", default: 0, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["slug"], name: "index_boards_on_slug", unique: true
    t.index ["workspace_id"], name: "index_boards_on_workspace_id"
  end

  create_table "columns", force: :cascade do |t|
    t.integer "board_id", null: false
    t.string "name", null: false
    t.integer "position", default: 0, null: false
    t.integer "wip_limit"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["board_id", "position"], name: "index_columns_on_board_id_and_position"
    t.index ["board_id"], name: "index_columns_on_board_id"
  end

  create_table "comments", force: :cascade do |t|
    t.integer "item_id", null: false
    t.string "author_email", null: false
    t.text "body", null: false
    t.boolean "pinned", default: false, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["item_id", "created_at"], name: "index_comments_on_item_id_and_created_at"
    t.index ["item_id"], name: "index_comments_on_item_id"
  end

  create_table "items", force: :cascade do |t|
    t.integer "board_id", null: false
    t.integer "column_id", null: false
    t.string "title", null: false
    t.text "body", default: "", null: false
    t.string "priority", default: "normal", null: false
    t.string "tags", default: "", null: false
    t.json "metadata", default: {}, null: false
    t.string "author_email", null: false
    t.integer "position", default: 0, null: false
    t.integer "comments_count", default: 0, null: false
    t.datetime "moved_at", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["board_id", "column_id", "position"], name: "index_items_on_board_id_and_column_id_and_position"
    t.index ["board_id", "updated_at"], name: "index_items_on_board_id_and_updated_at"
    t.index ["board_id"], name: "index_items_on_board_id"
    t.index ["column_id"], name: "index_items_on_column_id"
  end

  create_table "pages_sites", force: :cascade do |t|
    t.string "slug", null: false
    t.string "title", null: false
    t.string "token", null: false
    t.integer "files_count", default: 0, null: false
    t.integer "total_bytes", default: 0, null: false
    t.json "allowed_emails", default: [], null: false
    t.datetime "deployed_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["slug"], name: "index_pages_sites_on_slug", unique: true
  end

  create_table "workspaces", force: :cascade do |t|
    t.string "name", null: false
    t.string "slug", null: false
    t.json "settings", default: {}, null: false
    t.boolean "active", default: true, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["slug"], name: "index_workspaces_on_slug", unique: true
  end

  add_foreign_key "boards", "workspaces"
  add_foreign_key "columns", "boards"
  add_foreign_key "comments", "items"
  add_foreign_key "items", "boards"
  add_foreign_key "items", "columns"
end
