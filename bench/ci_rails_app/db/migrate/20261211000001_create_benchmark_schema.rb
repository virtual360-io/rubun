class CreateBenchmarkSchema < ActiveRecord::Migration[8.1]
  def change
    create_table :workspaces do |t|
      t.string :name, null: false
      t.string :slug, null: false
      t.json :settings, default: {}, null: false
      t.boolean :active, default: true, null: false
      t.timestamps
    end
    add_index :workspaces, :slug, unique: true

    create_table :boards do |t|
      t.references :workspace, null: false, foreign_key: true
      t.string :name, null: false
      t.string :slug, null: false
      t.text :description, default: "", null: false
      t.integer :position, default: 0, null: false
      t.integer :items_count, default: 0, null: false
      t.timestamps
    end
    add_index :boards, :slug, unique: true

    create_table :columns do |t|
      t.references :board, null: false, foreign_key: true
      t.string :name, null: false
      t.integer :position, default: 0, null: false
      t.integer :wip_limit
      t.timestamps
    end
    add_index :columns, [ :board_id, :position ]

    create_table :items do |t|
      t.references :board, null: false, foreign_key: true
      t.references :column, null: false, foreign_key: true
      t.string :title, null: false
      t.text :body, default: "", null: false
      t.string :priority, default: "normal", null: false
      t.string :tags, default: "", null: false
      t.json :metadata, default: {}, null: false
      t.string :author_email, null: false
      t.integer :position, default: 0, null: false
      t.integer :comments_count, default: 0, null: false
      t.datetime :moved_at, null: false
      t.timestamps
    end
    add_index :items, [ :board_id, :column_id, :position ]
    add_index :items, [ :board_id, :updated_at ]

    create_table :comments do |t|
      t.references :item, null: false, foreign_key: true
      t.string :author_email, null: false
      t.text :body, null: false
      t.boolean :pinned, default: false, null: false
      t.timestamps
    end
    add_index :comments, [ :item_id, :created_at ]

    create_table :pages_sites do |t|
      t.string :slug, null: false
      t.string :title, null: false
      t.string :token, null: false
      t.integer :files_count, default: 0, null: false
      t.integer :total_bytes, default: 0, null: false
      t.json :allowed_emails, default: [], null: false
      t.datetime :deployed_at
      t.timestamps
    end
    add_index :pages_sites, :slug, unique: true

    create_table :api_keys do |t|
      t.string :name, null: false
      t.string :token_digest, null: false
      t.string :owner_email, null: false
      t.datetime :last_used_at
      t.timestamps
    end
    add_index :api_keys, :token_digest, unique: true
  end
end
