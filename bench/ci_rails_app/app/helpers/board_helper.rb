# frozen_string_literal: true

module BoardHelper
  PRIORITY_BADGE = {
    "low" => "badge-muted",
    "normal" => "badge-info",
    "high" => "badge-warn",
    "urgent" => "badge-danger"
  }.freeze

  def priority_badge_class(priority)
    PRIORITY_BADGE.fetch(priority.to_s, "badge-info")
  end

  def item_tile_data(item)
    {
      item_id: item.id,
      column_id: item.column_id,
      priority: item.priority,
      tags: item.tag_list.join(",")
    }
  end

  def render_safe_markdown(html_string)
    sanitize(html_string.to_s, tags: %w[h2 h3 p ul li strong code a], attributes: %w[href rel])
  end

  def callsite_marker
    root = Rails.root.join("app").to_s
    loc = caller_locations.find { |l| l.path.start_with?(root) && l.path != __FILE__ }
    loc ? "#{loc.path.delete_prefix("#{Rails.root}/")}:#{loc.lineno}" : nil
  end
end
