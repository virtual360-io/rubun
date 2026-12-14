# frozen_string_literal: true

class BoardMetrics
  PRIORITY_WEIGHT = { "low" => 1, "normal" => 2, "high" => 4, "urgent" => 8 }.freeze

  def initialize(columns, items)
    @columns = columns
    @items = items
  end

  def summary
    {
      total_items: @items.length,
      weighted_score: compute_weighted_score,
      avg_comments: average_comments,
      top_tags: compute_tag_frequencies(5),
      column_loads: compute_column_loads,
      priority_breakdown: compute_priority_breakdown
    }
  end

  def compute_weighted_score
    total = 0
    i = 0
    n = @items.length
    while i < n
      it = @items[i]
      w = PRIORITY_WEIGHT[it.priority] || 2
      total += w * (1 + it.comments_count) + (it.position % 5)
      i += 1
    end
    total
  end

  def average_comments
    return 0.0 if @items.empty?

    sum = 0
    i = 0
    n = @items.length
    while i < n
      sum += @items[i].comments_count
      i += 1
    end
    (sum.to_f / n).round(2)
  end

  def compute_tag_frequencies(limit)
    counts = {}
    i = 0
    n = @items.length
    while i < n
      tags = @items[i].tag_list
      j = 0
      m = tags.length
      while j < m
        t = tags[j]
        counts[t] = (counts[t] || 0) + 1
        j += 1
      end
      i += 1
    end
    counts.sort_by { |k, v| [ -v, k ] }.first(limit)
  end

  def compute_column_loads
    by_col = {}
    i = 0
    n = @items.length
    while i < n
      cid = @items[i].column_id
      by_col[cid] = (by_col[cid] || 0) + 1
      i += 1
    end
    @columns.map do |col|
      cnt = by_col[col.id] || 0
      { column_id: col.id, name: col.name, count: cnt, over_wip: col.over_wip?(cnt) }
    end
  end

  def compute_priority_breakdown
    out = { "low" => 0, "normal" => 0, "high" => 0, "urgent" => 0 }
    i = 0
    n = @items.length
    while i < n
      pr = @items[i].priority
      out[pr] = (out[pr] || 0) + 1
      i += 1
    end
    out
  end
end
