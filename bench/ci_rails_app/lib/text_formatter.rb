# frozen_string_literal: true

require "cgi"

module TextFormatter
  module_function

  # Lightweight pure-Ruby markdown-like renderer used to exercise string scanning,
  # regex substitution, HTML escaping, and allocation paths in AOT benchmarks.
  def to_html(source)
    return "" if source.nil? || source.empty?

    out = +""
    in_list = false

    source.each_line do |raw_line|
      line = raw_line.chomp
      if line.start_with?("# ")
        out << "</ul>\n" if in_list
        in_list = false
        out << "<h2>" << format_inline(line.byteslice(2..)) << "</h2>\n"
      elsif line.start_with?("## ")
        out << "</ul>\n" if in_list
        in_list = false
        out << "<h3>" << format_inline(line.byteslice(3..)) << "</h3>\n"
      elsif line.start_with?("- ")
        unless in_list
          out << "<ul>\n"
          in_list = true
        end
        out << "<li>" << format_inline(line.byteslice(2..)) << "</li>\n"
      elsif line.strip.empty?
        if in_list
          out << "</ul>\n"
          in_list = false
        end
      else
        if in_list
          out << "</ul>\n"
          in_list = false
        end
        out << "<p>" << format_inline(line) << "</p>\n"
      end
    end

    out << "</ul>\n" if in_list
    out
  end

  def format_inline(text)
    escaped = CGI.escapeHTML(text.to_s)
    escaped = escaped.gsub(/\*\*([^*]+)\*\*/, '<strong>\1</strong>')
    escaped = escaped.gsub(/`([^`]+)`/, '<code>\1</code>')
    escaped.gsub(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/, '<a href="\2" rel="noopener">\1</a>')
  end

  def excerpt(source, limit: 140)
    plain = source.to_s.gsub(/[#*`\[\]()]/, " ").gsub(/\s+/, " ").strip
    return plain if plain.length <= limit

    "#{plain[0, limit - 1].rstrip}…"
  end

  def parse_tags(raw)
    raw.to_s.split(",").map { |t| t.strip.downcase }.reject(&:empty?).uniq
  end
end
