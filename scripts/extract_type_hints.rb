#!/usr/bin/env ruby
# frozen_string_literal: true

# Standalone static type-hint extractor for `rubun --type-hints <file.json>` (Issue #16).
#
# Combines zero-config sources from a Rails/Ruby app into the tool-agnostic
# rubun type-hints JSON schema v1:
#   1. db/schema.rb        -> ActiveRecord model classes, ar_columns (type + nullable)
#   2. app/models/**/*.rb  -> belongs_to / has_many / has_one associations + superclass
#   3. app/controllers/    -> lightweight @ivar types for ERB views
#   4. app/views/**/*.erb  -> partial render local type propagation
#   5. sig/**/*.rbs (or --rbs-dir) -> RBS class/method/ivar signatures (highest priority)
#
# Usage:
#   ruby scripts/extract_type_hints.rb --app PATH [--rbs-dir DIR] [-o hints.json]

require "json"
require "optparse"
require "pathname"

module RubunTypeHintsExtractor
  module_function

  SQL_TYPE_MAP = {
    "string" => "string",
    "text" => "string",
    "citext" => "string",
    "uuid" => "string",
    "integer" => "integer",
    "bigint" => "integer",
    "primary_key" => "integer",
    "float" => "float",
    "decimal" => "untyped",
    "boolean" => "bool",
    "date" => "date",
    "datetime" => "time",
    "timestamp" => "time",
    "time" => "time",
    "json" => "untyped",
    "jsonb" => "untyped",
    "binary" => "string"
  }.freeze

  def singularize(word)
    w = word.to_s
    return w if w.empty?
    return "#{w[0..-4]}y" if w.end_with?("ies") && w.length > 3
    return w[0..-3] if w.end_with?("ses", "xes", "zes", "ches", "shes")
    return w[0..-2] if w.end_with?("s") && !w.end_with?("ss", "us", "is")
    w
  end

  def camelize(str)
    str.to_s.split("/").map do |seg|
      seg.split("_").map { |p| p.empty? ? "" : p[0].upcase + p[1..] }.join
    end.join("::")
  end

  def ensure_class(classes, name)
    classes[name] ||= {
      "kind" => "class",
      "superclass" => nil,
      "closed_subclasses" => false,
      "ar_columns" => {},
      "ivars" => {},
      "methods" => { "instance" => {}, "singleton" => {} }
    }
  end

  def parse_models(app_dir, classes)
    table_to_class = {}
    models_dir = File.join(app_dir, "app", "models")
    return table_to_class unless Dir.exist?(models_dir)

    Dir.glob(File.join(models_dir, "**", "*.rb")).sort.each do |file|
      src = File.read(file)
      rel = Pathname.new(file).relative_path_from(Pathname.new(models_dir)).to_s
      default_cls = camelize(rel.sub(/\.rb\z/, ""))

      cls_name = default_cls
      superclass = nil
      if src =~ /^\s*class\s+([A-Z][A-Za-z0-9_:]*)(?:\s*<\s*([A-Z][A-Za-z0-9_:]*))?/
        raw_cls = Regexp.last_match(1)
        superclass = Regexp.last_match(2)
        cls_name = raw_cls.include?("::") ? raw_cls : (default_cls.include?("::") ? default_cls : raw_cls)
      else
        next
      end

      entry = ensure_class(classes, cls_name)
      entry["superclass"] = superclass if superclass
      if superclass && (superclass == "ApplicationRecord" || superclass.end_with?("::Base") || superclass == "ActiveRecord::Base")
        entry["kind"] = "ar_model"
      end

      if src =~ /\bself\.table_name\s*=\s*["']([^"']+)["']/
        table_to_class[Regexp.last_match(1)] = cls_name
      else
        base = cls_name.split("::").last
        snake = base.gsub(/([A-Z]+)([A-Z][a-z])/, '\1_\2').gsub(/([a-z\d])([A-Z])/, '\1_\2').downcase
        plural = snake.end_with?("y") && !snake.end_with?("ay", "ey", "iy", "oy", "uy") ? "#{snake[0..-2]}ies" : "#{snake}s"
        table_to_class[plural] = cls_name
      end

      src.each_line do |line|
        if line =~ /^\s*(belongs_to|has_one)\s+:([a-zA-Z0-9_]+)(.*)/
          assoc = Regexp.last_match(2)
          rest = Regexp.last_match(3)
          target = if rest =~ /class_name:\s*["']([^"']+)["']/
            Regexp.last_match(1)
          else
            camelize(assoc)
          end
          entry["methods"]["instance"][assoc] ||= { "params" => [], "return" => { "class" => target } }
        elsif line =~ /^\s*has_many\s+:([a-zA-Z0-9_]+)(.*)/
          assoc = Regexp.last_match(1)
          rest = Regexp.last_match(2)
          target = if rest =~ /class_name:\s*["']([^"']+)["']/
            Regexp.last_match(1)
          else
            camelize(singularize(assoc))
          end
          entry["methods"]["instance"][assoc] ||= { "params" => [], "return" => { "relation" => target } }
        end
      end
    end

    table_to_class
  end

  def parse_schema(schema_path, classes, table_to_class)
    return unless schema_path && File.file?(schema_path)

    cur_cls = nil
    File.foreach(schema_path) do |line|
      if line =~ /^\s*create_table\s+["']([^"']+)["'](.*)\bdo\s*\|([^|]+)\|/
        tbl = Regexp.last_match(1)
        opts = Regexp.last_match(2)
        cur_cls = table_to_class[tbl] || camelize(singularize(tbl))
        entry = ensure_class(classes, cur_cls)
        entry["kind"] = "ar_model"
        entry["superclass"] ||= "ApplicationRecord"
        unless opts.include?("id: false")
          entry["ar_columns"]["id"] = { "type" => "integer", "nullable" => false }
        end
        next
      end

      if cur_cls && line =~ /^\s*end\s*$/
        cur_cls = nil
        next
      end

      next unless cur_cls

      entry = classes[cur_cls]
      if line =~ /^\s*\w+\.timestamps\b(.*)/
        rest = Regexp.last_match(1)
        nullable = !rest.include?("null: false")
        entry["ar_columns"]["created_at"] = { "type" => "time", "nullable" => nullable }
        entry["ar_columns"]["updated_at"] = { "type" => "time", "nullable" => nullable }
      elsif line =~ /^\s*\w+\.(references|belongs_to)\s+[:'"]([a-zA-Z0-9_]+)['"]?(.*)/
        col = "#{Regexp.last_match(2)}_id"
        rest = Regexp.last_match(3)
        nullable = !rest.include?("null: false")
        entry["ar_columns"][col] = { "type" => "integer", "nullable" => nullable }
      elsif line =~ /^\s*\w+\.([a-z_]+)\s+["']([^"']+)["'](.*)/
        sql_t = Regexp.last_match(1)
        col = Regexp.last_match(2)
        rest = Regexp.last_match(3)
        next if sql_t == "index" || sql_t == "check_constraint"
        mapped = SQL_TYPE_MAP[sql_t]
        next unless mapped && mapped != "untyped"
        nullable = !rest.include?("null: false")
        entry["ar_columns"][col] = { "type" => mapped, "nullable" => nullable }
      end
    end
  end

  def infer_simple_ruby_expr_type(expr, env, classes)
    e = expr.strip
    # Model.find / find_by / find_by! / create / create! / first / last
    if e =~ /\A([A-Z][A-Za-z0-9_:]*)(?:\.[a-z_!?]+(?:\([^)]*\))?)*\.(find|find_by!?|create!?|first!?|last!?|take!?)(?:\([^)]*\))?\z/
      cls = Regexp.last_match(1)
      return { "class" => cls } if classes.key?(cls)
    end
    # Direct Model.new(...) with no trailing chained method
    if e =~ /\A([A-Z][A-Za-z0-9_:]*)\.new(?:\([^)]*\))?\z/
      cls = Regexp.last_match(1)
      return { "class" => cls } if classes.key?(cls)
    end
    # Model.where / all / order / includes / limit ...
    if e =~ /\A([A-Z][A-Za-z0-9_:]*)\.(all|where|order|includes|preload|eager_load|joins|limit|recent|active)\b(.*)\z/
      cls = Regexp.last_match(1)
      tail = Regexp.last_match(3)
      if classes.key?(cls)
        return { "class" => cls } if tail =~ /\.(find|find_by!?|first!?|last!?|take!?)\b/
        return { "array" => { "class" => cls } } if tail =~ /\.to_a\b/
        return { "relation" => cls }
      end
    end
    # @var.assoc(.order...)(.find(...)|.to_a)?
    if e =~ /\A(@?[a-z_][a-zA-Z0-9_]*)\.([a-z_][a-zA-Z0-9_]*)(.*)\z/
      base = Regexp.last_match(1)
      meth = Regexp.last_match(2)
      tail = Regexp.last_match(3)
      base_ty = env[base]
      if base_ty.is_a?(Hash) && base_ty["class"]
        cls = base_ty["class"]
        if (ch = classes[cls])
          if (mh = ch["methods"]["instance"][meth]) && mh["return"]
            ret = mh["return"]
            if ret.is_a?(Hash) && ret["relation"]
              rel_cls = ret["relation"]
              return { "class" => rel_cls } if tail =~ /\.(find|find_by!?|first!?|last!?|take!?)\b/
              return { "array" => { "class" => rel_cls } } if tail =~ /\.to_a\b/
              return ret
            end
            return ret if tail.empty?
          end
          if (col = ch["ar_columns"][meth]) && tail.empty?
            return col["type"]
          end
        end
      elsif base_ty.is_a?(Hash) && (base_ty["array"] || base_ty["relation"])
        elem = base_ty["array"] || { "class" => base_ty["relation"] }
        if meth == "group_by"
          key_ty = if tail =~ /\(&:([a-z_][a-zA-Z0-9_]*)\)/ && elem.is_a?(Hash) && elem["class"]
            col = classes.dig(elem["class"], "ar_columns", Regexp.last_match(1))
            col ? col["type"] : "untyped"
          else
            "untyped"
          end
          return { "hash" => [key_ty, { "array" => elem }] }
        end
        return elem if tail =~ /\.(find|find_by!?|first!?|last!?|take!?)\b/ || %w[find find_by find_by! first last take].include?(meth)
        return { "array" => elem } if tail =~ /\.to_a\b/ || meth == "to_a"
      end
    end
    # Direct var reference
    return env[e] if env.key?(e)
    nil
  end

  def parse_controllers_and_views(app_dir, classes, erb_templates)
    ctrls_dir = File.join(app_dir, "app", "controllers")
    views_dir = File.join(app_dir, "app", "views")
    return unless Dir.exist?(views_dir)

    if Dir.exist?(ctrls_dir)
      Dir.glob(File.join(ctrls_dir, "**", "*_controller.rb")).sort.each do |file|
        rel = Pathname.new(file).relative_path_from(Pathname.new(ctrls_dir)).to_s
        ctrl_path = rel.sub(/_controller\.rb\z/, "")
        cur_action = nil
        env = {}
        ivars = {}

        File.foreach(file) do |line|
          if line =~ /^\s*def\s+([a-z_][a-zA-Z0-9_]*)/
            flush_action_ivars(app_dir, views_dir, ctrl_path, cur_action, ivars, erb_templates) if cur_action
            cur_action = Regexp.last_match(1)
            env = {}
            ivars = {}
            next
          end
          next unless cur_action
          if line =~ /^\s*(@?[a-z_][a-zA-Z0-9_]*)\s*=\s*(.+)$/
            lhs = Regexp.last_match(1)
            rhs = Regexp.last_match(2)
            ty = infer_simple_ruby_expr_type(rhs, env, classes)
            if ty
              env[lhs] = ty
              ivars[lhs] = ty if lhs.start_with?("@")
            end
          end
        end
        flush_action_ivars(app_dir, views_dir, ctrl_path, cur_action, ivars, erb_templates) if cur_action
      end
    end

    # Propagate partial locals across ERB views (3 passes for nested partials)
    3.times do
      Dir.glob(File.join(views_dir, "**", "*.html.erb")).sort.each do |file|
        rel_view = Pathname.new(file).relative_path_from(Pathname.new(app_dir)).to_s
        src = File.read(file)
        hint = erb_templates[rel_view] || { "ivars" => {}, "locals" => {} }
        env = {}
        hint["ivars"].each { |k, v| env[k] = v }
        hint["locals"].each { |k, v| env[k] = v }

        # Track simple ERB assignments & loop vars (`<% @xs.each do |x| %>` and `<% v = expr %>`)
        src.scan(/<%[-]?\s*([^%>]+?)\s*[-]?%>/) do |m|
          stmt = m[0].strip
          if stmt =~ /\A([a-z_][a-zA-Z0-9_]*)\s*=\s*(.+)\z/
            lhs = Regexp.last_match(1)
            rhs = Regexp.last_match(2).sub(/\s*\|\|\s*\[\]\s*\z/, "")
            if rhs =~ /\A(@?[a-z_][a-zA-Z0-9_]*)\[[^\]]+\]\z/
              base_ty = env[Regexp.last_match(1)]
              if base_ty.is_a?(Hash) && base_ty["hash"].is_a?(Array) && base_ty["hash"].length == 2
                env[lhs] = base_ty["hash"][1]
              end
            elsif (ty = infer_simple_ruby_expr_type(rhs, env, classes))
              env[lhs] = ty
            end
          elsif stmt =~ /\A(.+?)\.each\s+do\s*\|\s*([a-z_][a-zA-Z0-9_]*)\s*\|/
            coll = Regexp.last_match(1).strip
            var = Regexp.last_match(2)
            cty = env[coll] || infer_simple_ruby_expr_type(coll, env, classes)
            if cty.is_a?(Hash)
              if cty["array"]
                env[var] = cty["array"]
              elsif cty["relation"]
                env[var] = { "class" => cty["relation"] }
              end
            end
          elsif stmt =~ /\A=\s*render\s+["']([^"']+)["']\s*,\s*(.+)\z/
            partial_name = Regexp.last_match(1)
            pairs_src = Regexp.last_match(2)
            propagate_partial_locals(app_dir, views_dir, rel_view, partial_name, pairs_src, env, classes, erb_templates)
          elsif stmt =~ /\A=\s*render\s+partial:\s*["']([^"']+)["']\s*,\s*locals:\s*\{(.+)\}\s*\z/
            partial_name = Regexp.last_match(1)
            pairs_src = Regexp.last_match(2)
            propagate_partial_locals(app_dir, views_dir, rel_view, partial_name, pairs_src, env, classes, erb_templates)
          end
        end
      end
    end
  end

  def flush_action_ivars(app_dir, views_dir, ctrl_path, action, ivars, erb_templates)
    return if ivars.empty?
    cand = File.join(views_dir, ctrl_path, "#{action}.html.erb")
    return unless File.file?(cand)
    rel = Pathname.new(cand).relative_path_from(Pathname.new(app_dir)).to_s
    erb_templates[rel] ||= { "ivars" => {}, "locals" => {} }
    ivars.each { |k, v| erb_templates[rel]["ivars"][k] ||= v }
  end

  def resolve_partial_rel_path(app_dir, views_dir, caller_rel, partial_name)
    if partial_name.include?("/")
      dir = File.dirname(partial_name)
      base = File.basename(partial_name)
      cand = File.join(views_dir, dir, "_#{base}.html.erb")
    else
      caller_dir = File.dirname(File.join(app_dir, caller_rel))
      cand = File.join(caller_dir, "_#{partial_name}.html.erb")
    end
    return nil unless File.file?(cand)
    Pathname.new(cand).relative_path_from(Pathname.new(app_dir)).to_s
  end

  def propagate_partial_locals(app_dir, views_dir, caller_rel, partial_name, pairs_src, env, classes, erb_templates)
    target_rel = resolve_partial_rel_path(app_dir, views_dir, caller_rel, partial_name)
    return unless target_rel
    target = (erb_templates[target_rel] ||= { "ivars" => {}, "locals" => {} })
    pairs_src.scan(/([a-z_][a-zA-Z0-9_]*):\s*([^,]+)/) do |k, expr|
      ty = env[expr.strip] || infer_simple_ruby_expr_type(expr.strip, env, classes)
      target["locals"][k] ||= ty if ty
    end
  end

  # Lightweight RBS type parser covering the core RBS surface without external gems.
  def parse_rbs_type(raw)
    t = raw.strip
    return "untyped" if t.empty? || t == "untyped" || t == "top" || t == "Object" || t == "BasicObject"
    return "nil" if t == "nil" || t == "NilClass" || t == "void"
    return "bool" if t == "bool" || t == "TrueClass" || t == "FalseClass"
    return "integer" if t == "Integer"
    return "float" if t == "Float"
    return "string" if t == "String"
    return "safe_buffer" if t == "ActiveSupport::SafeBuffer"
    return "symbol" if t == "Symbol"
    return "date" if t == "Date"
    return "time" if t == "Time" || t == "DateTime" || t == "ActiveSupport::TimeWithZone"
    return "self_instance" if t == "self" || t == "instance"

    if t.end_with?("?")
      inner = parse_rbs_type(t[0..-2])
      return "untyped" if inner == "untyped"
      return { "union" => [inner, "nil"] }
    end

    if t.include?("|") && !t.include?("[")
      parts = t.split("|").map { |p| parse_rbs_type(p) }.uniq
      return "untyped" if parts.include?("untyped")
      return parts.length == 1 ? parts[0] : { "union" => parts }
    end

    if t =~ /\AArray\[(.+)\]\z/
      return { "array" => parse_rbs_type(Regexp.last_match(1)) }
    end
    if t =~ /\AHash\[([^,]+),\s*(.+)\]\z/
      return { "hash" => [parse_rbs_type(Regexp.last_match(1)), parse_rbs_type(Regexp.last_match(2))] }
    end
    if t =~ /\A(?:ActiveRecord::Relation|ActiveRecord::Associations::CollectionProxy)\[([A-Z][A-Za-z0-9_:]*)\]\z/
      return { "relation" => Regexp.last_match(1) }
    end
    if t =~ /\A::?([A-Z][A-Za-z0-9_:]*)\z/
      return { "class" => Regexp.last_match(1) }
    end
    if t =~ /\A[A-Z][A-Za-z0-9_:]*\z/
      return { "class" => t }
    end
    "untyped"
  end

  def parse_rbs_params(param_str)
    return [] if param_str.nil? || param_str.strip.empty?
    out = []
    # Split top-level commas (outside [...])
    parts = []
    depth = 0
    cur = +""
    param_str.each_char do |ch|
      if ch == "[" || ch == "("
        depth += 1
        cur << ch
      elsif ch == "]" || ch == ")"
        depth -= 1
        cur << ch
      elsif ch == "," && depth == 0
        parts << cur.strip
        cur = +""
      else
        cur << ch
      end
    end
    parts << cur.strip unless cur.strip.empty?

    parts.each_with_index do |p, idx|
      next if p.start_with?("*", "&") || p.include?(":")
      toks = p.sub(/\A\?/, "").strip.split(/\s+/)
      if toks.length >= 2 && toks[-1] =~ /\A[a-z_][a-zA-Z0-9_]*\z/
        pname = toks.pop
        ptype = parse_rbs_type(toks.join(" "))
        out << { "name" => pname, "kind" => "req", "type" => ptype }
      else
        out << { "name" => "arg#{idx}", "kind" => "req", "type" => parse_rbs_type(p) }
      end
    end
    out
  end

  def parse_rbs_dir(rbs_dir, classes)
    return unless rbs_dir && Dir.exist?(rbs_dir)

    Dir.glob(File.join(rbs_dir, "**", "*.rbs")).sort.each do |file|
      ns_stack = []
      File.foreach(file) do |line|
        stripped = line.sub(/#.*\z/, "").strip
        next if stripped.empty?

        if stripped =~ /\A(?:class|module)\s+([A-Z][A-Za-z0-9_:]*)(?:\s*<\s*([A-Z][A-Za-z0-9_:]*))?/
          nm = Regexp.last_match(1)
          sup = Regexp.last_match(2)
          full = ns_stack.empty? || nm.include?("::") ? nm.sub(/\A::/, "") : "#{ns_stack.last}::#{nm}"
          ns_stack.push(full)
          entry = ensure_class(classes, full)
          entry["superclass"] = sup.sub(/\A::/, "") if sup
        elsif stripped == "end"
          ns_stack.pop unless ns_stack.empty?
        elsif !ns_stack.empty? && stripped =~ /\A(@[a-z_][a-zA-Z0-9_]*):\s*(.+)\z/
          entry = ensure_class(classes, ns_stack.last)
          entry["ivars"][Regexp.last_match(1)] = parse_rbs_type(Regexp.last_match(2))
        elsif !ns_stack.empty? && stripped =~ /\Adef\s+(self\.)?([a-zA-Z0-9_]+[!?=]?|[+\-*\/%<>=~^&|\[\]]+):\s*(?:\(([^)]*)\)\s*)?->\s*(.+)\z/
          is_sing = !Regexp.last_match(1).nil?
          mname = Regexp.last_match(2)
          pstr = Regexp.last_match(3)
          rstr = Regexp.last_match(4).split("|").first.strip # primary overload if multi-line omitted
          rstr = Regexp.last_match(4).strip unless Regexp.last_match(4).include?("->")
          entry = ensure_class(classes, ns_stack.last)
          bucket = is_sing ? entry["methods"]["singleton"] : entry["methods"]["instance"]
          bucket[mname] = {
            "params" => parse_rbs_params(pstr),
            "return" => parse_rbs_type(rstr)
          }
        end
      end
    end
  end

  def extract(app_dir:, rbs_dir: nil, schema_path: nil)
    classes = {}
    erb_templates = {}

    if app_dir
      table_to_class = parse_models(app_dir, classes)
      sp = schema_path || File.join(app_dir, "db", "schema.rb")
      parse_schema(sp, classes, table_to_class)
      parse_controllers_and_views(app_dir, classes, erb_templates)
      default_sig = File.join(app_dir, "sig")
      parse_rbs_dir(default_sig, classes) if Dir.exist?(default_sig)
    elsif schema_path
      parse_schema(schema_path, classes, {})
    end

    parse_rbs_dir(rbs_dir, classes) if rbs_dir

    # Clean empty class & template entries
    classes.reject! do |_k, v|
      v["ar_columns"].empty? && v["ivars"].empty? &&
        v["methods"]["instance"].empty? && v["methods"]["singleton"].empty?
    end
    erb_templates.reject! { |_k, v| v["ivars"].empty? && v["locals"].empty? }

    {
      "schema_version" => 1,
      "generator" => "rubun-extract-type-hints",
      "classes" => classes,
      "erb_templates" => erb_templates
    }
  end
end

if __FILE__ == $PROGRAM_NAME
  app_dir = nil
  rbs_dir = nil
  schema_path = nil
  out_path = nil

  OptionParser.new do |o|
    o.banner = "Usage: ruby scripts/extract_type_hints.rb --app DIR [--rbs-dir DIR] [--schema FILE] [-o FILE]"
    o.on("--app DIR", "Rails/Ruby application root directory") { |v| app_dir = File.expand_path(v) }
    o.on("--rbs-dir DIR", "Additional RBS signatures directory") { |v| rbs_dir = File.expand_path(v) }
    o.on("--schema FILE", "Explicit db/schema.rb path") { |v| schema_path = File.expand_path(v) }
    o.on("-o", "--output FILE", "Output JSON path (default: stdout)") { |v| out_path = v }
  end.parse!

  if app_dir.nil? && rbs_dir.nil? && schema_path.nil?
    warn "Provide at least one of --app, --rbs-dir, or --schema"
    exit 1
  end

  doc = RubunTypeHintsExtractor.extract(app_dir: app_dir, rbs_dir: rbs_dir, schema_path: schema_path)
  json = JSON.pretty_generate(doc) + "\n"
  if out_path
    File.write(out_path, json)
  else
    puts json
  end
end
