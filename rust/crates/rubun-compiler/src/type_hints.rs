//! Tool-agnostic static type hint ingestion for Issue #16.
//!
//! Consumes `--type-hints <file.json>` (emittable by `roundhouse --check`, RBS/Steep
//! extractors, or `scripts/extract_type_hints.rb`). Every optimization driven by these
//! hints in `rubun` MUST remain optimistic + guarded at runtime (class/tag/epoch check
//! with cold CRuby fallback), guaranteeing 100% CRuby/Rails parity and zero UB even when
//! runtime mocks, `nil`, `ActiveSupport::SafeBuffer`, or monkey-patches violate static types.

#![allow(dead_code)]

use crate::ast_util::cid_str;
use ruby_prism::{CallNode, Node};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeRef {
    Untyped,
    Nil,
    Bool,
    Integer,
    Float,
    String,
    SafeBuffer,
    Symbol,
    Date,
    Time,
    SelfInstance,
    Class(String),
    Array(Box<TypeRef>),
    Hash(Box<TypeRef>, Box<TypeRef>),
    Relation(String),
    Union(Vec<TypeRef>),
}

impl Default for TypeRef {
    fn default() -> Self {
        TypeRef::Untyped
    }
}

impl TypeRef {
    pub fn from_json_value(v: &serde_json::Value) -> Self {
        match v {
            serde_json::Value::String(s) => match s.as_str() {
                "nil" | "NilClass" | "void" => TypeRef::Nil,
                "bool" | "boolean" | "TrueClass" | "FalseClass" => TypeRef::Bool,
                "integer" | "Integer" => TypeRef::Integer,
                "float" | "Float" => TypeRef::Float,
                "string" | "String" => TypeRef::String,
                "safe_buffer" | "ActiveSupport::SafeBuffer" => TypeRef::SafeBuffer,
                "symbol" | "Symbol" => TypeRef::Symbol,
                "date" | "Date" => TypeRef::Date,
                "time" | "Time" | "datetime" | "DateTime" | "ActiveSupport::TimeWithZone" => {
                    TypeRef::Time
                }
                "self_instance" | "self" => TypeRef::SelfInstance,
                "untyped" | "top" | "Object" | "" => TypeRef::Untyped,
                other => {
                    if let Some(base) = other.strip_suffix('?') {
                        let inner = TypeRef::from_json_value(&serde_json::Value::String(
                            base.to_string(),
                        ));
                        if inner == TypeRef::Untyped {
                            TypeRef::Untyped
                        } else {
                            TypeRef::Union(vec![inner, TypeRef::Nil])
                        }
                    } else {
                        TypeRef::Class(other.to_string())
                    }
                }
            },
            serde_json::Value::Object(map) => {
                if let Some(c) = map.get("class").and_then(|x| x.as_str()) {
                    return TypeRef::Class(c.to_string());
                }
                if let Some(r) = map.get("relation").and_then(|x| x.as_str()) {
                    return TypeRef::Relation(r.to_string());
                }
                if let Some(elem) = map.get("array") {
                    return TypeRef::Array(Box::new(TypeRef::from_json_value(elem)));
                }
                if let Some(kv) = map.get("hash").and_then(|x| x.as_array()) {
                    if kv.len() == 2 {
                        return TypeRef::Hash(
                            Box::new(TypeRef::from_json_value(&kv[0])),
                            Box::new(TypeRef::from_json_value(&kv[1])),
                        );
                    }
                }
                if let Some(items) = map.get("union").and_then(|x| x.as_array()) {
                    let mut members: Vec<TypeRef> = items
                        .iter()
                        .map(TypeRef::from_json_value)
                        .collect();
                    if members.iter().any(|m| matches!(m, TypeRef::Untyped)) {
                        return TypeRef::Untyped;
                    }
                    if members.len() == 1 {
                        return members.pop().unwrap();
                    }
                    if !members.is_empty() {
                        return TypeRef::Union(members);
                    }
                }
                TypeRef::Untyped
            }
            _ => TypeRef::Untyped,
        }
    }

    pub fn is_int_or_nil(&self) -> bool {
        match self {
            TypeRef::Integer => true,
            TypeRef::Union(ms) => {
                let mut has_int = false;
                for m in ms {
                    match m {
                        TypeRef::Integer => has_int = true,
                        TypeRef::Nil => {}
                        _ => return false,
                    }
                }
                has_int
            }
            _ => false,
        }
    }

    pub fn is_str_or_nil(&self) -> bool {
        match self {
            TypeRef::String => true,
            TypeRef::Union(ms) => {
                let mut has_str = false;
                for m in ms {
                    match m {
                        TypeRef::String => has_str = true,
                        TypeRef::Nil => {}
                        _ => return false,
                    }
                }
                has_str
            }
            _ => false,
        }
    }

    pub fn is_safe_buffer_or_nil(&self) -> bool {
        match self {
            TypeRef::SafeBuffer => true,
            TypeRef::Union(ms) => {
                let mut has_sb = false;
                for m in ms {
                    match m {
                        TypeRef::SafeBuffer => has_sb = true,
                        TypeRef::Nil => {}
                        _ => return false,
                    }
                }
                has_sb
            }
            _ => false,
        }
    }

    /// Returns the single concrete Ruby class name for guarded receiver specialization.
    /// Nullable unions like `Class("Item") | Nil` safely return `Some("Item")` because
    /// runtime `RubunDirectCache` (`fast_class_of(recv) == cached_class`) rejects `nil`
    /// in the same single pointer comparison.
    pub fn concrete_class(&self) -> Option<&str> {
        match self {
            TypeRef::Class(c) => Some(c.as_str()),
            TypeRef::Union(ms) => {
                let mut found: Option<&str> = None;
                for m in ms {
                    match m {
                        TypeRef::Nil => {}
                        TypeRef::Class(c) => {
                            if found.is_some() {
                                return None;
                            }
                            found = Some(c.as_str());
                        }
                        _ => return None,
                    }
                }
                found
            }
            _ => None,
        }
    }

    /// Element type when iterating an Array or ActiveRecord::Relation with `.each`/`.map`.
    pub fn iter_element_type(&self) -> Option<TypeRef> {
        match self {
            TypeRef::Array(inner) => Some((**inner).clone()),
            TypeRef::Relation(cls) => Some(TypeRef::Class(cls.clone())),
            TypeRef::Union(ms) => {
                let mut found: Option<TypeRef> = None;
                for m in ms {
                    match m {
                        TypeRef::Nil => {}
                        TypeRef::Array(inner) => {
                            if found.is_some() {
                                return None;
                            }
                            found = Some((**inner).clone());
                        }
                        TypeRef::Relation(cls) => {
                            if found.is_some() {
                                return None;
                            }
                            found = Some(TypeRef::Class(cls.clone()));
                        }
                        _ => return None,
                    }
                }
                found
            }
            _ => None,
        }
    }

    pub fn hash_value_type(&self) -> Option<TypeRef> {
        match self {
            TypeRef::Hash(_, v) => Some((**v).clone()),
            TypeRef::Union(ms) => {
                let mut found: Option<TypeRef> = None;
                for m in ms {
                    match m {
                        TypeRef::Nil => {}
                        TypeRef::Hash(_, v) => {
                            if found.is_some() {
                                return None;
                            }
                            found = Some((**v).clone());
                        }
                        _ => return None,
                    }
                }
                found
            }
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for TypeRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let v = serde_json::Value::deserialize(deserializer)?;
        Ok(TypeRef::from_json_value(&v))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ColHint {
    #[serde(rename = "type", default)]
    pub col_type: TypeRef,
    #[serde(default)]
    pub nullable: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ParamHint {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(rename = "type", default)]
    pub param_type: TypeRef,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MethodEffects {
    #[serde(default)]
    pub mutates_self: Option<bool>,
    #[serde(default)]
    pub pure_no_backref: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MethodHint {
    #[serde(default)]
    pub params: Vec<ParamHint>,
    #[serde(rename = "return", default)]
    pub return_type: TypeRef,
    #[serde(default)]
    pub effects: MethodEffects,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ClassMethodsHint {
    #[serde(default)]
    pub instance: HashMap<String, MethodHint>,
    #[serde(default)]
    pub singleton: HashMap<String, MethodHint>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ClassHint {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub superclass: Option<String>,
    #[serde(default)]
    pub closed_subclasses: bool,
    #[serde(default)]
    pub ar_columns: HashMap<String, ColHint>,
    #[serde(default)]
    pub ivars: HashMap<String, TypeRef>,
    #[serde(default)]
    pub methods: ClassMethodsHint,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ErbHint {
    #[serde(default)]
    pub ivars: HashMap<String, TypeRef>,
    #[serde(default)]
    pub locals: HashMap<String, TypeRef>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TypeHints {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub generator: String,
    #[serde(default)]
    pub classes: HashMap<String, ClassHint>,
    #[serde(default)]
    pub erb_templates: HashMap<String, ErbHint>,
}

impl TypeHints {
    pub fn load_file(path: &Path) -> Result<(Self, Vec<u8>), String> {
        let bytes = fs::read(path)
            .map_err(|e| format!("Failed to read --type-hints {}: {}", path.display(), e))?;
        let parsed: TypeHints = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid --type-hints JSON {}: {}", path.display(), e))?;
        if parsed.schema_version != 0 && parsed.schema_version != 1 {
            return Err(format!(
                "Unsupported --type-hints schema_version {} (expected 1)",
                parsed.schema_version
            ));
        }
        Ok((parsed, bytes))
    }

    pub fn is_empty(&self) -> bool {
        self.classes.is_empty() && self.erb_templates.is_empty()
    }

    pub fn is_ar_model(&self, cls: &str) -> bool {
        let mut cur = Some(cls);
        let mut depth = 0;
        while let Some(name) = cur {
            if depth > 16 {
                break;
            }
            depth += 1;
            if let Some(ch) = self.classes.get(name) {
                if ch.kind == "ar_model" || !ch.ar_columns.is_empty() {
                    return true;
                }
                cur = ch.superclass.as_deref();
            } else {
                break;
            }
        }
        false
    }

    pub fn lookup_ar_column(&self, cls: &str, col: &str) -> Option<TypeRef> {
        let mut cur = Some(cls);
        let mut depth = 0;
        while let Some(name) = cur {
            if depth > 16 {
                break;
            }
            depth += 1;
            if let Some(ch) = self.classes.get(name) {
                if let Some(c) = ch.ar_columns.get(col) {
                    if c.nullable && !matches!(c.col_type, TypeRef::Untyped | TypeRef::Union(_)) {
                        return Some(TypeRef::Union(vec![c.col_type.clone(), TypeRef::Nil]));
                    }
                    return Some(c.col_type.clone());
                }
                cur = ch.superclass.as_deref();
            } else {
                break;
            }
        }
        None
    }

    pub fn lookup_method(&self, cls: &str, is_singleton: bool, method: &str) -> Option<&MethodHint> {
        let mut cur = Some(cls);
        let mut depth = 0;
        while let Some(name) = cur {
            if depth > 16 {
                break;
            }
            depth += 1;
            if let Some(ch) = self.classes.get(name) {
                let table = if is_singleton {
                    &ch.methods.singleton
                } else {
                    &ch.methods.instance
                };
                if let Some(m) = table.get(method) {
                    return Some(m);
                }
                cur = ch.superclass.as_deref();
            } else {
                break;
            }
        }
        None
    }

    pub fn lookup_ivar(&self, cls: &str, ivar: &str) -> Option<&TypeRef> {
        let mut cur = Some(cls);
        let mut depth = 0;
        while let Some(name) = cur {
            if depth > 16 {
                break;
            }
            depth += 1;
            if let Some(ch) = self.classes.get(name) {
                if let Some(t) = ch.ivars.get(ivar) {
                    return Some(t);
                }
                cur = ch.superclass.as_deref();
            } else {
                break;
            }
        }
        None
    }

    pub fn lookup_erb(&self, rel_path: &str) -> Option<&ErbHint> {
        let norm = rel_path.trim_start_matches("./").trim_start_matches('/');
        self.erb_templates
            .get(norm)
            .or_else(|| self.erb_templates.get(rel_path))
    }

    /// Resolve the return type of `recv_cls.method` (checking explicit method hints first,
    /// then ActiveRecord schema columns for 0-arg instance readers).
    pub fn resolve_call_return(
        &self,
        recv_cls: &str,
        is_singleton: bool,
        method: &str,
        arg_count: usize,
    ) -> Option<TypeRef> {
        if let Some(m) = self.lookup_method(recv_cls, is_singleton, method) {
            if m.return_type != TypeRef::Untyped {
                if m.return_type == TypeRef::SelfInstance {
                    return Some(TypeRef::Class(recv_cls.to_string()));
                }
                return Some(m.return_type.clone());
            }
        }
        if !is_singleton && arg_count == 0 {
            if let Some(col_ty) = self.lookup_ar_column(recv_cls, method) {
                return Some(col_ty);
            }
        }
        None
    }
}

/// Core Ruby / Rails method names that must never be routed through `RubunArIC`
/// even if a database table happens to have a column with the same name.
pub fn is_core_non_ar_col_name(name: &str) -> bool {
    matches!(
        name,
        "class"
            | "object_id"
            | "hash"
            | "to_s"
            | "to_i"
            | "to_f"
            | "to_a"
            | "to_h"
            | "to_sym"
            | "inspect"
            | "nil?"
            | "empty?"
            | "blank?"
            | "present?"
            | "presence"
            | "frozen?"
            | "freeze"
            | "dup"
            | "clone"
            | "size"
            | "length"
            | "count"
            | "first"
            | "last"
            | "keys"
            | "values"
            | "each"
            | "map"
            | "select"
            | "reject"
            | "find"
            | "any?"
            | "none?"
            | "one?"
            | "all?"
            | "sum"
            | "min"
            | "max"
            | "uniq"
            | "compact"
            | "flatten"
            | "sort"
            | "reverse"
            | "strip"
            | "downcase"
            | "upcase"
            | "bytesize"
            | "chars"
            | "bytes"
            | "lines"
            | "split"
            | "join"
            | "include?"
            | "start_with?"
            | "end_with?"
            | "html_safe"
            | "to_json"
            | "as_json"
            | "iso8601"
            | "to_param"
            | "new"
            | "call"
            | "render"
            | "params"
            | "request"
            | "response"
            | "session"
            | "headers"
            | "cookies"
            | "flash"
            | "logger"
            | "method"
            | "format"
            | "action"
            | "controller"
            | "errors"
            | "valid?"
            | "save"
            | "update"
            | "destroy"
            | "delete"
            | "create"
            | "reload"
            | "persisted?"
            | "new_record?"
            | "destroyed?"
            | "attributes"
            | "changes"
            | "changed?"
    )
}

fn schema_str_or_sym_arg(node: &Node<'_>) -> Option<String> {
    if let Some(s) = node.as_string_node() {
        return std::str::from_utf8(s.unescaped()).ok().map(|v| v.to_string());
    }
    if let Some(sym) = node.as_symbol_node() {
        return std::str::from_utf8(sym.unescaped()).ok().map(|v| v.to_string());
    }
    None
}

fn schema_kwarg_val<'a>(call: &CallNode<'a>, key: &str) -> Option<Node<'a>> {
    let args = call.arguments()?;
    for arg in args.arguments().iter() {
        let elements = if let Some(kh) = arg.as_keyword_hash_node() {
            Some(kh.elements())
        } else if let Some(h) = arg.as_hash_node() {
            Some(h.elements())
        } else {
            None
        };
        if let Some(elems) = elements {
            for el in elems.iter() {
                if let Some(assoc) = el.as_assoc_node() {
                    if schema_str_or_sym_arg(&assoc.key()).as_deref() == Some(key) {
                        return Some(assoc.value());
                    }
                }
            }
        }
    }
    None
}

fn collect_create_table_columns(call: &CallNode<'_>, cols: &mut HashSet<String>) {
    let id_is_false = schema_kwarg_val(call, "id")
        .map(|v| v.as_false_node().is_some())
        .unwrap_or(false);
    if !id_is_false {
        cols.insert("id".to_string());
    }
    let Some(block_node) = call.block().and_then(|b| b.as_block_node()) else {
        return;
    };
    let Some(body) = block_node.body() else {
        return;
    };
    let Some(stmts) = body.as_statements_node() else {
        return;
    };
    for stmt in stmts.body().iter() {
        let Some(c) = stmt.as_call_node() else {
            continue;
        };
        let mname = cid_str(&c.name());
        match mname {
            "index" | "check_constraint" | "foreign_key" | "exclusion_constraint"
            | "unique_constraint" => continue,
            "timestamps" => {
                cols.insert("created_at".to_string());
                cols.insert("updated_at".to_string());
            }
            "references" | "belongs_to" => {
                if let Some(args) = c.arguments() {
                    if let Some(first) = args.arguments().iter().next() {
                        if let Some(base) = schema_str_or_sym_arg(&first) {
                            let fk = format!("{}_id", base);
                            if !is_core_non_ar_col_name(&fk) {
                                cols.insert(fk);
                            }
                            let poly = schema_kwarg_val(&c, "polymorphic")
                                .map(|v| v.as_false_node().is_none() && v.as_nil_node().is_none())
                                .unwrap_or(false);
                            if poly {
                                let ft = format!("{}_type", base);
                                if !is_core_non_ar_col_name(&ft) {
                                    cols.insert(ft);
                                }
                            }
                        }
                    }
                }
            }
            "string" | "text" | "integer" | "bigint" | "float" | "decimal" | "numeric"
            | "datetime" | "timestamp" | "time" | "date" | "binary" | "blob" | "boolean"
            | "json" | "jsonb" | "uuid" | "virtual" | "enum" | "citext" | "inet" | "cidr"
            | "macaddr" | "hstore" | "primary_key" | "column" => {
                if let Some(args) = c.arguments() {
                    if let Some(first) = args.arguments().iter().next() {
                        if let Some(cname) = schema_str_or_sym_arg(&first) {
                            if !cname.is_empty() && !is_core_non_ar_col_name(&cname) {
                                cols.insert(cname);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn walk_schema_node(node: &Node<'_>, cols: &mut HashSet<String>) {
    if let Some(prog) = node.as_program_node() {
        for s in prog.statements().body().iter() {
            walk_schema_node(&s, cols);
        }
        return;
    }
    if let Some(stmts) = node.as_statements_node() {
        for s in stmts.body().iter() {
            walk_schema_node(&s, cols);
        }
        return;
    }
    if let Some(call) = node.as_call_node() {
        let mname = cid_str(&call.name());
        if mname == "create_table" {
            collect_create_table_columns(&call, cols);
            return;
        }
        if mname == "add_column" {
            if let Some(args) = call.arguments() {
                if let Some(second) = args.arguments().iter().nth(1) {
                    if let Some(cname) = schema_str_or_sym_arg(&second) {
                        if !cname.is_empty() && !is_core_non_ar_col_name(&cname) {
                            cols.insert(cname);
                        }
                    }
                }
            }
            return;
        }
        if let Some(block) = call.block().and_then(|b| b.as_block_node()) {
            if let Some(body) = block.body() {
                walk_schema_node(&body, cols);
            }
        }
    }
}

/// Zero-config extraction of ActiveRecord column names from `db/schema.rb` using Prism.
pub fn parse_schema_columns_from_bytes(bytes: &[u8]) -> HashSet<String> {
    let mut cols = HashSet::new();
    let parsed = ruby_prism::parse(bytes);
    walk_schema_node(&parsed.node(), &mut cols);
    cols
}

pub fn parse_schema_columns_from_rails_app(app_dir: &Path) -> HashSet<String> {
    let schema_path = app_dir.join("db").join("schema.rb");
    match fs::read(&schema_path) {
        Ok(bytes) => parse_schema_columns_from_bytes(&bytes),
        Err(_) => HashSet::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_schema_v1_and_lookup() {
        let raw = r#"{
            "schema_version": 1,
            "generator": "test",
            "classes": {
                "Item": {
                    "kind": "ar_model",
                    "superclass": "ApplicationRecord",
                    "closed_subclasses": true,
                    "ar_columns": {
                        "id": { "type": "integer", "nullable": false },
                        "title": { "type": "string", "nullable": false },
                        "wip_limit": { "type": "integer", "nullable": true }
                    },
                    "methods": {
                        "instance": {
                            "tag_list": { "params": [], "return": { "array": "string" } },
                            "excerpt": { "params": [], "return": "string" }
                        }
                    }
                }
            },
            "erb_templates": {
                "app/views/boards/show.html.erb": {
                    "ivars": {
                        "@board": { "class": "Board" },
                        "@items": { "array": { "class": "Item" } },
                        "@items_by_column": { "hash": ["integer", { "array": { "class": "Item" } }] }
                    },
                    "locals": {
                        "item": { "class": "Item" }
                    }
                }
            }
        }"#;
        let hints: TypeHints = serde_json::from_str(raw).unwrap();
        assert!(hints.is_ar_model("Item"));
        assert!(hints.lookup_ar_column("Item", "id").unwrap().is_int_or_nil());
        assert!(hints.lookup_ar_column("Item", "wip_limit").unwrap().is_int_or_nil());
        assert!(hints.lookup_ar_column("Item", "title").unwrap().is_str_or_nil());
        let tl = hints.resolve_call_return("Item", false, "tag_list", 0).unwrap();
        assert_eq!(tl.iter_element_type(), Some(TypeRef::String));

        let erb = hints.lookup_erb("./app/views/boards/show.html.erb").unwrap();
        assert_eq!(erb.ivars.get("@board").unwrap().concrete_class(), Some("Board"));
        assert_eq!(
            erb.ivars.get("@items").unwrap().iter_element_type(),
            Some(TypeRef::Class("Item".to_string()))
        );
        let hv = erb.ivars.get("@items_by_column").unwrap().hash_value_type().unwrap();
        assert_eq!(hv.iter_element_type(), Some(TypeRef::Class("Item".to_string())));
    }

    #[test]
    fn parse_rails_schema_rb_columns() {
        let schema = br#"
ActiveRecord::Schema[8.1].define(version: 2026_12_15_000000) do
  create_table "items", force: :cascade do |t|
    t.string "title", null: false
    t.integer "position"
    t.boolean "archived"
    t.references :board, null: false
    t.belongs_to :owner, polymorphic: true
    t.timestamps
    t.index ["board_id"], name: "idx_board"
  end

  create_table "join_rows", id: false do |t|
    t.bigint "item_id"
    t.string "format"
  end

  add_column :items, :slug, :string
end
"#;
        let cols = parse_schema_columns_from_bytes(schema);
        assert!(cols.contains("id"));
        assert!(cols.contains("title"));
        assert!(cols.contains("position"));
        assert!(cols.contains("archived"));
        assert!(cols.contains("board_id"));
        assert!(cols.contains("owner_id"));
        assert!(cols.contains("owner_type"));
        assert!(cols.contains("created_at"));
        assert!(cols.contains("updated_at"));
        assert!(cols.contains("item_id"));
        assert!(cols.contains("slug"));
        assert!(!cols.contains("format"));
        assert!(!cols.contains("idx_board"));
    }
}
