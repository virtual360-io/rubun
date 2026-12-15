//! Tool-agnostic static type hint ingestion for Issue #16.
//!
//! Consumes `--type-hints <file.json>` (emittable by `roundhouse --check`, RBS/Steep
//! extractors, or `scripts/extract_type_hints.rb`). Every optimization driven by these
//! hints in `rubun` MUST remain optimistic + guarded at runtime (class/tag/epoch check
//! with cold CRuby fallback), guaranteeing 100% CRuby/Rails parity and zero UB even when
//! runtime mocks, `nil`, `ActiveSupport::SafeBuffer`, or monkey-patches violate static types.

#![allow(dead_code)]

use serde::Deserialize;
use std::collections::HashMap;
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
}
