use crate::ast_util::{
    bytes_string, cid_str, cid_string, extract_block_own_locals, extract_lambda_own_locals,
    fnv1a_hex, integer_to_i64, is_supported_node, loc_key, node_type_name, resolve_const_path_str,
    single_body_stmt, NodeKey,
};
use crate::loader::ParsedFile;
use crate::type_hints::{TypeHints, TypeRef};
use ruby_prism::{BlockNode, CallNode, DefNode, LambdaNode, Node, Visit};
use std::collections::{HashMap, HashSet, VecDeque};

fn is_static_const_path_for_defined(node: &Node<'_>) -> bool {
    if node.as_constant_read_node().is_some() {
        true
    } else if let Some(cp) = node.as_constant_path_node() {
        match cp.parent() {
            None => true,
            Some(p) => is_static_const_path_for_defined(&p),
        }
    } else {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    Public = 0,
    Private = 1,
    Protected = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArityKind {
    Fixed,
    Vararg,
    CrubyFrame,
    MemoIvarReader,
    YarvFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualEntry {
    None,
    Method,
    IvarReader,
    IvarWriter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrKind {
    Reader,
    Writer,
}

pub struct InlineLocalLambda<'a> {
    pub write_key: NodeKey,
    pub rhs_node: Node<'a>,
    pub params: Vec<String>,
    pub own_locals: Vec<String>,
    pub body: Option<Node<'a>>,
    pub is_block_pass_safe: bool,
}

pub struct MethodInfo<'a> {
    pub sym_hash: String,
    pub c_name: String,
    pub ov_sym: String,
    pub owner_path: String,
    pub name: String,
    pub is_singleton: bool,
    pub in_sclass: bool,
    pub visibility: Visibility,
    pub file_id: usize,
    pub def_node: DefNode<'a>,
    pub nesting: Vec<String>,
    pub conditional: bool,
    pub arity_kind: ArityKind,
    pub fixed_arity: usize,
    pub fallback_reason: Option<String>,
    pub uses_super: bool,
    pub uses_yield: bool,
    pub uses_keywords: bool,
    pub has_rescue: bool,
    pub has_block_param: bool,
    pub forward_only_block_param: Option<String>,
    pub anon_forward_block: bool,
    pub has_non_inlined_block: bool,
    pub has_inlined_loop: bool,
    pub non_inlined_blocks_in_loop: usize,
    pub captured_locals: HashSet<String>,
    pub inlined_captured_locals: HashSet<String>,
    pub all_locals: Vec<String>,
    pub unboxed_int_fn: bool,
    pub ambiguous: bool,
    pub dual_entry: DualEntry,
    pub dual_ivar_name: Option<String>,
    pub memo_ivar_name: Option<String>,
    pub guarded_ivar_reader: Option<(String, String, bool, Option<String>, Option<i64>)>,
    pub timestamp_ivar_reader: Option<(Option<String>, String, String, Option<i64>)>,
    pub date_ivar_reader: Option<(Option<String>, String, Option<i64>)>,
    pub has_nokw_fast_entry: bool,
    pub has_kwfast_entry: bool,
    pub kwfast_req_pos: usize,
    pub kwfast_opt_pos: usize,
    pub kwfast_kw_names: Vec<String>,
    pub kwfast_req_kws: Vec<bool>,
    pub kwfast_has_kwrest: bool,
    pub has_data_new_kw: bool,
    pub has_fused_to_h: bool,
    pub hoist_guard_count: usize,
    pub may_clobber_backref: bool,
    pub reads_backref: bool,
    pub has_native_kernel: bool,
    pub has_to_enum_scan_kernel: bool,
    pub has_small_str_kernel: bool,
    pub has_byte_loop_kernel: bool,
    pub view_stream_count: usize,
    pub view_buf_est_cap: usize,
    pub view_buf_var: Option<String>,
    pub view_buf_append_only: bool,
    pub has_into_companion: bool,
    pub yjit_reachable: bool,
    pub needs_cfunc_frame: bool,
    pub flat_ast_nodes: usize,
    pub flat_ivar_writes: usize,
    pub flat_branch_arms: usize,
    pub total_branch_arms: usize,
    pub inline_local_lambdas: HashMap<String, InlineLocalLambda<'a>>,
}

pub struct AttrInfo {
    pub owner_path: String,
    pub method_name: String,
    pub ivar_name: String,
    pub kind: AttrKind,
    pub visibility: Visibility,
}

#[derive(Default)]
pub struct SemaStats {
    pub total_methods: usize,
    pub aot_fixed: usize,
    pub aot_vararg: usize,
    pub aot_cruby_frame: usize,
    pub aot_dual_entry: usize,
    pub aot_memo_ivar: usize,
    pub yarv_fallback: usize,
    pub unboxed_int_fns: usize,
    pub fallback_reasons: HashMap<String, usize>,
}

impl SemaStats {
    pub fn merge(&mut self, other: Self) {
        self.total_methods += other.total_methods;
        self.aot_fixed += other.aot_fixed;
        self.aot_vararg += other.aot_vararg;
        self.aot_cruby_frame += other.aot_cruby_frame;
        self.aot_dual_entry += other.aot_dual_entry;
        self.aot_memo_ivar += other.aot_memo_ivar;
        self.yarv_fallback += other.yarv_fallback;
        self.unboxed_int_fns += other.unboxed_int_fns;
        for (reason, count) in other.fallback_reasons {
            *self.fallback_reasons.entry(reason).or_default() += count;
        }
    }
}

pub fn is_inline_block_method(name: &str) -> bool {
    matches!(
        name,
        "each"
            | "each_with_index"
            | "each_with_object"
            | "each_cons"
            | "combination"
            | "map"
            | "collect"
            | "filter_map"
            | "select"
            | "filter"
            | "reject"
            | "any?"
            | "all?"
            | "none?"
            | "find"
            | "detect"
            | "count"
            | "flat_map"
            | "collect_concat"
            | "group_by"
            | "to_h"
            | "to_set"
            | "uniq"
            | "partition"
            | "sum"
            | "index_by"
            | "min_by"
            | "max_by"
            | "reduce"
            | "inject"
            | "sort_by"
            | "tap"
            | "then"
            | "yield_self"
            | "each_key"
            | "each_value"
            | "transform_values"
            | "times"
            | "upto"
            | "downto"
    )
}

const RUNTIME_FASTPATH_NAMES: &[&str] = &[
    "[]", "[]=", "fetch", "key?", "has_key?", "include?", "member?", "delete",
    "safe_concat", "safe_append=", "<<", "concat", "append=", "safe_expr_append=", "add_bind",
    "value", "_read_attribute", "read_attribute", "id", "fetch_value", "changed?", "change_to_attribute",
    "lookup", "visit", "serialize", "filter_param", "value_for_key",
    "column_for_attribute", "type_for_attribute", "resolve_attribute_name", "attribute_types",
    "type_cast", "quote_column_name", "quote_table_name",
    "connected_to_stack", "connection_handler",
    "from_database", "with_value_from_database", "forgetting_assignment",
    "value_for_database", "original_value", "original_value_for_database", "changed_in_place?",
    "initialized?", "has_been_read?", "came_from_user?",
    "groups_for", "build_handle", "filter", "instance",
    "__getobj__", "is_a?", "kind_of?", "respond_to?",
    "blank?", "present?", "presence", "html_safe?", "to_s",
    "unwrapped_html_escape", "html_escape", "h", "xml_name_escape",
    "tag_options", "content_tag_string", "self_closing_tag_string", "dom_id",
    "safe_join", "token_list", "class_names", "link_to",
    "iso8601", "xmlschema", "rfc3339",
    "escape_segment", "escape_path", "escape_fragment",
    "fetch_header", "get_header", "has_header?", "set_header",
    "local_level", "now", "now_cpu", "join", "write", "call", "invoke_before", "invoke_after",
    "attribute_aliases", "logger", "_reflections", "default_connection_handler",
    "__callbacks", "_validators", "table_name_prefix", "time_zone_aware_attributes",
    "immutable_strings_by_default", "backtrace_cleaner", "paper_trail_options",
    "parse_db_time", "parse_db_date", "format_db_date", "present_in_zone",
    "_raw_db_time_to_iso8601", "_raw_db_time_to_json", "_raw_db_time_utc_iso8601",
    "_rh_split_normalized_uniq", "_rh_first_present_line", "_rh_scan_prefiltered",
    "_rh_pure_memo_lookup_key", "_rh_pure_memo_store", "_rh_pure_memo_get", "_rh_pure_memo_put",
    "_rh_peer_batch_lookup", "read_snapshot_begin", "read_snapshot_end", "own_qcache",
    "dup_row_strings", "row_approx_bytes", "_cruby_decode_positional_rows",
    "encode_raw_json", "encode_escaped",
    "time_minus", "time_plus", "time_json", "utc_zone?", "utc_zone_name?",
    "squish", "squish!", "presence_in", "symbol_presence_in",
    "step?", "write_sql?", "column_value", "column_int", "column_int_opt",
    "column_bool", "column_bool_opt", "column_text", "column_text_opt",
    "lift_binds", "_attributes_snapshot", "pluck_sql", "preload_associations",
    "listening?", "render_start", "render_finish", "from_query_string",
];

const C_RUNTIME_OVERRIDDEN_NAMES: &[&str] = &[
    "visit", "add_bind", "safe_concat", "safe_append=", "safe_expr_append=",
    "fetch_value", "_read_attribute", "change_to_attribute", "lookup",
    "column_for_attribute", "type_for_attribute", "resolve_attribute_name", "attribute_types",
    "quote_column_name", "quote_table_name", "connected_to_stack", "connection_handler",
    "from_database", "with_value_from_database", "forgetting_assignment",
    "value_for_database", "original_value", "original_value_for_database", "changed_in_place?",
    "groups_for", "build_handle", "__getobj__", "filter_param", "value_for_key",
    "unwrapped_html_escape", "html_escape", "xml_name_escape", "local_level",
    "fetch_header", "get_header", "has_header?", "set_header",
    "attribute_aliases", "_reflections", "default_connection_handler",
    "symbolize_keys", "stringify_keys", "deep_symbolize_keys", "deep_stringify_keys",
    "iso8601", "xmlschema", "rfc3339",
    "safe_join", "token_list", "class_names", "link_to",
];

const POLY_YARV_NAMES: &[&str] = &[
    "call", "serialize", "deserialize", "type_cast", "each", "fetch", "[]", "[]=", "<<", "add",
    "value", "id", "new", "initialize", "to_s", "inspect", "==", "!=", "===", "<=>", "hash",
    "eql?", "method_missing", "respond_to?", "is_a?", "kind_of?", "freeze", "frozen?", "dup",
    "clone", "write", "join", "send", "public_send", "__send__",
];

fn is_builtin_fast_name(name: &str) -> bool {
    matches!(
        name,
        "!" | "nil?" | "zero?" | "empty?" | "blank?" | "present?" | "presence" | "class" | "name"
            | "keys" | "values" | "length" | "size" | "bytesize" | "to_s" | "to_i" | "to_f"
            | "to_a" | "to_h" | "to_set" | "to_sym" | "dup" | "freeze" | "frozen?" | "downcase"
            | "upcase" | "strip" | "b" | "ascii_only?" | "getbyte" | "setbyte" | "casecmp"
            | "casecmp?" | "first" | "last" | "pop" | "shift" | "clear" | "-@" | "+@" | "current"
            | "+" | "-" | "*" | "/" | "%" | "<" | "<=" | ">" | ">=" | "==" | "!=" | "===" | "<<"
            | ">>" | "&" | "|" | "^" | "[]" | "[]=" | "push" | "concat" | "unshift" | "join"
            | "key?" | "has_key?" | "delete" | "include?" | "start_with?" | "end_with?" | "fetch"
            | "is_a?" | "kind_of?" | "equal?" | "respond_to?" | "merge" | "merge!" | "compact"
            | "compact!" | "flatten" | "uniq" | "reverse" | "sort" | "slice" | "except"
            | "values_at" | "dig" | "any?" | "positive?" | "negative?" | "abs"
    )
}

pub struct Sema<'a> {
    pub files: &'a [ParsedFile<'a>],
    pub abi_cost_model: bool,
    pub type_hints: Option<&'a TypeHints>,
    pub methods: Vec<MethodInfo<'a>>,
    pub attrs: Vec<AttrInfo>,
    pub aot_method_names: HashSet<String>,
    pub yarv_method_names: HashSet<String>,
    pub pure_aot_method_names: HashSet<String>,
    pub ts_or_date_reader_names: HashSet<String>,
    pub struct_member_names: HashSet<String>,
    pub typed_aot_methods: HashSet<(String, bool, String)>,
    pub ruby2_keywords_methods: HashSet<(String, bool, String)>,
    pub node_to_method: HashMap<NodeKey, usize>,
    pub node_to_attrs: HashMap<NodeKey, Vec<usize>>,
    pub singleton_registry: HashMap<String, HashMap<String, usize>>,
    pub instance_registry: HashMap<String, HashMap<String, usize>>,
    pub class_parents: HashMap<String, String>,
    pub plain_classes: HashSet<String>,
    pub subclasses: HashMap<String, HashSet<String>>,
    per_file_method_occ: HashMap<(usize, String, bool, String), usize>,
    pub stats: SemaStats,
}

impl<'a> Sema<'a> {
    pub fn new(files: &'a [ParsedFile<'a>], abi_cost_model: bool) -> Self {
        Self::new_with_hints(files, abi_cost_model, None)
    }

    pub fn new_with_hints(
        files: &'a [ParsedFile<'a>],
        abi_cost_model: bool,
        type_hints: Option<&'a TypeHints>,
    ) -> Self {
        Self {
            files,
            abi_cost_model,
            type_hints,
            methods: Vec::new(),
            attrs: Vec::new(),
            aot_method_names: HashSet::new(),
            yarv_method_names: HashSet::new(),
            pure_aot_method_names: HashSet::new(),
            ts_or_date_reader_names: HashSet::new(),
            struct_member_names: HashSet::new(),
            typed_aot_methods: HashSet::new(),
            ruby2_keywords_methods: HashSet::new(),
            node_to_method: HashMap::new(),
            node_to_attrs: HashMap::new(),
            singleton_registry: HashMap::new(),
            instance_registry: HashMap::new(),
            class_parents: HashMap::new(),
            plain_classes: HashSet::new(),
            subclasses: HashMap::new(),
            per_file_method_occ: HashMap::new(),
            stats: SemaStats::default(),
        }
    }

    pub fn analyze(self) -> Self {
        self.analyze_with_yjit(&[], false)
    }

    pub fn analyze_with_yjit(
        mut self,
        erb_call_names: &[String],
        prune_unreachable: bool,
    ) -> Self {
        for f in self.files {
            let root = f.result.node();
            self.walk_top(f.id, &root, &[], &[], false, Visibility::Public, false);
        }
        self.apply_ruby2_keywords_fallback();
        self.compute_inheritance_overrides();
        self.rebuild_aot_method_names();
        if self.abi_cost_model {
            for _ in 0..3 {
                self.filter_unprofitable_glue();
                self.rebuild_aot_method_names();
            }
            self.classify_dual_entry();
        }
        self.compute_yjit_reachability(erb_call_names, prune_unreachable);
        self
    }

    /// Wave 50 (P1): Sound method-name reachability BFS rooted at `NativeKernelMethod`s
    /// and ERB templates. Under `--yjit`, `PatchKind::Method` / `DualMethod` entries are
    /// only callable from compiled AOT/ERB code via `rubun_mt` using static call-site names
    /// (plus `"initialize"` for `Class#new`). Any method not reached by this BFS is dead under
    /// `--yjit`: `patch_rt.rs` skips it at boot, hot files shard first for page locality, and
    /// `--yjit` compile mode prunes it completely before codegen.
    pub fn compute_yjit_reachability(&mut self, erb_call_names: &[String], prune_unreachable: bool) {
        // (name, forbid_singleton, fixed_argc)
        type CallSiteKey = (String, bool, Option<usize>);
        struct CallSiteCollector<'s> {
            caller_is_singleton: bool,
            sites: &'s mut HashSet<CallSiteKey>,
        }
        impl<'pr, 's> Visit<'pr> for CallSiteCollector<'s> {
            fn visit_call_node(&mut self, n: &CallNode<'pr>) {
                let nm = cid_str(&n.name());
                if !nm.is_empty() {
                    let is_self_recv = n.receiver().is_none()
                        || n.receiver().map_or(false, |r| r.as_self_node().is_some());
                    let forbid_singleton = !self.caller_is_singleton && is_self_recv;
                    let fixed_argc = match n.arguments() {
                        None => Some(0usize),
                        Some(a) => {
                            let mut cnt = 0usize;
                            let mut exact = true;
                            for arg in a.arguments().iter() {
                                if arg.as_splat_node().is_some()
                                    || arg.as_keyword_hash_node().is_some()
                                {
                                    exact = false;
                                    break;
                                }
                                cnt += 1;
                            }
                            if exact { Some(cnt) } else { None }
                        }
                    };
                    self.sites.insert((nm.to_string(), forbid_singleton, fixed_argc));
                    if nm == "new" {
                        self.sites.insert(("initialize".to_string(), true, fixed_argc));
                    }
                }
                if let Some(ba) = n.block().and_then(|b| b.as_block_argument_node()) {
                    if let Some(sym) = ba.expression().and_then(|e| e.as_symbol_node()) {
                        if let Ok(s) = std::str::from_utf8(sym.unescaped()) {
                            self.sites.insert((s.to_string(), false, None));
                        }
                    }
                }
                ruby_prism::visit_call_node(self, n);
            }
        }

        let mut name_to_methods: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, m) in self.methods.iter_mut().enumerate() {
            m.yjit_reachable = false;
            if m.arity_kind == ArityKind::YarvFallback {
                continue;
            }
            name_to_methods.entry(m.name.clone()).or_default().push(idx);
        }

        let mut queue: VecDeque<usize> = VecDeque::new();
        let mut seen_sites: HashSet<CallSiteKey> = HashSet::new();
        let mut has_any_root = false;

        for (idx, m) in self.methods.iter_mut().enumerate() {
            if m.arity_kind == ArityKind::YarvFallback {
                continue;
            }
            let is_memo_root = m.arity_kind == ArityKind::MemoIvarReader
                && (m.has_native_kernel
                    || m.timestamp_ivar_reader.is_some()
                    || m.date_ivar_reader.is_some()
                    || m.guarded_ivar_reader
                        .as_ref()
                        .map_or(false, |g| !g.2 && g.3.is_some()));
            if is_memo_root {
                // Wave 51: MemoIvarReader emits standalone C and never compiles/calls its
                // `def_node` AST via `rubun_mt`, so keep it reachable without traversing its AST.
                m.yjit_reachable = true;
                has_any_root = true;
            } else if m.has_native_kernel {
                m.yjit_reachable = true;
                has_any_root = true;
                queue.push_back(idx);
            }
        }
        for nm in erb_call_names {
            let key = (nm.clone(), false, None);
            if seen_sites.insert(key) {
                if let Some(midxs) = name_to_methods.get(nm) {
                    for &mi in midxs {
                        if !self.methods[mi].yjit_reachable
                            && !self.methods[mi].needs_cfunc_frame
                        {
                            self.methods[mi].yjit_reachable = true;
                            if self.methods[mi].arity_kind != ArityKind::MemoIvarReader {
                                queue.push_back(mi);
                            }
                        }
                    }
                }
            }
        }

        // When compiling a standalone/library bundle without `--yjit` pruning
        // that has no local NativeKernel or ERB call roots (e.g. small smoke
        // tests or helper libraries loaded alongside another bundle), keep
        // compiled methods reachable in `rubun_mt` rather than returning 0
        // patched methods under `ruby --yjit`.
        if !prune_unreachable && !has_any_root && queue.is_empty() {
            for m in self.methods.iter_mut() {
                if m.arity_kind != ArityKind::YarvFallback {
                    m.yjit_reachable = true;
                }
            }
            return;
        }

        while let Some(midx) = queue.pop_front() {
            let mut local_sites: HashSet<CallSiteKey> = HashSet::new();
            let mut coll = CallSiteCollector {
                caller_is_singleton: self.methods[midx].is_singleton,
                sites: &mut local_sites,
            };
            coll.visit_def_node(&self.methods[midx].def_node);
            for key in local_sites {
                if seen_sites.insert(key.clone()) {
                    let (ref nm, forbid_singleton, fixed_argc) = key;
                    if let Some(midxs) = name_to_methods.get(nm) {
                        for &mi in midxs {
                            let cand = &self.methods[mi];
                            if cand.yjit_reachable || cand.needs_cfunc_frame {
                                continue;
                            }
                            if forbid_singleton && cand.is_singleton {
                                continue;
                            }
                            if let Some(argc) = fixed_argc {
                                if cand.arity_kind == ArityKind::Fixed
                                    && !cand.uses_keywords
                                    && cand.fixed_arity != argc
                                {
                                    continue;
                                }
                            }
                            self.methods[mi].yjit_reachable = true;
                            if self.methods[mi].arity_kind != ArityKind::MemoIvarReader {
                                queue.push_back(mi);
                            }
                        }
                    }
                }
            }
        }

        if prune_unreachable && self.abi_cost_model {
            for idx in 0..self.methods.len() {
                if self.methods[idx].arity_kind == ArityKind::YarvFallback {
                    continue;
                }
                if self.methods[idx].yjit_reachable {
                    continue;
                }
                if matches!(
                    self.methods[idx].dual_entry,
                    DualEntry::IvarReader | DualEntry::IvarWriter
                ) {
                    continue;
                }
                match self.methods[idx].arity_kind {
                    ArityKind::Fixed => self.stats.aot_fixed = self.stats.aot_fixed.saturating_sub(1),
                    ArityKind::Vararg => self.stats.aot_vararg = self.stats.aot_vararg.saturating_sub(1),
                    ArityKind::CrubyFrame => self.stats.aot_cruby_frame = self.stats.aot_cruby_frame.saturating_sub(1),
                    ArityKind::MemoIvarReader => self.stats.aot_memo_ivar = self.stats.aot_memo_ivar.saturating_sub(1),
                    ArityKind::YarvFallback => {}
                }
                if self.methods[idx].dual_entry != DualEntry::None {
                    self.stats.aot_dual_entry = self.stats.aot_dual_entry.saturating_sub(1);
                    self.methods[idx].dual_entry = DualEntry::None;
                }
                self.methods[idx].arity_kind = ArityKind::YarvFallback;
                self.methods[idx].fallback_reason = Some("yjit:unreachable".to_string());
                self.stats.yarv_fallback += 1;
                *self
                    .stats
                    .fallback_reasons
                    .entry("yjit:unreachable".to_string())
                    .or_insert(0) += 1;
            }
        }
    }

    fn rebuild_aot_method_names(&mut self) {
        self.aot_method_names.clear();
        for &n in RUNTIME_FASTPATH_NAMES {
            self.aot_method_names.insert(n.to_string());
        }
        self.yarv_method_names.clear();
        for &n in POLY_YARV_NAMES {
            self.yarv_method_names.insert(n.to_string());
        }
        self.typed_aot_methods.clear();
        for m in &self.methods {
            if m.arity_kind == ArityKind::YarvFallback {
                self.yarv_method_names.insert(m.name.clone());
            } else {
                self.aot_method_names.insert(m.name.clone());
                if !m.owner_path.is_empty() {
                    self.typed_aot_methods
                        .insert((m.owner_path.clone(), m.is_singleton, m.name.clone()));
                }
            }
        }
        for a in &self.attrs {
            self.aot_method_names.insert(a.method_name.clone());
            if !a.owner_path.is_empty() {
                self.typed_aot_methods
                    .insert((a.owner_path.clone(), false, a.method_name.clone()));
            }
        }
        self.pure_aot_method_names.clear();
        for n in &self.aot_method_names {
            if !self.yarv_method_names.contains(n) {
                self.pure_aot_method_names.insert(n.clone());
            }
        }
        for &n in C_RUNTIME_OVERRIDDEN_NAMES {
            self.pure_aot_method_names.insert(n.to_string());
        }
    }

    fn filter_unprofitable_glue(&mut self) {
        // Pass 1 (Wave 49-7a + 49-6): Promote AR guarded-unloaded column readers,
        // timestamp readers, and date readers to zero-frame NativeKernelMethods first
        // so `ts_or_date_reader_names` is complete before scoring serializers/controllers.
        for idx in 0..self.methods.len() {
            if matches!(
                self.methods[idx].arity_kind,
                ArityKind::YarvFallback | ArityKind::MemoIvarReader
            ) {
                continue;
            }
            if self.methods[idx].hoist_guard_count > 0 || self.methods[idx].has_native_kernel {
                continue;
            }
            if let Some(spec) = guarded_ivar_reader_spec(&self.methods[idx].def_node) {
                if !spec.2 && spec.3.is_some() {
                    match self.methods[idx].arity_kind {
                        ArityKind::Fixed => self.stats.aot_fixed -= 1,
                        ArityKind::Vararg => self.stats.aot_vararg -= 1,
                        ArityKind::CrubyFrame => self.stats.aot_cruby_frame -= 1,
                        _ => {}
                    }
                    self.methods[idx].arity_kind = ArityKind::MemoIvarReader;
                    self.methods[idx].fixed_arity = 0;
                    self.methods[idx].guarded_ivar_reader = Some(spec);
                    self.methods[idx].dual_entry = DualEntry::None;
                    self.methods[idx].has_native_kernel = true;
                    self.stats.aot_memo_ivar += 1;
                    continue;
                }
            }
            if let Some(ts_spec) = timestamp_ivar_reader_spec(&self.methods[idx].def_node) {
                match self.methods[idx].arity_kind {
                    ArityKind::Fixed => self.stats.aot_fixed -= 1,
                    ArityKind::Vararg => self.stats.aot_vararg -= 1,
                    ArityKind::CrubyFrame => self.stats.aot_cruby_frame -= 1,
                    _ => {}
                }
                self.methods[idx].arity_kind = ArityKind::MemoIvarReader;
                self.methods[idx].fixed_arity = 0;
                self.methods[idx].timestamp_ivar_reader = Some(ts_spec);
                self.methods[idx].dual_entry = DualEntry::None;
                self.methods[idx].has_native_kernel = true;
                self.ts_or_date_reader_names.insert(self.methods[idx].name.clone());
                self.stats.aot_memo_ivar += 1;
                continue;
            }
            if let Some(d_spec) = date_ivar_reader_spec(&self.methods[idx].def_node) {
                match self.methods[idx].arity_kind {
                    ArityKind::Fixed => self.stats.aot_fixed -= 1,
                    ArityKind::Vararg => self.stats.aot_vararg -= 1,
                    ArityKind::CrubyFrame => self.stats.aot_cruby_frame -= 1,
                    _ => {}
                }
                self.methods[idx].arity_kind = ArityKind::MemoIvarReader;
                self.methods[idx].fixed_arity = 0;
                self.methods[idx].date_ivar_reader = Some(d_spec);
                self.methods[idx].dual_entry = DualEntry::None;
                self.methods[idx].has_native_kernel = true;
                self.ts_or_date_reader_names.insert(self.methods[idx].name.clone());
                self.stats.aot_memo_ivar += 1;
                continue;
            }
        }
        // Pass 2: ROI & native-kernel promotion for remaining AOT methods.
        for idx in 0..self.methods.len() {
            if matches!(
                self.methods[idx].arity_kind,
                ArityKind::YarvFallback | ArityKind::MemoIvarReader
            ) {
                continue;
            }
            if self.methods[idx].hoist_guard_count > 0 || self.methods[idx].has_native_kernel {
                continue;
            }
            let (native_ops, ext_calls, has_loop) = self.score_aot_roi(&self.methods[idx]);
            // Wave 17+46+48: Promote tight pure-Ruby byte/string loops, compute loops,
            // outer-span-wrapped loops, and high-ROI serializers/controllers (including keyword
            // & vararg methods) into NativeKernelMethod so YJIT callers enter AOT at the boundary
            // and remain in AOT via `rubun_mt` dual-dispatch without pulling thin glue out of YJIT.
            if self.methods[idx].non_inlined_blocks_in_loop == 0
                && !self.methods[idx].has_rescue
                && !self.methods[idx].uses_super
                && !self.methods[idx].uses_yield
                && !self.methods[idx].has_block_param
            {
                if ext_calls <= 2 && !self.methods[idx].has_non_inlined_block {
                    if self.methods[idx].has_byte_loop_kernel && has_loop {
                        self.methods[idx].has_native_kernel = true;
                        continue;
                    }
                    if self.methods[idx].has_small_str_kernel && !has_loop && native_ops <= 40 {
                        self.methods[idx].has_native_kernel = true;
                        continue;
                    }
                }
                let kw_loop_min_ops = if self.methods[idx].uses_keywords { 18 } else { 16 };
                if has_loop && native_ops >= kw_loop_min_ops && native_ops >= ext_calls * 2 {
                    self.methods[idx].has_native_kernel = true;
                    continue;
                }
                if !has_loop
                    && !(self.methods[idx].flat_ivar_writes >= 25 && self.methods[idx].view_stream_count < 3)
                    && (self.methods[idx].has_data_new_kw
                        || (self.methods[idx].has_kwfast_entry
                            && native_ops >= 18
                            && native_ops * 2 >= ext_calls * 3)
                        || (!self.methods[idx].uses_keywords
                            && native_ops >= 22
                            && native_ops * 2 >= ext_calls * 5))
                {
                    self.methods[idx].has_native_kernel = true;
                    continue;
                }
            }
            let init_yjit = self.methods[idx].name == "initialize"
                && !has_loop
                && !self.methods[idx].uses_keywords
                && !self.methods[idx].has_kwfast_entry
                && !self.methods[idx].has_nokw_fast_entry
                && !self.methods[idx].has_data_new_kw
                && self.methods[idx].view_stream_count < 3
                && ext_calls <= 2;
            let keyword_glue = self.methods[idx].uses_keywords
                && !self.methods[idx].has_nokw_fast_entry
                && !has_loop
                && native_ops < 16;
            let profitable = if init_yjit || keyword_glue {
                false
            } else if self.methods[idx].has_nokw_fast_entry
                && !has_loop
                && (ext_calls <= 3 || native_ops >= ext_calls * 2)
            {
                true
            } else if has_loop {
                native_ops >= ext_calls * 3
            } else if ext_calls == 0 {
                true
            } else if self.methods[idx].arity_kind == ArityKind::Vararg {
                native_ops >= ext_calls * 6
            } else {
                native_ops >= ext_calls * 4
            };
            if profitable {
                continue;
            }
            if let Some(iv_name) = single_memo_ivar_name(&self.methods[idx].def_node) {
                match self.methods[idx].arity_kind {
                    ArityKind::Fixed => self.stats.aot_fixed -= 1,
                    ArityKind::Vararg => self.stats.aot_vararg -= 1,
                    ArityKind::CrubyFrame => self.stats.aot_cruby_frame -= 1,
                    _ => {}
                }
                self.methods[idx].arity_kind = ArityKind::MemoIvarReader;
                self.methods[idx].fixed_arity = 0;
                self.methods[idx].memo_ivar_name = Some(iv_name);
                self.methods[idx].dual_entry = DualEntry::Method;
                self.stats.aot_memo_ivar += 1;
                self.stats.aot_dual_entry += 1;
                continue;
            }
            if let Some(spec) = guarded_ivar_reader_spec(&self.methods[idx].def_node) {
                let is_unloaded_guard = !spec.2 && spec.3.is_some();
                match self.methods[idx].arity_kind {
                    ArityKind::Fixed => self.stats.aot_fixed -= 1,
                    ArityKind::Vararg => self.stats.aot_vararg -= 1,
                    ArityKind::CrubyFrame => self.stats.aot_cruby_frame -= 1,
                    _ => {}
                }
                self.methods[idx].arity_kind = ArityKind::MemoIvarReader;
                self.methods[idx].fixed_arity = 0;
                self.methods[idx].guarded_ivar_reader = Some(spec);
                if is_unloaded_guard {
                    self.methods[idx].dual_entry = DualEntry::None;
                    self.methods[idx].has_native_kernel = true;
                    self.stats.aot_memo_ivar += 1;
                } else {
                    self.methods[idx].dual_entry = DualEntry::Method;
                    self.stats.aot_memo_ivar += 1;
                    self.stats.aot_dual_entry += 1;
                }
                continue;
            }
            if let Some(ts_spec) = timestamp_ivar_reader_spec(&self.methods[idx].def_node) {
                match self.methods[idx].arity_kind {
                    ArityKind::Fixed => self.stats.aot_fixed -= 1,
                    ArityKind::Vararg => self.stats.aot_vararg -= 1,
                    ArityKind::CrubyFrame => self.stats.aot_cruby_frame -= 1,
                    _ => {}
                }
                self.methods[idx].arity_kind = ArityKind::MemoIvarReader;
                self.methods[idx].fixed_arity = 0;
                self.methods[idx].timestamp_ivar_reader = Some(ts_spec);
                self.methods[idx].dual_entry = DualEntry::None;
                self.methods[idx].has_native_kernel = true;
                self.ts_or_date_reader_names.insert(self.methods[idx].name.clone());
                self.stats.aot_memo_ivar += 1;
                continue;
            }
            if let Some(d_spec) = date_ivar_reader_spec(&self.methods[idx].def_node) {
                match self.methods[idx].arity_kind {
                    ArityKind::Fixed => self.stats.aot_fixed -= 1,
                    ArityKind::Vararg => self.stats.aot_vararg -= 1,
                    ArityKind::CrubyFrame => self.stats.aot_cruby_frame -= 1,
                    _ => {}
                }
                self.methods[idx].arity_kind = ArityKind::MemoIvarReader;
                self.methods[idx].fixed_arity = 0;
                self.methods[idx].date_ivar_reader = Some(d_spec);
                self.methods[idx].dual_entry = DualEntry::None;
                self.methods[idx].has_native_kernel = true;
                self.ts_or_date_reader_names.insert(self.methods[idx].name.clone());
                self.stats.aot_memo_ivar += 1;
                continue;
            }
            match self.methods[idx].arity_kind {
                ArityKind::Fixed => self.stats.aot_fixed -= 1,
                ArityKind::Vararg => self.stats.aot_vararg -= 1,
                ArityKind::CrubyFrame => self.stats.aot_cruby_frame -= 1,
                _ => {}
            }
            self.methods[idx].arity_kind = ArityKind::YarvFallback;
            let reason = if init_yjit {
                "abi_cost:init_yjit"
            } else if keyword_glue {
                "abi_cost:keywords"
            } else {
                "abi_cost:thin_glue"
            };
            self.methods[idx].fallback_reason = Some(reason.to_string());
            self.stats.yarv_fallback += 1;
            *self
                .stats
                .fallback_reasons
                .entry(reason.to_string())
                .or_insert(0) += 1;
        }
    }

    fn classify_dual_entry(&mut self) {
        for idx in 0..self.methods.len() {
            if self.methods[idx].arity_kind != ArityKind::Fixed
                || self.methods[idx].dual_entry != DualEntry::None
                || self.methods[idx].has_rescue
                || self.methods[idx].uses_super
                || self.methods[idx].uses_yield
                || self.methods[idx].uses_keywords
                || self.methods[idx].has_block_param
                || self.methods[idx].hoist_guard_count > 0
                || self.methods[idx].has_native_kernel
            {
                continue;
            }
            let stmt = single_body_stmt(self.methods[idx].def_node.body());
            if self.methods[idx].fixed_arity == 0 {
                if let Some(iv) = stmt.as_ref().and_then(|s| s.as_instance_variable_read_node()) {
                    self.methods[idx].dual_entry = DualEntry::IvarReader;
                    self.methods[idx].dual_ivar_name = Some(cid_string(iv.name()));
                    self.stats.aot_dual_entry += 1;
                    continue;
                }
            }
            if self.methods[idx].fixed_arity == 1 {
                if let Some(ivw) = stmt.as_ref().and_then(|s| s.as_instance_variable_write_node()) {
                    let p0_name = self.methods[idx]
                        .def_node
                        .parameters()
                        .and_then(|p| p.requireds().first())
                        .and_then(|r| r.as_required_parameter_node())
                        .map(|r| cid_string(r.name()));
                    if let (Some(p0), Some(lv)) = (p0_name, ivw.value().as_local_variable_read_node())
                    {
                        if cid_str(&lv.name()) == p0 {
                            self.methods[idx].dual_entry = DualEntry::IvarWriter;
                            self.methods[idx].dual_ivar_name = Some(cid_string(ivw.name()));
                            self.stats.aot_dual_entry += 1;
                            continue;
                        }
                    }
                }
            }
            let (native_ops, ext_calls, has_loop) = self.score_aot_roi(&self.methods[idx]);
            if ext_calls == 0 && !has_loop && native_ops <= 4 {
                self.methods[idx].dual_entry = DualEntry::Method;
                self.stats.aot_dual_entry += 1;
            }
        }
    }

    pub fn is_hot_loop_method(&self, m: &MethodInfo<'a>) -> bool {
        let (native_ops, _ext_calls, has_loop) = self.score_aot_roi(m);
        has_loop || native_ops >= 8
    }

    fn score_aot_roi(&self, m: &MethodInfo<'a>) -> (usize, usize, bool) {
        let Some(body) = m.def_node.body() else {
            return (0, 0, false);
        };
        struct V<'s> {
            pure_aot: &'s HashSet<String>,
            aot_names: &'s HashSet<String>,
            ts_or_date_readers: &'s HashSet<String>,
            typed_aot: &'s HashSet<(String, bool, String)>,
            hints: Option<&'s TypeHints>,
            owner_path: &'s str,
            is_singleton: bool,
            var_types: HashMap<String, TypeRef>,
            native_ops: usize,
            ext_calls: usize,
            has_loop: bool,
        }
        impl<'s> V<'s> {
            fn infer_recv_class(&self, node: &Node<'_>) -> Option<String> {
                let hints = self.hints?;
                if node.as_self_node().is_some() {
                    if !self.owner_path.is_empty() && !self.is_singleton {
                        return Some(self.owner_path.to_string());
                    }
                    return None;
                }
                if let Some(lv) = node.as_local_variable_read_node() {
                    return self
                        .var_types
                        .get(cid_str(&lv.name()))
                        .and_then(|t| t.concrete_class())
                        .map(|s| s.to_string());
                }
                if let Some(iv) = node.as_instance_variable_read_node() {
                    return hints
                        .lookup_ivar(self.owner_path, cid_str(&iv.name()))
                        .and_then(|t| t.concrete_class())
                        .map(|s| s.to_string());
                }
                if let Some(cn) = node.as_call_node() {
                    let nm = cid_str(&cn.name());
                    let argc = cn.arguments().map(|a| a.arguments().len()).unwrap_or(0);
                    if let Some(rn) = cn.receiver() {
                        if let Some(cp) = crate::ast_util::resolve_const_path_str(&[], &rn) {
                            if nm == "new" {
                                return Some(cp);
                            }
                            return hints
                                .resolve_call_return(&cp, true, nm, argc)
                                .and_then(|t| t.concrete_class().map(|s| s.to_string()));
                        }
                        if let Some(rcls) = self.infer_recv_class(&rn) {
                            return hints
                                .resolve_call_return(&rcls, false, nm, argc)
                                .and_then(|t| t.concrete_class().map(|s| s.to_string()));
                        }
                    } else if !self.owner_path.is_empty() {
                        return hints
                            .resolve_call_return(self.owner_path, self.is_singleton, nm, argc)
                            .and_then(|t| t.concrete_class().map(|s| s.to_string()));
                    }
                }
                None
            }
        }
        impl<'pr, 's> Visit<'pr> for V<'s> {
            fn visit_while_node(&mut self, n: &ruby_prism::WhileNode<'pr>) {
                self.native_ops += 16;
                self.has_loop = true;
                ruby_prism::visit_while_node(self, n);
            }
            fn visit_until_node(&mut self, n: &ruby_prism::UntilNode<'pr>) {
                self.native_ops += 16;
                self.has_loop = true;
                ruby_prism::visit_until_node(self, n);
            }
            fn visit_interpolated_string_node(&mut self, n: &ruby_prism::InterpolatedStringNode<'pr>) {
                self.native_ops += 2 + n.parts().len() * 2;
                ruby_prism::visit_interpolated_string_node(self, n);
            }
            fn visit_hash_node(&mut self, n: &ruby_prism::HashNode<'pr>) {
                self.native_ops += 3 + n.elements().len() * 2;
                ruby_prism::visit_hash_node(self, n);
            }
            fn visit_array_node(&mut self, n: &ruby_prism::ArrayNode<'pr>) {
                self.native_ops += 2 + n.elements().len();
                ruby_prism::visit_array_node(self, n);
            }
            fn visit_if_node(&mut self, n: &ruby_prism::IfNode<'pr>) {
                self.native_ops += 2;
                ruby_prism::visit_if_node(self, n);
            }
            fn visit_unless_node(&mut self, n: &ruby_prism::UnlessNode<'pr>) {
                self.native_ops += 2;
                ruby_prism::visit_unless_node(self, n);
            }
            fn visit_case_node(&mut self, n: &ruby_prism::CaseNode<'pr>) {
                self.native_ops += 2;
                ruby_prism::visit_case_node(self, n);
            }
            fn visit_and_node(&mut self, n: &ruby_prism::AndNode<'pr>) {
                self.native_ops += 2;
                ruby_prism::visit_and_node(self, n);
            }
            fn visit_or_node(&mut self, n: &ruby_prism::OrNode<'pr>) {
                self.native_ops += 2;
                ruby_prism::visit_or_node(self, n);
            }
            fn visit_instance_variable_read_node(&mut self, _n: &ruby_prism::InstanceVariableReadNode<'pr>) {
                self.native_ops += 2;
            }
            fn visit_instance_variable_write_node(&mut self, n: &ruby_prism::InstanceVariableWriteNode<'pr>) {
                self.native_ops += 2;
                ruby_prism::visit_instance_variable_write_node(self, n);
            }
            fn visit_instance_variable_or_write_node(
                &mut self,
                n: &ruby_prism::InstanceVariableOrWriteNode<'pr>,
            ) {
                self.native_ops += 2;
                ruby_prism::visit_instance_variable_or_write_node(self, n);
            }
            fn visit_instance_variable_and_write_node(
                &mut self,
                n: &ruby_prism::InstanceVariableAndWriteNode<'pr>,
            ) {
                self.native_ops += 2;
                ruby_prism::visit_instance_variable_and_write_node(self, n);
            }
            fn visit_instance_variable_operator_write_node(
                &mut self,
                n: &ruby_prism::InstanceVariableOperatorWriteNode<'pr>,
            ) {
                self.native_ops += 2;
                ruby_prism::visit_instance_variable_operator_write_node(self, n);
            }
            fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
                if let Some(cls) = self.infer_recv_class(&n.value()) {
                    self.var_types
                        .insert(cid_str(&n.name()).to_string(), TypeRef::Class(cls));
                } else {
                    self.var_types.remove(cid_str(&n.name()));
                }
                ruby_prism::visit_local_variable_write_node(self, n);
            }
            fn visit_call_node(&mut self, n: &CallNode<'pr>) {
                if n.block().and_then(|b| b.as_block_node()).is_some()
                    && can_inline_block_call(n)
                    && !matches!(cid_str(&n.name()), "flat_map" | "collect_concat" | "group_by")
                {
                    self.native_ops += 16;
                    self.has_loop = true;
                } else {
                    let mut has_splat = false;
                    let mut has_kw = false;
                    if let Some(args) = n.arguments() {
                        for a in args.arguments().iter() {
                            if a.as_splat_node().is_some() {
                                has_splat = true;
                            } else if a.as_keyword_hash_node().is_some() {
                                has_kw = true;
                            }
                        }
                    }
                    let nm = cid_str(&n.name());
                    let argc = n.arguments().map(|a| a.arguments().len()).unwrap_or(0);
                    let static_aot_target = if !has_splat && n.block().is_none() {
                        if let Some(rn) = n.receiver() {
                            if rn.as_self_node().is_some() && !self.owner_path.is_empty() {
                                self.typed_aot
                                    .contains(&(self.owner_path.to_string(), self.is_singleton, nm.to_string()))
                                    || (!self.is_singleton
                                        && argc == 0
                                        && self.hints.is_some_and(|h| h.lookup_ar_column(self.owner_path, nm).is_some()))
                            } else if let Some(cp) = crate::ast_util::resolve_const_path_str(&[], &rn) {
                                self.typed_aot.contains(&(cp.clone(), true, nm.to_string()))
                                    || (argc == 1
                                        && ((cp == "ERB::Escape" && nm == "html_escape")
                                            || (cp == "CGI" && nm == "escapeHTML")))
                            } else if let Some(hints) = self.hints {
                                if let Some(rcls) = self.infer_recv_class(&rn) {
                                    self.typed_aot.contains(&(rcls.clone(), false, nm.to_string()))
                                        || (argc == 0 && hints.lookup_ar_column(&rcls, nm).is_some())
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else if !self.owner_path.is_empty() {
                            self.typed_aot
                                .contains(&(self.owner_path.to_string(), self.is_singleton, nm.to_string()))
                                || (!self.is_singleton
                                    && argc == 0
                                    && self.hints.is_some_and(|h| h.lookup_ar_column(self.owner_path, nm).is_some()))
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if n.block().and_then(|b| b.as_block_argument_node()).is_some() {
                        self.ext_calls += 2;
                    } else if matches!(nm, "send" | "public_send" | "__send__") {
                        self.ext_calls += 3;
                    } else if has_splat {
                        self.ext_calls += 3;
                    } else if has_kw {
                        if static_aot_target {
                            self.native_ops += 2;
                        } else {
                            self.ext_calls += 2;
                        }
                    } else if matches!(nm, "iso8601" | "xmlschema")
                        && argc <= 1
                        && n.block().is_none()
                        && n.receiver()
                            .and_then(|r| r.as_call_node())
                            .is_some_and(|inner| {
                                inner.arguments().is_none()
                                    && inner.block().is_none()
                                    && !inner.is_safe_navigation()
                                    && self.ts_or_date_readers.contains(cid_str(&inner.name()))
                            })
                    {
                        self.native_ops += 5;
                    } else if matches!(nm, "iso8601" | "xmlschema")
                        && argc <= 1
                        && n.block().is_none()
                        && n.receiver().is_some_and(|r| r.as_local_variable_read_node().is_some())
                        && !self.ts_or_date_readers.is_empty()
                    {
                        self.native_ops += 5;
                    } else if n.receiver().is_some() && is_builtin_fast_name(nm) {
                        self.native_ops += 3;
                    } else if static_aot_target || self.pure_aot.contains(nm) {
                        self.native_ops += 2;
                    } else if n.receiver().is_some() && n.block().is_none() && argc <= 1 && self.aot_names.contains(nm) {
                        // Known AOT method/getter resolved via rubun_mt IC in ~1.5ns (no CRuby frame)
                        self.native_ops += 1;
                    } else {
                        self.ext_calls += 1;
                    }
                }
                ruby_prism::visit_call_node(self, n);
            }
        }
        let mut var_types: HashMap<String, TypeRef> = HashMap::new();
        if let Some(hints) = self.type_hints {
            if let Some(mh) = hints.lookup_method(&m.owner_path, m.is_singleton, &m.name) {
                for p in &mh.params {
                    if p.param_type != TypeRef::Untyped {
                        var_types.insert(p.name.clone(), p.param_type.clone());
                    }
                }
            }
        }
        let mut v = V {
            pure_aot: &self.pure_aot_method_names,
            aot_names: &self.aot_method_names,
            ts_or_date_readers: &self.ts_or_date_reader_names,
            typed_aot: &self.typed_aot_methods,
            hints: self.type_hints,
            owner_path: &m.owner_path,
            is_singleton: m.is_singleton,
            var_types,
            native_ops: 0,
            ext_calls: 0,
            has_loop: false,
        };
        v.visit(&body);
        (v.native_ops, v.ext_calls, v.has_loop)
    }

    pub fn resolve_static_singleton(
        &self,
        owner_path: &str,
        name: &str,
        argc: usize,
    ) -> Option<&MethodInfo<'a>> {
        let idx = *self.singleton_registry.get(owner_path)?.get(name)?;
        let m = &self.methods[idx];
        if m.ambiguous
            || m.conditional
            || m.needs_cfunc_frame
            || m.arity_kind == ArityKind::YarvFallback
            || (m.arity_kind == ArityKind::CrubyFrame && !m.has_nokw_fast_entry)
            || matches!(m.dual_entry, DualEntry::IvarReader | DualEntry::IvarWriter)
        {
            return None;
        }
        if (matches!(m.arity_kind, ArityKind::Fixed | ArityKind::MemoIvarReader)
            || m.has_nokw_fast_entry)
            && m.fixed_arity != argc
        {
            return None;
        }
        Some(m)
    }

    pub fn resolve_static_instance(
        &self,
        owner_path: &str,
        name: &str,
        argc: usize,
    ) -> Option<&MethodInfo<'a>> {
        if owner_path.is_empty() || self.subclass_overrides(owner_path, name) {
            return None;
        }
        let mut cur: Option<&str> = Some(owner_path);
        let mut visited: HashSet<&str> = HashSet::new();
        while let Some(c) = cur {
            if !visited.insert(c) {
                break;
            }
            if let Some(&idx) = self.instance_registry.get(c).and_then(|m| m.get(name)) {
                let m = &self.methods[idx];
                if m.ambiguous
                    || m.conditional
                    || m.needs_cfunc_frame
                    || m.arity_kind == ArityKind::YarvFallback
                    || (m.arity_kind == ArityKind::CrubyFrame && !m.has_nokw_fast_entry)
                    || matches!(m.dual_entry, DualEntry::IvarReader | DualEntry::IvarWriter)
                {
                    return None;
                }
                if (matches!(m.arity_kind, ArityKind::Fixed | ArityKind::MemoIvarReader)
                    || m.has_nokw_fast_entry)
                    && m.fixed_arity != argc
                {
                    return None;
                }
                return Some(m);
            }
            cur = self.class_parents.get(c).map(|s| s.as_str());
        }
        None
    }

    pub fn resolve_static_singleton_kw(
        &self,
        owner_path: &str,
        name: &str,
    ) -> Option<&MethodInfo<'a>> {
        let idx = *self.singleton_registry.get(owner_path)?.get(name)?;
        let m = &self.methods[idx];
        if m.ambiguous
            || m.conditional
            || m.needs_cfunc_frame
            || m.arity_kind != ArityKind::CrubyFrame
            || !m.has_kwfast_entry
            || !(m.has_native_kernel || m.has_nokw_fast_entry || !self.abi_cost_model)
        {
            return None;
        }
        Some(m)
    }

    pub fn resolve_static_instance_kw(
        &self,
        owner_path: &str,
        name: &str,
    ) -> Option<&MethodInfo<'a>> {
        if owner_path.is_empty() || self.subclass_overrides(owner_path, name) {
            return None;
        }
        let mut cur: Option<&str> = Some(owner_path);
        let mut visited: HashSet<&str> = HashSet::new();
        while let Some(c) = cur {
            if !visited.insert(c) {
                break;
            }
            if let Some(&idx) = self.instance_registry.get(c).and_then(|m| m.get(name)) {
                let m = &self.methods[idx];
                if m.ambiguous
                    || m.conditional
                    || m.needs_cfunc_frame
                    || m.arity_kind != ArityKind::CrubyFrame
                    || !m.has_kwfast_entry
                    || !(m.has_native_kernel || m.has_nokw_fast_entry || !self.abi_cost_model)
                {
                    return None;
                }
                return Some(m);
            }
            cur = self.class_parents.get(c).map(|s| s.as_str());
        }
        None
    }

    /// Returns `true` when bare `self` calls inside `owner_path` may target ActiveRecord columns
    /// (i.e. `owner_path` inherits from `ApplicationRecord`/`ActiveRecord::Base` OR is a `module`
    /// concern that could be mixed into a model). Plain Ruby classes and controllers/services return `false`.
    pub fn is_likely_ar_self(&self, owner_path: &str) -> bool {
        if owner_path.is_empty() {
            return false;
        }
        if self.class_parents.contains_key(owner_path) {
            let mut cur = Some(owner_path);
            for _ in 0..12 {
                let Some(c) = cur else { break };
                if c == "ApplicationRecord"
                    || c == "ActiveRecord::Base"
                    || c.ends_with("::ApplicationRecord")
                    || (c.contains("ActiveRecord") && c.ends_with("::Base"))
                {
                    return true;
                }
                cur = self.class_parents.get(c).map(|s| s.as_str());
            }
            return false;
        }
        if self.plain_classes.contains(owner_path) {
            return false;
        }
        true
    }

    fn subclass_overrides(&self, owner_path: &str, name: &str) -> bool {
        let mut queue: VecDeque<&str> = VecDeque::new();
        if let Some(subs) = self.subclasses.get(owner_path) {
            for s in subs {
                queue.push_back(s.as_str());
            }
        }
        let mut visited: HashSet<&str> = HashSet::new();
        while let Some(sub) = queue.pop_front() {
            if !visited.insert(sub) {
                continue;
            }
            if self
                .instance_registry
                .get(sub)
                .map_or(false, |m| m.contains_key(name))
            {
                return true;
            }
            if let Some(subs) = self.subclasses.get(sub) {
                for s in subs {
                    queue.push_back(s.as_str());
                }
            }
        }
        false
    }

    fn walk_top(
        &mut self,
        file_id: usize,
        node: &Node<'a>,
        nesting: &[String],
        lexical_nesting: &[String],
        in_sclass: bool,
        vis: Visibility,
        conditional: bool,
    ) {
        if let Some(prog) = node.as_program_node() {
            self.walk_top(
                file_id,
                &prog.statements().as_node(),
                nesting,
                lexical_nesting,
                in_sclass,
                vis,
                conditional,
            );
        } else if let Some(stmts) = node.as_statements_node() {
            let mut cur_vis = vis;
            for stmt in stmts.body().iter() {
                if let Some(c) = stmt.as_call_node() {
                    if c.receiver().is_none() && c.arguments().is_none() && c.block().is_none() {
                        match cid_str(&c.name()) {
                            "private" => {
                                cur_vis = Visibility::Private;
                                continue;
                            }
                            "protected" => {
                                cur_vis = Visibility::Protected;
                                continue;
                            }
                            "public" => {
                                cur_vis = Visibility::Public;
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
                self.walk_top(file_id, &stmt, nesting, lexical_nesting, in_sclass, cur_vis, conditional);
            }
        } else if let Some(mn) = node.as_module_node() {
            let new_nesting = match resolve_const_path_str(nesting, &mn.constant_path()) {
                Some(mp) => mp.split("::").map(|s| s.to_string()).collect::<Vec<_>>(),
                None => nesting.to_vec(),
            };
            let mut new_lex = lexical_nesting.to_vec();
            new_lex.push(new_nesting.join("::"));            if let Some(body) = mn.body() {
                self.walk_top(file_id, &body, &new_nesting, &new_lex, false, Visibility::Public, conditional);
            }
        } else if let Some(cn) = node.as_class_node() {
            let cls_path = resolve_const_path_str(nesting, &cn.constant_path());
            let new_nesting = match &cls_path {
                Some(cp) => cp.split("::").map(|s| s.to_string()).collect::<Vec<_>>(),
                None => nesting.to_vec(),
            };
            let mut new_lex = lexical_nesting.to_vec();
            new_lex.push(new_nesting.join("::"));            if let Some(cp) = &cls_path {
                if let Some(sup_node) = cn.superclass() {
                    self.maybe_collect_struct_members(&sup_node);
                    if let Some(sup) = resolve_const_path_str(nesting, &sup_node) {
                        self.class_parents.insert(cp.clone(), sup);
                    } else {
                        self.plain_classes.insert(cp.clone());
                    }
                } else {
                    self.plain_classes.insert(cp.clone());
                }
            }
            if let Some(body) = cn.body() {
                self.walk_top(file_id, &body, &new_nesting, &new_lex, false, Visibility::Public, conditional);
            }
        } else if let Some(sc) = node.as_singleton_class_node() {
            if sc.expression().as_self_node().is_some() {
                if let Some(body) = sc.body() {
                    self.walk_top(file_id, &body, nesting, lexical_nesting, true, Visibility::Public, conditional);
                }
            }
        } else if let Some(ifn) = node.as_if_node() {
            if let Some(s) = ifn.statements() {
                self.walk_top(file_id, &s.as_node(), nesting, lexical_nesting, in_sclass, vis, true);
            }
            if let Some(sub) = ifn.subsequent() {
                self.walk_top(file_id, &sub, nesting, lexical_nesting, in_sclass, vis, true);
            }
        } else if let Some(un) = node.as_unless_node() {
            if let Some(s) = un.statements() {
                self.walk_top(file_id, &s.as_node(), nesting, lexical_nesting, in_sclass, vis, true);
            }
            if let Some(ec) = un.else_clause() {
                self.walk_top(file_id, &ec.as_node(), nesting, lexical_nesting, in_sclass, vis, true);
            }
        } else if let Some(en) = node.as_else_node() {
            if let Some(s) = en.statements() {
                self.walk_top(file_id, &s.as_node(), nesting, lexical_nesting, in_sclass, vis, true);
            }
        } else if let Some(bn) = node.as_begin_node() {
            if let Some(s) = bn.statements() {
                self.walk_top(file_id, &s.as_node(), nesting, lexical_nesting, in_sclass, vis, conditional);
            }
        } else if let Some(c) = node.as_call_node() {
            let nm = cid_str(&c.name());
            if matches!(nm, "attr_reader" | "attr_writer" | "attr_accessor") && c.arguments().is_some()
            {
                if c.receiver().is_none() {
                    self.register_attrs(file_id, nesting, in_sclass, vis, &c);
                } else if let Some(recv) = c.receiver() {
                    if recv.as_constant_read_node().is_some()
                        || recv.as_constant_path_node().is_some()
                    {
                        if let Some(tp) = resolve_const_path_str(&[], &recv) {
                            let parts: Vec<String> = tp.split("::").map(|s| s.to_string()).collect();
                            self.register_attrs(file_id, &parts, false, Visibility::Public, &c);
                        }
                    }
                }
            } else if c.receiver().is_none() && nm == "ruby2_keywords" {
                if let Some(args) = c.arguments() {
                    let owner_path = nesting.join("::");
                    for arg in args.arguments().iter() {
                        let sym = if let Some(s) = arg.as_symbol_node() {
                            Some(bytes_string(s.unescaped()))
                        } else if let Some(s) = arg.as_string_node() {
                            Some(bytes_string(s.unescaped()))
                        } else {
                            None
                        };
                        if let Some(s) = sym {
                            self.ruby2_keywords_methods
                                .insert((owner_path.clone(), in_sclass, s));
                        }
                    }
                }
            } else if c.receiver().is_none()
                && nm == "class_methods"
                && c.arguments().is_none()
                && !in_sclass
                && !nesting.is_empty()
            {
                if let Some(blk) = c.block().and_then(|b| b.as_block_node()) {
                    if let Some(body) = blk.body() {
                        // ActiveSupport::Concern#class_methods runs ClassMethods.module_eval(&block):
                        // methods are owned by Owner::ClassMethods, while lexical cref (@@cvar & constants)
                        // remains the enclosing module (`lexical_nesting`)!
                        let mut cm_nest = nesting.to_vec();
                        cm_nest.push("ClassMethods".to_string());
                        self.walk_top(file_id, &body, &cm_nest, lexical_nesting, false, Visibility::Public, conditional);
                    }
                }
            }
        } else if let Some(cw) = node.as_constant_write_node() {
            self.maybe_collect_struct_members(&cw.value());
            let mut cls_nest = nesting.to_vec();
            cls_nest.push(cid_string(cw.name()));
            self.maybe_walk_struct_or_data_block(
                file_id,
                &cw.value(),
                &cls_nest,
                lexical_nesting,
                conditional,
            );
        } else if let Some(cpw) = node.as_constant_path_write_node() {
            self.maybe_collect_struct_members(&cpw.value());
            if let Some(cp) = resolve_const_path_str(nesting, &cpw.target().as_node()) {
                let cls_nest: Vec<String> = cp.split("::").map(|s| s.to_string()).collect();
                self.maybe_walk_struct_or_data_block(
                    file_id,
                    &cpw.value(),
                    &cls_nest,
                    lexical_nesting,
                    conditional,
                );
            }
        } else if let Some(dn) = node.as_def_node() {
            self.register_method(file_id, dn, nesting, lexical_nesting, in_sclass, vis, conditional);
        }
    }

    /// Wave 58-1: Walk `Foo = Data.define(...) do ... end` and `Foo = Struct.new(...) do ... end`
    /// block bodies so value-object instance/class methods compile to AOT. Inside a block passed
    /// to `Data.define`/`Struct.new`, Ruby's `Module.nesting` stays the enclosing `lexical_nesting`.
    fn maybe_walk_struct_or_data_block(
        &mut self,
        file_id: usize,
        rhs: &Node<'a>,
        cls_nest: &[String],
        lexical_nesting: &[String],
        conditional: bool,
    ) {
        // Only patch-bundle modes walk `Data.define(...) do ... end` / `Struct.new(...) do ... end`
        // via `emit_patch_walk`; standalone/bundle modes evaluate the block dynamically at runtime.
        if !self.abi_cost_model {
            return;
        }
        let Some(c) = rhs.as_call_node() else {
            return;
        };
        let nm = cid_str(&c.name());
        let Some(recv) = c.receiver() else {
            return;
        };
        let Some(cp) = resolve_const_path_str(&[], &recv) else {
            return;
        };
        if !((cp == "Data" && nm == "define") || (cp == "Struct" && nm == "new")) {
            return;
        }
        let Some(blk) = c.block().and_then(|b| b.as_block_node()) else {
            return;
        };
        if blk.parameters().is_some() {
            return;
        }
        if let Some(body) = blk.body() {
            self.walk_top(
                file_id,
                &body,
                cls_nest,
                lexical_nesting,
                false,
                Visibility::Public,
                conditional,
            );
        }
    }

    fn maybe_collect_struct_members(&mut self, node: &Node<'a>) {
        let Some(c) = node.as_call_node() else {
            return;
        };
        let nm = cid_str(&c.name());
        let Some(recv) = c.receiver() else {
            return;
        };
        let Some(cp) = resolve_const_path_str(&[], &recv) else {
            return;
        };
        let is_data_define = cp == "Data" && nm == "define";
        let is_struct_new = cp == "Struct" && nm == "new";
        if !is_data_define && !is_struct_new {
            return;
        }
        let Some(args) = c.arguments() else {
            return;
        };
        for (idx, arg) in args.arguments().iter().enumerate() {
            if let Some(s) = arg.as_symbol_node() {
                if let Ok(name) = std::str::from_utf8(s.unescaped()) {
                    if !name.is_empty() {
                        self.struct_member_names.insert(name.to_string());
                    }
                }
            } else if let Some(s) = arg.as_string_node() {
                if let Ok(name) = std::str::from_utf8(s.unescaped()) {
                    // Struct.new("ClassName", :a, :b) passes a capitalized class name as arg 0.
                    let is_struct_cls_name = is_struct_new
                        && idx == 0
                        && name.as_bytes().first().map_or(false, |b| b.is_ascii_uppercase());
                    if !is_struct_cls_name && !name.is_empty() {
                        self.struct_member_names.insert(name.to_string());
                    }
                }
            }
        }
    }

    fn register_attrs(
        &mut self,
        file_id: usize,
        nesting: &[String],
        in_sclass: bool,
        vis: Visibility,
        node: &CallNode<'a>,
    ) {
        if in_sclass || nesting.is_empty() {
            return;
        }
        let Some(args) = node.arguments() else { return };
        let owner_path = nesting.join("::");
        let call_name = cid_str(&node.name());
        let mut indices = Vec::new();
        for arg in args.arguments().iter() {
            let sym = if let Some(s) = arg.as_symbol_node() {
                Some(bytes_string(s.unescaped()))
            } else if let Some(s) = arg.as_string_node() {
                Some(bytes_string(s.unescaped()))
            } else {
                None
            };
            let Some(sym) = sym else { continue };
            if call_name == "attr_reader" || call_name == "attr_accessor" {
                let idx = self.attrs.len();
                self.attrs.push(AttrInfo {
                    owner_path: owner_path.clone(),
                    method_name: sym.clone(),
                    ivar_name: format!("@{}", sym),
                    kind: AttrKind::Reader,
                    visibility: vis,
                });
                indices.push(idx);
            }
            if call_name == "attr_writer" || call_name == "attr_accessor" {
                let idx = self.attrs.len();
                self.attrs.push(AttrInfo {
                    owner_path: owner_path.clone(),
                    method_name: format!("{}=", sym),
                    ivar_name: format!("@{}", sym),
                    kind: AttrKind::Writer,
                    visibility: vis,
                });
                indices.push(idx);
            }
        }
        self.node_to_attrs
            .insert(loc_key(file_id, &node.location()), indices);
    }

    fn register_method(
        &mut self,
        file_id: usize,
        node: DefNode<'a>,
        nesting: &[String],
        lexical_nesting: &[String],
        in_sclass: bool,
        vis: Visibility,
        conditional: bool,
    ) {
        let recv = node.receiver();
        let is_singleton = in_sclass || recv.is_some();
        let exotic_receiver = recv.as_ref().map_or(false, |r| r.as_self_node().is_none());
        let owner_path = nesting.join("::");
        let eff_vis = if owner_path.is_empty() && !is_singleton {
            Visibility::Private
        } else {
            vis
        };
        let all_locals: Vec<String> = node.locals().iter().map(cid_string).collect();
        let name = cid_string(node.name());
        let key = loc_key(file_id, &node.location());
        let occ_entry = self
            .per_file_method_occ
            .entry((file_id, owner_path.clone(), is_singleton, name.clone()))
            .or_insert(0);
        let occ = *occ_entry;
        *occ_entry += 1;
        let occ_str = occ.to_string();
        let sym_hash = fnv1a_hex(&[
            self.files[file_id].rel_path.as_bytes(),
            owner_path.as_bytes(),
            if is_singleton { b"1" } else { b"0" },
            name.as_bytes(),
            occ_str.as_bytes(),
        ]);

        let mut info = MethodInfo {
            c_name: format!("rubun_m_{}", sym_hash),
            ov_sym: format!("rubun_ov_{}", sym_hash),
            sym_hash,
            owner_path: owner_path.clone(),
            name: name.clone(),
            is_singleton,
            in_sclass,
            visibility: eff_vis,
            file_id,
            def_node: node,
            nesting: lexical_nesting.to_vec(),
            conditional,
            arity_kind: ArityKind::Fixed,
            fixed_arity: 0,
            fallback_reason: None,
            uses_super: false,
            uses_yield: false,
            uses_keywords: false,
            has_rescue: false,
            has_block_param: false,
            forward_only_block_param: None,
            anon_forward_block: false,
            has_non_inlined_block: false,
            has_inlined_loop: false,
            non_inlined_blocks_in_loop: 0,
            captured_locals: HashSet::new(),
            inlined_captured_locals: HashSet::new(),
            all_locals,
            unboxed_int_fn: false,
            ambiguous: false,
            dual_entry: DualEntry::None,
            dual_ivar_name: None,
            memo_ivar_name: None,
            guarded_ivar_reader: None,
            timestamp_ivar_reader: None,
            date_ivar_reader: None,
            has_nokw_fast_entry: false,
            has_kwfast_entry: false,
            kwfast_req_pos: 0,
            kwfast_opt_pos: 0,
            kwfast_kw_names: Vec::new(),
            kwfast_req_kws: Vec::new(),
            kwfast_has_kwrest: false,
            has_data_new_kw: false,
            has_fused_to_h: false,
            hoist_guard_count: 0,
            may_clobber_backref: false,
            reads_backref: false,
            has_native_kernel: false,
            has_to_enum_scan_kernel: false,
            has_small_str_kernel: false,
            has_byte_loop_kernel: false,
            view_stream_count: 0,
            view_buf_est_cap: 0,
            view_buf_var: None,
            view_buf_append_only: false,
            has_into_companion: false,
            yjit_reachable: false,
            needs_cfunc_frame: false,
            flat_ast_nodes: 0,
            flat_ivar_writes: 0,
            flat_branch_arms: 0,
            total_branch_arms: 0,
            inline_local_lambdas: HashMap::new(),
        };

        analyze_method_body(&mut info, exotic_receiver, self.abi_cost_model);

        let idx = self.methods.len();
        self.stats.total_methods += 1;
        match info.arity_kind {
            ArityKind::Fixed => self.stats.aot_fixed += 1,
            ArityKind::Vararg => self.stats.aot_vararg += 1,
            ArityKind::CrubyFrame => self.stats.aot_cruby_frame += 1,
            ArityKind::MemoIvarReader => {
                self.stats.aot_memo_ivar += 1;
                self.stats.aot_dual_entry += 1;
            }
            ArityKind::YarvFallback => {
                self.stats.yarv_fallback += 1;
                if let Some(ref r) = info.fallback_reason {
                    *self.stats.fallback_reasons.entry(r.clone()).or_insert(0) += 1;
                }
            }
        }
        if info.unboxed_int_fn {
            self.stats.unboxed_int_fns += 1;
        }

        self.methods.push(info);
        self.node_to_method.insert(key, idx);

        if !exotic_receiver {
            let reg = if is_singleton {
                self.singleton_registry.entry(owner_path).or_default()
            } else {
                self.instance_registry.entry(owner_path).or_default()
            };
            if let Some(&prev_idx) = reg.get(&name) {
                self.methods[prev_idx].ambiguous = true;
                self.methods[idx].ambiguous = true;
            } else {
                reg.insert(name, idx);
            }
        }
    }

    fn apply_ruby2_keywords_fallback(&mut self) {
        if self.ruby2_keywords_methods.is_empty() {
            return;
        }
        for m in &mut self.methods {
            if m.arity_kind == ArityKind::YarvFallback {
                continue;
            }
            let hit = self.ruby2_keywords_methods.contains(&(
                m.owner_path.clone(),
                m.is_singleton,
                m.name.clone(),
            )) || self.ruby2_keywords_methods.contains(&(
                m.owner_path.clone(),
                false,
                m.name.clone(),
            ));
            if !hit {
                continue;
            }
            match m.arity_kind {
                ArityKind::Fixed => self.stats.aot_fixed -= 1,
                ArityKind::Vararg => self.stats.aot_vararg -= 1,
                ArityKind::CrubyFrame => self.stats.aot_cruby_frame -= 1,
                ArityKind::MemoIvarReader => self.stats.aot_memo_ivar -= 1,
                ArityKind::YarvFallback => {}
            }
            m.arity_kind = ArityKind::YarvFallback;
            m.dual_entry = DualEntry::None;
            m.fallback_reason = Some("ruby2_keywords".to_string());
            self.stats.yarv_fallback += 1;
            *self
                .stats
                .fallback_reasons
                .entry("ruby2_keywords".to_string())
                .or_insert(0) += 1;
        }
    }

    fn compute_inheritance_overrides(&mut self) {
        for (cls, parent) in &self.class_parents {
            self.subclasses
                .entry(parent.clone())
                .or_default()
                .insert(cls.clone());
        }
    }
}

fn analyze_method_body<'a>(info: &mut MethodInfo<'a>, exotic_receiver: bool, abi_cost_model: bool) {
    let node = info.def_node.as_node().as_def_node().unwrap();
    if exotic_receiver {
        info.arity_kind = ArityKind::YarvFallback;
        info.fallback_reason = Some("exotic_def_receiver".to_string());
        return;
    }

    let params = node.parameters();
    let has_opt = params.as_ref().map_or(false, |p| !p.optionals().is_empty());
    let has_rest = params.as_ref().map_or(false, |p| p.rest().is_some());
    let has_posts = params.as_ref().map_or(false, |p| !p.posts().is_empty());
    let has_kw = params
        .as_ref()
        .map_or(false, |p| !p.keywords().is_empty() || p.keyword_rest().is_some());
    let has_req_kw = params.as_ref().map_or(false, |p| {
        p.keywords()
            .iter()
            .any(|k| k.as_required_keyword_parameter_node().is_some())
    });

    let raw_block_param = params
        .as_ref()
        .and_then(|p| p.block())
        .and_then(|b| b.as_block_parameter_node());
    let unused_anon_block = match &raw_block_param {
        Some(bp) => bp.name().is_none() && !uses_anonymous_block_forward(node.body().as_ref()),
        None => false,
    };
    let has_block_param = raw_block_param.is_some() && !unused_anon_block;
    let req_count = params.as_ref().map_or(0, |p| p.requireds().len());
    let opt_count = params.as_ref().map_or(0, |p| p.optionals().len());

    if let Some(ref p) = params {
        if p.requireds()
            .iter()
            .any(|r| r.as_required_parameter_node().is_none())
        {
            info.arity_kind = ArityKind::YarvFallback;
            info.fallback_reason = Some("destructured_param".to_string());
            return;
        }
        if let Some(blk) = p.block() {
            if blk.as_block_parameter_node().is_none() {
                info.arity_kind = ArityKind::YarvFallback;
                info.fallback_reason = Some("no_block_param".to_string());
                return;
            }
        }
        if let Some(kwr) = p.keyword_rest() {
            if kwr.as_forwarding_parameter_node().is_some()
                || kwr.as_no_keywords_parameter_node().is_some()
            {
                info.arity_kind = ArityKind::YarvFallback;
                info.fallback_reason = Some("forwarding_or_no_kw_param".to_string());
                return;
            }
        }
        if let Some(rest) = p.rest() {
            if rest.as_implicit_rest_node().is_some() {
                info.arity_kind = ArityKind::YarvFallback;
                info.fallback_reason = Some("implicit_rest_param".to_string());
                return;
            }
        }
        if has_posts {
            info.arity_kind = ArityKind::YarvFallback;
            info.fallback_reason = Some("post_params".to_string());
            return;
        }
    }

    info.uses_keywords = has_kw;
    info.has_block_param = has_block_param;

    if let Some(body) = node.body() {
        // Wave 61: Detect non-escaping local lambdas (`f = ->(x) { ... }` / `f = lambda { ... }`)
        // before scanning so they inline directly into call sites / `ary.map(&f)` with zero Proc
        // allocation and zero `abi_cost:closure_env` fallback.
        info.inline_local_lambdas = collect_inline_local_lambdas(&body, &info.all_locals);
        let empty = HashSet::new();
        if let Some(fb) = scan_body(info, &body, 0, 0, false, false, false, &empty, &empty) {
            if abi_cost_model {
                if let Some(iv_name) = single_memo_ivar_name(&node) {
                    info.arity_kind = ArityKind::MemoIvarReader;
                    info.fixed_arity = 0;
                    info.memo_ivar_name = Some(iv_name);
                    info.dual_entry = DualEntry::Method;
                    return;
                }
                if let Some(spec) = guarded_ivar_reader_spec(&node) {
                    let is_unloaded_guard = !spec.2 && spec.3.is_some();
                    info.arity_kind = ArityKind::MemoIvarReader;
                    info.fixed_arity = 0;
                    info.guarded_ivar_reader = Some(spec);
                    if is_unloaded_guard {
                        info.dual_entry = DualEntry::None;
                        info.has_native_kernel = true;
                    } else {
                        info.dual_entry = DualEntry::Method;
                    }
                    return;
                }
            }
            info.arity_kind = ArityKind::YarvFallback;
            info.fallback_reason = Some(fb);
            return;
        }
        // Wave 57: Only pre-size the primary returned view buffer (`lv = String.new; ...; lv`),
        // never secondary scratch strings like `cf_title = String.new` inside `*_into` views!
        if info.view_buf_est_cap > 0 {
            if let Some(stmts) = body.as_statements_node() {
                let nodes: Vec<Node<'_>> = stmts.body().iter().collect();
                if nodes.len() >= 2 {
                    if let Some(lvr) = nodes[nodes.len() - 1].as_local_variable_read_node() {
                        let nm = cid_str(&lvr.name());
                        let is_str_new_for = |n: &Node<'_>| -> bool {
                            let Some(lvw) = n.as_local_variable_write_node() else {
                                return false;
                            };
                            if cid_str(&lvw.name()) != nm {
                                return false;
                            }
                            lvw.value().as_call_node().map_or(false, |c| {
                                cid_str(&c.name()) == "new"
                                    && c.arguments().is_none()
                                    && c.block().is_none()
                                    && c.receiver().map_or(false, |r| {
                                        r.as_constant_read_node()
                                            .map_or(false, |cr| cid_str(&cr.name()) == "String")
                                            || r.as_constant_path_node().map_or(false, |cp| {
                                                cp.parent().is_none()
                                                    && cp.name().map_or(false, |n| cid_str(&n) == "String")
                                            })
                                    })
                            })
                        };
                        if nodes[..nodes.len() - 1].iter().any(is_str_new_for) {
                            info.view_buf_var = Some(nm.to_string());
                        }
                    }
                }
            }
        }
    }

    if let Some(ref p) = params {
        let empty = HashSet::new();
        for opt in p.optionals().iter() {
            if let Some(op) = opt.as_optional_parameter_node() {
                if let Some(fb) = scan_body(info, &op.value(), 0, 0, false, false, false, &empty, &empty) {
                    info.arity_kind = ArityKind::YarvFallback;
                    info.fallback_reason = Some(fb);
                    return;
                }
            }
        }
        for kw in p.keywords().iter() {
            if let Some(ok) = kw.as_optional_keyword_parameter_node() {
                if let Some(fb) = scan_body(info, &ok.value(), 0, 0, false, false, false, &empty, &empty) {
                    info.arity_kind = ArityKind::YarvFallback;
                    info.fallback_reason = Some(fb);
                    return;
                }
            }
        }
    }

    if has_block_param && !info.has_rescue {
        if let Some(bp) = raw_block_param {
            if let Some(bn) = bp.name() {
                let bname = cid_string(bn);
                if block_param_forward_only(node.body().as_ref(), &bname, 0) {
                    info.forward_only_block_param = Some(bname);
                }
            } else if anon_block_forward_only(node.body().as_ref(), 0) {
                info.anon_forward_block = true;
            }
        }
    }

    if info.has_rescue
        && !info.uses_keywords
        && !info.uses_super
        && !info.uses_yield
        && !info.has_block_param
        && info.captured_locals.is_empty()
        && !info.has_non_inlined_block
    {
        info.hoist_guard_count = count_hoistable_guards(&node);
    }

    if abi_cost_model {
        let keep_block_kernel = info.view_stream_count >= 3
            || info.has_to_enum_scan_kernel
            || info.has_data_new_kw
            || info.has_fused_to_h
            || (info.non_inlined_blocks_in_loop == 0
                && (info.has_inlined_loop || info.has_native_kernel));
        let abi_fb = if !info.captured_locals.is_empty() && !keep_block_kernel {
            Some("abi_cost:closure_env")
        } else if info.has_block_param
            && info.forward_only_block_param.is_none()
            && !info.anon_forward_block
            && info.view_stream_count < 3
        {
            Some("abi_cost:block_param")
        } else if info.has_non_inlined_block && !keep_block_kernel {
            Some("abi_cost:block_call")
        } else if info.has_rescue && info.hoist_guard_count == 0 {
            Some("abi_cost:rescue_setjmp")
        } else if info.uses_super || info.uses_yield {
            Some("abi_cost:super_or_yield")
        } else if info.view_stream_count < 3
            && !info.has_data_new_kw
            && !info.has_fused_to_h
            && (info.total_branch_arms >= 60
                || (!info.has_inlined_loop
                    && !info.has_native_kernel
                    && (info.flat_branch_arms >= 40
                        || (info.flat_ivar_writes >= 35 && info.flat_ast_nodes >= 180)
                        || (info.uses_keywords && info.flat_ast_nodes >= 250))))
        {
            // Wave 49-4b + Wave 58-4d: Skip huge flat dispatch / cold mass-assignment / giant
            // switch methods so generated .text stays compact for CPU L1i/iTLB while YJIT
            // compiles any hot ones lazily.
            Some("abi_cost:cold_flat_dispatch")
        } else {
            None
        };
        if let Some(fb) = abi_fb {
            if let Some(iv_name) = single_memo_ivar_name(&node) {
                info.arity_kind = ArityKind::MemoIvarReader;
                info.fixed_arity = 0;
                info.memo_ivar_name = Some(iv_name);
                info.dual_entry = DualEntry::Method;
                return;
            }
            if let Some(spec) = guarded_ivar_reader_spec(&node) {
                let is_unloaded_guard = !spec.2 && spec.3.is_some();
                info.arity_kind = ArityKind::MemoIvarReader;
                info.fixed_arity = 0;
                info.guarded_ivar_reader = Some(spec);
                if is_unloaded_guard {
                    info.dual_entry = DualEntry::None;
                    info.has_native_kernel = true;
                } else {
                    info.dual_entry = DualEntry::Method;
                }
                return;
            }
            info.arity_kind = ArityKind::YarvFallback;
            info.fallback_reason = Some(fb.to_string());
            return;
        }
    }

    if info.has_rescue || !info.captured_locals.is_empty() {
        let drained: Vec<String> = info.inlined_captured_locals.drain().collect();
        info.captured_locals.extend(drained);
    }

    let fwd_block = info.forward_only_block_param.is_some() || info.anon_forward_block;
    if info.uses_keywords || info.uses_super || info.uses_yield || (info.has_block_param && !fwd_block)
    {
        info.arity_kind = ArityKind::CrubyFrame;
        // Wave 47-1a: Methods taking required + optional positional args (total 0..=6, no *rest/posts)
        // + optional kwargs / **kwrest get a zero-overhead positional `_nokw` companion for non-keyword
        // IC & direct static calls supplying all positional slots (argc == req_count + opt_count).
        let pos_count = req_count + opt_count;
        if info.uses_keywords
            && !info.uses_super
            && !info.uses_yield
            && !info.has_block_param
            && !info.needs_cfunc_frame
            && !info.has_rescue
            && !has_rest
            && pos_count <= 6
            && !has_req_kw
        {
            info.has_nokw_fast_entry = true;
            info.fixed_arity = pos_count;
        }
        // Wave 48-2: Static `_kwfast` companion for zero-Hash keyword devirtualization!
        if info.uses_keywords
            && !info.uses_super
            && !info.uses_yield
            && !info.has_block_param
            && !info.needs_cfunc_frame
            && !info.has_rescue
            && !has_rest
            && !has_posts
            && pos_count <= 4
        {
            if let Some(ref p) = params {
                let mut kw_names: Vec<String> = Vec::new();
                let mut req_kws: Vec<bool> = Vec::new();
                let mut kw_ok = true;
                for kw in p.keywords().iter() {
                    if let Some(rk) = kw.as_required_keyword_parameter_node() {
                        kw_names.push(cid_string(rk.name()));
                        req_kws.push(true);
                    } else if let Some(ok) = kw.as_optional_keyword_parameter_node() {
                        kw_names.push(cid_string(ok.name()));
                        req_kws.push(false);
                    } else {
                        kw_ok = false;
                        break;
                    }
                }
                let has_kwr = p
                    .keyword_rest()
                    .and_then(|k| k.as_keyword_rest_parameter_node())
                    .is_some();
                if kw_ok && !kw_names.is_empty() && pos_count + kw_names.len() <= 16 {
                    info.has_kwfast_entry = true;
                    info.kwfast_req_pos = req_count;
                    info.kwfast_opt_pos = opt_count;
                    info.kwfast_kw_names = kw_names;
                    info.kwfast_req_kws = req_kws;
                    info.kwfast_has_kwrest = has_kwr;
                }
            }
        }
    } else if !has_opt && !has_rest && req_count <= 15 {
        info.arity_kind = ArityKind::Fixed;
        info.fixed_arity = req_count;
        if req_count >= 1
            && req_count <= 3
            && !info.has_rescue
            && !info.has_block_param
            && info.captured_locals.is_empty()
        {
            info.unboxed_int_fn = pure_int_method(info);
        }
    } else {
        info.arity_kind = ArityKind::Vararg;
    }

    // Wave 58-2: Generic `*_into` auto-streaming companion synthesis.
    // Any buffer-returning AOT method (`buf = String.new; buf << ...; buf`) whose buffer is
    // strictly append-only gets a zero-copy `*_into(dst_io, ...)` companion entry so callers
    // doing `outer_io << Target.m(...)` stream straight into `outer_io` with zero extra copies.
    if let Some(ref buf_var) = info.view_buf_var {
        if !info.has_rescue && !info.captured_locals.contains(buf_var) {
            if let Some(body) = node.body() {
                if is_append_only_view_buf(&body, buf_var) {
                    info.view_buf_append_only = true;
                    if info.view_stream_count >= 3
                        && !info.uses_super
                        && !info.uses_yield
                        && !info.has_block_param
                        && !info.needs_cfunc_frame
                        && !info.ambiguous
                        && !info.conditional
                        && !info.owner_path.is_empty()
                        && !info.unboxed_int_fn
                        && ((info.arity_kind == ArityKind::Fixed && !info.uses_keywords)
                            || (info.has_kwfast_entry && !info.kwfast_has_kwrest))
                    {
                        info.has_into_companion = true;
                    }
                }
            }
        }
    }
}

/// Checks that `buf_var` in a `[guards...]; buf = String.new; ...; buf` method body is strictly
/// append-only:
/// - Statements before `buf = String.new` never touch `buf_var`, and any `return` before
///   `buf = String.new` only returns `""` (provably zero writes to `dst_io`!).
/// - Statements after `buf = String.new` only use `buf_var` as receiver of `<<`/`concat`,
///   arg 0 of `*_into(...)`, or `return buf_var`, and the final expression is `buf_var`.
fn is_append_only_view_buf(body: &Node<'_>, buf_var: &str) -> bool {
    let Some(stmts) = body.as_statements_node() else {
        return false;
    };
    let nodes: Vec<Node<'_>> = stmts.body().iter().collect();
    if nodes.len() < 2 {
        return false;
    }
    let Some(init_idx) = nodes[..nodes.len() - 1].iter().position(|n| {
        n.as_local_variable_write_node().map_or(false, |lvw| {
            cid_str(&lvw.name()) == buf_var
                && lvw.value().as_call_node().map_or(false, |c| {
                    cid_str(&c.name()) == "new"
                        && c.arguments().is_none()
                        && c.block().is_none()
                        && c.receiver().map_or(false, |r| {
                            r.as_constant_read_node()
                                .map_or(false, |cr| cid_str(&cr.name()) == "String")
                                || r.as_constant_path_node().map_or(false, |cp| {
                                    cp.parent().is_none()
                                        && cp.name().map_or(false, |nm| cid_str(&nm) == "String")
                                })
                        })
                })
        })
    }) else {
        return false;
    };
    struct BufUseChecker<'b> {
        buf_var: &'b str,
        before_init: bool,
        ok: bool,
    }
    impl<'b, 'pr> Visit<'pr> for BufUseChecker<'b> {
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
            if cid_str(&n.name()) == self.buf_var {
                self.ok = false;
            }
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
            if cid_str(&n.name()) == self.buf_var {
                self.ok = false;
                return;
            }
            ruby_prism::visit_local_variable_write_node(self, n);
        }
        fn visit_local_variable_operator_write_node(&mut self, n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>) {
            if cid_str(&n.name()) == self.buf_var {
                self.ok = false;
                return;
            }
            ruby_prism::visit_local_variable_operator_write_node(self, n);
        }
        fn visit_local_variable_or_write_node(&mut self, n: &ruby_prism::LocalVariableOrWriteNode<'pr>) {
            if cid_str(&n.name()) == self.buf_var {
                self.ok = false;
                return;
            }
            ruby_prism::visit_local_variable_or_write_node(self, n);
        }
        fn visit_local_variable_and_write_node(&mut self, n: &ruby_prism::LocalVariableAndWriteNode<'pr>) {
            if cid_str(&n.name()) == self.buf_var {
                self.ok = false;
                return;
            }
            ruby_prism::visit_local_variable_and_write_node(self, n);
        }
        fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
            if cid_str(&n.name()) == self.buf_var {
                self.ok = false;
            }
        }
        fn visit_return_node(&mut self, n: &ruby_prism::ReturnNode<'pr>) {
            if !self.ok {
                return;
            }
            let Some(args) = n.arguments() else {
                self.ok = false;
                return;
            };
            let list: Vec<Node<'pr>> = args.arguments().iter().collect();
            if list.len() != 1 {
                self.ok = false;
                return;
            }
            if !self.before_init {
                if let Some(lvr) = list[0].as_local_variable_read_node() {
                    if cid_str(&lvr.name()) == self.buf_var {
                        return;
                    }
                }
            } else if let Some((sn, _)) = unwrap_str_lit(&list[0]) {
                if sn.unescaped().is_empty() {
                    return;
                }
            }
            self.ok = false;
        }
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            if !self.ok {
                return;
            }
            if !self.before_init {
                let cname = cid_str(&n.name());
                if matches!(cname, "<<" | "concat") && n.block().is_none() && !n.is_safe_navigation() {
                    if let Some(recv) = n.receiver().and_then(|r| r.as_local_variable_read_node()) {
                        if cid_str(&recv.name()) == self.buf_var {
                            if let Some(args) = n.arguments() {
                                self.visit(&args.as_node());
                            }
                            return;
                        }
                    }
                }
                if cname.ends_with("_into") && n.block().is_none() && !n.is_safe_navigation() {
                    if let Some(args) = n.arguments() {
                        let arg_list: Vec<Node<'pr>> = args.arguments().iter().collect();
                        if let Some(first_lv) = arg_list.first().and_then(|a| a.as_local_variable_read_node()) {
                            if cid_str(&first_lv.name()) == self.buf_var {
                                if let Some(r) = n.receiver() {
                                    self.visit(&r);
                                }
                                for a in &arg_list[1..] {
                                    self.visit(a);
                                }
                                return;
                            }
                        }
                    }
                }
            }
            ruby_prism::visit_call_node(self, n);
        }
    }
    let mut checker = BufUseChecker { buf_var, before_init: true, ok: true };
    for stmt in &nodes[..init_idx] {
        checker.visit(stmt);
        if !checker.ok {
            return false;
        }
    }
    checker.before_init = false;
    for stmt in &nodes[init_idx + 1..nodes.len() - 1] {
        checker.visit(stmt);
        if !checker.ok {
            return false;
        }
    }
    checker.ok
}

// Ruby supplies a CFUNC's source line from its caller. A callback inspecting
// its forwarding frame needs the actual Ruby send site, including across files.
fn needs_ruby_call_frame(info: &MethodInfo<'_>, call: &CallNode<'_>) -> bool {
    if matches!(cid_str(&call.name()), "caller" | "caller_locations") {
        return true;
    }
    if !info.uses_keywords {
        return false;
    }
    let Some(rest) = info.def_node.parameters()
        .and_then(|p| p.keyword_rest())
        .and_then(|n| n.as_keyword_rest_parameter_node())
        .and_then(|n| n.name()) else { return false };
    call.arguments().is_some_and(|args| args.arguments().iter().any(|arg| {
        arg.as_keyword_hash_node().is_some_and(|kw| kw.elements().iter().any(|element| {
            element.as_assoc_splat_node().and_then(|s| s.value())
                .and_then(|v| v.as_local_variable_read_node())
                .is_some_and(|local| cid_str(&local.name()) == cid_str(&rest))
        }))
    }))
}

fn scan_body<'a>(
    info: &mut MethodInfo<'a>,
    node: &Node<'a>,
    block_depth: usize,
    loop_depth: usize,
    in_non_inlined_block: bool,
    in_lambda: bool,
    in_any_block: bool,
    outer_c_block_locals: &HashSet<String>,
    same_fn_block_locals: &HashSet<String>,
) -> Option<String> {
    struct BodyScanner<'m, 'a> {
        info: &'m mut MethodInfo<'a>,
        block_depth: usize,
        loop_depth: usize,
        in_non_inlined_block: bool,
        in_lambda: bool,
        in_any_block: bool,
        outer_c_block_locals: &'m HashSet<String>,
        same_fn_block_locals: &'m HashSet<String>,
        fallback: Option<String>,
    }

    impl<'pr, 'm> Visit<'pr> for BodyScanner<'m, 'pr> {
        fn visit_branch_node_enter(&mut self, node: Node<'pr>) {
            let is_branch = node.as_if_node().is_some()
                || node.as_unless_node().is_some()
                || node.as_when_node().is_some();
            if is_branch {
                self.info.total_branch_arms += 1;
            }
            if self.loop_depth == 0 {
                self.info.flat_ast_nodes += 1;
                if is_branch {
                    self.info.flat_branch_arms += 1;
                } else if node.as_instance_variable_write_node().is_some() {
                    self.info.flat_ivar_writes += 1;
                }
            }
            if self.fallback.is_none() && !is_supported_node(&node) {
                self.fallback = Some(format!("node:{}", node_type_name(&node)));
            }
        }
        fn visit_leaf_node_enter(&mut self, node: Node<'pr>) {
            if self.fallback.is_none() && !is_supported_node(&node) {
                self.fallback = Some(format!("node:{}", node_type_name(&node)));
            }
        }
        // Anonymous rest forwarding reads a hidden VM argument slot. An absent
        // expression here cannot be emitted as Ruby nil (which splats to []).
        fn visit_splat_node(&mut self, n: &ruby_prism::SplatNode<'pr>) {
            if n.expression().is_none() {
                self.fallback.get_or_insert_with(|| "anonymous_rest_forwarding".to_owned());
            } else {
                ruby_prism::visit_splat_node(self, n);
            }
        }
        fn visit_assoc_splat_node(&mut self, n: &ruby_prism::AssocSplatNode<'pr>) {
            if n.value().is_none() {
                self.fallback.get_or_insert_with(|| "anonymous_kwrest_forwarding".to_owned());
            } else {
                ruby_prism::visit_assoc_splat_node(self, n);
            }
        }
        fn visit_def_node(&mut self, _n: &DefNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("nested_def_or_class".to_string());
            }
        }
        fn visit_class_node(&mut self, _n: &ruby_prism::ClassNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("nested_def_or_class".to_string());
            }
        }
        fn visit_module_node(&mut self, _n: &ruby_prism::ModuleNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("nested_def_or_class".to_string());
            }
        }
        fn visit_singleton_class_node(&mut self, _n: &ruby_prism::SingletonClassNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("nested_def_or_class".to_string());
            }
        }
        fn visit_retry_node(&mut self, _n: &ruby_prism::RetryNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("retry".to_string());
            }
        }
        fn visit_super_node(&mut self, n: &ruby_prism::SuperNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if n.block().is_some() {
                self.fallback = Some("super_with_block".to_string());
                return;
            }
            self.info.uses_super = true;
            if self.in_any_block {
                self.fallback = Some("super_in_block".to_string());
                return;
            }
            ruby_prism::visit_super_node(self, n);
        }
        fn visit_forwarding_super_node(&mut self, n: &ruby_prism::ForwardingSuperNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if n.block().is_some() {
                self.fallback = Some("super_with_block".to_string());
                return;
            }
            self.info.uses_super = true;
            if self.in_any_block {
                self.fallback = Some("super_in_block".to_string());
            }
        }
        fn visit_yield_node(&mut self, n: &ruby_prism::YieldNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            self.info.uses_yield = true;
            if self.in_any_block {
                self.fallback = Some("yield_in_block".to_string());
                return;
            }
            ruby_prism::visit_yield_node(self, n);
        }
        fn visit_begin_node(&mut self, n: &ruby_prism::BeginNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if n.rescue_clause().is_some() || n.ensure_clause().is_some() {
                if self.in_any_block {
                    self.fallback = Some("rescue_in_block".to_string());
                    return;
                }
                self.info.has_rescue = true;
            }
            ruby_prism::visit_begin_node(self, n);
        }
        fn visit_rescue_modifier_node(&mut self, n: &ruby_prism::RescueModifierNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if self.in_any_block {
                self.fallback = Some("rescue_in_block".to_string());
                return;
            }
            self.info.has_rescue = true;
            ruby_prism::visit_rescue_modifier_node(self, n);
        }
        fn visit_return_node(&mut self, n: &ruby_prism::ReturnNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if self.in_non_inlined_block && !self.in_lambda {
                self.fallback = Some("nonlocal_return_in_block".to_string());
                return;
            }
            ruby_prism::visit_return_node(self, n);
        }
        fn visit_defined_node(&mut self, n: &ruby_prism::DefinedNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            let dv = n.value();
            if dv.as_instance_variable_read_node().is_some()
                || dv.as_local_variable_read_node().is_some()
                || dv.as_constant_read_node().is_some()
            {
                // safe native codegen
            } else if dv.as_yield_node().is_some() {
                self.info.uses_yield = true;
                if self.in_any_block {
                    self.fallback = Some("yield_in_block".to_string());
                    return;
                }
            } else if dv.as_constant_path_node().is_some() {
                if !is_static_const_path_for_defined(&dv) {
                    self.fallback = Some("defined_complex".to_string());
                    return;
                }
            } else {
                self.fallback = Some("defined_complex".to_string());
                return;
            }
            ruby_prism::visit_defined_node(self, n);
        }
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
            self.check_lvar(cid_str(&n.name()), false);
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            let nm = cid_str(&n.name());
            let wk = loc_key(0, &n.location());
            if !self.in_non_inlined_block {
                if let Some(own_locals) = self
                    .info
                    .inline_local_lambdas
                    .get(nm)
                    .filter(|il| il.write_key == wk)
                    .map(|il| {
                        let mut own: HashSet<String> = il.params.iter().cloned().collect();
                        own.extend(il.own_locals.iter().cloned());
                        own
                    })
                {
                    let rhs = n.value();
                    let lam_body = if let Some(ln) = rhs.as_lambda_node() {
                        ln.body()
                    } else {
                        rhs.as_call_node()
                            .and_then(|c| c.block())
                            .and_then(|b| b.as_block_node())
                            .and_then(|b| b.body())
                    };
                    if let Some(lb) = lam_body {
                        let empty_inl = HashSet::new();
                        self.fallback = scan_block_body(
                            self.info,
                            &lb,
                            self.block_depth + 1,
                            self.loop_depth,
                            false,
                            true,
                            false,
                            self.outer_c_block_locals,
                            &empty_inl,
                            self.same_fn_block_locals,
                            &own_locals,
                        );
                    }
                    return;
                }
            }
            self.check_lvar(nm, true);
            if self.fallback.is_none() {
                ruby_prism::visit_local_variable_write_node(self, n);
            }
        }
        fn visit_regular_expression_node(&mut self, n: &ruby_prism::RegularExpressionNode<'pr>) {
            self.info.may_clobber_backref = true;
            ruby_prism::visit_regular_expression_node(self, n);
        }
        fn visit_interpolated_regular_expression_node(
            &mut self,
            n: &ruby_prism::InterpolatedRegularExpressionNode<'pr>,
        ) {
            self.info.may_clobber_backref = true;
            ruby_prism::visit_interpolated_regular_expression_node(self, n);
        }
        fn visit_match_write_node(&mut self, n: &ruby_prism::MatchWriteNode<'pr>) {
            self.info.may_clobber_backref = true;
            ruby_prism::visit_match_write_node(self, n);
        }
        fn visit_back_reference_read_node(&mut self, _n: &ruby_prism::BackReferenceReadNode<'pr>) {
            self.info.reads_backref = true;
        }
        fn visit_numbered_reference_read_node(&mut self, _n: &ruby_prism::NumberedReferenceReadNode<'pr>) {
            self.info.reads_backref = true;
        }
        fn visit_global_variable_read_node(&mut self, n: &ruby_prism::GlobalVariableReadNode<'pr>) {
            if matches!(cid_str(&n.name()), "$~" | "$LAST_MATCH_INFO") {
                self.info.reads_backref = true;
            }
        }
        fn visit_while_node(&mut self, n: &ruby_prism::WhileNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            self.info.has_inlined_loop = true;
            self.loop_depth += 1;
            ruby_prism::visit_while_node(self, n);
            self.loop_depth -= 1;
        }
        fn visit_until_node(&mut self, n: &ruby_prism::UntilNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            self.info.has_inlined_loop = true;
            self.loop_depth += 1;
            ruby_prism::visit_until_node(self, n);
            self.loop_depth -= 1;
        }
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if let Some((cl_call, blk)) = match_chunked_caller_locations_find(n) {
                self.info.has_native_kernel = true;
                self.info.has_inlined_loop = true;
                self.info.needs_cfunc_frame = true;
                if let Some(a) = cl_call.arguments() {
                    self.visit(&a.as_node());
                    if self.fallback.is_some() {
                        return;
                    }
                }
                let empty_inl = HashSet::new();
                self.fallback = scan_block(
                    self.info,
                    &blk,
                    self.block_depth + 1,
                    self.loop_depth + 1,
                    self.in_non_inlined_block,
                    false,
                    false,
                    self.outer_c_block_locals,
                    &empty_inl,
                    self.same_fn_block_locals,
                );
                return;
            }
            if let Some(fk) = match_fused_string_kernel(n) {
                match fk {
                    FusedStringKernel::StripDowncase(_) | FusedStringKernel::StripUpcase(_) => {
                        self.info.has_small_str_kernel = true;
                    }
                    _ if fk.promotes_native_kernel() => {
                        self.info.has_native_kernel = true;
                    }
                    _ => {}
                }
            }
            if is_wave23_native_kernel_call(n) {
                self.info.has_native_kernel = true;
            }
            if is_wave44_to_enum_scan_chain(n).is_some() {
                self.info.has_native_kernel = true;
                self.info.has_to_enum_scan_kernel = true;
            }
            if is_wave35_fused_to_h(n) {
                self.info.has_fused_to_h = true;
            }
            if is_wave36_data_new_kw(n) {
                self.info.has_data_new_kw = true;
            }
            if is_wave35_const_array_include(n)
                || is_wave35_fused_to_h(n)
                || is_wave36_data_new_kw(n)
                || is_wave36_str_scan_call(n)
            {
                self.info.has_native_kernel = true;
            }
            if is_wave35_view_stream_append(n) {
                self.info.view_stream_count += 1;
                self.info.view_buf_est_cap = self
                    .info
                    .view_buf_est_cap
                    .saturating_add(wave50_view_stream_lit_bytes(n));
                if self.info.view_stream_count >= 3 {
                    self.info.has_native_kernel = true;
                }
            }
            if matches!(cid_str(&n.name()), "getbyte" | "setbyte" | "casecmp" | "casecmp?") {
                self.info.has_byte_loop_kernel = true;
            }
            if needs_ruby_call_frame(self.info, n) {
                self.fallback = Some("ruby_caller_frame".to_owned());
                return;
            }
            let cname = cid_str(&n.name());
            if cname == "last_match" {
                self.info.reads_backref = true;
            }
            if matches!(
                cname,
                "=~" | "!~"
                    | "match"
                    | "sub"
                    | "sub!"
                    | "gsub"
                    | "gsub!"
                    | "scan"
                    | "slice"
                    | "slice!"
                    | "partition"
                    | "rpartition"
                    | "index"
                    | "rindex"
            ) {
                self.info.may_clobber_backref = true;
            } else if cname == "[]" {
                if let Some(args) = n.arguments() {
                    for arg in args.arguments().iter() {
                        if arg.as_regular_expression_node().is_some()
                            || arg.as_interpolated_regular_expression_node().is_some()
                            || (arg.as_integer_node().is_none()
                                && arg.as_symbol_node().is_none()
                                && arg.as_string_node().is_none()
                                && arg.as_range_node().is_none())
                        {
                            self.info.may_clobber_backref = true;
                            break;
                        }
                    }
                }
            }
            if n.receiver().is_none() {
                match cid_str(&n.name()) {
                    "eval" => {
                        self.fallback = Some("direct_eval".to_string());
                        return;
                    }
                    "binding" => {
                        self.fallback = Some("binding".to_string());
                        return;
                    }
                    "local_variables" => {
                        self.fallback = Some("local_variables".to_string());
                        return;
                    }
                    "block_given?" | "iterator?" => {
                        self.info.uses_yield = true;
                    }
                    "__dir__" | "require_relative" | "caller" | "caller_locations" => {
                        self.fallback = Some("caller_frame".to_string());
                        return;
                    }
                    "__callee__" | "__method__" => {
                        self.fallback = Some("callee_reflection".to_string());
                        return;
                    }
                    _ => {}
                }
            }
            if let Some(ba) = n.block().and_then(|b| b.as_block_argument_node()) {
                if let Some(lvr) = ba.expression().and_then(|e| e.as_local_variable_read_node()) {
                    let nm = cid_str(&lvr.name());
                    if self
                        .info
                        .inline_local_lambdas
                        .get(nm)
                        .map_or(false, |il| il.params.len() == 1 && il.is_block_pass_safe)
                    {
                        self.info.has_inlined_loop = true;
                    }
                }
            }
            if let Some(blk) = n.block().and_then(|b| b.as_block_node()) {
                let inlined = can_inline_block_call(n);
                if inlined {
                    self.info.has_inlined_loop = true;
                } else {
                    self.info.has_non_inlined_block = true;
                    if self.loop_depth > 0 {
                        self.info.non_inlined_blocks_in_loop += 1;
                    }
                }
                let is_lam_call = cid_str(&n.name()) == "lambda"
                    && n.arguments().is_none()
                    && match n.receiver() {
                        None => true,
                        Some(r) => r
                            .as_constant_read_node()
                            .map_or(false, |cr| cid_str(&cr.name()) == "Kernel"),
                    };
                if let Some(r) = n.receiver() {
                    self.visit(&r);
                    if self.fallback.is_some() {
                        return;
                    }
                }
                if let Some(a) = n.arguments() {
                    self.visit(&a.as_node());
                    if self.fallback.is_some() {
                        return;
                    }
                }
                let is_proc_call = matches!(cid_str(&n.name()), "proc" | "lambda")
                    && n.arguments().is_none()
                    && match n.receiver() {
                        None => true,
                        Some(r) => r
                            .as_constant_read_node()
                            .map_or(false, |cr| cid_str(&cr.name()) == "Kernel"),
                    };
                let (next_c_outer, next_inl_outer, next_same_fn) = if inlined {
                    (
                        self.outer_c_block_locals.clone(),
                        HashSet::new(),
                        self.same_fn_block_locals.clone(),
                    )
                } else {
                    let mut inl_out = HashSet::new();
                    inl_out.extend(self.same_fn_block_locals.iter().cloned());
                    (self.outer_c_block_locals.clone(), inl_out, HashSet::new())
                };
                self.fallback = scan_block(
                    self.info,
                    &blk,
                    self.block_depth + 1,
                    self.loop_depth + if inlined { 1 } else { 0 },
                    self.in_non_inlined_block || !inlined,
                    is_lam_call,
                    is_lam_call || is_proc_call,
                    &next_c_outer,
                    &next_inl_outer,
                    &next_same_fn,
                );
                return;
            }
            ruby_prism::visit_call_node(self, n);
        }
        fn visit_lambda_node(&mut self, n: &LambdaNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            self.info.has_non_inlined_block = true;
            if self.loop_depth > 0 {
                self.info.non_inlined_blocks_in_loop += 1;
            }
            let inl_out = self.same_fn_block_locals.clone();
            self.fallback = scan_lambda(
                self.info,
                n,
                self.block_depth + 1,
                self.loop_depth,
                self.outer_c_block_locals,
                &inl_out,
            );
        }
        fn visit_multi_target_node(&mut self, n: &ruby_prism::MultiTargetNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if n.lefts().iter().any(|l| l.as_multi_target_node().is_some())
                || n.rights().iter().any(|r| r.as_multi_target_node().is_some())
            {
                self.fallback = Some("nested_multi_target".to_string());
                return;
            }
            ruby_prism::visit_multi_target_node(self, n);
        }
        fn visit_multi_write_node(&mut self, n: &ruby_prism::MultiWriteNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if n.lefts().iter().any(|l| l.as_multi_target_node().is_some())
                || n.rights().iter().any(|r| r.as_multi_target_node().is_some())
            {
                self.fallback = Some("nested_multi_write".to_string());
                return;
            }
            ruby_prism::visit_multi_write_node(self, n);
        }
    }

    impl<'m, 'a> BodyScanner<'m, 'a> {
        fn check_lvar(&mut self, name: &str, _is_write: bool) {
            if self.fallback.is_some() {
                return;
            }
            if self.in_any_block && self.outer_c_block_locals.contains(name) {
                self.fallback = Some("nested_block_capture".to_string());
                return;
            }
            if self.in_any_block && self.same_fn_block_locals.contains(name) {
                return;
            }
            if self.in_any_block && self.info.all_locals.iter().any(|l| l == name) {
                if self.in_non_inlined_block {
                    self.info.captured_locals.insert(name.to_string());
                } else {
                    self.info.inlined_captured_locals.insert(name.to_string());
                }
            }
        }
    }

    let mut scanner = BodyScanner {
        info,
        block_depth,
        loop_depth,
        in_non_inlined_block,
        in_lambda,
        in_any_block,
        outer_c_block_locals,
        same_fn_block_locals,
        fallback: None,
    };
    scanner.visit(node);
    scanner.fallback
}

fn validate_block_params(bp: Option<Node<'_>>) -> Option<String> {
    let Some(bp) = bp else { return None };
    if let Some(bparams) = bp.as_block_parameters_node() {
        if let Some(p) = bparams.parameters() {
            if !p.posts().is_empty() || !p.keywords().is_empty() || p.block().is_some() {
                return Some("complex_block_params".to_string());
            }
            // Wave 58-3: Allow `**kwrest` (e.g. `->(filter, **extra)`) when no `*rest`/optionals/named kws.
            if let Some(kwr) = p.keyword_rest() {
                if kwr.as_keyword_rest_parameter_node().is_none()
                    || p.rest().is_some()
                    || !p.optionals().is_empty()
                {
                    return Some("complex_block_params".to_string());
                }
            }
            for r in p.requireds().iter() {
                if let Some(mt) = r.as_multi_target_node() {
                    if mt.rest().is_some()
                        || !mt.rights().is_empty()
                        || mt.lefts().iter().any(|l| {
                            l.as_required_parameter_node().is_none()
                                && l.as_local_variable_target_node().is_none()
                        })
                    {
                        return Some("complex_multi_target_block_param".to_string());
                    }
                } else if r.as_required_parameter_node().is_none() {
                    return Some("complex_block_params".to_string());
                }
            }
        }
        None
    } else if bp.as_it_parameters_node().is_some() || bp.as_numbered_parameters_node().is_some() {
        None
    } else {
        Some("numbered_or_it_block_params".to_string())
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_block<'a>(
    info: &mut MethodInfo<'a>,
    bnode: &BlockNode<'a>,
    block_depth: usize,
    loop_depth: usize,
    non_inlined: bool,
    is_lambda: bool,
    in_escaping_closure: bool,
    outer_c_block_locals: &HashSet<String>,
    outer_inlined_locals: &HashSet<String>,
    same_fn_block_locals: &HashSet<String>,
) -> Option<String> {
    if let Some(fb) = validate_block_params(bnode.parameters()) {
        return Some(fb);
    }
    let all_set: HashSet<String> = info.all_locals.iter().cloned().collect();
    let own_locals = extract_block_own_locals(bnode, &all_set);
    match bnode.body() {
        Some(body) => scan_block_body(
            info,
            &body,
            block_depth,
            loop_depth,
            non_inlined,
            is_lambda,
            in_escaping_closure,
            outer_c_block_locals,
            outer_inlined_locals,
            same_fn_block_locals,
            &own_locals,
        ),
        None => None,
    }
}

fn scan_lambda<'a>(
    info: &mut MethodInfo<'a>,
    lnode: &LambdaNode<'a>,
    block_depth: usize,
    loop_depth: usize,
    outer_c_block_locals: &HashSet<String>,
    outer_inlined_locals: &HashSet<String>,
) -> Option<String> {
    if let Some(fb) = validate_block_params(lnode.parameters()) {
        return Some(fb);
    }
    let all_set: HashSet<String> = info.all_locals.iter().cloned().collect();
    let own_locals = extract_lambda_own_locals(lnode, &all_set);
    let empty = HashSet::new();
    match lnode.body() {
        Some(body) => scan_block_body(
            info,
            &body,
            block_depth,
            loop_depth,
            true,
            true,
            true,
            outer_c_block_locals,
            outer_inlined_locals,
            &empty,
            &own_locals,
        ),
        None => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_block_body<'a>(
    info: &mut MethodInfo<'a>,
    node: &Node<'a>,
    block_depth: usize,
    loop_depth: usize,
    non_inlined: bool,
    is_lambda: bool,
    in_escaping_closure: bool,
    outer_c_block_locals: &HashSet<String>,
    outer_inlined_locals: &HashSet<String>,
    same_fn_block_locals: &HashSet<String>,
    cur_block_locals: &HashSet<String>,
) -> Option<String> {
    struct BlockScanner<'m, 'a> {
        info: &'m mut MethodInfo<'a>,
        block_depth: usize,
        loop_depth: usize,
        non_inlined: bool,
        is_lambda: bool,
        in_escaping_closure: bool,
        outer_c_block_locals: &'m HashSet<String>,
        outer_inlined_locals: &'m HashSet<String>,
        same_fn_block_locals: &'m HashSet<String>,
        cur_block_locals: &'m HashSet<String>,
        fallback: Option<String>,
    }

    impl<'m, 'a> BlockScanner<'m, 'a> {
        fn check_lvar(&mut self, name: &str, is_write: bool) {
            if self.fallback.is_some() {
                return;
            }
            if self.cur_block_locals.contains(name) {
                return;
            }
            if self.outer_c_block_locals.contains(name) {
                self.fallback = Some("nested_block_capture".to_string());
                return;
            }
            if self.same_fn_block_locals.contains(name) {
                // Both outer and current blocks live in the same Rust fn frame;
                // emit_inlined_fallback / emit_general_block_call packs ctx.block_locals lazily.
                return;
            }
            if self.outer_inlined_locals.contains(name) {
                // Wave 58-3 + Wave 59 hardening: Non-inlined blocks inside an inlined loop safely
                // capture read-only per-iteration snapshots via a GC-rooted child env. Reject any
                // write to an outer inlined local (prevents Thread.new/Proc.new writeback races,
                // split-env lexical write desync across sibling closures, and lost writebacks on raise).
                if is_write {
                    self.fallback = Some("nested_block_capture".to_string());
                }
                return;
            }
            if self.info.all_locals.iter().any(|l| l == name) {
                if self.non_inlined {
                    self.info.captured_locals.insert(name.to_string());
                } else {
                    self.info.inlined_captured_locals.insert(name.to_string());
                }
            }
        }
    }

    impl<'pr, 'm> Visit<'pr> for BlockScanner<'m, 'pr> {
        fn visit_branch_node_enter(&mut self, node: Node<'pr>) {
            let is_branch = node.as_if_node().is_some()
                || node.as_unless_node().is_some()
                || node.as_when_node().is_some();
            if is_branch {
                self.info.total_branch_arms += 1;
            }
            if self.loop_depth == 0 {
                self.info.flat_ast_nodes += 1;
                if is_branch {
                    self.info.flat_branch_arms += 1;
                } else if node.as_instance_variable_write_node().is_some() {
                    self.info.flat_ivar_writes += 1;
                }
            }
            if self.fallback.is_none() && !is_supported_node(&node) {
                self.fallback = Some(format!("node:{}", node_type_name(&node)));
            }
        }
        fn visit_leaf_node_enter(&mut self, node: Node<'pr>) {
            if self.fallback.is_none() && !is_supported_node(&node) {
                self.fallback = Some(format!("node:{}", node_type_name(&node)));
            }
        }
        fn visit_def_node(&mut self, _n: &DefNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("nested_def_or_class".to_string());
            }
        }
        fn visit_class_node(&mut self, _n: &ruby_prism::ClassNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("nested_def_or_class".to_string());
            }
        }
        fn visit_module_node(&mut self, _n: &ruby_prism::ModuleNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("nested_def_or_class".to_string());
            }
        }
        fn visit_singleton_class_node(&mut self, _n: &ruby_prism::SingletonClassNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("nested_def_or_class".to_string());
            }
        }
        fn visit_retry_node(&mut self, _n: &ruby_prism::RetryNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("retry".to_string());
            }
        }
        fn visit_super_node(&mut self, _n: &ruby_prism::SuperNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("super_in_block".to_string());
            }
        }
        fn visit_forwarding_super_node(&mut self, _n: &ruby_prism::ForwardingSuperNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("super_in_block".to_string());
            }
        }
        fn visit_yield_node(&mut self, _n: &ruby_prism::YieldNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("yield_in_block".to_string());
            }
        }
        fn visit_begin_node(&mut self, n: &ruby_prism::BeginNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if n.rescue_clause().is_some() || n.ensure_clause().is_some() {
                self.fallback = Some("rescue_in_block".to_string());
                return;
            }
            ruby_prism::visit_begin_node(self, n);
        }
        fn visit_rescue_modifier_node(&mut self, _n: &ruby_prism::RescueModifierNode<'pr>) {
            if self.fallback.is_none() {
                self.fallback = Some("rescue_in_block".to_string());
            }
        }
        fn visit_return_node(&mut self, n: &ruby_prism::ReturnNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if !self.is_lambda {
                self.fallback = Some("nonlocal_return_in_block".to_string());
                return;
            }
            ruby_prism::visit_return_node(self, n);
        }
        fn visit_defined_node(&mut self, n: &ruby_prism::DefinedNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            let dv = n.value();
            if dv.as_instance_variable_read_node().is_some()
                || dv.as_local_variable_read_node().is_some()
                || dv.as_constant_read_node().is_some()
            {
            } else if dv.as_constant_path_node().is_some() {
                if !is_static_const_path_for_defined(&dv) {
                    self.fallback = Some("defined_complex".to_string());
                    return;
                }
            } else {
                self.fallback = Some("defined_complex".to_string());
                return;
            }
            ruby_prism::visit_defined_node(self, n);
        }
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
            self.check_lvar(cid_str(&n.name()), false);
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            let nm = cid_str(&n.name());
            let wk = loc_key(0, &n.location());
            if !self.non_inlined {
                if let Some(own_locals) = self
                    .info
                    .inline_local_lambdas
                    .get(nm)
                    .filter(|il| il.write_key == wk)
                    .map(|il| {
                        let mut own: HashSet<String> = il.params.iter().cloned().collect();
                        own.extend(il.own_locals.iter().cloned());
                        own
                    })
                {
                    let rhs = n.value();
                    let lam_body = if let Some(ln) = rhs.as_lambda_node() {
                        ln.body()
                    } else {
                        rhs.as_call_node()
                            .and_then(|c| c.block())
                            .and_then(|b| b.as_block_node())
                            .and_then(|b| b.body())
                    };
                    if let Some(lb) = lam_body {
                        let mut next_same = self.same_fn_block_locals.clone();
                        next_same.extend(self.cur_block_locals.iter().cloned());
                        let empty_inl = HashSet::new();
                        self.fallback = scan_block_body(
                            self.info,
                            &lb,
                            self.block_depth + 1,
                            self.loop_depth,
                            false,
                            true,
                            false,
                            self.outer_c_block_locals,
                            &empty_inl,
                            &next_same,
                            &own_locals,
                        );
                    }
                    return;
                }
            }
            self.check_lvar(nm, true);
            if self.fallback.is_none() {
                ruby_prism::visit_local_variable_write_node(self, n);
            }
        }
        fn visit_local_variable_operator_write_node(
            &mut self,
            n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>,
        ) {
            self.check_lvar(cid_str(&n.name()), true);
            if self.fallback.is_none() {
                ruby_prism::visit_local_variable_operator_write_node(self, n);
            }
        }
        fn visit_local_variable_or_write_node(&mut self, n: &ruby_prism::LocalVariableOrWriteNode<'pr>) {
            self.check_lvar(cid_str(&n.name()), true);
            if self.fallback.is_none() {
                ruby_prism::visit_local_variable_or_write_node(self, n);
            }
        }
        fn visit_local_variable_and_write_node(&mut self, n: &ruby_prism::LocalVariableAndWriteNode<'pr>) {
            self.check_lvar(cid_str(&n.name()), true);
            if self.fallback.is_none() {
                ruby_prism::visit_local_variable_and_write_node(self, n);
            }
        }
        fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
            self.check_lvar(cid_str(&n.name()), true);
        }
        fn visit_regular_expression_node(&mut self, n: &ruby_prism::RegularExpressionNode<'pr>) {
            self.info.may_clobber_backref = true;
            ruby_prism::visit_regular_expression_node(self, n);
        }
        fn visit_interpolated_regular_expression_node(
            &mut self,
            n: &ruby_prism::InterpolatedRegularExpressionNode<'pr>,
        ) {
            self.info.may_clobber_backref = true;
            ruby_prism::visit_interpolated_regular_expression_node(self, n);
        }
        fn visit_match_write_node(&mut self, n: &ruby_prism::MatchWriteNode<'pr>) {
            self.info.may_clobber_backref = true;
            ruby_prism::visit_match_write_node(self, n);
        }
        fn visit_back_reference_read_node(&mut self, _n: &ruby_prism::BackReferenceReadNode<'pr>) {
            self.info.reads_backref = true;
        }
        fn visit_numbered_reference_read_node(&mut self, _n: &ruby_prism::NumberedReferenceReadNode<'pr>) {
            self.info.reads_backref = true;
        }
        fn visit_global_variable_read_node(&mut self, n: &ruby_prism::GlobalVariableReadNode<'pr>) {
            if matches!(cid_str(&n.name()), "$~" | "$LAST_MATCH_INFO") {
                self.info.reads_backref = true;
            }
        }
        fn visit_while_node(&mut self, n: &ruby_prism::WhileNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            self.info.has_inlined_loop = true;
            self.loop_depth += 1;
            ruby_prism::visit_while_node(self, n);
            self.loop_depth -= 1;
        }
        fn visit_until_node(&mut self, n: &ruby_prism::UntilNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            self.info.has_inlined_loop = true;
            self.loop_depth += 1;
            ruby_prism::visit_until_node(self, n);
            self.loop_depth -= 1;
        }
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if let Some((cl_call, blk)) = match_chunked_caller_locations_find(n) {
                self.info.has_native_kernel = true;
                self.info.has_inlined_loop = true;
                self.info.needs_cfunc_frame = true;
                if let Some(a) = cl_call.arguments() {
                    self.visit(&a.as_node());
                    if self.fallback.is_some() {
                        return;
                    }
                }
                let mut same_fn = self.same_fn_block_locals.clone();
                same_fn.extend(self.cur_block_locals.iter().cloned());
                self.fallback = scan_block(
                    self.info,
                    &blk,
                    self.block_depth + 1,
                    self.loop_depth + 1,
                    self.non_inlined,
                    false,
                    self.in_escaping_closure,
                    self.outer_c_block_locals,
                    self.outer_inlined_locals,
                    &same_fn,
                );
                return;
            }
            if let Some(fk) = match_fused_string_kernel(n) {
                match fk {
                    FusedStringKernel::StripDowncase(_) | FusedStringKernel::StripUpcase(_) => {
                        self.info.has_small_str_kernel = true;
                    }
                    _ if fk.promotes_native_kernel() => {
                        self.info.has_native_kernel = true;
                    }
                    _ => {}
                }
            }
            if is_wave23_native_kernel_call(n) {
                self.info.has_native_kernel = true;
            }
            if is_wave44_to_enum_scan_chain(n).is_some() {
                self.info.has_native_kernel = true;
                self.info.has_to_enum_scan_kernel = true;
            }
            if is_wave35_fused_to_h(n) {
                self.info.has_fused_to_h = true;
            }
            if is_wave36_data_new_kw(n) {
                self.info.has_data_new_kw = true;
            }
            if is_wave35_const_array_include(n)
                || is_wave35_fused_to_h(n)
                || is_wave36_data_new_kw(n)
                || is_wave36_str_scan_call(n)
            {
                self.info.has_native_kernel = true;
            }
            if is_wave35_view_stream_append(n) {
                self.info.view_stream_count += 1;
                self.info.view_buf_est_cap = self
                    .info
                    .view_buf_est_cap
                    .saturating_add(wave50_view_stream_lit_bytes(n));
                if self.info.view_stream_count >= 3 {
                    self.info.has_native_kernel = true;
                }
            }
            if matches!(cid_str(&n.name()), "getbyte" | "setbyte" | "casecmp" | "casecmp?") {
                self.info.has_byte_loop_kernel = true;
            }
            if needs_ruby_call_frame(self.info, n) {
                self.fallback = Some("ruby_caller_frame".to_owned());
                return;
            }
            let cname = cid_str(&n.name());
            if cname == "last_match" {
                self.info.reads_backref = true;
            }
            if matches!(
                cname,
                "=~" | "!~"
                    | "match"
                    | "sub"
                    | "sub!"
                    | "gsub"
                    | "gsub!"
                    | "scan"
                    | "slice"
                    | "slice!"
                    | "partition"
                    | "rpartition"
                    | "index"
                    | "rindex"
            ) {
                self.info.may_clobber_backref = true;
            } else if cname == "[]" {
                if let Some(args) = n.arguments() {
                    for arg in args.arguments().iter() {
                        if arg.as_regular_expression_node().is_some()
                            || arg.as_interpolated_regular_expression_node().is_some()
                            || (arg.as_integer_node().is_none()
                                && arg.as_symbol_node().is_none()
                                && arg.as_string_node().is_none()
                                && arg.as_range_node().is_none())
                        {
                            self.info.may_clobber_backref = true;
                            break;
                        }
                    }
                }
            }
            if let Some(ba) = n.block().and_then(|b| b.as_block_argument_node()) {
                if let Some(lvr) = ba.expression().and_then(|e| e.as_local_variable_read_node()) {
                    let nm = cid_str(&lvr.name());
                    if self
                        .info
                        .inline_local_lambdas
                        .get(nm)
                        .map_or(false, |il| il.params.len() == 1 && il.is_block_pass_safe)
                    {
                        self.info.has_inlined_loop = true;
                    }
                }
            }
            if let Some(blk) = n.block().and_then(|b| b.as_block_node()) {
                let inlined = can_inline_block_call(n);
                if inlined {
                    self.info.has_inlined_loop = true;
                } else {
                    self.info.has_non_inlined_block = true;
                    if self.loop_depth > 0 {
                        self.info.non_inlined_blocks_in_loop += 1;
                    }
                }
                let is_lam_call = cid_str(&n.name()) == "lambda"
                    && n.arguments().is_none()
                    && match n.receiver() {
                        None => true,
                        Some(r) => r
                            .as_constant_read_node()
                            .map_or(false, |cr| cid_str(&cr.name()) == "Kernel"),
                    };
                if let Some(r) = n.receiver() {
                    self.visit(&r);
                    if self.fallback.is_some() {
                        return;
                    }
                }
                if let Some(a) = n.arguments() {
                    self.visit(&a.as_node());
                    if self.fallback.is_some() {
                        return;
                    }
                }
                let is_proc_call = matches!(cid_str(&n.name()), "proc" | "lambda")
                    && n.arguments().is_none()
                    && match n.receiver() {
                        None => true,
                        Some(r) => r
                            .as_constant_read_node()
                            .map_or(false, |cr| cid_str(&cr.name()) == "Kernel"),
                    };
                let (next_c_outer, next_inl_outer, next_same_fn) = if inlined {
                    let mut same = self.same_fn_block_locals.clone();
                    same.extend(self.cur_block_locals.iter().cloned());
                    (
                        self.outer_c_block_locals.clone(),
                        self.outer_inlined_locals.clone(),
                        same,
                    )
                } else if !self.non_inlined {
                    // Transitioning from inlined loop(s) in method fn -> non-inlined C callback:
                    // pack outer inlined locals into a child env instead of rejecting!
                    let mut inl_out = self.outer_inlined_locals.clone();
                    inl_out.extend(self.same_fn_block_locals.iter().cloned());
                    inl_out.extend(self.cur_block_locals.iter().cloned());
                    (self.outer_c_block_locals.clone(), inl_out, HashSet::new())
                } else {
                    let mut c_out = self.outer_c_block_locals.clone();
                    c_out.extend(self.same_fn_block_locals.iter().cloned());
                    c_out.extend(self.cur_block_locals.iter().cloned());
                    (c_out, self.outer_inlined_locals.clone(), HashSet::new())
                };
                self.fallback = scan_block(
                    self.info,
                    &blk,
                    self.block_depth + 1,
                    self.loop_depth + if inlined { 1 } else { 0 },
                    self.non_inlined || !inlined,
                    is_lam_call,
                    self.in_escaping_closure || is_lam_call || is_proc_call,
                    &next_c_outer,
                    &next_inl_outer,
                    &next_same_fn,
                );
                return;
            }
            if n.receiver().is_none() {
                match cid_str(&n.name()) {
                    "eval" => {
                        self.fallback = Some("direct_eval".to_string());
                        return;
                    }
                    "binding" => {
                        self.fallback = Some("binding".to_string());
                        return;
                    }
                    "local_variables" => {
                        self.fallback = Some("local_variables".to_string());
                        return;
                    }
                    "block_given?" | "iterator?" => {
                        self.info.uses_yield = true;
                    }
                    "__dir__" | "require_relative" | "caller" | "caller_locations" => {
                        self.fallback = Some("caller_frame".to_string());
                        return;
                    }
                    "__callee__" | "__method__" => {
                        self.fallback = Some("callee_reflection".to_string());
                        return;
                    }
                    _ => {}
                }
            }
            ruby_prism::visit_call_node(self, n);
        }
        fn visit_lambda_node(&mut self, n: &LambdaNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            self.info.has_non_inlined_block = true;
            if self.loop_depth > 0 {
                self.info.non_inlined_blocks_in_loop += 1;
            }
            let (c_out, inl_out) = if !self.non_inlined {
                let mut inl = self.outer_inlined_locals.clone();
                inl.extend(self.same_fn_block_locals.iter().cloned());
                inl.extend(self.cur_block_locals.iter().cloned());
                (self.outer_c_block_locals.clone(), inl)
            } else {
                let mut c = self.outer_c_block_locals.clone();
                c.extend(self.same_fn_block_locals.iter().cloned());
                c.extend(self.cur_block_locals.iter().cloned());
                (c, self.outer_inlined_locals.clone())
            };
            self.fallback = scan_lambda(
                self.info,
                n,
                self.block_depth + 1,
                self.loop_depth,
                &c_out,
                &inl_out,
            );
        }
        fn visit_multi_target_node(&mut self, n: &ruby_prism::MultiTargetNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if n.lefts().iter().any(|l| l.as_multi_target_node().is_some())
                || n.rights().iter().any(|r| r.as_multi_target_node().is_some())
            {
                self.fallback = Some("nested_multi_target".to_string());
                return;
            }
            ruby_prism::visit_multi_target_node(self, n);
        }
        fn visit_multi_write_node(&mut self, n: &ruby_prism::MultiWriteNode<'pr>) {
            if self.fallback.is_some() {
                return;
            }
            if n.lefts().iter().any(|l| l.as_multi_target_node().is_some())
                || n.rights().iter().any(|r| r.as_multi_target_node().is_some())
            {
                self.fallback = Some("nested_multi_write".to_string());
                return;
            }
            ruby_prism::visit_multi_write_node(self, n);
        }
    }

    let mut scanner = BlockScanner {
        info,
        block_depth,
        loop_depth,
        non_inlined,
        is_lambda,
        in_escaping_closure,
        outer_c_block_locals,
        outer_inlined_locals,
        same_fn_block_locals,
        cur_block_locals,
        fallback: None,
    };
    scanner.visit(node);
    scanner.fallback
}

fn uses_anonymous_block_forward(node: Option<&Node<'_>>) -> bool {
    let Some(n) = node else { return false };
    struct V {
        found: bool,
    }
    impl<'pr> Visit<'pr> for V {
        fn visit_block_argument_node(&mut self, n: &ruby_prism::BlockArgumentNode<'pr>) {
            if n.expression().is_none() {
                self.found = true;
            } else {
                ruby_prism::visit_block_argument_node(self, n);
            }
        }
    }
    let mut v = V { found: false };
    v.visit(n);
    v.found
}

fn block_param_forward_only(node: Option<&Node<'_>>, bname: &str, depth: usize) -> bool {
    let Some(n) = node else { return true };
    struct V<'b> {
        bname: &'b str,
        depth: usize,
        ok: bool,
    }
    impl<'pr, 'b> Visit<'pr> for V<'b> {
        fn visit_block_argument_node(&mut self, n: &ruby_prism::BlockArgumentNode<'pr>) {
            if !self.ok {
                return;
            }
            if let Some(expr) = n.expression() {
                if let Some(lv) = expr.as_local_variable_read_node() {
                    if cid_str(&lv.name()) == self.bname {
                        if self.depth != 0 {
                            self.ok = false;
                        }
                        return;
                    }
                }
                self.visit(&expr);
            }
        }
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
            if cid_str(&n.name()) == self.bname {
                self.ok = false;
            }
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
            if cid_str(&n.name()) == self.bname {
                self.ok = false;
                return;
            }
            ruby_prism::visit_local_variable_write_node(self, n);
        }
        fn visit_local_variable_or_write_node(&mut self, n: &ruby_prism::LocalVariableOrWriteNode<'pr>) {
            if cid_str(&n.name()) == self.bname {
                self.ok = false;
                return;
            }
            ruby_prism::visit_local_variable_or_write_node(self, n);
        }
        fn visit_local_variable_and_write_node(&mut self, n: &ruby_prism::LocalVariableAndWriteNode<'pr>) {
            if cid_str(&n.name()) == self.bname {
                self.ok = false;
                return;
            }
            ruby_prism::visit_local_variable_and_write_node(self, n);
        }
        fn visit_local_variable_operator_write_node(
            &mut self,
            n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>,
        ) {
            if cid_str(&n.name()) == self.bname {
                self.ok = false;
                return;
            }
            ruby_prism::visit_local_variable_operator_write_node(self, n);
        }
        fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
            if cid_str(&n.name()) == self.bname {
                self.ok = false;
            }
        }
        fn visit_block_node(&mut self, n: &BlockNode<'pr>) {
            self.depth += 1;
            ruby_prism::visit_block_node(self, n);
            self.depth -= 1;
        }
        fn visit_lambda_node(&mut self, n: &LambdaNode<'pr>) {
            self.depth += 1;
            ruby_prism::visit_lambda_node(self, n);
            self.depth -= 1;
        }
    }
    let mut v = V { bname, depth, ok: true };
    v.visit(n);
    v.ok
}

fn anon_block_forward_only(node: Option<&Node<'_>>, depth: usize) -> bool {
    let Some(n) = node else { return true };
    struct V {
        depth: usize,
        ok: bool,
    }
    impl<'pr> Visit<'pr> for V {
        fn visit_block_argument_node(&mut self, n: &ruby_prism::BlockArgumentNode<'pr>) {
            if !self.ok {
                return;
            }
            if n.expression().is_none() {
                if self.depth != 0 {
                    self.ok = false;
                }
                return;
            }
            ruby_prism::visit_block_argument_node(self, n);
        }
        fn visit_block_node(&mut self, n: &BlockNode<'pr>) {
            self.depth += 1;
            ruby_prism::visit_block_node(self, n);
            self.depth -= 1;
        }
        fn visit_lambda_node(&mut self, n: &LambdaNode<'pr>) {
            self.depth += 1;
            ruby_prism::visit_lambda_node(self, n);
            self.depth -= 1;
        }
    }
    let mut v = V { depth, ok: true };
    v.visit(n);
    v.ok
}

fn single_memo_ivar_name(def_node: &DefNode<'_>) -> Option<String> {
    if let Some(recv) = def_node.receiver() {
        if recv.as_self_node().is_none() {
            return None;
        }
    }
    if let Some(p) = def_node.parameters() {
        if !p.requireds().is_empty()
            || !p.optionals().is_empty()
            || p.rest().is_some()
            || !p.posts().is_empty()
            || !p.keywords().is_empty()
            || p.keyword_rest().is_some()
            || p.block().is_some()
        {
            return None;
        }
    }
    let stmt = single_body_stmt(def_node.body())?;
    let ivor = stmt.as_instance_variable_or_write_node()?;
    Some(cid_string(ivor.name()))
}

/// Wave 42+44: Detect 0-arg guarded ivar reader methods for zero-frame AOT DualEntry:
/// - Pattern A (checked column getter): `_missing_attribute(:col) if @guard; @val` -> `(guard, val, false, Some("col"))`
///   or generic `<anything> if @guard; @val` -> `(guard, val, false, None)`
/// - Pattern B (cached association getter): `return @cache if @loaded; ...` -> `(loaded, cache, true, None)`
/// Matches:
/// - `_missing_attribute(:col) if @__unloaded_columns`
/// - `_missing_attribute(:col) if @__unloaded_columns && @__unloaded_columns.include?(:col)`
/// - `_missing_attribute(:col) if @__unloaded_mask && (@__unloaded_mask & <BIT>) != 0`
/// Returns `Some((col, mask_bit))` where `mask_bit` is `Some(bit)` for `@__unloaded_mask`
/// and `None` for `@__unloaded_columns`.
fn extract_unloaded_col_guard(ifn: &ruby_prism::IfNode<'_>) -> Option<(String, Option<i64>)> {
    if ifn.subsequent().is_some() {
        return None;
    }
    let pred = ifn.predicate();
    let (pred_col, mask_bit): (Option<String>, Option<i64>) =
        if let Some(iv) = pred.as_instance_variable_read_node() {
            if cid_str(&iv.name()) != "@__unloaded_columns" {
                return None;
            }
            (None, None)
        } else if let Some(and_n) = pred.as_and_node() {
            let liv = and_n.left().as_instance_variable_read_node()?;
            let lname = cid_str(&liv.name());
            if lname == "@__unloaded_columns" {
                let rcall = and_n.right().as_call_node()?;
                if cid_str(&rcall.name()) != "include?"
                    || rcall.block().is_some()
                    || rcall.is_safe_navigation()
                {
                    return None;
                }
                let rrecv = rcall.receiver()?.as_instance_variable_read_node()?;
                if cid_str(&rrecv.name()) != "@__unloaded_columns" {
                    return None;
                }
                let rargs = rcall.arguments()?;
                let mut rai = rargs.arguments().iter();
                let ra0 = rai.next()?;
                if rai.next().is_some() {
                    return None;
                }
                let rsym = ra0.as_symbol_node()?;
                (Some(std::str::from_utf8(rsym.unescaped()).ok()?.to_string()), None)
            } else if lname == "@__unloaded_mask" {
                // Match `(@__unloaded_mask & <BIT>) != 0` or `(@__unloaded_mask & <BIT>) > 0`
                let cmp_call = and_n.right().as_call_node()?;
                let cmp_nm = cid_str(&cmp_call.name());
                if !matches!(cmp_nm, "!=" | ">")
                    || cmp_call.block().is_some()
                    || cmp_call.is_safe_navigation()
                {
                    return None;
                }
                let cargs = cmp_call.arguments()?;
                let mut cai = cargs.arguments().iter();
                let ca0 = cai.next()?;
                if cai.next().is_some() {
                    return None;
                }
                if integer_to_i64(&ca0.as_integer_node()?.value()) != Some(0) {
                    return None;
                }
                let mut inner_node = cmp_call.receiver()?;
                if let Some(par) = inner_node.as_parentheses_node() {
                    let body = par.body()?.as_statements_node()?;
                    let mut bi = body.body().iter();
                    let b0 = bi.next()?;
                    if bi.next().is_some() {
                        return None;
                    }
                    inner_node = b0;
                }
                let bit_call = inner_node.as_call_node()?;
                if cid_str(&bit_call.name()) != "&"
                    || bit_call.block().is_some()
                    || bit_call.is_safe_navigation()
                {
                    return None;
                }
                let brecv = bit_call.receiver()?.as_instance_variable_read_node()?;
                if cid_str(&brecv.name()) != "@__unloaded_mask" {
                    return None;
                }
                let bargs = bit_call.arguments()?;
                let mut bai = bargs.arguments().iter();
                let ba0 = bai.next()?;
                if bai.next().is_some() {
                    return None;
                }
                let bit = integer_to_i64(&ba0.as_integer_node()?.value())?;
                if bit <= 0 || bit > (1i64 << 60) {
                    return None;
                }
                (None, Some(bit))
            } else {
                return None;
            }
        } else {
            return None;
        };

    let then_stmts = ifn.statements()?;
    let mut ti = then_stmts.body().iter();
    let t0 = ti.next()?;
    if ti.next().is_some() {
        return None;
    }
    let call = t0.as_call_node()?;
    if call.receiver().is_some()
        || cid_str(&call.name()) != "_missing_attribute"
        || call.block().is_some()
    {
        return None;
    }
    let args = call.arguments()?;
    let mut ai = args.arguments().iter();
    let a0 = ai.next()?;
    if ai.next().is_some() {
        return None;
    }
    let sym = a0.as_symbol_node()?;
    let col = std::str::from_utf8(sym.unescaped()).ok()?.to_string();
    if let Some(ref pcol) = pred_col {
        if pcol != &col {
            return None;
        }
    }
    Some((col, mask_bit))
}

/// Unwraps optional `if @raw.nil?; nil; else <inner>; end` wrapper around a DB time/date parse expression,
/// returning `(Some(inner_expr), Some(checked_raw_ivar_name))` when wrapped, else `(None, None)`.
fn unwrap_nil_raw_guard<'a>(expr: &Node<'a>) -> (Option<Node<'a>>, Option<String>) {
    if let Some(ifn) = expr.as_if_node() {
        if let Some(pred_call) = ifn.predicate().as_call_node() {
            if cid_str(&pred_call.name()) == "nil?"
                && pred_call.arguments().is_none()
                && pred_call.block().is_none()
                && !pred_call.is_safe_navigation()
            {
                if let Some(raw_iv_node) = pred_call.receiver().and_then(|r| r.as_instance_variable_read_node()) {
                    let then_is_nil = if let Some(ts) = ifn.statements() {
                        let mut ti = ts.body().iter();
                        matches!((ti.next(), ti.next()), (Some(n), None) if n.as_nil_node().is_some())
                    } else {
                        true
                    };
                    if then_is_nil {
                        if let Some(else_node) = ifn.subsequent().and_then(|s| s.as_else_node()) {
                            if let Some(es) = else_node.statements() {
                                let mut ei = es.body().iter();
                                if let (Some(e0), None) = (ei.next(), ei.next()) {
                                    return (Some(e0), Some(cid_string(raw_iv_node.name())));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (None, None)
}

fn guarded_ivar_reader_spec(def_node: &DefNode<'_>) -> Option<(String, String, bool, Option<String>, Option<i64>)> {
    if let Some(recv) = def_node.receiver() {
        if recv.as_self_node().is_none() {
            return None;
        }
    }
    if let Some(p) = def_node.parameters() {
        if !p.requireds().is_empty()
            || !p.optionals().is_empty()
            || p.rest().is_some()
            || !p.posts().is_empty()
            || !p.keywords().is_empty()
            || p.keyword_rest().is_some()
            || p.block().is_some()
        {
            return None;
        }
    }
    let body = def_node.body()?;
    let stmts = if let Some(s) = body.as_statements_node() {
        s
    } else if let Some(b) = body.as_begin_node() {
        if b.rescue_clause().is_some() || b.ensure_clause().is_some() {
            return None;
        }
        b.statements()?
    } else {
        return None;
    };
    let mut iter = stmts.body().iter();
    let first = iter.next()?;
    let second = iter.next()?;
    let has_third = iter.next().is_some();

    let ifn = first.as_if_node()?;
    if ifn.subsequent().is_some() {
        return None;
    }

    // Pattern A2 (Wave 52 + Wave 69): `_missing_attribute(:col) if @__unloaded_columns [...]`
    // or `_missing_attribute(:col) if @__unloaded_mask && (@__unloaded_mask & <BIT>) != 0; @val`
    if !has_third {
        if let Some(val_iv) = second.as_instance_variable_read_node() {
            if let Some((col, mask_bit)) = extract_unloaded_col_guard(&ifn) {
                let guard_name = if mask_bit.is_some() {
                    "@__unloaded_mask"
                } else {
                    "@__unloaded_columns"
                };
                return Some((
                    guard_name.to_string(),
                    cid_string(val_iv.name()),
                    false,
                    Some(col),
                    mask_bit,
                ));
            }
        }
    }

    let guard_iv = cid_string(ifn.predicate().as_instance_variable_read_node()?.name());

    // Pattern B: `return @cache if @loaded; ...`
    if let Some(then_stmts) = ifn.statements() {
        let mut ti = then_stmts.body().iter();
        if let (Some(t0), None) = (ti.next(), ti.next()) {
            if let Some(ret) = t0.as_return_node() {
                if let Some(args) = ret.arguments() {
                    let mut ai = args.arguments().iter();
                    if let (Some(a0), None) = (ai.next(), ai.next()) {
                        if let Some(iv) = a0.as_instance_variable_read_node() {
                            return Some((guard_iv, cid_string(iv.name()), true, None, None));
                        }
                    }
                }
            }
        }
    }

    // Pattern A: `<anything> if @guard; @val` (exactly 2 statements)
    if !has_third {
        if let Some(val_iv) = second.as_instance_variable_read_node() {
            return Some((guard_iv, cid_string(val_iv.name()), false, None, None));
        }
    }

    None
}

/// Wave 45-8 + Wave 52: Match standalone timestamp getter pattern:
///   `_missing_attribute(:col) if @__unloaded_columns [&& @__unloaded_columns.include?(:col)]` (optional)
///   `[if @col_raw.nil?; nil; else] ActiveSupport.present_db(@__t_col ||= ActiveSupport.parse_db_time(@col_raw)) [end]`
/// Returns `Some((Option<col_sym_name>, cache_ivar_name, raw_ivar_name))`.
fn timestamp_ivar_reader_spec(def_node: &DefNode<'_>) -> Option<(Option<String>, String, String, Option<i64>)> {
    if let Some(recv) = def_node.receiver() {
        if recv.as_self_node().is_none() {
            return None;
        }
    }
    if let Some(p) = def_node.parameters() {
        if !p.requireds().is_empty()
            || !p.optionals().is_empty()
            || p.rest().is_some()
            || !p.posts().is_empty()
            || !p.keywords().is_empty()
            || p.keyword_rest().is_some()
            || p.block().is_some()
        {
            return None;
        }
    }
    let body = def_node.body()?;
    let stmts = if let Some(s) = body.as_statements_node() {
        s
    } else if let Some(b) = body.as_begin_node() {
        if b.rescue_clause().is_some() || b.ensure_clause().is_some() {
            return None;
        }
        b.statements()?
    } else {
        return None;
    };
    let nodes: Vec<Node<'_>> = stmts.body().iter().collect();
    let (missing_col, mask_bit, expr_node) = match nodes.len() {
        1 => (None, None, &nodes[0]),
        2 => {
            let ifn = nodes[0].as_if_node()?;
            let (col, bit) = extract_unloaded_col_guard(&ifn)?;
            (Some(col), bit, &nodes[1])
        }
        _ => return None,
    };
    let (inner_opt, nil_checked_raw) = unwrap_nil_raw_guard(expr_node);
    let inner_expr = inner_opt.as_ref().unwrap_or(expr_node);
    // Match `ActiveSupport.present_db(@__t_x ||= ActiveSupport.parse_db_time(@x_raw))`
    let outer = inner_expr.as_call_node()?;
    if cid_str(&outer.name()) != "present_db" || outer.block().is_some() {
        return None;
    }
    let outer_recv = outer.receiver()?;
    let outer_recv_ok = if let Some(cr) = outer_recv.as_constant_read_node() {
        cid_str(&cr.name()) == "ActiveSupport"
    } else if let Some(cp) = outer_recv.as_constant_path_node() {
        cp.parent().is_none() && cp.name().is_some_and(|n| cid_str(&n) == "ActiveSupport")
    } else {
        false
    };
    if !outer_recv_ok {
        return None;
    }
    let outer_args = outer.arguments()?;
    let mut oai = outer_args.arguments().iter();
    let oa0 = oai.next()?;
    if oai.next().is_some() {
        return None;
    }
    let or_write = oa0.as_instance_variable_or_write_node()?;
    let cache_iv = cid_string(or_write.name());
    let parse_call = or_write.value().as_call_node()?;
    if cid_str(&parse_call.name()) != "parse_db_time" || parse_call.block().is_some() {
        return None;
    }
    let parse_recv = parse_call.receiver()?;
    let parse_recv_ok = if let Some(cr) = parse_recv.as_constant_read_node() {
        cid_str(&cr.name()) == "ActiveSupport"
    } else if let Some(cp) = parse_recv.as_constant_path_node() {
        cp.parent().is_none() && cp.name().is_some_and(|n| cid_str(&n) == "ActiveSupport")
    } else {
        false
    };
    if !parse_recv_ok {
        return None;
    }
    let parse_args = parse_call.arguments()?;
    let mut pai = parse_args.arguments().iter();
    let pa0 = pai.next()?;
    if pai.next().is_some() {
        return None;
    }
    let raw_iv = cid_string(pa0.as_instance_variable_read_node()?.name());
    if let Some(ref checked) = nil_checked_raw {
        if checked != &raw_iv {
            return None;
        }
    }
    Some((missing_col, cache_iv, raw_iv, mask_bit))
}

/// Wave 47-2c + Wave 52 + Wave 69: Match standalone date column getter pattern:
///   `_missing_attribute(:col) if @__unloaded_columns [...]` or `@__unloaded_mask && (@__unloaded_mask & <BIT>) != 0` (optional)
///   `[if @col_raw.nil?; nil; else] ActiveSupport.parse_db_date(@col_raw) [end]`
/// Returns `Some((Option<col_sym_name>, raw_ivar_name, mask_bit))`.
fn date_ivar_reader_spec(def_node: &DefNode<'_>) -> Option<(Option<String>, String, Option<i64>)> {
    if let Some(recv) = def_node.receiver() {
        if recv.as_self_node().is_none() {
            return None;
        }
    }
    if let Some(p) = def_node.parameters() {
        if !p.requireds().is_empty()
            || !p.optionals().is_empty()
            || p.rest().is_some()
            || !p.posts().is_empty()
            || !p.keywords().is_empty()
            || p.keyword_rest().is_some()
            || p.block().is_some()
        {
            return None;
        }
    }
    let body = def_node.body()?;
    let stmts = if let Some(s) = body.as_statements_node() {
        s
    } else if let Some(b) = body.as_begin_node() {
        if b.rescue_clause().is_some() || b.ensure_clause().is_some() {
            return None;
        }
        b.statements()?
    } else {
        return None;
    };
    let nodes: Vec<Node<'_>> = stmts.body().iter().collect();
    let (missing_col, mask_bit, expr_node) = match nodes.len() {
        1 => (None, None, &nodes[0]),
        2 => {
            let ifn = nodes[0].as_if_node()?;
            let (col, bit) = extract_unloaded_col_guard(&ifn)?;
            (Some(col), bit, &nodes[1])
        }
        _ => return None,
    };
    let (inner_opt, nil_checked_raw) = unwrap_nil_raw_guard(expr_node);
    let inner_expr = inner_opt.as_ref().unwrap_or(expr_node);
    let parse_call = inner_expr.as_call_node()?;
    if cid_str(&parse_call.name()) != "parse_db_date" || parse_call.block().is_some() {
        return None;
    }
    let parse_recv = parse_call.receiver()?;
    let parse_recv_ok = if let Some(cr) = parse_recv.as_constant_read_node() {
        cid_str(&cr.name()) == "ActiveSupport"
    } else if let Some(cp) = parse_recv.as_constant_path_node() {
        cp.parent().is_none() && cp.name().is_some_and(|n| cid_str(&n) == "ActiveSupport")
    } else {
        false
    };
    if !parse_recv_ok {
        return None;
    }
    let parse_args = parse_call.arguments()?;
    let mut pai = parse_args.arguments().iter();
    let pa0 = pai.next()?;
    if pai.next().is_some() {
        return None;
    }
    let raw_iv = cid_string(pa0.as_instance_variable_read_node()?.name());
    if let Some(ref checked) = nil_checked_raw {
        if checked != &raw_iv {
            return None;
        }
    }
    Some((missing_col, raw_iv, mask_bit))
}

fn count_hoistable_guards(def_node: &DefNode<'_>) -> usize {
    let Some(body) = def_node.body().and_then(|b| b.as_begin_node()) else {
        return 0;
    };
    if body.rescue_clause().is_none() || body.ensure_clause().is_some() {
        return 0;
    }
    let Some(stmts) = body.statements() else {
        return 0;
    };
    let mut param_names = HashSet::new();
    if let Some(p) = def_node.parameters() {
        for r in p.requireds().iter() {
            if let Some(rp) = r.as_required_parameter_node() {
                param_names.insert(cid_string(rp.name()));
            }
        }
        for o in p.optionals().iter() {
            if let Some(op) = o.as_optional_parameter_node() {
                param_names.insert(cid_string(op.name()));
            }
        }
    }
    let mut count = 0;
    for st in stmts.body().iter() {
        if !hoistable_guard_stmt(&st, &param_names) {
            break;
        }
        count += 1;
    }
    count
}

fn hoistable_guard_stmt(stmt: &Node<'_>, param_names: &HashSet<String>) -> bool {
    let (pred, stmts) = if let Some(ifn) = stmt.as_if_node() {
        if ifn.subsequent().is_some() {
            return false;
        }
        (ifn.predicate(), ifn.statements().map(|s| s.as_node()))
    } else if let Some(un) = stmt.as_unless_node() {
        if un.else_clause().is_some() {
            return false;
        }
        (un.predicate(), un.statements().map(|s| s.as_node()))
    } else {
        return false;
    };

    let Some(body_st) = single_body_stmt(stmts) else {
        return false;
    };
    let Some(ret) = body_st.as_return_node() else {
        return false;
    };
    if let Some(args) = ret.arguments() {
        let list = args.arguments();
        if list.len() != 1 {
            return false;
        }
        let rv = list.first().unwrap();
        if rv.as_nil_node().is_none()
            && rv.as_true_node().is_none()
            && rv.as_false_node().is_none()
            && rv.as_integer_node().is_none()
            && rv.as_symbol_node().is_none()
        {
            return false;
        }
    }
    hoistable_guard_pred(&pred, param_names)
}

fn hoistable_guard_pred(node: &Node<'_>, param_names: &HashSet<String>) -> bool {
    if let Some(p) = node.as_parentheses_node() {
        if let Some(inner) = single_body_stmt(p.body()) {
            return hoistable_guard_pred(&inner, param_names);
        }
        return false;
    }
    if let Some(a) = node.as_and_node() {
        return hoistable_guard_pred(&a.left(), param_names)
            && hoistable_guard_pred(&a.right(), param_names);
    }
    if let Some(o) = node.as_or_node() {
        return hoistable_guard_pred(&o.left(), param_names)
            && hoistable_guard_pred(&o.right(), param_names);
    }
    if let Some(c) = node.as_call_node() {
        if c.block().is_some() || c.is_safe_navigation() {
            return false;
        }
        let Some(recv) = c.receiver() else { return false };
        let argc = c.arguments().map_or(0, |a| a.arguments().len());
        let nm = cid_str(&c.name());
        if nm == "!" && argc == 0 {
            return hoistable_guard_pred(&recv, param_names);
        }
        if matches!(nm, "nil?" | "frozen?" | "empty?") && argc == 0 {
            return hoistable_guard_val(&recv, param_names);
        }
        if matches!(nm, "is_a?" | "kind_of?") && argc == 1 {
            let a0 = c.arguments().unwrap().arguments().first().unwrap();
            let cname = if let Some(cr) = a0.as_constant_read_node() {
                Some(cid_str(&cr.name()))
            } else if let Some(cp) = a0.as_constant_path_node() {
                if cp.parent().is_none() {
                    cp.name().map(|id| cid_str(&id))
                } else {
                    None
                }
            } else {
                None
            };
            let is_known_cls = matches!(
                cname,
                Some("String" | "Array" | "Hash" | "Integer" | "Symbol" | "Numeric" | "Float")
            );
            return hoistable_guard_val(&recv, param_names) && is_known_cls;
        }
        if matches!(nm, "<" | "<=" | ">" | ">=" | "==" | "!=") && argc == 1 {
            let a0 = c.arguments().unwrap().arguments().first().unwrap();
            return hoistable_guard_int(&recv, param_names) && hoistable_guard_int(&a0, param_names);
        }
    }
    false
}

fn hoistable_guard_val(node: &Node<'_>, param_names: &HashSet<String>) -> bool {
    if let Some(lv) = node.as_local_variable_read_node() {
        param_names.contains(cid_str(&lv.name()))
    } else {
        node.as_instance_variable_read_node().is_some()
    }
}

fn hoistable_guard_int(node: &Node<'_>, param_names: &HashSet<String>) -> bool {
    if node.as_integer_node().is_some() {
        return true;
    }
    if let Some(c) = node.as_call_node() {
        if c.block().is_some() || c.is_safe_navigation() {
            return false;
        }
        if c.arguments().map_or(0, |a| a.arguments().len()) != 0 {
            return false;
        }
        let Some(recv) = c.receiver() else { return false };
        let nm = cid_str(&c.name());
        if matches!(nm, "length" | "size" | "bytesize") {
            return hoistable_guard_val(&recv, param_names);
        }
        if matches!(nm, "min" | "max")
            && (recv.as_constant_read_node().is_some() || recv.as_constant_path_node().is_some())
        {
            return true;
        }
    }
    false
}

pub fn match_chunked_caller_locations_find<'a>(
    call: &CallNode<'a>,
) -> Option<(CallNode<'a>, BlockNode<'a>)> {
    if call.is_safe_navigation() || call.arguments().is_some() {
        return None;
    }
    if !matches!(cid_str(&call.name()), "find" | "detect") {
        return None;
    }
    let blk = call.block()?.as_block_node()?;
    if let Some(bp) = blk.parameters() {
        if bp.as_it_parameters_node().is_some() {
            // ok
        } else if let Some(np) = bp.as_numbered_parameters_node() {
            if np.maximum() > 1 {
                return None;
            }
        } else if let Some(bparams) = bp.as_block_parameters_node() {
            if let Some(p) = bparams.parameters() {
                if !p.optionals().is_empty()
                    || p.rest().is_some()
                    || !p.posts().is_empty()
                    || !p.keywords().is_empty()
                    || p.keyword_rest().is_some()
                    || p.block().is_some()
                    || p.requireds().len() > 1
                    || p.requireds()
                        .iter()
                        .any(|r| r.as_required_parameter_node().is_none())
                {
                    return None;
                }
            }
        } else {
            return None;
        }
    }
    let recv_call = call.receiver()?.as_call_node()?;
    if recv_call.receiver().is_some()
        || recv_call.is_safe_navigation()
        || recv_call.block().is_some()
        || cid_str(&recv_call.name()) != "caller_locations"
    {
        return None;
    }
    if let Some(args) = recv_call.arguments() {
        let list = args.arguments();
        if list.len() > 1
            || list
                .iter()
                .any(|a| a.as_splat_node().is_some() || a.as_keyword_hash_node().is_some())
        {
            return None;
        }
    }
    Some((recv_call, blk))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AryBlockPassKind {
    RejectBlank,
    SelectPresent,
    MapStrip,
    MapToS,
}

pub enum FusedStringKernel<'a> {
    FirstPresentLine { recv: Node<'a>, strip_out: bool, uses_as_present: bool },
    StripDowncase(Node<'a>),
    StripUpcase(Node<'a>),
    SubPrefixCharWs { recv: Node<'a>, ch: u8 },
    SplitPipeline { recv: Node<'a>, sep: u8, flags: u32, uses_as_mod: bool },
    SplitSingleByte { recv: Node<'a>, sep: u8 },
    AryBlockPass { recv: Node<'a>, kind: AryBlockPassKind, chained_pipeline: bool },
}

impl<'a> FusedStringKernel<'a> {
    pub fn promotes_native_kernel(&self) -> bool {
        match self {
            FusedStringKernel::FirstPresentLine { .. }
            | FusedStringKernel::StripDowncase(_)
            | FusedStringKernel::StripUpcase(_)
            | FusedStringKernel::SplitPipeline { .. } => true,
            FusedStringKernel::AryBlockPass {
                kind: AryBlockPassKind::RejectBlank | AryBlockPassKind::SelectPresent,
                chained_pipeline: true,
                ..
            } => true,
            _ => false,
        }
    }
}

/// Wave 53: Unwrap a plain `"lit"` or `"lit".freeze` into `(StringNode, explicit_freeze)`.
pub fn unwrap_str_lit<'a>(node: &Node<'a>) -> Option<(ruby_prism::StringNode<'a>, bool)> {
    if let Some(sn) = node.as_string_node() {
        return Some((sn, false));
    }
    if let Some(fc) = node.as_call_node() {
        if !fc.is_safe_navigation()
            && cid_str(&fc.name()) == "freeze"
            && fc.arguments().is_none()
            && fc.block().is_none()
        {
            if let Some(sn) = fc.receiver().and_then(|r| r.as_string_node()) {
                return Some((sn, true));
            }
        }
    }
    None
}

fn single_param_block_stmt<'a>(call: &CallNode<'a>) -> Option<(Option<String>, Node<'a>)> {
    let blk = call.block()?.as_block_node()?;
    let p_match: Option<Option<String>> = match blk.parameters() {
        Some(bp) if bp.as_it_parameters_node().is_some() => Some(None),
        Some(bp) if bp.as_numbered_parameters_node().map_or(false, |np| np.maximum() == 1) => {
            Some(Some("_1".to_string()))
        }
        Some(bp) if bp.as_block_parameters_node().is_some() => {
            bp.as_block_parameters_node().unwrap().parameters().and_then(|p| {
                if p.optionals().is_empty()
                    && p.rest().is_none()
                    && p.posts().is_empty()
                    && p.keywords().is_empty()
                    && p.keyword_rest().is_none()
                    && p.block().is_none()
                    && p.requireds().len() == 1
                {
                    p.requireds()
                        .first()
                        .and_then(|r| r.as_required_parameter_node())
                        .map(|rp| Some(cid_string(rp.name())))
                } else {
                    None
                }
            })
        }
        _ => None,
    };
    let pm = p_match?;
    let stmt = single_body_stmt(blk.body())?;
    Some((pm, stmt))
}

fn node_matches_block_param(n: &Node<'_>, pm: &Option<String>) -> bool {
    match pm {
        None => n.as_it_local_variable_read_node().is_some(),
        Some(pn) => n
            .as_local_variable_read_node()
            .map_or(false, |lv| cid_str(&lv.name()) == pn.as_str()),
    }
}

fn is_active_support_const(node: &Node<'_>) -> bool {
    if let Some(cr) = node.as_constant_read_node() {
        return cid_str(&cr.name()) == "ActiveSupport";
    }
    if let Some(cp) = node.as_constant_path_node() {
        return cp.parent().is_none() && cp.name().map_or(false, |n| cid_str(&n) == "ActiveSupport");
    }
    false
}

/// Match `&:m` or `{ |x| x.m }` (no args, no block, not safe-nav).
fn block_matches_unary_call(call: &CallNode<'_>, method_name: &str) -> bool {
    if block_arg_sym_name(call).as_deref() == Some(method_name) {
        return true;
    }
    if let Some((pm, stmt)) = single_param_block_stmt(call) {
        if let Some(bc) = stmt.as_call_node() {
            if !bc.is_safe_navigation()
                && cid_str(&bc.name()) == method_name
                && bc.arguments().is_none()
                && bc.block().is_none()
                && bc.receiver().map_or(false, |r| node_matches_block_param(&r, &pm))
            {
                return true;
            }
        }
    }
    false
}

/// Match `&:pred`, `{ |x| x.pred }`, or `{ |x| ActiveSupport.pred(x) }`.
/// Returns `Some(uses_as_mod)`.
fn block_matches_as_or_unary(call: &CallNode<'_>, pred_name: &str) -> Option<bool> {
    if block_matches_unary_call(call, pred_name) {
        return Some(false);
    }
    let (pm, stmt) = single_param_block_stmt(call)?;
    let bc = stmt.as_call_node()?;
    if bc.is_safe_navigation() || cid_str(&bc.name()) != pred_name || bc.block().is_some() {
        return None;
    }
    if !bc.receiver().map_or(false, |r| is_active_support_const(&r)) {
        return None;
    }
    let args = bc.arguments()?;
    let mut ai = args.arguments().iter();
    let a0 = ai.next()?;
    if ai.next().is_some() {
        return None;
    }
    if node_matches_block_param(&a0, &pm) {
        Some(true)
    } else {
        None
    }
}

/// Wave 50 (P4) + Wave 53: Match generic `expr[.to_s].split("<1-byte-sep>"[.freeze])[.map(&:strip|downcase|{...})][.reject(&:empty?|blank?|{...})|select(&:present?|{...})][.uniq]`.
fn match_split_pipeline50<'a>(call: &CallNode<'a>) -> Option<FusedStringKernel<'a>> {
    const FLAG_TO_S: u32 = 1 << 0;
    const FLAG_STRIP: u32 = 1 << 1;
    const FLAG_DOWNCASE: u32 = 1 << 2;
    const FLAG_REJECT_EMPTY: u32 = 1 << 3;
    const FLAG_REJECT_BLANK: u32 = 1 << 4;
    const FLAG_UNIQ: u32 = 1 << 5;

    let mut cur_node: Node<'a> = call.as_node();
    let mut flags: u32 = 0;
    let mut stages: usize = 0;
    let mut uses_as_mod = false;

    // Peel outer stages right-to-left:
    //   1. optional `.uniq`
    //   2. optional `.reject(&:empty?|blank?)` / `.select(&:present?)` / `.filter(&:present?)` (or explicit blocks)
    //   3. optional `.map(&:downcase)` / `.map(&:strip)` / `.map { |x| x[.to_s].strip[.downcase] }` (may appear in either order)
    if let Some(c) = cur_node.as_call_node() {
        if !c.is_safe_navigation()
            && cid_str(&c.name()) == "uniq"
            && c.arguments().is_none()
            && c.block().is_none()
        {
            if let Some(r) = c.receiver() {
                flags |= FLAG_UNIQ;
                stages += 1;
                cur_node = r;
            }
        }
    }
    if let Some(c) = cur_node.as_call_node() {
        if !c.is_safe_navigation() && c.arguments().is_none() {
            let nm = cid_str(&c.name());
            let matched: Option<(u32, bool)> = match nm {
                "reject" => {
                    if block_matches_unary_call(&c, "empty?") {
                        Some((FLAG_REJECT_EMPTY, false))
                    } else if let Some(as_m) = block_matches_as_or_unary(&c, "blank?") {
                        Some((FLAG_REJECT_BLANK, as_m))
                    } else {
                        None
                    }
                }
                "select" | "filter" => block_matches_as_or_unary(&c, "present?")
                    .map(|as_m| (FLAG_REJECT_BLANK, as_m)),
                _ => None,
            };
            if let Some((f, as_m)) = matched {
                if let Some(r) = c.receiver() {
                    flags |= f;
                    uses_as_mod |= as_m;
                    stages += 1;
                    cur_node = r;
                }
            }
        }
    }
    for _ in 0..2 {
        let Some(c) = cur_node.as_call_node() else { break };
        if c.is_safe_navigation() || !matches!(cid_str(&c.name()), "map" | "collect") || c.arguments().is_some() {
            break;
        }
        let mut step_flag = 0u32;
        if let Some(sym) = block_arg_sym_name(&c) {
            match sym.as_str() {
                "strip" => step_flag = FLAG_STRIP,
                "downcase" => step_flag = FLAG_DOWNCASE,
                _ => {}
            }
        } else if let Some((pm, stmt)) = single_param_block_stmt(&c) {
            let matches_var_or_tos = |n: &Node<'_>| -> bool {
                if node_matches_block_param(n, &pm) {
                    return true;
                }
                if let Some(tc) = n.as_call_node() {
                    return !tc.is_safe_navigation()
                        && cid_str(&tc.name()) == "to_s"
                        && tc.arguments().is_none()
                        && tc.block().is_none()
                        && tc.receiver().map_or(false, |r| node_matches_block_param(&r, &pm));
                }
                false
            };
            if let Some(bc) = stmt.as_call_node() {
                if !bc.is_safe_navigation() && bc.arguments().is_none() && bc.block().is_none() {
                    let bnm = cid_str(&bc.name());
                    if let Some(br) = bc.receiver() {
                        if bnm == "strip" && matches_var_or_tos(&br) {
                            step_flag = FLAG_STRIP;
                        } else if bnm == "downcase" && matches_var_or_tos(&br) {
                            step_flag = FLAG_DOWNCASE;
                        } else if bnm == "downcase" {
                            if let Some(inner) = br.as_call_node() {
                                if !inner.is_safe_navigation()
                                    && cid_str(&inner.name()) == "strip"
                                    && inner.arguments().is_none()
                                    && inner.block().is_none()
                                    && inner.receiver().map_or(false, |ir| matches_var_or_tos(&ir))
                                {
                                    step_flag = FLAG_STRIP | FLAG_DOWNCASE;
                                }
                            }
                        } else if bnm == "strip" {
                            if let Some(inner) = br.as_call_node() {
                                if !inner.is_safe_navigation()
                                    && cid_str(&inner.name()) == "downcase"
                                    && inner.arguments().is_none()
                                    && inner.block().is_none()
                                    && inner.receiver().map_or(false, |ir| matches_var_or_tos(&ir))
                                {
                                    step_flag = FLAG_STRIP | FLAG_DOWNCASE;
                                }
                            }
                        }
                    }
                }
            }
        }
        if step_flag == 0 || (flags & step_flag) != 0 {
            break;
        }
        if let Some(r) = c.receiver() {
            flags |= step_flag;
            stages += 1;
            cur_node = r;
        } else {
            break;
        }
    }

    if stages == 0 {
        return None;
    }

    // Inner root must be `<expr>[.to_s].split("<1-byte-non-space-ascii>"[.freeze])`
    let split_call = cur_node.as_call_node()?;
    if split_call.is_safe_navigation()
        || cid_str(&split_call.name()) != "split"
        || split_call.block().is_some()
    {
        return None;
    }
    let sargs = split_call.arguments()?;
    let slist: Vec<Node<'a>> = sargs.arguments().iter().collect();
    if slist.len() != 1 {
        return None;
    }
    let (sn, _) = unwrap_str_lit(&slist[0])?;
    let sb = sn.unescaped();
    if sb.len() != 1 || sb[0] >= 0x80 || sb[0] == b' ' {
        return None;
    }
    let mut base_recv = split_call.receiver()?;
    if let Some(tc) = base_recv.as_call_node() {
        if !tc.is_safe_navigation()
            && cid_str(&tc.name()) == "to_s"
            && tc.arguments().is_none()
            && tc.block().is_none()
        {
            if let Some(tr) = tc.receiver() {
                flags |= FLAG_TO_S;
                base_recv = tr;
            }
        }
    }
    Some(FusedStringKernel::SplitPipeline {
        recv: base_recv,
        sep: sb[0],
        flags,
        uses_as_mod,
    })
}

fn block_arg_sym_name(call: &CallNode<'_>) -> Option<String> {
    let ba = call.block()?.as_block_argument_node()?;
    let sym = ba.expression()?.as_symbol_node()?;
    std::str::from_utf8(sym.unescaped()).ok().map(str::to_owned)
}

pub fn match_fused_string_kernel<'a>(call: &CallNode<'a>) -> Option<FusedStringKernel<'a>> {
    if call.is_safe_navigation() {
        return None;
    }
    let name = cid_str(&call.name());
    let recv = call.receiver()?;

    // 1a. <expr>.each_line.map(&:strip|{ |x| x.strip }).find(&:present?|{ |x| x.present? }|{ |x| ActiveSupport.present?(x) })
    if matches!(name, "find" | "detect") && call.arguments().is_none() {
        if let Some(uses_as_present) = block_matches_as_or_unary(call, "present?") {
            if let Some(map_call) = recv.as_call_node() {
                if !map_call.is_safe_navigation()
                    && matches!(cid_str(&map_call.name()), "map" | "collect")
                    && map_call.arguments().is_none()
                    && block_matches_unary_call(&map_call, "strip")
                {
                    if let Some(el_call) = map_call.receiver().and_then(|r| r.as_call_node()) {
                        if !el_call.is_safe_navigation()
                            && cid_str(&el_call.name()) == "each_line"
                            && el_call.arguments().is_none()
                            && el_call.block().is_none()
                        {
                            if let Some(base_recv) = el_call.receiver() {
                                return Some(FusedStringKernel::FirstPresentLine {
                                    recv: base_recv,
                                    strip_out: true,
                                    uses_as_present,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 1b. <expr>.each_line.find { |l| l.strip.present? | ActiveSupport.present?(l.strip) }
    if matches!(name, "find" | "detect") && call.arguments().is_none() {
        if let Some((param_match, stmt)) = single_param_block_stmt(call) {
            if let Some(el_call) = recv.as_call_node() {
                if !el_call.is_safe_navigation()
                    && cid_str(&el_call.name()) == "each_line"
                    && el_call.arguments().is_none()
                    && el_call.block().is_none()
                {
                    if let Some(base_recv) = el_call.receiver() {
                        if let Some(pres) = stmt.as_call_node() {
                            if !pres.is_safe_navigation()
                                && cid_str(&pres.name()) == "present?"
                                && pres.block().is_none()
                            {
                                let strip_node_opt: Option<(Node<'a>, bool)> =
                                    if pres.arguments().is_none() {
                                        pres.receiver().map(|r| (r, false))
                                    } else if pres.receiver().map_or(false, |r| is_active_support_const(&r)) {
                                        pres.arguments().and_then(|a| {
                                            let mut it = a.arguments().iter();
                                            let a0 = it.next()?;
                                            if it.next().is_none() { Some((a0, true)) } else { None }
                                        })
                                    } else {
                                        None
                                    };
                                if let Some((st_node, uses_as_present)) = strip_node_opt {
                                    if let Some(st) = st_node.as_call_node() {
                                        if !st.is_safe_navigation()
                                            && cid_str(&st.name()) == "strip"
                                            && st.arguments().is_none()
                                            && st.block().is_none()
                                            && st.receiver().map_or(false, |sr| node_matches_block_param(&sr, &param_match))
                                        {
                                            return Some(FusedStringKernel::FirstPresentLine {
                                                recv: base_recv,
                                                strip_out: false,
                                                uses_as_present,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. <expr>.strip.downcase / <expr>.strip.upcase
    if matches!(name, "downcase" | "upcase") && call.arguments().is_none() && call.block().is_none() {
        if let Some(st_call) = recv.as_call_node() {
            if !st_call.is_safe_navigation()
                && cid_str(&st_call.name()) == "strip"
                && st_call.arguments().is_none()
                && st_call.block().is_none()
            {
                if let Some(base_recv) = st_call.receiver() {
                    return Some(if name == "downcase" {
                        FusedStringKernel::StripDowncase(base_recv)
                    } else {
                        FusedStringKernel::StripUpcase(base_recv)
                    });
                }
            }
        }
    }

    // 3. <expr>.sub(/\A<ch>+\s*/, ""[.freeze])
    if name == "sub" && call.block().is_none() {
        if let Some(args) = call.arguments() {
            let list: Vec<Node<'a>> = args.arguments().iter().collect();
            if list.len() == 2 {
                if let (Some(re), Some((rep, _))) = (list[0].as_regular_expression_node(), unwrap_str_lit(&list[1])) {
                    if rep.unescaped().is_empty()
                        && !re.is_ignore_case()
                        && !re.is_multi_line()
                        && !re.is_extended()
                    {
                        let pat = re.unescaped();
                        if pat.len() == 7
                            && &pat[0..2] == b"\\A"
                            && &pat[3..7] == b"+\\s*"
                        {
                            let ch = pat[2];
                            if (0x21..=0x7E).contains(&ch)
                                && !matches!(ch, b'\\' | b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'|')
                            {
                                return Some(FusedStringKernel::SubPrefixCharWs { recv, ch });
                            }
                        }
                    }
                }
            }
        }
    }

    // 3b. Wave 50 (P4) + Wave 53: Fused `str[.to_s].split(sep)[.map(strip|downcase)][.reject(blank?|empty?)|select(present?)][.uniq]`
    if let Some(sp) = match_split_pipeline50(call) {
        return Some(sp);
    }

    // 4. <expr>.split("<1-byte-non-space-ascii>"[.freeze])
    if name == "split" && call.block().is_none() {
        if let Some(args) = call.arguments() {
            let list: Vec<Node<'a>> = args.arguments().iter().collect();
            if list.len() == 1 {
                if let Some((sn, _)) = unwrap_str_lit(&list[0]) {
                    let b = sn.unescaped();
                    if b.len() == 1 && b[0] < 0x80 && b[0] != b' ' {
                        return Some(FusedStringKernel::SplitSingleByte { recv, sep: b[0] });
                    }
                }
            }
        }
    }

    // 5. Array block-pass / single-param block fastpaths: reject(blank?), select/filter(present?), map/collect(strip|to_s)
    if call.arguments().is_none() {
        let kind = match name {
            "reject" if block_matches_as_or_unary(call, "blank?").is_some() => Some(AryBlockPassKind::RejectBlank),
            "select" | "filter" if block_matches_as_or_unary(call, "present?").is_some() => Some(AryBlockPassKind::SelectPresent),
            "map" | "collect" if block_matches_unary_call(call, "strip") => Some(AryBlockPassKind::MapStrip),
            "map" | "collect" if block_matches_unary_call(call, "to_s") => Some(AryBlockPassKind::MapToS),
            _ => None,
        };
        if let Some(kind) = kind {
            let chained_pipeline = recv.as_call_node().map_or(false, |rc| {
                matches!(cid_str(&rc.name()), "map" | "collect" | "split" | "compact" | "flatten")
            });
            return Some(FusedStringKernel::AryBlockPass {
                recv,
                kind,
                chained_pipeline,
            });
        }
    }

    None
}

pub fn is_pure_numeric_strftime_bytes(b: &[u8]) -> bool {
    if b.is_empty() || b.len() > 64 || std::str::from_utf8(b).is_err() {
        return false;
    }
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 1 >= b.len() {
                return false;
            }
            if !matches!(b[i + 1], b'Y' | b'y' | b'm' | b'd' | b'H' | b'M' | b'S' | b'%') {
                return false;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    true
}

pub fn is_wave23_native_kernel_call(call: &CallNode<'_>) -> bool {
    if call.block().is_some() || call.is_safe_navigation() {
        return false;
    }
    let name = cid_str(&call.name());
    // Pattern A: `<recv>.in_time_zone(<zone?>).to_date`
    if name == "to_date" && call.arguments().is_none() {
        if let Some(inner) = call.receiver().and_then(|r| r.as_call_node()) {
            if cid_str(&inner.name()) == "in_time_zone"
                && inner.block().is_none()
                && !inner.is_safe_navigation()
                && inner.receiver().is_some()
            {
                let zargs: Vec<Node<'_>> = inner
                    .arguments()
                    .map(|a| a.arguments().iter().collect())
                    .unwrap_or_default();
                if zargs.is_empty()
                    || (zargs.len() == 1
                        && zargs[0].as_splat_node().is_none()
                        && zargs[0].as_keyword_hash_node().is_none())
                {
                    return true;
                }
            }
        }
    }
    // Pattern B: `l(obj, format: "<numeric>")` / `I18n.l(obj, format: "<numeric>")`
    if matches!(name, "l" | "localize") {
        if let Some(a) = call.arguments() {
            let args: Vec<Node<'_>> = a.arguments().iter().collect();
            if args.len() == 2
                && args[0].as_splat_node().is_none()
                && args[0].as_keyword_hash_node().is_none()
            {
                let recv_ok = match call.receiver() {
                    None => true,
                    Some(r) => {
                        r.as_constant_read_node()
                            .map_or(false, |cr| cid_str(&cr.name()) == "I18n")
                            || r.as_constant_path_node().map_or(false, |cp| {
                                cp.parent().is_none()
                                    && cp.name().map_or(false, |id| cid_str(&id) == "I18n")
                            })
                    }
                };
                if recv_ok {
                    if let Some(kh) = args[1].as_keyword_hash_node() {
                        if kh.elements().len() == 1 {
                            if let Some(assoc) = kh.elements().first().and_then(|e| e.as_assoc_node()) {
                                if assoc.key().as_symbol_node().map_or(false, |s| s.unescaped() == b"format") {
                                    if let Some(fsn) = assoc.value().as_string_node() {
                                        return is_pure_numeric_strftime_bytes(fsn.unescaped());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

pub fn wave50_view_stream_lit_bytes(call: &CallNode<'_>) -> usize {
    let Some(args) = call.arguments() else { return 0; };
    let Some(arg) = args.arguments().first() else { return 0; };
    if let Some(sn) = arg.as_string_node() {
        return sn.unescaped().len();
    }
    if let Some(isn) = arg.as_interpolated_string_node() {
        let mut tot = 0usize;
        for p in isn.parts().iter() {
            if let Some(sn) = p.as_string_node() {
                tot += sn.unescaped().len();
            } else {
                tot += 24;
            }
        }
        return tot;
    }
    if let Some(c) = arg.as_call_node() {
        if cid_str(&c.name()) == "freeze" {
            if let Some(sn) = c.receiver().and_then(|r| r.as_string_node()) {
                return sn.unescaped().len();
            }
        }
    }
    24
}

pub fn is_wave35_view_stream_append(call: &CallNode<'_>) -> bool {
    if cid_str(&call.name()) != "<<"
        || call.is_safe_navigation()
        || call.block().is_some()
        || call.receiver().is_none()
    {
        return false;
    }
    let Some(args) = call.arguments() else { return false; };
    let list: Vec<Node<'_>> = args.arguments().iter().collect();
    if list.len() != 1 {
        return false;
    }
    let arg = &list[0];
    if arg.as_string_node().is_some() || arg.as_interpolated_string_node().is_some() {
        return true;
    }
    if let Some(c) = arg.as_call_node() {
        let nm = cid_str(&c.name());
        if nm == "freeze" && c.arguments().is_none() && c.block().is_none() {
            if let Some(r) = c.receiver() {
                if r.as_string_node().is_some() {
                    return true;
                }
            }
        }
        if nm == "html_escape" && c.block().is_none() && !c.is_safe_navigation() {
            if let (Some(r), Some(a)) = (c.receiver(), c.arguments()) {
                if a.arguments().len() == 1 {
                    if let Some(cp) = crate::ast_util::resolve_const_path_str(&[], &r) {
                        if cp == "ActionView::ViewHelpers" || cp == "ERB::Escape" {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

pub fn is_wave35_const_array_include(call: &CallNode<'_>) -> bool {
    if cid_str(&call.name()) != "include?"
        || call.is_safe_navigation()
        || call.block().is_some()
    {
        return false;
    }
    let Some(recv) = call.receiver() else { return false; };
    let Some(args) = call.arguments() else { return false; };
    let alist: Vec<Node<'_>> = args.arguments().iter().collect();
    if alist.len() != 1
        || alist[0].as_splat_node().is_some()
        || alist[0].as_keyword_hash_node().is_some()
    {
        return false;
    }
    let ary_node = if let Some(a) = recv.as_array_node() {
        a
    } else if let Some(fc) = recv.as_call_node() {
        if cid_str(&fc.name()) == "freeze" && fc.arguments().is_none() && fc.block().is_none() {
            match fc.receiver().and_then(|r| r.as_array_node()) {
                Some(a) => a,
                None => return false,
            }
        } else {
            return false;
        }
    } else {
        return false;
    };
    let elems: Vec<Node<'_>> = ary_node.elements().iter().collect();
    if elems.is_empty() || elems.len() > 32 {
        return false;
    }
    let all_str = elems.iter().all(|e| {
        e.as_string_node()
            .map_or(false, |s| std::str::from_utf8(s.unescaped()).is_ok())
    });
    let all_sym = elems.iter().all(|e| e.as_symbol_node().is_some());
    let all_int = elems.iter().all(|e| {
        e.as_integer_node().map_or(false, |iv| {
            integer_to_i64(&iv.value()).map_or(false, |n| n >= -(1i64 << 61) && n <= (1i64 << 61))
        })
    });
    all_str || all_sym || all_int
}

pub fn is_wave35_fused_to_h(call: &CallNode<'_>) -> bool {
    if cid_str(&call.name()) != "to_h" || !can_inline_block_call(call) {
        return false;
    }
    let Some(bnode) = call.block().and_then(|b| b.as_block_node()) else { return false; };
    let Some(body) = bnode.body() else { return false; };
    let last_expr = if let Some(stmts) = body.as_statements_node() {
        match stmts.body().last() {
            Some(l) => l,
            None => return false,
        }
    } else {
        body
    };
    if let Some(an) = last_expr.as_array_node() {
        let els: Vec<Node<'_>> = an.elements().iter().collect();
        return els.len() == 2 && els.iter().all(|e| e.as_splat_node().is_none());
    }
    false
}

pub fn is_wave36_data_new_kw(call: &CallNode<'_>) -> bool {
    if cid_str(&call.name()) != "new"
        || call.is_safe_navigation()
        || call.block().is_some()
        || call.receiver().is_none()
    {
        return false;
    }
    let Some(args) = call.arguments() else { return false; };
    let list: Vec<Node<'_>> = args.arguments().iter().collect();
    if list.len() != 1 {
        return false;
    }
    let Some(kh) = list[0].as_keyword_hash_node() else { return false; };
    let elems: Vec<Node<'_>> = kh.elements().iter().collect();
    if elems.len() < 2 || elems.len() > 24 {
        return false;
    }
    elems.iter().all(|e| {
        e.as_assoc_node()
            .is_some_and(|a| a.key().as_symbol_node().is_some())
    })
}

pub fn is_wave36_str_scan_call(call: &CallNode<'_>) -> bool {
    if cid_str(&call.name()) != "scan"
        || call.is_safe_navigation()
        || call.block().is_some()
        || call.receiver().is_none()
    {
        return false;
    }
    let Some(args) = call.arguments() else { return false; };
    let list: Vec<Node<'_>> = args.arguments().iter().collect();
    list.len() == 1
        && list[0].as_splat_node().is_none()
        && list[0].as_keyword_hash_node().is_none()
}

pub fn is_wave44_to_enum_scan_chain(node: &CallNode<'_>) -> Option<(i32, i32, bool, bool)> {
    if node.is_safe_navigation() || node.arguments().is_some() {
        return None;
    }
    let (outer_kind, expect_block, returns_self): (i32, bool, bool) = match cid_str(&node.name()) {
        "map" => (0, true, false),
        "collect" => (1, true, false),
        "filter_map" => (2, true, false),
        "flat_map" => (3, true, false),
        "select" => (4, true, false),
        "reject" => (5, true, false),
        "to_a" => (6, false, false),
        "each" => (7, true, true),
        _ => return None,
    };
    if expect_block {
        node.block()?.as_block_node()?;
    } else if node.block().is_some() {
        return None;
    }
    let inner = node.receiver()?.as_call_node()?;
    if inner.is_safe_navigation() || inner.block().is_some() || inner.receiver().is_none() {
        return None;
    }
    let is_enum_for = match cid_str(&inner.name()) {
        "to_enum" => 0i32,
        "enum_for" => 1i32,
        _ => return None,
    };
    let inner_args: Vec<Node<'_>> = inner.arguments()?.arguments().iter().collect();
    if inner_args.len() != 2
        || inner_args[0].as_splat_node().is_some()
        || inner_args[0].as_keyword_hash_node().is_some()
        || inner_args[1].as_splat_node().is_some()
        || inner_args[1].as_keyword_hash_node().is_some()
    {
        return None;
    }
    if !inner_args[0]
        .as_symbol_node()
        .is_some_and(|sym| sym.unescaped() == b"scan")
    {
        return None;
    }
    Some((outer_kind, is_enum_for, expect_block, returns_self))
}

pub fn can_inline_block_call(call_node: &CallNode<'_>) -> bool {
    if call_node.receiver().is_none() || is_wave44_to_enum_scan_chain(call_node).is_some() {
        return false;
    }
    let name = cid_str(&call_node.name());
    if !is_inline_block_method(name) {
        return false;
    }
    let max_req = if matches!(
        name,
        "times"
            | "upto"
            | "downto"
            | "tap"
            | "then"
            | "yield_self"
            | "each_key"
            | "each_value"
            | "transform_values"
    ) {
        1
    } else if matches!(name, "each_with_index" | "each_with_object" | "reduce" | "inject" | "each_cons" | "combination") {
        2
    } else {
        12
    };
    let argc = call_node.arguments().map_or(0, |a| a.arguments().len());
    if matches!(name, "each_cons" | "combination") {
        if argc != 1 {
            return false;
        }
        let a0 = call_node.arguments().unwrap().arguments().first().unwrap();
        let is_lit_2 = a0
            .as_integer_node()
            .and_then(|n| crate::ast_util::integer_to_i64(&n.value()))
            == Some(2);
        if !is_lit_2 {
            return false;
        }
    } else if matches!(name, "upto" | "downto" | "each_with_object" | "reduce" | "inject") {
        if argc != 1 || call_node.arguments().unwrap().arguments().iter().any(|arg| {
            arg.as_splat_node().is_some() || arg.as_keyword_hash_node().is_some()
        }) {
            return false;
        }
    } else if name == "sum" {
        if argc > 1
            || (argc == 1
                && call_node.arguments().unwrap().arguments().iter().any(|arg| {
                    arg.as_splat_node().is_some() || arg.as_keyword_hash_node().is_some()
                }))
        {
            return false;
        }
    } else if argc != 0 {
        return false;
    }
    let Some(bnode) = call_node.block().and_then(|b| b.as_block_node()) else {
        return false;
    };
    if let Some(bp) = bnode.parameters() {
        if bp.as_it_parameters_node().is_some() {
            return true;
        }
        if let Some(np) = bp.as_numbered_parameters_node() {
            return usize::from(np.maximum()) <= max_req;
        }
        if let Some(bparams) = bp.as_block_parameters_node() {
            if let Some(p) = bparams.parameters() {
                if !p.optionals().is_empty()
                    || p.rest().is_some()
                    || !p.posts().is_empty()
                    || !p.keywords().is_empty()
                    || p.keyword_rest().is_some()
                    || p.block().is_some()
                {
                    return false;
                }
                if p.requireds()
                    .iter()
                    .any(|r| r.as_required_parameter_node().is_none())
                {
                    return false;
                }
                if p.requireds().len() > max_req {
                    return false;
                }
            }
            return true;
        }
        return false;
    }
    true
}

fn pure_int_method(info: &MethodInfo<'_>) -> bool {
    let Some(body) = info.def_node.body() else {
        return false;
    };
    if info.all_locals.len() != info.fixed_arity {
        return false;
    }
    let Some(params) = info.def_node.parameters() else {
        return false;
    };
    let mut param_names = HashSet::new();
    for r in params.requireds().iter() {
        if let Some(rp) = r.as_required_parameter_node() {
            param_names.insert(cid_string(rp.name()));
        }
    }
    pure_int_expr(&body, &info.name, info.fixed_arity, &param_names)
}

fn pure_int_expr(
    node: &Node<'_>,
    self_name: &str,
    self_arity: usize,
    int_vars: &HashSet<String>,
) -> bool {
    if let Some(stmts) = node.as_statements_node() {
        let list = stmts.body();
        if list.is_empty() {
            return false;
        }
        list.iter()
            .all(|s| pure_int_expr(&s, self_name, self_arity, int_vars))
    } else if let Some(intn) = node.as_integer_node() {
        integer_to_i64(&intn.value())
            .map_or(false, |v| v >= -(1i64 << 60) && v <= (1i64 << 60))
    } else if let Some(lv) = node.as_local_variable_read_node() {
        int_vars.contains(cid_str(&lv.name()))
    } else if let Some(ret) = node.as_return_node() {
        ret.arguments().map_or(false, |a| {
            let list = a.arguments();
            list.len() == 1 && pure_int_expr(&list.first().unwrap(), self_name, self_arity, int_vars)
        })
    } else if let Some(par) = node.as_parentheses_node() {
        par.body()
            .map_or(false, |b| pure_int_expr(&b, self_name, self_arity, int_vars))
    } else if let Some(ifn) = node.as_if_node() {
        pure_int_cond(&ifn.predicate(), self_name, self_arity, int_vars)
            && ifn
                .statements()
                .map_or(false, |s| pure_int_expr(&s.as_node(), self_name, self_arity, int_vars))
            && ifn
                .subsequent()
                .map_or(false, |sub| pure_int_expr(&sub, self_name, self_arity, int_vars))
    } else if let Some(en) = node.as_else_node() {
        en.statements()
            .map_or(false, |s| pure_int_expr(&s.as_node(), self_name, self_arity, int_vars))
    } else if let Some(c) = node.as_call_node() {
        if c.block().is_some() {
            return false;
        }
        let nm = cid_str(&c.name());
        if c.receiver().is_none() && nm == self_name {
            let argc = c.arguments().map_or(0, |a| a.arguments().len());
            if argc != self_arity {
                return false;
            }
            c.arguments().map_or(true, |a| {
                a.arguments()
                    .iter()
                    .all(|arg| pure_int_expr(&arg, self_name, self_arity, int_vars))
            })
        } else if let Some(recv) = c.receiver() {
            if matches!(nm, "+" | "-" | "*") {
                let Some(args) = c.arguments() else { return false };
                if args.arguments().len() != 1 {
                    return false;
                }
                pure_int_expr(&recv, self_name, self_arity, int_vars)
                    && pure_int_expr(
                        &args.arguments().first().unwrap(),
                        self_name,
                        self_arity,
                        int_vars,
                    )
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    }
}

/// Wave 61: Detect non-escaping local lambdas (`f = ->(p1, ...) { body }` or `f = lambda { |p1, ...| body }`)
/// whose ONLY uses in the method are strictly dominated `f.call(a1, ...)` calls or 1-param
/// `recv.<inlined_iter>(&f)` block passes, with zero shadowing, zero recursion, and zero non-inlined captures.
fn collect_inline_local_lambdas<'a>(
    body: &Node<'a>,
    method_locals: &[String],
) -> HashMap<String, InlineLocalLambda<'a>> {
    struct Cand<'a> {
        write_key: NodeKey,
        stmts_key: NodeKey,
        stmt_idx: usize,
        rhs_node: Node<'a>,
        params: Vec<String>,
        own_locals: Vec<String>,
        body: Option<Node<'a>>,
        is_block_pass_safe: bool,
    }

    fn extract_simple_req_params(params: Option<ruby_prism::BlockParametersNode<'_>>) -> Option<Vec<String>> {
        let Some(bp) = params else {
            return Some(Vec::new());
        };
        if !bp.locals().is_empty() {
            return None;
        }
        let Some(p) = bp.parameters() else {
            return Some(Vec::new());
        };
        if !p.optionals().is_empty()
            || p.rest().is_some()
            || !p.posts().is_empty()
            || !p.keywords().is_empty()
            || p.keyword_rest().is_some()
            || p.block().is_some()
        {
            return None;
        }
        let mut names = Vec::new();
        for req in p.requireds().iter() {
            let Some(rp) = req.as_required_parameter_node() else {
                return None;
            };
            names.push(cid_string(rp.name()));
        }
        if names.len() > 6 {
            return None;
        }
        Some(names)
    }

    fn extract_lambda_rhs<'a>(
        rhs: &Node<'a>,
        all_set: &HashSet<String>,
    ) -> Option<(Vec<String>, Vec<String>, Option<Node<'a>>)> {
        if let Some(ln) = rhs.as_lambda_node() {
            let params = extract_simple_req_params(
                ln.parameters().and_then(|p| p.as_block_parameters_node()),
            )?;
            let own_set = extract_lambda_own_locals(&ln, all_set);
            let mut own_locals: Vec<String> = own_set
                .into_iter()
                .filter(|x| !params.contains(x))
                .collect();
            own_locals.sort();
            return Some((params, own_locals, ln.body()));
        }
        if let Some(cn) = rhs.as_call_node() {
            if cid_str(&cn.name()) == "lambda"
                && cn.arguments().is_none()
                && !cn.is_safe_navigation()
                && match cn.receiver() {
                    None => true,
                    Some(r) => r
                        .as_constant_read_node()
                        .map_or(false, |cr| cid_str(&cr.name()) == "Kernel"),
                }
            {
                if let Some(bn) = cn.block().and_then(|b| b.as_block_node()) {
                    let params = extract_simple_req_params(
                        bn.parameters().and_then(|p| p.as_block_parameters_node()),
                    )?;
                    let own_set = extract_block_own_locals(&bn, all_set);
                    let mut own_locals: Vec<String> = own_set
                        .into_iter()
                        .filter(|x| !params.contains(x))
                        .collect();
                    own_locals.sort();
                    return Some((params, own_locals, bn.body()));
                }
            }
        }
        None
    }

    // Check whether a candidate lambda body is self-contained (no forbidden constructs, no recursion,
    // no non-inlined nested blocks/lambdas) and whether it writes any outer local (for `&f` cold fallback).
    fn check_lambda_body(
        lam_var: &str,
        body: Option<&Node<'_>>,
        own_set: &HashSet<String>,
    ) -> (bool, bool) {
        let Some(b) = body else {
            return (true, true);
        };
        struct V<'s> {
            lam_var: &'s str,
            own_set: &'s HashSet<String>,
            ok: bool,
            writes_outer: bool,
            loop_depth: usize,
        }
        impl<'pr, 's> Visit<'pr> for V<'s> {
            fn visit_def_node(&mut self, _: &DefNode<'pr>) { self.ok = false; }
            fn visit_class_node(&mut self, _: &ruby_prism::ClassNode<'pr>) { self.ok = false; }
            fn visit_module_node(&mut self, _: &ruby_prism::ModuleNode<'pr>) { self.ok = false; }
            fn visit_singleton_class_node(&mut self, _: &ruby_prism::SingletonClassNode<'pr>) { self.ok = false; }
            fn visit_lambda_node(&mut self, _: &LambdaNode<'pr>) { self.ok = false; }
            fn visit_rescue_node(&mut self, _: &ruby_prism::RescueNode<'pr>) { self.ok = false; }
            fn visit_rescue_modifier_node(&mut self, _: &ruby_prism::RescueModifierNode<'pr>) { self.ok = false; }
            fn visit_ensure_node(&mut self, _: &ruby_prism::EnsureNode<'pr>) { self.ok = false; }
            fn visit_super_node(&mut self, _: &ruby_prism::SuperNode<'pr>) { self.ok = false; }
            fn visit_forwarding_super_node(&mut self, _: &ruby_prism::ForwardingSuperNode<'pr>) { self.ok = false; }
            fn visit_yield_node(&mut self, _: &ruby_prism::YieldNode<'pr>) { self.ok = false; }
            fn visit_redo_node(&mut self, _: &ruby_prism::RedoNode<'pr>) { self.ok = false; }
            fn visit_retry_node(&mut self, _: &ruby_prism::RetryNode<'pr>) { self.ok = false; }
            fn visit_break_node(&mut self, _: &ruby_prism::BreakNode<'pr>) {
                if self.loop_depth == 0 {
                    self.ok = false;
                }
            }
            fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
                if cid_str(&n.name()) == self.lam_var {
                    self.ok = false; // prevent recursion
                }
            }
            fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
                let nm = cid_str(&n.name());
                if nm == self.lam_var {
                    self.ok = false;
                } else if !self.own_set.contains(nm) {
                    self.writes_outer = true;
                }
                ruby_prism::visit_local_variable_write_node(self, n);
            }
            fn visit_local_variable_operator_write_node(&mut self, n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>) {
                let nm = cid_str(&n.name());
                if nm == self.lam_var { self.ok = false; }
                else if !self.own_set.contains(nm) { self.writes_outer = true; }
                ruby_prism::visit_local_variable_operator_write_node(self, n);
            }
            fn visit_local_variable_or_write_node(&mut self, n: &ruby_prism::LocalVariableOrWriteNode<'pr>) {
                let nm = cid_str(&n.name());
                if nm == self.lam_var { self.ok = false; }
                else if !self.own_set.contains(nm) { self.writes_outer = true; }
                ruby_prism::visit_local_variable_or_write_node(self, n);
            }
            fn visit_local_variable_and_write_node(&mut self, n: &ruby_prism::LocalVariableAndWriteNode<'pr>) {
                let nm = cid_str(&n.name());
                if nm == self.lam_var { self.ok = false; }
                else if !self.own_set.contains(nm) { self.writes_outer = true; }
                ruby_prism::visit_local_variable_and_write_node(self, n);
            }
            fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
                let nm = cid_str(&n.name());
                if nm == self.lam_var { self.ok = false; }
                else if !self.own_set.contains(nm) { self.writes_outer = true; }
            }
            fn visit_while_node(&mut self, n: &ruby_prism::WhileNode<'pr>) {
                self.loop_depth += 1;
                ruby_prism::visit_while_node(self, n);
                self.loop_depth -= 1;
            }
            fn visit_until_node(&mut self, n: &ruby_prism::UntilNode<'pr>) {
                self.loop_depth += 1;
                ruby_prism::visit_until_node(self, n);
                self.loop_depth -= 1;
            }
            fn visit_call_node(&mut self, n: &CallNode<'pr>) {
                if !self.ok {
                    return;
                }
                if n.receiver().is_none()
                    && matches!(
                        cid_str(&n.name()),
                        "eval" | "binding" | "local_variables" | "block_given?" | "iterator?"
                            | "__dir__" | "require_relative" | "caller" | "caller_locations"
                            | "__callee__" | "__method__"
                    )
                {
                    self.ok = false;
                    return;
                }
                if n.block().and_then(|b| b.as_block_node()).is_some() {
                    // Any BlockNode (even an inlined Array/Hash iterator) emits a cold fallback
                    // closure `unsafe extern "C" fn` that cannot access stack-allocated alpha-renamed
                    // locals of an inlined lambda. Reject nested BlockNodes for 100% soundness.
                    self.ok = false;
                    return;
                }
                ruby_prism::visit_call_node(self, n);
            }
        }
        let mut v = V {
            lam_var,
            own_set,
            ok: true,
            writes_outer: false,
            loop_depth: 0,
        };
        v.visit(b);
        (v.ok, !v.writes_outer)
    }

    // Pass 1: Gather all writes, param names, and top-level statement lambda candidates.
    struct Pass1<'a> {
        all_set: HashSet<String>,
        write_counts: HashMap<String, usize>,
        disqualified: HashSet<String>,
        cands: HashMap<String, Cand<'a>>,
        any_block_depth: usize,
    }
    impl<'pr> Visit<'pr> for Pass1<'pr> {
        fn visit_statements_node(&mut self, n: &ruby_prism::StatementsNode<'pr>) {
            let sk = loc_key(0, &n.location());
            for (idx, st) in n.body().iter().enumerate() {
                if self.any_block_depth == 0 {
                    if let Some(lvw) = st.as_local_variable_write_node() {
                        let nm = cid_string(lvw.name());
                        let rhs = lvw.value();
                        if let Some((params, own_locals, lam_body)) = extract_lambda_rhs(&rhs, &self.all_set) {
                            let mut own_set: HashSet<String> = params.iter().cloned().collect();
                            own_set.extend(own_locals.iter().cloned());
                            let (body_ok, bp_safe) = check_lambda_body(&nm, lam_body.as_ref(), &own_set);
                            if body_ok && !self.cands.contains_key(&nm) {
                                self.cands.insert(
                                    nm.clone(),
                                    Cand {
                                        write_key: loc_key(0, &st.location()),
                                        stmts_key: sk,
                                        stmt_idx: idx,
                                        rhs_node: rhs,
                                        params,
                                        own_locals,
                                        body: lam_body,
                                        is_block_pass_safe: bp_safe,
                                    },
                                );
                            }
                        }
                    }
                }
                self.visit(&st);
            }
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
            let nm = cid_string(n.name());
            *self.write_counts.entry(nm).or_insert(0) += 1;
            ruby_prism::visit_local_variable_write_node(self, n);
        }
        fn visit_local_variable_operator_write_node(&mut self, n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>) {
            self.disqualified.insert(cid_string(n.name()));
            ruby_prism::visit_local_variable_operator_write_node(self, n);
        }
        fn visit_local_variable_or_write_node(&mut self, n: &ruby_prism::LocalVariableOrWriteNode<'pr>) {
            self.disqualified.insert(cid_string(n.name()));
            ruby_prism::visit_local_variable_or_write_node(self, n);
        }
        fn visit_local_variable_and_write_node(&mut self, n: &ruby_prism::LocalVariableAndWriteNode<'pr>) {
            self.disqualified.insert(cid_string(n.name()));
            ruby_prism::visit_local_variable_and_write_node(self, n);
        }
        fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
            self.disqualified.insert(cid_string(n.name()));
        }
        fn visit_required_parameter_node(&mut self, n: &ruby_prism::RequiredParameterNode<'pr>) {
            self.disqualified.insert(cid_string(n.name()));
        }
        fn visit_optional_parameter_node(&mut self, n: &ruby_prism::OptionalParameterNode<'pr>) {
            self.disqualified.insert(cid_string(n.name()));
        }
        fn visit_rest_parameter_node(&mut self, n: &ruby_prism::RestParameterNode<'pr>) {
            if let Some(nm) = n.name() {
                self.disqualified.insert(cid_string(nm));
            }
        }
        fn visit_lambda_node(&mut self, n: &LambdaNode<'pr>) {
            self.any_block_depth += 1;
            ruby_prism::visit_lambda_node(self, n);
            self.any_block_depth -= 1;
        }
        fn visit_block_node(&mut self, n: &ruby_prism::BlockNode<'pr>) {
            self.any_block_depth += 1;
            ruby_prism::visit_block_node(self, n);
            self.any_block_depth -= 1;
        }
    }

    let mut p1 = Pass1 {
        all_set: method_locals.iter().cloned().collect(),
        write_counts: HashMap::new(),
        disqualified: HashSet::new(),
        cands: HashMap::new(),
        any_block_depth: 0,
    };
    p1.visit(body);

    p1.cands.retain(|nm, _| {
        !p1.disqualified.contains(nm) && p1.write_counts.get(nm).copied().unwrap_or(0) == 1
    });
    if p1.cands.is_empty() {
        return HashMap::new();
    }

    // Pass 2: Verify every read of each candidate occurs strictly after its write in the same
    // StatementsNode (lexically dominated), outside any non-inlined block, and ONLY as `f.call(...)`
    // with exact arity or `recv.<inlined_iter>(&f)` (1-param, block-pass safe).
    struct Pass2<'c, 'a> {
        cands: &'c HashMap<String, Cand<'a>>,
        valid: HashSet<String>,
        use_counts: HashMap<String, usize>,
        stmts_stack: Vec<(NodeKey, usize)>,
        non_inlined_depth: usize,
        any_block_depth: usize,
    }
    impl<'c, 'a> Pass2<'c, 'a> {
        fn is_dominated(&self, nm: &str) -> bool {
            let Some(c) = self.cands.get(nm) else { return false };
            self.stmts_stack
                .iter()
                .any(|&(sk, idx)| sk == c.stmts_key && idx > c.stmt_idx)
        }
    }
    impl<'pr, 'c> Visit<'pr> for Pass2<'c, 'pr> {
        fn visit_statements_node(&mut self, n: &ruby_prism::StatementsNode<'pr>) {
            let sk = loc_key(0, &n.location());
            for (idx, st) in n.body().iter().enumerate() {
                self.stmts_stack.push((sk, idx));
                self.visit(&st);
                self.stmts_stack.pop();
            }
        }
        fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
            let nm = cid_str(&n.name());
            if let Some(c) = self.cands.get(nm) {
                if c.write_key == loc_key(0, &n.location()) {
                    // Visit lambda body without treating it as non_inlined so outer reads inside
                    // one lambda to ANOTHER earlier candidate lambda are still validated properly,
                    // while tracking `any_block_depth` so Pattern B (`&f`) cannot nest inside a lambda.
                    if let Some(ref b) = c.body {
                        self.any_block_depth += 1;
                        self.visit(b);
                        self.any_block_depth -= 1;
                    }
                    return;
                }
            }
            ruby_prism::visit_local_variable_write_node(self, n);
        }
        fn visit_lambda_node(&mut self, n: &LambdaNode<'pr>) {
            self.non_inlined_depth += 1;
            self.any_block_depth += 1;
            ruby_prism::visit_lambda_node(self, n);
            self.any_block_depth -= 1;
            self.non_inlined_depth -= 1;
        }
        fn visit_block_node(&mut self, n: &ruby_prism::BlockNode<'pr>) {
            self.any_block_depth += 1;
            ruby_prism::visit_block_node(self, n);
            self.any_block_depth -= 1;
        }
        fn visit_call_node(&mut self, n: &CallNode<'pr>) {
            // Pattern A: `f.call(a1, ..., ak)`
            if self.non_inlined_depth == 0
                && !n.is_safe_navigation()
                && cid_str(&n.name()) == "call"
                && n.block().is_none()
            {
                if let Some(lvr) = n.receiver().and_then(|r| r.as_local_variable_read_node()) {
                    let nm = cid_str(&lvr.name());
                    if let Some(c) = self.cands.get(nm) {
                        let args_vec: Vec<Node<'pr>> = n
                            .arguments()
                            .map(|a| a.arguments().iter().collect())
                            .unwrap_or_default();
                        let simple_args = args_vec.len() == c.params.len()
                            && !args_vec.iter().any(|a| {
                                a.as_splat_node().is_some()
                                    || a.as_keyword_hash_node().is_some()
                            });
                        if simple_args && self.is_dominated(nm) {
                            *self.use_counts.entry(nm.to_string()).or_insert(0) += 1;
                            for a in &args_vec {
                                self.visit(a);
                            }
                            return;
                        } else {
                            self.valid.remove(nm);
                        }
                    }
                }
            }

            // Pattern B: `recv.<iter>(&f)` where <iter> is a 1-arg array iterator (top-level only)
            if self.non_inlined_depth == 0
                && self.any_block_depth == 0
                && !n.is_safe_navigation()
                && n.receiver().is_some()
                && n.arguments().is_none()
                && matches!(
                    cid_str(&n.name()),
                    "map" | "collect" | "select" | "filter" | "reject" | "each"
                        | "any?" | "all?" | "none?" | "count" | "filter_map" | "flat_map"
                )
            {
                if let Some(ba) = n.block().and_then(|b| b.as_block_argument_node()) {
                    if let Some(lvr) = ba.expression().and_then(|e| e.as_local_variable_read_node()) {
                        let nm = cid_str(&lvr.name());
                        if let Some(c) = self.cands.get(nm) {
                            if c.params.len() == 1
                                && c.is_block_pass_safe
                                && self.is_dominated(nm)
                            {
                                *self.use_counts.entry(nm.to_string()).or_insert(0) += 1;
                                if let Some(r) = n.receiver() {
                                    self.visit(&r);
                                }
                                return;
                            } else {
                                self.valid.remove(nm);
                            }
                        }
                    }
                }
            }

            if n.block().and_then(|b| b.as_block_node()).is_some() && !can_inline_block_call(n) {
                self.non_inlined_depth += 1;
                ruby_prism::visit_call_node(self, n);
                self.non_inlined_depth -= 1;
                return;
            }
            ruby_prism::visit_call_node(self, n);
        }
        fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
            let nm = cid_str(&n.name());
            if self.cands.contains_key(nm) {
                // Any bare/escaping read disqualifies this candidate.
                self.valid.remove(nm);
            }
        }
    }

    let valid_init: HashSet<String> = p1.cands.keys().cloned().collect();
    let mut p2 = Pass2 {
        cands: &p1.cands,
        valid: valid_init,
        use_counts: HashMap::new(),
        stmts_stack: Vec::new(),
        non_inlined_depth: 0,
        any_block_depth: 0,
    };
    p2.visit(body);
    let valid = p2.valid;
    let use_counts = p2.use_counts;

    let mut out = HashMap::new();
    for (nm, c) in p1.cands {
        if valid.contains(&nm) && use_counts.get(&nm).copied().unwrap_or(0) > 0 {
            out.insert(
                nm,
                InlineLocalLambda {
                    write_key: c.write_key,
                    rhs_node: c.rhs_node,
                    params: c.params,
                    own_locals: c.own_locals,
                    body: c.body,
                    is_block_pass_safe: c.is_block_pass_safe,
                },
            );
        }
    }
    out
}

fn pure_int_cond(
    node: &Node<'_>,
    self_name: &str,
    self_arity: usize,
    int_vars: &HashSet<String>,
) -> bool {
    if let Some(c) = node.as_call_node() {
        if c.block().is_some() {
            return false;
        }
        if let Some(recv) = c.receiver() {
            if matches!(cid_str(&c.name()), "<" | "<=" | ">" | ">=" | "==" | "!=") {
                if let Some(args) = c.arguments() {
                    if args.arguments().len() == 1 {
                        return pure_int_expr(&recv, self_name, self_arity, int_vars)
                            && pure_int_expr(
                                &args.arguments().first().unwrap(),
                                self_name,
                                self_arity,
                                int_vars,
                            );
                    }
                }
            }
        }
        false
    } else if let Some(a) = node.as_and_node() {
        pure_int_cond(&a.left(), self_name, self_arity, int_vars)
            && pure_int_cond(&a.right(), self_name, self_arity, int_vars)
    } else if let Some(o) = node.as_or_node() {
        pure_int_cond(&o.left(), self_name, self_arity, int_vars)
            && pure_int_cond(&o.right(), self_name, self_arity, int_vars)
    } else {
        false
    }
}
