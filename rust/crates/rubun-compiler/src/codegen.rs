use crate::ast_util::{
    bytes_string, cid_str, cid_string, fnv1a_hex, integer_to_i64, loc_key,
    offset_to_line, resolve_const_path_str,
};
use crate::erb::{
    escape_html_static, is_boolean_attr, static_key_name, ErbTemplateUnit, FusedTag,
};
use crate::sema::{ArityKind, AttrKind, DualEntry, MethodInfo, Sema, Visibility};
use crate::type_hints::{TypeHints, TypeRef};
use ruby_prism::{
    ArrayNode, BlockParameterNode, CallNode, ClassNode, DefNode, ModuleNode, Node,
    SingletonClassNode,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildMode {
    Standalone,
    Bundle,
    PatchBundle,
    RailsTest,
    RailsServer,
}

pub struct CodegenOptions<'a> {
    pub split_parts: usize,
    pub mode: BuildMode,
    pub disallow_eval: bool,
    pub sealed_builtins: bool,
    pub bundle_name: String,
    pub rails_app_dir: Option<String>,
    pub entry_file_id: usize,
    pub type_hints: Option<&'a TypeHints>,
    pub schema_columns: &'a HashSet<String>,
}

pub struct CodegenPart {
    pub bucket: String,
    pub is_gem: bool,
    pub crate_name: String,
    pub path: String,
    pub source: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PatchKind {
    Method = 0,
    DualMethod = 1,
    DualIvarReader = 2,
    DualIvarWriter = 3,
    AttrReader = 4,
    AttrWriter = 5,
    NativeKernelMethod = 6,
}

pub struct PatchEntry {
    pub kind: PatchKind,
    pub owner_path: String,
    pub name: String,
    pub ivar_name: Option<String>,
    pub is_singleton: bool,
    pub yjit_reachable: bool,
    pub visibility: Visibility,
    pub wrapper: Option<String>,
    pub cruby_arity: i8,
    pub fast_fn: Option<String>,
    pub fast_arity: i8,
    pub ov_sym: Option<String>,
    pub file_path: String,
    pub line: i32,
}

#[derive(Clone)]
pub struct LoopEntry {
    pub is_while: bool,
    pub is_flat_map: bool,
    pub res_var: String,
    pub elem_res_var: String,
    pub break_label: String,
    pub next_label: String,
}

#[derive(Clone)]
pub struct Ctx {
    pub part: usize,
    pub file_id: Option<usize>,
    pub rel_path: String,
    pub frozen_string_literal: bool,
    pub method_idx: Option<usize>,
    pub self_expr: String,
    pub nesting_vars: Vec<String>,
    pub nesting_names: Vec<String>,
    pub in_method: bool,
    pub has_frame: bool,
    pub env_var: Option<String>,
    pub env_depth: usize,
    pub captured_map: HashMap<String, (usize, usize)>,
    pub local_vars: Vec<String>,
    pub block_locals: HashSet<String>,
    pub local_rename: HashMap<String, String>,
    pub inline_lambda_ret_label: Option<(String, usize)>,
    pub loop_stack: Vec<LoopEntry>,
    pub in_lambda: bool,
    pub in_c_block: bool,
    pub in_rescue_cb: bool,
    pub in_cold_fallback: bool,
    pub stream_dst_io: Option<String>,
    pub prev_exc_var: Option<String>,
    pub no_block_variant: bool,
    pub in_erb: bool,
    pub erb_rel_path: Option<String>,
    pub erb_bare_locals: Option<HashSet<String>>,
    pub erb_uses_local_assigns: bool,
    pub var_types: HashMap<String, TypeRef>,
    pub cur_visibility: Visibility,
    pub in_sclass: bool,
    pub out: String,
}

pub struct Codegen<'a> {
    pub sema: &'a Sema<'a>,
    pub erb_templates: &'a [ErbTemplateUnit<'a>],
    pub split_parts: usize,
    pub file_parts: Vec<usize>,
    pub erb_parts: Vec<usize>,
    pub mode: BuildMode,
    pub disallow_eval: bool,
    pub sealed_builtins: bool,
    pub bundle_name: String,
    pub rails_app_dir: Option<String>,
    pub entry_file_id: usize,
    pub type_hints: Option<&'a TypeHints>,
    pub schema_columns: &'a HashSet<String>,

    pub id_pool: HashMap<String, usize>,
    pub id_order: Vec<String>,
    pub fstr_pool: HashMap<Vec<u8>, String>,
    pub fstr_order: Vec<(Vec<u8>, String)>,
    pub re_pool: HashMap<(Vec<u8>, i32, bool), String>,
    pub re_order: Vec<((Vec<u8>, i32, bool), String)>,

    pub tmp_seq: usize,
    pub ic_seq: usize,
    pub ivc_seq: usize,
    pub cc_seq: usize,
    pub helper_seq: usize,
    pub label_seq: usize,

    pub part_decls: Vec<String>,
    pub part_defs: Vec<String>,
    pub part_needed_externs: BTreeSet<String>,
    pub main_externs: BTreeSet<String>,
    pub active_parts: Vec<String>,
    pub patch_entries: Vec<PatchEntry>,
    pub const_path_pool: HashMap<(usize, Vec<String>, bool, String), (String, String)>,
}

impl<'a> Codegen<'a> {
    pub fn new(
        sema: &'a Sema<'a>,
        erb_templates: &'a [ErbTemplateUnit<'a>],
        opts: CodegenOptions<'a>,
    ) -> Self {
        let split_parts = opts.split_parts.max(1);
        // Wave 49-4c: Directory-sorted weight-balanced contiguous sharding so
        // models, views, and runtime helpers share L1i/iTLB pages and intra-part calls.
        let mut file_parts = vec![0usize; sema.files.len()];
        if split_parts > 1 && !sema.files.is_empty() {
            let mut file_hot = vec![false; sema.files.len()];
            for m in &sema.methods {
                if m.arity_kind != ArityKind::YarvFallback
                    && (m.yjit_reachable || m.has_native_kernel)
                {
                    if let Some(slot) = file_hot.get_mut(m.file_id) {
                        *slot = true;
                    }
                }
            }
            let mut order: Vec<usize> = (0..sema.files.len()).collect();
            order.sort_by(|&a, &b| {
                file_hot[b]
                    .cmp(&file_hot[a])
                    .then_with(|| sema.files[a].rel_path.cmp(sema.files[b].rel_path))
            });
            let total_w: usize = order.iter().map(|&i| sema.files[i].source.len().max(256)).sum();
            let mut acc = 0usize;
            for fid in order {
                let p = ((acc as u128 * split_parts as u128) / (total_w.max(1) as u128)) as usize;
                file_parts[fid] = p.min(split_parts - 1);
                acc += sema.files[fid].source.len().max(256);
            }
        }
        let mut erb_parts = vec![0usize; erb_templates.len()];
        if split_parts > 1 && !erb_templates.is_empty() {
            let mut order: Vec<usize> = (0..erb_templates.len()).collect();
            order.sort_by(|&a, &b| erb_templates[a].rel_path.cmp(erb_templates[b].rel_path));
            let n = order.len();
            for (rank, eid) in order.into_iter().enumerate() {
                erb_parts[eid] = (rank * split_parts / n).min(split_parts - 1);
            }
        }
        Self {
            sema,
            erb_templates,
            split_parts,
            file_parts,
            erb_parts,
            mode: opts.mode,
            disallow_eval: opts.disallow_eval,
            sealed_builtins: opts.sealed_builtins,
            bundle_name: opts.bundle_name,
            rails_app_dir: opts.rails_app_dir,
            entry_file_id: opts.entry_file_id,
            type_hints: opts.type_hints,
            schema_columns: opts.schema_columns,
            id_pool: HashMap::new(),
            id_order: Vec::new(),
            fstr_pool: HashMap::new(),
            fstr_order: Vec::new(),
            re_pool: HashMap::new(),
            re_order: Vec::new(),
            tmp_seq: 0,
            ic_seq: 0,
            ivc_seq: 0,
            cc_seq: 0,
            helper_seq: 0,
            label_seq: 0,
            part_decls: vec![String::new(); split_parts],
            part_defs: vec![String::new(); split_parts],
            part_needed_externs: BTreeSet::new(),
            main_externs: BTreeSet::new(),
            active_parts: Vec::new(),
            patch_entries: Vec::new(),
            const_path_pool: HashMap::new(),
        }
    }

    pub fn patch_mode(&self) -> bool {
        matches!(
            self.mode,
            BuildMode::PatchBundle | BuildMode::RailsTest | BuildMode::RailsServer
        )
    }

    #[inline]
    pub fn file_part(&self, file_id: usize) -> usize {
        self.file_parts.get(file_id).copied().unwrap_or(0)
    }

    #[inline]
    pub fn erb_part(&self, erb_idx: usize) -> usize {
        self.erb_parts.get(erb_idx).copied().unwrap_or(0)
    }

    #[inline]
    pub fn file_sym(&self, file_id: usize) -> String {
        fnv1a_hex(&[b"file", self.sema.files[file_id].rel_path.as_bytes()])
    }

    fn reset_part_state(&mut self) {
        self.id_pool.clear();
        self.id_order.clear();
        self.fstr_pool.clear();
        self.fstr_order.clear();
        self.re_pool.clear();
        self.re_order.clear();
        self.tmp_seq = 0;
        self.ic_seq = 0;
        self.ivc_seq = 0;
        self.cc_seq = 0;
        self.helper_seq = 0;
        self.label_seq = 0;
        self.part_needed_externs.clear();
        self.patch_entries.clear();
    }

    pub fn emit_literal_pool_items(&self, out: &mut String) {
        if !self.id_order.is_empty() {
            let count = self.id_order.len();
            let mut names = Vec::new();
            let mut offsets = vec![0];
            for name in &self.id_order {
                names.extend_from_slice(name.as_bytes());
                offsets.push(names.len());
            }
            let _ = writeln!(out, "static mut RUBUN_IDS: [ID; {count}] = [0; {count}];");
            let _ = writeln!(out,
                "static RUBUN_ID_POOL: RubunIdPool = unsafe {{ RubunIdPool::new(core::ptr::addr_of_mut!(RUBUN_IDS).cast(), {}, &{:?}) }};",
                Self::rs_bytes(&names), offsets
            );
        }
        // A bundle may include thousands of source files never required at runtime.
        // Keep the literal slots empty until compiled code actually uses them.
        for (bytes, var) in &self.fstr_order {
            let _ = writeln!(
                out,
                "#[inline] unsafe fn {var}() -> VALUE {{ static mut SLOT: VALUE = QNIL; rubun_string_literal(core::ptr::addr_of_mut!(SLOT), {}) }}",
                Self::rs_bytes(bytes)
            );
        }
        for ((pat, flags, binary), var) in &self.re_order {
            let _ = writeln!(
                out,
                "#[inline] unsafe fn {var}() -> VALUE {{ static mut SLOT: VALUE = QNIL; rubun_regexp_literal(core::ptr::addr_of_mut!(SLOT), {}, {flags}, {binary}) }}",
                Self::rs_bytes(pat)
            );
        }
    }

    pub fn generate_parts(
        &mut self,
        out_dir: &Path,
        gem_prefix: Option<&str>,
    ) -> Result<Vec<CodegenPart>, String> {
        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;

        // Stable hash-based bucketing: each file/ERB maps deterministically by rel_path
        // so adding/editing a file only touches its own bucket!
        let mut file_buckets: Vec<Vec<usize>> = vec![Vec::new(); self.split_parts];
        for idx in 0..self.sema.files.len() {
            let b = self.file_part(idx);
            file_buckets[b].push(idx);
        }
        for b in &mut file_buckets {
            b.sort_by(|&a, &c| self.sema.files[a].rel_path.cmp(&self.sema.files[c].rel_path));
        }

        let mut erb_buckets: Vec<Vec<usize>> = vec![Vec::new(); self.split_parts];
        for idx in 0..self.erb_templates.len() {
            let b = self.erb_part(idx);
            erb_buckets[b].push(idx);
        }
        for b in &mut erb_buckets {
            b.sort_by(|&a, &c| self.erb_templates[a].rel_path.cmp(self.erb_templates[c].rel_path));
        }

        let mut parts = Vec::new();
        self.active_parts.clear();

        for p in 0..self.split_parts {
            if file_buckets[p].is_empty() && erb_buckets[p].is_empty() {
                continue;
            }
            let label = match gem_prefix {
                Some(prefix) => format!("{prefix}_{p}"),
                None => p.to_string(),
            };
            self.active_parts.push(label.clone());
            self.reset_part_state();

            let fids = std::mem::take(&mut file_buckets[p]);
            for idx in fids {
                self.emit_file_unit(idx, p);
            }
            let eids = std::mem::take(&mut erb_buckets[p]);
            for &idx in &eids {
                self.emit_erb_template_unit(idx, p);
            }

            if self.patch_mode() {
                let patch_names: Vec<(String, Option<String>)> = self
                    .patch_entries
                    .iter()
                    .map(|e| (e.name.clone(), e.ivar_name.clone()))
                    .collect();
                for (nm, iv) in patch_names {
                    self.intern_id(&nm);
                    if let Some(ivn) = iv {
                        self.intern_id(&ivn);
                    }
                }
            }

            let mut content = String::with_capacity(
                self.part_decls[p].len() + self.part_defs[p].len() + self.id_order.len() * 64 + 1024,
            );
            content.push_str("#![allow(warnings)]\n");
            content.push_str("use rubun_rt::libc::{self, c_char, c_int, c_long, c_void};\n");
            content.push_str("use rubun_rt::*;\n\n");
            if !self.part_needed_externs.is_empty() {
                content.push_str("extern \"C\" {\n");
                for proto in &self.part_needed_externs {
                    content.push_str("    ");
                    content.push_str(proto);
                    content.push('\n');
                }
                content.push_str("}\n\n");
            }
            self.emit_literal_pool_items(&mut content);
            let _ = writeln!(content, "pub fn rubun_touch_part_{label}() {{}}\n");
            content.push_str(&self.part_decls[p]);
            content.push('\n');
            content.push_str(&self.part_defs[p]);
            if self.patch_mode() {
                self.emit_part_patch_registration(&mut content, &label, &eids, gem_prefix.is_some());
            }

            let ppath = out_dir.join(format!("part_{label}.rs"));
            fs::write(&ppath, &content).map_err(|e| e.to_string())?;
            parts.push(CodegenPart {
                crate_name: format!("rubun_part_{label}"),
                bucket: label,
                is_gem: gem_prefix.is_some(),
                path: ppath.to_string_lossy().into_owned(),
                source: content,
            });
        }

        // Reset pools for rubun_main.rs
        self.reset_part_state();
        if !self.patch_mode() && !self.sema.files.is_empty() {
            let entry_sym = self.file_sym(self.entry_file_id);
            self.main_externs
                .insert(format!("pub fn rubun_file_{}_init();", entry_sym));
        }

        Ok(parts)
    }

    // ── Pools & Rust Literal Helpers ────────────────────────────────────────

    pub fn intern_id(&mut self, name: &str) -> String {
        if let Some(index) = self.id_pool.get(name) {
            return format!("RUBUN_ID_POOL.get({index})");
        }
        let index = self.id_order.len();
        self.id_pool.insert(name.to_string(), index);
        self.id_order.push(name.to_string());
        format!("RUBUN_ID_POOL.get({index})")
    }

    pub fn intern_fstr(&mut self, bytes: &[u8]) -> String {
        if let Some(v) = self.fstr_pool.get(bytes) {
            return format!("{v}()");
        }
        let v = format!("rstr_{}", self.fstr_order.len());
        self.fstr_pool.insert(bytes.to_vec(), v.clone());
        self.fstr_order.push((bytes.to_vec(), v.clone()));
        format!("{v}()")
    }

    pub fn intern_regexp(&mut self, pattern: &[u8], flags: i32, ascii_8bit: bool) -> String {
        let is_bin = ascii_8bit || std::str::from_utf8(pattern).is_err();
        let key = (pattern.to_vec(), flags, is_bin);
        if let Some(v) = self.re_pool.get(&key) {
            return format!("{v}()");
        }
        let v = format!("rre_{}", self.re_order.len());
        self.re_pool.insert(key.clone(), v.clone());
        self.re_order.push((key, v.clone()));
        format!("{v}()")
    }

    pub fn next_tmp(&mut self) -> String {
        self.tmp_seq += 1;
        format!("t_{}", self.tmp_seq)
    }

    pub fn next_ic(&mut self) -> String {
        self.ic_seq += 1;
        format!("ic_{}", self.ic_seq)
    }

    pub fn next_ivc(&mut self) -> String {
        self.ivc_seq += 1;
        format!("ivc_{}", self.ivc_seq)
    }

    pub fn next_cc(&mut self) -> String {
        self.cc_seq += 1;
        format!("cc_{}", self.cc_seq)
    }

    pub fn next_helper(&mut self) -> String {
        self.helper_seq += 1;
        format!("rubun_h_{}", self.helper_seq)
    }

    pub fn next_label(&mut self, prefix: &str) -> String {
        self.label_seq += 1;
        format!("'{}_{}", prefix, self.label_seq)
    }

    pub fn rs_bytes(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() + 4);
        out.push_str("b\"");
        for &b in bytes {
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                0x20..=0x7e => out.push(b as char),
                _ => {
                    let _ = write!(out, "\\x{:02x}", b);
                }
            }
        }
        out.push('"');
        out
    }

    pub fn rs_cstr(bytes: &[u8]) -> String {
        let mut with_nul = Vec::with_capacity(bytes.len() + 1);
        with_nul.extend_from_slice(bytes);
        with_nul.push(0);
        format!("({}.as_ptr() as *const c_char)", Self::rs_bytes(&with_nul))
    }

    pub fn rs_ident(name: &str) -> String {
        let mut out = String::with_capacity(name.len() + 3);
        out.push_str("lv_");
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                out.push(ch);
            } else {
                out.push('_');
            }
        }
        out
    }

    pub fn rs_float(v: f64) -> String {
        if v.is_nan() {
            "f64::NAN".to_string()
        } else if v.is_infinite() {
            if v > 0.0 {
                "f64::INFINITY".to_string()
            } else {
                "f64::NEG_INFINITY".to_string()
            }
        } else {
            format!("{:?}_f64", v)
        }
    }

    pub fn vis_to_int(vis: Visibility) -> i32 {
        vis as i32
    }

    pub fn line_of(&self, ctx: &Ctx, offset: usize) -> i32 {
        if let Some(fid) = ctx.file_id {
            offset_to_line(&self.sema.files[fid].line_offsets, offset)
        } else {
            1
        }
    }

    pub fn slice_of(&self, ctx: &Ctx, start: usize, end: usize) -> String {
        if let Some(fid) = ctx.file_id {
            let src = self.sema.files[fid].source;
            let s = start.min(src.len());
            let e = end.min(src.len());
            String::from_utf8_lossy(&src[s..e]).into_owned()
        } else {
            String::new()
        }
    }

    // ── File Unit & ERB Template Unit Emission ──────────────────────────────

    fn emit_file_unit(&mut self, file_idx: usize, part: usize) {
        let unit = &self.sema.files[file_idx];
        let prog = unit.result.node().as_program_node().unwrap();
        let top_locals: Vec<String> = prog.locals().iter().map(cid_string).collect();
        let mut top_captured = HashMap::new();
        for (i, lv) in top_locals.iter().enumerate() {
            top_captured.insert(lv.clone(), (0usize, i + 1));
        }

        let mut ctx = Ctx {
            part,
            file_id: Some(unit.id),
            rel_path: unit.rel_path.to_string(),
            frozen_string_literal: unit.frozen_string_literal,
            method_idx: None,
            self_expr: "rubun_top_self".to_string(),
            nesting_vars: Vec::new(),
            nesting_names: Vec::new(),
            in_method: false,
            has_frame: false,
            env_var: if top_captured.is_empty() {
                None
            } else {
                Some("rubun_top_env".to_string())
            },
            env_depth: 0,
            captured_map: top_captured.clone(),
            local_vars: top_locals,
            block_locals: HashSet::new(),
            local_rename: HashMap::new(),
            inline_lambda_ret_label: None,
            loop_stack: Vec::new(),
            in_lambda: false,
            in_c_block: false,
            in_rescue_cb: false,
            in_cold_fallback: false,
            stream_dst_io: None,
            prev_exc_var: None,
            no_block_variant: false,
            in_erb: false,
            erb_rel_path: None,
            erb_bare_locals: None,
            erb_uses_local_assigns: false,
            var_types: HashMap::new(),
            cur_visibility: Visibility::Public,
            in_sclass: false,
            out: String::new(),
        };

        if self.patch_mode() {
            let root = unit.result.node();
            self.emit_patch_walk(unit.id, &root, &[], false, Visibility::Public, &mut ctx);
        } else {
            if !top_captured.is_empty() {
                let _ = writeln!(
                    ctx.out,
                    "    let rubun_top_env: VALUE = rubun_env_new({}, rubun_top_self);",
                    top_captured.len() + 1
                );
            }
            let stmts = prog.statements();
            self.emit_top_statements(&mut ctx, Some(stmts.as_node()));
            let fsym = self.file_sym(unit.id);
            let mut fn_buf = String::new();
            let _ = writeln!(
                fn_buf,
                "\n#[no_mangle]\npub static mut rubun_fl_{}: u8 = 0;",
                fsym
            );
            let _ = writeln!(
                fn_buf,
                "#[no_mangle]\npub unsafe extern \"C\" fn rubun_file_{}_init() {{",
                fsym
            );
            let _ = writeln!(fn_buf, "    if rubun_fl_{} != 0 {{ return; }}", fsym);
            let _ = writeln!(fn_buf, "    rubun_fl_{} = 1;", fsym);
            fn_buf.push_str(&ctx.out);
            fn_buf.push_str("}\n");
            self.part_defs[part].push_str(&fn_buf);
        }
    }

    fn emit_erb_template_unit(&mut self, erb_idx: usize, part: usize) {
        let tunit = &self.erb_templates[erb_idx];
        let bare_set: HashSet<String> = tunit.bare_call_names.iter().cloned().collect();
        let mut captured_map: HashMap<String, (usize, usize)> = HashMap::new();
        let mut next_slot = 1usize;
        for lv in &tunit.all_locals {
            if tunit.captured_locals.contains(lv) {
                captured_map.insert(lv.clone(), (0usize, next_slot));
                next_slot += 1;
            }
        }
        for nm in &tunit.bare_call_names {
            if tunit.captured_locals.contains(nm) {
                captured_map.insert(format!("__erb_loc_{}", nm), (0usize, next_slot));
                next_slot += 1;
            }
        }

        let env_var = if captured_map.is_empty() {
            None
        } else {
            Some("erb_env".to_string())
        };

        let mut erb_var_types: HashMap<String, TypeRef> = HashMap::new();
        if let Some(hints) = self.type_hints {
            if let Some(eh) = hints.lookup_erb(&tunit.rel_path) {
                for (k, ty) in &eh.locals {
                    if *ty != TypeRef::Untyped {
                        erb_var_types.insert(k.clone(), ty.clone());
                    }
                }
            }
        }

        let mut ctx = Ctx {
            part,
            file_id: None,
            rel_path: tunit.abs_path.to_string(),
            frozen_string_literal: false,
            method_idx: None,
            self_expr: "self_val".to_string(),
            nesting_vars: Vec::new(),
            nesting_names: Vec::new(),
            in_method: true,
            has_frame: false,
            env_var: env_var.clone(),
            env_depth: 0,
            captured_map: captured_map.clone(),
            local_vars: tunit.all_locals.clone(),
            block_locals: HashSet::new(),
            local_rename: HashMap::new(),
            inline_lambda_ret_label: None,
            loop_stack: Vec::new(),
            in_lambda: false,
            in_c_block: false,
            in_rescue_cb: false,
            in_cold_fallback: false,
            stream_dst_io: None,
            prev_exc_var: None,
            no_block_variant: false,
            in_erb: true,
            erb_rel_path: Some(tunit.rel_path.to_string()),
            erb_bare_locals: if bare_set.is_empty() {
                None
            } else {
                Some(bare_set.clone())
            },
            erb_uses_local_assigns: tunit.uses_local_assigns,
            var_types: erb_var_types,
            cur_visibility: Visibility::Public,
            in_sclass: false,
            out: String::new(),
        };

        ctx.out.push_str("    let mut erb_ob: VALUE = output_buffer;\n");
        ctx.out.push_str("    let mut erb_raw_buf: VALUE = raw_buf;\n");

        if let Some(ref ev) = env_var {
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rubun_env_new({}, self_val);",
                ev,
                captured_map.len() + 1
            );
        }

        for lv in &tunit.all_locals {
            if !captured_map.contains_key(lv) {
                let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
            }
        }
        for nm in &tunit.bare_call_names {
            let lkey = format!("__erb_loc_{}", nm);
            if let Some(&(_, slot)) = captured_map.get(&lkey) {
                let _ = writeln!(
                    ctx.out,
                    "    rubun_env_set({}, {}, QUNDEF);",
                    env_var.as_ref().unwrap(),
                    slot
                );
            } else {
                let _ = writeln!(ctx.out, "    let mut {}: VALUE = QUNDEF;", Self::rs_ident(&lkey));
            }
        }

        if tunit.uses_local_assigns {
            ctx.out.push_str(
                "    let local_assigns: VALUE = if local_assigns == QUNDEF { rubun_erb_stack_locals_to_hash_from(_sl_ptr) } else { local_assigns };\n",
            );
            let w1 = self.emit_lvar_write(&ctx, "local_assigns", "local_assigns");
            let _ = writeln!(ctx.out, "    {};", w1);
        } else {
            let w1 = self.emit_lvar_write(&ctx, "local_assigns", "QNIL");
            let _ = writeln!(ctx.out, "    {};", w1);
        }
        let w2 = self.emit_lvar_write(&ctx, "output_buffer", "output_buffer");
        let _ = writeln!(ctx.out, "    {};", w2);

        if tunit.has_strict_locals {
            ctx.out.push_str(
                "    let _sl_is_stack = local_assigns == QUNDEF;\n    if !_sl_is_stack && !rb_type_p(local_assigns, RUBY_T_HASH) { return QUNDEF; }\n",
            );
            if tunit.strict_nokey {
                ctx.out.push_str(
                    "    if _sl_is_stack { if rubun_erb_stack_locals_len_from(_sl_ptr) != 0 { return QUNDEF; } } else if !rhash_empty_p(local_assigns) { return QUNDEF; }\n",
                );
            } else {
                ctx.out.push_str("    let mut _sl_matched: usize = 0;\n");
                for k in &tunit.strict_req_keys {
                    let tv = self.next_tmp();
                    let kid = self.intern_id(k);
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = if _sl_is_stack {{ rubun_erb_stack_local_get_from(_sl_ptr, {}) }} else {{ rb_hash_lookup2(local_assigns, id2sym({}), QUNDEF) }};",
                        tv, kid, kid
                    );
                    let _ = writeln!(ctx.out, "    if {} == QUNDEF {{ return QUNDEF; }}", tv);
                    ctx.out.push_str("    _sl_matched += 1;\n");
                    let wk = self.emit_lvar_write(&ctx, k, &tv);
                    let _ = writeln!(ctx.out, "    {};", wk);
                }

                // Collect optional keyword default AST nodes from strict_result
                let mut opt_tmps: Vec<(String, String)> = Vec::new();
                for k in &tunit.strict_opt_keys {
                    let tv = self.next_tmp();
                    let kid = self.intern_id(k);
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = if _sl_is_stack {{ rubun_erb_stack_local_get_from(_sl_ptr, {}) }} else {{ rb_hash_lookup2(local_assigns, id2sym({}), QUNDEF) }};",
                        tv, kid, kid
                    );
                    let _ = writeln!(ctx.out, "    if {} != QUNDEF {{ _sl_matched += 1; }}", tv);
                    opt_tmps.push((k.clone(), tv));
                }
                ctx.out.push_str(
                    "    let _sl_total = if _sl_is_stack { rubun_erb_stack_locals_len_from(_sl_ptr) } else { rhash_size(local_assigns) };\n    if _sl_total != _sl_matched { return QUNDEF; }\n",
                );

                if let Some(ref sl_res) = tunit.strict_result {
                    let sl_prog = sl_res.node().as_program_node().unwrap();
                    let sl_def = sl_prog
                        .statements()
                        .body()
                        .first()
                        .unwrap()
                        .as_def_node()
                        .unwrap();
                    let sl_params = sl_def.parameters().unwrap();
                    let mut opt_idx = 0usize;
                    for kw in sl_params.keywords().iter() {
                        if let Some(ok) = kw.as_optional_keyword_parameter_node() {
                            let (ref k, ref tv) = opt_tmps[opt_idx];
                            opt_idx += 1;
                            let _ = writeln!(ctx.out, "    if {} != QUNDEF {{", tv);
                            let wk1 = self.emit_lvar_write(&ctx, k, tv);
                            let _ = writeln!(ctx.out, "        {};", wk1);
                            ctx.out.push_str("    } else {\n");
                            let dv = self.emit_expr(&mut ctx, &ok.value());
                            let wk2 = self.emit_lvar_write(&ctx, k, &dv);
                            let _ = writeln!(ctx.out, "        {};", wk2);
                            ctx.out.push_str("    }\n");
                        }
                    }
                }
            }
        } else if !tunit.assigned_locals.is_empty() || !tunit.bare_call_names.is_empty() {
            ctx.out.push_str("    if local_assigns == QUNDEF {\n");
            for lv in &tunit.assigned_locals {
                let tv = self.next_tmp();
                let lvid = self.intern_id(lv);
                let _ = writeln!(
                    ctx.out,
                    "        let {}: VALUE = rubun_erb_stack_local_get_from(_sl_ptr, {});",
                    tv, lvid
                );
                let wlv = self.emit_lvar_write(&ctx, lv, &tv);
                let _ = writeln!(ctx.out, "        if {} != QUNDEF {{ {}; }}", tv, wlv);
            }
            for nm in &tunit.bare_call_names {
                let lkey = format!("__erb_loc_{}", nm);
                let nmid = self.intern_id(nm);
                let expr = format!("rubun_erb_stack_local_get_from(_sl_ptr, {})", nmid);
                let wnm = self.emit_lvar_write(&ctx, &lkey, &expr);
                let _ = writeln!(ctx.out, "        {};", wnm);
            }
            ctx.out.push_str(
                "    } else if rb_type_p(local_assigns, RUBY_T_HASH) && !rhash_empty_p(local_assigns) {\n",
            );
            for lv in &tunit.assigned_locals {
                let tv = self.next_tmp();
                let lvid = self.intern_id(lv);
                let _ = writeln!(
                    ctx.out,
                    "        let {}: VALUE = rb_hash_lookup2(local_assigns, id2sym({}), QUNDEF);",
                    tv, lvid
                );
                let wlv = self.emit_lvar_write(&ctx, lv, &tv);
                let _ = writeln!(ctx.out, "        if {} != QUNDEF {{ {}; }}", tv, wlv);
            }
            for nm in &tunit.bare_call_names {
                let lkey = format!("__erb_loc_{}", nm);
                let nmid = self.intern_id(nm);
                let expr = format!("rb_hash_lookup2(local_assigns, id2sym({}), QUNDEF)", nmid);
                let wnm = self.emit_lvar_write(&ctx, &lkey, &expr);
                let _ = writeln!(ctx.out, "        {};", wnm);
            }
            ctx.out.push_str("    }\n");
        }

        if tunit.uses_tag_fusion {
            let mut cond = "nil_p(erb_raw_buf) || rubun_erb_tag_ok(self_val) == 0".to_string();
            if bare_set.contains("tag") {
                let lv = self.lvar_lvalue(&ctx, "__erb_loc_tag");
                let _ = write!(cond, " || {} != QUNDEF", lv);
            }
            let _ = writeln!(ctx.out, "    if {} {{ return QUNDEF; }}", cond);
        }

        let prog = tunit.result.node().as_program_node().unwrap();
        let def_node = prog
            .statements()
            .body()
            .first()
            .unwrap()
            .as_def_node()
            .unwrap();
        let body = def_node.body().unwrap();
        let res = self.emit_expr(&mut ctx, &body);
        let _ = writeln!(ctx.out, "    {}", res);

        let mut fn_buf = String::with_capacity(ctx.out.len() + 128);
        let _ = writeln!(
            fn_buf,
            "\n#[no_mangle]\npub unsafe extern \"C\" fn {}(self_val: VALUE, local_assigns: VALUE, output_buffer: VALUE, raw_buf: VALUE, _sl_ptr: *const RubunErbStackLocals) -> VALUE {{",
            tunit.c_name
        );
        fn_buf.push_str(&ctx.out);
        fn_buf.push_str("}\n");
        self.part_defs[part].push_str(&fn_buf);
    }

    pub fn emit_erb_static_lit(&mut self, ctx: &mut Ctx, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let ascii_only = if bytes.iter().all(|&b| b < 0x80) { 1 } else { 0 };
        let fstr = self.intern_fstr(bytes);
        let ic = self.next_ic();
        let sa_id = self.intern_id("safe_append=");
        ctx.out.push_str("    if !nil_p(erb_raw_buf) {\n");
        let mut off = 0usize;
        while off < bytes.len() {
            let end = (off + 4096).min(bytes.len());
            let chunk = &bytes[off..end];
            let _ = writeln!(
                ctx.out,
                "        rubun_erb_cat_lit(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {});",
                Self::rs_bytes(chunk),
                chunk.len(),
                ascii_only
            );
            off = end;
        }
        ctx.out.push_str("    } else {\n");
        let _ = writeln!(ctx.out, "        static mut {}: RubunIC = RubunIC::new();", ic);
        let _ = writeln!(
            ctx.out,
            "        rubun_ic_call1(core::ptr::addr_of_mut!({}), erb_ob, {}, {});",
            ic, sa_id, fstr
        );
        ctx.out.push_str("    }\n");
    }

    pub fn emit_erb_fused_tag(&mut self, ctx: &mut Ctx, fused: FusedTag<'a>) {
        let elem = fused.elem;
        let is_void = fused.is_void;
        let escape_i: i32 = if fused.escape { 1 } else { 0 };

        let mut static_buf = format!("<{}", elem);
        let flush_static = |out: &mut String, sbuf: &mut String| {
            if !sbuf.is_empty() {
                let bytes = sbuf.as_bytes();
                let ascii = if bytes.iter().all(|&b| b < 0x80) { 1 } else { 0 };
                let _ = writeln!(
                    out,
                    "    rubun_erb_cat_lit(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {});",
                    Self::rs_bytes(bytes),
                    bytes.len(),
                    ascii
                );
                sbuf.clear();
            }
        };
        let escape_static_val = |s: &str| -> String {
            if escape_i == 1 {
                escape_html_static(s)
            } else {
                s.replace('"', "&quot;")
            }
        };

        if let Some(ref kw_node) = fused.kw_node {
            for el in kw_node.elements().iter() {
                if let Some(splat) = el.as_assoc_splat_node() {
                    flush_static(&mut ctx.out, &mut static_buf);
                    let sv = match splat.value() {
                        Some(v) => self.emit_expr(ctx, &v),
                        None => "QNIL".to_string(),
                    };
                    let _ = writeln!(
                        ctx.out,
                        "    rubun_erb_cat_tag_options_hash(erb_raw_buf, {}, {});",
                        sv, escape_i
                    );
                    continue;
                }
                let Some(assoc) = el.as_assoc_node() else { continue };
                let Some(kname) = static_key_name(&assoc.key()) else { continue };
                if kname.trim().is_empty() || kname == "escape" {
                    continue;
                }
                let val_node = assoc.value();

                if kname == "data" && val_node.as_hash_node().is_some() {
                    let subh = val_node.as_hash_node().unwrap();
                    for sub in subh.elements().iter() {
                        let Some(sub_a) = sub.as_assoc_node() else { continue };
                        let Some(sk) = static_key_name(&sub_a.key()) else { continue };
                        if sk.trim().is_empty() {
                            continue;
                        }
                        let dk = sk.replace('_', "-");
                        let sv_node = sub_a.value();
                        if sv_node.as_nil_node().is_some() {
                            continue;
                        } else if let Some(s) = sv_node.as_string_node() {
                            let _ = write!(
                                static_buf,
                                " data-{}=\"{}\"",
                                dk,
                                escape_static_val(&bytes_string(s.unescaped()))
                            );
                        } else if let Some(s) = sv_node.as_symbol_node() {
                            let _ = write!(
                                static_buf,
                                " data-{}=\"{}\"",
                                dk,
                                escape_static_val(&bytes_string(s.unescaped()))
                            );
                        } else if let Some(intn) = sv_node.as_integer_node() {
                            if let Some(iv) = integer_to_i64(&intn.value()) {
                                let _ = write!(static_buf, " data-{}=\"{}\"", dk, iv);
                            } else {
                                flush_static(&mut ctx.out, &mut static_buf);
                                let dv = self.emit_expr(ctx, &sv_node);
                                let pref = format!(" data-{}=\"", dk);
                                let _ = writeln!(
                                    ctx.out,
                                    "    rubun_erb_cat_data_attr(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {}, {});",
                                    Self::rs_bytes(pref.as_bytes()),
                                    pref.len(),
                                    dv,
                                    escape_i
                                );
                            }
                        } else if sv_node.as_true_node().is_some() {
                            let _ = write!(static_buf, " data-{}=\"true\"", dk);
                        } else if sv_node.as_false_node().is_some() {
                            let _ = write!(static_buf, " data-{}=\"false\"", dk);
                        } else {
                            flush_static(&mut ctx.out, &mut static_buf);
                            let dv = self.emit_expr(ctx, &sv_node);
                            let pref = format!(" data-{}=\"", dk);
                            let _ = writeln!(
                                ctx.out,
                                "    rubun_erb_cat_data_attr(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {}, {});",
                                Self::rs_bytes(pref.as_bytes()),
                                pref.len(),
                                dv,
                                escape_i
                            );
                        }
                    }
                } else if kname == "aria" && val_node.as_hash_node().is_some() {
                    let subh = val_node.as_hash_node().unwrap();
                    for sub in subh.elements().iter() {
                        let Some(sub_a) = sub.as_assoc_node() else { continue };
                        let Some(sk) = static_key_name(&sub_a.key()) else { continue };
                        if sk.trim().is_empty() {
                            continue;
                        }
                        let ak = sk.replace('_', "-");
                        let sv_node = sub_a.value();
                        if sv_node.as_nil_node().is_some() {
                            continue;
                        } else if let Some(s) = sv_node.as_string_node() {
                            let _ = write!(
                                static_buf,
                                " aria-{}=\"{}\"",
                                ak,
                                escape_static_val(&bytes_string(s.unescaped()))
                            );
                        } else if let Some(s) = sv_node.as_symbol_node() {
                            let _ = write!(
                                static_buf,
                                " aria-{}=\"{}\"",
                                ak,
                                escape_static_val(&bytes_string(s.unescaped()))
                            );
                        } else if let Some(intn) = sv_node.as_integer_node() {
                            if let Some(iv) = integer_to_i64(&intn.value()) {
                                let _ = write!(static_buf, " aria-{}=\"{}\"", ak, iv);
                            } else {
                                flush_static(&mut ctx.out, &mut static_buf);
                                let av = self.emit_expr(ctx, &sv_node);
                                let pref = format!(" aria-{}=\"", ak);
                                let _ = writeln!(
                                    ctx.out,
                                    "    rubun_erb_cat_aria_attr(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {}, {});",
                                    Self::rs_bytes(pref.as_bytes()),
                                    pref.len(),
                                    av,
                                    escape_i
                                );
                            }
                        } else if sv_node.as_true_node().is_some() {
                            let _ = write!(static_buf, " aria-{}=\"true\"", ak);
                        } else if sv_node.as_false_node().is_some() {
                            let _ = write!(static_buf, " aria-{}=\"false\"", ak);
                        } else {
                            flush_static(&mut ctx.out, &mut static_buf);
                            let av = self.emit_expr(ctx, &sv_node);
                            let pref = format!(" aria-{}=\"", ak);
                            let _ = writeln!(
                                ctx.out,
                                "    rubun_erb_cat_aria_attr(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {}, {});",
                                Self::rs_bytes(pref.as_bytes()),
                                pref.len(),
                                av,
                                escape_i
                            );
                        }
                    }
                } else if is_boolean_attr(&kname) {
                    if val_node.as_true_node().is_some() {
                        let _ = write!(static_buf, " {}=\"{}\"", kname, kname);
                    } else if val_node.as_false_node().is_some() || val_node.as_nil_node().is_some()
                    {
                        continue;
                    } else {
                        flush_static(&mut ctx.out, &mut static_buf);
                        let bv = self.emit_expr(ctx, &val_node);
                        let blit = format!(" {}=\"{}\"", kname, kname);
                        let _ = writeln!(
                            ctx.out,
                            "    rubun_erb_cat_bool_attr(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {});",
                            Self::rs_bytes(blit.as_bytes()),
                            blit.len(),
                            bv
                        );
                    }
                } else if kname == "class" {
                    if val_node.as_nil_node().is_some() {
                        continue;
                    } else if let Some(s) = val_node.as_string_node() {
                        let _ = write!(
                            static_buf,
                            " class=\"{}\"",
                            escape_static_val(&bytes_string(s.unescaped()))
                        );
                    } else if let Some(s) = val_node.as_symbol_node() {
                        let _ = write!(
                            static_buf,
                            " class=\"{}\"",
                            escape_static_val(&bytes_string(s.unescaped()))
                        );
                    } else if let Some(ary) = val_node.as_array_node() {
                        if !ary.elements().iter().any(|e| e.as_splat_node().is_some()) {
                            static_buf.push_str(" class=\"");
                            flush_static(&mut ctx.out, &mut static_buf);
                            self.emit_erb_fused_class_array(ctx, &ary, escape_i);
                            static_buf.push('"');
                        } else {
                            flush_static(&mut ctx.out, &mut static_buf);
                            let cv = self.emit_expr(ctx, &val_node);
                            let _ = writeln!(
                                ctx.out,
                                "    rubun_erb_cat_class_attr(erb_raw_buf, {}, {});",
                                cv, escape_i
                            );
                        }
                    } else {
                        flush_static(&mut ctx.out, &mut static_buf);
                        let cv = self.emit_expr(ctx, &val_node);
                        let _ = writeln!(
                            ctx.out,
                            "    rubun_erb_cat_class_attr(erb_raw_buf, {}, {});",
                            cv, escape_i
                        );
                    }
                } else if val_node.as_nil_node().is_some() {
                    continue;
                } else if let Some(s) = val_node.as_string_node() {
                    let _ = write!(
                        static_buf,
                        " {}=\"{}\"",
                        kname,
                        escape_static_val(&bytes_string(s.unescaped()))
                    );
                } else if let Some(s) = val_node.as_symbol_node() {
                    let _ = write!(
                        static_buf,
                        " {}=\"{}\"",
                        kname,
                        escape_static_val(&bytes_string(s.unescaped()))
                    );
                } else if let Some(intn) = val_node.as_integer_node() {
                    if let Some(iv) = integer_to_i64(&intn.value()) {
                        let _ = write!(static_buf, " {}=\"{}\"", kname, iv);
                    } else {
                        flush_static(&mut ctx.out, &mut static_buf);
                        let av = self.emit_expr(ctx, &val_node);
                        let pref = format!(" {}=\"", kname);
                        let _ = writeln!(
                            ctx.out,
                            "    rubun_erb_cat_attr(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {}, {});",
                            Self::rs_bytes(pref.as_bytes()),
                            pref.len(),
                            av,
                            escape_i
                        );
                    }
                } else if val_node.as_true_node().is_some() {
                    let _ = write!(static_buf, " {}=\"true\"", kname);
                } else if val_node.as_false_node().is_some() {
                    let _ = write!(static_buf, " {}=\"false\"", kname);
                } else {
                    flush_static(&mut ctx.out, &mut static_buf);
                    let av = self.emit_expr(ctx, &val_node);
                    let pref = format!(" {}=\"", kname);
                    let _ = writeln!(
                        ctx.out,
                        "    rubun_erb_cat_attr(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {}, {});",
                        Self::rs_bytes(pref.as_bytes()),
                        pref.len(),
                        av,
                        escape_i
                    );
                }
            }
        }

        static_buf.push('>');
        if elem == "textarea" {
            static_buf.push('\n');
        }

        if is_void {
            flush_static(&mut ctx.out, &mut static_buf);
            return;
        }

        if let Some(blk) = fused.block_node {
            flush_static(&mut ctx.out, &mut static_buf);
            for lv in blk.locals().iter() {
                let lvs = cid_str(&lv);
                if lvs == "local_assigns" || lvs == "output_buffer" {
                    continue;
                }
                if ctx.local_vars.iter().any(|x| x == lvs) {
                    let w = self.emit_lvar_write(ctx, lvs, "QNIL");
                    let _ = writeln!(ctx.out, "    {};", w);
                }
            }
            if let Some(body) = blk.body() {
                let v = self.emit_expr(ctx, &body);
                if !matches!(v.as_str(), "QNIL" | "QTRUE" | "QFALSE" | "erb_ob") {
                    let _ = writeln!(ctx.out, "    let _ = {};", v);
                }
            }
            let close_s = format!("</{}>", elem);
            let _ = writeln!(
                ctx.out,
                "    rubun_erb_cat_lit(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, 1);",
                Self::rs_bytes(close_s.as_bytes()),
                close_s.len()
            );
        } else if let Some(cnode) = fused.content_node {
            if let Some(s) = cnode.as_string_node() {
                let raw_s = bytes_string(s.unescaped());
                let cs = if escape_i == 1 {
                    escape_html_static(&raw_s)
                } else {
                    raw_s
                };
                static_buf.push_str(&cs);
                let _ = write!(static_buf, "</{}>", elem);
                flush_static(&mut ctx.out, &mut static_buf);
            } else if cnode.as_nil_node().is_some() {
                let _ = write!(static_buf, "</{}>", elem);
                flush_static(&mut ctx.out, &mut static_buf);
            } else {
                flush_static(&mut ctx.out, &mut static_buf);
                let cv = self.emit_expr(ctx, &cnode);
                if escape_i == 1 {
                    let _ = writeln!(ctx.out, "    rubun_erb_append_expr(erb_ob, erb_raw_buf, {});", cv);
                } else {
                    let _ = writeln!(
                        ctx.out,
                        "    rubun_erb_append_safe_expr(erb_ob, erb_raw_buf, {});",
                        cv
                    );
                }
                let close_s = format!("</{}>", elem);
                let _ = writeln!(
                    ctx.out,
                    "    rubun_erb_cat_lit(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, 1);",
                    Self::rs_bytes(close_s.as_bytes()),
                    close_s.len()
                );
            }
        } else {
            let _ = write!(static_buf, "</{}>", elem);
            flush_static(&mut ctx.out, &mut static_buf);
        }
    }

    fn emit_erb_fused_class_array(&mut self, ctx: &mut Ctx, ary_node: &ArrayNode<'a>, escape_i: i32) {
        let cc = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: c_int = 0;", cc);
        for item in ary_node.elements().iter() {
            if item.as_nil_node().is_some() || item.as_false_node().is_some() {
                continue;
            }
            if let Some(s) = item.as_string_node() {
                let raw_tok = bytes_string(s.unescaped());
                if raw_tok.trim().is_empty() {
                    continue;
                }
                let tok = if escape_i == 1 {
                    escape_html_static(&raw_tok)
                } else {
                    raw_tok.replace('"', "&quot;")
                };
                let ascii = if tok.is_ascii() { 1 } else { 0 };
                let _ = writeln!(
                    ctx.out,
                    "    if {} > 0 {{ rubun_erb_cat_lit(erb_raw_buf, b\" \".as_ptr() as *const c_char, 1, 1); }} {} += 1;",
                    cc, cc
                );
                let _ = writeln!(
                    ctx.out,
                    "    rubun_erb_cat_lit(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {});",
                    Self::rs_bytes(tok.as_bytes()),
                    tok.len(),
                    ascii
                );
            } else if let Some(s) = item.as_symbol_node() {
                let raw_tok = bytes_string(s.unescaped());
                if raw_tok.trim().is_empty() {
                    continue;
                }
                let tok = if escape_i == 1 {
                    escape_html_static(&raw_tok)
                } else {
                    raw_tok.replace('"', "&quot;")
                };
                let ascii = if tok.is_ascii() { 1 } else { 0 };
                let _ = writeln!(
                    ctx.out,
                    "    if {} > 0 {{ rubun_erb_cat_lit(erb_raw_buf, b\" \".as_ptr() as *const c_char, 1, 1); }} {} += 1;",
                    cc, cc
                );
                let _ = writeln!(
                    ctx.out,
                    "    rubun_erb_cat_lit(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {});",
                    Self::rs_bytes(tok.as_bytes()),
                    tok.len(),
                    ascii
                );
            } else if let Some(h) = item.as_hash_node() {
                let all_static = h.elements().iter().all(|e| {
                    e.as_assoc_node()
                        .and_then(|a| static_key_name(&a.key()))
                        .is_some()
                });
                if all_static {
                    for sub in h.elements().iter() {
                        let a = sub.as_assoc_node().unwrap();
                        let sk = static_key_name(&a.key()).unwrap();
                        if sk.trim().is_empty() {
                            continue;
                        }
                        let cond = self.emit_expr(ctx, &a.value());
                        let tok = if escape_i == 1 {
                            escape_html_static(&sk)
                        } else {
                            sk.replace('"', "&quot;")
                        };
                        let ascii = if tok.is_ascii() { 1 } else { 0 };
                        let _ = writeln!(ctx.out, "    if rtest({}) {{", cond);
                        let _ = writeln!(
                            ctx.out,
                            "        if {} > 0 {{ rubun_erb_cat_lit(erb_raw_buf, b\" \".as_ptr() as *const c_char, 1, 1); }} {} += 1;",
                            cc, cc
                        );
                        let _ = writeln!(
                            ctx.out,
                            "        rubun_erb_cat_lit(erb_raw_buf, {}.as_ptr() as *const c_char, {} as c_long, {});",
                            Self::rs_bytes(tok.as_bytes()),
                            tok.len(),
                            ascii
                        );
                        ctx.out.push_str("    }\n");
                    }
                } else {
                    let hv = self.emit_expr(ctx, &item);
                    let _ = writeln!(
                        ctx.out,
                        "    rubun_erb_cat_class_item(erb_raw_buf, {}, &mut {}, {});",
                        hv, cc, escape_i
                    );
                }
            } else {
                let iv = self.emit_expr(ctx, &item);
                let _ = writeln!(
                    ctx.out,
                    "    rubun_erb_cat_class_item(erb_raw_buf, {}, &mut {}, {});",
                    iv, cc, escape_i
                );
            }
        }
    }

    // ── Patch Mode Walk ─────────────────────────────────────────────────────

    fn emit_patch_walk(
        &mut self,
        file_id: usize,
        node: &Node<'a>,
        nesting: &[String],
        in_sclass: bool,
        vis: Visibility,
        ctx: &mut Ctx,
    ) {
        if let Some(prog) = node.as_program_node() {
            self.emit_patch_walk(
                file_id,
                &prog.statements().as_node(),
                nesting,
                in_sclass,
                vis,
                ctx,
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
                self.emit_patch_walk(file_id, &stmt, nesting, in_sclass, cur_vis, ctx);
            }
        } else if let Some(mn) = node.as_module_node() {
            let new_nest = match resolve_const_path_str(nesting, &mn.constant_path()) {
                Some(mp) => mp.split("::").map(|s| s.to_string()).collect::<Vec<_>>(),
                None => nesting.to_vec(),
            };
            if let Some(body) = mn.body() {
                self.emit_patch_walk(file_id, &body, &new_nest, false, Visibility::Public, ctx);
            }
        } else if let Some(cn) = node.as_class_node() {
            let new_nest = match resolve_const_path_str(nesting, &cn.constant_path()) {
                Some(cp) => cp.split("::").map(|s| s.to_string()).collect::<Vec<_>>(),
                None => nesting.to_vec(),
            };
            if let Some(body) = cn.body() {
                self.emit_patch_walk(file_id, &body, &new_nest, false, Visibility::Public, ctx);
            }
        } else if let Some(sc) = node.as_singleton_class_node() {
            if sc.expression().as_self_node().is_some() {
                if let Some(body) = sc.body() {
                    self.emit_patch_walk(file_id, &body, nesting, true, Visibility::Public, ctx);
                }
            }
        } else if let Some(bn) = node.as_begin_node() {
            if let Some(s) = bn.statements() {
                self.emit_patch_walk(file_id, &s.as_node(), nesting, in_sclass, vis, ctx);
            }
        } else if let Some(dn) = node.as_def_node() {
            let key = loc_key(file_id, &dn.location());
            let Some(&midx) = self.sema.node_to_method.get(&key) else {
                return;
            };
            let info = &self.sema.methods[midx];
            if info.arity_kind == ArityKind::YarvFallback
                || info.owner_path.is_empty()
                || info.ambiguous
                || info.conditional
            {
                return;
            }
            let file_path = self.sema.files[info.file_id].path.to_string();
            let line = dn.location().start_line();
            let owner_path = info.owner_path.clone();
            let name = info.name.clone();
            let is_singleton = info.is_singleton;
            let visibility = info.visibility;
            let ov_sym = info.ov_sym.clone();
            let arity_kind = info.arity_kind;
            let dual_entry = info.dual_entry;
            let dual_ivar = info.dual_ivar_name.clone();
            let has_native_kernel = info.has_native_kernel;
            let yjit_reachable = info.yjit_reachable;
            let needs_cfunc_frame = info.needs_cfunc_frame;

            if arity_kind == ArityKind::MemoIvarReader {
                let is_native_kernel = self.sema.methods[midx].timestamp_ivar_reader.is_some()
                    || self.sema.methods[midx].date_ivar_reader.is_some()
                    || self.sema.methods[midx]
                        .guarded_ivar_reader
                        .as_ref()
                        .map_or(false, |g| !g.2 && g.3.is_some());
                let fast_fn = self.emit_memo_ivar_function(midx, ctx.part);
                self.patch_entries.push(PatchEntry {
                    kind: if is_native_kernel {
                        PatchKind::NativeKernelMethod
                    } else {
                        PatchKind::DualMethod
                    },
                    owner_path,
                    name,
                    ivar_name: None,
                    is_singleton,
                    yjit_reachable: yjit_reachable || is_native_kernel,
                    visibility,
                    wrapper: if is_native_kernel { Some(fast_fn.clone()) } else { None },
                    cruby_arity: 0,
                    fast_fn: Some(fast_fn),
                    fast_arity: 0,
                    ov_sym: Some(ov_sym),
                    file_path,
                    line,
                });
            } else if matches!(dual_entry, DualEntry::IvarReader | DualEntry::IvarWriter) {
                let is_r = dual_entry == DualEntry::IvarReader;
                self.patch_entries.push(PatchEntry {
                    kind: if is_r {
                        PatchKind::DualIvarReader
                    } else {
                        PatchKind::DualIvarWriter
                    },
                    owner_path,
                    name,
                    ivar_name: dual_ivar,
                    is_singleton,
                    yjit_reachable: true,
                    visibility,
                    wrapper: None,
                    cruby_arity: 0,
                    fast_fn: None,
                    fast_arity: if is_r { -2 } else { -3 },
                    ov_sym: None,
                    file_path,
                    line,
                });
            } else if dual_entry == DualEntry::Method {
                let (wrapper_name, cruby_arity, fast_fn, fast_arity) =
                    self.emit_method_function(midx, ctx.part);
                self.patch_entries.push(PatchEntry {
                    kind: PatchKind::DualMethod,
                    owner_path,
                    name,
                    ivar_name: None,
                    is_singleton,
                    yjit_reachable,
                    visibility,
                    wrapper: Some(wrapper_name),
                    cruby_arity,
                    fast_fn: Some(fast_fn),
                    fast_arity,
                    ov_sym: Some(ov_sym),
                    file_path,
                    line,
                });
            } else {
                let (wrapper_name, cruby_arity, fast_fn, fast_arity) =
                    self.emit_method_function(midx, ctx.part);
                let (eff_fast_fn, eff_fast_arity) = if needs_cfunc_frame {
                    (None, -4)
                } else {
                    (Some(fast_fn), fast_arity)
                };
                self.patch_entries.push(PatchEntry {
                    kind: if has_native_kernel {
                        PatchKind::NativeKernelMethod
                    } else {
                        PatchKind::Method
                    },
                    owner_path,
                    name,
                    ivar_name: None,
                    is_singleton,
                    yjit_reachable: yjit_reachable || has_native_kernel,
                    visibility,
                    wrapper: Some(wrapper_name),
                    cruby_arity,
                    fast_fn: eff_fast_fn,
                    fast_arity: eff_fast_arity,
                    ov_sym: Some(ov_sym),
                    file_path,
                    line,
                });
            }
        } else if let Some(c) = node.as_call_node() {
            let nm = cid_str(&c.name());
            if matches!(nm, "attr_reader" | "attr_writer" | "attr_accessor") && !in_sclass {
                let key = loc_key(file_id, &c.location());
                if let Some(attr_idxs) = self.sema.node_to_attrs.get(&key) {
                    let file_path = self.sema.files[file_id].path.to_string();
                    let line = c.location().start_line();
                    for &ai in attr_idxs {
                        let a = &self.sema.attrs[ai];
                        let is_r = a.kind == AttrKind::Reader;
                        self.patch_entries.push(PatchEntry {
                            kind: if is_r {
                                PatchKind::AttrReader
                            } else {
                                PatchKind::AttrWriter
                            },
                            owner_path: a.owner_path.clone(),
                            name: a.method_name.clone(),
                            ivar_name: Some(a.ivar_name.clone()),
                            is_singleton: false,
                            yjit_reachable: true,
                            visibility: a.visibility,
                            wrapper: None,
                            cruby_arity: 0,
                            fast_fn: None,
                            fast_arity: if is_r { -2 } else { -3 },
                            ov_sym: None,
                            file_path: file_path.clone(),
                            line,
                        });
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
                        let mut cm = nesting.to_vec();
                        cm.push("ClassMethods".to_string());
                        self.emit_patch_walk(file_id, &body, &cm, false, Visibility::Public, ctx);
                    }
                }
            }
        } else if let Some(cw) = node.as_constant_write_node() {
            let mut cls_nest = nesting.to_vec();
            cls_nest.push(cid_string(cw.name()));
            self.maybe_patch_walk_struct_or_data_block(file_id, &cw.value(), &cls_nest, ctx);
        } else if let Some(cpw) = node.as_constant_path_write_node() {
            if let Some(cp) = resolve_const_path_str(nesting, &cpw.target().as_node()) {
                let cls_nest: Vec<String> = cp.split("::").map(|s| s.to_string()).collect();
                self.maybe_patch_walk_struct_or_data_block(file_id, &cpw.value(), &cls_nest, ctx);
            }
        }
    }

    fn maybe_patch_walk_struct_or_data_block(
        &mut self,
        file_id: usize,
        rhs: &Node<'a>,
        cls_nest: &[String],
        ctx: &mut Ctx,
    ) {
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
            self.emit_patch_walk(file_id, &body, cls_nest, false, Visibility::Public, ctx);
        }
    }

    // ── Top-Level / Class / Module Statement Emission ───────────────────────

    pub fn emit_top_statements(&mut self, ctx: &mut Ctx, stmts_node: Option<Node<'a>>) -> String {
        let Some(node) = stmts_node else {
            return "QNIL".to_string();
        };
        let Some(stmts) = node.as_statements_node() else {
            return self.emit_top_stmt(ctx, &node);
        };
        let mut last = "QNIL".to_string();
        for stmt in stmts.body().iter() {
            if !ctx.in_method {
                if let Some(c) = stmt.as_call_node() {
                    if c.receiver().is_none() && c.arguments().is_none() && c.block().is_none() {
                        match cid_str(&c.name()) {
                            "private" => {
                                ctx.cur_visibility = Visibility::Private;
                                last = "QNIL".to_string();
                                continue;
                            }
                            "protected" => {
                                ctx.cur_visibility = Visibility::Protected;
                                last = "QNIL".to_string();
                                continue;
                            }
                            "public" => {
                                ctx.cur_visibility = Visibility::Public;
                                last = "QNIL".to_string();
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
            }
            last = self.emit_top_stmt(ctx, &stmt);
        }
        last
    }

    pub fn emit_top_stmt(&mut self, ctx: &mut Ctx, node: &Node<'a>) -> String {
        if let Some(mn) = node.as_module_node() {
            self.emit_module_node(ctx, &mn)
        } else if let Some(cn) = node.as_class_node() {
            self.emit_class_node(ctx, &cn)
        } else if let Some(sc) = node.as_singleton_class_node() {
            self.emit_singleton_class_node(ctx, &sc)
        } else if let Some(dn) = node.as_def_node() {
            self.emit_def_node(ctx, &dn)
        } else if let Some(c) = node.as_call_node() {
            if c.receiver().is_none() && cid_str(&c.name()) == "require_relative" {
                if let Some(args) = c.arguments() {
                    let list = args.arguments();
                    if list.len() == 1 {
                        if let Some(s) = list.first().and_then(|n| n.as_string_node()) {
                            let rel = bytes_string(s.unescaped());
                            if let Some(fid) = ctx.file_id {
                                if let Some(&target_id) =
                                    self.sema.files[fid].require_relatives.get(&rel)
                                {
                                    let t = self.next_tmp();
                                    let target_sym = self.file_sym(target_id);
                                    if self.file_part(target_id) != ctx.part {
                                        self.part_needed_externs.insert(format!(
                                            "pub static mut rubun_fl_{}: u8;",
                                            target_sym
                                        ));
                                        self.part_needed_externs.insert(format!(
                                            "pub fn rubun_file_{}_init();",
                                            target_sym
                                        ));
                                    }
                                    let _ = writeln!(
                                        ctx.out,
                                        "    let {}: VALUE = if rubun_fl_{} != 0 {{ QFALSE }} else {{ rubun_file_{}_init(); QTRUE }};",
                                        t, target_sym, target_sym
                                    );
                                    return t;
                                }
                            }
                        }
                    }
                }
            }
            let nm = cid_str(&c.name());
            if c.receiver().is_none()
                && matches!(nm, "attr_reader" | "attr_writer" | "attr_accessor")
                && !ctx.nesting_vars.is_empty()
            {
                if let Some(fid) = ctx.file_id {
                    let key = loc_key(fid, &c.location());
                    if self.sema.node_to_attrs.contains_key(&key) {
                        self.emit_attrs_node(ctx, &c, key);
                        return "QNIL".to_string();
                    }
                }
            }
            self.emit_expr(ctx, node)
        } else if let Some(ifn) = node.as_if_node() {
            self.emit_if_node(ctx, &ifn, true)
        } else if let Some(un) = node.as_unless_node() {
            self.emit_unless_node(ctx, &un, true)
        } else if let Some(bn) = node.as_begin_node() {
            self.emit_begin_node(ctx, &bn)
        } else {
            self.emit_expr(ctx, node)
        }
    }

    fn resolve_parent_and_name(&mut self, ctx: &mut Ctx, cpath: &Node<'a>) -> (String, String) {
        if let Some(cr) = cpath.as_constant_read_node() {
            let parent = ctx
                .nesting_vars
                .last()
                .cloned()
                .unwrap_or_else(|| "rb_cObject".to_string());
            (parent, cid_string(cr.name()))
        } else if let Some(cp) = cpath.as_constant_path_node() {
            let nm = cp.name().map(cid_string).unwrap_or_default();
            match cp.parent() {
                None => ("rb_cObject".to_string(), nm),
                Some(p) => {
                    let pe = self.emit_expr(ctx, &p);
                    (pe, nm)
                }
            }
        } else {
            ("rb_cObject".to_string(), "Unknown".to_string())
        }
    }

    fn emit_module_node(&mut self, ctx: &mut Ctx, node: &ModuleNode<'a>) -> String {
        let (parent_expr, name) = self.resolve_parent_and_name(ctx, &node.constant_path());
        let mvar = self.next_tmp();
        let _ = writeln!(
            ctx.out,
            "    let {}: VALUE = rubun_define_module({}, {});",
            mvar,
            parent_expr,
            Self::rs_cstr(name.as_bytes())
        );
        let mut new_names = ctx.nesting_names.clone();
        let enclosing = new_names.last().map(std::slice::from_ref).unwrap_or_default();
        new_names.push(resolve_const_path_str(enclosing, &node.constant_path()).unwrap_or(name));
        let mut sub_ctx = ctx.clone();
        sub_ctx.self_expr = mvar.clone();
        sub_ctx.nesting_vars.push(mvar);
        sub_ctx.nesting_names = new_names;
        sub_ctx.cur_visibility = Visibility::Public;
        sub_ctx.in_sclass = false;
        sub_ctx.local_vars = node.locals().iter().map(cid_string).collect();
        sub_ctx.out = String::new();
        for lv in &sub_ctx.local_vars {
            let _ = writeln!(sub_ctx.out, "        let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let res = self.emit_top_statements(&mut sub_ctx, node.body());
        let ret = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", ret);
        ctx.out.push_str("    {\n");
        ctx.out.push_str(&sub_ctx.out);
        let _ = writeln!(ctx.out, "        {} = {};", ret, res);
        ctx.out.push_str("    }\n");
        ret
    }

    fn emit_class_node(&mut self, ctx: &mut Ctx, node: &ClassNode<'a>) -> String {
        let (parent_expr, name) = self.resolve_parent_and_name(ctx, &node.constant_path());
        let sup_expr = match node.superclass() {
            Some(s) => self.emit_expr(ctx, &s),
            None => "QNIL".to_string(),
        };
        let cvar = self.next_tmp();
        let _ = writeln!(
            ctx.out,
            "    let {}: VALUE = rubun_define_class({}, {}, {});",
            cvar,
            parent_expr,
            Self::rs_cstr(name.as_bytes()),
            sup_expr
        );
        let mut new_names = ctx.nesting_names.clone();
        let enclosing = new_names.last().map(std::slice::from_ref).unwrap_or_default();
        new_names.push(resolve_const_path_str(enclosing, &node.constant_path()).unwrap_or(name));
        let mut sub_ctx = ctx.clone();
        sub_ctx.self_expr = cvar.clone();
        sub_ctx.nesting_vars.push(cvar);
        sub_ctx.nesting_names = new_names;
        sub_ctx.cur_visibility = Visibility::Public;
        sub_ctx.in_sclass = false;
        sub_ctx.local_vars = node.locals().iter().map(cid_string).collect();
        sub_ctx.out = String::new();
        for lv in &sub_ctx.local_vars {
            let _ = writeln!(sub_ctx.out, "        let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let res = self.emit_top_statements(&mut sub_ctx, node.body());
        let ret = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", ret);
        ctx.out.push_str("    {\n");
        ctx.out.push_str(&sub_ctx.out);
        let _ = writeln!(ctx.out, "        {} = {};", ret, res);
        ctx.out.push_str("    }\n");
        ret
    }

    fn emit_singleton_class_node(&mut self, ctx: &mut Ctx, node: &SingletonClassNode<'a>) -> String {
        let obj_expr = self.emit_expr(ctx, &node.expression());
        let svar = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {}: VALUE = rb_singleton_class({});", svar, obj_expr);
        let mut sub_ctx = ctx.clone();
        sub_ctx.nesting_vars.push(svar.clone());
        sub_ctx.self_expr = svar;
        sub_ctx.cur_visibility = Visibility::Public;
        sub_ctx.in_sclass = true;
        sub_ctx.local_vars = node.locals().iter().map(cid_string).collect();
        sub_ctx.out = String::new();
        for lv in &sub_ctx.local_vars {
            let _ = writeln!(sub_ctx.out, "        let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let res = self.emit_top_statements(&mut sub_ctx, node.body());
        let ret = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", ret);
        ctx.out.push_str("    {\n");
        ctx.out.push_str(&sub_ctx.out);
        let _ = writeln!(ctx.out, "        {} = {};", ret, res);
        ctx.out.push_str("    }\n");
        ret
    }

    fn emit_attrs_node(&mut self, ctx: &mut Ctx, _node: &CallNode<'a>, key: (usize, usize, usize)) {
        let target = ctx.self_expr.clone();
        let vis_i = Self::vis_to_int(ctx.cur_visibility);
        let attr_idxs = self.sema.node_to_attrs[&key].clone();
        for ai in attr_idxs {
            let (mname, ivname, kind) = {
                let a = &self.sema.attrs[ai];
                (a.method_name.clone(), a.ivar_name.clone(), a.kind)
            };
            let mid = self.intern_id(&mname);
            let ivid = self.intern_id(&ivname);
            if kind == AttrKind::Reader {
                let _ = writeln!(
                    ctx.out,
                    "    rubun_install_attr_reader({}, {}, {}, core::ptr::null_mut(), {});",
                    target, mid, ivid, vis_i
                );
            } else {
                let _ = writeln!(
                    ctx.out,
                    "    rubun_install_attr_writer({}, {}, {}, core::ptr::null_mut(), {});",
                    target, mid, ivid, vis_i
                );
            }
        }
    }

    // ── Method Compilation (`DefNode`) ──────────────────────────────────────

    fn emit_def_node(&mut self, ctx: &mut Ctx, node: &DefNode<'a>) -> String {
        let loc = node.location();
        let mid_opt = ctx
            .file_id
            .and_then(|fid| self.sema.node_to_method.get(&loc_key(fid, &loc)).copied());
        let name_str = cid_string(node.name());

        let Some(midx) = mid_opt else {
            let src = String::from_utf8_lossy(loc.as_slice()).into_owned();
            let line = loc.start_line();
            let target = if ctx.nesting_vars.is_empty() {
                "rb_cObject".to_string()
            } else {
                ctx.self_expr.clone()
            };
            let _ = writeln!(
                ctx.out,
                "    rubun_define_yarv_method({}, {}.as_ptr() as *const c_char, {}, {}, {});",
                target,
                Self::rs_bytes(src.as_bytes()),
                src.len(),
                Self::rs_cstr(ctx.rel_path.as_bytes()),
                line
            );
            let mid = self.intern_id(&name_str);
            return format!("id2sym({})", mid);
        };

        let (arity_kind, is_singleton, visibility, ov_sym) = {
            let info = &self.sema.methods[midx];
            (info.arity_kind, info.is_singleton, info.visibility, info.ov_sym.clone())
        };

        let target = if ctx.in_sclass {
            ctx.self_expr.clone()
        } else if ctx.nesting_vars.is_empty() {
            if is_singleton {
                ctx.self_expr.clone()
            } else {
                "rb_cObject".to_string()
            }
        } else {
            ctx.self_expr.clone()
        };

        if arity_kind == ArityKind::YarvFallback {
            let mut src = String::from_utf8_lossy(loc.as_slice()).into_owned();
            if ctx.cur_visibility == Visibility::Private && (!is_singleton || ctx.in_sclass) {
                src = format!("private\n{}", src);
            } else if ctx.cur_visibility == Visibility::Protected && (!is_singleton || ctx.in_sclass)
            {
                src = format!("protected\n{}", src);
            }
            let eval_target = if ctx.in_sclass && ctx.nesting_vars.len() >= 2 {
                // Preserve enclosing lexical scope `[#<Class:Mod>, Mod]` for YARV-fallback
                // methods inside `class << self` (calling `module_eval` directly on `#<Class:Mod>`
                // would drop `Mod` from `Module.nesting`).
                src = format!("class << self\n{}\nend", src);
                ctx.nesting_vars[ctx.nesting_vars.len() - 2].clone()
            } else {
                target.clone()
            };
            let line = loc.start_line();
            let _ = writeln!(
                ctx.out,
                "    rubun_define_yarv_method({}, {}.as_ptr() as *const c_char, {}, {}, {});",
                eval_target,
                Self::rs_bytes(src.as_bytes()),
                src.len(),
                Self::rs_cstr(ctx.rel_path.as_bytes()),
                line
            );
            let mid = self.intern_id(&name_str);
            return format!("id2sym({})", mid);
        }

        let (wrapper_name, cruby_arity, fast_fn, fast_arity) =
            self.emit_method_function(midx, ctx.part);
        let vis_i = Self::vis_to_int(visibility);
        let is_sing_flag = if is_singleton && !ctx.in_sclass { 1 } else { 0 };
        let mid = self.intern_id(&name_str);
        let _ = writeln!(
            ctx.out,
            "    rubun_install_method_by_id({}, {}, {} as *const c_void, {}, {} as *mut c_void, {}, core::ptr::addr_of_mut!({}), {}, {});",
            target, mid, wrapper_name, cruby_arity, fast_fn, fast_arity, ov_sym, is_sing_flag, vis_i
        );
        format!("id2sym({})", mid)
    }

    fn emit_memo_ivar_function(&mut self, midx: usize, part: usize) -> String {
        let (c_name, ov_sym, memo_iv, guarded, ts_reader, date_reader, mname) = {
            let info = &self.sema.methods[midx];
            (
                info.c_name.clone(),
                info.ov_sym.clone(),
                info.memo_ivar_name.clone(),
                info.guarded_ivar_reader.clone(),
                info.timestamp_ivar_reader.clone(),
                info.date_ivar_reader.clone(),
                info.name.clone(),
            )
        };
        let _ = writeln!(
            self.part_decls[part],
            "#[no_mangle]\npub static mut {}: u8 = 1;",
            ov_sym
        );
        let mid = self.intern_id(&mname);
        let mut s = String::new();
        let _ = writeln!(
            s,
            "\n#[no_mangle]\npub unsafe extern \"C\" fn {}(self_val: VALUE) -> VALUE {{",
            c_name
        );
        if let Some((missing_col, cache_iv, raw_iv, mask_bit)) = ts_reader {
            let cid = self.intern_id(&cache_iv);
            let rid = self.intern_id(&raw_iv);
            let col_expr = if let Some(col_name) = missing_col {
                let col_id = self.intern_id(&col_name);
                format!("id2sym({})", col_id)
            } else {
                "QNIL".to_string()
            };
            if let Some(bit) = mask_bit {
                let _ = writeln!(
                    s,
                    "    rubun_ar_ts_ivar_read69(self_val, {}, {}, {}, {}i64)",
                    col_expr, cid, rid, bit
                );
            } else {
                let _ = writeln!(
                    s,
                    "    rubun_ar_ts_ivar_read45(self_val, {}, {}, {})",
                    col_expr, cid, rid
                );
            }
        } else if let Some((missing_col, raw_iv, mask_bit)) = date_reader {
            let rid = self.intern_id(&raw_iv);
            let col_expr = if let Some(col_name) = missing_col {
                let col_id = self.intern_id(&col_name);
                format!("id2sym({})", col_id)
            } else {
                "QNIL".to_string()
            };
            if let Some(bit) = mask_bit {
                let _ = writeln!(
                    s,
                    "    rubun_ar_date_ivar_read69(self_val, {}, {}, {}i64)",
                    col_expr, rid, bit
                );
            } else {
                let _ = writeln!(
                    s,
                    "    rubun_ar_date_ivar_read47(self_val, {}, {})",
                    col_expr, rid
                );
            }
        } else if let Some((guard_iv, val_iv, when_truthy, missing_col, mask_bit)) = guarded {
            let gid = self.intern_id(&guard_iv);
            let vid = self.intern_id(&val_iv);
            let ivc_g = self.next_ivc();
            let ivc_v = self.next_ivc();
            let _ = writeln!(s, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc_g);
            let _ = writeln!(s, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc_v);
            let _ = writeln!(
                s,
                "    let g: VALUE = rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), self_val, {});",
                ivc_g, gid
            );
            if let Some(col_name) = missing_col {
                let col_id = self.intern_id(&col_name);
                let ma_id = self.intern_id("_missing_attribute");
                if let Some(bit) = mask_bit {
                    let amp_id = self.intern_id("&");
                    let _ = writeln!(
                        s,
                        "    if !rtest(g) || (fixnum_p(g) && (fix2long(g) & {bit}i64) == 0 && rb_method_basic_definition_p(rb_cInteger, {amp_id}) != 0 && rb_method_basic_definition_p(rb_cInteger, rubun_id_neq) != 0) {{"
                    );
                    let _ = writeln!(
                        s,
                        "        return rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), self_val, {});",
                        ivc_v, vid
                    );
                    s.push_str("    }\n");
                    let _ = writeln!(
                        s,
                        "    if !fixnum_p(g) || rb_method_basic_definition_p(rb_cInteger, {amp_id}) == 0 || rb_method_basic_definition_p(rb_cInteger, rubun_id_neq) == 0 {{"
                    );
                    let _ = writeln!(s, "        let _bit_v: VALUE = long2fix({bit}i64);");
                    let _ = writeln!(s, "        let _masked: VALUE = rb_funcallv(g, {amp_id}, 1, &_bit_v);");
                    let _ = writeln!(s, "        let _zero: VALUE = int2fix(0);");
                    let _ = writeln!(s, "        if !rtest(rb_funcallv(_masked, rubun_id_neq, 1, &_zero)) {{");
                    let _ = writeln!(
                        s,
                        "            return rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), self_val, {});",
                        ivc_v, vid
                    );
                    s.push_str("        }\n");
                    s.push_str("    }\n");
                } else {
                    let _ = writeln!(
                        s,
                        "    if !rtest(g) || rubun_unloaded_allows_col44(self_val, g, id2sym({})) != 0 {{",
                        col_id
                    );
                    let _ = writeln!(
                        s,
                        "        return rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), self_val, {});",
                        ivc_v, vid
                    );
                    s.push_str("    }\n");
                }
                let _ = writeln!(s, "    let _ma_sym: VALUE = id2sym({});", col_id);
                let _ = writeln!(s, "    rb_funcallv(self_val, {}, 1, &_ma_sym);", ma_id);
                let _ = writeln!(
                    s,
                    "    rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), self_val, {})",
                    ivc_v, vid
                );
            } else {
                let cond = if when_truthy { "rtest(g)" } else { "!rtest(g)" };
                let _ = writeln!(s, "    if {} {{", cond);
                let _ = writeln!(
                    s,
                    "        return rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), self_val, {});",
                    ivc_v, vid
                );
                s.push_str("    }\n");
                let _ = writeln!(s, "    rb_funcallv(self_val, {}, 0, core::ptr::null())", mid);
            }
        } else {
            let ivid = self.intern_id(&memo_iv.unwrap());
            let ivc = self.next_ivc();
            let _ = writeln!(s, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc);
            let _ = writeln!(
                s,
                "    let v: VALUE = rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), self_val, {});",
                ivc, ivid
            );
            s.push_str("    if rtest(v) { return v; }\n");
            let _ = writeln!(s, "    rb_funcallv(self_val, {}, 0, core::ptr::null())", mid);
        }
        s.push_str("}\n");
        self.part_defs[part].push_str(&s);
        c_name
    }

    fn emit_method_function(&mut self, midx: usize, part: usize) -> (String, i8, String, i8) {
        let info = &self.sema.methods[midx];
        let node = info.def_node.as_node().as_def_node().unwrap();
        let params = node.parameters();
        let req_count = params.as_ref().map_or(0, |p| p.requireds().len());
        let has_opt = params.as_ref().map_or(false, |p| !p.optionals().is_empty());
        let has_rest = params.as_ref().map_or(false, |p| p.rest().is_some());
        let c_name = info.c_name.clone();
        let sym_hash = info.sym_hash.clone();
        let ov_sym = info.ov_sym.clone();
        let has_rescue = info.has_rescue;
        let uses_keywords = info.uses_keywords;
        let uses_super = info.uses_super;
        let uses_yield = info.uses_yield;
        let unboxed_int_fn = info.unboxed_int_fn;
        let has_nokw_fast_entry = info.has_nokw_fast_entry;
        let has_kwfast_entry = info.has_kwfast_entry;
        let has_into_companion = info.has_into_companion;
        let view_buf_var = info.view_buf_var.clone();
        let view_buf_est_cap = info.view_buf_est_cap;
        let kwfast_req_pos = info.kwfast_req_pos;
        let kwfast_opt_pos = info.kwfast_opt_pos;
        let kwfast_kw_names = info.kwfast_kw_names.clone();
        let kwfast_has_kwrest = info.kwfast_has_kwrest;
        let arity_kind = info.arity_kind;
        let fixed_arity = info.fixed_arity;
        let hoist_guard_count = info.hoist_guard_count;
        let may_clobber_backref = info.may_clobber_backref;
        let fwd_block_name = info.forward_only_block_param.clone();
        let anon_fwd = info.anon_forward_block;
        let all_locals = info.all_locals.clone();
        let nesting = info.nesting.clone();
        let in_sclass = info.in_sclass;
        let file_id = info.file_id;
        let rel_path = self.sema.files[file_id].rel_path.to_string();
        let frozen_lit = self.sema.files[file_id].frozen_string_literal;

        let _ = writeln!(
            self.part_decls[part],
            "#[no_mangle]\npub static mut {}: u8 = 1;",
            ov_sym
        );

        let fwd_block_dual = (fwd_block_name.is_some() || anon_fwd)
            && !has_rescue
            && !uses_keywords
            && !uses_super
            && !uses_yield
            && info.captured_locals.is_empty();

        if fwd_block_dual {
            return self.emit_dual_block_forward_method(midx, part);
        }

        let mut captured_sorted: Vec<String> = info.captured_locals.iter().cloned().collect();
        captured_sorted.sort();
        let mut captured_map = HashMap::new();
        for (i, lv) in captured_sorted.iter().enumerate() {
            captured_map.insert(lv.clone(), (0usize, i + 1));
        }
        let non_captured_locals: Vec<String> = all_locals
            .iter()
            .filter(|lv| !captured_map.contains_key(*lv))
            .cloned()
            .collect();

        if unboxed_int_fn {
            self.emit_unboxed_int_companion(midx, part);
        }

        let fixed_sig = !uses_keywords && !has_opt && !has_rest && req_count <= 15;

        let mut m_var_types: HashMap<String, TypeRef> = HashMap::new();
        if let Some(hints) = self.type_hints {
            let mi = &self.sema.methods[midx];
            if let Some(mh) = hints.lookup_method(&mi.owner_path, mi.is_singleton, &mi.name) {
                for p in &mh.params {
                    if p.param_type != TypeRef::Untyped {
                        m_var_types.insert(p.name.clone(), p.param_type.clone());
                    }
                }
            }
        }

        let mut mctx = Ctx {
            part,
            file_id: Some(file_id),
            rel_path,
            frozen_string_literal: frozen_lit,
            method_idx: Some(midx),
            self_expr: if has_rescue {
                "(*f).self_val".to_string()
            } else {
                "self_val".to_string()
            },
            nesting_vars: Vec::new(),
            nesting_names: nesting,
            in_method: true,
            has_frame: has_rescue,
            env_var: if captured_map.is_empty() {
                None
            } else if has_rescue {
                Some("(*f).env".to_string())
            } else {
                Some("rubun_env".to_string())
            },
            env_depth: 0,
            captured_map: captured_map.clone(),
            local_vars: all_locals,
            block_locals: HashSet::new(),
            local_rename: HashMap::new(),
            inline_lambda_ret_label: None,
            loop_stack: Vec::new(),
            in_lambda: false,
            in_c_block: false,
            in_rescue_cb: false,
            in_cold_fallback: false,
            stream_dst_io: None,
            prev_exc_var: None,
            no_block_variant: false,
            in_erb: false,
            erb_rel_path: None,
            erb_bare_locals: None,
            erb_uses_local_assigns: false,
            var_types: m_var_types,
            cur_visibility: Visibility::Public,
            in_sclass,
            out: String::new(),
        };

        let frame_type = format!("RubunFrame_{}", sym_hash);
        if has_rescue {
            let mut decl = format!("#[repr(C)]\nstruct {} {{\n    self_val: VALUE,\n", frame_type);
            if fixed_sig {
                for i in 0..req_count {
                    let _ = writeln!(decl, "    _p_{}: VALUE,", i);
                }
            } else {
                decl.push_str("    _argc: c_int,\n    _argv: *mut VALUE,\n");
            }
            if !captured_map.is_empty() {
                decl.push_str("    env: VALUE,\n");
            }
            for lv in &non_captured_locals {
                let _ = writeln!(decl, "    {}: VALUE,", Self::rs_ident(lv));
            }
            decl.push_str("    returned: c_int,\n    ret_val: VALUE,\n}\n");
            self.part_decls[part].push_str(&decl);
        }

        let (header, cruby_arity, fast_arity) = if fixed_sig {
            let mut sig_parts = vec!["self_val: VALUE".to_string()];
            for i in 0..req_count {
                sig_parts.push(format!("p_{}: VALUE", i));
            }
            let sig = sig_parts.join(", ");
            let hdr = format!(
                "\n#[no_mangle]\npub unsafe extern \"C\" fn {}({}) -> VALUE {{\n",
                c_name, sig
            );
            let fa = if arity_kind == ArityKind::Fixed {
                req_count as i8
            } else {
                -4
            };
            (hdr, req_count as i8, fa)
        } else {
            let hdr = format!(
                "\n#[no_mangle]\npub unsafe extern \"C\" fn {}(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {{\n",
                c_name
            );
            let fa = if arity_kind == ArityKind::Vararg {
                -1
            } else {
                -4
            };
            (hdr, -1, fa)
        };

        // Wave 49-4a: When a keyword method has `_kwfast` and no `**kwrest`, forward the
        // vararg CRuby wrapper directly to `_kwfast` instead of duplicating the entire body.
        let forward_vararg_to_kwfast = has_kwfast_entry
            && !kwfast_has_kwrest
            && !fixed_sig
            && !has_rescue
            && !unboxed_int_fn;

        // Wave 58-2: When a Fixed positional method has an `_into` auto-streaming companion,
        // emit the body ONCE in `<c_name>_into(self_val, __rubun_dst_io, ...)` and make
        // `<c_name>` a tiny 3-line wrapper so callers doing `io << m(...)` stream zero-copy!
        let emit_fixed_into_companion = has_into_companion
            && fixed_sig
            && !uses_keywords
            && !has_rescue
            && !unboxed_int_fn
            && !forward_vararg_to_kwfast;
        if emit_fixed_into_companion {
            let into_name = format!("{}_into", c_name);
            let buf_cap = view_buf_est_cap.saturating_mul(2).clamp(256, 16384);
            let id_new = self.intern_id("new");
            let mut into_sig = vec!["self_val: VALUE".to_string(), "__rubun_dst_io: VALUE".to_string()];
            let mut call_args = vec!["self_val".to_string(), "_dst_io".to_string()];
            for i in 0..req_count {
                into_sig.push(format!("p_{}: VALUE", i));
                call_args.push(format!("p_{}", i));
            }
            let into_hdr = format!(
                "\n#[no_mangle]\npub unsafe extern \"C\" fn {}({}) -> VALUE {{\n",
                into_name,
                into_sig.join(", ")
            );
            mctx.stream_dst_io = view_buf_var.clone();
            if may_clobber_backref {
                mctx.out.push_str("    let _rubun_backref_guard = RubunBackrefGuard::save();\n");
            }
            for lv in &non_captured_locals {
                let _ = writeln!(mctx.out, "    let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
            }
            if !captured_map.is_empty() {
                let _ = writeln!(
                    mctx.out,
                    "    let rubun_env: VALUE = rubun_env_new({}, self_val);",
                    captured_map.len() + 1
                );
            }
            if let Some(ref p) = params {
                for (i, r) in p.requireds().iter().enumerate() {
                    if let Some(rp) = r.as_required_parameter_node() {
                        let w = self.emit_lvar_write(&mctx, cid_str(&rp.name()), &format!("p_{}", i));
                        let _ = writeln!(mctx.out, "    {};", w);
                    }
                }
            }
            let res = match node.body() {
                Some(b) => self.emit_expr(&mut mctx, &b),
                None => "QNIL".to_string(),
            };
            let _ = writeln!(mctx.out, "    {}\n}}", res);
            self.part_defs[part].push_str(&into_hdr);
            self.part_defs[part].push_str(&mctx.out);
            let mut wrap = String::new();
            let _ = writeln!(
                wrap,
                "    let _dst_io: VALUE = if rb_method_basic_definition_p(rb_singleton_class(rb_cString), {id_new}) != 0 {{ rb_str_buf_new({buf_cap} as c_long) }} else {{ rb_funcallv(rb_cString, {id_new}, 0, core::ptr::null()) }};"
            );
            let _ = writeln!(wrap, "    {}({})\n}}", into_name, call_args.join(", "));
            self.part_defs[part].push_str(&header);
            self.part_defs[part].push_str(&wrap);
        } else if forward_vararg_to_kwfast {
            let p = params.as_ref().unwrap();
            let kwfast_name = format!("{}_kwfast", c_name);
            let opt_count = p.optionals().len();
            let max_pos: i32 = (req_count + opt_count) as i32;
            let mut required = Vec::new();
            let mut optional = Vec::new();
            for kw in p.keywords().iter() {
                if let Some(k) = kw.as_required_keyword_parameter_node() {
                    required.push(cid_string(k.name()));
                }
                if let Some(k) = kw.as_optional_keyword_parameter_node() {
                    optional.push(cid_string(k.name()));
                }
            }
            mctx.out.push_str("    let mut kw_hash: VALUE = QNIL;\n");
            mctx.out.push_str("    let pos_argc: c_int = fix2long(rubun_kw_extract(argc, argv, &mut kw_hash)) as c_int;\n");
            let arity_error = if required.is_empty() {
                format!("rb_error_arity(pos_argc, {req_count}, {max_pos})")
            } else {
                let range = if max_pos == req_count as i32 {
                    req_count.to_string()
                } else {
                    format!("{req_count}..{max_pos}")
                };
                let keyword = if required.len() == 1 { "keyword" } else { "keywords" };
                let message = format!(
                    "wrong number of arguments (given %d, expected {range}; required {keyword}: {})",
                    required.join(", ")
                );
                format!("rb_raise(rb_eArgError, c{message:?}.as_ptr(), pos_argc)")
            };
            if req_count > 0 {
                let _ = writeln!(mctx.out, "    if pos_argc < {req_count} {{ {arity_error}; }}");
            }
            let _ = writeln!(mctx.out, "    if pos_argc > {max_pos} {{ {arity_error}; }}");
            let ids: Vec<_> = required.iter().chain(&optional).map(|name| self.intern_id(name)).collect();
            let count = ids.len();
            let optional_count = optional.len() as i32;
            let _ = writeln!(mctx.out, "    let mut kw_values = [QUNDEF; {count}];");
            let _ = writeln!(mctx.out, "    let kw_ids: [ID; {count}] = [{}];", ids.join(", "));
            let _ = writeln!(
                mctx.out,
                "    rubun_extract_kwargs_no_rest(kw_hash, kw_ids.as_ptr(), {}, {optional_count}, kw_values.as_mut_ptr());",
                required.len()
            );
            let mut call_args = vec!["self_val".to_string()];
            for i in 0..req_count {
                call_args.push(format!("*argv.add({})", i));
            }
            for i in 0..opt_count {
                let idx = req_count + i;
                call_args.push(format!("if pos_argc > {idx} {{ *argv.add({idx}) }} else {{ QUNDEF }}"));
            }
            let mut req_idx = 0usize;
            let mut opt_idx = required.len();
            for kw in p.keywords().iter() {
                if kw.as_required_keyword_parameter_node().is_some() {
                    call_args.push(format!("kw_values[{}]", req_idx));
                    req_idx += 1;
                } else {
                    call_args.push(format!("kw_values[{}]", opt_idx));
                    opt_idx += 1;
                }
            }
            let _ = writeln!(mctx.out, "    {}({})\n}}", kwfast_name, call_args.join(", "));
        } else {
        if has_rescue {
            if may_clobber_backref {
                mctx.out.push_str("    let _rubun_backref_guard = RubunBackrefGuard::save();\n");
            }
            let _ = writeln!(mctx.out, "    let mut frame_storage = {} {{", frame_type);
            mctx.out.push_str("        self_val,\n");
            if fixed_sig {
                for i in 0..req_count {
                    let _ = writeln!(mctx.out, "        _p_{}: p_{},", i, i);
                }
            } else {
                mctx.out.push_str("        _argc: argc,\n        _argv: argv,\n");
            }
            if !captured_map.is_empty() {
                mctx.out.push_str("        env: QNIL,\n");
            }
            for lv in &non_captured_locals {
                let _ = writeln!(mctx.out, "        {}: QNIL,", Self::rs_ident(lv));
            }
            mctx.out.push_str("        returned: 0,\n        ret_val: QNIL,\n    };\n");
            let _ = writeln!(mctx.out, "    let f: *mut {} = &mut frame_storage;", frame_type);
            if !captured_map.is_empty() {
                let _ = writeln!(
                    mctx.out,
                    "    (*f).env = rubun_env_new({}, self_val);",
                    captured_map.len() + 1
                );
            }
        } else {
            if may_clobber_backref {
                mctx.out.push_str("    let _rubun_backref_guard = RubunBackrefGuard::save();\n");
            }
            for lv in &non_captured_locals {
                let _ = writeln!(mctx.out, "    let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
            }
            if !captured_map.is_empty() {
                let _ = writeln!(
                    mctx.out,
                    "    let rubun_env: VALUE = rubun_env_new({}, self_val);",
                    captured_map.len() + 1
                );
            }
        }

        if unboxed_int_fn {
            let cond = (0..fixed_arity)
                .map(|i| format!("fixnum_p(p_{})", i))
                .collect::<Vec<_>>()
                .join(" && ");
            let cargs = (0..fixed_arity)
                .map(|i| format!("fix2long(p_{})", i))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                mctx.out,
                "    if {} == 0 && {} {{",
                ov_sym, cond
            );
            let _ = writeln!(
                mctx.out,
                "        return long2num(rubun_u_{}({}));",
                sym_hash, cargs
            );
            mctx.out.push_str("    }\n");
        }

        if fixed_sig {
            if let Some(ref p) = params {
                for (i, r) in p.requireds().iter().enumerate() {
                    if let Some(rp) = r.as_required_parameter_node() {
                        let w = self.emit_lvar_write(&mctx, cid_str(&rp.name()), &format!("p_{}", i));
                        let _ = writeln!(mctx.out, "    {};", w);
                    }
                }
                if let Some(bp) = p.block().and_then(|b| b.as_block_parameter_node()) {
                    if let Some(bn) = bp.name() {
                        let bname = cid_str(&bn);
                        if fwd_block_name.as_deref() != Some(bname) {
                            let w = self.emit_lvar_write(
                                &mctx,
                                bname,
                                "if rb_block_given_p() != 0 { rb_block_proc() } else { QNIL }",
                            );
                            let _ = writeln!(mctx.out, "    {};", w);
                        }
                    }
                }
            }
        } else {
            self.emit_vararg_param_binding(&mut mctx, &node, true);
        }

        if has_rescue && hoist_guard_count > 0 {
            if let Some(bn) = node.body().and_then(|b| b.as_begin_node()) {
                if let Some(stmts) = bn.statements() {
                    let guards: Vec<Node<'a>> =
                        stmts.body().iter().take(hoist_guard_count).collect();
                    self.emit_hoisted_guard_prologue(&mut mctx, &guards);
                }
            }
        }

        let res = match node.body() {
            Some(b) => self.emit_expr(&mut mctx, &b),
            None => "QNIL".to_string(),
        };
        if has_rescue {
            mctx.out
                .push_str("    if (*f).returned != 0 { return (*f).ret_val; }\n");
        }
        let _ = writeln!(mctx.out, "    {}\n}}", res);
        }

        if !emit_fixed_into_companion {
            self.part_defs[part].push_str(&header);
            self.part_defs[part].push_str(&mctx.out);
        }

        // Wave 48-2 + Wave 58-2: Emit zero-Hash static `_kwfast` companion (and `_kwfast_into`
        // auto-streaming body when eligible, with `_kwfast` forwarding to `_kwfast_into`!).
        if has_kwfast_entry {
            let kwfast_name = format!("{}_kwfast", c_name);
            let kwfast_into_name = format!("{}_kwfast_into", c_name);
            let emit_kw_into = has_into_companion && !kwfast_has_kwrest;
            let total_pos = kwfast_req_pos + kwfast_opt_pos;
            let mut sig_parts = vec!["self_val: VALUE".to_string()];
            if emit_kw_into {
                sig_parts.push("__rubun_dst_io: VALUE".to_string());
            }
            for i in 0..total_pos {
                sig_parts.push(format!("p_{}: VALUE", i));
            }
            for i in 0..kwfast_kw_names.len() {
                sig_parts.push(format!("k_{}: VALUE", i));
            }
            let kwf_hdr = format!(
                "\n#[no_mangle]\npub unsafe extern \"C\" fn {}({}) -> VALUE {{\n",
                if emit_kw_into { &kwfast_into_name } else { &kwfast_name },
                sig_parts.join(", ")
            );
            let mut kctx = Ctx {
                part,
                file_id: Some(file_id),
                rel_path: self.sema.files[file_id].rel_path.to_string(),
                frozen_string_literal: frozen_lit,
                method_idx: Some(midx),
                self_expr: "self_val".to_string(),
                nesting_vars: Vec::new(),
                nesting_names: self.sema.methods[midx].nesting.clone(),
                in_method: true,
                has_frame: false,
                env_var: if captured_map.is_empty() {
                    None
                } else {
                    Some("rubun_env".to_string())
                },
                env_depth: 0,
                captured_map: captured_map.clone(),
                local_vars: self.sema.methods[midx].all_locals.clone(),
                block_locals: HashSet::new(),
                local_rename: HashMap::new(),
                inline_lambda_ret_label: None,
                loop_stack: Vec::new(),
                in_lambda: false,
                in_c_block: false,
                in_rescue_cb: false,
                in_cold_fallback: false,
                stream_dst_io: if emit_kw_into { view_buf_var.clone() } else { None },
                prev_exc_var: None,
                no_block_variant: false,
                in_erb: false,
                erb_rel_path: None,
                erb_bare_locals: None,
                erb_uses_local_assigns: false,
                var_types: mctx.var_types.clone(),
                cur_visibility: Visibility::Public,
                in_sclass,
                out: String::new(),
            };
            if may_clobber_backref {
                kctx.out.push_str("    let _rubun_backref_guard = RubunBackrefGuard::save();\n");
            }
            for lv in &non_captured_locals {
                let _ = writeln!(kctx.out, "    let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
            }
            if !captured_map.is_empty() {
                let _ = writeln!(
                    kctx.out,
                    "    let rubun_env: VALUE = rubun_env_new({}, self_val);",
                    captured_map.len() + 1
                );
            }
            if let Some(ref p) = params {
                let mut pos_idx = 0usize;
                for r in p.requireds().iter() {
                    if let Some(rp) = r.as_required_parameter_node() {
                        let w = self.emit_lvar_write(&kctx, cid_str(&rp.name()), &format!("p_{}", pos_idx));
                        let _ = writeln!(kctx.out, "    {};", w);
                        pos_idx += 1;
                    }
                }
                for o in p.optionals().iter() {
                    if let Some(op) = o.as_optional_parameter_node() {
                        let nm = cid_string(op.name());
                        let _ = writeln!(kctx.out, "    if p_{} != QUNDEF {{", pos_idx);
                        let w1 = self.emit_lvar_write(&kctx, &nm, &format!("p_{}", pos_idx));
                        let _ = writeln!(kctx.out, "        {};", w1);
                        kctx.out.push_str("    } else {\n");
                        let dv = self.emit_expr(&mut kctx, &op.value());
                        let w2 = self.emit_lvar_write(&kctx, &nm, &dv);
                        let _ = writeln!(kctx.out, "        {};", w2);
                        kctx.out.push_str("    }\n");
                        pos_idx += 1;
                    }
                }
                if let Some(kwr) = p.keyword_rest().and_then(|k| k.as_keyword_rest_parameter_node()) {
                    if let Some(nm) = kwr.name() {
                        let kwr_name = cid_str(&nm);
                        let init_expr = if node.body().as_ref().map_or(true, |b| self.is_kwrest_safe_empty(b, kwr_name, &kctx.nesting_names)) {
                            "rubun_empty_frozen_hash48()"
                        } else {
                            "rb_hash_new()"
                        };
                        let w = self.emit_lvar_write(&kctx, kwr_name, init_expr);
                        let _ = writeln!(kctx.out, "    {};", w);
                    }
                }
                // Bind required keywords first so optional keyword defaults may reference them.
                for (ki, kw) in p.keywords().iter().enumerate() {
                    if let Some(rk) = kw.as_required_keyword_parameter_node() {
                        let w = self.emit_lvar_write(&kctx, cid_str(&rk.name()), &format!("k_{}", ki));
                        let _ = writeln!(kctx.out, "    {};", w);
                    }
                }
                for (ki, kw) in p.keywords().iter().enumerate() {
                    if let Some(ok) = kw.as_optional_keyword_parameter_node() {
                        let nm = cid_string(ok.name());
                        let _ = writeln!(kctx.out, "    if k_{} != QUNDEF {{", ki);
                        let w1 = self.emit_lvar_write(&kctx, &nm, &format!("k_{}", ki));
                        let _ = writeln!(kctx.out, "        {};", w1);
                        kctx.out.push_str("    } else {\n");
                        let dv = self.emit_expr(&mut kctx, &ok.value());
                        let w2 = self.emit_lvar_write(&kctx, &nm, &dv);
                        let _ = writeln!(kctx.out, "        {};", w2);
                        kctx.out.push_str("    }\n");
                    }
                }
            }
            let kres = match node.body() {
                Some(b) => self.emit_expr(&mut kctx, &b),
                None => "QNIL".to_string(),
            };
            let _ = writeln!(kctx.out, "    {}\n}}", kres);
            self.part_defs[part].push_str(&kwf_hdr);
            self.part_defs[part].push_str(&kctx.out);
            if emit_kw_into {
                let buf_cap = view_buf_est_cap.saturating_mul(2).clamp(256, 16384);
                let id_new = self.intern_id("new");
                let mut w_sig = vec!["self_val: VALUE".to_string()];
                let mut w_call = vec!["self_val".to_string(), "_dst_io".to_string()];
                for i in 0..total_pos {
                    w_sig.push(format!("p_{}: VALUE", i));
                    w_call.push(format!("p_{}", i));
                }
                for i in 0..kwfast_kw_names.len() {
                    w_sig.push(format!("k_{}: VALUE", i));
                    w_call.push(format!("k_{}", i));
                }
                let _ = writeln!(
                    self.part_defs[part],
                    "\n#[no_mangle]\npub unsafe extern \"C\" fn {}({}) -> VALUE {{\n    let _dst_io: VALUE = if rb_method_basic_definition_p(rb_singleton_class(rb_cString), {id_new}) != 0 {{ rb_str_buf_new({buf_cap} as c_long) }} else {{ rb_funcallv(rb_cString, {id_new}, 0, core::ptr::null()) }};\n    {}({})\n}}",
                    kwfast_name,
                    w_sig.join(", "),
                    kwfast_into_name,
                    w_call.join(", ")
                );
            }
        }

        if has_nokw_fast_entry {
            let nokw_name = format!("{}_nokw", c_name);
            let mut sig_parts = vec!["self_val: VALUE".to_string()];
            for i in 0..fixed_arity {
                sig_parts.push(format!("p_{}: VALUE", i));
            }
            let nokw_hdr = format!(
                "\n#[no_mangle]\npub unsafe extern \"C\" fn {}({}) -> VALUE {{\n",
                nokw_name,
                sig_parts.join(", ")
            );
            // Wave 49-4a: Forward `_nokw` directly to `_kwfast` when available so
            // all keyword callers share a single copy of the compiled method body.
            if has_kwfast_entry && fixed_arity == kwfast_req_pos + kwfast_opt_pos {
                let kwfast_name = format!("{}_kwfast", c_name);
                let mut call_args = vec!["self_val".to_string()];
                for i in 0..fixed_arity {
                    call_args.push(format!("p_{}", i));
                }
                for _ in 0..kwfast_kw_names.len() {
                    call_args.push("QUNDEF".to_string());
                }
                self.part_defs[part].push_str(&nokw_hdr);
                let _ = writeln!(
                    self.part_defs[part],
                    "    {}({})\n}}",
                    kwfast_name,
                    call_args.join(", ")
                );
                return (c_name, cruby_arity, nokw_name, fixed_arity as i8);
            }
            let mut nctx = Ctx {
                part,
                file_id: Some(file_id),
                rel_path: self.sema.files[file_id].rel_path.to_string(),
                frozen_string_literal: frozen_lit,
                method_idx: Some(midx),
                self_expr: "self_val".to_string(),
                nesting_vars: Vec::new(),
                nesting_names: self.sema.methods[midx].nesting.clone(),
                in_method: true,
                has_frame: false,
                env_var: if captured_map.is_empty() {
                    None
                } else {
                    Some("rubun_env".to_string())
                },
                env_depth: 0,
                captured_map: captured_map.clone(),
                local_vars: self.sema.methods[midx].all_locals.clone(),
                block_locals: HashSet::new(),
                local_rename: HashMap::new(),
                inline_lambda_ret_label: None,
                loop_stack: Vec::new(),
                in_lambda: false,
                in_c_block: false,
                in_rescue_cb: false,
                in_cold_fallback: false,
                stream_dst_io: None,
                prev_exc_var: None,
                no_block_variant: false,
                in_erb: false,
                erb_rel_path: None,
                erb_bare_locals: None,
                erb_uses_local_assigns: false,
                var_types: mctx.var_types.clone(),
                cur_visibility: Visibility::Public,
                in_sclass,
                out: String::new(),
            };
            if may_clobber_backref {
                nctx.out.push_str("    let _rubun_backref_guard = RubunBackrefGuard::save();\n");
            }
            for lv in &non_captured_locals {
                let _ = writeln!(nctx.out, "    let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
            }
            if !captured_map.is_empty() {
                let _ = writeln!(
                    nctx.out,
                    "    let rubun_env: VALUE = rubun_env_new({}, self_val);",
                    captured_map.len() + 1
                );
            }
            if let Some(ref p) = params {
                let mut arg_idx = 0usize;
                for r in p.requireds().iter() {
                    if let Some(rp) = r.as_required_parameter_node() {
                        let w = self.emit_lvar_write(&nctx, cid_str(&rp.name()), &format!("p_{}", arg_idx));
                        let _ = writeln!(nctx.out, "    {};", w);
                        arg_idx += 1;
                    }
                }
                for o in p.optionals().iter() {
                    if let Some(op) = o.as_optional_parameter_node() {
                        let w = self.emit_lvar_write(&nctx, cid_str(&op.name()), &format!("p_{}", arg_idx));
                        let _ = writeln!(nctx.out, "    {};", w);
                        arg_idx += 1;
                    }
                }
                if let Some(kwr) = p.keyword_rest().and_then(|k| k.as_keyword_rest_parameter_node()) {
                    if let Some(nm) = kwr.name() {
                        let kwr_name = cid_str(&nm);
                        let init_expr = if node.body().as_ref().map_or(true, |b| self.is_kwrest_safe_empty(b, kwr_name, &nctx.nesting_names)) {
                            "rubun_empty_frozen_hash48()"
                        } else {
                            "rb_hash_new()"
                        };
                        let w = self.emit_lvar_write(&nctx, kwr_name, init_expr);
                        let _ = writeln!(nctx.out, "    {};", w);
                    }
                }
                for kw in p.keywords().iter() {
                    if let Some(k) = kw.as_optional_keyword_parameter_node() {
                        let def_v = self.emit_expr(&mut nctx, &k.value());
                        let w = self.emit_lvar_write(&nctx, &cid_string(k.name()), &def_v);
                        let _ = writeln!(nctx.out, "    {};", w);
                    }
                }
            }
            let nres = match node.body() {
                Some(b) => self.emit_expr(&mut nctx, &b),
                None => "QNIL".to_string(),
            };
            let _ = writeln!(nctx.out, "    {}\n}}", nres);
            self.part_defs[part].push_str(&nokw_hdr);
            self.part_defs[part].push_str(&nctx.out);
            return (c_name, cruby_arity, nokw_name, fixed_arity as i8);
        }

        (c_name.clone(), cruby_arity, c_name, fast_arity)
    }

    fn emit_dual_block_forward_method(
        &mut self,
        midx: usize,
        part: usize,
    ) -> (String, i8, String, i8) {
        let info = &self.sema.methods[midx];
        let node = info.def_node.as_node().as_def_node().unwrap();
        let params = node.parameters();
        let req_count = params.as_ref().map_or(0, |p| p.requireds().len());
        let has_opt = params.as_ref().map_or(false, |p| !p.optionals().is_empty());
        let has_rest = params.as_ref().map_or(false, |p| p.rest().is_some());
        let c_name = info.c_name.clone();
        let wrapper_name = format!("{}_w", c_name);
        let fixed_sig = !has_opt && !has_rest && req_count <= 6;
        let arity_i = if fixed_sig { req_count as i8 } else { -1 };
        let all_locals = info.all_locals.clone();
        let may_clobber_backref = info.may_clobber_backref;
        let nesting = info.nesting.clone();
        let in_sclass = info.in_sclass;
        let file_id = info.file_id;
        let rel_path = self.sema.files[file_id].rel_path.to_string();
        let frozen_lit = self.sema.files[file_id].frozen_string_literal;

        let (nb_hdr, w_hdr) = if fixed_sig {
            let mut sig_parts = vec!["self_val: VALUE".to_string()];
            for i in 0..req_count {
                sig_parts.push(format!("p_{}: VALUE", i));
            }
            let sig = sig_parts.join(", ");
            (
                format!("\n#[no_mangle]\npub unsafe extern \"C\" fn {}({}) -> VALUE {{\n", c_name, sig),
                format!("\n#[no_mangle]\npub unsafe extern \"C\" fn {}({}) -> VALUE {{\n", wrapper_name, sig),
            )
        } else {
            (
                format!("\n#[no_mangle]\npub unsafe extern \"C\" fn {}(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {{\n", c_name),
                format!("\n#[no_mangle]\npub unsafe extern \"C\" fn {}(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {{\n", wrapper_name),
            )
        };

        let mut init_var_types: HashMap<String, TypeRef> = HashMap::new();
        if let Some(hints) = self.type_hints {
            let mi = &self.sema.methods[midx];
            if let Some(mh) = hints.lookup_method(&mi.owner_path, mi.is_singleton, &mi.name) {
                for p in &mh.params {
                    if p.param_type != TypeRef::Untyped {
                        init_var_types.insert(p.name.clone(), p.param_type.clone());
                    }
                }
            }
        }

        // 1. No-block fast_fn
        let mut nb_ctx = Ctx {
            part,
            file_id: Some(file_id),
            rel_path: rel_path.clone(),
            frozen_string_literal: frozen_lit,
            method_idx: Some(midx),
            self_expr: "self_val".to_string(),
            nesting_vars: Vec::new(),
            nesting_names: nesting.clone(),
            in_method: true,
            has_frame: false,
            env_var: None,
            env_depth: 0,
            captured_map: HashMap::new(),
            local_vars: all_locals.clone(),
            block_locals: HashSet::new(),
            local_rename: HashMap::new(),
            inline_lambda_ret_label: None,
            loop_stack: Vec::new(),
            in_lambda: false,
            in_c_block: false,
            in_rescue_cb: false,
            in_cold_fallback: false,
            stream_dst_io: None,
            prev_exc_var: None,
            no_block_variant: true,
            in_erb: false,
            erb_rel_path: None,
            erb_bare_locals: None,
            erb_uses_local_assigns: false,
            var_types: init_var_types.clone(),
            cur_visibility: Visibility::Public,
            in_sclass,
            out: String::new(),
        };
        if may_clobber_backref {
            nb_ctx.out.push_str("    let _rubun_backref_guard = RubunBackrefGuard::save();\n");
        }
        for lv in &all_locals {
            let _ = writeln!(nb_ctx.out, "    let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        if fixed_sig {
            if let Some(ref p) = params {
                for (i, r) in p.requireds().iter().enumerate() {
                    if let Some(rp) = r.as_required_parameter_node() {
                        let w = self.emit_lvar_write(&nb_ctx, cid_str(&rp.name()), &format!("p_{}", i));
                        let _ = writeln!(nb_ctx.out, "    {};", w);
                    }
                }
            }
        } else {
            self.emit_vararg_param_binding(&mut nb_ctx, &node, false);
        }
        let nb_res = match node.body() {
            Some(b) => self.emit_expr(&mut nb_ctx, &b),
            None => "QNIL".to_string(),
        };
        let _ = writeln!(nb_ctx.out, "    {}\n}}", nb_res);
        self.part_defs[part].push_str(&nb_hdr);
        self.part_defs[part].push_str(&nb_ctx.out);

        // 2. CRuby wrapper
        let mut w_ctx = nb_ctx;
        w_ctx.no_block_variant = false;
        w_ctx.loop_stack.clear();
        w_ctx.var_types = init_var_types;
        w_ctx.out = String::new();
        if may_clobber_backref {
            w_ctx.out.push_str("    let _rubun_backref_guard = RubunBackrefGuard::save();\n");
        }
        if fixed_sig {
            let mut cargs = vec!["self_val".to_string()];
            for i in 0..req_count {
                cargs.push(format!("p_{}", i));
            }
            let _ = writeln!(
                w_ctx.out,
                "    if rb_block_given_p() == 0 {{ return {}({}); }}",
                c_name,
                cargs.join(", ")
            );
        } else {
            let _ = writeln!(
                w_ctx.out,
                "    if rb_block_given_p() == 0 {{ return {}(argc, argv, self_val); }}",
                c_name
            );
        }
        for lv in &all_locals {
            let _ = writeln!(w_ctx.out, "    let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        if fixed_sig {
            if let Some(ref p) = params {
                for (i, r) in p.requireds().iter().enumerate() {
                    if let Some(rp) = r.as_required_parameter_node() {
                        let w = self.emit_lvar_write(&w_ctx, cid_str(&rp.name()), &format!("p_{}", i));
                        let _ = writeln!(w_ctx.out, "    {};", w);
                    }
                }
            }
        } else {
            self.emit_vararg_param_binding(&mut w_ctx, &node, true);
        }
        let w_res = match node.body() {
            Some(b) => self.emit_expr(&mut w_ctx, &b),
            None => "QNIL".to_string(),
        };
        let _ = writeln!(w_ctx.out, "    {}\n}}", w_res);
        self.part_defs[part].push_str(&w_hdr);
        self.part_defs[part].push_str(&w_ctx.out);

        (wrapper_name, arity_i, c_name, arity_i)
    }

    fn emit_hoisted_guard_prologue(&mut self, ctx: &mut Ctx, guards: &[Node<'a>]) {
        let done_lbl = self.next_label("hguard_done");
        let _ = writeln!(ctx.out, "    {}: {{", done_lbl);
        for stmt in guards {
            let (is_unless, pred, stmts_opt) = if let Some(ifn) = stmt.as_if_node() {
                (false, ifn.predicate(), ifn.statements().map(|s| s.as_node()))
            } else if let Some(un) = stmt.as_unless_node() {
                (true, un.predicate(), un.statements().map(|s| s.as_node()))
            } else {
                continue;
            };
            let pred_v = self.emit_hoisted_guard_pred(ctx, &pred);
            let _ = writeln!(ctx.out, "        if {} < 0 {{ break {}; }}", pred_v, done_lbl);
            let ret_st = stmts_opt
                .and_then(|s| s.as_statements_node().and_then(|st| st.body().first()).or(Some(s)))
                .and_then(|n| n.as_return_node());
            let ret_expr = match ret_st.and_then(|r| r.arguments()).and_then(|a| a.arguments().first()) {
                None => "QNIL".to_string(),
                Some(rv) => {
                    if rv.as_nil_node().is_some() {
                        "QNIL".to_string()
                    } else if rv.as_true_node().is_some() {
                        "QTRUE".to_string()
                    } else if rv.as_false_node().is_some() {
                        "QFALSE".to_string()
                    } else if let Some(intn) = rv.as_integer_node() {
                        format!("long2fix({}_i64)", integer_to_i64(&intn.value()).unwrap_or(0))
                    } else if let Some(sym) = rv.as_symbol_node() {
                        let id = self.intern_id(&bytes_string(sym.unescaped()));
                        format!("id2sym({})", id)
                    } else {
                        "QNIL".to_string()
                    }
                }
            };
            if is_unless {
                let _ = writeln!(ctx.out, "        if {} == 0 {{ return {}; }}", pred_v, ret_expr);
            } else {
                let _ = writeln!(ctx.out, "        if {} == 1 {{ return {}; }}", pred_v, ret_expr);
            }
        }
        ctx.out.push_str("    }\n");
    }

    fn emit_hoisted_guard_val(&mut self, ctx: &mut Ctx, node: &Node<'a>) -> String {
        if let Some(lv) = node.as_local_variable_read_node() {
            self.lvar_lvalue(ctx, cid_str(&lv.name()))
        } else if let Some(iv) = node.as_instance_variable_read_node() {
            let ivc = self.next_ivc();
            let t = self.next_tmp();
            let id = self.intern_id(cid_str(&iv.name()));
            let _ = writeln!(ctx.out, "        static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc);
            let _ = writeln!(
                ctx.out,
                "        let {}: VALUE = rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), {}, {});",
                t, ivc, ctx.self_expr, id
            );
            t
        } else {
            "QNIL".to_string()
        }
    }

    fn emit_hoisted_guard_int(&mut self, ctx: &mut Ctx, node: &Node<'a>) -> (String, String) {
        let ok_v = self.next_tmp();
        let val_v = self.next_tmp();
        let _ = writeln!(ctx.out, "        let mut {}: bool = false; let mut {}: i64 = 0;", ok_v, val_v);
        if let Some(intn) = node.as_integer_node() {
            if let Some(iv) = integer_to_i64(&intn.value()) {
                let _ = writeln!(ctx.out, "        {} = true; {} = {}_i64;", ok_v, val_v, iv);
            }
        } else if let Some(c) = node.as_call_node() {
            let nm = cid_str(&c.name());
            if matches!(nm, "length" | "size" | "bytesize") {
                if let Some(recv) = c.receiver() {
                    let v = self.emit_hoisted_guard_val(ctx, &recv);
                    if nm == "bytesize" {
                        let _ = writeln!(
                            ctx.out,
                            "        if exact_str_p({}) {{ {} = true; {} = rstring_len({}) as i64; }}",
                            v, ok_v, val_v, v
                        );
                    } else {
                        let _ = writeln!(
                            ctx.out,
                            "        if exact_str_p({}) {{ {} = true; {} = rb_str_strlen({}) as i64; }} else if exact_ary_p({}) {{ {} = true; {} = rarray_len({}) as i64; }} else if exact_hash_p({}) {{ {} = true; {} = rhash_size({}) as i64; }}",
                            v, ok_v, val_v, v, v, ok_v, val_v, v, v, ok_v, val_v, v
                        );
                    }
                }
            } else if matches!(nm, "min" | "max") {
                let is_max = nm == "max";
                let rng = self.next_tmp();
                if let Some(cr) = c.receiver().and_then(|r| r.as_constant_read_node()) {
                    let cid = self.intern_id(cid_str(&cr.name()));
                    let cc = self.next_cc();
                    let _ = writeln!(ctx.out, "        static mut {}: RubunConstCache = RubunConstCache::new();", cc);
                    let _ = writeln!(ctx.out, "        let mut {}: VALUE = QUNDEF;", rng);
                    let _ = writeln!(
                        ctx.out,
                        "        if {}.val != QUNDEF && {}.epoch == rubun_const_epoch {{ {} = {}.val; }} else {{",
                        cc, cc, rng, cc
                    );
                    if ctx.nesting_names.is_empty() {
                        let _ = writeln!(
                            ctx.out,
                            "            if rb_const_defined(rb_cObject, {}) != 0 {{ {} = rb_const_get(rb_cObject, {}); rubun_const_cache_store(core::ptr::addr_of_mut!({}), {}); }}",
                            cid, rng, cid, cc, rng
                        );
                    } else {
                        let _ = writeln!(ctx.out, "            let mut _cm: VALUE = {};", ctx.self_expr);
                        ctx.out.push_str("            if !rb_type_p(_cm, RUBY_T_CLASS) && !rb_type_p(_cm, RUBY_T_MODULE) { _cm = rb_obj_class(_cm); }\n");
                        let _ = writeln!(
                            ctx.out,
                            "            if rb_const_defined(_cm, {}) != 0 {{ {} = rb_const_get(_cm, {}); rubun_const_cache_store(core::ptr::addr_of_mut!({}), {}); }}",
                            cid, rng, cid, cc, rng
                        );
                    }
                    ctx.out.push_str("        }\n");
                } else {
                    let _ = writeln!(ctx.out, "        let {}: VALUE = QUNDEF;", rng);
                }
                let _ = writeln!(
                    ctx.out,
                    "        if {} != QUNDEF && !special_const_p({}) && rbasic_class({}) == rb_cRange {{",
                    rng, rng, rng
                );
                ctx.out.push_str("            let mut _rbeg: VALUE = QNIL; let mut _rend: VALUE = QNIL; let mut _rexcl: c_int = 0;\n");
                let _ = writeln!(
                    ctx.out,
                    "            if rb_range_values({}, &mut _rbeg, &mut _rend, &mut _rexcl) != 0 && fixnum_p(_rbeg) && (nil_p(_rend) || (fixnum_p(_rend) && (if _rexcl != 0 {{ fix2long(_rbeg) < fix2long(_rend) }} else {{ fix2long(_rbeg) <= fix2long(_rend) }}))) {{",
                    rng
                );
                if !is_max {
                    let _ = writeln!(ctx.out, "                {} = true; {} = fix2long(_rbeg);", ok_v, val_v);
                } else {
                    let _ = writeln!(
                        ctx.out,
                        "                if fixnum_p(_rend) {{ {} = true; {} = fix2long(_rend) - if _rexcl != 0 {{ 1 }} else {{ 0 }}; }}",
                        ok_v, val_v
                    );
                }
                ctx.out.push_str("            }\n        }\n");
            }
        }
        (ok_v, val_v)
    }

    fn emit_hoisted_guard_pred(&mut self, ctx: &mut Ctx, node: &Node<'a>) -> String {
        if let Some(p) = node.as_parentheses_node() {
            if let Some(body) = p.body() {
                let inner = body
                    .as_statements_node()
                    .and_then(|s| s.body().first())
                    .unwrap_or(body);
                return self.emit_hoisted_guard_pred(ctx, &inner);
            }
        }
        let t = self.next_tmp();
        if let Some(a) = node.as_and_node() {
            let l = self.emit_hoisted_guard_pred(ctx, &a.left());
            let _ = writeln!(ctx.out, "        let mut {}: i32 = {};", t, l);
            let _ = writeln!(ctx.out, "        if {} == 1 {{", t);
            let r = self.emit_hoisted_guard_pred(ctx, &a.right());
            let _ = writeln!(ctx.out, "            {} = {};\n        }}", t, r);
            return t;
        }
        if let Some(o) = node.as_or_node() {
            let l = self.emit_hoisted_guard_pred(ctx, &o.left());
            let _ = writeln!(ctx.out, "        let mut {}: i32 = {};", t, l);
            let _ = writeln!(ctx.out, "        if {} == 0 {{", t);
            let r = self.emit_hoisted_guard_pred(ctx, &o.right());
            let _ = writeln!(ctx.out, "            {} = {};\n        }}", t, r);
            return t;
        }
        if let Some(c) = node.as_call_node() {
            let nm = cid_str(&c.name());
            if nm == "!" {
                if let Some(recv) = c.receiver() {
                    let sub = self.emit_hoisted_guard_pred(ctx, &recv);
                    let _ = writeln!(
                        ctx.out,
                        "        let {}: i32 = if {} < 0 {{ -1 }} else if {} == 0 {{ 1 }} else {{ 0 }};",
                        t, sub, sub
                    );
                    return t;
                }
            } else if nm == "nil?" {
                if let Some(recv) = c.receiver() {
                    let v = self.emit_hoisted_guard_val(ctx, &recv);
                    let _ = writeln!(
                        ctx.out,
                        "        let {}: i32 = if nil_p({}) {{ 1 }} else if special_const_p({}) || exact_str_p({}) || exact_ary_p({}) || exact_hash_p({}) {{ 0 }} else {{ -1 }};",
                        t, v, v, v, v, v
                    );
                    return t;
                }
            } else if nm == "frozen?" {
                if let Some(recv) = c.receiver() {
                    let v = self.emit_hoisted_guard_val(ctx, &recv);
                    let _ = writeln!(
                        ctx.out,
                        "        let {}: i32 = if special_const_p({}) || exact_str_p({}) || exact_ary_p({}) || exact_hash_p({}) {{ if obj_frozen({}) {{ 1 }} else {{ 0 }} }} else {{ -1 }};",
                        t, v, v, v, v, v
                    );
                    return t;
                }
            } else if nm == "empty?" {
                if let Some(recv) = c.receiver() {
                    let v = self.emit_hoisted_guard_val(ctx, &recv);
                    let _ = writeln!(
                        ctx.out,
                        "        let {}: i32 = if exact_str_p({}) {{ if rstring_len({}) == 0 {{ 1 }} else {{ 0 }} }} else if exact_ary_p({}) {{ if rarray_len({}) == 0 {{ 1 }} else {{ 0 }} }} else if exact_hash_p({}) {{ if rhash_empty_p({}) {{ 1 }} else {{ 0 }} }} else {{ -1 }};",
                        t, v, v, v, v, v, v
                    );
                    return t;
                }
            } else if matches!(nm, "is_a?" | "kind_of?") {
                if let (Some(recv), Some(a0)) = (
                    c.receiver(),
                    c.arguments().and_then(|a| a.arguments().first()),
                ) {
                    let v = self.emit_hoisted_guard_val(ctx, &recv);
                    let cname = a0
                        .as_constant_read_node()
                        .map(|cr| cid_string(cr.name()))
                        .or_else(|| {
                            a0.as_constant_path_node()
                                .and_then(|cp| cp.name().map(cid_string))
                        })
                        .unwrap_or_default();
                    let ko = format!(
                        "special_const_p({}) || exact_str_p({}) || exact_ary_p({}) || exact_hash_p({})",
                        v, v, v, v
                    );
                    let cond = match cname.as_str() {
                        "String" => format!("if exact_str_p({}) {{ 1 }} else if {} {{ 0 }} else {{ -1 }}", v, ko),
                        "Array" => format!("if exact_ary_p({}) {{ 1 }} else if {} {{ 0 }} else {{ -1 }}", v, ko),
                        "Hash" => format!("if exact_hash_p({}) {{ 1 }} else if {} {{ 0 }} else {{ -1 }}", v, ko),
                        "Integer" => format!("if fixnum_p({}) {{ 1 }} else if {} {{ 0 }} else {{ -1 }}", v, ko),
                        "Symbol" => format!("if symbol_p({}) {{ 1 }} else if {} {{ 0 }} else {{ -1 }}", v, ko),
                        "Float" => format!("if rb_float_type_p({}) {{ 1 }} else if {} {{ 0 }} else {{ -1 }}", v, ko),
                        "Numeric" => format!("if fixnum_p({}) || rb_float_type_p({}) {{ 1 }} else if {} {{ 0 }} else {{ -1 }}", v, v, ko),
                        _ => "-1".to_string(),
                    };
                    let _ = writeln!(ctx.out, "        let {}: i32 = {};", t, cond);
                    return t;
                }
            } else if matches!(nm, "<" | "<=" | ">" | ">=" | "==" | "!=") {
                if let (Some(recv), Some(a0)) = (
                    c.receiver(),
                    c.arguments().and_then(|a| a.arguments().first()),
                ) {
                    let (ok_l, val_l) = self.emit_hoisted_guard_int(ctx, &recv);
                    let (ok_r, val_r) = self.emit_hoisted_guard_int(ctx, &a0);
                    let _ = writeln!(
                        ctx.out,
                        "        let {}: i32 = if {} && {} {{ if {} {} {} {{ 1 }} else {{ 0 }} }} else {{ -1 }};",
                        t, ok_l, ok_r, val_l, nm, val_r
                    );
                    return t;
                }
            }
        }
        let _ = writeln!(ctx.out, "        let {}: i32 = -1;", t);
        t
    }

    fn emit_vararg_param_binding(
        &mut self,
        ctx: &mut Ctx,
        def_node: &DefNode<'a>,
        bind_blk_param: bool,
    ) {
        let Some(params) = def_node.parameters() else {
            return;
        };
        let req_count = params.requireds().len();
        let opt_count = params.optionals().len();
        let rest_param = params.rest();
        let has_kw = !params.keywords().is_empty() || params.keyword_rest().is_some();

        if has_kw {
            ctx.out.push_str("    let mut kw_hash: VALUE = QNIL;\n");
            ctx.out.push_str("    let pos_argc: c_int = fix2long(rubun_kw_extract(argc, argv, &mut kw_hash)) as c_int;\n");
        } else {
            ctx.out.push_str("    let pos_argc: c_int = argc;\n");
        }

        let max_pos: i32 = if rest_param.is_some() {
            -1
        } else {
            (req_count + opt_count) as i32
        };
        let mut required = Vec::new();
        let mut optional = Vec::new();
        for kw in params.keywords().iter() {
            if let Some(k) = kw.as_required_keyword_parameter_node() { required.push(cid_string(k.name())); }
            if let Some(k) = kw.as_optional_keyword_parameter_node() { optional.push(cid_string(k.name())); }
        }
        let arity_error = if required.is_empty() {
            format!("rb_error_arity(pos_argc, {req_count}, {max_pos})")
        } else {
            let range = if max_pos < 0 { format!("{req_count}+") }
                else if max_pos == req_count as i32 { req_count.to_string() } else { format!("{req_count}..{max_pos}") };
            let keyword = if required.len() == 1 { "keyword" } else { "keywords" };
            let message = format!("wrong number of arguments (given %d, expected {range}; required {keyword}: {})", required.join(", "));
            format!("rb_raise(rb_eArgError, c{message:?}.as_ptr(), pos_argc)")
        };
        if req_count > 0 {
            let _ = writeln!(ctx.out, "    if pos_argc < {req_count} {{ {arity_error}; }}");
        }
        if max_pos >= 0 {
            let _ = writeln!(ctx.out, "    if pos_argc > {max_pos} {{ {arity_error}; }}");
        }

        let kw_rest_name = params.keyword_rest().and_then(|k| k.as_keyword_rest_parameter_node())
            .and_then(|k| k.name().map(cid_string));
        if has_kw {
            let ids: Vec<_> = required.iter().chain(&optional).map(|name| self.intern_id(name)).collect();
            let count = ids.len();
            let optional_count = if params.keyword_rest().is_some() { -(optional.len() as i32) - 1 } else { optional.len() as i32 };
            let empty = if kw_rest_name.is_some() { "rb_hash_new()" } else { "QNIL" };
            let _ = writeln!(ctx.out, "    let kw_rest = if nil_p(kw_hash) {{ {empty} }} else {{ rb_hash_dup(kw_hash) }};");
            let _ = writeln!(ctx.out, "    let mut kw_values = [QUNDEF; {count}];");
            let _ = writeln!(ctx.out, "    let kw_ids: [ID; {count}] = [{}];", ids.join(", "));
            if required.is_empty() {
                let _ = writeln!(ctx.out, "    if !nil_p(kw_hash) {{ rb_get_kwargs(kw_rest, kw_ids.as_ptr(), 0, {optional_count}, kw_values.as_mut_ptr()); }}");
            } else {
                let _ = writeln!(ctx.out, "    rb_get_kwargs(kw_rest, kw_ids.as_ptr(), {}, {optional_count}, kw_values.as_mut_ptr());", required.len());
            }
            for (index, name) in required.iter().chain(&optional).enumerate() {
                let expression = if index < required.len() { format!("kw_values[{index}]") }
                    else { format!("if kw_values[{index}] == QUNDEF {{ QNIL }} else {{ kw_values[{index}] }}") };
                let write = self.emit_lvar_write(ctx, name, &expression);
                let _ = writeln!(ctx.out, "    {write};");
            }
            if let Some(name) = kw_rest_name {
                let write = self.emit_lvar_write(ctx, &name, "kw_rest");
                let _ = writeln!(ctx.out, "    {write};");
            }
        }

        for (i, r) in params.requireds().iter().enumerate() {
            if let Some(rp) = r.as_required_parameter_node() {
                let w = self.emit_lvar_write(ctx, cid_str(&rp.name()), &format!("*argv.add({})", i));
                let _ = writeln!(ctx.out, "    {};", w);
            }
        }

        for (i, o) in params.optionals().iter().enumerate() {
            if let Some(op) = o.as_optional_parameter_node() {
                let idx = req_count + i;
                let nm = cid_string(op.name());
                let _ = writeln!(ctx.out, "    if pos_argc > {} {{", idx);
                let w1 = self.emit_lvar_write(ctx, &nm, &format!("*argv.add({})", idx));
                let _ = writeln!(ctx.out, "        {};", w1);
                ctx.out.push_str("    } else {\n");
                let val = self.emit_expr(ctx, &op.value());
                let w2 = self.emit_lvar_write(ctx, &nm, &val);
                let _ = writeln!(ctx.out, "        {};", w2);
                ctx.out.push_str("    }\n");
            }
        }

        if let Some(rest) = rest_param {
            if let Some(rp) = rest.as_rest_parameter_node() {
                if let Some(nm) = rp.name() {
                    let rs = req_count + opt_count;
                    let expr = format!(
                        "if pos_argc > {} {{ rb_ary_new_from_values((pos_argc - {}) as c_long, argv.add({}) as *const VALUE) }} else {{ rb_ary_new() }}",
                        rs, rs, rs
                    );
                    let w = self.emit_lvar_write(ctx, cid_str(&nm), &expr);
                    let _ = writeln!(ctx.out, "    {};", w);
                }
            }
        }

        let mut kw_index = required.len();
        for kw in params.keywords().iter() {
            if let Some(k) = kw.as_optional_keyword_parameter_node() {
                let _ = writeln!(ctx.out, "    if kw_values[{kw_index}] == QUNDEF {{");
                let default = self.emit_expr(ctx, &k.value());
                let write = self.emit_lvar_write(ctx, &cid_string(k.name()), &default);
                let _ = writeln!(ctx.out, "        {write};\n    }}");
                kw_index += 1;
            }
        }

        if bind_blk_param {
            if let Some(bp) = params.block().and_then(|b| b.as_block_parameter_node()) {
                if let Some(bn) = bp.name() {
                    let bname = cid_str(&bn);
                    let is_fwd = ctx
                        .method_idx
                        .and_then(|mi| self.sema.methods[mi].forward_only_block_param.as_deref())
                        == Some(bname);
                    if !is_fwd {
                        let w = self.emit_lvar_write(
                            ctx,
                            bname,
                            "if rb_block_given_p() != 0 { rb_block_proc() } else { QNIL }",
                        );
                        let _ = writeln!(ctx.out, "    {};", w);
                    }
                }
            }
        }
    }

    fn emit_unboxed_int_companion(&mut self, midx: usize, part: usize) {
        let info = &self.sema.methods[midx];
        let node = info.def_node.as_node().as_def_node().unwrap();
        let sym_hash = info.sym_hash.clone();
        let self_name = info.name.clone();
        let params = node.parameters().unwrap();
        let pnames: Vec<String> = params
            .requireds()
            .iter()
            .filter_map(|r| r.as_required_parameter_node().map(|rp| cid_string(rp.name())))
            .collect();
        let sig = pnames
            .iter()
            .map(|p| format!("u_{}: i64", Self::rs_ident(p)))
            .collect::<Vec<_>>()
            .join(", ");
        let body_expr = Self::emit_unboxed_int_expr(&node.body().unwrap(), &self_name, &sym_hash);
        let mut s = String::new();
        let _ = writeln!(
            s,
            "\nunsafe fn rubun_u_{}({}) -> i64 {{\n    {}\n}}",
            sym_hash, sig, body_expr
        );
        self.part_defs[part].push_str(&s);
    }

    fn emit_unboxed_int_expr(node: &Node<'_>, self_name: &str, sym_hash: &str) -> String {
        if let Some(stmts) = node.as_statements_node() {
            Self::emit_unboxed_int_expr(&stmts.body().last().unwrap(), self_name, sym_hash)
        } else if let Some(intn) = node.as_integer_node() {
            format!("{}_i64", integer_to_i64(&intn.value()).unwrap_or(0))
        } else if let Some(lv) = node.as_local_variable_read_node() {
            format!("u_{}", Self::rs_ident(cid_str(&lv.name())))
        } else if let Some(ret) = node.as_return_node() {
            let a0 = ret.arguments().unwrap().arguments().first().unwrap();
            Self::emit_unboxed_int_expr(&a0, self_name, sym_hash)
        } else if let Some(p) = node.as_parentheses_node() {
            format!("({})", Self::emit_unboxed_int_expr(&p.body().unwrap(), self_name, sym_hash))
        } else if let Some(ifn) = node.as_if_node() {
            let cond = Self::emit_unboxed_int_cond(&ifn.predicate(), self_name, sym_hash);
            let th = Self::emit_unboxed_int_expr(&ifn.statements().unwrap().as_node(), self_name, sym_hash);
            let el = Self::emit_unboxed_int_expr(&ifn.subsequent().unwrap(), self_name, sym_hash);
            format!("(if {} {{ {} }} else {{ {} }})", cond, th, el)
        } else if let Some(en) = node.as_else_node() {
            Self::emit_unboxed_int_expr(&en.statements().unwrap().as_node(), self_name, sym_hash)
        } else if let Some(c) = node.as_call_node() {
            let nm = cid_str(&c.name());
            if c.receiver().is_none() && nm == self_name {
                let args = c
                    .arguments()
                    .map(|a| {
                        a.arguments()
                            .iter()
                            .map(|arg| Self::emit_unboxed_int_expr(&arg, self_name, sym_hash))
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                format!("rubun_u_{}({})", sym_hash, args)
            } else {
                let l = Self::emit_unboxed_int_expr(&c.receiver().unwrap(), self_name, sym_hash);
                let r = Self::emit_unboxed_int_expr(
                    &c.arguments().unwrap().arguments().first().unwrap(),
                    self_name,
                    sym_hash,
                );
                match nm {
                    "+" => format!("({}).wrapping_add({})", l, r),
                    "-" => format!("({}).wrapping_sub({})", l, r),
                    "*" => format!("({}).wrapping_mul({})", l, r),
                    _ => format!("(({}) {} ({}))", l, nm, r),
                }
            }
        } else {
            "0_i64".to_string()
        }
    }

    fn emit_unboxed_int_cond(node: &Node<'_>, self_name: &str, sym_hash: &str) -> String {
        if let Some(c) = node.as_call_node() {
            let l = Self::emit_unboxed_int_expr(&c.receiver().unwrap(), self_name, sym_hash);
            let r = Self::emit_unboxed_int_expr(
                &c.arguments().unwrap().arguments().first().unwrap(),
                self_name,
                sym_hash,
            );
            format!("(({}) {} ({}))", l, cid_str(&c.name()), r)
        } else if let Some(a) = node.as_and_node() {
            format!(
                "(({}) && ({}))",
                Self::emit_unboxed_int_cond(&a.left(), self_name, sym_hash),
                Self::emit_unboxed_int_cond(&a.right(), self_name, sym_hash)
            )
        } else if let Some(o) = node.as_or_node() {
            format!(
                "(({}) || ({}))",
                Self::emit_unboxed_int_cond(&o.left(), self_name, sym_hash),
                Self::emit_unboxed_int_cond(&o.right(), self_name, sym_hash)
            )
        } else {
            "false".to_string()
        }
    }

    // ── Local Variable Accessors ────────────────────────────────────────────

    pub fn env_expr_at(&self, ctx: &Ctx, owner_depth: usize) -> String {
        let mut expr = ctx.env_var.as_ref().unwrap().clone();
        let hops = ctx.env_depth.saturating_sub(owner_depth);
        for _ in 0..hops {
            expr = format!("rubun_env_get({}, 1)", expr);
        }
        expr
    }

    pub fn lvar_lvalue(&self, ctx: &Ctx, name: &str) -> String {
        if let Some(rn) = ctx.local_rename.get(name) {
            return rn.clone();
        }
        if ctx.block_locals.contains(name) {
            Self::rs_ident(name)
        } else if let Some(&(depth, slot)) = ctx.captured_map.get(name) {
            format!("rubun_env_get({}, {})", self.env_expr_at(ctx, depth), slot)
        } else if ctx.has_frame {
            format!("(*f).{}", Self::rs_ident(name))
        } else {
            Self::rs_ident(name)
        }
    }

    pub fn emit_lvar_write(&self, ctx: &Ctx, name: &str, val_expr: &str) -> String {
        if let Some(rn) = ctx.local_rename.get(name) {
            return format!("{} = {}", rn, val_expr);
        }
        if ctx.block_locals.contains(name) {
            format!("{} = {}", Self::rs_ident(name), val_expr)
        } else if let Some(&(depth, slot)) = ctx.captured_map.get(name) {
            format!(
                "rubun_env_set({}, {}, {})",
                self.env_expr_at(ctx, depth),
                slot,
                val_expr
            )
        } else if ctx.has_frame {
            format!("(*f).{} = {}", Self::rs_ident(name), val_expr)
        } else {
            format!("{} = {}", Self::rs_ident(name), val_expr)
        }
    }

    pub fn method_info(&self, ctx: &Ctx) -> Option<&'a MethodInfo<'a>> {
        ctx.method_idx.map(|i| &self.sema.methods[i])
    }

    /// Wave 48-2: Conservatively verifies that an empty `**kwrest` parameter can never be
    /// mutated or returned as a mutable Hash from `body`, allowing `_nokw` and `_kwfast` to
    /// bind it to a shared frozen empty Hash (`rubun_empty_frozen_hash48()`) with 0 allocations.
    fn is_kwrest_safe_empty(&self, body: &Node<'a>, name: &str, nesting_names: &[String]) -> bool {
        use ruby_prism::Visit;
        fn is_lvar(n: &Node<'_>, name: &str) -> bool {
            n.as_local_variable_read_node()
                .is_some_and(|lv| cid_str(&lv.name()) == name)
        }
        fn pred_guards_nonempty(pred: &Node<'_>, name: &str) -> bool {
            if let Some(p) = pred.as_parentheses_node() {
                if let Some(b) = p.body() {
                    let inner = b
                        .as_statements_node()
                        .and_then(|s| if s.body().len() == 1 { s.body().first() } else { None })
                        .unwrap_or(b);
                    return pred_guards_nonempty(&inner, name);
                }
            }
            if let Some(a) = pred.as_and_node() {
                return pred_guards_nonempty(&a.left(), name) || pred_guards_nonempty(&a.right(), name);
            }
            if let Some(c) = pred.as_call_node() {
                let nm = cid_str(&c.name());
                if matches!(nm, "key?" | "has_key?" | "include?" | "member?" | "any?" | "present?") {
                    if let Some(r) = c.receiver() {
                        return is_lvar(&r, name);
                    }
                }
            }
            false
        }
        fn is_readonly_method(nm: &str) -> bool {
            matches!(
                nm,
                "empty?" | "nil?" | "key?" | "has_key?" | "include?" | "member?"
                    | "[]" | "fetch" | "each" | "each_pair" | "each_key" | "each_value"
                    | "keys" | "values" | "length" | "size" | "any?" | "none?" | "map"
                    | "select" | "reject" | "slice" | "except" | "merge" | "dup" | "clone"
                    | "to_h" | "to_hash" | "compact" | "blank?" | "present?" | "is_a?"
                    | "kind_of?" | "==" | "!="
            )
        }
        fn callee_param_is_empty_safe(callee: &MethodInfo<'_>, param_idx: usize) -> bool {
            let def = callee.def_node.as_node().as_def_node().unwrap();
            let Some(params) = def.parameters() else { return false };
            let mut pname: Option<String> = None;
            let mut idx = 0usize;
            for r in params.requireds().iter() {
                if idx == param_idx {
                    pname = r.as_required_parameter_node().map(|rp| cid_string(rp.name()));
                    break;
                }
                idx += 1;
            }
            if pname.is_none() {
                for o in params.optionals().iter() {
                    if idx == param_idx {
                        pname = o.as_optional_parameter_node().map(|op| cid_string(op.name()));
                        break;
                    }
                    idx += 1;
                }
            }
            let Some(pname) = pname else { return false };
            let Some(body) = def.body() else { return false };
            let first_stmt = body
                .as_statements_node()
                .and_then(|s| s.body().first())
                .unwrap_or(body);
            // Check `return <expr> if param.empty?` or `return <expr> if param.nil? || param.empty?`
            let Some(ifn) = first_stmt.as_if_node() else { return false };
            if ifn.subsequent().is_some() {
                return false;
            }
            let then_is_return = ifn
                .statements()
                .and_then(|s| if s.body().len() == 1 { s.body().first() } else { None })
                .and_then(|n| n.as_return_node())
                .is_some_and(|ret| {
                    // Ensure the returned expression does not return `param` itself!
                    ret.arguments().map_or(true, |a| {
                        a.arguments().iter().all(|arg| !is_lvar(&arg, &pname))
                    })
                });
            if !then_is_return {
                return false;
            }
            fn checks_empty(n: &Node<'_>, pname: &str) -> bool {
                if let Some(o) = n.as_or_node() {
                    return checks_empty(&o.left(), pname) || checks_empty(&o.right(), pname);
                }
                if let Some(c) = n.as_call_node() {
                    if cid_str(&c.name()) == "empty?" && c.arguments().is_none() {
                        if let Some(r) = c.receiver() {
                            return is_lvar(&r, pname);
                        }
                    }
                }
                false
            }
            checks_empty(&ifn.predicate(), &pname)
        }

        struct KwRestChecker<'c, 'a> {
            cg: &'c Codegen<'a>,
            name: &'c str,
            nesting_names: &'c [String],
            safe: bool,
            allow_delete_depth: usize,
        }
        impl<'pr, 'c> Visit<'pr> for KwRestChecker<'c, 'pr> {
            fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
                if cid_str(&n.name()) == self.name {
                    // Any bare read not intercepted by an approved parent fails safe.
                    self.safe = false;
                }
            }
            fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
                if cid_str(&n.name()) == self.name {
                    self.safe = false;
                    return;
                }
                ruby_prism::visit_local_variable_write_node(self, n);
            }
            fn visit_assoc_splat_node(&mut self, n: &ruby_prism::AssocSplatNode<'pr>) {
                if let Some(v) = n.value() {
                    if is_lvar(&v, self.name) {
                        return;
                    }
                }
                ruby_prism::visit_assoc_splat_node(self, n);
            }
            fn visit_if_node(&mut self, n: &ruby_prism::IfNode<'pr>) {
                if !self.safe {
                    return;
                }
                let pred = n.predicate();
                self.visit(&pred);
                let guards = pred_guards_nonempty(&pred, self.name);
                if guards {
                    self.allow_delete_depth += 1;
                }
                if let Some(stmts) = n.statements() {
                    self.visit(&stmts.as_node());
                }
                if guards {
                    self.allow_delete_depth -= 1;
                }
                if let Some(sub) = n.subsequent() {
                    self.visit(&sub);
                }
            }
            fn visit_call_node(&mut self, n: &CallNode<'pr>) {
                if !self.safe {
                    return;
                }
                let nm = cid_str(&n.name());
                let recv_is_kwr = n.receiver().as_ref().is_some_and(|r| is_lvar(r, self.name));
                if recv_is_kwr {
                    let allowed = is_readonly_method(nm)
                        || (self.allow_delete_depth > 0 && nm == "delete");
                    if !allowed {
                        self.safe = false;
                        return;
                    }
                    if let Some(a) = n.arguments() {
                        self.visit(&a.as_node());
                    }
                    if let Some(b) = n.block() {
                        self.visit(&b);
                    }
                    return;
                }
                // Check if `self.name` is passed as positional arg to a static singleton helper
                // whose matching param returns early when `.empty?`.
                if let Some(args) = n.arguments() {
                    let arg_vec: Vec<Node<'pr>> = args.arguments().iter().collect();
                    let kwr_arg_idx = arg_vec.iter().position(|a| is_lvar(a, self.name));
                    if let Some(ai) = kwr_arg_idx {
                        let static_callee = n.receiver().and_then(|r| {
                            if Codegen::static_const_path(&r) {
                                let enc = self.nesting_names.last().map(std::slice::from_ref).unwrap_or_default();
                                let cp = resolve_const_path_str(enc, &r);
                                cp.as_deref()
                                    .and_then(|c| self.cg.sema.resolve_static_singleton(c, nm, arg_vec.len()))
                                    .or_else(|| {
                                        resolve_const_path_str(&[], &r)
                                            .and_then(|c| self.cg.sema.resolve_static_singleton(&c, nm, arg_vec.len()))
                                    })
                            } else {
                                None
                            }
                        });
                        if let Some(callee) = static_callee {
                            if callee_param_is_empty_safe(callee, ai) {
                                if let Some(r) = n.receiver() {
                                    self.visit(&r);
                                }
                                for (i, a) in arg_vec.iter().enumerate() {
                                    if i != ai {
                                        self.visit(a);
                                    }
                                }
                                if let Some(b) = n.block() {
                                    self.visit(&b);
                                }
                                return;
                            }
                        }
                    }
                }
                ruby_prism::visit_call_node(self, n);
            }
        }
        let mut chk = KwRestChecker {
            cg: self,
            name,
            nesting_names,
            safe: true,
            allow_delete_depth: 0,
        };
        chk.visit(body);
        chk.safe
    }

    pub fn unused_block_param_ref(_bp: &BlockParameterNode<'_>) {}
}
