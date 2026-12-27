use crate::ast_util::{
    bytes_string, cid_str, cid_string, fixable_i64, fixed_block_args, integer_to_decimal_string, integer_to_i64,
    loc_key, resolve_const_path_str,
};
use crate::codegen::{Codegen, Ctx, LoopEntry};
use crate::erb::{extract_safe_append_literal, fusable_tag_call, is_non_escaping_local_assigns_call};
use crate::sema::{
    can_inline_block_call, match_chunked_caller_locations_find, match_fused_string_kernel,
    ArityKind, AryBlockPassKind, FusedStringKernel, Visibility,
};
use crate::type_hints::TypeRef;
use ruby_prism::{
    ArrayNode, BeginNode, BlockNode, CallNode, CaseNode, IfNode, LambdaNode, MultiWriteNode, Node,
    NodeList, RescueModifierNode, RescueNode, UnlessNode,
};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

fn builtin_1arg_fn(name: &str) -> Option<&'static str> {
    Some(match name {
        "+" => "rubun_add",
        "-" => "rubun_sub",
        "*" => "rubun_mul",
        "/" => "rubun_div",
        "%" => "rubun_mod",
        "<" => "rubun_lt",
        "<=" => "rubun_le",
        ">" => "rubun_gt",
        ">=" => "rubun_ge",
        "==" => "rubun_eq",
        "!=" => "rubun_neq",
        "===" => "rubun_case_eq",
        "<<" => "rubun_lshift",
        ">>" => "rubun_rshift",
        "&" => "rubun_band",
        "|" => "rubun_bor",
        "^" => "rubun_bxor",
        "[]" => "rubun_aref1",
        "push" => "rubun_ary_push1",
        "concat" => "rubun_ary_concat1",
        "unshift" => "rubun_ary_unshift1",
        "join" => "rubun_ary_join1",
        "key?" | "has_key?" => "rubun_key_p",
        "delete" => "rubun_hash_delete",
        "include?" => "rubun_include_p",
        "start_with?" => "rubun_str_start_with_val",
        "end_with?" => "rubun_str_end_with_val",
        "is_a?" => "rubun_is_a",
        "kind_of?" => "rubun_kind_of",
        _ => return None,
    })
}

impl<'a> Codegen<'a> {
    pub fn emit_expr(&mut self, ctx: &mut Ctx, node: &Node<'a>) -> String {
        if let Some(stmts) = node.as_statements_node() {
            let body: Vec<Node<'a>> = stmts.body().iter().collect();
            if ctx.in_erb {
                let mut last = "QNIL".to_string();
                let mut i = 0;
                while i < body.len() {
                    if let Some(lit) = extract_safe_append_literal(&body[i]) {
                        let mut merged = lit;
                        let mut j = i + 1;
                        while j < body.len() {
                            if let Some(lit2) = extract_safe_append_literal(&body[j]) {
                                merged.extend_from_slice(&lit2);
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        self.emit_erb_static_lit(ctx, &merged);
                        if j == body.len() {
                            last = "erb_ob".to_string();
                        }
                        i = j;
                        continue;
                    }
                    let v = self.emit_expr(ctx, &body[i]);
                    if i + 1 < body.len() {
                        if !matches!(v.as_str(), "QNIL" | "QTRUE" | "QFALSE" | "erb_ob") {
                            let _ = writeln!(ctx.out, "    let _ = {};", v);
                        }
                    } else {
                        last = v;
                    }
                    i += 1;
                }
                return last;
            }
            let mut last = "QNIL".to_string();
            for (idx, s) in body.iter().enumerate() {
                let v = self.emit_expr(ctx, s);
                if idx + 1 < body.len() {
                    if !matches!(v.as_str(), "QNIL" | "QTRUE" | "QFALSE") {
                        let _ = writeln!(ctx.out, "    let _ = {};", v);
                    }
                } else {
                    last = v;
                }
            }
            return last;
        }

        if node.as_nil_node().is_some() {
            return "QNIL".to_string();
        }
        if node.as_true_node().is_some() {
            return "QTRUE".to_string();
        }
        if node.as_false_node().is_some() {
            return "QFALSE".to_string();
        }
        if node.as_self_node().is_some() {
            return ctx.self_expr.clone();
        }
        if let Some(intn) = node.as_integer_node() {
            let iv = intn.value();
            if let Some(v) = integer_to_i64(&iv) {
                if fixable_i64(v) {
                    return format!("long2fix({}_i64)", v);
                }
            }
            let dec = integer_to_decimal_string(&iv);
            return format!("rb_cstr_to_inum({}, 10, 0)", Self::rs_cstr(dec.as_bytes()));
        }
        if let Some(fln) = node.as_float_node() {
            return format!("rb_float_new({})", Self::rs_float(fln.value()));
        }
        if let Some(rat) = node.as_rational_node() {
            let num_i = rat.numerator();
            let num = integer_to_i64(&num_i)
                .map(|v| format!("long2num({}_i64)", v))
                .unwrap_or_else(|| {
                    let s = integer_to_decimal_string(&num_i);
                    format!("rb_cstr_to_inum({}, 10, 0)", Self::rs_cstr(s.as_bytes()))
                });
            let den_i = rat.denominator();
            let den = integer_to_i64(&den_i)
                .map(|v| format!("long2num({}_i64)", v))
                .unwrap_or_else(|| {
                    let s = integer_to_decimal_string(&den_i);
                    format!("rb_cstr_to_inum({}, 10, 0)", Self::rs_cstr(s.as_bytes()))
                });
            return format!("rb_rational_new({}, {})", num, den);
        }
        if let Some(sym) = node.as_symbol_node() {
            let id = self.intern_id(&bytes_string(sym.unescaped()));
            return format!("id2sym({})", id);
        }
        if let Some(isym) = node.as_interpolated_symbol_node() {
            let s = self.emit_interpolated_string(ctx, isym.parts());
            return format!("id2sym(rb_intern_str({}))", s);
        }
        if let Some(sn) = node.as_string_node() {
            return self.emit_string_literal(ctx, sn.unescaped());
        }
        if let Some(isn) = node.as_interpolated_string_node() {
            return self.emit_interpolated_string(ctx, isn.parts());
        }
        if let Some(es) = node.as_embedded_statements_node() {
            return match es.statements() {
                Some(s) => self.emit_expr(ctx, &s.as_node()),
                None => "QNIL".to_string(),
            };
        }
        if let Some(ev) = node.as_embedded_variable_node() {
            return self.emit_expr(ctx, &ev.variable());
        }
        if let Some(re) = node.as_regular_expression_node() {
            let mut flags = 0i32;
            if re.is_ignore_case() {
                flags |= 1;
            }
            if re.is_extended() {
                flags |= 2;
            }
            if re.is_multi_line() {
                flags |= 4;
            }
            if re.is_ascii_8bit() {
                flags |= 32; // Regexp::NOENCODING (/n), independent of the pattern's bytes.
            }
            return self.intern_regexp(re.unescaped(), flags, re.is_ascii_8bit());
        }
        if let Some(ire) = node.as_interpolated_regular_expression_node() {
            let s = self.emit_interpolated_string(ctx, ire.parts());
            let mut flags = 0i32;
            if ire.is_ignore_case() {
                flags |= 1;
            }
            if ire.is_extended() {
                flags |= 2;
            }
            if ire.is_multi_line() {
                flags |= 4;
            }
            let t = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_reg_new_str({}, {});", t, s, flags);
            return t;
        }
        if node.as_source_file_node().is_some() {
            let fp = match ctx.file_id {
                Some(fid) if fid < self.sema.files.len() => self.sema.files[fid].path.to_string(),
                _ => ctx.rel_path.clone(),
            };
            return self.intern_fstr(fp.as_bytes());
        }
        if let Some(sl) = node.as_source_line_node() {
            let line = sl.location().start_line();
            return format!("long2fix({}_i64)", line);
        }
        if node.as_source_encoding_node().is_some() {
            return "rb_enc_from_encoding(rb_utf8_encoding())".to_string();
        }
        if let Some(xs) = node.as_x_string_node() {
            let cmd = self.emit_string_literal(ctx, xs.unescaped());
            let t = self.next_tmp();
            let id = self.intern_id("`");
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_funcallv({}, {}, 1, &{});",
                t, ctx.self_expr, id, cmd
            );
            return t;
        }
        if let Some(ixs) = node.as_interpolated_x_string_node() {
            let cmd = self.emit_interpolated_string(ctx, ixs.parts());
            let t = self.next_tmp();
            let id = self.intern_id("`");
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_funcallv({}, {}, 1, &{});",
                t, ctx.self_expr, id, cmd
            );
            return t;
        }
        if let Some(p) = node.as_parentheses_node() {
            return match p.body() {
                Some(b) => self.emit_expr(ctx, &b),
                None => "QNIL".to_string(),
            };
        }
        if let Some(im) = node.as_implicit_node() {
            return self.emit_expr(ctx, &im.value());
        }

        // ── Variables ──
        let local = if let Some(lv) = node.as_local_variable_read_node() {
            Some(self.lvar_lvalue(ctx, cid_str(&lv.name())))
        } else if node.as_it_local_variable_read_node().is_some() {
            Some(self.lvar_lvalue(ctx, "__rubun_it"))
        } else {
            None
        };
        if let Some(local) = local {
            // The receiver, argument or key is evaluated before later expressions
            // can reassign its slot, including a slot shared with a Ruby block.
            let value = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {value}: VALUE = {local};");
            return value;
        }
        if let Some(lvw) = node.as_local_variable_write_node() {
            let nm = cid_str(&lvw.name()).to_string();
            // Wave 61: Skip allocating Proc for devirtualized non-escaping local lambdas.
            if !ctx.in_cold_fallback {
                let wk = loc_key(0, &node.location());
                if self
                    .method_info(ctx)
                    .and_then(|mi| mi.inline_local_lambdas.get(nm.as_str()))
                    .map_or(false, |il| il.write_key == wk)
                {
                    return "QNIL".to_string();
                }
            }
            let inferred_ty = if self.type_hints.is_some() {
                self.infer_expr_type(ctx, &lvw.value())
            } else {
                None
            };
            // Wave 58-2: Inside synthesized `*_into` companions, bind the primary view buffer
            // directly to `__rubun_dst_io` (zero intermediate String.new allocation!).
            let is_stream_dst_init = ctx.stream_dst_io.as_deref() == Some(nm.as_str())
                && lvw.value().as_call_node().map_or(false, |c| {
                    cid_str(&c.name()) == "new"
                        && c.arguments().is_none()
                        && c.block().is_none()
                        && c.receiver().map_or(false, |r| {
                            r.as_constant_read_node().map_or(false, |cr| cid_str(&cr.name()) == "String")
                                || r.as_constant_path_node().map_or(false, |cp| {
                                    cp.parent().is_none()
                                        && cp.name().map_or(false, |n| cid_str(&n) == "String")
                                })
                        })
                });
            // Wave 57: Pre-size ONLY the method's primary view buffer (`io = String.new`),
            // avoiding 16 KiB allocations on tiny `content_for` scratch buffers.
            let presized_val = if is_stream_dst_init {
                None
            } else {
                self.method_info(ctx).and_then(|mi| {
                    if mi.view_buf_est_cap > 0 && mi.view_buf_var.as_deref() == Some(nm.as_str()) {
                        let c = lvw.value().as_call_node()?;
                        if cid_str(&c.name()) == "new" && c.arguments().is_none() && c.block().is_none() {
                            let rnode = c.receiver()?;
                            let is_str = rnode.as_constant_read_node().map_or(false, |cr| cid_str(&cr.name()) == "String")
                                || rnode.as_constant_path_node().map_or(false, |cp| {
                                    cp.parent().is_none() && cp.name().map_or(false, |n| cid_str(&n) == "String")
                                });
                            if is_str {
                                return Some((rnode, (mi.view_buf_est_cap.saturating_mul(2)).clamp(256, 16384)));
                            }
                        }
                    }
                    None
                })
            };
            let val = if is_stream_dst_init {
                "__rubun_dst_io".to_string()
            } else if let Some((rnode, cap)) = presized_val {
                let recv = self.emit_expr(ctx, &rnode);
                let id_new = self.intern_id("new");
                let vt = self.next_tmp();
                let _ = writeln!(
                    ctx.out,
                    "    let {vt}: VALUE = if {recv} == rb_cString && rb_method_basic_definition_p(rb_singleton_class(rb_cString), {id_new}) != 0 {{ rb_str_buf_new({cap} as c_long) }} else {{ rb_funcallv({recv}, {id_new}, 0, core::ptr::null()) }};"
                );
                vt
            } else {
                self.emit_expr(ctx, &lvw.value())
            };
            let t = self.next_tmp();
            let w = self.emit_lvar_write(ctx, &nm, &t);
            let _ = writeln!(ctx.out, "    let {}: VALUE = {}; {};", t, val, w);
            if self.type_hints.is_some() {
                if let Some(ty) = inferred_ty {
                    ctx.var_types.insert(nm, ty);
                } else {
                    ctx.var_types.remove(&nm);
                }
            }
            return t;
        }
        if let Some(lvo) = node.as_local_variable_or_write_node() {
            let nm = cid_string(lvo.name());
            let rhs_ty = if self.type_hints.is_some() && !ctx.var_types.contains_key(&nm) {
                self.infer_expr_type(ctx, &lvo.value())
            } else {
                None
            };
            let t = self.next_tmp();
            let _ = writeln!(ctx.out, "    let mut {}: VALUE = {};", t, self.lvar_lvalue(ctx, &nm));
            let _ = writeln!(ctx.out, "    if !rtest({}) {{", t);
            let val = self.emit_expr(ctx, &lvo.value());
            let w = self.emit_lvar_write(ctx, &nm, &t);
            let _ = writeln!(ctx.out, "        {} = {}; {};", t, val, w);
            ctx.out.push_str("    }\n");
            if let Some(ty) = rhs_ty {
                ctx.var_types.insert(nm, ty);
            }
            return t;
        }
        if let Some(lva) = node.as_local_variable_and_write_node() {
            let nm = cid_string(lva.name());
            if self.type_hints.is_some() {
                ctx.var_types.remove(&nm);
            }
            let t = self.next_tmp();
            let _ = writeln!(ctx.out, "    let mut {}: VALUE = {};", t, self.lvar_lvalue(ctx, &nm));
            let _ = writeln!(ctx.out, "    if rtest({}) {{", t);
            let val = self.emit_expr(ctx, &lva.value());
            let w = self.emit_lvar_write(ctx, &nm, &t);
            let _ = writeln!(ctx.out, "        {} = {}; {};", t, val, w);
            ctx.out.push_str("    }\n");
            return t;
        }
        if let Some(lvop) = node.as_local_variable_operator_write_node() {
            let nm = cid_string(lvop.name());
            if self.type_hints.is_some() {
                ctx.var_types.remove(&nm);
            }
            let cur = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = {};", cur, self.lvar_lvalue(ctx, &nm));
            let rhs = self.emit_expr(ctx, &lvop.value());
            let res = self.emit_binary_op(ctx, cid_str(&lvop.binary_operator()), &cur, &rhs);
            let t = self.next_tmp();
            let w = self.emit_lvar_write(ctx, &nm, &t);
            let _ = writeln!(ctx.out, "    let {}: VALUE = {}; {};", t, res, w);
            return t;
        }

        if let Some(iv) = node.as_instance_variable_read_node() {
            let nm = cid_str(&iv.name());
            if ctx.in_erb && nm == "@output_buffer" {
                return "erb_ob".to_string();
            }
            let t = self.next_tmp();
            let ivc = self.next_ivc();
            let id = self.intern_id(nm);
            let _ = writeln!(ctx.out, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc);
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), {}, {});",
                t, ivc, ctx.self_expr, id
            );
            return t;
        }
        if let Some(ivw) = node.as_instance_variable_write_node() {
            let nm = cid_string(ivw.name());
            let val = self.emit_expr(ctx, &ivw.value());
            let t = self.next_tmp();
            let ivc = self.next_ivc();
            let id = self.intern_id(&nm);
            let _ = writeln!(ctx.out, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc);
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}; rubun_ivar_set_ic(core::ptr::addr_of_mut!({}), {}, {}, {});",
                t, val, ivc, ctx.self_expr, id, t
            );
            if ctx.in_erb && nm == "@output_buffer" {
                let _ = writeln!(
                    ctx.out,
                    "    erb_ob = {}; erb_raw_buf = rubun_erb_output_buffer_raw(erb_ob);",
                    t
                );
            }
            return t;
        }
        if let Some(ivo) = node.as_instance_variable_or_write_node() {
            let id = self.intern_id(cid_str(&ivo.name()));
            let t = self.next_tmp();
            let ivc = self.next_ivc();
            let _ = writeln!(ctx.out, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc);
            let _ = writeln!(
                ctx.out,
                "    let mut {}: VALUE = rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), {}, {});",
                t, ivc, ctx.self_expr, id
            );
            let _ = writeln!(ctx.out, "    if !rtest({}) {{", t);
            let val = self.emit_expr(ctx, &ivo.value());
            let _ = writeln!(
                ctx.out,
                "        {} = {}; rubun_ivar_set_ic(core::ptr::addr_of_mut!({}), {}, {}, {});",
                t, val, ivc, ctx.self_expr, id, t
            );
            ctx.out.push_str("    }\n");
            return t;
        }
        if let Some(iva) = node.as_instance_variable_and_write_node() {
            let id = self.intern_id(cid_str(&iva.name()));
            let t = self.next_tmp();
            let ivc = self.next_ivc();
            let _ = writeln!(ctx.out, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc);
            let _ = writeln!(
                ctx.out,
                "    let mut {}: VALUE = rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), {}, {});",
                t, ivc, ctx.self_expr, id
            );
            let _ = writeln!(ctx.out, "    if rtest({}) {{", t);
            let val = self.emit_expr(ctx, &iva.value());
            let _ = writeln!(
                ctx.out,
                "        {} = {}; rubun_ivar_set_ic(core::ptr::addr_of_mut!({}), {}, {}, {});",
                t, val, ivc, ctx.self_expr, id, t
            );
            ctx.out.push_str("    }\n");
            return t;
        }
        if let Some(ivop) = node.as_instance_variable_operator_write_node() {
            let id = self.intern_id(cid_str(&ivop.name()));
            let cur = self.next_tmp();
            let ivc = self.next_ivc();
            let _ = writeln!(ctx.out, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc);
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), {}, {});",
                cur, ivc, ctx.self_expr, id
            );
            let rhs = self.emit_expr(ctx, &ivop.value());
            let res = self.emit_binary_op(ctx, cid_str(&ivop.binary_operator()), &cur, &rhs);
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}; rubun_ivar_set_ic(core::ptr::addr_of_mut!({}), {}, {}, {});",
                t, res, ivc, ctx.self_expr, id, t
            );
            return t;
        }

        if let Some(cv) = node.as_class_variable_read_node() {
            let owner = self.enclosing_cvar_owner(ctx);
            let id = self.intern_id(cid_str(&cv.name()));
            let t = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_cvar_get({}, {});", t, owner, id);
            return t;
        }
        if let Some(cvw) = node.as_class_variable_write_node() {
            let owner = self.enclosing_cvar_owner(ctx);
            let val = self.emit_expr(ctx, &cvw.value());
            let id = self.intern_id(cid_str(&cvw.name()));
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}; rb_cvar_set({}, {}, {});",
                t, val, owner, id, t
            );
            return t;
        }
        if let Some(cvo) = node.as_class_variable_or_write_node() {
            let owner = self.enclosing_cvar_owner(ctx);
            let id = self.intern_id(cid_str(&cvo.name()));
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let mut {}: VALUE = if rtest(rb_cvar_defined({}, {})) {{ rb_cvar_get({}, {}) }} else {{ QNIL }};",
                t, owner, id, owner, id
            );
            let _ = writeln!(ctx.out, "    if !rtest({}) {{", t);
            let val = self.emit_expr(ctx, &cvo.value());
            let _ = writeln!(
                ctx.out,
                "        {} = {}; rb_cvar_set({}, {}, {});",
                t, val, owner, id, t
            );
            ctx.out.push_str("    }\n");
            return t;
        }
        if let Some(cvop) = node.as_class_variable_operator_write_node() {
            let owner = self.enclosing_cvar_owner(ctx);
            let id = self.intern_id(cid_str(&cvop.name()));
            let cur = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_cvar_get({}, {});", cur, owner, id);
            let rhs = self.emit_expr(ctx, &cvop.value());
            let res = self.emit_binary_op(ctx, cid_str(&cvop.binary_operator()), &cur, &rhs);
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}; rb_cvar_set({}, {}, {});",
                t, res, owner, id, t
            );
            return t;
        }

        if let Some(gv) = node.as_global_variable_read_node() {
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_gv_get({});",
                t,
                Self::rs_cstr(gv.name().as_slice())
            );
            return t;
        }
        if let Some(gvw) = node.as_global_variable_write_node() {
            let val = self.emit_expr(ctx, &gvw.value());
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}; rb_gv_set({}, {});",
                t,
                val,
                Self::rs_cstr(gvw.name().as_slice()),
                t
            );
            return t;
        }
        if let Some(br) = node.as_back_reference_read_node() {
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_gv_get({});",
                t,
                Self::rs_cstr(br.name().as_slice())
            );
            return t;
        }
        if let Some(nr) = node.as_numbered_reference_read_node() {
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_reg_nth_match({}, rb_backref_get());",
                t,
                nr.number()
            );
            return t;
        }

        // ── Constants ──
        if let Some(cr) = node.as_constant_read_node() {
            return self.emit_const_read(ctx, cid_str(&cr.name()), None);
        }
        if let Some(cp) = node.as_constant_path_node() {
            return self.emit_const_path_read(ctx, &cp);
        }
        if let Some(cw) = node.as_constant_write_node() {
            let val = self.emit_expr(ctx, &cw.value());
            let owner = ctx
                .nesting_vars
                .last()
                .cloned()
                .unwrap_or_else(|| "rb_cObject".to_string());
            let id = self.intern_id(cid_str(&cw.name()));
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}; rubun_const_set({}, {}, {});",
                t, val, owner, id, t
            );
            return t;
        }
        if let Some(cpw) = node.as_constant_path_write_node() {
            let target = cpw.target();
            let parent = match target.parent() {
                Some(p) => self.emit_expr(ctx, &p),
                None => "rb_cObject".to_string(),
            };
            let val = self.emit_expr(ctx, &cpw.value());
            let id = self.intern_id(&target.name().map(cid_string).unwrap_or_default());
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}; rubun_const_set({}, {}, {});",
                t, val, parent, id, t
            );
            return t;
        }
        if let Some(co) = node.as_constant_or_write_node() {
            let owner = ctx
                .nesting_vars
                .last()
                .cloned()
                .unwrap_or_else(|| "rb_cObject".to_string());
            let id = self.intern_id(cid_str(&co.name()));
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let mut {}: VALUE = if rb_const_defined_at({}, {}) != 0 {{ rb_const_get_at({}, {}) }} else {{ QNIL }};",
                t, owner, id, owner, id
            );
            let _ = writeln!(ctx.out, "    if !rtest({}) {{", t);
            let val = self.emit_expr(ctx, &co.value());
            let _ = writeln!(
                ctx.out,
                "        {} = {}; rubun_const_set({}, {}, {});",
                t, val, owner, id, t
            );
            ctx.out.push_str("    }\n");
            return t;
        }
        if let Some(cpo) = node.as_constant_path_or_write_node() {
            let target = cpo.target();
            let parent = match target.parent() {
                Some(p) => self.emit_expr(ctx, &p),
                None => "rb_cObject".to_string(),
            };
            let id = self.intern_id(&target.name().map(cid_string).unwrap_or_default());
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let mut {}: VALUE = if rb_const_defined_at({}, {}) != 0 {{ rb_const_get_at({}, {}) }} else {{ QNIL }};",
                t, parent, id, parent, id
            );
            let _ = writeln!(ctx.out, "    if !rtest({}) {{", t);
            let val = self.emit_expr(ctx, &cpo.value());
            let _ = writeln!(
                ctx.out,
                "        {} = {}; rubun_const_set({}, {}, {});",
                t, val, parent, id, t
            );
            ctx.out.push_str("    }\n");
            return t;
        }

        // ── Collections & Ranges ──
        if let Some(ary) = node.as_array_node() {
            return self.emit_array_node(ctx, &ary);
        }
        if let Some(h) = node.as_hash_node() {
            return self.emit_hash_elements(ctx, h.elements());
        }
        if let Some(kh) = node.as_keyword_hash_node() {
            return self.emit_hash_elements(ctx, kh.elements());
        }
        if let Some(rn) = node.as_range_node() {
            let beg = match rn.left() {
                Some(l) => self.emit_expr(ctx, &l),
                None => "QNIL".to_string(),
            };
            let end = match rn.right() {
                Some(r) => self.emit_expr(ctx, &r),
                None => "QNIL".to_string(),
            };
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_range_new({}, {}, {});",
                t,
                beg,
                end,
                if rn.is_exclude_end() { 1 } else { 0 }
            );
            return t;
        }

        // ── Control Flow ──
        if let Some(ifn) = node.as_if_node() {
            return self.emit_if_node(ctx, &ifn, false);
        }
        if let Some(un) = node.as_unless_node() {
            return self.emit_unless_node(ctx, &un, false);
        }
        if let Some(en) = node.as_else_node() {
            return match en.statements() {
                Some(s) => self.emit_expr(ctx, &s.as_node()),
                None => "QNIL".to_string(),
            };
        }
        if let Some(an) = node.as_and_node() {
            if let Some(fast) = self.try_emit_safe_nav_iso8601_and52(ctx, &an) {
                return fast;
            }
            let t = self.next_tmp();
            let l = self.emit_expr(ctx, &an.left());
            let _ = writeln!(ctx.out, "    let mut {}: VALUE = {};\n    if rtest({}) {{", t, l, t);
            let r = self.emit_expr(ctx, &an.right());
            let _ = writeln!(ctx.out, "        {} = {};\n    }}", t, r);
            return t;
        }
        if let Some(on) = node.as_or_node() {
            let t = self.next_tmp();
            let l = self.emit_expr(ctx, &on.left());
            let _ = writeln!(ctx.out, "    let mut {}: VALUE = {};\n    if !rtest({}) {{", t, l, t);
            let r = self.emit_expr(ctx, &on.right());
            let _ = writeln!(ctx.out, "        {} = {};\n    }}", t, r);
            return t;
        }
        if let Some(cn) = node.as_case_node() {
            return self.emit_case_node(ctx, &cn);
        }
        if let Some(wn) = node.as_while_node() {
            return self.emit_while_node(
                ctx,
                &wn.predicate(),
                wn.statements().map(|s| s.as_node()),
                wn.is_begin_modifier(),
                false,
            );
        }
        if let Some(un) = node.as_until_node() {
            return self.emit_while_node(
                ctx,
                &un.predicate(),
                un.statements().map(|s| s.as_node()),
                un.is_begin_modifier(),
                true,
            );
        }
        if let Some(bn) = node.as_break_node() {
            return self.emit_break_node(ctx, bn.arguments());
        }
        if let Some(nn) = node.as_next_node() {
            return self.emit_next_node(ctx, nn.arguments());
        }
        if let Some(rn) = node.as_return_node() {
            return self.emit_return_node(ctx, rn.arguments());
        }

        // ── Exceptions ──
        if let Some(bn) = node.as_begin_node() {
            return self.emit_begin_node(ctx, &bn);
        }
        if let Some(rm) = node.as_rescue_modifier_node() {
            return self.emit_rescue_modifier(ctx, &rm);
        }

        // ── Multi-Write & Compound Assignments ──
        if let Some(mw) = node.as_multi_write_node() {
            return self.emit_multi_write(ctx, &mw);
        }
        if let Some(io) = node.as_index_or_write_node() {
            return self.emit_index_op_write(ctx, io.receiver(), io.arguments(), &io.value(), "||");
        }
        if let Some(ia) = node.as_index_and_write_node() {
            return self.emit_index_op_write(ctx, ia.receiver(), ia.arguments(), &ia.value(), "&&");
        }
        if let Some(iop) = node.as_index_operator_write_node() {
            return self.emit_index_op_write(
                ctx,
                iop.receiver(),
                iop.arguments(),
                &iop.value(),
                cid_str(&iop.binary_operator()),
            );
        }
        if let Some(co) = node.as_call_or_write_node() {
            return self.emit_call_op_write(
                ctx,
                co.receiver(),
                cid_str(&co.read_name()),
                cid_str(&co.write_name()),
                &co.value(),
                co.is_safe_navigation(),
                "||",
            );
        }
        if let Some(ca) = node.as_call_and_write_node() {
            return self.emit_call_op_write(
                ctx,
                ca.receiver(),
                cid_str(&ca.read_name()),
                cid_str(&ca.write_name()),
                &ca.value(),
                ca.is_safe_navigation(),
                "&&",
            );
        }
        if let Some(cop) = node.as_call_operator_write_node() {
            return self.emit_call_op_write(
                ctx,
                cop.receiver(),
                cid_str(&cop.read_name()),
                cid_str(&cop.write_name()),
                &cop.value(),
                cop.is_safe_navigation(),
                cid_str(&cop.binary_operator()),
            );
        }

        // ── Calls, Lambdas, Yield, Super, Alias, Defined? ──
        if let Some(cn) = node.as_call_node() {
            return self.emit_call_node(ctx, &cn);
        }
        if let Some(ln) = node.as_lambda_node() {
            return self.emit_lambda_node(ctx, &ln);
        }
        if let Some(yn) = node.as_yield_node() {
            return self.emit_yield_node(ctx, yn.arguments());
        }
        if let Some(sn) = node.as_super_node() {
            return self.emit_super_node(ctx, sn.arguments());
        }
        if node.as_forwarding_super_node().is_some() {
            return self.emit_forwarding_super_node(ctx);
        }
        if let Some(an) = node.as_alias_method_node() {
            let new_n = self.emit_expr(ctx, &an.new_name());
            let old_n = self.emit_expr(ctx, &an.old_name());
            let target = if ctx.nesting_vars.is_empty() {
                "rb_cObject".to_string()
            } else {
                ctx.self_expr.clone()
            };
            let _ = writeln!(ctx.out, "    rb_alias({}, sym2id({}), sym2id({}));", target, new_n, old_n);
            return "QNIL".to_string();
        }
        if let Some(dn) = node.as_defined_node() {
            return self.emit_defined_node(ctx, &dn);
        }

        "QNIL".to_string()
    }

    // ── Strings & Interpolation ─────────────────────────────────────────────

    fn emit_string_literal(&mut self, ctx: &mut Ctx, bytes: &[u8]) -> String {
        let fvar = self.intern_fstr(bytes);
        if ctx.frozen_string_literal {
            fvar
        } else {
            let t = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_str_dup({});", t, fvar);
            t
        }
    }

    fn emit_interpolated_string(&mut self, ctx: &mut Ctx, parts: NodeList<'a>) -> String {
        // Ruby coerces the parts left to right, then concatenates. A later
        // interpolation can mutate a String returned by an earlier part.
        let mut values = Vec::new();
        if parts.len() == 1 {
            values.push(self.intern_fstr(b""));
        }
        for part in parts.iter() {
            if let Some(literal) = part.as_string_node() {
                values.push(self.intern_fstr(literal.unescaped()));
            } else {
                let value = self.emit_expr(ctx, &part);
                let converted = self.next_tmp();
                let _ = writeln!(ctx.out, "    let {converted} = rubun_interpolation_part({value});");
                values.push(converted);
            }
        }
        let result = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {result} = rubun_interpolate(&[{}]);", values.join(", "));
        result
    }

    // ── Constants ───────────────────────────────────────────────────────────

    fn enclosing_cvar_owner(&mut self, ctx: &mut Ctx) -> String {
        if let Some(v) = ctx.nesting_vars.last() {
            return v.clone();
        }
        if ctx.nesting_names.is_empty() {
            return "rb_cObject".to_string();
        }
        let owner = ctx.nesting_names.last().unwrap().clone();
        let cc = self.next_cc();
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    static mut {}: RubunConstCache = RubunConstCache::new();", cc);
        let _ = writeln!(ctx.out, "    let {}: VALUE = if {}.val != QUNDEF && {}.epoch == rubun_const_epoch {{", t, cc, cc);
        let _ = writeln!(ctx.out, "        {}.val", cc);
        ctx.out.push_str("    } else {\n");
        let mut cur = "rb_cObject".to_string();
        for nm in owner.split("::") {
            let nxt = self.next_tmp();
            let id = self.intern_id(nm);
            let _ = writeln!(ctx.out, "        let {}: VALUE = rb_const_get({}, {});", nxt, cur, id);
            cur = nxt;
        }
        let _ = writeln!(
            ctx.out,
            "        rubun_const_cache_store(core::ptr::addr_of_mut!({cc}), {cur})\n    }};"
        );
        t
    }

    // Only syntactically opened modules belong in Module.nesting.
    // Opening A::B gives one lexical scope, while nesting module A; module B gives two.
    fn emit_lexical_scopes(&mut self, ctx: &mut Ctx, temp: &str) {
        for (idx, path) in ctx.nesting_names.iter().enumerate() {
            let literal = Self::rs_cstr(path.as_bytes());
            let _ = writeln!(ctx.out, "        nest_{temp}[{idx}] = rubun_lookup_const_path({literal});");
        }
        if ctx.in_sclass {
            let idx = ctx.nesting_names.len();
            if idx == 0 {
                let _ = writeln!(ctx.out, "        nest_{temp}[0] = rb_singleton_class({});", ctx.self_expr);
            } else {
                let _ = writeln!(ctx.out, "        let owner = nest_{temp}[{}];", idx - 1);
                let _ = writeln!(ctx.out, "        nest_{temp}[{idx}] = if nil_p(owner) {{ QNIL }} else {{ rb_singleton_class(owner) }};");
            }
        }
    }

    fn emit_const_read(&mut self, ctx: &mut Ctx, name: &str, path_cacheable: Option<&str>) -> String {
        let id = self.intern_id(name);
        if path_cacheable.is_none() {
            // Wave 58-4a: Share one RubunConstCache + #[cold] slow-path helper per unique
            // (part, lexical_scope, in_sclass, const_name) instead of duplicating slow-path
            // lookup code at every read site.
            let pool_key = (
                ctx.part,
                ctx.nesting_names.clone(),
                ctx.in_sclass,
                format!("R:{}", name),
            );
            let (cc, slow_fn) = if let Some(existing) = self.const_path_pool.get(&pool_key) {
                existing.clone()
            } else {
                let cc = self.next_cc();
                let slow_fn = self.next_helper();
                let _ = writeln!(
                    self.part_decls[ctx.part],
                    "static mut {}: RubunConstCache = RubunConstCache::new();",
                    cc
                );
                let mut body = String::new();
                let _ = writeln!(
                    body,
                    "\n#[cold]\n#[inline(never)]\nunsafe fn {}(self_val: VALUE) -> VALUE {{",
                    slow_fn
                );
                if ctx.nesting_names.is_empty() && !ctx.in_sclass {
                    let _ = writeln!(
                        body,
                        "    rubun_const_get_nested(core::ptr::addr_of_mut!({cc}), core::ptr::null(), 0, self_val, {id})\n}}"
                    );
                } else {
                    let extra_sclass = if ctx.in_sclass { 1 } else { 0 };
                    let n = ctx.nesting_names.len() + extra_sclass;
                    let _ = writeln!(body, "    let mut nest: [VALUE; {n}] = [QNIL; {n}];");
                    for (idx, path) in ctx.nesting_names.iter().enumerate() {
                        let literal = Self::rs_cstr(path.as_bytes());
                        let _ = writeln!(body, "    nest[{idx}] = rubun_lookup_const_path({literal});");
                    }
                    if ctx.in_sclass {
                        let idx = ctx.nesting_names.len();
                        if idx == 0 {
                            let _ = writeln!(body, "    nest[0] = rb_singleton_class(self_val);");
                        } else {
                            let _ = writeln!(body, "    let owner = nest[{}];", idx - 1);
                            let _ = writeln!(body, "    nest[{idx}] = if nil_p(owner) {{ QNIL }} else {{ rb_singleton_class(owner) }};");
                        }
                    }
                    let _ = writeln!(
                        body,
                        "    rubun_const_get_nested_slow(core::ptr::addr_of_mut!({cc}), nest.as_ptr(), {n}, self_val, {id})\n}}"
                    );
                }
                self.part_defs[ctx.part].push_str(&body);
                self.const_path_pool.insert(pool_key, (cc.clone(), slow_fn.clone()));
                (cc, slow_fn)
            };
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {t}: VALUE = if {cc}.val != QUNDEF && {cc}.epoch == rubun_const_epoch {{ {cc}.val }} else {{ {slow_fn}({}) }};",
                ctx.self_expr
            );
            return t;
        }
        let cc = self.next_cc();
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    static mut {}: RubunConstCache = RubunConstCache::new();", cc);
        if ctx.nesting_names.is_empty() && !ctx.in_sclass {
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rubun_const_get_nested(core::ptr::addr_of_mut!({}), core::ptr::null(), 0, {}, {});",
                t, cc, ctx.self_expr, id
            );
        } else {
            let extra_sclass = if ctx.in_sclass { 1 } else { 0 };
            let n = ctx.nesting_names.len() + extra_sclass;

            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = if {}.val != QUNDEF && {}.epoch == rubun_const_epoch {{\n        {}.val\n    }} else {{",
                t, cc, cc, cc
            );
            let _ = writeln!(ctx.out, "        let mut nest_{}: [VALUE; {}] = [QNIL; {}];", t, n, n);
            self.emit_lexical_scopes(ctx, &t);
            let _ = writeln!(
                ctx.out,
                "        rubun_const_get_nested_slow(core::ptr::addr_of_mut!({}), nest_{}.as_ptr(), {}, {}, {})\n    }};",
                cc, t, n, ctx.self_expr, id
            );
        }
        if let Some(valid) = path_cacheable {
            let _ = writeln!(ctx.out, "        {valid} &= {cc}.val != QUNDEF && {cc}.epoch == rubun_const_epoch;");
        }
        t
    }

    fn static_const_path_key(node: &Node<'_>) -> Option<(bool, String)> {
        if let Some(cr) = node.as_constant_read_node() {
            return Some((false, cid_string(cr.name())));
        }
        if let Some(cp) = node.as_constant_path_node() {
            let nm = cp.name().map(cid_string)?;
            match cp.parent() {
                None => Some((true, format!("::{}", nm))),
                Some(p) => {
                    let (abs, mut pre) = Self::static_const_path_key(&p)?;
                    pre.push_str("::");
                    pre.push_str(&nm);
                    Some((abs, pre))
                }
            }
        } else {
            None
        }
    }

    fn emit_const_path_read(&mut self, ctx: &mut Ctx, node: &ruby_prism::ConstantPathNode<'a>) -> String {
        if Self::static_const_path(&node.as_node()) {
            // Wave 58-4a: Deduplicate static constant path caches + outline slow resolution
            // into a #[cold] #[inline(never)] helper shared across all reads in the part.
            if let Some((is_abs, path_str)) = Self::static_const_path_key(&node.as_node()) {
                let pool_key = if is_abs {
                    (ctx.part, Vec::new(), false, path_str)
                } else {
                    (ctx.part, ctx.nesting_names.clone(), ctx.in_sclass, path_str)
                };
                let (cc, slow_fn) = if let Some(existing) = self.const_path_pool.get(&pool_key) {
                    existing.clone()
                } else {
                    let cc = self.next_cc();
                    let slow_fn = self.next_helper();
                    let _ = writeln!(
                        self.part_decls[ctx.part],
                        "static mut {}: RubunConstCache = RubunConstCache::new();",
                        cc
                    );
                    let mut hctx = ctx.clone();
                    hctx.self_expr = "self_val".to_string();
                    hctx.out = String::new();
                    let valid = self.next_tmp();
                    let epoch = self.next_tmp();
                    let _ = writeln!(hctx.out, "    let {epoch} = rubun_const_epoch; let mut {valid} = true;");
                    let val = self.emit_const_path_uncached(&mut hctx, &node.as_node(), &valid);
                    let _ = writeln!(
                        hctx.out,
                        "    if {valid} && {epoch} == rubun_const_epoch {{ rubun_const_cache_store(core::ptr::addr_of_mut!({cc}), {val}) }} else {{ {val} }}\n}}"
                    );
                    let hdr = format!(
                        "\n#[cold]\n#[inline(never)]\nunsafe fn {slow_fn}(self_val: VALUE) -> VALUE {{\n"
                    );
                    self.part_defs[ctx.part].push_str(&hdr);
                    self.part_defs[ctx.part].push_str(&hctx.out);
                    self.const_path_pool.insert(pool_key, (cc.clone(), slow_fn.clone()));
                    (cc, slow_fn)
                };
                let t = self.next_tmp();
                let _ = writeln!(
                    ctx.out,
                    "    let {t}: VALUE = if {cc}.val != QUNDEF && {cc}.epoch == rubun_const_epoch {{ {cc}.val }} else {{ {slow_fn}({}) }};",
                    ctx.self_expr
                );
                return t;
            }
            let cc = self.next_cc();
            let t = self.next_tmp();
            let _ = writeln!(ctx.out, "    static mut {}: RubunConstCache = RubunConstCache::new();", cc);
            let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", t);
            let _ = writeln!(
                ctx.out,
                "    if {}.val != QUNDEF && {}.epoch == rubun_const_epoch {{\n        {} = {}.val;\n    }} else {{",
                cc, cc, t, cc
            );
            let valid = self.next_tmp();
            let epoch = self.next_tmp();
            let _ = writeln!(ctx.out, "        let {epoch} = rubun_const_epoch; let mut {valid} = true;");
            let val = self.emit_const_path_uncached(ctx, &node.as_node(), &valid);
            let _ = writeln!(
                ctx.out,
                "        {t} = if {valid} && {epoch} == rubun_const_epoch {{ rubun_const_cache_store(core::ptr::addr_of_mut!({cc}), {val}) }} else {{ {val} }};\n    }}"
            );
            return t;
        }
        let parent = match node.parent() {
            Some(p) => self.emit_expr(ctx, &p),
            None => "rb_cObject".to_string(),
        };
        let id = self.intern_id(&node.name().map(cid_string).unwrap_or_default());
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {t}: VALUE = rubun_shim_qualified_constant({parent}, {id}, core::ptr::null_mut());");
        t
    }

    pub fn static_const_path(node: &Node<'_>) -> bool {
        if node.as_constant_read_node().is_some() {
            true
        } else if let Some(cp) = node.as_constant_path_node() {
            match cp.parent() {
                None => true,
                Some(p) => Self::static_const_path(&p),
            }
        } else {
            false
        }
    }

    pub fn collect_static_const_path(node: &Node<'_>) -> Option<(bool, Vec<String>)> {
        let mut segs = Vec::new();
        let mut cur_is_cbase = false;
        fn walk(n: &Node<'_>, segs: &mut Vec<String>, is_cbase: &mut bool) -> bool {
            if let Some(cr) = n.as_constant_read_node() {
                segs.push(cid_string(cr.name()));
                true
            } else if let Some(cp) = n.as_constant_path_node() {
                let nm = match cp.name() {
                    Some(c) => cid_string(c),
                    None => return false,
                };
                match cp.parent() {
                    None => {
                        *is_cbase = true;
                        segs.push(nm);
                        true
                    }
                    Some(p) => {
                        if !walk(&p, segs, is_cbase) {
                            return false;
                        }
                        segs.push(nm);
                        true
                    }
                }
            } else {
                false
            }
        }
        if walk(node, &mut segs, &mut cur_is_cbase) && !segs.is_empty() {
            Some((cur_is_cbase, segs))
        } else {
            None
        }
    }

    fn emit_const_path_uncached(&mut self, ctx: &mut Ctx, node: &Node<'a>, valid: &str) -> String {
        if let Some(cr) = node.as_constant_read_node() {
            self.emit_const_read(ctx, cid_str(&cr.name()), Some(valid))
        } else if let Some(cp) = node.as_constant_path_node() {
            let base = match cp.parent() {
                Some(p) => self.emit_const_path_uncached(ctx, &p, valid),
                None => "rb_cObject".to_string(),
            };
            let id = self.intern_id(&cp.name().map(cid_string).unwrap_or_default());
            let t = self.next_tmp();
            let _ = writeln!(ctx.out, "        let mut defined_{t} = 0; let {t} = rubun_shim_qualified_constant({base}, {id}, &mut defined_{t});");
            let _ = writeln!(ctx.out, "        {valid} &= defined_{t} != 0;");
            t
        } else {
            "QNIL".to_string()
        }
    }

    // ── Arrays & Hashes ─────────────────────────────────────────────────────

    fn emit_array_node(&mut self, ctx: &mut Ctx, node: &ArrayNode<'a>) -> String {
        let elems: Vec<Node<'a>> = node.elements().iter().collect();
        let t = self.next_tmp();
        if elems.is_empty() {
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_ary_new();", t);
            return t;
        }
        let has_splat = elems.iter().any(|e| e.as_splat_node().is_some());
        if !has_splat {
            let arr_v = self.emit_array_values(ctx, &elems);
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_ary_new_from_values({} as c_long, {}.as_ptr());",
                t,
                elems.len(),
                arr_v
            );
        } else {
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_ary_new_capa({} as c_long);",
                t,
                elems.len()
            );
            for e in &elems {
                if let Some(sp) = e.as_splat_node() {
                    let sv = match sp.expression() {
                        Some(ex) => self.emit_expr(ctx, &ex),
                        None => "QNIL".to_string(),
                    };
                    let _ = writeln!(
                        ctx.out,
                        "    rubun_concat_splat({}, {});",
                        t, sv
                    );
                } else {
                    let ev = self.emit_expr(ctx, e);
                    let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", t, ev);
                }
            }
        }
        t
    }

    fn emit_array_values(&mut self, ctx: &mut Ctx, elems: &[Node<'a>]) -> String {
        let array = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {array}: [VALUE; {}] = [QNIL; {}];", elems.len(), elems.len());
        for (index, elem) in elems.iter().enumerate() {
            let value = self.emit_expr(ctx, elem);
            // A later element or call argument can assign to the same local.
            let _ = writeln!(ctx.out, "    {array}[{index}] = {value};");
        }
        array
    }

    fn emit_hash_key(&mut self, ctx: &mut Ctx, key: &Node<'a>) -> String {
        // Ruby interns literal String keys even in files with mutable strings.
        if let Some(string) = key.as_string_node() {
            self.intern_fstr(string.unescaped())
        } else {
            self.emit_expr(ctx, key)
        }
    }

    fn shareable_hash_value(node: &Node<'a>, frozen_strings: bool) -> bool {
        node.as_nil_node().is_some()
            || node.as_true_node().is_some()
            || node.as_false_node().is_some()
            || node.as_symbol_node().is_some()
            || (frozen_strings && node.as_string_node().is_some())
            || node.as_integer_node().is_some_and(|n| integer_to_i64(&n.value()).is_some_and(fixable_i64))
    }

    fn emit_hash_elements(&mut self, ctx: &mut Ctx, elements: NodeList<'a>) -> String {
        let elems: Vec<Node<'a>> = elements.iter().collect();
        let t = self.next_tmp();
        if elems.is_empty() {
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_hash_new();", t);
            return t;
        }
        let has_splat = elems.iter().any(|e| e.as_assoc_splat_node().is_some());
        if !has_splat && elems.len() >= 2 {
            // Like CRuby's duphash, copy a literal template. Mutable values and
            // expressions still run on every evaluation. Build only on first use.
            let template = elems.len() >= 4 && elems.iter().all(|entry| {
                entry.as_assoc_node().is_some_and(|a| {
                    let k = a.key();
                    (k.as_string_node().is_some() || k.as_symbol_node().is_some())
                        && Self::shareable_hash_value(&a.value(), ctx.frozen_string_literal)
                })
            });
            if template {
                let _ = writeln!(ctx.out, "    static mut {t}_template: VALUE = QNIL;");
                let _ = writeln!(ctx.out, "    if {t}_template == QNIL {{");
            }
            let mut kv_vals = Vec::with_capacity(elems.len() * 2);
            for el in &elems {
                if let Some(a) = el.as_assoc_node() {
                    kv_vals.push(self.emit_hash_key(ctx, &a.key()));
                    kv_vals.push(self.emit_expr(ctx, &a.value()));
                }
            }
            let kv_arr = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: [VALUE; {}] = [{}];",
                kv_arr,
                kv_vals.len(),
                kv_vals.join(", ")
            );
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_hash_new_capa({} as c_long);",
                t,
                elems.len()
            );
            let _ = writeln!(
                ctx.out,
                "    rb_hash_bulk_insert({} as c_long, {}.as_ptr(), {});",
                kv_vals.len(),
                kv_arr,
                t
            );
            if template {
                let _ = writeln!(ctx.out, "    {t}_template = rb_obj_freeze({t}); rubun_gc_pin({t}_template);");
                let _ = writeln!(ctx.out, "    }}");
                let _ = writeln!(ctx.out, "    let {t}: VALUE = rb_hash_dup({t}_template);");
            }
            return t;
        }
        let _ = writeln!(
            ctx.out,
            "    let {}: VALUE = rb_hash_new_capa({} as c_long);",
            t,
            elems.len()
        );
        for el in &elems {
            if let Some(a) = el.as_assoc_node() {
                let k = self.emit_hash_key(ctx, &a.key());
                let v = self.emit_expr(ctx, &a.value());
                let _ = writeln!(ctx.out, "    rb_hash_aset({}, {}, {});", t, k, v);
            } else if let Some(sp) = el.as_assoc_splat_node() {
                let sv = match sp.value() {
                    Some(v) => self.emit_expr(ctx, &v),
                    None => "QNIL".to_string(),
                };
                let _ = writeln!(ctx.out, "    rubun_hash_merge_bang({}, {});", t, sv);
            }
        }
        t
    }

    // ── Control Flow ────────────────────────────────────────────────────────

    pub fn emit_if_node(&mut self, ctx: &mut Ctx, node: &IfNode<'a>, top_level: bool) -> String {
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", t);
        let cond = self.emit_cond_expr(ctx, &node.predicate());
        let _ = writeln!(ctx.out, "    if {} {{", cond);
        if let Some(s) = node.statements() {
            let v = if top_level {
                self.emit_top_statements(ctx, Some(s.as_node()))
            } else {
                self.emit_expr(ctx, &s.as_node())
            };
            let _ = writeln!(ctx.out, "        {} = {};", t, v);
        }
        if let Some(sub) = node.subsequent() {
            ctx.out.push_str("    } else {\n");
            let v2 = if top_level {
                if let Some(en) = sub.as_else_node() {
                    self.emit_top_statements(ctx, en.statements().map(|s| s.as_node()))
                } else if let Some(if2) = sub.as_if_node() {
                    self.emit_if_node(ctx, &if2, true)
                } else {
                    self.emit_expr(ctx, &sub)
                }
            } else {
                self.emit_expr(ctx, &sub)
            };
            let _ = writeln!(ctx.out, "        {} = {};", t, v2);
        }
        ctx.out.push_str("    }\n");
        t
    }

    pub fn emit_unless_node(
        &mut self,
        ctx: &mut Ctx,
        node: &UnlessNode<'a>,
        top_level: bool,
    ) -> String {
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", t);
        let cond = self.emit_cond_expr(ctx, &node.predicate());
        let _ = writeln!(ctx.out, "    if !({}) {{", cond);
        if let Some(s) = node.statements() {
            let v = if top_level {
                self.emit_top_statements(ctx, Some(s.as_node()))
            } else {
                self.emit_expr(ctx, &s.as_node())
            };
            let _ = writeln!(ctx.out, "        {} = {};", t, v);
        }
        if let Some(ec) = node.else_clause() {
            ctx.out.push_str("    } else {\n");
            let v2 = if top_level {
                self.emit_top_statements(ctx, ec.statements().map(|s| s.as_node()))
            } else {
                self.emit_expr(ctx, &ec.as_node())
            };
            let _ = writeln!(ctx.out, "        {} = {};", t, v2);
        }
        ctx.out.push_str("    }\n");
        t
    }

    fn emit_cond_expr(&mut self, ctx: &mut Ctx, node: &Node<'a>) -> String {
        if let Some(p) = node.as_parentheses_node() {
            if let Some(stmts) = p.body().and_then(|b| b.as_statements_node()) {
                if stmts.body().len() == 1 {
                    return self.emit_cond_expr(ctx, &stmts.body().first().unwrap());
                }
            }
        }
        if let Some(c) = node.as_call_node() {
            if !c.is_safe_navigation() && c.block().is_none() {
                if let Some(recv) = c.receiver() {
                    let nm = cid_str(&c.name());
                    let argc = c.arguments().map_or(0, |a| a.arguments().len());
                    if nm == "!" && argc == 0 {
                        return format!("!({})", self.emit_cond_expr(ctx, &recv));
                    }
                    if nm == "nil?" && argc == 0 {
                        let r = self.emit_expr(ctx, &recv);
                        return format!("rtest(rubun_nil_p({}))", r);
                    }
                    if nm == "zero?" && argc == 0 {
                        let r = self.emit_expr(ctx, &recv);
                        let tr = self.next_tmp();
                        let _ = writeln!(ctx.out, "    let {}: VALUE = {};", tr, r);
                        return format!(
                            "(if fixnum_p({}) {{ {} == int2fix(0) }} else {{ rtest(rubun_zero_p({})) }})",
                            tr, tr, tr
                        );
                    }
                    if matches!(nm, "<" | "<=" | ">" | ">=") && argc == 1 {
                        let a0 = c.arguments().unwrap().arguments().first().unwrap();
                        let l = self.emit_expr(ctx, &recv);
                        let r = self.emit_expr(ctx, &a0);
                        let tl = self.next_tmp();
                        let tr = self.next_tmp();
                        let _ = writeln!(ctx.out, "    let {}: VALUE = {}; let {}: VALUE = {};", tl, l, tr, r);
                        let fn_name = match nm {
                            "<" => "rubun_lt",
                            "<=" => "rubun_le",
                            ">" => "rubun_gt",
                            _ => "rubun_ge",
                        };
                        return format!(
                            "(if fixnum_p({}) && fixnum_p({}) {{ ({} as isize) {} ({} as isize) }} else {{ rtest({}({}, {})) }})",
                            tl, tr, tl, nm, tr, fn_name, tl, tr
                        );
                    }
                }
            }
        }
        format!("rtest({})", self.emit_expr(ctx, node))
    }

    /// Wave 52: Zero-`Time`/zero-`Date`-alloc match for `(__tmp = obj.<ts_or_date_col>) && __tmp.iso8601(0|3)`
    /// when `__tmp` is read/written strictly once in the enclosing method.
    fn try_emit_safe_nav_iso8601_and52(&mut self, ctx: &mut Ctx, an: &ruby_prism::AndNode<'a>) -> Option<String> {
        if self.sema.ts_or_date_reader_names.is_empty() {
            return None;
        }
        let rcall = an.right().as_call_node()?;
        let rnm = cid_str(&rcall.name());
        if !matches!(rnm, "iso8601" | "xmlschema") || rcall.block().is_some() || rcall.is_safe_navigation() {
            return None;
        }
        let prec: i32 = match rcall.arguments() {
            None => 0,
            Some(a) => {
                let av: Vec<Node<'a>> = a.arguments().iter().collect();
                if av.len() == 1 {
                    av[0].as_integer_node()
                        .and_then(|inod| integer_to_i64(&inod.value()))
                        .and_then(|v| if v == 0 || v == 3 { Some(v as i32) } else { None })?
                } else {
                    return None;
                }
            }
        };
        let rrecv_lv = rcall.receiver()?.as_local_variable_read_node()?;
        let lv_name = cid_str(&rrecv_lv.name());
        if ctx.captured_map.contains_key(lv_name) {
            return None;
        }
        // Unwrap `(__tmp = obj.col)` (either ParenthesesNode -> StatementsNode(1) -> LocalVariableWriteNode, or direct LocalVariableWriteNode)
        let lnode = an.left();
        let lvw = if let Some(w) = lnode.as_local_variable_write_node() {
            w
        } else if let Some(pn) = lnode.as_parentheses_node() {
            let st = pn.body()?.as_statements_node()?;
            let mut bi = st.body().iter();
            let first = bi.next()?;
            if bi.next().is_some() {
                return None;
            }
            first.as_local_variable_write_node()?
        } else {
            return None;
        };
        if cid_str(&lvw.name()) != lv_name {
            return None;
        }
        let inner = lvw.value().as_call_node()?;
        if inner.arguments().is_none() && inner.block().is_none() && !inner.is_safe_navigation() {
            let mname = cid_str(&inner.name());
            if !self.sema.ts_or_date_reader_names.contains(mname) {
                return None;
            }
            // Verify `lv_name` is strictly single-use (1 read + 1 write) in the method body.
            let mi = self.method_info(ctx)?;
            let body = mi.def_node.body()?;
            struct SingleUseCheck<'s> {
                target: &'s str,
                reads: usize,
                writes: usize,
            }
            impl<'pr, 's> ruby_prism::Visit<'pr> for SingleUseCheck<'s> {
                fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
                    if cid_str(&n.name()) == self.target {
                        self.reads += 1;
                    }
                }
                fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
                    if cid_str(&n.name()) == self.target {
                        self.writes += 1;
                    }
                    ruby_prism::visit_local_variable_write_node(self, n);
                }
                fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
                    if cid_str(&n.name()) == self.target {
                        self.writes += 1;
                    }
                }
            }
            let mut chk = SingleUseCheck { target: lv_name, reads: 0, writes: 0 };
            ruby_prism::Visit::visit(&mut chk, &body);
            if chk.reads != 1 || chk.writes != 1 {
                return None;
            }
            let obj_expr = match inner.receiver() {
                Some(r) => self.emit_expr(ctx, &r),
                None => ctx.self_expr.clone(),
            };
            let obj_v = self.bind_tmp(ctx, &obj_expr);
            let mid = self.intern_id(mname);
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {t}: VALUE = rubun_ar_ts_call_iso8601_safe52({obj_v}, {mid}, {prec});"
            );
            return Some(t);
        }
        None
    }

    fn emit_case_node(&mut self, ctx: &mut Ctx, node: &CaseNode<'a>) -> String {
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", t);
        let pred = node.predicate().map(|p| self.emit_expr(ctx, &p));

        // Wave 52: O(1) Rust byte-slice `match` jump-table for all-UTF8-String-literal `case` (>= 4 literals).
        if let Some(ref p) = pred {
            let mut all_utf8_str = true;
            let mut total_lits: usize = 0;
            let mut arms: Vec<(Vec<Vec<u8>>, Option<Node<'a>>)> = Vec::new();
            for w_node in node.conditions().iter() {
                let Some(w) = w_node.as_when_node() else {
                    all_utf8_str = false;
                    break;
                };
                let mut lits = Vec::new();
                for cond in w.conditions().iter() {
                    if let Some((sn, _)) = crate::sema::unwrap_str_lit(&cond) {
                        let b = sn.unescaped();
                        if std::str::from_utf8(b).is_ok() {
                            lits.push(b.to_vec());
                            total_lits += 1;
                            continue;
                        }
                    }
                    all_utf8_str = false;
                    break;
                }
                if !all_utf8_str {
                    break;
                }
                arms.push((lits, w.statements().map(|s| s.as_node())));
            }
            if all_utf8_str && total_lits >= 4 {
                let id_eqq = self.intern_id("===");
                let arm_v = self.next_tmp();
                let mut seen: HashSet<Vec<u8>> = HashSet::with_capacity(total_lits);
                let mut fb_entries: Vec<(String, usize)> = Vec::with_capacity(total_lits);
                let _ = writeln!(
                    ctx.out,
                    "    let {arm_v}: i32 = if exact_str_p({p}) && rb_method_basic_definition_p(rb_cString, {id_eqq}) != 0 && (string_encoding_index({p}) == rb_utf8_encindex() || string_encoding_index({p}) == rb_usascii_encindex()) {{"
                );
                let _ = writeln!(
                    ctx.out,
                    "        match core::slice::from_raw_parts(rstring_ptr({p}), rstring_len({p}) as usize) {{"
                );
                for (ai, (lits, _)) in arms.iter().enumerate() {
                    let mut uniq_lits: Vec<&[u8]> = Vec::new();
                    for lit in lits {
                        let fstr = self.intern_fstr(lit);
                        fb_entries.push((fstr, ai));
                        if seen.insert(lit.clone()) {
                            uniq_lits.push(lit.as_slice());
                        }
                    }
                    if !uniq_lits.is_empty() {
                        let pats: Vec<String> = uniq_lits.iter().map(|b| Self::rs_bytes(b)).collect();
                        let _ = writeln!(ctx.out, "            {} => {}i32,", pats.join(" | "), ai);
                    }
                }
                ctx.out.push_str("            _ => -1i32,\n        }\n    } else {\n");
                let _ = writeln!(ctx.out, "        let mut _fb_arm: i32 = -1i32;");
                for (fstr, ai) in &fb_entries {
                    let _ = writeln!(
                        ctx.out,
                        "        if _fb_arm < 0 && rtest(rubun_case_eq({fstr}, {p})) {{ _fb_arm = {ai}i32; }}"
                    );
                }
                ctx.out.push_str("        _fb_arm\n    };\n");
                let _ = writeln!(ctx.out, "    match {arm_v} {{");
                for (ai, (_, stmts_opt)) in arms.iter().enumerate() {
                    let _ = writeln!(ctx.out, "        {ai}i32 => {{");
                    if let Some(s) = stmts_opt {
                        let v = self.emit_expr(ctx, s);
                        let _ = writeln!(ctx.out, "            {t} = {v};");
                    }
                    ctx.out.push_str("        }\n");
                }
                ctx.out.push_str("        _ => {\n");
                if let Some(ec) = node.else_clause() {
                    let v = self.emit_expr(ctx, &ec.as_node());
                    let _ = writeln!(ctx.out, "            {t} = {v};");
                }
                ctx.out.push_str("        }\n    }\n");
                return t;
            }
        }

        let done_lbl = self.next_label("case_done");
        let _ = writeln!(ctx.out, "    {}: {{", done_lbl);
        for w_node in node.conditions().iter() {
            let Some(w) = w_node.as_when_node() else { continue };
            let matched = self.next_tmp();
            let _ = writeln!(ctx.out, "        let mut {}: bool = false;", matched);
            for cond in w.conditions().iter() {
                let _ = writeln!(ctx.out, "        if !{} {{", matched);
                if let Some(sp) = cond.as_splat_node() {
                    let ary = match sp.expression() {
                        Some(ex) => self.emit_expr(ctx, &ex),
                        None => "QNIL".to_string(),
                    };
                    let _ = writeln!(ctx.out, "            let _sa: VALUE = rubun_to_ary_for_masgn({});", ary);
                    ctx.out.push_str("            for _si in 0..rarray_len(_sa) {\n");
                    if let Some(ref p) = pred {
                        let _ = writeln!(
                            ctx.out,
                            "                if rtest(rubun_case_eq(rarray_aref(_sa, _si), {})) {{ {} = true; break; }}",
                            p, matched
                        );
                    } else {
                        let _ = writeln!(
                            ctx.out,
                            "                if rtest(rarray_aref(_sa, _si)) {{ {} = true; break; }}",
                            matched
                        );
                    }
                    ctx.out.push_str("            }\n");
                } else if let Some(ref p) = pred {
                    // Wave 36: Zero-alloc String / Symbol / Fixnum `when` literal matching!
                    // Never `rb_str_dup` a `when "lit"` literal even without frozen_string_literal!
                    if let Some((sn, _)) = crate::sema::unwrap_str_lit(&cond) {
                        let b = sn.unescaped();
                        if std::str::from_utf8(b).is_ok() {
                            let lit = Self::rs_bytes(b);
                            let fstr = self.intern_fstr(b);
                            let id_eqq = self.intern_id("===");
                            let _ = writeln!(
                                ctx.out,
                                "            if exact_str_p({p}) && rb_method_basic_definition_p(rb_cString, {id_eqq}) != 0 && (string_encoding_index({p}) == rb_utf8_encindex() || string_encoding_index({p}) == rb_usascii_encindex()) {{ if rubun_str_eq_bytes({p}, {lit}.as_ptr(), {}) != 0 {{ {matched} = true; }} }} else if rtest(rubun_case_eq({fstr}, {p})) {{ {matched} = true; }}",
                                b.len()
                            );
                        } else {
                            let cv = self.emit_expr(ctx, &cond);
                            let _ = writeln!(
                                ctx.out,
                                "            if rtest(rubun_case_eq({}, {})) {{ {} = true; }}",
                                cv, p, matched
                            );
                        }
                    } else if let Some(sym) = cond.as_symbol_node() {
                        let sid = self.intern_id(&bytes_string(sym.unescaped()));
                        let id_eqq = self.intern_id("===");
                        let _ = writeln!(
                            ctx.out,
                            "            if symbol_p({p}) && rb_method_basic_definition_p(rb_cSymbol, {id_eqq}) != 0 {{ if {p} == id2sym({sid}) {{ {matched} = true; }} }} else if rtest(rubun_case_eq(id2sym({sid}), {p})) {{ {matched} = true; }}"
                        );
                    } else if let Some(iv) = cond
                        .as_integer_node()
                        .and_then(|n| integer_to_i64(&n.value()))
                        .filter(|&v| fixable_i64(v))
                    {
                        let id_eqq = self.intern_id("===");
                        let _ = writeln!(
                            ctx.out,
                            "            if fixnum_p({p}) && rb_method_basic_definition_p(rb_cInteger, {id_eqq}) != 0 {{ if {p} == long2fix({iv}i64) {{ {matched} = true; }} }} else if rtest(rubun_case_eq(long2fix({iv}i64), {p})) {{ {matched} = true; }}"
                        );
                    } else {
                        let cv = self.emit_expr(ctx, &cond);
                        let _ = writeln!(
                            ctx.out,
                            "            if rtest(rubun_case_eq({}, {})) {{ {} = true; }}",
                            cv, p, matched
                        );
                    }
                } else {
                    let cv = self.emit_expr(ctx, &cond);
                    let _ = writeln!(ctx.out, "            if rtest({}) {{ {} = true; }}", cv, matched);
                }
                ctx.out.push_str("        }\n");
            }
            let _ = writeln!(ctx.out, "        if {} {{", matched);
            if let Some(s) = w.statements() {
                let v = self.emit_expr(ctx, &s.as_node());
                let _ = writeln!(ctx.out, "            {} = {};", t, v);
            }
            let _ = writeln!(ctx.out, "            break {};\n        }}", done_lbl);
        }
        if let Some(ec) = node.else_clause() {
            let v = self.emit_expr(ctx, &ec.as_node());
            let _ = writeln!(ctx.out, "        {} = {};", t, v);
        }
        ctx.out.push_str("    }\n");
        t
    }

    fn emit_while_node(
        &mut self,
        ctx: &mut Ctx,
        pred: &Node<'a>,
        stmts: Option<Node<'a>>,
        begin_mod: bool,
        negated: bool,
    ) -> String {
        let res = self.next_tmp();
        let brk_lbl = self.next_label("wbrk");
        let nxt_lbl = self.next_label("wnxt");
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", res);
        ctx.loop_stack.push(LoopEntry {
            is_while: true,
            is_flat_map: false,
            res_var: res.clone(),
            elem_res_var: String::new(),
            break_label: brk_lbl.clone(),
            next_label: nxt_lbl.clone(),
        });

        let _ = writeln!(ctx.out, "    {}: loop {{", brk_lbl);
        if begin_mod {
            let _ = writeln!(ctx.out, "        {}: {{", nxt_lbl);
            if let Some(s) = stmts {
                let bv = self.emit_expr(ctx, &s);
                if bv != "QNIL" {
                    let _ = writeln!(ctx.out, "            let _ = {};", bv);
                }
            }
            ctx.out.push_str("        }\n");
            let cond = self.emit_cond_expr(ctx, pred);
            let test = if negated { cond } else { format!("!({})", cond) };
            let _ = writeln!(ctx.out, "        if {} {{ break {}; }}", test, brk_lbl);
        } else {
            let cond = self.emit_cond_expr(ctx, pred);
            let test = if negated { cond } else { format!("!({})", cond) };
            let _ = writeln!(ctx.out, "        if {} {{ break {}; }}", test, brk_lbl);
            let _ = writeln!(ctx.out, "        {}: {{", nxt_lbl);
            if let Some(s) = stmts {
                let bv = self.emit_expr(ctx, &s);
                if bv != "QNIL" {
                    let _ = writeln!(ctx.out, "            let _ = {};", bv);
                }
            }
            ctx.out.push_str("        }\n");
        }
        ctx.out.push_str("    }\n");
        ctx.loop_stack.pop();
        res
    }

    fn emit_break_node(&mut self, ctx: &mut Ctx, args: Option<ruby_prism::ArgumentsNode<'a>>) -> String {
        let val = self.emit_jump_value(ctx, args);
        if let Some(top) = ctx.loop_stack.last().cloned() {
            let _ = writeln!(ctx.out, "    {} = {}; break {};", top.res_var, val, top.break_label);
        } else if ctx.in_lambda {
            let _ = writeln!(ctx.out, "    return {};", val);
        } else {
            let _ = writeln!(ctx.out, "    rb_iter_break_value({});", val);
        }
        "QNIL".to_string()
    }

    fn emit_next_node(&mut self, ctx: &mut Ctx, args: Option<ruby_prism::ArgumentsNode<'a>>) -> String {
        if let Some((lbl, entry_depth)) = ctx.inline_lambda_ret_label.clone() {
            if ctx.loop_stack.len() == entry_depth {
                let val = self.emit_jump_value(ctx, args);
                let _ = writeln!(ctx.out, "    break {} {};", lbl, val);
                return "QNIL".to_string();
            }
        }
        if let Some(top) = ctx.loop_stack.last().cloned() {
            if top.is_flat_map {
                if let Some(ref a) = args {
                    if a.arguments().len() == 1 {
                        if let Some(an) = a.arguments().first().and_then(|n| n.as_array_node()) {
                            if an.elements().is_empty() {
                                let _ = writeln!(
                                    ctx.out,
                                    "    {} = QUNDEF; break {};",
                                    top.elem_res_var, top.next_label
                                );
                                return "QNIL".to_string();
                            }
                        }
                    }
                }
            }
            let val = self.emit_jump_value(ctx, args);
            if top.is_while {
                let _ = writeln!(ctx.out, "    let _ = {}; break {};", val, top.next_label);
            } else {
                let _ = writeln!(
                    ctx.out,
                    "    {} = {}; break {};",
                    top.elem_res_var, val, top.next_label
                );
            }
        } else {
            let val = self.emit_jump_value(ctx, args);
            let _ = writeln!(ctx.out, "    return {};", val);
        }
        "QNIL".to_string()
    }

    fn emit_return_node(&mut self, ctx: &mut Ctx, args: Option<ruby_prism::ArgumentsNode<'a>>) -> String {
        if let Some((lbl, _)) = ctx.inline_lambda_ret_label.clone() {
            let val = self.emit_jump_value(ctx, args);
            if let Some(ref pe) = ctx.prev_exc_var {
                let _ = writeln!(ctx.out, "    rb_set_errinfo({});", pe);
            }
            let _ = writeln!(ctx.out, "    break {} {};", lbl, val);
            return "QNIL".to_string();
        }
        // Wave 58-2: Inside synthesized `*_into` companions, early `return ""` appends nothing
        // and returns `__rubun_dst_io`.
        if ctx.stream_dst_io.is_some() && !ctx.in_lambda {
            if let Some(ref an) = args {
                let list: Vec<Node<'a>> = an.arguments().iter().collect();
                if list.len() == 1 {
                    if let Some((sn, _)) = crate::sema::unwrap_str_lit(&list[0]) {
                        if sn.unescaped().is_empty() {
                            if let Some(ref pe) = ctx.prev_exc_var {
                                let _ = writeln!(ctx.out, "    rb_set_errinfo({});", pe);
                            }
                            ctx.out.push_str("    return __rubun_dst_io;\n");
                            return "QNIL".to_string();
                        }
                    }
                }
            }
        }
        let val = self.emit_jump_value(ctx, args);
        if let Some(ref pe) = ctx.prev_exc_var {
            let _ = writeln!(ctx.out, "    rb_set_errinfo({});", pe);
        }
        if ctx.in_lambda {
            let _ = writeln!(ctx.out, "    return {};", val);
        } else if ctx.has_frame {
            let _ = writeln!(ctx.out, "    (*f).ret_val = {}; (*f).returned = 1;", val);
            if ctx.in_rescue_cb {
                ctx.out.push_str("    return QNIL;\n");
            } else {
                ctx.out.push_str("    return (*f).ret_val;\n");
            }
        } else {
            let _ = writeln!(ctx.out, "    return {};", val);
        }
        "QNIL".to_string()
    }

    fn emit_jump_value(&mut self, ctx: &mut Ctx, args_opt: Option<ruby_prism::ArgumentsNode<'a>>) -> String {
        let Some(args_node) = args_opt else {
            return "QNIL".to_string();
        };
        let args: Vec<Node<'a>> = args_node.arguments().iter().collect();
        if args.is_empty() {
            return "QNIL".to_string();
        }
        if args.len() == 1 && args[0].as_splat_node().is_none() {
            return self.emit_expr(ctx, &args[0]);
        }
        let t = self.next_tmp();
        let _ = writeln!(
            ctx.out,
            "    let {}: VALUE = rb_ary_new_capa({} as c_long);",
            t,
            args.len()
        );
        for a in &args {
            if let Some(sp) = a.as_splat_node() {
                let sv = match sp.expression() {
                    Some(e) => self.emit_expr(ctx, &e),
                    None => "QNIL".to_string(),
                };
                let _ = writeln!(ctx.out, "    rubun_concat_splat({}, {});", t, sv);
            } else {
                let av = self.emit_expr(ctx, a);
                let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", t, av);
            }
        }
        t
    }

    // ── Exceptions ──────────────────────────────────────────────────────────

    pub fn emit_begin_node(&mut self, ctx: &mut Ctx, node: &BeginNode<'a>) -> String {
        if node.rescue_clause().is_none() && node.ensure_clause().is_none() {
            return match node.statements() {
                Some(s) => self.emit_expr(ctx, &s.as_node()),
                None => "QNIL".to_string(),
            };
        }
        let frame_type = if ctx.has_frame {
            ctx.method_idx
                .map(|mi| format!("RubunFrame_{}", self.sema.methods[mi].sym_hash))
        } else {
            None
        };
        let Some(frame_type) = frame_type else {
            return self.emit_top_begin_node(ctx, node);
        };

        let try_fn = self.next_helper();
        let mut try_ctx = ctx.clone();
        try_ctx.out = String::new();
        try_ctx.in_rescue_cb = true;
        try_ctx.loop_stack.clear();
        let try_res = match node.statements() {
            Some(s) => self.emit_expr(&mut try_ctx, &s.as_node()),
            None => "QNIL".to_string(),
        };

        let mut h = String::new();
        let _ = writeln!(h, "\nunsafe extern \"C\" fn {}(fp: VALUE) -> VALUE {{", try_fn);
        let _ = writeln!(h, "    let f: *mut {} = fp as *mut {};", frame_type, frame_type);
        h.push_str(&try_ctx.out);
        let _ = writeln!(h, "    {}\n}}", try_res);
        self.part_defs[ctx.part].push_str(&h);

        let res_var = self.next_tmp();
        let st_var = self.next_tmp();
        let prev_exc = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {}: VALUE = rb_errinfo();", prev_exc);
        let _ = writeln!(ctx.out, "    let mut {}: c_int = 0;", st_var);
        let _ = writeln!(
            ctx.out,
            "    let mut {}: VALUE = rb_protect({}, f as VALUE, &mut {});",
            res_var, try_fn, st_var
        );

        if let Some(rc) = node.rescue_clause() {
            let _ = writeln!(ctx.out, "    if {} != 0 {{", st_var);
            ctx.out.push_str("        let _exc: VALUE = rb_errinfo();\n");
            ctx.out.push_str("        if !nil_p(_exc) {\n");
            self.emit_rescue_chain(ctx, &rc, &res_var, &st_var, &prev_exc);
            ctx.out.push_str("        }\n");
            if let Some(ec) = node.else_clause() {
                ctx.out.push_str("    } else if (*f).returned == 0 {\n");
                let el_v = self.emit_expr(ctx, &ec.as_node());
                let _ = writeln!(ctx.out, "        {} = {};", res_var, el_v);
            }
            ctx.out.push_str("    }\n");
        } else if let Some(ec) = node.else_clause() {
            let _ = writeln!(ctx.out, "    if {} == 0 && (*f).returned == 0 {{", st_var);
            let el_v = self.emit_expr(ctx, &ec.as_node());
            let _ = writeln!(ctx.out, "        {} = {};\n    }}", res_var, el_v);
        }

        if let Some(ens) = node.ensure_clause() {
            if let Some(es) = ens.statements() {
                let saved_ret = self.next_tmp();
                let saved_val = self.next_tmp();
                let _ = writeln!(
                    ctx.out,
                    "    let {}: c_int = (*f).returned; let {}: VALUE = (*f).ret_val;",
                    saved_ret, saved_val
                );
                ctx.out.push_str("    (*f).returned = 0;\n");
                let ev = self.emit_expr(ctx, &es.as_node());
                if ev != "QNIL" {
                    let _ = writeln!(ctx.out, "    let _ = {};", ev);
                }
                let _ = writeln!(
                    ctx.out,
                    "    if (*f).returned == 0 {{ (*f).returned = {}; (*f).ret_val = {}; }}",
                    saved_ret, saved_val
                );
            }
        }

        let _ = writeln!(ctx.out, "    if {} != 0 {{ rb_jump_tag({}); }}", st_var, st_var);
        if ctx.in_rescue_cb {
            ctx.out.push_str("    if (*f).returned != 0 { return QNIL; }\n");
        } else {
            ctx.out.push_str("    if (*f).returned != 0 { return (*f).ret_val; }\n");
        }
        res_var
    }

    fn emit_rescue_chain(
        &mut self,
        ctx: &mut Ctx,
        first: &RescueNode<'a>,
        res_var: &str,
        st_var: &str,
        prev_exc: &str,
    ) {
        let mut depth = 0usize;
        let mut cur_opt: Option<RescueNode<'a>> = Some(first.as_node().as_rescue_node().unwrap());
        while let Some(cur) = cur_opt {
            let mvar = self.next_tmp();
            let _ = writeln!(ctx.out, "            let mut {}: bool = false;", mvar);
            let exs: Vec<Node<'a>> = cur.exceptions().iter().collect();
            if exs.is_empty() {
                let _ = writeln!(
                    ctx.out,
                    "            {} = rtest(rb_obj_is_kind_of(_exc, rb_eStandardError));",
                    mvar
                );
            } else {
                for ex_expr in &exs {
                    let _ = writeln!(ctx.out, "            if !{} {{", mvar);
                    if let Some(sp) = ex_expr.as_splat_node() {
                        let sv = match sp.expression() {
                            Some(e) => self.emit_expr(ctx, &e),
                            None => "QNIL".to_string(),
                        };
                        let _ = writeln!(ctx.out, "                let _ra: VALUE = rubun_to_ary_for_masgn({});", sv);
                        ctx.out.push_str("                for _ri in 0..rarray_len(_ra) {\n");
                        let _ = writeln!(
                            ctx.out,
                            "                    if rtest(rubun_case_eq(rarray_aref(_ra, _ri), _exc)) {{ {} = true; break; }}",
                            mvar
                        );
                        ctx.out.push_str("                }\n");
                    } else {
                        let ev = self.emit_expr(ctx, ex_expr);
                        let _ = writeln!(
                            ctx.out,
                            "                if rtest(rubun_case_eq({}, _exc)) {{ {} = true; }}",
                            ev, mvar
                        );
                    }
                    ctx.out.push_str("            }\n");
                }
            }
            let _ = writeln!(ctx.out, "            if {} {{", mvar);
            let _ = writeln!(ctx.out, "                {} = 0;", st_var);
            let saved_prev = ctx.prev_exc_var.replace(prev_exc.to_string());
            if let Some(ref_node) = cur.reference() {
                self.emit_target_assign(ctx, &ref_node, "_exc");
            }
            if let Some(s) = cur.statements() {
                let rv = self.emit_expr(ctx, &s.as_node());
                let _ = writeln!(ctx.out, "                {} = {};", res_var, rv);
            } else {
                let _ = writeln!(ctx.out, "                {} = QNIL;", res_var);
            }
            ctx.prev_exc_var = saved_prev;
            let _ = writeln!(ctx.out, "                rb_set_errinfo({});", prev_exc);
            ctx.out.push_str("            }\n");

            cur_opt = cur.subsequent();
            if cur_opt.is_some() {
                let _ = writeln!(ctx.out, "            if {} != 0 {{", st_var);
                depth += 1;
            }
        }
        for _ in 0..depth {
            ctx.out.push_str("            }\n");
        }
    }

    fn emit_rescue_modifier(&mut self, ctx: &mut Ctx, node: &RescueModifierNode<'a>) -> String {
        let frame_type = if ctx.has_frame {
            ctx.method_idx
                .map(|mi| format!("RubunFrame_{}", self.sema.methods[mi].sym_hash))
        } else {
            None
        };
        let Some(frame_type) = frame_type else {
            return self.emit_top_rescue_modifier(ctx, node);
        };

        let try_fn = self.next_helper();
        let mut try_ctx = ctx.clone();
        try_ctx.out = String::new();
        try_ctx.in_rescue_cb = true;
        try_ctx.loop_stack.clear();
        let try_res = self.emit_expr(&mut try_ctx, &node.expression());

        let mut h = String::new();
        let _ = writeln!(h, "\nunsafe extern \"C\" fn {}(fp: VALUE) -> VALUE {{", try_fn);
        let _ = writeln!(h, "    let f: *mut {} = fp as *mut {};", frame_type, frame_type);
        h.push_str(&try_ctx.out);
        let _ = writeln!(h, "    {}\n}}", try_res);
        self.part_defs[ctx.part].push_str(&h);

        let res_var = self.next_tmp();
        let st_var = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: c_int = 0;", st_var);
        let _ = writeln!(
            ctx.out,
            "    let mut {}: VALUE = rb_protect({}, f as VALUE, &mut {});",
            res_var, try_fn, st_var
        );
        let _ = writeln!(ctx.out, "    if {} != 0 {{", st_var);
        ctx.out.push_str("        let _exc: VALUE = rb_errinfo();\n");
        ctx.out.push_str("        if !nil_p(_exc) && rtest(rb_obj_is_kind_of(_exc, rb_eStandardError)) {\n");
        let _ = writeln!(ctx.out, "            rb_set_errinfo(QNIL); {} = 0;", st_var);
        let rv = self.emit_expr(ctx, &node.rescue_expression());
        let _ = writeln!(ctx.out, "            {} = {};", res_var, rv);
        let _ = writeln!(ctx.out, "        }} else {{ rb_jump_tag({}); }}", st_var);
        ctx.out.push_str("    }\n");
        if ctx.in_rescue_cb {
            ctx.out.push_str("    if (*f).returned != 0 { return QNIL; }\n");
        } else {
            ctx.out.push_str("    if (*f).returned != 0 { return (*f).ret_val; }\n");
        }
        res_var
    }

    fn emit_top_begin_node(&mut self, ctx: &mut Ctx, node: &BeginNode<'a>) -> String {
        let try_fn = self.next_helper();
        let mut try_ctx = ctx.clone();
        try_ctx.out = String::new();
        try_ctx.self_expr = "rubun_top_self".to_string();
        try_ctx.env_var = Some("t_env".to_string());
        try_ctx.in_rescue_cb = true;
        try_ctx.loop_stack.clear();
        let try_res = match node.statements() {
            Some(s) => self.emit_expr(&mut try_ctx, &s.as_node()),
            None => "QNIL".to_string(),
        };

        let mut h = String::new();
        let _ = writeln!(h, "\nunsafe extern \"C\" fn {}(t_env: VALUE) -> VALUE {{", try_fn);
        h.push_str(&try_ctx.out);
        let _ = writeln!(h, "    {}\n}}", try_res);
        self.part_defs[ctx.part].push_str(&h);

        let res_var = self.next_tmp();
        let st_var = self.next_tmp();
        let prev_exc = self.next_tmp();
        let env_arg = ctx.env_var.clone().unwrap_or_else(|| "QNIL".to_string());
        let _ = writeln!(ctx.out, "    let {}: VALUE = rb_errinfo();", prev_exc);
        let _ = writeln!(ctx.out, "    let mut {}: c_int = 0;", st_var);
        let _ = writeln!(
            ctx.out,
            "    let mut {}: VALUE = rb_protect({}, {}, &mut {});",
            res_var, try_fn, env_arg, st_var
        );
        if let Some(rc) = node.rescue_clause() {
            let _ = writeln!(ctx.out, "    if {} != 0 {{", st_var);
            ctx.out.push_str("        let _exc: VALUE = rb_errinfo();\n");
            ctx.out.push_str("        if !nil_p(_exc) {\n");
            self.emit_rescue_chain(ctx, &rc, &res_var, &st_var, &prev_exc);
            ctx.out.push_str("        }\n");
            if let Some(ec) = node.else_clause() {
                ctx.out.push_str("    } else {\n");
                let el_v = self.emit_expr(ctx, &ec.as_node());
                let _ = writeln!(ctx.out, "        {} = {};", res_var, el_v);
            }
            ctx.out.push_str("    }\n");
        } else if let Some(ec) = node.else_clause() {
            let _ = writeln!(ctx.out, "    if {} == 0 {{", st_var);
            let el_v = self.emit_expr(ctx, &ec.as_node());
            let _ = writeln!(ctx.out, "        {} = {};\n    }}", res_var, el_v);
        }
        if let Some(ens) = node.ensure_clause() {
            if let Some(es) = ens.statements() {
                let ev = self.emit_expr(ctx, &es.as_node());
                if ev != "QNIL" {
                    let _ = writeln!(ctx.out, "    let _ = {};", ev);
                }
            }
        }
        let _ = writeln!(ctx.out, "    if {} != 0 {{ rb_jump_tag({}); }}", st_var, st_var);
        res_var
    }

    fn emit_top_rescue_modifier(&mut self, ctx: &mut Ctx, node: &RescueModifierNode<'a>) -> String {
        let try_fn = self.next_helper();
        let mut try_ctx = ctx.clone();
        try_ctx.out = String::new();
        try_ctx.self_expr = "rubun_top_self".to_string();
        try_ctx.env_var = Some("t_env".to_string());
        try_ctx.in_rescue_cb = true;
        try_ctx.loop_stack.clear();
        let try_res = self.emit_expr(&mut try_ctx, &node.expression());

        let mut h = String::new();
        let _ = writeln!(h, "\nunsafe extern \"C\" fn {}(t_env: VALUE) -> VALUE {{", try_fn);
        h.push_str(&try_ctx.out);
        let _ = writeln!(h, "    {}\n}}", try_res);
        self.part_defs[ctx.part].push_str(&h);

        let res_var = self.next_tmp();
        let st_var = self.next_tmp();
        let env_arg = ctx.env_var.clone().unwrap_or_else(|| "QNIL".to_string());
        let _ = writeln!(ctx.out, "    let mut {}: c_int = 0;", st_var);
        let _ = writeln!(
            ctx.out,
            "    let mut {}: VALUE = rb_protect({}, {}, &mut {});",
            res_var, try_fn, env_arg, st_var
        );
        let _ = writeln!(ctx.out, "    if {} != 0 {{", st_var);
        ctx.out.push_str("        let _exc: VALUE = rb_errinfo();\n");
        ctx.out.push_str("        if !nil_p(_exc) && rtest(rb_obj_is_kind_of(_exc, rb_eStandardError)) {\n");
        let _ = writeln!(ctx.out, "            rb_set_errinfo(QNIL); {} = 0;", st_var);
        let rv = self.emit_expr(ctx, &node.rescue_expression());
        let _ = writeln!(ctx.out, "            {} = {};", res_var, rv);
        let _ = writeln!(ctx.out, "        }} else {{ rb_jump_tag({}); }}", st_var);
        ctx.out.push_str("    }\n");
        res_var
    }

    // ── Multi-Write & Compound Assignments ──────────────────────────────────

    fn emit_multi_write(&mut self, ctx: &mut Ctx, node: &MultiWriteNode<'a>) -> String {
        let rhs = self.emit_expr(ctx, &node.value());
        let ary = self.next_tmp();
        let len_v = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {}: VALUE = rubun_to_ary_for_masgn({});", ary, rhs);
        let _ = writeln!(ctx.out, "    let {}: isize = rarray_len({});", len_v, ary);
        let lefts: Vec<Node<'a>> = node.lefts().iter().collect();
        let rights: Vec<Node<'a>> = node.rights().iter().collect();

        for (i, target) in lefts.iter().enumerate() {
            let el = format!(
                "(if {} > {} {{ rarray_aref({}, {}) }} else {{ QNIL }})",
                len_v, i, ary, i
            );
            self.emit_target_assign(ctx, target, &el);
        }

        if let Some(rest) = node.rest() {
            if rest.as_implicit_rest_node().is_none() {
                let rest_target = if let Some(sp) = rest.as_splat_node() {
                    sp.expression()
                } else {
                    Some(rest)
                };
                if let Some(rt) = rest_target {
                    let rstart = lefts.len();
                    let min_len = rstart + rights.len();
                    let rval = self.next_tmp();
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = if {} > {} {{ rb_ary_subseq({}, {}, ({} - {}) as c_long) }} else {{ rb_ary_new() }};",
                        rval, len_v, min_len, ary, rstart, len_v, min_len
                    );
                    self.emit_target_assign(ctx, &rt, &rval);
                }
            }
        }

        if !rights.is_empty() {
            let post = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {} = ({} - {}).max({});", post, len_v, rights.len(), lefts.len());
            for (i, target) in rights.iter().enumerate() {
                let el = format!("(if {post} + {i} < {len_v} {{ rarray_aref({ary}, {post} + {i}) }} else {{ QNIL }})");
                self.emit_target_assign(ctx, target, &el);
            }
        }

        rhs
    }

    fn emit_target_assign(&mut self, ctx: &mut Ctx, target: &Node<'a>, val_expr: &str) {
        if let Some(lt) = target.as_local_variable_target_node() {
            let w = self.emit_lvar_write(ctx, cid_str(&lt.name()), val_expr);
            let _ = writeln!(ctx.out, "    {};", w);
        } else if let Some(ivt) = target.as_instance_variable_target_node() {
            let ivc = self.next_ivc();
            let id = self.intern_id(cid_str(&ivt.name()));
            let _ = writeln!(ctx.out, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc);
            let _ = writeln!(
                ctx.out,
                "    rubun_ivar_set_ic(core::ptr::addr_of_mut!({}), {}, {}, {});",
                ivc, ctx.self_expr, id, val_expr
            );
        } else if let Some(cvt) = target.as_class_variable_target_node() {
            let owner = self.enclosing_cvar_owner(ctx);
            let id = self.intern_id(cid_str(&cvt.name()));
            let _ = writeln!(ctx.out, "    rb_cvar_set({}, {}, {});", owner, id, val_expr);
        } else if let Some(gvt) = target.as_global_variable_target_node() {
            let _ = writeln!(
                ctx.out,
                "    rb_gv_set({}, {});",
                Self::rs_cstr(gvt.name().as_slice()),
                val_expr
            );
        } else if let Some(ct) = target.as_constant_target_node() {
            let owner = ctx
                .nesting_vars
                .last()
                .cloned()
                .unwrap_or_else(|| "rb_cObject".to_string());
            let id = self.intern_id(cid_str(&ct.name()));
            let _ = writeln!(ctx.out, "    rubun_const_set({}, {}, {});", owner, id, val_expr);
        } else if let Some(cpt) = target.as_constant_path_target_node() {
            let parent = match cpt.parent() {
                Some(p) => self.emit_expr(ctx, &p),
                None => "rb_cObject".to_string(),
            };
            let id = self.intern_id(&cpt.name().map(cid_string).unwrap_or_default());
            let _ = writeln!(ctx.out, "    rubun_const_set({}, {}, {});", parent, id, val_expr);
        } else if let Some(it) = target.as_index_target_node() {
            let recv = self.emit_expr(ctx, &it.receiver());
            let args: Vec<String> = it
                .arguments()
                .map(|a| a.arguments().iter().map(|x| self.emit_expr(ctx, &x)).collect())
                .unwrap_or_default();
            self.emit_aset_stmt(ctx, &recv, &args, val_expr);
        } else if let Some(ct) = target.as_call_target_node() {
            let recv = self.emit_expr(ctx, &ct.receiver());
            let id = self.intern_id(cid_str(&ct.name()));
            let v = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}; rb_funcallv({}, {}, 1, &{});",
                v, val_expr, recv, id, v
            );
        }
    }

    fn emit_index_op_write(
        &mut self,
        ctx: &mut Ctx,
        recv_node: Option<Node<'a>>,
        args_node: Option<ruby_prism::ArgumentsNode<'a>>,
        val_node: &Node<'a>,
        op: &str,
    ) -> String {
        // Wave 63: Zero-alloc repeat counter increment `h[[a, b]] += delta` for scalar pairs
        if op == "+" {
            if let Some(ref an_args) = args_node {
                let a_list: Vec<Node<'a>> = an_args.arguments().iter().collect();
                if a_list.len() == 1 {
                    if let Some(arr_n) = a_list[0].as_array_node() {
                        let elems: Vec<Node<'a>> = arr_n.elements().iter().collect();
                        if elems.len() == 2
                            && elems[0].as_splat_node().is_none()
                            && elems[1].as_splat_node().is_none()
                        {
                            let recv = match recv_node {
                                Some(r) => self.emit_expr(ctx, &r),
                                None => ctx.self_expr.clone(),
                            };
                            let av = self.emit_expr(ctx, &elems[0]);
                            let bv = self.emit_expr(ctx, &elems[1]);
                            let rhs = self.emit_expr(ctx, val_node);
                            return self.bind_tmp(
                                ctx,
                                &format!("rubun_pair_inc_write63({recv}, {av}, {bv}, {rhs})"),
                            );
                        }
                    }
                }
            }
        }
        let recv = match recv_node {
            Some(r) => self.emit_expr(ctx, &r),
            None => ctx.self_expr.clone(),
        };
        let args: Vec<String> = args_node
            .map(|a| a.arguments().iter().map(|x| self.emit_expr(ctx, &x)).collect())
            .unwrap_or_default();
        let cur = self.next_tmp();
        if args.len() == 1 {
            let _ = writeln!(ctx.out, "    let mut {}: VALUE = rubun_aref1({}, {});", cur, recv, args[0]);
        } else {
            let av = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, args.len(), args.join(", "));
            let _ = writeln!(
                ctx.out,
                "    let mut {}: VALUE = rb_funcallv({}, rubun_id_aref, {}, {}.as_ptr());",
                cur,
                recv,
                args.len(),
                av
            );
        }
        if op == "||" {
            let _ = writeln!(ctx.out, "    if !rtest({}) {{", cur);
            let v = self.emit_expr(ctx, val_node);
            let _ = writeln!(ctx.out, "        {} = {};", cur, v);
            self.emit_aset_stmt(ctx, &recv, &args, &cur);
            ctx.out.push_str("    }\n");
        } else if op == "&&" {
            let _ = writeln!(ctx.out, "    if rtest({}) {{", cur);
            let v = self.emit_expr(ctx, val_node);
            let _ = writeln!(ctx.out, "        {} = {};", cur, v);
            self.emit_aset_stmt(ctx, &recv, &args, &cur);
            ctx.out.push_str("    }\n");
        } else {
            let rhs = self.emit_expr(ctx, val_node);
            let res = self.emit_binary_op(ctx, op, &cur, &rhs);
            let _ = writeln!(ctx.out, "    {} = {};", cur, res);
            self.emit_aset_stmt(ctx, &recv, &args, &cur);
        }
        cur
    }

    fn emit_aset_stmt(&mut self, ctx: &mut Ctx, recv: &str, args: &[String], val: &str) {
        if args.len() == 1 {
            let _ = writeln!(ctx.out, "        rubun_aset1({}, {}, {});", recv, args[0], val);
        } else {
            let av = self.next_tmp();
            let mut all = args.to_vec();
            all.push(val.to_string());
            let _ = writeln!(ctx.out, "        let {}: [VALUE; {}] = [{}];", av, all.len(), all.join(", "));
            let _ = writeln!(
                ctx.out,
                "        rb_funcallv({}, rubun_id_aset, {}, {}.as_ptr());",
                recv,
                all.len(),
                av
            );
        }
    }

    fn emit_call_op_write(
        &mut self,
        ctx: &mut Ctx,
        recv_node: Option<Node<'a>>,
        read_name: &str,
        write_name: &str,
        val_node: &Node<'a>,
        safe_nav: bool,
        op: &str,
    ) -> String {
        let recv = match recv_node {
            Some(r) => self.emit_expr(ctx, &r),
            None => ctx.self_expr.clone(),
        };
        let rid = self.intern_id(read_name);
        let wid = self.intern_id(write_name);
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", t);
        if safe_nav {
            let _ = writeln!(ctx.out, "    if !nil_p({}) {{", recv);
        } else {
            ctx.out.push_str("    {\n");
        }
        let ic_r = self.next_ic();
        let _ = writeln!(ctx.out, "        static mut {}: RubunIC = RubunIC::new();", ic_r);
        let _ = writeln!(
            ctx.out,
            "        {} = rubun_ic_call0(core::ptr::addr_of_mut!({}), {}, {});",
            t, ic_r, recv, rid
        );
        if op == "||" {
            let _ = writeln!(ctx.out, "        if !rtest({}) {{", t);
            let v = self.emit_expr(ctx, val_node);
            let _ = writeln!(ctx.out, "            {} = {}; rb_funcallv({}, {}, 1, &{});", t, v, recv, wid, t);
            ctx.out.push_str("        }\n");
        } else if op == "&&" {
            let _ = writeln!(ctx.out, "        if rtest({}) {{", t);
            let v = self.emit_expr(ctx, val_node);
            let _ = writeln!(ctx.out, "            {} = {}; rb_funcallv({}, {}, 1, &{});", t, v, recv, wid, t);
            ctx.out.push_str("        }\n");
        } else {
            let rhs = self.emit_expr(ctx, val_node);
            let res = self.emit_binary_op(ctx, op, &t, &rhs);
            let _ = writeln!(ctx.out, "        {} = {}; rb_funcallv({}, {}, 1, &{});", t, res, recv, wid, t);
        }
        ctx.out.push_str("    }\n");
        t
    }

    // ── Method Calls ────────────────────────────────────────────────────────

    fn emit_literal_membership(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        if cid_str(&node.name()) != "include?" || node.block().is_some() || node.is_safe_navigation() {
            return None;
        }
        let array = node.receiver()?.as_array_node()?;
        let args = node.arguments()?.arguments();
        if args.len() != 1 || array.elements().len() > 16 {
            return None;
        }
        let needle = args.first()?;
        // Both VM array-literal membership instructions accept these argument
        // loads. Other expressions can generate an ordinary public send.
        if needle.as_local_variable_read_node().is_none()
            && needle.as_instance_variable_read_node().is_none()
            && needle.as_self_node().is_none()
        {
            return None;
        }
        let elems: Vec<_> = array.elements().iter().collect();
        if elems.iter().any(|elem| elem.as_splat_node().is_some()) {
            return None;
        }
        let values = self.emit_array_values(ctx, &elems);
        let needle = self.emit_expr(ctx, &needle);
        let result = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {result} = rubun_literal_array_includes(&{values}, {needle});");
        Some(result)
    }

    fn is_plausible_ar_recv(&self, ctx: &Ctx, node: &CallNode<'a>) -> bool {
        let Some(r) = node.receiver() else {
            if ctx.in_erb {
                return false;
            }
            return self.sema.is_likely_ar_self(&ctx.nesting_names.join("::"));
        };
        if r.as_self_node().is_some() {
            if ctx.in_erb {
                return false;
            }
            return self.sema.is_likely_ar_self(&ctx.nesting_names.join("::"));
        }
        if r.as_constant_read_node().is_some()
            || r.as_constant_path_node().is_some()
            || r.as_string_node().is_some()
            || r.as_interpolated_string_node().is_some()
            || r.as_symbol_node().is_some()
            || r.as_integer_node().is_some()
            || r.as_float_node().is_some()
            || r.as_array_node().is_some()
            || r.as_hash_node().is_some()
            || r.as_true_node().is_some()
            || r.as_false_node().is_some()
            || r.as_nil_node().is_some()
            || r.as_regular_expression_node().is_some()
            || r.as_range_node().is_some()
        {
            return false;
        }
        if let Some(lv) = r.as_local_variable_read_node() {
            if matches!(
                cid_str(&lv.name()),
                "params"
                    | "request"
                    | "response"
                    | "session"
                    | "cookies"
                    | "headers"
                    | "flash"
                    | "helpers"
                    | "view_context"
                    | "controller"
                    | "local_assigns"
                    | "output_buffer"
            ) {
                return false;
            }
        }
        if let Some(rc) = r.as_call_node() {
            if rc.receiver().is_none()
                && rc.arguments().is_none()
                && matches!(
                    cid_str(&rc.name()),
                    "params"
                        | "request"
                        | "response"
                        | "session"
                        | "cookies"
                        | "headers"
                        | "flash"
                        | "helpers"
                        | "view_context"
                        | "controller"
                        | "action_name"
                        | "controller_name"
                )
            {
                return false;
            }
        }
        if let Some(rty) = self.infer_expr_type(ctx, &r) {
            if let Some(cls) = rty.concrete_class() {
                if self.sema.plain_classes.contains(cls)
                    || matches!(
                        cls,
                        "String"
                            | "Integer"
                            | "Float"
                            | "Array"
                            | "Hash"
                            | "Symbol"
                            | "TrueClass"
                            | "FalseClass"
                            | "NilClass"
                            | "Time"
                            | "Date"
                            | "DateTime"
                            | "Regexp"
                            | "Range"
                            | "ActiveSupport::TimeWithZone"
                            | "ActiveSupport::Duration"
                    )
                {
                    return false;
                }
            }
        }
        true
    }

    fn try_emit_erb_local_assigns_call(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        if !ctx.in_erb
            || ctx.erb_uses_local_assigns
            || ctx.in_c_block
            || ctx.env_depth != 0
            || !is_non_escaping_local_assigns_call(node)
        {
            return None;
        }
        let args: Vec<Node<'a>> = node.arguments()?.arguments().iter().collect();
        let sym_node = args[0].as_symbol_node()?;
        let sym_str = std::str::from_utf8(sym_node.unescaped()).ok()?;
        let kid = self.intern_id(sym_str);
        let nm = cid_str(&node.name());
        let t = self.next_tmp();
        match nm {
            "[]" => {
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = if local_assigns == QUNDEF {{ let _v = rubun_erb_stack_local_get_from(_sl_ptr, {}); if _v != QUNDEF {{ _v }} else {{ QNIL }} }} else {{ rb_hash_aref(local_assigns, id2sym({})) }};",
                    t, kid, kid
                );
                Some(t)
            }
            "key?" | "has_key?" | "include?" | "member?" => {
                let mid = self.intern_id(nm);
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = if local_assigns == QUNDEF {{ if rubun_erb_stack_local_get_from(_sl_ptr, {}) != QUNDEF {{ QTRUE }} else {{ QFALSE }} }} else if exact_hash_p(local_assigns) {{ if rb_hash_lookup2(local_assigns, id2sym({}), QUNDEF) != QUNDEF {{ QTRUE }} else {{ QFALSE }} }} else {{ let _k = id2sym({}); rb_funcallv(local_assigns, {}, 1, &_k) }};",
                    t, kid, kid, kid, mid
                );
                Some(t)
            }
            "fetch" => {
                let def_v = self.emit_expr(ctx, &args[1]);
                let mid = self.intern_id("fetch");
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = if local_assigns == QUNDEF {{ let _v = rubun_erb_stack_local_get_from(_sl_ptr, {}); if _v != QUNDEF {{ _v }} else {{ {} }} }} else if exact_hash_p(local_assigns) {{ let _v = rb_hash_lookup2(local_assigns, id2sym({}), QUNDEF); if _v != QUNDEF {{ _v }} else {{ {} }} }} else {{ let _fa: [VALUE; 2] = [id2sym({}), {}]; rb_funcallv(local_assigns, {}, 2, _fa.as_ptr()) }};",
                    t, kid, def_v, kid, def_v, kid, def_v, mid
                );
                Some(t)
            }
            _ => None,
        }
    }

    fn emit_call_node(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> String {
        if let Some(result) = self.emit_literal_membership(ctx, node) {
            return result;
        }
        if let Some(result) = self.try_emit_erb_local_assigns_call(ctx, node) {
            return result;
        }
        if ctx.in_erb && !node.is_safe_navigation() {
            if let Some(lit) = extract_safe_append_literal(&node.as_node()) {
                self.emit_erb_static_lit(ctx, &lit);
                return "erb_ob".to_string();
            }
            if node.block().is_none() {
                if let Some(iv) = node.receiver().and_then(|r| r.as_instance_variable_read_node()) {
                    if cid_str(&iv.name()) == "@output_buffer" {
                        if let Some(args) = node.arguments() {
                            if args.arguments().len() == 1 {
                                let arg0 = args.arguments().first().unwrap();
                                let nm = cid_str(&node.name());
                                if nm == "append=" {
                                    if !ctx.in_c_block {
                                        if let Some(fused) = fusable_tag_call(&node.as_node()) {
                                            self.emit_erb_fused_tag(ctx, fused);
                                            return "erb_ob".to_string();
                                        }
                                    }
                                    // Unwrap `@output_buffer.append=( render(...) )` ParenthesesNode wrapper
                                    let inner_expr = if let Some(pn) = arg0.as_parentheses_node() {
                                        pn.body()
                                            .and_then(|b| b.as_statements_node())
                                            .and_then(|st| if st.body().len() == 1 { st.body().first() } else { None })
                                    } else {
                                        None
                                    };
                                    let render_target = inner_expr.as_ref().unwrap_or(&arg0);
                                    if let Some(rc) = render_target.as_call_node() {
                                        if rc.receiver().is_none()
                                            && rc.block().is_none()
                                            && !rc.is_safe_navigation()
                                            && cid_str(&rc.name()) == "render"
                                            && !ctx.erb_bare_locals.as_ref().map_or(false, |s| s.contains("render"))
                                        {
                                            let rargs: Vec<Node<'a>> = rc
                                                .arguments()
                                                .map(|a| a.arguments().iter().collect())
                                                .unwrap_or_default();
                                            let has_splat = rargs.iter().any(|a| a.as_splat_node().is_some());
                                            if (rargs.len() == 1 || rargs.len() == 2) && !has_splat {
                                                // Fast path: static partial name + 1..=8 distinct symbol locals ->
                                                // zero Ruby Hash allocation via stack-passed (keys, vals)!
                                                if let Some((lit_bytes, pairs, explicit_hash)) =
                                                    extract_static_partial_render(&rargs)
                                                {
                                                    let lit_fstr = self.intern_fstr(&lit_bytes);
                                                    let mut key_ids: Vec<String> = Vec::with_capacity(pairs.len());
                                                    let mut val_vars: Vec<String> = Vec::with_capacity(pairs.len());
                                                    for (kname, vnode) in &pairs {
                                                        key_ids.push(self.intern_id(kname));
                                                        val_vars.push(self.emit_expr(ctx, vnode));
                                                    }
                                                    let kv = self.next_tmp();
                                                    let vv = self.next_tmp();
                                                    let rv = self.next_tmp();
                                                    let se = ctx.self_expr.clone();
                                                    let _ = writeln!(
                                                        ctx.out,
                                                        "    let {}: [ID; {}] = [{}];",
                                                        kv,
                                                        key_ids.len(),
                                                        key_ids.join(", ")
                                                    );
                                                    let _ = writeln!(
                                                        ctx.out,
                                                        "    let {}: [VALUE; {}] = [{}];",
                                                        vv,
                                                        val_vars.len(),
                                                        val_vars.join(", ")
                                                    );
                                                    let _ = writeln!(
                                                        ctx.out,
                                                        "    let {}: VALUE = rubun_erb_render_static_locals_or_call({}, erb_ob, erb_raw_buf, {}, {}, {}.as_ptr(), {}.as_ptr(), {});",
                                                        rv,
                                                        se,
                                                        lit_fstr,
                                                        pairs.len(),
                                                        kv,
                                                        vv,
                                                        if explicit_hash { 1 } else { 0 }
                                                    );
                                                    let _ = writeln!(
                                                        ctx.out,
                                                        "    rubun_erb_append_expr(erb_ob, erb_raw_buf, {});",
                                                        rv
                                                    );
                                                    return "erb_ob".to_string();
                                                }

                                                let has_kw = rargs.iter().any(|a| a.as_keyword_hash_node().is_some());
                                                let kw_flag = if has_kw { "RB_PASS_KEYWORDS" } else { "RB_NO_KEYWORDS" };
                                                let vals: Vec<String> = rargs.iter().map(|a| self.emit_expr(ctx, a)).collect();
                                                let av = self.next_tmp();
                                                let rv = self.next_tmp();
                                                let se = ctx.self_expr.clone();
                                                let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                                                let _ = writeln!(
                                                    ctx.out,
                                                    "    let {}: VALUE = rubun_erb_render_into_or_call({}, erb_ob, erb_raw_buf, {}, {}.as_ptr(), {});",
                                                    rv, se, vals.len(), av, kw_flag
                                                );
                                                let _ = writeln!(
                                                    ctx.out,
                                                    "    rubun_erb_append_expr(erb_ob, erb_raw_buf, {});",
                                                    rv
                                                );
                                                return "erb_ob".to_string();
                                            }
                                        }
                                    }
                                    if !ctx.in_c_block {
                                        if let Some(yn) = render_target.as_yield_node() {
                                            if yn.arguments().is_none() {
                                                let _ = writeln!(
                                                    ctx.out,
                                                    "    rubun_erb_append_yield0(erb_ob, erb_raw_buf);"
                                                );
                                                return "erb_ob".to_string();
                                            }
                                        }
                                    }
                                    let v = self.emit_expr(ctx, &arg0);
                                    if let Some(ty) = self.infer_expr_type(ctx, &arg0) {
                                        if ty.is_int_or_nil() {
                                            let _ = writeln!(
                                                ctx.out,
                                                "    if fixnum_p({v}) && !nil_p(erb_raw_buf) {{ rubun_erb_cat_fixnum(erb_raw_buf, fix2long({v}) as c_long); }} else if !nil_p({v}) {{ rubun_erb_append_expr(erb_ob, erb_raw_buf, {v}); }}"
                                            );
                                            return "erb_ob".to_string();
                                        } else if ty.is_str_or_nil() {
                                            // Safe: exact_str_p rejects ActiveSupport::SafeBuffer subclasses
                                            // so SafeBuffer falls back to rubun_erb_append_expr (no double-escape),
                                            // while plain String always goes through SIMD HTML escaping (no XSS).
                                            let _ = writeln!(
                                                ctx.out,
                                                "    if exact_str_p({v}) && !nil_p(erb_raw_buf) {{ if rubun_erb_html_escape_into(erb_raw_buf, {v}) == 0 {{ rubun_erb_append_expr(erb_ob, erb_raw_buf, {v}); }} }} else if !nil_p({v}) {{ rubun_erb_append_expr(erb_ob, erb_raw_buf, {v}); }}"
                                            );
                                            return "erb_ob".to_string();
                                        }
                                    }
                                    let _ = writeln!(
                                        ctx.out,
                                        "    rubun_erb_append_expr(erb_ob, erb_raw_buf, {});",
                                        v
                                    );
                                    return "erb_ob".to_string();
                                } else if nm == "safe_expr_append=" {
                                    let v = self.emit_expr(ctx, &arg0);
                                    let _ = writeln!(
                                        ctx.out,
                                        "    rubun_erb_append_safe_expr(erb_ob, erb_raw_buf, {});",
                                        v
                                    );
                                    return "erb_ob".to_string();
                                }
                            }
                        }
                    }
                }
            }
            if node.receiver().is_none() && node.arguments().is_none() && node.block().is_none() {
                let nm = cid_str(&node.name());
                if ctx.erb_bare_locals.as_ref().map_or(false, |s| s.contains(nm)) {
                    let loc_key = format!("__erb_loc_{}", nm);
                    let loc_expr = self.lvar_lvalue(ctx, &loc_key);
                    let is_assigned_lvar =
                        ctx.local_vars.iter().any(|l| l == nm) && !ctx.block_locals.contains(nm);
                    let t = self.next_tmp();
                    if is_assigned_lvar {
                        let lv_expr = self.lvar_lvalue(ctx, nm);
                        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", t);
                        let _ = writeln!(ctx.out, "    if {} != QUNDEF {{", loc_expr);
                        let _ = writeln!(ctx.out, "        {} = {};", t, lv_expr);
                        ctx.out.push_str("    } else {\n");
                        let se = ctx.self_expr.clone();
                        let fb = self.emit_call_with_recv(ctx, node, &se);
                        let _ = writeln!(ctx.out, "        {} = {};\n    }}", t, fb);
                    } else {
                        let _ = writeln!(ctx.out, "    let mut {}: VALUE = {};", t, loc_expr);
                        let _ = writeln!(ctx.out, "    if {} == QUNDEF {{", t);
                        let se = ctx.self_expr.clone();
                        let fb = self.emit_call_with_recv(ctx, node, &se);
                        let _ = writeln!(ctx.out, "        {} = {};\n    }}", t, fb);
                    }
                    return t;
                }
            }
        }

        if let Some((cl_call, bnode)) = match_chunked_caller_locations_find(node) {
            return self.emit_chunked_caller_locations_find(ctx, node, &cl_call, &bnode);
        }
        if !node.is_safe_navigation() {
            if let Some(res) = self.try_emit_wave61_inline_local_lambda(ctx, node) {
                return res;
            }
        }
        if node.block().is_none() && !node.is_safe_navigation() {
            if let Some(res) = self.try_emit_wave60_round1_trim_dot0(ctx, node) {
                return res;
            }
            if let Some(res) = self.try_emit_wave48_assoc_loaded(ctx, node) {
                return res;
            }
            if let Some(res) = self.try_emit_wave36_data_new_kw(ctx, node) {
                return res;
            }
            if let Some(res) = self.try_emit_wave36_str_scan_nobackref(ctx, node) {
                return res;
            }
            if let Some(res) = self.try_emit_wave37_as_blank_call(ctx, node) {
                return res;
            }
            if let Some(res) = self.try_emit_wave62_dyn_re_recv_match_p(ctx, node) {
                return res;
            }
            if let Some(res) = self.try_emit_wave63_blockless_enum_chain(ctx, node) {
                return res;
            }
        }
        if self.sealed_builtins {
            if let Some(fk) = match_fused_string_kernel(node) {
                if let Some(res) = self.try_emit_fused_string_kernel(ctx, node, fk) {
                    return res;
                }
            }
            // Wave 17: Zero-alloc `s[i, k] == "lit"` / `s[i, k].to_s == "lit"` (and `!=`)
            // and fused `out << format("%02x", byte)` hex-append.
            // Wave 23: Fused `expr.in_time_zone(z?).to_date` and zero-kw-Hash `l(obj, format: "<numeric>")`.
            if node.block().is_none() && !node.is_safe_navigation() {
                if let Some(res) = self.try_emit_wave61_squish_truncate(ctx, node) {
                    return res;
                }
                if let Some(res) = self.try_emit_wave64_squish_length(ctx, node) {
                    return res;
                }
                if let Some(res) = self.try_emit_wave17_pattern(ctx, node) {
                    return res;
                }
                if let Some(res) = self.try_emit_wave23_pattern(ctx, node) {
                    return res;
                }
                if let Some(res) = self.try_emit_wave35_const_array_include(ctx, node) {
                    return res;
                }
            }
        }
        if !node.is_safe_navigation() {
            if let Some(res) = self.try_emit_wave44_to_enum_scan_prefilter(ctx, node) {
                return res;
            }
        }
        if !ctx.in_cold_fallback && can_inline_block_call(node) {
            return self.emit_inlined_block_call(ctx, node);
        }
        if node.is_safe_navigation() {
            let recv = self.emit_expr(ctx, &node.receiver().unwrap());
            let t = self.next_tmp();
            let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;\n    if !nil_p({}) {{", t, recv);
            let res = if let Some(b) = node.block() {
                if b.as_block_node().is_some() {
                    self.emit_general_block_call_with_recv(ctx, node, &recv, None)
                } else if b.as_block_argument_node().is_some() {
                    self.emit_block_pass_call_with_recv(ctx, node, &recv)
                } else {
                    self.emit_call_with_recv(ctx, node, &recv)
                }
            } else {
                self.emit_call_with_recv(ctx, node, &recv)
            };
            let _ = writeln!(ctx.out, "        {} = {};\n    }}", t, res);
            return t;
        }

        if let Some(b) = node.block() {
            if b.as_block_node().is_some() {
                return self.emit_general_block_call(ctx, node);
            }
            if b.as_block_argument_node().is_some() {
                let recv = match node.receiver() {
                    Some(r) => self.emit_expr(ctx, &r),
                    None => ctx.self_expr.clone(),
                };
                return self.emit_block_pass_call_with_recv(ctx, node, &recv);
            }
        }

        let recv = match node.receiver() {
            Some(r) => self.emit_expr(ctx, &r),
            None => ctx.self_expr.clone(),
        };
        self.emit_call_with_recv(ctx, node, &recv)
    }

    fn emit_call_with_recv(&mut self, ctx: &mut Ctx, node: &CallNode<'a>, recv: &str) -> String {
        let name = cid_string(node.name());
        let args: Vec<Node<'a>> = node
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        let has_splat = args.iter().any(|a| a.as_splat_node().is_some());
        let has_kw = args.iter().any(|a| a.as_keyword_hash_node().is_some());

        if matches!(name.as_str(), "eval" | "instance_eval" | "class_eval" | "module_eval")
            && !has_splat
            && !has_kw
        {
            let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
            let t = self.next_tmp();
            let id = self.intern_id(&name);
            if vals.is_empty() {
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = rubun_eval_call({}, {}, 0, core::ptr::null_mut());",
                    t, recv, id
                );
            } else {
                let av = self.next_tmp();
                let _ = writeln!(ctx.out, "    let mut {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = rubun_eval_call({}, {}, {}, {}.as_mut_ptr());",
                    t,
                    recv,
                    id,
                    vals.len(),
                    av
                );
            }
            return t;
        }

        if self.sealed_builtins && !has_splat && !has_kw && node.receiver().is_some() {
            if let Some(fast) = self.try_emit_fused_html_escape(ctx, node, recv, &name, &args) {
                return fast;
            }
            if let Some(fast) = self.try_emit_builtin_call(ctx, node, recv, &name, &args) {
                return fast;
            }
        }

        if self.sealed_builtins
            && node.receiver().is_none()
            && !has_splat
            && !has_kw
            && args.len() == 1
            && name == "Array"
        {
            let a0 = self.emit_expr(ctx, &args[0]);
            return self.bind_tmp(ctx, &format!("rubun_kernel_array51({}, {})", recv, a0));
        }

        if node.receiver().is_none() && args.is_empty() && matches!(name.as_str(), "block_given?" | "iterator?") {
            return if ctx.no_block_variant {
                "QFALSE".to_string()
            } else {
                "(if rb_block_given_p() != 0 { QTRUE } else { QFALSE })".to_string()
            };
        }

        if !has_splat && !has_kw {
            if let Some(devirt) = self.try_emit_devirt_call(ctx, node, recv, &name, &args) {
                return devirt;
            }
        }
        if !has_splat && has_kw && node.block().is_none() {
            if let Some(devirt) = self.try_emit_devirt_kw_call(ctx, node, recv, &name, &args) {
                return devirt;
            }
        }

        let return_rhs =
            node.is_attribute_write() && args.len() == 1 && !has_splat && !has_kw && name != "[]=";
        let use_typed_ar_ic = !has_splat
            && !has_kw
            && args.is_empty()
            && !ctx.in_erb
            && self.is_typed_ar_column_call(ctx, node, &name);
        let allow_schema_ar_ic = !has_splat
            && !has_kw
            && args.is_empty()
            && self.is_plausible_ar_recv(ctx, node);
        self.emit_ic_call(
            ctx,
            recv,
            &name,
            &args,
            has_splat,
            has_kw,
            return_rhs,
            use_typed_ar_ic,
            allow_schema_ar_ic,
        )
    }

    fn try_emit_wave17_pattern(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        let name = cid_str(&node.name());
        let args: Vec<Node<'a>> = node.arguments()?.arguments().iter().collect();
        if args.len() != 1 {
            return None;
        }
        // Pattern 1: `s[i, k] == "lit"[.freeze]` / `s[i, k].to_s == "lit"[.freeze]` (and `!=`)
        if matches!(name, "==" | "!=") {
            if let Some((sn, explicit_freeze)) = crate::sema::unwrap_str_lit(&args[0]) {
                if let Some(recv_node) = node.receiver() {
                    let (slice_call, has_to_s) = if let Some(rc) = recv_node.as_call_node() {
                        let rnm = cid_str(&rc.name());
                        if rnm == "to_s" && rc.arguments().is_none() && rc.block().is_none() && !rc.is_safe_navigation() {
                            if let Some(inner) = rc.receiver().and_then(|x| x.as_call_node()) {
                                (inner, true)
                            } else {
                                return None;
                            }
                        } else {
                            (rc, false)
                        }
                    } else {
                        return None;
                    };
                    if cid_str(&slice_call.name()) == "[]"
                        && slice_call.block().is_none()
                        && !slice_call.is_safe_navigation()
                    {
                        if let (Some(str_recv), Some(sargs)) = (slice_call.receiver(), slice_call.arguments()) {
                            let sv: Vec<Node<'a>> = sargs.arguments().iter().collect();
                            if sv.len() == 2
                                && !sv.iter().any(|x| x.as_splat_node().is_some() || x.as_keyword_hash_node().is_some())
                            {
                                let s_v = self.emit_expr(ctx, &str_recv);
                                let i_v = self.emit_expr(ctx, &sv[0]);
                                let n_v = self.emit_expr(ctx, &sv[1]);
                                let lit = sn.unescaped();
                                let fvar = self.intern_fstr(lit);
                                let neq = name == "!=";
                                let lit_frozen = ctx.frozen_string_literal || explicit_freeze;
                                let expr = format!(
                                    "rubun_str_slice_eq_cstr::<{}, {}, {}>({}, {}, {}, {}.as_ptr(), {} as isize, {})",
                                    has_to_s,
                                    neq,
                                    lit_frozen,
                                    s_v,
                                    i_v,
                                    n_v,
                                    Self::rs_bytes(lit),
                                    lit.len(),
                                    fvar
                                );
                                return Some(self.bind_tmp(ctx, &expr));
                            }
                        }
                    }
                }
            }
        }
        // Pattern 1b (Wave 41-6): `s.encoding ==/!= ::Encoding::BINARY | ::Encoding::UTF_8 | ::Encoding::US_ASCII`
        if matches!(name, "==" | "!=") {
            if let Some(recv_node) = node.receiver() {
                if let Some(rc) = recv_node.as_call_node() {
                    if cid_str(&rc.name()) == "encoding"
                        && rc.arguments().is_none()
                        && rc.block().is_none()
                        && !rc.is_safe_navigation()
                    {
                        if let Some(str_recv) = rc.receiver() {
                            if let Some(cp) = crate::ast_util::resolve_const_path_str(&[], &args[0]) {
                                let target_kind: Option<u8> = match cp.as_str() {
                                    "Encoding::BINARY" | "Encoding::ASCII_8BIT" => Some(0),
                                    "Encoding::UTF_8" => Some(1),
                                    "Encoding::US_ASCII" => Some(2),
                                    _ => None,
                                };
                                if let Some(tk) = target_kind {
                                    let s_v = self.emit_expr(ctx, &str_recv);
                                    let rhs_v = self.emit_expr(ctx, &args[0]);
                                    let neq = name == "!=";
                                    let expr = format!(
                                        "rubun_str_enc_cmp_const::<{}, {}>({}, {})",
                                        neq, tk, s_v, rhs_v
                                    );
                                    return Some(self.bind_tmp(ctx, &expr));
                                }
                            }
                        }
                    }
                }
            }
        }
        // Pattern 2: `out << format("%02x", val)` / `out << sprintf("%02X", val)`
        if name == "<<" {
            if let (Some(recv_node), Some(fc)) = (node.receiver(), args[0].as_call_node()) {
                if fc.receiver().is_none()
                    && fc.block().is_none()
                    && matches!(cid_str(&fc.name()), "format" | "sprintf")
                {
                    if let Some(fargs) = fc.arguments() {
                        let fv: Vec<Node<'a>> = fargs.arguments().iter().collect();
                        if fv.len() == 2 {
                            if let Some(fsn) = fv[0].as_string_node() {
                                let fb = fsn.unescaped();
                                if fb == b"%02x" || fb == b"%02X" {
                                    let out_v = self.emit_expr(ctx, &recv_node);
                                    let byte_v = self.emit_expr(ctx, &fv[1]);
                                    let fvar = self.intern_fstr(fb);
                                    let upper = fb == b"%02X";
                                    let expr = format!(
                                        "rubun_str_lshift_hex2::<{}>({}, {}, {}, {})",
                                        upper, out_v, byte_v, ctx.self_expr, fvar
                                    );
                                    return Some(self.bind_tmp(ctx, &expr));
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn try_emit_wave23_pattern(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        let name = cid_str(&node.name());

        // Wave 49-6: Zero-`Time`/zero-`Date`-alloc `<obj>.<ts_or_date_col>.iso8601(0|3)` / `.xmlschema(0|3)`
        if matches!(name, "iso8601" | "xmlschema") {
            let prec_opt: Option<i32> = match node.arguments() {
                None => Some(0),
                Some(a) => {
                    let av: Vec<Node<'a>> = a.arguments().iter().collect();
                    if av.len() == 1 {
                        av[0].as_integer_node()
                            .and_then(|inod| integer_to_i64(&inod.value()))
                            .and_then(|v| if v == 0 || v == 3 { Some(v as i32) } else { None })
                    } else {
                        None
                    }
                }
            };
            if let Some(prec) = prec_opt {
                if let Some(inner) = node.receiver().and_then(|r| r.as_call_node()) {
                    if inner.arguments().is_none()
                        && inner.block().is_none()
                        && !inner.is_safe_navigation()
                    {
                        let mname = cid_str(&inner.name());
                        if self.sema.ts_or_date_reader_names.contains(mname) {
                            let obj_expr = match inner.receiver() {
                                Some(r) => self.emit_expr(ctx, &r),
                                None => ctx.self_expr.clone(),
                            };
                            let obj_v = self.bind_tmp(ctx, &obj_expr);
                            let mid = self.intern_id(mname);
                            let t = self.next_tmp();
                            let helper = if node.is_safe_navigation() {
                                "rubun_ar_ts_call_iso8601_safe52"
                            } else {
                                "rubun_ar_ts_call_iso8601_49"
                            };
                            let _ = writeln!(
                                ctx.out,
                                "    let {t}: VALUE = {helper}({obj_v}, {mid}, {prec});"
                            );
                            return Some(t);
                        }
                    }
                }
            }
        }

        // Pattern A: `<recv>.in_time_zone(<zone?>).to_date`
        if name == "to_date" && node.arguments().is_none() {
            if let Some(inner) = node.receiver().and_then(|r| r.as_call_node()) {
                if cid_str(&inner.name()) == "in_time_zone"
                    && inner.block().is_none()
                    && !inner.is_safe_navigation()
                {
                    if let Some(inner_recv) = inner.receiver() {
                        let zargs: Vec<Node<'a>> = inner
                            .arguments()
                            .map(|a| a.arguments().iter().collect())
                            .unwrap_or_default();
                        let ok_z = zargs.is_empty()
                            || (zargs.len() == 1
                                && zargs[0].as_splat_node().is_none()
                                && zargs[0].as_keyword_hash_node().is_none());
                        if ok_z {
                            let tr_raw = self.emit_expr(ctx, &inner_recv);
                            let tr = self.bind_tmp(ctx, &tr_raw);
                            let tz = if zargs.len() == 1 {
                                let tz_raw = self.emit_expr(ctx, &zargs[0]);
                                Some(self.bind_tmp(ctx, &tz_raw))
                            } else {
                                None
                            };
                            let tz_expr = tz.as_deref().unwrap_or("QUNDEF");
                            let res = self.next_tmp();
                            let id_itz = self.intern_id("in_time_zone");
                            let id_td = self.intern_id("to_date");
                            let _ = writeln!(
                                ctx.out,
                                "    let mut {res}: VALUE = rubun_aot_in_time_zone_to_date({tr}, {tz_expr});"
                            );
                            let _ = writeln!(ctx.out, "    if {res} == QUNDEF {{");
                            if let Some(tzv) = tz {
                                let _ = writeln!(
                                    ctx.out,
                                    "        let _mid: VALUE = rb_funcallv({tr}, {id_itz}, 1, &{tzv});"
                                );
                            } else {
                                let _ = writeln!(
                                    ctx.out,
                                    "        let _mid: VALUE = rb_funcallv({tr}, {id_itz}, 0, core::ptr::null());"
                                );
                            }
                            let _ = writeln!(
                                ctx.out,
                                "        {res} = rb_funcallv(_mid, {id_td}, 0, core::ptr::null());\n    }}"
                            );
                            return Some(res);
                        }
                    }
                }
            }
        }

        // Pattern B: `l(obj, format: "<numeric>")` / `localize(obj, format: "<numeric>")`
        // and `I18n.l(obj, format: "<numeric>")` / `::I18n.localize(...)`
        if matches!(name, "l" | "localize") {
            let args: Vec<Node<'a>> = node.arguments()?.arguments().iter().collect();
            if args.len() == 2
                && args[0].as_splat_node().is_none()
                && args[0].as_keyword_hash_node().is_none()
            {
                let is_helper = match node.receiver() {
                    None => true,
                    Some(r) => {
                        let is_i18n_const = r
                            .as_constant_read_node()
                            .map_or(false, |cr| cid_str(&cr.name()) == "I18n")
                            || r.as_constant_path_node().map_or(false, |cp| {
                                cp.parent().is_none()
                                    && cp.name().map_or(false, |id| cid_str(&id) == "I18n")
                            });
                        if !is_i18n_const {
                            return None;
                        }
                        false
                    }
                };
                let kh = args[1].as_keyword_hash_node()?;
                if kh.elements().len() != 1 {
                    return None;
                }
                let assoc = kh.elements().first()?.as_assoc_node()?;
                let ksym = assoc.key().as_symbol_node()?;
                if ksym.unescaped() != b"format" {
                    return None;
                }
                let fsn = assoc.value().as_string_node()?;
                let fb = fsn.unescaped();
                if !crate::sema::is_pure_numeric_strftime_bytes(fb) {
                    return None;
                }
                let rcv_raw = match node.receiver() {
                    Some(r) => self.emit_expr(ctx, &r),
                    None => ctx.self_expr.clone(),
                };
                let rcv = self.bind_tmp(ctx, &rcv_raw);
                let obj_raw = self.emit_expr(ctx, &args[0]);
                let obj = self.bind_tmp(ctx, &obj_raw);
                let fstr = self.intern_fstr(fb);
                let mid = self.intern_id(name);
                let id_format = self.intern_id("format");
                let res = self.next_tmp();
                let _ = writeln!(
                    ctx.out,
                    "    let mut {res}: VALUE = rubun_aot_localize_numeric({rcv}, {obj}, {fstr}, {is_helper});"
                );
                let _ = writeln!(ctx.out, "    if {res} == QUNDEF {{");
                let _ = writeln!(ctx.out, "        let _kw: VALUE = rb_hash_new_capa(1);");
                let fmt_fb = if ctx.frozen_string_literal {
                    fstr.clone()
                } else {
                    format!("rb_str_dup({fstr})")
                };
                let _ = writeln!(
                    ctx.out,
                    "        rb_hash_aset(_kw, id2sym({id_format}), {fmt_fb});"
                );
                let _ = writeln!(ctx.out, "        let _av: [VALUE; 2] = [{obj}, _kw];");
                let _ = writeln!(
                    ctx.out,
                    "        {res} = rb_funcallv_kw({rcv}, {mid}, 2, _av.as_ptr(), RB_PASS_KEYWORDS);\n    }}"
                );
                return Some(res);
            }
        }

        None
    }

    fn bind_tmp(&mut self, ctx: &mut Ctx, expr: &str) -> String {
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {}: VALUE = {};", t, expr);
        t
    }

    fn try_emit_builtin_call(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        recv: &str,
        name: &str,
        args: &[Node<'a>],
    ) -> Option<String> {
        match args.len() {
            0 => {
                let expr = match name {
                    "!" => format!("(if rtest({}) {{ QFALSE }} else {{ QTRUE }})", recv),
                    "nil?" => format!("rubun_nil_p({})", recv),
                    "zero?" => format!("rubun_zero_p({})", recv),
                    "empty?" => format!("rubun_empty_p({})", recv),
                    "any?" => format!("rubun_any0({})", recv),
                    "blank?" => format!("rubun_blank_p({})", recv),
                    "present?" => format!("rubun_present_p({})", recv),
                    "presence" => format!("rubun_presence({})", recv),
                    "class" => format!("rubun_obj_class({})", recv),
                    "name" => {
                        if self.schema_columns.contains("name")
                            && (self.is_typed_ar_column_call(ctx, node, "name")
                                || self.is_plausible_ar_recv(ctx, node))
                        {
                            let mid = self.intern_id("name");
                            let ic = self.next_ic();
                            let t = self.next_tmp();
                            let _ = writeln!(ctx.out, "    static mut {}: RubunArIC = RubunArIC::new();", ic);
                            let _ = writeln!(
                                ctx.out,
                                "    let {}: VALUE = if symbol_p({}) {{ rb_sym2str({}) }} else {{ rubun_ar_ic_call(core::ptr::addr_of_mut!({}), {}, {}) }};",
                                t, recv, recv, ic, recv, mid
                            );
                            return Some(t);
                        }
                        format!("rubun_sym_name({})", recv)
                    }
                    "keys" => format!("rubun_hash_keys0({})", recv),
                    "values" => format!("rubun_hash_values0({})", recv),
                    "length" => format!("rubun_length({})", recv),
                    "size" => format!("rubun_size({})", recv),
                    "bytesize" => format!("rubun_bytesize({})", recv),
                    "to_s" => format!("rubun_to_s({})", recv),
                    "to_i" => format!("rubun_to_i({})", recv),
                    "to_sym" => format!("rubun_to_sym({})", recv),
                    "to_h" => format!("rubun_to_h0({})", recv),
                    "to_set" => format!("rubun_ary_to_set65({})", recv),
                    "dup" => format!("rubun_str_dup({})", recv),
                    "freeze" => format!("rubun_str_freeze({})", recv),
                    "frozen?" => format!("rubun_frozen_p({})", recv),
                    "downcase" => format!("rubun_str_downcase({})", recv),
                    "upcase" => format!("rubun_str_upcase({})", recv),
                    "b" => format!("rubun_str_b({})", recv),
                    "ascii_only?" => format!("rubun_str_ascii_only_p({})", recv),
                    "strip" => format!("rubun_str_strip({})", recv),
                    "first" => format!("rubun_ary_first({})", recv),
                    "last" => format!("rubun_ary_last({})", recv),
                    "pop" => format!("rubun_ary_pop0({})", recv),
                    "shift" => format!("rubun_ary_shift0({})", recv),
                    "uniq" => format!("rubun_ary_uniq0({})", recv),
                    "clear" => format!("rubun_clear0({})", recv),
                    "current" => format!("rubun_thread_current({})", recv),
                    "-@" => format!("rubun_uminus({})", recv),
                    "+@" => {
                        if let Some(s) = node.receiver().and_then(|r| r.as_string_node()) {
                            let fvar = self.intern_fstr(s.unescaped());
                            format!("rb_str_dup({})", fvar)
                        } else {
                            format!("rubun_str_dup({})", recv)
                        }
                    }
                    _ => return None,
                };
                Some(self.bind_tmp(ctx, &expr))
            }
            1 => {
                let a0_node = &args[0];
                if let Some((sn, explicit_freeze)) = crate::sema::unwrap_str_lit(a0_node) {
                    let lit = sn.unescaped();
                    let lit_frozen = ctx.frozen_string_literal || explicit_freeze;
                    match name {
                        "[]" if !lit_frozen => {
                            let key = self.intern_fstr(lit);
                            return Some(self.bind_tmp(ctx, &format!("rubun_aref_mutable_literal({recv}, {key})")));
                        }
                        "<<" | "==" | "!=" | "start_with?" | "end_with?" | "include?" => {
                            let fvar = self.intern_fstr(lit);
                            let fn_nm = match name {
                                "<<" => "rubun_lshift_cstr",
                                "==" => "rubun_str_eq_cstr",
                                "!=" => "rubun_str_neq_cstr",
                                "start_with?" => "rubun_str_start_with_cstr",
                                "end_with?" => "rubun_str_end_with_cstr",
                                _ => "rubun_str_include_cstr",
                            };
                            let expr = format!(
                                "{}::<{}>({}, {}.as_ptr(), {} as isize, {})",
                                fn_nm,
                                lit_frozen,
                                recv,
                                Self::rs_bytes(lit),
                                lit.len(),
                                fvar
                            );
                            return Some(self.bind_tmp(ctx, &expr));
                        }
                        _ => {}
                    }
                }
                if let Some(kind) = match name {
                    "[]" => Some(0u8),
                    "key?" => Some(1u8),
                    "has_key?" => Some(2u8),
                    "include?" => Some(3u8),
                    "member?" => Some(4u8),
                    _ => None,
                } {
                    if let Some(an) = a0_node.as_array_node() {
                        let elems: Vec<Node<'a>> = an.elements().iter().collect();
                        if elems.len() == 2
                            && elems[0].as_splat_node().is_none()
                            && elems[1].as_splat_node().is_none()
                        {
                            let av = self.emit_expr(ctx, &elems[0]);
                            let bv = self.emit_expr(ctx, &elems[1]);
                            return Some(self.bind_tmp(
                                ctx,
                                &format!("rubun_pair_read_lookup62({recv}, {av}, {bv}, {kind})"),
                            ));
                        }
                        if elems.len() == 3
                            && elems[0].as_splat_node().is_none()
                            && elems[1].as_splat_node().is_none()
                            && elems[2].as_splat_node().is_none()
                        {
                            let av = self.emit_expr(ctx, &elems[0]);
                            let bv = self.emit_expr(ctx, &elems[1]);
                            let cv = self.emit_expr(ctx, &elems[2]);
                            return Some(self.bind_tmp(
                                ctx,
                                &format!("rubun_triple_read_lookup63({recv}, {av}, {bv}, {cv}, {kind})"),
                            ));
                        }
                    }
                }
                if name == "match?" {
                    if let Some(res) = self.try_emit_wave62_dyn_re_arg_match_p(ctx, recv, a0_node) {
                        return Some(res);
                    }
                    if let Some(re) = a0_node.as_regular_expression_node() {
                        if !re.is_extended() {
                            let pat = re.unescaped();
                            let mut lit_bytes: Vec<u8> = Vec::with_capacity(pat.len());
                            let mut ok = !pat.is_empty();
                            let mut idx = 0usize;
                            while idx < pat.len() {
                                let b = pat[idx];
                                if b == b'\\' {
                                    idx += 1;
                                    if idx >= pat.len() {
                                        ok = false;
                                        break;
                                    }
                                    let nb = pat[idx];
                                    if matches!(
                                        nb,
                                        b'.' | b'/' | b'-' | b'_' | b':' | b'\\' | b'@'
                                            | b'+' | b'?' | b'*' | b'(' | b')' | b'[' | b']'
                                            | b'{' | b'}' | b'^' | b'$' | b'|'
                                    ) {
                                        lit_bytes.push(nb);
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                } else if (0x20..=0x7E).contains(&b)
                                    && !matches!(
                                        b,
                                        b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')'
                                            | b'[' | b']' | b'{' | b'}' | b'|'
                                    )
                                {
                                    lit_bytes.push(b);
                                } else {
                                    ok = false;
                                    break;
                                }
                                idx += 1;
                            }
                            if ok && !lit_bytes.is_empty() && lit_bytes.len() <= 64 {
                                let ci = re.is_ignore_case();
                                if ci {
                                    for b in &mut lit_bytes {
                                        *b = b.to_ascii_lowercase();
                                    }
                                }
                                let has_fold = ci && {
                                    let n = lit_bytes.len();
                                    let mut hf = false;
                                    for j in 0..n {
                                        let b = lit_bytes[j];
                                        if b == b'k' || b == b's' {
                                            hf = true;
                                            break;
                                        }
                                        if j + 1 < n {
                                            let b2 = lit_bytes[j + 1];
                                            if (b == b'f' && (b2 == b'f' || b2 == b'i' || b2 == b'l'))
                                                || (b == b's' && b2 == b't')
                                            {
                                                hf = true;
                                                break;
                                            }
                                        }
                                    }
                                    hf
                                };
                                let re_v = self.emit_expr(ctx, a0_node);
                                let expr = format!(
                                    "rubun_str_match_p_lit::<{}, {}>({}, {}.as_ptr(), {}, {})",
                                    ci,
                                    has_fold,
                                    recv,
                                    Self::rs_bytes(&lit_bytes),
                                    lit_bytes.len(),
                                    re_v
                                );
                                return Some(self.bind_tmp(ctx, &expr));
                            }
                        }
                    }
                    let a0 = self.emit_expr(ctx, a0_node);
                    return Some(self.bind_tmp(ctx, &format!("rubun_reg_match_p_60({}, {})", recv, a0)));
                }
                if let Some(fn_nm) = builtin_1arg_fn(name) {
                    let a0 = self.emit_expr(ctx, a0_node);
                    return Some(self.bind_tmp(ctx, &format!("{}({}, {})", fn_nm, recv, a0)));
                }
                if name == "getbyte" {
                    let a0 = self.emit_expr(ctx, a0_node);
                    return Some(self.bind_tmp(ctx, &format!("rubun_str_getbyte({}, {})", recv, a0)));
                }
                if name == "casecmp" {
                    let a0 = self.emit_expr(ctx, a0_node);
                    return Some(self.bind_tmp(ctx, &format!("rubun_str_casecmp({}, {})", recv, a0)));
                }
                if name == "casecmp?" {
                    let a0 = self.emit_expr(ctx, a0_node);
                    return Some(self.bind_tmp(ctx, &format!("rubun_str_casecmp_p({}, {})", recv, a0)));
                }
                if name == "equal?" {
                    let a0 = self.emit_expr(ctx, a0_node);
                    return Some(self.bind_tmp(ctx, &format!("(if {} == {} {{ QTRUE }} else {{ QFALSE }})", recv, a0)));
                }
                if name == "respond_to?" {
                    if let Some(sym) = a0_node.as_symbol_node() {
                        let mid = self.intern_id(&bytes_string(sym.unescaped()));
                        return Some(self.bind_tmp(ctx, &format!("rubun_respond_to_id({}, {}, id2sym({}))", recv, mid, mid)));
                    }
                }
                None
            }
            2 => {
                if name == "[]" {
                    let a0 = self.emit_expr(ctx, &args[0]);
                    let a1 = self.emit_expr(ctx, &args[1]);
                    return Some(self.bind_tmp(ctx, &format!("rubun_aref2({}, {}, {})", recv, a0, a1)));
                }
                if name == "[]=" {
                    let k = self.emit_expr(ctx, &args[0]);
                    let v = self.emit_expr(ctx, &args[1]);
                    return Some(self.bind_tmp(ctx, &format!("rubun_aset1({}, {}, {})", recv, k, v)));
                }
                if name == "setbyte" {
                    let a0 = self.emit_expr(ctx, &args[0]);
                    let a1 = self.emit_expr(ctx, &args[1]);
                    return Some(self.bind_tmp(ctx, &format!("rubun_str_setbyte({}, {}, {})", recv, a0, a1)));
                }
                if name == "fetch" {
                    let k = self.emit_expr(ctx, &args[0]);
                    let d = self.emit_expr(ctx, &args[1]);
                    return Some(self.bind_tmp(ctx, &format!("rubun_hash_fetch2({}, {}, {})", recv, k, d)));
                }
                if name == "tr" {
                    if let (Some((f_sn, _)), Some((t_sn, _))) = (
                        crate::sema::unwrap_str_lit(&args[0]),
                        crate::sema::unwrap_str_lit(&args[1]),
                    ) {
                        let fb = f_sn.unescaped();
                        let tb = t_sn.unescaped();
                        let simple_tr_spec = |b: &[u8], unique: bool| -> bool {
                            if b.is_empty() || b.len() > 4 {
                                return false;
                            }
                            if !b.iter().all(|&c| c < 0x80 && c != b'\\') {
                                return false;
                            }
                            // '-' is literal only at index 0 or last index; interior '-' is a range
                            for (idx, &c) in b.iter().enumerate() {
                                if c == b'-' && idx > 0 && idx + 1 < b.len() {
                                    return false;
                                }
                                if unique && b[idx + 1..].contains(&c) {
                                    return false;
                                }
                            }
                            true
                        };
                        if simple_tr_spec(fb, true)
                            && fb[0] != b'^'
                            && simple_tr_spec(tb, false)
                            && (tb.len() == fb.len() || tb.len() == 1)
                        {
                            let fvar = self.intern_fstr(fb);
                            let tvar = self.intern_fstr(tb);
                            let frozen_lits = if ctx.frozen_string_literal { 1u8 } else { 0u8 };
                            return Some(self.bind_tmp(
                                ctx,
                                &format!(
                                    "rubun_str_tr_ascii65({}, {}.as_ptr(), {}, {}.as_ptr(), {}, {}, {}, {})",
                                    recv,
                                    Self::rs_bytes(fb),
                                    fb.len(),
                                    Self::rs_bytes(tb),
                                    tb.len(),
                                    fvar,
                                    tvar,
                                    frozen_lits
                                ),
                            ));
                        }
                    }
                }
                if name == "slice" {
                    let k0 = self.emit_expr(ctx, &args[0]);
                    let k1 = self.emit_expr(ctx, &args[1]);
                    let av = self.next_tmp();
                    let res = self.next_tmp();
                    let id_sl = self.intern_id("slice");
                    let _ = writeln!(ctx.out, "    let {av}: [VALUE; 2] = [{k0}, {k1}];");
                    let _ = writeln!(ctx.out, "    let mut {res}: VALUE = rubun_hash_slice50({recv}, {av}.as_ptr(), 2);");
                    let _ = writeln!(ctx.out, "    if {res} == QUNDEF {{ {res} = rb_funcallv({recv}, {id_sl}, 2, {av}.as_ptr()); }}");
                    return Some(res);
                }
                None
            }
            3..=8 if name == "slice" => {
                let mut kvals = Vec::with_capacity(args.len());
                for a in args {
                    kvals.push(self.emit_expr(ctx, a));
                }
                let n = kvals.len();
                let av = self.next_tmp();
                let res = self.next_tmp();
                let id_sl = self.intern_id("slice");
                let _ = writeln!(ctx.out, "    let {av}: [VALUE; {n}] = [{}];", kvals.join(", "));
                let _ = writeln!(ctx.out, "    let mut {res}: VALUE = rubun_hash_slice50({recv}, {av}.as_ptr(), {n});");
                let _ = writeln!(ctx.out, "    if {res} == QUNDEF {{ {res} = rb_funcallv({recv}, {id_sl}, {n}, {av}.as_ptr()); }}");
                Some(res)
            }
            _ => None,
        }
    }

    fn emit_binary_op(&mut self, ctx: &mut Ctx, op: &str, lhs: &str, rhs: &str) -> String {
        match op {
            "+" => format!("rubun_add({}, {})", lhs, rhs),
            "-" => format!("rubun_sub({}, {})", lhs, rhs),
            "*" => format!("rubun_mul({}, {})", lhs, rhs),
            "/" => format!("rubun_div({}, {})", lhs, rhs),
            "%" => format!("rubun_mod({}, {})", lhs, rhs),
            "<<" => format!("rubun_lshift({}, {})", lhs, rhs),
            ">>" => format!("rubun_rshift({}, {})", lhs, rhs),
            "&" => format!("rubun_band({}, {})", lhs, rhs),
            "|" => format!("rubun_bor({}, {})", lhs, rhs),
            "^" => format!("rubun_bxor({}, {})", lhs, rhs),
            _ => {
                let t = self.next_tmp();
                let id = self.intern_id(op);
                let _ = writeln!(ctx.out, "    let _rhs_{}: VALUE = {};", t, rhs);
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = rb_funcallv({}, {}, 1, &_rhs_{});",
                    t, lhs, id, t
                );
                t
            }
        }
    }

    fn infer_expr_type(&self, ctx: &Ctx, node: &Node<'a>) -> Option<TypeRef> {
        self.infer_expr_type_inner(ctx, node, 0)
    }

    fn infer_expr_type_inner(&self, ctx: &Ctx, node: &Node<'a>, depth: u8) -> Option<TypeRef> {
        let hints = self.type_hints?;
        if depth > 8 {
            return None;
        }
        if let Some(pn) = node.as_parentheses_node() {
            if let Some(stmts) = pn.body().and_then(|b| b.as_statements_node()) {
                let mut iter = stmts.body().iter();
                if let (Some(first), None) = (iter.next(), iter.next()) {
                    return self.infer_expr_type_inner(ctx, &first, depth + 1);
                }
            }
            return None;
        }
        if let Some(orn) = node.as_or_node() {
            if let Some(lty) = self.infer_expr_type_inner(ctx, &orn.left(), depth + 1) {
                return Some(lty);
            }
            return self.infer_expr_type_inner(ctx, &orn.right(), depth + 1);
        }
        if node.as_integer_node().is_some() {
            return Some(TypeRef::Integer);
        }
        if node.as_float_node().is_some() {
            return Some(TypeRef::Float);
        }
        if node.as_string_node().is_some() || node.as_interpolated_string_node().is_some() {
            return Some(TypeRef::String);
        }
        if node.as_true_node().is_some() || node.as_false_node().is_some() {
            return Some(TypeRef::Bool);
        }
        if node.as_nil_node().is_some() {
            return Some(TypeRef::Nil);
        }
        if node.as_symbol_node().is_some() {
            return Some(TypeRef::Symbol);
        }
        if node.as_self_node().is_some() {
            return self
                .method_info(ctx)
                .filter(|mi| !mi.is_singleton && !mi.owner_path.is_empty())
                .map(|mi| TypeRef::Class(mi.owner_path.clone()));
        }
        if let Some(lv) = node.as_local_variable_read_node() {
            return ctx.var_types.get(cid_str(&lv.name())).cloned();
        }
        if let Some(iv) = node.as_instance_variable_read_node() {
            let iv_nm = cid_str(&iv.name());
            if ctx.in_erb {
                return ctx
                    .erb_rel_path
                    .as_deref()
                    .and_then(|p| hints.lookup_erb(p))
                    .and_then(|e| e.ivars.get(iv_nm))
                    .cloned();
            }
            return self
                .method_info(ctx)
                .filter(|mi| !mi.owner_path.is_empty())
                .and_then(|mi| hints.lookup_ivar(&mi.owner_path, iv_nm))
                .cloned();
        }
        if let Some(cn) = node.as_call_node() {
            if cn.block().is_some() {
                return None;
            }
            let nm = cid_str(&cn.name());
            let argc = cn.arguments().map(|a| a.arguments().len()).unwrap_or(0);
            if ctx.in_erb && cn.receiver().is_none() && argc == 0 {
                if let Some(ty) = ctx.var_types.get(nm) {
                    return Some(ty.clone());
                }
            }
            if let Some(rn) = cn.receiver() {
                if Self::static_const_path(&rn) {
                    let cpath = resolve_const_path_str(
                        ctx.nesting_names.last().map(std::slice::from_ref).unwrap_or_default(),
                        &rn,
                    );
                    if nm == "new" {
                        if let Some(cp) = cpath.or_else(|| resolve_const_path_str(&[], &rn)) {
                            return Some(TypeRef::Class(cp));
                        }
                        return None;
                    }
                    if let Some(ref cp) = cpath {
                        if let Some(ret) = hints.resolve_call_return(cp, true, nm, argc) {
                            return Some(ret);
                        }
                    }
                    if !ctx.nesting_names.is_empty() {
                        if let Some(bare) = resolve_const_path_str(&[], &rn) {
                            if let Some(ret) = hints.resolve_call_return(&bare, true, nm, argc) {
                                return Some(ret);
                            }
                        }
                    }
                    return None;
                }
                if let Some(rty) = self.infer_expr_type_inner(ctx, &rn, depth + 1) {
                    if nm == "[]" && argc == 1 {
                        if let Some(vty) = rty.hash_value_type() {
                            return Some(vty);
                        }
                        if let Some(ety) = rty.iter_element_type() {
                            return Some(ety);
                        }
                    }
                    if matches!(nm, "first" | "last") && argc == 0 {
                        if let Some(ety) = rty.iter_element_type() {
                            return Some(ety);
                        }
                    }
                    if nm == "to_s" && argc == 0 {
                        return Some(TypeRef::String);
                    }
                    if nm == "to_i" && argc == 0 {
                        return Some(TypeRef::Integer);
                    }
                    if let Some(cls) = rty.concrete_class() {
                        return hints.resolve_call_return(cls, false, nm, argc);
                    }
                }
                return None;
            }
            if !ctx.in_erb {
                if let Some(mi) = self.method_info(ctx) {
                    if !mi.owner_path.is_empty() {
                        return hints.resolve_call_return(&mi.owner_path, mi.is_singleton, nm, argc);
                    }
                }
            }
        }
        None
    }

    fn is_typed_ar_column_call(&self, ctx: &Ctx, node: &CallNode<'a>, name: &str) -> bool {
        let Some(hints) = self.type_hints else {
            return false;
        };
        if name.ends_with('!') || name.ends_with('=') {
            return false;
        }
        if let Some(rn) = node.receiver() {
            if let Some(rty) = self.infer_expr_type(ctx, &rn) {
                if let Some(cls) = rty.concrete_class() {
                    return hints.lookup_ar_column(cls, name).is_some();
                }
            }
            return false;
        }
        if let Some(mi) = self.method_info(ctx) {
            if !mi.is_singleton && !mi.owner_path.is_empty() {
                return hints.lookup_ar_column(&mi.owner_path, name).is_some();
            }
        }
        false
    }

    /// Wave 36: Zero-Hash `SomeData.new(k1: v1, ...)` positional rewrite with inline cache.
    fn try_emit_wave36_data_new_kw(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        if !crate::sema::is_wave36_data_new_kw(node) {
            return None;
        }
        let recv_node = node.receiver()?;
        let kh = node.arguments()?.arguments().first()?.as_keyword_hash_node()?;
        let elems: Vec<Node<'a>> = kh.elements().iter().collect();
        let n = elems.len();
        let recv_v = self.emit_expr(ctx, &recv_node);
        let mut kids = Vec::with_capacity(n);
        let mut vals = Vec::with_capacity(n);
        for e in &elems {
            let assoc = e.as_assoc_node()?;
            let sym = assoc.key().as_symbol_node()?;
            let s = bytes_string(sym.unescaped());
            kids.push(self.intern_id(&s));
            vals.push(self.emit_expr(ctx, &assoc.value()));
        }
        let cvar = self.next_tmp();
        let kvar = self.next_tmp();
        let vvar = self.next_tmp();
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    static mut {cvar}: RubunDataKwCache = RubunDataKwCache::new();");
        let _ = writeln!(ctx.out, "    let {kvar}: [ID; {n}] = [{}];", kids.join(", "));
        let _ = writeln!(ctx.out, "    let {vvar}: [VALUE; {n}] = [{}];", vals.join(", "));
        let _ = writeln!(
            ctx.out,
            "    let {t}: VALUE = rubun_data_new_kw(core::ptr::addr_of_mut!({cvar}), {recv_v}, {kvar}.as_ptr(), {vvar}.as_ptr(), {n});"
        );
        Some(t)
    }

    /// Wave 44-1: Sound anchor-miss prefilter for `str.to_enum(:scan, pat).<map|collect|filter_map|flat_map|select|reject|to_a|each>`.
    /// When the frozen Regexp's guaranteed ASCII anchor is absent from `str`, sets `$~ = nil` and returns
    /// `[]` (or `str` for `.each`) without allocating an `Enumerator` or invoking Onigmo.
    /// On anchor hit (or any non-standard receiver/pattern/monkey-patch), evaluates `s.to_enum(:scan, p)`
    /// and invokes the outer call natively so CRuby `$~` (`Regexp.last_match`) is 100% preserved!
    fn try_emit_wave44_to_enum_scan_prefilter(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        let (outer_kind, is_enum_for, expect_block, returns_self) =
            crate::sema::is_wave44_to_enum_scan_chain(node)?;
        let inner = node.receiver()?.as_call_node()?;
        let inner_name = cid_str(&inner.name());
        let str_node = inner.receiver()?;
        let inner_args: Vec<Node<'a>> = inner.arguments()?.arguments().iter().collect();

        let s_v = self.emit_expr(ctx, &str_node);
        let p_v = self.emit_expr(ctx, &inner_args[1]);
        let flags = (outer_kind << 1) | is_enum_for;
        let id_te = self.intern_id(inner_name);
        let id_scan = self.intern_id("scan");
        let t = self.next_tmp();
        let ev = self.next_tmp();
        let av = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {t}: VALUE = QNIL;");
        let _ = writeln!(
            ctx.out,
            "    if rubun_str_scan_anchor_miss44({s_v}, {p_v}, {flags}) != 0 {{"
        );
        if returns_self {
            let _ = writeln!(ctx.out, "        {t} = {s_v};");
        } else {
            let _ = writeln!(ctx.out, "        {t} = rb_ary_new();");
        }
        let _ = writeln!(ctx.out, "    }} else {{");
        let _ = writeln!(ctx.out, "        let {av}: [VALUE; 2] = [id2sym({id_scan}), {p_v}];");
        let _ = writeln!(
            ctx.out,
            "        let {ev}: VALUE = rb_funcallv({s_v}, {id_te}, 2, {av}.as_ptr());"
        );
        let fallback_res = if expect_block {
            self.emit_general_block_call_with_recv(ctx, node, &ev, None)
        } else {
            self.emit_call_with_recv(ctx, node, &ev)
        };
        let _ = writeln!(ctx.out, "        {t} = {fallback_res};");
        let _ = writeln!(ctx.out, "    }}");
        Some(t)
    }

    /// Wave 36: `str.scan(re)` without `$~` MatchData allocation when enclosing method never reads backref.
    fn try_emit_wave36_str_scan_nobackref(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        if !crate::sema::is_wave36_str_scan_call(node) {
            return None;
        }
        let reads_backref = self.method_info(ctx).map_or(true, |mi| mi.reads_backref);
        if reads_backref {
            return None;
        }
        let recv_node = node.receiver()?;
        let pat_node = node.arguments()?.arguments().first()?;
        let recv_v = self.emit_expr(ctx, &recv_node);
        let pat_v = self.emit_expr(ctx, &pat_node);
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {t}: VALUE = rubun_str_scan_nobackref({recv_v}, {pat_v});");
        Some(t)
    }

    /// Wave 37: Direct inline `ActiveSupport.blank?(x)` / `ActiveSupport.present?(x)` / `ActiveSupport.presence(x)`
    /// (guarded at runtime by exact `ActiveSupport` module pointer + hook epoch).
    fn emit_inline_local_lambda_invoke(
        &mut self,
        ctx: &mut Ctx,
        params: &[String],
        own_locals: &[String],
        lam_body: Option<&Node<'a>>,
        arg_vals: &[String],
    ) -> String {
        let lam_id = self.next_tmp();
        let lbl = format!("'__lam_{}", lam_id);
        let res = self.next_tmp();
        let mut new_rename = ctx.local_rename.clone();
        let _ = writeln!(ctx.out, "    let {res}: VALUE = {lbl}: {{");
        for (p, av) in params.iter().zip(arg_vals.iter()) {
            let rn = format!("__l_{}_{}", lam_id, Self::rs_ident(p));
            let _ = writeln!(ctx.out, "        let mut {rn}: VALUE = {av};");
            new_rename.insert(p.clone(), rn);
        }
        for ol in own_locals {
            let rn = format!("__l_{}_{}", lam_id, Self::rs_ident(ol));
            let _ = writeln!(ctx.out, "        let mut {rn}: VALUE = QNIL;");
            new_rename.insert(ol.clone(), rn);
        }
        let saved_rename = std::mem::replace(&mut ctx.local_rename, new_rename);
        let saved_ret_lbl = ctx
            .inline_lambda_ret_label
            .replace((lbl.clone(), ctx.loop_stack.len()));
        let saved_in_lam = ctx.in_lambda;
        ctx.in_lambda = true;
        let body_val = match lam_body {
            Some(b) => self.emit_expr(ctx, b),
            None => "QNIL".to_string(),
        };
        ctx.in_lambda = saved_in_lam;
        ctx.inline_lambda_ret_label = saved_ret_lbl;
        ctx.local_rename = saved_rename;
        let _ = writeln!(ctx.out, "        {body_val}\n    }};");
        res
    }

    fn try_emit_wave61_inline_local_lambda(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
    ) -> Option<String> {
        let cname = cid_str(&node.name());
        let midx = ctx.method_idx?;
        let sema_methods = &self.sema.methods;
        // Case A: `f.call(a1, ..., ak)`
        if cname == "call" && node.block().is_none() {
            if let Some(lvr) = node.receiver().and_then(|r| r.as_local_variable_read_node()) {
                let nm = cid_str(&lvr.name());
                if let Some(il) = sema_methods[midx].inline_local_lambdas.get(nm) {
                    let args_vec: Vec<Node<'a>> = node
                        .arguments()
                        .map(|a| a.arguments().iter().collect())
                        .unwrap_or_default();
                    if args_vec.len() == il.params.len()
                        && !args_vec.iter().any(|a| {
                            a.as_splat_node().is_some() || a.as_keyword_hash_node().is_some()
                        })
                    {
                        let mut arg_vals = Vec::with_capacity(args_vec.len());
                        for a in &args_vec {
                            let av = self.emit_expr(ctx, a);
                            arg_vals.push(self.bind_tmp(ctx, &av));
                        }
                        return Some(self.emit_inline_local_lambda_invoke(
                            ctx,
                            &il.params,
                            &il.own_locals,
                            il.body.as_ref(),
                            &arg_vals,
                        ));
                    }
                }
            }
        }

        // Case B: `recv.<iter>(&f)` where `<iter>` is a 1-arg array iterator (top-level only)
        if !ctx.in_cold_fallback
            && node.arguments().is_none()
            && matches!(
                cname,
                "map" | "collect" | "select" | "filter" | "reject" | "each"
                    | "any?" | "all?" | "none?" | "count" | "filter_map" | "flat_map"
            )
        {
            if let Some(ba) = node.block().and_then(|b| b.as_block_argument_node()) {
                if let Some(lvr) = ba.expression().and_then(|e| e.as_local_variable_read_node()) {
                    let nm = cid_str(&lvr.name());
                    if let Some(il) = sema_methods[midx]
                        .inline_local_lambdas
                        .get(nm)
                        .filter(|il| il.params.len() == 1 && il.is_block_pass_safe)
                    {
                        let recv_node = node.receiver()?;
                        let rv = self.emit_expr(ctx, &recv_node);
                        let rtmp = self.bind_tmp(ctx, &rv);
                        let res = self.next_tmp();
                        let i_v = self.next_tmp();
                        let n_v = self.next_tmp();
                        let el_v = self.next_tmp();
                        let mid = self.intern_id(cname);
                        let _ = writeln!(ctx.out, "    let mut {res}: VALUE = QNIL;");
                        let _ = writeln!(
                            ctx.out,
                            "    if exact_ary_p({rtmp}) && rubun_enum_chain_stock_ok60({mid}, 0) != 0 {{"
                        );
                        let _ = writeln!(ctx.out, "        let {n_v}: isize = rarray_len({rtmp});");
                        match cname {
                            "map" | "collect" => {
                                let _ = writeln!(ctx.out, "        {res} = rb_ary_new_capa({n_v} as c_long);");
                            }
                            "select" | "filter" | "reject" | "filter_map" | "flat_map" => {
                                let _ = writeln!(ctx.out, "        {res} = rb_ary_new();");
                            }
                            "each" => {
                                let _ = writeln!(ctx.out, "        {res} = {rtmp};");
                            }
                            "any?" => {
                                let _ = writeln!(ctx.out, "        {res} = QFALSE;");
                            }
                            "all?" | "none?" => {
                                let _ = writeln!(ctx.out, "        {res} = QTRUE;");
                            }
                            "count" => {
                                let _ = writeln!(ctx.out, "        let mut __cnt_{res}: i64 = 0;");
                            }
                            _ => {}
                        }
                        let _ = writeln!(ctx.out, "        let mut {i_v}: isize = 0;");
                        let _ = writeln!(ctx.out, "        while {i_v} < rarray_len({rtmp}) {{");
                        let _ = writeln!(ctx.out, "            let {el_v}: VALUE = rarray_aref({rtmp}, {i_v});");
                        let ev = self.emit_inline_local_lambda_invoke(
                            ctx,
                            &il.params,
                            &il.own_locals,
                            il.body.as_ref(),
                            &[el_v.clone()],
                        );
                        match cname {
                            "map" | "collect" => {
                                let _ = writeln!(ctx.out, "            rb_ary_push({res}, {ev});");
                            }
                            "select" | "filter" => {
                                let _ = writeln!(ctx.out, "            if rtest({ev}) {{ rb_ary_push({res}, {el_v}); }}");
                            }
                            "reject" => {
                                let _ = writeln!(ctx.out, "            if !rtest({ev}) {{ rb_ary_push({res}, {el_v}); }}");
                            }
                            "filter_map" => {
                                let _ = writeln!(ctx.out, "            if rtest({ev}) {{ rb_ary_push({res}, {ev}); }}");
                            }
                            "flat_map" => {
                                let _ = writeln!(
                                    ctx.out,
                                    "            let __fa = rb_check_array_type({ev}); if !nil_p(__fa) {{ rb_ary_concat({res}, __fa); }} else {{ rb_ary_push({res}, {ev}); }}"
                                );
                            }
                            "each" => {
                                let _ = writeln!(ctx.out, "            let _ = {ev};");
                            }
                            "any?" => {
                                let _ = writeln!(ctx.out, "            if rtest({ev}) {{ {res} = QTRUE; break; }}");
                            }
                            "all?" => {
                                let _ = writeln!(ctx.out, "            if !rtest({ev}) {{ {res} = QFALSE; break; }}");
                            }
                            "none?" => {
                                let _ = writeln!(ctx.out, "            if rtest({ev}) {{ {res} = QFALSE; break; }}");
                            }
                            "count" => {
                                let _ = writeln!(ctx.out, "            if rtest({ev}) {{ __cnt_{res} += 1; }}");
                            }
                            _ => {}
                        }
                        let _ = writeln!(ctx.out, "            {i_v} += 1;");
                        let _ = writeln!(ctx.out, "        }}");
                        if cname == "count" {
                            let _ = writeln!(ctx.out, "        {res} = long2fix(__cnt_{res});");
                        }
                        let _ = writeln!(ctx.out, "    }} else {{");
                        let prev_cold = ctx.in_cold_fallback;
                        ctx.in_cold_fallback = true;
                        let cold_proc = self.emit_expr(ctx, &il.rhs_node);
                        ctx.in_cold_fallback = prev_cold;
                        let _ = writeln!(
                            ctx.out,
                            "        {res} = rb_funcall_with_block_kw({rtmp}, {mid}, 0, core::ptr::null(), {cold_proc}, RB_NO_KEYWORDS);"
                        );
                        let _ = writeln!(ctx.out, "    }}");
                        return Some(res);
                    }
                }
            }
        }
        None
    }

    fn try_emit_wave61_squish_truncate(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
    ) -> Option<String> {
        if cid_str(&node.name()) != "truncate" {
            return None;
        }
        let args: Vec<Node<'a>> = node.arguments()?.arguments().iter().collect();
        if args
            .iter()
            .any(|a| a.as_splat_node().is_some() || a.as_keyword_hash_node().is_some())
        {
            return None;
        }
        // Form 1: `expr.squish.truncate(limit)` or `expr.tr("\0", " ").squish.truncate(limit)`
        if args.len() == 1 {
            let sq_call = node.receiver()?.as_call_node()?;
            if cid_str(&sq_call.name()) == "squish"
                && sq_call.arguments().is_none()
                && sq_call.block().is_none()
                && !sq_call.is_safe_navigation()
            {
                let sq_recv = sq_call.receiver()?;
                let (src_node, tr_nul) = if let Some(tr_c) = sq_recv.as_call_node() {
                    if cid_str(&tr_c.name()) == "tr"
                        && tr_c.block().is_none()
                        && !tr_c.is_safe_navigation()
                    {
                        if let Some(tr_args) = tr_c.arguments() {
                            let tv: Vec<Node<'a>> = tr_args.arguments().iter().collect();
                            if tv.len() == 2 {
                                let a0 = crate::sema::unwrap_str_lit(&tv[0])
                                    .map_or(false, |(s, _)| s.unescaped() == b"\0");
                                let a1 = crate::sema::unwrap_str_lit(&tv[1])
                                    .map_or(false, |(s, _)| s.unescaped() == b" ");
                                if a0 && a1 {
                                    (tr_c.receiver()?, true)
                                } else {
                                    (sq_recv, false)
                                }
                            } else {
                                (sq_recv, false)
                            }
                        } else {
                            (sq_recv, false)
                        }
                    } else {
                        (sq_recv, false)
                    }
                } else {
                    (sq_recv, false)
                };
                let sv = self.emit_expr(ctx, &src_node);
                let lv = self.emit_expr(ctx, &args[0]);
                let mode = if tr_nul { 1u8 } else { 0u8 };
                return Some(self.bind_tmp(
                    ctx,
                    &format!("rubun_str_squish_truncate61({}, {}, {}, QNIL)", sv, lv, mode),
                ));
            }
        }
        // Form 2: `ActiveSupport.truncate(ActiveSupport.squish(expr), limit, nil, nil)`
        if args.len() == 4
            && args[2].as_nil_node().is_some()
            && args[3].as_nil_node().is_some()
        {
            let recv_node = node.receiver()?;
            let is_as = recv_node
                .as_constant_read_node()
                .map_or(false, |cr| cid_str(&cr.name()) == "ActiveSupport")
                || recv_node.as_constant_path_node().map_or(false, |cp| {
                    cp.parent().is_none()
                        && cp.name().map_or(false, |n| cid_str(&n) == "ActiveSupport")
                });
            if is_as {
                if let Some(sq_call) = args[0].as_call_node() {
                    if cid_str(&sq_call.name()) == "squish"
                        && sq_call.block().is_none()
                        && !sq_call.is_safe_navigation()
                    {
                        let sq_as = sq_call.receiver().map_or(false, |rn| {
                            rn.as_constant_read_node()
                                .map_or(false, |cr| cid_str(&cr.name()) == "ActiveSupport")
                                || rn.as_constant_path_node().map_or(false, |cp| {
                                    cp.parent().is_none()
                                        && cp.name().map_or(false, |n| cid_str(&n) == "ActiveSupport")
                                })
                        });
                        if sq_as {
                            if let Some(sq_args) = sq_call.arguments() {
                                let sav: Vec<Node<'a>> = sq_args.arguments().iter().collect();
                                if sav.len() == 1
                                    && sav[0].as_splat_node().is_none()
                                    && sav[0].as_keyword_hash_node().is_none()
                                {
                                    let as_v = self.emit_expr(ctx, &recv_node);
                                    let sv = self.emit_expr(ctx, &sav[0]);
                                    let lv = self.emit_expr(ctx, &args[1]);
                                    return Some(self.bind_tmp(
                                        ctx,
                                        &format!("rubun_str_squish_truncate61({}, {}, 2, {})", sv, lv, as_v),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn match_regexp_new_call<'b>(node: &'b Node<'a>) -> Option<(Node<'a>, bool, Node<'a>, Option<Node<'a>>)> {
        let cn = node.as_call_node()?;
        let cname = cid_str(&cn.name());
        if (cname != "new" && cname != "compile") || cn.block().is_some() || cn.is_safe_navigation() {
            return None;
        }
        let rnode = cn.receiver()?;
        let is_re = rnode
            .as_constant_read_node()
            .map_or(false, |cr| cid_str(&cr.name()) == "Regexp")
            || rnode.as_constant_path_node().map_or(false, |cp| {
                cp.parent().is_none() && cp.name().map_or(false, |n| cid_str(&n) == "Regexp")
            });
        if !is_re {
            return None;
        }
        let mut it = cn.arguments()?.arguments().iter();
        let a0 = it.next()?;
        let a1 = it.next();
        if it.next().is_some() {
            return None;
        }
        if a0.as_splat_node().is_some() || a0.as_keyword_hash_node().is_some() {
            return None;
        }
        if let Some(ref o) = a1 {
            if o.as_splat_node().is_some() || o.as_keyword_hash_node().is_some() {
                return None;
            }
        }
        Some((rnode, cname == "compile", a0, a1))
    }

    fn try_emit_wave62_dyn_re_arg_match_p(
        &mut self,
        ctx: &mut Ctx,
        str_recv: &str,
        arg_node: &Node<'a>,
    ) -> Option<String> {
        let (re_cls_node, is_compile, src_node, opt_node) = Self::match_regexp_new_call(arg_node)?;
        let re_cls_v = self.emit_expr(ctx, &re_cls_node);
        let src_v = self.emit_expr(ctx, &src_node);
        let opt_v = match opt_node {
            Some(ref o) => self.emit_expr(ctx, o),
            None => "QUNDEF".to_string(),
        };
        let flags: u8 = if is_compile { 2 } else { 0 };
        Some(self.bind_tmp(
            ctx,
            &format!("rubun_str_match_p_dyn_re62({str_recv}, {re_cls_v}, {src_v}, {opt_v}, {flags})"),
        ))
    }

    fn try_emit_wave62_dyn_re_recv_match_p(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
    ) -> Option<String> {
        if cid_str(&node.name()) != "match?" {
            return None;
        }
        let args: Vec<Node<'a>> = node.arguments()?.arguments().iter().collect();
        if args.len() != 1
            || args[0].as_splat_node().is_some()
            || args[0].as_keyword_hash_node().is_some()
        {
            return None;
        }
        let recv_node = node.receiver()?;
        let (re_cls_node, is_compile, src_node, opt_node) = Self::match_regexp_new_call(&recv_node)?;
        let re_cls_v = self.emit_expr(ctx, &re_cls_node);
        let src_v = self.emit_expr(ctx, &src_node);
        let opt_v = match opt_node {
            Some(ref o) => self.emit_expr(ctx, o),
            None => "QUNDEF".to_string(),
        };
        let str_v = self.emit_expr(ctx, &args[0]);
        let flags: u8 = 1 | if is_compile { 2 } else { 0 };
        Some(self.bind_tmp(
            ctx,
            &format!("rubun_str_match_p_dyn_re62({str_v}, {re_cls_v}, {src_v}, {opt_v}, {flags})"),
        ))
    }

    /// Wave 64: Zero-allocation `expr.squish.length` / `expr.squish.size`.
    fn try_emit_wave64_squish_length(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
    ) -> Option<String> {
        let name = cid_str(&node.name());
        let use_size = match name {
            "length" => 0u8,
            "size" => 1u8,
            _ => return None,
        };
        if node.arguments().is_some() || node.block().is_some() || node.is_safe_navigation() {
            return None;
        }
        let sq_call = node.receiver()?.as_call_node()?;
        if cid_str(&sq_call.name()) != "squish"
            || sq_call.arguments().is_some()
            || sq_call.block().is_some()
            || sq_call.is_safe_navigation()
        {
            return None;
        }
        let inner = sq_call.receiver()?;
        let sv = self.emit_expr(ctx, &inner);
        Some(self.bind_tmp(ctx, &format!("rubun_str_squish_length64({sv}, {use_size})")))
    }

    /// Wave 63 + Wave 64: Zero-Enumerator fastpaths for blockless `arr.each_with_index.to_h`,
    /// `arr.each_with_index.to_a`, and `arr.each_cons(2).to_a`.
    fn try_emit_wave63_blockless_enum_chain(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
    ) -> Option<String> {
        if node.block().is_some() || node.is_safe_navigation() || node.arguments().is_some() {
            return None;
        }
        let name = cid_str(&node.name());
        let rc = node.receiver()?.as_call_node()?;
        if rc.block().is_some() || rc.is_safe_navigation() {
            return None;
        }
        let inner = rc.receiver()?;
        let rname = cid_str(&rc.name());
        if name == "to_h" && rname == "each_with_index" && rc.arguments().is_none() {
            let iv = self.emit_expr(ctx, &inner);
            return Some(self.bind_tmp(ctx, &format!("rubun_ary_ewi_to_h63({iv})")));
        }
        if name == "to_a" && rname == "each_with_index" && rc.arguments().is_none() {
            let iv = self.emit_expr(ctx, &inner);
            return Some(self.bind_tmp(ctx, &format!("rubun_ary_ewi_to_a64({iv})")));
        }
        if name == "to_a" && rname == "each_cons" {
            let is_arg2 = rc.arguments().is_some_and(|a| {
                a.arguments().len() == 1
                    && a.arguments()
                        .first()
                        .and_then(|n| n.as_integer_node())
                        .and_then(|i| integer_to_i64(&i.value()))
                        == Some(2)
            });
            if is_arg2 {
                let iv = self.emit_expr(ctx, &inner);
                return Some(self.bind_tmp(ctx, &format!("rubun_ary_cons2_to_a63({iv})")));
            }
        }
        None
    }

    fn try_emit_wave37_as_blank_call(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        let helper = match cid_str(&node.name()) {
            "blank?" => "rubun_as_blank_p_aot",
            "present?" => "rubun_as_present_p_aot",
            "presence" => "rubun_as_presence_aot",
            _ => return None,
        };
        let recv_node = node.receiver()?;
        let is_as = if let Some(cr) = recv_node.as_constant_read_node() {
            cid_str(&cr.name()) == "ActiveSupport"
        } else if let Some(cp) = recv_node.as_constant_path_node() {
            cp.parent().is_none() && cp.name().map_or(false, |n| cid_str(&n) == "ActiveSupport")
        } else {
            false
        };
        if !is_as {
            return None;
        }
        let args = node.arguments()?;
        let elems: Vec<Node<'a>> = args.arguments().iter().collect();
        if elems.len() != 1
            || elems[0].as_splat_node().is_some()
            || elems[0].as_keyword_hash_node().is_some()
        {
            return None;
        }
        let recv_v = self.emit_expr(ctx, &recv_node);
        let arg_v = self.emit_expr(ctx, &elems[0]);
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {t}: VALUE = {helper}({recv_v}, {arg_v});");
        Some(t)
    }

    /// Wave 35: Zero-allocation `%w[a b c].include?(x)` / `%i[a b c].include?(x)` / `[1,2,3].include?(x)`.
    fn try_emit_wave35_const_array_include(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        if !crate::sema::is_wave35_const_array_include(node) {
            return None;
        }
        let recv_node = node.receiver()?;
        let ary_node = if let Some(a) = recv_node.as_array_node() {
            a
        } else {
            recv_node.as_call_node()?.receiver()?.as_array_node()?
        };
        let elems: Vec<Node<'a>> = ary_node.elements().iter().collect();
        let arg_node = node.arguments()?.arguments().first()?;
        let arg_v = self.emit_expr(ctx, &arg_node);
        let t = self.next_tmp();
        let id_inc = self.intern_id("include?");
        let id_eq = self.intern_id("==");

        let all_str = elems.iter().all(|e| e.as_string_node().is_some());
        let all_sym = elems.iter().all(|e| e.as_symbol_node().is_some());
        let all_int = elems.iter().all(|e| {
            e.as_integer_node()
                .and_then(|n| crate::ast_util::integer_to_i64(&n.value()))
                .is_some_and(crate::ast_util::fixable_i64)
        });

        let _ = writeln!(ctx.out, "    let {t}: VALUE = if rb_method_basic_definition_p(rb_cArray, {id_inc}) != 0 {{");
        if all_str {
            let mut conds = Vec::with_capacity(elems.len());
            for e in &elems {
                let sn = e.as_string_node().unwrap();
                let b = sn.unescaped();
                let lit = Self::rs_bytes(b);
                conds.push(format!("rubun_str_eq_bytes({arg_v}, {lit}.as_ptr(), {}) != 0", b.len()));
            }
            let _ = writeln!(ctx.out, "        if exact_str_p({arg_v}) && rb_method_basic_definition_p(rb_cString, {id_eq}) != 0 && (string_encoding_index({arg_v}) == rb_utf8_encindex() || string_encoding_index({arg_v}) == rb_usascii_encindex()) {{");
            let _ = writeln!(ctx.out, "            if {} {{ QTRUE }} else {{ QFALSE }}", conds.join(" || "));
            let _ = writeln!(ctx.out, "        }} else {{");
            let fb_recv = self.emit_expr(ctx, &recv_node);
            let _ = writeln!(ctx.out, "            rb_funcallv({fb_recv}, {id_inc}, 1, &{arg_v})");
            let _ = writeln!(ctx.out, "        }}");
        } else if all_sym {
            let mut conds = Vec::with_capacity(elems.len());
            for e in &elems {
                let sn = e.as_symbol_node().unwrap();
                let s = std::str::from_utf8(sn.unescaped()).ok()?.to_string();
                let sym_id = self.intern_id(&s);
                conds.push(format!("{arg_v} == id2sym({sym_id})"));
            }
            let _ = writeln!(ctx.out, "        if symbol_p({arg_v}) && rb_method_basic_definition_p(rb_cSymbol, {id_eq}) != 0 {{");
            let _ = writeln!(ctx.out, "            if {} {{ QTRUE }} else {{ QFALSE }}", conds.join(" || "));
            let _ = writeln!(ctx.out, "        }} else {{");
            let fb_recv = self.emit_expr(ctx, &recv_node);
            let _ = writeln!(ctx.out, "            rb_funcallv({fb_recv}, {id_inc}, 1, &{arg_v})");
            let _ = writeln!(ctx.out, "        }}");
        } else if all_int {
            let mut conds = Vec::with_capacity(elems.len());
            for e in &elems {
                let iv = crate::ast_util::integer_to_i64(&e.as_integer_node().unwrap().value())?;
                conds.push(format!("{arg_v} == long2fix({iv}i64)"));
            }
            let _ = writeln!(ctx.out, "        if fixnum_p({arg_v}) && rb_method_basic_definition_p(rb_cInteger, {id_eq}) != 0 {{");
            let _ = writeln!(ctx.out, "            if {} {{ QTRUE }} else {{ QFALSE }}", conds.join(" || "));
            let _ = writeln!(ctx.out, "        }} else {{");
            let fb_recv = self.emit_expr(ctx, &recv_node);
            let _ = writeln!(ctx.out, "            rb_funcallv({fb_recv}, {id_inc}, 1, &{arg_v})");
            let _ = writeln!(ctx.out, "        }}");
        } else {
            return None;
        }
        let _ = writeln!(ctx.out, "    }} else {{");
        let fb_recv2 = self.emit_expr(ctx, &recv_node);
        let _ = writeln!(ctx.out, "        rb_funcallv({fb_recv2}, {id_inc}, 1, &{arg_v})");
        let _ = writeln!(ctx.out, "    }};");
        Some(t)
    }

    fn extract_vh_html_escape_call<'b>(n: &'b Node<'a>) -> Option<(Node<'a>, Node<'a>, bool)> {
        let c = n.as_call_node()?;
        if cid_str(&c.name()) != "html_escape" || c.block().is_some() || c.is_safe_navigation() {
            return None;
        }
        let rnode = c.receiver()?;
        if !Self::static_const_path(&rnode) {
            return None;
        }
        let cp = resolve_const_path_str(&[], &rnode)?;
        if cp != "ActionView::ViewHelpers" {
            return None;
        }
        let eargs: Vec<Node<'a>> = c.arguments()?.arguments().iter().collect();
        if eargs.len() != 1 || eargs[0].as_splat_node().is_some() || eargs[0].as_keyword_hash_node().is_some() {
            return None;
        }
        // Unwrap trailing `.to_s` if present so Fixnum/nil/Symbol/SafeString skip `.to_s` allocation!
        if let Some(ic) = eargs[0].as_call_node() {
            if cid_str(&ic.name()) == "to_s"
                && ic.arguments().is_none()
                && ic.block().is_none()
                && !ic.is_safe_navigation()
            {
                if let Some(ir) = ic.receiver() {
                    return Some((rnode, ir, true));
                }
            }
        }
        Some((rnode, eargs.into_iter().next().unwrap(), false))
    }

    fn extract_vh_tag_attr_call<'b>(n: &'b Node<'a>) -> Option<(Node<'a>, Node<'a>, Node<'a>, bool)> {
        let c = n.as_call_node()?;
        let is_nested = match cid_str(&c.name()) {
            "tag_attr" => false,
            "nested_tag_attr" => true,
            _ => return None,
        };
        if c.block().is_some() || c.is_safe_navigation() {
            return None;
        }
        let rnode = c.receiver()?;
        if !Self::static_const_path(&rnode) {
            return None;
        }
        let cp = resolve_const_path_str(&[], &rnode)?;
        if cp != "ActionView::ViewHelpers" {
            return None;
        }
        let eargs: Vec<Node<'a>> = c.arguments()?.arguments().iter().collect();
        if eargs.len() != 2
            || eargs
                .iter()
                .any(|a| a.as_splat_node().is_some() || a.as_keyword_hash_node().is_some())
        {
            return None;
        }
        let mut it = eargs.into_iter();
        let k = it.next().unwrap();
        let v = it.next().unwrap();
        Some((rnode, k, v, is_nested))
    }

    fn emit_append_lit_to_exact_str(&mut self, ctx: &mut Ctx, recv: &str, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        // Wave 57: Use coderange-preserving `rubun_erb_cat_lit` (identical to ERB AOT!)
        // so `rb_str_cat` never resets ENC_CODERANGE to UNKNOWN -> eliminates O(N^2) coderange_scan!
        let lit = Self::rs_bytes(bytes);
        let is_ascii = if bytes.iter().all(|&b| b < 0x80) { 1 } else { 0 };
        let _ = writeln!(
            ctx.out,
            "        rubun_erb_cat_lit({recv}, {lit}.as_ptr() as *const c_char, {} as c_long, {is_ascii});",
            bytes.len()
        );
    }

    fn try_emit_fused_html_escape(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        recv: &str,
        name: &str,
        args: &[Node<'a>],
    ) -> Option<String> {
        if args.len() != 1 {
            return None;
        }
        // Wave 35 + Wave 58-4e: Zero-alloc, compact one-call view streaming (active even WITHOUT --type-hints!)
        if name == "<<" {
            // Form W35-A: `io << ActionView::ViewHelpers.html_escape(expr[.to_s])`
            if let Some((vh_rnode, inner_node, had_to_s)) = Self::extract_vh_html_escape_call(&args[0]) {
                let vh_rv = self.emit_expr(ctx, &vh_rnode);
                let inner_v = self.emit_expr(ctx, &inner_node);
                let t = self.next_tmp();
                let tos_flag = if had_to_s { 1 } else { 0 };
                let _ = writeln!(
                    ctx.out,
                    "    let {t}: VALUE = rubun_vh_html_escape_lshift58({recv}, {vh_rv}, {inner_v}, {tos_flag}, 1);"
                );
                return Some(t);
            }

            // Form W57-A2: standalone `io << ActionView::ViewHelpers.tag_attr(key, val)` / `nested_tag_attr(key, val)`
            if let Some((vh_rnode, key_node, val_node, is_nested)) = Self::extract_vh_tag_attr_call(&args[0]) {
                let vh_rv = self.emit_expr(ctx, &vh_rnode);
                let nested_flag = if is_nested { 1 } else { 0 };
                let t = self.next_tmp();
                if let Some((ksn, _)) = crate::sema::unwrap_str_lit(&key_node) {
                    let kb = ksn.unescaped();
                    if std::str::from_utf8(kb).is_ok() {
                        let val_v = self.emit_expr(ctx, &val_node);
                        let kl = Self::rs_bytes(kb);
                        let _ = writeln!(
                            ctx.out,
                            "    let {t}: VALUE = rubun_vh_tag_attr_lit_lshift58({recv}, {vh_rv}, {kl}.as_ptr(), {}, {val_v}, {nested_flag}, 1);",
                            kb.len()
                        );
                        return Some(t);
                    }
                }
                let key_v = self.emit_expr(ctx, &key_node);
                let val_v = self.emit_expr(ctx, &val_node);
                let _ = writeln!(
                    ctx.out,
                    "    let {t}: VALUE = rubun_vh_tag_attr_lshift58({recv}, {vh_rv}, {key_v}, {val_v}, {nested_flag}, 1);"
                );
                return Some(t);
            }

            // Determine whether `recv` is an unaliased, strictly append-only local view buffer
            // (or `__rubun_dst_io` inside an `_into` companion whose outer caller owns a fresh
            // buffer) in a rescue-free method. Only then can incremental streaming never leave a
            // caller-observable buffer partially mutated on mid-stream exception or freeze (M6).
            let recv_is_owned_view_buf = !ctx.in_rescue_cb
                && (recv == "__rubun_dst_io"
                    || node
                        .receiver()
                        .and_then(|r| r.as_local_variable_read_node())
                        .is_some_and(|lvr| {
                            let lname = cid_str(&lvr.name());
                            ctx.stream_dst_io.as_deref() == Some(lname)
                                || self.method_info(ctx).is_some_and(|mi| {
                                    !mi.has_rescue
                                        && mi.view_buf_append_only
                                        && mi.view_buf_var.as_deref() == Some(lname)
                                })
                        }));

            // Form W58-INTO: `outer_io << Target.m(...)` -> direct zero-copy `_into` / `_kwfast_into`!
            if recv_is_owned_view_buf && self.method_info(ctx).map_or(false, |mi| !mi.has_rescue) {
                if let Some(call_node) = args[0].as_call_node() {
                    if let Some(t) = self.try_emit_into_stream_call(ctx, recv, &call_node) {
                        return Some(t);
                    }
                }
            }

            // Form W35-B: `io << "literal"` or `io << "literal".freeze`
            let plain_lit: Option<(Vec<u8>, bool)> = if let Some(sn) = args[0].as_string_node() {
                let b = sn.unescaped();
                if std::str::from_utf8(b).is_ok() { Some((b.to_vec(), false)) } else { None }
            } else if let Some(fc) = args[0].as_call_node() {
                if cid_str(&fc.name()) == "freeze" && fc.arguments().is_none() && fc.block().is_none() {
                    fc.receiver().and_then(|r| r.as_string_node()).and_then(|sn| {
                        let b = sn.unescaped();
                        if std::str::from_utf8(b).is_ok() { Some((b.to_vec(), true)) } else { None }
                    })
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((ref bytes, is_explicit_freeze)) = plain_lit {
                let t = self.next_tmp();
                let lit = Self::rs_bytes(bytes);
                let is_ascii = if bytes.iter().all(|&b| b < 0x80) { 1 } else { 0 };
                let frozen_arg = if is_explicit_freeze || ctx.frozen_string_literal { 1 } else { 0 };
                let _ = writeln!(
                    ctx.out,
                    "    let {t}: VALUE = rubun_lshift_lit58({recv}, {lit}.as_ptr() as *const c_char, {} as c_long, {is_ascii}, {frozen_arg});",
                    bytes.len()
                );
                return Some(t);
            }

            // Form W35-C: `io << "lit1 #{e1} lit2 #{e2}"` — evaluate all embedded exprs FIRST
            // (preserving 100% exact Ruby evaluation order & exception safety), then stream
            // directly into `io` with zero intermediate String / SafeString allocations!
            if let Some(isn) = args[0].as_interpolated_string_node() {
                let parts: Vec<Node<'a>> = isn.parts().iter().collect();
                let all_ok = !parts.is_empty()
                    && parts.iter().all(|p| {
                        if let Some(sn) = p.as_string_node() {
                            std::str::from_utf8(sn.unescaped()).is_ok()
                        } else {
                            p.as_embedded_statements_node().is_some()
                        }
                    });
                if all_ok {
                    enum StreamPart {
                        Lit(Vec<u8>),
                        VhEscape { vh_rv: String, inner_v: String, had_to_s: bool },
                        VhTagAttr { vh_rv: String, key_v: String, val_v: String, is_nested: bool },
                        VhTagAttrLit { vh_rv: String, key_bytes: Vec<u8>, val_v: String, is_nested: bool },
                        Expr(String),
                    }
                    let mut evaled: Vec<StreamPart> = Vec::with_capacity(parts.len());
                    let push_lit = |ev: &mut Vec<StreamPart>, bytes: &[u8]| {
                        if bytes.is_empty() {
                            return;
                        }
                        if let Some(StreamPart::Lit(prev)) = ev.last_mut() {
                            prev.extend_from_slice(bytes);
                        } else {
                            ev.push(StreamPart::Lit(bytes.to_vec()));
                        }
                    };
                    for p in &parts {
                        if let Some(sn) = p.as_string_node() {
                            push_lit(&mut evaled, sn.unescaped());
                        } else if let Some(es) = p.as_embedded_statements_node() {
                            if let Some(stmts) = es.statements() {
                                let body_nodes: Vec<Node<'a>> = stmts.body().iter().collect();
                                if body_nodes.len() == 1 {
                                    if let Some(inner_sn) = body_nodes[0].as_string_node() {
                                        let b = inner_sn.unescaped();
                                        if std::str::from_utf8(b).is_ok() {
                                            push_lit(&mut evaled, b);
                                            continue;
                                        }
                                    }
                                    if let Some((vh_rnode, inner_node, had_to_s)) =
                                        Self::extract_vh_html_escape_call(&body_nodes[0])
                                    {
                                        let vh_rv = self.emit_expr(ctx, &vh_rnode);
                                        let raw_inner = self.emit_expr(ctx, &inner_node);
                                        let (inner_v, eff_tos) = if had_to_s {
                                            let vc = self.next_tmp();
                                            let _ = writeln!(
                                                ctx.out,
                                                "    let {vc}: VALUE = if exact_str_p({raw_inner}) || fixnum_p({raw_inner}) || nil_p({raw_inner}) || symbol_p({raw_inner}) || {raw_inner} == QTRUE || {raw_inner} == QFALSE {{ {raw_inner} }} else {{ rb_obj_as_string({raw_inner}) }};"
                                            );
                                            (vc, false)
                                        } else {
                                            (raw_inner, false)
                                        };
                                        evaled.push(StreamPart::VhEscape { vh_rv, inner_v, had_to_s: eff_tos });
                                        continue;
                                    }
                                    if let Some((vh_rnode, key_node, val_node, is_nested)) =
                                        Self::extract_vh_tag_attr_call(&body_nodes[0])
                                    {
                                        let vh_rv = self.emit_expr(ctx, &vh_rnode);
                                        if let Some((ksn, _)) = crate::sema::unwrap_str_lit(&key_node) {
                                            let kb = ksn.unescaped();
                                            if std::str::from_utf8(kb).is_ok() {
                                                let val_v = self.emit_expr(ctx, &val_node);
                                                evaled.push(StreamPart::VhTagAttrLit {
                                                    vh_rv,
                                                    key_bytes: kb.to_vec(),
                                                    val_v,
                                                    is_nested,
                                                });
                                                continue;
                                            }
                                        }
                                        let key_v = self.emit_expr(ctx, &key_node);
                                        let val_v = self.emit_expr(ctx, &val_node);
                                        evaled.push(StreamPart::VhTagAttr { vh_rv, key_v, val_v, is_nested });
                                        continue;
                                    }
                                }
                                let v = self.emit_expr(ctx, &stmts.as_node());
                                // Preserve exact left-to-right `to_s` side-effect order for custom objects
                                // without allocating for Strings / Fixnums / nil / booleans / Symbols!
                                let vc = self.next_tmp();
                                let _ = writeln!(
                                    ctx.out,
                                    "    let {vc}: VALUE = if exact_str_p({v}) || fixnum_p({v}) || nil_p({v}) || symbol_p({v}) || {v} == QTRUE || {v} == QFALSE {{ {v} }} else {{ rubun_interpolation_part({v}) }};"
                                );
                                evaled.push(StreamPart::Expr(vc));
                            }
                        }
                    }
                    let t = self.next_tmp();
                    let has_vh_parts = evaled.iter().any(|sp| {
                        matches!(
                            sp,
                            StreamPart::VhEscape { .. }
                                | StreamPart::VhTagAttr { .. }
                                | StreamPart::VhTagAttrLit { .. }
                        )
                    });
                    // Wave 58-4b + 58-4e + Wave 60: Single-body `_dst` view streaming with compact helpers!
                    // For external/non-owned buffers (including all `*_into(io, ...)` templates) containing
                    // helper calls, stream directly into `recv` whenever every helper part is guaranteed
                    // pure-C / zero-Ruby / non-raising (`*_no_ruby60`), falling back to a temp String only
                    // when a mock/non-primitive could raise or freeze mid-stream (M6-safe + zero-alloc!).
                    if recv_is_owned_view_buf || !has_vh_parts {
                        let _ = writeln!(
                            ctx.out,
                            "    let _sf_{t}: bool = rubun_str_lshift_fast_p58({recv}) != 0;"
                        );
                    } else {
                        let mut sf_cond = format!("rubun_str_lshift_fast_p58({recv}) != 0");
                        for sp in &evaled {
                            match sp {
                                StreamPart::VhEscape { vh_rv, inner_v, .. } => {
                                    sf_cond.push_str(&format!(
                                        " && rubun_vh_escape_no_ruby60({recv}, {vh_rv}, {inner_v}) != 0"
                                    ));
                                }
                                StreamPart::VhTagAttrLit { vh_rv, key_bytes, val_v, is_nested } => {
                                    let nf = if *is_nested { 1 } else { 0 };
                                    let kl = Self::rs_bytes(key_bytes);
                                    sf_cond.push_str(&format!(
                                        " && rubun_vh_tag_attr_lit_no_ruby60({recv}, {vh_rv}, {kl}.as_ptr(), {}, {val_v}, {nf}) != 0",
                                        key_bytes.len()
                                    ));
                                }
                                StreamPart::VhTagAttr { vh_rv, key_v, val_v, is_nested } => {
                                    let nf = if *is_nested { 1 } else { 0 };
                                    sf_cond.push_str(&format!(
                                        " && rubun_vh_tag_attr_no_ruby60({recv}, {vh_rv}, {key_v}, {val_v}, {nf}) != 0"
                                    ));
                                }
                                _ => {}
                            }
                        }
                        let _ = writeln!(ctx.out, "    let _sf_{t}: bool = {sf_cond};");
                    }
                    let _ = writeln!(
                        ctx.out,
                        "    let _dst_{t}: VALUE = if _sf_{t} {{ {recv} }} else {{ rb_utf8_str_new(c\"\".as_ptr(), 0) }};"
                    );
                    let dst_name = format!("_dst_{t}");
                    for sp in &evaled {
                        match sp {
                            StreamPart::Lit(b) => self.emit_append_lit_to_exact_str(ctx, &dst_name, b),
                            StreamPart::VhEscape { vh_rv, inner_v, had_to_s } => {
                                let tos_flag = if *had_to_s { 1 } else { 0 };
                                let _ = writeln!(
                                    ctx.out,
                                    "    rubun_vh_html_escape_lshift58({dst_name}, {vh_rv}, {inner_v}, {tos_flag}, 0);"
                                );
                            }
                            StreamPart::VhTagAttrLit { vh_rv, key_bytes, val_v, is_nested } => {
                                let nested_flag = if *is_nested { 1 } else { 0 };
                                let kl = Self::rs_bytes(key_bytes);
                                let _ = writeln!(
                                    ctx.out,
                                    "    rubun_vh_tag_attr_lit_lshift58({dst_name}, {vh_rv}, {kl}.as_ptr(), {}, {val_v}, {nested_flag}, 0);",
                                    key_bytes.len()
                                );
                            }
                            StreamPart::VhTagAttr { vh_rv, key_v, val_v, is_nested } => {
                                let nested_flag = if *is_nested { 1 } else { 0 };
                                let _ = writeln!(
                                    ctx.out,
                                    "    rubun_vh_tag_attr_lshift58({dst_name}, {vh_rv}, {key_v}, {val_v}, {nested_flag}, 0);"
                                );
                            }
                            StreamPart::Expr(v) => {
                                let _ = writeln!(ctx.out, "    rubun_str_append_obj({dst_name}, {v});");
                            }
                        }
                    }
                    let _ = writeln!(
                        ctx.out,
                        "    let {t}: VALUE = if _sf_{t} {{ {recv} }} else {{ rubun_lshift({recv}, {dst_name}) }};"
                    );
                    return Some(t);
                }
            }
        }

        if self.type_hints.is_none() {
            return None;
        }
        // Form A: Zero-allocation `out << ERB::Escape.html_escape(x.to_s)` / `out << CGI.escapeHTML(x.to_s)`
        if name == "<<" {
            if let Some(esc_call) = args[0].as_call_node() {
                if esc_call.block().is_none() && !esc_call.is_safe_navigation() {
                    let esc_nm = cid_str(&esc_call.name());
                    if let (Some(esc_rnode), Some(esc_args)) = (esc_call.receiver(), esc_call.arguments()) {
                        let eargs: Vec<Node<'a>> = esc_args.arguments().iter().collect();
                        if eargs.len() == 1 && Self::static_const_path(&esc_rnode) {
                            if let Some(cp) = resolve_const_path_str(&[], &esc_rnode) {
                                let is_cgi_opt = if cp == "ERB::Escape" && esc_nm == "html_escape" {
                                    Some(false)
                                } else if cp == "CGI" && esc_nm == "escapeHTML" {
                                    Some(true)
                                } else {
                                    None
                                };
                                if let Some(is_cgi) = is_cgi_opt {
                                    if let Some(inner_call) = eargs[0].as_call_node() {
                                        if cid_str(&inner_call.name()) == "to_s"
                                            && inner_call.arguments().is_none()
                                            && inner_call.block().is_none()
                                            && !inner_call.is_safe_navigation()
                                        {
                                            if let Some(inner_recv) = inner_call.receiver() {
                                                if let Some(ty) = self.infer_expr_type(ctx, &inner_recv) {
                                                    if ty.is_int_or_nil() || ty.is_str_or_nil() {
                                                        let esc_rv = self.emit_expr(ctx, &esc_rnode);
                                                        let inner_v = self.emit_expr(ctx, &inner_recv);
                                                        let t = self.next_tmp();
                                                        let mid_he = self.intern_id(esc_nm);
                                                        let mid_tos = self.intern_id("to_s");
                                                        let _ = writeln!(ctx.out, "    let {t}: VALUE = if rubun_erb_html_escape_append_checked({recv}, {esc_rv}, {inner_v}, {is_cgi}) != 0 {{");
                                                        let _ = writeln!(ctx.out, "        {recv}");
                                                        let _ = writeln!(ctx.out, "    }} else {{");
                                                        let _ = writeln!(ctx.out, "        let _tos_{t}: VALUE = rb_funcallv({inner_v}, {mid_tos}, 0, core::ptr::null());");
                                                        let _ = writeln!(ctx.out, "        let _esc_{t}: VALUE = rb_funcallv({esc_rv}, {mid_he}, 1, &_tos_{t});");
                                                        let _ = writeln!(ctx.out, "        rubun_lshift({recv}, _esc_{t})");
                                                        ctx.out.push_str("    };\n");
                                                        return Some(t);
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
            }
            return None;
        }
        // Form B: Standalone `ERB::Escape.html_escape(x.to_s)` / `CGI.escapeHTML(x.to_s)`
        let rnode = node.receiver()?;
        if !Self::static_const_path(&rnode) {
            return None;
        }
        let cp = resolve_const_path_str(&[], &rnode)?;
        let is_cgi = if cp == "ERB::Escape" && name == "html_escape" {
            false
        } else if cp == "CGI" && name == "escapeHTML" {
            true
        } else {
            return None;
        };
        let inner_call = args[0].as_call_node()?;
        if cid_str(&inner_call.name()) != "to_s"
            || inner_call.arguments().is_some()
            || inner_call.block().is_some()
            || inner_call.is_safe_navigation()
        {
            return None;
        }
        let inner_recv = inner_call.receiver()?;
        let ty = self.infer_expr_type(ctx, &inner_recv)?;
        if !ty.is_int_or_nil() && !ty.is_str_or_nil() {
            return None;
        }
        let inner_v = self.emit_expr(ctx, &inner_recv);
        let t = self.next_tmp();
        let mid_he = self.intern_id(name);
        let mid_tos = self.intern_id("to_s");
        let _ = writeln!(
            ctx.out,
            "    let mut {t}: VALUE = rubun_erb_html_escape_checked({recv}, {inner_v}, {is_cgi});"
        );
        let _ = writeln!(ctx.out, "    if {t} == QUNDEF {{");
        let _ = writeln!(
            ctx.out,
            "        let _tos_{t}: VALUE = rb_funcallv({inner_v}, {mid_tos}, 0, core::ptr::null());"
        );
        let _ = writeln!(
            ctx.out,
            "        {t} = rb_funcallv({recv}, {mid_he}, 1, &_tos_{t});"
        );
        ctx.out.push_str("    }\n");
        Some(t)
    }

    fn try_emit_devirt_call(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        recv: &str,
        name: &str,
        args: &[Node<'a>],
    ) -> Option<String> {
        let self_call = node.receiver().is_none()
            || node.receiver().as_ref().is_some_and(|r| r.as_self_node().is_some());
        let mut typed_recv_devirt = false;
        let target = if self_call {
            self.method_info(ctx).filter(|mi| !mi.is_singleton).and_then(|mi| {
                let found = self.sema.resolve_static_instance(&mi.owner_path, name, args.len())?;
                if self.patch_mode() && (found.owner_path != mi.owner_path
                    || (found.visibility != crate::sema::Visibility::Private && self.sema.subclasses.contains_key(&mi.owner_path)))
                { return None; }
                Some(found)
            })
        } else if let Some(rnode) = node.receiver() {
            if Self::static_const_path(&rnode) {
                let cpath = resolve_const_path_str(ctx.nesting_names.last().map(std::slice::from_ref).unwrap_or_default(), &rnode);
                let mut found = cpath
                    .as_deref()
                    .and_then(|cp| self.sema.resolve_static_singleton(cp, name, args.len()));
                if found.is_none() && !ctx.nesting_names.is_empty() {
                    if let Some(bare) = resolve_const_path_str(&[], &rnode) {
                        found = self.sema.resolve_static_singleton(&bare, name, args.len());
                    }
                }
                found
            } else if self.type_hints.is_some() {
                let cls = self
                    .infer_expr_type(ctx, &rnode)
                    .and_then(|t| t.concrete_class().map(|s| s.to_string()));
                let found = cls.as_deref().and_then(|c| {
                    self.sema
                        .resolve_static_instance(c, name, args.len())
                        .filter(|m| m.visibility == Visibility::Public && !m.needs_cfunc_frame)
                });
                if found.is_some() {
                    typed_recv_devirt = true;
                }
                found
            } else {
                None
            }
        } else {
            None
        }?;

        if self.patch_mode() && target.owner_path.is_empty() {
            return None;
        }

        let target_ov = target.ov_sym.clone();
        let target_is_nokw = target.arity_kind == ArityKind::CrubyFrame && target.has_nokw_fast_entry;
        let target_cname = if target_is_nokw {
            format!("{}_nokw", target.c_name)
        } else {
            target.c_name.clone()
        };
        let target_ak = target.arity_kind;
        let target_fixed_arity = target.fixed_arity;
        let target_part = self.file_part(target.file_id);
        let is_fixed_call = matches!(target_ak, ArityKind::Fixed | ArityKind::MemoIvarReader) || target_is_nokw;
        if target_part != ctx.part {
            self.part_needed_externs
                .insert(format!("pub static mut {}: u8;", target_ov));
            let proto = if is_fixed_call {
                let mut sig_parts = vec!["self_val: VALUE".to_string()];
                for i in 0..target_fixed_arity {
                    sig_parts.push(format!("p_{}: VALUE", i));
                }
                format!("pub fn {}({}) -> VALUE;", target_cname, sig_parts.join(", "))
            } else {
                format!(
                    "pub fn {}(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE;",
                    target_cname
                )
            };
            self.part_needed_externs.insert(proto);
        }
        let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
        let t = self.next_tmp();
        let mid = self.intern_id(name);

        // Always validate receiver class + mixin epoch + method entry in patch mode (prevents extend/prepend/stub_const bypass).
        let guard = if self.patch_mode() || typed_recv_devirt {
            let cache = self.next_tmp();
            let _ = writeln!(ctx.out, "    static mut {cache}: RubunDirectCache = RubunDirectCache::new();");
            format!("{target_ov} == 0 && rubun_direct_matches(core::ptr::addr_of_mut!({cache}), {recv}, {mid}, {target_cname} as *mut c_void)")
        } else {
            format!("{target_ov} == 0")
        };
        if is_fixed_call {
            let mut cargs = vec![recv.to_string()];
            cargs.extend(vals.iter().cloned());
            let slow = if vals.is_empty() {
                format!("rb_funcallv({}, {}, 0, core::ptr::null())", recv, mid)
            } else {
                let av = self.next_tmp();
                let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                format!("rb_funcallv({}, {}, {}, {}.as_ptr())", recv, mid, vals.len(), av)
            };
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = if {} {{ {}({}) }} else {{ {} }};",
                t,
                guard,
                target_cname,
                cargs.join(", "),
                slow
            );
        } else if vals.is_empty() {
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = if {} {{ {}(0, core::ptr::null_mut(), {}) }} else {{ rb_funcallv({}, {}, 0, core::ptr::null()) }};",
                t, guard, target_cname, recv, recv, mid
            );
        } else {
            let av = self.next_tmp();
            let _ = writeln!(ctx.out, "    let mut {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = if {} {{ {}({}, {}.as_mut_ptr(), {}) }} else {{ rb_funcallv({}, {}, {}, {}.as_ptr()) }};",
                t, guard, target_cname, vals.len(), av, recv, recv, mid, vals.len(), av
            );
        }
        Some(t)
    }

    /// Wave 60: Zero-alloc `<expr>.round(1).to_s.delete_suffix(".0")` peephole.
    fn try_emit_wave60_round1_trim_dot0(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        if cid_str(&node.name()) != "delete_suffix" {
            return None;
        }
        let dargs = node.arguments()?;
        if dargs.arguments().len() != 1 {
            return None;
        }
        let suf_node = dargs.arguments().first()?;
        let (suf_sn, _) = crate::sema::unwrap_str_lit(&suf_node)?;
        if suf_sn.unescaped() != b".0" {
            return None;
        }
        let tos_call = node.receiver()?.as_call_node()?;
        if cid_str(&tos_call.name()) != "to_s"
            || tos_call.arguments().is_some()
            || tos_call.block().is_some()
            || tos_call.is_safe_navigation()
        {
            return None;
        }
        let rnd_call = tos_call.receiver()?.as_call_node()?;
        if cid_str(&rnd_call.name()) != "round"
            || rnd_call.block().is_some()
            || rnd_call.is_safe_navigation()
        {
            return None;
        }
        let rargs = rnd_call.arguments()?;
        if rargs.arguments().len() != 1 {
            return None;
        }
        let r0 = rargs.arguments().first()?.as_integer_node()?;
        if integer_to_i64(&r0.value()) != Some(1) {
            return None;
        }
        let val_node = rnd_call.receiver()?;
        let v = self.emit_expr(ctx, &val_node);
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {t}: VALUE = rubun_round1_trim_dot0_60({v});");
        Some(t)
    }

    /// Wave 48-6: Zero-alloc `<owner>.association(:sym).loaded?` peephole.
    /// Reads `@__assoc_loaded_<sym>` directly via `rubun_assoc_loaded_p48` without allocating
    /// an `ActiveRecord::Associations::AssociationProxy` object, falling back to CRuby if
    /// `association` was overridden or receiver is not a Roundhouse `ActiveRecord::Base`.
    fn try_emit_wave48_assoc_loaded(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> Option<String> {
        if cid_str(&node.name()) != "loaded?" || node.arguments().is_some() {
            return None;
        }
        let inner = node.receiver()?.as_call_node()?;
        if cid_str(&inner.name()) != "association"
            || inner.block().is_some()
            || inner.is_safe_navigation()
        {
            return None;
        }
        let iargs = inner.arguments()?;
        if iargs.arguments().len() != 1 {
            return None;
        }
        let sym = iargs.arguments().first()?.as_symbol_node()?;
        let assoc_name = bytes_string(sym.unescaped());
        if assoc_name.is_empty() {
            return None;
        }
        let owner_raw = match inner.receiver() {
            Some(r) => self.emit_expr(ctx, &r),
            None => ctx.self_expr.clone(),
        };
        let owner = self.bind_tmp(ctx, &owner_raw);
        let aid = self.intern_id(&assoc_name);
        let id_assoc = self.intern_id("association");
        let id_loaded = self.intern_id("loaded?");
        let t = self.next_tmp();
        let _ = writeln!(
            ctx.out,
            "    let mut {t}: VALUE = rubun_assoc_loaded_p48({owner}, id2sym({aid}));"
        );
        let _ = writeln!(ctx.out, "    if {t} == QUNDEF {{");
        let _ = writeln!(ctx.out, "        let _asym: VALUE = id2sym({aid});");
        let _ = writeln!(
            ctx.out,
            "        let _ap: VALUE = rb_funcallv({owner}, {id_assoc}, 1, &_asym);"
        );
        let _ = writeln!(
            ctx.out,
            "        {t} = rb_funcallv(_ap, {id_loaded}, 0, core::ptr::null());"
        );
        ctx.out.push_str("    }\n");
        Some(t)
    }

    /// Wave 58-2: Generic `outer_io << Target.m(...)` direct `_into` / `_kwfast_into`
    /// streaming rewrite. Eliminates intermediate buffer allocation and copies across nested
    /// view/HTML partials with zero Ruby method table changes.
    fn try_emit_into_stream_call(
        &mut self,
        ctx: &mut Ctx,
        outer_io: &str,
        call: &CallNode<'a>,
    ) -> Option<String> {
        if call.block().is_some() || call.is_safe_navigation() {
            return None;
        }
        let name = cid_str(&call.name());
        let args: Vec<Node<'a>> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if args.iter().any(|a| a.as_splat_node().is_some()) {
            return None;
        }
        let self_call = call.receiver().is_none()
            || call.receiver().as_ref().is_some_and(|r| r.as_self_node().is_some());

        // Case 1: Static Symbol keyword call -> `<target>_kwfast_into`
        if let Some(kw_hash) = args.last().and_then(|a| a.as_keyword_hash_node()) {
            let pos_args = &args[..args.len() - 1];
            if pos_args.iter().any(|a| a.as_keyword_hash_node().is_some()) {
                return None;
            }
            let mut passed_kws: Vec<(String, Node<'a>)> = Vec::new();
            let mut seen_keys: HashSet<String> = HashSet::new();
            for elem in kw_hash.elements().iter() {
                let assoc = elem.as_assoc_node()?;
                let sym = assoc.key().as_symbol_node()?;
                let kname = bytes_string(sym.unescaped());
                if !seen_keys.insert(kname.clone()) {
                    return None;
                }
                passed_kws.push((kname, assoc.value()));
            }
            if passed_kws.is_empty() {
                return None;
            }
            let target = if self_call {
                self.method_info(ctx).and_then(|mi| {
                    if mi.is_singleton {
                        self.sema.resolve_static_singleton_kw(&mi.owner_path, name)
                    } else {
                        let found = self.sema.resolve_static_instance_kw(&mi.owner_path, name)?;
                        if self.patch_mode()
                            && (found.owner_path != mi.owner_path
                                || (found.visibility != Visibility::Private
                                    && self.sema.subclasses.contains_key(&mi.owner_path)))
                        {
                            return None;
                        }
                        Some(found)
                    }
                })
            } else if let Some(rnode) = call.receiver() {
                if Self::static_const_path(&rnode) {
                    let cpath = resolve_const_path_str(
                        ctx.nesting_names.last().map(std::slice::from_ref).unwrap_or_default(),
                        &rnode,
                    );
                    let mut found = cpath
                        .as_deref()
                        .and_then(|cp| self.sema.resolve_static_singleton_kw(cp, name));
                    if found.is_none() && !ctx.nesting_names.is_empty() {
                        if let Some(bare) = resolve_const_path_str(&[], &rnode) {
                            found = self.sema.resolve_static_singleton_kw(&bare, name);
                        }
                    }
                    found
                } else {
                    None
                }
            } else {
                None
            }?;
            if !target.has_into_companion || !target.has_kwfast_entry || target.kwfast_has_kwrest {
                return None;
            }
            if self.patch_mode() && target.owner_path.is_empty() {
                return None;
            }
            let total_pos = target.kwfast_req_pos + target.kwfast_opt_pos;
            if pos_args.len() < target.kwfast_req_pos || pos_args.len() > total_pos {
                return None;
            }
            let mut kw_slot_for_passed: Vec<usize> = Vec::with_capacity(passed_kws.len());
            let mut slot_filled: Vec<bool> = vec![false; target.kwfast_kw_names.len()];
            for (kname, _) in &passed_kws {
                let slot = target.kwfast_kw_names.iter().position(|k| k == kname)?;
                slot_filled[slot] = true;
                kw_slot_for_passed.push(slot);
            }
            for (slot, &is_req) in target.kwfast_req_kws.iter().enumerate() {
                if is_req && !slot_filled[slot] {
                    return None;
                }
            }
            let target_ov = target.ov_sym.clone();
            let kw_into_name = format!("{}_kwfast_into", target.c_name);
            let expected_mt_fn = if target.has_nokw_fast_entry {
                format!("{}_nokw", target.c_name)
            } else {
                target.c_name.clone()
            };
            let kw_count = target.kwfast_kw_names.len();
            let target_part = self.file_part(target.file_id);
            // Always validate receiver class + mixin epoch + method entry in patch mode (prevents extend/prepend/stub_const bypass).
            let needs_direct_guard = self.patch_mode();
            if target_part != ctx.part {
                self.part_needed_externs
                    .insert(format!("pub static mut {}: u8;", target_ov));
                let mut sig_parts = vec!["self_val: VALUE".to_string(), "__rubun_dst_io: VALUE".to_string()];
                for i in 0..total_pos {
                    sig_parts.push(format!("p_{}: VALUE", i));
                }
                for i in 0..kw_count {
                    sig_parts.push(format!("k_{}: VALUE", i));
                }
                self.part_needed_externs.insert(format!(
                    "pub fn {}({}) -> VALUE;",
                    kw_into_name,
                    sig_parts.join(", ")
                ));
                if needs_direct_guard {
                    if target.has_nokw_fast_entry {
                        let mut nsig = vec!["self_val: VALUE".to_string()];
                        for i in 0..target.fixed_arity {
                            nsig.push(format!("p_{}: VALUE", i));
                        }
                        self.part_needed_externs.insert(format!(
                            "pub fn {}({}) -> VALUE;",
                            expected_mt_fn,
                            nsig.join(", ")
                        ));
                    } else {
                        self.part_needed_externs.insert(format!(
                            "pub fn {}(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE;",
                            expected_mt_fn
                        ));
                    }
                }
            }
            let target_recv = match call.receiver() {
                Some(r) => self.emit_expr(ctx, &r),
                None => ctx.self_expr.clone(),
            };
            let pos_vals: Vec<String> = pos_args.iter().map(|a| self.emit_expr(ctx, a)).collect();
            let mut kw_vals: Vec<String> = vec!["QUNDEF".to_string(); kw_count];
            let mut passed_evaled: Vec<(String, String)> = Vec::with_capacity(passed_kws.len());
            for ((kname, vnode), slot) in passed_kws.iter().zip(kw_slot_for_passed.iter()) {
                let vv = self.emit_expr(ctx, vnode);
                kw_vals[*slot] = vv.clone();
                passed_evaled.push((kname.clone(), vv));
            }
            let mid = self.intern_id(name);
            let id_ls = self.intern_id("<<");
            let t = self.next_tmp();
            let guard = if needs_direct_guard {
                let cache = self.next_tmp();
                let _ = writeln!(ctx.out, "    static mut {cache}: RubunDirectCache = RubunDirectCache::new();");
                format!(
                    "exact_str_p({outer_io}) && !obj_frozen({outer_io}) && rb_method_basic_definition_p(rb_cString, {id_ls}) != 0 && {target_ov} == 0 && rubun_direct_matches(core::ptr::addr_of_mut!({cache}), {target_recv}, {mid}, {expected_mt_fn} as *mut c_void)"
                )
            } else {
                format!(
                    "exact_str_p({outer_io}) && !obj_frozen({outer_io}) && rb_method_basic_definition_p(rb_cString, {id_ls}) != 0 && {target_ov} == 0"
                )
            };
            let mut cargs = vec![target_recv.clone(), outer_io.to_string()];
            for i in 0..total_pos {
                if i < pos_vals.len() {
                    cargs.push(pos_vals[i].clone());
                } else {
                    cargs.push("QUNDEF".to_string());
                }
            }
            cargs.extend(kw_vals);
            let _ = writeln!(ctx.out, "    let {t}: VALUE = if {guard} {{");
            let _ = writeln!(ctx.out, "        {kw_into_name}({})", cargs.join(", "));
            ctx.out.push_str("    } else {\n");
            let kh = self.next_tmp();
            let _ = writeln!(ctx.out, "        let {kh}: VALUE = rb_hash_new_capa({} as c_long);", passed_evaled.len());
            for (kname, vv) in &passed_evaled {
                let kid = self.intern_id(kname);
                let _ = writeln!(ctx.out, "        rb_hash_aset({kh}, id2sym({kid}), {vv});");
            }
            let av = self.next_tmp();
            let mut slow_args = pos_vals;
            slow_args.push(kh);
            let _ = writeln!(ctx.out, "        let {av}: [VALUE; {}] = [{}];", slow_args.len(), slow_args.join(", "));
            let _ = writeln!(
                ctx.out,
                "        let _fb_{t}: VALUE = rb_funcallv_kw({target_recv}, {mid}, {}, {av}.as_ptr(), RB_PASS_KEYWORDS);",
                slow_args.len()
            );
            let _ = writeln!(ctx.out, "        rubun_lshift({outer_io}, _fb_{t})\n    }};");
            return Some(t);
        }

        // Case 2: Fixed positional call -> `<target>_into`
        if args.iter().any(|a| a.as_keyword_hash_node().is_some()) {
            return None;
        }
        let target = if self_call {
            self.method_info(ctx).and_then(|mi| {
                if mi.is_singleton {
                    self.sema.resolve_static_singleton(&mi.owner_path, name, args.len())
                } else {
                    let found = self.sema.resolve_static_instance(&mi.owner_path, name, args.len())?;
                    if self.patch_mode()
                        && (found.owner_path != mi.owner_path
                            || (found.visibility != Visibility::Private
                                && self.sema.subclasses.contains_key(&mi.owner_path)))
                    {
                        return None;
                    }
                    Some(found)
                }
            })
        } else if let Some(rnode) = call.receiver() {
            if Self::static_const_path(&rnode) {
                let cpath = resolve_const_path_str(
                    ctx.nesting_names.last().map(std::slice::from_ref).unwrap_or_default(),
                    &rnode,
                );
                let mut found = cpath
                    .as_deref()
                    .and_then(|cp| self.sema.resolve_static_singleton(cp, name, args.len()));
                if found.is_none() && !ctx.nesting_names.is_empty() {
                    if let Some(bare) = resolve_const_path_str(&[], &rnode) {
                        found = self.sema.resolve_static_singleton(&bare, name, args.len());
                    }
                }
                found
            } else {
                None
            }
        } else {
            None
        }?;
        if !target.has_into_companion || target.arity_kind != ArityKind::Fixed || target.uses_keywords {
            return None;
        }
        if self.patch_mode() && target.owner_path.is_empty() {
            return None;
        }
        let target_ov = target.ov_sym.clone();
        let target_cname = target.c_name.clone();
        let into_name = format!("{}_into", target_cname);
        let target_fixed_arity = target.fixed_arity;
        let target_part = self.file_part(target.file_id);
        // Always validate receiver class + mixin epoch + method entry in patch mode (prevents extend/prepend/stub_const bypass).
        let needs_direct_guard = self.patch_mode();
        if target_part != ctx.part {
            self.part_needed_externs
                .insert(format!("pub static mut {}: u8;", target_ov));
            let mut sig_parts = vec!["self_val: VALUE".to_string(), "__rubun_dst_io: VALUE".to_string()];
            for i in 0..target_fixed_arity {
                sig_parts.push(format!("p_{}: VALUE", i));
            }
            self.part_needed_externs.insert(format!(
                "pub fn {}({}) -> VALUE;",
                into_name,
                sig_parts.join(", ")
            ));
            if needs_direct_guard {
                let mut dsig = vec!["self_val: VALUE".to_string()];
                for i in 0..target_fixed_arity {
                    dsig.push(format!("p_{}: VALUE", i));
                }
                self.part_needed_externs.insert(format!(
                    "pub fn {}({}) -> VALUE;",
                    target_cname,
                    dsig.join(", ")
                ));
            }
        }
        let target_recv = match call.receiver() {
            Some(r) => self.emit_expr(ctx, &r),
            None => ctx.self_expr.clone(),
        };
        let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
        let mid = self.intern_id(name);
        let id_ls = self.intern_id("<<");
        let t = self.next_tmp();
        let guard = if needs_direct_guard {
            let cache = self.next_tmp();
            let _ = writeln!(ctx.out, "    static mut {cache}: RubunDirectCache = RubunDirectCache::new();");
            format!(
                "exact_str_p({outer_io}) && !obj_frozen({outer_io}) && rb_method_basic_definition_p(rb_cString, {id_ls}) != 0 && {target_ov} == 0 && rubun_direct_matches(core::ptr::addr_of_mut!({cache}), {target_recv}, {mid}, {target_cname} as *mut c_void)"
            )
        } else {
            format!(
                "exact_str_p({outer_io}) && !obj_frozen({outer_io}) && rb_method_basic_definition_p(rb_cString, {id_ls}) != 0 && {target_ov} == 0"
            )
        };
        let mut cargs = vec![target_recv.clone(), outer_io.to_string()];
        cargs.extend(vals.iter().cloned());
        let _ = writeln!(ctx.out, "    let {t}: VALUE = if {guard} {{");
        let _ = writeln!(ctx.out, "        {into_name}({})", cargs.join(", "));
        ctx.out.push_str("    } else {\n");
        if vals.is_empty() {
            let _ = writeln!(ctx.out, "        let _fb_{t}: VALUE = rb_funcallv({target_recv}, {mid}, 0, core::ptr::null());");
        } else {
            let av = self.next_tmp();
            let _ = writeln!(ctx.out, "        let {av}: [VALUE; {}] = [{}];", vals.len(), vals.join(", "));
            let _ = writeln!(
                ctx.out,
                "        let _fb_{t}: VALUE = rb_funcallv({target_recv}, {mid}, {}, {av}.as_ptr());",
                vals.len()
            );
        }
        let _ = writeln!(ctx.out, "        rubun_lshift({outer_io}, _fb_{t})\n    }};");
        Some(t)
    }

    /// Wave 48-2: Zero-Hash static keyword devirtualization (`<target>_kwfast`).
    /// For calls with static Symbol keyword keys to a resolved AOT keyword method, passes
    /// positional and keyword values directly in C registers with zero Ruby Hash allocation
    /// and zero `rb_get_kwargs` overhead, guarded by `ov_sym == 0` (+ `rubun_direct_matches`
    /// on `expected_mt_fn` for patch-mode self/typed calls).
    fn try_emit_devirt_kw_call(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        recv: &str,
        name: &str,
        args: &[Node<'a>],
    ) -> Option<String> {
        let last = args.last()?;
        let kw_hash = last.as_keyword_hash_node()?;
        let pos_args = &args[..args.len() - 1];
        if pos_args.iter().any(|a| a.as_keyword_hash_node().is_some() || a.as_splat_node().is_some()) {
            return None;
        }
        // Extract literal Symbol keyword entries in caller source order.
        let mut passed_kws: Vec<(String, Node<'a>)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        for elem in kw_hash.elements().iter() {
            let assoc = elem.as_assoc_node()?;
            let sym = assoc.key().as_symbol_node()?;
            let kname = bytes_string(sym.unescaped());
            if !seen_keys.insert(kname.clone()) {
                return None;
            }
            passed_kws.push((kname, assoc.value()));
        }
        if passed_kws.is_empty() {
            return None;
        }

        let self_call = node.receiver().is_none()
            || node.receiver().as_ref().is_some_and(|r| r.as_self_node().is_some());
        let mut typed_recv_devirt = false;
        let target = if self_call {
            self.method_info(ctx).and_then(|mi| {
                if mi.is_singleton {
                    self.sema.resolve_static_singleton_kw(&mi.owner_path, name)
                } else {
                    let found = self.sema.resolve_static_instance_kw(&mi.owner_path, name)?;
                    if self.patch_mode()
                        && (found.owner_path != mi.owner_path
                            || (found.visibility != Visibility::Private
                                && self.sema.subclasses.contains_key(&mi.owner_path)))
                    {
                        return None;
                    }
                    Some(found)
                }
            })
        } else if let Some(rnode) = node.receiver() {
            if Self::static_const_path(&rnode) {
                let cpath = resolve_const_path_str(
                    ctx.nesting_names.last().map(std::slice::from_ref).unwrap_or_default(),
                    &rnode,
                );
                let mut found = cpath
                    .as_deref()
                    .and_then(|cp| self.sema.resolve_static_singleton_kw(cp, name));
                if found.is_none() && !ctx.nesting_names.is_empty() {
                    if let Some(bare) = resolve_const_path_str(&[], &rnode) {
                        found = self.sema.resolve_static_singleton_kw(&bare, name);
                    }
                }
                found
            } else if self.type_hints.is_some() {
                let cls = self
                    .infer_expr_type(ctx, &rnode)
                    .and_then(|t| t.concrete_class().map(|s| s.to_string()));
                let found = cls.as_deref().and_then(|c| {
                    self.sema
                        .resolve_static_instance_kw(c, name)
                        .filter(|m| m.visibility == Visibility::Public && !m.needs_cfunc_frame)
                });
                if found.is_some() {
                    typed_recv_devirt = true;
                }
                found
            } else {
                None
            }
        } else {
            None
        }?;

        if self.patch_mode() && target.owner_path.is_empty() {
            return None;
        }
        let total_pos = target.kwfast_req_pos + target.kwfast_opt_pos;
        if pos_args.len() < target.kwfast_req_pos || pos_args.len() > total_pos {
            return None;
        }
        // Map every passed keyword to its slot in `target.kwfast_kw_names`.
        // Reject unknown keys (even if target has `**kwrest`) or missing required keywords.
        let mut kw_slot_for_passed: Vec<usize> = Vec::with_capacity(passed_kws.len());
        let mut slot_filled: Vec<bool> = vec![false; target.kwfast_kw_names.len()];
        for (kname, _) in &passed_kws {
            let slot = target.kwfast_kw_names.iter().position(|k| k == kname)?;
            slot_filled[slot] = true;
            kw_slot_for_passed.push(slot);
        }
        for (slot, &is_req) in target.kwfast_req_kws.iter().enumerate() {
            if is_req && !slot_filled[slot] {
                return None;
            }
        }

        let target_ov = target.ov_sym.clone();
        let kwfast_name = format!("{}_kwfast", target.c_name);
        let has_nokw = target.has_nokw_fast_entry;
        let expected_mt_fn = if has_nokw {
            format!("{}_nokw", target.c_name)
        } else {
            target.c_name.clone()
        };
        let nokw_arity = target.fixed_arity;
        let kw_count = target.kwfast_kw_names.len();
        let target_part = self.file_part(target.file_id);
        // Always validate receiver class + mixin epoch + method entry in patch mode (prevents extend/prepend/stub_const bypass).
        let needs_direct_guard = self.patch_mode() || typed_recv_devirt;

        if target_part != ctx.part {
            self.part_needed_externs
                .insert(format!("pub static mut {}: u8;", target_ov));
            let mut sig_parts = vec!["self_val: VALUE".to_string()];
            for i in 0..total_pos {
                sig_parts.push(format!("p_{}: VALUE", i));
            }
            for i in 0..kw_count {
                sig_parts.push(format!("k_{}: VALUE", i));
            }
            self.part_needed_externs.insert(format!(
                "pub fn {}({}) -> VALUE;",
                kwfast_name,
                sig_parts.join(", ")
            ));
            if needs_direct_guard {
                let mt_proto = if has_nokw {
                    let mut sp = vec!["self_val: VALUE".to_string()];
                    for i in 0..nokw_arity {
                        sp.push(format!("p_{}: VALUE", i));
                    }
                    format!("pub fn {}({}) -> VALUE;", expected_mt_fn, sp.join(", "))
                } else {
                    format!(
                        "pub fn {}(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE;",
                        expected_mt_fn
                    )
                };
                self.part_needed_externs.insert(mt_proto);
            }
        }

        // Evaluate positional args and keyword value expressions ONCE in exact Ruby source order!
        let pos_vals: Vec<String> = pos_args
            .iter()
            .map(|a| {
                let v = self.emit_expr(ctx, a);
                self.bind_tmp(ctx, &v)
            })
            .collect();
        let mut kw_vals_in_order: Vec<(String, String)> = Vec::with_capacity(passed_kws.len());
        let mut kw_slot_vars: Vec<String> = vec!["QUNDEF".to_string(); kw_count];
        for ((kname, vnode), &slot) in passed_kws.iter().zip(kw_slot_for_passed.iter()) {
            let v = self.emit_expr(ctx, vnode);
            let vt = self.bind_tmp(ctx, &v);
            kw_slot_vars[slot] = vt.clone();
            kw_vals_in_order.push((kname.clone(), vt));
        }

        let mid = self.intern_id(name);
        let t = self.next_tmp();
        let guard = if needs_direct_guard {
            let cache = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    static mut {cache}: RubunDirectCache = RubunDirectCache::new();"
            );
            format!(
                "{target_ov} == 0 && rubun_direct_matches(core::ptr::addr_of_mut!({cache}), {recv}, {mid}, {expected_mt_fn} as *mut c_void)"
            )
        } else {
            format!("{target_ov} == 0")
        };

        let mut fast_args = Vec::with_capacity(1 + total_pos + kw_count);
        fast_args.push(recv.to_string());
        for i in 0..total_pos {
            if i < pos_vals.len() {
                fast_args.push(pos_vals[i].clone());
            } else {
                fast_args.push("QUNDEF".to_string());
            }
        }
        for kv in &kw_slot_vars {
            fast_args.push(kv.clone());
        }

        let _ = writeln!(ctx.out, "    let {t}: VALUE = if {guard} {{");
        let _ = writeln!(ctx.out, "        {kwfast_name}({})", fast_args.join(", "));
        ctx.out.push_str("    } else {\n");
        let kh = self.next_tmp();
        let _ = writeln!(
            ctx.out,
            "        let {kh}: VALUE = rb_hash_new_capa({} as c_long);",
            kw_vals_in_order.len()
        );
        for (kname, vt) in &kw_vals_in_order {
            let kid = self.intern_id(kname);
            let _ = writeln!(ctx.out, "        rb_hash_aset({kh}, id2sym({kid}), {vt});");
        }
        let mut slow_args = pos_vals;
        slow_args.push(kh);
        let av = self.next_tmp();
        let _ = writeln!(
            ctx.out,
            "        let {av}: [VALUE; {}] = [{}];",
            slow_args.len(),
            slow_args.join(", ")
        );
        let _ = writeln!(
            ctx.out,
            "        rb_funcallv_kw({recv}, {mid}, {}, {av}.as_ptr(), RB_PASS_KEYWORDS)",
            slow_args.len()
        );
        ctx.out.push_str("    };\n");
        Some(t)
    }

    fn emit_ic_call(
        &mut self,
        ctx: &mut Ctx,
        recv: &str,
        name: &str,
        args: &[Node<'a>],
        has_splat: bool,
        has_kw: bool,
        return_rhs: bool,
        use_typed_ar_ic: bool,
        allow_schema_ar_ic: bool,
    ) -> String {
        let mid = self.intern_id(name);
        let t = self.next_tmp();

        if !has_splat && !has_kw {
            let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
            // Route candidate ActiveRecord column readers (auto-discovered zero-config from
            // `db/schema.rb` or `--type-hints`) through the compact 64B 2-slot `RubunArIC`.
            // Because `RubunArIC` caches both ActiveRecord column readers AND non-AR AOT/ivar
            // targets in its 2 polymorphic slots, we do not exclude schema columns that share
            // a name with a user AOT method elsewhere in the codebase; `allow_schema_ar_ic`
            // already guards non-AR `self` calls and obvious non-AR receivers.
            let explicit_recv = recv != ctx.self_expr;
            let ar_candidate_name = !name.ends_with('!')
                && !name.ends_with('=')
                && !name.ends_with('?')
                && !crate::type_hints::is_core_non_ar_col_name(name);
            let is_aot_name = self.sema.aot_method_names.contains(name);
            let use_schema_ar_ic = vals.is_empty()
                && allow_schema_ar_ic
                && ar_candidate_name
                && self.schema_columns.contains(name);
            let use_struct_ar_ic = vals.is_empty()
                && explicit_recv
                && ar_candidate_name
                && self.sema.struct_member_names.contains(name);
            let use_fallback_erb_ar_ic = ctx.in_erb
                && self.schema_columns.is_empty()
                && vals.is_empty()
                && explicit_recv
                && allow_schema_ar_ic
                && ar_candidate_name;
            if vals.is_empty()
                && (use_typed_ar_ic || use_schema_ar_ic || use_struct_ar_ic || use_fallback_erb_ar_ic)
            {
                let ic = self.next_ic();
                let _ = writeln!(ctx.out, "    static mut {}: RubunArIC = RubunArIC::new();", ic);
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = rubun_ar_ic_call(core::ptr::addr_of_mut!({}), {}, {});",
                    t, ic, recv, mid
                );
                return t;
            }
            if !is_aot_name {
                match vals.len() {
                    0 => {
                        let _ = writeln!(
                            ctx.out,
                            "    let {}: VALUE = rb_funcallv({}, {}, 0, core::ptr::null());",
                            t, recv, mid
                        );
                    }
                    1 => {
                        let av = self.next_tmp();
                        let _ = writeln!(ctx.out, "    let {}: VALUE = {};", av, vals[0]);
                        let _ = writeln!(
                            ctx.out,
                            "    let {}: VALUE = rb_funcallv({}, {}, 1, &{});",
                            t, recv, mid, av
                        );
                        if return_rhs {
                            let _ = writeln!(ctx.out, "    let _ = {};", t);
                            return av;
                        }
                    }
                    _ => {
                        let av = self.next_tmp();
                        let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                        let _ = writeln!(
                            ctx.out,
                            "    let {}: VALUE = rb_funcallv({}, {}, {}, {}.as_ptr());",
                            t,
                            recv,
                            mid,
                            vals.len(),
                            av
                        );
                    }
                }
                return t;
            }

            let ic = self.next_ic();
            let _ = writeln!(ctx.out, "    static mut {}: RubunIC = RubunIC::new();", ic);
            match vals.len() {
                0 => {
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = rubun_ic_call0(core::ptr::addr_of_mut!({}), {}, {});",
                        t, ic, recv, mid
                    );
                }
                1 => {
                    let av = self.next_tmp();
                    let _ = writeln!(ctx.out, "    let {}: VALUE = {};", av, vals[0]);
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = rubun_ic_call1(core::ptr::addr_of_mut!({}), {}, {}, {});",
                        t, ic, recv, mid, av
                    );
                    if return_rhs {
                        let _ = writeln!(ctx.out, "    let _ = {};", t);
                        return av;
                    }
                }
                2 => {
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = rubun_ic_call2(core::ptr::addr_of_mut!({}), {}, {}, {}, {});",
                        t, ic, recv, mid, vals[0], vals[1]
                    );
                }
                3 => {
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = rubun_ic_call3(core::ptr::addr_of_mut!({}), {}, {}, {}, {}, {});",
                        t, ic, recv, mid, vals[0], vals[1], vals[2]
                    );
                }
                4 => {
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = rubun_ic_call4(core::ptr::addr_of_mut!({}), {}, {}, {}, {}, {}, {});",
                        t, ic, recv, mid, vals[0], vals[1], vals[2], vals[3]
                    );
                }
                _ => {
                    let av = self.next_tmp();
                    let _ = writeln!(ctx.out, "    let mut {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = rubun_ic_callv(core::ptr::addr_of_mut!({}), {}, {}, {}, {}.as_mut_ptr(), 0);",
                        t, ic, recv, mid, vals.len(), av
                    );
                }
            }
            return t;
        }

        if !has_splat && has_kw {
            let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
            let av = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_funcallv_kw({}, {}, {}, {}.as_ptr(), RB_PASS_KEYWORDS);",
                t,
                recv,
                mid,
                vals.len(),
                av
            );
            return t;
        }

        let arg_ary = self.next_tmp();
        let _ = writeln!(
            ctx.out,
            "    let {}: VALUE = rb_ary_new_capa({} as c_long);",
            arg_ary,
            args.len()
        );
        let mut kw_flag = "RB_NO_KEYWORDS";
        for (i, a) in args.iter().enumerate() {
            if let Some(sp) = a.as_splat_node() {
                let sv = match sp.expression() {
                    Some(e) => self.emit_expr(ctx, &e),
                    None => "QNIL".to_string(),
                };
                let _ = writeln!(ctx.out, "    rubun_concat_splat({}, {});", arg_ary, sv);
            } else if a.as_keyword_hash_node().is_some() && i + 1 == args.len() {
                kw_flag = "RB_PASS_KEYWORDS";
                let av = self.emit_expr(ctx, a);
                let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
            } else {
                let av = self.emit_expr(ctx, a);
                let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
            }
        }
        let _ = writeln!(
            ctx.out,
            "    let {}: VALUE = rb_funcallv_kw({}, {}, rarray_len({}) as c_int, rarray_const_ptr({}), {});\n    core::hint::black_box({});",
            t, recv, mid, arg_ary, arg_ary, kw_flag, arg_ary
        );
        t
    }

    // ── Inlined Block Loops ─────────────────────────────────────────────────

    fn try_emit_fused_string_kernel(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        fk: FusedStringKernel<'a>,
    ) -> Option<String> {
        match fk {
            FusedStringKernel::FirstPresentLine { recv, strip_out, uses_as_present } => {
                let rv = self.emit_expr(ctx, &recv);
                let rtmp = self.bind_tmp(ctx, &rv);
                let res = self.next_tmp();
                let _ = writeln!(
                    ctx.out,
                    "    let mut {res}: VALUE = rubun_str_first_present_line({rtmp}, {strip_out});"
                );
                let _ = writeln!(ctx.out, "    if {res} == QUNDEF {{");
                let id_el = self.intern_id("each_line");
                let _ = writeln!(
                    ctx.out,
                    "        let _el = rb_funcallv({rtmp}, {id_el}, 0, core::ptr::null());"
                );
                if strip_out {
                    let id_map = self.intern_id("map");
                    let id_strip = self.intern_id("strip");
                    let id_to_proc = self.intern_id("to_proc");
                    let _ = writeln!(
                        ctx.out,
                        "        let _p_strip = rb_funcallv(id2sym({id_strip}), {id_to_proc}, 0, core::ptr::null());"
                    );
                    let _ = writeln!(
                        ctx.out,
                        "        let _mapped = rb_funcall_with_block_kw(_el, {id_map}, 0, core::ptr::null(), _p_strip, RB_NO_KEYWORDS);"
                    );
                    if uses_as_present {
                        let fb = self.emit_inlined_fallback(ctx, node, "_mapped", None);
                        let _ = writeln!(ctx.out, "        {res} = {fb};");
                    } else {
                        let id_find = self.intern_id("find");
                        let id_present = self.intern_id("present?");
                        let _ = writeln!(
                            ctx.out,
                            "        let _p_pres = rb_funcallv(id2sym({id_present}), {id_to_proc}, 0, core::ptr::null());"
                        );
                        let _ = writeln!(
                            ctx.out,
                            "        {res} = rb_funcall_with_block_kw(_mapped, {id_find}, 0, core::ptr::null(), _p_pres, RB_NO_KEYWORDS);"
                        );
                    }
                } else {
                    let fb = self.emit_inlined_fallback(ctx, node, "_el", None);
                    let _ = writeln!(ctx.out, "        {res} = {fb};");
                }
                ctx.out.push_str("    }\n");
                Some(res)
            }
            FusedStringKernel::StripDowncase(recv) => {
                let rv = self.emit_expr(ctx, &recv);
                Some(self.bind_tmp(ctx, &format!("rubun_str_strip_downcase({rv})")))
            }
            FusedStringKernel::StripUpcase(recv) => {
                let rv = self.emit_expr(ctx, &recv);
                Some(self.bind_tmp(ctx, &format!("rubun_str_strip_upcase({rv})")))
            }
            FusedStringKernel::SubPrefixCharWs { recv, ch } => {
                if self.method_info(ctx).map_or(true, |mi| mi.reads_backref) {
                    return None;
                }
                let rv = self.emit_expr(ctx, &recv);
                let rtmp = self.bind_tmp(ctx, &rv);
                let res = self.next_tmp();
                let _ = writeln!(
                    ctx.out,
                    "    let mut {res}: VALUE = rubun_str_sub_prefix_char_ws({rtmp}, {}u8);",
                    ch
                );
                let _ = writeln!(ctx.out, "    if {res} == QUNDEF {{");
                let fb = self.emit_call_with_recv(ctx, node, &rtmp);
                let _ = writeln!(ctx.out, "        {res} = {fb};\n    }}");
                Some(res)
            }
            FusedStringKernel::SplitPipeline { recv, sep, flags, uses_as_mod } => {
                let rv = self.emit_expr(ctx, &recv);
                let rtmp = self.bind_tmp(ctx, &rv);
                let res = self.next_tmp();
                let _ = writeln!(
                    ctx.out,
                    "    let mut {res}: VALUE = rubun_str_split_pipeline50({rtmp}, {sep}u8, {flags}u32);"
                );
                let _ = writeln!(ctx.out, "    if {res} == QUNDEF {{");
                let sep_lit = self.intern_fstr(&[sep]);
                let id_split = self.intern_id("split");
                let id_to_proc = self.intern_id("to_proc");
                let _ = writeln!(ctx.out, "        let mut _sp_cur: VALUE = {rtmp};");
                if (flags & (1 << 0)) != 0 {
                    let id_tos = self.intern_id("to_s");
                    let _ = writeln!(ctx.out, "        _sp_cur = rb_funcallv(_sp_cur, {id_tos}, 0, core::ptr::null());");
                }
                let _ = writeln!(ctx.out, "        let _sp_sep = {sep_lit};");
                let _ = writeln!(ctx.out, "        _sp_cur = rb_funcallv(_sp_cur, {id_split}, 1, &_sp_sep);");
                if (flags & (1 << 1)) != 0 {
                    let id_map = self.intern_id("map");
                    let id_strip = self.intern_id("strip");
                    let _ = writeln!(ctx.out, "        let _sp_p1 = rb_funcallv(id2sym({id_strip}), {id_to_proc}, 0, core::ptr::null());");
                    let _ = writeln!(ctx.out, "        _sp_cur = rb_funcall_with_block_kw(_sp_cur, {id_map}, 0, core::ptr::null(), _sp_p1, RB_NO_KEYWORDS);");
                }
                if (flags & (1 << 2)) != 0 {
                    let id_map = self.intern_id("map");
                    let id_down = self.intern_id("downcase");
                    let _ = writeln!(ctx.out, "        let _sp_p2 = rb_funcallv(id2sym({id_down}), {id_to_proc}, 0, core::ptr::null());");
                    let _ = writeln!(ctx.out, "        _sp_cur = rb_funcall_with_block_kw(_sp_cur, {id_map}, 0, core::ptr::null(), _sp_p2, RB_NO_KEYWORDS);");
                }
                if (flags & (1 << 4)) != 0 {
                    if uses_as_mod {
                        let id_as = self.intern_id("ActiveSupport");
                        let id_blk = self.intern_id("blank?");
                        let _ = writeln!(ctx.out, "        let _sp_as = rb_const_get(rb_cObject, {id_as});");
                        let _ = writeln!(ctx.out, "        let _sp_ary = rubun_to_ary_for_masgn(_sp_cur);");
                        let _ = writeln!(ctx.out, "        let _sp_out = rb_ary_new_capa(rarray_len(_sp_ary) as c_long);");
                        let _ = writeln!(ctx.out, "        for _spi in 0..rarray_len(_sp_ary) {{ let _sp_el = rarray_aref(_sp_ary, _spi); if !rtest(rb_funcallv(_sp_as, {id_blk}, 1, &_sp_el)) {{ rb_ary_push(_sp_out, _sp_el); }} }}");
                        let _ = writeln!(ctx.out, "        _sp_cur = _sp_out;");
                    } else {
                        let id_rej = self.intern_id("reject");
                        let id_blk = self.intern_id("blank?");
                        let _ = writeln!(ctx.out, "        let _sp_p3 = rb_funcallv(id2sym({id_blk}), {id_to_proc}, 0, core::ptr::null());");
                        let _ = writeln!(ctx.out, "        _sp_cur = rb_funcall_with_block_kw(_sp_cur, {id_rej}, 0, core::ptr::null(), _sp_p3, RB_NO_KEYWORDS);");
                    }
                } else if (flags & (1 << 3)) != 0 {
                    let id_rej = self.intern_id("reject");
                    let id_emp = self.intern_id("empty?");
                    let _ = writeln!(ctx.out, "        let _sp_p3 = rb_funcallv(id2sym({id_emp}), {id_to_proc}, 0, core::ptr::null());");
                    let _ = writeln!(ctx.out, "        _sp_cur = rb_funcall_with_block_kw(_sp_cur, {id_rej}, 0, core::ptr::null(), _sp_p3, RB_NO_KEYWORDS);");
                }
                if (flags & (1 << 5)) != 0 {
                    let id_uniq = self.intern_id("uniq");
                    let _ = writeln!(ctx.out, "        _sp_cur = rb_funcallv(_sp_cur, {id_uniq}, 0, core::ptr::null());");
                }
                let _ = writeln!(ctx.out, "        {res} = _sp_cur;\n    }}");
                Some(res)
            }
            FusedStringKernel::SplitSingleByte { recv, sep } => {
                let rv = self.emit_expr(ctx, &recv);
                let rtmp = self.bind_tmp(ctx, &rv);
                let res = self.next_tmp();
                let _ = writeln!(
                    ctx.out,
                    "    let mut {res}: VALUE = rubun_str_split_byte({rtmp}, {}u8);",
                    sep
                );
                let _ = writeln!(ctx.out, "    if {res} == QUNDEF {{");
                let fb = self.emit_call_with_recv(ctx, node, &rtmp);
                let _ = writeln!(ctx.out, "        {res} = {fb};\n    }}");
                Some(res)
            }
            FusedStringKernel::AryBlockPass { recv, kind, .. } => {
                let rv = self.emit_expr(ctx, &recv);
                let rtmp = self.bind_tmp(ctx, &rv);
                let helper = match kind {
                    AryBlockPassKind::RejectBlank => "rubun_ary_reject_blank",
                    AryBlockPassKind::SelectPresent => "rubun_ary_select_present",
                    AryBlockPassKind::MapStrip => "rubun_ary_map_strip",
                    AryBlockPassKind::MapToS => "rubun_ary_map_to_s",
                };
                let res = self.next_tmp();
                let _ = writeln!(ctx.out, "    let mut {res}: VALUE = {helper}({rtmp});");
                let _ = writeln!(ctx.out, "    if {res} == QUNDEF {{");
                let fb = if node.block().and_then(|b| b.as_block_argument_node()).is_some() {
                    self.emit_block_pass_call_with_recv_ex(ctx, node, &rtmp, false)
                } else {
                    self.emit_inlined_fallback(ctx, node, &rtmp, None)
                };
                let _ = writeln!(ctx.out, "        {res} = {fb};\n    }}");
                Some(res)
            }
        }
    }

    fn emit_chunked_caller_locations_find(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        cl_call: &CallNode<'a>,
        bnode: &BlockNode<'a>,
    ) -> String {
        let (p0_name, mut b_locals) = match bnode.parameters() {
            Some(bp) if bp.as_it_parameters_node().is_some() => {
                let mut s = HashSet::new();
                s.insert("__rubun_it".to_string());
                (Some("__rubun_it".to_string()), s)
            }
            Some(bp) if bp.as_numbered_parameters_node().is_some() => {
                let mut s = HashSet::new();
                s.insert("_1".to_string());
                (Some("_1".to_string()), s)
            }
            Some(bp) if bp.as_block_parameters_node().is_some() => {
                let mut req0 = None;
                let mut s = HashSet::new();
                let bparams = bp.as_block_parameters_node().unwrap();
                if let Some(ps) = bparams.parameters() {
                    if let Some(rp) = ps.requireds().first().and_then(|r| r.as_required_parameter_node()) {
                        let nm = cid_string(rp.name());
                        s.insert(nm.clone());
                        req0 = Some(nm);
                    }
                }
                for bl in bparams.locals().iter() {
                    if let Some(blv) = bl.as_block_local_variable_node() {
                        s.insert(cid_string(blv.name()));
                    }
                }
                (req0, s)
            }
            _ => (None, HashSet::new()),
        };
        for lv in bnode.locals().iter() {
            let lvs = cid_string(lv);
            if !ctx.local_vars.contains(&lvs) && !ctx.block_locals.contains(&lvs) {
                b_locals.insert(lvs);
            }
        }
        b_locals.retain(|lv| !ctx.captured_map.contains_key(lv));
        let mut bl_sorted: Vec<&String> = b_locals.iter().collect();
        bl_sorted.sort();

        let start_val = if let Some(args) = cl_call.arguments() {
            if let Some(a0) = args.arguments().first() {
                let ev = self.emit_expr(ctx, &a0);
                Some(self.bind_tmp(ctx, &ev))
            } else {
                None
            }
        } else {
            None
        };

        let id_cl = self.intern_id("caller_locations");
        let id_ecl = self.intern_id("each_caller_location");
        let id_find = self.intern_id(cid_str(&node.name()));
        let id_each = self.intern_id("each");
        let res = self.next_tmp();
        let se = ctx.self_expr.clone();

        // Collect outer locals referenced by the block so we can pass them in a tiny GC-safe env
        // to `Thread.each_caller_location` (O(depth) single-pass walk, zero intermediate Array allocs).
        let lazy_vars: Vec<String> = if ctx.env_var.is_none() {
            self.method_info(ctx)
                .map(|mi| {
                    let mut v: Vec<String> = mi.inlined_captured_locals.iter().cloned().collect();
                    v.sort();
                    v
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        // Emit the C callback for `Thread.each_caller_location`
        let cb_name = self.next_helper();
        let mut bctx = ctx.clone();
        bctx.self_expr = "b_self".to_string();
        bctx.has_frame = false;
        bctx.in_rescue_cb = false;
        bctx.in_c_block = true;
        bctx.in_lambda = false;
        bctx.loop_stack.clear();
        bctx.out = String::new();

        // Slot 0 = self, Slot 1 = remaining skip count, Slot 2 = outer_env (if ctx.env_var) OR lazy_vars[0..]
        let has_outer_env = ctx.env_var.is_some();
        if has_outer_env {
            bctx.env_var = Some("b_outer_env".to_string());
        } else if !lazy_vars.is_empty() {
            let mut lazy_map = HashMap::new();
            for (i, lv) in lazy_vars.iter().enumerate() {
                lazy_map.insert(lv.clone(), (0usize, i + 2));
            }
            bctx.env_var = Some("data".to_string());
            bctx.env_depth = 0;
            bctx.captured_map = lazy_map;
        } else {
            bctx.env_var = None;
        }
        bctx.block_locals = b_locals.clone();
        bctx.block_locals.retain(|lv| !bctx.captured_map.contains_key(lv));

        bctx.out.push_str("    let b_self: VALUE = rubun_env_get(data, 0);\n");
        bctx.out.push_str("    let _skip: i64 = fix2long(rubun_env_get(data, 1));\n");
        bctx.out.push_str("    if _skip > 0 { rubun_env_set(data, 1, long2fix(_skip - 1)); return QNIL; }\n");
        if has_outer_env {
            bctx.out.push_str("    let b_outer_env: VALUE = rubun_env_get(data, 2);\n");
        }
        for lv in &bl_sorted {
            if !bctx.captured_map.contains_key(*lv) {
                let _ = writeln!(bctx.out, "    let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
            }
        }
        let saved_ienv = self.push_inlined_iter_env(&mut bctx, bnode);
        if let Some(ref p0) = p0_name {
            let _ = writeln!(bctx.out, "    {};", self.emit_inlined_param_write(&bctx, p0, "_yielded_arg"));
        }
        let er = self.next_tmp();
        let body_val = match bnode.body() {
            Some(b) => self.emit_expr(&mut bctx, &b),
            None => "QNIL".to_string(),
        };
        Self::pop_inlined_iter_env(&mut bctx, saved_ienv);
        let _ = writeln!(bctx.out, "    let {er}: VALUE = {body_val};");
        let _ = writeln!(bctx.out, "    if rtest({er}) {{ rb_iter_break_value(_yielded_arg); }}");
        bctx.out.push_str("    QNIL\n");

        let mut h = String::with_capacity(bctx.out.len() + 128);
        let _ = writeln!(
            h,
            "\nunsafe extern \"C\" fn {cb_name}(_yielded_arg: VALUE, data: VALUE, _argc: c_int, _argv: *const VALUE, _blockarg: VALUE) -> VALUE {{"
        );
        h.push_str(&bctx.out);
        h.push_str("}\n");
        self.part_defs[ctx.part].push_str(&h);

        let _ = writeln!(ctx.out, "    let mut {res}: VALUE = QNIL;");
        let mut cond = format!(
            "rubun_caller_loc_clean != 0 && rb_method_basic_definition_p(rb_cArray, {id_find}) != 0 && rb_method_basic_definition_p(rb_cArray, {id_each}) != 0"
        );
        if let Some(ref sv) = start_val {
            cond.push_str(&format!(" && fixnum_p({sv}) && fix2long({sv}) >= 1"));
        }
        let _ = writeln!(ctx.out, "    if {cond} {{");
        let skip_expr = match &start_val {
            Some(sv) => format!("fix2long({sv}) - 1"),
            None => "0i64".to_string(),
        };
        let env_slots = if has_outer_env { 3 } else { lazy_vars.len() + 2 };
        let lenv = self.next_tmp();
        let _ = writeln!(ctx.out, "        let {lenv}: VALUE = rubun_env_new({env_slots}, {se});");
        let _ = writeln!(ctx.out, "        rubun_env_set({lenv}, 1, long2fix({skip_expr}));");
        if let Some(ref oenv) = ctx.env_var {
            let _ = writeln!(ctx.out, "        rubun_env_set({lenv}, 2, {oenv});");
        } else {
            for (i, lv) in lazy_vars.iter().enumerate() {
                let _ = writeln!(ctx.out, "        rubun_env_set({lenv}, {}, {});", i + 2, self.lvar_lvalue(ctx, lv));
            }
        }
        let _ = writeln!(
            ctx.out,
            "        {res} = rb_block_call_kw(rb_cThread, {id_ecl}, 0, core::ptr::null(), {cb_name}, {lenv}, RB_NO_KEYWORDS);"
        );
        if !has_outer_env {
            for (i, lv) in lazy_vars.iter().enumerate() {
                let w = self.emit_lvar_write(ctx, lv, &format!("rubun_env_get({lenv}, {})", i + 2));
                let _ = writeln!(ctx.out, "        {w};");
            }
        }
        let _ = writeln!(ctx.out, "    }} else {{");
        if let Some(ref sv) = start_val {
            let _ = writeln!(ctx.out, "        let _cl_all: VALUE = rb_funcallv({se}, {id_cl}, 1, &{sv});");
        } else {
            let _ = writeln!(ctx.out, "        let _cl_all: VALUE = rb_funcallv({se}, {id_cl}, 0, core::ptr::null());");
        }
        let fb = self.emit_inlined_fallback(ctx, node, "_cl_all", None);
        let _ = writeln!(ctx.out, "        {res} = {fb};");
        let _ = writeln!(ctx.out, "    }}");
        res
    }

    fn emit_inlined_block_call(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> String {
        let m = cid_string(node.name());
        let bnode = node.block().unwrap().as_block_node().unwrap();
        let (req_names, mut b_locals) = match bnode.parameters() {
            Some(bp) if bp.as_it_parameters_node().is_some() => {
                let mut s = HashSet::new();
                s.insert("__rubun_it".to_string());
                (vec!["__rubun_it".to_string()], s)
            }
            Some(bp) if bp.as_numbered_parameters_node().is_some() => {
                let np = bp.as_numbered_parameters_node().unwrap();
                let mut reqs = Vec::new();
                let mut s = HashSet::new();
                for k in 1..=np.maximum() {
                    let nm = format!("_{}", k);
                    reqs.push(nm.clone());
                    s.insert(nm);
                }
                (reqs, s)
            }
            Some(bp) if bp.as_block_parameters_node().is_some() => {
                let mut reqs = Vec::new();
                let bparams = bp.as_block_parameters_node().unwrap();
                if let Some(ps) = bparams.parameters() {
                    for r in ps.requireds().iter() {
                        if let Some(rp) = r.as_required_parameter_node() {
                            reqs.push(cid_string(rp.name()));
                        }
                    }
                }
                let mut s: HashSet<String> = reqs.iter().cloned().collect();
                for bl in bparams.locals().iter() {
                    if let Some(blv) = bl.as_block_local_variable_node() {
                        s.insert(cid_string(blv.name()));
                    }
                }
                (reqs, s)
            }
            _ => (Vec::new(), HashSet::new()),
        };
        for lv in bnode.locals().iter() {
            let lvs = cid_string(lv);
            if !ctx.local_vars.contains(&lvs) && !ctx.block_locals.contains(&lvs) {
                b_locals.insert(lvs);
            }
        }
        b_locals.retain(|lv| !ctx.captured_map.contains_key(lv));

        // Wave 51: Detect unaliased `<inner>.compact.<iter> { ... }` to skip intermediate
        // `.compact` Array allocation and skip `nil` elements inline during iteration.
        let fused_compact_inner: Option<Node<'a>> = if !node.is_safe_navigation()
            && matches!(
                m.as_str(),
                "map"
                    | "collect"
                    | "flat_map"
                    | "collect_concat"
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
                    | "uniq"
                    | "group_by"
                    | "to_h"
                    | "to_set"
                    | "index_by"
                    | "sum"
                    | "min_by"
                    | "max_by"
                    | "partition"
                    | "reduce"
                    | "inject"
                    | "each_with_object"
            )
        {
            node.receiver().and_then(|r| r.as_call_node()).and_then(|rc| {
                if cid_str(&rc.name()) == "compact"
                    && rc.arguments().is_none()
                    && rc.block().is_none()
                    && !rc.is_safe_navigation()
                {
                    let inner = rc.receiver()?;
                    if self.can_fuse_compact_recv(ctx, &inner) {
                        Some(inner)
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
        } else {
            None
        };
        let fused_compact = fused_compact_inner.is_some();

        // Wave 60: Detect fused Enumerator chains:
        //   - `<inner>.combination(2).{count,each,any?,all?,none?} { |a, b| ... }`
        //   - `<inner>.each_cons(2).{each,any?,all?,none?,count,select,filter,reject,map,collect,filter_map} { |a, b| ... }`
        //   - `<inner>.each_with_index.{sum,map,collect,filter_map,count,any?,all?,none?,each} { |el, idx| ... }`
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum FusedChain60 {
            None,
            Compact,
            Comb2,
            Cons2,
            Ewi,
        }
        let mut fused_chain = if fused_compact {
            FusedChain60::Compact
        } else {
            FusedChain60::None
        };
        let mut fused_inner: Option<Node<'a>> = fused_compact_inner;
        if fused_chain == FusedChain60::None && !node.is_safe_navigation() && req_names.len() <= 2 {
            if let Some(rc) = node.receiver().and_then(|r| r.as_call_node()) {
                if rc.block().is_none() && !rc.is_safe_navigation() {
                    let rname = cid_str(&rc.name());
                    if rname == "combination"
                        && matches!(m.as_str(), "count" | "each" | "any?" | "all?" | "none?")
                    {
                        let is_arg2 = rc.arguments().is_some_and(|a| {
                            a.arguments().len() == 1
                                && a.arguments()
                                    .first()
                                    .and_then(|n| n.as_integer_node())
                                    .and_then(|i| integer_to_i64(&i.value()))
                                    == Some(2)
                        });
                        if is_arg2 {
                            if let Some(inner) = rc.receiver() {
                                fused_chain = FusedChain60::Comb2;
                                fused_inner = Some(inner);
                            }
                        }
                    } else if rname == "each_cons"
                        && matches!(
                            m.as_str(),
                            "each"
                                | "any?"
                                | "all?"
                                | "none?"
                                | "count"
                                | "select"
                                | "filter"
                                | "reject"
                                | "map"
                                | "collect"
                                | "filter_map"
                        )
                    {
                        let is_arg2 = rc.arguments().is_some_and(|a| {
                            a.arguments().len() == 1
                                && a.arguments()
                                    .first()
                                    .and_then(|n| n.as_integer_node())
                                    .and_then(|i| integer_to_i64(&i.value()))
                                    == Some(2)
                        });
                        if is_arg2 {
                            if let Some(inner) = rc.receiver() {
                                fused_chain = FusedChain60::Cons2;
                                fused_inner = Some(inner);
                            }
                        }
                    } else if rname == "each_with_index"
                        && rc.arguments().is_none()
                        && matches!(
                            m.as_str(),
                            "sum"
                                | "map"
                                | "collect"
                                | "filter_map"
                                | "to_h"
                                | "count"
                                | "any?"
                                | "all?"
                                | "none?"
                                | "each"
                        )
                    {
                        if let Some(inner) = rc.receiver() {
                            fused_chain = FusedChain60::Ewi;
                            fused_inner = Some(inner);
                        }
                    }
                }
            }
        }

        // Always snapshot recv (and upto/downto limit) into fresh immutable temps so
        // block parameters/locals with the same name (e.g. `hash.reject { |hash| ... }`)
        // or reassignments inside the block (`arr.each { |x| arr = nil }`) never shadow
        // or clobber the iterated receiver inside the loop body.
        let recv_raw = if let Some(ref inner) = fused_inner {
            self.emit_expr(ctx, inner)
        } else {
            self.emit_expr(ctx, &node.receiver().unwrap())
        };
        let recv = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {}: VALUE = {};", recv, recv_raw);
        let res = self.next_tmp();
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = QNIL;", res);
        if node.is_safe_navigation() {
            let _ = writeln!(ctx.out, "    if !nil_p({}) {{", recv);
        }
        let arg0 = if matches!(m.as_str(), "upto" | "downto" | "each_with_object" | "reduce" | "inject" | "combination" | "each_cons")
            || (m == "sum" && node.arguments().is_some())
        {
            let a0_raw = self.emit_expr(ctx, &node.arguments().unwrap().arguments().first().unwrap());
            let a0 = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = {};", a0, a0_raw);
            Some(a0)
        } else {
            None
        };

        let p0_name = req_names.first().map(|s| s.as_str());
        if fused_chain == FusedChain60::Comb2 || m == "combination" {
            self.emit_inlined_pair_iter60(
                ctx,
                node,
                &bnode,
                &recv,
                true,
                if m == "combination" { "each" } else { &m },
                m == "combination",
                arg0.as_deref(),
                &req_names,
                &b_locals,
                &res,
            );
        } else if fused_chain == FusedChain60::Cons2 || m == "each_cons" {
            self.emit_inlined_pair_iter60(
                ctx,
                node,
                &bnode,
                &recv,
                false,
                if m == "each_cons" { "each" } else { &m },
                m == "each_cons",
                arg0.as_deref(),
                &req_names,
                &b_locals,
                &res,
            );
        } else {
        match m.as_str() {
            "times" => self.emit_inlined_times(ctx, node, &bnode, &recv, p0_name, &b_locals, &res),
            "upto" | "downto" => self.emit_inlined_upto(
                ctx,
                node,
                &bnode,
                &recv,
                arg0.as_deref().unwrap(),
                m == "upto",
                p0_name,
                &b_locals,
                &res,
            ),
            "tap" | "then" | "yield_self" => {
                self.emit_inlined_tap_then(ctx, node, &bnode, &recv, &m, p0_name, &b_locals, &res)
            }
            "each_key" | "each_value" | "transform_values" => {
                self.emit_inlined_hash_iter(ctx, node, &bnode, &recv, &m, p0_name, &b_locals, &res)
            }
            _ => self.emit_inlined_array_iter(
                ctx,
                node,
                &bnode,
                &recv,
                &m,
                arg0.as_deref(),
                &req_names,
                &b_locals,
                &res,
                fused_chain == FusedChain60::Compact,
                fused_chain == FusedChain60::Ewi,
            ),
        }
        }
        if node.is_safe_navigation() {
            ctx.out.push_str("    }\n");
        }
        res
    }

    fn emit_inlined_param_write(&self, ctx: &Ctx, name: &str, expr: &str) -> String {
        if let Some(&(depth, slot)) = ctx.captured_map.get(name) {
            format!("rubun_env_set({}, {}, {})", self.env_expr_at(ctx, depth), slot, expr)
        } else {
            format!("{} = {}", Self::rs_ident(name), expr)
        }
    }

    fn collect_captured_block_locals(
        ctx: &Ctx,
        bp_node: Option<Node<'a>>,
        node_locals: &[String],
    ) -> Vec<String> {
        let mut cap_bl: Vec<String> = Vec::new();
        if let Some(bp) = bp_node {
            if bp.as_it_parameters_node().is_some() {
                if ctx.captured_map.contains_key("__rubun_it") {
                    cap_bl.push("__rubun_it".to_string());
                }
            } else if let Some(np) = bp.as_numbered_parameters_node() {
                for k in 1..=np.maximum() {
                    let nm = format!("_{}", k);
                    if ctx.captured_map.contains_key(&nm) {
                        cap_bl.push(nm);
                    }
                }
            } else if let Some(bparams) = bp.as_block_parameters_node() {
                if let Some(ps) = bparams.parameters() {
                    for r in ps.requireds().iter() {
                        if let Some(rp) = r.as_required_parameter_node() {
                            let nm = cid_string(rp.name());
                            if ctx.captured_map.contains_key(&nm) {
                                cap_bl.push(nm);
                            }
                        } else if let Some(mt) = r.as_multi_target_node() {
                            for l in mt.lefts().iter() {
                                let nm = l
                                    .as_required_parameter_node()
                                    .map(|rp| cid_string(rp.name()))
                                    .or_else(|| l.as_local_variable_target_node().map(|lt| cid_string(lt.name())));
                                if let Some(nm) = nm {
                                    if ctx.captured_map.contains_key(&nm) {
                                        cap_bl.push(nm);
                                    }
                                }
                            }
                        }
                    }
                    for op in ps.optionals().iter() {
                        if let Some(o) = op.as_optional_parameter_node() {
                            let nm = cid_string(o.name());
                            if ctx.captured_map.contains_key(&nm) {
                                cap_bl.push(nm);
                            }
                        }
                    }
                    if let Some(rest) = ps.rest().and_then(|r| r.as_rest_parameter_node()) {
                        if let Some(nm_id) = rest.name() {
                            let nm = cid_string(nm_id);
                            if ctx.captured_map.contains_key(&nm) {
                                cap_bl.push(nm);
                            }
                        }
                    }
                    if let Some(kwr) = ps.keyword_rest().and_then(|k| k.as_keyword_rest_parameter_node()) {
                        if let Some(nm_id) = kwr.name() {
                            let nm = cid_string(nm_id);
                            if ctx.captured_map.contains_key(&nm) {
                                cap_bl.push(nm);
                            }
                        }
                    }
                }
                for bl in bparams.locals().iter() {
                    if let Some(blv) = bl.as_block_local_variable_node() {
                        let nm = cid_string(blv.name());
                        if ctx.captured_map.contains_key(&nm) {
                            cap_bl.push(nm);
                        }
                    }
                }
            }
        }
        for lv in node_locals {
            if ctx.captured_map.contains_key(lv) {
                cap_bl.push(lv.clone());
            }
        }
        cap_bl.sort();
        cap_bl.dedup();
        cap_bl
    }

    /// Allocate a fresh per-iteration child lexical env if this inlined block introduces
    /// any block-local variables (params or locals) that are captured by an inner closure.
    /// Ensures deferred closures inside loops (`items.each { |x| defer { x } }`) each see
    /// their own iteration's values while still sharing outer captured variables via slot 1.
    fn push_inlined_iter_env(
        &mut self,
        ctx: &mut Ctx,
        bnode: &BlockNode<'a>,
    ) -> Option<(Option<String>, usize, HashMap<String, (usize, usize)>)> {
        let locals: Vec<String> = bnode.locals().iter().map(cid_string).collect();
        let cap_bl = Self::collect_captured_block_locals(ctx, bnode.parameters(), &locals);
        if cap_bl.is_empty() {
            return None;
        }
        let saved = (ctx.env_var.clone(), ctx.env_depth, ctx.captured_map.clone());
        let ienv = self.next_tmp();
        let parent_expr = ctx.env_var.as_deref().unwrap_or("QNIL");
        let _ = writeln!(
            ctx.out,
            "            let {}: VALUE = rubun_env_new({}, {});",
            ienv,
            cap_bl.len() + 2,
            ctx.self_expr
        );
        let _ = writeln!(ctx.out, "            rubun_env_set({}, 1, {});", ienv, parent_expr);
        let new_depth = ctx.env_depth + 1;
        ctx.env_var = Some(ienv);
        ctx.env_depth = new_depth;
        for (i, lv) in cap_bl.into_iter().enumerate() {
            ctx.captured_map.insert(lv, (new_depth, i + 2));
        }
        Some(saved)
    }

    fn pop_inlined_iter_env(
        ctx: &mut Ctx,
        saved: Option<(Option<String>, usize, HashMap<String, (usize, usize)>)>,
    ) {
        if let Some((ev, depth, cmap)) = saved {
            ctx.env_var = ev;
            ctx.env_depth = depth;
            ctx.captured_map = cmap;
        }
    }

    fn can_fuse_compact_recv(&self, ctx: &Ctx, inner: &Node<'a>) -> bool {
        if inner.as_array_node().is_some() {
            return true;
        }
        if let Some(cn) = inner.as_call_node() {
            if !cn.is_safe_navigation()
                && matches!(
                    cid_str(&cn.name()),
                    "map"
                        | "collect"
                        | "flat_map"
                        | "collect_concat"
                        | "select"
                        | "filter"
                        | "reject"
                        | "filter_map"
                        | "grep"
                        | "keys"
                        | "values"
                        | "split"
                        | "compact"
                        | "uniq"
                        | "flatten"
                        | "sort"
                        | "sort_by"
                )
            {
                return true;
            }
        }
        if let Some(lv) = inner.as_local_variable_read_node() {
            let lv_name = cid_str(&lv.name());
            if let Some(mi) = self.method_info(ctx) {
                let is_rest = mi
                    .def_node
                    .parameters()
                    .and_then(|p| p.rest())
                    .and_then(|r| r.as_rest_parameter_node())
                    .and_then(|rp| rp.name())
                    .map_or(false, |rn| cid_str(&rn) == lv_name);
                if is_rest {
                    if let Some(body) = mi.def_node.body() {
                        struct LvarUseCounter<'s> {
                            target: &'s str,
                            reads: usize,
                            writes: usize,
                        }
                        impl<'pr, 's> ruby_prism::Visit<'pr> for LvarUseCounter<'s> {
                            fn visit_local_variable_read_node(&mut self, n: &ruby_prism::LocalVariableReadNode<'pr>) {
                                if cid_str(&n.name()) == self.target {
                                    self.reads += 1;
                                }
                            }
                            fn visit_local_variable_write_node(&mut self, n: &ruby_prism::LocalVariableWriteNode<'pr>) {
                                if cid_str(&n.name()) == self.target {
                                    self.writes += 1;
                                }
                                ruby_prism::visit_local_variable_write_node(self, n);
                            }
                            fn visit_local_variable_target_node(&mut self, n: &ruby_prism::LocalVariableTargetNode<'pr>) {
                                if cid_str(&n.name()) == self.target {
                                    self.writes += 1;
                                }
                            }
                            fn visit_local_variable_operator_write_node(
                                &mut self,
                                n: &ruby_prism::LocalVariableOperatorWriteNode<'pr>,
                            ) {
                                if cid_str(&n.name()) == self.target {
                                    self.writes += 1;
                                }
                                ruby_prism::visit_local_variable_operator_write_node(self, n);
                            }
                            fn visit_local_variable_or_write_node(
                                &mut self,
                                n: &ruby_prism::LocalVariableOrWriteNode<'pr>,
                            ) {
                                if cid_str(&n.name()) == self.target {
                                    self.writes += 1;
                                }
                                ruby_prism::visit_local_variable_or_write_node(self, n);
                            }
                            fn visit_local_variable_and_write_node(
                                &mut self,
                                n: &ruby_prism::LocalVariableAndWriteNode<'pr>,
                            ) {
                                if cid_str(&n.name()) == self.target {
                                    self.writes += 1;
                                }
                                ruby_prism::visit_local_variable_and_write_node(self, n);
                            }
                        }
                        let mut c = LvarUseCounter {
                            target: lv_name,
                            reads: 0,
                            writes: 0,
                        };
                        ruby_prism::Visit::visit(&mut c, &body);
                        if c.reads == 1 && c.writes == 0 {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn emit_inlined_block_body(
        &mut self,
        ctx: &mut Ctx,
        bnode: &BlockNode<'a>,
        b_locals: &HashSet<String>,
        elem_res: &str,
        brk_lbl: &str,
        nxt_lbl: &str,
        res_var: &str,
    ) {
        self.emit_inlined_block_body_ex(ctx, bnode, b_locals, elem_res, brk_lbl, nxt_lbl, res_var, false);
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_inlined_block_body_ex(
        &mut self,
        ctx: &mut Ctx,
        bnode: &BlockNode<'a>,
        b_locals: &HashSet<String>,
        elem_res: &str,
        brk_lbl: &str,
        nxt_lbl: &str,
        res_var: &str,
        is_flat_map: bool,
    ) {
        let old_bl = ctx.block_locals.clone();
        ctx.block_locals.extend(b_locals.iter().cloned());
        ctx.loop_stack.push(LoopEntry {
            is_while: false,
            is_flat_map,
            res_var: res_var.to_string(),
            elem_res_var: elem_res.to_string(),
            break_label: brk_lbl.to_string(),
            next_label: nxt_lbl.to_string(),
        });
        let _ = writeln!(ctx.out, "            {}: {{", nxt_lbl);
        // Any captured block-locals in bnode.locals()/params already got a fresh QNIL-initialized
        // per-iteration child env via push_inlined_iter_env() at the start of this iteration.
        let v = match bnode.body() {
            Some(b) => self.emit_expr(ctx, &b),
            None => "QNIL".to_string(),
        };
        let _ = writeln!(ctx.out, "                {} = {};", elem_res, v);
        ctx.out.push_str("            }\n");
        ctx.loop_stack.pop();
        ctx.block_locals = old_bl;
    }

    fn emit_inlined_fallback(&mut self, ctx: &mut Ctx, node: &CallNode<'a>, recv: &str, bound: Option<&str>) -> String {
        let prev_cold = ctx.in_cold_fallback;
        ctx.in_cold_fallback = true;
        let mut pack_vars: Vec<String> = ctx
            .block_locals
            .iter()
            .filter(|lv| !ctx.captured_map.contains_key(*lv))
            .cloned()
            .collect();
        if !ctx.in_c_block {
            if let Some(mi) = self.method_info(ctx) {
                for lv in &mi.inlined_captured_locals {
                    if !ctx.captured_map.contains_key(lv) {
                        pack_vars.push(lv.clone());
                    }
                }
            }
        }
        pack_vars.sort();
        pack_vars.dedup();

        if !pack_vars.is_empty() {
            if ctx.env_var.is_none() {
                let mut lazy_map = HashMap::new();
                for (i, lv) in pack_vars.iter().enumerate() {
                    lazy_map.insert(lv.clone(), (0usize, i + 1));
                }
                let lenv = self.next_tmp();
                let _ = writeln!(
                    ctx.out,
                    "        let {}: VALUE = rubun_env_new({}, {});",
                    lenv,
                    pack_vars.len() + 1,
                    ctx.self_expr
                );
                for lv in &pack_vars {
                    let _ = writeln!(
                        ctx.out,
                        "        rubun_env_set({}, {}, {});",
                        lenv,
                        lazy_map[lv].1,
                        self.lvar_lvalue(ctx, lv)
                    );
                }
                let saved_env = ctx.env_var.replace(lenv.clone());
                let saved_depth = ctx.env_depth;
                ctx.env_depth = 0;
                let saved_map = std::mem::replace(&mut ctx.captured_map, lazy_map.clone());
                let saved_bl = std::mem::take(&mut ctx.block_locals);
                let fb = self.emit_general_block_call_with_recv(ctx, node, recv, bound);
                ctx.block_locals = saved_bl;
                ctx.env_var = saved_env;
                ctx.env_depth = saved_depth;
                ctx.captured_map = saved_map;
                ctx.in_cold_fallback = prev_cold;
                for lv in &pack_vars {
                    let w = self.emit_lvar_write(
                        ctx,
                        lv,
                        &format!("rubun_env_get({}, {})", lenv, lazy_map[lv].1),
                    );
                    let _ = writeln!(ctx.out, "        {};", w);
                }
                return fb;
            } else {
                // Enclosing scope already has a closure env; wrap live Rust locals in a child env!
                let saved_env = ctx.env_var.clone();
                let saved_depth = ctx.env_depth;
                let saved_map = ctx.captured_map.clone();
                let saved_bl = std::mem::take(&mut ctx.block_locals);
                let lenv = self.next_tmp();
                let parent_expr = ctx.env_var.as_deref().unwrap_or("QNIL");
                let _ = writeln!(
                    ctx.out,
                    "        let {}: VALUE = rubun_env_new({}, {});",
                    lenv,
                    pack_vars.len() + 2,
                    ctx.self_expr
                );
                let _ = writeln!(ctx.out, "        rubun_env_set({}, 1, {});", lenv, parent_expr);
                let new_depth = ctx.env_depth + 1;
                for (i, lv) in pack_vars.iter().enumerate() {
                    let _ = writeln!(
                        ctx.out,
                        "        rubun_env_set({}, {}, {});",
                        lenv,
                        i + 2,
                        self.lvar_lvalue(ctx, lv)
                    );
                }
                ctx.env_var = Some(lenv.clone());
                ctx.env_depth = new_depth;
                for (i, lv) in pack_vars.iter().enumerate() {
                    ctx.captured_map.insert(lv.clone(), (new_depth, i + 2));
                }
                let fb = self.emit_general_block_call_with_recv(ctx, node, recv, bound);
                ctx.block_locals = saved_bl;
                ctx.env_var = saved_env;
                ctx.env_depth = saved_depth;
                ctx.captured_map = saved_map;
                ctx.in_cold_fallback = prev_cold;
                for (i, lv) in pack_vars.iter().enumerate() {
                    let w = self.emit_lvar_write(
                        ctx,
                        lv,
                        &format!("rubun_env_get({}, {})", lenv, i + 2),
                    );
                    let _ = writeln!(ctx.out, "        {};", w);
                }
                return fb;
            }
        }
        let fb = self.emit_general_block_call_with_recv(ctx, node, recv, bound);
        ctx.in_cold_fallback = prev_cold;
        fb
    }

    fn emit_inlined_times(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        bnode: &BlockNode<'a>,
        recv: &str,
        p0_name: Option<&str>,
        b_locals: &HashSet<String>,
        res: &str,
    ) {
        let brk_lbl = self.next_label("tbrk");
        let nxt_lbl = self.next_label("tnxt");
        let er = self.next_tmp();
        let mut bl_sorted: Vec<&String> = b_locals.iter().collect();
        bl_sorted.sort();
        let mid = self.intern_id("times");
        let _ = writeln!(ctx.out, "    if fixnum_p({recv}) && rb_method_basic_definition_p(rb_cInteger, {mid}) != 0 {{");
        let _ = writeln!(ctx.out, "        let _n: i64 = fix2long({});", recv);
        let _ = writeln!(ctx.out, "        {} = {};", res, recv);
        let _ = writeln!(ctx.out, "        {}: for _i in 0.._n {{", brk_lbl);
        for lv in &bl_sorted {
            let _ = writeln!(ctx.out, "            let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let saved_ienv = self.push_inlined_iter_env(ctx, bnode);
        if let Some(p0) = p0_name {
            let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, "long2fix(_i)"));
        }
        let _ = writeln!(ctx.out, "            let mut {}: VALUE = QNIL;", er);
        let saved_p0_ty = if self.type_hints.is_some() {
            p0_name.map(|p0| {
                let prev = ctx.var_types.insert(p0.to_string(), TypeRef::Integer);
                (p0.to_string(), prev)
            })
        } else {
            None
        };
        self.emit_inlined_block_body(ctx, bnode, b_locals, &er, &brk_lbl, &nxt_lbl, res);
        if let Some((k, prev)) = saved_p0_ty {
            if let Some(ty) = prev {
                ctx.var_types.insert(k, ty);
            } else {
                ctx.var_types.remove(&k);
            }
        }
        Self::pop_inlined_iter_env(ctx, saved_ienv);
        let _ = writeln!(ctx.out, "            let _ = {};", er);
        ctx.out.push_str("        }\n    } else {\n");
        let fb = self.emit_inlined_fallback(ctx, node, recv, None);
        let _ = writeln!(ctx.out, "        {} = {};\n    }}", res, fb);
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_inlined_upto(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        bnode: &BlockNode<'a>,
        recv: &str,
        lim: &str,
        is_up: bool,
        p0_name: Option<&str>,
        b_locals: &HashSet<String>,
        res: &str,
    ) {
        let brk_lbl = self.next_label("ubrk");
        let nxt_lbl = self.next_label("unxt");
        let er = self.next_tmp();
        let mut bl_sorted: Vec<&String> = b_locals.iter().collect();
        bl_sorted.sort();
        let mid = self.intern_id(if is_up { "upto" } else { "downto" });
        let _ = writeln!(ctx.out, "    if fixnum_p({recv}) && fixnum_p({lim}) && rb_method_basic_definition_p(rb_cInteger, {mid}) != 0 {{");
        let _ = writeln!(
            ctx.out,
            "        let mut _i: i64 = fix2long({}); let _b: i64 = fix2long({});",
            recv, lim
        );
        let _ = writeln!(ctx.out, "        {} = {};", res, recv);
        let cond = if is_up { "_i <= _b" } else { "_i >= _b" };
        let _ = writeln!(ctx.out, "        {}: while {} {{", brk_lbl, cond);
        for lv in &bl_sorted {
            let _ = writeln!(ctx.out, "            let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let saved_ienv = self.push_inlined_iter_env(ctx, bnode);
        if let Some(p0) = p0_name {
            let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, "long2fix(_i)"));
        }
        let _ = writeln!(ctx.out, "            let mut {}: VALUE = QNIL;", er);
        let saved_p0_ty = if self.type_hints.is_some() {
            p0_name.map(|p0| {
                let prev = ctx.var_types.insert(p0.to_string(), TypeRef::Integer);
                (p0.to_string(), prev)
            })
        } else {
            None
        };
        self.emit_inlined_block_body(ctx, bnode, b_locals, &er, &brk_lbl, &nxt_lbl, res);
        if let Some((k, prev)) = saved_p0_ty {
            if let Some(ty) = prev {
                ctx.var_types.insert(k, ty);
            } else {
                ctx.var_types.remove(&k);
            }
        }
        Self::pop_inlined_iter_env(ctx, saved_ienv);
        let _ = writeln!(ctx.out, "            let _ = {};", er);
        if is_up {
            ctx.out.push_str("            _i += 1;\n");
        } else {
            ctx.out.push_str("            _i -= 1;\n");
        }
        ctx.out.push_str("        }\n    } else {\n");
        let fb = self.emit_inlined_fallback(ctx, node, recv, Some(lim));
        let _ = writeln!(ctx.out, "        {} = {};\n    }}", res, fb);
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_inlined_tap_then(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        bnode: &BlockNode<'a>,
        recv: &str,
        m: &str,
        p0_name: Option<&str>,
        b_locals: &HashSet<String>,
        res: &str,
    ) {
        let brk_lbl = self.next_label("ttbrk");
        let nxt_lbl = self.next_label("ttnxt");
        let er = self.next_tmp();
        let mut bl_sorted: Vec<&String> = b_locals.iter().collect();
        bl_sorted.sort();
        let mid = self.intern_id(m);
        let _ = writeln!(ctx.out, "    if rb_method_basic_definition_p(rb_class_of({recv}), {mid}) != 0 {{");
        let _ = writeln!(ctx.out, "        {res} = {recv};");
        let _ = writeln!(ctx.out, "        {brk_lbl}: {{");
        for lv in &bl_sorted {
            let _ = writeln!(ctx.out, "            let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let saved_ienv = self.push_inlined_iter_env(ctx, bnode);
        if let Some(p0) = p0_name {
            let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, recv));
        }
        let _ = writeln!(ctx.out, "            let mut {er}: VALUE = QNIL;");
        self.emit_inlined_block_body(ctx, bnode, b_locals, &er, &brk_lbl, &nxt_lbl, res);
        Self::pop_inlined_iter_env(ctx, saved_ienv);
        if m != "tap" {
            let _ = writeln!(ctx.out, "            {res} = {er};");
        } else {
            let _ = writeln!(ctx.out, "            let _ = {er};");
        }
        ctx.out.push_str("        }\n    } else {\n");
        let fb = self.emit_inlined_fallback(ctx, node, recv, None);
        let _ = writeln!(ctx.out, "        {res} = {fb};\n    }}");
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_inlined_hash_iter(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        bnode: &BlockNode<'a>,
        recv: &str,
        m: &str,
        p0_name: Option<&str>,
        b_locals: &HashSet<String>,
        res: &str,
    ) {
        let brk_lbl = self.next_label("hbrk");
        let nxt_lbl = self.next_label("hnxt");
        let er = self.next_tmp();
        let snap = self.next_tmp();
        let mut bl_sorted: Vec<&String> = b_locals.iter().collect();
        bl_sorted.sort();
        let mid = self.intern_id(m);
        let _ = writeln!(
            ctx.out,
            "    if exact_hash_p({recv}) && rb_method_basic_definition_p(rb_cHash, {mid}) != 0 {{"
        );
        match m {
            "each_key" => {
                let _ = writeln!(ctx.out, "        let {snap}: VALUE = rubun_hash_keys_flat47({recv});");
                let _ = writeln!(ctx.out, "        {res} = {recv};");
            }
            "each_value" => {
                let _ = writeln!(ctx.out, "        let {snap}: VALUE = rubun_hash_vals_flat47({recv});");
                let _ = writeln!(ctx.out, "        {res} = {recv};");
            }
            _ => {
                let _ = writeln!(ctx.out, "        let {snap}: VALUE = rubun_hash_pairs_flat47({recv});");
                let _ = writeln!(ctx.out, "        {res} = rb_hash_new_capa((rarray_len({snap}) / 2) as c_long);");
            }
        }
        let step = if m == "transform_values" { 2 } else { 1 };
        let _ = writeln!(ctx.out, "        let _hlen: isize = rarray_len({snap});");
        let _ = writeln!(ctx.out, "        let mut _hi: isize = 0;");
        let _ = writeln!(ctx.out, "        {brk_lbl}: {{");
        let _ = writeln!(ctx.out, "        while _hi < _hlen {{");
        for lv in &bl_sorted {
            let _ = writeln!(ctx.out, "            let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let saved_ienv = self.push_inlined_iter_env(ctx, bnode);
        if m == "transform_values" {
            let _ = writeln!(ctx.out, "            let _hk: VALUE = rarray_aref({snap}, _hi);");
            let _ = writeln!(ctx.out, "            let _hv: VALUE = rarray_aref({snap}, _hi + 1);");
            if let Some(p0) = p0_name {
                let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, "_hv"));
            }
        } else {
            let _ = writeln!(ctx.out, "            let _hel: VALUE = rarray_aref({snap}, _hi);");
            if let Some(p0) = p0_name {
                let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, "_hel"));
            }
        }
        let _ = writeln!(ctx.out, "            let mut {er}: VALUE = QNIL;");
        self.emit_inlined_block_body(ctx, bnode, b_locals, &er, &brk_lbl, &nxt_lbl, res);
        Self::pop_inlined_iter_env(ctx, saved_ienv);
        if m == "transform_values" {
            let _ = writeln!(ctx.out, "            rb_hash_aset({res}, _hk, {er});");
        } else {
            let _ = writeln!(ctx.out, "            let _ = {er};");
        }
        let _ = writeln!(ctx.out, "            _hi += {step};");
        ctx.out.push_str("        }\n        }\n    } else {\n");
        let fb = self.emit_inlined_fallback(ctx, node, recv, None);
        let _ = writeln!(ctx.out, "        {res} = {fb};\n    }}");
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_inlined_pair_iter60(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        bnode: &BlockNode<'a>,
        recv: &str,
        is_comb2: bool,
        outer_m: &str,
        is_direct: bool,
        direct_arg0: Option<&str>,
        req_names: &[String],
        b_locals: &HashSet<String>,
        res: &str,
    ) {
        let brk_lbl = self.next_label("ibrk");
        let nxt_lbl = self.next_label("inxt");
        let er = self.next_tmp();
        let mut bl_sorted: Vec<&String> = b_locals.iter().collect();
        bl_sorted.sort();
        let ary_mid = self.intern_id(if is_comb2 { "combination" } else { "each_cons" });
        let enum_mid_expr = if is_direct {
            "0".to_string()
        } else {
            self.intern_id(outer_m)
        };
        let _ = writeln!(
            ctx.out,
            "    if exact_ary_p({recv}) && rubun_enum_chain_stock_ok60({ary_mid}, {enum_mid_expr}) != 0 {{"
        );
        let mut has_cnt = false;
        match outer_m {
            "map" | "collect" | "filter_map" | "select" | "filter" | "reject" => {
                let _ = writeln!(ctx.out, "        {res} = rb_ary_new();");
            }
            "any?" => {
                let _ = writeln!(ctx.out, "        {res} = QFALSE;");
            }
            "all?" | "none?" => {
                let _ = writeln!(ctx.out, "        {res} = QTRUE;");
            }
            "count" => {
                has_cnt = true;
                ctx.out.push_str("        let mut _cnt: i64 = 0;\n");
            }
            _ => {
                // `combination(2)` & `combination(2).each` return receiver; `each_cons(2)` returns nil.
                let _ = writeln!(ctx.out, "        {res} = {};", if is_comb2 { recv } else { "QNIL" });
            }
        }
        ctx.out.push_str("        let mut _i: isize = 0;\n");
        let _ = writeln!(ctx.out, "        {}: {{", brk_lbl);
        if is_comb2 {
            let _ = writeln!(ctx.out, "        while _i < rarray_len({recv}) {{");
            ctx.out.push_str("            let mut _j: isize = _i + 1;\n");
            let _ = writeln!(ctx.out, "            while _j < rarray_len({recv}) {{");
        } else {
            let _ = writeln!(ctx.out, "        while _i + 1 < rarray_len({recv}) {{");
        }
        for lv in &bl_sorted {
            let _ = writeln!(ctx.out, "            let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let saved_ienv = self.push_inlined_iter_env(ctx, bnode);
        let _ = writeln!(ctx.out, "            let _a: VALUE = rarray_aref({recv}, _i);");
        if is_comb2 {
            let _ = writeln!(ctx.out, "            let _b: VALUE = rarray_aref({recv}, _j);");
        } else {
            let _ = writeln!(ctx.out, "            let _b: VALUE = rarray_aref({recv}, _i + 1);");
        }
        if req_names.len() >= 2 {
            let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, &req_names[0], "_a"));
            let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, &req_names[1], "_b"));
        } else if let Some(p0) = req_names.first() {
            ctx.out.push_str("            let _pair_vals: [VALUE; 2] = [_a, _b];\n");
            ctx.out.push_str("            let _pair_ary: VALUE = rb_ary_new_from_values(2, _pair_vals.as_ptr());\n");
            let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, "_pair_ary"));
        }
        let _ = writeln!(ctx.out, "            let mut {er}: VALUE = QNIL;");
        self.emit_inlined_block_body(ctx, bnode, b_locals, &er, &brk_lbl, &nxt_lbl, res);
        Self::pop_inlined_iter_env(ctx, saved_ienv);
        match outer_m {
            "map" | "collect" => {
                let _ = writeln!(ctx.out, "            rb_ary_push({res}, {er});");
            }
            "filter_map" => {
                let _ = writeln!(ctx.out, "            if rtest({er}) {{ rb_ary_push({res}, {er}); }}");
            }
            "select" | "filter" => {
                let _ = writeln!(
                    ctx.out,
                    "            if rtest({er}) {{ let _pv: [VALUE; 2] = [_a, _b]; rb_ary_push({res}, rb_ary_new_from_values(2, _pv.as_ptr())); }}"
                );
            }
            "reject" => {
                let _ = writeln!(
                    ctx.out,
                    "            if !rtest({er}) {{ let _pv: [VALUE; 2] = [_a, _b]; rb_ary_push({res}, rb_ary_new_from_values(2, _pv.as_ptr())); }}"
                );
            }
            "any?" => {
                let _ = writeln!(ctx.out, "            if rtest({er}) {{ {res} = QTRUE; break {brk_lbl}; }}");
            }
            "all?" => {
                let _ = writeln!(ctx.out, "            if !rtest({er}) {{ {res} = QFALSE; break {brk_lbl}; }}");
            }
            "none?" => {
                let _ = writeln!(ctx.out, "            if rtest({er}) {{ {res} = QFALSE; break {brk_lbl}; }}");
            }
            "count" => {
                let _ = writeln!(ctx.out, "            if rtest({er}) {{ _cnt += 1; }}");
            }
            _ => {
                let _ = writeln!(ctx.out, "            let _ = {er};");
            }
        }
        if is_comb2 {
            ctx.out.push_str("            _j += 1;\n            }\n");
        }
        ctx.out.push_str("            _i += 1;\n        }\n");
        if has_cnt {
            let _ = writeln!(ctx.out, "        {res} = long2num(_cnt);");
        }
        ctx.out.push_str("        }\n    } else {\n");
        let fb = if is_direct {
            self.emit_inlined_fallback(ctx, node, recv, direct_arg0)
        } else {
            let ctmp = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "        let _arg2_{ctmp}: VALUE = long2fix(2_i64);\n        let {ctmp}: VALUE = rb_funcallv({recv}, {ary_mid}, 1, &_arg2_{ctmp});"
            );
            self.emit_inlined_fallback(ctx, node, &ctmp, None)
        };
        let _ = writeln!(ctx.out, "        {res} = {fb};\n    }}");
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_inlined_array_iter(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        bnode: &BlockNode<'a>,
        recv: &str,
        m: &str,
        memo: Option<&str>,
        req_names: &[String],
        b_locals: &HashSet<String>,
        res: &str,
        fused_compact: bool,
        fused_ewi: bool,
    ) {
        let brk_lbl = self.next_label("ibrk");
        let nxt_lbl = self.next_label("inxt");
        let er = self.next_tmp();
        let mut bl_sorted: Vec<&String> = b_locals.iter().collect();
        bl_sorted.sort();
        let mid = self.intern_id(m);
        let each_id = self.intern_id("each");
        let compact_id = if fused_compact {
            Some(self.intern_id("compact"))
        } else {
            None
        };
        let ewi_id = if fused_ewi {
            Some(self.intern_id("each_with_index"))
        } else {
            None
        };
        if let Some(ref eid) = ewi_id {
            let _ = writeln!(ctx.out, "    if exact_ary_p({recv}) && rubun_enum_chain_stock_ok60({eid}, {mid}) != 0 {{");
        } else if let Some(ref cid) = compact_id {
            if m == "index_by" {
                let _ = writeln!(ctx.out, "    if exact_ary_p({recv}) && rb_method_basic_definition_p(rb_cArray, {cid}) != 0 && rubun_is_stock_index_by47() != 0 && rb_method_basic_definition_p(rb_cArray, {each_id}) != 0 {{");
            } else if m == "to_set" {
                let _ = writeln!(ctx.out, "    if exact_ary_p({recv}) && rb_method_basic_definition_p(rb_cArray, {cid}) != 0 && rubun_ary_to_set_stock_ok65() != 0 && rb_method_basic_definition_p(rb_cArray, {each_id}) != 0 {{");
            } else {
                let _ = writeln!(ctx.out, "    if exact_ary_p({recv}) && rb_method_basic_definition_p(rb_cArray, {cid}) != 0 && rb_method_basic_definition_p(rb_cArray, {mid}) != 0 && rb_method_basic_definition_p(rb_cArray, {each_id}) != 0 {{");
            }
        } else if m == "index_by" {
            let _ = writeln!(ctx.out, "    if (exact_ary_p({recv}) || rubun_is_stock_ary_subclass49({recv})) && rubun_is_stock_index_by47() != 0 && rb_method_basic_definition_p(rb_cArray, {each_id}) != 0 {{");
        } else if m == "to_set" {
            let _ = writeln!(ctx.out, "    if exact_ary_p({recv}) && rubun_ary_to_set_stock_ok65() != 0 && rb_method_basic_definition_p(rb_cArray, {each_id}) != 0 {{");
        } else {
            let _ = writeln!(ctx.out, "    if (exact_ary_p({recv}) || rubun_is_stock_ary_subclass49({recv})) && rb_method_basic_definition_p(rb_cArray, {mid}) != 0 && rb_method_basic_definition_p(rb_cArray, {each_id}) != 0 {{");
        }
        let _ = writeln!(ctx.out, "        let _len: isize = rarray_len({});", recv);
        let mut has_cnt = false;
        let uniq_seen = if m == "uniq" { Some(self.next_tmp()) } else { None };
        let sort_keys = if m == "sort_by" { Some(self.next_tmp()) } else { None };
        let min_max_vars = if matches!(m, "min_by" | "max_by") {
            Some((self.next_tmp(), self.next_tmp()))
        } else {
            None
        };
        let part_pair = if m == "partition" {
            Some((self.next_tmp(), self.next_tmp()))
        } else {
            None
        };
        match m {
            "map" | "collect" => {
                let _ = writeln!(ctx.out, "        {} = rb_ary_new_capa(_len as c_long);", res);
            }
            "filter_map" | "select" | "filter" | "reject" | "flat_map" | "collect_concat" => {
                let _ = writeln!(ctx.out, "        {} = rb_ary_new();", res);
            }
            "partition" => {
                let (pt_t, pt_f) = part_pair.as_ref().unwrap();
                let _ = writeln!(ctx.out, "        let {pt_t}: VALUE = rb_ary_new();");
                let _ = writeln!(ctx.out, "        let {pt_f}: VALUE = rb_ary_new();");
                let _ = writeln!(ctx.out, "        let _pt_vals = [{pt_t}, {pt_f}];");
                let _ = writeln!(ctx.out, "        {res} = rb_ary_new_from_values(2, _pt_vals.as_ptr());");
            }
            "uniq" => {
                let _ = writeln!(ctx.out, "        {} = rb_ary_new();", res);
                let _ = writeln!(ctx.out, "        let mut {}: VALUE = QNIL;", uniq_seen.as_ref().unwrap());
            }
            "group_by" => {
                let _ = writeln!(ctx.out, "        {} = rb_hash_new();", res);
            }
            "to_h" | "index_by" => {
                let _ = writeln!(ctx.out, "        {} = rb_hash_new_capa(_len as c_long);", res);
            }
            "to_set" => {
                let _ = writeln!(ctx.out, "        {} = rubun_shim_set_new_capa(_len as usize);", res);
            }
            "sum" => {
                let _ = writeln!(ctx.out, "        {} = {};", res, memo.unwrap_or("int2fix(0)"));
            }
            "reduce" | "inject" => {
                let _ = writeln!(ctx.out, "        {} = {};", res, memo.unwrap());
            }
            "min_by" | "max_by" => {
                let (mb_has, mb_best) = min_max_vars.as_ref().unwrap();
                let _ = writeln!(ctx.out, "        {res} = QNIL;");
                let _ = writeln!(ctx.out, "        let mut {mb_has}: bool = false;");
                let _ = writeln!(ctx.out, "        let mut {mb_best}: VALUE = QNIL;");
            }
            "sort_by" => {
                let sk = sort_keys.as_ref().unwrap();
                let _ = writeln!(ctx.out, "        let {sk}: VALUE = rb_ary_new_capa(_len as c_long);");
                let _ = writeln!(ctx.out, "        {res} = QNIL;");
            }
            "count" => {
                has_cnt = true;
                let _ = writeln!(ctx.out, "        let mut _cnt: i64 = 0;\n        {} = int2fix(0);", res);
            }
            "any?" => {
                let _ = writeln!(ctx.out, "        {} = QFALSE;", res);
            }
            "all?" | "none?" => {
                let _ = writeln!(ctx.out, "        {} = QTRUE;", res);
            }
            "find" | "detect" => {
                let _ = writeln!(ctx.out, "        {} = QNIL;", res);
            }
            _ => {
                let _ = writeln!(ctx.out, "        {} = {};", res, memo.unwrap_or(recv));
            }
        }
        let _ = writeln!(ctx.out, "        let mut _i: isize = 0;");
        let _ = writeln!(ctx.out, "        {brk_lbl}: {{");
        let _ = writeln!(ctx.out, "        while _i < rarray_len({recv}) {{");
        for lv in &bl_sorted {
            let _ = writeln!(ctx.out, "            let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let saved_ienv = self.push_inlined_iter_env(ctx, bnode);
        let _ = writeln!(ctx.out, "            let _el: VALUE = rarray_aref({}, _i);", recv);
        if fused_compact {
            ctx.out.push_str("            if nil_p(_el) { _i += 1; continue; }\n");
        }
        if matches!(m, "reduce" | "inject") {
            if let Some(p0) = req_names.first() {
                let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, res));
            }
            if let Some(p1) = req_names.get(1) {
                let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p1, "_el"));
            }
        } else if fused_ewi {
            if req_names.len() >= 2 {
                let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, &req_names[0], "_el"));
                let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, &req_names[1], "long2fix(_i as i64)"));
            } else if let Some(p0) = req_names.first() {
                ctx.out.push_str("            let _ewi_vals: [VALUE; 2] = [_el, long2fix(_i as i64)];\n");
                ctx.out.push_str("            let _ewi_ary: VALUE = rb_ary_new_from_values(2, _ewi_vals.as_ptr());\n");
                let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, "_ewi_ary"));
            }
        } else if m == "each_with_index" || m == "each_with_object" {
            if let Some(p0) = req_names.first() {
                let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, "_el"));
            }
            if let Some(p1) = req_names.get(1) {
                let _ = writeln!(
                    ctx.out,
                    "            {};",
                    self.emit_inlined_param_write(ctx, p1, memo.unwrap_or("long2fix(_i as i64)"))
                );
            }
        } else if req_names.len() >= 2 {
            ctx.out.push_str("            let _pair: VALUE = rubun_to_ary_for_masgn(_el);\n");
            for (pi, pn) in req_names.iter().enumerate() {
                let expr = format!("if rarray_len(_pair) > {pi} {{ rarray_aref(_pair, {pi}) }} else {{ QNIL }}");
                let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, pn, &expr));
            }
        } else if let Some(p0) = req_names.first() {
            let _ = writeln!(ctx.out, "            {};", self.emit_inlined_param_write(ctx, p0, "_el"));
        }
        let _ = writeln!(ctx.out, "            let mut {}: VALUE = QNIL;", er);
        let saved_iter_tys = if self.type_hints.is_some() {
            let elem_ty = node
                .receiver()
                .and_then(|r| self.infer_expr_type(ctx, &r))
                .and_then(|t| t.iter_element_type());
            let mut saved: Vec<(String, Option<TypeRef>)> = Vec::new();
            if m == "each_with_index" {
                if let Some(p0) = req_names.first() {
                    saved.push((p0.clone(), ctx.var_types.get(p0).cloned()));
                    if let Some(ety) = elem_ty {
                        ctx.var_types.insert(p0.clone(), ety);
                    } else {
                        ctx.var_types.remove(p0);
                    }
                }
                if let Some(p1) = req_names.get(1) {
                    saved.push((p1.clone(), ctx.var_types.get(p1).cloned()));
                    ctx.var_types.insert(p1.clone(), TypeRef::Integer);
                }
            } else if req_names.len() == 1 && memo.is_none() {
                let p0 = &req_names[0];
                saved.push((p0.clone(), ctx.var_types.get(p0).cloned()));
                if let Some(ety) = elem_ty {
                    ctx.var_types.insert(p0.clone(), ety);
                } else {
                    ctx.var_types.remove(p0);
                }
            } else {
                for pn in req_names {
                    saved.push((pn.clone(), ctx.var_types.get(pn).cloned()));
                    ctx.var_types.remove(pn);
                }
            }
            Some(saved)
        } else {
            None
        };
        let mut fused_to_h = false;
        if m == "to_h" {
            if let Some(body) = bnode.body() {
                let has_next = crate::ast_util::collect_all_descendants_pred(&body, |n| n.as_next_node().is_some());
                if !has_next {
                    let (prefix_stmts, last_node_opt): (Vec<Node<'a>>, Option<Node<'a>>) =
                        if let Some(stmts) = body.as_statements_node() {
                            let mut all: Vec<Node<'a>> = stmts.body().iter().collect();
                            let last = all.pop();
                            (all, last)
                        } else {
                            (Vec::new(), Some(body))
                        };
                    if let Some(last_n) = last_node_opt {
                        if let Some(an) = last_n.as_array_node() {
                            let els: Vec<Node<'a>> = an.elements().iter().collect();
                            if els.len() == 2 && els.iter().all(|e| e.as_splat_node().is_none()) {
                                fused_to_h = true;
                                let old_bl = ctx.block_locals.clone();
                                ctx.block_locals.extend(b_locals.iter().cloned());
                                ctx.loop_stack.push(LoopEntry {
                                    is_while: false,
                                    is_flat_map: false,
                                    res_var: res.to_string(),
                                    elem_res_var: er.clone(),
                                    break_label: brk_lbl.clone(),
                                    next_label: nxt_lbl.clone(),
                                });
                                let _ = writeln!(ctx.out, "            {}: {{", nxt_lbl);
                                for ps in &prefix_stmts {
                                    let _ = self.emit_expr(ctx, ps);
                                }
                                let kv = self.emit_expr(ctx, &els[0]);
                                let vv = self.emit_expr(ctx, &els[1]);
                                let _ = writeln!(ctx.out, "                rb_hash_aset({res}, {kv}, {vv});");
                                ctx.out.push_str("            }\n");
                                ctx.loop_stack.pop();
                                ctx.block_locals = old_bl;
                            }
                        }
                    }
                }
            }
        }
        if !fused_to_h {
            self.emit_inlined_block_body_ex(
                ctx,
                bnode,
                b_locals,
                &er,
                &brk_lbl,
                &nxt_lbl,
                res,
                matches!(m, "flat_map" | "collect_concat"),
            );
        }
        if let Some(saved) = saved_iter_tys {
            for (k, prev) in saved {
                if let Some(ty) = prev {
                    ctx.var_types.insert(k, ty);
                } else {
                    ctx.var_types.remove(&k);
                }
            }
        }
        Self::pop_inlined_iter_env(ctx, saved_ienv);

        match m {
            "map" | "collect" => {
                let _ = writeln!(ctx.out, "            rb_ary_push({}, {});", res, er);
            }
            "filter_map" => {
                let _ = writeln!(ctx.out, "            if rtest({}) {{ rb_ary_push({}, {}); }}", er, res, er);
            }
            "select" | "filter" => {
                let _ = writeln!(ctx.out, "            if rtest({}) {{ rb_ary_push({}, _el); }}", er, res);
            }
            "reject" => {
                let _ = writeln!(ctx.out, "            if !rtest({}) {{ rb_ary_push({}, _el); }}", er, res);
            }
            "count" => {
                let _ = writeln!(ctx.out, "            if rtest({}) {{ _cnt += 1; }}", er);
            }
            "any?" => {
                let _ = writeln!(ctx.out, "            if rtest({}) {{ {} = QTRUE; break {}; }}", er, res, brk_lbl);
            }
            "all?" => {
                let _ = writeln!(ctx.out, "            if !rtest({}) {{ {} = QFALSE; break {}; }}", er, res, brk_lbl);
            }
            "none?" => {
                let _ = writeln!(ctx.out, "            if rtest({}) {{ {} = QFALSE; break {}; }}", er, res, brk_lbl);
            }
            "find" | "detect" => {
                let _ = writeln!(ctx.out, "            if rtest({}) {{ {} = _el; break {}; }}", er, res, brk_lbl);
            }
            "flat_map" | "collect_concat" => {
                let _ = writeln!(
                    ctx.out,
                    "            if {er} != QUNDEF {{ if exact_ary_p({er}) {{ if rarray_len({er}) > 0 {{ rb_ary_concat({res}, {er}); }} }} else {{ let _fa = rb_check_array_type({er}); if !nil_p(_fa) {{ if rarray_len(_fa) > 0 {{ rb_ary_concat({res}, _fa); }} }} else {{ rb_ary_push({res}, {er}); }} }} }}"
                );
            }
            "group_by" => {
                let _ = writeln!(
                    ctx.out,
                    "            let _gb = rb_hash_lookup2({res}, {er}, QUNDEF); if _gb != QUNDEF {{ rb_ary_push(_gb, _el); }} else {{ let _nb = rb_ary_new_from_values(1, &_el); rb_hash_aset({res}, {er}, _nb); }}"
                );
            }
            "to_h" => {
                if !fused_to_h {
                    let _ = writeln!(ctx.out, "            rubun_to_h_store({res}, {er});");
                }
            }
            "to_set" => {
                let _ = writeln!(ctx.out, "            rubun_shim_set_add({res}, {er});");
            }
            "uniq" => {
                let us = uniq_seen.as_ref().unwrap();
                let _ = writeln!(
                    ctx.out,
                    "            if nil_p({us}) {{ {us} = rb_hash_new(); }} if rb_hash_lookup2({us}, {er}, QUNDEF) == QUNDEF {{ rb_hash_aset({us}, {er}, QTRUE); rb_ary_push({res}, _el); }}"
                );
            }
            "partition" => {
                let (pt_t, pt_f) = part_pair.as_ref().unwrap();
                let _ = writeln!(
                    ctx.out,
                    "            if rtest({er}) {{ rb_ary_push({pt_t}, _el); }} else {{ rb_ary_push({pt_f}, _el); }}"
                );
            }
            "index_by" => {
                let _ = writeln!(ctx.out, "            rb_hash_aset({res}, {er}, _el);");
            }
            "sum" => {
                let id_plus = self.intern_id("+");
                let _ = writeln!(
                    ctx.out,
                    "            if fixnum_p({res}) && fixnum_p({er}) && rb_method_basic_definition_p(rb_cInteger, {id_plus}) != 0 {{ if let Some(_sm) = fix2long({res}).checked_add(fix2long({er})) {{ {res} = long2num(_sm); }} else {{ {res} = rb_funcallv({res}, {id_plus}, 1, &{er}); }} }} else {{ {res} = rb_funcallv({res}, {id_plus}, 1, &{er}); }}"
                );
            }
            "reduce" | "inject" => {
                let _ = writeln!(ctx.out, "            {res} = {er};");
            }
            "min_by" | "max_by" => {
                let (mb_has, mb_best) = min_max_vars.as_ref().unwrap();
                let id_cmp = self.intern_id("<=>");
                let op = if m == "min_by" { "<" } else { ">" };
                let _ = writeln!(ctx.out, "            if !{mb_has} {{ {mb_has} = true; {mb_best} = {er}; {res} = _el; }} else {{");
                let _ = writeln!(
                    ctx.out,
                    "                let _better = if fixnum_p({er}) && fixnum_p({mb_best}) && rb_method_basic_definition_p(rb_cInteger, {id_cmp}) != 0 {{ fix2long({er}) {op} fix2long({mb_best}) }} else {{ rb_cmpint(rb_funcallv({er}, {id_cmp}, 1, &{mb_best}), {er}, {mb_best}) {op} 0 }};"
                );
                let _ = writeln!(ctx.out, "                if _better {{ {mb_best} = {er}; {res} = _el; }}");
                ctx.out.push_str("            }\n");
            }
            "sort_by" => {
                let sk = sort_keys.as_ref().unwrap();
                let _ = writeln!(ctx.out, "            rb_ary_push({sk}, {er});");
            }
            _ => {
                let _ = writeln!(ctx.out, "            let _ = {};", er);
            }
        }
        ctx.out.push_str("            _i += 1;\n        }\n");
        if has_cnt {
            let _ = writeln!(ctx.out, "        {} = long2num(_cnt);", res);
        }
        if let Some(sk) = sort_keys {
            let _ = writeln!(ctx.out, "        {res} = rubun_sort_by_finish47({recv}, {sk});");
        }
        ctx.out.push_str("        }\n    } else {\n");
        let fb = if let Some(ref eid) = ewi_id {
            let ctmp = self.next_tmp();
            let _ = writeln!(ctx.out, "        let {ctmp}: VALUE = rb_funcallv({recv}, {eid}, 0, core::ptr::null());");
            self.emit_inlined_fallback(ctx, node, &ctmp, memo)
        } else if let Some(ref cid) = compact_id {
            let ctmp = self.next_tmp();
            let _ = writeln!(ctx.out, "        let {ctmp}: VALUE = rb_funcallv({recv}, {cid}, 0, core::ptr::null());");
            self.emit_inlined_fallback(ctx, node, &ctmp, memo)
        } else {
            self.emit_inlined_fallback(ctx, node, recv, memo)
        };
        let _ = writeln!(ctx.out, "        {} = {};\n    }}", res, fb);
    }

    // ── General Blocks & Lambdas ────────────────────────────────────────────

    fn emit_general_block_call(&mut self, ctx: &mut Ctx, node: &CallNode<'a>) -> String {
        let recv = match node.receiver() {
            Some(r) => self.emit_expr(ctx, &r),
            None => ctx.self_expr.clone(),
        };
        self.emit_general_block_call_with_recv(ctx, node, &recv, None)
    }

    fn emit_general_block_call_with_recv(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        recv: &str,
        bound: Option<&str>,
    ) -> String {
        // Wave 58-3 + W58-4c: When emitting a non-inlined block/lambda/proc inside an inlined
        // loop (or cold fallback C block), pack live uncaptured `ctx.block_locals` into a fresh
        // child `rubun_env_new` so the inner closure can access them cleanly (and write back
        // mutations after synchronous block calls).
        let mut pack_vars: Vec<String> = ctx
            .block_locals
            .iter()
            .filter(|lv| !ctx.captured_map.contains_key(*lv))
            .cloned()
            .collect();
        if ctx.in_cold_fallback && !ctx.in_c_block {
            if let Some(mi) = self.method_info(ctx) {
                for lv in &mi.inlined_captured_locals {
                    if !ctx.captured_map.contains_key(lv) {
                        pack_vars.push(lv.clone());
                    }
                }
            }
        }
        if !pack_vars.is_empty() {
            pack_vars.sort();
            pack_vars.dedup();
            // Wave 59 hardening: sema guarantees outer_inlined_locals are read-only inside
            // non-inlined blocks, so packing a fresh GC-rooted snapshot env with NO post-call
            // writeback is safe across Thread.new, Proc.new, exceptions, and siblings.
            // However, when `ctx.in_cold_fallback` forces an inlined-eligible iterator call
            // (where sema permitted mutating outer block locals) onto this general C-block path,
            // we MUST write back `pack_vars` after the synchronous block call returns.
            let writeback = ctx.in_cold_fallback && can_inline_block_call(node);
            let saved_env = ctx.env_var.clone();
            let saved_depth = ctx.env_depth;
            let saved_map = ctx.captured_map.clone();
            let saved_bl = std::mem::take(&mut ctx.block_locals);
            let lenv = self.next_tmp();
            if saved_env.is_none() {
                let _ = writeln!(
                    ctx.out,
                    "    let {lenv}: VALUE = rubun_env_new({}, {});",
                    pack_vars.len() + 1,
                    ctx.self_expr
                );
                let mut lazy_map = HashMap::new();
                for (i, lv) in pack_vars.iter().enumerate() {
                    let _ = writeln!(
                        ctx.out,
                        "    rubun_env_set({lenv}, {}, {});",
                        i + 1,
                        self.lvar_lvalue(ctx, lv)
                    );
                    lazy_map.insert(lv.clone(), (0usize, i + 1));
                }
                ctx.env_var = Some(lenv.clone());
                ctx.env_depth = 0;
                ctx.captured_map = lazy_map.clone();
                let res = self.emit_general_block_call_with_recv(ctx, node, recv, bound);
                ctx.block_locals = saved_bl;
                ctx.env_var = saved_env;
                ctx.env_depth = saved_depth;
                ctx.captured_map = saved_map;
                if writeback {
                    for lv in &pack_vars {
                        let w = self.emit_lvar_write(
                            ctx,
                            lv,
                            &format!("rubun_env_get({lenv}, {})", lazy_map[lv].1),
                        );
                        let _ = writeln!(ctx.out, "    {w};");
                    }
                }
                return res;
            } else {
                let parent_expr = saved_env.as_deref().unwrap_or("QNIL");
                let _ = writeln!(
                    ctx.out,
                    "    let {lenv}: VALUE = rubun_env_new({}, {});",
                    pack_vars.len() + 2,
                    ctx.self_expr
                );
                let _ = writeln!(ctx.out, "    rubun_env_set({lenv}, 1, {parent_expr});");
                let new_depth = saved_depth + 1;
                for (i, lv) in pack_vars.iter().enumerate() {
                    let _ = writeln!(
                        ctx.out,
                        "    rubun_env_set({lenv}, {}, {});",
                        i + 2,
                        self.lvar_lvalue(ctx, lv)
                    );
                }
                ctx.env_var = Some(lenv.clone());
                ctx.env_depth = new_depth;
                for (i, lv) in pack_vars.iter().enumerate() {
                    ctx.captured_map.insert(lv.clone(), (new_depth, i + 2));
                }
                let res = self.emit_general_block_call_with_recv(ctx, node, recv, bound);
                ctx.block_locals = saved_bl;
                ctx.env_var = saved_env;
                ctx.env_depth = saved_depth;
                ctx.captured_map = saved_map;
                if writeback {
                    for (i, lv) in pack_vars.iter().enumerate() {
                        let w = self.emit_lvar_write(
                            ctx,
                            lv,
                            &format!("rubun_env_get({lenv}, {})", i + 2),
                        );
                        let _ = writeln!(ctx.out, "    {w};");
                    }
                }
                return res;
            }
        }
        let bnode = node.block().unwrap().as_block_node().unwrap();
        let args: Vec<Node<'a>> = node
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        let nm = cid_string(node.name());
        let is_kernel_or_fcall = node.receiver().is_none()
            || node
                .receiver()
                .and_then(|r| r.as_constant_read_node())
                .map_or(false, |cr| cid_str(&cr.name()) == "Kernel");

        if is_kernel_or_fcall && args.is_empty() {
            if nm == "lambda" {
                let (cb_name, data_expr) = self.emit_block_callback(ctx, &bnode, true, false);
                let t = self.next_tmp();
                let _ = writeln!(ctx.out, "    let {}: VALUE = rubun_lambda_new({}, {});", t, cb_name, data_expr);
                return t;
            }
            if nm == "proc" {
                let (cb_name, data_expr) = self.emit_block_callback(ctx, &bnode, false, false);
                let t = self.next_tmp();
                let _ = writeln!(ctx.out, "    let {}: VALUE = rb_proc_new({}, {});", t, cb_name, data_expr);
                return t;
            }
        }

        if is_kernel_or_fcall
            && nm == "catch"
            && args.len() == 1
            && args[0].as_splat_node().is_none()
            && args[0].as_keyword_hash_node().is_none()
            && bnode.parameters().is_none()
        {
            let tag_val = self.emit_expr(ctx, &args[0]);
            let (cb_name, data_expr) = self.emit_block_callback(ctx, &bnode, false, false);
            let t = self.next_tmp();
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_catch_obj({}, {}, {});",
                t, tag_val, cb_name, data_expr
            );
            return t;
        }

        let rebind = matches!(
            nm.as_str(),
            "instance_eval"
                | "class_eval"
                | "module_eval"
                | "instance_exec"
                | "class_exec"
                | "module_exec"
                | "define_method"
                | "define_singleton_method"
                | "redefine_method"
        ) || (nm == "new"
            && node.receiver().map_or(false, |r| {
                r.as_constant_read_node()
                    .map_or(false, |cr| matches!(cid_str(&cr.name()), "Class" | "Module" | "Struct"))
                    || r.as_constant_path_node()
                        .and_then(|cp| cp.name())
                        .map_or(false, |id| matches!(cid_str(&id), "Class" | "Module" | "Struct"))
            }))
            || (nm == "define"
                && node
                    .receiver()
                    .and_then(|r| r.as_constant_read_node())
                    .map_or(false, |cr| cid_str(&cr.name()) == "Data"));

        let (cb_name, data_expr) = self.emit_block_callback(ctx, &bnode, false, rebind);
        let has_splat = args.iter().any(|a| a.as_splat_node().is_some());
        let has_kw = args.iter().any(|a| a.as_keyword_hash_node().is_some());
        let mid = self.intern_id(&nm);
        let t = self.next_tmp();
        let is_fcall = node.receiver().is_none()
            || node.receiver().map_or(false, |r| r.as_self_node().is_some());
        if !ctx.in_erb && !is_fcall && args.is_empty() && matches!(nm.as_str(), "each" | "each_pair")
            && fixed_block_args(&bnode, 2)
        {
            let _ = writeln!(ctx.out, "    let {t}: VALUE = rubun_hash_pair_block({recv}, {mid}, {cb_name}, {data_expr});");
            return t;
        }
        let single_arg = ctx.in_erb && fixed_block_args(&bnode, 1);
        let (blk_fn, block_args) = if ctx.in_erb && (single_arg || bnode.parameters().is_none()) {
            let with_block = if is_fcall { "rubun_fcall_with_block_kw" } else { "rb_funcall_with_block_kw" };
            (with_block, format!("rubun_erb_helper_proc({}, {}, {}, {single_arg})", ctx.self_expr, cb_name, data_expr))
        } else {
            let call = if is_fcall { "rubun_fcall_block_kw" } else { "rb_block_call_kw" };
            (call, format!("{}, {}", cb_name, data_expr))
        };

        if !has_splat && !has_kw {
            let vals: Vec<String> = match bound {
                Some(bound) => vec![bound.to_owned()],
                None => args.iter().map(|a| self.emit_expr(ctx, a)).collect(),
            };
            if vals.is_empty() {
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = {}({}, {}, 0, core::ptr::null(), {}, RB_NO_KEYWORDS);",
                    t, blk_fn, recv, mid, block_args
                );
            } else {
                let av = self.next_tmp();
                let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = {}({}, {}, {}, {}.as_ptr(), {}, RB_NO_KEYWORDS);",
                    t, blk_fn, recv, mid, vals.len(), av, block_args
                );
            }
        } else if !has_splat && has_kw {
            let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
            let av = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}({}, {}, {}, {}.as_ptr(), {}, RB_PASS_KEYWORDS);",
                t, blk_fn, recv, mid, vals.len(), av, block_args
            );
        } else {
            let arg_ary = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_ary_new_capa({} as c_long);", arg_ary, args.len());
            let mut kw_flag = "RB_NO_KEYWORDS";
            for (i, a) in args.iter().enumerate() {
                if let Some(sp) = a.as_splat_node() {
                    let sv = match sp.expression() {
                        Some(e) => self.emit_expr(ctx, &e),
                        None => "QNIL".to_string(),
                    };
                    let _ = writeln!(ctx.out, "    rubun_concat_splat({}, {});", arg_ary, sv);
                } else if a.as_keyword_hash_node().is_some() && i + 1 == args.len() {
                    kw_flag = "RB_PASS_KEYWORDS";
                    let av = self.emit_expr(ctx, a);
                    let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                } else {
                    let av = self.emit_expr(ctx, a);
                    let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                }
            }
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}({}, {}, rarray_len({}) as c_int, rarray_const_ptr({}), {}, {});\n    core::hint::black_box({});",
                t, blk_fn, recv, mid, arg_ary, arg_ary, block_args, kw_flag, arg_ary
            );
        }
        t
    }

    fn emit_block_pass_call_with_recv(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        recv: &str,
    ) -> String {
        self.emit_block_pass_call_with_recv_ex(ctx, node, recv, true)
    }

    fn emit_block_pass_call_with_recv_ex(
        &mut self,
        ctx: &mut Ctx,
        node: &CallNode<'a>,
        recv: &str,
        allow_ary_inline: bool,
    ) -> String {
        let ba = node.block().unwrap().as_block_argument_node().unwrap();
        let args: Vec<Node<'a>> = node
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        let has_splat = args.iter().any(|a| a.as_splat_node().is_some());
        let has_kw = args.iter().any(|a| a.as_keyword_hash_node().is_some());
        let mid = self.intern_id(cid_str(&node.name()));
        let t = self.next_tmp();
        let is_fcall = node.receiver().is_none()
            || node.receiver().map_or(false, |r| r.as_self_node().is_some());

        let bexpr_node = ba.expression();
        let fwd_name = self
            .method_info(ctx)
            .and_then(|mi| mi.forward_only_block_param.as_deref());
        let is_fwd_named = !ctx.in_c_block
            && fwd_name.is_some()
            && bexpr_node
                .as_ref()
                .and_then(|e| e.as_local_variable_read_node())
                .map_or(false, |lv| Some(cid_str(&lv.name())) == fwd_name);
        let is_fwd_anon = !ctx.in_c_block
            && self.method_info(ctx).map_or(false, |mi| mi.anon_forward_block)
            && bexpr_node.is_none();

        if is_fwd_named || is_fwd_anon {
            if ctx.no_block_variant {
                return self.emit_call_with_recv(ctx, node, recv);
            }
            let pass_fn = if is_fcall {
                "rubun_fcall_passing_block_kw"
            } else {
                "rb_funcall_passing_block_kw"
            };
            if !has_splat {
                let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
                let kw_flag = if has_kw { "RB_PASS_KEYWORDS" } else { "RB_NO_KEYWORDS" };
                if vals.is_empty() {
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = {}({}, {}, 0, core::ptr::null(), {});",
                        t, pass_fn, recv, mid, kw_flag
                    );
                } else {
                    let av = self.next_tmp();
                    let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = {}({}, {}, {}, {}.as_ptr(), {});",
                        t, pass_fn, recv, mid, vals.len(), av, kw_flag
                    );
                }
            } else {
                let arg_ary = self.next_tmp();
                let _ = writeln!(ctx.out, "    let {}: VALUE = rb_ary_new_capa({} as c_long);", arg_ary, args.len());
                let mut kw_flag = "RB_NO_KEYWORDS";
                for (i, a) in args.iter().enumerate() {
                    if let Some(sp) = a.as_splat_node() {
                        let sv = match sp.expression() {
                            Some(e) => self.emit_expr(ctx, &e),
                            None => "QNIL".to_string(),
                        };
                        let _ = writeln!(ctx.out, "    rubun_concat_splat({}, {});", arg_ary, sv);
                    } else if a.as_keyword_hash_node().is_some() && i + 1 == args.len() {
                        kw_flag = "RB_PASS_KEYWORDS";
                        let av = self.emit_expr(ctx, a);
                        let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                    } else {
                        let av = self.emit_expr(ctx, a);
                        let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                    }
                }
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = {}({}, {}, rarray_len({}) as c_int, rarray_const_ptr({}), {});\n    core::hint::black_box({});",
                    t, pass_fn, recv, mid, arg_ary, arg_ary, kw_flag, arg_ary
                );
            }
            return t;
        }

        // Wave 23: Generalized AOT Array `Symbol#to_proc` inlining (`arr.map(&:sym)`,
        // `arr.select(&:sym)`, `arr.flat_map(&:sym)`, `arr.group_by(&:sym)`, etc.).
        // Zero `Symbol#to_proc` / Proc allocation, dispatches via `RubunArIC` / `RubunIC`
        // (public-only) or direct `rb_funcallv_public` in a tight Rust loop.
        if allow_ary_inline && !is_fcall && args.is_empty() {
            let mname = cid_str(&node.name());
            if matches!(
                mname,
                "map"
                    | "filter_map"
                    | "select"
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
            ) {
                if let Some(sym_node) = bexpr_node.as_ref().and_then(|e| e.as_symbol_node()) {
                    if let Ok(sym_name) = std::str::from_utf8(sym_node.unescaped()) {
                        let rcv = self.bind_tmp(ctx, recv);
                        let each_id = self.intern_id("each");
                        let to_proc_id = self.intern_id("to_proc");
                        let sym_id = self.intern_id(sym_name);
                        let _ = writeln!(ctx.out, "    let mut {t}: VALUE = QNIL;");
                        let _ = writeln!(
                            ctx.out,
                            "    if (exact_ary_p({rcv}) || rubun_is_stock_ary_subclass49({rcv})) && rb_method_basic_definition_p(rb_cArray, {mid}) != 0 && rb_method_basic_definition_p(rb_cArray, {each_id}) != 0 && rb_method_basic_definition_p(rb_cSymbol, {to_proc_id}) != 0 {{"
                        );
                        let mut has_cnt = false;
                        match mname {
                            "map" => {
                                let _ = writeln!(
                                    ctx.out,
                                    "        {t} = rb_ary_new_capa(rarray_len({rcv}) as c_long);"
                                );
                            }
                            "filter_map" | "select" | "reject" | "flat_map" | "collect_concat" => {
                                let _ = writeln!(ctx.out, "        {t} = rb_ary_new();");
                            }
                            "group_by" => {
                                let _ = writeln!(ctx.out, "        {t} = rb_hash_new();");
                            }
                            "count" => {
                                has_cnt = true;
                                let _ = writeln!(ctx.out, "        let mut _cnt: i64 = 0;");
                            }
                            "any?" => {
                                let _ = writeln!(ctx.out, "        {t} = QFALSE;");
                            }
                            "all?" | "none?" => {
                                let _ = writeln!(ctx.out, "        {t} = QTRUE;");
                            }
                            "find" | "detect" => {
                                let _ = writeln!(ctx.out, "        {t} = QNIL;");
                            }
                            _ => {}
                        }
                        let ar_candidate_name = !sym_name.ends_with('!')
                            && !sym_name.ends_with('=')
                            && !sym_name.ends_with('?')
                            && !crate::type_hints::is_core_non_ar_col_name(sym_name);
                        let use_builtin = self.sealed_builtins
                            && matches!(
                                sym_name,
                                "nil?" | "blank?" | "present?" | "empty?" | "zero?" | "to_i"
                            );
                        let use_ar_ic = !use_builtin
                            && ar_candidate_name
                            && (self.schema_columns.contains(sym_name)
                                || self.sema.struct_member_names.contains(sym_name));
                        let use_aot_ic = !use_builtin
                            && !use_ar_ic
                            && self.sema.aot_method_names.contains(sym_name);
                        let ic_name = if use_ar_ic {
                            let ic = self.next_ic();
                            let _ = writeln!(
                                ctx.out,
                                "        static mut {ic}: RubunArIC = RubunArIC::new();"
                            );
                            Some(ic)
                        } else if use_aot_ic {
                            let ic = self.next_ic();
                            let _ = writeln!(
                                ctx.out,
                                "        static mut {ic}: RubunIC = RubunIC::new();"
                            );
                            Some(ic)
                        } else {
                            None
                        };
                        let _ = writeln!(ctx.out, "        let mut _i: isize = 0;");
                        let _ = writeln!(ctx.out, "        while _i < rarray_len({rcv}) {{");
                        let _ = writeln!(ctx.out, "            let _el: VALUE = rarray_aref({rcv}, _i);");
                        let val_expr = if use_builtin {
                            match sym_name {
                                "nil?" => "if nil_p(_el) { QTRUE } else { QFALSE }".to_string(),
                                "blank?" => "rubun_blank_p(_el)".to_string(),
                                "present?" => "rubun_present_p(_el)".to_string(),
                                "empty?" => "rubun_empty_p(_el)".to_string(),
                                "zero?" => "rubun_zero_p(_el)".to_string(),
                                "to_i" => "rubun_to_i(_el)".to_string(),
                                _ => unreachable!(),
                            }
                        } else if use_ar_ic {
                            format!(
                                "rubun_ar_ic_call_public(core::ptr::addr_of_mut!({}), _el, {})",
                                ic_name.as_ref().unwrap(),
                                sym_id
                            )
                        } else if use_aot_ic {
                            format!(
                                "rubun_ic_call0_public(core::ptr::addr_of_mut!({}), _el, {})",
                                ic_name.as_ref().unwrap(),
                                sym_id
                            )
                        } else {
                            format!("rb_funcallv_public(_el, {sym_id}, 0, core::ptr::null())")
                        };
                        let _ = writeln!(ctx.out, "            let _v: VALUE = {val_expr};");
                        match mname {
                            "map" => {
                                let _ = writeln!(ctx.out, "            rb_ary_push({t}, _v);");
                            }
                            "filter_map" => {
                                let _ = writeln!(ctx.out, "            if rtest(_v) {{ rb_ary_push({t}, _v); }}");
                            }
                            "select" => {
                                let _ = writeln!(ctx.out, "            if rtest(_v) {{ rb_ary_push({t}, _el); }}");
                            }
                            "reject" => {
                                let _ = writeln!(ctx.out, "            if !rtest(_v) {{ rb_ary_push({t}, _el); }}");
                            }
                            "count" => {
                                let _ = writeln!(ctx.out, "            if rtest(_v) {{ _cnt += 1; }}");
                            }
                            "any?" => {
                                let _ = writeln!(ctx.out, "            if rtest(_v) {{ {t} = QTRUE; break; }}");
                            }
                            "all?" => {
                                let _ = writeln!(ctx.out, "            if !rtest(_v) {{ {t} = QFALSE; break; }}");
                            }
                            "none?" => {
                                let _ = writeln!(ctx.out, "            if rtest(_v) {{ {t} = QFALSE; break; }}");
                            }
                            "find" | "detect" => {
                                let _ = writeln!(ctx.out, "            if rtest(_v) {{ {t} = _el; break; }}");
                            }
                            "flat_map" | "collect_concat" => {
                                let _ = writeln!(
                                    ctx.out,
                                    "            if exact_ary_p(_v) {{ rb_ary_concat({t}, _v); }} else {{ let _fa = rb_check_array_type(_v); if !nil_p(_fa) {{ rb_ary_concat({t}, _fa); }} else {{ rb_ary_push({t}, _v); }} }}"
                                );
                            }
                            "group_by" => {
                                let _ = writeln!(
                                    ctx.out,
                                    "            let _gb = rb_hash_lookup2({t}, _v, QUNDEF); if _gb != QUNDEF {{ rb_ary_push(_gb, _el); }} else {{ let _nb = rb_ary_new_from_values(1, &_el); rb_hash_aset({t}, _v, _nb); }}"
                                );
                            }
                            _ => {}
                        }
                        let _ = writeln!(ctx.out, "            _i += 1;\n        }}");
                        if has_cnt {
                            let _ = writeln!(ctx.out, "        {t} = long2num(_cnt);");
                        }
                        let _ = writeln!(ctx.out, "    }} else {{");
                        let _ = writeln!(
                            ctx.out,
                            "        {t} = rubun_sym_block_pass_fallback({rcv}, {mid}, {sym_id});\n    }}"
                        );
                        return t;
                    }
                }
            }
        }

        let bexpr = match bexpr_node {
            Some(e) => self.emit_expr(ctx, &e),
            None => "QNIL".to_string(),
        };
        let call_fn = if is_fcall {
            "rubun_fcall_with_block_kw"
        } else {
            "rb_funcall_with_block_kw"
        };
        let bp = self.next_tmp();
        let to_proc_id = self.intern_id("to_proc");
        let _ = writeln!(ctx.out, "    let mut {}: VALUE = {};", bp, bexpr);
        let _ = writeln!(
            ctx.out,
            "    if !nil_p({}) && !rtest(rb_obj_is_proc({})) {{ {} = rb_funcallv({}, {}, 0, core::ptr::null()); }}",
            bp, bp, bp, bp, to_proc_id
        );

        if !has_splat {
            let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
            let kw_flag = if has_kw { "RB_PASS_KEYWORDS" } else { "RB_NO_KEYWORDS" };
            if vals.is_empty() {
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = {}({}, {}, 0, core::ptr::null(), {}, {});",
                    t, call_fn, recv, mid, bp, kw_flag
                );
            } else {
                let av = self.next_tmp();
                let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = {}({}, {}, {}, {}.as_ptr(), {}, {});",
                    t, call_fn, recv, mid, vals.len(), av, bp, kw_flag
                );
            }
        } else {
            let arg_ary = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_ary_new_capa({} as c_long);", arg_ary, args.len());
            let mut kw_flag = "RB_NO_KEYWORDS";
            for (i, a) in args.iter().enumerate() {
                if let Some(sp) = a.as_splat_node() {
                    let sv = match sp.expression() {
                        Some(e) => self.emit_expr(ctx, &e),
                        None => "QNIL".to_string(),
                    };
                    let _ = writeln!(ctx.out, "    rubun_concat_splat({}, {});", arg_ary, sv);
                } else if a.as_keyword_hash_node().is_some() && i + 1 == args.len() {
                    kw_flag = "RB_PASS_KEYWORDS";
                    let av = self.emit_expr(ctx, a);
                    let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                } else {
                    let av = self.emit_expr(ctx, a);
                    let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                }
            }
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = {}({}, {}, rarray_len({}) as c_int, rarray_const_ptr({}), {}, {});\n    core::hint::black_box({});",
                t, call_fn, recv, mid, arg_ary, arg_ary, bp, kw_flag, arg_ary
            );
        }
        t
    }

    fn emit_lambda_node(&mut self, ctx: &mut Ctx, node: &LambdaNode<'a>) -> String {
        // Wave 58-3: Pack outer inlined-loop locals into a fresh per-iteration snapshot env
        // when creating a `->(...) { ... }` lambda inside an inlined loop!
        let mut pack_vars: Vec<String> = ctx
            .block_locals
            .iter()
            .filter(|lv| !ctx.captured_map.contains_key(*lv))
            .cloned()
            .collect();
        if ctx.in_cold_fallback && !ctx.in_c_block {
            if let Some(mi) = self.method_info(ctx) {
                for lv in &mi.inlined_captured_locals {
                    if !ctx.captured_map.contains_key(lv) {
                        pack_vars.push(lv.clone());
                    }
                }
            }
        }
        if !pack_vars.is_empty() {
            pack_vars.sort();
            pack_vars.dedup();
            let saved_env = ctx.env_var.clone();
            let saved_depth = ctx.env_depth;
            let saved_map = ctx.captured_map.clone();
            let saved_bl = std::mem::take(&mut ctx.block_locals);
            let lenv = self.next_tmp();
            if saved_env.is_none() {
                let _ = writeln!(
                    ctx.out,
                    "    let {lenv}: VALUE = rubun_env_new({}, {});",
                    pack_vars.len() + 1,
                    ctx.self_expr
                );
                let mut lazy_map = HashMap::new();
                for (i, lv) in pack_vars.iter().enumerate() {
                    let _ = writeln!(
                        ctx.out,
                        "    rubun_env_set({lenv}, {}, {});",
                        i + 1,
                        self.lvar_lvalue(ctx, lv)
                    );
                    lazy_map.insert(lv.clone(), (0usize, i + 1));
                }
                ctx.env_var = Some(lenv);
                ctx.env_depth = 0;
                ctx.captured_map = lazy_map;
            } else {
                let parent_expr = saved_env.as_deref().unwrap_or("QNIL");
                let _ = writeln!(
                    ctx.out,
                    "    let {lenv}: VALUE = rubun_env_new({}, {});",
                    pack_vars.len() + 2,
                    ctx.self_expr
                );
                let _ = writeln!(ctx.out, "    rubun_env_set({lenv}, 1, {parent_expr});");
                let new_depth = saved_depth + 1;
                for (i, lv) in pack_vars.iter().enumerate() {
                    let _ = writeln!(
                        ctx.out,
                        "    rubun_env_set({lenv}, {}, {});",
                        i + 2,
                        self.lvar_lvalue(ctx, lv)
                    );
                }
                ctx.env_var = Some(lenv);
                ctx.env_depth = new_depth;
                for (i, lv) in pack_vars.iter().enumerate() {
                    ctx.captured_map.insert(lv.clone(), (new_depth, i + 2));
                }
            }
            let (cb_name, data_expr) = self.emit_lambda_callback(ctx, node);
            ctx.block_locals = saved_bl;
            ctx.env_var = saved_env;
            ctx.env_depth = saved_depth;
            ctx.captured_map = saved_map;
            let t = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = rubun_lambda_new({}, {});", t, cb_name, data_expr);
            return t;
        }
        let (cb_name, data_expr) = self.emit_lambda_callback(ctx, node);
        let t = self.next_tmp();
        let _ = writeln!(ctx.out, "    let {}: VALUE = rubun_lambda_new({}, {});", t, cb_name, data_expr);
        t
    }

    fn emit_block_callback(
        &mut self,
        ctx: &mut Ctx,
        bnode: &BlockNode<'a>,
        is_lambda: bool,
        rebind_self: bool,
    ) -> (String, String) {
        let locals: Vec<String> = bnode.locals().iter().map(cid_string).collect();
        self.emit_closure_callback_common(ctx, bnode.parameters(), bnode.body(), &locals, is_lambda, rebind_self)
    }

    fn emit_lambda_callback(&mut self, ctx: &mut Ctx, lnode: &LambdaNode<'a>) -> (String, String) {
        let locals: Vec<String> = lnode.locals().iter().map(cid_string).collect();
        self.emit_closure_callback_common(ctx, lnode.parameters(), lnode.body(), &locals, true, false)
    }

    fn emit_closure_callback_common(
        &mut self,
        ctx: &mut Ctx,
        bp_node: Option<Node<'a>>,
        body: Option<Node<'a>>,
        node_locals: &[String],
        is_lambda: bool,
        rebind_self: bool,
    ) -> (String, String) {
        let cb_name = self.next_helper();
        let has_outer_env = ctx.env_var.is_some();
        let pack_var = ctx.env_var.clone().unwrap_or_else(|| ctx.self_expr.clone());

        let is_it = bp_node.as_ref().map_or(false, |b| b.as_it_parameters_node().is_some());
        let num_max = bp_node
            .as_ref()
            .and_then(|b| b.as_numbered_parameters_node())
            .map(|n| n.maximum() as usize);
        let bparams_node = bp_node
            .as_ref()
            .and_then(|b| b.as_block_parameters_node());
        let bparams = bparams_node.as_ref().and_then(|bp| bp.parameters());

        let mut b_locals: HashSet<String> = HashSet::new();
        if is_it {
            b_locals.insert("__rubun_it".to_string());
        } else if let Some(mx) = num_max {
            for k in 1..=mx {
                b_locals.insert(format!("_{}", k));
            }
        } else {
            if let Some(ref ps) = bparams {
                for rp in ps.requireds().iter() {
                    if let Some(r) = rp.as_required_parameter_node() {
                        b_locals.insert(cid_string(r.name()));
                    } else if let Some(mt) = rp.as_multi_target_node() {
                        for l in mt.lefts().iter() {
                            if let Some(r) = l.as_required_parameter_node() {
                                b_locals.insert(cid_string(r.name()));
                            } else if let Some(lt) = l.as_local_variable_target_node() {
                                b_locals.insert(cid_string(lt.name()));
                            }
                        }
                    }
                }
                for op in ps.optionals().iter() {
                    if let Some(o) = op.as_optional_parameter_node() {
                        b_locals.insert(cid_string(o.name()));
                    }
                }
                if let Some(rest) = ps.rest().and_then(|r| r.as_rest_parameter_node()) {
                    if let Some(nm) = rest.name() {
                        b_locals.insert(cid_string(nm));
                    }
                }
                if let Some(kwr) = ps.keyword_rest().and_then(|k| k.as_keyword_rest_parameter_node()) {
                    if let Some(nm) = kwr.name() {
                        b_locals.insert(cid_string(nm));
                    }
                }
            }
            if let Some(ref bpn) = bparams_node {
                for bl in bpn.locals().iter() {
                    if let Some(blv) = bl.as_block_local_variable_node() {
                        b_locals.insert(cid_string(blv.name()));
                    }
                }
            }
        }
        for lv in node_locals {
            if !ctx.captured_map.contains_key(lv) {
                b_locals.insert(lv.clone());
            }
        }
        b_locals.retain(|lv| !ctx.captured_map.contains_key(lv));

        let mut bctx = ctx.clone();
        bctx.self_expr = "b_self".to_string();
        bctx.env_var = if has_outer_env { Some("b_outer_env".to_string()) } else { None };
        bctx.has_frame = false;
        bctx.in_rescue_cb = false;
        bctx.in_c_block = true;
        bctx.in_lambda = is_lambda;
        bctx.block_locals = b_locals.clone();
        bctx.block_locals.retain(|lv| !ctx.captured_map.contains_key(lv));
        if self.type_hints.is_some() {
            for lv in &b_locals {
                bctx.var_types.remove(lv);
            }
        }
        bctx.loop_stack.clear();
        bctx.out = String::new();

        if rebind_self {
            bctx.out.push_str("    let b_self: VALUE = rb_current_receiver();\n");
        } else if ctx.in_erb {
            let lex_self = if has_outer_env { "rubun_env_get(data, 0)" } else { "data" };
            let _ = writeln!(
                bctx.out,
                "    let _vm_self: VALUE = rb_current_receiver();\n    let b_self: VALUE = if _vm_self != rubun_mRubun {{ _vm_self }} else {{ {} }};",
                lex_self
            );
        } else if has_outer_env {
            bctx.out.push_str("    let b_self: VALUE = rubun_env_get(data, 0);\n");
        } else {
            bctx.out.push_str("    let b_self: VALUE = data;\n");
        }
        if has_outer_env {
            bctx.out.push_str("    let b_outer_env: VALUE = data;\n");
        }
        if ctx.in_erb {
            let ob_ivc = self.next_ivc();
            let ob_id = self.intern_id("@output_buffer");
            let _ = writeln!(bctx.out, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ob_ivc);
            let _ = writeln!(
                bctx.out,
                "    let mut erb_ob: VALUE = rubun_ivar_get_ic(core::ptr::addr_of_mut!({}), b_self, {});",
                ob_ivc, ob_id
            );
            bctx.out.push_str("    let mut erb_raw_buf: VALUE = rubun_erb_output_buffer_raw(erb_ob);\n");
        }
        let mut bl_sorted: Vec<&String> = b_locals.iter().collect();
        bl_sorted.sort();
        for lv in &bl_sorted {
            let _ = writeln!(bctx.out, "    let mut {}: VALUE = QNIL;", Self::rs_ident(lv));
        }
        let cap_bl = Self::collect_captured_block_locals(ctx, bp_node, node_locals);
        if !cap_bl.is_empty() {
            let parent_expr = if has_outer_env { "b_outer_env" } else { "QNIL" };
            let _ = writeln!(
                bctx.out,
                "    let b_child_env: VALUE = rubun_env_new({}, b_self);",
                cap_bl.len() + 2
            );
            let _ = writeln!(bctx.out, "    rubun_env_set(b_child_env, 1, {});", parent_expr);
            bctx.env_var = Some("b_child_env".to_string());
            bctx.env_depth = ctx.env_depth + 1;
            for (i, lv) in cap_bl.into_iter().enumerate() {
                bctx.captured_map.insert(lv, (bctx.env_depth, i + 2));
            }
        }

        let total_named = if is_it {
            1
        } else if let Some(mx) = num_max {
            mx
        } else if let Some(ref ps) = bparams {
            ps.requireds().len() + ps.optionals().len()
        } else {
            0
        };

        let has_rest = bparams.as_ref().is_some_and(|params| params.rest().is_some());
        let kwrest_node = bparams
            .as_ref()
            .and_then(|params| params.keyword_rest())
            .and_then(|k| k.as_keyword_rest_parameter_node());
        let has_kwrest = kwrest_node.is_some();
        let use_splat_ary = !is_lambda && !has_kwrest && (total_named > 1 || (total_named > 0 && has_rest));
        if use_splat_ary {
            bctx.out.push_str("    let mut _splat_ary: VALUE = QNIL;\n    let mut _bargc: c_int = argc;\n");
            bctx.out.push_str("    if argc == 1 && rb_type_p(*argv, RUBY_T_ARRAY) {\n");
            bctx.out.push_str("        _splat_ary = *argv;\n        _bargc = rarray_len(_splat_ary) as c_int;\n    }\n");
        } else if has_kwrest {
            let req_len = bparams.as_ref().map_or(0, |p| p.requireds().len());
            bctx.out.push_str("    let _bargv: *const VALUE = argv;\n");
            bctx.out.push_str("    let mut _bargc: c_int = argc;\n");
            bctx.out.push_str("    let _bkwrest: VALUE = if rb_keyword_given_p() != 0 && _bargc > 0 && rb_type_p(*_bargv.add((_bargc - 1) as usize), RUBY_T_HASH) {\n");
            bctx.out.push_str("        _bargc -= 1;\n");
            bctx.out.push_str("        let _raw_kw: VALUE = *_bargv.add(_bargc as usize);\n");
            bctx.out.push_str("        rubun_kwrest_dup59(_raw_kw)\n");
            bctx.out.push_str("    } else {\n");
            bctx.out.push_str("        rb_hash_new()\n");
            bctx.out.push_str("    };\n");
            if is_lambda {
                let _ = writeln!(
                    bctx.out,
                    "    if _bargc != {req_len} {{ rb_error_arity(_bargc, {req_len}, {req_len}); }}"
                );
            }
        } else {
            bctx.out.push_str("    let _bargv: *const VALUE = argv;\n    let _bargc: c_int = argc;\n");
        }
        let arg_at = |i: usize| -> String {
            if use_splat_ary {
                format!("if !nil_p(_splat_ary) {{ rarray_aref(_splat_ary, {}) }} else {{ *argv.add({}) }}", i, i)
            } else {
                format!("*_bargv.add({})", i)
            }
        };

        if is_it {
            let w = self.emit_lvar_write(&bctx, "__rubun_it", "if _bargc > 0 { *_bargv } else { QNIL }");
            let _ = writeln!(bctx.out, "    {};", w);
        } else if let Some(mx) = num_max {
            for i in 0..mx {
                let w = self.emit_lvar_write(
                    &bctx,
                    &format!("_{}", i + 1),
                    &format!("if _bargc > {} {{ {} }} else {{ QNIL }}", i, arg_at(i)),
                );
                let _ = writeln!(bctx.out, "    {};", w);
            }
        } else if let Some(ref ps) = bparams {
            let req_len = ps.requireds().len();
            let opt_len = ps.optionals().len();
            for (i, rp) in ps.requireds().iter().enumerate() {
                if let Some(r) = rp.as_required_parameter_node() {
                    let w = self.emit_lvar_write(
                        &bctx,
                        cid_str(&r.name()),
                        &format!("if _bargc > {} {{ {} }} else {{ QNIL }}", i, arg_at(i)),
                    );
                    let _ = writeln!(bctx.out, "    {};", w);
                } else if let Some(mt) = rp.as_multi_target_node() {
                    let _ = writeln!(
                        bctx.out,
                        "    {{ let _mt = rubun_to_ary_for_masgn(if _bargc > {} {{ {} }} else {{ QNIL }});",
                        i, arg_at(i)
                    );
                    for (j, l) in mt.lefts().iter().enumerate() {
                        let lname = l
                            .as_required_parameter_node()
                            .map(|r| cid_string(r.name()))
                            .or_else(|| l.as_local_variable_target_node().map(|lt| cid_string(lt.name())));
                        if let Some(ln) = lname {
                            let w = self.emit_lvar_write(
                                &bctx,
                                &ln,
                                &format!("if rarray_len(_mt) > {} {{ rarray_aref(_mt, {}) }} else {{ QNIL }}", j, j),
                            );
                            let _ = writeln!(bctx.out, "        {};", w);
                        }
                    }
                    bctx.out.push_str("    }\n");
                }
            }
            for (i, op) in ps.optionals().iter().enumerate() {
                if let Some(o) = op.as_optional_parameter_node() {
                    let idx = req_len + i;
                    let nm = cid_string(o.name());
                    let _ = writeln!(bctx.out, "    if _bargc > {} {{", idx);
                    let w1 = self.emit_lvar_write(&bctx, &nm, &arg_at(idx));
                    let _ = writeln!(bctx.out, "        {};", w1);
                    bctx.out.push_str("    } else {\n");
                    let dv = self.emit_expr(&mut bctx, &o.value());
                    let w2 = self.emit_lvar_write(&bctx, &nm, &dv);
                    let _ = writeln!(bctx.out, "        {};", w2);
                    bctx.out.push_str("    }\n");
                }
            }
            if let Some(rest) = ps.rest().and_then(|r| r.as_rest_parameter_node()) {
                if let Some(nm) = rest.name() {
                    let rs = req_len + opt_len;
                    let expr = if use_splat_ary {
                        format!(
                            "if _bargc > {} {{ if !nil_p(_splat_ary) {{ let _ra = rb_ary_new_capa((_bargc - {}) as c_long); for _ri in {}.._bargc {{ rb_ary_push(_ra, rarray_aref(_splat_ary, _ri as isize)); }} _ra }} else {{ rb_ary_new_from_values((_bargc - {}) as c_long, argv.add({})) }} }} else {{ rb_ary_new() }}",
                            rs, rs, rs, rs, rs
                        )
                    } else {
                        format!(
                            "if _bargc > {} {{ rb_ary_new_from_values((_bargc - {}) as c_long, _bargv.add({})) }} else {{ rb_ary_new() }}",
                            rs, rs, rs
                        )
                    };
                    let w = self.emit_lvar_write(&bctx, cid_str(&nm), &expr);
                    let _ = writeln!(bctx.out, "    {};", w);
                }
            }
            if let Some(kwr) = kwrest_node {
                if let Some(nm) = kwr.name() {
                    let w = self.emit_lvar_write(&bctx, cid_str(&nm), "_bkwrest");
                    let _ = writeln!(bctx.out, "    {};", w);
                }
            }
        }

        let res = match body {
            Some(b) => self.emit_expr(&mut bctx, &b),
            None => "QNIL".to_string(),
        };
        let _ = writeln!(bctx.out, "    {}", res);

        let mut h = String::with_capacity(bctx.out.len() + 128);
        if ctx.in_cold_fallback {
            h.push_str("\n#[cold]");
        }
        let _ = writeln!(
            h,
            "\nunsafe extern \"C\" fn {}(_yielded_arg: VALUE, data: VALUE, argc: c_int, argv: *const VALUE, _blockarg: VALUE) -> VALUE {{",
            cb_name
        );
        h.push_str(&bctx.out);
        h.push_str("}\n");
        self.part_defs[ctx.part].push_str(&h);

        (cb_name, pack_var)
    }

    // ── Yield, Super, Defined? ──────────────────────────────────────────────

    fn emit_yield_node(&mut self, ctx: &mut Ctx, args_opt: Option<ruby_prism::ArgumentsNode<'a>>) -> String {
        let args: Vec<Node<'a>> = args_opt
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        let has_splat = args.iter().any(|a| a.as_splat_node().is_some());
        let has_kw = args.iter().any(|a| a.as_keyword_hash_node().is_some());
        let t = self.next_tmp();
        if args.is_empty() {
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_yield_values2(0, core::ptr::null());", t);
        } else if !has_splat && !has_kw && args.len() == 1 {
            let v = self.emit_expr(ctx, &args[0]);
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_yield({});", t, v);
        } else if !has_splat {
            let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
            let av = self.next_tmp();
            let kw_flag = if has_kw { "RB_PASS_KEYWORDS" } else { "RB_NO_KEYWORDS" };
            let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_yield_values_kw({}, {}.as_ptr(), {});",
                t, vals.len(), av, kw_flag
            );
        } else {
            let arg_ary = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_ary_new_capa({} as c_long);", arg_ary, args.len());
            let mut kw_flag = "RB_NO_KEYWORDS";
            for (i, a) in args.iter().enumerate() {
                if let Some(sp) = a.as_splat_node() {
                    let sv = match sp.expression() {
                        Some(e) => self.emit_expr(ctx, &e),
                        None => "QNIL".to_string(),
                    };
                    let _ = writeln!(ctx.out, "    rubun_concat_splat({}, {});", arg_ary, sv);
                } else if a.as_keyword_hash_node().is_some() && i + 1 == args.len() {
                    kw_flag = "RB_PASS_KEYWORDS";
                    let av = self.emit_expr(ctx, a);
                    let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                } else {
                    let av = self.emit_expr(ctx, a);
                    let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                }
            }
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_yield_values_kw(rarray_len({}) as c_int, rarray_const_ptr({}), {});\n    core::hint::black_box({});",
                t, arg_ary, arg_ary, kw_flag, arg_ary
            );
        }
        t
    }

    fn emit_super_node(&mut self, ctx: &mut Ctx, args_opt: Option<ruby_prism::ArgumentsNode<'a>>) -> String {
        let args: Vec<Node<'a>> = args_opt
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        let has_splat = args.iter().any(|a| a.as_splat_node().is_some());
        let has_kw = args.iter().any(|a| a.as_keyword_hash_node().is_some());
        let t = self.next_tmp();
        if !has_splat {
            let vals: Vec<String> = args.iter().map(|a| self.emit_expr(ctx, a)).collect();
            let kw_flag = if has_kw { "RB_PASS_KEYWORDS" } else { "RB_NO_KEYWORDS" };
            if vals.is_empty() {
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = rb_call_super_kw(0, core::ptr::null(), {});",
                    t, kw_flag
                );
            } else {
                let av = self.next_tmp();
                let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = rb_call_super_kw({}, {}.as_ptr(), {});",
                    t, vals.len(), av, kw_flag
                );
            }
        } else {
            let arg_ary = self.next_tmp();
            let _ = writeln!(ctx.out, "    let {}: VALUE = rb_ary_new_capa({} as c_long);", arg_ary, args.len());
            let mut kw_flag = "RB_NO_KEYWORDS";
            for (i, a) in args.iter().enumerate() {
                if let Some(sp) = a.as_splat_node() {
                    let sv = match sp.expression() {
                        Some(e) => self.emit_expr(ctx, &e),
                        None => "QNIL".to_string(),
                    };
                    let _ = writeln!(ctx.out, "    rubun_concat_splat({}, {});", arg_ary, sv);
                } else if a.as_keyword_hash_node().is_some() && i + 1 == args.len() {
                    kw_flag = "RB_PASS_KEYWORDS";
                    let av = self.emit_expr(ctx, a);
                    let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                } else {
                    let av = self.emit_expr(ctx, a);
                    let _ = writeln!(ctx.out, "    rb_ary_push({}, {});", arg_ary, av);
                }
            }
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_call_super_kw(rarray_len({}) as c_int, rarray_const_ptr({}), {});\n    core::hint::black_box({});",
                t, arg_ary, arg_ary, kw_flag, arg_ary
            );
        }
        t
    }

    fn emit_forwarding_super_node(&mut self, ctx: &mut Ctx) -> String {
        let t = self.next_tmp();
        let mi = self.method_info(ctx).unwrap();
        let params = mi.def_node.parameters();
        let req_names: Vec<String> = params
            .as_ref()
            .map(|p| {
                p.requireds()
                    .iter()
                    .filter_map(|r| r.as_required_parameter_node().map(|rp| cid_string(rp.name())))
                    .collect()
            })
            .unwrap_or_default();
        let opt_names: Vec<String> = params
            .as_ref()
            .map(|p| {
                p.optionals()
                    .iter()
                    .filter_map(|o| o.as_optional_parameter_node().map(|op| cid_string(op.name())))
                    .collect()
            })
            .unwrap_or_default();
        let post_names: Vec<String> = params
            .as_ref()
            .map(|p| {
                p.posts()
                    .iter()
                    .filter_map(|r| r.as_required_parameter_node().map(|rp| cid_string(rp.name())))
                    .collect()
            })
            .unwrap_or_default();
        let has_rest = params.as_ref().map_or(false, |p| p.rest().is_some());
        let has_destructured = params.as_ref().map_or(false, |p| {
            p.requireds().len() != req_names.len() || p.posts().len() != post_names.len()
        });
        let simple_pos = !mi.uses_keywords && !has_rest && !has_destructured;

        if simple_pos {
            let mut all_names = req_names;
            all_names.extend(opt_names);
            all_names.extend(post_names);
            if all_names.is_empty() {
                let _ = writeln!(ctx.out, "    let {}: VALUE = rb_call_super(0, core::ptr::null());", t);
            } else {
                let av = self.next_tmp();
                let vals: Vec<String> = all_names.iter().map(|nm| self.lvar_lvalue(ctx, nm)).collect();
                let _ = writeln!(ctx.out, "    let {}: [VALUE; {}] = [{}];", av, vals.len(), vals.join(", "));
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = rb_call_super({}, {}.as_ptr());",
                    t, vals.len(), av
                );
            }
        } else if ctx.has_frame {
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_call_super_kw((*f)._argc, (*f)._argv as *const VALUE, rb_pass_called_keywords());",
                t
            );
        } else {
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_call_super_kw(argc, argv as *const VALUE, rb_pass_called_keywords());",
                t
            );
        }
        t
    }

    fn emit_defined_node(&mut self, ctx: &mut Ctx, node: &ruby_prism::DefinedNode<'a>) -> String {
        let v = node.value();
        let t = self.next_tmp();
        if let Some(cr) = v.as_constant_read_node() {
            let id = self.intern_id(cid_str(&cr.name()));
            let fs = self.intern_fstr(b"constant");
            if ctx.nesting_names.is_empty() && !ctx.in_sclass {
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = if rubun_const_defined_nested(core::ptr::null(), 0, {}, {}) {{ {} }} else {{ QNIL }};",
                    t, ctx.self_expr, id, fs
                );
            } else {
                let extra_sclass = if ctx.in_sclass { 1 } else { 0 };
                let n = ctx.nesting_names.len() + extra_sclass;

                let _ = writeln!(ctx.out, "    let {}: VALUE = {{", t);
                let _ = writeln!(ctx.out, "        let mut nest_{}: [VALUE; {}] = [QNIL; {}];", t, n, n);
                self.emit_lexical_scopes(ctx, &t);
                let _ = writeln!(
                    ctx.out,
                    "        if rubun_const_defined_nested(nest_{}.as_ptr(), {}, {}, {}) {{ {} }} else {{ QNIL }}\n    }};",
                    t, n, ctx.self_expr, id, fs
                );
            }
        } else if let Some(cp) = v.as_constant_path_node() {
            if let Some((is_cbase, segs)) = Self::collect_static_const_path(&v) {
                let fs = self.intern_fstr(b"constant");
                let id_exprs: Vec<String> = segs.iter().map(|s| self.intern_id(s)).collect();
                let id_len = id_exprs.len();
                let cbase_i: i32 = if is_cbase { 1 } else { 0 };
                let can_cache = is_cbase || !ctx.in_sclass;
                if can_cache {
                    let cc = self.next_cc();
                    let _ = writeln!(ctx.out, "    static mut {}: RubunConstCache = RubunConstCache::new();", cc);
                    let _ = writeln!(
                        ctx.out,
                        "    let {}: VALUE = if {}.val != QUNDEF && {}.epoch == rubun_const_epoch {{ {}.val }} else {{",
                        t, cc, cc, cc
                    );
                    let _ = writeln!(ctx.out, "        let ids_{}: [ID; {}] = [{}];", t, id_len, id_exprs.join(", "));
                    if is_cbase || (ctx.nesting_names.is_empty() && !ctx.in_sclass) {
                        let _ = writeln!(
                            ctx.out,
                            "        rubun_const_path_defined_cached(core::ptr::addr_of_mut!({}), core::ptr::null(), 0, {}, ids_{}.as_ptr(), {}, {})",
                            cc, cbase_i, t, id_len, fs
                        );
                    } else {
                        let n = ctx.nesting_names.len();
                        let _ = writeln!(ctx.out, "        let mut nest_{}: [VALUE; {}] = [QNIL; {}];", t, n, n);
                        self.emit_lexical_scopes(ctx, &t);
                        let _ = writeln!(
                            ctx.out,
                            "        rubun_const_path_defined_cached(core::ptr::addr_of_mut!({}), nest_{}.as_ptr(), {}, {}, ids_{}.as_ptr(), {}, {})",
                            cc, t, n, cbase_i, t, id_len, fs
                        );
                    }
                    let _ = writeln!(ctx.out, "    }};");
                } else {
                    let extra_sclass = if ctx.in_sclass { 1 } else { 0 };
                    let n = ctx.nesting_names.len() + extra_sclass;
                    let _ = writeln!(ctx.out, "    let {}: VALUE = {{", t);
                    let _ = writeln!(ctx.out, "        let ids_{}: [ID; {}] = [{}];", t, id_len, id_exprs.join(", "));
                    let _ = writeln!(ctx.out, "        let mut nest_{}: [VALUE; {}] = [QNIL; {}];", t, n, n);
                    self.emit_lexical_scopes(ctx, &t);
                    let _ = writeln!(
                        ctx.out,
                        "        rubun_const_path_defined_cached(core::ptr::null_mut(), nest_{}.as_ptr(), {}, {}, ids_{}.as_ptr(), {}, {})\n    }};",
                        t, n, cbase_i, t, id_len, fs
                    );
                }
            } else {
                let _ = cp;
                let sl = String::from_utf8_lossy(v.location().as_slice());
                let code = format!("defined?({})", sl);
                let _ = writeln!(
                    ctx.out,
                    "    let {}: VALUE = rb_eval_string({});",
                    t,
                    Self::rs_cstr(code.as_bytes())
                );
            }
        } else if let Some(iv) = v.as_instance_variable_read_node() {
            let ivc = self.next_ivc();
            let id = self.intern_id(cid_str(&iv.name()));
            let fs = self.intern_fstr(b"instance-variable");
            let _ = writeln!(ctx.out, "    static mut {}: RubunIvarCache = RubunIvarCache::new();", ivc);
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = if rtest(rubun_ivar_defined_ic(core::ptr::addr_of_mut!({}), {}, {})) {{ {} }} else {{ QNIL }};",
                t, ivc, ctx.self_expr, id, fs
            );
        } else if v.as_local_variable_read_node().is_some() {
            let fs = self.intern_fstr(b"local-variable");
            let _ = writeln!(ctx.out, "    let {}: VALUE = {};", t, fs);
        } else if v.as_yield_node().is_some() {
            let fs = self.intern_fstr(b"yield");
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = if rb_block_given_p() != 0 {{ {} }} else {{ QNIL }};",
                t, fs
            );
        } else {
            let sl = String::from_utf8_lossy(v.location().as_slice());
            let code = format!("defined?({})", sl);
            let _ = writeln!(
                ctx.out,
                "    let {}: VALUE = rb_eval_string({});",
                t,
                Self::rs_cstr(code.as_bytes())
            );
        }
        t
    }
}

fn is_reserved_render_option(k: &str) -> bool {
    matches!(
        k,
        "partial"
            | "locals"
            | "object"
            | "collection"
            | "layout"
            | "formats"
            | "variants"
            | "handlers"
            | "as"
            | "spacer_template"
            | "cached"
            | "template"
            | "inline"
            | "plain"
            | "html"
            | "body"
            | "json"
            | "xml"
            | "js"
            | "file"
            | "status"
            | "content_type"
            | "location"
    )
}

fn extract_sym_pairs<'a>(
    elems: ruby_prism::NodeList<'a>,
    forbid_reserved: bool,
) -> Option<Vec<(String, Node<'a>)>> {
    let mut pairs: Vec<(String, Node<'a>)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for e in elems.iter() {
        let assoc = e.as_assoc_node()?;
        let sym = assoc.key().as_symbol_node()?;
        let k = String::from_utf8(sym.unescaped().to_vec()).ok()?;
        if k.is_empty() || (forbid_reserved && is_reserved_render_option(&k)) {
            return None;
        }
        if !seen.insert(k.clone()) {
            return None;
        }
        pairs.push((k, assoc.value()));
    }
    if pairs.is_empty() || pairs.len() > 8 {
        return None;
    }
    Some(pairs)
}

/// Recognizes static-partial ERB render sites whose locals can be passed on the stack
/// without allocating a Ruby Hash:
///   1. `render "boards/item_tile", board: board, item: item`
///   2. `render partial: "boards/item_tile", locals: { board: board, item: item }`
fn extract_static_partial_render<'a>(
    rargs: &[Node<'a>],
) -> Option<(Vec<u8>, Vec<(String, Node<'a>)>, bool)> {
    if rargs.len() == 2 {
        let lit = rargs[0].as_string_node()?;
        let bytes = lit.unescaped().to_vec();
        if bytes.is_empty() || bytes.len() > 192 {
            return None;
        }
        let kw = rargs[1].as_keyword_hash_node()?;
        let pairs = extract_sym_pairs(kw.elements(), true)?;
        return Some((bytes, pairs, false));
    }
    if rargs.len() == 1 {
        let kw = rargs[0].as_keyword_hash_node()?;
        let mut partial_bytes: Option<Vec<u8>> = None;
        let mut locals_pairs: Option<Vec<(String, Node<'a>)>> = None;
        let mut count = 0usize;
        for e in kw.elements().iter() {
            let assoc = e.as_assoc_node()?;
            let sym = assoc.key().as_symbol_node()?;
            count += 1;
            match sym.unescaped() {
                b"partial" => {
                    let lit = assoc.value().as_string_node()?;
                    let b = lit.unescaped().to_vec();
                    if b.is_empty() || b.len() > 192 {
                        return None;
                    }
                    partial_bytes = Some(b);
                }
                b"locals" => {
                    let h = assoc.value().as_hash_node()?;
                    locals_pairs = Some(extract_sym_pairs(h.elements(), false)?);
                }
                _ => return None,
            }
        }
        if count == 2 {
            if let (Some(pb), Some(lp)) = (partial_bytes, locals_pairs) {
                return Some((pb, lp, true));
            }
        }
    }
    None
}
