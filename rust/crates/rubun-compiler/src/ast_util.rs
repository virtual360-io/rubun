use ruby_prism::{
    BlockNode, ConstantId, Integer, LambdaNode, Node, Visit,
};
use std::collections::HashSet;

pub(crate) fn fixed_block_args(block: &BlockNode<'_>, arity: usize) -> bool {
    block.parameters().and_then(|node| node.as_block_parameters_node())
        .and_then(|params| params.parameters())
        .is_some_and(|p| p.requireds().len() == arity
            && p.requireds().iter().all(|arg| arg.as_required_parameter_node().is_some())
            && p.optionals().is_empty() && p.rest().is_none() && p.posts().is_empty()
            && p.keywords().is_empty() && p.keyword_rest().is_none() && p.block().is_none())
}

pub type NodeKey = (usize, usize, usize); // (file_id, start_offset, end_offset)

#[inline]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn fnv1a_hex(parts: &[&[u8]]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            h ^= 0xff;
            h = h.wrapping_mul(0x100000001b3);
        }
        for &b in *part {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    format!("{:016x}", h)
}

#[inline]
pub fn node_key(file_id: usize, node: &Node<'_>) -> NodeKey {
    loc_key(file_id, &node.location())
}

#[inline]
pub fn loc_key(file_id: usize, loc: &ruby_prism::Location<'_>) -> NodeKey {
    let sl = loc.as_slice();
    (file_id, sl.as_ptr() as usize, sl.len())
}

#[inline]
pub fn cid_str<'a>(id: &ConstantId<'a>) -> &'a str {
    std::str::from_utf8(id.as_slice()).unwrap_or("")
}

#[inline]
pub fn cid_string(id: ConstantId<'_>) -> String {
    String::from_utf8_lossy(id.as_slice()).into_owned()
}

#[inline]
pub fn bytes_string(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

pub fn integer_to_i64(int: &Integer<'_>) -> Option<i64> {
    let (neg, digits) = int.to_u32_digits();
    let mag: u64 = match digits.len() {
        0 => 0,
        1 => digits[0] as u64,
        2 => (digits[0] as u64) | ((digits[1] as u64) << 32),
        _ => return None,
    };
    if neg {
        if mag == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else if mag <= i64::MAX as u64 {
            Some(-(mag as i64))
        } else {
            None
        }
    } else if mag <= i64::MAX as u64 {
        Some(mag as i64)
    } else {
        None
    }
}

pub fn integer_to_decimal_string(int: &Integer<'_>) -> String {
    if let Some(v) = integer_to_i64(int) {
        return v.to_string();
    }
    let (neg, digits) = int.to_u32_digits();
    // Arbitrary precision base-2^32 to decimal
    let mut limbs: Vec<u32> = digits.to_vec();
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
    if limbs.is_empty() {
        return "0".to_string();
    }
    let mut rev_digits = Vec::new();
    while !limbs.is_empty() {
        let mut rem: u64 = 0;
        for limb in limbs.iter_mut().rev() {
            let cur = (rem << 32) | (*limb as u64);
            *limb = (cur / 10) as u32;
            rem = cur % 10;
        }
        rev_digits.push((b'0' + rem as u8) as char);
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
    }
    if neg {
        rev_digits.push('-');
    }
    rev_digits.into_iter().rev().collect()
}

#[inline]
pub fn fixable_i64(n: i64) -> bool {
    n >= -4_611_686_018_427_387_904 && n <= 4_611_686_018_427_387_903
}

pub fn node_type_name(node: &Node<'_>) -> &'static str {
    match node {
        Node::ProgramNode { .. } => "ProgramNode",
        Node::StatementsNode { .. } => "StatementsNode",
        Node::CallNode { .. } => "CallNode",
        Node::ArgumentsNode { .. } => "ArgumentsNode",
        Node::LocalVariableReadNode { .. } => "LocalVariableReadNode",
        Node::LocalVariableWriteNode { .. } => "LocalVariableWriteNode",
        Node::LocalVariableOperatorWriteNode { .. } => "LocalVariableOperatorWriteNode",
        Node::LocalVariableOrWriteNode { .. } => "LocalVariableOrWriteNode",
        Node::LocalVariableAndWriteNode { .. } => "LocalVariableAndWriteNode",
        Node::LocalVariableTargetNode { .. } => "LocalVariableTargetNode",
        Node::InstanceVariableReadNode { .. } => "InstanceVariableReadNode",
        Node::InstanceVariableWriteNode { .. } => "InstanceVariableWriteNode",
        Node::InstanceVariableOperatorWriteNode { .. } => "InstanceVariableOperatorWriteNode",
        Node::InstanceVariableOrWriteNode { .. } => "InstanceVariableOrWriteNode",
        Node::InstanceVariableAndWriteNode { .. } => "InstanceVariableAndWriteNode",
        Node::InstanceVariableTargetNode { .. } => "InstanceVariableTargetNode",
        Node::ClassVariableReadNode { .. } => "ClassVariableReadNode",
        Node::ClassVariableWriteNode { .. } => "ClassVariableWriteNode",
        Node::ClassVariableOrWriteNode { .. } => "ClassVariableOrWriteNode",
        Node::ClassVariableOperatorWriteNode { .. } => "ClassVariableOperatorWriteNode",
        Node::GlobalVariableReadNode { .. } => "GlobalVariableReadNode",
        Node::GlobalVariableWriteNode { .. } => "GlobalVariableWriteNode",
        Node::BackReferenceReadNode { .. } => "BackReferenceReadNode",
        Node::NumberedReferenceReadNode { .. } => "NumberedReferenceReadNode",
        Node::ConstantReadNode { .. } => "ConstantReadNode",
        Node::ConstantPathNode { .. } => "ConstantPathNode",
        Node::ConstantWriteNode { .. } => "ConstantWriteNode",
        Node::ConstantPathWriteNode { .. } => "ConstantPathWriteNode",
        Node::ConstantOrWriteNode { .. } => "ConstantOrWriteNode",
        Node::ConstantPathOrWriteNode { .. } => "ConstantPathOrWriteNode",
        Node::ConstantTargetNode { .. } => "ConstantTargetNode",
        Node::ConstantPathTargetNode { .. } => "ConstantPathTargetNode",
        Node::StringNode { .. } => "StringNode",
        Node::InterpolatedStringNode { .. } => "InterpolatedStringNode",
        Node::EmbeddedStatementsNode { .. } => "EmbeddedStatementsNode",
        Node::EmbeddedVariableNode { .. } => "EmbeddedVariableNode",
        Node::SymbolNode { .. } => "SymbolNode",
        Node::InterpolatedSymbolNode { .. } => "InterpolatedSymbolNode",
        Node::IntegerNode { .. } => "IntegerNode",
        Node::FloatNode { .. } => "FloatNode",
        Node::RationalNode { .. } => "RationalNode",
        Node::NilNode { .. } => "NilNode",
        Node::TrueNode { .. } => "TrueNode",
        Node::FalseNode { .. } => "FalseNode",
        Node::SelfNode { .. } => "SelfNode",
        Node::ArrayNode { .. } => "ArrayNode",
        Node::HashNode { .. } => "HashNode",
        Node::KeywordHashNode { .. } => "KeywordHashNode",
        Node::AssocNode { .. } => "AssocNode",
        Node::AssocSplatNode { .. } => "AssocSplatNode",
        Node::SplatNode { .. } => "SplatNode",
        Node::RangeNode { .. } => "RangeNode",
        Node::RegularExpressionNode { .. } => "RegularExpressionNode",
        Node::InterpolatedRegularExpressionNode { .. } => "InterpolatedRegularExpressionNode",
        Node::ParenthesesNode { .. } => "ParenthesesNode",
        Node::IfNode { .. } => "IfNode",
        Node::UnlessNode { .. } => "UnlessNode",
        Node::ElseNode { .. } => "ElseNode",
        Node::AndNode { .. } => "AndNode",
        Node::OrNode { .. } => "OrNode",
        Node::CaseNode { .. } => "CaseNode",
        Node::WhenNode { .. } => "WhenNode",
        Node::WhileNode { .. } => "WhileNode",
        Node::UntilNode { .. } => "UntilNode",
        Node::BreakNode { .. } => "BreakNode",
        Node::NextNode { .. } => "NextNode",
        Node::ReturnNode { .. } => "ReturnNode",
        Node::BeginNode { .. } => "BeginNode",
        Node::RescueNode { .. } => "RescueNode",
        Node::RescueModifierNode { .. } => "RescueModifierNode",
        Node::EnsureNode { .. } => "EnsureNode",
        Node::DefNode { .. } => "DefNode",
        Node::ParametersNode { .. } => "ParametersNode",
        Node::RequiredParameterNode { .. } => "RequiredParameterNode",
        Node::OptionalParameterNode { .. } => "OptionalParameterNode",
        Node::RestParameterNode { .. } => "RestParameterNode",
        Node::RequiredKeywordParameterNode { .. } => "RequiredKeywordParameterNode",
        Node::OptionalKeywordParameterNode { .. } => "OptionalKeywordParameterNode",
        Node::KeywordRestParameterNode { .. } => "KeywordRestParameterNode",
        Node::BlockParameterNode { .. } => "BlockParameterNode",
        Node::BlockNode { .. } => "BlockNode",
        Node::BlockParametersNode { .. } => "BlockParametersNode",
        Node::ItParametersNode { .. } => "ItParametersNode",
        Node::ItLocalVariableReadNode { .. } => "ItLocalVariableReadNode",
        Node::NumberedParametersNode { .. } => "NumberedParametersNode",
        Node::BlockArgumentNode { .. } => "BlockArgumentNode",
        Node::LambdaNode { .. } => "LambdaNode",
        Node::YieldNode { .. } => "YieldNode",
        Node::SuperNode { .. } => "SuperNode",
        Node::ForwardingSuperNode { .. } => "ForwardingSuperNode",
        Node::ClassNode { .. } => "ClassNode",
        Node::ModuleNode { .. } => "ModuleNode",
        Node::SingletonClassNode { .. } => "SingletonClassNode",
        Node::MultiWriteNode { .. } => "MultiWriteNode",
        Node::MultiTargetNode { .. } => "MultiTargetNode",
        Node::IndexOperatorWriteNode { .. } => "IndexOperatorWriteNode",
        Node::IndexOrWriteNode { .. } => "IndexOrWriteNode",
        Node::IndexAndWriteNode { .. } => "IndexAndWriteNode",
        Node::IndexTargetNode { .. } => "IndexTargetNode",
        Node::CallOperatorWriteNode { .. } => "CallOperatorWriteNode",
        Node::CallOrWriteNode { .. } => "CallOrWriteNode",
        Node::CallAndWriteNode { .. } => "CallAndWriteNode",
        Node::CallTargetNode { .. } => "CallTargetNode",
        Node::ImplicitNode { .. } => "ImplicitNode",
        Node::ImplicitRestNode { .. } => "ImplicitRestNode",
        Node::AliasMethodNode { .. } => "AliasMethodNode",
        Node::DefinedNode { .. } => "DefinedNode",
        Node::SourceFileNode { .. } => "SourceFileNode",
        Node::SourceLineNode { .. } => "SourceLineNode",
        Node::SourceEncodingNode { .. } => "SourceEncodingNode",
        Node::XStringNode { .. } => "XStringNode",
        Node::InterpolatedXStringNode { .. } => "InterpolatedXStringNode",
        Node::RetryNode { .. } => "RetryNode",
        Node::RedoNode { .. } => "RedoNode",
        Node::MatchLastLineNode { .. } => "MatchLastLineNode",
        Node::MatchPredicateNode { .. } => "MatchPredicateNode",
        Node::MatchRequiredNode { .. } => "MatchRequiredNode",
        Node::MatchWriteNode { .. } => "MatchWriteNode",
        Node::CaseMatchNode { .. } => "CaseMatchNode",
        Node::InNode { .. } => "InNode",
        Node::ForNode { .. } => "ForNode",
        Node::FlipFlopNode { .. } => "FlipFlopNode",
        Node::UndefNode { .. } => "UndefNode",
        Node::ForwardingArgumentsNode { .. } => "ForwardingArgumentsNode",
        Node::ForwardingParameterNode { .. } => "ForwardingParameterNode",
        Node::NoKeywordsParameterNode { .. } => "NoKeywordsParameterNode",
        Node::BlockLocalVariableNode { .. } => "BlockLocalVariableNode",
        Node::ImaginaryNode { .. } => "ImaginaryNode",
        Node::GlobalVariableOrWriteNode { .. } => "GlobalVariableOrWriteNode",
        Node::GlobalVariableAndWriteNode { .. } => "GlobalVariableAndWriteNode",
        Node::GlobalVariableOperatorWriteNode { .. } => "GlobalVariableOperatorWriteNode",
        Node::GlobalVariableTargetNode { .. } => "GlobalVariableTargetNode",
        Node::ClassVariableAndWriteNode { .. } => "ClassVariableAndWriteNode",
        Node::ClassVariableTargetNode { .. } => "ClassVariableTargetNode",
        Node::ConstantAndWriteNode { .. } => "ConstantAndWriteNode",
        Node::ConstantPathAndWriteNode { .. } => "ConstantPathAndWriteNode",
        Node::ConstantOperatorWriteNode { .. } => "ConstantOperatorWriteNode",
        Node::ConstantPathOperatorWriteNode { .. } => "ConstantPathOperatorWriteNode",
        Node::PreExecutionNode { .. } => "PreExecutionNode",
        Node::PostExecutionNode { .. } => "PostExecutionNode",
        _ => "UnsupportedNode",
    }
}

pub fn is_supported_node(node: &Node<'_>) -> bool {
    matches!(
        node,
        Node::ProgramNode { .. }
            | Node::StatementsNode { .. }
            | Node::CallNode { .. }
            | Node::ArgumentsNode { .. }
            | Node::LocalVariableReadNode { .. }
            | Node::LocalVariableWriteNode { .. }
            | Node::LocalVariableOperatorWriteNode { .. }
            | Node::LocalVariableOrWriteNode { .. }
            | Node::LocalVariableAndWriteNode { .. }
            | Node::LocalVariableTargetNode { .. }
            | Node::InstanceVariableReadNode { .. }
            | Node::InstanceVariableWriteNode { .. }
            | Node::InstanceVariableOperatorWriteNode { .. }
            | Node::InstanceVariableOrWriteNode { .. }
            | Node::InstanceVariableAndWriteNode { .. }
            | Node::InstanceVariableTargetNode { .. }
            | Node::ClassVariableReadNode { .. }
            | Node::ClassVariableWriteNode { .. }
            | Node::ClassVariableOrWriteNode { .. }
            | Node::ClassVariableOperatorWriteNode { .. }
            | Node::GlobalVariableReadNode { .. }
            | Node::GlobalVariableWriteNode { .. }
            | Node::BackReferenceReadNode { .. }
            | Node::NumberedReferenceReadNode { .. }
            | Node::ConstantReadNode { .. }
            | Node::ConstantPathNode { .. }
            | Node::ConstantWriteNode { .. }
            | Node::ConstantPathWriteNode { .. }
            | Node::ConstantOrWriteNode { .. }
            | Node::ConstantPathOrWriteNode { .. }
            | Node::ConstantTargetNode { .. }
            | Node::ConstantPathTargetNode { .. }
            | Node::StringNode { .. }
            | Node::InterpolatedStringNode { .. }
            | Node::EmbeddedStatementsNode { .. }
            | Node::EmbeddedVariableNode { .. }
            | Node::SymbolNode { .. }
            | Node::InterpolatedSymbolNode { .. }
            | Node::IntegerNode { .. }
            | Node::FloatNode { .. }
            | Node::RationalNode { .. }
            | Node::NilNode { .. }
            | Node::TrueNode { .. }
            | Node::FalseNode { .. }
            | Node::SelfNode { .. }
            | Node::ArrayNode { .. }
            | Node::HashNode { .. }
            | Node::KeywordHashNode { .. }
            | Node::AssocNode { .. }
            | Node::AssocSplatNode { .. }
            | Node::SplatNode { .. }
            | Node::RangeNode { .. }
            | Node::RegularExpressionNode { .. }
            | Node::InterpolatedRegularExpressionNode { .. }
            | Node::ParenthesesNode { .. }
            | Node::IfNode { .. }
            | Node::UnlessNode { .. }
            | Node::ElseNode { .. }
            | Node::AndNode { .. }
            | Node::OrNode { .. }
            | Node::CaseNode { .. }
            | Node::WhenNode { .. }
            | Node::WhileNode { .. }
            | Node::UntilNode { .. }
            | Node::BreakNode { .. }
            | Node::NextNode { .. }
            | Node::ReturnNode { .. }
            | Node::BeginNode { .. }
            | Node::RescueNode { .. }
            | Node::RescueModifierNode { .. }
            | Node::EnsureNode { .. }
            | Node::DefNode { .. }
            | Node::ParametersNode { .. }
            | Node::RequiredParameterNode { .. }
            | Node::OptionalParameterNode { .. }
            | Node::RestParameterNode { .. }
            | Node::RequiredKeywordParameterNode { .. }
            | Node::OptionalKeywordParameterNode { .. }
            | Node::KeywordRestParameterNode { .. }
            | Node::BlockParameterNode { .. }
            | Node::BlockNode { .. }
            | Node::BlockParametersNode { .. }
            | Node::ItParametersNode { .. }
            | Node::ItLocalVariableReadNode { .. }
            | Node::NumberedParametersNode { .. }
            | Node::BlockArgumentNode { .. }
            | Node::LambdaNode { .. }
            | Node::YieldNode { .. }
            | Node::SuperNode { .. }
            | Node::ForwardingSuperNode { .. }
            | Node::ClassNode { .. }
            | Node::ModuleNode { .. }
            | Node::SingletonClassNode { .. }
            | Node::MultiWriteNode { .. }
            | Node::MultiTargetNode { .. }
            | Node::IndexOperatorWriteNode { .. }
            | Node::IndexOrWriteNode { .. }
            | Node::IndexAndWriteNode { .. }
            | Node::IndexTargetNode { .. }
            | Node::CallOperatorWriteNode { .. }
            | Node::CallOrWriteNode { .. }
            | Node::CallAndWriteNode { .. }
            | Node::CallTargetNode { .. }
            | Node::ImplicitNode { .. }
            | Node::ImplicitRestNode { .. }
            | Node::AliasMethodNode { .. }
            | Node::DefinedNode { .. }
            | Node::SourceFileNode { .. }
            | Node::SourceLineNode { .. }
            | Node::SourceEncodingNode { .. }
            | Node::XStringNode { .. }
            | Node::InterpolatedXStringNode { .. }
    )
}

pub fn resolve_const_path_str(nesting: &[String], node: &Node<'_>) -> Option<String> {
    if let Some(cr) = node.as_constant_read_node() {
        let nm = cid_str(&cr.name());
        if nesting.is_empty() {
            Some(nm.to_string())
        } else {
            let mut s = nesting.join("::");
            s.push_str("::");
            s.push_str(nm);
            Some(s)
        }
    } else if let Some(cp) = node.as_constant_path_node() {
        let nm = cp.name().map(|id| cid_str(&id))?;
        match cp.parent() {
            None => Some(nm.to_string()),
            Some(parent) => {
                let p = resolve_const_path_str(nesting, &parent)?;
                Some(format!("{}::{}", p, nm))
            }
        }
    } else {
        None
    }
}

pub fn single_body_stmt<'pr>(body: Option<Node<'pr>>) -> Option<Node<'pr>> {
    let b = body?;
    if let Some(stmts) = b.as_statements_node() {
        let list = stmts.body();
        if list.len() != 1 {
            return None;
        }
        list.first()
    } else {
        Some(b)
    }
}

pub fn extract_block_own_locals(
    bnode: &BlockNode<'_>,
    outer_locals: &HashSet<String>,
) -> HashSet<String> {
    let mut s = HashSet::new();
    if let Some(bp) = bnode.parameters() {
        if bp.as_it_parameters_node().is_some() {
            s.insert("__rubun_it".to_string());
        } else if let Some(np) = bp.as_numbered_parameters_node() {
            for k in 1..=np.maximum() {
                s.insert(format!("_{}", k));
            }
        } else if let Some(bparams) = bp.as_block_parameters_node() {
            if let Some(ps) = bparams.parameters() {
                for p in ps.requireds().iter() {
                    if let Some(rp) = p.as_required_parameter_node() {
                        s.insert(cid_string(rp.name()));
                    } else if let Some(mt) = p.as_multi_target_node() {
                        for l in mt.lefts().iter() {
                            if let Some(rp) = l.as_required_parameter_node() {
                                s.insert(cid_string(rp.name()));
                            } else if let Some(lt) = l.as_local_variable_target_node() {
                                s.insert(cid_string(lt.name()));
                            }
                        }
                    }
                }
                for o in ps.optionals().iter() {
                    if let Some(op) = o.as_optional_parameter_node() {
                        s.insert(cid_string(op.name()));
                    }
                }
                if let Some(rest) = ps.rest() {
                    if let Some(rp) = rest.as_rest_parameter_node() {
                        if let Some(nm) = rp.name() {
                            s.insert(cid_string(nm));
                        }
                    }
                }
                if let Some(kwr) = ps.keyword_rest().and_then(|k| k.as_keyword_rest_parameter_node()) {
                    if let Some(nm) = kwr.name() {
                        s.insert(cid_string(nm));
                    }
                }
            }
            for bl in bparams.locals().iter() {
                if let Some(blv) = bl.as_block_local_variable_node() {
                    s.insert(cid_string(blv.name()));
                }
            }
        }
    }
    for lv in bnode.locals().iter() {
        let nm = cid_string(lv);
        if !outer_locals.contains(&nm) {
            s.insert(nm);
        }
    }
    s
}

pub fn extract_lambda_own_locals(
    lnode: &LambdaNode<'_>,
    outer_locals: &HashSet<String>,
) -> HashSet<String> {
    let mut s = HashSet::new();
    if let Some(bp) = lnode.parameters() {
        if bp.as_it_parameters_node().is_some() {
            s.insert("__rubun_it".to_string());
        } else if let Some(np) = bp.as_numbered_parameters_node() {
            for k in 1..=np.maximum() {
                s.insert(format!("_{}", k));
            }
        } else if let Some(bparams) = bp.as_block_parameters_node() {
            if let Some(ps) = bparams.parameters() {
                for p in ps.requireds().iter() {
                    if let Some(rp) = p.as_required_parameter_node() {
                        s.insert(cid_string(rp.name()));
                    } else if let Some(mt) = p.as_multi_target_node() {
                        for l in mt.lefts().iter() {
                            if let Some(rp) = l.as_required_parameter_node() {
                                s.insert(cid_string(rp.name()));
                            } else if let Some(lt) = l.as_local_variable_target_node() {
                                s.insert(cid_string(lt.name()));
                            }
                        }
                    }
                }
                for o in ps.optionals().iter() {
                    if let Some(op) = o.as_optional_parameter_node() {
                        s.insert(cid_string(op.name()));
                    }
                }
                if let Some(rest) = ps.rest() {
                    if let Some(rp) = rest.as_rest_parameter_node() {
                        if let Some(nm) = rp.name() {
                            s.insert(cid_string(nm));
                        }
                    }
                }
                if let Some(kwr) = ps.keyword_rest().and_then(|k| k.as_keyword_rest_parameter_node()) {
                    if let Some(nm) = kwr.name() {
                        s.insert(cid_string(nm));
                    }
                }
            }
            for bl in bparams.locals().iter() {
                if let Some(blv) = bl.as_block_local_variable_node() {
                    s.insert(cid_string(blv.name()));
                }
            }
        }
    }
    for lv in lnode.locals().iter() {
        let nm = cid_string(lv);
        if !outer_locals.contains(&nm) {
            s.insert(nm);
        }
    }
    s
}

pub fn offset_to_line(line_offsets: &[u32], offset: usize) -> i32 {
    let off = offset as u32;
    match line_offsets.binary_search(&off) {
        Ok(idx) => (idx + 1) as i32,
        Err(idx) => idx.max(1) as i32,
    }
}

pub fn collect_all_descendants_pred<'pr, F>(root: &Node<'pr>, pred: F) -> bool
where
    F: FnMut(&Node<'pr>) -> bool,
{
    struct PredVisitor<F> {
        pred: F,
        found: bool,
    }
    impl<'pr, F: FnMut(&Node<'pr>) -> bool> Visit<'pr> for PredVisitor<F> {
        fn visit_branch_node_enter(&mut self, node: Node<'pr>) {
            if !self.found && (self.pred)(&node) {
                self.found = true;
            }
        }
        fn visit_leaf_node_enter(&mut self, node: Node<'pr>) {
            if !self.found && (self.pred)(&node) {
                self.found = true;
            }
        }
    }
    let mut v = PredVisitor { pred, found: false };
    v.visit(root);
    v.found
}
