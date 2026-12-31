//! Child traversal for AIL expressions and statements: the counterpart of
//! clarirs' ``child_iter`` and ``algorithms::walk``.
//!
//! * ``children()`` lists the nodes directly below an expression or statement.
//! * [`walk`] is a depth-first pre/post-order traversal built on ``children()``.
//!
//! A child is an [`AilNode`]: an expression or a statement. Every
//! sub-expression is a child, ``VirtualVariable.reg_vvars`` and rounding modes
//! included, and so are the statements nested in a
//! ``MultiStatementExpression`` or a ``Let``.

use std::sync::Arc;

use crate::ailment::ail_expr::{AilExpression, ExprInner, PhiEntry};
use crate::ailment::ail_stmt::{AilStatement, StmtInner};

/// A node of an AIL tree.
#[derive(Clone, Copy)]
pub enum AilNode<'a> {
    Expr(&'a AilExpression),
    Stmt(&'a AilStatement),
}

impl<'a> AilNode<'a> {
    /// The nodes directly below this one, in a fixed order.
    pub fn children(self) -> Vec<AilNode<'a>> {
        match self {
            AilNode::Expr(e) => e.children(),
            AilNode::Stmt(s) => s.children(),
        }
    }
}

impl AilExpression {
    /// The nodes directly below this expression, in a fixed order: nested
    /// statements first, then the sub-expressions.
    pub fn children(&self) -> Vec<AilNode<'_>> {
        let mut nodes = Vec::new();
        let mut v: Vec<&Arc<AilExpression>> = Vec::new();
        match &self.inner {
            ExprInner::Const { .. }
            | ExprInner::Tmp { .. }
            | ExprInner::Register { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::Macro { .. }
            | ExprInner::Symbol { .. } => {}
            ExprInner::ComboRegister { registers } => v.extend(registers),
            ExprInner::Phi { src_and_vvars } => {
                for PhiEntry { vvar, .. } in src_and_vvars {
                    v.extend(vvar);
                }
            }
            ExprInner::VirtualVariable { reg_vvars, .. } => v.extend(reg_vvars.iter().flatten()),
            ExprInner::UnaryOp { operand, .. } | ExprInner::Reinterpret { operand, .. } => {
                v.push(operand)
            }
            ExprInner::Convert {
                operand,
                rounding_mode,
                ..
            } => {
                v.push(operand);
                v.extend(rounding_mode);
            }
            ExprInner::BinaryOp {
                operands,
                rounding_mode,
                ..
            } => {
                v.extend(operands);
                v.extend(rounding_mode);
            }
            ExprInner::Load {
                addr, guard, alt, ..
            } => {
                v.push(addr);
                v.extend(guard);
                v.extend(alt);
            }
            ExprInner::Call {
                target,
                args,
                arg_vvars,
            } => {
                v.push(target);
                v.extend(args.iter().flatten());
                v.extend(arg_vvars.iter().flatten());
            }
            ExprInner::DirtyExpression(d) => {
                v.extend(&d.operands);
                v.extend(&d.guard);
                v.extend(&d.maddr);
            }
            ExprInner::VEXCCallExpression { operands, .. } => v.extend(operands),
            ExprInner::MultiStatementExpression { stmts, expr } => {
                nodes.extend(stmts.iter().map(AilNode::Stmt));
                v.push(expr);
            }
            ExprInner::Struct(s) => v.extend(s.fields.values()),
            ExprInner::RustEnum { fields, .. } => v.extend(fields),
            ExprInner::Array { elements } => v.extend(elements),
            ExprInner::Let { defs, src } => {
                nodes.extend(defs.iter().map(|s| AilNode::Stmt(s)));
                v.push(src);
            }
            ExprInner::FunctionLikeMacro { args, .. } => v.extend(args.iter().flatten()),
            ExprInner::ITE {
                cond,
                iffalse,
                iftrue,
            } => v.extend([cond, iffalse, iftrue]),
            ExprInner::Extract { base, offset, .. } => v.extend([base, offset]),
            ExprInner::Insert {
                base,
                offset,
                value,
                ..
            } => v.extend([base, offset, value]),
            ExprInner::IRegister { reg_offset, .. } => v.push(reg_offset),
        }
        nodes.extend(v.into_iter().map(|e| AilNode::Expr(e)));
        nodes
    }
}

impl AilStatement {
    /// The expressions directly below this statement, in a fixed order.
    pub fn children(&self) -> Vec<AilNode<'_>> {
        let mut v: Vec<&Arc<AilExpression>> = Vec::new();
        match &self.inner {
            StmtInner::Label { .. } | StmtInner::NoOp => {}
            StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
                v.extend([dst, src])
            }
            StmtInner::Store {
                addr, data, guard, ..
            } => {
                v.extend([addr, data]);
                v.extend(guard);
            }
            StmtInner::Jump { target, .. } => v.push(target),
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                v.push(condition);
                v.extend(true_target);
                v.extend(false_target);
            }
            StmtInner::SideEffectStatement {
                expr,
                ret_expr,
                fp_ret_expr,
            } => {
                v.push(expr);
                v.extend(ret_expr);
                v.extend(fp_ret_expr);
            }
            StmtInner::Return { ret_exprs } => v.extend(ret_exprs),
            StmtInner::CAS {
                addr,
                data_lo,
                data_hi,
                expd_lo,
                expd_hi,
                old_lo,
                old_hi,
                ..
            } => {
                v.extend([addr, data_lo]);
                v.extend(data_hi);
                v.push(expd_lo);
                v.extend(expd_hi);
                v.push(old_lo);
                v.extend(old_hi);
            }
            StmtInner::DirtyStatement { dirty } => v.push(dirty),
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => v.push(switch_variable),
        }
        v.into_iter().map(|e| AilNode::Expr(e)).collect()
    }
}

/// Walks ``node`` depth-first with an explicit stack, calling ``pre_visit``
/// when a node is first reached and ``post_visit`` once all of its children
/// have been visited (children before parents).
///
/// ``pre_visit`` returns ``Some(result)`` to short-circuit: the subtree is
/// skipped, ``post_visit`` is not called for the node, and ``result`` stands
/// in for it. Returning ``None`` descends into the children, whose results
/// are passed to ``post_visit`` in ``children()`` order.
///
/// An ``Err`` from either callback ends the walk at once.
pub fn walk<'a, T, E>(
    node: AilNode<'a>,
    mut pre_visit: impl FnMut(AilNode<'a>) -> Result<Option<T>, E>,
    mut post_visit: impl FnMut(AilNode<'a>, Vec<T>) -> Result<T, E>,
) -> Result<T, E> {
    struct Frame<'a, T> {
        node: AilNode<'a>,
        pending: std::vec::IntoIter<AilNode<'a>>,
        results: Vec<T>,
    }

    let mut stack: Vec<Frame<'a, T>> = Vec::new();
    let mut node = node;
    loop {
        // Descend from ``node`` to the first node that has a result.
        let mut result = loop {
            if let Some(result) = pre_visit(node)? {
                break result;
            }
            let mut pending = node.children().into_iter();
            let Some(first) = pending.next() else {
                break post_visit(node, Vec::new())?;
            };
            stack.push(Frame {
                node,
                pending,
                results: Vec::new(),
            });
            node = first;
        };
        // Hand the result up, finishing every parent that has no child left.
        loop {
            let Some(frame) = stack.last_mut() else {
                return Ok(result);
            };
            frame.results.push(result);
            if let Some(next) = frame.pending.next() {
                node = next;
                break;
            }
            let frame = stack.pop().expect("the stack has a frame");
            result = post_visit(frame.node, frame.results)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ailment::ops::AilBinaryOp;
    use crate::ailment::tags::Tags;
    use std::convert::Infallible;

    fn expr(idx: i64, inner: ExprInner) -> AilExpression {
        AilExpression::new(idx, 0, 32, Tags::default(), inner)
    }

    fn tmp(tmp_idx: i64) -> AilExpression {
        expr(tmp_idx, ExprInner::Tmp { tmp_idx })
    }

    fn add(idx: i64, a: AilExpression, b: AilExpression) -> AilExpression {
        let inner = ExprInner::BinaryOp {
            op: AilBinaryOp::Add,
            operands: [Arc::new(a), Arc::new(b)],
            signed: false,
            rounding_mode: None,
            vector_count: None,
            vector_size: None,
        };
        expr(idx, inner)
    }

    /// ``Load(t1 + (t2 + t3), guard=t4)``
    fn sample() -> AilExpression {
        let inner = ExprInner::Load {
            addr: Arc::new(add(10, tmp(1), add(11, tmp(2), tmp(3)))),
            endness: "Iend_LE".to_string(),
            guard: Some(Arc::new(tmp(4))),
            alt: None,
        };
        expr(12, inner)
    }

    fn idx(node: AilNode) -> i64 {
        match node {
            AilNode::Expr(e) => e.idx,
            AilNode::Stmt(s) => s.idx,
        }
    }

    #[test]
    fn walk_visits_parents_first_and_finishes_children_first() {
        let e = sample();
        let (mut pre, mut post) = (Vec::new(), Vec::new());
        let size = walk::<usize, Infallible>(
            AilNode::Expr(&e),
            |n| {
                pre.push(idx(n));
                Ok(None)
            },
            |n, children| {
                post.push((idx(n), children.len()));
                Ok(1 + children.iter().sum::<usize>())
            },
        );
        assert_eq!(size, Ok(7));
        assert_eq!(pre, [12, 10, 1, 11, 2, 3, 4]);
        assert_eq!(
            post,
            [(1, 0), (2, 0), (3, 0), (11, 2), (10, 2), (4, 0), (12, 2)]
        );
    }

    #[test]
    fn walk_short_circuits_and_stops_on_error() {
        let e = sample();
        let mut post = Vec::new();
        let skip_inner_add = |n: AilNode| Ok::<_, Infallible>((idx(n) == 11).then_some(()));
        walk(AilNode::Expr(&e), skip_inner_add, |n, _| {
            post.push(idx(n));
            Ok(())
        })
        .unwrap();
        assert_eq!(post, [1, 10, 4, 12]);

        let mut seen = 0;
        let stop_at_t2 = |n: AilNode| {
            seen += 1;
            if idx(n) == 2 { Err("t2") } else { Ok(None) }
        };
        assert_eq!(
            walk(AilNode::Expr(&e), stop_at_t2, |_, _| Ok(())),
            Err("t2")
        );
        assert_eq!(seen, 5);
    }

    #[test]
    fn children_include_rounding_modes_and_nested_statements() {
        let mut e = add(10, tmp(1), tmp(2));
        if let ExprInner::BinaryOp { rounding_mode, .. } = &mut e.inner {
            *rounding_mode = Some(Arc::new(tmp(3)));
        }
        let idxs = |e: &AilExpression| e.children().into_iter().map(idx).collect::<Vec<_>>();
        assert_eq!(idxs(&e), [1, 2, 3]);
        assert!(e.has_atom_ail(&tmp(3), true));

        // ``{ t5 = t6; t7 }``: the statement comes before the expression.
        let assignment = StmtInner::Assignment {
            dst: Arc::new(tmp(5)),
            src: Arc::new(tmp(6)),
        };
        let inner = ExprInner::MultiStatementExpression {
            stmts: vec![AilStatement::new(20, Tags::default(), assignment)],
            expr: Arc::new(tmp(7)),
        };
        let e = expr(21, inner);
        assert_eq!(idxs(&e), [20, 7]);
        for i in 5..=7 {
            assert!(e.has_atom_ail(&tmp(i), true));
        }
        assert!(!e.has_atom_ail(&tmp(8), true));
    }
}
