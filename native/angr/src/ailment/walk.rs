//! Child traversal for AIL expressions and statements: the counterpart of
//! clarirs' ``child_iter`` and ``algorithms::walk``.
//!
//! * ``children()`` lists the nodes directly below an expression or statement.
//! * ``with_children()`` rebuilds one around replacement children.
//! * [`walk`] is a depth-first pre/post-order traversal built on ``children()``.
//!
//! A child is a node: an expression or a statement. Every
//! sub-expression is a child, ``VirtualVariable.reg_vvars`` and rounding modes
//! included, and so are the statements nested in a
//! ``MultiStatementExpression`` or a ``Let``.

use std::sync::Arc;

use pyo3::prelude::*;

use crate::ailment::ail_expr::{AilExpression, ExprInner, PhiEntry};
use crate::ailment::ail_stmt::{AilStatement, StmtInner};

/// A borrowed node of an AIL tree.
#[derive(Clone, Copy)]
pub enum AilNodeRef<'a> {
    Expr(&'a AilExpression),
    Stmt(&'a AilStatement),
}

/// An owned node of an AIL tree.
pub enum AilNode {
    Expr(AilExpression),
    Stmt(AilStatement),
}

/// The place a child is stored in its parent.
enum Slot<'a> {
    Expr(&'a mut Arc<AilExpression>),
    Stmt(&'a mut AilStatement),
}

fn expr_ref(e: &Arc<AilExpression>) -> AilNodeRef<'_> {
    AilNodeRef::Expr(e)
}

/// Appends every child of an ``ExprInner`` to the ``Vec`` ``$v`` in a fixed
/// order: nested statements first, then the sub-expressions. ``$inner`` is
/// ``&ExprInner`` or, with a trailing ``mut``, ``&mut ExprInner``; ``$e`` and
/// ``$s`` wrap an expression and a statement child. Sharing the match keeps
/// ``children()`` and ``with_children()`` in agreement about which child is
/// which.
macro_rules! visit_expr_children {
    ($inner:expr, $v:ident, $e:path, $s:path $(, $m:tt)?) => {
        match $inner {
            ExprInner::Const { .. }
            | ExprInner::Tmp { .. }
            | ExprInner::Register { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::Macro { .. }
            | ExprInner::Symbol { .. } => {}
            ExprInner::ComboRegister { registers } => $v.extend(registers.into_iter().map($e)),
            ExprInner::Phi { src_and_vvars } => {
                for PhiEntry { vvar, .. } in src_and_vvars {
                    $v.extend(vvar.into_iter().map($e));
                }
            }
            ExprInner::VirtualVariable { reg_vvars, .. } => {
                $v.extend(reg_vvars.into_iter().flatten().map($e))
            }
            ExprInner::UnaryOp { operand, .. } | ExprInner::Reinterpret { operand, .. } => {
                $v.push($e(operand))
            }
            ExprInner::Convert { operand, rounding_mode, .. } => {
                $v.push($e(operand));
                $v.extend(rounding_mode.into_iter().map($e));
            }
            ExprInner::BinaryOp { operands, rounding_mode, .. } => {
                $v.extend(operands.into_iter().map($e));
                $v.extend(rounding_mode.into_iter().map($e));
            }
            ExprInner::Load { addr, guard, alt, .. } => {
                $v.push($e(addr));
                $v.extend(guard.into_iter().map($e));
                $v.extend(alt.into_iter().map($e));
            }
            ExprInner::Call { target, args, arg_vvars } => {
                $v.push($e(target));
                $v.extend(args.into_iter().flatten().map($e));
                $v.extend(arg_vvars.into_iter().flatten().map($e));
            }
            ExprInner::DirtyExpression(d) => {
                $v.extend((&$($m)? d.operands).into_iter().map($e));
                $v.extend((&$($m)? d.guard).into_iter().map($e));
                $v.extend((&$($m)? d.maddr).into_iter().map($e));
            }
            ExprInner::VEXCCallExpression { operands, .. } => {
                $v.extend(operands.into_iter().map($e))
            }
            ExprInner::MultiStatementExpression { stmts, expr } => {
                $v.extend(stmts.into_iter().map($s));
                $v.push($e(expr));
            }
            ExprInner::Struct(s) => {
                $v.extend((&$($m)? s.fields).into_iter().map(|(_, f)| $e(f)))
            }
            ExprInner::RustEnum { fields, .. } => $v.extend(fields.into_iter().map($e)),
            ExprInner::Array { elements } => $v.extend(elements.into_iter().map($e)),
            ExprInner::Let { defs, src } => {
                $v.extend(defs.into_iter().map(|d| $s(&$($m)? **d)));
                $v.push($e(src));
            }
            ExprInner::FunctionLikeMacro { args, .. } => {
                $v.extend(args.into_iter().flatten().map($e))
            }
            ExprInner::ITE { cond, iffalse, iftrue } => {
                $v.extend([cond, iffalse, iftrue].map($e))
            }
            ExprInner::Extract { base, offset, .. } => $v.extend([base, offset].map($e)),
            ExprInner::Insert { base, offset, value, .. } => {
                $v.extend([base, offset, value].map($e))
            }
            ExprInner::IRegister { reg_offset, .. } => $v.push($e(reg_offset)),
        }
    };
}

/// The statement counterpart of ``visit_expr_children``.
macro_rules! visit_stmt_children {
    ($inner:expr, $v:ident, $e:path) => {
        match $inner {
            StmtInner::Label { .. } | StmtInner::NoOp => {}
            StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
                $v.extend([dst, src].map($e))
            }
            StmtInner::Store {
                addr, data, guard, ..
            } => {
                $v.extend([addr, data].map($e));
                $v.extend(guard.into_iter().map($e));
            }
            StmtInner::Jump { target, .. } => $v.push($e(target)),
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                $v.push($e(condition));
                $v.extend(true_target.into_iter().map($e));
                $v.extend(false_target.into_iter().map($e));
            }
            StmtInner::SideEffectStatement {
                expr,
                ret_expr,
                fp_ret_expr,
            } => {
                $v.push($e(expr));
                $v.extend(ret_expr.into_iter().map($e));
                $v.extend(fp_ret_expr.into_iter().map($e));
            }
            StmtInner::Return { ret_exprs } => $v.extend(ret_exprs.into_iter().map($e)),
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
                $v.extend([addr, data_lo].map($e));
                $v.extend(data_hi.into_iter().map($e));
                $v.push($e(expd_lo));
                $v.extend(expd_hi.into_iter().map($e));
                $v.push($e(old_lo));
                $v.extend(old_hi.into_iter().map($e));
            }
            StmtInner::DirtyStatement { dirty } => $v.push($e(dirty)),
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => $v.push($e(switch_variable)),
        }
    };
}

/// Stores each ``Some`` child in the slot at its position.
fn fill(slots: Vec<Slot>, children: Vec<Option<AilNode>>) {
    for (slot, child) in slots.into_iter().zip(children) {
        match (slot, child) {
            (_, None) => {}
            (Slot::Expr(slot), Some(AilNode::Expr(e))) => *slot = Arc::new(e),
            (Slot::Stmt(slot), Some(AilNode::Stmt(s))) => *slot = s,
            _ => panic!("an expression and a statement cannot replace each other"),
        }
    }
}

impl<'a> AilNodeRef<'a> {
    /// The nodes directly below this one, in a fixed order.
    pub fn children(self) -> Vec<AilNodeRef<'a>> {
        match self {
            AilNodeRef::Expr(e) => e.children(),
            AilNodeRef::Stmt(s) => s.children(),
        }
    }

    /// A copy of this node in which every node has a fresh ``idx``.
    pub fn deep_copy(self, manager: &Bound<'_, PyAny>) -> PyResult<AilNode> {
        Ok(match self {
            AilNodeRef::Expr(e) => AilNode::Expr(e.deep_copy_ail(manager)?),
            AilNodeRef::Stmt(s) => AilNode::Stmt(s.deep_copy_ail_stmt(manager)?),
        })
    }
}

impl AilExpression {
    /// The nodes directly below this expression, in a fixed order: nested
    /// statements first, then the sub-expressions.
    pub fn children(&self) -> Vec<AilNodeRef<'_>> {
        let mut children = Vec::new();
        visit_expr_children!(&self.inner, children, expr_ref, AilNodeRef::Stmt);
        children
    }

    /// This expression with each child replaced by the ``Some`` at its
    /// position in ``children`` (in ``children()`` order); a ``None`` keeps
    /// the child. Returns ``None`` when no child is replaced. The rebuilt
    /// expression keeps ``idx`` / ``bits`` / ``tags`` and gets a fresh depth
    /// and hash.
    pub fn with_children(&self, children: Vec<Option<AilNode>>) -> Option<AilExpression> {
        if children.iter().all(Option::is_none) {
            return None;
        }
        let mut inner = self.inner.clone();
        let mut slots = Vec::new();
        visit_expr_children!(&mut inner, slots, Slot::Expr, Slot::Stmt, mut);
        fill(slots, children);
        Some(self.rebuilt(inner))
    }
}

impl AilStatement {
    /// The expressions directly below this statement, in a fixed order.
    pub fn children(&self) -> Vec<AilNodeRef<'_>> {
        let mut children = Vec::new();
        visit_stmt_children!(&self.inner, children, expr_ref);
        children
    }

    /// The statement counterpart of [`AilExpression::with_children`].
    pub fn with_children(&self, children: Vec<Option<AilNode>>) -> Option<AilStatement> {
        if children.iter().all(Option::is_none) {
            return None;
        }
        let mut inner = self.inner.clone();
        let mut slots = Vec::new();
        visit_stmt_children!(&mut inner, slots, Slot::Expr);
        fill(slots, children);
        Some(AilStatement::new(self.idx, self.tags.clone(), inner))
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
    node: AilNodeRef<'a>,
    mut pre_visit: impl FnMut(AilNodeRef<'a>) -> Result<Option<T>, E>,
    mut post_visit: impl FnMut(AilNodeRef<'a>, Vec<T>) -> Result<T, E>,
) -> Result<T, E> {
    struct Frame<'a, T> {
        node: AilNodeRef<'a>,
        pending: std::vec::IntoIter<AilNodeRef<'a>>,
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

    fn idx(node: AilNodeRef) -> i64 {
        match node {
            AilNodeRef::Expr(e) => e.idx,
            AilNodeRef::Stmt(s) => s.idx,
        }
    }

    #[test]
    fn walk_visits_parents_first_and_finishes_children_first() {
        let e = sample();
        let (mut pre, mut post) = (Vec::new(), Vec::new());
        let size = walk::<usize, Infallible>(
            AilNodeRef::Expr(&e),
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
        let skip_inner_add = |n: AilNodeRef| Ok::<_, Infallible>((idx(n) == 11).then_some(()));
        walk(AilNodeRef::Expr(&e), skip_inner_add, |n, _| {
            post.push(idx(n));
            Ok(())
        })
        .unwrap();
        assert_eq!(post, [1, 10, 4, 12]);

        let mut seen = 0;
        let stop_at_t2 = |n: AilNodeRef| {
            seen += 1;
            if idx(n) == 2 { Err("t2") } else { Ok(None) }
        };
        assert_eq!(
            walk(AilNodeRef::Expr(&e), stop_at_t2, |_, _| Ok(())),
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

    #[test]
    fn with_children_replaces_by_position() {
        let e = sample();
        assert!(e.with_children(vec![None, None]).is_none());

        let idxs = |e: &AilExpression| e.children().into_iter().map(idx).collect::<Vec<_>>();
        let rebuilt = e
            .with_children(vec![None, Some(AilNode::Expr(tmp(9)))])
            .unwrap();
        assert_eq!(idxs(&rebuilt), [10, 9]);
        assert_eq!(rebuilt.idx, e.idx);

        // Replacing the deep operand makes the node shallower.
        let rebuilt = e
            .with_children(vec![Some(AilNode::Expr(tmp(9))), None])
            .unwrap();
        assert_eq!(idxs(&rebuilt), [9, 4]);
        assert_eq!(rebuilt.depth, 1);
    }
}
