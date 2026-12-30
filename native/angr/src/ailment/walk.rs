//! Child traversal for AIL expressions and statements: the counterpart of
//! clarirs' ``child_iter`` and ``algorithms::walk``.
//!
//! * ``children()`` lists a node's operand sub-expressions.
//! * ``with_children()`` rebuilds a node around replacement children.
//! * [`walk`] is a depth-first pre/post-order traversal built on ``children()``.
//!
//! Children are the *operand* sub-expressions. Payloads are not children:
//! nested statements (``MultiStatementExpression.stmts``, ``Let.defs``),
//! a rounding mode in expression form and ``VirtualVariable.reg_vvars``.

use std::borrow::Borrow;

use crate::ailment::ail_expr::{AilExpression, CFGTarget, ExprInner, PhiEntry};
use crate::ailment::ail_stmt::{AilStatement, StmtInner};

/// Collects children by reference.
struct Collect<'a>(Vec<&'a AilExpression>);

impl<'a> Collect<'a> {
    fn add<C: Borrow<AilExpression> + 'a>(&mut self, slots: impl IntoIterator<Item = &'a C>) {
        self.0
            .extend(slots.into_iter().map(<C as Borrow<AilExpression>>::borrow));
    }
}

/// Overwrites each child slot whose replacement is ``Some``.
struct Assign<I>(I);

impl<I: Iterator<Item = Option<AilExpression>>> Assign<I> {
    fn add<'a, C: From<AilExpression> + 'a>(&mut self, slots: impl IntoIterator<Item = &'a mut C>) {
        for slot in slots {
            if let Some(Some(new)) = self.0.next() {
                *slot = C::from(new);
            }
        }
    }
}

/// Feeds every child slot of an ``ExprInner`` to ``$v.add``, in a fixed
/// order. ``$inner`` is ``&ExprInner`` or, with a trailing ``mut``,
/// ``&mut ExprInner``; sharing the match keeps ``children()`` and
/// ``with_children()`` in agreement about which child is which.
macro_rules! visit_expr_children {
    ($inner:expr, $v:ident $(, $m:tt)?) => {
        match $inner {
            ExprInner::Const { .. }
            | ExprInner::Tmp { .. }
            | ExprInner::Register { .. }
            | ExprInner::VirtualVariable { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::Macro { .. } => {}
            ExprInner::ComboRegister { registers } => $v.add(registers),
            ExprInner::Phi { src_and_vvars } => {
                for PhiEntry { vvar, .. } in src_and_vvars {
                    $v.add(vvar);
                }
            }
            ExprInner::UnaryOp { operand, .. }
            | ExprInner::Convert { operand, .. }
            | ExprInner::Reinterpret { operand, .. } => $v.add([operand]),
            ExprInner::BinaryOp { operands, .. } => $v.add(operands),
            ExprInner::Load { addr, guard, alt, .. } => {
                $v.add([addr]);
                $v.add(guard);
                $v.add(alt);
            }
            ExprInner::Call { target, args, arg_vvars } => {
                visit_target!(target, $v);
                $v.add(args.into_iter().flatten());
                $v.add(arg_vvars.into_iter().flatten());
            }
            ExprInner::DirtyExpression(d) => {
                $v.add(&$($m)? d.operands);
                $v.add(&$($m)? d.guard);
                $v.add(&$($m)? d.maddr);
            }
            ExprInner::VEXCCallExpression { operands, .. } => $v.add(operands),
            ExprInner::MultiStatementExpression { expr, .. } => $v.add([expr]),
            ExprInner::Struct(s) => $v.add((&$($m)? s.fields).into_iter().map(|(_, f)| f)),
            ExprInner::RustEnum { fields, .. } => $v.add(fields),
            ExprInner::Array { elements } => $v.add(elements),
            ExprInner::Let { src, .. } => $v.add([src]),
            ExprInner::FunctionLikeMacro { args, .. } => $v.add(args.into_iter().flatten()),
            ExprInner::ITE { cond, iffalse, iftrue } => $v.add([cond, iffalse, iftrue]),
            ExprInner::Extract { base, offset, .. } => $v.add([base, offset]),
            ExprInner::Insert { base, offset, value, .. } => $v.add([base, offset, value]),
            ExprInner::IRegister { reg_offset, .. } => $v.add([reg_offset]),
        }
    };
}

/// A symbol target has no child.
macro_rules! visit_target {
    ($target:expr, $v:ident) => {
        if let CFGTarget::Expr(e) = $target {
            $v.add([e]);
        }
    };
}

/// The statement counterpart of ``visit_expr_children``.
macro_rules! visit_stmt_children {
    ($inner:expr, $v:ident) => {
        match $inner {
            StmtInner::Label { .. } | StmtInner::NoOp => {}
            StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
                $v.add([dst, src])
            }
            StmtInner::Store {
                addr, data, guard, ..
            } => {
                $v.add([addr, data]);
                $v.add(guard);
            }
            StmtInner::Jump { target, .. } => visit_target!(target, $v),
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                $v.add([condition]);
                for target in [true_target, false_target].into_iter().flatten() {
                    visit_target!(target, $v);
                }
            }
            StmtInner::SideEffectStatement {
                expr,
                ret_expr,
                fp_ret_expr,
            } => {
                $v.add([expr]);
                $v.add(ret_expr);
                $v.add(fp_ret_expr);
            }
            StmtInner::Return { ret_exprs } => $v.add(ret_exprs),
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
                $v.add([addr, data_lo]);
                $v.add(data_hi);
                $v.add([expd_lo]);
                $v.add(expd_hi);
                $v.add([old_lo]);
                $v.add(old_hi);
            }
            StmtInner::DirtyStatement { dirty } => $v.add([dirty]),
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => $v.add([switch_variable]),
        }
    };
}

impl AilExpression {
    /// The operand sub-expressions of this node, in a fixed order.
    pub fn children(&self) -> Vec<&AilExpression> {
        let mut v = Collect(Vec::new());
        visit_expr_children!(&self.inner, v);
        v.0
    }

    /// This node with each child replaced by the ``Some`` at its position in
    /// ``children`` (in ``children()`` order); a ``None`` keeps the child.
    /// Returns ``None`` when no child is replaced. The rebuilt node keeps
    /// ``idx`` / ``bits`` / ``tags`` and gets a fresh depth and hash.
    pub fn with_children(&self, children: Vec<Option<AilExpression>>) -> Option<AilExpression> {
        if children.iter().all(Option::is_none) {
            return None;
        }
        let mut inner = self.inner.clone();
        let mut v = Assign(children.into_iter());
        visit_expr_children!(&mut inner, v, mut);
        Some(self.rebuilt(inner))
    }
}

impl AilStatement {
    /// The operand expressions of this statement, in a fixed order.
    pub fn children(&self) -> Vec<&AilExpression> {
        let mut v = Collect(Vec::new());
        visit_stmt_children!(&self.inner, v);
        v.0
    }

    /// The statement counterpart of [`AilExpression::with_children`].
    pub fn with_children(&self, children: Vec<Option<AilExpression>>) -> Option<AilStatement> {
        if children.iter().all(Option::is_none) {
            return None;
        }
        let mut inner = self.inner.clone();
        let mut v = Assign(children.into_iter());
        visit_stmt_children!(&mut inner, v);
        Some(AilStatement::new(self.idx, self.tags.clone(), inner))
    }
}

/// Walks ``expr`` depth-first with an explicit stack, calling ``pre_visit``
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
    expr: &'a AilExpression,
    mut pre_visit: impl FnMut(&'a AilExpression) -> Result<Option<T>, E>,
    mut post_visit: impl FnMut(&'a AilExpression, Vec<T>) -> Result<T, E>,
) -> Result<T, E> {
    struct Frame<'a, T> {
        node: &'a AilExpression,
        pending: std::vec::IntoIter<&'a AilExpression>,
        results: Vec<T>,
    }

    let mut stack: Vec<Frame<'a, T>> = Vec::new();
    let mut node = expr;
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
    use std::convert::Infallible;
    use std::sync::Arc;

    use super::*;
    use crate::ailment::ops::AilBinaryOp;
    use crate::ailment::tags::Tags;

    fn tmp(tmp_idx: i64) -> AilExpression {
        AilExpression::new(tmp_idx, 0, 32, Tags::default(), ExprInner::Tmp { tmp_idx })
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
        deep(AilExpression::new(idx, 0, 32, Tags::default(), inner))
    }

    /// ``e`` with its depth computed.
    fn deep(e: AilExpression) -> AilExpression {
        e.rebuilt(e.inner.clone())
    }

    /// ``Load(t1 + (t2 + t3), guard=t4)``
    fn sample() -> AilExpression {
        let inner = ExprInner::Load {
            addr: Arc::new(add(10, tmp(1), add(11, tmp(2), tmp(3)))),
            endness: "Iend_LE".to_string(),
            guard: Some(Arc::new(tmp(4))),
            alt: None,
        };
        deep(AilExpression::new(12, 0, 32, Tags::default(), inner))
    }

    #[test]
    fn walk_visits_parents_first_and_finishes_children_first() {
        let e = sample();
        let (mut pre, mut post) = (Vec::new(), Vec::new());
        let size = walk::<usize, Infallible>(
            &e,
            |n| {
                pre.push(n.idx);
                Ok(None)
            },
            |n, children| {
                post.push((n.idx, children.len()));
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
        let skip_inner_add = |n: &AilExpression| Ok::<_, Infallible>((n.idx == 11).then_some(()));
        walk(&e, skip_inner_add, |n, _| {
            post.push(n.idx);
            Ok(())
        })
        .unwrap();
        assert_eq!(post, [1, 10, 4, 12]);

        let mut seen = 0;
        let stop_at_t2 = |n: &AilExpression| {
            seen += 1;
            if n.idx == 2 { Err("t2") } else { Ok(None) }
        };
        assert_eq!(walk(&e, stop_at_t2, |_, _| Ok(())), Err("t2"));
        assert_eq!(seen, 5);
    }

    #[test]
    fn with_children_replaces_by_position() {
        let e = sample();
        assert!(e.with_children(vec![None, None]).is_none());

        let rebuilt = e.with_children(vec![None, Some(tmp(9))]).unwrap();
        let idxs = |e: &AilExpression| e.children().iter().map(|c| c.idx).collect::<Vec<_>>();
        assert_eq!(idxs(&rebuilt), [10, 9]);
        assert_eq!((rebuilt.idx, rebuilt.depth), (e.idx, e.depth));

        // Replacing the deep operand makes the node shallower.
        let rebuilt = e.with_children(vec![Some(tmp(9)), None]).unwrap();
        assert_eq!(idxs(&rebuilt), [9, 4]);
        assert_eq!(rebuilt.depth, 1);
    }

    #[test]
    fn replace_and_has_atom_reach_every_operand() {
        let e = sample();
        for idx in 1..=4 {
            assert!(e.has_atom_ail(&tmp(idx), true));
            let (changed, rebuilt) = e.replace_ail(&tmp(idx), &tmp(9));
            assert!(changed);
            assert!(rebuilt.has_atom_ail(&tmp(9), true));
            assert!(!rebuilt.has_atom_ail(&tmp(idx), true));
        }
        assert!(!e.has_atom_ail(&tmp(9), true));
        assert!(!e.replace_ail(&tmp(9), &tmp(1)).0);
    }

    #[test]
    fn statement_children_include_jump_targets() {
        let jump = |target| {
            let inner = StmtInner::Jump {
                target,
                target_idx: 0,
            };
            AilStatement::new(0, Tags::default(), inner)
        };
        assert!(
            jump(CFGTarget::Symbol("f".to_string()))
                .children()
                .is_empty()
        );

        let stmt = jump(CFGTarget::Expr(Arc::new(add(10, tmp(1), tmp(2)))));
        assert_eq!(stmt.children().len(), 1);
        let (changed, rebuilt) = stmt.replace_ail_stmt(&tmp(2), &tmp(9));
        assert!(changed);
        assert!(rebuilt.children()[0].has_atom_ail(&tmp(9), true));
    }
}
