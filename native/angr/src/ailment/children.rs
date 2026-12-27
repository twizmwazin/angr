//! The children of an AIL node -- the single place that knows them.
//!
//! [`AilExpression::map_children`] and [`AilStatement::map_children`] enumerate every child of every variant,
//! in one fixed order, and rebuild the variant payload when a child is replaced. Everything else that walks a
//! tree (``replace``, ``deep_copy``, ``has_atom``, the SSA collectors, the propagator walkers) is a client of
//! them: a client says which [`ChildSlot`]s it wants and what to do with a child, and never lists the fields
//! of a variant itself. A new variant, or a new child of an old one, is added here once.
//!
//! The only walks that still list fields by hand are ``Hash``, ``cmp_ail`` (which walk two trees in lockstep
//! and look at the non-child fields too) and ``compute_depth`` (whose per-variant formulas are deliberately
//! irregular).
//!
//! # Order
//!
//! Children are visited in the order ``deep_copy`` has always numbered them, since that order decides the
//! ``idx`` every copied atom gets: ``Load`` is ``addr, guard, alt``; ``Call`` is ``target, args, arg_vvars``;
//! ``ITE`` is ``cond, iffalse, iftrue``; a ``DirtyExpression`` is ``operands, guard, maddr``; nested statements
//! come before the trailing expression of a ``MultiStatementExpression`` / ``Let``; a rounding-mode expression
//! comes after the operands; ``CAS`` is ``addr, data_lo, data_hi, expd_lo, expd_hi, old_lo, old_hi``.

use std::convert::Infallible;
use std::ops::ControlFlow;
use std::sync::Arc;

use indexmap::IndexMap;

use crate::ailment::ail_expr::{
    AilExpression, CFGTarget, DirtyExpr, ExprInner, PhiEntry, RoundingModeOrExpr, StructExpr,
};
use crate::ailment::ail_stmt::{AilStatement, StmtInner};

/// Which child of its parent a child is. Most children are plain [`ChildSlot::Operand`]s; a slot gets its own
/// name when some traversal has to treat it differently from the operands next to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChildSlot {
    /// An ordinary sub-expression: the operands of an operator, ``Load.addr``, the registers of a
    /// ``ComboRegister``, the fields of a ``Struct`` / ``RustEnum``, the elements of an ``Array``, the args of
    /// a ``FunctionLikeMacro``, the trailing expression of a ``MultiStatementExpression`` / ``Let``, and
    /// every expression of a statement that has no slot of its own below.
    Operand,
    /// ``Load.guard``
    LoadGuard,
    /// ``Load.alt``
    LoadAlt,
    /// ``Call.target``
    CallTarget,
    /// An element of ``Call.args``
    CallArg,
    /// An element of ``Call.arg_vvars``
    CallArgVvar,
    /// ``DirtyExpression.guard``
    DirtyGuard,
    /// ``DirtyExpression.maddr``
    DirtyMaddr,
    /// The rounding mode of a ``Convert`` / ``BinaryOp`` when it is still an expression
    RoundingMode,
    /// An element of ``VirtualVariable.reg_vvars``
    RegVvar,
    /// The source vvar of a ``Phi`` entry
    PhiVvar,
    /// A statement of ``MultiStatementExpression.stmts`` or ``Let.defs``
    NestedStmt,
    /// ``Jump.target``, ``ConditionalJump.true_target`` / ``false_target``
    JumpTarget,
    /// ``SideEffectStatement.ret_expr`` / ``fp_ret_expr``
    RetExpr,
}

/// A child handed to a read-only visitor.
#[derive(Clone, Copy, Debug)]
pub enum Child<'a> {
    Expr(&'a AilExpression),
    /// A nested statement and its index in ``stmts`` / ``defs``.
    Stmt(usize, &'a AilStatement),
    /// A target slot (``Call.target`` or a jump target) that holds a symbol name and no expression.
    Symbol(&'a str),
}

/// What [`AilExpression::map_children`] / [`AilStatement::map_children`] call for each child. Returning
/// ``Ok(None)`` keeps the child; ``Err`` stops the walk at once.
pub trait ChildMapper {
    type Break;

    fn expr(
        &mut self,
        slot: ChildSlot,
        e: &AilExpression,
    ) -> Result<Option<AilExpression>, Self::Break>;

    /// A statement nested in an expression (slot [`ChildSlot::NestedStmt`]); ``index`` is its position.
    fn stmt(&mut self, index: usize, s: &AilStatement)
    -> Result<Option<AilStatement>, Self::Break>;

    /// A target slot that holds a symbol. There is nothing to replace.
    fn symbol(&mut self, _slot: ChildSlot, _name: &str) -> Result<(), Self::Break> {
        Ok(())
    }
}

type Mapped<T, M> = Result<Option<T>, <M as ChildMapper>::Break>;

fn map_arc<M: ChildMapper>(
    m: &mut M,
    slot: ChildSlot,
    e: &Arc<AilExpression>,
) -> Mapped<Arc<AilExpression>, M> {
    Ok(m.expr(slot, e)?.map(Arc::new))
}

fn map_opt<M: ChildMapper>(
    m: &mut M,
    slot: ChildSlot,
    e: &Option<Arc<AilExpression>>,
) -> Mapped<Arc<AilExpression>, M> {
    match e {
        Some(e) => map_arc(m, slot, e),
        None => Ok(None),
    }
}

fn map_target<M: ChildMapper>(m: &mut M, slot: ChildSlot, t: &CFGTarget) -> Mapped<CFGTarget, M> {
    match t {
        CFGTarget::Expr(e) => Ok(map_arc(m, slot, e)?.map(CFGTarget::Expr)),
        CFGTarget::Symbol(s) => m.symbol(slot, s).map(|()| None),
    }
}

fn map_opt_target<M: ChildMapper>(
    m: &mut M,
    slot: ChildSlot,
    t: &Option<CFGTarget>,
) -> Mapped<CFGTarget, M> {
    match t {
        Some(t) => map_target(m, slot, t),
        None => Ok(None),
    }
}

fn map_rounding_mode<M: ChildMapper>(
    m: &mut M,
    rm: &Option<RoundingModeOrExpr>,
) -> Mapped<RoundingModeOrExpr, M> {
    match rm {
        Some(RoundingModeOrExpr::Expr(e)) => {
            Ok(map_arc(m, ChildSlot::RoundingMode, e)?.map(RoundingModeOrExpr::Expr))
        }
        _ => Ok(None),
    }
}

/// Map a sequence of children. Nothing is allocated until the first child changes; the unchanged ones are
/// then cloned (for ``Arc`` children that shares them).
fn map_seq<T: Clone, M: ChildMapper>(
    m: &mut M,
    items: &[T],
    mut f: impl FnMut(&mut M, usize, &T) -> Mapped<T, M>,
) -> Mapped<Vec<T>, M> {
    let mut out: Option<Vec<T>> = None;
    for (i, item) in items.iter().enumerate() {
        match (f(m, i, item)?, &mut out) {
            (Some(new), Some(out)) => out.push(new),
            (Some(new), None) => {
                let mut v = Vec::with_capacity(items.len());
                v.extend_from_slice(&items[..i]);
                v.push(new);
                out = Some(v);
            }
            (None, Some(out)) => out.push(item.clone()),
            (None, None) => {}
        }
    }
    Ok(out)
}

fn map_exprs<M: ChildMapper>(
    m: &mut M,
    slot: ChildSlot,
    items: &[AilExpression],
) -> Mapped<Vec<AilExpression>, M> {
    map_seq(m, items, |m, _, e| m.expr(slot, e))
}

fn map_opt_exprs<M: ChildMapper>(
    m: &mut M,
    slot: ChildSlot,
    items: &Option<Vec<AilExpression>>,
) -> Mapped<Vec<AilExpression>, M> {
    match items {
        Some(items) => map_exprs(m, slot, items),
        None => Ok(None),
    }
}

fn map_arcs<M: ChildMapper>(
    m: &mut M,
    slot: ChildSlot,
    items: &[Arc<AilExpression>],
) -> Mapped<Vec<Arc<AilExpression>>, M> {
    map_seq(m, items, |m, _, e| map_arc(m, slot, e))
}

fn map_opt_arcs<M: ChildMapper>(
    m: &mut M,
    slot: ChildSlot,
    items: &Option<Vec<Arc<AilExpression>>>,
) -> Mapped<Vec<Arc<AilExpression>>, M> {
    match items {
        Some(items) => map_arcs(m, slot, items),
        None => Ok(None),
    }
}

/// The new value of a field: the mapped child, or a clone of the old one when it did not change.
fn or<T: Clone>(new: Option<T>, old: &T) -> T {
    new.unwrap_or_else(|| old.clone())
}

/// [`or`] for an optional field.
fn or_opt<T: Clone>(new: Option<T>, old: &Option<T>) -> Option<T> {
    new.or_else(|| old.clone())
}

/// Return ``Ok(None)`` from the enclosing function when no child changed.
macro_rules! unchanged {
    ($($new:ident),+) => {
        if $($new.is_none())&&+ {
            return Ok(None);
        }
    };
}

/// Adapts a read-only visitor to [`ChildMapper`]: it keeps every child and stops on ``Break``.
struct Visit<F>(F);

fn flow<B>(c: ControlFlow<B>) -> Result<(), B> {
    match c {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(b) => Err(b),
    }
}

impl<B, F: FnMut(ChildSlot, Child<'_>) -> ControlFlow<B>> ChildMapper for Visit<F> {
    type Break = B;

    fn expr(&mut self, slot: ChildSlot, e: &AilExpression) -> Result<Option<AilExpression>, B> {
        flow((self.0)(slot, Child::Expr(e))).map(|()| None)
    }

    fn stmt(&mut self, index: usize, s: &AilStatement) -> Result<Option<AilStatement>, B> {
        flow((self.0)(ChildSlot::NestedStmt, Child::Stmt(index, s))).map(|()| None)
    }

    fn symbol(&mut self, slot: ChildSlot, name: &str) -> Result<(), B> {
        flow((self.0)(slot, Child::Symbol(name)))
    }
}

fn visit<B, T>(r: Result<Option<T>, B>) -> ControlFlow<B> {
    match r {
        Ok(_) => ControlFlow::Continue(()),
        Err(b) => ControlFlow::Break(b),
    }
}

fn never_breaks(c: ControlFlow<Infallible>) {
    match c {
        ControlFlow::Continue(()) => {}
        ControlFlow::Break(never) => match never {},
    }
}

impl AilExpression {
    /// Hand every child of this node to ``m``, in order (see the module docs), and return the variant payload
    /// with the replaced children -- ``None`` when ``m`` kept them all, which costs no allocation. Only the
    /// payload is rebuilt: the rest of the node (``idx``, ``depth``, cached hash) is the caller's business, because
    /// ``replace`` and ``deep_copy`` want different ones.
    pub fn map_children<M: ChildMapper>(&self, m: &mut M) -> Mapped<ExprInner, M> {
        use ChildSlot::*;
        Ok(Some(match &self.inner {
            ExprInner::Const { .. }
            | ExprInner::Tmp { .. }
            | ExprInner::Register { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::Macro { .. } => return Ok(None),
            ExprInner::ComboRegister { registers } => {
                let r = map_exprs(m, Operand, registers)?;
                unchanged!(r);
                ExprInner::ComboRegister {
                    registers: or(r, registers),
                }
            }
            ExprInner::Phi { src_and_vvars } => {
                let entries = map_seq(m, src_and_vvars, |m, _, entry| {
                    Ok(map_opt(m, PhiVvar, &entry.vvar)?.map(|v| PhiEntry {
                        src: entry.src,
                        vvar: Some(v),
                    }))
                })?;
                unchanged!(entries);
                ExprInner::Phi {
                    src_and_vvars: or(entries, src_and_vvars),
                }
            }
            ExprInner::VirtualVariable {
                varid,
                category,
                oident,
                reg_vvars,
            } => {
                let r = map_opt_arcs(m, RegVvar, reg_vvars)?;
                unchanged!(r);
                ExprInner::VirtualVariable {
                    varid: *varid,
                    category: *category,
                    oident: oident.clone(),
                    reg_vvars: or_opt(r, reg_vvars),
                }
            }
            ExprInner::UnaryOp { op, operand } => {
                let o = map_arc(m, Operand, operand)?;
                unchanged!(o);
                ExprInner::UnaryOp {
                    op: *op,
                    operand: or(o, operand),
                }
            }
            ExprInner::Convert {
                operand,
                from_bits,
                to_bits,
                is_signed,
                from_type,
                to_type,
                rounding_mode,
                vector_count,
            } => {
                let o = map_arc(m, Operand, operand)?;
                let rm = map_rounding_mode(m, rounding_mode)?;
                unchanged!(o, rm);
                ExprInner::Convert {
                    operand: or(o, operand),
                    from_bits: *from_bits,
                    to_bits: *to_bits,
                    is_signed: *is_signed,
                    from_type: *from_type,
                    to_type: *to_type,
                    rounding_mode: or_opt(rm, rounding_mode),
                    vector_count: *vector_count,
                }
            }
            ExprInner::Reinterpret {
                operand,
                from_bits,
                from_type,
                to_bits,
                to_type,
            } => {
                let o = map_arc(m, Operand, operand)?;
                unchanged!(o);
                ExprInner::Reinterpret {
                    operand: or(o, operand),
                    from_bits: *from_bits,
                    from_type: from_type.clone(),
                    to_bits: *to_bits,
                    to_type: to_type.clone(),
                }
            }
            ExprInner::BinaryOp {
                op,
                operands,
                signed,
                rounding_mode,
                vector_count,
                vector_size,
            } => {
                let l = map_arc(m, Operand, &operands[0])?;
                let r = map_arc(m, Operand, &operands[1])?;
                let rm = map_rounding_mode(m, rounding_mode)?;
                unchanged!(l, r, rm);
                ExprInner::BinaryOp {
                    op: *op,
                    operands: [or(l, &operands[0]), or(r, &operands[1])],
                    signed: *signed,
                    rounding_mode: or_opt(rm, rounding_mode),
                    vector_count: *vector_count,
                    vector_size: *vector_size,
                }
            }
            ExprInner::Load {
                addr,
                endness,
                guard,
                alt,
            } => {
                let a = map_arc(m, Operand, addr)?;
                let g = map_opt(m, LoadGuard, guard)?;
                let l = map_opt(m, LoadAlt, alt)?;
                unchanged!(a, g, l);
                ExprInner::Load {
                    addr: or(a, addr),
                    endness: endness.clone(),
                    guard: or_opt(g, guard),
                    alt: or_opt(l, alt),
                }
            }
            ExprInner::Call {
                target,
                args,
                arg_vvars,
            } => {
                let t = map_target(m, CallTarget, target)?;
                let a = map_opt_exprs(m, CallArg, args)?;
                let v = map_opt_exprs(m, CallArgVvar, arg_vvars)?;
                unchanged!(t, a, v);
                ExprInner::Call {
                    target: or(t, target),
                    args: or_opt(a, args),
                    arg_vvars: or_opt(v, arg_vvars),
                }
            }
            ExprInner::DirtyExpression(d) => {
                let o = map_exprs(m, Operand, &d.operands)?;
                let g = map_opt(m, DirtyGuard, &d.guard)?;
                let a = map_opt(m, DirtyMaddr, &d.maddr)?;
                unchanged!(o, g, a);
                ExprInner::DirtyExpression(Box::new(DirtyExpr {
                    callee: d.callee.clone(),
                    operands: or(o, &d.operands),
                    guard: or_opt(g, &d.guard),
                    mfx: d.mfx.clone(),
                    maddr: or_opt(a, &d.maddr),
                    msize: d.msize,
                }))
            }
            ExprInner::VEXCCallExpression { callee, operands } => {
                let o = map_exprs(m, Operand, operands)?;
                unchanged!(o);
                ExprInner::VEXCCallExpression {
                    callee: callee.clone(),
                    operands: or(o, operands),
                }
            }
            ExprInner::MultiStatementExpression { stmts, expr } => {
                let s = map_seq(m, stmts, |m, i, s| m.stmt(i, s))?;
                let e = map_arc(m, Operand, expr)?;
                unchanged!(s, e);
                ExprInner::MultiStatementExpression {
                    stmts: or(s, stmts),
                    expr: or(e, expr),
                }
            }
            ExprInner::Struct(st) => {
                let mut fields: Option<IndexMap<i64, Arc<AilExpression>>> = None;
                for (off, e) in &st.fields {
                    if let Some(new) = map_arc(m, Operand, e)? {
                        // inserting at an existing key keeps the field where it is
                        fields
                            .get_or_insert_with(|| st.fields.clone())
                            .insert(*off, new);
                    }
                }
                unchanged!(fields);
                ExprInner::Struct(Box::new(StructExpr {
                    name: st.name.clone(),
                    fields: or(fields, &st.fields),
                    field_offsets: st.field_offsets.clone(),
                    field_names: st.field_names.clone(),
                }))
            }
            ExprInner::RustEnum { name, fields } => {
                let f = map_arcs(m, Operand, fields)?;
                unchanged!(f);
                ExprInner::RustEnum {
                    name: name.clone(),
                    fields: or(f, fields),
                }
            }
            ExprInner::Array { elements } => {
                let e = map_arcs(m, Operand, elements)?;
                unchanged!(e);
                ExprInner::Array {
                    elements: or(e, elements),
                }
            }
            ExprInner::Let { defs, src } => {
                let d = map_seq(m, defs, |m, i, s| Ok(m.stmt(i, s)?.map(Box::new)))?;
                let s = map_arc(m, Operand, src)?;
                unchanged!(d, s);
                ExprInner::Let {
                    defs: or(d, defs),
                    src: or(s, src),
                }
            }
            ExprInner::FunctionLikeMacro {
                name,
                delimiter,
                args,
            } => {
                let a = map_opt_arcs(m, Operand, args)?;
                unchanged!(a);
                ExprInner::FunctionLikeMacro {
                    name: name.clone(),
                    delimiter: delimiter.clone(),
                    args: or_opt(a, args),
                }
            }
            ExprInner::ITE {
                cond,
                iffalse,
                iftrue,
            } => {
                let c = map_arc(m, Operand, cond)?;
                let f = map_arc(m, Operand, iffalse)?;
                let t = map_arc(m, Operand, iftrue)?;
                unchanged!(c, f, t);
                ExprInner::ITE {
                    cond: or(c, cond),
                    iffalse: or(f, iffalse),
                    iftrue: or(t, iftrue),
                }
            }
            ExprInner::Extract {
                base,
                offset,
                endness,
            } => {
                let b = map_arc(m, Operand, base)?;
                let o = map_arc(m, Operand, offset)?;
                unchanged!(b, o);
                ExprInner::Extract {
                    base: or(b, base),
                    offset: or(o, offset),
                    endness: endness.clone(),
                }
            }
            ExprInner::Insert {
                base,
                offset,
                value,
                endness,
            } => {
                let b = map_arc(m, Operand, base)?;
                let o = map_arc(m, Operand, offset)?;
                let v = map_arc(m, Operand, value)?;
                unchanged!(b, o, v);
                ExprInner::Insert {
                    base: or(b, base),
                    offset: or(o, offset),
                    value: or(v, value),
                    endness: endness.clone(),
                }
            }
            ExprInner::IRegister {
                reg_offset,
                array_base,
                array_bias,
                array_n_elems,
                array_shift,
            } => {
                let r = map_arc(m, Operand, reg_offset)?;
                unchanged!(r);
                ExprInner::IRegister {
                    reg_offset: or(r, reg_offset),
                    array_base: *array_base,
                    array_bias: *array_bias,
                    array_n_elems: *array_n_elems,
                    array_shift: *array_shift,
                }
            }
        }))
    }

    /// Visit every child of this node, in order, until ``f`` breaks.
    pub fn try_for_each_child<B>(
        &self,
        f: impl FnMut(ChildSlot, Child<'_>) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        visit(self.map_children(&mut Visit(f)))
    }

    /// Visit every child of this node, in order.
    pub fn for_each_child(&self, mut f: impl FnMut(ChildSlot, Child<'_>)) {
        never_breaks(self.try_for_each_child(|slot, child| {
            f(slot, child);
            ControlFlow::Continue(())
        }))
    }

    /// Visit the children that the default handlers of the Python ``AILBlockViewer`` visit, in its order, until
    /// ``f`` breaks. Compared with [`Self::try_for_each_child`] the viewer
    ///
    /// * does not look inside a ``Let`` at all;
    /// * skips ``Load.guard`` / ``Load.alt``, ``Call.arg_vvars``, ``DirtyExpression.maddr``,
    ///   ``VirtualVariable.reg_vvars`` and rounding-mode expressions;
    /// * visits ``ITE.iftrue`` before ``ITE.iffalse``.
    pub fn try_for_each_viewer_child<B>(
        &self,
        mut f: impl FnMut(Child<'_>) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        use ChildSlot::*;
        match &self.inner {
            ExprInner::Let { .. } => ControlFlow::Continue(()),
            ExprInner::ITE {
                cond,
                iffalse,
                iftrue,
            } => {
                f(Child::Expr(cond))?;
                f(Child::Expr(iftrue))?;
                f(Child::Expr(iffalse))
            }
            _ => self.try_for_each_child(|slot, child| match slot {
                Operand | CallTarget | CallArg | DirtyGuard | PhiVvar | NestedStmt => f(child),
                LoadGuard | LoadAlt | CallArgVvar | DirtyMaddr | RoundingMode | RegVvar => {
                    ControlFlow::Continue(())
                }
                JumpTarget | RetExpr => unreachable!("statement slot in an expression"),
            }),
        }
    }

    /// [`Self::try_for_each_viewer_child`] for a visitor that never stops.
    pub fn for_each_viewer_child(&self, mut f: impl FnMut(Child<'_>)) {
        never_breaks(self.try_for_each_viewer_child(|child| {
            f(child);
            ControlFlow::Continue(())
        }))
    }
}

impl AilStatement {
    /// The statement counterpart of [`AilExpression::map_children`].
    pub fn map_children<M: ChildMapper>(&self, m: &mut M) -> Mapped<StmtInner, M> {
        use ChildSlot::*;
        Ok(Some(match &self.inner {
            StmtInner::Label { .. } | StmtInner::NoOp => return Ok(None),
            StmtInner::Assignment { dst, src } => {
                let d = map_arc(m, Operand, dst)?;
                let s = map_arc(m, Operand, src)?;
                unchanged!(d, s);
                StmtInner::Assignment {
                    dst: or(d, dst),
                    src: or(s, src),
                }
            }
            StmtInner::WeakAssignment { dst, src } => {
                let d = map_arc(m, Operand, dst)?;
                let s = map_arc(m, Operand, src)?;
                unchanged!(d, s);
                StmtInner::WeakAssignment {
                    dst: or(d, dst),
                    src: or(s, src),
                }
            }
            StmtInner::Store {
                addr,
                data,
                size,
                endness,
                guard,
            } => {
                let a = map_arc(m, Operand, addr)?;
                let d = map_arc(m, Operand, data)?;
                let g = map_opt(m, Operand, guard)?;
                unchanged!(a, d, g);
                StmtInner::Store {
                    addr: or(a, addr),
                    data: or(d, data),
                    size: *size,
                    endness: endness.clone(),
                    guard: or_opt(g, guard),
                }
            }
            StmtInner::Jump { target, target_idx } => {
                let t = map_target(m, JumpTarget, target)?;
                unchanged!(t);
                StmtInner::Jump {
                    target: or(t, target),
                    target_idx: *target_idx,
                }
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                true_target_idx,
                false_target_idx,
            } => {
                let c = map_arc(m, Operand, condition)?;
                let t = map_opt_target(m, JumpTarget, true_target)?;
                let f = map_opt_target(m, JumpTarget, false_target)?;
                unchanged!(c, t, f);
                StmtInner::ConditionalJump {
                    condition: or(c, condition),
                    true_target: or_opt(t, true_target),
                    false_target: or_opt(f, false_target),
                    true_target_idx: *true_target_idx,
                    false_target_idx: *false_target_idx,
                }
            }
            StmtInner::SideEffectStatement {
                expr,
                ret_expr,
                fp_ret_expr,
            } => {
                let e = map_arc(m, Operand, expr)?;
                let r = map_opt(m, RetExpr, ret_expr)?;
                let f = map_opt(m, RetExpr, fp_ret_expr)?;
                unchanged!(e, r, f);
                StmtInner::SideEffectStatement {
                    expr: or(e, expr),
                    ret_expr: or_opt(r, ret_expr),
                    fp_ret_expr: or_opt(f, fp_ret_expr),
                }
            }
            StmtInner::Return { ret_exprs } => {
                let r = map_exprs(m, Operand, ret_exprs)?;
                unchanged!(r);
                StmtInner::Return {
                    ret_exprs: or(r, ret_exprs),
                }
            }
            StmtInner::CAS {
                addr,
                data_lo,
                data_hi,
                expd_lo,
                expd_hi,
                old_lo,
                old_hi,
                endness,
            } => {
                let a = map_arc(m, Operand, addr)?;
                let dl = map_arc(m, Operand, data_lo)?;
                let dh = map_opt(m, Operand, data_hi)?;
                let el = map_arc(m, Operand, expd_lo)?;
                let eh = map_opt(m, Operand, expd_hi)?;
                let ol = map_arc(m, Operand, old_lo)?;
                let oh = map_opt(m, Operand, old_hi)?;
                unchanged!(a, dl, dh, el, eh, ol, oh);
                StmtInner::CAS {
                    addr: or(a, addr),
                    data_lo: or(dl, data_lo),
                    data_hi: or_opt(dh, data_hi),
                    expd_lo: or(el, expd_lo),
                    expd_hi: or_opt(eh, expd_hi),
                    old_lo: or(ol, old_lo),
                    old_hi: or_opt(oh, old_hi),
                    endness: endness.clone(),
                }
            }
            StmtInner::DirtyStatement { dirty } => {
                let d = map_arc(m, Operand, dirty)?;
                unchanged!(d);
                StmtInner::DirtyStatement {
                    dirty: or(d, dirty),
                }
            }
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable,
                cases,
            } => {
                let v = map_arc(m, Operand, switch_variable)?;
                unchanged!(v);
                StmtInner::IncompleteSwitchCaseHeadStatement {
                    switch_variable: or(v, switch_variable),
                    cases: cases.clone(),
                }
            }
        }))
    }

    /// Visit every child of this statement, in order, until ``f`` breaks. A child is an expression or, in a
    /// jump-target slot, possibly a symbol; statements have no nested statements of their own.
    pub fn try_for_each_child<B>(
        &self,
        f: impl FnMut(ChildSlot, Child<'_>) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        visit(self.map_children(&mut Visit(f)))
    }

    /// Visit every child of this statement, in order.
    pub fn for_each_child(&self, mut f: impl FnMut(ChildSlot, Child<'_>)) {
        never_breaks(self.try_for_each_child(|slot, child| {
            f(slot, child);
            ControlFlow::Continue(())
        }))
    }

    /// Visit the children that the default handlers of the Python ``AILBlockViewer`` visit, until ``f``
    /// breaks: everything but ``SideEffectStatement.ret_expr`` / ``fp_ret_expr``.
    pub fn try_for_each_viewer_child<B>(
        &self,
        mut f: impl FnMut(Child<'_>) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        self.try_for_each_child(|slot, child| match slot {
            ChildSlot::RetExpr => ControlFlow::Continue(()),
            _ => f(child),
        })
    }

    /// [`Self::try_for_each_viewer_child`] for a visitor that never stops.
    pub fn for_each_viewer_child(&self, mut f: impl FnMut(Child<'_>)) {
        never_breaks(self.try_for_each_viewer_child(|child| {
            f(child);
            ControlFlow::Continue(())
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::ChildSlot::*;
    use super::*;
    use crate::ailment::ail_expr::OIdent;
    use crate::ailment::const_value::ConstValue;
    use crate::ailment::enums::{ConvertType, VirtualVariableCategory};
    use crate::ailment::ops::{AilBinaryOp, AilUnaryOp};
    use crate::ailment::tags::Tags;

    // Every child in the samples below is a leaf with its own number, so a walk can be written down as a list
    // of ``(slot, number)``. Leaves are ``Tmp``s, except where the tree needs a ``VirtualVariable``.

    fn node(inner: ExprInner) -> AilExpression {
        AilExpression::new(0, 0, 64, Tags::default(), inner)
    }

    fn tmp(n: i64) -> AilExpression {
        node(ExprInner::Tmp { tmp_idx: n })
    }

    fn t(n: i64) -> Arc<AilExpression> {
        Arc::new(tmp(n))
    }

    fn vvar(n: i64, reg_vvars: Option<Vec<Arc<AilExpression>>>) -> AilExpression {
        node(ExprInner::VirtualVariable {
            varid: n,
            category: VirtualVariableCategory::Register,
            oident: OIdent::Int(0),
            reg_vvars,
        })
    }

    fn v(n: i64) -> Arc<AilExpression> {
        Arc::new(vvar(n, None))
    }

    fn number(e: &AilExpression) -> i64 {
        match &e.inner {
            ExprInner::Tmp { tmp_idx } => *tmp_idx,
            ExprInner::VirtualVariable { varid, .. } => *varid,
            _ => panic!("not a numbered leaf: {e:?}"),
        }
    }

    fn renumbered(e: &AilExpression, n: i64) -> AilExpression {
        match &e.inner {
            ExprInner::Tmp { .. } => tmp(n),
            ExprInner::VirtualVariable { .. } => vvar(n, None),
            _ => panic!("not a numbered leaf: {e:?}"),
        }
    }

    fn stmt(inner: StmtInner) -> AilStatement {
        AilStatement::new(0, Tags::default(), inner)
    }

    /// A statement nested in an expression; a walk lists it by its ``label``.
    fn nested(label: i64) -> AilStatement {
        stmt(StmtInner::Assignment {
            dst: t(label),
            src: t(label + 1),
        })
    }

    fn sym(name: &str) -> CFGTarget {
        CFGTarget::Symbol(name.to_string())
    }

    /// One expression of every variant, with every child slot filled, and the children that
    /// [`AilExpression::for_each_child`] must report for it.
    fn expr_samples() -> Vec<(AilExpression, Vec<(ChildSlot, i64)>)> {
        let s = String::new;
        let samples = vec![
            (
                ExprInner::Const {
                    value: ConstValue::Int(1),
                },
                vec![],
            ),
            (ExprInner::Tmp { tmp_idx: 1 }, vec![]),
            (ExprInner::Register { reg_offset: 1 }, vec![]),
            (
                ExprInner::ComboRegister {
                    registers: vec![tmp(1), tmp(2)],
                },
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                ExprInner::Phi {
                    src_and_vvars: vec![
                        PhiEntry {
                            src: Some((1, 0)),
                            vvar: Some(v(1)),
                        },
                        PhiEntry {
                            src: Some((2, 0)),
                            vvar: None,
                        },
                        PhiEntry {
                            src: Some((3, 0)),
                            vvar: Some(v(2)),
                        },
                    ],
                },
                vec![(PhiVvar, 1), (PhiVvar, 2)],
            ),
            (
                vvar(9, Some(vec![v(1), v(2)])).inner,
                vec![(RegVvar, 1), (RegVvar, 2)],
            ),
            (
                ExprInner::UnaryOp {
                    op: AilUnaryOp::Not,
                    operand: t(1),
                },
                vec![(Operand, 1)],
            ),
            (
                ExprInner::Convert {
                    operand: t(1),
                    from_bits: 64,
                    to_bits: 64,
                    is_signed: false,
                    from_type: ConvertType::TypeInt,
                    to_type: ConvertType::TypeFp,
                    rounding_mode: Some(RoundingModeOrExpr::Expr(t(2))),
                    vector_count: None,
                },
                vec![(Operand, 1), (RoundingMode, 2)],
            ),
            (
                ExprInner::Reinterpret {
                    operand: t(1),
                    from_bits: 64,
                    from_type: s(),
                    to_bits: 64,
                    to_type: s(),
                },
                vec![(Operand, 1)],
            ),
            (
                ExprInner::BinaryOp {
                    op: AilBinaryOp::Add,
                    operands: [t(1), t(2)],
                    signed: false,
                    rounding_mode: Some(RoundingModeOrExpr::Expr(t(3))),
                    vector_count: None,
                    vector_size: None,
                },
                vec![(Operand, 1), (Operand, 2), (RoundingMode, 3)],
            ),
            (
                ExprInner::Load {
                    addr: t(1),
                    endness: s(),
                    guard: Some(t(2)),
                    alt: Some(t(3)),
                },
                vec![(Operand, 1), (LoadGuard, 2), (LoadAlt, 3)],
            ),
            (
                ExprInner::Call {
                    target: CFGTarget::Expr(t(1)),
                    args: Some(vec![tmp(2), tmp(3)]),
                    arg_vvars: Some(vec![tmp(4), tmp(5)]),
                },
                vec![
                    (CallTarget, 1),
                    (CallArg, 2),
                    (CallArg, 3),
                    (CallArgVvar, 4),
                    (CallArgVvar, 5),
                ],
            ),
            (
                ExprInner::DirtyExpression(Box::new(DirtyExpr {
                    callee: s(),
                    operands: vec![tmp(1), tmp(2)],
                    guard: Some(t(3)),
                    mfx: None,
                    maddr: Some(t(4)),
                    msize: None,
                })),
                vec![(Operand, 1), (Operand, 2), (DirtyGuard, 3), (DirtyMaddr, 4)],
            ),
            (
                ExprInner::VEXCCallExpression {
                    callee: s(),
                    operands: vec![tmp(1), tmp(2)],
                },
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                ExprInner::MultiStatementExpression {
                    stmts: vec![nested(10), nested(20)],
                    expr: t(1),
                },
                vec![(NestedStmt, 10), (NestedStmt, 20), (Operand, 1)],
            ),
            (
                ExprInner::Struct(Box::new(StructExpr {
                    name: s(),
                    fields: IndexMap::from([(8, t(1)), (0, t(2))]),
                    field_offsets: IndexMap::new(),
                    field_names: IndexMap::new(),
                })),
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                ExprInner::RustEnum {
                    name: s(),
                    fields: vec![t(1), t(2)],
                },
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                ExprInner::Array {
                    elements: vec![t(1), t(2)],
                },
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                ExprInner::Let {
                    defs: vec![Box::new(nested(10)), Box::new(nested(20))],
                    src: t(1),
                },
                vec![(NestedStmt, 10), (NestedStmt, 20), (Operand, 1)],
            ),
            (
                ExprInner::Macro {
                    name: s(),
                    delimiter: s(),
                },
                vec![],
            ),
            (
                ExprInner::FunctionLikeMacro {
                    name: s(),
                    delimiter: s(),
                    args: Some(vec![t(1), t(2)]),
                },
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                ExprInner::ITE {
                    cond: t(1),
                    iffalse: t(2),
                    iftrue: t(3),
                },
                vec![(Operand, 1), (Operand, 2), (Operand, 3)],
            ),
            (
                ExprInner::Extract {
                    base: t(1),
                    offset: t(2),
                    endness: s(),
                },
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                ExprInner::Insert {
                    base: t(1),
                    offset: t(2),
                    value: t(3),
                    endness: s(),
                },
                vec![(Operand, 1), (Operand, 2), (Operand, 3)],
            ),
            (ExprInner::StringLiteral { data: s() }, vec![]),
            (
                ExprInner::BasePointerOffset {
                    base: s(),
                    offset: 0,
                },
                vec![],
            ),
            (ExprInner::StackBaseOffset { offset: 0 }, vec![]),
            (
                ExprInner::IRegister {
                    reg_offset: t(1),
                    array_base: 0,
                    array_bias: 0,
                    array_n_elems: 8,
                    array_shift: 0,
                },
                vec![(Operand, 1)],
            ),
        ];
        samples
            .into_iter()
            .map(|(inner, children)| (node(inner), children))
            .collect()
    }

    /// One statement of every variant, with every child slot filled, and the children that
    /// [`AilStatement::for_each_child`] must report for it.
    fn stmt_samples() -> Vec<(AilStatement, Vec<(ChildSlot, i64)>)> {
        let samples = vec![
            (
                StmtInner::Assignment {
                    dst: t(1),
                    src: t(2),
                },
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                StmtInner::WeakAssignment {
                    dst: t(1),
                    src: t(2),
                },
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                StmtInner::Label {
                    name: String::new(),
                },
                vec![],
            ),
            (
                StmtInner::Store {
                    addr: t(1),
                    data: t(2),
                    size: 8,
                    endness: String::new(),
                    guard: Some(t(3)),
                },
                vec![(Operand, 1), (Operand, 2), (Operand, 3)],
            ),
            (
                StmtInner::Jump {
                    target: CFGTarget::Expr(t(1)),
                    target_idx: 0,
                },
                vec![(JumpTarget, 1)],
            ),
            (
                StmtInner::ConditionalJump {
                    condition: t(1),
                    true_target: Some(CFGTarget::Expr(t(2))),
                    false_target: Some(CFGTarget::Expr(t(3))),
                    true_target_idx: 0,
                    false_target_idx: 0,
                },
                vec![(Operand, 1), (JumpTarget, 2), (JumpTarget, 3)],
            ),
            (
                StmtInner::SideEffectStatement {
                    expr: t(1),
                    ret_expr: Some(t(2)),
                    fp_ret_expr: Some(t(3)),
                },
                vec![(Operand, 1), (RetExpr, 2), (RetExpr, 3)],
            ),
            (
                StmtInner::Return {
                    ret_exprs: vec![tmp(1), tmp(2)],
                },
                vec![(Operand, 1), (Operand, 2)],
            ),
            (
                StmtInner::CAS {
                    addr: t(1),
                    data_lo: t(2),
                    data_hi: Some(t(3)),
                    expd_lo: t(4),
                    expd_hi: Some(t(5)),
                    old_lo: t(6),
                    old_hi: Some(t(7)),
                    endness: String::new(),
                },
                (1..=7).map(|n| (Operand, n)).collect(),
            ),
            (
                StmtInner::DirtyStatement { dirty: t(1) },
                vec![(Operand, 1)],
            ),
            (StmtInner::NoOp, vec![]),
            (
                StmtInner::IncompleteSwitchCaseHeadStatement {
                    switch_variable: t(1),
                    cases: vec![],
                },
                vec![(Operand, 1)],
            ),
        ];
        samples
            .into_iter()
            .map(|(inner, children)| (stmt(inner), children))
            .collect()
    }

    /// Adding a variant breaks this match. When you fix it, also give the variant a sample above, with its
    /// children, and bump the count in [`every_variant_has_a_sample`].
    fn variant_is_pinned(e: &ExprInner, s: &StmtInner) {
        match e {
            ExprInner::Const { .. }
            | ExprInner::Tmp { .. }
            | ExprInner::Register { .. }
            | ExprInner::ComboRegister { .. }
            | ExprInner::Phi { .. }
            | ExprInner::VirtualVariable { .. }
            | ExprInner::UnaryOp { .. }
            | ExprInner::Convert { .. }
            | ExprInner::Reinterpret { .. }
            | ExprInner::BinaryOp { .. }
            | ExprInner::Load { .. }
            | ExprInner::Call { .. }
            | ExprInner::DirtyExpression(..)
            | ExprInner::VEXCCallExpression { .. }
            | ExprInner::MultiStatementExpression { .. }
            | ExprInner::Struct(..)
            | ExprInner::RustEnum { .. }
            | ExprInner::Array { .. }
            | ExprInner::Let { .. }
            | ExprInner::Macro { .. }
            | ExprInner::FunctionLikeMacro { .. }
            | ExprInner::ITE { .. }
            | ExprInner::Extract { .. }
            | ExprInner::Insert { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::IRegister { .. } => {}
        }
        match s {
            StmtInner::Assignment { .. }
            | StmtInner::WeakAssignment { .. }
            | StmtInner::Label { .. }
            | StmtInner::Store { .. }
            | StmtInner::Jump { .. }
            | StmtInner::ConditionalJump { .. }
            | StmtInner::SideEffectStatement { .. }
            | StmtInner::Return { .. }
            | StmtInner::CAS { .. }
            | StmtInner::DirtyStatement { .. }
            | StmtInner::NoOp
            | StmtInner::IncompleteSwitchCaseHeadStatement { .. } => {}
        }
    }

    #[test]
    fn every_variant_has_a_sample() {
        let exprs = expr_samples();
        let stmts = stmt_samples();
        variant_is_pinned(&exprs[0].0.inner, &stmts[0].0.inner);
        let mut kinds: Vec<u8> = exprs.iter().map(|(e, _)| e.kind() as u8).collect();
        kinds.sort();
        kinds.dedup();
        assert_eq!(kinds.len(), 28);
        let mut kinds: Vec<u8> = stmts.iter().map(|(s, _)| s.kind() as u8).collect();
        kinds.sort();
        kinds.dedup();
        assert_eq!(kinds.len(), 12);
    }

    fn label(child: Child<'_>) -> i64 {
        match child {
            Child::Expr(e) => number(e),
            Child::Stmt(_, s) => match &s.inner {
                StmtInner::Assignment { dst, .. } => number(dst),
                _ => panic!("not a nested() statement"),
            },
            Child::Symbol(_) => panic!("unexpected symbol"),
        }
    }

    fn expr_children(e: &AilExpression) -> Vec<(ChildSlot, i64)> {
        let mut out = vec![];
        e.for_each_child(|slot, child| out.push((slot, label(child))));
        out
    }

    fn stmt_children(s: &AilStatement) -> Vec<(ChildSlot, i64)> {
        let mut out = vec![];
        s.for_each_child(|slot, child| out.push((slot, label(child))));
        out
    }

    #[test]
    fn children_of_every_variant() {
        for (e, expected) in expr_samples() {
            assert_eq!(expr_children(&e), expected, "{:?}", e.kind());
        }
        for (s, expected) in stmt_samples() {
            assert_eq!(stmt_children(&s), expected, "{:?}", s.kind());
        }
    }

    #[test]
    fn nested_statements_carry_their_index() {
        for (e, _) in expr_samples() {
            let mut indices = vec![];
            e.for_each_child(|_, child| {
                if let Child::Stmt(i, _) = child {
                    indices.push(i);
                }
            });
            let has_stmts = matches!(
                e.inner,
                ExprInner::MultiStatementExpression { .. } | ExprInner::Let { .. }
            );
            assert_eq!(indices, if has_stmts { vec![0, 1] } else { vec![] });
        }
    }

    #[test]
    fn symbol_targets_are_reported() {
        let symbols = |slots: &mut Vec<ChildSlot>, slot, child: Child<'_>| {
            if matches!(child, Child::Symbol("f")) {
                slots.push(slot);
            }
        };
        let mut slots = vec![];
        node(ExprInner::Call {
            target: sym("f"),
            args: None,
            arg_vvars: None,
        })
        .for_each_child(|slot, child| symbols(&mut slots, slot, child));
        stmt(StmtInner::Jump {
            target: sym("f"),
            target_idx: 0,
        })
        .for_each_child(|slot, child| symbols(&mut slots, slot, child));
        stmt(StmtInner::ConditionalJump {
            condition: t(1),
            true_target: Some(sym("f")),
            false_target: None,
            true_target_idx: 0,
            false_target_idx: 0,
        })
        .for_each_child(|slot, child| symbols(&mut slots, slot, child));
        assert_eq!(slots, [CallTarget, JumpTarget, JumpTarget]);
    }

    /// What [`AilExpression::try_for_each_viewer_child`] reports, as a filter (and for ``ITE`` a reordering) of
    /// the full child list.
    #[test]
    fn viewer_children_of_every_variant() {
        for (e, all) in expr_samples() {
            let mut seen = vec![];
            e.for_each_viewer_child(|child| seen.push(label(child)));
            let expected: Vec<i64> = match &e.inner {
                ExprInner::Let { .. } => vec![],
                ExprInner::ITE { .. } => vec![1, 3, 2],
                _ => all
                    .iter()
                    .filter(|(slot, _)| {
                        matches!(
                            slot,
                            Operand | CallTarget | CallArg | DirtyGuard | PhiVvar | NestedStmt
                        )
                    })
                    .map(|(_, n)| *n)
                    .collect(),
            };
            assert_eq!(seen, expected, "{:?}", e.kind());
        }
        for (s, all) in stmt_samples() {
            let mut seen = vec![];
            s.for_each_viewer_child(|child| seen.push(label(child)));
            let expected: Vec<i64> = all
                .iter()
                .filter(|(slot, _)| *slot != RetExpr)
                .map(|(_, n)| *n)
                .collect();
            assert_eq!(seen, expected, "{:?}", s.kind());
        }
    }

    /// Replaces every leaf ``n`` by the leaf ``n + 100``, and a nested statement by one labelled likewise.
    struct Shift;

    impl ChildMapper for Shift {
        type Break = Infallible;

        fn expr(&mut self, _: ChildSlot, e: &AilExpression) -> Mapped<AilExpression, Self> {
            Ok(Some(renumbered(e, number(e) + 100)))
        }

        fn stmt(&mut self, _: usize, s: &AilStatement) -> Mapped<AilStatement, Self> {
            Ok(Some(nested(label(Child::Stmt(0, s)) + 100)))
        }
    }

    /// Keeps every child, by handing back a copy of it.
    struct Keep;

    impl ChildMapper for Keep {
        type Break = Infallible;

        fn expr(&mut self, _: ChildSlot, e: &AilExpression) -> Mapped<AilExpression, Self> {
            Ok(Some(e.clone()))
        }

        fn stmt(&mut self, _: usize, s: &AilStatement) -> Mapped<AilStatement, Self> {
            Ok(Some(s.clone()))
        }
    }

    /// The rebuilt payload has every new child in the field its old one came from, and all other fields as
    /// they were.
    #[test]
    fn map_children_rebuilds_in_place() {
        for (e, expected) in expr_samples() {
            let Ok(shifted) = e.map_children(&mut Shift);
            let Ok(copied) = e.map_children(&mut Keep);
            assert_eq!(shifted.is_some(), !expected.is_empty(), "{:?}", e.kind());
            assert_eq!(copied.is_some(), !expected.is_empty(), "{:?}", e.kind());
            if let (Some(shifted), Some(copied)) = (shifted, copied) {
                let expected: Vec<_> = expected.iter().map(|(s, n)| (*s, n + 100)).collect();
                assert_eq!(expr_children(&node(shifted)), expected, "{:?}", e.kind());
                assert!(node(copied).eq_ail(&e), "{:?}", e.kind());
            }
        }
        for (s, expected) in stmt_samples() {
            let Ok(shifted) = s.map_children(&mut Shift);
            let Ok(copied) = s.map_children(&mut Keep);
            assert_eq!(shifted.is_some(), !expected.is_empty(), "{:?}", s.kind());
            assert_eq!(copied.is_some(), !expected.is_empty(), "{:?}", s.kind());
            if let (Some(shifted), Some(copied)) = (shifted, copied) {
                let expected: Vec<_> = expected.iter().map(|(s, n)| (*s, n + 100)).collect();
                assert_eq!(stmt_children(&stmt(shifted)), expected, "{:?}", s.kind());
                assert!(
                    stmt(copied).cmp_ail::<{ crate::ailment::CmpMode::Eq.as_u8() }>(&s),
                    "{:?}",
                    s.kind()
                );
            }
        }
    }

    /// Replacing one child leaves its unchanged siblings shared with the original, not copied.
    #[test]
    fn unchanged_children_are_shared() {
        let (l, r) = (t(1), t(2));
        let e = node(ExprInner::BinaryOp {
            op: AilBinaryOp::Add,
            operands: [l.clone(), r],
            signed: false,
            rounding_mode: None,
            vector_count: None,
            vector_size: None,
        });
        assert!(e.replace_ail(&tmp(3), &tmp(4)).is_none());
        let replaced = e.replace_ail(&tmp(2), &tmp(4)).unwrap();
        let ExprInner::BinaryOp { operands, .. } = &replaced.inner else {
            panic!()
        };
        assert!(Arc::ptr_eq(&operands[0], &l));
        assert_eq!(number(&operands[1]), 4);
    }

    /// The children ``replace`` reaches: not ``reg_vvars``, not a rounding-mode expression, and nothing
    /// inside a ``MultiStatementExpression`` or a ``Let``.
    #[test]
    fn children_replace_reaches() {
        for (e, children) in expr_samples() {
            let opaque = matches!(
                e.inner,
                ExprInner::MultiStatementExpression { .. } | ExprInner::Let { .. }
            );
            for (slot, n) in children {
                if slot == NestedStmt {
                    // its label is the dst of the nested assignment
                    assert!(e.replace_ail(&tmp(n), &tmp(999)).is_none());
                    continue;
                }
                let is_vvar = matches!(slot, PhiVvar | RegVvar);
                let old = if is_vvar { vvar(n, None) } else { tmp(n) };
                let new = if is_vvar { vvar(999, None) } else { tmp(999) };
                let reached = !opaque && !matches!(slot, RegVvar | RoundingMode);
                let replaced = e.replace_ail(&old, &new);
                assert_eq!(replaced.is_some(), reached, "{:?} {slot:?}", e.kind());
                if let Some(replaced) = replaced {
                    let expected: Vec<_> = expr_children(&e)
                        .into_iter()
                        .map(|(s, m)| (s, if m == n { 999 } else { m }))
                        .collect();
                    assert_eq!(expr_children(&replaced), expected, "{:?}", e.kind());
                }
            }
        }
        // a phi source is only ever replaced by a vvar
        let (phi, _) = expr_samples()
            .into_iter()
            .find(|(e, _)| matches!(e.inner, ExprInner::Phi { .. }))
            .unwrap();
        assert!(phi.replace_ail(&vvar(1, None), &tmp(999)).is_none());
        // a statement is replaced into in every slot
        for (s, children) in stmt_samples() {
            for (slot, n) in children {
                let replaced = s.replace_ail_stmt(&tmp(n), &tmp(999));
                assert!(replaced.is_some(), "{:?} {slot:?}", s.kind());
            }
        }
    }

    /// The children ``has_atom`` looks at: not ``Call.target``, phi sources, ``reg_vvars`` or a rounding-mode
    /// expression, and nothing inside a ``Struct``, ``FunctionLikeMacro``, ``MultiStatementExpression`` or
    /// ``Let``.
    #[test]
    fn children_has_atom_looks_at() {
        for (e, children) in expr_samples() {
            let opaque = matches!(
                e.inner,
                ExprInner::Struct(..)
                    | ExprInner::FunctionLikeMacro { .. }
                    | ExprInner::MultiStatementExpression { .. }
                    | ExprInner::Let { .. }
            );
            for (slot, n) in children {
                let is_vvar = matches!(slot, PhiVvar | RegVvar);
                let atom = if is_vvar { vvar(n, None) } else { tmp(n) };
                let seen = !opaque
                    && !matches!(
                        slot,
                        CallTarget | PhiVvar | RegVvar | RoundingMode | NestedStmt
                    );
                for identity in [true, false] {
                    assert_eq!(
                        e.has_atom_ail(&atom, identity),
                        seen,
                        "{:?} {slot:?}",
                        e.kind()
                    );
                }
            }
        }
    }
}
