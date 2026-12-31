//! Per-variant Python classes for AIL statements.
//!
//! Mirror of ``expr_classes`` for the statement side: every class here is a
//! data-less subclass of the single [`Statement`] pyclass, so
//! ``isinstance(x, Assignment)`` is a native type check. The hierarchy is
//! flat -- each variant derives from ``Statement`` directly.

use pyo3::PyClass;
use pyo3::prelude::*;
use pyo3::types::PyFrozenSet;

use crate::ailment::ail_expr::AilExpression;
use crate::ailment::ail_stmt::{Statement, StmtInner, SwitchCase};
use crate::ailment::enums::StatementKind;
use crate::ailment::tags::Tags;

/// A Python class that a [`Statement`] can be materialized as.
pub trait StmtClass: PyClass {
    /// Initializer for an instance of this class holding ``stmt``.
    fn init(stmt: Statement) -> PyClassInitializer<Self>;
}

fn bound<C: StmtClass>(py: Python<'_>, stmt: Statement) -> PyResult<Bound<'_, Statement>> {
    let obj = Bound::new(py, C::init(stmt))?.into_any();
    // SAFETY: every ``StmtClass`` is a subclass of ``Statement``.
    Ok(unsafe { obj.cast_into_unchecked() })
}

/// Materialize ``stmt`` as an instance of the class matching its variant.
pub fn into_bound(py: Python<'_>, stmt: Statement) -> PyResult<Bound<'_, Statement>> {
    match &stmt.stmt.inner {
        StmtInner::Assignment { .. } => bound::<Assignment>(py, stmt),
        StmtInner::WeakAssignment { .. } => bound::<WeakAssignment>(py, stmt),
        StmtInner::Label { .. } => bound::<Label>(py, stmt),
        StmtInner::Store { .. } => bound::<Store>(py, stmt),
        StmtInner::Jump { .. } => bound::<Jump>(py, stmt),
        StmtInner::ConditionalJump { .. } => bound::<ConditionalJump>(py, stmt),
        StmtInner::SideEffectStatement { .. } => bound::<SideEffectStatement>(py, stmt),
        StmtInner::Return { .. } => bound::<Return>(py, stmt),
        StmtInner::CAS { .. } => bound::<CAS>(py, stmt),
        StmtInner::DirtyStatement { .. } => bound::<DirtyStatement>(py, stmt),
        StmtInner::NoOp => bound::<NoOp>(py, stmt),
        StmtInner::IncompleteSwitchCaseHeadStatement { .. } => {
            bound::<IncompleteSwitchCaseHeadStatement>(py, stmt)
        }
    }
}

/// Declare one statement class; the trailing tokens are the body of its
/// ``#[pymethods]`` block. ``_kind`` / ``_match_kinds`` mirror the
/// expression classes.
macro_rules! stmt_class {
    (
        $(#[doc = $doc:literal])*
        $name:ident;
        $($body:tt)*
    ) => {
        $(#[doc = $doc])*
        #[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
        pub struct $name;

        impl StmtClass for $name {
            fn init(stmt: Statement) -> PyClassInitializer<Self> {
                PyClassInitializer::from(stmt).add_subclass($name)
            }
        }

        #[pymethods]
        impl $name {
            #[classattr]
            fn _kind() -> StatementKind {
                StatementKind::$name
            }

            #[classattr]
            fn _match_kinds(py: Python<'_>) -> PyResult<Bound<'_, PyFrozenSet>> {
                PyFrozenSet::new(py, [StatementKind::$name])
            }

            $($body)*
        }
    };
}

stmt_class! {
    Assignment;

    #[new]
    #[pyo3(signature = (idx, dst, src, **tags))]
    fn new(
        idx: Option<i64>,
        dst: AilExpression,
        src: AilExpression,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_assignment(idx.unwrap_or(0), dst, src, tags)?))
    }
}

stmt_class! {
    WeakAssignment;

    #[new]
    #[pyo3(signature = (idx, dst, src, **tags))]
    fn new(
        idx: Option<i64>,
        dst: AilExpression,
        src: AilExpression,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_weak_assignment(idx.unwrap_or(0), dst, src, tags)?))
    }
}

stmt_class! {
    Label;

    #[new]
    #[pyo3(signature = (idx, name, **tags))]
    fn new(idx: Option<i64>, name: String, tags: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_label(idx.unwrap_or(0), name, tags)?))
    }
}

stmt_class! {
    Store;

    #[new]
    #[pyo3(signature = (idx, addr, data, size, endness, guard=None, **tags))]
    fn new(
        idx: Option<i64>,
        addr: AilExpression,
        data: AilExpression,
        size: i32,
        endness: String,
        guard: Option<AilExpression>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_store(idx.unwrap_or(0), addr, data, size, endness, guard, tags)?))
    }
}

stmt_class! {
    Jump;

    #[new]
    #[pyo3(signature = (idx, target, target_idx=0, **tags))]
    fn new(
        idx: Option<i64>,
        target: AilExpression,
        target_idx: i64,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_jump(idx.unwrap_or(0), target, target_idx, tags)?))
    }
}

stmt_class! {
    ConditionalJump;

    #[new]
    #[pyo3(signature = (
        idx, condition, true_target, false_target, *,
        true_target_idx=0, false_target_idx=0, **tags
    ))]
    fn new(
        idx: Option<i64>,
        condition: AilExpression,
        true_target: Option<AilExpression>,
        false_target: Option<AilExpression>,
        true_target_idx: i64,
        false_target_idx: i64,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_conditional_jump(
            idx.unwrap_or(0),
            condition,
            true_target,
            false_target,
            true_target_idx,
            false_target_idx,
            tags,
        )?))
    }
}

stmt_class! {
    SideEffectStatement;

    #[new]
    #[pyo3(signature = (idx, expr, ret_expr=None, fp_ret_expr=None, **tags))]
    fn new(
        idx: Option<i64>,
        expr: AilExpression,
        ret_expr: Option<AilExpression>,
        fp_ret_expr: Option<AilExpression>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_side_effect_statement(
            idx.unwrap_or(0),
            expr,
            ret_expr,
            fp_ret_expr,
            tags,
        )?))
    }
}

stmt_class! {
    Return;

    #[new]
    #[pyo3(signature = (idx, ret_exprs, **tags))]
    fn new(
        idx: Option<i64>,
        ret_exprs: Option<Vec<AilExpression>>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_return(idx.unwrap_or(0), ret_exprs, tags)?))
    }
}

stmt_class! {
    CAS;

    #[new]
    #[pyo3(signature = (
        idx, addr, data_lo, data_hi, expd_lo, expd_hi, old_lo, old_hi, endness, **tags
    ))]
    #[expect(clippy::too_many_arguments)]
    fn new(
        idx: Option<i64>,
        addr: AilExpression,
        data_lo: AilExpression,
        data_hi: Option<AilExpression>,
        expd_lo: AilExpression,
        expd_hi: Option<AilExpression>,
        old_lo: AilExpression,
        old_hi: Option<AilExpression>,
        endness: String,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_cas(
            idx.unwrap_or(0),
            addr,
            data_lo,
            data_hi,
            expd_lo,
            expd_hi,
            old_lo,
            old_hi,
            endness,
            tags,
        )?))
    }
}

stmt_class! {
    DirtyStatement;

    #[new]
    #[pyo3(signature = (idx, dirty, **tags))]
    fn new(idx: Option<i64>, dirty: AilExpression, tags: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_dirty_statement(idx.unwrap_or(0), dirty, tags)?))
    }
}

stmt_class! {
    /// Placeholder for a removed statement; defines and uses no atoms.
    /// Primarily used by the AIL simplifier's dead-assignment removal so the
    /// indices of surrounding statements stay stable until the block is
    /// compacted.
    NoOp;

    #[new]
    #[pyo3(signature = (idx, **tags))]
    fn new(idx: Option<i64>, tags: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_no_op(idx.unwrap_or(0), tags)?))
    }
}

stmt_class! {
    /// Describes a switch-case head. This is only created by
    /// LoweredSwitchSimplifier.
    IncompleteSwitchCaseHeadStatement;

    #[new]
    #[pyo3(signature = (idx, switch_variable, case_addrs, **tags))]
    fn new(
        idx: Option<i64>,
        switch_variable: AilExpression,
        case_addrs: Vec<SwitchCase>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Statement::_new_incomplete_switch_case_head_statement(
            idx.unwrap_or(0),
            switch_variable,
            case_addrs,
            tags,
        )?))
    }
}

/// Register every statement class on the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Assignment>()?;
    m.add_class::<WeakAssignment>()?;
    m.add_class::<Label>()?;
    m.add_class::<Store>()?;
    m.add_class::<Jump>()?;
    m.add_class::<ConditionalJump>()?;
    m.add_class::<SideEffectStatement>()?;
    m.add_class::<Return>()?;
    m.add_class::<CAS>()?;
    m.add_class::<DirtyStatement>()?;
    m.add_class::<NoOp>()?;
    m.add_class::<IncompleteSwitchCaseHeadStatement>()?;
    Ok(())
}
