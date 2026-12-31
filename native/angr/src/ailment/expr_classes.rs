//! Per-variant Python classes for AIL expressions.
//!
//! All expression data lives in the single [`Expression`] pyclass (a
//! wrapper around the ``AilExpression`` fat enum). The classes here are
//! data-less subclasses of it, one per variant plus the abstract groupings
//! (``Atom``, ``Op``), so that ``isinstance(x, Const)`` is a native type
//! check and ``Const(...)`` is a native constructor.
//!
//! Hierarchy:
//!
//! ```text
//! Expression
//!  +- Atom: Const, Tmp, Register, ComboRegister, IRegister, VirtualVariable, Phi
//!  +- Op: UnaryOp, BinaryOp, Convert, Reinterpret, Let
//!  +- BasePointerOffset -> StackBaseOffset
//!  +- Call -> Macro -> FunctionLikeMacro
//!  +- Load, ITE, Extract, Insert, DirtyExpression, VEXCCallExpression,
//!     MultiStatementExpression, StringLiteral, Symbol, Struct, RustEnum, Array
//! ```
//!
//! An expression's variant never changes (the pyclass is frozen), so the
//! Python type chosen at conversion time in [`into_bound`] stays correct
//! for the object's lifetime.

use indexmap::IndexMap;
use pyo3::PyClass;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyFrozenSet};

use crate::ailment::ail_expr::{AilExpression, ExprInner, Expression};
use crate::ailment::ail_stmt::AilStatement;
use crate::ailment::const_value::ConstValue;
use crate::ailment::enums::{ConvertType, ExpressionKind, VirtualVariableCategory};
use crate::ailment::ops::{AilBinaryOp, AilUnaryOp};
use crate::ailment::tags::Tags;

/// A Python class that an [`Expression`] can be materialized as.
pub trait ExprClass: PyClass {
    /// Initializer for an instance of this class holding ``expr``.
    fn init(expr: Expression) -> PyClassInitializer<Self>;
}

fn bound<C: ExprClass>(py: Python<'_>, expr: Expression) -> PyResult<Bound<'_, Expression>> {
    let obj = Bound::new(py, C::init(expr))?.into_any();
    // SAFETY: every ``ExprClass`` is a subclass of ``Expression``.
    Ok(unsafe { obj.cast_into_unchecked() })
}

/// Materialize ``expr`` as an instance of the class matching its variant.
pub fn into_bound(py: Python<'_>, expr: Expression) -> PyResult<Bound<'_, Expression>> {
    match &expr.expr.inner {
        ExprInner::Const { .. } => bound::<Const>(py, expr),
        ExprInner::Tmp { .. } => bound::<Tmp>(py, expr),
        ExprInner::Register { .. } => bound::<Register>(py, expr),
        ExprInner::ComboRegister { .. } => bound::<ComboRegister>(py, expr),
        ExprInner::IRegister { .. } => bound::<IRegister>(py, expr),
        ExprInner::Phi { .. } => bound::<Phi>(py, expr),
        ExprInner::VirtualVariable { .. } => bound::<VirtualVariable>(py, expr),
        ExprInner::UnaryOp { .. } => bound::<UnaryOp>(py, expr),
        ExprInner::BinaryOp { .. } => bound::<BinaryOp>(py, expr),
        ExprInner::Convert { .. } => bound::<Convert>(py, expr),
        ExprInner::Reinterpret { .. } => bound::<Reinterpret>(py, expr),
        ExprInner::Let { .. } => bound::<Let>(py, expr),
        ExprInner::Load { .. } => bound::<Load>(py, expr),
        ExprInner::ITE { .. } => bound::<ITE>(py, expr),
        ExprInner::Extract { .. } => bound::<Extract>(py, expr),
        ExprInner::Insert { .. } => bound::<Insert>(py, expr),
        ExprInner::Call { .. } => bound::<Call>(py, expr),
        ExprInner::Macro { .. } => bound::<Macro>(py, expr),
        ExprInner::FunctionLikeMacro { .. } => bound::<FunctionLikeMacro>(py, expr),
        ExprInner::DirtyExpression { .. } => bound::<DirtyExpression>(py, expr),
        ExprInner::VEXCCallExpression { .. } => bound::<VEXCCallExpression>(py, expr),
        ExprInner::MultiStatementExpression { .. } => bound::<MultiStatementExpression>(py, expr),
        ExprInner::BasePointerOffset { .. } => bound::<BasePointerOffset>(py, expr),
        ExprInner::StackBaseOffset { .. } => bound::<StackBaseOffset>(py, expr),
        ExprInner::StringLiteral { .. } => bound::<StringLiteral>(py, expr),
        ExprInner::Symbol { .. } => bound::<Symbol>(py, expr),
        ExprInner::Struct { .. } => bound::<Struct>(py, expr),
        ExprInner::RustEnum { .. } => bound::<RustEnum>(py, expr),
        ExprInner::Array { .. } => bound::<Array>(py, expr),
    }
}

/// Declare one expression class.
///
/// * ``$name: $base`` -- the class and its direct base.
/// * ``via [..]`` -- the classes between ``Expression`` and ``$name``,
///   outermost first (empty when ``$base`` is ``Expression``).
/// * ``kind K;`` -- (concrete classes only) the variant this class is
///   materialized for, exposed as the ``_kind`` class attribute.
/// * ``matches [..]`` -- every variant for which ``isinstance`` is true,
///   exposed as ``_match_kinds``; ``spropagator::kind_mask`` reads it.
/// * a trailing ``subclass`` marks the class as a base of other classes.
/// * the remaining tokens are the body of the ``#[pymethods]`` block.
macro_rules! expr_class {
    (
        $(#[doc = $doc:literal])*
        $name:ident : $base:ident, via [$($anc:ident),*],
        $(kind $kind:ident,)?
        matches [$($mk:ident),+]
        $(, $sub:ident)?;
        $($body:tt)*
    ) => {
        $(#[doc = $doc])*
        #[pyclass(module = "angr.rustylib.ailment", extends = $base, frozen $(, $sub)?)]
        pub struct $name;

        impl ExprClass for $name {
            fn init(expr: Expression) -> PyClassInitializer<Self> {
                PyClassInitializer::from(expr)$(.add_subclass($anc))*.add_subclass($name)
            }
        }

        #[pymethods]
        impl $name {
            $(
                #[classattr]
                fn _kind() -> ExpressionKind {
                    ExpressionKind::$kind
                }
            )?

            #[classattr]
            fn _match_kinds(py: Python<'_>) -> PyResult<Bound<'_, PyFrozenSet>> {
                PyFrozenSet::new(py, [$(ExpressionKind::$mk),+])
            }

            $($body)*
        }
    };
}

// ---------------------------------------------------------------------------
// Atoms
// ---------------------------------------------------------------------------

expr_class! {
    /// Abstract base of the atom-shaped expressions.
    Atom: Expression, via [],
    matches [Const, Tmp, Register, ComboRegister, IRegister, VirtualVariable, Phi], subclass;
}

expr_class! {
    Const: Atom, via [Atom], kind Const, matches [Const];

    #[new]
    #[pyo3(signature = (idx, value, bits, **tags))]
    fn new(idx: Option<i64>, value: ConstValue, bits: u32, tags: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_const(idx.unwrap_or(0), value, bits, tags)?))
    }
}

expr_class! {
    Tmp: Atom, via [Atom], kind Tmp, matches [Tmp];

    #[new]
    #[pyo3(signature = (idx, tmp_idx, bits, **tags))]
    fn new(idx: Option<i64>, tmp_idx: i64, bits: u32, tags: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_tmp(idx.unwrap_or(0), tmp_idx, bits, tags)?))
    }
}

expr_class! {
    Register: Atom, via [Atom], kind Register, matches [Register];

    #[new]
    #[pyo3(signature = (idx, reg_offset, bits, **tags))]
    fn new(idx: Option<i64>, reg_offset: i64, bits: u32, tags: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_register(idx.unwrap_or(0), reg_offset, bits, tags)?))
    }
}

expr_class! {
    ComboRegister: Atom, via [Atom], kind ComboRegister, matches [ComboRegister];

    #[new]
    #[pyo3(signature = (idx, registers, *, bits=None, **tags))]
    fn new(
        idx: Option<i64>,
        registers: Vec<AilExpression>,
        bits: Option<u32>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_combo_register(idx.unwrap_or(0), registers, bits, tags)?))
    }
}

expr_class! {
    /// A register addressed through a VEX GetI/PutI register array as
    /// ``array_base + (((ix + array_bias) % array_nElems) << array_shift)``.
    IRegister: Atom, via [Atom], kind IRegister, matches [IRegister];

    #[new]
    #[pyo3(signature = (idx, reg_offset, bits, *, array_base=0, array_bias=0, array_nElems=1, array_shift=0, **tags))]
    #[expect(non_snake_case)]
    #[expect(clippy::too_many_arguments)]
    fn new(
        idx: Option<i64>,
        reg_offset: AilExpression,
        bits: u32,
        array_base: i64,
        array_bias: i64,
        array_nElems: i64,
        array_shift: u32,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_iregister(
            idx.unwrap_or(0),
            reg_offset,
            bits,
            array_base,
            array_bias,
            array_nElems,
            array_shift,
            tags,
        )?))
    }
}

expr_class! {
    Phi: Atom, via [Atom], kind Phi, matches [Phi];

    #[new]
    #[pyo3(signature = (idx, bits, src_and_vvars, **tags))]
    fn new(
        py: Python<'_>,
        idx: Option<i64>,
        bits: u32,
        src_and_vvars: Bound<'_, PyAny>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_phi(py, idx.unwrap_or(0), bits, src_and_vvars, tags)?))
    }
}

expr_class! {
    VirtualVariable: Atom, via [Atom], kind VirtualVariable, matches [VirtualVariable];

    #[new]
    #[pyo3(signature = (idx, varid, bits, category, oident=None, reg_vvars=None, **tags))]
    fn new(
        idx: Option<i64>,
        varid: i64,
        bits: u32,
        category: VirtualVariableCategory,
        oident: Option<Bound<'_, PyAny>>,
        reg_vvars: Option<Vec<AilExpression>>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_virtual_variable(
            idx.unwrap_or(0),
            varid,
            bits,
            category,
            oident,
            reg_vvars,
            tags,
        )?))
    }
}

// ---------------------------------------------------------------------------
// Ops
// ---------------------------------------------------------------------------

expr_class! {
    /// Abstract base of the op-shaped expressions.
    Op: Expression, via [],
    matches [UnaryOp, BinaryOp, Convert, Reinterpret, Let], subclass;
}

expr_class! {
    UnaryOp: Op, via [Op], kind UnaryOp, matches [UnaryOp];

    #[new]
    #[pyo3(signature = (idx, op, operand, bits=None, **tags))]
    fn new(
        idx: Option<i64>,
        op: AilUnaryOp,
        operand: AilExpression,
        bits: Option<u32>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_unary_op(idx.unwrap_or(0), op, operand, bits, tags)?))
    }
}

/// The result width of a binary operation whose ``bits`` was not given.
fn binop_default_bits(op: AilBinaryOp, operands: &[AilExpression; 2]) -> u32 {
    use AilBinaryOp::*;
    match op {
        CmpF => 32,
        CmpEQ | CmpNE | CmpLT | CmpGE | CmpLE | CmpGT | CmpEQF | CmpNEF | CmpLTF | CmpGEF
        | CmpLEF | CmpGTF | CmpUN | ExpCmpNE => 1,
        Carry | SCarry | SBorrow => 8,
        Concat => operands[0].bits + operands[1].bits,
        Mull => operands[0].bits * 2,
        _ => operands[0].bits,
    }
}

expr_class! {
    BinaryOp: Op, via [Op], kind BinaryOp, matches [BinaryOp];

    /// Maps each comparison to its negation. Analyses (notably ``negate``)
    /// consult this to flip comparison ops.
    #[classattr]
    #[expect(non_snake_case)]
    fn COMPARISON_NEGATION(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
        use AilBinaryOp::*;
        let d = PyDict::new(py);
        for (a, b) in [
            (CmpEQ, CmpNE),
            (CmpLT, CmpGE),
            (CmpLE, CmpGT),
            (CmpEQF, CmpNEF),
            (CmpLTF, CmpGEF),
            (CmpLEF, CmpGTF),
        ] {
            d.set_item(a, b)?;
            d.set_item(b, a)?;
        }
        Ok(d)
    }

    #[new]
    #[pyo3(signature = (
        idx, op, operands, signed=false, *,
        bits=None, rounding_mode=None, vector_count=None, vector_size=None, **tags
    ))]
    #[expect(clippy::too_many_arguments)]
    fn new(
        idx: Option<i64>,
        op: AilBinaryOp,
        operands: [AilExpression; 2],
        signed: bool,
        bits: Option<u32>,
        rounding_mode: Option<AilExpression>,
        vector_count: Option<i64>,
        vector_size: Option<i64>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let bits = bits.unwrap_or_else(|| binop_default_bits(op, &operands));
        Ok(Self::init(Expression::_new_binary_op(
            idx.unwrap_or(0),
            op,
            operands,
            signed,
            Some(bits),
            rounding_mode,
            vector_count,
            vector_size,
            tags,
        )?))
    }
}

expr_class! {
    Convert: Op, via [Op], kind Convert, matches [Convert];

    // Class-level sentinels: analyses test ``expr.from_type == Convert.TYPE_INT``.
    #[classattr]
    const TYPE_INT: ConvertType = ConvertType::TypeInt;
    #[classattr]
    const TYPE_FP: ConvertType = ConvertType::TypeFp;

    #[new]
    #[pyo3(signature = (
        idx, from_bits, to_bits, is_signed, operand,
        from_type=None, to_type=None, rounding_mode=None, vector_count=None, **tags
    ))]
    #[expect(clippy::too_many_arguments)]
    fn new(
        idx: Option<i64>,
        from_bits: u32,
        to_bits: u32,
        is_signed: bool,
        operand: AilExpression,
        from_type: Option<ConvertType>,
        to_type: Option<ConvertType>,
        rounding_mode: Option<AilExpression>,
        vector_count: Option<u32>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_convert(
            idx.unwrap_or(0),
            from_bits,
            to_bits,
            is_signed,
            operand,
            from_type,
            to_type,
            rounding_mode,
            vector_count,
            tags,
        )?))
    }
}

expr_class! {
    Reinterpret: Op, via [Op], kind Reinterpret, matches [Reinterpret];

    #[new]
    #[pyo3(signature = (idx, from_bits, from_type, to_bits, to_type, operand, **tags))]
    fn new(
        idx: Option<i64>,
        from_bits: u32,
        from_type: String,
        to_bits: u32,
        to_type: String,
        operand: AilExpression,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_reinterpret(
            idx.unwrap_or(0),
            from_bits,
            from_type,
            to_bits,
            to_type,
            operand,
            tags,
        )?))
    }
}

expr_class! {
    Let: Op, via [Op], kind Let, matches [Let];

    #[new]
    #[pyo3(signature = (idx, defs, src, **tags))]
    fn new(
        idx: Option<i64>,
        defs: Vec<AilStatement>,
        src: AilExpression,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_let(idx.unwrap_or(0), defs, src, tags)?))
    }
}

// ---------------------------------------------------------------------------
// Everything else
// ---------------------------------------------------------------------------

expr_class! {
    Load: Expression, via [], kind Load, matches [Load];

    #[new]
    #[pyo3(signature = (idx, addr, size, endness, *, guard=None, alt=None, **tags))]
    fn new(
        idx: Option<i64>,
        addr: AilExpression,
        size: i32,
        endness: String,
        guard: Option<AilExpression>,
        alt: Option<AilExpression>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_load(idx.unwrap_or(0), addr, size, endness, guard, alt, tags)?))
    }
}

expr_class! {
    ITE: Expression, via [], kind ITE, matches [ITE];

    #[new]
    #[pyo3(signature = (idx, cond, iftrue, iffalse, **tags))]
    fn new(
        idx: Option<i64>,
        cond: AilExpression,
        iftrue: AilExpression,
        iffalse: AilExpression,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_ite(idx.unwrap_or(0), cond, iftrue, iffalse, tags)?))
    }
}

expr_class! {
    Extract: Expression, via [], kind Extract, matches [Extract];

    #[new]
    #[pyo3(signature = (idx, bits, base, offset, endness, **tags))]
    fn new(
        idx: Option<i64>,
        bits: u32,
        base: AilExpression,
        offset: AilExpression,
        endness: String,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_extract(idx.unwrap_or(0), bits, base, offset, endness, tags)?))
    }
}

expr_class! {
    Insert: Expression, via [], kind Insert, matches [Insert];

    #[new]
    #[pyo3(signature = (idx, base, offset, value, endness, **tags))]
    fn new(
        idx: Option<i64>,
        base: AilExpression,
        offset: AilExpression,
        value: AilExpression,
        endness: String,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_insert(idx.unwrap_or(0), base, offset, value, endness, tags)?))
    }
}

expr_class! {
    StringLiteral: Expression, via [], kind StringLiteral, matches [StringLiteral];

    #[new]
    #[pyo3(signature = (idx, data, bits, **tags))]
    fn new(idx: Option<i64>, data: String, bits: u32, tags: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_string_literal(idx.unwrap_or(0), data, bits, tags)?))
    }
}

expr_class! {
    /// A named entity with no address, such as an intrinsic or a
    /// SimProcedure. It is the target of a call that does not go through an
    /// address: ``Call(idx, Symbol(None, "memcpy"), args)``.
    Symbol: Expression, via [], kind Symbol, matches [Symbol];

    #[new]
    #[pyo3(signature = (idx, name, **tags))]
    fn new(idx: Option<i64>, name: String, tags: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_symbol(idx.unwrap_or(0), name, tags)?))
    }
}

expr_class! {
    BasePointerOffset: Expression, via [], kind BasePointerOffset,
    matches [BasePointerOffset, StackBaseOffset], subclass;

    #[new]
    #[pyo3(signature = (idx, bits, base, offset, **tags))]
    fn new(
        idx: Option<i64>,
        bits: u8,
        base: String,
        offset: i64,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_base_pointer_offset(idx.unwrap_or(0), bits, base, offset, tags)?))
    }
}

expr_class! {
    StackBaseOffset: BasePointerOffset, via [BasePointerOffset], kind StackBaseOffset,
    matches [StackBaseOffset];

    #[new]
    #[pyo3(signature = (idx, bits, offset, **tags))]
    fn new(idx: Option<i64>, bits: u8, offset: i128, tags: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_stack_base_offset(idx.unwrap_or(0), bits, offset, tags)?))
    }
}

expr_class! {
    Call: Expression, via [], kind Call, matches [Call, Macro, FunctionLikeMacro], subclass;

    #[new]
    #[pyo3(signature = (idx, target, args=None, bits=None, arg_vvars=None, **tags))]
    fn new(
        idx: Option<i64>,
        target: AilExpression,
        args: Option<Vec<AilExpression>>,
        bits: Option<u32>,
        arg_vvars: Option<Vec<AilExpression>>,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_call(idx.unwrap_or(0), target, args, bits, arg_vvars, tags)?))
    }
}

expr_class! {
    Macro: Call, via [Call], kind Macro, matches [Macro, FunctionLikeMacro], subclass;

    #[new]
    #[pyo3(signature = (idx, name, delimiter=String::from("()"), **tags))]
    fn new(
        idx: Option<i64>,
        name: String,
        delimiter: String,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_macro(idx.unwrap_or(0), name, delimiter, tags)?))
    }
}

expr_class! {
    FunctionLikeMacro: Macro, via [Call, Macro], kind FunctionLikeMacro, matches [FunctionLikeMacro];

    #[new]
    #[pyo3(signature = (idx, name, args, bits=None, delimiter=String::from("()"), **tags))]
    fn new(
        idx: Option<i64>,
        name: String,
        args: Option<Vec<AilExpression>>,
        bits: Option<u32>,
        delimiter: String,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_function_like_macro(
            idx.unwrap_or(0),
            name,
            args,
            bits,
            delimiter,
            tags,
        )?))
    }
}

expr_class! {
    DirtyExpression: Expression, via [], kind DirtyExpression, matches [DirtyExpression];

    #[new]
    #[pyo3(signature = (idx, callee, operands, *, guard=None, mfx=None, maddr=None, msize=None, bits, **tags))]
    #[expect(clippy::too_many_arguments)]
    fn new(
        idx: Option<i64>,
        callee: String,
        operands: Vec<AilExpression>,
        guard: Option<AilExpression>,
        mfx: Option<String>,
        maddr: Option<AilExpression>,
        msize: Option<i64>,
        bits: u32,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_dirty_expression(
            idx.unwrap_or(0),
            callee,
            operands,
            guard,
            mfx,
            maddr,
            msize,
            bits,
            tags,
        )?))
    }
}

expr_class! {
    VEXCCallExpression: Expression, via [], kind VEXCCallExpression, matches [VEXCCallExpression];

    #[new]
    #[pyo3(signature = (idx, callee, operands, bits, **tags))]
    fn new(
        idx: Option<i64>,
        callee: String,
        operands: Vec<AilExpression>,
        bits: u32,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_vex_ccall_expression(idx.unwrap_or(0), callee, operands, bits, tags)?))
    }
}

expr_class! {
    MultiStatementExpression: Expression, via [], kind MultiStatementExpression,
    matches [MultiStatementExpression];

    #[new]
    #[pyo3(signature = (idx, stmts, expr, **tags))]
    fn new(
        idx: Option<i64>,
        stmts: Vec<AilStatement>,
        expr: AilExpression,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_multi_statement_expression(idx.unwrap_or(0), stmts, expr, tags)?))
    }
}

expr_class! {
    Struct: Expression, via [], kind Struct, matches [Struct];

    #[new]
    #[pyo3(signature = (idx, name, fields, field_offsets, bits, **tags))]
    fn new(
        idx: Option<i64>,
        name: String,
        fields: IndexMap<i64, AilExpression>,
        field_offsets: IndexMap<String, i64>,
        bits: u32,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_struct(idx.unwrap_or(0), name, fields, field_offsets, bits, tags)?))
    }
}

expr_class! {
    RustEnum: Expression, via [], kind RustEnum, matches [RustEnum];

    #[new]
    #[pyo3(signature = (idx, name, fields, bits, **tags))]
    fn new(
        idx: Option<i64>,
        name: String,
        fields: Vec<AilExpression>,
        bits: u32,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_rust_enum(idx.unwrap_or(0), name, fields, bits, tags)?))
    }
}

expr_class! {
    Array: Expression, via [], kind Array, matches [Array];

    #[new]
    #[pyo3(signature = (idx, elements, bits, **tags))]
    fn new(
        idx: Option<i64>,
        elements: Vec<AilExpression>,
        bits: u32,
        tags: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        Ok(Self::init(Expression::_new_array(idx.unwrap_or(0), elements, bits, tags)?))
    }
}

/// Register every expression class on the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Atom>()?;
    m.add_class::<Const>()?;
    m.add_class::<Tmp>()?;
    m.add_class::<Register>()?;
    m.add_class::<ComboRegister>()?;
    m.add_class::<IRegister>()?;
    m.add_class::<Phi>()?;
    m.add_class::<VirtualVariable>()?;
    m.add_class::<Op>()?;
    m.add_class::<UnaryOp>()?;
    m.add_class::<BinaryOp>()?;
    m.add_class::<Convert>()?;
    m.add_class::<Reinterpret>()?;
    m.add_class::<Let>()?;
    m.add_class::<Load>()?;
    m.add_class::<ITE>()?;
    m.add_class::<Extract>()?;
    m.add_class::<Insert>()?;
    m.add_class::<StringLiteral>()?;
    m.add_class::<Symbol>()?;
    m.add_class::<BasePointerOffset>()?;
    m.add_class::<StackBaseOffset>()?;
    m.add_class::<Call>()?;
    m.add_class::<Macro>()?;
    m.add_class::<FunctionLikeMacro>()?;
    m.add_class::<DirtyExpression>()?;
    m.add_class::<VEXCCallExpression>()?;
    m.add_class::<MultiStatementExpression>()?;
    m.add_class::<Struct>()?;
    m.add_class::<RustEnum>()?;
    m.add_class::<Array>()?;
    Ok(())
}
