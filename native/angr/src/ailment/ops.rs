//! Operators of the `UnaryOp` and `BinaryOp` AIL expressions.
//!
//! Each enum is the complete set of operators the expression can carry, and
//! is exposed to Python as `UnaryOpKind` / `BinaryOpKind`. `expr.op` is a
//! member of one of them, and the expression constructors take a member.
//!
//! Integer and floating-point operations are distinct operators: the
//! floating-point one carries an `F` suffix (`Add` / `AddF`), ahead of the `V`
//! of a lane-wise vector operator (`AddV` / `AddFV`). Likewise, signed and
//! unsigned integer operations are distinct: the signed one carries an `S`
//! suffix (`CmpLT` / `CmpLTS`, `Div` / `DivS`), ahead of the `V` of a lane-wise
//! operator (`MaxV` / `MaxSV`). An operation whose result does not depend on
//! signedness (`Add`, `Mul`, `CmpEQ`, ...) has a single operator.
//!
//! The sets are the union of what the producers emit (the VEX converter, where
//! a name is the op's generic name plus a `V` suffix for lane-wise ops; the
//! p-code converter; the decompiler passes) and what the consumers dispatch on
//! (the light engine, the code generators, the condition processor).

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde::{Deserialize, Serialize};
use strum::{Display, EnumString, IntoStaticStr};

/// Operator of a `UnaryOp` expression.
#[pyclass(
    frozen,
    eq,
    hash,
    module = "angr.rustylib.ailment",
    name = "UnaryOpKind",
    from_py_object
)]
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Display,
    EnumString,
    IntoStaticStr,
)]
pub enum AilUnaryOp {
    // logic and integer arithmetic
    /// Logical negation of a 1-bit value.
    Not,
    /// Bitwise complement.
    BitwiseNeg,
    Neg,
    Abs,

    // floating-point arithmetic
    NegF,
    AbsF,

    // pointers
    /// Address of the operand.
    Reference,
    Dereference,

    // bit counting and tests
    Clz,
    ClzNat,
    Ctz,
    CtzNat,
    PopCount,
    /// All-ones if the operand (or the lane) is non-zero, else zero.
    CmpNEZ,

    // floating point
    Sqrt,
    RSqrtEst,
    RSqrtEstF,
    RoundF,
    Sin,
    Cos,
    Tan,
    Exp2,
    Log2,
    IsNaN,
    IsInf,
    IsFinite,
    IsNormal,
    SignBit,

    // vectors
    SqrtV,
    /// Replicate the operand into every lane.
    Dup,
    /// The most significant bit of every lane, packed into an integer.
    GetMSBs,
    MovMskPS,
    MovMskPD,
    /// `Iop_Reverse32sIn64_x2`.
    Reverse,
}

#[pymethods]
impl AilUnaryOp {
    /// The member with this name.
    #[staticmethod]
    fn from_name(name: &str) -> PyResult<Self> {
        name.parse()
            .map_err(|_| PyValueError::new_err(format!("unknown unary operator {name:?}")))
    }

    #[getter]
    fn name(&self) -> &'static str {
        self.into()
    }

    fn __str__(&self) -> &'static str {
        self.into()
    }

    fn __repr__(&self) -> String {
        format!("UnaryOpKind.{self}")
    }

    fn __reduce__<'py>(slf: &Bound<'py, Self>) -> PyResult<(Bound<'py, PyAny>, (&'static str,))> {
        let from_name = slf.as_any().get_type().getattr("from_name")?;
        Ok((from_name, (slf.get().into(),)))
    }
}

/// Operator of a `BinaryOp` expression.
#[pyclass(
    frozen,
    eq,
    hash,
    module = "angr.rustylib.ailment",
    name = "BinaryOpKind",
    from_py_object
)]
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Display,
    EnumString,
    IntoStaticStr,
)]
pub enum AilBinaryOp {
    // arithmetic
    Add,
    Sub,
    Mul,
    /// Widening multiplication: the result is twice as wide as the operands.
    Mull,
    MullS,
    Div,
    DivS,
    Mod,
    ModS,
    DivMod,
    Max,
    /// Saturating addition.
    QAdd,
    /// Saturating subtraction.
    QSub,

    // bitwise
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Concat,

    // logical
    LogicalAnd,
    LogicalOr,
    LogicalXor,

    // comparisons
    CmpEQ,
    CmpNE,
    CmpLT,
    CmpLE,
    CmpGT,
    CmpGE,
    CmpLTS,
    CmpLES,
    CmpGTS,
    CmpGES,
    /// PPC three-way compare.
    CmpORD,
    CmpORDS,
    /// VEX floating-point compare, yielding an `IRCmpFResult`.
    CmpF,
    CasCmpEQ,
    CasCmpNE,
    CasCmpLT,
    CasCmpLE,
    CasCmpGT,
    CasCmpGE,
    ExpCmpNE,

    // flags
    Carry,
    SCarry,
    SBorrow,

    // floating point
    AddF,
    SubF,
    MulF,
    DivF,
    MaxF,
    MinF,
    CmpEQF,
    CmpNEF,
    CmpLTF,
    CmpLEF,
    CmpGTF,
    CmpGEF,
    /// Unordered: at least one operand is a NaN.
    CmpUN,
    /// Round to an integral value: `(rounding mode, value)`.
    Round,
    Atan2,
    /// x87 `fprem`: `fmod`.
    PRem,
    /// x87 `fprem1`: IEEE `remainder`.
    PRem1,
    /// x87 `fscale`: `ldexp`.
    Scale,

    // vectors, lane-wise
    AddV,
    SubV,
    MulV,
    MullV,
    MullSV,
    MulHiV,
    MulHiSV,
    DivV,
    MaxV,
    MaxSV,
    MinV,
    MinSV,
    QAddV,
    QAddSV,
    QSubV,
    QSubSV,
    HAddV,
    HAddSV,
    HSubV,
    HSubSV,
    /// Shift every lane by the matching lane of the second operand.
    ShlV,
    ShrV,
    SarV,
    /// Shift every lane by the same scalar amount.
    ShlNV,
    ShrNV,
    SarNV,
    /// Rotate every lane by the same scalar amount.
    RolNV,
    RorNV,
    CmpEQV,
    CmpNEV,
    CmpLTV,
    CmpLEV,
    CmpGTV,
    CmpGEV,
    CmpLTSV,
    CmpLESV,
    CmpGTSV,
    CmpGESV,
    CmpUNV,

    // vectors, lane-wise floating point
    AddFV,
    SubFV,
    MulFV,
    DivFV,
    MaxFV,
    MinFV,
    CmpEQFV,
    CmpNEFV,
    CmpLTFV,
    CmpLEFV,
    CmpGTFV,
    CmpGEFV,

    // vectors, lane shuffling
    InterleaveLOV,
    InterleaveHIV,
    CatEvenLanesV,
    CatOddLanesV,
    PermV,
    PermOrZeroV,
    GetElemV,
    /// Saturating narrow of both operands' lanes, concatenated.
    QNarrowBinV,
    QNarrowBinSV,
    /// `Iop_SetV128lo32` / `Iop_SetV128lo64`.
    Set,
    /// `Iop_ExpandBitsToV128` and wider: one mask bit per lane, expanded to the lane.
    ExpandBitsTo,
    ExpandBitsToInt,
}

impl AilBinaryOp {
    /// The unsigned counterpart of each signed integer operator.
    const SIGNED: [(Self, Self); 21] = [
        (Self::MullS, Self::Mull),
        (Self::DivS, Self::Div),
        (Self::ModS, Self::Mod),
        (Self::CmpLTS, Self::CmpLT),
        (Self::CmpLES, Self::CmpLE),
        (Self::CmpGTS, Self::CmpGT),
        (Self::CmpGES, Self::CmpGE),
        (Self::CmpORDS, Self::CmpORD),
        (Self::MullSV, Self::MullV),
        (Self::MulHiSV, Self::MulHiV),
        (Self::MaxSV, Self::MaxV),
        (Self::MinSV, Self::MinV),
        (Self::QAddSV, Self::QAddV),
        (Self::QSubSV, Self::QSubV),
        (Self::HAddSV, Self::HAddV),
        (Self::HSubSV, Self::HSubV),
        (Self::CmpLTSV, Self::CmpLTV),
        (Self::CmpLESV, Self::CmpLEV),
        (Self::CmpGTSV, Self::CmpGTV),
        (Self::CmpGESV, Self::CmpGEV),
        (Self::QNarrowBinSV, Self::QNarrowBinV),
    ];

    /// Whether this is a signed integer operator.
    pub fn is_signed(self) -> bool {
        Self::SIGNED.iter().any(|(s, _)| *s == self)
    }

    /// The unsigned counterpart of a signed integer operator, or the operator
    /// itself.
    pub fn unsigned(self) -> Self {
        Self::SIGNED
            .iter()
            .find(|(s, _)| *s == self)
            .map_or(self, |(_, u)| *u)
    }

    /// The signed counterpart of an integer operator that has one.
    pub fn signed(self) -> Option<Self> {
        Self::SIGNED
            .iter()
            .find(|(_, u)| *u == self)
            .map(|(s, _)| *s)
    }
}

#[pymethods]
impl AilBinaryOp {
    /// The member with this name.
    #[staticmethod]
    fn from_name(name: &str) -> PyResult<Self> {
        name.parse()
            .map_err(|_| PyValueError::new_err(format!("unknown binary operator {name:?}")))
    }

    #[getter]
    fn name(&self) -> &'static str {
        self.into()
    }

    fn __str__(&self) -> &'static str {
        self.into()
    }

    fn __repr__(&self) -> String {
        format!("BinaryOpKind.{self}")
    }

    fn __reduce__<'py>(slf: &Bound<'py, Self>) -> PyResult<(Bound<'py, PyAny>, (&'static str,))> {
        let from_name = slf.as_any().get_type().getattr("from_name")?;
        Ok((from_name, (slf.get().into(),)))
    }
}
