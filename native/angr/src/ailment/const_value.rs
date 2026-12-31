//! ``ConstValue`` -- the Python-bridged value of a Const expression.
//!
//! Every concrete Expression variant lives behind a single
//! ``Expression`` pyclass with an inline ``ExprInner`` enum. The
//! ``ConstValue`` data type captures the int/float
//! distinction in a serde-friendly shape that the in-memory
//! ``ExprInner::Const`` arm stores and serializes directly.

use std::hash::{Hash, Hasher};

use num_bigint::BigInt;
use num_traits::ToPrimitive;
use pyo3::Borrowed;
use pyo3::IntoPyObjectExt;
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyFloat, PyInt};
use serde::{Deserialize, Serialize};

/// Value of a `Const`. Python's `int` is unbounded, so integers are always
/// kept as an arbitrary-precision [`num_bigint::BigInt`].
///
/// Serde representation: default external tagging. ``postcard`` is not
/// self-describing, so adjacently-tagged variants (``#[serde(tag, content)]``)
/// can't round-trip through it. ``num_bigint::BigInt`` (sign + ``u32`` digit
/// sequence) serializes natively.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum ConstValue {
    Int(BigInt),
    Float(f64),
}

impl<'py> FromPyObject<'_, 'py> for ConstValue {
    type Error = PyErr;

    fn extract(obj: Borrowed<'_, 'py, PyAny>) -> Result<Self, Self::Error> {
        // Accept Python booleans as int 0/1 -- callers (e.g.
        // ``condition_processor`` building ``Const(idx, True, 1)``) rely
        // on the implicit ``bool -> int`` coercion that Python itself
        // performs at the Python layer.
        if obj.is_instance_of::<pyo3::types::PyBool>() {
            let b: bool = obj.extract::<bool>()?;
            return Ok(Self::int(b as u8));
        }
        if let Ok(f) = obj.cast::<PyFloat>() {
            return Ok(Self::Float(f.value()));
        }
        if obj.cast::<PyInt>().is_ok() {
            // pyo3's ``num-bigint`` feature converts the unbounded Python
            // ``int`` directly.
            return Ok(Self::Int(obj.extract()?));
        }
        Err(PyTypeError::new_err(format!(
            "Const value must be int or float, got {}",
            obj.get_type().name()?
        )))
    }
}

impl<'py> IntoPyObject<'py> for &ConstValue {
    type Target = PyAny;
    type Output = Bound<'py, Self::Target>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        match self {
            ConstValue::Int(v) => v.into_bound_py_any(py),
            ConstValue::Float(f) => f.into_bound_py_any(py),
        }
    }
}

impl<'py> IntoPyObject<'py> for ConstValue {
    type Target = PyAny;
    type Output = Bound<'py, Self::Target>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        (&self).into_pyobject(py)
    }
}

impl From<BigInt> for ConstValue {
    fn from(big: BigInt) -> Self {
        Self::Int(big)
    }
}

impl ConstValue {
    /// An integer value.
    pub fn int(v: impl Into<BigInt>) -> Self {
        Self::Int(v.into())
    }

    /// The integer value, or `None` for a float.
    pub fn as_int(&self) -> Option<&BigInt> {
        match self {
            Self::Int(v) => Some(v),
            Self::Float(_) => None,
        }
    }

    /// The integer value when it fits in `i128`; `None` otherwise and for floats.
    pub fn to_i128(&self) -> Option<i128> {
        self.as_int()?.to_i128()
    }

    /// The integer value when it fits in `u64`; `None` otherwise and for floats.
    pub fn to_u64(&self) -> Option<u64> {
        self.as_int()?.to_u64()
    }

    /// Whether this is the integer `v`.
    pub fn is_int_value(&self, v: i128) -> bool {
        self.to_i128() == Some(v)
    }

    /// Mirror of pyvex V128/V256 `_from_c`: each set bit `i` in `mask` becomes a
    /// 0xFF byte at position `i`, read back as a little-endian unsigned int.
    pub fn from_vex_vector_mask(mask: u64, nbytes: usize) -> Self {
        let mut bytes = vec![0u8; nbytes];
        for (i, b) in bytes.iter_mut().enumerate() {
            if (mask >> i) & 1 == 1 {
                *b = 0xFF;
            }
        }
        BigInt::from_bytes_le(num_bigint::Sign::Plus, &bytes).into()
    }

    pub fn is_int(&self) -> bool {
        !matches!(self, Self::Float(_))
    }

    /// Bit `bits - 1` of the value's raw pattern (the Python `Const.sign_bit`);
    /// `false` for float constants and zero-width values.
    pub fn sign_bit(&self, bits: u32) -> bool {
        if bits == 0 {
            return false;
        }
        let top = (bits - 1) as u64;
        match self {
            Self::Int(v) => v.bit(top),
            Self::Float(_) => false,
        }
    }

    /// The two's-complement negation `(1 << bits) - value` of an integer value.
    ///
    /// # Panics
    /// On a float value.
    pub fn negated(&self, bits: u32) -> Self {
        match self {
            Self::Int(v) => Self::Int((BigInt::from(1) << bits) - v),
            Self::Float(_) => unreachable!("negating a float const"),
        }
    }

    pub fn fmt_value(&self) -> String {
        match self {
            // Values in the `i128` range render as their 128-bit two's-complement
            // pattern; ``{:#x}`` on a wider BigInt is sign-magnitude
            // (``-0x..`` / ``0x..``).
            Self::Int(v) => match v.to_i128() {
                Some(v) => format!("{v:#x}"),
                None => format!("{v:#x}"),
            },
            Self::Float(v) => format!("{}", v),
        }
    }
}

/// Not derived only because of the ``f64`` payload, which needs its bit
/// pattern canonicalized before hashing.
///
/// The relevant equality is **not** the derived ``PartialEq`` on this
/// enum but ``AilExpression::cmp_ail``'s ``const_values_eq``, which is
/// what backs ``Const.__eq__``. Two float values compare equal there
/// while having different bits:
///
/// * any two ``NaN``s -- ``const_values_eq`` deliberately treats
///   ``NaN == NaN`` (IEEE says otherwise), because fixed-point loops in
///   ``BlockSimplifier`` / ``DivSimplifier`` never converge without it;
/// * ``-0.0`` and ``+0.0`` -- IEEE itself calls these equal.
///
/// Hashing raw ``to_bits()`` therefore broke ``a == b => hash(a) ==
/// hash(b)`` for both, so each is folded to a single representative.
impl Hash for ConstValue {
    fn hash<H: Hasher>(&self, h: &mut H) {
        match self {
            Self::Int(v) => {
                0u8.hash(h);
                v.hash(h);
            }
            Self::Float(v) => {
                1u8.hash(h);
                let bits = if v.is_nan() {
                    f64::NAN.to_bits()
                } else if *v == 0.0 {
                    // Catches -0.0; +0.0 already hashes to this.
                    0f64.to_bits()
                } else {
                    v.to_bits()
                };
                bits.hash(h);
            }
        }
    }
}
