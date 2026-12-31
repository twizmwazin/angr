//! Helpers for the value of a ``Const`` expression.
//!
//! A ``Const`` stores its value as a [`clarirs_num::BitVec`]: the raw bit
//! pattern of the constant. An integer constant is as wide as the expression
//! and holds the value in two's complement, so a negative Python ``int`` reads
//! back as its unsigned pattern. A float constant (``is_float`` on the
//! ``Const``) holds the IEEE 754 pattern: single precision for a 32-bit
//! constant, double precision for every other width.

use clarirs_num::BitVec;
use num_bigint::{BigInt, BigUint};
use pyo3::Borrowed;
use pyo3::IntoPyObjectExt;
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyFloat, PyInt};

/// The `bits`-wide two's-complement pattern of an integer.
pub fn int_bv(value: impl Into<BigInt>, bits: u32) -> BitVec {
    BitVec::from((value.into(), bits))
}

/// The IEEE 754 pattern of a float constant of `bits` bits.
pub fn float_bv(value: f64, bits: u32) -> BitVec {
    if bits == 32 {
        BitVec::from((u64::from((value as f32).to_bits()), 32))
    } else {
        BitVec::from((value.to_bits(), 64))
    }
}

/// The float that the pattern of a float constant encodes.
pub fn float_of(value: &BitVec) -> f64 {
    let raw = value.to_u64().unwrap_or(0);
    if value.len() == 32 {
        f64::from(f32::from_bits(raw as u32))
    } else {
        f64::from_bits(raw)
    }
}

/// Mirror of pyvex V128/V256 `_from_c`: each set bit `i` in `mask` becomes a
/// 0xFF byte at position `i`, read back as a little-endian unsigned int.
pub fn vex_vector_mask(mask: u64, nbytes: usize) -> BitVec {
    let mut bytes = vec![0u8; nbytes];
    for (i, b) in bytes.iter_mut().enumerate() {
        if (mask >> i) & 1 == 1 {
            *b = 0xFF;
        }
    }
    BitVec::from((BigUint::from_bytes_le(&bytes), nbytes as u32 * 8))
}

/// The pattern of a Python ``int``, ``bool`` or ``float`` as a constant of
/// `bits` bits, and whether it is a float.
pub fn extract(obj: Borrowed<'_, '_, PyAny>, bits: u32) -> PyResult<(BitVec, bool)> {
    // Accept Python booleans as int 0/1 -- callers (e.g.
    // ``condition_processor`` building ``Const(idx, True, 1)``) rely
    // on the implicit ``bool -> int`` coercion that Python itself
    // performs at the Python layer.
    if obj.is_instance_of::<PyBool>() {
        return Ok((
            BitVec::from((u64::from(obj.extract::<bool>()?), bits)),
            false,
        ));
    }
    if let Ok(f) = obj.cast::<PyFloat>() {
        return Ok((float_bv(f.value(), bits), true));
    }
    if obj.cast::<PyInt>().is_ok() {
        if let Ok(v) = obj.extract::<u64>() {
            return Ok((BitVec::from((v, bits)), false));
        }
        return Ok((int_bv(obj.extract::<BigInt>()?, bits), false));
    }
    Err(PyTypeError::new_err(format!(
        "Const value must be int or float, got {}",
        obj.get_type().name()?
    )))
}

/// The unsigned Python ``int`` of an integer constant.
pub fn int_to_py<'py>(py: Python<'py>, value: &BitVec) -> PyResult<Bound<'py, PyAny>> {
    match value.to_u64() {
        Some(v) => v.into_bound_py_any(py),
        None => value.to_biguint().into_bound_py_any(py),
    }
}

/// The Python ``int`` or ``float`` of a constant.
pub fn to_py<'py>(py: Python<'py>, value: &BitVec, is_float: bool) -> PyResult<Bound<'py, PyAny>> {
    if is_float {
        float_of(value).into_bound_py_any(py)
    } else {
        int_to_py(py, value)
    }
}

/// The unsigned value of an integer constant, when it fits.
pub fn to_i128(value: &BitVec) -> Option<i128> {
    match value.to_u64() {
        Some(v) => Some(v.into()),
        None => i128::try_from(value.to_biguint()).ok(),
    }
}
