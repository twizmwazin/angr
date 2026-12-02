use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::ops::Neg;

use super::{BitVec, BitVecError};
use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{One, Zero};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FSort {
    pub exponent: u32,
    pub mantissa: u32,
}

pub const F32_SORT: FSort = FSort {
    exponent: 8,
    mantissa: 23,
};
pub const F64_SORT: FSort = FSort {
    exponent: 11,
    mantissa: 52,
};

impl FSort {
    pub fn new(exponent: u32, mantissa: u32) -> Self {
        Self { exponent, mantissa }
    }

    pub fn size(&self) -> u32 {
        self.exponent + self.mantissa + 1
    }

    pub fn f32() -> Self {
        F32_SORT
    }

    pub fn f64() -> Self {
        F64_SORT
    }

    /// The exponent bias.
    fn bias(&self) -> i64 {
        (1i64 << (self.exponent - 1)) - 1
    }

    /// The biased exponent of NaN and the infinities: all ones.
    fn max_biased(&self) -> u64 {
        (1u64 << self.exponent) - 1
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum FPRM {
    #[default]
    NearestTiesToEven,
    TowardPositive,
    TowardNegative,
    TowardZero,
    NearestTiesToAway,
}

/// A floating-point number that can be either f32 or f64.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub enum Float {
    F32(f32),
    F64(f64),
}

/// Equality is by sort and bit pattern, consistent with [`Hash`]: a NaN
/// equals a NaN of the same bits, and +0 and -0 differ. This is identity of
/// the constant, not IEEE equality; see [`Float::eq_ieee_754`] for that.
impl PartialEq for Float {
    fn eq(&self, other: &Self) -> bool {
        self.fsort() == other.fsort() && self.to_ieee_bits() == other.to_ieee_bits()
    }
}

impl Eq for Float {}

impl std::hash::Hash for Float {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.fsort().hash(state);
        self.to_ieee_bits().hash(state);
    }
}

/// What a [`Float`] denotes. A finite value is `±mag * 2^exp`.
enum Class {
    Nan,
    Inf(bool),
    Finite(bool, BigUint, i64),
}
use Class::{Finite, Inf, Nan};

impl Float {
    // The format-specific part: the sort, and the conversion to and from
    // IEEE 754 bits. Everything after these four works on the sign, exponent
    // and mantissa they give, so a new format only needs adding here.

    pub fn fsort(&self) -> FSort {
        match self {
            Float::F32(_) => F32_SORT,
            Float::F64(_) => F64_SORT,
        }
    }

    /// Returns the IEEE 754 bit representation of this float as a [`BitVec`]
    /// whose width matches the float's sort (32 bits for f32, 64 bits for f64).
    pub fn to_ieee_bits(&self) -> BitVec {
        match self {
            Float::F32(f) => BitVec::from((u64::from(f.to_bits()), 32)),
            Float::F64(f) => BitVec::from((f.to_bits(), 64)),
        }
    }

    /// Reinterprets `bits` as an IEEE 754 float of the format `fsort`. A
    /// format with no representation, or a width other than `fsort.size()`,
    /// returns [`BitVecError::ConversionError`].
    pub fn from_ieee_bits(bits: &BitVec, fsort: FSort) -> Result<Self, BitVecError> {
        if bits.len() != fsort.size() {
            return Err(BitVecError::ConversionError);
        }
        let value = bits.to_u64().ok_or(BitVecError::ConversionError);
        match fsort {
            F32_SORT => Ok(Float::F32(f32::from_bits(value? as u32))),
            F64_SORT => Ok(Float::F64(f64::from_bits(value?))),
            _ => Err(BitVecError::ConversionError),
        }
    }

    /// Reinterprets the bits of `bits` as an IEEE 754 float. The width of the
    /// bitvector selects the format: 32 bits yields an f32 and 64 bits an f64.
    /// Any other width returns [`BitVecError::ConversionError`].
    pub fn try_from_ieee_bits(bits: &BitVec) -> Result<Self, BitVecError> {
        let fsort = match bits.len() {
            32 => F32_SORT,
            64 => F64_SORT,
            _ => return Err(BitVecError::ConversionError),
        };
        Self::from_ieee_bits(bits, fsort)
    }

    // Format-generic from here on.

    pub fn new(sign: bool, exponent: BitVec, mantissa: BitVec) -> Result<Self, BitVecError> {
        let fsort = FSort::new(exponent.len(), mantissa.len());
        let bits = BitVec::from((u64::from(sign), 1))
            .concat(&exponent)?
            .concat(&mantissa)?;
        Self::from_ieee_bits(&bits, fsort)
    }

    fn nan(fsort: FSort) -> Result<Self, BitVecError> {
        let quiet = BigUint::one() << (fsort.mantissa - 1);
        Self::new(
            false,
            BitVec::ones(fsort.exponent),
            BitVec::from((quiet, fsort.mantissa)),
        )
    }

    fn infinity(fsort: FSort, sign: bool) -> Result<Self, BitVecError> {
        Self::new(
            sign,
            BitVec::ones(fsort.exponent),
            BitVec::zeros(fsort.mantissa),
        )
    }

    fn zero(fsort: FSort, sign: bool) -> Result<Self, BitVecError> {
        Self::new(
            sign,
            BitVec::zeros(fsort.exponent),
            BitVec::zeros(fsort.mantissa),
        )
    }

    pub fn sign(&self) -> bool {
        self.to_ieee_bits().sign()
    }

    pub fn exponent(&self) -> BitVec {
        let fsort = self.fsort();
        self.to_ieee_bits()
            .extract(fsort.mantissa, fsort.size() - 2)
            .expect("the exponent field lies within the float")
    }

    pub fn mantissa(&self) -> BitVec {
        self.to_ieee_bits()
            .extract(0, self.fsort().mantissa - 1)
            .expect("the mantissa field lies within the float")
    }

    /// The value by its sign, exponent and mantissa.
    fn class(&self) -> Class {
        let fsort = self.fsort();
        let sign = self.sign();
        let biased = self.exponent().to_u64().expect("the exponent fits a u64");
        let mantissa = self.mantissa().to_biguint();
        let lowest = 1 - fsort.bias() - i64::from(fsort.mantissa);
        if biased == fsort.max_biased() {
            if mantissa.is_zero() { Inf(sign) } else { Nan }
        } else if biased == 0 {
            Finite(sign, mantissa, lowest)
        } else {
            let hidden = BigUint::one() << fsort.mantissa;
            Finite(sign, mantissa | hidden, lowest + biased as i64 - 1)
        }
    }

    pub fn is_zero(&self) -> bool {
        matches!(self.class(), Finite(_, mag, _) if mag.is_zero())
    }

    pub fn is_subnormal(&self) -> bool {
        self.exponent().is_zero() && !self.mantissa().is_zero()
    }

    /// An error unless `operand` is in this value's format.
    fn check_sort(&self, operand: &Self) -> Result<(), BitVecError> {
        if self.fsort() == operand.fsort() {
            Ok(())
        } else {
            Err(BitVecError::MismatchedLengths {
                left: self.fsort().size(),
                right: operand.fsort().size(),
            })
        }
    }

    /// `self + other`, rounded by `rm`.
    pub fn add_rm(&self, other: &Self, rm: FPRM) -> Result<Self, BitVecError> {
        self.check_sort(other)?;
        let fsort = self.fsort();
        match (self.class(), other.class()) {
            (Nan, _) | (_, Nan) => Self::nan(fsort),
            (Inf(a), Inf(b)) if a != b => Self::nan(fsort),
            (Inf(sign), _) | (_, Inf(sign)) => Self::infinity(fsort, sign),
            (Finite(xn, xm, xe), Finite(yn, ym, ye)) => {
                round_sum((xn, xm, xe), (yn, ym, ye), fsort, rm)
            }
        }
    }

    /// `self - other`, rounded by `rm`.
    pub fn sub_rm(&self, other: &Self, rm: FPRM) -> Result<Self, BitVecError> {
        self.add_rm(&-*other, rm)
    }

    /// `self * other`, rounded by `rm`.
    pub fn mul_rm(&self, other: &Self, rm: FPRM) -> Result<Self, BitVecError> {
        self.check_sort(other)?;
        let fsort = self.fsort();
        match (self.class(), other.class()) {
            (Nan, _) | (_, Nan) => Self::nan(fsort),
            (Inf(_), Finite(_, m, _)) | (Finite(_, m, _), Inf(_)) if m.is_zero() => {
                Self::nan(fsort)
            }
            (Inf(a), Inf(b) | Finite(b, ..)) | (Finite(a, ..), Inf(b)) => {
                Self::infinity(fsort, a != b)
            }
            (Finite(xn, xm, xe), Finite(yn, ym, ye)) => {
                round_exact(xn != yn, xm * ym, xe + ye, false, fsort, rm)
            }
        }
    }

    /// `self / other`, rounded by `rm`.
    pub fn div_rm(&self, other: &Self, rm: FPRM) -> Result<Self, BitVecError> {
        self.check_sort(other)?;
        let fsort = self.fsort();
        match (self.class(), other.class()) {
            (Nan, _) | (_, Nan) | (Inf(_), Inf(_)) => Self::nan(fsort),
            (Inf(a), Finite(b, ..)) => Self::infinity(fsort, a != b),
            (Finite(a, ..), Inf(b)) => Self::zero(fsort, a != b),
            (Finite(_, xm, _), Finite(_, ym, _)) if xm.is_zero() && ym.is_zero() => {
                Self::nan(fsort)
            }
            (Finite(xn, ..), Finite(yn, ym, _)) if ym.is_zero() => Self::infinity(fsort, xn != yn),
            (Finite(xn, xm, xe), Finite(yn, ym, ye)) => {
                // Enough quotient bits for the significand plus a rounding bit
                let k = i64::from(fsort.mantissa) + 3 + ym.bits() as i64 - xm.bits() as i64;
                let k = k.max(0);
                let num = xm << k as u64;
                let (quot, rem) = (&num / &ym, &num % &ym);
                round_exact(xn != yn, quot, xe - ye - k, !rem.is_zero(), fsort, rm)
            }
        }
    }

    /// The value converted to the format `fsort`, rounded by `rm`. A NaN
    /// becomes the quiet NaN of `fsort`.
    pub fn to_fsort(&self, fsort: FSort, rm: FPRM) -> Result<Self, BitVecError> {
        if self.fsort() == fsort {
            return Ok(*self);
        }
        match self.class() {
            Nan => Self::nan(fsort),
            Inf(sign) => Self::infinity(fsort, sign),
            Finite(neg, mag, exp) => round_exact(neg, mag, exp, false, fsort, rm),
        }
    }

    /// SMT-LIB `=` on floats, as Z3 decides it: every NaN is the one NaN
    /// value, and +0 and -0 are distinct values. Comparing floats of
    /// different sorts is an error.
    pub fn eq_smtlib(&self, other: &Self) -> Result<bool, BitVecError> {
        self.check_sort(other)?;
        Ok((self.is_nan() && other.is_nan()) || self == other)
    }

    /// The IEEE 754 ordering of two floats of one sort; `None` if either is
    /// a NaN. Operands of different sorts are an error.
    fn partial_cmp_ieee_754(&self, other: &Self) -> Result<Option<Ordering>, BitVecError> {
        self.check_sort(other)?;
        let side = |neg| {
            if neg {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        };
        let signed = |neg, mag: BigUint, shift: i64| {
            let sign = if neg { Sign::Minus } else { Sign::Plus };
            BigInt::from_biguint(sign, mag << shift as u64)
        };
        Ok(match (self.class(), other.class()) {
            (Nan, _) | (_, Nan) => None,
            (Inf(a), Inf(b)) => Some(b.cmp(&a)),
            (Inf(a), _) => Some(side(a)),
            (_, Inf(b)) => Some(side(b).reverse()),
            (Finite(xn, xm, xe), Finite(yn, ym, ye)) => {
                let e = xe.min(ye);
                Some(signed(xn, xm, xe - e).cmp(&signed(yn, ym, ye - e)))
            }
        })
    }

    /// IEEE 754 equality, as SMT-LIB `fp.eq`: NaN equals nothing, and +0
    /// equals -0.
    pub fn eq_ieee_754(&self, other: &Self) -> Result<bool, BitVecError> {
        Ok(self.partial_cmp_ieee_754(other)? == Some(Ordering::Equal))
    }

    pub fn lt(&self, other: &Self) -> Result<bool, BitVecError> {
        Ok(self.partial_cmp_ieee_754(other)? == Some(Ordering::Less))
    }

    pub fn leq(&self, other: &Self) -> Result<bool, BitVecError> {
        Ok(matches!(
            self.partial_cmp_ieee_754(other)?,
            Some(Ordering::Less | Ordering::Equal)
        ))
    }

    pub fn gt(&self, other: &Self) -> Result<bool, BitVecError> {
        Ok(matches!(
            self.partial_cmp_ieee_754(other)?,
            Some(Ordering::Greater)
        ))
    }

    pub fn geq(&self, other: &Self) -> Result<bool, BitVecError> {
        Ok(matches!(
            self.partial_cmp_ieee_754(other)?,
            Some(Ordering::Greater | Ordering::Equal)
        ))
    }

    pub fn is_nan(&self) -> bool {
        matches!(self.class(), Nan)
    }

    pub fn is_infinity(&self) -> bool {
        matches!(self.class(), Inf(_))
    }

    /// The value truncated toward zero, which must not be negative.
    pub fn to_unsigned_biguint(&self) -> Result<BigUint, BitVecError> {
        self.to_unsigned_biguint_rm(FPRM::TowardZero)
    }

    /// The value truncated toward zero.
    pub fn to_signed_bigint(&self) -> Result<BigInt, BitVecError> {
        self.to_signed_bigint_rm(FPRM::TowardZero)
    }

    /// The value rounded to an integer by `rm`, as `fp.to_ubv` / `fp.to_sbv`
    /// round before converting, by its sign and magnitude; `None` for NaN and
    /// the infinities.
    fn round_integral(&self, rm: FPRM) -> Option<(bool, BigUint)> {
        let Finite(neg, mag, exp) = self.class() else {
            return None;
        };
        if exp >= 0 {
            return Some((neg, mag << exp as u64));
        }
        let (mut keep, half, rest) = Float::shift_with_grs(mag, (-exp) as u64);
        if rounds_up(rm, neg, half, rest, keep.bit(0)) {
            keep += 1u32;
        }
        Some((neg, keep))
    }

    /// The value rounded to an integer by `rm`, exactly and at any width.
    /// NaN and infinities have no integer value and are an error.
    pub fn to_signed_bigint_rm(&self, rm: FPRM) -> Result<BigInt, BitVecError> {
        let (neg, mag) = self
            .round_integral(rm)
            .ok_or(BitVecError::ConversionError)?;
        let sign = if neg { Sign::Minus } else { Sign::Plus };
        Ok(BigInt::from_biguint(sign, mag))
    }

    /// As [`Self::to_signed_bigint_rm`], for a non-negative result; a value
    /// that rounds below zero is an error.
    pub fn to_unsigned_biguint_rm(&self, rm: FPRM) -> Result<BigUint, BitVecError> {
        match self.round_integral(rm) {
            Some((neg, mag)) if !neg || mag.is_zero() => Ok(mag),
            _ => Err(BitVecError::ConversionError),
        }
    }

    /// The value as a host `f32`, rounded to nearest if its format is wider.
    pub fn to_f32(&self) -> Option<f32> {
        let narrowed = self.to_fsort(F32_SORT, FPRM::NearestTiesToEven).ok()?;
        Some(f32::from_bits(narrowed.to_ieee_bits().to_u64()? as u32))
    }

    /// The value as a host `f64`, rounded to nearest if its format is wider.
    pub fn to_f64(&self) -> Option<f64> {
        let narrowed = self.to_fsort(F64_SORT, FPRM::NearestTiesToEven).ok()?;
        Some(f64::from_bits(narrowed.to_ieee_bits().to_u64()?))
    }

    pub fn convert_to_format(&self, fsort: FSort, fprm: FPRM) -> Result<Self, BitVecError> {
        self.to_fsort(fsort, fprm)
    }

    pub fn from_bigint_with_rounding(
        value: &BigInt,
        fsort: FSort,
        fprm: FPRM,
    ) -> Result<Self, BitVecError> {
        let neg = value.sign() == Sign::Minus;
        let mag = value.magnitude().clone();
        round_exact(neg, mag, 0, false, fsort, fprm)
    }

    pub fn from_biguint_with_rounding(
        value: &BigUint,
        fsort: FSort,
        fprm: FPRM,
    ) -> Result<Self, BitVecError> {
        Float::from_bigint_with_rounding(&BigInt::from(value.clone()), fsort, fprm)
    }

    /// `value >> shift`, with the guard bit (the highest bit shifted out) and
    /// the sticky bit (whether any bit below the guard bit was set).
    pub fn shift_with_grs(value: BigUint, shift: u64) -> (BigUint, bool, bool) {
        if shift == 0 {
            return (value, false, false);
        }
        let guard = value.bit(shift - 1);
        let sticky = value.trailing_zeros().is_some_and(|tz| tz < shift - 1);
        (value >> shift, guard, sticky)
    }

    /// The square root, rounded by `rm`.
    pub fn sqrt(&self, rm: FPRM) -> Self {
        let fsort = self.fsort();
        let (xm, xe) = match self.class() {
            // The root of a zero is that zero, and of +infinity is +infinity
            Finite(_, m, _) if m.is_zero() => return *self,
            Inf(false) => return *self,
            Finite(false, m, e) => (m, e),
            _ => return Self::nan(fsort).expect("a float's own format is representable"),
        };
        // An even exponent, and enough bits for the significand plus a rounding bit
        let want = 2 * (i64::from(fsort.mantissa) + 3);
        let mut k = (want - xm.bits() as i64).max(0);
        if (xe - k) % 2 != 0 {
            k += 1;
        }
        let n = xm << k as u64;
        let r = n.sqrt();
        let sticky = &r * &r != n;
        round_exact(false, r, (xe - k) / 2, sticky, fsort, rm)
            .expect("a float's own format is representable")
    }

    pub fn abs(&self) -> Self {
        if self.sign() { -*self } else { *self }
    }

    /// The value rounded to an integral value by `rm`, in the same format.
    /// Zeros keep their sign, and NaN and infinities are returned unchanged.
    pub fn round_to_integral(&self, rm: FPRM) -> Self {
        match self.round_integral(rm) {
            // An integer no wider than the significand, so this is exact
            Some((neg, mag)) => round_exact(neg, mag, 0, false, self.fsort(), rm)
                .expect("a float's own format is representable"),
            None => *self,
        }
    }

    /// `self * b + c` rounded once by `rm`.
    pub fn mul_add(&self, b: &Self, c: &Self, rm: FPRM) -> Result<Self, BitVecError> {
        self.check_sort(b)?;
        self.check_sort(c)?;
        let fsort = self.fsort();
        let product = match (self.class(), b.class()) {
            (Nan, _) | (_, Nan) => return Self::nan(fsort),
            (Inf(_), Finite(_, m, _)) | (Finite(_, m, _), Inf(_)) if m.is_zero() => {
                return Self::nan(fsort);
            }
            (Inf(x), Inf(y) | Finite(y, ..)) | (Finite(x, ..), Inf(y)) => Inf(x != y),
            (Finite(xn, xm, xe), Finite(yn, ym, ye)) => Finite(xn != yn, xm * ym, xe + ye),
        };
        match (product, c.class()) {
            (Nan, _) | (_, Nan) => Self::nan(fsort),
            (Inf(p), Inf(z)) if p != z => Self::nan(fsort),
            (Inf(sign), _) | (_, Inf(sign)) => Self::infinity(fsort, sign),
            (Finite(pn, pm, pe), Finite(zn, zm, ze)) => {
                round_sum((pn, pm, pe), (zn, zm, ze), fsort, rm)
            }
        }
    }

    /// `fp.min`: a NaN operand yields the other one. SMT-LIB leaves a
    /// `+0`/`-0` pair unspecified; this orders `-0` below `+0`, as IEEE
    /// 754-2019 `minimum` does.
    pub fn min(&self, other: &Self) -> Result<Self, BitVecError> {
        self.min_max(other, false)
    }

    /// `fp.max`, with the same NaN and signed-zero rules as [`Float::min`].
    pub fn max(&self, other: &Self) -> Result<Self, BitVecError> {
        self.min_max(other, true)
    }

    fn min_max(&self, other: &Self, max: bool) -> Result<Self, BitVecError> {
        self.check_sort(other)?;
        if self.is_nan() {
            return Ok(*other);
        }
        if other.is_nan() {
            return Ok(*self);
        }
        let less = if self.is_zero() && other.is_zero() {
            self.sign() && !other.sign()
        } else {
            self.lt(other)?
        };
        Ok(if less != max { *self } else { *other })
    }
}

/// Negation flips the sign, of a NaN too.
impl Neg for Float {
    type Output = Float;

    fn neg(self) -> Self::Output {
        Self::new(!self.sign(), self.exponent(), self.mantissa())
            .expect("a float's own format is representable")
    }
}

impl From<f32> for Float {
    fn from(value: f32) -> Self {
        Float::F32(value)
    }
}

impl From<f64> for Float {
    fn from(value: f64) -> Self {
        Float::F64(value)
    }
}

pub fn decompose_f32(value: f32) -> (u8, u8, u32) {
    let bits: u32 = value.to_bits();
    let sign: u8 = (bits >> 31) as u8;
    let exponent: u8 = ((bits >> 23) & 0xFF) as u8;
    let mantissa: u32 = bits & 0x7FFFFF;

    (sign, exponent, mantissa)
}

pub fn recompose_f32(sign: u8, exponent: u8, mantissa: u32) -> f32 {
    let sign_bit: u32 = (sign as u32) << 31;
    let exponent_bits: u32 = ((exponent as u32) & 0xFF) << 23;
    let mantissa_bits: u32 = mantissa & 0x7FFFFF;
    let bits: u32 = sign_bit | exponent_bits | mantissa_bits;

    f32::from_bits(bits)
}

pub fn decompose_f64(value: f64) -> (u8, u16, u64) {
    let bits: u64 = value.to_bits();
    let sign: u8 = (bits >> 63) as u8;
    let exponent: u16 = ((bits >> 52) & 0x7FF) as u16;
    let mantissa: u64 = bits & 0xFFFFFFFFFFFFF;

    (sign, exponent, mantissa)
}

pub fn recompose_f64(sign: u8, exponent: u16, mantissa: u64) -> f64 {
    let sign_bit: u64 = (sign as u64) << 63;
    let exponent_bits: u64 = ((exponent as u64) & 0x7FF) << 52;
    let mantissa_bits: u64 = mantissa & 0xFFFFFFFFFFFFF;
    let bits: u64 = sign_bit | exponent_bits | mantissa_bits;

    f64::from_bits(bits)
}

pub fn decompose_f64_big_endian(value: f64) -> (u8, u16, u64) {
    let bits: u64 = value.to_bits().to_be();
    let sign: u8 = (bits >> 63) as u8;
    let exponent: u16 = ((bits >> 52) & 0x7FF) as u16;
    let mantissa: u64 = bits & 0xFFFFFFFFFFFFF;

    (sign, exponent, mantissa)
}

pub fn recompose_f64_big_endian(sign: u8, exponent: u16, mantissa: u64) -> f64 {
    let sign_bit: u64 = (sign as u64) << 63;
    let exponent_bits: u64 = ((exponent as u64) & 0x7FF) << 52;
    let mantissa_bits: u64 = mantissa & 0xFFFFFFFFFFFFF;
    let bits: u64 = sign_bit | exponent_bits | mantissa_bits;

    f64::from_bits(bits.to_be())
}

// Each operation computes its exact result as `±mag * 2^exp` and rounds it once.

/// Whether a magnitude whose dropped bits are `half` (the highest) and `rest`
/// (any below it) rounds away from zero. `odd` is the lowest bit kept.
fn rounds_up(rm: FPRM, neg: bool, half: bool, rest: bool, odd: bool) -> bool {
    match rm {
        FPRM::NearestTiesToEven => half && (rest || odd),
        FPRM::NearestTiesToAway => half,
        FPRM::TowardPositive => !neg && (half || rest),
        FPRM::TowardNegative => neg && (half || rest),
        FPRM::TowardZero => false,
    }
}

/// `±mag * 2^exp`, with `sticky` set if nonzero bits below `mag` were
/// dropped, rounded to `fsort` by `rm`.
fn round_exact(
    neg: bool,
    mag: BigUint,
    exp: i64,
    sticky: bool,
    fsort: FSort,
    rm: FPRM,
) -> Result<Float, BitVecError> {
    let p = i64::from(fsort.mantissa) + 1;
    let bias = fsort.bias();
    let emin = 1 - bias;
    let max_finite = fsort.max_biased() - 1;
    let frac_bits = u64::from(fsort.mantissa);
    if mag.is_zero() {
        return Float::zero(fsort, neg);
    }

    // The exponent of the lowest bit kept, clamped for subnormals
    let top = exp + mag.bits() as i64 - 1;
    let mut q = (top - (p - 1)).max(emin - (p - 1));
    let (mut keep, half, rest) = if q > exp {
        let (keep, half, rest) = Float::shift_with_grs(mag, (q - exp) as u64);
        (keep, half, rest || sticky)
    } else {
        (mag << (exp - q) as u64, false, sticky)
    };
    if rounds_up(rm, neg, half, rest, keep.bit(0)) {
        keep += 1u32;
        if keep.bits() as i64 > p {
            keep >>= 1;
            q += 1;
        }
    }

    let (biased, frac) = if keep.bit(frac_bits) {
        (q + (p - 1) + bias, keep - (BigUint::one() << frac_bits))
    } else {
        (0, keep)
    };
    if biased > max_finite as i64 {
        let to_inf = match rm {
            FPRM::NearestTiesToEven | FPRM::NearestTiesToAway => true,
            FPRM::TowardPositive => !neg,
            FPRM::TowardNegative => neg,
            FPRM::TowardZero => false,
        };
        return if to_inf {
            Float::infinity(fsort, neg)
        } else {
            Float::new(
                neg,
                BitVec::from((max_finite, fsort.exponent)),
                BitVec::ones(fsort.mantissa),
            )
        };
    }
    Float::new(
        neg,
        BitVec::from((biased as u64, fsort.exponent)),
        BitVec::from((frac, fsort.mantissa)),
    )
}

/// `x + y` rounded once. An exact zero sum is `-0` when both terms are `-0`,
/// and otherwise only toward negative. Shared by `add_rm` and `mul_add`, whose
/// exact product has no `Float` form.
fn round_sum(
    (xn, xm, xe): (bool, BigUint, i64),
    (yn, ym, ye): (bool, BigUint, i64),
    fsort: FSort,
    rm: FPRM,
) -> Result<Float, BitVecError> {
    let zero_neg = if xm.is_zero() && ym.is_zero() && xn == yn {
        xn
    } else {
        rm == FPRM::TowardNegative
    };
    let e = xe.min(ye);
    let xm = xm << (xe - e) as u64;
    let ym = ym << (ye - e) as u64;
    let (neg, mag) = if xn == yn {
        (xn, xm + ym)
    } else if xm >= ym {
        (xn, xm - ym)
    } else {
        (yn, ym - xm)
    };
    let neg = if mag.is_zero() { zero_neg } else { neg };
    round_exact(neg, mag, e, false, fsort, rm)
}

#[cfg(test)]
mod tests {
    #[test]
    fn mul_add_f32_rounds_once() {
        // (1 + 2^-12)^2 = 1 + 2^-11 + 2^-24 is exactly halfway between two
        // f32s, so the sign of a tiny addend decides the rounding. Rounding
        // the sum to f64 first would lose it and tie to even.
        let a = Float::F32(1.0 + 2f32.powi(-12));
        let tiny = Float::F32(2f32.powi(-100));
        let up = 1.0 + 2f32.powi(-11) + 2f32.powi(-23);
        let down = 1.0 + 2f32.powi(-11);
        let rne = FPRM::NearestTiesToEven;
        assert_eq!(a.mul_add(&a, &tiny, rne), Ok(Float::F32(up)));
        assert_eq!(a.mul_add(&a, &-tiny, rne), Ok(Float::F32(down)));

        let x = Float::F64(0.1);
        assert_eq!(
            x.mul_add(&Float::F64(10.0), &Float::F64(-1.0), rne),
            Ok(Float::F64(0.1f64.mul_add(10.0, -1.0)))
        );
    }

    #[test]
    fn round_to_integral_keeps_format_and_sign() {
        let f = Float::F32(2.5);
        assert_eq!(
            f.round_to_integral(FPRM::NearestTiesToEven),
            Float::F32(2.0)
        );
        assert_eq!(
            f.round_to_integral(FPRM::NearestTiesToAway),
            Float::F32(3.0)
        );
        assert_eq!(f.round_to_integral(FPRM::TowardNegative), Float::F32(2.0));
        let neg = Float::F64(-0.4).round_to_integral(FPRM::NearestTiesToEven);
        assert!(neg.is_zero() && neg.sign());
        assert!(
            Float::F64(f64::NAN)
                .round_to_integral(FPRM::TowardZero)
                .is_nan()
        );
    }

    #[test]
    fn mul_add_rounds_by_mode() {
        use FPRM::*;
        let modes = [
            NearestTiesToEven,
            NearestTiesToAway,
            TowardPositive,
            TowardNegative,
            TowardZero,
        ];
        let p = |e: i32| 2f64.powi(e);
        let check = |a: f64, b: f64, c: f64, want: [f64; 5]| {
            for (rm, want) in modes.iter().zip(want) {
                let got = Float::F64(a).mul_add(&Float::F64(b), &Float::F64(c), *rm);
                assert_eq!(
                    got.unwrap().to_f64().unwrap().to_bits(),
                    want.to_bits(),
                    "{a} * {b} + {c} under {rm:?}"
                );
            }
        };
        // Inexact: the low 2^-60 is below half an ulp
        let (lo, hi) = (1.0 + p(-29), 1.0 + p(-29) + p(-52));
        check(1.0 + p(-30), 1.0 + p(-30), 0.0, [lo, lo, hi, lo, lo]);
        check(
            -(1.0 + p(-30)),
            1.0 + p(-30),
            0.0,
            [-lo, -lo, -lo, -hi, -lo],
        );
        // A tie: 2^-53 is exactly half an ulp
        let (lo, hi) = (1.0 + p(-26) + p(-27), 1.0 + p(-26) + p(-27) + p(-52));
        check(1.0 + p(-26), 1.0 + p(-27), 0.0, [lo, hi, hi, lo, lo]);
        // Overflow: only the modes rounding away from zero reach infinity
        let inf = f64::INFINITY;
        check(f64::MAX, 2.0, 0.0, [inf, inf, inf, f64::MAX, f64::MAX]);
        check(
            -f64::MAX,
            2.0,
            0.0,
            [-inf, -inf, -f64::MAX, -inf, -f64::MAX],
        );
        // An exact zero from opposite signs is -0 only toward negative
        check(1.0, 1.0, -1.0, [0.0, 0.0, 0.0, -0.0, 0.0]);
        check(-1.0, 1.0, 1.0, [0.0, 0.0, 0.0, -0.0, 0.0]);
        // Zero terms of one sign keep it in every mode
        check(-0.0, 1.0, -0.0, [-0.0; 5]);
        check(0.0, 1.0, 0.0, [0.0; 5]);
        // Underflow: half the smallest subnormal ties to even 0, away to it
        let tiny = f64::from_bits(1);
        check(tiny, 0.5, 0.0, [0.0, tiny, tiny, 0.0, 0.0]);

        // f32: (1 + 2^-12)^2 is a tie in f32
        let a = Float::F32(1.0 + 2f32.powi(-12));
        let (lo, hi) = (1.0 + 2f32.powi(-11), 1.0 + 2f32.powi(-11) + 2f32.powi(-23));
        for (rm, want) in modes.iter().zip([lo, hi, hi, lo, lo]) {
            assert_eq!(
                a.mul_add(&a, &Float::F32(0.0), *rm),
                Ok(Float::F32(want)),
                "{rm:?}"
            );
        }
    }

    #[test]
    fn mixed_formats_are_an_error() {
        use super::*;
        let a = Float::F32(1.5);
        let rm = FPRM::TowardPositive;
        let err = Err(BitVecError::MismatchedLengths {
            left: 32,
            right: 64,
        });
        for b in [1e-30, 0.0, f64::INFINITY, f64::NAN].map(Float::F64) {
            assert_eq!(a.add_rm(&b, rm), err, "{b:?}");
            assert_eq!(a.sub_rm(&b, rm), err, "{b:?}");
            assert_eq!(a.mul_rm(&b, rm), err, "{b:?}");
            assert_eq!(a.div_rm(&b, rm), err, "{b:?}");
            assert_eq!(a.mul_add(&b, &a, rm), err, "{b:?}");
            assert_eq!(a.mul_add(&a, &b, rm), err, "{b:?}");
            assert_eq!(a.min(&b), err, "{b:?}");
            assert_eq!(a.max(&b), err, "{b:?}");
            let err = Err(BitVecError::MismatchedLengths {
                left: 32,
                right: 64,
            });
            assert_eq!(a.eq_smtlib(&b), err, "{b:?}");
            assert_eq!(a.eq_ieee_754(&b), err, "{b:?}");
            assert_eq!(a.lt(&b), err, "{b:?}");
            assert_eq!(a.leq(&b), err, "{b:?}");
            assert_eq!(a.gt(&b), err, "{b:?}");
            assert_eq!(a.geq(&b), err, "{b:?}");
            // The reversed operand order reports the lengths reversed
            assert!(b.lt(&a).is_err(), "{b:?}");
            assert!(b.min(&a).is_err(), "{b:?}");
        }
    }

    #[test]
    fn min_max_follow_fp_min_max() {
        let (one, two) = (Float::F64(1.0), Float::F64(2.0));
        let nan = Float::F64(f64::NAN);
        assert_eq!(one.min(&two), Ok(one));
        assert_eq!(one.max(&two), Ok(two));
        assert_eq!(nan.min(&two), Ok(two));
        assert_eq!(two.max(&nan), Ok(two));
        let (pz, nz) = (Float::F64(0.0), Float::F64(-0.0));
        for (a, b) in [(pz, nz), (nz, pz)] {
            assert!(a.min(&b).unwrap().sign(), "min of {a:?}, {b:?}");
            assert!(!a.max(&b).unwrap().sign(), "max of {a:?}, {b:?}");
        }
        assert!(nz.max(&nz).unwrap().sign());
    }

    use super::*;

    #[test]
    fn test_float_decomposition() {
        let values = [
            0.0,
            -0.0,
            1.0,
            -1.0,
            42.0,
            -42.0,
            1.5,
            -1.5,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ];

        for &value in &values {
            let (sign, exponent, mantissa) = decompose_f64(value);
            let recomposed = recompose_f64(sign, exponent, mantissa);

            if value.is_nan() {
                assert!(recomposed.is_nan());
            } else {
                assert_eq!(value, recomposed);
            }

            let (sign_be, exponent_be, mantissa_be) = decompose_f64_big_endian(value);
            let recomposed_be = recompose_f64_big_endian(sign_be, exponent_be, mantissa_be);

            if value.is_nan() {
                assert!(recomposed_be.is_nan());
            } else {
                assert_eq!(value, recomposed_be);
            }
        }
    }

    #[test]
    fn test_float_construct_round_trip() {
        let values = [
            0.0,
            -0.0,
            1.0,
            -1.0,
            42.0,
            -42.0,
            1.5,
            -1.5,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ];

        for &value in &values {
            let start = Float::from(value);
            let recomposed = start.to_f64();

            if value.is_nan() {
                assert!(recomposed.unwrap().is_nan());
            } else {
                assert_eq!(value, recomposed.unwrap());
            }
        }
    }

    #[test]
    fn test_to_fp_round_trip() -> Result<(), BitVecError> {
        let values = [
            0.0,
            -0.0,
            1.0,
            -1.0,
            42.0,
            -42.0,
            1.5,
            -1.5,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ];

        for &value in &values {
            let start = Float::from(value);
            let middle = start.to_fsort(F32_SORT, FPRM::NearestTiesToEven)?;
            let end = middle.to_fsort(F64_SORT, FPRM::NearestTiesToEven)?;

            let recomposed = end.to_f64().expect("Failed to convert to f64");

            if value.is_nan() {
                assert!(recomposed.is_nan());
            } else {
                assert_eq!(value, recomposed);
            }
        }

        Ok(())
    }

    #[test]
    fn test_float_construct_f32_to_f64() -> Result<(), BitVecError> {
        let test_values: &[f32] = &[
            0.0,
            -0.0,
            1.0,
            -1.0,
            42.0,
            -42.0,
            1.5,
            -1.5,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
            f32::MAX,
            f32::MIN,
            f32::MIN_POSITIVE,
        ];

        for &value in test_values {
            let float = Float::from(value);
            let converted = float.to_fsort(F64_SORT, FPRM::NearestTiesToEven)?;
            let result = converted.to_f64().expect("Failed to convert to f64");

            if value.is_nan() {
                assert!(result.is_nan());
            } else {
                assert_eq!(value as f64, result);
            }
        }

        Ok(())
    }

    #[test]
    fn test_zero_comparison() {
        let (pos_zero, neg_zero) = (Float::F32(0.0), Float::F32(-0.0));
        assert_eq!(pos_zero.eq_ieee_754(&neg_zero), Ok(true));
        assert_eq!(neg_zero.eq_ieee_754(&pos_zero), Ok(true));
        assert_eq!(pos_zero.eq_smtlib(&neg_zero), Ok(false));
        assert_eq!(pos_zero.lt(&neg_zero), Ok(false));
        assert_eq!(pos_zero.leq(&neg_zero), Ok(true));
        assert_eq!(pos_zero.geq(&neg_zero), Ok(true));
        let nan = Float::F64(f64::NAN);
        assert_eq!(nan.eq_ieee_754(&nan), Ok(false));
        assert_eq!(nan.eq_smtlib(&nan), Ok(true));
        assert_eq!(nan.leq(&nan), Ok(false));
        assert_eq!(nan.geq(&Float::F64(1.0)), Ok(false));
    }

    #[test]
    #[allow(clippy::excessive_precision)]
    fn test_float_construct_f64_to_f32() -> Result<(), BitVecError> {
        let test_values: &[f64] = &[
            0.0,
            -0.0,
            1.0,
            -1.0,
            42.0,
            -42.0,
            1.5,
            -1.5,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            3.4028234663852886e+38,
            -3.4028234663852886e+38,
            f32::MIN_POSITIVE as f64,
        ];

        for &value in test_values {
            let float = Float::from(value);
            let converted = float.to_fsort(F32_SORT, FPRM::NearestTiesToEven)?;
            let result = converted.to_f32().expect("Failed to convert to f32");

            if value.is_nan() {
                assert!(result.is_nan());
            } else {
                assert_eq!(value as f32, result);
            }
        }

        Ok(())
    }

    #[test]
    fn test_to_ieee_bits() {
        let f32_values: &[f32] = &[0.0, -0.0, 1.0, -1.0, 42.0, f32::INFINITY, f32::NAN];
        for &value in f32_values {
            let bits = Float::F32(value).to_ieee_bits();
            assert_eq!(bits.len(), 32);
            assert_eq!(bits.to_u64().unwrap() as u32, value.to_bits());
        }

        let f64_values: &[f64] = &[0.0, -0.0, 1.0, -1.0, 42.0, f64::INFINITY, f64::NAN];
        for &value in f64_values {
            let bits = Float::F64(value).to_ieee_bits();
            assert_eq!(bits.len(), 64);
            assert_eq!(bits.to_u64().unwrap(), value.to_bits());
        }
    }

    #[test]
    fn test_ieee_bits_round_trip() -> Result<(), BitVecError> {
        let f32_values: &[f32] = &[
            0.0,
            -0.0,
            1.0,
            -1.0,
            42.0,
            -42.0,
            1.5,
            -1.5,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
            f32::MIN_POSITIVE,
        ];
        for &value in f32_values {
            let start = Float::F32(value);
            let round_trip = Float::try_from_ieee_bits(&start.to_ieee_bits())?;
            assert_eq!(round_trip.fsort(), F32_SORT);
            let result = round_trip.to_f32().unwrap();
            if value.is_nan() {
                assert!(result.is_nan());
            } else {
                assert_eq!(result.to_bits(), value.to_bits());
            }
        }

        let f64_values: &[f64] = &[
            0.0,
            -0.0,
            1.0,
            -1.0,
            42.0,
            -42.0,
            1.5,
            -1.5,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            f64::MIN_POSITIVE,
        ];
        for &value in f64_values {
            let start = Float::F64(value);
            let round_trip = Float::try_from_ieee_bits(&start.to_ieee_bits())?;
            assert_eq!(round_trip.fsort(), F64_SORT);
            let result = round_trip.to_f64().unwrap();
            if value.is_nan() {
                assert!(result.is_nan());
            } else {
                assert_eq!(result.to_bits(), value.to_bits());
            }
        }

        Ok(())
    }

    #[test]
    fn test_try_from_ieee_bits_invalid_width() {
        // Only 32- and 64-bit widths map onto the supported float formats.
        assert!(Float::try_from_ieee_bits(&BitVec::zeros(16)).is_err());
        assert!(Float::try_from_ieee_bits(&BitVec::zeros(31)).is_err());
        assert!(Float::try_from_ieee_bits(&BitVec::zeros(128)).is_err());
    }
}
