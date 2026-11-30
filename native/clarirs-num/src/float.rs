use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::ops::{Add, Div, Mul, Neg, Sub};

use super::{BitVec, BitVecError};
use num_bigint::{BigInt, BigUint};
use num_traits::{One, ToPrimitive, Zero};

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
/// The x87 double-extended format: a 15-bit exponent and a 64-bit significand
/// (63 fraction bits). As a bitvector it is 80 bits wide, because the format
/// stores the significand's integer bit explicitly; see [`FSort::size`].
pub const F80_SORT: FSort = FSort {
    exponent: 15,
    mantissa: 63,
};
/// IEEE 754 binary128.
pub const F128_SORT: FSort = FSort {
    exponent: 15,
    mantissa: 112,
};

impl FSort {
    pub fn new(exponent: u32, mantissa: u32) -> Self {
        Self { exponent, mantissa }
    }

    /// The width in bits of a value of this sort as a bitvector. This is the
    /// IEEE 754 interchange width, except for [`F80_SORT`], whose 80-bit x87
    /// encoding carries one extra bit for the explicit integer bit.
    pub fn size(&self) -> u32 {
        self.exponent + self.mantissa + 1 + u32::from(*self == F80_SORT)
    }

    /// The sort of a float that is `size` bits wide as a bitvector: 32, 64,
    /// 80 (x87 double-extended) or 128.
    pub fn from_size(size: u32) -> Option<Self> {
        match size {
            32 => Some(F32_SORT),
            64 => Some(F64_SORT),
            80 => Some(F80_SORT),
            128 => Some(F128_SORT),
            _ => None,
        }
    }

    pub fn f32() -> Self {
        F32_SORT
    }

    pub fn f64() -> Self {
        F64_SORT
    }

    pub fn f80() -> Self {
        F80_SORT
    }

    pub fn f128() -> Self {
        F128_SORT
    }

    /// The biased exponent of an infinity or NaN.
    fn max_biased(&self) -> u32 {
        (1 << self.exponent) - 1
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

/// A floating-point constant in one of the supported formats.
///
/// `F80` and `F128` hold the value's IEEE 754 interchange encoding (sign,
/// biased exponent, fraction) in the low bits. For `F80` that is 79 bits: the
/// x87 explicit integer bit is implied by the exponent and is not stored, so
/// every value has one encoding. [`Float::to_ieee_bits`] puts it back.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub enum Float {
    F32(f32),
    F64(f64),
    F80(u128),
    F128(u128),
}

/// Equality is by sort and bit pattern, consistent with [`Hash`]: a NaN
/// equals a NaN of the same bits, and +0 and -0 differ. This is identity of
/// the constant, not IEEE equality; see [`Float::eq_ieee_754`] for that.
impl PartialEq for Float {
    fn eq(&self, other: &Self) -> bool {
        self.fsort() == other.fsort() && self.packed() == other.packed()
    }
}

impl Eq for Float {}

impl std::hash::Hash for Float {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Float::F32(f) => {
                0u8.hash(state);
                f.to_bits().hash(state);
            }
            Float::F64(f) => {
                1u8.hash(state);
                f.to_bits().hash(state);
            }
            Float::F80(bits) => {
                2u8.hash(state);
                bits.hash(state);
            }
            Float::F128(bits) => {
                3u8.hash(state);
                bits.hash(state);
            }
        }
    }
}

impl Float {
    pub fn new(sign: bool, exponent: BitVec, mantissa: BitVec) -> Result<Self, BitVecError> {
        let fsort = FSort::new(exponent.len(), mantissa.len());
        let exp_val = exponent
            .to_biguint()
            .to_u32()
            .ok_or(BitVecError::ConversionError)?;
        let mant_val = mantissa
            .to_biguint()
            .to_u128()
            .ok_or(BitVecError::ConversionError)?;
        // Other formats are approximated as an f64 of the same fields
        Ok(Self::from_parts(fsort, sign, exp_val, mant_val))
    }

    /// The IEEE 754 interchange encoding in the low bits. Unlike
    /// [`Self::to_ieee_bits`], an `F80` has no integer bit here.
    fn packed(&self) -> u128 {
        match self {
            Float::F32(f) => u128::from(f.to_bits()),
            Float::F64(f) => u128::from(f.to_bits()),
            Float::F80(bits) | Float::F128(bits) => *bits,
        }
    }

    /// The sign, biased exponent and fraction fields.
    fn parts(&self) -> (bool, u32, u128) {
        let fsort = self.fsort();
        let bits = self.packed();
        (
            bits >> (fsort.exponent + fsort.mantissa) & 1 == 1,
            (bits >> fsort.mantissa) as u32 & fsort.max_biased(),
            bits & ((1 << fsort.mantissa) - 1),
        )
    }

    /// The float of `fsort` with these fields. A sort other than the four
    /// supported ones yields an f64.
    fn from_parts(fsort: FSort, sign: bool, biased: u32, frac: u128) -> Self {
        let layout = match fsort {
            F32_SORT | F80_SORT | F128_SORT => fsort,
            _ => F64_SORT,
        };
        let bits = u128::from(sign) << (layout.exponent + layout.mantissa)
            | u128::from(biased & layout.max_biased()) << layout.mantissa
            | frac & ((1 << layout.mantissa) - 1);
        match fsort {
            F32_SORT => Float::F32(f32::from_bits(bits as u32)),
            F80_SORT => Float::F80(bits),
            F128_SORT => Float::F128(bits),
            _ => Float::F64(f64::from_bits(bits as u64)),
        }
    }

    /// The canonical quiet NaN of `fsort`.
    pub fn nan(fsort: FSort) -> Self {
        Self::from_parts(fsort, false, fsort.max_biased(), 1 << (fsort.mantissa - 1))
    }

    /// The infinity of `fsort` with the given sign.
    pub fn infinity(fsort: FSort, neg: bool) -> Self {
        Self::from_parts(fsort, neg, fsort.max_biased(), 0)
    }

    /// The zero of `fsort` with the given sign.
    pub fn zero(fsort: FSort, neg: bool) -> Self {
        Self::from_parts(fsort, neg, 0, 0)
    }

    /// Whether the value is held as a host float, whose own arithmetic then
    /// decides the results involving a NaN or an infinity.
    fn is_host(&self) -> bool {
        matches!(self, Float::F32(_) | Float::F64(_))
    }

    pub fn sign(&self) -> bool {
        self.parts().0
    }

    pub fn exponent(&self) -> BitVec {
        BitVec::from((BigUint::from(self.parts().1), self.fsort().exponent))
    }

    pub fn mantissa(&self) -> BitVec {
        BitVec::from((BigUint::from(self.parts().2), self.fsort().mantissa))
    }

    pub fn fsort(&self) -> FSort {
        match self {
            Float::F32(_) => F32_SORT,
            Float::F64(_) => F64_SORT,
            Float::F80(_) => F80_SORT,
            Float::F128(_) => F128_SORT,
        }
    }

    pub fn is_zero(&self) -> bool {
        let (_, biased, frac) = self.parts();
        biased == 0 && frac == 0
    }

    pub fn is_subnormal(&self) -> bool {
        let (_, biased, frac) = self.parts();
        biased == 0 && frac != 0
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
        let (Some(x), Some(y)) = (exact(self), exact(other)) else {
            if self.is_host() {
                return Ok(*self + *other);
            }
            // At least one operand is a NaN or an infinity
            return Ok(if self.is_nan() || other.is_nan() {
                Self::nan(self.fsort())
            } else if !self.is_infinity() {
                *other
            } else if other.is_infinity() && self.sign() != other.sign() {
                Self::nan(self.fsort())
            } else {
                *self
            });
        };
        Ok(round_sum(x, y, self.fsort(), rm))
    }

    /// `self - other`, rounded by `rm`.
    pub fn sub_rm(&self, other: &Self, rm: FPRM) -> Result<Self, BitVecError> {
        self.add_rm(&-*other, rm)
    }

    /// `self * other`, rounded by `rm`.
    pub fn mul_rm(&self, other: &Self, rm: FPRM) -> Result<Self, BitVecError> {
        self.check_sort(other)?;
        let (Some((xn, xm, xe)), Some((yn, ym, ye))) = (exact(self), exact(other)) else {
            if self.is_host() {
                return Ok(*self * *other);
            }
            // An infinity times zero is the only other invalid product
            return Ok(
                if self.is_nan() || other.is_nan() || self.is_zero() || other.is_zero() {
                    Self::nan(self.fsort())
                } else {
                    Self::infinity(self.fsort(), self.sign() != other.sign())
                },
            );
        };
        Ok(round_exact(
            xn != yn,
            xm * ym,
            xe + ye,
            false,
            self.fsort(),
            rm,
        ))
    }

    /// `self / other`, rounded by `rm`.
    pub fn div_rm(&self, other: &Self, rm: FPRM) -> Result<Self, BitVecError> {
        self.check_sort(other)?;
        let divisor = exact(other).filter(|(_, m, _)| !m.is_zero());
        let (Some((xn, xm, xe)), Some((yn, ym, ye))) = (exact(self), divisor) else {
            if self.is_host() {
                return Ok(*self / *other);
            }
            // A NaN or an infinity is involved, or the divisor is zero
            let fsort = self.fsort();
            let neg = self.sign() != other.sign();
            return Ok(
                if self.is_nan()
                    || other.is_nan()
                    || (self.is_infinity() && other.is_infinity())
                    || (self.is_zero() && other.is_zero())
                {
                    Self::nan(fsort)
                } else if self.is_infinity() || other.is_zero() {
                    Self::infinity(fsort, neg)
                } else {
                    Self::zero(fsort, neg)
                },
            );
        };
        // Enough quotient bits for the significand plus a rounding bit
        let k = i64::from(self.fsort().mantissa) + 3 + ym.bits() as i64 - xm.bits() as i64;
        let k = k.max(0);
        let num = xm << k as u64;
        let (quot, rem) = (&num / &ym, &num % &ym);
        Ok(round_exact(
            xn != yn,
            quot,
            xe - ye - k,
            !rem.is_zero(),
            self.fsort(),
            rm,
        ))
    }

    pub fn from_f64_with_rounding(value: f64, rm: FPRM, fsort: FSort) -> Result<Self, BitVecError> {
        match fsort {
            F32_SORT | F80_SORT | F128_SORT => Float::F64(value).to_fsort(fsort, rm),
            _ => Ok(Float::F64(value)), // Default to f64 for custom formats
        }
    }

    pub fn to_fsort(&self, fsort: FSort, rm: FPRM) -> Result<Self, BitVecError> {
        match (self, fsort) {
            (_, target) if self.fsort() == target => Ok(*self),
            (Float::F32(f), F64_SORT) => Ok(Float::F64(f64::from(*f))),
            // The host's narrowing keeps what it can of a NaN's payload
            (Float::F64(f), F32_SORT) if !f.is_finite() => Ok(Float::F32(*f as f32)),
            (_, F32_SORT | F64_SORT | F80_SORT | F128_SORT) => Ok(match exact(self) {
                Some((neg, mag, exp)) => round_exact(neg, mag, exp, false, fsort, rm),
                None if self.is_nan() => Self::nan(fsort),
                None => Self::infinity(fsort, self.sign()),
            }),
            _ => {
                // For unsupported formats, return an error
                Err(BitVecError::InvalidExtractBounds {
                    upper: fsort.size(),
                    lower: 0,
                    length: self.fsort().size(),
                })
            }
        }
    }

    /// SMT-LIB `=` on floats, as Z3 decides it: every NaN is the one NaN
    /// value, and +0 and -0 are distinct values. Floats of different sorts
    /// are never equal.
    pub fn eq_smtlib(&self, other: &Self) -> bool {
        self.fsort() == other.fsort() && ((self.is_nan() && other.is_nan()) || self == other)
    }

    /// The IEEE 754 ordering of the two values, whatever their formats:
    /// `None` if either is a NaN, and +0 equal to -0.
    fn cmp_ieee_754(&self, other: &Self) -> Option<Ordering> {
        if self.is_nan() || other.is_nan() {
            return None;
        }
        if self.is_host() && other.is_host() {
            return self.to_f64()?.partial_cmp(&other.to_f64()?);
        }
        // -1, 0 or 1, with both zeros as 0
        let signum = |v: &Self| {
            if v.is_zero() {
                0
            } else if v.sign() {
                -1
            } else {
                1
            }
        };
        let neg = self.sign();
        if signum(self) != signum(other) || self.is_zero() {
            return Some(signum(self).cmp(&signum(other)));
        }
        let magnitude = match (exact(self), exact(other)) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some((_, xm, xe)), Some((_, ym, ye))) => {
                let e = xe.min(ye);
                (xm << (xe - e) as u64).cmp(&(ym << (ye - e) as u64))
            }
        };
        Some(if neg { magnitude.reverse() } else { magnitude })
    }

    /// IEEE 754 equality, as SMT-LIB `fp.eq`: NaN equals nothing, and +0
    /// equals -0.
    pub fn eq_ieee_754(&self, other: &Self) -> bool {
        self.cmp_ieee_754(other) == Some(Ordering::Equal)
    }

    pub fn lt(&self, other: &Self) -> bool {
        self.cmp_ieee_754(other) == Some(Ordering::Less)
    }

    pub fn leq(&self, other: &Self) -> bool {
        matches!(
            self.cmp_ieee_754(other),
            Some(Ordering::Less | Ordering::Equal)
        )
    }

    pub fn gt(&self, other: &Self) -> bool {
        self.cmp_ieee_754(other) == Some(Ordering::Greater)
    }

    pub fn geq(&self, other: &Self) -> bool {
        matches!(
            self.cmp_ieee_754(other),
            Some(Ordering::Greater | Ordering::Equal)
        )
    }

    pub fn is_nan(&self) -> bool {
        let (_, biased, frac) = self.parts();
        biased == self.fsort().max_biased() && frac != 0
    }

    pub fn is_infinity(&self) -> bool {
        let (_, biased, frac) = self.parts();
        biased == self.fsort().max_biased() && frac == 0
    }

    /// Returns the bit representation of this float as a [`BitVec`] whose
    /// width is the size of the float's sort. That is the IEEE 754
    /// interchange encoding, except for an `F80`, which gets the 80-bit x87
    /// encoding: the integer bit (bit 63) is set unless the value is zero or
    /// subnormal.
    pub fn to_ieee_bits(&self) -> BitVec {
        let bits = match self {
            Float::F80(bits) => {
                let integer = u128::from(self.parts().1 != 0);
                (bits >> 63) << 64 | integer << 63 | bits & ((1 << 63) - 1)
            }
            _ => self.packed(),
        };
        BitVec::from((BigUint::from(bits), self.fsort().size()))
    }

    /// Reinterprets `bits` as a float of the sort that is as wide as the
    /// bitvector; see [`Self::from_ieee_bits`]. A width that is no sort's
    /// size returns [`BitVecError::ConversionError`].
    pub fn try_from_ieee_bits(bits: &BitVec) -> Result<Self, BitVecError> {
        let fsort = FSort::from_size(bits.len()).ok_or(BitVecError::ConversionError)?;
        Self::from_ieee_bits(bits, fsort)
    }

    /// Reinterprets `bits`, which must be as wide as `fsort`, as a float of
    /// that sort: the inverse of [`Self::to_ieee_bits`]. The integer bit of
    /// an 80-bit x87 encoding is ignored, so the pseudo-denormal, unnormal
    /// and pseudo-NaN encodings read as the value their other fields give.
    pub fn from_ieee_bits(bits: &BitVec, fsort: FSort) -> Result<Self, BitVecError> {
        if bits.len() != fsort.size() || FSort::from_size(bits.len()) != Some(fsort) {
            return Err(BitVecError::ConversionError);
        }
        let value = bits
            .to_biguint()
            .to_u128()
            .ok_or(BitVecError::ConversionError)?;
        Ok(match fsort {
            F32_SORT => Float::F32(f32::from_bits(value as u32)),
            F64_SORT => Float::F64(f64::from_bits(value as u64)),
            F80_SORT => Float::F80((value >> 64) << 63 | value & ((1 << 63) - 1)),
            _ => Float::F128(value),
        })
    }

    pub fn to_unsigned_biguint(&self) -> Result<BigUint, BitVecError> {
        self.to_f64()
            .ok_or(BitVecError::ConversionError)
            .map(|value| BigUint::from(value as u64))
    }

    pub fn to_signed_bigint(&self) -> Result<BigInt, BitVecError> {
        self.to_f64()
            .ok_or(BitVecError::ConversionError)
            .map(|value| BigInt::from(value as i64))
    }

    /// The value rounded to an integer by `rm`, exactly and at any width.
    /// NaN and infinities have no integer value and are an error.
    /// [`Self::to_signed_bigint`] and [`Self::to_unsigned_biguint`] truncate,
    /// which is only `TowardZero`.
    pub fn to_signed_bigint_rm(&self, rm: FPRM) -> Result<BigInt, BitVecError> {
        let (neg, mag, exp) = exact(self).ok_or(BitVecError::ConversionError)?;
        let int = BigInt::from(round_to_integer(neg, mag, exp, rm));
        Ok(if neg { -int } else { int })
    }

    /// As [`Self::to_signed_bigint_rm`], for a non-negative result; a value
    /// that rounds below zero is an error.
    pub fn to_unsigned_biguint_rm(&self, rm: FPRM) -> Result<BigUint, BitVecError> {
        self.to_signed_bigint_rm(rm)?
            .to_biguint()
            .ok_or(BitVecError::ConversionError)
    }

    /// The value as an f32; a wider value is rounded to the nearest one.
    pub fn to_f32(&self) -> Option<f32> {
        match self.to_fsort(F32_SORT, FPRM::NearestTiesToEven) {
            Ok(Float::F32(f)) => Some(f),
            _ => None,
        }
    }

    /// The value as an f64; a wider value is rounded to the nearest one.
    pub fn to_f64(&self) -> Option<f64> {
        match self.to_fsort(F64_SORT, FPRM::NearestTiesToEven) {
            Ok(Float::F64(f)) => Some(f),
            _ => None,
        }
    }

    pub fn convert_to_format(&self, fsort: FSort, fprm: FPRM) -> Result<Self, BitVecError> {
        self.to_fsort(fsort, fprm)
    }

    pub fn from_bigint_with_rounding(
        value: &BigInt,
        fsort: FSort,
        fprm: FPRM,
    ) -> Result<Self, BitVecError> {
        match fsort {
            F32_SORT | F64_SORT | F80_SORT | F128_SORT => {
                let neg = value.sign() == num_bigint::Sign::Minus;
                let mag = value.magnitude().clone();
                Ok(round_exact(neg, mag, 0, false, fsort, fprm))
            }
            _ => {
                let float_value = value.to_f64().ok_or(BitVecError::ConversionError)?;
                Float::from_f64_with_rounding(float_value, fprm, fsort)
            }
        }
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
        let Some((false, xm, xe)) = exact(self).filter(|(_, m, _)| !m.is_zero()) else {
            return match self {
                // A zero, a negative value, NaN and the infinities take the host's root
                Float::F32(f) => Float::F32(f.sqrt()),
                Float::F64(f) => Float::F64(f.sqrt()),
                // A zero and +inf are their own roots
                _ if self.is_zero() || (self.is_infinity() && !self.sign()) => *self,
                _ => Self::nan(self.fsort()),
            };
        };
        // An even exponent, and enough bits for the significand plus a rounding bit
        let want = 2 * (i64::from(self.fsort().mantissa) + 3);
        let mut k = (want - xm.bits() as i64).max(0);
        if (xe - k) % 2 != 0 {
            k += 1;
        }
        let n = xm << k as u64;
        let r = n.sqrt();
        let sticky = &r * &r != n;
        round_exact(false, r, (xe - k) / 2, sticky, self.fsort(), rm)
    }

    pub fn abs(&self) -> Self {
        let (_, biased, frac) = self.parts();
        Self::from_parts(self.fsort(), false, biased, frac)
    }

    /// The value rounded to an integral value by `rm`, in the same format.
    /// Zeros keep their sign, and NaN and infinities are returned unchanged.
    pub fn round_to_integral(&self, rm: FPRM) -> Self {
        match exact(self) {
            Some((neg, mag, exp)) if exp < 0 => {
                // An integer no larger than the value's own is exact
                let int = round_to_integer(neg, mag, exp, rm);
                round_exact(neg, int, 0, false, self.fsort(), rm)
            }
            _ => *self,
        }
    }

    /// `self * b + c` rounded once by `rm`.
    pub fn mul_add(&self, b: &Self, c: &Self, rm: FPRM) -> Result<Self, BitVecError> {
        self.check_sort(b)?;
        self.check_sort(c)?;
        let (Some((xn, xm, xe)), Some((yn, ym, ye)), Some(z)) = (exact(self), exact(b), exact(c))
        else {
            return Ok(match (*self, *b, *c) {
                (Float::F32(a), Float::F32(b), Float::F32(c)) => Float::F32(a.mul_add(b, c)),
                (Float::F64(a), Float::F64(b), Float::F64(c)) => Float::F64(a.mul_add(b, c)),
                // The product is exact, so its sum with `c` decides the rest
                _ if exact(self).is_some() && exact(b).is_some() => *c,
                _ => self
                    .mul_rm(b, rm)
                    .and_then(|product| product.add_rm(c, rm))?,
            });
        };
        Ok(round_sum((xn != yn, xm * ym, xe + ye), z, self.fsort(), rm))
    }

    /// `fp.min`: a NaN operand yields the other one. SMT-LIB leaves a
    /// `+0`/`-0` pair unspecified; this orders `-0` below `+0`, as IEEE
    /// 754-2019 `minimum` does.
    pub fn min(&self, other: &Self) -> Self {
        self.min_max(other, false)
    }

    /// `fp.max`, with the same NaN and signed-zero rules as [`Float::min`].
    pub fn max(&self, other: &Self) -> Self {
        self.min_max(other, true)
    }

    fn min_max(&self, other: &Self, max: bool) -> Self {
        if self.is_nan() {
            return *other;
        }
        if other.is_nan() {
            return *self;
        }
        let less = if self.is_zero() && other.is_zero() {
            self.sign() && !other.sign()
        } else {
            self.lt(other)
        };
        if less != max { *self } else { *other }
    }

    /// The shortest decimal `0.d1d2...dn * 10^exp`, as its digits and `exp`,
    /// that rounds back to the magnitude of this value. `None` for a zero, a
    /// NaN or an infinity.
    pub fn shortest_decimal(&self) -> Option<(String, i64)> {
        let (_, mag, exp) = exact(self).filter(|(_, m, _)| !m.is_zero())?;
        let fsort = self.fsort();
        let target = self.abs();
        let ten = BigUint::from(10u32);
        // A first guess at the decimal exponent, off by at most one
        let mut exp10 = ((mag.bits() as i64 + exp) as f64 * std::f64::consts::LOG10_2) as i64;
        // 2^p distinct significands never need more than this many digits
        let max_digits = (f64::from(fsort.mantissa + 1) * std::f64::consts::LOG10_2) as u32 + 3;
        for digits in 1..=max_digits {
            // The value as `num / den * 10^(exp10 - digits)`, to the nearest integer
            let scaled = loop {
                let (mut num, mut den) = if exp >= 0 {
                    (&mag << exp as u64, BigUint::one())
                } else {
                    (mag.clone(), BigUint::one() << (-exp) as u64)
                };
                let shift = i64::from(digits) - exp10;
                if shift >= 0 {
                    num *= ten.pow(shift as u32);
                } else {
                    den *= ten.pow((-shift) as u32);
                }
                let scaled: BigUint = ((num << 1u32) + &den) / (den << 1u32);
                if scaled >= ten.pow(digits) {
                    exp10 += 1;
                } else if scaled < ten.pow(digits - 1) {
                    exp10 -= 1;
                } else {
                    break scaled;
                }
            };
            // Read it back, as a quotient with enough bits to round correctly
            let shift = exp10 - i64::from(digits);
            let back = if shift >= 0 {
                let int = &scaled * ten.pow(shift as u32);
                round_exact(false, int, 0, false, fsort, FPRM::NearestTiesToEven)
            } else {
                let den = ten.pow((-shift) as u32);
                let k = u64::from(fsort.mantissa) + 3 + den.bits();
                let num = &scaled << k;
                let sticky = !(&num % &den).is_zero();
                let (quot, exp) = (num / den, -(k as i64));
                round_exact(false, quot, exp, sticky, fsort, FPRM::NearestTiesToEven)
            };
            if back == target {
                return Some((scaled.to_string(), exp10));
            }
        }
        unreachable!("{max_digits} digits identify any float of {fsort:?}")
    }
}

impl Neg for Float {
    type Output = Float;

    fn neg(self) -> Self::Output {
        let (sign, biased, frac) = self.parts();
        Self::from_parts(self.fsort(), !sign, biased, frac)
    }
}

/// Both operands in the wider of their two formats, which holds either
/// exactly.
fn promote(a: Float, b: Float) -> (Float, Float) {
    let fsort = if a.fsort().mantissa >= b.fsort().mantissa {
        a.fsort()
    } else {
        b.fsort()
    };
    let widen = |v: Float| {
        v.to_fsort(fsort, FPRM::NearestTiesToEven)
            .expect("widening between supported formats")
    };
    (widen(a), widen(b))
}

impl Add for Float {
    type Output = Float;

    fn add(self, other: Float) -> Self::Output {
        match promote(self, other) {
            (Float::F32(a), Float::F32(b)) => Float::F32(a + b),
            (Float::F64(a), Float::F64(b)) => Float::F64(a + b),
            (a, b) => a
                .add_rm(&b, FPRM::NearestTiesToEven)
                .expect("promoted to one format"),
        }
    }
}

impl Sub for Float {
    type Output = Float;

    fn sub(self, rhs: Self) -> Self::Output {
        match promote(self, rhs) {
            (Float::F32(a), Float::F32(b)) => Float::F32(a - b),
            (Float::F64(a), Float::F64(b)) => Float::F64(a - b),
            (a, b) => a
                .sub_rm(&b, FPRM::NearestTiesToEven)
                .expect("promoted to one format"),
        }
    }
}

impl Mul for Float {
    type Output = Float;

    fn mul(self, rhs: Self) -> Self::Output {
        match promote(self, rhs) {
            (Float::F32(a), Float::F32(b)) => Float::F32(a * b),
            (Float::F64(a), Float::F64(b)) => Float::F64(a * b),
            (a, b) => a
                .mul_rm(&b, FPRM::NearestTiesToEven)
                .expect("promoted to one format"),
        }
    }
}

impl Div for Float {
    type Output = Float;

    fn div(self, rhs: Self) -> Self::Output {
        match promote(self, rhs) {
            (Float::F32(a), Float::F32(b)) => Float::F32(a / b),
            (Float::F64(a), Float::F64(b)) => Float::F64(a / b),
            (a, b) => a
                .div_rm(&b, FPRM::NearestTiesToEven)
                .expect("promoted to one format"),
        }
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

/// A finite value as `(negative, mag, exp)`, its value being `±mag * 2^exp`;
/// `None` for NaN and the infinities.
fn exact(v: &Float) -> Option<(bool, BigUint, i64)> {
    let fsort = v.fsort();
    let (sign, biased, frac) = v.parts();
    if biased == fsort.max_biased() {
        return None;
    }
    let bias = (1i64 << (fsort.exponent - 1)) - 1;
    let lowest = 1 - bias - i64::from(fsort.mantissa);
    let (mag, exp) = if biased == 0 {
        (frac, lowest)
    } else {
        (frac | 1 << fsort.mantissa, lowest + i64::from(biased) - 1)
    };
    Some((sign, BigUint::from(mag), exp))
}

/// Whether a magnitude that was cut off is rounded away from zero: `odd` is
/// the lowest bit kept, `half` the highest bit dropped, and `rest` whether
/// any lower bit was set.
fn rounds_up(rm: FPRM, neg: bool, odd: bool, half: bool, rest: bool) -> bool {
    match rm {
        FPRM::NearestTiesToEven => half && (rest || odd),
        FPRM::NearestTiesToAway => half,
        FPRM::TowardPositive => !neg && (half || rest),
        FPRM::TowardNegative => neg && (half || rest),
        FPRM::TowardZero => false,
    }
}

/// The magnitude of `±mag * 2^exp` rounded to an integer by `rm`.
fn round_to_integer(neg: bool, mag: BigUint, exp: i64, rm: FPRM) -> BigUint {
    if exp >= 0 {
        return mag << exp as u64;
    }
    let (keep, half, rest) = Float::shift_with_grs(mag, (-exp) as u64);
    if rounds_up(rm, neg, keep.bit(0), half, rest) {
        keep + 1u32
    } else {
        keep
    }
}

/// `±mag * 2^exp`, with `sticky` set if nonzero bits below `mag` were
/// dropped, rounded to `fsort` by `rm`.
fn round_exact(neg: bool, mag: BigUint, exp: i64, sticky: bool, fsort: FSort, rm: FPRM) -> Float {
    let p = i64::from(fsort.mantissa) + 1;
    let bias = (1i64 << (fsort.exponent - 1)) - 1;
    let emin = 1 - bias;
    let max_biased = (1i64 << fsort.exponent) - 2;
    let frac_bits = fsort.mantissa as u64;
    let build = |biased: i64, frac: u128| Float::from_parts(fsort, neg, biased as u32, frac);
    if mag.is_zero() {
        return build(0, 0);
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
    if rounds_up(rm, neg, keep.bit(0), half, rest) {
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
    if biased > max_biased {
        let to_inf = match rm {
            FPRM::NearestTiesToEven | FPRM::NearestTiesToAway => true,
            FPRM::TowardPositive => !neg,
            FPRM::TowardNegative => neg,
            FPRM::TowardZero => false,
        };
        return if to_inf {
            build(max_biased + 1, 0)
        } else {
            build(max_biased, (1 << frac_bits) - 1)
        };
    }
    build(biased, frac.to_u128().unwrap_or(0))
}

/// `x + y` rounded once. An exact zero sum is `-0` when both terms are `-0`,
/// and otherwise only toward negative. Shared by `add_rm` and `mul_add`, whose
/// exact product has no `Float` form.
fn round_sum(
    (xn, xm, xe): (bool, BigUint, i64),
    (yn, ym, ye): (bool, BigUint, i64),
    fsort: FSort,
    rm: FPRM,
) -> Float {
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
        }
    }

    #[test]
    fn min_max_follow_fp_min_max() {
        let (one, two) = (Float::F64(1.0), Float::F64(2.0));
        let nan = Float::F64(f64::NAN);
        assert_eq!(one.min(&two), one);
        assert_eq!(one.max(&two), two);
        assert_eq!(nan.min(&two), two);
        assert_eq!(two.max(&nan), two);
        let (pz, nz) = (Float::F64(0.0), Float::F64(-0.0));
        for (a, b) in [(pz, nz), (nz, pz)] {
            assert!(a.min(&b).sign(), "min of {a:?}, {b:?}");
            assert!(!a.max(&b).sign(), "max of {a:?}, {b:?}");
        }
        assert!(nz.max(&nz).sign());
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
        assert!(pos_zero.eq_ieee_754(&neg_zero));
        assert!(neg_zero.eq_ieee_754(&pos_zero));
        assert!(pos_zero.eq_ieee_754(&Float::F64(-0.0)));
        let nan = Float::F64(f64::NAN);
        assert!(!nan.eq_ieee_754(&nan));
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
        // Only the widths of the supported float formats are accepted.
        assert!(Float::try_from_ieee_bits(&BitVec::zeros(16)).is_err());
        assert!(Float::try_from_ieee_bits(&BitVec::zeros(31)).is_err());
        assert!(Float::try_from_ieee_bits(&BitVec::zeros(79)).is_err());
        assert!(Float::from_ieee_bits(&BitVec::zeros(64), F80_SORT).is_err());
    }

    fn bits(value: u128, width: u32) -> BitVec {
        BitVec::from((BigUint::from(value), width))
    }

    fn wide(value: f64, fsort: FSort) -> Float {
        Float::F64(value)
            .to_fsort(fsort, FPRM::NearestTiesToEven)
            .unwrap()
    }

    const RNE: FPRM = FPRM::NearestTiesToEven;

    #[test]
    fn wide_sorts_and_encodings() {
        assert_eq!(F80_SORT.size(), 80);
        assert_eq!(F128_SORT.size(), 128);
        assert_eq!(FSort::from_size(80), Some(F80_SORT));
        assert_eq!(FSort::from_size(128), Some(F128_SORT));

        // 1.0: the x87 encoding has its integer bit set, binary128 has none
        let one80 = wide(1.0, F80_SORT);
        assert_eq!(one80.to_ieee_bits(), bits(0x3fff_8000_0000_0000_0000, 80));
        let one128 = wide(1.0, F128_SORT);
        assert_eq!(one128.to_ieee_bits(), bits(0x3fff << 112, 128));
        assert_eq!(
            wide(-2.5, F128_SORT).to_ieee_bits(),
            bits(0xc0004 << 108, 128)
        );

        // Zeros and subnormals have a clear integer bit, infinities a set one
        assert_eq!(wide(-0.0, F80_SORT).to_ieee_bits(), bits(1 << 79, 80));
        let inf = wide(f64::INFINITY, F80_SORT);
        assert!(inf.is_infinity());
        assert_eq!(inf.to_ieee_bits(), bits(0x7fff_8000_0000_0000_0000, 80));
        let tiny = Float::try_from_ieee_bits(&bits(1, 80)).unwrap();
        assert!(tiny.is_subnormal());
        assert_eq!(tiny.to_ieee_bits(), bits(1, 80));

        // The integer bit is ignored on the way in and canonical on the way out
        let unnormal = Float::try_from_ieee_bits(&bits(0x3fff_0000_0000_0000_0000, 80)).unwrap();
        assert_eq!(unnormal, one80);

        for fsort in [F80_SORT, F128_SORT] {
            for value in [0.0, -0.0, 1.5, -1e300, 5e-324, f64::INFINITY, f64::NAN] {
                let f = wide(value, fsort);
                assert_eq!(f.fsort(), fsort);
                assert_eq!(Float::from_ieee_bits(&f.to_ieee_bits(), fsort), Ok(f));
                assert_eq!(Float::new(f.sign(), f.exponent(), f.mantissa()), Ok(f));
                // Widening an f64 is exact
                let back = f.to_f64().unwrap();
                assert!(back.to_bits() == value.to_bits() || (back.is_nan() && value.is_nan()));
            }
        }
    }

    #[test]
    fn wide_arithmetic() {
        for fsort in [F80_SORT, F128_SORT] {
            let v = |x: f64| wide(x, fsort);
            assert_eq!(v(1.5).add_rm(&v(2.25), RNE), Ok(v(3.75)));
            assert_eq!(v(1.5).sub_rm(&v(2.25), RNE), Ok(v(-0.75)));
            assert_eq!(v(1.5).mul_rm(&v(-4.0), RNE), Ok(v(-6.0)));
            assert_eq!(v(1.0).div_rm(&v(8.0), RNE), Ok(v(0.125)));
            assert_eq!(v(6.25).sqrt(RNE), v(2.5));
            assert_eq!(v(1.5).mul_add(&v(2.0), &v(0.5), RNE), Ok(v(3.5)));
            assert_eq!(v(-2.5).round_to_integral(RNE), v(-2.0));
            assert_eq!(v(-2.5).round_to_integral(FPRM::TowardNegative), v(-3.0));
            assert_eq!(v(-0.25).round_to_integral(RNE), v(-0.0));
            assert_eq!(v(-2.5).abs(), v(2.5));
            assert_eq!(-v(2.5), v(-2.5));
            assert_eq!(v(1.0).min(&v(2.0)), v(1.0));
            assert_eq!(v(1.0).max(&v(2.0)), v(2.0));
            assert_eq!(v(-7.5).to_signed_bigint_rm(RNE), Ok(BigInt::from(-8)));
            assert_eq!(v(1.0) + v(2.0), v(3.0));

            assert!(v(1.0).lt(&v(2.0)) && v(-1.0).lt(&v(1.0)) && v(-2.0).lt(&v(-1.0)));
            assert!(v(2.0).gt(&v(1.0)) && v(1.0).leq(&v(1.0)) && v(1.0).geq(&v(1.0)));
            assert!(v(0.0).eq_ieee_754(&v(-0.0)) && !v(0.0).eq_smtlib(&v(-0.0)));
            assert!(v(f64::NEG_INFINITY).lt(&v(-1e300)) && v(1e300).lt(&v(f64::INFINITY)));
            // Comparison is by value across formats
            assert!(v(1.5).eq_ieee_754(&Float::F32(1.5)) && Float::F64(1.0).lt(&v(1.5)));

            // 1/3 is not an f64: the wider quotient carries more of it
            let third = v(1.0).div_rm(&v(3.0), RNE).unwrap();
            assert!(!third.eq_ieee_754(&Float::F64(1.0 / 3.0)));
            assert_eq!(third.to_f64(), Some(1.0 / 3.0));
            assert_eq!(third.mul_rm(&v(3.0), RNE), Ok(v(1.0)));
        }

        // One ulp above 1.0 only survives in its own format
        let ulp80 = Float::try_from_ieee_bits(&bits(0x3fff_8000_0000_0000_0001, 80)).unwrap();
        assert_eq!(
            ulp80.sub_rm(&wide(1.0, F80_SORT), RNE),
            Ok(wide(2f64.powi(-63), F80_SORT))
        );
        assert_eq!(ulp80.to_f64(), Some(1.0));
        assert_eq!(
            ulp80.to_fsort(F64_SORT, FPRM::TowardPositive),
            Ok(Float::F64(1.0 + f64::EPSILON))
        );
        let ulp128 = Float::try_from_ieee_bits(&bits(0x3fff << 112 | 1, 128)).unwrap();
        assert_eq!(
            ulp80
                .to_fsort(F128_SORT, RNE)
                .unwrap()
                .to_fsort(F80_SORT, RNE),
            Ok(ulp80)
        );
        assert_eq!(ulp128.to_fsort(F80_SORT, RNE), Ok(wide(1.0, F80_SORT)));
        assert_eq!(ulp128.to_fsort(F80_SORT, FPRM::TowardPositive), Ok(ulp80));

        // Integers beyond an f64's 53 bits
        let big = BigInt::from(u64::MAX);
        let f = Float::from_bigint_with_rounding(&big, F80_SORT, RNE).unwrap();
        assert_eq!(f.to_signed_bigint_rm(RNE), Ok(big.clone()));
        let big = (BigInt::from(1) << 112u32) + 1;
        let f = Float::from_bigint_with_rounding(&big, F128_SORT, RNE).unwrap();
        assert_eq!(f.to_signed_bigint_rm(RNE), Ok(big));
    }

    #[test]
    fn wide_special_values() {
        for fsort in [F80_SORT, F128_SORT] {
            let v = |x: f64| wide(x, fsort);
            let (inf, nan) = (v(f64::INFINITY), v(f64::NAN));
            assert!(nan.is_nan() && !nan.is_infinity() && !nan.eq_ieee_754(&nan));
            assert!(nan.eq_smtlib(&nan) && !nan.lt(&inf) && !nan.geq(&inf));

            assert_eq!(inf.add_rm(&v(1.0), RNE), Ok(inf));
            assert_eq!(v(1.0).add_rm(&-inf, RNE), Ok(-inf));
            assert!(inf.sub_rm(&inf, RNE).unwrap().is_nan());
            assert!(nan.add_rm(&v(1.0), RNE).unwrap().is_nan());

            assert_eq!(inf.mul_rm(&v(-2.0), RNE), Ok(-inf));
            assert!(inf.mul_rm(&v(0.0), RNE).unwrap().is_nan());

            assert_eq!(v(1.0).div_rm(&v(-0.0), RNE), Ok(-inf));
            assert_eq!(v(-1.0).div_rm(&inf, RNE), Ok(v(-0.0)));
            assert_eq!(inf.div_rm(&v(2.0), RNE), Ok(inf));
            assert!(v(0.0).div_rm(&v(0.0), RNE).unwrap().is_nan());
            assert!(inf.div_rm(&inf, RNE).unwrap().is_nan());

            assert_eq!(inf.sqrt(RNE), inf);
            assert_eq!(v(-0.0).sqrt(RNE), v(-0.0));
            assert!(v(-1.0).sqrt(RNE).is_nan() && (-inf).sqrt(RNE).is_nan());

            assert_eq!(v(2.0).mul_add(&v(3.0), &inf, RNE), Ok(inf));
            assert_eq!(inf.mul_add(&v(3.0), &v(1.0), RNE), Ok(inf));
            assert!(inf.mul_add(&v(3.0), &-inf, RNE).unwrap().is_nan());
            assert!(inf.mul_add(&v(0.0), &v(1.0), RNE).unwrap().is_nan());

            assert_eq!(inf.round_to_integral(RNE), inf);
            assert!(inf.to_signed_bigint_rm(RNE).is_err());
            assert_eq!(nan.min(&v(1.0)), v(1.0));

            // Overflow and underflow of the 15-bit exponent
            let huge = Float::from_ieee_bits(&(-v(1.0)).to_ieee_bits(), fsort).unwrap();
            assert_eq!(huge, v(-1.0));
            let max = inf.sub_rm(&v(0.0), RNE).unwrap();
            assert_eq!(max, inf);
            let two_pow = |e: u32| {
                Float::from_bigint_with_rounding(&(BigInt::from(1) << e), fsort, RNE).unwrap()
            };
            let large = two_pow(16000);
            assert!(!large.is_infinity() && large.to_f64() == Some(f64::INFINITY));
            assert_eq!(large.mul_rm(&large, RNE), Ok(inf));
            let floor = large.mul_rm(&large, FPRM::TowardZero).unwrap();
            assert!(!floor.is_infinity() && floor.lt(&inf) && floor.gt(&large));
            let small = v(1.0).div_rm(&large, RNE).unwrap();
            assert!(!small.is_zero() && small.to_f64() == Some(0.0));
            assert_eq!(small.mul_rm(&small, RNE), Ok(v(0.0)));
            assert!(small.div_rm(&two_pow(400), RNE).unwrap().is_subnormal());
        }
    }

    #[test]
    fn shortest_decimal_round_trips() {
        let dec = |f: Float| f.shortest_decimal().unwrap();
        assert_eq!(dec(Float::F64(0.1)), ("1".to_string(), 0));
        assert_eq!(dec(Float::F32(0.1)), ("1".to_string(), 0));
        assert_eq!(dec(Float::F64(-123.456)), ("123456".to_string(), 3));
        assert_eq!(dec(Float::F64(1e22)), ("1".to_string(), 23));
        assert_eq!(dec(Float::F64(5e-324)), ("5".to_string(), -323));
        assert_eq!(
            dec(Float::F64(1.0 / 3.0)),
            ("3333333333333333".to_string(), 0)
        );
        assert_eq!(Float::F64(0.0).shortest_decimal(), None);
        assert_eq!(wide(f64::NAN, F80_SORT).shortest_decimal(), None);

        assert_eq!(dec(wide(1.5, F80_SORT)), ("15".to_string(), 1));
        // 0.1 as an f64 is not the 0.1 of a wider format
        assert_eq!(
            dec(wide(0.1, F80_SORT)),
            ("10000000000000000555".to_string(), 0)
        );
        let tenth = |fsort| wide(1.0, fsort).div_rm(&wide(10.0, fsort), RNE).unwrap();
        assert_eq!(dec(tenth(F80_SORT)), ("1".to_string(), 0));
        assert_eq!(dec(tenth(F128_SORT)), ("1".to_string(), 0));
        let third = wide(1.0, F128_SORT)
            .div_rm(&wide(3.0, F128_SORT), RNE)
            .unwrap();
        assert_eq!(dec(third), ("3".repeat(34), 0));
    }
}
