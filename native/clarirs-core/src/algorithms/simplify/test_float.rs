use crate::prelude::*;

#[test]
fn test_bv_to_fp_of_fp_to_ieeebv_is_identity() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let x = ctx.fps("x", FSort::f64())?;
    let round_trip = ctx.bv_to_fp(ctx.fp_to_ieeebv(&x)?, FSort::f64())?;

    assert_eq!(round_trip.simplify()?, x);
    Ok(())
}

#[test]
fn test_bv_to_fp_of_fp_to_ieeebv_different_sort_not_simplified() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    // Reinterpreting an f64's 64-bit pattern as some other 64-bit float sort
    // is NOT the identity; the round-trip must be preserved.
    let odd_sort = FSort::new(15, 49);
    let x = ctx.fps("x", FSort::f64())?;
    let reinterpret = ctx.bv_to_fp(ctx.fp_to_ieeebv(&x)?, odd_sort)?;

    let simplified = reinterpret.simplify()?;
    assert!(matches!(simplified.op(), AstOp::BvToFp(..)));
    Ok(())
}

#[test]
fn test_ite_absorbs_nested_ite_on_same_condition() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let c = ctx.bools("c")?;
    let a = ctx.fps("a", FSort::f64())?;
    let b = ctx.fps("b", FSort::f64())?;
    let d = ctx.fps("d", FSort::f64())?;
    let inner = ctx.ite(&c, &a, &b)?;

    assert_eq!(ctx.ite(&c, &inner, &d)?.simplify()?, ctx.ite(&c, &a, &d)?);
    assert_eq!(ctx.ite(&c, &d, &inner)?.simplify()?, ctx.ite(&c, &d, &b)?);
    Ok(())
}

#[test]
fn test_min_max_fma_round_fold_constants() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let fpv = |v: f64| ctx.fpv(Float::from(v));

    assert_eq!(ctx.fp_min(fpv(1.0)?, fpv(2.0)?)?.simplify()?, fpv(1.0)?);
    assert_eq!(ctx.fp_max(fpv(1.0)?, fpv(2.0)?)?.simplify()?, fpv(2.0)?);
    assert_eq!(
        ctx.fp_min(fpv(f64::NAN)?, fpv(2.0)?)?.simplify()?,
        fpv(2.0)?
    );
    assert_eq!(
        ctx.fp_fma(fpv(0.1)?, fpv(10.0)?, fpv(-1.0)?, FPRM::NearestTiesToEven)?
            .simplify()?,
        fpv(0.1f64.mul_add(10.0, -1.0))?
    );
    assert_eq!(
        ctx.fp_round_to_integral(fpv(2.5)?, FPRM::NearestTiesToEven)?
            .simplify()?,
        fpv(2.0)?
    );

    // Every rounding mode folds
    let rtz = ctx
        .fp_fma(fpv(0.1)?, fpv(10.0)?, fpv(-1.0)?, FPRM::TowardZero)?
        .simplify()?;
    assert!(matches!(rtz.op(), AstOp::FPV(..)));

    // -0 orders below +0
    let zeros = ctx.fp_min(fpv(0.0)?, fpv(-0.0)?)?.simplify()?;
    assert!(matches!(zeros.op(), AstOp::FPV(f) if f.is_zero() && f.sign()));
    Ok(())
}

#[test]
fn test_wide_float_bitvector_conversions_fold() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let rne = FPRM::NearestTiesToEven;
    let bvv = |value: u128, width| ctx.bvv(BitVec::try_from((value.to_string(), width)).unwrap());

    // 1.0, in the 80-bit x87 encoding (explicit integer bit) and in binary128
    for (fsort, one) in [
        (FSort::f80(), bvv(0x3fff_8000_0000_0000_0000, 80)?),
        (FSort::f128(), bvv(0x3fff << 112, 128)?),
    ] {
        let x = ctx.fps("x", fsort)?;
        assert_eq!(ctx.fp_to_ieeebv(&x)?.size(), fsort.size());
        assert_eq!(ctx.bv_to_fp(ctx.fp_to_ieeebv(&x)?, fsort)?.simplify()?, x);

        let value = ctx.bv_to_fp(&one, fsort)?.simplify()?;
        assert_eq!(value, ctx.fpv(Float::F64(1.0).to_fsort(fsort, rne)?)?);
        assert_eq!(ctx.fp_to_ieeebv(&value)?.simplify()?, one);
        assert_eq!(
            ctx.fp_to_fp(&value, FSort::f64(), rne)?.simplify()?,
            ctx.fpv(1.0f64)?
        );
        assert_eq!(
            ctx.bv_to_fp_unsigned(&bvv(1, 8)?, fsort, rne)?.simplify()?,
            value
        );
        assert_eq!(
            ctx.fp_to_ubv(&ctx.fp_add(&value, &value, rne)?, 8, rne)?
                .simplify()?,
            bvv(2, 8)?
        );
    }

    // An x87 encoding without its integer bit reads as the same value
    let unnormal = ctx.bv_to_fp(bvv(0x3fff_0000_0000_0000_0000, 80)?, FSort::f80())?;
    assert_eq!(
        ctx.fp_to_ieeebv(unnormal)?.simplify()?,
        bvv(0x3fff_8000_0000_0000_0000, 80)?
    );
    // A bitvector of the 79 interchange bits is not an x87 float
    assert!(ctx.bv_to_fp(bvv(0, 79)?, FSort::f80())?.simplify().is_err());
    Ok(())
}
