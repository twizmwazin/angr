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
fn test_rounding_mode_is_an_ast() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let fpv = |v: f64| ctx.fpv(Float::from(v));
    let rne = ctx.fprmv(FPRM::NearestTiesToEven)?;
    let rtz = ctx.fprmv(FPRM::TowardZero)?;
    assert_eq!(rne.ast_type(), AstType::RoundingMode);

    // A concrete mode passed as an AST builds the same node as an `FPRM`.
    let x = ctx.fps("x", FSort::f64())?;
    let sum = ctx.fp_add(&x, &x, &rne)?;
    assert_eq!(sum, ctx.fp_add(&x, &x, FPRM::NearestTiesToEven)?);
    assert_eq!(sum.get_child(2), Some(rne.clone()));

    // A rounding mode that simplifies to a constant lets the operation fold.
    let chosen = ctx.ite(ctx.true_()?, &rtz, &rne)?;
    assert_eq!(
        ctx.fp_round_to_integral(fpv(2.5)?, &chosen)?.simplify()?,
        fpv(2.0)?
    );
    assert_eq!(
        ctx.fp_to_sbv(fpv(-1.7)?, 32, &chosen)?.simplify()?,
        ctx.bvv(BitVec::from((0xffff_ffffu64, 32)))?
    );

    // A symbolic one does not, and is one of the expression's variables.
    let rm = ctx.fprms("rm")?;
    let symbolic = ctx.fp_div(fpv(1.0)?, fpv(3.0)?, &rm)?;
    assert!(symbolic.symbolic());
    assert_eq!(symbolic.variables().len(), 1);
    assert_eq!(symbolic.simplify()?, symbolic);

    assert_eq!(ctx.eq_(&rne, &rtz)?.simplify()?, ctx.false_()?);
    assert_eq!(ctx.eq_(&rm, &rm)?.simplify()?, ctx.true_()?);
    assert_eq!(ctx.neq(&rne, &rtz)?.simplify()?, ctx.true_()?);
    Ok(())
}

#[test]
fn test_rounding_mode_operand_is_type_checked() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.fps("x", FSort::f64())?;
    let bv = ctx.bvs("bv", 64)?;

    assert!(ctx.fp_add(&x, &x, &bv).is_err());
    assert!(ctx.fp_sqrt(&x, &x).is_err());
    assert!(ctx.bv_to_fp_signed(&bv, FSort::f64(), &bv).is_err());
    assert!(ctx.fp_add(&x, &x, ctx.fprms("rm")?).is_ok());
    Ok(())
}
