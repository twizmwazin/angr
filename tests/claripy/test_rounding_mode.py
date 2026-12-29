from __future__ import annotations

import pickle
import unittest

from angr import claripy
from angr.claripy.ast.fp import RMS
from angr.claripy.fp import FSORT_DOUBLE, RM


class TestRoundingModeAST(unittest.TestCase):
    def setUp(self):
        self.x = claripy.FPS("x", FSORT_DOUBLE)
        self.y = claripy.FPS("y", FSORT_DOUBLE)

    def test_constants(self):
        rm = RM.RM_TowardsZero
        assert isinstance(rm, RM)
        assert isinstance(rm, claripy.ast.Base)
        assert rm.op == "RMV"
        assert rm.args == ("RM_TowardsZero",)
        assert rm.concrete_value is rm
        assert not rm.symbolic
        assert RM.default() is RM.RM_NearestTiesEven
        assert len({RM.RM_TowardsZero, RM.RM_NearestTiesEven, RM.RM_TowardsZero}) == 2

        add = claripy.fpAdd(rm, self.x, self.y)
        assert add.args[2] is rm
        assert "RM.RM_TowardsZero" in repr(add)

    def test_symbolic(self):
        rm = RMS("rm", explicit_name=True)
        assert isinstance(rm, RM)
        assert rm.op == "RMS"
        assert rm.args == ("rm",)
        assert rm.symbolic
        assert rm.concrete_value is None

        add = claripy.fpAdd(rm, self.x, self.y)
        assert add.args[2] is rm
        assert "rm" in add.variables

        for expr in (
            claripy.fpSqrt(rm, self.x),
            claripy.fpFMA(rm, self.x, self.y, self.x),
            claripy.fpRoundToIntegral(rm, self.x),
            claripy.fpToSBV(rm, self.x, 32),
            claripy.fpToFP(rm, self.x, claripy.FSORT_FLOAT),
            self.x.to_fp(claripy.FSORT_FLOAT, rm),
            claripy.BVS("b", 64).val_to_fp(FSORT_DOUBLE, rm=rm),
        ):
            assert "rm" in expr.variables

    def test_if(self):
        c = claripy.BoolS("c")
        selected = claripy.If(c, RM.RM_TowardsZero, RMS("rm", explicit_name=True))
        assert isinstance(selected, RM)
        assert selected.op == "If"

        assert claripy.If(claripy.true(), RM.RM_TowardsZero, RM.RM_NearestTiesEven) is RM.RM_TowardsZero

        # An operation folds once its rounding mode is constant.
        rounded = claripy.fpRoundToIntegral(
            claripy.If(claripy.true(), RM.RM_TowardsZero, RM.RM_NearestTiesEven),
            claripy.FPV(2.7, FSORT_DOUBLE),
        )
        assert rounded.concrete_value == 2.0

    def test_equality(self):
        rm = RMS("rm", explicit_name=True)
        assert claripy.is_true(RM.RM_TowardsZero != RM.RM_NearestTiesEven)
        assert claripy.is_true(rm == RMS("rm", explicit_name=True))
        assert (rm == RM.RM_TowardsZero).op == "__eq__"

    def test_solving(self):
        rm = RMS("rm", explicit_name=True)
        s = claripy.SolverZ3()
        s.add(claripy.fpRoundToIntegral(rm, claripy.FPV(2.7, FSORT_DOUBLE)) == claripy.FPV(2.0, FSORT_DOUBLE))
        s.add(claripy.fpRoundToIntegral(rm, claripy.FPV(-2.7, FSORT_DOUBLE)) == claripy.FPV(-2.0, FSORT_DOUBLE))
        assert s.eval(rm, 5) == [RM.RM_TowardsZero]
        assert s.eval(rm, 5)[0] is RM.RM_TowardsZero
        assert s.solution(rm, RM.RM_TowardsZero)
        assert not s.solution(rm, RM.RM_TowardsNegativeInf)
        assert s.batch_eval([rm], 5)[0][0] is RM.RM_TowardsZero

    def test_pickle(self):
        rm = RMS("rm", explicit_name=True)
        selected = claripy.If(claripy.BoolS("c", explicit_name=True), RM.RM_TowardsZero, rm)
        for expr in (
            rm,
            RM.RM_TowardsPositiveInf,
            selected,
            claripy.fpAdd(selected, self.x, self.y),
            claripy.fpAdd(RM.RM_TowardsZero, self.x, self.y),
        ):
            assert pickle.loads(pickle.dumps(expr)) is expr


if __name__ == "__main__":
    unittest.main()
