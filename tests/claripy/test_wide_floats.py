from __future__ import annotations

import pickle
import unittest

from angr import claripy

RM = claripy.fp.RM
ONE_X87 = 0x3FFF_8000_0000_0000_0000
ONE_QUAD = 0x3FFF << 112


class TestWideFloats(unittest.TestCase):
    """The 80-bit x87 and 128-bit IEEE formats, next to FSORT_FLOAT and FSORT_DOUBLE."""

    SORTS = ((claripy.FSORT_X87, 80, ONE_X87), (claripy.FSORT_QUAD, 128, ONE_QUAD))

    def test_sorts(self):
        for sort, size, _ in self.SORTS:
            assert sort.length == size
            assert claripy.fp.FSort.from_size(size) == sort
            assert pickle.loads(pickle.dumps(sort)) == sort
            assert repr(sort) == f"FSORT_{size}"
        assert (claripy.FSORT_X87.exponent, claripy.FSORT_X87.mantissa) == (15, 63)
        assert (claripy.FSORT_QUAD.exponent, claripy.FSORT_QUAD.mantissa) == (15, 112)
        assert claripy.FSORT_X87 != claripy.FSORT_QUAD
        with self.assertRaises(claripy.ClaripyOperationError):
            claripy.fp.FSort.from_size(16)

    def test_constants_and_bits(self):
        for sort, size, one_bits in self.SORTS:
            one = claripy.FPV(1.0, sort)
            assert one.sort == sort
            assert one.length == size
            assert one.concrete_value == 1.0
            assert one.args == (1.0, sort)
            assert one.raw_to_bv().concrete_value == one_bits
            assert claripy.simplify(claripy.BVV(one_bits, size).raw_to_fp()) is one
            assert claripy.fpToFP(claripy.BVV(one_bits, size), sort) is one
            assert claripy.BVS("b", size).raw_to_fp().sort == sort
            assert claripy.BVV(7, 32).val_to_fp(sort).concrete_value == 7.0
            assert (one + one).val_to_bv(8).concrete_value == 2
            assert claripy.FPV(2.5, claripy.FSORT_DOUBLE).to_fp(sort) is claripy.FPV(2.5, sort)

    def test_arithmetic_is_wider_than_a_double(self):
        for sort, _, _ in self.SORTS:
            third = claripy.FPV(1.0, sort) / 3.0
            assert third.op == "FPV"
            # The nearest double, but not that double
            assert third.concrete_value == 1 / 3
            assert third is not claripy.FPV(1 / 3, sort)
            assert claripy.is_true(third * 3.0 == 1.0)
            assert claripy.is_true(third > 1 / 3)
            assert claripy.is_true(third.to_fp(claripy.FSORT_DOUBLE) == 1 / 3)
            assert claripy.is_true(claripy.fpSqrt(claripy.FPV(6.25, sort)) == 2.5)
            assert claripy.is_true(claripy.fpIsNaN(claripy.FPV(float("nan"), sort)))
            assert claripy.is_true(claripy.fpIsInf(claripy.FPV(1.0, sort) / 0.0))

    def test_repr(self):
        x87, quad = claripy.FSORT_X87, claripy.FSORT_QUAD
        assert repr(claripy.FPV(1.5, x87)) == "<FP80 FPV(1.5)>"
        assert repr(claripy.FPV(-0.0, quad)) == "<FP128 FPV(-0.0)>"
        assert repr(claripy.FPV(1e22, quad)) == "<FP128 FPV(1e+22)>"
        assert repr(claripy.FPV(float("-inf"), x87)) == "<FP80 FPV(-inf)>"
        assert repr(claripy.FPV(float("nan"), x87)) == "<FP80 FPV(nan)>"
        # The shortest digits that identify the value in its own format
        assert repr(claripy.FPV(1.0, x87) / 10.0) == "<FP80 FPV(0.1)>"
        assert repr(claripy.FPV(0.1, x87)) == "<FP80 FPV(0.10000000000000000555)>"
        assert repr(claripy.FPV(1.0, quad) / 3.0) == f"<FP128 FPV(0.{'3' * 34})>"
        assert claripy.FPS("x", x87, explicit_name=True).dbg_repr() == "<FP80 FPS(x, FSORT_80)>"

    def test_pickle_is_exact(self):
        for sort, _, _ in self.SORTS:
            x = claripy.FPS("x", sort)
            third = claripy.FPV(1.0, sort) / 3.0
            for expr in (third, x + third, claripy.fpToIEEEBV(x), claripy.FPV(float("nan"), sort)):
                assert pickle.loads(pickle.dumps(expr)) is expr
        single = claripy.FPV(1.5, claripy.FSORT_FLOAT)
        assert pickle.loads(pickle.dumps(single)) is single

    def test_solver(self):
        for sort, size, one_bits in self.SORTS:
            x = claripy.FPS("x", sort)
            third = claripy.FPV(1.0, sort) / 3.0
            s = claripy.Solver()
            s.add(x * 3.0 == 1.0)
            s.add(x < 1.0)
            assert s.satisfiable()
            # More than one value can round to 1.0 when tripled
            assert third.raw_to_bv().concrete_value in s.eval(x.raw_to_bv(), 4)
            s.add(x == third)
            assert s.eval(x.raw_to_bv(), 2) == [third.raw_to_bv().concrete_value]
            assert s.eval(x, 1) == [1 / 3]

            raw = claripy.BVS("raw", size)
            s = claripy.Solver()
            s.add(raw.raw_to_fp() == 1.0)
            s.add(raw.raw_to_fp().raw_to_bv() == raw)
            assert s.eval(raw, 2) == [one_bits]

    def test_x87_integer_bit(self):
        # The integer bit is not part of the value: it is ignored when read and canonical when written
        unnormal = claripy.simplify(claripy.BVV(ONE_X87 & ~(1 << 63), 80).raw_to_fp())
        assert unnormal is claripy.FPV(1.0, claripy.FSORT_X87)
        assert claripy.BVV(1, 80).raw_to_fp().raw_to_bv().concrete_value == 1
        with self.assertRaises(claripy.ClaripyError):
            claripy.fpToFP(claripy.BVV(0, 79), claripy.FSORT_X87)


if __name__ == "__main__":
    unittest.main()
