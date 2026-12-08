#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

from angr.ailment.expression import BinaryOp, BinaryOpKind, Call, Const, VirtualVariable, VirtualVariableCategory
from angr.go.optimization_passes.builtin_rewriter import GoBuiltinRewriter


class _FakeRewriter:
    """Just enough of a GoBuiltinRewriter for rewrite_binop on a runtime.cmpstring result."""

    _string_bits = 128

    def callee_name(self, call: Call) -> str | None:  # pylint:disable=unused-argument
        return "runtime.cmpstring"

    def compare(self, op: str, lhs, rhs, bits, tags):  # pylint:disable=unused-argument
        return op, lhs, rhs


def _cmpstring_compared_to_zero(op: BinaryOpKind) -> BinaryOp:
    a = VirtualVariable(1, 1, 128, VirtualVariableCategory.STACK, oident=0)
    b = VirtualVariable(2, 2, 128, VirtualVariableCategory.STACK, oident=16)
    call = Call(3, Const(4, 0x401000, 64), args=[a, b], bits=64)
    return BinaryOp(5, op, [call, Const(6, 0, 64)], bits=1)


class TestGoCmpstringRewrite(unittest.TestCase):
    def test_signed_comparison_orders_the_strings(self):
        for op, base_op in (
            (BinaryOpKind.CmpLTS, BinaryOpKind.CmpLT),
            (BinaryOpKind.CmpLES, BinaryOpKind.CmpLE),
            (BinaryOpKind.CmpGTS, BinaryOpKind.CmpGT),
            (BinaryOpKind.CmpGES, BinaryOpKind.CmpGE),
        ):
            with self.subTest(op=op):
                r = GoBuiltinRewriter.rewrite_binop(_FakeRewriter(), _cmpstring_compared_to_zero(op))
                assert r is not None and r[0] == base_op

    def test_equality_is_signedness_agnostic(self):
        for op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE):
            with self.subTest(op=op):
                r = GoBuiltinRewriter.rewrite_binop(_FakeRewriter(), _cmpstring_compared_to_zero(op))
                assert r is not None and r[0] == op

    def test_unsigned_comparison_is_not_a_string_order(self):
        # cmpstring returns -1, 0, or 1. compared unsigned, -1 is the largest value: cmpstring(a, b) >u 0 is a != b,
        # not a > b
        for op in (BinaryOpKind.CmpLT, BinaryOpKind.CmpLE, BinaryOpKind.CmpGT, BinaryOpKind.CmpGE):
            with self.subTest(op=op):
                assert GoBuiltinRewriter.rewrite_binop(_FakeRewriter(), _cmpstring_compared_to_zero(op)) is None


if __name__ == "__main__":
    unittest.main()
