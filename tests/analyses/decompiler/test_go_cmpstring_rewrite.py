#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

from angr.ailment import Block, Manager
from angr.ailment.expression import BinaryOp, BinaryOpKind, Call, Const, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, Return
from angr.go.optimization_passes.builtin_rewriter import GoBuiltinRewriter
from tests.common import load_project_with_scoped_cfg

from .test_go_decompiler import go_binary, go_func_addrs

# func less(a, b string) bool { return a < b }
BINARY = go_binary("go1.22.5", "builtins")


class TestGoCmpstringRewrite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        addr = go_func_addrs(BINARY, "main.less")["main.less"]
        cls.proj, cfg = load_project_with_scoped_cfg(BINARY, addr, call_tree_depth=1)
        cls.func = cfg.functions[addr]
        cmpstring = cfg.functions.function(name="runtime.cmpstring")
        assert cmpstring is not None
        cls.cmpstring_addr = cmpstring.addr

    def _rewrite(self, op: BinaryOpKind, signed: bool):
        """
        Run GoBuiltinRewriter on ``return runtime.cmpstring(a, b) <op> 0`` in main.less: the returned value, a, and b.
        """
        manager = Manager()
        a = VirtualVariable(manager.next_atom(), 1, 128, VirtualVariableCategory.STACK, oident=8)
        b = VirtualVariable(manager.next_atom(), 2, 128, VirtualVariableCategory.STACK, oident=24)
        call = Call(manager.next_atom(), Const(manager.next_atom(), self.cmpstring_addr, 64), args=[a, b], bits=64)
        cmp = BinaryOp(manager.next_atom(), op, [call, Const(manager.next_atom(), 0, 64)], signed, bits=1)
        result = VirtualVariable(manager.next_atom(), 3, 1, VirtualVariableCategory.REGISTER, oident=16)
        block = Block(
            self.func.addr,
            4,
            statements=[
                Assignment(manager.next_atom(), result, cmp, ins_addr=self.func.addr),
                Return(manager.next_atom(), [result], ins_addr=self.func.addr),
            ],
        )
        graph = networkx.DiGraph()
        graph.add_node(block)
        rewriter = GoBuiltinRewriter(self.func, manager, graph=graph, kb=self.proj.kb)
        out = rewriter.out_graph if rewriter.out_graph is not None else graph
        (out_block,) = out
        return out_block.statements[0].src, a, b

    def test_signed_comparison_orders_the_strings(self):
        for op in (BinaryOpKind.CmpLT, BinaryOpKind.CmpLE, BinaryOpKind.CmpGT, BinaryOpKind.CmpGE):
            with self.subTest(op=op):
                r, a, b = self._rewrite(op, True)
                assert isinstance(r, BinaryOp) and r.op == op and r.signed is False, r
                assert r.operands[0].likes(a) and r.operands[1].likes(b), r

    def test_equality_is_signedness_agnostic(self):
        for op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE):
            with self.subTest(op=op):
                r, a, b = self._rewrite(op, False)
                assert isinstance(r, BinaryOp) and r.op == op, r
                assert r.operands[0].likes(a) and r.operands[1].likes(b), r

    def test_unsigned_comparison_is_not_a_string_order(self):
        # cmpstring returns -1, 0, or 1. compared unsigned, -1 is the largest value: cmpstring(a, b) >u 0 is a != b,
        # not a > b
        for op in (BinaryOpKind.CmpLT, BinaryOpKind.CmpLE, BinaryOpKind.CmpGT, BinaryOpKind.CmpGE):
            with self.subTest(op=op):
                r, _, _ = self._rewrite(op, False)
                assert isinstance(r, BinaryOp) and r.op == op and isinstance(r.operands[0], Call), r


if __name__ == "__main__":
    unittest.main()
