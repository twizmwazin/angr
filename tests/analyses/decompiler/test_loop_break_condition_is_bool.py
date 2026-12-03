#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import types
import unittest

import archinfo

from angr import claripy
from angr.ailment import Manager
from angr.ailment.expression import Call, Const, UnaryOp
from angr.ailment.statement import ConditionalJump
from angr.analyses.decompiler.condition_processor import ConditionProcessor
from angr.analyses.decompiler.structuring.structurer_base import StructurerBase


class TestLoopBreakConditionIsBool(unittest.TestCase):
    def _break_node(self, loop_successor: int):
        manager = Manager()
        cond_proc = ConditionProcessor(archinfo.ArchAMD64(), manager)
        call = Call(manager.next_atom(), "f", bits=1, ins_addr=0x1000)
        jump = ConditionalJump(
            manager.next_atom(),
            call,
            Const(manager.next_atom(), 0x2000, 64),
            Const(manager.next_atom(), 0x3000, 64),
            ins_addr=0x1000,
        )
        structurer = types.SimpleNamespace(cond_proc=cond_proc)
        return cond_proc, call, StructurerBase._loop_create_break_node(structurer, jump, {loop_successor})

    def test_break_on_true_target(self):
        cond_proc, call, node = self._break_node(0x2000)
        assert isinstance(node.condition, claripy.ast.Bool)
        assert cond_proc.convert_claripy_bool_ast(node.condition).likes(call)
        negated = cond_proc.convert_claripy_bool_ast(claripy.Not(node.condition))
        assert isinstance(negated, UnaryOp) and negated.op == "Not" and negated.operand.likes(call)

    def test_break_on_false_target(self):
        # the break condition is !f(); it used to be the bit-vector ~f(), which is not a negation in C
        cond_proc, call, node = self._break_node(0x3000)
        assert isinstance(node.condition, claripy.ast.Bool)
        cond = cond_proc.convert_claripy_bool_ast(node.condition)
        assert isinstance(cond, UnaryOp) and cond.op == "Not" and cond.operand.likes(call)
        assert cond_proc.convert_claripy_bool_ast(claripy.Not(node.condition)).likes(call)


if __name__ == "__main__":
    unittest.main()
