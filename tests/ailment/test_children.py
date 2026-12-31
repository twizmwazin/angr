# pylint:disable=missing-class-docstring,no-self-use
"""``.children`` on AIL expressions and statements, and the built-in algorithms that are written on top of it."""

from __future__ import annotations

import unittest

from angr.ailment import BinaryOpKind, Manager, UnaryOpKind
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    Call,
    Const,
    Convert,
    Load,
    MultiStatementExpression,
    Register,
    Struct,
    Symbol,
    Tmp,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import (
    CAS,
    Assignment,
    ConditionalJump,
    Jump,
    Label,
    NoOp,
    Return,
    SideEffectStatement,
    Store,
)


def _vvar(idx: int, varid: int) -> VirtualVariable:
    return VirtualVariable(idx, varid, 64, VirtualVariableCategory.REGISTER, oident=16)


class TestExpressionChildren(unittest.TestCase):
    def test_leaves_have_no_children(self):
        for leaf in (Const(1, 1, 64), Tmp(2, 0, 64), Register(3, 16, 64), Symbol(4, "memcpy"), _vvar(5, 1)):
            assert leaf.children == ()

    def test_operands(self):
        a, b = Const(1, 1, 64), Tmp(2, 0, 64)
        assert UnaryOp(3, UnaryOpKind.Not, a).children == (a,)
        assert BinaryOp(4, BinaryOpKind.Add, [a, b]).children == (a, b)
        # cond, iftrue, iffalse
        assert ITE(5, a, b, Const(6, 2, 64)).children == (a, b, Const(6, 2, 64))

    def test_optional_operands_are_included_when_present(self):
        addr, guard, alt = Tmp(1, 0, 64), Tmp(2, 1, 1), Const(3, 0, 32)
        assert Load(4, addr, 4, "Iend_LE").children == (addr,)
        assert Load(5, addr, 4, "Iend_LE", guard=guard, alt=alt).children == (addr, guard, alt)

        rm = Const(6, 0, 32)
        operand = Tmp(7, 2, 64)
        assert Convert(8, 64, 32, False, operand).children == (operand,)
        assert Convert(9, 64, 32, False, operand, rounding_mode=rm).children == (operand, rm)
        assert BinaryOp(10, BinaryOpKind.AddF, [operand, operand], rounding_mode=rm).children == (operand, operand, rm)

    def test_call(self):
        target, arg = Const(1, 0x400000, 64), _vvar(2, 1)
        assert Call(3, target).children == (target,)
        assert Call(4, target, args=[arg, Const(5, 7, 64)]).children == (target, arg, Const(5, 7, 64))

    def test_containers(self):
        x, y = Const(1, 1, 32), Const(2, 2, 32)
        assert Struct(3, "S", {0: x, 4: y}, {"x": 0, "y": 4}, 64).children == (x, y)

    def test_nested_statements_are_children(self):
        stmt = Assignment(1, Tmp(2, 0, 64), Const(3, 1, 64))
        expr = Tmp(4, 0, 64)
        assert MultiStatementExpression(5, [stmt], expr).children == (stmt, expr)

    def test_has_atom_searches_every_child(self):
        atom = _vvar(1, 1)
        other = _vvar(2, 2)
        assert atom.has_atom(atom)
        assert not other.has_atom(atom)
        assert BinaryOp(3, BinaryOpKind.Add, [Const(4, 1, 64), UnaryOp(5, UnaryOpKind.Not, atom)]).has_atom(atom)
        # optional operands, call targets and nested statements are searched like any other child
        assert Load(6, Const(7, 0, 64), 8, "Iend_LE", guard=atom).has_atom(atom)
        assert Call(8, atom).has_atom(atom)
        assert Struct(9, "S", {0: atom}, {"x": 0}, 64).has_atom(atom)
        assert MultiStatementExpression(10, [Assignment(11, Tmp(12, 0, 64), atom)], Const(13, 0, 64)).has_atom(atom)
        # identity=True needs the same idx; identity=False only the same shape
        twin = _vvar(99, 1)
        assert not UnaryOp(14, UnaryOpKind.Not, atom).has_atom(twin)
        assert UnaryOp(14, UnaryOpKind.Not, atom).has_atom(twin, identity=False)


class TestStatementChildren(unittest.TestCase):
    def test_children(self):
        a, b, c = Tmp(1, 0, 64), Const(2, 1, 64), Tmp(3, 1, 1)
        assert Label(4, "label").children == ()
        assert NoOp(5).children == ()
        assert Assignment(6, a, b).children == (a, b)
        assert Store(7, a, b, 8, "Iend_LE").children == (a, b)
        assert Store(8, a, b, 8, "Iend_LE", guard=c).children == (a, b, c)
        assert Jump(9, b).children == (b,)
        assert ConditionalJump(10, c, b, None).children == (c, b)
        assert ConditionalJump(11, c, b, Const(12, 2, 64)).children == (c, b, Const(12, 2, 64))
        assert SideEffectStatement(13, Call(14, b), ret_expr=a).children == (Call(14, b), a)
        assert Return(15, [a, b]).children == (a, b)
        assert CAS(16, a, b, None, b, None, a, None, "Iend_LE").children == (a, b, b, a)
        hi = Const(17, 3, 64)
        assert CAS(18, a, b, hi, b, hi, a, a, "Iend_LE").children == (a, b, hi, b, hi, a, a)

    def test_has_atom(self):
        atom = _vvar(1, 1)
        stmt = Store(2, Tmp(3, 0, 64), BinaryOp(4, BinaryOpKind.Add, [atom, Const(5, 1, 64)]), 8, "Iend_LE")
        assert stmt.has_atom(atom)
        assert not stmt.has_atom(_vvar(6, 2))
        assert not Label(7, "label").has_atom(atom)

    def test_replace_keeps_shape_and_shares_unchanged_children(self):
        old, new = _vvar(1, 1), Const(2, 5, 64)
        addr, guard = Tmp(3, 0, 64), Tmp(4, 1, 1)
        stmt = Store(5, addr, old, 8, "Iend_LE", guard=guard, ins_addr=0x1000)
        replaced, new_stmt = stmt.replace(old, new)
        assert replaced
        assert isinstance(new_stmt, Store)
        assert new_stmt.idx == stmt.idx
        assert new_stmt.tags == {"ins_addr": 0x1000}
        assert (new_stmt.size, new_stmt.endness) == (8, "Iend_LE")
        assert new_stmt.children == (addr, new, guard)
        assert stmt.replace(_vvar(6, 2), new) == (False, stmt)

        # absent optional operands stay absent, present ones can be replaced
        cjump = ConditionalJump(7, old, None, Const(8, 0x10, 64), false_target_idx=2)
        replaced, new_cjump = cjump.replace(old, new)
        assert replaced
        assert new_cjump.true_target is None
        assert (new_cjump.condition, new_cjump.false_target, new_cjump.false_target_idx) == (new, Const(8, 0x10, 64), 2)
        assert CAS(9, addr, old, None, old, None, addr, None, "Iend_LE").replace(old, new)[1].children == (
            addr,
            new,
            new,
            addr,
        )

    def test_deep_copy_renumbers_every_node(self):
        manager = Manager()
        manager.atom_ctr = 100
        stmt = ConditionalJump(
            1, BinaryOp(2, BinaryOpKind.CmpEQ, [Tmp(3, 0, 64), Const(4, 0, 64)]), Const(5, 0x10, 64), None
        )
        copy = stmt.deep_copy(manager)
        assert copy.likes(stmt)
        assert copy.false_target is None
        # the statement takes the first fresh index, then its children in order
        assert copy.idx == 100
        assert [child.idx for child in copy.children] == [101, 104]
        assert [child.idx for child in copy.condition.children] == [102, 103]


if __name__ == "__main__":
    unittest.main()
