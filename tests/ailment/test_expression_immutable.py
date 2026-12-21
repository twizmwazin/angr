# pylint:disable=missing-class-docstring,no-self-use
"""AIL expressions are immutable from Python: a changed expression is a copy made by copy_with()."""

from __future__ import annotations

import unittest

import pytest

from angr.ailment.expression import (
    ITE,
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Load,
    Register,
    StackBaseOffset,
    Tmp,
    UnaryOp,
    UnaryOpKind,
)


class TestExpressionImmutable(unittest.TestCase):
    def test_fields_and_tags_are_read_only(self):
        expr = BinaryOp(1, BinaryOpKind.Add, [Tmp(2, 0, 64), Const(3, 1, 64)], ins_addr=0x1000)
        for name, value in (
            ("idx", 9),
            ("bits", 32),
            ("depth", 5),
            ("operands", [Tmp(4, 1, 64), Const(5, 2, 64)]),
            ("tags", {}),
        ):
            with pytest.raises(AttributeError):
                setattr(expr, name, value)
        with pytest.raises(AttributeError):
            Const(1, 1, 64).value = 2
        for mutate in (
            lambda tags: tags.__setitem__("ins_addr", 0x2000),
            lambda tags: tags.__delitem__("ins_addr"),
            lambda tags: tags.update({"ins_addr": 0x2000}),
            lambda tags: tags.pop("ins_addr"),
            lambda tags: tags.setdefault("x", 1),
        ):
            with pytest.raises(TypeError):
                mutate(expr.tags)
        assert expr.tags == {"ins_addr": 0x1000}
        # a copy of the tags is an ordinary writable mapping
        tags = expr.tags.copy()
        tags["x"] = 1
        assert expr.tags == {"ins_addr": 0x1000}

    def test_copy_with(self):
        expr = BinaryOp(1, BinaryOpKind.Add, [Tmp(2, 0, 64), Const(3, 1, 64)], ins_addr=0x1000)
        new_expr = expr.copy_with(operands=[Tmp(2, 0, 64), Const(4, 2, 64)], tags={**expr.tags, "ins_addr": 0x2000})
        assert new_expr is not expr
        assert new_expr.idx == expr.idx
        assert new_expr.operands[1].value == 2
        assert new_expr.tags == {"ins_addr": 0x2000}
        assert expr.operands[1].value == 1
        assert expr.tags == {"ins_addr": 0x1000}
        assert expr.copy_with() == expr

        const = Const(1, 1, 64)
        assert const.copy_with(value=2) == Const(1, 2, 64)
        assert hash(const.copy_with(value=2)) == hash(Const(1, 2, 64))
        assert const.copy_with(idx=7, bits=32) == Const(7, 1, 32)
        assert const.value == 1

        ite = ITE(1, Const(2, 1, 1), Const(3, 2, 64), Const(4, 3, 64))
        new_ite = ite.copy_with(cond=Tmp(5, 0, 1), iftrue=Tmp(6, 1, 64))
        assert (new_ite.cond, new_ite.iftrue, new_ite.iffalse) == (Tmp(5, 0, 1), Tmp(6, 1, 64), Const(4, 3, 64))
        assert StackBaseOffset(1, 64, -16).copy_with(offset=-8).offset == -8

    def test_copy_with_updates_depth(self):
        neg = UnaryOp(1, UnaryOpKind.Neg, Tmp(2, 0, 64))
        deeper = neg.copy_with(operand=BinaryOp(3, BinaryOpKind.Add, [Tmp(4, 0, 64), Const(5, 1, 64)]))
        assert deeper.depth == neg.depth + 1

    def test_copy_with_takes_fields_that_never_had_a_setter(self):
        assert Tmp(1, 0, 64).copy_with(tmp_idx=3).tmp_idx == 3
        assert Register(1, 16, 64).copy_with(reg_offset=24).reg_offset == 24
        load = Load(1, Const(2, 0x1000, 64), 4, "Iend_LE")
        new_load = load.copy_with(addr=Const(3, 0x2000, 64), endness="Iend_BE", guard=Const(4, 1, 1))
        assert (new_load.addr.value, new_load.endness, new_load.guard.value) == (0x2000, "Iend_BE", 1)
        assert new_load.copy_with(guard=None).guard is None
        assert (load.addr.value, load.endness, load.guard) == (0x1000, "Iend_LE", None)
        call = Call(1, "f", args=[Const(2, 1, 64)], bits=64)
        assert call.copy_with(target="g", args=[]).likes(Call(1, "g", args=[], bits=64))

    def test_copy_with_rejects_unknown_and_foreign_fields(self):
        const = Const(1, 1, 64)
        with pytest.raises(TypeError):
            const.copy_with(bogus=1)
        with pytest.raises(TypeError):
            const.copy_with(depth=3)
        with pytest.raises(AttributeError):
            const.copy_with(operand=Tmp(2, 0, 64))


if __name__ == "__main__":
    unittest.main()
