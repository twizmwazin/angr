# pylint:disable=missing-class-docstring,no-self-use
"""AIL constructors take the tags as a whole ``Tags`` object (``tags=old.tags`` or ``tags=Tags(ins_addr=...)``);
individual tags are not accepted as keyword arguments."""

from __future__ import annotations

import unittest

import pytest

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Load, Tmp, UnaryOp, UnaryOpKind
from angr.ailment.statement import Assignment, Jump, NoOp, Store
from angr.rustylib.ailment import Tags


class TestTagsArgument(unittest.TestCase):
    def test_expression_tags_object(self):
        old = Const(1, 1, 64, tags=Tags(ins_addr=0x1000, reg_name="rax", custom=[1, 2]))
        new = Const(2, 2, 64, tags=old.tags)
        assert new.tags == old.tags
        assert new.tags == {"ins_addr": 0x1000, "reg_name": "rax", "custom": [1, 2]}
        # the new expression owns its tags
        assert new.tags is not old.tags

    def test_statement_tags_object(self):
        old = Assignment(1, Tmp(2, 0, 64), Const(3, 1, 64), tags=Tags(ins_addr=0x1000, vex_stmt_idx=3))
        new = Jump(4, Const(5, 0x2000, 64), tags=old.tags)
        assert new.tags == {"ins_addr": 0x1000, "vex_stmt_idx": 3}
        assert NoOp(6, tags=old.tags).tags == old.tags

    def test_tags_mapping(self):
        assert Const(1, 1, 64, tags={"ins_addr": 0x1000}).tags == {"ins_addr": 0x1000}
        assert Const(1, 1, 64, tags=Tags({"ins_addr": 0x1000})).tags == {"ins_addr": 0x1000}
        assert Const(1, 1, 64, tags=None).tags == {}
        assert Const(1, 1, 64, tags={}).tags == {}
        with pytest.raises(TypeError):
            Const(1, 1, 64, tags=5)  # pyright: ignore[reportArgumentType]

    def test_keyword_tags_rejected(self):
        with pytest.raises(TypeError):
            Const(1, 1, 64, ins_addr=0x1000)  # pyright: ignore[reportCallIssue]
        with pytest.raises(TypeError):
            NoOp(1, ins_addr=0x1000)  # pyright: ignore[reportCallIssue]

    def test_tags_constructor(self):
        assert Tags() == {}
        assert Tags(ins_addr=0x1000, custom="x") == {"ins_addr": 0x1000, "custom": "x"}
        assert Tags({"ins_addr": 0x1000}, ins_addr=0x2000, reg_name="rax") == {"ins_addr": 0x2000, "reg_name": "rax"}
        assert Tags(ins_addr=None) == {}
        # ``mapping`` is positional-only, so it is usable as a tag name
        assert Tags(mapping=1) == {"mapping": 1}

    def test_merged_tags(self):
        old = Const(1, 1, 64, tags=Tags(ins_addr=0x1000, reg_name="rax"))
        new = Const(2, 2, 64, tags=old.tags | Tags(ins_addr=0x2000, uninitialized=True))
        assert new.tags == {"ins_addr": 0x2000, "reg_name": "rax", "uninitialized": True}
        assert old.tags == {"ins_addr": 0x1000, "reg_name": "rax"}
        # a merged tags object works the same way
        merged = Const(3, 3, 64, tags=old.tags | {"ins_addr": 0x3000})
        assert merged.tags == {"ins_addr": 0x3000, "reg_name": "rax"}

    def test_constructors_with_optional_arguments(self):
        tags = Const(1, 1, 64, tags=Tags(ins_addr=0x1000)).tags
        a, b = Const(2, 1, 64), Const(3, 2, 64)
        assert UnaryOp(4, UnaryOpKind.Neg, a, tags=tags).tags == tags
        assert UnaryOp(4, UnaryOpKind.Neg, a, bits=64, tags=tags).tags == tags
        assert BinaryOp(5, BinaryOpKind.Add, (a, b), tags=tags).tags == tags
        assert BinaryOp(5, BinaryOpKind.Add, (a, b), False, bits=64, tags=tags).tags == tags
        assert Load(6, a, 8, "Iend_LE", tags=tags).tags == tags
        assert Store(7, a, b, 8, "Iend_LE", tags=tags).tags == tags


if __name__ == "__main__":
    unittest.main()
