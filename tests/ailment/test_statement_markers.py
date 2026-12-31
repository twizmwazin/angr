# pylint: disable=missing-class-docstring,no-self-use,protected-access
"""Smoke tests for the Statement marker classes.

Locks in the variant coverage and the metaclass dispatch contract for
all 10 Statement variants in ``angr.ailment.statement``.
"""

from __future__ import annotations

import copy
import pickle
import unittest

import angr.ailment.expression as eu  # expression markers
import angr.ailment.statement as su  # statement markers
from angr.rustylib.ailment import Block, Statement, StatementKind  # pylint:disable=import-error,no-name-in-module


class TestStatementMarkers(unittest.TestCase):
    """Per-variant construction + ``isinstance`` dispatch + roundtrip."""

    def _roundtrip(self, stmt) -> Statement:
        return Statement.from_bytes(stmt.to_bytes())

    def _atoms(self):
        return (
            eu.Register(0, 16, 64),
            eu.Const(1, 42, 64),
            eu.Const(2, 0x1000, 64),
        )

    def test_assignment(self):
        dst, src, _ = self._atoms()
        a = su.Assignment(0, dst, src, ins_addr=0x100)
        assert a.kind == StatementKind.Assignment
        assert isinstance(a, su.Assignment)
        assert not isinstance(a, su.WeakAssignment)
        assert dict(a.tags)["ins_addr"] == 0x100

    def test_weak_assignment(self):
        dst, src, _ = self._atoms()
        wa = su.WeakAssignment(0, dst, src)
        assert isinstance(wa, su.WeakAssignment)
        assert not isinstance(wa, su.Assignment)

    def test_label(self):
        lbl = su.Label(0, "L1")
        assert isinstance(lbl, su.Label) and lbl.name == "L1"

    def test_store(self):
        _, _, addr = self._atoms()
        data = eu.Const(1, 7, 32)
        st = su.Store(2, addr, data, 4, "Iend_LE")
        assert isinstance(st, su.Store)
        assert st.size == 4 and st.endness == "Iend_LE"
        assert st.guard is None and "offset" not in dict(st.tags)

    def test_jump(self):
        _, _, addr = self._atoms()
        j = su.Jump(0, addr)
        assert isinstance(j, su.Jump)
        assert j.target_idx == 0

    def test_conditional_jump(self):
        dst, src, addr = self._atoms()
        cond = eu.BinaryOp(0, eu.BinaryOpKind.CmpEQ, (dst, src))
        cj = su.ConditionalJump(1, cond, addr, addr)
        assert isinstance(cj, su.ConditionalJump)
        assert cj.true_target_idx == 0 and cj.false_target_idx == 0

    def test_side_effect_statement(self):
        dst, _, _ = self._atoms()
        ses = su.SideEffectStatement(0, dst)
        assert isinstance(ses, su.SideEffectStatement)
        assert ses.ret_expr is None and ses.fp_ret_expr is None

    def test_return(self):
        dst, src, _ = self._atoms()
        r = su.Return(0, [dst, src])
        assert isinstance(r, su.Return) and len(r.ret_exprs) == 2

    def test_cas(self):
        _, _, addr = self._atoms()
        c1 = eu.Const(1, 1, 32)
        c2 = eu.Const(2, 0, 32)
        cas = su.CAS(0, addr, c1, None, c1, None, c2, None, "Iend_LE")
        assert isinstance(cas, su.CAS) and cas.endness == "Iend_LE"

    def test_dirty_statement(self):
        dst, _, _ = self._atoms()
        dirty_e = eu.DirtyExpression(0, "helper_x86_cf", [dst], bits=32)
        ds = su.DirtyStatement(1, dirty_e)
        assert isinstance(ds, su.DirtyStatement)
        assert ds.dirty is not None

    def test_metaclass_does_not_match_unrelated(self):
        lbl = su.Label(0, "L")
        for marker in [
            su.Assignment,
            su.WeakAssignment,
            su.Store,
            su.Jump,
            su.ConditionalJump,
            su.SideEffectStatement,
            su.Return,
            su.CAS,
            su.DirtyStatement,
        ]:
            assert not isinstance(lbl, marker), f"Label matched {marker.__name__}"

    def test_variant_classes(self):
        """A statement is always an instance of the class for its variant, however it reached Python."""
        dst, src, addr = self._atoms()
        stmts = [
            su.Assignment(0, dst, src),
            su.WeakAssignment(0, dst, src),
            su.Label(0, "L"),
            su.Store(0, addr, src, 8, "Iend_LE"),
            su.Jump(0, addr),
            su.ConditionalJump(0, src, addr, None),
            su.SideEffectStatement(0, eu.Call(0, addr)),
            su.Return(0, [src]),
            su.CAS(0, addr, src, None, src, None, dst, None, "Iend_LE"),
            su.DirtyStatement(0, eu.DirtyExpression(0, "h", [dst], bits=32)),
            su.NoOp(None),
            su.IncompleteSwitchCaseHeadStatement(0, src, []),
        ]
        assert {type(s) for s in stmts} == set(Statement.__subclasses__())
        for s in stmts:
            assert type(s).__bases__ == (Statement,)
            assert type(s).__name__ == s.kind_name
            assert type(s)._kind == s.kind
            for other in (self._roundtrip(s), pickle.loads(pickle.dumps(s)), copy.copy(s)):
                assert type(other) is type(s), f"{type(other).__name__} is not {type(s).__name__}"
                assert other.to_bytes() == s.to_bytes()
        assert su.Statement is Statement
        block = Block(0x1000, 0, statements=stmts)
        assert [type(s) for s in block.statements] == [type(s) for s in stmts]
        with self.assertRaises(TypeError):
            Statement()
        with self.assertRaises(TypeError):
            type("MyLabel", (su.Label,), {})

    def test_hash_and_eq(self):
        dst, src, _ = self._atoms()
        a1 = su.Assignment(0, dst, src)
        a2 = su.Assignment(0, dst, src)
        assert a1 == a2
        assert hash(a1) == hash(a2)

    def test_hash_and_eq_distinct_operands(self):
        """Same as above but with separately constructed operands.

        Sharing ``dst``/``src`` between the two statements makes every
        descendant ``idx`` match, so the equal-implies-equal-hash contract
        holds no matter how ``__eq__`` and ``__hash__`` treat ``idx``.
        Building the operands twice is what actually exercises it -- see
        ``test_hash_eq_contract.py`` for the full per-variant sweep.
        """
        a1 = su.Assignment(0, eu.Register(0, 16, 64), eu.Const(1, 42, 64))
        a2 = su.Assignment(0, eu.Register(2, 16, 64), eu.Const(3, 42, 64))
        assert a1.likes(a2), "structurally alike -- only the operand idx differ"
        if a1 == a2:
            assert hash(a1) == hash(a2)

    def test_roundtrip_all_variants(self):
        """Every Statement variant must round-trip through to_bytes/from_bytes."""
        dst, src, addr = self._atoms()
        data = eu.Const(1, 7, 32)
        cond = eu.BinaryOp(0, eu.BinaryOpKind.CmpEQ, (dst, src))
        dirty_e = eu.DirtyExpression(0, "h", [dst], bits=32)

        stmts = [
            su.Assignment(0, dst, src),
            su.WeakAssignment(0, dst, src),
            su.Label(0, "L"),
            su.Store(0, addr, data, 4, "Iend_LE"),
            su.Jump(0, addr),
            su.ConditionalJump(0, cond, addr, addr),
            su.SideEffectStatement(0, dst),
            su.Return(0, [dst]),
            su.CAS(0, addr, dst, None, dst, None, dst, None, "Iend_LE"),
            su.DirtyStatement(0, dirty_e),
        ]
        for s in stmts:
            r = self._roundtrip(s)
            assert r.kind == s.kind, f"kind mismatch: {s.kind} != {r.kind}"


if __name__ == "__main__":
    unittest.main()
