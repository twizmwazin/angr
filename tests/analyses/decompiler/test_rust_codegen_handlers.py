#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest
from unittest import mock

import angr
from angr.ailment import Manager
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    DirtyExpression,
    Insert,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import CAS, DirtyStatement, IncompleteSwitchCaseHeadStatement, Jump, Store, WeakAssignment
from angr.analyses import Decompiler
from angr.analyses.decompiler.structured_codegen.rust import (
    RustExpression,
    RustStructuredCodeGenerator,
    RustTypeCast,
    RustVariable,
    variable_display_name,
)
from angr.analyses.decompiler.structurer_nodes import (
    IncompleteSwitchCaseNode,
    SequenceNode,
)
from angr.rust.sim_type import RustSimTypeInt, RustSimTypeSize, RustSimTypeStrRef
from angr.sim_type import SimTypeBottom
from angr.sim_variable import SimRegisterVariable, SimStackVariable
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

# what the Rust backend emits for a node it has no handler for
PLACEHOLDER = "unsupported instruction"


def _render(node):
    return "".join(chunk for chunk, _ in node.c_repr_chunks())


class TestRustCodegenHandlers(unittest.TestCase):
    """
    _handle_AILBlock() substitutes a placeholder for any statement the backend has no handler for, so a missing
    handler silently drops whatever the statement contained.
    """

    @classmethod
    def setUpClass(cls):
        # any binary will do: we only need a constructed Rust code generator to drive handlers with
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions["main"], cfg=cfg.model, flavor="rust")
        assert dec.codegen is not None
        cls.proj = proj
        cls.codegen = dec.codegen

    def _manager(self):
        return Manager()

    @staticmethod
    def _vvar(m, varid, bits=64, category=VirtualVariableCategory.REGISTER):
        return VirtualVariable(m.next_atom(), varid, bits, category)

    def test_handler_table_covers_everything_the_c_backend_covers(self):
        """A missing handler degrades silently, so guard the whole class rather than one node type at a time."""
        proj = self.proj
        cfg = proj.kb.cfgs.get_most_accurate()
        c_dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions["main"], cfg=cfg, flavor="pseudocode")
        assert c_dec.codegen is not None

        missing = set(c_dec.codegen._handlers) - set(self.codegen._handlers)
        assert not missing, f"Rust backend has no handler for {sorted(str(k) for k in missing)}"

    def test_operators_without_a_renderer_keep_their_operands(self):
        """The operator name is derived from the VEX op, so the renderer table cannot enumerate it."""
        cases = [
            # ARM's division helper counts leading zeros (Iop_ClzNat32 since libVEX 3.27).
            ("armel", "test_division", 0x8678, "ClzNat("),
        ]

        for arch, name, function_addr, rendered in cases:
            with self.subTest(binary=name):
                proj = angr.Project(os.path.join(test_location, arch, name), auto_load_libs=False)
                cfg = proj.analyses.CFGFast(normalize=True, data_references=True, show_progressbar=False)
                proj.analyses.CompleteCallingConventions(recover_variables=True)
                dec = proj.analyses[Decompiler].prep(fail_fast=True)(
                    proj.kb.functions[function_addr], cfg=cfg.model, flavor="rust"
                )
                assert dec.codegen is not None
                text = dec.codegen.text
                assert text is not None

                self.assertIn(rendered, text)
                # the operand used to be discarded, leaving the operator name as bare text
                self.assertNotIn("UnaryOp ", text)
                self.assertNotIn("BinaryOp ", text)

        # CmpORD outside a recognized condition still needs the generic renderer.
        m = self._manager()
        expr = BinaryOp(m.next_atom(), BinaryOpKind.CmpORD, [Const(m.next_atom(), 1, 32), Const(m.next_atom(), 2, 32)])
        self.assertRegex(_render(self.codegen._handle(expr)), r"CmpORD\(1,\s*2\)")

    def test_insert(self):
        m = self._manager()
        expr = Insert(
            m.next_atom(),
            self._vvar(m, 1),
            Const(m.next_atom(), 0, 8),
            self._vvar(m, 2, bits=32),
            "Iend_LE",
        )

        out = _render(self.codegen._handle(expr))
        assert "_INSERT(" in out
        assert PLACEHOLDER not in out

    def test_dirty_statement(self):
        m = self._manager()
        dirty = DirtyExpression(m.next_atom(), "amd64g_dirtyhelper_RDTSC", [], bits=64)
        stmt = DirtyStatement(m.next_atom(), dirty, ins_addr=0x400100)

        out = _render(self.codegen._handle(stmt, is_expr=False))
        assert "amd64g_dirtyhelper_RDTSC" in out
        assert PLACEHOLDER not in out

    def test_weak_assignment(self):
        m = self._manager()
        stmt = WeakAssignment(m.next_atom(), self._vvar(m, 1), self._vvar(m, 2), ins_addr=0x400100)

        out = _render(self.codegen._handle(stmt, is_expr=False))
        assert "=" in out
        assert PLACEHOLDER not in out

    def test_cas(self):
        m = self._manager()
        stmt = CAS(
            m.next_atom(),
            Const(m.next_atom(), 0x1000, 64),
            Const(m.next_atom(), 1, 32),
            None,
            Const(m.next_atom(), 0, 32),
            None,
            self._vvar(m, 2, bits=32),
            None,
            "Iend_LE",
            ins_addr=0x400100,
        )

        out = _render(self.codegen._handle(stmt, is_expr=False))
        assert "atomic_compare_exchange" in out
        assert PLACEHOLDER not in out

    def test_incomplete_switch_case_head_statement(self):
        m = self._manager()
        case_blocks = [Block(0x400200 + i, 1, statements=[]) for i in range(2)]
        stmt = IncompleteSwitchCaseHeadStatement(
            m.next_atom(),
            self._vvar(m, 1),
            [
                (case_blocks[0], 0, 0x400300, None, 0x400210),
                (case_blocks[1], 1, 0x400400, None, 0x400220),
                (None, "default", 0x400500, None, 0x400230),
            ],
            ins_addr=0x400100,
        )

        out = _render(self.codegen._handle(stmt, is_expr=False))
        # every case target has to survive, plus the default
        assert "0x400300" in out
        assert "0x400400" in out
        assert "0x400500" in out
        assert PLACEHOLDER not in out

    def test_incomplete_switch_case_node(self):
        m = self._manager()
        head = Block(
            0x400100, 1, statements=[Jump(m.next_atom(), Const(m.next_atom(), 0x400200, 64), ins_addr=0x400100)]
        )
        cases = [
            SequenceNode(
                0x400200,
                nodes=[
                    Block(
                        0x400200,
                        1,
                        statements=[Jump(m.next_atom(), Const(m.next_atom(), 0x400300, 64), ins_addr=0x400200)],
                    )
                ],
            )
        ]
        node = IncompleteSwitchCaseNode(0x400100, head, cases)

        out = _render(self.codegen._handle(node, is_expr=False))
        assert "incomplete" in out
        assert "0x400200" in out
        assert PLACEHOLDER not in out

    def test_bbbq_rust_flavor_has_no_placeholders(self):
        bin_path = os.path.join(test_location, "x86_64", "bbbq")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x410920, expand_call_tree=False, run_ccc=False)
        proj.analyses.RustSymbolRecovery()
        proj.analyses.TypeDBLoader()
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x410920, cfg=cfg.model, flavor="rust")
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        text = dec.codegen.text
        assert PLACEHOLDER not in text
        # the bit-insertions that used to be dropped are rendered now
        assert "_INSERT(" in text

    def test_unmapped_register_vvar_renders_as_register(self):
        m = self._manager()
        # rsp (offset 48) on AMD64; variable recovery creates no variable for it
        rsp = VirtualVariable(m.next_atom(), 9001, 64, VirtualVariableCategory.REGISTER, oident=48)
        assert _render(self.codegen._handle(rsp)) == "rsp"
        stk = VirtualVariable(m.next_atom(), 9002, 64, VirtualVariableCategory.STACK, oident=-0x20)
        assert _render(self.codegen._handle(stk)) == "vvar_9002"

    def test_fallbacks_never_emit_a_repr(self):
        m = self._manager()
        dirty = DirtyExpression(m.next_atom(), "not an identifier", [], bits=64)
        assert _render(self.codegen._handle(dirty)) == "/* unsupported instruction */"
        assert list(RustExpression._try_c_repr_chunks(Const(m.next_atom(), 1, 64))) == [
            ("/* unsupported instruction */", None)
        ]

    def test_unnamed_variable_is_an_identifier(self):
        # __printf_fp_l: a 1-byte stack variable outside every unified group used to print as its SimVariable repr
        var = SimStackVariable(-0x158, 1, ident="is_36", region=0x4D3920)
        assert variable_display_name(var) == "s_158"
        assert variable_display_name(SimStackVariable(0x10, 8, ident="is_37")) == "arg_10"

    def test_realigned_stack_pointer_is_not_an_ail_repr(self):
        # _dl_runtime_profile_avx512: `and rsp, -0x40; sub rsp, 0x380`, then rsp-relative spills
        bin_path = os.path.join(test_location, "x86_64", "langdetect_rust")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x4C5FA0, expand_call_tree=False, run_ccc=False)
        proj.analyses.RustSymbolRecovery()
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x4C5FA0, cfg=cfg.model, flavor="rust")
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        text = dec.codegen.text
        assert re.search(r"vvar_\d+\{", text) is None
        assert "& -0x40" not in text
        # a later dynamic adjustment of the stack pointer still leaves a register variable
        assert re.search(r"rsp = &v\d+ - v\d+", text) is not None


class TestRustOrderedComparisonSignedness(unittest.TestCase):
    """
    Rust compares with the operands' type, so a signed and an unsigned comparison of the same operands must not print
    the same: an operand whose type disagrees with the comparison is cast, and a constant prints in its signedness.
    """

    @classmethod
    def setUpClass(cls):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions["main"], cfg=cfg.model, flavor="rust")
        assert dec.codegen is not None
        cls.proj = proj
        cls.codegen = dec.codegen

    def _typed_operands(self, m, ty, y_ty=None):
        """Two vvars the code generator renders as variables x and y of type ``ty``, and a _handle that does so."""
        arch = self.proj.arch
        bits = ty.with_arch(arch).size
        nodes = {}
        vvars = []
        for i, (name, reg, var_ty) in enumerate((("x", "rdi", ty), ("y", "rsi", y_ty or ty)), start=0x7FFF0001):
            var = SimRegisterVariable(arch.registers[reg][0], bits // arch.byte_width, name=name)
            nodes[i] = RustVariable(var, variable_type=var_ty, codegen=self.codegen)
            vvars.append(VirtualVariable(m.next_atom(), i, bits, VirtualVariableCategory.REGISTER))
        real_handle = self.codegen._handle

        def handle(expr, *args, **kwargs):
            # the AIL layer does not preserve object identity, so key on the vvar id
            if isinstance(expr, VirtualVariable) and expr.varid in nodes:
                return nodes[expr.varid]
            return real_handle(expr, *args, **kwargs)

        return vvars, bits, nodes, handle

    def _render_cmp(self, handle, m, op, lhs, rhs, signed):
        expr = BinaryOp(m.next_atom(), op, [lhs, rhs], signed, bits=1)
        with mock.patch.object(self.codegen, "_handle", side_effect=handle):
            return _render(RustStructuredCodeGenerator._handle_Expr_BinaryOp(self.codegen, expr))

    def test_variables(self):
        m = Manager()
        cases = [
            (RustSimTypeInt(size=64, signed=False), "i64"),
            (RustSimTypeInt(size=64, signed=True), "u64"),
            (RustSimTypeInt(size=32, signed=False), "i32"),
            (RustSimTypeInt(size=32, signed=True), "u32"),
            # usize and isize cast to each other
            (RustSimTypeSize(signed=False), "isize"),
            (RustSimTypeSize(signed=True), "usize"),
        ]
        for ty, other in cases:
            with self.subTest(ty=repr(ty)):
                (x, y), _, _, handle = self._typed_operands(m, ty)
                for op, sym in (
                    (BinaryOpKind.CmpLT, "<"),
                    (BinaryOpKind.CmpLE, "<="),
                    (BinaryOpKind.CmpGT, ">"),
                    (BinaryOpKind.CmpGE, ">="),
                ):
                    same = self._render_cmp(handle, m, op, x, y, ty.signed)
                    flipped = self._render_cmp(handle, m, op, x, y, not ty.signed)
                    assert same == f"x {sym} y"
                    # `x as i64 < y` would parse as generic arguments, so the casts are parenthesized
                    assert flipped == f"(x as {other}) {sym} (y as {other})"

    def test_constants(self):
        m = Manager()
        for ty in (RustSimTypeInt(size=64, signed=False), RustSimTypeInt(size=32, signed=True)):
            with self.subTest(ty=repr(ty)):
                (x, _), bits, _, handle = self._typed_operands(m, ty)
                signed_x = "x" if ty.signed else f"(x as i{bits})"
                unsigned_x = f"(x as u{bits})" if ty.signed else "x"
                all_ones = Const(m.next_atom(), (1 << bits) - 1, bits)
                top_bit = Const(m.next_atom(), 1 << (bits - 1), bits)
                five = Const(m.next_atom(), 5, bits)
                top = 1 << (bits - 1)
                assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, all_ones, True) == f"{signed_x} < -1"
                # an unsigned literal is never printed negative
                assert (
                    self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, all_ones, False)
                    == f"{unsigned_x} < {(1 << bits) - 1:#x}"
                )
                assert self._render_cmp(handle, m, BinaryOpKind.CmpGE, x, top_bit, True) == f"{signed_x} >= {-top:#x}"
                assert self._render_cmp(handle, m, BinaryOpKind.CmpGE, x, top_bit, False) == f"{unsigned_x} >= {top:#x}"
                assert self._render_cmp(handle, m, BinaryOpKind.CmpGT, x, five, True) == f"{signed_x} > 5"
                assert self._render_cmp(handle, m, BinaryOpKind.CmpGT, x, five, False) == f"{unsigned_x} > 5"

    def test_sign_flipping_cast_is_dropped(self):
        # x as u64 of an i64 x under a signed comparison compares x itself
        m = Manager()
        (x, y), bits, nodes, handle = self._typed_operands(m, RustSimTypeInt(size=64, signed=True))
        u64 = RustSimTypeInt(size=64, signed=False)
        ux, uy = (
            VirtualVariable(m.next_atom(), 0x7FFF0010 + i, bits, VirtualVariableCategory.REGISTER) for i in (0, 1)
        )
        nodes[ux.varid] = RustTypeCast(None, u64, nodes[x.varid], codegen=self.codegen)
        nodes[uy.varid] = RustTypeCast(None, u64, nodes[y.varid], codegen=self.codegen)

        assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, ux, uy, True) == "x < y"
        # a cast only needs parentheses on the left of `<`
        assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, ux, uy, False) == "(x as u64) < y as u64"
        # only the side that needs it changes
        assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, ux, y, True) == "x < y"

    def test_cast_is_replaced_not_stacked(self):
        # `x as u8` of an i32 x under a signed 8-bit comparison is `x as i8`, not `x as u8 as i8`
        m = Manager()
        (x, _), _, nodes, handle = self._typed_operands(m, RustSimTypeInt(size=32, signed=True))
        narrowed = VirtualVariable(m.next_atom(), 0x7FFF0020, 8, VirtualVariableCategory.REGISTER)
        nodes[narrowed.varid] = RustTypeCast(
            None, RustSimTypeInt(size=8, signed=False), nodes[x.varid], codegen=self.codegen
        )
        zero = Const(m.next_atom(), 0, 8)
        assert self._render_cmp(handle, m, BinaryOpKind.CmpGE, narrowed, zero, True) == "(x as i8) >= 0"
        assert self._render_cmp(handle, m, BinaryOpKind.CmpGE, narrowed, zero, False) == "(x as u8) >= 0"

    def test_cast_to_the_other_operands_type(self):
        # Rust compares only identical types: a u64 x compared signed with an isize y is cast to isize
        m = Manager()
        (x, y), _, _, handle = self._typed_operands(
            m, RustSimTypeInt(size=64, signed=False), y_ty=RustSimTypeSize(signed=True)
        )
        assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, y, True) == "(x as isize) < y"
        assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, y, False) == "x < (y as u64)"


class TestRustStoreWidth(unittest.TestCase):
    """A store's emitted Rust has to write as many bytes as the AIL store writes."""

    @classmethod
    def setUpClass(cls):
        # any binary will do: we only need a constructed Rust code generator to drive the handler with
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions["main"], cfg=cfg.model, flavor="rust")
        assert isinstance(dec.codegen, RustStructuredCodeGenerator)
        cls.codegen = dec.codegen

    def _store(self, idx: int, value_type, value_bits: int, size: int):
        # the destination is what _access turns into the dereference, so its type is the width written
        data = Const(idx, 0, value_bits, type=value_type)
        # an address inside no section, so the constant handler cannot retype it as a string or a function pointer
        stmt = Store(idx, Const(idx, 0x7FFF00000000, 64), data, size, "Iend_LE")
        return self.codegen._handle(stmt, is_expr=False)

    def test_value_typed_narrower_than_the_store(self):
        assert self._store(1, RustSimTypeInt(size=32, signed=False), 32, 8).lhs.type.size == 64

    def test_value_typed_wider_than_the_store(self):
        assert self._store(2, RustSimTypeInt(size=64, signed=False), 64, 1).lhs.type.size == 8

    def test_value_with_no_inferred_type(self):
        # SimTypeBottom carries no size at all, so the store width is the only information there is
        store = self._store(3, SimTypeBottom(), 128, 16)
        assert store.lhs.type.size == 128
        # Rust has a native 128-bit integer, so the repaired width is spelled directly
        assert "u128" in _render(store)

    def test_value_typed_correctly_is_left_alone(self):
        assert self._store(4, RustSimTypeInt(size=64, signed=False), 64, 8).lhs.type.size == 64

    def test_aggregate_value_is_not_cast(self):
        # a scalar cast cannot change the width of a &str, so the mismatch is reported, not "repaired"
        store = self._store(5, RustSimTypeStrRef(), 128, 8)
        assert store.lhs.type.size == 128

    def test_value_with_no_type_at_all(self):
        """A value whose type comes back None must not take the handler down.

        RustIndexedVariable and RustBinaryOp both return None for a type they cannot work out.
        Guarding only the diagnostic, as the C backend does, moves the crash from the diagnostic
        into _access ("no type whatsoever for dereference"), so the value is retyped instead.
        """

        class Untyped(RustExpression):
            """stands in for any Rust expression whose type comes back None"""

            __slots__ = ()

            @property
            def type(self):
                return None

            def c_repr_chunks(self, indent=0, asexpr=False):
                yield "UNTYPED", self

        untyped = Untyped(codegen=self.codegen)
        real_handle = self.codegen._handle

        def handle(node, **kwargs):
            # the AIL layer does not preserve object identity, so key on the constant's value
            return untyped if getattr(node, "value", None) == 0xD1CE else real_handle(node, **kwargs)

        stmt = Store(6, Const(6, 0x7FFF00000000, 64), Const(6, 0xD1CE, 64), 8, "Iend_LE")
        with mock.patch.object(self.codegen, "_handle", handle):
            store = RustStructuredCodeGenerator._handle_Stmt_Store(self.codegen, stmt)
        assert store.lhs.type.size == 64


if __name__ == "__main__":
    unittest.main()
