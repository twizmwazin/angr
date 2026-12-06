#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest
from collections import OrderedDict
from unittest import mock

import archinfo

import angr
from angr.ailment import Manager
from angr.ailment.expression import (
    COMPARISON_OPS,
    BinaryOp,
    BinaryOpKind,
    Const,
    DirtyExpression,
    Register,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import CAS, DirtyStatement, WeakAssignment
from angr.analyses.decompiler.structured_codegen.c import CStructuredCodeGenerator
from angr.analyses.decompiler.structured_codegen.go import (
    GoStructuredCodeGenerator,
    GoTypeCast,
    GoVariable,
    SingleTripLoops,
    go_type_str,
)
from angr.go.sim_type import GoSimStruct, GoSimTypeInt
from angr.sim_type import (
    SimStruct,
    SimTypeBottom,
    SimTypeChar,
    SimTypeDouble,
    SimTypeFixedSizeArray,
    SimTypeFloat,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLong,
    SimTypeLongLong,
    SimTypePointer,
    SimTypeShort,
)
from angr.sim_variable import SimRegisterVariable
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")

# what the backend emits for a node it has no handler for
PLACEHOLDER = "unsupported instruction"


def _render(node):
    return "".join(chunk for chunk, _ in node.c_repr_chunks())


class TestGoTypeSpelling(unittest.TestCase):
    ARCH = archinfo.ArchAMD64()

    def test_type_spelling(self):
        arch = self.ARCH
        assert go_type_str(SimTypeChar(signed=False).with_arch(arch)) == "byte"
        assert go_type_str(SimTypeChar(signed=True).with_arch(arch)) == "int8"
        assert go_type_str(SimTypeShort(signed=True).with_arch(arch)) == "int16"
        assert go_type_str(SimTypeInt(signed=False).with_arch(arch)) == "uint32"
        assert go_type_str(SimTypeLongLong(signed=True).with_arch(arch)) == "int64"
        assert go_type_str(SimTypeFloat().with_arch(arch)) == "float32"
        assert go_type_str(SimTypeDouble().with_arch(arch)) == "float64"
        assert go_type_str(SimTypeBottom(label="void")) == "any"
        # arch-less widths degrade to the untyped spelling instead of raising
        assert go_type_str(SimTypeShort(signed=True)) == "int"
        assert go_type_str(SimTypePointer(SimTypeInt(signed=True)).with_arch(arch)) == "*int32"
        assert go_type_str(SimTypePointer(SimTypeBottom(label="void")).with_arch(arch)) == "unsafe.Pointer"
        assert go_type_str(SimTypeFixedSizeArray(SimTypeChar(signed=False), 16).with_arch(arch)) == "[16]byte"
        s = SimStruct({"x": SimTypeLong(signed=True), "y": SimTypeLong(signed=True)}, name="point").with_arch(arch)
        assert go_type_str(s) == "point"
        assert go_type_str(SimTypePointer(s)) == "*point"
        f = SimTypeFunction([SimTypeInt(signed=True)], SimTypeLongLong(signed=True)).with_arch(arch)
        assert go_type_str(SimTypePointer(f).with_arch(arch)) == "func(int32) int64"
        assert go_type_str(SimTypeFunction([], SimTypeBottom(label="void"))) == "func()"


class TestGoCodegenHandlers(unittest.TestCase):
    """
    _handle_AILBlock() substitutes a placeholder for any statement the backend has no handler for, so a missing
    handler silently drops whatever the statement contained.
    """

    @classmethod
    def setUpClass(cls):
        # any binary will do: we only need a constructed Go code generator to drive handlers with
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        dec = proj.analyses.Decompiler(proj.kb.functions["main"], cfg=cfg.model, flavor="go", fail_fast=True)
        assert dec.codegen is not None
        assert isinstance(dec.codegen, GoStructuredCodeGenerator)
        cls.proj = proj
        cls.codegen = dec.codegen

    def _reg(self, m, name, bits=64):
        offset = self.proj.arch.registers[name][0]
        return Register(m.next_atom(), offset, bits, reg_name=name)

    def test_unmapped_register_virtual_variable(self):
        m = Manager()
        rax_offset = self.proj.arch.registers["rax"][0]
        expr = VirtualVariable(m.next_atom(), 0x7FFFFFFF, 64, VirtualVariableCategory.REGISTER, oident=rax_offset)

        assert self.codegen._variable_map.variable(expr) is None  # pylint: disable=protected-access
        out = _render(self.codegen._handle(expr, is_expr=True))  # pylint: disable=protected-access

        assert out == "rax"
        assert PLACEHOLDER not in out

    def test_statement_handlers(self):
        proj = self.proj
        cfg = proj.kb.cfgs.get_most_accurate()
        c_dec = proj.analyses.Decompiler(proj.kb.functions["main"], cfg=cfg, flavor="pseudocode", fail_fast=True)
        assert isinstance(c_dec.codegen, CStructuredCodeGenerator)

        missing = set(c_dec.codegen._handlers) - set(self.codegen._handlers)
        assert not missing, f"Go backend has no handler for {sorted(str(k) for k in missing)}"

        m = Manager()
        dirty = DirtyExpression(m.next_atom(), "amd64g_dirtyhelper_RDTSC", [], bits=64)
        stmt = DirtyStatement(m.next_atom(), dirty, ins_addr=0x400100)

        out = _render(self.codegen._handle(stmt, is_expr=False))
        assert "amd64g_dirtyhelper_RDTSC" in out
        assert PLACEHOLDER not in out

        stmt = WeakAssignment(m.next_atom(), self._reg(m, "rax"), self._reg(m, "rbx"), ins_addr=0x400100)

        out = _render(self.codegen._handle(stmt, is_expr=False))
        assert "=" in out
        assert PLACEHOLDER not in out

        stmt = CAS(
            m.next_atom(),
            Const(m.next_atom(), 0x1000, 64),
            Const(m.next_atom(), 1, 32),
            None,
            Const(m.next_atom(), 0, 32),
            None,
            self._reg(m, "eax", bits=32),
            None,
            "Iend_LE",
            ins_addr=0x400100,
        )

        out = _render(self.codegen._handle(stmt, is_expr=False))
        assert "atomic_compare_exchange" in out
        assert PLACEHOLDER not in out

    def test_operator_precedence(self):
        m = Manager()
        regs = {n: self._reg(m, r) for n, r in (("a", "rax"), ("b", "rbx"), ("c", "rcx"))}
        names = {_render(self.codegen._handle(r, is_expr=True)): n for n, r in regs.items()}

        def bop(op, lhs, rhs):
            return BinaryOp(m.next_atom(), op, [lhs, rhs], False, bits=1 if op in COMPARISON_OPS else 64)

        def render(expr):
            out = _render(self.codegen._handle(expr, is_expr=True))
            for rendered, name in names.items():
                out = out.replace(rendered, name)
            return out

        a, b, c = regs["a"], regs["b"], regs["c"]
        c63 = Const(m.next_atom(), 63, 64)
        cases = [
            # same level, right nesting: Go is left-associative
            (bop(BinaryOpKind.And, a, bop(BinaryOpKind.Sar, b, c63)), "a & (b >> 63)"),
            (bop(BinaryOpKind.Sar, bop(BinaryOpKind.And, a, b), c63), "a & b >> 63"),
            (bop(BinaryOpKind.Shl, a, bop(BinaryOpKind.Shl, b, c)), "a << (b << c)"),
            (bop(BinaryOpKind.Mul, a, bop(BinaryOpKind.Mod, b, c)), "a * (b % c)"),
            (bop(BinaryOpKind.Sub, a, bop(BinaryOpKind.Add, b, c)), "a - (b + c)"),
            (bop(BinaryOpKind.Add, a, bop(BinaryOpKind.Sub, b, c)), "a + (b - c)"),
            (bop(BinaryOpKind.Or, a, bop(BinaryOpKind.Xor, b, c)), "a | (b ^ c)"),
            (bop(BinaryOpKind.Sub, bop(BinaryOpKind.Sub, a, b), c), "a - b - c"),
            # same associative operator
            (bop(BinaryOpKind.Add, a, bop(BinaryOpKind.Add, b, c)), "a + b + c"),
            (bop(BinaryOpKind.And, a, bop(BinaryOpKind.And, b, c)), "a & b & c"),
            (bop(BinaryOpKind.Xor, a, bop(BinaryOpKind.Xor, b, c)), "a ^ b ^ c"),
            # different levels
            (bop(BinaryOpKind.Add, a, bop(BinaryOpKind.And, b, bop(BinaryOpKind.Sar, c, c63))), "a + b & (c >> 63)"),
            (bop(BinaryOpKind.Mul, bop(BinaryOpKind.Add, a, b), c), "(a + b) * c"),
            (bop(BinaryOpKind.Add, a, bop(BinaryOpKind.Mul, b, c)), "a + b * c"),
            (bop(BinaryOpKind.CmpLT, a, bop(BinaryOpKind.Add, b, c)), "a < b + c"),
            (bop(BinaryOpKind.CmpNE, bop(BinaryOpKind.And, a, b), c), "a & b != c"),
            (
                bop(BinaryOpKind.LogicalAnd, bop(BinaryOpKind.CmpLT, a, b), bop(BinaryOpKind.CmpLT, b, c)),
                "a < b && b < c",
            ),
            (bop(BinaryOpKind.CmpEQ, a, bop(BinaryOpKind.CmpEQ, b, c)), "a == (b == c)"),
            # unary operators must not fuse into `--`
            (
                UnaryOp(m.next_atom(), UnaryOpKind.Neg, UnaryOp(m.next_atom(), UnaryOpKind.Neg, a, bits=64), bits=64),
                "-(-a)",
            ),
            (UnaryOp(m.next_atom(), UnaryOpKind.Neg, bop(BinaryOpKind.Add, a, b), bits=64), "-(a + b)"),
        ]
        for expr, expected in cases:
            assert render(expr) == expected

    def _typed_operands(self, m, ty, y_ty=None):
        """Two vvars the code generator renders as variables x and y of type ``ty``, and a _handle that does so."""
        arch = self.proj.arch
        bits = ty.with_arch(arch).size
        cvars = {}
        vvars = []
        for i, (name, reg, var_ty) in enumerate((("x", "rdi", ty), ("y", "rsi", y_ty or ty)), start=0x7FFF0001):
            var = SimRegisterVariable(arch.registers[reg][0], bits // arch.byte_width, name=name)
            cvars[i] = GoVariable(var, variable_type=var_ty, codegen=self.codegen)
            vvars.append(VirtualVariable(m.next_atom(), i, bits, VirtualVariableCategory.REGISTER))
        real_handle = self.codegen._handle

        def handle(expr, *args, **kwargs):
            # the AIL layer does not preserve object identity, so key on the vvar id
            if isinstance(expr, VirtualVariable) and expr.varid in cvars:
                return cvars[expr.varid]
            return real_handle(expr, *args, **kwargs)

        return vvars, bits, handle

    def _render_cmp(self, handle, m, op, lhs, rhs, signed, negate=False):
        expr = BinaryOp(m.next_atom(), op, [lhs, rhs], signed, bits=1)
        if negate:
            expr = UnaryOp(m.next_atom(), UnaryOpKind.Not, expr, bits=1)
        with mock.patch.object(self.codegen, "_handle", side_effect=handle):
            if negate:
                node = GoStructuredCodeGenerator._handle_Expr_UnaryOp(self.codegen, expr)
            else:
                node = GoStructuredCodeGenerator._handle_Expr_BinaryOp(self.codegen, expr)
        return _render(node)

    def test_ordered_comparison_signedness(self):
        # Go compares with the operands' type, so a signed and an unsigned comparison of the same operands must not
        # print the same: an operand whose type disagrees with the comparison is converted
        arch = self.proj.arch
        m = Manager()
        cases = [
            (SimTypeLongLong(signed=False), "int64"),
            (SimTypeLongLong(signed=True), "uint64"),
            (SimTypeInt(signed=False), "int32"),
            (SimTypeInt(signed=True), "uint32"),
            # word-sized int and uint convert to each other, keeping the type of the other side
            (GoSimTypeInt(64, False, "uint"), "int"),
            (GoSimTypeInt(64, True, "int"), "uint"),
        ]
        for ty, other in cases:
            with self.subTest(ty=go_type_str(ty.with_arch(arch))):
                (x, y), _, handle = self._typed_operands(m, ty)
                ty_signed = ty.signed
                for op, sym in (
                    (BinaryOpKind.CmpLT, "<"),
                    (BinaryOpKind.CmpLE, "<="),
                    (BinaryOpKind.CmpGT, ">"),
                    (BinaryOpKind.CmpGE, ">="),
                ):
                    same = self._render_cmp(handle, m, op, x, y, ty_signed)
                    flipped = self._render_cmp(handle, m, op, x, y, not ty_signed)
                    assert same == f"x {sym} y"
                    assert flipped == f"{other}(x) {sym} {other}(y)"

    def test_ordered_comparison_signedness_of_constants(self):
        # a constant with the top bit set prints in the comparison's signedness; small ones need no change
        m = Manager()
        for ty, bits_name in ((SimTypeLongLong(signed=False), "64"), (SimTypeInt(signed=True), "32")):
            with self.subTest(bits=bits_name):
                (x, _), bits, handle = self._typed_operands(m, ty)
                conv = "" if ty.signed else f"int{bits}"

                def signed_lhs(conv=conv):
                    return f"{conv}(x)" if conv else "x"

                def unsigned_lhs(ty=ty, bits=bits):
                    return f"uint{bits}(x)" if ty.signed else "x"

                all_ones = Const(m.next_atom(), (1 << bits) - 1, bits)
                top_bit = Const(m.next_atom(), 1 << (bits - 1), bits)
                five = Const(m.next_atom(), 5, bits)
                top_hex = hex(1 << (bits - 1))
                all_hex = hex((1 << bits) - 1)
                assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, all_ones, True) == f"{signed_lhs()} < -1"
                assert (
                    self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, all_ones, False)
                    == f"{unsigned_lhs()} < {all_hex}"
                )
                assert (
                    self._render_cmp(handle, m, BinaryOpKind.CmpGE, x, top_bit, True) == f"{signed_lhs()} >= -{top_hex}"
                )
                assert (
                    self._render_cmp(handle, m, BinaryOpKind.CmpGE, x, top_bit, False)
                    == f"{unsigned_lhs()} >= {top_hex}"
                )
                assert self._render_cmp(handle, m, BinaryOpKind.CmpGT, x, five, True) == f"{signed_lhs()} > 5"
                assert self._render_cmp(handle, m, BinaryOpKind.CmpGT, x, five, False) == f"{unsigned_lhs()} > 5"
                # `0x10 > x` is swapped into `x < 0x10`, keeping the signedness
                assert self._render_cmp(handle, m, BinaryOpKind.CmpGT, all_ones, x, True) == f"{signed_lhs()} < -1"

    def test_ordered_comparison_signedness_drops_sign_flipping_conversion(self):
        # uint64(x) of an int64 x under a signed comparison compares x itself
        m = Manager()
        (x, y), bits, handle = self._typed_operands(m, SimTypeLongLong(signed=True))
        u64 = SimTypeLongLong(signed=False)
        casts = {}
        ux, uy = (
            VirtualVariable(m.next_atom(), 0x7FFF0010 + i, bits, VirtualVariableCategory.REGISTER) for i in (0, 1)
        )
        casts[ux.varid] = GoTypeCast(None, u64, handle(x), codegen=self.codegen)
        casts[uy.varid] = GoTypeCast(None, u64, handle(y), codegen=self.codegen)

        def handle_casts(expr, *args, **kwargs):
            if isinstance(expr, VirtualVariable) and expr.varid in casts:
                return casts[expr.varid]
            return handle(expr, *args, **kwargs)

        assert self._render_cmp(handle_casts, m, BinaryOpKind.CmpLT, ux, uy, True) == "x < y"
        assert self._render_cmp(handle_casts, m, BinaryOpKind.CmpLT, ux, uy, False) == "uint64(x) < uint64(y)"
        # only the side that needs it changes
        assert self._render_cmp(handle_casts, m, BinaryOpKind.CmpLT, ux, y, True) == "x < y"
        assert self._render_cmp(handle_casts, m, BinaryOpKind.CmpLT, ux, y, False) == "uint64(x) < uint64(y)"

    def test_ordered_comparison_signedness_replaces_conversion(self):
        # uint8(x) of an int32 x under a signed 8-bit comparison is int8(x), not int8(uint8(x))
        m = Manager()
        (x, _), _, handle = self._typed_operands(m, SimTypeInt(signed=True))
        narrowed = VirtualVariable(m.next_atom(), 0x7FFF0020, 8, VirtualVariableCategory.REGISTER)
        cast = GoTypeCast(None, SimTypeChar(signed=False), handle(x), codegen=self.codegen)

        def handle_cast(expr, *args, **kwargs):
            if isinstance(expr, VirtualVariable) and expr.varid == narrowed.varid:
                return cast
            return handle(expr, *args, **kwargs)

        zero = Const(m.next_atom(), 0, 8)
        assert self._render_cmp(handle_cast, m, BinaryOpKind.CmpGE, narrowed, zero, True) == "int8(x) >= 0"
        assert self._render_cmp(handle_cast, m, BinaryOpKind.CmpGE, narrowed, zero, False) == "byte(x) >= 0"

    def test_ordered_comparison_signedness_converts_to_the_other_operands_type(self):
        # Go compares only identical types: a uint64 x compared signed with an int y is converted to int
        m = Manager()
        (x, y), _, handle = self._typed_operands(m, SimTypeLongLong(signed=False), y_ty=GoSimTypeInt(64, True, "int"))
        assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, y, True) == "int(x) < y"
        assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, y, False) == "x < uint64(y)"

    def test_negated_ordered_comparison_keeps_signedness(self):
        # !(x < y) prints as x >= y, which must still compare with the original signedness
        m = Manager()
        (x, y), _, handle = self._typed_operands(m, SimTypeLongLong(signed=False))
        assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, y, True, negate=True) == "int64(x) >= int64(y)"
        assert self._render_cmp(handle, m, BinaryOpKind.CmpLT, x, y, False, negate=True) == "x >= y"

    def test_single_trip_loop_evaluates_bounds_with_the_comparison_signedness(self):
        # `for i := 0; i < 0xffffffff; ...` runs under an unsigned comparison but not under a signed one (-1)
        m = Manager()
        (x, _), bits, handle = self._typed_operands(m, SimTypeInt(signed=True))
        bound = Const(m.next_atom(), 0xFFFFFFFF, bits)
        for signed, expected in ((True, -1), (False, 0xFFFFFFFF)):
            expr = BinaryOp(m.next_atom(), BinaryOpKind.CmpLT, [x, bound], signed, bits=1)
            with mock.patch.object(self.codegen, "_handle", side_effect=handle):
                cond = GoStructuredCodeGenerator._handle_Expr_BinaryOp(self.codegen, expr)
            assert SingleTripLoops._cmp_value(cond, 0xFFFFFFFF) == expected
            assert (SingleTripLoops._cmp_value(cond, 0) < SingleTripLoops._cmp_value(cond, 0xFFFFFFFF)) is not signed

    def test_access_before_first_field(self):
        # a struct whose first field sits past offset 0 (e.g. layouts read with go1.18's doubled offsetAnon) once
        # crashed the field lookup with max() over nothing; such loads fall back to pointer arithmetic
        arch = self.proj.arch
        st = GoSimStruct(
            OrderedDict([("a", SimTypeLongLong()), ("b", SimTypeLongLong())]), go_name="main.t", go_size=24
        ).with_arch(arch)
        st.offsets = {"a": 8, "b": 16}
        var = SimRegisterVariable(arch.registers["rdi"][0], 8, name="p")
        ptr = GoVariable(var, variable_type=SimTypePointer(st).with_arch(arch), codegen=self.codegen)
        i64 = SimTypeLongLong().with_arch(arch)

        def access(off):
            return _render(self.codegen._access_constant_offset(ptr, off, i64, False))

        assert access(0) == "*(*int64)(p)"
        assert access(4) == "*(*int64)((*int8)(p) + 4)"
        assert access(8) == "p.a"
        assert access(16) == "p.b"


if __name__ == "__main__":
    unittest.main()
