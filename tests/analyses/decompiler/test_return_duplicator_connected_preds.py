#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import re
import unittest

import angr
from angr.ailment.expression import Phi
from angr.ailment.statement import Assignment, Return
from tests.common import print_decompilation_result

# f() below, compiled with gcc -O1 -fno-jump-tables -fcf-protection=none (x86-64) and linked at 0x400000 together with
# six stubs a() to g() that return 1 to 6:
#
#     int a(void); int b(void); int c(void); int d(void); int e(void); int g(void);
#     int f(int x) {
#         switch (x) {
#         case -100: return a();
#         case -7: return b();
#         case -2: return c();
#         case 5: return d();
#         case 40: return e();
#         case 100: return g();
#         default: return 0;
#         }
#     }
#
# The x == -100 case is compiled into "eax = 0; if (x != -100) goto ret; eax = a(); ret: return eax", where "ret" is
# shared by every case.
SWITCH_CASCADE_CODE = bytes.fromhex(
    "4883ec0883ff0574447f1e83fff9742f83fffe7431b80000000083ff9c7505e8370000004883c408c383ff287426b80000000083ff64"
    "75ece83c000000ebe5e81d000000ebdee81c000000ebd7e81b000000ebd0e81a000000ebc9b801000000c3b802000000c3b803000000"
    "c3b804000000c3b805000000c3b806000000c3"
)
FUNC_A = 0x40005B
CMP_MINUS_100_BLOCK = 0x400015
CALL_A_BLOCK = 0x40001F


class TestReturnDuplicatorConnectedPreds(unittest.TestCase):
    def _decompile(self):
        proj = angr.load_shellcode(SWITCH_CASCADE_CODE, arch="AMD64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        dec = proj.analyses.Decompiler(cfg.kb.functions[0x400000], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec

    def test_shared_return_copy_keeps_phi_sources_of_all_predecessors(self):
        # The return duplicator copies the shared return block once for the connected predecessors of the x == -100
        # case (the comparison block and the block that calls a()). The copy is reached from both of them, so it must
        # still merge 0 (from the comparison block) and the result of a() (from the call block), instead of returning
        # the result of a() on both paths.
        dec = self._decompile()
        assert dec.clinic is not None
        graph = dec.clinic.cc_graph

        cmp_block = next(nd for nd in graph if nd.addr == CMP_MINUS_100_BLOCK)
        call_block = next(nd for nd in graph if nd.addr == CALL_A_BLOCK)
        (ret_block,) = (succ for succ in graph.successors(cmp_block) if succ is not call_block)
        assert set(graph.predecessors(ret_block)) == {cmp_block, call_block}

        # the call block assigns the result of a() to a virtual variable
        call_results = {
            stmt.dst.varid
            for stmt in call_block.statements
            if isinstance(stmt, Assignment) and hasattr(stmt.dst, "varid")
        }
        ret_stmt = ret_block.statements[-1]
        assert isinstance(ret_stmt, Return) and len(ret_stmt.ret_exprs) == 1
        ret_expr = ret_stmt.ret_exprs[0]
        # the returned value must not be the result of a() alone
        assert getattr(ret_expr, "varid", None) not in call_results
        phis = [
            stmt
            for stmt in ret_block.statements
            if isinstance(stmt, Assignment) and isinstance(stmt.src, Phi) and stmt.dst.varid == ret_expr.varid
        ]
        assert len(phis) == 1
        assert {src for src, _ in phis[0].src.src_and_vvars} == {
            (cmp_block.addr, cmp_block.idx),
            (call_block.addr, call_block.idx),
        }

    def test_switch_cascade_keeps_case_guards_and_default(self):
        dec = self._decompile()
        print_decompilation_result(dec)
        text = dec.codegen.text

        # a() is only called when x == -100
        assert text.count(f"sub_{FUNC_A:x}()") == 1
        assert re.search(r"a0 [!=]= -0x64\b", text) is not None
        # every other case keeps its guard
        for const in ("-0x7", "-0x2", "5", "40", "100"):
            assert re.search(rf"a0 [!=]= {const}\b", text) is not None, const
        # the default value 0 is returned on both sides of the cascade (x < 5 and x > 5)
        assert len(re.findall(r"(?:return|v\d+ =) 0;", text)) == 2


if __name__ == "__main__":
    unittest.main()
