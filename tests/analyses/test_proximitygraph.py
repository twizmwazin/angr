#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.analyses.proximity_graph import CallProxiNode
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestProximityGraph(unittest.TestCase):
    def test_fauxware(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(data_references=True, cross_references=True, normalize=True)
        func = cfg.kb.functions["main"]

        proj.analyses.Proximity(func, cfg.model, cfg.kb.xrefs)

        # once we have decompiled code, things are different...
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        proj.analyses.Proximity(func, cfg.model, cfg.kb.xrefs, decompilation=dec)

    def test_expand_funcs_without_decompilation(self):
        # 0x0: call 0x6; ret
        # 0x6: call 0xc; ret
        # 0xc: ret
        proj = angr.load_shellcode(bytes.fromhex("e801000000c3 e801000000c3 c3"), arch="amd64", load_address=0)

        cfg = proj.analyses.CFG(function_starts=[0], cross_references=True, normalize=True)
        func = cfg.kb.functions[0]

        def callees(proximity):
            return {node.callee.addr for node in proximity.graph.nodes if isinstance(node, CallProxiNode)}

        assert callees(proj.analyses.Proximity(func, cfg.model, cfg.kb.xrefs)) == {6}
        assert callees(proj.analyses.Proximity(func, cfg.model, cfg.kb.xrefs, expand_funcs={6})) == {0xC}


if __name__ == "__main__":
    unittest.main()
