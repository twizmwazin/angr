#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr


class TestDesiredVariables(unittest.TestCase):
    def test_slicing_keeps_only_statements_of_desired_variables(self):
        # mov dword ptr [rdi], 1; mov dword ptr [rsi], 2; ret
        proj = angr.load_shellcode(bytes.fromhex("c70701000000c70602000000c3"), "AMD64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], fail_fast=True, show_progressbar=False)
        func = cfg.functions[0x400000]

        dec = proj.analyses.Decompiler(func, cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "*a0 = 1;" in dec.codegen.text
        assert "*a1 = 2;" in dec.codegen.text

        sliced = proj.analyses.Decompiler(func, cfg=cfg, fail_fast=True, desired_variables={"a0"})
        assert sliced.codegen is not None and sliced.codegen.text is not None
        assert "*a0 = 1;" in sliced.codegen.text
        assert "*a1 = 2;" not in sliced.codegen.text


if __name__ == "__main__":
    unittest.main()
