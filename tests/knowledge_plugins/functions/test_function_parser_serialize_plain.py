#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.knowledge_plugins.functions.function_parser import FunctionParser
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


def _serialize_plain(func) -> bytes:
    return FunctionParser.serialize_plain(
        func.addr,
        func.name,
        func.is_default_name,
        func.is_plt,
        func.returning,
        func.binary_name,
        func.normalized,
        dict(func.info),
        func._graph.to_bytes(),
    )


class TestFunctionParserSerializePlain(unittest.TestCase):
    def test_plain_functions_match_function_serialize(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)

        serialized = 0
        for func in proj.kb.functions.values():
            if func.is_simprocedure or func.is_syscall or func.is_alignment or func.prototype is not None:
                continue
            assert _serialize_plain(func) == func.serialize(), func
            serialized += 1
        # the labeled functions, the PLT stubs and the default-named functions of fauxware
        assert serialized > 20

        func = proj.kb.functions["main"]
        func.info = {"is_alloca_probe": True, "count": -5, "note": 'a "quoted" \\ \u00e9\n'}
        for returning in (None, False, True):
            func.returning = returning
            assert _serialize_plain(func) == func.serialize()


if __name__ == "__main__":
    unittest.main()
