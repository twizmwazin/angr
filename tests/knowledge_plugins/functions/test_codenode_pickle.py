#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,unnecessary-dunder-call
"""
Code nodes keep their thumb flag across pickling and copying.
"""

from __future__ import annotations

import copy
import pickle
import unittest

from angr.codenode import BlockNode, CodeNode, FuncNode, HookNode, SyscallNode


class TestCodeNodePickle(unittest.TestCase):
    def test_thumb_survives_pickle_and_copy(self):
        for node in (
            CodeNode(0x1001, 4, thumb=True),
            BlockNode(0x1001, 4, thumb=True),
            FuncNode(0x1001, "f", thumb=True),
            HookNode(0x1001, 4, None, thumb=True),
            SyscallNode(0x1001, 4, None, thumb=True),
        ):
            for restored in (pickle.loads(pickle.dumps(node)), copy.deepcopy(node), copy.copy(node)):
                assert type(restored) is type(node)
                assert restored.thumb is True
                assert restored == node and hash(restored) == hash(node)

    def test_states_pickled_without_thumb_still_load(self):
        code = CodeNode.__new__(CodeNode)
        code.__setstate__((0x1000, 4))
        assert code == CodeNode(0x1000, 4)
        func = FuncNode.__new__(FuncNode)
        func.__setstate__((0x1000, "f"))
        assert func == FuncNode(0x1000, "f") and func.func_name == "f"
        hook = HookNode.__new__(HookNode)
        hook.__setstate__((0x1000, 4, None))
        assert hook == HookNode(0x1000, 4, None)


if __name__ == "__main__":
    unittest.main()
