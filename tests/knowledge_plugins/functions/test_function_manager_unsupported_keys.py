#!/usr/bin/env python3
# pylint: disable=missing-class-docstring
from __future__ import annotations

import unittest

import angr


class TestFunctionManagerUnsupportedKeys(unittest.TestCase):
    def test_unsupported_key_types(self):
        proj = angr.load_shellcode(b"\xc3", arch="AMD64", start_offset=0, load_address=0x400000)
        fm = proj.kb.functions
        func = fm.function(addr=0x400000, create=True)
        assert func is not None

        assert 0x400000 in fm
        assert func.name in fm
        assert fm.get(func.name) is func

        for key in (None, 1.5, (0x400000,), [0x400000]):
            assert key not in fm
            assert fm.get(key) is None
            assert fm.get(key, func) is func
            with self.assertRaises(KeyError):
                fm[key]  # pylint:disable=pointless-statement


if __name__ == "__main__":
    unittest.main()
