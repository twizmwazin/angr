# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from unittest import TestCase, main

import archinfo

import angr
from angr.block import Block


class TestBlockSerialization(TestCase):
    def test_round_trip_with_arch(self):
        arch = archinfo.ArchAMD64()
        block = Block(0x1000, arch=arch, byte_string=b"\x90\xc3")

        parsed = Block.parse(block.serialize(), arch=arch)

        assert parsed.addr == 0x1000
        assert parsed.size == 2
        assert parsed.bytes == b"\x90\xc3"
        assert parsed.arch is arch

    def test_round_trip_with_project(self):
        proj = angr.load_shellcode(b"\x90\x90\xc3", "amd64", load_address=0x1000)
        block = proj.factory.block(0x1000)

        parsed = Block.parse(block.serialize(), project=proj)

        assert parsed.addr == block.addr
        assert parsed.size == block.size == 3
        assert parsed.bytes == block.bytes == b"\x90\x90\xc3"
        assert list(parsed.instruction_addrs) == [0x1000, 0x1001, 0x1002]

    def test_round_trip_thumb(self):
        arch = archinfo.ArchARMEL()
        block = Block(0x1001, arch=arch, byte_string=b"\x70\x47")

        parsed = Block.parse(block.serialize(), arch=arch)

        assert parsed.thumb
        assert parsed.addr == 0x1001
        assert parsed.bytes == b"\x70\x47"

    def test_parse_requires_project_or_arch(self):
        block = Block(0x1000, arch=archinfo.ArchAMD64(), byte_string=b"\xc3")

        with self.assertRaises(ValueError):
            Block.parse(block.serialize())


if __name__ == "__main__":
    main()
