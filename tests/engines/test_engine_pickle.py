# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import copy
import pickle
from unittest import TestCase, main

import angr
from angr.engines import UberEngine


class TestEnginePickle(TestCase):
    def test_arch_survives_pickle_and_copy(self):
        proj = angr.load_shellcode(b"\xc3", "AMD64", load_address=0x1000)
        engine = UberEngine(proj)

        for restored in (pickle.loads(pickle.dumps(engine)), copy.deepcopy(engine), copy.copy(engine)):
            assert restored.arch is restored.project.arch

    def test_arch_survives_project_pickle(self):
        proj = pickle.loads(pickle.dumps(angr.load_shellcode(b"\xc3", "AMD64", load_address=0x1000)))
        assert proj.factory.procedure_engine.arch is proj.arch


if __name__ == "__main__":
    main()
