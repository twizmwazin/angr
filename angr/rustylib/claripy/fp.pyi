"""Type stubs for ``angr.rustylib.claripy.fp``."""

from angr.rustylib.claripy.ast.fp import RM as RM
from angr.rustylib.claripy.ast.fp import FSort as FSort

FSORT_FLOAT: FSort
FSORT_DOUBLE: FSort
FSORT_X87: FSort
FSORT_QUAD: FSort

__all__ = ["FSORT_DOUBLE", "FSORT_FLOAT", "FSORT_QUAD", "FSORT_X87", "RM", "FSort"]
