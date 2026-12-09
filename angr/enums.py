from __future__ import annotations

from enum import StrEnum


class Flavors(StrEnum):
    """
    Decompilation flavors; also the keys of per-flavor knowledge (Function prototypes, global variable managers,
    decompilations). Members are strings, so they compare equal to their values.
    """

    # knowledge of code without a flavor of its own (CFG, DWARF, SimProcedures) is stored under the default flavor
    DEFAULT_FLAVOR = "pseudocode"
    RUST_FLAVOR = "rust"
    GO_FLAVOR = "go"


def cache_flavor(flavor: str) -> Flavors | str:
    """
    The flavor that a stored decompilation cache key or codegen flavor names. Decompilation caches also hold entries
    that no decompilation produced (ImportSourceCode files the original source code under "source"); such a key
    names no flavor and is returned unchanged.
    """
    try:
        return Flavors(flavor)
    except ValueError:
        return flavor
