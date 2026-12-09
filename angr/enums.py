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

    @classmethod
    def from_str(cls, flavor: str) -> Flavors:
        """
        The flavor that a stored string (a serialized message, a database row) names. A string that names no flavor
        gives the default flavor.
        """
        try:
            return cls(flavor)
        except ValueError:
            return cls.DEFAULT_FLAVOR
