"""AIL Statement classes.

Mirror of ``angr.ailment.expression`` for the Statement side: every AIL statement is an instance of
``angr.rustylib.ailment.Statement``, and the per-variant classes re-exported here are data-less Rust subclasses of it.
"""

# pylint:disable=import-error,no-name-in-module
from __future__ import annotations

from angr.rustylib.ailment import (
    CAS,
    Assignment,
    ConditionalJump,
    DirtyStatement,
    IncompleteSwitchCaseHeadStatement,
    Jump,
    Label,
    NoOp,
    Return,
    SideEffectStatement,
    Statement,
    Store,
    WeakAssignment,
)

__all__ = [
    "CAS",
    "Assignment",
    "ConditionalJump",
    "DirtyStatement",
    "IncompleteSwitchCaseHeadStatement",
    "Jump",
    "Label",
    "NoOp",
    "Return",
    "SideEffectStatement",
    "Statement",
    "Store",
    "WeakAssignment",
]
