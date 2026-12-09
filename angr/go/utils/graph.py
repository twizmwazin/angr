from __future__ import annotations

from typing import TYPE_CHECKING

import networkx

from angr.ailment.expression import Const, Phi
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, Store

if TYPE_CHECKING:
    from angr.ailment.block import Block


def is_jump_only(block: Block) -> bool:
    return all(isinstance(stmt, (Label, Jump)) for stmt in block.statements)


def conditional_pred(graph: networkx.DiGraph, block: Block) -> Block | None:
    """The block whose conditional jump leads to ``block``, looking through trampoline (jump-only) blocks."""
    seen = set()
    while True:
        preds = list(graph.predecessors(block))
        if len(preds) != 1 or preds[0] in seen:
            return None
        block = preds[0]
        seen.add(block)
        if block.statements and isinstance(block.statements[-1], ConditionalJump):
            return block
        if not is_jump_only(block):
            return None


def skip_jumps(graph: networkx.DiGraph, block: Block) -> Block:
    """Follow trampoline blocks until a block that does something."""
    seen = set()
    while block not in seen and is_jump_only(block):
        seen.add(block)
        succs = list(graph.successors(block))
        if len(succs) != 1:
            break
        block = succs[0]
    return block


def leads_to(graph: networkx.DiGraph, block: Block, target: Block) -> bool:
    """Whether ``block`` is ``target`` or a trampoline chain ending at it."""
    seen = set()
    while block is not target and block not in seen and is_jump_only(block):
        seen.add(block)
        succs = list(graph.successors(block))
        if len(succs) != 1:
            return False
        block = succs[0]
    return block is target


def block_before(graph: networkx.DiGraph, block: Block, target: Block) -> Block | None:
    """The last block of the trampoline chain from ``block`` to ``target`` (``block`` itself when it is adjacent)."""
    seen = set()
    while block is not target and block not in seen:
        seen.add(block)
        succs = list(graph.successors(block))
        if len(succs) != 1 or not is_jump_only(block):
            return None
        if succs[0] is target:
            return block
        block = succs[0]
    return None


def only_spills(block: Block) -> bool:
    """Register moves and non-global stores only before the terminal call."""
    for stmt in block.statements[:-1]:
        if isinstance(stmt, (Label, Assignment, Jump)):
            continue
        if isinstance(stmt, Store) and not isinstance(stmt.addr, Const):
            continue
        return False
    return True


def prune_dead_end(pass_, block: Block) -> None:
    # a trampoline whose jump was just removed has nothing left; take its predecessors' branch away too
    while (
        block in pass_._graph
        and pass_._graph.out_degree(block) == 0
        and all(isinstance(stmt, Label) for stmt in block.statements)
    ):
        preds = list(pass_._graph.predecessors(block))
        if not pass_.remove_block(block) or len(preds) != 1:
            return
        block = preds[0]


def dominates(pass_, a: Block, b: Block) -> bool:
    idoms = pass_._idoms
    if idoms is None:
        entry = next((n for n in pass_._graph.nodes if (n.addr, n.idx) == pass_.entry_node_addr), None)
        if entry is None:
            entry = next(iter(pass_._graph.nodes))
        idoms = pass_._idoms = networkx.immediate_dominators(pass_._graph, entry)
    node = b
    while True:
        if node is a:
            return True
        parent = idoms.get(node)
        if parent is None or parent is node:
            return False
        node = parent


def drop_phi_sources(block: Block, gone: Block) -> None:
    key = (gone.addr, gone.idx)
    stmts = []
    changed = False
    for stmt in block.statements:
        if isinstance(stmt, Assignment) and isinstance(stmt.src, Phi):
            entries = [(k, v) for k, v in stmt.src.src_and_vvars if k != key]
            if len(entries) != len(stmt.src.src_and_vvars):
                phi = Phi(stmt.src.idx, stmt.src.bits, entries, **stmt.src.tags)
                stmt = Assignment(stmt.idx, stmt.dst, phi, **stmt.tags)
                changed = True
        stmts.append(stmt)
    if changed:
        block.statements = stmts
