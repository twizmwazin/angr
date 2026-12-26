from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from angr.ailment.statement import ConditionalJump, Jump, Label, Statement
from angr.utils.ail import same_statements
from angr.utils.graph import replace_nodes_in_place

if TYPE_CHECKING:
    import networkx

    from angr.ailment import AILBlockRewriter
    from angr.ailment.block import Block
    from angr.analyses.decompiler.mixins.cfg_transformation_mixin import CFGTransformationMixin
    from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass


def block_key(block: Block) -> tuple[int, int]:
    """What identifies a block in the graph no matter how often it is replaced."""
    return block.addr, block.idx


def current_block(pass_: CFGTransformationMixin, block: Block) -> Block:
    """
    The block that is now in the graph of ``pass_`` in place of ``block``, which an edit may have replaced; ``block``
    itself if it was removed.
    """
    return pass_._block_by_addr_and_idx.get(block_key(block), block)


def replace_blocks(pass_: OptimizationPass, replacements: Mapping[Block, Block]) -> None:
    """
    Put new blocks where old ones are in the graph and in the block indexes of ``pass_``. This does not set the output
    graph of the pass. Any other reference to an old block is stale afterwards.
    """
    replacements = {old: new for old, new in replacements.items() if old is not new}
    replace_nodes_in_place(pass_._graph, replacements)
    for old, new in replacements.items():
        pass_._reindex_block(old, new)


def replace_block_statements(pass_: OptimizationPass, block: Block, stmts: Sequence[Statement]) -> Block:
    """Give ``block`` new statements in the graph of ``pass_``. Returns the block that is now in the graph."""
    if same_statements(stmts, block.statements):
        return block
    new_block = block.copy(statements=stmts)
    replace_blocks(pass_, {block: new_block})
    return new_block


def rewrite_blocks(pass_: OptimizationPass, rewriter: AILBlockRewriter) -> None:
    """Run ``rewriter`` over every block in the graph of ``pass_``."""
    replace_blocks(pass_, {block: rewriter.walk(block) for block in pass_._graph.nodes})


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
