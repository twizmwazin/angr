from __future__ import annotations

import contextlib
import logging

import networkx
from networkx import NetworkXError

from angr.ailment import Block, Const
from angr.ailment.expression import Phi, VirtualVariable
from angr.ailment.statement import Assignment, ConditionalJump, Jump
from angr.utils.ail import same_statements, with_statement
from angr.utils.graph import replace_nodes_in_place

l = logging.getLogger(name=__name__)


class CFGTransformationMixin:
    """Mixin providing CFG graph transformation operations (block removal, splitting, etc.)."""

    # remove_block() never removes the block at this (address, index). OptimizationPass sets it to the function's entry;
    # a mixin built on a bare graph does not have it.
    entry_node_addr: tuple[int, int]

    def __init__(self, graph):
        self._graph: networkx.DiGraph = graph
        self._block_by_addr_and_idx: dict[tuple[int, int], Block] = {}

        self.update_block_indexes()

    def update_block_indexes(self):
        self._block_by_addr_and_idx = {}
        for block in self._graph.nodes:
            self._block_by_addr_and_idx[(block.addr, block.idx)] = block

    def _replace_graph_block(self, block: Block, new_block: Block) -> Block:
        """
        Put ``new_block`` where ``block`` is in the graph and in the indexes.
        """
        replace_nodes_in_place(self._graph, {block: new_block})
        self._reindex_block(block, new_block)
        return new_block

    def _reindex_block(self, old_block: Block, new_block: Block) -> None:
        self._block_by_addr_and_idx.pop((old_block.addr, old_block.idx), None)
        self._block_by_addr_and_idx[(new_block.addr, new_block.idx)] = new_block
        # an optimization pass has its own indexes
        reindex_block = getattr(super(), "_reindex_block", None)
        if reindex_block is not None:
            reindex_block(old_block, new_block)

    def remove_jump_target(self, block: Block, jump_target: Const | int, jump_target_idx: int) -> Block | None:
        """
        :return:    The block that is now in the graph in place of ``block``, or None if ``block`` does not jump there.
        """
        removed = False
        last_stmt = block.statements[-1] if block.statements else None
        if isinstance(jump_target, Const):
            jump_target = jump_target.value_int
        if isinstance(last_stmt, Jump):
            if (
                isinstance(last_stmt.target, Const)
                and last_stmt.target.value_int == jump_target
                and last_stmt.target_idx == jump_target_idx
            ):
                block = self._replace_graph_block(block, block.copy(statements=block.statements[:-1]))
                removed = True
        elif isinstance(last_stmt, ConditionalJump):
            new_target, new_target_idx = None, 0
            if (
                isinstance(last_stmt.true_target, Const)
                and last_stmt.true_target.value_int == jump_target
                and last_stmt.true_target_idx == jump_target_idx
            ):
                new_target = last_stmt.false_target
                new_target_idx = last_stmt.false_target_idx
            elif (
                isinstance(last_stmt.false_target, Const)
                and last_stmt.false_target.value_int == jump_target
                and last_stmt.false_target_idx == jump_target_idx
            ):
                new_target = last_stmt.true_target
                new_target_idx = last_stmt.true_target_idx
            if new_target:
                new_stmt = Jump(
                    last_stmt.idx,
                    new_target,
                    new_target_idx,
                    **last_stmt.tags,
                )
                block = self._replace_graph_block(block, with_statement(block, -1, new_stmt))
                removed = True
        if removed:
            target_block = self._block_by_addr_and_idx.get((jump_target, jump_target_idx), None)
            if target_block:
                with contextlib.suppress(NetworkXError):
                    self._graph.remove_edge(block, target_block)
        return block if removed else None

    def remove_false_branch(self, block: Block) -> None:
        if block.statements and isinstance(block.statements[-1], ConditionalJump):
            jump = block.statements[-1]
            false_target = jump.false_target
            if isinstance(false_target, Const):
                self.remove_jump_target(block, false_target, jump.false_target_idx)

    def _update_phi_variables_after_removing_block(self, preds, removed_block: Block, candidates=None) -> None:
        """
        :param candidates:  Blocks that may hold phis sourced from ``removed_block``, i.e., its former successors.
                            Scanning only them keeps repeated removals linear; None scans the whole graph.
        """
        rblock_phi_to_src: dict[int, dict[tuple[int, int] | None, VirtualVariable | None]] = {}
        for stmt in removed_block.statements:
            if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and isinstance(stmt.src, Phi):
                rblock_phi_to_src[stmt.dst.varid] = dict(stmt.src.src_and_vvars)

        graph = self._graph
        blocks = graph.nodes if candidates is None else [b for b in candidates if b is not removed_block and b in graph]
        updates: dict[Block, Block] = {}
        for block in blocks:
            new_stmts = list(block.statements)
            for idx, stmt in enumerate(block.statements):
                if isinstance(stmt, Assignment) and isinstance(stmt.src, Phi) and isinstance(stmt.dst, VirtualVariable):
                    # remove the variable from the specified source
                    new_src_and_vvars = {}
                    for src, vvar in stmt.src.src_and_vvars:
                        if src != (removed_block.addr, removed_block.idx):
                            new_src_and_vvars[src] = vvar
                        else:
                            # we need to handle two cases:
                            # - vvar might be defined in the removed block
                            # - pred is already a predecessor of the current block
                            if vvar and vvar.varid in rblock_phi_to_src:
                                # vvar is defined in the removed block
                                replacements = rblock_phi_to_src[vvar.varid]
                            else:
                                replacements = {(pred.addr, pred.idx): vvar for pred in preds}
                            for repl_src, repl_vvar in replacements.items():
                                if repl_src not in new_src_and_vvars:
                                    new_src_and_vvars[repl_src] = repl_vvar
                    # make it a list
                    new_src_and_vvars_lst = list(new_src_and_vvars.items())
                    new_phi = Phi(stmt.src.idx, stmt.src.bits, new_src_and_vvars_lst, **stmt.src.tags)
                    new_stmts[idx] = Assignment(stmt.idx, stmt.dst, new_phi, **stmt.tags)
            if not same_statements(new_stmts, block.statements):
                updates[block] = block.copy(statements=new_stmts)

        replace_nodes_in_place(graph, updates)
        for block, new_block in updates.items():
            self._reindex_block(block, new_block)

    def replace_jump_target(
        self,
        block,
        old_target: Const | int | None,
        old_target_idx: int,
        new_target: Const | int,
        new_target_idx: int,
    ) -> Block:
        """
        :return:    The block that is now in the graph in place of ``block``.
        """
        new_stmt: Jump | ConditionalJump | None = None
        if isinstance(old_target, Const):
            old_target = old_target.value_int
        if isinstance(new_target, Const):
            new_target = new_target.value_int
        last_stmt = block.statements[-1] if block.statements else None
        if isinstance(last_stmt, Jump):
            if old_target is None or (
                isinstance(last_stmt.target, Const)
                and last_stmt.target.value_int == old_target
                and last_stmt.target_idx == old_target_idx
            ):
                new_stmt = last_stmt.copy_with(
                    target=Const(0, new_target, last_stmt.target.bits), target_idx=new_target_idx
                )
        elif isinstance(last_stmt, ConditionalJump):
            true_tgt = last_stmt.true_target
            false_tgt = last_stmt.false_target
            if old_target is None or (
                isinstance(true_tgt, Const)
                and isinstance(false_tgt, Const)
                and (
                    (true_tgt.value_int == old_target and false_tgt.value_int == new_target)
                    or (false_tgt.value_int == old_target and true_tgt.value_int == new_target)
                )
            ):
                if isinstance(true_tgt, Const) and isinstance(false_tgt, Const):
                    target = Const(0, new_target, true_tgt.bits)
                    if true_tgt.value_int == old_target and false_tgt.value_int == new_target:
                        new_target_idx = last_stmt.false_target_idx
                    else:
                        new_target_idx = last_stmt.true_target_idx
                    new_stmt = Jump(
                        last_stmt.idx,
                        target,
                        new_target_idx,
                        **last_stmt.tags,
                    )
            elif (
                isinstance(last_stmt.true_target, Const)
                and last_stmt.true_target.value_int == old_target
                and last_stmt.true_target_idx == old_target_idx
            ):
                old_tgt = last_stmt.true_target
                new_stmt = ConditionalJump(
                    last_stmt.idx,
                    last_stmt.condition,
                    Const(old_tgt.idx, new_target, old_tgt.bits, **old_tgt.tags),
                    last_stmt.false_target,
                    true_target_idx=new_target_idx,
                    false_target_idx=last_stmt.false_target_idx,
                    **last_stmt.tags,
                )
            elif (
                isinstance(last_stmt.false_target, Const)
                and last_stmt.false_target.value_int == old_target
                and last_stmt.false_target_idx == old_target_idx
            ):
                old_tgt = last_stmt.false_target
                new_stmt = ConditionalJump(
                    last_stmt.idx,
                    last_stmt.condition,
                    last_stmt.true_target,
                    Const(old_tgt.idx, new_target, old_tgt.bits, **old_tgt.tags),
                    true_target_idx=last_stmt.true_target_idx,
                    false_target_idx=new_target_idx,
                    **last_stmt.tags,
                )

        if new_stmt is not None:
            block = self._replace_graph_block(block, with_statement(block, -1, new_stmt))

        if old_target:
            try:
                old_target_block = self._block_by_addr_and_idx.get((old_target, old_target_idx), None)
                if old_target_block:
                    self._graph.remove_edge(block, old_target_block)
            except NetworkXError:
                pass
        else:
            for succ in list(self._graph.successors(block)):
                with contextlib.suppress(NetworkXError):
                    self._graph.remove_edge(block, succ)
        new_target_block = self._block_by_addr_and_idx.get((new_target, new_target_idx), None)
        assert new_target_block is not None
        self._graph.add_edge(block, new_target_block)
        return block

    def remove_block(self, block: Block):
        graph = self._graph

        if block not in graph:
            l.warning("%s not in graph", block)
            return False
        entry = getattr(self, "entry_node_addr", None)
        if (block.addr, block.idx) == entry:
            # the rest of the decompiler finds the entry block by its address
            return False

        succs = list(graph.successors(block))
        succ_keys = [(succ.addr, succ.idx) for succ in succs]
        num_successors = len(succs)
        preds = list(graph.predecessors(block))

        if num_successors == 2:
            # We only handle a special case here, where one of the successors is the removed block itself
            block = self.remove_jump_target(block, block.addr, block.idx) or block
            num_successors = len(list(graph.successors(block)))
            if num_successors != 1:
                # l.warning("Failed to remove block with more two successor")
                return False

        if num_successors == 1:
            new_target_block = next(iter(graph.successors(block)))
            for pred in list(graph.predecessors(block)):
                if pred is block:
                    continue
                self.replace_jump_target(pred, block.addr, block.idx, new_target_block.addr, new_target_block.idx)
        elif num_successors == 0:
            for pred in list(graph.predecessors(block)):
                self.remove_jump_target(pred, block.addr, block.idx)
        else:
            l.warning("Can not remove block with more than two successors")
            return False

        # Remove block from graph
        graph.remove_node(block)
        self._update_phi_variables_after_removing_block(preds, block, candidates=succs)
        if (block.addr, block.idx) in self._block_by_addr_and_idx:
            del self._block_by_addr_and_idx[(block.addr, block.idx)]
        l.debug("Block:\n%sremoved by %s.%s", block, self.__class__.__module__, self.__class__.__name__)

        # Remove old successors (and their successors recursively) with no predecessor
        # Notice that old successors may not be connected to the predecessors of original block
        succs = [succ for key in succ_keys if (succ := self._block_by_addr_and_idx.get(key)) is not None]
        while succs:
            succ = succs.pop(0)
            if succ in graph and graph.in_degree(succ) == 0 and (succ.addr, succ.idx) != entry:
                succs += list(self._graph.successors(succ))
                graph.remove_node(succ)
                if (succ.addr, succ.idx) in self._block_by_addr_and_idx:
                    del self._block_by_addr_and_idx[(succ.addr, succ.idx)]
                l.debug(
                    "Successor:\n%sremoved by %s.%s because of zero in-degree",
                    block,
                    self.__class__.__module__,
                    self.__class__.__name__,
                )

        return True

    def split_block(self, block: Block, new_head_stmt):
        if new_head_stmt not in block.statements:
            return None, None
        preds = list(self._graph.predecessors(block))
        succs = list(self._graph.successors(block))

        stmt_idx = block.statements.index(new_head_stmt)
        first_stmts = block.statements[:stmt_idx]
        second_stmts = block.statements[stmt_idx:]
        first_block = block.copy(statements=first_stmts)
        second_block = block.copy_with(addr=new_head_stmt.tags["ins_addr"], statements=second_stmts)

        for pred in preds:
            self._graph.add_edge(pred, first_block)

        for succ in succs:
            self._graph.add_edge(second_block, succ)

        self._graph.add_edge(first_block, second_block)

        self._graph.remove_node(block)

        self._block_by_addr_and_idx[(first_block.addr, first_block.idx)] = first_block
        self._block_by_addr_and_idx[(second_block.addr, second_block.idx)] = second_block

        self._update_phi_variables_after_removing_block([second_block], block, candidates=succs)

        return first_block, second_block
