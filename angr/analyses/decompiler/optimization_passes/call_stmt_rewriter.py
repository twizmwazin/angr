from __future__ import annotations

import logging

from angr.ailment.statement import Assignment, SideEffectStatement

from .optimization_pass import OptimizationPass, OptimizationPassStage

_l = logging.getLogger(name=__name__)


class CallStatementRewriter(OptimizationPass):
    """
    Rewrite call statements to assignments if needed.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_MAKING_CALLSITES
    NAME = "Unify call statements on demand."
    DESCRIPTION = (__doc__ or "").strip()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.analyze()

    def _check(self):
        return True, None

    def _analyze(self, cache=None):
        updates = {}

        for block in self._graph.nodes:
            new_stmts = list(block.statements)
            changed = False
            for idx, stmt in enumerate(block.statements):
                if isinstance(stmt, SideEffectStatement) and stmt.ret_expr is not None and stmt.fp_ret_expr is None:
                    src = stmt.expr.copy()
                    new_stmts[idx] = Assignment(stmt.idx, stmt.ret_expr, src, **stmt.tags)
                    changed = True
            if changed:
                updates[block] = block.copy(statements=new_stmts)

        if self._update_blocks(updates):
            self.out_graph = self._graph
