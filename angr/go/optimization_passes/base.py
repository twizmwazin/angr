from __future__ import annotations

import contextlib

from angr.ailment.expression import Call, Const, VirtualVariable
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.enums import Flavors
from angr.go.sim_type import GoSimTypeFunction
from angr.go.utils.names import call_target_name, normalize_go_func_name
from angr.sim_type import SimTypeFunction


class GoOptimizationPass(OptimizationPass):
    """Helpers shared by the Go optimization passes."""

    def callee_name(self, call: Call) -> str | None:
        name = call_target_name(self.project, call)
        return normalize_go_func_name(name) if name is not None else None

    def _new_varid(self) -> int:
        varid = self.vvar_id_start
        self.vvar_id_start += 1
        return varid

    def _callee_prototype(self, call: Call) -> GoSimTypeFunction | None:
        name = call_target_name(self.project, call)
        if name is None:
            return None
        if isinstance(call.target, Const) and self.kb.functions.contains_addr(call.target.value_int):
            proto = self.kb.functions.get_by_addr(call.target.value_int).get_prototype(Flavors.GO_FLAVOR)
            if isinstance(proto, GoSimTypeFunction):
                return proto
        return self.kb.go_signatures.prototype(name)

    def _mapped_callee_prototype(self, call: Call) -> SimTypeFunction | None:
        proto = variable_map_of(self.manager).prototype(call)
        if proto is None and isinstance(call.target, Const) and self.kb.functions.contains_addr(call.target.value_int):
            proto = self.kb.functions.get_by_addr(call.target.value_int).get_prototype(Flavors.GO_FLAVOR)
        if not isinstance(proto, GoSimTypeFunction):
            name = self.callee_name(call)
            with contextlib.suppress(Exception):
                proto = self.kb.go_signatures.prototype(name) if name is not None else None
        return proto

    def _drop_dead_vvar_defs(self, blocks, counter_cls, droppable) -> None:
        """Drop, to a fixpoint, the assignments in ``blocks`` that ``droppable`` accepts and whose variable is unused."""
        while True:
            counter = counter_cls()
            for block in self._graph.nodes:
                counter.walk(block)
            dropped = False
            for block in blocks:
                kept = []
                for stmt in block.statements:
                    if (
                        isinstance(stmt, Assignment)
                        and isinstance(stmt.dst, VirtualVariable)
                        and droppable(stmt)
                        and counter.counts[stmt.dst.varid] <= 1
                    ):
                        dropped = True
                        continue
                    kept.append(stmt)
                if len(kept) != len(block.statements):
                    block.statements = kept
            if not dropped:
                return
