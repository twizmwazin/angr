from __future__ import annotations

from angr.analyses.analysis import AnalysesHub
from angr.analyses.typehoon.typehoon import Typehoon
from angr.analyses.typehoon.typevars import TypeVariable, TypeVariableManager
from angr.rust.sim_type import RustSimTypeInt
from angr.rust.typehoon.translator import RustTypeTranslator
from angr.sim_type import SimStruct, SimTypeBottom
from angr.sim_variable import SimVariable


class RustTypehoon(Typehoon):
    """Rust-aware type inference engine extending the base Typehoon."""

    def __init__(
        self,
        constraints,
        func_var,
        ground_truth=None,
        var_mapping: dict[SimVariable, set[TypeVariable]] | None = None,
        must_struct: set[TypeVariable] | None = None,
        stackvar_max_sizes: dict[TypeVariable, int] | None = None,
        stack_offset_tvs: dict[int, TypeVariable] | None = None,
        constraint_set_degradation_threshold: int = 150,
        type_translator: RustTypeTranslator | None = None,
        tv_manager: TypeVariableManager | None = None,
    ):
        super().__init__(
            constraints,
            func_var,
            ground_truth,
            var_mapping,
            must_struct,
            stackvar_max_sizes,
            stack_offset_tvs,
            constraint_set_degradation_threshold,
            type_translator=(type_translator if type_translator is not None else RustTypeTranslator(self.project.arch)),
            tv_manager=tv_manager,
        )

    def _candidate_type(self, ty):
        return ty.with_arch(self.project.arch)

    def _bottom_fallback_type(self, var, ty):
        if isinstance(ty, SimTypeBottom) and var.size is not None:
            ty = RustSimTypeInt(signed=False, size=var.size * self.project.arch.byte_width).with_arch(self.project.arch)
        return ty

    def _struct_name(self, manager, func_addr, var, the_type):
        return the_type.name if isinstance(the_type, SimStruct) else None

    def _translate_to_simtypes(self):
        """
        Translate solutions in type variables to solutions in SimTypes.
        """

        if self.solution is None:
            return

        simtypes_solution = {}
        translator = self._type_translator
        needs_backpatch = set()

        for tv, sol in self.solution.items():
            simtypes_solution[tv], has_nonexistent_ref = translator.tc2simtype(sol)
            if has_nonexistent_ref:
                needs_backpatch.add(tv)

        # back patch
        for tv in needs_backpatch:
            translator.backpatch(simtypes_solution[tv], simtypes_solution)

        self.simtypes_solution = simtypes_solution
        self.structs = translator.structs

    def _specialize_struct(self, tc, memo: set | None = None):
        return None


AnalysesHub.register_default("RustTypehoon", RustTypehoon)
