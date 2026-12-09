from __future__ import annotations

from angr.analyses.analysis import AnalysesHub
from angr.analyses.typehoon.typehoon import Typehoon
from angr.analyses.typehoon.typevars import TypeVariable, TypeVariableManager
from angr.enums import Flavors
from angr.go.sim_type import GoSimStruct, GoSimTypeInt
from angr.go.typehoon.translator import GoTypeTranslator
from angr.sim_type import SimStruct, SimTypeBottom
from angr.sim_variable import SimVariable


class GoTypehoon(Typehoon):
    """Go-aware type inference engine: solutions come back as Go SimTypes."""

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
        type_translator: GoTypeTranslator | None = None,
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
            type_translator=(type_translator if type_translator is not None else GoTypeTranslator(self.project.arch)),
            tv_manager=tv_manager,
        )

    def update_variable_types(
        self,
        func_addr: int | str,
        var_to_typevars: dict[SimVariable, set[TypeVariable]],
        stack_offset_tvs: dict[int, TypeVariable] | None = None,
        flavor: str | None = Flavors.GO_FLAVOR,
    ) -> None:
        super().update_variable_types(func_addr, var_to_typevars, stack_offset_tvs, flavor)

    def _candidate_type(self, ty):
        return ty.with_arch(self.project.arch)

    def _bottom_fallback_type(self, var, ty):
        if isinstance(ty, SimTypeBottom) and var.size:
            ty = GoSimTypeInt(var.size * self.project.arch.byte_width, signed=False).with_arch(self.project.arch)
        return ty

    def _struct_name(self, manager, func_addr, var, the_type):
        return the_type.name if isinstance(the_type, SimStruct) and not isinstance(the_type, GoSimStruct) else None


AnalysesHub.register_default("GoTypehoon", GoTypehoon)
