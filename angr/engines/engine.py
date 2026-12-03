from __future__ import annotations

import abc
from typing import TYPE_CHECKING, Any, TypeVar

import angr

if TYPE_CHECKING:
    import archinfo

DataType_co = TypeVar("DataType_co", covariant=True)


class SimEngine[StateType, ResultType](metaclass=abc.ABCMeta):
    """
    A SimEngine is a type which understands how to perform execution on a state.
    """

    project: angr.Project
    arch: archinfo.Arch
    state: StateType

    def __init__(self, project: angr.Project):
        self.project = project
        self.arch = self.project.arch

    def __getstate__(self) -> tuple[Any, ...]:
        return (self.project,)

    def __setstate__(self, state: tuple[Any, ...]) -> None:
        self.project = state[0]
