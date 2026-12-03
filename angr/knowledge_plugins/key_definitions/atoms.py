from __future__ import annotations

from collections.abc import Hashable
from enum import Enum, auto
from typing import Any

from archinfo import Arch, Endness, RegisterOffset

from angr import ailment, claripy
from angr.calling_conventions import SimFunctionArgument, SimRegArg, SimStackArg
from angr.engines.light import SpOffset

from .heap_address import HeapAddress


class AtomKind(Enum):
    """
    An enum indicating the class of an atom
    """

    REGISTER = auto()
    MEMORY = auto()
    TMP = auto()
    GUARD = auto()
    CONSTANT = auto()


class Atom:
    """
    This class represents a data storage location manipulated by IR instructions.

    It could either be a Tmp (temporary variable), a Register, a MemoryLocation.
    """

    __slots__ = ("_hash", "size")

    size: int
    _hash: int | None

    def __init__(self, size: int):
        """
        :param size:  The size of the atom in bytes
        """
        self.size = size
        self._hash = None

    def __getstate__(self) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        # Exclude the cached hash from the pickle: it folds in per-process-salted
        # string hashes (e.g. register names), so a persisted value is stale when
        # unpickled in another process. It is recomputed lazily instead.
        slotstate = {
            slot: getattr(self, slot)
            for klass in type(self).__mro__
            for slot in getattr(klass, "__slots__", ())
            if slot != "_hash" and hasattr(self, slot)
        }
        return getattr(self, "__dict__", None), slotstate

    def __setstate__(self, state: tuple[dict[str, Any] | None, dict[str, Any] | None] | dict[str, Any]) -> None:
        dictstate, slotstate = state if isinstance(state, tuple) else (None, state)
        if dictstate:
            self.__dict__.update(dictstate)
        for slot, value in (slotstate or {}).items():
            if slot != "_hash":
                setattr(self, slot, value)
        self._hash = None

    def __repr__(self) -> str:
        raise NotImplementedError

    @property
    def bits(self) -> int:
        return self.size * 8

    @property
    def _size(self) -> int:
        return self.size

    @_size.setter
    def _size(self, v: int) -> None:
        self.size = v

    @staticmethod
    def from_ail_expr(expr: ailment.Expr.Expression, arch: Arch, full_reg: bool = False) -> Register:
        if isinstance(expr, ailment.Expr.Register):
            if full_reg:
                reg_name = arch.translate_register_name(expr.reg_offset)
                return Register(arch.registers[reg_name][0], arch.registers[reg_name][1])
            return Register(expr.reg_offset, expr.size)
        raise TypeError(f"Expression type {type(expr)} is not yet supported")

    @staticmethod
    def from_argument(
        argument: SimFunctionArgument, arch: Arch, full_reg: bool = False, sp: int | None = None
    ) -> Register | MemoryLocation:
        """
        Instantiate an `Atom` from a given argument.

        :param argument: The argument to create a new atom from.
        :param arch: The argument representing archinfo architecture for argument.
        :param full_reg: Whether to return an atom indicating the entire register if the argument only specifies a
                        slice of the register.
        :param sp:      The current stack offset. Optional. Only used when argument is a SimStackArg.
        """
        if isinstance(argument, SimRegArg):
            if argument.reg_name not in arch.registers:
                # e.g., the x87 st0 an X86 calling convention returns floats in
                raise ValueError(f"Register {argument.reg_name} is unknown to {arch.name}")
            if full_reg:
                return Register(arch.registers[argument.reg_name][0], arch.registers[argument.reg_name][1])
            return Register(arch.registers[argument.reg_name][0] + argument.reg_offset, argument.size)
        if isinstance(argument, SimStackArg):
            if sp is None:
                raise ValueError("You must provide a stack pointer to translate a SimStackArg")
            return MemoryLocation(
                SpOffset(arch.bits, argument.stack_offset + sp), argument.size, endness=arch.memory_endness
            )
        raise TypeError(f"Argument type {type(argument)} is not yet supported.")

    @staticmethod
    def reg(thing: str | RegisterOffset, size: int | None = None, arch: Arch | None = None) -> Register:
        """
        Create a Register atom.

        :param thing:   The register offset (e.g., project.arch.registers["rax"][0]) or the register name (e.g., "rax").
        :param size:    Size of the register atom. Must be provided when creating the atom using a register offset.
        :param arch:    The architecture. Must be provided when creating the atom using a register name.
        :return:        The Register Atom object.
        """

        if isinstance(thing, str):
            if arch is None:
                raise ValueError(
                    "Cannot create a Register Atom by register name without having an architecture "
                    "specified through arch!"
                )
            if thing not in arch.registers:
                raise ValueError(f"Unknown register name {thing} for architecture {arch.name}")
            reg_offset, size_ = arch.registers[thing]
            if size is None:
                size = size_
        elif isinstance(thing, RegisterOffset):
            reg_offset = thing
            if size is None:
                raise ValueError("You must provide a size when specifying the register offset")
        else:
            raise TypeError(
                "Unsupported type of register. It must be a string (for register name) or an int (for register offset)"
            )
        return Register(reg_offset, size)

    register = reg

    @staticmethod
    def mem(addr: SpOffset | HeapAddress | int, size: int, endness: Endness | None = None) -> MemoryLocation:
        """
        Create a MemoryLocation atom,

        :param addr:        The memory location. Can be an SpOffset for stack variables, an int for global memory
                            variables, or a HeapAddress for items on the heap.
        :param size:        Size of the atom.
        :param endness:     Optional, either "Iend_LE" or "Iend_BE".
        :return:            The MemoryLocation Atom object.
        """
        return MemoryLocation(addr, size, endness=endness)

    memory = mem

    def _identity(self) -> Hashable:
        raise NotImplementedError

    def __hash__(self) -> int:
        if self._hash is None:
            self._hash = hash(self._identity())
        return self._hash

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Atom) and type(self) is type(other) and self._identity() == other._identity()

    # The atom is serialized as a wrapping ``Atom`` cmessage carrying the per-kind inner cmessage in a oneof field;
    # ``parse_from_cmessage`` dispatches on ``WhichOneof("kind")`` to the right subclass.


class GuardUse(Atom):
    """
    Implements a guard use.
    """

    __slots__ = ("target",)

    def __init__(self, target: int):
        super().__init__(0)
        self.target: int = target

    def __repr__(self) -> str:
        return f"<Guard {self.target:#x}>"

    def _identity(self) -> tuple[int]:
        return (self.target,)


class ConstantSrc(Atom):
    """
    Represents a constant.
    """

    __slots__ = ("value",)

    def __init__(self, value: int, size: int):
        super().__init__(size)
        self.value: int = value

    def __repr__(self) -> str:
        return f"<Const {self.value}>"

    def _identity(self) -> tuple[int, int]:
        return (self.value, self.size)


class Tmp(Atom):
    """
    Represents a variable used by the IR to store intermediate values.
    """

    __slots__ = ("tmp_idx",)

    def __init__(self, tmp_idx: int, size: int):
        super().__init__(size)
        self.tmp_idx: int = tmp_idx

    def __repr__(self) -> str:
        return f"<Tmp {self.tmp_idx}>"

    def _identity(self) -> int:
        return hash(("tmp", self.tmp_idx))


class Register(Atom):
    """
    Represents a given CPU register.

    As an IR abstracts the CPU design to target different architectures, registers are represented as a separated memory
    space.
    Thus a register is defined by its offset from the base of this memory and its size.

    :ivar int reg_offset:    The offset from the base to define its place in the memory bloc.
    :ivar int size:          The size, in number of bytes.
    """

    __slots__ = ("reg_offset",)

    def __init__(self, reg_offset: RegisterOffset | int, size: int):
        super().__init__(size)

        self.reg_offset: RegisterOffset = RegisterOffset(reg_offset)

    def __repr__(self) -> str:
        return f"<Reg {self.reg_offset}<{self.size}>>"

    def _identity(self) -> tuple[RegisterOffset, int]:
        return (self.reg_offset, self.size)

    def name(self, arch: Arch) -> str:
        return arch.translate_register_name(self.reg_offset, self.size)


class VirtualVariable(Atom):
    """
    Represents a virtual variable.
    """

    __slots__ = (
        "category",
        "oident",
        "varid",
    )

    def __init__(
        self,
        varid: int,
        size: int,
        category: ailment.Expr.VirtualVariableCategory,
        oident: str | int | tuple | None = None,
    ):
        super().__init__(size)

        self.varid: int = varid
        self.category: ailment.Expr.VirtualVariableCategory = category
        self.oident = oident

    def __repr__(self) -> str:
        return f"<VVar {self.varid}<{self.size}>>"

    def _identity(self) -> tuple[int, int]:
        return self.varid, self.size

    @property
    def was_reg(self) -> bool:
        return self.category == ailment.Expr.VirtualVariableCategory.REGISTER

    @property
    def was_stack(self) -> bool:
        return self.category == ailment.Expr.VirtualVariableCategory.STACK

    @property
    def was_parameter(self) -> bool:
        return self.category == ailment.Expr.VirtualVariableCategory.PARAMETER

    @property
    def was_tmp(self) -> bool:
        return self.category == ailment.Expr.VirtualVariableCategory.TMP

    @property
    def reg_offset(self) -> int | None:
        if self.was_reg:
            return self.oident
        return None

    @property
    def stack_offset(self) -> int | None:
        if self.was_stack:
            return self.oident
        return None

    @property
    def tmp_idx(self) -> int | None:
        return self.oident if self.was_tmp else None


class MemoryLocation(Atom):
    """
    Represents a memory slice.

    It is characterized by its address and its size.
    """

    __slots__ = (
        "addr",
        "endness",
    )

    def __init__(self, addr: SpOffset | HeapAddress | int | claripy.ast.BV, size: int, endness: Endness | None = None):
        """
        :param int addr: The address of the beginning memory location slice.
        :param int size: The size of the represented memory location, in bytes.
        """
        super().__init__(size)

        self.addr: SpOffset | HeapAddress | int | claripy.ast.BV = addr
        self.endness: Endness | None = endness

    def __repr__(self) -> str:
        address_format = hex(self.addr) if type(self.addr) is int else self.addr
        stack_format = " (stack)" if self.is_on_stack else ""

        return f"<Mem {address_format}<{self.size}>{stack_format}>"

    @property
    def is_on_stack(self) -> bool:
        """
        True if this memory location is located on the stack.
        """
        return isinstance(self.addr, SpOffset)

    @property
    def symbolic(self) -> bool:
        if isinstance(self.addr, int):
            return False
        if isinstance(self.addr, SpOffset):
            return type(self.addr.offset) is not int
        return True

    def __eq__(self, other: object) -> bool:
        # pylint:disable=isinstance-second-argument-not-valid-type
        return (
            type(other) is MemoryLocation
            and (
                self.addr is other.addr
                if (isinstance(self.addr, claripy.ast.BV) or isinstance(other.addr, claripy.ast.BV))
                else self.addr == other.addr
            )
            and self.size == other.size
            and self.endness == other.endness
        )

    __hash__ = Atom.__hash__

    def _identity(self) -> tuple[SpOffset | HeapAddress | int | claripy.ast.BV, int, Endness | None]:
        return self.addr, self.size, self.endness


atom_kind_mapping: dict[AtomKind, type[Atom]] = {
    AtomKind.REGISTER: Register,
    AtomKind.MEMORY: MemoryLocation,
    AtomKind.TMP: Tmp,
    AtomKind.GUARD: GuardUse,
    AtomKind.CONSTANT: ConstantSrc,
}
