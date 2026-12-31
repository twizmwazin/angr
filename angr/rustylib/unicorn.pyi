"""Native support for executing angr states in unicorn."""

import enum
from collections.abc import Buffer, Callable, Sequence
from typing import overload

MAX_REGISTER_BYTE_SIZE: int = 64

class SimOSEnum(enum.Enum):
    """The operating system that a state runs under."""

    SIMOS_CGC = 0

    SIMOS_LINUX = 1

    SIMOS_OTHER = 2

class StopReason(enum.IntEnum):
    """Why a run in unicorn stopped."""

    STOP_NORMAL = 0
    """Reached maximum steps"""

    STOP_STOPPOINT = 1
    """Hit a stop point"""

    STOP_ERROR = 2
    """Something wrong"""

    STOP_SYSCALL = 3
    """Unable to handle syscall"""

    STOP_EXECNONE = 4
    """Fetching empty page"""

    STOP_ZEROPAGE = 5
    """Accessing zero page"""

    STOP_NOSTART = 6
    """Failed to start"""

    STOP_SEGFAULT = 7
    """Permissions or mapping error"""

    STOP_ZERO_DIV = 8
    """Divide by zero"""

    STOP_NODECODE = 9
    """Instruction decoding error"""

    STOP_HLT = 10
    """hlt instruction encountered"""

    STOP_VEX_LIFT_FAILED = 11
    """Failed to lift block to VEX"""

    STOP_SYMBOLIC_PC = 12
    """Instruction pointer became symbolic"""

    STOP_SYMBOLIC_READ_ADDR = 13
    """Attempted to read from symbolic address"""

    STOP_SYMBOLIC_READ_SYMBOLIC_TRACKING_DISABLED = 14
    """
    Attempted to read symbolic data from memory but symbolic tracking is disabled
    """

    STOP_SYMBOLIC_WRITE_ADDR = 15
    """Attempted to write to symbolic address"""

    STOP_SYMBOLIC_BLOCK_EXIT_CONDITION = 16
    """Guard condition of block's exit statement is symbolic"""

    STOP_SYMBOLIC_BLOCK_EXIT_TARGET = 17
    """Target of default exit of block is symbolic"""

    STOP_UNSUPPORTED_STMT_PUTI = 18
    """Symbolic taint propagation for PutI statement not yet supported"""

    STOP_UNSUPPORTED_STMT_STOREG = 19
    """Symbolic taint propagation for StoreG statement not yet supported"""

    STOP_UNSUPPORTED_STMT_LOADG = 20
    """Symbolic taint propagation for LoadG statement not yet supported"""

    STOP_UNSUPPORTED_STMT_CAS = 21
    """Symbolic taint propagation for CAS statement not yet supported"""

    STOP_UNSUPPORTED_STMT_LLSC = 22
    """Symbolic taint propagation for LLSC statement not yet supported"""

    STOP_UNSUPPORTED_STMT_DIRTY = 23
    """Symbolic taint propagation for Dirty statement not yet supported"""

    STOP_UNSUPPORTED_EXPR_GETI = 25
    """Symbolic taint propagation for GetI expression not yet supported"""

    STOP_UNSUPPORTED_STMT_UNKNOWN = 24
    """Cannot propagate symbolic taint for unsupported VEX statement type"""

    STOP_UNSUPPORTED_EXPR_UNKNOWN = 26
    """Cannot propagate symbolic taint for unsupported VEX expression"""

    STOP_UNKNOWN_MEMORY_WRITE_SIZE = 27
    """Unicorn failed to determine size of memory write"""

    STOP_SYSCALL_ARM = 28
    """ARM syscalls are currently not supported by SimEngineUnicorn"""

    STOP_X86_CPUID = 29
    """Block executes cpuid which should be handled in VEX engine"""

    @staticmethod
    def name_stop(reason: int) -> str:
        """The name of a stop reason."""

    @staticmethod
    def get_stop_msg(reason: int) -> str:
        """What a stop reason means."""

    symbolic_stop_reasons: frozenset = ...

    unsupported_reasons: frozenset = ...

class StopDetails:
    """Why a run stopped, and in which block."""

    @property
    def stop_reason(self) -> StopReason: ...
    @property
    def block_addr(self) -> int: ...
    @property
    def block_size(self) -> int: ...
    def __init__(self, stop_reason: StopReason, block_addr: int, block_size: int) -> None: ...
    def __reduce__(self) -> tuple[type[StopDetails], tuple[StopReason, int, int]]: ...

available: bool = False
"""Whether the unicorn library could be loaded."""

class MemoryValue:
    """A byte of memory that a symbolic VEX statement depends on."""

    @property
    def address(self) -> int: ...
    @property
    def value(self) -> int: ...
    @property
    def is_value_set(self) -> bool: ...
    @property
    def is_value_symbolic(self) -> bool: ...

class RegisterValue:
    """The concrete value of a register at the start of a block."""

    @property
    def offset(self) -> int: ...
    @property
    def value(self) -> bytes:
        """
        The MAX_REGISTER_BYTE_SIZE bytes of the register's storage, of which the first ``size`` are in use.
        """

    @property
    def size(self) -> int: ...

class VEXStmtDetails:
    """A VEX statement to execute symbolically."""

    @property
    def stmt_idx(self) -> int: ...
    @property
    def has_memory_dep(self) -> bool: ...
    @property
    def memory_values(self) -> list[MemoryValue]: ...

class BlockDetails:
    """A block that has VEX statements to execute symbolically."""

    @property
    def block_addr(self) -> int: ...
    @property
    def block_size(self) -> int: ...
    @property
    def block_trace_ind(self) -> int: ...
    @property
    def has_symbolic_exit(self) -> bool: ...
    @property
    def symbolic_vex_stmts(self) -> list[VEXStmtDetails]: ...
    @property
    def register_values(self) -> list[RegisterValue]: ...

class State:
    """The native side of a run of a state in unicorn."""

    def __init__(
        self,
        uc: int,
        simos: SimOSEnum,
        handle_symbolic_addrs: bool,
        handle_symbolic_conditions: bool,
        handle_symbolic_syscalls: bool,
    ) -> None:
        """
        ``uc`` is the address of the uc_engine to run in, which has to outlive the state.
        """

    def hook(self) -> None: ...
    def unhook(self) -> None: ...
    def start(self, pc: int, step: int) -> int:
        """
        Emulate up to ``step`` blocks from ``pc``. Returns the uc_err of unicorn.
        """

    def stop(self, reason: StopReason) -> None: ...
    def sync(self) -> list[tuple[int, int]]:
        """
        The (address, length) ranges of memory that unicorn wrote and angr has yet to read back.
        """

    def step(self) -> int:
        """The number of blocks executed."""

    def bbl_addrs(self) -> list[int]: ...
    def stack_pointers(self) -> list[int]: ...
    def syscall_count(self) -> int: ...
    def executed_pages(self) -> list[int]: ...
    def set_last_block_details(self, block_addr: int, curr_count: int, tot_count: int) -> None: ...
    def set_stops(self, stops: Sequence[int]) -> None: ...
    def set_tracking(self, track_bbls: bool, track_stack: bool) -> None: ...
    def set_map_callback(self, callback: Callable[[int, int, int, int], bool] | None) -> None:
        """
        Set the callable that maps the pages of an access to unmapped memory: called with the uc_mem_type, address, size and value of the access, it returns whether the access can now go ahead.
        """

    @overload
    def activate_page(self, address: int, taint: Buffer, data: Buffer) -> None:
        """
        Start tracking the taint of the page at ``address``, which unicorn maps as ``data`` itself. ``taint`` is its symbolic bitmap, one bit per byte. Both are updated in place until the state is gone.
        """

    @overload
    def activate_page(self, address: int, taint: Buffer) -> None:
        """
        Start tracking the taint of the page at ``address``, which unicorn has a copy of. The bitmap is copied.
        """

    def mem_write(self, address: int, data: Buffer) -> int:
        """
        Write ``data`` to unicorn's memory, without copying it first. Returns the uc_err of unicorn.
        """

    def get_concrete_writes_to_reexecute(self) -> list[tuple[int, int]]:
        """
        The (address, value) pairs of the concrete byte writes that angr has to perform again.
        """

    def get_stop_details(self) -> StopDetails: ...
    def enable_symbolic_reg_tracking(self, guest: int, archinfo: dict) -> None:
        """
        Track symbolic registers, lifting as the VexArch ``guest`` with the VexArchInfo that ``archinfo`` describes by field name.
        """

    def disable_symbolic_reg_tracking(self) -> None: ...
    def symbolic_register_data(self, offsets: Sequence[int]) -> None: ...
    def get_symbolic_registers(self) -> list[int]: ...
    def set_artificial_registers(self, offsets: Sequence[int]) -> None: ...
    def set_vex_to_unicorn_reg_mappings(
        self, vex_offsets: Sequence[int], unicorn_ids: Sequence[int], reg_sizes: Sequence[int]
    ) -> None: ...
    def set_cpu_flags_details(
        self, flag_vex_ids: Sequence[int], uc_reg_ids: Sequence[int], bitmasks: Sequence[int]
    ) -> None: ...
    def set_register_blacklist(self, offsets: Sequence[int]) -> None: ...
    def set_vex_cc_reg_data(self, reg_offsets: Sequence[int], reg_sizes: Sequence[int]) -> None: ...
    def set_fp_regs_fp_ops_vex_codes(self, start_offset: int, size: int, ops: Sequence[int]) -> None: ...
    def get_details_of_blocks_with_symbolic_vex_stmts(self) -> list[BlockDetails]: ...
    def is_interrupt_handled(self) -> bool: ...
    def set_cgc_syscall_details(
        self,
        transmit_num: int,
        transmit_bbl: int,
        receive_num: int,
        receive_bbl: int,
        receive_size: int,
        random_num: int,
        random_bbl: int,
    ) -> None: ...
    def set_random_syscall_data(self, values: Sequence[int], sizes: Sequence[int]) -> None: ...
    def set_fd_bytes(self, fd: int, bytes: Buffer, taints: Buffer, read_pos: int) -> None:
        """
        Set the concrete bytes that reads of ``fd`` return from ``read_pos`` on, and the taint of each.
        """

    def take_transmits(self) -> list[tuple[int, bytes]]:
        """
        Remove and return the (fd, data) of the transmit syscalls that were handled natively.
        """

    def set_ucproc(self, hook_addr: int, proc_name: str) -> bool:
        """
        Run the named procedure natively at ``hook_addr``. Returns False if there is no such native procedure.
        """

    def get_heap_base(self) -> int: ...
    def set_heap_base(self, base: int) -> None: ...
