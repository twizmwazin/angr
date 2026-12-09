"""Native support for angr's unicorn engine"""

class State:
    """The native side of one run of the unicorn engine"""

    def __init__(
        self,
        uc: object,
        cache_key: int,
        simos: int,
        handle_symbolic_addrs: bool,
        handle_symbolic_conditions: bool,
        handle_symbolic_syscalls: bool,
    ) -> None:
        """Allocate the native state for the given unicorn.Uc instance."""

    def hook(self) -> None: ...
    def unhook(self) -> None: ...
    def start(self, pc: int, step: int) -> int:
        """
        Run the emulation from pc for at most step blocks. Returns the uc_err of the run.
        """

    def stop(self, reason: int) -> None: ...
    def step(self) -> int:
        """Number of blocks executed so far."""

    def syscall_count(self) -> int: ...
    def bbl_addr_count(self) -> int: ...
    def is_interrupt_handled(self) -> bool: ...
    def set_tracking(self, track_bbls: bool, track_stack: bool) -> None: ...
    def in_cache(self, address: int) -> bool: ...
    def get_heap_base(self) -> int: ...
    def set_heap_base(self, base: int) -> None: ...
