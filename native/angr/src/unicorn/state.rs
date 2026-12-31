//! The native side of a run of an angr state in unicorn: it follows the blocks that unicorn executes, tracks which
//! registers and bytes of memory hold symbolic values by propagating taint through the VEX statements of each block,
//! and collects the statements that angr has to execute again symbolically.
//!
//! This is a port of the C++ implementation that angr used to have (`sim_unicorn.cpp`), and keeps its structure and
//! its names.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{CStr, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use pyo3::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use super::types::*;
use super::uc::*;
use crate::ailment::vex_ffi::{
    self, ICO_F32, ICO_F32I, ICO_F64, ICO_F64I, ICO_U1, ICO_U8, ICO_U16, ICO_U32, ICO_U64,
    ICO_U128, ICO_V128, ICO_V256, ICO_V512, IEX_BINDER, IEX_BINOP, IEX_CCALL, IEX_CONST, IEX_GET,
    IEX_GETI, IEX_GSPTR, IEX_ITE, IEX_LOAD, IEX_QOP, IEX_RDTMP, IEX_TRIOP, IEX_UNOP, IEX_VECRET,
    IRExpr, IRSB, IRTypeEnv, IST_ABIHINT, IST_CAS, IST_DIRTY, IST_EXIT, IST_IMARK, IST_LLSC,
    IST_LOADG, IST_MBE, IST_NOOP, IST_PUT, IST_PUTI, IST_STORE, IST_STOREG, IST_WRTMP, ITY_F32,
    ITY_F64, ITY_I1, ITY_I8, ITY_I16, ITY_I32, ITY_I64, ITY_I128, ITY_INVALID, ITY_V128, ITY_V256,
    ITY_V512, JumpKind, VEXLiftResultHead, VexArchInfo,
};

/// What a state shares with the Python object that owns it. This lives outside of the state so that it can be used
/// while the state itself is borrowed.
pub struct Shared {
    /// While the state calls back into Python, the pointer to the state that calls from Python back into the state
    /// have to use; null otherwise. See `State::call_mem_callback`.
    pub reentry: Cell<*mut State>,
    /// angr's callback for mapping pages: called with the uc_mem_type, address, size and value of an access to
    /// unmapped memory, it returns whether the access can now go ahead.
    pub map_callback: RefCell<Option<Py<PyAny>>>,
    /// What went wrong in a hook, if anything did, for `start` to report
    pub panic: Mutex<Option<String>>,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            reentry: Cell::new(std::ptr::null_mut()),
            map_callback: RefCell::new(None),
            panic: Mutex::new(None),
        }
    }
}

impl Shared {
    /// Runs inside unicorn's hooks, so underneath frames of C code that no exception may cross.
    fn call_map_callback(&self, mem_type: c_int, address: u64, size: i32, value: i64) -> bool {
        Python::attach(|py| {
            let Some(callback) = self.map_callback.borrow().as_ref().map(|c| c.clone_ref(py))
            else {
                return false;
            };
            let callback = callback.bind(py);
            match callback
                .call1((mem_type, address, size, value))
                .and_then(|result| result.extract::<bool>())
            {
                Ok(result) => result,
                Err(e) => {
                    e.write_unraisable(py, Some(callback));
                    false
                }
            }
        })
    }

    fn has_panicked(&self) -> bool {
        self.panic.lock().is_ok_and(|panic| panic.is_some())
    }

    fn set_panic(&self, payload: Box<dyn Any + Send>) {
        let message = if let Some(message) = payload.downcast_ref::<&str>() {
            (*message).to_owned()
        } else if let Some(message) = payload.downcast_ref::<String>() {
            message.clone()
        } else {
            "unknown error".to_owned()
        };
        if let Ok(mut panic) = self.panic.lock() {
            panic.get_or_insert(message);
        }
    }
}

type UcProcedure = fn(&mut State);

pub struct State {
    api: Unicorn,
    shared: *const Shared,

    block_taint_cache: FxHashMap<Address, Arc<BlockTaintEntry>>,
    hooked: bool,

    saved_regs: *mut UcContext,

    mem_writes: Vec<MemWrite>,
    // List of all memory writes and their taint status
    // Memory write instruction address -> is_symbolic
    // TODO: Need to modify memory write taint handling for architectures that perform multiple
    // memory writes in a single instruction
    block_mem_writes_taint_data: MemWriteTaintQueue,

    // List of instructions in a block that should be executed symbolically. These are stored
    // separately for easy rollback in case of errors.
    curr_block_details: BlockDetails,

    // List of symbolic statements in processed basic blocks that need not be re-executed. Will be removed on commit.
    symbolic_stmts_to_erase: BTreeMap<u32, FxHashSet<u32>>,

    // Similar to memory reads in a block, we track the state of registers and VEX temps when
    // propagating taint in a block for easy rollback if we need to abort due to read from/write to
    // a symbolic address
    block_symbolic_registers: RegisterSet,
    block_concrete_registers: RegisterSet,
    block_symbolic_temps: TempSet,

    // Set of register dependencies that were concrete before a VEX statement was executed
    block_stmt_concrete_regs: FxHashMap<i64, FxHashMap<VexRegOffset, i64>>,

    // List of instructions that should be executed symbolically
    blocks_with_symbolic_stmts: Vec<BlockDetails>,

    active_pages: BTreeMap<Address, PageTaint>,
    stop_points: BTreeSet<u64>,

    trace_last_block_addr: Address,
    trace_last_block_curr_count: i64,
    trace_last_block_tot_count: i64,

    taint_engine_stop_mem_read_instruction: Address,
    taint_engine_next_stmt_idx: i64,
    taint_engine_stop_mem_read_size: u32,
    symbolic_read_in_progress: bool,

    unicorn_next_instr_addr: Address,

    // Input fd bytes for tracing in unicorn
    fd_details: FxHashMap<u64, FdData>,

    // Random syscall data: (value, size) pairs
    random_bytes: VecDeque<(i32, i32)>,

    // OS being simulated
    simos: SimOS,

    // Determine if symbolic memory addresses should be handled or not
    handle_symbolic_addrs: bool,

    // Determine if symbolic conditions should be handled or not
    handle_symbolic_conditions: bool,

    // Count of blocks executed in native interface
    executed_blocks_count: i64,

    // Details of symbolic memory dependencies of all VEX statements to be re-executed. Stores address and number of
    // VEX statements the location is a dependency of. Only dependencies of statements that will be re-executed are
    // tracked.
    symbolic_mem_deps: FxHashMap<Address, u64>,
    // Symbolic memory dependencies of all symbolic VEX statements in current block.
    block_symbolic_mem_deps: FxHashSet<Address>,

    // List of all values read from memory in current block
    block_mem_reads_data: VecDeque<MemoryValue>,

    // Result of all memory reads executed. VEX statement ID -> memory read result
    block_mem_reads_map: FxHashMap<i64, MemReadResult>,

    // List of memory read addresses and VEX statements that read values from them
    block_mem_read_addr_details: FxHashMap<Address, FxHashSet<i64>>,

    // pyvex's lock around libVEX, and whether we hold it. A lift result lives in libVEX's only arena until the next
    // lift, so we keep the lock from a lift until the hook that lifted returns.
    vex_lock: Option<Py<PyAny>>,
    vex_lock_held: bool,
    // The lift of the current block, if the hook that is running has lifted it
    vex_lift_result: *mut VEXLiftResultHead,

    pub uc: *mut UcEngine,

    pub bbl_addrs: Vec<Address>,
    pub stack_pointers: Vec<Address>,
    pub executed_pages: FxHashSet<Address>,
    pub syscall_count: u64,
    pub transmit_records: Vec<TransmitRecord>,
    pub cur_steps: u64,
    pub max_steps: u64,
    h_read: UcHook,
    h_write: UcHook,
    h_block: UcHook,
    h_prot: UcHook,
    h_intr: UcHook,
    pub stopped: bool,

    ignore_next_block: bool,
    ignore_next_selfmod: bool,
    cur_address: Address,
    cur_size: i32,

    pub arch: i32,
    pub unicorn_mode: i32,
    address_mask: Address,
    pub interrupt_handled: bool,
    pub cgc_random_sysno: u32,
    pub cgc_random_bbl: u64,
    pub cgc_receive_sysno: u32,
    pub cgc_receive_bbl: u64,
    pub cgc_receive_max_size: u64,
    pub cgc_transmit_sysno: u32,
    pub cgc_transmit_bbl: u64,
    handle_symbolic_syscalls: bool,

    pub vex_guest: u32,
    pub vex_archinfo: VexArchInfo,
    /// tracking of symbolic registers
    pub symbolic_registers: RegisterSet,
    /// Registers which shouldn't be saved as a concrete dependency
    pub blacklisted_registers: RegisterSet,
    /// Mapping of VEX offsets to unicorn register IDs and register sizes
    pub vex_to_unicorn_map: BTreeMap<VexRegOffset, (u64, u64)>,
    /// VEX CC registers
    pub vex_cc_regs: FxHashMap<VexRegOffset, u64>,
    /// Artificial VEX registers
    pub artificial_vex_registers: RegisterSet,
    /// VEX flag register offset, corresponding unicorn register ID and bitmask for CPU flags
    pub cpu_flags: FxHashMap<VexRegOffset, (u64, u64)>,
    pub stop_details: StopDetails,

    // Address of all bytes to which symbolic value is written in this run and number of writes to them
    symbolic_mem_writes: FxHashMap<Address, u64>,

    // Address of all bytes to which symbolic value is written by this block
    block_symbolic_mem_writes: FxHashSet<Address>,

    // Address of concrete writes in block to re-execute. Value will be saved in commit by when write will be
    // complete
    block_concrete_writes_to_reexecute: FxHashSet<u64>,

    /// Concrete writes to re-execute to avoid write-write conflicts
    pub concrete_writes_to_reexecute: FxHashMap<u64, u8>,

    // Concrete writes performed by syscalls. Used to determine if any write-write conflicts occur when syscall is
    // re-executed.
    syscall_concrete_writes: FxHashSet<Address>,

    /// List of instructions that should be executed symbolically; used to store data to return
    pub block_details_to_return: Vec<SymBlockDetails>,

    pub track_bbls: bool,
    pub track_stack: bool,

    /// List of floating point operations
    pub fp_ops_to_avoid: FxHashSet<u64>,

    /// Floating point registers: the VEX offset that they start at and their size
    pub fp_reg_vex_data: (u64, u64),

    pub uc_procedures: FxHashMap<u64, UcProcedure>,
    pub heap_base: u64,
}

impl State {
    /// # Safety
    ///
    /// `uc` has to be a uc_engine of the unicorn that `api` is the API of, and outlive the state. `shared` has to
    /// outlive the state too.
    pub unsafe fn new(
        api: Unicorn,
        uc: *mut UcEngine,
        shared: *const Shared,
        simos: SimOS,
        handle_symbolic_addrs: bool,
        handle_symbolic_conditions: bool,
        handle_symbolic_syscalls: bool,
    ) -> State {
        let mut saved_regs = std::ptr::null_mut();
        let mut arch = 0usize;
        let mut unicorn_mode = 0usize;
        // SAFETY: uc is a live engine
        unsafe {
            (api.context_alloc)(uc, &mut saved_regs);
            (api.query)(uc, UC_QUERY_ARCH, &mut arch);
            (api.query)(uc, UC_QUERY_MODE, &mut unicorn_mode);
        }
        let arch = arch as i32;
        let unicorn_mode = unicorn_mode as i32;
        let address_mask =
            if arch == UC_ARCH_ARM64 || arch == UC_ARCH_S390X || (unicorn_mode & UC_MODE_64) != 0 {
                !0u64
            } else {
                0xFFFF_FFFF
            };
        State {
            api,
            shared,
            block_taint_cache: FxHashMap::default(),
            hooked: false,
            saved_regs,
            mem_writes: Vec::new(),
            block_mem_writes_taint_data: VecDeque::new(),
            curr_block_details: BlockDetails::default(),
            symbolic_stmts_to_erase: BTreeMap::new(),
            block_symbolic_registers: RegisterSet::default(),
            block_concrete_registers: RegisterSet::default(),
            block_symbolic_temps: TempSet::default(),
            block_stmt_concrete_regs: FxHashMap::default(),
            blocks_with_symbolic_stmts: Vec::new(),
            active_pages: BTreeMap::new(),
            stop_points: BTreeSet::new(),
            trace_last_block_addr: 0,
            trace_last_block_curr_count: -1,
            trace_last_block_tot_count: -1,
            taint_engine_stop_mem_read_instruction: 0,
            taint_engine_next_stmt_idx: -1,
            taint_engine_stop_mem_read_size: 0,
            symbolic_read_in_progress: false,
            unicorn_next_instr_addr: 0,
            fd_details: FxHashMap::default(),
            random_bytes: VecDeque::new(),
            simos,
            handle_symbolic_addrs,
            handle_symbolic_conditions,
            executed_blocks_count: -1,
            symbolic_mem_deps: FxHashMap::default(),
            block_symbolic_mem_deps: FxHashSet::default(),
            block_mem_reads_data: VecDeque::new(),
            block_mem_reads_map: FxHashMap::default(),
            block_mem_read_addr_details: FxHashMap::default(),
            vex_lock: None,
            vex_lock_held: false,
            vex_lift_result: std::ptr::null_mut(),
            uc,
            bbl_addrs: Vec::new(),
            stack_pointers: Vec::new(),
            executed_pages: FxHashSet::default(),
            syscall_count: 0,
            transmit_records: Vec::new(),
            cur_steps: 0,
            max_steps: 0,
            h_read: 0,
            h_write: 0,
            h_block: 0,
            h_prot: 0,
            h_intr: 0,
            stopped: true,
            ignore_next_block: false,
            ignore_next_selfmod: false,
            cur_address: 0,
            cur_size: 0,
            arch,
            unicorn_mode,
            address_mask,
            interrupt_handled: false,
            cgc_random_sysno: u32::MAX,
            cgc_random_bbl: 0,
            cgc_receive_sysno: u32::MAX,
            cgc_receive_bbl: 0,
            cgc_receive_max_size: 0,
            cgc_transmit_sysno: u32::MAX,
            cgc_transmit_bbl: 0,
            handle_symbolic_syscalls,
            vex_guest: VEX_ARCH_INVALID,
            // SAFETY: VexArchInfo is plain data, for which all zeroes is a value
            vex_archinfo: unsafe { std::mem::zeroed() },
            symbolic_registers: RegisterSet::default(),
            blacklisted_registers: RegisterSet::default(),
            vex_to_unicorn_map: BTreeMap::new(),
            vex_cc_regs: FxHashMap::default(),
            artificial_vex_registers: RegisterSet::default(),
            cpu_flags: FxHashMap::default(),
            stop_details: StopDetails {
                stop_reason: StopReason::STOP_NOSTART,
                block_addr: 0,
                block_size: 0,
            },
            symbolic_mem_writes: FxHashMap::default(),
            block_symbolic_mem_writes: FxHashSet::default(),
            block_concrete_writes_to_reexecute: FxHashSet::default(),
            concrete_writes_to_reexecute: FxHashMap::default(),
            syscall_concrete_writes: FxHashSet::default(),
            block_details_to_return: Vec::new(),
            track_bbls: false,
            track_stack: false,
            fp_ops_to_avoid: FxHashSet::default(),
            fp_reg_vex_data: (0, 0),
            uc_procedures: FxHashMap::default(),
            heap_base: 0,
        }
    }

    // Unicorn

    pub fn mem_read(&self, address: u64, buf: &mut [u8]) -> UcErr {
        // SAFETY: uc is a live engine, and unicorn writes at most the length of buf
        unsafe { (self.api.mem_read)(self.uc, address, buf.as_mut_ptr().cast(), buf.len() as u64) }
    }

    pub fn mem_write(&self, address: u64, buf: &[u8]) -> UcErr {
        // SAFETY: uc is a live engine, and unicorn reads at most the length of buf
        unsafe { (self.api.mem_write)(self.uc, address, buf.as_ptr().cast(), buf.len() as u64) }
    }

    /// Read a register that is no larger than `N` bytes.
    fn reg_read<const N: usize>(&self, reg: c_int) -> [u8; N] {
        let mut value = [0u8; N];
        // SAFETY: uc is a live engine, and the callers pass an N that the register fits in
        unsafe { (self.api.reg_read)(self.uc, reg, value.as_mut_ptr().cast()) };
        value
    }

    pub fn reg_read_u32(&self, reg: c_int) -> u32 {
        u32::from_ne_bytes(self.reg_read(reg))
    }

    pub fn reg_read_u64(&self, reg: c_int) -> u64 {
        u64::from_ne_bytes(self.reg_read(reg))
    }

    /// Write a register that is no larger than 8 bytes.
    pub fn reg_write(&self, reg: c_int, value: u64) {
        let value = value.to_ne_bytes();
        // SAFETY: uc is a live engine, and unicorn reads the size of the register, which is at most 8 bytes
        unsafe { (self.api.reg_write)(self.uc, reg, value.as_ptr().cast()) };
    }

    /*
     * HOOK_MEM_WRITE is called before checking if the address is valid. so we might
     * see uninitialized pages. Using HOOK_MEM_PROT is too late for tracking taint.
     * so we don't have to use HOOK_MEM_PROT to track dirty pages.
     */
    pub fn hook(&mut self) {
        if self.hooked {
            return;
        }
        let user_data: *mut c_void = (self as *mut State).cast();
        let add = |handle: &mut UcHook, hook_type: c_int, callback: *mut c_void| {
            // SAFETY: uc is a live engine, and each callback has the signature that unicorn calls hooks of its type
            // with. The owner of the state removes the hooks before it frees the state.
            unsafe {
                (self.api.hook_add)(self.uc, handle, hook_type, callback, user_data, 1u64, 0u64)
            };
        };
        let (mut h_read, mut h_write, mut h_block, mut h_prot, mut h_intr) = (0, 0, 0, 0, 0);
        add(
            &mut h_read,
            UC_HOOK_MEM_READ,
            hook_mem_read as HookMemFn as *mut c_void,
        );
        add(
            &mut h_write,
            UC_HOOK_MEM_WRITE,
            hook_mem_write as HookMemFn as *mut c_void,
        );
        add(
            &mut h_block,
            UC_HOOK_BLOCK,
            hook_block as HookBlockFn as *mut c_void,
        );
        add(
            &mut h_prot,
            UC_HOOK_MEM_PROT,
            hook_mem_prot as HookMemEventFn as *mut c_void,
        );
        add(
            &mut h_intr,
            UC_HOOK_INTR,
            hook_intr as HookIntrFn as *mut c_void,
        );
        (
            self.h_read,
            self.h_write,
            self.h_block,
            self.h_prot,
            self.h_intr,
        ) = (h_read, h_write, h_block, h_prot, h_intr);

        self.hooked = true;
    }

    pub fn unhook(&mut self) {
        if !self.hooked {
            return;
        }

        for handle in [
            self.h_read,
            self.h_write,
            self.h_block,
            self.h_prot,
            self.h_intr,
        ] {
            // SAFETY: uc is a live engine
            unsafe { (self.api.hook_del)(self.uc, handle) };
        }

        self.hooked = false;
        (
            self.h_read,
            self.h_write,
            self.h_block,
            self.h_prot,
            self.h_intr,
        ) = (0, 0, 0, 0, 0);
    }

    /// Emulate up to `step` blocks from `pc`. Returns the uc_err of unicorn.
    ///
    /// # Safety
    ///
    /// `this` has to point to a state that nothing else uses for the duration of the call, other than the hooks that
    /// unicorn calls and what those call. No reference to the state is held while unicorn runs, so that the hooks can
    /// have it.
    pub unsafe fn start(this: *mut State, pc: Address, step: u64) -> UcErr {
        let (api, uc) = {
            // SAFETY: nothing else uses the state
            let state = unsafe { &mut *this };
            state.stopped = false;
            state.stop_details.stop_reason = StopReason::STOP_NOSTART;
            state.max_steps = step;
            state.cur_steps = u64::MAX;
            state.unicorn_next_instr_addr = pc;
            state.executed_pages.clear();

            // error if pc is 0
            // TODO: why is this check here and not elsewhere
            if pc == 0 {
                state.stop_details.stop_reason = StopReason::STOP_ZEROPAGE;
                state.cur_steps = 0;
                return UC_ERR_MAP;
            }

            // a stop in front of the first block rolls back to these registers
            // SAFETY: uc is a live engine and saved_regs a context of it
            unsafe { (state.api.context_save)(state.uc, state.saved_regs) };
            (state.api, state.uc)
        };

        // SAFETY: uc is a live engine
        let out = unsafe { (api.emu_start)(uc, pc, 0, 0, 0) };

        // SAFETY: unicorn has returned, so that no hook is running
        let state = unsafe { &mut *this };
        state.release_vex_lock();
        if state.stop_details.stop_reason != StopReason::STOP_NOSTART {
            state.rollback();
        }

        if out == UC_ERR_OK
            && state.stop_details.stop_reason == StopReason::STOP_NOSTART
            && state.get_instruction_pointer() == 0
        {
            // handle edge case where we stop because we reached our bogus stop address (0)
            state.stop_details.stop_reason = StopReason::STOP_ZEROPAGE;
        }

        if out == UC_ERR_INSN_INVALID {
            state.stop_details.stop_reason = StopReason::STOP_NODECODE;
        }

        // if we errored out right away, fix the step count to 0
        if state.cur_steps == u64::MAX {
            state.cur_steps = 0;
        }

        out
    }

    pub fn stop(&mut self, reason: StopReason, do_commit: bool) {
        if self.stopped {
            // Do not stop if already stopped. Sometimes, python lands initiates a stop even though native interface
            // has already stopped leading to multiple issues.
            return;
        }
        self.stopped = true;
        self.stop_details.stop_reason = reason;
        self.stop_details.block_addr = self.curr_block_details.block_addr;
        self.stop_details.block_size = self.curr_block_details.block_size;
        if reason == StopReason::STOP_SYSCALL || do_commit {
            self.commit();
        } else if reason != StopReason::STOP_NORMAL && reason != StopReason::STOP_STOPPOINT {
            // Stop reason is not NORMAL, STOPPOINT or SYSCALL. Rollback.
            // EXECNONE, ZEROPAGE, NOSTART, ZERO_DIV, NODECODE and HLT are never passed to this function.
            self.rollback();
        }
        // SAFETY: uc is a live engine
        unsafe { (self.api.emu_stop)(self.uc) };
        // Prepare details of blocks with symbolic instructions to re-execute for returning to state plugin
        for block in &self.blocks_with_symbolic_stmts {
            if block.symbolic_stmts.is_empty() {
                continue;
            }
            let mut sym_stmts = StmtSet::default();
            let mut reg_values: OrderedSet<RegisterValue> = OrderedSet::default();
            for sym_stmt in &block.symbolic_stmts {
                sym_stmts.extend(Self::get_list_of_dep_stmts(sym_stmt).0.into_values());
                sym_stmts.insert(sym_stmt.clone());
                reg_values.extend(sym_stmt.reg_deps.iter().copied());
            }
            self.block_details_to_return.push(SymBlockDetails {
                block_addr: block.block_addr,
                block_size: block.block_size,
                block_trace_ind: block.block_trace_ind,
                has_symbolic_exit: block.has_symbolic_exit,
                symbolic_stmts: sym_stmts
                    .0
                    .into_values()
                    .map(|stmt| SymVexStmtDetails {
                        stmt_idx: stmt.stmt_idx,
                        has_memory_dep: stmt.has_concrete_memory_dep
                            || stmt.has_symbolic_memory_dep,
                        memory_values: stmt.memory_values,
                    })
                    .collect(),
                register_values: reg_values.into_iter().collect(),
            });
        }
    }

    pub fn step(&mut self, current_address: Address, size: i32, check_stop_points: bool) -> bool {
        let mut result = false;
        if self.track_bbls {
            self.bbl_addrs
                .push(self.to_angr_block_address(current_address));
        }
        if self.track_stack {
            self.stack_pointers.push(self.get_stack_pointer());
        }
        self.executed_pages.insert(current_address & !0xFFF);
        self.cur_address = current_address;
        self.cur_size = size;

        if self.cur_steps >= self.max_steps {
            self.stop(StopReason::STOP_NORMAL, false);
        } else if let Some(procedure) = self.uc_procedures.get(&current_address).copied() {
            procedure(self);
            result = true;
            self.commit();
        } else if check_stop_points {
            // If size is zero, that means that the current basic block was too large for qemu
            // and it got split into multiple parts. unicorn will only call this hook for the
            // first part and not for the remaining ones, so it is impossible to find the
            // accurate size of the BB block here.
            //
            // See https://github.com/unicorn-engine/unicorn/issues/874
            //
            // Until that is resolved, we use the maximum size of a Qemu basic block here. This means
            // that some stop points may not work, but there is no way to do better.
            let real_size = if size == 0 { MAX_BB_SIZE } else { size as u32 };
            let block_end = current_address.wrapping_add(real_size as u64);

            // if there are any stop points in the current basic block, then there is no chance
            // for us to stop in the middle of a block.
            // since we do not support stopping in the middle of a block.

            let stop_point = self.stop_points.range(current_address..).next();
            if stop_point.is_some_and(|stop_point| *stop_point < block_end) {
                self.stop(StopReason::STOP_STOPPOINT, false);
            } else if self.trace_last_block_tot_count > 0
                && self.trace_last_block_addr >= current_address
                && self.trace_last_block_addr < block_end
                && self.trace_last_block_curr_count == self.trace_last_block_tot_count - 1
            {
                // Executing last block in trace. Stop.
                self.stop(StopReason::STOP_STOPPOINT, false);
            }
        }
        if !self.stopped {
            self.executed_blocks_count += 1;
        }
        result
    }

    /// commit all memory actions.
    pub fn commit(&mut self) {
        // clear memory rollback status
        self.mem_writes.clear();
        self.cur_steps = self.cur_steps.wrapping_add(1);

        // Remove instructions whose effects are overwritten by subsequent instructions from the re-execute list
        for (block_idx, stmts_to_erase) in std::mem::take(&mut self.symbolic_stmts_to_erase) {
            let block = &mut self.blocks_with_symbolic_stmts[block_idx as usize];
            let mut erased_write_addrs: FxHashSet<Address> = FxHashSet::default();
            // Erase from the last position to the first so that the remaining positions stay valid
            let mut stmt_offsets: Vec<u32> = stmts_to_erase.into_iter().collect();
            stmt_offsets.sort_unstable_by(|a, b| b.cmp(a));
            for stmt_offset in stmt_offsets {
                let stmt_to_erase = block.symbolic_stmts.remove(stmt_offset as usize);
                for sym_mem_dep in &stmt_to_erase.symbolic_mem_deps {
                    if let Some(count) = self.symbolic_mem_deps.get_mut(sym_mem_dep) {
                        *count -= 1;
                        if *count == 0 {
                            // No more statements to be re-executed require this symbolic memory dependency.
                            self.symbolic_mem_deps.remove(sym_mem_dep);
                        }
                    }
                }
                if stmt_to_erase.has_memory_write && stmt_to_erase.mem_write_addr != -1 {
                    // Statement has a symbolic write that need not be tracked since it won't be re-executed
                    let write_start_addr = stmt_to_erase.mem_write_addr;
                    let write_end_addr = write_start_addr + stmt_to_erase.mem_write_size;
                    for byte_addr in write_start_addr..write_end_addr {
                        erased_write_addrs.insert(byte_addr as Address);
                    }
                }
            }
            // symbolic_mem_writes counts the blocks that write to an address, so we only update the count of an
            // address that no remaining statement of this block writes to
            for symbolic_stmt in &block.symbolic_stmts {
                if symbolic_stmt.has_memory_write && symbolic_stmt.mem_write_addr != -1 {
                    let write_end_addr =
                        symbolic_stmt.mem_write_addr + symbolic_stmt.mem_write_size;
                    for byte_addr in symbolic_stmt.mem_write_addr..write_end_addr {
                        erased_write_addrs.remove(&(byte_addr as Address));
                    }
                }
            }
            for byte_addr in erased_write_addrs {
                let Some(count) = self.symbolic_mem_writes.get_mut(&byte_addr) else {
                    continue;
                };
                *count -= 1;
                if *count == 0 {
                    // No more statements to be re-executed write symbolic to this address.
                    self.symbolic_mem_writes.remove(&byte_addr);
                }
            }
        }
        // Save details of symbolic instructions in current block
        let has_symbolic_stmts = !self.curr_block_details.symbolic_stmts.is_empty();
        if has_symbolic_stmts {
            let mut symbolic_stmts = std::mem::take(&mut self.curr_block_details.symbolic_stmts);
            for symbolic_stmt in &mut symbolic_stmts {
                self.compute_slice_of_stmt(symbolic_stmt);
                // Update info of symbolic memory dependencies of this statement or any of its dependencies
                let mut stmts_with_symbolic_memory_dep = Vec::new();
                if symbolic_stmt.has_symbolic_memory_dep {
                    stmts_with_symbolic_memory_dep.push(symbolic_stmt.stmt_idx);
                }
                stmts_with_symbolic_memory_dep.extend(
                    symbolic_stmt
                        .stmt_deps
                        .iter()
                        .filter(|dep_stmt| dep_stmt.has_symbolic_memory_dep)
                        .map(|dep_stmt| dep_stmt.stmt_idx),
                );
                for stmt_idx in stmts_with_symbolic_memory_dep {
                    for mem_value in &self.block_mem_reads_map[&stmt_idx].memory_values {
                        if mem_value.is_value_symbolic {
                            symbolic_stmt.symbolic_mem_deps.insert(mem_value.address);
                            *self.symbolic_mem_deps.entry(mem_value.address).or_insert(0) += 1;
                        }
                    }
                }
                // Save all concrete memory dependencies of the block
                self.save_concrete_memory_deps(symbolic_stmt);
            }
            self.curr_block_details.symbolic_stmts = symbolic_stmts;
        }
        // The last block of the trace may or may not have the THUMB bit set
        let thumb_bit: Address = if self.arch == UC_ARCH_ARM { 1 } else { 0 };
        if (self.curr_block_details.block_addr | thumb_bit)
            == (self.trace_last_block_addr | thumb_bit)
        {
            self.trace_last_block_curr_count += 1;
        }
        // Update details of concrete writes to re-execute
        for write_addr in std::mem::take(&mut self.block_concrete_writes_to_reexecute) {
            let mut concrete_value = [0u8];
            self.mem_read(write_addr, &mut concrete_value);
            // Either a new concrete write that needs to be re-executed, or a previous concrete write to same address
            // is marked for re-execution, and we update its value.
            self.concrete_writes_to_reexecute
                .insert(write_addr, concrete_value[0]);
        }
        // Update details of symbolic writes in the block
        for write_addr in self.block_symbolic_mem_writes.drain() {
            *self.symbolic_mem_writes.entry(write_addr).or_insert(0) += 1;
        }
        // Sync all block level taint statuses reads with state's taint statuses and block level
        // symbolic instruction list with state's symbolic instruction list
        for reg_offset in self.block_symbolic_registers.drain() {
            self.symbolic_registers.insert(reg_offset);
        }
        for reg_offset in self.block_concrete_registers.drain() {
            self.symbolic_registers.remove(&reg_offset);
        }
        // save registers
        // SAFETY: uc is a live engine and saved_regs a context of it
        unsafe { (self.api.context_save)(self.uc, self.saved_regs) };

        // Clear all block level taint status trackers and symbolic instruction list
        self.block_stmt_concrete_regs.clear();
        self.block_symbolic_mem_deps.clear();
        let block_details = std::mem::take(&mut self.curr_block_details);
        if has_symbolic_stmts {
            self.blocks_with_symbolic_stmts.push(block_details);
        }
        self.vex_lift_result = std::ptr::null_mut();
        self.block_mem_reads_data.clear();
        self.block_mem_reads_map.clear();
        self.block_mem_read_addr_details.clear();
        self.block_mem_writes_taint_data.clear();
        self.taint_engine_next_stmt_idx = -1;
        self.taint_engine_stop_mem_read_instruction = 0;
        self.taint_engine_stop_mem_read_size = 0;
    }

    /// undo recent memory actions.
    pub fn rollback(&mut self) {
        // roll back memory changes
        for write in std::mem::take(&mut self.mem_writes).into_iter().rev() {
            if self.mem_write(write.address, &write.value) != UC_ERR_OK {
                break;
            }
            let Some(page) = self.page_lookup_mut(write.address) else {
                continue;
            };

            let start = (write.address & 0xFFF) as usize;
            for (i, previous) in write
                .previous_taint
                .iter()
                .take(write.size as usize)
                .enumerate()
            {
                page.set_symbolic(start + i, *previous == Taint::Symbolic);
                page.set_dirty(start + i, *previous == Taint::Dirty);
            }
        }

        // restore registers
        // SAFETY: uc is a live engine and saved_regs a context of it
        unsafe { (self.api.context_restore)(self.uc, self.saved_regs) };

        // Forget the block that was in progress, keeping one entry per committed block. A stop can roll back more
        // than once, or after it committed the block that it stops in, so count the entries rather than pop one.
        // cur_steps is -1 until the first block is hooked.
        if self.cur_steps != u64::MAX {
            if self.track_bbls {
                self.bbl_addrs.resize(self.cur_steps as usize, 0);
            }
            if self.track_stack {
                self.stack_pointers.resize(self.cur_steps as usize, 0);
            }
        }
    }

    /// The taint bitmaps of a page, if the page is remapped for writing or initialized with symbolic variable.
    fn page_lookup(&self, address: Address) -> Option<&PageTaint> {
        self.active_pages
            .get(&(self.mask_address(address) & !0xFFF))
    }

    fn page_lookup_mut(&mut self, address: Address) -> Option<&mut PageTaint> {
        let address = self.mask_address(address) & !0xFFF;
        self.active_pages.get_mut(&address)
    }

    /// Record the taint bitmaps of a page in active_pages.
    ///
    /// # Safety
    ///
    /// `taint` has to point to a packed symbolic bitmap of `ANGR_PAGE_BITMAP_SIZE` bytes. If the page is
    /// direct-mapped, the bitmap is aliased rather than copied, and so has to outlive the state.
    pub unsafe fn page_activate(&mut self, address: Address, taint: *mut u8, direct_mapped: bool) {
        let address = self.mask_address(address) & !0xFFF;
        if let std::collections::btree_map::Entry::Vacant(entry) = self.active_pages.entry(address)
        {
            let page = if direct_mapped {
                // The page is direct-mapped: angr's symbolic bitmap is ours to update in place, and concrete writes
                // go straight into angr's backing store, so nothing ever needs syncing.
                PageTaint::Direct { symbolic: taint }
            } else {
                // The page is copied into unicorn: we need our own copy of the symbolic bitmap, plus a dirty bitmap
                // to remember which bytes have to be synced back to angr.
                let mut symbolic = Box::new([0u8; ANGR_PAGE_BITMAP_SIZE]);
                // SAFETY: taint points to ANGR_PAGE_BITMAP_SIZE bytes
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        taint,
                        symbolic.as_mut_ptr(),
                        ANGR_PAGE_BITMAP_SIZE,
                    )
                };
                PageTaint::Copied {
                    symbolic,
                    dirty: Box::new([0u8; ANGR_PAGE_BITMAP_SIZE]),
                }
            };
            entry.insert(page);
        } else if address == 0x4000 {
            // TODO: un-hardcode this address, or at least do this warning from python land
            println!(
                "[sim_unicorn] You've mapped something at 0x4000! Please don't do that, I put my GDT there!"
            );
        } else {
            println!(
                "[sim_unicorn] Something very bad is happening; please investigate. \
                 Trying to activate the page at {address:#x} but it's already activated."
            );
            // to the person who sees this error:
            // you're gonna need to spend some time looking into it.
            // I'm not 100% sure that this is necessarily a bug condition.
        }
    }

    /// find the consecutive ranges of dirty bytes, as (address, length) pairs
    pub fn sync(&self) -> Vec<(Address, u64)> {
        let mut updates = Vec::new();
        for (address, page) in &self.active_pages {
            let Some(dirty) = page.dirty() else {
                // nothing to sync, direct mapped :)
                continue;
            };
            let mut i = 0;
            while i < ANGR_PAGE_SIZE as usize {
                if bitmap_get(dirty, i) {
                    let mut j = i;
                    while j < ANGR_PAGE_SIZE as usize && bitmap_get(dirty, j) {
                        j += 1;
                    }
                    updates.push((address + i as u64, (j - i) as u64));
                    i = j;
                }
                i += 1;
            }
        }

        updates
    }

    /// set details of the last block of trace
    pub fn set_last_block_details(&mut self, block_addr: Address, curr_count: i64, tot_count: i64) {
        self.trace_last_block_addr = block_addr;
        self.trace_last_block_curr_count = curr_count;
        self.trace_last_block_tot_count = tot_count;
    }

    /// set a list of stops to stop execution at
    pub fn set_stops(&mut self, stops: Vec<Address>) {
        self.stop_points = stops.into_iter().collect();
    }

    /// Finds tainted data in the provided range and returns the address.
    pub fn find_tainted(&self, address: Address, size: i32) -> Option<Address> {
        let address = self.mask_address(address);
        let page = self.page_lookup(address);

        let last_byte_addr = address.wrapping_add(size as i64 as u64).wrapping_sub(1);
        let start = (address & 0xFFF) as usize;
        let end = (last_byte_addr & 0xFFF) as usize;

        if end >= start {
            let page = page?;
            (start..=end)
                .find(|i| page.is_symbolic(*i))
                .map(|i| (address & !0xFFF) + i as u64)
        } else {
            // cross page boundary
            if let Some(page) = page
                && let Some(i) = (start..=0xFFF).find(|i| page.is_symbolic(*i))
            {
                return Some((address & !0xFFF) + i as u64);
            }

            let next_page_addr = self.mask_address(last_byte_addr);
            let page = self.page_lookup(next_page_addr)?;
            (0..=end)
                .find(|i| page.is_symbolic(*i))
                .map(|i| (next_page_addr & !0xFFF) + i as u64)
        }
    }

    /// Ask angr to map the page(s) of an access to unmapped memory. Returns whether it did.
    fn call_mem_callback(&mut self, mem_type: c_int, address: u64, size: i32, value: i64) -> bool {
        // SAFETY: shared outlives the state
        let shared = unsafe { &*self.shared };
        // The callback calls methods of the state, to activate the pages that it maps and possibly to stop. Those
        // have to borrow the state from this borrow of it rather than from the owner, for this one to stay usable.
        let previous = shared.reentry.replace(self);
        let result = shared.call_map_callback(mem_type, address, size, value);
        shared.reentry.set(previous);
        result
    }

    pub fn handle_write(
        &mut self,
        address: Address,
        size: i32,
        is_interrupt: bool,
        interrupt_value_symbolic: bool,
    ) {
        let address = self.mask_address(address);
        // If the write spans a page, chop it up
        if (address & 0xfff).wrapping_add(size as i64 as u64) > 0x1000 {
            let chopsize = (0x1000 - (address & 0xfff)) as i32;
            self.handle_write(address, chopsize, is_interrupt, interrupt_value_symbolic);
            if self.stopped {
                return;
            }
            self.handle_write(
                self.mask_address(address + chopsize as u64),
                size - chopsize,
                is_interrupt,
                interrupt_value_symbolic,
            );
            return;
        }

        // From here, we are definitely only dealing with one page

        let length = usize::try_from(size).expect("the size of a memory write is not negative");
        let mut record = MemWrite {
            address,
            size,
            value: vec![0; length],
            previous_taint: Vec::new(),
        };
        let mut err = self.mem_read(address, &mut record.value);
        if err == UC_ERR_READ_UNMAPPED
            && self.call_mem_callback(UC_MEM_WRITE_UNMAPPED, address, size, 0)
        {
            // the callback mapped the page, so we can now read the bytes that a rollback restores
            err = self.mem_read(address, &mut record.value);
        }
        if err != UC_ERR_OK {
            self.stop(StopReason::STOP_ERROR, false);
            return;
        }

        let start = (address & 0xFFF) as usize;
        // NOTE: for a write of no bytes this is the byte in front of the first one, and for such a write to the start
        // of a page the last byte of the page, so that the taint of the whole page is updated below. This is what the
        // C++ implementation does.
        let end = (address.wrapping_add(length as u64).wrapping_sub(1) & 0xFFF) as usize;
        let mut curr_instr_addr: Address = 0;

        // We should never have a missing bitmap because we explicitly called the callback!
        assert!(
            self.page_lookup(address).is_some(),
            "no taint bitmap for the page of a write to {address:#x}"
        );

        let is_dst_symbolic = if is_interrupt {
            interrupt_value_symbolic
        } else if self.is_symbolic_tracking_disabled() || self.curr_block_details.vex_lift_failed {
            // If symbolic tracking is disabled, all writes are concrete
            // is_interrupt flag is a workaround for CGC transmit syscall, which never passes symbolic data
            // If VEX lift failed, then write is definitely concrete since execution continues only
            // if no symbolic data is present
            false
        } else if size == 0 {
            // unicorn was unable to determine size of the memory write. Treat as failure since we cannot determine
            // final taint status
            self.stop(StopReason::STOP_UNKNOWN_MEMORY_WRITE_SIZE, false);
            return;
        } else if self.block_mem_writes_taint_data.is_empty()
            && self.symbolic_registers.is_empty()
            && self.block_symbolic_registers.is_empty()
            && self.block_symbolic_temps.is_empty()
        {
            // No write taint info saved and there are no symbolic registers/VEX temps => write is concrete
            false
        } else {
            // Determine destination's taint using block's memory writes taint info
            let mut is_symbolic = false;
            let mut size_of_writes_processed: u32 = 0;
            while size_of_writes_processed != size as u32 {
                // If all writes have been processed there should not be more. Likely a bug.
                let next_mem_write = self
                    .block_mem_writes_taint_data
                    .front_mut()
                    .expect("All memory writes have been processed but more expected. This should not happen!");
                is_symbolic |= next_mem_write.is_symbolic;
                if curr_instr_addr == 0 {
                    curr_instr_addr = next_mem_write.instr_addr;
                } else if curr_instr_addr != next_mem_write.instr_addr {
                    panic!(
                        "Memory writes from two instructions being processed as part of one instruction. This should not happen!"
                    );
                }
                let size_with_next_write =
                    size_of_writes_processed.wrapping_add(next_mem_write.size);
                if size_with_next_write > size as u32 {
                    // Including current write entry exceeds size of current write reported by unicorn. Update size of
                    // write entry instead of erasing it completely
                    next_mem_write.size = size_with_next_write - size as u32;
                    break;
                } else {
                    // Size of all writes so far does not exceed current write. Erase current write entry.
                    size_of_writes_processed = size_with_next_write;
                    self.block_mem_writes_taint_data.pop_front();
                }
            }
            is_symbolic
        };
        let write_end = address + length as u64;
        if is_dst_symbolic {
            // Track details of symbolic memory write. Remove any concrete writes to same location marked for
            // re-execution.
            for byte_addr in address..write_end {
                self.block_symbolic_mem_writes.insert(byte_addr);
                self.concrete_writes_to_reexecute.remove(&byte_addr);
                self.block_concrete_writes_to_reexecute.remove(&byte_addr);
            }
            if !is_interrupt {
                // Save the details of memory location written to in the statement details
                if let Some(symbolic_stmt) =
                    self.curr_block_details
                        .symbolic_stmts
                        .iter_mut()
                        .find(|symbolic_stmt| {
                            symbolic_stmt.instr_addr == curr_instr_addr
                                && symbolic_stmt.has_memory_write
                        })
                {
                    symbolic_stmt.mem_write_addr = address as i64;
                    symbolic_stmt.mem_write_size = size as i64;
                }
            }
        }
        if self.find_tainted(address, size).is_some() && !is_dst_symbolic {
            // We are writing to a memory location that is currently symbolic. If the destination if a memory
            // dependency of some instruction to be re-executed, we need to re-execute that instruction before
            // continuing.
            let curr_write_start_addr = address;
            let curr_write_end_addr = (address + length as u64).wrapping_sub(1);
            let curr_write = curr_write_start_addr..=curr_write_end_addr;
            let mut erase_previous_mem_write = true;
            // If the concrete write write overwrites a symbolic value that is needed during re-execution, we track
            // details of concrete write for later re-execution
            if self
                .symbolic_mem_deps
                .keys()
                .any(|dep| curr_write.contains(dep))
                || self
                    .block_symbolic_mem_deps
                    .iter()
                    .any(|dep| curr_write.contains(dep))
            {
                erase_previous_mem_write = false;
            }
            // Check if there is a symbolic write to same location. If no, then there is no write to erase.
            if curr_write.clone().any(|byte_addr| {
                !self.symbolic_mem_writes.contains_key(&byte_addr)
                    && !self.block_symbolic_mem_writes.contains(&byte_addr)
            }) {
                erase_previous_mem_write = false;
            }
            // The destination is not a memory dependency of some instruction to be re-executed. We now check if any
            // instructions to be re-executed write to this same location. If there is one, they need not be
            // re-executed since this concrete write nullifies their effects.
            if erase_previous_mem_write {
                for (block_idx, block) in self.blocks_with_symbolic_stmts.iter().enumerate() {
                    for (stmt_idx, sym_stmt) in block.symbolic_stmts.iter().enumerate() {
                        let symbolic_write_start_addr = sym_stmt.mem_write_addr;
                        if symbolic_write_start_addr == -1 {
                            // Instruction does not write a symbolic write to memory. No need to check this.
                            continue;
                        }
                        let symbolic_write_end_addr =
                            sym_stmt.mem_write_addr + sym_stmt.mem_write_size - 1;
                        if curr_write_start_addr <= symbolic_write_start_addr as u64
                            && symbolic_write_end_addr as u64 <= curr_write_end_addr
                        {
                            // Current write fully overwrites the previous written symbolic value and so the symbolic
                            // write instruction need not be re-executed
                            // TODO: How to handle partial overwrite?
                            self.symbolic_stmts_to_erase
                                .entry(block_idx as u32)
                                .or_default()
                                .insert(stmt_idx as u32);
                        }
                    }
                }
            }
        }
        if !is_dst_symbolic {
            for byte_addr in address..write_end {
                // Either we are writing a concrete value to the same address as some concrete write to be reexecuted,
                // and record the address to later update concrete value to write, or the value will be overwritten by
                // a previously executed syscall that will be re-executed, or a previous symbolic write to same
                // location will be re-executed. In each case we re-execute the concrete write.
                if self.concrete_writes_to_reexecute.contains_key(&byte_addr)
                    || self.syscall_concrete_writes.contains(&byte_addr)
                    || self.symbolic_mem_writes.contains_key(&byte_addr)
                    || self.block_symbolic_mem_writes.contains(&byte_addr)
                {
                    self.block_concrete_writes_to_reexecute.insert(byte_addr);
                }
            }
        }
        let page = self
            .page_lookup_mut(address)
            .expect("the page has a taint bitmap");
        for i in start..=end {
            // a byte is never both symbolic and dirty, so the two bitmaps recover the previous taint between them
            let previous = if page.is_symbolic(i) {
                Taint::Symbolic
            } else if page.is_dirty(i) {
                Taint::Dirty
            } else {
                Taint::None
            };
            record.previous_taint.push(previous);
            // Don't mark a symbolic write as TAINT_DIRTY since we don't want to sync it back to angr
            // Also, no need to set clean: rollback will set it to TAINT_NONE which
            // is fine for symbolic bytes and rollback is called when exiting unicorn
            // due to an error encountered
            page.set_symbolic(i, is_dst_symbolic);
            // a direct-mapped page has no dirty bitmap to update: its concrete writes need no syncing
            page.set_dirty(i, !is_dst_symbolic);
        }
        for (i, value) in record.value.iter().enumerate() {
            let byte_addr = address + i as u64;
            if let Some(vex_stmt_ids) = self.block_mem_read_addr_details.get(&byte_addr) {
                // Some previous VEX statements read values from this address that is being written to. Save current
                // value.
                for vex_stmt_id in vex_stmt_ids {
                    let mem_read_result = self
                        .block_mem_reads_map
                        .get_mut(vex_stmt_id)
                        .expect("a statement that read memory has a read result");
                    for mem_value in &mut mem_read_result.memory_values {
                        if !mem_value.is_value_set && mem_value.address == byte_addr {
                            mem_value.value = *value;
                            mem_value.is_value_set = true;
                        }
                    }
                }
            }
        }
        self.mem_writes.push(record);
    }

    /// The taint relations of the statements of the block that is executing.
    fn curr_block_taint_entry(&self) -> Arc<BlockTaintEntry> {
        self.block_taint_cache
            .get(&self.curr_block_details.block_addr)
            .expect("the VEX statements of the current block have been processed")
            .clone()
    }

    fn compute_slice_of_stmt(&self, stmt: &mut VexStmtDetails) {
        // Compute block slice of instruction needed to setup concrete registers needed by it and also save values of
        // registers not changed from start of the block
        let mut stmts_to_process: Vec<i64> = Vec::new();
        let block_taint_entry = self.curr_block_taint_entry();

        let stmt_taint_entry = &block_taint_entry.block_stmts_taint_data[&stmt.stmt_idx];
        // If there is no entry for this statement, no symbolic values existed when the statement was processed, and
        // all the registers it depends on are concrete
        let stmt_concrete_regs = self.block_stmt_concrete_regs.get(&stmt.stmt_idx);
        for source in &stmt_taint_entry.sources {
            match source.entity_type {
                TaintEntityType::Tmp => stmts_to_process.push(source.stmt_idx),
                TaintEntityType::Reg => {
                    if source.stmt_idx != -1 {
                        // Source was modified by some previous statement. Compute its slice.
                        stmts_to_process.push(source.stmt_idx);
                    } else if stmt_concrete_regs
                        .is_none_or(|regs| regs.contains_key(&source.reg_offset))
                    {
                        // Source is a register dependency that is not modified from start of block till this
                        // statement. Save its value.
                        stmt.reg_deps.insert(RegisterValue {
                            offset: source.reg_offset as u64,
                            size: source.value_size,
                            value: self.get_register_value(source.reg_offset as u64, true),
                        });
                    }
                }
                TaintEntityType::Mem => {
                    // Compute slice to set up the read address correctly
                    for mem_ref_entity in &source.mem_ref_entity_list {
                        // TODO: Are addresses for memory reads always stored in VEX temps?
                        assert!(mem_ref_entity.entity_type == TaintEntityType::Tmp);
                        stmts_to_process.push(mem_ref_entity.stmt_idx);
                    }
                }
                TaintEntityType::None => {}
            }
        }

        for entity in &stmt_taint_entry.ite_cond_entity_list {
            // Compute slice for VEX temps used in condition of ITE expression
            // TODO: Do ITE conditions contain only VEX temps?
            assert!(entity.entity_type == TaintEntityType::Tmp);
            stmts_to_process.push(entity.stmt_idx);
        }

        // If statement performs a memory store, compute slice to set up the write address correctly.
        if stmt_taint_entry.sink.entity_type == TaintEntityType::Mem {
            for source in &stmt_taint_entry.sink.mem_ref_entity_list {
                // TODO: Are addresses for memory writes always stored in VEX temps?
                assert!(source.entity_type == TaintEntityType::Tmp);
                stmts_to_process.push(source.stmt_idx);
            }
        }

        for dep_stmt_idx in stmts_to_process {
            let dep_stmt_taint_entry = &block_taint_entry.block_stmts_taint_data[&dep_stmt_idx];
            let mut dep_stmt_details = self.compute_vex_stmt_details(dep_stmt_taint_entry);
            self.compute_slice_of_stmt(&mut dep_stmt_details);
            stmt.reg_deps
                .extend(std::mem::take(&mut dep_stmt_details.reg_deps));
            stmt.stmt_deps.extend(
                std::mem::take(&mut dep_stmt_details.stmt_deps)
                    .0
                    .into_values(),
            );
            stmt.stmt_deps.insert(dep_stmt_details);
        }
    }

    /// Work out how taint flows through the statements of a block, and cache that.
    ///
    /// # Safety
    ///
    /// `vex_block` has to be a block that libVEX lifted and has not lifted another one since.
    unsafe fn process_vex_block(&mut self, vex_block: *const IRSB, address: Address) {
        // SAFETY: the block is a live IRSB
        let vex_block = unsafe { &*vex_block };
        let tyenv = vex_block.tyenv;
        let mut block_taint_entry = BlockTaintEntry::new();
        let mut stmt_taint_entry = VexStmtTaintEntry::new();
        let mut curr_instr_addr: Address = 0;
        let mut last_entity_setter: FxHashMap<TaintEntity, i64> = FxHashMap::default();

        // NOTE: when a statement or one of its expressions is not supported, what has been recorded of the statement
        // so far stays in stmt_taint_entry and becomes part of the next statement that is recorded. This is what the
        // C++ implementation does. It makes no difference to taint propagation: a block with such a statement is
        // never executed with symbolic data around.
        for stmt_idx in 0..vex_block.stmts_used as i64 {
            // SAFETY: the block has stmts_used statements
            let stmt = unsafe { &**vex_block.stmts.add(stmt_idx as usize) };
            // SAFETY: in each arm, the tag of the statement says which member of the union is in use
            match stmt.tag {
                IST_PUT => {
                    let put = unsafe { stmt.ist.put };
                    stmt_taint_entry.sink.entity_type = TaintEntityType::Reg;
                    stmt_taint_entry.sink.instr_addr = curr_instr_addr;
                    stmt_taint_entry.sink.stmt_idx = stmt_idx;
                    stmt_taint_entry.sink.reg_offset = put.offset as i64;
                    last_entity_setter.insert(stmt_taint_entry.sink.clone(), stmt_idx);
                    let result = unsafe {
                        self.process_vex_expr(
                            put.data,
                            tyenv,
                            curr_instr_addr,
                            stmt_idx,
                            &last_entity_setter,
                            false,
                        )
                    };
                    if let Some(stop_reason) = result.unsupported_expr_stop_reason {
                        block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                        block_taint_entry.unsupported_stmt_stop_reason = stop_reason;
                        continue;
                    }
                    stmt_taint_entry.sink.value_size = result.value_size;
                    stmt_taint_entry.floating_point_op_skip = result.has_floating_point_op_to_skip;
                    if !stmt_taint_entry.floating_point_op_skip {
                        // Flatten list of taint sources and also save them as dependencies of instruction
                        // TODO: Should we not save dependencies if sink is an artificial register?
                        add_sources_of_expr(&mut stmt_taint_entry, result);
                    }
                    if self
                        .vex_cc_regs
                        .contains_key(&stmt_taint_entry.sink.reg_offset)
                    {
                        block_taint_entry.vex_cc_setter_stmts.insert(stmt_idx);
                    }
                    record_stmt(&mut block_taint_entry, stmt_idx, &mut stmt_taint_entry);
                }
                IST_WRTMP => {
                    let wrtmp = unsafe { stmt.ist.wrtmp };
                    stmt_taint_entry.sink.entity_type = TaintEntityType::Tmp;
                    stmt_taint_entry.sink.instr_addr = curr_instr_addr;
                    stmt_taint_entry.sink.stmt_idx = stmt_idx;
                    stmt_taint_entry.sink.tmp_id = wrtmp.tmp as i64;
                    last_entity_setter.insert(stmt_taint_entry.sink.clone(), stmt_idx);
                    let sink_type = unsafe { (*tyenv).lookup(wrtmp.tmp) };
                    stmt_taint_entry.sink.value_size = if sink_type == ITY_I1 {
                        0
                    } else {
                        sizeof_ir_type(sink_type) as i64
                    };
                    let result = unsafe {
                        self.process_vex_expr(
                            wrtmp.data,
                            tyenv,
                            curr_instr_addr,
                            stmt_idx,
                            &last_entity_setter,
                            false,
                        )
                    };
                    if let Some(stop_reason) = result.unsupported_expr_stop_reason {
                        // Only WrTmp statements will have GetI expressions on RHS. If we're concretizing all FP ops,
                        // mark temp as concrete
                        if stop_reason == StopReason::STOP_UNSUPPORTED_EXPR_GETI
                            && !self.fp_ops_to_avoid.is_empty()
                        {
                            stmt_taint_entry.floating_point_op_skip = true;
                            stmt_taint_entry.sources.extend(result.taint_sources);
                            record_stmt(&mut block_taint_entry, stmt_idx, &mut stmt_taint_entry);
                            continue;
                        }
                        block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                        block_taint_entry.unsupported_stmt_stop_reason = stop_reason;
                        continue;
                    }
                    stmt_taint_entry.floating_point_op_skip = result.has_floating_point_op_to_skip;
                    if !stmt_taint_entry.floating_point_op_skip {
                        add_sources_of_expr(&mut stmt_taint_entry, result);
                    }
                    record_stmt(&mut block_taint_entry, stmt_idx, &mut stmt_taint_entry);
                }
                IST_STORE => {
                    let store = unsafe { stmt.ist.store };
                    stmt_taint_entry.sink.entity_type = TaintEntityType::Mem;
                    stmt_taint_entry.sink.instr_addr = curr_instr_addr;
                    stmt_taint_entry.sink.stmt_idx = stmt_idx;
                    last_entity_setter.insert(stmt_taint_entry.sink.clone(), stmt_idx);
                    let result = unsafe {
                        self.process_vex_expr(
                            store.addr,
                            tyenv,
                            curr_instr_addr,
                            stmt_idx,
                            &last_entity_setter,
                            false,
                        )
                    };
                    if let Some(stop_reason) = result.unsupported_expr_stop_reason {
                        block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                        block_taint_entry.unsupported_stmt_stop_reason = stop_reason;
                        continue;
                    }
                    // TODO: What if memory addresses have ITE expressions in them?
                    stmt_taint_entry
                        .sink
                        .mem_ref_entity_list
                        .extend(result.taint_sources);
                    stmt_taint_entry.mem_read_size += result.mem_read_size;
                    stmt_taint_entry.has_memory_read |= result.mem_read_size != 0;

                    let result = unsafe {
                        self.process_vex_expr(
                            store.data,
                            tyenv,
                            curr_instr_addr,
                            stmt_idx,
                            &last_entity_setter,
                            false,
                        )
                    };
                    if let Some(stop_reason) = result.unsupported_expr_stop_reason {
                        block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                        block_taint_entry.unsupported_stmt_stop_reason = stop_reason;
                        continue;
                    }
                    stmt_taint_entry.sink.value_size = result.value_size;
                    stmt_taint_entry.mem_write_size = stmt_taint_entry
                        .mem_write_size
                        .wrapping_add(result.value_size as u32);
                    stmt_taint_entry.floating_point_op_skip = result.has_floating_point_op_to_skip;
                    if !stmt_taint_entry.floating_point_op_skip {
                        add_sources_of_expr(&mut stmt_taint_entry, result);
                    }
                    record_stmt(&mut block_taint_entry, stmt_idx, &mut stmt_taint_entry);
                }
                IST_EXIT => {
                    let exit = unsafe { stmt.ist.exit };
                    stmt_taint_entry.sink.entity_type = TaintEntityType::None;
                    stmt_taint_entry.is_exit = true;
                    stmt_taint_entry.sink.instr_addr = curr_instr_addr;
                    stmt_taint_entry.sink.stmt_idx = stmt_idx;
                    let result = unsafe {
                        self.process_vex_expr(
                            exit.guard,
                            tyenv,
                            curr_instr_addr,
                            stmt_idx,
                            &last_entity_setter,
                            true,
                        )
                    };
                    if let Some(stop_reason) = result.unsupported_expr_stop_reason {
                        block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                        block_taint_entry.unsupported_stmt_stop_reason = stop_reason;
                        continue;
                    }
                    stmt_taint_entry.floating_point_op_skip = result.has_floating_point_op_to_skip;
                    if !stmt_taint_entry.floating_point_op_skip {
                        add_sources_of_expr(&mut stmt_taint_entry, result);
                    }
                    block_taint_entry.has_exit_stmt = true;
                    record_stmt(&mut block_taint_entry, stmt_idx, &mut stmt_taint_entry);
                }
                IST_IMARK => {
                    curr_instr_addr = unsafe { stmt.ist.imark }.addr;
                }
                IST_PUTI => {
                    if !self.fp_ops_to_avoid.is_empty() {
                        // All FP ops are being concretized. Mark destination as concrete instead of stopping.
                        stmt_taint_entry.sink.entity_type = TaintEntityType::Reg;
                        stmt_taint_entry.sink.instr_addr = curr_instr_addr;
                        stmt_taint_entry.sink.stmt_idx = stmt_idx;
                        stmt_taint_entry.sink.reg_offset = self.fp_reg_vex_data.0 as i64;
                        stmt_taint_entry.sink.value_size = self.fp_reg_vex_data.1 as i64;
                        continue;
                    }
                    // PutI statements cannot be handled in VEX since exact register's offset is computed at runtime.
                    block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                    block_taint_entry.unsupported_stmt_stop_reason =
                        StopReason::STOP_UNSUPPORTED_STMT_PUTI;
                }
                IST_STOREG => {
                    // TODO
                    block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                    block_taint_entry.unsupported_stmt_stop_reason =
                        StopReason::STOP_UNSUPPORTED_STMT_STOREG;
                }
                IST_LOADG => {
                    // TODO
                    block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                    block_taint_entry.unsupported_stmt_stop_reason =
                        StopReason::STOP_UNSUPPORTED_STMT_LOADG;
                }
                IST_CAS => {
                    // TODO
                    block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                    block_taint_entry.unsupported_stmt_stop_reason =
                        StopReason::STOP_UNSUPPORTED_STMT_CAS;
                }
                IST_LLSC => {
                    // TODO
                    block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                    block_taint_entry.unsupported_stmt_stop_reason =
                        StopReason::STOP_UNSUPPORTED_STMT_LLSC;
                }
                IST_DIRTY => {
                    // TODO
                    block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                    block_taint_entry.unsupported_stmt_stop_reason =
                        StopReason::STOP_UNSUPPORTED_STMT_DIRTY;
                    let name = unsafe { CStr::from_ptr((*(*stmt.ist.dirty.details).cee).name) };
                    if name.to_bytes().windows(5).any(|window| window == b"CPUID") {
                        block_taint_entry.has_cpuid_instr = true;
                    }
                }
                IST_MBE | IST_NOOP | IST_ABIHINT => {}
                tag => {
                    eprintln!(
                        "[sim_unicorn] Unsupported statement type encountered: \
                         Block: {address:#x}, statement index: {stmt_idx}, statement type: {tag}"
                    );
                    block_taint_entry.has_unsupported_stmt_or_expr_type = true;
                    block_taint_entry.unsupported_stmt_stop_reason =
                        StopReason::STOP_UNSUPPORTED_STMT_UNKNOWN;
                }
            }
        }
        // Process block default exit target
        // SAFETY: next is an expression of the block
        let block_next_taint_sources = unsafe {
            self.process_vex_expr(
                vex_block.next,
                tyenv,
                curr_instr_addr,
                -1,
                &last_entity_setter,
                false,
            )
        };
        if let Some(stop_reason) = block_next_taint_sources.unsupported_expr_stop_reason {
            block_taint_entry.has_unsupported_stmt_or_expr_type = true;
            block_taint_entry.unsupported_stmt_stop_reason = stop_reason;
        } else {
            block_taint_entry
                .block_next_entities
                .extend(block_next_taint_sources.taint_sources);
        }
        self.block_taint_cache
            .entry(address)
            .or_insert_with(|| Arc::new(block_taint_entry));
    }

    fn get_list_of_dep_stmts(stmt: &VexStmtDetails) -> StmtSet {
        let mut stmts = StmtSet::default();
        for dep_stmt in stmt.stmt_deps.iter() {
            stmts.extend(Self::get_list_of_dep_stmts(dep_stmt).0.into_values());
            stmts.insert(dep_stmt.clone());
        }
        stmts
    }

    /// The value of the register at a VEX offset, either now or when the block started. A register that is shorter
    /// than `MAX_REGISTER_BYTE_SIZE` is padded with zeroes.
    fn get_register_value(
        &self,
        vex_reg_offset: u64,
        from_saved_context: bool,
    ) -> [u8; MAX_REGISTER_BYTE_SIZE] {
        let mut out_reg_value = [0u8; MAX_REGISTER_BYTE_SIZE];
        let read = |reg: u64, value: *mut c_void| {
            // SAFETY: uc is a live engine and saved_regs a context of it. The callers pass a buffer that the
            // register fits in.
            unsafe {
                if from_saved_context {
                    (self.api.context_reg_read)(self.saved_regs, reg as c_int, value);
                } else {
                    (self.api.reg_read)(self.uc, reg as c_int, value);
                }
            }
        };
        // Check if VEX register is actually a CPU flag
        if let Some(&(flags_reg, flag_bitmask)) = self.cpu_flags.get(&(vex_reg_offset as i64)) {
            let mut reg_value = 0u64;
            read(flags_reg, (&raw mut reg_value).cast());
            let mut bitmask = flag_bitmask;
            reg_value &= bitmask;
            // Move the lowest bit of the flag to bit 0, so that the flag register gets the value of the flag when
            // re-executing
            while bitmask != 0 && (bitmask & 1) == 0 {
                bitmask >>= 1;
                reg_value >>= 1;
            }
            out_reg_value[..8].copy_from_slice(&reg_value.to_ne_bytes());
        } else {
            // Find the register that contains the offset. The offset of a sub-register can be in the middle of the
            // register.
            let Some((&reg_offset, &(reg, reg_size))) = self
                .vex_to_unicorn_map
                .range(..=vex_reg_offset as i64)
                .next_back()
            else {
                return out_reg_value;
            };
            let val_offset = vex_reg_offset.wrapping_sub(reg_offset as u64);
            if val_offset >= reg_size || reg_size > MAX_REGISTER_BYTE_SIZE as u64 {
                return out_reg_value;
            }
            let mut reg_val = [0u8; MAX_REGISTER_BYTE_SIZE];
            read(reg, reg_val.as_mut_ptr().cast());
            let (val_offset, reg_size) = (val_offset as usize, reg_size as usize);
            out_reg_value[..reg_size - val_offset].copy_from_slice(&reg_val[val_offset..reg_size]);
        }
        out_reg_value
    }

    /// Process a subexpression, and add what it contributes to `result`. Returns whether it is supported.
    ///
    /// # Safety
    ///
    /// As `process_vex_expr`.
    unsafe fn process_vex_subexpr(
        &self,
        result: &mut ProcessedVexExpr,
        expr: *const IRExpr,
        vex_block_tyenv: *const IRTypeEnv,
        instr_addr: Address,
        curr_stmt_idx: i64,
        entity_setter: &FxHashMap<TaintEntity, i64>,
    ) -> bool {
        // SAFETY: as the caller guarantees
        let temp = unsafe {
            self.process_vex_expr(
                expr,
                vex_block_tyenv,
                instr_addr,
                curr_stmt_idx,
                entity_setter,
                false,
            )
        };
        if temp.unsupported_expr_stop_reason.is_some() {
            result.unsupported_expr_stop_reason = temp.unsupported_expr_stop_reason;
            return false;
        }
        result.taint_sources.extend(temp.taint_sources);
        result.ite_cond_entities.extend(temp.ite_cond_entities);
        result.mem_read_size += temp.mem_read_size;
        true
    }

    /// Find the taint sources of an expression, and the taint entities in the conditions of its ITE expressions.
    ///
    /// # Safety
    ///
    /// `expr` and `vex_block_tyenv` have to be an expression and the type environment of a block that libVEX lifted
    /// and has not lifted another one since.
    unsafe fn process_vex_expr(
        &self,
        expr: *const IRExpr,
        vex_block_tyenv: *const IRTypeEnv,
        instr_addr: Address,
        curr_stmt_idx: i64,
        entity_setter: &FxHashMap<TaintEntity, i64>,
        is_exit_stmt: bool,
    ) -> ProcessedVexExpr {
        let mut result = ProcessedVexExpr::new();
        // SAFETY: the expression is live
        let expr_ref = unsafe { &*expr };
        // The size of the result of this expression
        // SAFETY: the expression and the type environment are live
        let result_size = || unsafe { get_vex_expr_result_size(expr, vex_block_tyenv) } as i64;
        // SAFETY: in each arm, the tag of the expression says which member of the union is in use, and the
        // subexpressions are as live as the expression is
        match expr_ref.tag {
            IEX_RDTMP => {
                let mut taint_entity = TaintEntity::new(TaintEntityType::Tmp);
                taint_entity.tmp_id = unsafe { expr_ref.iex.rdtmp }.tmp as i64;
                taint_entity.instr_addr = instr_addr;
                taint_entity.value_size = result_size();
                if let Some(stmt_idx) = entity_setter.get(&taint_entity) {
                    taint_entity.stmt_idx = *stmt_idx;
                }
                result.value_size = taint_entity.value_size;
                result.taint_sources.insert(taint_entity);
            }
            IEX_GET => {
                let mut taint_entity = TaintEntity::new(TaintEntityType::Reg);
                taint_entity.reg_offset = unsafe { expr_ref.iex.get }.offset as i64;
                taint_entity.instr_addr = instr_addr;
                taint_entity.value_size = result_size();
                if let Some(stmt_idx) = entity_setter.get(&taint_entity) {
                    taint_entity.stmt_idx = *stmt_idx;
                }
                result.value_size = taint_entity.value_size;
                result.taint_sources.insert(taint_entity);
            }
            IEX_UNOP | IEX_BINOP | IEX_TRIOP | IEX_QOP => {
                let (op, args) = unsafe {
                    match expr_ref.tag {
                        IEX_UNOP => {
                            let unop = expr_ref.iex.unop;
                            (unop.op, vec![unop.arg])
                        }
                        IEX_BINOP => {
                            let binop = expr_ref.iex.binop;
                            (binop.op, vec![binop.arg1, binop.arg2])
                        }
                        IEX_TRIOP => {
                            let triop = &*expr_ref.iex.triop.details;
                            (triop.op, vec![triop.arg1, triop.arg2, triop.arg3])
                        }
                        _ => {
                            let qop = &*expr_ref.iex.qop.details;
                            (qop.op, vec![qop.arg1, qop.arg2, qop.arg3, qop.arg4])
                        }
                    }
                };
                if self.fp_ops_to_avoid.contains(&(op as u64)) {
                    // Do not propagate taint from this expression since floating points support is not enabled
                    result.has_floating_point_op_to_skip = true;
                    return result;
                }
                for arg in args {
                    if !unsafe {
                        self.process_vex_subexpr(
                            &mut result,
                            arg,
                            vex_block_tyenv,
                            instr_addr,
                            curr_stmt_idx,
                            entity_setter,
                        )
                    } {
                        return result;
                    }
                }
                result.value_size = result_size();
            }
            IEX_ITE => {
                let ite = unsafe { expr_ref.iex.ite };
                // We store the taint entities in the condition for ITE separately in order to check
                // if condition is symbolic and stop concrete execution if it is. However for VEX
                // exit statement, we don't need to store it separately since we process only the
                // guard condition for Exit statements
                let temp = unsafe {
                    self.process_vex_expr(
                        ite.cond,
                        vex_block_tyenv,
                        instr_addr,
                        curr_stmt_idx,
                        entity_setter,
                        false,
                    )
                };
                if temp.unsupported_expr_stop_reason.is_some() {
                    result.unsupported_expr_stop_reason = temp.unsupported_expr_stop_reason;
                    return result;
                }
                let cond_entities = if is_exit_stmt {
                    &mut result.taint_sources
                } else {
                    &mut result.ite_cond_entities
                };
                cond_entities.extend(temp.taint_sources);
                cond_entities.extend(temp.ite_cond_entities);
                result.mem_read_size += temp.mem_read_size;

                for value in [ite.iffalse, ite.iftrue] {
                    if !unsafe {
                        self.process_vex_subexpr(
                            &mut result,
                            value,
                            vex_block_tyenv,
                            instr_addr,
                            curr_stmt_idx,
                            entity_setter,
                        )
                    } {
                        return result;
                    }
                }
                result.value_size = result_size();
            }
            IEX_CCALL => {
                let ccall_args = unsafe { expr_ref.iex.ccall }.args;
                let mut i = 0;
                loop {
                    let ccall_arg = unsafe { *ccall_args.add(i) };
                    if ccall_arg.is_null()
                        || !unsafe {
                            self.process_vex_subexpr(
                                &mut result,
                                ccall_arg,
                                vex_block_tyenv,
                                instr_addr,
                                curr_stmt_idx,
                                entity_setter,
                            )
                        }
                    {
                        break;
                    }
                    i += 1;
                }
                result.value_size = result_size();
            }
            IEX_LOAD => {
                let load = unsafe { expr_ref.iex.load };
                let temp = unsafe {
                    self.process_vex_expr(
                        load.addr,
                        vex_block_tyenv,
                        instr_addr,
                        curr_stmt_idx,
                        entity_setter,
                        false,
                    )
                };
                if temp.unsupported_expr_stop_reason.is_some() {
                    result.unsupported_expr_stop_reason = temp.unsupported_expr_stop_reason;
                    return result;
                }
                // TODO: What if memory addresses have ITE expressions in them?
                let mut source = TaintEntity::new(TaintEntityType::Mem);
                source.mem_ref_entity_list.extend(temp.taint_sources);
                source.instr_addr = instr_addr;
                source.sink_stmt_idx = curr_stmt_idx;
                result.taint_sources.insert(source);
                // Calculate number of bytes read. unicorn sometimes triggers read hook multiple times for the same
                // read
                result.mem_read_size += temp.mem_read_size;
                // TODO: Will there be a 1 bit read from memory?
                result.mem_read_size += sizeof_ir_type(load.ty) as u32;
                result.value_size = result_size();
            }
            IEX_GETI => {
                // GetI statement cannot be handled in VEX since exact register's offset is computed at runtime.
                result.unsupported_expr_stop_reason = Some(StopReason::STOP_UNSUPPORTED_EXPR_GETI);
                if !self.fp_ops_to_avoid.is_empty() {
                    let temp = unsafe {
                        self.process_vex_expr(
                            expr_ref.iex.geti.ix,
                            vex_block_tyenv,
                            instr_addr,
                            curr_stmt_idx,
                            entity_setter,
                            is_exit_stmt,
                        )
                    };
                    // ix will be an RdTmp expression.
                    result.taint_sources.extend(temp.taint_sources);
                }
            }
            IEX_CONST => {
                result.value_size = result_size();
            }
            IEX_VECRET | IEX_GSPTR | IEX_BINDER => {}
            tag => {
                eprintln!("[sim_unicorn] Unsupported expression type encountered: {tag}");
                result.unsupported_expr_stop_reason =
                    Some(StopReason::STOP_UNSUPPORTED_EXPR_UNKNOWN);
            }
        }
        result
    }

    /// Determine cumulative result of taint statuses of a set of taint entities
    /// EG: This is useful to determine the taint status of a taint sink given it's taint sources
    fn get_final_taint_status<'a>(
        &self,
        taint_sources: impl IntoIterator<Item = &'a TaintEntity>,
    ) -> TaintStatus {
        let mut is_symbolic = false;
        for taint_source in taint_sources {
            match taint_source.entity_type {
                TaintEntityType::None => continue,
                TaintEntityType::Reg => {
                    if self.is_symbolic_register(taint_source.reg_offset, taint_source.value_size) {
                        // Register is symbolic. Continue checking for read from symbolic address
                        is_symbolic = true;
                    }
                }
                TaintEntityType::Tmp => {
                    if self.is_symbolic_temp(taint_source.tmp_id) {
                        // Temp is symbolic. Continue checking for read from a symbolic address
                        is_symbolic = true;
                    }
                }
                TaintEntityType::Mem => {
                    // Check if the memory address being read from is symbolic
                    let mem_address_status =
                        self.get_final_taint_status(&taint_source.mem_ref_entity_list);
                    if mem_address_status == TaintStatus::Symbolic {
                        // Address is symbolic. We have to stop concrete execution and so can stop analysing
                        return TaintStatus::DependsOnReadFromSymbolicAddr;
                    }
                    // Address is concrete so we check result of the memory read
                    let mem_read_result = self
                        .block_mem_reads_map
                        .get(&taint_source.sink_stmt_idx)
                        .expect("[sim_unicorn] Taint sink depends on a read not executed yet! This should not happen!");
                    // NOTE: this replaces the status of the sources in front of this one, as it does in the C++
                    // implementation. Nothing comes in front of a read from memory in practice: the IR we lift is
                    // flat, so that a read is the only source of the statement it is in.
                    is_symbolic = mem_read_result.is_mem_read_symbolic;
                }
            }
        }
        if is_symbolic {
            TaintStatus::Symbolic
        } else {
            TaintStatus::Concrete
        }
    }

    fn is_cpuid_in_block(&mut self, block_address: Address, block_size: i32) -> bool {
        const CPUID_BYTES: [u8; 2] = [0xf, 0xa2];

        if let Some(block_entry) = self.block_taint_cache.get(&block_address) {
            // VEX statements of block have been processed already.
            return block_entry.has_cpuid_instr;
        }

        // Assume block size is MAX_BB_SIZE if block size is report as 0.
        // See State::step
        let real_size = if block_size == 0 {
            MAX_BB_SIZE as i32
        } else {
            block_size
        };
        let mut instructions = vec![0u8; real_size as usize];
        self.mem_read(block_address, &mut instructions);
        // Test 1: Look for bytes corresponding to the cpuid instruction(0fa2) in the block. Naive linear search for two
        // byte pattern
        // NOTE: the search does not look at the byte behind a 0f again, as in the original C++ implementation, so that it
        // misses a cpuid behind another 0f.
        let mut found_cpuid_bytes = false;
        let mut i = 0;
        while i < instructions.len() {
            if instructions[i] == CPUID_BYTES[0] {
                if instructions.get(i + 1) == Some(&CPUID_BYTES[1]) {
                    found_cpuid_bytes = true;
                    break;
                }
                i += 1;
            }
            i += 1;
        }
        if !found_cpuid_bytes {
            return false;
        }
        // Test 2: Verify using VEX statements of the block. If we reached here, then block is certainly not already
        // lifted to VEX. Let's process them.
        let vex_lift_result = self.lift_block(block_address, real_size);
        // SAFETY: a lift result that is not null is live until the next lift
        if vex_lift_result.is_null() || unsafe { (*vex_lift_result).size } == 0 {
            // Since VEX lift failed, we cannot verify if cpuid is present. Assume it could exist and stop emulation.
            self.stop(StopReason::STOP_VEX_LIFT_FAILED, false);
            return true;
        }
        // SAFETY: this is the block that libVEX lifted last
        unsafe { self.process_vex_block((*vex_lift_result).irsb, block_address) };
        let has_cpuid_instr = self.block_taint_cache[&block_address].has_cpuid_instr;
        if block_size == 0 {
            // Remove block from block taint cache since size reported by unicorn is 0
            self.block_taint_cache.remove(&block_address);
        }
        has_cpuid_instr
    }

    /// Take pyvex's lock around libVEX, unless we have it.
    fn acquire_vex_lock(&mut self) {
        if self.vex_lock_held {
            return;
        }
        if let Some(lock) = &self.vex_lock {
            Python::attach(|py| {
                if let Err(e) = lock.bind(py).call_method0("acquire") {
                    e.write_unraisable(py, None);
                }
            });
            self.vex_lock_held = true;
        }
    }

    /// Give up pyvex's lock around libVEX, if we have it, and with that the lift result of the current block.
    fn release_vex_lock(&mut self) {
        self.vex_lift_result = std::ptr::null_mut();
        if !self.vex_lock_held {
            return;
        }
        if let Some(lock) = &self.vex_lock {
            Python::attach(|py| {
                if let Err(e) = lock.bind(py).call_method0("release") {
                    e.write_unraisable(py, None);
                }
            });
        }
        self.vex_lock_held = false;
    }

    /// Track symbolic registers, lifting as the VexArch `guest` with `archinfo`. `lock` is pyvex's lock around
    /// libVEX.
    pub fn enable_symbolic_reg_tracking(
        &mut self,
        guest: u32,
        archinfo: VexArchInfo,
        lock: Py<PyAny>,
    ) {
        self.vex_archinfo = archinfo;
        self.vex_guest = guest;
        self.vex_lock = Some(lock);
    }

    /// Lift a block. The result is null if libVEX could not lift it, and is valid until the hook that is running
    /// returns otherwise.
    fn lift_block(&mut self, block_address: Address, block_size: i32) -> *mut VEXLiftResultHead {
        let Some(vex_lift) = vex_ffi::vex_lift_fn() else {
            return std::ptr::null_mut();
        };
        self.acquire_vex_lock();
        let block_size = block_size.max(0) as usize;
        // Using the optimized VEX block causes write-write conflicts: an older value becomes current value because
        // the corresponding instruction is executed as dependency of a symbolic instruction to set some VEX temps.
        // Thus, we use the unoptimized VEX block.
        let lift = |insn_start: *const u8, lift_address: Address, lookback: u32| {
            // SAFETY: the callers pass the start of block_size bytes, behind lookback bytes
            unsafe {
                vex_lift(
                    self.vex_guest,
                    self.vex_archinfo,
                    insn_start,
                    lift_address,
                    99,
                    block_size as u32,
                    1, // opt_level
                    0, // traceflags
                    1, // allow_arch_optimizations
                    1, // strict_block_end
                    0, // collect_data_refs
                    0, // load_from_ro_regions
                    0, // const_prop
                    VEX_REG_UPD_UNWINDREGS_AT_MEM_ACCESS,
                    lookback,
                )
            }
        };

        if self.arch == UC_ARCH_ARM && self.is_thumb_mode() {
            // vex_lift's Thumb decoder uses the bytes_offset/lookback convention: insn_start points to the byte at
            // (block_address + 1) (the byte at insn_addr with the Thumb bit set), and the byte at the physical block
            // start is reached via the lookback region. Allocate pre/post slack so the Thumb lifter can safely peek
            // beyond the block (e.g., when checking for surrounding IT instructions or 32-bit Thumb-2 second
            // halfwords), and so that vex_lift can consume up to block_size bytes from insn_start.
            const PRE_SLACK: usize = 8;
            const POST_SLACK: usize = 8;
            let mut instructions = vec![0u8; PRE_SLACK + block_size + POST_SLACK];
            self.mem_read(
                block_address & !1,
                &mut instructions[PRE_SLACK..PRE_SLACK + block_size],
            );
            return lift(
                instructions[PRE_SLACK + 1..].as_ptr(),
                block_address | 1,
                PRE_SLACK as u32 + 1,
            );
        }

        let mut instructions = vec![0u8; block_size];
        self.mem_read(block_address, &mut instructions);
        lift(instructions.as_ptr(), block_address, 0)
    }

    /// Lift the current block, and return whether that gave us all of the block.
    fn lift_curr_block(&mut self) -> bool {
        let block_size = self.curr_block_details.block_size;
        self.vex_lift_result =
            self.lift_block(self.curr_block_details.block_addr, block_size as i32);
        if self.vex_lift_result.is_null() {
            return false;
        }
        // SAFETY: a lift result that is not null is live until the next lift
        let lifted_size = unsafe { (*self.vex_lift_result).size };
        lifted_size != 0 && lifted_size as i64 as u64 == block_size
    }

    fn mark_register_symbolic(&mut self, reg_offset: VexRegOffset, reg_size: i64) {
        // Mark register as symbolic in the state in current block
        if self.is_blacklisted_register(reg_offset) {
            return;
        }
        let reg_size = if self.cpu_flags.contains_key(&reg_offset) {
            1
        } else {
            reg_size
        };
        for offset in reg_offset..reg_offset + reg_size {
            self.block_symbolic_registers.insert(offset);
            self.block_concrete_registers.remove(&offset);
        }
    }

    fn mark_temp_symbolic(&mut self, temp_id: VexTmpId) {
        // Mark VEX temp as symbolic in current block
        self.block_symbolic_temps.insert(temp_id);
    }

    fn mark_register_concrete(&mut self, reg_offset: VexRegOffset, reg_size: i64) {
        // Mark register as concrete in the current block
        if self.is_blacklisted_register(reg_offset) {
            return;
        }
        let reg_size = if self.cpu_flags.contains_key(&reg_offset) {
            1
        } else {
            reg_size
        };
        for offset in reg_offset..reg_offset + reg_size {
            self.block_symbolic_registers.remove(&offset);
            self.block_concrete_registers.insert(offset);
        }
    }

    pub fn is_symbolic_register(&self, reg_offset: VexRegOffset, reg_size: i64) -> bool {
        // We check if this register is symbolic or concrete in the block level taint statuses since
        // those are more recent. If not found in either, check the state's symbolic register list.
        // TODO: Is checking only first byte of artificial and blacklisted registers to determine if they are symbolic
        // fine or should all be checked?
        if self.cpu_flags.contains_key(&reg_offset)
            || self.artificial_vex_registers.contains(&reg_offset)
            || self.blacklisted_registers.contains(&reg_offset)
        {
            if self.block_symbolic_registers.contains(&reg_offset) {
                return true;
            } else if self.block_concrete_registers.contains(&reg_offset) {
                return false;
            }
            return self.symbolic_registers.contains(&reg_offset);
        }
        // The register is not a CPU flag and so we check every byte of the register
        // If any of the register's bytes are symbolic, we deem the register to be symbolic
        if (reg_offset..reg_offset + reg_size)
            .any(|offset| self.block_symbolic_registers.contains(&offset))
        {
            return true;
        }
        // NOTE: only the first byte of the register is looked at here, as in the original C++ implementation, which checks it
        // once for each byte of the register.
        if reg_size <= 0 || self.block_concrete_registers.contains(&reg_offset) {
            // All bytes of register are concrete and so the register is concrete
            return false;
        }
        // If we reach here, it means that the register is not marked symbolic or concrete in the block
        // level taint status tracker. We check the state's symbolic register list.
        (reg_offset..reg_offset + reg_size).any(|offset| self.symbolic_registers.contains(&offset))
    }

    fn is_symbolic_temp(&self, temp_id: VexTmpId) -> bool {
        self.block_symbolic_temps.contains(&temp_id)
    }

    fn has_symbolic_registers_or_temps(&self) -> bool {
        !self.symbolic_registers.is_empty()
            || !self.block_symbolic_registers.is_empty()
            || !self.block_symbolic_temps.is_empty()
    }

    fn propagate_taints(&mut self) {
        if self.is_symbolic_tracking_disabled() {
            // We're not checking symbolic registers so no need to propagate taints
            return;
        }
        let block_taint_entry = self.curr_block_taint_entry();
        if (!self.symbolic_registers.is_empty() || !self.block_symbolic_registers.is_empty())
            && block_taint_entry.has_unsupported_stmt_or_expr_type
        {
            // There are symbolic registers and VEX statements in block for which taint propagation
            // is not supported. Stop concrete execution.
            self.stop(block_taint_entry.unsupported_stmt_stop_reason, false);
            return;
        }
        // Resume propagating taints using symbolic_registers and symbolic_temps from where we paused
        let stmts = &block_taint_entry.block_stmts_taint_data;
        let stmts_left = if self.taint_engine_next_stmt_idx == -1 {
            Some(stmts.range(..))
        } else if stmts.contains_key(&self.taint_engine_next_stmt_idx) {
            Some(stmts.range(self.taint_engine_next_stmt_idx..))
        } else {
            None
        };
        // We continue propagating taint until we encounter 1) a memory read, 2) end of block or
        // 3) a stop state for concrete execution
        for (&curr_stmt_idx, curr_stmt_taint_data) in stmts_left.into_iter().flatten() {
            if self.stopped {
                break;
            }
            let curr_instr_addr = curr_stmt_taint_data.sink.instr_addr;
            let mut concrete_reg_deps: FxHashMap<VexRegOffset, i64> = FxHashMap::default();

            // Save list of register dependencies of current instruction which are concrete for slice computation
            // later
            for dep in &curr_stmt_taint_data.sources {
                if dep.entity_type == TaintEntityType::Reg
                    && self.is_valid_dependency_register(dep.reg_offset)
                    && !self.is_symbolic_register(dep.reg_offset, dep.value_size)
                {
                    concrete_reg_deps
                        .entry(dep.reg_offset)
                        .or_insert(dep.value_size);
                }
            }
            self.block_stmt_concrete_regs
                .entry(curr_stmt_idx)
                .or_insert(concrete_reg_deps);
            if curr_stmt_taint_data.has_memory_read {
                // Pause taint propagation to process the memory read and continue from instruction
                // after the memory read.
                self.taint_engine_stop_mem_read_instruction = curr_instr_addr;
                self.taint_engine_stop_mem_read_size = curr_stmt_taint_data.mem_read_size;
                self.taint_engine_next_stmt_idx = curr_stmt_idx;
                return;
            }
            if !self.has_symbolic_registers_or_temps() {
                // There are no symbolic registers so no taint to propagate. Mark any memory writes
                // as concrete and update slice of registers.
                if curr_stmt_taint_data.mem_write_size != 0 {
                    self.block_mem_writes_taint_data.push_back(MemWriteTaint {
                        instr_addr: curr_instr_addr,
                        is_symbolic: false,
                        size: curr_stmt_taint_data.mem_write_size,
                    });
                }
                continue;
            }
            self.propagate_taint_of_one_stmt(curr_stmt_taint_data);
        }
        // If we reached here, execution has reached the end of the block
        if !self.stopped && !self.handle_symbolic_conditions && self.is_block_next_target_symbolic()
        {
            self.stop(StopReason::STOP_SYMBOLIC_BLOCK_EXIT_TARGET, false);
        }
    }

    /// Record the result of a memory read of a statement, unless there is one, along with which of the addresses it
    /// read hold concrete values.
    fn record_mem_read(&mut self, stmt_idx: i64, mem_read_result: &MemReadResult) {
        self.block_mem_reads_map
            .entry(stmt_idx)
            .or_insert_with(|| mem_read_result.clone());
        self.record_concrete_mem_read_addrs(stmt_idx, &mem_read_result.memory_values);
    }

    fn record_concrete_mem_read_addrs(&mut self, stmt_idx: i64, memory_values: &[MemoryValue]) {
        for value in memory_values {
            if !value.is_value_symbolic {
                self.block_mem_read_addr_details
                    .entry(value.address)
                    .or_default()
                    .insert(stmt_idx);
            }
        }
    }

    pub fn propagate_taint_of_mem_read_instr_and_continue(
        &mut self,
        read_address: Address,
        read_size: i32,
    ) {
        let curr_instr_addr: Address;
        let curr_stmt_idx: i64;

        let read_address = self.mask_address(read_address);
        let is_mem_read_symbolic = self.find_tainted(read_address, read_size).is_some();
        if self.is_symbolic_tracking_disabled() {
            if is_mem_read_symbolic {
                // Symbolic register tracking is disabled but memory location has symbolic data.
                // We switch to VEX engine then.
                self.stop(
                    StopReason::STOP_SYMBOLIC_READ_SYMBOLIC_TRACKING_DISABLED,
                    false,
                );
            }
            // We're not checking symbolic registers so no need to propagate taints
            return;
        }

        // Save info about the memory read
        let memory_read_values: Vec<MemoryValue> = (0..read_size.max(0) as u64)
            .map(|i| {
                let address = self.mask_address(read_address.wrapping_add(i));
                MemoryValue {
                    address,
                    value: 0,
                    is_value_set: false,
                    is_value_symbolic: is_mem_read_symbolic
                        && self.find_tainted(address, 1).is_some(),
                }
            })
            .collect();

        if !is_mem_read_symbolic
            && !self.symbolic_read_in_progress
            && !self.has_symbolic_registers_or_temps()
        {
            // The value read from memory is concrete and there are no symbolic registers or VEX temps. No need to
            // propagate taint. Since we cannot rely on the unicorn engine to find out current instruction correctly,
            // we simply save the memory read value in a list for now and rebuild the map later if needed using
            // instruction info from VEX block
            self.block_mem_reads_data.extend(memory_read_values);
            return;
        }

        if !self
            .block_taint_cache
            .contains_key(&self.curr_block_details.block_addr)
        {
            // The VEX statements of current block has not been processed yet. This means symbolic taint is being
            // introduced by this memory read. Let's process the block, rebuild its memory reads map and find the
            // current instruction address
            if !self.lift_curr_block() {
                // Failed to lift block to VEX.
                if is_mem_read_symbolic {
                    // Since we are processing VEX block for the first time, there are no symbolic registers/VEX
                    // temps. Thus, it is sufficient to check if the value read from memory is symbolic.
                    self.stop(StopReason::STOP_VEX_LIFT_FAILED, false);
                } else {
                    // There are no symbolic registers so let's attempt to execute the block.
                    self.curr_block_details.vex_lift_failed = true;
                }
                return;
            }
            // SAFETY: this is the block that libVEX lifted last
            unsafe {
                self.process_vex_block(
                    (*self.vex_lift_result).irsb,
                    self.curr_block_details.block_addr,
                )
            };
        }
        let block_taint_entry = self.curr_block_taint_entry();
        let stmts = &block_taint_entry.block_stmts_taint_data;
        if self.taint_engine_stop_mem_read_instruction != 0 {
            // Taint has been propagated and so we can rely on information from taint engine to find current
            // instruction address and hence update the block's memory reads map
            curr_instr_addr = self.taint_engine_stop_mem_read_instruction;
            curr_stmt_idx = self.taint_engine_next_stmt_idx;
        } else {
            // Symbolic taint is being introduced by this memory read so we cannot rely on taint engine to find
            // current instruction address
            let mut stmts_left = stmts.values().peekable();
            if !self.block_mem_reads_data.is_empty() {
                // There are previous reads that need to be insert into block's memory reads map
                while let Some(&vex_stmt_taint_entry) = stmts_left.peek() {
                    if vex_stmt_taint_entry.has_memory_read {
                        let stmt_idx = vex_stmt_taint_entry.sink.stmt_idx;
                        let mut mem_read_result = MemReadResult::default();
                        while let Some(next_mem_read) = self.block_mem_reads_data.pop_front() {
                            if mem_read_result.memory_values.is_empty() {
                                mem_read_result.first_byte_addr = next_mem_read.address;
                            }
                            mem_read_result.memory_values.push(next_mem_read);
                            mem_read_result.is_mem_read_symbolic |= next_mem_read.is_value_symbolic;
                            mem_read_result.read_size += 1;
                            // Either this was the last byte that the instruction read, or this entry is of a partial
                            // memory read for the instruction being processed.
                            if mem_read_result.read_size == vex_stmt_taint_entry.mem_read_size
                                || self.block_mem_reads_data.is_empty()
                            {
                                self.record_mem_read(stmt_idx, &mem_read_result);
                                break;
                            }
                        }
                        if self.block_mem_reads_data.is_empty() {
                            // All pending reads have been processed and inserted into the map
                            if self.block_mem_reads_map[&stmt_idx].read_size
                                == vex_stmt_taint_entry.mem_read_size
                            {
                                // Update iterator since all reads for current instruction have been processed. We
                                // should start searching for next instruction with memory read from successor of this
                                // instruction.
                                stmts_left.next();
                            }
                            break;
                        }
                    }
                    stmts_left.next();
                }
                // If there are still some pending reads but all instructions in the block have been processed,
                // something is wrong.
                assert!(
                    self.block_mem_reads_data.is_empty() || stmts_left.peek().is_some(),
                    "There are pending memory reads to process but full block has been processed. This should not happen!"
                );
            }
            // Find next instruction with memory read
            // The current read has to belong to some instruction in the current block
            let vex_stmt_taint_entry = stmts_left
                .find(|vex_stmt_taint_entry| vex_stmt_taint_entry.has_memory_read)
                .expect("Unable to identify instruction for current memory read. This should not happen!");
            curr_instr_addr = vex_stmt_taint_entry.sink.instr_addr;
            curr_stmt_idx = vex_stmt_taint_entry.sink.stmt_idx;
            self.taint_engine_stop_mem_read_size = vex_stmt_taint_entry.mem_read_size;
        }
        let mem_read_result = self
            .block_mem_reads_map
            .entry(curr_stmt_idx)
            .or_insert_with(|| MemReadResult {
                first_byte_addr: memory_read_values.first().map_or(0, |value| value.address),
                ..MemReadResult::default()
            });
        mem_read_result
            .memory_values
            .extend_from_slice(&memory_read_values);
        mem_read_result.is_mem_read_symbolic |= is_mem_read_symbolic;
        mem_read_result.read_size = mem_read_result.read_size.wrapping_add(read_size as u32);
        // At this point the block's memory reads map has been rebuilt and we can propagate taint as before
        let (is_read_symbolic, size_read) = (
            mem_read_result.is_mem_read_symbolic,
            mem_read_result.read_size,
        );
        self.record_concrete_mem_read_addrs(curr_stmt_idx, &memory_read_values);

        if self.curr_block_details.vex_lift_failed {
            if is_read_symbolic || self.has_symbolic_registers_or_temps() {
                // Either the memory value is symbolic or there are symbolic registers: thus, taint
                // status of registers could change. But since VEX lift failed, the taint relations
                // are not known and so we can't propagate taint. Stop concrete execution.
                self.stop(StopReason::STOP_VEX_LIFT_FAILED, false);
            }
            // Otherwise we cannot propagate taint since VEX lift failed and so we stop here. But, since
            // there are no symbolic values, we do need need to propagate taint.
            return;
        }
        if size_read < self.taint_engine_stop_mem_read_size {
            // There are more bytes to be read by this instruction. We do not propagate taint until bytes are read
            // Sometimes reads are split across multiple reads hooks in unicorn.
            // Also, remember that a symbolic value has been partially read from memory so that even if the rest of
            // the bytes to be read are concrete, taint will be propagated.
            self.symbolic_read_in_progress = true;
            self.taint_engine_stop_mem_read_instruction = curr_instr_addr;
            self.taint_engine_next_stmt_idx = curr_stmt_idx;
            return;
        }
        // If the read result has read more bytes than read operation should according to the VEX statements, that is
        // likely a bug.
        assert!(
            size_read == self.taint_engine_stop_mem_read_size,
            "Memory read operation has read more bytes than expected. This should not happen!"
        );

        // Mark read as complete
        self.symbolic_read_in_progress = false;

        // There are no more pending reads at this instruction. Now we can propagate taint.
        // This allows us to also handle cases when only some of the memory reads are symbolic: we treat all as
        // symbolic and overtaint.
        let vex_stmt_taint_data_entry = &stmts[&curr_stmt_idx];
        if is_read_symbolic || self.has_symbolic_registers_or_temps() {
            if block_taint_entry.has_unsupported_stmt_or_expr_type {
                // There are symbolic registers and/or memory read was symbolic and there are VEX
                // statements in block for which taint propagation is not supported.
                self.stop(block_taint_entry.unsupported_stmt_stop_reason, false);
                return;
            }
            self.propagate_taint_of_one_stmt(vex_stmt_taint_data_entry);
        }
        if !self.stopped {
            // Continue with the statement behind this one. There is none if the block ends in a read from memory,
            // which leaves the target of the block to check.
            // NOTE: the original C++ implementation reads the index of that statement from behind the end of its map of
            // statements in that case, which has it propagate taint again from whichever statement that happens to
            // name.
            self.taint_engine_next_stmt_idx = stmts
                .range(curr_stmt_idx + 1..)
                .next()
                .map_or(NO_STMT_LEFT, |(next_stmt_idx, _)| *next_stmt_idx);
            self.continue_propagating_taint();
        }
    }

    fn propagate_taint_of_one_stmt(&mut self, vex_stmt_taint_entry: &VexStmtTaintEntry) {
        let taint_sink = &vex_stmt_taint_entry.sink;
        if vex_stmt_taint_entry.floating_point_op_skip {
            // Since statement contains floating point operation that should be skipped, mark sink as concrete and
            // stop.
            if taint_sink.entity_type == TaintEntityType::Reg {
                self.mark_register_concrete(taint_sink.reg_offset, taint_sink.value_size);
            }
            return;
        }

        let taint_srcs = &vex_stmt_taint_entry.sources;
        let sets_vex_cc_reg = taint_sink.entity_type == TaintEntityType::Reg
            && self.vex_cc_regs.contains_key(&taint_sink.reg_offset);
        let mut is_stmt_symbolic = false;
        let mut vex_stmt_details = self.compute_vex_stmt_details(vex_stmt_taint_entry);
        let ite_cond_taint_status =
            self.get_final_taint_status(&vex_stmt_taint_entry.ite_cond_entity_list);
        if taint_sink.entity_type == TaintEntityType::Mem {
            vex_stmt_details.has_memory_write = true;
            let addr_taint_status = self.get_final_taint_status(&taint_sink.mem_ref_entity_list);
            // Check if address written to is symbolic or is read from memory
            if addr_taint_status != TaintStatus::Concrete {
                if self.handle_symbolic_addrs {
                    is_stmt_symbolic = true;
                } else {
                    self.stop(StopReason::STOP_SYMBOLIC_WRITE_ADDR, false);
                    return;
                }
            }
            let mut sink_taint_status = self.get_final_taint_status(taint_srcs);
            if sink_taint_status == TaintStatus::Concrete {
                sink_taint_status = ite_cond_taint_status;
            }
            if sink_taint_status == TaintStatus::DependsOnReadFromSymbolicAddr {
                if self.handle_symbolic_addrs {
                    is_stmt_symbolic = true;
                    sink_taint_status = TaintStatus::Symbolic;
                    vex_stmt_details.has_read_from_symbolic_addr = true;
                } else {
                    self.stop(StopReason::STOP_SYMBOLIC_READ_ADDR, false);
                    return;
                }
            }
            let is_write_symbolic = sink_taint_status == TaintStatus::Symbolic
                || addr_taint_status == TaintStatus::Symbolic;
            // Save the memory location(s) written to be marked as symbolic or as concrete in the write hook
            self.block_mem_writes_taint_data.push_back(MemWriteTaint {
                instr_addr: taint_sink.instr_addr,
                is_symbolic: is_write_symbolic,
                size: taint_sink.value_size as u32,
            });
            if is_write_symbolic {
                // Mark instruction as needing symbolic execution
                is_stmt_symbolic = true;
            }
        } else if taint_sink.entity_type != TaintEntityType::None || vex_stmt_taint_entry.is_exit {
            let mut final_taint_status = self.get_final_taint_status(taint_srcs);
            if final_taint_status == TaintStatus::Concrete {
                final_taint_status = ite_cond_taint_status;
            }
            let sets_pc = taint_sink.entity_type == TaintEntityType::Reg
                && taint_sink.reg_offset == self.arch_pc_reg_vex_offset() as i64;
            if final_taint_status == TaintStatus::DependsOnReadFromSymbolicAddr {
                if self.handle_symbolic_addrs {
                    is_stmt_symbolic = true;
                    vex_stmt_details.has_read_from_symbolic_addr = true;
                } else {
                    self.stop(StopReason::STOP_SYMBOLIC_READ_ADDR, false);
                    return;
                }
            } else if final_taint_status != TaintStatus::Concrete {
                if sets_pc {
                    self.stop(StopReason::STOP_SYMBOLIC_PC, false);
                    return;
                }

                // Mark instruction as needing symbolic execution
                is_stmt_symbolic = true;
                // Mark sink as symbolic
                if taint_sink.entity_type == TaintEntityType::Reg {
                    self.mark_register_symbolic(taint_sink.reg_offset, taint_sink.value_size);
                } else {
                    self.mark_temp_symbolic(taint_sink.tmp_id);
                }
            } else if taint_sink.entity_type == TaintEntityType::Reg && !sets_pc {
                // Mark register as concrete since none of it's dependencies are symbolic.
                self.mark_register_concrete(taint_sink.reg_offset, taint_sink.value_size);
            }
        }
        if ite_cond_taint_status != TaintStatus::Concrete {
            is_stmt_symbolic = true;
        }
        if sets_vex_cc_reg {
            let block = &mut self.curr_block_details;
            if block.marks_vex_cc_reg_symbolic {
                // Some previous statement sets a VEX CC register to symbolic. Add this statement to list of
                // statements that need to be re-executed
                block.symbolic_stmts.push(vex_stmt_details);
            } else if !is_stmt_symbolic {
                // This statement sets a VEX CC register but is not symbolic. Save its details in case needed later.
                block.vex_cc_reg_setter_details.push(vex_stmt_details);
            } else {
                // This is the first state that sets a VEX CC register to a symbolic value. Mark previous statements
                // that touch a VEX CC register as symbolic for correct re-execution
                block.marks_vex_cc_reg_symbolic = true;
                for stmt_detail in std::mem::take(&mut block.vex_cc_reg_setter_details) {
                    // Insert in front of the first later statement, or at the end when there is none
                    let position = block
                        .symbolic_stmts
                        .iter()
                        .position(|sym_stmt| stmt_detail.stmt_idx < sym_stmt.stmt_idx)
                        .unwrap_or(block.symbolic_stmts.len());
                    block.symbolic_stmts.insert(position, stmt_detail);
                }
                block.symbolic_stmts.push(vex_stmt_details);
            }
        } else if is_stmt_symbolic {
            if vex_stmt_taint_entry.is_exit {
                if self.handle_symbolic_conditions {
                    self.curr_block_details.has_symbolic_exit = true;
                } else {
                    self.stop(StopReason::STOP_SYMBOLIC_BLOCK_EXIT_CONDITION, false);
                    return;
                }
            }
            if vex_stmt_details.has_symbolic_memory_dep {
                for mem_value in &self.block_mem_reads_map[&taint_sink.stmt_idx].memory_values {
                    if mem_value.is_value_symbolic {
                        self.block_symbolic_mem_deps.insert(mem_value.address);
                    }
                }
            }
            if taint_sink.entity_type == TaintEntityType::Reg
                || taint_sink.entity_type == TaintEntityType::Mem
                || vex_stmt_taint_entry.is_exit
            {
                self.curr_block_details
                    .symbolic_stmts
                    .push(vex_stmt_details);
            }
        }
    }

    fn compute_vex_stmt_details(&self, vex_stmt_taint_entry: &VexStmtTaintEntry) -> VexStmtDetails {
        let mut stmt_details = VexStmtDetails {
            instr_addr: vex_stmt_taint_entry.sink.instr_addr,
            stmt_idx: vex_stmt_taint_entry.sink.stmt_idx,
            ..VexStmtDetails::default()
        };
        if vex_stmt_taint_entry.has_memory_read {
            let is_mem_read_symbolic =
                self.block_mem_reads_map[&stmt_details.stmt_idx].is_mem_read_symbolic;
            stmt_details.has_concrete_memory_dep = !is_mem_read_symbolic;
            stmt_details.has_symbolic_memory_dep = is_mem_read_symbolic;
        }
        stmt_details
    }

    pub fn start_propagating_taint(&mut self) {
        let block_address = self.curr_block_details.block_addr;
        let block_size = self.curr_block_details.block_size as i32;
        self.curr_block_details.block_trace_ind = self.executed_blocks_count;
        if self.is_symbolic_tracking_disabled() {
            // We're not checking symbolic registers so no need to propagate taints
            return;
        }
        if self.arch == UC_ARCH_ARM && !self.block_taint_cache.contains_key(&block_address) {
            // Block was not lifted and processed before. So it could end in syscall
            if !self.lift_curr_block() {
                // Failed to lift block to VEX. We don't execute the block because it could end in a syscall.
                self.stop(StopReason::STOP_VEX_LIFT_FAILED, false);
                return;
            }
            // SAFETY: this is the block that libVEX lifted last
            if unsafe { (*(*self.vex_lift_result).irsb).jumpkind } == JumpKind::SysSyscall as u32 {
                // This block invokes a syscall. For now, such blocks are handled by VEX engine.
                self.stop(StopReason::STOP_SYSCALL_ARM, false);
                return;
            }
        }
        if self.arch == UC_ARCH_X86 && self.is_cpuid_in_block(block_address, block_size) {
            // Check if emulation was stopped; could be if VEX lift failed
            if !self.stopped {
                self.stop(StopReason::STOP_X86_CPUID, false);
            }
            return;
        }
        self.block_symbolic_temps.clear();
        if !self.symbolic_registers.is_empty() {
            if !self.block_taint_cache.contains_key(&block_address) {
                // Compute and cache taint sink-source relations for this block since there are symbolic registers.
                if self.vex_lift_result.is_null() && !self.lift_curr_block() {
                    // There are symbolic registers but VEX lift failed so we can't propagate taint
                    self.stop(StopReason::STOP_VEX_LIFT_FAILED, false);
                    return;
                }
                // SAFETY: this is the block that libVEX lifted last
                unsafe { self.process_vex_block((*self.vex_lift_result).irsb, block_address) };
            }
            self.propagate_taints();
        }
    }

    fn continue_propagating_taint(&mut self) {
        if self.is_symbolic_tracking_disabled() {
            // We're not checking symbolic registers so no need to propagate taints
            return;
        }
        if self.curr_block_details.vex_lift_failed {
            if !self.symbolic_registers.is_empty() || !self.block_symbolic_registers.is_empty() {
                // There are symbolic registers but VEX lift failed so we can't propagate taint
                self.stop(StopReason::STOP_VEX_LIFT_FAILED, false);
            }
        } else {
            self.propagate_taints();
        }
    }

    /// Save values of concrete memory reads performed by an instruction and it's dependencies
    fn save_concrete_memory_deps(&mut self, vex_stmt_det: &mut VexStmtDetails) {
        if vex_stmt_det.has_concrete_memory_dep
            || (vex_stmt_det.has_symbolic_memory_dep && !vex_stmt_det.has_read_from_symbolic_addr)
        {
            vex_stmt_det.memory_values = self.save_mem_values(vex_stmt_det.stmt_idx);
        }
        for dep_stmt in vex_stmt_det.stmt_deps.iter_mut() {
            self.save_concrete_memory_deps(dep_stmt);
        }
    }

    /// Save memory values of concrete deps of a statement, and return what the statement read.
    fn save_mem_values(&mut self, stmt_idx: i64) -> Vec<MemoryValue> {
        let mut memory_values = std::mem::take(
            &mut self
                .block_mem_reads_map
                .get_mut(&stmt_idx)
                .expect("a statement that read memory has a read result")
                .memory_values,
        );
        for mem_value in &mut memory_values {
            if !mem_value.is_value_symbolic && !mem_value.is_value_set {
                let mut value = [0u8];
                if self.mem_read(mem_value.address, &mut value) == UC_ERR_OK {
                    mem_value.value = value[0];
                    mem_value.is_value_set = true;
                }
            }
        }
        let saved_values = memory_values.clone();
        self.block_mem_reads_map
            .get_mut(&stmt_idx)
            .expect("the read result is still there")
            .memory_values = memory_values;
        saved_values
    }

    fn is_block_next_target_symbolic(&self) -> bool {
        let block_taint_entry = self.curr_block_taint_entry();
        self.get_final_taint_status(&block_taint_entry.block_next_entities) != TaintStatus::Concrete
    }

    pub fn set_curr_block_details(&mut self, block_address: Address, block_size: i32) {
        self.curr_block_details.block_addr = self.to_angr_block_address(block_address);
        self.curr_block_details.block_size = block_size as i64 as u64;
    }

    pub fn get_instruction_pointer(&self) -> Address {
        self.arch_pc_reg().map_or(0, |reg| self.reg_read_u64(reg))
    }

    pub fn get_stack_pointer(&self) -> Address {
        self.arch_sp_reg().map_or(0, |reg| self.reg_read_u64(reg))
    }

    /// Set the concrete bytes that reads of `fd` return from `read_pos` on, and the taint of each.
    ///
    /// # Safety
    ///
    /// `bytes` and `taints` have to point to `len` bytes each that outlive the state.
    pub unsafe fn fd_init_bytes(
        &mut self,
        fd: u64,
        bytes: *const u8,
        taints: *const u8,
        len: u64,
        read_pos: u64,
    ) {
        self.fd_details.entry(fd).or_insert(FdData {
            bytes,
            taints,
            curr_pos: read_pos,
            len,
        });
    }

    /// Read up to `count` bytes of a file descriptor that has bytes. Returns the bytes and the taint of each.
    fn fd_read(&mut self, fd: u64, count: u64) -> (Vec<u8>, Vec<u8>) {
        let fd_det = self.fd_details.get_mut(&fd).expect("the fd has bytes");
        if fd_det.curr_pos >= fd_det.len {
            // No more bytes to read
            return (Vec::new(), Vec::new());
        }
        // Truncate count of bytes to read if request exceeds number left in the "stream"
        let actual_count = count.min(fd_det.len - fd_det.curr_pos) as usize;
        // SAFETY: the bytes and the taints of the fd are len bytes each, and the range we read is within those
        let (bytes, taints) = unsafe {
            (
                std::slice::from_raw_parts(
                    fd_det.bytes.add(fd_det.curr_pos as usize),
                    actual_count,
                ),
                std::slice::from_raw_parts(
                    fd_det.taints.add(fd_det.curr_pos as usize),
                    actual_count,
                ),
            )
        };
        fd_det.curr_pos += actual_count as u64;
        (bytes.to_vec(), taints.to_vec())
    }

    /// Set random syscall data for replaying
    pub fn init_random_bytes(&mut self, values: &[u64], sizes: &[u64]) {
        self.random_bytes.extend(
            values
                .iter()
                .zip(sizes)
                .map(|(value, size)| (*value as i32, *size as i32)),
        );
    }

    /// Save the registers that hold the arguments of a syscall, where those are concrete.
    fn concrete_syscall_args(&self, arg_reg_offsets: &[u64]) -> OrderedSet<RegisterValue> {
        arg_reg_offsets
            .iter()
            .filter(|offset| !self.is_symbolic_register(**offset as i64, 4))
            .map(|offset| RegisterValue {
                offset: *offset,
                size: 4,
                value: self.get_register_value(*offset, false),
            })
            .collect()
    }

    /// Save a block with an instruction to track that a syscall needs to be re-executed. The instruction data is used
    /// only to work with existing mechanism to return data to python.
    fn save_block_for_syscall(&mut self, block_addr: Address, arg_reg_offsets: &[u64]) {
        // Save all non-symbolic register arguments needed for syscall.
        let stmt_for_syscall = VexStmtDetails {
            reg_deps: self.concrete_syscall_args(arg_reg_offsets),
            ..VexStmtDetails::default()
        };
        self.blocks_with_symbolic_stmts.push(BlockDetails {
            block_addr,
            block_size: 0,
            block_trace_ind: self.executed_blocks_count,
            has_symbolic_exit: false,
            symbolic_stmts: vec![stmt_for_syscall],
            ..BlockDetails::default()
        });
    }

    // CGC syscall handlers

    fn perform_cgc_random(&mut self) {
        let buf = self.reg_read_u32(UC_X86_REG_EBX);
        let count = self.reg_read_u32(UC_X86_REG_ECX);
        let rnd_bytes = self.reg_read_u32(UC_X86_REG_EDX);

        if count == 0 {
            if rnd_bytes != 0 {
                self.handle_write(rnd_bytes as u64, 4, true, false);
                if self.stopped {
                    return;
                }
                self.mem_write(rnd_bytes as u64, &count.to_ne_bytes());
            }
            self.reg_write(UC_X86_REG_EAX, count as u64);
            self.interrupt_handled = true;
            self.syscall_count += 1;
            return;
        }

        let mut number_of_items_to_process = 0;
        let mut actual_count: u64 = 0;
        for (_, size) in &self.random_bytes {
            if actual_count == count as u64 {
                break;
            }
            actual_count = actual_count.wrapping_add(*size as i64 as u64);
            number_of_items_to_process += 1;
        }
        assert!(actual_count == count as u64);
        let mut rand_bytes = Vec::with_capacity(actual_count as usize);
        for (value, size) in self.random_bytes.drain(..number_of_items_to_process) {
            // NOTE: a value is stored as 4 bytes, with its size behind it. One of more than 4 bytes is filled up with
            // the bytes of its size, as it is in the original C++ implementation.
            let mut stored = [0u8; 8];
            stored[..4].copy_from_slice(&value.to_ne_bytes());
            stored[4..].copy_from_slice(&size.to_ne_bytes());
            rand_bytes.extend(stored[..size as usize].iter().rev());
        }
        self.handle_write(buf as u64, actual_count as i32, true, true);
        if self.stopped {
            return;
        }
        self.mem_write(buf as u64, &rand_bytes);
        if rnd_bytes != 0 {
            self.handle_write(rnd_bytes as u64, 4, true, false);
            if self.stopped {
                return;
            }
            self.mem_write(rnd_bytes as u64, &actual_count.to_ne_bytes()[..4]);
        }
        self.reg_write(UC_X86_REG_EAX, 0);
        self.step(self.cgc_random_bbl, 0, false);
        self.commit();
        if actual_count > 0 {
            // The arguments: ebx and ecx
            self.save_block_for_syscall(self.cgc_random_bbl, &[20, 12]);
        }
        self.interrupt_handled = true;
        self.syscall_count += 1;
    }

    fn perform_cgc_receive(&mut self) {
        let mut fd = self.reg_read_u32(UC_X86_REG_EBX);
        if fd > 2 {
            // Ignore any fds > 2
            self.interrupt_handled = true;
            return;
        }

        if fd == 1 {
            // Python land maps 1 to 0 so do the same here for receives run on stdout.
            fd = 0;
        }

        if !self.fd_details.contains_key(&(fd as u64)) {
            // fd stream has not been initialized in native interface. Can't perform receive.
            return;
        }

        let buf = self.reg_read_u32(UC_X86_REG_ECX);
        let mut count = self.reg_read_u32(UC_X86_REG_EDX);
        let rx_bytes = self.reg_read_u32(UC_X86_REG_ESI);
        if count == 0 {
            // Requested to read 0 bytes. Set *rx_bytes and syscall return value to 0
            if rx_bytes != 0 {
                self.handle_write(rx_bytes as u64, 4, true, false);
                if self.stopped {
                    return;
                }
                self.mem_write(rx_bytes as u64, &count.to_ne_bytes());
            }
            self.reg_write(UC_X86_REG_EAX, count as u64);
            self.interrupt_handled = true;
            self.syscall_count += 1;
            return;
        }

        if self.cgc_receive_max_size != 0 && count as u64 > self.cgc_receive_max_size {
            count = self.cgc_receive_max_size as u32;
        }

        // Perform read
        let (tmp_buf, tmp_taint_buf) = self.fd_read(fd as u64, count as u64);
        let actual_count = tmp_buf.len() as u64;
        if self.stopped {
            // Possibly stopped when writing bytes read to memory. Treat as syscall failure.
            return;
        }
        if actual_count > 0 {
            // Update taint status. The taint status update tries to minimize updates by updating status of contiguous
            // chunk of bytes with same taint
            let mut curr_taint_status = tmp_taint_buf[0];
            let mut start_offset: u64 = 0;
            let mut slice_size: u64 = 1;
            for (i, taint) in tmp_taint_buf.iter().enumerate() {
                if *taint == Taint::None as u8 {
                    // Track address of concrete write by syscall for finding write-write conflicts with other
                    // concrete writes
                    self.syscall_concrete_writes
                        .insert(buf.wrapping_add(i as u32) as u64);
                }
            }
            // NOTE: a chunk behind the first one is counted without its first byte, as it is in the C++
            // implementation, so that the taint of its last byte is not updated.
            for curr_offset in 1..actual_count {
                if tmp_taint_buf[curr_offset as usize] != curr_taint_status {
                    // Taint status of next byte differs. Update all previous ones
                    self.handle_write(
                        buf as u64 + start_offset,
                        slice_size as i32,
                        true,
                        curr_taint_status == TAINT_SYMBOLIC,
                    );
                    if self.stopped {
                        return;
                    }
                    start_offset = curr_offset;
                    curr_taint_status = tmp_taint_buf[curr_offset as usize];
                    slice_size = 0;
                } else {
                    slice_size += 1;
                }
            }
            if start_offset != actual_count {
                // Taint status of some more bytes need to be updated
                self.handle_write(
                    buf as u64 + start_offset,
                    slice_size as i32,
                    true,
                    curr_taint_status == TAINT_SYMBOLIC,
                );
                if self.stopped {
                    return;
                }
            }
            self.mem_write(buf as u64, &tmp_buf);
        }
        if rx_bytes != 0 {
            self.handle_write(rx_bytes as u64, 4, true, false);
            if self.stopped {
                return;
            }
            self.mem_write(rx_bytes as u64, &actual_count.to_ne_bytes()[..4]);
        }
        self.reg_write(UC_X86_REG_EAX, 0);
        self.step(self.cgc_receive_bbl, 0, false);
        self.commit();
        if actual_count > 0 {
            // The arguments: ebx, ecx and edx
            self.save_block_for_syscall(self.cgc_receive_bbl, &[20, 12, 16]);
        }
        self.interrupt_handled = true;
        self.syscall_count += 1;
    }

    fn perform_cgc_transmit(&mut self) {
        let fd = self.reg_read_u32(UC_X86_REG_EBX);
        if fd < 3 {
            // Process transmits to fd 0, 1 or 2 only.
            let buf = self.reg_read_u32(UC_X86_REG_ECX);
            let count = self.reg_read_u32(UC_X86_REG_EDX);
            let tx_bytes = self.reg_read_u32(UC_X86_REG_ESI);

            // ensure that the memory we're sending is not tainted
            // TODO: Can transmit also work with symbolic bytes?
            let mut dup_buf = vec![0u8; count as usize];

            let err = self.mem_read(buf as u64, &mut dup_buf);
            if err == UC_ERR_READ_UNMAPPED {
                self.call_mem_callback(UC_MEM_READ_UNMAPPED, buf as u64, count as i32, 0);
                if self.mem_read(buf as u64, &mut dup_buf) != UC_ERR_OK {
                    return;
                }
            } else if err != UC_ERR_OK {
                // Read failed due to some other error. Abort.
                return;
            }

            if !self.handle_symbolic_syscalls
                && self.find_tainted(buf as u64, count as i32).is_some()
            {
                return;
            }

            self.step(self.cgc_transmit_bbl, 0, false);
            self.commit();
            if self.stopped {
                return;
            }

            if tx_bytes != 0 {
                self.handle_write(tx_bytes as u64, 4, true, false);
                if self.stopped {
                    return;
                }
                self.mem_write(tx_bytes as u64, &count.to_ne_bytes());
            }

            self.transmit_records
                .push(TransmitRecord { fd, data: dup_buf });
            self.reg_write(UC_X86_REG_EAX, 0);
            for eax_offset in 8..12 {
                self.symbolic_registers.remove(&eax_offset);
            }
            self.syscall_count += 1;
        }
        self.interrupt_handled = true;
    }

    // Inline functions

    fn is_valid_dependency_register(&self, reg_offset: VexRegOffset) -> bool {
        !self.artificial_vex_registers.contains(&reg_offset)
            && !self.blacklisted_registers.contains(&reg_offset)
    }

    fn is_blacklisted_register(&self, reg_offset: VexRegOffset) -> bool {
        self.blacklisted_registers.contains(&reg_offset)
    }

    fn arch_pc_reg_vex_offset(&self) -> u32 {
        match self.arch {
            UC_ARCH_X86 if self.unicorn_mode == UC_MODE_64 => OFFSET_AMD64_RIP,
            UC_ARCH_X86 => OFFSET_X86_EIP,
            UC_ARCH_ARM => OFFSET_ARM_R15T,
            UC_ARCH_ARM64 => OFFSET_ARM64_PC,
            UC_ARCH_MIPS if self.unicorn_mode == UC_MODE_64 => OFFSET_MIPS64_PC,
            UC_ARCH_MIPS => OFFSET_MIPS32_PC,
            _ => u32::MAX,
        }
    }

    fn arch_pc_reg(&self) -> Option<c_int> {
        match self.arch {
            UC_ARCH_X86 if self.unicorn_mode == UC_MODE_64 => Some(UC_X86_REG_RIP),
            UC_ARCH_X86 => Some(UC_X86_REG_EIP),
            UC_ARCH_ARM => Some(UC_ARM_REG_PC),
            UC_ARCH_ARM64 => Some(UC_ARM64_REG_PC),
            UC_ARCH_MIPS => Some(UC_MIPS_REG_PC),
            _ => None,
        }
    }

    fn arch_sp_reg(&self) -> Option<c_int> {
        match self.arch {
            UC_ARCH_X86 if self.unicorn_mode == UC_MODE_64 => Some(UC_X86_REG_RSP),
            UC_ARCH_X86 => Some(UC_X86_REG_ESP),
            UC_ARCH_ARM => Some(UC_ARM_REG_SP),
            UC_ARCH_ARM64 => Some(UC_ARM64_REG_SP),
            UC_ARCH_MIPS => Some(UC_MIPS_REG_SP),
            _ => None,
        }
    }

    fn is_thumb_mode(&self) -> bool {
        // unicorn engine mode doesn't reflect the current execution mode correctly and so we check T bit in the CPSR
        // register to determine if we are executing in ARM or THUMB mode.
        (self.reg_read_u32(UC_ARM_REG_CPSR) & 32) != 0
    }

    fn to_angr_block_address(&self, block_address: Address) -> Address {
        // angr sets the least significant bit of the address of a THUMB block but unicorn does not
        if self.arch == UC_ARCH_ARM && self.is_thumb_mode() {
            block_address | 1
        } else {
            block_address
        }
    }

    pub fn mask_address(&self, address: Address) -> Address {
        address & self.address_mask
    }

    /*
     * Feasibility checks for unicorn
     */

    pub fn is_symbolic_tracking_disabled(&self) -> bool {
        self.vex_guest == VEX_ARCH_INVALID
    }
}

impl Drop for State {
    fn drop(&mut self) {
        // SAFETY: saved_regs is the context that we allocated
        unsafe { (self.api.free)(self.saved_regs) };
    }
}

/// `taint_engine_next_stmt_idx` when taint has been propagated through all the statements of the block
const NO_STMT_LEFT: i64 = i64::MAX;

/// Record what a statement has turned out to do, and start over for the next one.
fn record_stmt(
    block_taint_entry: &mut BlockTaintEntry,
    stmt_idx: i64,
    stmt_taint_entry: &mut VexStmtTaintEntry,
) {
    block_taint_entry
        .block_stmts_taint_data
        .entry(stmt_idx)
        .or_insert_with(|| stmt_taint_entry.clone());
    stmt_taint_entry.reset();
}

fn add_sources_of_expr(stmt_taint_entry: &mut VexStmtTaintEntry, result: ProcessedVexExpr) {
    stmt_taint_entry.sources.extend(result.taint_sources);
    stmt_taint_entry
        .ite_cond_entity_list
        .extend(result.ite_cond_entities);
    if result.mem_read_size != 0 {
        stmt_taint_entry.mem_read_size += result.mem_read_size;
        stmt_taint_entry.has_memory_read = true;
    }
}

/// libVEX's `sizeofIRType`: the size of a value of a type in bytes. 0 for the types that have no size in bytes, where
/// libVEX panics.
fn sizeof_ir_type(ty: u32) -> i32 {
    if ty == ITY_I1 {
        0
    } else {
        (vex_ffi::type_size_bits(ty) / 8) as i32
    }
}

/// libVEX's `typeOfIRExpr`.
///
/// # Safety
///
/// `expr` and `tyenv` have to be an expression and the type environment of a live block.
unsafe fn type_of_ir_expr(tyenv: *const IRTypeEnv, expr: *const IRExpr) -> u32 {
    // SAFETY: the expression is live, its tag says which member of the union is in use, and what it points to is as
    // live as it is
    unsafe {
        let expr = &*expr;
        match expr.tag {
            IEX_LOAD => expr.iex.load.ty,
            IEX_GET => expr.iex.get.ty,
            IEX_GETI => (*expr.iex.geti.descr).elem_ty,
            IEX_RDTMP => (*tyenv).lookup(expr.iex.rdtmp.tmp),
            IEX_CONST => match (*expr.iex.con.con).tag {
                ICO_U1 => ITY_I1,
                ICO_U8 => ITY_I8,
                ICO_U16 => ITY_I16,
                ICO_U32 => ITY_I32,
                ICO_U64 => ITY_I64,
                ICO_U128 => ITY_I128,
                ICO_F32 | ICO_F32I => ITY_F32,
                ICO_F64 | ICO_F64I => ITY_F64,
                ICO_V128 => ITY_V128,
                ICO_V256 => ITY_V256,
                ICO_V512 => ITY_V512,
                _ => ITY_INVALID,
            },
            IEX_QOP => vex_ffi::op_result_type((*expr.iex.qop.details).op),
            IEX_TRIOP => vex_ffi::op_result_type((*expr.iex.triop.details).op),
            IEX_BINOP => vex_ffi::op_result_type(expr.iex.binop.op),
            IEX_UNOP => vex_ffi::op_result_type(expr.iex.unop.op),
            IEX_CCALL => expr.iex.ccall.retty,
            IEX_ITE => type_of_ir_expr(tyenv, expr.iex.ite.iftrue),
            IEX_VECRET => ITY_V128,
            IEX_GSPTR => ITY_I64,
            _ => ITY_INVALID,
        }
    }
}

/// The size of the result of an expression in bytes, with 0 for a single bit.
///
/// # Safety
///
/// As `type_of_ir_expr`.
unsafe fn get_vex_expr_result_size(expr: *const IRExpr, tyenv: *const IRTypeEnv) -> i32 {
    // SAFETY: as the caller guarantees
    sizeof_ir_type(unsafe { type_of_ir_expr(tyenv, expr) })
}

// Hooks. These prototypes may be found in <unicorn/unicorn.h> by searching for "Callback".

/// Run a hook on the state that unicorn passes to it. Hooks run underneath frames of C code that no panic may cross:
/// when one panics, emulation stops, and `start` reports what went wrong once unicorn has returned.
///
/// # Safety
///
/// `user_data` has to be the state that the hook was added for, with nothing else using it.
unsafe fn run_hook<R>(user_data: *mut c_void, default: R, hook: impl FnOnce(&mut State) -> R) -> R {
    let state: *mut State = user_data.cast();
    // SAFETY: the state outlives its hooks, as does what it shares with its owner. Nothing holds a reference to the
    // state while unicorn runs.
    let (shared, api, uc) = unsafe { (&*(*state).shared, (*state).api, (*state).uc) };
    if shared.has_panicked() {
        return default;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as above
        let state = unsafe { &mut *state };
        let result = hook(state);
        state.release_vex_lock();
        result
    }));
    match result {
        Ok(result) => result,
        Err(payload) => {
            shared.set_panic(payload);
            // SAFETY: uc is the engine that called the hook, and the hook no longer uses the state
            unsafe {
                (*state).release_vex_lock();
                (api.emu_stop)(uc);
            }
            default
        }
    }
}

unsafe extern "C" fn hook_mem_read(
    _uc: *mut UcEngine,
    _mem_type: c_int,
    address: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    // SAFETY: unicorn passes the state that the hook was added for
    unsafe {
        run_hook(user_data, (), |state| {
            state.propagate_taint_of_mem_read_instr_and_continue(address, size)
        })
    }
}

/*
 * the goal of hooking memory write is to determine the exact
 * positions of dirty bytes to writing chaneges back to angr
 * state. However if the hook is hit before mapping requested
 * page (as writable), we cannot find the bitmap for this page.
 * In this case, just mark all the position as clean (before
 * this access).
 */
unsafe extern "C" fn hook_mem_write(
    _uc: *mut UcEngine,
    _mem_type: c_int,
    address: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    // SAFETY: unicorn passes the state that the hook was added for
    unsafe {
        run_hook(user_data, (), |state| {
            let cur_end = state.cur_address.wrapping_add(state.cur_size as i64 as u64);
            let write_end = address.wrapping_add(size as i64 as u64);
            if state.ignore_next_selfmod {
                // ...the self-modification gets repeated for internal qemu reasons
                state.ignore_next_selfmod = false;
            } else if (address >= state.cur_address && address < cur_end)
                || (state.cur_address >= address && state.cur_address < write_end)
            {
                // CODE IS SELF-MODIFYING: qemu will restart this basic block at this address.
                // discard the next block hook
                state.ignore_next_block = true;
            }

            state.handle_write(address, size, false, false);
        })
    }
}

unsafe extern "C" fn hook_block(
    _uc: *mut UcEngine,
    address: u64,
    size: u32,
    user_data: *mut c_void,
) {
    // SAFETY: unicorn passes the state that the hook was added for
    unsafe {
        run_hook(user_data, (), |state| {
            if state.ignore_next_block {
                state.ignore_next_block = false;
                state.ignore_next_selfmod = true;
                return;
            }
            state.commit();
            state.set_curr_block_details(address, size as i32);
            let hooked = state.step(address, size as i32, true);

            if !hooked && !state.stopped {
                state.start_propagating_taint();
            }
        })
    }
}

unsafe extern "C" fn hook_intr(_uc: *mut UcEngine, intno: u32, user_data: *mut c_void) {
    // SAFETY: unicorn passes the state that the hook was added for
    unsafe {
        run_hook(user_data, (), |state| {
            state.interrupt_handled = false;

            if state.simos == SimOS::Cgc {
                assert!(state.arch == UC_ARCH_X86);
                assert!(state.unicorn_mode == UC_MODE_32);

                if intno == 0x80 {
                    // eax,ecx,edx,ebx,esi
                    if !state.handle_symbolic_syscalls
                        && state
                            .symbolic_registers
                            .iter()
                            .any(|sr| (8..=23).contains(sr) || (32..=35).contains(sr))
                    {
                        return;
                    }

                    let sysno = state.reg_read_u32(UC_X86_REG_EAX);
                    if sysno == state.cgc_transmit_sysno && state.cgc_transmit_bbl != 0 {
                        state.perform_cgc_transmit();
                    } else if sysno == state.cgc_receive_sysno && state.cgc_receive_bbl != 0 {
                        state.perform_cgc_receive();
                    } else if sysno == state.cgc_random_sysno && state.cgc_random_bbl != 0 {
                        state.perform_cgc_random();
                    }
                }
            }
        })
    }
}

unsafe extern "C" fn hook_mem_prot(
    _uc: *mut UcEngine,
    _mem_type: c_int,
    _address: u64,
    _size: c_int,
    _value: i64,
    user_data: *mut c_void,
) -> bool {
    // SAFETY: unicorn passes the state that the hook was added for
    unsafe {
        run_hook(user_data, false, |state| {
            state.stop(StopReason::STOP_SEGFAULT, false);
            false
        })
    }
}
