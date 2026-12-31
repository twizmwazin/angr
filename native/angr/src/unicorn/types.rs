//! The data that the native unicorn support keeps about blocks, VEX statements and taint.

use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};

use indexmap::IndexSet;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};

/// Maximum size of a qemu/unicorn basic block. See `State::step` for why this is necessary.
pub const MAX_BB_SIZE: u32 = 800;

/// The size of the longest register in archinfo's uc_regs for all architectures. 64 bytes covers the AVX-512 ZMM
/// registers.
pub const MAX_REGISTER_BYTE_SIZE: usize = 64;

pub const ANGR_PAGE_SIZE: u64 = 0x1000;

/// A page's taint maps are packed bitmaps: one bit per page byte, so a page needs `ANGR_PAGE_SIZE / 8` bytes.
pub const ANGR_PAGE_BITMAP_SIZE: usize = ANGR_PAGE_SIZE as usize / 8;

pub type Address = u64;
pub type VexRegOffset = i64;
pub type VexTmpId = i64;

/// A set that is iterated in the order of insertion, so that everything computed from one is deterministic.
pub type OrderedSet<T> = IndexSet<T, FxBuildHasher>;

/// `VexArch_INVALID`: no guest architecture, which is how disabled symbolic register tracking is represented.
pub const VEX_ARCH_INVALID: u32 = 0x400;

/// `VexRegUpdUnwindregsAtMemAccess`
pub const VEX_REG_UPD_UNWINDREGS_AT_MEM_ACCESS: u32 = 0x702;

// Offsets of the program counter in the guest state of VEX, from <libvex_guest_offsets.h>
pub const OFFSET_X86_EIP: u32 = 0x44;
pub const OFFSET_AMD64_RIP: u32 = 0xb8;
pub const OFFSET_ARM_R15T: u32 = 0x44;
pub const OFFSET_ARM64_PC: u32 = 0x110;
pub const OFFSET_MIPS32_PC: u32 = 0x88;
pub const OFFSET_MIPS64_PC: u32 = 0x110;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum SimOS {
    Cgc = 0,
    Linux = 1,
    Other = 2,
}

impl SimOS {
    pub const ALL: [(&str, SimOS); 3] = [
        ("SIMOS_CGC", SimOS::Cgc),
        ("SIMOS_LINUX", SimOS::Linux),
        ("SIMOS_OTHER", SimOS::Other),
    ];
}

/// The taint of a byte. `SYMBOLIC` is 1 to match the taint values angr passes in for file descriptor bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Taint {
    None = 0,
    Symbolic = 1,
    Dirty = 2,
}

pub const TAINT_SYMBOLIC: u8 = Taint::Symbolic as u8;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum TaintEntityType {
    Reg = 0,
    Tmp = 1,
    Mem = 2,
    None = 3,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TaintStatus {
    Concrete,
    DependsOnReadFromSymbolicAddr,
    Symbolic,
}

/// Something that taint flows out of or into: a register, a VEX temp or memory.
#[derive(Clone, Debug)]
pub struct TaintEntity {
    pub entity_type: TaintEntityType,
    // The actual entity data. Only one of them is valid at a time depending on entity_type.
    /// VEX Register ID
    pub reg_offset: VexRegOffset,
    /// VEX temp ID
    pub tmp_id: VexTmpId,
    /// List of registers and VEX temps. Used in case of memory references.
    pub mem_ref_entity_list: Vec<TaintEntity>,
    /// Instruction in which the entity is used. Used for taint sinks; ignored for taint sources.
    pub instr_addr: Address,
    /// Index of VEX statement that last modified this entity.
    pub stmt_idx: i64,
    /// Index of statement where entity is used. Valid only for memory reads to find info of value read. Ignored in
    /// other cases.
    pub sink_stmt_idx: i64,
    pub value_size: i64,
}

impl TaintEntity {
    pub fn new(entity_type: TaintEntityType) -> Self {
        TaintEntity {
            entity_type,
            reg_offset: -1,
            tmp_id: -1,
            mem_ref_entity_list: Vec::new(),
            instr_addr: 0,
            stmt_idx: -1,
            sink_stmt_idx: -1,
            value_size: -1,
        }
    }

    /// Forget everything but the type of the entity.
    pub fn reset(&mut self) {
        *self = TaintEntity::new(self.entity_type);
    }
}

// Entities are the same when they name the same register, temp or memory reference, wherever they are used.
impl PartialEq for TaintEntity {
    fn eq(&self, other: &Self) -> bool {
        if self.entity_type != other.entity_type {
            return false;
        }
        match self.entity_type {
            TaintEntityType::Reg => self.reg_offset == other.reg_offset,
            TaintEntityType::Tmp => self.tmp_id == other.tmp_id,
            TaintEntityType::Mem | TaintEntityType::None => {
                self.mem_ref_entity_list == other.mem_ref_entity_list
            }
        }
    }
}

impl Eq for TaintEntity {}

impl Hash for TaintEntity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.entity_type.hash(state);
        match self.entity_type {
            TaintEntityType::Reg => self.reg_offset.hash(state),
            TaintEntityType::Tmp => self.tmp_id.hash(state),
            TaintEntityType::Mem => self.mem_ref_entity_list.hash(state),
            TaintEntityType::None => {}
        }
    }
}

/// A byte of memory that a VEX statement read.
#[pyclass(module = "angr.rustylib.unicorn", frozen, get_all)]
#[derive(Clone, Copy, Default, Debug)]
pub struct MemoryValue {
    pub address: u64,
    pub value: u8,
    pub is_value_set: bool,
    pub is_value_symbolic: bool,
}

#[derive(Clone, Default, Debug)]
pub struct MemReadResult {
    pub first_byte_addr: Address,
    pub memory_values: Vec<MemoryValue>,
    pub is_mem_read_symbolic: bool,
    pub read_size: u32,
}

/// The concrete value of a register at the start of a block.
#[pyclass(module = "angr.rustylib.unicorn", frozen)]
#[derive(Clone, Copy, Debug)]
pub struct RegisterValue {
    #[pyo3(get)]
    pub offset: u64,
    pub value: [u8; MAX_REGISTER_BYTE_SIZE],
    #[pyo3(get)]
    pub size: i64,
}

#[pymethods]
impl RegisterValue {
    /// The MAX_REGISTER_BYTE_SIZE bytes of the register's storage, of which the first ``size`` are in use.
    #[getter]
    fn value<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.value)
    }
}

impl Default for RegisterValue {
    fn default() -> Self {
        RegisterValue {
            offset: 0,
            value: [0; MAX_REGISTER_BYTE_SIZE],
            size: -1,
        }
    }
}

impl PartialEq for RegisterValue {
    fn eq(&self, other: &Self) -> bool {
        self.offset == other.offset && self.value == other.value
    }
}

impl Eq for RegisterValue {}

impl Hash for RegisterValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.offset.hash(state);
    }
}

/// A VEX statement that has to be executed again symbolically, or that such a statement depends on.
#[derive(Clone, Debug)]
pub struct VexStmtDetails {
    pub instr_addr: Address,
    pub stmt_idx: i64,
    pub mem_write_addr: i64,
    pub mem_write_size: i64,
    pub has_concrete_memory_dep: bool,
    pub has_symbolic_memory_dep: bool,
    pub has_read_from_symbolic_addr: bool,
    pub has_memory_write: bool,
    /// The bytes that the statement read from memory, as saved when its block was committed. Empty until then, and
    /// for statements that read from a symbolic address.
    pub memory_values: Vec<MemoryValue>,
    pub symbolic_mem_deps: FxHashSet<Address>,
    pub stmt_deps: StmtSet,
    pub reg_deps: OrderedSet<RegisterValue>,
}

impl Default for VexStmtDetails {
    fn default() -> Self {
        VexStmtDetails {
            instr_addr: 0,
            stmt_idx: -1,
            mem_write_addr: -1,
            mem_write_size: -1,
            has_concrete_memory_dep: false,
            has_symbolic_memory_dep: false,
            has_read_from_symbolic_addr: false,
            has_memory_write: false,
            memory_values: Vec::new(),
            symbolic_mem_deps: FxHashSet::default(),
            stmt_deps: StmtSet::default(),
            reg_deps: OrderedSet::default(),
        }
    }
}

/// The statements of one block, ordered by and unique in their index. Adding a statement that is already there keeps
/// the one that is there.
///
/// The C++ implementation this was ported from used a `std::set` ordered by "instruction address or statement index
/// is less", which amounts to the same thing: the instruction addresses of the statements of a block ascend with
/// their indices.
#[derive(Clone, Default, Debug)]
pub struct StmtSet(pub BTreeMap<i64, VexStmtDetails>);

impl StmtSet {
    pub fn insert(&mut self, stmt: VexStmtDetails) {
        self.0.entry(stmt.stmt_idx).or_insert(stmt);
    }

    pub fn extend(&mut self, stmts: impl IntoIterator<Item = VexStmtDetails>) {
        for stmt in stmts {
            self.insert(stmt);
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &VexStmtDetails> {
        self.0.values()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut VexStmtDetails> {
        self.0.values_mut()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

#[derive(Clone, Debug)]
pub struct BlockDetails {
    pub block_addr: Address,
    pub block_size: u64,
    pub block_trace_ind: i64,
    pub has_symbolic_exit: bool,
    pub marks_vex_cc_reg_symbolic: bool,
    pub symbolic_stmts: Vec<VexStmtDetails>,
    pub vex_cc_reg_setter_details: Vec<VexStmtDetails>,
    pub vex_lift_failed: bool,
}

impl Default for BlockDetails {
    fn default() -> Self {
        BlockDetails {
            block_addr: 0,
            block_size: 0,
            block_trace_ind: -1,
            has_symbolic_exit: false,
            marks_vex_cc_reg_symbolic: false,
            symbolic_stmts: Vec::new(),
            vex_cc_reg_setter_details: Vec::new(),
            vex_lift_failed: false,
        }
    }
}

// SymVexStmtDetails and SymBlockDetails store the data that is returned to the state plugin

/// A VEX statement to execute symbolically.
#[pyclass(
    name = "VEXStmtDetails",
    module = "angr.rustylib.unicorn",
    frozen,
    get_all
)]
#[derive(Clone, Debug)]
pub struct SymVexStmtDetails {
    pub stmt_idx: i64,
    pub has_memory_dep: bool,
    pub memory_values: Vec<MemoryValue>,
}

/// A block that has VEX statements to execute symbolically.
#[pyclass(
    name = "BlockDetails",
    module = "angr.rustylib.unicorn",
    frozen,
    get_all
)]
#[derive(Clone, Debug)]
pub struct SymBlockDetails {
    pub block_addr: Address,
    pub block_size: u64,
    pub block_trace_ind: i64,
    pub has_symbolic_exit: bool,
    pub symbolic_vex_stmts: Vec<SymVexStmtDetails>,
    pub register_values: Vec<RegisterValue>,
}

macro_rules! stop_reasons {
    ($($name:ident = $value:literal, $message:literal;)*) => {
        /// Why a run in unicorn stopped.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        #[repr(u32)]
        #[expect(non_camel_case_types)]
        pub enum StopReason {
            $($name = $value,)*
        }

        impl StopReason {
            /// Each reason with what it means to a user.
            pub const ALL: &[(&str, StopReason, &str)] = &[
                $((stringify!($name), StopReason::$name, $message),)*
            ];

            pub fn from_int(value: i64) -> Option<StopReason> {
                match value {
                    $($value => Some(StopReason::$name),)*
                    _ => None,
                }
            }

            pub fn name(self) -> &'static str {
                match self {
                    $(StopReason::$name => stringify!($name),)*
                }
            }

            pub fn message(self) -> &'static str {
                match self {
                    $(StopReason::$name => $message,)*
                }
            }
        }
    };
}

stop_reasons! {
    STOP_NORMAL = 0, "Reached maximum steps";
    STOP_STOPPOINT = 1, "Hit a stop point";
    STOP_ERROR = 2, "Something wrong";
    STOP_SYSCALL = 3, "Unable to handle syscall";
    STOP_EXECNONE = 4, "Fetching empty page";
    STOP_ZEROPAGE = 5, "Accessing zero page";
    STOP_NOSTART = 6, "Failed to start";
    STOP_SEGFAULT = 7, "Permissions or mapping error";
    STOP_ZERO_DIV = 8, "Divide by zero";
    STOP_NODECODE = 9, "Instruction decoding error";
    STOP_HLT = 10, "hlt instruction encountered";
    STOP_VEX_LIFT_FAILED = 11, "Failed to lift block to VEX";
    STOP_SYMBOLIC_PC = 12, "Instruction pointer became symbolic";
    STOP_SYMBOLIC_READ_ADDR = 13, "Attempted to read from symbolic address";
    STOP_SYMBOLIC_READ_SYMBOLIC_TRACKING_DISABLED = 14, "Attempted to read symbolic data from memory but symbolic tracking is disabled";
    STOP_SYMBOLIC_WRITE_ADDR = 15, "Attempted to write to symbolic address";
    STOP_SYMBOLIC_BLOCK_EXIT_CONDITION = 16, "Guard condition of block's exit statement is symbolic";
    STOP_SYMBOLIC_BLOCK_EXIT_TARGET = 17, "Target of default exit of block is symbolic";
    STOP_UNSUPPORTED_STMT_PUTI = 18, "Symbolic taint propagation for PutI statement not yet supported";
    STOP_UNSUPPORTED_STMT_STOREG = 19, "Symbolic taint propagation for StoreG statement not yet supported";
    STOP_UNSUPPORTED_STMT_LOADG = 20, "Symbolic taint propagation for LoadG statement not yet supported";
    STOP_UNSUPPORTED_STMT_CAS = 21, "Symbolic taint propagation for CAS statement not yet supported";
    STOP_UNSUPPORTED_STMT_LLSC = 22, "Symbolic taint propagation for LLSC statement not yet supported";
    STOP_UNSUPPORTED_STMT_DIRTY = 23, "Symbolic taint propagation for Dirty statement not yet supported";
    STOP_UNSUPPORTED_STMT_UNKNOWN = 24, "Cannot propagate symbolic taint for unsupported VEX statement type";
    STOP_UNSUPPORTED_EXPR_GETI = 25, "Symbolic taint propagation for GetI expression not yet supported";
    STOP_UNSUPPORTED_EXPR_UNKNOWN = 26, "Cannot propagate symbolic taint for unsupported VEX expression";
    STOP_UNKNOWN_MEMORY_WRITE_SIZE = 27, "Unicorn failed to determine size of memory write";
    STOP_SYSCALL_ARM = 28, "ARM syscalls are currently not supported by SimEngineUnicorn";
    STOP_X86_CPUID = 29, "Block executes cpuid which should be handled in VEX engine";
}

impl StopReason {
    /// How angr treats the reasons: it cools down differently after a stop on symbolic data than after one on
    /// something that taint propagation does not support.
    pub const SYMBOLIC: &[StopReason] = &[
        StopReason::STOP_SYMBOLIC_PC,
        StopReason::STOP_SYMBOLIC_READ_ADDR,
        StopReason::STOP_SYMBOLIC_READ_SYMBOLIC_TRACKING_DISABLED,
        StopReason::STOP_SYMBOLIC_WRITE_ADDR,
        StopReason::STOP_SYMBOLIC_BLOCK_EXIT_CONDITION,
        StopReason::STOP_SYMBOLIC_BLOCK_EXIT_TARGET,
        StopReason::STOP_SYSCALL_ARM,
        StopReason::STOP_X86_CPUID,
    ];
    pub const UNSUPPORTED: &[StopReason] = &[
        StopReason::STOP_UNSUPPORTED_STMT_PUTI,
        StopReason::STOP_UNSUPPORTED_STMT_STOREG,
        StopReason::STOP_UNSUPPORTED_STMT_LOADG,
        StopReason::STOP_UNSUPPORTED_STMT_CAS,
        StopReason::STOP_UNSUPPORTED_STMT_LLSC,
        StopReason::STOP_UNSUPPORTED_STMT_DIRTY,
        StopReason::STOP_UNSUPPORTED_STMT_UNKNOWN,
        StopReason::STOP_UNSUPPORTED_EXPR_UNKNOWN,
        StopReason::STOP_VEX_LIFT_FAILED,
    ];
}

/// How taint flows through one VEX statement.
#[derive(Clone, Debug)]
pub struct VexStmtTaintEntry {
    pub sink: TaintEntity,
    pub sources: OrderedSet<TaintEntity>,
    /// List of taint entities in ITE expression's condition, if any
    pub ite_cond_entity_list: OrderedSet<TaintEntity>,
    /// Indicates if statement has a floating point operation for which taint should not be propagated
    pub floating_point_op_skip: bool,
    /// Count number of bytes read from memory by the instruction
    pub mem_read_size: u32,
    pub has_memory_read: bool,
    /// Count number of bytes written to memory by the instruction
    pub mem_write_size: u32,
    /// Is statement a VEX exit?
    pub is_exit: bool,
}

impl Default for VexStmtTaintEntry {
    fn default() -> Self {
        VexStmtTaintEntry {
            sink: TaintEntity::new(TaintEntityType::None),
            sources: OrderedSet::default(),
            ite_cond_entity_list: OrderedSet::default(),
            floating_point_op_skip: false,
            mem_read_size: 0,
            has_memory_read: false,
            mem_write_size: 0,
            is_exit: false,
        }
    }
}

impl VexStmtTaintEntry {
    /// Forget everything but the type of the sink.
    pub fn reset(&mut self) {
        let sink_type = self.sink.entity_type;
        *self = VexStmtTaintEntry::default();
        self.sink.entity_type = sink_type;
    }
}

/// How taint flows through the statements of a block.
#[derive(Clone, Debug)]
pub struct BlockTaintEntry {
    pub block_stmts_taint_data: BTreeMap<i64, VexStmtTaintEntry>,
    pub has_cpuid_instr: bool,
    pub has_exit_stmt: bool,
    pub has_unsupported_stmt_or_expr_type: bool,
    pub unsupported_stmt_stop_reason: StopReason,
    pub block_next_entities: OrderedSet<TaintEntity>,
    pub vex_cc_setter_stmts: FxHashSet<i64>,
}

impl Default for BlockTaintEntry {
    fn default() -> Self {
        BlockTaintEntry {
            block_stmts_taint_data: BTreeMap::new(),
            has_cpuid_instr: false,
            has_exit_stmt: false,
            has_unsupported_stmt_or_expr_type: false,
            // only read when has_unsupported_stmt_or_expr_type is set, which sets this too
            unsupported_stmt_stop_reason: StopReason::STOP_UNSUPPORTED_STMT_UNKNOWN,
            block_next_entities: OrderedSet::default(),
            vex_cc_setter_stmts: FxHashSet::default(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct StopDetails {
    pub stop_reason: StopReason,
    pub block_addr: Address,
    pub block_size: u64,
}

/// What a VEX expression contributes to the taint of the statement it is in.
#[derive(Debug)]
pub struct ProcessedVexExpr {
    pub taint_sources: OrderedSet<TaintEntity>,
    pub ite_cond_entities: OrderedSet<TaintEntity>,
    pub has_floating_point_op_to_skip: bool,
    pub unsupported_expr_stop_reason: Option<StopReason>,
    pub mem_read_size: u32,
    pub value_size: i64,
}

impl Default for ProcessedVexExpr {
    fn default() -> Self {
        ProcessedVexExpr {
            taint_sources: OrderedSet::default(),
            ite_cond_entities: OrderedSet::default(),
            has_floating_point_op_to_skip: false,
            unsupported_expr_stop_reason: None,
            mem_read_size: 0,
            value_size: -1,
        }
    }
}

/// The taint state of an active page. Symbolic-ness and dirtiness are tracked in separate bitmaps because a byte can
/// only be one or the other, and because the symbolic map has to match angr's own layout exactly when it is aliased.
///
/// A bitmap is packed: bit i of byte `i >> 3`, least significant bit first. This is the exact layout angr's UltraPage
/// keeps its symbolic map in, so the map of a direct-mapped page can be aliased rather than expanded and copied.
pub enum PageTaint {
    /// The page was copied into unicorn: we have our own copy of the symbolic bitmap, plus a dirty bitmap of the
    /// bytes unicorn wrote concretely that have to be synced back to angr.
    Copied {
        symbolic: Box<[u8; ANGR_PAGE_BITMAP_SIZE]>,
        dirty: Box<[u8; ANGR_PAGE_BITMAP_SIZE]>,
    },
    /// The page is direct-mapped: unicorn runs on angr's backing store, so that concrete writes need no syncing, and
    /// `symbolic` is angr's own bitmap of `ANGR_PAGE_BITMAP_SIZE` bytes, which is ours to update in place.
    Direct { symbolic: *mut u8 },
}

impl PageTaint {
    pub fn is_symbolic(&self, idx: usize) -> bool {
        debug_assert!(idx < ANGR_PAGE_SIZE as usize);
        let byte = match self {
            PageTaint::Copied { symbolic, .. } => symbolic[idx >> 3],
            // SAFETY: the owner of the state keeps the buffer of the bitmap alive, and idx is within the page
            PageTaint::Direct { symbolic } => unsafe { symbolic.add(idx >> 3).read() },
        };
        (byte >> (idx & 7)) & 1 != 0
    }

    pub fn set_symbolic(&mut self, idx: usize, value: bool) {
        debug_assert!(idx < ANGR_PAGE_SIZE as usize);
        match self {
            PageTaint::Copied { symbolic, .. } => bitmap_set(&mut symbolic[idx >> 3], idx, value),
            // SAFETY: as in is_symbolic. angr does not use the page while unicorn runs on it.
            PageTaint::Direct { symbolic } => unsafe {
                bitmap_set(&mut *symbolic.add(idx >> 3), idx, value)
            },
        }
    }

    /// The dirty bitmap, which only copied pages have.
    pub fn dirty(&self) -> Option<&[u8; ANGR_PAGE_BITMAP_SIZE]> {
        match self {
            PageTaint::Copied { dirty, .. } => Some(dirty),
            PageTaint::Direct { .. } => None,
        }
    }

    pub fn is_dirty(&self, idx: usize) -> bool {
        self.dirty().is_some_and(|dirty| bitmap_get(dirty, idx))
    }

    /// Does nothing for a direct-mapped page.
    pub fn set_dirty(&mut self, idx: usize, value: bool) {
        if let PageTaint::Copied { dirty, .. } = self {
            bitmap_set(&mut dirty[idx >> 3], idx, value);
        }
    }
}

pub fn bitmap_get(bitmap: &[u8; ANGR_PAGE_BITMAP_SIZE], idx: usize) -> bool {
    (bitmap[idx >> 3] >> (idx & 7)) & 1 != 0
}

fn bitmap_set(byte: &mut u8, idx: usize, value: bool) {
    if value {
        *byte |= 1 << (idx & 7);
    } else {
        *byte &= !(1 << (idx & 7));
    }
}

/// The bytes that reads of a file descriptor return, and the taint of each. Both are borrowed from Python objects
/// that the owner of the state keeps alive.
pub struct FdData {
    pub bytes: *const u8,
    pub taints: *const u8,
    pub curr_pos: u64,
    pub len: u64,
}

/// A memory write of the block in progress, for undoing it.
pub struct MemWrite {
    pub address: Address,
    pub value: Vec<u8>,
    pub size: i32,
    pub previous_taint: Vec<Taint>,
}

#[derive(Clone, Copy, Debug)]
pub struct MemWriteTaint {
    pub instr_addr: Address,
    pub is_symbolic: bool,
    pub size: u32,
}

pub struct TransmitRecord {
    pub fd: u32,
    pub data: Vec<u8>,
}

pub type BlockTaintCache = FxHashMap<Address, BlockTaintEntry>;
pub type RegisterSet = FxHashSet<VexRegOffset>;
pub type TempSet = FxHashSet<VexTmpId>;
pub type MemWriteTaintQueue = VecDeque<MemWriteTaint>;
