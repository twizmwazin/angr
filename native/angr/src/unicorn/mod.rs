//! Native support for executing angr states in unicorn (`angr.rustylib.unicorn`).
//!
//! This is a port of the C++ extension module `angr.unicornlib` that angr used to have, and has the same Python API.

pub mod procedures;
pub mod state;
pub mod types;
pub mod uc;

use std::cell::RefCell;
use std::sync::Mutex;
use std::thread::{self, ThreadId};

use pyo3::buffer::PyBuffer;
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyDict, PyFrozenSet, PyType};

use crate::ailment::vex_ffi::{self, VexArchInfo};
use state::{Shared, State};
use types::{ANGR_PAGE_BITMAP_SIZE, ANGR_PAGE_SIZE, MAX_REGISTER_BYTE_SIZE, SimOS, StopReason};

const MODULE: &str = "angr.rustylib.unicorn";

/// The Python enum of the stop reasons
static STOP_REASON: PyOnceLock<Py<PyAny>> = PyOnceLock::new();

fn stop_reason_to_py(py: Python<'_>, reason: StopReason) -> PyResult<Py<PyAny>> {
    let class = STOP_REASON
        .get(py)
        .ok_or_else(|| PyRuntimeError::new_err("StopReason is not initialized"))?;
    Ok(class.bind(py).call1((reason as u32,))?.unbind())
}

fn stop_reason_from_py(reason: &Bound<'_, PyAny>) -> PyResult<StopReason> {
    let value = reason.extract::<i64>()?;
    StopReason::from_int(value).ok_or_else(|| PyValueError::new_err(value.to_string()))
}

/// The name of a stop reason.
#[pyfunction]
fn name_stop(reason: i64) -> PyResult<&'static str> {
    StopReason::from_int(reason)
        .map(StopReason::name)
        .ok_or_else(|| PyValueError::new_err(reason.to_string()))
}

/// What a stop reason means.
#[pyfunction]
fn get_stop_msg(reason: i64) -> &'static str {
    StopReason::from_int(reason).map_or("Unknown stop reason", StopReason::message)
}

/// Why a run stopped, and in which block.
#[pyclass(
    name = "StopDetails",
    module = "angr.rustylib.unicorn",
    frozen,
    get_all
)]
struct PyStopDetails {
    stop_reason: Py<PyAny>,
    block_addr: u64,
    block_size: u64,
}

#[pymethods]
impl PyStopDetails {
    #[new]
    fn new(stop_reason: Py<PyAny>, block_addr: u64, block_size: u64) -> Self {
        PyStopDetails {
            stop_reason,
            block_addr,
            block_size,
        }
    }

    // the state plugin keeps these, and is pickled with its state
    fn __reduce__<'py>(slf: &Bound<'py, Self>) -> (Bound<'py, PyType>, (Py<PyAny>, u64, u64)) {
        let details = slf.get();
        (
            slf.get_type(),
            (
                details.stop_reason.clone_ref(slf.py()),
                details.block_addr,
                details.block_size,
            ),
        )
    }
}

/// A byte of memory that a symbolic VEX statement depends on.
#[pyclass(
    name = "MemoryValue",
    module = "angr.rustylib.unicorn",
    frozen,
    get_all
)]
struct PyMemoryValue {
    address: u64,
    value: u8,
    is_value_set: bool,
    is_value_symbolic: bool,
}

/// The concrete value of a register at the start of a block.
#[pyclass(name = "RegisterValue", module = "angr.rustylib.unicorn", frozen)]
struct PyRegisterValue(types::RegisterValue);

#[pymethods]
impl PyRegisterValue {
    #[getter]
    fn offset(&self) -> u64 {
        self.0.offset
    }

    /// The MAX_REGISTER_BYTE_SIZE bytes of the register's storage, of which the first ``size`` are in use.
    #[getter]
    fn value<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.value)
    }

    #[getter]
    fn size(&self) -> i64 {
        self.0.size
    }
}

/// A VEX statement to execute symbolically.
#[pyclass(
    name = "VEXStmtDetails",
    module = "angr.rustylib.unicorn",
    frozen,
    get_all
)]
struct PyVEXStmtDetails {
    stmt_idx: i64,
    has_memory_dep: bool,
    memory_values: Vec<Py<PyMemoryValue>>,
}

/// A block that has VEX statements to execute symbolically.
#[pyclass(
    name = "BlockDetails",
    module = "angr.rustylib.unicorn",
    frozen,
    get_all
)]
struct PyBlockDetails {
    block_addr: u64,
    block_size: u64,
    block_trace_ind: i64,
    has_symbolic_exit: bool,
    symbolic_vex_stmts: Vec<Py<PyVEXStmtDetails>>,
    register_values: Vec<Py<PyRegisterValue>>,
}

/// A contiguous run of bytes that some Python object owns, and that is kept alive along with this.
fn bytes_of(obj: &Bound<'_, PyAny>, min_size: usize, what: &str) -> PyResult<PyBuffer<u8>> {
    let buffer = PyBuffer::<u8>::get(obj)?;
    if buffer.dimensions() != 1 || !buffer.is_c_contiguous() {
        return Err(PyTypeError::new_err(format!(
            "{what} is not a contiguous run of bytes"
        )));
    }
    if buffer.len_bytes() < min_size {
        return Err(PyValueError::new_err(format!(
            "{what} is shorter than {min_size} bytes"
        )));
    }
    Ok(buffer)
}

fn writable_bytes_of(
    obj: &Bound<'_, PyAny>,
    min_size: usize,
    what: &str,
) -> PyResult<PyBuffer<u8>> {
    let buffer = bytes_of(obj, min_size, what)?;
    if buffer.readonly() {
        return Err(PyTypeError::new_err(format!("{what} is not writable")));
    }
    Ok(buffer)
}

fn check_same_size(a: usize, b: usize) -> PyResult<()> {
    if a == b {
        Ok(())
    } else {
        Err(PyValueError::new_err("the lists differ in length"))
    }
}

/// Build a VexArchInfo out of archinfo's description of it, a dict keyed by field name. Fields that the dict lacks
/// are zero; a key that is not a field of VexArchInfo is an error rather than silently dropped.
fn vex_archinfo_from_dict(description: &Bound<'_, PyDict>) -> PyResult<VexArchInfo> {
    // SAFETY: VexArchInfo is plain data, for which all zeroes is a value
    let mut info: VexArchInfo = unsafe { std::mem::zeroed() };
    for (key, value) in description.iter() {
        let key = key.extract::<String>()?;
        if key == "hwcache_info" {
            for (cache_key, cache_value) in value.cast::<PyDict>()?.iter() {
                let cache_key = cache_key.extract::<String>()?;
                match cache_key.as_str() {
                    "num_levels" => {
                        info.hwcache_info.num_levels = cache_value.extract::<i64>()? as u32
                    }
                    "num_caches" => {
                        info.hwcache_info.num_caches = cache_value.extract::<i64>()? as u32
                    }
                    "icaches_maintain_coherence" => {
                        info.hwcache_info.icaches_maintain_coherence =
                            cache_value.extract::<i64>()? as u8
                    }
                    // a pointer to the descriptions of num_caches caches, which nothing here reads
                    "caches" => {}
                    _ => {
                        return Err(PyTypeError::new_err(format!(
                            "VexCacheInfo has no field {cache_key}"
                        )));
                    }
                }
            }
            continue;
        }
        let value = value.extract::<i64>()?;
        match key.as_str() {
            "hwcaps" => info.hwcaps = value as u32,
            "endness" => info.endness = value as i32,
            "ppc_icache_line_szB" => info.ppc_icache_line_sz_b = value as i32,
            "ppc_dcbz_szB" => info.ppc_dcbz_sz_b = value as u32,
            "ppc_scv_supported" => info.ppc_scv_supported = value as u8,
            "ppc_dcbzl_szB" => info.ppc_dcbzl_sz_b = value as u32,
            "arm64_dMinLine_lg2_szB" => info.arm64_d_min_line_lg2_sz_b = value as u32,
            "arm64_iMinLine_lg2_szB" => info.arm64_i_min_line_lg2_sz_b = value as u32,
            "arm64_cache_block_size" => info.arm64_cache_block_size = value as u8,
            "arm64_requires_fallback_LLSC" => info.arm64_requires_fallback_llsc = value as u8,
            "x86_cr0" => info.x86_cr0 = value as u32,
            _ => {
                return Err(PyTypeError::new_err(format!(
                    "VexArchInfo has no field {key}"
                )));
            }
        }
    }
    Ok(info)
}

/// A pointer to the state, for taking it into a section that runs without the GIL.
struct StatePtr(*mut State);

// SAFETY: the state is only used on the thread that the pointer was sent to; see `PyState::start`
unsafe impl Send for StatePtr {}

impl StatePtr {
    fn get(&self) -> *mut State {
        self.0
    }
}

/// The native side of a run of a state in unicorn.
#[pyclass(name = "State", module = "angr.rustylib.unicorn", frozen)]
pub struct PyState {
    /// The state, which we own. It is behind a pointer rather than a field because unicorn's hooks and the Python
    /// code that those call use it while `start` runs.
    state: *mut State,
    /// What the state shares with us, and has a pointer to
    shared: Box<Shared>,
    /// The state keeps raw pointers into the memory of direct-mapped pages, their taint bitmaps and the bytes of
    /// file descriptors. Hold on to those buffers so that the memory cannot go away under it.
    borrowed: RefCell<Vec<PyBuffer<u8>>>,
    /// The thread that is running the state in unicorn, if one is
    runner: Mutex<Option<ThreadId>>,
}

// SAFETY: the state is used by one thread at a time. While it runs in unicorn, without the GIL, `enter` only lets
// the thread in that runs it, which is also the thread that unicorn calls its hooks on. Otherwise it is only used
// with the GIL held.
unsafe impl Send for PyState {}
unsafe impl Sync for PyState {}

impl PyState {
    /// Check that this thread may use the state.
    fn enter(&self) -> PyResult<()> {
        match *self.runner.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(runner) if runner != thread::current().id() => Err(PyRuntimeError::new_err(
                "the state is running in unicorn on another thread",
            )),
            _ => Ok(()),
        }
    }

    /// Use the state. `f` must not run Python code, which could use the state in turn.
    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> PyResult<R> {
        self.enter()?;
        // If the state is waiting for Python code that it called, which is how we got here, it has left the pointer
        // to borrow it through.
        let reentry = self.shared.reentry.get();
        let state = if reentry.is_null() {
            self.state
        } else {
            reentry
        };
        // SAFETY: the state is live until we are dropped, and nothing else uses it while f runs: `enter` has checked
        // that no other thread does, and on this thread it is either not in use, or in use by the caller that waits
        // for us and has lent it to us through `reentry`.
        Ok(f(unsafe { &mut *state }))
    }
}

impl Drop for PyState {
    fn drop(&mut self) {
        // SAFETY: the pointer is the one that Box::into_raw gave us, and the state is not in use: `start` holds a
        // reference to us while it is
        drop(unsafe { Box::from_raw(self.state) });
    }
}

#[pymethods]
impl PyState {
    /// ``uc`` is the address of the uc_engine to run in, which has to outlive the state.
    #[new]
    fn new(
        py: Python<'_>,
        uc: usize,
        simos: &Bound<'_, PyAny>,
        handle_symbolic_addrs: bool,
        handle_symbolic_conditions: bool,
        handle_symbolic_syscalls: bool,
    ) -> PyResult<Self> {
        let api = uc::init(py)?
            .ok_or_else(|| PyRuntimeError::new_err("the unicorn library is not available"))?;
        if uc == 0 {
            return Err(PyValueError::new_err("uc is NULL"));
        }
        let simos = match simos
            .getattr("value")
            .unwrap_or_else(|_| simos.clone())
            .extract::<i64>()?
        {
            0 => SimOS::Cgc,
            1 => SimOS::Linux,
            2 => SimOS::Other,
            value => return Err(PyValueError::new_err(format!("{value} is not a SimOSEnum"))),
        };
        let shared = Box::new(Shared::default());
        // SAFETY: the caller passes the address of a live uc_engine of the unicorn package, which is where the API
        // is from. We keep shared for as long as the state.
        let state = unsafe {
            State::new(
                api,
                uc as *mut uc::UcEngine,
                &raw const *shared,
                simos,
                handle_symbolic_addrs,
                handle_symbolic_conditions,
                handle_symbolic_syscalls,
            )
        };
        Ok(PyState {
            state: Box::into_raw(Box::new(state)),
            shared,
            borrowed: RefCell::new(Vec::new()),
            runner: Mutex::new(None),
        })
    }

    // The map callback is typically a bound method of the object that owns the state: let the garbage collector see
    // that cycle.
    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        if let Ok(callback) = self.shared.map_callback.try_borrow()
            && let Some(callback) = callback.as_ref()
        {
            visit.call(callback)?;
        }
        Ok(())
    }

    fn __clear__(&self) {
        if let Ok(mut callback) = self.shared.map_callback.try_borrow_mut() {
            *callback = None;
        }
    }

    fn hook(&self) -> PyResult<()> {
        self.with(State::hook)
    }

    fn unhook(&self) -> PyResult<()> {
        self.with(State::unhook)
    }

    /// Emulate up to ``step`` blocks from ``pc``. Returns the uc_err of unicorn.
    fn start(&self, py: Python<'_>, pc: u64, step: u64) -> PyResult<i32> {
        self.enter()?;
        {
            let mut runner = self.runner.lock().unwrap_or_else(|e| e.into_inner());
            if runner.is_some() {
                return Err(PyRuntimeError::new_err(
                    "the state is running in unicorn already",
                ));
            }
            *runner = Some(thread::current().id());
        }
        let state = StatePtr(self.state);
        // hooks call back into Python, each taking the GIL for itself
        // SAFETY: until unicorn returns, only this thread uses the state, through the hooks that unicorn calls and
        // what those call
        let out = py.detach(move || unsafe { State::start(state.get(), pc, step) });
        *self.runner.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(message) = self
            .shared
            .panic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            return Err(PyRuntimeError::new_err(format!(
                "the native unicorn support failed: {message}"
            )));
        }
        Ok(out)
    }

    fn stop(&self, reason: &Bound<'_, PyAny>) -> PyResult<()> {
        let reason = stop_reason_from_py(reason)?;
        self.with(|state| state.stop(reason, false))
    }

    /// The (address, length) ranges of memory that unicorn wrote and angr has yet to read back.
    fn sync(&self) -> PyResult<Vec<(u64, u64)>> {
        self.with(|state| state.sync())
    }

    /// The number of blocks executed.
    fn step(&self) -> PyResult<u64> {
        self.with(|state| state.cur_steps)
    }

    fn bbl_addrs(&self) -> PyResult<Vec<u64>> {
        self.with(|state| state.bbl_addrs.clone())
    }

    fn stack_pointers(&self) -> PyResult<Vec<u64>> {
        self.with(|state| state.stack_pointers.clone())
    }

    fn syscall_count(&self) -> PyResult<u64> {
        self.with(|state| state.syscall_count)
    }

    fn executed_pages(&self) -> PyResult<Vec<u64>> {
        self.with(|state| state.executed_pages.iter().copied().collect())
    }

    fn set_last_block_details(
        &self,
        block_addr: u64,
        curr_count: i64,
        tot_count: i64,
    ) -> PyResult<()> {
        self.with(|state| state.set_last_block_details(block_addr, curr_count, tot_count))
    }

    fn set_stops(&self, stops: Vec<u64>) -> PyResult<()> {
        self.with(|state| state.set_stops(stops))
    }

    fn set_tracking(&self, track_bbls: bool, track_stack: bool) -> PyResult<()> {
        self.with(|state| {
            state.track_bbls = track_bbls;
            state.track_stack = track_stack;
        })
    }

    /// Set the callable that maps the pages of an access to unmapped memory: called with the uc_mem_type, address,
    /// size and value of the access, it returns whether the access can now go ahead.
    #[pyo3(signature = (callback))]
    fn set_map_callback(&self, callback: Option<Py<PyAny>>) -> PyResult<()> {
        self.enter()?;
        let previous = self.shared.map_callback.replace(callback);
        // dropping a callback can run Python code, so do that once it is no longer borrowed
        drop(previous);
        Ok(())
    }

    // Memory

    /// Start tracking the taint of the page at ``address``. ``taint`` is its symbolic bitmap, one bit per byte.
    ///
    /// With ``data``, unicorn maps the page as ``data`` itself, and both are updated in place until the state is
    /// gone. Without it, unicorn has a copy of the page, and the bitmap is copied.
    #[pyo3(signature = (address, taint, data=None))]
    fn activate_page(
        &self,
        address: u64,
        taint: &Bound<'_, PyAny>,
        data: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        match data {
            Some(data) => {
                let taint = writable_bytes_of(taint, ANGR_PAGE_BITMAP_SIZE, "taint")?;
                let data = writable_bytes_of(data, ANGR_PAGE_SIZE as usize, "data")?;
                let bitmap = taint.buf_ptr().cast::<u8>();
                // Keep the buffers before the state has the pointer
                self.enter()?;
                self.borrowed.borrow_mut().extend([taint, data]);
                // SAFETY: the bitmap is ANGR_PAGE_BITMAP_SIZE bytes, which we keep alive for as long as the state
                self.with(|state| unsafe { state.page_activate(address, bitmap, true) })
            }
            None => {
                let taint = bytes_of(taint, ANGR_PAGE_BITMAP_SIZE, "taint")?;
                // SAFETY: the bitmap is ANGR_PAGE_BITMAP_SIZE bytes, and is copied
                self.with(|state| unsafe {
                    state.page_activate(address, taint.buf_ptr().cast::<u8>(), false)
                })
            }
        }
    }

    /// Write ``data`` to unicorn's memory, without copying it first. Returns the uc_err of unicorn.
    fn mem_write(&self, address: u64, data: &Bound<'_, PyAny>) -> PyResult<i32> {
        let data = bytes_of(data, 0, "data")?;
        // SAFETY: the buffer is len_bytes bytes, and nothing changes it while we hold the GIL
        let bytes =
            unsafe { std::slice::from_raw_parts(data.buf_ptr().cast::<u8>(), data.len_bytes()) };
        self.with(|state| state.mem_write(address, bytes))
    }

    /// The (address, value) pairs of the concrete byte writes that angr has to perform again.
    fn get_concrete_writes_to_reexecute(&self) -> PyResult<Vec<(u64, u8)>> {
        self.with(|state| {
            state
                .concrete_writes_to_reexecute
                .iter()
                .map(|(address, value)| (*address, *value))
                .collect()
        })
    }

    // Stop analysis

    fn get_stop_details(&self, py: Python<'_>) -> PyResult<PyStopDetails> {
        let details = self.with(|state| state.stop_details)?;
        Ok(PyStopDetails {
            stop_reason: stop_reason_to_py(py, details.stop_reason)?,
            block_addr: details.block_addr,
            block_size: details.block_size,
        })
    }

    // Symbolic register tracking

    /// Track symbolic registers, lifting as the VexArch ``guest`` with the VexArchInfo that ``archinfo`` describes
    /// by field name.
    fn enable_symbolic_reg_tracking(
        &self,
        py: Python<'_>,
        guest: u32,
        archinfo: &Bound<'_, PyDict>,
    ) -> PyResult<()> {
        let archinfo = vex_archinfo_from_dict(archinfo)?;
        vex_ffi::init_symbols(py);
        let lock = py
            .import("pyvex.lifting.libvex")?
            .getattr("_libvex_lock")?
            .unbind();
        self.with(|state| state.enable_symbolic_reg_tracking(guest, archinfo, lock))
    }

    fn disable_symbolic_reg_tracking(&self) -> PyResult<()> {
        self.with(|state| state.vex_guest = types::VEX_ARCH_INVALID)
    }

    fn symbolic_register_data(&self, offsets: Vec<i64>) -> PyResult<()> {
        self.with(|state| state.symbolic_registers = offsets.into_iter().collect())
    }

    fn get_symbolic_registers(&self) -> PyResult<Vec<i64>> {
        self.with(|state| state.symbolic_registers.iter().copied().collect())
    }

    fn set_artificial_registers(&self, offsets: Vec<i64>) -> PyResult<()> {
        self.with(|state| state.artificial_vex_registers = offsets.into_iter().collect())
    }

    fn set_vex_to_unicorn_reg_mappings(
        &self,
        vex_offsets: Vec<i64>,
        unicorn_ids: Vec<u64>,
        reg_sizes: Vec<u64>,
    ) -> PyResult<()> {
        check_same_size(vex_offsets.len(), unicorn_ids.len())?;
        check_same_size(vex_offsets.len(), reg_sizes.len())?;
        self.with(|state| {
            state.vex_to_unicorn_map.clear();
            for ((vex_offset, unicorn_id), reg_size) in
                vex_offsets.into_iter().zip(unicorn_ids).zip(reg_sizes)
            {
                state
                    .vex_to_unicorn_map
                    .entry(vex_offset)
                    .or_insert((unicorn_id, reg_size));
            }
        })
    }

    fn set_cpu_flags_details(
        &self,
        flag_vex_ids: Vec<i64>,
        uc_reg_ids: Vec<u64>,
        bitmasks: Vec<u64>,
    ) -> PyResult<()> {
        check_same_size(flag_vex_ids.len(), uc_reg_ids.len())?;
        check_same_size(flag_vex_ids.len(), bitmasks.len())?;
        self.with(|state| {
            state.cpu_flags.clear();
            for ((flag_vex_id, uc_reg_id), bitmask) in
                flag_vex_ids.into_iter().zip(uc_reg_ids).zip(bitmasks)
            {
                state
                    .cpu_flags
                    .entry(flag_vex_id)
                    .or_insert((uc_reg_id, bitmask));
            }
        })
    }

    fn set_register_blacklist(&self, offsets: Vec<i64>) -> PyResult<()> {
        self.with(|state| state.blacklisted_registers = offsets.into_iter().collect())
    }

    fn set_vex_cc_reg_data(&self, reg_offsets: Vec<i64>, reg_sizes: Vec<u64>) -> PyResult<()> {
        check_same_size(reg_offsets.len(), reg_sizes.len())?;
        self.with(|state| {
            state.vex_cc_regs.clear();
            for (reg_offset, reg_size) in reg_offsets.into_iter().zip(reg_sizes) {
                state.vex_cc_regs.entry(reg_offset).or_insert(reg_size);
            }
        })
    }

    fn set_fp_regs_fp_ops_vex_codes(
        &self,
        start_offset: u64,
        size: u64,
        ops: Vec<u64>,
    ) -> PyResult<()> {
        self.with(|state| {
            state.fp_reg_vex_data = (start_offset, size);
            state.fp_ops_to_avoid.extend(ops);
        })
    }

    // VEX re-execution data

    fn get_details_of_blocks_with_symbolic_vex_stmts(
        &self,
        py: Python<'_>,
    ) -> PyResult<Vec<PyBlockDetails>> {
        let blocks = self.with(|state| state.block_details_to_return.clone())?;
        blocks
            .into_iter()
            .map(|block| {
                let symbolic_vex_stmts = block
                    .symbolic_stmts
                    .into_iter()
                    .map(|stmt| {
                        let memory_values = if stmt.has_memory_dep {
                            stmt.memory_values
                                .into_iter()
                                .map(|value| {
                                    Py::new(
                                        py,
                                        PyMemoryValue {
                                            address: value.address,
                                            value: value.value,
                                            is_value_set: value.is_value_set,
                                            is_value_symbolic: value.is_value_symbolic,
                                        },
                                    )
                                })
                                .collect::<PyResult<_>>()?
                        } else {
                            Vec::new()
                        };
                        Py::new(
                            py,
                            PyVEXStmtDetails {
                                stmt_idx: stmt.stmt_idx,
                                has_memory_dep: stmt.has_memory_dep,
                                memory_values,
                            },
                        )
                    })
                    .collect::<PyResult<_>>()?;
                let register_values = block
                    .register_values
                    .into_iter()
                    .map(|value| Py::new(py, PyRegisterValue(value)))
                    .collect::<PyResult<_>>()?;
                Ok(PyBlockDetails {
                    block_addr: block.block_addr,
                    block_size: block.block_size,
                    block_trace_ind: block.block_trace_ind,
                    has_symbolic_exit: block.has_symbolic_exit,
                    symbolic_vex_stmts,
                    register_values,
                })
            })
            .collect()
    }

    // Syscalls and procedures

    fn is_interrupt_handled(&self) -> PyResult<bool> {
        self.with(|state| state.interrupt_handled)
    }

    #[expect(clippy::too_many_arguments)]
    fn set_cgc_syscall_details(
        &self,
        transmit_num: u32,
        transmit_bbl: u64,
        receive_num: u32,
        receive_bbl: u64,
        receive_size: u64,
        random_num: u32,
        random_bbl: u64,
    ) -> PyResult<()> {
        self.with(|state| {
            state.cgc_random_sysno = random_num;
            state.cgc_random_bbl = random_bbl;
            state.cgc_receive_sysno = receive_num;
            state.cgc_receive_bbl = receive_bbl;
            state.cgc_receive_max_size = receive_size;
            state.cgc_transmit_sysno = transmit_num;
            state.cgc_transmit_bbl = transmit_bbl;
        })
    }

    fn set_random_syscall_data(&self, values: Vec<u64>, sizes: Vec<u64>) -> PyResult<()> {
        check_same_size(values.len(), sizes.len())?;
        self.with(|state| state.init_random_bytes(&values, &sizes))
    }

    /// Set the concrete bytes that reads of ``fd`` return from ``read_pos`` on, and the taint of each.
    fn set_fd_bytes(
        &self,
        fd: u64,
        bytes: &Bound<'_, PyAny>,
        taints: &Bound<'_, PyAny>,
        read_pos: u64,
    ) -> PyResult<()> {
        let bytes = bytes_of(bytes, 0, "bytes")?;
        let taints = bytes_of(taints, bytes.len_bytes(), "taints")?;
        let (bytes_ptr, taints_ptr, len) = (
            bytes.buf_ptr().cast::<u8>(),
            taints.buf_ptr().cast::<u8>(),
            bytes.len_bytes() as u64,
        );
        self.enter()?;
        self.borrowed.borrow_mut().extend([bytes, taints]);
        // SAFETY: the bytes and the taints are len bytes each, which we keep alive for as long as the state
        self.with(|state| unsafe { state.fd_init_bytes(fd, bytes_ptr, taints_ptr, len, read_pos) })
    }

    /// Remove and return the (fd, data) of the transmit syscalls that were handled natively.
    fn take_transmits<'py>(&self, py: Python<'py>) -> PyResult<Vec<(u32, Bound<'py, PyBytes>)>> {
        let records = self.with(|state| std::mem::take(&mut state.transmit_records))?;
        Ok(records
            .into_iter()
            .map(|record| (record.fd, PyBytes::new(py, &record.data)))
            .collect())
    }

    /// Run the named procedure natively at ``hook_addr``. Returns False if there is no such native procedure.
    fn set_ucproc(&self, hook_addr: u64, proc_name: &str) -> PyResult<bool> {
        let procedure: fn(&mut State) = match proc_name {
            "malloc" => procedures::ucproc_malloc,
            "memset" => procedures::ucproc_memset,
            _ => return Ok(false),
        };
        self.with(|state| {
            state.uc_procedures.insert(hook_addr, procedure);
            true
        })
    }

    fn get_heap_base(&self) -> PyResult<u64> {
        self.with(|state| state.heap_base)
    }

    fn set_heap_base(&self, base: u64) -> PyResult<()> {
        self.with(|state| state.heap_base = base)
    }
}

/// Create a Python enum.
fn make_enum<'py>(
    py: Python<'py>,
    base: &str,
    name: &str,
    doc: &str,
    members: Vec<(&str, u32)>,
) -> PyResult<Bound<'py, PyAny>> {
    let kwargs = PyDict::new(py);
    kwargs.set_item("module", MODULE)?;
    let class = py
        .import("enum")?
        .getattr(base)?
        .call((name, members), Some(&kwargs))?;
    class.setattr("__doc__", doc)?;
    Ok(class)
}

pub fn unicorn(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add(
        "__doc__",
        "Native support for executing angr states in unicorn.",
    )?;
    m.add("MAX_REGISTER_BYTE_SIZE", MAX_REGISTER_BYTE_SIZE)?;

    let simos = make_enum(
        py,
        "Enum",
        "SimOSEnum",
        "The operating system that a state runs under.",
        SimOS::ALL
            .iter()
            .map(|(name, value)| (*name, *value as u32))
            .collect(),
    )?;
    m.add("SimOSEnum", simos)?;

    let stop_reason = make_enum(
        py,
        "IntEnum",
        "StopReason",
        "Why a run in unicorn stopped.",
        StopReason::ALL
            .iter()
            .map(|(name, value, _)| (*name, *value as u32))
            .collect(),
    )?;
    let staticmethod = py.import("builtins")?.getattr("staticmethod")?;
    stop_reason.setattr(
        "name_stop",
        staticmethod.call1((wrap_pyfunction!(name_stop, m)?,))?,
    )?;
    stop_reason.setattr(
        "get_stop_msg",
        staticmethod.call1((wrap_pyfunction!(get_stop_msg, m)?,))?,
    )?;
    // How angr treats the reasons: it cools down differently after a stop on symbolic data than after one on
    // something that taint propagation does not support.
    for (name, reasons) in [
        ("symbolic_stop_reasons", StopReason::SYMBOLIC),
        ("unsupported_reasons", StopReason::UNSUPPORTED),
    ] {
        let members = reasons
            .iter()
            .map(|reason| stop_reason.call1((*reason as u32,)))
            .collect::<PyResult<Vec<_>>>()?;
        stop_reason.setattr(name, PyFrozenSet::new(py, members)?)?;
    }
    let _ = STOP_REASON.set(py, stop_reason.clone().unbind());
    m.add("StopReason", stop_reason)?;

    // Resolve the API of unicorn out of the library that the unicorn package loaded. unicorn is optional, so the
    // module still imports without it.
    m.add("available", uc::init(py)?.is_some())?;

    m.add_class::<PyStopDetails>()?;
    m.add_class::<PyMemoryValue>()?;
    m.add_class::<PyRegisterValue>()?;
    m.add_class::<PyVEXStmtDetails>()?;
    m.add_class::<PyBlockDetails>()?;
    m.add_class::<PyState>()?;
    Ok(())
}
