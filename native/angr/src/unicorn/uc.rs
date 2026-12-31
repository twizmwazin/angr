//! The part of unicorn's C API that the native unicorn support uses.
//!
//! The functions are resolved at runtime out of the library that the `unicorn` Python package has loaded: the engine
//! we run in is the `uc_engine` of that package, so it has to be the same copy of unicorn. Linking one of our own
//! (the `unicorn-engine` crate) would give us a second, unrelated copy.

use std::ffi::{CString, c_int, c_void};
use std::sync::OnceLock;

use pyo3::exceptions::PyImportError;
use pyo3::prelude::*;

use crate::ailment::vex_ffi::dl;

pub type UcEngine = c_void;
pub type UcContext = c_void;
pub type UcHook = usize;
/// `uc_err`
pub type UcErr = c_int;

// uc_arch
pub const UC_ARCH_ARM: i32 = 1;
pub const UC_ARCH_ARM64: i32 = 2;
pub const UC_ARCH_MIPS: i32 = 3;
pub const UC_ARCH_X86: i32 = 4;
pub const UC_ARCH_S390X: i32 = 9;

// uc_mode
pub const UC_MODE_32: i32 = 1 << 2;
pub const UC_MODE_64: i32 = 1 << 3;

// uc_hook_type
pub const UC_HOOK_INTR: c_int = 1 << 0;
pub const UC_HOOK_BLOCK: c_int = 1 << 3;
pub const UC_HOOK_MEM_READ: c_int = 1 << 10;
pub const UC_HOOK_MEM_WRITE: c_int = 1 << 11;
/// `UC_HOOK_MEM_READ_PROT + UC_HOOK_MEM_WRITE_PROT + UC_HOOK_MEM_FETCH_PROT`
pub const UC_HOOK_MEM_PROT: c_int = (1 << 7) + (1 << 8) + (1 << 9);

// uc_mem_type
pub const UC_MEM_READ_UNMAPPED: c_int = 19;
pub const UC_MEM_WRITE_UNMAPPED: c_int = 20;

// uc_err
pub const UC_ERR_OK: UcErr = 0;
pub const UC_ERR_READ_UNMAPPED: UcErr = 6;
pub const UC_ERR_INSN_INVALID: UcErr = 10;
pub const UC_ERR_MAP: UcErr = 11;

// uc_query_type
pub const UC_QUERY_MODE: c_int = 1;
pub const UC_QUERY_ARCH: c_int = 3;

// Register IDs
pub const UC_X86_REG_EAX: c_int = 19;
pub const UC_X86_REG_EBX: c_int = 21;
pub const UC_X86_REG_ECX: c_int = 22;
pub const UC_X86_REG_EDX: c_int = 24;
pub const UC_X86_REG_EIP: c_int = 26;
pub const UC_X86_REG_ESI: c_int = 29;
pub const UC_X86_REG_ESP: c_int = 30;
pub const UC_X86_REG_RAX: c_int = 35;
pub const UC_X86_REG_RIP: c_int = 41;
pub const UC_X86_REG_RSP: c_int = 44;
pub const UC_ARM_REG_CPSR: c_int = 3;
pub const UC_ARM_REG_PC: c_int = 11;
pub const UC_ARM_REG_SP: c_int = 12;
pub const UC_ARM64_REG_SP: c_int = 4;
pub const UC_ARM64_REG_PC: c_int = 260;
pub const UC_MIPS_REG_PC: c_int = 1;
pub const UC_MIPS_REG_SP: c_int = 31;

// Hook callbacks; see "Callback" in <unicorn/unicorn.h>
pub type HookMemFn = unsafe extern "C" fn(
    uc: *mut UcEngine,
    mem_type: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
);
pub type HookMemEventFn = unsafe extern "C" fn(
    uc: *mut UcEngine,
    mem_type: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) -> bool;
pub type HookBlockFn =
    unsafe extern "C" fn(uc: *mut UcEngine, address: u64, size: u32, user_data: *mut c_void);
pub type HookIntrFn = unsafe extern "C" fn(uc: *mut UcEngine, intno: u32, user_data: *mut c_void);

/// The functions of unicorn, as declared in `<unicorn/unicorn.h>` of unicorn 2.
#[derive(Clone, Copy)]
pub struct Unicorn {
    pub query: unsafe extern "C" fn(*mut UcEngine, c_int, *mut usize) -> UcErr,
    pub reg_write: unsafe extern "C" fn(*mut UcEngine, c_int, *const c_void) -> UcErr,
    pub reg_read: unsafe extern "C" fn(*mut UcEngine, c_int, *mut c_void) -> UcErr,
    pub mem_write: unsafe extern "C" fn(*mut UcEngine, u64, *const c_void, u64) -> UcErr,
    pub mem_read: unsafe extern "C" fn(*mut UcEngine, u64, *mut c_void, u64) -> UcErr,
    pub emu_start: unsafe extern "C" fn(*mut UcEngine, u64, u64, u64, usize) -> UcErr,
    pub emu_stop: unsafe extern "C" fn(*mut UcEngine) -> UcErr,
    pub hook_add: unsafe extern "C" fn(
        *mut UcEngine,
        *mut UcHook,
        c_int,
        *mut c_void,
        *mut c_void,
        u64,
        u64,
        ...
    ) -> UcErr,
    pub hook_del: unsafe extern "C" fn(*mut UcEngine, UcHook) -> UcErr,
    pub context_alloc: unsafe extern "C" fn(*mut UcEngine, *mut *mut UcContext) -> UcErr,
    pub context_save: unsafe extern "C" fn(*mut UcEngine, *mut UcContext) -> UcErr,
    pub context_restore: unsafe extern "C" fn(*mut UcEngine, *mut UcContext) -> UcErr,
    pub context_reg_read: unsafe extern "C" fn(*mut UcContext, c_int, *mut c_void) -> UcErr,
    pub free: unsafe extern "C" fn(*mut c_void) -> UcErr,
}

static UNICORN: OnceLock<Option<Unicorn>> = OnceLock::new();

fn sym<T: Copy>(handle: *mut c_void, name: &str) -> Option<T> {
    let name = CString::new(name).ok()?;
    let ptr = dl::lib_sym(handle, &name);
    if ptr.is_null() {
        return None;
    }
    const { assert!(size_of::<T>() == size_of::<*mut c_void>()) };
    // SAFETY: T is one of the function pointer types of `Unicorn`, which have the size of a data pointer on every
    // platform that we build for, and the symbol is the function of that name
    Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr) })
}

fn resolve(path: &str) -> Option<Unicorn> {
    // Not into the global namespace: the functions of unicorn would take the place of the pointers to them that
    // angr.unicornlib defines under the same names.
    let handle = dl::lib_open_local(path);
    if handle.is_null() {
        return None;
    }
    Some(Unicorn {
        query: sym(handle, "uc_query")?,
        reg_write: sym(handle, "uc_reg_write")?,
        reg_read: sym(handle, "uc_reg_read")?,
        mem_write: sym(handle, "uc_mem_write")?,
        mem_read: sym(handle, "uc_mem_read")?,
        emu_start: sym(handle, "uc_emu_start")?,
        emu_stop: sym(handle, "uc_emu_stop")?,
        hook_add: sym(handle, "uc_hook_add")?,
        hook_del: sym(handle, "uc_hook_del")?,
        context_alloc: sym(handle, "uc_context_alloc")?,
        context_save: sym(handle, "uc_context_save")?,
        context_restore: sym(handle, "uc_context_restore")?,
        context_reg_read: sym(handle, "uc_context_reg_read")?,
        free: sym(handle, "uc_free")?,
    })
}

/// Resolve the API of unicorn out of the library that the unicorn package loaded, once. unicorn is optional: without
/// the package, or with a library that lacks one of the functions, there is no API and this returns None.
pub fn init(py: Python<'_>) -> PyResult<Option<Unicorn>> {
    if let Some(unicorn) = UNICORN.get() {
        return Ok(*unicorn);
    }
    let path = match py.import("unicorn.unicorn_py3.unicorn") {
        Ok(module) => Some(
            module
                .getattr("uclib")?
                .getattr("_name")?
                .extract::<String>()?,
        ),
        Err(e) if e.is_instance_of::<PyImportError>(py) => None,
        Err(e) => return Err(e),
    };
    Ok(*UNICORN.get_or_init(|| path.and_then(|path| resolve(&path))))
}

pub fn get() -> Option<Unicorn> {
    UNICORN.get().copied().flatten()
}
