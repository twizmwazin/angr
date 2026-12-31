//! What an ``Intrinsic`` expression names.
//!
//! An intrinsic is the target of a call that does not go through an address. It
//! is not free-form text: it is one of a closed set of intrinsics and
//! builtins, or a named entity of a known category.

use std::borrow::Cow;

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use serde::{Deserialize, Serialize};

/// Declares a fieldless pyclass enum whose variants each have a display name.
macro_rules! named_enum {
    ($(#[$meta:meta])* $ty:ident, $pyname:literal { $($variant:ident = $name:literal,)* }) => {
        $(#[$meta])*
        #[pyclass(eq, eq_int, hash, frozen, from_py_object, module = "angr.rustylib.ailment", name = $pyname)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $ty {
            $($variant,)*
        }

        impl $ty {
            pub const ALL: &[$ty] = &[$($ty::$variant,)*];

            pub fn name(self) -> &'static str {
                match self {
                    $($ty::$variant => $name,)*
                }
            }

            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($name => Some($ty::$variant),)*
                    _ => None,
                }
            }
        }

        #[pymethods]
        impl $ty {
            /// The name this is rendered as.
            #[getter(name)]
            fn py_name(&self) -> &'static str {
                self.name()
            }

            /// The member rendered as ``name``, or None.
            #[staticmethod]
            #[pyo3(name = "from_name")]
            fn py_from_name(name: &str) -> Option<Self> {
                Self::from_name(name)
            }
        }
    };
}

named_enum! {
    /// A compiler intrinsic, CPU helper or library routine that the
    /// decompiler itself introduces or recognizes by name.
    Builtin, "Builtin" {
        Memcpy = "memcpy",
        Memset = "memset",
        Strcpy = "strcpy",
        Strncpy = "strncpy",
        Strlen = "strlen",
        Wcslen = "wcslen",
        Wcscpy = "wcscpy",
        Wcsncpy = "wcsncpy",
        Malloc = "malloc",
        Alloca = "alloca",
        Isnan = "isnan",
        Signbit = "signbit",
        MmMovemaskPs = "_mm_movemask_ps",
        MmMovemaskPd = "_mm_movemask_pd",
        Mm256MovemaskPs = "_mm256_movemask_ps",
        Mm256MovemaskPd = "_mm256_movemask_pd",
        InitStr = "init_str",
        Cfadd = "__CFADD__",
        Ofadd = "__OFADD__",
        Ofsub = "__OFSUB__",
        Ofumul = "__OFUMUL__",
        Ofsmul = "__OFSMUL__",
        Readeflags = "__readeflags",
        Fxam = "__fxam",
        MmGetcsr = "_mm_getcsr",
        Fnstcw = "__fnstcw",
        NtGetCurrentTeb = "NtGetCurrentTeb",
        NtGetCurrentPeb = "NtGetCurrentPeb",
        BuiltinBswap16 = "__builtin_bswap16",
        BuiltinBswap32 = "__builtin_bswap32",
        BuiltinBswap64 = "__builtin_bswap64",
        InterlockedExchange8 = "InterlockedExchange8",
        InterlockedExchange16 = "InterlockedExchange16",
        InterlockedExchange = "InterlockedExchange",
        InterlockedExchange64 = "InterlockedExchange64",
        InterlockedCompareExchange16 = "InterlockedCompareExchange16",
        InterlockedCompareExchange = "InterlockedCompareExchange",
        InterlockedCompareExchange64 = "InterlockedCompareExchange64",
        InterlockedCompareExchange128 = "InterlockedCompareExchange128",
        InterlockedIncrement16 = "InterlockedIncrement16",
        InterlockedIncrement = "InterlockedIncrement",
        InterlockedIncrement64 = "InterlockedIncrement64",
        InterlockedDecrement16 = "InterlockedDecrement16",
        InterlockedDecrement = "InterlockedDecrement",
        InterlockedDecrement64 = "InterlockedDecrement64",
        InterlockedExchangeAdd = "InterlockedExchangeAdd",
        InterlockedExchangeAdd64 = "InterlockedExchangeAdd64",
        AtomicExchange = "atomic_exchange",
        AtomicCompareExchange = "atomic_compare_exchange",
        AtomicExchangeAdd = "atomic_exchange_add",
        AtomicFetchAdd = "atomic_fetch_add",
        AtomicFetchSub = "atomic_fetch_sub",
        AtomicFetchOr = "atomic_fetch_or",
        AtomicFetchAnd = "atomic_fetch_and",
        AtomicFetchXor = "atomic_fetch_xor",
        AtomicFetchDec = "atomic_fetch_dec",
        Cpuid = "__cpuid",
        MmMfence = "_mm_mfence",
        Rdtsc = "__rdtsc",
        Writecr0 = "__writecr0",
        Fldenv = "__fldenv",
        Fninit = "__fninit",
        Fnsave = "__fnsave",
        Fnstenv = "__fnstenv",
        Frstor = "__frstor",
        Fxrstor = "__fxrstor",
        Fxsave = "__fxsave",
        Lgdt = "__lgdt",
        Lidt = "__lidt",
        Sgdt = "__sgdt",
        Sidt = "__sidt",
        XrstorMxcsr = "__xrstor_mxcsr",
        XrstorX87 = "__xrstor_x87",
        XsaveMxcsr = "__xsave_mxcsr",
        XsaveX87 = "__xsave_x87",
        Inbyte = "__inbyte",
        Inword = "__inword",
        Indword = "__indword",
        Outbyte = "__outbyte",
        Outword = "__outword",
        Outdword = "__outdword",
        Dmb = "__DMB",
        Dsb = "__DSB",
        Isb = "__ISB",
        DisableIrq = "__disable_irq",
        EnableIrq = "__enable_irq",
        DisableFaultIrq = "__disable_fault_irq",
        EnableFaultIrq = "__enable_fault_irq",
    }
}

named_enum! {
    /// A Go builtin or a piece of Go syntax that is modelled as a call.
    GoBuiltin, "GoBuiltin" {
        Slice = "[:]",
        Make = "make",
        New = "new",
        Len = "len",
        Append = "append",
        Copy = "copy",
        Concat = "+",
        Panic = "panic",
        Recover = "recover",
        Clear = "clear",
        Close = "close",
        Delete = "delete",
        Defer = "defer",
        Go = "go",
        ChanRecv = "chanrecv",
        ChanSend = "chansend",
        MapAssign = "mapassign",
        MapIndex = "mapindex",
        Closure = "closure",
        TypeAssert = "typeassert",
    }
}

/// What an ``Intrinsic`` expression names.
#[pyclass(
    eq,
    hash,
    frozen,
    module = "angr.rustylib.ailment",
    name = "IntrinsicId"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IntrinsicId {
    /// An [`Builtin`]. Python passes and reads the member itself.
    Builtin { value: Builtin },
    /// A [`GoBuiltin`]. Python passes and reads the member itself.
    GoBuiltin { value: GoBuiltin },
    /// A function known only by its name, such as a library function with
    /// no address in the binary. A name that an [`Builtin`] has becomes
    /// that intrinsic.
    Function { name: String },
    /// A Go type used as a conversion or a composite literal.
    GoType { name: String },
    /// The call that a known-pattern template outlines to.
    Pattern { name: String },
    /// The callee that deduplicated code is merged into.
    Dedup { name: String },
    /// A function outlined from the code at ``addr``.
    Outlined { addr: u64 },
    /// A read of the system register ``name``.
    SysRegRead { name: String },
    /// A write of the system register ``name``.
    SysRegWrite { name: String },
    /// A macro, as the target of a macro expression.
    Macro { name: String },
}

impl IntrinsicId {
    /// The name this is rendered as.
    pub fn name(&self) -> Cow<'_, str> {
        match self {
            IntrinsicId::Builtin { value } => Cow::Borrowed(value.name()),
            IntrinsicId::GoBuiltin { value } => Cow::Borrowed(value.name()),
            IntrinsicId::Function { name }
            | IntrinsicId::GoType { name }
            | IntrinsicId::Pattern { name }
            | IntrinsicId::Dedup { name }
            | IntrinsicId::Macro { name } => Cow::Borrowed(name),
            IntrinsicId::Outlined { addr } => Cow::Owned(format!("outlined_func_{addr:x}")),
            IntrinsicId::SysRegRead { name } => Cow::Owned(format!("__get_{name}")),
            IntrinsicId::SysRegWrite { name } => Cow::Owned(format!("__set_{name}")),
        }
    }

    /// One representation per intrinsic: a ``Function`` that names an
    /// intrinsic is that intrinsic.
    pub fn canonical(self) -> Self {
        match &self {
            IntrinsicId::Function { name } => match Builtin::from_name(name) {
                Some(value) => IntrinsicId::Builtin { value },
                None => self,
            },
            _ => self,
        }
    }

    /// Accepts an ``IntrinsicId``, a ``Builtin`` or a ``GoBuiltin``.
    pub fn from_py(ob: &Bound<'_, PyAny>) -> PyResult<Self> {
        if let Ok(value) = ob.extract::<Builtin>() {
            Ok(IntrinsicId::Builtin { value })
        } else if let Ok(value) = ob.extract::<GoBuiltin>() {
            Ok(IntrinsicId::GoBuiltin { value })
        } else if let Ok(id) = ob.cast::<IntrinsicId>() {
            Ok(id.get().clone().canonical())
        } else {
            Err(PyTypeError::new_err(
                "expected a Builtin, a GoBuiltin or an IntrinsicId",
            ))
        }
    }

    /// The inverse of [`IntrinsicId::from_py`]: an intrinsic or a Go builtin
    /// is returned as the member itself.
    pub fn to_py<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        match self {
            IntrinsicId::Builtin { value } => Ok(Bound::new(py, *value)?.into_any()),
            IntrinsicId::GoBuiltin { value } => Ok(Bound::new(py, *value)?.into_any()),
            _ => Ok(self.clone().into_pyobject(py)?.into_any()),
        }
    }
}

#[pymethods]
impl IntrinsicId {
    /// The name this is rendered as.
    #[getter(name)]
    fn py_name(&self) -> String {
        self.name().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for &i in Builtin::ALL {
            assert_eq!(Builtin::from_name(i.name()), Some(i));
        }
        for &b in GoBuiltin::ALL {
            assert_eq!(GoBuiltin::from_name(b.name()), Some(b));
        }
    }

    #[test]
    fn function_named_as_an_intrinsic_is_the_intrinsic() {
        let f = IntrinsicId::Function {
            name: "memcpy".to_string(),
        };
        assert_eq!(
            f.canonical(),
            IntrinsicId::Builtin {
                value: Builtin::Memcpy
            }
        );
    }
}
