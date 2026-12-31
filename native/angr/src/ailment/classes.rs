//! The per-variant Python classes of AIL expressions and statements.
//!
//! All node data lives in the `Expression` and `Statement` pyclasses. Each
//! variant (`Const`, `Assignment`, ...) also has a data-less subclass, so
//! that `isinstance` on the Python side is a plain type check. A node's
//! variant never changes, so the class picked when it is handed to Python
//! stays right.

use pyo3::prelude::*;
use pyo3::{PyClass, PyClassInitializer};

/// A Python class of AIL nodes: `Root` (`Expression` or `Statement`) or one
/// of its subclasses.
pub trait AilClass: PyClass {
    type Root: PyClass;
    fn init(root: Self::Root) -> PyClassInitializer<Self>;
}

/// Materialize `root` as an instance of its subclass `C`.
pub fn bound<C: AilClass>(py: Python<'_>, root: C::Root) -> PyResult<Bound<'_, C::Root>> {
    let obj = Bound::new(py, C::init(root))?.into_any();
    // SAFETY: an `AilClass` is `Root` or a subclass of it.
    Ok(unsafe { obj.cast_into_unchecked() })
}

/// Declare the class `$name`, deriving from `$base`; `subclass` lets it be a
/// base itself. `=> ctor(args; keyword-only args)` gives it a constructor
/// that takes `idx` (`None` is 0), the arguments and `**tags`, and forwards
/// them to `Root::ctor`. A trailing `{ .. }` adds `#[pymethods]` items.
macro_rules! ail_class {
    (
        $(#[$meta:meta])*
        $name:ident : $base:ident $(, $sub:ident)?
        $(=> $ctor:ident(
            $($p:ident : $t:ty $(= $d:expr)?),*
            $(; $($kp:ident : $kt:ty $(= $kd:expr)?),*)?
        ))?
        $({ $($extra:tt)* })?
    ) => {
        $(#[$meta])*
        #[pyclass(module = "angr.rustylib.ailment", extends = $base, frozen $(, $sub)?)]
        pub struct $name;

        impl $crate::ailment::classes::AilClass for $name {
            type Root = <$base as $crate::ailment::classes::AilClass>::Root;
            fn init(root: Self::Root) -> PyClassInitializer<Self> {
                <$base as $crate::ailment::classes::AilClass>::init(root).add_subclass($name)
            }
        }

        #[pymethods]
        impl $name {
            $(
                #[new]
                #[pyo3(signature = (idx $(, $p $(= $d)?)* $(, * $(, $kp $(= $kd)?)*)?, **tags))]
                fn new(
                    idx: Option<i64>
                    $(, $p: $t)*
                    $($(, $kp: $kt)*)?,
                    tags: Option<Tags>,
                ) -> PyResult<PyClassInitializer<Self>> {
                    use $crate::ailment::classes::AilClass;
                    let root = <Self as AilClass>::Root::$ctor(
                        idx.unwrap_or(0) $(, $p)* $($(, $kp)*)?, tags
                    )?;
                    Ok(Self::init(root))
                }
            )?
            $($($extra)*)?
        }
    };
}

/// Tie `$root` to its classes: the abstract ones, then one per `$kind`
/// variant, of the same name. Every `$root` that Rust hands to Python
/// becomes an instance of the class for its variant.
macro_rules! ail_variants {
    ($root:ident . $field:ident, $kind:ident, [$($abs:ident),*], $($c:ident),+ $(,)?) => {
        impl $crate::ailment::classes::AilClass for $root {
            type Root = Self;
            fn init(root: Self) -> PyClassInitializer<Self> {
                root.into()
            }
        }

        impl $root {
            /// Materialize as an instance of the class for this variant.
            pub fn into_bound(self, py: Python<'_>) -> PyResult<Bound<'_, Self>> {
                use $crate::ailment::classes::bound;
                match self.$field.kind() {
                    $($kind::$c => bound::<$c>(py, self),)+
                }
            }

            /// Add the class and its subclasses to the module. `_kind` on
            /// a variant's class is the variant.
            pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
                m.add_class::<Self>()?;
                $(m.add_class::<$abs>()?;)*
                $(
                    m.add_class::<$c>()?;
                    m.py().get_type::<$c>().setattr("_kind", $kind::$c)?;
                )+
                Ok(())
            }
        }

        impl<'py> IntoPyObject<'py> for $root {
            type Target = Self;
            type Output = Bound<'py, Self>;
            type Error = PyErr;

            fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
                self.into_bound(py)
            }
        }
    };
}

pub(crate) use {ail_class, ail_variants};
