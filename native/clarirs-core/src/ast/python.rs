//! Converts an [`AstRef`] to and from Python. The wrapper classes live in the
//! bindings crate, which registers how to read and build one.

use std::sync::OnceLock;

use pyo3::{Borrowed, Bound, FromPyObject, IntoPyObject, PyAny, PyErr, PyResult, Python};

use super::AstRef;

pub type Extract = for<'a, 'py> fn(Borrowed<'a, 'py, PyAny>) -> PyResult<AstRef<'static>>;
pub type Wrap = for<'py> fn(Python<'py>, AstRef<'static>) -> PyResult<Bound<'py, PyAny>>;

static CONVERSIONS: OnceLock<(Extract, Wrap)> = OnceLock::new();

/// Set the functions the conversions delegate to. The first call wins.
pub fn register_ast_conversions(extract: Extract, wrap: Wrap) {
    let _ = CONVERSIONS.set((extract, wrap));
}

fn conversions() -> &'static (Extract, Wrap) {
    CONVERSIONS.get().expect("AST conversions not registered")
}

impl<'a, 'py> FromPyObject<'a, 'py> for AstRef<'static> {
    type Error = PyErr;

    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        (conversions().0)(obj)
    }
}

impl<'py> IntoPyObject<'py> for AstRef<'static> {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        (conversions().1)(py, self)
    }
}
