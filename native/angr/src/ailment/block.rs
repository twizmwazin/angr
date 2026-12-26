//! Block class.

use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyTuple, PyType};

use crate::ailment::ail_stmt::{AilStatement, Statement, StmtInner};
use crate::ailment::hash_of;
use crate::ailment::ssa::BlockDefUse;

/// The items of ``statements`` as a tuple; ``None`` is no statements. An exact tuple is shared, not copied.
fn statements_tuple<'py>(
    py: Python<'py>,
    statements: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyTuple>> {
    let Some(statements) = statements.filter(|s| !s.is_none()) else {
        return Ok(PyTuple::empty(py));
    };
    if let Ok(tuple) = statements.cast_exact::<PyTuple>() {
        return Ok(tuple.clone());
    }
    if let Ok(list) = statements.cast_exact::<PyList>() {
        return Ok(list.to_tuple());
    }
    Ok(py
        .get_type::<PyTuple>()
        .call1((statements,))?
        .cast_into::<PyTuple>()?)
}

/// Whether two tuples hold the same objects in the same order.
fn same_items(a: &Bound<'_, PyTuple>, b: &Bound<'_, PyTuple>) -> bool {
    a.is(b)
        || (a.len() == b.len()
            && a.iter_borrowed()
                .zip(b.iter_borrowed())
                .all(|(x, y)| x.is(&*y)))
}

/// An AIL block. Blocks are immutable from Python, down to the ``statements`` tuple: ``copy_with()`` makes a changed
/// block. The memoized hash and def/use lists therefore never go stale.
#[pyclass(
    name = "Block",
    module = "angr.rustylib.ailment",
    subclass,
    frozen,
    from_py_object
)]
#[derive(Debug)]
pub struct Block {
    #[pyo3(get)]
    pub addr: i64,
    #[pyo3(get)]
    pub original_size: Option<i64>,
    #[pyo3(get)]
    pub statements: Py<PyTuple>,
    #[pyo3(get)]
    pub idx: i64,
    pub cached_hash: OnceLock<i64>,
    /// Memoized def/use lists (see ``ssa.rs``).
    pub defuse: OnceLock<Arc<BlockDefUse>>,
}

/// ``hash((Block, self.addr, self.idx))`` -- the "Block" marker keeps
/// block hashes from clustering with expression / statement hashes in
/// mixed-key dicts. Statements are deliberately excluded, matching the
/// legacy Python ``Block.__hash__``.
impl Hash for Block {
    fn hash<H: Hasher>(&self, h: &mut H) {
        "Block".hash(h);
        self.addr.hash(h);
        self.idx.hash(h);
    }
}

impl Clone for Block {
    fn clone(&self) -> Self {
        Python::attach(|py| self.clone_ref(py))
    }
}

impl Block {
    pub fn from_parts(
        addr: i64,
        original_size: Option<i64>,
        statements: Bound<'_, PyTuple>,
        idx: i64,
    ) -> Self {
        Self {
            addr,
            original_size,
            statements: statements.unbind(),
            idx,
            cached_hash: OnceLock::new(),
            defuse: OnceLock::new(),
        }
    }

    fn clone_ref(&self, py: Python<'_>) -> Self {
        Self {
            addr: self.addr,
            original_size: self.original_size,
            statements: self.statements.clone_ref(py),
            idx: self.idx,
            cached_hash: self.cached_hash.clone(),
            defuse: self.defuse.clone(),
        }
    }

    /// A copy with other statements. When they are the very statements of this block, in order, the copy keeps the
    /// memoized def/use lists: rebuilding the statements of a block without changing them is common.
    fn with_statements(&self, statements: &Bound<'_, PyAny>) -> PyResult<Self> {
        let py = statements.py();
        let statements = statements_tuple(py, Some(statements))?;
        let mut new = self.clone_ref(py);
        if !same_items(&statements, self.statements.bind(py)) {
            new.statements = statements.unbind();
            new.defuse = OnceLock::new();
        }
        Ok(new)
    }
}

#[pymethods]
impl Block {
    #[new]
    #[pyo3(signature = (addr, original_size=None, statements=None, idx=0))]
    fn new(
        py: Python<'_>,
        addr: i64,
        original_size: Option<i64>,
        statements: Option<Bound<'_, PyAny>>,
        idx: i64,
    ) -> PyResult<Self> {
        let statements = statements_tuple(py, statements.as_ref())?;
        Ok(Self::from_parts(addr, original_size, statements, idx))
    }

    /// ``copy(statements=None)`` -- a copy, with other statements if they are given.
    #[pyo3(signature = (statements=None))]
    fn copy(&self, py: Python<'_>, statements: Option<Bound<'_, PyAny>>) -> PyResult<Self> {
        match statements {
            Some(s) if !s.is_none() => self.with_statements(&s),
            _ => Ok(self.clone_ref(py)),
        }
    }

    /// ``copy_with(**fields)`` -- a copy with the given fields replaced: ``addr``, ``original_size``,
    /// ``statements`` or ``idx``. Blocks are immutable, so this is how a changed block is made.
    #[pyo3(signature = (**fields))]
    fn copy_with(&self, py: Python<'_>, fields: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let mut new = self.clone_ref(py);
        for (key, value) in fields.into_iter().flat_map(|fields| fields.iter()) {
            let name: String = key.extract()?;
            match name.as_str() {
                "statements" => new = new.with_statements(&value)?,
                "original_size" => new.original_size = value.extract()?,
                "addr" | "idx" => {
                    let field = if name == "addr" {
                        &mut new.addr
                    } else {
                        &mut new.idx
                    };
                    let value = value.extract()?;
                    if *field != value {
                        *field = value;
                        // both depend on the address and the index
                        new.cached_hash = OnceLock::new();
                        new.defuse = OnceLock::new();
                    }
                }
                _ => {
                    return Err(PyTypeError::new_err(format!(
                        "Block.copy_with() got an unexpected field '{name}'"
                    )));
                }
            }
        }
        Ok(new)
    }

    fn deep_copy(&self, py: Python<'_>, manager: &Bound<'_, PyAny>) -> PyResult<Self> {
        let new_list = PyList::empty(py);
        for stmt in self.statements.bind(py).iter() {
            if stmt.is_none() {
                new_list.append(&stmt)?;
            } else {
                let st = stmt.cast::<Statement>()?;
                new_list.append(st.borrow().stmt.deep_copy_ail_stmt(manager)?)?;
            }
        }
        Ok(Self::from_parts(
            self.addr,
            self.original_size,
            new_list.to_tuple(),
            self.idx,
        ))
    }

    /// The number of phi assignments. They sit together at the start of a block, after any leading labels, so
    /// the scan stops at the first statement that is neither.
    #[getter]
    fn phi_stmt_count(&self, py: Python<'_>) -> usize {
        let mut count = 0;
        for stmt in self.statements.bind(py).iter() {
            let Ok(stmt) = stmt.cast::<Statement>() else {
                break;
            };
            let stmt = &stmt.borrow().stmt;
            if stmt.is_phi_assignment() {
                count += 1;
            } else if count != 0 || !matches!(stmt.inner, StmtInner::Label { .. }) {
                break;
            }
        }
        count
    }

    /// The number of statements that are not phi assignments.
    #[getter]
    fn non_phi_stmt_count(&self, py: Python<'_>) -> usize {
        self.statements.bind(py).len() - self.phi_stmt_count(py)
    }

    #[getter]
    fn sort_key(&self) -> (i64, i64) {
        (self.addr, self.idx)
    }

    fn __lt__(&self, other: &Self) -> bool {
        self.sort_key() < other.sort_key()
    }

    fn __repr__(self_: PyRef<'_, Self>) -> PyResult<String> {
        let py = self_.py();
        let n = self_.statements.bind(py).len();
        Ok(match self_.idx {
            0 => format!("<AILBlock {:#x} of {} statements>", self_.addr, n),
            i => format!("<AILBlock {:#x}.{} of {} statements>", self_.addr, i, n),
        })
    }

    #[pyo3(signature = (indent=0))]
    fn dbg_repr(self_: PyRef<'_, Self>, indent: usize) -> PyResult<String> {
        let py = self_.py();
        let indent_str = " ".repeat(indent);
        let mut s = match self_.idx {
            0 => format!("{indent_str}## Block {:x}\n", self_.addr),
            i => format!("{indent_str}## Block {:x}.{}\n", self_.addr, i),
        };
        let stmts = self_.statements.bind(py);
        let mut parts = Vec::with_capacity(stmts.len());
        for (i, stmt) in stmts.iter().enumerate() {
            // Native `ins_addr` read off the statement's tags (now a plain
            // field), avoiding a `getattr("tags")` + `tags.get(...)` round-trip.
            let ins_addr = stmt
                .cast::<Statement>()
                .ok()
                .and_then(|st| st.borrow().stmt.header.tags.ins_addr)
                .unwrap_or(0);
            parts.push(format!(
                "{indent_str}{i:02} | {ins_addr:#x} | {}",
                stmt.str()?
            ));
        }
        s.push_str(&parts.join("\n"));
        s.push('\n');
        Ok(s)
    }

    fn pp(self_: PyRef<'_, Self>) -> PyResult<()> {
        let s = Self::dbg_repr(self_, 0)?;
        println!("{s}");
        Ok(())
    }

    fn __str__(self_: PyRef<'_, Self>) -> String {
        match self_.idx {
            0 => format!("<AILBlock {:#x}>", self_.addr),
            i => format!("<AILBlock {:#x}.{}>", self_.addr, i),
        }
    }

    fn __eq__(slf: Bound<'_, Self>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        let py = slf.py();
        if slf.is(other) {
            return Ok(true);
        }
        if !py.get_type::<Block>().is(other.get_type()) {
            return Ok(false);
        }
        let s = slf.borrow();
        let o = other.cast::<Block>()?.borrow();
        if s.addr != o.addr || s.idx != o.idx {
            return Ok(false);
        }
        s.statements.bind(py).as_any().eq(o.statements.bind(py))
    }

    fn likes(slf: Bound<'_, Self>, other: &Bound<'_, Self>) -> PyResult<bool> {
        let py = slf.py();
        let s = slf.borrow();
        let o = other.borrow();
        let sa = s.statements.bind(py);
        let ob = o.statements.bind(py);
        if sa.len() != ob.len() {
            return Ok(false);
        }
        for (xa, xb) in sa.iter().zip(ob.iter()) {
            // `Block.statements` only holds AIL Statements; compare via the native `AilStatement::likes` directly.
            if !xa
                .cast::<Statement>()?
                .borrow()
                .stmt
                .likes(&xb.cast::<Statement>()?.borrow().stmt)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn __hash__(&self) -> i64 {
        if let Some(&h) = self.cached_hash.get() {
            return h;
        }
        let h = hash_of(self);
        let _ = self.cached_hash.set(h);
        h
    }

    fn __copy__<'py>(slf: Bound<'py, Self>) -> PyResult<Py<PyAny>> {
        Ok(slf.call_method0("copy")?.unbind())
    }

    // --- Byte serialization --------------------------------------------

    /// Postcard-encode the full Block state -- ``(addr, original_size,
    /// idx, statements)``, with statements embedded as their
    /// [`AilStatement`] payloads. ``cached_hash`` is transient and is
    /// recomputed after ``from_bytes``. Every statement must be an AIL
    /// ``Statement``; anything else raises ``TypeError``.
    pub fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let stmt_list = self.statements.bind(py);
        let mut stmts: Vec<AilStatement> = Vec::with_capacity(stmt_list.len());
        for item in stmt_list.iter() {
            let st = item.cast::<Statement>().map_err(|_| {
                PyTypeError::new_err(format!(
                    "Block.to_bytes: statements must all be AIL Statements, got {}",
                    item.get_type()
                ))
            })?;
            stmts.push(st.borrow().stmt.clone());
        }
        let payload = (self.addr, self.original_size, self.idx, stmts);
        let bytes = postcard::to_stdvec(&payload)
            .map_err(|e| PyTypeError::new_err(format!("serialize: {}", e)))?;
        Ok(PyBytes::new(py, &bytes))
    }

    /// Inverse of ``to_bytes``.
    #[classmethod]
    pub fn from_bytes<'py>(
        _cls: &Bound<'_, pyo3::types::PyType>,
        py: Python<'py>,
        data: &[u8],
    ) -> PyResult<Py<Block>> {
        let (addr, original_size, idx, stmts): (i64, Option<i64>, i64, Vec<AilStatement>) =
            postcard::from_bytes(data)
                .map_err(|e| PyTypeError::new_err(format!("deserialize: {}", e)))?;
        let stmts = PyTuple::new(py, stmts)?;
        Py::new(py, Self::from_parts(addr, original_size, stmts, idx))
    }

    #[expect(clippy::type_complexity)]
    fn __reduce__<'py>(
        slf: Bound<'py, Self>,
    ) -> PyResult<(
        Bound<'py, PyType>,
        (i64, Option<i64>, Bound<'py, PyTuple>, i64),
    )> {
        let py = slf.py();
        let cls = slf.get_type();
        let s = slf.borrow();
        let stmts = s.statements.bind(py).clone();
        Ok((cls, (s.addr, s.original_size, stmts, s.idx)))
    }
}
