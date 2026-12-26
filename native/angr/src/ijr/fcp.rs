//! `FastConstantPropagation` (angr/analyses/fcp/fcp.py) over the Rust VEX view, with the same replacements.
//!
//! Python values map to `Val`: ints are [`INT_BITS`]-bit [`BitVec`]s, `SpOffset` is `Val::Sp`, and everything else that is not
//! None (the `SV` a stack load returns, float constants) is `Val::Opaque`. The replacement table is keyed like the
//! Python one: `CodeLocation(block.addr, stmt_idx, ins_addr)` -> `{VEXTmp | VEXReg: int}`, insertion-ordered,
//! last write wins.

use std::rc::Rc;

use indexmap::IndexMap;
use pyo3::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use super::cx::{IrSpec, ResolveCx};
use crate::ailment::vex_ffi::{
    self, ICO_F32, ICO_F32I, ICO_F64, ICO_F64I, ICO_U128, ICO_V128, ICO_V256, ICO_V512,
};
use crate::function_graph::NodeKind;
use crate::recovery_functions::RecoveryFunctions;
use crate::shared_borrow::SharedBorrow;
use crate::vexir::{Expr, ExprId, IrConst, Stmt, VexIrsb, op_name};
use crate::vexlift::jumpkind_name;
use clarirs_num::BitVec;

/// The `ins_addr` of a `CodeLocation`. `NONE` is Python's -1, which is the value before the first IMark of a block.
/// We pack it into 12 bytes so that `CodeLoc` stays at 24 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(Rust, packed(4))]
pub struct InsAddr {
    /// 0 when `known` is false.
    addr: u64,
    known: bool,
}

impl InsAddr {
    pub const NONE: InsAddr = InsAddr {
        addr: 0,
        known: false,
    };

    pub const fn new(addr: u64) -> Self {
        InsAddr { addr, known: true }
    }

    pub const fn get(self) -> Option<u64> {
        if self.known { Some(self.addr) } else { None }
    }
}

impl<'py> FromPyObject<'_, 'py> for InsAddr {
    type Error = PyErr;

    /// Python's -1 is `NONE` and an integer in 0..2^64 is an address. We raise for every other object.
    fn extract(obj: Borrowed<'_, 'py, PyAny>) -> Result<Self, Self::Error> {
        match obj.extract::<u64>() {
            Ok(addr) => Ok(InsAddr::new(addr)),
            Err(e) => match obj.extract::<i64>() {
                Ok(-1) => Ok(InsAddr::NONE),
                _ => Err(e),
            },
        }
    }
}

impl<'py> IntoPyObject<'py> for InsAddr {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok(match self.get() {
            Some(addr) => addr.into_pyobject(py)?.into_any(),
            None => (-1i64).into_pyobject(py)?.into_any(),
        })
    }
}

/// `CodeLocation(block_addr, stmt_idx, ins_addr=ins_addr)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CodeLoc {
    pub block_addr: u64,
    pub stmt_idx: i32,
    pub ins_addr: InsAddr,
}

impl CodeLoc {
    pub const fn new(block_addr: u64, stmt_idx: i32, ins_addr: InsAddr) -> Self {
        CodeLoc {
            block_addr,
            stmt_idx,
            ins_addr,
        }
    }
}

/// The Python tuple `(block_addr, stmt_idx, ins_addr)`.
impl<'py> IntoPyObject<'py> for CodeLoc {
    type Target = pyo3::types::PyTuple;
    type Output = Bound<'py, pyo3::types::PyTuple>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        (self.block_addr, self.stmt_idx, self.ins_addr).into_pyobject(py)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Var {
    /// `VEXTmp(tmp)`
    Tmp(u32),
    /// `VEXReg(offset, size)`
    Reg(i32, u32),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FcpTable {
    pub entries: IndexMap<CodeLoc, IndexMap<Var, BitVec>>,
}

impl FcpTable {
    fn put(&mut self, loc: CodeLoc, var: Var, v: BitVec) {
        self.entries.entry(loc).or_default().insert(var, v);
    }

    pub fn get(&self, loc: &CodeLoc, var: &Var) -> Option<BitVec> {
        self.entries.get(loc)?.get(var).cloned()
    }
}

/// The width of the ints of the constant propagations: they stand for Python ints, and VEX values are at most V256
/// wide.
pub(super) const INT_BITS: u32 = 256;

const SAME_WIDTH: &str = "the ints of the propagation are all INT_BITS wide";

pub(super) fn int(v: u64) -> BitVec {
    BitVec::from((v, INT_BITS))
}

/// Little-endian bytes, at most `INT_BITS / 8`.
pub(super) fn int_from_le_bytes(b: &[u8]) -> Option<BitVec> {
    (b.len() * 8 <= INT_BITS as usize)
        .then(|| BitVec::from((num_bigint::BigUint::from_bytes_le(b), INT_BITS)))
}

pub(super) fn int_to_u64(v: &BitVec) -> Option<u64> {
    u64::try_from(v.to_biguint()).ok()
}

/// The low `n` little-endian bytes.
fn int_to_le_bytes(v: &BitVec, n: usize) -> Vec<u8> {
    let mut bytes = v.to_biguint().to_bytes_le();
    bytes.resize(n, 0);
    bytes
}

pub(super) fn wrapping_add(a: &BitVec, b: &BitVec) -> BitVec {
    (a.clone() + b.clone()).expect(SAME_WIDTH)
}

pub(super) fn wrapping_sub(a: &BitVec, b: &BitVec) -> BitVec {
    (a.clone() - b.clone()).expect(SAME_WIDTH)
}

/// `v & ((1 << bits) - 1)`.
pub(super) fn mask(v: &BitVec, bits: u32) -> BitVec {
    if bits == 0 {
        BitVec::zeros(INT_BITS)
    } else if bits >= INT_BITS {
        v.clone()
    } else {
        v.extract(0, bits - 1)
            .and_then(|low| low.zero_extend(INT_BITS - bits))
            .expect(SAME_WIDTH)
    }
}

/// `v` as a Python int.
pub(super) fn int_to_py<'py>(
    py: Python<'py>,
    v: &BitVec,
) -> PyResult<Bound<'py, pyo3::types::PyInt>> {
    v.to_biguint().into_pyobject(py)
}

/// A Python value of the propagation.
#[derive(Clone, Debug, PartialEq)]
enum Val {
    Int(BitVec),
    Sp { bits: u32, off: u64, is_base: bool },
    Opaque,
}

/// `SV(value, bits)`
#[derive(Clone, Debug, PartialEq)]
struct Sv {
    value: BitVec,
    bits: u32,
}

/// `FCPState` without tmps (they live per block).
#[derive(Clone, Debug, Default, PartialEq)]
struct State {
    regs: FxHashMap<i64, Sv>,
    stack: FxHashMap<u64, Sv>,
    sp: u64,
    bp: u64,
}

fn overlaps(off: i128, len: i128, offset: i128, size: i128) -> bool {
    (off <= offset && offset < off + len) || (offset <= off && off < offset + size)
}

impl State {
    fn register_read(&self, offset: i64, size: u32) -> Option<BitVec> {
        let v = self.regs.get(&offset)?;
        (v.bits == size * 8).then(|| v.value.clone())
    }

    fn register_written(&mut self, offset: i64, size: u32, value: Option<BitVec>) {
        match value {
            Some(v) => {
                self.regs.insert(
                    offset,
                    Sv {
                        value: v,
                        bits: size * 8,
                    },
                );
            }
            None => self.regs.retain(|&off, v| {
                !overlaps(
                    off as i128,
                    (v.bits / 8) as i128,
                    offset as i128,
                    size as i128,
                )
            }),
        }
    }

    fn stack_written(&mut self, offset: u64, size: u32, value: Option<BitVec>) {
        match value {
            Some(v) => {
                self.stack.insert(
                    offset,
                    Sv {
                        value: v,
                        bits: size * 8,
                    },
                );
            }
            None => self.stack.retain(|&off, v| {
                !overlaps(
                    off as i128,
                    (v.bits / 8) as i128,
                    offset as i128,
                    size as i128,
                )
            }),
        }
    }

    /// `_merge_states`: registers and stack slots that agree everywhere; the maximum sp and bp (starting at 0).
    fn meet(states: &[Rc<State>]) -> Rc<State> {
        let first = &states[0];
        let others: Vec<&Rc<State>> = states[1..]
            .iter()
            .filter(|s| !Rc::ptr_eq(s, first))
            .collect();
        if others.is_empty() {
            return first.clone();
        }
        let mut out = State {
            regs: first.regs.clone(),
            stack: first.stack.clone(),
            sp: first.sp,
            bp: first.bp,
        };
        for s in others {
            out.regs.retain(|k, v| s.regs.get(k) == Some(v));
            out.stack.retain(|k, v| s.stack.get(k) == Some(v));
            out.sp = out.sp.max(s.sp);
            out.bp = out.bp.max(s.bp);
        }
        Rc::new(out)
    }
}

/// What a load may read (FCP's `load_callback`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadPolicy {
    /// `PropagatorLoadCallback.propagator_load_callback`
    Propagator,
}

/// Why a propagation cannot be reproduced in Rust; the caller hands the call to Python.
pub type Decline = &'static str;

/// `cle.Clemory.unpack_word(addr, size, endness)`; Err for sizes the Python one raises on.
fn unpack_word(
    cx: &ResolveCx,
    addr: &BitVec,
    size: u32,
    big_endian: bool,
) -> Result<Option<BitVec>, Decline> {
    let Some(addr) = int_to_u64(addr) else {
        return Ok(None);
    };
    if size > 8 {
        let sub = size >> 1;
        if size != sub << 1 || size > 32 {
            return Err("unpack_size");
        }
        let (lo_off, hi_off) = if big_endian {
            (sub as u64, 0)
        } else {
            (0, sub as u64)
        };
        let Some(lo) = unpack_word(cx, &int(addr.wrapping_add(lo_off)), sub, big_endian)? else {
            return Ok(None);
        };
        let Some(hi) = unpack_word(cx, &int(addr.wrapping_add(hi_off)), sub, big_endian)? else {
            return Ok(None);
        };
        let mut bytes = int_to_le_bytes(&lo, sub as usize);
        bytes.extend(int_to_le_bytes(&hi, sub as usize));
        return Ok(int_from_le_bytes(&bytes));
    }
    if !matches!(size, 1 | 2 | 4 | 8) {
        return Err("unpack_size");
    }
    Ok(cx
        .snap
        .load_word_endian(addr, size as usize, big_endian)
        .map(int))
}

/// `PropagatorLoadCallback.propagator_load_callback(addr, size)`.
fn propagator_may_load(cx: &ResolveCx, addr: &BitVec, size: u32) -> Result<bool, Decline> {
    let Some(a) = int_to_u64(addr) else {
        return Ok(false);
    };
    let snap = &cx.snap;
    let section = snap
        .find_section_containing(a)
        .map(|(o, s)| &snap.objects[o].sections[s]);
    let mut segment = None;
    match section {
        Some(sec) => {
            if sec.is_readable && !sec.is_writable {
                return Ok(true);
            }
        }
        None => {
            segment = snap
                .find_segment_containing(a)
                .map(|(o, s)| &snap.objects[o].segments[s]);
            if let Some(seg) = segment
                && seg.is_readable
                && !seg.is_writable
            {
                return Ok(true);
            }
        }
    }
    if (size == cx.arch.bytes && section.is_some_and(|s| s.is_readable))
        || segment.is_some_and(|s| s.is_readable)
    {
        let Some(target) = unpack_word(cx, addr, size, cx.arch.memory_be)? else {
            return Ok(false);
        };
        if target >= int(0x1000)
            && let Some(t) = int_to_u64(&target)
            && snap.find_object_containing(t, true).is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One FCP block run (`SimEngineFCPVEX.process`).
struct Engine<'a> {
    cx: &'a ResolveCx,
    ir: &'a VexIrsb,
    bp_as_gpr: bool,
    load: LoadPolicy,
    table: &'a mut FcpTable,
    state: State,
    tmps: Vec<Option<Val>>,
    block_addr: u64,
    stmt_idx: i32,
    ins_addr: InsAddr,
}

impl Engine<'_> {
    fn loc(&self) -> CodeLoc {
        CodeLoc::new(self.block_addr, self.stmt_idx, self.ins_addr)
    }

    fn size_bytes(&self, e: ExprId) -> u32 {
        self.ir.result_bits(e) / self.cx.arch.byte_width
    }

    fn konst(c: &IrConst) -> Result<Val, Decline> {
        Ok(match c.tag {
            ICO_F32 | ICO_F32I | ICO_F64 | ICO_F64I => Val::Opaque,
            ICO_V128 | ICO_V256 => {
                // pyvex: each set bit i becomes a 0xff byte i
                let n = c.bits() as usize / 8;
                let bytes: Vec<u8> = (0..n)
                    .map(|i| if (c.raw >> i) & 1 == 1 { 0xff } else { 0 })
                    .collect();
                Val::Int(int_from_le_bytes(&bytes).ok_or("wide_const")?)
            }
            ICO_V512 => return Err("wide_const"),
            ICO_U128 => return Err("u128_const"),
            _ => Val::Int(int(c.raw)),
        })
    }

    fn expr(&mut self, id: ExprId) -> Result<Option<Val>, Decline> {
        let arch = &self.cx.arch;
        let Some(e) = self.ir.expr(id) else {
            return Err("null_expr");
        };
        Ok(match e {
            Expr::Const(c) => Some(Self::konst(c)?),
            Expr::RdTmp(t) => self.tmps.get(*t as usize).cloned().flatten(),
            Expr::Get { offset, .. } => {
                if *offset == arch.sp_offset {
                    Some(Val::Sp {
                        bits: arch.bits,
                        off: self.state.sp,
                        is_base: false,
                    })
                } else if *offset == arch.bp_offset && !self.bp_as_gpr {
                    Some(Val::Sp {
                        bits: arch.bits,
                        off: self.state.bp,
                        is_base: false,
                    })
                } else {
                    let size = self.size_bytes(id);
                    let v = self.state.register_read(*offset as i64, size);
                    if let Some(v) = &v {
                        let loc = self.loc();
                        self.table.put(loc, Var::Reg(*offset, size), v.clone());
                    }
                    v.map(Val::Int)
                }
            }
            Expr::Load { end, addr, .. } => {
                let (end, addr) = (*end, *addr);
                match self.expr(addr)? {
                    Some(Val::Sp { off, .. }) => self.state.stack.get(&off).map(|_| Val::Opaque),
                    Some(Val::Int(a)) => {
                        let size = self.size_bytes(id);
                        let allowed = match self.load {
                            LoadPolicy::Propagator => propagator_may_load(self.cx, &a, size)?,
                        };
                        if allowed {
                            unpack_word(self.cx, &a, size, end == vex_ffi::IEND_BE)?.map(Val::Int)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            Expr::Binop { op, args } => {
                let name = op_name(*op);
                let kind = if name.starts_with("Iop_Add") {
                    0
                } else if name.starts_with("Iop_Sub") {
                    1
                } else if name.starts_with("Iop_And") {
                    2
                } else {
                    return Ok(None);
                };
                let (a0, a1) = (args[0], args[1]);
                let op0 = self.expr(a0)?;
                let op1 = self.expr(a1)?;
                let bits = self.ir.result_bits(id);
                let sp_add = |bits: u32, off: u64, x: &BitVec, sub: bool| -> u64 {
                    // s2u(off +/- x, bits): the result modulo 2**bits
                    let x = int_to_u64(&mask(x, bits.min(64))).expect("masked to 64 bits");
                    let r = if sub {
                        off.wrapping_sub(x)
                    } else {
                        off.wrapping_add(x)
                    };
                    if bits >= 64 {
                        r
                    } else {
                        r & ((1u64 << bits) - 1)
                    }
                };
                match kind {
                    0 | 1 => {
                        let sub = kind == 1;
                        match (op0, op1) {
                            (
                                Some(Val::Sp {
                                    bits: b,
                                    off,
                                    is_base,
                                }),
                                Some(Val::Int(x)),
                            )
                            | (
                                Some(Val::Int(x)),
                                Some(Val::Sp {
                                    bits: b,
                                    off,
                                    is_base,
                                }),
                            ) => {
                                if b > 64 {
                                    return Err("wide_sp");
                                }
                                Some(Val::Sp {
                                    bits: b,
                                    off: sp_add(b, off, &x, sub),
                                    is_base,
                                })
                            }
                            (Some(Val::Int(x)), Some(Val::Int(y))) => {
                                if bits > 256 {
                                    return Err("wide_op");
                                }
                                Some(Val::Int(mask(
                                    &if sub {
                                        wrapping_sub(&x, &y)
                                    } else {
                                        wrapping_add(&x, &y)
                                    },
                                    bits,
                                )))
                            }
                            _ => None,
                        }
                    }
                    _ => match (op0, op1) {
                        (Some(v @ Val::Sp { .. }), _) => Some(v),
                        (_, Some(v @ Val::Sp { .. })) => Some(v),
                        (Some(Val::Int(x)), Some(Val::Int(y))) => {
                            Some(Val::Int((x & y).expect(SAME_WIDTH)))
                        }
                        _ => None,
                    },
                }
            }
            Expr::Binder(_) => return Err("binder"),
            // GetI, ITE, Unop, Triop, Qop, CCall, VECRET, GSPTR
            _ => None,
        })
    }

    fn stmt(&mut self, s: &Stmt) -> Result<(), Decline> {
        let arch = &self.cx.arch;
        match s {
            Stmt::WrTmp { tmp, data } => {
                if let Some(Expr::Binop { op, .. }) = self.ir.expr(*data) {
                    let name = op_name(*op);
                    if !(name.starts_with("Iop_Add")
                        || name.starts_with("Iop_Sub")
                        || name.starts_with("Iop_And"))
                    {
                        return Ok(());
                    }
                }
                if let Some(v) = self.expr(*data)? {
                    let t = *tmp as usize;
                    if t >= self.tmps.len() {
                        self.tmps.resize(t + 1, None);
                    }
                    if let Val::Int(x) = &v {
                        let loc = self.loc();
                        self.table.put(loc, Var::Tmp(*tmp), x.clone());
                    }
                    self.tmps[t] = Some(v);
                }
            }
            Stmt::Put { offset, data } => {
                let v = self.expr(*data)?;
                let size = self.size_bytes(*data);
                match v {
                    Some(Val::Sp { off, .. }) if *offset == arch.sp_offset => self.state.sp = off,
                    Some(Val::Sp { off, .. }) if *offset == arch.bp_offset && !self.bp_as_gpr => {
                        self.state.bp = off
                    }
                    Some(Val::Int(x)) => {
                        self.state
                            .register_written(*offset as i64, size, Some(x.clone()));
                        if *offset != arch.ip_offset {
                            let loc = self.loc();
                            self.table.put(loc, Var::Reg(*offset, size), x);
                        }
                    }
                    _ => self.state.register_written(*offset as i64, size, None),
                }
            }
            Stmt::Store { addr, data, .. } => {
                if let Some(Val::Sp { off, .. }) = self.expr(*addr)? {
                    let d = self.expr(*data)?;
                    let size = self.size_bytes(*data);
                    match d {
                        Some(Val::Int(x)) => self.state.stack_written(off, size, Some(x)),
                        _ => self.state.stack_written(off, size, None),
                    }
                }
            }
            // Dirty statements end up as no-ops in FCP (top values are None); everything else is unhandled
            _ => {}
        }
        Ok(())
    }

    fn run(&mut self) -> Result<(), Decline> {
        self.stmt_idx = -1;
        self.ins_addr = InsAddr::NONE;
        for (i, s) in self.ir.stmts.iter().enumerate() {
            self.stmt_idx = i as i32;
            if let Stmt::IMark { addr, delta, .. } = s {
                self.ins_addr = InsAddr::new(addr.wrapping_add(*delta as u64));
            }
            self.stmt(s)?;
        }
        if jumpkind_name(self.ir.jumpkind) == "Ijk_Call" {
            let arch = &self.cx.arch;
            self.state
                .register_written(arch.ret_offset as i64, arch.bytes, None);
        }
        Ok(())
    }
}

/// The parameters of one FastConstantPropagation run.
pub struct FcpRequest<'a> {
    pub func_addr: u64,
    /// `blocks`: process only these block addresses (ConstantValueManager); None processes every block.
    pub blocks: Option<&'a FxHashSet<u64>>,
    pub cross_insn_opt: bool,
    pub load: LoadPolicy,
}

struct NodeInfo {
    kind: NodeKind,
    addr: u64,
    size: u32,
    preds: Vec<u32>,
    callee: Option<u64>,
}

/// `FastConstantPropagation(func, blocks, vex_cross_insn_opt, load_callback).replacements`.
///
/// `cx.callee_cc(addr)` returns the CALLER_SAVED_REGS of the function at `addr` (None: the default calling
/// convention); it is the only Python call.
pub fn run_fcp(
    py: Python<'_>,
    cx: &mut ResolveCx,
    store: &Py<RecoveryFunctions>,
    req: &FcpRequest<'_>,
) -> PyResult<Result<FcpTable, Decline>> {
    let callee_cc = cx.callee_cc.clone_ref(py);
    let callee_cc = callee_cc.bind(py);
    // read everything the walk needs from the function graph first; no borrow is held across Python calls
    let (bp_as_gpr, nodes, order) = {
        let st = store.bind(py).shared()?;
        let Ok(rec) = st.rec(req.func_addr) else {
            return Ok(Err("no_function"));
        };
        let bp_as_gpr = match st.info_get(py, req.func_addr, "bp_as_gpr")? {
            Some(v) => v.bind(py).is_truthy()?,
            None => false,
        };
        let g = rec.graph.bind(py).shared()?;
        let Some(start) = g.get_startpoint() else {
            return Ok(Err("no_startpoint"));
        };
        if !g.in_local_view(start) {
            return Ok(Err("startpoint_not_local"));
        }
        let mut order = g.local_dfs_postorder(start)?;
        order.reverse();
        let mut nodes: FxHashMap<u32, NodeInfo> = FxHashMap::default();
        for &n in &order {
            let (kind, addr, size, _thumb) = g.node(n)?;
            let callee = match g.first_callee_successor(n) {
                Some(c) => Some(g.node_addr(c)?),
                None => None,
            };
            nodes.insert(
                n,
                NodeInfo {
                    kind,
                    addr,
                    size,
                    preds: g.local_view_predecessors(n)?,
                    callee,
                },
            );
        }
        (bp_as_gpr, nodes, order)
    };

    // with `blocks`, only the processed nodes and the nodes whose states flow into them
    let order: Vec<u32> = match req.blocks {
        None => order,
        Some(blocks) => {
            let pos: FxHashMap<u32, usize> =
                order.iter().enumerate().map(|(i, &n)| (n, i)).collect();
            let mut needed: FxHashSet<u32> = order
                .iter()
                .copied()
                .filter(|n| blocks.contains(&nodes[n].addr))
                .collect();
            let mut work: Vec<u32> = needed.iter().copied().collect();
            while let Some(n) = work.pop() {
                let np = pos[&n];
                for &p in &nodes[&n].preds {
                    if !needed.contains(&p) && pos.get(&p).copied().unwrap_or(np) < np {
                        needed.insert(p);
                        work.push(p);
                    }
                }
            }
            order.into_iter().filter(|n| needed.contains(n)).collect()
        }
    };

    let mut init = State::default();
    if cx.arch.call_pushes_ret {
        init.sp = cx.arch.bytes as u64;
    }
    init.bp = init.sp;
    if let Some((off, size)) = cx.arch.ftop {
        init.register_written(off as i64, size, Some(BitVec::zeros(INT_BITS)));
    }
    let init = Rc::new(init);

    let mut clobbers: FxHashMap<u64, Option<Vec<(i32, u32)>>> = FxHashMap::default();
    let mut table = FcpTable::default();
    let mut states: FxHashMap<u32, Rc<State>> = FxHashMap::default();
    for n in order {
        let info = &nodes[&n];
        let inputs: Vec<Rc<State>> = info
            .preds
            .iter()
            .filter_map(|p| states.get(p).cloned())
            .collect();
        let state = if inputs.is_empty() {
            init.clone()
        } else {
            State::meet(&inputs)
        };
        if let Some(blocks) = req.blocks
            && !blocks.contains(&info.addr)
        {
            states.insert(n, state);
            continue;
        }
        match info.kind {
            NodeKind::Block if info.size == 0 => continue,
            NodeKind::Func | NodeKind::Hook | NodeKind::Syscall => continue,
            NodeKind::Block => {}
        }
        let spec = IrSpec {
            addr: info.addr,
            max_size: info.size as i64,
            opt_level: cx.default_opt_level,
            cross_insn_opt: req.cross_insn_opt,
            extra_stops: false,
        };
        let ir = match cx.ir(py, &spec)? {
            Ok(ir) => ir,
            Err(fb) => return Ok(Err(fb.name())),
        };
        let mut eng = Engine {
            cx,
            ir: &ir,
            bp_as_gpr,
            load: req.load,
            table: &mut table,
            state: (*state).clone(),
            tmps: vec![None; ir.tyenv.len()],
            block_addr: info.addr,
            stmt_idx: -1,
            ins_addr: InsAddr::NONE,
        };
        if let Err(d) = eng.run() {
            return Ok(Err(d));
        }
        let mut out = eng.state;
        if let Some(callee) = info.callee {
            let regs = match clobbers.get(&callee) {
                Some(r) => r.clone(),
                None => {
                    let r = callee_cc.call1((callee,))?;
                    let r: Option<Vec<(i32, u32)>> = if r.is_none() {
                        None
                    } else if r.is_instance_of::<pyo3::types::PyString>() {
                        return Ok(Err("callee_cc"));
                    } else {
                        Some(r.extract()?)
                    };
                    clobbers.insert(callee, r.clone());
                    r
                }
            };
            let regs = match regs.as_ref().or(cx.arch.default_clobbers.as_ref()) {
                Some(r) => r,
                None => return Ok(Err("no_default_cc")),
            };
            for &(off, size) in regs {
                out.register_written(off as i64, size, None);
            }
        }
        states.insert(n, Rc::new(out));
    }
    Ok(Ok(table))
}

/// The FCP table as Python rows `[((block_addr, stmt_idx, ins_addr), [(("tmp", t) | ("reg", off, size), v)])]`.
pub fn table_rows<'py>(py: Python<'py>, t: &FcpTable) -> PyResult<Bound<'py, pyo3::types::PyList>> {
    let out = pyo3::types::PyList::empty(py);
    for (loc, vars) in &t.entries {
        let row = pyo3::types::PyList::empty(py);
        for (var, v) in vars {
            let key = match var {
                Var::Tmp(t) => ("tmp", *t as i64, 0u32).into_pyobject(py)?,
                Var::Reg(o, s) => ("reg", *o as i64, *s).into_pyobject(py)?,
            };
            row.append((key, int_to_py(py, v)?))?;
        }
        out.append((*loc, row))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_loc_size() {
        assert_eq!(std::mem::size_of::<InsAddr>(), 12);
        assert_eq!(std::mem::size_of::<CodeLoc>(), 24);
    }

    #[test]
    fn mask_and_python_int() {
        let big = |v: u128| BitVec::from((num_bigint::BigUint::from(v), INT_BITS));
        let (zero, one, wide, max) = (int(0), int(1), big(u128::MAX), BitVec::ones(INT_BITS));
        assert_eq!(
            wrapping_add(&wide, &one),
            int_from_le_bytes(&[&[0; 16][..], &[1]].concat()).unwrap()
        );
        assert_eq!(wrapping_add(&max, &one), zero);
        assert_eq!(mask(&wrapping_sub(&zero, &one), 64), int(u64::MAX));
        assert_eq!(mask(&wide, 70), big((1u128 << 70) - 1));
        assert_eq!(mask(&wide, 0), zero);
        assert_eq!(mask(&max, 256), max);
        assert_eq!(mask(&max, 300), max);
        assert_eq!(int_to_u64(&int(7)), Some(7));
        assert_eq!(int_to_u64(&wide), None);
        assert_eq!(int_from_le_bytes(&[0; 33]), None);
        Python::initialize();
        Python::attach(|py| {
            let v = int_to_py(py, &max).unwrap();
            assert!(
                v.as_any()
                    .eq(py.eval(c"2**256 - 1", None, None).unwrap())
                    .unwrap()
            );
            assert_eq!(int_to_py(py, &one).unwrap().extract::<u64>().unwrap(), 1);
        });
    }

    #[test]
    fn ins_addr_python_round_trip() {
        Python::initialize();
        Python::attach(|py| {
            let cases = [
                (-1i128, InsAddr::NONE),
                (0, InsAddr::new(0)),
                (1 << 63, InsAddr::new(1 << 63)),
                ((1 << 64) - 1, InsAddr::new(u64::MAX)),
            ];
            for (int, ins_addr) in cases {
                let obj = int.into_pyobject(py).unwrap();
                assert_eq!(obj.extract::<InsAddr>().unwrap(), ins_addr);
                assert!(ins_addr.into_pyobject(py).unwrap().eq(&obj).unwrap());
            }
            assert_ne!(InsAddr::NONE, InsAddr::new(0));
            for bad in [-2i128, i64::MIN as i128, 1 << 64] {
                assert!(bad.into_pyobject(py).unwrap().extract::<InsAddr>().is_err());
            }
            assert!(py.None().bind(py).extract::<InsAddr>().is_err());
        });
    }

    #[test]
    fn table_get_high_address() {
        let block_addr = 0xffff_ffff_8000_1000u64;
        let loc = CodeLoc::new(block_addr, 3, InsAddr::new(block_addr + 4));
        let mut table = FcpTable::default();
        table.put(loc, Var::Reg(16, 8), int(0x1234));
        assert_eq!(table.get(&loc, &Var::Reg(16, 8)), Some(int(0x1234)));
        assert_eq!(
            table.get(
                &CodeLoc::new(block_addr, 3, InsAddr::NONE),
                &Var::Reg(16, 8)
            ),
            None
        );
    }
}
