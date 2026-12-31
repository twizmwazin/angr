//! TEMPORARY measurement counters (not for merge).
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

pub const SOLVER_CLONE: usize = 0;
pub const CONSTRAINTS_COPY: usize = 1;
pub const VARS_UNION: usize = 2;
pub const VARS_DEEP_CLONE: usize = 3;
pub const TAGS_EXTRAS_CLONE: usize = 4;
pub const N: usize = 5;
pub const NAMES: [&str; N] = [
    "solver_clone",
    "constraints_copy",
    "vars_union",
    "vars_deep_clone",
    "tags_extras_clone",
];

#[expect(clippy::declare_interior_mutable_const)]
const Z: AtomicU64 = AtomicU64::new(0);
pub static COUNT: [AtomicU64; N] = [Z; N];
pub static ITEMS: [AtomicU64; N] = [Z; N];
pub static NANOS: [AtomicU64; N] = [Z; N];

pub fn timed<T>(cat: usize, f: impl FnOnce() -> T, items: impl FnOnce(&T) -> usize) -> T {
    let t = Instant::now();
    let r = f();
    let ns = t.elapsed().as_nanos() as u64;
    COUNT[cat].fetch_add(1, Relaxed);
    NANOS[cat].fetch_add(ns, Relaxed);
    ITEMS[cat].fetch_add(items(&r) as u64, Relaxed);
    r
}

pub fn snapshot() -> Vec<(&'static str, u64, u64, u64)> {
    (0..N)
        .map(|i| (NAMES[i], COUNT[i].load(Relaxed), ITEMS[i].load(Relaxed), NANOS[i].load(Relaxed)))
        .collect()
}
