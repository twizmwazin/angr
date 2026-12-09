from __future__ import annotations

from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass


class RustOptimizationPass(OptimizationPass):
    """Base class of the graph-level optimization passes that only apply to Rust binaries."""

    ARCHES = None
    PLATFORMS = None

    def _check(self):
        return self.project.is_rust_binary, None
