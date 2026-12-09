/*
 * nanobind bindings for unicornlib (prototype).
 *
 * This covers a first slice of the interface: the lifetime of the native State, the hand-over of
 * the unicorn handle, and the calls that only move scalars. Everything else is still reached
 * through the extern "C" simunicorn_* functions in sim_unicorn.cpp, loaded with ctypes out of this
 * same shared object. State._as_parameter_ lets a State object be passed straight to those.
 */

#include <cstdint>

#include <nanobind/nanobind.h>

#include "sim_unicorn.hpp"

namespace nb = nanobind;
using namespace nb::literals;

/*
 * Recover the uc_engine* from a unicorn.Uc object.
 *
 * unicorn's Python binding is itself ctypes based and keeps the handle in Uc._uch, a
 * ctypes.c_void_p. Taking the Uc object rather than a bare integer keeps that knowledge in one
 * place and lets the binding hold a reference to the Uc for as long as the State uses its handle.
 */
static uc_engine *uc_engine_from_python(nb::handle uc) {
	nb::object value = uc.attr("_uch").attr("value");
	if (value.is_none()) {
		throw nb::value_error("the unicorn handle is NULL");
	}
	return reinterpret_cast<uc_engine *>(nb::cast<uintptr_t>(value));
}

NB_MODULE(unicornlib, m) {
	m.doc() = "Native support for angr's unicorn engine";

	nb::class_<State>(m, "State", "The native side of one run of the unicorn engine")
		.def("__init__",
			[](State *self, nb::handle uc, uint64_t cache_key, uint8_t simos, bool handle_symbolic_addrs,
			   bool handle_symbolic_conditions, bool handle_symbolic_syscalls) {
				new (self) State(uc_engine_from_python(uc), cache_key, static_cast<simos_t>(simos),
					handle_symbolic_addrs, handle_symbolic_conditions, handle_symbolic_syscalls);
			},
			"uc"_a, "cache_key"_a, "simos"_a, "handle_symbolic_addrs"_a, "handle_symbolic_conditions"_a,
			"handle_symbolic_syscalls"_a,
			// The State stores the raw uc_engine*: keep the Uc object (argument 2) alive as long as
			// the State (argument 1) is.
			nb::keep_alive<1, 2>(),
			"Allocate the native state for the given unicorn.Uc instance.")
		.def_prop_ro("_as_parameter_",
			[](State &state) { return reinterpret_cast<uintptr_t>(&state); },
			"Address of the native State, so ctypes accepts this object where a State* is expected.")
		.def("hook", &State::hook)
		.def("unhook", &State::unhook)
		.def("start",
			[](State &state, uint64_t pc, uint64_t step) {
				// Emulation runs for a long time and calls back into Python through ctypes
				// callbacks, which take the GIL themselves. ctypes released it for this call;
				// do the same.
				nb::gil_scoped_release release;
				return static_cast<int>(state.start(pc, step));
			},
			"pc"_a, "step"_a,
			"Run the emulation from pc for at most step blocks. Returns the uc_err of the run.")
		.def("stop",
			[](State &state, int reason) { state.stop(static_cast<stop_t>(reason)); },
			"reason"_a)
		.def("step", [](State &state) { return state.cur_steps; }, "Number of blocks executed so far.")
		.def("syscall_count", [](State &state) { return state.syscall_count; })
		.def("bbl_addr_count", [](State &state) { return static_cast<uint64_t>(state.bbl_addrs.size()); })
		.def("is_interrupt_handled", [](State &state) { return state.interrupt_handled; })
		.def("set_tracking",
			[](State &state, bool track_bbls, bool track_stack) {
				state.track_bbls = track_bbls;
				state.track_stack = track_stack;
			},
			"track_bbls"_a, "track_stack"_a)
		.def("in_cache", &State::in_cache, "address"_a)
		.def("get_heap_base", [](State &state) { return state.heap_base; })
		.def("set_heap_base", [](State &state, uint64_t base) { state.heap_base = base; }, "base"_a);
}
