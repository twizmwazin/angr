/*
 * Python bindings of the native unicorn support, imported as angr.unicornlib.
 */

#define __STDC_FORMAT_MACROS 1
#define NOMINMAX
#ifdef _MSC_VER
// get this out of the way... it's requried deep within unicorn
#include <windows.h>
#endif

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <nanobind/nanobind.h>
#include <nanobind/ndarray.h>
#include <nanobind/stl/pair.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/tuple.h>
#include <nanobind/stl/vector.h>

#include "sim_unicorn.hpp"

namespace nb = nanobind;
using namespace nb::literals;

extern "C" bool simunicorn_setup_imports(const char *uc_path);

namespace {

// The stop reasons, each with what it means to a user.
#define STOP_REASONS(X) \
	X(STOP_NORMAL, "Reached maximum steps") \
	X(STOP_STOPPOINT, "Hit a stop point") \
	X(STOP_ERROR, "Something wrong") \
	X(STOP_SYSCALL, "Unable to handle syscall") \
	X(STOP_EXECNONE, "Fetching empty page") \
	X(STOP_ZEROPAGE, "Accessing zero page") \
	X(STOP_NOSTART, "Failed to start") \
	X(STOP_SEGFAULT, "Permissions or mapping error") \
	X(STOP_ZERO_DIV, "Divide by zero") \
	X(STOP_NODECODE, "Instruction decoding error") \
	X(STOP_HLT, "hlt instruction encountered") \
	X(STOP_VEX_LIFT_FAILED, "Failed to lift block to VEX") \
	X(STOP_SYMBOLIC_PC, "Instruction pointer became symbolic") \
	X(STOP_SYMBOLIC_READ_ADDR, "Attempted to read from symbolic address") \
	X(STOP_SYMBOLIC_READ_SYMBOLIC_TRACKING_DISABLED, "Attempted to read symbolic data from memory but symbolic tracking is disabled") \
	X(STOP_SYMBOLIC_WRITE_ADDR, "Attempted to write to symbolic address") \
	X(STOP_SYMBOLIC_BLOCK_EXIT_CONDITION, "Guard condition of block's exit statement is symbolic") \
	X(STOP_SYMBOLIC_BLOCK_EXIT_TARGET, "Target of default exit of block is symbolic") \
	X(STOP_UNSUPPORTED_STMT_PUTI, "Symbolic taint propagation for PutI statement not yet supported") \
	X(STOP_UNSUPPORTED_STMT_STOREG, "Symbolic taint propagation for StoreG statement not yet supported") \
	X(STOP_UNSUPPORTED_STMT_LOADG, "Symbolic taint propagation for LoadG statement not yet supported") \
	X(STOP_UNSUPPORTED_STMT_CAS, "Symbolic taint propagation for CAS statement not yet supported") \
	X(STOP_UNSUPPORTED_STMT_LLSC, "Symbolic taint propagation for LLSC statement not yet supported") \
	X(STOP_UNSUPPORTED_STMT_DIRTY, "Symbolic taint propagation for Dirty statement not yet supported") \
	X(STOP_UNSUPPORTED_EXPR_GETI, "Symbolic taint propagation for GetI expression not yet supported") \
	X(STOP_UNSUPPORTED_STMT_UNKNOWN, "Cannot propagate symbolic taint for unsupported VEX statement type") \
	X(STOP_UNSUPPORTED_EXPR_UNKNOWN, "Cannot propagate symbolic taint for unsupported VEX expression") \
	X(STOP_UNKNOWN_MEMORY_WRITE_SIZE, "Unicorn failed to determine size of memory write") \
	X(STOP_SYSCALL_ARM, "ARM syscalls are currently not supported by SimEngineUnicorn") \
	X(STOP_X86_CPUID, "Block executes cpuid which should be handled in VEX engine")

// A contiguous run of bytes that some Python object owns, and that is kept alive along with this.
using Bytes = nb::ndarray<const uint8_t, nb::ndim<1>, nb::c_contig, nb::device::cpu>;
using WritableBytes = nb::ndarray<uint8_t, nb::ndim<1>, nb::c_contig, nb::device::cpu>;

void check_size(const Bytes &bytes, size_t min_size, const char *what) {
	if (bytes.size() < min_size) {
		throw nb::value_error((std::string(what) + " is shorter than " + std::to_string(min_size) + " bytes").c_str());
	}
}

// An error that unicorn reported, raised in Python as unicornlib.UcError.
struct UcError: std::exception {
	uc_err err;

	explicit UcError(uc_err err): err(err) {}

	const char *what() const noexcept override {
		return uc_strerror(err);
	}
};

PyObject *uc_error_type = nullptr;

// The byte order of the host, as int.from_bytes names it. Unicorn stores a register in that order.
const char *host_byteorder() {
	const uint16_t one = 1;
	return *(const uint8_t *)&one ? "little" : "big";
}

void check(uc_err err) {
	if (err != UC_ERR_OK) {
		throw UcError(err);
	}
}

// The CPU context of an engine, as uc_context_save copies it out.
struct PyUcContext {
	uc_context *context;

	explicit PyUcContext(uc_context *context): context(context) {}
	PyUcContext(const PyUcContext &) = delete;
	PyUcContext &operator=(const PyUcContext &) = delete;

	~PyUcContext() {
		uc_context_free(context);
	}
};

// An instance of unicorn, and everything of Python that it refers to.
struct PyUc {
	// A hook that calls into Python. Unicorn holds a pointer to this as the user data of the hook.
	struct Hook {
		uc_engine *uc;
		nb::object callback;
	};

	uc_engine *uc = nullptr;
	std::unordered_map<uc_hook, std::unique_ptr<Hook>> hooks;
	// the buffers that mem_map_ptr mapped, by the address they are mapped at
	std::map<uint64_t, WritableBytes> mapped_buffers;
	// the sizes of the registers that were accessed so far, by their ID
	std::unordered_map<int, size_t> reg_sizes;

	PyUc(int arch, int mode) {
		if (!uc_open) {
			throw std::runtime_error("unicorn is not available");
		}
		check(uc_open((uc_arch)arch, (uc_mode)mode, &uc));
	}

	// unicorn refers to the hooks of this object
	PyUc(const PyUc &) = delete;
	PyUc &operator=(const PyUc &) = delete;

	~PyUc() {
		// closing the engine drops its hooks and mappings, and only then can what they refer to go
		uc_close(uc);
	}

	// The size of a register in bytes, which unicorn only tells along with its value.
	size_t reg_size(int regid) {
		auto known = reg_sizes.find(regid);
		if (known != reg_sizes.end()) {
			return known->second;
		}
		uint8_t buffer[MAX_REGISTER_BYTE_SIZE];
		size_t size = sizeof(buffer);
		check(uc_reg_read2(uc, regid, buffer, &size));
		reg_sizes[regid] = size;
		return size;
	}

	nb::object reg_read(int regid) {
		// Unicorn warns about a register that it does not implement, and leaves both the value and the size as
		// they are: such a register reads as zero.
		uint8_t buffer[MAX_REGISTER_BYTE_SIZE] = {};
		size_t size = sizeof(buffer);
		check(uc_reg_read2(uc, regid, buffer, &size));
		reg_sizes[regid] = size;
		switch (size) {
			case 1: return nb::int_(buffer[0]);
			case 2: { uint16_t value; memcpy(&value, buffer, size); return nb::int_(value); }
			case 4: { uint32_t value; memcpy(&value, buffer, size); return nb::int_(value); }
			case 8: { uint64_t value; memcpy(&value, buffer, size); return nb::int_(value); }
		}
		return nb::handle((PyObject *)&PyLong_Type).attr("from_bytes")(
			nb::bytes((const char *)buffer, size), host_byteorder());
	}

	void reg_write(int regid, nb::int_ value) {
		size_t size = reg_size(regid);
		if (size > 8) {
			nb::bytes bytes = nb::cast<nb::bytes>(
				value.attr("to_bytes")(size, host_byteorder()));
			check(uc_reg_write2(uc, regid, bytes.c_str(), &size));
			return;
		}
		// like the registers themselves, wrap around rather than refuse a value that does not fit
		uint64_t wide = PyLong_AsUnsignedLongLongMask(value.ptr());
		if (wide == (uint64_t)-1 && PyErr_Occurred()) {
			throw nb::python_error();
		}
		switch (size) {
			case 1: { uint8_t narrow = (uint8_t)wide; check(uc_reg_write2(uc, regid, &narrow, &size)); break; }
			case 2: { uint16_t narrow = (uint16_t)wide; check(uc_reg_write2(uc, regid, &narrow, &size)); break; }
			case 4: { uint32_t narrow = (uint32_t)wide; check(uc_reg_write2(uc, regid, &narrow, &size)); break; }
			case 8: check(uc_reg_write2(uc, regid, &wide, &size)); break;
			default: throw nb::value_error("this register does not hold an integer");
		}
	}

	// Run a hook's callback. Hooks run underneath frames of C code that no exception may cross, so an exception
	// stops the emulation and is reported as unraisable. Returns whether the callback returned.
	template <typename F>
	static bool run_hook(void *user_data, F &&call) noexcept {
		nb::gil_scoped_acquire gil;
		Hook *hook = (Hook *)user_data;
		// the callback may delete its own hook
		nb::object callback = hook->callback;
		uc_engine *uc = hook->uc;
		if (!callback.is_valid()) {
			return false;
		}
		try {
			call(callback);
			return true;
		}
		catch (nb::python_error &e) {
			e.discard_as_unraisable(callback);
		}
		catch (const std::exception &e) {
			PyErr_SetString(PyExc_RuntimeError, e.what());
			PyErr_WriteUnraisable(callback.ptr());
		}
		uc_emu_stop(uc);
		return false;
	}

	static void hook_intr(uc_engine *, uint32_t intno, void *user_data) {
		run_hook(user_data, [&](nb::object &callback) { callback(intno); });
	}

	static void hook_insn(uc_engine *, void *user_data) {
		run_hook(user_data, [&](nb::object &callback) { callback(); });
	}

	static int hook_insn_cpuid(uc_engine *, void *user_data) {
		int skip = 0;
		run_hook(user_data, [&](nb::object &callback) {
			skip = PyObject_IsTrue(callback().ptr());
			if (skip < 0) {
				throw nb::python_error();
			}
		});
		return skip;
	}

	template <typename... Args>
	uc_hook hook_add(nb::object callback, int type, void *trampoline, Args... args) {
		auto hook = std::make_unique<Hook>(Hook{uc, std::move(callback)});
		uc_hook handle;
		// begin > end: the hook covers every address
		check(uc_hook_add(uc, &handle, type, trampoline, hook.get(), (uint64_t)1, (uint64_t)0, args...));
		hooks[handle] = std::move(hook);
		return handle;
	}

	void hook_del(uc_hook handle) {
		auto hook = hooks.find(handle);
		if (hook == hooks.end()) {
			throw nb::key_error(std::to_string(handle).c_str());
		}
		// unicorn does not call a deleted hook again, not even when it is that hook that is running now
		check(uc_hook_del(uc, handle));
		hooks.erase(hook);
	}
};

// Hook callbacks are typically bound methods of an object that owns a State, which in turn owns this: let the
// garbage collector see that cycle.
int uc_tp_traverse(PyObject *self, visitproc visit, void *arg) {
	Py_VISIT(Py_TYPE(self));
	if (!nb::inst_ready(self)) {
		return 0;
	}
	for (auto &hook: nb::inst_ptr<PyUc>(self)->hooks) {
		Py_VISIT(hook.second->callback.ptr());
	}
	return 0;
}

int uc_tp_clear(PyObject *self) {
	for (auto &hook: nb::inst_ptr<PyUc>(self)->hooks) {
		hook.second->callback.reset();
	}
	return 0;
}

PyType_Slot uc_slots[] = {
	{Py_tp_traverse, (void *)uc_tp_traverse},
	{Py_tp_clear, (void *)uc_tp_clear},
	{0, nullptr},
};

// Keeps the engine of a State alive. A base of PyState rather than a member, and the first one: the engine has to
// be there before State is constructed and until after it is destroyed.
struct UcReference {
	nb::object uc_object;
};

struct PyState: UcReference, State {
	// angr's callback for mapping pages; see State::py_mem_callback
	nb::object map_callback;
	// State keeps raw pointers into the memory of direct-mapped pages, their taint bitmaps and the bytes of file
	// descriptors. Hold on to those buffers so that the memory cannot go away under it.
	std::vector<Bytes> borrowed;

	PyState(nb::object uc, simos_t simos, bool handle_symbolic_addrs, bool handle_symbolic_conditions,
	  bool handle_symbolic_syscalls):
	  UcReference{std::move(uc)},
	  State(nb::cast<PyUc &>(uc_object).uc, simos, handle_symbolic_addrs, handle_symbolic_conditions,
	  handle_symbolic_syscalls) {
		py_mem_callback = [this](uc_mem_type type, uint64_t address, int size, int64_t value) {
			return call_map_callback(type, address, size, value);
		};
	}

	// py_mem_callback refers to this object
	PyState(const PyState &) = delete;
	PyState &operator=(const PyState &) = delete;

	// Runs inside unicorn's hooks, so underneath frames of C code that no exception may cross.
	bool call_map_callback(uc_mem_type type, uint64_t address, int size, int64_t value) noexcept {
		nb::gil_scoped_acquire gil;
		if (!map_callback.is_valid() || map_callback.is_none()) {
			return false;
		}
		try {
			return nb::cast<bool>(map_callback((int)type, address, size, value));
		}
		catch (nb::python_error &e) {
			e.discard_as_unraisable(map_callback);
		}
		catch (const std::exception &e) {
			PyErr_SetString(PyExc_RuntimeError, e.what());
			PyErr_WriteUnraisable(map_callback.ptr());
		}
		return false;
	}
};

// The map callback is typically a bound method of the object that owns the state: let the garbage collector see
// that cycle.
int state_tp_traverse(PyObject *self, visitproc visit, void *arg) {
	Py_VISIT(Py_TYPE(self));
	if (!nb::inst_ready(self)) {
		return 0;
	}
	Py_VISIT(nb::inst_ptr<PyState>(self)->map_callback.ptr());
	Py_VISIT(nb::inst_ptr<PyState>(self)->uc_object.ptr());
	return 0;
}

int state_tp_clear(PyObject *self) {
	// the engine stays: the state uses it until it is destroyed
	nb::inst_ptr<PyState>(self)->map_callback.reset();
	return 0;
}

PyType_Slot state_slots[] = {
	{Py_tp_traverse, (void *)state_tp_traverse},
	{Py_tp_clear, (void *)state_tp_clear},
	{0, nullptr},
};

// The symbolic VEX statements of a block and the values they depend on, copied out of the state.
struct VEXStmtDetails {
	int64_t stmt_idx;
	bool has_memory_dep;
	std::vector<memory_value_t> memory_values;
};

struct BlockDetails {
	uint64_t block_addr;
	uint64_t block_size;
	int64_t block_trace_ind;
	bool has_symbolic_exit;
	std::vector<VEXStmtDetails> symbolic_vex_stmts;
	std::vector<register_value_t> register_values;
};

template <typename T>
void set_vex_field(T &field, nb::handle value) {
	field = (T)nb::cast<int64_t>(value);
}

/*
 * Build a VexArchInfo out of archinfo's description of it, a dict keyed by field name. Fields that the dict lacks
 * are zero; a key that is not a field of the libVEX we were built against is an error rather than silently dropped.
 */
VexArchInfo vex_archinfo_from_dict(nb::dict description) {
	VexArchInfo info;
	memset(&info, 0, sizeof(info));
	for (auto [py_key, value]: description) {
		std::string key = nb::cast<std::string>(py_key);
#define FIELD(name) if (key == #name) { set_vex_field(info.name, value); continue; }
		FIELD(hwcaps)
		FIELD(endness)
		FIELD(ppc_icache_line_szB)
		FIELD(ppc_dcbz_szB)
		FIELD(ppc_scv_supported)
		FIELD(ppc_dcbzl_szB)
		FIELD(arm64_dMinLine_lg2_szB)
		FIELD(arm64_iMinLine_lg2_szB)
		FIELD(arm64_cache_block_size)
		FIELD(arm64_requires_fallback_LLSC)
		FIELD(x86_cr0)
#undef FIELD
		if (key == "hwcache_info") {
			for (auto [py_cache_key, cache_value]: nb::cast<nb::dict>(value)) {
				std::string cache_key = nb::cast<std::string>(py_cache_key);
#define FIELD(name) if (cache_key == #name) { set_vex_field(info.hwcache_info.name, cache_value); continue; }
				FIELD(num_levels)
				FIELD(num_caches)
				FIELD(icaches_maintain_coherence)
#undef FIELD
				if (cache_key == "caches") {
					// a pointer to the descriptions of num_caches caches, which nothing here reads
					continue;
				}
				throw nb::type_error(("VexCacheInfo has no field " + cache_key).c_str());
			}
			continue;
		}
		throw nb::type_error(("VexArchInfo has no field " + key).c_str());
	}
	return info;
}

void check_same_size(size_t a, size_t b) {
	if (a != b) {
		throw nb::value_error("the lists differ in length");
	}
}

}

NB_MODULE(unicornlib, m) {
	m.doc() = "Native support for executing angr states in unicorn.";

	m.attr("MAX_REGISTER_BYTE_SIZE") = (int)MAX_REGISTER_BYTE_SIZE;

	nb::enum_<simos_t>(m, "SimOSEnum", "The operating system that a state runs under.")
		.value("SIMOS_CGC", SIMOS_CGC)
		.value("SIMOS_LINUX", SIMOS_LINUX)
		.value("SIMOS_OTHER", SIMOS_OTHER);

	auto stop_reason = nb::enum_<stop_t>(m, "StopReason", nb::is_arithmetic(), "Why a run in unicorn stopped.")
#define X(name, message) .value(#name, name, message)
		STOP_REASONS(X)
#undef X
		.def_static("name_stop", [](int64_t reason) -> const char * {
			switch (reason) {
#define X(name, message) case name: return #name;
				STOP_REASONS(X)
#undef X
			}
			throw nb::value_error(std::to_string(reason).c_str());
		}, "reason"_a, "The name of a stop reason.")
		.def_static("get_stop_msg", [](int64_t reason) -> const char * {
			switch (reason) {
#define X(name, message) case name: return message;
				STOP_REASONS(X)
#undef X
			}
			return "Unknown stop reason";
		}, "reason"_a, "What a stop reason means.");

	// How angr treats the reasons: it cools down differently after a stop on symbolic data than after one on
	// something that taint propagation does not support.
	stop_reason.attr("symbolic_stop_reasons") = nb::frozenset(nb::make_tuple(
		STOP_SYMBOLIC_PC, STOP_SYMBOLIC_READ_ADDR, STOP_SYMBOLIC_READ_SYMBOLIC_TRACKING_DISABLED, STOP_SYMBOLIC_WRITE_ADDR, STOP_SYMBOLIC_BLOCK_EXIT_CONDITION, STOP_SYMBOLIC_BLOCK_EXIT_TARGET, STOP_SYSCALL_ARM, STOP_X86_CPUID));
	stop_reason.attr("unsupported_reasons") = nb::frozenset(nb::make_tuple(
		STOP_UNSUPPORTED_STMT_PUTI, STOP_UNSUPPORTED_STMT_STOREG, STOP_UNSUPPORTED_STMT_LOADG, STOP_UNSUPPORTED_STMT_CAS, STOP_UNSUPPORTED_STMT_LLSC, STOP_UNSUPPORTED_STMT_DIRTY, STOP_UNSUPPORTED_STMT_UNKNOWN, STOP_UNSUPPORTED_EXPR_UNKNOWN, STOP_VEX_LIFT_FAILED));

	nb::class_<stop_details_t>(m, "StopDetails", "Why a run stopped, and in which block.")
		.def_ro("stop_reason", &stop_details_t::stop_reason)
		.def_ro("block_addr", &stop_details_t::block_addr)
		.def_ro("block_size", &stop_details_t::block_size)
		// the state plugin keeps these, and is pickled with its state
		.def("__getstate__", [](const stop_details_t &details) {
			return std::make_tuple(details.stop_reason, details.block_addr, details.block_size);
		})
		.def("__setstate__", [](stop_details_t &details, const std::tuple<stop_t, address_t, uint64_t> &state) {
			new (&details) stop_details_t{std::get<0>(state), std::get<1>(state), std::get<2>(state)};
		});

	// Resolve the API of unicorn out of the library that the unicorn package loaded. unicorn is optional, so the
	// module still imports without it.
	bool available = false;
	try {
		nb::object uclib = nb::module_::import_("unicorn.unicorn_py3.unicorn").attr("uclib");
		available = simunicorn_setup_imports(nb::cast<std::string>(uclib.attr("_name")).c_str());
	} catch (nb::python_error &e) {
		if (!e.matches(PyExc_ImportError)) {
			throw;
		}
	}
	m.attr("available") = available;

	uc_error_type = PyErr_NewException(
		(nb::cast<std::string>(m.attr("__name__")) + ".UcError").c_str(), nullptr, nullptr);
	if (!uc_error_type) {
		throw nb::python_error();
	}
	// the uc_err of an error, which every instance sets
	nb::handle(uc_error_type).attr("errno") = (int)UC_ERR_OK;
	m.attr("UcError") = nb::handle(uc_error_type);
	nb::register_exception_translator([](const std::exception_ptr &pointer, void *) {
		try {
			std::rethrow_exception(pointer);
		}
		catch (const UcError &e) {
			nb::object error = nb::handle(uc_error_type)(e.what());
			error.attr("errno") = (int)e.err;
			PyErr_SetObject(uc_error_type, error.ptr());
		}
	});

	nb::class_<PyUcContext>(m, "UcContext", "A copy of the CPU context of a Uc.");

	nb::class_<PyUc>(m, "Uc", nb::type_slots(uc_slots), "An instance of unicorn.")
		.def(nb::init<int, int>(), "arch"_a, "mode"_a, "Open unicorn for a uc_arch and uc_mode.")

		// Registers
		.def("reg_read", &PyUc::reg_read, "regid"_a, nb::sig("def reg_read(self, regid: int) -> int"),
			"The value of a register that holds an integer.")
		.def("reg_write", &PyUc::reg_write, "regid"_a, "value"_a,
			"Set a register that holds an integer. A value that does not fit a register of up to 64 bits wraps "
			"around.")
		.def("reg_read_x86_fpr", [](PyUc &uc, int regid) {
			// unicorn's layout of an x87 register: 64 bits of mantissa, then 16 of sign and exponent
			uint8_t buffer[MAX_REGISTER_BYTE_SIZE] = {};
			size_t size = sizeof(buffer);
			check(uc_reg_read2(uc.uc, regid, buffer, &size));
			uint64_t mantissa;
			uint16_t exponent;
			if (size != sizeof(mantissa) + sizeof(exponent)) {
				throw nb::value_error("not an x87 register");
			}
			memcpy(&mantissa, buffer, sizeof(mantissa));
			memcpy(&exponent, buffer + sizeof(mantissa), sizeof(exponent));
			return std::make_pair(mantissa, exponent);
		}, "regid"_a, "The (mantissa, exponent) of an x87 register, the latter with the sign on top.")
		.def("reg_write_x86_fpr", [](PyUc &uc, int regid, uint64_t mantissa, uint16_t exponent) {
			uint8_t buffer[sizeof(mantissa) + sizeof(exponent)];
			size_t size = sizeof(buffer);
			if (uc.reg_size(regid) != size) {
				throw nb::value_error("not an x87 register");
			}
			memcpy(buffer, &mantissa, sizeof(mantissa));
			memcpy(buffer + sizeof(mantissa), &exponent, sizeof(exponent));
			check(uc_reg_write2(uc.uc, regid, buffer, &size));
		}, "regid"_a, "mantissa"_a, "exponent"_a)
		.def("reg_write_x86_mmr", [](PyUc &uc, int regid, uint16_t selector, uint64_t base, uint32_t limit,
		  uint32_t flags) {
			uc_x86_mmr mmr;
			memset(&mmr, 0, sizeof(mmr));
			mmr.selector = selector;
			mmr.base = base;
			mmr.limit = limit;
			mmr.flags = flags;
			size_t size = sizeof(mmr);
			check(uc_reg_write2(uc.uc, regid, &mmr, &size));
		}, "regid"_a, "selector"_a, "base"_a, "limit"_a, "flags"_a,
			"Set a memory-management register of x86: GDTR, IDTR, LDTR or TR.")
		.def("msr_read", [](PyUc &uc, uint32_t msr_id) {
			uc_x86_msr msr = {msr_id, 0};
			size_t size = sizeof(msr);
			check(uc_reg_read2(uc.uc, UC_X86_REG_MSR, &msr, &size));
			return msr.value;
		}, "msr_id"_a, "The value of a model-specific register of x86.")
		.def("msr_write", [](PyUc &uc, uint32_t msr_id, uint64_t value) {
			uc_x86_msr msr = {msr_id, value};
			size_t size = sizeof(msr);
			check(uc_reg_write2(uc.uc, UC_X86_REG_MSR, &msr, &size));
		}, "msr_id"_a, "value"_a)

		// Memory
		.def("mem_map", [](PyUc &uc, uint64_t address, uint64_t size, uint32_t perms) {
			check(uc_mem_map(uc.uc, address, size, perms));
		}, "address"_a, "size"_a, "perms"_a = (uint32_t)UC_PROT_ALL)
		.def("mem_map_ptr", [](PyUc &uc, uint64_t address, uint64_t size, uint32_t perms, WritableBytes data) {
			if (data.size() < size) {
				throw nb::value_error("data is shorter than the mapping");
			}
			check(uc_mem_map_ptr(uc.uc, address, size, perms, data.data()));
			uc.mapped_buffers.insert_or_assign(address, std::move(data));
		}, "address"_a, "size"_a, "perms"_a, "data"_a,
			"Map ``data`` itself as the memory at ``address``. It is kept alive until that memory is unmapped.")
		.def("mem_unmap", [](PyUc &uc, uint64_t address, uint64_t size) {
			check(uc_mem_unmap(uc.uc, address, size));
			auto first = uc.mapped_buffers.lower_bound(address);
			auto last = first;
			while (last != uc.mapped_buffers.end() && last->first - address < size) {
				++last;
			}
			uc.mapped_buffers.erase(first, last);
		}, "address"_a, "size"_a)
		.def("mem_read", [](PyUc &uc, uint64_t address, uint64_t size) {
			std::vector<char> data(size);
			check(uc_mem_read(uc.uc, address, data.data(), size));
			return nb::bytes(data.data(), size);
		}, "address"_a, "size"_a)
		.def("mem_write", [](PyUc &uc, uint64_t address, Bytes data) {
			check(uc_mem_write(uc.uc, address, data.data(), data.size()));
		}, "address"_a, "data"_a, "Write ``data`` to memory, without copying it first.")

		// Emulation
		.def("emu_start", [](PyUc &uc, uint64_t begin, uint64_t until, uint64_t timeout, size_t count) {
			// hooks call back into Python, each taking the GIL for itself
			nb::gil_scoped_release release;
			check(uc_emu_start(uc.uc, begin, until, timeout, count));
		}, "begin"_a, "until"_a, "timeout"_a = 0, "count"_a = 0,
			"Emulate from ``begin`` until reaching ``until``, or for ``timeout`` microseconds or ``count`` "
			"instructions if those are not zero.")
		.def("context_save", [](PyUc &uc) {
			uc_context *context;
			check(uc_context_alloc(uc.uc, &context));
			auto result = std::make_unique<PyUcContext>(context);
			check(uc_context_save(uc.uc, context));
			return result.release();
		}, nb::rv_policy::take_ownership)
		.def("context_restore", [](PyUc &uc, const PyUcContext &context) {
			check(uc_context_restore(uc.uc, context.context));
		}, "context"_a, "Take on a CPU context, which may be that of another Uc of the same architecture and mode.")

		// Hooks. An exception that a callback raises stops the emulation and is reported as unraisable.
		.def("hook_add_intr", [](PyUc &uc, nb::object callback) {
			return uc.hook_add(std::move(callback), UC_HOOK_INTR, (void *)PyUc::hook_intr);
		}, "callback"_a, nb::sig("def hook_add_intr(self, callback: collections.abc.Callable[[int], object]) -> int"),
			"Call ``callback`` with the number of each interrupt. Returns the handle of the hook.")
		.def("hook_add_insn", [](PyUc &uc, int insn, nb::object callback) {
			void *trampoline = insn == UC_X86_INS_CPUID ? (void *)PyUc::hook_insn_cpuid : (void *)PyUc::hook_insn;
			return uc.hook_add(std::move(callback), UC_HOOK_INSN, trampoline, insn);
		}, "insn"_a, "callback"_a,
			nb::sig("def hook_add_insn(self, insn: int, callback: collections.abc.Callable[[], object]) -> int"),
			"Call ``callback`` at each cpuid, syscall or sysenter instruction of x86, whichever ``insn`` is. "
			"Unicorn skips a cpuid instruction if its callback returns something true. Returns the handle of the "
			"hook.")
		.def("hook_del", &PyUc::hook_del, "handle"_a);

	nb::class_<memory_value_t>(m, "MemoryValue", "A byte of memory that a symbolic VEX statement depends on.")
		.def_ro("address", &memory_value_t::address)
		.def_ro("value", &memory_value_t::value)
		.def_ro("is_value_set", &memory_value_t::is_value_set)
		.def_ro("is_value_symbolic", &memory_value_t::is_value_symbolic);

	nb::class_<register_value_t>(m, "RegisterValue", "The concrete value of a register at the start of a block.")
		.def_ro("offset", &register_value_t::offset)
		.def_prop_ro("value", [](const register_value_t &reg) {
			return nb::bytes((const char *)reg.value, MAX_REGISTER_BYTE_SIZE);
		}, "The MAX_REGISTER_BYTE_SIZE bytes of the register's storage, of which the first ``size`` are in use.")
		.def_ro("size", &register_value_t::size);

	nb::class_<VEXStmtDetails>(m, "VEXStmtDetails", "A VEX statement to execute symbolically.")
		.def_ro("stmt_idx", &VEXStmtDetails::stmt_idx)
		.def_ro("has_memory_dep", &VEXStmtDetails::has_memory_dep)
		.def_ro("memory_values", &VEXStmtDetails::memory_values);

	nb::class_<BlockDetails>(m, "BlockDetails", "A block that has VEX statements to execute symbolically.")
		.def_ro("block_addr", &BlockDetails::block_addr)
		.def_ro("block_size", &BlockDetails::block_size)
		.def_ro("block_trace_ind", &BlockDetails::block_trace_ind)
		.def_ro("has_symbolic_exit", &BlockDetails::has_symbolic_exit)
		.def_ro("symbolic_vex_stmts", &BlockDetails::symbolic_vex_stmts)
		.def_ro("register_values", &BlockDetails::register_values);

	nb::class_<PyState>(m, "State", nb::type_slots(state_slots), "The native side of a run of a state in unicorn.")
		.def("__init__", [](PyState *state, nb::handle_t<PyUc> uc, simos_t simos, bool handle_symbolic_addrs,
		  bool handle_symbolic_conditions, bool handle_symbolic_syscalls) {
			new (state) PyState(nb::borrow(uc), simos, handle_symbolic_addrs, handle_symbolic_conditions,
				handle_symbolic_syscalls);
		}, "uc"_a, "simos"_a, "handle_symbolic_addrs"_a, "handle_symbolic_conditions"_a,
			"handle_symbolic_syscalls"_a, "``uc`` is the unicorn to run in, which the state keeps alive.")
		.def("hook", [](PyState &state) { state.hook(); })
		.def("unhook", [](PyState &state) { state.unhook(); })
		.def("start", [](PyState &state, uint64_t pc, uint64_t step) {
			// hooks call back into Python, each taking the GIL for itself
			nb::gil_scoped_release release;
			return (int)state.start(pc, step);
		}, "pc"_a, "step"_a, "Emulate up to ``step`` blocks from ``pc``. Returns the uc_err of unicorn.")
		.def("stop", [](PyState &state, stop_t reason) { state.stop(reason); }, "reason"_a)
		.def("sync", [](PyState &state) { return state.sync(); },
			"The (address, length) ranges of memory that unicorn wrote and angr has yet to read back.")
		.def("step", [](PyState &state) { return state.cur_steps; }, "The number of blocks executed.")
		.def("bbl_addrs", [](PyState &state) { return state.bbl_addrs; })
		.def("stack_pointers", [](PyState &state) { return state.stack_pointers; })
		.def("syscall_count", [](PyState &state) { return state.syscall_count; })
		.def("executed_pages", [](PyState &state) {
			return std::vector<address_t>(state.executed_pages.begin(), state.executed_pages.end());
		})
		.def("set_last_block_details", [](PyState &state, address_t block_addr, int64_t curr_count, int64_t tot_count) {
			state.set_last_block_details(block_addr, curr_count, tot_count);
		}, "block_addr"_a, "curr_count"_a, "tot_count"_a)
		.def("set_stops", [](PyState &state, std::vector<address_t> stops) {
			state.set_stops(stops.size(), stops.data());
		}, "stops"_a)
		.def("set_tracking", [](PyState &state, bool track_bbls, bool track_stack) {
			state.track_bbls = track_bbls;
			state.track_stack = track_stack;
		}, "track_bbls"_a, "track_stack"_a)
		.def("set_map_callback", [](PyState &state, nb::object callback) {
			state.map_callback = std::move(callback);
		}, "callback"_a.none(),
			"Set the callable that maps the pages of an access to unmapped memory: called with the uc_mem_type, "
			"address, size and value of the access, it returns whether the access can now go ahead.")

		// Memory
		.def("activate_page", [](PyState &state, address_t address, WritableBytes taint, WritableBytes data) {
			check_size(Bytes(taint), ANGR_PAGE_BITMAP_SIZE, "taint");
			check_size(Bytes(data), ANGR_PAGE_SIZE, "data");
			state.page_activate(address, taint.data(), data.data());
			state.borrowed.emplace_back(taint);
			state.borrowed.emplace_back(data);
		}, "address"_a, "taint"_a, "data"_a,
			"Start tracking the taint of the page at ``address``, which unicorn maps as ``data`` itself. ``taint`` "
			"is its symbolic bitmap, one bit per byte. Both are updated in place until the state is gone.")
		.def("activate_page", [](PyState &state, address_t address, Bytes taint) {
			check_size(taint, ANGR_PAGE_BITMAP_SIZE, "taint");
			state.page_activate(address, const_cast<uint8_t *>(taint.data()), nullptr);
		}, "address"_a, "taint"_a,
			"Start tracking the taint of the page at ``address``, which unicorn has a copy of. The bitmap is copied.")
		.def("get_concrete_writes_to_reexecute", [](PyState &state) {
			return std::vector<std::pair<uint64_t, uint8_t>>(
				state.concrete_writes_to_reexecute.begin(), state.concrete_writes_to_reexecute.end());
		}, "The (address, value) pairs of the concrete byte writes that angr has to perform again.")

		// Stop analysis
		.def("get_stop_details", [](PyState &state) { return state.stop_details; })

		// Symbolic register tracking
		.def("enable_symbolic_reg_tracking", [](PyState &state, int guest, nb::dict archinfo) {
			state.vex_archinfo = vex_archinfo_from_dict(archinfo);
			state.vex_guest = (VexArch)guest;
		}, "guest"_a, "archinfo"_a,
			"Track symbolic registers, lifting as the VexArch ``guest`` with the VexArchInfo that ``archinfo`` "
			"describes by field name.")
		.def("disable_symbolic_reg_tracking", [](PyState &state) { state.vex_guest = VexArch_INVALID; })
		.def("symbolic_register_data", [](PyState &state, const std::vector<vex_reg_offset_t> &offsets) {
			state.symbolic_registers.clear();
			state.symbolic_registers.insert(offsets.begin(), offsets.end());
		}, "offsets"_a)
		.def("get_symbolic_registers", [](PyState &state) {
			return std::vector<vex_reg_offset_t>(state.symbolic_registers.begin(), state.symbolic_registers.end());
		})
		.def("set_artificial_registers", [](PyState &state, const std::vector<vex_reg_offset_t> &offsets) {
			state.artificial_vex_registers.clear();
			state.artificial_vex_registers.insert(offsets.begin(), offsets.end());
		}, "offsets"_a)
		.def("set_vex_to_unicorn_reg_mappings", [](PyState &state, const std::vector<vex_reg_offset_t> &vex_offsets,
		  const std::vector<uint64_t> &unicorn_ids, const std::vector<uint64_t> &reg_sizes) {
			check_same_size(vex_offsets.size(), unicorn_ids.size());
			check_same_size(vex_offsets.size(), reg_sizes.size());
			state.vex_to_unicorn_map.clear();
			for (size_t i = 0; i < vex_offsets.size(); i++) {
				state.vex_to_unicorn_map.emplace(vex_offsets[i], std::make_pair(unicorn_ids[i], reg_sizes[i]));
			}
		}, "vex_offsets"_a, "unicorn_ids"_a, "reg_sizes"_a)
		.def("set_cpu_flags_details", [](PyState &state, const std::vector<vex_reg_offset_t> &flag_vex_ids,
		  const std::vector<uint64_t> &uc_reg_ids, const std::vector<uint64_t> &bitmasks) {
			check_same_size(flag_vex_ids.size(), uc_reg_ids.size());
			check_same_size(flag_vex_ids.size(), bitmasks.size());
			state.cpu_flags.clear();
			for (size_t i = 0; i < flag_vex_ids.size(); i++) {
				state.cpu_flags.emplace(flag_vex_ids[i], std::make_pair(uc_reg_ids[i], bitmasks[i]));
			}
		}, "flag_vex_ids"_a, "uc_reg_ids"_a, "bitmasks"_a)
		.def("set_register_blacklist", [](PyState &state, const std::vector<vex_reg_offset_t> &offsets) {
			state.blacklisted_registers.clear();
			state.blacklisted_registers.insert(offsets.begin(), offsets.end());
		}, "offsets"_a)
		.def("set_vex_cc_reg_data", [](PyState &state, const std::vector<vex_reg_offset_t> &reg_offsets,
		  const std::vector<uint64_t> &reg_sizes) {
			check_same_size(reg_offsets.size(), reg_sizes.size());
			state.vex_cc_regs.clear();
			for (size_t i = 0; i < reg_offsets.size(); i++) {
				state.vex_cc_regs.emplace(reg_offsets[i], reg_sizes[i]);
			}
		}, "reg_offsets"_a, "reg_sizes"_a)
		.def("set_fp_regs_fp_ops_vex_codes", [](PyState &state, uint64_t start_offset, uint64_t size,
		  const std::vector<uint64_t> &ops) {
			state.fp_reg_vex_data.first = start_offset;
			state.fp_reg_vex_data.second = size;
			state.fp_ops_to_avoid.insert(ops.begin(), ops.end());
		}, "start_offset"_a, "size"_a, "ops"_a)

		// VEX re-execution data
		.def("get_details_of_blocks_with_symbolic_vex_stmts", [](PyState &state) {
			std::vector<BlockDetails> result;
			result.reserve(state.block_details_to_return.size());
			for (auto &block: state.block_details_to_return) {
				BlockDetails details = {
					block.block_addr, block.block_size, block.block_trace_ind, block.has_symbolic_exit, {},
					block.register_values,
				};
				details.symbolic_vex_stmts.reserve(block.symbolic_stmts.size());
				for (auto &stmt: block.symbolic_stmts) {
					details.symbolic_vex_stmts.push_back({stmt.stmt_idx, stmt.has_memory_dep, {}});
					if (stmt.has_memory_dep) {
						details.symbolic_vex_stmts.back().memory_values.assign(
							stmt.memory_values, stmt.memory_values + stmt.memory_values_count);
					}
				}
				result.push_back(std::move(details));
			}
			return result;
		})

		// Syscalls and procedures
		.def("is_interrupt_handled", [](PyState &state) { return state.interrupt_handled; })
		.def("set_cgc_syscall_details", [](PyState &state, uint32_t transmit_num, uint64_t transmit_bbl,
		  uint32_t receive_num, uint64_t receive_bbl, uint64_t receive_size, uint32_t random_num, uint64_t random_bbl) {
			state.cgc_random_sysno = random_num;
			state.cgc_random_bbl = random_bbl;
			state.cgc_receive_sysno = receive_num;
			state.cgc_receive_bbl = receive_bbl;
			state.cgc_receive_max_size = receive_size;
			state.cgc_transmit_sysno = transmit_num;
			state.cgc_transmit_bbl = transmit_bbl;
		}, "transmit_num"_a, "transmit_bbl"_a, "receive_num"_a, "receive_bbl"_a, "receive_size"_a, "random_num"_a,
			"random_bbl"_a)
		.def("set_random_syscall_data", [](PyState &state, std::vector<uint64_t> values, std::vector<uint64_t> sizes) {
			check_same_size(values.size(), sizes.size());
			state.init_random_bytes(values.data(), sizes.data(), values.size());
		}, "values"_a, "sizes"_a)
		.def("set_fd_bytes", [](PyState &state, uint64_t fd, Bytes bytes, Bytes taints, uint64_t read_pos) {
			check_size(taints, bytes.size(), "taints");
			state.fd_init_bytes(fd, (char *)bytes.data(), (taint_t *)taints.data(), bytes.size(), read_pos);
			state.borrowed.push_back(bytes);
			state.borrowed.push_back(taints);
		}, "fd"_a, "bytes"_a, "taints"_a, "read_pos"_a,
			"Set the concrete bytes that reads of ``fd`` return from ``read_pos`` on, and the taint of each.")
		.def("take_transmits", [](PyState &state) {
			nb::list result;
			for (auto &record: state.transmit_records) {
				result.append(nb::make_tuple(record.fd, nb::bytes((const char *)record.data, record.count)));
			}
			for (auto &record: state.transmit_records) {
				free(record.data);
			}
			state.transmit_records.clear();
			return result;
		}, nb::sig("def take_transmits(self) -> list[tuple[int, bytes]]"),
			"Remove and return the (fd, data) of the transmit syscalls that were handled natively.")
		.def("set_ucproc", [](PyState &state, uint64_t hook_addr, const std::string &proc_name) {
			if (proc_name == "malloc") {
				state.uc_procedures[hook_addr] = ucproc_malloc;
			} else if (proc_name == "memset") {
				state.uc_procedures[hook_addr] = ucproc_memset;
			} else {
				return false;
			}
			return true;
		}, "hook_addr"_a, "proc_name"_a,
			"Run the named procedure natively at ``hook_addr``. Returns False if there is no such native procedure.")
		.def("get_heap_base", [](PyState &state) { return state.heap_base; })
		.def("set_heap_base", [](PyState &state, uint64_t base) { state.heap_base = base; }, "base"_a);
}
