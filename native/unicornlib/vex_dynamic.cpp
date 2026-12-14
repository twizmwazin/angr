// Resolves the functions of libpyvex at runtime, as unicorn_dynamic.c does for unicorn.

#if defined(_WIN32)
#define NOMINMAX
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include <string>

#include <nanobind/nanobind.h>
#include <nanobind/stl/string.h>

#include "sim_unicorn.hpp"

namespace nb = nanobind;

LibPyVEX libpyvex = {};

void simunicorn_setup_vex_imports() {
	if (libpyvex.vex_lift) {
		return;
	}
#if defined(_WIN32)
	const char *name = "pyvex.dll";
#elif defined(__APPLE__)
	const char *name = "libpyvex.dylib";
#else
	const char *name = "libpyvex.so";
#endif
	nb::object files = nb::module_::import_("importlib.resources").attr("files")("pyvex");
	std::string path = nb::cast<std::string>(nb::str(files.attr("joinpath")("lib", name)));

#if defined(_WIN32)
	HMODULE handle = LoadLibraryA(path.c_str());
#define SYMBOL(name) GetProcAddress(handle, name)
#else
	void *handle = dlopen(path.c_str(), RTLD_NOW);
#define SYMBOL(name) (handle ? dlsym(handle, name) : NULL)
#endif
#define XX(x) \
	*((void **)&libpyvex.x) = (void *)SYMBOL(#x); \
	if (!libpyvex.x) { \
		throw nb::import_error(("could not load " #x " from " + path).c_str()); \
	}
	XX(typeOfIRExpr)
	XX(sizeofIRType)
	XX(vex_lift) // last, as it being set is what marks the imports as resolved
}
