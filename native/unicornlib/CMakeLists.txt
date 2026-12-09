cmake_minimum_required(VERSION 3.18)
project(unicornlib LANGUAGES C CXX)

# Passed in by setup.py; both point into the installed pyvex package.
set(PYVEX_INCLUDE_PATH "" CACHE PATH "Directory holding libvex.h and pyvex.h")
set(PYVEX_LIB_PATH "" CACHE PATH "Directory holding the pyvex library")

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

find_package(Python 3.12 COMPONENTS Interpreter Development.Module OPTIONAL_COMPONENTS Development.SABIModule REQUIRED)
find_package(nanobind CONFIG REQUIRED)

find_library(PYVEX_LIBRARY NAMES pyvex PATHS "${PYVEX_LIB_PATH}" NO_DEFAULT_PATH REQUIRED)

# One shared object serves two loaders while the port is in progress: Python imports it as the
# extension module angr.unicornlib (nanobind), and angr.state_plugins.unicorn_engine also opens the
# very same file with ctypes for the simunicorn_* functions that have not been ported yet.
#
# NOMINSIZE/NOSTRIP: nanobind defaults to -Os and a stripped binary, which suits glue code but not
# the emulation hot paths that live in this library.
nanobind_add_module(
  unicornlib
  STABLE_ABI
  NB_STATIC
  NOMINSIZE
  NOSTRIP
  bindings.cpp
  sim_unicorn.cpp
  procedures.cpp
  log.c
  unicorn_dynamic.c
)

# nanobind hides every C++ symbol by default. The remaining extern "C" simunicorn_* entry points are
# defined in C++ sources and must stay visible for ctypes.
set_target_properties(unicornlib PROPERTIES CXX_VISIBILITY_PRESET default C_VISIBILITY_PRESET default)

target_include_directories(unicornlib PRIVATE vendor "${PYVEX_INCLUDE_PATH}")
target_link_libraries(unicornlib PRIVATE "${PYVEX_LIBRARY}" ${CMAKE_DL_LIBS})

if(APPLE)
  set_target_properties(unicornlib PROPERTIES BUILD_RPATH "${PYVEX_LIB_PATH}" INSTALL_RPATH "${PYVEX_LIB_PATH}")
endif()

if(MSVC)
  # Export list for the functions still reached through ctypes.
  target_sources(unicornlib PRIVATE unicornlib.def)
endif()

install(TARGETS unicornlib LIBRARY DESTINATION .)
