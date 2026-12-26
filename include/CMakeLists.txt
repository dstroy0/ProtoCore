# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The single library entry. `#include <protocore.h>` is what a user writes, and nothing else in this
# tree is a public include path. The header is src/protocore.h.
#
# Header-only, and it depends on nothing: it is the umbrella that names the modules a build selected,
# and CMake is what selected them. Twenty modules under src/ include it, which is why it is a module
# rather than a loose header - a target they can depend on rather than a path they happen to reach.

protocore_add_module(include
  HEADER_ONLY
)

# MMgr, embedded_types and idemIP are dependencies, under PROTOCORE_DEPS_DIR. src/CMakeLists.txt sets it. ProtoCore
# builds the MMgr sources of cmake/ProtoCoreDeps.cmake as one target under its own flags.
include(ProtoCoreDeps)
set(_pc_deps "${PROTOCORE_DEPS_DIR}")
list(TRANSFORM PROTOCORE_MMGR_SOURCES PREPEND "${_pc_deps}/MMgr/src/" OUTPUT_VARIABLE _pc_mmgr_files)
add_library(pc_mmgr OBJECT ${_pc_mmgr_files})
target_include_directories(pc_mmgr PUBLIC "${PROTOCORE_ROOT}/src")
target_link_libraries(pc_mmgr PUBLIC pc_deps)
# On a MinGW target, the assembler writes the offset of a weak default in its section into each
# reference to that weak name. The linker keeps that addend when it binds the name. Every
# reference to a weak default off offset 0 thus reaches the wrong address. One section for each
# function and each object puts every weak default at offset 0 of its own section.
if(MINGW)
  target_compile_options(pc_mmgr PRIVATE -ffunction-sections -fdata-sections)
endif()

# A program defines the hooks that the turnstiles of embedded_types call: embed_word_wait,
# embed_word_wake, embed_clock_ns and embed_thread_place. A device build gets them from its vendor
# arm. This host build takes the definitions from test/support/host_wait.c of MMgr. That file sets its own
# feature set before its first include.
add_library(pc_mmgr_host_hooks OBJECT "${_pc_deps}/MMgr/test/support/host_wait.c")
target_include_directories(pc_mmgr_host_hooks PRIVATE "${_pc_deps}/MMgr/test/support"
  "${PROTOCORE_ROOT}/src")
target_link_libraries(pc_mmgr_host_hooks PRIVATE pc_deps)
if(WIN32)
  # WaitOnAddress and WakeByAddressAll are in the synchronization library.
  target_link_libraries(pc_mmgr_host_hooks PUBLIC synchronization)
endif()


# The library arith: the root, the sines and the logarithms, with no function of the C library.
list(TRANSFORM PROTOCORE_ARITH_SOURCES PREPEND "${_pc_deps}/arith/src/" OUTPUT_VARIABLE _pc_arith_files)
add_library(pc_arith STATIC ${_pc_arith_files})
target_link_libraries(pc_arith PUBLIC pc_deps)

# The idemIP sources of cmake/ProtoCoreDeps.cmake. The tree includes itself as "src/...". Thus the root of idemIP is
# its include root. A static library gives each program only the files that the program calls. Thus the link-time
# optimization does not compile the full stack again for each test.
list(TRANSFORM PROTOCORE_IDEMIP_SOURCES PREPEND "${_pc_deps}/idemIP/src/" OUTPUT_VARIABLE _pc_idemip_files)
add_library(pc_idemip STATIC ${_pc_idemip_files})
target_include_directories(pc_idemip PUBLIC "${PROTOCORE_ROOT}/src")
target_link_libraries(pc_idemip PUBLIC pc_deps)
if(MINGW)
  target_compile_options(pc_idemip PRIVATE -ffunction-sections -fdata-sections)
endif()
