# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The directories below. A new module is a new directory and a line here - nothing central holds a
# list of modules. Thus there is nothing else to keep in step.
#
# One target per module - a .c under src/ and the .h beside it. The dependencies are read out of what
# each module includes, resolved back to whichever module owns that header. Thus nothing here is
# maintained by hand.
#
# OBJECT libraries: a module contributes its objects to whatever links it, which is the same single
# link the flat source list produced, while still carrying its include directories and its
# dependencies as usage requirements. The header graph is acyclic, which is what OBJECT requires -
# `build modules --cycles` checks it, and only header edges can close a loop. Two .c files calling
# each other's published handle is ordinary C and is PRIVATE. Thus it is not part of that graph.

# Everything compiles against the entry point and the primitive types it assembles.
add_library(pc_config INTERFACE)
# The production include path. The test build adds the directories of the suites to it, and no
# production build reaches test/.
target_include_directories(pc_config INTERFACE
  "${PROTOCORE_ROOT}/src"
  "${PROTOCORE_ROOT}")

# MMgr, embedded_types and idemIP are dependencies, and their submodules are include/MMgr, include/embedded_types and
# include/idemIP. The file cmake/ProtoCoreDeps.cmake gives their include directories and the sources that ProtoCore
# builds.
include(ProtoCoreDeps)
set(PROTOCORE_DEPS_DIR "${PROTOCORE_ROOT}/include" CACHE PATH "The directory of MMgr, embedded_types and idemIP")
foreach(_pc_dep MMgr embedded_types idemIP)
  if(NOT EXISTS "${PROTOCORE_DEPS_DIR}/${_pc_dep}/library.json")
    message(FATAL_ERROR "ProtoCore needs ${_pc_dep} at ${PROTOCORE_DEPS_DIR}/${_pc_dep}: git submodule update --init")
  endif()
endforeach()
list(TRANSFORM PROTOCORE_DEP_INCLUDE_DIRS PREPEND "${PROTOCORE_DEPS_DIR}/" OUTPUT_VARIABLE _pc_dep_include_dirs)
add_library(pc_deps INTERFACE)
target_include_directories(pc_deps INTERFACE ${_pc_dep_include_dirs})
target_link_libraries(pc_config INTERFACE pc_deps)

# Every feature flag, and the -D that carries each one to the compiler. Read here, before the module
# directories below: protocore_add_module() returns early when its GATE is off. Thus the options have
# to be settled before the first module asks. Needs pc_config, which is why it is not higher up.
include(ProtoCoreOptions)

# One module. DEPS are other modules; each is PUBLIC. Thus a consumer that links this one also gets
# their headers and their own dependencies without naming them.
function(protocore_module name)
  cmake_parse_arguments(M "" "" "SOURCES;PUBLIC;PRIVATE" ${ARGN})
  add_library(${name} OBJECT ${M_SOURCES})
  target_link_libraries(${name} PUBLIC pc_config ${M_PUBLIC})
  if(M_PRIVATE)
    target_link_libraries(${name} PRIVATE ${M_PRIVATE})
  endif()
endfunction()

# A module with no .c beside its .h: header-only, and a consumer still depends on it. INTERFACE. Thus
# it contributes no objects but carries its own dependencies onward exactly as a compiled one does.
function(protocore_header_module name)
  cmake_parse_arguments(M "" "" "DEPS" ${ARGN})
  add_library(${name} INTERFACE)
  target_link_libraries(${name} INTERFACE pc_config ${M_DEPS})
endfunction()

add_subdirectory(crypto)
add_subdirectory(network_drivers)
add_subdirectory(protocore)
add_subdirectory(server)
add_subdirectory(services)
add_subdirectory(shared)
