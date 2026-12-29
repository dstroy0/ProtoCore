# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The build of one host example: the library and one main.c, as a program of the host, on a TAP device.
#
# The project of an example sets its features as options before it includes this file, and then calls
# protocore_host_example(<name> <main.c>). The options decide which modules exist. Thus the program links only
# the modules that pass their gate.
#
# The base is that of test/CMakeLists.txt: the clock of the caller, and MMgr with no engine. The platform of the
# host comes from test/core_setup/hal/host, as it does for test/core_setup/hal/host/tap_echo.c.
#
# The program runs on the host, and so its word is the word of the host. The header embed_types.h takes it from the
# width of a pointer. The test environments set the word of the board profile in its place, because they model the
# device.

cmake_minimum_required(VERSION 3.16)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
get_filename_component(PROTOCORE_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

add_compile_definitions(EMBED_CLOCK_SOURCE=EMBED_CLOCK_CALLER EMBED_CLOCK_HZ=1000000000
                        PRAET_RECOVERY=0 PRAET_CHANNELS=8 PRAET_SETTLE_MICROS=0 PRAET_KEEPALIVE_MICROS=1000)
add_compile_definitions(_POSIX_C_SOURCE=200809L PROTOCORE_HAS_NET_STACK=1)
# The program runs the stack and the server in its one thread, and so no worker task runs them. The task calls of
# test/core_setup/hal/host record a task and do not run it.
add_compile_definitions(PROTOCORE_HAS_SCHEDULER=0)

# PROTOCORE_HOST_COVERAGE builds the program for gcov, as test/harness.py builds a test environment under --coverage:
# -O0, with atomic counters. The program then links test/core_setup/hal/host/coverage_dump.c, and SIGTERM writes the
# counters. Thus test/harness.py host-coverage can run the checks of an example and measure the lines that they run.
option(PROTOCORE_HOST_COVERAGE "Build the example for gcov, and write the counters at SIGTERM (Linux)" OFF)
if(PROTOCORE_HOST_COVERAGE)
  add_compile_options(-g -O0 --coverage -fprofile-update=atomic -ffunction-sections -fdata-sections
                      "-DEMBED_INLINE=static inline")
  add_link_options(--coverage)
else()
  add_compile_options(-O1 -ffunction-sections -fdata-sections)
endif()

# A Linux program links no C library. src/ports/host/linux_start.c has the start of the program, and the link has
# -nostdlib. Thus one name of the C library stops the link. The runtime of gcov needs that library, and a build for
# gcov links it. The stack protector of the distribution reads its word from the C library, and thus it is off.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT PROTOCORE_HOST_COVERAGE)
  set(PROTOCORE_HOST_NO_LIBC ON)
  add_compile_options(-fno-stack-protector)
endif()

# The stack, the server and its route table. An example adds its own features to these.
set(PROTOCORE_ENABLE_TCP ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_HTTP_ROUTE ON CACHE BOOL "" FORCE)

list(APPEND CMAKE_MODULE_PATH "${PROTOCORE_ROOT}/cmake")
include(ProtoCoreModule)
add_subdirectory("${PROTOCORE_ROOT}/src" "${CMAKE_CURRENT_BINARY_DIR}/pc_src")
add_subdirectory("${PROTOCORE_ROOT}/src/ports" "${CMAKE_CURRENT_BINARY_DIR}/pc_ports")
add_subdirectory("${PROTOCORE_ROOT}/include" "${CMAKE_CURRENT_BINARY_DIR}/pc_include")
target_include_directories(pc_config INTERFACE "${PROTOCORE_ROOT}/test/core_setup/hal/host")
# The physical backend of a host: a link that can be up, and that answers from its own state (physical.h). The
# facts of the platform, such as the free memory, come from the OS through src/ports/host. The test doubles of
# host_platform.c stay out.
add_subdirectory("${PROTOCORE_ROOT}/test/core_setup/hal/host/physical" "${CMAKE_CURRENT_BINARY_DIR}/pc_physical")

# One program: main.c, each module that passed its gate, MMgr with its host hooks, and idemIP.
#
# A module can name, as a dependency, a module whose gate is off. That module has no target, and the
# linker would then read its name as a library. A module with its gate off holds nothing. Thus an empty
# target under its name stands for it.
function(protocore_host_example name main_source)
  get_property(_modules GLOBAL PROPERTY PROTOCORE_MODULE_TARGETS)
  foreach(_module IN LISTS _modules)
    get_target_property(_deps ${_module} INTERFACE_LINK_LIBRARIES)
    foreach(_dep IN LISTS _deps)
      if(_dep MATCHES "^pc_" AND NOT TARGET ${_dep})
        add_library(${_dep} INTERFACE)
      endif()
    endforeach()
  endforeach()
  add_executable(${name} "${main_source}")
  if(PROTOCORE_HOST_COVERAGE)
    target_sources(${name} PRIVATE "${PROTOCORE_ROOT}/test/core_setup/hal/host/coverage_dump.c")
  endif()
  target_link_libraries(${name} PRIVATE ${_modules} pc_mmgr pc_idemip)
  if(PROTOCORE_HOST_NO_LIBC)
    set(_start "${PROTOCORE_ROOT}/src/ports/host/linux_start.c")
    # The compiler writes its calls of memcpy after the link-time optimization. Thus this file has none.
    set_source_files_properties("${_start}" PROPERTIES COMPILE_OPTIONS "-fno-lto")
    target_sources(${name} PRIVATE "${_start}")
    target_link_options(${name} PRIVATE -nostdlib -static -no-pie)
    # The arithmetic of the compiler, as the division of a type that the processor does not divide
    target_link_libraries(${name} PRIVATE gcc)
  else()
    target_link_libraries(${name} PRIVATE pc_mmgr_host_hooks)
  endif()
  if(NOT WIN32)
    target_link_options(${name} PRIVATE -Wl,--gc-sections)
  endif()
endfunction()
