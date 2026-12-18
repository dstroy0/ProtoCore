# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The check of an update image with HSS and XMSS, as a program of the host on a TAP device.
#
#     cmake -S examples/host/PostQuantumUpdateCheck -B build/host/PostQuantumUpdateCheck
#     cmake --build build/host/PostQuantumUpdateCheck

cmake_minimum_required(VERSION 3.16)
project(protocore_host_post_quantum_update_check C)

# The two verifiers, and the hashes under them. No option states these flags. Thus the gate of each module reads these
# variables, and the compiler gets the two verifiers as definitions. The C side takes SHA-3 from them.
set(PROTOCORE_ENABLE_LMS ON)
set(PROTOCORE_ENABLE_XMSS ON)
set(PROTOCORE_ENABLE_SHA3 ON)
add_compile_definitions(PROTOCORE_ENABLE_LMS=1 PROTOCORE_ENABLE_XMSS=1)
# A body is the length of a signature, a signature of 2,644 bytes at most, then the image. The parser reads the body
# from the receive ring of the connection, and so the ring holds a body too.
add_compile_definitions(BODY_BUF_SIZE=4096 RX_BUF_SIZE=4096 MAX_CONNS=2)

set(UPDATE_CHECK_SKETCH "${CMAKE_CURRENT_LIST_DIR}/../../L7-Application/PostQuantumUpdateCheck")
include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(PostQuantumUpdateCheck "${CMAKE_CURRENT_LIST_DIR}/main.c")
target_sources(PostQuantumUpdateCheck PRIVATE "${UPDATE_CHECK_SKETCH}/update_check.c")
target_include_directories(PostQuantumUpdateCheck PRIVATE "${UPDATE_CHECK_SKETCH}")
