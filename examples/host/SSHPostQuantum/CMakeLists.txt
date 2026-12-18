# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# An SSH server whose key exchange is post-quantum: mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com, and
# no classical method. It echoes each byte of a session channel, as a program of the host on a TAP device.
#
#     cmake -S examples/host/SSHPostQuantum -B build/host/SSHPostQuantum
#     cmake --build build/host/SSHPostQuantum

cmake_minimum_required(VERSION 3.16)
project(protocore_host_ssh_post_quantum C)

set(PROTOCORE_ENABLE_SSH ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_PQC_KEX ON CACHE BOOL "" FORCE)
# The modules of the two hybrids. The C side takes each of these flags from PROTOCORE_ENABLE_PQC_KEX. No option states
# them. Thus the gate of each module reads these variables.
set(PROTOCORE_ENABLE_SHA3 ON)
set(PROTOCORE_ENABLE_MLKEM ON)
set(PROTOCORE_ENABLE_SNTRUP761 ON)

# The key exchange offers and accepts only the two hybrids. A client with no hybrid gets no session.
add_compile_definitions(PROTOCORE_SSH_KEX_HYBRID_ONLY=1)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(SSHPostQuantum "${CMAKE_CURRENT_LIST_DIR}/main.c")
