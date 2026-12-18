# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# An SSH server that echoes each byte of a session channel, as a program of the host on a TAP device.
#
#     cmake -S examples/host/SSH -B build/host/SSH
#     cmake --build build/host/SSH

cmake_minimum_required(VERSION 3.16)
project(protocore_host_ssh C)

set(PROTOCORE_ENABLE_SSH ON CACHE BOOL "" FORCE)
# The dial of a local forward (ssh -L) to its target, and the resolver and UDP that the dial needs.
set(PROTOCORE_ENABLE_TCP_CLIENT ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_DNS_RESOLVER ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_UDP ON CACHE BOOL "" FORCE)

# The port forward of RFC 4254 sec 7. A session can hold the shell, a local forward, a remote forward and the open
# that the device refuses, at the same time.
add_compile_definitions(PROTOCORE_SSH_PORT_FORWARD=1 PROTOCORE_SSH_MAX_CHANNELS=4)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(SSH "${CMAKE_CURRENT_LIST_DIR}/main.c")
