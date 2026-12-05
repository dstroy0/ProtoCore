# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# An SSH server that echoes each byte of a session channel, as a program of the host on a TAP device.
#
#     cmake -S examples/host/SSH -B build/host/SSH
#     cmake --build build/host/SSH

cmake_minimum_required(VERSION 3.16)
project(protocore_host_ssh C)

set(PROTOCORE_ENABLE_SSH ON CACHE BOOL "" FORCE)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(SSH "${CMAKE_CURRENT_LIST_DIR}/main.c")
