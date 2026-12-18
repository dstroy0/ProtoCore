# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# An industrial edge gateway, as a program of the host on a TAP device: a dashboard on HTTP, Modbus TCP, and SNMP.
#
#     cmake -S examples/host/Industrial -B build/host/Industrial
#     cmake --build build/host/Industrial

cmake_minimum_required(VERSION 3.16)
project(protocore_host_industrial C)

# SNMP runs over UDP (buffer_sizing.h).
set(PROTOCORE_ENABLE_MODBUS ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_SNMP ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_UDP ON CACHE BOOL "" FORCE)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(Industrial "${CMAKE_CURRENT_LIST_DIR}/main.c")
