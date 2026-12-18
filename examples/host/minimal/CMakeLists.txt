# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# A web server with one route, as a program of the host on a TAP device.
#
#     cmake -S examples/host/minimal -B build/host/minimal
#     cmake --build build/host/minimal

cmake_minimum_required(VERSION 3.16)
project(protocore_host_minimal C)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(minimal "${CMAKE_CURRENT_LIST_DIR}/main.c")
