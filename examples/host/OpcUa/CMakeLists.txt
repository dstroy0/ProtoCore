# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The OPC UA server of examples/L7-Application/OpcUa, as a program of the host on a TAP device.

cmake_minimum_required(VERSION 3.16)
project(protocore_host_opcua C)

set(PROTOCORE_ENABLE_OPCUA ON CACHE BOOL "" FORCE)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(OpcUa "${CMAKE_CURRENT_LIST_DIR}/main.c")
