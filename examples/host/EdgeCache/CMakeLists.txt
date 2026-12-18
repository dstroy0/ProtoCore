# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# A caching reverse proxy in front of an HTTP origin on the host, as a program of the host on a TAP device.
#
#     cmake -S examples/host/EdgeCache -B build/host/EdgeCache
#     cmake --build build/host/EdgeCache

cmake_minimum_required(VERSION 3.16)
project(protocore_host_edge_cache C)

# The features of examples/L7-Application/EdgeCache/build_opt.h, without the SD tier: the host has no card. The range
# feature answers a Range request from the cache (RFC 9110 sec 14).
set(PROTOCORE_ENABLE_EDGE_CACHE ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_HTTP_CACHE ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_HTTP_CLIENT ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_TCP_CLIENT ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_DNS_RESOLVER ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_UDP ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_RANGE ON CACHE BOOL "" FORCE)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(EdgeCache "${CMAKE_CURRENT_LIST_DIR}/main.c")
