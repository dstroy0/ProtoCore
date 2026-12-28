# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0)
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Outbound https:// requests over TLS 1.3, with a CA that the user trusts, as a program of the host on a TAP device.
#
#     cmake -S examples/host/HttpsClient -B build/host/HttpsClient
#     cmake --build build/host/HttpsClient

cmake_minimum_required(VERSION 3.16)
project(protocore_host_https_client C)

set(PROTOCORE_ENABLE_TCP_CLIENT ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_HTTP_CLIENT ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_DNS_RESOLVER ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_TLS ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_TLS_RPK ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_TLS_CLIENT ON CACHE BOOL "" FORCE)
# The program trusts a CA, and reads the X.509 certificates of the servers.
set(PROTOCORE_ENABLE_X509 ON CACHE BOOL "" FORCE)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(HttpsClient "${CMAKE_CURRENT_LIST_DIR}/main.c")
