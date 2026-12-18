# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# An HTTPS server whose TLS 1.3 key exchange is X25519MLKEM768, as a program of the host on a TAP device.
#
#     cmake -S examples/host/HTTPSPostQuantum -B build/host/HTTPSPostQuantum
#     cmake --build build/host/HTTPSPostQuantum

cmake_minimum_required(VERSION 3.16)
project(protocore_host_https_post_quantum C)

set(PROTOCORE_ENABLE_TLS ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_TLS_RPK ON CACHE BOOL "" FORCE)
# The server presents an X.509 certificate. Thus curl and a browser can verify it.
set(PROTOCORE_ENABLE_X509 ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_PQC_KEX ON CACHE BOOL "" FORCE)
# The modules of TLS 1.3 and of the hybrid. The C side takes each of these flags from PROTOCORE_ENABLE_TLS and
# PROTOCORE_ENABLE_PQC_KEX. No option states them. Thus the gate of each module reads these variables.
set(PROTOCORE_ENABLE_AES128GCM ON)
set(PROTOCORE_ENABLE_HKDF ON)
set(PROTOCORE_ENABLE_HKDF_SHA384 ON)
set(PROTOCORE_ENABLE_SHA384 ON)
set(PROTOCORE_ENABLE_HMAC_SHA384 ON)
set(PROTOCORE_ENABLE_SHA3 ON)
set(PROTOCORE_ENABLE_MLKEM ON)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(HTTPSPostQuantum "${CMAKE_CURRENT_LIST_DIR}/main.c")
