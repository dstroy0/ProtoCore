# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# A signature service with ML-DSA-65 and SLH-DSA-SHA2-128f, as a program of the host on a TAP device.
#
#     cmake -S examples/host/PostQuantumSigner -B build/host/PostQuantumSigner
#     cmake --build build/host/PostQuantumSigner

cmake_minimum_required(VERSION 3.16)
project(protocore_host_post_quantum_signer C)

set(PROTOCORE_ENABLE_PQC_SIG ON CACHE BOOL "" FORCE)
# The modules of the two signatures, and the modules under them. The C side takes each of these flags from
# PROTOCORE_ENABLE_PQC_SIG. No option states them. Thus the gate of each module reads these variables.
set(PROTOCORE_ENABLE_MLDSA ON)
set(PROTOCORE_ENABLE_SLHDSA ON)
set(PROTOCORE_ENABLE_SHA3 ON)
set(PROTOCORE_ENABLE_SHA384 ON)
set(PROTOCORE_ENABLE_SHA512 ON)
set(PROTOCORE_ENABLE_HMAC_SHA256 ON)
set(PROTOCORE_ENABLE_HMAC_SHA512 ON)
set(PROTOCORE_ENABLE_PQC_PREHASH ON)
set(PROTOCORE_ENABLE_HMAC_DRBG ON)
set(PROTOCORE_ENABLE_ENTROPY_SOURCE ON)
# A verify body of SLH-DSA-SHA2-128f is a key of 32 octets and a signature of 17,088, then the message. The parser reads
# the body from the receive ring of the connection, and so the ring holds a body too. A ring index wraps with a mask, and
# so the ring is a power of two. Each connection holds one ring and one body. The board twin has room for one
# connection, and this program takes the same flags.
add_compile_definitions(BODY_BUF_SIZE=18432 RX_BUF_SIZE=32768 MAX_CONNS=1)

set(PQ_SIGNER_SKETCH "${CMAKE_CURRENT_LIST_DIR}/../../L7-Application/PostQuantumSigner")
include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(PostQuantumSigner "${CMAKE_CURRENT_LIST_DIR}/main.c")
target_sources(PostQuantumSigner PRIVATE "${PQ_SIGNER_SKETCH}/pq_signer.c")
target_include_directories(PostQuantumSigner PRIVATE "${PQ_SIGNER_SKETCH}")
