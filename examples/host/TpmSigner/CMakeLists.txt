# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# A signature service with an ML-DSA-65 key in a TPM 2.0, as a program of the host on a TAP device. The TPM is the
# model of test/core_setup/hal/host/devices/tpm_device.h, on the bus calls of the host platform.
#
#     cmake -S examples/host/TpmSigner -B build/host/TpmSigner
#     cmake --build build/host/TpmSigner

cmake_minimum_required(VERSION 3.16)
project(protocore_host_tpm_signer C)

set(PROTOCORE_ENABLE_TPM ON CACHE BOOL "" FORCE)
# The model makes and uses its key with the ML-DSA of the library. The C side takes each of these flags from
# PROTOCORE_ENABLE_PQC_SIG. No option states them. Thus the gate of each module reads these variables.
set(PROTOCORE_ENABLE_PQC_SIG ON CACHE BOOL "" FORCE)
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
# A message to sign is the body of one request, up to 4096 octets. A ring index wraps with a mask, and so the ring is
# a power of two. The signer has one reply cellblock, and so one connection. The board twin takes the same flags.
add_compile_definitions(BODY_BUF_SIZE=4096 RX_BUF_SIZE=8192 MAX_CONNS=1)

set(TPM_SIGNER_SKETCH "${CMAKE_CURRENT_LIST_DIR}/../../L7-Application/TpmSigner")
include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(TpmSigner "${CMAKE_CURRENT_LIST_DIR}/main.c")
target_sources(TpmSigner PRIVATE "${TPM_SIGNER_SKETCH}/tpm_signer.c")
target_include_directories(TpmSigner PRIVATE "${TPM_SIGNER_SKETCH}")
