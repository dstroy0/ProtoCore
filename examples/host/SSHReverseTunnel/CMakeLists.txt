# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# A reverse SSH tunnel to an OpenSSH server on the host, as a program of the host on a TAP device.
#
#     cmake -S examples/host/SSHReverseTunnel -B build/host/SSHReverseTunnel
#     cmake --build build/host/SSHReverseTunnel

cmake_minimum_required(VERSION 3.16)
project(protocore_host_ssh_reverse_tunnel C)

set(PROTOCORE_ENABLE_SSH ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_SSH_CLIENT ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_TCP_CLIENT ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_DNS_RESOLVER ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_UDP ON CACHE BOOL "" FORCE)

# The values of examples/L5-Session/SSHReverseTunnel/build_opt.h: two forwarded channels, and the receive buffer of
# the client connection.
add_compile_definitions(PROTOCORE_SSH_CLIENT_MAX_CHANNELS=2 PROTOCORE_CLIENT_RX_BUF=2048)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(SSHReverseTunnel "${CMAKE_CURRENT_LIST_DIR}/main.c")
