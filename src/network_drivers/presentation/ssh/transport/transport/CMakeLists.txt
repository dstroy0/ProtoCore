# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/ssh/transport/transport
  GATE PROTOCORE_ENABLE_SSH OR PROTOCORE_ENABLE_SSH_CLIENT
  SOURCES transport.c
  DEPS
    idemip
    mmgr
    network_drivers/presentation/ssh/common
    network_drivers/presentation/ssh/transport/phase_machine
  PRIVATE_DEPS
    server/core/worker
    idemip
    crypto/rng
    mmgr
    shared/octets
    network_drivers/presentation/ssh
    network_drivers/presentation/ssh/auth
    network_drivers/presentation/ssh/network
    network_drivers/presentation/ssh/transport/comp
    network_drivers/presentation/ssh/transport/extension
    network_drivers/presentation/ssh/transport/ssh_kexhash
    network_drivers/presentation/ssh/transport/ssh_rsa
    network_drivers/presentation/ssh/transport/zlib
    server/clock
)
