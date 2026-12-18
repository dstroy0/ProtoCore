# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/ssh/auth
  GATE PROTOCORE_ENABLE_SSH OR PROTOCORE_ENABLE_SSH_CLIENT
  SOURCES auth.c
  DEPS
    network_drivers/presentation/ssh/common
  PRIVATE_DEPS
    server/core/worker
    crypto/asymmetric/ecdsa
    crypto/asymmetric/ed25519
    mmgr
    network_drivers/presentation/ssh/connection
    network_drivers/presentation/ssh/network
    network_drivers/presentation/ssh/transport/comp
    network_drivers/presentation/ssh/transport/ssh_rsa
    network_drivers/presentation/ssh/transport/transport
    server/clock
)
