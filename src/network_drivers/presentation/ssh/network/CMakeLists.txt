# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/ssh/network
  GATE PROTOCORE_ENABLE_SSH OR PROTOCORE_ENABLE_SSH_CLIENT
  SOURCES network.c
  DEPS
    network_drivers/presentation/ssh/common
  PRIVATE_DEPS
    mmgr
    network_drivers/presentation/ssh
    network_drivers/presentation/ssh/auth
    network_drivers/presentation/ssh/connection
    network_drivers/presentation/ssh/transport/comp
    network_drivers/presentation/ssh/transport/transport
    network_drivers/transport/tcp/client
    network_drivers/transport/tcp/protocol
    server/clock
    server/core/proto_handler
    server/core/worker
)
