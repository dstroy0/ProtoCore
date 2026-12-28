# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/ssh/connection
  GATE PROTOCORE_ENABLE_SSH OR PROTOCORE_ENABLE_SSH_CLIENT
  SOURCES connection.c
  DEPS
    network_drivers/presentation/ssh/common
  PRIVATE_DEPS
    server/clock
    server/core/worker
    mmgr
    shared/octets
    network_drivers/presentation/ssh
    network_drivers/presentation/ssh/app/server
    network_drivers/presentation/ssh/network
    network_drivers/presentation/ssh/server
    network_drivers/presentation/ssh/transport/transport
    network_drivers/transport/tcp
    network_drivers/transport/tcp/protocol
    shared/ip
    shared/log
)
