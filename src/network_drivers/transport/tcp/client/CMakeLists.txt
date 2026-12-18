# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/transport/tcp/client
  GATE PROTOCORE_ENABLE_TCP_CLIENT
  SOURCES client.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/transport/diffserv
    network_drivers/transport/tcp/lower
    server/clock
    ports/idemip
)
