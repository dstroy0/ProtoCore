# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/session
  SOURCES session.c
  DEPS
    network_drivers/transport/tcp/evt
    server/core/proto_handler
    server/core/worker
  PRIVATE_DEPS
    mmgr
    network_drivers/transport/tcp/protocol
    network_drivers/transport/tcp/server
    network_drivers/transport/udp/server
    server/clock
    server/storage/filesystem
)



