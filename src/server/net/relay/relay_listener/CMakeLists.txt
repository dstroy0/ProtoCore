# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/net/relay/relay_listener
  GATE PROTOCORE_ENABLE_RELAY
  SOURCES relay_listener.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/physical/radio_power
    network_drivers/session
    network_drivers/transport/tcp
    network_drivers/application/dns/dial
    network_drivers/transport/tcp/client
    network_drivers/transport/tcp/protocol
    server/core/proto_handler
    server/net/relay/relay
)
