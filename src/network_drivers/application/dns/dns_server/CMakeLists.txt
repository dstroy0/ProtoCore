# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/application/dns/dns_server
  GATE PROTOCORE_ENABLE_DNS_SERVER
  SOURCES dns_server.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/application/dns/dns_wire
    network_drivers/transport/udp/server
)
