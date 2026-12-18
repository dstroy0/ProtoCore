# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/application/mdns_adaptive
  GATE PROTOCORE_ENABLE_MDNS_ADAPTIVE
  SOURCES mdns_adaptive.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/application/mdns_service
    network_drivers/physical/physical
    server/clock
    network_drivers/datalink/promisc
    shared/pcap
)
