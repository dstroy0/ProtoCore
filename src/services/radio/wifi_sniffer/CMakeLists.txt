# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/radio/wifi_sniffer
  GATE PROTOCORE_ENABLE_WIFI_SNIFFER
  SOURCES wifi_sniffer.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    server/clock
    network_drivers/datalink/promisc
    shared/pcap
)
