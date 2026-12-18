# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/application/ntp_server
  GATE PROTOCORE_ENABLE_NTP_SERVER
  SOURCES ntp_server.c
  DEPS
    network_drivers/application/ntp
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/transport/udp/server
    server/clock
    server/clock/time_source
)
