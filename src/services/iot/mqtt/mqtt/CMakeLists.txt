# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/iot/mqtt/mqtt
  GATE PROTOCORE_ENABLE_MQTT
  SOURCES mqtt.c
  PRIVATE_DEPS
    shared/log
    server/core/worker
    mmgr
    shared/octets
    network_drivers/application/dns/dial
    network_drivers/transport/tcp/client
    server/clock
    shared/utf8
)
