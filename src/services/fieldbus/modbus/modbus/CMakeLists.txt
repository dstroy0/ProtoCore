# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/fieldbus/modbus/modbus
  GATE PROTOCORE_ENABLE_MODBUS
  SOURCES modbus.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/transport/tcp
    network_drivers/transport/tcp/common
    network_drivers/transport/tcp/conn_io
    network_drivers/transport/tcp/protocol
    server/core/proto_handler
    shared/crc
)
