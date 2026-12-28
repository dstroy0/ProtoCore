# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/opcua
  GATE PROTOCORE_ENABLE_OPCUA
  SOURCES opcua.c
  PRIVATE_DEPS
    mmgr
    shared/octets
    network_drivers/transport/tcp
    network_drivers/transport/tcp/common
    network_drivers/transport/tcp/conn_io
    network_drivers/transport/tcp/protocol
    server/core/proto_handler
    network_drivers/application/ntp_service
    server/clock/time_source
)

add_subdirectory(models)
add_subdirectory(opcua_client)


