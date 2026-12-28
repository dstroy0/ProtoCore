# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/io/websocket_sse
  SOURCES websocket_sse.c
  PRIVATE_DEPS
    server/core/worker
    idemip
    mmgr
    shared/octets
    network_drivers/presentation/codec/base64
    network_drivers/presentation/http/http_parser
    network_drivers/presentation/http/sse
    network_drivers/presentation/http/websocket
    network_drivers/transport/tcp
    network_drivers/transport/tcp/protocol
)
