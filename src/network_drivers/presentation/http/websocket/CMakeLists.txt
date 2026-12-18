# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/http/websocket
  GATE PROTOCORE_ENABLE_WEBSOCKET
  SOURCES websocket.c
  DEPS
    network_drivers/presentation/codec/deflate/deflate
    network_drivers/presentation/codec/inflate
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/transport/tcp/protocol
    shared/utf8
)
