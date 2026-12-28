# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/net/ws_client
  GATE PROTOCORE_ENABLE_WS_CLIENT
  SOURCES ws_client.c
  PRIVATE_DEPS
    shared/log
    shared/utf8
    server/core/worker
    idemip
    crypto/rng
    mmgr
    network_drivers/presentation/http/http_tokens
    network_drivers/presentation/codec/base64
    network_drivers/application/dns/dial
    network_drivers/transport/tcp/client
    server/clock
)
