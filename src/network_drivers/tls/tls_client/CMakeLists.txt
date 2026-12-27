# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/tls/tls_client
  GATE PROTOCORE_ENABLE_TLS_CLIENT AND PROTOCORE_ENABLE_TCP_CLIENT
  SOURCES tls_client.c
  PRIVATE_DEPS
    crypto/rng
    mmgr
    network_drivers/tls
    network_drivers/tls/handshake
    network_drivers/tls/record
    network_drivers/transport/tcp/client
    server/core/worker
    shared/ip
)
