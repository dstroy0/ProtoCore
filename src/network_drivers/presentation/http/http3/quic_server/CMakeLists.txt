# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/http/http3/quic_server
  GATE PROTOCORE_ENABLE_HTTP3
  SOURCES quic_server.c
  DEPS
    crypto/rng
    network_drivers/presentation/http/http3/h3_conn
    network_drivers/presentation/http/http3/quic_conn
  PRIVATE_DEPS
    server/core/worker
    mmgr
    shared/octets
    network_drivers/presentation/http/http3/quic_crypto
    network_drivers/presentation/http/http3/quic_frame
    network_drivers/presentation/http/http3/quic_packet
    network_drivers/presentation/http/http3/quic_tls
    network_drivers/presentation/http/http3/quic_tp
    network_drivers/transport/udp/server
    shared/ip
)
