# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/http/http3/quic_conn
  GATE PROTOCORE_ENABLE_HTTP3
  SOURCES quic_conn.c
  PRIVATE_DEPS
    server/core/worker
    crypto/aead/aes128gcm
    mmgr
    network_drivers/presentation/http/http3/quic_crypto
    network_drivers/presentation/http/http3/quic_frame
    network_drivers/presentation/http/http3/quic_packet
    network_drivers/presentation/http/http3/quic_pn
    network_drivers/presentation/http/http3/quic_tls
    network_drivers/presentation/http/http3/quic_varint
)
