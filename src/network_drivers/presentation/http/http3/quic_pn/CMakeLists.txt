# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/http/http3/quic_pn
  GATE PROTOCORE_ENABLE_HTTP3
  SOURCES quic_pn.c
  DEPS
    network_drivers/presentation/http/http3/quic_frame
  PRIVATE_DEPS
    network_drivers/presentation/http/http3/quic_varint
)
