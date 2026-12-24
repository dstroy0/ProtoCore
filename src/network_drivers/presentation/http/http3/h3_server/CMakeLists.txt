# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/http/http3/h3_server
  GATE PROTOCORE_ENABLE_HTTP3
  SOURCES h3_server.c
  DEPS
    network_drivers/presentation/http/http3/quic_server
  PRIVATE_DEPS
    mmgr
    network_drivers/presentation/http
    network_drivers/presentation/http/http3/h3_frame
    network_drivers/presentation/http/http_fields
    network_drivers/presentation/http/http_parser
    network_drivers/session
    network_drivers/transport/tcp/protocol
)
