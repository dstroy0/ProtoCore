# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/http/http_fields
  GATE PROTOCORE_ENABLE_HTTP3 OR (PROTOCORE_ENABLE_HTTP2 AND PROTOCORE_ENABLE_TLS)
  SOURCES http_fields.c
  DEPS
    network_drivers/presentation/http/http_parser
  PRIVATE_DEPS
    mmgr
    shared/octets
    network_drivers/presentation/http/http_tokens
)
