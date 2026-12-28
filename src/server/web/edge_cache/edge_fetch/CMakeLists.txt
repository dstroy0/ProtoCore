# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/web/edge_cache/edge_fetch
  GATE PROTOCORE_ENABLE_EDGE_CACHE
  SOURCES edge_fetch.c
  PRIVATE_DEPS
    mmgr
    shared/octets
    network_drivers/presentation/http/http_tokens
    network_drivers/presentation/http/httpcache
    server/web/edge_cache/edge_cache
    services/net/http_client
    shared/http_date
)
