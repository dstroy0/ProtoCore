# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/security/oauth2
  GATE PROTOCORE_ENABLE_OAUTH2
  SOURCES oauth2.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/presentation/codec/json
    services/net/http_client
    shared/hex
)
