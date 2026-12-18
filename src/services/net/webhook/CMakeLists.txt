# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/net/webhook
  GATE PROTOCORE_ENABLE_WEBHOOK
  SOURCES webhook.c
  PRIVATE_DEPS
    mmgr
    services/net/http_client
    shared/mime
)
