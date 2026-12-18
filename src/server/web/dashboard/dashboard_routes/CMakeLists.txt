# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/web/dashboard/dashboard_routes
  GATE PROTOCORE_ENABLE_DASHBOARD
  SOURCES dashboard_routes.c
  PRIVATE_DEPS
    network_drivers/application/web_assets
    network_drivers/presentation/http/websocket
    server/core/worker
    server/web/dashboard
    shared/mime
)
