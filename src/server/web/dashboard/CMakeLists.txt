# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/web/dashboard
  GATE PROTOCORE_ENABLE_DASHBOARD
  SOURCES dashboard.c
  PRIVATE_DEPS
    mmgr
    network_drivers/presentation/codec/json
    server/core/worker
)

add_subdirectory(dashboard_routes)


