# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/storage/partition_monitor/partition_monitor_routes
  GATE PROTOCORE_ENABLE_PARTITION_MONITOR
  SOURCES partition_monitor_routes.c
  PRIVATE_DEPS
    server/core/worker
    server/storage/partition_monitor
    shared/mime
)
