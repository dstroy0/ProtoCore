# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/machine_tool/mtconnect
  GATE PROTOCORE_ENABLE_MTCONNECT
  SOURCES mtconnect.c
  PRIVATE_DEPS
    mmgr
    server/core/worker
    server/clock
    server/clock/time_source
    network_drivers/application/ntp_service
    shared/time_compat
)
