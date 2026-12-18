# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/io/http_clock
  GATE PROTOCORE_ENABLE_HTTP_CLOCK
  SOURCES http_clock.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/application/ntp_service
    server/clock/time_source
    shared/http_date
)
