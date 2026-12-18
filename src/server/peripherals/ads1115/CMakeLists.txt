# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/peripherals/ads1115
  GATE PROTOCORE_ENABLE_ADS1115
  SOURCES ads1115.c
  PRIVATE_DEPS
    mmgr
    server/core/worker
    server/clock
    server/peripherals/i2c
)
