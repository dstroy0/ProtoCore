# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/peripherals/fdc2214
  GATE PROTOCORE_ENABLE_FDC2214
  SOURCES fdc2214.c
  PRIVATE_DEPS
    mmgr
    server/core/worker
    server/peripherals/i2c
)
