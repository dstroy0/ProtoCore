# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/peripherals/ldc1614
  GATE PROTOCORE_ENABLE_LDC1614
  SOURCES ldc1614.c
  PRIVATE_DEPS
    mmgr
    server/core/worker
    server/peripherals/i2c
)
