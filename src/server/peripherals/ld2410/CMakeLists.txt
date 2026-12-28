# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/peripherals/ld2410
  GATE PROTOCORE_ENABLE_LD2410
  SOURCES ld2410.c
  PRIVATE_DEPS
    mmgr
    shared/octets
    server/core/worker
    server/peripherals/uart
)
