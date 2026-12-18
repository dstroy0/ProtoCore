# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/fieldbus/cia402
  GATE PROTOCORE_ENABLE_CIA402
  SOURCES cia402.c
  DEPS
    shared/can
  PRIVATE_DEPS
    mmgr
    services/fieldbus/canopen
)
