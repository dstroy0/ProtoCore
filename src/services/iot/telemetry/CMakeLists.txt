# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/iot/telemetry
  GATE PROTOCORE_ENABLE_TELEMETRY
  SOURCES telemetry.c
  PRIVATE_DEPS
    arith
)
