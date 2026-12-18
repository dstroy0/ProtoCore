# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/physical/radio_power
  GATE PROTOCORE_ENABLE_RADIO_POWER
  SOURCES radio_power.c
  DEPS
    network_drivers/physical/physical
  PRIVATE_DEPS
    server/core/worker
    mmgr
)
