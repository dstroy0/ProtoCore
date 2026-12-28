# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/machine_tool/lsv2
  GATE PROTOCORE_ENABLE_LSV2
  SOURCES lsv2.c
  PRIVATE_DEPS
    mmgr
    shared/octets
)
