# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/radio/wisun
  GATE PROTOCORE_ENABLE_WISUN
  SOURCES wisun.c
  DEPS
    shared/ip
  PRIVATE_DEPS
    mmgr
)
