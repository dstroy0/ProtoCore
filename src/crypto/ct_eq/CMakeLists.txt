# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(crypto/ct_eq
  GATE PROTOCORE_ENABLE_CT_EQ
  OPT 2
  SOURCES ct_eq.c
  DEPS
    mmgr
  PRIVATE_DEPS
)
