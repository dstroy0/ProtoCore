# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/codec/base64
  GATE PROTOCORE_ENABLE_BASE64
  SOURCES base64.c
  PRIVATE_DEPS
    mmgr
)
