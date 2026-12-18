# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/core/exc_coredump
  GATE PROTOCORE_ENABLE_EXC_DECODER AND PROTOCORE_HAS_VENDOR_COREDUMP
  SOURCES exc_coredump.c
  PRIVATE_DEPS
    mmgr
    server/core/exc_decoder
)
