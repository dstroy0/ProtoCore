# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/storage/wal/wal
  GATE PROTOCORE_ENABLE_WAL
  SOURCES wal.c
  PRIVATE_DEPS
    mmgr
)
