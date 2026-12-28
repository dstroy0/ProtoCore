# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/storage/sqlite/sqlite_format
  GATE PROTOCORE_ENABLE_SQLITE
  SOURCES sqlite_format.c
  PRIVATE_DEPS
    mmgr
    shared/octets
)
