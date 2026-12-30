# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/storage/flash_fs
  GATE PROTOCORE_ENABLE_FLASH_FS
  SOURCES flash_fs.c
  DEPS
    server/storage/mnt
  PRIVATE_DEPS
    mmgr
    shared/octets
)
