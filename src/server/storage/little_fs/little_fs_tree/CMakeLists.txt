# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/storage/little_fs/little_fs_tree
  GATE PROTOCORE_ENABLE_LITTLE_FS
  SOURCES
    little_fs_tree.c
  DEPS
    server/storage/little_fs/little_fs_list
    server/storage/little_fs/little_fs_pair
  PRIVATE_DEPS
    mmgr
    server/storage/little_fs/little_fs_tag
)
