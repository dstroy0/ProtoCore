# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/storage/little_fs
  GATE PROTOCORE_ENABLE_LITTLE_FS
  SOURCES
    little_fs.c
  DEPS
    server/storage/little_fs/little_fs_pair
    server/storage/mnt
  PRIVATE_DEPS
    mmgr
    ports
    server/core/worker
    server/storage/little_fs/little_fs_file
    server/storage/little_fs/little_fs_tag
)

add_subdirectory(little_fs_commit)
add_subdirectory(little_fs_file)
add_subdirectory(little_fs_list)
add_subdirectory(little_fs_pair)
add_subdirectory(little_fs_store)
add_subdirectory(little_fs_tag)
add_subdirectory(little_fs_tree)
