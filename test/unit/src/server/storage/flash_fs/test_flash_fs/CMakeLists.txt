# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_flash_fs: test_flash_fs.c, plus the generated Unity runner.

protocore_add_suite(unit/src/server/storage/flash_fs/test_flash_fs
  SOURCES
    test_flash_fs.c
)
