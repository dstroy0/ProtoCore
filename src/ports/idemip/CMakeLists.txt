# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The idemIP answer to the protocore_net_* calls: the stack task, its TCP and UDP calls, and its marshal.

protocore_add_module(ports/idemip
  SOURCES idemip_net.c
  DEPS
    idemip
    mmgr
    shared/ip
  PRIVATE_DEPS
    server/core/worker
    server/storage/filesystem
    server/storage/mnt
)
