# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/storage/config_store
  GATE PROTOCORE_ENABLE_CONFIG_STORE
  SOURCES config_store.c
  PRIVATE_DEPS
    mmgr
    server/core/worker
)
