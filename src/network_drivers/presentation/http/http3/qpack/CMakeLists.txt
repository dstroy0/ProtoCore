# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/http/http3/qpack
  GATE PROTOCORE_ENABLE_HTTP3
  SOURCES qpack.c
  PRIVATE_DEPS
    mmgr
    shared/octets
    network_drivers/presentation/codec/hpack_prim
)
