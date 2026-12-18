# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/codec/cbor
  GATE PROTOCORE_ENABLE_CBOR
  SOURCES cbor.c
  DEPS
    mmgr
    network_drivers/presentation/codec
  PRIVATE_DEPS
    mmgr
)
