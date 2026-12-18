# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(crypto/aead/chachapoly
  GATE PROTOCORE_ENABLE_CHACHAPOLY
  OPT 2
  SOURCES chachapoly.c
  PRIVATE_DEPS
    crypto/cipher/chacha20
    crypto/ct_eq
    crypto/mac/poly1305
)
