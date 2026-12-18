# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(crypto/pqc/mldsa
  GATE PROTOCORE_ENABLE_MLDSA
  OPT 2
  SOURCES mldsa.c
  PRIVATE_DEPS
    crypto/hash/sha3
    crypto/hmac_drbg
    crypto/pqc/pqc_prehash
    mmgr
)
