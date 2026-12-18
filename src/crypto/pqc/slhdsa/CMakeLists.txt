# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(crypto/pqc/slhdsa
  GATE PROTOCORE_ENABLE_SLHDSA
  OPT 2
  SOURCES slhdsa.c
  PRIVATE_DEPS
    crypto/hash/sha256
    crypto/hash/sha3
    crypto/hash/sha512
    crypto/hmac_drbg
    crypto/mac/hmac_sha256
    crypto/mac/hmac_sha512
    crypto/pqc/pqc_prehash
    mmgr
)
