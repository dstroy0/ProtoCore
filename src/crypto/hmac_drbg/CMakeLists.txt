# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(crypto/hmac_drbg
  GATE PROTOCORE_ENABLE_HMAC_DRBG
  OPT 2
  SOURCES hmac_drbg.c
  PRIVATE_DEPS
    crypto/entropy_source
    crypto/mac/hmac_sha512
    mmgr
    server/core/worker
)
