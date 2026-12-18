# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(crypto/kdf/hkdf_sha384
  GATE PROTOCORE_ENABLE_HKDF_SHA384
  OPT 2
  SOURCES hkdf_sha384.c
  PRIVATE_DEPS
    crypto/mac/hmac_sha384
    mmgr
)
