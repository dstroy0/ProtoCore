# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/security/jwt
  GATE PROTOCORE_ENABLE_JWT
  SOURCES jwt.c
  PRIVATE_DEPS
    server/core/worker
    crypto/ct_eq
    crypto/mac/hmac_sha256
    mmgr
    network_drivers/presentation/codec/base64
    network_drivers/presentation/codec/json
)
