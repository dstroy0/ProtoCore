# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/security/totp
  GATE PROTOCORE_ENABLE_TOTP
  SOURCES totp.c
  PRIVATE_DEPS
    crypto/hash/sha1
    mmgr
    server/core/worker
)
