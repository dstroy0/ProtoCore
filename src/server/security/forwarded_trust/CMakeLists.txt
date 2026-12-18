# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/security/forwarded_trust
  GATE PROTOCORE_ENABLE_FORWARDED_TRUST
  SOURCES forwarded_trust.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    shared/ip
)
