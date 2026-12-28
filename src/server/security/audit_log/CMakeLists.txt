# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/security/audit_log
  GATE PROTOCORE_ENABLE_AUDIT_LOG
  SOURCES audit_log.c
  PRIVATE_DEPS
    server/core/worker
    idemip
    mmgr
    shared/octets
    server/clock
    shared/hex
)
