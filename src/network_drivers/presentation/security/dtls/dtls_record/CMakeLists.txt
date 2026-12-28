# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/security/dtls/dtls_record
  GATE PROTOCORE_ENABLE_DTLS
  SOURCES dtls_record.c
  PRIVATE_DEPS
    server/core/worker
    idemip
    mmgr
    shared/octets
    network_drivers/tls/key_schedule
)
