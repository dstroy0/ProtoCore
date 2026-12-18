# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/net/smtp
  GATE PROTOCORE_ENABLE_SMTP
  SOURCES smtp.c
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/presentation/codec/base64
    network_drivers/application/dns/dial
    network_drivers/transport/tcp/client
    server/clock
)
