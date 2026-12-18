# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/application/ssh_forward
  GATE PROTOCORE_ENABLE_SSH
  SOURCES ssh_forward.c
  PRIVATE_DEPS
    mmgr
    network_drivers/application/dns/dial
    network_drivers/presentation/ssh/connection
    network_drivers/presentation/ssh/network
    network_drivers/transport/tcp/client
    server/clock
    server/core/worker
)
