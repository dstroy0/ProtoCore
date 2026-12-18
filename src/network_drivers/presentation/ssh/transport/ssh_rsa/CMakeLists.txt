# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/ssh/transport/ssh_rsa
  GATE PROTOCORE_ENABLE_SSH_RSA
  SOURCES ssh_rsa.c
  DEPS
    crypto/asymmetric/rsa
  PRIVATE_DEPS
    server/core/worker
    mmgr
)
