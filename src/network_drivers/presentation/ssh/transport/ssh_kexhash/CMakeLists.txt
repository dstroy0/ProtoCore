# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/ssh/transport/ssh_kexhash
  GATE PROTOCORE_ENABLE_SSH
  SOURCES ssh_kexhash.c
  PRIVATE_DEPS
    crypto/hash/sha256
    crypto/hash/sha512
)
