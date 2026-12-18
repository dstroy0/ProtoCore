# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/tls/record
  GATE PROTOCORE_ENABLE_TLS
  SOURCES record.c
  DEPS
    crypto/aead/aes128gcm
    crypto/aead/aesgcm
    network_drivers/tls/tls13_msg
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/tls/key_schedule
)
