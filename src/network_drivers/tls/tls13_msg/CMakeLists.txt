# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/tls/tls13_msg
  GATE PROTOCORE_ENABLE_HTTP3 OR PROTOCORE_ENABLE_DTLS OR PROTOCORE_ENABLE_TLS
  SOURCES tls13_msg.c
  PRIVATE_DEPS
    crypto/asymmetric/ed25519
    crypto/pqc/mlkem
    mmgr
)
