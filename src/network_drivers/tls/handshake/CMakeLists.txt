# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/tls/handshake
  GATE PROTOCORE_ENABLE_TLS
  SOURCES handshake.c
  PRIVATE_DEPS
    server/core/worker
    crypto/asymmetric/curve25519
    crypto/asymmetric/ed25519
    crypto/aead/aesgcm
    crypto/ct_eq
    crypto/pqc/mlkem
    crypto/x509/x509
    crypto/x509/x509_types
    crypto/x509/x509_verify
    mmgr
    network_drivers/tls/tls13_rpk
    network_drivers/tls
)
