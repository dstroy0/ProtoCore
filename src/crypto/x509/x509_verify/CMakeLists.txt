# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(crypto/x509/x509_verify
  GATE PROTOCORE_ENABLE_X509 OR PROTOCORE_ENABLE_TLS
  SOURCES x509_verify.c
  DEPS
    crypto/x509/x509_types
  PRIVATE_DEPS
    server/core/worker
    crypto/asymmetric/ecdsa
    crypto/asymmetric/ed25519
    crypto/asymmetric/rsa
    mmgr
    shared/der
)
