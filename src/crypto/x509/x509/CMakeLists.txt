# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(crypto/x509/x509
  GATE PROTOCORE_ENABLE_X509
  OPT 2
  SOURCES x509.c
  DEPS
    crypto/x509/x509_types
  PRIVATE_DEPS
    mmgr
    shared/octets
    shared/der
)
