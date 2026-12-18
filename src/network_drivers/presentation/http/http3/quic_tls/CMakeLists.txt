# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/http/http3/quic_tls
  GATE PROTOCORE_ENABLE_HTTP3
  SOURCES quic_tls.c
  DEPS
    network_drivers/presentation/http/http3/quic_crypto
    network_drivers/presentation/http/http3/quic_tp
    network_drivers/tls/key_schedule
  PRIVATE_DEPS
    crypto/asymmetric/curve25519
    crypto/ct_eq
    crypto/pqc/mlkem
    mmgr
    network_drivers/tls/tls13_msg
)
