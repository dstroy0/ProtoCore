# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/tls
  GATE PROTOCORE_ENABLE_TLS
  SOURCES tls.c
  DEPS
    network_drivers/tls/tls13_msg
    network_drivers/tls/key_schedule
    network_drivers/tls/record
  PRIVATE_DEPS
    server/core/worker
    idemip
    crypto/rng
    crypto/x509/x509
    shared/der
    mmgr
    shared/octets
    network_drivers/transport/tcp/protocol
    server/clock
)

add_subdirectory(handshake)
add_subdirectory(key_schedule)
add_subdirectory(record)
add_subdirectory(tls13_msg)
add_subdirectory(tls13_rpk)
add_subdirectory(tls_client)


