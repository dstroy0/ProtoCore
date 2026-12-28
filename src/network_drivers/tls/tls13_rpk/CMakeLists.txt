# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/tls/tls13_rpk
  GATE PROTOCORE_ENABLE_TLS_RPK
  SOURCES tls13_rpk.c
  PRIVATE_DEPS
    mmgr
    shared/octets
    network_drivers/tls/tls13_msg
)
