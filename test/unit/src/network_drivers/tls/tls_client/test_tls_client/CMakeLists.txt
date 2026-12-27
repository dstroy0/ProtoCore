# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_tls_client: test_tls_client.c, plus the generated Unity runner.

protocore_add_suite(unit/src/network_drivers/tls/tls_client/test_tls_client
  SOURCES
    test_tls_client.c
)
