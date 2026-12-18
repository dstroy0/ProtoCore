# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_tcp_conn: test_tcp_conn.c.
# Writes its own main(). Thus it takes no generated Unity runner.

protocore_add_suite(env/transport/test_tcp_conn
  OWN_MAIN
  SOURCES
    test_tcp_conn.c
)
