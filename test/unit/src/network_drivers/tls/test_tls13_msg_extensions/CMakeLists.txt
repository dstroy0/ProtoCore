# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_tls13_msg_extensions: test_tls13_msg_extensions.c, plus the generated Unity runner.

protocore_add_suite(unit/src/network_drivers/tls/test_tls13_msg_extensions
  SOURCES
    test_tls13_msg_extensions.c
)
