# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_happy_eyeballs: test_happy_eyeballs.c, plus the generated Unity runner.

protocore_add_suite(unit/src/network_drivers/transport/happy_eyeballs/test_happy_eyeballs
  SOURCES
    test_happy_eyeballs.c
)
