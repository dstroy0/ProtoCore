# ProtoCore v2.0.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_random_fault: test_random_fault.c, plus the generated Unity runner.

protocore_add_suite(unit/src/network_drivers/presentation/ssh/transport/test_random_fault
  SOURCES
    test_random_fault.c
)
