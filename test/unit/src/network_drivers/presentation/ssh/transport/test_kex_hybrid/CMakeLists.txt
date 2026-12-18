# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_kex_hybrid: test_kex_hybrid.c, plus the generated Unity runner.

protocore_add_suite(unit/src/network_drivers/presentation/ssh/transport/test_kex_hybrid
  SOURCES
    test_kex_hybrid.c
)
