# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_ikev2_natt: test_ikev2_natt.c, plus the generated Unity runner.

protocore_add_suite(unit/src/services/security/ikev2/test_ikev2_natt
  SOURCES
    test_ikev2_natt.c
)
