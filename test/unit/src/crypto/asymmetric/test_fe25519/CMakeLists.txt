# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_fe25519: test_fe25519.c, plus the generated Unity runner.

protocore_add_suite(unit/src/crypto/asymmetric/test_fe25519
  SOURCES
    test_fe25519.c
)
