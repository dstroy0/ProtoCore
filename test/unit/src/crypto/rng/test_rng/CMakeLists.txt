# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_rng: test_rng.c, plus the generated Unity runner.

protocore_add_suite(unit/src/crypto/rng/test_rng
  SOURCES
    test_rng.c
)
