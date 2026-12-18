# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_lora: test_lora.c, plus the generated Unity runner.

protocore_add_suite(unit/src/services/radio/lora/test_lora
  SOURCES
    test_lora.c
)
