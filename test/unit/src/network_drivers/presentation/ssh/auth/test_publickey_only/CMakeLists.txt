# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_publickey_only: test_publickey_only.c, plus the generated Unity runner.

protocore_add_suite(unit/src/network_drivers/presentation/ssh/auth/test_publickey_only
  SOURCES
    test_publickey_only.c
)
