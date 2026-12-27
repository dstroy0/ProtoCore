# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_smtp_session: test_smtp_session.c, plus the generated Unity runner.

protocore_add_suite(unit/src/services/net/smtp/test_smtp_session
  SOURCES
    test_smtp_session.c
)
