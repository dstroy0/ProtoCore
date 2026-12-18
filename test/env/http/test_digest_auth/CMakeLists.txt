# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_digest_auth: test_digest_auth.c, plus the generated Unity runner.

protocore_add_suite(env/http/test_digest_auth
  SOURCES
    test_digest_auth.c
)
