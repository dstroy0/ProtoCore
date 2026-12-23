# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_http_client_session: test_http_client_session.c, plus the generated Unity runner.

protocore_add_suite(unit/src/services/net/http_client/test_http_client_session
  SOURCES
    test_http_client_session.c
)
