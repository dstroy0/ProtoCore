# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_opcua_server: test_opcua_server.c, plus the generated Unity runner.

protocore_add_suite(unit/src/services/opcua/test_opcua_server
  SOURCES
    test_opcua_server.c
)
