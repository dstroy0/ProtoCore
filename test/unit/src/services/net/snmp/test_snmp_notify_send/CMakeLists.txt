# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_snmp_notify_send: test_snmp_notify_send.c, plus the generated Unity runner.

protocore_add_suite(unit/src/services/net/snmp/test_snmp_notify_send
  SOURCES
    test_snmp_notify_send.c
)
