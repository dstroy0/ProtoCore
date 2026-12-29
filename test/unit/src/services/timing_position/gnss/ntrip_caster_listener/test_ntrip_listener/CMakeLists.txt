# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_ntrip_listener: test_ntrip_listener.c, plus the generated Unity runner.

protocore_add_suite(unit/src/services/timing_position/gnss/ntrip_caster_listener/test_ntrip_listener
  SOURCES
    test_ntrip_listener.c
)
