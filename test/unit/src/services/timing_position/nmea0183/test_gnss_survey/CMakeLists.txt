# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_gnss_survey: test_gnss_survey.c, plus the generated Unity runner.

protocore_add_suite(unit/src/services/timing_position/nmea0183/test_gnss_survey
  SOURCES
    test_gnss_survey.c
)
