# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_multipart: test_multipart.c.
# Writes its own main(). Thus it takes no generated Unity runner.

protocore_add_suite(unit/src/network_drivers/presentation/codec/multipart/test_multipart
  OWN_MAIN
  SOURCES
    test_multipart.c
)
