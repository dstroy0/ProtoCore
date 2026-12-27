# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_protocore_header: protocore.h with features that share a name or a buffer.
# Writes its own main(). Thus it takes no generated Unity runner.

protocore_add_suite(env/misc/test_protocore_header
  OWN_MAIN
  SOURCES
    test_protocore_header.c
)
