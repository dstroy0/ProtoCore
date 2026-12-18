# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_inflate_golden: test_inflate_golden.c, and the vectors of tools/crypto/gen_ssh_inflate_vectors.py.
# Writes its own main(). Thus it takes no generated Unity runner.

protocore_add_suite(unit/src/network_drivers/presentation/ssh/transport/test_inflate_golden
  OWN_MAIN
  SOURCES
    test_inflate_golden.c
)
