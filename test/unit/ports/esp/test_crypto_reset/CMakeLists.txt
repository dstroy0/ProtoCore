# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_crypto_reset: the start of the SHA and AES accelerators over a model of the registers.
# Writes its own main(). Thus it takes no generated Unity runner.

protocore_add_suite(unit/ports/esp/test_crypto_reset
  OWN_MAIN
  SOURCES
    test_crypto_reset.c
)
