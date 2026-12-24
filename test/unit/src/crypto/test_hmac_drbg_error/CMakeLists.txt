# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_hmac_drbg_error: test_hmac_drbg_error.c, plus the generated Unity runner.

protocore_add_suite(unit/src/crypto/test_hmac_drbg_error
  SOURCES
    test_hmac_drbg_error.c
)
