# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# test_ecdsa_nonce: test_ecdsa_nonce.c, plus the generated Unity runner.

protocore_add_suite(unit/src/crypto/asymmetric/ecdsa/test_ecdsa_nonce
  SOURCES
    test_ecdsa_nonce.c
)
