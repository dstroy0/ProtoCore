# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

protocore_add_module(crypto/pqc/pqc_prehash
  GATE PROTOCORE_ENABLE_PQC_PREHASH
  OPT 2
  SOURCES pqc_prehash.c
  PRIVATE_DEPS
    crypto/hash/sha256
    crypto/hash/sha3
    crypto/hash/sha384
    crypto/hash/sha512
    mmgr
)
