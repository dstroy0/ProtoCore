# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/ssh/common
  HEADER_ONLY
  DEPS
    crypto/aead/chachapoly
    crypto/asymmetric/bignum
    crypto/asymmetric/ecdsa
    crypto/cipher/aes256ctr
    crypto/mac/hmac_sha512
    crypto/pqc/mlkem
    crypto/pqc/sntrup761
    mmgr
    network_drivers/presentation/ssh/transport/ssh_kexhash
)
