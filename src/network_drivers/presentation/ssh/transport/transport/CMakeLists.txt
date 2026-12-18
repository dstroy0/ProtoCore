# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/ssh/transport/transport
  GATE PROTOCORE_ENABLE_SSH OR PROTOCORE_ENABLE_SSH_CLIENT
  SOURCES transport.c
  DEPS
    crypto/aead/aesgcm
    crypto/aead/chachapoly
    crypto/asymmetric/bignum
    crypto/cipher/aes256ctr
    crypto/hash/sha256
    mmgr
    network_drivers/presentation/ssh/common
    network_drivers/presentation/ssh/transport/phase_machine
  PRIVATE_DEPS
    server/core/worker
    crypto/asymmetric/curve25519
    crypto/asymmetric/ecdsa
    crypto/asymmetric/ed25519
    crypto/asymmetric/rsa
    crypto/ct_eq
    crypto/hash/sha512
    crypto/mac/hmac_sha256
    crypto/mac/hmac_sha512
    crypto/pqc/mlkem
    crypto/pqc/sntrup761
    crypto/rng
    mmgr
    network_drivers/presentation/ssh
    network_drivers/presentation/ssh/auth
    network_drivers/presentation/ssh/network
    network_drivers/presentation/ssh/transport/comp
    network_drivers/presentation/ssh/transport/extension
    network_drivers/presentation/ssh/transport/ssh_kexhash
    network_drivers/presentation/ssh/transport/ssh_rsa
    network_drivers/presentation/ssh/transport/zlib
    server/clock
)
