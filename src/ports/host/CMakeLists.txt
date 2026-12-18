# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The host port: the answers of a build that runs on the machine that compiled it. It holds the console
# and the files over the calls of the OS, and the accelerator arms in software. It also holds the NVS, the
# bignum backend, and the TAP device of Linux as the link of interface 0.
#
# THE CRYPTO HALs ARE THE HARDWARE ARM, ANSWERED IN SOFTWARE. The files host_sha_hal.c and host_aes_hal.c
# let a build set PROTOCORE_HAS_HW_SHA and take the hardware path on a machine with no accelerator. They are
# the seam, and not a second implementation of SHA.

protocore_add_module(ports/host
  SOURCES
    host_aes_hal.c
    host_bignum.c
    host_crypto_hal.c
    host_heap_info.c
    host_hw_reg.c
    host_nvs.c
    host_sha_hal.c
    tap_link.c
  DEPS
    ports
    crypto/asymmetric/bignum
    crypto/cipher/aes_block
    mmgr
    ports/idemip
)
