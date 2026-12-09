# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

protocore_add_module(server/peripherals/tpm
  GATE PROTOCORE_ENABLE_TPM
  SOURCES tpm.c
  PRIVATE_DEPS
    mmgr
    server/clock
    server/core/worker
    server/peripherals/i2c
    server/peripherals/spi
)
