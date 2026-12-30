# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The doubles of a host suite. The .c files here are the platform facts that a suite sets by hand, and
# a DMA that a suite feeds. The headers with no .c beside them stand in for what the host does not have:
# Arduino.h, WiFi.h, FS.h, the freertos tree, the I2C device models, flash_mock.h for the filesystem and
# mnt_mock.h for the mount. The answers of the host build are in src/ports/host.
#
# The test build puts this directory on the include path of pc_config. Thus a src/ module that reaches
# a double here resolves in a suite, and not in a production build.

protocore_add_module(test/core_setup/hal/host
  SOURCES
    host_platform.c
    protocore_dma_host.c
  DEPS
    ports
    mmgr
    server/storage/mnt
)

add_subdirectory(physical)
