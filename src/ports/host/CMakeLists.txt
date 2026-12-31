# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The host port: the answers of a build that runs on the machine that compiled it. It holds the console
# and the files over the calls of the OS. It also holds the NVS and the TAP device of Linux as the link of interface 0.

protocore_add_module(ports/host
  SOURCES
    host_heap_info.c
    host_little_fs.c
    host_nvs.c
    tap_link.c
  DEPS
    ports
    mmgr
    ports/idemip
)
