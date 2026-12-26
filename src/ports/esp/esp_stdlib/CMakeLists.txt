# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The sort, the integer text and the floor. It includes no ESP-IDF header, and a host build compiles it.

protocore_add_module(ports/esp/esp_stdlib
  SOURCES esp_stdlib.c
  PRIVATE_DEPS
    mmgr
)
