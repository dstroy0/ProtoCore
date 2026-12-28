# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(shared/ip
  SOURCES ip.c
  DEPS
    shared/ip/ip_form
  PRIVATE_DEPS
    mmgr
    shared/octets
    shared/hex
)

add_subdirectory(ip_form)
