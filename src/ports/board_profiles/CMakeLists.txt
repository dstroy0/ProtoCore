# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Per-variant default sizing: which flash and PSRAM a part has, and what that makes the pool
# defaults. Reached before the widths. Thus a profile can state PROTOCORE_HW_WORD_BITS.

protocore_add_module(ports/board_profiles
  HEADER_ONLY
  DEPS
    ports
)

add_subdirectory(esp)
