# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The ports. Each directory below answers the seams of src/ for one platform: its answers header, its
# accelerator arms, its NVS, its link driver and its physical layer. portable/ answers them in plain C.
#
# src/ reaches this tree through three headers: port_detect.h, port_hal.h and
# board_profiles/board_profile.h. nvs.h is the seam that each port answers.

protocore_add_module(ports
  HEADER_ONLY
)

add_subdirectory(board_profiles)
add_subdirectory(esp)
add_subdirectory(host)
add_subdirectory(idemip)
add_subdirectory(portable)
