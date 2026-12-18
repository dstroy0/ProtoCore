# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# What a suite stands on and a production build never compiles: the start of the bare-metal simulator,
# the doubles of the host, and the host model of idemIP. The answers of each platform are in ports/.

add_subdirectory(boot)
add_subdirectory(hal)
