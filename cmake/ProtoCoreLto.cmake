# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Link-time optimization for each target after this file. MMgr has its word access in functions of one source file, and
# only the linker can put them into the loops of the other files. Thus a compiler with no such optimization stops the
# build.
include(CheckIPOSupported)
check_ipo_supported(LANGUAGES C)
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
