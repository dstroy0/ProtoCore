# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Links the image in each build, and does not take it from the build cache of PlatformIO.

The ESP32 workflow gives this file to `pio ci` as an extra script. The link writes the map that check_libc.py reads.
An image from the cache has no map.
"""

Import("env")  # noqa: F821  the build of PlatformIO gives this name

env.NoCache(env.File("$BUILD_DIR/${PROGNAME}.elf"))  # noqa: F821
