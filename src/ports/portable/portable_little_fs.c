// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file portable_little_fs.c
 * @brief A board whose flash ProtoCore does not know. See ports/little_fs_flash.h.
 */

#include "ports/little_fs_flash.h"

#if PROTOCORE_ENABLE_LITTLE_FS && !PROTOCORE_VENDOR_ESP && !PROTOCORE_HOST

EMBED_BEGIN_DECLS

embed_bool protocore_little_fs_flash(const char *where, LittleFsDevice *device)
{
    (void)where;
    (void)device;
    return EMBED_FALSE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS && !PROTOCORE_VENDOR_ESP && !PROTOCORE_HOST
