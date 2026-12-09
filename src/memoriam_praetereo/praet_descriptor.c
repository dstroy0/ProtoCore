/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file praet_descriptor.c
 * @brief The walk of a chain of descriptors.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-09-01
 *
 * @note One entry, because a descriptor is data and almost everything about it is where it
 *       appears. What cannot are there is how long a chain is. A chain forms when descriptors
 *       point at each other after each exists.
 * @warning The whole file exists only when MMGR_ENABLE_DMA holds.
 */
#include "memoriam_praetereo/memoriam_praetereo.h"

#if MMGR_ENABLE_DMA

EMBED_HOST_DEVICE embed_word praet_descriptor_chain_length(const PraetDescriptor *first, embed_word limit)
{
    if ((first == NULL) || (limit == 0u))
    {
        return 0u;
    }

    embed_word reached = 1u;
    const PraetDescriptor *walk = first->next;

    // Stops at the head as well as at the end. A cycle counts once and the walk does not follow it. The
    // limit is what covers a chain that closes somewhere other than the head
    while ((walk != NULL) && (walk != first) && (reached < limit))
    {
        reached++;
        walk = walk->next;
    }

    return reached;
}

#endif
