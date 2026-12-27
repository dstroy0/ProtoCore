// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file channel_switch.c
 * @brief The count of a channel switch announcement (IEEE Std 802.11-2020 sec 9.4.2.18 and 9.4.2.52).
 */

#include "network_drivers/datalink/channel_switch/channel_switch.h"

EMBED_BEGIN_DECLS

// The count is the last field of each element: after the mode and the channel, or after the mode, the class and the
// channel. The first two octets are the identifier and the length.
#define CHANNEL_SWITCH_AT_COUNT 4u
#define CHANNEL_SWITCH_EXTENDED_AT_COUNT 5u

embed_bool protocore_channel_switch_due(const embed_u8 *element)
{
    if (element[0] != PROTOCORE_CSA_ELEMENT_ID && element[0] != PROTOCORE_CSA_EXTENDED_ID)
    {
        return EMBED_FALSE;
    }
    const embed_word at_count =
        element[0] == PROTOCORE_CSA_ELEMENT_ID ? CHANNEL_SWITCH_AT_COUNT : CHANNEL_SWITCH_EXTENDED_AT_COUNT;
    return (embed_word)element[1] + 2u > at_count && element[at_count] <= PROTOCORE_CSA_DUE_COUNT;
}

EMBED_END_DECLS
