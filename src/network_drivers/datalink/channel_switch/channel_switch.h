// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file channel_switch.h
 * @brief The count of a channel switch announcement (IEEE Std 802.11-2020 sec 9.4.2.18 and 9.4.2.52).
 *
 * An access point that moves to another channel puts an announcement in each beacon. Its count is the number of beacon
 * times until the move, and it goes down with each beacon. The newest beacon has the count that is true.
 *
 * Some access points send an announcement whose count stays as it is, and they never move. A station that starts a
 * timer at the first announcement leaves such an access point, and its link ends. Thus a station moves at the last
 * counts only.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_CHANNEL_SWITCH_H
#define PROTOCORE_CHANNEL_SWITCH_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

#define PROTOCORE_CSA_ELEMENT_ID 37u  ///< the channel switch announcement element
#define PROTOCORE_CSA_EXTENDED_ID 60u ///< the extended channel switch announcement element

/** @brief The largest count that starts a move. The station then has one more beacon to lose. */
#define PROTOCORE_CSA_DUE_COUNT 2u

/**
 * @brief Says if the access point moves now.
 *
 * @param element a full element of a beacon, from its identifier octet
 * @return        EMBED_TRUE for an announcement with a count of PROTOCORE_CSA_DUE_COUNT or less. EMBED_FALSE for a
 *                larger count, for an announcement that is too short, and for each other element
 */
embed_bool protocore_channel_switch_due(const embed_u8 *element);

EMBED_END_DECLS

#endif // PROTOCORE_CHANNEL_SWITCH_H
