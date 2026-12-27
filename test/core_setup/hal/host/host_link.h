// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_link.h
 * @brief The host answer to the link of interface 0: a wire that a suite drives.
 *
 * A suite puts each frame that the peer sends with ::protocore_host_link_put. It takes each frame that the stack sent
 * with ::protocore_host_link_take. ::protocore_net_pass then runs the stack over what arrived.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HOST_LINK_H
#define PROTOCORE_HOST_LINK_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/** @brief The frames that the wire holds in each direction. */
#define PROTOCORE_HOST_LINK_FRAMES 16u

/** @brief Put one frame on the wire toward the stack. False where the wire is full or the frame is too long. */
embed_bool protocore_host_link_put(const embed_u8 *frame, embed_word len);

/**
 * @brief Take the oldest frame that the stack sent, into @p out of @p cap octets.
 *
 * @return the octets of the frame, or 0 when the stack sent none
 */
embed_word protocore_host_link_take(embed_u8 *out, embed_word cap);

/** @brief Raise or lower the link. The DHCP client of the stack starts when the link is up. */
void protocore_host_link_set_up(embed_bool up);

/** @brief The hardware address of the host link. */
const embed_u8 *protocore_host_link_mac(void);

/** @brief Empty both directions of the wire. */
void protocore_host_link_reset(void);

EMBED_END_DECLS

#endif // PROTOCORE_HOST_LINK_H
