// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tap_link.h
 * @brief The host answer to the link of interface 0: one TAP device, its Ethernet frames given to idemIP.
 *
 * On Linux the device is a TAP device of the kernel. On Windows it is the control device of the driver in
 * src/ports/host/win_tap, and that driver gives Windows one virtual Ethernet adapter.
 *
 * The kernel queues each frame that it sends on the device. The open of each pass reads the frames that wait into the
 * free receive buffers of the stack, and the pass claims those frames. The stack sends a frame with a write to the
 * device. No other task touches the device or the ring.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TAP_LINK_H
#define PROTOCORE_TAP_LINK_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief Attach the TAP device @p name, and start the stack on it. On Linux the device must exist or the caller must
 *        have CAP_NET_ADMIN, as TUNSETIFF asks. On Windows the driver must be in place, and the caller must be an
 *        administrator, as the security of the control device asks.
 *
 * @return EMBED_TRUE when the attach and the start of the stack both succeed
 */
embed_bool protocore_tap_link_open(const char *name);

/** @brief EMBED_TRUE while the link has its device. */
embed_bool protocore_tap_link_up(void);

EMBED_END_DECLS

#endif // PROTOCORE_TAP_LINK_H
