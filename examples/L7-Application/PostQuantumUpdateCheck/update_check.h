// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file update_check.h
 * @brief The check of an update image over HTTP, with HSS (RFC 8554) and XMSS (RFC 8391) under fixed keys.
 *
 * The sketch PostQuantumUpdateCheck.ino and the host program examples/host/PostQuantumUpdateCheck both compile
 * update_check.c. Thus the check of the host program runs the code that the board runs.
 *
 * The device only verifies. SP 800-208 sec 8.1 puts the key generation and the signature of a stateful scheme in a
 * hardware cryptographic module. That module is with the vendor, and the device holds the public key only.
 *
 * The routes:
 * - POST /update/hss checks the body under the fixed HSS key.
 * - POST /update/xmss checks the body under the fixed XMSS key.
 *
 * The body is the length of the signature as 4 bytes in network order, then the signature, then the image. The answer
 * is 200 when the signature of the image verifies, and 403 when it does not. A body too short for its signature gets
 * 400.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef UPDATE_CHECK_H
#define UPDATE_CHECK_H

#include "protocore.h"

EMBED_BEGIN_DECLS

/** @brief Adds the two routes. */
void update_check_begin(void);

EMBED_END_DECLS

#endif // UPDATE_CHECK_H
