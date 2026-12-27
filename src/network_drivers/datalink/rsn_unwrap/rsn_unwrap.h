// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rsn_unwrap.h
 * @brief The AES key unwrap of RFC 3394 with a key of 128 bits.
 *
 * An access point wraps the group key with it (IEEE Std 802.11-2020 sec 12.7.2). The unwrap needs the inverse cipher of
 * FIPS 197, which no mode of idemIP needs.
 *
 * No table and no branch depends on the key or on the data. The S-box is arithmetic over four octets at a time.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_RSN_UNWRAP_H
#define PROTOCORE_RSN_UNWRAP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/** @brief The octets that the wrap adds: its integrity check (RFC 3394 sec 2.2.3). */
#define PROTOCORE_RSN_UNWRAP_CHECK_LEN 8u

/** @brief The working set of an unwrap. It holds the key schedule, and the call sets it to zero before it returns. */
typedef struct
{
    embed_u32 schedule[44];                         ///< the key schedule of AES-128
    embed_u32 state[4];                             ///< the block of the cipher, a column in each word
    embed_u32 moved[4];                             ///< the block after its rows moved
    embed_u8 check[PROTOCORE_RSN_UNWRAP_CHECK_LEN]; ///< the integrity check that the unwrap gave
} RsnUnwrapWork;

/**
 * @brief Unwraps @p len octets at @p wrapped to @p out, which gets PROTOCORE_RSN_UNWRAP_CHECK_LEN octets fewer.
 *
 * @param work    the working set
 * @param key     the key of 16 octets
 * @param wrapped the wrapped key. Its length is a multiple of 8 and at least 24
 * @param len     its octets
 * @param out     the plain key. It holds zeros after a refusal
 * @return        EMBED_TRUE where the integrity check of RFC 3394 sec 2.2.3.1 is right
 */
embed_bool protocore_rsn_unwrap(RsnUnwrapWork *work, const embed_u8 *key, const embed_u8 *wrapped, embed_word len,
                                embed_u8 *out);

EMBED_END_DECLS

#endif // PROTOCORE_RSN_UNWRAP_H
