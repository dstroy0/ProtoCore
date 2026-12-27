// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rsn_unwrap.c
 * @brief The AES key unwrap of RFC 3394, and the inverse cipher of FIPS 197 under it. See rsn_unwrap.h.
 *
 * A word holds one column of the state. Its low octet is row 0.
 */

#include "network_drivers/datalink/rsn_unwrap/rsn_unwrap.h"

#include "endian/endian.h"                 // The columns of a block (parva_extremitas).
#include "memoria_operor/memoria_operor.h" // The copy of the wrapped key (memor.cpy).
#include "src/common.h"                    // The compare in constant time (span.eq).

EMBED_BEGIN_DECLS

#define UNWRAP_COLUMNS 4u       ///< the columns of a block
#define UNWRAP_ROUNDS 10u       ///< the rounds of AES-128
#define UNWRAP_KEY_WORDS 44u    ///< the words of the key schedule
#define UNWRAP_BLOCK 16u        ///< the octets of a block
#define UNWRAP_HALF 8u          ///< the octets of a half block, the unit of RFC 3394
#define UNWRAP_STEPS 6u         ///< the passes of RFC 3394 sec 2.2.2
#define UNWRAP_ONES 0x01010101u ///< a 1 in each octet of a word

static embed_u32 unwrap_rd(const embed_u8 *from)
{
    // Explicit cast narrows the 32 bits that the call reads
    return (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = from, .width = MMGR_ENDIAN_32);
}

static void unwrap_wr(embed_u8 *to, embed_u32 word)
{
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = to, .val = word, .width = MMGR_ENDIAN_32);
}

static embed_u32 unwrap_turn(embed_u32 word, embed_u32 bits)
{
    return (word >> bits) | (word << (32u - bits));
}

// The product of each octet of @p word with x in the field of FIPS 197 sec 4.2.
static embed_u32 unwrap_double(embed_u32 word)
{
    const embed_u32 high = (word >> 7) & UNWRAP_ONES;

    return ((word & 0x7F7F7F7Fu) << 1) ^ (high * 0x1Bu);
}

// The product of each octet of @p left with the octet of @p right in the same place (FIPS 197 sec 4.2).
static embed_u32 unwrap_product(embed_u32 left, embed_u32 right)
{
    embed_u32 product = 0u;
    embed_u32 power = left;

    for (embed_u32 bit = 0u; bit < 8u; bit++)
    {
        // The multiplication by 255 makes a full octet from each bit
        product ^= power & (((right >> bit) & UNWRAP_ONES) * 0xFFu);
        power = unwrap_double(power);
    }
    return product;
}

// The inverse of each octet in the field, and zero for zero: its power of 254 (FIPS 197 sec 5.1.1).
static embed_u32 unwrap_inverse(embed_u32 word)
{
    embed_u32 square = unwrap_product(word, word);
    embed_u32 power = square;

    for (embed_u32 bit = 2u; bit < 8u; bit++)
    {
        square = unwrap_product(square, square);
        power = unwrap_product(power, square);
    }
    return power;
}

// Turns each octet of @p word to the left by @p bits.
static embed_u32 unwrap_octets_turn(embed_u32 word, embed_u32 bits)
{
    const embed_u32 low = (0xFFu >> bits) * UNWRAP_ONES;

    return ((word & low) << bits) | ((word >> (8u - bits)) & ~(low << bits) & (((1u << bits) - 1u) * UNWRAP_ONES));
}

// SubBytes of four octets (FIPS 197 sec 5.1.1), which the key schedule needs.
static embed_u32 unwrap_substitute(embed_u32 word)
{
    const embed_u32 inverse = unwrap_inverse(word);

    return inverse ^ unwrap_octets_turn(inverse, 1u) ^ unwrap_octets_turn(inverse, 2u) ^
           unwrap_octets_turn(inverse, 3u) ^ unwrap_octets_turn(inverse, 4u) ^ (0x63u * UNWRAP_ONES);
}

// InvSubBytes of four octets (FIPS 197 sec 5.3.2).
static embed_u32 unwrap_substitute_back(embed_u32 word)
{
    return unwrap_inverse(unwrap_octets_turn(word, 1u) ^ unwrap_octets_turn(word, 3u) ^ unwrap_octets_turn(word, 6u) ^
                          (0x05u * UNWRAP_ONES));
}

// InvMixColumns of one column (FIPS 197 sec 5.3.3).
static embed_u32 unwrap_mix_back(embed_u32 column)
{
    const embed_u32 two = unwrap_double(column);
    const embed_u32 four = unwrap_double(two);
    const embed_u32 eight = unwrap_double(four);
    const embed_u32 nine = eight ^ column;

    return (eight ^ four ^ two) ^ unwrap_turn(nine ^ two, 8u) ^ unwrap_turn(nine ^ four, 16u) ^ unwrap_turn(nine, 24u);
}

// KeyExpansion of AES-128 (FIPS 197 sec 5.2).
static void unwrap_schedule(embed_u32 *schedule, const embed_u8 *key)
{
    embed_u32 constant = 1u;

    for (embed_word word = 0u; word < UNWRAP_COLUMNS; word++)
    {
        schedule[word] = unwrap_rd(key + (word * EMBED_SIZEOF(embed_u32)));
    }
    for (embed_word word = UNWRAP_COLUMNS; word < UNWRAP_KEY_WORDS; word++)
    {
        embed_u32 before = schedule[word - 1u];
        if (word % UNWRAP_COLUMNS == 0u)
        {
            before = unwrap_substitute(unwrap_turn(before, 8u)) ^ constant;
            constant = unwrap_double(constant);
        }
        schedule[word] = schedule[word - UNWRAP_COLUMNS] ^ before;
    }
}

// InvCipher (FIPS 197 sec 5.3) of the block in the working set.
static void unwrap_block(RsnUnwrapWork *work)
{
    embed_u32 *const state = work->state;
    embed_u32 *const moved = work->moved;

    for (embed_word column = 0u; column < UNWRAP_COLUMNS; column++)
    {
        state[column] ^= work->schedule[(UNWRAP_ROUNDS * UNWRAP_COLUMNS) + column];
    }
    for (embed_word round = UNWRAP_ROUNDS; round > 0u; round--)
    {
        for (embed_word column = 0u; column < UNWRAP_COLUMNS; column++)
        {
            // InvShiftRows: row r comes from the column that is r places to the left
            moved[column] = (state[column] & 0x000000FFu) | (state[(column + 3u) % UNWRAP_COLUMNS] & 0x0000FF00u) |
                            (state[(column + 2u) % UNWRAP_COLUMNS] & 0x00FF0000u) |
                            (state[(column + 1u) % UNWRAP_COLUMNS] & 0xFF000000u);
        }
        for (embed_word column = 0u; column < UNWRAP_COLUMNS; column++)
        {
            const embed_u32 keyed =
                unwrap_substitute_back(moved[column]) ^ work->schedule[((round - 1u) * UNWRAP_COLUMNS) + column];
            state[column] = (round > 1u) ? unwrap_mix_back(keyed) : keyed;
        }
    }
}

embed_bool protocore_rsn_unwrap(RsnUnwrapWork *work, const embed_u8 *key, const embed_u8 *wrapped, embed_word len,
                                embed_u8 *out)
{
    // RFC 3394 sec 2.2.3.1
    static const embed_u8 check[PROTOCORE_RSN_UNWRAP_CHECK_LEN] = {0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6};

    if (len < UNWRAP_HALF + UNWRAP_BLOCK || len % UNWRAP_HALF != 0u)
    {
        return EMBED_FALSE;
    }
    const embed_word halves = (len / UNWRAP_HALF) - 1u;

    unwrap_schedule(work->schedule, key);
    work->state[0] = unwrap_rd(wrapped);
    work->state[1] = unwrap_rd(wrapped + EMBED_SIZEOF(embed_u32));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = wrapped + UNWRAP_HALF, .bytes = halves * UNWRAP_HALF);
    // RFC 3394 sec 2.2.2, with the count of its step 2 from the last step to the first
    for (embed_word step = UNWRAP_STEPS * halves; step > 0u; step--)
    {
        embed_u8 *const half = out + (((step - 1u) % halves) * UNWRAP_HALF);

        // The count is in the last two octets of the register, big endian. The key data of a frame holds it below 2^16.
        // Explicit cast narrows the count, whose two octets go to their places
        const embed_u32 count = (embed_u32)step;
        work->state[1] ^= ((count & 0xFFu) << 24) | ((count & 0xFF00u) << 8);
        work->state[2] = unwrap_rd(half);
        work->state[3] = unwrap_rd(half + EMBED_SIZEOF(embed_u32));
        unwrap_block(work);
        unwrap_wr(half, work->state[2]);
        unwrap_wr(half + EMBED_SIZEOF(embed_u32), work->state[3]);
    }
    unwrap_wr(work->check, work->state[0]);
    unwrap_wr(work->check + EMBED_SIZEOF(embed_u32), work->state[1]);
    const embed_bool good = span.eq(work->check, check, PROTOCORE_RSN_UNWRAP_CHECK_LEN);
    if (!good)
    {
        mmgr_buf_zero(out, halves * UNWRAP_HALF);
    }
    mmgr_buf_zero(work, EMBED_SIZEOF(*work));
    return good;
}

EMBED_END_DECLS
