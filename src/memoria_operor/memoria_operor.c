/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file memoria_operor.c
 * @brief Byte-level copy, move, compare, search and fill.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-29
 *
 * @note cpy and set move whole words then odd bytes, move_up takes the odd bytes first, and cmp and
 *       chr mask the tail lanes instead.
 */
#include "memoria_operor/memoria_operor.h"
#include "embed_lane.h"

#include "proximus_operor/proximus_operor.h"
#include "verbum_scrutor/verbum_scrutor.h"

/**
 * @brief Arguments for the forward copy.
 *
 * @note EMBED_RESTRICT is the restrict qualifier in the spelling of the language that compiles this file.
 * @warning Both pointers are restrict qualified, and so the two regions must not overlap.
 */
typedef struct
{
    uint8_t *EMBED_RESTRICT dst;       /**< Destination [BORROWS]. */
    const uint8_t *EMBED_RESTRICT src; /**< Source [BORROWS]. */
    size_t bytes;                      /**< Bytes to copy. */
} MemorCpyCtx;

/**
 * @brief Arguments for the backward move.
 *
 * @note Neither pointer is restrict qualified, unlike MemorCpyCtx.
 */
typedef struct
{
    uint8_t *dst;       /**< Destination [BORROWS]. */
    const uint8_t *src; /**< Source [BORROWS]. */
    size_t bytes;       /**< Bytes to move. */
} MemorMoveCtx;

/**
 * @brief Arguments for the compare and the byte search.
 *
 * @note cmp reads src, other and bytes. chr, run and run_last read src, bytes and val.
 */
typedef struct
{
    const uint8_t *src;   /**< First region, and the one chr searches [BORROWS]. */
    const uint8_t *other; /**< Second region for cmp [BORROWS]. */
    size_t bytes;         /**< Bytes to examine. */
    uint8_t val;          /**< Byte chr looks for, or the byte run and run_last count. */
} MemorScanCtx;

/**
 * @brief Arguments for the fill.
 */
typedef struct
{
    uint8_t *dst; /**< Destination [BORROWS]. */
    size_t bytes; /**< Bytes to write. */
    uint8_t val;  /**< Byte to write into each of them. */
} MemorSetCtx;

/**
 * @brief Copies args->bytes from args->src to args->dst, on an upward walk.
 *
 * @param[in,out] args Destination, source and count [BORROWS].
 * @note Moves whole words first, then the rest of the bytes one at a time.
 * @note Advances args->dst and args->src as it goes, and so both point past the copy when it returns.
 * @warning The regions must not overlap. MemorCpyCtx declares both pointers restrict.
 * @warning args->dst must be writable and args->src readable for args->bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE void memor_cpy(MemorCpyCtx *args)
{
    // Explicit cast holds the remainder mask at size_t, as the byte count it works on
    size_t tail_bytes = args->bytes & (size_t)(sizeof(embed_word) - 1u);
    size_t word_bytes = args->bytes - tail_bytes;

    // A vector a pass while a whole one remains, the machine's widest load and store, which carries
    // EMBED_LANE_BYTES where a word carries sizeof(embed_word). The word walks below take the rest,
    // and a vector's bytes are whole words, which leaves the rest whole
    while (word_bytes >= EMBED_LANE_BYTES)
    {
        EMBED_CALL(embed_lane_table.put, EmbedLanePutCfg, .destination = args->dst,
                   .lane = EMBED_CALL(embed_lane_table.load, EmbedLaneLoadCfg, .at = args->src));

        // Advances separated from the move above so the loop body carries no side effect
        args->dst += EMBED_LANE_BYTES;
        args->src += EMBED_LANE_BYTES;
        word_bytes -= EMBED_LANE_BYTES;
    }
    // Explicit casts read both addresses as integers so one mask answers for both. The aligned load and store below
    // need both addresses on a word boundary. Where either is off it, the words go through the load and the store
    // that take any address (proxim.load, proxim.put). A device faults on a word access off the boundary, and those
    // two read and write it a byte at a time there
    const embed_bool level =
        (embed_bool)(((((uintptr_t)args->src) | ((uintptr_t)args->dst)) & (uintptr_t)(sizeof(embed_word) - 1u)) == 0u);

    while (!level && (word_bytes != 0u))
    {
        EMBED_CALL(proxim.put, ProximusCfg, .dst = args->dst,
                   .val = EMBED_CALL(proxim.load, ProximusCfg, .at = args->src));

        // Advances separated from the move above so the loop body carries no side effect
        args->dst += sizeof(embed_word);
        args->src += sizeof(embed_word);
        word_bytes -= sizeof(embed_word);
    }
    // Four words an iteration while there are four to take. At one word the two pointer bumps, the
    // counter and the branch cost as much as the move itself. At four, the same three steps cover
    // four times the bytes. ROM memcpy has the same unroll for the same reason. A one-word loop here costs
    // 1.02 cycles/byte against its 0.65 on the S3.
    while (word_bytes >= (4u * sizeof(embed_word)))
    {
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst,
                   .val = EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src));
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + sizeof(embed_word),
                   .val = EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src + sizeof(embed_word)));
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + (2u * sizeof(embed_word)),
                   .val = EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src + (2u * sizeof(embed_word))));
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + (3u * sizeof(embed_word)),
                   .val = EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src + (3u * sizeof(embed_word))));

        // Advances separated from the moves above so the loop body carries no side effect
        args->dst += 4u * sizeof(embed_word);
        args->src += 4u * sizeof(embed_word);
        word_bytes -= 4u * sizeof(embed_word);
    }
    while (word_bytes != 0u)
    {
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst,
                   .val = EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src));
        args->dst += sizeof(embed_word);
        args->src += sizeof(embed_word);
        word_bytes -= sizeof(embed_word);
    }
    if (tail_bytes != 0u)
    {
        do
        {
            *args->dst++ = *args->src++;
        } while (--tail_bytes);
    }
}

/**
 * @brief Copies args->bytes from args->src to args->dst, on a downward walk from the far end.
 *
 * @param[in,out] args Destination, source and count [BORROWS].
 * @note Starts at the end of both regions and works back toward the start.
 * @note Takes the odd bytes first, then whole words, the reverse of memor_cpy's order.
 * @note Advances both pointers to the end, then walks them back, and so each ends where it began.
 * @note At -O2 against each part's own memmove, over 8 to 2048 bytes with the two regions
 *       MMGR_ALIGN_BYTES apart, the gain differs by part. On an ESP32-S3 this runs 2.7x to 14.0x
 *       faster. That part's memmove walks a byte at a time and never comes under nine cycles a byte
 *       at any length. On an ESP32-C6 it runs 1.1x to 2.6x faster, where memmove costs about 1.8
 *       cycles a byte. Nothing in the library differs between the two runs. A byte path is only
 *       ever as good as the mem family of the part it lands on.
 * @note At 2048 bytes this costs 0.646 cycles a byte on the S3 and 0.707 on the C6. The S3 figure
 *       is level with mmgr_memor_cpy's 0.644, which is where a backward move belongs. The address
 *       arithmetic is a subtraction either way and neither direction is inherently dearer. The same
 *       four word width memor_cpy takes is what puts it there. A one word loop costs 1.517 and
 *       1.763, entirely for want of the unroll.
 * @note The C6 figure is under mmgr_memor_cpy's 0.892 on that part, because the four loads here come
 *       before the four stores and memor_cpy interleaves its own. As its own row, that ordering is
 *       worth nothing on the S3 and 1.27x on the C6.
 * @warning args->dst must be writable and args->src readable for args->bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE void memor_move_up(MemorMoveCtx *args)
{
    // Explicit cast holds the remainder mask at size_t, as the byte count it works on
    size_t tail_bytes = args->bytes & (size_t)(sizeof(embed_word) - 1u);
    size_t word_bytes = args->bytes - tail_bytes;

    args->dst += args->bytes;
    args->src += args->bytes;

    if (tail_bytes != 0u)
    {
        do
        {
            *--args->dst = *--args->src;
        } while (--tail_bytes);
    }
    // Explicit casts read both addresses as integers so one mask answers for both. Where either is off a word
    // boundary, the words go through the load and the store that take any address, for the reason memor_cpy gives.
    // The test reads the two addresses after the tail, where the word walk starts
    const embed_bool level =
        (embed_bool)(((((uintptr_t)args->src) | ((uintptr_t)args->dst)) & (uintptr_t)(sizeof(embed_word) - 1u)) == 0u);

    while (!level && (word_bytes != 0u))
    {
        // Moves separated from the load and the store so the loop body carries no side effect in a call
        args->dst -= sizeof(embed_word);
        args->src -= sizeof(embed_word);
        EMBED_CALL(proxim.put, ProximusCfg, .dst = args->dst,
                   .val = EMBED_CALL(proxim.load, ProximusCfg, .at = args->src));
        word_bytes -= sizeof(embed_word);
    }
    // Four words an iteration while there are four to take, for the reason memor_cpy gives. At one
    // word a pass the two pointer bumps, the counter and the branch cost as much as the move. All
    // four loads come before any store, and the absent restrict does not stop that. The
    // compiler cannot lift a load over a store on its own here, and this arrangement does not ask
    // it to. At 2048 bytes a one word loop costs 1.517 cycles a byte against 0.643 on an ESP32-S3,
    // and 1.763 against 0.697 on an ESP32-C6. The ordering is worth nothing on the S3 and 1.27x on
    // the C6.
    while (word_bytes >= (4u * sizeof(embed_word)))
    {
        args->dst -= 4u * sizeof(embed_word);
        args->src -= 4u * sizeof(embed_word);

        const embed_word word_three =
            EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src + (3u * sizeof(embed_word)));
        const embed_word word_two =
            EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src + (2u * sizeof(embed_word)));
        const embed_word word_one = EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src + sizeof(embed_word));
        const embed_word word_zero = EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src);

        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + (3u * sizeof(embed_word)), .val = word_three);
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + (2u * sizeof(embed_word)), .val = word_two);
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + sizeof(embed_word), .val = word_one);
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst, .val = word_zero);

        word_bytes -= 4u * sizeof(embed_word);
    }
    while (word_bytes != 0u)
    {
        args->dst -= sizeof(embed_word);
        args->src -= sizeof(embed_word);
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst,
                   .val = EMBED_CALL(proxim.al_load, ProximusCfg, .at = args->src));
        word_bytes -= sizeof(embed_word);
    }
}

/**
 * @brief Bytes between p and the first word boundary at or after it, capped at bytes.
 *
 * @param[in] at    Address a walk is about to start from [BORROWS].
 * @param[in] bytes Bytes readable at that address, which the answer never exceeds.
 * @return          Bytes to step one at a time before whole aligned words are readable.
 * @note Normally zero. This library expects memory that arrives aligned, and an aligned address
 *       is already on a boundary. The call computes the count and does not assume it, because a
 *       region entry takes whatever address a caller passes it.
 * @warning at serves as an address and never as a read. A bytes larger than the region there
 *          passes here with no catch. The answer stops at bytes, and so it is a safe number of steps
 *          only when bytes is.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t memor_head_bytes(const uint8_t *at, size_t bytes)
{
    // Explicit cast reads the address as an integer so a test of its low bits is possible. The value is
    // never dereferenced through it and never converted back
    const size_t past_boundary = (size_t)((uintptr_t)at & (uintptr_t)(MMGR_SWAR_BYTES - 1u));
    const size_t to_boundary = (past_boundary == 0u) ? 0u : (MMGR_SWAR_BYTES - past_boundary);

    return (to_boundary > bytes) ? bytes : to_boundary;
}

/**
 * @brief Turns a lane-wise difference word into the mask of lanes that differ.
 *
 * @param[in] difference Zero in every lane where the two sides agreed, non-zero where they did not.
 * @return               One high bit per lane that differs.
 * @note Takes a word and not a context type. memor_cmp shares it between the loop that reads
 *       whole words and the tail that reads the last one. Nothing dispatches to it.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_word memor_diff_lanes(embed_word difference)
{
    return MMGR_VERBUM_SCRUTOR_HIGH & ~EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = difference);
}

/**
 * @brief Compares args->bytes of args->src against args->other.
 *
 * @param[in] args The two regions and the count [BORROWS].
 * @return         The difference of the first unequal byte pair, or 0 when every byte matches.
 * @note Compares whole words with nothing but an inequality test, and resolves which lane differs
 *       once, after the loop finds the word that does. Which lane it is cannot matter until a
 *       word differs, and no word differs on all but one iteration of a scan.
 * @note The count is before the loop, and so lanes past it can only fall in the last word.
 *       mask.lanes_below works on that word alone, once, and not on every iteration.
 * @note The sign follows the bytes that differ, and so the result orders the two regions.
 * @warning Both args->src and args->other must be readable for args->bytes rounded up to a whole word.
 *          The tail goes through verbum.load, which takes MMGR_SWAR_BYTES whatever the count leaves.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword memor_cmp(const MemorScanCtx *args)
{
    const size_t full = (args->bytes / MMGR_SWAR_BYTES) * MMGR_SWAR_BYTES;
    const size_t rest = args->bytes - full;
    size_t at = 0u;

    // Explicit casts read both addresses as integers so one mask answers for both. Two aligned
    // addresses select the loop that uses the aligned load. That load is one instruction where the
    // unaligned one is a sequence on a part with no unaligned access. The alignment test runs once
    // here and not once a word. It is worth 3.55x on an ESP32-C6 over two thousand bytes, 6.27
    // cycles a byte against 1.76, past memcmp's 2.14
    const embed_bool level =
        (embed_bool)(((((uintptr_t)args->src) | ((uintptr_t)args->other)) & (uintptr_t)(MMGR_SWAR_BYTES - 1u)) == 0u);

    // A vector a pass while a whole one remains within the bytes to compare. The lanes that differ
    // read off the vector comparison, and so the word walks below start past every vector that agreed
    while ((full - at) >= EMBED_LANE_BYTES)
    {
        const embed_lane_mask differing =
            EMBED_CALL(embed_lane_table.bytes_differ, EmbedLaneBytesDifferCfg,
                       .one = EMBED_CALL(embed_lane_table.load, EmbedLaneLoadCfg, .at = args->src + at),
                       .other = EMBED_CALL(embed_lane_table.load, EmbedLaneLoadCfg, .at = args->other + at));

        if (differing != 0u)
        {
            const size_t first_diff =
                at + EMBED_CALL(embed_lane_table.mask_first, EmbedLaneMaskFirstCfg, .mask = differing);

            // Explicit casts widen both bytes to embed_iword so the difference retains its sign
            return (embed_iword)args->src[first_diff] - (embed_iword)args->other[first_diff];
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += EMBED_LANE_BYTES;
    }
    // Two loops and not one that carries the test. With the choice written inside the body, the
    // compiler retains a branch per word and the loop costs what the unaligned one costs. Lifted
    // out, each loop holds one type of load, and the aligned one is a single instruction a word
    if (level)
    {
        while (at != full)
        {
            const embed_word src_word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at);
            const embed_word other_word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->other + at);

            if (src_word != other_word)
            {
                const size_t first_diff =
                    at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = memor_diff_lanes(src_word ^ other_word));

                // Explicit casts widen both bytes to embed_iword so the difference retains its sign
                return (embed_iword)args->src[first_diff] - (embed_iword)args->other[first_diff];
            }
            // Advance separated from the test above so the loop body carries no side effect
            at += MMGR_SWAR_BYTES;
        }
    }
    else
    {
        while (at != full)
        {
            const embed_word src_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at);
            const embed_word other_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at);

            if (src_word != other_word)
            {
                const size_t first_diff =
                    at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = memor_diff_lanes(src_word ^ other_word));

                // Explicit casts widen both bytes to embed_iword so the difference retains its sign
                return (embed_iword)args->src[first_diff] - (embed_iword)args->other[first_diff];
            }
            // Advance separated from the test above so the loop body carries no side effect
            at += MMGR_SWAR_BYTES;
        }
    }

    if (rest != 0u)
    {
        const embed_word difference = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at) ^
                                      EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at);
        // Explicit cast holds the differing-lane mask at embed_word width, bounded to the bytes in range
        const embed_word differing_lanes =
            (embed_word)(memor_diff_lanes(difference) & EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = rest));

        if (differing_lanes != 0u)
        {
            const size_t first_diff = at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = differing_lanes);

            // Explicit casts widen both bytes to embed_iword so the difference retains its sign
            return (embed_iword)args->src[first_diff] - (embed_iword)args->other[first_diff];
        }
    }
    return 0;
}

/**
 * @brief Finds the first byte in args->src equal to args->val, within args->bytes.
 *
 * @param[in] args Region, count and the byte sought [BORROWS].
 * @return         Address of the match, or NULL when the byte does not occur [BORROWS].
 * @note Scans whole words with no mask at all, then masks the one short word at the end. The count
 *       is before the loop, and so lanes past it can only fall in that last word.
 * @note The broadcast of the sought byte happens once, ahead of the walk. The lane.eq entry answers
 *       the same question but rebuilds the broadcast from a byte on every call, which is a multiply
 *       per word.
 * @note A terminator is not special here. The search covers all args->bytes.
 * @warning args->src must be readable for args->bytes rounded up to a whole word. The tail goes
 *          through verbum.load, which takes MMGR_SWAR_BYTES whatever the count leaves.
 */
EMBED_HOST_DEVICE EMBED_INLINE const void *memor_chr(const MemorScanCtx *args)
{
    // Bytes to the first word boundary, and so the walk below reads through the aligned load. Normally
    // none, since this library expects memory that arrives aligned. The unaligned load is not one
    // instruction on either target part: eleven on RISC-V, twelve on Xtensa. Neither has it and
    // the compiler builds the word out of byte loads and shifts inside the walk.
    const size_t lead = memor_head_bytes(args->src, args->bytes);
    const size_t full = lead + (((args->bytes - lead) / MMGR_SWAR_BYTES) * MMGR_SWAR_BYTES);
    const size_t rest = args->bytes - full;
    // Explicit cast widens the sought byte into the lane it fills before the repeat
    const embed_word broadcast = MMGR_SWAR_ONES * (embed_word)args->val;
    size_t at = 0u;

    while (at != lead)
    {
        if (args->src[at] == args->val)
        {
            return args->src + at;
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += 1u;
    }

    // A vector a pass while a whole one remains within the bytes to search. The sought byte repeats
    // into every lane once ahead of the walk, as the word walk below repeats it into a word
    const embed_lane sought = EMBED_CALL(embed_lane_table.fill_byte, EmbedLaneFillByteCfg, .byte = args->val);

    while ((full - at) >= EMBED_LANE_BYTES)
    {
        const embed_lane_mask matching = EMBED_CALL(
            embed_lane_table.bytes_equal, EmbedLaneBytesEqualCfg,
            .one = EMBED_CALL(embed_lane_table.load, EmbedLaneLoadCfg, .at = args->src + at), .other = sought);

        if (matching != 0u)
        {
            return args->src + at + EMBED_CALL(embed_lane_table.mask_first, EmbedLaneMaskFirstCfg, .mask = matching);
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += EMBED_LANE_BYTES;
    }
    // One word a pass, deliberately. An unroll the way cellul_len has one loses here: 6696 cycles
    // to 6959 at 2048 bytes, and 64 to 72 at eight. This walk has no stall for a second word to
    // cover, and the extra prologue is all an unroll adds.
    while (at != full)
    {
        const embed_word matching_lanes =
            EMBED_CALL(lane.has_zero, ScrutLaneCfg,
                       .word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at) ^ broadcast);
        if (matching_lanes != 0u)
        {
            return args->src + at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = matching_lanes);
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }

    if (rest != 0u)
    {
        // Explicit cast holds the match mask at embed_word width, bounded to the bytes in range
        const embed_word matching_lanes =
            (embed_word)(EMBED_CALL(lane.has_zero, ScrutLaneCfg,
                                    .word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at) ^ broadcast) &
                         EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = rest));
        if (matching_lanes != 0u)
        {
            return args->src + at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = matching_lanes);
        }
    }
    return NULL;
}

/**
 * @brief Counts the bytes of args->src equal to args->val, from its start or from its end, within args->bytes.
 *
 * @param[in] args     Region, count and the byte counted [BORROWS].
 * @param[in] from_end 0 to count from the start, 1 to count down from the end.
 * @return             The count of bytes before the first byte, or after the last, that is not args->val. Else
 *                     args->bytes.
 * @note The walk reads the aligned words that hold the region, a word at a time. A mask clears the lanes of the first
 *       and the last word that lie outside the region, and so no step tests a single byte.
 * @note A lane counts where it differs from the broadcast, and memor_diff_lanes gives that mask, as it gives
 *       memor_cmp its own.
 * @warning The first and the last word reach up to MMGR_SWAR_BYTES - 1 bytes before args->src and past its end. The
 *          reads stay inside the aligned words that hold the region's bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t memor_run_from(const MemorScanCtx *args, unsigned int from_end)
{
    // Explicit casts read the address as an integer to reach its low bits. The base is the word that holds src[0]
    const size_t off = (size_t)((uintptr_t)args->src & (uintptr_t)(MMGR_SWAR_BYTES - 1u));
    const uint8_t *const base = args->src - off;
    const size_t end = off + args->bytes;
    // Explicit cast widens the counted byte into the lane it fills before the repeat
    const embed_word broadcast = MMGR_SWAR_ONES * (embed_word)args->val;
    // the first word at the start, the word that holds the last byte from the end
    size_t pos = ((from_end != 0u) && (args->bytes != 0u)) ? ((end - 1u) & ~(size_t)(MMGR_SWAR_BYTES - 1u)) : 0u;
    while ((args->bytes != 0u) && (pos < end))
    {
        // the lanes of the region in this word: from off in the first word, to end in the last
        const size_t top = ((end - pos) < MMGR_SWAR_BYTES) ? (end - pos) : MMGR_SWAR_BYTES;
        const size_t low = (off > pos) ? (off - pos) : 0u;
        const embed_word differing =
            memor_diff_lanes(EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = base + pos) ^ broadcast) &
            EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = top) &
            ~EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = low);
        if ((differing != 0u) && (from_end != 0u))
        {
            return end - (pos + EMBED_CALL(lane.last, ScrutLaneCfg, .mask = differing) + 1u);
        }
        if (differing != 0u)
        {
            return (pos + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = differing)) - off;
        }
        if ((from_end != 0u) && (pos == 0u))
        {
            break;
        }
        // Advance separated from the tests above so the loop body carries no side effect
        pos = (from_end != 0u) ? (pos - MMGR_SWAR_BYTES) : (pos + MMGR_SWAR_BYTES);
    }
    return args->bytes;
}

/**
 * @brief Counts the bytes at the start of args->src equal to args->val, within args->bytes.
 *
 * @param[in] args Region, count and the byte counted [BORROWS].
 * @return         The count, as memor_run_from gives it from the start.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t memor_run(const MemorScanCtx *args)
{
    return memor_run_from(args, 0u);
}

/**
 * @brief Counts the bytes at the end of args->src equal to args->val, within args->bytes.
 *
 * @param[in] args Region, count and the byte counted [BORROWS].
 * @return         The count, as memor_run_from gives it from the end.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t memor_run_last(const MemorScanCtx *args)
{
    return memor_run_from(args, 1u);
}

/**
 * @brief Writes args->val into args->bytes of args->dst.
 *
 * @param[in,out] args Destination, count and the byte to write [BORROWS].
 * @note Builds a word with args->val in every lane, stores whole words, then the odd bytes four, two and one at a
 *       time.
 * @note Advances args->dst as it goes, and so it points past the bytes it wrote when it returns.
 * @warning args->dst must be writable for args->bytes. No write lands past the count. The word
 *          stores cover a whole number of words, and the stores of the odd bytes finish what they leave.
 */
EMBED_HOST_DEVICE EMBED_INLINE void memor_set(MemorSetCtx *args)
{
    // Explicit casts broadcast the byte into every lane. MMGR_SWAR_ONES has a 1 in each lane's low bit
    const embed_word fill = (embed_word)(MMGR_SWAR_ONES * (embed_word)args->val);

    // Explicit cast holds the remainder mask at size_t, as the byte count it works on
    const size_t tail_bytes = args->bytes & (size_t)(sizeof(embed_word) - 1u);
    size_t word_bytes = args->bytes - tail_bytes;

    // A vector a pass while a whole one remains, the byte repeated into every lane once ahead of the
    // walk. The word walks below take the rest
    const embed_lane filled = EMBED_CALL(embed_lane_table.fill_byte, EmbedLaneFillByteCfg, .byte = args->val);

    while (word_bytes >= EMBED_LANE_BYTES)
    {
        EMBED_CALL(embed_lane_table.put, EmbedLanePutCfg, .destination = args->dst, .lane = filled);

        // Advances separated from the store above so the loop body carries no side effect
        args->dst += EMBED_LANE_BYTES;
        word_bytes -= EMBED_LANE_BYTES;
    }
    // Explicit cast reads the address as an integer for the test of its low bits. Where it is off a word boundary,
    // the words go through the store that takes any address, for the reason memor_cpy gives
    const embed_bool level = (embed_bool)((((uintptr_t)args->dst) & (uintptr_t)(sizeof(embed_word) - 1u)) == 0u);

    while (!level && (word_bytes != 0u))
    {
        EMBED_CALL(proxim.put, ProximusCfg, .dst = args->dst, .val = fill);

        // Advances separated from the store above so the loop body carries no side effect
        args->dst += sizeof(embed_word);
        word_bytes -= sizeof(embed_word);
    }
    // Four words an iteration while there are four to take, for the reason memor_cpy gives. The
    // pointer bump, the counter and the branch cost as much as the store at one word a pass.
    while (word_bytes >= (4u * sizeof(embed_word)))
    {
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst, .val = fill);
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + sizeof(embed_word), .val = fill);
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + (2u * sizeof(embed_word)), .val = fill);
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + (3u * sizeof(embed_word)), .val = fill);

        // Advances separated from the stores above so the loop body carries no side effect
        args->dst += 4u * sizeof(embed_word);
        word_bytes -= 4u * sizeof(embed_word);
    }
    while (word_bytes != 0u)
    {
        EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst, .val = fill);
        args->dst += sizeof(embed_word);
        word_bytes -= sizeof(embed_word);
    }
    // The odd bytes through proxim's stores, four, two and one at a time, and not through a loop. clang and msvc
    // replace a loop of byte stores here with a call to memset, and memset in config/mmgr_string_shim.c calls this
    if ((tail_bytes & 4u) != 0u)
    {
        EMBED_CALL(proxim.put32, ProximusCfg, .dst = args->dst, .val = fill);
        args->dst += 4u;
    }
    if ((tail_bytes & 2u) != 0u)
    {
        EMBED_CALL(proxim.put16, ProximusCfg, .dst = args->dst, .val = fill);
        args->dst += 2u;
    }
    if ((tail_bytes & 1u) != 0u)
    {
        *args->dst = args->val;
        args->dst += 1u;
    }
}

/**
 * @brief Arguments for the sort.
 *
 * @note base and scratch are two regions of count elements, size bytes each, that must not overlap.
 */
typedef struct
{
    uint8_t *base;                                     /**< The elements, sorted in place [BORROWS]. */
    uint8_t *scratch;                                  /**< Room for every element, which the merges write [BORROWS]. */
    size_t count;                                      /**< Elements to sort. */
    size_t size;                                       /**< Bytes of one element. */
    int (*order)(const void *left, const void *right); /**< 0 or less where left comes at or before right. */
} MemorSortCtx;

/**
 * @brief Merges the run from left to middle with the run from middle to right, element offsets of from, into the
 *        same offsets of to.
 *
 * @param[in] args   The element size and the order [BORROWS].
 * @param[in] from   The runs [BORROWS].
 * @param[out] to    The merged run [BORROWS].
 * @param[in] left   The first element of the left run.
 * @param[in] middle The first element of the right run, and the end of the left one.
 * @param[in] right  The end of the right run.
 * @note The left element goes first where the order of the two is 0 or less, and the right one otherwise, and so two
 *       equal elements keep the order that they had. theory/linea/Linea/Sort.lean models the merge as List.merge.
 */
EMBED_HOST_DEVICE EMBED_INLINE void memor_sort_merge(const MemorSortCtx *args, const uint8_t *from, uint8_t *to,
                                                     size_t left, size_t middle, size_t right)
{
    size_t taken_left = left;
    size_t taken_right = middle;
    size_t written = left;
    while ((taken_left < middle) && (taken_right < right))
    {
        const uint8_t *const left_element = &from[taken_left * args->size];
        const uint8_t *const right_element = &from[taken_right * args->size];
        const embed_bool left_first = (args->order(left_element, right_element) <= 0) ? EMBED_TRUE : EMBED_FALSE;
        EMBED_CALL(memor_cpy, MemorCpyCtx, .dst = &to[written * args->size],
                   .src = left_first ? left_element : right_element, .bytes = args->size);
        taken_left += left_first ? 1u : 0u;
        taken_right += left_first ? 0u : 1u;
        written += 1u;
    }
    // what is left of either run goes after the merge as it lies, and the other run has nothing left
    EMBED_CALL(memor_cpy, MemorCpyCtx, .dst = &to[written * args->size], .src = &from[taken_left * args->size],
               .bytes = (middle - taken_left) * args->size);
    written += middle - taken_left;
    EMBED_CALL(memor_cpy, MemorCpyCtx, .dst = &to[written * args->size], .src = &from[taken_right * args->size],
               .bytes = (right - taken_right) * args->size);
}

/**
 * @brief Sorts args->count elements of args->size bytes at args->base in the order of args->order.
 *
 * @param[in,out] args The elements, the room, the count, the size and the order [BORROWS].
 * @return             EMBED_TRUE where the elements are in order, and EMBED_FALSE where the size is 0 or a pointer is
 *                     NULL, which leaves the elements as they were. Fewer than two elements are in order already.
 * @note A pass of width w merges the runs of w elements from the low end, two at a time, into runs of 2 w, from one
 *       region into the other. The first pass has width 1, and the passes stop at the first width that is the count
 *       or more. The elements then lie in base, or in scratch and a copy takes them back to base.
 * @note A width that a doubling would carry past the count becomes the count, which ends the passes as the doubling
 *       would, and so no width passes what a size_t holds. Each run end is a count less what lies before it, for the
 *       same reason.
 * @note theory/linea/Linea/Sort.lean proves the passes of this sort keep the elements and leave them in order, where
 *       the order is transitive and total.
 * @warning base and scratch must each hold args->count times args->size bytes, and must not overlap.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool memor_sort(const MemorSortCtx *args)
{
    if (args->count < 2u)
    {
        return EMBED_TRUE;
    }
    if ((args->size == 0u) || (args->order == NULL) || (args->base == NULL) || (args->scratch == NULL))
    {
        return EMBED_FALSE;
    }
    uint8_t *from = args->base;
    uint8_t *to = args->scratch;
    size_t width = 1u;
    while (width < args->count)
    {
        size_t left = 0u;
        while (left < args->count)
        {
            const size_t middle = left + (((args->count - left) < width) ? (args->count - left) : width);
            const size_t right = middle + (((args->count - middle) < width) ? (args->count - middle) : width);
            memor_sort_merge(args, from, to, left, middle, right);
            left = right;
        }
        uint8_t *const swapped = from;
        from = to;
        to = swapped;
        width = (width > (args->count - width)) ? args->count : (width + width);
    }
    if (from != args->base)
    {
        EMBED_CALL(memor_cpy, MemorCpyCtx, .dst = args->base, .src = from, .bytes = args->count * args->size);
    }
    return EMBED_TRUE;
}

/**
 * @brief Binds this module's fixed arguments to EMBED_ENTRY, with the context type per entry.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] CtxType_    Context type this entry's backend takes.
 * @param[in] name_       Name after the mmgr_memor_ and memor_ prefixes, which the two share.
 * @param[in] ...         Initializers for the CtxType_ literal, written through args.
 * @note CtxType_ is a parameter here, unlike locus_carcerum and memoria_anularis, which
 *       each have one. The backends split by what they touch. A copy takes two pointers, a scan takes
 *       two and a value, and a fill takes one and a value. So each has its own argument type.
 */
#define MEMOR_ENTRY(ReturnType_, CtxType_, name_, ...)                                                                 \
    EMBED_ENTRY(mmgr_memor_, memor_, CtxType_, MemoriaCfg, ReturnType_, name_, __VA_ARGS__)

/**
 * @brief Binds the same to EMBED_ENTRY_V, for an entry that returns nothing.
 *
 * @param[in] CtxType_ Context type this entry's backend takes.
 * @param[in] name_    Name after the mmgr_memor_ and memor_ prefixes.
 * @param[in] ...      Initializers for the CtxType_ literal, written through args.
 */
#define MEMOR_ENTRY_V(CtxType_, name_, ...) EMBED_ENTRY_V(mmgr_memor_, memor_, CtxType_, MemoriaCfg, name_, __VA_ARGS__)

/**
 * @brief The public surface, one line per entry point.
 *
 * @note memoria_operor.h describes each at its declaration.
 * @note Every line casts the caller's void pointers to the uint8_t pointers the context declares.
 * @note There is no move_down function. The dispatch table points that member at mmgr_memor_cpy,
 *       because a destination below the source is what the upward copy already handles.
 */
MEMOR_ENTRY_V(MemorCpyCtx, cpy, .dst = (uint8_t *)args->dst, .src = (const uint8_t *)args->src, .bytes = args->bytes)
MEMOR_ENTRY_V(MemorMoveCtx, move_up, .dst = (uint8_t *)args->dst, .src = (const uint8_t *)args->src,
              .bytes = args->bytes)
MEMOR_ENTRY(embed_iword, MemorScanCtx, cmp, .src = (const uint8_t *)args->src, .other = (const uint8_t *)args->other,
            .bytes = args->bytes)
MEMOR_ENTRY(const void *, MemorScanCtx, chr, .src = (const uint8_t *)args->src, .bytes = args->bytes, .val = args->val)
MEMOR_ENTRY(size_t, MemorScanCtx, run, .src = (const uint8_t *)args->src, .bytes = args->bytes, .val = args->val)
MEMOR_ENTRY(size_t, MemorScanCtx, run_last, .src = (const uint8_t *)args->src, .bytes = args->bytes, .val = args->val)
MEMOR_ENTRY_V(MemorSetCtx, set, .dst = (uint8_t *)args->dst, .bytes = args->bytes, .val = args->val)
MEMOR_ENTRY(embed_bool, MemorSortCtx, sort, .base = (uint8_t *)args->dst, .scratch = (uint8_t *)args->scratch,
            .count = args->count, .size = args->bytes, .order = args->order)
