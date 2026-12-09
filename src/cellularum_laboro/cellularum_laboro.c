/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file cellularum_laboro.c
 * @brief Bounded string work over SWAR words: length, compare, search, copy and conversion.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-29
 *
 * @note Strings only. Lengths that arrive off a wire belong to byteio, which is where rd_str and
 *       mpint_fixed live.
 * @note A cap the caller states bounds the CatenaFinitaCfg calls, and so no walk runs past it even
 *       when the bytes carry no terminator. Several settle the last partial word with a whole load
 *       and a mask after, which touches bytes past cap. cellularum_laboro.h gives the extent for each.
 * @note ws and digit read src at at and leave cap alone, and the conversions carry no bound at all.
 */
#include "cellularum_laboro/cellularum_laboro.h"
#include "embed_lane.h"
#include "impensa_ancorae_acus/impensa_ancorae_acus.h"
#include "transformo/transformo.h"
#include "verbum_scrutor/verbum_scrutor.h"

/**
 * @brief Arguments for every cellul backend, grouped by the calls that read them.
 *
 * @note Each backend reads one group, and EMBED_CALL zeroes the members the caller omits.
 */
typedef struct
{
    const char *const src;     /**< Bytes to read [BORROWS]. */
    const size_t cap;          /**< Bytes readable from src, and for copy the bytes writable at dst. */
    const char *const other;   /**< Second operand for compare and search [BORROWS]. */
    const size_t other_cap;    /**< Bytes readable from other. */
    char *const dst;           /**< Destination for copy [BORROWS]. */
    const size_t at;           /**< Offset into src where the call starts. */
    const uint8_t byte;        /**< Byte sought by chr. */
    const embed_bool ci;       /**< Fold case in the compare. */
    const embed_bool end_wins; /**< A terminator in the same lane counts as a match. */

    const embed_word word_left;  /**< First word for step_word. */
    const embed_word word_right; /**< Second word for step_word. */
    const uint8_t byte_left;     /**< First byte for step_byte. */
    const uint8_t byte_right;    /**< Second byte for step_byte. */

    const size_t needle_len;    /**< Needle length, read by find_core and pick_rows. */
    size_t *const rows;         /**< Needle offsets chosen by pick_rows [BORROWS]. */
    const size_t needle_offset; /**< Needle offset read by ancorae_fold. */

    const char **const end; /**< Set by the to_ calls past the number, or back to src when they read none [BORROWS]. */
    const char **const cur; /**< Cursor advanced by expo [BORROWS]. */
    embed_iword *const exp; /**< Set by expo to the signed exponent [BORROWS]. */

    const unsigned int base; /**< Base of to_ulong_in, or 0 for the base the number's prefix names. */
} CellulCtx;

/**
 * @brief The verdict of one word pair from the lanes in which the pair differs.
 *
 * @param[in] args Word word_left, with end_wins [BORROWS].
 * @param[in] diff Each lane in which the pair differs nonzero, and each lane in which it agrees zero.
 * @return         MMGR_SWAR_GO when the words agree and carry no terminator, MMGR_SWAR_YES or
 *                 MMGR_SWAR_NO otherwise.
 * @note MMGR_SWAR_YES when the terminator lane precedes the first lane that differs, or ties it when end_wins.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword cellul_step_verdict(const CellulCtx *args, embed_word diff)
{
    const embed_word term = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = args->word_left);

    if ((diff | term) == 0)
    {
        return MMGR_SWAR_GO;
    }

    size_t diff_lane = MMGR_SWAR_BYTES;
    if (diff != 0)
    {
        diff_lane =
            EMBED_CALL(lane.first, ScrutLaneCfg,
                       .mask = MMGR_VERBUM_SCRUTOR_HIGH & ~EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = diff));
    }
    size_t end_lane = MMGR_SWAR_BYTES;
    if (term != 0)
    {
        end_lane = EMBED_CALL(lane.first, ScrutLaneCfg, .mask = term);
    }
    if (args->end_wins)
    {
        return (end_lane <= diff_lane) ? MMGR_SWAR_YES : MMGR_SWAR_NO;
    }
    return (end_lane < diff_lane) ? MMGR_SWAR_YES : MMGR_SWAR_NO;
}

/**
 * @brief Compares one word pair case sensitively and reports whether the walk continues.
 *
 * @param[in] args Words word_left and word_right, with end_wins [BORROWS].
 * @return         The verdict of cellul_step_verdict on the XOR of the two words.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword cellul_step_word_cs(const CellulCtx *args)
{
    return cellul_step_verdict(args, args->word_left ^ args->word_right);
}

/**
 * @brief Compares one word pair with case folded and reports whether the walk continues.
 *
 * @param[in] args Words word_left and word_right, with end_wins [BORROWS].
 * @return         The verdict of cellul_step_verdict on the difference that lane.xor_ takes with ci set.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword cellul_step_word_ci(const CellulCtx *args)
{
    return cellul_step_verdict(
        args, EMBED_CALL(lane.xor_, ScrutLaneCfg, .word = args->word_left, .val = args->word_right, .ci = EMBED_TRUE));
}

/**
 * @brief Compares one byte pair case sensitively and reports whether the walk continues.
 *
 * @param[in] args Bytes byte_left and byte_right, with end_wins [BORROWS].
 * @return         MMGR_SWAR_GO when the bytes match and byte_left is not the terminator,
 *                 MMGR_SWAR_YES or MMGR_SWAR_NO otherwise.
 * @note A byte_left that terminates gives MMGR_SWAR_YES when byte_right also terminates, or when
 *       end_wins holds.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword cellul_step_byte_cs(const CellulCtx *args)
{
    if (args->byte_left == 0)
    {
        if (args->byte_left == args->byte_right)
        {
            return MMGR_SWAR_YES;
        }
        return args->end_wins ? MMGR_SWAR_YES : MMGR_SWAR_NO;
    }
    if (args->byte_left != args->byte_right)
    {
        return MMGR_SWAR_NO;
    }
    return MMGR_SWAR_GO;
}

/**
 * @brief Compares one byte pair with case folded and reports whether the walk continues.
 *
 * @param[in] args Bytes byte_left and byte_right, with end_wins [BORROWS].
 * @return         MMGR_SWAR_GO when the bytes match and byte_left is not the terminator,
 *                 MMGR_SWAR_YES or MMGR_SWAR_NO otherwise.
 * @note Takes the difference through lane.xor_ with ci set, and so the test sees only the folded result.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword cellul_step_byte_ci(const CellulCtx *args)
{
    // Explicit casts widen the two bytes to embed_word, and so the lane compare sees one occupied lane each
    const embed_word diff = EMBED_CALL(lane.xor_, ScrutLaneCfg, .word = (embed_word)args->byte_left,
                                       .val = (embed_word)args->byte_right, .ci = EMBED_TRUE);

    if (args->byte_left == 0)
    {
        if (diff == 0)
        {
            return MMGR_SWAR_YES;
        }
        return args->end_wins ? MMGR_SWAR_YES : MMGR_SWAR_NO;
    }
    if (diff != 0)
    {
        return MMGR_SWAR_NO;
    }
    return MMGR_SWAR_GO;
}

/**
 * @brief Returns whether ch is one of the six whitespace characters.
 *
 * @param[in] ch Character to test.
 * @return       EMBED_TRUE for space, tab, newline, carriage return, form feed or vertical tab.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_is_ws(char ch)
{
    // Explicit cast reads the byte unsigned before the subtraction. Anything below tab wraps high
    // and fails the range instead of a pass as a negative
    const unsigned code = (unsigned)(unsigned char)ch;

    // Tab, newline, vertical tab, form feed and carriage return are 9 through 13 with nothing else
    // between them. So one unsigned range takes all five and space is the only test left. Six
    // comparisons with short circuits would run and fail every one on a byte that is not whitespace,
    // which is the majority of them. One range is about twice as fast on an ESP32-S3 over a buffer with none
    // Explicit cast narrows the range test into the embed_bool container
    return (embed_bool)(((code - 9u) <= 4u) || (code == 32u));
}

/**
 * @brief Returns whether ch lies between '0' and '9'.
 *
 * @param[in] ch Character to test.
 * @return       EMBED_TRUE for the ten decimal digits.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_is_digit(char ch)
{
    return (ch >= '0') && (ch <= '9');
}

/**
 * @brief Bytes between start and the first word boundary at or after it, capped at cap.
 *
 * @param[in] start Address a walk is about to start from [BORROWS].
 * @param[in] cap   Bytes readable at start, which the answer never exceeds.
 * @return          Bytes to step one at a time before the walk can read whole aligned words.
 * @note Normally zero. This library serves memory that arrives aligned, and an aligned address is
 *       already on a boundary. The walk computes the count and does not assume it, because the
 *       entries also run on interior pointers. The call find verifies a candidate at hay + k, which
 *       is any address.
 * @note The aligned load is one instruction on every target. The unaligned one is ten on Xtensa and
 *       eleven on RISC-V. Neither has the instruction, and the compiler assembles the word out of
 *       byte loads and shifts, in the middle of the walk.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_head_bytes(const char *start, size_t cap)
{
    // Explicit casts read the address and the mask as one integer type so a test can reach the low
    // bits. They narrow the result into the size_t that counts the offsets. No read goes
    // through the integer and no conversion back
    const size_t off = (size_t)((uintptr_t)start & (uintptr_t)(MMGR_SWAR_BYTES - 1u));
    const size_t need = (off == 0u) ? 0u : (MMGR_SWAR_BYTES - off);

    return (need > cap) ? cap : need;
}

/**
 * @brief Returns the offset of the first zero byte in src, or cap when there is none.
 *
 * @param[in] args Bytes src and the readable extent cap [BORROWS].
 * @return         Bytes before the terminator, at max cap.
 * @note Scans whole words with no mask at all, then masks the one short word at the end. The bound
 *       is before the loop, and so the lanes past cap can only ever fall in that last word. A
 *       mask.tail per word would cost six instructions an iteration to change nothing.
 * @warning src must be readable for cap bytes. The load of that last short word is whole with a mask
 *          after, and the read reaches up to MMGR_SWAR_BYTES - 1 bytes past cap.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_len(const CellulCtx *args)
{
    // Bytes between src and the first word boundary at or after it. Normally none: this library
    // serves memory that arrives aligned. The walk counts them and does not assume them, because an
    // entry also runs on an interior pointer: find verifies a candidate at hay + k. The body below
    // reads through the aligned load, which is one instruction where the unaligned one is ten.
    const size_t lead = cellul_head_bytes(args->src, args->cap);
    const size_t full = lead + (((args->cap - lead) / MMGR_SWAR_BYTES) * MMGR_SWAR_BYTES);
    const size_t rest = args->cap - full;
    size_t at = 0u;

    while (at != lead)
    {
        if (args->src[at] == '\0')
        {
            return at;
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += 1u;
    }

    // A word a pass up to the first aligned vector, as the word walk below steps. Then an aligned
    // vector a pass while a whole one remains within cap, with the lanes that hold zero read off the
    // vector comparison. The word walks below take the rest
    while ((at != full) && ((((uintptr_t)args->src + at) & (EMBED_LANE_BYTES - 1u)) != 0u))
    {
        const embed_word zero_lanes = EMBED_CALL(
            lane.has_zero, ScrutLaneCfg, .word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at));
        if (zero_lanes != 0u)
        {
            return at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = zero_lanes);
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }
    while ((full - at) >= EMBED_LANE_BYTES)
    {
        // Explicit cast reads the text as the bytes the vector loads
        const embed_lane_mask zero_lanes =
            EMBED_CALL(embed_lane_table.bytes_zero, EmbedLaneBytesZeroCfg,
                       .lane = EMBED_CALL(embed_lane_table.load_aligned, EmbedLaneLoadAlignedCfg,
                                          .at = (const uint8_t *)args->src + at));

        if (zero_lanes != 0u)
        {
            return at + EMBED_CALL(embed_lane_table.mask_first, EmbedLaneMaskFirstCfg, .mask = zero_lanes);
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += EMBED_LANE_BYTES;
    }
    // Two words a pass while two remain. The load and the arithmetic that reads it are a dependent
    // pair, and neither part issues them back to back with no stall. Two at a time lets the second
    // load be in flight while the first word gets its test. The single-word loop below finishes the
    // odd word.
    while ((full - at) >= (2u * MMGR_SWAR_BYTES))
    {
        const embed_word first_word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at);
        const embed_word second_word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at + MMGR_SWAR_BYTES);
        const embed_word first_zero_lanes = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = first_word);
        const embed_word second_zero_lanes = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = second_word);

        if (first_zero_lanes != 0u)
        {
            return at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = first_zero_lanes);
        }
        if (second_zero_lanes != 0u)
        {
            return at + MMGR_SWAR_BYTES + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = second_zero_lanes);
        }
        // Advance separated from the tests above so the loop body carries no side effect
        at += 2u * MMGR_SWAR_BYTES;
    }

    while (at != full)
    {
        const embed_word zero_lanes = EMBED_CALL(
            lane.has_zero, ScrutLaneCfg, .word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at));
        if (zero_lanes != 0u)
        {
            return at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = zero_lanes);
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }

    if (rest != 0u)
    {
        const embed_word zero_lanes = EMBED_CALL(lane.has_zero, ScrutLaneCfg,
                                                 .word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at)) &
                                      EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = rest);
        if (zero_lanes != 0u)
        {
            return at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = zero_lanes);
        }
    }
    return args->cap;
}

/**
 * @brief Settles one word that carried a match, a terminator, or both.
 *
 * @param[in] at  Address the word came from [BORROWS].
 * @param[in] end Lanes with a terminator.
 * @param[in] hit Lanes with the sought byte.
 * @return        Address of the match, or NULL when no match precedes the terminator [BORROWS].
 * @note mask.before drops lanes at or past the terminator. A match that begins after the run ends
 *       does not report. Of an empty terminator mask it retains every lane.
 * @note Takes the address and not a CellulCtx. The walk reaches it on an interior pointer, and
 *       the point of it is that the loop body does not carry this arithmetic.
 * @note Plain static and not EMBED_INLINE. It runs once per call - the walk reaches it on the word that
 *       ended the scan and not before. A call costs nothing measurable, while a forced inline
 *       puts mask.before and lane.first in the loop body and costs 6% at 2048 bytes.
 */
EMBED_HOST_DEVICE static const char *cellul_chr_settle(const char *at, embed_word end, embed_word hit)
{
    const embed_word live = hit & EMBED_CALL(mask.before, ScrutMaskCfg, .mask = end);

    return (live != 0u) ? (at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = live)) : NULL;
}

/**
 * @brief Finds the first occurrence of byte in src, and stops at the terminator.
 *
 * @param[in] args Bytes src, the extent cap and the byte sought [BORROWS].
 * @return         Address of the match, or NULL when none precedes the terminator [BORROWS].
 * @note A byte of 0 returns src plus cellul_len: the terminator's own address, or src plus cap when
 *       no terminator is in range.
 * @note mask.before drops lanes at or past the terminator. A later match does not report. The mask
 *       applies once, on the word that carried a hit or a terminator. Until one of those turns up
 *       there is nothing for it to drop, and mask.before of an empty terminator mask is every lane.
 * @note Whole words carry no extent mask. cap can only cut the last word short, and that word gets
 *       one walk below the loop.
 * @warning src must be readable for cap bytes. The load of that last short word is whole with a mask
 *          after, and the read reaches up to MMGR_SWAR_BYTES - 1 bytes past cap.
 */
EMBED_HOST_DEVICE EMBED_INLINE const char *cellul_chr(const CellulCtx *args)
{
    if (args->byte == 0u)
    {
        return args->src + cellul_len(args);
    }

    // Bytes to the first word boundary, and the walk below reads through the aligned load. See
    // cellul_head_bytes: normally none, and never more than a word.
    const size_t lead = cellul_head_bytes(args->src, args->cap);
    const size_t full = lead + (((args->cap - lead) / MMGR_SWAR_BYTES) * MMGR_SWAR_BYTES);
    const size_t rest = args->cap - full;
    // The sought byte repeated into every lane, once, ahead of the walk. The entry lane.eq answers the
    // same question but rebuilds the broadcast from a byte on every call. It is large enough that the
    // inliner drops it back out of line as this function grows, which costs more than twice the time.
    // Explicit cast widens the byte to embed_word so the multiply fills every lane
    const embed_word bcast = MMGR_SWAR_ONES * (embed_word)args->byte;
    size_t at = 0u;

    while (at != lead)
    {
        // Explicit cast reads the byte as unsigned, as CellulCtx::byte does
        const uint8_t here = (uint8_t)args->src[at];

        if (here == 0u)
        {
            return NULL;
        }
        if (here == args->byte)
        {
            return args->src + at;
        }
        // Advance separated from the tests above so the loop body carries no side effect
        at += 1u;
    }

    // A vector a pass while a whole one remains within cap, the sought byte repeated into every lane
    // once ahead of the walk. A vector with a terminator or a match settles the walk. A match counts
    // only before the terminator, as cellul_chr_settle settles a word
    const embed_lane sought = EMBED_CALL(embed_lane_table.fill_byte, EmbedLaneFillByteCfg, .byte = args->byte);

    // A word a pass up to the first aligned vector, as the word walk below steps
    while ((at != full) && ((((uintptr_t)args->src + at) & (EMBED_LANE_BYTES - 1u)) != 0u))
    {
        const embed_word loaded = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at);
        const embed_word end = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded);
        const embed_word hit = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded ^ bcast);

        if ((end | hit) != 0u)
        {
            return cellul_chr_settle(args->src + at, end, hit);
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }
    while ((full - at) >= EMBED_LANE_BYTES)
    {
        // Explicit cast reads the text as the bytes the vector loads
        const embed_lane loaded =
            EMBED_CALL(embed_lane_table.load_aligned, EmbedLaneLoadAlignedCfg, .at = (const uint8_t *)args->src + at);
        const embed_lane_mask end = EMBED_CALL(embed_lane_table.bytes_zero, EmbedLaneBytesZeroCfg, .lane = loaded);
        const embed_lane_mask hit =
            EMBED_CALL(embed_lane_table.bytes_equal, EmbedLaneBytesEqualCfg, .one = loaded, .other = sought);

        if ((end | hit) != 0u)
        {
            const embed_lane_mask live =
                hit & EMBED_CALL(embed_lane_table.mask_before, EmbedLaneMaskBeforeCfg, .mask = end);

            return (live != 0u)
                       ? (args->src + at + EMBED_CALL(embed_lane_table.mask_first, EmbedLaneMaskFirstCfg, .mask = live))
                       : NULL;
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += EMBED_LANE_BYTES;
    }
    // One word a pass, deliberately. The two-word form cellul_len takes loses here: 8261 cycles to 8277
    // at 2048 bytes, and 98 to 114 at eight. len has one has_zero in its body and stalls on the
    // load. This has two, which is already enough work to cover the load. A second word buys nothing
    // and the extra prologue costs.
    while (at != full)
    {
        const embed_word loaded = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at);
        const embed_word end = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded);
        const embed_word hit = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded ^ bcast);

        if ((end | hit) != 0u)
        {
            return cellul_chr_settle(args->src + at, end, hit);
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }

    if (rest != 0u)
    {
        const embed_word retain = EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = rest);
        const embed_word loaded = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at);
        const embed_word end = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded) & retain;
        const embed_word hit = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded ^ bcast) & retain &
                               EMBED_CALL(mask.before, ScrutMaskCfg, .mask = end);

        if (hit != 0u)
        {
            return args->src + at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = hit);
        }
    }
    return NULL;
}

/**
 * @brief Turns a lane-wise difference word into the mask of lanes that differ.
 *
 * @param[in] diff Difference word, zero in every lane where the two sides agreed.
 * @return         One high bit per lane that differs.
 * @note Takes the word and not a CellulCtx. It is an expression the four compare walks share,
 *       not an entry anything dispatches to.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_word cellul_diff_lanes(embed_word diff)
{
    return MMGR_VERBUM_SCRUTOR_HIGH & ~EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = diff);
}

/**
 * @brief Returns the offset of the first byte where src and other differ, case sensitively.
 *
 * @param[in] args Bytes src and other, with the extent cap [BORROWS].
 * @return         Offset of the first difference, or cap when the two agree throughout.
 * @note Compares whole words with nothing but an inequality test, and resolves which lane differs
 *       once, after the loop finds the word that does. Which lane it is cannot matter until a
 *       word differs, and no word differs on all but one iteration of a scan.
 * @warning A terminator does not end the scan. cap is the only bound. Both src and other must be
 *          readable for cap bytes. The load of the last short word is whole with a mask after, and
 *          the read reaches up to MMGR_SWAR_BYTES - 1 bytes past cap in each.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_diff_cs(const CellulCtx *args)
{
    const size_t full = (args->cap / MMGR_SWAR_BYTES) * MMGR_SWAR_BYTES;
    const size_t rest = args->cap - full;
    size_t at = 0u;

    // Explicit casts read both addresses as integers so one mask answers for both. When the two
    // arrived on a boundary the run goes through the aligned load, which is one instruction where
    // the unaligned one is a sequence. The test sits outside the body. As a choice inside the loop
    // the compiler retains the branch per word, and the run costs what the unaligned one costs. This
    // shape takes memor_cmp from 6.27 cycles a byte to 2.02 on an ESP32-C6
    // Explicit cast narrows the boundary test into the embed_bool container
    const embed_bool level =
        (embed_bool)(((((uintptr_t)args->src) | ((uintptr_t)args->other)) & (uintptr_t)(MMGR_SWAR_BYTES - 1u)) == 0u);

    if (level)
    {
        while (at != full)
        {
            const embed_word src_word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at);
            const embed_word other_word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->other + at);
            if (src_word != other_word)
            {
                return at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = cellul_diff_lanes(src_word ^ other_word));
            }
            // Advance separated from the test above so the loop body carries no side effect
            at += MMGR_SWAR_BYTES;
        }
    }

    while (at != full)
    {
        const embed_word src_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at);
        const embed_word other_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at);
        if (src_word != other_word)
        {
            return at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = cellul_diff_lanes(src_word ^ other_word));
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }

    if (rest != 0u)
    {
        const embed_word diff = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at) ^
                                EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at);
        const embed_word lanes = cellul_diff_lanes(diff) & EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = rest);
        if (lanes != 0u)
        {
            return at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = lanes);
        }
    }
    return args->cap;
}

/**
 * @brief Returns the offset of the first byte where src and other differ, with case folded.
 *
 * @param[in] args Bytes src and other, with the extent cap [BORROWS].
 * @return         Offset of the first difference, or cap when the two agree throughout.
 * @note Takes the difference through lane.xor_ with ci set. The fold has to happen before the test.
 *       The walk tests the folded word against zero and not the two words against each other,
 *       and resolves the lane once on the way out.
 * @note Carries no aligned run. Where cellul_diff_cs lifts a boundary test out and walks matched
 *       addresses through the aligned load, every word here goes through the unaligned one.
 * @warning A terminator does not end the scan. cap is the only bound. Both src and other must be
 *          readable for cap bytes. The load of the last short word is whole with a mask after, and
 *          the read reaches up to MMGR_SWAR_BYTES - 1 bytes past cap in each.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_diff_ci(const CellulCtx *args)
{
    const size_t full = (args->cap / MMGR_SWAR_BYTES) * MMGR_SWAR_BYTES;
    const size_t rest = args->cap - full;
    size_t at = 0u;

    while (at != full)
    {
        const embed_word diff =
            EMBED_CALL(lane.xor_, ScrutLaneCfg, .word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at),
                       .val = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at), .ci = EMBED_TRUE);
        if (diff != 0u)
        {
            return at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = cellul_diff_lanes(diff));
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }

    if (rest != 0u)
    {
        const embed_word diff =
            EMBED_CALL(lane.xor_, ScrutLaneCfg, .word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at),
                       .val = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at), .ci = EMBED_TRUE);
        const embed_word lanes = cellul_diff_lanes(diff) & EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = rest);
        if (lanes != 0u)
        {
            return at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = lanes);
        }
    }
    return args->cap;
}

/**
 * @brief Settles which came first, the terminator or the difference, from the lanes of each.
 *
 * @param[in] term     Lanes with a terminator, which may be none.
 * @param[in] diff     Lanes that differ, which may be none.
 * @param[in] end_wins Whether a terminator in the same lane as the difference counts as a match.
 * @return             Whether the two agree up to where they end, that point included.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_agree_lanes(embed_word term, embed_word diff, embed_bool end_wins)
{
    const size_t end_lane = (term != 0u) ? EMBED_CALL(lane.first, ScrutLaneCfg, .mask = term) : MMGR_SWAR_BYTES;
    const size_t diff_lane = (diff != 0u) ? EMBED_CALL(lane.first, ScrutLaneCfg, .mask = diff) : MMGR_SWAR_BYTES;

    // Explicit cast narrows the lane comparison into the embed_bool container
    return (embed_bool)(end_wins ? (end_lane <= diff_lane) : (end_lane < diff_lane));
}

/**
 * @brief Settles a pair of words that differ: which came first, the terminator or the difference.
 *
 * @param[in] word_left  Word from the first string.
 * @param[in] word_right Word from the second, which differs from word_left.
 * @param[in] end_wins   Whether a terminator in the same lane as the difference counts as a match.
 * @return               Whether the two agree up to where they end, that point included.
 * @note Retained out of the walk deliberately. Left inline, the loop carries it whether or not it runs, and
 *       the walk measures 4.56 cycles a byte with it there against 2.52 without. The hot path is
 *       two loads, a compare and a terminator test, and it stays that only while this is elsewhere.
 */
EMBED_HOST_DEVICE static embed_bool cellul_agree_at(embed_word word_left, embed_word word_right, embed_bool end_wins)
{
    return cellul_agree_lanes(EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = word_left),
                              cellul_diff_lanes(word_left ^ word_right), end_wins);
}

/**
 * @brief Reports whether src reaches its terminator with no difference from other, case sensitively.
 *
 * @param[in] args Bytes src and other, the extent cap, and end_wins [BORROWS].
 * @return         EMBED_TRUE when src's terminator precedes the first byte that differs.
 * @note end_wins makes a terminator in the same lane as the difference count as agreement.
 * @note A walk that reaches cap with neither a terminator nor a difference returns end_wins.
 * @warning Both src and other must be readable for cap bytes. The load of the last short word is whole
 *          with a mask after, and the read reaches up to MMGR_SWAR_BYTES - 1 bytes past cap in each.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_agree_cs(const CellulCtx *args)
{
    const size_t full = (args->cap / MMGR_SWAR_BYTES) * MMGR_SWAR_BYTES;
    const size_t rest = args->cap - full;
    size_t at = 0u;

    // Explicit casts read both addresses as integers so one mask answers for both. The aligned run
    // sits in its own loop and is not a choice inside the body. As a choice per word the compiler
    // retains the branch, and the run costs what the unaligned one costs. The same shape takes
    // memor_cmp from 6.27 cycles a byte to 2.02 on an ESP32-C6
    // Explicit cast narrows the boundary test into the embed_bool container
    const embed_bool level =
        (embed_bool)(((((uintptr_t)args->src) | ((uintptr_t)args->other)) & (uintptr_t)(MMGR_SWAR_BYTES - 1u)) == 0u);

    // level is before the loop. A false one skips this run whole and leaves every word to
    // the unaligned loop below
    while (level && (at != full))
    {
        const embed_word src_word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at);
        const embed_word other_word = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->other + at);

        // The difference test comes first and the terminator test only runs when the two words
        // agree. Both still run on a word that agrees, which is every word of a pair that matches. So
        // this is no short circuit. The terminator test is four operations on a dependency chain, and
        // off the front it lets the compare issue against it. That takes 4.32 cycles a byte to 2.52
        // on an ESP32-S3 over two thousand bytes, which is 1.68x
        if (src_word != other_word)
        {
            return cellul_agree_at(src_word, other_word, args->end_wins);
        }
        if (EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = src_word) != 0u)
        {
            // The two words agree. A terminator in one is a terminator in both and they end
            // together whatever end_wins says about a tie
            return EMBED_TRUE;
        }
        // Advance separated from the tests above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }

    while (at != full)
    {
        const embed_word src_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at);
        const embed_word other_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at);
        const embed_word term = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = src_word);

        if ((term != 0u) || (src_word != other_word))
        {
            return cellul_agree_lanes(term, cellul_diff_lanes(src_word ^ other_word), args->end_wins);
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }

    if (rest != 0u)
    {
        const embed_word retain = EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = rest);
        const embed_word src_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at);
        const embed_word other_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at);
        const embed_word term = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = src_word) & retain;
        const embed_word diff = cellul_diff_lanes(src_word ^ other_word) & retain;

        if ((diff | term) != 0u)
        {
            return cellul_agree_lanes(term, diff, args->end_wins);
        }
    }
    return args->end_wins;
}

/**
 * @brief Reports whether src reaches its terminator with no difference from other, case folded.
 *
 * @param[in] args Bytes src and other, the extent cap, and end_wins [BORROWS].
 * @return         EMBED_TRUE when src's terminator precedes the first byte that differs.
 * @note Folds the two words through lane.xor_ with ci set and tests the folded result. A
 *       terminator and a difference settle together on the word that carried either.
 * @note Carries no aligned run. Where cellul_agree_cs lifts a boundary test out and walks matched
 *       addresses through the aligned load and cellul_agree_at, every word here takes the unaligned
 *       load. Each resolves in place.
 * @note A walk that reaches cap with neither a terminator nor a difference returns end_wins.
 * @warning Both src and other must be readable for cap bytes. The load of the last short word is whole
 *          with a mask after, and the read reaches up to MMGR_SWAR_BYTES - 1 bytes past cap in each.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_agree_ci(const CellulCtx *args)
{
    const size_t full = (args->cap / MMGR_SWAR_BYTES) * MMGR_SWAR_BYTES;
    const size_t rest = args->cap - full;
    size_t at = 0u;

    while (at != full)
    {
        const embed_word src_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at);
        const embed_word other_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at);
        const embed_word term = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = src_word);
        const embed_word fold =
            EMBED_CALL(lane.xor_, ScrutLaneCfg, .word = src_word, .val = other_word, .ci = EMBED_TRUE);

        if ((term | fold) != 0u)
        {
            return cellul_agree_lanes(term, cellul_diff_lanes(fold), args->end_wins);
        }
        // Advance separated from the test above so the loop body carries no side effect
        at += MMGR_SWAR_BYTES;
    }

    if (rest != 0u)
    {
        const embed_word retain = EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = rest);
        const embed_word src_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->src + at);
        const embed_word other_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = args->other + at);
        const embed_word term = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = src_word) & retain;
        const embed_word fold =
            EMBED_CALL(lane.xor_, ScrutLaneCfg, .word = src_word, .val = other_word, .ci = EMBED_TRUE);
        const embed_word diff = cellul_diff_lanes(fold) & retain;

        if ((diff | term) != 0u)
        {
            return cellul_agree_lanes(term, diff, args->end_wins);
        }
    }
    return args->end_wins;
}

/**
 * @brief Reads other[needle_offset] and folds it to lower case when ci holds.
 *
 * @param[in] args Needle bytes other, the offset needle_offset, and ci [BORROWS].
 * @return         The byte, with 'A' to 'Z' mapped to 'a' to 'z' when ci holds.
 * @warning other must be readable at needle_offset. Nothing here bounds the index, and so the caller states it.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint8_t cellul_ancorae_fold(const CellulCtx *args)
{
    // Explicit cast reads the needle byte as unsigned, and so the range tests below do not depend on char's signedness
    const uint8_t needle_byte = (uint8_t)args->other[args->needle_offset];

    if (args->ci && (needle_byte >= (uint8_t)'A') && (needle_byte <= (uint8_t)'Z'))
    {
        // Explicit cast retains the result in uint8_t. Bit 5 separates the two cases
        return (uint8_t)(needle_byte | 0x20u);
    }
    return needle_byte;
}

/**
 * @brief Returns the lanes of the word read from at that match the byte that fills broadcast.
 *
 * @param[in] at        Haystack address the candidate word comes from [BORROWS].
 * @param[in] broadcast The sought byte, repeated in every lane.
 * @param[in] ci        Fold case in the compare.
 * @return              One high bit per lane that matched.
 * @note Takes its arguments directly and not a CellulCtx. The entry lane.eq answers the same
 *       question, but it rebuilds the broadcast from a byte on every call. The sieve's byte is
 *       for the whole walk, and a broadcast passed in needs one build.
 * @warning at must be readable for MMGR_SWAR_BYTES bytes. The load takes a whole word however few
 *          the caller wants, and so the caller places at where that many remain.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_word cellul_sieve_hit(const char *at, embed_word broadcast, embed_bool ci)
{
    const embed_word loaded = EMBED_CALL(verbum.load, ScrutWordCfg, .at = at);
    const embed_word diff = ci ? EMBED_CALL(lane.xor_, ScrutLaneCfg, .word = loaded, .val = broadcast, .ci = EMBED_TRUE)
                               : (loaded ^ broadcast);

    return EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = diff);
}

/**
 * @brief Chooses the needle offsets whose bytes cost least, for the search sieve.
 *
 * @param[in,out] args Needle other, its needle_len, ci, and the rows array to fill [BORROWS].
 * @return             Number of offsets written to args->rows, at max MMGR_SIEVE_ROWS.
 * @note Only the first MMGR_SWAR_BYTES of the needle are candidates, since the test takes one word at a time.
 * @note Cost comes from ancorae.impensa, and so rarer bytes win.
 * @warning other must be readable for needle_len bytes, of which the read takes at max MMGR_SWAR_BYTES,
 *          and rows must hold MMGR_SIEVE_ROWS entries. Nothing here checks either.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_pick_rows(const CellulCtx *args)
{
    const size_t limit = (args->needle_len > MMGR_SWAR_BYTES) ? MMGR_SWAR_BYTES : args->needle_len;
    const size_t want = (limit > MMGR_SIEVE_ROWS) ? MMGR_SIEVE_ROWS : limit;

    for (size_t row = 0; row < want; ++row)
    {
        size_t best = 0;
        // 255 is the largest cost a uint8_t holds. So it acts as the no-row-chosen sentinel and any
        // real cost from ancorae.impensa compares below it
        uint8_t best_cost = 255;

        for (size_t offset = 0; offset < limit; ++offset)
        {
            const uint8_t cost = EMBED_CALL(ancorae.impensa, AncoraeCfg,
                                            .byte = EMBED_CALL(cellul_ancorae_fold, CellulCtx, .other = args->other,
                                                               .ci = args->ci, .needle_offset = offset));

#if MMGR_SIEVE_ROWS > 1u
            size_t taken = 0;

            // Only rows 0 through row - 1 hold a choice so far, and so the scan for an offset already
            // taken stops at row
            for (size_t prior = 0; prior < row; ++prior)
            {
                taken |= (args->rows[prior] == offset) ? 1u : 0u;
            }
            // Explicit cast narrows the comparison into the embed_bool container
            const embed_bool better = (embed_bool)((taken == 0u) && (cost < best_cost));
#else
            // One row holds no choice before it, and so no offset is taken. Explicit cast narrows the comparison
            // into the embed_bool container
            const embed_bool better = (embed_bool)(cost < best_cost);
#endif
            if (better)
            {
                best_cost = cost;
                best = offset;
            }
        }
        args->rows[row] = best;
    }
    return want;
}

/**
 * @brief The word one byte along, taken from the current word and the byte past it and not reloaded.
 *
 * @param[in] current The word at some offset.
 * @param[in] next    The byte at that offset plus MMGR_SWAR_BYTES.
 * @return            The word a load at that offset plus one would return.
 * @note A word load at an odd address goes through mmgr_proxim_word_t, which carries EMBED_ALIGN(1).
 *       Neither Xtensa nor RISC-V has an unaligned word load, so the compiler assembles one out of
 *       MMGR_SWAR_BYTES byte loads and shifts. The derivation costs one byte load, one shift and an or.
 * @note Branches on EMBED_BIG_ENDIAN because this is lane order and not wire order: which end of the
 *       word byte zero sits at. verbum_scrutor decides the same question the same way. The endian
 *       module answers a different one, the order of the bytes of a value on the wire, and does not apply.
 */
#if !EMBED_FAST_UNALIGNED_LOAD
EMBED_HOST_DEVICE EMBED_INLINE embed_word cellul_word_next(embed_word current, uint8_t next)
{
#if EMBED_BIG_ENDIAN
    // Explicit casts hold the shifted word and the byte that enters the low lane at embed_word width
    return (embed_word)((current << 8u) | (embed_word)next);
#else
    // Explicit casts hold the shifted word and the byte that enters the high lane at embed_word width
    return (embed_word)((current >> 8u) | ((embed_word)next << (EMBED_WORD_BITS - 8u)));
#endif
}
#endif

/**
 * @brief Reports whether a needle of one or two bytes starts at an address.
 *
 * @param[in] at     Haystack address, whose byte is not the terminator [BORROWS].
 * @param[in] needle Needle, of length nlen [BORROWS].
 * @param[in] nlen   Needle length, 1 or 2.
 * @return           Whether the first byte matches, and for a two-byte needle so does the one after it.
 * @note The nlen test is for the whole call and is there only to skip the second compare.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_short_hit(const char *at, const char *needle, size_t nlen)
{
    // Explicit casts read every byte as unsigned, and neither test depends on char's signedness, and the
    // result narrows into the embed_bool container
    return (embed_bool)(((uint8_t)at[0] == (uint8_t)needle[0]) &&
                        ((nlen == 1u) || ((uint8_t)at[1] == (uint8_t)needle[1])));
}

/**
 * @brief Finds a needle of one or two bytes, case sensitively.
 *
 * @param[in] hay      Haystack [BORROWS].
 * @param[in] needle   Needle, of length nlen [BORROWS].
 * @param[in] nlen     Needle length, 1 or 2.
 * @param[in] read_cap Bytes readable at hay.
 * @param[in] starts   Start positions to consider, one past the last.
 * @return             Address of the match, or NULL when none precedes the terminator [BORROWS].
 * @note One broadcast per needle byte settles every start in a word at once. A lane matches when its
 *       byte equals the first and the byte after it equals the second. There is no anchor to choose
 *       and nothing to verify afterwards, the entirety of what the sieve does.
 * @note Self-contained and not folded into the sieve walk, tail and all. The two walks answer to
 *       different bounds: this one reads nlen - 1 bytes past its word, the sieve reads a whole
 *       verify span. A shared structure costs more than it saves.
 * @warning mask.before drops lanes at or past the terminator. A match that begins after the run
 *          ends does not report.
 */
EMBED_HOST_DEVICE EMBED_INLINE const char *cellul_find_short(const char *hay, const char *needle, size_t nlen,
                                                             size_t read_cap, size_t starts)
{
    // Explicit casts read the needle bytes as unsigned before the repeat into every lane
    const embed_word bcast_first = MMGR_SWAR_ONES * (embed_word)(uint8_t)needle[0];
    const embed_word bcast_second = (nlen == 2u) ? (MMGR_SWAR_ONES * (embed_word)(uint8_t)needle[1]) : 0u;

    // A word step reads the word at `at` and, for a two-byte needle, the one at `at + 1`, and so it needs
    // MMGR_SWAR_BYTES + nlen - 1 bytes in hand.
    // starts is read_cap - nlen + 1, and span is at least nlen, and so reach never passes starts
    const size_t span = MMGR_SWAR_BYTES + (nlen - 1u);
    const size_t reach = (read_cap >= span) ? ((read_cap - span) + 1u) : 0u;

    // Bytes to the first word boundary, and the walk below reads through the aligned load. See
    // cellul_head_bytes. Normally none, and the starts it covers go one at a time first.
    const size_t lead = cellul_head_bytes(hay, reach);
    const size_t word_count = (reach - lead) / MMGR_SWAR_BYTES;

    for (size_t start = 0; start < lead; ++start)
    {
        if (hay[start] == '\0')
        {
            return NULL;
        }
        if (cellul_short_hit(hay + start, needle, nlen))
        {
            return hay + start;
        }
    }

    for (size_t word_index = 0; word_index < word_count; ++word_index)
    {
        const size_t at = lead + (word_index * MMGR_SWAR_BYTES);
        const embed_word loaded = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = hay + at);
        const embed_word end = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded);
        embed_word starts_here = EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded ^ bcast_first);

        if (nlen == 2u)
        {
            // Where the hardware loads a word from any address in one instruction, that is cheaper
            // than a derivation. Where it does not, the load is a dozen instructions and a derivation
            // from the word already in hand costs three.
#if EMBED_FAST_UNALIGNED_LOAD
            const embed_word loaded_next = EMBED_CALL(verbum.load, ScrutWordCfg, .at = hay + at + 1u);
#else
            // Explicit cast reads the byte past this word as unsigned, as the lane it fills does
            const embed_word loaded_next = cellul_word_next(loaded, (uint8_t)hay[at + MMGR_SWAR_BYTES]);
#endif
            starts_here &= EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded_next ^ bcast_second);
        }
        if (end != 0u)
        {
            starts_here &= EMBED_CALL(mask.before, ScrutMaskCfg, .mask = end);
        }
        if (starts_here != 0u)
        {
            return hay + at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = starts_here);
        }
        if (end != 0u)
        {
            return NULL;
        }
    }

    for (size_t start = lead + (word_count * MMGR_SWAR_BYTES); start < starts; ++start)
    {
        if (hay[start] == '\0')
        {
            return NULL;
        }
        if (cellul_short_hit(hay + start, needle, nlen))
        {
            return hay + start;
        }
    }
    return NULL;
}

/**
 * @brief What the sieve walk reads of a needle, settled once ahead of the walk.
 */
typedef struct
{
    const char *needle;                /**< Needle, of length nlen [BORROWS]. */
    size_t nlen;                       /**< Needle length. */
    size_t take;                       /**< Needle bytes nword holds, at max one word. */
    embed_word nword;                  /**< The first take needle bytes, folded where ci holds. */
    embed_word nmask;                  /**< Retains the lanes of the first take bytes. */
    size_t rows[MMGR_SIEVE_ROWS];      /**< Needle offsets the sieve tests. */
    embed_word bcast[MMGR_SIEVE_ROWS]; /**< The byte at each of those offsets, repeated in every lane. */
    size_t nrows;                      /**< Entries in rows and bcast. */
    embed_bool ci;                     /**< Fold case in the match. */
} CellulSieve;

/**
 * @brief Verifies in full a start the sieve retained.
 *
 * @param[in] sieve The needle [BORROWS].
 * @param[in] start Haystack address of the candidate [BORROWS].
 * @return          Whether the whole needle matches at start.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_sieve_verify(const CellulSieve *sieve, const char *start)
{
    const embed_word candidate_word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = start);

    // A plain xor answers whenever there is no case to fold. Either the caller did not ask
    // for it, or the candidate word carries no upper case. The fold xor runs only when
    // there is
    const embed_word diff =
        ((!sieve->ci || (EMBED_CALL(lane.upper_block, ScrutLaneCfg, .word = candidate_word) == 0))
             ? (candidate_word ^ sieve->nword)
             : EMBED_CALL(lane.xor_, ScrutLaneCfg, .word = candidate_word, .val = sieve->nword, .ci = EMBED_TRUE)) &
        sieve->nmask;

    if (diff != 0u)
    {
        return EMBED_FALSE;
    }
    if (sieve->take == sieve->nlen)
    {
        return EMBED_TRUE;
    }

    const CellulCtx rest = {
        .src = start + sieve->take, .cap = sieve->nlen - sieve->take, .other = sieve->needle + sieve->take};
    const size_t agreed = sieve->ci ? cellul_diff_ci(&rest) : cellul_diff_cs(&rest);

    // Explicit cast narrows the comparison into the embed_bool container
    return (embed_bool)(agreed == (sieve->nlen - sieve->take));
}

/**
 * @brief Tests every start in one haystack word.
 *
 * @param[in]  sieve The needle [BORROWS].
 * @param[in]  at    Haystack address of the word [BORROWS].
 * @param[out] found The match, where there is one [BORROWS].
 * @return           Whether the word settled the search, by a match or by a terminator.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_sieve_word(const CellulSieve *sieve, const char *at,
                                                            const char **found)
{
    const embed_word end =
        EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = EMBED_CALL(verbum.load, ScrutWordCfg, .at = at));
    embed_word survivors = cellul_sieve_hit(at + sieve->rows[0], sieve->bcast[0], sieve->ci);

#if MMGR_SIEVE_ROWS > 1u
    for (size_t row = 1; row < sieve->nrows; ++row)
    {
        survivors &= cellul_sieve_hit(at + sieve->rows[row], sieve->bcast[row], sieve->ci);
    }
#endif

    if (end != 0)
    {
        survivors &= EMBED_CALL(mask.before, ScrutMaskCfg, .mask = end);
    }

    while (survivors != 0)
    {
        const char *const start = at + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = survivors);

        if (cellul_sieve_verify(sieve, start))
        {
            *found = start;
            return EMBED_TRUE;
        }
        survivors = EMBED_CALL(mask.drop_first, ScrutMaskCfg, .mask = survivors);
    }
    // Explicit cast narrows the comparison into the embed_bool container
    return (embed_bool)(end != 0);
}

/**
 * @brief Compares a whole needle against an address, a byte at a time.
 *
 * @param[in] at     Haystack address [BORROWS].
 * @param[in] needle Needle, of length nlen [BORROWS].
 * @param[in] nlen   Needle length.
 * @param[in] ci     Fold case in the match.
 * @return           Whether the whole needle matches before the terminator.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_matched_at(const char *at, const char *needle, size_t nlen,
                                                            embed_bool ci)
{
    for (size_t matched = 0u; matched < nlen; ++matched)
    {
        // Explicit casts read both bytes as unsigned, as CellulCtx::byte_left and ::byte_right do
        const uint8_t here = (uint8_t)at[matched];
        const uint8_t want = (uint8_t)needle[matched];

        if (here == 0u)
        {
            return EMBED_FALSE;
        }
        // The case-sensitive step is a byte compare once the terminator is out of the way, and so it
        // reads as one. This walk covers the starts the word loop could not reach, which on a short
        // haystack is the majority of them. A CellulCtx call for every byte of every start would make find
        // cost twice libc at eight bytes.
        if (ci)
        {
            const CellulCtx pair = {.end_wins = EMBED_FALSE, .byte_left = want, .byte_right = here};

            if (cellul_step_byte_ci(&pair) == MMGR_SWAR_NO)
            {
                return EMBED_FALSE;
            }
        }
        else if (here != want)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

/**
 * @brief Whether a read cap is one that the mask chain takes, as MMGR_FIND_CHAIN_MAX bounds it.
 *
 * @param[in] cap_ The bytes readable at the haystack.
 * @return         Non-zero where the chain takes the cap.
 * @note With the bound at SIZE_MAX, the default, each cap fits, and the build writes no test of it.
 */
#if MMGR_FIND_CHAIN_MAX < SIZE_MAX
#define CELLUL_CHAIN_FITS(cap_) ((cap_) <= MMGR_FIND_CHAIN_MAX)
#else
#define CELLUL_CHAIN_FITS(cap_) 1
#endif

/**
 * @brief Finds the first occurrence of the needle inside the haystack.
 *
 * @param[in] args Haystack src with cap, and needle other with other_cap [BORROWS].
 * @param[in] ci   Fold case in the match.
 * @return         Address of the match, or NULL when there is none [BORROWS].
 * @note An empty needle returns the haystack start. A needle longer than cap returns NULL.
 * @note The sieve tests candidate words on the cheapest needle offsets, then verifies them in full.
 * @note The word scan covers only the starts that stay in bounds. The rest go one byte at a
 *       time.
 * @note args->needle_len when the caller knows the needle's length, and only otherwise a measure of it. A
 *       needle is nearly always a literal, and so its length is before the build. A measure on
 *       every call is work the caller already did.
 * @warning src must be readable for cap bytes and other for other_cap bytes. The needle loads a
 *          whole word at a time with a mask after, and so the read reaches up to MMGR_SWAR_BYTES - 1
 *          bytes past other_cap. The haystack walk holds itself inside cap.
 */
EMBED_HOST_DEVICE EMBED_INLINE const char *cellul_find_core(const CellulCtx *args, embed_bool ci)
{
    const char *const hay = args->src;
    const char *const needle = args->other;
    const size_t read_cap = args->cap;

    const size_t nlen = (args->needle_len != 0u)
                            ? args->needle_len
                            : EMBED_CALL(cellul_len, CellulCtx, .src = needle, .cap = args->other_cap);

    if (nlen == 0u)
    {
        return hay;
    }
    if (nlen > read_cap)
    {
        return NULL;
    }

    const size_t take = (nlen > MMGR_SWAR_BYTES) ? MMGR_SWAR_BYTES : nlen;
    const size_t starts = read_cap - nlen + 1u;

    // A mask chain settles a needle this short, with no anchor to choose and nothing to verify.
    // The sieve below earns its prologue when it finds a rare byte in a long needle and proves the rest
    // once. Over one or two bytes there is no rare byte to find and no rest to prove, and the
    // prologue is the majority of the call.
    if ((nlen <= 2u) && !ci && CELLUL_CHAIN_FITS(read_cap))
    {
        return cellul_find_short(hay, needle, nlen, read_cap, starts);
    }

    const size_t tail =
        (nlen > take) ? (EMBED_CALL(verbum.count, ScrutWordCfg, .bytes = nlen - take) * MMGR_SWAR_BYTES) : 0u;
    const size_t verify_reach = (MMGR_SWAR_BYTES - 1u) + take + tail;

    CellulSieve sieve = {.needle = needle, .nlen = nlen, .take = take, .ci = ci};

    sieve.nrows =
        EMBED_CALL(cellul_pick_rows, CellulCtx, .other = needle, .ci = ci, .needle_len = nlen, .rows = sieve.rows);
    sieve.nmask = EMBED_CALL(mask.bytes_below, ScrutMaskCfg, .bytes = take);

    const embed_word nraw = EMBED_CALL(verbum.load, ScrutWordCfg, .at = needle) & sieve.nmask;

    sieve.nword = ci ? (EMBED_CALL(verbum.fold_lower, ScrutWordCfg, .word = nraw) & sieve.nmask) : nraw;

    // cellul_pick_rows takes each row from the first take bytes of the needle, and so a row's word ends at
    // take - 1 + MMGR_SWAR_BYTES at most. verify_reach is that far or farther, and so it is the reach of the walk.
    // verify_reach is at least nlen, and so safe never passes starts
    const size_t safe = (read_cap >= verify_reach) ? ((read_cap - verify_reach) + 1u) : 0u;
    const size_t word_count = safe / MMGR_SWAR_BYTES;

    // The sieve's bytes broadcast once, ahead of the walk. They depend only on the needle, which
    // does not move. A broadcast built again is a multiply that would otherwise land on every
    // haystack word.
    // Explicit casts read the needle byte as unsigned, then widen it into the lane it fills
    sieve.bcast[0] = MMGR_SWAR_ONES * (embed_word)(uint8_t)needle[sieve.rows[0]];

#if MMGR_SIEVE_ROWS > 1u
    for (size_t row = 1; row < sieve.nrows; ++row)
    {
        // Explicit casts read the needle byte as unsigned, then widen it into the lane it fills
        sieve.bcast[row] = MMGR_SWAR_ONES * (embed_word)(uint8_t)needle[sieve.rows[row]];
    }
#endif

    for (size_t word_index = 0; word_index < word_count; ++word_index)
    {
        const char *found = NULL;

        if (cellul_sieve_word(&sieve, hay + (word_index * MMGR_SWAR_BYTES), &found))
        {
            return found;
        }
    }

    for (size_t start = word_count * MMGR_SWAR_BYTES; start < starts; ++start)
    {
        if (hay[start] == '\0')
        {
            return NULL;
        }
        if (cellul_matched_at(hay + start, needle, nlen, ci))
        {
            return hay + start;
        }
    }
    return NULL;
}

/**
 * @brief Copies src into dst and terminates it, and writes at max cap bytes in total.
 *
 * @param[in,out] args Source src, destination dst, and the destination extent cap [BORROWS].
 * @return             Bytes copied, the terminator not counted.
 * @note A cap of 0 copies nothing and writes no terminator.
 * @note The measure of the source runs against cap minus one, which leaves room for the terminator.
 * @warning dst must be writable for cap bytes, and src readable until its terminator or cap minus
 *          one bytes, whichever comes first.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_copy(const CellulCtx *args)
{
    if (args->cap == 0u)
    {
        return 0u;
    }

    const size_t limit = args->cap - 1u;
    size_t at = 0u;

    // One walk and not two. A measure with cellul_len and then a copy with proxim.read reads
    // every byte twice. A word that holds no terminator is one this can store as it goes. That is
    // 1.46x to 1.66x on an ESP32-S3, which also takes it past the strncpy it compares with.
    // Explicit casts read both addresses as integers so one mask answers for both. The store is as
    // wide as the load, and so the word run needs the two on a boundary together
    if (((((uintptr_t)args->dst) | ((uintptr_t)args->src)) & (uintptr_t)(MMGR_SWAR_BYTES - 1u)) == 0u)
    {
        const size_t full = (limit / MMGR_SWAR_BYTES) * MMGR_SWAR_BYTES;

        while (at != full)
        {
            const embed_word loaded = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = args->src + at);

            if (EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded) != 0u)
            {
                break;
            }
            // Explicit cast widens the word into the uint64_t that ProximusCfg::val carries
            EMBED_CALL(proxim.al_put, ProximusCfg, .dst = args->dst + at, .val = (uint64_t)loaded);
            // Advance separated from the store above so the loop body carries no side effect
            at += MMGR_SWAR_BYTES;
        }
    }

    // Whatever the word run did not take. That is the tail of a run that met a terminator, or the
    // bytes below a boundary the two did not share. Or the whole string when they never did
    while ((at != limit) && (args->src[at] != '\0'))
    {
        args->dst[at] = args->src[at];
        // Advance separated from the store above so the loop body carries no side effect
        at += 1u;
    }
    args->dst[at] = '\0';
    return at;
}

/**
 * @brief Reads an optionally signed decimal integer from src.
 *
 * @param[in,out] args Text src, and the optional end target [BORROWS].
 * @return             The value, negated after a minus sign.
 * @note The read skips leading whitespace, then one optional '+' or '-'.
 * @note When end is not NULL it points past the last digit, or back to src when the read found no digit.
 * @warning The digit accumulator is embed_word wide and wraps on a longer run.
 * @warning src carries no bound. The read runs until the first byte that is not part of the number,
 *          and the caller owes one inside readable storage. A terminator is the usual one.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword cellul_to_long(const CellulCtx *args)
{
    const char *cursor = args->src;

    while (cellul_is_ws(*cursor))
    {
        cursor++;
    }

    embed_bool neg = EMBED_FALSE;
    if ((*cursor == '+') || (*cursor == '-'))
    {
        neg = (*cursor++ == '-');
    }

    const char *const digits_start = cursor;
    embed_word value = 0;
    while (cellul_is_digit(*cursor))
    {
        // Explicit casts hold the current value and the digit at embed_word width
        // The cursor++ belongs on a line of its own. An increment folded into this expression is the
        // side effect the standard bans, and the cursor advance does not depend on the arithmetic
        value = (embed_word)(value * 10u) + (embed_word)(*cursor++ - '0');
    }

    if (args->end != NULL)
    {
        *args->end = (cursor != digits_start) ? cursor : args->src;
    }
    if (neg)
    {
        // Explicit cast carries the unsigned negation into embed_iword. 0u - value wraps at embed_word
        // width first
        return (embed_iword)(0u - value);
    }
    // Explicit cast moves the accumulated value into the signed embed_iword container
    return (embed_iword)value;
}

/**
 * @brief Reads an unsigned decimal integer from src.
 *
 * @param[in,out] args Text src, and the optional end target [BORROWS].
 * @return             The accumulated value.
 * @note The read skips leading whitespace, then one optional '+'. A '-' stops the read.
 * @note When end is not NULL it points past the last digit, or back to src when the read found no digit.
 * @warning The digit accumulator is embed_word wide and wraps on a longer run.
 * @warning src carries no bound. The read runs until the first byte that is not part of the number,
 *          and the caller owes one inside readable storage. A terminator is the usual one.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_word cellul_to_ulong(const CellulCtx *args)
{
    const char *cursor = args->src;

    while (cellul_is_ws(*cursor))
    {
        cursor++;
    }
    if (*cursor == '+')
    {
        cursor++;
    }

    const char *const digits_start = cursor;
    embed_word value = 0;
    while (cellul_is_digit(*cursor))
    {
        // Explicit casts hold the current value and the digit at embed_word width
        // The cursor++ belongs on a line of its own. An increment folded into this expression is the
        // side effect the standard bans, and the cursor advance does not depend on the arithmetic
        value = (embed_word)(value * 10u) + (embed_word)(*cursor++ - '0');
    }

    if (args->end != NULL)
    {
        *args->end = (cursor != digits_start) ? cursor : args->src;
    }
    return value;
}

/**
 * @brief Reads an unsigned integer in base args->base, and sets args->end past it.
 *
 * @param[in] args Text src, the optional end target and the base [BORROWS].
 * @return         The value, negated in its word after a '-'. All ones where the digits pass the word. 0 where the
 *                 base is neither 0 nor 2 to 36.
 * @note The read skips leading whitespace, then one optional '+' or '-'. A 0x or 0X before a hex digit sets base 16
 *       for a base of 0 or 16. For a base of 0, a leading 0 sets base 8 and any other byte sets base 10.
 * @note muto.take_in adds each digit. A digit it refuses carries the value past 64 bits, and the value saturates.
 * @note When end is not NULL it points past the last digit, or back to src when the read found no digit.
 * @warning src carries no bound. The read runs until the first byte that is not a digit of the base.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_word cellul_to_ulong_in(const CellulCtx *args)
{
    const char *cursor = args->src;

    while (cellul_is_ws(*cursor))
    {
        cursor++;
    }
    const embed_bool negative = (*cursor == '-') ? EMBED_TRUE : EMBED_FALSE;
    if ((*cursor == '+') || (*cursor == '-'))
    {
        cursor++;
    }
    // The second byte is readable once the first is a 0, and the third once the second is an x and no terminator.
    // Explicit casts read each byte as the unsigned byte its digit value comes from
    const embed_bool prefixed = (cursor[0] == '0') && ((((uint8_t)cursor[1]) | 0x20u) == (uint8_t)'x') &&
                                (mmgr_muto_digit_value((uint8_t)cursor[2]) < 16u);
    unsigned int base = args->base;
    if (((base == 0u) || (base == 16u)) && prefixed)
    {
        cursor += 2;
        base = 16u;
    }
    if (base == 0u)
    {
        base = (cursor[0] == '0') ? 8u : 10u;
    }
    if ((base < 2u) || (base > 36u))
    {
        if (args->end != NULL)
        {
            *args->end = args->src;
        }
        return 0u;
    }

    const char *const digits_start = cursor;
    embed_u64 value = 0u;
    embed_bool passed = EMBED_FALSE;
    // Explicit cast reads the byte as the unsigned byte its digit value comes from
    while (mmgr_muto_digit_value((uint8_t)*cursor) < base)
    {
        const embed_bool taken =
            EMBED_CALL(muto.take_in, TransformoCfg, .mant = &value, .digit = *cursor, .base = base);
        passed = (passed || !taken) ? EMBED_TRUE : EMBED_FALSE;
        cursor++;
    }

    if (args->end != NULL)
    {
        *args->end = (cursor != digits_start) ? cursor : args->src;
    }
    // Explicit casts compare the 64-bit value with the all ones of the word, which a 32-bit word holds less of
    const embed_word all_ones = (embed_word) ~(embed_word)0u;
    if (passed || (value > (embed_u64)all_ones))
    {
        return all_ones;
    }
    // Explicit casts narrow a value that the word holds, and negate it in the word as strtoul does
    return negative ? (embed_word)(0u - (embed_word)value) : (embed_word)value;
}

/**
 * @brief Counts the bytes at the start or the end of src that the set other holds, or does not hold.
 *
 * @param[in] args     Bytes src, the extent cap, and the terminated set other [BORROWS].
 * @param[in] held     1 to count the bytes the set holds, 0 to count the bytes it does not hold.
 * @param[in] from_end 0 to count from the start, 1 to count down from src plus cap.
 * @return             From the start, the count of bytes before the first byte the other way, the terminator or cap.
 *                     From the end, the count of bytes after the last byte the other way, or cap.
 * @note The walk reads the aligned words that hold src's bytes, a word at a time. A mask clears the lanes of the
 *       first and the last word that lie outside src, and so no step tests a single byte.
 * @note A lane ends the count where the set holds it and held is 0, or where the set does not hold it and held is 1.
 *       From the start, a terminator ends the count too. From the end, a terminator is a byte that no set holds.
 * @warning The first and the last word reach up to MMGR_SWAR_BYTES - 1 bytes before src and past cap. The reads stay
 *          inside the aligned words that hold src's bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_span_held(const CellulCtx *args, unsigned int held, unsigned int from_end)
{
    // the set ends at its terminator, which the caller owes
    const size_t members = EMBED_CALL(cellul_len, CellulCtx, .src = args->other, .cap = SIZE_MAX);
    // Explicit casts read the address as an integer to reach its low bits. The base is the word that holds src[0]
    const size_t off = (size_t)((uintptr_t)args->src & (uintptr_t)(MMGR_SWAR_BYTES - 1u));
    const char *const base = args->src - off;
    // The end of src from the base. A cap past the room of a size_t holds every byte that a walk can reach
    const size_t end = (args->cap > (SIZE_MAX - off)) ? SIZE_MAX : (off + args->cap);
    // Explicit casts turn 1 into every lane's high bit and 0 into none: a lane the set holds ends a count of held 0,
    // and a lane it does not hold ends a count of held 1
    const embed_word turned = MMGR_VERBUM_SCRUTOR_HIGH & (embed_word)(0u - (embed_word)held);
    const embed_word terminating = MMGR_VERBUM_SCRUTOR_HIGH & (embed_word)((embed_word)from_end - 1u);
    // the first word at the start, the word that holds the last byte from the end
    size_t pos = ((from_end != 0u) && (args->cap != 0u)) ? ((end - 1u) & ~(size_t)(MMGR_SWAR_BYTES - 1u)) : 0u;
    while ((args->cap != 0u) && (pos < end))
    {
        const embed_word loaded = EMBED_CALL(verbum.load_al, ScrutWordCfg, .at = base + pos);
        embed_word in = 0u;
        for (size_t member = 0u; member < members; member++)
        {
            // Explicit cast reads the member as the unsigned byte that fills every lane
            in |= EMBED_CALL(lane.has_zero, ScrutLaneCfg,
                             .word = loaded ^ (MMGR_SWAR_ONES * (embed_word)(uint8_t)args->other[member]));
        }
        // the lanes of src in this word: from off in the first word, to end in the last
        const size_t top = ((end - pos) < MMGR_SWAR_BYTES) ? (end - pos) : MMGR_SWAR_BYTES;
        const size_t low = (off > pos) ? (off - pos) : 0u;
        const embed_word inside = EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = top) &
                                  ~EMBED_CALL(mask.lanes_below, ScrutMaskCfg, .bytes = low);
        const embed_word ending =
            ((in ^ turned) | (EMBED_CALL(lane.has_zero, ScrutLaneCfg, .word = loaded) & terminating)) & inside;
        if ((ending != 0u) && (from_end != 0u))
        {
            return end - (pos + EMBED_CALL(lane.last, ScrutLaneCfg, .mask = ending) + 1u);
        }
        if (ending != 0u)
        {
            return (pos + EMBED_CALL(lane.first, ScrutLaneCfg, .mask = ending)) - off;
        }
        if ((from_end != 0u) && (pos == 0u))
        {
            break;
        }
        // Advance separated from the tests above so the loop body carries no side effect
        pos = (from_end != 0u) ? (pos - MMGR_SWAR_BYTES) : (pos + MMGR_SWAR_BYTES);
    }
    return args->cap;
}

/**
 * @brief Counts the bytes at the start of src that the set other holds.
 *
 * @param[in] args Bytes src, the extent cap, and the terminated set other [BORROWS].
 * @return         The count, as cellul_span_held gives it.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_span(const CellulCtx *args)
{
    return cellul_span_held(args, 1u, 0u);
}

/**
 * @brief Counts the bytes at the start of src that the set other does not hold.
 *
 * @param[in] args Bytes src, the extent cap, and the terminated set other [BORROWS].
 * @return         The count, as cellul_span_held gives it.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_span_not(const CellulCtx *args)
{
    return cellul_span_held(args, 0u, 0u);
}

/**
 * @brief Counts the bytes at the end of src's cap bytes that the set other holds.
 *
 * @param[in] args Bytes src, the extent cap, and the terminated set other [BORROWS].
 * @return         The count, as cellul_span_held gives it from the end.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_span_last(const CellulCtx *args)
{
    return cellul_span_held(args, 1u, 1u);
}

/**
 * @brief Counts the bytes at the end of src's cap bytes that the set other does not hold.
 *
 * @param[in] args Bytes src, the extent cap, and the terminated set other [BORROWS].
 * @return         The count, as cellul_span_held gives it from the end.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_span_not_last(const CellulCtx *args)
{
    return cellul_span_held(args, 0u, 1u);
}

/**
 * @brief Finds the last occurrence of args->byte in src, before the terminator.
 *
 * @param[in] args Bytes src, the extent cap, and the byte sought [BORROWS].
 * @return         Address inside src, or NULL when the byte does not occur [BORROWS].
 * @note A byte of 0 answers the terminator's address, or src plus cap when no terminator lies in range.
 */
EMBED_HOST_DEVICE EMBED_INLINE const char *cellul_chr_last(const CellulCtx *args)
{
    const char *found = NULL;
    size_t at = 0u;
    while ((at < args->cap) && (args->src[at] != '\0'))
    {
        // Explicit cast reads the byte as the unsigned byte the call seeks
        found = ((uint8_t)args->src[at] == args->byte) ? &args->src[at] : found;
        at++;
    }
    return (args->byte == 0u) ? &args->src[at] : found;
}

/**
 * @brief Reads a signed decimal exponent, and advances the cursor past it.
 *
 * @param[in,out] args Cursor cur and the exponent target exp [BORROWS].
 * @note The cursor sits on the 'e' or 'E', which it reads first.
 * @note When no digit follows, the cursor goes back where it started and exp stays as it is.
 * @note The read goes past digits beyond MMGR_MUTO_EXP_LIMIT, and the value is.
 * @warning The walk carries no bound. It stops at the first byte that is not a digit, which the
 *          caller owes inside readable storage.
 */
EMBED_HOST_DEVICE EMBED_INLINE void cellul_expo(const CellulCtx *args)
{
    const char *const mark = *args->cur;

    (*args->cur)++;

    embed_bool eneg = EMBED_FALSE;
    if ((**args->cur == '+') || (**args->cur == '-'))
    {
        // The increment belongs on a line of its own, as in cellul_to_long and cellul_to_ulong.
        // Folded through the double indirection and into an assignment, it is the side effect the
        // standard bans
        eneg = (*(*args->cur)++ == '-');
    }
    if (!cellul_is_digit(**args->cur))
    {
        *args->cur = mark;
        return;
    }

    embed_iword ex = 0;
    while (cellul_is_digit(**args->cur))
    {
        if (ex < MMGR_MUTO_EXP_LIMIT)
        {
            // Explicit cast holds the accumulate in embed_iword. The guard above retains it below the limit
            ex = (embed_iword)((ex * 10) + (**args->cur - '0'));
        }
        (*args->cur)++;
    }
    *args->exp = eneg ? -ex : ex;
}

/**
 * @brief Takes the digits after a point into the mantissa.
 *
 * @param[in]     at   The first byte after the point [BORROWS].
 * @param[in,out] mant The mantissa so far [BORROWS].
 * @param[in,out] drop Digits the mantissa took, each one decimal place down [BORROWS].
 * @param[in,out] lost Set where a non-zero digit no longer fit the mantissa [BORROWS].
 * @return             The first byte that is not a digit [BORROWS].
 */
EMBED_HOST_DEVICE EMBED_INLINE const char *cellul_fraction(const char *at, embed_u64 *mant, embed_iword *drop,
                                                           embed_iword *lost)
{
    const char *cursor = at;

    while (cellul_is_digit(*cursor))
    {
        if (EMBED_CALL(muto.take, TransformoCfg, .mant = mant, .digit = *cursor))
        {
            ++*drop;
        }
        else
        {
            *lost |= (*cursor != '0') ? 1 : 0;
        }
        ++cursor;
    }
    return cursor;
}

/**
 * @brief Reads a decimal floating point number from src.
 *
 * @param[in,out] args Text src, and the optional end target [BORROWS].
 * @return             The value assembled by muto.scale from the mantissa and exponent.
 * @note Accepts leading whitespace, one optional sign, digits, one optional point, then an optional exponent.
 * @note Digits that no longer fit the mantissa advance the exponent instead, and a non-zero one sets the sticky rest.
 * @note The read takes an exponent only after at least one digit.
 * @note When end is not NULL it points past the number, or back to src when the read found no digit.
 * @warning src carries no bound. The read runs until the first byte that is not part of the number,
 *          and the caller owes one inside readable storage. A terminator is the usual one.
 */
EMBED_HOST_DEVICE EMBED_INLINE double cellul_to_double(const CellulCtx *args)
{
    const char *cursor = args->src;

    while (cellul_is_ws(*cursor))
    {
        cursor++;
    }

    embed_bool neg = EMBED_FALSE;
    if ((*cursor == '+') || (*cursor == '-'))
    {
        // The increment belongs on a line of its own, as ++cursor does below. Folded into this
        // assignment it is the side effect the standard bans
        neg = (*cursor++ == '-');
    }

    embed_bool any = EMBED_FALSE;
    embed_u64 mant = 0;
    embed_iword drop = 0;
    embed_iword over = 0;
    embed_iword lost = 0;

    while (cellul_is_digit(*cursor))
    {
        if (!EMBED_CALL(muto.take, TransformoCfg, .mant = &mant, .digit = *cursor))
        {
            ++over;
            lost |= (*cursor != '0') ? 1 : 0;
        }
        any = EMBED_TRUE;
        ++cursor;
    }
    if (*cursor == '.')
    {
        ++cursor;
        any = (embed_bool)(any || cellul_is_digit(*cursor));
        cursor = cellul_fraction(cursor, &mant, &drop, &lost);
    }

    embed_iword ex = 0;
    if (any && ((*cursor == 'e') || (*cursor == 'E')))
    {
        EMBED_CALL(cellul_expo, CellulCtx, .cur = &cursor, .exp = &ex);
    }

    // Explicit cast holds the combined exponent in embed_iword, ex from the suffix and over and drop from the mantissa.
    // The sign counts only where the read found a digit. A sign with no number after it reads as a plain zero, as
    // strtod reads it
    const double val = EMBED_CALL(muto.scale, TransformoCfg, .mant = &mant, .ex = (embed_iword)(ex + over - drop),
                                  .rest = lost, .neg = (embed_bool)(neg && any));

    if (args->end != NULL)
    {
        *args->end = any ? cursor : args->src;
    }
    return val;
}

/**
 * @brief Reads a decimal floating point number from src and narrows it to float.
 *
 * @param[in,out] args Text src, and the optional end target [BORROWS].
 * @return             The value from cellul_to_double, narrowed to float.
 * @note The round happens once, at the narrow to float. The parse itself runs at double width.
 * @warning src carries no bound, exactly as cellul_to_double describes.
 */
EMBED_HOST_DEVICE EMBED_INLINE float cellul_to_float(const CellulCtx *args)
{
    // Explicit cast narrows the double result into the float container
    return (float)cellul_to_double(args);
}

/**
 * @brief Picks the folded or exact difference walk on args->ci.
 *
 * @param[in] args Bytes src and other, the extent cap, and ci [BORROWS].
 * @return         Offset of the first difference, or cap when the two agree.
 * @warning Both src and other must be readable for cap bytes. The load of the last short word is whole
 *          with a mask after, and the read reaches up to MMGR_SWAR_BYTES - 1 bytes past cap in each.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t cellul_diff(const CellulCtx *args)
{
    return args->ci ? cellul_diff_ci(args) : cellul_diff_cs(args);
}

/**
 * @brief Picks the folded or exact agreement walk on args->ci.
 *
 * @param[in] args Bytes src and other, the extent cap, ci and end_wins [BORROWS].
 * @return         EMBED_TRUE when src's terminator precedes the first difference.
 * @note The caller sets end_wins. It is clear for eq, and so both must end together, and set for starts.
 * @warning Both src and other must be readable for cap bytes. The load of the last short word is whole
 *          with a mask after, and the read reaches up to MMGR_SWAR_BYTES - 1 bytes past cap in each.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_eq(const CellulCtx *args)
{
    return args->ci ? cellul_agree_ci(args) : cellul_agree_cs(args);
}

/**
 * @brief The same walk as cellul_eq, reached under the name the starts entry pastes.
 *
 * @param[in] args Bytes src and other, the extent cap, ci and end_wins [BORROWS].
 * @return         EMBED_TRUE when src's terminator precedes the first difference.
 * @note starts swaps the operands and sets end_wins in its entry line, and so the walk is the same one.
 * @warning Both src and other must be readable for cap bytes. The load of the last short word is whole
 *          with a mask after, and the read reaches up to MMGR_SWAR_BYTES - 1 bytes past cap in each.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_starts(const CellulCtx *args)
{
    return cellul_eq(args);
}

/**
 * @brief Searches src for other, and folds case on args->ci.
 *
 * @param[in] args Haystack src with cap, needle other with other_cap, and ci [BORROWS].
 * @return         Address of the match, or NULL when there is none [BORROWS].
 * @note Plain static, not EMBED_INLINE, and it is the only backend here that is. EMBED_INLINE carries
 *       always_inline, and cellul_has calls this one, and so a forced inline would emit the whole sieve
 *       search a second time inside has. That is 2880 bytes twice over at -O2.
 * @warning src must be readable for cap bytes and other for other_cap bytes, with the needle read
 *          past other_cap exactly as cellul_find_core describes.
 */
EMBED_HOST_DEVICE static const char *cellul_find(const CellulCtx *args)
{
    return cellul_find_core(args, args->ci);
}

/**
 * @brief Reports whether cellul_find returns a match.
 *
 * @param[in] args Haystack src with cap, needle other with other_cap, and ci [BORROWS].
 * @return         EMBED_TRUE when the needle is present.
 * @warning src and other carry the same bounds cellul_find describes, needle over-read included.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_has(const CellulCtx *args)
{
    // Explicit cast narrows the pointer test into the embed_bool container
    return (embed_bool)(cellul_find(args) != NULL);
}

/**
 * @brief Tests the byte at src[at] for whitespace.
 *
 * @param[in] args Bytes src and the offset at [BORROWS].
 * @return         EMBED_TRUE for one of the six whitespace characters.
 * @warning src must be readable at at. cap plays no part here.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_ws(const CellulCtx *args)
{
    return cellul_is_ws(args->src[args->at]);
}

/**
 * @brief Tests the byte at src[at] for a decimal digit.
 *
 * @param[in] args Bytes src and the offset at [BORROWS].
 * @return         EMBED_TRUE for '0' through '9'.
 * @warning src must be readable at at. cap plays no part here.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool cellul_digit(const CellulCtx *args)
{
    return cellul_is_digit(args->src[args->at]);
}

/**
 * @brief Picks the folded or exact word step on args->ci.
 *
 * @param[in] args Words word_left and word_right, with ci and end_wins [BORROWS].
 * @return         MMGR_SWAR_GO, MMGR_SWAR_YES or MMGR_SWAR_NO.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword cellul_step_word(const CellulCtx *args)
{
    return args->ci ? cellul_step_word_ci(args) : cellul_step_word_cs(args);
}

/**
 * @brief Picks the folded or exact byte step on args->ci.
 *
 * @param[in] args Bytes byte_left and byte_right, with ci and end_wins [BORROWS].
 * @return         MMGR_SWAR_GO, MMGR_SWAR_YES or MMGR_SWAR_NO.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword cellul_step_byte(const CellulCtx *args)
{
    return args->ci ? cellul_step_byte_ci(args) : cellul_step_byte_cs(args);
}

/**
 * @brief Returns a copy of the argument struct.
 *
 * @note Hand-rolled and not an entry line, as mmgr_anular_init is. It returns a CatenaFinitaCfg
 *       instead of a forward of one, and so there is no argument pack for EMBED_ENTRY to build.
 * @note The parentheses around the name stop the expansion of a like-named macro from mmgr_string_shim.h here.
 * @note Documented at the declaration in cellularum_laboro.h.
 */
EMBED_HOST_DEVICE CatenaFinitaCfg(mmgr_cellul_init)(const CatenaFinitaCfg *args)
{
    return *args;
}

/**
 * @brief Binds the string calls to the entry shape, and retains the parenthesized name.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] name_       Name after the mmgr_cellul_ and cellul_ prefixes, which the two share.
 * @param[in] ...         Initializers for the CellulCtx literal, written from args.
 * @note Written out and not reached for as EMBED_ENTRY, and this is the only module that does
 *       so. EMBED_ENTRY pastes the entry name bare, and these names must stay parenthesized, or a
 *       like-named macro from mmgr_string_shim.h would expand over them. The body is otherwise the
 *       one EMBED_ENTRY builds, which infinitas reaches through RING_ENTRY.
 * @note The entry has EMBED_HOST_DEVICE, as EMBED_ENTRY gives.
 */
#define CELLUL_ENTRY(ReturnType_, name_, ...)                                                                          \
    EMBED_HOST_DEVICE ReturnType_(mmgr_cellul_##name_)(const CatenaFinitaCfg *args)                                    \
    {                                                                                                                  \
        return EMBED_CALL(cellul_##name_, CellulCtx, __VA_ARGS__);                                                     \
    }

/**
 * @brief The same shape for the single-step compares, which take their own argument type.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] name_       Name after the mmgr_cellul_ and cellul_ prefixes.
 * @param[in] ...         Initializers for the CellulCtx literal, written from args.
 */
#define CELLUL_STEP_ENTRY(ReturnType_, name_, ...)                                                                     \
    EMBED_HOST_DEVICE ReturnType_(mmgr_cellul_##name_)(const VerboProgrediorCfg *args)                                 \
    {                                                                                                                  \
        return EMBED_CALL(cellul_##name_, CellulCtx, __VA_ARGS__);                                                     \
    }

/**
 * @brief The same shape for the conversions, which take their own argument type.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] name_       Name after the mmgr_cellul_ and cellul_ prefixes.
 * @param[in] ...         Initializers for the CellulCtx literal, written from args.
 */
#define CELLUL_CONV_ENTRY(ReturnType_, name_, ...)                                                                     \
    EMBED_HOST_DEVICE ReturnType_(mmgr_cellul_##name_)(const TransfiguroCfg *args)                                     \
    {                                                                                                                  \
        return EMBED_CALL(cellul_##name_, CellulCtx, __VA_ARGS__);                                                     \
    }

/**
 * @brief The public surface, one line per entry point.
 *
 * @note The declaration of each in cellularum_laboro.h describes it.
 * @note The fields each line forwards are the ones that entry reads; EMBED_CALL zeroes the rest.
 * @note eq and starts reach the same backend. starts swaps src and other and sets end_wins. So the
 *       measure for a terminator runs on other, and the prefix may end early.
 */
CELLUL_ENTRY(size_t, len, .src = args->src + args->at, .cap = args->cap - args->at)
CELLUL_ENTRY(size_t, diff, .src = args->src, .cap = args->cap, .other = args->other, .ci = args->ci)
CELLUL_ENTRY(embed_bool, eq, .src = args->src, .cap = args->cap, .other = args->other, .ci = args->ci,
             .end_wins = EMBED_FALSE)
CELLUL_ENTRY(embed_bool, starts, .src = args->other, .cap = args->cap, .other = args->src, .ci = args->ci,
             .end_wins = EMBED_TRUE)
CELLUL_ENTRY(const char *, find, .src = args->src, .cap = args->cap, .other = args->other, .other_cap = args->other_cap,
             .ci = args->ci, .needle_len = args->other_len)
CELLUL_ENTRY(embed_bool, has, .src = args->src, .cap = args->cap, .other = args->other, .other_cap = args->other_cap,
             .ci = args->ci, .needle_len = args->other_len)
CELLUL_ENTRY(const char *, chr, .src = args->src, .cap = args->cap, .byte = args->byte)
CELLUL_ENTRY(size_t, copy, .src = args->src, .cap = args->cap, .dst = args->dst)
CELLUL_ENTRY(embed_bool, ws, .src = args->src, .at = args->at)
CELLUL_ENTRY(embed_bool, digit, .src = args->src, .at = args->at)
CELLUL_STEP_ENTRY(embed_iword, step_word, .ci = args->ci, .end_wins = args->end_wins, .word_left = args->word_left,
                  .word_right = args->word_right)
CELLUL_STEP_ENTRY(embed_iword, step_byte, .ci = args->ci, .end_wins = args->end_wins, .byte_left = args->byte_left,
                  .byte_right = args->byte_right)
CELLUL_CONV_ENTRY(embed_iword, to_long, .src = args->src, .end = args->end)
CELLUL_CONV_ENTRY(embed_word, to_ulong, .src = args->src, .end = args->end)
CELLUL_CONV_ENTRY(double, to_double, .src = args->src, .end = args->end)
CELLUL_CONV_ENTRY(float, to_float, .src = args->src, .end = args->end)
CELLUL_CONV_ENTRY(embed_word, to_ulong_in, .src = args->src, .end = args->end, .base = args->base)
CELLUL_ENTRY(size_t, span, .src = args->src, .cap = args->cap, .other = args->other)
CELLUL_ENTRY(size_t, span_not, .src = args->src, .cap = args->cap, .other = args->other)
CELLUL_ENTRY(const char *, chr_last, .src = args->src, .cap = args->cap, .byte = args->byte)
CELLUL_ENTRY(size_t, span_last, .src = args->src, .cap = args->cap, .other = args->other)
CELLUL_ENTRY(size_t, span_not_last, .src = args->src, .cap = args->cap, .other = args->other)
