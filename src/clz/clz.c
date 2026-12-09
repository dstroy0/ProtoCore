/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file clz.c
 * @brief Branchless count of the leading and trailing zero bits in a 64-bit value.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-29
 *
 * @note Each call has two arms. Where the compiler offers the builtin the arm takes it, and where it
 *       does not the count comes out in plain code. Both arms answer the same for every input, zero
 *       among them, which leaves the choice a build detail and not a behavior difference.
 * @note Reaches nothing outside config.
 * @note Both folds are Henry S. Warren Jr., Hacker's Delight, 2nd edition: the leading-zero binary
 *       search is section 5-3 and the trailing-zero isolate is section 5-4. ISBN 978-0-321-84268-8.
 *       Neither is a de Bruijn sequence index. The arm below halves the search five times and does
 *       not multiply by a de Bruijn constant and read a table. A de Bruijn citation here
 *       would name the wrong technique.
 */
#include "clz/clz.h"

/**
 * @brief Argument type built by EMBED_CALL in the two entry points, and again in the clz_trail arm
 *        without the builtin.
 *
 * @note Mirrors ClzCfg without its const qualifier.
 */
typedef struct
{
    embed_u64 val; /**< Value whose leading or trailing zeros the count covers. */
} ClzCtx;

/**
 * @brief Counts the zero bits above the highest set bit of args->val.
 *
 * @param[in] args Value to measure [BORROWS].
 * @return         Leading zero count, 0 through 63.
 * @note Runs in a fixed number of steps, none of which branches on the value. The arm without the
 *       builtin halves the search five times, then tests the top bit.
 * @warning An args->val of 0 returns 63, the same answer as an args->val of 1.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword clz_lead(const ClzCtx *args)
{
#if EMBED_HAS_BUILTIN(__builtin_clzll)
    // The low bit set cannot move the highest set one. It turns the zero the builtin leaves
    // undefined into a one, whose count is the 63 the fold below answers with. So this is the same
    // function for every input, that one among them, and it carries no branch to say so.
    // Explicit casts put the value in the unsigned long long the ll builtin counts, then take its int
    // result into the embed_iword the entry returns
    return (embed_iword)__builtin_clzll((unsigned long long)(args->val | 1u));
#else
    embed_u64 remaining = args->val;
    embed_u64 shift;
    embed_iword zeros = 0;

    // Each step: the comparison gives 0 or 1, cast to embed_u64 so the shift builds 32, 16, 8, 4 or 2.
    // A step that finds the top half empty shifts it away and adds that half's width to the count.
    // Five such steps narrow the search to one bit. Explicit cast converts each step into the
    // signed embed_iword total
    shift = (embed_u64)((remaining >> 32) == 0u) << 5;
    remaining <<= shift;
    zeros += (embed_iword)shift;
    shift = (embed_u64)((remaining >> 48) == 0u) << 4;
    remaining <<= shift;
    zeros += (embed_iword)shift;
    shift = (embed_u64)((remaining >> 56) == 0u) << 3;
    remaining <<= shift;
    zeros += (embed_iword)shift;
    shift = (embed_u64)((remaining >> 60) == 0u) << 2;
    remaining <<= shift;
    zeros += (embed_iword)shift;
    shift = (embed_u64)((remaining >> 62) == 0u) << 1;
    remaining <<= shift;
    zeros += (embed_iword)shift;
    // Explicit cast retains the last add in embed_iword after the comparison promotes to int
    zeros = (embed_iword)(zeros + ((remaining >> 63) == 0u));
    return zeros;
#endif
}

/**
 * @brief Counts the zero bits below the lowest set bit of args->val.
 *
 * @param[in] args Value to measure [BORROWS].
 * @return         Trailing zero count, 0 through 63.
 * @note The arm without the builtin isolates the lowest set bit, whose leading zero count is 63 minus
 *       its index.
 * @note An or of the top bit gives a zero value a bit to find, and so no step branches on the data.
 * @warning An args->val of 0 returns 63, the same answer as an args->val of 2^63.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword clz_trail(const ClzCtx *args)
{
    // Explicit cast builds the top bit at embed_u64 width, which is in for an absent lowest bit
    const embed_u64 with_floor = args->val | ((embed_u64)1 << 63);

#if EMBED_HAS_BUILTIN(__builtin_ctzll)
    // The top bit set above gives this a definition for a value of zero. For that input the isolate
    // and count below reaches 63, and so the two agree on every input

    // Explicit casts put the value in the unsigned long long the ll builtin counts, then take its int
    // result into the embed_iword the entry returns
    return (embed_iword)__builtin_ctzll((unsigned long long)with_floor);
#else
    // Explicit cast retains the two's complement negation at embed_u64, which isolates the lowest set bit
    const embed_u64 lowest_bit = with_floor & (embed_u64)(0u - with_floor);

    // Explicit cast retains the subtraction in embed_iword, as clz_lead reports in
    return (embed_iword)(63 - EMBED_CALL(clz_lead, ClzCtx, .val = lowest_bit));
#endif
}

/**
 * @brief Binds this module's four fixed arguments to EMBED_ENTRY.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] name_       Name after the mmgr_clz_ and clz_ prefixes, which the two share.
 * @param[in] ...         Initializers for the ClzCtx literal, written through args.
 * @note Four of EMBED_ENTRY's six arguments are the same at both entries here. So they bind
 *       once and each entry below states only what differs.
 */
#define CLZ_ENTRY(ReturnType_, name_, ...) EMBED_ENTRY(mmgr_clz_, clz_, ClzCtx, ClzCfg, ReturnType_, name_, __VA_ARGS__)

/**
 * @brief The public surface, one line per entry point.
 *
 * @note clz.h describes each at its declaration.
 */
CLZ_ENTRY(embed_iword, lead, .val = args->val)
CLZ_ENTRY(embed_iword, trail, .val = args->val)
