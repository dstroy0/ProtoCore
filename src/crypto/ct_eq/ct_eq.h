// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ct_eq.h
 * @brief Constant-time comparison for secret-dependent checks.
 *
 * One implementation. Thus every MAC, tag, digest and signature check in the library compares the same
 * way. A second copy is a second chance to write the early-out version by accident, and an early-out
 * compare is a timing oracle no test catches.
 *
 * Zeroing storage is not here: mmgr_buf_zero() is a memory-manager operation and lives in
 * locus_carcerum/locus_carcerum.h, beside the cellblock that zeroes on release.
 *
 * The compare is `static inline` here. So it inlines into the caller's loop. ::CtEq is the same
 * compare reached through the namespace, with the operands on the handle.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_CT_EQ_H
#define PROTOCORE_CT_EQ_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_CT_EQ

#include "memoria_operor/memoria_operor.h"

EMBED_BEGIN_DECLS

/**
 * @brief Constant-time equality of two @p n-byte buffers: returns true iff every byte matches, in time
 *        independent of where (or whether) they first differ.
 *
 * Use this for every secret-dependent comparison - AEAD tags, MACs, digests, signature check values - so a
 * timing side channel cannot reveal how many leading bytes matched. Never use memor.cmp() for those (it returns
 * early on the first mismatch). The XOR-accumulate has no data-dependent branch; only the final all-zero test
 * (the intended result) is a comparison.
 */
static inline embed_bool protocore_ct_eq(const void *a, const void *b, size_t n)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++)
    {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0;
}

/** @brief The two buffers a compare runs over. */
typedef struct
{
    const void *a; ///< the first buffer
    const void *b; ///< the second, holding n readable bytes like the first
    size_t n;      ///< how many bytes are compared
} CtEqEqArgs;

/**
 * @brief Constant-time equality.
 *
 * A caller sets the members the call takes, invokes it through ::CtEq, and reads the outcome off the
 * same handle.
 *
 * @code{.c}
 *   CtEq.eq_args.a = computed_tag;
 *   CtEq.eq_args.b = received_tag;
 *   CtEq.eq_args.n = 16;
 *   CtEq.eq(work);
 *   if (CtEq.equal) { ... }
 * @endcode
 *
 * @var CtEqVars::eq_args
 *                         the two buffers a compare runs over
 * @var CtEqVars::ok
 *                         a call's true/false outcome; false on a null pointer
 * @var CtEqVars::equal
 *                         true when all n bytes matched; false on a null pointer
 * @var CtEqNs::eq
 *                       compare the two buffers in time independent of where they first differ
 *
 * @ref CtEqVars::equal carries the answer and @ref CtEqVars::ok carries whether the call ran. Thus a null
 * pointer reads as not equal and not as a match.
 *
 * @c work goes unread: the compare runs over the caller's two buffers and needs none of its own. Thus
 * this module takes no borrow, holds no context, and reaches the same answer whatever is passed.
 *
 * No storage member and no context: a caller sets operands and reads @ref CtEqVars::equal, and that is
 * all the surface there is.
 */
typedef struct
{
    CtEqEqArgs eq_args;
    embed_bool ok;
    embed_bool equal;
} CtEqVars;

/** @brief The operands and the outcome. */
extern CtEqVars CtEqV;

/** @brief The entries. */
typedef struct
{
    void (*const eq)(const uint8_t *work);
} CtEqNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in CtEqV, or a region of the borrow at a fixed offset.
void protocore_ct_eq_eq(const uint8_t *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `CtEq.eq(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const CtEqNs CtEq __attribute__((unused)) = {
    .eq = protocore_ct_eq_eq,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CT_EQ

#endif // PROTOCORE_CT_EQ_H
