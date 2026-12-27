// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file inflate.h
 * @brief Bounded RFC 1951 DEFLATE decompressor (INFLATE) - no heap.
 *
 * A small, host-testable INFLATE used by WebSocket permessage-deflate
 * (RFC 7692). It decompresses a *raw* DEFLATE stream (no zlib/gzip wrapper) into
 * a caller buffer. LZ77 back-references read from the output buffer itself. Thus
 * there is no separate sliding window - the output buffer *is* the window. That
 * is correct for permessage-deflate's `no_context_takeover` mode (each message
 * is independent) and bounds memory: a decompressed message must fit @p dst_cap.
 *
 * The only working memory is a Huffman-table scratch the caller supplies
 * (INFLATE_SCRATCH_SIZE bytes). The WebSocket layer borrows it from the
 * per-dispatch scratch arena. Thus INFLATE costs no dedicated buffer.
 *
 * Decoding terminates at a final block (BFINAL) or at a clean end-of-input on a
 * block boundary - so it accepts a permessage-deflate payload, which carries no
 * final block (the caller appends the 0x00 0x00 0xff 0xff marker per
 * RFC 7692 §7.2.2 before calling).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_INFLATE_H
#define PROTOCORE_INFLATE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_WS_DEFLATE

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/**
 * @brief Working-memory bytes inflate_raw() needs for its Huffman tables.
 *
 * Pass a buffer at least this large as @p scratch. (Sized for the worst-case
 * dynamic-block tables; an internal static_assert keeps it honest.)
 */
#define INFLATE_SCRATCH_SIZE 1536

/** @brief inflate_raw() return codes. */
EMBED_ENUM_BYTE(InflateResult,
                INFLATE_OK = 0,             ///< success; *out_len holds the decompressed length
                INFLATE_ERR_MALFORMED = -1, ///< invalid / truncated DEFLATE stream
                INFLATE_ERR_OVERFLOW = -2,  ///< output would exceed dst_cap
                INFLATE_ERR_SCRATCH = -3    ///< scratch_len < INFLATE_SCRATCH_SIZE
);

/** @brief What raw takes: src, src_len, dst, dst_cap, out_len, ... */
typedef struct
{
    const embed_u8 *src;
    embed_word src_len;
    embed_u8 *dst;
    embed_word dst_cap;
    embed_word *out_len;
    void *scratch;
    embed_word scratch_len;
} InflateRawArgs;

/**
 * @brief Bounded RFC 1951 DEFLATE decompressor (INFLATE) - no heap.
 *
 * A caller sets the members a call takes, invokes it through ::Inflate with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Inflate.raw_args.src = ...;
 *   Inflate.raw_args.src_len = ...;
 *   Inflate.raw_args.dst = ...;
 *   Inflate.raw_args.dst_cap = ...;
 *   Inflate.raw_args.out_len = ...;
 *   Inflate.raw_args.scratch = ...;
 *   Inflate.raw_args.scratch_len = ...;
 *   Inflate.raw(work);
 *   // Result: Inflate.value
 * @endcode
 *
 * @var InflateVars::raw_args
 *                             what raw takes: src, src_len, dst, dst_cap, out_len,
 * @var InflateVars::ok
 *                       a call's true/false outcome
 * @var InflateVars::value
 *                          the value a call reports
 * @var InflateNs::raw
 *                      decompress a raw DEFLATE (RFC 1951) stream. dst is also the window, ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    InflateRawArgs raw_args;
    embed_bool ok;
    InflateResult value;
} InflateVars;

/** @brief The operands and the outcome. */
extern InflateVars InflateV;

/** @brief The entries. */
typedef struct
{
    void (*const raw)(const embed_u8 *work);
} InflateNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in InflateV, or a region of the borrow at a fixed offset.
void protocore_inflate_raw(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Inflate.raw(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const InflateNs Inflate __attribute__((unused)) = {
    .raw = protocore_inflate_raw,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WS_DEFLATE

#endif // PROTOCORE_INFLATE_H
