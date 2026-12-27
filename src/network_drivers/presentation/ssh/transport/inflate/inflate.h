// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file inflate.h
 * @brief RFC 1951 inflate, as SSH negotiates it.
 */

#ifndef PROTOCORE_TRANSPORT_INFLATE_H
#define PROTOCORE_TRANSPORT_INFLATE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SSH_ZLIB

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief Sliding-window bytes the inflate needs (the full zlib 32 KB window OpenSSH may reference). */
#define SSH_INFLATE_WINDOW 32768u

/** @brief Bytes of un-decoded input the engine carries between packets (the flush-block tail). A
 *  well-behaved peer leaves only a handful; the bound also caps a peer that fails to flush cleanly. */
#define SSH_INFLATE_CARRY 64u

/**
 * @brief Streaming client-to-server DEFLATE decompressor (one per SSH connection).
 *
 * The caller supplies the 32 KB circular @ref window, beside the s2c compressor.
 * ssh_inflate_init() binds it and resets the stream. The small carry/bit state is inline.
 */
typedef struct
{
    embed_u8 *window;                  ///< 32 KB circular back-reference window (SSH_INFLATE_WINDOW bytes).
    embed_u32 wpos;                    ///< next write position in @ref window (0..SSH_INFLATE_WINDOW-1).
    embed_u32 whist;                   ///< bytes of valid history in @ref window (caps at SSH_INFLATE_WINDOW).
    embed_u8 carry[SSH_INFLATE_CARRY]; ///< un-decoded tail bytes from the previous packet (flush block).
    embed_u8 carry_len;                ///< number of valid bytes in @ref carry.
    embed_u8 bit_off;                  ///< bits already consumed from carry[0] at the last block boundary (0..7).
    embed_bool header_seen;            ///< true after the decoder reads the leading 2-byte RFC 1950 zlib header.
} SshInflate;

/** @brief What init takes: z, window. */
typedef struct
{
    SshInflate *z;    ///< the decompressor to initialize
    embed_u8 *window; ///< back-reference window, >= SSH_INFLATE_WINDOW bytes
} SshInflaterInitArgs;

/** @brief What packet takes: z, src, src_len, dst, dst_cap, out_len. */
typedef struct
{
    SshInflate *z; ///< the decompressor
    const embed_u8 *src;
    embed_word src_len;
    embed_u8 *dst;
    embed_word dst_cap;
    embed_word *out_len; ///< set to the decompressed length on success (may be 0 if a packet carried only flush bits)
} SshInflaterPacketArgs;

/**
 * @brief RFC 1951 inflate, as SSH negotiates it.
 *
 * A caller sets the members that a call takes on ::SshInflaterV, and calls it through ::SshInflater with the bytes
 * that it runs out of. The caller then reads the outcome off ::SshInflaterV.
 *
 * @code{.c}
 *   SshInflaterV.init_args.z = ...;
 *   SshInflaterV.init_args.window = ...;
 *   SshInflater.init(work);
 * @endcode
 *
 * @var SshInflaterVars::init_args
 *                                  what init takes: z, window
 * @var SshInflaterVars::packet_args
 *                                    what packet takes: z, src, src_len, dst, dst_cap, out_len
 * @var SshInflaterVars::ok
 *                           a call's true/false outcome
 * @var SshInflaterVars::n
 *                          0 on success, -1 on a malformed stream, an output overflow, or a ...
 * @var SshInflaterNs::init
 *                           bind a 32 KB window of the caller to a decompressor, and reset the stream
 * @var SshInflaterNs::packet
 *                             decompress one inbound packet payload from the zlib stream of the session
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    SshInflaterInitArgs init_args;
    SshInflaterPacketArgs packet_args;
    embed_bool ok;
    int n;
} SshInflaterVars;

/** @brief The operands and the outcome. */
extern SshInflaterVars SshInflaterV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(const embed_u8 *work);
    void (*const packet)(const embed_u8 *work);
} SshInflaterNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SshInflaterV, or a region of the borrow at a fixed offset.
void protocore_ssh_inflate_init(const embed_u8 *work);
void protocore_ssh_inflate_packet(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshInflater.init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level,
// -O2 -flto included.
static const SshInflaterNs SshInflater __attribute__((unused)) = {
    .init = protocore_ssh_inflate_init,
    .packet = protocore_ssh_inflate_packet,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH_ZLIB

#endif // PROTOCORE_TRANSPORT_INFLATE_H
