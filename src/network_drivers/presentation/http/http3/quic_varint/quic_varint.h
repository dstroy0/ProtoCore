// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_QUIC_VARINT_H
#define PROTOCORE_QUIC_VARINT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file quic_varint.h
 * @brief QUIC variable-length integer coding (RFC 9000 sec 16).
 *
 * QUIC, HTTP/3 (RFC 9114), and QPACK (RFC 9204) encode most lengths and identifiers as a
 * variable-length integer: the two most-significant bits of the first byte give the total length
 * (00 -> 1 byte / 6-bit value, 01 -> 2 / 14-bit, 10 -> 4 / 30-bit, 11 -> 8 / 62-bit), and the
 * remaining bits hold the value big-endian. The representable range is 0 .. 2^62-1.
 *
 * This is the foundational primitive of the HTTP/3 stack. Pure and host-tested.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_QUIC_VARINT_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief Largest value a QUIC varint can hold (2^62 - 1). */
#define QUIC_VARINT_MAX 0x3FFFFFFFFFFFFFFFULL

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*len)(const embed_u8 *, embed_u64);
    embed_word (*encode)(const embed_u8 *, embed_u8 *, embed_word, embed_u64);
    embed_bool (*decode)(const embed_u8 *, const embed_u8 *, embed_word, embed_u64 *, embed_word *);
} QuicVarintNs;
PROTOCORE_NS_LAYOUT(QuicVarintNs, len, encode, decode);

/**
 * @brief Bytes value encodes to (1 / 2 / 4 / 8), or 0 if it exceeds .
 * @param work PROTOCORE_QUIC_VARINT_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param value Value
 * @return The embed_word.
 */
embed_word protocore_quic_varint_len(const embed_u8 *work, embed_u64 value);
/**
 * @brief Encode value in its shortest form. bytes written, or 0 on overflow .
 * @param work PROTOCORE_QUIC_VARINT_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param value Value
 * @return The embed_word.
 */
embed_word protocore_quic_varint_encode(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 value);
/**
 * @brief Decode a varint at in. Sets value and consumed (1/2/4/8). false if .
 * @param work PROTOCORE_QUIC_VARINT_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param in In
 * @param len Len
 * @param value Value
 * @param consumed Consumed
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_quic_varint_decode(const embed_u8 *work, const embed_u8 *in, embed_word len, embed_u64 *value,
                                        embed_word *consumed);

/** @brief Module namespace. */
PROTOCORE_NS QuicVarintNs QuicVarint PROTOCORE_UNUSED = {
    .len = protocore_quic_varint_len, .encode = protocore_quic_varint_encode, .decode = protocore_quic_varint_decode};

EMBED_END_DECLS

#endif // PROTOCORE_QUIC_VARINT_H
