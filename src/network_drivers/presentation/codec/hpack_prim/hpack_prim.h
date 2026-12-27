// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_HPACK_PRIM_H
#define PROTOCORE_HPACK_PRIM_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file hpack_prim.h
 * @brief Low-level field-coding primitives shared by HPACK and QPACK.
 *
 * RFC 7541 defines two primitives that RFC 9204 (QPACK) reuses verbatim: the prefix-integer
 * coding (RFC 7541 sec 5.1) and the canonical Huffman code (RFC 7541 Appendix B, referenced by
 * RFC 9204 sec 5). This module is the single copy of both. Thus HTTP/2's HPACK and HTTP/3's QPACK
 * share one implementation and one Huffman table instead of duplicating ~1 KB of tables.
 *
 * Pure and host-tested (via the HPACK and QPACK codec tests). Zero heap.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_HPACK_PRIM_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*encode_int)(const embed_u8 *, embed_u8 *, embed_word, embed_u8, embed_u8, embed_u32);
    embed_bool (*decode_int)(const embed_u8 *, const embed_u8 *, embed_word, embed_u8, embed_word *, embed_u32 *);
    embed_word (*huff_encode)(const embed_u8 *, embed_u8 *, embed_word, const char *, embed_word);
    embed_word (*huff_len)(const embed_u8 *, const char *, embed_word);
    embed_bool (*huff_decode)(const embed_u8 *, const embed_u8 *, embed_word, char *, embed_word, embed_word *);
    embed_bool (*decode_str)(const embed_u8 *, const embed_u8 *, embed_word, embed_word *, char *, embed_word,
                             embed_word *);
    embed_word (*encode_str)(const embed_u8 *, embed_u8 *, embed_word, const char *, embed_word);
} HpackPrimNs;
PROTOCORE_NS_LAYOUT(HpackPrimNs, encode_int, decode_int, huff_encode, huff_len, huff_decode, decode_str, encode_str);

/**
 * @brief A prefix-prefix_bits integer with the high flags bits set in byte 0.
 * @param work PROTOCORE_HPACK_PRIM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param prefix_bits Prefix bits
 * @param flags Flags
 * @param value Value
 * @return The embed_word.
 */
embed_word protocore_hpack_prim_encode_int(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u8 prefix_bits,
                                           embed_u8 flags, embed_u32 value);
/**
 * @brief The same integer back; sets consumed and value, false if malformed.
 * @param work PROTOCORE_HPACK_PRIM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param in In
 * @param len Len
 * @param prefix_bits Prefix bits
 * @param consumed Consumed
 * @param value Value
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_hpack_prim_decode_int(const embed_u8 *work, const embed_u8 *in, embed_word len,
                                           embed_u8 prefix_bits, embed_word *consumed, embed_u32 *value);
/**
 * @brief Huffman-encode n bytes of s (RFC 7541 Appendix B); bytes written,.
 * @param work PROTOCORE_HPACK_PRIM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param s S
 * @param n N
 * @return The embed_word.
 */
embed_word protocore_hpack_prim_huff_encode(const embed_u8 *work, embed_u8 *out, embed_word cap, const char *s,
                                            embed_word n);
/**
 * @brief The Huffman byte length of s without encoding it, which is what.
 * @param work PROTOCORE_HPACK_PRIM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param s S
 * @param n N
 * @return The embed_word.
 */
embed_word protocore_hpack_prim_huff_len(const embed_u8 *work, const char *s, embed_word n);
/**
 * @brief Huffman-decode n bytes into out; sets out_len, false on a bad code.
 * @param work PROTOCORE_HPACK_PRIM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param in In
 * @param n N
 * @param out Out
 * @param cap Cap
 * @param out_len Out len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_hpack_prim_huff_decode(const embed_u8 *work, const embed_u8 *in, embed_word n, char *out,
                                            embed_word cap, embed_word *out_len);
/**
 * @brief A length-prefixed string literal (H bit at 0x80 + a 7-bit length .
 * @param work PROTOCORE_HPACK_PRIM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param block Block
 * @param len Len
 * @param pos Pos
 * @param out Out
 * @param cap Cap
 * @param out_len Out len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_hpack_prim_decode_str(const embed_u8 *work, const embed_u8 *block, embed_word len, embed_word *pos,
                                           char *out, embed_word cap, embed_word *out_len);
/**
 * @brief The same literal out, Huffman-coded when that is the shorter of the .
 * @param work PROTOCORE_HPACK_PRIM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param s S
 * @param n N
 * @return The embed_word.
 */
embed_word protocore_hpack_prim_encode_str(const embed_u8 *work, embed_u8 *out, embed_word cap, const char *s,
                                           embed_word n);

/** @brief Module namespace. */
PROTOCORE_NS HpackPrimNs HpackPrim PROTOCORE_UNUSED = {.encode_int = protocore_hpack_prim_encode_int,
                                                       .decode_int = protocore_hpack_prim_decode_int,
                                                       .huff_encode = protocore_hpack_prim_huff_encode,
                                                       .huff_len = protocore_hpack_prim_huff_len,
                                                       .huff_decode = protocore_hpack_prim_huff_decode,
                                                       .decode_str = protocore_hpack_prim_decode_str,
                                                       .encode_str = protocore_hpack_prim_encode_str};

EMBED_END_DECLS

#endif // PROTOCORE_HPACK_PRIM_H
