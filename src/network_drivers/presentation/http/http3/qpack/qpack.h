// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_QPACK_H
#define PROTOCORE_QPACK_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file qpack.h
 * @brief QPACK field-section compression for HTTP/3 (RFC 9204).
 *
 * QPACK is HTTP/3's header compression. It reuses RFC 7541's prefix-integer coding and Huffman
 * code (shared here via hpack_prim.h) and adds a 99-entry static table, an encoded field-section
 * prefix, and its own field-line representations.
 *
 * This codec is static-table-only and needs no per-connection state: the encoder emits indexed /
 * literal representations against the static table (never inserting into a dynamic table), and it
 * advertises SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0. Thus a conformant peer's encoder never sends a
 * dynamic-table reference. The decoder therefore rejects (returns false) any representation that
 * references the dynamic table or a non-zero Required Insert Count. Pure, zero heap, host-tested
 * against the RFC 9204 Appendix B.1 worked example.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_QPACK_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief Callback invoked for each decoded header; return false to abort the decode. */
typedef embed_bool (*QpackEmitFn)(void *ctx, const char *name, embed_word name_len, const char *value,
                                  embed_word value_len);

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*encode_prefix)(const embed_u8 *, embed_u8 *, embed_word);
    embed_word (*encode_header)(const embed_u8 *, embed_u8 *, embed_word, const char *, embed_word, const char *,
                                embed_word);
    embed_bool (*decode)(const embed_u8 *, const embed_u8 *, embed_word, char *, embed_word, QpackEmitFn, void *);
} QpackNs;
PROTOCORE_NS_LAYOUT(QpackNs, encode_prefix, encode_header, decode);

/**
 * @brief Write the encoded field-section prefix for a static-only section.
 * Required Insert Count = 0, Base = 0 -> the two bytes {0x00, 0x00} (RFC 9204 sec 4.5.1).
 * @param work PROTOCORE_QPACK_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @return bytes written (2), or 0 if @p cap < 2.
 */
embed_word protocore_qpack_encode_prefix(const embed_u8 *work, embed_u8 *out, embed_word cap);
/**
 * @brief Encode one header field (server side). A full static match gives an Indexed Field Line. A
 * name match gives a Literal Field Line with a (static) Name Reference. Each other field gives a
 * Literal Field Line with a Literal Name. The call uses Huffman code for a string when that is not
 * longer.
 * @param work PROTOCORE_QPACK_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param name Name
 * @param name_len Name len
 * @param value Value
 * @param value_len Value len
 * @return bytes written, or 0 on overflow. A complete field section is protocore_qpack_encode_prefix()
 * followed by one protocore_qpack_encode_header() per field.
 */
embed_word protocore_qpack_encode_header(const embed_u8 *work, embed_u8 *out, embed_word cap, const char *name,
                                         embed_word name_len, const char *value, embed_word value_len);
/**
 * @brief Decode a whole QPACK field section (prefix + representations), and give out each header.
 * @param work PROTOCORE_QPACK_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param block Block
 * @param len Len
 * @param scratch caller buffer holding one header's name+value during each emit call
 * @param scratch_cap Scratch cap
 * @param emit Emit
 * @param ctx Ctx
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_qpack_decode(const embed_u8 *work, const embed_u8 *block, embed_word len, char *scratch,
                                  embed_word scratch_cap, QpackEmitFn emit, void *ctx);

/** @brief Callback invoked for each decoded header; return false to abort the decode. */
typedef embed_bool (*QpackEmitFn)(void *ctx, const char *name, embed_word name_len, const char *value,
                                  embed_word value_len);

/** @brief Module namespace. */
PROTOCORE_NS QpackNs Qpack PROTOCORE_UNUSED = {.encode_prefix = protocore_qpack_encode_prefix,
                                               .encode_header = protocore_qpack_encode_header,
                                               .decode = protocore_qpack_decode};

EMBED_END_DECLS

#endif // PROTOCORE_QPACK_H
