// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_TRANSPORT_ZLIB_H
#define PROTOCORE_TRANSPORT_ZLIB_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file zlib.h
 * @brief RFC 1950 / 1951 deflate, as SSH negotiates it.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */

// PROTOCORE_ZLIB_BORROW - the bytes this module runs out of - has its value in protocore_config.h, which
// adds it to its arena. Its size and its offset are each a static_assert. Thus a feature combination
// that does not fit fails to compile, and does not overrun at run time.

/** @brief Hash-table buckets for the LZ77 3-byte match search (2^bits). */
#define SSH_ZLIB_HASH_BITS 13
#define SSH_ZLIB_HASH_SIZE (1 << SSH_ZLIB_HASH_BITS)

/** @brief Work buffer capacity the compressor needs: window history + one input payload. */
#define SSH_ZLIB_WORK_SIZE ((embed_word)PROTOCORE_SSH_ZLIB_WINDOW + (embed_word)PROTOCORE_SSH_ZLIB_MAX_IN)

/**
 * @brief Streaming server-to-client DEFLATE compressor (one per SSH connection).
 *
 * The window (history) lives at the front of @ref work; @ref hist bytes are valid. Hash chains
 * (@ref head / @ref prev) get a new build over the history for each packet. Thus a slid buffer needs
 * no chain fix-up. The caller owns all pointers. ssh_deflate_init() wires them and seeds the fixed
 * tables.
 */
typedef struct
{
    embed_u8 *work;         ///< history+input work buffer, capacity SSH_ZLIB_WORK_SIZE.
    embed_u16 *head;        ///< hash bucket heads, SSH_ZLIB_HASH_SIZE entries.
    embed_u16 *prev;        ///< hash chain (absolute-position indexed), SSH_ZLIB_WORK_SIZE entries.
    embed_u16 *ll_code;     ///< fixed literal/length Huffman codes (bit-reversed), 288 entries.
    embed_u8 *ll_len;       ///< their bit lengths, 288 entries.
    embed_u16 *d_code;      ///< fixed distance Huffman codes (bit-reversed), 30 entries.
    embed_u8 *d_len;        ///< their bit lengths, 30 entries.
    embed_word hist;        ///< bytes of history currently at the front of @ref work.
    embed_bool header_sent; ///< true after the compressor sends the leading 2-byte zlib header.
} SshDeflate;

/**
 * @brief Worst-case compressed size for @p src_len input (header + block overhead + sync marker).
 *
 * Callers size @p dst with this. Fixed-Huffman can expand incompressible data slightly; the bound
 * covers the 2-byte header, per-byte worst case, end-of-block, and the 4-byte sync marker.
 */
static inline embed_word ssh_deflate_bound(embed_word src_len)
{
    return 2 + src_len + (src_len >> 3) + 32;
}

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*init)(const embed_u8 *, SshDeflate *, embed_u8 *, embed_u16 *, embed_u16 *, embed_u16 *, embed_u8 *,
                 embed_u16 *, embed_u8 *);
    int (*packet)(const embed_u8 *, SshDeflate *, const embed_u8 *, embed_word, embed_u8 *, embed_word, embed_word *);
} ZlibNs;
PROTOCORE_NS_LAYOUT(ZlibNs, init, packet);

/**
 * @brief Bind caller memory to a compressor and reset it to stream start.
 * @param work PROTOCORE_ZLIB_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param z the compressor to initialize
 * @param win history+input buffer, >= SSH_ZLIB_WORK_SIZE bytes
 * @param head hash heads, SSH_ZLIB_HASH_SIZE uint16 entries
 * @param prev hash chain, SSH_ZLIB_WORK_SIZE uint16 entries
 * @param ll_code Ll code
 * @param ll_len Ll len
 * @param d_code D code
 * @param d_len D len
 */
void protocore_zlib_init(const embed_u8 *work, SshDeflate *z, embed_u8 *win, embed_u16 *head, embed_u16 *prev,
                         embed_u16 *ll_code, embed_u8 *ll_len, embed_u16 *d_code, embed_u8 *d_len);
/**
 * @brief Compress one packet payload into the zlib stream of the session.
 * @param work PROTOCORE_ZLIB_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param z the compressor
 * @param src Src
 * @param src_len Src len
 * @param dst Dst
 * @param dst_cap Dst cap
 * @param out_len set to the compressed length on success
 * @return The int.
 */
int protocore_zlib_packet(const embed_u8 *work, SshDeflate *z, const embed_u8 *src, embed_word src_len, embed_u8 *dst,
                          embed_word dst_cap, embed_word *out_len);

/** @brief Module namespace. */
PROTOCORE_NS ZlibNs Zlib PROTOCORE_UNUSED = {.init = protocore_zlib_init, .packet = protocore_zlib_packet};

EMBED_END_DECLS

#endif // PROTOCORE_TRANSPORT_ZLIB_H
