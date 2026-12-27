// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hpack.h
 * @brief HPACK header compression for HTTP/2 (RFC 7541).
 *
 * HPACK encodes an HTTP header list into a compact byte block and back. It combines a fixed
 * static table (61 common header entries), a per-connection FIFO dynamic table, prefix-integer
 * and length-prefixed string coding, and a canonical Huffman code (RFC 7541 Appendix B) for
 * string literals. All tables are generated verbatim from the RFC.
 *
 * This codec is pure and host-tested (against the RFC 7541 Appendix C worked examples). The
 * decoder resolves indexed fields, literals (with / without / never indexed), and dynamic-table
 * size updates, maintaining the dynamic table with FIFO eviction. The encoder (server side) uses
 * static-table indexing and literal-without-indexing with Huffman-coded strings. Thus it needs no
 * dynamic-table state of its own. Zero heap; the dynamic table is a fixed byte ring.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HPACK_H
#define PROTOCORE_HPACK_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2

EMBED_BEGIN_DECLS

/** @brief Callback invoked for each decoded header; return false to abort the decode. */
typedef embed_bool (*HpackEmitFn)(void *ctx, const char *name, embed_word name_len, const char *value,
                                  embed_word value_len);

/** @brief RFC 7541 sec 4.2: the size a table is initialised to. */
typedef struct
{
    embed_u32 max_bytes; ///< the negotiated maximum, 0 = PROTOCORE_HPACK_TABLE_BYTES
} HpackInitArgs;

/** @brief RFC 7541 sec 3: the block a decode walks, and where each field is handed on. */
typedef struct
{
    const embed_u8 *block;  ///< the header block
    embed_word len;         ///< how many bytes
    char *scratch;          ///< holds one header's name+value during each emit
    embed_word scratch_cap; ///< how much room it has
    HpackEmitFn emit;       ///< run for each decoded field
    void *ctx;              ///< passed to emit
} HpackDecodeArgs;

/** @brief RFC 7541 sec 6: the field an encode emits. */
typedef struct
{
    embed_u8 *out;        ///< where the field is written
    embed_word cap;       ///< how much room it has
    const char *name;     ///< the field name
    embed_word name_len;  ///< how many bytes
    const char *value;    ///< the field value
    embed_word value_len; ///< how many bytes
} HpackEncodeArgs;

/**
 * @brief HPACK (RFC 7541): the peer encoder's dynamic table, and one field at a time.
 *
 * A caller sets the members a call takes, invokes it through ::Hpack, and reads the outcome off the
 * same handle.
 *
 * @var HpackVars::init_args
 *                              the size a table is initialised to
 * @var HpackVars::decode_args
 *                              the block a decode walks
 * @var HpackVars::encode_args
 *                              the field an encode emits
 * @var HpackVars::ok
 *                              whether the whole block decoded cleanly
 * @var HpackVars::n
 *                              bytes an encode wrote, or 0 on overflow
 * @var HpackNs::dyn_init
 *                             empty the table and set its maximum
 * @var HpackNs::decode
 *                             decode a block, emitting each field
 * @var HpackNs::encode_header
 *                             encode one field
 *
 * Every entry takes the borrow the table lives in; ::PROTOCORE_HPACK_BORROW is how many bytes that
 * is. The encode reads no table. Thus it takes the borrow and ignores it.
 */
typedef struct
{
    HpackInitArgs init_args;     ///< the members ::HpackNs::dyn_init takes
    HpackDecodeArgs decode_args; ///< the members ::HpackNs::decode takes
    HpackEncodeArgs encode_args; ///< the members ::HpackNs::encode_header takes
    embed_bool ok;               ///< whether the whole block decoded cleanly
    embed_word n;                ///< bytes an encode wrote, or 0 on overflow
} HpackVars;

/** @brief The operands and the outcome. */
extern HpackVars HpackV;

/** @brief The entries. */
typedef struct
{
    void (*const dyn_init)(embed_u8 *work);
    void (*const decode)(embed_u8 *work);
    void (*const encode_header)(const embed_u8 *work);
} HpackNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HpackV, or a region of the borrow at a fixed offset.
void protocore_hpack_dyn_init(embed_u8 *work);
void protocore_hpack_decode(embed_u8 *work);
void protocore_hpack_encode_header(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Hpack.dyn_init(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const HpackNs Hpack __attribute__((unused)) = {
    .dyn_init = protocore_hpack_dyn_init,
    .decode = protocore_hpack_decode,
    .encode_header = protocore_hpack_encode_header,
};

// The prefix-integer and Huffman primitives are in codec/hpack_prim/hpack_prim.h, which QPACK shares.

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2

#endif // PROTOCORE_HPACK_H
