// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file base64.h
 * @brief Base64 encoder/decoder.
 *
 * Used to encode the SHA-1 digest in the WebSocket handshake response
 * (RFC 6455 §4.2.2) and to decode Basic Auth credentials (RFC 7617).
 *
 * **Encode** is a portable software codec on every target (fast; it only handles
 * the public WebSocket-accept digest). **Decode** touches the secret Basic-auth
 * credentials. Thus it is one portable constant-time decoder on every target. See
 * base64.c and docs/FEATURE_PERFORMANCE.md section 2.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_BASE64_H
#define PROTOCORE_BASE64_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_BASE64

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief What encode takes: src, src_len, dst. */
typedef struct
{
    const embed_u8 *src;
    embed_word src_len;
    char *dst;
} Base64EncodeArgs;

/** @brief What decode takes: src, dst, dst_cap. */
typedef struct
{
    const char *src;
    embed_u8 *dst;
    embed_word dst_cap;
} Base64DecodeArgs;

/** @brief What url_encode takes: src, src_len, dst. */
typedef struct
{
    const embed_u8 *src;
    embed_word src_len;
    char *dst;
} Base64UrlEncodeArgs;

/** @brief What url_decode takes: src, src_len, dst, dst_cap. */
typedef struct
{
    const char *src;
    embed_word src_len;
    embed_u8 *dst;
    embed_word dst_cap;
} Base64UrlDecodeArgs;

/**
 * @brief Base64 encoder/decoder.
 *
 * A caller sets the members a call takes, invokes it through ::Base64 with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Base64.encode_args.src = ...;
 *   Base64.encode_args.src_len = ...;
 *   Base64.encode_args.dst = ...;
 *   Base64.encode(work);
 * @endcode
 *
 * @var Base64Vars::encode_args
 *                               what encode takes: src, src_len, dst
 * @var Base64Vars::decode_args
 *                               what decode takes: src, dst, dst_cap
 * @var Base64Vars::url_encode_args
 *                                   what url_encode takes: src, src_len, dst
 * @var Base64Vars::url_decode_args
 *                                   what url_decode takes: src, src_len, dst, dst_cap
 * @var Base64Vars::ok
 *                      a call's true/false outcome
 * @var Base64Vars::n
 *                     the count a call reports
 * @var Base64Ns::encode
 *                        write src_len bytes as NUL-terminated base64; dst holds at least
 * @var Base64Ns::decode
 *                        read a NUL-terminated base64 string into at most dst_cap bytes; the
 * @var Base64Ns::url_encode
 *                            the same encode in the '-' '_' alphabet with no '=' padding
 * @var Base64Ns::url_decode
 *                            read src_len base64url characters. An '=' or another character outside the
 *                            alphabet gives a length of 0
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    Base64EncodeArgs encode_args;
    Base64DecodeArgs decode_args;
    Base64UrlEncodeArgs url_encode_args;
    Base64UrlDecodeArgs url_decode_args;
    embed_bool ok;
    embed_word n;
} Base64Vars;

/** @brief The operands and the outcome. */
extern Base64Vars Base64V;

/** @brief The entries. */
typedef struct
{
    void (*const encode)(const embed_u8 *work);
    void (*const decode)(const embed_u8 *work);
    void (*const url_encode)(const embed_u8 *work);
    void (*const url_decode)(const embed_u8 *work);
} Base64Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Base64V, or a region of the borrow at a fixed offset.
void protocore_base64_encode(const embed_u8 *work);
void protocore_base64_decode(const embed_u8 *work);
void protocore_base64_url_encode(const embed_u8 *work);
void protocore_base64_url_decode(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Base64.encode(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Base64Ns Base64 __attribute__((unused)) = {
    .encode = protocore_base64_encode,
    .decode = protocore_base64_decode,
    .url_encode = protocore_base64_url_encode,
    .url_decode = protocore_base64_url_decode,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_BASE64

#endif // PROTOCORE_BASE64_H
