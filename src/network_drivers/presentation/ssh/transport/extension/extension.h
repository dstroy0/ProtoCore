// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_TRANSPORT_EXTENSION_H
#define PROTOCORE_TRANSPORT_EXTENSION_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file extension.h
 * @brief RFC 8308 extension negotiation.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */

// PROTOCORE_EXTENSION_BORROW - the bytes this module runs out of - has its value in protocore_config.h, which
// adds it to its arena. Its size and its offset are each a static_assert. Thus a feature combination
// that does not fit fails to compile, and does not overrun at run time.

/**
 * @brief Bytes that the indicator names take in a kex_algorithms list, with their comma separators.
 *
 * The names of the two roles have the same length. Thus one bound covers either role.
 */
#define PROTOCORE_SSH_INDICATORS_MAX EMBED_SIZEOF(",ext-info-s,kex-strict-s-v00@openssh.com")

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    const char *(*info_indicator)(const embed_u8 *, embed_bool);
    const char *(*strict_indicator)(const embed_u8 *, embed_bool);
    const char *(*indicators)(const embed_u8 *, embed_bool);
    int (*build)(const embed_u8 *, embed_u8 *, embed_word *, embed_word);
} ExtensionNs;
PROTOCORE_NS_LAYOUT(ExtensionNs, info_indicator, strict_indicator, indicators, build);

/**
 * @brief The RFC 8308 sec 2.2 indicator name of a role.
 * @param work PROTOCORE_EXTENSION_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param client_role True for the client's indicator, false for the server's
 * @return The const char *.
 */
const char *protocore_extension_info_indicator(const embed_u8 *work, embed_bool client_role);
/**
 * @brief The name that offers the strict key exchange, kex-strict-c-v00@openssh.com or kex-strict-s-v00@openssh.com.
 * @param work PROTOCORE_EXTENSION_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param client_role True for the client's indicator, false for the server's
 * @return The const char *.
 */
const char *protocore_extension_strict_indicator(const embed_u8 *work, embed_bool client_role);
/**
 * @brief The two indicator names of a role, as they end its kex_algorithms list.
 * @param work PROTOCORE_EXTENSION_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param client_role True for the client's indicators, false for the server's
 * @return The const char *.
 */
const char *protocore_extension_indicators(const embed_u8 *work, embed_bool client_role);
/**
 * @brief Build SSH_MSG_EXT_INFO, which gives server-sig-algs to the peer (RFC 8308).
 * @param work PROTOCORE_EXTENSION_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param len Len
 * @param cap Cap
 * @return The int.
 */
int protocore_extension_build(const embed_u8 *work, embed_u8 *out, embed_word *len, embed_word cap);

/** @brief Module namespace. */
PROTOCORE_NS ExtensionNs Extension PROTOCORE_UNUSED = {.info_indicator = protocore_extension_info_indicator,
                                                       .strict_indicator = protocore_extension_strict_indicator,
                                                       .indicators = protocore_extension_indicators,
                                                       .build = protocore_extension_build};

EMBED_END_DECLS

#endif // PROTOCORE_TRANSPORT_EXTENSION_H
