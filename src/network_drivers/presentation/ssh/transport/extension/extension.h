// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_TRANSPORT_EXTENSION_H
#define PROTOCORE_TRANSPORT_EXTENSION_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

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
 * @brief Bytes that an indicator name takes in a kex_algorithms list, with its comma separator.
 *
 * Both indicator names are the same length. Thus one bound covers either role.
 */
#define SSH_EXT_INFO_INDICATOR_MAX sizeof(",ext-info-s")

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    const char *(*info_indicator)(const uint8_t *, embed_bool);
    int (*build)(const uint8_t *, uint8_t *, size_t *, size_t);
} ExtensionNs;
PROTOCORE_NS_LAYOUT(ExtensionNs, info_indicator, build);

/**
 * @brief The RFC 8308 sec 2.2 indicator name of a role.
 * @param work PROTOCORE_EXTENSION_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param client_role True for the client's indicator, false for the server's
 * @return The const char *.
 */
const char *protocore_extension_info_indicator(const uint8_t *work, embed_bool client_role);
/**
 * @brief Build SSH_MSG_EXT_INFO, which gives server-sig-algs to the peer (RFC 8308).
 * @param work PROTOCORE_EXTENSION_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param len Len
 * @param cap Cap
 * @return The int.
 */
int protocore_extension_build(const uint8_t *work, uint8_t *out, size_t *len, size_t cap);

/** @brief Module namespace. */
PROTOCORE_NS ExtensionNs Extension PROTOCORE_UNUSED = {.info_indicator = protocore_extension_info_indicator,
                                                       .build = protocore_extension_build};

EMBED_END_DECLS

#endif // PROTOCORE_TRANSPORT_EXTENSION_H
