// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SSH_SSH_H
#define PROTOCORE_SSH_SSH_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file ssh.h
 * @brief Every byte that the connections use, one span for each connection.
 *
 * @c work is PROTOCORE_SSH_BORROW bytes that the CALLER took, at an address it knows. No call keeps it after it
 * returns. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names
 * it.
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_u8 *(*conn_slot)(embed_u8 *, embed_u8);
} SshNs;
PROTOCORE_NS_LAYOUT(SshNs, conn_slot);

/**
 * @brief The base of the span of connection i, or EMBED_NULL when i is out of range.
 * @param work PROTOCORE_SSH_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i I
 * @return The embed_u8 *.
 */
embed_u8 *protocore_ssh_conn_slot(embed_u8 *work, embed_u8 i);

/**
 * @brief The PROTOCORE_SSH_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_ssh_span(void);

/** @brief Module namespace. */
PROTOCORE_NS SshNs Ssh PROTOCORE_UNUSED = {.conn_slot = protocore_ssh_conn_slot};

EMBED_END_DECLS

#endif // PROTOCORE_SSH_SSH_H
