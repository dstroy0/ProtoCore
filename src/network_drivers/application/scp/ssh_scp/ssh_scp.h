// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SSH_SCP_H
#define PROTOCORE_SSH_SCP_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file ssh_scp.h
 * @brief SCP server - the rcp SINK and SOURCE state machines over an SSH exec channel (PROTOCORE_ENABLE_SSH_SCP).
 *
 * Drives the SCP/RCP codec (network_drivers/application/scp) over an SSH `exec "scp …"` channel. A client puts one or
 * more files onto the device with `scp -O a b admin@device:/dir` (the SINK, `scp -t`). It takes one from the device
 * with `scp -O admin@device:/path localfile` (the SOURCE, `scp -f`). The server takes no directory (`-r`), and it does
 * not keep the times of `-p`. Each SSH connection has one transfer at a time.
 *
 * The filesystem accessor (server/storage/filesystem.h) gives the storage. Thus this file names no
 * vendor type, and has no mount, root or path buffer. Mount the backend and set the root one time
 * with protocore_mnt_mount() + protocore_fs_begin(). Then every server over that storage answers from
 * the same root by construction, and no server needs its own copy of the root string.
 *
 * Streamed writes, fixed buffers, no heap. Call protocore_ssh_scp_begin() once after protocore_ssh_conn_setup().
 *
 * @c work is PROTOCORE_SSH_SCP_BORROW bytes that the CALLER took, at an address it knows. No call keeps it after it
 * returns. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names
 * it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*begin)(uint8_t *);
} SshScpNs;
PROTOCORE_NS_LAYOUT(SshScpNs, begin);

/**
 * @brief Serve SCP uploads onto the mounted filesystem, and downloads from it. Installs the channel callbacks.
 * @param work PROTOCORE_SSH_SCP_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_ssh_scp_begin(uint8_t *work);

/**
 * @brief The PROTOCORE_SSH_SCP_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
uint8_t *protocore_ssh_scp_span(void);

/** @brief Module namespace. */
PROTOCORE_NS SshScpNs SshScp PROTOCORE_UNUSED = {.begin = protocore_ssh_scp_begin};

EMBED_END_DECLS

#endif // PROTOCORE_SSH_SCP_H
