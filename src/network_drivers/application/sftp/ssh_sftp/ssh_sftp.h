// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SSH_SFTP_H
#define PROTOCORE_SSH_SFTP_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file ssh_sftp.h
 * @brief SFTP v3 server subsystem - the SSH_FXP_* state machine over an SSH session channel
(PROTOCORE_ENABLE_SSH_SFTP).
 *
 * This file drives the pure SFTP v3 codec (network_drivers/application/sftp) over an SSH session
 * channel. When a client requests the "sftp" subsystem, this file serves SSH_FXP_* requests
 * (open/read/write/opendir/readdir/stat/mkdir/rmdir/remove/rename/realpath). It has a fixed handle
 * table, and streams the reads and the writes.
 *
 * The filesystem accessor (server/storage/filesystem.h) gives the storage. Thus this file names no
 * vendor type, and has no mount, root or path buffer. A request path goes to an operation as the
 * bytes that the client sent. The accessor frames it onto the mount root, and rejects `..`. Mount the backend and set
the root once with protocore_mnt_mount() + protocore_fs_begin().
 *
 * Call protocore_ssh_sftp_begin() once after protocore_ssh_conn_setup(); it installs the channel subsystem + data
 * callbacks.
 *
 * @c work is PROTOCORE_SSH_SFTP_BORROW bytes that the CALLER took, at an address it knows. No call keeps it after it
 * returns. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names
it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*begin)(uint8_t *);
} SshSftpNs;
PROTOCORE_NS_LAYOUT(SshSftpNs, begin);

/**
 * @brief Serve the SFTP subsystem from the mounted filesystem. Installs the channel subsystem +
 *        data callbacks. Call once, after protocore_ssh_conn_setup() and protocore_fs_begin().
 * @param work PROTOCORE_SSH_SFTP_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_ssh_sftp_begin(uint8_t *work);

/**
 * @brief The PROTOCORE_SSH_SFTP_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
uint8_t *protocore_ssh_sftp_span(void);

/** @brief Module namespace. */
PROTOCORE_NS SshSftpNs SshSftp PROTOCORE_UNUSED = {.begin = protocore_ssh_sftp_begin};

EMBED_END_DECLS

#endif // PROTOCORE_SSH_SFTP_H
