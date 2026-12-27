// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file server.h
 * @brief The file-transfer services RFC 4254 sec 6.5 carries, server side.
 *
 * SFTP (draft-ietf-secsh-filexfer) and SCP (rcp) are not components of SSH. They are programs that the
 * connection protocol starts through a "subsystem" or "exec" request. The classifier decides if a
 * request names one of them. The connection layer declares it (ssh_classify_file_transfer_request,
 * connection.h), and this module defines it. Thus the dependency goes upward only.
 */

#ifndef PROTOCORE_APP_SERVER_H
#define PROTOCORE_APP_SERVER_H

#include "network_drivers/presentation/ssh/connection/connection.h"

EMBED_BEGIN_DECLS

/** @brief RFC 4254 sec 5.4 CHANNEL_REQUEST: the type it names, and the body that follows. */
typedef struct
{
    const embed_u8 *rtype;   ///< the request type
    embed_u32 rtype_len;     ///< its length
    const embed_u8 *payload; ///< the request body
    embed_word len;          ///< how many bytes it has
    embed_word off;          ///< in/out: the request-specific argument, moved past what the call read
} SshChanReqArgs;

/**
 * @brief The file-transfer classifier: whether a channel request names SFTP or SCP.
 *
 * A caller sets the members the call takes, invokes it through ::SshAppServer, and reads the outcome
 * off the same handle.
 *
 * @var SshAppServerVars::slot
 *                                   the SSH connection of the request
 * @var SshAppServerVars::channel
 *                                   the channel it names
 * @var SshAppServerVars::req
 *                                   what one channel request names and carries (RFC 4254 sec 5.4)
 * @var SshAppServerVars::accept
 *                                   in/out: set when an accepted SFTP subsystem flips acceptance
 * @var SshAppServerNs::classify
 *                                 tag the channel and fire the matching open handler
 */
typedef struct
{
    embed_u8 slot;      ///< the SSH connection of the request
    embed_u32 channel;  ///< the channel it names
    embed_bool accept;  ///< in/out: set when an accepted SFTP subsystem flips acceptance
    SshChanReqArgs req; ///< what one channel request names and carries
} SshAppServerVars;

/** @brief The operands and the outcome. */
extern SshAppServerVars SshAppServerV;

/** @brief The entries. */
typedef struct
{
    void (*const classify)(const embed_u8 *work);
} SshAppServerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SshAppServerV, or a region of the borrow at a fixed offset.
void protocore_ssh_app_server_classify(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshAppServer.classify(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SshAppServerNs SshAppServer __attribute__((unused)) = {
    .classify = protocore_ssh_app_server_classify,
};

EMBED_END_DECLS

#endif // PROTOCORE_APP_SERVER_H
