// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ssh_forward.h
 * @brief Layer 7 (Application) - the SSH port forward: the direct-tcpip open (RFC 4254 sec 7.2) that dials.
 *
 * In a direct-tcpip open, the peer names the host to connect to, as a name or as an address. A name resolves above
 * the presentation layer. Thus this module, and not the SSH channel codec, makes the dial. It installs its open through
 * the forward_open_cb hook of the SSH connection, as SCP and SFTP install theirs.
 *
 * The open answers the peer before it returns. Thus it resolves the name and sends the connect inside the call, a step
 * at a time, inside PROTOCORE_SSH_FWD_CONNECT_MS. The connection itself comes up after the call. The SSH network layer
 * bridges it to the channel.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SSH_FORWARD_H
#define PROTOCORE_SSH_FORWARD_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SSH

EMBED_BEGIN_DECLS

/**
 * @brief The SSH port forward.
 *
 * @var SshForwardVars::ok
 *                          whether begin turned the forward on; false with no PROTOCORE_SSH_PORT_FORWARD
 * @var SshForwardNs::begin
 *                          turn on the local forward (ssh -L) and the remote forward (ssh -R)
 */
typedef struct
{
    embed_bool ok;
} SshForwardVars;

/** @brief The operands and the outcome. */
extern SshForwardVars SshForwardV;

/** @brief The entries. */
typedef struct
{
    void (*const begin)(const uint8_t *work);
} SshForwardNs;

// What the table binds, defined once in the .c, with one parameter each.
void protocore_ssh_forward_begin(const uint8_t *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshForward.begin(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SshForwardNs SshForward __attribute__((unused)) = {
    .begin = protocore_ssh_forward_begin,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH

#endif // PROTOCORE_SSH_FORWARD_H
