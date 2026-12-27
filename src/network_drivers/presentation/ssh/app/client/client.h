// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file client.h
 * @brief What an application calls to drive and provision the outbound role.
 *
 * The client engine is client/client.c. These are the entry points above it - where the connection
 * has got to, and the ssh-ed25519 public half of a seed for RFC 4252 sec 7 provisioning. Nothing
 * here is one of the three components of RFC 4251 sec 1.
 */

#ifndef PROTOCORE_APP_CLIENT_H
#define PROTOCORE_APP_CLIENT_H

#include "network_drivers/presentation/ssh/client/client.h"

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_SSH_CLIENT

/** @brief Current lifecycle state. */

/** @brief True once authenticated and the remote forward is live. */

/**
 * @brief Derive the ssh-ed25519 public key (32 bytes) from a private @p seed.
 *
 * For provisioning: print or serve this key, and add it to the `authorized_keys` of the SSH server
 * (as `ssh-ed25519 <base64(0x0000000b "ssh-ed25519" 0x00000020 <pub>)>`).
 */

#endif // PROTOCORE_ENABLE_SSH_CLIENT

/**
 * @brief What a sketch asks about the SSH forward.
 *
 * A caller sets the members a call takes, invokes it through ::SshAppClient, and reads the outcome
 * off the same handle.
 *
 * @var SshAppClientVars::seed
 *                                  the 32-byte signing seed a key derivation starts from
 * @var SshAppClientVars::pub
 *                                  where the derivation writes its public half
 * @var SshAppClientVars::ok
 *                                  the forward is up
 * @var SshAppClientVars::state
 *                                  the phase the forward is in
 * @var SshAppClientNs::state_get
 *                                read that phase
 * @var SshAppClientNs::up
 *                                whether it is up
 * @var SshAppClientNs::pubkey
 *                                the seed's public half, without a connection
 */
typedef struct
{
    const embed_u8 *seed;
    embed_u8 *pub;
    embed_bool ok;
    protocore_ssh_client_state state;
} SshAppClientVars;

/** @brief The operands and the outcome. */
extern SshAppClientVars SshAppClientV;

/** @brief The entries. */
typedef struct
{
    void (*const state_get)(const embed_u8 *work);
    void (*const up)(const embed_u8 *work);
    void (*const pubkey)(const embed_u8 *work);
} SshAppClientNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SshAppClientV, or a region of the borrow at a fixed offset.
void protocore_ssh_app_client_state_get(const embed_u8 *work);
void protocore_ssh_app_client_up(const embed_u8 *work);
void protocore_ssh_app_client_pubkey(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshAppClient.state_get(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SshAppClientNs SshAppClient __attribute__((unused)) = {
    .state_get = protocore_ssh_app_client_state_get,
    .up = protocore_ssh_app_client_up,
    .pubkey = protocore_ssh_app_client_pubkey,
};

EMBED_END_DECLS

#endif // PROTOCORE_APP_CLIENT_H
